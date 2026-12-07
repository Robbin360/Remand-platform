import { Router, Request, Response } from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { supabase } from '../lib/supabase.js';
import { evaluatePolicy } from '../services/policy-engine.js';
import { logAudit } from '../services/audit.js';
import { expireActionIfNeeded } from '../services/action-expiry.js';
import { APP_VERSION } from '../lib/version.js';
import { toolDefinitions } from '../mcp-definitions.js';
import { APPROVER_REQUIRED_MESSAGE, APPROVER_TOOLS, actorFor, callerOf, canApprove, type Caller } from '../lib/auth.js';
import { authorshipForInsert, authorshipForUpdate } from '../services/policy-authorship.js';
import { notifyHuman } from '../services/notify.js';

const router = Router();

// Glama ownership verification: public, no auth, no redirect, served before the MCP handler.
// Exact verbatim JSON from Glama + exact Content-Type "application/json" (no charset).
router.get('/.well-known/glama.json', (_req: Request, res: Response) => {
  const body = `{
  "$schema": "https://glama.ai/mcp/schemas/connector.json",
  "claim": "glama_claim_Qr_3ZIkTvvJnvbA09R9swc8b8-20xi-e"
}`;
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(body);
});

/**
 * Error result. isError results are exempt from outputSchema validation in the MCP SDK,
 * so every failure branch returns isError: true (fixes "has an output schema but no
 * structured content was provided" on demo/error branches).
 */
function fail(text: string) {
  return { content: [{ type: 'text' as const, text }], isError: true };
}

function forbidden(tool: string) {
  return fail(`403 Forbidden: ${tool} — ${APPROVER_REQUIRED_MESSAGE}`);
}

function buildServer(req: Request): McpServer {
  const server = new McpServer({ name: 'reins', version: APP_VERSION });
  const caller: Caller = callerOf(req);
  const isDemo = caller.role === 'demo';
  const orgId = caller.orgId;
  // Defense in depth: the HTTP gate in router.post already answers 403, but every
  // approver tool re-checks the role so a future transport cannot bypass it.
  const approver = canApprove(caller);

  server.registerTool('check_policy', toolDefinitions.check_policy, async (args) => {
    const decision = await evaluatePolicy(args as any, orgId);
    return { content: [{ type: 'text', text: JSON.stringify(decision) }], structuredContent: { ...decision } };
  });

  server.registerTool('request_action', toolDefinitions.request_action, async (args) => {
    const decision = await evaluatePolicy(args as any, orgId);
    if (isDemo) {
      const dryRun = { ...args, decision, dry_run: true as const };
      return { content: [{ type: 'text', text: JSON.stringify(dryRun) }], structuredContent: dryRun };
    }
    const { data: row, error } = await supabase
      .from('action_requests')
      .insert({
        organization_id: orgId,
        agent_id: args.agent_id,
        action_type: args.action_type,
        target_resource: args.target_resource,
        sensitivity_level: args.sensitivity_level,
        environment: args.environment ?? 'staging',
        urgency: args.urgency ?? 'normal',
        reason: args.reason ?? null,
        status: decision.status,
        decision_by: decision.decision_by,
        decision_reason: decision.reason,
        policy_id: decision.policy_id ?? null,
        expires_at: decision.expires_at ?? null,
      })
      .select()
      .single();
    if (error) return fail(`Error: ${error.message}`);
    // Out-of-band human path: pending actions created over MCP are pushed to the tenant's
    // Telegram chat exactly like the REST path (before: only /v1/purchases/request notified).
    const notification = decision.status === 'pending' ? await notifyHuman(row) : undefined;
    await logAudit('action.created', 'action_request', row.id, args.agent_id, 'agent', {
      ...args, decision, key_id: caller.keyId, ...(notification ? { notification } : {}),
    }, orgId);
    return { content: [{ type: 'text', text: JSON.stringify({ ...row, decision }) }], structuredContent: { ...row, decision } };
  });

  async function decide(id: string, status: 'approved' | 'rejected') {
    let query = supabase.from('action_requests').select('*').eq('id', id);
    if (orgId) query = query.eq('organization_id', orgId);
    const { data: found, error: findErr } = await query.single();
    if (findErr || !found) return fail('Action not found or not accessible');

    const existing = await expireActionIfNeeded(found);
    if (existing.status === 'expired') return fail('Error: Action has expired');
    if (existing.status !== 'pending') return fail('Error: Action is not pending');

    const { actor, actorRole } = actorFor(caller, 'mcp');
    const verb = status === 'approved' ? 'Approved' : 'Rejected';
    const { data: row, error } = await supabase
      .from('action_requests')
      .update({ status, decision_by: actor, decision_reason: `${verb} with an approver key via MCP`, decided_at: new Date().toISOString() })
      .eq('id', id).eq('status', 'pending').select().single();
    if (error || !row) return fail('Update failed');
    await logAudit('action.decided', 'action_request', row.id, actor, actorRole, { status, auth: caller.role === 'admin' ? 'admin_key' : 'approver_key', key_id: caller.keyId }, orgId);
    const outcome = status === 'approved' ? ('APPROVED' as const) : ('REJECTED' as const);
    return {
      content: [{ type: 'text' as const, text: `${outcome} ${id}` }],
      structuredContent: {
        outcome,
        id,
        status,
        decision_by: row.decision_by,
        decision_reason: row.decision_reason,
        decided_at: row.decided_at,
      },
    };
  }

  server.registerTool('approve_action', toolDefinitions.approve_action, async ({ id }) => {
    if (!approver) return forbidden('approve_action');
    return decide(id, 'approved') as any;
  });

  server.registerTool('reject_action', toolDefinitions.reject_action, async ({ id }) => {
    if (!approver) return forbidden('reject_action');
    return decide(id, 'rejected') as any;
  });

  server.registerTool('get_audit_trail', toolDefinitions.get_audit_trail, async ({ limit }) => {
    const effectiveLimit = limit ?? 20;
    let query = supabase.from('audit_log_attributed').select('*').order('created_at', { ascending: false }).limit(effectiveLimit);
    if (orgId) query = query.eq('organization_id', orgId);
    const { data, error } = await query;
    if (error) return fail(`Error: ${error.message}`);
    if (!isDemo) {
      await logAudit('audit.read', 'audit_log', null, caller.role === 'approver' ? `approver_key:${caller.keyId}` : 'agent:mcp', caller.role, {
        limit: effectiveLimit,
        rows: data?.length ?? 0,
      }, orgId);
    }
    return { content: [{ type: 'text', text: JSON.stringify(data) }], structuredContent: { entries: data ?? [], count: data?.length ?? 0 } };
  });

  server.registerTool('list_policies', toolDefinitions.list_policies, async () => {
    if (!approver) return forbidden('list_policies');
    let q = supabase.from('policies').select('*').eq('is_active', true).order('priority', { ascending: true });
    if (orgId) q = q.or(`organization_id.is.null,organization_id.eq.${orgId}`);
    const { data, error } = await q;
    if (error) return fail(`Error: ${error.message}`);
    return { content: [{ type: 'text', text: JSON.stringify(data) }], structuredContent: { policies: data ?? [], count: data?.length ?? 0 } };
  });

  server.registerTool('add_policy', toolDefinitions.add_policy, async (args) => {
    if (!approver) return forbidden('add_policy');
    const { actor, actorRole } = actorFor(caller, 'mcp');
    const { data, error } = await supabase.from('policies').insert({
      organization_id: orgId,
      name: args.name,
      description: args.description ?? null,
      action_type: args.action_type ?? null,
      target_resource: args.target_resource ?? null,
      sensitivity_level: args.sensitivity_level ?? null,
      environment: args.environment ?? null,
      requires_approval: args.requires_approval ?? false,
      auto_approve: args.auto_approve ?? false,
      hard_block: args.hard_block ?? false,
      priority: args.priority ?? 100,
      ...authorshipForInsert(caller, actor),
    }).select().single();
    if (error) return fail(`Error: ${error.message}`);
    await logAudit('policy.created', 'policy', data.id, actor, actorRole, { name: args.name, key_id: caller.keyId }, orgId);
    return { content: [{ type: 'text', text: JSON.stringify(data) }], structuredContent: data };
  });

  server.registerTool('update_policy', toolDefinitions.update_policy, async (args) => {
    if (!approver) return forbidden('update_policy');
    const { actor, actorRole } = actorFor(caller, 'mcp');
    const { id, ...changes } = args;
    let query = supabase.from('policies').update({ ...changes, ...authorshipForUpdate(caller, actor) }).eq('id', id);
    if (orgId) query = query.eq('organization_id', orgId);
    const { data, error } = await query.select().single();
    if (error || !data) return fail('Policy not found or not accessible');
    await logAudit('policy.updated', 'policy', data.id, actor, actorRole, { ...changes, key_id: caller.keyId }, orgId);
    return { content: [{ type: 'text', text: JSON.stringify(data) }], structuredContent: data };
  });

  server.registerTool('delete_policy', toolDefinitions.delete_policy, async ({ id }) => {
    if (!approver) return forbidden('delete_policy');
    const { actor, actorRole } = actorFor(caller, 'mcp');
    let query = supabase.from('policies').update({ is_active: false, ...authorshipForUpdate(caller, actor) }).eq('id', id);
    if (orgId) query = query.eq('organization_id', orgId);
    const { data, error } = await query.select().single();
    if (error || !data) return fail('Policy not found or not accessible');
    await logAudit('policy.deleted', 'policy', data.id, actor, actorRole, { key_id: caller.keyId }, orgId);
    return { content: [{ type: 'text', text: JSON.stringify({ deleted: data.id }) }], structuredContent: { deleted: data.id } };
  });

  server.registerTool('list_pending_actions', toolDefinitions.list_pending_actions, async ({ limit }) => {
    if (!approver) return forbidden('list_pending_actions');
    const effectiveLimit = limit ?? 50;
    let query = supabase
      .from('action_requests')
      .select('*')
      .eq('status', 'pending')
      .order('created_at', { ascending: true })
      .limit(effectiveLimit);
    if (orgId) query = query.eq('organization_id', orgId);
    const { data, error } = await query;
    if (error) return fail(`Error: ${error.message}`);
    return { content: [{ type: 'text', text: JSON.stringify(data) }], structuredContent: { actions: data ?? [], count: data?.length ?? 0 } };
  });

  return server;
}

/**
 * HTTP-level role gate: a tools/call for an approver-only tool made with an agent or
 * demo key is answered with HTTP 403 and a JSON-RPC error, before any handler runs.
 * tools/list is NOT filtered: all ten tools stay listed (their descriptions say which
 * key they need), so clients and directory scorers see the full surface.
 */
function forbiddenCalls(body: unknown): Array<{ id: unknown; tool: string }> {
  const messages = Array.isArray(body) ? body : [body];
  const out: Array<{ id: unknown; tool: string }> = [];
  for (const m of messages) {
    const msg = m as { method?: unknown; id?: unknown; params?: { name?: unknown } } | null;
    if (msg && msg.method === 'tools/call' && typeof msg.params?.name === 'string' && APPROVER_TOOLS.has(msg.params.name)) {
      out.push({ id: msg.id ?? null, tool: msg.params.name });
    }
  }
  return out;
}

router.post('/', async (req: Request, res: Response) => {
  const caller = callerOf(req);
  if (!canApprove(caller)) {
    const blocked = forbiddenCalls(req.body);
    if (blocked.length > 0) {
      const first = blocked[0];
      res.status(403).json({
        jsonrpc: '2.0',
        id: first.id,
        error: {
          code: -32003,
          message: `Forbidden: ${first.tool} — ${APPROVER_REQUIRED_MESSAGE}`,
          data: { status: 403, tool: first.tool, requiredRole: 'approver', callerRole: caller.role },
        },
      });
      return;
    }
  }
  const server = buildServer(req);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on('close', () => { transport.close(); server.close(); });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

router.get('/', (_req, res) => res.status(405).json({ error: 'Method not allowed' }));
router.delete('/', (_req, res) => res.status(405).json({ error: 'Method not allowed' }));

export { router as mcpRouter };
