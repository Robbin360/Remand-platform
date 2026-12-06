import { Router, Request, Response } from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { supabase } from '../lib/supabase.js';
import { evaluatePolicy } from '../services/policy-engine.js';
import { logAudit } from '../services/audit.js';
import { expireActionIfNeeded } from '../services/action-expiry.js';
import { APP_VERSION } from '../lib/version.js';
import { toolDefinitions } from '../mcp-definitions.js';

const router = Router();

// Verificación de ownership de Glama: público, sin auth, sin redirect, antes del handler MCP.
// JSON verbatim exacto de Glama + Content-Type exacto "application/json" (sin charset).
router.get('/.well-known/glama.json', (_req: Request, res: Response) => {
  const body = `{
  "$schema": "https://glama.ai/mcp/schemas/connector.json",
  "claim": "glama_claim_Qr_3ZIkTvvJnvbA09R9swc8b8-20xi-e"
}`;
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(body);
});

function buildServer(req: Request): McpServer {
  const server = new McpServer({ name: 'reins', version: APP_VERSION });
  const isDemo = Boolean((req as any).isDemo);
  const orgId: string | null = (req as any).orgId ?? null;

  server.registerTool('check_policy', toolDefinitions.check_policy, async (args) => {
    const decision = await evaluatePolicy(args as any, orgId);
    return { content: [{ type: 'text', text: JSON.stringify(decision) }], structuredContent: { ...decision } };
  });

  server.registerTool('request_action', toolDefinitions.request_action, async (args) => {
    const decision = await evaluatePolicy(args as any, orgId);
    if (isDemo) {
      return { content: [{ type: 'text', text: JSON.stringify({ ...decision, demo: true }) }] };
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
    if (error) return { content: [{ type: 'text', text: `Error: ${error.message}` }] };
    await logAudit('action.created', 'action_request', row.id, args.agent_id, null, { ...args, decision }, orgId);
    return { content: [{ type: 'text', text: JSON.stringify({ ...row, decision }) }], structuredContent: { ...row, decision } };
  });

  server.registerTool('approve_action', toolDefinitions.approve_action, async ({ id }) => {
    let query = supabase.from('action_requests').select('*').eq('id', id);
    if (orgId) query = query.eq('organization_id', orgId);
    const { data: found, error: findErr } = await query.single();
    if (findErr || !found) return { content: [{ type: 'text', text: 'Action not found or not accessible' }] };

    const existing = await expireActionIfNeeded(found);
    if (existing.status === 'expired') return { content: [{ type: 'text', text: 'Error: Action has expired' }] };
    if (existing.status !== 'pending') return { content: [{ type: 'text', text: 'Error: Action is not pending' }] };

    const { data: row, error } = await supabase
      .from('action_requests')
      .update({ status: 'approved', decision_by: 'human:chat', decision_reason: 'Approved via chat', decided_at: new Date().toISOString() })
      .eq('id', id).eq('status', 'pending').select().single();
    if (error || !row) return { content: [{ type: 'text', text: 'Update failed' }] };
    await logAudit('action.decided', 'action_request', row.id, 'human:chat', 'human', { status: 'approved' }, orgId);
    return {
      content: [{ type: 'text', text: `APPROVED ${id}` }],
      structuredContent: {
        outcome: 'APPROVED' as const,
        id,
        status: 'approved' as const,
        decision_by: row.decision_by,
        decision_reason: row.decision_reason,
        decided_at: row.decided_at,
      },
    };
  });

  server.registerTool('reject_action', toolDefinitions.reject_action, async ({ id }) => {
    let query = supabase.from('action_requests').select('*').eq('id', id);
    if (orgId) query = query.eq('organization_id', orgId);
    const { data: found, error: findErr } = await query.single();
    if (findErr || !found) return { content: [{ type: 'text', text: 'Action not found or not accessible' }] };

    const existing = await expireActionIfNeeded(found);
    if (existing.status === 'expired') return { content: [{ type: 'text', text: 'Error: Action has expired' }] };
    if (existing.status !== 'pending') return { content: [{ type: 'text', text: 'Error: Action is not pending' }] };

    const { data: row, error } = await supabase
      .from('action_requests')
      .update({ status: 'rejected', decision_by: 'human:chat', decision_reason: 'Rejected via chat', decided_at: new Date().toISOString() })
      .eq('id', id).eq('status', 'pending').select().single();
    if (error || !row) return { content: [{ type: 'text', text: 'Update failed' }] };
    await logAudit('action.decided', 'action_request', row.id, 'human:chat', 'human', { status: 'rejected' }, orgId);
    return {
      content: [{ type: 'text', text: `REJECTED ${id}` }],
      structuredContent: {
        outcome: 'REJECTED' as const,
        id,
        status: 'rejected' as const,
        decision_by: row.decision_by,
        decision_reason: row.decision_reason,
        decided_at: row.decided_at,
      },
    };
  });

  server.registerTool('get_audit_trail', toolDefinitions.get_audit_trail, async ({ limit }) => {
    const effectiveLimit = limit ?? 20;
    let query = supabase.from('audit_log').select('*').order('created_at', { ascending: false }).limit(effectiveLimit);
    if (orgId) query = query.eq('organization_id', orgId);
    const { data, error } = await query;
    if (error) return { content: [{ type: 'text', text: `Error: ${error.message}` }] };
    if (!isDemo) {
      await logAudit('audit.read', 'audit_log', null, 'agent:mcp', null, {
        limit: effectiveLimit,
        rows: data?.length ?? 0,
      }, orgId);
    }
    return { content: [{ type: 'text', text: JSON.stringify(data) }], structuredContent: { entries: data ?? [], count: data?.length ?? 0 } };
  });

  server.registerTool('list_policies', toolDefinitions.list_policies, async () => {
    let q = supabase.from('policies').select('*').eq('is_active', true).order('priority', { ascending: true });
    if (orgId) q = q.or(`organization_id.is.null,organization_id.eq.${orgId}`);
    const { data, error } = await q;
    if (error) return { content: [{ type: 'text', text: `Error: ${error.message}` }] };
    return { content: [{ type: 'text', text: JSON.stringify(data) }], structuredContent: { policies: data ?? [], count: data?.length ?? 0 } };
  });

  server.registerTool('add_policy', toolDefinitions.add_policy, async (args) => {
    if (isDemo) return { content: [{ type: 'text', text: 'Demo key cannot create policies. Use a tenant key.' }] };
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
    }).select().single();
    if (error) return { content: [{ type: 'text', text: `Error: ${error.message}` }] };
    await logAudit('policy.created', 'policy', data.id, 'human:chat', 'human', { name: args.name }, orgId);
    return { content: [{ type: 'text', text: JSON.stringify(data) }], structuredContent: data };
  });

  server.registerTool('update_policy', toolDefinitions.update_policy, async (args) => {
    if (isDemo) return { content: [{ type: 'text', text: 'Demo key cannot update policies. Use a tenant key.' }] };
    const { id, ...changes } = args;
    let query = supabase.from('policies').update(changes).eq('id', id);
    if (orgId) query = query.eq('organization_id', orgId);
    const { data, error } = await query.select().single();
    if (error || !data) return { content: [{ type: 'text', text: 'Policy not found or not accessible' }] };
    await logAudit('policy.updated', 'policy', data.id, 'human:chat', 'human', changes, orgId);
    return { content: [{ type: 'text', text: JSON.stringify(data) }], structuredContent: data };
  });

  server.registerTool('delete_policy', toolDefinitions.delete_policy, async ({ id }) => {
    if (isDemo) return { content: [{ type: 'text', text: 'Demo key cannot delete policies. Use a tenant key.' }] };
    let query = supabase.from('policies').update({ is_active: false }).eq('id', id);
    if (orgId) query = query.eq('organization_id', orgId);
    const { data, error } = await query.select().single();
    if (error || !data) return { content: [{ type: 'text', text: 'Policy not found or not accessible' }] };
    await logAudit('policy.deleted', 'policy', data.id, 'human:chat', 'human', {}, orgId);
    return { content: [{ type: 'text', text: JSON.stringify({ deleted: data.id }) }], structuredContent: { deleted: data.id } };
  });

  server.registerTool('list_pending_actions', toolDefinitions.list_pending_actions, async ({ limit }) => {
    const effectiveLimit = limit ?? 50;
    let query = supabase
      .from('action_requests')
      .select('*')
      .eq('status', 'pending')
      .order('created_at', { ascending: true })
      .limit(effectiveLimit);
    if (orgId) query = query.eq('organization_id', orgId);
    const { data, error } = await query;
    if (error) return { content: [{ type: 'text', text: `Error: ${error.message}` }] };
    return { content: [{ type: 'text', text: JSON.stringify(data) }], structuredContent: { actions: data ?? [], count: data?.length ?? 0 } };
  });

  return server;
}

router.post('/', async (req: Request, res: Response) => {
  const server = buildServer(req);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on('close', () => { transport.close(); server.close(); });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

router.get('/', (_req, res) => res.status(405).json({ error: 'Method not allowed' }));
router.delete('/', (_req, res) => res.status(405).json({ error: 'Method not allowed' }));

export { router as mcpRouter };
