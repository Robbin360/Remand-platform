import type { Request } from 'express';
import { supabase } from './supabase.js';
import { hashKey } from './keys.js';

/**
 * Caller roles.
 *  - admin:    global REINS_API_KEY (operator). Full access, no tenant scope.
 *  - approver: tenant key with role='approver'. Approvals and policy management.
 *  - agent:    tenant key with role='agent' (and every legacy single tenant key).
 *              check_policy, request_action, get_audit_trail only.
 *  - demo:     public dry-run key. Same tool surface as agent, never persists.
 */
export type CallerRole = 'admin' | 'approver' | 'agent' | 'demo';

export interface Caller {
  role: CallerRole;
  orgId: string | null;
  keyId: string | null;
}

/** MCP tools that only an approver (or admin) may call. Agent and demo keys get 403. */
export const APPROVER_TOOLS = new Set([
  'approve_action',
  'reject_action',
  'add_policy',
  'list_policies',
  'update_policy',
  'delete_policy',
  'list_pending_actions',
]);

/** Tools any authenticated caller may use. */
export const AGENT_TOOLS = new Set(['check_policy', 'request_action', 'get_audit_trail']);

export const APPROVER_REQUIRED_MESSAGE = 'Requires an approver key; agent keys receive 403.';

export function callerOf(req: Request): Caller {
  const r = req as any;
  return { role: r.role ?? 'agent', orgId: r.orgId ?? null, keyId: r.keyId ?? null };
}

export function canApprove(caller: Caller): boolean {
  return caller.role === 'approver' || caller.role === 'admin';
}

/** Actor string recorded in audit_log for a credential-authenticated decision. */
export function actorFor(caller: Caller, channel: 'mcp' | 'rest'): { actor: string; actorRole: string } {
  if (caller.role === 'admin') return { actor: `admin:${channel}`, actorRole: 'admin' };
  if (caller.role === 'approver') return { actor: `approver_key:${caller.keyId}`, actorRole: 'approver' };
  // Never reached for approver-only operations; recorded honestly if it ever is.
  return { actor: `agent_key:${caller.keyId ?? 'legacy'}`, actorRole: 'agent' };
}

/**
 * Resolve a tenant bearer token to an org + role.
 * Role-scoped keys live in api_keys. A legacy organizations.api_key_hash that was not
 * migrated still authenticates, but ONLY as an agent (least privilege).
 */
export async function resolveTenantKey(token: string): Promise<Caller | null> {
  const keyHash = hashKey(token);
  const { data: key } = await supabase
    .from('api_keys')
    .select('id, organization_id, role, revoked_at')
    .eq('key_hash', keyHash)
    .maybeSingle();
  if (key) {
    // A key known to api_keys is governed only by api_keys: revoked means revoked,
    // even if the same hash is still on organizations.api_key_hash.
    if (key.revoked_at) return null;
    const { data: org } = await supabase
      .from('organizations')
      .select('id')
      .eq('id', key.organization_id)
      .is('deleted_at', null)
      .maybeSingle();
    if (!org) return null;
    const role: CallerRole = key.role === 'approver' ? 'approver' : 'agent';
    return { role, orgId: org.id, keyId: key.id };
  }
  const { data: legacy } = await supabase
    .from('organizations')
    .select('id')
    .eq('api_key_hash', keyHash)
    .is('deleted_at', null)
    .maybeSingle();
  if (legacy) return { role: 'agent', orgId: legacy.id, keyId: null };
  return null;
}
