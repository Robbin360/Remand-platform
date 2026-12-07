import type { Caller } from '../lib/auth.js';

/**
 * Policy authorship.
 *
 * Every tenant policy records who authored it (created_by_role / created_by_key_id) and
 * who last changed it (updated_by_role / updated_by_key_id). The database refuses a tenant
 * policy without authorship and refuses the value 'agent' (migration 002).
 *
 * Only approver/admin/seed-authored policies are TRUSTED. This is the single gate any
 * signed-policy emitter (reins.policy.v2 for the local hook) must use: a snapshot signed
 * by the server must never contain a rule whose authorship is not a verified approver,
 * because the signature only proves "the server said so", not "a human decided so".
 */
export type PolicyAuthorRole = 'approver' | 'admin' | 'seed' | 'legacy_unverified';

const TRUSTED_CREATORS = new Set<PolicyAuthorRole>(['approver', 'admin', 'seed']);
const TRUSTED_UPDATERS = new Set(['approver', 'admin']);

export function authorshipForInsert(caller: Caller, actor: string) {
  if (caller.role !== 'approver' && caller.role !== 'admin') {
    throw new Error('policy writes require an approver or admin caller');
  }
  return { created_by_role: caller.role, created_by_key_id: caller.keyId, created_by: actor };
}

export function authorshipForUpdate(caller: Caller, actor: string) {
  if (caller.role !== 'approver' && caller.role !== 'admin') {
    throw new Error('policy writes require an approver or admin caller');
  }
  return { updated_by_role: caller.role, updated_by_key_id: caller.keyId, updated_by: actor };
}

export interface AuthoredPolicy {
  organization_id: string | null;
  created_by_role?: string | null;
  updated_by_role?: string | null;
  is_active?: boolean;
}

/** True when the row's whole authorship chain is a verified approver/admin (or schema seed). */
export function isTrustedPolicy(policy: AuthoredPolicy): boolean {
  const created = policy.created_by_role as PolicyAuthorRole | null | undefined;
  if (!created || !TRUSTED_CREATORS.has(created)) return false;
  if (policy.updated_by_role != null && !TRUSTED_UPDATERS.has(policy.updated_by_role)) return false;
  return true;
}

/**
 * The only input a signed snapshot emitter may compile. Untrusted rows (legacy, missing
 * authorship, anything the agent could have written) are dropped.
 */
export function selectSnapshotEligiblePolicies<T extends AuthoredPolicy>(policies: T[]): T[] {
  return policies.filter((p) => p.is_active !== false && isTrustedPolicy(p));
}
