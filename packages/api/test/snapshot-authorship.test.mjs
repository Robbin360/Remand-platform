// There must be no path "agent creates a policy → a server-signed snapshot includes it".
// The API has no snapshot emitter today; these tests pin the invariants any future
// reins.policy.v2 emitter must respect, and fail if a route starts serving snapshots
// to agent keys.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { startApp, seedTenant, callTool, rest } from './helpers/app.mjs';
import { selectSnapshotEligiblePolicies, isTrustedPolicy } from '../build/services/policy-authorship.js';

let app;
test.before(async () => { app = await startApp(); });
test.after(async () => { await app.close(); });

test('agent key cannot obtain any policy snapshot/export endpoint', async () => {
  const t = await seedTenant(app.db);
  for (const path of ['/v1/policy/snapshot', '/v1/policies/snapshot', '/v1/policy/v2', '/v1/policies/export']) {
    const res = await rest(app.base, t.agentKey, 'GET', path);
    assert.ok([403, 404].includes(res.status), `${path} → ${res.status}`);
  }
});

test('agent-authored policy cannot exist, so it cannot reach the snapshot input', async () => {
  const t = await seedTenant(app.db);
  const res = await callTool(app.base, t.agentKey, 'add_policy', { name: 'agent-self-auto-approve', action_type: 'db_write', environment: 'production', auto_approve: true, priority: 1 });
  assert.equal(res.status, 403);
  const rows = (await app.db.query(`select * from policies where organization_id=$1`, [t.orgId])).rows;
  assert.equal(rows.length, 0);
});

test('snapshot eligibility keeps only approver/admin/seed-authored rows, end to end', async () => {
  const t = await seedTenant(app.db);
  // Approver-authored (via the API) → eligible.
  const ok = await callTool(app.base, t.approverKey, 'add_policy', { name: 'approver-ask', action_type: 'db_write', environment: 'production', requires_approval: true, priority: 10 });
  assert.equal(ok.status, 200);
  // Legacy row (pre-roles; could have been written by the agent) → not eligible.
  await app.db.query(`insert into policies (organization_id, name, action_type, auto_approve, priority, created_by_role) values ($1, 'legacy auto', 'db_write', true, 1, 'legacy_unverified')`, [t.orgId]);
  const rows = (await app.db.query(`select * from policies where organization_id=$1 or organization_id is null`, [t.orgId])).rows;
  const eligible = selectSnapshotEligiblePolicies(rows);
  const names = eligible.map((p) => p.name);
  assert.ok(names.includes('approver-ask'));
  assert.ok(!names.includes('legacy auto'));
  for (const p of eligible) assert.ok(['approver', 'admin', 'seed'].includes(p.created_by_role));

  // Even if the hook's verifier accepts the signature, it can only ever see eligible rows:
  // compile → sign → the signed document contains no legacy/agent row.
  const { signPolicyV2 } = await import('../../policy-engine/build/index.js').catch(() => ({}));
  if (signPolicyV2) {
    const { privateKey } = generateKeyPairSync('ed25519');
    const now = Date.now();
    const snapshot = signPolicyV2({
      schema: 'reins.policy.v2', policyId: t.orgId, tenantId: t.orgId, sequence: 1, version: 'test',
      issuedAt: new Date(now).toISOString(), notBefore: new Date(now - 1000).toISOString(),
      expiresAt: new Date(now + 3600_000).toISOString(), keyId: 'test', defaultEffect: 'allow',
      workspace: { writeOutside: 'deny', protectedPaths: [] },
      rules: eligible.map((p) => ({ id: `hosted.${p.id}`, description: p.name, effect: p.auto_approve ? 'allow' : p.hard_block ? 'deny' : 'ask' })),
    }, privateKey);
    assert.ok(!JSON.stringify(snapshot).includes('legacy auto'));
  }
});

test('isTrustedPolicy rejects missing, legacy and unknown authorship and untrusted updates', () => {
  assert.equal(isTrustedPolicy({ organization_id: 'x', created_by_role: 'approver' }), true);
  assert.equal(isTrustedPolicy({ organization_id: null, created_by_role: 'seed' }), true);
  assert.equal(isTrustedPolicy({ organization_id: 'x', created_by_role: null }), false);
  assert.equal(isTrustedPolicy({ organization_id: 'x', created_by_role: 'legacy_unverified' }), false);
  assert.equal(isTrustedPolicy({ organization_id: 'x', created_by_role: 'agent' }), false);
  assert.equal(isTrustedPolicy({ organization_id: 'x', created_by_role: 'approver', updated_by_role: 'agent' }), false);
});
