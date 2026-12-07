// Role-based authorization on the hosted /mcp surface and REST.
// Regression for the agent-role-escalation finding: an agent key must not be able to
// approve, reject, enumerate the approval queue, or read/write policies.
import assert from 'node:assert/strict';
import test from 'node:test';
import { startApp, seedTenant, mcp, callTool, rest, DESTRUCTIVE, DEMO_KEY } from './helpers/app.mjs';

const APPROVER_TOOLS = ['approve_action', 'reject_action', 'add_policy', 'list_policies', 'update_policy', 'delete_policy', 'list_pending_actions'];
const AGENT_TOOLS = ['check_policy', 'request_action', 'get_audit_trail'];
const SOME_UUID = '3f1c6a52-6b7e-4c1d-9a7e-2b9d8f6e5a41';

const argsFor = {
  approve_action: { id: SOME_UUID },
  reject_action: { id: SOME_UUID },
  add_policy: { name: 'agent-self-auto-approve', action_type: 'db_write', environment: 'production', auto_approve: true, priority: 1 },
  list_policies: {},
  update_policy: { id: SOME_UUID, priority: 1 },
  delete_policy: { id: SOME_UUID },
  list_pending_actions: { limit: 10 },
};

let app;
test.before(async () => { app = await startApp(); });
test.after(async () => { await app.close(); });

test('tools/list keeps all ten tools for an agent key, and the seven approver tools say so', async () => {
  const t = await seedTenant(app.db);
  const res = await mcp(app.base, t.agentKey, 'tools/list', {});
  assert.equal(res.status, 200);
  const tools = res.body.result.tools;
  assert.equal(tools.length, 10);
  for (const name of APPROVER_TOOLS) {
    const tool = tools.find((x) => x.name === name);
    assert.ok(tool, `${name} listed`);
    assert.match(tool.description, /Requires an approver key; agent keys receive 403\./, `${name} description`);
  }
  for (const name of AGENT_TOOLS) {
    assert.doesNotMatch(tools.find((x) => x.name === name).description, /agent keys receive 403/);
  }
});

for (const name of APPROVER_TOOLS) {
  test(`${name} with an agent key → HTTP 403, nothing changes`, async () => {
    const t = await seedTenant(app.db);
    const before = (await app.db.query(`select count(*)::int as n from policies`)).rows[0].n;
    const res = await callTool(app.base, t.agentKey, name, argsFor[name]);
    assert.equal(res.status, 403, JSON.stringify(res.body));
    assert.equal(res.body.error.code, -32003);
    assert.equal(res.body.error.data.status, 403);
    assert.equal(res.body.error.data.requiredRole, 'approver');
    assert.match(res.body.error.message, /agent keys receive 403/);
    const after = (await app.db.query(`select count(*)::int as n from policies`)).rows[0].n;
    assert.equal(after, before);
  });

  test(`${name} with a legacy (unmigrated) tenant key is treated as agent → 403`, async () => {
    const t = await seedTenant(app.db, { legacyOnly: true });
    const res = await callTool(app.base, t.agentKey, name, argsFor[name]);
    assert.equal(res.status, 403);
  });

  test(`${name} with the public demo key → 403`, async () => {
    const res = await callTool(app.base, DEMO_KEY, name, argsFor[name]);
    assert.equal(res.status, 403);
  });
}

test('a JSON-RPC batch that smuggles an approver tool is refused as a whole', async () => {
  const t = await seedTenant(app.db);
  const res = await fetch(`${app.base}/mcp`, {
    method: 'POST',
    headers: { authorization: `Bearer ${t.agentKey}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify([
      { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'check_policy', arguments: DESTRUCTIVE } },
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'add_policy', arguments: argsFor.add_policy } },
    ]),
  });
  assert.equal(res.status, 403);
});

test('agent keeps check_policy, request_action and get_audit_trail', async () => {
  const t = await seedTenant(app.db);
  const check = await callTool(app.base, t.agentKey, 'check_policy', DESTRUCTIVE);
  assert.equal(check.status, 200);
  assert.equal(check.body.result.structuredContent.status, 'pending');
  const req = await callTool(app.base, t.agentKey, 'request_action', DESTRUCTIVE);
  assert.equal(req.status, 200);
  assert.equal(req.body.result.structuredContent.status, 'pending');
  const audit = await callTool(app.base, t.agentKey, 'get_audit_trail', { limit: 5 });
  assert.equal(audit.status, 200);
  assert.ok(audit.body.result.structuredContent.count >= 1);
});

test('end-to-end: agent cannot escalate; approver can approve and author policies with attribution', async () => {
  const t = await seedTenant(app.db);
  const pending = (await callTool(app.base, t.agentKey, 'request_action', DESTRUCTIVE)).body.result.structuredContent;
  assert.equal(pending.status, 'pending');

  // Agent: self-approve and self-authored auto_approve both refused.
  assert.equal((await callTool(app.base, t.agentKey, 'approve_action', { id: pending.id })).status, 403);
  assert.equal((await callTool(app.base, t.agentKey, 'add_policy', argsFor.add_policy)).status, 403);
  const again = (await callTool(app.base, t.agentKey, 'check_policy', DESTRUCTIVE)).body.result.structuredContent;
  assert.equal(again.status, 'pending', 'destructive action must still need a human');

  // Approver: allowed, and recorded as approver (not as "human").
  const approved = await callTool(app.base, t.approverKey, 'approve_action', { id: pending.id });
  assert.equal(approved.status, 200);
  assert.equal(approved.body.result.structuredContent.outcome, 'APPROVED');
  assert.equal(approved.body.result.structuredContent.decision_by, `approver_key:${t.approverKeyId}`);
  const decided = (await app.db.query(
    `select actor, actor_role, metadata from audit_log where event_type='action.decided' and entity_id=$1`, [pending.id],
  )).rows[0];
  assert.equal(decided.actor, `approver_key:${t.approverKeyId}`);
  assert.equal(decided.actor_role, 'approver');
  assert.equal(decided.metadata.auth, 'approver_key');

  const created = await callTool(app.base, t.approverKey, 'add_policy', { name: 'approver-rule', action_type: 'db_read', environment: 'staging', auto_approve: true, priority: 50 });
  assert.equal(created.status, 200);
  const row = (await app.db.query(`select created_by_role, created_by_key_id from policies where id=$1`, [created.body.result.structuredContent.id])).rows[0];
  assert.equal(row.created_by_role, 'approver');
  assert.equal(row.created_by_key_id, t.approverKeyId);

  const listed = await callTool(app.base, t.approverKey, 'list_pending_actions', { limit: 10 });
  assert.equal(listed.status, 200);
  const policies = await callTool(app.base, t.approverKey, 'list_policies', {});
  assert.equal(policies.status, 200);
  const del = await callTool(app.base, t.approverKey, 'delete_policy', { id: created.body.result.structuredContent.id });
  assert.equal(del.status, 200);
});

test('approver key of tenant A cannot touch tenant B', async () => {
  const a = await seedTenant(app.db);
  const b = await seedTenant(app.db);
  const pendingB = (await callTool(app.base, b.agentKey, 'request_action', DESTRUCTIVE)).body.result.structuredContent;
  const res = await callTool(app.base, a.approverKey, 'approve_action', { id: pendingB.id });
  assert.equal(res.status, 200);
  assert.equal(res.body.result.isError, true);
  assert.match(res.body.result.content[0].text, /not found/i);
});

test('revoked approver key is rejected (401)', async () => {
  const t = await seedTenant(app.db);
  await app.db.query(`update api_keys set revoked_at = now() where id = $1`, [t.approverKeyId]);
  const res = await callTool(app.base, t.approverKey, 'list_policies', {});
  assert.equal(res.status, 401);
});

test('REST policy management: agent key → 403, approver key → 201 with authorship', async () => {
  const t = await seedTenant(app.db);
  const body = { name: 'rest-auto', action_type: 'db_write', environment: 'production', auto_approve: true, priority: 1 };
  assert.equal((await rest(app.base, t.agentKey, 'POST', '/v1/policies', body)).status, 403);
  assert.equal((await rest(app.base, t.agentKey, 'GET', '/v1/policies')).status, 403);
  assert.equal((await rest(app.base, t.agentKey, 'PUT', `/v1/policies/${SOME_UUID}`, { priority: 1 })).status, 403);
  assert.equal((await rest(app.base, t.agentKey, 'DELETE', `/v1/policies/${SOME_UUID}`)).status, 403);
  const ok = await rest(app.base, t.approverKey, 'POST', '/v1/policies', body);
  assert.equal(ok.status, 201);
  assert.equal(ok.body.created_by_role, 'approver');
});

test('agent key cannot add itself to the Telegram approver allowlist', async () => {
  const t = await seedTenant(app.db);
  const res = await rest(app.base, t.agentKey, 'POST', `/v1/orgs/${t.orgId}/telegram-approvers`, { telegram_user_id: 4242 });
  assert.equal(res.status, 403);
  const ok = await rest(app.base, t.approverKey, 'POST', `/v1/orgs/${t.orgId}/telegram-approvers`, { telegram_user_id: 4242 });
  assert.equal(ok.status, 201);
});

test('legacy tenant auto_approve rows (pre-roles, possibly agent-authored) cannot auto-approve', async () => {
  const t = await seedTenant(app.db);
  // Simulates a row an agent created before the fix; migration 002 labels it legacy_unverified.
  await app.db.query(
    `insert into policies (organization_id, name, action_type, environment, auto_approve, priority, created_by_role)
     values ($1, 'legacy agent rule', 'db_write', 'production', true, 1, 'legacy_unverified')`, [t.orgId],
  );
  const res = await callTool(app.base, t.agentKey, 'check_policy', DESTRUCTIVE);
  assert.equal(res.body.result.structuredContent.status, 'pending');
});

test('database refuses a tenant policy without authorship or with an agent author', async () => {
  const t = await seedTenant(app.db);
  await assert.rejects(app.db.query(`insert into policies (organization_id, name, auto_approve) values ($1, 'x', true)`, [t.orgId]), /policies_tenant_authorship_check/);
  await assert.rejects(app.db.query(`insert into policies (organization_id, name, auto_approve, created_by_role) values ($1, 'x', true, 'agent')`, [t.orgId]), /policies_created_by_role_check/);
});
