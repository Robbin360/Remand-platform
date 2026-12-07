// Every tool call returns either structuredContent that matches its outputSchema, or isError.
// Regression for "Output validation error: ... has an output schema but no structured content
// was provided" on the demo and error branches (live demo broken on 2026-12-06).
import assert from 'node:assert/strict';
import test from 'node:test';
import { startApp, seedTenant, callTool, DEMO_KEY, DESTRUCTIVE } from './helpers/app.mjs';

const MISSING = '3f1c6a52-6b7e-4c1d-9a7e-2b9d8f6e5a41';
let app;
test.before(async () => { app = await startApp(); });
test.after(async () => { await app.close(); });

function assertNoValidationError(res, label) {
  assert.equal(res.status, 200, `${label}: HTTP ${res.status}`);
  const text = JSON.stringify(res.body);
  assert.doesNotMatch(text, /Output validation error/, label);
  const result = res.body.result;
  assert.ok(result, `${label}: has result`);
  assert.ok(result.isError === true || result.structuredContent, `${label}: structuredContent or isError`);
}

test('demo request_action is a valid dry-run result (no row, no validation error)', async () => {
  const res = await callTool(app.base, DEMO_KEY, 'request_action', DESTRUCTIVE);
  assertNoValidationError(res, 'demo request_action');
  assert.equal(res.body.result.structuredContent.dry_run, true);
  assert.equal(res.body.result.structuredContent.decision.status, 'pending');
  assert.equal(res.body.result.structuredContent.id, undefined);
});

test('approver error branches return isError instead of failing output validation', async () => {
  const t = await seedTenant(app.db);
  for (const [name, args] of [
    ['approve_action', { id: MISSING }],
    ['reject_action', { id: MISSING }],
    ['update_policy', { id: MISSING, priority: 3 }],
    ['delete_policy', { id: MISSING }],
  ]) {
    const res = await callTool(app.base, t.approverKey, name, args);
    assertNoValidationError(res, name);
    assert.equal(res.body.result.isError, true, name);
  }
  // Already-decided action
  const pending = (await callTool(app.base, t.agentKey, 'request_action', DESTRUCTIVE)).body.result.structuredContent;
  await callTool(app.base, t.approverKey, 'approve_action', { id: pending.id });
  const twice = await callTool(app.base, t.approverKey, 'approve_action', { id: pending.id });
  assertNoValidationError(twice, 'approve twice');
  assert.match(twice.body.result.content[0].text, /not pending/);
});

test('success branches validate for agent and approver tools', async () => {
  const t = await seedTenant(app.db);
  for (const [key, name, args] of [
    [t.agentKey, 'check_policy', DESTRUCTIVE],
    [t.agentKey, 'request_action', DESTRUCTIVE],
    [t.agentKey, 'get_audit_trail', { limit: 5 }],
    [t.approverKey, 'list_policies', {}],
    [t.approverKey, 'list_pending_actions', { limit: 5 }],
    [t.approverKey, 'add_policy', { name: 'p', action_type: 'db_read', priority: 9 }],
  ]) {
    const res = await callTool(app.base, key, name, args);
    assertNoValidationError(res, name);
    assert.notEqual(res.body.result.isError, true, `${name}: ${JSON.stringify(res.body.result.content)}`);
  }
});
