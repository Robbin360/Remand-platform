// The Telegram message is the human's only view of what they approve: agent-controlled
// fields must not be able to restyle it, and MCP-created pending actions must be sent.
import assert from 'node:assert/strict';
import test from 'node:test';
import { md } from '../build/services/notify.js';
import { startApp, seedTenant, callTool, DESTRUCTIVE } from './helpers/app.mjs';

test('md() escapes Telegram legacy-Markdown control characters', () => {
  assert.equal(md('prod_users*[x]`y`'), 'prod\\_users\\*\\[x]\\`y\\`');
  assert.equal(md(null), '');
});

test('pending request_action over MCP goes through the Telegram notifier', async () => {
  delete process.env.TELEGRAM_BOT_TOKEN;
  const app = await startApp();
  try {
    const t = await seedTenant(app.db);
    const pending = (await callTool(app.base, t.agentKey, 'request_action', DESTRUCTIVE)).body.result.structuredContent;
    const row = (await app.db.query(`select metadata from audit_log where event_type='action.created' and entity_id=$1`, [pending.id])).rows[0];
    // No chat configured in CI → 'unconfigured' proves the notifier ran for the MCP path.
    assert.equal(row.metadata.notification, 'unconfigured');
  } finally {
    await app.close();
  }
});
