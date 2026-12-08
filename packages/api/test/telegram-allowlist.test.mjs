// Telegram approvals stay the out-of-band human path, but only for allowlisted user_ids.
import assert from 'node:assert/strict';
import test from 'node:test';
import { startApp, seedTenant, callTool, DESTRUCTIVE } from './helpers/app.mjs';

const SECRET = 'tg_webhook_secret_TEST';
const CHAT_ID = '-100777';
let app;

test.before(async () => {
  process.env.TELEGRAM_WEBHOOK_SECRET = SECRET;
  delete process.env.TELEGRAM_BOT_TOKEN; // no outbound calls to Telegram in CI
  app = await startApp();
});
test.after(async () => { await app.close(); });

async function press(actionId, fromId, action = 'approve') {
  const res = await fetch(`${app.base}/webhook/telegram`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-telegram-bot-api-secret-token': SECRET },
    body: JSON.stringify({
      update_id: Date.now(),
      callback_query: { id: `cb-${Math.random()}`, from: { id: fromId }, data: `${action}:${actionId}`, message: { message_id: 1, chat: { id: Number(CHAT_ID) } } },
    }),
  });
  assert.equal(res.status, 200);
  // The webhook answers Telegram first and processes afterwards.
  for (let i = 0; i < 50; i += 1) {
    const rows = (await app.db.query(`select status from action_requests where id=$1`, [actionId])).rows;
    const audits = (await app.db.query(`select count(*)::int n from audit_log where entity_id=$1 and event_type in ('action.decided','approval.rejected')`, [actionId])).rows[0].n;
    if (audits > 0) return rows[0].status;
    await new Promise((r) => setTimeout(r, 20));
  }
  return (await app.db.query(`select status from action_requests where id=$1`, [actionId])).rows[0].status;
}

async function tenantWithChat() {
  const t = await seedTenant(app.db);
  await app.db.query(`update organizations set telegram_chat_id = $1 where id = $2`, [CHAT_ID, t.orgId]);
  return t;
}

test('Telegram user_id outside the allowlist is rejected and the action stays pending', async () => {
  const t = await tenantWithChat();
  await app.db.query(`insert into telegram_approvers (organization_id, telegram_user_id) values ($1, 111)`, [t.orgId]);
  const pending = (await callTool(app.base, t.agentKey, 'request_action', DESTRUCTIVE)).body.result.structuredContent;
  const status = await press(pending.id, 999);
  assert.equal(status, 'pending');
  const audit = (await app.db.query(`select actor, actor_role, metadata from audit_log where entity_id=$1 and event_type='approval.rejected'`, [pending.id])).rows[0];
  assert.equal(audit.metadata.reason, 'not_allowlisted');
  assert.equal(audit.actor_role, 'unverified');
  await app.db.query(`update organizations set telegram_chat_id = null where id = $1`, [t.orgId]);
});

test('revoked Telegram approver is rejected', async () => {
  const t = await tenantWithChat();
  await app.db.query(`insert into telegram_approvers (organization_id, telegram_user_id, revoked_at) values ($1, 222, now())`, [t.orgId]);
  const pending = (await callTool(app.base, t.agentKey, 'request_action', DESTRUCTIVE)).body.result.structuredContent;
  assert.equal(await press(pending.id, 222), 'pending');
  await app.db.query(`update organizations set telegram_chat_id = null where id = $1`, [t.orgId]);
});

test('allowlisted Telegram user approves; recorded as human with auth=telegram_allowlist', async () => {
  const t = await tenantWithChat();
  await app.db.query(`insert into telegram_approvers (organization_id, telegram_user_id) values ($1, 333)`, [t.orgId]);
  const pending = (await callTool(app.base, t.agentKey, 'request_action', DESTRUCTIVE)).body.result.structuredContent;
  assert.equal(await press(pending.id, 333), 'approved');
  const audit = (await app.db.query(`select actor, actor_role, metadata from audit_log where entity_id=$1 and event_type='action.decided'`, [pending.id])).rows[0];
  assert.equal(audit.actor, 'telegram_user_333');
  assert.equal(audit.actor_role, 'human');
  assert.equal(audit.metadata.auth, 'telegram_allowlist');
  const view = (await app.db.query(`select attribution_status from audit_log_attributed where entity_id=$1 and event_type='action.decided'`, [pending.id])).rows[0];
  assert.equal(view.attribution_status, 'verified');
  await app.db.query(`update organizations set telegram_chat_id = null where id = $1`, [t.orgId]);
});

async function withTelegramStub(fn, { failRemove = false } = {}) {
  const originalFetch = globalThis.fetch;
  const telegramCalls = [];
  globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.url ?? String(input);
    if (url.includes('api.telegram.org/bot')) {
      const parsedBody = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
      telegramCalls.push({ url, method: init?.method ?? 'GET', body: parsedBody });
      if (failRemove && url.includes('editMessageReplyMarkup')) throw new Error('Telegram editMessageReplyMarkup unavailable');
      return new Response(JSON.stringify({ ok: true, result: true }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    return originalFetch(input, init);
  };

  process.env.TELEGRAM_BOT_TOKEN = 'test_bot_token';
  try {
    return await fn(telegramCalls);
  } finally {
    delete process.env.TELEGRAM_BOT_TOKEN;
    globalThis.fetch = originalFetch;
  }
}

test('allowlisted approval calls editMessageReplyMarkup with reply_markup=null', async () => {
  const t = await tenantWithChat();
  await app.db.query(`insert into telegram_approvers (organization_id, telegram_user_id) values ($1, 444)`, [t.orgId]);
  const pending = (await callTool(app.base, t.agentKey, 'request_action', DESTRUCTIVE)).body.result.structuredContent;
  const removeCall = await withTelegramStub(async (telegramCalls) => {
    const status = await press(pending.id, 444, 'approve');
    assert.equal(status, 'approved');
    const call = telegramCalls.find((item) => item.url.includes('editMessageReplyMarkup'));
    assert.ok(call, 'editMessageReplyMarkup must be called after approval');
    assert.ok(call.url.endsWith('/bottest_bot_token/editMessageReplyMarkup'), call.url);
    assert.equal(call.method, 'POST');
    assert.deepEqual(call.body, { chat_id: Number(CHAT_ID), message_id: 1, reply_markup: null });
    return call;
  });
  assert.ok(removeCall);
  await app.db.query(`update organizations set telegram_chat_id = null where id = $1`, [t.orgId]);
});

test('allowlisted rejection calls editMessageReplyMarkup with reply_markup=null', async () => {
  const t = await tenantWithChat();
  await app.db.query(`insert into telegram_approvers (organization_id, telegram_user_id) values ($1, 555)`, [t.orgId]);
  const pending = (await callTool(app.base, t.agentKey, 'request_action', DESTRUCTIVE)).body.result.structuredContent;
  await withTelegramStub(async (telegramCalls) => {
    const status = await press(pending.id, 555, 'reject');
    assert.equal(status, 'rejected');
    const call = telegramCalls.find((item) => item.url.includes('editMessageReplyMarkup'));
    assert.ok(call, 'editMessageReplyMarkup must be called after rejection');
    assert.deepEqual(call.body, { chat_id: Number(CHAT_ID), message_id: 1, reply_markup: null });
  });
  await app.db.query(`update organizations set telegram_chat_id = null where id = $1`, [t.orgId]);
});

test('editMessageReplyMarkup failure does not break an already persisted approval', async () => {
  const t = await tenantWithChat();
  await app.db.query(`insert into telegram_approvers (organization_id, telegram_user_id) values ($1, 666)`, [t.orgId]);
  const pending = (await callTool(app.base, t.agentKey, 'request_action', DESTRUCTIVE)).body.result.structuredContent;
  await withTelegramStub(async (telegramCalls) => {
    const status = await press(pending.id, 666, 'approve');
    assert.equal(status, 'approved');
    assert.ok(telegramCalls.some((item) => item.url.includes('editMessageReplyMarkup')));
  }, { failRemove: true });
  const audit = (await app.db.query(`select actor, actor_role, metadata from audit_log where entity_id=$1 and event_type='action.decided'`, [pending.id])).rows[0];
  assert.equal(audit.actor, 'telegram_user_666');
  assert.equal(audit.actor_role, 'human');
  assert.equal(audit.metadata.auth, 'telegram_allowlist');
  await app.db.query(`update organizations set telegram_chat_id = null where id = $1`, [t.orgId]);
});
