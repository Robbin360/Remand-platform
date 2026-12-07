import { createHash } from 'node:crypto';

export const ADMIN_KEY = 'admin_TEST_key';
export const DEMO_KEY = 'reins_demo_public_2026';
const sha = (k) => createHash('sha256').update(k).digest('hex');

export async function startApp() {
  process.env.REINS_API_KEY = ADMIN_KEY;
  process.env.REINS_DEMO_KEY = DEMO_KEY;
  const { createApp } = await import('../../build/app.js');
  const server = createApp().listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return { base, db: globalThis.__REINS_DB__, close: () => new Promise((r) => server.close(r)) };
}

let seq = 0;
/** Create a tenant with one agent key and one approver key (role-scoped, migration 002). */
export async function seedTenant(db, { legacyOnly = false } = {}) {
  const n = ++seq;
  const agentKey = `reins_live_agent_${n}_${Math.random().toString(36).slice(2)}`;
  const approverKey = `reins_appr_${n}_${Math.random().toString(36).slice(2)}`;
  const org = (await db.query(
    `insert into organizations (name, slug, api_key_hash) values ($1, $2, $3) returning id`,
    [`Tenant ${n}`, `tenant-${n}-${Date.now()}`, sha(agentKey)],
  )).rows[0];
  let approverKeyId = null;
  if (!legacyOnly) {
    await db.query(`insert into api_keys (organization_id, key_hash, role) values ($1, $2, 'agent')`, [org.id, sha(agentKey)]);
    approverKeyId = (await db.query(
      `insert into api_keys (organization_id, key_hash, role) values ($1, $2, 'approver') returning id`,
      [org.id, sha(approverKey)],
    )).rows[0].id;
  }
  return { orgId: org.id, agentKey, approverKey: legacyOnly ? null : approverKey, approverKeyId };
}

let rpc = 0;
export async function mcp(base, key, method, params) {
  const res = await fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: ++rpc, method, params }),
  });
  const text = await res.text();
  const data = text.split('\n').find((l) => l.startsWith('data:'));
  let body;
  try { body = JSON.parse(data ? data.slice(5) : text); } catch { body = { raw: text }; }
  return { status: res.status, body };
}

export const callTool = (base, key, name, args = {}) => mcp(base, key, 'tools/call', { name, arguments: args });

export async function rest(base, key, method, path, payload) {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: payload ? JSON.stringify(payload) : undefined,
  });
  const text = await res.text();
  let body; try { body = JSON.parse(text); } catch { body = text; }
  return { status: res.status, body };
}

export const DESTRUCTIVE = {
  agent_id: 'agent-ci', action_type: 'db_write', target_resource: 'prod-users-db',
  sensitivity_level: 'confidential', environment: 'production', reason: 'DROP TABLE users;',
};
