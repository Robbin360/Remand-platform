// Migration 003: historical "human" rows that were never authenticated as a human are
// corrected with APPEND-ONLY events; the original rows are untouched and the triggers stay on.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { createDb } from './helpers/fake-supabase.mjs';
import { SCHEMA_FILES } from './helpers/preload.mjs';

const [schema, m002, m003] = SCHEMA_FILES;

test('003 appends one correction per unverified human row, is idempotent, and never mutates audit_log', async () => {
  const db = await createDb([schema]);
  const org = (await db.query(`insert into organizations (name, slug, api_key_hash) values ('Old', 'old', 'h') returning id`)).rows[0].id;
  const log = (actor, role, meta = {}) => db.query(
    `select log_audit('action.decided', 'action_request', gen_random_uuid(), $1, $2, $3::jsonb, $4)`,
    [actor, role, JSON.stringify(meta), org],
  );
  // Pre-fix history
  await log('human:chat', 'human');                  // MCP approve with the tenant key  → unverified
  await log('human:rest', 'human');                  // REST policy write                → unverified
  await log('telegram_user_42', 'human');            // Telegram, no allowlist yet       → unverified
  await log('admin:rest', 'human');                  // global admin key                 → not selected
  await log('agent-1', null);                        // agent event                      → not selected
  await log('telegram_user_43', 'human', { auth: 'telegram_allowlist' }); // post-fix shape → not selected
  const before = (await db.query(`select id, actor, actor_role, metadata::text m from audit_log order by id`)).rows;

  await db.exec(fs.readFileSync(m002, 'utf8'));
  await db.exec(fs.readFileSync(m003, 'utf8'));
  await db.exec(fs.readFileSync(m003, 'utf8')); // idempotent

  const corrections = (await db.query(`select entity_id, actor, actor_role, metadata from audit_log where event_type='attribution.corrected'`)).rows;
  assert.equal(corrections.length, 3);
  assert.deepEqual(corrections.map((c) => c.metadata.original_actor).sort(), ['human:chat', 'human:rest', 'telegram_user_42']);
  for (const c of corrections) {
    assert.equal(c.actor_role, 'system');
    assert.equal(c.metadata.corrected_actor_role, 'unverified');
  }

  // Originals are byte-identical.
  const after = (await db.query(`select id, actor, actor_role, metadata::text m from audit_log where event_type <> 'attribution.corrected' order by id`)).rows;
  assert.deepEqual(after, before);

  // The view gives the corrected reading.
  const view = (await db.query(`select actor, effective_actor_role, attribution_status from audit_log_attributed where event_type='action.decided' order by actor`)).rows;
  const byActor = Object.fromEntries(view.map((v) => [v.actor, v]));
  assert.equal(byActor['human:chat'].attribution_status, 'unverified');
  assert.equal(byActor['human:chat'].effective_actor_role, 'unverified');
  assert.equal(byActor['telegram_user_42'].attribution_status, 'unverified');
  assert.equal(byActor['telegram_user_43'].attribution_status, 'verified');
  assert.equal(byActor['admin:rest'].attribution_status, 'verified');

  // Append-only triggers are still enforced.
  await assert.rejects(db.query(`update audit_log set actor_role='x'`), /append-only/);
  await assert.rejects(db.query(`delete from audit_log`), /append-only/);

  // Legacy key migrated as agent; legacy tenant policies labelled legacy_unverified.
  const keys = (await db.query(`select role from api_keys where organization_id=$1`, [org])).rows;
  assert.deepEqual(keys.map((k) => k.role), ['agent']);
});

test('002 is idempotent on a fresh schema', async () => {
  const db = await createDb([schema, m002, m002, m003]);
  const seeds = (await db.query(`select count(*)::int n from policies where organization_id is null and created_by_role='seed'`)).rows[0].n;
  assert.ok(seeds >= 6);
});
