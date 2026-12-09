import assert from 'node:assert/strict';
import test from 'node:test';
import { createDb } from './helpers/fake-supabase.mjs';
import { SCHEMA_FILES } from './helpers/preload.mjs';

test('fresh self-host schema chain ends with all 11 tables RLS-enabled', async (t) => {
  const db = await createDb(SCHEMA_FILES);
  t.after(() => db.close?.());
  const expected = [
    'action_requests',
    'policies',
    'organizations',
    'audit_log',
    'agents',
    'audit_trail',
    'budget_usage',
    'purchase_requests',
    'api_keys',
    'telegram_approvers',
    'hook_installations',
  ];
  const result = await db.query(
    `select c.relname as name, c.relrowsecurity as rls
     from pg_class c
     join pg_namespace n on n.oid = c.relnamespace
     where n.nspname = 'public' and c.relname = any($1)`,
    [expected],
  );
  const byName = new Map(result.rows.map((row) => [row.name, row.rls]));
  const missing = expected.filter((name) => !byName.has(name));
  assert.deepEqual(missing, [], `missing tables: ${missing.join(', ')}`);
  const withoutRls = expected.filter((name) => byName.get(name) !== true);
  assert.deepEqual(withoutRls, [], `tables without RLS: ${withoutRls.join(', ')}`);
});