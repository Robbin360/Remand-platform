// Test preload: real PostgreSQL (PGlite/WASM) with the repo schema + migrations, exposed
// through a supabase-js-compatible adapter. Each node --test file runs in its own process,
// so each file gets a fresh database.
import fs from 'node:fs';
import { register } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createDb, createFakeSupabase } from './fake-supabase.mjs';

const repo = (p) => fileURLToPath(new URL(`../../../../${p}`, import.meta.url));
const migrationsDir = repo('migrations');
const migrations = fs.existsSync(migrationsDir)
  ? fs.readdirSync(migrationsDir).filter((f) => f.endsWith('.sql')).sort().map((f) => path.join(migrationsDir, f))
  : [];
/** schema.sql followed by every migrations/*.sql in lexical order. */
export const SCHEMA_FILES = [repo('schema.sql'), ...migrations];
const db = await createDb(SCHEMA_FILES);
globalThis.__REINS_DB__ = db;
globalThis.__REINS_FAKE_SUPABASE__ = createFakeSupabase(db);
register('./loader-hooks.mjs', import.meta.url);
