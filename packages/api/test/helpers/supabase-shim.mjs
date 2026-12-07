// Replaces build/lib/supabase.js during tests (see loader-hooks.mjs).
export const supabase = globalThis.__REINS_FAKE_SUPABASE__;
if (!supabase) throw new Error('fake supabase not initialised (run tests with --import ./test/helpers/preload.mjs)');
