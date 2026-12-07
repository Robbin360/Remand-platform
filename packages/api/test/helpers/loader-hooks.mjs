// Module resolve hook: route build/lib/supabase.js to the PGlite-backed fake.
export async function resolve(specifier, context, next) {
  const resolved = await next(specifier, context);
  if (/\/packages\/api\/build\/lib\/supabase\.js$/.test(resolved.url)) {
    return { ...resolved, url: new URL('./supabase-shim.mjs', import.meta.url).href, shortCircuit: true };
  }
  return resolved;
}
