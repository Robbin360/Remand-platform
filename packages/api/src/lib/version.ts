import { readFileSync } from 'node:fs';

// Fuente única de versión: package.json del propio paquete.
// La misma ruta relativa funciona en src/lib/version.ts y en build/lib/version.js.
export const APP_VERSION: string = JSON.parse(
  readFileSync(new URL('../../package.json', import.meta.url), 'utf8')
).version as string;
