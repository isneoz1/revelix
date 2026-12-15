#!/usr/bin/env node
// Launcher: built version (dist) if it matches the sources, otherwise TypeScript sources (Node ≥ 22.18).
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const [maj, min] = process.versions.node.split('.').map(Number);
if (maj < 22 || (maj === 22 && min < 18)) {
  console.error(`Opsis requires Node.js 22.18 or later (current version: ${process.version}).`);
  process.exit(1);
}
const emit = process.emitWarning;
process.emitWarning = (w, ...a) => { if (/SQLite|Type Stripping|stripTypes/i.test(String(w?.message ?? w))) return; return emit.call(process, w, ...a); };

// Variables of the previous names (REVELIX_*, then REA2_*): taken over as OPSIS_* if they are not redefined
for (const old of ['REVELIX_', 'REA2_']) for (const [k, v] of Object.entries(process.env)) if (k.startsWith(old) && process.env['OPSIS_' + k.slice(old.length)] === undefined) process.env['OPSIS_' + k.slice(old.length)] = v;

const dist = new URL('../dist/main.js', import.meta.url), src = new URL('../src/cli/main.ts', import.meta.url);
// Installed as a package (node_modules): Node does not run TypeScript there, only the built version works
const installed = /[\\/]node_modules[\\/]/.test(fileURLToPath(import.meta.url));
if (installed && !existsSync(dist)) {
  console.error('Opsis: the built version (dist/) is missing from this installation. Reinstall the package, or run “npm run build” in its folder.');
  process.exit(1);
}
/** dist/ is used if there are no sources next to it, or if none has changed since the build. */
function fresh() {
  if (process.env.OPSIS_SRC || !existsSync(dist)) return false;
  if (!existsSync(src) || installed) return true;
  try {
    const b = JSON.parse(readFileSync(new URL('../dist/build.json', import.meta.url), 'utf8'));
    let n = 0, newest = 0;
    const walk = (d) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = `${d}/${e.name}`; if (e.isDirectory()) walk(p); else { n++; const m = Math.floor(statSync(p).mtimeMs); if (m > newest) newest = m; } } };
    walk(fileURLToPath(new URL('../src', import.meta.url)));
    return n === b.files && newest === b.newest;
  } catch { return false; }
}
const { run } = await import((fresh() ? dist : src).href);
await run(process.argv.slice(2));
