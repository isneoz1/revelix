#!/usr/bin/env node
// Lanceur : version construite (dist) si elle correspond aux sources, sinon sources TypeScript (Node ≥ 22.18).
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const [maj, min] = process.versions.node.split('.').map(Number);
if (maj < 22 || (maj === 22 && min < 18)) {
  console.error(`Revelix demande Node.js 22.18 ou plus récent (version actuelle : ${process.version}).`);
  process.exit(1);
}
const emit = process.emitWarning;
process.emitWarning = (w, ...a) => { if (/SQLite|Type Stripping|stripTypes/i.test(String(w?.message ?? w))) return; return emit.call(process, w, ...a); };

// Anciennes variables REA2_* (nom précédent) : reprises sous REVELIX_* si elles ne sont pas redéfinies
for (const [k, v] of Object.entries(process.env)) if (k.startsWith('REA2_') && process.env['REVELIX_' + k.slice(5)] === undefined) process.env['REVELIX_' + k.slice(5)] = v;

const dist = new URL('../dist/main.js', import.meta.url), src = new URL('../src/cli/main.ts', import.meta.url);
// Installé comme paquet (node_modules) : Node n'y exécute pas de TypeScript, seule la version construite convient
const installed = /[\\/]node_modules[\\/]/.test(fileURLToPath(import.meta.url));
if (installed && !existsSync(dist)) {
  console.error('Revelix : la version construite (dist/) manque dans cette installation. Réinstallez le paquet, ou lancez « npm run build » dans son dossier.');
  process.exit(1);
}
/** dist/ est utilisé s'il n'y a pas de sources à côté, ou si aucune n'a changé depuis la construction. */
function fresh() {
  if (process.env.REVELIX_SRC || !existsSync(dist)) return false;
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
