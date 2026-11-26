// Génère engines/types/hermes-opcodes.json à partir des BytecodeList.def officiels de Hermes (MIT).
// Utilisation : node scripts/gen-hermes.mjs <dossier contenant index.json et defs/>
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const dir = process.argv[2];
const idx = JSON.parse(readFileSync(join(dir, 'index.json'), 'utf8')).sort((a, b) => a.date.localeCompare(b.date));
// Pour chaque version : dernier état publié (98 : état d'août 2025, celui de Hermes V1 livré avec React Native)
const pick = new Map();
for (const x of idx) { if (x.ver === 98 && x.date > '2025-08-30') continue; if (x.ver === 90 && x.date > '2023-01-01') continue; pick.set(x.ver, x); }
const versions = {};
for (const [ver, x] of [...pick].sort((a, b) => a[0] - b[0])) {
  let src = readFileSync(join(dir, 'defs', x.sha + '.def'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '').replace(/\\\n/g, ' ');
  // Le bloc WebAssembly facultatif n'est gardé que s'il termine la liste (il ne décale alors aucun numéro).
  src = src.replace(/^#ifdef HERMES_RUN_WASM([\s\S]*?)^#endif[^\n]*$/gm, (m, b, at, all) => (/DEFINE_(OPCODE|JUMP)_?\d?\s*\(\s*[A-Z]/.test(all.slice(at + m.length)) ? '' : b));
  const jumps = {};
  for (const m of src.matchAll(/^#define DEFINE_JUMP_(\d)\(name\)\s*(.+)$/gm)) jumps[m[1]] = [...m[2].matchAll(/DEFINE_OPCODE_\d\((name(?:##Long)?)\s*,\s*([^)]*)\)/g)].map((k) => [k[1].includes('Long') ? 'Long' : '', k[2].split(',').map((t) => t.trim())]);
  const body = src.split('\n').filter((l) => !l.startsWith('#')).join('\n');
  const ops = [], marks = [];
  for (const m of body.matchAll(/\b(DEFINE_OPCODE_\d|DEFINE_OPCODE|DEFINE_JUMP_\d|OPERAND_STRING_ID|OPERAND_FUNCTION_ID|OPERAND_BIGINT_ID)\s*\(\s*(\w+)\s*(?:,\s*([^)]*))?\)/g)) {
    const [, k, n, rest] = m;
    if (k.startsWith('DEFINE_JUMP')) { for (const [suf, types] of jumps[k.slice(-1)] ?? []) ops.push([n + suf, types]); }
    else if (k.startsWith('DEFINE_OPCODE')) ops.push([n, (rest ?? '').split(',').map((t) => t.trim()).filter(Boolean)]);
    else marks.push([n, Number(rest), k === 'OPERAND_STRING_ID' ? 's' : k === 'OPERAND_FUNCTION_ID' ? 'f' : 'b']);
  }
  const out = ops.map(([n, t]) => [n, t.join(','), marks.filter((q) => q[0] === n).map((q) => `${q[1]}${q[2]}`).join(' ')]);
  versions[ver] = out;
  console.log(ver, x.date.slice(0, 10), ops.length, 'opcodes', marks.length, 'marques', [...new Set(ops.flatMap((o) => o[1]))].join(' '));
}
// Dédoublonnage : table commune + indices
const table = [], key = new Map(), comp = {};
for (const [v, l] of Object.entries(versions)) comp[v] = l.map((o) => { const k = o.join('|'); let i = key.get(k); if (i === undefined) { i = table.length; key.set(k, i); table.push(o); } return i; });
writeFileSync(new URL('../engines/types/hermes-opcodes.json', import.meta.url), JSON.stringify({ table, versions: comp }));
console.log(table.length, 'formes distinctes');
