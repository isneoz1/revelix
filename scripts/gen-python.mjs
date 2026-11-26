// Génère engines/types/python-opcodes.json à partir des fichiers officiels de CPython.
// Utilisation : node scripts/gen-python.mjs <dossier contenant opcode-X.Y.py, meta-X.Y.py, corem-X.Y.h, magic.h>
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const dir = process.argv[2];
const out = { versions: {}, magics: {} };
for (const v of ['2.7', '3.3', '3.4', '3.5', '3.6', '3.7', '3.8', '3.9', '3.10', '3.11', '3.12', '3.13', '3.14']) {
  const src = readFileSync(join(dir, `opcode-${v}.py`), 'utf8');
  const d = { ops: {}, have: 90, const: [], name: [], local: [], free: [], jrel: [], jabs: [], compare: [], caches: {}, bin: [] };
  const meta = join(dir, `meta-${v}.py`);
  if (existsSync(meta)) {
    const m = readFileSync(meta, 'utf8');
    const map = m.match(/^opmap = \{([\s\S]*?)^\}/m)[1];
    for (const x of map.matchAll(/'(\w+)':\s*(\d+)/g)) if (Number(x[2]) < 256) d.ops[x[2]] = x[1];
    d.have = Number(m.match(/HAVE_ARGUMENT = (\d+)/)[1]);
    const core = readFileSync(join(dir, `corem-${v}.h`), 'utf8');
    const num = Object.fromEntries(Object.entries(d.ops).map(([k, n]) => [n, Number(k)]));
    for (const x of core.matchAll(/\[(\w+)\]\s*=\s*\{\s*true,\s*\w+,\s*([^}]*)\}/g)) {
      const n = num[x[1]];
      if (n === undefined) continue;
      if (/HAS_CONST_FLAG/.test(x[2])) d.const.push(n);
      if (/HAS_NAME_FLAG/.test(x[2])) d.name.push(n);
      if (/HAS_LOCAL_FLAG/.test(x[2])) d.local.push(n);
      if (/HAS_FREE_FLAG/.test(x[2])) d.free.push(n);
      if (/HAS_JUMP_FLAG/.test(x[2])) d.jrel.push(n);
    }
    if (num.COMPARE_OP) d.compare.push(num.COMPARE_OP);
    if (num.LOAD_CONST) d.const.push(num.LOAD_CONST);
  } else {
    const val = {};
    for (const x of src.matchAll(/^(?:def_op|name_op|jrel_op|jabs_op)\('([\w+]+)',\s*(\d+)/gm)) { d.ops[x[2]] = x[1]; val[x[1]] = Number(x[2]); }
    for (const x of src.matchAll(/^name_op\('[\w+]+',\s*(\d+)/gm)) d.name.push(Number(x[1]));
    for (const x of src.matchAll(/^jrel_op\('[\w+]+',\s*(\d+)/gm)) d.jrel.push(Number(x[1]));
    for (const x of src.matchAll(/^jabs_op\('[\w+]+',\s*(\d+)/gm)) d.jabs.push(Number(x[1]));
    for (const [k, re] of [['const', /^hasconst\.append\((\d+)\)/gm], ['local', /^haslocal\.append\((\d+)\)/gm], ['free', /^hasfree\.append\((\d+)\)/gm], ['compare', /^hascompare\.append\((\d+)\)/gm]]) for (const x of src.matchAll(re)) d[k].push(Number(x[1]));
    const h = src.match(/HAVE_ARGUMENT = (\d+)/);
    if (h) d.have = Number(h[1]);
  }
  const cf = src.match(/_cache_format = \{([\s\S]*?)^\}/m);
  if (cf) for (const x of cf[1].matchAll(/"(\w+)":\s*\{([^}]*)\}/g)) d.caches[x[1]] = [...x[2].matchAll(/:\s*(\d+)/g)].reduce((s, y) => s + Number(y[1]), 0);
  const nb = src.match(/_nb_ops = \[([\s\S]*?)^\]/m);
  if (nb) d.bin = [...nb[1].matchAll(/\("\w+",\s*"([^"]+)"\)/g)].map((x) => x[1]);
  for (const k of ['const', 'name', 'local', 'free', 'jrel', 'jabs', 'compare']) d[k] = [...new Set(d[k])];
  out.versions[v] = d;
}
const mg = readFileSync(join(dir, 'magic.h'), 'utf8');
for (const x of mg.matchAll(/^\s*Python (\d\.\d+)[\w.+]*:?\s+(\d{4,5})/gm)) out.magics[x[2]] = x[1];
writeFileSync(new URL('../engines/types/python-opcodes.json', import.meta.url), JSON.stringify(out));
for (const [v, d] of Object.entries(out.versions)) console.log(v, Object.keys(d.ops).length, 'have', d.have, 'const', d.const.length, 'name', d.name.length, 'local', d.local.length, 'free', d.free.length, 'jrel', d.jrel.length, 'jabs', d.jabs.length, 'caches', Object.keys(d.caches).length, 'bin', d.bin.length);
console.log(Object.keys(out.magics).length, 'nombres magiques');
