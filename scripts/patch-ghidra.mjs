// Corrections appliquées au module WebAssembly du décompilateur Ghidra (licence Apache-2.0).
// Usage : node scripts/patch-ghidra.mjs <original.wasm> <sortie.wasm>
//
// 1. Funcdata::buildDynamicSymbol : quand aucune empreinte unique n'existe pour une variable, le moteur levait
//    « Unable to find unique hash for varnode » et abandonnait toute la fonction juste avant la mise en forme
//    finale. Le symbole est désormais créé sans empreinte : la fonction est produite en entier.
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const [, , src, out] = process.argv;
if (!src || !out) { console.error('usage : node scripts/patch-ghidra.mjs <original.wasm> <sortie.wasm>'); process.exit(2); }
const b = readFileSync(src);
const leb = (p) => { let v = 0, s = 0, x; do { x = b[p++]; v |= (x & 0x7f) << s; s += 7; } while (x & 0x80); return [v >>> 0, p]; };
const enc = (n) => { const o = []; do { let x = n & 0x7f; n >>>= 7; if (n) x |= 0x80; o.push(x); } while (n); return Buffer.from(o); };
const PATCHES = [
  { name: 'buildDynamicSymbol', find: '2002290368220650' + '0440410c', put: '20022903682106' + '4100' + '0440410c' },
];
// Section de code : on réécrit les corps modifiés et les longueurs
let p = 8, code = null;
while (p < b.length) { const id = b[p], [len, q] = leb(p + 1); if (id === 10) code = { at: p, body: q, end: q + len }; p = q + len; }
if (!code) throw new Error('section de code absente');
let [n, q] = leb(code.body);
const bodies = [];
for (let i = 0; i < n; i++) { const [len, r] = leb(q); bodies.push(b.subarray(r, r + len)); q = r + len; }
for (const x of PATCHES) {
  const f = Buffer.from(x.find, 'hex'), g = Buffer.from(x.put, 'hex');
  const hits = bodies.map((y, i) => ({ i, at: y.indexOf(f), more: y.indexOf(f, y.indexOf(f) + 1) })).filter((h) => h.at >= 0);
  const done = bodies.some((y) => y.indexOf(g) >= 0);
  if (hits.length !== 1 || hits[0].more >= 0) { if (done) { console.log(`${x.name} : déjà appliquée`); continue; } throw new Error(`${x.name} : ${hits.length} emplacements`); }
  const { i, at } = hits[0];
  bodies[i] = Buffer.concat([bodies[i].subarray(0, at), g, bodies[i].subarray(at + f.length)]);
  console.log(`${x.name} : appliquée (corps ${i})`);
}
const body = Buffer.concat([enc(n), ...bodies.flatMap((y) => [enc(y.length), y])]);
const res = Buffer.concat([b.subarray(0, code.at), Buffer.from([10]), enc(body.length), body, b.subarray(code.end)]);
if (!WebAssembly.validate(res)) throw new Error('module invalide après correction');
writeFileSync(out, res);
console.log(`avant ${createHash('sha256').update(b).digest('hex')}\naprès ${createHash('sha256').update(res).digest('hex')}`);
