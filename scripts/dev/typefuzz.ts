// Données hostiles pour chaque type reconnu : ni blocage, ni explosion mémoire, ni erreur interne.
// node --max-old-space-size=900 scripts/dev/typefuzz.ts <graine> <tours> [journal] [types à sauter]
import { readFileSync, writeFileSync } from 'node:fs';
const P = new URL('../../src/', import.meta.url).href, [, , seed0, rounds, LOG = '', skipArg = ''] = process.argv;
const { structured } = await import(P + 'formats/decode.ts'), { openArchive } = await import(P + 'archive/archive.ts'), { identify } = await import(P + 'formats/identify.ts');
const src = readFileSync(new URL('../../src/formats/identify.ts', import.meta.url), 'utf8'), skip = new Set(skipArg.split(','));
const sigs: { off: number; bytes: Buffer; type: string }[] = [];
for (const m of src.matchAll(/\[(\d+), '((?:hex:)?(?:[^'\\]|\\.)*)', '([a-z0-9]+)', '[a-z]+', '/g)) { const raw = m[2].startsWith('hex:') ? Buffer.from(m[2].slice(4).replace(/\?\?/g, '00'), 'hex') : Buffer.from(m[2].replace(/\\x([0-9a-f]{2})/gi, (_q, h) => String.fromCharCode(parseInt(h, 16))).replace(/\\0/g, '\0').replace(/\\n/g, '\n').replace(/\\(.)/g, '$1'), 'latin1'); sigs.push({ off: Number(m[1]), bytes: raw, type: m[3] }); }
let s = Number(seed0); const rnd = () => (s = (s * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
let n = 0, slow = 0; const bad = new Set<string>();
for (const g of sigs) {
  if (skip.has(g.type)) continue;
  for (let r = 0; r < Number(rounds); r++) {
    const size = g.off + g.bytes.length + Math.floor(rnd() * (r % 3 ? 3000 : 60000)), b = Buffer.alloc(size), k = r % 5;
    for (let i = 0; i < size; i++) b[i] = k === 0 ? rnd() * 256 : k === 1 ? (rnd() < 0.8 ? 0 : rnd() * 8) : k === 2 ? (rnd() < 0.9 ? 0 : 255) : k === 3 ? (i & 3 ? 0 : rnd() * 40) : rnd() < 0.5 ? 0x20 + rnd() * 90 : rnd() * 4;
    g.bytes.copy(b, g.off);
    if (LOG) writeFileSync(LOG, `${g.type} ${r}`);
    for (const [what, f] of [['identification', () => identify(b, 'x')], ['décodage', () => structured(b, g.type, 'x')], ['ouverture', () => { const a = openArchive(b, g.type, 'x'); for (const e of (a?.entries ?? []).slice(0, 12)) if (!e.dir && e.size < 1 << 22) { try { e.read(); } catch (x: any) { if (x instanceof TypeError || x instanceof ReferenceError) throw x; } } }]] as [string, () => any][]) {
      n++; const t0 = performance.now();
      try { f(); } catch (e: any) { if (e instanceof TypeError || e instanceof ReferenceError || e instanceof SyntaxError || (e instanceof RangeError && !/hors limites/.test(e.message))) bad.add(`${what} ${g.type} : ${e.message} ${(e.stack ?? '').split('\n')[1]?.replace(/.*src\//, '')}`); }
      const ms = performance.now() - t0; if (ms > 1500) { slow++; console.log('LENT', g.type, what, Math.round(ms)); }
    }
  }
}
if (LOG) writeFileSync(LOG, 'fini');
console.log(`${n} essais, ${slow} lents, ${bad.size} erreurs internes`); for (const x of [...bad].slice(0, 30)) console.log('✗', x);
