import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { openArchive, scanEmbedded } from new URL('../../src/archive/archive.ts', import.meta.url).href;
import { identify } from new URL('../../src/formats/identify.ts', import.meta.url).href;
const files: string[] = []; const walk = (d: string) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) walk(p); else if (statSync(p).size < 400_000 && statSync(p).size > 16) files.push(p); } };
for (const d of process.argv.slice(3)) walk(d);
let seed = Number(process.argv[2]); const rnd = (n: number) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return Math.floor((seed / 4294967296) * n); };
const odd = new Map<string, number>(); let n = 0; const t0 = Date.now();
while (Date.now() - t0 < 100_000) {
  const f = files[rnd(files.length)], b = Buffer.from(readFileSync(f)), k = 1 + rnd(12);
  for (let i = 0; i < k; i++) { const at = rnd(3) ? rnd(Math.min(b.length, 512)) : rnd(b.length); b[at] = rnd(4) ? rnd(256) : [0, 255, 127, 128][rnd(4)]; }
  const c = rnd(5) ? b : b.subarray(0, rnd(b.length) + 1), t = Date.now();
  writeFileSync(process.env.LAST!, JSON.stringify({ f, hex: c.length < 60000 ? c.toString('hex') : '' })); let type = '?';
  try { type = identify(c, f).type; const a = openArchive(c, type, f); if (a) for (const e of a.entries.slice(0, 200)) { try { e.read(); } catch (x: any) { if (x?.constructor?.name !== 'CodecError') { const m = `lecture ${type}: ${x?.constructor?.name} ${x?.message?.slice(0, 60)}`; odd.set(m, (odd.get(m) ?? 0) + 1); } } } } catch (x: any) { if (x?.constructor?.name !== 'CodecError') { const m = `ouverture ${type}: ${x?.constructor?.name} ${x?.message?.slice(0, 60)}`; odd.set(m, (odd.get(m) ?? 0) + 1); } }
  if (!(n % 4)) { try { scanEmbedded(c, 50); } catch (x: any) { const m = `scan: ${x?.constructor?.name} ${x?.message?.slice(0, 60)}`; odd.set(m, (odd.get(m) ?? 0) + 1); } }
  const ms = Date.now() - t; if (ms > 1500) console.log('LENT', ms, type, f.slice(-60));
  n++;
}
console.log(n, 'essais'); for (const [m, c] of [...odd].sort((a, b) => b[1] - a[1]).slice(0, 40)) console.log(c, m);
