import { writeFileSync } from 'node:fs';
const ROOT = new URL('../../src/', import.meta.url).href;
const { createSession } = await import(ROOT + 'app.ts');
const { decompileRust, rustInfo } = await import(ROOT + 'rust/decompile.ts');
const s = createSession({ db: ':memory:' }), x = s.open(process.argv[2]), an = x.analysis;
const max = Number(process.argv[3] ?? 2000);
let l = an.list.filter((f) => !f.isImport && f.insns > 2 && f.size < 20000);
const step = Math.max(1, Math.floor(l.length / max));
l = l.filter((_, i) => i % step === 0);
rustInfo(x);
const t0 = performance.now(), lv = {}, cnt = { str: 0, panic: 0, goto: 0, lines: 0, hex: 0, calls: [0, 0], loc: [0, 0], reduced: 0 }, miss = new Map(), out = [];
await Promise.all(l.map(async (f) => {
  try {
    const r = await decompileRust(x, f, { timeoutMs: 60_000 });
    lv[r.verdict?.level ?? 'none'] = (lv[r.verdict?.level ?? 'none'] ?? 0) + 1;
    cnt.str += (r.code.match(/"(?:\\.|[^"\\])*"/g) ?? []).length;
    cnt.panic += (r.code.match(/panic!|assert|unwrap|expect/g) ?? []).length;
    cnt.goto += r.verdict?.gotos ?? 0;
    cnt.lines += r.code.split('\n').length;
    cnt.hex += (r.code.match(/0x[0-9a-f]{9,}/g) ?? []).length;
    if (r.verdict) {
      cnt.calls[0] += r.verdict.calls[0]; cnt.calls[1] += r.verdict.calls[1]; cnt.loc[0] += r.verdict.locations[0]; cnt.loc[1] += r.verdict.locations[1];
      if (process.env.SHOW && r.verdict.level !== 'complete') console.log(r.verdict.level, x.program.fmt(f.addr), f.size, r.verdict.missing.join('; ').slice(0, 150), r.note ?? '');
      for (const m of r.verdict.missing) { const k = m.replace(/0x[0-9a-f]+/g, 'X').replace(/\d+/g, 'N').slice(0, 60); miss.set(k, (miss.get(k) ?? 0) + 1); }
    }
    if (r.warnings.some((w) => /reduced result/.test(w))) cnt.reduced++;
    out.push(r.code);
  } catch (e) { lv.error = (lv.error ?? 0) + 1; miss.set('ERR ' + e.message.slice(0, 60), 1); }
}));
console.log(process.argv[2].split('/').pop(), l.length, Math.round(performance.now() - t0), 'ms', JSON.stringify(lv), JSON.stringify(cnt));
console.log([...miss].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([k, v]) => `   ${v} ${k}`).join('\n'));
if (process.argv[4]) writeFileSync(process.argv[4], out.sort().join('\n\n'));
process.exit(0);
