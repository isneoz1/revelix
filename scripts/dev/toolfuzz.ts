// Fichiers abîmés passés aux outils : un message clair est admis, une erreur interne ou un blocage ne l'est pas.
// node scripts/dev/toolfuzz.ts <graine> <tours> <fichier:outil[:vue]> …
import { readFileSync, writeFileSync } from 'node:fs';
import { InputError } from '../../src/core/schema.ts';
import { createRegistry, createSession } from '../../src/app.ts';
const reg = createRegistry(), session = createSession({ db: ':memory:' }), [, , seed0, rounds, ...specs] = process.argv;
let s = Number(seed0); const rnd = () => (s = (s * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
let n = 0, slow = 0; const bad = new Map<string, number>();
for (const spec of specs) {
  const [file, ...calls] = spec.split('=>'), src = readFileSync(file), name = file.split(/[\\/]/).pop()!;
  for (let r = 0; r < Number(rounds); r++) {
    let b = Buffer.from(src);
    if (r) { const k = 1 + Math.floor(rnd() * 10), zone = rnd() < 0.5 ? Math.min(b.length, 1024) : b.length; for (let i = 0; i < k; i++) b[Math.floor(rnd() * zone)] = rnd() < 0.3 ? 0xff : rnd() * 256; if (rnd() < 0.12) b = b.subarray(0, Math.floor(rnd() * b.length)); }
    const x = session.add(`mem/${r}/${name}`, b, {}, true);
    for (const c of calls) {
      const [tool, view, extra] = c.split(':');
      if (process.env.LAST) writeFileSync(process.env.LAST, `${name} ${c} ${r}`); // dernier essai, pour retrouver un blocage
      n++; const t0 = performance.now();
      const ac = new AbortController(), tm = setTimeout(() => ac.abort(), 20_000);
      try { await reg.call(tool, { target: x.id, ...(view ? { view } : {}), ...(extra ? JSON.parse(extra.replace(/;/g, ':')) : {}) }, session, { raw: true, signal: ac.signal }); }
      catch (e0: any) { const e = e0.cause instanceof TypeError ? e0.cause : e0; if (e instanceof TypeError || e instanceof ReferenceError || (e instanceof RangeError && !/hors limites/.test(e.message)) || /ERR_|Invalid array length|call stack/.test(`${e.code ?? ''} ${e.message}`)) { const k = `${c} : ${e.name} ${e.message} ${(e.stack ?? '').split('\n')[1]?.replace(/.*src\//, '') ?? ''}`; bad.set(k, (bad.get(k) ?? 0) + 1); } void InputError; }
      clearTimeout(tm);
      const ms = performance.now() - t0; if (ms > 4000) { slow++; console.log('LENT', name, c, r, Math.round(ms)); }
    }
    session.close(x.id);
  }
}
console.log(`${n} appels, ${slow} lents, ${bad.size} erreurs internes`); for (const [k, v] of [...bad].sort((p, q) => q[1] - p[1]).slice(0, 40)) console.log('✗', v, k.slice(0, 230));
process.exit(0);
