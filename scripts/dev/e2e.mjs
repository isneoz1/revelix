// Essais de bout en bout : appelle de nombreux outils via le registre, sur des fichiers réels.
import { readdirSync, existsSync, rmSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
const ROOT = new URL('../../src/', import.meta.url).href;
const SP = (process.env.REA2_SP ?? '.');
process.env.REA2_HOME = SP + '/home';
const { createRegistry, createSession } = await import(ROOT + 'app.ts');
const reg = createRegistry(), session = createSession({ db: ':memory:', cwd: SP });
const only = process.argv[2];
const S = (...p) => join(SP, 'samples', ...p);
const tests = JSON.parse(await (await import('node:fs/promises')).readFile(SP + '/tools-dev/e2e.json', 'utf8'));
let ok = 0, bad = 0;
for (const [group, file, calls] of tests) {
  if (only && !group.includes(only)) continue;
  const path = file.startsWith('/') || /^[A-Z]:/.test(file) ? file : S(file);
  if (!existsSync(path)) { console.log('ABSENT', path); bad++; continue; }
  for (const [name, args] of calls) {
    const t0 = performance.now();
    try {
      const a = { ...args };
      if (reg.get(name).input.target) a.target = path;
      if (name === 'open') a.path = path;
      if (a.out) { a.out = join(SP, 'out', a.out); rmSync(a.out, { recursive: true, force: true }); mkdirSync(join(SP, 'out'), { recursive: true }); }
      const r = await reg.call(name, a, session), f = reg.format(r, 800), ms = Math.round(performance.now() - t0);
      ok++;
      console.log(`\n### ${group} ${name} ${JSON.stringify(args)} — ${ms} ms, ${(r.out.text ?? JSON.stringify(r.out.data) ?? '').length} car.`);
      console.log(f.text.split('\n').slice(0, Number(process.env.L ?? 12)).map((l) => '   ' + l.slice(0, 190)).join('\n'));
    } catch (e) { bad++; console.log(`\n### ${group} ${name} ${JSON.stringify(args)} — ÉCHEC ${Math.round(performance.now() - t0)} ms\n   ${process.env.ST ? e.stack : e.message}`); }
  }
}
console.log(`\n${ok} réussis, ${bad} échecs`);
session.dispose();
process.exit(0);
