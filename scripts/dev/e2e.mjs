// End-to-end tests: calls many tools through the registry, on real files.
// Definitions: scripts/dev/e2e.json (single source), [group, file, [[tool, parameters, expected refusal?], …]];
// a third element is the start of the expected refusal message (security policy, missing parameter…):
// the call must then be refused with this message, otherwise it is a failure. Relative paths: under $OPSIS_SP/samples
// if they exist there, otherwise under $OPSIS_SP (REA2_SP of the first name still read).
import { existsSync, rmSync, mkdirSync, readFileSync } from 'node:fs';
import { join, isAbsolute } from 'node:path';
const ROOT = new URL('../../src/', import.meta.url).href;
const SP = (process.env.OPSIS_SP ?? process.env.REA2_SP ?? '.');
// Isolated configuration folder (policy, settings, caches): never the user's
process.env.OPSIS_HOME = join(SP, 'home');
const { createRegistry, createSession } = await import(ROOT + 'app.ts');
const reg = createRegistry(), session = createSession({ db: ':memory:', cwd: SP });
const only = process.argv[2];
const R = (p) => { if (isAbsolute(p) || /^[A-Za-z]:/.test(p)) return p; for (const base of [join(SP, 'samples'), SP]) { const q = join(base, p); if (existsSync(q)) return q; } return join(SP, 'samples', p); };
const tests = JSON.parse(readFileSync(process.env.OPSIS_E2E ?? process.env.REA2_E2E ?? new URL('./e2e.json', import.meta.url), 'utf8'));
let ok = 0, refused = 0, bad = 0;
for (const [group, file, calls] of tests) {
  if (only && !group.includes(only)) continue;
  const path = R(file);
  if (!existsSync(path)) { console.log('ABSENT', path); bad++; continue; }
  for (const [name, args, expect] of calls) {
    const t0 = performance.now();
    try {
      const a = { ...args };
      if (reg.get(name).input.target) a.target = path;
      if (name === 'open') a.path = path;
      if (a.out) { a.out = join(SP, 'out', a.out); rmSync(a.out, { recursive: true, force: true }); mkdirSync(join(SP, 'out'), { recursive: true }); }
      // Export file (evidence_export…): written under $OPSIS_SP/out, the old one removed (the tool never overwrites)
      if (typeof a.path === 'string' && name !== 'open' && /^out[\\/]/.test(a.path)) { a.path = join(SP, a.path); rmSync(a.path, { force: true }); mkdirSync(join(SP, 'out'), { recursive: true }); }
      // Parameters that designate a file or a folder on disk: resolved if they exist (for unpack, “path” is
      // an entry of the archive and stays as is)
      for (const k of ['path', 'other', 'from', 'with', 'other_path']) if (typeof a[k] === 'string' && !(k === 'path' && name === 'open')) { const q = R(a[k]); if (existsSync(q)) a[k] = q; }
      const r = await reg.call(name, a, session), f = reg.format(r, 800), ms = Math.round(performance.now() - t0);
      if (expect) { bad++; console.log(`\n### ${group} ${name} ${JSON.stringify(args)} — FAILURE ${ms} ms\n   expected refusal (“${expect}”) but the call succeeded`); continue; }
      ok++;
      console.log(`\n### ${group} ${name} ${JSON.stringify(args)} — ${ms} ms, ${(r.out.text ?? JSON.stringify(r.out.data) ?? '').length} chars`);
      console.log(f.text.split('\n').slice(0, Number(process.env.L ?? 12)).map((l) => '   ' + l.slice(0, 190)).join('\n'));
    } catch (e) {
      const ms = Math.round(performance.now() - t0);
      if (expect && String(e.message).includes(expect)) { refused++; console.log(`\n### ${group} ${name} ${JSON.stringify(args)} — expected refusal verified ${ms} ms\n   ${e.message.split('\n')[0].slice(0, 190)}`); continue; }
      bad++; console.log(`\n### ${group} ${name} ${JSON.stringify(args)} — FAILURE ${ms} ms\n   ${process.env.ST ? e.stack : e.message}`);
    }
  }
}
console.log(`\n${ok} succeeded, ${refused} expected refusals verified, ${bad} failures`);
session.dispose();
process.exit(bad ? 1 : 0);
