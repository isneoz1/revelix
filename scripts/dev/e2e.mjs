// Essais de bout en bout : appelle de nombreux outils via le registre, sur des fichiers réels.
// Définitions : scripts/dev/e2e.json (seule source), [groupe, fichier, [[outil, paramètres, refus attendu ?], …]] ;
// un troisième élément est le début du message de refus attendu (politique de sécurité, paramètre manquant…) :
// l'appel doit alors être refusé avec ce message, sinon c'est un échec. Chemins relatifs : sous $REA2_SP/samples
// s'ils y existent, sinon sous $REA2_SP.
import { existsSync, rmSync, mkdirSync, readFileSync } from 'node:fs';
import { join, isAbsolute } from 'node:path';
const ROOT = new URL('../../src/', import.meta.url).href;
const SP = (process.env.REA2_SP ?? '.');
// Dossier de configuration isolé (politique, réglages, caches) : jamais celui de l'utilisateur
process.env.REVELIX_HOME = join(SP, 'home');
const { createRegistry, createSession } = await import(ROOT + 'app.ts');
const reg = createRegistry(), session = createSession({ db: ':memory:', cwd: SP });
const only = process.argv[2];
const R = (p) => { if (isAbsolute(p) || /^[A-Za-z]:/.test(p)) return p; for (const base of [join(SP, 'samples'), SP]) { const q = join(base, p); if (existsSync(q)) return q; } return join(SP, 'samples', p); };
const tests = JSON.parse(readFileSync(process.env.REA2_E2E ?? new URL('./e2e.json', import.meta.url), 'utf8'));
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
      // Fichier d'export (evidence_export…) : écrit sous $REA2_SP/out, l'ancien retiré (l'outil n'écrase jamais)
      if (typeof a.path === 'string' && name !== 'open' && /^out[\\/]/.test(a.path)) { a.path = join(SP, a.path); rmSync(a.path, { force: true }); mkdirSync(join(SP, 'out'), { recursive: true }); }
      // Paramètres qui désignent un fichier ou un dossier du disque : résolus s'ils existent (pour unpack, « path » est
      // une entrée de l'archive et reste tel quel)
      for (const k of ['path', 'other', 'from', 'with', 'other_path']) if (typeof a[k] === 'string' && !(k === 'path' && name === 'open')) { const q = R(a[k]); if (existsSync(q)) a[k] = q; }
      const r = await reg.call(name, a, session), f = reg.format(r, 800), ms = Math.round(performance.now() - t0);
      if (expect) { bad++; console.log(`\n### ${group} ${name} ${JSON.stringify(args)} — ÉCHEC ${ms} ms\n   refus attendu (« ${expect} ») mais l'appel a réussi`); continue; }
      ok++;
      console.log(`\n### ${group} ${name} ${JSON.stringify(args)} — ${ms} ms, ${(r.out.text ?? JSON.stringify(r.out.data) ?? '').length} car.`);
      console.log(f.text.split('\n').slice(0, Number(process.env.L ?? 12)).map((l) => '   ' + l.slice(0, 190)).join('\n'));
    } catch (e) {
      const ms = Math.round(performance.now() - t0);
      if (expect && String(e.message).includes(expect)) { refused++; console.log(`\n### ${group} ${name} ${JSON.stringify(args)} — refus attendu vérifié ${ms} ms\n   ${e.message.split('\n')[0].slice(0, 190)}`); continue; }
      bad++; console.log(`\n### ${group} ${name} ${JSON.stringify(args)} — ÉCHEC ${ms} ms\n   ${process.env.ST ? e.stack : e.message}`);
    }
  }
}
console.log(`\n${ok} réussis, ${refused} refus attendus vérifiés, ${bad} échecs`);
session.dispose();
process.exit(bad ? 1 : 0);
