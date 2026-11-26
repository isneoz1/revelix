// Mesure de l'analyse : fonctions, couverture, appels, tables, sauts indirects non résolus
const ROOT = new URL('../../src/', import.meta.url).href;
const { createSession } = await import(ROOT + 'app.ts');
for (const file of process.argv.slice(2)) {
  const s = createSession({ db: ':memory:' }), x = s.open(file), t0 = performance.now(), an = x.analysis;
  const l = an.list, n = (f) => l.reduce((a, b) => a + f(b), 0);
  console.log(file.split('/').pop().padEnd(34), x.program.arch.lang.slice(0, 14).padEnd(14), `${Math.round(performance.now() - t0)} ms`, `fn ${l.length}`, `couv ${an.coverage().percent}%`, `appels ${n((f) => f.calls.length)}`, `ind ${n((f) => f.icalls.length)}`, `tables ${n((f) => f.jumpTables.length)} (${n((f) => f.jumpTables.reduce((a, j) => a + j.targets.length, 0))} cibles)`, `non résolus ${n((f) => f.unresolved.length)}`, `itails ${n((f) => f.itails.length)}`, an.warnings.join(' '));
}
process.exit(0);
