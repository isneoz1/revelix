// Construit dist/ : paquet JavaScript autonome (aucune compilation à l'exécution) + interface web.
import { build } from 'esbuild';
import { cpSync, existsSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const dist = join(root, 'dist');
rmSync(dist, { recursive: true, force: true });

const r = await build({
  absWorkingDir: root,
  entryPoints: { main: 'src/cli/main.ts', 'worker-ghidra': 'src/engines/ghidra/worker.ts', 'worker-java': 'src/managed/vf-worker.ts' },
  outdir: dist,
  bundle: true,
  splitting: true,
  format: 'esm',
  platform: 'node',
  target: 'node22.18',
  packages: 'external',
  minifySyntax: true,
  minifyWhitespace: true,
  legalComments: 'none',
  chunkNames: 'c-[hash]',
  metafile: true,
  logLevel: 'warning',
});
cpSync(join(root, 'src', 'ui', 'web'), join(dist, 'web'), { recursive: true });

/** Empreinte des sources : le lanceur n'utilise dist/ que s'il correspond aux sources présentes. */
let n = 0, newest = 0;
const walk = (d) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) walk(p); else { n++; newest = Math.max(newest, Math.floor(statSync(p).mtimeMs)); } } };
walk(join(root, 'src'));
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
writeFileSync(join(dist, 'build.json'), JSON.stringify({ version: pkg.version, files: n, newest }) + '\n');
writeFileSync(join(dist, 'package.json'), '{"type":"module"}\n');

const out = Object.entries(r.metafile.outputs), total = out.reduce((a, [, o]) => a + o.bytes, 0);
for (const f of ['main.js', 'worker-ghidra.js', 'worker-java.js', 'web/index.html']) if (!existsSync(join(dist, f))) throw new Error(`construction incomplète : ${f} manque`);
console.log(`dist/ : ${out.length} fichiers JavaScript, ${(total / 1024).toFixed(0)} Kio ; interface web copiée.`);
