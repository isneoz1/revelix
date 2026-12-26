// Builds dist/: self-contained JavaScript package (no compilation at run time) + web interface.
import { cpSync, existsSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const dist = join(root, 'dist');
const { build } = await import('esbuild').catch((e) => {
  if (e.code !== 'ERR_MODULE_NOT_FOUND') throw e;
  // npm leaves the development dependencies out of a repository it installs globally: the released package is already built
  console.error(process.env.npm_config_global === 'true' ? 'Opsis: npm cannot build a repository during a global installation. Install the released package, already built:\n  npm install -g https://github.com/isneoz1/opsis/releases/latest/download/opsis.tgz' : 'Opsis: esbuild is missing. Run “npm install” in this folder first.');
  process.exit(1);
});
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

/** Fingerprint of the sources: the launcher only uses dist/ if it matches the sources present. */
let n = 0, newest = 0;
const walk = (d) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) walk(p); else { n++; newest = Math.max(newest, Math.floor(statSync(p).mtimeMs)); } } };
walk(join(root, 'src'));
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
writeFileSync(join(dist, 'build.json'), JSON.stringify({ version: pkg.version, files: n, newest }) + '\n');
writeFileSync(join(dist, 'package.json'), '{"type":"module"}\n');

const out = Object.entries(r.metafile.outputs), total = out.reduce((a, [, o]) => a + o.bytes, 0);
for (const f of ['main.js', 'worker-ghidra.js', 'worker-java.js', 'web/index.html']) if (!existsSync(join(dist, f))) throw new Error(`incomplete build: ${f} missing`);
console.log(`dist/: ${out.length} JavaScript files, ${(total / 1024).toFixed(0)} KiB; web interface copied.`);
