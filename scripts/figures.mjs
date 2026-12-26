// Every figure the public pages announce, recomputed from the code and written everywhere at once:
// tools, default profile, tools of the original REA, end-to-end calls, languages, processor variants, tests.
// Usage: npm run figures                 (runs the test suite to count the tests)
//        npm run figures -- --tests 329  (count already known)
// tests/docs.test.ts refuses a page that announces another figure.
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parityRows } from './parity.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..'), read = (p) => readFileSync(join(ROOT, p), 'utf8');
const { createRegistry } = await import(pathToFileURL(join(ROOT, 'src', 'app.ts')).href);
const list = createRegistry().list(() => true).filter((t) => !t.hidden), ALL = list.length, CORE = list.filter((t) => t.core).length;
const calls = JSON.parse(read('scripts/dev/e2e.json')).flatMap((g) => g[2]), CALLS = calls.length, REFUSED = calls.filter((c) => c[2]).length;
const ORIGINAL = parityRows(read('docs/parity.txt')).length, LANGS = Object.keys(JSON.parse(read('docs/i18n/strings.json'))).length;
const { languages } = await import(pathToFileURL(join(ROOT, 'src', 'engines', 'sleigh', 'languages.ts')).href), CPUS = languages().size;

const i = process.argv.indexOf('--tests');
let TESTS = i > 0 ? Number(process.argv[i + 1]) : 0;
if (!TESTS) {
  const files = readdirSync(join(ROOT, 'tests')).filter((f) => f.endsWith('.test.ts')).map((f) => `tests/${f}`);
  const r = spawnSync(process.execPath, ['--enable-experimental-regexp-engine-on-excessive-backtracks', '--test', '--test-reporter=tap', '--test-timeout=600000', ...files], { cwd: ROOT, encoding: 'utf8', maxBuffer: 1 << 28 });
  TESTS = Number(/^# tests (\d+)$/m.exec(r.stdout)?.[1]);
}
if (!TESTS) throw new Error('number of tests unknown: npm run figures -- --tests N');

const changed = [];
/** Replaces the figure (first group kept, number, last group kept); a rule that matches nothing is an error. */
function put(file, rules) {
  const src = read(file); let s = src;
  for (const [re, value, optional] of rules) {
    if (!optional && !s.match(re)) throw new Error(`${file}: nothing matches ${re}`);
    s = s.replace(re, (m, a, b) => `${a}${value}${b ?? ''}`);
  }
  if (s !== src) { writeFileSync(join(ROOT, file), s); changed.push(file); }
}
put('README.md', [
  [/(tools-)\d+(-7b61ff)/, ALL], [/(alt=")\d+( tools")/, ALL], [/(>All )\d+( tools<)/, ALL], [/(UI\. )\d+( tools)/, ALL], [/(<b>)\d+( tools<\/b>)/, ALL],
  [/(\| )\d+( tests \(`npm test`\))/, TESTS], [/(\()\d+( tools \+ `find_tools`)/, CORE], [/(the )\d+( tools of the original REA)/, ORIGINAL],
  [/(\| End-to-end scenario \| )\d+( tool calls)/, CALLS], [/(tool calls on real files: )\d+( results)/, CALLS - REFUSED], [/( results, )\d+( expected refusals)/, REFUSED], [/(in )\d+( other languages)/, LANGS + 1],
  [/(with )\d+( SLEIGH processor variants)/, CPUS], [/(raw images, )\d+( processor variants)/, CPUS],
]);
put('README.fr.md', [
  [/(outils-)\d+(-7b61ff)/, ALL], [/(alt=")\d+( outils")/, ALL], [/(<b>)\d+( outils<\/b>)/, ALL], [/(Les )\d+( outils<\/a>)/, ALL], [/(locale[^\n]*?\. )\d+( outils)/, ALL],
  [/(\| )\d+( essais \(`npm test`\))/, TESTS], [/(compact \()\d+( outils)/, CORE], [/(les )\d+( outils du REA)/i, ORIGINAL],
  [/(\| )\d+( appels d’outils)/, CALLS], [/(vrais fichiers : )\d+( résultats)/, CALLS - REFUSED], [/( résultats, )\d+( refus attendus)/, REFUSED],
  [/(avec )\d+( variantes de processeur SLEIGH)/, CPUS], [/(images brutes, )\d+( variantes de processeur)/, CPUS],
]);
put('docs/index.html', [[/(>)\d+( tools<)/, ALL], [/(all )\d+( tools as forms)/, ALL], [/(agents: )\d+(-tool)/, ALL], [/(content=")\d+( tools)/, ALL], [/(<td>)\d+( tests<\/td>)/, TESTS], [/(without a failure<\/td><td>)\d+(<)/, CALLS], [/(built in \()\d+( CPUs)/, CPUS], [/(native code on )\d+( processors)/, CPUS], [/(raw firmware on )\d+( processor variants)/, CPUS]]);
put('docs/MCP.md', [[/(all )\d+( tools)/, ALL], [/(the same )\d+( tools)/, ALL], [/(\| )\d+( essential tools)/, CORE]]);
put('docs/ARCHITECTURE.md', [[/(<br\/>)\d+( tools · schemas)/, ALL], [/(the )\d+( tool definitions)/, ALL]]);
put('docs/media/banner.svg', [[/(>)\d+( tools ·)/, ALL], [/(decompiler · )\d+( CPUs)/, CPUS]]);
put('package.json', [[/(Ghidra decompiler \()\d+( processors)/, CPUS]]);
put('CITATION.cff', [[/(native code for )\d+(\s)/, CPUS]]);
put('src/external/catalog.ts', [[/(Ghidra decompiler \()\d+( processors)/, CPUS]]);
put('src/tools/def-native.ts', [[/(Ghidra engine, )\d+( processors)/, CPUS], [/(an address \()\d+( processors)/, CPUS]]);
put('src/ui/web/app.js', [[/(native binaries \()\d+( processors)/, CPUS]]);
{ // the pages in other languages, each with its own digits
  const DIGITS = { fa: 0x6f0, bn: 0x9e6 }, own = (k, n) => String(n).replace(/\d/g, (d) => (DIGITS[k] ? String.fromCodePoint(DIGITS[k] + Number(d)) : d)), src = read('docs/i18n/strings.json'), T = JSON.parse(src); let s = src;
  for (const k of Object.keys(T)) { const w = T[k].what[0], u = w.replace(/(Mach-O\D{1,30}?)\p{Nd}{3}/u, (m, a) => a + own(k, CPUS)); if (!u.includes(own(k, CPUS))) throw new Error(`docs/i18n/strings.json: ${k}: no processor count`); s = s.split(JSON.stringify(w)).join(JSON.stringify(u)); }
  if (s !== src) { writeFileSync(join(ROOT, 'docs/i18n/strings.json'), s); changed.push('docs/i18n/strings.json'); }
}
put('CHANGELOG.md', [[/(\()\d+( tools, \d+ in the default MCP profile\))/, ALL], [/(\(\d+ tools, )\d+( in the default MCP profile\))/, CORE]]);
console.log({ tools: ALL, core: CORE, original: ORIGINAL, calls: CALLS, refused: REFUSED, tests: TESTS, languages: LANGS + 2, processors: CPUS });
console.log(changed.length ? `rewritten: ${changed.join(', ')}\nnow run: npm run docs && npm run social` : 'every page was right already');
