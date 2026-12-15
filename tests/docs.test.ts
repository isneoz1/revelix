// Public pages against the code: the version, the date and the figures they announce are those of the project, every
// relative link, anchor and image they point to exists, and the image shown when the project is shared is the one drawn
// from the current banner.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { ROOT, reg } from './helpers.ts';
import { VERSION } from '../src/core/version.ts';
import { MARK, bannerHash, previewSvg } from '../scripts/social.ts';
// @ts-expect-error JavaScript module without types
import { parityRows } from '../scripts/parity.mjs';

const read = (p: string) => readFileSync(join(ROOT, p), 'utf8').replace(/\r\n/g, '\n');
const list = reg.list() as { name: string; core?: boolean }[], ALL = list.length, CORE = list.filter((t) => t.core).length;
const strings = JSON.parse(read('docs/i18n/strings.json')) as Record<string, any>, LANGS = Object.keys(strings);
const e2e = JSON.parse(read('scripts/dev/e2e.json')) as [string, string, any[][]][], CALLS = e2e.flatMap((g) => g[2]), REFUSED = CALLS.filter((c) => c[2]).length;
const ORIGINAL = parityRows(read('docs/parity.txt')).length;
const TRANSLATED = LANGS.map((l) => `docs/i18n/README.${l}.md`);
const PAGES = ['README.md', 'README.fr.md', 'CHANGELOG.md', 'CONTRIBUTING.md', 'SECURITY.md', 'CODE_OF_CONDUCT.md', 'THIRD_PARTY_NOTICES.md', 'scripts/dev/README.md', 'docs/index.html', ...readdirSync(join(ROOT, 'docs')).filter((f) => f.endsWith('.md')).map((f) => `docs/${f}`), ...TRANSLATED];

test('version and date: version.ts, package.json, its lock file, CITATION.cff and the CHANGELOG agree', () => {
  const [, version, date] = /^## (\S+) — (\d{4}-\d{2}-\d{2})$/m.exec(read('CHANGELOG.md')) ?? [], cite = read('CITATION.cff'), lock = JSON.parse(read('package-lock.json'));
  assert.deepEqual({ changelog: version, pkg: JSON.parse(read('package.json')).version, lock: lock.version, root: lock.packages[''].version, name: lock.name, citation: /^version: (\S+)$/m.exec(cite)?.[1] },
    { changelog: VERSION, pkg: VERSION, lock: VERSION, root: VERSION, name: 'opsis', citation: VERSION });
  assert.equal(/^date-released: "(\S+)"$/m.exec(cite)?.[1], date);
});

test('figures announced: tools, default profile, languages, end-to-end calls; the same number of tests everywhere', () => {
  const known = new Set([ALL, CORE, ORIGINAL, CALLS.length]), stale: string[] = [];
  for (const p of [...PAGES.filter((x) => x !== 'CHANGELOG.md'), 'package.json', 'docs/media/banner.svg', '.github/ISSUE_TEMPLATE/config.yml'])
    for (const m of read(p).matchAll(/(?<![\d.,/-])(\d{2,3})[ -](?:tools?|outils?)\b/g)) if (!known.has(Number(m[1]))) stale.push(`${p}: ${m[0]}`);
  assert.deepEqual(stale, []);
  for (const p of ['README.md', 'README.fr.md', 'docs/index.html', 'docs/MCP.md', 'docs/REFERENCE.md', 'docs/media/banner.svg']) assert.match(read(p), new RegExp(`\\b${ALL}[ -](?:tools?|outils)\\b`), p);
  for (const p of TRANSLATED) assert.ok(read(p).includes(` ${VERSION} · ${ALL} `), p);
  assert.match(read('README.md'), new RegExp(`in ${LANGS.length + 1} other languages`));
  assert.match(read('README.md'), new RegExp(`${CALLS.length} tool calls on real files: ${CALLS.length - REFUSED} results, ${REFUSED} expected refusals`));
  assert.match(read('README.fr.md'), new RegExp(`${CALLS.length} appels d’outils sur de vrais fichiers : ${CALLS.length - REFUSED} résultats, ${REFUSED} refus attendus`));
  const tests = [/\| (\d+) tests \(`npm test`\)/.exec(read('README.md'))?.[1], /\| (\d+) essais \(`npm test`\)/.exec(read('README.fr.md'))?.[1], /<td>(\d+) tests<\/td>/.exec(read('docs/index.html'))?.[1]];
  assert.ok(tests[0]); assert.deepEqual(tests, [tests[0], tests[0], tests[0]]);
});

// GitHub's anchors: lower case, punctuation removed, one hyphen per space; repeated titles numbered
function anchors(p: string): Set<string> {
  const s = read(p), out = new Set<string>(), seen = new Map<string, number>();
  for (const m of s.matchAll(/\b(?:id|name)="([^"]+)"/g)) out.add(m[1]);
  if (p.endsWith('.md')) for (const m of s.replace(/^```[\s\S]*?^```/gm, '').matchAll(/^#{1,6} +(.+?) *#*$/gm)) {
    const a = m[1].replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/<[^>]+>/g, '').toLowerCase().replace(/[^\p{L}\p{M}\p{N}\p{Pc}\- ]/gu, '').replace(/ /g, '-'), n = seen.get(a) ?? 0;
    seen.set(a, n + 1); out.add(n ? `${a}-${n}` : a);
  }
  return out;
}
test('links: every relative file, image and anchor of the public pages exists; none leads to a previous name', () => {
  const bad: string[] = []; let files = 0, hashes = 0;
  for (const p of PAGES) {
    const s = read(p).replace(/^```[\s\S]*?^```/gm, '').replace(p.endsWith('.md') ? /`[^`\n]+`/g : /(?!)/g, '');
    for (const m of s.matchAll(/\]\(([^()\s]+)\)|\b(?:src|href|poster)="([^"]+)"/g)) {
      const url = m[1] ?? m[2];
      if (/github\.com\/isneoz1\/(?:revelix|rea)|isneoz1\.github\.io\/revelix/i.test(url)) bad.push(`${p}: ${url} (previous name)`);
      if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(url)) continue;
      const [file, hash] = url.split('#'), target = file ? resolve(ROOT, dirname(p), decodeURIComponent(file)) : join(ROOT, p);
      files++;
      if (!existsSync(target)) { bad.push(`${p}: ${url}`); continue; }
      const rel = target.slice(ROOT.length + 1).replace(/\\/g, '/');
      if (hash && /\.(?:md|html)$/.test(rel) && ++hashes && !anchors(rel).has(decodeURIComponent(hash))) bad.push(`${p}: ${url} (no such anchor)`);
    }
  }
  assert.deepEqual(bad, []);
  assert.ok(files > 500 && hashes > 10, `${files} relative links and ${hashes} anchors checked`);
});

test('shared image: drawn from the current banner, at the size and under the weight GitHub accepts', () => {
  const svg = read('docs/media/banner.svg'), png = readFileSync(join(ROOT, 'docs', 'media', 'social-preview.png'));
  assert.match(svg, />Opsis</); assert.match(svg, /created by NeoZ/); assert.match(svg, new RegExp(`>${ALL} tools`));
  assert.match(previewSvg(svg), /viewBox="0 -120 1280 640"/);
  assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [1280, 640]);
  assert.ok(png.length < 1_000_000, `${png.length} bytes`);
  const at = png.indexOf(`${MARK}\0`, 0, 'latin1');
  assert.equal(png.toString('latin1', at + MARK.length + 1, at + MARK.length + 65), bannerHash(svg), 'run “npm run social”');
});
