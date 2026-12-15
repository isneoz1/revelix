// What is inside: every search tool through nested containers, paths into them, V8 code cache, JSON5, HarmonyOS libraries.
import test from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { Script } from 'node:vm';
import { randomBytes } from 'node:crypto';
import { call, cat, data, put, tar, text, zip } from './helpers.ts';
import { parseJson5 } from '../src/util/json5.ts';
import { identify } from '../src/formats/identify.ts';
import { contents, inside, leftNotes, newLeft, openCarrier, peel } from '../src/archive/contents.ts';
import { v8Versions } from '../src/managed/v8cache.ts';

// Planted facts (built by pieces: no scanner must take this file for a leak)
const KEY = 'AKIA' + 'Q3EGUJXAMP7ZK2LT', TOKEN = 'ghp' + '_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8';
const JS = `const api = "https://api.planted-host.com/v2/users";\nconst key = "${KEY}";\nconst token = "${TOKEN}";\nplanted_marker_string_42 203.0.113.77 planted@planted-host.com\n${'x'.repeat(3000)}\n`;
const AES_SBOX = Buffer.from('637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b27509832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cfd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdbe0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9ee1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16', 'hex');
const NESTED: Record<string, Buffer> = {
  'a.zip': zip({ 'dir/app.js': JS, 'dir/table.bin': AES_SBOX }),
  'b.tgz': gzipSync(tar({ 'package/app.js': JS, 'package/table.bin': AES_SBOX })),
  'c.js.gz': gzipSync(JS),
  'd.tar.gz': gzipSync(tar({ 'inner/a.zip': zip({ 'dir/app.js': JS, 'dir/table.bin': AES_SBOX }) })),
};
for (const [n, b] of Object.entries(NESTED)) put(`nest/${n}`, b);
const RULE = put('nest/r.yar', 'rule planted { strings: $a = "planted_marker_string_42" condition: $a }');

test('every search tool reads the content of nested containers, and says where', async () => {
  const tools: [string, any, RegExp, string[]?][] = [
    ['strings', { filter: 'planted_marker' }, /app\.js|c\.js|0x/], ['search_bytes', { text: 'planted_marker' }, /app\.js|c\.js/], ['iocs', {}, /api\.planted-host\.com/], ['secrets', {}, /AWS|AKIA/], ['yara', { file: RULE }, /planted/],
    ['endpoints', {}, /api\.planted-host\.com/], ['exposure', {}, /AWS|GitHub|AKIA|ghp/], ['triage', {}, /AWS|GitHub/], ['crypto', {}, /AES/, ['a.zip', 'b.tgz', 'd.tar.gz']],
  ];
  for (const f of Object.keys(NESTED)) for (const [tool, args, re, only] of tools) if (!only || only.includes(f)) assert.match(await text(tool, { target: `f/nest/${f}`, ...args }), re, `${tool} on ${f}`);
  // Nothing found: the answer says what was read
  assert.match(await text('search_bytes', { target: 'f/nest/d.tar.gz', text: 'absent_from_everything' }), /2 files read inside this container and 1 nested one/);
});

test('a path through nested containers: unpack, open, and a close name suggested', async () => {
  assert.match(await text('unpack', { target: 'f/nest/d.tar.gz', action: 'read', path: 'inner/a.zip/dir/app.js' }), /planted_marker_string_42/);
  assert.match(await text('unpack', { target: 'f/nest/b.tgz' }), /package\/app\.js/);
  for (const p of ['f/nest/d.tar.gz!inner/a.zip!dir/app.js', 'f/nest/d.tar.gz/inner/a.zip/dir/app.js']) assert.match(JSON.stringify(await data('open', { path: p })), /app\.js/, p);
  await assert.rejects(call('unpack', { target: 'f/nest/a.zip', action: 'read', path: 'dir/ap.js' }), /dir\/app\.js/);
});

test('walker: depth, sizes, passwords, damaged entries and skipped names all said', () => {
  const left = newLeft(), z = zip({ 'a.txt': 'hello world', 'pic.png': cat([0x89], 'PNG\r\n\x1a\n', Buffer.alloc(50)), 'big.bin': Buffer.alloc(5000, 1), 'n.zip': zip({ 'deep.zip': zip({ 'deepest.txt': 'here' }) }) });
  const got = [...contents(z, 'x.zip', left, { maxFile: 4000, skip: /\.png$/, depth: 2 })].map((p) => p.path);
  assert.deepEqual(got, ['a.txt', 'n.zip/deep.zip']);
  const said = leftNotes(left).join('; ');
  assert.match(said, /2 files read/); assert.match(said, /1 file not searched/); assert.match(said, /1 file too large, not read: big\.bin/); assert.match(said, /nested too deeply, searched without being opened: n\.zip\/deep\.zip/);
  // Damaged entry: said, and the others are still read
  const broken = Buffer.from(z); broken.fill(0xff, broken.indexOf('a.txt') + 5, broken.indexOf('a.txt') + 15);
  const l2 = newLeft(); assert.ok([...contents(broken, 'x.zip', l2)].some((p) => p.path === 'n.zip/deep.zip/deepest.txt')); assert.equal(l2.bad.length, 1);
  // Not a container: nothing given, the caller reads the bytes themselves
  assert.deepEqual([...contents(Buffer.from('plain text'), 'x.txt', newLeft())], []);
  const g = gzipSync(tar({ 'lib/a.txt': 'A', 'lib/b.zip': zip({ 'c/d.txt': 'D' }) })), a = peel(openCarrier(g, identify(g, 'x.tgz'), 'x.tgz')!);
  assert.equal(a.type, 'gzip → tar'); assert.equal(inside(a, 'lib/b.zip/c/d.txt')!.read().toString(), 'D'); assert.equal(inside(a, 'LIB/A.TXT')!.read().toString(), 'A'); assert.equal(inside(a, 'nothing.txt'), null);
});

test('V8 code cache: version found from its hash alone, strings, damage said', async () => {
  const src = `function planted_name_${'a'.repeat(3)}(x){ return 'planted text in bytecode ' + x; } planted_name_aaa(1);`, sc = new Script(src); sc.runInThisContext(); const c = sc.createCachedData(); // after a run: functions compiled on demand are in it
  assert.equal(identify(c, 'x.jsc').type, 'v8cache'); assert.equal(identify(c, 'noext').type, 'v8cache');
  assert.ok(v8Versions(c.readUInt32LE(4)).includes(process.versions.v8.replace(/-.*/, '')));
  put('v8/a.jsc', c);
  const r = await data('v8cache', { target: 'f/v8/a.jsc' });
  assert.equal(r.v8_version, process.versions.v8.replace(/-.*/, '')); assert.equal(r.source_length, src.length);
  assert.match(await text('v8cache', { target: 'f/v8/a.jsc', view: 'strings', filter: 'planted text' }), /planted text in bytecode/);
  put('v8/cut.jsc', c.subarray(0, c.length - 40));
  assert.match(await text('v8cache', { target: 'f/v8/cut.jsc' }), /does not match the size of the file/);
  // Random bytes are not taken for a cache
  for (let i = 0; i < 300; i++) assert.notEqual(identify(randomBytes(400), 'x.bin').type, 'v8cache');
});

test('JSON5: comments, trailing commas, bare names, quotes, numbers; errors with their line; no prototype pollution', () => {
  assert.deepEqual(parseJson5(`// one\n{ name: '@ohos/x', /* two */ "v": 0x1F, list: [1, -2.5, .5, +3, 1e3,], s: 'a\\\nb\\x41\\u0042', t: true, n: null, 'k-1': "\\"", $a_1: Infinity, }`), { name: '@ohos/x', v: 31, list: [1, -2.5, 0.5, 3, 1000], s: 'abAB', t: true, n: null, 'k-1': '"', $a_1: Infinity });
  assert.deepEqual(parseJson5('{"a":{"b":[{}]}}'), { a: { b: [{}] } });
  for (const [bad, re] of [['{a:1,\nb:}', /line 2/], ["'open", /unfinished string/], ['{a 1}', /“:” expected/], ['[1 2]', /“,” expected/], ['{} x', /unexpected/], ['alert(1)', /unexpected/], ['', /unexpected end/]] as const) assert.throws(() => parseJson5(bad), re, bad);
  const o = parseJson5('{__proto__:{polluted:1}}'); assert.equal(({} as any).polluted, undefined); assert.ok(Object.hasOwn(o, '__proto__'));
  assert.throws(() => parseJson5('['.repeat(5000)), /nested/);
});

test('HarmonyOS library (.har): identity, dependencies, permissions, native libraries', async () => {
  const har = gzipSync(tar({
    'package/oh-package.json5': `{ // library\n  name: '@planted/lib', version: '1.2.3', description: 'Test library', main: 'Index.ets', author: 'Someone', license: 'MIT', dependencies: { '@ohos/axios': '^2.0.0' }, }`,
    'package/src/main/module.json5': `{ module: { name: 'lib', type: 'har', deviceTypes: ['phone'], requestPermissions: [{ name: 'ohos.permission.INTERNET' }] } }`,
    'package/Index.ets': `export function hello(): string { return 'https://api.planted-host.com/har'; }`,
    'package/libs/arm64-v8a/libplanted.so': Buffer.alloc(64),
  }));
  put('har/lib.har', har);
  assert.equal(identify(har, 'lib.har').type, 'ohpkg');
  const t = await text('harmony', { target: 'f/har/lib.har' });
  for (const w of ['@planted/lib', '1.2.3', '@ohos/axios', 'ohos.permission.INTERNET', 'arm64-v8a']) assert.ok(t.includes(w), `${w} in ${t}`);
  assert.match(await text('endpoints', { target: 'f/har/lib.har' }), /api\.planted-host\.com\/har/);
  // An HTTP archive has the same extension: told apart by its content
  assert.equal(identify(Buffer.from('{"log":{"version":"1.2","entries":[]}}'), 'x.har').type, 'har');
});

test('app: a lone archive, a package and an unknown file all get an answer', async () => {
  put('app/react.zip', zip({ 'index.html': '<div id="root"></div><script src="/static/js/main.js"></script>', 'static/js/main.js': `/** @license React v18.2.0 react-dom.production.min.js */ (function(){/* react-dom */ window.__REACT_DEVTOOLS_GLOBAL_HOOK__})()`, 'package.json': '{"name":"planted-app","dependencies":{"react":"^18.2.0"}}' }));
  assert.match(await text('app', { target: 'f/app/react.zip' }), /react\.zip/);
  put('app/none.zip', zip({ 'readme.txt': 'nothing special' }));
  assert.match(await text('app', { target: 'f/app/none.zip' }), /no recognized|none|No /i);
});
