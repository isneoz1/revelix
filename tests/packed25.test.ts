// Self-contained applications and documents that carry files (3.0): .NET “single-file” bundle, Node.js SEA, Bun --compile
// (the seven published layouts from 1.0 to 1.4), pkg (4.x to yao-pkg), nexe (3 and 4), compiled AutoHotkey, WiX Burn,
// Delphi forms, .NET resources, OneNote, PS2EXE, EMF/WMF metafiles; identification and
// triage regressions. Samples built from the source code of each tool; no proprietary data.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deflateRawSync, gzipSync, brotliCompressSync } from 'node:zlib';
import { data, put, cat, u16, u32, u64, zip, elf64 } from './helpers.ts';
import { identify } from '../src/formats/identify.ts';
import { structured } from '../src/formats/decode.ts';
import { openArchive, packedOf } from '../src/archive/archive.ts';
import { dotnetBundle, nodeSea, bunGraph, pkgVfs, nexeBundle, ahkScript, burnBundle, dfmText, delphi, dotnetResources, oneNote, ps2exe } from '../src/formats/packed.ts';
import { autoitScript, au3Tokens, au3Crypt, mtWords } from '../src/formats/autoit.ts';
import { adler32, crc32 } from '../src/archive/crc.ts';
import { innoSetup, isInnoUninstaller } from '../src/formats/inno.ts';
import { INNO_LAYOUTS } from '../src/formats/innotab.ts';

const i32 = (v: number) => { const b = Buffer.alloc(4); b.writeInt32LE(v); return b; };
const i64 = (v: number | bigint) => { const b = Buffer.alloc(8); b.writeBigInt64LE(BigInt(v)); return b; };
const f64 = (v: number) => { const b = Buffer.alloc(8); b.writeDoubleLE(v); return b; };
/** 7-bit encoded integer (.NET BinaryWriter). */
const v7 = (n: number) => { const o: number[] = []; while (n >= 0x80) { o.push((n & 0x7f) | 0x80); n >>>= 7; } o.push(n); return Buffer.from(o); };
const netStr = (s: string) => { const b = Buffer.from(s, 'utf8'); return cat(v7(b.length), b); };
/** Full read of a result: every announced size must be that of the returned bytes. */
function sizesMatch(files: { path: string; size: number; read: () => Buffer }[]) { for (const f of files) assert.equal(f.read().length, f.size, `size of ${f.path}`); }

// ---------- .NET single-file ----------
test('.NET single-file: v6 manifest, compressed (deflate) and stored entries, runtimeconfig and deps read', () => {
  const deps = Buffer.from(JSON.stringify({ runtimeTarget: { name: '.NETCoreApp,Version=v8.0/linux-x64' }, libraries: { 'app/1.0.0': { type: 'project' }, 'Lib/2.0.0': { type: 'package' } } }));
  const rc = Buffer.from(JSON.stringify({ runtimeOptions: { tfm: 'net8.0', includedFrameworks: [{ name: 'Microsoft.NETCore.App', version: '8.0.1' }], configProperties: { 'System.GC.Server': false } } }));
  const dll = Buffer.from('MZ dummy assembly '.repeat(20)), z = deflateRawSync(deps);
  const host = Buffer.alloc(64); host.write('apphost', 0);
  let off = host.length;
  const ents: { off: number; size: number; csize: number; type: number; path: string; body: Buffer }[] = [];
  for (const [path, type, body, csize] of [['app.dll', 1, dll, 0], ['app.deps.json', 3, z, deps.length], ['app.runtimeconfig.json', 4, rc, 0]] as const) {
    ents.push({ off, size: csize || body.length, csize: csize ? body.length : 0, type, path, body }); off += body.length;
  }
  const hdr = off;
  const manifest = cat(u32(6), u32(0), i32(ents.length), netStr('ID-test'), Buffer.alloc(32), u64(0), ...ents.flatMap((e) => [i64(e.off), i64(e.size), i64(e.csize), Buffer.from([e.type]), netStr(e.path)]));
  host.writeBigInt64LE(BigInt(hdr), 16);
  Buffer.from('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae', 'hex').copy(host, 24);
  const b = cat(host, ...ents.map((e) => e.body), manifest);
  const p = dotnetBundle(b)!;
  assert.equal(p.kind, '.NET single-file');
  assert.equal(p.info.bundle_version, '6.0'); assert.equal(p.info.files, 3); assert.equal(p.info.compressed, 1);
  assert.equal(p.info.target_framework, 'net8.0'); assert.deepEqual(p.info.included_runtime, ['Microsoft.NETCore.App 8.0.1']);
  assert.equal(p.info.deps_target, '.NETCoreApp,Version=v8.0/linux-x64'); assert.deepEqual(p.info.libraries, { project: 1, package: 1 });
  sizesMatch(p.files);
  assert.equal(p.files.find((f) => f.path === 'bundle/app.deps.json')!.read().toString(), deps.toString());
});

// ---------- Node.js SEA ----------
test('Node.js SEA: 10-byte header, resources, engine arguments, flipped fuse', () => {
  const s = (t: string | Buffer) => { const x = Buffer.from(t as any); return cat(u64(x.length), x); };
  const blob = cat(Buffer.from([0x20, 0xda, 0x43, 0x01]), u32(8 | 16), Buffer.from([0, 0]), s('hello.js'), s('console.log("hello")'), u64(1), s('config.json'), s('{"x":1}'), u64(2), s('--max-old-space-size=64'), s('--no-warnings'));
  const b = cat(Buffer.from('node runtime NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1 '), Buffer.alloc(64), blob);
  const p = nodeSea(b)!;
  assert.equal(p.kind, 'Node.js SEA');
  assert.equal(p.info.main_file, 'hello.js'); assert.equal(p.info.fuse, 'flipped (the blob is used)');
  assert.deepEqual(p.info.options, ['resources', 'engine arguments']);
  assert.deepEqual(p.info.engine_arguments, ['--max-old-space-size=64', '--no-warnings']);
  assert.deepEqual(p.files.map((f) => f.path), ['sea/hello.js', 'sea-resources/config.json']);
  sizesMatch(p.files);
});

// ---------- Bun --compile: the seven published layouts ----------
interface L { off: 24 | 32; rec: number; nsp: number; enc?: number; ld: number; fmt?: number; side?: number; flags?: boolean; label: string }
const LAYOUTS: Record<string, L> = {
  l7: { off: 32, rec: 52, nsp: 6, enc: 48, ld: 49, fmt: 50, side: 51, flags: true, label: '1.3.9 and later' },
  l6: { off: 32, rec: 36, nsp: 4, enc: 32, ld: 33, fmt: 34, side: 35, flags: true, label: '1.3.3 to 1.3.8' },
  l5: { off: 32, rec: 36, nsp: 4, enc: 32, ld: 33, fmt: 34, side: 35, label: '1.2.21 to 1.3.2' },
  l4: { off: 24, rec: 36, nsp: 4, enc: 32, ld: 33, fmt: 34, side: 35, label: '1.2.17 to 1.2.20' },
  l3: { off: 24, rec: 36, nsp: 4, enc: 32, ld: 33, fmt: 34, label: '1.1.30 to 1.2.16' },
  l2: { off: 24, rec: 28, nsp: 3, enc: 24, ld: 25, label: '1.1.22 to 1.1.29' },
  l1: { off: 24, rec: 28, nsp: 3, ld: 24, label: '1.0.0 to 1.1.21' },
};
// Loaders: jsonc is inserted at 7 starting with 1.2.5
const OLD = { js: 1, json: 6, wasm: 8, napi: 9, text: 12 }, NEW = { js: 1, json: 6, wasm: 9, napi: 10, text: 13 };
function bunExe(L: L, recent: boolean, version: string | null, o: { utf16?: boolean; flags?: number; extra?: (n: number, internal: { off: number; len: number }) => Buffer; argv?: string } = {}): Buffer {
  const ld = recent ? NEW : OLD;
  const mods = [
    { name: 'B:/~BUN/root/app.js', body: Buffer.from('console.log("app")'), loader: ld.js, enc: 1, fmt: 1 },
    { name: 'B:/~BUN/root/data.json', body: Buffer.from('{"a":1}'), loader: ld.json, enc: 0 },
    { name: 'B:/~BUN/root/lib.wasm', body: Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]), loader: ld.wasm, enc: 0 },
    { name: 'B:/~BUN/root/native.node', body: Buffer.from('ELF native module'), loader: ld.napi, enc: 0 },
    { name: 'B:/~BUN/root/notes.txt', body: Buffer.from('some notes'), loader: ld.text, enc: 1 },
  ];
  const parts: Buffer[] = []; let len = 0;
  const putB = (d: Buffer) => { const p = { off: len, len: d.length }; parts.push(d); len += d.length; return p; };
  const recs = mods.map((m, k) => {
    const name = putB(Buffer.from(m.name));
    let contents: { off: number; len: number };
    if (o.utf16 && k === 4) { if (len % 2) putB(Buffer.alloc(1)); contents = putB(Buffer.from('accented notes: café ✓', 'utf16le')); } else contents = putB(m.body);
    const sm = k === 0 ? putB(Buffer.from('{"version":3}')) : { off: 0, len: 0 }, bc = k === 0 && L.nsp >= 4 ? putB(Buffer.from('bytecode')) : { off: 0, len: 0 };
    return { ptrs: [name, contents, sm, bc, { off: 0, len: 0 }, { off: 0, len: 0 }].slice(0, L.nsp), m, utf16: !!(o.utf16 && k === 4) };
  });
  const argv = o.argv ? putB(Buffer.from(o.argv)) : { off: 0, len: 0 };
  // Bytecode of an internal module: stored with the other data, before the module table
  const internal = o.extra ? putB(Buffer.from('bytecode-builtin')) : { off: 0, len: 0 };
  const table = Buffer.alloc(mods.length * L.rec, 0xaa); // uninitialized padding bytes: 0xAA, ignored when reading
  recs.forEach((r, k) => {
    const at = k * L.rec;
    r.ptrs.forEach((p, j) => { table.writeUInt32LE(p.off, at + 8 * j); table.writeUInt32LE(p.len, at + 8 * j + 4); });
    if (L.enc !== undefined) table[at + L.enc] = r.utf16 ? 2 : r.m.enc;
    table[at + L.ld] = r.m.loader;
    if (L.fmt !== undefined) table[at + L.fmt] = r.m.fmt ?? 0;
    if (L.side !== undefined) table[at + L.side] = 0;
  });
  const tbl = putB(table);
  if (o.extra) putB(o.extra(mods.length, internal));
  const off = Buffer.alloc(L.off, 0xaa);
  off.writeBigUInt64LE(BigInt(len), 0); off.writeUInt32LE(tbl.off, 8); off.writeUInt32LE(tbl.len, 12); off.writeUInt32LE(0, 16);
  if (L.off === 32) { off.writeUInt32LE(argv.off, 20); off.writeUInt32LE(argv.len, 24); if (L.flags) off.writeUInt32LE(o.flags ?? 0, 28); }
  const prefix = Buffer.from(`MZ dummy engine ${version ? `Bun v${version} (0123abc) ` : 'no banner '}`.padEnd(256, '.'));
  return cat(prefix, ...parts, off, '\n---- Bun! ----\n');
}
const CASES: [keyof typeof LAYOUTS, boolean, string][] = [['l7', true, '1.4.4'], ['l6', true, '1.3.5'], ['l5', true, '1.3.0'], ['l4', true, '1.2.19'], ['l3', true, '1.2.8'], ['l3', false, '1.1.43'], ['l2', false, '1.1.26'], ['l1', false, '1.1.20']];
for (const [k, recent, ver] of CASES) {
  test(`Bun ${ver}: “${LAYOUTS[k].label}” layout, ${recent ? 'recent' : 'pre-1.2.5'} loaders, with and without a version banner`, () => {
    for (const withVersion of [true, false]) {
      const p = bunGraph(bunExe(LAYOUTS[k], recent, withVersion ? ver : null, { argv: LAYOUTS[k].off === 32 ? '--smol' : undefined }))!;
      assert.equal(p.kind, 'Bun');
      assert.match(p.info.layout, new RegExp(LAYOUTS[k].label));
      assert.equal(p.info.modules, 5);
      assert.deepEqual(p.info.by_loader, { js: 1, json: 1, wasm: 1, napi: 1, text: 1 }, `loaders (${withVersion ? 'with' : 'without'} version)`);
      if (withVersion) { assert.equal(p.info.bun_version, ver); assert.deepEqual(p.anomalies, []); }
      if (LAYOUTS[k].off === 32) assert.equal(p.info.arguments, '--smol');
      sizesMatch(p.files);
      assert.equal(p.files.find((f) => f.path === 'bun/app.js')!.read().toString(), 'console.log("app")');
      assert.ok(p.files.some((f) => f.path === 'bun/app.js.bun-sourcemap'));
    }
  });
}
test('Bun 1.4: UTF-16 source returned as UTF-8 (right size), tables that follow the modules (hashes, internal bytecode, startup)', () => {
  const flags = 1 | 2 | 16 | 32 | 64 | 256;
  const extra = (n: number, bc: { off: number; len: number }) => cat(...Array.from({ length: n }, (_, k) => u32(k % 2 ? 0x1234 : 0)), u32(1), u32(7), u32(bc.off), u32(bc.len), u32(2));
  const p = bunGraph(bunExe(LAYOUTS.l7, true, '1.4.4', { utf16: true, flags, extra }))!;
  const txt = p.files.find((f) => f.path === 'bun/notes.txt')!;
  assert.equal(txt.read().toString('utf8'), 'accented notes: café ✓'); assert.equal(txt.size, Buffer.byteLength('accented notes: café ✓'));
  assert.equal(p.info.list.find((m: any) => m.name.endsWith('notes.txt')).encoding, 'UTF-16');
  assert.equal(p.info.source_hashes, 2); assert.deepEqual(p.info.internal_module_bytecode, { modules: 1, bytes: 16 }); assert.equal(p.info.startup_modules, 2);
  assert.ok(p.files.some((f) => f.path === 'bun-internal/7.jsc'));
  assert.deepEqual(p.info.options, ['no default .env', 'no bunfig', 'contiguous source', 'source hashes', 'bytecode of internal modules', 'startup modules counted']);
  sizesMatch(p.files);
});
test('Bun without a banner: the match between extensions and loaders picks the right numbering, and the anomaly says so', () => {
  const p = bunGraph(bunExe(LAYOUTS.l3, false, null))!;
  assert.match(p.anomalies.join(' '), /Bun version not found/);
  assert.match(p.anomalies.join(' '), /before 1\.2\.5/);
  const q = bunGraph(bunExe(LAYOUTS.l3, true, null))!;
  assert.match(q.anomalies.join(' '), /1\.2\.5 and later/);
});

// ---------- pkg ----------
function pkgExe(template: 'yao' | 'v4', comp: 0 | 1 | 2): Buffer {
  const enc = (d: Buffer) => (comp === 1 ? gzipSync(d) : comp === 2 ? brotliCompressSync(d) : d);
  const v8 = Buffer.alloc(64, 7); v8.writeUInt32LE(0xc0de0123, 0); v8.writeUInt32LE(0x11223344, 4); v8.writeUInt32LE(1234, 8);
  const stripes: [string, number, Buffer][] = [
    ['/snapshot/app/index.js', 0, v8], ['/snapshot/app/index.js', 3, Buffer.from('{"size":1168,"isFileValue":true}')],
    ['/snapshot/app/data.txt', 1, Buffer.from('hello pkg')], ['/snapshot/app', 2, Buffer.from('["index.js","data.txt"]')],
  ];
  const dict: Record<string, string> = template === 'yao' && comp ? { '': '0', snapshot: '1', app: '2', 'index.js': '3', 'data.txt': '4', link: '5' } : {};
  const key = (p: string) => (Object.keys(dict).length ? p.split('/').map((x) => dict[x]).join('/') : p);
  const vfs: Record<string, Record<number, [number, number]>> = {}, payload: Buffer[] = [];
  let track = 0;
  for (const [p, s, d] of stripes) { const z = enc(d); (vfs[key(p)] ??= {})[s] = [track, z.length]; payload.push(z); track += z.length; }
  const base = Buffer.alloc(4096, 0x2e);
  base.write('https://nodejs.org/download/release/v18.5.0/node-v18.5.0-headers.tar.gz', 100, 'latin1');
  base.write(String(base.length).padEnd(22, ' '), 1000, 'latin1'); base.write(String(track).padEnd(18, ' '), 2000, 'latin1');
  const head = '(function(process, require, console, EXECPATH_FD, PAYLOAD_POSITION, PAYLOAD_SIZE) { ';
  const prelude = template === 'yao'
    ? `${head}return (function (REQUIRE_COMMON, REQUIRE_SHARED, VIRTUAL_FILESYSTEM, DEFAULT_ENTRYPOINT, SYMLINKS, DICT, DOCOMPRESS) {\n  // bootstrap\n})(function (exports) {\n// common\n},\n(function () { var module = { exports: {} };\n// shared\nreturn module.exports; })(),\n${JSON.stringify(vfs)}\n,\n${JSON.stringify('/snapshot/app/index.js')}\n,\n${JSON.stringify({ [key('/snapshot/app/link')]: key('/snapshot/app') })}\n,\n${JSON.stringify(dict)}\n,\n${comp}\n);\n})`
    : `${head}return (function (REQUIRE_COMMON, VIRTUAL_FILESYSTEM, DEFAULT_ENTRYPOINT) { // bootstrap\n})(function (exports) {\n// common\n},\n${JSON.stringify(vfs)}\n,\n${JSON.stringify('/snapshot/app/index.js')}\n);\n})`;
  return cat(base, ...payload, prelude, Buffer.from([0, 1, 2, 3]));
}
test('pkg (yao-pkg): path dictionary, Brotli and gzip, V8 bytecode (source length), symbolic link, confirmed positions', () => {
  for (const comp of [2, 1] as const) {
    const p = pkgVfs(pkgExe('yao', comp))!;
    assert.equal(p.kind, 'pkg'); assert.equal(p.info.generation, 'yao-pkg (recent versions)');
    assert.equal(p.info.compression, comp === 2 ? 'Brotli' : 'gzip'); assert.equal(p.info.node, '18.5.0');
    assert.equal(p.info.payload.confirmed, true); assert.equal(p.info.entry_point, '/snapshot/app/index.js');
    assert.equal(p.info.sources, 0); assert.equal(p.info.bytecode_only, 1); assert.equal(p.info.other_files, 1); assert.equal(p.info.folders, 1);
    assert.deepEqual(p.info.symlinks, { '/snapshot/app/link': '/snapshot/app' });
    assert.equal(p.info.list.find((x: any) => x.path === '/snapshot/app/index.js').original_source, '1234 characters');
    assert.equal(p.files.find((f) => f.path === 'pkg/app/data.txt')!.read().toString(), 'hello pkg');
    assert.deepEqual(p.anomalies, []);
    sizesMatch(p.files);
  }
});
test('pkg 4.x: two values at the end of the prelude, no compression', () => {
  const p = pkgVfs(pkgExe('v4', 0))!;
  assert.equal(p.info.generation, 'pkg 4.x'); assert.equal(p.info.compression, 'none'); assert.equal(p.info.payload.confirmed, true);
  assert.deepEqual(p.files.map((f) => f.path).sort(), ['pkg/app/data.txt', 'pkg/app/index.js.jsc', 'pkg/prelude.js']);
  sizesMatch(p.files);
});

// ---------- nexe ----------
test('nexe 3 (index in the launch code) and nexe 4 (ZIP archive)', () => {
  const base = Buffer.from('node binary https://nodejs.org/download/release/v14.15.3/node-v14.15.3-headers.tar.gz ...');
  const code = Buffer.from('process.__nexe = {"resources":{"./app.js":[0,13],"./data/x.txt":[13,3]}};\nconst path = require("path"); const entry = path.resolve(path.dirname(process.execPath),"./app.js")\n');
  const res = Buffer.from('console.log()abc');
  const p = nexeBundle(cat(base, code, res, '<nexe~~sentinel>', f64(code.length), f64(res.length)))!;
  assert.equal(p.kind, 'nexe'); assert.match(p.info.generation, /nexe 3/); assert.equal(p.info.node, '14.15.3'); assert.equal(p.info.entry_point, './app.js');
  assert.deepEqual(p.files.map((f) => f.path), ['nexe/launcher.js', 'nexe/app.js', 'nexe/data/x.txt']);
  assert.equal(p.files[2].read().toString(), 'abc'); sizesMatch(p.files);
  const z = zip({ '/snapshot/app.js': 'console.log(4)' }), code4 = Buffer.from('// nexe 4 bootstrap\n');
  const q = nexeBundle(cat(base, code4, z, '<nexe~~sentinel>', f64(code4.length), f64(z.length)), (d) => openArchive(d, 'zip', 'x.zip')!.entries.map((e) => ({ path: e.path, size: e.size, read: e.read })))!;
  assert.match(q.info.generation, /nexe 4/);
  assert.equal(q.files.find((f) => f.path === 'nexe/app.js')!.read().toString(), 'console.log(4)');
});

// ---------- integration: open, decode, unpack, triage tools on an ELF that carries an application ----------
test('open, decode, unpack and triage recognize a carried application (pkg in an ELF)', async () => {
  const f = put('app-pkg.elf', elf64(62, Buffer.from([0xc3]), { data: pkgExe('yao', 2) }));
  const o = await data('open', { path: f });
  // The package is shifted in the ELF: the injected positions no longer match, and this is stated (an anomaly)
  assert.deepEqual(o.bundled_app, { kind: 'pkg', files: 3, anomalies: 1 });
  const d = await data('decode', { target: f });
  assert.equal(d.format, 'pkg executable (Node.js and virtual file system)');
  const t = await data('triage', { target: f });
  assert.match(JSON.stringify(t), /pkg \(Node\.js\)/);
});

// ---------- AutoHotkey ----------
test('compiled AutoHotkey: script, generation from #Requires, compiler, commands and addresses, added files', () => {
  const script = Buffer.from('; <COMPILER: v1.1.37.02>\r\n#Requires AutoHotkey v2.0\r\nRun "notepad.exe"\r\nDownload "https://example.invalid/x.bin", "x.bin"\r\n');
  const b = cat(Buffer.alloc(64), script, 'ICONDATA');
  const pe: any = { resources: [{ type: 'RCDATA', name: '>AUTOHOTKEY SCRIPT<', off: 64, size: script.length }, { type: 'RCDATA', name: 'EXTRA.BIN', off: 64 + script.length, size: 8 }], sections: [] };
  const p = ahkScript(b, pe)!;
  assert.equal(p.kind, 'AutoHotkey');
  assert.equal(p.info.generation, 'AutoHotkey v2.0 (#Requires directive)');
  assert.equal(p.info.compiler, 'Ahk2Exe run under AutoHotkey v1.1.37.02');
  assert.deepEqual(p.info.notable_commands, { Run: 1, Download: 1 }); assert.deepEqual(p.info.addresses, ['https://example.invalid/x.bin']);
  assert.deepEqual(p.files.map((f) => f.path), ['script.ahk', 'files/EXTRA.BIN']); sizesMatch(p.files);
});

// ---------- WiX Burn ----------
test('WiX Burn: .wixburn section, containers, manifest, contents under their real names and without duplicates', () => {
  const manifest = Buffer.from('<BurnManifest><UX><Payload Id="ba" FilePath="ba.dll" SourcePath="u0" /></UX><Registration Id="{1}" ExecutableName="setup.exe" PerMachine="yes" Version="1.2.3"><Arp DisplayName="Revelix Test" Publisher="Revelix" /></Registration><Chain><MsiPackage Id="core" Version="1.0.0" ProductCode="{2}" Vital="yes" Permanent="no" InstallCondition="VersionNT64" /></Chain><Payload Id="p1" FilePath="core.msi" FileSize="5" SourcePath="a0" Container="WixAttachedContainer" Packaging="embedded" Hash="abcd" /></BurnManifest>');
  const b = Buffer.alloc(1024 + 100 + 50);
  cat(u32(0x00f14300), u32(2), Buffer.from('00112233445566778899aabbccddeeff', 'hex'), u32(1024), u32(0), u32(0), u32(0), u32(1), u32(2), u32(100), u32(50)).copy(b, 512);
  const pe: any = { sections: [{ name: '.wixburn', raw: 512, rsize: 56 }], resources: [] };
  const p = burnBundle(b, pe, (d) => (d.length === 100 ? [{ path: '0', size: manifest.length, read: () => manifest }, { path: 'u0', size: 4, read: () => Buffer.from('BA!!') }] : [{ path: 'a0', size: 5, read: () => Buffer.from('MSI!!') }]))!;
  assert.equal(p.kind, 'WiX Burn'); assert.equal(p.info.bundle, '{33221100-5544-7766-8899-AABBCCDDEEFF}');
  assert.equal(p.info.registration.name, 'Revelix Test'); assert.equal(p.info.packages[0].type, 'Msi'); assert.equal(p.info.packages[0].condition, 'VersionNT64');
  assert.deepEqual(p.files.map((f) => f.path), ['burn-manifest.xml', 'interface/ba.dll', 'payloads/core.msi']);
  assert.deepEqual(p.anomalies, []); sizesMatch(p.files);
});

// ---------- Delphi ----------
const sh = (s: string) => cat([s.length], s);
test('Delphi: binary TPF0 form rendered as text, event handlers, PACKAGEINFO units', () => {
  const dfm = cat('TPF0', sh('TForm1'), sh('Form1'), sh('Caption'), [6], sh('Test'), sh('OnCreate'), [7], sh('FormCreate'), sh('Left'), [3], u16(100), [0], sh('TButton'), sh('Button1'), sh('OnClick'), [7], sh('Button1Click'), [0], [0], [0]);
  const t = dfmText(dfm);
  assert.equal(t.text, "object Form1: TForm1\n  Caption = 'Test'\n  OnCreate = FormCreate\n  Left = 100\n  object Button1: TButton\n    OnClick = Button1Click\n  end\nend\n");
  assert.deepEqual(t.events, [{ component: 'Form1', event: 'OnCreate', method: 'FormCreate' }, { component: 'Button1', event: 'OnClick', method: 'Button1Click' }]);
  const pinfo = cat(u32(0), u32(1), [0x12], 'rtl\0', u32(2), [0, 0], 'Unit1\0', [0, 0], 'SysUtils\0');
  const b = cat(dfm, pinfo, 'DVCLALxx');
  const pe: any = { resources: [{ type: 'RCDATA', name: 'TFORM1', off: 0, size: dfm.length }, { type: 'RCDATA', name: 'PACKAGEINFO', off: dfm.length, size: pinfo.length }, { type: 'RCDATA', name: 'DVCLAL', off: dfm.length + pinfo.length, size: 8 }] };
  const p = delphi(b, pe)!;
  assert.equal(p.info.units, 2); assert.deepEqual(p.info.required_packages, ['rtl']); assert.equal(p.info.dvclal, 'present (VCL license)');
  assert.deepEqual(p.files.map((f) => f.path), ['forms/TFORM1.dfm']); sizesMatch(p.files);
});

// ---------- .NET resources ----------
test('.NET resources (.resources): string, boolean, integer, decimal, date, duration, bytes, serialized object', () => {
  const ticks = BigInt(Date.UTC(2024, 0, 2, 3, 4, 5)) * 10000n + 621355968000000000n;
  const vals: [string, number, Buffer][] = [
    ['Title', 1, netStr('Hello')], ['Active', 2, Buffer.from([1])], ['Count', 8, i32(42)],
    ['Price', 14, cat(u32(12345), u32(0), u32(0), u32(2 << 16))], ['Date', 15, u64(ticks | (1n << 62n))], ['Duration', 16, i64(150_000_000)],
    ['Bytes', 0x20, cat(i32(3), [1, 2, 3])], ['Object', 0x40, Buffer.from([0xaa, 0xbb])],
  ];
  const types = ['System.Drawing.Size, System.Drawing'];
  const hdrStrings = cat(netStr('System.Resources.ResourceReader, mscorlib'), netStr('System.Resources.RuntimeResourceSet'));
  let head = cat(u32(0xbeefcace), u32(1), u32(hdrStrings.length), hdrStrings, u32(2), i32(vals.length), i32(types.length), ...types.map(netStr));
  while (head.length % 8) head = cat(head, 'P');
  const datas: Buffer[] = [], names: Buffer[] = [], pos: number[] = [];
  let dOff = 0, nOff = 0;
  for (const [n, tc, body] of vals) { const e = cat(v7(tc), body); datas.push(e); const nb = Buffer.from(n, 'utf16le'), ne = cat(v7(nb.length), nb, i32(dOff)); pos.push(nOff); names.push(ne); nOff += ne.length; dOff += e.length; }
  const before = head.length + 4 * vals.length * 2 + 4, dataStart = before + nOff;
  const d = cat(head, ...vals.map(() => i32(0)), ...pos.map(i32), i32(dataStart), ...names, ...datas);
  const r = dotnetResources(d)!;
  const by = Object.fromEntries(r.entries.map((e) => [e.name, e]));
  assert.equal(by.Title.value, 'Hello'); assert.equal(by.Active.value, 'true'); assert.equal(by.Count.value, '42');
  assert.equal(by.Price.value, '123.45'); assert.equal(by.Date.value, '2024-01-02T03:04:05Z'); assert.equal(by.Duration.value, '15 s');
  assert.deepEqual([...by.Bytes.read!()], [1, 2, 3]); assert.equal(by.Object.type, 'System.Drawing.Size, System.Drawing'); assert.deepEqual([...by.Object.read!()], [0xaa, 0xbb]);
  assert.deepEqual(r.anomalies, []);
});

// ---------- OneNote ----------
test('OneNote: buried files (FileDataStoreObject), padding up to the end GUID', () => {
  const png = cat(Buffer.from('89504e470d0a1a0a', 'hex'), 'IHDRxx'), other = Buffer.from('12345678');
  const fdso = (x: Buffer) => { const pad = (8 - ((36 + x.length) % 8)) % 8; return cat(Buffer.from('e716e3bd65261145a4c48d4d0b7a9eac', 'hex'), u64(x.length), u32(0), u64(0), x, Buffer.alloc(pad), Buffer.from('22a7fb71790f0b4abb13899256426b24', 'hex')); };
  const b = cat(Buffer.from('e4525c7b8cd8a74daeb15378d02996d3', 'hex'), Buffer.alloc(48), fdso(png), fdso(other));
  assert.equal(identify(b, 'x.one').type, 'one');
  const p = oneNote(b, (d) => identify(d, ''));
  assert.equal(p.files.length, 2); assert.equal(p.files[0].path, 'files/0.png'); assert.deepEqual(p.anomalies, []); sizesMatch(p.files);
});

// ---------- PS2EXE ----------
test('PS2EXE: script, embedded files and their drop path, visible options; original version in Base64', () => {
  const script = Buffer.from('\ufeffWrite-Host "Hello"\r\nInvoke-WebRequest https://example.invalid\r\n');
  const p = ps2exe(['ModuleNameSpace.MainApp', 'ModuleNameSpace.MainModule'], [{ name: 'tool.ps1', read: () => script }, { name: 'config.json', read: () => Buffer.from('{"a":1}') }], ['%TEMP%\\config.json', '.\\', 'config.json', "Error creating '", "'\r\n"], { gui: true, admin: true, version: { FileDescription: 'Tool', ProductName: 'Tool' } })!;
  assert.match(p.info.generation, /MScholtes/);
  assert.deepEqual(p.info.scripts, [{ file: 'script/tool.ps1', size: script.length }]);
  assert.deepEqual(p.info.embedded_files, [{ resource: 'config.json', size: 7, repository: '%TEMP%\\config.json' }]);
  assert.deepEqual(p.info.visible_options, { no_console: true, requires_admin: true });
  assert.match(p.info.script_start, /^Write-Host/); assert.equal(p.info.lines, 3);
  const old = ps2exe(['ik.PowerShell.PS2EXEHost'], [], [Buffer.from('Write-Output "original PS2EXE version, script encoded in Base64"').toString('base64')])!;
  assert.match(old.info.generation, /Ingo Karstein/); assert.match(old.files[0].read().toString(), /original PS2EXE version/);
  const guess = ps2exe(['ModuleNameSpace.MainApp'], [{ name: 'script.txt', read: () => Buffer.from('Get-Date') }], [])!;
  assert.match(guess.anomalies[0], /assumed/);
});

// ---------- EMF / WMF ----------
test('EMF: header, description, EMF+, end record, bytes after the end', () => {
  const desc = Buffer.from('Revelix\u0000Test\u0000\u0000\u0000\u0000', 'utf16le'), hsize = 108 + desc.length; // records are multiples of 4 bytes
  const h = Buffer.alloc(hsize);
  h.writeUInt32LE(1, 0); h.writeUInt32LE(hsize, 4); h.writeInt32LE(10, 16); h.writeInt32LE(10, 20); h.write(' EMF', 40, 'latin1'); h.writeUInt32LE(0x10000, 44);
  h.writeUInt32LE(3, 52); h.writeUInt16LE(1, 56); h.writeUInt32LE(desc.length / 2, 60); h.writeUInt32LE(108, 64); h.writeInt32LE(1920, 72); h.writeInt32LE(1080, 76); h.writeInt32LE(508, 80); h.writeInt32LE(286, 84);
  desc.copy(h, 108);
  const comment = cat(u32(70), u32(20), u32(8), u32(0x2b464d45), u32(0)), eof = cat(u32(14), u32(20), u32(0), u32(16), u32(20));
  h.writeUInt32LE(hsize + comment.length + eof.length, 48);
  const b = cat(h, comment, eof, 'XTRA');
  assert.equal(identify(b, 'x.emf').type, 'emf');
  const r = structured(b, 'emf', 'x.emf');
  assert.equal(r.records_read, 3); assert.equal(r.emf_plus_comments, 1); assert.deepEqual(r.description, ['Revelix', 'Test']);
  assert.deepEqual(r.by_type, { HEADER: 1, COMMENT: 1, EOF: 1 }); assert.equal(r.bytes_after_end, 4);
});
test('WMF: placeable header (checksum) and SETABORTPROC escape flagged', () => {
  const ph = cat(u32(0x9ac6cdd7), u16(0), u16(0), u16(0), u16(100), u16(100), u16(1440), u32(0));
  let x = 0; for (let i = 0; i < 10; i++) x ^= ph.readUInt16LE(i * 2);
  const meta = cat(u16(1), u16(9), u16(0x0300), u32(9 + 4 + 3), u16(0), u32(4), u16(0));
  const b = cat(ph, u16(x), meta, u32(4), u16(0x0626), u16(9), u32(3), u16(0));
  assert.equal(identify(b, 'x.wmf').type, 'wmf');
  const r = structured(b, 'wmf', 'x.wmf');
  assert.equal(r.checksum, 'valid'); assert.equal(r.records_read, 2);
  assert.match(r.alerts[0], /SETABORTPROC.*CVE-2005-4560/);
});

// ---------- identification and triage regressions ----------
test('identify: plain text is no longer taken for a ZOO archive, an MP3, bzip2 or SWF; real signatures are still recognized', () => {
  for (const s of ['Zoom in to see more details of the picture.', 'ID3 tags are metadata containers.', 'BZh is the bzip2 prefix, explained here.', 'FWS: fast web service notes', 'ORC is a columnar format'])
    assert.ok(!/^(zoo|mp3|bzip2|swf|orc)$/.test(identify(Buffer.from(s), 'note.txt').type), s);
  const zoo = Buffer.alloc(64); zoo.write('ZOO 2.10 Archive.\x1a', 0, 'latin1'); Buffer.from('dca7c4fd', 'hex').copy(zoo, 20);
  assert.equal(identify(zoo, 'a.zoo').type, 'zoo');
  assert.equal(identify(cat('ID3', [3, 0, 0, 0, 0, 2, 1], Buffer.alloc(300)), 'a.mp3').type, 'mp3');
  assert.equal(identify(cat('BZh9', Buffer.from('314159265359', 'hex'), Buffer.alloc(40)), 'a.bz2').type, 'bzip2');
});
test('triage: “COMPRESSED”, “Electronic”, “Centauri” no longer suggest MPRESS, Electron, Tauri or Squirrel', async () => {
  const f = put('words.elf', elf64(62, Buffer.from([0xc3]), { data: Buffer.from('COMPRESSED Electronic Centauri squirrel DECOMPRESS\0') }));
  await data('open', { path: f });
  const t = await data('triage', { target: f });
  assert.doesNotMatch(JSON.stringify(t.packers ?? []), /MPRESS|Electron|Tauri|Squirrel/);
});
test('packedOf: nothing on an ordinary executable', () => {
  assert.equal(packedOf(elf64(62, Buffer.from([0xc3]), { data: Buffer.from('nothing to carry') }), 'elf'), null);
});

// ---------- AutoIt (EA05, EA06, JB01) ----------
test('AutoIt: MT19937 core matching the reference values (seed 5489: first 5 and 10,000th)', () => {
  const std = (y: number) => { y ^= y >>> 11; y = (y ^ ((y << 7) & 0x9d2c5680)) >>> 0; y = (y ^ ((y << 15) & 0xefc60000)) >>> 0; return (y ^ (y >>> 18)) >>> 0; };
  const w = mtWords(5489, 10000, std);
  assert.deepEqual(w.slice(0, 5), [3499211612, 581869302, 3890346734, 3586334585, 545404204]);
  assert.equal(w[9999], 4123659995);
});
/** Token string (length, then UTF-16 characters combined with the length by exclusive OR). */
const au3Str = (s: string) => { const k = s.length, b = Buffer.alloc(4 + 2 * k); b.writeUInt32LE(k, 0); for (let i = 0; i < k; i++) b.writeUInt16LE(s.charCodeAt(i) ^ k, 4 + 2 * i); return b; };
/** Tokens of a small script: Func, If … Then Return SetError(1, 0, -1), $B = $A - 1, MsgBox, EndFunc (+ extra lines). */
function au3Tok(extra: Buffer[] = []): Buffer {
  const kw = (id: number) => cat([0], i32(id)), fn = (id: number) => cat([1], i32(id)), int = (v: number) => cat([5], i32(v)), op = (c: number) => Buffer.from([c]), eol = Buffer.from([0x7f]);
  return cat(u32(5 + extra.length),
    kw(32), [0x34], au3Str('TEST'), op(0x47), [0x33], au3Str('A'), op(0x48), eol,
    kw(4), [0x33], au3Str('A'), op(0x41), int(0), kw(5), kw(34), fn(287), op(0x47), int(1), op(0x40), int(0), op(0x40), op(0x49), int(-1), op(0x48), eol,
    [0x33], au3Str('B'), op(0x41), [0x33], au3Str('A'), op(0x49), int(-1), eol,
    fn(249), op(0x47), int(0), op(0x40), [0x36], au3Str('Title "x"'), op(0x40), [0x33], au3Str('B'), op(0x48), eol,
    kw(33), eol, ...extra);
}
test('AutoIt: decompiled tokens, indentation, negative constants, doubled quotes', () => {
  const r = au3Tokens(au3Tok());
  assert.equal(r.error, undefined); assert.equal(r.lines, 5);
  assert.equal(r.text, 'Func TEST($A)\r\n\tIf $A = 0 Then Return SetError(1, 0, -1)\r\n\t$B = $A - 1\r\n\tMsgBox(0, "Title ""x""", $B)\r\nEndFunc\r\n');
  const cut = au3Tokens(au3Tok().subarray(0, 40));
  assert.match(cut.error!, /truncated/);
});
/** AutoIt LZSS stream: 3 literals, a 3-byte copy at distance 3, then literals. */
function au3Lzss(kind: 'EA05' | 'EA06', text: string): Buffer {
  const lit = kind === 'EA06' ? 1 : 0, bits: number[] = [];
  const put = (v: number, n: number) => { for (let i = n - 1; i >= 0; i--) bits.push((v >> i) & 1); };
  for (const c of Buffer.from(text.slice(0, 3))) { put(lit, 1); put(c, 8); }
  put(1 - lit, 1); put(3, 15); put(0, 2);
  for (const c of Buffer.from(text.slice(6))) { put(lit, 1); put(c, 8); }
  while (bits.length % 8) bits.push(0);
  const body = Buffer.alloc(bits.length / 8);
  bits.forEach((x, i) => { if (x) body[i >> 3] |= 0x80 >> (i & 7); });
  const h = Buffer.alloc(8); h.write(kind, 0, 'latin1'); h.writeUInt32BE(text.length, 4);
  return cat(h, body);
}
function au3Container(kind: 'EA05' | 'EA06', entries: { sub: string; name: string; data: Buffer; compressed: boolean }[]): Buffer {
  const ea06 = kind === 'EA06', crypt = (d: Buffer, k: number) => au3Crypt(ea06 ? 'lame' : 'mt', d, k >>> 0);
  const K = ea06 ? { type: 0x18ee, sub: [0xadbc, 0xb33f], name: [0xf820, 0xf479], size: 0x87bc, crc: 0xa685, content: 0x2477 } : { type: 0x16fa, sub: [0x29bc, 0xa25e], name: [0x29ac, 0xf25e], size: 0x45aa, crc: 0xc3d2, content: 0x22af };
  const check = Buffer.from('0123456789abcdef'), sum = ea06 ? 0 : [...check].reduce((a, x) => a + x, 0);
  const str = (s: string, k: number[]) => { const n = s.length, raw = Buffer.from(s, ea06 ? 'utf16le' : 'latin1'); return cat(u32((n ^ k[0]) >>> 0), crypt(raw, n + k[1])); };
  const parts: Buffer[] = [Buffer.from('a3484bbe986c4aa9994c530a86d6487d', 'hex'), Buffer.from('AU3!' + kind), check];
  for (const e of entries) {
    const enc = crypt(e.data, sum + K.content);
    parts.push(crypt(Buffer.from('FILE'), K.type), str(e.sub, K.sub), str(e.name, K.name), Buffer.from([e.compressed ? 1 : 0]), u32((enc.length ^ K.size) >>> 0), u32((e.data.length ^ K.size) >>> 0), u32((adler32(e.data) ^ K.crc) >>> 0), u32(0x01d9a2b3), u32(0x11223344), u32(0x01d9a2b3), u32(0x11223344), enc);
  }
  return cat(...parts, 'end');
}
test('AutoIt EA06 (.a3x): tokens, compressed FileInstall (LZSS), Adler-32, hexadecimal binary of the script, unpack', () => {
  const hexPe = Buffer.concat([Buffer.from('MZ'), Buffer.alloc(70)]).toString('hex').toUpperCase();
  const tok = au3Tok([cat([0x33], au3Str('P'), [0x41], [0x36], au3Str('0x' + hexPe), [0x7f])]);
  const z = au3Lzss('EA06', 'abcabcxx');
  const b = au3Container('EA06', [{ sub: '>>>AUTOIT SCRIPT<<<', name: 'C:\\dev\\tool.au3', data: tok, compressed: false }, { sub: 'C:\\dev\\data.bin', name: 'C:\\dev\\data.bin', data: z, compressed: true }]);
  assert.equal(identify(b, 'x.a3x').type, 'a3x');
  const p = autoitScript(b)!;
  assert.equal(p.kind, 'AutoIt'); assert.equal(p.info.version, 'EA06'); assert.equal(p.info.form, '.a3x file');
  assert.equal(p.info.original_script_path, 'C:\\dev\\tool.au3'); assert.equal(p.info.lines, 6);
  assert.deepEqual(p.info.notable_calls, undefined);
  assert.deepEqual(p.anomalies, []);
  assert.deepEqual(p.files.map((f) => f.path), ['script.au3', 'files/0-data.bin', 'script-binaries/0.bin']);
  assert.equal(p.files[1].read().toString(), 'abcabcxx');
  assert.equal(p.files[2].read().toString('latin1', 0, 2), 'MZ'); assert.deepEqual(p.info.hex_binaries, [72]);
  sizesMatch(p.files);
  assert.equal(openArchive(b, 'a3x', 'x.a3x')!.entries.length, 3);
});
test('AutoIt EA05 (appended data): MT stream, compressed plain script; wrong Adler-32 checksum flagged', () => {
  const src = 'abcabcMsgBox(0, "EA05", "hello")\r\n';
  const b = cat(Buffer.from('MZ AutoIt 3.2 executable '.padEnd(200, '.')), au3Container('EA05', [{ sub: '>AUTOIT SCRIPT<', name: 'C:\\old\\script.au3', data: au3Lzss('EA05', src), compressed: true }]));
  const p = autoitScript(b)!;
  assert.equal(p.info.version, 'EA05'); assert.equal(p.info.form, 'data appended to the executable');
  assert.equal(p.files[0].read().toString(), src); assert.deepEqual(p.anomalies, []);
  const bad = Buffer.from(b); bad[bad.length - 6] ^= 0xff;
  assert.match(autoitScript(bad)!.anomalies.join(' '), /wrong Adler-32/);
});
test('AutoIt: nothing on an executable without a script', () => { assert.equal(autoitScript(Buffer.from('MZ nothing at all'.repeat(10))), null); });

// ---------- Inno Setup ----------
/** Inno block: header CRC32 (size stored on 32 or 64 bits, “not compressed” flag), 4096-byte segments with a CRC32. */
function innoBlock(data: Buffer, stored64: boolean): Buffer {
  const chunks: Buffer[] = [];
  for (let i = 0; i < data.length; i += 4096) { const c = data.subarray(i, i + 4096); chunks.push(u32(crc32(c)), c); }
  const body = cat(...chunks), head = stored64 ? cat(i64(body.length), [0]) : cat(u32(body.length), [0]);
  return cat(u32(crc32(head)), head, body);
}
const innoStr = (s: string, wide = true) => { const x = Buffer.from(s, wide ? 'utf16le' : 'latin1'); return cat(u32(x.length), x); };
test('Inno Setup 6.7: launch table revision 2 (CRC), encryption header, segmented block, application, counters, [Code]', () => {
  const L = INNO_LAYOUTS['6.7.0'];
  const values: Record<string, string> = { AppName: 'Revelix Test', AppVersion: '1.2.3', AppPublisher: 'Revelix', AppPublisherURL: 'https://example.invalid/', DefaultDirName: '{autopf}\\Test' };
  const ifps = cat('IFPS', u32(23), u32(3), u32(2), u32(0), u32(0), u32(0), 'INITIALIZESETUP\0EXEC\0dll:urlmon.dll\0URLDownloadToFileW\0', Buffer.from('https://example.invalid/payload.bin', 'utf16le'));
  const ansi: Record<string, Buffer> = { LicenseText: Buffer.from('{\\rtf1 License}'), InfoBeforeText: Buffer.alloc(0), InfoAfterText: Buffer.alloc(0), CompiledCodeText: ifps };
  const header = cat(...L.strings.map((f) => innoStr(values[f] ?? '')), ...L.ansi.map((f) => cat(u32(ansi[f].length), ansi[f])), ...L.counts.map((c, k) => i32(c === 'NumFileEntries' ? 42 : k)));
  const enc = cat([0], Buffer.alloc(16), i32(0), Buffer.alloc(24), i32(0));
  const setup0 = cat(Buffer.from('Inno Setup Setup Data (6.7.0)'.padEnd(64, '\0'), 'latin1'), u32(crc32(enc)), enc, innoBlock(header, true));
  const prefix = Buffer.alloc(512, 0x2e), tablePos = prefix.length, s0 = tablePos + 64;
  const t = cat(Buffer.from('72446c507453cde6d77b0b2a', 'hex'), u32(2), i64(s0 + setup0.length), i64(0), u32(0), u32(0), i64(s0), i64(0), u32(0));
  const table = cat(t, u32(crc32(t)));
  const b = cat(prefix, table, setup0);
  const pe: any = { resources: [{ type: 'RCDATA', name: '#11111', off: tablePos, size: 64 }], sections: [] };
  const p = innoSetup(b, pe)!;
  assert.equal(p.kind, 'Inno Setup'); assert.equal(p.info.version, '6.7.0'); assert.equal(p.info.launch_table.revision, 2); assert.equal(p.info.launch_table.crc_ok, true);
  assert.equal(p.info.encryption, 'none'); assert.deepEqual(p.info.application, values);
  assert.equal(p.info.entries.files, 42); assert.equal(p.info.entries.languages, 0);
  assert.deepEqual(p.info.code.event_functions, ['INITIALIZESETUP']); assert.deepEqual(p.info.code.notable_calls, ['EXEC']);
  assert.deepEqual(p.info.code.imports_dll, ['urlmon.dll!URLDownloadToFileW']); assert.deepEqual(p.info.code.addresses, ['https://example.invalid/payload.bin']);
  assert.deepEqual(p.files.map((f) => f.path), ['texts/LicenseText.rtf', 'code/CompiledCode.ifps']); sizesMatch(p.files);
  assert.match(p.anomalies.join(' '), /42 installed files not extracted/);
  // Damaged segment: stated, reading continued
  const bad = Buffer.from(b); bad[bad.length - 10] ^= 1;
  assert.match(innoSetup(bad, pe)!.anomalies.join(' '), /wrong CRC32/);
});
test('Inno Setup 5.3: isolated setup-0, field order from before 5.4.2 (innoextract), full encrypted header flagged in 6.5', () => {
  const strings = ['AppName', 'AppVerName', 'AppId', 'AppCopyright', 'AppPublisher', 'AppPublisherURL', 'AppSupportPhone', 'AppSupportURL', 'AppUpdatesURL', 'AppVersion', 'DefaultDirName', 'DefaultGroupName', 'BaseFilename', 'UninstallFilesDir', 'UninstallDisplayName', 'UninstallDisplayIcon', 'AppMutex', 'DefaultUserInfoName', 'DefaultUserInfoOrg', 'DefaultUserInfoSerial', 'AppReadmeFile', 'AppContact', 'AppComments', 'AppModifyPath', 'CreateUninstallRegKey'];
  const header = cat(...strings.map((f) => innoStr(f === 'AppName' ? 'Old' : f === 'BaseFilename' ? 'setup' : '')), ...['', '', '', '', ''].map((x) => innoStr(x, false)), ...Array.from({ length: 16 }, (_, k) => i32(k === 7 ? 9 : 0)));
  const b = cat(Buffer.from('Inno Setup Setup Data (5.3.9) (u)'.padEnd(64, '\0'), 'latin1'), innoBlock(header, false));
  assert.equal(identify(b, 'setup-0.bin').type, 'innosetup');
  const p = innoSetup(b)!;
  assert.equal(p.info.version, '5.3.9'); assert.equal(p.info.form, 'standalone setup-0 file'); assert.match(p.info.layout, /before 5\.4\.2/);
  assert.deepEqual(p.info.application, { AppName: 'Old', BaseFilename: 'setup' }); assert.equal(p.info.entries.files, 9);
  const enc = cat([2], Buffer.alloc(16), i32(200000), Buffer.alloc(24), i32(0));
  const q = innoSetup(cat(Buffer.from('Inno Setup Setup Data (6.5.0)'.padEnd(64, '\0'), 'latin1'), u32(crc32(enc)), enc, Buffer.alloc(16)))!;
  assert.match(q.info.encryption, /full/); assert.match(q.anomalies.join(' '), /encrypted.*password/);
});
test('Inno Setup: unknown identifier → closest known layout (stated); uninstaller recognized without hiding the rest', () => {
  const L = INNO_LAYOUTS['6.1.0'];
  const header = cat(...L.strings.map((f) => innoStr(f === 'AppName' ? 'Near' : '')), ...L.ansi.map(() => u32(0)), ...L.counts.map(() => i32(0)));
  const b = cat(Buffer.from('Inno Setup Setup Data (6.3.0)'.padEnd(64, '\0'), 'latin1'), innoBlock(header, false));
  const p = innoSetup(b)!;
  assert.equal(p.info.application.AppName, 'Near');
  assert.match(p.anomalies.join(' '), /6\.3\.0 missing from the known layouts: that of 6\.1\.0 is assumed/);
  const un = Buffer.alloc(0x100); un.writeUInt32LE(0x6e556e49, 0x30); un.write('Inno Setup', 0x80, 'latin1');
  assert.equal(isInnoUninstaller(un), true); assert.equal(innoSetup(un), null);
});
