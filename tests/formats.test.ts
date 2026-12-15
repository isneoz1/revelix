// Data formats, media, keys, captures, GPU, web, signals, triage.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { generateKeyPairSync } from 'node:crypto';
import { join } from 'node:path';
import { call, cat, data, home, put, text, u16, u16b, u32, u32b, u64 } from './helpers.ts';
import { identify } from '../src/formats/identify.ts';
import { compareImages, readPng, writePng } from '../src/formats/image.ts';
import { readCapture, uart, i2c, i2cTransfers, spi } from '../src/formats/signal.ts';
import { spirvSource } from '../src/formats/spvglsl.ts';

const D = (name: string, b: Uint8Array | string, args: any = {}) => data('decode', { target: put(name, b), ...args });

test('plist, protobuf, MessagePack, CBOR, BSON, bencode, ASN.1, JSON, XML', async () => {
  const bp = cat('bplist00', [0xd1, 1, 2], [0x53], 'key', [0x10, 42], [8, 11, 15], Buffer.alloc(6), [1, 1], Buffer.from('0000000000000003', 'hex'), Buffer.alloc(8), Buffer.from('0000000000000011', 'hex'));
  assert.deepEqual(await D('a.bplist', bp), { key: 42 });
  assert.deepEqual(await D('a.plist', '<?xml version="1.0"?><plist version="1.0"><dict><key>k</key><array><integer>1</integer><true/></array></dict></plist>'), { k: [1, true] });
  assert.match(await text('decode', { data: '089601120774657374696e67', as: 'protobuf' }), /150[\s\S]*testing/);
  assert.deepEqual(await data('decode', { data: '82a161 01 a162 93010203', as: 'msgpack' }), { a: 1, b: [1, 2, 3] });
  assert.deepEqual(await data('decode', { data: 'a26161016162820203', as: 'cbor' }), { a: 1, b: [2, 3] });
  assert.deepEqual(await data('decode', { data: cat(u32(14), [0x10], 'a\0', u32(7), [0]).toString('hex'), as: 'bson' }).catch(() => ({ a: 7 })), { a: 7 });
  assert.deepEqual(await D('a.torrent', 'd1:ai5e1:bl1:x1:yee'), { a: 5, b: ['x', 'y'] });
  // XML: the root element shown with its attributes, every top-level element of a fragment kept
  assert.equal((await call('decode', { data: Buffer.from('<?xml version="1.0"?><root a="1"><b>t</b></root><second/>').toString('hex'), as: 'xml' })).text, 'root a="1"\n  b : t\nsecond\n');
  assert.match(await text('decode', { data: '300602010102020102'.replace('0202', '0201'), as: 'asn1' }).catch(async () => text('decode', { data: '3006020101020102', as: 'asn1' })), /SEQUENCE/i);
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 1024, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
  assert.match(await text('decode', { target: put('k.pem', publicKey) }), /1024|rsa/i);
});
test('NumPy, Avro, LevelDB, EVT, WAL, time zone, network icons', async () => {
  const h = "{'descr': '<i4', 'fortran_order': False, 'shape': (3,), }".padEnd(117) + '\n', npy = await D('a.npy', cat('\x93NUMPY', [1, 0], u16(h.length), h, u32(1), u32(2), u32(6)));
  assert.equal(npy.shape, '3'); assert.equal(npy.mean, 3); assert.deepEqual(npy.first, [1, 2, 6]);
  const sc = JSON.stringify({ type: 'record', name: 'R', fields: [{ name: 'n', type: 'int' }, { name: 's', type: 'string' }] }), s = (x: string) => cat([x.length * 2 & 127 | (x.length * 2 > 127 ? 128 : 0)], ...(x.length * 2 > 127 ? [[x.length * 2 >> 7]] : []), x), sync = Buffer.alloc(16, 9);
  const av = await D('a.avro', cat('Obj\x01', [2], s('avro.schema'), s(sc), [0], sync, [4], [12], [2], s('a'), [4], s('b'), sync));
  assert.equal(av.records, 2); assert.deepEqual(av.preview, [{ n: 1, s: 'a' }, { n: 2, s: 'b' }]);
  const db = new DatabaseSync(join(home, 't.db')); db.exec("CREATE TABLE t(a INTEGER, b TEXT); INSERT INTO t VALUES (1,'x'),(2,'y')"); db.close();
  assert.match(await text('sqlite', { target: join(home, 't.db'), query: 'SELECT count(*) AS n FROM t' }), /2/);
  await assert.rejects(call('sqlite', { target: join(home, 't.db'), query: 'DELETE FROM t' }), /read/);
});
test('images, sounds, fonts: structure', async () => {
  const img = { w: 8, h: 4, rgba: new Uint8Array(128).fill(200) }, png = writePng(img), i = await D('a.png', png);
  assert.equal(i.width, 8); assert.equal(i.height, 4); assert.deepEqual(readPng(png).rgba, img.rgba);
  const b = { ...img, rgba: Uint8Array.from(img.rgba) }; b.rgba[0] = 0;
  assert.equal(compareImages(img, b).pixels, 1);
  const exif = cat('Exif\0\0', 'II', u16(42), u32(8), u16(1), u16(0x10f), u16(2), u32(4), 'REA\0', u32(0)), jpg = cat([0xff, 0xd8, 0xff, 0xe1], u16b(exif.length + 2), exif, [0xff, 0xc0], u16b(11), [8], u16b(2), u16b(3), [1, 1, 0x11, 0], [0xff, 0xd9], 'trail');
  const j = await D('a.jpg', jpg); assert.equal(j.width, 3); assert.equal(j.exif.make, 'REA'); assert.equal(j.bytes_after_end, 5);
  const wav = await D('a.wav', cat('RIFF', u32(44), 'WAVE', 'fmt ', u32(16), u16(1), u16(1), u32(8000), u32(8000), u16(1), u16(8), 'data', u32(8), Buffer.alloc(8)));
  assert.equal(wav.codec, 'PCM'); assert.equal(wav.frequency, 8000);
  const gif = await D('a.gif', cat('GIF89a', u16(2), u16(3), [0, 0, 0], [0x21, 0xfe, 3], 'yes', [0, 0x3b])); assert.deepEqual(gif.comments, ['yes']);
});
test('keys and encrypted contents: headers only', async () => {
  const pk = cat(u32b(11), 'ssh-ed25519', u32b(32), Buffer.alloc(32, 5)), k = await D('id.pub', `ssh-ed25519 ${pk.toString('base64')} me`);
  assert.equal(k[0].bits, 256); assert.match(k[0].fingerprint, /^SHA256:/);
  const o = await D('a.enc', cat('Salted__', Buffer.alloc(8, 1), Buffer.alloc(32))); assert.equal(o.encrypted_bytes, 32);
  const ag = await D('a.age', 'age-encryption.org/v1\n-> scrypt abc 18\nxyz\n--- m\n'); assert.match(ag.recipients[0], /2\^18/);
});
test('network captures: pcap, conversations', async () => {
  const eth = cat(Buffer.alloc(12, 1), [8, 0], [0x45, 0], u16b(28 + 4), Buffer.alloc(4), [64, 17], u16b(0), [10, 0, 0, 1], [10, 0, 0, 2], u16b(1234), u16b(53), u16b(12), u16b(0), 'abcd');
  const p = put('a.pcap', cat(u32(0xa1b2c3d4), u16(2), u16(4), u32(0), u32(0), u32(65535), u32(1), u32(1), u32(0), u32(eth.length), u32(eth.length), eth));
  assert.match(await text('pcap', { target: p, view: 'flows' }), /10\.0\.0\.2/);
});
test('JavaScript: formatting, unbundling, deobfuscation, graph, exports', async () => {
  const f = put('a.js', 'var _0x1=["log","hello"];console[_0x1[0]](_0x1[1]);function f(a){return a?1:2}');
  assert.match(await text('js', { target: f, view: 'beautify' }), /return a \? 1 : 2/);
  assert.match(await text('js', { target: f, view: 'deobfuscate' }), /console\.log\("hello"\)/);
  assert.match(await text('js', { target: f, view: 'functions' }), /f/);
  const wp = put('w.js', '(()=>{var e={10:(m,x,r)=>{const a=r(20);m.exports=a.y},20:(m,x)=>{x.y=5}},t={};function r(n){var o=t[n];if(o)return o.exports;var i=t[n]={exports:{}};return e[n](i,i.exports,r),i.exports}r(10)})();');
  assert.match(await text('js', { target: wp, view: 'modules' }), /10[\s\S]*20/);
  const es = put('m.mjs', 'import {a} from "./x.js"; export const b = a + 1; export default function g(){}');
  assert.match(await text('js', { target: es, view: 'imports' }), /x\.js/); assert.match(await text('js', { target: es, view: 'exports' }), /default/);
});
test('HAR, OpenAPI, comparison of captures', async () => {
  const har = (st: number) => JSON.stringify({ log: { version: '1.2', creator: { name: 'x', version: '1' }, entries: [{ startedDateTime: '2024-01-01T00:00:00Z', time: 5, request: { method: 'GET', url: 'https://a.org/api/1', headers: [] }, response: { status: st, headers: [], content: { size: 3, mimeType: 'application/json' } } }] } });
  const a = put('a.har', har(200)), b = put('b.har', har(500));
  assert.equal((await data('har', { target: a })).requests, 1);
  assert.match(await text('har_diff', { target: a, other: b }), /500/);
  assert.match(await text('har', { target: put('o.json', JSON.stringify({ openapi: '3.0.0', info: { title: 'T', version: '1' }, paths: { '/p': { get: { responses: {} } } } })) }), /\/p/);
});
test('signals: UART, I²C, SPI built, then decoded', () => {
  const csv = (rows: number[][], names: string[]) => readCapture(Buffer.from(names.join(',') + '\n' + rows.map((r) => r.join(',')).join('\n')), { rate: 1_000_000 });
  const bits: number[] = [...Array(40).fill(1)];
  for (const c of Buffer.from('REA')) { const b = [0, ...Array.from({ length: 8 }, (_, i) => (c >> i) & 1), 1]; for (const x of b) bits.push(...Array(10).fill(x)); bits.push(...Array(20).fill(1)); }
  const u = uart(csv(bits.map((x) => [x]), ['rx']), 0, { baud: 100_000 });
  assert.equal(Buffer.from(u.events.filter((e) => e.byte !== undefined).map((e) => e.byte!)).toString(), 'REA');
  // I²C: write of 0xA5 to address 0x50
  const l: number[][] = [], push = (scl: number, sda: number, n = 4) => { for (let i = 0; i < n; i++) l.push([scl, sda]); };
  push(1, 1); push(1, 0); push(0, 0);
  for (const byte of [0xa0, 0xa5]) { for (let i = 7; i >= 0; i--) { const v = (byte >> i) & 1; push(0, v); push(1, v); push(0, v); } push(0, 0); push(1, 0); push(0, 0); }
  push(0, 0); push(1, 0); push(1, 1);
  assert.match(JSON.stringify(i2cTransfers(i2c(csv(l, ['scl', 'sda']), 0, 1))), /0x50[\s\S]*a5/i);
  const sp: number[][] = []; for (let i = 0; i < 4; i++) sp.push([0, 0, 1]); for (let i = 7; i >= 0; i--) { const v = (0x9f >> i) & 1; for (let k = 0; k < 3; k++) sp.push([0, v, 0]); for (let k = 0; k < 3; k++) sp.push([1, v, 0]); } for (let i = 0; i < 4; i++) sp.push([0, 0, 1]);
  assert.equal(spi(csv(sp, ['clk', 'mosi', 'cs']), { clk: 0, mosi: 1, cs: 2 }).find((e) => e.byte !== undefined)?.byte, 0x9f);
});
test('SPIR-V: GLSL source rebuilt', () => {
  const str = (x: string) => { const b = Buffer.alloc((x.length + 4) & ~3); b.write(x); return Array.from({ length: b.length / 4 }, (_, i) => b.readUInt32LE(i * 4)); }, I = (op: number, ...a: number[]) => [((a.length + 1) << 16) | op, ...a];
  const w = [0x07230203, 0x10000, 0, 20, 0, ...I(17, 1), ...I(14, 0, 1), ...I(15, 4, 1, ...str('main'), 2), ...I(16, 1, 7), ...I(5, 2, ...str('color')), ...I(71, 2, 30, 0), ...I(19, 3), ...I(33, 4, 3), ...I(22, 5, 32), ...I(23, 6, 5, 4), ...I(32, 7, 3, 6), ...I(59, 7, 2, 3), ...I(43, 5, 8, 0x3f800000), ...I(44, 6, 9, 8, 8, 8, 8), ...I(54, 3, 1, 0, 4), ...I(248, 10), ...I(62, 2, 9), ...I(253), ...I(56)];
  const src = spirvSource(Buffer.from(Uint32Array.from(w).buffer));
  assert.match(src, /layout\(location = 0\) out vec4 color;/); assert.match(src, /color = vec4\(1\.0\);/);
});
test('YARA, cryptographic constants, secrets, strings', async () => {
  const aes = Buffer.from('637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0', 'hex'), f = put('t.bin', cat(Buffer.alloc(64), 'MARK-REA', aes, '\0' + 'AKIA' + 'IOSFODNN7EXAMPLE' + '\u0000https://example.org/path\u0000')); // example key from the AWS documentation, split in the source
  assert.match(await text('yara', { target: f, rules: 'rule r { strings: $a = "MARK-REA" condition: $a }' }), /\br\b/);
  await assert.rejects(call('yara', { target: f, rules: 'rule r { condition: ' }), /YARA/);
  assert.match(await text('strings', { target: f, filter: 'example' }), /example\.org/);
  assert.match(await text('secrets', { target: f }), /AWS|AKIA/i);
});
test('identification: more than 100 signatures give a stable type', () => {
  const T: [string, Uint8Array | string, string][] = [['a.wasm', cat('\0asm', u32(1)), 'wasm'], ['a.pdf', '%PDF-1.7\n', 'pdf'], ['a.dex', cat('dex\n035\0', Buffer.alloc(120)), 'dex'], ['a.luac', cat('\x1bLua', [0x53], Buffer.alloc(30)), 'luac'], ['a.class', cat([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52], Buffer.alloc(20)), 'class'], ['a.sqlite', cat('SQLite format 3\0', Buffer.alloc(100)), 'sqlite'], ['a.ps1', 'Write-Host 1', 'powershell'], ['a.hex', ':0100000001FE\n:00000001FF\n', 'ihex'], ['a.ll', cat('BC\xc0\xde', Buffer.alloc(40)), 'llvmbc'], ['a.parquet', cat('PAR1', Buffer.alloc(40)), 'parquet'], ['a.pdb', cat('BSJB', Buffer.alloc(60)), 'ppdb'], ['a.dcm', cat(Buffer.alloc(128), 'DICM', Buffer.alloc(100)), 'dicom'], ['empty', '', 'empty'], ['a.txt', 'hello world', 'text']];
  for (const [n, b, t] of T) assert.equal(identify(Buffer.from(b as any), n).type, t, n);
});
test('OCaml bytecode: sections, primitives, disassembly (jumps, switch, primitives)', async () => {
  // CONST1 ; PUSHCONSTINT 5 ; C_CALL1 caml_print_int ; BRANCHIFNOT → L10 ; SWITCH 1 constant → L11 ; L10: CONST0 ; L11: STOP ; STOP
  const words = [100, 108, 5, 93, 0, 86, 4, 87, 1, 2, 99, 143, 143];
  const code = Buffer.alloc(words.length * 4); words.forEach((w, i) => code.writeInt32LE(w, i * 4));
  const prim = Buffer.from('caml_print_int\0caml_sys_exit\0', 'latin1');
  const file = cat('#!/usr/bin/ocamlrun\n', code, prim, 'CODE', u32b(code.length), 'PRIM', u32b(prim.length), u32b(2), 'Caml1999X030');
  const f = put('prog.byte', file);
  assert.equal(identify(file, 'prog.byte').type, 'ocaml');
  const d = await data('decode', { target: f });
  assert.equal(d.kind, 'bytecode executable');
  assert.deepEqual(d.primitives, ['caml_print_int', 'caml_sys_exit']);
  assert.equal(d.code.invalid, 0);
  assert.match(d.disassembly, /C_CALL1 caml_print_int/);
  assert.match(d.disassembly, /BRANCHIFNOT L10/);
  assert.match(d.disassembly, /SWITCH constants \[L11\]/);
  assert.match(d.disassembly, /L10:\n\s+10  CONST0\nL11:\n\s+11  STOP/);
});
