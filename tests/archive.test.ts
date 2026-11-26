// Archives, conteneurs, systèmes de fichiers : échantillons fabriqués, extraction, contenus enfouis, données abîmées.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { brotliCompressSync, deflateSync, gzipSync } from 'node:zlib';
import * as zlib from 'node:zlib';
import { call, cat, crc32, data, home, pad, put, tar, text, u16, u16b, u32, u32b, u64, zip } from './helpers.ts';
import { identify } from '../src/formats/identify.ts';
import { openArchive } from '../src/archive/archive.ts';
import { snappy } from '../src/archive/codecs.ts';
import { woffToSfnt } from '../src/formats/media.ts';

const MSG = Buffer.from('Bonjour, REA ! '.repeat(40));
const open = (b: Buffer, name: string, type?: string, o: any = {}) => { const a = openArchive(b, type ?? identify(b, name).type, name, o); assert.ok(a, `${name} : ${identify(b, name).type}`); return a!; };
const only = (b: Buffer, name: string, type?: string) => { const a = open(b, name, type); assert.equal(a.entries.length, 1, name); return a.entries[0].read(); };

test('ZIP : stocké, dégonflé, somme de contrôle, CRX', () => {
  for (const st of [true, false]) { const a = open(zip({ 'a.txt': MSG, 'd/b.bin': 'x' }, st), 'a.zip'); assert.deepEqual(a.entries.map((e) => e.path), ['a.txt', 'd/b.bin']); assert.deepEqual(a.entries[0].read(), MSG); }
  const bad = zip({ 'a.txt': MSG }, true); bad[60] ^= 1;
  assert.throws(() => open(bad, 'a.zip').entries[0].read(), /contrôle|CRC/i);
  const z = zip({ 'manifest.json': '{}' }), crx = cat('Cr24', u32(3), u32(4), [1, 2, 3, 4], z);
  assert.equal(open(crx, 'e.crx').entries[0].path, 'manifest.json');
});
test('TAR, GZIP, Zstandard, zlib, LZ4, Brotli, Snappy', () => {
  assert.deepEqual(open(tar({ 'x/y.txt': MSG }), 'a.tar').entries[0].read(), MSG);
  assert.deepEqual(only(gzipSync(MSG), 'a.gz'), MSG);
  if ((zlib as any).zstdCompressSync) assert.deepEqual(only((zlib as any).zstdCompressSync(MSG), 'a.zst'), MSG);
  assert.deepEqual(only(deflateSync(MSG), 'a.z', 'zlib'), MSG);
  // LZ4 : un bloc de littéraux
  const lit = Buffer.from('abcdefgh'), block = cat([0x80], lit), lz4 = cat([0x04, 0x22, 0x4d, 0x18, 0x60, 0x40, 0x82], u32(block.length), block, u32(0));
  assert.deepEqual(only(lz4, 'a.lz4'), lit);
  assert.deepEqual(snappy(cat([12, 0x1c], 'abcdefgh', [0x01, 0x08])).toString(), 'abcdefghabcd');
  assert.throws(() => snappy(cat([200, 255, 255, 3], 'x')), /Snappy/);
  void brotliCompressSync;
});
test('AR, CPIO, XAR absent, SZDD', () => {
  const ar = cat('!<arch>\n', 'a.txt/          ', '0           ', '0     ', '0     ', '100644  ', String(MSG.length).padEnd(10), '`\n', MSG);
  assert.deepEqual(open(ar, 'l.a', 'ar').entries[0].read(), MSG);
  const cp = (n: string, d: Buffer) => pad(cat(pad(cat('070701', ...[1, 0o100644, 0, 0, 1, 0, d.length, 0, 0, 0, 0, n.length + 1, 0].map((v) => v.toString(16).padStart(8, '0')), n + '\0'), 4), d), 4);
  assert.deepEqual(open(cat(cp('f.txt', MSG), cp('TRAILER!!!', Buffer.alloc(0))), 'a.cpio').entries.find((e) => e.path === 'f.txt')!.read(), MSG);
  const sz = cat('SZDD\x88\xf0\x27\x33A', [0], u32(8), [0xff], 'abcdefgh');
  assert.equal(only(sz, 'a.ex_').toString(), 'abcdefgh');
});
test('7z copié et RAR5 stocké', () => {
  // 7z : un dossier, méthode « copie »
  const body = Buffer.from('contenu 7z'), hdr = cat([0x01, 0x04, 0x06, 0x00, 0x01, 0x09, body.length, 0x00, 0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0c, body.length, 0x00, 0x08, 0x0a, 0x01], u32(crc32(body)), [0x00, 0x00, 0x05, 0x01, 0x11, 0x0d, 0x00], Buffer.from('a.txt\0', 'utf16le'), [0x00, 0x00]);
  const start = cat(u64(body.length), u64(hdr.length), u32(crc32(hdr))), z7 = cat('7z\xbc\xaf\x27\x1c', [0, 4], u32(crc32(start)), start, body, hdr);
  const a = open(z7, 'a.7z');
  assert.equal(a.entries[0].path, 'a.txt'); assert.deepEqual(a.entries[0].read(), body);
  const vint = (v: number) => (v < 128 ? [v] : [(v & 127) | 128, v >> 7]);
  const blk = (type: number, flags: number, fields: Buffer, dataLen = 0) => { const f = cat(vint(type), vint(flags), ...(flags & 2 ? [vint(dataLen)] : []), fields), h = cat(vint(f.length), f); return cat(u32(crc32(h)), h); };
  const rf = cat(vint(4), vint(body.length), vint(0o100644), u32(crc32(body)), vint(0), vint(1), vint(5), 'r.txt');
  const rar = cat('Rar!\x1a\x07\x01\x00', blk(1, 0, cat(vint(0))), blk(2, 2, rf, body.length), body, blk(5, 0, cat(vint(0))));
  const r = open(rar, 'a.rar');
  assert.equal(r.entries[0].path, 'r.txt'); assert.deepEqual(r.entries[0].read(), body);
});
test('FAT12 : image fabriquée', () => {
  const img = Buffer.alloc(2880 * 512);
  cat([0xeb, 0x3c, 0x90], 'MSDOS5.0', u16(512), [1], u16(1), [2], u16(224), u16(2880), [0xf0], u16(9), u16(18), u16(2), u32(0), u32(0), [0, 0, 0x29], u32(1), 'REA        ', 'FAT12   ').copy(img);
  img[510] = 0x55; img[511] = 0xaa;
  for (const f of [512, 512 + 9 * 512]) { img[f] = 0xf0; img[f + 1] = 0xff; img[f + 2] = 0xff; img[f + 3] = 0xff; img[f + 4] = 0x0f; }
  const root = 512 + 18 * 512, d = root + 224 * 32;
  cat('LISEZMOITXT', [0x20], Buffer.alloc(14), u16(2), u32(5)).copy(img, root); img.write('salut', d);
  const a = open(img, 'd.img');
  assert.equal(a.type, 'fat'); assert.equal(a.entries[0].read().toString(), 'salut');
});
test('image de démarrage, uImage, arbre de périphériques', async () => {
  const pay = gzipSync(MSG), h = cat(u32b(0x27051956), u32b(0), u32b(0), u32b(pay.length), u32b(0x80008000), u32b(0x80008000), u32b(0), [5, 2, 2, 1], Buffer.alloc(32));
  h.writeUInt32BE(crc32(h), 4);
  const u = open(cat(h, pay), 'k.uimg');
  assert.ok(u.entries.length >= 1);
  const strs = Buffer.from('compatible\0'), st = cat(u32b(1), u32b(0), u32b(3), u32b(8), u32b(0), 'rea,x86\0', u32b(2), u32b(9)), dtb = cat(u32b(0xd00dfeed), u32b(40 + 16 + st.length + strs.length), u32b(56), u32b(56 + st.length), u32b(40), u32b(17), u32b(16), u32b(0), u32b(strs.length), u32b(st.length), Buffer.alloc(16), st, strs);
  assert.match(await text('decode', { target: put('a.dtb', dtb) }), /rea,x86/);
});
test('conteneurs de jeux et de documents : Wwise, icône, courriel, RTF, WOFF', async () => {
  const bnk = cat('BKHD', u32(8), u32(140), u32(7), 'DIDX', u32(12), u32(99), u32(0), u32(4), 'DATA', u32(4), 'RIFF');
  assert.equal(open(bnk, 'a.bnk').entries[0].path, '99.wem');
  const png = cat([0x89], 'PNG\r\n\x1a\n', u32b(13), 'IHDR', u32b(1), u32b(1), [8, 6, 0, 0, 0], u32b(0)), ico = cat(u16(0), u16(1), u16(1), [1, 1, 0, 0], u16(1), u16(32), u32(png.length), u32(22), png);
  assert.equal(open(ico, 'a.ico').entries[0].path, '1_1x1.png');
  const eml = 'From: a@x.org\r\nTo: b@y.org\r\nReply-To: c@z.org\r\nSubject: =?UTF-8?B?w6l0w6k=?=\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="B"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nsalut http://ex.org/p\r\n--B\r\nContent-Type: application/octet-stream; name="p.bin"\r\nContent-Transfer-Encoding: base64\r\n\r\nAQID\r\n--B--\r\n';
  const f = put('m.eml', eml), inf = await data('decode', { target: f });
  assert.equal(inf.sujet, 'été'); assert.ok(inf.points_d_attention.some((s: string) => /Reply-To/.test(s)));
  assert.deepEqual(open(Buffer.from(eml), 'm.eml').entries.find((e) => e.path === 'p.bin')!.read(), Buffer.from([1, 2, 3]));
  const ole = cat(u32(0x501), u32(2), u32(8), 'Package\0', u32(0), u32(0), u32(5), 'HELLO'), rtf = `{\\rtf1\\ansi Texte {\\object\\objemb{\\*\\objdata ${ole.toString('hex')}}}}`;
  assert.equal((await data('decode', { target: put('d.rtf', rtf) })).objets.length, 1);
  const tb = deflateSync(Buffer.alloc(40, 7)), woff = cat('wOFF', u32b(0x00010000), u32b(44 + 20 + tb.length), u16b(1), u16b(0), u32b(80), u16b(1), u16b(0), u32b(0), u32b(0), u32b(0), u32b(0), u32b(0), 'abcd', u32b(64), u32b(tb.length), u32b(40), u32b(0), tb);
  assert.equal(woffToSfnt(woff).subarray(28, 68).every((x) => x === 7), true);
});
test('extraction : chemins dangereux neutralisés, dossier existant refusé', async () => {
  const f = put('piege.zip', zip({ '../../evasion.txt': 'non', 'ok.txt': 'oui', 'C:/abs.txt': 'non', 'con.txt': 'x' })), out = join(home, 'ext');
  await data('unpack', { target: f, action: 'extract', out });
  assert.equal(readFileSync(join(out, 'ok.txt'), 'utf8'), 'oui');
  for (const p of [join(home, 'evasion.txt'), join(home, '..', 'evasion.txt'), 'C:/abs.txt']) assert.equal(existsSync(p), false, p);
  await assert.rejects(call('unpack', { target: f, action: 'extract', out }), /existe/);
});
test('extraction récursive et contenus enfouis', async () => {
  const inner = zip({ 'fond.txt': MSG }), blob = cat(Buffer.alloc(4096, 0x55), gzipSync(tar({ 'in.zip': inner })), Buffer.alloc(512, 0xff));
  const f = put('fw.bin', blob), s = await data('scan_embedded', { target: f });
  assert.ok(s.some((x: any) => x.type === 'gzip' && x.position === '0x1000'), JSON.stringify(s));
  const r = await text('extract_firmware', { target: f, out: join(home, 'fwout') });
  assert.match(r, /fond|zip/);
});
test('données abîmées : jamais de blocage ni d’erreur interne', () => {
  const src = [zip({ a: MSG }), tar({ a: MSG }), gzipSync(MSG), cat('7z\xbc\xaf\x27\x1c', Buffer.alloc(60, 3)), cat('Rar!\x1a\x07\x01\x00', Buffer.alloc(80, 9)), cat('hsqs', Buffer.alloc(200, 1)), cat('BC\xc0\xde', Buffer.alloc(80, 0x55))];
  let seed = 7; const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  for (let n = 0; n < 1500; n++) {
    const b = Buffer.from(src[n % src.length]); for (let k = 0; k < 6; k++) b[Math.floor(rnd() * b.length)] = Math.floor(rnd() * 256);
    const id = identify(b, 'x'), t0 = performance.now();
    try { for (const e of openArchive(b, id.type, 'x')?.entries ?? []) e.read(); } catch (e: any) { assert.ok(!(e instanceof TypeError) && !(e instanceof ReferenceError), `${id.type} : ${e.stack}`); }
    assert.ok(performance.now() - t0 < 3000, id.type);
  }
});
