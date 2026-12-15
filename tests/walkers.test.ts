// Directory walks of file-system images, and extraction: loops, depth, special files, damaged chains, names taken,
// bounds. Built images; every gap must be said, never a hang nor a silent cut.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { deflateSync } from 'node:zlib';
import { call, cat, cfb, data, home, pad, put, u16, u32, zip } from './helpers.ts';
import { identify } from '../src/formats/identify.ts';
import { openArchive, extractTo, type Archive } from '../src/archive/archive.ts';
import { human } from '../src/util/bin.ts';
import { crc32raw } from '../src/archive/crc.ts';

const open = (b: Buffer, name: string) => { const a = openArchive(b, identify(b, name).type, name); assert.ok(a, `${name}: ${identify(b, name).type}`); return a!; };
const paths = (a: Archive) => a.entries.map((e) => e.path);
const LOOP = (n: number) => `${n} link${n === 1 ? '' : 's'} back to a directory already walked (damaged image looping back): not followed`;

test('romfs: hard link, symbolic link, device, loops and depth all said', () => {
  const img = Buffer.alloc(4464);
  // Header: next (low bits: type), spec.info, size, checksum, name (16-byte units), data
  const h = (o: number, next: number, type: number, info: number, name: string, body = Buffer.alloc(0)) => { img.writeUInt32BE((next & ~15) | type, o); img.writeUInt32BE(info, o + 4); img.writeUInt32BE(body.length, o + 8); img.write(name, o + 16, 'latin1'); body.copy(img, o + 16 + ((name.length + 16) & ~15)); };
  img.write('-rom1fs-', 0, 'latin1'); img.writeUInt32BE(img.length, 8); img.write('vol', 16, 'latin1');
  h(32, 80, 2, 0, 'a.txt', Buffer.from('hello'));
  h(80, 112, 0, 32, 'h'); // hard link to a.txt: listed with its data
  h(112, 144, 5, 0, 'tty'); // character device: counted
  h(144, 192, 3, 0, 'l', Buffer.from('a.txt'));
  h(192, 288, 1, 224, 'd');
  h(224, 256, 1, 32, 'up'); // back to the root's entries
  h(256, 224, 1, 224, 'self'); // back to its own directory, and its next header loops back too
  // n1/n2/…/n129: the directory n129 lies deeper than 128 levels, its file is not reached
  for (let k = 1; k <= 129; k++) h(288 + (k - 1) * 32, 0, 1, 288 + k * 32, `n${k}`);
  h(288 + 129 * 32, 0, 2, 0, 'deep.txt', Buffer.from('x'));
  const a = open(img, 'r.romfs');
  assert.equal(a.type, 'romfs');
  assert.deepEqual(paths(a).slice(0, 6), ['a.txt', 'h', 'l', 'd', 'd/up', 'd/self']);
  assert.equal(a.entries.length, 6 + 129);
  assert.equal(a.entries.at(-1)!.path, Array.from({ length: 129 }, (_, i) => `n${i + 1}`).join('/'));
  assert.equal(a.entries[0].read().toString(), 'hello'); assert.equal(a.entries[1].read().toString(), 'hello'); assert.equal(a.entries[2].link, 'a.txt');
  assert.deepEqual(a.notes, ['volume vol', '1 directory deeper than 128 levels not walked', LOOP(3), '1 entry not listed: special files (devices, sockets, FIFOs) or hard links to them']);
});

test('cramfs: a directory looping back and a FIFO said', () => {
  const ino = (mode: number, size: number, nl: number, off: number) => cat(u32(mode), u32(size), u32(nl | ((off / 4) << 6)));
  const z = deflateSync(Buffer.from('hello')), root = cat(ino(0x81a4, 5, 2, 144), 'a.txt\0\0\0', ino(0x11a4, 0, 1, 0), 'fifo', ino(0x41ed, 16, 1, 128), 'd\0\0\0');
  const d = cat(ino(0x41ed, root.length, 1, 76), 'up\0\0'); // d/up: the root again
  const head = cat(u32(0x28cd3d45), u32(0), u32(0), u32(0), 'Compressed ROMFS', Buffer.alloc(16), 'test'.padEnd(16, '\0'), ino(0x41ed, root.length, 0, 76));
  const img = cat(head, root, d, u32(148 + z.length), z);
  img.writeUInt32LE(img.length, 4);
  assert.equal(head.length + root.length, 128); assert.equal(img.length - z.length, 148);
  const a = open(img, 'c.cramfs');
  assert.deepEqual(paths(a), ['a.txt', 'd', 'd/up']);
  assert.equal(a.entries[0].read().toString(), 'hello');
  assert.deepEqual(a.notes, [LOOP(1), '1 entry not listed: special files (devices, sockets, FIFOs)']);
});

test('FAT12: a directory looping back, a cluster chain looping back, a file read refused with the reason', () => {
  const img = Buffer.alloc(2880 * 512);
  cat([0xeb, 0x3c, 0x90], 'MSDOS5.0', u16(512), [1], u16(1), [2], u16(224), u16(2880), [0xf0], u16(9), u16(18), u16(2), u32(0), u32(0), [0, 0, 0x29], u32(1), 'REA        ', 'FAT12   ').copy(img);
  img[510] = 0x55; img[511] = 0xaa;
  const set = (n: number, v: number) => { for (const f of [512, 512 + 9 * 512]) { const o = f + Math.floor(n * 1.5); if (n & 1) { img[o] = (img[o] & 0x0f) | ((v & 0x0f) << 4); img[o + 1] = (v >> 4) & 0xff; } else { img[o] = v & 0xff; img[o + 1] = (img[o + 1] & 0xf0) | ((v >> 8) & 0x0f); } } };
  set(0, 0xff0); set(1, 0xfff); set(2, 0xfff); set(3, 3); set(4, 5); set(5, 4); // 3 → 3 and 4 → 5 → 4: chains looping back
  const de = (name: string, attr: number, cl: number, size: number) => cat(name, [attr], Buffer.alloc(14), u16(cl), u32(size));
  const root = 19 * 512, d = 33 * 512;
  cat(de('README  TXT', 0x20, 2, 5), de('SUB        ', 0x10, 3, 0), de('LOOPF   TXT', 0x20, 4, 2048)).copy(img, root);
  img.write('hello', d);
  cat(de('.          ', 0x10, 3, 0), de('..         ', 0x10, 0, 0), de('BACK       ', 0x10, 3, 0)).copy(img, d + 512); // SUB/BACK: SUB again
  const a = open(img, 'f.img');
  assert.equal(a.type, 'fat');
  assert.deepEqual(paths(a), ['README.TXT', 'SUB', 'SUB/BACK', 'LOOPF.TXT']);
  assert.equal(a.entries[0].read().toString(), 'hello');
  assert.throws(() => a.entries[3].read(), /the cluster chain loops back at cluster 4 \(damaged FAT\)/);
  assert.deepEqual(a.notes, ['FAT12, 512-byte clusters', LOOP(1), '1 directory whose cluster chain loops back (damaged FAT): read up to the loop']);
});

test('exFAT: volume, a directory and a cluster chain looping back, a file read refused with the reason', () => {
  const img = Buffer.alloc(32 * 512 + 16 * 512), fat = 24 * 512, heap = 32 * 512, clu = (c: number) => heap + (c - 2) * 512;
  img.write('EXFAT   ', 3, 'latin1'); img.writeUInt32LE(24, 80); img.writeUInt32LE(32, 88); img.writeUInt32LE(16, 92); img.writeUInt32LE(2, 96); img[108] = 9; img[109] = 0; img[510] = 0x55; img[511] = 0xaa;
  for (const [c, v] of [[0, 0xfffffff8], [1, 0xffffffff], [2, 0xffffffff], [3, 0xffffffff], [4, 4], [5, 5]]) img.writeUInt32LE(v, fat + c * 4);
  const ts = (44 << 25) | (1 << 21) | (2 << 16) | (3 << 11) | (4 << 5) | 3;
  const file = (name: string, attr: number, first: number, size: number) => {
    const f = Buffer.alloc(32), s = Buffer.alloc(32), n = Buffer.alloc(32);
    f[0] = 0x85; f[1] = 2; f.writeUInt16LE(attr, 4); f.writeUInt32LE(ts, 12);
    s[0] = 0xc0; s[1] = 1; s[3] = name.length; s.writeBigUInt64LE(BigInt(size), 8); s.writeUInt32LE(first, 20); s.writeBigUInt64LE(BigInt(size), 24);
    n[0] = 0xc1; n.write(name, 2, 'utf16le');
    return cat(f, s, n);
  };
  const label = Buffer.alloc(32); label[0] = 0x83; label[1] = 3; label.write('VOL', 2, 'utf16le');
  cat(label, file('a.txt', 0x20, 3, 5), file('d', 0x10, 4, 512), file('loop.bin', 0x20, 5, 1024)).copy(img, clu(2));
  img.write('hello', clu(3));
  file('up', 0x10, 2, 512).copy(img, clu(4)); // d/up: the root again; d's own chain loops back on itself
  const a = open(img, 'x.img');
  assert.equal(a.type, 'exfat');
  assert.deepEqual(paths(a), ['a.txt', 'd', 'd/up', 'loop.bin']);
  assert.equal(a.entries[0].read().toString(), 'hello');
  assert.throws(() => a.entries[3].read(), /the cluster chain loops back at cluster 5 \(damaged FAT\)/);
  assert.deepEqual(a.notes, ['volume “VOL”', '1 directory whose cluster chain loops back (damaged FAT): read up to the loop', LOOP(1)]);
});

test('ext2: FIFO and device counted, a directory hard-linked back said, file and fast symbolic link read', () => {
  const bs = 1024, img = Buffer.alloc(12 * bs), sb = 1024, it = 4 * bs, ino = (n: number) => it + (n - 1) * 128;
  img.writeUInt32LE(16, sb); img.writeUInt32LE(12, sb + 4); img.writeUInt32LE(1, sb + 20); img.writeUInt32LE(0, sb + 24); img.writeUInt32LE(8192, sb + 32); img.writeUInt32LE(16, sb + 40); img.writeUInt16LE(0xef53, sb + 56); img.writeUInt32LE(1, sb + 76); img.writeUInt16LE(128, sb + 88); img.writeUInt32LE(2, sb + 96); img.write('vol', sb + 120, 'latin1');
  img.writeUInt32LE(4, 2 * bs + 8); // group 0: inode table at block 4
  const node = (n: number, mode: number, size: number, block = 0, mtime = 0) => { img.writeUInt16LE(mode, ino(n)); img.writeUInt32LE(size, ino(n) + 4); img.writeUInt32LE(mtime, ino(n) + 16); img.writeUInt32LE(block, ino(n) + 40); };
  node(2, 0x41ed, bs, 8); node(12, 0x81a4, 5, 9, 1_700_000_000); node(13, 0x11a4, 0); node(14, 0x41ed, bs, 10); node(15, 0xa1ff, 5); img.write('a.txt', ino(15) + 40, 'latin1'); node(16, 0x21a4, 0);
  const dirent = (n: number, name: string, type: number, len = 8 + ((name.length + 3) & ~3)) => cat(u32(n), u16(len), [name.length, type], name.padEnd(len - 8, '\0'));
  const rootDir = cat(dirent(2, '.', 2), dirent(2, '..', 2), dirent(12, 'a.txt', 1), dirent(13, 'fifo', 5), dirent(14, 'd', 2), dirent(15, 'l', 7));
  cat(rootDir, dirent(16, 'tty', 3, bs - rootDir.length)).copy(img, 8 * bs);
  img.write('hello', 9 * bs);
  const sub = cat(dirent(14, '.', 2), dirent(2, '..', 2));
  cat(sub, dirent(2, 'back', 2, bs - sub.length)).copy(img, 10 * bs); // d/back: the root again
  const a = open(img, 'e.img');
  assert.equal(a.type, 'ext');
  assert.deepEqual(paths(a), ['a.txt', 'd', 'd/back', 'l']);
  assert.equal(a.entries[0].read().toString(), 'hello'); assert.equal(a.entries[0].mtime, 1_700_000_000); assert.equal(a.entries[3].link, 'a.txt');
  assert.deepEqual(a.notes, ['blocks 1024, volume vol', LOOP(1), '2 entries not listed: special files (devices, sockets, FIFOs)']);
});

test('ISO 9660: a directory record pointing back to the root said', () => {
  const img = Buffer.alloc(21 * 2048), S = (n: number) => n * 2048;
  const rec = (lba: number, size: number, dir: boolean, name: Buffer | string) => { const nm = Buffer.isBuffer(name) ? name : Buffer.from(name, 'latin1'), len = 33 + nm.length + ((nm.length + 1) % 2), r = Buffer.alloc(len); r[0] = len; r.writeUInt32LE(lba, 2); r.writeUInt32BE(lba, 6); r.writeUInt32LE(size, 10); r.writeUInt32BE(size, 14); r[25] = dir ? 2 : 0; r.writeUInt16LE(1, 28); r[32] = nm.length; nm.copy(r, 33); return r; };
  img[S(16)] = 1; img.write('CD001', S(16) + 1, 'latin1'); img[S(16) + 6] = 1; rec(18, 2048, true, Buffer.from([0])).copy(img, S(16) + 156);
  img[S(17)] = 255; img.write('CD001', S(17) + 1, 'latin1');
  cat(rec(18, 2048, true, Buffer.from([0])), rec(18, 2048, true, Buffer.from([1])), rec(20, 5, false, 'A.TXT;1'), rec(19, 2048, true, 'SUB')).copy(img, S(18));
  cat(rec(19, 2048, true, Buffer.from([0])), rec(18, 2048, true, Buffer.from([1])), rec(18, 2048, true, 'UP')).copy(img, S(19)); // SUB/UP: the root again
  img.write('hello', S(20));
  const a = open(img, 'i.iso');
  assert.equal(a.type, 'iso');
  assert.deepEqual(paths(a), ['A.TXT']);
  assert.equal(a.entries[0].read().toString(), 'hello');
  assert.deepEqual(a.notes, [LOOP(1)]);
});

test('OLE: a directory chain looping back said, a stream chain looping back refused with the reason', async () => {
  const b = cfb({ S: Buffer.alloc(1024, 1), T: Buffer.from('ok') }), dir = b.readUInt32LE(48), fat = 512 + b.readUInt32LE(76) * 512;
  b.writeUInt32LE(dir, fat + dir * 4); // the directory's chain: back to itself
  b.writeUInt32LE(0, fat); // S (two sectors): sector 0 → 0, the loop met before its size is read
  const a = open(b, 'loop.doc');
  assert.deepEqual(paths(a), ['S', 'T']);
  assert.equal(a.entries[1].read().toString(), 'ok');
  assert.throws(() => a.entries[0].read(), /the sector chain loops back at sector 0 \(damaged file\)/);
  assert.ok(a.notes.includes(`the sector chain of the directory loops back at sector ${dir} (damaged file): read up to the loop`), a.notes.join('\n'));
  const o = await call('ole', { target: put('loop.doc', b) });
  assert.ok(o.limits.includes(`loop.doc: the sector chain of the directory loops back at sector ${dir} (damaged file): read up to the loop`), o.limits.join('\n'));
});

test('extraction: a name taken gets a suffix (never overwritten), every unreadable entry and every bound said', async () => {
  // Two entries of the same name: the second is written beside the first
  const z = zip({ 'x.txt': 'one', 'y.txt': 'two' }, true);
  for (let p = z.indexOf('y.txt'); p >= 0; p = z.indexOf('y.txt', p + 1)) z.write('x', p, 'latin1');
  const r = await data('unpack', { target: put('dup.zip', z), action: 'extract', out: join(home, 'x-dup') });
  assert.equal(r.files, 2); assert.deepEqual(r.errors, []);
  assert.deepEqual(r.notes, ['1 entry whose name was taken already (a duplicate, or a name differing only in case): written with a ~N suffix']);
  assert.equal(readFileSync(join(home, 'x-dup', 'x.txt'), 'utf8'), 'one'); assert.equal(readFileSync(join(home, 'x-dup', 'x~2.txt'), 'utf8'), 'two');
  // Unreadable entries past the first 50 counted, names without a usable part said
  const bad: Archive = { type: 't', notes: [], entries: [...Array.from({ length: 53 }, (_, i) => ({ path: `e${i}`, size: 1, read: (): Buffer => { throw new Error('unreadable'); } })), { path: '../..', size: 1, read: () => Buffer.from('x') }] };
  const w = extractTo(bad, join(home, 'x-bad'));
  assert.equal(w.files, 0); assert.equal(w.errors.length, 52);
  assert.equal(w.errors[0], 'e0: unreadable'); assert.equal(w.errors[50], '3 more entries not written (the first 50 are named above)');
  assert.equal(w.errors[51], '1 entry without a usable name (only dots or separators): not extracted');
  // The file bound: the entries left out are counted
  const three = open(zip({ a: '1', b: '2', c: '3' }), 'three.zip'), v = extractTo(three, join(home, 'x-bound'), { maxFiles: 1 });
  assert.equal(v.files, 1); assert.deepEqual(v.errors, [`bound reached (1 file, ${human(4 * 2 ** 30)}): 2 entries not extracted`]);
  assert.ok(existsSync(join(home, 'x-bound', 'a')) && !existsSync(join(home, 'x-bound', 'b')));
});

test('extract_firmware: nesting depth, identical contents and the extraction bound said; scan_embedded bound said', async () => {
  let inner = zip({ 'a.txt': 'hi' });
  for (let k = 1; k <= 10; k++) inner = zip({ [`l${k}.zip`]: inner });
  const deep = await call('extract_firmware', { target: put('deep.zip', inner), out: join(home, 'x-deep') });
  assert.deepEqual(deep.limits, ['1 content nested more than 8 levels deep: not opened']);
  assert.equal(deep.data.extractions.length, 9);
  const same = zip({ 'p.zip': zip({ 'a.txt': 'same' }), 'q.zip': zip({ 'a.txt': 'same' }) });
  const twice = await call('extract_firmware', { target: put('same.zip', same), out: join(home, 'x-same') });
  assert.deepEqual(twice.limits, ['1 content identical to one opened already: not opened again']);
  const bound = await call('extract_firmware', { target: put('same2.zip', same), out: join(home, 'x-bound2'), max: 1 });
  assert.deepEqual(bound.limits, ['bound of 1 extraction reached: the extraction stopped there (raise “max”)']);
  const two = cat(Buffer.alloc(64), zip({ a: 'x' }), Buffer.alloc(64), zip({ b: 'y' }));
  const s = await call('scan_embedded', { target: put('two.bin', two), max: 1 });
  assert.equal(s.data.length, 1);
  assert.ok(s.limits.some((l: string) => /^1 item found \(bound\): the search stopped at 0x[0-9a-f]+$/.test(l)), s.limits.join('\n'));
});

test('ASAR: directories deeper than 64 levels said', () => {
  let tree: any = { files: { 'x.txt': { size: 1, offset: '1' } } };
  for (let k = 66; k >= 1; k--) tree = { files: { [`d${k}`]: tree } };
  tree.files['top.txt'] = { size: 1, offset: '0' };
  const js = Buffer.from(JSON.stringify(tree)), jp = Buffer.concat([js, Buffer.alloc((4 - (js.length % 4)) % 4)]);
  const a = open(cat(u32(4), u32(8 + jp.length), u32(4 + jp.length), u32(js.length), jp, 'TX'), 'app.asar');
  assert.equal(a.type, 'asar');
  assert.deepEqual(paths(a), ['top.txt']);
  assert.equal(a.entries[0].read().toString(), 'T');
  assert.deepEqual(a.notes, ['1 directory deeper than 64 levels not walked']);
});

test('Minix: a directory linked back and a device said', () => {
  const bs = 1024, img = Buffer.alloc(8 * bs), ino = (n: number) => 4 * bs + (n - 1) * 32;
  for (const [o, v] of [[1024, 32], [1026, 8], [1028, 1], [1030, 1], [1032, 5], [1034, 0], [1040, 0x137f], [1042, 1]]) img.writeUInt16LE(v, o);
  img.writeUInt32LE(0x10081c00, 1036);
  const node = (n: number, mode: number, size: number, zone = 0) => { img.writeUInt16LE(mode, ino(n)); img.writeUInt32LE(size, ino(n) + 4); img.writeUInt32LE(1_700_000_000, ino(n) + 8); img.writeUInt16LE(zone, ino(n) + 14); };
  const de = (n: number, name: string) => cat(u16(n), name.padEnd(14, '\0'));
  node(1, 0x41ed, 5 * 16, 5); node(2, 0x81a4, 5, 6); node(3, 0x41ed, 3 * 16, 7); node(4, 0x21a4, 0);
  cat(de(1, '.'), de(1, '..'), de(2, 'a.txt'), de(3, 'd'), de(4, 'tty')).copy(img, 5 * bs);
  img.write('hello', 6 * bs);
  cat(de(3, '.'), de(1, '..'), de(1, 'up')).copy(img, 7 * bs); // d/up: the root again
  const a = open(img, 'm.img');
  assert.equal(a.type, 'minix');
  assert.deepEqual(paths(a), ['a.txt', 'd', 'd/up']);
  assert.equal(a.entries[0].read().toString(), 'hello');
  assert.deepEqual(a.notes, ['Minix 1, 1024-byte zones', LOOP(1), '1 entry not listed: special files (devices, sockets, FIFOs)']);
});

test('JFFS2: device, loop, damaged node, orphan entry and unreadable link all said', () => {
  const head = (b: Buffer, type: number) => { b.writeUInt16LE(0x1985, 0); b.writeUInt16LE(type, 2); b.writeUInt32LE(b.length, 4); b.writeUInt32LE(crc32raw(b.subarray(0, 8)), 8); };
  const dirent = (pino: number, ino: number, type: number, name: string, bad = false) => { const nm = Buffer.from(name), b = Buffer.alloc(40 + nm.length); head(b, 0xe001); b.writeUInt32LE(pino, 12); b.writeUInt32LE(1, 16); b.writeUInt32LE(ino, 20); b[28] = nm.length; b[29] = type; b.writeUInt32LE((crc32raw(b.subarray(0, 32)) ^ (bad ? 1 : 0)) >>> 0, 32); b.writeUInt32LE(crc32raw(nm), 36); nm.copy(b, 40); return pad(b, 4); };
  const inode = (ino: number, mode: number, data: Buffer, comp = 0) => { const b = Buffer.alloc(68 + data.length); head(b, 0xe002); b.writeUInt32LE(ino, 12); b.writeUInt32LE(1, 16); b.writeUInt32LE(mode, 20); b.writeUInt32LE(data.length, 28); b.writeUInt32LE(data.length, 48); b.writeUInt32LE(data.length, 52); b[56] = comp; b.writeUInt32LE(crc32raw(data), 60); b.writeUInt32LE(crc32raw(b.subarray(0, 60)), 64); data.copy(b, 68); return pad(b, 4); };
  const img = cat(
    dirent(1, 2, 8, 'a.txt'), inode(2, 0o100644, Buffer.from('hello')),
    dirent(1, 3, 2, 'tty'), // character device: counted
    dirent(1, 4, 4, 'd'), dirent(4, 1, 4, 'up'), // d/up: the root again
    dirent(9, 5, 8, 'lost.txt'), // in directory 9, which no entry reaches
    dirent(1, 6, 8, 'bad', true), // wrong node checksum
    dirent(1, 7, 10, 'l'), inode(7, 0o120777, Buffer.from('x'), 9), // compression 9 does not exist
  );
  const a = open(img, 'j.jffs2');
  assert.equal(a.type, 'jffs2');
  assert.deepEqual(paths(a), ['a.txt', 'd', 'd/up', 'l']);
  assert.equal(a.entries[0].read().toString(), 'hello'); assert.equal(a.entries[3].link, '');
  assert.deepEqual(a.notes, ['little-endian', LOOP(1), '1 entry not listed: special files (devices, sockets, FIFOs)', '1 node with a wrong checksum (damaged): not read', '1 entry in directories not reached from the root (their own entry lost or damaged): not listed', '1 symbolic link whose target cannot be read: listed with an empty target']);
});

test('MBR: an extended partition chain looping back, a partition cut by the end of the image and one past it said', () => {
  const img = Buffer.alloc(64 * 512), part = (s: Buffer, i: number, type: number, lba: number, n: number) => { s[446 + i * 16 + 4] = type; s.writeUInt32LE(lba, 446 + i * 16 + 8); s.writeUInt32LE(n, 446 + i * 16 + 12); };
  const s0 = img.subarray(0, 512), ebr = img.subarray(10 * 512, 11 * 512);
  part(s0, 0, 0x83, 2, 4); part(s0, 1, 0x05, 10, 20); part(s0, 2, 0x0c, 60, 10); part(s0, 3, 0x07, 100, 5);
  part(ebr, 0, 0x83, 1, 2); part(ebr, 1, 0x05, 0, 20); // its next record: itself
  s0.writeUInt16LE(0xaa55, 510); ebr.writeUInt16LE(0xaa55, 510);
  const a = open(img, 'disk.img');
  assert.equal(a.type, 'mbr');
  assert.deepEqual(a.entries.map((e) => [e.path, e.size, e.method]), [['partition1.img', 2048, 'Linux'], ['partition2.img', 1024, 'Linux'], ['partition3.img', 2048, 'FAT32']]);
  assert.deepEqual(a.notes, ['3 partitions', 'the extended partition chain loops back to sector 10 (damaged table): not followed again', 'partition3 (FAT32) runs past the end of the image: cut to the 2048 bytes present of 5120 bytes', 'partition4 (NTFS/exFAT) starts past the end of the image (truncated image?): not listed']);
});
