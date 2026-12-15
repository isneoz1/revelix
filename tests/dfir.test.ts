// Windows forensic artifacts: NTFS $MFT, Recycle Bin ($I, INFO2), jump lists, ShimCache, Amcache and SRUM, each built
// byte by byte from the layouts the readers follow (libyal dtformats, winreg-kb, esedb-kb; MS-SHLLINK).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { amcache, appCompatCache, filetime, isAmcache, isSrum, jumpList, lnkEnd, mft, recycleBin, shimCache, sidText, srum, uuid1 } from '../src/formats/dfir.ts';
import { identify } from '../src/formats/identify.ts';
import { Ese } from '../src/formats/tables.ts';
import { Hive } from '../src/formats/windows.ts';
import { call, cfb, ese, hive, lnk, lpwstr, put, storage, u16, u32, u64 } from './helpers.ts';

/** FILETIME of an ISO 8601 time, plus a fraction in 100-ns units. */
const ft = (iso: string, frac = 0n) => (BigInt(Date.parse(iso)) + 11_644_473_600_000n) * 10_000n + frac;
const PG = { offset: 0, limit: 100 };
const MAC = [0x00, 0x0c, 0x29, 0xaa, 0xbb, 0xcc];
/** Version 1 UUID (an object identifier of the link tracking service) made at FILETIME `t` by the machine `mac`. */
function droid(t: bigint, mac = MAC): Buffer {
  const u = t + 5_748_192_000_000_000n, g = Buffer.alloc(16);
  g.writeUInt32LE(Number(u & 0xffffffffn), 0); g.writeUInt16LE(Number((u >> 32n) & 0xffffn), 4); g.writeUInt16LE(Number((u >> 48n) & 0xfffn) | 0x1000, 6);
  g[8] = 0x80; g[9] = 0x01; Buffer.from(mac).copy(g, 10);
  return g;
}
const SID = Buffer.concat([Buffer.from([1, 5, 0, 0, 0, 0, 0, 5]), u32(21), u32(1), u32(2), u32(3), u32(1001)]);

test('FILETIME with its 100-ns fraction, version 1 UUID time and MAC address, SID as text', () => {
  assert.equal(filetime(0n), '');
  assert.equal(filetime(ft('2020-01-01T00:00:00Z')), '2020-01-01T00:00:00.0000000Z');
  assert.equal(filetime(ft('2023-05-05T12:34:56Z', 1234567n)), '2023-05-05T12:34:56.1234567Z');
  assert.equal(filetime(0x7fffffffffffffffn), '0x7fffffffffffffff');
  assert.deepEqual(uuid1(droid(ft('2023-01-02T03:04:05Z', 5n)), 0), { time: '2023-01-02T03:04:05.0000005Z', mac: '00:0c:29:aa:bb:cc' });
  assert.equal(uuid1(Buffer.alloc(16), 0), undefined);
  assert.equal(sidText(SID), 'S-1-5-21-1-2-3-1001');
});

// ---------- $MFT ----------
const RS = 1024;
function attr(type: number, content: Buffer, name = ''): Buffer {
  const nm = Buffer.from(name, 'utf16le'), co = (24 + nm.length + 7) & ~7, len = (co + content.length + 7) & ~7, a = Buffer.alloc(len);
  a.writeUInt32LE(type, 0); a.writeUInt32LE(len, 4); a[9] = name.length; a.writeUInt16LE(24, 10); a.writeUInt32LE(content.length, 16); a.writeUInt16LE(co, 20);
  nm.copy(a, 24); content.copy(a, co);
  return a;
}
/** Non-resident unnamed $DATA of `size` bytes (one run). */
function nonResident(size: bigint): Buffer {
  const a = Buffer.alloc(72);
  a.writeUInt32LE(0x80, 0); a.writeUInt32LE(72, 4); a[8] = 1; a.writeUInt16LE(64, 10); a.writeBigUInt64LE((size + 4095n) / 4096n - 1n, 24); a.writeUInt16LE(64, 32);
  a.writeBigUInt64LE((size + 4095n) & ~4095n, 40); a.writeBigUInt64LE(size, 48); a.writeBigUInt64LE(size, 56);
  Buffer.from([0x11, 0x01, 0x10, 0x00]).copy(a, 64);
  return a;
}
const si = (created: bigint, other = created) => { const x = Buffer.alloc(48); x.writeBigUInt64LE(created, 0); for (const at of [8, 16, 24]) x.writeBigUInt64LE(other, at); return attr(0x10, x); };
function fname(parent: number, pseq: number, name: string, t: bigint, ns = 1): Buffer {
  const x = Buffer.alloc(66 + name.length * 2);
  x.writeBigUInt64LE(BigInt(parent) | (BigInt(pseq) << 48n), 0);
  for (const at of [8, 16, 24, 32]) x.writeBigUInt64LE(t, at);
  x[64] = name.length; x[65] = ns; x.write(name, 66, 'utf16le');
  return attr(0x30, x);
}
const stream = (d: Buffer | string, name = '') => attr(0x80, Buffer.from(d), name);
function record(no: number, flags: number, attrs: Buffer[], o: { seq?: number; links?: number; base?: number; torn?: boolean } = {}): Buffer {
  const r = Buffer.alloc(RS);
  r.write('FILE', 0, 'latin1'); r.writeUInt16LE(0x30, 4); r.writeUInt16LE(3, 6); r.writeUInt16LE(o.seq ?? 1, 16); r.writeUInt16LE(o.links ?? 1, 18); r.writeUInt16LE(0x38, 20); r.writeUInt16LE(flags, 22);
  let p = 0x38;
  for (const a of attrs) { a.copy(r, p); p += a.length; }
  r.writeUInt32LE(0xffffffff, p);
  r.writeUInt32LE(p + 8, 24); r.writeUInt32LE(RS, 28); r.writeBigUInt64LE(o.base ? BigInt(o.base) | (1n << 48n) : 0n, 32); r.writeUInt32LE(no, 44);
  // Update sequence: the last two bytes of each 512-byte sector go to the array, the sequence number takes their place
  r.writeUInt16LE(7, 0x30);
  for (let i = 1; i <= 2; i++) { const at = i * 512 - 2; r.writeUInt16LE(r.readUInt16LE(at), 0x30 + i * 2); r.writeUInt16LE(o.torn && i === 2 ? 0xbad : 7, at); }
  return r;
}
const T = ft('2024-03-01T10:00:00Z', 1234567n), WHOLE = ft('2020-01-01T00:00:00Z'), FN = ft('2023-05-05T12:34:56Z', 1234567n);
function mftImage(): Buffer {
  const baad = Buffer.alloc(RS);
  baad.write('BAAD', 0, 'latin1');
  return Buffer.concat([
    record(0, 1, [si(T), fname(5, 5, '$MFT', T), nonResident(4096n)]),
    Buffer.alloc(RS), // 1: empty slot
    baad, // 2: marked unreadable by NTFS
    record(3, 1, [si(T), fname(5, 5, 'torn.txt', T)], { torn: true }),
    record(4, 1, [si(T)]), // 4: no file name
    record(5, 3, [si(T), fname(5, 5, '.', T)], { seq: 5 }),
    record(6, 3, [si(T), fname(5, 5, 'Users', T)]),
    record(7, 1, [si(WHOLE), fname(6, 1, 'A~1.TXT', FN, 2), fname(6, 1, 'a.txt', FN), stream('hello'), stream('[ZoneTransfer]\r\nZoneId=3\r\n', 'Zone.Identifier')], { links: 2 }),
    record(8, 0, [si(T), fname(6, 1, 'gone.doc', T), stream(Buffer.alloc(10))]),
    record(9, 2, [si(T), fname(5, 5, 'Old', T)], { seq: 3 }), // deleted directory: its sequence number went from 2 to 3
    record(10, 0, [si(T), fname(9, 2, 'inold.txt', T)], { seq: 2 }),
    record(11, 1, [si(T), fname(50, 1, 'orphan.txt', T)]),
    record(12, 1, [si(T), fname(6, 9, 'reused.txt', T)]),
    record(13, 1, [fname(5, 5, 'a-link.txt', FN), stream('xyz', 'extra')], { base: 7 }), // extension record of 7
    record(14, 3, [si(T), fname(15, 1, 'L1', T)]),
    record(15, 3, [si(T), fname(14, 1, 'L2', T)]),
    record(16, 1, [si(T), fname(14, 1, 'inloop.txt', T)]),
  ]);
}

test('$MFT: full paths, deleted records, absent, reused and looping parents, timestamp hints, streams, extension records', () => {
  const img = mftImage(), r = mft(img, PG), e = r.data.entries, by = (n: number) => e.find((x: any) => x.record === n);
  assert.equal(r.data.record_size, 1024);
  assert.deepEqual(r.data.records, { slots: 17, in_use: 10, deleted: 3, directories: 5, files: 8, extension: 1, without_name: 1, unused: 1, damaged: 1, bad: 1 });
  assert.deepEqual(e.map((x: any) => x.path), ['\\$MFT', '\\torn.txt', '\\', '\\Users', '\\Users\\a.txt', '\\Users\\gone.doc', '\\Old', '\\Old\\inold.txt', '[directory 50, absent]\\orphan.txt', '[directory 6, reused]\\reused.txt', '[loop]\\L1', '[loop]\\L1\\L2', '[loop]\\L1\\inloop.txt']);
  const a = by(7);
  assert.equal(a.type, 'file');
  assert.equal(a.size, 5);
  assert.equal(a.created, '2020-01-01T00:00:00.0000000Z');
  assert.equal(a.fn_created, '2023-05-05T12:34:56.1234567Z');
  assert.deepEqual(a.other_names, ['\\a-link.txt']); // the hard link of the extension record; the DOS 8.3 name is not one
  assert.equal(a.links, 2);
  assert.deepEqual(a.streams, ['Zone.Identifier (26 bytes)', 'extra (3 bytes)']);
  assert.deepEqual(a.alerts, ['$SI created before $FN created', '$SI times in whole seconds']);
  assert.equal(by(0).size, 4096);
  assert.equal(by(3).damaged, true);
  assert.equal(by(8).deleted, true);
  assert.equal(by(9).type, 'directory');
  assert.equal(by(5).type, 'directory');
  assert.equal(by(13), undefined);
  assert.equal(r.data.timestamp_hints, 1);
  assert.deepEqual(r.limits, [
    '1 record with a torn sector or a broken attribute (update sequence mismatch): read as far as possible, marked “damaged”',
    '1 record marked “BAAD” by NTFS (unreadable when written): not read',
    '1 record without a file name attribute: counted, not listed',
  ]);
  // Filter on the path and the markers, paging with the total said
  const pick = (filter: RegExp) => mft(img, { filter, offset: 0, limit: 100 }).data.entries.map((x: any) => x.record);
  assert.deepEqual(pick(/deleted/), [8, 9, 10]);
  assert.deepEqual(pick(/whole seconds/), [7]);
  assert.deepEqual(pick(/\bextra\b/), [7]);
  assert.deepEqual(pick(/absent|reused/), [11, 12]);
  const p = mft(img, { offset: 2, limit: 3 });
  assert.deepEqual(p.data.entries.map((x: any) => x.record), [5, 6, 7]);
  assert.equal(p.limits[0], '13 items in all (offset/limit)');
  // Bytes before the first record and after the last whole one are said
  const off = mft(Buffer.concat([Buffer.alloc(512), img, Buffer.alloc(100)]), PG);
  assert.equal(off.data.records.slots, 17);
  assert.ok(off.limits.includes('512 bytes before the first record not read'));
  assert.ok(off.limits.includes('100 bytes after the last whole record not read'));
  assert.throws(() => mft(Buffer.alloc(4096), PG), /no “FILE” record in the first MiB/);
});

test('$MFT through windows_artifact and open: identified, read without being asked how', async () => {
  const img = mftImage();
  assert.equal(identify(img).type, 'mft');
  const f = put('$MFT', img), o = await call('open', { path: f });
  assert.ok(o.next.includes('windows_artifact'));
  const r = await call('windows_artifact', { target: f, filter: 'reused', limit: 5 });
  assert.equal(r.data.format, 'NTFS master file table ($MFT)');
  assert.deepEqual(r.data.entries.map((x: any) => x.path), ['[directory 6, reused]\\reused.txt']);
});

// ---------- Recycle Bin ----------
test('Recycle Bin: $I versions 1 and 2, INFO2 with a cleared ANSI path, damaged records refused', async () => {
  const del = ft('2024-02-03T04:05:06Z', 7n), deleted = '2024-02-03T04:05:06.0000007Z';
  const v1 = Buffer.alloc(24 + 520);
  v1.writeBigUInt64LE(1n, 0); v1.writeBigUInt64LE(12345n, 8); v1.writeBigUInt64LE(del, 16); v1.write('C:\\Users\\me\\report.pdf', 24, 'utf16le');
  assert.deepEqual(recycleBin(v1, 'C:\\$Recycle.Bin\\S-1-5-21-1\\$IAB12CD.pdf'), { format: 'Windows Recycle Bin record ($I, version 1)', original_path: 'C:\\Users\\me\\report.pdf', size: 12345, deleted, content_file: '$RAB12CD.pdf' });
  const path = 'D:\\données\\été.txt', v2 = Buffer.concat([u64(2), u64(1n << 40n), u64(del), u32(path.length + 1), Buffer.from(`${path}\0`, 'utf16le')]);
  assert.deepEqual(recycleBin(v2, '$I0Q2W3E.txt'), { format: 'Windows Recycle Bin record ($I, version 2)', original_path: path, size: 1099511627776, deleted, content_file: '$R0Q2W3E.txt' });
  assert.throws(() => recycleBin(Buffer.concat([u64(2), u64(0), u64(0), u32(500)]), '$Ix'), /a path of 500 characters runs past the end/);
  // INFO2 (Windows 95 to XP): 800-byte records with the Unicode path; the ANSI path is cleared once the entry is gone
  const rec = (ansi: string, uni: string, idx: number, drive: number, size: number) => { const r = Buffer.alloc(800); r.write(ansi, 0, 'latin1'); r.writeUInt32LE(idx, 260); r.writeUInt32LE(drive, 264); r.writeBigUInt64LE(del, 268); r.writeUInt32LE(size, 276); r.write(uni, 280, 'utf16le'); return r; };
  const info2 = Buffer.concat([u32(5), u32(0), u32(0), u32(800), u32(0), rec('C:\\a\\notes.txt', 'C:\\a\\notes.txt', 1, 2, 4096), rec('', 'D:\\b\\plan.docx', 2, 3, 8192), Buffer.alloc(10)]);
  const r = recycleBin(info2, 'C:\\RECYCLER\\S-1-5-21-1\\INFO2');
  assert.equal(r.format, 'Windows Recycle Bin index (INFO2, 800-byte records)');
  assert.equal(r.records, 2);
  assert.deepEqual(r.entries, [
    { index: 1, original_path: 'C:\\a\\notes.txt', drive: 'C:', deleted, recorded_size: 4096, stored_as: 'Dc1.txt' },
    { index: 2, original_path: 'D:\\b\\plan.docx', drive: 'D:', deleted, recorded_size: 8192, stored_as: 'Dd2.docx', ansi_path_cleared: true },
  ]);
  assert.deepEqual(r.limits, ['10 bytes after the last whole record not read']);
  // Windows 95 and 98: 280-byte records, the ANSI path alone
  const old = Buffer.concat([u32(4), u32(0), u32(0), u32(280), u32(0), rec('C:\\x.bat', '', 0, 2, 512).subarray(0, 280)]);
  assert.deepEqual(recycleBin(old, 'INFO2').entries.map((x: any) => [x.original_path, x.stored_as]), [['C:\\x.bat', 'Dc0.bat']]);
  assert.throws(() => recycleBin(Buffer.alloc(64), 'x'), /INFO2 index expected/);
  // Identified by name and content, read by windows_artifact, paged with the total said
  assert.equal(identify(v2, '$I0Q2W3E.txt').type, 'recycle');
  assert.equal(identify(info2, 'INFO2').type, 'recycle');
  assert.equal(identify(v2, 'other.bin').type === 'recycle', false);
  const t = await call('windows_artifact', { target: put('$IAB12CD.pdf', v1) });
  assert.equal(t.data.original_path, 'C:\\Users\\me\\report.pdf');
  const i = await call('windows_artifact', { target: put('INFO2', info2), limit: 1 });
  assert.equal(i.data.entries.length, 1);
  assert.ok(i.limits.some((l: string) => /2 items|offset/.test(l)), JSON.stringify(i.limits));
});

// ---------- Jump lists ----------
function destEntry(version: number, o: { no: number; path: string; time: bigint; pin?: number; host?: string; obj?: Buffer }): Buffer {
  const fixed = version === 1 ? 114 : 130, e = Buffer.alloc(fixed + o.path.length * 2 + (version === 1 ? 0 : 4));
  Buffer.from('11223344556677889900aabbccddeeff', 'hex').copy(e, 8); (o.obj ?? Buffer.alloc(16)).copy(e, 24);
  e.write(o.host ?? '', 72, 'latin1'); e.writeUInt32LE(o.no, 88); e.writeBigUInt64LE(o.time, 100); e.writeUInt32LE(o.pin ?? 0xffffffff, 108);
  e.writeUInt16LE(o.path.length, fixed - 2); e.write(o.path, fixed, 'utf16le');
  return e;
}
const destList = (version: number, pinned: number, entries: Buffer[], announced = entries.length) => Buffer.concat([u32(version), u32(announced), u32(pinned), Buffer.alloc(20), ...entries]);

test('jump list (automaticDestinations-ms): DestList versions 1, 3, 4 and 6 joined to their shortcut streams', () => {
  const when = ft('2024-06-01T08:00:00Z'), born = ft('2023-01-02T03:04:05Z', 5n);
  for (const version of [1, 3, 4, 6]) {
    const dl = destList(version, 1, [destEntry(version, { no: 1, path: 'C:\\Docs\\a.docx', time: when, host: 'desktop-01', obj: droid(born), pin: 0 }), destEntry(version, { no: 0x1a, path: 'C:\\x.exe', time: when }), destEntry(version, { no: 7, path: 'C:\\gone.txt', time: when })]);
    const f = cfb({ DestList: dl, 1: lnk({ path: 'C:\\Docs\\a.docx', description: 'Report', machine: 'desktop-01' }), '1a': lnk({ path: 'C:\\x.exe', args: '--flag' }), '2b': lnk({ path: 'C:\\alone.txt' }) });
    const j = jumpList(f, 'C:\\x\\5f7b5f1e01b83767.automaticDestinations-ms');
    assert.deepEqual(j.data, { format: `Windows jump list (automaticDestinations-ms, DestList version ${version})`, app_id: '5f7b5f1e01b83767', entries: 4, pinned: 1, shortcuts: 3 });
    const [a, b, c, d] = j.rows;
    assert.deepEqual([a.entry, a.path, a.modified, a.pinned, a.host], [1, 'C:\\Docs\\a.docx', '2024-06-01T08:00:00.0000000Z', 0, 'desktop-01']);
    assert.deepEqual([a.object_time, a.mac_address, a.volume_id], ['2023-01-02T03:04:05.0000005Z', '00:0c:29:aa:bb:cc', '44332211-6655-8877-9900-AABBCCDDEEFF']);
    assert.deepEqual([a.target.path, a.target.description, a.target.tracker.machine, a.target.blocks], ['C:\\Docs\\a.docx', 'Report', 'desktop-01', undefined]);
    assert.deepEqual([b.entry, b.target.arguments, b.pinned, b.object_time], [0x1a, '--flag', undefined, undefined]);
    assert.deepEqual([c.entry, c.target], [7, null]);
    assert.deepEqual([d.entry, d.path, d.destlist], [0x2b, 'C:\\alone.txt', false]);
    assert.deepEqual(j.limits, ['1 shortcut stream without a DestList entry: listed with destlist=false', '1 DestList entry without a shortcut stream (target=null)']);
  }
  // Entries announced past the end of the stream, an undocumented version, no DestList at all: said
  const cut = jumpList(cfb({ DestList: destList(3, 0, [destEntry(3, { no: 1, path: 'C:\\a', time: when })], 3), 1: lnk({ path: 'C:\\a' }) }));
  assert.deepEqual(cut.limits, ['2 of 3 DestList entries run past the end of the stream: not read']);
  const v9 = jumpList(cfb({ DestList: destList(9, 0, [destEntry(3, { no: 1, path: 'C:\\a', time: when })]), 1: lnk({ path: 'C:\\a' }) }));
  assert.equal(v9.rows[0].path, 'C:\\a');
  assert.match(v9.limits[0], /DestList version 9 is not documented/);
  const none = jumpList(cfb({ 1: lnk({ path: 'C:\\a' }) }));
  assert.deepEqual(none.rows.map((x) => [x.entry, x.path]), [[1, 'C:\\a']]);
  assert.equal(none.limits[0], 'no DestList stream: the entries are the shortcuts alone');
  // A damaged shortcut stream is named, the others still read
  const bad = jumpList(cfb({ DestList: destList(3, 0, []), 1: Buffer.from('not a shortcut'), 2: lnk({ path: 'C:\\b' }) }));
  assert.deepEqual(bad.rows.map((x) => x.entry), [2]);
  assert.match(bad.limits[0], /shortcut stream “1” unreadable/);
  // A DestList shorter than its header: the shortcuts alone, said
  const short = jumpList(cfb({ DestList: Buffer.alloc(10), 1: lnk({ path: 'C:\\a' }) }));
  assert.deepEqual([short.rows.map((x) => x.path), short.limits], [['C:\\a'], ['DestList stream of 10 bytes, shorter than its 32-byte header: the entries are the shortcuts alone', '1 shortcut stream without a DestList entry: listed with destlist=false']]);
  // The property store of the list (Windows 10 and later) decoded; another stream named with its size; a damaged store said
  const store = Buffer.concat([storage('D5CDD505-2E9C-101B-9397-08002B2CF9AE', [['MsGrimVersion', lpwstr('1')], ['Revision', lpwstr('12')]]), u32(0)]);
  const ps = jumpList(cfb({ DestList: destList(6, 0, [destEntry(6, { no: 1, path: 'C:\\a', time: when })]), 1: lnk({ path: 'C:\\a' }), DestListPropertyStore: Buffer.concat([u32(store.length), store]), Extra: Buffer.alloc(5) }));
  assert.deepEqual([ps.data.properties, ps.limits], [{ MsGrimVersion: '1', Revision: '12' }, ['1 other stream not interpreted: “Extra” (5 bytes)']]);
  const ps2 = jumpList(cfb({ DestList: destList(6, 0, []), DestListPropertyStore: Buffer.concat([u32(40), u32(400), u32(0x53505331), Buffer.alloc(32)]) }));
  assert.deepEqual([ps2.data.properties, ps2.limits], [undefined, ['DestListPropertyStore: property storage at offset 0 damaged: 40 bytes of the store not read']]);
});

const CLS = Buffer.from('0114020000000000c000000000000046', 'hex'), END = u32(0xbabffbab);
test('jump list (customDestinations-ms): custom, known and task categories; what cannot be read is said', () => {
  const name = 'Pinned', custom = Buffer.concat([u32(0), u16(name.length), Buffer.from(name, 'utf16le'), u32(2), CLS, lnk({ path: 'C:\\p\\one.txt' }), CLS, lnk({ path: 'C:\\p\\two.txt', description: 'Two' }), END]);
  const known = Buffer.concat([u32(1), u32(2), END]), tasks = Buffer.concat([u32(2), u32(1), CLS, lnk({ path: 'C:\\app.exe', args: '/new' }), END]);
  const f = Buffer.concat([u32(2), u32(3), u32(0), custom, known, tasks]);
  const j = jumpList(f, '9b9cdc69c1c24e2b.customDestinations-ms');
  assert.equal(j.data.format, 'Windows jump list (customDestinations-ms)');
  assert.equal(j.data.app_id, '9b9cdc69c1c24e2b');
  assert.deepEqual(j.data.categories, [{ category: 'Pinned', type: 'custom', entries: 2 }, { category: 'recent', type: 'known', entries: undefined }, { category: 'tasks', type: 'tasks', entries: 1 }]);
  assert.deepEqual(j.rows.map((r) => [r.category, r.path]), [['Pinned', 'C:\\p\\one.txt'], ['Pinned', 'C:\\p\\two.txt'], ['tasks', 'C:\\app.exe']]);
  assert.deepEqual([j.rows[1].description, j.rows[2].arguments], ['Two', '/new']);
  assert.deepEqual(j.limits, []);
  assert.deepEqual(jumpList(Buffer.concat([f, Buffer.alloc(7)])).limits, ['7 bytes after the last category not read']);
  // An entry of another class: its size is unknown, so the rest is not read, and that is said
  const other = jumpList(Buffer.concat([u32(2), u32(1), u32(0), u32(2), u32(1), Buffer.alloc(16, 0x11), Buffer.alloc(80)]));
  assert.deepEqual(other.data.categories, [{ category: 'tasks', type: 'tasks', entries: 1, read: 0 }]);
  assert.equal(other.limits[0], 'entry of class {11111111-1111-1111-1111-111111111111} in “tasks”: its size is not known, the rest of the file is not read');
  const noEnd = jumpList(Buffer.concat([u32(2), u32(2), u32(0), u32(1), u32(1), u32(0)]));
  assert.match(noEnd.limits[0], /category “frequent” without its end marker/);
  assert.throws(() => jumpList(Buffer.from('random data here')), /Windows jump list expected/);
  // Shortcut boundaries: the whole structure walked, a damaged one refused
  const one = lnk({ path: 'C:\\a', description: 'd', args: 'x', machine: 'm' });
  assert.equal(lnkEnd(Buffer.concat([one, Buffer.alloc(9)]), 0), one.length);
  assert.equal(lnkEnd(one.subarray(0, 90), 0), -1);
  assert.equal(identify(f, 'x.customDestinations-ms').type, 'jumplist');
  assert.equal(identify(cfb({ DestList: destList(3, 0, []) })).type, 'jumplist');
});

test('jump lists through windows_artifact: filter on paths, arguments and categories, paging said', async () => {
  const when = ft('2024-06-01T08:00:00Z');
  const f = put('5f7b5f1e01b83767.automaticDestinations-ms', cfb({ DestList: destList(4, 0, [destEntry(4, { no: 1, path: 'C:\\a.txt', time: when }), destEntry(4, { no: 2, path: 'C:\\b.txt', time: when })]), 1: lnk({ path: 'C:\\a.txt' }), 2: lnk({ path: 'C:\\b.txt', args: 'secret-flag' }) }));
  const all = await call('windows_artifact', { target: f });
  assert.equal(all.data.list.length, 2);
  const flt = await call('windows_artifact', { target: f, filter: 'secret' });
  assert.deepEqual(flt.data.list.map((x: any) => x.entry), [2]);
  const pg = await call('windows_artifact', { target: f, limit: 1 });
  assert.equal(pg.data.list.length, 1);
  assert.ok(pg.limits.length > 0);
});

// ---------- Application compatibility cache ----------
const XP = (paths: string[], t: bigint, announced = paths.length) => { const b = Buffer.alloc(400 + paths.length * 552); b.writeUInt32LE(0xdeadbeef, 0); b.writeUInt32LE(announced, 4); paths.forEach((p, i) => { const o = 400 + i * 552; b.write(p, o, 'utf16le'); b.writeBigUInt64LE(t, o + 528); b.writeBigUInt64LE(BigInt(1000 + i), o + 536); b.writeBigUInt64LE(t + 10_000_000n, o + 544); }); return b; };
/** Windows Vista (0xbadc0ffe) and 7 (0xbadc0fee), 32- or 64-bit entries, paths after the entries. */
function nt6(sig: number, wide: boolean, entries: { path: string; t: bigint; ins: number }[]): Buffer {
  const seven = sig === 0xbadc0fee, h = seven ? 128 : 8, es = seven ? (wide ? 48 : 32) : wide ? 32 : 24, tOff = wide ? 16 : 8;
  const strings = entries.map((e) => Buffer.from(e.path, 'utf16le')), base = h + entries.length * es, b = Buffer.alloc(base + strings.reduce((s, x) => s + x.length, 0));
  b.writeUInt32LE(sig, 0); b.writeUInt32LE(entries.length, 4);
  let at = base;
  entries.forEach((e, i) => {
    const o = h + i * es, s = strings[i];
    b.writeUInt16LE(s.length, o); b.writeUInt16LE(s.length + 2, o + 2);
    if (wide) b.writeBigUInt64LE(BigInt(at), o + 8); else b.writeUInt32LE(at, o + 4);
    b.writeBigUInt64LE(e.t, o + tOff); b.writeUInt32LE(e.ins, o + tOff + 8);
    if (seven) { if (wide) b.writeBigUInt64LE(16n, o + 32); else b.writeUInt32LE(16, o + 24); }
    s.copy(b, at); at += s.length;
  });
  return b;
}
/** Windows 8.0 (“00ts”), 8.1 (“10ts”, 128-byte header) and 10 (“10ts”, 48- or 52-byte header). */
function nt62(kind: '8.0' | '8.1' | '10' | '10b', entries: { path: string; t: bigint }[], announced = entries.length): Buffer {
  const hsize = kind === '10' ? 48 : kind === '10b' ? 52 : 128, eight = kind === '8.0' || kind === '8.1', h = Buffer.alloc(hsize);
  h.writeUInt32LE(hsize, 0);
  if (kind === '10') h.writeUInt32LE(announced, 36);
  if (kind === '10b') h.writeUInt32LE(announced, 40);
  return Buffer.concat([h, ...entries.map((e) => {
    const p = Buffer.from(e.path, 'utf16le'), flags = eight ? Buffer.concat([u32(2), u32(0), kind === '8.1' ? u16(0) : Buffer.alloc(0)]) : Buffer.alloc(0);
    const body = Buffer.concat([u16(p.length), p, flags, u64(e.t), u32(3), Buffer.from([1, 2, 3])]);
    return Buffer.concat([Buffer.from(kind === '8.0' ? '00ts' : '10ts', 'latin1'), u32(0x12345678), u32(body.length), body]);
  })]);
}

test('AppCompatCache: every layout from Windows XP to Windows 10, the executed flag, cut and unknown layouts said', () => {
  const t = ft('2022-02-02T02:02:02Z', 9n), mod = '2022-02-02T02:02:02.0000009Z', two = [{ path: 'C:\\a.exe', t, ins: 2 }, { path: 'C:\\b.exe', t, ins: 0 }];
  const xp = appCompatCache(XP(['C:\\a.exe', 'C:\\b.exe'], t));
  assert.equal(xp.variant, 'Windows XP (32-bit)');
  assert.deepEqual(xp.entries[1], { position: 1, path: 'C:\\b.exe', modified: mod, size: 1001, updated: '2022-02-02T02:02:03.0000009Z' });
  assert.deepEqual(appCompatCache(XP(['C:\\a.exe'], t, 3)).limits, ['2 of 3 announced entries past the end of the value: not read']);
  for (const [sig, wide, variant] of [[0xbadc0ffe, false, 'Windows Vista / Server 2008 (32-bit)'], [0xbadc0ffe, true, 'Windows Vista / Server 2008 (64-bit)'], [0xbadc0fee, false, 'Windows 7 / Server 2008 R2 (32-bit)'], [0xbadc0fee, true, 'Windows 7 / Server 2008 R2 (64-bit)']] as const) {
    const c = appCompatCache(nt6(sig, wide, two));
    assert.equal(c.variant, variant);
    assert.equal(c.announced, 2);
    assert.deepEqual(c.entries.map((e) => [e.position, e.path, e.modified, e.executed, e.insertion_flags]), [[0, 'C:\\a.exe', mod, true, '0x2'], [1, 'C:\\b.exe', mod, undefined, '0x0']]);
    if (sig === 0xbadc0fee) assert.equal(c.entries[0].data_size, 16);
    else assert.match(c.limits[0], /Windows Server 2003 uses this layout too/);
  }
  for (const [kind, variant] of [['8.0', 'Windows 8.0 / Server 2012'], ['8.1', 'Windows 8.1 / Server 2012 R2'], ['10', 'Windows 10 before version 1703'], ['10b', 'Windows 10 version 1703 or later (52-byte header)']] as const) {
    const c = appCompatCache(nt62(kind, two));
    assert.equal(c.variant, variant);
    assert.deepEqual(c.entries.map((e) => [e.position, e.path, e.modified, e.data_size]), [[0, 'C:\\a.exe', mod, 3], [1, 'C:\\b.exe', mod, 3]]);
    if (kind.startsWith('8')) { assert.equal(c.entries[0].insertion_flags, '0x2'); assert.match(c.limits.at(-1)!, /Windows 8: the meaning of the insertion and shim flags is not documented/); }
    else { assert.equal(c.announced, 2); assert.equal(c.entries[0].insertion_flags, undefined); }
  }
  assert.deepEqual(appCompatCache(nt62('10', two, 3)).limits, ['3 entries announced by the header, 2 read']);
  assert.match(appCompatCache(Buffer.concat([nt62('10', two), Buffer.from('junkjunkjunkjunk')])).limits[0], /16 bytes after entry 1 without an entry signature: not read/);
  assert.throws(() => appCompatCache(Buffer.concat([u32(0x12345678), Buffer.alloc(60)])), /unknown layout \(first value 0x12345678\)/);
  assert.throws(() => appCompatCache(Buffer.alloc(4)), /too short/);
});

test('ShimCache: every control set of a SYSTEM hive, the current one marked; a raw value file read too', async () => {
  const t = ft('2024-01-01T00:00:00Z');
  const acc = (blob: Buffer) => ({ keys: { Control: { keys: { 'Session Manager': { keys: { AppCompatCache: { values: { AppCompatCache: blob } } } } } } } });
  const sys = hive({ keys: { Select: { values: { Current: 1, Default: 1, LastKnownGood: 2 } }, ControlSet001: acc(nt62('10b', [{ path: 'C:\\Windows\\a.exe', t }, { path: 'C:\\b.exe', t }])), ControlSet002: acc(nt6(0xbadc0fee, true, [{ path: '\\??\\C:\\old.exe', t, ins: 2 }])) } });
  const s = shimCache(new Hive(sys));
  assert.equal(s.data.format, 'Application compatibility cache (ShimCache)');
  assert.deepEqual(s.data.control_sets.map((c: any) => [c.control_set, c.current, c.variant, c.entries, c.announced]), [['ControlSet001', true, 'Windows 10 version 1703 or later (52-byte header)', 2, 2], ['ControlSet002', undefined, 'Windows 7 / Server 2008 R2 (64-bit)', 1, 1]]);
  assert.deepEqual(s.rows.map((r) => [r.control_set, r.position, r.path, r.executed]), [['ControlSet001', 0, 'C:\\Windows\\a.exe', undefined], ['ControlSet001', 1, 'C:\\b.exe', undefined], ['ControlSet002', 0, '\\??\\C:\\old.exe', true]]);
  assert.throws(() => shimCache(new Hive(hive({ keys: { Select: { values: { Current: 1 } } } }))), /no application compatibility cache in this hive/);
  // A SYSTEM hive opens as a registry hive; as=shimcache reads the cache, with the filter
  const f = put('SYSTEM', sys);
  const r = await call('windows_artifact', { target: f, as: 'shimcache', filter: 'old' });
  assert.deepEqual(r.data.entries.map((e: any) => e.path), ['\\??\\C:\\old.exe']);
  const v = await call('windows_artifact', { target: put('appcompatcache.bin', nt62('10', [{ path: 'C:\\c.exe', t }])), as: 'shimcache' });
  assert.deepEqual([v.data.variant, v.data.entries.length], ['Windows 10 before version 1703', 1]);
});

// ---------- Amcache ----------
const AM_FILE = { LowerCaseLongPath: 'c:\\tools\\tool.exe', Name: 'tool.exe', FileId: `0000${'a'.repeat(40)}`, Size: 123456n, Version: '1.2.3', ProductName: 'Tool', Publisher: 'ACME', LinkDate: '01/02/2024 03:04:05', BinaryType: 'pe64_amd64', ProgramId: '0000f00d', IsOsComponent: 0, Usn: 987654321n };
function amcacheHive(): Buffer {
  return hive({ keys: { Root: { keys: {
    InventoryApplicationFile: { keys: { 'tool.exe|1a2b3c4d5e6f7a8b': { values: AM_FILE } } },
    InventoryApplication: { keys: { '0000f00d': { values: { Name: 'Tool', Version: '1.2.3', Publisher: 'ACME', InstallDate: '01/02/2024 03:04:05', Source: 'AddRemoveProgram', RootDirPath: 'C:\\tools', UninstallString: '"C:\\tools\\uninstall.exe"', MsiProductCode: '', OSVersionAtInstallTime: '10.0.22631' } } } },
    File: { keys: { '{11111111-2222-3333-4444-555555555555}': { keys: { '1000000abcd': { values: { 15: 'C:\\Old\\legacy.exe', 101: `0000${'b'.repeat(40)}`, 6: 4096, 0: 'Legacy', 1: 'Old Corp', c: 'Legacy tool', 11: ft('2015-05-05T05:05:05Z'), 12: ft('2015-04-04T04:04:04Z'), f: 1430802305, 100: '0000beef' } } } } } },
    InventoryDevicePnp: { keys: { 'usb#vid_1234': { values: { Description: 'USB stick', Manufacturer: 'Generic', Blob: Buffer.from([1, 2, 3]) } } } },
  } } } });
}

test('Amcache: files of both layouts, applications, any other inventory raw, absent views named', async () => {
  const h = new Hive(amcacheHive());
  assert.equal(isAmcache(h), true);
  assert.equal(isAmcache(new Hive(hive({ keys: { Select: {} } }))), false);
  const files = amcache(h, 'files', PG);
  assert.equal(files.data.format, 'Amcache (Windows program inventory)');
  assert.deepEqual([files.data.view, files.data.keys, files.data.views], ['files', ['InventoryApplicationFile', 'File'], ['files', 'applications', 'devices']]);
  const [a, b] = files.data.entries;
  assert.match(a.key_written, /^2024-01-17T/);
  delete a.key_written; delete b.key_written;
  assert.deepEqual(a, { source: 'InventoryApplicationFile', path: 'c:\\tools\\tool.exe', name: 'tool.exe', sha1: 'a'.repeat(40), size: 123456, version: '1.2.3', product: 'Tool', publisher: 'ACME', link_date: '01/02/2024 03:04:05', binary_type: 'pe64_amd64', os_component: 0, program_id: '0000f00d', usn: 987654321, key: 'tool.exe|1a2b3c4d5e6f7a8b' });
  assert.deepEqual(b, { source: 'File', path: 'C:\\Old\\legacy.exe', sha1: 'b'.repeat(40), size: 4096, product: 'Legacy', company: 'Old Corp', description: 'Legacy tool', modified: '2015-05-05T05:05:05.0000000Z', created: '2015-04-04T04:04:04.0000000Z', link_time: '2015-05-05T05:05:05.000Z', program_id: '0000beef', volume: '{11111111-2222-3333-4444-555555555555}', file_reference: '1000000abcd' });
  const apps = amcache(h, 'applications', PG).data.entries;
  assert.deepEqual([apps.length, apps[0].name, apps[0].install_source, apps[0].uninstall, apps[0].os_version, apps[0].msi_product_code], [1, 'Tool', 'AddRemoveProgram', '"C:\\tools\\uninstall.exe"', '10.0.22631', undefined]);
  const dev = amcache(h, 'devices', PG).data.entries[0];
  assert.deepEqual([dev.source, dev.key, dev.Description, dev.Blob], ['InventoryDevicePnp', 'usb#vid_1234', 'USB stick', '010203']);
  assert.throws(() => amcache(h, 'drivers', PG), /no “InventoryDriverBinary” in this Amcache hive; present: files, applications, devices/);
  assert.deepEqual(amcache(h, 'files', { filter: /legacy/i, offset: 0, limit: 100 }).data.entries.map((x: any) => x.source), ['File']);
  const one = amcache(h, 'files', { offset: 0, limit: 1 });
  assert.deepEqual([one.data.entries.length, one.limits], [1, ['2 items in all (offset/limit)']]);
  // An Amcache hive opens as Amcache; asking for a key gives the registry view
  const f = put('Amcache.hve', amcacheHive());
  assert.equal((await call('windows_artifact', { target: f })).data.format, 'Amcache (Windows program inventory)');
  assert.equal((await call('windows_artifact', { target: f, view: 'applications' })).data.entries[0].name, 'Tool');
  assert.notEqual((await call('windows_artifact', { target: f, key: 'Root' })).data?.format, 'Amcache (Windows program inventory)');
});

// ---------- SRUM ----------
const SRUM_APPS = '{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}', SRUM_CONN = '{DD6636C4-8929-4683-974E-22C046A43763}';
/** OLE automation date (days since 1899-12-30) of an ISO time. */
const oleDate = (iso: string) => Date.parse(iso) / 864e5 + 25569;
const COMMON = [{ id: 1, name: 'AutoIncId', type: 4 }, { id: 2, name: 'TimeStamp', type: 8 }, { id: 3, name: 'AppId', type: 4 }, { id: 4, name: 'UserId', type: 4 }];
function srumDb(state = 2): Buffer {
  return ese([
    { name: 'SruDbIdMapTable', columns: [{ id: 1, name: 'IdType', type: 2 }, { id: 2, name: 'IdIndex', type: 4 }, { id: 256, name: 'IdBlob', type: 11 }], rows: [
      { IdType: 0, IdIndex: 1, IdBlob: Buffer.from('\\Device\\HarddiskVolume3\\Windows\\explorer.exe\0', 'utf16le') },
      { IdType: 3, IdIndex: 2, IdBlob: SID },
      { IdType: 2, IdIndex: 3, IdBlob: Buffer.from('Microsoft.Windows.Search_cw5n1h2txyewy', 'utf16le') },
    ] },
    { name: SRUM_APPS, columns: [...COMMON, { id: 5, name: 'ForegroundBytesRead', type: 15 }], rows: [
      { AutoIncId: 10, TimeStamp: oleDate('2024-04-01T12:00:00Z'), AppId: 1, UserId: 2, ForegroundBytesRead: 5000n },
      { AutoIncId: 11, TimeStamp: oleDate('2024-04-01T18:00:00Z'), AppId: 99, UserId: 2, ForegroundBytesRead: 7n },
    ] },
    { name: SRUM_CONN, columns: [...COMMON, { id: 5, name: 'ConnectedTime', type: 4 }, { id: 6, name: 'ConnectStartTime', type: 15 }], rows: [
      { AutoIncId: 1, TimeStamp: oleDate('2024-04-01T12:00:00Z'), AppId: 3, UserId: 2, ConnectedTime: 3600, ConnectStartTime: ft('2024-04-01T11:00:00Z', 1n) },
    ] },
  ], state);
}

test('SRUM: application and user identifiers resolved, times converted, unknown identifiers and a dirty database said', async () => {
  const e = new Ese(srumDb());
  assert.equal(isSrum(e), true);
  const r = srum(e, 'apps', PG);
  assert.deepEqual({ ...r.data, entries: undefined }, { format: 'SRUM database (System Resource Usage Monitor)', view: 'apps', table: SRUM_APPS, content: 'application resource usage (CPU cycles, bytes read and written)', identifiers: 3, views: ['apps', 'connectivity'], entries: undefined });
  assert.deepEqual(r.data.entries, [
    { id: 10, time: '2024-04-01T12:00:00.000Z', app: '\\Device\\HarddiskVolume3\\Windows\\explorer.exe', user: 'S-1-5-21-1-2-3-1001', ForegroundBytesRead: 5000 },
    { id: 11, time: '2024-04-01T18:00:00.000Z', app: '#99', user: 'S-1-5-21-1-2-3-1001', ForegroundBytesRead: 7 },
  ]);
  assert.deepEqual(r.limits, ['1 application or user identifier absent from SruDbIdMapTable: shown as #number', 'database in dirty-shutdown state (copied while in use): what is still only in its transaction logs (SRU*.log) is not in this file']);
  const c = srum(e, 'connectivity', PG).data.entries[0];
  assert.deepEqual([c.app, c.ConnectedTime, c.ConnectStartTime], ['Microsoft.Windows.Search_cw5n1h2txyewy', 3600, '2024-04-01T11:00:00.0000001Z']);
  assert.deepEqual(srum(e, 'apps', { filter: /explorer/, offset: 0, limit: 100 }).data.entries.map((x: any) => x.id), [10]);
  assert.equal(srum(e, SRUM_CONN.toLowerCase(), PG).data.table, SRUM_CONN);
  assert.throws(() => srum(e, 'network', PG), /no table “network” in this SRUM database; views present: apps, connectivity \(or a table name\)/);
  assert.deepEqual(srum(new Ese(srumDb(3)), 'apps', PG).limits, ['1 application or user identifier absent from SruDbIdMapTable: shown as #number']);
  // Through the tools: SRUDB.dat is suggested to windows_artifact and read as SRUM; another ESE database is refused, said why
  const f = put('SRUDB.dat', srumDb()), o = await call('open', { path: f });
  assert.deepEqual(o.next, ['windows_artifact', 'decode']);
  const t = await call('windows_artifact', { target: f, view: 'connectivity' });
  assert.equal(t.data.entries[0].ConnectedTime, 3600);
  const other = put('other.edb', ese([{ name: 'Things', columns: [{ id: 1, name: 'N', type: 4 }], rows: [{ N: 1 }] }]));
  await assert.rejects(call('windows_artifact', { target: other }), /not a SRUM database/);
});
