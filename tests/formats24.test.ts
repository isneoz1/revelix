// 2.4 formats (REA 7 parity): Mega Drive cartridges (including SMD dumps), Nintendo 64 (three byte orders, CIC, CRC),
// Nintendo DS (FNT, FAT, overlays), GPU resources and media (DDS, GLB, KTX, KTX2, Bink, Vulkan cache, XMA2, Opus),
// LabVIEW containers, thin ar archives, Unity packages, auditd and Kubernetes audit logs. Fixtures built
// from the public specifications; no proprietary data.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import { call, data, put, cat, u16, u32, u64, u16b, u32b, tar, elf32 } from './helpers.ts';
import { identify } from '../src/formats/identify.ts';
import { crc16Modbus } from '../src/formats/roms.ts';

// ---------- Mega Drive ----------
function mdImage(): Buffer {
  const m = Buffer.alloc(0x4000);
  m.writeUInt32BE(0x00fffe00, 0); m.writeUInt32BE(0x00000200, 4);
  for (let i = 2; i < 64; i++) m.writeUInt32BE(0x00000300, i * 4);
  m.write('SEGA MEGA DRIVE ', 0x100, 'latin1'); m.write('(C)REVX 2026.DEC', 0x110, 'latin1');
  m.write('REVELIX'.padEnd(48), 0x120, 'latin1'); m.write('REVELIX TEST'.padEnd(48), 0x150, 'latin1');
  m.write('GM 00001234-', 0x180, 'latin1'); m.write('01', 0x18c, 'latin1'); m.write('J6'.padEnd(16), 0x190, 'latin1');
  m.writeUInt32BE(0, 0x1a0); m.writeUInt32BE(0x3fff, 0x1a4); m.writeUInt32BE(0xff0000, 0x1a8); m.writeUInt32BE(0xffffff, 0x1ac);
  m.write('RA', 0x1b0, 'latin1'); m[0x1b2] = 0xf8; m[0x1b3] = 0x20; m.writeUInt32BE(0x200001, 0x1b4); m.writeUInt32BE(0x203fff, 0x1b8);
  m.write(' '.repeat(52), 0x1bc, 'latin1'); m.write('JUE', 0x1f0, 'latin1'); m.write(' '.repeat(13), 0x1f3, 'latin1');
  for (let i = 0x200; i < 0x4000; i++) m[i] = (i * 7) & 0xff;
  let s = 0; for (let o = 0x200; o < 0x4000; o += 2) s = (s + m.readUInt16BE(o)) & 0xffff;
  m.writeUInt16BE(s, 0x18e);
  return m;
}
function smd(m: Buffer): Buffer {
  const n = m.length / 16384, h = Buffer.alloc(512); h[0] = n; h[1] = 3; h[8] = 0xaa; h[9] = 0xbb;
  const blocks = Array.from({ length: n }, (_, k) => { const b = Buffer.alloc(16384); for (let i = 0; i < 8192; i++) { b[i] = m[k * 16384 + 2 * i + 1]; b[8192 + i] = m[k * 16384 + 2 * i]; } return b; });
  return Buffer.concat([h, ...blocks]);
}
test('Mega Drive: header, vectors, recomputed checksum, region and peripherals; SMD dump flattened', async () => {
  const img = mdImage(), f = put('md/rom.bin', img), r = await data('decode', { target: f });
  assert.equal(r.kind, 'Mega Drive'); assert.equal(r.layout, 'linear image');
  assert.equal(r.sum.consistency, true); assert.deepEqual(r.anomalies, []);
  assert.deepEqual(r.region, { style: 'letters', regions: ['Japan', 'Americas', 'Europe'] });
  assert.deepEqual(r.devices, ['gamepad', '6-button gamepad']);
  assert.equal(r.external_ram.type, 'battery-backed, 8-bit (odd addresses)');
  assert.equal(r.ram.kind, 'work RAM'); assert.equal(r.reset_pc, '0x200');
  assert.equal(r.vectors[30].name, 'IRQ 6 (vertical blank)'); assert.equal(r.serial_number, 'GM 00001234-'); assert.equal(r.revision, '01');
  // SMD dump: recognized by its structure, deinterleaved, same facts
  const s = smd(img), fs = put('md/rom.smd', s);
  assert.equal(identify(s, 'x.bin').type, 'md');
  const rs = await data('decode', { target: fs });
  assert.match(rs.layout, /SMD/); assert.equal(rs.sum.consistency, true); assert.equal(rs.smd_blocks, 1);
  const prog = await data('unpack', { target: fs, action: 'list' });
  assert.deepEqual(prog.map((e: any) => e.path), ['vectors.bin', 'header.bin', 'program.bin']);
  // Wrong checksum and Reset vector outside the ROM: stated
  const bad = Buffer.from(img); bad[0x300] ^= 0xff; bad.writeUInt32BE(0x00400000, 4);
  const rb = await data('decode', { target: put('md/bad.bin', bad) });
  assert.ok(rb.anomalies.some((a: string) => /declared checksum/.test(a)));
  assert.ok(rb.anomalies.some((a: string) => /Reset vector 0x400000 outside the declared ROM range/.test(a)));
});

// ---------- Nintendo 64 ----------
const CRC32 = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1; return c >>> 0; });
/** Last four bytes chosen so that the CRC32 of the area equals “want” (table inversion). */
function forgeCrc(d: Buffer, want: number): void {
  const rev = new Map(CRC32.map((v, i) => [v >>> 24, i]));
  let s = (want ^ 0xffffffff) >>> 0;
  const idx: number[] = [];
  for (let k = 3; k >= 0; k--) { const i = rev.get(s >>> 24)!; idx[k] = i; s = ((s ^ CRC32[i]) << 8) >>> 0; }
  let st = 0xffffffff;
  for (let i = 0; i < d.length - 4; i++) st = (CRC32[(st ^ d[i]) & 255] ^ (st >>> 8)) >>> 0;
  for (let k = 0; k < 4; k++) { const b = (st ^ idx[k]) & 255; d[d.length - 4 + k] = b; st = (CRC32[idx[k]] ^ (st >>> 8)) >>> 0; }
}
/** N64 CRC pair (n64crc.c, CIC 6102) written independently of the tool, in BigInt. */
function n64crc6102(d: Buffer): [number, number] {
  const M = 0xffffffffn, seed = 0xf8ca4ddcn;
  let t1 = seed, t2 = seed, t3 = seed, t4 = seed, t5 = seed, t6 = seed;
  for (let i = 0x1000; i < 0x101000; i += 4) {
    const w = BigInt(i + 4 <= d.length ? d.readUInt32BE(i) : 0), sh = w & 31n, r = ((w << sh) | (w >> (32n - sh))) & M;
    if (((t6 + w) & M) < t6) t4 = (t4 + 1n) & M;
    t6 = (t6 + w) & M; t3 ^= w; t5 = (t5 + r) & M; t2 = t2 > w ? t2 ^ r : t2 ^ t6 ^ w; t1 = (t1 + (t5 ^ w)) & M;
  }
  return [Number(t6 ^ t4 ^ t3), Number(t5 ^ t2 ^ t1)];
}
test('Nintendo 64: CIC recognized by its IPL3, CRC pair recomputed, z64/v64/n64 orders put back to big-endian', async () => {
  const z = Buffer.alloc(0x101000);
  z.writeUInt32BE(0x80371240, 0); z.writeUInt32BE(0xf, 4); z.writeUInt32BE(0x80000400, 8); z.writeUInt32BE(0x0000144b, 12);
  z.write('REVELIX TEST'.padEnd(20), 0x20, 'latin1'); z.write('N', 0x3b, 'latin1'); z.write('RX', 0x3c, 'latin1'); z.write('E', 0x3e, 'latin1');
  for (let i = 0x40; i < 0x1000; i++) z[i] = (i * 13) & 0xff;
  forgeCrc(z.subarray(0x40, 0x1000), 0x90bb6cb5);
  for (let i = 0x1000; i < z.length; i++) z[i] = (i * 31 + (i >> 8)) & 0xff;
  const [c1, c2] = n64crc6102(z); z.writeUInt32BE(c1, 0x10); z.writeUInt32BE(c2, 0x14);
  const r = await data('decode', { target: put('n64/t.z64', z) });
  assert.equal(r.cic, '6102/7101'); assert.equal(r.ipl3_crc32, '0x90bb6cb5'); assert.equal(r.crc.state, 'match');
  assert.equal(r.title, 'REVELIX TEST'); assert.equal(r.support, 'cartridge'); assert.equal(r.game_code, 'RX'); assert.equal(r.destination.name, 'North America');
  assert.equal(r.libultra.reading, '2.0K (convention n64brew)'); assert.deepEqual(r.anomalies, []);
  // v64 (swapped pairs) and n64 (reversed words): same facts, program.z64 identical to the z64 file
  const v = Buffer.from(z); for (let i = 0; i < v.length; i += 2) { const t = v[i]; v[i] = v[i + 1]; v[i + 1] = t; }
  const n = Buffer.from(z); for (let i = 0; i < n.length; i += 4) n.subarray(i, i + 4).reverse();
  for (const [name, b, order] of [['t.v64', v, 'v64'], ['t.n64', n, 'n64']] as const) {
    const f = put(`n64/${name}`, b), q = await data('decode', { target: f });
    assert.equal(q.source_order, order); assert.equal(q.crc.state, 'match');
    const p = await call('unpack', { target: f, action: 'read', path: 'program.z64', max_bytes: 4 });
    assert.match(p.text, /80 37 12 40|80371240/);
  }
  // One byte changed in the window: mismatch stated with both pairs
  const bad = Buffer.from(z); bad[0x2000] ^= 1;
  const rb = await data('decode', { target: put('n64/bad.z64', bad) });
  assert.equal(rb.crc.state, 'mismatch'); assert.ok(rb.anomalies.some((a: string) => /declared CRC pair/.test(a)));
  // Unknown IPL3: CRC not verified, stated
  const u = Buffer.from(z); u[0x100] ^= 0xff;
  const ru = await data('decode', { target: put('n64/unk.z64', u) });
  assert.equal(ru.cic, 'unknown'); assert.equal(ru.crc.state, 'not verified');
});

// ---------- Nintendo DS ----------
function ndsRom(): Buffer {
  const b = Buffer.alloc(0x700);
  b.write('REVELIX', 0, 'latin1'); b.write('RVLX', 0x0c, 'latin1'); b.write('01', 0x10, 'latin1'); b[0x14] = 1;
  b.writeUInt32LE(0x200, 0x20); b.writeUInt32LE(0x02000000, 0x24); b.writeUInt32LE(0x02000000, 0x28); b.writeUInt32LE(0x100, 0x2c);
  b.writeUInt32LE(0x300, 0x30); b.writeUInt32LE(0x037f8000, 0x34); b.writeUInt32LE(0x037f8000, 0x38); b.writeUInt32LE(0x100, 0x3c);
  // FNT: main table (root, subdirectory), then subtables
  const fnt = 0x400, root = cat([5], 'a.txt', [0x83], 'sub', u16(0xf001), [0]), sub = cat([5], 'b.bin', [0]);
  const main = cat(u32(16), u16(0), u16(2), u32(16 + root.length), u16(1), u16(0xf000));
  cat(main, root, sub).copy(b, fnt);
  b.writeUInt32LE(fnt, 0x40); b.writeUInt32LE(16 + root.length + sub.length, 0x44);
  // FAT: three files, the third taken by an ARM9 overlay
  const fat = 0x500; [[0x600, 0x610], [0x610, 0x620], [0x620, 0x630]].forEach(([s, e], i) => { b.writeUInt32LE(s, fat + i * 8); b.writeUInt32LE(e, fat + i * 8 + 4); });
  b.writeUInt32LE(fat, 0x48); b.writeUInt32LE(24, 0x4c);
  cat(u32(0), u32(0x02100000), u32(0x10), u32(0), u32(0), u32(0), u32(2), u32(0)).copy(b, 0x580);
  b.writeUInt32LE(0x580, 0x50); b.writeUInt32LE(32, 0x54);
  b.write('file A', 0x600, 'latin1'); b.write('file B', 0x610, 'latin1');
  b.writeUInt32LE(0x700, 0x80); b.writeUInt32LE(0x200, 0x84);
  b.writeUInt16LE(crc16Modbus(b.subarray(0xc0, 0x15c)), 0x15c);
  b.writeUInt16LE(crc16Modbus(b.subarray(0, 0x15e)), 0x15e);
  return b;
}
test('Nintendo DS: header and CRC, binaries, overlays, FNT tree; a GBA ROM is no longer taken for a DS', async () => {
  const b = ndsRom();
  assert.equal(identify(b, 'x.nds').type, 'nds');
  const r = await data('decode', { target: put('nds/t.nds', b) });
  assert.equal(r.title, 'REVELIX'); assert.equal(r.game_code, 'RVLX'); assert.equal(r.unit, 'Nintendo DS');
  assert.equal(r.header_crc.declared, r.header_crc.computed); assert.equal(r.fat_files, 3); assert.equal(r.directories, 2); assert.equal(r.overlays.arm9, 1);
  assert.ok(r.anomalies.some((a: string) => /no Nintendo logo/.test(a)));
  const paths = r.content.map((x: any) => x.path);
  for (const p of ['arm9.bin', 'arm7.bin', 'files/a.txt', 'files/sub/b.bin', 'overlays/arm9/overlay_0.bin', 'header.bin']) assert.ok(paths.includes(p), p);
  const t = await call('unpack', { target: put('nds/t2.nds', b), action: 'read', path: 'files/sub/b.bin' });
  assert.match(t.text, /file B/);
  // GBA: the logo starts at byte 4; this is not a DS
  const gba = Buffer.alloc(0x200); Buffer.from('24ffae51699aa221', 'hex').copy(gba, 4); gba[0xb2] = 0x96;
  assert.equal(identify(gba, 'x.gba').type, 'gba');
});

// ---------- GPU resources and media ----------
test('DDS DX10 (BC7, levels) and GLB (JSON chunk, BIN, internal image, external image): facts and regions', async () => {
  const h = Buffer.alloc(148); h.write('DDS ', 0, 'latin1'); h.writeUInt32LE(124, 4); h.writeUInt32LE(0x1 | 0x2 | 0x4 | 0x1000 | 0x20000, 8); h.writeUInt32LE(16, 12); h.writeUInt32LE(16, 16); h.writeUInt32LE(3, 28);
  h.writeUInt32LE(32, 76); h.writeUInt32LE(4, 80); h.write('DX10', 84, 'latin1'); h.writeUInt32LE(0x401008, 108);
  h.writeUInt32LE(98, 128); h.writeUInt32LE(3, 132); h.writeUInt32LE(0, 136); h.writeUInt32LE(1, 140);
  const want = (4 * 4 + 2 * 2 + 1) * 16; // 16×16, 8×8, 4×4 in 16-byte BC7 blocks
  const r = await data('decode', { target: put('gpu/t.dds', cat(h, Buffer.alloc(want))) });
  assert.equal(r.dx10.format, 'BC7_UNORM'); assert.equal(r.expected_bytes, want); assert.equal(r.consistency, 'consistent');
  const tr = await data('decode', { target: put('gpu/short.dds', cat(h, Buffer.alloc(want - 16))) });
  assert.equal(tr.consistency, 'truncated');
  // GLB: JSON (aligned on 4 with spaces), BIN with an 8-byte PNG image, an external image
  const png = Buffer.from('89504e470d0a1a0a', 'hex');
  const j = JSON.stringify({ asset: { version: '2.0', generator: 'test' }, buffers: [{ byteLength: 8 }], bufferViews: [{ buffer: 0, byteOffset: 0, byteLength: 8 }], images: [{ bufferView: 0, mimeType: 'image/png' }, { uri: 'tex.jpg' }], meshes: [{}, {}] });
  const jb = Buffer.from(j.padEnd(Math.ceil(j.length / 4) * 4, ' ')), glb = cat('glTF', u32(2), u32(12 + 8 + jb.length + 8 + 8), u32(jb.length), u32(0x4e4f534a), jb, u32(8), u32(0x004e4942), png);
  const g = await data('decode', { target: put('gpu/t.glb', glb) });
  assert.equal(g.numbers.meshes, 2); assert.equal(g.external_images, 1); assert.equal(g.consistency, 'consistent');
  assert.deepEqual(g.regions.map((x: any) => x.path), ['scene.json', 'binary.bin', 'images/0.png']);
  const img = await call('unpack', { target: put('gpu/t2.glb', glb), action: 'read', path: 'images/0.png' });
  assert.match(img.text, /PNG/);
});
test('KTX 1.1 (keys, levels) and KTX2 (DFD, KVD, level index); KTX2 finally recognized', async () => {
  const kv = cat(u32(17), 'KTXorientation\0rd', [0, 0, 0]);
  const k1 = cat(Buffer.from('ab4b5458203131bb0d0a1a0a', 'hex'), u32(0x04030201), u32(0x1401), u32(1), u32(0x1908), u32(0x8058), u32(0x1908), u32(4), u32(4), u32(0), u32(0), u32(1), u32(2), u32(kv.length), kv, u32(64), Buffer.alloc(64), u32(16), Buffer.alloc(16));
  const r1 = await data('decode', { target: put('gpu/t.ktx', k1) });
  assert.equal(r1.format, 'KTX 1.1'); assert.equal(r1.keys.KTXorientation, 'rd'); assert.deepEqual(r1.regions.map((x: any) => x.size), [kv.length, 64, 16]); assert.equal(r1.consistency, 'consistent');
  const kvd = cat(u32(18), 'KTXwriter\0revelix', [0], [0, 0]), dfd = Buffer.alloc(44), lvl = Buffer.alloc(32);
  const base = 80 + 24, k2 = cat(Buffer.from('ab4b5458203230bb0d0a1a0a', 'hex'), u32(37), u32(1), u32(4), u32(4), u32(0), u32(0), u32(1), u32(1), u32(0), u32(base), u32(44), u32(base + 44), u32(kvd.length), u64(0), u64(0), u64(base + 44 + kvd.length), u64(32), u64(32), dfd, kvd, lvl);
  assert.equal(identify(k2, 'x.ktx2').desc, 'KTX2 texture');
  const r2 = await data('decode', { target: put('gpu/t.ktx2', k2) });
  assert.equal(r2.vkFormat, 'R8G8B8A8_UNORM (37)'); assert.equal(r2.keys.KTXwriter, 'revelix'); assert.equal(r2.consistency, 'consistent');
  assert.deepEqual(r2.regions.map((x: any) => x.path), ['dfd.bin', 'kvd.bin', 'levels/0.bin']);
});
test('Bink 2 (audio track, frame table) and Vulkan pipeline cache', async () => {
  const frames = [0x100 | 1, 0x180, 0x200];
  const head = cat('KB2g', u32(0), u32(2), u32(0x80), u32(2), u32(640), u32(360), u32(30), u32(1), u32(0), u32(1), u32(0x1000), u16(48000), u16(0x6000), u32(7), ...frames.map((x) => u32(x)));
  const bk = Buffer.concat([head, Buffer.alloc(0x200 - head.length)]); bk.writeUInt32LE(bk.length - 8, 4);
  const r = await data('decode', { target: put('media/t.bk2', bk) });
  assert.equal(r.format, 'Bink 2'); assert.equal(r.images, 2); assert.equal(r.audio[0].frequency, 48000); assert.equal(r.audio[0].channels, 2); assert.equal(r.audio[0].track, 7);
  assert.equal(r.keyframes, 1); assert.equal(r.consistency, 'consistent'); assert.deepEqual(r.regions.map((x: any) => x.path), ['positions_images.bin', 'images.bin']);
  const vk = cat(u32(32), u32(1), u32(0x10de), u32(0x2684), Buffer.from('00112233445566778899aabbccddeeff', 'hex'), Buffer.alloc(64, 7));
  assert.equal(identify(vk, 'cache.bin').type, 'vkcache');
  const v = await data('decode', { target: put('gpu/pipeline.cache', vk) });
  assert.equal(v.manufacturer, 'NVIDIA (0x10de)'); assert.equal(v.uuid, '00112233-4455-6677-8899-aabbccddeeff'); assert.equal(v.driver_data, 64);
});
test('RIFF XMA2 (XMA2WAVEFORMATEX) and Ogg Opus (channel table, pre-skip, gain)', async () => {
  const fmt = cat(u16(0x166), u16(2), u32(48000), u32(0), u16(2048), u16(16), u16(34), u16(1), u32(3), u32(96000), u32(2048), u32(0), u32(96000), u32(0), u32(0), [0, 4], u16(1));
  const wav = cat('RIFF', u32(4 + 8 + fmt.length + 8 + 2048 + 8 + 4), 'WAVE', 'fmt ', u32(fmt.length), fmt, 'data', u32(2048), Buffer.alloc(2048), 'seek', u32(4), u32b(2048));
  const r = await data('decode', { target: put('media/t.xma', wav) });
  assert.equal(r.codec, 'XMA2'); assert.equal(r.xma2.encoded_samples, 96000); assert.equal(r.xma2.blocks, 1); assert.equal(r.xma2.seek_entries, 1);
  const parts = await data('unpack', { target: put('media/t2.xma', wav), action: 'list' });
  assert.deepEqual(parts.map((e: any) => e.path), ['chunks/00_fmt.bin', 'chunks/01_data.bin', 'chunks/02_seek.bin']);
  const head = cat('OpusHead', [1, 3], u16(312), u32(48000), u16(0x0100), [1, 2, 1, 0, 1, 2]);
  const page = (serial: number, seq: number, flag: number, body: Buffer) => cat('OggS', [0, flag], u64(0), u32(serial), u32(seq), u32(0), [1, body.length], body);
  const tags = cat('OpusTags', u32(7), 'revelix', u32(0));
  const o = await data('decode', { target: put('media/t.opus', cat(page(9, 0, 2, head), page(9, 1, 0, tags))) });
  const s = o.streams[0];
  assert.equal(s.codec, 'Opus'); assert.equal(s.channels, 3); assert.equal(s.pre_skip, 312); assert.equal(s.output_gain_db, 1); assert.equal(s.channel_family, 1);
  assert.deepEqual(s.channel_table, { streams: 2, coupled_streams: 1, match: [0, 1, 2] });
});

// ---------- LabVIEW ----------
/** Minimal RSRC container: “vers” (version 20.0) and “BDHb” (zlib) blocks, a section name. */
function rsrcFile(): Buffer {
  const to = cat(u32b(0x20008000), u16b(0), [4], '20.0', [0]), heap = Buffer.from('flowchart'), z = cat(u32b(heap.length), deflateSync(heap));
  const sec = (d: Buffer) => cat(u32b(d.length), d), data0 = cat(sec(to), sec(z)), dataOff = 32;
  const blocks = [['vers', 0], ['BDHb', to.length + 4]] as const, binfoOff = 52, nBlocks = blocks.length;
  const descOff = 4 + nBlocks * 12;
  const binfo = cat(u32b(nBlocks - 1), ...blocks.map(([id], i) => cat(id, u32b(0), u32b(descOff + i * 20))), ...blocks.map(([id, off]) => cat(u32b(0), u32b(id === 'vers' ? 0 : 0xffffffff), u32b(0), u32b(off), u32b(0))));
  const infoOff = dataOff + data0.length, binfoSize = binfoOff + binfo.length, names = cat([8], 'panel.vi');
  const header = (n: number) => cat('RSRC\r\n', u16b(3), 'LVIN', 'LBVW', u32b(infoOff), u32b(n), u32b(dataOff), u32b(data0.length));
  const info = cat(header(binfoSize + names.length), u32b(0), u32b(0), u32b(0x20), u32b(binfoOff), u32b(binfoSize), binfo, names);
  return cat(header(binfoSize + names.length), data0, info);
}
test('LabVIEW: RSRC header, vers block version, decoded zlib sections, heaps, names; sections extracted', async () => {
  const b = rsrcFile();
  assert.equal(identify(b, 'x.vi').type, 'labview');
  const r = await data('decode', { target: put('lv/panel.vi', b) });
  assert.equal(r.labview_version, '20.0'); assert.equal(r.version_status, 'observed'); assert.equal(r.version_text, '20.0');
  assert.equal(r.diagram_heap, 'present'); assert.equal(r.front_panel_heap, 'absent');
  const bdh = r.sections.find((s: any) => s.block === 'BDHb');
  assert.equal(bdh.encoding, 'zlib'); assert.equal(bdh.decoded_size, 9); assert.equal(r.sections.find((s: any) => s.block === 'vers').name, 'panel.vi');
  const t = await call('unpack', { target: put('lv/panel2.vi', b), action: 'read', path: 'BDHb/0.bin' });
  assert.match(t.text, /flowchart/);
});

// ---------- Archives ----------
test('ar: GNU thin archive (external members never opened), Microsoft long names, symbol tables counted', async () => {
  const hdr = (name: string, size: number) => Buffer.from(`${name.padEnd(16)}${'0'.padEnd(12)}${'0'.padEnd(6)}${'0'.padEnd(6)}${'100644'.padEnd(8)}${String(size).padEnd(10)}\`\n`, 'latin1');
  const names = Buffer.from('build/very_long_object_name.o/\n');
  const thin = cat('!<thin>\n', hdr('/', 4), u32b(0), hdr('//', names.length), names, [0x0a], hdr('/0', 1234), hdr('short.o/', 99));
  const l = await data('unpack', { target: put('ar/thin.a', thin), action: 'list' });
  assert.deepEqual(l.map((e: any) => [e.path, e.size]), [['build/very_long_object_name.o', 1234], ['short.o', 99]]);
  assert.ok(l.every((e: any) => /external file/.test(e.method)));
  const o = await call('unpack', { target: put('ar/thin2.a', thin), action: 'list' });
  assert.ok(o.limits.some((x: string) => /GNU thin archive: 2 member/.test(x)) && o.limits.some((x: string) => /1 symbol table\b/.test(x)));
  await assert.rejects(call('unpack', { target: put('ar/thin3.a', thin), action: 'read', path: 'short.o' }), /external file/);
  // Microsoft: “//” table of NUL-terminated strings
  const ms = Buffer.from('a_very_long_name.obj\u0000next_long_name.obj\u0000');
  const lib = cat('!<arch>\n', hdr('/', 4), u32b(0), hdr('/', 4), u32(0), hdr('//', ms.length), ms, hdr('/0', 2), 'AB', hdr('/21', 2), 'CD');
  const m = await data('unpack', { target: put('ar/ms.lib', lib), action: 'list' });
  assert.deepEqual(m.map((e: any) => e.path), ['a_very_long_name.obj', 'next_long_name.obj']);
});
test('tar: Unity package (.unitypackage) renamed from its pathname files', async () => {
  const g1 = '0123456789abcdef0123456789abcdef', g2 = 'fedcba9876543210fedcba9876543210';
  const t = tar({ [`${g1}/asset`]: 'scene contents', [`${g1}/asset.meta`]: 'guid: 1', [`${g1}/pathname`]: 'Assets/Scenes/Main.unity\n00', [`${g2}/pathname`]: 'Assets/Scripts', [`${g2}/asset.meta`]: 'folderAsset: yes' });
  const o = await call('unpack', { target: put('unity/p.tar', t), action: 'list' });
  const paths = o.data.map((e: any) => e.path);
  for (const p of ['Assets/Scenes/Main.unity', 'Assets/Scenes/Main.unity.meta', 'Assets/Scripts.meta', `${g1}/pathname`]) assert.ok(paths.includes(p), p);
  assert.ok(o.limits.some((x: string) => /Unity package: 2 named assets, 3 entries renamed/.test(x)));
});

// ---------- Audit logs ----------
test('auditd: grouped events, commands (hexadecimal arguments), network, failures, sensitive calls, SELinux', async () => {
  const L = [
    'type=SYSCALL msg=audit(1764590000.100:10): arch=c000003e syscall=59 success=yes exit=0 a0=1 items=1 ppid=1 pid=200 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=3 comm="curl" exe="/usr/bin/curl" key="exec"',
    'type=EXECVE msg=audit(1764590000.100:10): argc=3 a0="curl" a1="-o" a2=2F746D702F6D792066696C6520',
    'type=CWD msg=audit(1764590000.100:10): cwd="/root"',
    'type=SYSCALL msg=audit(1764590001.000:11): arch=c000003e syscall=42 success=no exit=-111 a0=3 items=0 ppid=200 pid=201 auid=1000 uid=0 euid=0 comm="curl" exe="/usr/bin/curl"',
    'type=SOCKADDR msg=audit(1764590001.000:11): saddr=0200115C0A0000050000000000000000',
    'type=SYSCALL msg=audit(1764590002.000:12): arch=c000003e syscall=101 success=yes exit=0 auid=1000 uid=1000 euid=1000 comm="gdb" exe="/usr/bin/gdb"',
    "type=USER_LOGIN msg=audit(1764590003.000:13): pid=300 uid=0 auid=4294967295 ses=4294967295 msg='op=login acct=\"admin\" exe=\"/usr/sbin/sshd\" hostname=? addr=203.0.113.9 terminal=ssh res=failed'",
    'type=AVC msg=audit(1764590004.000:14): avc:  denied  { write } for  pid=400 comm="nginx" name="html" scontext=system_u:system_r:httpd_t:s0 tcontext=unconfined_u:object_r:user_home_t:s0 tclass=dir permissive=0',
    'type=DAEMON_START msg=audit(1764589999.000:9) op=start ver=3.1 format=enriched res=success',
    'type=UNKNOWN[1329] msg=?',
  ];
  const r = await data('decode', { target: put('logs/audit.log', L.join('\n') + '\n') });
  assert.equal(r.events, 6); assert.equal(r.records_without_timestamp, 1);
  assert.equal(r.commands[0].command, 'curl -o /tmp/my file '); assert.equal(r.commands[0].directory, '/root'); assert.equal(r.commands[0].user, '1000');
  assert.equal(r.network[0].address, '10.0.0.5:4444'); assert.equal(r.network[0].call, 'connect');
  assert.equal(r.failed_calls.total, 1); assert.equal(r.sensitive_calls[0].call, 'ptrace');
  assert.equal(r.authentications.failed, 1); assert.deepEqual(r.authentications.failures_by_address, { '203.0.113.9': 1 });
  assert.equal(r.selinux[0].decision, 'denied'); assert.equal(r.selinux[0].permissions, 'write');
  assert.equal(r.elevations[0].exe, '/usr/bin/curl'); assert.deepEqual(r.rule_keys, { exec: 1 });
});
test('Kubernetes: stages of a request counted once, exec in a pod, secrets, anonymous users, privileged pod, RBAC, AKS and GKE', async () => {
  const ev = (o: any) => JSON.stringify({ kind: 'Event', apiVersion: 'audit.k8s.io/v1', level: 'RequestResponse', ...o });
  const lines = [
    ev({ auditID: 'a1', stage: 'RequestReceived', verb: 'create', requestURI: '/api/v1/namespaces/prod/pods/web/exec?command=sh&command=-c&command=id&container=app', user: { username: 'alice' }, sourceIPs: ['198.51.100.7'], objectRef: { resource: 'pods', namespace: 'prod', name: 'web', subresource: 'exec' }, requestReceivedTimestamp: '2026-12-01T10:00:00Z' }),
    ev({ auditID: 'a1', stage: 'ResponseComplete', verb: 'create', requestURI: '/api/v1/namespaces/prod/pods/web/exec?command=sh&command=-c&command=id&container=app', user: { username: 'alice' }, sourceIPs: ['198.51.100.7'], objectRef: { resource: 'pods', namespace: 'prod', name: 'web', subresource: 'exec' }, responseStatus: { code: 101 }, stageTimestamp: '2026-12-01T10:00:01Z' }),
    ev({ auditID: 'a2', stage: 'ResponseComplete', verb: 'get', requestURI: '/api/v1/namespaces/prod/secrets/db', user: { username: 'alice' }, objectRef: { resource: 'secrets', namespace: 'prod', name: 'db' }, responseStatus: { code: 200 }, stageTimestamp: '2026-12-01T10:01:00Z' }),
    ev({ auditID: 'a3', stage: 'ResponseComplete', verb: 'list', requestURI: '/api/v1/secrets', user: { username: 'system:anonymous', groups: ['system:unauthenticated'] }, responseStatus: { code: 403 }, annotations: { 'authorization.k8s.io/decision': 'forbid' }, stageTimestamp: '2026-12-01T10:02:00Z' }),
    ev({ auditID: 'a4', stage: 'ResponseComplete', verb: 'create', requestURI: '/api/v1/namespaces/prod/pods', user: { username: 'bob' }, objectRef: { resource: 'pods', namespace: 'prod', name: 'x' }, requestObject: { spec: { hostPID: true, containers: [{ name: 'c', securityContext: { privileged: true } }], volumes: [{ hostPath: { path: '/' } }] } }, responseStatus: { code: 201 }, stageTimestamp: '2026-12-01T10:03:00Z' }),
    ev({ auditID: 'a5', stage: 'ResponseComplete', verb: 'create', requestURI: '/apis/rbac.authorization.k8s.io/v1/clusterrolebindings', user: { username: 'bob' }, objectRef: { resource: 'clusterrolebindings', name: 'pwn', apiGroup: 'rbac.authorization.k8s.io' }, responseStatus: { code: 201 }, stageTimestamp: '2026-12-01T10:04:00Z' }),
    JSON.stringify({ category: 'kube-audit', properties: { log: ev({ auditID: 'a6', stage: 'ResponseComplete', verb: 'get', requestURI: '/api/v1/nodes', user: { username: 'aks' }, objectRef: { resource: 'nodes' }, responseStatus: { code: 200 } }) } }),
    JSON.stringify({ protoPayload: { '@type': 'type.googleapis.com/google.cloud.audit.AuditLog', serviceName: 'k8s.io', methodName: 'io.k8s.core.v1.pods.delete', resourceName: 'core/v1/namespaces/prod/pods/web', authenticationInfo: { principalEmail: 'carol@example.test' }, requestMetadata: { callerIp: '192.0.2.4' }, status: { code: 7 } }, insertId: 'g1', timestamp: '2026-12-01T10:05:00Z' }),
  ];
  const r = await data('decode', { target: put('logs/k8s-audit.log', lines.join('\n')) });
  assert.equal(r.records, 8); assert.equal(r.requests, 7); assert.equal(r.grouped_steps, 1);
  assert.deepEqual(r.sources, { native: 6, AKS: 1, GKE: 1 });
  assert.equal(r.pod_executions[0].command, 'sh -c id'); assert.equal(r.pod_executions[0].container, 'app');
  assert.equal(r.secret_access.length, 2); assert.equal(r.anonymous_access.length, 1);
  assert.deepEqual(r.privileged_pods[0].reasons, ['hostPID', 'c privileged', 'hostPath /']);
  assert.equal(r.rbac_changes[0].object, 'clusterrolebindings pwn');
  assert.ok(r.denials.some((x: any) => x.user === 'carol@example.test' && x.code === 403));
});

// ---------- DWARF: skeleton unit of a split DWARF ----------
test('DWARF: .dwo file name of a skeleton unit (DW_AT_GNU_dwo_name)', async () => {
  const abbrev = cat([1, 0x11, 0], [0x03, 0x08], [0x25, 0x08], [0xb0, 0x42, 0x08], [0x13, 0x0b], [0, 0], [0]);
  const die = cat([1], 'a.c', [0], 'clang', [0], 'a.dwo', [0], [0x0c], [0]);
  const info = cat(u32(2 + 4 + 1 + die.length), u16(4), u32(0), [4], die);
  const f = put('dwarf/split.elf', elf32([{ name: '.text', addr: 0x1000, data: Buffer.from([0xc3]), x: true }, { name: '.debug_abbrev', addr: 0x2000, data: abbrev }, { name: '.debug_info', addr: 0x3000, data: info }], { syms: { main: 0x1000 } }));
  const u = await data('dwarf', { target: f, view: 'units' });
  assert.equal(u[0].file, 'a.c'); assert.equal(u[0].dwo, 'a.dwo');
  const o = await data('dwarf', { target: f });
  assert.deepEqual(o.dwo_files, ['a.dwo']);
});

// ---------- YARA: nothing is silently left out ----------
test('yara: tags, metadata, all matches counted, rules hash', async () => {
  const { createHash } = await import('node:crypto');
  const rule = 'rule mark : test { meta: author = "revelix" strings: $a = "MARKER" condition: $a }';
  const f = put('yara/t.bin', Buffer.from('xx MARKER '.repeat(300)));
  const [h] = await data('yara', { target: f, rules: rule });
  assert.equal(h.rule, 'mark'); assert.deepEqual(h.tags, ['test']); assert.match(JSON.stringify(h.meta), /revelix/);
  assert.equal(h.matches, 300); assert.equal(h.patterns.length, 200); assert.equal(h.not_shown, 100); assert.equal(h.patterns[1].offset, '0xd');
  assert.equal(h.rules_sha256, createHash('sha256').update(rule).digest('hex'));
});

// ---------- macOS installer package ----------
const NUL = String.fromCharCode(0);
const cpioEntry = (n: string, d: Buffer, mode = 0o100644) => { const p4 = (b: Buffer) => Buffer.concat([b, Buffer.alloc((4 - (b.length % 4)) % 4)]); return p4(Buffer.concat([p4(Buffer.from('070701' + [1, mode, 0, 0, 1, 0, d.length, 0, 0, 0, 0, n.length + 1, 0].map((v) => v.toString(16).padStart(8, '0')).join('') + n + NUL, 'latin1')), d])); };
const cpioOf = (files: [string, string, number?][]) => Buffer.concat([...files.map(([n, d, m]) => cpioEntry(n, Buffer.from(d), m)), cpioEntry('TRAILER!!!', Buffer.alloc(0))]);
async function xarPkg(files: { name: string; data: Buffer }[]): Promise<Buffer> {
  const { createHash } = await import('node:crypto');
  const heap: Buffer[] = [Buffer.alloc(20)], fx: string[] = [];
  let off = 20;
  files.forEach((f, i) => { fx.push(`<file id="${i + 2}"><name>${f.name}</name><type>file</type><data><offset>${off}</offset><size>${f.data.length}</size><length>${f.data.length}</length><encoding style="application/octet-stream"/></data></file>`); heap.push(f.data); off += f.data.length; });
  const toc = `<?xml version="1.0" encoding="UTF-8"?><xar><toc><checksum style="sha1"><offset>0</offset><size>20</size></checksum>${fx.join('')}</toc></xar>`, tz = deflateSync(Buffer.from(toc));
  heap[0] = createHash('sha1').update(tz).digest();
  const h = Buffer.alloc(28); h.write('xar!', 0, 'latin1'); h.writeUInt16BE(28, 4); h.writeUInt16BE(1, 6); h.writeBigUInt64BE(BigInt(tz.length), 8); h.writeBigUInt64BE(BigInt(toc.length), 16); h.writeUInt32BE(1, 24);
  return Buffer.concat([h, tz, ...heap]);
}
test('macOS package (.pkg): component, post-install script and its actions, contents, xar table hash', async () => {
  const { gzipSync } = await import('node:zlib');
  const info = '<pkg-info identifier="org.revelix.test" version="1.0" install-location="/" auth="root"><scripts><postinstall file="./postinstall"/></scripts></pkg-info>';
  const script = '#!/bin/sh' + String.fromCharCode(10) + 'curl -o /tmp/x https://example.test/x && launchctl load /Library/LaunchDaemons/x.plist';
  const pkg = await xarPkg([{ name: 'PackageInfo', data: Buffer.from(info) }, { name: 'Scripts', data: gzipSync(cpioOf([['postinstall', script, 0o100755]])) }, { name: 'Payload', data: gzipSync(cpioOf([['usr/local/bin/tool', 'binary', 0o100755], ['usr/local/share/a.txt', 'text']])) }, { name: 'Bom', data: Buffer.from('BOMStore') }]);
  const r = await data('package', { target: put('pkg/test.pkg', pkg) });
  const c = r.components[0];
  assert.equal(c.identifier, 'org.revelix.test'); assert.equal(c.auth, 'root'); assert.deepEqual(c.declared_scripts, ['postinstall ./postinstall']);
  assert.equal(c.scripts[0].interpreter, '/bin/sh'); assert.deepEqual(c.scripts[0].to_review, ['download', 'launchd service loaded', 'launchd persistence', 'temporary files']);
  assert.equal(c.content.files, 2); assert.equal(c.content.executables, 1); assert.equal(c.bom, 'present');
  assert.equal(r.signature.table_hash.consistency, true); assert.match(r.signature.signature, /unsigned/);
  // Altered table hash: stated
  const bad = Buffer.from(pkg); const hs = 28 + Number(bad.readBigUInt64BE(8)); bad[hs] ^= 0xff;
  const rb = await data('package', { target: put('pkg/altered.pkg', bad) });
  assert.equal(rb.signature.table_hash.consistency, false); assert.ok(rb.notes.some((x: string) => /modified or damaged/.test(x)));
});

// ---------- deno compile ----------
test('deno compile: metadata, permissions, transpiled remote module, virtual file system, extraction', async () => {
  const { elf64 } = await import('./helpers.ts');
  const meta = Buffer.from(JSON.stringify({ argv: ['--port', '8080'], entrypoint_key: 'file:///app/main.ts', v8_flags: ['--max-old-space-size=512'], permissions: { allow_net: ['example.test'], allow_read: [], allow_env: null, no_prompt: true }, env_vars_from_env_file: { API_KEY: 'x' }, unstable_config: { features: [] }, app_name: 'test', vfs_case_sensitivity: 's' }));
  const spec = Buffer.from('https://deno.land/std/fmt.ts'), src = Buffer.from('export const a = 1;'), tr = Buffer.from('const a=1');
  const vfs = Buffer.from(JSON.stringify([{ Dir: { n: 'app', e: [{ File: { n: 'main.ts', o: [0, 10], m: [10, 5], x: true } }, { Symlink: { n: 'link', p: ['app', 'main.ts'] } }] } }]));
  const body = cat('d3n0l4nd', u64(meta.length), meta, u64(0), u32(1), u32(spec.length), spec, u32(0), u32(0), u32(1), u32(0), [4], u32(src.length), src, [1], u32(tr.length), tr, u64(vfs.length), vfs, u64(15), 'console.lo', 'g(1)', [0x3b], 'd3n0l4nd');
  const exe = cat(elf64(62, Buffer.from([0xc3]), { syms: { main: 0 } }), body);
  const f = put('deno/app', exe), r = await data('decode', { target: f });
  assert.equal(r.format, 'deno compile executable'); assert.equal(r.entry_point, 'file:///app/main.ts'); assert.equal(r.coverage, 'complete');
  assert.deepEqual(r.permissions, ['net (example.test)', 'read (all)']); assert.equal(r.no_prompt, true); assert.deepEqual(r.environment_variables.names, ['API_KEY']);
  assert.equal(r.remote_modules.count, 1); assert.equal(r.remote_modules.list[0].type, 'TypeScript');
  assert.deepEqual(r.filesystem, { files: 1, folders: 1, links: 1, bytes: 15 });
  const l = await data('unpack', { target: f, action: 'list' });
  const paths = l.map((e: any) => e.path);
  for (const p of ['deno/metadata.json', 'deno-remote/deno.land/std/fmt.ts', 'deno-remote/deno.land/std/fmt.ts.deno-transpile.js', 'deno-vfs/app/main.ts', 'deno-vfs/app/main.ts.deno-transpile.js']) assert.ok(paths.includes(p), p);
  const t = await call('unpack', { target: f, action: 'read', path: 'deno-vfs/app/main.ts' });
  assert.match(t.text, /console\.lo/);
  // Damaged section: reading stopped, stated
  const cut2 = exe.subarray(0, exe.length - 40), rc = await data('decode', { target: put('deno/damaged', cut2) });
  assert.equal(rc.coverage, 'partial'); assert.ok(rc.anomalies.some((a: string) => /reading stopped/.test(a)));
});

// ---------- GPU code objects ----------
/** Minimal MessagePack (maps, arrays, strings, positive integers, booleans) for the tests. */
function mp(v: any): Buffer {
  if (typeof v === 'boolean') return Buffer.from([v ? 0xc3 : 0xc2]);
  if (typeof v === 'number') return v < 128 ? Buffer.from([v]) : v < 65536 ? cat([0xcd], u16b(v)) : cat([0xce], u32b(v));
  if (typeof v === 'string') { const s = Buffer.from(v); return s.length < 32 ? cat([0xa0 | s.length], s) : cat([0xd9, s.length], s); }
  if (Array.isArray(v)) return cat([0x90 | v.length], ...v.map(mp));
  const e = Object.entries(v);
  return cat(e.length < 16 ? [0x80 | e.length] : [0xde, 0, e.length], ...e.flatMap(([k, x]) => [mp(k), mp(x)]));
}
test('GPU: AMD code object (gfx906, xnack, sramecc, kernels described by the MessagePack note) and CUDA fatbin (plain PTX and LZ4)', async () => {
  const meta = mp({ 'amdhsa.version': [1, 2], 'amdhsa.target': 'amdgcn-amd-amdhsa--gfx906:sramecc-:xnack+', 'amdhsa.kernels': [{ '.name': 'saxpy', '.symbol': 'saxpy.kd', '.args': [{ '.name': 'x', '.size': 8, '.value_kind': 'global_buffer', '.address_space': 'global' }, { '.name': 'a', '.size': 4, '.value_kind': 'by_value' }], '.group_segment_fixed_size': 0, '.private_segment_fixed_size': 0, '.kernarg_segment_size': 12, '.max_flat_workgroup_size': 256, '.sgpr_count': 10, '.vgpr_count': 4, '.wavefront_size': 64 }] });
  const note = cat(u32(7), u32(meta.length), u32(32), 'AMDGPU', [0, 0], meta, Buffer.alloc((4 - (meta.length % 4)) % 4));
  const eh = Buffer.alloc(64); Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 64, 2]).copy(eh);
  eh.writeUInt16LE(3, 16); eh.writeUInt16LE(224, 18); eh.writeUInt32LE(1, 20); eh.writeBigUInt64LE(64n, 32); eh.writeUInt32LE(0x2f | 0x300 | 0x800, 48); eh.writeUInt16LE(64, 52); eh.writeUInt16LE(56, 54); eh.writeUInt16LE(1, 56); eh.writeUInt16LE(64, 58);
  const ph = Buffer.alloc(56); ph.writeUInt32LE(4, 0); ph.writeBigUInt64LE(120n, 8); ph.writeBigUInt64LE(BigInt(note.length), 32); ph.writeBigUInt64LE(BigInt(note.length), 40); ph.writeBigUInt64LE(4n, 48);
  const g = await data('gpu', { target: put('gpu/k.hsaco', cat(eh, ph, note)) });
  const info = g.info ?? g;
  assert.equal(info.processor, 'gfx906'); assert.equal(info.object_version, 4); assert.match(info.xnack, /^enabled/); assert.match(info.sramecc, /^disabled/);
  assert.equal(info.target, 'amdgcn-amd-amdhsa--gfx906:sramecc-:xnack+');
  assert.equal(info.kernels[0].name, 'saxpy'); assert.equal(info.kernels[0].vgpr, 4); assert.deepEqual(info.kernels[0].arguments, ['x [global_buffer, global, 8 B]', 'a [by_value, 4 B]']);
  // Fatbin: a plain PTX entry, a PTX compressed into one LZ4 block (literals only)
  const ptx = Buffer.from('.version 8.0' + String.fromCharCode(10) + '.target sm_86' + String.fromCharCode(10) + '.visible .entry addk(' + String.fromCharCode(10) + ')' + String.fromCharCode(10) + '{ ret; }');
  const lz = (x: Buffer) => { const n = x.length; const ext: number[] = []; if (n >= 15) { let r = n - 15; while (r >= 255) { ext.push(255); r -= 255; } ext.push(r); } return cat([Math.min(n, 15) << 4], ext, x); };
  const entry = (kind: number, payload: Buffer, arch: number, flags: number, csz = 0, dsz = 0) => { const h = Buffer.alloc(64); h.writeUInt16LE(kind, 0); h.writeUInt32LE(64, 4); h.writeBigUInt64LE(BigInt(payload.length), 8); h.writeUInt32LE(csz, 16); h.writeUInt32LE(arch, 28); h.writeBigUInt64LE(BigInt(flags), 40); h.writeBigUInt64LE(BigInt(dsz), 56); return cat(h, payload); };
  const c = lz(ptx), body = cat(entry(1, ptx, 86, 1), entry(1, c, 75, 1 | 0x2000, c.length, ptx.length));
  const fb = cat(u32(0xba55ed50), u16(1), u16(16), u64(body.length), body);
  const host = cat(Buffer.from('padding-before-the-fatbin'), Buffer.alloc(9), fb);
  const r = await data('gpu', { target: put('gpu/host.bin', host) });
  const rows = (r.info ?? r).cuda;
  assert.equal(rows.length, 2); assert.deepEqual(rows[0].kernels, ['addk']); assert.equal(rows[0].target, 'sm_86');
  assert.equal(rows[1].codec, 'LZ4 (raw blocks)'); assert.deepEqual(rows[1].kernels, ['addk']); assert.equal(rows[1].architecture, 'sm_75');
});
test('GPU: compressed HIP bundle CCOB v2 (zlib): truncated MD5 verified, bundle targets', async () => {
  const { createHash } = await import('node:crypto');
  const triple = 'hipv4-amdgcn-amd-amdhsa--gfx1030', code = Buffer.from('code-object');
  const bundle = cat('__CLANG_OFFLOAD_BUNDLE__', u64(1), u64(24 + 8 + 24 + triple.length), u64(code.length), u64(triple.length), triple, code);
  const z = deflateSync(bundle), md5 = createHash('md5').update(bundle).digest().subarray(0, 8);
  const ccob = cat('CCOB', u16(2), u16(0), u32(24 + z.length), u32(bundle.length), md5, z);
  const r = await data('gpu', { target: put('gpu/hip.bin', cat(Buffer.from('host '), ccob)) });
  const c = (r.info ?? r).compressed_offload_bundles[0];
  assert.equal(c.version, 2); assert.equal(c.method, 'zlib'); assert.equal(c.md5, 'match'); assert.deepEqual(c.targets, [triple]);
});

// ---------- UEFI: EDK2 variable store and Secure Boot ----------
const g2b = (g: string) => { const h = g.replace(/-/g, ''), b = Buffer.from(h, 'hex'); b.subarray(0, 4).reverse(); b.subarray(4, 6).reverse(); b.subarray(6, 8).reverse(); return b; };
test('uefi: authenticated VSS store (variable states) and Secure Boot (SecureBoot, SetupMode, db, dbx)', async () => {
  const GLOBAL = '8BE4DF61-93CA-11D2-AA0D-00E098032B8C', DB = 'D719B2CB-3D3A-4596-A3BC-DAD00E67656F', SHA256 = 'C1C41626-504C-4092-ACA9-41F936934328';
  const sigList = (hashes: Buffer[]) => cat(g2b(SHA256), u32(28 + hashes.length * 48), u32(0), u32(48), ...hashes.map((h) => cat(g2b('77FA9ABD-0359-4D32-BD60-28F4E78F784B'), h)));
  const v = (name: string, g: string, d: Buffer, state = 0x3f) => { const n = Buffer.from(name + String.fromCharCode(0), 'utf16le'), h = cat(u16(0x55aa), [state, 0], u32(0x27), u64(0), Buffer.alloc(16), u32(0), u32(n.length), u32(d.length), g2b(g)); const r = cat(h, n, d); return cat(r, Buffer.alloc((4 - (r.length % 4)) % 4)); };
  const vars = cat(v('SecureBoot', GLOBAL, Buffer.from([1])), v('SetupMode', GLOBAL, Buffer.from([0])), v('db', DB, sigList([Buffer.alloc(32, 1)])), v('dbx', DB, sigList([Buffer.alloc(32, 2), Buffer.alloc(32, 3)])), v('OldVar', GLOBAL, Buffer.from('x'), 0x3c));
  const store = cat(g2b('AAF32C78-947B-439A-A180-2E144EC37792'), u32(28 + vars.length + 64), [0x5a, 0xfe], u16(0), u32(0), vars, Buffer.alloc(64, 0xff));
  const fvLen = 72 + store.length, fv = Buffer.alloc(fvLen);
  g2b('FFF12B8D-7696-4C8B-A985-2747075B4F50').copy(fv, 16); fv.writeBigUInt64LE(BigInt(fvLen), 32); fv.write('_FVH', 40, 'latin1'); fv.writeUInt16LE(72, 48); fv[55] = 2; fv.writeUInt32LE(1, 56); fv.writeUInt32LE(fvLen, 60); store.copy(fv, 72);
  const r = await data('uefi', { target: put('uefi/nvram.fv', fv) });
  assert.equal(r.variables.total, 5); assert.equal(r.variables.valid, 4); assert.equal(r.variables['deleted'], 1);
  assert.deepEqual(r.stores[0], { position: '0x0', size: 28 + vars.length + 64, authenticated: true, format: 'formatted', state: 'healthy' });
  assert.equal(r.secure_boot.SecureBoot, 'yes'); assert.equal(r.secure_boot.SetupMode, 'no');
  assert.deepEqual(r.secure_boot.dbx, [{ type: 'SHA-256', entries: 2, hashes: ['02'.repeat(32), '03'.repeat(32)] }]);
  assert.equal(r.secure_boot.db[0].entries, 1);
});

// ---------- Folder comparison ----------
test('diff: two folders (tree hash, modified, added, removed, moved)', async () => {
  const { mkdirSync, writeFileSync } = await import('node:fs'), { join } = await import('node:path'), { home } = await import('./helpers.ts');
  const A = join(home, 'treeA'), B = join(home, 'treeB');
  for (const [d, files] of [[A, { 'a.txt': 'one', 'b/c.bin': 'two', 'old.txt': 'moved content', 'removed.txt': 'x' }], [B, { 'a.txt': 'one', 'b/c.bin': 'two modified', 'new/here.txt': 'moved content', 'added.txt': 'y' }]] as const) for (const [p, t] of Object.entries(files)) { mkdirSync(join(d, p, '..'), { recursive: true }); writeFileSync(join(d, p), t); }
  const r = await data('diff', { path: A, other_path: B });
  assert.equal(r.result, 'different trees');
  assert.deepEqual(r.numbers, { before: 4, after: 4, identical: 1, modified: 1, added: 1, removed: 1, moved: 1, changed_permissions: 0, changed_links: 0 });
  assert.equal(r.modified[0].path, 'b/c.bin'); assert.deepEqual(r.added, ['added.txt']); assert.deepEqual(r.removed, ['removed.txt']); assert.deepEqual(r.moved, [{ before: 'old.txt', after: 'new/here.txt' }]);
  const same = await data('diff', { path: A, other_path: A });
  assert.equal(same.result, 'identical trees'); assert.equal(same.tree_hash.before, same.tree_hash.after);
});

// ---------- JavaScript routes ----------
test('js view=routes: Expo Router (groups, parameters, API, not found), React Router, Next.js, HTTP server', async () => {
  const expo = 'var ctx={"./_layout.tsx":a,"./(tabs)/_layout.tsx":b,"./(tabs)/index.tsx":c,"./(tabs)/settings.tsx":d,"./user/[id].tsx":e,"./docs/[...slug].tsx":f,"./api/hello+api.ts":g,"./+not-found.tsx":h};require("expo-router");';
  const r = await data('js', { target: put('js/expo.bundle.js', expo), view: 'routes' });
  const m = Object.fromEntries(r.map((x: any) => [x.file, `${x.route} ${x.kind}`]));
  assert.equal(m['app/(tabs)/index.tsx'], '/ screen'); assert.equal(m['app/(tabs)/settings.tsx'], '/settings screen'); assert.equal(m['app/user/[id].tsx'], '/user/:id screen');
  assert.equal(m['app/docs/[...slug].tsx'], '/docs/*slug screen'); assert.equal(m['app/api/hello+api.ts'], '/api/hello API route'); assert.equal(m['app/+not-found.tsx'], '/* not-found page');
  const web = 'const routes=[{path:"/",element:h(Home)},{path:"/users/:id",element:h(User)}];app.get("/api/items",list);router.post("/api/items",create);self.__BUILD_MANIFEST={"/":["a.js"],"/blog/[slug]":["b.js"],"/_app":["c.js"]};self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB();';
  const w = await data('js', { target: put('js/web.js', web), view: 'routes' });
  const k = w.map((x: any) => `${x.source} ${x.method ?? ''} ${x.route}`.replace(/\s+/g, ' '));
  for (const e of ['React Router /', 'React Router /users/:id', 'HTTP server GET /api/items', 'HTTP server POST /api/items', 'Next.js /', 'Next.js /blog/:slug']) assert.ok(k.includes(e), e);
  assert.ok(!k.includes('Next.js /_app'));
});
