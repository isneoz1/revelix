// Embedded contents: signatures, validation of each candidate and exact size when the format gives it.
import zlib from 'node:zlib';
import * as C from './codecs.ts';
import { isSquash } from './squash.ts';
import { minixVersion, ufsAt, lvmAt, isYaffs } from './fwfs.ts';
import { vendorKind, vendorArchive } from './vendor.ts';
import { crc32, jffs2Head } from './crc.ts';
import { unlzw } from './lz.ts';
import { blocks } from '../util/xml.ts';
import { plural } from '../util/cut.ts';

export interface Found { offset: number; type: string; size?: number }
/** Length of the content starting at the start of “b”; null: false positive; 0: unknown size. */
type Extent = (b: Buffer) => number | null;
const pad = (n: number, k: number) => Math.ceil(n / k) * k, asc = (b: Buffer, o: number, n: number) => b.toString('latin1', o, o + n);
const vli = (b: Buffer, p: number): [number, number] => { let v = 0, m = 1; for (let i = 0; i < 9; i++) { const c = b[p++]; if (c === undefined) return [-1, p]; v += (c & 127) * m; if (!(c & 128)) return [v, p]; m *= 128; } return [-1, p]; };

// ---------- Compression ----------
const gzip: Extent = (b) => {
  if (b.length < 20 || b[2] !== 8 || b[3] & 0xe0) return null;
  try { const r: any = zlib.gunzipSync(b, { info: true, finishFlush: zlib.constants.Z_SYNC_FLUSH, maxOutputLength: 1 << 30 } as any); return r.buffer.length ? Math.min(b.length, r.engine.bytesWritten) : null; } catch (e: any) {
    // Foreign data after the end: Node refuses it, only the first member is measured
    let p = 10;
    if (b[3] & 4) p += 2 + b.readUInt16LE(p);
    if (b[3] & 8) { p = b.indexOf(0, p) + 1; if (!p) return null; }
    if (b[3] & 16) { p = b.indexOf(0, p) + 1; if (!p) return null; }
    if (b[3] & 2) p += 2;
    const n = deflateEnd(b, p);
    if (n === null || n + 8 > b.length) return n === null ? null : b.length;
    void e;
    return n + 8;
  }
};
/** End position of a bare deflate stream. */
function deflateEnd(b: Buffer, p: number): number | null { try { const r: any = zlib.inflateRawSync(b.subarray(p), { info: true, maxOutputLength: 1 << 30 } as any); return p + r.engine.bytesWritten; } catch { return null; } }
const zlibX: Extent = (b) => { try { const r: any = zlib.inflateSync(b, { info: true, maxOutputLength: 1 << 28 } as any); return r.buffer.length >= 64 ? r.engine.bytesWritten : null; } catch { return null; } };
const xz: Extent = (b) => {
  if (b.length < 32 || crc32(b.subarray(6, 8)) !== b.readUInt32LE(8)) return null;
  const ck = [0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64][b[7] & 15];
  let p = 12;
  for (let g = 0; g < 1_000_000; g++) {
    if (p >= b.length) return 0;
    if (!b[p]) break;
    p += (b[p] + 1) * 4;
    const s = p;
    for (;;) { const c = b[p++]; if (c === undefined) return 0; if (!c) break; if (c < 0x80) { if (c > 2) return null; p += 3 + b.readUInt16BE(p); } else p += 4 + (c >= 0xc0 ? 1 : 0) + b.readUInt16BE(p + 2) + 1; if (p > b.length) return 0; }
    p = s + pad(p - s, 4) + ck;
  }
  const s = p++;
  const [n, q] = vli(b, p);
  p = q;
  if (n < 0 || n > 10_000_000) return null;
  for (let i = 0; i < n * 2; i++) p = vli(b, p)[1];
  p = s + pad(p - s, 4) + 4;
  return asc(b, p + 10, 2) === 'YZ' ? p + 12 : 0;
};
const bzip2: Extent = (b) => { if (b.length < 14 || b[3] < 49 || b[3] > 57) return null; try { return C.bunzip2End(b); } catch { return null; } };
const zstd: Extent = (b) => {
  let p = 0, frames = 0;
  while (p + 4 <= b.length) {
    const m = b.readUInt32LE(p);
    if (m >= 0x184d2a50 && m <= 0x184d2a5f) { if (p + 8 > b.length) break; p += 8 + b.readUInt32LE(p + 4); continue; }
    if (m !== 0xfd2fb528) break;
    const d = b[p + 4], fcs = d >> 6, single = (d >> 5) & 1, did = [0, 1, 2, 4][d & 3];
    if (d & 8) return frames ? p : null;
    let q = p + 5 + (single ? 0 : 1) + did + (fcs === 0 ? single : [0, 2, 4, 8][fcs]);
    for (;;) { if (q + 3 > b.length) return 0; const h = b.readUIntLE(q, 3), t = (h >> 1) & 3, n = h >> 3; if (t === 3) return frames ? p : null; q += 3 + (t === 1 ? 1 : n); if (h & 1) break; }
    p = q + (d & 4 ? 4 : 0);
    frames++;
  }
  return frames && p <= b.length ? p : null;
};
const lz4: Extent = (b) => { const fl = b[4]; if (fl >> 6 !== 1 || fl & 2 || b[5] & 0x8f) return null; let p = 6 + (fl & 8 ? 8 : 0) + (fl & 1 ? 4 : 0) + 1; for (;;) { if (p + 4 > b.length) return 0; const n = b.readUInt32LE(p); p += 4; if (!n) break; p += (n & 0x7fffffff) + (fl & 16 ? 4 : 0); if (p > b.length) return 0; } return p + (fl & 4 ? 4 : 0); };
const lz4old: Extent = (b) => { let p = 4, n = 0; while (p + 4 <= b.length) { const s = b.readUInt32LE(p); if (s === 0x184c2102) { p += 4; continue; } if (!s || s > 8 << 20 || p + 4 + s > b.length) break; p += 4 + s; n++; } return n ? p : null; };
const lzma: Extent = (b) => {
  if (b.length < 18 || b[0] > 224 || b[13] !== 0) return null;
  const size = b.readBigUInt64LE(5), dict = b.readUInt32LE(1);
  if (dict < 4096 || (dict & (dict - 1) && (dict ^ (dict >>> 1)) & ((dict ^ (dict >>> 1)) - 1) && dict !== 0xffffffff) || (size !== 0xffffffffffffffffn && (size > 1n << 30n || size === 0n))) return null;
  try { const r = C.lzmaAloneEnd(b); return r.size >= 16 && r.end <= b.length ? r.end : null; } catch { return null; }
};
const lzip: Extent = (b) => { if (b[4] > 1 || b.length < 36) return null; for (let q = 26; q <= b.length; q++) if (b.readUInt32LE(q - 8) === q && b.readUInt32LE(q - 4) === 0) return q; return null; };
const lzop: Extent = (b) => { let q = 9; const ver = b.readUInt16BE(q); q += 4 + (ver >= 0x940 ? 2 : 0); if (b[q] < 1 || b[q] > 3) return null; q += ver >= 0x940 ? 2 : 1; const fl = b.readUInt32BE(q); q += 4 + (fl & 0x800 ? 4 : 0) + 8 + (ver >= 0x940 ? 4 : 0); q += 1 + b[q] + 4; if (fl & 0x40) q += 8 + b.readUInt32BE(q); for (let g = 0; g < 1e6; g++) { if (q + 4 > b.length) return 0; const u = b.readUInt32BE(q); q += 4; if (!u) return q; if (u > 64 << 20) return null; const c = b.readUInt32BE(q); q += 4 + (fl & 1 ? 4 : 0) + (fl & 0x100 ? 4 : 0) + (c < u ? (fl & 2 ? 4 : 0) + (fl & 0x200 ? 4 : 0) : 0) + c; if (q > b.length) return 0; } return null; };
const lzfse: Extent = (b) => { let p = 0; for (let g = 0; g < 1e6; g++) { if (p + 8 > b.length) return 0; const m = b.readUInt32LE(p); if (m === 0x24787662) return p + 4; if (m === 0x2d787662) p += 8 + b.readUInt32LE(p + 4); else if (m === 0x6e787662) p += 12 + b.readUInt32LE(p + 8); else if (m === 0x32787662) { const v0 = b.readBigUInt64LE(p + 8), v1 = b.readBigUInt64LE(p + 16), hs = b.readUInt32LE(p + 24); p += hs + Number((v0 >> 20n) & 0xfffffn) + Number((v1 >> 40n) & 0xfffffn); } else if (m === 0x31787662) p += 772 + b.readUInt32LE(p + 8); else return g ? p : null; } return null; };
// ---------- Archives ----------
const zip: Extent = (b) => {
  if (b.length < 30 || b[4] > 63 || b.readUInt16LE(26) > 1024 || b.readUInt16LE(26) === 0) return null;
  // End of central directory consistent with this start
  for (let e = b.indexOf('PK\x05\x06', 0, 'latin1'), g = 0; e >= 0 && e + 22 <= b.length && g < 2000; e = b.indexOf('PK\x05\x06', e + 4, 'latin1'), g++) { const size = b.readUInt32LE(e + 12), off = b.readUInt32LE(e + 16), n = b.readUInt16LE(e + 10); if (n === 0xffff || off === 0xffffffff) return e + 22 + b.readUInt16LE(e + 20); if (n && off + size <= e && off + size >= e - 200 && b.readUInt32LE(off) === 0x02014b50) return e + 22 + b.readUInt16LE(e + 20); }
  return null;
};
const sevenZ: Extent = (b) => { if (b.length < 32 || crc32(b.subarray(12, 32)) !== b.readUInt32LE(8)) return null; const n = 32 + Number(b.readBigUInt64LE(12)) + Number(b.readBigUInt64LE(20)); return n <= b.length ? n : 0; };
const rarX: Extent = (b) => {
  if (b[6] === 1) { let p = 8; for (let g = 0; g < 1e6 && p + 7 < b.length; g++) { const [hs, q] = vli(b, p + 4); if (hs <= 0 || hs > 1 << 21) return g ? p : null; const e = q + hs; let r = q, type: number, fl: number, ds = 0; [type, r] = vli(b, r); [fl, r] = vli(b, r); if (fl & 1) r = vli(b, r)[1]; if (fl & 2) [ds, r] = vli(b, r); if (e <= b.length && crc32(b.subarray(p + 4, e)) !== b.readUInt32LE(p)) return g ? p : null; p = e + ds; if (type === 5) return p; } return 0; }
  if (b[6] !== 0) return null;
  let p = 7;
  for (let g = 0; g < 1e6 && p + 7 <= b.length; g++) { const t = b[p + 2], fl = b.readUInt16LE(p + 3), hs = b.readUInt16LE(p + 5); if (hs < 7 || t < 0x72 || t > 0x7b) return g > 1 ? p : null; const add = fl & 0x8000 ? b.readUInt32LE(p + 7) : 0; p += hs + add; if (t === 0x7b) return p; }
  return 0;
};
const cab: Extent = (b) => { const n = b.readUInt32LE(8); return b.readUInt16LE(24) === 0x103 && n > 36 && n <= b.length + 65536 && b.readUInt16LE(26) > 0 ? Math.min(n, b.length) : null; };
const ar: Extent = (b) => { let p = 8, n = 0; while (p + 60 <= b.length && b[p + 58] === 0x60 && b[p + 59] === 10) { const s = Number(asc(b, p + 48, 10).trim()); if (!Number.isFinite(s) || s < 0 || p + 60 + s > b.length) break; p += 60 + s + (s & 1); n++; } return n ? Math.min(p, b.length) : null; };
const cpioNew: Extent = (b) => { let p = 0, n = 0; for (; p + 110 <= b.length; n++) { if (!/^07070[12][0-9a-fA-F]{104}$/.test(asc(b, p, 110))) break; const h = (i: number) => parseInt(asc(b, p + 6 + i * 8, 8), 16), fs = h(6), ns = h(11); if (ns < 1 || ns > 4096) return null; const nm = asc(b, p + 110, ns - 1), d = pad(p + 110 + ns, 4); p = pad(d + fs, 4); if (p > b.length + 4) return n ? 0 : null; if (nm === 'TRAILER!!!') { const e = pad(p, 512); return e <= b.length && b.subarray(p, e).every((x) => !x) ? e : Math.min(p, b.length); } } return n > 1 ? p : null; };
const cpioOld: Extent = (b) => { let p = 0, n = 0; for (; p + 76 <= b.length; n++) { if (!/^070707[0-7]{70}$/.test(asc(b, p, 76))) break; const ns = parseInt(asc(b, p + 59, 6), 8), fs = parseInt(asc(b, p + 65, 11), 8); if (ns < 1 || ns > 4096) return null; const nm = asc(b, p + 76, ns - 1); p += 76 + ns + fs; if (p > b.length) return n ? 0 : null; if (nm === 'TRAILER!!!') { const e = pad(p, 512); return e <= b.length && b.subarray(p, e).every((x) => !x) ? e : p; } } return n > 1 ? p : null; };
const cpioBin: Extent = (b) => { const le = b.readUInt16LE(0) === 0o070707, u = (o: number) => (le ? b.readUInt16LE(o) : b.readUInt16BE(o)), l = (o: number) => u(o) * 65536 + u(o + 2); let p = 0, n = 0; for (; p + 26 <= b.length; n++) { if (u(p) !== 0o070707) break; const ns = u(p + 20), fs = l(p + 22); if (ns < 1 || ns > 4096 || fs > b.length) return null; const nm = asc(b, p + 26, ns - 1); p += 26 + ns + (ns & 1) + fs + (fs & 1); if (p > b.length + 1) return n ? 0 : null; if (nm === 'TRAILER!!!') { const e = pad(p, 512); return e <= b.length && b.subarray(p, e).every((x) => !x) ? e : Math.min(p, b.length); } } return n > 1 ? p : null; };
const tarX: Extent = (b) => { let p = 0, n = 0; for (; p + 512 <= b.length; n++) { const h = b.subarray(p, p + 512); if (h.every((x) => !x)) { let e = p; while (e + 512 <= b.length && b.subarray(e, e + 512).every((x) => !x)) e += 512; return n ? Math.min(e, p + pad(e - p, 512)) : null; } const sum = h.reduce((q, v, i) => q + (i >= 148 && i < 156 ? 32 : v), 0); if (sum !== parseInt(asc(h, 148, 8).replace(/\0.*/s, '').trim() || '-1', 8)) return n ? p : null; const sz = h[124] & 0x80 ? Number(h.readBigUInt64BE(128)) : parseInt(asc(h, 124, 12).replace(/\0.*/s, '').trim() || '0', 8); p += 512 + pad(sz, 512); } return n ? Math.min(p, b.length) : null; };
const lhaX: Extent = (b) => { let p = 0, n = 0; while (p + 24 <= b.length && b[p]) { if (!/^-l[hz][0-9sd]-$/.test(asc(b, p + 2, 5)) || b[p + 20] > 3) break; const lv = b[p + 20], cs = b.readUInt32LE(p + 7); let d: number; if (lv <= 1) d = p + b[p] + 2; else if (lv === 2) d = p + b.readUInt16LE(p); else d = p + b.readUInt32LE(p + 24); if (d <= p + 20 || d + cs > b.length) return n ? p : null; p = d + cs; n++; } return n ? Math.min(b.length, p + (b[p] === 0 ? 1 : 0)) : null; };
const arjX: Extent = (b) => { let p = 0, n = 0; for (; p + 4 <= b.length && b.readUInt16LE(p) === 0xea60; n++) { const s = b.readUInt16LE(p + 2); if (!s) return n > 1 ? p + 4 : null; if (s > 2600 || p + 8 + s > b.length || crc32(b.subarray(p + 4, p + 4 + s)) !== b.readUInt32LE(p + 4 + s)) return null; let q = p + 8 + s; for (let k = 0; k < 16; k++) { const x = b.readUInt16LE(q); q += 2; if (!x) break; q += x + 4; } p = q + (n ? b.readUInt32LE(p + 16) : 0); } return null; };
const xarX: Extent = (b) => { const h = b.readUInt16BE(4), v = b.readUInt16BE(6), c = Number(b.readBigUInt64BE(8)), u = Number(b.readBigUInt64BE(16)); if (h < 28 || h > 64 || v !== 1 || c > b.length || u > 1 << 28) return null; try { const t = C.inflateTolerant(b.subarray(h, h + c), 'zlib').toString('utf8'); let e = 0; for (const d of blocks(t, '<data>', '</data>')) { const o = Number(d.match(/<offset>(\d+)/)?.[1] ?? 0), l = Number(d.match(/<length>(\d+)/)?.[1] ?? 0); e = Math.max(e, o + l); } return Math.min(b.length, h + c + e); } catch { return null; } };
const ole: Extent = (b) => { const sh = b.readUInt16LE(30), nf = b.readUInt32LE(44); if (b.readUInt16LE(28) !== 0xfffe || (sh !== 9 && sh !== 12) || nf > 1 << 20) return null; const ss = 1 << sh; let max = 0; for (let i = 0; i < Math.min(nf, 109); i++) { const s = b.readUInt32LE(76 + i * 4); if (s >= 0xfffffff0) break; const at = (s + 1) * ss; for (let k = 0; k < ss / 4; k++) { if (at + k * 4 + 4 > b.length) return 0; if (b.readUInt32LE(at + k * 4) !== 0xffffffff) max = Math.max(max, i * (ss / 4) + k); } } return Math.min(b.length, (max + 2) * ss); };
// ---------- File systems ----------
const squash: Extent = (b) => { if (!isSquash(b)) return null; const l = b.readUInt16LE(28), le = l >= 1 && l <= 4, mj = le ? l : b.readUInt16BE(28), n = mj === 4 ? Number(le ? b.readBigUInt64LE(40) : b.readBigUInt64BE(40)) : mj === 3 ? Number(le ? b.readBigUInt64LE(63) : b.readBigUInt64BE(63)) : le ? b.readUInt32LE(8) : b.readUInt32BE(8), bl = mj === 4 ? (le ? b.readUInt32LE(12) : b.readUInt32BE(12)) : mj === 1 ? (le ? b.readUInt16LE(32) : b.readUInt16BE(32)) : le ? b.readUInt32LE(51) : b.readUInt32BE(51); return n > 96 && n <= b.length + 4096 && bl >= 512 && bl <= 1 << 24 ? Math.min(b.length, n) : null; };
const cramfs: Extent = (b) => { const le = b.readUInt32LE(0) === 0x28cd3d45, u = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)); if (asc(b, 16, 16) !== 'Compressed ROMFS') return null; const n = u(4); return u(8) & 1 && n >= 76 && n <= b.length ? n : n > 76 && n <= b.length ? n : 0; };
const romfs: Extent = (b) => { const n = b.readUInt32BE(8); if (n < 32 || n > b.length + 1024) return null; const e = pad(n, 1024); return e <= b.length && b.subarray(n, e).every((x) => !x) ? e : Math.min(n, b.length); };
const ext: Extent = (b) => { const s = 1024; if (b.length < 2048 || b.readUInt16LE(s + 56) !== 0xef53) return null; const n = b.readUInt32LE(s + 4), lg = b.readUInt32LE(s + 24), ipg = b.readUInt32LE(s + 40), bpg = b.readUInt32LE(s + 32); if (!n || lg > 6 || !ipg || !bpg || b.readUInt32LE(s + 76) > 1 || b.readUInt32LE(s) === 0 || b.readUInt16LE(s + 58) > 7) return null; const z = n * (1024 << lg); return z <= b.length ? z : 0; };
const ubi: Extent = (b) => { if (b.length < 1024 || b[4] !== 1 || crc32x(b.subarray(0, 60)) !== b.readUInt32BE(60)) return null; let peb = 0; for (let p = b.indexOf('UBI#', 64, 'latin1'); p > 0 && p < 8 << 20; p = b.indexOf('UBI#', p + 4, 'latin1')) if (p % 512 === 0) { peb = p; break; } if (!peb) return b.length; let n = 1; while ((n + 1) * peb <= b.length && (asc(b, n * peb, 4) === 'UBI#' || b.subarray(n * peb, n * peb + 64).every((x) => x === 0xff))) n++; return n * peb; };
/** CRC32 without the final inversion (UBI, UBIFS, JFFS2). */
const crc32x = (b: Uint8Array) => (crc32(b) ^ 0xffffffff) >>> 0;
const ubifs: Extent = (b) => { if (b.length < 4096 || b[20] !== 6 || b.readUInt32LE(16) !== 4096) return null; const leb = b.readUInt32LE(36), cnt = b.readUInt32LE(40); return leb >= 4096 && leb <= 8 << 20 && cnt > 0 && cnt < 1 << 20 ? Math.min(b.length, leb * cnt) : null; };
const jffs2: Extent = (b) => { if (!jffs2Head(b, 0)) return null; const le = b[0] === 0x85 || b[0] === 0x84, u32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)); let p = 0, end = 0, n = 0; while (p + 12 <= b.length) { if (jffs2Head(b, p)) { p = pad(p + u32(p + 4), 4); end = p; n++; continue; } // free space: up to the next erase block
    const q = pad(p + 1, 4); let z = q; while (z + 4 <= b.length && (b.readUInt32LE(z) === 0xffffffff || b.readUInt32LE(z) === 0) && z - p < 1 << 21) z += 4; if (z + 12 <= b.length && jffs2Head(b, z)) { p = z; continue; } break; } return n > 1 ? Math.min(b.length, end) : null; };
const erofs: Extent = (b) => { if (b.length < 1152 || b.readUInt32LE(1024) !== 0xe0f5e1e2) return null; const bits = b[1036], n = b.readUInt32LE(1060); return bits >= 9 && bits <= 16 && n > 0 ? Math.min(b.length, n * 2 ** bits) : null; };
const minixX: Extent = (b) => { const m = minixVersion(b); if (!m) return null; const u16 = (o: number) => (m.le ? b.readUInt16LE(o) : b.readUInt16BE(o)), u32 = (o: number) => (m.le ? b.readUInt32LE(o) : b.readUInt32BE(o)), z = m.v === 1 ? u16(1026) : m.v === 2 ? u32(1044) : u32(1044), n = z * ((m.v === 3 ? u16(1052) : 1024) << u16(m.v === 3 ? 1036 : 1034)); return n > 4096 ? (n <= b.length ? n : 0) : null; };
const ufsX: Extent = (b) => { const s = ufsAt(b); if (!s) return null; const u = (o: number) => (s.le ? b.readUInt32LE(s.at + o) : b.readUInt32BE(s.at + o)), fs = u(52), bs = u(48); if (bs < 4096 || bs > 65536 || fs < 512 || fs > bs) return null; const n = (s.v === 1 ? u(36) : Number(s.le ? b.readBigUInt64LE(s.at + 1080) : b.readBigUInt64BE(s.at + 1080))) * fs; return n > 0 && n <= b.length ? n : 0; };
const iso: Extent = (b) => { if (b.length < 34816 || asc(b, 32769, 5) !== 'CD001') return null; const n = b.readUInt32LE(32768 + 80) * b.readUInt16LE(32768 + 128); return n > 34816 && n <= b.length ? n : 0; };
const fat: Extent = (b) => { if (b.length < 512 || b[510] !== 0x55 || b[511] !== 0xaa || !(b[0] === 0xeb || b[0] === 0xe9)) return null; const bps = b.readUInt16LE(11), spc = b[13], res = b.readUInt16LE(14), nf = b[16]; if (![512, 1024, 2048, 4096].includes(bps) || !spc || spc & (spc - 1) || !res || nf < 1 || nf > 2 || !/^FAT/.test(asc(b, 54, 3) === 'FAT' ? 'FAT' : asc(b, 82, 3))) return null; const n = (b.readUInt16LE(19) || b.readUInt32LE(32)) * bps; return n > 0 && n <= b.length ? n : 0; };
const ntfs: Extent = (b) => { if (b.length < 512 || asc(b, 3, 8) !== 'NTFS    ') return null; const n = (Number(b.readBigUInt64LE(40)) + 1) * b.readUInt16LE(11); return n > 0 && n <= b.length ? n : 0; };
const lvmX: Extent = (b) => { const l = lvmAt(b); if (l < 0) return null; const n = Number(b.readBigUInt64LE(l + b.readUInt32LE(l + 20) + 32)); return n > 0 && n <= b.length ? n : 0; };
const btrfs: Extent = (b) => { let p = 17, n = 0; const v = b.readUInt32LE(13); if (v < 1 || v > 3) return null; while (p + 10 <= b.length) { const l = b.readUInt32LE(p), c = b.readUInt16LE(p + 4); if (c < 1 || c > 26 || p + 10 + l > b.length) break; p += 10 + l; n++; if (c === 21) break; } return n ? p : null; };
const uzipX: Extent = (b) => { const n = b.readUInt32BE(132); if (!n || n > 1 << 22 || 144 + n * 8 > b.length) return null; const e = Number(b.readBigUInt64BE(136 + n * 8)); return e <= b.length ? e : null; };
const partcloneX: Extent = (b) => { const le = b.readUInt16LE(34) === 0xc0de; if (!le && b.readUInt16BE(34) !== 0xc0de) return null; const u32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)), n64 = (o: number) => Number(le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o)), u16 = (o: number) => (le ? b.readUInt16LE(o) : b.readUInt16BE(o)), total = n64(60), used = n64(76), bs = u32(84), cm = u16(96), cs = u16(98), per = u32(100), n = 110 + cs + Math.ceil(total / 8) + (cm && per ? Math.ceil(used / per) * cs : 0) + used * bs; return n <= b.length ? n : 0; };
// ---------- Executables, documents, images ----------
const elf: Extent = (b) => { const is64 = b[4] === 2, le = b[5] === 1; if ((b[4] !== 1 && !is64) || (b[5] !== 1 && b[5] !== 2) || b[6] !== 1 || b.length < 64) return null; const u16 = (o: number) => (le ? b.readUInt16LE(o) : b.readUInt16BE(o)), u32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)), p = (o: number) => (is64 ? Number(le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o)) : u32(o)), ph = p(is64 ? 32 : 28), sh = p(is64 ? 40 : 32), phn = u16(is64 ? 56 : 44), shn = u16(is64 ? 60 : 48), phs = u16(is64 ? 54 : 42), shs = u16(is64 ? 58 : 46); if (u16(16) > 4 && u16(16) < 0xfe00) return null; let e = Math.max(is64 ? 64 : 52, ph + phn * phs, sh + shn * shs); for (let i = 0; i < phn && ph + (i + 1) * phs <= b.length; i++) { const o = ph + i * phs; e = Math.max(e, p(o + (is64 ? 8 : 4)) + p(o + (is64 ? 32 : 16))); } for (let i = 0; i < shn && sh + (i + 1) * shs <= b.length; i++) { const o = sh + i * shs; if (u32(o + 4) !== 8) e = Math.max(e, p(o + (is64 ? 24 : 16)) + p(o + (is64 ? 32 : 20))); } return e <= b.length ? e : 0; };
const pe: Extent = (b) => { if (b.length < 256) return null; const o = b.readUInt32LE(60); if (o < 64 || o > 4096 || o + 264 > b.length || asc(b, o, 4) !== 'PE\0\0') return null; const n = b.readUInt16LE(o + 6), os = b.readUInt16LE(o + 20), is64 = b.readUInt16LE(o + 24) === 0x20b; if (!n || n > 96) return null; let e = 0; for (let i = 0; i < n; i++) { const s = o + 24 + os + i * 40; if (s + 40 > b.length) return null; e = Math.max(e, b.readUInt32LE(s + 16) + b.readUInt32LE(s + 20)); } const cd = o + 24 + (is64 ? 112 : 96) + 32; if (cd + 8 <= o + 24 + os) { const a = b.readUInt32LE(cd), z = b.readUInt32LE(cd + 4); if (a >= e && a + z <= b.length) e = a + z; } return e <= b.length ? e : 0; };
const macho: Extent = (b) => { const m = b.readUInt32LE(0), be = b.readUInt32BE(0), le = m === 0xfeedface || m === 0xfeedfacf, is64 = m === 0xfeedfacf || be === 0xfeedfacf, u = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)), n = u(16), cs = u(20); if (n < 1 || n > 4096 || cs > 1 << 20 || b.length < cs + 32) return null; let p = is64 ? 32 : 28, e = 0; for (let i = 0; i < n; i++) { const c = u(p), s = u(p + 4); if (s < 8 || s > cs) return null; if (c === 0x19) e = Math.max(e, Number(le ? b.readBigUInt64LE(p + 40) : b.readBigUInt64BE(p + 40)) + Number(le ? b.readBigUInt64LE(p + 48) : b.readBigUInt64BE(p + 48))); else if (c === 1) e = Math.max(e, u(p + 32) + u(p + 36)); p += s; } return e > 0 && e <= b.length ? e : 0; };
const png: Extent = (b) => { let p = 8; for (let g = 0; g < 1e6 && p + 12 <= b.length; g++) { const n = b.readUInt32BE(p), t = asc(b, p + 4, 4); if (!/^[A-Za-z]{4}$/.test(t)) return null; p += 12 + n; if (t === 'IEND') return p <= b.length ? p : 0; } return null; };
const jpeg: Extent = (b) => { let p = 2; for (let g = 0; g < 4096 && p + 4 <= b.length; g++) { if (b[p] !== 0xff) return null; const m = b[p + 1]; if (m === 0xd9) return p + 2; if (m === 0xff) { p++; continue; } if (m >= 0xd0 && m <= 0xd8) { p += 2; continue; } const n = b.readUInt16BE(p + 2); if (n < 2) return null; p += 2 + n; if (m === 0xda) { for (; p + 1 < b.length; p++) if (b[p] === 0xff && b[p + 1] !== 0 && !(b[p + 1] >= 0xd0 && b[p + 1] <= 0xd7)) break; } } return null; };
const gif: Extent = (b) => { if (b.length < 14) return null; let p = 13 + (b[10] & 0x80 ? 3 << ((b[10] & 7) + 1) : 0); const sub = () => { while (p < b.length && b[p]) p += b[p] + 1; p++; }; for (let g = 0; g < 1e5 && p < b.length; g++) { const c = b[p++]; if (c === 0x3b) return p; if (c === 0x21) { p++; sub(); } else if (c === 0x2c) { const f = b[p + 8]; p += 9 + (f & 0x80 ? 3 << ((f & 7) + 1) : 0) + 1; sub(); } else return null; } return null; };
const riff: Extent = (b) => { const n = b.readUInt32LE(4) + 8; return /^(WEBP|WAVE|AVI )$/.test(asc(b, 8, 4)) && n <= b.length ? n : null; };
const qoi: Extent = (b) => { const w = b.readUInt32BE(4), h = b.readUInt32BE(8); if (!w || !h || w > 65535 || h > 65535 || b[12] < 3 || b[12] > 4 || b[13] > 1) return null; const e = b.indexOf(Buffer.from([0, 0, 0, 0, 0, 0, 0, 1]), 14); return e > 0 ? e + 8 : null; };
const pdf: Extent = (b) => { const e = b.lastIndexOf('%%EOF', -1, 'latin1'); return e > 0 ? Math.min(b.length, e + 5 + (b[e + 5] === 13 ? 2 : b[e + 5] === 10 ? 1 : 0)) : 0; };
const sqlite: Extent = (b) => { const ps = b.readUInt16BE(16) === 1 ? 65536 : b.readUInt16BE(16); if (ps < 512 || ps & (ps - 1)) return null; const n = b.readUInt32BE(28) * ps; return n > 0 && n <= b.length ? n : 0; };
const uimage: Extent = (b) => { if (b.length < 64 || b[28] > 28 || b[29] > 30 || b[30] > 20 || b[31] > 8) return null; const h = Buffer.from(b.subarray(0, 64)), c = h.readUInt32BE(4); h.writeUInt32BE(0, 4); if (crc32(h) !== c) return null; return Math.min(b.length, 64 + b.readUInt32BE(12)); };
const dtb: Extent = (b) => { const n = b.readUInt32BE(4), v = b.readUInt32BE(20); return n >= 40 && n <= b.length && v >= 1 && v <= 20 && b.readUInt32BE(8) < n && b.readUInt32BE(12) < n ? n : null; };
const trx: Extent = (b) => { const n = b.readUInt32LE(4), v = b.readUInt16LE(14); return n > 28 && n <= b.length && (v === 1 || v === 2) ? n : null; };
const uefi: Extent = (b) => { if (b.length < 72 || asc(b, 40, 4) !== '_FVH') return null; const n = Number(b.readBigUInt64LE(32)), hl = b.readUInt16LE(48); if (n < 72 || n > b.length || hl < 72 || hl > 4096 || hl & 1) return null; let s = 0; for (let i = 0; i < hl; i += 2) s = (s + b.readUInt16LE(i)) & 0xffff; return s === 0 ? n : null; };
const bootimg: Extent = (b) => { const ps = b.readUInt32LE(36), k = b.readUInt32LE(8), r = b.readUInt32LE(16), v = b.readUInt32LE(40); if (v >= 3 && v < 10) return Math.min(b.length, 4096 + pad(k, 4096) + pad(b.readUInt32LE(12), 4096)); return ps >= 2048 && ps <= 16384 && !(ps & (ps - 1)) ? Math.min(b.length, ps + pad(k, ps) + pad(r, ps) + pad(b.readUInt32LE(24), ps)) : null; };
const dex: Extent = (b) => { const n = b.readUInt32LE(32); return b.readUInt32LE(36) === 0x70 && n <= b.length && n > 0x70 ? n : null; };
const wasm: Extent = (b) => { let p = 8; while (p + 2 <= b.length) { const id = b[p]; if (id > 13) break; const [n, q] = vli(b, p + 1); if (n < 0 || q + n > b.length) break; p = q + n; } return p > 8 ? p : null; };
const vendor: Extent = (b) => { const k = vendorKind(b); if (!k) return null; const le = (o: number) => b.readUInt32LE(o), be = (o: number) => b.readUInt32BE(o); switch (k.type) { case 'fw-chk': return be(4) + be(24) + be(28); case 'fw-bneg': return 20 + le(12) + le(16); case 'fw-xiaomi': return le(4) + 272; case 'fw-moxa': return le(8); case 'fw-engenius': return be(32); case 'fw-qcalzma': return 16 + le(8); case 'fw-sbfh': return le(4) + le(15); case 'fw-airoha': return le(0x106) + le(0x10a); case 'fw-shrs': return 0x6dc + be(4); case 'fw-encrpted': return 16 + be(12); case 'partclone': return partcloneX(b); case 'btrfsstream': return btrfs(b); case 'uzip': return uzipX(b); case 'fw-bdl': { let e = 0; for (let i = 0, at = le(8); i < le(16) && i < 4096; i++) e = Math.max(e, Number(b.readBigUInt64LE(at + i * 16)) + Number(b.readBigUInt64LE(at + i * 16 + 8))); return e; } case 'fw-deafbead': { let p = 4; while (p + 3 <= b.length && (b[p] === 0x86 || b[p] === 0x87)) { const d = b[p] === 0x86; p += 3 + b.readUInt16LE(p + 1); if (!d) p += 4 + le(p); } return p; } case 'fw-fpkg': { let p = be(8); while (p + 28 <= b.length && be(p) === 28) p += 28 + be(p + 8); return p; } case 'fw-qnx': { let p = 16; for (;;) { const n = b.readUInt16LE(p + 2); if (!n) break; p += n; if (p + 8 > b.length) return 0; } return p + 8; } default: return vendorArchive(k.type, b) ? 0 : null; } };

const h = (s: string) => Buffer.from(s.replace(/ /g, ''), 'hex'), t = (s: string) => Buffer.from(s, 'latin1');
/** Signature, type, offset of the start relative to the signature, size computation. */
const SIGS: [Buffer, string, number, Extent][] = [
  ...['hsqs', 'sqsh', 'sqlz', 'zlqs', 'qshs', 'shsq', 'tqsh', 'hsqt'].map((m): [Buffer, string, number, Extent] => [t(m), 'squashfs', 0, squash]),
  [h('1f8b08'), 'gzip', 0, gzip], [h('fd377a585a00'), 'xz', 0, xz], [t('BZh'), 'bzip2', 0, bzip2], [h('28b52ffd'), 'zstd', 0, zstd], [h('04224d18'), 'lz4', 0, lz4], [h('02214c18'), 'lz4legacy', 0, lz4old],
  [h('5d0000'), 'lzma', 0, lzma], [h('6d0000'), 'lzma', 0, lzma], [t('LZIP\x01'), 'lzip', 0, lzip], [h('894c5a4f000d0a1a0a'), 'lzop', 0, lzop], [t('bvx2'), 'lzfse', 0, lzfse], [t('bvxn'), 'lzfse', 0, lzfse], [t('bvx-'), 'lzfse', 0, lzfse], [t('bvx1'), 'lzfse', 0, lzfse], [h('1f9d'), 'compress', 0, (b) => { if ((b[2] & 31) < 9 || (b[2] & 31) > 16 || b[2] & 0x60) return null; try { const d = unlzw(b.subarray(0, Math.min(b.length, 1 << 22))); return d.length >= 16 ? 0 : null; } catch { return null; } }],
  [h('7801'), 'zlib', 0, zlibX], [h('789c'), 'zlib', 0, zlibX], [h('78da'), 'zlib', 0, zlibX],
  [t('PK\x03\x04'), 'zip', 0, zip], [h('377abcaf271c'), '7z', 0, sevenZ], [t('Rar!\x1a\x07'), 'rar', 0, rarX], [t('MSCF\0\0\0\0'), 'cab', 0, cab], [t('!<arch>\n'), 'ar', 0, ar], [t('070701'), 'cpio', 0, cpioNew], [t('070702'), 'cpio', 0, cpioNew], [t('070707'), 'cpio', 0, cpioOld], [h('c771'), 'cpio', 0, cpioBin], [h('71c7'), 'cpio', 0, cpioBin], [t('ustar'), 'tar', 257, tarX], [t('-lh'), 'lha', 2, lhaX], [h('60ea'), 'arj', 0, arjX], [t('xar!'), 'xar', 0, xarX], [h('d0cf11e0a1b11ae1'), 'ole', 0, ole],
  [h('453dcd28'), 'cramfs', 0, cramfs], [h('28cd3d45'), 'cramfs', 0, cramfs], [t('-rom1fs-'), 'romfs', 0, romfs], [h('53ef'), 'ext', 1080, ext], [t('UBI#'), 'ubi', 0, ubi], [h('31181006'), 'ubifs', 0, ubifs], [h('8519'), 'jffs2', 0, jffs2], [h('1985'), 'jffs2', 0, jffs2], [h('8419'), 'jffs2', 0, jffs2], [h('1984'), 'jffs2', 0, jffs2], [h('e2e1f5e0'), 'erofs', 1024, erofs], [h('7f13'), 'minix', 1040, minixX], [h('137f'), 'minix', 1040, minixX], [h('8f13'), 'minix', 1040, minixX], [h('138f'), 'minix', 1040, minixX], [h('6824'), 'minix', 1040, minixX], [h('2468'), 'minix', 1040, minixX], [h('7824'), 'minix', 1040, minixX], [h('2478'), 'minix', 1040, minixX], [h('5a4d'), 'minix', 1048, minixX], [h('54190100'), 'ufs', 9564, ufsX], [h('00011954'), 'ufs', 9564, ufsX], [h('19015419'), 'ufs', 66908, ufsX], [h('19540119'), 'ufs', 66908, ufsX], [t('CD001'), 'iso', 32769, iso], [t('FAT12   '), 'fat', 54, fat], [t('FAT16   '), 'fat', 54, fat], [t('FAT32   '), 'fat', 82, fat], [t('NTFS    '), 'ntfs', 3, ntfs], [t('LABELONE'), 'lvm2', 512, lvmX],
  [t('btrfs-stream\0'), 'btrfsstream', 0, btrfs], [t('#!/bin/sh\n#V2.0 '), 'uzip', 0, uzipX], [t('#!/bin/sh\n#L3.0\n'), 'uzip', 0, uzipX], [t('#!/bin/sh\n#Z4.0 '), 'uzip', 0, uzipX], [t('partclone-image\0'), 'partclone', 0, partcloneX],
  [h('2a23245e'), 'vendor', 0, vendor], [h('deafbead'), 'vendor', 0, vendor], [t('encrpted_img'), 'vendor', 0, vendor], [t('FPKG\x01\0\0\0'), 'vendor', 0, vendor], [t('CPKG\x01\0\0\0'), 'vendor', 0, vendor], [t('SHRS'), 'vendor', 0, vendor], [h('12345678616c6c'), 'vendor', 92, vendor], [t('ibdl\x01\0'), 'vendor', 0, vendor], [t('ipkg\x01\0'), 'vendor', 0, vendor], [t('BNEG\x01\0\0\0'), 'vendor', 0, vendor], [t('*FRM\0\0\0\x01'), 'vendor', 0, vendor], [t('HDR1'), 'vendor', 0, vendor], [t('HDR2'), 'vendor', 0, vendor], [t('SBFH\x1c\x01'), 'vendor', 0, vendor], [h('ffffffff11000a00'), 'vendor', 252, vendor], [t('iwlyfmbp'), 'vendor', 0, vendor], [t('XALZ'), 'vendor', 0, vendor], [h('0300020000100000'), 'vendor', 0, vendor], [h('2103082021030820'), 'vendor', 32, vendor], [t('MINIFS\0\0\0\0'), 'vendor', 0, vendor],
  [h('7f454c46'), 'elf', 0, elf], [t('MZ'), 'pe', 0, pe], [h('cffaedfe'), 'macho', 0, macho], [h('cefaedfe'), 'macho', 0, macho], [h('feedface'), 'macho', 0, macho], [h('feedfacf'), 'macho', 0, macho], [t('dex\n03'), 'dex', 0, dex], [h('0061736d01000000'), 'wasm', 0, wasm],
  [h('27051956'), 'uimage', 0, uimage], [h('d00dfeed'), 'dtb', 0, dtb], [t('HDR0'), 'trx', 0, trx], [t('_FVH'), 'uefi', 40, uefi], [t('ANDROID!'), 'bootimg', 0, bootimg],
  [h('89504e470d0a1a0a'), 'png', 0, png], [h('ffd8ff'), 'jpeg', 0, jpeg], [t('GIF8'), 'gif', 0, gif], [t('RIFF'), 'riff', 0, riff], [t('qoif'), 'qoi', 0, qoi], [t('%PDF-'), 'pdf', 0, pdf], [t('SQLite format 3\0'), 'sqlite', 0, sqlite], [t('-----BEGIN '), 'pem', 0, (b) => { const e = b.indexOf('-----END ', 11, 'latin1'); if (e < 0 || e > 1 << 16) return null; const f = b.indexOf('-----', e + 9, 'latin1'); return f < 0 ? null : f + 5; }],
];
/** Complete search: each signature is validated; contents located inside another one are not repeated. */
/**
 * Contents found in `b`, in the order of their offsets. What bounds the search is said in `cuts` when given: a
 * signature met more often than the occurrences tried, the number of items found, the time budget.
 */
export function scan(b: Buffer, max = 500, nested = false, cuts?: string[]): Found[] {
  const cand: { at: number; type: string; f: Extent }[] = [], many = new Set<string>();
  for (const [sig, type, back, f] of SIGS) {
    // Two-byte signatures: a cap avoids trying everything in a random file
    const lim = sig.length <= 2 ? 60_000 : 400_000;
    let n = 0, p = b.indexOf(sig);
    for (; p >= 0 && n < lim; p = b.indexOf(sig, p + 1), n++) {
      const at = p - back;
      if (at < 0) continue;
      if (sig.length <= 2 && type === 'minix' && at % 16) continue;
      cand.push({ at, type, f });
    }
    if (p >= 0) many.add(type);
  }
  if (many.size) cuts?.push(`signatures met more often than tried (the first 60,000 occurrences of a two-byte signature, 400,000 of a longer one): ${[...many].join(', ')}`);
  cand.sort((x, y) => x.at - y.at);
  const out: Found[] = [];
  let end = 0;
  const t0 = Date.now();
  if (isYaffs(b)) { out.push({ offset: 0, type: 'yaffs', size: b.length }); end = b.length; }
  for (const c of cand) {
    if (out.length >= max) { cuts?.push(`${plural(max, 'item')} found (bound): the search stopped at 0x${c.at.toString(16)}`); break; }
    if (Date.now() - t0 > 60_000) { cuts?.push(`time budget (60 s) spent: the search stopped at 0x${c.at.toString(16)}`); break; }
    if (!nested && c.at < end) continue;
    let n: number | null;
    try { n = c.f(b.subarray(c.at)); } catch { n = null; }
    if (n === null || n > b.length - c.at) continue;
    const type = c.type === 'vendor' ? vendorKind(b.subarray(c.at))?.type ?? 'data' : c.type === 'riff' ? 'riff' : c.type;
    if (out.some((o) => o.offset === c.at && o.type === type)) continue;
    out.push({ offset: c.at, type, ...(n ? { size: n } : {}) });
    if (n) end = Math.max(end, c.at + n);
  }
  return out;
}
/** Start signatures used to recognize a whole file. */
export const jffs2At0 = (b: Buffer): boolean => jffs2(b) !== null;
