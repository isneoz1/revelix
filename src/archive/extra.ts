// exFAT, XFS, F2FS file systems; various containers: VDEX, DfuSe, Intel flash, PCI ROM, IMG3, GBL, ZOO, Wwise, FMOD,
// Bethesda, 3DS, RTF, WOFF fonts, icons, Palm books.
import { createHash } from 'node:crypto';
import * as C from './codecs.ts';
import { lzwCore } from './lz.ts';
import { crc16 } from './crc.ts';
import { cutText, plural } from '../util/cut.ts';
import type { Archive, Entry } from './archive.ts';
import { icnsEntries, icoEntries, woffToSfnt } from '../formats/media.ts';
import { palmRecords, rtf } from '../formats/datafiles.ts';
import { WalkGaps } from './walk.ts';
import { FSB_CODEC } from '../formats/game.ts';

const L = (b: Buffer, o: number, n: number) => b.toString('latin1', o, Math.min(b.length, o + n));
const zs = (b: Buffer, o: number, n: number) => L(b, o, n).replace(/\0[\s\S]*$/, '');
const n64 = (b: Buffer, o: number) => Number(b.readBigUInt64LE(o)), n64b = (b: Buffer, o: number) => Number(b.readBigUInt64BE(o));
const file = (path: string, data: () => Buffer, size: number, extra: Partial<Entry> = {}): Entry => ({ path, size, read: data, ...extra });

// ---------- exFAT ----------
export function exfat(b: Buffer): Archive {
  const ss = 2 ** b[108], cs = ss * 2 ** b[109], fat = b.readUInt32LE(80) * ss, heap = b.readUInt32LE(88) * ss, count = b.readUInt32LE(92), root = b.readUInt32LE(96), entries: Entry[] = [], notes: string[] = [];
  if (b[108] < 9 || b[108] > 12 || b[109] > 25) throw new C.CodecError('exFAT: inconsistent header');
  const clu = (c: number) => b.subarray(heap + (c - 2) * cs, heap + (c - 1) * cs);
  // A cluster chain met twice: a file read fails with the reason, a directory is read up to the loop (counted for the
  // notes); a directory longer than the 256 MiB exFAT allows is read up to that bound
  let looped = 0, long = 0;
  const chain = (c: number, contiguous: boolean, size: number): Buffer => {
    const out: Buffer[] = [], met = new Set<number>(); let left = size;
    if (contiguous) return b.subarray(heap + (c - 2) * cs, heap + (c - 2) * cs + size);
    for (; c >= 2 && c < count + 2 && left > 0; c = b.readUInt32LE(fat + c * 4)) { if (met.has(c)) throw new C.CodecError(`the cluster chain loops back at cluster ${c} (damaged FAT)`); met.add(c); const d = clu(c); out.push(left < d.length ? d.subarray(0, left) : d); left -= d.length; }
    return Buffer.concat(out);
  };
  const dirData = (c: number): Buffer => { const out: Buffer[] = [], met = new Set<number>(); let n = 0; for (; c >= 2 && c < count + 2; c = b.readUInt32LE(fat + c * 4)) { if (met.has(c)) { looped++; break; } if (n >= 256 << 20) { long++; break; } met.add(c); const d = clu(c); out.push(d); n += d.length; } return Buffer.concat(out); };
  const seen = new Set<number>([root]), wg = new WalkGaps(40);
  const walk = (d: Buffer, path: string, depth: number) => {
    if (!wg.enter(depth)) return;
    for (let p = 0; p + 32 <= d.length;) {
      const t = d[p];
      if (!t) break;
      if (t === 0x83 && d[p + 1]) notes.push(`volume “${d.toString('utf16le', p + 2, p + 2 + d[p + 1] * 2)}”`);
      if (t !== 0x85) { p += 32; continue; }
      const n = d[p + 1], attr = d.readUInt16LE(p + 4), ts = d.readUInt32LE(p + 12);
      let name = '', st = -1;
      for (let i = 1; i <= n && p + (i + 1) * 32 <= d.length; i++) { const q = p + i * 32; if (d[q] === 0xc0) st = q; else if (d[q] === 0xc1) name += d.toString('utf16le', q + 2, q + 32); }
      if (st >= 0) {
        name = name.slice(0, d[st + 3]);
        const fl = d[st + 1], first = d.readUInt32LE(st + 20), size = n64(d, st + 24), full = path ? `${path}/${name}` : name, mtime = Date.UTC(1980 + (ts >>> 25), ((ts >>> 21) & 15) - 1, (ts >>> 16) & 31, (ts >>> 11) & 31, (ts >>> 5) & 63, (ts & 31) * 2) / 1000;
        if (attr & 16) { entries.push({ path: full, size: 0, dir: true, mtime, read: () => Buffer.alloc(0) }); if (first >= 2 && !wg.again(seen, first)) walk(fl & 2 ? chain(first, true, size) : dirData(first), full, depth + 1); }
        else entries.push(file(full, () => (size ? chain(first, !!(fl & 2), size) : Buffer.alloc(0)), size, { mtime }));
      }
      p += (n + 1) * 32;
    }
  };
  walk(dirData(root), '', 0);
  if (looped) notes.push(`${plural(looped, 'directory', 'directories')} whose cluster chain loops back (damaged FAT): read up to the loop`);
  if (long) notes.push(`${plural(long, 'directory', 'directories')} longer than the 256 MiB exFAT allows: read up to that bound`);
  return { type: 'exfat', entries, notes: [...notes, ...wg.notes()] };
}

// ---------- XFS ----------
export function xfs(b: Buffer): Archive {
  const bs = b.readUInt32BE(4), rootIno = b.readBigUInt64BE(56), agb = b.readUInt32BE(84), ver = b.readUInt16BE(100), isz = b.readUInt16BE(104), inopblog = b[123], agblklog = b[124], dirlog = b[192], v5 = (ver & 15) === 5, incompat = v5 ? b.readUInt32BE(216) : 0, ftype = v5 ? !!(incompat & 1) : !!(b.readUInt32BE(200) & 0x200), entries: Entry[] = [], notes: string[] = [`version ${ver & 15}, ${bs}-byte blocks`], dbs = bs * 2 ** dirlog, label = zs(b, 108, 12);
  if (label) notes.push(`volume “${label}”`);
  if (bs < 512 || bs > 65536 || isz < 256 || isz > 2048) throw new C.CodecError('XFS: inconsistent header');
  const bit = (x: bigint, s: number, n: number) => (x >> BigInt(s)) & ((1n << BigInt(n)) - 1n);
  const fsb = (x: bigint): number => (Number(x >> BigInt(agblklog)) * agb + Number(bit(x, 0, agblklog))) * bs;
  const inoAt = (i: bigint): number => { const ag = Number(i >> BigInt(agblklog + inopblog)), blk = Number(bit(i, inopblog, agblklog)), k = Number(bit(i, 0, inopblog)); return (ag * agb + blk) * bs + k * isz; };
  interface Ino { mode: number; fmt: number; size: number; fork: number; forkLen: number; next: number; mtime: number; at: number }
  const inode = (i: bigint): Ino => { const o = inoAt(i); if (b.readUInt16BE(o) !== 0x494e) throw new C.CodecError(`XFS: invalid inode ${i}`); const v3 = b[o + 4] >= 3, core = v3 ? 176 : 100, fo = b[o + 82] * 8, fl2 = v3 ? b.readBigUInt64BE(o + 120) : 0n; return { mode: b.readUInt16BE(o + 2), fmt: b[o + 5], size: n64b(b, o + 56), fork: o + core, forkLen: (fo || isz - core), next: fl2 & 16n ? n64b(b, o + 24) : b.readUInt32BE(o + 76), mtime: fl2 & 8n ? Math.floor(n64b(b, o + 40) / 1e9) - 2147483648 : b.readInt32BE(o + 40), at: o }; };
  interface Ext { off: number; blk: bigint; n: number; hole: boolean }
  const rec = (o: number): Ext => { const l0 = b.readBigUInt64BE(o), l1 = b.readBigUInt64BE(o + 8); return { off: Number(bit(l0, 9, 54)), blk: (bit(l0, 0, 9) << 43n) | (l1 >> 21n), n: Number(bit(l1, 0, 21)), hole: !!(l0 >> 63n) }; };
  const extents = (x: Ino): Ext[] => {
    const out: Ext[] = [];
    if (x.fmt === 2) { for (let k = 0; k < Math.min(x.next, 1e6); k++) out.push(rec(x.fork + k * 16)); return out; }
    if (x.fmt !== 3) return out;
    const walk = (blk: bigint, d: number): void => { const o = fsb(blk), lv = b.readUInt16BE(o + 4), n = b.readUInt16BE(o + 6), h = L(b, o, 4) === 'BMA3' ? 72 : 24; if (!/^BMA[P3]$/.test(L(b, o, 4)) || d > 12) throw new C.CodecError('XFS: extent tree'); if (!lv) { for (let k = 0; k < n; k++) out.push(rec(o + h + k * 16)); return; } const mx = Math.floor((bs - h) / 16); for (let k = 0; k < n; k++) walk(b.readBigUInt64BE(o + h + mx * 8 + k * 8), d + 1); };
    const n = b.readUInt16BE(x.fork + 2), mx = Math.floor((x.forkLen - 4) / 16);
    for (let k = 0; k < n; k++) walk(b.readBigUInt64BE(x.fork + 4 + mx * 8 + k * 8), 0);
    return out;
  };
  const data = (x: Ino): Buffer => {
    if (x.fmt === 1) return Buffer.from(b.subarray(x.fork, x.fork + x.size));
    if (x.size > 2 ** 31 - 4096) throw new C.CodecError('XFS: file too large');
    const out = Buffer.alloc(x.size);
    for (const e of extents(x)) { if (e.hole) continue; const o = e.off * bs; if (o >= x.size) continue; b.copy(out, o, fsb(e.blk), Math.min(b.length, fsb(e.blk) + Math.min(e.n * bs, x.size - o))); }
    return out;
  };
  const seen = new Set<bigint>();
  const list = (x: Ino): { name: string; ino: bigint }[] => {
    const out: { name: string; ino: bigint }[] = [];
    if (x.fmt === 1) { // short
      let p = x.fork; const n = b[p], i8 = b[p + 1]; p += 2 + (i8 ? 8 : 4);
      for (let k = 0; k < n; k++) { const l = b[p], nm = b.toString('utf8', p + 3, p + 3 + l); p += 3 + l + (ftype ? 1 : 0); out.push({ name: nm, ino: i8 ? b.readBigUInt64BE(p) : BigInt(b.readUInt32BE(p)) }); p += i8 ? 8 : 4; }
      return out;
    }
    const LEAF = Math.floor(2 ** 35 / bs), blocks = new Map<number, number>();
    for (const e of extents(x)) for (let k = 0; k < e.n; k++) if (e.off + k < LEAF) blocks.set(e.off + k, fsb(e.blk) + k * bs);
    for (const [k] of [...blocks].sort((m, n) => m[0] - n[0])) {
      if (k % (dbs / bs)) continue;
      const d = Buffer.concat(Array.from({ length: dbs / bs }, (_, j) => { const o = blocks.get(k + j); return o === undefined ? Buffer.alloc(bs) : b.subarray(o, o + bs); })), mg = L(d, 0, 4);
      let p = /^X[DB]/.test(mg) && mg.endsWith('3') ? 64 : 16, end = d.length;
      if (!/^XD[2B][BD3]$|^XDB3$|^XDD3$|^XD2[BD]$/.test(mg)) continue;
      if (mg === 'XD2B' || mg === 'XDB3') end = d.length - 8 - d.readUInt32BE(d.length - 8) * 8;
      while (p + 12 <= end) { if (d.readUInt16BE(p) === 0xffff) { const n = d.readUInt16BE(p + 2); if (n < 8) break; p += n; continue; } const ino = d.readBigUInt64BE(p), l = d[p + 8]; if (!l) break; out.push({ name: d.toString('utf8', p + 9, p + 9 + l), ino }); p += (8 + 1 + l + (ftype ? 1 : 0) + 2 + 7) & ~7; }
    }
    return out;
  };
  const wg = new WalkGaps(60, 500_000);
  const visit = (i: bigint, path: string, depth: number): void => {
    if (!wg.enter(depth, entries.length)) return;
    const x = inode(i);
    for (const e of list(x)) {
      if (e.name === '.' || e.name === '..' || !e.name) continue;
      const full = path ? `${path}/${e.name}` : e.name;
      let c: Ino; try { c = inode(e.ino); } catch { notes.push(`unreadable inode: ${full}`); continue; }
      const t = c.mode >> 12;
      if (t === 4) { entries.push({ path: full, size: 0, dir: true, mode: c.mode & 0o7777, mtime: c.mtime, read: () => Buffer.alloc(0) }); if (!wg.again(seen, e.ino)) visit(e.ino, full, depth + 1); }
      else if (t === 10) { let d = data(c); if (v5 && c.fmt !== 1) { const raw = Buffer.alloc(Math.ceil((c.size + 56) / bs) * bs), o = extents(c)[0]; if (o) { b.copy(raw, 0, fsb(o.blk), fsb(o.blk) + o.n * bs); if (L(raw, 0, 4) === 'XSLM') d = raw.subarray(56, 56 + c.size); } } const link = d.toString('utf8'); entries.push({ path: full, size: link.length, link, mtime: c.mtime, read: () => Buffer.from(link) }); }
      else if (t === 8) entries.push(file(full, () => data(c), c.size, { mode: c.mode & 0o7777, mtime: c.mtime }));
      else wg.other++;
    }
  };
  seen.add(rootIno);
  visit(rootIno, '', 0);
  return { type: 'xfs', entries, notes: [...notes, ...wg.notes()] };
}

// ---------- F2FS ----------
export function f2fs(b: Buffer): Archive {
  const S = 1024, u = (o: number) => b.readUInt32LE(o), bl = u(S + 16), bs = 2 ** bl, segBlks = 2 ** u(S + 20), cpA = u(S + 76 + 4 * 1), entries: Entry[] = [], notes: string[] = [];
  // segment0 (72), cp (76), sit (80), nat (84), ssa (88), main (92), root (96)
  const cp = u(S + 76), nat = u(S + 84), root = u(S + 96), label = b.toString('utf16le', S + 124, S + 124 + 1024).replace(/\0[\s\S]*$/, ''), payload = u(S + 1664);
  void cpA;
  if (bs !== 4096) throw new C.CodecError('F2FS: block size');
  if (label) notes.push(`volume “${label}”`);
  const blk = (a: number) => b.subarray(a * bs, (a + 1) * bs), pack = (p: number) => { const d = blk(p); return d.length < 4096 ? null : { d, ver: d.readBigUInt64LE(0), total: d.readUInt32LE(136), addr: p }; };
  const a = pack(cp), c = pack(cp + segBlks), good = [a, c].filter((x): x is NonNullable<typeof x> => !!x && x.total > 1 && x.total < segBlks && blk(x.addr + x.total - 1).length === 4096 && blk(x.addr + x.total - 1).readBigUInt64LE(0) === x.ver).sort((x, y) => (x.ver > y.ver ? -1 : 1))[0];
  if (!good) throw new C.CodecError('F2FS: no valid checkpoint');
  const d = good.d, flags = d.readUInt32LE(132), startSum = d.readUInt32LE(140), sitBytes = d.readUInt32LE(156), bm = flags & 0x400 ? d.subarray(192 + 4 + (payload ? 0 : 0)) : payload ? d.subarray(192) : d.subarray(192 + sitBytes);
  // NAT journal (summary of the hot data segment)
  const journal = new Map<number, number>();
  const jr = flags & 4 ? blk(good.addr + startSum) : blk(good.addr + good.total - (flags & 1 ? 7 : 4)).subarray(3584);
  { const n = Math.min(jr.readUInt16LE(0), 38); for (let i = 0; i < n; i++) { const q = 2 + i * 13; journal.set(jr.readUInt32LE(q), jr.readUInt32LE(q + 9)); } }
  const natAddr = (nid: number): number => { const j = journal.get(nid); if (j !== undefined) return j; const o = Math.floor(nid / 455), seg = Math.floor(o / segBlks); let x = nat + seg * segBlks * 2 + (o % segBlks); if ((bm[o >> 3] >> (7 - (o & 7))) & 1) x += segBlks; const q = blk(x); return q.length < 4096 ? 0 : q.readUInt32LE((nid % 455) * 9 + 5); };
  const node = (nid: number): Buffer | null => { const x = natAddr(nid); if (!x || x === 0xffffffff) return null; const q = blk(x); return q.length === 4096 ? q : null; };
  const INL = { xattr: 1, data: 2, dentry: 4, extra: 0x20 };
  interface Ino { q: Buffer; mode: number; inl: number; size: number; mtime: number; base: number; slots: number; inlStart: number; inlLen: number; compressed: boolean; enc: boolean }
  const inode = (nid: number): Ino | null => { const q = node(nid); if (!q) return null; const inl = q[3], ex = inl & INL.extra ? q.readUInt16LE(360) : 0, xa = inl & INL.xattr ? (inl & INL.extra && ex >= 4 ? q.readUInt16LE(362) || 50 : 50) : 0, base = 360 + ex, slots = 923 - ex / 4 - xa; return { q, mode: q.readUInt16LE(0), inl, size: n64(q, 16), mtime: n64(q, 48), base, slots, inlStart: base + 4, inlLen: (slots - 1) * 4, compressed: !!(q.readUInt32LE(80) & 4), enc: !!(q[2] & 4) }; };
  const addrs = (x: Ino, count: number): number[] => {
    const out: number[] = []; for (let i = 0; i < x.slots && out.length < count; i++) out.push(x.q.readUInt32LE(x.base + i * 4));
    const direct = (nid: number): void => { const q = nid ? node(nid) : null; for (let i = 0; i < 1018 && out.length < count; i++) out.push(q ? q.readUInt32LE(i * 4) : 0); };
    const ind = (nid: number, depth: number): void => { const q = nid ? node(nid) : null; for (let i = 0; i < 1018 && out.length < count; i++) { const n = q ? q.readUInt32LE(i * 4) : 0; if (depth) ind(n, depth - 1); else direct(n); } };
    const N = (i: number) => x.q.readUInt32LE(4052 + i * 4);
    direct(N(0)); direct(N(1)); ind(N(2), 0); ind(N(3), 0); ind(N(4), 1);
    return out;
  };
  const data = (x: Ino): Buffer => {
    if (x.inl & INL.data) return Buffer.from(x.q.subarray(x.inlStart, x.inlStart + x.size));
    if (x.size > 2 ** 31 - 4096) throw new C.CodecError('F2FS: file too large');
    const n = Math.ceil(x.size / bs), l = addrs(x, n), out = Buffer.alloc(x.size);
    if (x.compressed && l.includes(0xfffffffe)) throw new C.CodecError('F2FS: compressed file not supported');
    l.forEach((v, i) => { if (v && v < 0xfffffffe) { const s = blk(v); s.copy(out, i * bs, 0, Math.min(bs, x.size - i * bs)); } });
    return out;
  };
  const dents = (m: Buffer, bmOff: number, n: number, deOff: number, nmOff: number, enc: boolean): { name: string; ino: number; type: number }[] => { const out: { name: string; ino: number; type: number }[] = []; for (let i = 0; i < n;) { if (!((m[bmOff + (i >> 3)] >> (i & 7)) & 1)) { i++; continue; } const o = deOff + i * 11, ino = m.readUInt32LE(o + 4), l = m.readUInt16LE(o + 8); if (!l || l > 255) { i++; continue; } const nm = m.toString('utf8', nmOff + i * 8, nmOff + i * 8 + l); out.push({ name: enc && nm !== '.' && nm !== '..' ? `encrypted_${m.toString('hex', nmOff + i * 8, nmOff + i * 8 + Math.min(l, 48))}` : nm, ino, type: m[o + 10] }); i += Math.ceil(l / 8); } return out; };
  const list = (x: Ino) => { if (x.inl & INL.dentry) { const n = Math.floor((x.inlLen * 8) / (19 * 8 + 1)), bz = (n + 7) >> 3, rs = x.inlLen - (19 * n + bz), m = x.q.subarray(x.inlStart, x.inlStart + x.inlLen); return dents(m, 0, n, bz + rs, bz + rs + n * 11, x.enc); } const out: { name: string; ino: number; type: number }[] = []; for (const v of addrs(x, Math.ceil(x.size / bs))) if (v && v < 0xfffffffe) out.push(...dents(blk(v), 0, 214, 30, 30 + 214 * 11, x.enc)); return out; };
  const seen = new Set<number>([root]), wg = new WalkGaps(60);
  const visit = (nid: number, path: string, depth: number): void => {
    if (!wg.enter(depth)) return;
    const x = inode(nid); if (!x) { notes.push(`unreadable node: ${path || '/'}`); return; }
    for (const e of list(x)) {
      if (e.name === '.' || e.name === '..') continue;
      const full = path ? `${path}/${e.name}` : e.name, k = inode(e.ino); if (!k) { notes.push(`unreadable node: ${full}`); continue; }
      const t = k.mode >> 12;
      if (t === 4) { entries.push({ path: full, size: 0, dir: true, mode: k.mode & 0o7777, mtime: k.mtime, read: () => Buffer.alloc(0) }); if (!wg.again(seen, e.ino)) visit(e.ino, full, depth + 1); }
      else if (t === 10) { const link = k.enc ? '(encrypted)' : data(k).toString('utf8').replace(/(?<!\0)\0+$/, ''); entries.push({ path: full, size: link.length, link, mtime: k.mtime, read: () => Buffer.from(link) }); }
      else if (t === 8) entries.push(file(full, () => data(k), k.size, { mode: k.mode & 0o7777, mtime: k.mtime, ...(k.enc ? { encrypted: true, method: 'fscrypt' } : {}) }));
      else wg.other++;
    }
  };
  visit(root, '', 0);
  return { type: 'f2fs', entries, notes: [...notes, ...wg.notes()] };
}

// ---------- Android ----------
/** DEX files contained in a VDEX (Android 8 to 14). */
export function vdex(b: Buffer): Archive {
  const ver = zs(b, 4, 4), notes = [`version ${ver}`], out: Entry[] = [], add = (o: number, n: number) => { const k = L(b, o, 4) === 'cdex' ? 'cdex' : 'dex'; out.push(file(`classes${out.length ? out.length + 1 : ''}.${k}`, () => b.subarray(o, o + n), n)); };
  if (Number(ver) >= 27) { const n = b.readUInt32LE(8); for (let i = 0; i < Math.min(n, 64); i++) { const s = 12 + i * 12, kind = b.readUInt32LE(s), off = b.readUInt32LE(s + 4), size = b.readUInt32LE(s + 8); if (kind === 1) { for (let p = off; p + 112 <= off + size;) { if (!/^(dex\n|cdex)/.test(L(b, p, 4))) { p += 4; continue; } const z = b.readUInt32LE(p + 32); if (z < 112) break; add(p, z); p += (z + 3) & ~3; } } else notes.push(`section ${['checksums', 'dex', 'dependencies', 'types'][kind] ?? kind}: ${size} bytes`); } if (!out.length) notes.push('no DEX included (the code is in the APK)'); return { type: 'vdex', entries: out, notes }; }
  for (let p = b.indexOf('dex\n', 0, 'latin1'); p >= 0; p = b.indexOf('dex\n', p + 4, 'latin1')) { if (p + 112 > b.length) break; if (p && L(b, p - 1, 5) === 'cdex\n') continue; const z = b.readUInt32LE(p + 32), h = b.readUInt32LE(p + 36); if (h === 0x70 && z >= 112 && p + z <= b.length) { add(p, z); p += z - 4; } }
  for (let p = b.indexOf('cdex', 0, 'latin1'); p >= 0; p = b.indexOf('cdex', p + 4, 'latin1')) { const z = p + 36 <= b.length ? b.readUInt32LE(p + 32) : 0; if (z >= 112 && p + z <= b.length) { add(p, z); p += z - 4; } }
  return { type: 'vdex', entries: out, notes };
}

// ---------- Firmware ----------
export function dfuse(b: Buffer): Archive {
  const out: Entry[] = [], notes: string[] = [], n = b[10]; let p = 11;
  for (let t = 0; t < n && p + 274 <= b.length; t++) { const alt = b[p + 6], nm = b.readUInt32LE(p + 7) ? zs(b, p + 11, 255) : '', size = b.readUInt32LE(p + 266), ne = b.readUInt32LE(p + 270); let q = p + 274; for (let i = 0; i < ne && q + 8 <= b.length; i++) { const ad = b.readUInt32LE(q), z = b.readUInt32LE(q + 4), o = q + 8; out.push(file(`target${alt}${nm ? '_' + nm.replace(/[^\w.-]/g, '_') : ''}/${ad.toString(16).padStart(8, '0')}.bin`, () => b.subarray(o, o + z), z)); q += 8 + z; } p += 274 + size; }
  if (b.length >= 16 && L(b, b.length - 8, 3) === 'UFD') notes.push(`USB ${b.readUInt16LE(b.length - 12).toString(16).padStart(4, '0')}:${b.readUInt16LE(b.length - 14).toString(16).padStart(4, '0')}`);
  return { type: 'dfuse', entries: out, notes };
}
export function intelFlash(b: Buffer): Archive {
  const at = b.readUInt32LE(16) === 0x0ff0a55a ? 16 : 0, fr = ((b.readUInt32LE(at + 4) >> 16) & 255) << 4, N = ['descriptor', 'bios', 'me', 'gbe', 'pdr', 'region5', 'region6', 'region7', 'ec', 'region9', '10gbe_a', '10gbe_b'], out: Entry[] = [];
  for (let i = 0; i < 12; i++) { const v = b.readUInt32LE(fr + i * 4), lo = (v & 0x7fff) << 12, hi = ((((v >> 16) & 0x7fff) << 12) | 0xfff) + 1; if (hi > lo && v !== 0xffffffff && lo < b.length && (v & 0x7fff) !== 0x7fff) out.push(file(`${N[i]}.bin`, () => b.subarray(lo, hi), Math.min(hi, b.length) - lo)); }
  return { type: 'ifd', entries: out, notes: [] };
}
export function pciRom(b: Buffer): Archive {
  const out: Entry[] = [];
  for (let p = 0, k = 0; p + 0x1c < b.length && b.readUInt16LE(p) === 0xaa55 && k < 32; k++) { const pc = p + b.readUInt16LE(p + 0x18), ok = L(b, pc, 4) === 'PCIR', n = (ok ? b.readUInt16LE(pc + 16) : b[p + 2]) * 512, ty = ok ? b[pc + 20] : 0, s = p; if (!n) break; out.push(file(`${k}_${['bios', 'openfirmware', 'parisc', 'efi'][ty] ?? ty}.rom`, () => b.subarray(s, s + n), Math.min(n, b.length - s))); if (ty === 3 && b.readUInt32LE(p + 4) === 0x0ef1) { const eo = p + b.readUInt16LE(p + 22), comp = b.readUInt16LE(p + 12); if (!comp) out.push(file(`${k}_image.efi`, () => b.subarray(eo, s + n), Math.max(0, s + n - eo))); } if (!ok || b[pc + 21] & 0x80) break; p += n; }
  return { type: 'optionrom', entries: out, notes: [] };
}
export function img3(b: Buffer): Archive {
  const out: Entry[] = [], notes = [`type ${[...L(b, 16, 4)].reverse().join('')}`]; let enc = false;
  for (let p = 20; p + 12 <= b.length;) { const t = [...L(b, p, 4)].reverse().join(''), n = b.readUInt32LE(p + 4), z = b.readUInt32LE(p + 8), o = p + 12; if (n < 12) break; if (t === 'KBAG') enc = true; out.push(file(`${t}${out.some((e) => e.path.startsWith(t)) ? '_' + out.length : ''}.bin`, () => b.subarray(o, o + z), z)); p += n; }
  if (enc) notes.push('KBAG tag: the DATA content is encrypted');
  return { type: 'img3', entries: out, notes };
}
export function amiCapsule(b: Buffer): Archive { const h = b.readUInt32LE(16), roff = b.length > 32 ? b.readUInt16LE(28) : 0, o = roff && roff < b.length ? roff : h; return { type: 'amicap', entries: [file('content.bin', () => b.subarray(o), b.length - o)], notes: ['AMI capsule'] }; }
export function gecko(b: Buffer): Archive { const N: Record<number, string> = { 0x03a617eb: 'header', 0xf50909f4: 'bootloader', 0xf40a0af4: 'application', 0xfd0303fd: 'program', 0xfd0505fd: 'program_lz4', 0xfd0707fd: 'program_lzma', 0xf60808f6: 'metadata', 0xf70a0af7: 'signature', 0xfa0606fa: 'encrypted', 0xfb0505fb: 'encryption_header', 0xf90707f9: 'certificate', 0xfc0404fc: 'end', 0x5ea617eb: 'se' }, out: Entry[] = []; for (let p = 0, k = 0; p + 8 <= b.length; k++) { const t = b.readUInt32LE(p), n = b.readUInt32LE(p + 4), o = p + 8; if (n > b.length) break; out.push(file(`${String(k).padStart(2, '0')}_${N[t] ?? t.toString(16)}.bin`, () => b.subarray(o, o + n), n)); if (t === 0xfd0303fd || t === 0xfd0505fd) { const ad = b.readUInt32LE(o); out[out.length - 1].path = `${String(k).padStart(2, '0')}_${N[t]}_${ad.toString(16).padStart(8, '0')}.bin`; const body = b.subarray(o + 4, o + n); out[out.length - 1].read = () => (t === 0xfd0505fd ? C.lz4Frame(body) : body); } p = o + n; if (t === 0xfc0404fc) break; } return { type: 'gbl', entries: out, notes: [] }; }

// ---------- ZOO ----------
export function zoo(b: Buffer): Archive {
  const out: Entry[] = [], notes = [zs(b, 0, 20)];
  for (let p = b.readUInt32LE(24), g = 0; p && p + 51 <= b.length && g < 100_000; g++) {
    if (b.readUInt32LE(p) !== 0xfdc4a7dc) break;
    const m = b[p + 5], next = b.readUInt32LE(p + 6), off = b.readUInt32LE(p + 10), crc = b.readUInt16LE(p + 18), size = b.readUInt32LE(p + 20), cs = b.readUInt32LE(p + 24), del = b[p + 30], sh = zs(b, p + 38, 13), vl = b[p + 4] === 2 ? b.readUInt16LE(p + 51) : 0;
    let nm = sh, dir = '';
    if (vl >= 2) { const nl = b[p + 56], dl = b[p + 57]; if (nl) nm = zs(b, p + 58, nl); if (dl) dir = zs(b, p + 58 + nl, dl); }
    if (!next) break;
    if (!del) out.push(file(dir ? `${dir.replace(/\\/g, '/')}/${nm}` : nm, () => { const d = b.subarray(off, off + cs), r = m === 0 ? d : m === 1 ? zooLzw(d, size) : (() => { throw new C.CodecError('ZOO: LZH method not supported'); })(); if (crc16(r) !== crc) throw new C.CodecError('ZOO: wrong checksum'); return r; }, size, { method: ['stored', 'LZW', 'LZH'][m] ?? String(m) }));
    p = next;
  }
  return { type: 'zoo', entries: out, notes };
}
/** ZOO LZW: 9- to 13-bit codes, 256 = reset, 257 = end. */
function zooLzw(d: Buffer, size: number): Buffer {
  void lzwCore;
  const out = Buffer.alloc(size), pre = new Uint16Array(8192), ch = new Uint8Array(8192), st = new Uint8Array(8192); let o = 0, bit = 0, w = 9, free = 258, old = -1, fc = 0;
  const code = () => { let v = 0; for (let i = 0; i < w; i++, bit++) { if (bit >> 3 >= d.length) return 257; v |= ((d[bit >> 3] >> (bit & 7)) & 1) << i; } return v; };
  for (;;) {
    let c = code();
    if (c === 257) break;
    if (c === 256) { w = 9; free = 258; c = code(); if (c === 257) break; old = fc = c; if (o < size) out[o++] = c; continue; }
    const inc = c; let n = 0;
    if (c >= free) { if (old < 0) throw new C.CodecError('ZOO: invalid code'); st[n++] = fc; c = old; }
    while (c >= 258) { if (n >= 8191) throw new C.CodecError('ZOO: invalid code'); st[n++] = ch[c]; c = pre[c]; }
    fc = c; st[n++] = c;
    while (n && o < size) out[o++] = st[--n];
    if (old >= 0 && free < 8192) { pre[free] = old; ch[free] = fc; free++; if (free >= 1 << w && w < 13) w++; }
    old = inc;
  }
  return out.subarray(0, o);
}

// ---------- Games ----------
export function wwise(b: Buffer): Archive { const out: Entry[] = []; let didx: Buffer | null = null, data = -1; for (let p = 0; p + 8 <= b.length;) { const t = L(b, p, 4), n = b.readUInt32LE(p + 4); if (t === 'DIDX') didx = b.subarray(p + 8, p + 8 + n); else if (t === 'DATA') data = p + 8; else if (t === 'AKPK') break; p += 8 + n; } if (didx && data >= 0) for (let i = 0; i + 12 <= didx.length; i += 12) { const id = didx.readUInt32LE(i), o = data + didx.readUInt32LE(i + 4), n = didx.readUInt32LE(i + 8); out.push(file(`${id}.wem`, () => b.subarray(o, o + n), n)); } return { type: 'bnk', entries: out, notes: [] }; }
export function fmod(b: Buffer): Archive {
  if (L(b, 0, 4) !== 'FSB5') throw new C.CodecError('FSB: only version 5 is supported');
  const n = b.readUInt32LE(8), hs = b.readUInt32LE(12), ns = b.readUInt32LE(16), ds = b.readUInt32LE(20), codec = b.readUInt32LE(24), h0 = b.readUInt32LE(4) === 0 ? 64 : 60, base = h0 + hs + ns, names = h0 + hs, offs: { off: number; rate: number; ch: number; samples: number }[] = [], R = [4000, 8000, 11000, 11025, 16000, 22050, 24000, 32000, 44100, 48000, 96000];
  let p = h0;
  for (let i = 0; i < n && p + 8 <= h0 + hs; i++) { const v = b.readBigUInt64LE(p); p += 8; let more = Number(v & 1n); offs.push({ off: Number((v >> 7n) & 0x7ffffffn) * 32, rate: R[Number((v >> 1n) & 15n)] ?? 0, ch: [1, 2, 6, 8][Number((v >> 5n) & 3n)], samples: Number(v >> 34n) }); while (more) { const x = b.readUInt32LE(p); p += 4 + ((x >>> 1) & 0xffffff); more = x & 1; } }
  return { type: 'fsb', entries: offs.map((s, i) => { const end = i + 1 < offs.length ? offs[i + 1].off : ds, nm = ns ? zs(b, names + b.readUInt32LE(names + i * 4), 256) : ''; return file(`${nm || 'sound' + i}.${(FSB_CODEC[codec] ?? 'bin').toLowerCase().replace(/\W+/g, '')}`, () => b.subarray(base + s.off, base + end), end - s.off, { method: `${FSB_CODEC[codec] ?? codec} ${s.rate} Hz ${plural(s.ch, 'channel')}` }); }), notes: ['raw codec data, without a container'] };
}
export function bethesda(b: Buffer): Archive {
  const out: Entry[] = [];
  if (L(b, 0, 4) === 'BTDX') {
    const ver = b.readUInt32LE(4), kind = L(b, 8, 4), n = b.readUInt32LE(12), no = n64(b, 16), names: string[] = []; let q = no;
    for (let i = 0; i < n; i++) { const l = b.readUInt16LE(q); names.push(L(b, q + 2, l)); q += 2 + l; }
    let p = ver >= 2 ? (ver === 3 ? 36 : 32) : 24;
    const un = (o: number, c: number, u: number) => (c ? (b[o] === 0x78 ? C.inflate(b.subarray(o, o + c)) : C.lz4Block(b.subarray(o, o + c), u)) : b.subarray(o, o + u));
    for (let i = 0; i < n; i++) {
      const nm = names[i].replace(/\\/g, '/');
      if (kind === 'GNRL') { const o = n64(b, p + 16), c = b.readUInt32LE(p + 24), u = b.readUInt32LE(p + 28); out.push(file(nm, () => un(o, c, u), u)); p += 36; }
      else { const nc = b[p + 13], hd = p, w = b.readUInt16LE(p + 18), h = b.readUInt16LE(p + 16), mips = b[p + 20], fmt = b[p + 21], ch: [number, number, number][] = []; p += 24; for (let k = 0; k < nc; k++) { ch.push([n64(b, p), b.readUInt32LE(p + 8), b.readUInt32LE(p + 12)]); p += 24; } void hd; const tot = ch.reduce((s, x) => s + x[2], 0); out.push(file(nm, () => { const H = Buffer.alloc(148); H.write('DDS ', 0, 'latin1'); H.writeUInt32LE(124, 4); H.writeUInt32LE(0x2100f, 8); H.writeUInt32LE(h, 12); H.writeUInt32LE(w, 16); H.writeUInt32LE(mips, 28); H.writeUInt32LE(32, 76); H.writeUInt32LE(4, 80); H.write('DX10', 84, 'latin1'); H.writeUInt32LE(0x401008, 108); H.writeUInt32LE(fmt, 128); H.writeUInt32LE(3, 132); H.writeUInt32LE(1, 140); return Buffer.concat([H, ...ch.map((x) => un(x[0], x[1], x[2]))]); }, tot + 148)); }
    }
    return { type: 'bsa', entries: out, notes: [`BA2 v${ver} ${kind}`] };
  }
  if (b.readUInt32LE(0) === 0x100) { const ho = b.readUInt32LE(4), n = b.readUInt32LE(8), fr = 12, no = fr + n * 8, nm = no + n * 4, data = 12 + ho + n * 8; for (let i = 0; i < n; i++) { const sz = b.readUInt32LE(fr + i * 8), o = data + b.readUInt32LE(fr + i * 8 + 4), name = zs(b, nm + b.readUInt32LE(no + i * 4), 512).replace(/\\/g, '/'); out.push(file(name, () => b.subarray(o, o + sz), sz)); } return { type: 'bsa', entries: out, notes: ['Morrowind'] }; }
  const ver = b.readUInt32LE(4), fl = b.readUInt32LE(12), nd = b.readUInt32LE(16), nf = b.readUInt32LE(20), fnl = b.readUInt32LE(28), rs = ver === 105 ? 24 : 16, fold: { n: number; off: number }[] = [];
  for (let i = 0, p = 36; i < nd; i++, p += rs) fold.push({ n: b.readUInt32LE(p + 8), off: ver === 105 ? b.readUInt32LE(p + 16) : b.readUInt32LE(p + 12) });
  const recs: { dir: string; size: number; off: number }[] = []; let p = 36 + nd * rs;
  for (const f of fold) { let dir = ''; if (fl & 1) { const l = b[p]; dir = zs(b, p + 1, l); p += 1 + l; } for (let k = 0; k < f.n; k++) { recs.push({ dir, size: b.readUInt32LE(p + 8), off: b.readUInt32LE(p + 12) }); p += 16; } }
  const names = fl & 2 ? L(b, p, fnl).split('\0') : [];
  recs.forEach((r, i) => { const z = r.size & 0x3fffffff, comp = !!(fl & 4) !== !!(r.size & 0x40000000), nm = `${r.dir ? r.dir.replace(/\\/g, '/') + '/' : ''}${names[i] || 'file' + i}`; out.push(file(nm, () => { let o = r.off, n = z; if (fl & 0x100 && ver >= 104) { const l = b[o] + 1; o += l; n -= l; } if (!comp) return b.subarray(o, o + n); const u = b.readUInt32LE(o), d = b.subarray(o + 4, o + n); return ver === 105 ? C.lz4Frame(d) : C.inflate(d).subarray(0, u); }, z)); });
  void nf;
  return { type: 'bsa', entries: out, notes: [`version ${ver}`] };
}
/** 3DS: NCSD partitions, NCCH sections, unencrypted ExeFS and RomFS. */
export function n3ds(b: Buffer): Archive {
  const out: Entry[] = [], notes: string[] = [];
  const nc = (at: number, pre: string) => {
    const o = at + 0x100; if (L(b, o, 4) !== 'NCCH') return;
    const mu = 512 * 2 ** b[o + 0x8e], clear = !!(b[o + 0x8f] & 4), sec = (q: number) => [at + b.readUInt32LE(o + q) * mu, b.readUInt32LE(o + q + 4) * mu] as const;
    if (!clear) notes.push(`${pre || 'NCCH'}: encrypted content`);
    const [lo, ln] = sec(0x90), [eo, en] = sec(0xa0), [ro, rn] = sec(0xb0);
    if (ln) out.push(file(`${pre}plain.txt`, () => b.subarray(lo, lo + ln), ln));
    if (en && clear) for (let i = 0; i < 10; i++) { const h = eo + i * 16, nm = zs(b, h, 8), z = b.readUInt32LE(h + 12), d = eo + 0x200 + b.readUInt32LE(h + 8); if (nm && z) out.push(file(`${pre}exefs/${nm}`, () => b.subarray(d, d + z), z)); } else if (en) out.push(file(`${pre}exefs.bin`, () => b.subarray(eo, eo + en), en, { encrypted: true }));
    if (rn && clear && L(b, ro, 4) === 'IVFC') {
      const wg = new WalkGaps(40), seen = new Set<number>(), l3 = ro + 0x1000, dirT = l3 + b.readUInt32LE(l3 + 12), fT = l3 + b.readUInt32LE(l3 + 28), fd = l3 + b.readUInt32LE(l3 + 36), w = (d: number, path: string, depth: number): void => {
        if (!wg.enter(depth) || wg.again(seen, d)) return;
        const q = dirT + d; let c = b.readUInt32LE(q + 8), f = b.readUInt32LE(q + 12);
        for (let g = 0; f !== 0xffffffff && g < 100_000; g++) { const r = fT + f, o2 = n64(b, r + 8), z = n64(b, r + 16), nl = b.readUInt32LE(r + 28), nm = b.toString('utf16le', r + 32, r + 32 + nl); out.push(file(`${path}${nm}`, () => b.subarray(fd + o2, fd + o2 + z), z)); f = b.readUInt32LE(r + 4); }
        for (let g = 0; c !== 0xffffffff && g < 100_000; g++) { const r = dirT + c, nl = b.readUInt32LE(r + 20), nm = b.toString('utf16le', r + 24, r + 24 + nl); w(c, `${path}${nm}/`, depth + 1); c = b.readUInt32LE(r + 4); }
      };
      w(0, `${pre}romfs/`, 0);
      notes.push(...wg.notes().map((n) => `${pre}romfs: ${n}`));
    } else if (rn) out.push(file(`${pre}romfs.bin`, () => b.subarray(ro, ro + rn), rn, { encrypted: !clear || undefined }));
  };
  if (L(b, 0x100, 4) === 'NCSD') { for (let i = 0; i < 8; i++) { const o = b.readUInt32LE(0x120 + i * 8) * 512, z = b.readUInt32LE(0x124 + i * 8) * 512; if (z && o < b.length) nc(o, `partition${i}/`); } } else nc(0, '');
  return { type: 'n3ds', entries: out, notes };
}

// ---------- Documents, fonts, icons ----------
const safe = (s: string) => s.replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').slice(0, 160);
export function rtfArchive(b: Buffer): Archive { const r = rtf(b); return { type: 'rtf', entries: r.objects.map((o) => file(safe(o.name), () => o.data, o.data.length, { method: o.cls })), notes: r.info.concerns }; }
export function woffArchive(b: Buffer): Archive { const s = b.readUInt32BE(4) === 0x4f54544f ? 'otf' : 'ttf'; return { type: 'woff', entries: [file(`font.${s}`, () => woffToSfnt(b), b.readUInt32BE(16))], notes: [] }; }
/** Icons: each image becomes a standalone file (.ico or .png). */
export function iconArchive(b: Buffer, type: string): Archive {
  const l = type === 'icns' ? icnsEntries(b) : icoEntries(b);
  return { type, entries: l.map((e, i) => { const raw = b.subarray(e.off, e.off + e.size); if (type === 'icns' || e.name.endsWith('.png')) return file(e.name, () => raw, e.size, { method: e.info }); const nm = e.name.replace(/\.\w+$/, type === 'cur' ? '.cur' : '.ico'); return file(nm, () => { const h = Buffer.alloc(22); b.copy(h, 0, 0, 4); h.writeUInt16LE(1, 4); b.copy(h, 6, 6 + i * 16, 18 + i * 16); h.writeUInt32LE(22, 18); return Buffer.concat([h, raw]); }, e.size + 22, { method: e.info }); }), notes: [] };
}
export function palmArchive(b: Buffer): Archive { const p = palmRecords(b); return { type: 'mobi', entries: p.recs.map((r, i) => { const m = r.readUInt32BE(0), ext = m >>> 16 === 0xffd8 ? 'jpg' : m === 0x89504e47 ? 'png' : m === 0x47494638 ? 'gif' : 'bin'; return file(`${String(i).padStart(5, '0')}.${ext}`, () => r, r.length); }), notes: [p.name] }; }
export function ttcArchive(b: Buffer): Archive { const n = b.readUInt32BE(8); return { type: 'ttc', entries: Array.from({ length: Math.min(n, 256) }, (_, k) => { const at = b.readUInt32BE(12 + k * 4), nt = b.readUInt16BE(at + 4); return file(`font${k + 1}.${L(b, at, 4) === 'OTTO' ? 'otf' : 'ttf'}`, () => { const head = Buffer.from(b.subarray(at, at + 12 + nt * 16)), parts = [head]; let off = head.length; for (let i = 0; i < nt; i++) { const o = at + 12 + i * 16, d = b.subarray(b.readUInt32BE(o + 8), b.readUInt32BE(o + 8) + b.readUInt32BE(o + 12)), pd = Buffer.alloc((d.length + 3) & ~3); d.copy(pd); head.writeUInt32BE(off, 12 + i * 16 + 8); parts.push(pd); off += pd.length; } return Buffer.concat(parts); }, 0); }), notes: [] }; }
/** Hashes of the AEA chunks (Apple encrypted archive): header only. */
export function aeaInfo(b: Buffer): any { const P = ['HKDF + HMAC', 'symmetric AES-CTR + HMAC', 'signed symmetric', 'asymmetric', 'signed asymmetric', 'password'], auth = b.readUInt32LE(8), meta: Record<string, string> = {}; for (let p = 12; p + 4 <= 12 + auth && p + 4 <= b.length;) { const n = b.readUInt32LE(p); if (n < 5) break; const s = b.subarray(p + 4, p + n), z = s.indexOf(0); meta[s.toString('utf8', 0, z)] = cutText(s.toString('utf8', z + 1), 400); p += n; } return { format: 'Apple encrypted archive (AEA)', profile: P[b.readUIntLE(4, 3)] ?? b.readUIntLE(4, 3), authenticated_data: meta, sha256: createHash('sha256').update(b).digest('hex') }; }
