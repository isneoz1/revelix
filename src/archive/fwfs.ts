// Firmware file systems: YAFFS 1 and 2, UBIFS, Minix, UFS, LVM2, btrfs streams, uzip, partclone, MiniFS.
import * as C from './codecs.ts';
import { lzo1x } from './fs.ts';
import type { Archive, Entry } from './archive.ts';
import { plural } from '../util/cut.ts';
import { WalkGaps } from './walk.ts';
import { matchAt } from '../util/scan.ts';

/**
 * LVM2 metadata tokens, as [...text.matchAll(/"((?:[^"\\]|\\.)*)"|([A-Za-z0-9_.+-]+)|([{}=[\],])/g)] gives them, in
 * linear time: a quote that finds no closing one fails where its scan stopped, and so do the quotes before that point
 * (each is the second character of an escape there, so its own scan follows the same path).
 */
export function lvmTokens(text: string): RegExpMatchArray[] {
  const BODY = /(?:[^"\\]|\\.)*/y, WORD = /[A-Za-z0-9_.+-]+/y, out: RegExpMatchArray[] = [];
  let dead = -1;
  for (let p = 0; p < text.length; ) {
    if (text[p] === '"' && p >= dead) {
      BODY.lastIndex = p + 1;
      const b = BODY.exec(text)![0], e = p + 1 + b.length;
      if (text[e] === '"') { out.push(matchAt(text, p, text.slice(p, e + 1), b, undefined, undefined)); p = e + 1; continue; }
      dead = e;
    }
    WORD.lastIndex = p;
    const w = WORD.exec(text);
    if (w) { out.push(matchAt(text, p, w[0], undefined, w[0], undefined)); p += w[0].length; continue; }
    if ('{}=[],'.includes(text[p])) out.push(matchAt(text, p, text[p], undefined, undefined, text[p]));
    p++;
  }
  return out;
}

const none = () => Buffer.alloc(0), LIM = 2 ** 31 - 4096;
/** Little- or big-endian integers. */
class Rd { readonly b: Buffer; readonly le: boolean; constructor(b: Buffer, le: boolean) { this.b = b; this.le = le; } u16(o: number) { return this.le ? this.b.readUInt16LE(o) : this.b.readUInt16BE(o); } u32(o: number) { return this.le ? this.b.readUInt32LE(o) : this.b.readUInt32BE(o); } i32(o: number) { return this.u32(o) | 0; } n64(o: number) { return Number(this.le ? this.b.readBigUInt64LE(o) : this.b.readBigUInt64BE(o)); } }
const zstr = (b: Buffer, o: number, n: number) => { const e = b.indexOf(0, o); return b.toString('utf8', o, e < 0 || e > o + n ? o + n : e); };

// ---------- YAFFS ----------
interface YGeo { le: boolean; page: number; spare: number; tag: number; v1: boolean; score: number }
interface YTag { id: number; chunk: number; n: number; seq: number; header: boolean; deleted: boolean }
function yTag(b: Buffer, o: number, g: YGeo): YTag {
  const r = new Rd(b, g.le);
  if (g.v1) {
    // 8 bytes of tags scattered in the spare area
    const t = Buffer.from([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 6], b[o + 7], b[o + 11], b[o + 12]]);
    if (g.le) { const a = t.readUInt32LE(0), c = t.readUInt32LE(4); return { chunk: a & 0xfffff, n: a >>> 22, id: c & 0x3ffff, seq: (a >>> 20) & 3, header: (a & 0xfffff) === 0, deleted: b[o + 4] === 0 }; }
    const a = t.readUInt32BE(0), c = t.readUInt32BE(4);
    return { chunk: a >>> 12, n: a & 0x3ff, id: c >>> 14, seq: (a >>> 10) & 3, header: a >>> 12 === 0, deleted: b[o + 4] === 0 };
  }
  const p = o + g.tag, chunk = r.u32(p + 8), id = r.u32(p + 4), header = chunk === 0 || !!(chunk & 0x80000000);
  // 16-byte spare with a marker: the byte count is truncated
  const n = p + 16 <= o + g.spare && p + 16 <= b.length ? r.u32(p + 12) : g.le ? r.u16(p + 12) : r.u16(p + 12);
  return { seq: r.u32(p), id: header && chunk & 0x80000000 ? id & 0x0fffffff : id, chunk, n, header, deleted: false };
}
/** Plausible object header at the start of a page. */
const yHeader = (b: Buffer, o: number, le: boolean): boolean => {
  if (o + 512 > b.length) return false;
  const r = new Rd(b, le), t = r.u32(o);
  if (t < 1 || t > 5 || b[o + 8] !== 0xff || b[o + 9] !== 0xff || r.u32(o + 4) >= 1 << 24) return false;
  for (let i = 0; i < 255; i++) { const c = b[o + 10 + i]; if (!c) return true; if (c < 32 || c === 47 || c === 127) return false; }
  return false;
};
function yGeometry(b: Buffer): YGeo | null {
  let best: YGeo | null = null;
  for (const le of [true, false]) {
    if (!yHeader(b, 0, le)) continue;
    const cand: YGeo[] = [{ le, page: 512, spare: 16, tag: 0, v1: true, score: 0 }];
    for (const page of [2048, 4096, 8192, 16384, 1024, 512, 2032]) for (const spare of [64, 128, 16, 32, 256, 512, 218, 224, 448]) for (const tag of [0, 2, 1, 4, 8]) if (tag + 14 <= spare) cand.push({ le, page, spare, tag, v1: false, score: 0 });
    for (const g of cand) {
      const st = g.page + g.spare, n = Math.min(400, Math.floor(b.length / st));
      let ok = 0, bad = 0, heads = 0;
      for (let i = 0; i < n; i++) {
        const o = i * st;
        // Blank page
        if (b[o] === 0xff && b[o + 1] === 0xff && b[o + g.page] === 0xff && b[o + g.page + g.tag] === 0xff && b[o + g.page + g.tag + 4] === 0xff) continue;
        const t = yTag(b, o + g.page, g);
        if (!g.v1 && (t.seq < 0x1000 || t.seq > 0xefffff00)) { bad++; continue; }
        if (t.header) { if (yHeader(b, o, le) && t.id > 0 && t.id < 1 << 24) { ok += 2; heads++; } else bad += 2; }
        else if (t.id > 0 && t.id < 1 << 22 && t.chunk < 1 << 21 && t.n > 0 && t.n <= g.page) ok++;
        else bad++;
      }
      g.score = heads ? ok - bad * 3 : -1;
      if (g.score > 0 && (!best || g.score > best.score)) best = g;
    }
  }
  return best;
}
export const isYaffs = (b: Buffer): boolean => b.length >= 528 && (yHeader(b, 0, true) || yHeader(b, 0, false)) && !!yGeometry(b);
export function yaffs(b: Buffer): Archive {
  const g = yGeometry(b);
  if (!g) throw new C.CodecError('YAFFS: unknown geometry');
  interface Obj { id: number; type: number; parent: number; name: string; size: number; alias: string; equiv: number; mode: number; mtime: number; seq: number }
  const st = g.page + g.spare, objs = new Map<number, Obj>(), data = new Map<number, Map<number, { at: number; n: number; seq: number }>>(), r = new Rd(b, g.le);
  for (let o = 0; o + st <= b.length; o += st) {
    const t = yTag(b, o + g.page, g);
    if (t.deleted || (!g.v1 && (t.seq < 0x1000 || t.seq > 0xefffff00))) continue;
    if (t.header) {
      if (!yHeader(b, o, g.le)) continue;
      const lo = r.u32(o + 292), hi = g.v1 ? 0xffffffff : r.u32(o + 496), x: Obj = { id: t.id, type: r.u32(o), parent: r.u32(o + 4), name: zstr(b, o + 10, 255), mode: r.u32(o + 268), mtime: r.u32(o + 284), size: lo === 0xffffffff ? 0 : hi !== 0xffffffff && hi < 0x10000 ? hi * 2 ** 32 + lo : lo, equiv: r.i32(o + 296), alias: zstr(b, o + 300, 159), seq: t.seq }, old = objs.get(t.id);
      if (!old || g.v1 || x.seq >= old.seq) objs.set(t.id, x);
    } else if (t.id) { const m = data.get(t.id) ?? new Map(), old = m.get(t.chunk); if (!old || g.v1 || t.seq >= old.seq) m.set(t.chunk, { at: o, n: t.n, seq: t.seq }); data.set(t.id, m); }
  }
  const path = (x: Obj): string | null => { const p = [x.name]; let c = objs.get(x.parent); for (let k = 0; c && c.id !== 1 && c.parent !== c.id && k < 100; k++) { p.unshift(c.name); c = objs.get(c.parent); } return x.parent === 3 || x.parent === 4 ? null : p.filter(Boolean).join('/'); };
  const read = (id: number, size: number): Buffer => { if (size > LIM) throw new C.CodecError('file too large'); const out = Buffer.alloc(size); for (const [k, c] of data.get(id) ?? []) { const at = (k - 1) * g.page; if (at >= 0 && at < size) b.copy(out, at, c.at, c.at + Math.min(c.n, g.page, size - at)); } return out; };
  const entries: Entry[] = [];
  for (const x of objs.values()) {
    if (x.id === 1 || (!x.name && x.type === 3)) continue;
    const q = path(x);
    if (!q) continue;
    if (x.type === 3) entries.push({ path: q, size: 0, dir: true, mode: x.mode, mtime: x.mtime, read: none });
    else if (x.type === 2) entries.push({ path: q, size: 0, link: x.alias, mode: x.mode, read: none });
    else if (x.type === 4) { const t = objs.get(x.equiv); entries.push({ path: q, size: t?.size ?? 0, method: 'hard link', read: () => (t ? read(t.id, t.size) : none()) }); }
    else if (x.type === 1) entries.push({ path: q, size: x.size, mode: x.mode, mtime: x.mtime, read: () => read(x.id, x.size) });
  }
  return { type: 'yaffs', entries, notes: [`YAFFS${g.v1 ? 1 : 2} ${g.le ? 'little' : 'big'}-endian, ${g.page}+${plural(g.spare, 'page')}`] };
}
// ---------- UBIFS ----------
export function ubifs(b: Buffer): Archive {
  interface Ino { size: number; mode: number; mtime: number; seq: bigint; data: Buffer; nlink: number; links: number }
  const ino = new Map<number, Ino>(), dent = new Map<string, { parent: number; inum: number; type: number; name: string; seq: bigint }>(), data = new Map<number, Map<number, { at: number; len: number; size: number; comp: number; seq: bigint }>>(), trunc = new Map<number, { seq: bigint; size: number }[]>();
  for (let p = 0; p + 24 <= b.length;) {
    if (b.readUInt32LE(p) !== 0x06101831) { p += 8; continue; }
    const seq = b.readBigUInt64LE(p + 8), len = b.readUInt32LE(p + 16), type = b[p + 20];
    if (len < 24 || p + len > b.length) { p += 8; continue; }
    if (type === 0 && len >= 160) { const id = b.readUInt32LE(p + 24), o = ino.get(id), dl = b.readUInt32LE(p + 112); if (!o || o.seq < seq) ino.set(id, { size: Number(b.readBigUInt64LE(p + 48)), mtime: Number(b.readBigUInt64LE(p + 72)), nlink: b.readUInt32LE(p + 92), mode: b.readUInt32LE(p + 104), data: b.subarray(p + 160, p + 160 + dl), seq, links: 0 }); }
    else if (type === 1 && len >= 48) { const id = b.readUInt32LE(p + 24), blk = b.readUInt32LE(p + 28) & 0x1fffffff, m = data.get(id) ?? new Map(), o = m.get(blk); if (!o || o.seq < seq) m.set(blk, { at: p + 48, len: len - 48, size: b.readUInt32LE(p + 40), comp: b.readUInt16LE(p + 44), seq }); data.set(id, m); }
    else if (type === 2 && len >= 56) { const parent = b.readUInt32LE(p + 24), inum = Number(b.readBigUInt64LE(p + 40)), nl = b.readUInt16LE(p + 50), name = b.toString('utf8', p + 56, p + 56 + nl), k = `${parent}/${name}`, o = dent.get(k); if (!o || o.seq < seq) dent.set(k, { parent, inum, type: b[p + 49], name, seq }); }
    else if (type === 4 && len >= 56) { const id = b.readUInt32LE(p + 24), l = trunc.get(id) ?? []; l.push({ seq, size: Number(b.readBigUInt64LE(p + 48)) }); trunc.set(id, l); }
    p += (len + 7) & ~7;
  }
  if (!ino.size) throw new C.CodecError('UBIFS: no node');
  const kids = new Map<number, { inum: number; type: number; name: string }[]>();
  for (const d of dent.values()) if (d.inum) kids.set(d.parent, [...(kids.get(d.parent) ?? []), d]);
  const read = (id: number): Buffer => {
    const i = ino.get(id);
    if (!i) throw new C.CodecError('UBIFS: node missing');
    if (i.size > LIM) throw new C.CodecError('file too large');
    const out = Buffer.alloc(i.size), cut = trunc.get(id) ?? [];
    for (const [k, d] of data.get(id) ?? []) {
      const at = k * 4096;
      if (at >= i.size || cut.some((t) => t.seq > d.seq && at >= t.size)) continue;
      const raw = b.subarray(d.at, d.at + d.len);
      let x: Buffer;
      switch (d.comp) { case 0: x = raw; break; case 1: x = lzo1x(raw, d.size); break; case 2: x = C.inflateTolerant(raw, 'raw'); break; case 3: x = C.zstd(raw); break; default: throw new C.CodecError(`UBIFS: compression ${d.comp}`); }
      x.copy(out, at, 0, Math.min(d.size, i.size - at));
    }
    return out;
  };
  const entries: Entry[] = [], seen = new Set<number>();
  const wg = new WalkGaps(60);
  let missing = 0;
  const walk = (id: number, path: string, dep: number): void => {
    if (!wg.enter(dep) || wg.again(seen, id)) return;
    for (const d of kids.get(id) ?? []) {
      const q = path ? `${path}/${d.name}` : d.name, i = ino.get(d.inum);
      if (!i) { missing++; continue; }
      const t = i.mode & 0xf000;
      if (t === 0x4000) { entries.push({ path: q, size: 0, dir: true, mode: i.mode, mtime: i.mtime, read: none }); walk(d.inum, q, dep + 1); }
      else if (t === 0xa000) entries.push({ path: q, size: 0, link: i.data.toString('utf8'), mode: i.mode, read: none });
      else if (t === 0x8000) entries.push({ path: q, size: i.size, mode: i.mode, mtime: i.mtime, read: () => read(d.inum) });
      else wg.other++;
    }
  };
  walk(1, '', 0);
  return { type: 'ubifs', entries, notes: [`${plural(ino.size, 'node')}`, ...wg.notes(), ...(missing ? [`${plural(missing, 'directory entry', 'directory entries')} whose inode node is missing (damaged image): not listed`] : [])] };
}
// ---------- Minix ----------
const MINIX: Record<number, [number, number]> = { 0x137f: [1, 14], 0x138f: [1, 30], 0x2468: [2, 14], 0x2478: [2, 30] };
export function minixVersion(b: Buffer): { v: number; nl: number; le: boolean } | null {
  if (b.length < 2048) return null;
  for (const le of [true, false]) { const r = new Rd(b, le), m = MINIX[r.u16(1040)]; if (m && r.u16(1024) > 0 && r.u16(1028) > 0 && r.u16(1028) < 1024 && r.u16(1032) > 2 && r.u16(1034) < 8 && r.u16(1042) < 8) return { v: m[0], nl: m[1], le }; if (r.u16(1048) === 0x4d5a && r.u32(1024) > 0 && r.u16(1052) >= 1024 && r.u16(1052) <= 65536 / 2) return { v: 3, nl: 60, le }; }
  return null;
}
export function minix(b: Buffer): Archive {
  const g = minixVersion(b);
  if (!g) throw new C.CodecError('Minix: signature');
  const r = new Rd(b, g.le), im = r.u16(g.v === 3 ? 1030 : 1028), zm = r.u16(g.v === 3 ? 1032 : 1030), bs = g.v === 3 ? r.u16(1052) : 1024, zs = bs << r.u16(g.v === 3 ? 1036 : 1034), tab = (2 + im + zm) * bs, isz = g.v === 1 ? 32 : 64, ps = g.v === 1 ? 2 : 4, per = zs / ps, nd = 7;
  interface I { mode: number; size: number; mtime: number; z: number[] }
  const inode = (n: number): I => { const o = tab + (n - 1) * isz; return g.v === 1 ? { mode: r.u16(o), size: r.u32(o + 4), mtime: r.u32(o + 8), z: Array.from({ length: 9 }, (_, i) => r.u16(o + 14 + i * 2)) } : { mode: r.u16(o), size: r.u32(o + 8), mtime: r.u32(o + 16), z: Array.from({ length: 10 }, (_, i) => r.u32(o + 24 + i * 4)) }; };
  const read = (i: I): Buffer => {
    if (i.size > LIM) throw new C.CodecError('file too large');
    const out = Buffer.alloc(i.size);
    let at = 0;
    const put = (z: number) => { if (at < i.size && z) b.copy(out, at, z * zs, Math.min(b.length, z * zs + Math.min(zs, i.size - at))); at += zs; };
    const ind = (z: number, lv: number): void => { if (at >= i.size) return; if (!z) { at += zs * per ** lv; return; } for (let k = 0; k < per && at < i.size; k++) { const v = ps === 2 ? r.u16(z * zs + k * 2) : r.u32(z * zs + k * 4); if (lv === 1) put(v); else ind(v, lv - 1); } };
    for (let k = 0; k < nd && at < i.size; k++) put(i.z[k]);
    for (let k = nd; k < i.z.length && at < i.size; k++) ind(i.z[k], k - nd + 1);
    return out;
  };
  const entries: Entry[] = [], seen = new Set<number>(), wg = new WalkGaps(60), es = (g.v === 3 ? 4 : 2) + g.nl;
  const walk = (n: number, path: string, d: number): void => {
    if (!wg.enter(d) || wg.again(seen, n)) return;
    const x = read(inode(n)), xr = new Rd(x, g.le);
    for (let p = 0; p + es <= x.length; p += es) {
      const id = g.v === 3 ? xr.u32(p) : xr.u16(p), nm = zstr(x, p + (g.v === 3 ? 4 : 2), g.nl);
      if (!id || !nm || nm === '.' || nm === '..') continue;
      const i = inode(id), q = path ? `${path}/${nm}` : nm, t = i.mode & 0xf000;
      if (t === 0x4000) { entries.push({ path: q, size: 0, dir: true, mode: i.mode, mtime: i.mtime, read: none }); walk(id, q, d + 1); }
      else if (t === 0xa000) entries.push({ path: q, size: 0, link: read(i).toString('utf8'), mode: i.mode, read: none });
      else if (t === 0x8000) entries.push({ path: q, size: i.size, mode: i.mode, mtime: i.mtime, read: () => read(i) });
      else wg.other++;
    }
  };
  walk(1, '', 0);
  return { type: 'minix', entries, notes: [`Minix ${g.v}${g.le ? '' : ' big-endian'}, ${zs}-byte zones`, ...wg.notes()] };
}
// ---------- UFS ----------
export function ufsAt(b: Buffer): { at: number; le: boolean; v: number } | null { for (const at of [8192, 65536, 0, 262144]) { if (at + 1376 > b.length) continue; for (const le of [true, false]) { const m = new Rd(b, le).u32(at + 1372); if (m === 0x011954 || m === 0x19540119) return { at, le, v: m === 0x011954 ? 1 : 2 }; } } return null; }
export function ufs(b: Buffer): Archive {
  const s = ufsAt(b);
  if (!s) throw new C.CodecError('UFS: signature');
  const r = new Rd(b, s.le), o = s.at, iblk = r.u32(o + 16), cgo = r.u32(o + 24), cgm = r.u32(o + 28), bs = r.u32(o + 48), fs = r.u32(o + 52), ipg = r.u32(o + 184), fpg = r.u32(o + 188), frag = bs / fs, isz = s.v === 1 ? 128 : 256, inopb = bs / isz, ps = s.v === 1 ? 4 : 8, per = bs / ps;
  if (!ipg || !fpg || bs < 512 || bs > 1 << 17 || fs > bs) throw new C.CodecError('UFS: superblock');
  interface I { mode: number; size: number; mtime: number; at: number }
  const inode = (n: number): I => { const c = Math.floor(n / ipg), base = fpg * c + (s.v === 1 ? cgo * (c & ~cgm) : 0), at = (base + iblk + Math.floor((n % ipg) / inopb) * frag) * fs + ((n % ipg) % inopb) * isz; return { mode: r.u16(at), size: s.v === 1 ? r.n64(at + 8) : r.n64(at + 16), mtime: s.v === 1 ? r.u32(at + 24) : r.n64(at + 40), at }; };
  const ptr = (p: number) => (s.v === 1 ? r.u32(p) : r.n64(p));
  const read = (i: I): Buffer => {
    if (i.size > LIM) throw new C.CodecError('file too large');
    const db = i.at + (s.v === 1 ? 40 : 112), out = Buffer.alloc(i.size);
    if ((i.mode & 0xf000) === 0xa000 && i.size < (s.v === 1 ? 60 : 120)) return b.subarray(db, db + i.size);
    let at = 0;
    const put = (f: number) => { if (at < i.size && f) b.copy(out, at, f * fs, Math.min(b.length, f * fs + Math.min(bs, i.size - at))); at += bs; };
    const ind = (f: number, lv: number): void => { if (at >= i.size) return; if (!f) { at += bs * per ** lv; return; } for (let k = 0; k < per && at < i.size; k++) { const v = ptr(f * fs + k * ps); if (lv === 1) put(v); else ind(v, lv - 1); } };
    for (let k = 0; k < 12 && at < i.size; k++) put(ptr(db + k * ps));
    for (let k = 0; k < 3 && at < i.size; k++) ind(ptr(db + (12 + k) * ps), k + 1);
    return out;
  };
  const entries: Entry[] = [], seen = new Set<number>(), wg = new WalkGaps(60);
  const walk = (n: number, path: string, d: number): void => {
    if (!wg.enter(d) || wg.again(seen, n)) return;
    const x = read(inode(n)), xr = new Rd(x, s.le);
    for (let p = 0; p + 8 <= x.length;) {
      const id = xr.u32(p), rl = xr.u16(p + 4);
      if (rl < 8) break;
      // 4.4BSD: type and length on one byte; Solaris: length on two
      const nl = x[p + 6] <= 14 && x[p + 7] && p + 8 + x[p + 7] <= x.length && x[p + 7] <= rl - 8 ? x[p + 7] : xr.u16(p + 6), nm = x.toString('utf8', p + 8, p + 8 + nl).replace(/\0.*/s, '');
      p += rl;
      if (!id || !nm || nm === '.' || nm === '..') continue;
      const i = inode(id), q = path ? `${path}/${nm}` : nm, t = i.mode & 0xf000;
      if (t === 0x4000) { entries.push({ path: q, size: 0, dir: true, mode: i.mode, mtime: i.mtime, read: none }); walk(id, q, d + 1); }
      else if (t === 0xa000) entries.push({ path: q, size: 0, link: read(i).toString('utf8').replace(/\0.*/s, ''), mode: i.mode, read: none });
      else if (t === 0x8000) entries.push({ path: q, size: i.size, mode: i.mode, mtime: i.mtime, read: () => read(i) });
      else wg.other++;
    }
  };
  walk(2, '', 0);
  return { type: 'ufs', entries, notes: [`UFS${s.v}${s.le ? '' : ' big-endian'}, ${bs}-byte blocks`, ...wg.notes()] };
}
// ---------- LVM2 ----------
export const lvmAt = (b: Buffer): number => { for (let i = 0; i < 4; i++) if (b.toString('latin1', i * 512, i * 512 + 8) === 'LABELONE' && b.toString('latin1', i * 512 + 24, i * 512 + 32) === 'LVM2 001') return i * 512; return -1; };
export function lvm(b: Buffer): Archive {
  const l = lvmAt(b);
  if (l < 0) throw new C.CodecError('LVM2: label missing');
  const h = l + b.readUInt32LE(l + 20), uuid = b.toString('latin1', h, h + 32);
  let p = h + 40;
  const list = () => { const o: [number, number][] = []; for (; p + 16 <= l + 512; p += 16) { const a = Number(b.readBigUInt64LE(p)), n = Number(b.readBigUInt64LE(p + 8)); if (!a) { p += 16; break; } o.push([a, n]); } return o; }, datas = list(), metas = list();
  if (!metas.length) throw new C.CodecError('LVM2: metadata missing');
  const m = metas[0][0], msz = Number(b.readBigUInt64LE(m + 32)), off = Number(b.readBigUInt64LE(m + 40)), sz = Number(b.readBigUInt64LE(m + 48));
  // Circular area: the text can resume after the header
  const text = (off + sz <= msz ? b.subarray(m + off, m + off + sz) : Buffer.concat([b.subarray(m + off, m + msz), b.subarray(m + 512, m + 512 + off + sz - msz)])).toString('utf8').replace(/#.*$/gm, '');
  const toks = lvmTokens(text);
  let k = 0;
  const value = (): any => { const t = toks[k++]; if (t[3] === '[') { const a: any[] = []; while (toks[k] && toks[k][3] !== ']') { if (toks[k][3] === ',') { k++; continue; } a.push(value()); } k++; return a; } return t[1] !== undefined ? t[1] : /^-?\d+$/.test(t[2] ?? '') ? Number(t[2]) : t[2]; };
  const block = (): any => { const o: any = {}; while (toks[k] && toks[k][3] !== '}') { const n = toks[k][1] ?? toks[k][2]; k++; if (toks[k]?.[3] === '{') { k++; o[n] = block(); k++; } else if (toks[k]?.[3] === '=') { k++; o[n] = value(); } else if (!n) k++; } return o; };
  const root = block(), [vgName, vg] = Object.entries<any>(root).find(([, v]) => v && typeof v === 'object' && v.physical_volumes) ?? [];
  if (!vg) throw new C.CodecError('LVM2: group missing');
  const es = vg.extent_size * 512, me = Object.entries<any>(vg.physical_volumes).find(([, v]) => String(v.id).replace(/-/g, '') === uuid)?.[0] ?? Object.keys(vg.physical_volumes)[0], start = (vg.physical_volumes[me]?.pe_start ?? (datas[0]?.[0] ?? 0) / 512) * 512, entries: Entry[] = [];
  for (const [n, v] of Object.entries<any>(vg.logical_volumes ?? {})) {
    const segs = Object.entries<any>(v).filter(([q, x]) => /^segment\d+$/.test(q) && typeof x === 'object').map(([, x]) => x).sort((x, y) => x.start_extent - y.start_extent), size = segs.reduce((a, x) => a + x.extent_count * es, 0);
    entries.push({ path: `${n}.img`, size, method: segs.map((x) => x.type).join('+'), read: () => {
      if (size > LIM) throw new C.CodecError('volume too large');
      const out = Buffer.alloc(size);
      for (const x of segs) { if (x.type !== 'striped' || x.stripe_count !== 1) throw new C.CodecError(`LVM2: segment ${x.type}${x.stripe_count > 1 ? ` over ${x.stripe_count} stripes` : ''}`); const [pv, pe] = x.stripes; if (pv !== me) throw new C.CodecError(`volume spread over another disk (${pv})`); const s = start + pe * es; b.copy(out, x.start_extent * es, s, Math.min(b.length, s + x.extent_count * es)); }
      return out;
    } });
  }
  return { type: 'lvm2', entries, notes: [`group ${vgName}`] };
}
// ---------- btrfs streams ----------
export function btrfsStream(b: Buffer): Archive {
  const files = new Map<string, { data: Buffer | null; kind: string; link?: string; mode?: number; size: number }>(), notes = [`version ${b.readUInt32LE(13)}`];
  const ver = b.readUInt32LE(13), grow = (f: { data: Buffer | null; size: number }, n: number) => { if (n > LIM) throw new C.CodecError('file too large'); if (!f.data || f.data.length < n) { const x = Buffer.alloc(Math.max(n, (f.data?.length ?? 0) * 2)); f.data?.copy(x); f.data = x; } f.size = Math.max(f.size, n); };
  for (let p = 17; p + 10 <= b.length;) {
    const len = b.readUInt32LE(p), cmd = b.readUInt16LE(p + 4), e = p + 10 + len, at = new Map<number, Buffer>();
    if (e > b.length) break;
    for (let q = p + 10; q + 2 <= e;) { const t = b.readUInt16LE(q); if (ver >= 2 && t === 19) { at.set(t, b.subarray(q + 2, e)); break; } const n = b.readUInt16LE(q + 2); at.set(t, b.subarray(q + 4, q + 4 + n)); q += 4 + n; }
    const path = at.get(15)?.toString('utf8') ?? '', to = at.get(16)?.toString('utf8') ?? '', num = (t: number) => { const v = at.get(t); return v && v.length >= 8 ? Number(v.readBigUInt64LE(0)) : 0; };
    switch (cmd) {
      case 1: case 2: notes.push(`subvolume ${path}`); break;
      case 3: files.set(path, { data: null, kind: 'f', size: 0 }); break;
      case 4: files.set(path, { data: null, kind: 'd', size: 0 }); break;
      case 5: case 6: case 7: files.set(path, { data: null, kind: 's', size: 0 }); break;
      case 8: files.set(path, { data: null, kind: 'l', link: at.get(17)?.toString('utf8'), size: 0 }); break;
      case 9: for (const [k, v] of [...files]) if (k === path || k.startsWith(`${path}/`)) { files.delete(k); files.set(to + k.slice(path.length), v); } break;
      case 10: { const f = files.get(at.get(17)?.toString('utf8') ?? ''); if (f) files.set(path, f); break; }
      case 11: case 12: files.delete(path); break;
      case 15: { const f = files.get(path), d = at.get(19); if (f && d) { const o = num(18); grow(f, o + d.length); d.copy(f.data!, o); } break; }
      case 16: { const f = files.get(path), s = files.get(at.get(22)?.toString('utf8') ?? ''); if (f && s?.data) { const o = num(18), so = num(23), n = num(24); grow(f, o + n); s.data.copy(f.data!, o, so, so + n); } break; }
      case 17: { const f = files.get(path); if (f) { const n = num(4); if (n > f.size) grow(f, n); else if (f.data) { f.data.fill(0, n); f.size = n; } } break; }
      case 18: { const f = files.get(path); if (f) f.mode = num(5); break; }
      case 25: { const f = files.get(path), d = at.get(19), comp = at.get(30)?.readUInt32LE(0) ?? 0; if (f && d) { const o = num(18), n = num(27) || d.length, uo = num(29), x = comp === 0 ? d : comp === 1 ? C.inflateTolerant(d, 'zlib') : comp === 2 ? C.zstd(d) : comp >= 3 && comp <= 7 ? btrfsLzo(d, n, 4096 << (comp - 3)) : (() => { throw new C.CodecError(`btrfs: compression ${comp}`); })(); grow(f, o + n); x.copy(f.data!, o, uo, uo + n); } break; }
    }
    p = e;
  }
  const entries: Entry[] = [...files].filter(([k]) => k).map(([k, f]) => ({ path: k, size: f.kind === 'f' ? f.size : 0, dir: f.kind === 'd' || undefined, link: f.link, mode: f.mode, read: () => (f.kind === 'f' ? (f.data ?? none()).subarray(0, f.size) : none()) }));
  return { type: 'btrfsstream', entries, notes };
}
/** btrfs LZO: total size, then page-aligned segments. */
function btrfsLzo(d: Buffer, max: number, page: number): Buffer {
  const total = Math.min(d.readUInt32LE(0), d.length), out: Buffer[] = [];
  for (let p = 4, n = 0; p + 4 <= total && n < max;) { const left = page - (p % page); if (left < 4) { p += left; continue; } const sz = d.readUInt32LE(p); p += 4; const x = lzo1x(d.subarray(p, p + sz), page * 2); out.push(x); n += x.length; p += sz; }
  return Buffer.concat(out);
}
// ---------- uzip, partclone, MiniFS ----------
export function uzip(b: Buffer): Buffer {
  const bs = b.readUInt32BE(128), n = b.readUInt32BE(132), kind = b.toString('latin1', 0, 24), out: Buffer[] = [];
  if (n > 1 << 24 || !bs) throw new C.CodecError('uzip: header');
  for (let i = 0; i < n; i++) { const a = Number(b.readBigUInt64BE(136 + i * 8)), e = Number(b.readBigUInt64BE(144 + i * 8)), raw = b.subarray(a, e); if (!raw.length) { out.push(Buffer.alloc(bs)); continue; } out.push(/#V2/.test(kind) ? C.inflateTolerant(raw, 'zlib') : /#L3/.test(kind) ? C.xz(raw) : /#Z4/.test(kind) ? C.zstd(raw) : (() => { throw new C.CodecError('uzip: compression'); })()); }
  return Buffer.concat(out);
}
export function partclone(b: Buffer): Archive {
  const le = b.readUInt16LE(34) === 0xc0de, r = new Rd(b, le), fsType = zstr(b, 36, 16), size = r.n64(52), total = r.n64(60), bs = r.u32(84), cm = r.u16(96), cs = r.u16(98), per = r.u32(100), bitmap = 110, notes = [`${fsType}, ${bs}-byte blocks`];
  const read = (): Buffer => {
    if (total * bs > LIM) throw new C.CodecError('image too large');
    const out = Buffer.alloc(total * bs);
    let p = bitmap + Math.ceil(total / 8) + 4, done = 0;
    for (let i = 0; i < total; i++) {
      if (!((b[bitmap + (i >> 3)] >> (i & 7)) & 1)) continue;
      b.copy(out, i * bs, p, p + bs);
      p += bs;
      if (cm && per && ++done % per === 0) p += cs;
    }
    return out;
  };
  return { type: 'partclone', entries: [{ path: 'image.raw', size: total * bs, method: fsType, read }], notes: [...notes, `volume of ${size} bytes`] };
}
export function miniFs(b: Buffer): Archive {
  const n = b.readUInt32BE(20), nt = b.readUInt32BE(28), names = b.subarray(32, 32 + nt), ft = 32 + nt, files = Array.from({ length: Math.min(n, 0x10000) }, (_, i) => ({ path: `${zstr(names, b.readUInt32BE(ft + i * 20), 1024)}/${zstr(names, b.readUInt32BE(ft + i * 20 + 4), 1024)}`.replace(/^\/+/, ''), chunk: b.readUInt32BE(ft + i * 20 + 8), off: b.readUInt32BE(ft + i * 20 + 12), len: b.readUInt32BE(ft + i * 20 + 16) })), nc = files.reduce((a, f) => Math.max(a, f.chunk), 0) + 1, ct = ft + n * 20, data = ct + nc * 12, cache = new Map<number, Buffer>();
  const chunk = (i: number): Buffer => { let d = cache.get(i); if (!d) { const o = ct + i * 12, at = data + b.readUInt32BE(o), cs = b.readUInt32BE(o + 4), us = b.readUInt32BE(o + 8); d = C.lzmaAlone(b.subarray(at, at + cs), us); cache.set(i, d); } return d; };
  return { type: 'minifs', entries: files.map((f) => ({ path: f.path, size: f.len, read: () => chunk(f.chunk).subarray(f.off, f.off + f.len) })), notes: [] };
}
