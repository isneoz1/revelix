// Additional file systems and archives: cramfs, romfs, JFFS2, ext2/3/4, FAT, NTFS, UBI (volumes), TRX, LZO.
import * as C from './codecs.ts';
import { jffs2Head, crc32raw } from './crc.ts';
import type { Archive, Entry } from './archive.ts';
import { WalkGaps } from './walk.ts';
import { plural } from '../util/cut.ts';

/** LZO1X. */
export function lzo1x(src: Buffer, max: number): Buffer {
  const out = Buffer.alloc(max);
  let ip = 0, op = 0, t: number, m: number;
  const need = (n: number) => { if (op + n > max) throw new C.CodecError('LZO: overflow'); };
  const lits = (n: number) => { need(n); src.copy(out, op, ip, ip + n); op += n; ip += n; };
  const copy = (pos: number, n: number) => { if (pos < 0) throw new C.CodecError('LZO: invalid distance'); need(n); for (let i = 0; i < n; i++) out[op++] = out[pos++]; };
  const run = (base: number): number => { let n = 0; while (src[ip] === 0) { n += 255; ip++; if (ip >= src.length) throw new C.CodecError('truncated LZO'); } return n + base + src[ip++]; };
  let state = 0;
  if (src[ip] > 17) { t = src[ip++] - 17; if (t < 4) { lits(t); state = t; } else { lits(t); state = 4; } }
  for (;;) {
    if (ip >= src.length) break;
    t = src[ip++];
    if (t < 16) {
      if (state === 0) { if (t === 0) t = run(15); lits(t + 3); state = 4; continue; }
      if (state < 4) { m = op - 1 - (t >> 2) - (src[ip++] << 2); copy(m, 2); }
      else { m = op - (1 + 0x0800) - (t >> 2) - (src[ip++] << 2); copy(m, 3); }
    } else if (t >= 64) { m = op - 1 - ((t >> 2) & 7) - (src[ip++] << 3); copy(m, (t >> 5) + 1); }
    else if (t >= 32) { let n = t & 31; if (n === 0) n = run(31); m = op - 1 - ((src[ip] >> 2) + (src[ip + 1] << 6)); t = src[ip]; ip += 2; copy(m, n + 2); }
    else { m = op - ((t & 8) << 11); let n = t & 7; if (n === 0) n = run(7); m -= (src[ip] >> 2) + (src[ip + 1] << 6); t = src[ip]; ip += 2; if (m === op) break; copy(m - 0x4000, n + 2); }
    state = t & 3;
    if (t >= 64 || false) state = src[ip - 2] & 3 & 0 || state;
    if (state) lits(state);
  }
  return out.subarray(0, op);
}

export function cramfs(b: Buffer): Archive {
  const le = b.readUInt32LE(0) === 0x28cd3d45, u32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)), entries: Entry[] = [], wg = new WalkGaps(128), seen = new Set<number>();
  const inode = (o: number) => { const a = u32(o), s = u32(o + 4), n = u32(o + 8); return le ? { mode: a & 0xffff, size: s & 0xffffff, nl: n & 63, off: (n >>> 6) * 4 } : { mode: a >>> 16, size: s >>> 8, nl: n >>> 26, off: (n & 0x3ffffff) * 4 }; };
  const walk = (o: number, size: number, path: string, d: number) => { if (!size || !wg.enter(d) || wg.again(seen, o)) return; for (let p = o, e = o + size; p < e;) { const i = inode(p), nm = b.toString('utf8', p + 12, p + 12 + i.nl * 4).replace(/(?<!\0)\0+$/, ''), q = path ? `${path}/${nm}` : nm, t = i.mode & 0xf000; p += 12 + i.nl * 4; if (t === 0x4000) { entries.push({ path: q, size: 0, dir: true, read: () => Buffer.alloc(0) }); walk(i.off, i.size, q, d + 1); } else if (t === 0x8000 || t === 0xa000) { const rd = () => { const nb = Math.ceil(i.size / 4096), o2: Buffer[] = []; let at = i.off + nb * 4; for (let k = 0; k < nb; k++) { const end = u32(i.off + k * 4); o2.push(end === at ? Buffer.alloc(Math.min(4096, i.size - k * 4096)) : C.inflate(b.subarray(at, end))); at = end; } return Buffer.concat(o2); }; entries.push(t === 0xa000 ? { path: q, size: 0, link: (() => { try { return rd().toString('utf8'); } catch { return '?'; } })(), read: () => Buffer.alloc(0) } : { path: q, size: i.size, mode: i.mode, read: rd }); } else wg.other++; } };
  const r = inode(64);
  walk(r.off, r.size, '', 0);
  return { type: 'cramfs', entries, notes: wg.notes() };
}
export function romfs(b: Buffer): Archive {
  const entries: Entry[] = [], al = (n: number) => (n + 16) & ~15, name = (o: number): [string, number] => { const e = b.indexOf(0, o); return [b.toString('utf8', o, e), o + al(e - o)]; };
  const [vol, start] = name(16);
  const seen = new Set<number>(), wg = new WalkGaps(128);
  const walk = (o: number, path: string, d: number) => { if (!wg.enter(d)) return; while (o && o + 16 < b.length && !wg.again(seen, o)) { const nx = b.readUInt32BE(o), info = b.readUInt32BE(o + 4), sz = b.readUInt32BE(o + 8), [nm, data] = name(o + 16), t = nx & 7, q = path ? `${path}/${nm}` : nm; if (nm !== '.' && nm !== '..') { if (t === 1) { entries.push({ path: q, size: 0, dir: true, read: () => Buffer.alloc(0) }); walk(info, q, d + 1); } else if (t === 2) entries.push({ path: q, size: sz, mode: nx & 8 ? 0o755 : 0o644, read: () => b.subarray(data, data + sz) }); else if (t === 3) entries.push({ path: q, size: 0, link: b.toString('utf8', data, data + sz), read: () => Buffer.alloc(0) }); else if (t === 0 && info + 16 < b.length && (b.readUInt32BE(info) & 7) === 2) { const tsz = b.readUInt32BE(info + 8), [, td] = name(info + 16); entries.push({ path: q, size: tsz, mode: b.readUInt32BE(info) & 8 ? 0o755 : 0o644, read: () => b.subarray(td, td + tsz) }); } else wg.other++; } o = nx & ~15; } };
  walk(start, '', 0);
  return { type: 'romfs', entries, notes: [...(vol ? [`volume ${vol}`] : []), ...wg.notes('special files (devices, sockets, FIFOs) or hard links to them')] };
}
export function jffs2(b: Buffer): Archive {
  let first = 0;
  while (first + 12 <= b.length && !jffs2Head(b, first)) first += 4;
  if (first + 12 > b.length) throw new C.CodecError('JFFS2: no node');
  const le = b[first] === 0x85 || b[first] === 0x84, u16 = (o: number) => (le ? b.readUInt16LE(o) : b.readUInt16BE(o)), u32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o));
  const dir = new Map<string, { ino: number; ver: number; name: string; pino: number; type: number }>(), ino = new Map<number, { ver: number; off: number; cs: number; ds: number; comp: number; at: number; isize: number; mode: number }[]>();
  let damaged = 0;
  for (let p = first; p + 12 <= b.length;) {
    const mg = u16(p);
    if ((mg !== 0x1985 && mg !== 0x1984) || !jffs2Head(b, p)) { p += 4; continue; }
    const t = u16(p + 2), n = u32(p + 4);
    if (n < 12 || p + n > b.length) { p += 4; continue; }
    // Damaged nodes: their own checksum tells
    if (t === 0xe001 && n >= 40 && crc32raw(b.subarray(p, p + 32)) !== u32(p + 32)) { damaged++; p += (n + 3) & ~3; continue; }
    if (t === 0xe002 && n >= 68 && crc32raw(b.subarray(p, p + 60)) !== u32(p + 64)) { damaged++; p += (n + 3) & ~3; continue; }
    if ((t & 0x2fff) === 0x2001 || t === 0xe001) { const pino = u32(p + 12), ver = u32(p + 16), i = u32(p + 20), nl = b[p + 28], nm = b.toString('utf8', p + 40, p + 40 + nl), k = `${pino}/${nm}`, c = dir.get(k); if (!c || c.ver < ver) dir.set(k, { ino: i, ver, name: nm, pino, type: b[p + 29] }); }
    else if ((t & 0x2fff) === 0x2002 || t === 0xe002) { const i = u32(p + 12), l = ino.get(i) ?? []; l.push({ ver: u32(p + 16), mode: u32(p + 20), isize: u32(p + 28), off: u32(p + 44), cs: u32(p + 48), ds: u32(p + 52), comp: b[p + 56], at: p + 68 }); ino.set(i, l); }
    p += (n + 3) & ~3;
  }
  const read = (i: number): Buffer => { const l = (ino.get(i) ?? []).slice().sort((x, y) => x.ver - y.ver); if (!l.length) return Buffer.alloc(0); const size = l[l.length - 1].isize; if (size > 1 << 30) throw new C.CodecError('JFFS2: file too large'); const out = Buffer.alloc(size); for (const f of l) { const raw = b.subarray(f.at, f.at + f.cs); let d: Buffer; switch (f.comp) { case 0: d = raw; break; case 1: d = Buffer.alloc(f.ds); break; case 2: d = rtime(raw, f.ds); break; case 6: d = C.inflate(raw); break; case 7: d = lzo1x(raw, f.ds); break; case 8: d = C.lzmaRaw(raw, 0, f.ds); break; default: throw new C.CodecError(`JFFS2: compression ${f.comp}`); } d.copy(out, f.off, 0, Math.min(d.length, Math.max(0, size - f.off))); } return out; };
  const kids = new Map<number, (typeof dir extends Map<any, infer V> ? V : never)[]>();
  for (const e of dir.values()) if (e.ino) kids.set(e.pino, [...(kids.get(e.pino) ?? []), e]);
  const entries: Entry[] = [];
  let badLinks = 0;
  const wg = new WalkGaps(128), seen = new Set<number>(), walk = (i: number, path: string, d: number) => { if (!wg.enter(d) || wg.again(seen, i)) return; for (const e of kids.get(i) ?? []) { const q = path ? `${path}/${e.name}` : e.name, l = ino.get(e.ino) ?? [], last = l.slice().sort((x, y) => y.ver - x.ver)[0]; if (e.type === 4) { entries.push({ path: q, size: 0, dir: true, read: () => Buffer.alloc(0) }); walk(e.ino, q, d + 1); } else if (e.type === 10) { let t = ''; try { t = read(e.ino).toString('utf8'); } catch { badLinks++; } entries.push({ path: q, size: 0, link: t, read: () => Buffer.alloc(0) }); } else if (e.type === 8 || e.type === 0) entries.push({ path: q, size: last?.isize ?? 0, mode: last?.mode, read: () => read(e.ino) }); else wg.other++; } };
  walk(1, '', 0);
  // Entries of directories the walk never reached from the root (their own entry lost or damaged)
  const reach = new Set<number>([1]), todo = [1];
  while (todo.length) for (const e of kids.get(todo.pop()!) ?? []) if (e.type === 4 && !reach.has(e.ino)) { reach.add(e.ino); todo.push(e.ino); }
  let orphans = 0;
  for (const [p, l] of kids) if (!reach.has(p)) orphans += l.length;
  const said = [...(damaged ? [`${plural(damaged, 'node')} with a wrong checksum (damaged): not read`] : []), ...(orphans ? [`${plural(orphans, 'entry', 'entries')} in directories not reached from the root (their own entry lost or damaged): not listed`] : []), ...(badLinks ? [`${plural(badLinks, 'symbolic link')} whose target cannot be read: listed with an empty target`] : [])];
  return { type: 'jffs2', entries, notes: [le ? 'little-endian' : 'big-endian', ...wg.notes(), ...said] };
}
function rtime(s: Buffer, n: number): Buffer { const pos = new Uint16Array(256), o = Buffer.alloc(n); let p = 0, out = 0; while (out < n) { const v = s[p++]; o[out++] = v; let r = s[p++], bo = pos[v]; pos[v] = out; while (r-- > 0 && out < n) o[out++] = o[bo++]; } return o; }
export function ext(b: Buffer): Archive {
  const s = 1024, bs = 1024 << b.readUInt32LE(s + 24), ipg = b.readUInt32LE(s + 40), first = b.readUInt32LE(s + 20), isz = b.readUInt16LE(s + 88) || 128, inc = b.readUInt32LE(s + 96), dsz = inc & 0x80 ? Math.max(64, b.readUInt16LE(s + 254)) : 32, gd = (first + 1) * bs, vol = b.toString('latin1', s + 120, s + 136).replace(/\0.*/s, '');
  const inode = (n: number): Buffer => { const g = Math.floor((n - 1) / ipg), i = (n - 1) % ipg, d = gd + g * dsz; const tab = b.readUInt32LE(d + 8) + (dsz >= 64 ? b.readUInt32LE(d + 40) * 4294967296 : 0); const o = tab * bs + i * isz; return b.subarray(o, o + isz); };
  const blocks = (nd: Buffer, size: number): { at: number; n: number; lb: number }[] => {
    const out: { at: number; n: number; lb: number }[] = [];
    if (nd.readUInt32LE(32) & 0x80000) { const tree = (x: Buffer, d: number) => { if (x.readUInt16LE(0) !== 0xf30a || d > 6) return; const n = x.readUInt16LE(2), depth = x.readUInt16LE(6); for (let i = 0; i < n; i++) { const e = 12 + i * 12; if (depth === 0) { const len = x.readUInt16LE(e + 4); out.push({ lb: x.readUInt32LE(e), n: len > 32768 ? -(len - 32768) : len, at: x.readUInt16LE(e + 6) * 4294967296 + x.readUInt32LE(e + 8) }); } else { const bl = x.readUInt16LE(e + 8) * 4294967296 + x.readUInt32LE(e + 4); tree(b.subarray(bl * bs, bl * bs + bs), d + 1); } } }; tree(nd.subarray(40, 100), 0); }
    else { let lb = 0; const total = Math.ceil(size / bs); const push = (x: number) => { if (lb < total) out.push({ lb, n: x ? 1 : 0, at: x }); lb++; }; const ind = (x: number, lv: number) => { if (lb >= total) return; const per = bs / 4; if (!x) { lb += per ** lv; return; } for (let i = 0; i < per && lb < total; i++) { const y = b.readUInt32LE(x * bs + i * 4); if (lv === 1) push(y); else ind(y, lv - 1); } }; for (let i = 0; i < 12; i++) push(nd.readUInt32LE(40 + i * 4)); ind(nd.readUInt32LE(88), 1); ind(nd.readUInt32LE(92), 2); ind(nd.readUInt32LE(96), 3); }
    return out;
  };
  const read = (nd: Buffer): Buffer => { const size = nd.readUInt32LE(4) + (nd.readUInt16LE(0) >> 12 === 8 ? nd.readUInt32LE(108) * 4294967296 : 0); if (size > 1 << 30) throw new C.CodecError('file too large'); if (nd.readUInt32LE(32) & 0x10000000) return nd.subarray(40, 40 + size); const o = Buffer.alloc(size); for (const x of blocks(nd, size)) if (x.n > 0) b.copy(o, x.lb * bs, x.at * bs, Math.min(b.length, (x.at + x.n) * bs)); return o; };
  const entries: Entry[] = [], seen = new Set<number>(), wg = new WalkGaps(128, 2_000_000);
  const walk = (n: number, path: string, d: number) => { if (!wg.enter(d, entries.length) || wg.again(seen, n)) return; const data = read(inode(n)); for (let p = 0; p + 8 <= data.length;) { const i = data.readUInt32LE(p), l = data.readUInt16LE(p + 4), nl = data[p + 6]; if (l < 8) break; if (i && nl) { const nm = data.toString('utf8', p + 8, p + 8 + nl); if (nm !== '.' && nm !== '..') { const nd = inode(i), t = nd.readUInt16LE(0) >> 12, q = path ? `${path}/${nm}` : nm, size = nd.readUInt32LE(4); if (t === 4) { entries.push({ path: q, size: 0, dir: true, read: () => Buffer.alloc(0) }); walk(i, q, d + 1); } else if (t === 10) entries.push({ path: q, size: 0, link: size < 60 ? nd.toString('utf8', 40, 40 + size) : read(nd).toString('utf8'), read: () => Buffer.alloc(0) }); else if (t === 8) entries.push({ path: q, size, mode: nd.readUInt16LE(0), mtime: nd.readUInt32LE(16), read: () => read(nd) }); else wg.other++; } } p += l; } };
  walk(2, '', 0);
  return { type: 'ext', entries, notes: [`blocks ${bs}${vol ? `, volume ${vol}` : ''}${inc & 0x40 ? ', extents' : ''}`, ...wg.notes()] };
}
export function fat(b: Buffer): Archive {
  const bps = b.readUInt16LE(11) || 512, spc = b[13] || 1, res = b.readUInt16LE(14), nf = b[16] || 2, re = b.readUInt16LE(17), ts = b.readUInt16LE(19) || b.readUInt32LE(32), fs = b.readUInt16LE(22) || b.readUInt32LE(36), rd = Math.ceil((re * 32) / bps), data = res + nf * fs + rd, cl = Math.floor((ts - data) / spc), kind = cl < 4085 ? 12 : cl < 65525 ? 16 : 32, fo = res * bps;
  const next = (c: number): number => { if (kind === 12) { const o = fo + Math.floor(c * 1.5), v = b.readUInt16LE(o); return c & 1 ? v >> 4 : v & 0xfff; } return kind === 16 ? b.readUInt16LE(fo + c * 2) : b.readUInt32LE(fo + c * 4) & 0x0fffffff; };
  const end = kind === 12 ? 0xff8 : kind === 16 ? 0xfff8 : 0x0ffffff8, off = (c: number) => (data + (c - 2) * spc) * bps;
  // A cluster chain met twice, or running past the image: a directory is read up to there (counted for the notes),
  // a file read fails with the reason; a directory longer than the 65,536 entries FAT allows is read up to that bound
  let looped = 0, past = 0, long = 0;
  const chain = (c: number, size = Infinity): Buffer => {
    const o: Buffer[] = [], met = new Set<number>(), dir = size === Infinity;
    let n = 0;
    for (; c >= 2 && c < end && n < size; c = next(c)) {
      if (met.has(c)) { if (dir) { looped++; break; } throw new C.CodecError(`the cluster chain loops back at cluster ${c} (damaged FAT)`); }
      if (off(c) >= b.length) { if (dir) { past++; break; } throw new C.CodecError(`cluster ${c} lies past the end of the image`); }
      if (dir && n >= 65536 * 32) { long++; break; }
      met.add(c); o.push(b.subarray(off(c), off(c) + spc * bps)); n += spc * bps;
    }
    const r = Buffer.concat(o); return size < r.length ? r.subarray(0, size) : r;
  };
  const entries: Entry[] = [], wg = new WalkGaps(128), seen = new Set<number>([kind === 32 ? b.readUInt32LE(44) : 0]);
  const walk = (d: Buffer, path: string, dep: number) => { let lfn = ''; for (let p = 0; p + 32 <= d.length; p += 32) { const c0 = d[p]; if (c0 === 0) break; const at = d[p + 11]; if (at === 0x0f) { if (c0 !== 0xe5) lfn = (d.toString('utf16le', p + 1, p + 11) + d.toString('utf16le', p + 14, p + 26) + d.toString('utf16le', p + 28, p + 32)).replace(/[\0\uffff].*$/s, '') + lfn; continue; } if (c0 === 0xe5 || at & 8) { lfn = ''; continue; } const sn = d.toString('latin1', p, p + 8).trim() + (d.toString('latin1', p + 8, p + 11).trim() ? '.' + d.toString('latin1', p + 8, p + 11).trim() : ''), nm = lfn || sn; lfn = ''; if (sn === '.' || sn === '..') continue; const c = d.readUInt16LE(p + 26) + (kind === 32 ? d.readUInt16LE(p + 20) * 65536 : 0), size = d.readUInt32LE(p + 28), q = path ? `${path}/${nm}` : nm; if (at & 16) { entries.push({ path: q, size: 0, dir: true, read: () => Buffer.alloc(0) }); if (c >= 2 && wg.enter(dep + 1) && !wg.again(seen, c)) walk(chain(c), q, dep + 1); } else entries.push({ path: q, size, read: () => chain(c, size) }); } };
  walk(kind === 32 ? chain(b.readUInt32LE(44)) : b.subarray((res + nf * fs) * bps, data * bps), '', 0);
  const said = [...(looped ? [`${plural(looped, 'directory', 'directories')} whose cluster chain loops back (damaged FAT): read up to the loop`] : []), ...(past ? [`${plural(past, 'directory', 'directories')} whose cluster chain runs past the end of the image: read up to there`] : []), ...(long ? [`${plural(long, 'directory', 'directories')} longer than the 65,536 entries FAT allows: read up to that bound`] : [])];
  return { type: 'fat', entries, notes: [`FAT${kind}, ${spc * bps}-byte clusters`, ...wg.notes(), ...said] };
}
export function ntfs(b: Buffer): Archive {
  const bps = b.readUInt16LE(11), spc = b[13], cs = bps * spc, mft = Number(b.readBigUInt64LE(48)) * cs, rs = b.readInt8(64) > 0 ? b.readInt8(64) * cs : 1 << -b.readInt8(64);
  const fix = (r: Buffer): Buffer => { const x = Buffer.from(r), uo = x.readUInt16LE(4), n = x.readUInt16LE(6); for (let i = 1; i < n; i++) { const p = i * bps - 2; if (p + 2 <= x.length) x.copyWithin(p, uo + i * 2, uo + i * 2 + 2); } return x; };
  const runs = (a: Buffer): { len: number; lcn: number }[] => { const o: { len: number; lcn: number }[] = []; let p = a.readUInt16LE(32), lcn = 0; while (p < a.length && a[p]) { const l = a[p] & 15, f = a[p] >> 4; p++; let len = 0, d = 0; for (let i = 0; i < l; i++) len += a[p + i] * 2 ** (8 * i); p += l; for (let i = 0; i < f; i++) d += a[p + i] * 2 ** (8 * i); if (f && a[p + f - 1] & 0x80) d -= 2 ** (8 * f); p += f; lcn += d; o.push({ len, lcn: f ? lcn : -1 }); } return o; };
  const attrs = (r: Buffer) => { const o: { type: number; a: Buffer; name: string }[] = []; for (let p = r.readUInt16LE(20); p + 16 <= r.length;) { const t = r.readUInt32LE(p), n = r.readUInt32LE(p + 4); if (t === 0xffffffff || n < 16 || p + n > r.length) break; const a = r.subarray(p, p + n), nl = a[9], no = a.readUInt16LE(10); o.push({ type: t, a, name: nl ? a.toString('utf16le', no, no + nl * 2) : '' }); p += n; } return o; };
  const content = (a: Buffer): Buffer => { if (!a[8]) return a.subarray(a.readUInt16LE(20), a.readUInt16LE(20) + a.readUInt32LE(16)); if (a.readUInt16LE(12) & 1) throw new C.CodecError('compressed NTFS file'); const size = Number(a.readBigUInt64LE(48)); if (size > 1 << 30) throw new C.CodecError('file too large'); const o: Buffer[] = []; for (const r of runs(a)) o.push(r.lcn < 0 ? Buffer.alloc(r.len * cs) : b.subarray(r.lcn * cs, (r.lcn + r.len) * cs)); return Buffer.concat(o).subarray(0, size); };
  const rec0 = fix(b.subarray(mft, mft + rs)), md = attrs(rec0).find((x) => x.type === 0x80);
  if (!md) throw new C.CodecError('unreadable MFT');
  const mftRuns = runs(md.a);
  const recs: { i: number; name: string; parent: number; dir: boolean; data?: Buffer; size: number; ads: string[]; deleted: boolean }[] = [];
  let idx = 0;
  // At most 2,000,000 records kept in memory; the others are counted and said
  const MAX_RECORDS = 2_000_000, slots = mftRuns.reduce((s, r) => s + Math.ceil((r.len * cs) / rs), 0);
  for (const r of mftRuns) for (let k = 0; k < (r.len * cs) / rs && idx < MAX_RECORDS; k++, idx++) { const o = r.lcn * cs + k * rs; if (o + rs > b.length || b.readUInt32LE(o) !== 0x454c4946) continue; const x = fix(b.subarray(o, o + rs)), fl = x.readUInt16LE(22), as = attrs(x), fns = as.filter((q) => q.type === 0x30).map((q) => content(q.a)), fn = fns.find((f) => f[65] !== 2) ?? fns[0]; if (!fn) continue; const da = as.find((q) => q.type === 0x80 && !q.name); recs.push({ i: idx, name: fn.toString('utf16le', 66, 66 + fn[64] * 2), parent: fn.readUInt32LE(0) + fn.readUInt16LE(4) * 4294967296, dir: !!(fl & 2), data: da?.a, size: da ? (da.a[8] ? Number(da.a.readBigUInt64LE(48)) : da.a.readUInt32LE(16)) : 0, ads: as.filter((q) => q.type === 0x80 && q.name).map((q) => q.name), deleted: !(fl & 1) }); }
  // Paths of any depth; parents that loop back (damaged volume) are cut there and marked
  let loops = 0;
  const by = new Map(recs.map((r) => [r.i, r])), path = (r: (typeof recs)[0]): string => { const p: string[] = [r.name], seen = new Set<number>([r.i]); let c = by.get(r.parent); while (c && c.i !== 5) { if (seen.has(c.i)) { loops++; p.unshift('[loop]'); break; } seen.add(c.i); p.unshift(c.name); c = by.get(c.parent); } return p.join('/'); };
  const entries: Entry[] = recs.filter((r) => r.i !== 5 && r.i > 15).map((r) => ({ path: (r.deleted ? '[deleted]/' : '') + path(r), size: r.size, dir: r.dir, method: r.ads.length ? `streams: ${r.ads.join(', ')}` : undefined, read: () => (r.data ? content(r.data) : Buffer.alloc(0)) }));
  const notes = [`${cs}-byte clusters, ${recs.length} MFT records`];
  if (slots > MAX_RECORDS) notes.push(`${slots - MAX_RECORDS} MFT records beyond the first 2,000,000 not read (memory bound)`);
  if (loops) notes.push(`${loops} paths whose parent directories loop back (damaged volume): cut there, marked “[loop]”`);
  return { type: 'ntfs', entries, notes };
}
export function ubi(b: Buffer): Archive {
  // UBI volumes: reassembly of the logical blocks
  const start = b.indexOf('UBI#', 0, 'latin1');
  let peb = 0;
  for (let p = b.indexOf('UBI#', start + 64, 'latin1'); p > 0 && p - start < 16 << 20; p = b.indexOf('UBI#', p + 4, 'latin1')) if ((p - start) % 512 === 0) { peb = p - start; break; }
  if (!peb) peb = b.length - start;
  const vid = b.readUInt32BE(start + 16), dat = b.readUInt32BE(start + 20), leb = peb - dat, vols = new Map<number, Map<number, { o: number; sq: bigint; size: number; stat: boolean }>>();
  if (vid < 64 || dat <= vid || dat >= peb) throw new C.CodecError('UBI: header');
  for (let p = start; p + dat < b.length; p += peb) { if (b.toString('latin1', p, p + 4) !== 'UBI#' || b.toString('latin1', p + vid, p + vid + 4) !== 'UBI!') continue; const q = p + vid, v = b.readUInt32BE(q + 8), l = b.readUInt32BE(q + 12), sq = b.readBigUInt64BE(q + 40), m = vols.get(v) ?? new Map(); const c = m.get(l); if (!c || c.sq < sq) m.set(l, { o: p + dat, sq, stat: b[q + 5] === 2, size: b.readUInt32BE(q + 20) }); vols.set(v, m); }
  const names = new Map<number, string>(), lay = vols.get(0x7fffefff)?.get(0);
  if (lay) for (let i = 0; i < 128; i++) { const o = lay.o + i * 172; if (o + 172 > b.length) break; const n = b.readUInt16BE(o + 14); if (n && n < 128) names.set(i, b.toString('latin1', o + 16, o + 16 + n)); }
  return { type: 'ubi', entries: [...vols].filter(([v]) => v < 0x7fffefff).map(([v, m]) => { const n = [...m.keys()].reduce((a, x) => Math.max(a, x), 0) + 1, stat = [...m.values()].every((x) => x.stat), size = stat ? [...m.values()].reduce((a, x) => a + x.size, 0) : n * leb; return { path: `${names.get(v) ?? `volume${v}`}.img`, size, method: stat ? 'static' : 'dynamic', read: () => Buffer.concat(Array.from({ length: n }, (_, i) => { const x = m.get(i); return x ? b.subarray(x.o, x.o + (stat ? x.size : leb)) : Buffer.alloc(stat ? 0 : leb, 0xff); })) }; }), notes: [`physical blocks ${peb}, logical ${leb}`] };
}
export function trx(b: Buffer): Archive { const len = b.readUInt32LE(4), offs = [b.readUInt32LE(16), b.readUInt32LE(20), b.readUInt32LE(24), b.readUInt32LE(12) >>> 16 === 2 ? b.readUInt32LE(28) : 0].filter((x) => x); return { type: 'trx', entries: offs.map((o, i) => { const e = offs[i + 1] ?? len; return { path: `part${i}.bin`, size: e - o, read: () => b.subarray(o, e) }; }), notes: [] }; }
