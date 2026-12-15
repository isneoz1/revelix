// Android containers: OTA (payload.bin), dynamic partitions (super), EROFS, vendor_boot, DTBO, .ab backups.
import { createDecipheriv, pbkdf2Sync } from 'node:crypto';
import * as C from './codecs.ts';
import type { Archive, Entry } from './archive.ts';
import { WalkGaps } from './walk.ts';
import { plural } from '../util/cut.ts';

const none = () => Buffer.alloc(0), n64 = (b: Buffer, o: number, le = true) => Number(le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o)), LIM = 2 ** 31 - 4096;
// ---------- Minimal protobuf ----------
type Field = { f: number; v: number | Buffer };
function fields(b: Buffer): Field[] {
  const out: Field[] = [];
  let p = 0;
  const vi = (): number => { let v = 0, m = 1; for (let i = 0; i < 10; i++) { const c = b[p++]; v += (c & 127) * m; if (!(c & 128)) return v; m *= 128; } throw new C.CodecError('protobuf: integer'); };
  while (p < b.length) { const k = vi(), f = Math.floor(k / 8), w = k & 7; if (w === 0) out.push({ f, v: vi() }); else if (w === 2) { const n = vi(); if (p + n > b.length) throw new C.CodecError('protobuf: truncated'); out.push({ f, v: b.subarray(p, p + n) }); p += n; } else if (w === 5) { out.push({ f, v: b.readUInt32LE(p) }); p += 4; } else if (w === 1) { out.push({ f, v: n64(b, p) }); p += 8; } else throw new C.CodecError('protobuf: type'); }
  return out;
}
const num = (l: Field[], f: number, d = 0) => { const x = l.find((q) => q.f === f)?.v; return typeof x === 'number' ? x : d; }, buf = (l: Field[], f: number) => { const x = l.find((q) => q.f === f)?.v; return Buffer.isBuffer(x) ? x : undefined; }, all = (l: Field[], f: number) => l.filter((q) => q.f === f && Buffer.isBuffer(q.v)).map((q) => q.v as Buffer);
const OPS: Record<number, string> = { 0: 'REPLACE', 1: 'REPLACE_BZ', 2: 'MOVE', 3: 'BSDIFF', 4: 'SOURCE_COPY', 5: 'SOURCE_BSDIFF', 6: 'ZERO', 7: 'DISCARD', 8: 'REPLACE_XZ', 9: 'PUFFDIFF', 10: 'BROTLI_BSDIFF', 11: 'ZUCCHINI', 12: 'LZ4DIFF_BSDIFF', 13: 'LZ4DIFF_PUFFDIFF', 14: 'ZSTD' };
export function otaPayload(b: Buffer): Archive {
  const ver = n64(b, 4, false), ml = n64(b, 12, false), sl = ver >= 2 ? b.readUInt32BE(20) : 0, hs = ver >= 2 ? 24 : 20, man = fields(b.subarray(hs, hs + ml)), bs = num(man, 3, 4096), base = hs + ml + sl, entries: Entry[] = [], notes = [`version ${ver}, ${bs}-byte blocks`];
  let delta = false;
  for (const pb of all(man, 13)) {
    const p = fields(pb), name = buf(p, 1)?.toString('utf8') ?? 'partition', ops = all(p, 8).map(fields), info = buf(p, 7), size = info ? num(fields(info), 1) : 0, kinds = new Set(ops.map((o) => num(o, 1))), diff = [...kinds].some((k) => [2, 3, 4, 5, 9, 10, 11, 12, 13].includes(k));
    delta ||= diff;
    entries.push({ path: `${name}.img`, size, method: [...kinds].map((k) => OPS[k] ?? k).join('+'), read: () => {
      if (diff) throw new C.CodecError('differential update: the original partition is needed');
      if (size > LIM) throw new C.CodecError(`partition too large (${(size / 2 ** 30).toFixed(1)} GiB)`);
      const out = Buffer.alloc(size);
      for (const o of ops) {
        const t = num(o, 1), raw = b.subarray(base + num(o, 2), base + num(o, 2) + num(o, 3));
        if (t === 6 || t === 7) continue;
        const d = t === 0 ? raw : t === 1 ? C.bunzip2(raw) : t === 8 ? C.xz(raw) : t === 14 ? C.zstd(raw) : (() => { throw new C.CodecError(`operation ${OPS[t] ?? t}`); })();
        let at = 0;
        for (const eb of all(o, 6)) { const e = fields(eb), st = num(e, 1) * bs, n = num(e, 2) * bs; d.copy(out, st, at, Math.min(d.length, at + n)); at += n; }
      }
      return out;
    } });
  }
  const meta = num(man, 14);
  if (meta) notes.push(`timestamp ${new Date(meta * 1000).toISOString()}`);
  if (delta) notes.push('differential update');
  if (!entries.length) throw new C.CodecError('OTA: no partition');
  return { type: 'ota', entries, notes };
}
// ---------- Dynamic partitions ----------
export function superImage(b: Buffer): Archive {
  const g = [4096, 8192].find((o) => o + 52 < b.length && b.readUInt32LE(o) === 0x616c4467);
  if (g === undefined) throw new C.CodecError('super: geometry missing');
  const h = 12288, entries: Entry[] = [];
  if (b.readUInt32LE(h) !== 0x414c5030) throw new C.CodecError('super: metadata missing');
  const t = h + b.readUInt32LE(h + 8), desc = (o: number) => ({ at: t + b.readUInt32LE(h + o), n: b.readUInt32LE(h + o + 4), sz: b.readUInt32LE(h + o + 8) }), P = desc(80), X = desc(92);
  for (let i = 0; i < P.n && i < 4096; i++) {
    const e = P.at + i * P.sz, name = b.toString('latin1', e, e + 36).replace(/\0.*/s, ''), first = b.readUInt32LE(e + 40), n = b.readUInt32LE(e + 44), ex = Array.from({ length: n }, (_, k) => { const o = X.at + (first + k) * X.sz; return { size: n64(b, o) * 512, type: b.readUInt32LE(o + 8), at: n64(b, o + 12) * 512 }; }), size = ex.reduce((a, x) => a + x.size, 0);
    if (!size) continue;
    entries.push({ path: `${name}.img`, size, method: `${plural(n, 'extent')}`, read: () => { if (size > LIM) throw new C.CodecError(`partition too large (${(size / 2 ** 30).toFixed(1)} GiB)`); return Buffer.concat(ex.map((x) => (x.type ? Buffer.alloc(x.size) : b.subarray(x.at, x.at + x.size)))); } });
  }
  return { type: 'super', entries, notes: [`${plural(entries.length, 'dynamic partition')}`] };
}
// ---------- EROFS ----------
export function erofs(b: Buffer): Archive {
  const S = 1024;
  if (b.readUInt32LE(S) !== 0xe0f5e1e2) throw new C.CodecError('EROFS: signature');
  const bits = b[S + 12], bs = 2 ** bits, incompat = b.readUInt32LE(S + 80), meta = b.readUInt32LE(S + 40) * bs, rootNid = incompat & 0x80 ? b.readUInt16LE(S + 14) : b.readUInt16LE(S + 14), dirBits = bits + b[S + 90], pad0 = !!(incompat & 1), packed = n64(b, S + 96), entries: Entry[] = [], notes: string[] = [`${bs}-byte blocks, volume ${b.toString('latin1', S + 64, S + 80).replace(/\0.*/s, '') || 'unnamed'}`];
  interface Ino { nid: number; at: number; layout: number; mode: number; size: number; u: number; mtime?: number; body: number }
  const inode = (nid: number): Ino => { const at = meta + nid * 32, f = b.readUInt16LE(at), ext = f & 1, xc = b.readUInt16LE(at + 2); return { nid, at, layout: (f >> 1) & 7, mode: b.readUInt16LE(at + 4), size: ext ? n64(b, at + 8) : b.readUInt32LE(at + 8), u: b.readUInt32LE(at + 16), mtime: ext ? n64(b, at + 32) : undefined, body: at + (ext ? 64 : 32) + (xc ? 12 + (xc - 1) * 4 : 0) }; };
  const read = (i: Ino): Buffer => {
    if (i.size > LIM) throw new C.CodecError('file too large');
    if (i.layout === 0) return b.subarray(i.u * bs, i.u * bs + i.size);
    if (i.layout === 2) { const full = Math.floor(i.size / bs) * bs; return Buffer.concat([b.subarray(i.u * bs, i.u * bs + full), b.subarray(i.body, i.body + i.size - full)]); }
    if (i.layout === 4) { // chunked
      const fmt = i.u & 0xffff, cb = bits + (fmt & 31), cs = 2 ** cb, idx = !!(fmt & 32), es = idx ? 8 : 4, at = (i.body + es - 1) & ~(es - 1), out = Buffer.alloc(i.size);
      for (let k = 0; k * cs < i.size; k++) { const a = b.readUInt32LE(at + k * es + (idx ? 4 : 0)); if (a !== 0xffffffff) b.copy(out, k * cs, a * bs, Math.min(b.length, a * bs + Math.min(cs, i.size - k * cs))); }
      return out;
    }
    return zread(i);
  };
  /** Compressed file: full (1) or compact (3) indexes, LZ4, LZMA, DEFLATE or Zstandard clusters. */
  const zread = (i: Ino): Buffer => {
    const hd = (i.body + 7) & ~7, advise = b.readUInt16LE(hd + 4), alg = b[hd + 6], cbits = b[hd + 7], lb = 12 + (cbits & 7) + (bits - 12), L = 2 ** lb, out = Buffer.alloc(i.size), n = Math.ceil(i.size / L), tail = !!(advise & 8), frag = !!(advise & 0x20), idata = b.readUInt16LE(hd + 2);
    if (cbits & 0x80) { const pk = read(inode(packed)), off = b.readUInt32LE(hd) + (b.readUInt32LE(hd + 4) & 0x7fffffff) * 0; return Buffer.from(pk.subarray(off, off + i.size)); }
    interface Lc { type: number; ofs: number; d0: number; blk: number; cblk: number }
    const D0 = 0x800, lc: Lc[] = [], base = hd + 8;
    if (i.layout === 1) for (let k = 0; k < n; k++) { const o = base + 8 + k * 8, type = b.readUInt16LE(o) & 3, w = b.readUInt32LE(o + 4), d0 = w & 0xffff; lc.push({ type, ofs: type === 2 ? L : b.readUInt16LE(o + 2), d0: type === 2 ? d0 : 0, blk: w, cblk: type === 2 && d0 & D0 ? d0 & ~D0 : 0 }); }
    else {
      const total = n, i4 = Math.min(total, ((32 - (base % 32)) / 4) & 7), n2 = advise & 1 && i4 < total ? Math.floor((total - i4) / 16) * 16 : 0, lo = Math.max(lb, 12), big = !!(advise & 6);
      for (let k = 0; k < n; k++) {
        let pos = base, j = k, sh = 2;
        if (j >= i4) { pos += i4 * 4; j -= i4; if (j < n2) sh = 1; else { pos += n2 * 2; j -= n2; } }
        pos += j << sh;
        const vc = sh === 2 ? 2 : 16, pk = vc << sh, eb = ((pk - 4) * 8) / vc, st = base + i4 * 4 <= pos && sh === 1 ? base + i4 * 4 + Math.floor((pos - base - i4 * 4) / pk) * pk : Math.floor(pos / pk) * pk, x0 = (pos - st) >> sh;
        const dec = (x: number): [number, number] => { const bp = eb * x, q = st + (bp >> 3), w = ((b[q] ?? 0) | ((b[q + 1] ?? 0) << 8) | ((b[q + 2] ?? 0) << 16) | ((b[q + 3] ?? 0) << 24)) >>> (bp & 7); return [w & ((1 << lo) - 1), (w >>> lo) & 3]; };
        const [v, type] = dec(x0);
        if (type === 2) {
          let d0 = v, cblk = 0;
          if (v & D0) { cblk = v & ~D0; d0 = 1; } else if (x0 + 1 === vc) { const [pv, pt] = dec(x0 - 1); d0 = (pt !== 2 ? 0 : pv & D0 ? 1 : pv) + 1; }
          lc.push({ type, ofs: L, d0, blk: 0, cblk });
          continue;
        }
        let nb: number, x = x0;
        if (!big) { nb = 1; while (x > 0) { x--; const [pv, pt] = dec(x); if (pt === 2) x -= pv; if (x >= 0) nb++; } }
        else { nb = 0; while (x > 0) { x--; const [pv, pt] = dec(x); if (pt === 2) { if (pv & D0) { x--; nb += pv & ~D0; continue; } if (pv <= 1) break; x -= pv - 2; continue; } nb++; } }
        lc.push({ type, ofs: v, d0: 0, blk: (b.readUInt32LE(st + pk - 4) + nb) >>> 0, cblk: 0 });
      }
    }
    const heads: { la: number; l: Lc; k: number }[] = [];
    lc.forEach((l, k) => { if (l.type !== 2) heads.push({ la: k * L + l.ofs, l, k }); });
    if (heads.length && heads[0].la > 0 && heads[0].k === 0 && heads[0].l.ofs) heads[0].la = 0;
    heads.forEach((h, q) => {
      const start = Math.min(h.la, i.size), end = Math.min(i.size, heads[q + 1]?.la ?? i.size), want = end - start, last = q === heads.length - 1;
      if (want <= 0) return;
      let src: Buffer;
      if (last && frag) { const pk = read(inode(packed)), off = b.readUInt32LE(hd); pk.copy(out, start, off, off + want); return; }
      if (last && tail) { const ie = i.layout === 1 ? base + 8 + n * 8 : base + (() => { const i4 = Math.min(n, ((32 - (base % 32)) / 4) & 7), n2 = advise & 1 && i4 < n ? Math.floor((n - i4) / 16) * 16 : 0; return i4 * 4 + n2 * 2 + (n - i4 - n2) * 4; })(); src = b.subarray(ie, ie + idata); }
      else { const nx = lc[h.k + 1], nb = nx?.type === 2 && nx.cblk ? nx.cblk : Math.max(1, 2 ** (lb - bits) > 1 && !(advise & (h.l.type === 3 ? 4 : 2)) ? 2 ** (lb - bits) : 1); src = b.subarray(h.l.blk * bs, (h.l.blk + nb) * bs); }
      if (h.l.type === 0) { // plain
        const o = advise & 0x10 ? start % bs : 0;
        if (o && src.length >= bs) { const rot = Buffer.concat([src.subarray(o), src.subarray(0, o)]); rot.copy(out, start, 0, want); } else (src.length > want && pad0 && !(last && tail) && i.layout === 1 ? src : src).copy(out, start, 0, want);
        return;
      }
      const a = h.l.type === 3 ? alg >> 4 : alg & 15;
      let s = src;
      if (pad0 && a !== 3) { let z = 0; while (z < s.length && !s[z]) z++; s = s.subarray(z); }
      let d: Buffer;
      switch (a) { case 0: d = lz4Tolerant(s, want); break; case 1: d = C.lzmaRaw(s, ~s[0] & 255, want); break; case 2: d = C.inflateTolerant(s, 'raw'); break; case 3: { let e = s.length; while (e > 0 && !s[e - 1]) e--; d = C.zstd(s.subarray(0, e)); break; } default: throw new C.CodecError(`EROFS: compression ${a}`); }
      d.copy(out, start, 0, want);
    });
    return out;
  };
  const seen = new Set<number>(), wg = new WalkGaps(60, 400_000);
  const walk = (nid: number, path: string, d: number): void => {
    if (!wg.enter(d, entries.length) || wg.again(seen, nid)) return;
    const data = read(inode(nid)), ds = 2 ** dirBits;
    for (let p = 0; p < data.length; p += ds) {
      const bl = data.subarray(p, p + ds);
      if (bl.length < 12) break;
      const cnt = bl.readUInt16LE(8) / 12;
      for (let k = 0; k < cnt; k++) {
        const o = k * 12, id = n64(bl, o), no = bl.readUInt16LE(o + 8), ne = k + 1 < cnt ? bl.readUInt16LE(o + 20) : bl.length, name = bl.toString('utf8', no, ne).replace(/\0.*/s, '');
        if (!name || name === '.' || name === '..') continue;
        const q = path ? `${path}/${name}` : name;
        let x: Ino;
        try { x = inode(id); } catch { continue; }
        const t = x.mode & 0xf000;
        if (t === 0x4000) { entries.push({ path: q, size: 0, dir: true, mode: x.mode, read: none }); try { walk(id, q, d + 1); } catch (e: any) { notes.push(`${q}: ${e.message}`); } }
        else if (t === 0xa000) { let l = '?'; try { l = read(x).toString('utf8'); } catch { /* unreadable link */ } entries.push({ path: q, size: 0, link: l, mode: x.mode, read: none }); }
        else if (t === 0x8000) entries.push({ path: q, size: x.size, mode: x.mode, mtime: x.mtime, method: x.layout === 1 || x.layout === 3 ? 'compressed' : undefined, read: () => read(x) });
        else wg.other++;
      }
    }
  };
  walk(rootNid, '', 0);
  return { type: 'erofs', entries, notes: [...notes, ...wg.notes()] };
}
/** LZ4 block whose output can be longer than wanted: stop at “want”. */
function lz4Tolerant(s: Buffer, want: number): Buffer {
  const out = Buffer.alloc(want);
  let p = 0, o = 0;
  while (p < s.length && o < want) {
    const t = s[p++];
    let n = t >> 4;
    if (n === 15) { let x: number; do { x = s[p++] ?? 0; n += x; } while (x === 255); }
    const k = Math.min(n, want - o, s.length - p);
    s.copy(out, o, p, p + k);
    o += k; p += n;
    if (p + 2 > s.length || o >= want) break;
    const d = s[p] | (s[p + 1] << 8);
    p += 2;
    if (!d || d > o) throw new C.CodecError('LZ4: invalid distance');
    let m = t & 15;
    if (m === 15) { let x: number; do { x = s[p++] ?? 0; m += x; } while (x === 255); }
    for (m += 4; m > 0 && o < want; m--, o++) out[o] = out[o - d];
  }
  return out;
}
// ---------- vendor_boot, DTBO, backup ----------
export function vendorBoot(b: Buffer): Archive {
  const ver = b.readUInt32LE(8), ps = b.readUInt32LE(12), rs = b.readUInt32LE(24), hs = b.readUInt32LE(2096), ds = b.readUInt32LE(2100), up = (n: number) => Math.ceil(n / ps) * ps, entries: Entry[] = [], cmd = b.toString('latin1', 28, 28 + 2048).replace(/\0.*/s, ''), name = b.toString('latin1', 2080, 2096).replace(/\0.*/s, '');
  const rAt = up(hs), dAt = rAt + up(rs);
  if (ver >= 4) { const ts = b.readUInt32LE(2112), tn = b.readUInt32LE(2116), te = b.readUInt32LE(2120), bc = b.readUInt32LE(2124), tab = dAt + up(ds); for (let i = 0; i < tn && i < 64; i++) { const e = tab + i * te, sz = b.readUInt32LE(e), of = b.readUInt32LE(e + 4), nm = b.toString('latin1', e + 12, e + 44).replace(/\0.*/s, ''); entries.push({ path: `ramdisk_${nm || i}.cpio`, size: sz, read: () => b.subarray(rAt + of, rAt + of + sz) }); } if (bc) { const at = tab + up(ts); entries.push({ path: 'bootconfig.txt', size: bc, read: () => b.subarray(at, at + bc) }); } }
  else entries.push({ path: 'ramdisk.cpio', size: rs, read: () => b.subarray(rAt, rAt + rs) });
  if (ds) entries.push({ path: 'dtb.bin', size: ds, read: () => b.subarray(dAt, dAt + ds) });
  return { type: 'vendorboot', entries, notes: [`version ${ver}`, ...(name ? [`product ${name}`] : []), ...(cmd ? [`command line: ${cmd}`] : [])] };
}
export function dtbo(b: Buffer): Archive { const es = b.readUInt32BE(12), n = b.readUInt32BE(16), at = b.readUInt32BE(20), entries: Entry[] = []; for (let i = 0; i < n && i < 4096; i++) { const e = at + i * es, sz = b.readUInt32BE(e), of = b.readUInt32BE(e + 4); entries.push({ path: `dt${i}_${b.readUInt32BE(e + 8).toString(16)}_${b.readUInt32BE(e + 12).toString(16)}.dtb`, size: sz, read: () => b.subarray(of, of + sz) }); } return { type: 'dtbo', entries, notes: [] }; }
/** “adb backup” backup, encrypted or not. */
export function adbBackup(b: Buffer, password?: string): Archive {
  const lines: string[] = [];
  let p = 0;
  const line = () => { const e = b.indexOf(10, p); if (e < 0) throw new C.CodecError('truncated adb backup'); const s = b.toString('utf8', p, e); p = e + 1; lines.push(s); return s; };
  line();
  const ver = line(), comp = line() === '1', enc = line();
  let d: Buffer;
  if (enc === 'none') d = b.subarray(p);
  else {
    const us = Buffer.from(line(), 'hex'), ck = Buffer.from(line(), 'hex'), rounds = Number(line()), iv = Buffer.from(line(), 'hex'), blob = Buffer.from(line(), 'hex');
    if (password === undefined) throw new C.CodecError('encrypted backup: give the password (password)');
    const k = pbkdf2Sync(Buffer.from(password, 'utf8'), us, rounds, 32, 'sha1'), c = createDecipheriv('aes-256-cbc', k, iv);
    let m: Buffer;
    try { m = Buffer.concat([c.update(blob), c.final()]); } catch { throw new C.CodecError('wrong password'); }
    let q = 0;
    const part = () => { const n = m[q++], x = m.subarray(q, q + n); q += n; return x; }, miv = part(), mk = part();
    void ck;
    const e = createDecipheriv('aes-256-cbc', mk, miv);
    d = Buffer.concat([e.update(b.subarray(p)), e.final()]);
  }
  const at = d;
  return { type: 'ab', entries: [{ path: 'backup.tar', size: comp ? 0 : at.length, method: comp ? 'zlib' : 'raw', read: () => (comp ? C.inflateTolerant(at, 'zlib') : at) }], notes: [`version ${ver}`, enc === 'none' ? 'plain' : enc] };
}
