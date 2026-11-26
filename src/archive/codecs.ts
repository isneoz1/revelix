// Décompresseurs sans dépendance : LZMA/LZMA2/XZ, bzip2, LZ4 ; gzip, zlib, deflate, brotli et zstd via Node.
import zlib from 'node:zlib';

const MAX = 1 << 30;
export class CodecError extends Error {}

// ---------- LZMA ----------
class RangeDec {
  b: Uint8Array; p: number; range = 0xffffffff; code = 0;
  constructor(b: Uint8Array, p: number) { this.b = b; this.p = p + 1; for (let i = 0; i < 4; i++) this.code = ((this.code << 8) | this.b[this.p++]) >>> 0; }
  norm() { if (this.range < 0x1000000) { this.range = (this.range << 8) >>> 0; this.code = ((this.code << 8) | (this.b[this.p++] ?? 0)) >>> 0; } }
  bit(pr: Uint16Array, i: number): number {
    const bound = (this.range >>> 11) * pr[i];
    let r: number;
    if (this.code < bound) { this.range = bound; pr[i] += (2048 - pr[i]) >> 5; r = 0; } else { this.range = (this.range - bound) >>> 0; this.code = (this.code - bound) >>> 0; pr[i] -= pr[i] >> 5; r = 1; }
    this.norm();
    return r;
  }
  direct(n: number): number { let r = 0; for (; n > 0; n--) { this.range >>>= 1; this.code = (this.code - this.range) >>> 0; const t = 0 - (this.code >>> 31); this.code = (this.code + (this.range & t)) >>> 0; this.norm(); r = ((r << 1) + t + 1) >>> 0; } return r; }
  tree(pr: Uint16Array, o: number, n: number): number { let m = 1; for (let i = 0; i < n; i++) m = (m << 1) + this.bit(pr, o + m); return m - (1 << n); }
  rtree(pr: Uint16Array, o: number, n: number): number { let m = 1, s = 0; for (let i = 0; i < n; i++) { const b = this.bit(pr, o + m); m = (m << 1) + b; s |= b << i; } return s; }
}
export class Lzma {
  lc = 3; lp = 0; pb = 2; out: Buffer = Buffer.alloc(1 << 16); n = 0; dictStart = 0; state = 0; rep = [0, 0, 0, 0];
  lit!: Uint16Array; isMatch!: Uint16Array; isRep!: Uint16Array; isRep0!: Uint16Array; isRep1!: Uint16Array; isRep2!: Uint16Array; isRep0L!: Uint16Array; posSlot!: Uint16Array; posDec!: Uint16Array; align!: Uint16Array; len!: Uint16Array; repLen!: Uint16Array;
  props(d: number) { if (d >= 225) throw new CodecError('LZMA : propriétés invalides'); this.lc = d % 9; d = Math.floor(d / 9); this.lp = d % 5; this.pb = Math.floor(d / 5); }
  reset() { const m = (n: number) => new Uint16Array(n).fill(1024); this.state = 0; this.rep = [0, 0, 0, 0]; this.lit = m(0x300 << (this.lc + this.lp)); this.isMatch = m(192); this.isRep = m(12); this.isRep0 = m(12); this.isRep1 = m(12); this.isRep2 = m(12); this.isRep0L = m(192); this.posSlot = m(256); this.posDec = m(115); this.align = m(16); this.len = m(2 + 128 + 128 + 256); this.repLen = m(2 + 128 + 128 + 256); }
  put(b: number) { if (this.n >= this.out.length) { if (this.n >= MAX) throw new CodecError('LZMA : sortie trop grande'); const g = Buffer.alloc(this.out.length * 2); this.out.copy(g); this.out = g; } this.out[this.n++] = b; }
  length(rc: RangeDec, pr: Uint16Array, ps: number): number { if (!rc.bit(pr, 0)) return rc.tree(pr, 2 + ps * 8, 3); if (!rc.bit(pr, 1)) return 8 + rc.tree(pr, 130 + ps * 8, 3); return 16 + rc.tree(pr, 258, 8); }
  /** Décode jusqu'à `size` octets (ou marqueur de fin si size < 0). */
  decode(rc: RangeDec, size: number, soft = false): void {
    const stop = size < 0 ? Infinity : this.n + size, pm = (1 << this.pb) - 1, lm = (1 << this.lp) - 1;
    while (this.n < stop) {
      if (rc.p > rc.b.length) { if (soft) return; if (rc.p > rc.b.length + 8) throw new CodecError('LZMA : flux tronqué'); }
      const ps = this.n & pm;
      if (!rc.bit(this.isMatch, this.state * 16 + ps)) {
        const prev = this.n > this.dictStart ? this.out[this.n - 1] : 0, o = 0x300 * (((this.n & lm) << this.lc) + (prev >> (8 - this.lc)));
        let sym = 1;
        if (this.state >= 7) { let mb = this.out[this.n - this.rep[0] - 1]; do { const mbit = (mb >> 7) & 1; mb <<= 1; const b = rc.bit(this.lit, o + ((1 + mbit) << 8) + sym); sym = (sym << 1) | b; if (mbit !== b) break; } while (sym < 0x100); }
        while (sym < 0x100) sym = (sym << 1) | rc.bit(this.lit, o + sym);
        this.put(sym & 0xff);
        this.state = this.state < 4 ? 0 : this.state < 10 ? this.state - 3 : this.state - 6;
        continue;
      }
      let len: number;
      if (rc.bit(this.isRep, this.state)) {
        if (!rc.bit(this.isRep0, this.state)) {
          if (!rc.bit(this.isRep0L, this.state * 16 + ps)) { this.state = this.state < 7 ? 9 : 11; if (this.rep[0] >= this.n) throw new CodecError('LZMA : distance invalide'); this.put(this.out[this.n - this.rep[0] - 1]); continue; }
        } else {
          let d: number;
          if (!rc.bit(this.isRep1, this.state)) d = this.rep[1]; else { if (!rc.bit(this.isRep2, this.state)) d = this.rep[2]; else { d = this.rep[3]; this.rep[3] = this.rep[2]; } this.rep[2] = this.rep[1]; }
          this.rep[1] = this.rep[0]; this.rep[0] = d;
        }
        len = this.length(rc, this.repLen, ps);
        this.state = this.state < 7 ? 8 : 11;
      } else {
        this.rep[3] = this.rep[2]; this.rep[2] = this.rep[1]; this.rep[1] = this.rep[0];
        len = this.length(rc, this.len, ps);
        this.state = this.state < 7 ? 7 : 10;
        const slot = rc.tree(this.posSlot, Math.min(len, 3) * 64, 6);
        if (slot < 4) this.rep[0] = slot;
        else { const nd = (slot >> 1) - 1; let d = ((2 | (slot & 1)) << nd) >>> 0; if (slot < 14) d += rc.rtree(this.posDec, d - slot, nd); else { d = (d + rc.direct(nd - 4) * 16) >>> 0; d = (d + rc.rtree(this.align, 0, 4)) >>> 0; } this.rep[0] = d; }
        if (this.rep[0] === 0xffffffff) { if (size < 0 || soft) return; throw new CodecError('LZMA : fin inattendue'); }
      }
      if (this.rep[0] >= this.n) throw new CodecError('LZMA : distance invalide');
      for (len += 2; len > 0 && this.n < stop; len--) this.put(this.out[this.n - this.rep[0] - 1]);
    }
  }
  result() { return this.out.subarray(0, this.n); }
}
/** Flux .lzma (« LZMA alone »). */
export function lzmaAlone(b: Uint8Array, knownSize?: number): Buffer {
  const d = new Lzma(), dv = new DataView(b.buffer, b.byteOffset);
  d.props(b[0]);
  const lo = dv.getUint32(5, true), hi = dv.getUint32(9, true);
  const size = knownSize ?? (lo === 0xffffffff && hi === 0xffffffff ? -1 : hi * 4294967296 + lo);
  if (size > MAX) throw new CodecError('LZMA : taille annoncée excessive');
  d.reset();
  d.decode(new RangeDec(b, 13), size);
  return d.result();
}
/** Fin et taille d'un flux « LZMA alone ». */
export function lzmaAloneEnd(b: Uint8Array): { end: number; size: number } {
  const d = new Lzma(), dv = new DataView(b.buffer, b.byteOffset), lo = dv.getUint32(5, true), hi = dv.getUint32(9, true), size = lo === 0xffffffff && hi === 0xffffffff ? -1 : hi * 4294967296 + lo;
  d.props(b[0]);
  if (size > MAX || d.lc + d.lp > 4) throw new CodecError('LZMA');
  d.reset();
  const rc = new RangeDec(b, 13);
  d.decode(rc, size);
  // Taille annoncée : un marqueur de fin facultatif peut suivre
  return { end: rc.p, size: d.n };
}
/** LZMA brut avec propriétés séparées (ZIP méthode 14, SquashFS ancien…). */
export function lzmaRaw(b: Uint8Array, props: number, size: number): Buffer { const d = new Lzma(); d.props(props); d.reset(); d.decode(new RangeDec(b, 0), size); return d.result(); }
/** LZMA nu de taille inconnue (au plus « max » octets) : s'arrête quand l'entrée est épuisée. */
export function lzmaUntil(b: Uint8Array, props: number, max: number): Buffer {
  if (b.length < 6) throw new CodecError('LZMA : trop court');
  const d = new Lzma();
  d.props(props);
  if (d.lc + d.lp > 4) throw new CodecError('LZMA : propriétés invalides');
  d.reset();
  const rc = new RangeDec(b, 0);
  if (b[0] !== 0) throw new CodecError('LZMA : début invalide');
  try { d.decode(rc, max, true); } catch (e) { if (rc.p < b.length) throw e; }
  if (!d.n || rc.p < b.length - 8) throw new CodecError('LZMA : flux incohérent');
  return d.result();
}
export function lzma2(b: Uint8Array, p = 0): { data: Buffer; end: number } {
  const d = new Lzma();
  let ready = false;
  for (;;) {
    const c = b[p++];
    if (c === undefined) throw new CodecError('LZMA2 tronqué');
    if (c === 0) break;
    if (c < 0x80) { if (c > 2) throw new CodecError('LZMA2 : contrôle invalide'); const n = ((b[p] << 8) | b[p + 1]) + 1; p += 2; if (c === 1) d.dictStart = d.n; for (let i = 0; i < n; i++) d.put(b[p + i]); p += n; continue; }
    const un = (((c & 0x1f) << 16) | (b[p] << 8) | b[p + 1]) + 1, cn = ((b[p + 2] << 8) | b[p + 3]) + 1;
    p += 4;
    if (c >= 0xc0) { d.props(b[p++]); }
    if (c >= 0xe0) d.dictStart = d.n;
    if (c >= 0xa0 || !ready) { d.reset(); ready = true; }
    d.decode(new RangeDec(b, p), un);
    p += cn;
  }
  return { data: d.result(), end: p };
}
/** Filtres de branchement des autres processeurs, fournis par lz.ts. */
let extraFilter: ((id: number, d: Buffer, props: Uint8Array) => Buffer) | null = null;
export function setXzFilters(f: typeof extraFilter) { extraFilter = f; }
export function xz(b: Uint8Array): Buffer {
  if (b[0] !== 0xfd || b[1] !== 0x37) throw new CodecError('XZ : signature absente');
  const out: Buffer[] = [];
  const ck = [0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64][b[7] & 0xf];
  let p = 12;
  while (p < b.length && b[p] !== 0) {
    const hs = (b[p] + 1) * 4, flags = b[p + 1], nf = (flags & 3) + 1;
    let q = p + 2;
    const vli = () => { let r = 0, s = 1; for (;;) { const x = b[q++]; r += (x & 0x7f) * s; if (!(x & 0x80)) return r; s *= 128; } };
    if (flags & 0x40) vli();
    if (flags & 0x80) vli();
    const filters: { id: number; props: Uint8Array }[] = [];
    for (let i = 0; i < nf; i++) { const id = vli(), n = vli(); filters.push({ id, props: b.subarray(q, q + n) }); q += n; }
    const start = p + hs, r = lzma2(b, start);
    let data = r.data;
    for (const f of filters.slice(0, -1).reverse()) { if (f.id === 3) data = delta(data, f.props[0] + 1); else if (f.id === 4) data = bcjX86(data); else if (extraFilter) data = extraFilter(f.id, data, f.props); else throw new CodecError(`XZ : filtre ${f.id}`); }
    out.push(Buffer.from(data));
    p = start + Math.ceil((r.end - start) / 4) * 4 + ck;
  }
  return Buffer.concat(out);
}
function delta(b: Buffer, d: number): Buffer { const o = Buffer.from(b); for (let i = d; i < o.length; i++) o[i] = (o[i] + o[i - d]) & 0xff; return o; }
export function bcjX86(src: Buffer): Buffer {
  const b = Buffer.from(src);
  let prevMask = 0, prevPos = -5;
  const ok = [true, true, true, false, true, false, false, false], bitn = [0, 1, 2, 2, 3, 3, 3, 3];
  for (let i = 0; i + 5 <= b.length; i++) {
    if ((b[i] & 0xfe) !== 0xe8) continue;
    const gap = i - prevPos;
    prevPos = i;
    if (gap > 5 - 0 && gap > 4) prevMask = 0; else { prevMask = (prevMask << (gap - 1)) & 7; if (prevMask !== 0) { const t = b[i + 4 - bitn[prevMask]]; if (!ok[prevMask] || t === 0 || t === 0xff) { prevMask = ((prevMask << 1) & 7) | 1; continue; } } }
    if (b[i + 4] === 0 || b[i + 4] === 0xff) {
      let v = b.readUInt32LE(i + 1), d: number;
      for (;;) { d = (v - (i + 5)) >>> 0; if (prevMask === 0) break; const k = bitn[prevMask] * 8, t = (d >>> (24 - k)) & 0xff; if (!(t === 0 || t === 0xff)) break; v = (d ^ ((1 << (32 - k)) - 1)) >>> 0; }
      d &= 0x1ffffff; d = (d | (0 - (d & 0x1000000))) >>> 0;
      b.writeUInt32LE(d, i + 1);
      i += 4;
      prevPos = i - 4 + 4;
      prevMask = 0;
    } else prevMask = ((prevMask << 1) & 7) | 1;
  }
  return b;
}

// ---------- bzip2 ----------
/** Position de fin du dernier flux lu par bunzip2. */
let bzEnd = 0;
export function bunzip2End(b: Uint8Array): number { bunzip2(b); return bzEnd; }
export function bunzip2(b: Uint8Array): Buffer {
  let bp = 0;
  const bits = (n: number): number => { let r = 0; for (; n > 0; ) { const av = 8 - (bp & 7), t = Math.min(av, n); r = r * 2 ** t + ((b[bp >> 3] >> (av - t)) & ((1 << t) - 1)); bp += t; n -= t; if (bp >> 3 > b.length) throw new CodecError('bzip2 tronqué'); } return r; };
  const out: Buffer[] = [];
  let total = 0;
  if (b[0] !== 0x42 || b[1] !== 0x5a || b[2] !== 0x68) throw new CodecError('bzip2 : signature absente');
  for (;;) {
    const lvl = b[(bp >> 3) + 3] - 48;
    bp += 32;
    for (;;) {
      const m1 = bits(24), m2 = bits(24);
      bits(32);
      if (m1 === 0x177245 && m2 === 0x385090) { bp = (bp + 7) & ~7; break; }
      if (m1 !== 0x314159 || m2 !== 0x265359) throw new CodecError('bzip2 : bloc invalide');
      bits(1);
      const orig = bits(24), used: number[] = [], big = bits(16);
      for (let i = 0; i < 16; i++) if (big & (0x8000 >> i)) { const s = bits(16); for (let j = 0; j < 16; j++) if (s & (0x8000 >> j)) used.push(i * 16 + j); }
      const ng = bits(3), ns = bits(15), mtf = Array.from({ length: ng }, (_, i) => i), sel = new Uint8Array(ns);
      for (let i = 0; i < ns; i++) { let j = 0; while (bits(1)) if (++j >= ng) throw new CodecError('bzip2 : sélecteur invalide'); const v = mtf.splice(j, 1)[0]; mtf.unshift(v); sel[i] = v; }
      const al = used.length + 2, tabs: { limit: number[]; base: number[]; perm: number[]; min: number }[] = [];
      for (let g = 0; g < ng; g++) {
        const len: number[] = [];
        let c = bits(5);
        for (let i = 0; i < al; i++) { while (bits(1)) c += bits(1) ? -1 : 1; if (c < 1 || c > 20) throw new CodecError('bzip2 : longueur invalide'); len.push(c); }
        const min = Math.min(...len), max = Math.max(...len), perm: number[] = [], cnt = new Array(max + 2).fill(0);
        for (let l = min; l <= max; l++) for (let i = 0; i < al; i++) if (len[i] === l) perm.push(i);
        for (const l of len) cnt[l]++;
        const limit: number[] = [], base: number[] = [];
        let code = 0, idx = 0;
        for (let l = min; l <= max; l++) { base[l] = idx - code; code += cnt[l]; idx += cnt[l]; limit[l] = code - 1; code <<= 1; }
        tabs.push({ limit, base, perm, min });
      }
      const tt = new Uint32Array(lvl * 100000), syms = used.slice(), ucount = new Uint32Array(256);
      let n = 0, run = 0, rb = 1, gi = 0, gl = 0, t = tabs[0];
      for (;;) {
        if (!gl) { t = tabs[sel[gi++]]; gl = 50; if (!t) throw new CodecError('bzip2 : sélecteur invalide'); }
        gl--;
        let l = t.min, v = bits(l);
        while (v > (t.limit[l] ?? -1)) { l++; v = v * 2 + bits(1); if (l > 20) throw new CodecError('bzip2 : code invalide'); }
        const s = t.perm[t.base[l] + v];
        if (s === undefined) throw new CodecError('bzip2 : code invalide');
        if (s < 2) { if (rb > 1 << 20) throw new CodecError('bzip2 : répétition invalide'); run += rb << s; rb <<= 1; continue; }
        if (run) { const c = syms[0]; if (n + run > tt.length) throw new CodecError('bzip2 : débordement'); ucount[c] += run; while (run--) tt[n++] = c; run = 0; rb = 1; }
        if (s === al - 1) break;
        const c = syms.splice(s - 1, 1)[0];
        syms.unshift(c);
        ucount[c]++;
        tt[n++] = c;
      }
      let sum = 0;
      const cum = new Uint32Array(256);
      for (let i = 0; i < 256; i++) { cum[i] = sum; sum += ucount[i]; }
      for (let i = 0; i < n; i++) tt[cum[tt[i] & 0xff]++] |= i << 8;
      if (orig >= n) throw new CodecError('bzip2 : origine invalide');
      let pos = tt[orig] >>> 8, buf = Buffer.alloc(n * 2 + 1024), o = 0, last = -1, rep = 0;
      for (let i = 0; i < n; i++) {
        const e = tt[pos], c = e & 0xff;
        pos = e >>> 8;
        const need = rep === 4 ? c : 1;
        if (o + need > buf.length) { const g2 = Buffer.alloc((o + need) * 2); buf.copy(g2, 0, 0, o); buf = g2; }
        if (rep === 4) { buf.fill(last, o, o + c); o += c; rep = 0; last = -1; } else { buf[o++] = c; if (c === last) rep++; else { last = c; rep = 1; } }
      }
      out.push(buf.subarray(0, o));
      total += o;
      if (total > MAX) throw new CodecError('bzip2 : sortie trop grande');
    }
    const q = bp >> 3;
    if (q + 10 < b.length && b[q] === 0x42 && b[q + 1] === 0x5a && b[q + 2] === 0x68 && b[q + 4] === 0x31 && b[q + 5] === 0x41) continue;
    bzEnd = q;
    break;
  }
  return Buffer.concat(out);
}

// ---------- LZ4 ----------
export function lz4Block(b: Uint8Array, size: number, dict?: Buffer): Buffer {
  const pre = dict?.length ?? 0, out = Buffer.alloc(pre + size);
  dict?.copy(out);
  let i = 0, o = pre;
  while (i < b.length) {
    const t = b[i++];
    let n = t >> 4;
    if (n === 15) { let x: number; do { x = b[i++]; n += x; } while (x === 255); }
    if (o + n > out.length) throw new CodecError('LZ4 : débordement');
    out.set(b.subarray(i, i + n), o); i += n; o += n;
    if (i >= b.length) break;
    const off = b[i] | (b[i + 1] << 8);
    i += 2;
    if (!off || off > o) throw new CodecError('LZ4 : décalage invalide');
    n = t & 15;
    if (n === 15) { let x: number; do { x = b[i++]; n += x; } while (x === 255); }
    n += 4;
    if (o + n > out.length) n = out.length - o;
    for (let k = 0; k < n; k++, o++) out[o] = out[o - off];
  }
  return out.subarray(pre, o);
}
export function lz4Frame(b: Uint8Array): Buffer {
  const dv = new DataView(b.buffer, b.byteOffset, b.length), out: Buffer[] = [];
  if (dv.getUint32(0, true) === 0x184c2102) { let p = 4; while (p + 4 <= b.length) { const n = dv.getUint32(p, true); p += 4; if (n === 0x184c2102) continue; if (!n || p + n > b.length) break; out.push(Buffer.from(lz4Block(b.subarray(p, p + n), 8 << 20))); p += n; } return Buffer.concat(out); }
  const flg = b[4], bd = b[5], max = [0, 0, 0, 0, 65536, 262144, 1048576, 4194304][(bd >> 4) & 7];
  let p = 6 + (flg & 8 ? 8 : 0) + (flg & 1 ? 4 : 0) + 1, total = 0, dict: Buffer | undefined;
  while (p + 4 <= b.length) {
    const n = dv.getUint32(p, true);
    p += 4;
    if (!n) break;
    const len = n & 0x7fffffff, raw = b.subarray(p, p + len);
    const d = n >>> 31 ? Buffer.from(raw) : lz4Block(raw, max, flg & 0x20 ? undefined : dict);
    out.push(Buffer.from(d));
    if (!(flg & 0x20)) dict = Buffer.concat([dict ?? Buffer.alloc(0), d]).subarray(-65536);
    total += d.length;
    if (total > MAX) throw new CodecError('LZ4 : sortie trop grande');
    p += len + (flg & 0x10 ? 4 : 0);
  }
  return Buffer.concat(out);
}

const opt = { maxOutputLength: MAX };
/** Erreurs de zlib traduites. */
function wrap<T>(what: string, f: () => T): T {
  try { return f(); } catch (e: any) {
    const m = String(e?.message ?? e), why = /unexpected end|truncat/i.test(m) ? 'données tronquées' : /header check|signature|magic|prefix/i.test(m) ? 'en-tête invalide' : /data check/i.test(m) ? 'somme de contrôle fausse' : /larger than|too small|out of memory|maxOutput/i.test(m) ? 'sortie trop grande' : 'données invalides';
    throw new CodecError(`${what} : ${why}`);
  }
}
export const gunzip = (b: Uint8Array): Buffer => wrap('gzip', () => zlib.gunzipSync(b, opt));
export const inflate = (b: Uint8Array): Buffer => wrap('zlib', () => zlib.inflateSync(b, opt));
export const inflateRaw = (b: Uint8Array, dictionary?: Buffer): Buffer => wrap('deflate', () => zlib.inflateRawSync(b, dictionary?.length ? { ...opt, dictionary } : opt));
export const brotli = (b: Uint8Array): Buffer => wrap('Brotli', () => zlib.brotliDecompressSync(b, opt));
export const zstd = (b: Uint8Array): Buffer => wrap('Zstandard', () => (zlib as any).zstdDecompressSync(b, opt));
/** Décompresse une suite de flux gzip en ignorant ce qui suit. */
export function inflateTolerant(b: Uint8Array, kind: 'zlib' | 'raw' | 'gzip'): Buffer { const o: any = { ...opt, finishFlush: zlib.constants.Z_SYNC_FLUSH }; return wrap(kind === 'raw' ? 'deflate' : kind, () => (kind === 'zlib' ? zlib.inflateSync(b, o) : kind === 'gzip' ? zlib.gunzipSync(b, o) : zlib.inflateRawSync(b, o))); }

/** Snappy brut (longueur puis littéraux et copies). */
export function snappy(b: Uint8Array): Buffer {
  let p = 0, n = 0, m = 1;
  for (let i = 0; i < 5; i++) { const c = b[p++]; if (c === undefined) throw new CodecError('Snappy : données tronquées'); n += (c & 127) * m; if (c < 128) break; m *= 128; }
  if (n > 2 ** 31 - 1 || n > b.length * 64 + 4096) throw new CodecError('Snappy : longueur annoncée invraisemblable');
  const out = Buffer.allocUnsafe(n);
  let o = 0;
  while (p < b.length && o < n) {
    const t = b[p++];
    if (!(t & 3)) {
      let l = t >> 2;
      if (l >= 60) { const k = l - 59; l = 0; for (let i = 0; i < k; i++) l += (b[p++] ?? 0) * 2 ** (8 * i); }
      l++;
      if (p + l > b.length || o + l > n) throw new CodecError('Snappy : littéral hors limites');
      out.set(b.subarray(p, p + l), o); o += l; p += l;
    } else {
      let l: number, off: number;
      if ((t & 3) === 1) { l = 4 + ((t >> 2) & 7); off = ((t >> 5) << 8) | b[p++]; } else if ((t & 3) === 2) { l = (t >> 2) + 1; off = b[p] | (b[p + 1] << 8); p += 2; } else { l = (t >> 2) + 1; off = (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0; p += 4; }
      if (!off || off > o || o + l > n || p > b.length) throw new CodecError('Snappy : copie hors limites');
      for (let i = 0; i < l; i++, o++) out[o] = out[o - off];
    }
  }
  if (o !== n) throw new CodecError('Snappy : données tronquées');
  return out;
}
/** Snappy encadré (« sNaPpY »). */
export function snappyFramed(b: Uint8Array): Buffer {
  const out: Buffer[] = [], d = Buffer.from(b.buffer, b.byteOffset, b.length);
  for (let p = 0; p + 4 <= d.length;) { const t = d[p], n = d.readUIntLE(p + 1, 3), c = d.subarray(p + 4, p + 4 + n); if (p + 4 + n > d.length) throw new CodecError('Snappy : cadre tronqué'); if (t === 0) out.push(snappy(c.subarray(4))); else if (t === 1) out.push(c.subarray(4)); else if (t >= 2 && t <= 0x7f) throw new CodecError('Snappy : cadre réservé'); p += 4 + n; }
  return Buffer.concat(out);
}
