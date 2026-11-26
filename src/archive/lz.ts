// Décompresseurs d'archives : Huffman canonique, LZX, XPRESS, LZNT1, LZH (LHA, ARJ), LZW (.Z), SZDD, ADC, BCJ2 et filtres de branchement.
import { CodecError, setXzFilters } from './codecs.ts';

/** Arbre de Huffman canonique, code de poids fort d'abord ; table directe puis recherche par longueur. */
export class Huff {
  readonly #fast: Int32Array; readonly #bits: number; readonly #first = new Int32Array(18); readonly #count = new Int32Array(18); readonly #index = new Int32Array(18); readonly #sym: Uint16Array; readonly max: number; readonly empty: boolean; readonly only: number;
  constructor(len: ArrayLike<number>, n = len.length, fastBits = 10) {
    let max = 0, used = 0, last = -1;
    for (let i = 0; i < n; i++) { const l = len[i]; if (l) { this.#count[l]++; used++; last = i; if (l > max) max = l; } }
    this.max = max; this.empty = !used; this.only = used === 1 ? last : -1;
    let code = 0, idx = 0;
    for (let l = 1; l <= max; l++) { this.#first[l] = code; this.#index[l] = idx; code = (code + this.#count[l]) << 1; idx += this.#count[l]; }
    this.#sym = new Uint16Array(used);
    const at = this.#index.slice();
    for (let i = 0; i < n; i++) if (len[i]) this.#sym[at[len[i]]++] = i;
    const fb = this.#bits = Math.min(fastBits, max || 1);
    this.#fast = new Int32Array(1 << fb).fill(-1);
    for (let l = 1; l <= fb; l++) for (let k = 0; k < this.#count[l]; k++) { const c = (this.#first[l] + k) << (fb - l), v = (this.#sym[this.#index[l] + k] << 5) | l; for (let j = 0; j < 1 << (fb - l) && c + j < this.#fast.length; j++) this.#fast[c + j] = v; }
  }
  /** Symbole et longueur à partir des 16 prochains bits : (symbole << 5) | longueur, ou -1. */
  look(w16: number): number {
    const f = this.#fast[w16 >> (16 - this.#bits)];
    if (f >= 0) return f;
    for (let l = this.#bits + 1; l <= this.max; l++) { const c = (w16 >> (16 - l)) - this.#first[l]; if (c >= 0 && c < this.#count[l]) return (this.#sym[this.#index[l] + c] << 5) | l; }
    return -1;
  }
}
/** Lecture de bits, poids fort d'abord, depuis des octets. */
export class BitsMsb {
  readonly b: Uint8Array; pos: number; readonly end: number;
  constructor(b: Uint8Array, start = 0, end = b.length) { this.b = b; this.pos = start * 8; this.end = end * 8; }
  peek16(): number { const p = this.pos >> 3, s = this.pos & 7, b = this.b, v = ((b[p] ?? 0) << 16) | ((b[p + 1] ?? 0) << 8) | (b[p + 2] ?? 0); return (v >> (8 - s)) & 0xffff; }
  get(n: number): number { let v = 0; while (n > 16) { v = v * 65536 + this.get(16); n -= 16; } if (n) { v = v * 2 ** n + (this.peek16() >> (16 - n)); this.pos += n; } return v; }
  sym(h: Huff): number { const r = h.look(this.peek16()); if (r < 0) throw new CodecError('code de Huffman invalide'); this.pos += r & 31; return r >> 5; }
  get over() { return this.pos > this.end + 64; }
}
/** Lecture de bits, poids fort d'abord, depuis des mots de 16 bits petit-boutistes. */
class BitsW16 {
  readonly b: Uint8Array; p: number; readonly end: number; #v = 0; n = 0;
  constructor(b: Uint8Array, start: number, end: number) { this.b = b; this.p = start; this.end = end; }
  fill(k: number) { while (this.n < k) { const w = (this.b[this.p] ?? 0) | ((this.b[this.p + 1] ?? 0) << 8); this.p += 2; if (this.p > this.end + 64) throw new CodecError('flux épuisé'); this.#v = ((this.#v << 16) | w) >>> 0; this.n += 16; if (this.n > 32) throw new CodecError('tampon de bits'); } }
  peek(k: number): number { if (!k) return 0; this.fill(k); return k === 32 ? this.#v : (this.#v >>> (this.n - k)) & (2 ** k - 1); }
  skip(k: number) { this.fill(k); this.n -= k; this.#v = this.n ? this.#v & (2 ** this.n - 1) : 0; }
  get(k: number): number { if (k > 16) { const h = this.get(k - 16); return h * 65536 + this.get(16); } const v = this.peek(k); this.skip(k); return v; }
  sym(h: Huff): number { const r = h.look(this.peek(16)); if (r < 0) throw new CodecError('code de Huffman invalide'); this.skip(r & 31); return r >> 5; }
  align() { this.n -= this.n % 16; if (this.n) this.#v &= 2 ** this.n - 1; }
  reset(p: number) { this.p = p; this.n = 0; this.#v = 0; }
}

// ---------- LZX ----------
const LZX_SLOTS: Record<number, number> = { 15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50 };
const LZX_EXTRA = new Uint8Array(51), LZX_BASE = new Uint32Array(51);
{ let j = 0; for (let i = 0; i < 51; i += 2) { LZX_EXTRA[i] = j; if (i + 1 < 51) LZX_EXTRA[i + 1] = j; if (i !== 0 && j < 17) j++; } let b = 0; for (let i = 0; i < 51; i++) { LZX_BASE[i] = b; b += 2 ** LZX_EXTRA[i]; } }
/** LZX : « chunks » sont les blocs compressés ; reset : arbres et distances remis à zéro à chaque bloc (WIM) ou conservés (CAB, CHM). */
export class Lzx {
  readonly win: number; readonly #main: number; #lens = new Uint8Array(512 + 400); #llens = new Uint8Array(250); #R = [1, 1, 1]; #out: Buffer; #final: Buffer; #started = false; #o = 0; #intel = -1; #type = 0; #left = 0; #hm: Huff | null = null; #hl: Huff | null = null; #ha: Huff | null = null; #first = true;
  readonly wim: boolean;
  constructor(wbits: number, size: number, wim = false) { this.win = 1 << wbits; this.#main = 256 + 8 * LZX_SLOTS[wbits]; this.#out = Buffer.alloc(size); this.#final = Buffer.alloc(size); this.wim = wim; }
  get output() { return this.#final; }
  get produced() { return this.#o; }
  #reset() { this.#lens.fill(0); this.#llens.fill(0); this.#R = [1, 1, 1]; this.#left = 0; this.#first = true; }
  #readLens(bs: BitsW16, t: Uint8Array, from: number, to: number) {
    const pl = new Uint8Array(20);
    for (let i = 0; i < 20; i++) pl[i] = bs.get(4);
    const h = new Huff(pl);
    for (let i = from; i < to;) {
      const z = bs.sym(h);
      if (z === 17) { let n = bs.get(4) + 4; while (n-- && i < to) t[i++] = 0; }
      else if (z === 18) { let n = bs.get(5) + 20; while (n-- && i < to) t[i++] = 0; }
      else if (z === 19) { let n = bs.get(1) + 4; const y = bs.sym(h); let v = t[i] - y; if (v < 0) v += 17; while (n-- && i < to) t[i++] = v; }
      else { let v = t[i] - z; if (v < 0) v += 17; t[i++] = v; }
    }
  }
  /** Décompresse un bloc (au plus « want » octets). */
  block(b: Uint8Array, start: number, end: number, want: number): void {
    const bs = new BitsW16(b, start, end), out = this.#out, base = this.#o, stop = Math.min(out.length, base + want);
    if (this.wim) this.#reset();
    if (this.#first) { this.#first = false; if (!this.wim) { if (bs.get(1)) this.#intel = bs.get(16) * 65536 + bs.get(16); else this.#intel = 0; } else this.#intel = 12_000_000; }
    while (this.#o < stop) {
      if (!this.#left) {
        this.#type = bs.get(3);
        this.#left = this.wim ? (bs.get(1) ? 32768 : bs.get(16)) : bs.get(16) * 256 + bs.get(8);
        if (this.#type === 1 || this.#type === 2) {
          if (this.#type === 2) { const al = new Uint8Array(8); for (let i = 0; i < 8; i++) al[i] = bs.get(3); this.#ha = new Huff(al); }
          this.#readLens(bs, this.#lens, 0, 256);
          this.#readLens(bs, this.#lens, 256, this.#main);
          if (this.#lens[0xe8]) this.#started = true;
          this.#hm = new Huff(this.#lens, this.#main, 11);
          this.#readLens(bs, this.#llens, 0, 249);
          this.#hl = new Huff(this.#llens, 249);
        } else if (this.#type === 3) {
          // Données brutes : alignement sur 16 bits, puis les trois distances
          this.#started = true;
          if (bs.n === 0) bs.fill(16);
          let p = bs.p - Math.floor(bs.n / 16) * 2;
          if (bs.n % 16 === 0 && bs.n) p = bs.p;
          const dv = new DataView(b.buffer, b.byteOffset, b.length);
          this.#R = [0, 4, 8].map((i) => dv.getUint32(p + i, true));
          bs.reset(p + 12);
        } else throw new CodecError(`LZX : type de bloc ${this.#type}`);
      }
      let n = Math.min(this.#left, stop - this.#o);
      this.#left -= n;
      if (this.#type === 3) { for (let i = 0; i < n; i++) out[this.#o++] = b[bs.p++]; if (!this.#left && (bs.p - start) & 1) bs.p++; continue; }
      while (n > 0) {
        let s = bs.sym(this.#hm!);
        if (s < 256) { out[this.#o++] = s; n--; continue; }
        s -= 256;
        let len = s & 7;
        if (len === 7) { if (this.#hl!.empty) throw new CodecError('LZX : arbre vide'); len += bs.sym(this.#hl!); }
        len += 2;
        const slot = s >> 3, R = this.#R;
        let off: number;
        if (slot > 2) { const ex = LZX_EXTRA[slot]; off = LZX_BASE[slot] - 2; if (this.#type === 2 && ex >= 3) { if (ex > 3) off += bs.get(ex - 3) * 8; off += bs.sym(this.#ha!); } else if (ex) off += bs.get(ex); R[2] = R[1]; R[1] = R[0]; R[0] = off; }
        else if (slot === 0) off = R[0];
        else if (slot === 1) { off = R[1]; R[1] = R[0]; R[0] = off; }
        else { off = R[2]; R[2] = R[0]; R[0] = off; }
        if (off > this.#o || !off) throw new CodecError('LZX : distance invalide');
        n -= len;
        // Une correspondance peut déborder sur le bloc suivant
        if (n < 0) { this.#left += n; if (this.#left < 0) this.#left = 0; }
        for (let i = 0; i < len && this.#o < out.length; i++, this.#o++) out[this.#o] = out[this.#o - off];
      }
    }
    // La fenêtre garde les octets d'origine ; seule la sortie est traduite
    out.copy(this.#final, base, base, this.#o);
    if (this.#intel > 0 && this.#started) this.#e8(base, this.#o);
  }
  #e8(from: number, to: number) {
    const out = this.#final, size = to - from, fs = this.#intel, rel = this.wim ? 0 : from;
    if (size <= 10 || (!this.wim && from >= 32768 * 32768)) return;
    for (let i = from; i < to - 10;) {
      if (out[i] !== 0xe8) { i++; continue; }
      const cur = rel + (i - from), abs = out.readInt32LE(i + 1);
      if (abs >= -cur && abs < fs) out.writeInt32LE((abs >= 0 ? abs - cur : abs + fs) | 0, i + 1);
      i += 5;
    }
  }
}

// ---------- XPRESS et LZNT1 (Windows) ----------
/** XPRESS avec Huffman (WIM, prefetch « MAM »). */
export function xpressHuff(b: Uint8Array, size: number, start = 0, end = b.length): Buffer {
  const out = Buffer.alloc(size);
  let p = start, o = 0;
  while (o < size && p + 256 <= end) {
    const len = new Uint8Array(512);
    for (let i = 0; i < 256; i++) { len[i * 2] = b[p + i] & 15; len[i * 2 + 1] = b[p + i] >> 4; }
    const h = new Huff(len, 512, 11), w = (q: number) => (b[q] ?? 0) | ((b[q + 1] ?? 0) << 8), stop = Math.min(size, o + 65536);
    p += 256;
    let bits = ((w(p) << 16) | w(p + 2)) >>> 0, extra = 16;
    p += 4;
    const skip = (n: number) => { bits = n ? (bits << n) >>> 0 : bits; extra -= n; if (extra < 0) { bits = (bits | (w(p) << -extra)) >>> 0; extra += 16; p += 2; } };
    while (o < stop) {
      const r = h.look(bits >>> 16);
      if (r < 0) throw new CodecError('XPRESS : code invalide');
      skip(r & 31);
      let s = r >> 5;
      if (s < 256) { out[o++] = s; continue; }
      s -= 256;
      let n = s & 15;
      const ob = s >> 4;
      if (n === 15) { n = b[p++]; if (n === 255) { n = w(p); p += 2; if (n === 0) { n = w(p) + w(p + 2) * 65536; p += 4; } if (n < 15) throw new CodecError('XPRESS : longueur'); n -= 15; } n += 15; }
      n += 3;
      const d = (ob ? bits >>> (32 - ob) : 0) + 2 ** ob;
      skip(ob);
      if (d > o) throw new CodecError('XPRESS : distance invalide');
      for (let i = 0; i < n && o < size; i++, o++) out[o] = out[o - d];
    }
  }
  return out.subarray(0, o);
}
export function lznt1(b: Uint8Array, max = 1 << 30): Buffer {
  const parts: Buffer[] = [];
  let p = 0, total = 0;
  while (p + 2 <= b.length) {
    const h = b[p] | (b[p + 1] << 8);
    if (!h) break;
    const n = (h & 0xfff) + 1, e = Math.min(b.length, p + 2 + n);
    p += 2;
    if (!(h & 0x8000)) { parts.push(Buffer.from(b.subarray(p, e))); total += e - p; p = e; continue; }
    const out = Buffer.alloc(4096 + 64);
    let o = 0;
    while (p < e && o < 4096) {
      const f = b[p++];
      for (let k = 0; k < 8 && p < e && o < 4096; k++) {
        if (!((f >> k) & 1)) { out[o++] = b[p++]; continue; }
        const t = b[p] | (b[p + 1] << 8);
        p += 2;
        let sh = 12;
        for (let x = o - 1; x >= 16; x >>= 1) sh--;
        const len = (t & ((1 << sh) - 1)) + 3, d = (t >> sh) + 1;
        if (d > o) throw new CodecError('LZNT1 : distance invalide');
        for (let i = 0; i < len && o < out.length; i++, o++) out[o] = out[o - d];
      }
    }
    p = e;
    parts.push(out.subarray(0, Math.min(o, 4096)));
    total += o;
    if (total > max) throw new CodecError('LZNT1 : sortie trop grande');
  }
  return Buffer.concat(parts);
}

// ---------- LZH (LHA lh4 à lh7, ARJ 1 à 3) ----------
export function lzh(b: Uint8Array, size: number, o: { dict: number; np: number; pbit: number; start?: number; end?: number }): Buffer {
  const NC = 510, NT = 19, out = Buffer.alloc(size), bs = new BitsMsb(b, o.start ?? 0, o.end ?? b.length), cl = new Uint8Array(NC);
  let hc: Huff | number = 0, hp: Huff | number = 0, n = 0, left = 0;
  const tree = (nn: number, nbit: number, special: number): Huff | number => {
    const k = bs.get(nbit);
    if (!k) return bs.get(nbit);
    const l = new Uint8Array(nn);
    for (let i = 0; i < k && i < nn;) { let c = bs.peek16() >> 13; if (c === 7) { let m = 1 << 12; while (m & bs.peek16()) { m >>= 1; c++; if (c > 16) throw new CodecError('LZH : longueur'); } } bs.pos += c < 7 ? 3 : c - 3; l[i++] = c; if (i === special) { let z = bs.get(2); while (z-- && i < nn) l[i++] = 0; } }
    return new Huff(l, nn);
  };
  const sym = (h: Huff | number): number => (typeof h === 'number' ? h : bs.sym(h));
  while (n < size) {
    if (bs.over) throw new CodecError('LZH : données tronquées');
    if (!left) {
      left = bs.get(16);
      if (!left) left = 65536;
      const ht = tree(NT, 5, 3), k = bs.get(9);
      if (!k) hc = bs.get(9);
      else { cl.fill(0); for (let i = 0; i < k && i < NC;) { const c = sym(ht); if (c <= 2) { let z = c === 0 ? 1 : c === 1 ? bs.get(4) + 3 : bs.get(9) + 20; while (z-- && i < NC) cl[i++] = 0; } else cl[i++] = c - 2; } hc = new Huff(cl, NC, 12); }
      hp = tree(o.np, o.pbit, -1);
    }
    left--;
    const c = sym(hc);
    if (c < 256) { out[n++] = c; continue; }
    let j = sym(hp);
    if (j) j = 2 ** (j - 1) + bs.get(j - 1);
    let q = n - j - 1;
    for (let k = c - 253; k > 0 && n < size; k--, n++, q++) out[n] = q < 0 ? 0x20 : out[q];
  }
  return out;
}
/** ARJ, méthode 4 (codage rapide). */
export function arjFast(b: Uint8Array, size: number): Buffer {
  const bs = new BitsMsb(b), out = Buffer.alloc(size);
  let n = 0;
  const num = (from: number, to: number): number => { let w = from, plus = 0, pw = 1 << from; for (; w < to; w++) { if (!bs.get(1)) break; plus += pw; pw <<= 1; } return plus + (w ? bs.get(w) : 0); };
  while (n < size) { if (bs.over) throw new CodecError('ARJ : données tronquées'); const l = num(0, 7); if (!l) { out[n++] = bs.get(8); continue; } const d = num(9, 13); for (let k = 0; k < l + 2 && n < size; k++, n++) out[n] = n - d - 1 < 0 ? 0x20 : out[n - d - 1]; }
  return out;
}
// ---------- LZW (.Z), SZDD, ADC ----------
export function unlzw(b: Uint8Array, max = 1 << 30): Buffer {
  if (b[0] !== 0x1f || b[1] !== 0x9d) throw new CodecError('compress : signature absente');
  const mb = b[2] & 31;
  if (mb < 9 || mb > 16) throw new CodecError('compress : taille de code');
  return lzwCore(b, 3, mb, !!(b[2] & 0x80), max);
}
/** LZW à codes de taille croissante, par groupes de huit (compress, ARC 8 et 9). */
export function lzwCore(b: Uint8Array, start: number, mb: number, block: boolean, max = 1 << 30): Buffer {
  const pre = new Uint16Array(1 << 16), suf = new Uint8Array(1 << 16), st = new Uint8Array(1 << 17), parts: Buffer[] = [];
  let buf = Buffer.alloc(1 << 20), o = 0, bits = 9, free = block ? 257 : 256, prev = -1, fin = 0, pos = start * 8, total = 0, group = pos;
  const end = b.length * 8, put = (c: number) => { if (o === buf.length) { parts.push(buf); total += o; if (total > max) throw new CodecError('compress : sortie trop grande'); buf = Buffer.alloc(1 << 20); o = 0; } buf[o++] = c; };
  // Les codes vont par groupes de huit : un changement de taille fait sauter la fin du groupe
  const skipGroup = () => { const g = bits * 8, used = (pos - group) % g; if (used) pos += g - used; group = pos; };
  for (let i = 0; i < 256; i++) suf[i] = i;
  while (pos + bits <= end) {
    const q = pos >> 3, v = (b[q] | ((b[q + 1] ?? 0) << 8) | ((b[q + 2] ?? 0) << 16)) >> (pos & 7), code = v & ((1 << bits) - 1);
    pos += bits;
    if (prev < 0) { put(code & 255); prev = fin = code; continue; }
    if (code === 256 && block) { skipGroup(); bits = 9; free = 257; prev = -1; group = pos; continue; }
    let c = code, n = 0;
    if (c >= free) { if (c > free) throw new CodecError('compress : code invalide'); st[n++] = fin; c = prev; }
    while (c >= 256) { st[n++] = suf[c]; c = pre[c]; }
    st[n++] = fin = suf[c];
    while (n) put(st[--n]);
    if (free < 1 << mb) { pre[free] = prev; suf[free] = fin; free++; if (free === 1 << bits && bits < mb) { skipGroup(); bits++; group = pos; } }
    prev = code;
  }
  return Buffer.concat([...parts, buf.subarray(0, o)]);
}
/** COMPRESS.EXE de Microsoft (SZDD, KWAJ 1 et 2). */
export function szdd(b: Buffer): { data: Buffer; name: string } {
  let p: number, size = Infinity, name = '';
  if (b.toString('latin1', 0, 4) === 'SZDD') { size = b.readUInt32LE(10); name = b[9] ? String.fromCharCode(b[9]) : ''; p = 14; }
  else { const m = b.readUInt16LE(8), fl = b.readUInt16LE(12); p = b.readUInt16LE(10); if (fl & 1) size = b.readUInt32LE(14); let q = 14 + (fl & 1 ? 4 : 0) + (fl & 2 ? 2 : 0) + (fl & 4 ? 2 : 0); if (fl & 8) { const e = b.indexOf(0, q); name = b.toString('latin1', q, e); q = e + 1; } if (fl & 16) { const e = b.indexOf(0, q); name += '.' + b.toString('latin1', q, e); } if (m === 0) return { data: b.subarray(p), name }; if (m === 1) return { data: Buffer.from(b.subarray(p).map((x) => x ^ 0xff)), name }; if (m !== 2) throw new CodecError(`KWAJ : méthode ${m}`); }
  const win = new Uint8Array(4096).fill(0x20), out: number[] = [];
  let w = 4096 - 16;
  const put = (c: number) => { out.push(c); win[w] = c; w = (w + 1) & 4095; };
  while (p < b.length && out.length < size) { const f = b[p++]; for (let k = 0; k < 8 && p < b.length && out.length < size; k++) { if ((f >> k) & 1) put(b[p++]); else { const lo = b[p++], hi = b[p++] ?? 0; let at = lo | ((hi & 0xf0) << 4); for (let n = (hi & 15) + 3; n > 0 && out.length < size; n--) { put(win[at]); at = (at + 1) & 4095; } } } }
  return { data: Buffer.from(out), name };
}
/** ADC d'Apple (anciennes images disque). */
export function adc(b: Uint8Array, size: number): Buffer {
  const out = Buffer.alloc(size);
  let p = 0, o = 0;
  while (p < b.length && o < size) {
    const c = b[p];
    if (c & 0x80) { const n = (c & 0x7f) + 1; for (let i = 0; i < n && o < size; i++) out[o++] = b[p + 1 + i]; p += n + 1; continue; }
    let n: number, d: number;
    if (c & 0x40) { n = (c & 0x3f) + 4; d = (b[p + 1] << 8) | b[p + 2]; p += 3; } else { n = ((c & 0x3f) >> 2) + 3; d = ((c & 3) << 8) | b[p + 1]; p += 2; }
    if (d + 1 > o) throw new CodecError('ADC : distance invalide');
    for (let i = 0; i < n && o < size; i++, o++) out[o] = out[o - d - 1];
  }
  return out.subarray(0, o);
}

// ---------- Filtres de branchement ----------
/** BCJ2 (7z) : flux principal, appels, sauts et décisions. */
export function bcj2(main: Uint8Array, call: Uint8Array, jump: Uint8Array, rc: Uint8Array, size: number): Buffer {
  const out = Buffer.alloc(size), pr = new Uint16Array(258).fill(1024);
  let ip = 0, op = 0, prev = 0, c1 = 0, j1 = 0, r = 5, range = 0xffffffff, code = 0;
  for (let i = 0; i < 5; i++) code = ((code << 8) | (rc[i] ?? 0)) >>> 0;
  while (op < size) {
    let b = 0, hit = false;
    while (ip < main.length && op < size) { b = main[ip++]; out[op++] = b; if ((b & 0xfe) === 0xe8 || (prev === 0x0f && (b & 0xf0) === 0x80)) { hit = true; break; } prev = b; }
    if (!hit || op >= size) break;
    const i = b === 0xe8 ? prev : b === 0xe9 ? 256 : 257, t = pr[i], bound = (range >>> 11) * t;
    let one = false;
    if (code < bound) { range = bound; pr[i] = t + ((2048 - t) >> 5); } else { range = (range - bound) >>> 0; code = (code - bound) >>> 0; pr[i] = t - (t >> 5); one = true; }
    if (range < 0x1000000) { range = (range << 8) >>> 0; code = ((code << 8) | (rc[r++] ?? 0)) >>> 0; }
    if (!one) { prev = b; continue; }
    const s = b === 0xe8 ? call : jump, q = b === 0xe8 ? c1 : j1;
    if (q + 4 > s.length) throw new CodecError('BCJ2 : flux de branchement épuisé');
    if (b === 0xe8) c1 += 4; else j1 += 4;
    const d = (((s[q] << 24) | (s[q + 1] << 16) | (s[q + 2] << 8) | s[q + 3]) - (op + 4)) >>> 0;
    for (let k = 0; k < 4 && op < size; k++) out[op++] = prev = (d >>> (8 * k)) & 255;
  }
  return out;
}
/** Filtres de 7z et xz : adresses absolues de branchement ramenées en relatives. */
export function branchFilter(kind: 'arm' | 'armt' | 'ppc' | 'sparc' | 'arm64', src: Uint8Array, pc = 0): Buffer {
  const b = Buffer.from(src);
  switch (kind) {
    case 'arm': for (let i = 0; i + 4 <= b.length; i += 4) if (b[i + 3] === 0xeb) { const v = ((b[i] | (b[i + 1] << 8) | (b[i + 2] << 16)) - ((pc + i + 8) >>> 2)) & 0xffffff; b[i] = v; b[i + 1] = v >> 8; b[i + 2] = v >> 16; } break;
    case 'armt': for (let i = 0; i + 4 <= b.length; i += 2) if ((b[i + 1] & 0xf8) === 0xf0 && (b[i + 3] & 0xf8) === 0xf8) { let v = ((((b[i + 1] & 7) << 19) | (b[i] << 11) | ((b[i + 3] & 7) << 8) | b[i + 2]) << 1) - (pc + i + 4); v = (v >>> 1) & 0x3fffff; b[i + 1] = 0xf0 | ((v >> 19) & 7); b[i] = v >> 11; b[i + 3] = 0xf8 | ((v >> 8) & 7); b[i + 2] = v; i += 2; } break;
    case 'ppc': for (let i = 0; i + 4 <= b.length; i += 4) if (b[i] >> 2 === 0x12 && (b[i + 3] & 3) === 1) { const v = (((b[i] & 3) << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | (b[i + 3] & 0xfc)) - (pc + i); b[i] = 0x48 | ((v >> 24) & 3); b[i + 1] = v >> 16; b[i + 2] = v >> 8; b[i + 3] = (v & 0xfc) | 1; } break;
    case 'sparc': for (let i = 0; i + 4 <= b.length; i += 4) if ((b[i] === 0x40 && (b[i + 1] & 0xc0) === 0) || (b[i] === 0x7f && (b[i + 1] & 0xc0) === 0xc0)) { let v = ((b.readUInt32BE(i) << 2) >>> 0) - (pc + i); v >>>= 2; v = (((0 - ((v >>> 22) & 1)) << 22) & 0x3fffffff) | (v & 0x3fffff) | 0x40000000; b.writeUInt32BE(v >>> 0, i); } break;
    case 'arm64': for (let i = 0; i + 4 <= b.length; i += 4) { const v = b.readUInt32LE(i); if (((v - 0x94000000) >>> 0 & 0xfc000000) === 0) b.writeUInt32LE((0x94000000 | ((v - ((pc + i) >>> 2)) & 0x3ffffff)) >>> 0, i); else { const x = (v - 0x90000000) >>> 0; if ((x & 0x9f000000) === 0) { const z = (v & 0x60000000) >>> 29 | (v & 0xffffe0) >>> 3; if (((z + 0x20000) & 0x1c0000) !== 0) continue; const y = (z - ((pc + i) >>> 12)) >>> 0; b.writeUInt32LE(((v & 0x9000001f) | ((y & 3) << 29) | ((y & 0x3fffc) << 3) | ((0 - (y & 0x20000)) & 0xe00000)) >>> 0, i); } } } break;
  }
  return b;
}
/** Filtre IA-64 de 7z. */
export function ia64Filter(src: Uint8Array): Buffer {
  const b = Buffer.from(src);
  for (let i = 0; i + 16 <= b.length; i += 16) {
    let m = (0x334b0000 >>> (b[i] & 0x1e)) & 3;
    if (!m) continue;
    for (m++; m <= 4; m++) {
      const p = i + m * 5 - 8;
      if (((b[p + 3] >> m) & 15) !== 5 || ((((b[p - 1] | (b[p] << 8)) >> m) & 0x70) !== 0)) continue;
      let raw = b.readUInt32LE(p), v = raw >>> m;
      v = (v & 0xfffff) | ((v & (1 << 23)) >>> 3);
      v = ((v << 4) - i) >>> 0;
      v = (v >>> 4) & 0x1fffff;
      v = (v + 0x700000) & 0x8fffff;
      raw = (raw & ~((0x8fffff << m) >>> 0)) >>> 0;
      b.writeUInt32LE((raw | (v << m)) >>> 0, p);
    }
  }
  return b;
}
/** Filtre RISC-V de 7z et xz. */
export function riscvFilter(src: Uint8Array, pc0 = 0): Buffer {
  const b = Buffer.from(src);
  for (let i = 0; i + 8 <= b.length; i += 2) {
    let inst = b[i];
    if (inst === 0xef) {
      const b1 = b[i + 1], b2 = b[i + 2], b3 = b[i + 3];
      if (b1 & 0x0d) continue;
      const a = ((((b1 & 0xf0) << 13) | (b2 << 9) | (b3 << 1)) - (pc0 + i)) >>> 0;
      b[i + 1] = (b1 & 0x0f) | ((a >>> 8) & 0xf0);
      b[i + 2] = ((a >>> 16) & 0x0f) | ((a >>> 7) & 0x10) | ((a << 4) & 0xe0);
      b[i + 3] = ((a >>> 4) & 0x7f) | ((a >>> 13) & 0x80);
      i += 2;
    } else if ((inst & 0x7f) === 0x17) {
      let i2: number;
      inst = b.readUInt32LE(i);
      if (inst & 0xe80) {
        i2 = b.readUInt32LE(i + 4);
        if ((((inst << 8) ^ (i2 - 3)) & 0xf8003) !== 0) { i += 4; continue; }
        const a = ((inst & 0xfffff000) + (i2 >>> 20)) >>> 0;
        inst = (0x17 | (2 << 7) | (i2 << 12)) >>> 0;
        i2 = a;
      } else {
        const rs1 = inst >>> 27;
        if (((inst - 0x3117) << 18) >>> 0 >= (rs1 & 0x1d)) { i += 2; continue; }
        const a = (b.readUInt32BE(i + 4) - (pc0 + i)) >>> 0;
        i2 = ((inst >>> 12) | (a << 20)) >>> 0;
        inst = (0x17 | (rs1 << 7) | ((a + 0x800) & 0xfffff000)) >>> 0;
      }
      b.writeUInt32LE(inst >>> 0, i);
      b.writeUInt32LE(i2 >>> 0, i + 4);
      i += 6;
    }
  }
  return b;
}
// ---------- Deflate64 ----------
const L64B = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 3], L64E = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16], D64B = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153], D64E = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14];
const CLO = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
export function inflate64(b: Uint8Array, size: number): Buffer {
  const out = Buffer.alloc(size);
  let o = 0, pos = 0;
  const bit = () => { if (pos >> 3 >= b.length) throw new CodecError('Deflate64 : données tronquées'); const v = (b[pos >> 3] >> (pos & 7)) & 1; pos++; return v; };
  const get = (n: number) => { let v = 0; for (let i = 0; i < n; i++) v += bit() * 2 ** i; return v; };
  /** Codes lus bit à bit (poids fort d'abord). */
  const tree = (len: number[]) => { const cnt = new Array(17).fill(0), sym: number[] = []; for (const l of len) cnt[l]++; cnt[0] = 0; const off = [0, 0]; for (let l = 1; l < 16; l++) off[l + 1] = off[l] + cnt[l]; len.forEach((l, i) => { if (l) sym[off[l]++] = i; }); return { cnt, sym }; };
  const sym = (t: { cnt: number[]; sym: number[] }) => { let c = 0, f = 0, x = 0; for (let l = 1; l < 16; l++) { c |= bit(); const n = t.cnt[l]; if (c - n < f) return t.sym[x + (c - f)]; x += n; f = (f + n) << 1; c <<= 1; } throw new CodecError('Deflate64 : code invalide'); };
  for (let last = 0; !last && o < size;) {
    last = bit();
    const type = get(2);
    if (type === 0) { pos = (pos + 7) & ~7; const n = get(16); get(16); for (let i = 0; i < n && o < size; i++) { out[o++] = b[pos >> 3]; pos += 8; } continue; }
    if (type === 3) throw new CodecError('Deflate64 : bloc');
    let lt, dt;
    if (type === 1) { lt = tree(Array.from({ length: 288 }, (_, i) => (i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8))); dt = tree(new Array(32).fill(5)); }
    else { const nl = get(5) + 257, nd = get(5) + 1, nc = get(4) + 4, cl = new Array(19).fill(0); for (let i = 0; i < nc; i++) cl[CLO[i]] = get(3); const ct = tree(cl), l: number[] = []; while (l.length < nl + nd) { const s = sym(ct); if (s < 16) l.push(s); else { const p = s === 16 ? l[l.length - 1] : 0, n = s === 16 ? get(2) + 3 : s === 17 ? get(3) + 3 : get(7) + 11; for (let i = 0; i < n; i++) l.push(p); } } lt = tree(l.slice(0, nl)); dt = tree(l.slice(nl, nl + nd)); }
    for (;;) { const s = sym(lt); if (s === 256) break; if (s < 256) { if (o < size) out[o++] = s; continue; } const k = s - 257; if (k >= L64B.length) throw new CodecError('Deflate64 : longueur'); const n = L64B[k] + get(L64E[k]), ds = sym(dt), d = D64B[ds] + get(D64E[ds]); if (d > o) throw new CodecError('Deflate64 : distance'); for (let i = 0; i < n && o < size; i++, o++) out[o] = out[o - d]; }
  }
  return out.subarray(0, o);
}
setXzFilters((id, d, props) => { const pc = props.length >= 4 ? props[0] | (props[1] << 8) | (props[2] << 16) | (props[3] << 24) : 0; switch (id) { case 5: return branchFilter('ppc', d, pc); case 6: return ia64Filter(d); case 7: return branchFilter('arm', d, pc); case 8: return branchFilter('armt', d, pc); case 9: return branchFilter('sparc', d, pc); case 10: return branchFilter('arm64', d, pc); case 11: return riscvFilter(d, pc); } throw new CodecError(`XZ : filtre ${id} non pris en charge`); });
