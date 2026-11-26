// PPMd variante H (7z, RAR 3) : modèle de contexte et décodage arithmétique.
import { CodecError } from './codecs.ts';

const UNIT = 12, NIDX = 38, MAXF = 124, BIN = 1 << 14;
const ESC = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2], BINESC = [0x3cdd, 0x1f3f, 0x59bf, 0x48f3, 0x64a1, 0x5abc, 0x6632, 0x6051];
const I2U = new Uint8Array(NIDX), U2I = new Uint8Array(128), NS2I = new Uint8Array(256), NS2BS = new Uint8Array(256), HB2 = new Uint8Array(256);
{
  let k = 0;
  for (let i = 0; i < NIDX; i++) { let step = i >= 12 ? 4 : (i >> 2) + 1; do U2I[k++] = i; while (--step); I2U[i] = k; }
  NS2BS.fill(4, 2, 11); NS2BS.fill(6, 11); NS2BS[0] = 0; NS2BS[1] = 2;
  for (let i = 0; i < 3; i++) NS2I[i] = i;
  let m = 3, q = 1;
  for (let i = 3; i < 256; i++) { NS2I[i] = m; if (--q === 0) q = ++m - 2; }
  HB2.fill(8, 0x40);
}
/** Décodeur arithmétique : variante 7z ou RAR. */
export interface Range { threshold(total: number): number; decode(start: number, size: number): void; bit(size0: number): number }
export class Range7z implements Range {
  code = 0; range = 0xffffffff; readonly #b: Uint8Array; p: number;
  constructor(b: Uint8Array, p = 0) { this.#b = b; if (b[p] !== 0) throw new CodecError('PPMd : en-tête invalide'); this.p = p + 1; for (let i = 0; i < 4; i++) this.code = ((this.code << 8) | (b[this.p++] ?? 0)) >>> 0; }
  #norm() { while (this.range < 0x1000000) { this.code = ((this.code << 8) | (this.#b[this.p++] ?? 0)) >>> 0; this.range = (this.range << 8) >>> 0; if (this.p > this.#b.length + 64) throw new CodecError('PPMd : données épuisées'); if (!this.range) throw new CodecError('PPMd : données invalides'); } }
  threshold(total: number) { this.range = Math.floor(this.range / total); return Math.floor(this.code / this.range); }
  decode(start: number, size: number) { this.code = (this.code - Math.imul(start, this.range)) >>> 0; this.range = Math.imul(this.range, size) >>> 0; this.#norm(); }
  bit(size0: number) { const nb = Math.imul(this.range >>> 14, size0) >>> 0; let s = 0; if (this.code < nb) this.range = nb; else { s = 1; this.code = (this.code - nb) >>> 0; this.range = (this.range - nb) >>> 0; } this.#norm(); return s; }
}
export class RangeRar implements Range {
  low = 0; code = 0; range = 0xffffffff; readonly #read: () => number;
  constructor(read: () => number) { this.#read = read; for (let i = 0; i < 4; i++) this.code = ((this.code << 8) | read()) >>> 0; }
  #norm() { for (;;) { if (((this.low ^ ((this.low + this.range) >>> 0)) >>> 0) >= 0x1000000) { if (this.range >= 0x8000) break; this.range = (0 - this.low) & 0x7fff; } this.code = ((this.code << 8) | this.#read()) >>> 0; this.range = (this.range << 8) >>> 0; this.low = (this.low << 8) >>> 0; } }
  threshold(total: number) { this.range = Math.floor(this.range / total); return Math.floor(this.code / this.range); }
  decode(start: number, size: number) { const d = Math.imul(start, this.range) >>> 0; this.low = (this.low + d) >>> 0; this.code = (this.code - d) >>> 0; this.range = Math.imul(this.range, size) >>> 0; this.#norm(); }
  bit(size0: number) { const v = this.threshold(BIN); if (v < size0) { this.decode(0, size0); return 0; } this.decode(size0, BIN - size0); return 1; }
}
export class Ppmd7 {
  readonly #m: Uint8Array; readonly #size: number; readonly #align: number; #order = 2;
  #min = 0; #max = 0; #found = 0; #fall = 0; #initEsc = 0; #prev = 0; #hi = 0; #run = 0; #initRl = 0; #glue = 0; #lo = 0; #hiU = 0; #text = 0; #start = 0;
  readonly #free = new Uint32Array(NIDX); readonly #bin = new Uint16Array(128 * 64);
  readonly #sSum = new Uint16Array(25 * 16 + 1); readonly #sShift = new Uint8Array(25 * 16 + 1); readonly #sCount = new Uint8Array(25 * 16 + 1);
  readonly #mask = new Uint8Array(256); readonly #ps = new Uint32Array(256);
  constructor(size: number) { if (size < 2048 || size > 0x7fffff00) throw new CodecError('PPMd : taille de mémoire'); this.#size = size; this.#align = 4 - (size & 3); this.#m = new Uint8Array(this.#align + size + UNIT * 2); }
  #u16(p: number) { return this.#m[p] | (this.#m[p + 1] << 8); }
  #w16(p: number, v: number) { this.#m[p] = v; this.#m[p + 1] = v >> 8; }
  #u32(p: number) { const m = this.#m; return (m[p] | (m[p + 1] << 8) | (m[p + 2] << 16) | (m[p + 3] << 24)) >>> 0; }
  #w32(p: number, v: number) { const m = this.#m; m[p] = v; m[p + 1] = v >>> 8; m[p + 2] = v >>> 16; m[p + 3] = v >>> 24; }
  // État : symbole (0), fréquence (1), successeur (2..5). Contexte : nombre (0), somme (2), états (4), suffixe (8) ; un seul état est rangé en 2.
  #insert(n: number, i: number) { this.#w32(n, this.#free[i]); this.#free[i] = n; }
  #remove(i: number) { const n = this.#free[i]; this.#free[i] = this.#u32(n); return n; }
  #split(p: number, o: number, n: number) { const nu = I2U[o] - I2U[n]; p += I2U[n] * UNIT; let i = U2I[nu - 1]; if (I2U[i] !== nu) { const k = I2U[--i]; this.#insert(p + k * UNIT, nu - k - 1); } this.#insert(p, i); }
  #glueBlocks() {
    const head = this.#align + this.#size;
    let n = head;
    this.#glue = 255;
    for (let i = 0; i < NIDX; i++) { let nx = this.#free[i]; this.#free[i] = 0; while (nx) { const nd = nx; this.#w32(nd + 4, n); this.#w32(n + 8, nd); n = nd; nx = this.#u32(nd); this.#w16(nd, 0); this.#w16(nd + 2, I2U[i]); } }
    this.#w16(head, 1); this.#w32(head + 4, n); this.#w32(n + 8, head);
    if (this.#lo !== this.#hiU) this.#w16(this.#lo, 1);
    while (n !== head) {
      let nu = this.#u16(n + 2);
      for (;;) { const n2 = n + nu * UNIT; nu += this.#u16(n2 + 2); if (this.#u16(n2) !== 0 || nu >= 0x10000) break; const pv = this.#u32(n2 + 8), nx = this.#u32(n2 + 4); this.#w32(pv + 4, nx); this.#w32(nx + 8, pv); this.#w16(n + 2, nu); }
      n = this.#u32(n + 4);
    }
    for (n = this.#u32(head + 4); n !== head;) {
      const nx = this.#u32(n + 4);
      let nu = this.#u16(n + 2), p = n;
      for (; nu > 128; nu -= 128, p += 128 * UNIT) this.#insert(p, NIDX - 1);
      let i = U2I[nu - 1];
      if (I2U[i] !== nu) { const k = I2U[--i]; this.#insert(p + k * UNIT, nu - k - 1); }
      this.#insert(p, i);
      n = nx;
    }
  }
  #allocRare(idx: number): number {
    if (!this.#glue) { this.#glueBlocks(); if (this.#free[idx]) return this.#remove(idx); }
    let i = idx;
    do { if (++i === NIDX) { const nb = I2U[idx] * UNIT; this.#glue--; return this.#start - this.#text > nb ? (this.#start -= nb) : 0; } } while (!this.#free[i]);
    const r = this.#remove(i);
    this.#split(r, i, idx);
    return r;
  }
  #alloc(idx: number): number { if (this.#free[idx]) return this.#remove(idx); const nb = I2U[idx] * UNIT; if (nb <= this.#hiU - this.#lo) { const r = this.#lo; this.#lo += nb; return r; } return this.#allocRare(idx); }
  #shrink(p: number, on: number, nn: number): number { const i0 = U2I[on - 1], i1 = U2I[nn - 1]; if (i0 === i1) return p; if (this.#free[i1]) { const q = this.#remove(i1); this.#m.copyWithin(q, p, p + nn * UNIT); this.#insert(p, i0); return q; } this.#split(p, i0, i1); return p; }
  init(order: number) { this.#order = order; this.#restart(); this.#sShift[400] = 7; this.#sSum[400] = 0; this.#sCount[400] = 64; }
  #restart() {
    this.#free.fill(0);
    this.#text = this.#align; this.#hiU = this.#text + this.#size;
    this.#lo = this.#start = this.#hiU - Math.floor(Math.floor(this.#size / 8) / UNIT) * 7 * UNIT;
    this.#glue = 0; this.#fall = this.#order;
    this.#run = this.#initRl = -Math.min(this.#order, 12) - 1;
    this.#prev = 0;
    this.#min = this.#max = this.#hiU -= UNIT;
    this.#w32(this.#min + 8, 0); this.#w16(this.#min, 256); this.#w16(this.#min + 2, 257);
    this.#found = this.#lo; this.#lo += 128 * UNIT;
    this.#w32(this.#min + 4, this.#found);
    for (let i = 0; i < 256; i++) { const s = this.#found + i * 6; this.#m[s] = i; this.#m[s + 1] = 1; this.#w32(s + 2, 0); }
    for (let i = 0; i < 128; i++) for (let k = 0; k < 8; k++) { const v = BIN - Math.floor(BINESC[k] / (i + 2)); for (let z = 0; z < 64; z += 8) this.#bin[i * 64 + k + z] = v; }
    for (let i = 0; i < 25; i++) for (let k = 0; k < 16; k++) { const s = i * 16 + k; this.#sShift[s] = 3; this.#sSum[s] = (5 * i + 10) << 3; this.#sCount[s] = 4; }
  }
  #one(c: number) { return c + 2; }
  #find(c: number, sym: number): number { let s = this.#u32(c + 4); while (this.#m[s] !== sym) s += 6; return s; }
  #successors(skip: boolean): number {
    const m = this.#m, up = this.#u32(this.#found + 2), sym = m[this.#found], ps: number[] = [];
    let c = this.#min;
    if (!skip) ps.push(this.#found);
    while (this.#u32(c + 8)) { c = this.#u32(c + 8); const s = this.#u16(c) !== 1 ? this.#find(c, sym) : this.#one(c), sc = this.#u32(s + 2); if (sc !== up) { c = sc; if (!ps.length) return c; break; } ps.push(s); }
    const usym = m[up], usuc = up + 1;
    let uf: number;
    if (this.#u16(c) === 1) uf = m[this.#one(c) + 1];
    else { const s = this.#find(c, usym), cf = m[s + 1] - 1, s0 = this.#u16(c + 2) - this.#u16(c) - cf; uf = (1 + (2 * cf <= s0 ? (5 * cf > s0 ? 1 : 0) : Math.floor((2 * cf + 3 * s0 - 1) / (2 * s0)))) & 255; }
    do {
      let c1: number;
      if (this.#hiU !== this.#lo) c1 = this.#hiU -= UNIT; else if (this.#free[0]) c1 = this.#remove(0); else { c1 = this.#allocRare(0); if (!c1) return 0; }
      this.#w16(c1, 1); m[c1 + 2] = usym; m[c1 + 3] = uf; this.#w32(c1 + 4, usuc); this.#w32(c1 + 8, c);
      this.#w32(ps.pop()! + 2, c1);
      c = c1;
    } while (ps.length);
    return c;
  }
  #swap(a: number, b: number) { const m = this.#m; for (let i = 0; i < 6; i++) { const t = m[a + i]; m[a + i] = m[b + i]; m[b + i] = t; } }
  #update() {
    const m = this.#m, fs = m[this.#found], ff = m[this.#found + 1];
    let suc: number, fsuc = this.#u32(this.#found + 2);
    if (ff < MAXF / 4 && this.#u32(this.#min + 8)) {
      const c = this.#u32(this.#min + 8);
      if (this.#u16(c) === 1) { const s = this.#one(c); if (m[s + 1] < 32) m[s + 1]++; }
      else { let s = this.#u32(c + 4); if (m[s] !== fs) { do s += 6; while (m[s] !== fs); if (m[s + 1] >= m[s - 5]) { this.#swap(s, s - 6); s -= 6; } } if (m[s + 1] < MAXF - 9) { m[s + 1] += 2; this.#w16(c + 2, this.#u16(c + 2) + 2); } }
    }
    if (!this.#fall) { this.#min = this.#max = this.#successors(true); if (!this.#min) { this.#restart(); return; } this.#w32(this.#found + 2, this.#min); return; }
    m[this.#text++] = fs;
    suc = this.#text;
    if (this.#text >= this.#start) { this.#restart(); return; }
    if (fsuc) { if (fsuc <= suc) { const cs = this.#successors(false); if (!cs) { this.#restart(); return; } fsuc = cs; } if (--this.#fall === 0) { suc = fsuc; if (this.#max !== this.#min) this.#text--; } }
    else { this.#w32(this.#found + 2, suc); fsuc = this.#min; }
    const ns = this.#u16(this.#min), s0 = this.#u16(this.#min + 2) - ns - (m[this.#found + 1] - 1);
    for (let c = this.#max; c !== this.#min; c = this.#u32(c + 8)) {
      const n1 = this.#u16(c);
      let sum: number;
      if (n1 !== 1) {
        if (!(n1 & 1)) { const on = n1 >> 1, i = U2I[on - 1]; if (i !== U2I[on]) { const p = this.#alloc(i + 1); if (!p) { this.#restart(); return; } const op = this.#u32(c + 4); m.copyWithin(p, op, op + on * UNIT); this.#insert(op, i); this.#w32(c + 4, p); } }
        sum = this.#u16(c + 2);
        sum += (2 * n1 < ns ? 1 : 0) + 2 * (4 * n1 <= ns && sum <= 8 * n1 ? 1 : 0);
      } else {
        const s = this.#alloc(0);
        if (!s) { this.#restart(); return; }
        const o = this.#one(c);
        m.copyWithin(s, o, o + 6);
        this.#w32(c + 4, s);
        m[s + 1] = m[s + 1] < MAXF / 4 - 1 ? m[s + 1] << 1 : MAXF - 4;
        sum = m[s + 1] + this.#initEsc + (ns > 3 ? 1 : 0);
      }
      let cf = 2 * m[this.#found + 1] * (sum + 6);
      const sf = s0 + sum;
      if (cf < 6 * sf) { cf = 1 + (cf > sf ? 1 : 0) + (cf >= 4 * sf ? 1 : 0); sum += 3; } else { cf = 4 + (cf >= 9 * sf ? 1 : 0) + (cf >= 12 * sf ? 1 : 0) + (cf >= 15 * sf ? 1 : 0); sum += cf; }
      this.#w16(c + 2, sum);
      const s = this.#u32(c + 4) + n1 * 6;
      m[s] = fs; m[s + 1] = cf; this.#w32(s + 2, suc);
      this.#w16(c, n1 + 1);
    }
    this.#max = this.#min = fsuc;
  }
  #rescale() {
    const m = this.#m, stats = this.#u32(this.#min + 4), tmp = new Uint8Array(6);
    let s = this.#found;
    if (s !== stats) { tmp.set(m.subarray(s, s + 6)); m.copyWithin(stats + 6, stats, s); m.set(tmp, stats); s = stats; }
    let esc = this.#u16(this.#min + 2) - m[s + 1];
    const add = this.#fall !== 0 ? 1 : 0;
    m[s + 1] = (m[s + 1] + 4 + add) >> 1;
    let sum = m[s + 1], i = this.#u16(this.#min) - 1;
    do {
      s += 6;
      esc -= m[s + 1];
      m[s + 1] = (m[s + 1] + add) >> 1;
      sum += m[s + 1];
      if (m[s + 1] > m[s - 5]) { let s1 = s; tmp.set(m.subarray(s, s + 6)); do { m.copyWithin(s1, s1 - 6, s1); s1 -= 6; } while (s1 !== stats && tmp[1] > m[s1 - 5]); m.set(tmp, s1); }
    } while (--i);
    if (m[s + 1] === 0) {
      const ns = this.#u16(this.#min);
      do { i++; s -= 6; } while (m[s + 1] === 0);
      esc += i;
      const n = ns - i;
      this.#w16(this.#min, n);
      if (n === 1) { tmp.set(m.subarray(stats, stats + 6)); do { tmp[1] = tmp[1] - (tmp[1] >> 1); esc >>= 1; } while (esc > 1); this.#insert(stats, U2I[((ns + 1) >> 1) - 1]); this.#found = this.#one(this.#min); m.set(tmp, this.#found); return; }
      const n0 = (ns + 1) >> 1, n1 = (n + 1) >> 1;
      if (n0 !== n1) this.#w32(this.#min + 4, this.#shrink(stats, n0, n1));
    }
    this.#w16(this.#min + 2, sum + esc - (esc >> 1));
    this.#found = this.#u32(this.#min + 4);
  }
  #next() { const c = this.#u32(this.#found + 2); if (!this.#fall && c > this.#text) this.#min = this.#max = c; else this.#update(); }
  /** Symbole suivant ; -1 : fin ; -2 : données invalides. */
  symbol(rc: Range): number {
    const m = this.#m;
    let c = this.#min, n = this.#u16(c);
    if (n !== 1) {
      let s = this.#u32(c + 4);
      const sum = this.#u16(c + 2), count = rc.threshold(sum);
      let hi = m[s + 1];
      if (count < hi) {
        rc.decode(0, m[s + 1]);
        this.#found = s;
        const y = m[s];
        this.#prev = 2 * m[s + 1] > sum ? 1 : 0;
        this.#run += this.#prev;
        this.#w16(c + 2, sum + 4);
        m[s + 1] += 4;
        if (m[s + 1] > MAXF) this.#rescale();
        this.#next();
        return y;
      }
      this.#prev = 0;
      let i = n - 1;
      do {
        s += 6;
        hi += m[s + 1];
        if (hi > count) {
          rc.decode(hi - m[s + 1], m[s + 1]);
          const y = m[s];
          m[s + 1] += 4;
          this.#w16(c + 2, sum + 4);
          this.#found = s;
          if (m[s + 1] > m[s - 5]) { this.#swap(s, s - 6); this.#found = s -= 6; if (m[s + 1] > MAXF) this.#rescale(); }
          this.#next();
          return y;
        }
      } while (--i);
      if (count >= sum) return -2;
      this.#hi = HB2[m[this.#found]];
      rc.decode(hi, sum - hi);
      this.#mask.fill(255);
      for (let k = 0; k < n; k++, s -= 6) this.#mask[m[s]] = 0;
    } else {
      const o = this.#one(c), q = (m[o + 1] - 1) * 64 + this.#prev + NS2BS[this.#u16(this.#u32(c + 8)) - 1] + (this.#hi = HB2[m[this.#found]]) + 2 * HB2[m[o]] + ((this.#run >> 26) & 0x20), pr = this.#bin[q];
      if (rc.bit(pr) === 0) {
        this.#bin[q] = pr + 128 - ((pr + 32) >> 7);
        this.#found = o;
        const y = m[o];
        if (m[o + 1] < 128) m[o + 1]++;
        this.#prev = 1;
        this.#run++;
        this.#next();
        return y;
      }
      const np = pr - ((pr + 32) >> 7);
      this.#bin[q] = np;
      this.#initEsc = ESC[np >> 10];
      this.#mask.fill(255);
      this.#mask[m[o]] = 0;
      this.#prev = 0;
    }
    for (;;) {
      const masked = this.#u16(this.#min);
      do { this.#fall++; const sx = this.#u32(this.#min + 8); if (!sx) return -1; this.#min = sx; } while (this.#u16(this.#min) === masked);
      c = this.#min; n = this.#u16(c);
      let hi = 0, s = this.#u32(c + 4), i = 0;
      const cnt = n - masked, ps = this.#ps;
      do { if (this.#mask[m[s]]) { hi += m[s + 1]; ps[i++] = s; } s += 6; } while (i !== cnt);
      let see = 400, fsum = 1;
      if (n !== 256) { see = NS2I[cnt - 1] * 16 + (cnt < this.#u16(this.#u32(c + 8)) - n ? 1 : 0) + 2 * (this.#u16(c + 2) < 11 * n ? 1 : 0) + 4 * (masked > cnt ? 1 : 0) + this.#hi; const r = this.#sSum[see] >> this.#sShift[see]; this.#sSum[see] -= r; fsum = r + (r === 0 ? 1 : 0); }
      fsum += hi;
      const count = rc.threshold(fsum);
      if (count < hi) {
        let k = 0, h = m[ps[0] + 1];
        while (h <= count) h += m[ps[++k] + 1];
        s = ps[k];
        rc.decode(h - m[s + 1], m[s + 1]);
        if (this.#sShift[see] < 7 && --this.#sCount[see] === 0) { this.#sSum[see] <<= 1; this.#sCount[see] = 3 << this.#sShift[see]++; }
        this.#found = s;
        const y = m[s];
        this.#w16(c + 2, this.#u16(c + 2) + 4);
        m[s + 1] += 4;
        if (m[s + 1] > MAXF) this.#rescale();
        this.#run = this.#initRl;
        this.#update();
        return y;
      }
      if (count >= fsum) return -2;
      rc.decode(hi, fsum - hi);
      this.#sSum[see] += fsum;
      while (i) this.#mask[m[ps[--i]]] = 0;
    }
  }
}
/** Flux PPMd d'une archive 7z. */
export function ppmd7z(b: Uint8Array, props: Uint8Array, size: number): Buffer {
  const order = props[0], mem = props[1] | (props[2] << 8) | (props[3] << 16) | (props[4] << 24), m = new Ppmd7(mem >>> 0), out = Buffer.alloc(size), rc = new Range7z(b);
  m.init(order);
  for (let i = 0; i < size; i++) { const c = m.symbol(rc); if (c < 0) throw new CodecError('PPMd : données invalides'); out[i] = c; }
  return out;
}
