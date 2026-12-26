// RISC-V vector extension 1.0 and its cryptographic and bit-manipulation companions (Zvbb, Zvbc, Zvkg, Zvkned, Zvknha/b,
// Zvksed, Zvksh, Zvfh, Zvfbfmin, Zvfbfwma), computed from the instruction word: the grammar only names these instructions,
// and what they do depends on vtype and vl. Registers of 256 bits (VLEN), as the grammar lays them out; elements up to 64.
// Elements past vl or masked off are left as they were, one of the two behaviors an “agnostic” setting allows.
// An encoding the specification reserves (group of registers not aligned, width that does not exist) stops the run.
// Estimates (vfrec7, vfrsqrt7) are exact: the specification gives their tables. Unordered sums are made in order.
import { aes, clmul, sha } from './simd.ts';
import { SM4_BOX } from './a64vec.ts';
import { BF16, FMT, rec7, RNE, ROD, rsqrt7, RTZ, SoftFloat, type Format } from './softfp.ts';

/** What the vector unit needs from the processor. */
export interface RvHost {
  /** The 32 vector registers, one after the other, least significant byte first. */
  v: Uint8Array;
  x(n: number): bigint; setX(n: number, v: bigint): void;
  /** Floating-point register read in a format (a value not boxed in ones is the quiet NaN), and written, boxed. */
  f(n: number, f: Format): bigint; setF(n: number, v: bigint, f: Format): void;
  csr(n: number): bigint; setCsr(n: number, v: bigint): void;
  load(a: bigint, n: number): bigint; store(a: bigint, n: number, v: bigint): void;
  /** Several bytes at once. */
  read(a: bigint, n: number): Uint8Array; put(a: bigint, b: Uint8Array): void;
  /** Whether an address can be read. */
  readable(a: bigint, n: number): boolean;
  /** Rounding mode of frm, and exceptions added to fflags. */
  mode(): number; raise(flags: number): void;
  stop(why: string): never;
}
/** Bytes of a vector register. */
export const VLENB = 32;
const VSTART = 8, VXSAT = 9, VXRM = 10, VL = 0xc20, VTYPE = 0xc21;
const B = BigInt, mask = (w: number): bigint => (1n << B(8 * w)) - 1n;
type Fn = (a: bigint, b: bigint, w: number) => bigint;

export class Rvv {
  readonly h: RvHost; readonly #r: Uint8Array; readonly #d: DataView; readonly #xl: number; readonly #fp = new SoftFloat();
  /** Of the instruction in progress: element (bytes), group as a power of two, length, first element. */
  #w = 1; #g = 0; #vl = 0; #from = 0; #sat = false; #rm = 0;
  constructor(h: RvHost, xlen: number) { this.h = h; this.#r = h.v; this.#d = new DataView(h.v.buffer, h.v.byteOffset, h.v.byteLength); this.#xl = xlen; }

  // ---------- registers ----------
  #get(r: number, i: number, w: number): bigint { const o = r * VLENB + i * w, d = this.#d; return w === 1 ? B(this.#r[o]) : w === 2 ? B(d.getUint16(o, true)) : w === 4 ? B(d.getUint32(o, true)) : d.getBigUint64(o, true); }
  #sget(r: number, i: number, w: number): bigint { return B.asIntN(8 * w, this.#get(r, i, w)); }
  #put(r: number, i: number, w: number, v: bigint) { const o = r * VLENB + i * w, d = this.#d; if (w === 1) this.#r[o] = Number(v & 255n); else if (w === 2) d.setUint16(o, Number(v & 0xffffn), true); else if (w === 4) d.setUint32(o, Number(v & 0xffffffffn), true); else d.setBigUint64(o, v & 0xffffffffffffffffn, true); }
  #bit(r: number, i: number): boolean { return (this.#r[r * VLENB + (i >> 3)] >> (i & 7) & 1) === 1; }
  #setBit(r: number, i: number, v: boolean) { const o = r * VLENB + (i >> 3), k = 1 << (i & 7); this.#r[o] = v ? this.#r[o] | k : this.#r[o] & ~k; }
  /** A copy of n bytes of registers from r, for the instructions that read what they write. */
  #copy(r: number, n: number): Uint8Array { return this.#r.slice(r * VLENB, r * VLENB + n); }

  // ---------- configuration ----------
  #vlmax(w: number, g: number): number { return Math.floor((VLENB / w) * 2 ** g); }
  /** vtype as the processor keeps it: the bit “illegal” alone when it does not have this combination. */
  #legal(t: bigint): { w: number; g: number } | null {
    const l = Number(t & 7n), w = 1 << Number(t >> 3n & 7n), g = l > 4 ? l - 8 : l;
    return t >> 8n || l === 4 || w > 8 || g < 0 && w > 8 * 2 ** g ? null : { w, g };
  }
  #config(word: number) {
    const rd = word >> 7 & 31, rs1 = word >> 15 & 31, imm = word >>> 30 === 3, reg = word >>> 25 === 0x40; if (word >>> 31 && !imm && !reg) this.h.stop('reserved encoding of vsetvl');
    const t = reg ? this.h.x(word >> 20 & 31) : B(word >>> 20 & (imm ? 0x3ff : 0x7ff)), c = this.#legal(t);
    if (!c) { this.h.setCsr(VTYPE, 1n << B(this.#xl - 1)); this.h.setCsr(VL, 0n); this.h.setX(rd, 0n); this.h.setCsr(VSTART, 0n); return; }
    const max = this.#vlmax(c.w, c.g), ask = imm ? B(rs1) : rs1 ? this.h.x(rs1) : rd ? B(max) : this.h.csr(VL), vl = ask < B(max) ? ask : B(max);
    this.h.setCsr(VTYPE, t); this.h.setCsr(VL, vl); this.h.setCsr(VSTART, 0n); this.h.setX(rd, vl);
  }
  /** Reads the setting an instruction runs with. */
  #setting() {
    const c = this.#legal(this.h.csr(VTYPE)); if (!c) this.h.stop('vector instruction without a valid vtype (no vsetvli before it)');
    this.#w = c.w; this.#g = c.g; this.#vl = Number(this.h.csr(VL)); this.#from = Number(this.h.csr(VSTART));
  }
  /** Group of 2^g registers from r: aligned, and not larger than eight. */
  #group(r: number, g: number) { if (g > 3 || g < -3 || g > 0 && r % 2 ** g) this.h.stop(`reserved: v${r} is not the start of a group of ${2 ** g} vector registers`); }
  /** The active elements. */
  #each(vm: number, f: (i: number) => void, from = this.#from, to = this.#vl) { for (let i = from; i < to; i++) if (vm || this.#bit(0, i)) f(i); }

  /** Executes an instruction of the vector opcodes; false when it is not one. */
  run(word: number): boolean {
    const op = word & 127, f3 = word >> 12 & 7;
    if (op === 0x57 && f3 === 7) { this.#config(word); return true; }
    if (op === 0x07 || op === 0x27) { if (f3 && f3 < 5) return false; this.#memory(word); this.h.setCsr(VSTART, 0n); return true; }
    if (op !== 0x57 && !(op === 0x77 && f3 === 2)) return false;
    // copies of whole registers do not depend on the setting
    this.#sat = false; this.#fp.flags = 0; if (op === 0x57 && f3 === 3 && word >>> 26 === 0x27) { this.#move(word); this.h.setCsr(VSTART, 0n); return true; }
    this.#setting(); if (op === 0x77) this.#crypto(word); else if (f3 === 1 || f3 === 5) this.#float(word); else if (f3 === 2 || f3 === 6) this.#multiply(word); else this.#integer(word);
    if (this.#sat) this.h.setCsr(VXSAT, 1n); if (this.#fp.flags) this.h.raise(this.#fp.flags);
    this.h.setCsr(VSTART, 0n); return true;
  }
  #reserved(word: number): never { return this.h.stop(`reserved vector encoding 0x${(word >>> 0).toString(16)}`); }
  /** vmv1r to vmv8r. */
  #move(word: number) { const n = (word >> 15 & 31) + 1, vs2 = word >> 20 & 31, vd = word >> 7 & 31, c = this.#legal(this.h.csr(VTYPE)); if (![1, 2, 4, 8].includes(n) || vs2 % n || vd % n) this.#reserved(word); const at = Number(this.h.csr(VSTART)) * (c?.w ?? 1); if (at < n * VLENB) this.#r.copyWithin(vd * VLENB + at, vs2 * VLENB + at, (vs2 + n) * VLENB); }

  // ---------- memory ----------
  #memory(word: number) {
    const load = (word & 127) === 0x07, vd = word >> 7 & 31, rs1 = this.h.x(word >> 15 & 31), sub = word >> 20 & 31, vm = word >> 25 & 1, mop = word >> 26 & 3, nf = (word >>> 29) + 1, w = [1, 0, 0, 0, 0, 2, 4, 8][word >> 12 & 7];
    /** Elements one after the other in memory and in the registers, from the first left to do. */
    const run = (n: number, size: number, from: number) => { if (n <= from) return; const o = vd * VLENB + from * size, k = (n - from) * size, a = at(rs1 + B(from * size)); if (load) this.#r.set(this.h.read(a, k), o); else this.h.put(a, this.#r.slice(o, o + k)); };
    if (word >> 28 & 1) this.#reserved(word);
    const at = (a: bigint) => B.asUintN(this.#xl, a), start = Number(this.h.csr(VSTART));
    if (mop === 0 && sub === 8) { if (!vm || ![1, 2, 4, 8].includes(nf) || vd % nf || !load && w !== 1) this.#reserved(word); run(nf * VLENB / w, w, start); return; }
    this.#setting();
    if (mop === 0 && sub === 11) { if (!vm || w !== 1 || nf !== 1) this.#reserved(word); run(Math.ceil(this.#vl / 8), 1, start); return; }
    const indexed = mop & 1, ew = indexed ? this.#w : w, g = indexed ? this.#g : this.#g + Math.log2(w / this.#w), step = Math.max(1, 2 ** g), first = mop === 0 && sub === 16; if (mop === 0 && sub && !(first && load)) this.#reserved(word);
    this.#group(vd, g); if (nf * step > 8 || vd + nf * step > 32) this.#reserved(word); if (indexed) this.#group(sub, this.#g + Math.log2(w / this.#w)); if (load && !vm && vd === 0) this.#reserved(word);
    if (mop === 0 && !sub && vm && nf === 1) { run(this.#vl, w, this.#from); return; }
    const stride = mop === 2 ? B.asIntN(this.#xl, this.h.x(sub)) : B(nf * ew);
    for (let i = this.#from; i < this.#vl; i++) {
      if (!vm && !this.#bit(0, i)) continue;
      const a = indexed ? rs1 + this.#get(sub, i, w) : rs1 + B(i) * stride;
      // fault-only-first: an element after the first that cannot be read ends the vector there
      if (first && i > 0 && !this.h.readable(at(a), nf * ew)) { this.h.setCsr(VL, B(i)); break; }
      this.h.setCsr(VSTART, B(i));
      for (let k = 0; k < nf; k++) if (load) this.#put(vd + k * step, i, ew, this.h.load(at(a + B(k * ew)), ew)); else this.h.store(at(a + B(k * ew)), ew, this.#get(vd + k * step, i, ew));
    }
  }

  // ---------- integers: vector, scalar or immediate as second operand ----------
  /** The bit added when a value is shifted right by n, in the rounding mode of vxrm. */
  #carry(v: bigint, n: bigint): bigint { if (!n) return 0n; const low = v & (1n << n) - 1n, half = 1n << n - 1n; switch (this.#rm) { case 0: return v >> n - 1n & 1n; case 1: return low > half || low === half && v >> n & 1n ? 1n : 0n; case 2: return 0n; default: return !(v >> n & 1n) && low ? 1n : 0n; } }
  #shift(v: bigint, n: bigint): bigint { return (v >> n) + this.#carry(v, n); }
  #clampS(v: bigint, w: number): bigint { const h = 1n << B(8 * w - 1); if (v >= h) { this.#sat = true; return h - 1n; } if (v < -h) { this.#sat = true; return -h; } return v; }
  #clampU(v: bigint, w: number): bigint { if (v < 0n) { this.#sat = true; return 0n; } if (v > mask(w)) { this.#sat = true; return mask(w); } return v; }
  static readonly #OPS: Record<number, Fn> = (() => {
    const s = (v: bigint, w: number) => B.asIntN(8 * w, v), n = (b: bigint, w: number) => b & B(8 * w - 1), rot = (a: bigint, k: bigint, w: number) => a << k | a >> (B(8 * w) - k) % B(8 * w) & (k ? mask(w) : 0n);
    return {
      0: (a, b) => a + b, 1: (a, b, w) => a & ~b & mask(w), 2: (a, b) => a - b, 3: (a, b) => b - a, 4: (a, b) => (a < b ? a : b), 5: (a, b, w) => (s(a, w) < s(b, w) ? a : b), 6: (a, b) => (a > b ? a : b), 7: (a, b, w) => (s(a, w) > s(b, w) ? a : b), 9: (a, b) => a & b, 10: (a, b) => a | b, 11: (a, b) => a ^ b,
      20: (a, b, w) => rot(a, (B(8 * w) - n(b, w)) % B(8 * w), w), 21: (a, b, w) => rot(a, n(b, w), w), 37: (a, b, w) => a << n(b, w), 40: (a, b, w) => a >> n(b, w), 41: (a, b, w) => s(a, w) >> n(b, w),
    };
  })();
  static readonly #TESTS: ((a: bigint, b: bigint, w: number) => boolean)[] = (() => { const s = (v: bigint, w: number) => B.asIntN(8 * w, v); return [(a, b) => a === b, (a, b) => a !== b, (a, b) => a < b, (a, b, w) => s(a, w) < s(b, w), (a, b) => a <= b, (a, b, w) => s(a, w) <= s(b, w), (a, b) => a > b, (a, b, w) => s(a, w) > s(b, w)]; })();
  #integer(word: number) {
    const f = word >>> 26, f3 = word >> 12 & 7, vm = word >> 25 & 1, vs2 = word >> 20 & 31, s1 = word >> 15 & 31, vd = word >> 7 & 31, w = this.#w, g = this.#g, vv = f3 === 0, vi = f3 === 3, m = mask(w);
    // the immediate is signed, but for the shifts, slides and gathers
    const free = /^(?:12|14|15|20|21|37|40|41|42|43|44|45|46|47|53)$/.test(String(f)), scalar = vi ? (free ? B(s1) : B.asUintN(8 * w, B.asIntN(5, B(s1)))) : vv ? 0n : B.asUintN(8 * w, B.asIntN(this.#xl, this.h.x(s1)));
    const b = vv ? (i: number) => this.#get(s1, i, w) : () => scalar, dst = (r: number, k = g) => { this.#group(r, k); if (!vm && r === 0) this.#reserved(word); };
    const src = () => { this.#group(vs2, g); if (vv) this.#group(s1, g); };
    if (f === 20 && vi || f === 21 && vi) { dst(vd); src(); const k = B((f & 1) << 5 | s1); this.#each(vm, (i) => this.#put(vd, i, w, Rvv.#OPS[20](this.#get(vs2, i, w), k, w))); return; }
    const op = Rvv.#OPS[f]; if (op) { if (vi && (f === 1 || f === 2 || f >= 4 && f <= 7) || vv && f === 3) this.#reserved(word); dst(vd); src(); this.#each(vm, (i) => this.#put(vd, i, w, op(this.#get(vs2, i, w), b(i), w))); return; }
    if (f >= 24 && f < 32) { src(); const t = Rvv.#TESTS[f - 24]; if (vv && f >= 30 || vi && (f === 26 || f === 27)) this.#reserved(word); this.#each(vm, (i) => this.#setBit(vd, i, t(this.#get(vs2, i, w), b(i), w))); return; }
    this.#rm = Number(this.h.csr(VXRM) & 3n);
    switch (f) {
      case 12: { // vrgather
        dst(vd); this.#group(vs2, g); const max = this.#vlmax(w, g); if (vv) this.#group(s1, g); if (vd === vs2 || vv && vd === s1) this.#reserved(word);
        const far = vv ? 0n : vi ? B(s1) : B.asUintN(this.#xl, this.h.x(s1)); this.#each(vm, (i) => { const k = vv ? this.#get(s1, i, w) : far; this.#put(vd, i, w, k < B(max) ? this.#get(vs2, Number(k), w) : 0n); }); return;
      }
      case 14: if (vv) { // vrgatherei16
        dst(vd); this.#group(vs2, g); this.#group(s1, g + 1 - Math.log2(w)); if (vd === vs2 || vd === s1) this.#reserved(word); const max = this.#vlmax(w, g); this.#each(vm, (i) => { const k = Number(this.#get(s1, i, 2)); this.#put(vd, i, w, k < max ? this.#get(vs2, k, w) : 0n); }); return;
      } // falls through: vslideup, vslidedown
      case 15: { if (vv) this.#reserved(word); dst(vd); this.#group(vs2, g); if (f === 14 && vd === vs2) this.#reserved(word); const k = vi ? B(s1) : B.asUintN(this.#xl, this.h.x(s1)), max = B(this.#vlmax(w, g));
        if (f === 14) { if (k < B(this.#vl)) this.#each(vm, (i) => this.#put(vd, i, w, this.#get(vs2, i - Number(k), w)), Math.max(this.#from, Number(k))); } else this.#each(vm, (i) => this.#put(vd, i, w, B(i) + k < max ? this.#get(vs2, i + Number(k), w) : 0n)); return; }
      case 16: case 18: { if (vm || vd === 0 || f === 18 && vi) this.#reserved(word); this.#group(vd, g); src(); this.#each(1, (i) => { const c = this.#bit(0, i) ? 1n : 0n, a = this.#get(vs2, i, w); this.#put(vd, i, w, f === 16 ? a + b(i) + c : a - b(i) - c); }); return; }
      case 17: case 19: { if (f === 19 && vi) this.#reserved(word); src(); this.#each(1, (i) => { const c = !vm && this.#bit(0, i) ? 1n : 0n, a = this.#get(vs2, i, w); this.#setBit(vd, i, f === 17 ? a + b(i) + c > m : a < b(i) + c); }); return; }
      case 23: { this.#group(vd, g); if (vm && vs2 || !vm && vd === 0) this.#reserved(word); if (vv) this.#group(s1, g); if (!vm) this.#group(vs2, g); this.#each(1, (i) => this.#put(vd, i, w, vm || this.#bit(0, i) ? b(i) : this.#get(vs2, i, w))); return; }
      case 32: case 33: case 34: case 35: { if (vi && f > 33) this.#reserved(word); dst(vd); src(); const S = f & 1; this.#each(vm, (i) => { const a = this.#get(vs2, i, w), c = b(i), x = S ? B.asIntN(8 * w, a) : a, y = S ? B.asIntN(8 * w, c) : c, r = f < 34 ? x + y : x - y; this.#put(vd, i, w, S ? this.#clampS(r, w) : this.#clampU(r, w)); }); return; }
      case 39: { dst(vd); src(); this.#each(vm, (i) => this.#put(vd, i, w, this.#clampS(this.#shift(this.#sget(vs2, i, w) * B.asIntN(8 * w, b(i)), B(8 * w - 1)), w))); return; }
      case 42: case 43: { dst(vd); src(); this.#each(vm, (i) => this.#put(vd, i, w, this.#shift(f === 42 ? this.#get(vs2, i, w) : this.#sget(vs2, i, w), b(i) & B(8 * w - 1)))); return; }
      case 44: case 45: case 46: case 47: { // narrowing: the source is twice as wide
        if (w > 4) this.#reserved(word); dst(vd); this.#group(vs2, g + 1); if (vv) this.#group(s1, g);
        this.#each(vm, (i) => { const k = b(i) & B(16 * w - 1), a = f & 1 ? this.#sget(vs2, i, 2 * w) : this.#get(vs2, i, 2 * w); this.#put(vd, i, w, f < 46 ? a >> k : f === 46 ? this.#clampU(this.#shift(a, k), w) : this.#clampS(this.#shift(a, k), w)); }); return;
      }
      case 48: case 49: { if (!vv || w > 4) this.#reserved(word); this.#group(vs2, g); if (!this.#vl) return; let r = f & 1 ? this.#sget(s1, 0, 2 * w) : this.#get(s1, 0, 2 * w); this.#each(vm, (i) => { r += f & 1 ? this.#sget(vs2, i, w) : this.#get(vs2, i, w); }); this.#put(vd, 0, 2 * w, r); return; }
      case 53: { if (w > 4) this.#reserved(word); dst(vd, g + 1); src(); this.#each(vm, (i) => this.#put(vd, i, 2 * w, this.#get(vs2, i, w) << (b(i) & B(16 * w - 1)))); return; }
    }
    this.#reserved(word);
  }

  // ---------- integers: products, divisions, reductions, masks ----------
  #multiply(word: number) {
    const f = word >>> 26, vv = (word >> 12 & 7) === 2, vm = word >> 25 & 1, vs2 = word >> 20 & 31, s1 = word >> 15 & 31, vd = word >> 7 & 31, w = this.#w, g = this.#g, bits = B(8 * w), min = -(1n << bits - 1n);
    const x = vv ? 0n : B.asIntN(this.#xl, this.h.x(s1)), xs = B.asIntN(8 * w, x), xu = B.asUintN(8 * w, x), S1 = vv ? (i: number) => this.#sget(s1, i, w) : () => xs, U1 = vv ? (i: number) => this.#get(s1, i, w) : () => xu, S2 = (i: number) => this.#sget(vs2, i, w), U2 = (i: number) => this.#get(vs2, i, w);
    const dst = (k = g) => { this.#group(vd, k); if (!vm && vd === 0) this.#reserved(word); }, src = () => { this.#group(vs2, g); if (vv) this.#group(s1, g); }, set = (h: (i: number) => bigint) => { dst(); src(); this.#each(vm, (i) => this.#put(vd, i, w, h(i))); };
    if (f < 8) { // reductions
      if (!vv) this.#reserved(word); this.#group(vs2, g); if (!this.#vl) return; const U = U2, S = S2; let r = f === 5 || f === 7 ? this.#sget(s1, 0, w) : this.#get(s1, 0, w);
      this.#each(vm, (i) => { switch (f) { case 0: r += U(i); break; case 1: r &= U(i); break; case 2: r |= U(i); break; case 3: r ^= U(i); break; case 4: if (U(i) < r) r = U(i); break; case 5: if (S(i) < r) r = S(i); break; case 6: if (U(i) > r) r = U(i); break; default: if (S(i) > r) r = S(i); } }); this.#put(vd, 0, w, r); return;
    }
    if (f >= 24 && f < 32) { // masks: bit by bit
      if (!vv || !vm) this.#reserved(word); this.#each(1, (i) => { const a = this.#bit(vs2, i), b = this.#bit(s1, i); this.#setBit(vd, i, [a && !b, a && b, a || b, a !== b, a || !b, !(a && b), !(a || b), a === b][f - 24]); }); return;
    }
    this.#rm = Number(this.h.csr(VXRM) & 3n);
    switch (f) {
      case 8: return set((i) => this.#shift(U2(i) + U1(i), 1n)); case 9: return set((i) => this.#shift(S2(i) + S1(i), 1n)); case 10: return set((i) => this.#shift(U2(i) - U1(i), 1n)); case 11: return set((i) => this.#shift(S2(i) - S1(i), 1n));
      case 12: if (w !== 8) this.#reserved(word); return set((i) => clmul(U2(i), U1(i))); case 13: if (w !== 8) this.#reserved(word); return set((i) => clmul(U2(i), U1(i)) >> 64n);
      case 14: { if (vv) this.#reserved(word); dst(); this.#group(vs2, g); if (vd === vs2) this.#reserved(word); this.#each(vm, (i) => this.#put(vd, i, w, i ? U2(i - 1) : xu)); return; }
      case 15: { if (vv) this.#reserved(word); dst(); this.#group(vs2, g); const n = this.#vl; this.#each(vm, (i) => this.#put(vd, i, w, i < n - 1 ? U2(i + 1) : xu)); return; }
      case 16: {
        if (!vv) { if (vs2 || !vm) this.#reserved(word); if (this.#from < this.#vl) this.#put(vd, 0, w, xu); return; }
        if (s1 === 0) { if (!vm) this.#reserved(word); this.h.setX(vd, B.asIntN(this.#xl, S2(0))); return; }
        if (s1 === 16) { let n = 0n; this.#each(vm, (i) => { if (this.#bit(vs2, i)) n++; }, 0); this.h.setX(vd, n); return; }
        if (s1 === 17) { let r = -1n; for (let i = 0; i < this.#vl; i++) if ((vm || this.#bit(0, i)) && this.#bit(vs2, i)) { r = B(i); break; } this.h.setX(vd, r); return; }
        break;
      }
      case 18: {
        if (!vv) break; const k = { 2: 8, 3: 8, 4: 4, 5: 4, 6: 2, 7: 2 }[s1];
        // from elements of 4 bits: with the small-integer extension of the Andes processors, reserved elsewhere
        if (k) { const n = w / k; if (n < .5) this.#reserved(word); dst(); this.#group(vs2, g - Math.log2(k)); this.#each(vm, (i) => this.#put(vd, i, w, n < 1 ? this.#nibble(vs2, i, (s1 & 1) === 1) : s1 & 1 ? this.#sget(vs2, i, n) : this.#get(vs2, i, n))); return; }
        const rev = (v: bigint, n: number) => { let r = 0n; for (let i = 0; i < n; i++) { r = r << 1n | v & 1n; v >>= 1n; } return r; }, bytes = (v: bigint, h: (x: bigint) => bigint, back: boolean) => { let r = 0n; for (let i = 0; i < w; i++) r |= h(v >> B(8 * i) & 255n) << B(8 * (back ? w - 1 - i : i)); return r; };
        const len = (v: bigint) => (v ? v.toString(2).length : 0), one: Record<number, (v: bigint) => bigint> = { 8: (v) => bytes(v, (y) => rev(y, 8), false), 9: (v) => bytes(v, (y) => y, true), 10: (v) => rev(v, 8 * w), 12: (v) => B(8 * w - len(v)), 13: (v) => (v ? B(len(v & -v) - 1) : bits), 14: (v) => { let n = 0n; for (; v; v &= v - 1n) n++; return n; } };
        const h = one[s1]; if (!h) break; dst(); this.#group(vs2, g); this.#each(vm, (i) => this.#put(vd, i, w, h(U2(i)))); return;
      }
      case 20: {
        if (!vv) break;
        if (s1 >= 1 && s1 <= 3) { if (vd === vs2 || !vm && vd === 0 || this.#from) this.#reserved(word); let seen = false; this.#each(vm, (i) => { const a = this.#bit(vs2, i), first = a && !seen; this.#setBit(vd, i, s1 === 1 ? !seen && !a : s1 === 2 ? first : !seen); if (a) seen = true; }); return; }
        if (s1 === 16) { if (this.#from) this.#reserved(word); dst(); let n = 0n; const src2 = this.#copy(vs2, VLENB); this.#each(vm, (i) => { this.#put(vd, i, w, n); if (src2[i >> 3] >> (i & 7) & 1) n++; }); return; }
        if (s1 === 17) { if (vs2) this.#reserved(word); dst(); this.#each(vm, (i) => this.#put(vd, i, w, B(i))); return; }
        break;
      }
      case 23: { if (!vv || !vm || this.#from) this.#reserved(word); this.#group(vd, g); this.#group(vs2, g); if (vd === vs2) this.#reserved(word); let k = 0; for (let i = 0; i < this.#vl; i++) if (this.#bit(s1, i)) this.#put(vd, k++, w, U2(i)); return; }
      case 32: return set((i) => { const b = U1(i); return b ? U2(i) / b : mask(w); }); case 33: return set((i) => { const a = S2(i), b = S1(i); return !b ? -1n : a === min && b === -1n ? min : a / b; });
      case 34: return set((i) => { const b = U1(i); return b ? U2(i) % b : U2(i); }); case 35: return set((i) => { const a = S2(i), b = S1(i); return !b ? a : a === min && b === -1n ? 0n : a % b; });
      case 36: return set((i) => U2(i) * U1(i) >> bits); case 37: return set((i) => U2(i) * U1(i)); case 38: return set((i) => S2(i) * U1(i) >> bits); case 39: return set((i) => S2(i) * S1(i) >> bits);
      case 41: return set((i) => U1(i) * this.#get(vd, i, w) + U2(i)); case 43: return set((i) => U2(i) - U1(i) * this.#get(vd, i, w)); case 45: return set((i) => U1(i) * U2(i) + this.#get(vd, i, w)); case 47: return set((i) => this.#get(vd, i, w) - U1(i) * U2(i));
    }
    if (f >= 48) { // widening
      if (w > 4) this.#reserved(word); dst(g + 1); const W = 2 * w, wide = f >= 52 && f < 56; this.#group(vs2, wide ? g + 1 : g); if (vv) this.#group(s1, g); const old = (i: number) => this.#get(vd, i, W);
      const h: Record<number, (i: number) => bigint> = {
        48: (i) => U2(i) + U1(i), 49: (i) => S2(i) + S1(i), 50: (i) => U2(i) - U1(i), 51: (i) => S2(i) - S1(i), 52: (i) => this.#get(vs2, i, W) + U1(i), 53: (i) => this.#get(vs2, i, W) + S1(i), 54: (i) => this.#get(vs2, i, W) - U1(i), 55: (i) => this.#get(vs2, i, W) - S1(i),
        56: (i) => U2(i) * U1(i), 58: (i) => S2(i) * U1(i), 59: (i) => S2(i) * S1(i), 60: (i) => U1(i) * U2(i) + old(i), 61: (i) => S1(i) * S2(i) + old(i), 62: (i) => U1(i) * S2(i) + old(i), 63: (i) => S1(i) * U2(i) + old(i),
      };
      if (h[f] && !(f === 62 && vv)) { this.#each(vm, (i) => this.#put(vd, i, W, h[f](i))); return; }
    }
    this.#reserved(word);
  }

  // ---------- instructions of the makers, by name ----------
  #nibble(r: number, i: number, signed: boolean): bigint { const v = B(this.#r[r * VLENB + (i >> 1)] >> 4 * (i & 1) & 15); return signed ? B.asIntN(4, v) : v; }
  /** The vector instructions T-Head and Andes added: products of quarters of an element, products added to elements four times
   *  as large, loads and conversions of 4-bit integers, bfloat16, and x·H1 + H0. False when m is none of them. */
  maker(m: string, word: number): boolean {
    const vd = word >> 7 & 31, s1 = word >> 15 & 31, vs2 = word >> 20 & 31, vm = word >> 25 & 1, fp = this.#fp; let q: RegExpExecArray | null; fp.flags = 0;
    const int = (v: bigint, bits: number, signed: boolean) => (signed ? B.asIntN(bits, v) : B.asUintN(bits, v)), done = () => { if (fp.flags) this.h.raise(fp.flags); this.h.setCsr(VSTART, 0n); return true; };
    if ((q = /^(?:th\.vmaqa|nds\.vd4dot)(s|u|su|us)?\.v([vx])$/.exec(m))) {
      this.#setting(); const w = this.#w, g = this.#g, n = 2 * w, one = q[1] !== 'u' && q[1] !== 'us', two = q[1] !== 'u' && q[1] !== 'su', x = q[2] === 'x' ? this.h.x(s1) : null; if (w < 4 || w > 4 && m.startsWith('th')) this.#reserved(word);
      this.#group(vd, g); this.#group(vs2, g); if (x === null) this.#group(s1, g); if (!vm && vd === 0) this.#reserved(word);
      this.#each(vm, (i) => { const a = x ?? this.#get(s1, i, w), b = this.#get(vs2, i, w); let t = this.#get(vd, i, w); for (let j = 0; j < 4; j++) t += int(a >> B(n * j), n, one) * int(b >> B(n * j), n, two); this.#put(vd, i, w, t); }); return done();
    }
    if ((q = /^nds\.vqmacc(u|us|su)?\.v([vx])$/.exec(m))) {
      this.#setting(); const w = this.#w, g = this.#g, n = 8 * w, one = q[1] !== 'u' && q[1] !== 'us', two = q[1] !== 'u' && q[1] !== 'su', x = q[2] === 'x' ? this.h.x(s1) : null; if (w > 2) this.#reserved(word);
      this.#group(vd, g + 2); this.#group(vs2, g); if (x === null) this.#group(s1, g); if (!vm && vd === 0) this.#reserved(word);
      this.#each(vm, (i) => this.#put(vd, i, 4 * w, this.#get(vd, i, 4 * w) + int(x ?? this.#get(s1, i, w), n, one) * int(this.#get(vs2, i, w), n, two))); return done();
    }
    // 4×4 matrices of bytes: the one of vs1 by each of vs2, added to those of 32 bits of vd (the mask says which of the 16 results)
    if ((q = /^xl\.vqmacc(u|us|su)?\.vv$/.exec(m))) {
      this.#setting(); const g = this.#g, one = q[1] !== 'u' && q[1] !== 'us', two = q[1] !== 'u' && q[1] !== 'su'; if (this.#w !== 1 || this.#from % 16) this.#reserved(word); this.#group(vd, g + 2); this.#group(vs2, g); if (!vm && vd === 0) this.#reserved(word);
      for (let n = this.#from >> 4; n < this.#vl >> 4; n++) for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) { if (!vm && !this.#bit(0, 4 * r + c)) continue; const at = 16 * n + 4 * r + c; let t = this.#get(vd, at, 4); for (let k = 0; k < 4; k++) t += int(this.#get(s1, 4 * r + k, 1), 8, one) * int(this.#get(vs2, 16 * n + 4 * k + c, 1), 8, two); this.#put(vd, at, 4, t); }
      return done();
    }
    if ((q = /^nds\.vfwcvt\.f\.(n|b)(u?)\.v$/.exec(m))) {
      this.#setting(); const w = this.#w, g = this.#g, half = q[1] === 'n', signed = !q[2]; if (w !== 2 && w !== 4) this.#reserved(word); this.#group(vd, g); this.#group(vs2, g - Math.log2(half ? 2 * w : w)); if (!vm && vd === 0) this.#reserved(word);
      this.#each(vm, (i) => this.#put(vd, i, w, fp.fromInt(half ? this.#nibble(vs2, i, signed) : signed ? this.#sget(vs2, i, 1) : this.#get(vs2, i, 1), FMT[w], RNE))); return done();
    }
    if (m === 'nds.vfwcvt.s.bf16' || m === 'nds.vfncvt.bf16.s') {
      this.#setting(); const up = m === 'nds.vfwcvt.s.bf16', g = this.#g, mode = this.h.mode(); if (this.#w !== 2) this.#reserved(word); this.#group(vd, up ? g + 1 : g); this.#group(vs2, up ? g : g + 1);
      this.#each(1, (i) => (up ? this.#put(vd, i, 4, fp.convert(this.#get(vs2, i, 2), BF16, FMT[4], mode)) : this.#put(vd, i, 2, fp.convert(this.#get(vs2, i, 4), FMT[4], BF16, mode)))); return done();
    }
    if (m === 'nds.vfpmadt.vf' || m === 'nds.vfpmadb.vf') {
      this.#setting(); const g = this.#g, mode = this.h.mode(), pair = this.h.f(s1, FMT[8]), high = pair >> 16n & 0xffffn, low = pair & 0xffffn, [a, c] = m === 'nds.vfpmadt.vf' ? [high, low] : [low, high]; if (this.#w !== 2) this.#reserved(word); this.#group(vd, g); this.#group(vs2, g); if (!vm && vd === 0) this.#reserved(word);
      this.#each(vm, (i) => this.#put(vd, i, 2, fp.fma(a, this.#get(vs2, i, 2), c, FMT[2], mode, false, false))); return done();
    }
    if ((q = /^nds\.v(le4|ln8|lnu8)\.v$/.exec(m))) {
      this.#setting(); const from = B.asUintN(this.#xl, this.h.x(s1)), at = (i: number) => B.asUintN(this.#xl, from + B(i >> 1)), g = this.#g - Math.log2(this.#w), start = this.#from & ~1;
      if (q[1] === 'le4') { this.#group(vd, g - 1); const n = this.#vl + 1 - start >> 1; if (n > 0) this.#r.set(this.h.read(at(start), n), vd * VLENB + (start >> 1)); return done(); }
      this.#group(vd, g); if (!vm && vd === 0) this.#reserved(word); this.#each(vm, (i) => { const v = this.h.load(at(i), 1) >> B(4 * (i & 1)) & 15n; this.#put(vd, i, 1, q![1] === 'ln8' ? B.asIntN(4, v) : v); }); return done();
    }
    return false;
  }

  // ---------- floating point ----------
  #float(word: number) {
    const f = word >>> 26, vv = (word >> 12 & 7) === 1, vm = word >> 25 & 1, vs2 = word >> 20 & 31, s1 = word >> 15 & 31, vd = word >> 7 & 31, w = this.#w, g = this.#g, fp = this.#fp, F = FMT[w], G = FMT[2 * w], W = 2 * w, mode = this.h.mode(), sign = 1n << B(8 * w - 1);
    const dst = (k = g) => { this.#group(vd, k); if (!vm && vd === 0) this.#reserved(word); }, src = () => { this.#group(vs2, g); if (vv) this.#group(s1, g); }, A = (i: number) => this.#get(vs2, i, w), D = (i: number) => this.#get(vd, i, w);
    const unary = f === 18 && vv; if (!unary && w < 2 || w > 8) this.#reserved(word);
    const scalar = vv || unary ? 0n : this.h.f(s1, F), b = vv ? (i: number) => this.#get(s1, i, w) : () => scalar, set = (h: (i: number) => bigint) => { dst(); src(); this.#each(vm, (i) => this.#put(vd, i, w, h(i))); };
    switch (f) {
      case 0: return set((i) => fp.add(A(i), b(i), F, mode)); case 2: return set((i) => fp.add(A(i), b(i), F, mode, true)); case 39: if (vv) break; return set((i) => fp.add(b(i), A(i), F, mode, true));
      case 4: return set((i) => fp.extreme(false, A(i), b(i), F)); case 6: return set((i) => fp.extreme(true, A(i), b(i), F)); case 8: return set((i) => A(i) & ~sign | b(i) & sign); case 9: return set((i) => A(i) & ~sign | ~b(i) & sign); case 10: return set((i) => A(i) ^ b(i) & sign);
      case 32: return set((i) => fp.div(A(i), b(i), F, mode)); case 33: if (vv) break; return set((i) => fp.div(b(i), A(i), F, mode)); case 36: return set((i) => fp.mul(A(i), b(i), F, mode));
      case 1: case 3: case 5: case 7: { if (!vv) break; this.#group(vs2, g); if (!this.#vl) return; let r = this.#get(s1, 0, w); this.#each(vm, (i) => { r = f < 4 ? fp.add(r, A(i), F, mode) : fp.extreme(f === 7, r, A(i), F); }); this.#put(vd, 0, w, r); return; }
      case 14: { if (vv) break; dst(); this.#group(vs2, g); if (vd === vs2) this.#reserved(word); this.#each(vm, (i) => this.#put(vd, i, w, i ? A(i - 1) : scalar)); return; } case 15: { if (vv) break; dst(); this.#group(vs2, g); const n = this.#vl; this.#each(vm, (i) => this.#put(vd, i, w, i < n - 1 ? A(i + 1) : scalar)); return; }
      case 16: { if (!vm) break; if (vv) { if (s1) break; this.h.setF(vd, A(0), F); return; } if (vs2) break; if (this.#from < this.#vl) this.#put(vd, 0, w, scalar); return; }
      case 19: {
        if (!vv) break; const h: Record<number, (v: bigint) => bigint> = { 0: (v) => fp.sqrt(v, F, mode), 4: (v) => rsqrt7(v, F, fp), 5: (v) => rec7(v, F, mode, fp), 16: (v) => SoftFloat.classify(v, F) }, o = h[s1]; if (!o) break;
        dst(); this.#group(vs2, g); this.#each(vm, (i) => this.#put(vd, i, w, o(A(i)))); return;
      }
      case 23: { if (vv) break; this.#group(vd, g); if (vm && vs2 || !vm && vd === 0) break; if (!vm) this.#group(vs2, g); this.#each(1, (i) => this.#put(vd, i, w, vm || this.#bit(0, i) ? scalar : A(i))); return; }
      case 24: case 25: case 27: case 28: case 29: case 31: {
        if (vv && f > 28) break; src(); const t = (i: number): boolean => { const x = A(i), y = b(i); switch (f) { case 24: return fp.compare('eq', x, y, F); case 25: return fp.compare('le', x, y, F); case 27: return fp.compare('lt', x, y, F); case 28: return !fp.compare('eq', x, y, F); case 29: return fp.compare('lt', y, x, F); default: return fp.compare('le', y, x, F); } };
        this.#each(vm, (i) => this.#setBit(vd, i, t(i))); return;
      }
      // the four products with an addition: ±(vs1 × vd) ± vs2, then ±(vs1 × vs2) ± vd
      case 40: case 41: case 42: case 43: return set((i) => fp.fma(b(i), D(i), A(i), F, mode, (f & 1) === 1, f === 41 || f === 42)); case 44: case 45: case 46: case 47: return set((i) => fp.fma(b(i), A(i), D(i), F, mode, (f & 1) === 1, f === 45 || f === 46));
    }
    if (f === 18 && vv) { this.#convert(word, s1, vm, vs2, vd, mode); return; }
    if (f >= 48 && G && w < 8) { // widening
      if (f === 49 || f === 51) { if (!vv) this.#reserved(word); this.#group(vs2, g); if (!this.#vl) return; let r = this.#get(s1, 0, W); this.#each(vm, (i) => { r = fp.add(r, fp.convert(A(i), F, G, RNE), G, mode); }); this.#put(vd, 0, W, r); return; }
      dst(g + 1); const wide = f === 52 || f === 54; this.#group(vs2, wide ? g + 1 : g); if (vv) this.#group(s1, g); const up = (v: bigint) => fp.convert(v, F, G, RNE), old = (i: number) => this.#get(vd, i, W), W2 = (i: number) => (wide ? this.#get(vs2, i, W) : up(A(i)));
      const h: Record<number, (i: number) => bigint> = {
        48: (i) => fp.add(W2(i), up(b(i)), G, mode), 50: (i) => fp.add(W2(i), up(b(i)), G, mode, true), 52: (i) => fp.add(W2(i), up(b(i)), G, mode), 54: (i) => fp.add(W2(i), up(b(i)), G, mode, true), 56: (i) => fp.mul(A(i), b(i), F, mode, G),
        60: (i) => fp.fma(b(i), A(i), old(i), F, mode, false, false, G), 61: (i) => fp.fma(b(i), A(i), old(i), F, mode, true, true, G), 62: (i) => fp.fma(b(i), A(i), old(i), F, mode, false, true, G), 63: (i) => fp.fma(b(i), A(i), old(i), F, mode, true, false, G),
        59: (i) => fp.fma(vv ? b(i) : this.h.f(s1, BF16), A(i), old(i), BF16, mode, false, false, G),
      };
      if (h[f] && (f !== 59 || w === 2)) { this.#each(vm, (i) => this.#put(vd, i, W, h[f](i))); return; }
    }
    this.#reserved(word);
  }
  /** Conversions of the same width (vs1 below 8), to twice the width (8 to 15) and from twice the width (16 and more). */
  #convert(word: number, k: number, vm: number, vs2: number, vd: number, mode: number) {
    const w = this.#w, g = this.#g, fp = this.#fp, kind = k & 7, size = k === 29 ? 2 : k >> 3; if (size > 2) this.#reserved(word);
    const from = size === 2 ? 2 * w : w, to = size === 1 ? 2 * w : w, F = FMT[from], T = FMT[to]; if (from > 8 || to > 8) this.#reserved(word);
    this.#group(vd, size === 1 ? g + 1 : g); this.#group(vs2, size === 2 ? g + 1 : g); if (!vm && vd === 0) this.#reserved(word);
    let h: (v: bigint) => bigint;
    if (k === 29 || k === 13) { if (w !== 2) this.#reserved(word); h = k === 13 ? (v) => fp.convert(v, BF16, T, mode) : (v) => fp.convert(v, F, BF16, mode); }
    else if (kind === 0 || kind === 1 || kind === 6 || kind === 7) { if (!F || from < 2) this.#reserved(word); h = (v) => fp.toInt(v, F, 8 * to, (kind & 1) === 1, kind > 5 ? RTZ : mode); }
    else if (kind === 2 || kind === 3) { if (!T || to < 2) this.#reserved(word); h = (v) => fp.fromInt(kind === 3 ? B.asIntN(8 * from, v) : v, T, mode); }
    else if (kind === 4 && size) { if (!F || !T || from < 2 || to < 2) this.#reserved(word); h = (v) => fp.convert(v, F, T, mode); }
    else if (kind === 5 && size === 2) { if (!F || !T || to < 2) this.#reserved(word); h = (v) => fp.convert(v, F, T, ROD); }
    else return this.#reserved(word);
    this.#each(vm, (i) => this.#put(vd, i, to, h(this.#get(vs2, i, from))));
  }

  // ---------- cryptography: groups of four or eight elements ----------
  #crypto(word: number) {
    const f = word >>> 26, vm = word >> 25 & 1, vs2 = word >> 20 & 31, s1 = word >> 15 & 31, vd = word >> 7 & 31, w = this.#w, g = this.#g, R = this.#r; if (!vm) this.#reserved(word);
    const wide = f >= 45 && f <= 47 && w === 8, group = f === 32 || f === 43 ? 32 : wide ? 32 : 16, n = group / w; if (w !== 4 && !wide || this.#vl % n || this.#from % n || VLENB * 2 ** g < group) this.#reserved(word);
    this.#group(vd, g); const one = f === 41; if (!one) this.#group(vs2, g);
    const at = (r: number, k: number, z = group) => R.slice(r * VLENB + k * z, r * VLENB + k * z + z), put = (k: number, b: Uint8Array) => R.set(b, vd * VLENB + k * group), W = (b: Uint8Array): bigint[] => { const d = new DataView(b.buffer, b.byteOffset), o: bigint[] = []; for (let i = 0; i < b.length; i += w) o.push(w === 4 ? B(d.getUint32(i, true)) : d.getBigUint64(i, true)); return o; };
    const J = (l: bigint[]): Uint8Array => { const b = new Uint8Array(l.length * w), d = new DataView(b.buffer); l.forEach((x, i) => (w === 4 ? d.setUint32(4 * i, Number(x & 0xffffffffn), true) : d.setBigUint64(8 * i, x & 0xffffffffffffffffn, true))); return b; };
    const x2 = (a: Uint8Array, b: Uint8Array) => a.map((v, i) => v ^ b[i]), M = 0xffffffffn, rol = (v: bigint, k: number) => (v << B(k) | v >> B(32 - k)) & M, swap = (v: bigint) => (v & 0xffn) << 24n | (v & 0xff00n) << 8n | v >> 8n & 0xff00n | v >> 24n & 0xffn;
    const box = (v: bigint) => { let r = 0n; for (let i = 0n; i < 32n; i += 8n) r |= B(SM4_BOX[Number(v >> i & 255n)]) << i; return r; }, sbox = (v: bigint) => { const b = aes.sub(Uint8Array.from([0, 8, 16, 24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0].map((k, i) => (i < 4 ? Number(v >> B(k) & 255n) : 0)))); return B(b[0]) | B(b[1]) << 8n | B(b[2]) << 16n | B(b[3]) << 24n; };
    const RCON = [1, 2, 4, 8, 16, 32, 64, 128, 27, 54], groups = (h: (k: number) => Uint8Array) => { for (let k = this.#from / n; k < this.#vl / n; k++) put(k, h(k)); };
    /** Multiplication in the field of GCM: bits in the order of the bytes, reversed inside each. */
    const brev = (b: Uint8Array): bigint => { let v = 0n; for (let i = 15; i >= 0; i--) { let y = b[i], r = 0; for (let j = 0; j < 8; j++) { r = r << 1 | y & 1; y >>= 1; } v = v << 8n | B(r); } return v; }, back = (v: bigint): Uint8Array => { const b = new Uint8Array(16); for (let i = 0; i < 16; i++) { let y = Number(v >> B(8 * i) & 255n), r = 0; for (let j = 0; j < 8; j++) { r = r << 1 | y & 1; y >>= 1; } b[i] = r; } return b; };
    const gf = (a: Uint8Array, b: Uint8Array): Uint8Array => { let y = brev(a), h = brev(b), z = 0n; for (let i = 0; i < 128; i++) { if (y >> B(i) & 1n) z ^= h; const c = h >> 127n; h = h << 1n & (1n << 128n) - 1n; if (c) h ^= 0x87n; } return back(z); };
    switch (f) {
      case 40: case 41: {
        const key = (k: number) => at(vs2, one ? 0 : k);
        switch (s1) {
          case 0: return groups((k) => aes.unmix(x2(aes.unsub(aes.unshift(at(vd, k))), key(k)))); case 1: return groups((k) => x2(aes.unsub(aes.unshift(at(vd, k))), key(k)));
          case 2: return groups((k) => x2(aes.mix(aes.shift(aes.sub(at(vd, k)))), key(k))); case 3: return groups((k) => x2(aes.shift(aes.sub(at(vd, k))), key(k)));
          case 7: if (one) return groups((k) => x2(at(vd, k), key(k))); break; case 17: if (!one) return groups((k) => gf(at(vd, k), at(vs2, k))); break;
          case 16: return groups((k) => { const rk = W(key(k)), s = W(at(vd, k)); for (let i = 0; i < 4; i++) { const t = box(s[i + 1] ^ s[i + 2] ^ s[i + 3] ^ rk[i]); s.push(s[i] ^ t ^ rol(t, 2) ^ rol(t, 10) ^ rol(t, 18) ^ rol(t, 24)); } return J(s.slice(4)); });
        }
        break;
      }
      case 44: return groups((k) => gf(x2(at(vd, k), at(s1, k)), at(vs2, k)));
      case 34: { const r = (s1 & 15) > 10 || !(s1 & 15) ? (s1 & 15) ^ 8 : s1 & 15; return groups((k) => { const c = W(at(vs2, k)), t = sbox(c[3] >> 8n | c[3] << 24n & M) ^ B(RCON[r - 1]), o = [c[0] ^ t]; for (let i = 1; i < 4; i++) o.push(o[i - 1] ^ c[i]); return J(o); }); }
      case 42: { const r = (s1 & 15) < 2 || (s1 & 15) > 14 ? (s1 & 15) ^ 8 : s1 & 15; return groups((k) => { const c = W(at(vs2, k)), p = W(at(vd, k)), t = r & 1 ? sbox(c[3]) : sbox(c[3] >> 8n | c[3] << 24n & M) ^ B(RCON[(r >> 1) - 1]), o = [p[0] ^ t]; for (let i = 1; i < 4; i++) o.push(o[i - 1] ^ p[i]); return J(o); }); }
      case 33: { const r = s1 & 7; return groups((k) => { const s = W(at(vs2, k)); for (let i = 0; i < 4; i++) { let c = 0n; for (let j = 0; j < 4; j++) c = c << 8n | B((4 * (4 * r + i) + j) * 7 & 255); const t = box(s[i + 1] ^ s[i + 2] ^ s[i + 3] ^ c); s.push(s[i] ^ t ^ rol(t, 13) ^ rol(t, 23)); } return J(s.slice(4)); }); }
      case 45: return groups((k) => { const a = W(at(vd, k)), b = W(at(vs2, k)), c = W(at(s1, k)), s0 = w === 4 ? sha.s0 : sha.t0, S1 = w === 4 ? sha.s1 : sha.t1, m = mask(w), x = [...a, b[0], b[1], b[2], b[3], c[0], c[1], c[2], c[3]]; // W0…W3, W4 W9 W10 W11, W12…W15
        const w16 = S1(x[10]) + x[5] + s0(x[1]) + x[0] & m, w17 = S1(x[11]) + x[6] + s0(x[2]) + x[1] & m, w18 = S1(w16) + x[7] + s0(x[3]) + x[2] & m, w19 = S1(w17) + x[8] + s0(x[4]) + x[3] & m; return J([w16, w17, w18, w19]); });
      case 46: case 47: return groups((k) => { const [fe, ee, bb, aa] = W(at(vs2, k)), [hh, gg, dd, cc] = W(at(vd, k)), kw = W(at(s1, k)), m = mask(w), S0 = w === 4 ? sha.S0 : sha.T0, S1 = w === 4 ? sha.S1 : sha.T1; let [a, b, c, d, e, F, G, H] = [aa, bb, cc, dd, ee, fe, gg, hh];
        for (const q of f === 46 ? [kw[2], kw[3]] : [kw[0], kw[1]]) { const t = H + S1(e) + (sha.ch(e, F, G) & m) + q, u = S0(a) + sha.maj(a, b, c); H = G; G = F; F = e; e = d + t & m; d = c; c = b; b = a; a = t + u & m; } return J([F, e, b, a]); });
      case 32: { const P1 = (v: bigint) => v ^ rol(v, 15) ^ rol(v, 23); return groups((k) => { const x = [...W(at(s1, k)), ...W(at(vs2, k))].map(swap); for (let i = 16; i < 24; i++) x.push(P1(x[i - 16] ^ x[i - 9] ^ rol(x[i - 3], 15)) ^ rol(x[i - 13], 7) ^ x[i - 6]); return J(x.slice(16).map(swap)); }); }
      case 43: return groups((k) => { const v = W(at(vd, k)).map(swap), m = W(at(vs2, k)).map(swap); let [a, b, c, d, e, F, G, H] = v;
        for (let i = 0; i < 2; i++) { const j = 2 * s1 + i, t = j < 16 ? 0x79cc4519n : 0x7a879d8an, s = rol(rol(a, 12) + e + rol(t, j % 32) & M, 7), s2 = s ^ rol(a, 12), t1 = (j < 16 ? a ^ b ^ c : a & b | a & c | b & c) + d + s2 + (m[i] ^ m[i + 4]) & M, t2 = (j < 16 ? e ^ F ^ G : e & F | ~e & M & G) + H + s + m[i] & M; d = c; c = rol(b, 9); b = a; a = t1; H = G; G = rol(F, 19); F = e; e = t2 ^ rol(t2, 9) ^ rol(t2, 17); }
        return J([a, b, c, d, e, F, G, H].map(swap)); });
    }
    this.#reserved(word);
  }
}

