// IEEE 754 arithmetic done with whole numbers: every operation is exact, then rounded once in the direction asked for, with
// the exceptions it raises. For the processors whose rounding modes and flags a program can see. Values are bit patterns of
// 2, 4, 8 or 16 bytes; bfloat16 is a format of its own.

export interface Format { /** Bytes. */ w: number; /** Bits of precision, the hidden one included. */ p: number; /** Exponent bits. */ e: number; /** Exponent of the smallest normal number. */ min: number; /** Greatest exponent. */ max: number; /** Two doubles whose sum is the number: see `TWIN`. */ twin?: true }
const format = (w: number, p: number, e: number): Format => ({ w, p, e, min: 2 - 2 ** (e - 1), max: 2 ** (e - 1) - 1 });
export const FMT: Record<number, Format> = { 2: format(2, 11, 5), 4: format(4, 24, 8), 8: format(8, 53, 11), 16: format(16, 113, 15) };
export const BF16 = format(2, 8, 8);
/** The 80-bit format of the x87 and of the 68000, without the leading bit it writes: see `unpack80`. */
export const X87 = format(10, 64, 15);
/** The long double of the PowerPC: two doubles whose sum is the number, the greater one in the upper half of the bits. Its
 *  arithmetic is that of its library, whose results are not always the nearest pair. */
export const TWIN: Format = { w: 16, p: 106, e: 11, min: -1022, max: 1023, twin: true };
const HI = 64n, LO = (1n << 64n) - 1n, BOTH = 1n << 127n | 1n << 63n;
/** An 80-bit number in the form of the other formats (its leading bit left out; the sign stays where it is), and back. Numbers
 *  that lack the leading bit they need are invalid. */
export const unpack80 = (v: bigint): bigint => { const e = v >> 64n & 0x7fffn, f = v & (1n << 63n) - 1n, s = v & 1n << 79n; if (e && !(v >> 63n & 1n)) return s | 0x7fffn << 63n | 1n << 62n; if (!e && v >> 63n & 1n) return s | 1n << 63n | f; return s | e << 63n | f; };
export const pack80 = (v: bigint): bigint => { const e = v >> 63n & 0x7fffn, f = v & (1n << 63n) - 1n; return v & 1n << 79n | e << 64n | (e ? 1n << 63n : 0n) | f; };

/** Exceptions, as bits: inexact, underflow, overflow, division by zero, invalid operation (the order of RISC-V), then a subnormal
 *  operand (x86), or one taken as zero (Arm). */
export const NX = 1, UF = 2, OF = 4, DZ = 8, NV = 16, DN = 32;
/** Rounding: to the nearest (ties to even), toward zero, down, up, to the nearest (ties away from zero), to odd. */
export const RNE = 0, RTZ = 1, RDN = 2, RUP = 3, RMM = 4, ROD = 6;

const ONE = 1n, B = BigInt;
const mask = (n: number): bigint => (ONE << B(n)) - ONE;
/** Number of bits of a value. */
export function bitLength(v: bigint): number { if (v < 0x80000000n) return v ? 32 - Math.clz32(Number(v)) : 0; let n = 0; while (v >= 0x100000000n) { if (v >> 1024n) { v >>= 1024n; n += 1024; } else if (v >> 64n) { v >>= 64n; n += 64; } else { v >>= 32n; n += 32; } } return n + 32 - Math.clz32(Number(v)); }

/** A value taken apart: m × 2^e, its sign, or infinity, or a NaN. */
export interface Parts { s: boolean; m: bigint; e: number; k: 'num' | 'inf' | 'nan'; /** A signaling NaN. */ sig: boolean }
export function parts(v: bigint, f: Format): Parts {
  if (f.twin) {
    const a = parts(v >> HI, FMT[8]), b = parts(v & LO, FMT[8]); if (a.k !== 'num' || b.k !== 'num') return a.k !== 'num' ? a : b; if (!b.m) return a; const e = Math.min(a.e, b.e), r = (a.s ? -a.m : a.m) * (ONE << B(a.e - e)) + (b.s ? -b.m : b.m) * (ONE << B(b.e - e));
    return { s: r ? r < 0n : a.s, m: r < 0n ? -r : r, e, k: 'num', sig: false };
  }
  const t = f.p - 1, x = Number(v >> B(t) & mask(f.e)), m = v & mask(t), s = (v >> B(f.w * 8 - 1) & ONE) === ONE;
  if (x === 2 ** f.e - 1) return { s, m, e: 0, k: m ? 'nan' : 'inf', sig: m !== 0n && !(m >> B(t - 1)) };
  return { s, m: x ? m | ONE << B(t) : m, e: (x || 1) - 1 + f.min - t, k: 'num', sig: false };
}
export const isNan = (v: bigint, f: Format): boolean => f.twin ? isNan(v >> HI, FMT[8]) : (v & mask(f.w * 8 - 1)) > mask(f.e) << B(f.p - 1);
export const isSnan = (v: bigint, f: Format): boolean => f.twin ? isSnan(v >> HI, FMT[8]) : isNan(v, f) && !(v >> B(f.p - 2) & ONE);
/** Quiet NaN of a processor that has a single one: positive, the first bit of the fraction alone. */
export const quiet = (f: Format): bigint => f.twin ? quiet(FMT[8]) << HI : (mask(f.e) << B(f.p - 1)) | ONE << B(f.p - 2);
export const inf = (f: Format, s = false): bigint => f.twin ? inf(FMT[8], s) << HI : (s ? ONE << B(f.w * 8 - 1) : 0n) | mask(f.e) << B(f.p - 1);
export const zero = (f: Format, s = false): bigint => (s ? ONE << B(f.w * 8 - 1) : 0n);
/** Greatest finite number. */
export const greatest = (f: Format, s = false): bigint => f.twin ? negated(0x7fefffffffffffff7c8fffffffffffffn, f, s) : inf(f, s) - ONE;
/** A number with the other sign (or as it is). */
export const negated = (v: bigint, f: Format, yes = true): bigint => (yes ? v ^ (f.twin ? BOTH : ONE << B(f.w * 8 - 1)) : v);
/** Without its sign. */
export const magnitude = (v: bigint, f: Format): bigint => negated(v, f, (v >> B(f.w * 8 - 1) & ONE) === ONE);

// ---------------------------------------------------------------------------------------------- the arithmetic of JavaScript
const view = new DataView(new ArrayBuffer(8));
const num = (v: bigint, w: number): number => { if (w === 8) { view.setBigUint64(0, v); return view.getFloat64(0); } view.setUint32(0, Number(v)); return view.getFloat32(0); };
const raw = (x: number, w: number): bigint => { if (w === 8) { view.setFloat64(0, x); return view.getBigUint64(0); } view.setFloat32(0, x); return B(view.getUint32(0)); };
/** What a product of two doubles of moderate size leaves out (Dekker). */
const left = (x: number, y: number, r: number): number => { const c = 134217729 * x, a = c - (c - x), b = x - a, d = 134217729 * y, e = d - (d - y), f = y - e; return b * f - (r - a * e - b * e - a * f); };
const BIG = 2 ** 900, SMALL = 2 ** -900;
/** What becomes of a subnormal result: kept, zero (inexact and underflow, x86), zero (underflow alone, found before rounding, Arm),
 *  or zero or the smallest normal number by the direction of rounding (MIPS, PA-RISC, V850). */
export type Flush = 0 | 1 | 2 | 3;

export class SoftFloat {
  /** Exceptions raised so far. */
  flags = 0;
  /** What becomes of subnormal results. */
  flush: Flush = 0;
  /** The last result rounded was made greater. */
  grew = false;
  /** Computes everything by whole numbers: to check the short way. */
  static slow = false;
  /** Tininess detected after rounding (RISC-V, x86) or before (Arm, PowerPC). */
  readonly after: boolean;
  constructor(after = true) { this.after = after; }

  /** Rounds down the discarded part of a: whether the magnitude goes up. */
  static up(mode: number, s: boolean, odd: boolean, rest: bigint, half: bigint): boolean {
    if (!rest) return false;
    switch (mode) { case RNE: return rest > half || rest === half && odd; case RMM: return rest >= half; case RDN: return s; case RUP: return !s; default: return false; }
  }
  /** m × 2^e in a format, rounded once. A bit that stands for a non-zero rest is the lowest of m. */
  round(s: boolean, m: bigint, e: number, f: Format, mode: number): bigint {
    if (!m) return zero(f, s); if (f.twin) return this.#pair(s, m, e, mode);
    const n = bitLength(m), t = f.p - 1, top = e + n - 1, least = f.min - t;
    // place of the last bit kept
    const cut = (lsb: number): { q: bigint; exact: boolean; up: boolean } => {
      const k = lsb - e; if (k <= 0) return { q: m << B(-k), exact: true, up: false };
      let q = m >> B(k), up = false; const rest = m - (q << B(k)); if (!rest) return { q, exact: true, up };
      if (mode === ROD) q |= ONE; else if ((up = SoftFloat.up(mode, s, (q & ONE) === ONE, rest, ONE << B(k - 1)))) q++;
      return { q, exact: false, up };
    };
    if (this.flush && top < f.min) {
      if (this.flush === 2) { this.flags |= UF; return zero(f, s); }
      const u = cut(top - t); if (!(u.q >> B(f.p) && top + 1 >= f.min)) { this.flags |= UF | NX; return this.flush === 3 && (mode === RUP && !s || mode === RDN && s) ? zero(f, s) | ONE << B(t) : zero(f, s); }
    }
    const lsb = Math.max(top - t, least); let { q, exact, up } = cut(lsb), at = lsb; this.grew = up;
    if (q >> B(f.p)) { q >>= ONE; at++; }
    if (!exact) {
      this.flags |= NX;
      if (top < f.min) { let tiny = true; if (this.after) { const u = cut(top - t); tiny = !(u.q >> B(f.p) && top + 1 >= f.min); } if (tiny) this.flags |= UF; }
    }
    if (at + t > f.max) { this.flags |= OF | NX; const least = mode === RTZ || mode === ROD || mode === RDN && !s || mode === RUP && s; this.grew = !least; return least ? greatest(f, s) : inf(f, s); }
    const sub = !(q >> B(t)), x = sub ? 0 : at + t - f.min + 1;
    return zero(f, s) | B(x) << B(t) | q & mask(t);
  }
  /** The nearest pair of doubles: what the first one leaves goes to the second. */
  #pair(s: boolean, m: bigint, e: number, mode: number): bigint {
    const d = FMT[8], at = this.flags, hi = this.round(s, m, e, d, RNE), h = parts(hi, d); if (h.k !== 'num') return hi << HI; this.flags = at;
    // The unit of the first number may be under that of the value
    const u = Math.min(e, h.e), rest = (s ? -m : m) * (ONE << B(e - u)) - (h.s ? -h.m : h.m) * (ONE << B(h.e - u)); const lo = rest ? this.round(rest < 0n, rest < 0n ? -rest : rest, u, d, mode) : 0n; return hi << HI | (lo & LO >> ONE ? lo : 0n);
  }
  /** Sum of two pairs, by the steps of the library of the PowerPC. */
  #twinAdd(x: bigint, y: bigint, mode: number): bigint {
    const d = FMT[8], [a, aa, c, cc] = [x >> HI, x & LO, y >> HI, y & LO], add = (p: bigint, q: bigint) => this.add(p, q, d, mode), sub = (p: bigint, q: bigint) => this.add(p, q, d, mode, true), odd = (v: bigint) => (v >> 52n & 0x7ffn) === 0x7ffn, nought = (v: bigint) => !(v & LO >> ONE), z = add(a, c);
    if (odd(z)) {
      if (isNan(z, d)) return z << HI; const w = add(add(add(cc, aa), c), a); if (odd(w)) return w << HI; const zz = add(aa, cc), more = SoftFloat.order(magnitude(a, d), magnitude(c, d), d) === 1;
      return w << HI | (more ? add(add(sub(a, w), c), zz) : add(add(sub(c, w), a), zz));
    }
    const q = sub(a, z), zz = add(add(add(add(q, c), sub(a, add(q, z))), aa), cc); if (nought(zz)) return z << HI; const xh = add(z, zz); return xh << HI | (odd(xh) ? 0n : add(sub(z, xh), zz));
  }
  #twinMul(x: bigint, y: bigint, mode: number): bigint {
    const d = FMT[8], [a, b, c, e] = [x >> HI, x & LO, y >> HI, y & LO], add = (p: bigint, q: bigint) => this.add(p, q, d, mode), odd = (v: bigint) => (v >> 52n & 0x7ffn) === 0x7ffn, t = this.mul(a, c, d, mode); if (!(t & LO >> ONE) || odd(t)) return t << HI;
    const tau = add(this.fma(a, c, t, d, mode, false, true), this.fma(a, e, this.mul(b, c, d, mode), d, mode)), u = add(t, tau); return u << HI | (odd(u) ? 0n : add(this.add(t, u, d, mode, true), tau));
  }
  #twinDiv(x: bigint, y: bigint, mode: number): bigint {
    const d = FMT[8], odd = (v: bigint) => (v >> 52n & 0x7ffn) === 0x7ffn, sub = (p: bigint, q: bigint) => this.add(p, q, d, mode, true), add = (p: bigint, q: bigint) => this.add(p, q, d, mode); let [a, b, c, e] = [x >> HI, x & LO, y >> HI, y & LO]; const t = this.div(a, c, d, mode); if (!(t & LO >> ONE) || odd(t)) return t << HI;
    // Scaled when the low part of a product would be lost
    if (magnitude(a, d) <= B(1023 - 969) << 52n) { const k = B(1023 + 106) << 52n; [a, b, c, e] = [a, b, c, e].map((v) => this.mul(v, k, d, mode)); }
    const s = this.mul(c, t, d, mode), w = this.fma(e, t, b, d, mode, true, false), sigma = this.fma(c, t, s, d, mode, false, true), tau = this.div(add(sub(sub(a, s), sigma), w), c, d, mode), u = add(t, tau); return u << HI | (odd(u) ? 0n : add(sub(t, u), tau));
  }
  /** NaN of an operation on these operands: the single quiet NaN, invalid when one of them signals. */
  #nan(f: Format, ...l: Parts[]): bigint { if (l.some((x) => x.sig)) this.flags |= NV; return quiet(f); }
  #invalid(f: Format): bigint { this.flags |= NV; return quiet(f); }

  /** The four operations and the square root (4) on singles and doubles, rounded to the nearest: JavaScript gives the same bits.
   *  Undefined when the result or its exceptions need whole numbers: NaN, infinities, subnormal numbers, extreme doubles. */
  quick(op: 0 | 1 | 2 | 3 | 4, a: bigint, b: bigint, w: number): bigint | undefined {
    const x = num(a, w), y = op === 4 ? 1 : num(b, w), least = w === 4 ? 2 ** -126 : 2 ** -1022, X = Math.abs(x), Y = Math.abs(y);
    if (!(X < Infinity && Y < Infinity) || X < least && X !== 0 || Y < least && Y !== 0) return undefined;
    const r = op === 0 ? x + y : op === 1 ? x - y : op === 2 ? x * y : op === 3 ? x / y : Math.sqrt(x), q = w === 4 ? Math.fround(r) : r, Q = Math.abs(q); let exact: boolean;
    if (Q === 0) { if (op > 1 && X !== 0 && Y !== 0) return undefined; exact = true; }
    else if (!(Q > least && Q < Infinity)) return undefined;
    else if (op < 2) { const z = op ? -y : y, g = r - x; exact = q === r && x - (r - g) + (z - g) === 0; }
    else if (w === 4) exact = op === 2 ? q === r : op === 3 ? q * y === x : q * q === x;
    else if (op === 2) { if (Q < SMALL || X > BIG || Y > BIG) return undefined; exact = left(x, y, q) === 0; }
    else if (op === 3) { if (X < SMALL || X > BIG || Y > BIG || Y < SMALL || Q > BIG || Q < SMALL) return undefined; const p = q * y; exact = p === x && left(q, y, p) === 0; }
    else { if (X < SMALL || X > BIG) return undefined; const p = q * q; exact = p === x && left(q, q, p) === 0; }
    if (!exact) this.flags |= NX; return raw(q, w);
  }
  add(a: bigint, b: bigint, f: Format, mode: number, sub = false, to = f): bigint {
    if (!mode && (f === FMT[8] || f === FMT[4]) && to === f && !SoftFloat.slow) { const r = this.quick(sub ? 1 : 0, a, b, f.w); if (r !== undefined) return r; }
    if (f.twin && to === f) return this.#twinAdd(a, negated(b, f, sub), mode);
    const x = parts(a, f), y = parts(b, f); if (sub) y.s = !y.s;
    if (x.k === 'nan' || y.k === 'nan') return this.#nan(to, x, y);
    if (x.k === 'inf') return y.k === 'inf' && x.s !== y.s ? this.#invalid(to) : inf(to, x.s); if (y.k === 'inf') return inf(to, y.s);
    return this.#sum(x, y, to, mode);
  }
  #sum(x: { s: boolean; m: bigint; e: number }, y: { s: boolean; m: bigint; e: number }, f: Format, mode: number): bigint {
    if (!x.m && !y.m) return zero(f, x.s === y.s ? x.s : mode === RDN);
    const e = !x.m ? y.e : !y.m ? x.e : Math.min(x.e, y.e), u = x.m ? x.m << B(x.e - e) : 0n, v = y.m ? y.m << B(y.e - e) : 0n, r = (x.s ? -u : u) + (y.s ? -v : v);
    return r ? this.round(r < 0n, r < 0n ? -r : r, e, f, mode) : zero(f, mode === RDN);
  }
  mul(a: bigint, b: bigint, f: Format, mode: number, to = f): bigint {
    if (!mode && (f === FMT[8] || f === FMT[4]) && to === f && !SoftFloat.slow) { const r = this.quick(2, a, b, f.w); if (r !== undefined) return r; }
    if (f.twin && to === f) return this.#twinMul(a, b, mode);
    const x = parts(a, f), y = parts(b, f), s = x.s !== y.s;
    if (x.k === 'nan' || y.k === 'nan') return this.#nan(to, x, y);
    if (x.k === 'inf' || y.k === 'inf') return x.k === 'num' && !x.m || y.k === 'num' && !y.m ? this.#invalid(to) : inf(to, s);
    return this.round(s, x.m * y.m, x.e + y.e, to, mode);
  }
  div(a: bigint, b: bigint, f: Format, mode: number, to = f): bigint {
    if (!mode && (f === FMT[8] || f === FMT[4]) && to === f && !SoftFloat.slow) { const r = this.quick(3, a, b, f.w); if (r !== undefined) return r; }
    if (f.twin && to === f) return this.#twinDiv(a, b, mode);
    const x = parts(a, f), y = parts(b, f), s = x.s !== y.s;
    if (x.k === 'nan' || y.k === 'nan') return this.#nan(to, x, y);
    if (x.k === 'inf') return y.k === 'inf' ? this.#invalid(to) : inf(to, s); if (y.k === 'inf') return zero(to, s);
    if (!y.m) { if (!x.m) return this.#invalid(to); this.flags |= DZ; return inf(to, s); }
    if (!x.m) return zero(to, s);
    const k = Math.max(0, (to.twin ? 260 : Math.max(f.p, to.p) + 3) + bitLength(y.m) - bitLength(x.m)), n = x.m << B(k), q = n / y.m;
    return this.round(s, q << ONE | (q * y.m === n ? 0n : ONE), x.e - y.e - k - 1, to, mode);
  }
  sqrt(a: bigint, f: Format, mode: number, to = f): bigint {
    if (!mode && (f === FMT[8] || f === FMT[4]) && to === f && !SoftFloat.slow) { const r = this.quick(4, a, 0n, f.w); if (r !== undefined) return r; }
    const x = parts(a, f); if (x.k === 'nan') return this.#nan(to, x);
    if (x.k === 'num' && !x.m) return zero(to, x.s); if (x.s) return this.#invalid(to); if (x.k === 'inf') return inf(to);
    let k = 2 * (f.twin || to.twin ? 260 : Math.max(f.p, to.p) + 3); if ((x.e - k) & 1) k++;
    const n = x.m << B(k), q = root(n);
    return this.round(false, q << ONE | (q * q === n ? 0n : ONE), (x.e - k) / 2 - 1, to, mode);
  }
  /** ±(a × b) ± c, rounded once; the operands of the product in one format, the addend and the result in another. */
  fma(a: bigint, b: bigint, c: bigint, f: Format, mode: number, neg = false, sub = false, to = f): bigint {
    const x = parts(a, f), y = parts(b, f), z = parts(c, to), s = (x.s !== y.s) !== neg; if (sub) z.s = !z.s;
    const wrong = (x.k === 'inf' && y.k === 'num' && !y.m) || (y.k === 'inf' && x.k === 'num' && !x.m);
    if (wrong) return this.#invalid(to);
    if (x.k === 'nan' || y.k === 'nan' || z.k === 'nan') return this.#nan(to, x, y, z);
    if (x.k === 'inf' || y.k === 'inf') return z.k === 'inf' && z.s !== s ? this.#invalid(to) : inf(to, s);
    if (z.k === 'inf') return inf(to, z.s);
    return this.#sum({ s, m: x.m * y.m, e: x.e + y.e }, z, to, mode);
  }
  /** From one format to another. */
  convert(a: bigint, f: Format, to: Format, mode: number): bigint {
    if (to.twin && f === FMT[16]) {
      // From quadruple precision to a pair, by the steps of the library of the PowerPC (the sign of a zero is lost)
      const d = FMT[8], hi = this.convert(a, f, d, mode); if (parts(hi, d).k !== 'num') return hi << HI; const lo = this.add(a, this.convert(hi, d, f, mode), f, mode, true, d), h = this.add(hi, lo, d, mode);
      return h << HI | this.add(this.add(hi, h, d, mode, true), lo, d, mode);
    }
    if (f.w <= 8 && to.w <= 8 && f.w >= 4 && to.w >= 4 && f.w !== to.w && !SoftFloat.slow) {
      const x = num(a, f.w); if (to.w === 8) { if (x === x && (Math.abs(x) >= 2 ** -126 || x === 0)) return raw(x, 8); } else if (!mode) { const q = Math.fround(x), Q = Math.abs(q); if (Q > 2 ** -126 && Q < Infinity || x === 0) { if (q !== x) this.flags |= NX; return raw(q, 4); } }
    }
    const x = parts(a, f); if (x.k === 'nan') return this.#nan(to, x); if (x.k === 'inf') return inf(to, x.s);
    return this.round(x.s, x.m, x.e, to, mode);
  }
  fromInt(v: bigint, f: Format, mode: number): bigint { if (v < 0x1000000n && v > -0x1000000n && (f === FMT[4] || f === FMT[8])) return raw(Number(v), f.w); return v ? this.round(v < 0n, v < 0n ? -v : v, 0, f, mode) : 0n; }
  /** Nearest whole number in the direction asked for, with its sign apart, and whether it is the value itself. */
  #whole(x: Parts, mode: number): { q: bigint; exact: boolean } {
    if (x.e >= 0) return { q: x.m << B(x.e), exact: true };
    const k = -x.e, far = k > bitLength(x.m) + 2, n = far ? bitLength(x.m) + 2 : k; let q = x.m >> B(n); const rest = x.m - (q << B(n)); if (!rest) return { q, exact: true };
    if (SoftFloat.up(mode, x.s, (q & ONE) === ONE, rest, ONE << B(n - 1))) q++;
    return { q, exact: false };
  }
  /** To an integer of n bits: past its range, or a NaN (the greatest), the closest end, invalid; the number is first multiplied by 2^by. */
  toInt(a: bigint, f: Format, n: number, signed: boolean, mode: number, by = 0): bigint {
    if (mode === RTZ && !by && (f === FMT[8] || f === FMT[4]) && !SoftFloat.slow) { const x = num(a, f.w), t = Math.trunc(x); if (Math.abs(t) < 0x40000000 && (signed || t >= 0) && n >= 32) { if (t !== x) this.flags |= NX; return B(t); } }
    const x = parts(a, f), hi = signed ? mask(n - 1) : mask(n), lo = signed ? -(ONE << B(n - 1)) : 0n;
    if (x.k !== 'num') { this.flags |= NV; return x.k === 'nan' || !x.s ? hi : lo; } x.e += by; if (x.e > 200) { if (!x.m) return 0n; this.flags |= NV; return x.s ? lo : hi; }
    const { q, exact } = this.#whole(x, mode), v = x.s ? -q : q;
    if (v > hi || v < lo) { this.flags |= NV; return v > hi ? hi : lo; }
    if (!exact) this.flags |= NX;
    return v;
  }
  /** Rounded to a whole number, still in the format; told as inexact only when asked. */
  integral(a: bigint, f: Format, mode: number, tell: boolean): bigint {
    const x = parts(a, f); if (x.k === 'nan') return this.#nan(f, x); if (x.k === 'inf' || !x.m || x.e >= 0) return a;
    const { q, exact } = this.#whole(x, mode); if (!exact && tell) this.flags |= NX;
    const at = this.flags, r = this.round(x.s, q, 0, f, RNE); this.flags = at; return r;
  }
  /** Order of two numbers: −1, 0, 1, or null with a NaN. */
  static order(a: bigint, b: bigint, f: Format): number | null {
    if (isNan(a, f) || isNan(b, f)) return null; if (f.twin) return SoftFloat.order(a >> HI, b >> HI, FMT[8]) || SoftFloat.order(a & LO, b & LO, FMT[8]); const h = ONE << B(f.w * 8 - 1), x = a & h ? -(a & h - ONE) : a, y = b & h ? -(b & h - ONE) : b;
    return x < y ? -1 : x > y ? 1 : 0;
  }
  /** a = b, a < b, a ≤ b; quiet: invalid only for a signaling NaN. */
  compare(op: 'eq' | 'lt' | 'le', a: bigint, b: bigint, f: Format, quietly = op === 'eq'): boolean {
    const o = SoftFloat.order(a, b, f);
    if (o === null) { if (!quietly || isSnan(a, f) || isSnan(b, f)) this.flags |= NV; return false; }
    return op === 'eq' ? o === 0 : op === 'lt' ? o < 0 : o <= 0;
  }
  /** Lesser or greater of two numbers (−0 below +0): the number when the other is a NaN, or (strict) a NaN as soon as one is. */
  extreme(max: boolean, a: bigint, b: bigint, f: Format, strict = false): bigint {
    if (isSnan(a, f) || isSnan(b, f)) this.flags |= NV;
    const na = isNan(a, f), nb = isNan(b, f); if (na || nb) return strict || na && nb ? quiet(f) : na ? b : a;
    const o = SoftFloat.order(a, b, f)!; if (o === 0) return max ? a & b : a | b;
    return (o > 0) === max ? a : b;
  }
  /** Class: −∞, negative normal, negative subnormal, −0, +0, subnormal, normal, +∞, signaling NaN, quiet NaN: bits 0 to 9. */
  static classify(a: bigint, f: Format): bigint {
    const x = parts(a, f); if (x.k === 'nan') return x.sig ? 256n : 512n; if (x.k === 'inf') return x.s ? 1n : 128n;
    const k = !x.m ? 2 : x.m >> B(f.p - 1) ? 0 : 1; return ONE << B(x.s ? 1 + k : k === 2 ? 4 : k === 1 ? 5 : 6);
  }
}
/** Whole square root, rounded down. */
export function root(n: bigint): bigint { if (n < 2n) return n; let x = ONE << B((bitLength(n) + 1) >> 1); for (;;) { const y = (x + n / x) >> ONE; if (y >= x) return x; x = y; } }

// ---------------------------------------------------------------------------------------------- estimates of RISC-V (7 bits)
// The tables of the specification are the values of these formulas at the middle of each interval.
const REC7 = Uint8Array.from({ length: 128 }, (_, i) => Math.round((2 / (1 + (i + 0.5) / 128) - 1) * 128));
const RSQ7 = Uint8Array.from({ length: 128 }, (_, i) => Math.round((2 / Math.sqrt((1 + ((i & 63) + 0.5) / 64) * (i & 64 ? 1 : 2)) - 1) * 128));
/** 1/√a to 7 bits (vfrsqrt7). */
export function rsqrt7(a: bigint, f: Format, s: SoftFloat): bigint {
  const x = parts(a, f), t = f.p - 1; if (x.k === 'nan') { if (x.sig) s.flags |= NV; return quiet(f); }
  if (x.k === 'num' && !x.m) { s.flags |= DZ; return inf(f, x.s); } if (x.s) { s.flags |= NV; return quiet(f); } if (x.k === 'inf') return 0n;
  let e = Number(a >> B(t) & mask(f.e)), m = a & mask(t); if (!e) { const z = t - bitLength(m); m = m << B(z + 1) & mask(t); e = -z; }
  const i = (e & 1) << 6 | Number(m >> B(t - 6)), x1 = Math.floor((3 * (2 ** (f.e - 1) - 1) - 1 - e) / 2);
  return B(x1) << B(t) | B(RSQ7[i]) << B(t - 7);
}
/** 1/a to 7 bits (vfrec7), in the direction of rounding for the results out of range. */
export function rec7(a: bigint, f: Format, mode: number, s: SoftFloat): bigint {
  const x = parts(a, f), t = f.p - 1, bias = 2 ** (f.e - 1) - 1; if (x.k === 'nan') { if (x.sig) s.flags |= NV; return quiet(f); }
  if (x.k === 'inf') return zero(f, x.s); if (!x.m) { s.flags |= DZ; return inf(f, x.s); }
  let e = Number(a >> B(t) & mask(f.e)), m = a & mask(t);
  if (!e) { const z = t - bitLength(m); if (z > 1) { s.flags |= OF | NX; return mode === RTZ || mode === RDN && !x.s || mode === RUP && x.s ? greatest(f, x.s) : inf(f, x.s); } m = m << B(z + 1) & mask(t); e = -z; }
  const o = B(REC7[Number(m >> B(t - 7))]) << B(t - 7), x1 = 2 * bias - 1 - e;
  if (x1 > 0) return zero(f, x.s) | B(x1) << B(t) | o;
  // a subnormal result: the hidden bit comes back
  return zero(f, x.s) | (o | ONE << B(t)) >> B(1 - x1);
}
