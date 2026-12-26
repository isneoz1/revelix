// AArch64 Advanced SIMD, floating-point and cryptographic instructions, computed from the text of the instruction.
// The published grammar names these operations without always passing what they need (no accumulator for the dot
// products, no fraction bits for some conversions, a single operand for one reciprocal step); the text always carries
// the arrangement, the registers, the element indexes and the immediates. Semantics follow the Arm Architecture
// Reference Manual for A-profile. Floating point reads FPCR: flush to zero (FZ) and default NaN (DN) for every
// operation, the rounding mode (RMode) for the conversions and for the roundings to an integral value that use it;
// arithmetic rounds to nearest, and FZ16 and AHP are not modelled.
// Some floating-point instructions are written without a special operation but not exactly in the grammar: frint*
// and the conversions with a rounding of their own truncate, fused multiply-adds round twice, fmax and fmin select by
// comparison, fmla and fmls on half precision compute single precision, NaNs lose their payload, bfcvt converts to
// IEEE half precision. Those (A64_INLINE) are computed here as well: the emulator runs their plan at their first
// floating-point operation. Some integer instructions are written inexactly too (A64_WHOLE: the saturating doubling
// multiplications by element, the rounding shifts with accumulation, suqadd, sabd, bsl, bit and bif on 64 bits, fmlal,
// fmlsl, fmov of half-precision vectors): their plan runs before their p-code. A result written by a plan clears its
// Z register above it (bits 128 to 255), as an Advanced SIMD or floating-point instruction does.
import { abs, aes, big, bytes, clmul, fma, fromFloat, mantissa, narrow, rounded, ror32, satS, satU, sha, sha1, sha256, toFloat, whole } from './simd.ts';

/** Memory a plan reads or writes (vector loads and stores computed from their text), values in the byte order of the program. */
export interface PlanMemory { load(va: bigint, n: number): bigint; store(va: bigint, n: number, v: bigint): void; be: boolean }
/** What an instruction reads (register names) and, from their values (and memory), the registers it writes. */
export interface Plan { reads: string[]; run(v: Map<string, bigint>, io?: PlanMemory): [string, bigint][] | null }
/** Operand of the text: vector with arrangement, element, scalar register, general register, immediate, list. */
export interface Opd { k: 'v' | 'e' | 's' | 'r' | 'i' | 'f' | 'l'; n: number; w: number; c: number; x: number; imm: bigint; f: number; list: Opd[]; zr: boolean }

export const MK = (bits: number): bigint => (1n << BigInt(bits)) - 1n;
const M32 = MK(32), M64 = MK(64);
const SZ: Record<string, number> = { b: 1, h: 2, s: 4, d: 8, q: 16 };
const mk = (k: Opd['k'], p: Partial<Opd> = {}): Opd => ({ k, n: 0, w: 0, c: 1, x: 0, imm: 0n, f: 0, list: [], zr: false, ...p });

function operand(t: string): Opd | null {
  t = t.trim(); let m: RegExpMatchArray | null;
  if ((m = t.match(/^\{(.*)\}$/))) { const l = m[1].split(',').map(operand); return l.length && l.every((x) => x?.k === 'v') ? mk('l', { list: l as Opd[] }) : null; }
  if ((m = t.match(/^v(\d+)\.(\d*)([bhsdq])(?:\[(0x[0-9a-f]+|\d+)\])?$/i))) { const w = SZ[m[3].toLowerCase()], c = m[2] ? Number(m[2]) : 16 / w; return mk(m[4] === undefined ? 'v' : 'e', { n: Number(m[1]), w, c, x: Number(m[4] ?? 0) }); }
  if ((m = t.match(/^([bhsdq])(\d+)$/i))) return mk('s', { n: Number(m[2]), w: SZ[m[1].toLowerCase()] });
  if ((m = t.match(/^([wx])(\d+|zr)$/i))) return mk('r', { n: m[2].toLowerCase() === 'zr' ? 31 : Number(m[2]), w: m[1].toLowerCase() === 'w' ? 4 : 8, zr: m[2].toLowerCase() === 'zr' });
  if ((m = t.match(/^#?(-?)(0x[0-9a-f]+|\d+)$/i))) return mk('i', { imm: (m[1] ? -1n : 1n) * BigInt(m[2]) });
  if ((m = t.match(/^#?(-?\d+\.\d*(?:e[-+]?\d+)?)$/i))) return mk('f', { f: Number(m[1]) });
  return null;
}
/** Operands of a text, split at the commas outside braces and brackets; the empty ones the grammar sometimes prints are left out. */
export function operands(body: string): string[] {
  const r: string[] = []; let depth = 0, cur = '';
  for (const ch of body) { if (ch === '{' || ch === '[') depth++; else if (ch === '}' || ch === ']') depth--; if (ch === ',' && !depth) { r.push(cur); cur = ''; } else cur += ch; }
  r.push(cur); return r.map((x) => x.trim()).filter(Boolean);
}

// ---------------------------------------------------------------------------------------------- elements
export const lane = (v: bigint, w: number, i: number): bigint => v >> BigInt(8 * w * i) & MK(8 * w);
export const join = (l: readonly bigint[], w: number): bigint => { let v = 0n; const b = BigInt(8 * w), m = MK(8 * w); for (let i = l.length - 1; i >= 0; i--) v = v << b | l[i] & m; return v; };
export const sx = (x: bigint, w: number): bigint => BigInt.asIntN(8 * w, x);
export const sat = (x: bigint, w: number, unsigned: boolean): bigint => (unsigned ? satU(x, w) : satS(x, w));

// ---------------------------------------------------------------------------------------------- floating point (Arm rules)
const EF: Record<number, [number, number]> = { 2: [5, 10], 4: [8, 23], 8: [11, 52] };
export const signBit = (w: number): bigint => 1n << BigInt(8 * w - 1);
const expOf = (v: bigint, w: number): number => Number(v >> BigInt(EF[w][1]) & MK(EF[w][0]));
const infBits = (w: number): bigint => MK(EF[w][0]) << BigInt(EF[w][1]);
const quietBit = (w: number): bigint => 1n << BigInt(EF[w][1] - 1);
export const isNan = (v: bigint, w: number): boolean => expOf(v, w) === (1 << EF[w][0]) - 1 && (v & MK(EF[w][1])) !== 0n;
const isSignaling = (v: bigint, w: number): boolean => isNan(v, w) && !(v & quietBit(w));
export const defaultNan = (w: number): bigint => infBits(w) | quietBit(w);
/** Reciprocal estimate of a 9-bit fixed-point number (256…511 for 0.5 ≤ x < 1), as Arm defines it. */
export function recipEstimate(a: number): number { a = a * 2 + 1; const b = Math.floor(2 ** 19 / a); return Math.floor((b + 1) / 2); }
/** Reciprocal square root estimate of a 9-bit fixed-point number (128…511 for 0.25 ≤ x < 1). */
export function rsqrtEstimate(a: number): number { if (a < 256) a = a * 2 + 1; else a = ((a >> 1) << 1) * 2 + 2; let b = 512; while (a * (b + 1) * (b + 1) < 2 ** 28) b++; return Math.floor((b + 1) / 2); }
export const urecpe = (x: bigint): bigint => (x >> 31n & 1n ? BigInt(recipEstimate(Number(x >> 23n & 0x1ffn)) & 0x1ff) << 23n : M32);
export const ursqrte = (x: bigint): bigint => (x >> 30n & 3n ? BigInt(rsqrtEstimate(Number(x >> 23n & 0x1ffn)) & 0x1ff) << 23n : M32);

/** Floating-point operations with the NaN rules of Arm; fz flushes subnormal single and double values, dn gives the default NaN. */
export function armFloat(fz: boolean, dn: boolean) {
  const flush = (v: bigint, w: number): bigint => (fz && w !== 2 && expOf(v, w) === 0 ? v & signBit(w) : v);
  const val = (v: bigint, w: number): number => toFloat(flush(v, w), w);
  const nan = (w: number, ...l: bigint[]): bigint | null => { for (const x of l) if (isSignaling(x, w)) return dn ? defaultNan(w) : x | quietBit(w); for (const x of l) if (isNan(x, w)) return dn ? defaultNan(w) : x; return null; };
  const out = (x: number, w: number): bigint => { if (Number.isNaN(x)) return defaultNan(w); if (fz && w !== 2 && x !== 0 && Math.abs(x) < (w === 4 ? 2 ** -126 : 2 ** -1022)) return x < 0 || Object.is(x, -0) ? signBit(w) : 0n; return fromFloat(x, w); };
  const bin = (f: (x: number, y: number) => number) => (a: bigint, b: bigint, w: number): bigint => nan(w, a, b) ?? out(f(val(a, w), val(b, w)), w);
  const inf = (x: number) => x === Infinity || x === -Infinity;
  const F = {
    val, out, nan, flush,
    add: bin((x, y) => x + y), sub: bin((x, y) => x - y), mul: bin((x, y) => x * y), div: bin((x, y) => x / y),
    /** |a − b|: the sign cleared, of a NaN too (FPAbs does not process NaNs). */
    abd: (a: bigint, b: bigint, w: number): bigint => F.sub(a, b, w) & ~signBit(w) & MK(8 * w),
    sqrt: (a: bigint, w: number): bigint => { const n = nan(w, a); if (n !== null) return n; const x = val(a, w); return x === 0 ? flush(a, w) : x < 0 ? defaultNan(w) : out(Math.sqrt(x), w); },
    /** Larger (smaller) of two numbers; “num”: a lone quiet NaN loses. */
    maxmin(a: bigint, b: bigint, w: number, max: boolean, num = false): bigint {
      if (num) { const qa = isNan(a, w) && !isSignaling(a, w), qb = isNan(b, w) && !isSignaling(b, w), lose = infBits(w) | (max ? signBit(w) : 0n); if (qa && !qb) a = lose; else if (qb && !qa) b = lose; }
      const n = nan(w, a, b); if (n !== null) return n;
      const fa = flush(a, w), fb = flush(b, w), x = toFloat(fa, w), y = toFloat(fb, w);
      if (x === 0 && y === 0) return max ? fa & fb : fa | fb;
      return max ? (x > y ? fa : fb) : (x < y ? fa : fb);
    },
    /** acc + a × b, rounded once. */
    mulAdd(acc: bigint, a: bigint, b: bigint, w: number): bigint {
      const x = val(a, w), y = val(b, w), bad = (inf(x) && y === 0) || (x === 0 && inf(y));
      if (isNan(acc, w) && !isSignaling(acc, w) && bad) return defaultNan(w);
      return nan(w, acc, a, b) ?? out(fma(x, y, val(acc, w), w), w);
    },
    /** acc (single precision) + a × b (half precision), rounded once (FPMulAddH): signaling NaNs first, in the order
     *  acc, a, b, then quiet ones; a half-precision NaN is converted to single precision. FZ16 is not modelled. */
    mulAddH(acc: bigint, a: bigint, b: bigint): bigint {
      const x = val(a, 2), y = val(b, 2), bad = (inf(x) && y === 0) || (x === 0 && inf(y)), wide = (v: bigint) => F.convert(v, 2, 4);
      if (isNan(acc, 4) && !isSignaling(acc, 4) && bad) return defaultNan(4);
      if (isSignaling(acc, 4)) return dn ? defaultNan(4) : acc | quietBit(4);
      if (isSignaling(a, 2)) return wide(a); if (isSignaling(b, 2)) return wide(b);
      if (isNan(acc, 4)) return dn ? defaultNan(4) : acc;
      if (isNan(a, 2)) return wide(a); if (isNan(b, 2)) return wide(b);
      return out(fma(x, y, val(acc, 4), 4), 4);
    },
    mulx(a: bigint, b: bigint, w: number): bigint { const n = nan(w, a, b); if (n !== null) return n; const x = val(a, w), y = val(b, w); return (inf(x) && y === 0) || (x === 0 && inf(y)) ? fromFloat(2, w) | (a ^ b) & signBit(w) : out(x * y, w); },
    /** 2 − a × b (reciprocal step), or (3 − a × b) / 2 (reciprocal square root step), fused. */
    step(a: bigint, b: bigint, w: number, root: boolean): bigint {
      const na = a ^ signBit(w), n = nan(w, na, b); if (n !== null) return n;
      const x = val(na, w), y = val(b, w);
      if ((inf(x) && y === 0) || (x === 0 && inf(y))) return fromFloat(root ? 1.5 : 2, w);
      if (inf(x) || inf(y)) return (na ^ b) & signBit(w) | infBits(w);
      const [mx, ex] = mantissa(x), [my, ey] = mantissa(y); let m = mx * my, e = ex + ey;
      if (!m) return fromFloat(root ? 1.5 : 2, w);
      const c = root ? 3n : 2n, lo = Math.min(e, 0); m = (m << BigInt(e - lo)) + (c << BigInt(-lo)); e = lo;
      return m ? out(rounded(m, e - (root ? 1 : 0), w), w) : 0n;
    },
    recpe(v: bigint, w: number): bigint {
      const n = nan(w, v); if (n !== null) return n;
      const Fb = EF[w][1], S = v & signBit(w), x = Math.abs(val(v, w));
      if (x === Infinity) return S;
      if (x === 0) return S | infBits(w);
      if ((w === 2 && x < 2 ** -16) || (w === 4 && x < 2 ** -128) || (w === 8 && x < 2 ** -1024)) return S | infBits(w);
      if (fz && w !== 2 && x >= (w === 4 ? 2 ** 126 : 2 ** 1022)) return S;
      let f = w === 2 ? (v & MK(10)) << 42n : w === 4 ? (v & MK(23)) << 29n : v & MK(52), e = expOf(v, w);
      if (e === 0) { if (!(f >> 51n & 1n)) { e = -1; f = (f & MK(50)) << 2n; } else f = (f & MK(51)) << 1n; }
      let re = (w === 2 ? 29 : w === 4 ? 253 : 2045) - e, r = BigInt(recipEstimate(Number(1n << 8n | f >> 44n & 0xffn)) & 0xff) << 44n;
      if (re === 0) r = 1n << 51n | r >> 1n; else if (re === -1) { r = 1n << 50n | r >> 2n; re = 0; }
      return S | BigInt(re) << BigInt(Fb) | r >> BigInt(52 - Fb) & MK(Fb);
    },
    rsqrte(v: bigint, w: number): bigint {
      const n = nan(w, v); if (n !== null) return n;
      const Fb = EF[w][1], x = val(v, w);
      if (x === 0) return v & signBit(w) | infBits(w);
      if (x < 0) return defaultNan(w);
      if (x === Infinity) return 0n;
      let f = w === 2 ? (v & MK(10)) << 42n : w === 4 ? (v & MK(23)) << 29n : v & MK(52), e = expOf(v, w);
      if (e === 0) { while (!(f >> 51n & 1n)) { f = f << 1n & MK(52); e--; } f = f << 1n & MK(52); }
      const scaled = e & 1 ? Number(1n << 8n | f >> 44n & 0xffn) : Number(1n << 7n | f >> 45n & 0x7fn), re = Math.floor(((w === 2 ? 44 : w === 4 ? 380 : 3068) - e) / 2);
      return BigInt(re) << BigInt(Fb) | BigInt(rsqrtEstimate(scaled) & 0xff) << BigInt(Fb - 8);
    },
    recpx(v: bigint, w: number): bigint { const n = nan(w, v); if (n !== null) return n; const [E, Fb] = EF[w], e = expOf(flush(v, w), w); return v & signBit(w) | (e === 0 ? MK(E) - 1n : MK(E) ^ BigInt(e)) << BigInt(Fb); },
    /** Number × 2^fbits to an integer of n bytes, rounded towards zero (or by mode: 0 nearest even, 1 down, 2 up, 4 nearest away), saturated; NaN gives 0. */
    toFixed(v: bigint, w: number, fbits: number, unsigned: boolean, n: number, mode = 3): bigint {
      if (isNan(v, w)) return 0n;
      const x = val(v, w) * 2 ** fbits, t = !Number.isFinite(x) ? x : mode === 3 ? Math.trunc(x) : mode === 1 ? Math.floor(x) : mode === 2 ? Math.ceil(x) : roundHalf(x, mode === 4);
      return sat(Number.isFinite(t) ? BigInt(t) : t > 0 ? 1n << 200n : -(1n << 200n), n, unsigned) & MK(8 * n);
    },
    fromFixed: (i: bigint, fbits: number, w: number): bigint => (i ? out(rounded(i, -fbits, w), w) : 0n),
    bits: (x: number, w: number): bigint => fromFloat(x, w),
    cmp(a: bigint, b: bigint, w: number, how: 'eq' | 'ge' | 'gt'): boolean { if (isNan(a, w) || isNan(b, w)) return false; const x = val(a, w), y = val(b, w); return how === 'eq' ? x === y : how === 'ge' ? x >= y : x > y; },
    /** Rounded to an integral value in floating point (FPRoundInt): 0 nearest even, 1 down, 2 up, 3 towards zero, 4 nearest away; a zero keeps the sign of the number. */
    roundInt(v: bigint, w: number, mode: number): bigint {
      const n = nan(w, v); if (n !== null) return n;
      const f = flush(v, w), x = toFloat(f, w); if (!Number.isFinite(x) || x === 0) return f;
      const r = whole(x, mode); return r === 0 ? f & signBit(w) : fromFloat(r, w);
    },
    /** FRINT32Z, FRINT32X, FRINT64Z, FRINT64X (FPRoundIntN): an integral value that a signed integer of n bits holds; a NaN, an infinity or a value out of that range gives −2^(n−1). */
    roundIntN(v: bigint, w: number, mode: number, n: number): bigint {
      const f = flush(v, w), x = toFloat(f, w), low = fromFloat(-(2 ** (n - 1)), w);
      if (!Number.isFinite(x)) return low;
      if (x === 0) return f;
      const r = whole(x, mode); return r < -(2 ** (n - 1)) || r >= 2 ** (n - 1) ? low : r === 0 ? f & signBit(w) : fromFloat(r, w);
    },
    /** From a format of a bytes to one of b bytes (FPConvert): a NaN keeps its sign and the top of its payload, quieted (or the default NaN); else rounded by mode (5: to odd). */
    convert(v: bigint, a: number, b: number, mode = 0): bigint {
      if (isNan(v, a)) {
        if (dn) return defaultNan(b);
        const fa = EF[a][1] - 1, fb = EF[b][1] - 1, frac = v & MK(fa), p = fa >= fb ? frac >> BigInt(fa - fb) : frac << BigInt(fb - fa);
        return (v >> BigInt(8 * a - 1) & 1n) << BigInt(8 * b - 1) | infBits(b) | quietBit(b) | p;
      }
      const x = val(v, a); return x === 0 || !Number.isFinite(x) ? fromFloat(x, b) : out(narrow(x, b, mode), b);
    },
  };
  return F;
}
const M16 = MK(16);
/** BFloat16 from single (FPConvertBF): NaN (default or quieted), flush to zero, rounding mode. */
export function bf16Of(v: bigint, fz: boolean, dn: boolean, mode: number): bigint {
  if (isNan(v, 4)) return dn ? 0x7fc0n : (v | 0x400000n) >> 16n & M16;
  if (fz && !(v >> 23n & 0xffn)) return v >> 16n & 0x8000n;
  const keep = v >> 16n & M16, rest = v & M16, neg = (v >> 31n & 1n) === 1n;
  const up = mode === 0 ? rest > 0x8000n || (rest === 0x8000n && (keep & 1n) === 1n) : mode === 2 ? rest !== 0n && !neg : mode === 1 ? rest !== 0n && neg : false;
  return keep + (up ? 1n : 0n) & M16;
}
/** FJCVTZS: the value towards zero modulo 2^32, and whether it was exact and in the range of a 32-bit integer (flag Z). */
export function jsConvert(v: bigint, fz: boolean): [bigint, bigint] {
  const e = Number(v >> 52n & 0x7ffn), frac = v & MK(52), neg = v >> 63n === 1n;
  if (e === 0x7ff) return [0n, 0n];
  const x = fz && e === 0 ? 0 : toFloat(v, 8), t = Math.trunc(x);
  const z = t === x && t >= -(2 ** 31) && t < 2 ** 31 && !(x === 0 && (neg || frac !== 0n)) ? 1n : 0n;
  return [BigInt.asUintN(32, BigInt(t)), z];
}
const roundHalf = (x: number, away: boolean): number => { const f = Math.floor(x), d = x - f; return d > 0.5 || (d === 0.5 && (away ? x > 0 : f % 2 !== 0)) ? f + 1 : f; };
export const A64F = armFloat(false, false);

// ---------------------------------------------------------------------------------------------- BFloat16 (round to odd, flushed, default NaN)
const bfUnpack = (v: bigint) => { const neg = (v >> 31n & 1n) === 1n, e = Number(v >> 23n & 255n), f = v & 0x7fffffn; return { nan: e === 255 && f !== 0n, inf: e === 255 && !f, zero: e === 0, neg, m: e && e !== 255 ? f | 1n << 23n : 0n, e: e - 150 }; };
function bfRound(neg: boolean, m: bigint, e: number): bigint {
  const len = m.toString(2).length, top = e + len - 1, S = neg ? 1n << 31n : 0n; if (top < -126) return S;
  const sh = len - 24; let q = sh > 0 ? m >> BigInt(sh) : m << BigInt(-sh); if (sh > 0 && (m & MK(sh))) q |= 1n;
  return top + 127 >= 255 ? S | 0x7f800000n : S | BigInt(top + 127) << 23n | q & 0x7fffffn;
}
export function bfAdd(a: bigint, b: bigint): bigint {
  const x = bfUnpack(a), y = bfUnpack(b); if (x.nan || y.nan || (x.inf && y.inf && x.neg !== y.neg)) return 0x7fc00000n;
  if (x.inf || y.inf) return (x.inf ? x.neg : y.neg) ? 0xff800000n : 0x7f800000n;
  if (x.zero && y.zero && x.neg === y.neg) return x.neg ? 1n << 31n : 0n;
  const lo = Math.min(x.zero ? Infinity : x.e, y.zero ? Infinity : y.e), s = (x.zero ? 0n : (x.neg ? -x.m : x.m) << BigInt(x.e - lo)) + (y.zero ? 0n : (y.neg ? -y.m : y.m) << BigInt(y.e - lo));
  return s ? bfRound(s < 0n, abs(s), lo) : 0n;
}
export function bfMul(a: bigint, b: bigint): bigint {
  const x = bfUnpack(a << 16n), y = bfUnpack(b << 16n), neg = x.neg !== y.neg; if (x.nan || y.nan || (x.inf && y.zero) || (x.zero && y.inf)) return 0x7fc00000n;
  if (x.inf || y.inf) return neg ? 0xff800000n : 0x7f800000n; if (x.zero || y.zero) return neg ? 1n << 31n : 0n;
  return bfRound(neg, x.m * y.m, x.e + y.e);
}

// ---------------------------------------------------------------------------------------------- SM4
export const SM4_BOX = Buffer.from('d690e9fecce13db716b614c228fb2c052b679a762abe04c3aa441326498606999c4250f491ef987a33540b43edcfac62e4b31ca9c908e89580df94fa758f3fa64707a7fcf37317ba83593c19e6854fa8686b81b27164da8bf8eb0f4b70569d351e240e5e6358d1a225227c3b01217887d40046579fd327524c3602e7a0c4c89eeabf8ad240c738b5a3f7f2cef96115a1e0ae5da49b341a55ad933230f58cb1e31df6e22e8266ca60c02923ab0d534e6fd5db3745defd8e2f03ff6a726d6c5b518d1baf92bbddbc7f11d95c411f105ad80ac13188a5cd7bbd2d74d012b8e5b4b08969974a0c96777e65b9f109c56ec68418f07dec3adc4d2079ee5f3ed7cb3948', 'hex');
export const sm4Box = (t: bigint): bigint => join([0, 1, 2, 3].map((i) => BigInt(SM4_BOX[Number(lane(t, 1, i))])), 1);
export const rol32 = (v: bigint, k: number): bigint => ror32(v & M32, (32 - k) % 32);

// ---------------------------------------------------------------------------------------------- instructions
/** Instruction being computed: its operands, their values, the arrangement of its destination, its floating-point rules. */
/** rm: the rounding of FPCR.RMode as a mode of rounded() and roundInt() (0 nearest, 1 down, 2 up, 3 towards zero); fz, dn: FPCR.FZ and FPCR.DN. */
export interface X { m: string; o: Opd[]; hi: boolean; W: number; C: number; v: (k: number) => bigint; list: (k: number) => bigint[]; F: ReturnType<typeof armFloat>; rm: number; fz: boolean; dn: boolean }
export type Fn = (x: X) => bigint | null;
const OPS: Record<string, Fn> = {};
/** The computation of an AArch64 operation by name (32-bit Arm reuses those its instructions share). */
export const a64Op = (name: string): Fn | undefined => OPS[name];
/** An operand of the text, built: what a 32-bit Arm instruction gives to the operations of this table. */
export const opd = mk;
const def = (names: string, f: Fn) => { for (const n of names.split(' ')) OPS[n] = f; };
/** Elements of operand k, unsigned (an element operand repeats its element). */
const A = (x: X, k: number, w = x.W, c = x.C, from = 0): bigint[] => {
  const p = x.o[k]; if (!p) return Array<bigint>(c).fill(0n);
  if (p.k === 'e') { const e = lane(x.v(k), p.w, p.x); return Array<bigint>(c).fill(e); }
  const v = x.v(k); return Array.from({ length: c }, (_, i) => lane(v, w, i + from));
};
const SA = (x: X, k: number, w = x.W, c = x.C, from = 0): bigint[] => A(x, k, w, c, from).map((y) => sx(y, w));
const lanes = (x: X, k: number, signed: boolean, w = x.W, c = x.C, from = 0) => (signed ? SA : A)(x, k, w, c, from);
const imm = (x: X, k = x.o.length - 1): number => (x.o[k]?.k === 'i' ? Number(x.o[k].imm) : NaN);
const each2 = (x: X, signed: boolean, f: (a: bigint, b: bigint, i: number) => bigint): bigint => { const a = lanes(x, 1, signed), b = lanes(x, 2, signed); return join(a.map((y, i) => f(y, b[i], i)), x.W); };
const W32 = (v: bigint): bigint[] => [0, 1, 2, 3].map((i) => lane(v, 4, i));
const D2 = (v: bigint): [bigint, bigint] => [v & M64, v >> 64n & M64];

// integer arithmetic
def('sqadd uqadd sqsub uqsub', (x) => { const u = x.m[0] === 'u', add = x.m.endsWith('add'); return each2(x, !u, (a, b) => sat(add ? a + b : a - b, x.W, u)); });
def('shadd uhadd shsub uhsub srhadd urhadd', (x) => { const r = x.m[1] === 'r', s = x.m.endsWith('sub'); return each2(x, x.m[0] === 's', (a, b) => (s ? a - b : a + b + (r ? 1n : 0n)) >> 1n); });
def('sabd uabd', (x) => each2(x, x.m[0] === 's', (a, b) => abs(a - b)));
def('saba uaba', (x) => { const d = A(x, 0); return each2(x, x.m[0] === 's', (a, b, i) => d[i] + abs(a - b)); });
def('bsl bit bif', (x) => { const d = x.v(0), n = x.v(1), m = x.v(2); return x.m === 'bsl' ? d & n | ~d & m : x.m === 'bit' ? n & m | d & ~m : d & m | n & ~m; });
def('smax umax smin umin', (x) => { const max = x.m.slice(1) === 'max'; return each2(x, x.m[0] === 's', (a, b) => (max ? (a > b ? a : b) : a < b ? a : b)); });
def('smaxp umaxp sminp uminp addp', (x) => {
  if (x.o.length !== 3) return null;
  const s = x.m[0] === 's', cat = [...lanes(x, 1, s), ...lanes(x, 2, s)], f = x.m === 'addp' ? (a: bigint, b: bigint) => a + b : x.m.slice(1, 4) === 'max' ? (a: bigint, b: bigint) => (a > b ? a : b) : (a: bigint, b: bigint) => (a < b ? a : b);
  return join(Array.from({ length: x.C }, (_, i) => f(cat[2 * i], cat[2 * i + 1])), x.W);
});
def('smaxv umaxv sminv uminv addv', (x) => { const p = x.o[1], l = lanes(x, 1, x.m[0] === 's', p.w, p.c), max = x.m.slice(1, 4) === 'max'; return l.reduce((a, b) => (x.m === 'addv' ? a + b : max ? (a > b ? a : b) : a < b ? a : b)) & MK(8 * x.W); });
def('saddlv uaddlv', (x) => { const p = x.o[1]; return lanes(x, 1, x.m[0] === 's', p.w, p.c).reduce((a, b) => a + b, 0n) & MK(8 * x.W); });
def('abs neg sqabs sqneg', (x) => join(SA(x, 1).map((y) => { const r = x.m.endsWith('abs') ? abs(y) : -y; return x.m[0] === 's' ? satS(r, x.W) : r; }), x.W));
def('usqadd', (x) => { const d = A(x, 0), n = SA(x, 1); return join(d.map((y, i) => satU(y + n[i], x.W)), x.W); });
def('suqadd', (x) => { const d = SA(x, 0), n = A(x, 1); return join(d.map((y, i) => satS(y + n[i], x.W)), x.W); });
def('cls', (x) => join(A(x, 1).map((y) => { const b = 8 * x.W, s = y >> BigInt(b - 1) & 1n; let n = 0; for (let k = b - 2; k >= 0 && (y >> BigInt(k) & 1n) === s; k--) n++; return BigInt(n); }), x.W));
def('rbit', (x) => join(A(x, 1, 1, x.W * x.C).map((y) => { let r = 0n; for (let k = 0n; k < 8n; k++) r |= (y >> k & 1n) << 7n - k; return r; }), 1));
def('rev16 rev32 rev64', (x) => { const per = Number(x.m.slice(3)) / 8 / x.W; if (!(per >= 1)) return null; const l = A(x, 1); return join(l.map((_, i) => l[i - i % per + per - 1 - i % per]), x.W); });
def('ext', (x) => { const n = x.W * x.C, s = imm(x, 3); if (!(s >= 0 && s < n)) return null; const cat = (x.v(2) & MK(8 * n)) << BigInt(8 * n) | x.v(1) & MK(8 * n); return cat >> BigInt(8 * s) & MK(8 * n); });
def('tbl tbx', (x) => {
  if (x.o[1]?.k !== 'l') return null; const tab = x.list(1), idx = A(x, 2, 1, x.C), old = A(x, 0, 1, x.C);
  return join(idx.map((j, i) => (j < BigInt(16 * tab.length) ? lane(tab[Number(j) >> 4], 1, Number(j) & 15) : x.m === 'tbx' ? old[i] : 0n)), 1);
});

// shifts
def('shl', (x) => { const s = imm(x); return s >= 0 && s < 8 * x.W ? join(A(x, 1).map((a) => a << BigInt(s)), x.W) : null; });
def('sshr ushr srshr urshr ssra usra srsra ursra', (x) => {
  const s = imm(x); if (!(s >= 1 && s <= 8 * x.W)) return null;
  const rc = x.m[1] === 'r' ? 1n << BigInt(s - 1) : 0n, acc = x.m.endsWith('a'), d = A(x, 0);
  return join(lanes(x, 1, x.m[0] === 's').map((y, i) => (y + rc >> BigInt(s)) + (acc ? d[i] : 0n)), x.W);
});
def('sri', (x) => { const s = imm(x), b = 8 * x.W; if (!(s >= 1 && s <= b)) return null; const mask = MK(b) >> BigInt(s), n = A(x, 1); return join(A(x, 0).map((y, i) => y & ~mask & MK(b) | n[i] >> BigInt(s)), x.W); });
def('sli', (x) => { const s = imm(x), b = 8 * x.W; if (!(s >= 0 && s < b)) return null; const mask = MK(b) << BigInt(s) & MK(b), n = A(x, 1); return join(A(x, 0).map((y, i) => y & ~mask & MK(b) | n[i] << BigInt(s) & mask), x.W); });
def('sshl ushl srshl urshl sqshl uqshl sqrshl uqrshl sqshlu', (x) => {
  const u = x.m[0] === 'u', q = x.m.includes('q'), rnd = x.m.includes('rshl'), a = lanes(x, 1, !u), last = x.o[2];
  if (last?.k === 'i') { const s = Number(last.imm); if (!q || !(s >= 0 && s < 8 * x.W)) return null; return join(a.map((y) => sat(y << BigInt(s), x.W, u || x.m === 'sqshlu')), x.W); }
  if (x.m === 'sqshlu') return null;
  const b = A(x, 2);
  return join(a.map((y, i) => { const s = Number(sx(b[i] & 255n, 1)), rc = rnd && s < 0 ? 1n << BigInt(-s - 1) : 0n, r = s >= 0 ? y + rc << BigInt(s) : y + rc >> BigInt(-s); return q ? sat(r, x.W, u) : r; }), x.W);
});
// narrowing
def('shrn rshrn sqshrn uqshrn sqrshrn uqrshrn sqshrun sqrshrun', (x) => {
  const p = x.o[1], s = imm(x), plain = x.m.endsWith('shrn') && !x.m.includes('q'); if (!(s >= 1 && s <= 8 * x.W) || !p) return null;
  const uin = x.m[0] === 'u' || plain, uout = x.m[0] === 'u' || x.m.endsWith('un'), rc = x.m.includes('rshr') ? 1n << BigInt(s - 1) : 0n;
  return join(lanes(x, 1, !uin, p.w, p.k === 'v' ? p.c : 1).map((y) => { const r = y + rc >> BigInt(s); return plain ? r : sat(r, x.W, uout); }), x.W);
});
def('sqxtn uqxtn sqxtun xtn', (x) => { const p = x.o[1]; if (!p) return null; const uin = x.m[0] === 'u' || x.m === 'xtn'; return join(lanes(x, 1, !uin, p.w, p.k === 'v' ? p.c : 1).map((y) => (x.m === 'xtn' ? y : sat(y, x.W, x.m !== 'sqxtn'))), x.W); });
def('addhn subhn raddhn rsubhn', (x) => {
  const p = x.o[1]; if (!p) return null; const a = A(x, 1, p.w, p.c), b = A(x, 2, p.w, p.c), sub = x.m.includes('sub'), rc = x.m[0] === 'r' ? 1n << BigInt(8 * x.W - 1) : 0n;
  return join(a.map((y, i) => ((sub ? y - b[i] : y + b[i]) + rc & MK(8 * p.w)) >> BigInt(8 * x.W)), x.W);
});
// multiplication
def('sqdmulh sqrdmulh', (x) => { const bits = BigInt(8 * x.W), rc = x.m[2] === 'r' ? 1n << bits - 1n : 0n; return each2(x, true, (a, b) => satS(2n * a * b + rc >> bits, x.W)); });
def('sqrdmlah sqrdmlsh', (x) => { const bits = BigInt(8 * x.W), s = x.m.endsWith('sh') ? -1n : 1n, d = SA(x, 0); return each2(x, true, (a, b, i) => satS((d[i] << bits) + s * 2n * a * b + (1n << bits - 1n) >> bits, x.W)); });
def('sqdmull sqdmlal sqdmlsl', (x) => {
  const p = x.o[1], f = x.hi ? x.C : 0, a = SA(x, 1, p.w, x.C, f), b = SA(x, 2, p.w, x.C, f), d = SA(x, 0);
  return join(a.map((y, i) => { const m = satS(2n * y * b[i], x.W); return x.m === 'sqdmull' ? m : satS(d[i] + (x.m === 'sqdmlal' ? m : -m), x.W); }), x.W);
});
def('umull smull umlal smlal umlsl smlsl', (x) => {
  const p = x.o[1], f = x.hi ? x.C : 0, s = x.m[0] === 's', a = lanes(x, 1, s, p.w, x.C, f), b = lanes(x, 2, s, p.w, x.C, f), d = A(x, 0);
  return join(a.map((y, i) => (x.m.endsWith('ull') ? y * b[i] : x.m.includes('mlal') ? d[i] + y * b[i] : d[i] - y * b[i])), x.W);
});
def('sabdl uabdl sabal uabal', (x) => {
  const p = x.o[1], f = x.hi ? x.C : 0, s = x.m[0] === 's', a = lanes(x, 1, s, p.w, x.C, f), b = lanes(x, 2, s, p.w, x.C, f), d = A(x, 0);
  return join(a.map((y, i) => abs(y - b[i]) + (x.m.endsWith('al') ? d[i] : 0n)), x.W);
});
def('pmul', (x) => { const a = A(x, 1, 1, x.C), b = A(x, 2, 1, x.C); return join(a.map((y, i) => clmul(y, b[i])), 1); });
def('pmull', (x) => {
  if (x.W === 16) { const i = x.hi ? 1 : 0; return clmul(lane(x.v(1), 8, i), lane(x.v(2), 8, i)); }
  const f = x.hi ? 8 : 0, a = A(x, 1, 1, 8, f), b = A(x, 2, 1, 8, f); return join(a.map((y, i) => clmul(y, b[i])), 2);
});
def('sdot udot usdot sudot', (x) => {
  const p = x.o[2], s1 = x.m === 'sdot' || x.m === 'sudot', s2 = x.m === 'sdot' || x.m === 'usdot', n = A(x, 1, 1, 4 * x.C);
  const m = p?.k === 'e' ? Array.from({ length: 4 * x.C }, (_, j) => lane(x.v(2), 1, 4 * p.x + j % 4)) : A(x, 2, 1, 4 * x.C);
  return join(A(x, 0).map((y, e) => { let t = y; for (let k = 0; k < 4; k++) t += (s1 ? sx(n[4 * e + k], 1) : n[4 * e + k]) * (s2 ? sx(m[4 * e + k], 1) : m[4 * e + k]); return t; }), 4);
});
def('smmla ummla usmmla', (x) => {
  const n = A(x, 1, 1, 16), m = A(x, 2, 1, 16), d = A(x, 0, 4, 4), s1 = x.m === 'smmla', s2 = x.m !== 'ummla', r: bigint[] = [];
  for (let i = 0; i < 2; i++) for (let j = 0; j < 2; j++) { let t = d[2 * i + j]; for (let k = 0; k < 8; k++) t += (s1 ? sx(n[8 * i + k], 1) : n[8 * i + k]) * (s2 ? sx(m[8 * j + k], 1) : m[8 * j + k]); r[2 * i + j] = t; }
  return join(r, 4);
});

// cryptography
def('aese aesd', (x) => { const s = bytes(x.v(0) ^ x.v(1), 16); return big(x.m === 'aese' ? aes.sub(aes.shift(s)) : aes.unsub(aes.unshift(s))); });
def('aesmc aesimc', (x) => big(x.m === 'aesmc' ? aes.mix(bytes(x.v(1), 16)) : aes.unmix(bytes(x.v(1), 16))));
def('sha1c sha1p sha1m', (x) => join(sha1([...W32(x.v(0)), x.v(1) & M32], W32(x.v(2)), x.m === 'sha1c' ? sha.ch : x.m === 'sha1p' ? sha.par : sha.maj).slice(0, 4), 4));
def('sha1h', (x) => rol32(x.v(1), 30));
def('sha1su0', (x) => { const a = x.v(0), b = x.v(1); return ((b & M64) << 64n | a >> 64n) ^ a ^ x.v(2); });
def('sha1su1', (x) => { const t = W32(x.v(0) ^ x.v(1) >> 32n), r = t.map((y) => rol32(y, 1)); r[3] ^= rol32(t[0], 2); return join(r, 4); });
def('sha256h sha256h2', (x) => { const d = W32(x.v(0)), n = W32(x.v(1)), w = W32(x.v(2)), one = x.m === 'sha256h', r = sha256(one ? [...d, ...n] : [...n, ...d], w); return join(one ? r.slice(0, 4) : r.slice(4), 4); });
def('sha256su0', (x) => { const a = W32(x.v(0)), b = W32(x.v(1)), t = [a[1], a[2], a[3], b[0]]; return join(t.map((y, i) => sha.s0(y) + a[i]), 4); });
def('sha256su1', (x) => {
  const a = W32(x.v(0)), b = W32(x.v(1)), c = W32(x.v(2)), t = [b[1], b[2], b[3], c[0]], r: bigint[] = [];
  for (let e = 0; e < 4; e++) r[e] = sha.s1(e < 2 ? c[2 + e] : r[e - 2]) + a[e] + t[e] & M32;
  return join(r, 4);
});
def('sha512h', (x) => {
  const [w0, w1] = D2(x.v(0)), [x0, x1] = D2(x.v(1)), [y0, y1] = D2(x.v(2));
  const hi = (y1 & x0 ^ ~y1 & x1 & M64) + sha.T1(y1) + w1 & M64, t = hi + y0 & M64, lo = (t & y1 ^ ~t & x0 & M64) + sha.T1(t) + w0 & M64;
  return hi << 64n | lo;
});
def('sha512h2', (x) => {
  const [w0, w1] = D2(x.v(0)), [x0] = D2(x.v(1)), [y0, y1] = D2(x.v(2));
  const hi = (x0 & y1 ^ x0 & y0 ^ y1 & y0) + sha.T0(y0) + w1 & M64, lo = (hi & y0 ^ hi & y1 ^ y1 & y0) + sha.T0(hi) + w0 & M64;
  return hi << 64n | lo;
});
def('sha512su0', (x) => { const [w0, w1] = D2(x.v(0)), [x0] = D2(x.v(1)); return (w1 + sha.t0(x0) & M64) << 64n | w0 + sha.t0(w1) & M64; });
def('sha512su1', (x) => { const [w0, w1] = D2(x.v(0)), [x0, x1] = D2(x.v(1)), [y0, y1] = D2(x.v(2)); return (w1 + sha.t1(x1) + y1 & M64) << 64n | w0 + sha.t1(x0) + y0 & M64; });
def('sm3ss1', (x) => rol32(rol32(lane(x.v(1), 4, 3), 12) + lane(x.v(2), 4, 3) + lane(x.v(3), 4, 3) & M32, 7) << 96n);
def('sm3tt1a sm3tt1b sm3tt2a sm3tt2b', (x) => {
  const d = W32(x.v(0)), n = W32(x.v(1)), e = x.o[2]; if (e?.k !== 'e') return null; const wj = lane(x.v(2), 4, e.x), a = x.m.endsWith('a');
  if (x.m.startsWith('sm3tt1')) { const ss2 = n[3] ^ rol32(d[3], 12), f = a ? d[1] ^ d[3] ^ d[2] : d[3] & d[1] | d[3] & d[2] | d[1] & d[2]; return join([d[1], rol32(d[2], 9), d[3], f + d[0] + ss2 + wj & M32], 4); }
  const g = a ? d[1] ^ d[3] ^ d[2] : d[3] & d[2] | ~d[3] & d[1] & M32, t = g + d[0] + n[3] + wj & M32;
  return join([d[1], rol32(d[2], 19), d[3], t ^ rol32(t, 9) ^ rol32(t, 17)], 4);
});
def('sm3partw1', (x) => {
  const d = W32(x.v(0)), n = W32(x.v(1)), m = W32(x.v(2)), r = [0, 1, 2].map((i) => d[i] ^ n[i] ^ rol32(m[i + 1], 15)), p1 = (v: bigint) => v ^ rol32(v, 15) ^ rol32(v, 23);
  for (let i = 0; i < 4; i++) { if (i === 3) r[3] = d[3] ^ n[3] ^ rol32(r[0], 15); r[i] = p1(r[i]); }
  return join(r, 4);
});
def('sm3partw2', (x) => { const n = W32(x.v(1)), m = W32(x.v(2)), t = n.map((y, i) => y ^ rol32(m[i], 7)), r = W32(x.v(0)).map((y, i) => y ^ t[i]); let u = rol32(t[0], 15); u = u ^ rol32(u, 15) ^ rol32(u, 23); r[3] ^= u; return join(r, 4); });
def('sm4e sm4ekey', (x) => {
  const key = x.m === 'sm4ekey', k = W32(x.v(key ? 2 : 1)); let r = W32(x.v(key ? 1 : 0));
  for (let i = 0; i < 4; i++) { let t = sm4Box(r[3] ^ r[2] ^ r[1] ^ k[i]); t = key ? t ^ rol32(t, 13) ^ rol32(t, 23) : t ^ rol32(t, 2) ^ rol32(t, 10) ^ rol32(t, 18) ^ rol32(t, 24); r = [r[1], r[2], r[3], t ^ r[0]]; }
  return join(r, 4);
});

// floating point
const fl = (x: X, k: number, c = x.C) => A(x, k, x.W, c);
def('fmax fmin fmaxnm fminnm', (x) => { const max = x.m.startsWith('fmax'), num = x.m.endsWith('nm'); return each2(x, false, (a, b) => x.F.maxmin(a, b, x.W, max, num)); });
def('fmaxp fminp fmaxnmp fminnmp faddp', (x) => {
  const max = x.m.startsWith('fmax'), num = x.m.includes('nm'), f = (a: bigint, b: bigint, w: number) => (x.m === 'faddp' ? x.F.add(a, b, w) : x.F.maxmin(a, b, w, max, num));
  if (x.o.length === 2) { const p = x.o[1], l = A(x, 1, p.w, 2); return f(l[0], l[1], x.W); }
  const cat = [...fl(x, 1), ...fl(x, 2)]; return join(Array.from({ length: x.C }, (_, i) => f(cat[2 * i], cat[2 * i + 1], x.W)), x.W);
});
def('fmaxv fminv fmaxnmv fminnmv', (x) => {
  const p = x.o[1], max = x.m.startsWith('fmax'), num = x.m.includes('nm'), red = (s: bigint[]): bigint => (s.length === 1 ? s[0] : x.F.maxmin(red(s.slice(0, s.length / 2)), red(s.slice(s.length / 2)), p.w, max, num));
  return red(A(x, 1, p.w, p.c));
});
def('fmulx', (x) => each2(x, false, (a, b) => x.F.mulx(a, b, x.W)));
// arithmetic, NaNs propagated with their payload (the grammar computes these in its own floating point)
def('fadd fsub fmul fdiv', (x) => { const F = x.F, f = x.m === 'fadd' ? F.add : x.m === 'fsub' ? F.sub : x.m === 'fmul' ? F.mul : F.div; return each2(x, false, (a, b) => f(a, b, x.W)); });
def('fnmul', (x) => each2(x, false, (a, b) => x.F.mul(a, b, x.W) ^ signBit(x.W)));
def('fabd', (x) => each2(x, false, (a, b) => x.F.abd(a, b, x.W)));
def('fsqrt', (x) => join(fl(x, 1).map((y) => x.F.sqrt(y, x.W)), x.W));
// fused multiply-adds, rounded once; FMSUB and FMLS negate the first factor, FNMADD and FNMSUB the addend, FNMADD both
def('fmadd fmsub fnmadd fnmsub', (x) => {
  if (x.o.length !== 4) return null;
  const S = signBit(x.W), M = MK(8 * x.W), n = x.v(1) & M, m = x.v(2) & M, a = x.v(3) & M, neg = x.m.startsWith('fn'), sub = x.m.endsWith('sub');
  return x.F.mulAdd(neg ? a ^ S : a, sub !== neg ? n ^ S : n, m, x.W);
});
// FMLAL, FMLSL: half-precision elements (the lower half of the sources, or the upper half for “2”) multiplied and added
// to single-precision ones; FMLSL negates the first element (a NaN too)
def('fmlal fmlsl fmlal2 fmlsl2', (x) => {
  const from = x.m.endsWith('2') ? x.C : 0, S = x.m.startsWith('fmlsl') ? 0x8000n : 0n, p = x.o[2], n = A(x, 1, 2, x.C, from);
  const m = p?.k === 'e' ? Array<bigint>(x.C).fill(lane(x.v(2), 2, p.x)) : A(x, 2, 2, x.C, from);
  return join(fl(x, 0).map((y, e) => x.F.mulAddH(y, n[e] ^ S, m[e])), 4);
});
def('fmla fmls', (x) => { const S = x.m === 'fmls' ? signBit(x.W) : 0n, n = fl(x, 1), m = fl(x, 2); return join(fl(x, 0).map((y, i) => x.F.mulAdd(y, n[i] ^ S, m[i], x.W)), x.W); });
// rounding to an integral value, and conversions with a rounding of their own
const RM: Record<string, number> = { n: 0, m: 1, p: 2, z: 3, a: 4 };
def('frintn frintm frintp frintz frinta frintx frinti', (x) => { const r = x.m[5], mode = r in RM ? RM[r] : x.rm; return join(fl(x, 1).map((y) => x.F.roundInt(y, x.W, mode)), x.W); });
def('frint32z frint32x frint64z frint64x', (x) => { if (x.W !== 4 && x.W !== 8) return null; const mode = x.m.endsWith('z') ? 3 : x.rm, n = x.m.includes('32') ? 32 : 64; return join(fl(x, 1).map((y) => x.F.roundIntN(y, x.W, mode, n)), x.W); });
def('fcvtns fcvtnu fcvtms fcvtmu fcvtps fcvtpu fcvtas fcvtau', (x) => { const p = x.o[1]; if (!p || x.o.length !== 2 || (p.k !== 's' && p.k !== 'v')) return null; const mode = RM[x.m[4]]; return join(A(x, 1, p.w, x.C).map((y) => x.F.toFixed(y, p.w, 0, x.m.endsWith('u'), x.W, mode)), x.W); });
def('fcvt', (x) => { const p = x.o[1]; if (x.o.length !== 2 || x.o[0].k !== 's' || p?.k !== 's' || p.w === x.W) return null; return x.F.convert(x.v(1), p.w, x.W, x.rm); });
def('fcvtl', (x) => { const p = x.o[1]; if (p?.k !== 'v' || p.w * 2 !== x.W) return null; return join(A(x, 1, p.w, x.C, x.hi ? x.C : 0).map((y) => x.F.convert(y, p.w, x.W, x.rm)), x.W); });
def('fcvtn fcvtxn', (x) => { const p = x.o[1]; if ((p?.k !== 'v' && p?.k !== 's') || p.w !== 2 * x.W) return null; const mode = x.m === 'fcvtxn' ? 5 : x.rm; return join(A(x, 1, p.w, x.C).map((y) => x.F.convert(y, p.w, x.W, mode)), x.W); });
def('bfcvt', (x) => { const p = x.o[1]; return x.o.length === 2 && x.o[0].k === 's' && x.W === 2 && p?.k === 's' && p.w === 4 ? bf16Of(x.v(1), x.fz, x.dn, x.rm) : null; });
// bfcvtn, bfcvtn2: four singles of Vn to bfloat16, in the lower half (the upper one cleared) or the upper half (the lower
// one kept) of Vd; the arrangements of the text are not read (the grammar prints them swapped: v0.4S, v1.4H)
def('bfcvtn bfcvtn2', (x) => { if (x.o.length !== 2 || x.o[0].k !== 'v' || x.o[1].k !== 'v') return null; const s = x.v(1), r = join([0, 1, 2, 3].map((i) => bf16Of(lane(s, 4, i), x.fz, x.dn, x.rm)), 2); return x.m === 'bfcvtn2' ? x.v(0) & M64 | r << 64n : r; });
def('fjcvtzs', (x) => (x.o.length === 2 && x.o[0].k === 'r' && x.W === 4 && x.o[1].k === 's' && x.o[1].w === 8 ? jsConvert(x.v(1), x.fz)[0] : null));
def('frecpe frsqrte frecpx', (x) => join(fl(x, 1).map((y) => (x.m === 'frecpe' ? x.F.recpe(y, x.W) : x.m === 'frsqrte' ? x.F.rsqrte(y, x.W) : x.F.recpx(y, x.W))), x.W));
def('urecpe ursqrte', (x) => join(A(x, 1).map((y) => (x.m === 'urecpe' ? urecpe(y) : ursqrte(y))), 4));
def('frecps frsqrts', (x) => each2(x, false, (a, b) => x.F.step(a, b, x.W, x.m === 'frsqrts')));
def('fcvtzs fcvtzu', (x) => { const p = x.o[1], fb = x.o[2]?.k === 'i' ? Number(x.o[2].imm) : 0; if (!p || !(fb >= 0 && fb <= 64)) return null; return join(A(x, 1, p.w, x.C).map((y) => x.F.toFixed(y, p.w, fb, x.m.endsWith('u'), x.W)), x.W); });
def('scvtf ucvtf', (x) => { const p = x.o[1], fb = x.o[2]?.k === 'i' ? Number(x.o[2].imm) : 0; if (!p || !(fb >= 0 && fb <= 64)) return null; return join(lanes(x, 1, x.m[0] === 's', p.w, x.C).map((y) => x.F.fromFixed(y, fb, x.W)), x.W); });
// The text of FMOV Vd.4H/8H, #imm shows the value in single precision (0x3f400000 for 0.75)
def('fmov', (x) => { const p = x.o[1]; if (p?.k !== 'i' && p?.k !== 'f') return null; const e = p.k === 'f' ? x.F.bits(p.f, x.W) : x.W === 2 && p.imm > 0xffffn ? A64F.convert(p.imm & M32, 4, 2) : BigInt.asUintN(8 * x.W, p.imm); return join(Array<bigint>(x.C).fill(e), x.W); });
def('fcadd', (x) => {
  const rot = imm(x, 3), n = fl(x, 1), m = fl(x, 2), S = signBit(x.W), r: bigint[] = []; if (rot !== 90 && rot !== 270) return null;
  for (let e = 0; e + 1 < x.C; e += 2) { r[e] = x.F.add(n[e], rot === 90 ? m[e + 1] ^ S : m[e + 1], x.W); r[e + 1] = x.F.add(n[e + 1], rot === 90 ? m[e] : m[e] ^ S, x.W); }
  return join(r, x.W);
});
def('fcmla', (x) => {
  const rot = imm(x), d = fl(x, 0), n = fl(x, 1), p = x.o[2], S = signBit(x.W), r: bigint[] = [];
  const m = p?.k === 'e' ? Array.from({ length: x.C }, (_, e) => lane(x.v(2), x.W, 2 * p.x + e % 2)) : fl(x, 2);
  for (let e = 0; e + 1 < x.C; e += 2) {
    const t = rot === 0 ? [m[e], n[e], m[e + 1], n[e]] : rot === 90 ? [m[e + 1] ^ S, n[e + 1], m[e], n[e + 1]] : rot === 180 ? [m[e] ^ S, n[e], m[e + 1] ^ S, n[e]] : rot === 270 ? [m[e + 1], n[e + 1], m[e] ^ S, n[e + 1]] : null;
    if (!t) return null; r[e] = x.F.mulAdd(d[e], t[1], t[0], x.W); r[e + 1] = x.F.mulAdd(d[e + 1], t[3], t[2], x.W);
  }
  return join(r, x.W);
});
def('bfmlalb bfmlalt', (x) => { const t = x.m.endsWith('t') ? 1 : 0, n = A(x, 1, 2, 8), p = x.o[2], m = p?.k === 'e' ? Array<bigint>(8).fill(lane(x.v(2), 2, p.x)) : A(x, 2, 2, 8); return join(fl(x, 0).map((y, e) => x.F.mulAdd(y, n[2 * e + t] << 16n, m[2 * e + t] << 16n, 4)), 4); });
def('bfdot', (x) => {
  const p = x.o[2], n = A(x, 1, 2, 2 * x.C), m = p?.k === 'e' ? Array.from({ length: 2 * x.C }, (_, j) => lane(x.v(2), 2, 2 * p.x + j % 2)) : A(x, 2, 2, 2 * x.C);
  return join(fl(x, 0).map((y, e) => bfAdd(y, bfAdd(bfMul(n[2 * e], m[2 * e]), bfMul(n[2 * e + 1], m[2 * e + 1])))), 4);
});
def('bfmmla', (x) => {
  const d = fl(x, 0), n = A(x, 1, 2, 8), m = A(x, 2, 2, 8), r: bigint[] = [];
  for (let i = 0; i < 2; i++) for (let j = 0; j < 2; j++) { let s = d[2 * i + j]; for (let k = 0; k < 2; k++) s = bfAdd(s, bfAdd(bfMul(n[4 * i + 2 * k], m[4 * j + 2 * k]), bfMul(n[4 * i + 2 * k + 1], m[4 * j + 2 * k + 1]))); r[2 * i + j] = s; }
  return join(r, 4);
});

/** Upper-half forms: “2” writes the upper half of a narrowing result, or reads the upper half of the sources of a widening one. */
const NARROW = new Set(['xtn', 'sqxtn', 'uqxtn', 'sqxtun', 'shrn', 'rshrn', 'sqshrn', 'uqshrn', 'sqrshrn', 'uqrshrn', 'sqshrun', 'sqrshrun', 'addhn', 'subhn', 'raddhn', 'rsubhn', 'fcvtn', 'fcvtxn']);
const WIDEN = new Set(['pmull', 'umull', 'smull', 'umlal', 'smlal', 'umlsl', 'smlsl', 'sqdmull', 'sqdmlal', 'sqdmlsl', 'sabdl', 'uabdl', 'sabal', 'uabal', 'fcvtl']);
/** Instructions computed here although the grammar has no special operation for them (see the head of this file). */
export const A64_INLINE = /^(?:frint(?:[nmpzaxi]|32[zx]|64[zx])|fcvt(?:[nmpaz][su]|l2?|n2?|xn2?)?|bfcvtn?2?|fjcvtzs|fn?m(?:add|sub)|fml[as]|f(?:max|min)(?:nm)?|faddp?|fsub|fmulx?|fnmul|fdiv|fsqrt|fabd|[su]cvtf)$/;
/**
 * Integer instructions the grammar writes in p-code inexactly, computed here before their p-code runs: the saturating
 * doubling multiplications by element and their scalar forms (no saturation, no rounding for sqrdmulh, sqdmlal and
 * sqdmlsl in every form), the rounding shifts with accumulation (no rounding), suqadd (no saturation), sabd (a wrong
 * element in 4S), bsl, bit and bif on 64 bits (the upper half kept), fmlal and fmlsl (wrong elements), fmov of
 * half-precision vectors (the value converted from the whole immediate as an integer: infinity).
 */
export const A64_WHOLE = /^(?:sq(?:r)?dmulh|sqdml[as]l2?|sqdmull2?|[su]rsra|suqadd|sabd|bsl|bit|bif|fml[as]l2?|fmov)$/;
/** By FPCR.FZ (bit 24) and FPCR.DN (bit 25). */
const A64FS = [A64F, armFloat(false, true), armFloat(true, false), armFloat(true, true)];
/** FPCR.RMode (bits 23–22: nearest, +∞, −∞, zero) as a mode of rounded(). */
const RMODE = [0, 2, 1, 3];

/** Value of an operand: whole vector register, scalar, general register, immediate. */
function value(p: Opd, vals: Map<string, bigint>): bigint {
  if (p.k === 'v' || p.k === 'e') return vals.get(`q${p.n}`) ?? 0n;
  if (p.k === 's') return (vals.get(`q${p.n}`) ?? 0n) & MK(8 * p.w);
  if (p.k === 'r') return p.zr ? 0n : (vals.get(`x${p.n}`) ?? 0n) & MK(8 * p.w);
  return p.k === 'i' ? p.imm : 0n;
}
const reads = (p: Opd): string[] => (p.k === 'l' ? p.list.map((y) => `q${y.n}`) : p.k === 'v' || p.k === 'e' || p.k === 's' ? [`q${p.n}`] : p.k === 'r' && !p.zr ? [`x${p.n}`] : []);

/** How to compute an AArch64 vector instruction from its text, or null when it is not one of those written here. */
export function a64Plan(mnemonic: string, body: string): Plan | null {
  let m = mnemonic.trim().toLowerCase(), hi = false;
  const parsed = operands(body).map(operand); if (!parsed.length || parsed.some((p) => !p)) return null;
  const o = parsed as Opd[], d = o[0];
  if (m.endsWith('2') && (NARROW.has(m.slice(0, -1)) || WIDEN.has(m.slice(0, -1)))) { hi = true; m = m.slice(0, -1); }
  const f = OPS[m]; if (!f || (d.k !== 'v' && d.k !== 's' && d.k !== 'r')) return null;
  const fp = /^(?:f|bf|[su]cvtf)/.test(m);
  return {
    reads: [...new Set([...o.flatMap(reads), ...(fp ? ['fpcr'] : [])])],
    run(vals) {
      const c = vals.get('fpcr') ?? 0n, fz = (c >> 24n & 1n) === 1n, dn = (c >> 25n & 1n) === 1n;
      const x: X = { m, o, hi, W: d.w, C: d.k === 'v' ? d.c : 1, v: (k) => (o[k] ? value(o[k], vals) : 0n), list: (k) => (o[k]?.list ?? []).map((y) => vals.get(`q${y.n}`) ?? 0n), F: A64FS[Number(fz) * 2 + Number(dn)], rm: RMODE[Number(c >> 22n & 3n)], fz, dn };
      if (hi && NARROW.has(m)) x.C = d.c / 2;
      const r = f(x); if (r === null) return null;
      // FJCVTZS also sets the flags: Z when the conversion was exact, N, C and V cleared
      if (m === 'fjcvtzs') return [...(d.zr ? [] : [[`x${d.n}`, r & M32]] as [string, bigint][]), ['NG', 0n], ['ZR', jsConvert(x.v(1), fz)[1]], ['CY', 0n], ['OV', 0n]];
      if (d.k === 'r') return d.zr ? [] : [[`x${d.n}`, r & MK(8 * d.w)]];
      // the whole Z register written: an Advanced SIMD or floating-point result clears what lies above it, up to bit 255
      if (d.k === 's') return [[`z${d.n}`, r & MK(8 * d.w)]];
      if (hi && NARROW.has(m)) return [[`z${d.n}`, (vals.get(`q${d.n}`) ?? 0n) & M64 | (r & M64) << 64n]];
      return [[`z${d.n}`, r & MK(Math.min(128, 8 * d.w * d.c))]];
    },
  };
}
