// PowerPC instructions computed from their text (and, where the grammar prints a field wrongly, from the instruction word):
// vector instructions (AltiVec/VMX and VSX, up to version 3.0 of the Power ISA), the floating-point unit with FPSCR[RN]
// and the FPSCR fields, and integer instructions the grammars only name (ldbrx, cnttzw, bpermd, load and reserve, store
// conditional, dcbz, lswx, the BCD helpers). The grammars only name most vector instructions (vectorMergeLowByte(vA, vB),
// numbered ones such as altv207_42 for vpmsumb), sometimes without what they need (xxpermdiOp(XA, XB, XT) has no DM field,
// xxspltwOp(XB, XT) no element), and write others inexactly in p-code (PPC_WHOLE). Elements follow the numbering of the architecture in both byte
// orders: element 0 is the most significant part of the 128-bit value of a register, as the grammars lay out its pieces
// (vrN_8_0, vrN_64_0) in both. Semantics follow the Power ISA 3.0B; where it leaves a result undefined, what QEMU writes.
// Vector floating point: VSX arithmetic rounds to nearest; FPSCR[RN] drives the conversions that round and the roundings to
// an integral value in the current mode. A NaN result is the first NaN operand quieted, in the order of the architecture
// (A, then B; for the multiply-adds A, the addend, then the other factor); an invalid operation gives the default NaN.
// AltiVec floating point runs in non-Java mode (VSCR[NJ] = 1, as Linux starts every program): subnormal operands and
// results are zeros of the same sign. The estimates (vrefp, vrsqrtefp, vexptefp, vlogefp, xsredp, xvresp, …) are computed
// exactly, as QEMU does: a processor returns a less precise value. VSCR[SAT] and the FPSCR flags (exceptions, FPRF) of the
// vector instructions are not recorded; mfvscr reads 0x00010000 (NJ). Not computed: quad precision (xs…qp), decimal
// floating point (dadd…, bcd…), the atomic memory operations (ldat, lwat, stdat, stwat), copy and paste.
// Operands as the decoder prints them, corrected where the grammar prints a field for its value (fixppc.ts: the DS × 4 of
// lxsd, lxssp, stxsd, stxssp, lfdp, stfdp, the DQ × 16 of lxv, stxv, the U and W of mtfsfi, the order of cbcdtd).
import { aes, clmul, fma, fromFloat, mantissa, narrow, rounded, satS, satU, sha, toFloat, whole } from './simd.ts';
import type { Plan, PlanMemory } from './a64vec.ts';

const MK = (bits: number): bigint => (1n << BigInt(bits)) - 1n;
const M128 = MK(128), M64 = MK(64), M32 = MK(32);
const W: Record<string, number> = { b: 1, h: 2, w: 4, d: 8, q: 16 };
type Out = [string, bigint][];

// ---------------------------------------------------------------------------------------------- elements
/** Elements of w bytes of a 128-bit value; element 0 is the most significant. */
export const el = (v: bigint, w: number): bigint[] => { const n = 16 / w, b = BigInt(8 * w), m = MK(8 * w), r = new Array<bigint>(n); for (let i = n - 1; i >= 0; i--) { r[i] = v & m; v >>= b; } return r; };
/** 128-bit value made of elements of w bytes, element 0 first. */
export const pk = (l: readonly bigint[], w: number): bigint => { let v = 0n; const b = BigInt(8 * w), m = MK(8 * w); for (const x of l) v = v << b | x & m; return v; };
const sx = (x: bigint, w: number): bigint => BigInt.asIntN(8 * w, x);
/** Element-wise operation on up to three values. */
const lanes = (w: number, f: (a: bigint, b: bigint, c: bigint, i: number) => bigint, a: bigint, b = 0n, c = 0n): bigint => { const A = el(a, w), B = el(b, w), C = el(c, w); return pk(A.map((y, i) => f(y, B[i], C[i], i)), w); };
const dws = (hi: bigint, lo: bigint): bigint => (hi & M64) << 64n | lo & M64;
/** Mask of the bits b to e of an n-bit value, bit 0 the most significant, wrapping when b > e (MASK of the architecture). */
const mask = (b: number, e: number, n: number): bigint => { const all = MK(n), r = all >> BigInt(b) ^ (e >= n - 1 ? 0n : all >> BigInt(e + 1)); return b <= e ? r : ~r & all; };
const ones = (v: boolean, w: number): bigint => (v ? MK(8 * w) : 0n);
const isqrt = (n: bigint): bigint => { if (n < 2n) return n; let x = 1n << BigInt((n.toString(2).length + 1) >> 1); for (;;) { const y = (x + n / x) >> 1n; if (y >= x) return x; x = y; } };
const be16 = (v: bigint): Uint8Array => Uint8Array.from(el(v, 1), Number);
const fromBe = (s: Uint8Array): bigint => pk([...s].map(BigInt), 1);

// ---------------------------------------------------------------------------------------------- floating point
const FR: Record<number, number> = { 2: 10, 4: 23, 8: 52 }, EB: Record<number, number> = { 2: 5, 4: 8, 8: 11 };
const expo = (v: bigint, w: number): number => Number(v >> BigInt(FR[w]) & MK(EB[w]));
const frac = (v: bigint, w: number): bigint => v & MK(FR[w]);
const isN = (v: bigint, w: number): boolean => expo(v, w) === (1 << EB[w]) - 1 && frac(v, w) !== 0n;
const qbit = (w: number): bigint => 1n << BigInt(FR[w] - 1);
const isS = (v: bigint, w: number): boolean => isN(v, w) && !(v & qbit(w));
const dnan = (w: number): bigint => MK(EB[w]) << BigInt(FR[w]) | qbit(w);
const sgn = (w: number): bigint => 1n << BigInt(8 * w - 1);
const num = (v: bigint, w: number): number => toFloat(v, w);
const bits = (x: number, w: number): bigint => (Number.isNaN(x) ? dnan(w) : fromFloat(x, w));
/** The first NaN of the operands, quieted, or null. */
const nanOf = (w: number, ...l: bigint[]): bigint | null => { for (const x of l) if (isN(x, w)) return x | qbit(w); return null; };
/** FPSCR[RN] (nearest, zero, +∞, −∞) as a mode of rounded(). */
const RM = [0, 3, 2, 1];
const jsop = (op: string, a: number, b: number): number => (op === 'add' ? a + b : op === 'sub' ? a - b : op === 'mul' ? a * b : op === 'div' ? a / b : Math.sqrt(a));
/** a op b of two doubles rounded once to the precision of w bytes; zero, infinite and NaN results come from the double operation. */
function once(op: string, a: number, b: number, w: number): number {
  const j = jsop(op, a, b);
  if (w === 8 || !Number.isFinite(j) || j === 0 || !Number.isFinite(a) || !Number.isFinite(b)) return w === 8 ? j : narrow(j, w);
  const [ma, ea] = mantissa(a), [mb, eb] = mantissa(b); let m: bigint, e: number;
  if (op === 'add' || op === 'sub') { const lo = Math.min(ea, eb); m = (ma << BigInt(ea - lo)) + (op === 'sub' ? -1n : 1n) * (mb << BigInt(eb - lo)); e = lo; }
  else if (op === 'mul') { m = ma * mb; e = ea + eb; }
  else if (op === 'div') { const A = ma < 0n ? -ma : ma, B = mb < 0n ? -mb : mb, q = (A << 160n) / B, r = (A << 160n) % B; m = (q << 1n | (r ? 1n : 0n)) * ((ma < 0n) !== (mb < 0n) ? -1n : 1n); e = ea - eb - 161; }
  else { let A = ma, E = ea; if (E & 1) { A <<= 1n; E -= 1; } const M = A << 320n, s = isqrt(M); m = s << 1n | (M - s * s ? 1n : 0n); e = E / 2 - 161; }
  return m ? rounded(m, e, w) : j;
}
/** Binary operation with the NaN rules; single: a result of single precision kept as a double (scalar single-precision forms). */
const fbin = (op: string, w: number, single = false) => (p: bigint, r: bigint): bigint => {
  const n = nanOf(w, p, r); if (n !== null) return single ? n & ~MK(29) : n;
  return bits(single ? once(op, num(p, w), num(r, w), 4) : jsop(op, num(p, w), num(r, w)), w);
};
const fsqrt = (w: number, single = false) => (p: bigint): bigint => { const n = nanOf(w, p); if (n !== null) return single ? n & ~MK(29) : n; return bits(single ? once('sqrt', num(p, w), 0, 4) : Math.sqrt(num(p, w)), w); };
/** p × r + add (sub: p × r − add), negated (neg) unless a NaN; NaN order: p, the addend, r. */
const ffma = (w: number, sub: boolean, neg: boolean, single = false) => (p: bigint, r: bigint, add: bigint): bigint => {
  const n = nanOf(w, p, add, r); if (n !== null) return single ? n & ~MK(29) : n;
  const y = fma(num(p, w), num(r, w), sub ? -num(add, w) : num(add, w), single ? 4 : w);
  return Number.isNaN(y) ? dnan(w) : bits(neg ? -y : y, w);
};
/** maxNum and minNum (IEEE 754-2008): a quiet NaN gives the other operand, a signaling one the first NaN quieted; +0 above −0. */
const fmaxnum = (w: number, hi: boolean) => (p: bigint, r: bigint): bigint => {
  if (isS(p, w) || isS(r, w)) return nanOf(w, p, r)!;
  if (isN(p, w)) return isN(r, w) ? p : r; if (isN(r, w)) return p;
  const s = num(p, w), t = num(r, w); return s === t ? (hi ? p & r : p | r) : (s > t) === hi ? p : r;
};
const fcmp = (op: string, w: number) => (p: bigint, r: bigint): boolean => { if (isN(p, w) || isN(r, w)) return false; const s = num(p, w), t = num(r, w); return op === 'eq' ? s === t : op === 'ge' ? s >= t : op === 'gt' ? s > t : s !== t; };
/** Conversion to an integer of n bits, toward zero: NaN gives the most negative value (0 unsigned), the rest saturates. */
const toInt = (v: bigint, w: number, n: number, signed: boolean): bigint => {
  const lo = signed ? -(1n << BigInt(n - 1)) : 0n, hi = signed ? MK(n - 1) : MK(n);
  if (isN(v, w)) return lo & MK(n);
  const x = num(v, w), t = x === Infinity ? hi : x === -Infinity ? lo : BigInt(Math.trunc(x));
  return (t < lo ? lo : t > hi ? hi : t) & MK(n);
};
const fromInt = (v: bigint, w: number, rn: number): bigint => bits(rounded(v, 0, w, RM[rn]), w);
const dpToSp = (v: bigint, rn: number): bigint => (isN(v, 8) ? (v >> 63n) << 31n | 0x7fc00000n | frac(v, 8) >> 29n : bits(narrow(num(v, 8), 4, RM[rn]), 4));
const spToDp = (v: bigint): bigint => (isN(v, 4) ? (v >> 31n & 1n) << 63n | 0x7ff8000000000000n | frac(v, 4) << 29n : fromFloat(toFloat(v, 4), 8));
/** Single to double as lfs loads it: a signaling NaN stays signaling. */
const spToDpRaw = (v: bigint): bigint => (expo(v, 4) === 255 ? (v >> 31n & 1n) << 63n | 0x7ffn << 52n | frac(v, 4) << 29n : fromFloat(toFloat(v, 4), 8));
/** Double to single as stfs stores it: no rounding, the denormalization of the architecture for small values. */
const dpToSpRaw = (d: bigint): bigint => {
  const e = Number(d >> 52n & 0x7ffn);
  if (e > 896 || (d & MK(63)) === 0n || e < 874) return (d >> 62n) << 30n | d >> 29n & MK(30);
  let x = e - 1023, f = 1n << 52n | d & MK(52); while (x < -126) { f >>= 1n; x++; }
  return (d >> 63n) << 31n | f >> 29n & MK(23);
};
const hpTo = (h: bigint, w: number): bigint => (isN(h, 2) ? (h >> 15n & 1n) << BigInt(8 * w - 1) | dnan(w) | frac(h, 2) << BigInt(FR[w] - 10) : fromFloat(toFloat(h, 2), w));
const toHp = (v: bigint, w: number, rn: number): bigint => (isN(v, w) ? (v >> BigInt(8 * w - 1) & 1n) << 15n | 0x7e00n | frac(v, w) >> BigInt(FR[w] - 10) : fromFloat(narrow(num(v, w), 2, RM[rn]), 2));
/** Data class bit of DCMX: NaN 0x40, +∞ 0x20, −∞ 0x10, +0 0x08, −0 0x04, + subnormal 0x02, − subnormal 0x01. */
const dclass = (v: bigint, w: number): number => { const e = expo(v, w), f = frac(v, w) !== 0n, s = (v & sgn(w)) !== 0n; if (e === (1 << EB[w]) - 1) return f ? 0x40 : s ? 0x10 : 0x20; return e ? 0 : f ? (s ? 0x01 : 0x02) : (s ? 0x04 : 0x08); };
/** Unbiased exponent (a subnormal or zero gives the one below the smallest). */
const uexp = (v: bigint, w: number): number => expo(v, w) - ((1 << (EB[w] - 1)) - 1);
// AltiVec floating point in non-Java mode: a subnormal operand or result is a zero of the same sign
const nj = (v: bigint): bigint => (expo(v, 4) === 0 ? v & 0x80000000n : v);
const nv1 = (f: (p: number) => number) => (p: bigint): bigint => nanOf(4, p) ?? nj(bits(f(num(nj(p), 4)), 4));
const nv2 = (f: (p: number, r: number) => number) => (p: bigint, r: bigint): bigint => nanOf(4, p, r) ?? nj(bits(f(num(nj(p), 4), num(nj(r), 4)), 4));
const vmax = (hi: boolean) => (p: bigint, r: bigint): bigint => { const n = nanOf(4, p, r); if (n !== null) return n; p = nj(p); r = nj(r); const s = num(p, 4), t = num(r, 4); return s === t ? (hi ? p & r : p | r) : (s > t) === hi ? p : r; };

// ---------------------------------------------------------------------------------------------- operands
/** Operand of the text: vector-scalar register (VR n is VSR 32 + n), general register, condition field, immediate, d(RA). */
interface Opd { k: 'v' | 'r' | 'c' | 'i' | 'm'; n: number; imm: bigint }
function operand(t: string): Opd | null {
  t = t.trim(); let m: RegExpMatchArray | null;
  const o = (k: Opd['k'], n: number, imm = 0n): Opd => ({ k, n, imm });
  if ((m = t.match(/^vs(\d+)$/))) return o('v', Number(m[1]));
  if ((m = t.match(/^vr(\d+)_64_0$/))) return o('v', 32 + Number(m[1]));
  if ((m = t.match(/^v(\d+)$/))) return o('v', 32 + Number(m[1]));
  if ((m = t.match(/^f(\d+)$/))) return o('v', Number(m[1]));
  if ((m = t.match(/^r(\d+)$/))) return o('r', Number(m[1]));
  if ((m = t.match(/^cr([0-7])$/))) return o('c', Number(m[1]));
  if ((m = t.match(/^(-?)(0x[0-9a-f]+|\d+)\((?:r(\d+)|0)\)$/i))) return o('m', m[3] === undefined ? -1 : Number(m[3]), (m[1] ? -1n : 1n) * BigInt(m[2]));
  if ((m = t.match(/^(-?)(0x[0-9a-f]+|\d+)$/i))) return o('i', -1, (m[1] ? -1n : 1n) * BigInt(m[2]));
  if ((m = t.match(/^fp_(\w+)$/)) && FPSCR_BITS.includes(m[1])) { const k = FPSCR_BITS.indexOf(m[1]); return o('i', k, BigInt(k)); }
  return null;
}
/** Names of the FPSCR bits 32 to 63 without their prefix (mtfsb0 and mtfsb1 print one). */
const FPSCR_BITS = 'fx fex vx ox ux zx xx vxsnan vxisi vxidi vxzdz vximz vxvc fr fi c cc0 cc1 cc2 cc3 reserve1 vxsoft vxsqrt vxcvi ve oe ue ze xe ni rn0 rn1'.split(' ');
/** Context of an instruction: operands, their values, effective address, FPSCR bits (fp, bit 32 first), XER[SO] (so), XER
 *  string count (cnt), the instruction word, a 64-bit processor (wide), RA|0 of an operand, the register after RT (pair). */
interface X { m: string; dot: boolean; o: Opd[]; v(k: number): bigint; r(k: number): bigint; i(k: number): bigint; crf(k: number): number; ea(): bigint; rn: number; io?: PlanMemory; q: RegExpMatchArray; fp: number[]; so: bigint; cnt: number; word?: number; wide: boolean; ra0(k: number): bigint; pair(): bigint; gpr(n: number): bigint }
const vd = (x: X, v: bigint): Out => [[`vs${x.o[0].n}`, v & M128]];
const gd = (x: X, v: bigint): Out => [[`r${x.o[0].n}`, v]];
/** Vector compare: all ones where true; the record form sets CR6 to 8 when all are true, 2 when none is. */
const cmpOut = (x: X, t: boolean[], w: number): Out => { const r = vd(x, pk(t.map((y) => ones(y, w)), w)); if (x.dot) r.push(['cr6', BigInt((t.every(Boolean) ? 8 : 0) | (t.some(Boolean) ? 0 : 2))]); return r; };

// ---------------------------------------------------------------------------------------------- instructions
type Fn = (x: X) => Out | null;
/** What an instruction reads besides its operands: FPSCR[RN], the whole FPSCR, XER[SO], the XER string count, the register after its first operand, all general registers. */
interface Needs { rn?: boolean; fpscr?: boolean; so?: boolean; xer?: boolean; pair?: boolean; gprs?: boolean }
const OPS: { re: RegExp; f: Fn; n: Needs }[] = [];
const def = (re: RegExp, f: Fn, n: Needs | boolean = false) => { OPS.push({ re, f, n: n === true ? { rn: true } : n || {} }); };
const LOGIC: Record<string, (p: bigint, r: bigint) => bigint> = { and: (p, r) => p & r, andc: (p, r) => p & ~r, or: (p, r) => p | r, orc: (p, r) => p | ~r, xor: (p, r) => p ^ r, nor: (p, r) => ~(p | r), nand: (p, r) => ~(p & r), eqv: (p, r) => ~(p ^ r) };

// integer arithmetic
def(/^v(add|sub)u([bhwdq])m$/, (x) => vd(x, lanes(W[x.q[2]], (p, r) => (x.q[1] === 'add' ? p + r : p - r), x.v(1), x.v(2))));
def(/^v(add|sub)([us])([bhw])s$/, (x) => { const w = W[x.q[3]], u = x.q[2] === 'u'; return vd(x, lanes(w, (p, r) => { const s = u ? p : sx(p, w), t = u ? r : sx(r, w), z = x.q[1] === 'add' ? s + t : s - t; return u ? satU(z, w) : satS(z, w); }, x.v(1), x.v(2))); });
def(/^vaddcu([wq])$/, (x) => { const w = W[x.q[1]]; return vd(x, lanes(w, (p, r) => (p + r) >> BigInt(8 * w), x.v(1), x.v(2))); });
def(/^vsubcu([wq])$/, (x) => vd(x, lanes(W[x.q[1]], (p, r) => (p >= r ? 1n : 0n), x.v(1), x.v(2))));
def(/^v(add|sub)e(c?)uq(m?)$/, (x) => { const s = x.v(1) + (x.q[1] === 'add' ? x.v(2) : ~x.v(2) & M128) + (x.v(3) & 1n); return vd(x, x.q[2] ? s >> 128n : s); });
def(/^vavg([us])([bhw])$/, (x) => { const w = W[x.q[2]], u = x.q[1] === 'u'; return vd(x, lanes(w, (p, r) => (u ? p + r + 1n : sx(p, w) + sx(r, w) + 1n) >> 1n, x.v(1), x.v(2))); });
def(/^v(max|min)([us])([bhwd])$/, (x) => { const w = W[x.q[3]], u = x.q[2] === 'u', hi = x.q[1] === 'max'; return vd(x, lanes(w, (p, r) => ((u ? p > r : sx(p, w) > sx(r, w)) === hi ? p : r), x.v(1), x.v(2))); });
def(/^vabsdu([bhw])$/, (x) => vd(x, lanes(W[x.q[1]], (p, r) => (p > r ? p - r : r - p), x.v(1), x.v(2))));
def(/^vneg([wd])$/, (x) => vd(x, lanes(W[x.q[1]], (p) => -p, x.v(1))));
def(/^vmul([eo])([us])([bhw])$/, (x) => { const w = W[x.q[3]], u = x.q[2] === 'u', k = x.q[1] === 'e' ? 0 : 1, A = el(x.v(1), w), B = el(x.v(2), w); return vd(x, pk(Array.from({ length: 8 / w }, (_, i) => (u ? A[2 * i + k] * B[2 * i + k] : sx(A[2 * i + k], w) * sx(B[2 * i + k], w))), 2 * w)); });
def(/^vmuluwm$/, (x) => vd(x, lanes(4, (p, r) => p * r, x.v(1), x.v(2))));
def(/^vmul10(e?)(c?)uq$/, (x) => { const s = x.v(1) * 10n + (x.q[1] ? x.v(2) & 15n : 0n); return vd(x, x.q[2] ? s >> 128n : s); });
def(/^vmh(r?)addshs$/, (x) => vd(x, lanes(2, (p, r, s) => satS(((sx(p, 2) * sx(r, 2) + (x.q[1] ? 0x4000n : 0n)) >> 15n) + sx(s, 2), 2), x.v(1), x.v(2), x.v(3))));
def(/^vmladduhm$/, (x) => vd(x, lanes(2, (p, r, s) => p * r + s, x.v(1), x.v(2), x.v(3))));
def(/^vmsum(ub|mb|uh|sh)([ms])$/, (x) => {
  const k = x.q[1], w = k[1] === 'b' ? 1 : 2, sa = k === 'mb' || k === 'sh', sb = k === 'sh', n = 4 / w, A = el(x.v(1), w), B = el(x.v(2), w);
  return vd(x, pk(el(x.v(3), 4).map((c, i) => { let s = sa ? sx(c, 4) : c; for (let j = n * i; j < n * i + n; j++) s += (sa ? sx(A[j], w) : A[j]) * (sb ? sx(B[j], w) : B[j]); return x.q[2] === 's' ? (sa ? satS(s, 4) : satU(s, 4)) : s; }), 4));
});
def(/^vmsumudm$/, (x) => { const A = el(x.v(1), 8), B = el(x.v(2), 8); return vd(x, A[0] * B[0] + A[1] * B[1] + x.v(3)); });
def(/^vsumsws$/, (x) => { const A = el(x.v(1), 4).map((y) => sx(y, 4)); return vd(x, satS(A[0] + A[1] + A[2] + A[3] + sx(x.v(2) & M32, 4), 4) & M32); });
def(/^vsum2sws$/, (x) => { const A = el(x.v(1), 4).map((y) => sx(y, 4)), B = el(x.v(2), 4).map((y) => sx(y, 4)); return vd(x, pk([0n, satS(A[0] + A[1] + B[1], 4), 0n, satS(A[2] + A[3] + B[3], 4)], 4)); });
def(/^vsum4([us])([bh])s$/, (x) => { const w = W[x.q[2]], u = x.q[1] === 'u', n = 4 / w, A = el(x.v(1), w); return vd(x, pk(el(x.v(2), 4).map((c, i) => { let s = u ? c : sx(c, 4); for (let j = n * i; j < n * i + n; j++) s += u ? A[j] : sx(A[j], w); return u ? satU(s, 4) : satS(s, 4); }), 4)); });
// logic, selection
def(/^v(and|andc|or|orc|xor|nor|nand|eqv)$/, (x) => vd(x, LOGIC[x.q[1]](x.v(1), x.v(2))));
def(/^vsel$/, (x) => vd(x, x.v(2) & x.v(3) | x.v(1) & ~x.v(3)));
// integer compares
def(/^vcmp(equ|gtu|gts|ne|nez)([bhwd])$/, (x) => {
  const w = W[x.q[2]], B = el(x.v(2), w), k = x.q[1];
  return cmpOut(x, el(x.v(1), w).map((p, i) => { const r = B[i]; return k === 'equ' ? p === r : k === 'gtu' ? p > r : k === 'gts' ? sx(p, w) > sx(r, w) : k === 'ne' ? p !== r : p !== r || !p || !r; }), w);
});
// shifts and rotates
def(/^v(sl|sr|sra|rl)([bhwd])$/, (x) => { const w = W[x.q[2]], n = BigInt(8 * w); return vd(x, lanes(w, (p, r) => { const s = r & (n - 1n); switch (x.q[1]) { case 'sl': return p << s; case 'sr': return p >> s; case 'sra': return sx(p, w) >> s; default: return (p << s | p >> (n - s)) & MK(8 * w); } }, x.v(1), x.v(2))); });
def(/^vs([lr])$/, (x) => { const s = x.v(2) & 7n; return vd(x, x.q[1] === 'l' ? x.v(1) << s : x.v(1) >> s); });
def(/^vs([lr])o$/, (x) => { const s = (x.v(2) >> 3n & 15n) * 8n; return vd(x, x.q[1] === 'l' ? x.v(1) << s : x.v(1) >> s); });
def(/^vs([lr])v$/, (x) => { const A = el(x.v(1), 1), B = el(x.v(2), 1); return vd(x, pk(A.map((p, i) => (x.q[1] === 'l' ? ((p << 8n | (A[i + 1] ?? 0n)) << (B[i] & 7n)) >> 8n : ((i ? A[i - 1] : 0n) << 8n | p) >> (B[i] & 7n))), 1)); });
def(/^vsldoi$/, (x) => vd(x, ((x.v(1) << 128n | x.v(2)) << 8n * (x.i(3) & 15n)) >> 128n));
def(/^vrl([wd])(nm|mi)$/, (x) => {
  const w = W[x.q[1]], n = 8 * w;
  return vd(x, lanes(w, (src, c, old) => { const k = c & BigInt(n - 1), r = (src << k | src >> (BigInt(n) - k)) & MK(n), mk = mask(Number(c >> 16n) & (n - 1), Number(c >> 8n) & (n - 1), n); return x.q[2] === 'nm' ? r & mk : r & mk | old & ~mk; }, x.v(1), x.v(2), x.v(0)));
});
// permutations, merges, splats
def(/^vperm(r?)$/, (x) => { const S = [...el(x.v(1), 1), ...el(x.v(2), 1)]; return vd(x, pk(el(x.v(3), 1).map((k) => S[x.q[1] ? 31 - Number(k & 31n) : Number(k & 31n)]), 1)); });
def(/^vpermxor$/, (x) => { const A = el(x.v(1), 1), B = el(x.v(2), 1); return vd(x, pk(el(x.v(3), 1).map((k) => A[Number(k >> 4n)] ^ B[Number(k & 15n)]), 1)); });
def(/^vmrg([hl])([bhw])$/, (x) => { const w = W[x.q[2]], n = 16 / w, h = x.q[1] === 'h' ? 0 : n / 2, A = el(x.v(1), w), B = el(x.v(2), w); return vd(x, pk(Array.from({ length: n }, (_, i) => (i & 1 ? B : A)[h + (i >> 1)]), w)); });
def(/^vmrg([eo])w$/, (x) => { const k = x.q[1] === 'e' ? 0 : 1, A = el(x.v(1), 4), B = el(x.v(2), 4); return vd(x, pk([A[k], B[k], A[2 + k], B[2 + k]], 4)); });
def(/^vsplt([bhw])$/, (x) => { const w = W[x.q[1]], n = 16 / w; return vd(x, pk(Array<bigint>(n).fill(el(x.v(1), w)[Number(x.i(2)) & (n - 1)]), w)); });
def(/^vspltis([bhw])$/, (x) => vd(x, pk(Array<bigint>(16 / W[x.q[1]]).fill(BigInt.asIntN(5, x.i(1))), W[x.q[1]])));
// packs and unpacks
def(/^vpk([us])([hwd])([us])([ms])$/, (x) => { const w = W[x.q[2]], h = w / 2; return vd(x, pk([...el(x.v(1), w), ...el(x.v(2), w)].map((y) => { const s = x.q[1] === 's' ? sx(y, w) : y; return x.q[4] === 'm' ? s : x.q[3] === 'u' ? satU(s, h) : satS(s, h); }), h)); });
def(/^vpkpx$/, (x) => vd(x, pk([...el(x.v(1), 4), ...el(x.v(2), 4)].map((y) => (y >> 24n & 1n) << 15n | (y >> 19n & 31n) << 10n | (y >> 11n & 31n) << 5n | y >> 3n & 31n), 2)));
def(/^vupk([hl])s([bhw])$/, (x) => { const w = W[x.q[2]], k = x.q[1] === 'h' ? 0 : 8 / w; return vd(x, pk(el(x.v(1), w).slice(k, k + 8 / w).map((y) => sx(y, w)), 2 * w)); });
def(/^vupk([hl])px$/, (x) => { const k = x.q[1] === 'h' ? 0 : 4; return vd(x, pk(el(x.v(1), 2).slice(k, k + 4).map((p) => (p >> 15n ? 0xffn : 0n) << 24n | (p >> 10n & 31n) << 16n | (p >> 5n & 31n) << 8n | p & 31n), 4)); });
// bits
def(/^vgbbd$/, (x) => vd(x, pk(el(x.v(1), 8).map((d) => { let r = 0n; for (let j = 0; j < 8; j++) for (let k = 0; k < 8; k++) if (d >> BigInt(8 * (7 - k) + 7 - j) & 1n) r |= 1n << BigInt(8 * (7 - j) + 7 - k); return r; }), 8)));
def(/^vbpermq$/, (x) => { const a = x.v(1); let r = 0n; el(x.v(2), 1).forEach((k, i) => { if (k < 128n && a >> 127n - k & 1n) r |= 1n << BigInt(15 - i); }); return vd(x, r << 64n); });
def(/^vbpermd$/, (x) => { const B = el(x.v(2), 1); return vd(x, pk(el(x.v(1), 8).map((d, i) => { let r = 0n; for (let j = 0; j < 8; j++) { const k = B[8 * i + j]; if (k < 64n && d >> 63n - k & 1n) r |= 1n << BigInt(7 - j); } return r; }), 8)); });
def(/^v(clz|ctz|popcnt)([bhwd])$/, (x) => { const w = W[x.q[2]], n = 8 * w; return vd(x, lanes(w, (p) => { if (x.q[1] === 'popcnt') { let c = 0n; for (let y = p; y; y &= y - 1n) c++; return c; } if (!p) return BigInt(n); if (x.q[1] === 'clz') return BigInt(n - p.toString(2).length); let c = 0n; for (let y = p; !(y & 1n); y >>= 1n) c++; return c; }, x.v(1))); });
// the destination is a general register (the grammar prints it as a vector register)
def(/^v(clz|ctz)lsbb$/, (x) => { const B = el(x.v(1), 1), l = x.q[1] === 'clz' ? B : B.reverse(); let n = 0; while (n < 16 && !(l[n] & 1n)) n++; return gd(x, BigInt(n)); });
def(/^vprtyb([wdq])$/, (x) => { const w = W[x.q[1]]; return vd(x, lanes(w, (p) => { let s = 0n; for (let j = 0; j < w; j++) s ^= p >> BigInt(8 * j) & 1n; return s; }, x.v(1))); });
def(/^vexts([bhw])2([wd])$/, (x) => { const f = W[x.q[1]]; return vd(x, lanes(W[x.q[2]], (p) => sx(p, f), x.v(1))); });
// element extraction and insertion (an index past the last element extracts the first, and inserts nothing)
def(/^vextract(u[bhw]|d)$/, (x) => { const w = x.q[1] === 'd' ? 8 : W[x.q[1][1]], u = Number(x.i(2)) & 15, at = u > 16 - w ? 0 : u; return vd(x, (x.v(1) >> BigInt(8 * (16 - at - w)) & MK(8 * w)) << 64n); });
def(/^vinsert([bhwd])$/, (x) => { const w = W[x.q[1]], u = Number(x.i(2)) & 15, D = x.v(0); if (u > 16 - w) return vd(x, D); const s = BigInt(8 * (16 - u - w)); return vd(x, D & ~(MK(8 * w) << s) | (x.v(1) >> 64n & MK(8 * w)) << s); });
def(/^vextu([bhw])([lr])x$/, (x) => { const w = W[x.q[1]], i = Number(x.r(1) & 15n), s = x.q[2] === 'l' ? 8 * (16 - i - w) : 8 * i, B = x.v(2); return gd(x, (s >= 0 ? B >> BigInt(s) : B << BigInt(-s)) & MK(8 * w)); });
// cryptography: AES rounds on the state in the order of the bytes of the register, SHA-2 sigma functions, carry-less products
def(/^vcipher$/, (x) => vd(x, fromBe(aes.mix(aes.sub(aes.shift(be16(x.v(1)))))) ^ x.v(2)));
def(/^vcipherlast$/, (x) => vd(x, fromBe(aes.sub(aes.shift(be16(x.v(1))))) ^ x.v(2)));
def(/^vncipher$/, (x) => vd(x, fromBe(aes.unmix(be16(fromBe(aes.unsub(aes.unshift(be16(x.v(1))))) ^ x.v(2))))));
def(/^vncipherlast$/, (x) => vd(x, fromBe(aes.unsub(aes.unshift(be16(x.v(1))))) ^ x.v(2)));
def(/^vsbox$/, (x) => vd(x, fromBe(aes.sub(be16(x.v(1))))));
def(/^vshasigma([wd])$/, (x) => {
  const w = W[x.q[1]], st = x.i(2) & 1n, six = Number(x.i(3) & 15n);
  return vd(x, lanes(w, (p, _r, _s, i) => { const b = six >> (w === 4 ? 3 - i : 3 - 2 * i) & 1; return (w === 4 ? (st ? (b ? sha.S1 : sha.S0) : b ? sha.s1 : sha.s0) : st ? (b ? sha.T1 : sha.T0) : b ? sha.t1 : sha.t0)(p); }, x.v(1)));
});
def(/^vpmsum([bhwd])$/, (x) => { const w = W[x.q[1]], A = el(x.v(1), w), B = el(x.v(2), w); return vd(x, pk(Array.from({ length: 8 / w }, (_, i) => clmul(A[2 * i], B[2 * i]) ^ clmul(A[2 * i + 1], B[2 * i + 1])), 2 * w)); });
// AltiVec floating point (single precision, non-Java mode); vmaddfp and vnmsubfp are written vD,vA,vC,vB
def(/^v(add|sub)fp$/, (x) => vd(x, lanes(4, nv2(x.q[1] === 'add' ? (p, r) => p + r : (p, r) => p - r), x.v(1), x.v(2))));
def(/^v(madd|nmsub)fp$/, (x) => vd(x, lanes(4, (a, c, b) => { const n = nanOf(4, a, b, c); if (n !== null) return n; const y = fma(num(nj(a), 4), num(nj(c), 4), (x.q[1] === 'madd' ? 1 : -1) * num(nj(b), 4), 4); return Number.isNaN(y) ? dnan(4) : nj(bits(x.q[1] === 'madd' ? y : -y, 4)); }, x.v(1), x.v(2), x.v(3))));
def(/^v(max|min)fp$/, (x) => vd(x, lanes(4, vmax(x.q[1] === 'max'), x.v(1), x.v(2))));
def(/^vrefp$/, (x) => vd(x, lanes(4, nv1((p) => 1 / p), x.v(1))));
def(/^vrsqrtefp$/, (x) => vd(x, lanes(4, nv1((p) => 1 / Math.fround(Math.sqrt(p))), x.v(1))));
def(/^vexptefp$/, (x) => vd(x, lanes(4, nv1((p) => 2 ** p), x.v(1))));
def(/^vlogefp$/, (x) => vd(x, lanes(4, nv1((p) => Math.log2(p)), x.v(1))));
def(/^vrfi([nzpm])$/, (x) => vd(x, lanes(4, nv1((p) => whole(p, { n: 0, z: 3, p: 2, m: 1 }[x.q[1]] ?? 0)), x.v(1))));
def(/^vcf([us])x$/, (x) => { const s = 2 ** Number(x.i(2) & 31n); return vd(x, lanes(4, (p) => bits(rounded(x.q[1] === 's' ? sx(p, 4) : p, 0, 4) / s, 4), x.v(1))); });
def(/^vct([us])xs$/, (x) => { const s = 2 ** Number(x.i(2) & 31n), u = x.q[1] === 'u'; return vd(x, lanes(4, (p) => { if (isN(p, 4)) return 0n; const t = BigInt(Math.trunc(Math.max(-(2 ** 64), Math.min(2 ** 64, num(nj(p), 4) * s)))); return u ? satU(t, 4) : satS(t, 4); }, x.v(1))); });
def(/^vcmp(eq|ge|gt)fp$/, (x) => { const B = el(x.v(2), 4), f = fcmp(x.q[1], 4); return cmpOut(x, el(x.v(1), 4).map((p, i) => f(nj(p), nj(B[i]))), 4); });
def(/^vcmpbfp$/, (x) => {
  const B = el(x.v(2), 4), r = el(x.v(1), 4).map((p, i) => { const a = nj(p), b = nj(B[i]); if (isN(a, 4) || isN(b, 4)) return 0xc0000000n; const s = num(a, 4), t = num(b, 4); return (s <= t ? 0n : 0x80000000n) | (s >= -t ? 0n : 0x40000000n); });
  const out = vd(x, pk(r, 4)); if (x.dot) out.push(['cr6', r.every((y) => !y) ? 2n : 0n]); return out;
});
// status and control register, data streams: VSCR reads non-Java mode, the rest has no effect here
def(/^mfvscr$/, (x) => vd(x, 0x10000n));
def(/^(?:mtvscr|dss|dssall|dstt?|dststt?)$/, () => []);

// VSX: logic and permutations
def(/^xxl(and|andc|or|orc|xor|nor|nand|eqv)$/, (x) => vd(x, LOGIC[x.q[1]](x.v(1), x.v(2))));
def(/^xxsel$/, (x) => vd(x, x.v(2) & x.v(3) | x.v(1) & ~x.v(3)));
def(/^xxpermdi$/, (x) => { const a = x.v(1), b = x.v(2), dm = Number(x.i(3)); return vd(x, dws(dm & 2 ? a : a >> 64n, dm & 1 ? b : b >> 64n)); });
def(/^xxsldwi$/, (x) => vd(x, ((x.v(1) << 128n | x.v(2)) << 32n * (x.i(3) & 3n)) >> 128n));
def(/^xxspltw$/, (x) => vd(x, pk(Array<bigint>(4).fill(el(x.v(1), 4)[Number(x.i(2)) & 3]), 4)));
def(/^xxspltib$/, (x) => vd(x, pk(Array<bigint>(16).fill(x.i(1)), 1)));
def(/^xxmrg([hl])w$/, (x) => { const k = x.q[1] === 'h' ? 0 : 2, A = el(x.v(1), 4), B = el(x.v(2), 4); return vd(x, pk([A[k], B[k], A[k + 1], B[k + 1]], 4)); });
// xxperm and xxpermr: the second source is the target, the control is XB
def(/^xxperm(r?)$/, (x) => { const S = [...el(x.v(1), 1), ...el(x.v(0), 1)]; return vd(x, pk(el(x.v(2), 1).map((k) => S[x.q[1] ? 31 - Number(k & 31n) : Number(k & 31n)]), 1)); });
def(/^xxbr([hwdq])$/, (x) => { const w = W[x.q[1]]; return vd(x, lanes(w, (p) => { let r = 0n; for (let j = 0; j < w; j++) r = r << 8n | p >> BigInt(8 * j) & 255n; return r; }, x.v(1))); });
def(/^xxextractuw$/, (x) => { const B = el(x.v(1), 1), u = Number(x.i(2)); let r = 0n; for (let j = 0; j < 4; j++) r = r << 8n | B[(u + j) % 16]; return vd(x, r << 64n); });
def(/^xxinsertw$/, (x) => { const D = el(x.v(0), 1), S = el(x.v(1), 1), u = Number(x.i(2)) & 15; for (let j = 0; j < 4 && u + j < 16; j++) D[u + j] = S[4 + j]; return vd(x, pk(D, 1)); });
// moves between general and vector-scalar registers (doubleword 1 kept by mtvsrd, mtvsrwa and mtvsrwz; RA = 0 is 0 for mtvsrdd)
def(/^mfvsr(d|ld|wz)$/, (x) => { const v = x.v(1); return gd(x, x.q[1] === 'd' ? v >> 64n : x.q[1] === 'ld' ? v & M64 : v >> 64n & M32); });
def(/^mtvsr(d|wa|wz)$/, (x) => { const r = x.r(1); return vd(x, dws(x.q[1] === 'd' ? r : x.q[1] === 'wa' ? sx(r & M32, 4) : r & M32, x.v(0))); });
def(/^mtvsrdd$/, (x) => vd(x, dws(x.o[1].n === 0 ? 0n : x.r(1), x.r(2))));
def(/^mtvsrws$/, (x) => vd(x, pk(Array<bigint>(4).fill(x.r(1) & M32), 4)));

// VSX floating point: scalar forms work on doubleword 0 and clear doubleword 1
const sc = (x: X, r: bigint): Out => vd(x, r << 64n);
const d0 = (v: bigint): bigint => v >> 64n;
const WD = (c: string): number => (c === 'd' ? 8 : 4);
def(/^x([sv])(add|sub|mul|div)([ds])p$/, (x) => (x.q[1] === 's' ? sc(x, fbin(x.q[2], 8, x.q[3] === 's')(d0(x.v(1)), d0(x.v(2)))) : vd(x, lanes(WD(x.q[3]), fbin(x.q[2], WD(x.q[3])), x.v(1), x.v(2)))));
def(/^x([sv])sqrt([ds])p$/, (x) => (x.q[1] === 's' ? sc(x, fsqrt(8, x.q[2] === 's')(d0(x.v(1)))) : vd(x, lanes(WD(x.q[2]), fsqrt(WD(x.q[2])), x.v(1)))));
// multiply-adds: type A (XT = XA × XB ± XT) and type M (XT = XA × XT ± XB)
def(/^x([sv])(n?)m(add|sub)([am])([ds])p$/, (x) => {
  const t = x.q[4] === 'a', s = x.q[1] === 's', w = s ? 8 : WD(x.q[5]), f = ffma(w, x.q[3] === 'sub', x.q[2] === 'n', s && x.q[5] === 's');
  const A = x.v(1), B = t ? x.v(2) : x.v(0), C = t ? x.v(0) : x.v(2);
  return s ? sc(x, f(d0(A), d0(B), d0(C))) : vd(x, lanes(w, f, A, B, C));
});
def(/^x([sv])(max|min)([ds])p$/, (x) => (x.q[1] === 's' ? sc(x, fmaxnum(8, x.q[2] === 'max')(d0(x.v(1)), d0(x.v(2)))) : vd(x, lanes(WD(x.q[3]), fmaxnum(WD(x.q[3]), x.q[2] === 'max'), x.v(1), x.v(2)))));
// C forms: a NaN gives XB, equal values XA (max) or XB (min); Java forms: a NaN operand is the result, +0 above −0
def(/^xs(max|min)cdp$/, (x) => { const a = d0(x.v(1)), b = d0(x.v(2)), s = num(a, 8), t = num(b, 8); return sc(x, x.q[1] === 'max' ? (t <= s ? a : b) : s < t ? a : b); });
def(/^xs(max|min)jdp$/, (x) => {
  const a = d0(x.v(1)), b = d0(x.v(2)), hi = x.q[1] === 'max'; if (isN(a, 8)) return sc(x, a); if (isN(b, 8)) return sc(x, b);
  const s = num(a, 8), t = num(b, 8); return sc(x, s === 0 && t === 0 ? (hi ? a & b : a | b) : hi ? (!(s < t) ? a : b) : s < t ? a : b);
});
def(/^xvcmp(eq|ge|gt|ne)([ds])p$/, (x) => { const w = WD(x.q[2]), f = fcmp(x.q[1], w), B = el(x.v(2), w); return cmpOut(x, el(x.v(1), w).map((p, i) => f(p, B[i])), w); });
def(/^xscmp(eq|ge|gt|ne)dp$/, (x) => sc(x, ones(fcmp(x.q[1], 8)(d0(x.v(1)), d0(x.v(2))), 8)));
def(/^xscmp[uo]dp$/, (x) => { const a = d0(x.v(1)), b = d0(x.v(2)); let c = 1; if (!isN(a, 8) && !isN(b, 8)) { const s = num(a, 8), t = num(b, 8); c = s < t ? 8 : s > t ? 4 : 2; } return [[`cr${x.crf(0)}`, BigInt(c)]]; });
def(/^xscmpexpdp$/, (x) => { const a = d0(x.v(1)), b = d0(x.v(2)), p = expo(a, 8), q = expo(b, 8); return [[`cr${x.crf(0)}`, BigInt(isN(a, 8) || isN(b, 8) ? 1 : p < q ? 8 : p > q ? 4 : 2)]]; });
// tests for software division and square root: CR = 8 | fg × 4 | fe × 2
const tdiv = (a: bigint, b: bigint, w: number): number => {
  const [emin, emax, nb] = w === 8 ? [-1022, 1023, 52] : [-126, 127, 23], inf = (v: bigint) => expo(v, w) === (1 << EB[w]) - 1 && !frac(v, w), zero = (v: bigint) => !(v & ~sgn(w));
  if (inf(a) || inf(b) || zero(b)) return 6;
  const ea = uexp(a, w), eb = uexp(b, w), fe = isN(a, w) || isN(b, w) || eb <= emin || eb >= emax - 2 || (!zero(a) && (ea - eb >= emax || ea - eb <= emin + 1 || ea <= emin + nb));
  return (fe ? 2 : 0) | (expo(b, w) === 0 ? 4 : 0);
};
const tsqrt = (b: bigint, w: number): number => {
  const [emin, nb] = w === 8 ? [-1022, 52] : [-126, 23], s = b & ~sgn(w);
  if (!s || (expo(b, w) === (1 << EB[w]) - 1 && !frac(b, w))) return 6;
  return (isN(b, w) || (b & sgn(w)) !== 0n || uexp(b, w) <= emin + nb ? 2 : 0) | (expo(b, w) === 0 ? 4 : 0);
};
def(/^x([sv])tdiv([ds])p$/, (x) => { const w = x.q[1] === 's' ? 8 : WD(x.q[2]), A = x.q[1] === 's' ? [d0(x.v(1))] : el(x.v(1), w), B = x.q[1] === 's' ? [d0(x.v(2))] : el(x.v(2), w); return [[`cr${x.crf(0)}`, BigInt(8 | A.reduce((r, p, i) => r | tdiv(p, B[i], w), 0))]]; });
def(/^x([sv])tsqrt([ds])p$/, (x) => { const w = x.q[1] === 's' ? 8 : WD(x.q[2]), B = x.q[1] === 's' ? [d0(x.v(1))] : el(x.v(1), w); return [[`cr${x.crf(0)}`, BigInt(8 | B.reduce((r, p) => r | tsqrt(p, w), 0))]]; });
// estimates, computed exactly (QEMU's choice): 1/x, and 1/√x as two rounded steps; the scalar single forms round a double result
def(/^x([sv])(re|rsqrte)([ds])p$/, (x) => {
  const s = x.q[1] === 's', w = s ? 8 : WD(x.q[3]), single = s && x.q[3] === 's', r = x.q[2] === 're';
  const f = (p: bigint): bigint => { const n = nanOf(w, p); if (n !== null) return single ? n & ~MK(29) : n; const y = num(p, w), t = r ? 1 / y : 1 / (w === 4 ? Math.fround(Math.sqrt(y)) : Math.sqrt(y)); return bits(single ? Math.fround(t) : t, w); };
  return s ? sc(x, f(d0(x.v(1)))) : vd(x, lanes(w, f, x.v(1)));
});
// roundings to an integral value: ties away from zero, current mode (c), toward zero, +∞, −∞
def(/^x([sv])r([ds])pi([czpm]?)$/, (x) => {
  const s = x.q[1] === 's', w = s ? 8 : WD(x.q[2]), mode = x.q[3] === 'c' ? RM[x.rn] : ({ '': 4, z: 3, p: 2, m: 1 } as Record<string, number>)[x.q[3]];
  const f = (p: bigint): bigint => nanOf(w, p) ?? bits(whole(num(p, w), mode), w);
  return s ? sc(x, f(d0(x.v(1)))) : vd(x, lanes(w, f, x.v(1)));
}, true);
def(/^xsrsp$/, (x) => { const v = d0(x.v(1)); return sc(x, isN(v, 8) ? (v | qbit(8)) & ~MK(29) : bits(narrow(num(v, 8), 4, RM[x.rn]), 8)); }, true);
// sign operations (no NaN processing)
def(/^x([sv])(abs|nabs|neg)([ds])p$/, (x) => { const w = x.q[1] === 's' ? 8 : WD(x.q[3]), b = sgn(w), f = (p: bigint) => (x.q[2] === 'abs' ? p & ~b : x.q[2] === 'nabs' ? p | b : p ^ b); return x.q[1] === 's' ? sc(x, f(d0(x.v(1)))) : vd(x, lanes(w, f, x.v(1))); });
def(/^x([sv])cpsgn([ds])p$/, (x) => { const w = x.q[1] === 's' ? 8 : WD(x.q[2]), b = sgn(w), f = (p: bigint, r: bigint) => p & b | r & ~b & MK(8 * w); return x.q[1] === 's' ? sc(x, f(d0(x.v(1)), d0(x.v(2)))) : vd(x, lanes(w, f, x.v(1), x.v(2))); });
// conversions; a single-precision result of a vector form from doublewords goes to words 0 and 2, copied into 1 and 3
def(/^xscvdpspn?$/, (x) => { const r = dpToSp(d0(x.v(1)), x.rn); return vd(x, pk([r, r, 0n, 0n], 4)); }, true);
def(/^xscvspdpn?$/, (x) => sc(x, spToDp(el(x.v(1), 4)[0])));
def(/^xscvdp([su])x([dw])s$/, (x) => { const r = toInt(d0(x.v(1)), 8, x.q[2] === 'd' ? 64 : 32, x.q[1] === 's'); return x.q[2] === 'd' ? sc(x, r) : vd(x, pk([r, r, 0n, 0n], 4)); });
def(/^xscv([su])xd([ds])p$/, (x) => { const v = d0(x.v(1)), i = x.q[1] === 's' ? sx(v, 8) : v; return sc(x, x.q[2] === 'd' ? fromInt(i, 8, x.rn) : bits(rounded(i, 0, 4, RM[x.rn]), 8)); }, true);
def(/^xscvhpdp$/, (x) => sc(x, hpTo(el(x.v(1), 2)[3], 8)));
def(/^xscvdphp$/, (x) => sc(x, toHp(d0(x.v(1)), 8, x.rn)), true);
def(/^xvcvdpsp$/, (x) => { const [a, b] = el(x.v(1), 8).map((d) => dpToSp(d, x.rn)); return vd(x, pk([a, a, b, b], 4)); }, true);
def(/^xvcvspdp$/, (x) => { const S = el(x.v(1), 4); return vd(x, pk([spToDp(S[0]), spToDp(S[2])], 8)); });
def(/^xvcvdp([su])x([dw])s$/, (x) => { const s = x.q[1] === 's'; if (x.q[2] === 'd') return vd(x, lanes(8, (p) => toInt(p, 8, 64, s), x.v(1))); const [a, b] = el(x.v(1), 8).map((d) => toInt(d, 8, 32, s)); return vd(x, pk([a, a, b, b], 4)); });
def(/^xvcvsp([su])x([dw])s$/, (x) => { const s = x.q[1] === 's'; if (x.q[2] === 'w') return vd(x, lanes(4, (p) => toInt(p, 4, 32, s), x.v(1))); const S = el(x.v(1), 4); return vd(x, pk([toInt(S[0], 4, 64, s), toInt(S[2], 4, 64, s)], 8)); });
def(/^xvcv([su])xw([ds])p$/, (x) => { const s = x.q[1] === 's', i = (p: bigint) => (s ? sx(p, 4) : p); if (x.q[2] === 's') return vd(x, lanes(4, (p) => fromInt(i(p), 4, x.rn), x.v(1))); const S = el(x.v(1), 4); return vd(x, pk([fromInt(i(S[0]), 8, x.rn), fromInt(i(S[2]), 8, x.rn)], 8)); }, true);
def(/^xvcv([su])xd([ds])p$/, (x) => { const s = x.q[1] === 's', i = (p: bigint) => (s ? sx(p, 8) : p); if (x.q[2] === 'd') return vd(x, lanes(8, (p) => fromInt(i(p), 8, x.rn), x.v(1))); const [a, b] = el(x.v(1), 8).map((d) => fromInt(i(d), 4, x.rn)); return vd(x, pk([a, a, b, b], 4)); }, true);
def(/^xvcvhpsp$/, (x) => { const H = el(x.v(1), 2); return vd(x, pk([1, 3, 5, 7].map((k) => hpTo(H[k], 4)), 4)); });
def(/^xvcvsphp$/, (x) => vd(x, pk(el(x.v(1), 4).map((s) => toHp(s, 4, x.rn)), 4)), true);
// data class, exponent and significand
def(/^xvtstdc([ds])p$/, (x) => { const w = WD(x.q[1]), m = Number(x.i(2)) & 127; return vd(x, lanes(w, (p) => ones((m & dclass(p, w)) !== 0, w), x.v(1))); });
def(/^xststdc([ds])p$/, (x) => {
  const v = d0(x.v(1)), m = Number(x.i(2)) & 127, s = (v & sgn(8)) !== 0n, e = expo(v, 8);
  let match = (m & dclass(v, 8)) !== 0, so = false;
  if (x.q[1] === 's') { match ||= e > 0 && e < 0x381 && (m & (s ? 1 : 2)) !== 0; const f = num(v, 8); so = Number.isFinite(f) && Math.fround(f) !== f; }
  return [[`cr${x.crf(0)}`, BigInt((s ? 8 : 0) | (match ? 2 : 0) | (so ? 1 : 0))]];
});
def(/^xsxexpdp$/, (x) => gd(x, BigInt(expo(d0(x.v(1)), 8))));
def(/^xsxsigdp$/, (x) => { const v = d0(x.v(1)), e = expo(v, 8); return gd(x, frac(v, 8) | (e !== 0 && e !== 2047 ? 1n << 52n : 0n)); });
def(/^xsiexpdp$/, (x) => sc(x, x.r(1) & 0x800fffffffffffffn | (x.r(2) & 0x7ffn) << 52n));
def(/^xvxexp([ds])p$/, (x) => { const w = WD(x.q[1]); return vd(x, lanes(w, (p) => BigInt(expo(p, w)), x.v(1))); });
def(/^xvxsig([ds])p$/, (x) => { const w = WD(x.q[1]); return vd(x, lanes(w, (p) => { const e = expo(p, w); return frac(p, w) | (e !== 0 && e !== (1 << EB[w]) - 1 ? 1n << BigInt(FR[w]) : 0n); }, x.v(1))); });
def(/^xviexp([ds])p$/, (x) => { const w = WD(x.q[1]), f = BigInt(FR[w]), em = MK(EB[w]); return vd(x, lanes(w, (p, r) => p & ~(em << f) | (r & em) << f, x.v(1), x.v(2))); });

// loads and stores: (RA|0) + RB, or d(RA|0); elements in the byte order of the program
const ld = (x: X, n: number, at = 0n): bigint => x.io!.load(x.ea() + at, n);
const st = (x: X, n: number, v: bigint, at = 0n): void => x.io!.store(x.ea() + at, n, v & MK(8 * n));
const mem = (f: Fn): Fn => (x) => (x.io ? f(x) : null);
def(/^lxv(?:x|)$/, mem((x) => vd(x, ld(x, 16))));
def(/^stxv(?:x|)$/, mem((x) => { st(x, 16, x.v(0)); return []; }));
def(/^lxv(d2|w4|h8|b16)x$/, mem((x) => { const w = 16 / Number(x.q[1].slice(1)); return vd(x, pk(Array.from({ length: 16 / w }, (_, i) => ld(x, w, BigInt(w * i))), w)); }));
def(/^stxv(d2|w4|h8|b16)x$/, mem((x) => { const w = 16 / Number(x.q[1].slice(1)); el(x.v(0), w).forEach((e, i) => st(x, w, e, BigInt(w * i))); return []; }));
def(/^lxvdsx$/, mem((x) => { const d = ld(x, 8); return vd(x, dws(d, d)); }));
def(/^lxvwsx$/, mem((x) => vd(x, pk(Array<bigint>(4).fill(ld(x, 4)), 4))));
// lengths from the most significant byte of RB, at most 16; lxvl and stxvl follow the byte order, lxvll and stxvll are left-justified
def(/^(lxv|stxv)l(l?)$/, mem((x) => {
  const n = Math.min(16, Number(x.r(2) >> 56n & 255n)), pos = (i: number) => 8 * (x.q[2] === 'l' || x.io!.be ? 15 - i : i);
  if (x.q[1] === 'lxv') { let v = 0n; for (let i = 0; i < n; i++) v |= ld(x, 1, BigInt(i)) << BigInt(pos(i)); return vd(x, v); }
  const v = x.v(0); for (let i = 0; i < n; i++) st(x, 1, v >> BigInt(pos(i)), BigInt(i)); return [];
}));
def(/^lxsdx$/, mem((x) => vd(x, dws(ld(x, 8), x.v(0)))));
def(/^lxsd$/, mem((x) => sc(x, ld(x, 8))));
def(/^lxsspx$/, mem((x) => vd(x, dws(spToDpRaw(ld(x, 4)), x.v(0)))));
def(/^lxssp$/, mem((x) => sc(x, spToDpRaw(ld(x, 4)))));
def(/^lxsi(wz|wa|bz|hz)x$/, mem((x) => { const n = x.q[1][0] === 'w' ? 4 : x.q[1][0] === 'h' ? 2 : 1, v = ld(x, n); return vd(x, dws(x.q[1] === 'wa' ? sx(v, 4) : v, x.v(0))); }));
def(/^stxsdx?$/, mem((x) => { st(x, 8, d0(x.v(0))); return []; }));
def(/^stxsspx?$/, mem((x) => { st(x, 4, dpToSpRaw(d0(x.v(0)))); return []; }));
def(/^stxsi([wbh])x$/, mem((x) => { st(x, W[x.q[1]], d0(x.v(0))); return []; }));
// AltiVec: whole aligned quadwords; one element at its place in the register (byte order of the program)
def(/^(lvx|lvxl|lvepx|lvepxl)$/, mem((x) => vd(x, x.io!.load(x.ea() & ~15n, 16))));
def(/^(stvx|stvxl|stvepx|stvepxl)$/, mem((x) => { x.io!.store(x.ea() & ~15n, 16, x.v(0)); return []; }));
def(/^lve([bhw])x$/, mem((x) => { const w = W[x.q[1]], a = x.ea() & ~BigInt(w - 1), k = Number(a & 15n); return vd(x, x.io!.load(a, w) << BigInt(8 * (x.io!.be ? 16 - k - w : k))); }));
def(/^stve([bhw])x$/, mem((x) => { const w = W[x.q[1]], a = x.ea() & ~BigInt(w - 1), k = Number(a & 15n); x.io!.store(a, w, x.v(0) >> BigInt(8 * (x.io!.be ? 16 - k - w : k)) & MK(8 * w)); return []; }));
def(/^lvs([lr])$/, (x) => { const s = Number(x.ea() & 15n), k = x.q[1] === 'l' ? s : 16 - s; return vd(x, pk(Array.from({ length: 16 }, (_, i) => BigInt(k + i)), 1)); });

// ---------------------------------------------------------------------------------------------- floating-point unit
// The classic floating-point instructions are computed here exactly, where the grammars round every multiply-add twice,
// convert to integers toward zero whatever FPSCR[RN] says, write friz as an integer and ignore the rounding mode: one
// rounding, in the mode of FPSCR[RN], to the precision of the instruction, with the FPSCR fields the Power ISA has them set:
// FPRF (of the single format for the single-precision instructions), FR, FI, the sticky exception bits with FX, and the
// summaries VX and FEX. Underflow is a result tiny before rounding and inexact. Results are those of disabled exceptions
// (the Linux default): an enabled exception neither suppresses nor scales a result here. fre, fres, frsqrte and frsqrtes
// compute 1/x and 1/√x (√x first, as QEMU) where a processor returns an estimate: their FR and FI are 0, XX unchanged.
/** FPSCR bits 32 to 63 as the grammars name them (one byte each), bit 32 first. */
const FPSCR = ['fp_fx', 'fp_fex', 'fp_vx', 'fp_ox', 'fp_ux', 'fp_zx', 'fp_xx', 'fp_vxsnan', 'fp_vxisi', 'fp_vxidi', 'fp_vxzdz', 'fp_vximz', 'fp_vxvc', 'fp_fr', 'fp_fi', 'fp_c', 'fp_cc0', 'fp_cc1', 'fp_cc2', 'fp_cc3', 'fp_reserve1', 'fp_vxsoft', 'fp_vxsqrt', 'fp_vxcvi', 'fp_ve', 'fp_oe', 'fp_ue', 'fp_ze', 'fp_xe', 'fp_ni', 'fp_rn0', 'fp_rn1'];
const FB: Record<string, number> = Object.fromEntries(FPSCR.map((n, i) => [n.slice(3), i]));
/** Invalid-operation bits (their OR is VX) and all exception bits (one an instruction sets from 0 to 1 sets FX). */
const VXB = ['vxsnan', 'vxisi', 'vxidi', 'vxzdz', 'vximz', 'vxvc', 'vxsoft', 'vxsqrt', 'vxcvi'].map((k) => FB[k]);
const EXB = new Set([FB.ox, FB.ux, FB.zx, FB.xx, ...VXB]);
/** VX and FEX from the other bits. */
const summary = (g: number[]): number[] => { g[FB.vx] = VXB.some((i) => g[i]) ? 1 : 0; g[FB.fex] = (g[FB.vx] & g[FB.ve]) | (g[FB.ox] & g[FB.oe]) | (g[FB.ux] & g[FB.ue]) | (g[FB.zx] & g[FB.ze]) | (g[FB.xx] & g[FB.xe]); return g; };
/** The FPSCR bits that changed, and CR1 (FX, FEX, VX, OX) for a record form. */
const fpscrOut = (x: X, g: number[]): Out => { const r: Out = []; g.forEach((b, i) => { if (b !== x.fp[i]) r.push([FPSCR[i], BigInt(b)]); }); if (x.dot) r.push(['cr1', BigInt(g[0] << 3 | g[1] << 2 | g[2] << 1 | g[3])]); return r; };
/** Result of an instruction: value (double format), exceptions raised, FR, FI, and whether FPRF follows the value. */
interface FpR { v: bigint; raise: string[]; fr: number; fi: number; fprf: boolean }
const fpr = (v: bigint, raise: string[] = [], fprf = true): FpR => ({ v, raise, fr: 0, fi: 0, fprf });
const D_NAN = 0x7ff8000000000000n, ONE = 0x3ff0000000000000n;
const isInf = (v: bigint): boolean => (v & MK(63)) === 0x7ffn << 52n;
const isZero = (v: bigint): boolean => (v & MK(63)) === 0n;
/** SNaN exception of the operands, and the first NaN of them quieted (in the precision of the result), or null. */
const nans = (w: number, ...l: bigint[]): [string[], FpR | null] => { const raise = l.some((v) => isS(v, 8)) ? ['vxsnan'] : [], n = nanOf(8, ...l); return [raise, n === null ? null : fpr(w === 4 ? n & ~MK(29) : n, raise)]; };
/** Precision, least exponent and bound (2^top) of the formats. */
const PRE: Record<number, [number, number, number]> = { 4: [24, -149, 128], 8: [53, -1074, 1024] };
/** m × 2^e (m ≠ 0) rounded once to the format of w bytes in a mode of rounded() (negated after the rounding: neg), as a
 *  double, with its flags: XX and FI when inexact, FR when the magnitude grew, OX, and UX (tiny before rounding, inexact). */
function rnd(m: bigint, e: number, w: number, mode: number, neg = false): FpR {
  const [p, least, top] = PRE[w], minus = m < 0n, a = minus ? -m : m, len = a.toString(2).length, lsb = Math.max(e + len - p, least), k = lsb - e;
  let q = k > 0 ? a >> BigInt(k) : a << BigInt(-k), xx = false, up = false;
  if (k > 0) {
    const rest = a - (q << BigInt(k)), half = 1n << BigInt(k - 1);
    xx = rest !== 0n;
    if (mode === 0 ? rest > half || (rest === half && (q & 1n) === 1n) : mode === 4 ? rest >= half : xx && (mode === 1 ? minus : mode === 2 ? !minus : false)) { q++; up = true; }
  }
  const raise: string[] = []; let x: number;
  if (q.toString(2).length + lsb > top) { const inf = mode === 0 || mode === 4 || (mode === 1 && minus) || (mode === 2 && !minus); x = inf ? Infinity : (2 ** p - 1) * 2 ** (top - p); raise.push('ox', 'xx'); xx = true; up = inf; }
  else { x = Number(q) * 2 ** lsb; if (xx) { raise.push('xx'); if (e + len - 1 < least + p - 1) raise.push('ux'); } }
  return { v: fromFloat((minus !== neg ? -1 : 1) * x, 8), raise, fr: up ? 1 : 0, fi: xx ? 1 : 0, fprf: true };
}
function fpAdd(a: bigint, b: bigint, sub: boolean, w: number, mode: number): FpR {
  const [raise, n] = nans(w, a, b); if (n) return n;
  const x = num(a, 8), y = sub ? -num(b, 8) : num(b, 8);
  if (!Number.isFinite(x) || !Number.isFinite(y)) return Number.isNaN(x + y) ? fpr(D_NAN, [...raise, 'vxisi']) : fpr(bits(x + y, 8));
  const [ma, ea] = mantissa(x), [mb, eb] = mantissa(y), lo = Math.min(ea, eb), m = (ma << BigInt(ea - lo)) + (mb << BigInt(eb - lo));
  return m ? rnd(m, lo, w, mode) : fpr(fromFloat(x === 0 && y === 0 && Object.is(x, y) ? x : mode === 1 ? -0 : 0, 8));
}
function fpMul(a: bigint, c: bigint, w: number, mode: number): FpR {
  const [raise, n] = nans(w, a, c); if (n) return n;
  if ((isInf(a) && isZero(c)) || (isZero(a) && isInf(c))) return fpr(D_NAN, [...raise, 'vximz']);
  const x = num(a, 8), y = num(c, 8);
  if (!Number.isFinite(x) || !Number.isFinite(y) || x === 0 || y === 0) return fpr(bits(x * y, 8));
  const [ma, ea] = mantissa(x), [mc, ec] = mantissa(y); return rnd(ma * mc, ea + ec, w, mode);
}
function fpDiv(a: bigint, b: bigint, w: number, mode: number): FpR {
  const [raise, n] = nans(w, a, b); if (n) return n;
  if (isInf(a) && isInf(b)) return fpr(D_NAN, [...raise, 'vxidi']);
  if (isZero(a) && isZero(b)) return fpr(D_NAN, [...raise, 'vxzdz']);
  const x = num(a, 8), y = num(b, 8);
  if (y === 0) return fpr(bits(x / y, 8), Number.isFinite(x) ? ['zx'] : []);
  if (!Number.isFinite(x) || !Number.isFinite(y) || x === 0) return fpr(bits(x / y, 8));
  const [ma, ea] = mantissa(x), [mb, eb] = mantissa(y), A = ma < 0n ? -ma : ma, B = mb < 0n ? -mb : mb, q = (A << 160n) / B, r = (A << 160n) % B;
  return rnd((q << 1n | (r ? 1n : 0n)) * ((ma < 0n) !== (mb < 0n) ? -1n : 1n), ea - eb - 161, w, mode);
}
function fpSqrt(b: bigint, w: number, mode: number): FpR {
  const [raise, n] = nans(w, b); if (n) return n;
  const y = num(b, 8);
  if (y < 0) return fpr(D_NAN, [...raise, 'vxsqrt']);
  if (y === 0 || y === Infinity) return fpr(b);
  let [A, E] = mantissa(y); if (E & 1) { A <<= 1n; E -= 1; } const M = A << 320n, s = isqrt(M);
  return rnd(s << 1n | (M - s * s ? 1n : 0n), E / 2 - 161, w, mode);
}
/** a × c + b (sub: a × c − b), negated after the rounding (neg); NaN order a, b, c; ∞ × 0 is invalid even with a NaN addend. */
function fpFma(a: bigint, c: bigint, b: bigint, sub: boolean, neg: boolean, w: number, mode: number): FpR {
  const imz = (isInf(a) && isZero(c)) || (isZero(a) && isInf(c)), [raise, n] = nans(w, a, b, c);
  if (imz) raise.push('vximz'); if (n) return { ...n, raise };
  if (imz) return fpr(D_NAN, raise);
  const x = num(a, 8), y = num(c, 8), z = sub ? -num(b, 8) : num(b, 8), pinf = !Number.isFinite(x) || !Number.isFinite(y), s = (v: number) => (neg ? -v : v);
  if (pinf || !Number.isFinite(z)) { const p = x * y; return pinf && !Number.isFinite(z) && p !== z ? fpr(D_NAN, [...raise, 'vxisi']) : fpr(bits(s(pinf ? p : z), 8)); }
  const [ma, ea] = mantissa(x), [mc, ec] = mantissa(y), [mb, eb] = mantissa(z);
  let m = ma * mc, e = ea + ec;
  if (mb) { if (m) { const lo = Math.min(e, eb); m = (m << BigInt(e - lo)) + (mb << BigInt(eb - lo)); e = lo; } else { m = mb; e = eb; } }
  if (m) return rnd(m, e, w, mode, neg);
  const pneg = (x < 0 || Object.is(x, -0)) !== (y < 0 || Object.is(y, -0)), same = (x === 0 || y === 0) && z === 0 && pneg === Object.is(z, -0);
  return fpr(fromFloat(s(same ? (pneg ? -0 : 0) : mode === 1 ? -0 : 0), 8));
}
const fpRsp = (b: bigint, mode: number): FpR => { const [, n] = nans(4, b); if (n) return n; const y = num(b, 8); if (!Number.isFinite(y) || y === 0) return fpr(b); const [m, e] = mantissa(y); return rnd(m, e, 4, mode); };
/** Conversion to an integer of n bits: NaN gives the value of QEMU (0x8000… signed, 0 unsigned), the rest saturates; a signed word is sign-extended. */
function fpCti(b: bigint, n: number, signed: boolean, mode: number): FpR {
  const lo = signed ? -(1n << BigInt(n - 1)) : 0n, hi = signed ? MK(n - 1) : MK(n), out = (t: bigint): bigint => (n === 32 && signed ? BigInt.asUintN(64, BigInt.asIntN(32, t)) : t & M64);
  if (isN(b, 8)) return { v: signed ? 1n << BigInt(n - 1) : 0n, raise: isS(b, 8) ? ['vxsnan', 'vxcvi'] : ['vxcvi'], fr: 0, fi: 0, fprf: false };
  const x = num(b, 8), r = whole(x, mode);
  if (!Number.isFinite(r) || BigInt(r) < lo || BigInt(r) > hi) return { v: out(x > 0 ? hi : lo), raise: ['vxcvi'], fr: 0, fi: 0, fprf: false };
  const xx = r !== x; return { v: out(BigInt(r)), raise: xx ? ['xx'] : [], fr: Math.abs(r) > Math.abs(x) ? 1 : 0, fi: xx ? 1 : 0, fprf: false };
}
const fpCfid = (b: bigint, signed: boolean, w: number, mode: number): FpR => { const i = signed ? BigInt.asIntN(64, b) : b & M64; return i ? rnd(i, 0, w, mode) : fpr(0n); };
const fpRi = (b: bigint, mode: number): FpR => { const [, n] = nans(8, b); if (n) return n; const x = num(b, 8); return fpr(Number.isFinite(x) ? fromFloat(whole(x, mode), 8) : b); };
/** An estimate computed: FR and FI 0, XX unchanged. */
const est = (r: FpR): FpR => ({ ...r, raise: r.raise.filter((k) => k !== 'xx'), fr: 0, fi: 0 });
/** FPRF of a value (C, FL, FG, FE, FU), denormal in the single format for the single-precision instructions. */
const fprfOf = (v: bigint, single: boolean): number => { const e = expo(v, 8), s = (v >> 63n & 1n) === 1n; if (e === 2047) return frac(v, 8) ? 0b10001 : s ? 0b01001 : 0b00101; if (isZero(v)) return s ? 0b10010 : 0b00010; return (e === 0 || (single && Math.abs(num(v, 8)) < 2 ** -126) ? 0b10000 : 0) | (s ? 0b01000 : 0b00100); };
const FS = (x: X, k: number): bigint => d0(x.v(k));
/** FRT and the FPSCR after a result. */
const fpRes = (x: X, r: FpR, single: boolean): Out => {
  const g = x.fp.slice(); for (const k of r.raise) { const i = FB[k]; if (!g[i]) { g[i] = 1; g[FB.fx] = 1; } }
  g[FB.fr] = r.fr; g[FB.fi] = r.fi;
  if (r.fprf) { const c = fprfOf(r.v, single); [FB.c, FB.cc0, FB.cc1, FB.cc2, FB.cc3].forEach((i, j) => { g[i] = c >> (4 - j) & 1; }); }
  return [[`f${x.o[0].n}`, r.v], ...fpscrOut(x, summary(g))];
};
const FPU = { fpscr: true };
def(/^f(add|sub|mul|div)(s?)$/, (x) => { const w = x.q[2] ? 4 : 8, a = FS(x, 1), b = FS(x, 2), op = x.q[1], mode = RM[x.rn]; return fpRes(x, op === 'mul' ? fpMul(a, b, w, mode) : op === 'div' ? fpDiv(a, b, w, mode) : fpAdd(a, b, op === 'sub', w, mode), w === 4); }, FPU);
def(/^f(n?)m(add|sub)(s?)$/, (x) => { const w = x.q[3] ? 4 : 8; return fpRes(x, fpFma(FS(x, 1), FS(x, 2), FS(x, 3), x.q[2] === 'sub', !!x.q[1], w, RM[x.rn]), w === 4); }, FPU);
def(/^fsqrt(s?)$/, (x) => { const w = x.q[1] ? 4 : 8; return fpRes(x, fpSqrt(FS(x, 1), w, RM[x.rn]), w === 4); }, FPU);
def(/^frsp$/, (x) => fpRes(x, fpRsp(FS(x, 1), RM[x.rn]), true), FPU);
def(/^fre(s?)$/, (x) => { const w = x.q[1] ? 4 : 8; return fpRes(x, est(fpDiv(ONE, FS(x, 1), w, RM[x.rn])), w === 4); }, FPU);
def(/^frsqrte(s?)$/, (x) => {
  const w = x.q[1] ? 4 : 8, b = FS(x, 1), mode = RM[x.rn], [, n] = nans(w, b); if (n) return fpRes(x, n, w === 4);
  const y = num(b, 8); return fpRes(x, y < 0 ? fpr(D_NAN, ['vxsqrt']) : y === 0 ? fpr(bits(1 / y, 8), ['zx']) : est(fpDiv(ONE, fpSqrt(b, 8, mode).v, w, mode)), w === 4);
}, FPU);
def(/^fcti([dw])(u?)(z?)$/, (x) => fpRes(x, fpCti(FS(x, 1), x.q[1] === 'd' ? 64 : 32, !x.q[2], x.q[3] ? 3 : RM[x.rn]), false), FPU);
def(/^fcfid(u?)(s?)$/, (x) => fpRes(x, fpCfid(FS(x, 1), !x.q[1], x.q[2] ? 4 : 8, RM[x.rn]), !!x.q[2]), FPU);
def(/^fri([nzpm])$/, (x) => fpRes(x, fpRi(FS(x, 1), ({ n: 4, z: 3, p: 2, m: 1 } as Record<string, number>)[x.q[1]]), false), FPU);
// compares: CR[BF] and FPCC; fcmpo also signals a NaN (VXVC, and for a signaling one only while VE is 0)
def(/^fcmp([uo])$/, (x) => {
  const a = FS(x, 1), b = FS(x, 2), un = isN(a, 8) || isN(b, 8), s = isS(a, 8) || isS(b, 8), p = num(a, 8), r = num(b, 8), c = un ? 1 : p < r ? 8 : p > r ? 4 : 2, g = x.fp.slice();
  const raise = (k: string) => { if (!g[FB[k]]) { g[FB[k]] = 1; g[FB.fx] = 1; } };
  if (s) raise('vxsnan'); if (x.q[1] === 'o' && un && (!s || !g[FB.ve])) raise('vxvc');
  [FB.cc0, FB.cc1, FB.cc2, FB.cc3].forEach((i, j) => { g[i] = c >> (3 - j) & 1; });
  return [[`cr${x.crf(0)}`, BigInt(c)], ...fpscrOut(x, summary(g))];
}, FPU);
def(/^ft(div|sqrt)$/, (x) => [[`cr${x.crf(0)}`, BigInt(8 | (x.q[1] === 'div' ? tdiv(FS(x, 1), FS(x, 2), 8) : tsqrt(FS(x, 1), 8)))]]);
// FPSCR moves: FX and OX as given, FEX and VX from the other bits; fields from the instruction word (the p-code of mtfsfi takes U and W one bit off)
def(/^mtfsf$/, (x) => {
  const w = x.word, flm = w !== undefined ? w >> 17 & 255 : Number(x.i(0)) & 255, L = w !== undefined ? w >> 25 & 1 : Number(x.i(2)) & 1, Wd = w !== undefined ? w >> 16 & 1 : Number(x.i(3)) & 1, b = FS(x, 1), g = x.fp.slice();
  for (let k = 0; k < 8; k++) if (L || (!Wd && flm >> (7 - k) & 1)) for (let j = 0; j < 4; j++) { const i = 4 * k + j; if (i !== FB.fex && i !== FB.vx) g[i] = Number(b >> BigInt(31 - i) & 1n); }
  return [...(L || (Wd && flm & 1) ? [['fp_drn', b >> 32n & 7n] as [string, bigint]] : []), ...fpscrOut(x, summary(g))];
}, FPU);
def(/^mtfsfi$/, (x) => {
  const w = x.word, bf = w !== undefined ? w >> 23 & 7 : Number(x.i(0)) & 7, u = w !== undefined ? w >> 12 & 15 : Number(x.i(1)) & 15, Wd = w !== undefined ? w >> 16 & 1 : Number(x.i(2)) & 1, g = x.fp.slice();
  if (Wd) return [...(bf === 7 ? [['fp_drn', BigInt(u & 7)] as [string, bigint]] : []), ...fpscrOut(x, summary(g))];
  for (let j = 0; j < 4; j++) { const i = 4 * bf + j; if (i !== FB.fex && i !== FB.vx) g[i] = u >> (3 - j) & 1; }
  return fpscrOut(x, summary(g));
}, FPU);
def(/^mtfsb([01])$/, (x) => {
  const bt = x.word !== undefined ? x.word >> 21 & 31 : x.o[0]?.n ?? -1; if (bt < 0) return null;
  const g = x.fp.slice(), v = Number(x.q[1]); if (bt !== FB.fex && bt !== FB.vx) { if (v && !g[bt] && EXB.has(bt)) g[FB.fx] = 1; g[bt] = v; }
  return fpscrOut(x, summary(g));
}, FPU);
def(/^mcrfs$/, (x) => {
  const bf = x.crf(0), fa = x.crf(1), g = x.fp.slice(), c = [0, 1, 2, 3].reduce((r, j) => r << 1 | g[4 * fa + j], 0);
  for (let j = 0; j < 4; j++) { const i = 4 * fa + j; if (i === FB.fx || EXB.has(i)) g[i] = 0; }
  return [[`cr${bf}`, BigInt(c)], ...fpscrOut(x, summary(g))];
}, FPU);
// single-precision loads and stores as the architecture moves them: lfs keeps a signaling NaN, stfs truncates (no rounding)
const upd = (x: X): [string, bigint] => [`r${x.o.find((p) => p.k === 'm')?.n ?? x.o[1].n}`, x.ea()];
def(/^lfs(u?)(x?)$/, mem((x) => { const r: Out = [[`f${x.o[0].n}`, spToDpRaw(ld(x, 4))]]; if (x.q[1]) r.push(upd(x)); return r; }));
def(/^stfs(u?)(x?)$/, mem((x) => { st(x, 4, dpToSpRaw(FS(x, 0))); return x.q[1] ? [upd(x)] : []; }));
// load and store floating double pair: the quadword in the byte order of the program, FRTp even the most significant
def(/^(lfdp|stfdp)(x?)$/, mem((x) => {
  const a = x.ea(), t = x.o[0].n;
  if (x.q[1] === 'lfdp') { const v = x.io!.load(a, 16); return [[`f${t}`, v >> 64n], [`f${t + 1}`, v & M64]]; }
  x.io!.store(a, 16, FS(x, 0) << 64n | d0(x.pair())); return [];
}), { pair: true });

// ---------------------------------------------------------------------------------------------- integer instructions the grammars only name
const SZ: Record<string, number> = { b: 1, h: 2, w: 4, d: 8, q: 16 };
const bswap = (v: bigint, n: number): bigint => { let r = 0n; for (let i = 0; i < n; i++, v >>= 8n) r = r << 8n | v & 255n; return r; };
def(/^ldbrx$/, mem((x) => gd(x, bswap(ld(x, 8), 8))));
def(/^stdbrx$/, mem((x) => { st(x, 8, bswap(x.r(0), 8)); return []; }));
def(/^cnttz([wd])$/, (x) => { const n = x.q[1] === 'w' ? 32 : 64, v = x.r(1) & MK(n); let c = 0; while (c < n && !(v >> BigInt(c) & 1n)) c++; const r = gd(x, BigInt(c)); if (x.dot) r.push(['cr0', BigInt(c ? 4 : 2) | x.so]); return r; }, { so: true });
def(/^bpermd$/, (x) => { const s = x.r(1), b = x.r(2); let r = 0n; for (let i = 0; i < 8; i++) { const k = Number(s >> BigInt(56 - 8 * i) & 255n); r = r << 1n | (k < 64 ? b >> BigInt(63 - k) & 1n : 0n); } return gd(x, r); });
// load and reserve, store conditional: one processor, the store always succeeds (CR0 = EQ and SO); RTp/RSp of the quadword forms
def(/^l([bhwdq])arx$/, mem((x) => { const n = SZ[x.q[1]], v = ld(x, n); return n === 16 ? [[`r${x.o[0].n}`, v >> 64n], [`r${x.o[0].n + 1}`, v & M64]] : gd(x, v); }));
def(/^st([bhwdq])cx$/, mem((x) => { const n = SZ[x.q[1]]; st(x, n, n === 16 ? (x.r(0) & M64) << 64n | x.pair() & M64 : x.r(0)); return [['cr0', 2n | x.so]]; }), { so: true, pair: true });
// data cache block zero: 128 bytes on a 64-bit processor and for dcbzl, 32 on a 32-bit one
def(/^dcbz(l?)(?:ep)?$/, mem((x) => { const n = x.q[1] || x.wide ? 128n : 32n, a = (x.ra0(0) + x.r(1)) & ~(n - 1n); for (let i = 0n; i < n; i += 8n) x.io!.store(a + i, 8, 0n); return []; }));
// string loads and stores of XER[57:63] bytes, four per register from RT (wrapping after r31), left-justified in its low word
def(/^lswx$/, mem((x) => { const n = x.cnt & 127, t = x.o[0].n, regs = new Map<number, bigint>(); for (let i = 0; i < n; i++) { const r = (t + (i >> 2)) & 31; regs.set(r, (regs.get(r) ?? 0n) | ld(x, 1, BigInt(i)) << BigInt(24 - 8 * (i & 3))); } return [...regs].map(([r, v]): [string, bigint] => [`r${r}`, v]); }), { xer: true });
def(/^stswx$/, mem((x) => { const n = x.cnt & 127, t = x.o[0].n; for (let i = 0; i < n; i++) st(x, 1, x.gpr((t + (i >> 2)) & 31) >> BigInt(24 - 8 * (i & 3)), BigInt(i)); return []; }), { xer: true, gprs: true });
// stores by external process ID: the same address space here
def(/^st([bhwd])epx$/, mem((x) => { st(x, SZ[x.q[1]], x.r(0)); return []; }));
/** Densely packed decimal: a declet as three BCD digits, and back (IEEE 754-2008). */
const dpd2bcd = (d: number): number => {
  const pqr = d >> 7 & 7, stu = d >> 4 & 7, r = d >> 7 & 1, u = d >> 4 & 1, y = d & 1, pq = d >> 8 & 3, st2 = d >> 5 & 3;
  if (!(d & 8)) return pqr << 8 | stu << 4 | (d & 7);
  switch (d >> 1 & 3) { case 0: return pqr << 8 | stu << 4 | 8 | y; case 1: return pqr << 8 | (8 | u) << 4 | st2 << 1 | y; case 2: return (8 | r) << 8 | stu << 4 | pq << 1 | y; }
  switch (st2) { case 0: return (8 | r) << 8 | (8 | u) << 4 | pq << 1 | y; case 1: return (8 | r) << 8 | (pq << 1 | u) << 4 | 8 | y; case 2: return pqr << 8 | (8 | u) << 4 | 8 | y; default: return (8 | r) << 8 | (8 | u) << 4 | 8 | y; }
};
const bcd2dpd = (v: number): number => {
  const a = v >> 11 & 1, e = v >> 7 & 1, i = v >> 3 & 1, bcd = v >> 8 & 7, fgh = v >> 4 & 7, jkm = v & 7, d = v >> 8 & 1, h = v >> 4 & 1, m = v & 1, fg = fgh >> 1, jk = jkm >> 1;
  switch (a << 2 | e << 1 | i) {
    case 0: return bcd << 7 | fgh << 4 | jkm; case 1: return bcd << 7 | fgh << 4 | 8 | m; case 2: return bcd << 7 | jk << 5 | h << 4 | 10 | m; case 3: return bcd << 7 | 2 << 5 | h << 4 | 14 | m;
    case 4: return jk << 8 | d << 7 | fgh << 4 | 12 | m; case 5: return fg << 8 | d << 7 | 1 << 5 | h << 4 | 14 | m; case 6: return jk << 8 | d << 7 | h << 4 | 14 | m; default: return d << 7 | 3 << 5 | h << 4 | 14 | m;
  }
};
def(/^cdtbcd$/, (x) => { const s = x.r(1); return gd(x, [32n, 0n].reduce((r, k) => r | BigInt(dpd2bcd(Number(s >> (k + 10n) & 1023n)) << 12 | dpd2bcd(Number(s >> k & 1023n))) << k, 0n)); });
// cbcdtd: its special operation writes nothing; the fields come from the word (else from the text: RA, RS)
def(/^cbcdtd$/, (x) => {
  const ra = x.word !== undefined ? x.word >> 16 & 31 : x.o[0].n, rs = x.word !== undefined ? x.word >> 21 & 31 : x.o[1].n, s = x.gpr(rs);
  return [[`r${ra}`, [32n, 0n].reduce((r, k) => r | BigInt(bcd2dpd(Number(s >> (k + 12n) & 0xfffn)) << 10 | bcd2dpd(Number(s >> k & 0xfffn))) << k, 0n)]];
});
def(/^addg6s$/, (x) => { const a = x.r(1), b = x.r(2); let r = 0n; for (let i = 0n; i < 16n; i++) { const t = 4n * (i + 1n), m = (1n << t) - 1n; if (!(((a & m) + (b & m)) >> t & 1n)) r |= 6n << 4n * i; } return gd(x, r); });

/** Special operations of the instructions computed here (their text names the operation). */
export const PPC_OPS = /^(?:vector|vsx\d+_|altv\d+_|loadVector|storeVector|moveFromVector|moveToVector|dataStream|x[svx]\w*Op$|lvepxl?Op$|stvepxl?Op$|lxvdsxOp$|stxsdxOp$|l(?:fdpx?|swx)Op$|st(?:fdpx?|swx)Op$|LoadDoublewordByteReverseIndexed$|StoreDoublewordByteReverseIndexed1?$|countTrailingZeros$|BitPermuteDoubleword$|MoveToFPSCRField(?:s|Immediate)1?$|dataCacheBlockClearToZero$|DataCacheBlockSetToZero(?:ByExternalPID)?$|Store(?:Byte|Halfword|Word)ByExternalProcessIDIndexed$|AddAndGenerateSixes$|ConvertDecletsToBinaryCodedDecimal$|cbcdtdOp$)/;
/** None of the floating-point instructions without a special operation is kept: those the grammar writes inexactly are whole ones. */
export const PPC_INLINE = /(?!)/;
/**
 * Instructions the published grammar writes in p-code inexactly, computed here before their p-code runs: lxsdx and lxsd (doubleword
 * 1 written for registers 32 to 63, or doubleword 0 kept), stxvw4x (the words in reverse order in little-endian), xsadddp
 * (doubleword 1 added for registers 32 to 63), xscvdpspn (doubleword 1 converted into word 3), vextractub, vextractuh,
 * vextractuw (shifted by twice the bytes) and vextractd (the element in doubleword 1), vmsumudm (words 2 and 3 multiplied);
 * the floating-point unit (rounded twice, toward zero, or without FPSCR[RN]; friz as an integer; the FPSCR fields), lfs and
 * stfs (rounded and quieted), mtfsf, mtfsfi (FEX and VX copied, the U field of mtfsfi taken one bit off), mtfsb0, mtfsb1,
 * mcrfs (FX, VX and FEX); lbarx and lharx (RA overwritten, a doubleword loaded), lwarx and the store-conditional forms
 * (the reservation and CR0). engines/sleigh/fixppc.ts corrects the p-code of some of them for the decompilers (lbarx,
 * lharx, the reservation of lwarx, stxvw4x, vextract*, vmsumudm, fctid and fctiw rounded to nearest); they stay computed
 * here, with the rounding mode and the FPSCR fields that p-code does not have.
 */
export const PPC_WHOLE = /^(?:lxsdx?|stxvw4x|xsadddp|xscvdpspn|vextract(?:u[bhw]|d)|vmsumudm|f(?:add|sub|mul|div|sqrt|n?m(?:add|sub)|re|rsqrte)s?\.?|frsp\.?|fcti[dw]u?z?\.?|fcfidu?s?\.?|fri[nzpm]\.?|fcmp[uo]|ft(?:div|sqrt)|mtfsfi?\.?|mtfsb[01]\.?|mcrfs|lfsu?x?|stfsu?x?|l[bhwdq]arx|st[bhwdq]cx\.)$/;

/** How to compute a PowerPC instruction from its text (word: the instruction as the processor reads it; psize: 8 on a
 *  64-bit processor), or null when it is not one of those written here. */
export function ppcPlan(mnemonic: string, body: string, word?: number, psize = 8): Plan | null {
  const raw = mnemonic.trim().toLowerCase(), dot = raw.endsWith('.'), m = dot ? raw.slice(0, -1) : raw;
  let e: (typeof OPS)[number] | undefined, q: RegExpMatchArray | null = null;
  for (const d of OPS) if ((q = m.match(d.re))) { e = d; break; }
  if (!e || !q) return null;
  const parsed = body.trim() ? body.split(',').map(operand) : []; if (parsed.some((p) => !p)) return null;
  const o = parsed as Opd[];
  // the grammar prints the vector register of lvepx, lvepxl, stvepx, stvepxl as a general one, and the general destination of vclzlsbb, vctzlsbb as a vector one
  if (/^(?:lvepxl?|stvepxl?)$/.test(m) && o[0]?.k === 'r') o[0] = { k: 'v', n: 32 + o[0].n, imm: 0n };
  if (/^v(?:clz|ctz)lsbb$/.test(m) && o[0]?.k === 'v') o[0] = { k: 'r', n: o[0].n - 32, imm: 0n };
  const reads = new Set<string>(), need = e.n;
  for (const p of o) if (p.k === 'v') reads.add(`vs${p.n}`); else if (p.k === 'r' || (p.k === 'm' && p.n >= 0)) reads.add(`r${p.n}`);
  if (need.rn || need.fpscr) { reads.add('fp_rn0'); reads.add('fp_rn1'); }
  if (need.fpscr) for (const n of FPSCR) reads.add(n);
  if (need.so) reads.add('xer_so');
  if (need.xer) reads.add('xer_count');
  if (need.pair && o[0]) reads.add(`${o[0].k === 'v' ? 'vs' : 'r'}${o[0].n + 1}`);
  if (need.gprs) for (let k = 0; k < 32; k++) reads.add(`r${k}`);
  const f = e.f, match = q;
  return {
    reads: [...reads],
    run(vals, io) {
      const val = (k: number): bigint => { const p = o[k]; return p?.k === 'v' ? vals.get(`vs${p.n}`) ?? 0n : p?.k === 'r' ? vals.get(`r${p.n}`) ?? 0n : p?.k === 'i' ? p.imm : 0n; };
      // effective address: (RA|0) + RB for the indexed forms, d(RA|0) for the others
      const base = (p?: Opd): bigint => (p && (p.k === 'r' || p.k === 'm') && p.n > 0 ? vals.get(`r${p.n}`) ?? 0n : 0n);
      const ea = (): bigint => { const p = o.find((y) => y.k === 'm'); if (p) return base(p) + p.imm; return base(o[1]) + (o[2]?.k === 'r' ? vals.get(`r${o[2].n}`) ?? 0n : 0n); };
      const x: X = {
        m, dot, o, q: match, v: val, r: val, i: (k) => o[k]?.imm ?? 0n, crf: (k) => (o[k]?.k === 'c' ? o[k].n : Number(o[k]?.imm ?? 0n) & 7), ea, io,
        rn: Number((vals.get('fp_rn0') ?? 0n) & 1n) * 2 + Number((vals.get('fp_rn1') ?? 0n) & 1n), fp: FPSCR.map((n) => Number((vals.get(n) ?? 0n) & 1n)),
        so: (vals.get('xer_so') ?? 0n) & 1n, cnt: Number(vals.get('xer_count') ?? 0n), word, wide: psize >= 8,
        ra0: (k) => base(o[k]), pair: () => vals.get(`${o[0]?.k === 'v' ? 'vs' : 'r'}${(o[0]?.n ?? 0) + 1}`) ?? 0n, gpr: (n) => vals.get(`r${n}`) ?? 0n,
      };
      return f(x);
    },
  };
}
