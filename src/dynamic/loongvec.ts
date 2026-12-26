// Vector operations of the LoongArch (LSX and LASX), found from the name of the instruction. The grammar passes the previous
// value of the destination first, then the operands in their order.
import { type B, CASTAGNOLI, F, J, S, U, abs, big, blocks, bytes, count, crc, exponent, fit, fromFloat, mantissa, ones, part, rotl, rounded, satS, satU, toFloat, whole, zeros } from './simd.ts';
import type { Arg } from './x86vec.ts';
import type { Fpu } from './fpu.ts';
import { FMT, isNan, RDN, RNE, RTZ, RUP } from './softfp.ts';
import { OP } from '../engines/sleigh/sla.ts';

const W: Record<string, number> = { b: 1, h: 2, w: 4, d: 8, q: 16, s: 4, l: 8 }, size = (t: string) => W[t[0]], E = (t: string) => (t.endsWith('u') ? U : S);
/** A vector operation: its operands, the bytes of its result, the floating-point unit (rounding mode, NaN). */
export type Op = (a: Arg[], n: number, fpu: Fpu) => B;
/** Operation on 128 bits: previous destination, first and second operand, value written in the instruction, third operand. */
type Lane = (d: B, j: B, k: B, i: number, a: B, fpu: Fpu) => B;
/** On 256 bits, nearly every operation is the 128-bit one done on each half. */
const lane = (f: Lane): Op => (A, n, u) => { const v = (k: number) => A[k]?.b ?? new Uint8Array(16), i = A.findLast((x) => x.imm !== undefined)?.imm ?? 0, scalar = (b: B, at: number) => (b.length < 16 ? fit(b, 16) : part(b, at)); return blocks(n, 16, (at) => f(part(v(0), at), scalar(v(1), at), scalar(v(2), at), i, scalar(v(3), at), u)); };
const whole2 = (f: (d: B, j: B, i: number, n: number, k: B) => B): Op => (A, n) => f(A[0].b, A[1].b, A.findLast((x) => x.imm !== undefined)?.imm ?? 0, n, A[2]?.b ?? A[1].b);
/** Element by element; the second operand is a register, or the value in the instruction. */
const each = (t: string, imm: boolean, f: (x: bigint, y: bigint, d: bigint) => bigint): Op => { const w = size(t), e = E(t); return lane((d, j, k, i) => { const y = imm ? [] : e(k, w), o = e(d, w); return J(e(j, w).map((x, n) => f(x, imm ? BigInt(i) : y[n], o[n])), w); }); };
const map = (t: string, f: (x: bigint) => bigint): Op => { const w = size(t), e = E(t); return lane((_d, j) => J(e(j, w).map(f), w)); };
/** Elements of even or odd rank, made twice as wide. */
const pick = (b: B, t: string, odd: number) => E(t)(b, size(t)).filter((_, i) => (i & 1) === odd);
const mask = (t: boolean) => (t ? -1n : 0n);
/** Shift to the right of an element, rounded or not. */
const down = (x: bigint, c: bigint, round: boolean): bigint => (round && c ? (x >> c) + (x >> c - 1n & 1n) : x >> c);
const fl = (t: string, f: (x: bigint, y: bigint, z: bigint, u: Fpu, w: number) => bigint): Op => { const w = W[t]; return lane((_d, j, k, _i, a, u) => { const y = U(k, w), z = U(a, w); return J(U(j, w).map((x, n) => f(x, y[n], z[n], u, w)), w); }); };
/** Number to integer: the closest limit when it does not fit, zero when it is not a number. */
const toInt = (x: number, t: string, mode: number): bigint => { const w = size(t), v = whole(x, mode); if (Number.isNaN(v)) return 0n; const b = Number.isFinite(v) ? BigInt(v) : v > 0 ? 1n << 200n : -(1n << 200n); return t.endsWith('u') ? satU(b, w) : satS(b, w); };
const MODE: Record<string, number> = { rne: RNE, rm: RDN, rp: RUP, rz: RTZ };
/** Bits of a number to an integer: the closest end when it does not fit, zero for a NaN. */
const integer = (x: bigint, from: number, t: string, mode: number, u: Fpu): bigint => (isNan(x, FMT[from]) ? 0n : u.sf.toInt(x, FMT[from], size(t) * 8, !t.endsWith('u'), mode));
const arith = (op: number) => (x: bigint, y: bigint, _z: bigint, u: Fpu, w: number): bigint => u.run(op, x, y, w, w)!;
const over = (x: bigint, u: Fpu, w: number): bigint => u.run(OP.FLOAT_DIV, fromFloat(1, w), x, w, w)!;
/** Exponent of a number, as a number; the processor gives a NaN for a negative one, as for a logarithm. */
const logb = (x: bigint, u: Fpu, w: number): bigint => { const v = toFloat(x, w); return Number.isNaN(v) || v < 0 ? u.nan(FMT[w], FMT[w], x) : fromFloat(Number.isFinite(v) ? exponent(v) : Infinity, w); };
/** Comparison of numbers: c and s only differ by the exceptions. */
function truth(c: string, x: number, y: number): boolean {
  const un = Number.isNaN(x) || Number.isNaN(y); if (c === 'af') return false; if (c === 'un') return un; if (c === 'or') return !un; if (c === 'ne') return !un && x !== y; if (c === 'une') return un || x !== y;
  const k = c.replace('u', ''), t = k === 'eq' ? x === y : k === 'lt' ? x < y : x <= y; return c[0] === 'u' ? un || t : t;
}
function pattern(i: number): bigint[] {
  const v = BigInt(i & 255), s = BigInt.asIntN(10, BigInt(i & 1023)), k = i >> 8 & 31, rep = (x: bigint, w: number) => J(Array<bigint>(16 / w).fill(x), w);
  const f = (v >> 7n) << 31n | (1n - (v >> 6n & 1n)) << 30n | (v >> 6n & 1n) * 31n << 25n | (v & 63n) << 19n;
  if (k < 16) return U([rep(v, 1), rep(s, 2), rep(s, 4), rep(s, 8)][k >> 2], 8);
  const l: Record<number, () => B> = { 16: () => rep(v, 4), 17: () => rep(v << 8n, 4), 18: () => rep(v << 16n, 4), 19: () => rep(v << 24n, 4), 20: () => rep(v, 2), 21: () => rep(v << 8n, 2), 22: () => rep(v << 8n | 255n, 4), 23: () => rep(v << 16n | 65535n, 4), 24: () => rep(v, 1), 25: () => rep(big(Uint8Array.from({ length: 8 }, (_, b) => (i >> b & 1 ? 255 : 0))), 8), 26: () => rep(f, 4), 27: () => rep(f, 8), 28: () => rep((v >> 7n) << 63n | (1n - (v >> 6n & 1n)) << 62n | (v >> 6n & 1n) * 255n << 54n | (v & 63n) << 48n, 8) };
  return U((l[k] ?? (() => new Uint8Array(16)))(), 8);
}
const LOGIC: Record<string, (x: number, y: number) => number> = { and: (x, y) => x & y, or: (x, y) => x | y, xor: (x, y) => x ^ y, nor: (x, y) => ~(x | y), andn: (x, y) => ~x & y, orn: (x, y) => x | ~y };
const FL: Record<string, number> = { add: OP.FLOAT_ADD, sub: OP.FLOAT_SUB, mul: OP.FLOAT_MULT, div: OP.FLOAT_DIV };

const known = new Map<string, Op | null>();
export function loongVector(name: string): Op | null { let f = known.get(name); if (f === undefined) known.set(name, f = find(name)); return f; }
function find(name: string): Op | null {
  let m = name.match(/^crc_(ieee802|castagnoli)/); if (m) { const p = m[1] === 'ieee802' ? undefined : CASTAGNOLI; return (A, n) => bytes(BigInt.asUintN(n * 8, BigInt.asIntN(32, crc(big(A[0].b), A[1].b, p))), n); }
  m = name.match(/^(x?)v([a-z0-9]+)((?:\.[a-z]+)*)$/); if (!m) return null; const wide = m[1] === 'x', q = m[2], t = m[3].split('.').slice(1), [a = '', b = '', c = ''] = t;
  if (wide && /^(insgr2vr|insve0|pickve|pickve2gr|replve0|perm|permi)$/.test(q) && !(q === 'permi' && a === 'w')) {
    const w = size(a);
    switch (q) {
      case 'insgr2vr': case 'insve0': return whole2((d, j, i, n) => { const l = U(fit(d, n), w); l[i & l.length - 1] = big(j.subarray(0, w)); return J(l, w); });
      case 'pickve': return whole2((_d, j, i, n) => J([U(j, w)[i & 32 / w - 1]], w, n)); case 'pickve2gr': return whole2((_d, j, i, n) => bytes(BigInt.asUintN(64, E(a)(j, w)[i & 32 / w - 1]), n));
      case 'replve0': return whole2((_d, j, _i, n) => J(Array<bigint>(n / w).fill(U(j, w)[0]), w)); case 'perm': return whole2((_d, j, _i, n, k) => { const l = U(j, 4); return J(U(fit(k, n), 4).map((x) => l[Number(x & 7n)]), 4); });
      default: return a === 'd' ? whole2((_d, j, i) => { const l = U(j, 8); return J([0, 2, 4, 6].map((s) => l[i >> s & 3]), 8); }) : whole2((d, j, i) => { const l = [...U(j, 16), ...U(d, 16)]; return J([l[i & 3], l[i >> 4 & 3]], 16); });
    }
  }
  if (q === 'ext2xv') return whole2((_d, j, _i, n) => J(E(b)(j, size(b)).slice(0, n / size(a)), size(a), n));
  if (/^set/.test(q)) return (A, n) => { const v = A.at(-1)!.b, l = q.startsWith('seta') ? U(v, W[a]) : []; return bytes(q === 'seteqz' ? (v.every((x) => !x) ? 1n : 0n) : q === 'setnez' ? (v.some((x) => x) ? 1n : 0n) : q === 'setanyeqz' ? (l.some((x) => !x) ? 1n : 0n) : l.every((x) => x) ? 1n : 0n, n); };
  if (q === 'pickve2gr') { const w = size(a); return (A, n) => bytes(BigInt.asUintN(64, E(a)(A[1].b, w)[A[2].imm! & 16 / w - 1]), n); }
  return element(q, a, b, c);
}
function element(q: string, a: string, b: string, c: string): Op | null {
  // (vfcmp.caf.s holds a condition where the others hold a size: its own case finds the width)
  const imm = q.endsWith('i') && !/^(f\w*|ldi|shuf4i|permi|replvei|repl128vei)$/.test(q), k = imm ? q.slice(0, -1) : q, w = W[a[0]] ?? 1, bits = BigInt(w * 8), u = a.endsWith('u'); let m: RegExpMatchArray | null;
  if (a === 'v' && LOGIC[q]) return lane((_d, j, y) => j.map((x, n) => LOGIC[q](x, y[n]))); if (imm && a === 'b' && LOGIC[k]) return lane((_d, j, _y, i) => j.map((x) => LOGIC[k](x, i)));
  if (a && !b) switch (k) {
    case 'add': return each(a, imm, (x, y) => x + y); case 'sub': return each(a, imm, (x, y) => x - y); case 'neg': return map(a, (x) => -x); case 'mul': return each(a, false, (x, y) => x * y); case 'muh': return each(a, false, (x, y) => x * y >> bits);
    case 'sadd': return each(a, false, (x, y) => (u ? satU : satS)(x + y, w)); case 'ssub': return each(a, false, (x, y) => (u ? satU : satS)(x - y, w)); case 'adda': return each(a, false, (x, y) => abs(x) + abs(y)); case 'absd': return each(a, false, (x, y) => abs(x - y));
    case 'avg': return each(a, false, (x, y) => x + y >> 1n); case 'avgr': return each(a, false, (x, y) => x + y + 1n >> 1n); case 'max': return each(a, imm, (x, y) => (x > y ? x : y)); case 'min': return each(a, imm, (x, y) => (x < y ? x : y));
    case 'madd': return each(a, false, (x, y, d) => d + x * y); case 'msub': return each(a, false, (x, y, d) => d - x * y); case 'div': return each(a, false, (x, y) => (y ? x / y : 0n)); case 'mod': return each(a, false, (x, y) => (y ? x % y : 0n));
    case 'seq': return each(a, imm, (x, y) => mask(x === y)); case 'sle': return each(a, imm, (x, y) => mask(x <= y)); case 'slt': return each(a, imm, (x, y) => mask(x < y));
    case 'sll': return each(`${a}u`, imm, (x, y) => x << (y & bits - 1n)); case 'srl': return each(`${a}u`, imm, (x, y) => x >> (y & bits - 1n)); case 'sra': return each(a, imm, (x, y) => x >> (y & bits - 1n)); case 'rotr': return each(`${a}u`, imm, (x, y) => rotl(x, -(y & bits - 1n), w));
    case 'srlr': return each(`${a}u`, imm, (x, y) => down(x, y & bits - 1n, true)); case 'srar': return each(a, imm, (x, y) => down(x, y & bits - 1n, true));
    case 'bitclr': return each(`${a}u`, imm, (x, y) => x & ~(1n << (y & bits - 1n))); case 'bitset': return each(`${a}u`, imm, (x, y) => x | 1n << (y & bits - 1n)); case 'bitrev': return each(`${a}u`, imm, (x, y) => x ^ 1n << (y & bits - 1n));
    case 'sat': return lane((_d, j, _k, i) => J(E(a)(j, w).map((x) => { const h = 1n << BigInt(i & w * 8 - 1) + (u ? 1n : 0n); return x >= h ? h - 1n : !u && x < -h ? -h : x; }), w));
    case 'signcov': return each(a, false, (x, y) => (x === 0n ? 0n : x > 0n ? y : -y)); case 'clz': return map(`${a}u`, (x) => zeros(x, w)); case 'clo': return map(`${a}u`, (x) => zeros(x ^ ones(w), w)); case 'pcnt': return map(`${a}u`, count);
    case 'mskltz': return lane((_d, j) => bytes(S(j, w).reduce((r, x, n) => (x < 0n ? r | 1n << BigInt(n) : r), 0n), 16)); case 'mskgez': return lane((_d, j) => bytes(S(j, w).reduce((r, x, n) => (x >= 0n ? r | 1n << BigInt(n) : r), 0n), 16)); case 'msknz': return lane((_d, j) => bytes(U(j, w).reduce((r, x, n) => (x ? r | 1n << BigInt(n) : r), 0n), 16));
    case 'bitsel': return imm ? lane((d, j, _k, i) => d.map((x, n) => x & i | ~x & j[n])) : lane((_d, j, y, _i, z) => z.map((x, n) => x & y[n] | ~x & j[n]));
    case 'bsll': return lane((_d, j, _k, i) => j.map((_, n) => j[n - (i & 15)] ?? 0)); case 'bsrl': return lane((_d, j, _k, i) => j.map((_, n) => j[n + (i & 15)] ?? 0));
    case 'packev': case 'packod': { const o = q === 'packod' ? 1 : 0; return lane((_d, j, y) => { const p = U(j, w), r = U(y, w); return J(p.map((_, n) => (n & 1 ? p : r)[(n & ~1) + o]), w); }); }
    case 'pickev': case 'pickod': { const o = q === 'pickod' ? 1 : 0; return lane((_d, j, y) => J([...U(y, w), ...U(j, w)].filter((_, n) => (n & 1) === o), w)); }
    case 'ilvl': case 'ilvh': { const o = q === 'ilvh' ? 8 / w : 0; return lane((_d, j, y) => { const p = U(j, w), r = U(y, w); return J(p.map((_, n) => (n & 1 ? p : r)[o + (n >> 1)]), w); }); }
    case 'shuf': return w === 1 ? lane((_d, j, y, _i, z) => { const l = [...y, ...j]; return z.map((x) => l[x & 31]); }) : lane((d, j, y) => { const l = [...U(y, w), ...U(j, w)]; return J(U(d, w).map((x) => l[Number(x & BigInt(l.length - 1))]), w); });
    case 'shuf4i': return w === 8 ? lane((d, j, _k, i) => { const l = [...U(d, 8), ...U(j, 8)]; return J([l[i & 3], l[i >> 2 & 3]], 8); }) : lane((_d, j, _k, i) => { const l = U(j, w); return J(l.map((_, n) => l[(n & ~3) + (i >> 2 * (n & 3) & 3)]), w); });
    case 'permi': return lane((d, j, _k, i) => { const p = U(j, 4), r = U(d, 4); return J([p[i & 3], p[i >> 2 & 3], r[i >> 4 & 3], r[i >> 6 & 3]], 4); });
    case 'extrins': return lane((d, j, _k, i) => { const l = U(d, w), g = l.length - 1; l[i >> 4 & g] = U(j, w)[i & g]; return J(l, w); });
    case 'replve': return lane((_d, j, y) => { const l = U(j, w); return J(l.map(() => l[Number(y[0]) & l.length - 1]), w); }); case 'replvei': case 'repl128vei': return lane((_d, j, _k, i) => { const l = U(j, w); return J(l.map(() => l[i & l.length - 1]), w); });
    case 'replgr2vr': return lane((_d, j) => J(Array<bigint>(16 / w).fill(big(j.subarray(0, w))), w)); case 'insgr2vr': return lane((d, j, _k, i) => { const l = U(d, w); l[i & l.length - 1] = big(j.subarray(0, w)); return J(l, w); });
    case 'frstp': case 'frstpi': return lane((d, j, y, i) => { const s = S(j, w), n = s.findIndex((x) => x < 0n), l = U(d, w); l[(q === 'frstpi' ? i : Number(U(y, w)[0] & 255n)) & l.length - 1] = BigInt(n < 0 ? l.length : n); return J(l, w); });
  }
  if (q === 'ldi') return lane((_d, _j, _k, i) => J(pattern(i), 8));
  if ((m = q.match(/^(add|sub|mul|madd)w(ev|od)$/))) { const o = m[2] === 'od' ? 1 : 0, f = m[1], g = c || b; return lane((d, j, y) => { const p = pick(j, b, o), r = pick(y, g, o), z = U(d, size(a)); return J(p.map((x, n) => (f === 'add' ? x + r[n] : f === 'sub' ? x - r[n] : f === 'mul' ? x * r[n] : z[n] + x * r[n])), size(a)); }); }
  if ((m = q.match(/^h(add|sub)w$/))) { const s = m[1] === 'add' ? 1n : -1n; return lane((_d, j, y) => { const r = pick(y, b, 0); return J(pick(j, b, 1).map((x, n) => x + s * r[n]), size(a)); }); }
  if (q === 'exth') return lane((_d, j) => J(E(b)(j.slice(8), size(b)), size(a))); if (q === 'extl') return lane((_d, j) => J(E(b)(j.subarray(0, 8), size(b)), size(a))); if (q === 'sllwil') return lane((_d, j, _k, i) => J(E(b)(j.subarray(0, 8), size(b)).map((x) => x << BigInt(i & size(b) * 8 - 1)), size(a)));
  // Shifts to half the width: to the low half, or from both operands with the shift written in the instruction
  if ((m = q.match(/^(s?)sr(l|a)(r?)n(i?)$/))) {
    const [, s, kind, r, i4] = m, from = size(b), to = size(a), top = BigInt(from * 8 - 1), e = kind === 'l' ? U : S, cut = (x: bigint) => (s ? (a.endsWith('u') ? satU : satS)(x, to) : x);
    return i4 ? lane((d, j, _k, i) => J([...e(j, from), ...e(d, from)].map((x) => cut(down(x, BigInt(i) & top, !!r))), to)) : lane((_d, j, y) => { const l = U(y, from); return J(e(j, from).map((x, n) => cut(down(x, l[n] & top, !!r))), to, 16); });
  }
  if (q[0] !== 'f') return null;
  // Floating point
  const f = q.slice(1);
  if (a && !b && FL[f]) return fl(a, arith(FL[f])); if (/^(?:max|min)a?$/.test(f)) return fl(a, (x, y, _z, u, w) => extreme(`f_${f}`, x, y, u, w));
  // the reciprocal of a square root is the reciprocal of the rounded root
  if (f === 'sqrt') return fl(a, (x, _y, _z, u, w) => u.run(OP.FLOAT_SQRT, x, 0n, w, w)!); if (f === 'recip' || f === 'recipe') return fl(a, (x, _y, _z, u, w) => over(x, u, w)); if (f === 'rsqrt' || f === 'rsqrte') return fl(a, (x, _y, _z, u, w) => over(u.run(OP.FLOAT_SQRT, x, 0n, w, w)!, u, w)); if (f === 'logb') return fl(a, (x, _y, _z, u, w) => logb(x, u, w));
  if ((m = f.match(/^(n?)m(add|sub)$/))) { const neg = !!m[1], sub = m[2] === 'sub'; return fl(a, (x, y, z, u, w) => { const r = u.fma(x, y, z, w, false, sub); return neg && !isNan(r, FMT[w]) ? r ^ 1n << BigInt(w * 8 - 1) : r; }); }
  if ((m = f.match(/^rint(rne|rm|rp|rz)?$/))) { const o = m[1]; return fl(a, (x, _y, _z, u, w) => u.integral(x, w, w, o ? MODE[o] : u.mode())); }
  if (f === 'class') { const g = W[a]; return lane((_d, j) => J(U(j, g).map((v) => fclass(v, g)), g)); }
  if (f === 'cmp') { const g = W[b], o = a.slice(1); return lane((_d, j, y) => { const r = F(y, g); return J(F(j, g).map((x, n) => mask(truth(o, x, r[n]))), g); }); }
  if (f === 'cvt') { const to = W[a], from = W[b]; return lane((_d, j, y, _i, _a, u) => J([...U(y, from), ...U(j, from)].map((x) => u.convert(x, from, to)), to)); } if ((m = f.match(/^cvt(l|h)$/))) { const o = m[1] === 'h' ? 8 : 0; return lane((_d, j, _k, _i, _a, u) => J(U(j.slice(o, o + 8), W[b]).map((x) => u.convert(x, W[b], W[a])), W[a])); }
  if (f === 'fint' || f === 'fintl' || f === 'finth') { const to = W[a], from = size(b), g = E(b), z = (x: bigint, u: Fpu) => u.sf.fromInt(x, FMT[to], u.mode()); return f === 'fint' ? lane((_d, j, y, _i, _a, u) => J((from > to ? [...g(y, from), ...g(j, from)] : g(j, from)).map((x) => z(x, u)), to)) : lane((_d, j, _k, _i, _a, u) => J(g(j.slice(f === 'finth' ? 8 : 0).subarray(0, 8), from).map((x) => z(x, u)), to)); }
  if ((m = f.match(/^tint(rne|rm|rp|rz)?([lh]?)$/))) { const o = m[1], to = size(a), from = W[b], h = m[2]; return lane((_d, j, y, _i, _a, u) => J((h ? U(j.slice(h === 'h' ? 8 : 0).subarray(0, 8), from) : from > to ? [...U(y, from), ...U(j, from)] : U(j, from)).map((x) => integer(x, from, a, o ? MODE[o] : u.mode(), u)), to)); }
  return null;
}
/** Class of a number as fclass gives it: bit 0 signalling NaN, 1 quiet NaN, then infinity, normal, subnormal and zero, negative (bits 2–5) or positive (6–9). */
export function fclass(v: bigint, g: number): bigint {
  const x = toFloat(v, g), z = Math.abs(x), least = g === 4 ? 2 ** -126 : 2 ** -1022;
  return 1n << BigInt(Number.isNaN(x) ? (v >> (g === 4 ? 22n : 51n) & 1n ? 1 : 0) : 2 + (v >> BigInt(g * 8 - 1) & 1n ? 0 : 4) + (z === Infinity ? 0 : z === 0 ? 3 : z < least ? 2 : 1));
}
/** x × 2^k, rounded once (fscaleb). */
const scale = (x: number, k: number, w: number): number => { if (!Number.isFinite(x) || x === 0) return x; const [m, e] = mantissa(x); return rounded(m, e + Math.max(-4000, Math.min(4000, k)), w); };
/** What cpucfg answers: the processor simulated here (no identity, LA64 or LA32, LSX, LASX and CRC, a 100 MHz timer). Bits as in Linux's loongarch.h. */
const CPUCFG = (wide: boolean): Record<number, number> => ({ 0: 0, 1: (wide ? 2 : 1) | 4 | 8 | (wide ? 47 : 31) << 4 | (wide ? 47 : 31) << 12 | 1 << 20 | 1 << 21 | 1 << 22 | 1 << 23 | 1 << 24 | 1 << 25, 2: 1 | 2 | 4 | 1 << 3 | 1 << 6 | 1 << 7 | 1 << 14 | 1 << 15 | 1 << 21 | 1 << 22, 4: 100_000_000, 5: 1 | 1 << 16 });
/** Scalar operations of the floating unit, and cpucfg. The value is the last argument; n is the size of the result. */
/** Greater or lesser of two numbers, or of their magnitudes (…a): the number when the other is a NaN. */
function extreme(name: string, a: bigint, b: bigint, fpu: Fpu, w: number): bigint {
  const f = FMT[w], na = isNan(a, f), nb = isNan(b, f), size = (v: bigint) => v & (1n << BigInt(w * 8 - 1)) - 1n, max = name.startsWith('f_max'); if (fpu.signals(a, f) || fpu.signals(b, f) || na && nb) return fpu.nan(f, f, a, b);
  if (na || nb) return na ? b : a; if (name.endsWith('a') && size(a) !== size(b)) return size(a) > size(b) === max ? a : b; return fpu.sf.extreme(max, a, b, f);
}
export function loongScalar(name: string, a: Arg[], n: number, wide: boolean, fpu: Fpu): B | null {
  const last = a.at(-1)!, w = last.b.length, v = big(last.b);
  switch (name) {
    case 'f_class': return bytes(fclass(v, w), n);
    case 'f_max': case 'f_min': case 'f_maxa': case 'f_mina': return bytes(extreme(name, big(a[0].b), v, fpu, w), n);
    // estimates: 14 correct bits are promised; the exact value has them
    case 'f_recipe': case 'f_rsqrte': { const one = fromFloat(1, w), x = name === 'f_recipe' ? v : fpu.run(OP.FLOAT_SQRT, v, 0n, w, w)!; return bytes(fpu.run(OP.FLOAT_DIV, one, x, w, w)!, n); }
    case 'f_logb': return bytes(logb(v, fpu, w), n);
    case 'f_scaleb': { const g = a[0].b.length; return bytes(fromFloat(scale(toFloat(big(a[0].b), g), Number(BigInt.asIntN(w * 8, v)), g), g), n); }
    case 'round_even': return bytes(BigInt.asUintN(n * 8, toInt(toFloat(v, w), n === 4 ? 'w' : 'l', 0)), n);
    case 'cpucfg': return bytes(BigInt(CPUCFG(wide)[Number(v & 0xffffffffn)] ?? 0), n);
  }
  return null;
}
/** Vector loads and stores, written by the grammar as operations on registers alone. */
export function loongMemory(name: string, a: Arg[]): { load?: [bigint, number, number]; store?: [bigint, B] } | null {
  const m = name.match(/^(x?)v(ld|st|ldx|stx|ldrepl|stelm)(?:\.([bhwd]))?$/); if (!m) return null; const n = m[1] ? 32 : 16, w = m[3] ? W[m[3]] : n;
  const at = BigInt.asUintN(a[1].b.length * 8, big(a[1].b) + (a[2].imm !== undefined ? BigInt(a[2].imm) : big(a[2].b)));
  if (m[2] === 'stelm') return { store: [at, J([U(a[0].b, w)[a[3].imm! & n / w - 1]], w)] }; return m[2].startsWith('st') ? { store: [at, fit(a[0].b, n)] } : { load: [at, w, n] };
}
