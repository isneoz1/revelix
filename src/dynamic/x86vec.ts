// Vector operations of x86 (MMX to AVX-512, AES, SHA, GFNI, 3DNow!), found from their name: the grammar passes the operands
// in the order of the instruction and leaves the computation out. Masks of AVX-512 are applied by the grammar afterwards.
import { type B, CASTAGNOLI, F, FJ, J, S, U, abs, aes, big, blocks, bytes, count, crc, fit, fromFloat, gmul, inverse, ones, part, rotl, ror32, satS, satU, sha, sha1, sha256, toFloat, xor, zeros } from './simd.ts';
import { OP } from '../engines/sleigh/sla.ts';
import { Fpu } from './fpu.ts';
import { bitLength, FMT, inf, isNan, parts, quiet, RDN, RNE, RTZ, RUP, zero } from './softfp.ts';

/** Operand: its bytes, and its value when it is written in the instruction. */
export interface Arg { b: B; imm?: number }
/** Computes an operation on its operands, for a result of n bytes; null when these operands are not enough to tell. */
export type Op = (a: Arg[], n: number, u?: Fpu) => B | null;
/** Rounding to the nearest, no exception told: when no program is there. */
const PLAIN = new Fpu('x86', () => null);

const T: Record<string, number> = { b: 1, w: 2, d: 4, q: 8, s: 4 }, FW: Record<string, number> = { s: 4, d: 8, h: 2 };
const regs = (a: Arg[]) => a.filter((x) => x.imm === undefined).map((x) => x.b), imm = (a: Arg[]) => a.findLast((x) => x.imm !== undefined)?.imm ?? 0;
const one = (f: (x: B, n: number, i: number, u: Fpu) => B | null): Op => (a, n, u = PLAIN) => { const r = regs(a); return r.length ? f(r.at(-1)!, n, imm(a), u) : null; };
const two = (f: (x: B, y: B, n: number, i: number, u: Fpu) => B | null): Op => (a, n, u = PLAIN) => { const r = regs(a); return r.length > 1 ? f(r.at(-2)!, r.at(-1)!, n, imm(a), u) : null; };
const three = (f: (x: B, y: B, z: B, n: number, i: number, u: Fpu) => B | null): Op => (a, n, u = PLAIN) => { const r = regs(a); return r.length > 2 ? f(r.at(-3)!, r.at(-2)!, r.at(-1)!, n, imm(a), u) : null; };
const each = (w: number, signed: boolean, f: (x: bigint, y: bigint) => bigint): Op => two((x, y, n) => { const E = signed ? S : U, p = E(fit(x, n), w), q = E(fit(y, n), w); return J(p.map((v, i) => f(v, q[i])), w, n); });
const map = (w: number, signed: boolean, f: (x: bigint, i: number) => bigint): Op => one((x, n) => J((signed ? S : U)(fit(x, n), w).map(f), w, n));
/** Same operation on every 128-bit part. */
const lanes = (f: (x: B, y: B, i: number, u: Fpu, at: number) => B): Op => two((x, y, n, i, u) => blocks(n, 16, (at) => f(part(x, at, Math.min(n, 16)), part(y, at, Math.min(n, 16)), i, u, at)));
const lanes1 = (f: (x: B, i: number) => B): Op => one((x, n, i) => blocks(n, 16, (at) => f(part(x, at, Math.min(n, 16)), i)));
/** Comparison: elements all ones or all zeros, or a mask of bits when the result is an AVX-512 mask. */
const compare = (w: number, signed: boolean, f: (x: bigint, y: bigint, i: number) => boolean): Op => two((x, y, n, i) => {
  const E = signed ? S : U, p = E(x, w), q = E(y, w), r = p.map((v, k) => f(v, q[k] ?? 0n, i));
  return n < x.length || n === 8 && x.length > 8 ? bytes(r.reduce((m, t, k) => (t ? m | 1n << BigInt(k) : m), 0n), n) : J(r.map((t) => (t ? -1n : 0n)), w, n);
});
const fcompare = (w: number, scalar: boolean): Op => (a, n, u = PLAIN) => {
  const r = regs(a), i = imm(a); if (r.length < 2) return null; const q = U(r[1], w), t = (scalar ? U(r[0], w).slice(0, 1) : U(r[0], w)).map((x, k) => predicate(u.order(x, q[k] ?? 0n, w, SIGNALS.has(i & 15) !== (i & 16) > 0), i));
  if (n < r[0].length && r[0].length >= 16) return bytes(t.reduce((m, v, k) => (v ? m | 1n << BigInt(k) : m), 0n), n);
  const l = J(t.map((v) => (v ? -1n : 0n)), w, scalar ? w : n); if (scalar && n > w) { const s = fit(r[0], n).slice(); s.set(l); return s; } return l;
};
/** The comparisons that are invalid with any NaN (the others among the sixteen with bit 4). */
const SIGNALS = new Set([1, 2, 5, 6, 9, 10, 13, 14]);
/** The 32 comparisons of cmpps, by the order of the numbers (null with a NaN): bits 0–3 tell the answer, bit 4 only changes the exceptions. */
const predicate = (o: number | null, i: number): boolean => { const un = o === null; switch (i & 15) { case 0: return o === 0; case 1: return o === -1; case 2: return o === -1 || o === 0; case 3: return un; case 4: return o !== 0; case 5: return o !== -1; case 6: return un || o === 1; case 7: return !un; case 8: return un || o === 0; case 9: return un || o === -1; case 10: return o !== 1; case 11: return false; case 12: return !un && o !== 0; case 13: return o === 0 || o === 1; case 14: return o === 1; default: return true; } };
/** An operation on numbers of w bytes, as bits. */
type Bin = (x: bigint, y: bigint, w: number, u: Fpu) => bigint;
const arith = (op: number): Bin => (x, y, w, u) => u.run(op, x, y, w, w)!;
/** The first number when it is the lesser (the greater); the second one otherwise, a NaN or an equal number included. */
const less = (k: 'min' | 'max'): Bin => (x, y, w, u) => u.taken(u.order(x, y, w, true) === (k === 'min' ? -1 : 1) ? x : y, w);
const add = arith(OP.FLOAT_ADD), sub = arith(OP.FLOAT_SUB), mul = arith(OP.FLOAT_MULT), FOP: Record<string, Bin> = { add, sub, mul, div: arith(OP.FLOAT_DIV), min: less('min'), max: less('max') };
/** Floating operation on every element, or on the first with the others taken from the first operand. */
const float = (w: number, scalar: boolean, f: Bin): Op => two((x, y, n, _i, u) => { const p = U(fit(x, n), w), q = U(fit(y, n), w); return scalar ? low(x, n, w, f(p[0], q[0], w, u)) : J(p.map((v, i) => f(v, q[i], w, u)), w, n); });
const low = (x: B, n: number, w: number, v: bigint): B => { const r = fit(x, n).slice(); r.set(J([v], w)); return r; };
const float1 = (w: number, scalar: boolean, f: (x: bigint, i: number, u: Fpu) => bigint): Op => (a, n, u = PLAIN) => { const r = regs(a), x = r.at(-1); if (!x) return null; const i = imm(a), p = U(x, w); return scalar ? low(r.length > 1 ? r.at(-2)! : x, n, w, f(p[0], i, u)) : J(p.slice(0, n / w).map((v) => f(v, i, u)), w, n); };
/** Rounding written in an instruction: nearest, down, up, zero, or the one of the program. */
const ROUND = (i: number, u: Fpu): number => (i & 4 ? u.mode() : [RNE, RDN, RUP, RTZ][i & 3]);
/** Types of the conversions: size in bytes, whether it is a floating one, whether it is unsigned. */
const TYPE: Record<string, [number, boolean, boolean]> = { dq: [4, false, false], udq: [4, false, true], qq: [8, false, false], uqq: [8, false, true], w: [2, false, false], uw: [2, false, true], pd: [8, true, false], ps: [4, true, false], psx: [4, true, false], ph: [2, true, false], phx: [2, true, false], sd: [8, true, false], ss: [4, true, false], sh: [2, true, false], si: [0, false, false], usi: [0, false, true] };
function convert(m: RegExpMatchArray): Op | null {
  const [, cut, from, to] = m, a = TYPE[from], b = TYPE[to]; if (!a || !b) return null; const scalar = /^(s[dsh]|u?si)$/.test(from) || /^(s[dsh]|u?si)$/.test(to);
  return (g, n, u = PLAIN) => {
    const r = regs(g), x = r.at(-1); if (!x) return null; const sw = a[0] || (r.length > 1 || scalar ? x.length : 4), dw = b[0] || n, way = to === 'ph' && from === 'ps' ? ROUND(imm(g), u) : undefined;
    const v = (!a[1] && !a[2] ? S : U)(x, sw).slice(0, scalar ? 1 : Math.floor(n / dw)), l = v.map((e) => (b[1] ? a[1] ? u.convert(e, sw, dw, way) : u.fromInt(e, dw) : u.toInt(e, sw, dw, cut ? RTZ : u.mode(), !b[2])));
    if (!scalar || !b[1]) return J(l, dw, n); const base = r.length > 1 ? r.at(-2)! : new Uint8Array(n), o = fit(base, n).slice(); o.set(J(l, dw)); return o;
  };
}
/** Rounded to a multiple of 2^−k (roundps, vrndscaleps): bits 4 to 7 of the value; bit 3 keeps an inexact result quiet. */
const step = (w: number) => (x: bigint, i: number, u: Fpu): bigint => { const k = i >> 4 & 15, mode = ROUND(i, u), f = FMT[w], p = parts(x, f); if (!k || p.k !== 'num' || !p.m || p.e + bitLength(p.m) > f.p) return u.integral(x, w, w, mode, !(i & 8)); const r = u.integral(u.scale(x, w, k), w, w, mode, !(i & 8)); return u.scale(r, w, -k); };
/** Fraction of a number brought into an interval: [1, 2), [½, 2), [½, 1), [¾, 3⁄2); sign of the number, none, or none and a negative number refused. */
const fraction = (w: number) => (x: bigint, i: number, u: Fpu): bigint => {
  const f = FMT[w], p = parts(x, f); if (p.k === 'nan') return u.nan(f, f, x); const s = i & 4 ? false : p.s; if (p.s && i & 8 && (p.k === 'inf' || p.m)) return u.none(w); if (p.k === 'inf' || !p.m) return zero(f, s) | u.sf.fromInt(1n, f, RNE);
  const n = bitLength(p.m) - 1, e = p.e + n, half = (i & 3) === 1 ? (e & 1) === 1 : (i & 3) === 2 || (i & 3) === 3 && (p.m >> BigInt(n - 1) & 1n) === 1n; return u.sf.round(s, p.m, -n - (half ? 1 : 0), f, RNE);
};
/** Count of a shift: the immediate, or the low 64 bits of the last operand. */
const amount = (a: Arg[]): bigint => { const l = a.at(-1)!; return l.imm !== undefined ? BigInt(l.imm & 255) : big(l.b.subarray(0, 8)); };
const shift = (k: string, w: number) => (x: bigint, c: bigint): bigint => { const s = BigInt(w * 8); return k === 'sll' ? (c >= s ? 0n : x << c) : k === 'srl' ? (c >= s ? 0n : x >> c) : BigInt.asIntN(w * 8, x) >> (c >= s ? s - 1n : c); };
const pack = (from: number, unsigned: boolean) => lanes((x, y) => J([...S(x, from), ...S(y, from)].map((v) => (unsigned ? satU : satS)(v, from / 2)), from / 2));
const unpack = (w: number, high: boolean) => lanes((x, y) => { const p = U(x, w), q = U(y, w), h = p.length / 2, o = high ? h : 0; return J(Array.from({ length: h * 2 }, (_, i) => (i & 1 ? q : p)[o + (i >> 1)]), w); });
const pairs = (f: (x: bigint, y: bigint) => bigint, w: number, sat: boolean) => lanes((x, y) => { const l = [...S(x, w), ...S(y, w)]; return J(Array.from({ length: l.length / 2 }, (_, i) => { const v = f(l[2 * i], l[2 * i + 1]); return sat ? satS(v, w) : v; }), w); });
const fpairs = (w: number, f: Bin) => lanes((x, y, _i, u) => { const l = [...U(x, w), ...U(y, w)]; return J(Array.from({ length: l.length / 2 }, (_, i) => f(l[2 * i], l[2 * i + 1], w, u)), w); });
const select = (w: number, f: (i: number, k: number) => boolean) => two((x, y, n, i) => { const p = U(fit(x, n), w), q = U(fit(y, n), w); return J(p.map((v, k) => (f(i, k) ? q[k] : v)), w, n); });
const byMask = (w: number) => three((x, y, z, n) => { const p = U(fit(x, n), w), q = U(fit(y, n), w), m = S(fit(z, n), w); return J(p.map((v, k) => (m[k] < 0n ? q[k] : v)), w, n); });
const permute = (w: number, table: B[], index: B, n: number) => { const t = table.flatMap((x) => U(x, w)), l = BigInt(t.length - 1); return J(U(fit(index, n), w).map((i) => t[Number(i & l)]), w, n); };
const sad = (x: B, y: B, at: number, to: number, n: number) => { let s = 0; for (let k = 0; k < n; k++) s += Math.abs((x[at + k] ?? 0) - (y[to + k] ?? 0)); return BigInt(s); };
const words = (x: B): bigint[] => U(x, 4);

/** Comparison of strings of SSE 4.2 (pcmpistri and the others): what each position answers, and the flags. */
export function strings(x: B, y: B, i: number, la?: number, lb?: number): { bits: number; n: number; flags: Record<string, boolean> } {
  const w = i & 1 ? 2 : 1, n = 16 / w, E = i & 2 ? S : U, a = E(x, w), b = E(y, w), end = (l: bigint[], k?: number) => (k === undefined ? (l.indexOf(0n) < 0 ? n : l.indexOf(0n)) : Math.min(n, Math.abs(k)));
  const A = end(a, la), Bn = end(b, lb), mode = i >> 2 & 3; let r = 0;
  for (let j = 0; j < n; j++) {
    let t = false; const vb = j < Bn;
    if (mode === 0) { for (let k = 0; k < A && vb; k++) t ||= a[k] === b[j]; }
    else if (mode === 1) { for (let k = 0; k + 1 < n && vb; k += 2) t ||= k + 1 < A && b[j] >= a[k] && b[j] <= a[k + 1]; }
    else if (mode === 2) t = j < A ? vb && a[j] === b[j] : !vb;
    else { t = true; for (let k = 0; k < A && j + k < n; k++) if (j + k >= Bn || a[k] !== b[j + k]) { t = false; break; } }
    if (t) r |= 1 << j;
  }
  const p = i >> 4 & 3; if (p === 1) r ^= (1 << n) - 1; else if (p === 3) r ^= (1 << Bn) - 1;
  return { bits: r, n, flags: { CF: r !== 0, ZF: Bn < n, SF: A < n, OF: !!(r & 1), AF: false, PF: false } };
}
const index = (bits: number, n: number, i: number) => (bits ? (i & 64 ? 31 - Math.clz32(bits) : 31 - Math.clz32(bits & -bits)) : n);

const K1 = [0x5a827999n, 0x6ed9eba1n, 0x8f1bbcdcn, 0xca62c1d6n];
const EXACT: Record<string, Op> = {
  // Moves the grammar leaves as a name
  lddqu: one((x, n) => fit(x, n)), movntdqa: one((x, n) => fit(x, n)), movntdq: one((x, n) => fit(x, n)), movntpd: one((x, n) => fit(x, n)), movntps: one((x, n) => fit(x, n)), movdq2q: one((x, n) => fit(x, n)),
  movhlps: two((x, y, n) => J([U(y, 8)[1], U(x, 8)[1]], 8, n)), movlhps: two((x, y, n) => J([U(x, 8)[0], U(y, 8)[0]], 8, n)),
  ...Object.fromEntries(['movhpd', 'movhps'].map((k) => [k, ((a, n) => { const r = regs(a); return r.length > 1 ? J([U(r[0], 8)[0], U(fit(r[1], 16), 8)[0]], 8, n) : fit(r[0].subarray(8), n); }) as Op])),
  ...Object.fromEntries(['movlpd', 'movlps'].map((k) => [k, ((a, n) => { const r = regs(a); return r.length > 1 ? J([U(fit(r[1], 16), 8)[0], U(r[0], 8)[1]], 8, n) : fit(r[0], n); }) as Op])),
  movshdup: lanes1((x) => J(words(x).map((_, i, l) => l[i | 1]), 4)), movsldup: lanes1((x) => J(words(x).map((_, i, l) => l[i & ~1]), 4)), movddup: one((x, n) => J(U(fit(x, n), 8).map((_, i, l) => l[i & ~1]), 8)),
  movmskps: one((x, n) => bytes(S(x, 4).reduce((m, v, i) => (v < 0n ? m | 1n << BigInt(i) : m), 0n), n)), movmskpd: one((x, n) => bytes(S(x, 8).reduce((m, v, i) => (v < 0n ? m | 1n << BigInt(i) : m), 0n), n)), pmovmskb: one((x, n) => bytes(S(x, 1).reduce((m, v, i) => (v < 0n ? m | 1n << BigInt(i) : m), 0n), n)),
  // Products
  pmulhrsw: each(2, true, (x, y) => (x * y >> 14n) + 1n >> 1n), pmulhuw: each(2, false, (x, y) => x * y >> 16n), pmulhw: each(2, true, (x, y) => x * y >> 16n), pmulhrw: each(2, true, (x, y) => x * y + 0x8000n >> 16n),
  pmuludq: each(8, false, (x, y) => (x & 0xffffffffn) * (y & 0xffffffffn)), pmuldq: each(8, false, (x, y) => BigInt.asIntN(32, x) * BigInt.asIntN(32, y)),
  pmaddwd: each(4, false, (x, y) => BigInt.asIntN(16, x) * BigInt.asIntN(16, y) + BigInt.asIntN(16, x >> 16n) * BigInt.asIntN(16, y >> 16n)),
  pmaddubsw: each(2, false, (x, y) => satS((x & 255n) * BigInt.asIntN(8, y) + (x >> 8n) * BigInt.asIntN(8, y >> 8n), 2)),
  pmadd52luq: three((d, x, y, n) => { const p = U(fit(d, n), 8), q = U(fit(x, n), 8), r = U(fit(y, n), 8), m = (1n << 52n) - 1n; return J(p.map((v, i) => v + ((q[i] & m) * (r[i] & m) & m)), 8); }),
  pmadd52huq: three((d, x, y, n) => { const p = U(fit(d, n), 8), q = U(fit(x, n), 8), r = U(fit(y, n), 8), m = (1n << 52n) - 1n; return J(p.map((v, i) => v + ((q[i] & m) * (r[i] & m) >> 52n)), 8); }),
  ...Object.fromEntries(['pdpbusd', 'pdpbusds'].map((k) => [k, three((d, x, y, n) => { const p = S(fit(d, n), 4), q = U(fit(x, n), 1), r = S(fit(y, n), 1); return J(p.map((v, i) => { for (let j = 0; j < 4; j++) v += q[4 * i + j] * r[4 * i + j]; return k.endsWith('s') ? satS(v, 4) : v; }), 4); })])),
  ...Object.fromEntries(['pdpwssd', 'pdpwssds'].map((k) => [k, three((d, x, y, n) => { const p = S(fit(d, n), 4), q = S(fit(x, n), 2), r = S(fit(y, n), 2); return J(p.map((v, i) => { v += q[2 * i] * r[2 * i] + q[2 * i + 1] * r[2 * i + 1]; return k.endsWith('s') ? satS(v, 4) : v; }), 4); })])),
  psadbw: two((x, y, n) => J(Array.from({ length: n / 8 }, (_, i) => sad(x, y, 8 * i, 8 * i, 8)), 8)),
  mpsadbw: lanes((x, y, i, _u, at) => { const c = at ? i >> 3 : i, o = c & 4, s = (c & 3) * 4; return J(Array.from({ length: 8 }, (_, k) => sad(x, y, o + k, s, 4)), 2); }),
  phminposuw: one((x, n) => { const l = U(x, 2); let k = 0; l.forEach((v, i) => { if (v < l[k]) k = i; }); return J([l[k], BigInt(k)], 2, n); }),
  // Shuffles
  pshufb: lanes((x, y) => y.map((c) => (c & 128 ? 0 : x[c & x.length - 1]))), pshufd: lanes1((x, i) => J(words(x).map((_, k, l) => l[i >> 2 * k & 3]), 4)), pshufw: one((x, n, i) => J(U(x, 2).map((_, k, l) => l[i >> 2 * k & 3]), 2, n)),
  pshuflw: lanes1((x, i) => J(U(x, 2).map((v, k, l) => (k < 4 ? l[i >> 2 * k & 3] : v)), 2)), pshufhw: lanes1((x, i) => J(U(x, 2).map((v, k, l) => (k > 3 ? l[4 + (i >> 2 * (k - 4) & 3)] : v)), 2)),
  shufps: lanes((x, y, i) => { const p = words(x), q = words(y); return J([p[i & 3], p[i >> 2 & 3], q[i >> 4 & 3], q[i >> 6 & 3]], 4); }),
  shufpd: two((x, y, n, i) => { const p = U(fit(x, n), 8), q = U(fit(y, n), 8); return J(p.map((_, k) => (k & 1 ? q : p)[(k & ~1) + (i >> k & 1)]), 8); }),
  palignr: lanes((x, y, i) => { const g = x.length, r = new Uint8Array(g); for (let k = 0; k < g; k++) { const j = k + (i & 255); r[k] = j < g ? y[j] : j < 2 * g ? x[j - g] : 0; } return r; }),
  permilps: (a, n) => { const r = regs(a), l = a.at(-1)!; return blocks(n, 16, (at) => { const x = words(part(r[0], at)), c = l.imm !== undefined ? [0, 2, 4, 6].map((s) => l.imm! >> s & 3) : words(part(l.b, at)).map((v) => Number(v & 3n)); return J(c.map((k) => x[k]), 4); }); },
  permilpd: (a, n) => { const r = regs(a), l = a.at(-1)!, x = U(fit(r[0], n), 8), c = l.imm !== undefined ? x.map((_, k) => l.imm! >> k & 1) : U(fit(l.b, n), 8).map((v) => Number(v >> 1n & 1n)); return J(x.map((_, k) => x[(k & ~1) + c[k]]), 8); },
  ...Object.fromEntries(['perm2f128', 'perm2i128'].map((k) => [k, two((x, y, n, i) => { const h = (c: number) => (c & 8 ? new Uint8Array(16) : part(c & 2 ? y : x, c & 1 ? 16 : 0)); return blocks(n, 16, (at) => h(at ? i >> 4 : i)); })])),
  ...Object.fromEntries(['permq', 'permpd'].map((k) => [k, ((a, n) => { const r = regs(a), l = a.at(-1)!; if (l.imm === undefined) return permute(8, [r[1]], r[0], n); return blocks(n, 32, (at) => { const x = U(part(r[0], at, 32), 8); return J(x.map((_, j) => x[l.imm! >> 2 * j & 3]), 8); }); }) as Op])),
  pmultishiftqb: two((x, y, n) => { const c = fit(x, n), q = U(fit(y, n), 8); return c.map((v, i) => Number(rotl(q[i >> 3], BigInt(-(v & 63)), 8) & 255n)); }),
  insertps: (a, n) => { const r = regs(a), i = imm(a), d = words(fit(r[0], 16)); d[i >> 4 & 3] = r[1].length === 4 ? words(r[1])[0] : words(r[1])[i >> 6]; return J(d.map((v, k) => (i >> k & 1 ? 0n : v)), 4, n); }, extractps: one((x, n, i) => J([words(x)[i & 3]], 4, n)),
  pblendw: select(2, (i, k) => !!(i >> (k & 7) & 1)), pblendd: select(4, (i, k) => !!(i >> k & 1)), blendps: select(4, (i, k) => !!(i >> k & 1)), blendpd: select(8, (i, k) => !!(i >> k & 1)), pblendvb: byMask(1), blendvps: byMask(4), blendvpd: byMask(8),
  // Floating point across elements
  haddps: fpairs(4, add), haddpd: fpairs(8, add), hsubps: fpairs(4, sub), hsubpd: fpairs(8, sub),
  addsubps: two((x, y, n, _i, u) => { const q = U(fit(y, n), 4); return J(U(fit(x, n), 4).map((v, i) => (i & 1 ? add : sub)(v, q[i], 4, u)), 4); }), addsubpd: two((x, y, n, _i, u) => { const q = U(fit(y, n), 8); return J(U(fit(x, n), 8).map((v, i) => (i & 1 ? add : sub)(v, q[i], 8, u)), 8); }),
  dpps: lanes((x, y, i, u) => { const q = U(y, 4), t = U(x, 4).map((v, k) => (i >> 4 + k & 1 ? mul(v, q[k], 4, u) : 0n)), s = add(add(t[0], t[1], 4, u), add(t[2], t[3], 4, u), 4, u); return J(t.map((_, k) => (i >> k & 1 ? s : 0n)), 4); }),
  dppd: two((x, y, n, i, u) => { const p = U(x, 8), q = U(y, 8), s = add(i & 16 ? mul(p[0], q[0], 8, u) : 0n, i & 32 ? mul(p[1], q[1], 8, u) : 0n, 8, u); return J([i & 1 ? s : 0n, i & 2 ? s : 0n], 8, n); }),
  // Strings
  pcmpistri: two((x, y, n, i) => { const r = strings(x, y, i); return bytes(BigInt(index(r.bits, r.n, i)), n); }), pcmpistrm: two((x, y, _n, i) => { const r = strings(x, y, i); return i & 64 ? J(Array.from({ length: r.n }, (_, k) => (r.bits >> k & 1 ? -1n : 0n)), 16 / r.n) : bytes(BigInt(r.bits), 16); }),
  // AES, SHA, carry-less field operations
  aesenc: lanes((x, k) => xor(aes.mix(aes.shift(aes.sub(x))), k)), aesenclast: lanes((x, k) => xor(aes.shift(aes.sub(x)), k)), aesdec: lanes((x, k) => xor(aes.unmix(aes.unshift(aes.unsub(x))), k)), aesdeclast: lanes((x, k) => xor(aes.unshift(aes.unsub(x)), k)), aesimc: one((x) => aes.unmix(x)),
  aeskeygenassist: one((x, _n, i) => { const s = U(aes.sub(x), 4), r = (v: bigint) => ror32(v, 8) ^ BigInt(i & 255); return J([s[1], r(s[1]), s[3], r(s[3])], 4); }),
  sha256rnds2: three((x, y, k) => { const p = words(x), q = words(y), w = words(k), r = sha256([q[3], q[2], p[3], p[2], q[1], q[0], p[1], p[0]], [w[0], w[1]]); return J([r[5], r[4], r[1], r[0]], 4); }),
  sha256msg1: two((x, y) => { const p = words(x), q = [...p.slice(1), words(y)[0]]; return J(p.map((v, i) => v + sha.s0(q[i])), 4); }),
  sha256msg2: two((x, y) => { const w = words(x), q = words(y); w[0] = w[0] + sha.s1(q[2]) & ones(4); w[1] = w[1] + sha.s1(q[3]) & ones(4); w[2] = w[2] + sha.s1(w[0]) & ones(4); w[3] = w[3] + sha.s1(w[1]) & ones(4); return J(w, 4); }),
  sha1rnds4: two((x, y, _n, i) => { const p = words(x), q = words(y), k = K1[i & 3], f = [sha.ch, sha.par, sha.maj, sha.par][i & 3], r = sha1([p[3], p[2], p[1], p[0], 0n], [q[3], q[2], q[1], q[0]].map((v) => v + k), f); return J([r[3], r[2], r[1], r[0]], 4); }),
  sha1nexte: two((x, y) => { const q = words(y); q[3] += ror32(words(x)[3], 2); return J(q, 4); }), sha1msg1: two((x, y) => { const p = words(x), q = words(y); return J([p[0] ^ q[2], p[1] ^ q[3], p[2] ^ p[0], p[3] ^ p[1]], 4); }),
  sha1msg2: two((x, y) => { const p = words(x), q = words(y), l = (v: bigint) => ror32(v, 31), a = l(p[3] ^ q[2]), b = l(p[2] ^ q[1]), c = l(p[1] ^ q[0]); return J([l(p[0] ^ a), c, b, a], 4); }),
  crc32: (a, n) => bytes(crc(big(a[0].b), a[1].b, CASTAGNOLI), n),
  gf2p8mulb: two((x, y, n) => fit(x, n).map((v, i) => gmul(v, y[i]))),
};
/** Product of a byte by an 8 × 8 matrix of bits, with a constant added. */
const affine = (x: B, m: B, i: number, inv: boolean, n: number): B => fit(x, n).map((v, k) => { const q = m.subarray(k & ~7, (k & ~7) + 8), t = inv ? inverse(v) : v; let r = 0; for (let b = 0; b < 8; b++) { let p = q[7 - b] & t; p ^= p >> 4; p ^= p >> 2; p ^= p >> 1; r |= (p & 1 ^ i >> b & 1) << b; } return r; });
/** 3DNow!, by the name the grammar gives it. */
const NOW: Record<string, Op> = {
  PackedFloatingADD: float(4, false, add), PackedFloatingSUB: float(4, false, sub), PackedFloatingSUBR: float(4, false, (x, y, w, u) => sub(y, x, w, u)), PackedFloatingMUL: float(4, false, mul), PackedFloatingMIN: float(4, false, less('min')), PackedFloatingMAX: float(4, false, less('max')),
  PackedFloatingAccumulate: fpairs(4, add), PackedFloatingNegAccumulate: fpairs(4, sub), PackedFloatingPosNegAccumulate: two((x, y, _n, _i, u) => { const p = U(x, 4), q = U(y, 4); return J([sub(p[0], p[1], 4, u), add(q[0], q[1], 4, u)], 4); }),
  PackedFloatingCompareEQ: float(4, false, (x, y, w, u) => (u.order(x, y, w) === 0 ? -1n : 0n)), PackedFloatingCompareGT: float(4, false, (x, y, w, u) => (u.order(x, y, w) === 1 ? -1n : 0n)), PackedFloatingCompareGE: float(4, false, (x, y, w, u) => ((u.order(x, y, w) ?? -1) >= 0 ? -1n : 0n)),
  PackedIntToFloatingDwordConv: one((x, _n, _i, u) => J(S(x, 4).map((v) => u.fromInt(v, 4)), 4)), PackedIntToFloatingWord: one((x, _n, _i, u) => J(S(x, 4).map((v) => u.fromInt(BigInt.asIntN(16, v), 4)), 4)), PackedFloatingToIntDwordConv: one((x) => J(F(x, 4).map((v) => satS(BigInt(Number.isFinite(v) ? Math.trunc(v) : v > 0 ? 2 ** 40 : -(2 ** 40)), 4)), 4)), PackedFloatingToIntWord: one((x) => J(F(x, 4).map((v) => satS(BigInt(Number.isFinite(v) ? Math.trunc(v) : v > 0 ? 2 ** 40 : -(2 ** 40)), 2)), 4)),
  PackedSwapDWords: one((x) => J(U(x, 4).reverse(), 4)), PackedAverageUnsignedBytes: each(1, false, (x, y) => x + y + 1n >> 1n), PackedAverageHighRoundedWord: each(2, true, (x, y) => x * y + 0x8000n >> 16n),
};

const known = new Map<string, Op | null>();
/** Operation of the grammar, or null when it is none of these. */
export function x86Vector(name: string): Op | null {
  let f = known.get(name); if (f === undefined) known.set(name, f = find(name));
  return f;
}
function find(name: string): Op | null {
  if (NOW[name]) return NOW[name];
  const q = name.toLowerCase().replace(/_(avx\w*|f16c|vaes|sha|gfni|fma)$/, ''), legacy = q === name.toLowerCase();
  if (/^gf2p8affine/.test(q.replace(/^v/, ''))) return two((x, y, n, i) => (legacy ? affine(y, x, i, q.includes('inv'), n) : affine(x, y, i, q.includes('inv'), n)));
  return simple(q) ?? (q[0] === 'v' ? simple(q.slice(1)) : null);
}
function simple(q: string): Op | null {
  if (EXACT[q]) return EXACT[q]; let m: RegExpMatchArray | null;
  if ((m = q.match(/^p(add|sub)(s|us)?([bwdq])$/))) { const w = T[m[3]], k = m[1] === 'add' ? 1n : -1n, z = m[2]; return each(w, z === 's', (x, y) => { const r = x + k * y; return z === 's' ? satS(r, w) : z ? satU(r, w) : r; }); }
  if ((m = q.match(/^(?:p(andn|and|or|xor)[dq]?|(andn|and|or|xor)p[dsh])$/))) { const k = m[1] ?? m[2]; return two((x, y, n) => fit(x, n).map((v, i) => { const u = y[i] ?? 0; return k === 'and' ? v & u : k === 'or' ? v | u : k === 'xor' ? v ^ u : ~v & u; })); }
  if ((m = q.match(/^pcmp(eq|gt)([bwdq])$/))) return compare(T[m[2]], m[1] === 'gt', m[1] === 'eq' ? (x, y) => x === y : (x, y) => x > y);
  if ((m = q.match(/^pcmp(u?)([bwdq])$/))) return compare(T[m[2]], !m[1], (x, y, i) => [x === y, x < y, x <= y, false, x !== y, x >= y, x > y, true][i & 7]);
  if ((m = q.match(/^ptest(n?)m([bwdq])$/))) { const n = !!m[1]; return compare(T[m[2]], false, (x, y) => !(x & y) === n); }
  if ((m = q.match(/^p(min|max)([su])([bwdq])$/))) { const k = m[1]; return each(T[m[3]], m[2] === 's', (x, y) => (k === 'min' === x < y ? x : y)); }
  if ((m = q.match(/^pavg([bw])$/))) return each(T[m[1]], false, (x, y) => x + y + 1n >> 1n);
  if ((m = q.match(/^pmull([wdq])$/))) return each(T[m[1]], false, (x, y) => x * y);
  if ((m = q.match(/^pabs([bwdq])$/))) return map(T[m[1]], true, abs);
  if ((m = q.match(/^psign([bwd])$/))) return each(T[m[1]], true, (x, y) => (y < 0n ? -x : y ? x : 0n));
  if ((m = q.match(/^p(sll|srl|sra)([wdq])$/))) { const w = T[m[2]], f = shift(m[1], w); return (a, n) => { const c = amount(a); return J(U(fit(a.length > 1 ? regs(a)[0] : a[0].b, n), w).map((x) => f(x, c)), w); }; }
  if ((m = q.match(/^p(sll|srl|sra)v([wdq])$/))) return each(T[m[2]], false, shift(m[1], T[m[2]]));
  if ((m = q.match(/^p(sll|srl)dq$/))) { const l = m[1] === 'sll'; return lanes1((x, i) => { const c = Math.min(i & 255, 16), r = new Uint8Array(16); for (let k = 0; k < 16; k++) r[k] = x[l ? k - c : k + c] ?? 0; return r; }); }
  if ((m = q.match(/^pro(l|r)([dq])$/))) { const w = T[m[2]], s = m[1] === 'l' ? 1n : -1n; return one((x, n, i) => J(U(fit(x, n), w).map((v) => rotl(v, s * BigInt(i), w)), w)); }
  if ((m = q.match(/^pro(l|r)v([dq])$/))) { const w = T[m[2]], s = m[1] === 'l' ? 1n : -1n; return each(w, false, (x, y) => rotl(x, s * (y & ones(w)), w)); }
  if ((m = q.match(/^psh(l|r)d(v?)([wdq])$/))) { const w = T[m[3]], left = m[1] === 'l', z = BigInt(w * 8), f = (x: bigint, y: bigint, c: bigint) => { c &= z - 1n; return left ? (x << z | y) << c >> z : (y << z | x) >> c; }; return m[2] ? three((x, y, c, n) => { const Q = U(fit(y, n), w), C = U(fit(c, n), w); return J(U(fit(x, n), w).map((v, i) => f(v, Q[i], C[i])), w); }) : two((x, y, n, i) => { const Q = U(fit(y, n), w); return J(U(fit(x, n), w).map((v, k) => f(v, Q[k], BigInt(i))), w); }); }
  if ((m = q.match(/^pack(ss|us)(wb|dw)$/))) return pack(m[2] === 'wb' ? 2 : 4, m[1] === 'us');
  if ((m = q.match(/^punpck([lh])(bw|wd|dq|qdq)$/))) return unpack({ bw: 1, wd: 2, dq: 4, qdq: 8 }[m[2]]!, m[1] === 'h'); if ((m = q.match(/^unpck([lh])p([sd])$/))) return unpack(FW[m[2]], m[1] === 'h');
  if ((m = q.match(/^pmov(s|z)x([bwd])([wdq])$/))) { const a = T[m[2]], b = T[m[3]], E = m[1] === 's' ? S : U; return one((x, n) => J(E(fit(x, n / b * a), a), b, n)); }
  if ((m = q.match(/^pmov(s|us)?([wdq])([bwd])$/)) && T[m[2]] > T[m[3]]) { const a = T[m[2]], b = T[m[3]], k = m[1]; return one((x, n) => J((k === 's' ? S : U)(x, a).map((v) => (k === 's' ? satS(v, b) : k ? satU(v, b) : v)), b, n)); }
  if ((m = q.match(/^pmov([bwdq])2m$/))) { const w = T[m[1]]; return one((x, n) => bytes(S(x, w).reduce((r, v, i) => (v < 0n ? r | 1n << BigInt(i) : r), 0n), n)); }
  if ((m = q.match(/^pmovm2([bwdq])$/))) { const w = T[m[1]]; return (a, n) => { const v = big(a.at(-1)!.b); return J(Array.from({ length: n / w }, (_, i) => (v >> BigInt(i) & 1n ? -1n : 0n)), w); }; }
  if ((m = q.match(/^phadd([wd])$/))) return pairs((x, y) => x + y, T[m[1]], false); if ((m = q.match(/^phsub([wd])$/))) return pairs((x, y) => x - y, T[m[1]], false);
  if (q === 'phaddsw') return pairs((x, y) => x + y, 2, true); if (q === 'phsubsw') return pairs((x, y) => x - y, 2, true);
  if ((m = q.match(/^pternlog([dq])$/))) return three((x, y, z, n, i) => fit(x, n).map((v, k) => { const p = y[k] ?? 0, r = z[k] ?? 0; let o = 0; for (let b = 0; b < 8; b++) if (i >> ((v >> b & 1) << 2 | (p >> b & 1) << 1 | r >> b & 1) & 1) o |= 1 << b; return o; }));
  if ((m = q.match(/^perm([bwd]|ps)$/))) { const w = m[1] === 'ps' ? 4 : T[m[1]]; return two((x, y, n) => permute(w, [fit(y, n)], x, n)); }
  if ((m = q.match(/^perm(i|t)2([bwdq]|p[sd])$/))) { const w = T[m[2].at(-1)!] === 4 && m[2].length > 1 ? (m[2] === 'ps' ? 4 : 8) : T[m[2]], i = m[1] === 'i'; return three((x, y, z, n) => (i ? permute(w, [fit(y, n), fit(z, n)], x, n) : permute(w, [fit(x, n), fit(z, n)], y, n))); }
  if ((m = q.match(/^align([dq])$/))) { const w = T[m[1]]; return two((x, y, n, i) => { const l = [...U(fit(y, n), w), ...U(fit(x, n), w)], c = n / w; return J(Array.from({ length: c }, (_, k) => l[k + (i & c - 1)]), w); }); }
  if ((m = q.match(/^shuf[fi](?:32x4|64x2)$/))) return two((x, y, n, i) => { const c = n / 16, s = c === 4 ? 2 : 1; return blocks(n, 16, (at) => { const k = at / 16; return part(k < c / 2 ? x : y, 16 * (i >> k * s & c - 1)); }); });
  if ((m = q.match(/^insert[fi](128|32x4|64x2|32x8|64x4)$/))) { const g = m[1] === '32x8' || m[1] === '64x4' ? 32 : 16; return two((x, y, n, i) => { const r = fit(x, n).slice(); r.set(fit(y, g), g * (i & n / g - 1)); return r; }); }
  if ((m = q.match(/^extract[fi](128|32x4|64x2|32x8|64x4)$/))) { const g = m[1] === '32x8' || m[1] === '64x4' ? 32 : 16; return one((x, n, i) => fit(part(x, g * (i & x.length / g - 1), g), n)); }
  if ((m = q.match(/^p?broadcast(?:([bwdq])|s([sd])|[fi](32|64)x([248])|([fi])128)$/))) { const g = m[1] ? T[m[1]] : m[2] ? FW[m[2]] : m[3] ? Number(m[3]) / 8 * Number(m[4]) : 16; return one((x, n) => blocks(n, g, () => part(x, 0, g))); }
  if ((m = q.match(/^pbroadcastm(b2q|w2d)$/))) { const w = m[1] === 'b2q' ? 8 : 4, k = w === 8 ? 1 : 2; return (a, n) => J(Array<bigint>(n / w).fill(big(a.at(-1)!.b.subarray(0, k))), w); }
  if ((m = q.match(/^pinsr([bwdq])$/))) { const w = T[m[1]]; return (a, n) => { const r = regs(a), l = U(fit(r[0], n), w); l[imm(a) & l.length - 1] = big(r[1].subarray(0, w)); return J(l, w); }; }
  if ((m = q.match(/^pextr([bwdq])$/))) { const w = T[m[1]]; return one((x, n, i) => J([U(x, w)[i & x.length / w - 1]], w, n)); }
  if ((m = q.match(/^plzcnt([dq])$/))) return map(T[m[1]], false, (v) => zeros(v, T[m![1]])); if ((m = q.match(/^popcnt([bwdq])$/))) return map(T[m[1]], false, count);
  if ((m = q.match(/^pconflict([dq])$/))) { const w = T[m[1]]; return one((x, n) => J(U(fit(x, n), w).map((v, i, l) => l.slice(0, i).reduce((r, y, k) => (y === v ? r | 1n << BigInt(k) : r), 0n)), w)); }
  if ((m = q.match(/^cmp([ps])([sdh])$/))) return fcompare(FW[m[2]], m[1] === 's');
  if ((m = q.match(/^(add|sub|mul|div|min|max)([ps])([sdh])$/))) return float(FW[m[3]], m[2] === 's', FOP[m[1]]);
  if ((m = q.match(/^sqrt([ps])([sdh])$/))) return float1(FW[m[2]], m[1] === 's', (x, _i, u) => u.run(OP.FLOAT_SQRT, x, 0n, FW[m![2]], FW[m![2]])!);
  if ((m = q.match(/^(?:round|rndscale)([ps])([sdh])$/))) return float1(FW[m[2]], m[1] === 's', step(FW[m[2]]));
  if ((m = q.match(/^getmant([ps])([sdh])$/))) return float1(FW[m[2]], m[1] === 's', fraction(FW[m[2]]));
  if ((m = q.match(/^scalef([ps])([sdh])$/))) return float(FW[m[2]], m[1] === 's', scalef); if ((m = q.match(/^getexp([ps])([sdh])$/))) return float1(FW[m[2]], m[1] === 's', (x, _i, u) => { const f = FMT[FW[m![2]]], p = parts(u.taken(x, f.w), f); return p.k === 'nan' ? u.nan(f, f, x) : p.k === 'inf' ? inf(f) : !p.m ? inf(f, true) : u.fromInt(BigInt(p.e + bitLength(p.m) - 1), f.w); });
  if ((m = q.match(/^f(n?)m(addsub|subadd|add|sub)(132|213|231)([ps])([sdh])$/))) {
    const w = FW[m[5]], neg = !!m[1], k = m[2], o = m[3], s = m[4] === 's';
    return three((x, y, z, n, _i, u) => { const p = U(fit(x, n), w), q2 = U(fit(y, n), w), r = U(fit(z, n), w), v = (s ? p.slice(0, 1) : p).map((d, i) => { const [a, b, c] = o === '132' ? [d, r[i], q2[i]] : o === '213' ? [q2[i], d, r[i]] : [q2[i], r[i], d], minus = k === 'sub' || k === 'addsub' && !(i & 1) || k === 'subadd' && !!(i & 1); return u.fma(a, b, c, w, neg, minus); }); return s ? low(x, n, w, v[0]) : J(v, w, n); });
  }
  if ((m = q.match(/^cvt(t?)(\w+?)2(\w+)$/))) return convert(m);
  return null;
}
/** x × 2^⌊y⌋. */
const scalef: Bin = (x, y, w, u) => {
  const f = FMT[w], b = parts(u.taken(y, w), f), a = parts(u.taken(x, w), f); if (isNan(x, f) || isNan(y, f)) return isNan(y, f) || !isNan(x, f) || b.k !== 'inf' || a.sig ? u.nan(f, f, x, y) : b.s ? 0n : inf(f);
  if (b.k === 'inf') return b.s ? a.k === 'inf' ? u.none(w) : zero(f, a.s) : a.k === 'num' && !a.m ? u.none(w) : inf(f, a.s); if (a.k === 'inf' || !a.m) return u.taken(x, w);
  const n = u.sf.toInt(y, f, 40, true, RDN), k = Number(n > 40000n ? 40000n : n < -40000n ? -40000n : n); return u.scale(x, w, k);
};
/** Operations whose result the processor only approximates: the exact value is given instead. */
export function x86Rough(name: string): Op | null {
  const m = name.toLowerCase().replace(/_avx\w*$/, '').match(/^v?(rcp|rsqrt)(?:14|28)?([ps])([sdh])$/) ?? (/^PackedFloatingReciprocal(SQR)?Aprox$|^FloatingReciprocalAprox$/.test(name) ? ['', name.includes('SQR') ? 'rsqrt' : 'rcp', 'p', 's'] : null);
  if (!m) return null; const f = m[1] === 'rcp' ? (x: number) => 1 / x : (x: number) => 1 / Math.sqrt(x), w = FW[m[3]] ?? 4; return name.includes('Aprox') ? one((x, n) => FJ([f(F(x, 4)[0]), f(F(x, 4)[0])], 4, n)) : float1(w, m[2] === 's', (x, _i, u) => { const z = FMT[w]; if (isNan(x, z)) return u.nan(z, z, x); const v = f(toFloat(x, w)); return Number.isNaN(v) ? zero(z, true) | quiet(z) : fromFloat(v, w); });
}