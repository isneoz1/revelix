// RISC-V: the packed-SIMD instructions of the drafts 0.5 (Andes, Nuclei) and 0.9 (T-Head and others), and the instructions of
// these makers that have no exact p-code. The same operations under several encodings (see engines/sleigh/fixrvext.ts), found
// by name; the operands come from the instruction word. An operation that saturates sets vxsat (and the flag OV at 0x801).
//
// Lanes are numbered from the least significant. On 32 bits a 64-bit operand is a pair of registers, an even one and the next.
import { onPairs, WIDE, WIDE1, WIDE2 } from '../engines/sleigh/fixrvext.ts';

const B = BigInt, ones = (w: number): bigint => (1n << B(w)) - 1n;
const U = (v: bigint, w: number): bigint => B.asUintN(w, v), S = (v: bigint, w: number): bigint => B.asIntN(w, v);
/** The operands of one execution: rd before it, rs1, rs2, the immediate; width of the registers; set when a result saturates. */
interface In { d: bigint; a: bigint; b: bigint; imm: number; xl: number; ov: boolean }
type Fn = (i: In) => bigint;

const satS = (i: In, v: bigint, w: number): bigint => { const m = ones(w - 1); if (v > m) { i.ov = true; return m; } if (v < -m - 1n) { i.ov = true; return -m - 1n; } return v; };
const satU = (i: In, v: bigint, w: number): bigint => { const m = ones(w); if (v > m) { i.ov = true; return m; } if (v < 0n) { i.ov = true; return 0n; } return v; };
/** Lane k of w bits, unsigned or signed. */
const L = (v: bigint, k: number, w: number): bigint => v >> B(k * w) & ones(w), Ls = (v: bigint, k: number, w: number): bigint => S(v >> B(k * w), w);
/** A result of n bits made lane by lane. */
const lanes = (n: number, w: number, f: (k: number) => bigint): bigint => { let r = 0n; for (let k = n / w - 1; k >= 0; k--) r = r << B(w) | U(f(k), w); return r; };
const bits = (v: bigint, w: number): number => { let n = 0; for (let k = w - 1; k >= 0 && !(v >> B(k) & 1n); k--) n++; return n; };

/** How the letters before add, sub, cras... treat a sum: wrapped, saturated, or halved (signed, unsigned). */
const HOW: Record<string, { signed: boolean; end: (i: In, v: bigint, w: number) => bigint }> = {
  '': { signed: true, end: (_, v) => v }, k: { signed: true, end: satS }, uk: { signed: false, end: satU }, r: { signed: true, end: (_, v) => v >> 1n }, ur: { signed: false, end: (_, v) => v >> 1n },
};
/** Amount and direction of kslra: a signed number of bits, the lowest of which w says how many. */
const slra = (i: In, a: bigint, n: bigint, w: number, round: boolean): bigint => {
  const k = Number(S(n, Math.log2(w) + 1)); if (k >= 0) return satS(i, a << B(k), w);
  const s = Math.min(-k, w - 1); return round ? (a >> B(s - 1)) + 1n >> 1n : a >> B(s);
};
/** a shifted right by n, plus the last bit shifted out. */
const near = (a: bigint, n: number): bigint => (n ? (a >> B(n - 1)) + 1n >> 1n : a);
/** Halfwords or words of rs1 and rs2 in the products of the names: b the lower one, t the upper one. */
const HALF: Record<string, [number, number]> = { bb: [0, 0], bt: [0, 1], tb: [1, 0], tt: [1, 1] };

/** Two halves of rs1 by two of rs2: the sum of the products, the first ones with their signs. */
const two = (i: In, w: number, s: number, x: number, y: number, t: number, z: number, u: number): bigint => B(s) * Ls(i.a, x, w) * Ls(i.b, y, w) + B(t) * Ls(i.a, z, w) * Ls(i.b, u, w);
/** What Nuclei does on pairs of registers and no 64-bit processor on one: products shifted, halves gathered. */
const PAIRED: Record<string, Fn> = {
  dpack32: (i) => U(i.a, 32) << 32n | U(i.b, 32), dkclip64: (i) => { const v = S(i.a >> 15n, 32); return v > 32767n ? 32767n : v < -32768n ? -32768n : v; },
  dmsr16: (i) => lanes(64, 16, (k) => Ls(i.a, k === 1 || k === 2 ? 1 : 0, 16) * Ls(i.b, k & 1, 16) >> 16n), dmsr17: (i) => lanes(64, 16, (k) => Ls(i.a, k === 1 || k === 2 ? 1 : 0, 16) * Ls(i.b, k & 1, 16) >> 17n),
  dmsr33: (i) => lanes(64, 32, (k) => Ls(i.a, k, 32) * Ls(i.b, k, 32) >> 33n), dmxsr33: (i) => lanes(64, 32, (k) => Ls(i.a, k, 32) * Ls(i.b, 1 - k, 32) >> 33n),
  dredas16: (i) => U(Ls(i.a, 2, 16) + Ls(i.a, 3, 16), 16) << 16n | U(Ls(i.a, 0, 16) - Ls(i.a, 1, 16), 16), dredsa16: (i) => U(Ls(i.a, 2, 16) - Ls(i.a, 3, 16), 16) << 16n | U(Ls(i.a, 0, 16) + Ls(i.a, 1, 16), 16),
  'dsma32.u': (i) => two(i, 32, 1, 0, 0, 1, 1, 1) + (1n << 31n) >> 32n, 'dsms32.u': (i) => two(i, 32, 1, 0, 0, -1, 1, 1) + (1n << 31n) >> 32n, 'dsmxa32.u': (i) => two(i, 32, 1, 1, 0, 1, 0, 1) + (1n << 31n) >> 32n, 'dsmxs32.u': (i) => two(i, 32, 1, 1, 0, -1, 0, 1) + (1n << 31n) >> 32n,
  dsmada16: (i) => i.d + two(i, 16, 1, 0, 0, 1, 1, 1) + two(i, 16, 1, 2, 2, 1, 3, 3), dsmaxda16: (i) => i.d + two(i, 16, 1, 0, 1, 1, 1, 0) + two(i, 16, 1, 2, 3, 1, 3, 2), dmada32: (i) => (i.d << 32n) + two(i, 32, 1, 0, 1, 1, 1, 0) >> 32n,
  'dksms32.u': (i) => lanes(64, 32, (k) => satS(i, Ls(i.d, k, 32) + S((Ls(i.a, k, 32) * Ls(i.b, k, 32) >> 15n) + 1n >> 1n, 32), 32)),
};

function find(m: string): Fn | null {
  let q: RegExpExecArray | null;
  // Nuclei: on a pair of registers what 64-bit processors do on one
  if (onPairs(m)) {
    if ((q = /^dsm(bb|bt|tt)32\.sra(14|32)$/.exec(m))) { const [x, y] = HALF[q[1]], s = B(q[2]); return (i) => Ls(i.a, x, 32) * Ls(i.b, y, 32) >> s; }
    if ((q = /^dd([su])maqa(\.su)?$/.exec(m))) { const ga = q[1] === 'u' ? L : Ls, gb = q[1] === 'u' || q[2] ? L : Ls; return (i) => { let r = i.d; for (let k = 0; k < 8; k++) r += ga(i.a, k, 8) * gb(i.b, k, 8); return r; }; }
    return PAIRED[m] ?? find(m.slice(1));
  }
  if ((q = /^expd8([0-7])$/.exec(m))) { const n = Number(q[1]); return (i) => lanes(i.xl, 8, () => L(i.a, n, 8)); }
  if (m === 'xl.nzmsk') return (i) => { let r = 0n; for (let k = 0; k < i.xl / 8; k++) { r |= 255n << B(8 * k); if (!L(i.a, k, 8)) break; } return r; };
  if (m === 'xl.ffnz') return (i) => { for (let k = 0; k < i.xl / 8; k++) if (L(i.a, k, 8)) return L(i.a, k, 8); return 0n; };
  // groups of 1, 2 or 3 bits in the opposite order; the bits that make no whole group, the lowest ones, go to the top
  if (m === 'xl.bitrev') return (i) => { const g = (i.imm >> 5) + 1, v = U(i.a << B(i.imm & 31), i.xl), odd = i.xl % g; let r = odd ? (v & ones(odd)) << B(i.xl - odd) : 0n; for (let s = odd, d = i.xl - odd - g; s < i.xl; s += g, d -= g) r |= (v >> B(s) & ones(g)) << B(d); return r; };
  // sums and differences of lanes, straight or crossed
  if ((q = /^(uk|ur|k|r|)(add|sub|cras|crsa|stas|stsa)(8|16|32|64)$/.exec(m))) {
    const { signed, end } = HOW[q[1]], w = Number(q[3]), kind = q[2], get = signed ? Ls : L;
    if (kind === 'add' || kind === 'sub') { const sub = kind === 'sub'; return (i) => lanes(w === 64 ? 64 : i.xl, w, (k) => end(i, sub ? get(i.a, k, w) - get(i.b, k, w) : get(i.a, k, w) + get(i.b, k, w), w)); }
    // the upper lane adds in cras and stas; the other operand is the opposite lane in cras and crsa
    const cross = kind[0] === 'c' ? 1 : 0, up = kind.endsWith('as'); return (i) => lanes(i.xl, w, (k) => { const x = get(i.a, k, w), y = get(i.b, k ^ cross, w); return end(i, (k & 1) === (up ? 1 : 0) ? x + y : x - y, w); });
  }
  // the same on the low word or halfword, extended by its sign
  if ((q = /^(uk|ur|k|r)(add|sub)([wh])$/.exec(m))) { const { signed, end } = HOW[q[1]], w = q[3] === 'w' ? 32 : 16, sub = q[2] === 'sub', get = signed ? Ls : L; return (i) => S(end(i, sub ? get(i.a, 0, w) - get(i.b, 0, w) : get(i.a, 0, w) + get(i.b, 0, w), w), w); }
  // shifts of lanes, by a register or an immediate
  if ((q = /^(k?sll|srl|sra)(i?)(8|16|32)(\.u)?$/.exec(m))) { const [, op, imm, ws, u] = q, w = Number(ws); return (i) => { const n = (imm ? i.imm : Number(U(i.b, 32))) & w - 1; return lanes(i.xl, w, (k) => (op === 'sll' ? L(i.a, k, w) << B(n) : op === 'ksll' ? satS(i, Ls(i.a, k, w) << B(n), w) : ((x) => (u ? near(x, n) : x >> B(n)))(op === 'srl' ? L(i.a, k, w) : Ls(i.a, k, w)))); }; }
  if ((q = /^kslra(8|16|32)(\.u)?$/.exec(m))) { const w = Number(q[1]), u = !!q[2]; return (i) => lanes(i.xl, w, (k) => slra(i, Ls(i.a, k, w), i.b, w, u)); }
  if ((q = /^kslraw(\.u)?$/.exec(m))) { const u = !!q[1]; return (i) => S(slra(i, Ls(i.a, 0, 32), i.b, 32, u), 32); }
  if ((q = /^ksll(i?)w$/.exec(m))) { const imm = !!q[1]; return (i) => satS(i, Ls(i.a, 0, 32) << B((imm ? i.imm : Number(U(i.b, 32))) & 31), 32); }
  if (m === 'sra.u' || m === 'srai.u') { const imm = m === 'srai.u'; return (i) => near(S(i.a, i.xl), (imm ? i.imm : Number(U(i.b, 32))) & i.xl - 1); }
  if (m === 'sraiw.u') return (i) => S(near(Ls(i.a, 0, 32), i.imm & 31), 32);
  // comparisons: all ones or zero; minima and maxima
  if ((q = /^(cmpeq|scmplt|scmple|ucmplt|ucmple)(8|16)$/.exec(m))) { const w = Number(q[2]), op = q[1], get = op[0] === 'u' ? L : Ls; return (i) => lanes(i.xl, w, (k) => { const x = get(i.a, k, w), y = get(i.b, k, w); return (op === 'cmpeq' ? x === y : op.endsWith('lt') ? x < y : x <= y) ? -1n : 0n; }); }
  if ((q = /^([su])(min|max)(8|16|32)$/.exec(m))) { const w = Number(q[3]), get = q[1] === 'u' ? L : Ls, max = q[2] === 'max'; return (i) => lanes(i.xl, w, (k) => { const x = get(i.a, k, w), y = get(i.b, k, w); return x > y === max ? x : y; }); }
  if (m === 'maxw' || m === 'minw') { const max = m === 'maxw'; return (i) => { const x = Ls(i.a, 0, 32), y = Ls(i.b, 0, 32); return x > y === max ? x : y; }; }
  // products: of the low lanes, twice as wide; the upper half of twice the product (two most negative numbers saturate)
  if ((q = /^([su])mul(x?)(8|16)$/.exec(m))) { const w = Number(q[3]), get = q[1] === 'u' ? L : Ls, x = q[2] ? 1 : 0; return (i) => lanes(64, 2 * w, (k) => get(i.a, k, w) * get(i.b, k ^ x, w)); }
  if ((q = /^khm(x?)(8|16)$/.exec(m))) { const w = Number(q[2]), x = q[1] ? 1 : 0; return (i) => lanes(i.xl, w, (k) => satS(i, Ls(i.a, k, w) * Ls(i.b, k ^ x, w) >> B(w - 1), w)); }
  if ((q = /^([su])clip(8|16|32)$/.exec(m))) { const w = Number(q[2]), u = q[1] === 'u'; return (i) => lanes(i.xl, w, (k) => { const v = Ls(i.a, k, w), hi = ones(i.imm), lo = u ? 0n : -hi - 1n; if (v > hi) { i.ov = true; return hi; } if (v < lo) { i.ov = true; return lo; } return v; }); }
  if ((q = /^cl([rzo])s?(8|16|32)$/.exec(m))) { const w = Number(q[2]), t = q[1]; return (i) => lanes(i.xl, w, (k) => { const v = L(i.a, k, w), neg = v >> B(w - 1) === 1n, inv = ~v & ones(w); return B(t === 'z' ? bits(v, w) : t === 'o' ? bits(inv, w) : bits(neg ? inv : v, w) - 1); }); }
  if ((q = /^kabs(8|16|32)$/.exec(m))) { const w = Number(q[1]); return (i) => lanes(i.xl, w, (k) => { const v = Ls(i.a, k, w); return v < 0n ? satS(i, -v, w) : v; }); }
  if (m === 'kabsw') return (i) => { const v = Ls(i.a, 0, 32); return v < 0n ? satS(i, -v, 32) : v; };
  if (m === 'swap8') return (i) => lanes(i.xl, 8, (k) => L(i.a, k ^ 1, 8)); if (m === 'swap16') return (i) => lanes(i.xl, 16, (k) => L(i.a, k ^ 1, 16));
  if ((q = /^([sz])unpkd8([123])([012])$/.exec(m))) { const get = q[1] === 's' ? Ls : L, up = Number(q[2]), low = Number(q[3]); return (i) => lanes(i.xl, 16, (k) => get(i.a, (k & ~1) * 2 + (k & 1 ? up : low), 8)); }
  if (m === 'insb') return (i) => { const s = B(8 * (i.imm & i.xl / 8 - 1)); return i.d & ~(255n << s) | (i.a & 255n) << s; };
  if ((q = /^pk([bt])([bt])(16|32)$/.exec(m))) { const w = Number(q[3]), [x, y] = HALF[q[1] + q[2]]; return (i) => lanes(i.xl, w, (k) => (k & 1 ? L(i.a, k - 1 + x, w) : L(i.b, k + y, w))); }
  // words by words: the upper 32 bits (or 33, saturated), rounded with .u, added to rd or taken from it
  if ((q = /^(smmul|kwmmul|kmmac|kmmsb)(\.u)?$/.exec(m))) { const [, op, u] = q; return (i) => lanes(i.xl, 32, (k) => {
    const p = Ls(i.a, k, 32) * Ls(i.b, k, 32); if (op === 'kwmmul') return satS(i, (u && p !== 1n << 62n ? p + (1n << 30n) : p) >> 31n, 32); const h = (u ? p + (1n << 31n) : p) >> 32n, d = Ls(i.d, k, 32); return op === 'smmul' ? h : satS(i, op === 'kmmac' ? d + h : d - h, 32); }); }
  // words by halfwords: the upper 32 bits of 48 (2: of twice the product, saturated)
  if ((q = /^(smmw|kmmaw|kmmw)([bt])(2?)(\.u)?$/.exec(m))) { const [, op, half, two, u] = q, h = half === 't' ? 1 : 0, s = two ? 15n : 16n; return (i) => lanes(i.xl, 32, (k) => {
    const a = Ls(i.a, k, 32), b = Ls(i.b, 2 * k + h, 16), p = a * b; let v = (u ? p + (1n << s - 1n) : p) >> s; if (two && a === -(1n << 31n) && b === -(1n << 15n)) { i.ov = true; v = ones(31); } return op === 'kmmaw' ? satS(i, Ls(i.d, k, 32) + v, 32) : v; }); }
  // products of halves (halfwords in words, or words): alone, or added to rd
  if ((q = /^(smbb|smbt|smtt)(16|32)$/.exec(m))) { const h = Number(q[2]), [x, y] = HALF[q[1].slice(2)]; return (i) => lanes(i.xl, 2 * h, (k) => Ls(i.a, 2 * k + x, h) * Ls(i.b, 2 * k + y, h)); }
  if ((q = /^kma(bb|bt|tt)(32)?$/.exec(m))) { const h = q[2] ? 32 : 16, [x, y] = HALF[q[1]]; return (i) => lanes(i.xl, 2 * h, (k) => satS(i, Ls(i.d, k, 2 * h) + Ls(i.a, 2 * k + x, h) * Ls(i.b, 2 * k + y, h), 2 * h)); }
  // two products: kind says which halves, and which sign the lower one has
  if ((q = /^(kmda|kmxda|smds|smdrs|smxds|kmada|kmaxda|kmads|kmadrs|kmaxds|kmsda|kmsxda)(32)?$/.exec(m))) { const h = q[2] ? 32 : 16, f = pair(q[1]); return (i) => lanes(i.xl, 2 * h, (k) => satS(i, (f.add ? Ls(i.d, k, 2 * h) : 0n) + f.of(i, k, h), 2 * h)); }
  // 64-bit sums of what each word gives
  if ((q = /^smal(bb|bt|tt)$/.exec(m))) { const [x, y] = HALF[q[1]]; return (i) => { let r = i.d; for (let k = 0; k < i.xl / 32; k++) r += Ls(i.a, 2 * k + x, 16) * Ls(i.b, 2 * k + y, 16); return U(r, 64); }; }
  if ((q = /^sm(al|sl)(da|xda|ds|drs|xds)$/.exec(m))) { const f = pair(q[1] === 'sl' ? `kms${q[2]}` : { da: 'kmada', xda: 'kmaxda', ds: 'kmads', drs: 'kmadrs', xds: 'kmaxds' }[q[2]]!); return (i) => { let r = i.d; for (let k = 0; k < i.xl / 32; k++) r += f.of(i, k, 16); return U(r, 64); }; }
  if (m === 'smal') return (i) => { let r = i.a; for (let k = 0; k < i.xl / 32; k++) r += Ls(i.b, 2 * k, 16) * Ls(i.b, 2 * k + 1, 16); return U(r, 64); };
  if ((q = /^(s|u|k|uk)m([as])r64$/.exec(m))) { const get = q[1][0] === 'u' ? L : Ls, sub = q[2] === 's', sat = q[1] === 'k' ? satS : q[1] === 'uk' ? satU : null; return (i) => { let r = q![1][0] === 'u' ? U(i.d, 64) : S(i.d, 64); for (let k = 0; k < i.xl / 32; k++) { const p = get(i.a, k, 32) * get(i.b, k, 32); r += sub ? -p : p; } return U(sat ? sat(i, r, 64) : r, 64); }; }
  if (m === 'mulr64') return (i) => L(i.a, 0, 32) * L(i.b, 0, 32); if (m === 'mulsr64') return (i) => U(Ls(i.a, 0, 32) * Ls(i.b, 0, 32), 64);
  if (m === 'maddr32' || m === 'msubr32') { const sub = m === 'msubr32'; return (i) => { const p = L(i.a, 0, 32) * L(i.b, 0, 32); return S(sub ? i.d - p : i.d + p, 32); }; }
  // four products of bytes added to each word; absolute differences of bytes
  if ((q = /^([us])maqa(\.su)?$/.exec(m))) { const ga = q[1] === 'u' ? L : Ls, gb = q[1] === 'u' || q[2] ? L : Ls; return (i) => lanes(i.xl, 32, (k) => { let r = L(i.d, k, 32); for (let j = 0; j < 4; j++) r += ga(i.a, 4 * k + j, 8) * gb(i.b, 4 * k + j, 8); return r; }); }
  if (m === 'pbsad' || m === 'pbsada') { const add = m === 'pbsada'; return (i) => { let r = add ? i.d : 0n; for (let k = 0; k < i.xl / 8; k++) { const x = L(i.a, k, 8) - L(i.b, k, 8); r += x < 0n ? -x : x; } return r; }; }
  // products of halfwords as fractions: doubled and saturated, or their upper half
  if ((q = /^kd(ma?)(bb|bt|tt)(16)?$/.exec(m))) { const [x, y] = HALF[q[2]], add = q[1] === 'ma', all = !!q[3], one = (i: In, k: number) => { const v = satS(i, 2n * Ls(i.a, 2 * k + x, 16) * Ls(i.b, 2 * k + y, 16), 32); return add ? satS(i, Ls(i.d, k, 32) + v, 32) : v; }; return (i) => (all ? lanes(i.xl, 32, (k) => one(i, k)) : one(i, 0)); }
  if ((q = /^khm(bb|bt|tt)(16)?$/.exec(m))) { const [x, y] = HALF[q[1]], all = !!q[2], one = (i: In, k: number) => satS(i, Ls(i.a, 2 * k + x, 16) * Ls(i.b, 2 * k + y, 16) >> 15n, 16); return (i) => (all ? lanes(i.xl, 32, (k) => one(i, k)) : one(i, 0)); }
  if (m === 'ave') return (i) => S(i.a, i.xl) + S(i.b, i.xl) + 1n >> 1n;
  if (m === 'bitrev' || m === 'bitrevi') { const imm = m === 'bitrevi'; return (i) => { const msb = (imm ? i.imm : Number(U(i.b, 32))) & i.xl - 1; let r = 0n; for (let k = 0; k <= msb; k++) r = r << 1n | i.a >> B(k) & 1n; return r; }; }
  if (m === 'wext' || m === 'wexti') { const imm = m === 'wexti'; return (i) => S(i.a >> B((imm ? i.imm : Number(U(i.b, 32))) & 31), 32); }
  // T-Head and Andes: a byte of ones for each byte of zeros; the first byte that..., as a number from the end of the register
  if (m === 'th.tstnbz') return (i) => lanes(i.xl, 8, (k) => (L(i.a, k, 8) ? 0n : 255n));
  if (m === 'th.revw') return (i) => S(lanes(32, 8, (k) => L(i.a, 3 - k, 8)), 32);
  if ((q = /^nds\.(ffb|ffzmism|ffmism|flmism)$/.exec(m))) { const op = q[1]; return (i) => { const n = i.xl / 8, hit = (k: number) => { const x = L(i.a, k, 8), y = L(i.b, k, 8); return op === 'ffb' ? x === L(i.b, 0, 8) : x !== y || op === 'ffzmism' && x === 0n; }; for (let j = 0; j < n; j++) { const k = op === 'flmism' ? n - 1 - j : j; if (hit(k)) return B(k - n); } return 0n; }; }
  return null;
}
/** The two products of each word (or doubleword) in the names: d straight, x crossed; s a difference, rs the opposite one. */
function pair(name: string): { add: boolean; of: (i: In, k: number, h: number) => bigint } {
  const n = name.replace(/^km|^sm/, ''), x = n.includes('x') ? 1 : 0, add = /^kma|^kms/.test(name), neg = name.startsWith('kms');
  const kind = n.endsWith('drs') ? -1 : n.endsWith('ds') ? 1 : 0;
  return { add, of: (i, k, h) => { const hi = Ls(i.a, 2 * k + 1, h) * Ls(i.b, 2 * k + 1 - x, h), lo = Ls(i.a, 2 * k, h) * Ls(i.b, 2 * k + x, h), r = kind === 0 ? hi + lo : kind === 1 ? hi - lo : lo - hi; return neg ? -r : r; } };
}
const known = new Map<string, Fn | null>();
const lookup = (m: string): Fn | null => { let f = known.get(m); if (f === undefined) known.set(m, (f = find(m))); return f; };

export interface PackedHost { x(n: number): bigint; setX(n: number, v: bigint): void; saturated(): void; stop(why: string): never }
/** What the instruction w of name m does, or null when it is not computed here. */
export function packedPlan(h: PackedHost, w: number, m: string, xl: number): (() => void) | null {
  if (m === 'bpick') return null; const f = lookup(m); if (!f) return null;
  const rd = w >> 7 & 31, rs1 = w >> 15 & 31, rs2 = w >> 20 & 31, narrow = xl === 32, p = onPairs(m), pd = narrow && (p ? p.d : WIDE.test(m)), pa = narrow && (p ? p.a : WIDE2.test(m) || WIDE1.test(m)), pb = narrow && (p ? p.b : WIDE2.test(m)), wide = p ? 64 : xl;
  // the immediate starts at bit 20: 3, 4, 5 or 6 bits, which the operation keeps
  const imm = immediate(p ? m.slice(1) : m, w), get = (r: number, wide: boolean) => (wide ? (r ? h.x(r + 1) << 32n | h.x(r) : 0n) : h.x(r));
  if (pd && rd & 1 || pa && rs1 & 1 || pb && rs2 & 1) return () => h.stop(`trap instruction (${m}: a pair of registers starts with an even one)`);
  return () => { const i: In = { d: get(rd, pd), a: get(rs1, pa), b: get(rs2, pb), imm, xl: wide, ov: false }, r = f(i); if (rd) { h.setX(rd, U(r, xl)); if (pd) h.setX(rd + 1, U(r >> 32n, 32)); } if (i.ov) h.saturated(); };
}
/** Bits 20 and up, as many as the immediate of m has. */
function immediate(m: string, w: number): number {
  const v = w >>> 20 & 63; if (m === 'bitrevi' || m === 'srai.u') return v; if (m === 'xl.bitrev') return w >>> 20 & 127; const q = /^(?:k?slli|srli|srai|sclip|uclip)(8|16|32)/.exec(m); return v & (q ? Number(q[1]) - 1 : m === 'insb' ? 7 : 31);
}
