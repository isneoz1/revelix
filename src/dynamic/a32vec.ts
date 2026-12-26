// 32-bit Arm (AArch32): Advanced SIMD, floating-point, cryptographic and saturating instructions, computed from the text
// of the instruction. The published grammar leaves out what some of these operations need (the size and polynomial of a
// CRC, a sum taken in 32 bits before it is saturated, the second register written by vtrn, vzip and vuzp); the text always
// carries the types, the registers, the elements and the immediates. Semantics follow the Arm Architecture Reference
// Manual for AArch32. Advanced SIMD floating point uses the standard FPSCR value (flush to zero, default NaN, round to
// nearest); scalar floating point reads FPSCR (FZ, DN, and the rounding mode of the conversions and of the roundings
// to an integral value that use it; arithmetic rounds to nearest, AHP is not modelled). Floating-point instructions the
// grammar writes without a special operation but not exactly (fused multiply-adds rounded twice, conversions to an
// integer that do not saturate, vcvtr truncating, NaNs without their payload) are computed here too (A32_INLINE): the
// emulator runs their plan at their first floating-point operation, after the condition of the instruction.
// Operations shared with AArch64 come from its table (a64vec.ts).
import { a64Op, armFloat, bf16Of, isNan, join, lane, MK, opd, operands, signBit, sx, type Opd, type Plan } from './a64vec.ts';
import { abs, bytes, CASTAGNOLI, count, crc, fromFloat, rounded, satS, satU, toFloat, zeros } from './simd.ts';

/** First special operation of an instruction computed here (names of the 32-bit Arm grammar). */
export const A32_OPS = /^(?:Vector|FloatVector|vectorFused|Polynomial|SatQ|AES|SHA|vrev|Bfloat|FloatCompare|FloatSingleToBFloat16|FloatTo(?:Signed|Unsigned)Round|FPMaxNum|FPMinNum|FPRoundInt|FPToFixed|FixedToFP|(?:Un)?[sS]ignedSaturate|(?:Un)?[sS]ignedDoesSaturate|Absolute|Crc32Calc)/;

type Floats = ReturnType<typeof armFloat>;
/** Advanced SIMD: the standard FPSCR value. */
const NEON = armFloat(true, true);
const VFP = [armFloat(false, false), armFloat(false, true), armFloat(true, false), armFloat(true, true)];
/** Scalar floating point by FPSCR.FZ (bit 24) and FPSCR.DN (bit 25). */
const vfp = (fpscr: bigint): Floats => VFP[Number(fpscr >> 24n & 1n) * 2 + Number(fpscr >> 25n & 1n)];
/** FPSCR.RMode (bits 23–22: nearest, +∞, −∞, zero) as a mode of rounded() and toFixed(): 0 nearest, 2 up, 1 down, 3 zero. */
const rmode = (fpscr: bigint): number => [0, 2, 1, 3][Number(fpscr >> 22n & 3n)];
const M16 = MK(16), M32 = MK(32), M64 = MK(64);

// ---------------------------------------------------------------------------------------------- operands
/** Operand of the text: D, Q or S register, element of a D or S register, core register, immediate, list of D registers, shift. */
interface A { k: 'd' | 'q' | 's' | 'e' | 'r' | 'i' | 'l' | 'sh'; n: number; x: number; s: boolean; imm: bigint; list: number[]; reg: string; op: string }
const mk = (k: A['k'], p: Partial<A> = {}): A => ({ k, n: 0, x: 0, s: false, imm: 0n, list: [], reg: '', op: '', ...p });
function arg(t: string): A | null {
  t = t.trim().toLowerCase(); let m: RegExpMatchArray | null;
  if ((m = t.match(/^\{(.*)\}$/))) {
    const list: number[] = [];
    for (const r of m[1].split(',')) { const x = r.trim().match(/^d(\d+)(?:\s*-\s*d(\d+))?$/); if (!x) return null; for (let i = Number(x[1]); i <= Number(x[2] ?? x[1]); i++) list.push(i); }
    return list.length && list.length <= 4 ? mk('l', { list }) : null;
  }
  if ((m = t.match(/^([dqs])(\d+)$/))) return mk(m[1] as 'd' | 'q' | 's', { n: Number(m[2]) });
  if ((m = t.match(/^([ds])(\d+)\[(0x[0-9a-f]+|\d+)\]$/))) return mk('e', { n: Number(m[2]), x: Number(m[3]), s: m[1] === 's' });
  // the program counter as an operand of these instructions is unpredictable: not computed
  if (/^(r\d+|sp|lr)$/.test(t)) return mk('r', { reg: t });
  if ((m = t.match(/^#(-?)(0x[0-9a-f]+|\d+)$/))) return mk('i', { imm: (m[1] ? -1n : 1n) * BigInt(m[2]) });
  if ((m = t.match(/^(lsl|asr)\s*#(0x[0-9a-f]+|\d+)$/))) return mk('sh', { op: m[1], imm: BigInt(m[2]) });
  return null;
}
const regs = (p: A): string[] => (p.k === 'd' ? [`d${p.n}`] : p.k === 'q' ? [`d${2 * p.n}`, `d${2 * p.n + 1}`] : p.k === 's' ? [`s${p.n}`] : p.k === 'e' ? [p.s ? `s${p.n}` : `d${p.n}`] : p.k === 'l' ? p.list.map((i) => `d${i}`) : p.k === 'r' ? [p.reg] : []);
/** Bytes of a register operand. */
const size = (p?: A): number => (p?.k === 'q' ? 16 : p?.k === 'd' ? 8 : p?.k === 's' || p?.k === 'r' ? 4 : p?.k === 'e' ? (p.s ? 4 : 8) : 0);
function value(p: A, g: (r: string) => bigint): bigint {
  if (p.k === 'q') return g(`d${2 * p.n}`) & M64 | (g(`d${2 * p.n + 1}`) & M64) << 64n;
  if (p.k === 'i') return p.imm;
  const r = regs(p)[0]; return r ? g(r) & MK(8 * size(p)) : 0n;
}
const write = (p: A, r: bigint): [string, bigint][] => (p.k === 'q' ? [[`d${2 * p.n}`, r & M64], [`d${2 * p.n + 1}`, r >> 64n & M64]] : p.k === 'd' || p.k === 's' || p.k === 'r' ? [[regs(p)[0], r & MK(8 * size(p))]] : []);

// ---------------------------------------------------------------------------------------------- the instruction
/** Instruction being computed: mnemonic without its types, the types, operands, their values, FPSCR, the Q flag. */
interface C { b: string; t: { c: string; w: number }[]; o: A[]; v: (k: number) => bigint; list: (k: number) => bigint[]; fpscr: bigint; Q: bigint }
/** Elements of operand k, w bytes each, n of them (an element operand repeats its element). */
function els(c: C, k: number, w: number, n: number, signed = false): bigint[] {
  const p = c.o[k]; if (!p) return [];
  const f = (y: bigint) => (signed ? sx(y, w) : y);
  if (p.k === 'e') return Array<bigint>(n).fill(f(lane(c.v(k), w, p.x)));
  const v = c.v(k); return Array.from({ length: n }, (_, i) => f(lane(v, w, i)));
}
/** The AArch64 operation of the same meaning: destination elements of W bytes, the sources' given in src (by operand). */
function viaA64(c: C, name: string, W: number, src: number[] = [], F: Floats = NEON): bigint | null {
  const f = a64Op(name), d = c.o[0]; if (!f || !d || !W) return null;
  const o: Opd[] = c.o.map((p, k) => { const w = src[k] ?? W; return p.k === 'e' ? opd('e', { n: k, w, x: p.x }) : p.k === 'i' ? opd('i', { imm: p.imm }) : opd('v', { n: k, w, c: Math.max(1, size(p) / w) }); });
  return f({ m: name, o, hi: false, W, C: Math.max(1, size(d) / W), v: (k) => c.v(k), list: (k) => c.list(k), F, rm: 0, fz: true, dn: true });
}
const clamp = (x: bigint, lo: bigint, hi: bigint): bigint => (x < lo ? lo : x > hi ? hi : x);
const ones = (w: number) => MK(8 * w);

// ---------------------------------------------------------------------------------------------- floating-point conversions
/** Half precision from single (standard FPSCR: flushed source, default NaN, nearest). */
const halfOf = (v: bigint, F: Floats): bigint => (isNan(v, 4) ? 0x7e00n : fromFloat(F.val(v, 4), 2));
/** Single precision from half: exact; a NaN gives the default NaN (dn) or the same NaN, quiet. */
const singleOf = (h: bigint, dn: boolean): bigint => (isNan(h, 2) ? (dn ? 0x7fc00000n : (h & 0x8000n) << 16n | 0x7fc00000n | (h & 0x1ffn) << 13n) : fromFloat(toFloat(h, 2), 4));

/** Integer i × 2^−fbits in a format of w bytes, by rounding mode, flushed as the rules say. */
const fromFixed = (F: Floats, i: bigint, fbits: number, w: number, mode: number): bigint => (i ? F.out(rounded(i, -fbits, w, mode), w) : 0n);
/** VFP integer or fixed-point source in the low bits of a register. */
const intIn = (v: bigint, w: number, signed: boolean): bigint => (signed ? sx(v, w) : v & ones(w));

// ---------------------------------------------------------------------------------------------- tables
/** Integer operations with every operand of the same arrangement: AArch64 name after the sign letter, allowed element sizes. */
const SAME: Record<string, [string, number[]]> = {
  vqadd: ['qadd', [1, 2, 4, 8]], vqsub: ['qsub', [1, 2, 4, 8]], vhadd: ['hadd', [1, 2, 4]], vhsub: ['hsub', [1, 2, 4]], vrhadd: ['rhadd', [1, 2, 4]],
  vabd: ['abd', [1, 2, 4]], vaba: ['aba', [1, 2, 4]], vmax: ['max', [1, 2, 4]], vmin: ['min', [1, 2, 4]], vpmax: ['maxp', [1, 2, 4]], vpmin: ['minp', [1, 2, 4]],
  vrshl: ['rshl', [1, 2, 4, 8]], vqshl: ['qshl', [1, 2, 4, 8]], vqrshl: ['qrshl', [1, 2, 4, 8]], vshr: ['shr', [1, 2, 4, 8]], vrshr: ['rshr', [1, 2, 4, 8]], vsra: ['sra', [1, 2, 4, 8]], vrsra: ['rsra', [1, 2, 4, 8]],
};
/** Widening: destination elements twice the size of the type. */
const LONG: Record<string, string> = { vabdl: 'abdl', vabal: 'abal', vmull: 'mull', vmlal: 'mlal', vmlsl: 'mlsl', vqdmull: 'qdmull', vqdmlal: 'qdmlal', vqdmlsl: 'qdmlsl' };
/** Narrowing: destination elements half the size of the type (the source's). */
const NARROW: Record<string, (su: string) => string> = {
  vshrn: () => 'shrn', vrshrn: () => 'rshrn', vqshrn: (s) => `${s}qshrn`, vqrshrn: (s) => `${s}qrshrn`, vqshrun: () => 'sqshrun', vqrshrun: () => 'sqrshrun',
  vmovn: () => 'xtn', vqmovn: (s) => `${s}qxtn`, vqmovun: () => 'sqxtun', vaddhn: () => 'addhn', vsubhn: () => 'subhn', vraddhn: () => 'raddhn', vrsubhn: () => 'rsubhn',
};
const DOT: Record<string, string> = { vsdot: 'sdot', vudot: 'udot', vusdot: 'usdot', vsudot: 'sudot' };
const MMLA: Record<string, string> = { vsmmla: 'smmla', vummla: 'ummla', vusmmla: 'usmmla' };
const CRYPTO = new Set(['aese', 'aesd', 'aesmc', 'aesimc', 'sha1c', 'sha1p', 'sha1m', 'sha256h', 'sha256h2', 'sha256su0', 'sha256su1']);
/** Rounding of vcvta, vcvtn, vcvtp, vcvtm as a mode of toFixed(): nearest away, nearest even, up, down. */
const ROUND: Record<string, number> = { a: 4, n: 0, p: 2, m: 1 };
/** Mnemonics computed here (a condition after one of them is taken off). */
const KNOWN = new Set([
  ...Object.keys(SAME), ...Object.keys(LONG), ...Object.keys(NARROW), ...Object.keys(DOT), ...Object.keys(MMLA), ...CRYPTO,
  'qadd', 'qsub', 'qdadd', 'qdsub', 'qadd8', 'qadd16', 'qsub8', 'qsub16', 'qasx', 'qsax', 'uqadd8', 'uqadd16', 'uqsub8', 'uqsub16', 'uqasx', 'uqsax',
  'ssat', 'usat', 'ssat16', 'usat16', 'usad8', 'usada8', 'crc32b', 'crc32h', 'crc32w', 'crc32cb', 'crc32ch', 'crc32cw',
  'vshl', 'vqshlu', 'vsri', 'vsli', 'vabs', 'vneg', 'vqabs', 'vqneg', 'vcls', 'vclz', 'vcnt', 'vrev16', 'vrev32', 'vrev64', 'vqdmulh', 'vqrdmulh', 'vqrdmlah', 'vqrdmlsh',
  'vpadd', 'vadd', 'vsub', 'vmul', 'vmla', 'vmls', 'vfma', 'vfms', 'vfnma', 'vfnms', 'vmaxnm', 'vminnm', 'vrecpe', 'vrsqrte', 'vrecps', 'vrsqrts',
  'vceq', 'vcge', 'vcgt', 'vcle', 'vclt', 'vacge', 'vacgt', 'vtst', 'vbsl', 'vbit', 'vbif', 'vmovl', 'vshll', 'vaddl', 'vsubl', 'vaddw', 'vsubw', 'vpaddl', 'vpadal',
  'vtbl', 'vtbx', 'vtrn', 'vzip', 'vuzp', 'vcadd', 'vcmla', 'vdot', 'vmmla', 'vfmab', 'vfmat', 'vfmal', 'vfmsl',
  'vcvt', 'vcvta', 'vcvtn', 'vcvtp', 'vcvtm', 'vcvtr', 'vcvtb', 'vcvtt',
  'vrinta', 'vrintn', 'vrintp', 'vrintm', 'vrintz', 'vrintx', 'vrintr', 'vdiv', 'vsqrt', 'vnmul', 'vnmla', 'vnmls',
]);
/** Instructions computed here although the grammar has no special operation for them (see the head of this file). */
export const A32_INLINE = /^(?:vfn?m[as]|vn?ml[as]|vnmul|vadd|vsub|vmul|vdiv|vsqrt|vcvt[rbt]?)(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(?:\.|$)/;
const COND = /(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)$/;

// ---------------------------------------------------------------------------------------------- computation
function exec(c: C): [string, bigint][] | null {
  const { b, t, o } = c, d = o[0], T = t[0], W = T?.w ?? 0, L = T?.c ?? '', su = L === 'u' ? 'u' : 's', int = /^[sui]?$/.test(L);
  const put = (r: bigint | null): [string, bigint][] | null => (r === null ? null : write(d, r));
  const reg3 = o.length === 3 && o.every((p) => p.k === 'r');
  let m: RegExpMatchArray | null;

  // core registers: saturating arithmetic (Q flag), saturation, sum of absolute differences, CRC
  if (/^qd?(add|sub)$/.test(b)) {
    if (!reg3) return null;
    let sat = false; const S = (x: bigint) => { const y = satS(x, 4); if (y !== x) sat = true; return y; };
    const rm = sx(c.v(1), 4), rn = sx(c.v(2), 4), dn = b[1] === 'd' ? S(2n * rn) : rn, r = S(b.endsWith('add') ? rm + dn : rm - dn);
    return [...write(d, r), ['Q', sat ? 1n : c.Q]];
  }
  if ((m = b.match(/^(u?)q(add|sub|asx|sax)(8|16)?$/))) {
    if (!reg3) return null;
    const u = !!m[1], w = m[3] === '8' ? 1 : 2, a = els(c, 1, w, 4 / w, !u), x = els(c, 2, w, 4 / w, !u), s = (y: bigint) => (u ? satU(y, w) : satS(y, w));
    const r = m[2] === 'add' ? a.map((y, i) => s(y + x[i])) : m[2] === 'sub' ? a.map((y, i) => s(y - x[i])) : m[2] === 'asx' ? [s(a[0] - x[1]), s(a[1] + x[0])] : [s(a[0] + x[1]), s(a[1] - x[0])];
    return write(d, join(r, w));
  }
  if ((m = b.match(/^([su])sat(16)?$/))) {
    if (o.length < 3 || d.k !== 'r' || o[1].k !== 'i' || o[2].k !== 'r') return null;
    const signed = m[1] === 's', bits = Number(o[1].imm), h = !!m[2], top = h ? 16 : 32;
    if (signed ? !(bits >= 1 && bits <= top) : !(bits >= 0 && bits < top)) return null;
    const [lo, hi] = signed ? [-(1n << BigInt(bits - 1)), (1n << BigInt(bits - 1)) - 1n] : [0n, (1n << BigInt(bits)) - 1n];
    let x = h ? els(c, 2, 2, 2, true) : [sx(c.v(2), 4)];
    const sh = o[3];
    if (sh) { if (h || sh.k !== 'sh') return null; const k = Number(sh.imm); x = [sh.op === 'lsl' ? sx(x[0] << BigInt(k), 4) : x[0] >> BigInt(k || 32)]; }
    const r = x.map((y) => clamp(y, lo, hi)), sat = r.some((y, i) => y !== x[i]);
    return [...write(d, join(r, h ? 2 : 4)), ['Q', sat ? 1n : c.Q]];
  }
  if (b === 'usad8' || b === 'usada8') {
    if (o.length !== (b === 'usada8' ? 4 : 3) || o.some((p) => p.k !== 'r')) return null;
    const x = els(c, 1, 1, 4), y = els(c, 2, 1, 4); let s = x.reduce((a, v, i) => a + abs(v - y[i]), 0n);
    if (b === 'usada8') s += c.v(3);
    return write(d, s & M32);
  }
  if ((m = b.match(/^crc32(c?)([bhw])$/))) return reg3 ? write(d, crc(c.v(1), bytes(c.v(2), { b: 1, h: 2, w: 4 }[m[2]] ?? 4), m[1] ? CASTAGNOLI : 0xedb88320)) : null;

  if (!d || (d.k !== 'd' && d.k !== 'q' && d.k !== 's')) return null;
  const N = size(d), Q = d.k === 'q', n = W ? N / W : 0;
  const scalarFp = d.k === 's' || o.some((p) => p.k === 's') || t.some((x) => x.c === 'f' && x.w === 8);

  // conversions
  if ((m = b.match(/^vcvt([anpmrbt]?)$/))) {
    const [to, from] = t; if (!to || !from) return null;
    const r = m[1], F = scalarFp ? vfp(c.fpscr) : NEON;
    if (r === 'b' || r === 't') {
      const old = c.v(0) & M32, top = r === 't', rm = rmode(c.fpscr);
      if (to.c === 'bf') {
        if (from.c !== 'f' || from.w !== 4 || d.k !== 's') return null;
        const h = bf16Of(c.v(1), (c.fpscr >> 24n & 1n) === 1n, (c.fpscr >> 25n & 1n) === 1n, rm);
        return write(d, top ? old & M16 | h << 16n : old & 0xffff0000n | h);
      }
      // half precision in the bottom or top half of Sd (the other half kept) or of Sm; FPSCR.AHP (alternative half
      // precision) is not modelled: the p-code runs then
      if (to.c !== 'f' || from.c !== 'f' || c.fpscr >> 26n & 1n || o.length !== 2) return null;
      if (from.w === 2 && o[1].k === 's' && (to.w === 4 ? d.k === 's' : to.w === 8 && d.k === 'd')) return put(F.convert(c.v(1) >> (top ? 16n : 0n) & M16, 2, to.w, rm));
      if (to.w === 2 && d.k === 's' && (from.w === 4 ? o[1].k === 's' : from.w === 8 && o[1].k === 'd')) { const h = F.convert(c.v(1) & ones(from.w), from.w, 2, rm); return write(d, top ? old & M16 | h << 16n : old & 0xffff0000n | h); }
      return null;
    }
    if (!scalarFp) {
      // Advanced SIMD: between floating point and integer (or fixed point), half and single, bfloat16 from single
      if (to.c === 'f' && from.c === 'f' && to.w === 2 && from.w === 4 && d.k === 'd' && o[1]?.k === 'q' && !r) return put(join(els(c, 1, 4, 4).map((y) => halfOf(y, F)), 2));
      if (to.c === 'f' && from.c === 'f' && to.w === 4 && from.w === 2 && Q && o[1]?.k === 'd' && !r) return put(join(els(c, 1, 2, 4).map((y) => singleOf(y, true)), 4));
      if (to.c === 'bf' && from.c === 'f' && from.w === 4 && d.k === 'd' && o[1]?.k === 'q' && !r) return put(join(els(c, 1, 4, 4).map((y) => bf16Of(y, true, true, 0)), 2));
      if (to.w !== from.w || (to.w !== 2 && to.w !== 4) || size(o[1]) !== N) return null;
      const fb = o[2]?.k === 'i' ? Number(o[2].imm) : 0; if (!(fb >= 0 && fb <= 8 * to.w)) return null;
      if (from.c === 'f' && (to.c === 's' || to.c === 'u')) {
        if (!r) return put(viaA64(c, to.c === 's' ? 'fcvtzs' : 'fcvtzu', to.w));
        const mode = ROUND[r]; if (mode === undefined || fb) return null;
        return put(join(els(c, 1, from.w, n).map((y) => F.toFixed(y, from.w, 0, to.c === 'u', to.w, mode)), to.w));
      }
      if (to.c === 'f' && (from.c === 's' || from.c === 'u') && !r) return put(viaA64(c, from.c === 's' ? 'scvtf' : 'ucvtf', to.w));
      return null;
    }
    // floating point (FPSCR): fixed point in place, integer and floating point, by rounding
    const toInt = to.c === 's' || to.c === 'u', fromInt = from.c === 's' || from.c === 'u', fb = o.length === 3 && o[2].k === 'i' ? Number(o[2].imm) : -1;
    if (fb >= 0) {
      if (r || !(fb <= 8 * (toInt ? to.w : from.w))) return null;
      if (toInt && from.c === 'f') { const x = F.toFixed(c.v(1) & ones(from.w), from.w, fb, to.c === 'u', to.w, 3); return put(to.c === 's' ? sx(x, to.w) & ones(size(d)) : x); }
      if (fromInt && to.c === 'f') return put(fromFixed(F, intIn(c.v(1), from.w, from.c === 's'), fb, to.w, 0));
      return null;
    }
    if (o.length !== 2) return null;
    if (to.c === 'f' && from.c === 'f' && to.w !== from.w && !r) return put(F.convert(c.v(1) & ones(from.w), from.w, to.w, rmode(c.fpscr)));
    if (toInt && from.c === 'f' && to.w === 4) {
      const mode = r === 'r' ? rmode(c.fpscr) : r ? ROUND[r] : 3; if (mode === undefined) return null;
      return put(F.toFixed(c.v(1) & ones(from.w), from.w, 0, to.c === 'u', 4, mode));
    }
    if (fromInt && to.c === 'f' && from.w === 4 && !r) return put(fromFixed(F, intIn(c.v(1), 4, from.c === 's'), 0, to.w, rmode(c.fpscr)));
    return null;
  }

  // rounding to an integral value in floating point: Advanced SIMD by element (vrintx to nearest), floating point by FPSCR
  if ((m = b.match(/^vrint([anpmzxr])$/))) {
    if (L !== 'f' || o.length !== 2 || size(o[1]) !== N || !(W === 2 || W === 4 || (W === 8 && scalarFp)) || (m[1] === 'r' && !scalarFp)) return null;
    const mode = m[1] === 'x' || m[1] === 'r' ? (scalarFp ? rmode(c.fpscr) : 0) : ROUND[m[1]] ?? 3;
    if (scalarFp) return put(vfp(c.fpscr).roundInt(c.v(1) & ones(W), W, mode));
    return put(join(els(c, 1, W, n).map((y) => NEON.roundInt(y, W, mode)), W));
  }

  // scalar floating point (FPSCR)
  if (scalarFp) {
    if ((b === 'vmaxnm' || b === 'vminnm') && L === 'f' && o.length === 3 && (W === 8 ? d.k === 'd' : d.k === 's')) {
      const F = vfp(c.fpscr); return put(F.maxmin(c.v(1) & ones(W), c.v(2) & ones(W), W, b === 'vmaxnm', true));
    }
    if ((b === 'vfmal' || b === 'vfmsl') && L === 'f' && W === 2 && d.k === 'd') return fml(c, b === 'vfmsl', 2);
    // arithmetic by FPSCR, NaNs with their payload. vmla, vmls, vnmla, vnmls: a product, then a sum (two roundings);
    // vfma, vfms, vfnma, vfnms: rounded once. vmls, vnmla negate the product, vnmla, vnmls, vfnma, vfnms the
    // destination, vfms, vfnma the first factor (FPNeg: the sign bit, of a NaN too). Half precision clears the upper half.
    if (L === 'f' && (W === 8 ? o.every((p) => p.k === 'd') : (W === 4 || W === 2) && o.every((p) => p.k === 's'))) {
      const F = vfp(c.fpscr), S = 1n << BigInt(8 * W - 1), k = ones(W), a = c.v(0) & k, x = c.v(1) & k, y = c.v(2) & k;
      if (o.length === 2 && b === 'vsqrt') return put(F.sqrt(x, W));
      if (o.length === 3) switch (b) {
        case 'vadd': return put(F.add(x, y, W));
        case 'vsub': return put(F.sub(x, y, W));
        case 'vmul': return put(F.mul(x, y, W));
        case 'vdiv': return put(F.div(x, y, W));
        case 'vnmul': return put(F.mul(x, y, W) ^ S);
        case 'vmla': return put(F.add(a, F.mul(x, y, W), W));
        case 'vmls': return put(F.add(a, F.mul(x, y, W) ^ S, W));
        case 'vnmla': return put(F.add(a ^ S, F.mul(x, y, W) ^ S, W));
        case 'vnmls': return put(F.add(a ^ S, F.mul(x, y, W), W));
        case 'vfma': case 'vfms': case 'vfnma': case 'vfnms': return put(F.mulAdd(b === 'vfnma' || b === 'vfnms' ? a ^ S : a, b === 'vfms' || b === 'vfnma' ? x ^ S : x, y, W));
      }
    }
    return null;
  }

  // bitwise selects (no type)
  if (b === 'vbsl' || b === 'vbit' || b === 'vbif') {
    if (o.length !== 3 || size(o[1]) !== N || size(o[2]) !== N) return null;
    const x = c.v(0), y = c.v(1), z = c.v(2), all = ones(N);
    return put(b === 'vbsl' ? x & y | ~x & all & z : b === 'vbit' ? x & ~z & all | y & z : x & z | y & ~z & all);
  }
  // table lookup
  if (b === 'vtbl' || b === 'vtbx') {
    if (W !== 1 || d.k !== 'd' || o[1]?.k !== 'l' || o[2]?.k !== 'd') return null;
    const tab = c.list(1), idx = els(c, 2, 1, 8), old = els(c, 0, 1, 8);
    return put(join(idx.map((j, i) => (j < BigInt(8 * tab.length) ? lane(tab[Number(j) >> 3], 1, Number(j) & 7) : b === 'vtbx' ? old[i] : 0n)), 1));
  }
  // transpose, interleave, de-interleave: both registers written
  if (b === 'vtrn' || b === 'vzip' || b === 'vuzp') {
    const e = o[1]; if (!e || e.k !== d.k || o.length !== 2 || ![1, 2, 4].includes(W) || (b !== 'vtrn' && !Q && W === 4)) return null;
    const x = els(c, 0, W, n), y = els(c, 1, W, n); let p: bigint[], q: bigint[];
    if (b === 'vtrn') { p = x.map((v, i) => (i % 2 ? y[i - 1] : v)); q = y.map((v, i) => (i % 2 ? v : x[i + 1])); }
    else if (b === 'vzip') { const z = x.flatMap((v, i) => [v, y[i]]); p = z.slice(0, n); q = z.slice(n); }
    else { const z = [...x, ...y]; p = z.filter((_, i) => i % 2 === 0); q = z.filter((_, i) => i % 2 === 1); }
    return [...write(d, join(p, W)), ...write(e, join(q, W))];
  }
  if (CRYPTO.has(b)) return put(viaA64(c, b, b.startsWith('aes') ? 1 : 4));
  if (DOT[b]) return W === 1 ? put(viaA64(c, DOT[b], 4, [4, 1, 1])) : null;
  if (MMLA[b]) return W === 1 && Q && o.every((p) => p.k === 'q') ? put(viaA64(c, MMLA[b], 4, [4, 1, 1])) : null;
  if (L === 'bf') {
    if (b === 'vdot' && W === 2) return put(viaA64(c, 'bfdot', 4, [4, 2, 2]));
    if (b === 'vmmla' && Q && o.every((p) => p.k === 'q')) return put(viaA64(c, 'bfmmla', 4, [4, 2, 2]));
    if ((b === 'vfmab' || b === 'vfmat') && Q && o[1]?.k === 'q') return put(viaA64(c, b === 'vfmab' ? 'bfmlalb' : 'bfmlalt', 4, [4, 2, 2]));
    return null;
  }
  if (b === 'vfmal' || b === 'vfmsl') return L === 'f' && W === 2 && Q ? fml(c, b === 'vfmsl', 4) : null;

  // floating point, Advanced SIMD
  if (L === 'f') {
    const F = NEON; if (W !== 2 && W !== 4) return null;
    const a = els(c, 1, W, n), x = o[2]?.k === 'i' ? [] : els(c, 2, W, n), S = signBit(W), ALL = ones(W), each = (f: (y: bigint, z: bigint, i: number) => bigint) => put(join(a.map((y, i) => f(y, x[i], i)), W));
    const acc = els(c, 0, W, n);
    switch (b) {
      case 'vadd': return each((y, z) => F.add(y, z, W));
      case 'vsub': return each((y, z) => F.sub(y, z, W));
      case 'vmul': return each((y, z) => F.mul(y, z, W));
      case 'vmla': return each((y, z, i) => F.add(acc[i], F.mul(y, z, W), W));
      case 'vmls': return each((y, z, i) => F.sub(acc[i], F.mul(y, z, W), W));
      case 'vfma': return each((y, z, i) => F.mulAdd(acc[i], y, z, W));
      case 'vfms': return each((y, z, i) => F.mulAdd(acc[i], y ^ S, z, W));
      case 'vabd': return each((y, z) => F.abd(y, z, W));
      case 'vabs': return o.length === 2 ? put(join(a.map((y) => y & ~S & ALL), W)) : null;
      case 'vneg': return o.length === 2 ? put(join(a.map((y) => y ^ S), W)) : null;
      case 'vmax': case 'vmin': return put(viaA64(c, b === 'vmax' ? 'fmax' : 'fmin', W));
      case 'vmaxnm': case 'vminnm': return put(viaA64(c, b === 'vmaxnm' ? 'fmaxnm' : 'fminnm', W));
      case 'vpmax': case 'vpmin': case 'vpadd': return Q ? null : put(viaA64(c, b === 'vpadd' ? 'faddp' : b === 'vpmax' ? 'fmaxp' : 'fminp', W));
      case 'vrecpe': case 'vrsqrte': return o.length === 2 ? put(viaA64(c, b === 'vrecpe' ? 'frecpe' : 'frsqrte', W)) : null;
      case 'vrecps': case 'vrsqrts': {
        // the product rounded (and flushed), then 2 − p or (3 − p) / 2 rounded once (not fused, unlike AArch64)
        const one = F.bits(1, W), root = b === 'vrsqrts';
        return each((y, z) => { const nan = F.nan(W, y, z); if (nan !== null) return nan; const fy = F.val(y, W), fz = F.val(z, W), zero = (Math.abs(fy) === Infinity && fz === 0) || (fy === 0 && Math.abs(fz) === Infinity); return F.step(zero ? 0n : F.mul(y, z, W), one, W, root); });
      }
      case 'vceq': case 'vcge': case 'vcgt': case 'vcle': case 'vclt': case 'vacge': case 'vacgt': {
        const zero = o[2]?.k === 'i'; if (zero ? o[2].imm !== 0n || b.startsWith('vac') : b === 'vcle' || b === 'vclt') return null;
        const how = b.endsWith('eq') ? 'eq' : b.endsWith('ge') || b === 'vcle' ? 'ge' : 'gt', mag = b.startsWith('vac');
        return put(join(a.map((y, i) => {
          const p = mag ? y & ~S & ALL : y, q = zero ? 0n : mag ? x[i] & ~S & ALL : x[i];
          return F.cmp(b === 'vcle' || b === 'vclt' ? q : p, b === 'vcle' || b === 'vclt' ? p : q, W, how) ? ALL : 0n;
        }), W));
      }
      case 'vcadd': return put(viaA64(c, 'fcadd', W));
      case 'vcmla': return put(viaA64(c, 'fcmla', W));
    }
    return null;
  }

  // integers, Advanced SIMD
  if (!int) {
    if (L === 'p' && b === 'vmul' && W === 1) return put(viaA64(c, 'pmul', 1));
    if (L === 'p' && b === 'vmull' && (W === 1 || W === 8) && Q) return put(viaA64(c, 'pmull', 2 * W, [2 * W, W, W]));
    return null;
  }
  if (SAME[b]) {
    const [name, ok] = SAME[b]; if (!ok.includes(W) || L === 'i') return null;
    if ((b === 'vpmax' || b === 'vpmin') && Q) return null;
    return put(viaA64(c, su + name, W));
  }
  if (LONG[b]) {
    const q = b.startsWith('vqd'); if (!Q || !(q ? [2, 4] : [1, 2, 4]).includes(W) || (q && L === 'u')) return null;
    return put(viaA64(c, (q ? '' : su) + (q ? 's' : '') + LONG[b], 2 * W, [2 * W, W, W]));
  }
  if (NARROW[b]) return [2, 4, 8].includes(W) && d.k === 'd' && o[1]?.k === 'q' ? put(viaA64(c, NARROW[b](su), W / 2, [W / 2, W, W])) : null;
  const imm = o[o.length - 1]?.k === 'i' ? Number(o[o.length - 1].imm) : NaN;
  switch (b) {
    case 'vshl': return [1, 2, 4, 8].includes(W) ? put(viaA64(c, o[2]?.k === 'i' ? 'shl' : `${su}shl`, W)) : null;
    case 'vqshlu': return [1, 2, 4, 8].includes(W) && o[2]?.k === 'i' ? put(viaA64(c, 'sqshlu', W)) : null;
    case 'vsri': case 'vsli': return [1, 2, 4, 8].includes(W) ? put(viaA64(c, b.slice(1), W)) : null;
    case 'vabs': case 'vneg': case 'vqabs': case 'vqneg': case 'vcls': return [1, 2, 4].includes(W) && o.length === 2 ? put(viaA64(c, b === 'vcls' ? 'cls' : b.startsWith('vq') ? `sq${b.slice(2)}` : b.slice(1), W)) : null;
    case 'vclz': return [1, 2, 4].includes(W) && o.length === 2 ? put(join(els(c, 1, W, n).map((y) => zeros(y, W)), W)) : null;
    case 'vcnt': return W === 1 && o.length === 2 ? put(join(els(c, 1, 1, n).map(count), 1)) : null;
    case 'vrev16': case 'vrev32': case 'vrev64': { const per = Number(b.slice(4)) / 8 / W; return per >= 2 && Number.isInteger(per) ? put(viaA64(c, b.slice(1), W)) : null; }
    case 'vqdmulh': case 'vqrdmulh': case 'vqrdmlah': case 'vqrdmlsh': return (W === 2 || W === 4) && L !== 'u' ? put(viaA64(c, `s${b.slice(1)}`, W)) : null;
    case 'vpadd': return !Q && [1, 2, 4].includes(W) ? put(viaA64(c, 'addp', W)) : null;
    case 'vrecpe': case 'vrsqrte': return W === 4 && L === 'u' && o.length === 2 ? put(viaA64(c, b === 'vrecpe' ? 'urecpe' : 'ursqrte', 4)) : null;
    case 'vadd': case 'vsub': { const a = els(c, 1, W, n), x = els(c, 2, W, n); return [1, 2, 4, 8].includes(W) ? put(join(a.map((y, i) => (b === 'vadd' ? y + x[i] : y - x[i])), W)) : null; }
    case 'vmul': case 'vmla': case 'vmls': {
      if (![1, 2, 4].includes(W) || (o[2]?.k === 'e' && W === 1)) return null;
      const a = els(c, 1, W, n), x = els(c, 2, W, n), acc = els(c, 0, W, n);
      return put(join(a.map((y, i) => (b === 'vmul' ? y * x[i] : b === 'vmla' ? acc[i] + y * x[i] : acc[i] - y * x[i])), W));
    }
    case 'vtst': case 'vceq': case 'vcge': case 'vcgt': case 'vcle': case 'vclt': {
      if (![1, 2, 4].includes(W)) return null;
      const zero = o[2]?.k === 'i'; if (zero ? o[2].imm !== 0n || b === 'vtst' : b === 'vcle' || b === 'vclt') return null;
      const signed = L !== 'u', a = els(c, 1, W, n, signed), x = zero ? Array<bigint>(n).fill(0n) : els(c, 2, W, n, signed);
      const f = b === 'vtst' ? (y: bigint, z: bigint) => (y & z) !== 0n : b === 'vceq' ? (y: bigint, z: bigint) => y === z : b === 'vcge' ? (y: bigint, z: bigint) => y >= z : b === 'vcgt' ? (y: bigint, z: bigint) => y > z : b === 'vcle' ? (y: bigint, z: bigint) => y <= z : (y: bigint, z: bigint) => y < z;
      return put(join(a.map((y, i) => (f(y, x[i]) ? ones(W) : 0n)), W));
    }
    case 'vmovl': case 'vshll': {
      if (!Q || o[1]?.k !== 'd' || ![1, 2, 4].includes(W)) return null;
      const s = b === 'vshll' ? imm : 0; if (!(s >= 0 && s <= 8 * W)) return null;
      return put(join(els(c, 1, W, 8 / W, L === 's').map((y) => y << BigInt(s)), 2 * W));
    }
    case 'vaddl': case 'vsubl': case 'vaddw': case 'vsubw': {
      if (!Q || ![1, 2, 4].includes(W)) return null;
      const wide = b.endsWith('w'), k = 8 / W, a = wide ? els(c, 1, 2 * W, k) : els(c, 1, W, k, L === 's'), x = els(c, 2, W, k, L === 's');
      return put(join(a.map((y, i) => (b.startsWith('vadd') ? y + x[i] : y - x[i])), 2 * W));
    }
    case 'vpaddl': case 'vpadal': {
      if (![1, 2, 4].includes(W) || size(o[1]) !== N) return null;
      const a = els(c, 1, W, n, L === 's'), acc = els(c, 0, 2 * W, n / 2);
      return put(join(acc.map((y, i) => a[2 * i] + a[2 * i + 1] + (b === 'vpadal' ? y : 0n)), 2 * W));
    }
  }
  return null;
}
/** vfmal, vfmsl: half-precision products added to single-precision elements, fused (n2: half-precision elements of a source). */
function fml(c: C, sub: boolean, n: number): [string, bigint][] | null {
  const F = NEON, acc = els(c, 0, 4, n), a = els(c, 1, 2, n), x = els(c, 2, 2, n), S = signBit(4);
  return write(c.o[0], join(acc.map((y, i) => F.mulAdd(y, singleOf(a[i], true) ^ (sub ? S : 0n), singleOf(x[i], true), 4)), 4));
}

/** How to compute a 32-bit Arm instruction from its text, or null when it is not one of those written here. */
export function a32Plan(mnemonic: string, body: string): Plan | null {
  const parts = mnemonic.trim().toLowerCase().split('.'); let b = parts[0];
  if (!KNOWN.has(b)) { const m = b.match(COND); if (m && KNOWN.has(b.slice(0, -2))) b = b.slice(0, -2); else return null; }
  const t: C['t'] = [];
  for (const x of parts.slice(1)) { const m = x.match(/^(bf|[isufp]?)(8|16|32|64)$/); if (!m) return null; t.push({ c: m[1], w: Number(m[2]) / 8 }); }
  const parsed = operands(body).map(arg); if (!parsed.length || parsed.some((p) => !p)) return null;
  const o = parsed as A[];
  const fp = /^v/.test(b) && (o.some((p) => p.k === 's') || t.some((x) => x.c === 'f' && x.w === 8) || /^vcvt[rbt]$/.test(b)), sat = /^(qd?(add|sub)|[su]sat(16)?)$/.test(b);
  const reads = [...new Set([...o.flatMap(regs), ...(fp ? ['fpscr'] : []), ...(sat ? ['Q'] : [])])];
  return {
    reads,
    run(vals) {
      const g = (r: string) => vals.get(r) ?? 0n;
      const c: C = { b, t, o, v: (k) => (o[k] ? value(o[k], g) : 0n), list: (k) => (o[k]?.list ?? []).map((i) => g(`d${i}`) & M64), fpscr: g('fpscr'), Q: g('Q') & 1n };
      return exec(c);
    },
  };
}
