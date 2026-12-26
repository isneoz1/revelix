// The floating-point operations of p-code as each processor does them. P-code says “add”; the processor adds in the
// rounding mode of its control register, gives its own NaN, converts numbers that do not fit in an integer in its own way,
// multiplies and adds with a single rounding where its instruction does, takes subnormal numbers as zero when it is told to,
// and notes the exceptions in its status register. Numbers of 4 and 8 bytes rounded to the nearest go through the arithmetic
// of JavaScript, which gives the same bits; every other case (80 and 128 bits, another rounding mode, a fused operation, a
// NaN) through softfp.ts. RISC-V has a unit of its own (rvops.ts); the plans of AArch64, Arm and PowerPC share this one's
// exceptions or keep theirs.
import { OP } from '../engines/sleigh/sla.ts';
import { DN, type Flush, type Format, FMT, isNan, NV, NX, pack80, parts, quiet, RDN, RNE, ROD, RTZ, RUP, SoftFloat, unpack80, X87, zero } from './softfp.ts';
import { toFloat } from './simd.ts';

const B = BigInt, M = (n: number): bigint => (1n << B(n)) - 1n;
/** Which NaN an operation on NaNs gives: its first or second operand, a signaling one before a quiet one, or always the same. */
type Order = 'first' | 'second' | 'signaling' | 'signaling second' | 'default';
/** What a conversion gives for a number that does not fit: the closest end (NaN: 0, the greatest, the least, −1), the
 *  least integer whatever the number (x86), or the greatest one (MIPS before 2008). */
type Convert = { nan: 'zero' | 'max' | 'min' | 'ones'; all?: 'min' | 'max' };
/** Bits of a register, for: inexact, underflow, overflow, division by zero, invalid operation, subnormal operand (none: −1). */
interface Bits { reg: string; at: number[] }
interface Rules {
  /** Rounding mode (constants of softfp.ts) held by a control register; PowerPC keeps its second bit in another. */
  mode?: { reg: string; of: (v: number) => number; second?: string };
  /** Bits by which subnormal operands and results are taken as zero (−1: never), and how. */
  flush?: { reg: string; operands: number; results: number; how: Flush };
  /** Subnormal numbers are always zero. */ always?: boolean;
  /** Exceptions that stay until the program clears them; those of the last instruction; one bit for any of them; those the program wants to stop at (masked: the bits say which ones it does not). */
  stay?: Bits; last?: Bits; any?: Bits; stop?: Bits & { masked?: boolean };
  /** Comparisons (and minima) that are invalid with a quiet NaN too. */ ordered?: RegExp;
  order: Order; /** NaN made from nothing. */ made: (f: Format) => bigint;
  /** The first bit of the fraction is 1 in a signaling NaN (MIPS before 2008, PA-RISC, SuperH). */ inverted?: boolean;
  convert: Convert; /** Multiply-and-add instructions round once. */ fused?: boolean; /** Of three operands, the NaN of the addend comes first. */ addend?: boolean;
  /** Infinity × 0 + NaN: the NaN without an exception (x86), or the processor's own NaN. */ lost?: 'silent' | 'made';
}
const positive = quiet, negative = (f: Format): bigint => zero(f, true) | quiet(f), ones = (f: Format): bigint => M(f.w * 8 - 1), below = (f: Format): bigint => quiet(f) - 1n, second = (f: Format): bigint => quiet(f) - (1n << B(f.p - 3));
/** nearest, zero, up, down — the numbering of most control registers. */
const ZUD = [RNE, RTZ, RUP, RDN], UDZ = [RNE, RUP, RDN, RTZ], ZDU = [RNE, RTZ, RDN, RUP];
/** Rounding control of x86: nearest, down, up, zero. */
const ZDUP = [RNE, RDN, RUP, RTZ];
const bits = (reg: string, at: number, order: number[]): Rules['mode'] => ({ reg, of: (v) => order[(v >>> at) & 3] });
/** Exceptions one after another from a bit on: inexact, underflow, overflow, division by zero, invalid. */
const row = (reg: string, at: number): Bits => ({ reg, at: [at, at + 1, at + 2, at + 3, at + 4, -1] });
const RULES: [RegExp, Rules][] = [
  [/^x86/, { mode: bits('MXCSR', 13, ZDUP), flush: { reg: 'MXCSR', operands: 6, results: 15, how: 1 }, stay: { reg: 'MXCSR', at: [5, 4, 3, 2, 0, 1] }, stop: { reg: 'MXCSR', at: [12, 11, 10, 9, 7, 8], masked: true }, ordered: /^V?(COMIS|MIN|MAX|CMP(LT|LE|NLT|NLE|GE|GT|NGE|NGT))|^FI?COM|^FTST/i, order: 'first', made: negative, convert: { nan: 'min', all: 'min' }, lost: 'silent' }],
  [/^ARM/, { mode: bits('fpscr', 22, UDZ), flush: { reg: 'fpscr', operands: 24, results: 24, how: 2 }, stay: { reg: 'fpscr', at: [4, 3, 2, 1, 0, 7] }, ordered: /^vcmpe/i, order: 'signaling', made: positive, convert: { nan: 'zero' } }],
  [/^AARCH64/, { mode: bits('fpcr', 22, UDZ), flush: { reg: 'fpcr', operands: 24, results: 24, how: 2 }, stay: { reg: 'fpsr', at: [4, 3, 2, 1, 0, 7] }, ordered: /^fc?cmpe$/i, order: 'signaling', made: positive, convert: { nan: 'zero' } }],
  [/^PowerPC/, { mode: { reg: 'fp_rn0', second: 'fp_rn1', of: (v) => ZUD[v & 3] }, order: 'first', made: positive, convert: { nan: 'min' }, fused: true }],
  [/^MIPS.*(?:R6|nan2008)/, { mode: bits('fcsr', 0, ZUD), flush: { reg: 'fcsr', operands: 24, results: 24, how: 3 }, stay: row('fcsr', 2), last: row('fcsr', 12), stop: row('fcsr', 7), ordered: /^cmp\.s|^c\.(sf|ngle|seq|ngl|lt|nge|le|ngt)\./i, order: 'signaling', made: positive, convert: { nan: 'zero' }, fused: true, addend: true }],
  [/^MIPS/, { mode: bits('fcsr', 0, ZUD), flush: { reg: 'fcsr', operands: 24, results: 24, how: 3 }, stay: row('fcsr', 2), last: row('fcsr', 12), stop: row('fcsr', 7), ordered: /^c\.(sf|ngle|seq|ngl|lt|nge|le|ngt)\./i, order: 'signaling', made: below, inverted: true, convert: { nan: 'max', all: 'max' }, lost: 'made' }],
  [/^sparc/, { mode: bits('fsr', 30, ZUD), flush: { reg: 'fsr', operands: 22, results: 22, how: 1 }, stay: { reg: 'fsr', at: [5, 7, 8, 6, 9, -1] }, last: { reg: 'fsr', at: [0, 2, 3, 1, 4, -1] }, stop: { reg: 'fsr', at: [23, 25, 26, 24, 27, -1] }, ordered: /^fcmpe[sdq]/i, order: 'signaling second', made: ones, convert: { nan: 'max' }, fused: true, lost: 'made' }],
  [/^pa-risc/, { mode: bits('fr0L', 9, ZUD), flush: { reg: 'fr0L', operands: 5, results: 5, how: 3 }, stay: row('fr0L', 27), stop: row('fr0L', 0), order: 'signaling', made: second, inverted: true, convert: { nan: 'max' }, fused: true }],
  [/^(?:68|Coldfire)/, { mode: bits('FPCR', 4, ZDU), stay: { reg: 'FPSR', at: [3, 5, 6, 4, 7, -1] }, last: { reg: 'FPSR', at: [9, 11, 12, 10, 13, -1] }, stop: { reg: 'FPCR', at: [9, 11, 12, 10, 13, -1] }, order: 'first', made: ones, convert: { nan: 'max' } }],
  [/^SuperH/, { mode: { reg: 'FPSCR_RM', of: (v) => (v & 1 ? RTZ : RNE) }, flush: { reg: 'FPSCR_DN', operands: 0, results: 0, how: 1 }, stay: row('FPSCR_FLAG', 0), last: row('FPSCR_CAUSE', 0), stop: row('FPSCR_ENABLE', 0), ordered: /^fcmp\/gt/i, order: 'default', made: below, inverted: true, convert: { nan: 'min' }, fused: true }],
  [/^Loongarch/, { mode: bits('fcsr', 8, ZUD), stay: row('fcsr', 16), last: row('fcsr', 24), stop: row('fcsr', 0), ordered: /^fcmp\.s/i, order: 'signaling', made: positive, convert: { nan: 'zero' }, fused: true, addend: true }],
  [/^Xtensa/, { mode: bits('FCR', 0, ZUD), stay: row('FSR', 7), stop: row('FCR', 2), ordered: /^[ou]l[te]\./i, order: 'first', made: positive, convert: { nan: 'max' }, fused: true }],
  [/^tricore/, { mode: bits('PSW', 24, UDZ), always: true, stay: { reg: 'PSW', at: [26, 27, 29, 28, 30, -1] }, any: { reg: 'PSW', at: [31] }, order: 'default', made: positive, convert: { nan: 'zero' }, fused: true }],
  [/^Hexagon/, { mode: bits('USR', 22, ZDU), stay: { reg: 'USR', at: [5, 4, 3, 2, 1, -1] }, ordered: /cmp\.g[te]/i, order: 'default', made: (f) => M(f.w * 8), convert: { nan: 'ones' }, fused: true }],
  [/^V850/, { mode: bits('FPSR', 18, ZUD), flush: { reg: 'FPSR', operands: 17, results: 17, how: 3 }, stay: row('FPSR', 0), last: row('FPSR', 10), stop: row('FPSR', 5), order: 'first', made: positive, convert: { nan: 'max' }, fused: true }],
];
const OTHER: Rules = { order: 'first', made: positive, convert: { nan: 'zero' } };
/** 80-bit arithmetic limited to the precision of the two other formats: the exponent keeps its range. */
const SHORT: Record<number, Format> = { 24: { ...X87, p: 24 }, 53: { ...X87, p: 53 } };
/** The unit of the x87: its own registers. */
const X87_STAY: Bits = { reg: 'FPUStatusWord', at: [5, 4, 3, 2, 0, 1] }, X87_STOP: Bits & { masked: boolean } = { reg: 'FPUControlWord', at: [5, 4, 3, 2, 0, 1], masked: true };
const NAMES = ['inexact result', 'underflow', 'overflow', 'division by zero', 'invalid operation', 'subnormal operand'];
const ARITH: Record<number, 0 | 1 | 2 | 3 | 4> = { [OP.FLOAT_ADD]: 0, [OP.FLOAT_SUB]: 1, [OP.FLOAT_MULT]: 2, [OP.FLOAT_DIV]: 3, [OP.FLOAT_SQRT]: 4 };

/** A register of the program as a number: its low 32 bits. */
export interface Cell { get(): number; set(v: number): void }
/** Bits told in a register: the one of each exception, by all their combinations. */
class Told { readonly #to: Cell; readonly #map: Int32Array; readonly all: number;
  constructor(b: Bits, to: Cell) { this.#to = to; this.#map = Int32Array.from({ length: 64 }, (_, f) => b.at.reduce((v, at, k) => (at >= 0 && f >> k & 1 ? v | 1 << at : v), 0)); this.all = this.#map[63]; }
  add(f: number) { const v = this.#map[f]; if (v) this.#to.set(this.#to.get() | v); }
  put(f: number) { const v = this.#to.get(), w = v & ~this.all | this.#map[f]; if (w !== (v | 0)) this.#to.set(w); }
  /** Which of these exceptions are chosen in the register (or not, masked). */
  chosen(f: number, masked = false): number { const v = this.#to.get(); let r = 0; for (let k = 0; k < 6; k++) if (f >> k & 1 && this.#map[1 << k] && (v & this.#map[1 << k]) !== 0 !== masked) r |= 1 << k; return r; }
}
export class Fpu {
  readonly r: Rules; readonly sf = new SoftFloat(); readonly #cell: (n: string) => Cell | null; readonly #x86: boolean; readonly #m68k: boolean; readonly #trap: (why: string) => void;
  /** An operation was done: the exceptions are to be told at the end of the instruction. */ ran = false;
  /** Instruction in progress: its name tells which comparisons any NaN makes invalid. */ now: { mnemonic: string } | null = null;
  readonly #control: Cell | null; readonly #second: Cell | null; readonly #flush: Cell | null; readonly #stay: Told | null; readonly #last: Told | null; readonly #any: Told | null; readonly #stop: Told | null;
  readonly #cw: Cell | null; readonly #sw: Told | null = null; readonly #mask: Told | null = null; readonly #pc: Cell | null;
  /** An operation of the x87 was done, and its exceptions. */ far = false; #far = 0;
  constructor(lang: string, cell: (n: string) => Cell | null, trap: (why: string) => void = () => {}) {
    const r = this.r = RULES.find(([re]) => re.test(lang))?.[1] ?? OTHER; this.#cell = cell; this.#x86 = /^x86/.test(lang); this.#m68k = /^(?:68|Coldfire)/.test(lang); this.#trap = trap;
    const told = (b?: Bits): Told | null => { const c = b && cell(b.reg); return c ? new Told(b, c) : null; }, at = (n?: string) => (n ? cell(n) : null);
    this.#control = at(r.mode?.reg); this.#second = at(r.mode?.second); this.#flush = at(r.flush?.reg); this.#stay = told(r.stay); this.#last = told(r.last); this.#any = r.any && cell(r.any.reg) ? new Told({ reg: r.any.reg, at: Array<number>(6).fill(r.any.at[0]) }, cell(r.any.reg)!) : null; this.#stop = told(r.stop);
    this.#cw = this.#x86 ? cell('FPUControlWord') : null; if (this.#x86) { this.#sw = told(X87_STAY); this.#mask = told(X87_STOP); } this.#pc = this.#x86 ? this.#cw : this.#m68k ? cell('FPCR') : null;
  }
  /** Rounding mode of the program for an operation; wide: one that has an operand of 80 bits. */
  mode(wide = false): number {
    if (this.#x86 && wide) return ZDUP[(this.#cw?.get() ?? 0) >> 10 & 3];
    const m = this.r.mode, c = this.#control; if (!m || !c) return RNE; const v = c.get(); return m.of(this.#second ? v << 1 | this.#second.get() & 1 : v);
  }
  /** Subnormal operands are taken as zero. */
  #none = false;
  /** Prepares an operation: what happens to subnormal numbers; gives the rounding mode. */
  #open(wide: boolean): number {
    const f = this.r.flush, c = this.#flush; if (this.r.always) { this.sf.flush = 1; this.#none = true; } else if (f && c && !(wide && this.#x86)) { const v = c.get(); this.sf.flush = v >>> f.results & 1 ? f.how : 0; this.#none = (v >>> f.operands & 1) === 1; } else { this.sf.flush = 0; this.#none = false; }
    return this.mode(wide);
  }
  /** An operand: zero for a subnormal number when the program wants so; x86 notes that there was one. */
  #in(v: bigint, f: Format): bigint {
    if (!this.#none && !this.#x86) return v; const m = v & M(f.w * 8 - 1); if (!m || m >> B(f.p - 1)) return v; if (this.#none) { if (this.r.flush?.how === 2) this.sf.flags |= DN; return zero(f, (v >> B(f.w * 8 - 1)) === 1n); } this.sf.flags |= DN; return v;
  }
  /** Format in which an 80-bit result is rounded: the precision control of the x87 and of the 68881. */
  #wide(): Format { const v = this.#pc?.get() ?? 0, pc = this.#x86 ? [24, 64, 53, 64][v >> 8 & 3] : this.#m68k ? [64, 24, 53, 64][v >> 6 & 3] : 64; return pc === 64 ? X87 : SHORT[pc]; }
  static format(w: number): Format { return w === 10 || w === 12 ? X87 : FMT[w] ?? FMT[8]; }
  static open(v: bigint, w: number): bigint { return w === 10 ? unpack80(v) : v; }
  static close(v: bigint, w: number): bigint { return w === 10 ? pack80(v) : v; }

  signals(v: bigint, f: Format): boolean { return isNan(v, f) && (v >> B(f.p - 2) & 1n) === (this.r.inverted ? 1n : 0n); }
  /** The NaN of an operation on these operands (in the format f), given in the format to. */
  nan(f: Format, to: Format, ...l: bigint[]): bigint {
    const { order, made, inverted } = this.r, c = l.filter((v) => isNan(v, f)); if (c.some((v) => this.signals(v, f))) this.sf.flags |= NV; if (order === 'default') return made(to); let v: bigint | undefined;
    // the x87: a quiet NaN before a signaling one, then the one with the greater fraction, then the positive one
    if (this.#x86 && f === X87 && c.length > 1) { const quietly = c.filter((x) => !this.signals(x, f)), k = M(f.p - 1); v = (quietly.length ? quietly : c).reduce((x, y) => ((x & k) !== (y & k) ? (x & k) > (y & k) : x < y) ? x : y); }
    else { const back = order === 'second' || order === 'signaling second'; if (back) c.reverse(); v = (order.startsWith('signaling') ? c.find((x) => this.signals(x, f)) : undefined) ?? c[0]; }
    if (v === undefined) return made(to);
    if (inverted && this.signals(v, f)) return made(to);
    const s = v >> B(f.w * 8 - 1) & 1n, d = to.p - f.p, frac = v & M(f.p - 1), g = d >= 0 ? frac << B(d) : frac >> B(-d), r = zero(to, s === 1n) | M(to.e) << B(to.p - 1);
    return inverted ? r | (g || made(to) & M(to.p - 1)) : r | g | 1n << B(to.p - 2);
  }

  /** One operation: its code, its operands (s: bytes of the first), bytes of the result. Undefined: not a floating-point one. */
  run(op: number, a: bigint, b: bigint, s: number, n: number): bigint | undefined {
    if (!this.#x86 || s !== 10 && n !== 10) return this.#run(op, a, b, s, n);
    const f = this.sf.flags; this.sf.flags = 0; const r = this.#run(op, a, b, s, n); this.#far |= this.sf.flags; this.sf.flags = f; this.far = true; return r;
  }
  #run(op: number, a: bigint, b: bigint, s: number, n: number): bigint | undefined {
    switch (op) {
      case OP.FLOAT_NEG: return a ^ 1n << B(s * 8 - 1); case OP.FLOAT_ABS: return a & M(s * 8 - 1);
      case OP.FLOAT_EQUAL: case OP.FLOAT_NOTEQUAL: case OP.FLOAT_LESS: case OP.FLOAT_LESSEQUAL: {
        this.ran = true; let o = this.order(a, b, s);
        return (op === OP.FLOAT_EQUAL ? o === 0 : op === OP.FLOAT_NOTEQUAL ? o !== 0 : op === OP.FLOAT_LESS ? o === -1 : o === -1 || o === 0) ? 1n : 0n;
      }
      case OP.FLOAT_NAN: { const f = Fpu.format(s), x = Fpu.open(a, s); if (!isNan(x, f)) return 0n; if (this.signals(x, f)) { this.ran = true; this.sf.flags |= NV; } return 1n; }
      case OP.FLOAT_ADD: case OP.FLOAT_SUB: case OP.FLOAT_MULT: case OP.FLOAT_DIV: case OP.FLOAT_SQRT: return this.#arith(op, a, b, s, n);
      case OP.INT2FLOAT: this.ran = true; return Fpu.close(this.sf.fromInt(B.asIntN(s * 8, a), Fpu.format(n), this.#open(n === 10)), n);
      case OP.FLOAT2FLOAT: return this.convert(a, s, n);
      case OP.TRUNC: return this.toInt(a, s, n, RTZ);
      case OP.CEIL: return this.integral(a, s, n, RUP); case OP.FLOOR: return this.integral(a, s, n, RDN);
      // ROUND: to an integral value in the current mode; the grammars write it for the conversions and roundings that follow it
      // (x86 frndint, fist, cvtsd2si; MIPS rint, cvt.w; PA-RISC frnd; SPE efsctsi; Xtensa round.s; LoongArch frint, ftint)
      case OP.ROUND: return this.integral(a, s, n, this.mode(s === 10));
    }
    return undefined;
  }
  /** Order of two numbers of s bytes: −1, 0, 1, null with a NaN; invalid with a signaling NaN, or with any for some comparisons. */
  order(a: bigint, b: bigint, s: number, ordered = this.now ? this.r.ordered?.test(this.now.mnemonic) ?? false : false): number | null {
    this.#open(s === 10); const f = Fpu.format(s); if (s === 10 || this.#none || this.#x86) { a = this.#in(Fpu.open(a, s), f); b = this.#in(Fpu.open(b, s), f); }
    if (s <= 8) { const x = toFloat(a, s), y = toFloat(b, s); if (x === x && y === y) return x === y ? 0 : x < y ? -1 : 1; } else { const o = SoftFloat.order(a, b, f); if (o !== null) return o; }
    if (ordered || this.signals(a, f) || this.signals(b, f)) this.sf.flags |= NV; return null;
  }
  #arith(op: number, a: bigint, b: bigint, s: number, n: number): bigint {
    this.ran = true; const mode = this.#open(s === 10 || n === 10), k = ARITH[op]; if (!mode && s === n && (s === 8 || s === 4)) { const r = this.sf.quick(k, a, b, s); if (r !== undefined) return r; }
    const f = Fpu.format(s), x = this.#in(Fpu.open(a, s), f), y = k === 4 ? 0n : this.#in(Fpu.open(b, s), f), to = s === 10 && n === 10 ? this.#wide() : f;
    if (isNan(x, f) || k !== 4 && isNan(y, f)) return this.#out(k === 4 ? this.nan(f, f, x) : this.nan(f, f, x, y), f, n);
    const r = k < 2 ? this.sf.add(x, y, f, mode, k === 1, to) : k === 2 ? this.sf.mul(x, y, f, mode, to) : k === 3 ? this.sf.div(x, y, f, mode, to) : this.sf.sqrt(x, f, mode, to);
    return isNan(r, to) ? this.#out(this.r.made(f), f, n) : this.#out(r, to, n);
  }
  /** A value of the format f in n bytes. */
  #out(v: bigint, f: Format, n: number): bigint { const to = Fpu.format(n); if (f === to) return Fpu.close(v, n); if (isNan(v, f)) return Fpu.close(this.nan(f, to, v), n); const grew = this.sf.grew, r = this.sf.convert(v, f, to, RNE); if (to === X87) this.sf.grew = grew; return Fpu.close(r, n); }
  /** ±(a × b) ± c, rounded once. */
  fma(a: bigint, b: bigint, c: bigint, s: number, neg = false, sub = false): bigint {
    this.ran = true; const mode = this.#open(s === 10), f = Fpu.format(s), l = [a, b, c].map((v) => this.#in(Fpu.open(v, s), f)), made = () => Fpu.close(this.r.made(f), s);
    if (l.some((v) => isNan(v, f))) {
      const [p, q] = [parts(l[0], f), parts(l[1], f)], lost = p.k === 'inf' && q.k === 'num' && !q.m || q.k === 'inf' && p.k === 'num' && !p.m; if (lost && this.r.lost !== 'silent') { this.sf.flags |= NV; if (this.r.lost === 'made') return made(); }
      return Fpu.close(this.r.addend ? this.nan(f, f, l[2], l[0], l[1]) : this.nan(f, f, ...l), s);
    }
    const r = this.sf.fma(l[0], l[1], l[2], f, mode, neg, sub); return isNan(r, f) ? made() : Fpu.close(r, s);
  }
  /** Half of a sum or of a difference (SPARC), rounded once: it cannot be too large, and the last bit of the sum counts. */
  halved(a: bigint, b: bigint, s: number, sub: boolean): bigint {
    this.ran = true; const mode = this.#open(false), f = Fpu.format(s), x = this.#in(a, f), y = this.#in(b, f), q = FMT[16]; if (isNan(x, f) || isNan(y, f)) return this.nan(f, f, x, y);
    // (in quadruple precision, to the odd neighbour when it is not exact; then the exponent lowered by one)
    const r = this.sf.add(this.sf.convert(x, f, q, RNE), this.sf.convert(y, f, q, RNE), q, ROD, sub), p = parts(r, q); if (p.k === 'nan') return this.r.made(f);
    if (p.k === 'num' && !p.m) return this.sf.add(x, y, f, mode, sub); return this.sf.convert(p.k === 'num' ? r - (1n << B(q.p - 1)) : r, q, f, mode);
  }
  convert(a: bigint, s: number, n: number, way?: number): bigint {
    if (s === n) return a; this.ran = true; const own = this.#open(s === 10 || n === 10), mode = way ?? own, f = Fpu.format(s), to = Fpu.format(n), x = this.#in(Fpu.open(a, s), f); if (isNan(x, f)) return Fpu.close(this.nan(f, to, x), n);
    return Fpu.close(this.sf.convert(x, f, to, mode), n);
  }
  /** A whole number of any size to n bytes. */
  fromInt(v: bigint, n: number): bigint { this.ran = true; return Fpu.close(this.sf.fromInt(v, Fpu.format(n), this.#open(n === 10)), n); }
  /** A number times 2^by, rounded once; a NaN stays one. */
  scale(a: bigint, s: number, by: number): bigint { this.ran = true; const mode = this.#open(s === 10), f = Fpu.format(s), x = this.#in(Fpu.open(a, s), f), p = parts(x, f); return Fpu.close(p.k === 'nan' ? this.nan(f, f, x) : p.k === 'inf' || !p.m ? x : this.sf.round(p.s, p.m, p.e + by, f, mode), s); }
  /** An operand as the operations see it: zero for a subnormal number when the program wants so. */
  taken(a: bigint, s: number): bigint { this.#open(s === 10); const keep = this.sf.flags, v = Fpu.close(this.#in(Fpu.open(a, s), Fpu.format(s)), s); this.sf.flags = keep; return v; }
  /** The processor's own NaN, for an operation without a value. */
  none(s: number): bigint { this.ran = true; this.sf.flags |= NV; return Fpu.close(this.r.made(Fpu.format(s)), s); }
  /** Result of the last rounding to an integral value, and the exceptions before it: a conversion of it that does not fit is invalid, not inexact. */
  #whole: { v: bigint; flags: number } | null = null;
  /** To a signed integer of n bytes. */
  toInt(a: bigint, s: number, n: number, mode: number, signed = true): bigint {
    this.ran = true; this.#open(s === 10); const f = Fpu.format(s), x = this.#in(Fpu.open(a, s), f), { nan, all } = this.r.convert, least = signed ? 1n << B(n * 8 - 1) : 0n, greatest = signed ? least - 1n : M(n * 8), sf = this.sf, before = this.#whole?.v === a ? this.#whole.flags : sf.flags, wrong = (v: bigint) => { sf.flags = before | NV; return v; };
    if (isNan(x, f)) return wrong(all === 'min' ? least || greatest : all === 'max' ? greatest : nan === 'zero' ? 0n : nan === 'max' ? greatest : nan === 'min' ? least : M(n * 8));
    const old = sf.flags; sf.flags = 0; const v = sf.toInt(x, f, n * 8, signed, mode), now = sf.flags; sf.flags = old | now; if (!(now & NV)) return B.asUintN(n * 8, v); return wrong(all ? all === 'min' ? least || greatest : greatest : B.asUintN(n * 8, v));
  }
  /** To an integral value; told: an inexact result is an exception. */
  integral(a: bigint, s: number, n: number, mode: number, told = true): bigint {
    this.ran = true; this.#open(s === 10); const f = Fpu.format(s), before = this.sf.flags, x = this.#in(Fpu.open(a, s), f), r = isNan(x, f) ? this.nan(f, f, x) : this.sf.integral(x, f, mode, told), v = this.#out(r, f, n);
    if (told) this.#whole = { v, flags: before }; return v;
  }
  /** An operation of the x87 done elsewhere: its exceptions. */
  told(flags: number) { this.far = true; this.ran = true; this.#far |= flags; }
  /** Exceptions of the x87 since the start of the instruction. */
  get wide(): number { return this.#far; }
  /** The instruction is over: its exceptions are written in the registers of the program, which stops at those it asked for. */
  settle(): void {
    const f = this.sf.flags, far = this.#far; this.ran = false; this.sf.flags = 0; this.#whole = null; if (this.#last) this.#last.put(f); if (this.#any) this.#any.put(f); if (this.far) { this.far = false; this.#far = 0; if (far) { this.#sw?.add(far); this.#stopAt(this.#mask?.chosen(far, true) ?? 0); } }
    if (f) { this.#stay?.add(f); this.#stopAt(this.#stop?.chosen(f, this.r.stop?.masked) ?? 0); }
  }
  #stopAt(f: number) { if (f) this.#trap(`floating-point exception (${NAMES.filter((_, k) => f >> k & 1).join(', ')}): the program asked to stop at it`); }
}
export { NX };
