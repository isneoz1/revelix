// The additional instruction sets of MIPS that the published grammars (Ghidra 12.2) lack or get wrong, built from a table of
// their encodings (mipstable.ts) on either reader of a grammar: the DSP module (32 and 64 bits), multithreading, MCU,
// virtualization, XPA, EVA, CRC, GINV, MIPS-3D, SmartMIPS and MSA, in standard and in micro-MIPS code; and, in variants of the
// language, those of the makers: Cavium Octeon, the PlayStation 2 (R5900), the PSP (Allegrex), Loongson 2 and 3, NEC's VR4100
// and VR5400, SiByte's SB-1 (with MDMX), RMI's XLR, Toshiba's TX39 and TX49, the R4650 and the R4010.
//
// The published grammar decodes part of the DSP module, with errors in most of it (accumulators not read, shifts without the
// sign, operands of the wrong sign, saturating and plain forms under one name): it is replaced. What an instruction computes
// is written here when it is simple (moves, products, loads, branches, fields); the others are named operations whose first
// argument is the register they update, if any. The emulator computes these (mipsops.ts).
import { allLeaves, type FieldForm, type Grammar, type Op, type Pat, insBit, type kit, setBit, within } from './fixarm.ts';
import { MICRO, STANDARD } from './mipstable.ts';

/** What fixmips.ts shares: the grammar, its tools, and the size of the general and floating-point registers in bytes. */
export interface MipsKit { g: Grammar; k: ReturnType<typeof kit>; xl: number; fl: number; note(s: string): void; micro(c: number): boolean; standard(c: number): boolean }

/** Context bits: compact code (micro-MIPS or MIPS16e), which of the two (MIPS16e), Release 6. */
const ISA_MODE = 1, RELP = 28, REL6 = 29;

/** An operand of the table. */
interface Arg { role: '' | '=' | '+'; kind: string; lo: number; n: number; form: FieldForm; base?: number; index?: number; off?: Arg; text?: string;
  /** VU0: how its channels are printed; the lowest bit of its component number; how a pointer moves. */ suf?: string; part?: number; mode?: string }
interface Row { name: string; args: Arg[]; val: number; fixed: number }
const WIDTH: Record<string, number> = { g: 5, f: 5, v: 5, d: 5, a: 2, c: 3, q: 5, 0: 5, C: 5, N: 5, K: 5, V: 5, W: 5, j: 5 };
function number(t: string): Arg {
  const m = /^([a-zA-Z0])(\d+)(?:\.(\d+))?(?:\+(\d+))?(?:<(\d+))?$/.exec(t); if (!m) throw new Error(`operand ${t}`);
  return { role: '', kind: m[1], lo: +m[2], n: m[3] ? +m[3] : WIDTH[m[1]] ?? 0, form: { ...(m[1] === 's' ? { signed: true } : {}), ...(m[4] ? { plus: +m[4] } : {}), ...(m[5] ? { shift: +m[5] } : {}) } };
}
function argument(t: string): Arg {
  const role = /^[=+]/.test(t) ? t[0] as '=' | '+' : '', s = role ? t.slice(1) : t, none = { role, lo: 0, n: 0, form: {} } as const; let m: RegExpExecArray | null;
  if ((m = /^"(.*)"$/.exec(s))) return { ...none, kind: '"', text: m[1] };
  if ((m = /^m(\d+)(?::(.+))?$/.exec(s))) return { ...none, kind: 'm', base: +m[1], ...(m[2] ? { off: number(m[2]) } : {}) };
  if ((m = /^x(\d+):(\d+)$/.exec(s))) return { ...none, kind: 'm', index: +m[1], base: +m[2] };
  if ((m = /^%(\w+)([*!]?)$/.exec(s))) return { ...none, kind: '%', text: m[1], suf: m[2] };
  if ((m = /^W(\d+)(?:([*~!])|:(\d+))$/.exec(s))) return { ...number(`W${m[1]}`), role, ...(m[2] ? { suf: m[2] } : { part: +m[3] }) };
  if ((m = /^(--)?V(\d+)(\+\+|@)?$/.exec(s))) return { ...number(`V${m[2]}`), role, ...(m[1] || m[3] ? { mode: m[1] ?? m[3] } : {}) };
  if ((m = /^w(\d+):(\d+):(.+)$/.exec(s))) return { ...none, kind: 'm', base: +m[1], index: +m[2], off: number(m[3]) };
  return { ...number(s), role };
}
/** The rows of a set. */
function rows(table: string): Row[] {
  const out: Row[] = [];
  for (const line of table ? table.split('\n') : []) {
    const i = line.indexOf(': '), form = line.slice(0, i), args = form === '-' ? [] : form.match(/[=+]?"[^"]*"|[^,]+/g)!.map((t) => argument(t));
    for (const e of line.slice(i + 2).split(', ')) {
      const m = /^(\S+) ([0-9a-f]{8})(?:\+([0-9a-f]+))?(?:!([0-9a-f]{8}))?$/.exec(e); if (!m) throw new Error(`row ${e}`);
      const f = /^(.*)\{(\w+)\}$/.exec(m[1]), val = parseInt(m[2], 16), fixed = m[4] ? parseInt(m[4], 16) : 0;
      if (f) [...f[2]].forEach((x, k) => out.push({ name: f[1] + x, args, val: val + k * parseInt(m[3], 16), fixed })); else out.push({ name: m[1], args, val, fixed });
    }
  }
  return out;
}
/** An operand in its constructor: its number, and those of its base and index. */
interface Placed extends Arg { k: number; kb: number; ki: number; ko: number; wide: number; kp: number }

/** An instruction being built: its operands by their order in the table, and what it computes, operation by operation. */
class Ins {
  g: Grammar; h: MipsKit; c: number; set: string; name: string; args: Placed[]; mic: boolean; ops: Op[] = []; t = 0;
  /** The element that this constructor names (one constructor for each); the operand with the channels of an instruction of VU0. */ element = 0; channels = -1; /** The general register after that of a field (ldp, sdp). */ beside: (lo: number) => unknown = () => null; /** The register of a list numbered by another field, or by one that is printed otherwise. */ list: (id: string, regs: (string | null)[], lo: number, n: number) => unknown = () => null;
  constructor(h: MipsKit, c: number, set: string, name: string, args: Placed[], mic: boolean) { this.h = h; this.g = h.g; this.c = c; this.set = set; this.name = name; this.args = args; this.mic = mic; }
  /** A value computed, in a new temporary of size bytes. */
  e(code: string, size: number, ...ins: unknown[]): unknown { const t = this.h.k.T(this.t++, size); this.ops.push(this.h.k.P(code, t, ...ins)); return t; }
  put(code: string, out: unknown, ...ins: unknown[]): void { this.ops.push(this.h.k.P(code, out, ...ins)); }
  n(v: number | bigint, size = 4): unknown { return this.h.k.K(v, size); }
  reg(name: string): unknown { const r = this.g.register(name); if (!r) throw new Error(`register ${name}`); return r; }
  /** The bytes of argument i. */
  len(i: number): number { const a = this.args[i]; return a.kind === 'g' ? this.h.xl : a.kind === 'f' ? this.h.fl : a.kind === 'd' ? 8 : a.kind === 'v' ? 16 : a.kind === 'a' ? 2 * this.h.xl : a.kind === '0' ? this.h.xl : 4; }
  /** Argument i: the register, or its bytes at…at+size−1 from the least significant; a number, in size bytes. */
  r(i: number, size?: number, at = 0): unknown {
    const a = this.args[i], n = this.len(i); if (a.kind === '%') return this.reg(VU[a.text!]); if (a.k < 0) throw new Error(`${this.name}: operand ${i}`); if (/[VW]/.test(a.kind)) return this.g.operand(a.k);
    if (/[gavdf0]/.test(a.kind)) { if (a.kind === 'f' && n === 4 && (size ?? 4) + at > 4) return size === 8 ? this.g.operand(a.wide) : this.g.operandPiece(a.wide, at, size!, 8); return size === undefined || (size === n && !at) ? this.g.operand(a.kind === 'f' && n === 8 ? a.wide : a.k) : this.g.operandPiece(a.kind === 'f' && n === 8 ? a.wide : a.k, at, size, n); }
    return this.g.operand(a.k, size ?? 4);
  }
  /** Value v (size bytes) written to argument i: extended by its sign to a longer general register (by zeros if asked). */
  to(i: number, v: unknown, size: number, zeros = false): void {
    const a = this.args[i], long = a.kind === 'g' && size < this.h.xl, out = long ? this.r(i) : this.r(i, size), last = this.ops[this.ops.length - 1];
    if (!long && last && last.out === v) last.out = out; else this.put(long ? (zeros ? 'INT_ZEXT' : 'INT_SEXT') : 'COPY', out, v);
  }
  /** The address of the memory argument. */
  at(): unknown {
    const a = this.args.find((x) => x.kind === 'm'); if (!a) throw new Error(`${this.name}: no address`); const x = this.h.xl; let v: unknown = this.g.operand(a.kb);
    if (a.ki >= 0) v = this.e('INT_ADD', x, this.g.operand(a.ki), v); if (a.ko >= 0) v = this.e('INT_ADD', x, v, this.g.operand(a.ko, x)); return v;
  }
  load(at: unknown, size: number): unknown { return this.e('LOAD', size, ram(this.g), at); }
  save(at: unknown, v: unknown): void { this.put('STORE', null, ram(this.g), at, v); }
  /** at + by. */
  next(at: unknown, by: number): unknown { return by ? this.e('INT_ADD', this.h.xl, at, this.n(by, this.h.xl)) : at; }
  /** An instruction without p-code of its own: named, its written operand (or DSPControl) as the result, the one it updates first. */
  named(name: string, first: unknown[] = [], out?: unknown): void {
    const w = this.args.findIndex((a) => a.role !== '' && a.kind !== '"'), seen = this.args.map((a, i) => ({ a, i })).filter(({ a }) => a.kind !== '"' && a.kind !== 'b' && a.role !== '=');
    const ins = [...seen.filter(({ a }) => a.role === '+'), ...seen.filter(({ a }) => a.role === '')].map(({ a, i }) => (a.kind === 'm' ? this.at() : a.kind === 'f' ? this.r(i, this.fp()) : this.r(i)));
    const f = this.args[w]; this.put('CALLOTHER', out ?? (w < 0 ? null : f.kind === 'f' ? this.r(w, this.fp()) : this.r(w)), this.g.userop(name), ...first, ...ins);
  }
  /** Bytes of its floating-point numbers, by the end of its name. */
  fp(): number { return /\.[sw]$/.test(this.name) && this.h.fl >= 4 ? 4 : 8; }
  /** The jump of a branch: taken when cond holds; its delay slot runs before (likely: only when taken; compact: there is none). */
  jump(cond: unknown, kind: 'slot' | 'likely' | 'compact' = 'slot'): void {
    const b = this.args.find((a) => a.kind === 'b')!, to = this.g.operand(b.k), slot = () => this.put('DELAY_SLOT', null, this.n(1));
    if (kind === 'likely') { const no = this.e('BOOL_NEGATE', 1, cond); this.put('CBRANCH', null, after(this.g), no); slot(); this.put('BRANCH', null, to); } else { if (kind === 'slot') slot(); this.put('CBRANCH', null, to, cond); }
  }
  /** One of two values written to argument i: yes when the one-byte test holds, no otherwise. */
  choose(i: number, test: unknown, yes: unknown, no: unknown, size: number): void {
    const l = this.g.label(0), t = this.h.k.T(this.t++, size); this.put('COPY', t, yes); this.put('CBRANCH', null, l, test); this.put('COPY', t, no); this.put('LABEL', null, this.n(0)); this.put(size === this.len(i) || this.args[i].kind !== 'g' ? 'COPY' : 'INT_SEXT', size === this.len(i) || this.args[i].kind !== 'g' ? this.r(i, size) : this.r(i), t);
  }
}
const rams = new WeakMap<Grammar, unknown>(), afters = new WeakMap<Grammar, unknown>();
/** The memory, as loads name it; where an instruction ends. */
const taken = (m: WeakMap<Grammar, unknown>, g: Grammar, f: (o: Op) => boolean): unknown => { let v = m.get(g); if (v === undefined) { for (let c = 0; c < g.count() && v === undefined; c++) v = g.ops(c).find(f)?.ins[0]; if (v === undefined) throw new Error('no such operation'); m.set(g, v); } return v; };
const ram = (g: Grammar): unknown => taken(rams, g, (o) => o.code === 'LOAD');
const after = (g: Grammar): unknown => { let v = afters.get(g); if (v === undefined) { for (let c = 0; c < g.count() && v === undefined; c++) if (/^bnel </.test(g.text(c))) v = g.ops(c).find((o) => o.code === 'CBRANCH')?.ins[0]; if (v === undefined) throw new Error('inst_next'); afters.set(g, v); } return v; };

// ------------------------------------------------------------------------------------------------ what they compute
const SIZE: Record<string, number> = { b: 1, h: 2, w: 4, d: 8 };
const ones = (n: number) => (1n << BigInt(8 * n)) - 1n;
/** The accumulator of argument k, as 64 bits (in 64-bit registers its halves are words extended by their sign), and a value put there. */
const acc = (i: Ins, k: number): unknown => (i.h.xl === 4 ? i.r(k) : i.e('PIECE', 8, i.r(k, 4, 8), i.r(k, 4, 0)));
const toAcc = (i: Ins, k: number, v: unknown): void => {
  if (i.h.xl === 4) { i.to(k, v, 8); return; }
  const lo = i.e('SUBPIECE', 4, v, i.n(0)), hi = i.e('SUBPIECE', 4, v, i.n(4)); i.put('INT_SEXT', i.r(k, 8, 0), lo); i.put('INT_SEXT', i.r(k, 8, 8), hi);
};
/** HI and LO as one number of 64 bits, and a number put there. */
const hilo = (i: Ins, one = ''): unknown => { const x = i.h.xl; return x === 4 ? i.e('PIECE', 8, i.reg(`hi${one}`), i.reg(`lo${one}`)) : i.e('PIECE', 8, low(i, i.reg(`hi${one}`)), low(i, i.reg(`lo${one}`))); };
const low = (i: Ins, v: unknown): unknown => (i.h.xl === 4 ? v : i.e('SUBPIECE', 4, v, i.n(0)));
const toHilo = (i: Ins, v: unknown, one = ''): void => { const c = i.h.xl === 4 ? 'COPY' : 'INT_SEXT', lo = i.e('SUBPIECE', 4, v, i.n(0)), hi = i.e('SUBPIECE', 4, v, i.n(4)); i.put(c, i.reg(`lo${one}`), lo); i.put(c, i.reg(`hi${one}`), hi); };
/** The product of the words of arguments a and b, on 64 bits. */
const product = (i: Ins, a: number, b: number, unsigned = false): unknown => { const c = unsigned ? 'INT_ZEXT' : 'INT_SEXT'; return i.e('INT_MULT', 8, i.e(c, 8, i.r(a, 4)), i.e(c, 8, i.r(b, 4))); };
const control = (i: Ins): unknown => i.reg('DSPControl');
/** The bits of DSPControl that the mask of rddsp and wrdsp chooses. */
const fields = (i: Ins, k: number): unknown => {
  const x = i.h.xl, m = i.g.operand(i.args[k].k, x); let v: unknown = null;
  for (const [b, bits] of [[0, x === 8 ? 0x7f : 0x3f], [1, 0x1f80], [2, 0x2000], [3, 0xff0000], [4, x === 8 ? 0xff000000 : 0x0f000000], [5, 0x4000]]) { const y = i.e('INT_MULT', x, i.e('INT_AND', x, i.e('INT_RIGHT', x, m, i.n(b)), i.n(1, x)), i.n(bits, x)); v = v ? i.e('INT_OR', x, v, y) : y; }
  return v;
};
/** The same value in every element of size bytes of a number of total bytes. */
const repeated = (i: Ins, v: unknown, size: number, total: number): unknown => i.e('INT_MULT', total, i.e('INT_AND', total, v, i.n(ones(size), total)), i.n(ones(total) / ones(size), total));
/** The sixteen comparisons, by their number: bit 0 true for a NaN, bit 1 equal, bit 2 less. */
const COND = ['f', 'un', 'eq', 'ueq', 'olt', 'ult', 'ole', 'ule', 'sf', 'ngle', 'seq', 'ngl', 'lt', 'nge', 'le', 'ngt'];
const test = (i: Ins, cond: string, a: unknown, b: unknown): unknown => {
  const n = COND.indexOf(cond) & 7, nan = () => i.e('BOOL_OR', 1, i.e('FLOAT_NAN', 1, a), i.e('FLOAT_NAN', 1, b)); if (!n) return i.n(0, 1); if (n === 1) return nan();
  const v = i.e(n >= 6 ? 'FLOAT_LESSEQUAL' : n >= 4 ? 'FLOAT_LESS' : 'FLOAT_EQUAL', 1, a, b); return n & 1 ? i.e('BOOL_OR', 1, v, nan()) : v;
};
/** Where FCSR keeps condition code k + plus (k: a number of the instruction, −1: none): bit 23, then bits 25 to 31. */
const place = (i: Ins, k: number, plus = 0): unknown => {
  if (k < 0) return i.n(plus ? 24 + plus : 23); const c = i.r(k); if (plus) return i.e('INT_ADD', 4, c, i.n(24 + plus));
  return i.e('INT_SUB', 4, i.e('INT_ADD', 4, c, i.n(24)), i.e('INT_ZEXT', 4, i.e('INT_EQUAL', 1, c, i.n(0))));
};
const setCode = (i: Ins, k: number, plus: number, v: unknown): void => {
  const f = i.reg('fcsr'), at = place(i, k, plus), clear = i.e('INT_AND', 4, f, i.e('INT_NEGATE', 4, i.e('INT_LEFT', 4, i.n(1), at))); i.put('INT_OR', f, clear, i.e('INT_LEFT', 4, i.e('INT_ZEXT', 4, v), at));
};
const code = (i: Ins, k: number, plus: number): unknown => i.e('INT_AND', 4, i.e('INT_RIGHT', 4, i.reg('fcsr'), place(i, k, plus)), i.n(1));
const ONE: Record<number, bigint> = { 4: 0x3f800000n, 8: 0x3ff0000000000000n }, TWO: Record<number, bigint> = { 4: 0x40000000n, 8: 0x4000000000000000n };
/** A calculation on each number of an instruction: two singles (.ps), or one single or double. */
const each = (i: Ins, f: (v: (k: number) => unknown, size: number) => unknown): void => {
  if (!i.name.endsWith('.ps')) { const n = i.fp(); i.to(0, f((k) => i.r(k, n), n), n); return; }
  const l = [0, 4].map((at) => f((k) => i.r(k, 4, at), 4)); l.forEach((v, h) => i.put('COPY', i.r(0, 4, 4 * h), v));
};
/** Atomic operations on memory: what is stored, from what was read. */
const atomic = (i: Ins, size: number, f: (old: unknown) => unknown, out = 0): void => { const p = i.at(), v = i.load(p, size), w = f(v); i.save(p, w); i.to(out, v, size); };
/** The two halves of 128 bits in memory, the low one first: at at and at + 8, by the order of the bytes. */
const pair = (i: Ins): [number, number] => (i.g.big ? [8, 0] : [0, 8]);

type Make = (i: Ins, m: RegExpExecArray) => void;
/** What the simple instructions compute, by their name and their first operands (their kinds). */
const EXACT: [RegExp, string, Make][] = [
  // ---- coprocessors: 0 has registers of its own here; those of the others are asked for by their number and select
  [/^(d?)mfc0$/, 'g0', (i, m) => (m[1] ? i.put('COPY', i.r(0), i.r(1)) : i.to(0, i.r(1, 4), 4))],
  [/^d?mtc0$/, 'g0', (i) => { i.put('CALLOTHER', null, i.g.userop('setCopReg'), i.n(0, 1), i.r(1), i.r(0)); i.put('COPY', i.r(1), i.r(0)); }],
  [/^mfhc0$/, 'g0', (i) => (i.h.xl === 8 ? i.to(0, i.r(1, 4, 4), 4) : i.put('CALLOTHER', i.r(0), i.g.userop('getCopRegH'), i.n(0, 1), i.r(1)))],
  [/^mthc0$/, 'g0', (i) => { i.put('CALLOTHER', null, i.g.userop('setCopRegH'), i.n(0, 1), i.r(1), i.r(0)); if (i.h.xl === 8) i.put('COPY', i.r(1, 4, 4), i.r(0, 4)); }],
  [/^(d?)mf(h?)c2$/, 'gC', (i, m) => { const n = m[1] ? 8 : 4; i.to(0, i.e('CALLOTHER', n, i.g.userop(`getCopReg${m[2] ? 'H' : ''}`), i.n(2, 1), i.r(1), i.args[2] ? i.r(2) : i.n(0)), n); }],
  [/^(d?)mt(h?)c2$/, 'gC', (i, m) => i.put('CALLOTHER', null, i.g.userop(`setCopReg${m[2] ? 'H' : ''}`), i.n(2, 1), i.r(1), i.args[2] ? i.r(2) : i.n(0), i.r(0, m[1] ? 8 : 4))],
  // (its number may take the sixteen bits that a coprocessor of one maker needs)
  [/^mfhc2$/, 'gu', (i) => i.to(0, i.e('CALLOTHER', 4, i.g.userop('getCopRegH'), i.n(2, 1), i.r(1), i.n(0)), 4)], [/^mthc2$/, 'gu', (i) => i.put('CALLOTHER', null, i.g.userop('setCopRegH'), i.n(2, 1), i.r(1), i.n(0), i.r(0, 4))],
  [/^cfc2$/, 'gC', (i) => i.to(0, i.e('CALLOTHER', 4, i.g.userop('getCopControlWord'), i.n(2, 1), i.r(1)), 4)], [/^ctc2$/, 'gC', (i) => i.put('CALLOTHER', null, i.g.userop('setCopControlWord'), i.n(2, 1), i.r(1), i.r(0, 4))],
  [/^l([wd])c([23])$/, 'Cm', (i, m) => i.put('CALLOTHER', null, i.g.userop('setCopReg'), i.n(+m[2], 1), i.r(0), i.n(0), i.load(i.at(), SIZE[m[1]]))], [/^s([wd])c([23])$/, 'Cm', (i, m) => i.save(i.at(), i.e('CALLOTHER', SIZE[m[1]], i.g.userop('getCopReg'), i.n(+m[2], 1), i.r(0), i.n(0)))],
  [/^rdpgpr$/, 'gN', (i) => i.put('CALLOTHER', i.r(0), i.g.userop('getShadow'), i.r(1))], [/^wrpgpr$/, 'Ng', (i) => i.put('CALLOTHER', null, i.g.userop('setShadow'), i.r(0), i.r(1))],
  // ---- the DSP module
  [/^l([bhwd])(u?)x$/, 'gm', (i, m) => i.to(0, i.load(i.at(), SIZE[m[1]]), SIZE[m[1]], !!m[2])],
  [/^mf(hi|lo)$/, 'ga', (i, m) => i.put('COPY', i.r(0), i.r(1, i.h.xl, m[1] === 'hi' ? i.h.xl : 0))],
  [/^mt(hi|lo)$/, 'ga', (i, m) => i.put('COPY', i.r(1, i.h.xl, m[1] === 'hi' ? i.h.xl : 0), i.r(0))],
  [/^mult(u?)$/, 'agg', (i, m) => toAcc(i, 0, product(i, 1, 2, !!m[1]))],
  [/^m(add|sub)(u?)$/, 'agg', (i, m) => { const p = product(i, 1, 2, !!m[2]); toAcc(i, 0, i.e(m[1] === 'add' ? 'INT_ADD' : 'INT_SUB', 8, acc(i, 0), p)); }],
  [/^(d?)append$/, 'gg', (i, m) => { const x = m[1] ? 8 : 4, s = i.r(2), a = i.e('INT_LEFT', x, i.r(0, x), s), b = i.e('INT_AND', x, i.r(1, x), i.e('INT_SUB', x, i.e('INT_LEFT', x, i.n(1, x), s), i.n(1, x))); i.to(0, i.e('INT_OR', x, a, b), x); }],
  [/^prepend([wd]?)$/, 'gg', (i, m) => { const x = m[1] ? 8 : 4, s = m[1] === 'd' ? i.e('INT_ADD', 4, i.r(2), i.n(32)) : i.r(2), a = i.e('INT_RIGHT', x, i.r(0, x), s), b = i.e('INT_LEFT', x, i.r(1, x), i.e('INT_SUB', 4, i.n(8 * x), s)); i.to(0, i.e('INT_OR', x, a, b), x); }],
  [/^(d?)balign$/, 'gg', (i, m) => { const x = m[1] ? 8 : 4, s = i.e('INT_LEFT', 4, i.r(2), i.n(3)), a = i.e('INT_LEFT', x, i.r(0, x), s), b = i.e('INT_RIGHT', x, i.r(1, x), i.e('INT_SUB', 4, i.n(8 * x), s)); i.to(0, i.e('INT_OR', x, a, b), x); }],
  [/^packrl\.p([hw])$/, 'ggg', (i, m) => { const x = m[1] === 'w' ? 8 : 4, a = i.e('INT_LEFT', x, i.r(1, x), i.n(4 * x)), b = i.e('INT_RIGHT', x, i.r(2, x), i.n(4 * x)); i.to(0, i.e('INT_OR', x, a, b), x); }],
  [/^repl\.(ph|qb|ob|qh|pw)$/, 'g', (i, m) => { const x = m[1] === 'ph' || m[1] === 'qb' ? 4 : 8, n = m[1][1] === 'b' ? 1 : m[1][1] === 'h' ? 2 : 4; i.to(0, repeated(i, i.r(1, x), n, x), x); }],
  [/^replv\.(ph|qb|ob|qh|pw)$/, 'gg', (i, m) => { const x = m[1] === 'ph' || m[1] === 'qb' ? 4 : 8, n = m[1][1] === 'b' ? 1 : m[1][1] === 'h' ? 2 : 4; i.to(0, repeated(i, i.r(1, x), n, x), x); }],
  [/^modsub$/, 'ggg', (i) => { const b = i.r(2, 4), step = i.e('INT_AND', 4, b, i.n(0xff)), last = i.e('INT_AND', 4, i.e('INT_RIGHT', 4, b, i.n(8)), i.n(0xffff)), a = i.r(1, 4), z = i.e('INT_EQUAL', 1, a, i.n(0)); i.choose(0, z, last, i.e('INT_SUB', 4, a, step), 4); }],
  [/^addsc$/, 'ggg', (i) => { const x = i.h.xl, a = i.r(1, 4), b = i.r(2, 4), c = i.e('INT_CARRY', 1, a, b), v = i.e('INT_ADD', 4, a, b), d = control(i); i.put('INT_OR', d, i.e('INT_AND', x, d, i.n(ones(x) ^ 0x2000n, x)), i.e('INT_LEFT', x, i.e('INT_ZEXT', x, c), i.n(13))); i.put(x === 8 ? 'INT_SEXT' : 'COPY', i.r(0), v); }],
  [/^addwc$/, 'ggg', (i) => {
    const x = i.h.xl, d = control(i), c = i.e('INT_AND', x, i.e('INT_RIGHT', x, d, i.n(13)), i.n(1, x)), s = i.e('INT_ADD', 8, i.e('INT_SEXT', 8, i.r(1, 4)), i.e('INT_SEXT', 8, i.r(2, 4))), t = i.e('INT_ADD', 8, s, x === 8 ? c : i.e('INT_ZEXT', 8, c)), v = i.e('SUBPIECE', 4, t, i.n(0));
    i.put('INT_OR', d, d, i.e('INT_LEFT', x, i.e('INT_ZEXT', x, i.e('INT_NOTEQUAL', 1, i.e('INT_SEXT', 8, v), t)), i.n(20))); i.put(x === 8 ? 'INT_SEXT' : 'COPY', i.r(0), v);
  }],
  [/^bposge(32|64)(c?)$/, 'b', (i, m) => { const x = i.h.xl, p = i.e('INT_AND', x, control(i), i.n(x === 8 ? 0x7f : 0x3f, x)); i.jump(i.e('INT_LESS', 1, i.n(+m[1] - 1, x), p), m[2] ? 'compact' : 'slot'); }],
  [/^rddsp$/, 'g', (i) => { const x = i.h.xl, v = i.e('INT_AND', x, control(i), fields(i, 1)); i.to(0, v, x); }],
  [/^wrdsp$/, 'g', (i) => { const x = i.h.xl, m = fields(i, 1), d = control(i), a = i.e('INT_AND', x, d, i.e('INT_NEGATE', x, m)), b = i.e('INT_AND', x, i.r(0), m); i.put('INT_OR', d, a, b); }],
  [/^(d?)mthlip$/, 'ga', (i, m) => { const x = i.h.xl, d = control(i), f = BigInt(x === 8 ? 0x7f : 0x3f); i.put('COPY', i.r(1, x, x), i.r(1, x, 0)); i.put('COPY', i.r(1, x, 0), i.r(0)); const up = i.e('INT_AND', x, i.e('INT_ADD', x, d, i.n(m[1] ? 64 : 32, x)), i.n(f, x)); i.put('INT_OR', d, i.e('INT_AND', x, d, i.n(ones(x) ^ f, x)), up); }],
  [/^shilov?$/, 'a', (i) => {
    // to the right by a positive count, to the left by a negative one: the other shift, by an immense count, gives 0
    const s = i.name === 'shilo' ? i.r(1) : i.e('INT_SRIGHT', 4, i.e('INT_LEFT', 4, i.r(1, 4), i.n(26)), i.n(26)), a = acc(i, 0); toAcc(i, 0, i.e('INT_OR', 8, i.e('INT_RIGHT', 8, a, s), i.e('INT_LEFT', 8, a, i.e('INT_2COMP', 4, s))));
  }],
  // ---- multithreading, MCU
  [/^fork$/, 'ggg', (i) => i.put('CALLOTHER', null, i.g.userop('fork'), i.g.operand(digit(i, 0), 4), i.r(1), i.r(2))],
  [/^a(clr|set)$/, 'um', (i, m) => { const p = i.at(), v = i.load(p, 1), b = i.e('INT_LEFT', 1, i.n(1, 1), i.r(0)); i.save(p, m[1] === 'set' ? i.e('INT_OR', 1, v, b) : i.e('INT_AND', 1, v, i.e('INT_NEGATE', 1, b))); }],
  // ---- memory through the user's addresses, Release 6
  [/^l([bhw])(u?)e$/, 'gm', (i, m) => i.to(0, i.load(i.at(), SIZE[m[1]]), SIZE[m[1]], !!m[2])],
  [/^s([bhw])e$/, 'gm', (i, m) => i.save(i.at(), i.r(0, SIZE[m[1]]))],
  [/^ll(e|d?)$/, 'gm', (i, m) => i.to(0, i.load(i.at(), m[1] === 'd' ? 8 : 4), m[1] === 'd' ? 8 : 4)],
  [/^sc(e|d?)$/, 'gm', (i, m) => { i.save(i.at(), i.r(0, m[1] === 'd' ? 8 : 4)); i.put('COPY', i.r(0), i.n(1, i.h.xl)); }],
  // the registers of another thread: general, of the DSP module, of the floating-point unit, of coprocessor 2
  [/^([cm])([ft])t(h?)(gpr|lo|hi|acx|dsp|c[012])$/, 'g', (i, m) => {
    const from = m[2] === 'f', lo = from === i.mic ? 21 : i.mic ? 16 : from ? 16 : 11, w = m[4], half = i.n(m[3] ? 1 : 0, 1), at = ['lo', 'hi', 'acx'].indexOf(w), dsp = at >= 0 || w === 'dsp', a = i.args[1];
    const thread = (l: (string | null)[], id: string) => i.list(id, l, lo, 5), acc = Array.from({ length: 32 }, (_, n) => (n < 16 && (n & 3) < 3 ? `thread_${['lo', 'hi', 'acx'][n & 3]}${n >> 2}` : null));
    const [name, x]: [string, unknown[]] = w === 'gpr' ? ['gpr', [thread(GPR.map((r) => `thread_${r}`), 'tgpr')]] : w === 'dsp' ? ['dsp', [i.reg('thread_DSPControl')]] : dsp ? ['dsp', [a ? thread(acc, 'tacc') : i.reg(`thread_${w}0`)]]
      : w === 'c0' ? ['cp0', [i.r(1), i.r(2, 1)]] : w === 'c1' && m[1] === 'm' ? ['fpr', [thread(GPR.map((_, n) => `thread_f${n}`), 'tfpr'), half]] : w === 'c1' ? ['fpcr', [i.r(1)]] : m[1] === 'm' ? ['cop2_data', [i.r(1), half]] : ['cop2_control', [i.r(1)]];
    if (from) i.to(0, i.e('CALLOTHER', 4, i.g.userop(`move_from_thread_${name}`), ...x), 4); else i.put('CALLOTHER', null, i.g.userop(`move_to_thread_${name}`), x[0], i.r(0, 4), ...x.slice(1));
  }],
  // the bytes of another address space
  [/^l([bhw])(u?)e$/, 'gm', (i, m) => { const n = SIZE[m[1]], v = i.load(i.at(), n); if (n === i.h.xl) i.to(0, v, n); else i.put(m[2] ? 'INT_ZEXT' : 'INT_SEXT', i.r(0), v); }], [/^s([bhw])e$/, 'gm', (i, m) => i.save(i.at(), i.r(0, SIZE[m[1]]))],
  // the registers one after the other in memory, from the lowest address
  [/^([ls])dp$/, 'gm', (i, m) => { const p = i.e('COPY', 8, i.at()), two = i.beside(i.args[0].lo), q = i.next(p, 8); if (m[1] === 'l') { const a = i.load(p, 8), b = i.load(q, 8); i.put('COPY', i.r(0), a); i.put('COPY', two, b); } else { i.save(p, i.r(0)); i.save(q, two); } }],
  [/^([ls])dm$/, '"m', (i, m) => { const p = i.e('COPY', 8, i.at()); savedAll(i.element).forEach((r, k) => { const q = i.next(p, 8 * k); if (m[1] === 'l') i.put('LOAD', i.reg(r), ram(i.g), q); else i.save(q, i.reg(r)); }); }],
  // the bytes from an address to the end of its word (l), or from the start of its word to the address (r)
  [/^([ls])([wd])([lr])e?$/, 'gm', (i, m) => {
    const n = SIZE[m[2]], x = i.h.xl, at = i.e('COPY', x, i.at()), p = i.e('INT_AND', x, at, i.n(ones(x) ^ BigInt(n - 1), x)), k = i.e('INT_AND', x, at, i.n(n - 1, x)), v = i.load(p, n), old = i.r(0, n);
    const up = (m[3] === 'l') === i.g.big, s = i.e('INT_LEFT', x, up ? k : i.e('INT_SUB', x, i.n(n - 1, x), k), i.n(3, x)), all = i.n(ones(n), n);
    // loads: to the left (l) or right (r), the rest of the register kept; stores: the other way, the rest of the word kept
    const left = (m[1] === 'l') === (m[3] === 'l'), code = left ? 'INT_LEFT' : 'INT_RIGHT', [from, rest] = m[1] === 'l' ? [v, old] : [old, v], moved = i.e(code, n, from, s), kept = i.e('INT_AND', n, rest, i.e('INT_NEGATE', n, i.e(code, n, all, s))), r = i.e('INT_OR', n, moved, kept);
    if (m[1] === 'l') i.to(0, r, n); else i.save(p, r);
  }],
  [/^dsra32$/, 'ggu', (i) => i.put('INT_SRIGHT', i.r(0), i.r(1), i.e('INT_ADD', 4, i.g.operand(i.args[2].k, 4), i.n(32, 4)))],
  [/^daddi$/, 'ggs', (i) => i.put('INT_ADD', i.r(0), i.r(1), i.r(2, 8))],
  [/^dmult(u?)$/, 'gg', (i, m) => { const c = m[1] ? 'INT_ZEXT' : 'INT_SEXT', p = i.e('INT_MULT', 16, i.e(c, 16, i.r(0)), i.e(c, 16, i.r(1))); i.put('SUBPIECE', i.reg('lo'), p, i.n(0)); i.put('SUBPIECE', i.reg('hi'), p, i.n(8)); }],
  [/^l([wdu])xc1$/, 'fm', (i, m) => { const n = m[1] === 'w' ? 4 : 8, a = m[1] === 'u' ? i.e('INT_AND', i.h.xl, i.at(), i.n(ones(i.h.xl) ^ 7n, i.h.xl)) : i.at(); i.put('LOAD', i.r(0, n), ram(i.g), a); }],
  [/^s([wdu])xc1$/, 'fm', (i, m) => { const n = m[1] === 'w' ? 4 : 8, a = m[1] === 'u' ? i.e('INT_AND', i.h.xl, i.at(), i.n(ones(i.h.xl) ^ 7n, i.h.xl)) : i.at(); i.save(a, i.r(0, n)); }],
  [/^nm(add|sub)\.(s|d|ps)$/, 'ffff', (i, m) => each(i, (v, n) => i.e('FLOAT_NEG', n, i.e(m[1] === 'add' ? 'FLOAT_ADD' : 'FLOAT_SUB', n, i.e('FLOAT_MULT', n, v(2), v(3)), v(1))))],
  [/^llwpe?$/, 'ggg', (i) => { const v = i.load(i.r(2), 8), lo = i.e('SUBPIECE', 4, v, i.n(0)), hi = i.e('SUBPIECE', 4, v, i.n(4)); i.to(0, lo, 4); i.to(1, hi, 4); }],
  [/^scwpe?$/, 'ggg', (i) => { i.save(i.r(2), i.e('PIECE', 8, i.r(1, 4), i.r(0, 4))); i.put('COPY', i.r(0), i.n(1, i.h.xl)); }],
  [/^lldp$/, 'ggg', (i) => { const [a, b] = pair(i), p = i.e('COPY', 8, i.r(2)), lo = i.load(i.next(p, a), 8), hi = i.load(i.next(p, b), 8); i.put('COPY', i.r(0), lo); i.put('COPY', i.r(1), hi); }],
  [/^scdp$/, 'ggg', (i) => { const [a, b] = pair(i); i.save(i.next(i.r(2), a), i.r(0)); i.save(i.next(i.r(2), b), i.r(1)); i.put('COPY', i.r(0), i.n(1, 8)); }],
  [/^pref[ex]?$/, 'um', (i) => i.put('CALLOTHER', null, i.g.userop('prefetch'), i.at(), i.r(0))], [/^cachee?$/, 'um', (i) => i.named('cacheOp')],
  [/^sdbbp$/, '', (i) => i.named('signalDebugBreakpointException')], [/^sigrie$/, 'u', (i) => i.named('signalReservedInstruction')],
  [/^(d?)lsa$/, 'ggg', (i, m) => { const x = m[1] ? 8 : 4; i.to(0, i.e('INT_ADD', x, i.e('INT_LEFT', x, i.r(1, x), i.r(3)), i.r(2, x)), x); }],
  [/^(d?)align$/, 'ggg', (i, m) => { const x = m[1] ? 8 : 4, s = i.e('INT_LEFT', 4, i.r(3), i.n(3)); i.to(0, i.e('INT_OR', x, i.e('INT_LEFT', x, i.r(2, x), s), i.e('INT_RIGHT', x, i.r(1, x), i.e('INT_SUB', 4, i.n(8 * x), s))), x); }],
  // ---- MIPS-3D
  [/^(add|mul)r\.ps$/, 'fff', (i, m) => { const l = [2, 1].map((k) => i.e(m[1] === 'add' ? 'FLOAT_ADD' : 'FLOAT_MULT', 4, i.r(k, 4, 0), i.r(k, 4, 4))); l.forEach((v, h) => i.put('COPY', i.r(0, 4, 4 * h), v)); }],
  [/^recip1\./, 'ff', (i) => each(i, (v, n) => i.e('FLOAT_DIV', n, i.n(ONE[n], n), v(1)))],
  [/^rsqrt1\./, 'ff', (i) => each(i, (v, n) => i.e('FLOAT_DIV', n, i.n(ONE[n], n), i.e('FLOAT_SQRT', n, v(1))))],
  [/^recip2\./, 'fff', (i) => each(i, (v, n) => i.e('FLOAT_NEG', n, i.e('FLOAT_SUB', n, i.e('FLOAT_MULT', n, v(1), v(2)), i.n(ONE[n], n))))],
  [/^rsqrt2\./, 'fff', (i) => each(i, (v, n) => i.e('FLOAT_NEG', n, i.e('FLOAT_DIV', n, i.e('FLOAT_SUB', n, i.e('FLOAT_MULT', n, v(1), v(2)), i.n(ONE[n], n)), i.n(TWO[n], n))))],
  [/^cvt\.ps\.pw$/, 'ff', (i) => { const l = [0, 4].map((at) => i.e('INT2FLOAT', 4, i.r(1, 4, at))); l.forEach((v, h) => i.put('COPY', i.r(0, 4, 4 * h), v)); }],
  [/^cvt\.pw\.ps$/, 'ff', (i) => { const l = [0, 4].map((at) => i.e('TRUNC', 4, i.e('ROUND', 4, i.r(1, 4, at)))); l.forEach((v, h) => i.put('COPY', i.r(0, 4, 4 * h), v)); }],
  [/^cabs\.(\w+)\.(s|d|ps)$/, 'cff', (i, m) => { const n = m[2] === 'd' ? 8 : 4, l = (m[2] === 'ps' ? [0, 4] : [0]).map((at) => test(i, m[1], i.e('FLOAT_ABS', n, i.r(1, n, at)), i.e('FLOAT_ABS', n, i.r(2, n, at)))); l.forEach((v, h) => setCode(i, 0, h, v)); }],
  [/^bc1any([24])([tf])$/, 'cb', (i, m) => { let v: unknown = null; for (let h = 0; h < +m[1]; h++) { const c = code(i, 0, h); v = v ? i.e(m[2] === 't' ? 'INT_OR' : 'INT_AND', 4, v, c) : c; } i.jump(i.e(m[2] === 't' ? 'INT_NOTEQUAL' : 'INT_EQUAL', 1, v, i.n(0))); }],
  // ---- SmartMIPS
  [/^lwxs$/, 'gm', (i) => { const a = i.args[1], x = i.h.xl; i.to(0, i.load(i.e('INT_ADD', x, i.g.operand(a.kb), i.e('INT_LEFT', x, i.g.operand(a.ki), i.n(2))), 4), 4); }],
  [/^(maddp|multp|pperm)$/, 'gg', (i, m) => { const old = m[1] === 'multp' ? [] : [hilo(i)], v = i.e('CALLOTHER', 8, i.g.userop(m[1]), ...old, i.r(0), i.r(1)); toHilo(i, v); if (m[1] === 'multp') i.put('COPY', i.reg('acx'), i.n(0, i.h.xl)); }],
  [/^mflhxu$/, 'g', (i) => { const x = i.h.xl; i.put('COPY', i.r(0), i.reg('lo')); i.put('COPY', i.reg('lo'), i.reg('hi')); i.put('COPY', i.reg('hi'), i.reg('acx')); i.put('COPY', i.reg('acx'), i.n(0, x)); }],
  [/^mtlhx$/, 'g', (i) => { i.put('COPY', i.reg('acx'), i.reg('hi')); i.put('COPY', i.reg('hi'), i.reg('lo')); i.put('COPY', i.reg('lo'), i.r(0)); }],
  // ---- MSA: memory, moves of elements, logic (the arithmetic is named)
  [/^ld\.([bhwd])$/, 'vm', (i, m) => { const n = SIZE[m[1]], p = i.e('COPY', i.h.xl, i.at()); if (!i.g.big) { i.put('LOAD', i.r(0), ram(i.g), p); return; } for (let k = 0; k < 16; k += n) i.put('LOAD', i.r(0, n, k), ram(i.g), i.next(p, k)); }],
  [/^st\.([bhwd])$/, 'vm', (i, m) => { const n = SIZE[m[1]], p = i.at(); if (!i.g.big) { i.save(p, i.r(0)); return; } for (let k = 0; k < 16; k += n) i.save(i.next(p, k), i.r(0, n, k)); }],
  [/^move\.v$/, 'vv', (i) => i.put('COPY', i.r(0), i.r(1))],
  [/^(and|or|xor|nor)\.v$/, 'vvv', (i, m) => { const v = i.e(m[1] === 'and' ? 'INT_AND' : m[1] === 'xor' ? 'INT_XOR' : 'INT_OR', 16, i.r(1), i.r(2)); i.to(0, m[1] === 'nor' ? i.e('INT_NEGATE', 16, v) : v, 16); }],
  [/^(bmnz|bmz|bsel)\.v$/, 'vvv', (i, m) => {
    // the bits of one value where the mask is set, those of the other where it is clear
    const [yes, no, mask] = m[1] === 'bmnz' ? [1, 0, 2] : m[1] === 'bmz' ? [0, 1, 2] : [2, 1, 0]; i.to(0, i.e('INT_OR', 16, i.e('INT_AND', 16, i.r(yes), i.r(mask)), i.e('INT_AND', 16, i.r(no), i.e('INT_NEGATE', 16, i.r(mask)))), 16);
  }],
  [/^b(n?)z\.v$/, 'vb', (i, m) => i.jump(i.e(m[1] ? 'INT_NOTEQUAL' : 'INT_EQUAL', 1, i.e('INT_OR', 8, i.r(0, 8, 0), i.r(0, 8, 8)), i.n(0, 8)))],
  [/^bn?z\.[bhwd]$/, 'vb', (i) => i.jump(i.e('CALLOTHER', 1, i.g.userop(`msa_${i.name.replace('.', '_')}`), i.r(0)))],
  [/^copy_([su])\.([bhwd])$/, 'gv', (i, m) => { const n = SIZE[m[2]]; i.to(0, i.e('COPY', n, i.r(1, n, n * i.element)), n, m[1] === 'u'); }],
  [/^insert\.([bhwd])$/, 'v', (i, m) => { const n = SIZE[m[1]]; i.put('COPY', i.r(0, n, n * i.element), i.r(2, n)); }],
  [/^insve\.([bhwd])$/, 'v', (i, m) => { const n = SIZE[m[1]]; i.put('COPY', i.r(0, n, n * i.element), i.r(2, n)); }],
  [/^c([tf])cmsa$/, '', (i, m) => { const x = i.h.xl; if (m[1] === 't') i.put('COPY', i.g.operand(i.args[0].k), i.r(1, 4)); else i.put(x === 8 ? 'INT_SEXT' : 'COPY', i.r(0), i.g.operand(i.args[1].k)); }],
  // ---- Cavium Octeon
  [/^baddu$/, 'ggg', (i) => i.to(0, i.e('INT_AND', 8, i.e('INT_ADD', 8, i.r(1), i.r(2)), i.n(0xff, 8)), 8)],
  [/^dmul$/, 'ggg', (i) => i.to(0, i.e('INT_MULT', 8, i.r(1), i.r(2)), 8)],
  [/^s(eq|ne)i?$/, 'gg', (i, m) => i.put('INT_ZEXT', i.r(0), i.e(m[1] === 'eq' ? 'INT_EQUAL' : 'INT_NOTEQUAL', 1, i.r(1), i.args[2].kind === 'g' ? i.r(2) : i.g.operand(i.args[2].k, 8)))],
  [/^bbit([01])(32)?$/, 'gub', (i, m) => i.jump(i.e(m[1] === '1' ? 'INT_NOTEQUAL' : 'INT_EQUAL', 1, i.e('INT_AND', 8, i.r(0), i.e('INT_LEFT', 8, i.n(m[2] ? 1n << 32n : 1, 8), i.r(1))), i.n(0, 8)))],
  [/^cins(32)?$/, 'gg', (i, m) => { const s = i.e('INT_SUB', 4, i.n(63), i.r(3)); i.to(0, i.e('INT_LEFT', 8, i.e('INT_RIGHT', 8, i.e('INT_LEFT', 8, i.r(1), s), s), m[1] ? i.e('INT_ADD', 4, i.r(2), i.n(32)) : i.r(2)), 8); }],
  [/^exts$/, 'gg', (i) => { const s = i.e('INT_SUB', 4, i.n(63), i.r(3)); i.to(0, i.e('INT_SRIGHT', 8, i.e('INT_LEFT', 8, i.r(1), i.e('INT_SUB', 4, s, i.r(2))), s), 8); }],
  [/^(d?)pop$/, 'gg', (i, m) => i.put('POPCOUNT', i.r(0), i.r(1, m[1] ? 8 : 4))],
  [/^la([acdisw])(d?)$/, 'gm', (i, m) => { const n = m[2] ? 8 : 4; atomic(i, n, (v) => (m[1] === 'a' ? i.e('INT_ADD', n, v, i.r(2, n)) : m[1] === 'w' ? i.r(2, n) : m[1] === 'c' ? i.n(0, n) : m[1] === 's' ? i.n(ones(n), n) : i.e(m[1] === 'i' ? 'INT_ADD' : 'INT_SUB', n, v, i.n(1, n)))); }],
  [/^saa(d?)$/, 'gm', (i, m) => { const n = m[1] ? 8 : 4, p = i.at(); i.save(p, i.e('INT_ADD', n, i.load(p, n), i.r(0, n))); }],
  // ---- the PlayStation 2: 128-bit registers (their upper halves are registers of their own), a second multiplier
  [/^lq$/, 'gm', (i) => { const p = i.e('INT_AND', 8, i.at(), i.n(-16n & ones(8), 8)); i.put('LOAD', i.r(0), ram(i.g), p); i.put('LOAD', up(i, 0), ram(i.g), i.next(p, 8)); }],
  [/^sq$/, 'gm', (i) => { const p = i.e('INT_AND', 8, i.at(), i.n(-16n & ones(8), 8)); i.save(p, i.r(0)); i.save(i.next(p, 8), up(i, 0)); }],
  [/^lqc2$/, 'Wm', (i) => i.put('LOAD', i.g.operand(i.args[0].k), ram(i.g), i.e('INT_AND', 8, i.at(), i.n(-16n & ones(8), 8)))],
  [/^sqc2$/, 'Wm', (i) => i.save(i.e('INT_AND', 8, i.at(), i.n(-16n & ones(8), 8)), i.g.operand(i.args[0].k))],
  [/^qmfc2(?:\.n?i)?$/, 'gW', (i) => toQuad(i, 0, i.g.operand(i.args[1].k))], [/^qmtc2(?:\.n?i)?$/, 'gW', (i) => i.put('PIECE', i.g.operand(i.args[1].k), up(i, 0), i.r(0))],
  [/^cfc2(?:\.n?i)?$/, 'gV', (i) => i.put('INT_SEXT', i.r(0), i.g.operand(i.args[1].k))], [/^ctc2(?:\.n?i)?$/, 'gV', (i) => i.put('COPY', i.g.operand(i.args[1].k), i.r(0, 4))],
  [/^m(ult|add)(u?)(1?)$/, 'ggg', (i, m) => { const p = product(i, 1, 2, !!m[2]); toHilo(i, m[1] === 'add' ? i.e('INT_ADD', 8, hilo(i, m[3]), p) : p, m[3]); i.put('COPY', i.r(0), i.reg(`lo${m[3]}`)); }],
  [/^m(ult|add|sub|ad)(u?)(1?)$/, 'gg', (i, m) => { const p = product(i, 0, 1, !!m[2]); toHilo(i, m[1] === 'ult' ? p : i.e(m[1] === 'sub' ? 'INT_SUB' : 'INT_ADD', 8, hilo(i, m[3]), p), m[3]); }],
  [/^div(u?)1$/, '', (i, m) => { const k = i.args.findIndex((a) => a.kind === 'g'), two = i.args.filter((a) => a.kind === 'g').length > 1, a = two ? i.r(k, 4) : i.n(0), b = i.r(two ? k + 1 : k, 4), q = i.e(m[1] ? 'INT_DIV' : 'INT_SDIV', 4, a, b), r = i.e(m[1] ? 'INT_REM' : 'INT_SREM', 4, a, b); i.put('INT_SEXT', i.reg('lo1'), q); i.put('INT_SEXT', i.reg('hi1'), r); }],
  [/^mf(hi|lo)1$/, 'g', (i, m) => i.put('COPY', i.r(0), i.reg(`${m[1]}1`))], [/^mt(hi|lo)1$/, 'g', (i, m) => i.put('COPY', i.reg(`${m[1]}1`), i.r(0))],
  [/^pmf(hi|lo)$/, 'g', (i, m) => { i.put('COPY', i.r(0), i.reg(m[1])); i.put('COPY', up(i, 0), i.reg(`${m[1]}1`)); }], [/^pmt(hi|lo)$/, 'g', (i, m) => { i.put('COPY', i.reg(m[1]), i.r(0)); i.put('COPY', i.reg(`${m[1]}1`), up(i, 0)); }],
  [/^mfsa$/, 'g', (i) => i.put('INT_ZEXT', i.r(0), i.reg('sa_reg'))], [/^mtsa$/, 'g', (i) => i.put('COPY', i.reg('sa_reg'), i.r(0, 4))],
  [/^mtsa([bh])$/, 'g', (i, m) => { const [k, s] = m[1] === 'b' ? [15, 3] : [7, 4]; i.put('INT_LEFT', i.reg('sa_reg'), i.e('INT_AND', 4, i.e('INT_XOR', 4, i.r(0, 4), i.r(1)), i.n(k)), i.n(s)); }],
  [/^pcpyld$/, 'ggg', (i) => { const a = i.e('COPY', 8, i.r(1)), b = i.e('COPY', 8, i.r(2)); i.put('COPY', i.r(0), b); i.put('COPY', up(i, 0), a); }],
  [/^pcpyud$/, 'ggg', (i) => { const a = i.e('COPY', 8, up(i, 1)), b = i.e('COPY', 8, up(i, 2)); i.put('COPY', i.r(0), a); i.put('COPY', up(i, 0), b); }],
  [/^p(and|or|xor|nor)$/, 'ggg', (i, m) => { for (const h of [(k: number) => i.r(k), (k: number) => up(i, k)]) { const v = i.e(m[1] === 'and' ? 'INT_AND' : m[1] === 'xor' ? 'INT_XOR' : 'INT_OR', 8, h(1), h(2)); i.put(m[1] === 'nor' ? 'INT_NEGATE' : 'COPY', h(0), v); } }],
  [/^qfsrv$/, 'ggg', (i) => toQuad(i, 0, i.e('CALLOTHER', 16, i.g.userop('qfsrv'), quad(i, 1), quad(i, 2), i.reg('sa_reg')))],
  [/^pdiv(?:b|u)?w$/, 'gg', (i) => bothNamed(i, [quad(i, 0), quad(i, 1)])],
  [/^(?:pm(?:ult|add|sub)(?:u?w|h)|phm(?:ad|sb)h)$/, 'ggg', (i, m) => {
    // the results are in HI and LO; the destination gets their even words
    bothNamed(i, [quad(i, 1), quad(i, 2), ...(/ult/.test(m[0]) ? [] : [i.e('PIECE', 16, i.reg('lo1'), i.reg('lo')), i.e('PIECE', 16, i.reg('hi1'), i.reg('hi'))])]);
    i.put('PIECE', i.r(0), low(i, i.reg('hi')), low(i, i.reg('lo'))); i.put('PIECE', up(i, 0), low(i, i.reg('hi1')), low(i, i.reg('lo1')));
  }],
  [/^pmfhl\.(\w+)$/, 'g', (i, m) => toQuad(i, 0, i.e('CALLOTHER', 16, i.g.userop(`pmfhl_${m[1]}`), i.e('PIECE', 16, i.reg('lo1'), i.reg('lo')), i.e('PIECE', 16, i.reg('hi1'), i.reg('hi'))))],
  [/^pmthl\.lw$/, 'g', (i) => { const v = quad(i, 0), [a, b, c, d] = [0, 4, 8, 12].map((k) => i.e('SUBPIECE', 4, v, i.n(k))); for (const [r, w] of [['lo', a], ['hi', b], ['lo1', c], ['hi1', d]] as const) i.put('PIECE', i.reg(r), i.e('SUBPIECE', 4, i.reg(r), i.n(4)), w); }],
  [/^p(?!lzcw|ref)\w+$/, 'gg', (i) => toQuad(i, 0, i.e('CALLOTHER', 16, i.g.userop(i.name), ...i.args.slice(1).map((a, k) => (a.kind === 'g' ? quad(i, k + 1) : i.r(k + 1)))))],
  [/^(adda|suba|mula|madda|msuba)\.s$/, 'ff', (i, m) => { const p = m[1][0] === 'm' ? i.e('FLOAT_MULT', 4, i.r(0, 4), i.r(1, 4)) : null, a = i.reg('facc'); if (!p) i.put(m[1] === 'adda' ? 'FLOAT_ADD' : 'FLOAT_SUB', a, i.r(0, 4), i.r(1, 4)); else if (m[1] === 'mula') i.put('COPY', a, p); else i.put(m[1] === 'madda' ? 'FLOAT_ADD' : 'FLOAT_SUB', a, a, p); }],
  [/^c\.(lt|le)\.s$/, 'ff', (i, m) => setCode(i, -1, 0, i.e(m[1] === 'lt' ? 'FLOAT_LESS' : 'FLOAT_LESSEQUAL', 1, i.r(0, 4), i.r(1, 4)))],
  [/^(max|min)\.s$/, 'fff', (i, m) => i.named(`f_${m[1]}`)], [/^rsqrt\.s$/, 'fff', (i) => i.to(0, i.e('FLOAT_DIV', 4, i.r(1, 4), i.e('FLOAT_SQRT', 4, i.r(2, 4))), 4)], [/^trunc\.w\.s$/, 'ff', (i) => i.to(0, i.e('TRUNC', 4, i.r(1, 4)), 4)],
  // ---- the PSP, R4010, TX39 and TX49, VR4100, VR5400, XLR
  [/^(max|min)$/, 'ggg', (i, m) => { const a = i.r(1, 4), b = i.r(2, 4); i.choose(0, i.e('INT_SLESS', 1, a, b), m[1] === 'max' ? b : a, m[1] === 'max' ? a : b, 4); }],
  [/^cl([oz])$/, 'gg', (i, m) => i.put('LZCOUNT', i.r(0), m[1] === 'o' ? i.e('INT_NEGATE', 4, i.r(1, 4)) : i.r(1, 4))],
  [/^wsbw$/, 'gg', (i) => { const a = i.r(1, 4), b = i.e('INT_OR', 4, i.e('INT_LEFT', 4, i.e('INT_AND', 4, a, i.n(0xff00ff)), i.n(8)), i.e('INT_AND', 4, i.e('INT_RIGHT', 4, a, i.n(8)), i.n(0xff00ff))); i.to(0, i.e('INT_OR', 4, i.e('INT_LEFT', 4, b, i.n(16)), i.e('INT_RIGHT', 4, b, i.n(16))), 4); }],
  [/^dmult(u?)$/, 'ggg', (i, m) => { const c = m[1] ? 'INT_ZEXT' : 'INT_SEXT', p = i.e('INT_MULT', 16, i.e(c, 16, i.r(1)), i.e(c, 16, i.r(2))); i.put('SUBPIECE', i.reg('lo'), p, i.n(0)); i.put('SUBPIECE', i.reg('hi'), p, i.n(8)); i.put('COPY', i.r(0), i.reg('lo')); }],
  [/^m(ul|acc|sac)(s?)(hi)?(u?)$/, 'ggg', (i, m) => { const p = product(i, 1, 2, !!m[4]); toHilo(i, m[1] === 'ul' ? (m[2] ? i.e('INT_2COMP', 8, p) : p) : i.e(m[1] === 'acc' ? 'INT_ADD' : 'INT_SUB', 8, hilo(i), p)); i.put('COPY', i.r(0), i.reg(m[3] ? 'hi' : 'lo')); }],
  [/^(d?)madd16$/, 'gg', (i, m) => { const p = i.e('INT_MULT', 8, i.e('INT_SEXT', 8, i.r(0, 2)), i.e('INT_SEXT', 8, i.r(1, 2))); if (m[1]) i.put('INT_ADD', i.reg('lo'), i.reg('lo'), p); else toHilo(i, i.e('INT_ADD', 8, hilo(i), p)); }],
  [/^dmacc(u?)$/, 'ggg', (i, m) => { const p = product(i, 1, 2, !!m[1]), l = i.reg('lo'); i.put('INT_ADD', l, l, p); i.put('COPY', i.r(0), l); }],
  [/^(ldadd|swap)(w|wu|d)$/, 'gg', (i, m) => { const n = m[2] === 'd' ? 8 : 4, p = i.e('COPY', 8, i.r(1)), v = i.load(p, n), w = m[1] === 'swap' ? i.r(0, n) : i.e('INT_ADD', n, v, i.r(0, n)); i.save(p, w); i.to(0, v, n, m[2] === 'wu'); }],
  // ---- Loongson: products and divisions with one result, memory with an index, pairs of registers, floating-point registers as integers
  [/^(gs)?(d?)(mult|div|mod)(u?)(\.g)?$/, 'ggg', (i, m) => { const n = m[2] ? 8 : 4; i.to(0, i.e(m[3] === 'mult' ? 'INT_MULT' : `INT_${m[4] ? '' : 'S'}${m[3] === 'div' ? 'DIV' : 'REM'}`, n, i.r(1, n), i.r(2, n)), n); }],
  [/^(d?)ct([oz])$/, 'gg', (i, m) => { const n = m[1] ? 8 : 4, a = m[2] === 'o' ? i.e('INT_NEGATE', n, i.r(1, n)) : i.r(1, n); i.put('POPCOUNT', i.r(0), i.e('INT_AND', n, i.e('INT_NEGATE', n, a), i.e('INT_SUB', n, a, i.n(1, n)))); }],
  [/^gs([ls])([bhwd])(le|gt)(?:c1)?$/, '', (i, m) => {
    // a load or a store only when its address is within a bound (else an address error)
    const n = SIZE[m[2]], p = i.e('COPY', 8, i.r(1)); i.put('CALLOTHER', null, i.g.userop(`gs${m[3]}`), p, i.r(2)); if (m[1] === 's') i.save(p, i.r(0, n)); else i.to(0, i.load(p, n), n);
  }],
  [/^gs([ls])([bhwd])x(?:c1)?$/, '', (i, m) => { const n = SIZE[m[2]], p = i.at(); if (m[1] === 's') i.save(p, i.r(0, n)); else i.to(0, i.load(p, n), n); }],
  [/^gs([ls])q(?:c1)?$/, '', (i, m) => {
    // the second register at the address, the first one after it
    const p = i.e('COPY', 8, i.at()); if (m[1] === 's') { i.save(p, i.r(1, 8)); i.save(i.next(p, 8), i.r(0, 8)); } else { const v = i.load(p, 8), w = i.load(i.next(p, 8), 8); i.to(1, v, 8); i.to(0, w, 8); }
  }],
  [/^gs([ls])([wd])([lr])c1$/, 'fm', (i, m) => {
    // the part of a number at any address that lies in one aligned word (little-endian): its upper bytes (l) or its lower ones (r)
    const n = SIZE[m[2]], a = i.at(), b = i.e('INT_MULT', 8, i.e('INT_AND', 8, a, i.n(n - 1, 8)), i.n(8, 8)), p = i.e('INT_AND', 8, a, i.n(ones(8) ^ BigInt(n - 1), 8)), v = i.load(p, n), s = m[3] === 'r' ? b : i.e('INT_SUB', 8, i.n(8 * n - 8, 8), b), all = i.n(ones(n), n), f = i.r(0, n);
    const [into, back] = m[3] === 'r' ? ['INT_RIGHT', 'INT_LEFT'] : ['INT_LEFT', 'INT_RIGHT'];
    if (m[1] === 'l') i.to(0, i.e('INT_OR', n, i.e(into, n, v, s), i.e('INT_AND', n, f, i.e('INT_NEGATE', n, i.e(into, n, all, s)))), n);
    else i.save(p, i.e('INT_OR', n, i.e(back, n, f, s), i.e('INT_AND', n, v, i.e('INT_NEGATE', n, i.e(back, n, all, s)))));
  }],
  [/^(d?)(add|sub)(u?)$/, 'fff', (i, m) => { const n = m[1] ? 8 : 4, v = i.e(m[2] === 'add' ? 'INT_ADD' : 'INT_SUB', n, i.r(1, n), i.r(2, n)); i.put(n === 8 ? 'COPY' : 'INT_SEXT', i.r(0, 8), v); }],
  [/^(d?)s(ll|ra|rl)$/, 'fff', (i, m) => {
    // a count of the size of the number or more gives 0
    const n = m[1] ? 8 : 4, c = i.r(2, 8), s = i.e('INT_AND', 8, c, i.n(8 * n - 1, 8)), v = i.e(m[2] === 'll' ? 'INT_LEFT' : m[2] === 'ra' ? 'INT_SRIGHT' : 'INT_RIGHT', n, i.r(1, n), s), w = n === 8 ? v : i.e('INT_SEXT', 8, v), few = i.e('INT_ZEXT', 8, i.e('INT_LESS', 1, c, i.n(8 * n, 8)));
    i.to(0, i.e('INT_AND', 8, w, i.e('INT_2COMP', 8, few)), 8);
  }],
  [/^(and|or|xor|nor|pandn)$/, 'fff', (i, m) => { const a = m[1] === 'pandn' ? i.e('INT_NEGATE', 8, i.r(1, 8)) : i.r(1, 8), v = i.e(m[1] === 'and' || m[1] === 'pandn' ? 'INT_AND' : m[1] === 'xor' ? 'INT_XOR' : 'INT_OR', 8, a, i.r(2, 8)); i.to(0, m[1] === 'nor' ? i.e('INT_NEGATE', 8, v) : v, 8); }],
  [/^s(eq|lt|le)(u?)$/, 'ff', (i, m) => setCode(i, -1, 0, i.e(m[1] === 'eq' ? 'INT_EQUAL' : `INT_${m[2] ? '' : 'S'}LESS${m[1] === 'le' ? 'EQUAL' : ''}`, 1, i.r(0, 8), i.r(1, 8)))],
  // ---- pairs of singles, and products added to a third number
  [/^(abs|neg|mov)\.ps$/, 'ff', (i, m) => each(i, (v, n) => i.e(m[1] === 'abs' ? 'FLOAT_ABS' : m[1] === 'neg' ? 'FLOAT_NEG' : 'COPY', n, v(1)))],
  [/^(sqrt|recip|rsqrt)\.ps$/, 'ff', (i, m) => each(i, (v, n) => { const r = m[1] === 'recip' ? v(1) : i.e('FLOAT_SQRT', n, v(1)); return m[1] === 'sqrt' ? r : i.e('FLOAT_DIV', n, i.n(ONE[n], n), r); })],
  [/^(add|sub|mul|div)\.ps$/, 'fff', (i, m) => each(i, (v, n) => i.e(({ add: 'FLOAT_ADD', sub: 'FLOAT_SUB', mul: 'FLOAT_MULT', div: 'FLOAT_DIV' } as Record<string, string>)[m[1]], n, v(1), v(2)))],
  [/^(n?)m(add|sub)\.(?:s|d|ps)$/, 'fff', (i, m) => each(i, (v, n) => {
    const c = m[2] === 'add' ? 'FLOAT_ADD' : 'FLOAT_SUB', p = i.e('FLOAT_MULT', n, v(1), v(2)); if (i.set === 'r5900') return i.e(c, n, i.reg('facc'), p); // its accumulator, and not the destination
    const r = i.e(c, n, p, v(0)); return m[1] ? i.e('FLOAT_NEG', n, r) : r;
  })],
  [/^c\.(\w+)\.ps$/, 'ff', (i, m) => { const l = [0, 4].map((at) => test(i, m[1], i.r(0, 4, at), i.r(1, 4, at))); l.forEach((v, h) => setCode(i, -1, h, v)); }],
];

// ------------------------------------------------------------------------------------------------ operands of their own
/** The number held by the field of register argument k, as a number. */
function digit(i: Ins, k: number): number { const a = i.args[k], c = i.g.operandNames(i.c).length; i.g.field(i.c, c, 'number', parts(i.g, i.mic, [[a.lo, a.n]])); return c; }
/** The upper half of general register k on the PlayStation 2; the 128 bits; and 128 bits put there. */
function up(i: Ins, k: number): unknown {
  const a = i.args[k], n = `up${a.lo}`, l = i.g.operandNames(i.c), at = l.indexOf(n); if (at >= 0) return i.g.operand(at);
  i.g.registerList(n, GPR.map((r) => `${r}_h`), parts(i.g, i.mic, [[a.lo, 5]])[0][0], 5); i.g.field(i.c, l.length, n, parts(i.g, i.mic, [[a.lo, 5]])); if (!i.g.setOperand(i.c, l.length, n)) throw new Error(n); return i.g.operand(l.length);
}
const quad = (i: Ins, k: number): unknown => i.e('PIECE', 16, up(i, k), i.r(k));
const toQuad = (i: Ins, k: number, v: unknown): void => { const lo = i.e('SUBPIECE', 8, v, i.n(0)), hi = i.e('SUBPIECE', 8, v, i.n(8)); i.put('COPY', i.r(k), lo); i.put('COPY', up(i, k), hi); };
/** The 128 bits of LO and those of HI, each the result of a named operation (name_lo, name_hi). */
const bothNamed = (i: Ins, ins: unknown[]): void => { const l = ['lo', 'hi'].map((r) => i.e('CALLOTHER', 16, i.g.userop(`${i.name}_${r}`), ...ins)); (['lo', 'hi'] as const).forEach((r, k) => { i.put('SUBPIECE', i.reg(r), l[k], i.n(0)); i.put('SUBPIECE', i.reg(`${r}1`), l[k], i.n(8)); }); };

/** Registers of the vector unit that have a name: the quotient, the immediate and the random number are among its control registers. */
const VU: Record<string, string> = { Q: 'vi22', I: 'vi21', R: 'vi20', ACC: 'vacc', MAC: 'vi17', CLIP: 'vi18' }, CHANNELS = Array.from({ length: 16 }, (_, i) => [...'wzyx'].filter((_c, b) => (i >> b) & 1).reverse().join(''));
/** The instructions of the vector unit: exact for its integers and its divisions; the others are named, with what the channels that are not written keep, and the channels (x: 8, y: 4, z: 2, w: 1). */
const vector = (i: Ins): void => {
  const n = i.name, a = (k: number) => i.r(k), half = (code: string, k: number, ...v: unknown[]): void => i.put('INT_AND', a(k), i.e(code, 4, ...v), i.n(0xffff)), part = (k: number): unknown => i.e('SUBPIECE', 4, i.e('INT_RIGHT', 16, a(k), i.e('INT_LEFT', 4, i.g.operand(i.args[k].kp, 4), i.n(5))), i.n(0)); let m: RegExpExecArray | null;
  if (/^v(?:nop|waitq)$/.test(n)) return;
  if ((m = /^vi(add|sub|and|or)i?$/.exec(n))) { half(({ add: 'INT_ADD', sub: 'INT_SUB', and: 'INT_AND', or: 'INT_OR' } as Record<string, string>)[m[1]], 0, a(1), i.args[2].kind === 's' ? i.g.operand(i.args[2].k, 4) : a(2)); return; }
  if (n === 'vmtir') { half('COPY', 0, part(1)); return; }
  if ((m = /^v(div|sqrt|rsqrt)$/.exec(n))) { const d = m[1] === 'div' ? part(2) : i.e('FLOAT_SQRT', 4, i.e('FLOAT_ABS', 4, part(m[1] === 'sqrt' ? 1 : 2))); i.put(m[1] === 'sqrt' ? 'COPY' : 'FLOAT_DIV', a(0), ...(m[1] === 'sqrt' ? [d] : [part(1), d])); return; }
  const v = i.args.findIndex((x) => x.mode === '++' || x.mode === '--'), move = (code: string) => { if (v >= 0) half(code, v, a(v), i.n(1)); }; if (v >= 0 && i.args[v].mode === '--') move('INT_SUB');
  const w = i.args.findIndex((x) => x.role !== ''), old = w >= 0 && i.args[w].role === '+' ? [a(w)] : [], acc = /^v(?:madd|msub|opmsub)(?!a)/.test(n) ? [i.reg('vacc')] : [], ins = i.args.flatMap((x, k) => (x.role ? [] : [/[us]/.test(x.kind) ? i.g.operand(x.k, 4) : a(k), ...(x.part === undefined ? [] : [i.g.operand(x.kp, 4)])]));
  const clip = /^vclipw/.test(n) ? i.reg('vi18') : null; i.put('CALLOTHER', clip ?? (w < 0 ? null : a(w)), i.g.userop(n.replace('.', '_')), ...(clip ? [clip] : old), ...acc, ...ins, ...(i.channels >= 0 ? [i.g.operand(i.channels, 4)] : [])); if (v >= 0 && i.args[v].mode === '++') move('INT_ADD');
};

const GPR = ['zero', 'at', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3', 't0', 't1', 't2', 't3', 't4', 't5', 't6', 't7', 's0', 's1', 's2', 's3', 's4', 's5', 's6', 's7', 't8', 't9', 'k0', 'k1', 'gp', 'sp', 's8', 'ra'];
const MSACONTROL = ['ir', 'csr', 'access', 'save', 'modify', 'request', 'map', 'unmap'];
/** Tables of the grammar that read and write a general register at its usual places, and its floating-point registers (then those that hold eight bytes). */
const READ: Record<number, string> = { 16: 'RTsrc', 21: 'RSsrc' }, WRITE: Record<number, string> = { 11: 'RD', 16: 'RT', 21: 'RS' };
const FLOAT: Record<number, [string, string]> = { 6: ['fd', 'fdD'], 11: ['fs', 'fsD'], 16: ['ft', 'ftD'], 21: ['fr', 'frD'] };
/** Fields as the architecture numbers them: in little-endian micro-MIPS the first halfword holds the upper bits. */
const parts = (g: Grammar, mic: boolean, l: [number, number][]): [number, number][] => (!mic || g.big ? l : l.flatMap(([lo, n]): [number, number][] => (lo < 16 && lo + n > 16 ? [[0, lo + n - 16], [lo + 16, 16 - lo]] : [[lo ^ 16, n]])));

// ------------------------------------------------------------------------------------------------ the instructions built
/** The instructions of the coprocessors, corrected; the sets always read; those of 64-bit processors; those of the makers, each in a variant of the language (and what it keeps of the others). */
const BASE = ['cop', 'copold', 'cop6', 'mic', 'micold', 'mic6'], BASE32 = ['cop32'], BASE64 = ['cop64', 'mic64', 'micold64', 'mic664'], ALWAYS = ['dsp', 'mt', 'mcu', 'virt', 'xpa', 'crc', 'ginv', 'eva', 'mips3d', 'smart', 'msa', 'r6'], LONG = [...BASE64, 'dsp64', 'virt64', 'crc64', 'msa64'];
const MAKERS = ['mdmx', 'octeon', 'r5900', 'vu0', 'allegrex', 'loongson2', 'loongson3', 'vr4100', 'vr5400', 'sb1', 'xlr', 'tx39', 'r4650', 'r4010'];
const KEEPS: Record<string, RegExp> = { octeon: /^(?:virt|virt64|xpa|eva|ginv)$/, loongson3: /^(?:dsp|dsp64|msa|msa64|virt|virt64)$/ };
/** The release that alone has an instruction: 1 for Release 6, 0 for the older ones; both when there is none. */
const release = (set: string, name: string, mic: boolean): 0 | 1 | undefined =>
  (/^(?:crc(?:64)?|r6|cop6|mic6|mic664)$/.test(set) || /^(?:ginv[it]|llwpe|scwpe|bposge32c)$/.test(name) ? 1 : MAKERS.includes(set) || /^(?:mips3d|smart|copold|cop32|micold(?:64)?)$/.test(set) || mic && /^bn?z\./.test(name) || !mic && /^[cm][ft]th?c2$/.test(name) || /^(?:[ls]w[lr]e|dappend|prepend[wd]|dbalign)$/.test(name) || /^msa/.test(set) && /^d?lsa$/.test(name) ? 0 : undefined);
/** The registers of list n of ldm and sdm, as they are printed (“s3+”: from s0 to s3): the low four bits count them, the fifth adds ra. */
const saved = (n: number): string[] => { const k = n & 15; return [...(k === 9 ? ['s7+', 's8'] : k > 1 ? [`s${k - 1}+`] : k ? ['s0'] : []), ...(n & 16 ? ['ra'] : [])]; };
const savedAll = (n: number): string[] => saved(n).flatMap((s) => { const m = /^s(\d)\+$/.exec(s); return m ? Array.from({ length: +m[1] + 1 }, (_, i) => `s${i}`) : [s]; });
/** Instructions of the tables that are others under another name, or written elsewhere. */
const SAME = /^(?:movnz|rorv?|rotrv|dror(?:32|v)?)$/;
const meets = (a: Pat, b: Pat): boolean => (['ctx', 'ins'] as const).every((p) => a[p].m.every((m, j) => !(((a[p].v[j] ?? 0) ^ (b[p].v[j] ?? 0)) & (m ?? 0) & (b[p].m[j] ?? 0))));
const span = (lo: number, n: number): number => (n >= 32 ? 0xffffffff : (((1 << n) - 1) << lo)) >>> 0;
const covers = (a: Arg): number => (a.kind === '"' ? 0 : a.kind === 'm' ? (span(a.base!, 5) | (a.index === undefined ? 0 : span(a.index, 5)) | (a.off ? covers(a.off) : 0)) >>> 0 : (span(a.lo, a.n) | (a.suf === '*' ? span(21, 4) : 0) | (a.part === undefined ? 0 : span(a.part, 2))) >>> 0);

/** The additional sets on either reader of a grammar; sets: those of the variant of the language. */
export function mipsSets(h: MipsKit, sets: string[]): void {
  const { g, k: t, xl } = h, maker = MAKERS.filter((s) => sets.includes(s)), errors: string[] = [];
  const keep = (s: string) => /^(?:cop|mic)/.test(s) || maker.every((m) => KEEPS[m]?.test(s) ?? false), wanted = [...[...BASE, ...ALWAYS, ...(xl === 8 ? LONG : BASE32)].filter(keep), ...maker];
  // MSA needs floating-point registers of eight bytes: they are the lower halves of its own
  const msa = (h.fl === 8 || sets.includes('fp64')) && wanted.includes('msa'); if (!msa) for (const s of ['msa', 'msa64']) { const i = wanted.indexOf(s); if (i >= 0) wanted.splice(i, 1); }
  if (msa) { for (let i = 0; i < 32; i++) { if (h.fl === 8) g.moveRegister(`f${i}`, 0x1000 + 16 * i + (g.big ? 8 : 0)); g.addRegister(`w${i}`, 0x1000 + 16 * i, 16); } MSACONTROL.forEach((n, i) => g.addRegister(`msa_${n}`, 0x1220 + 4 * i, 4)); }
  if (wanted.includes('smart')) g.addRegister('acx', 0x3080, xl); if (wanted.includes('mt')) g.addRegister('thread_DSPControl', xl === 8 ? 0x35b0 : 0x3460, xl);
  if (wanted.includes('r5900')) { GPR.forEach((r, i) => g.addRegister(`${r}_h`, 0x5000 + 8 * i, 8)); g.addRegister('sa_reg', 0x5100, 4); g.addRegister('facc', 0x5110, 4); for (let i = 0; i < 32; i++) { g.addRegister(`vf${i}`, 0x5200 + 16 * i, 16); g.addRegister(`vi${i}`, 0x5400 + 4 * i, 4); } g.addRegister('vacc', 0x5480, 16); }
  // what the grammar has already, by name
  const at = new Map<number, Pat[]>(), byName = new Map<string, number[]>();
  const walk = (n: Grammar['root']): void => { if (n.leaf) { for (const p of n.leaf.pats) if (p.id >= 0) (at.get(p.id) ?? at.set(p.id, []).get(p.id)!).push(p.pat); } else n.kids.forEach(walk); }; walk(g.root);
  for (const c of at.keys()) { const n = String(g.pieces(c)[0]).toLowerCase(); (byName.get(n) ?? byName.set(n, []).get(n)!).push(c); }
  const first = (re: RegExp, mic: boolean): number => { for (const [c, l] of at) if (re.test(g.text(c)) && (mic ? h.micro(c) : h.standard(c)) && l.length) return c; throw new Error(`no ${re.source}`); };
  const from = new Map<string, number>(), model = (mic: boolean, jump: boolean): number => { const key = `${mic} ${jump}`; let c = from.get(key); if (c === undefined) from.set(key, c = jump ? first(mic ? /^bal? <Rel16_mic>/ : /^bc1f <Rel16>$/, mic) : first(/^ssnop$/, mic)); return c; };
  const context = (mic: boolean, rel: 0 | 1 | undefined): Pat['ctx'] => { const m: number[] = [], v: number[] = [], put = (i: number, x: 0 | 1) => { m[i >> 3] = (m[i >> 3] ?? 0) | (0x80 >> (i & 7)); v[i >> 3] = (v[i >> 3] ?? 0) | (x ? 0x80 >> (i & 7) : 0); }; put(ISA_MODE, mic ? 1 : 0); if (mic) put(RELP, 0); if (rel !== undefined) put(REL6, rel); return { m: Array.from(m, (x) => x ?? 0), v: Array.from(v, (x) => x ?? 0) }; };
  const pattern = (mask: number, val: number, mic: boolean, rel: 0 | 1 | undefined): Pat => { const m = [0, 0, 0, 0], v = [0, 0, 0, 0]; for (let b = 0; b < 32; b++) if ((mask >>> b) & 1) { const i = insBit(b, mic, g.big), j = i >> 3, y = 0x80 >> (i & 7); m[j] |= y; if ((val >>> b) & 1) v[j] |= y; } return { ctx: context(mic, rel), ins: { m, v } }; };
  const put = (c: number, k: number, name: string, a: { lo: number; n: number }, mic: boolean, form?: FieldForm) => g.field(c, k, name, parts(g, mic, [[a.lo, a.n]]), form);
  const place16 = (lo: number, mic: boolean) => (mic && !g.big ? lo ^ 16 : lo);
  const list = (name: string, regs: (string | null)[], lo: number, n: number, mic: boolean): string => { const l = place16(lo, mic), id = `${name}_${l}`; g.registerList(id, regs, l, n); return id; };
  const names = (name: string, of: string[], lo: number, n: number): string => { const id = `${name}_${lo}`; g.nameList(id, of, lo, n); return id; };
  const FP = Array.from({ length: 32 }, (_, i) => `f${i}`), FPD = FP.map((f, i) => (h.fl === 8 ? f : i % 2 ? (sets.includes('fp64') ? `${f}_64` : null) : `${f}_${i + 1}`)), VEC = FP.map((f) => `w${f.slice(1)}`), AC = ['ac0', 'ac1', 'ac2', 'ac3'];

  /** The constructors made for the maker; the first word of any. */
  const mine = new Set<number>(), word = (c: number): string => String(g.pieces(c)[0]).toLowerCase();
  /** One instruction: its operands, its text, its place and what it computes. */
  const one = (set: string, name: string, args: Arg[], val: number, fixed: number, mic: boolean, element = 0): void => {
    const rel = release(set, name, mic), mask = (~args.reduce((b, a) => b | covers(a), 0) | fixed) >>> 0, pat = pattern(mask, val, mic, rel);
    // what the grammar has under this name stays; a maker's form of it (with a destination…) is added
    const own = maker.includes(set); if (!/^dsp/.test(set) && byName.get(name)?.some((c) => at.get(c)!.some((q) => (own ? within(pat, q) : meets(q, pat))))) return;
    // the encodings of a maker are no longer those of others
    if (own) allLeaves(g.root, (l) => { for (let j = l.pats.length - 1; j >= 0; j--) { const q = l.pats[j]; if (q.id >= 0 && !mine.has(q.id) && within(q.pat, pat) && word(q.id) !== name) l.remove(j); } });
    const slot = args.some((a) => a.kind === 'b') && !/^bposge32c$/.test(name), c = g.clone(model(mic, slot), name); let k = 0;
    const field = (label: string, a: { lo: number; n: number }, table?: string, form?: FieldForm): number => { put(c, k, label, a, mic, form); if (table && !g.setOperand(c, k, table)) throw new Error(`table ${table}`); return k++; };
    const general = (lo: number, role: string): number => { const T = role ? (mic ? undefined : WRITE[lo]) : mic ? (xl === 4 ? ({ 16: 'RS0L', 21: 'RT5L' } as Record<number, string>)[lo] : undefined) : READ[lo]; return field(role ? 'rd' : 'rs', { lo, n: 5 }, T && g.hasTable(T) ? T : list('gpr', GPR, lo, 5, mic)); };
    const channels = args.some((a) => a.suf === '*') ? field('channels', { lo: 21, n: 4 }, names('channels', CHANNELS, 21, 4)) : -1, pieces: (string | number)[] = channels < 0 ? [name] : [`${name}.`, channels], placed: Placed[] = []; let sep = ' '; if (own) mine.add(c);
    const suffix = (a: Arg): (string | number)[] => (a.suf === '*' ? [channels] : a.suf === '~' ? [name.split('.')[0].slice(-1)] : a.suf === '!' ? [name.replace(/.*\./, '')] : []);
    const say = (...x: (string | number)[]) => { pieces.push(sep, ...x); sep = ', '; };
    for (const a of args) {
      const p: Placed = { ...a, k: -1, kb: -1, ki: -1, ko: -1, wide: -1, kp: -1 };
      switch (a.kind) {
        case '"': if (a.text!.startsWith('[')) pieces.push(a.text!); else say(a.text === '=' ? placed[0].k : a.text!); break;
        case 'g': say(p.k = general(a.lo, a.role)); break;
        case 'j': pieces.push('[', p.k = general(a.lo, ''), ']'); break;
        case 'i': pieces.push('[', p.k = field('index', a), ']'); break;
        case 'f': case 'd': {
          const T = mic ? undefined : FLOAT[a.lo], double = a.kind === 'd' || !/\.[sw]$/.test(name) && !/^(?:gs[ls]w|m[ft]th?c1$)/.test(name); say(p.k = field('fr', a, T ? T[0] : list('fpr', FP, a.lo, 5, mic)));
          p.wide = h.fl === 8 ? p.k : double ? field('frD', a, T ? T[1] : list('fpd', FPD, a.lo, 5, mic)) : -1; break;
        }
        case 'v': say(p.k = field('wr', a, list('msa', VEC, a.lo, 5, mic))); break;
        case 'a': say(p.k = field('ac', a, list('acc', AC, a.lo, 2, mic))); break;
        case 'q': say(p.k = field('msacontrol', a, list('msac', [...MSACONTROL.map((n) => `msa_${n}`), ...new Array(24).fill(null)], a.lo, 5, mic))); break;
        case 'W': p.k = field('vf', a, list('vf', FP.map((f) => `v${f}`), a.lo, 5, mic)); if (a.part !== undefined) p.kp = field('component', { lo: a.part, n: 2 }, names('component', ['x', 'y', 'z', 'w'], a.part, 2)); say(p.k, ...(p.kp >= 0 ? [p.kp] : suffix(a))); break;
        case '%': say(a.text!, ...suffix(a)); break;
        case 'V': p.k = field('vi', a, list('vi', FP.map((f) => `vi${f.slice(1)}`), a.lo, 5, mic)); say(...(a.mode ? [a.mode === '--' ? '(--' : '(', p.k, a.mode === '++' ? '++)' : ')'] : [p.k])); break;
        case 'b': {
          p.k = field('target', { lo: 0, n: 16 }, mic ? undefined : 'Rel16'); say(p.k); if (!mic) break;
          const as = model(true, true); if (!g.operandLike(c, p.k, as, g.operandNames(as).indexOf('Rel16_mic'))) throw new Error('Rel16_mic'); break;
        }
        case 'm':
          p.kb = general(a.base!, ''); if (a.index !== undefined) p.ki = general(a.index, ''); if (a.off) p.ko = field('offset', a.off, undefined, a.off.form);
          say(...(p.ko >= 0 && p.ki >= 0 ? [p.ko, '(', p.kb, ',', p.ki, ')'] : p.ki >= 0 ? [p.ki, '(', p.kb, ')'] : p.ko >= 0 ? [p.ko, '(', p.kb, ')'] : ['(', p.kb, ')'])); break;
        case 'c': say(p.k = field('cc', a)); break;
        case '0': { const id = `cop0_${element}_${place16(a.lo, mic)}`; g.listAt(id, `rd0_${element}`, place16(a.lo, mic), 5); say(p.k = field('cop', a, id)); break; }
        case 'C': say(p.k = field('number', a, names('cop', Array.from({ length: 32 }, (_, n) => `$${n}`), place16(a.lo, mic), 5))); break;
        case 'N': say(p.k = field('number', a, names('number', GPR, place16(a.lo, mic), 5))); break;
        case 'K': case 'u': case 's': say(p.k = field(a.kind === 'K' ? 'hwr' : 'imm', a, undefined, a.form)); break;
        default: throw new Error(`operand ${a.kind}`);
      }
      placed.push(p);
    }
    g.setPieces(c, pieces);
    const i = new Ins(h, c, set, name, placed, mic), kinds = args.map((a) => a.kind).join(''); i.element = element; i.channels = channels; i.list = (id, regs, lo, n) => g.operand(field(id, { lo, n }, list(id, regs, lo, n, mic))); i.beside = (lo) => i.list('gprnext', GPR.map((_, n) => GPR[(n + 1) & 31]), lo, 5);
    let done = set === 'vu0'; if (done) vector(i); else for (const [re, form, make] of EXACT) { const m = kinds.startsWith(form) ? re.exec(name) : null; if (m) { make(i, m); done = true; break; } }
    if (!done) {
      const u = (/^msa/.test(set) ? 'msa_' : set === 'mdmx' || set === 'vr5400' && /\.ob$/.test(name) ? 'mdmx_' : '') + (set === 'allegrex' && name === 'bitrev' ? 'bitrev32' : name.replace(/\./g, '_')), d = /^dsp/.test(set) ? control(i) : null;
      if (d && /^cmpu?\./.test(name)) i.named(u, [d], d); else if (d && /^pick\./.test(name)) i.named(u, [d]); else if (/^mdmx_c_/.test(u)) i.named(u, [i.reg('fcsr')], i.reg('fcsr'));
      else if (/^(?:dret|iret)$/.test(name)) i.ops.push(...g.ops(first(name === 'iret' ? /^eret$/ : /^deret$/, false)).filter((o) => o.code !== 'BUILD')); else i.named(u);
    }
    g.setOps(c, [...g.operandNames(c).map((_, n) => t.P('BUILD', null, t.K(n, 4))), ...i.ops]);
    // (mftr has the encoding that one assembler gives to shllv.ph when it writes register zero)
    const over = own || name === 'mftr' ? () => true : undefined; t.place(c, pat, over, true); t.place(c, pat, over);
  };
  /** A row: one instruction, or one for each element (MSA) or for each form of the last operand (MDMX: an element, a register, a number). */
  const build = (set: string, r: Row, mic: boolean): void => {
    const q = r.args.findIndex((a) => a.kind === 'Q'), e = /^(?:copy_[su]|insert|insve)\./.test(r.name) ? r.args.findIndex((a) => a.kind === 'i') : -1;
    if (e >= 0) { const a = r.args[e]; for (let n = 0; n < 1 << a.n; n++) one(set, r.name, r.args.map((x, j) => (j === e ? { ...x, kind: '"', text: `[${n}]` } : x)), (r.val | (n << a.lo)) >>> 0, 0, mic, n); return; }
    const list = r.args.findIndex((a) => a.kind === 'L');
    if (list >= 0) { const a = r.args[list]; for (let n = 1; n < 26; n++) if ((n & 15) < 10 && (n & 31) !== 0) one(set, r.name, r.args.map((x, j) => (j === list ? { ...x, role: '', kind: '"', text: saved(n).map((s) => s.replace(/^s(\d)\+$/, 's0-s$1')).join(',') } : x)), (r.val | (n << a.lo)) >>> 0, 0, mic, n); return; }
    // a register of coprocessor 0: one constructor for each select, that names its register
    const z = r.args.findIndex((a) => a.kind === '0');
    if (z >= 0) { const s = r.args[z + 1]; if (s) for (let n = 0; n < 1 << s.n; n++) one(set, r.name, r.args.filter((a) => a !== s), (r.val | (n << s.lo)) >>> 0, 0, mic, n); return; }
    if (q < 0) { one(set, r.name, r.args, r.val, r.fixed, mic); return; }
    const half = r.name.endsWith('.qh'), swap = (l: Arg[]) => [...r.args.slice(0, q), ...l, ...r.args.slice(q + 1)], reg: Arg = { role: '', kind: r.args[0].kind, lo: 16, n: 5, form: {} }, sel = (v: number) => (r.val | (v << 21)) >>> 0;
    one(set, r.name, swap([reg, half ? { role: '', kind: 'i', lo: 23, n: 2, form: {} } : { role: '', kind: 'i', lo: 22, n: 3, form: {} }]), sel(half ? 1 : 0), 0, mic);
    one(set, r.name, swap([reg]), sel(half ? 0x15 : 0x16), 0, mic); one(set, r.name, swap([{ role: '', kind: half ? 's' : 'u', lo: 16, n: 5, form: half ? { signed: true } : {} }]), sel(half ? 0x1d : 0x1e), 0, mic);
  };
  // the DSP module is replaced, or absent from a maker's processors: its instructions in the grammar go (those without an
  // accumulator among mult, mfhi… stay)
  const gone = new Set<number>();
  for (const set of ['dsp', ...(xl === 8 ? ['dsp64'] : [])]) for (const n of new Set(rows(STANDARD[set]).map((r) => r.name))) for (const c of SAME.test(n) ? [] : byName.get(n) ?? []) if (h.standard(c) && (!/^(?:m(?:add|sub|ult)u?|m[ft](?:hi|lo))$/.test(n) || /<ac/.test(g.text(c)))) gone.add(c);
  // those of the coprocessors are replaced too: numbers of registers taken for general registers, the choice of the register lost
  for (const [table, mic] of [[STANDARD, false], [MICRO, true]] as const) for (const n of new Set(BASE.concat(BASE64).flatMap((s) => rows(table[s] ?? '')).map((r) => r.name))) for (const c of byName.get(n) ?? []) if (mic ? h.micro(c) : h.standard(c)) gone.add(c);
  if (wanted.includes('xpa')) for (const n of ['cfc0', 'ctc0', 'mfhc0', 'mthc0']) for (const c of byName.get(n) ?? []) if (h.standard(c) || h.micro(c)) gone.add(c);
  // the loads and stores of another address space read a distance of 16 bits where there are nine
  for (const r of rows(STANDARD.eva)) for (const c of byName.get(r.name) ?? []) if (h.standard(c)) gone.add(c);
  drop(g, gone); for (const c of gone) at.set(c, []);
  // those that stay name no accumulator: they are the ones of HI and LO only, with zero in the field of the accumulator
  for (const n of ['mult', 'multu', 'madd', 'maddu', 'msub', 'msubu', 'mthi', 'mtlo', 'mfhi', 'mflo']) for (const c of byName.get(n) ?? []) if (h.standard(c) && !gone.has(c)) {
    const cut = (p: Pat): Pat => ({ ctx: p.ctx, ins: (n.startsWith('mf') ? [21, 22] : [11, 12]).reduce((b, k) => setBit(b, insBit(k, false, g.big), 0), p.ins) }); t.restrict(c, (p) => [cut(p)]); at.set(c, at.get(c)!.map(cut));
  }
  for (const mic of maker.length ? [false] : [false, true]) for (const set of wanted) {
    const table = (mic ? MICRO : STANDARD)[set]; if (!table) continue; const l = rows(table).filter((r) => !SAME.test(r.name));
    for (const r of l) try { build(set, r, mic); } catch (e) { errors.push(`${set} ${mic ? 'micro ' : ''}${r.name}: ${(e as Error).message}`); }
    h.note(`${set}${mic ? ' (micro-MIPS)' : ''}: ${NAMES[set] ?? set}`);
  }
  if (errors.length) throw new Error(`${errors.length} instructions: ${errors.slice(0, 12).join('; ')}`);
}
const NAMES: Record<string, string> = {
  dsp: 'the DSP module', dsp64: 'the DSP module, 64 bits', mt: 'multithreading', mcu: 'the MCU module', virt: 'virtualization', virt64: 'virtualization, 64 bits', xpa: 'extended physical addresses', crc: 'CRC', crc64: 'CRC, 64 bits', ginv: 'global invalidation', eva: 'enhanced virtual addressing',
  mips3d: 'MIPS-3D', smart: 'SmartMIPS', msa: 'MSA', msa64: 'MSA, 64 bits', r6: 'Release 6', mdmx: 'MDMX', octeon: 'Cavium Octeon', r5900: 'the R5900 (PlayStation 2)', vu0: 'the vector unit of the PlayStation 2', allegrex: 'Allegrex (PSP)', loongson2: 'Loongson 2E and 2F', loongson3: 'Loongson 3', vr4100: 'NEC VR4100', vr5400: 'NEC VR5400 and VR5500', sb1: 'SiByte SB-1', xlr: 'RMI XLR', tx39: 'Toshiba TX39 and TX49', r4650: 'the R4650', r4010: 'LSI R4010',
};
/** Constructors taken out of the decision tree. */
const drop = (g: Grammar, gone: Set<number>): void => { const walk = (n: Grammar['root']): void => { if (!n.leaf) { n.kids.forEach(walk); return; } for (let i = n.leaf.pats.length - 1; i >= 0; i--) if (gone.has(n.leaf.pats[i].id)) n.leaf.remove(i); }; walk(g.root); };
