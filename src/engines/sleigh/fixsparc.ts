// SPARC V8 and V9, 32 and 64 bits: errors of the published grammar (Ghidra 12.2), corrected through one description applied to
// both readers of the grammar: the instruction decoder (its objects) and the grammar given to the decompiler engine (its text).
// Written from the architecture (V8, V9, UltraSPARC and Oracle SPARC architectures); encodings compared with those of LLVM
// (Apache-2.0 with LLVM exception) and QEMU (facts).
//
// Corrected:
//  - bcs, bneg, bvs: the condition was read after the instruction of the delay slot, which may change it (“bcs x; cmp a, b”);
//    the same for brz, brnz… on a register;
//  - quadruple precision above %f31: the numbers 1, 5, 9… had no register, 2, 6… had a wrong one;
//  - fstox, fqtox: a result of 64 bits in a register of 32 or 128; fdtoi, fqtoi: a result of 32 bits in one of 64 or 128;
//    fqtos: a double read for a quadruple;
//  - umulcc, smulcc: the 64-bit condition codes of the low word only; sdivcc: the overflow against wrong limits; division: a
//    quotient that does not fit is the largest number (computed by the decoder's side alone: the decompiler shows a / b);
//  - taddcctv, tsubcctv: the trap on a tag overflow;
//  - ldd, std, ldda, stda: one register of 64 bits in place of two; “std %g0” stores %g1 as its second word;
//  - rdpr: %tstate and %tt exchanged; the registers of the trap levels read through an address in the registers;
//  - the accesses with an address space: %asi and the numbers of the usual one (0x80, 0x82) as plain accesses, those of the
//    little-endian ones with their bytes reversed; blocks of 64 bytes, partial stores, short and twin loads;
//  - fba,pt and fbn,pt; edge8…, alignaddr, bmask: the condition codes and GSR; faligndata, fpack16, pdist…: all their inputs;
//    the VIS instructions on single registers (they read and wrote double ones); fzero, fand, fsrc1…: plain operations.
//
// Added: VIS 2, 3 and 4, the fused multiply-add, the halving and negating additions, compare-and-branch, the cryptography, the
// register windows of UltraSPARC, every ancillary register; as variants, the V8 of LEON and sun4m (%psr, %wim, %tbr,
// coprocessors, umac, casa) and the 32-bit programs that use the 64-bit registers (V8+).
import { kit, type Grammar, type Op, type Pat } from './fixarm.ts';

type Bit = [number, number];
const bytes = (v: number): number[] => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
/** Bits hi…lo of an instruction (0: the least significant) holding v. */
const span = (hi: number, lo: number, v: number): Bit[] => Array.from({ length: hi - lo + 1 }, (_, i): Bit => [lo + i, (v >>> i) & 1]);
const five = <T>(f: (n: number) => T): T[] => Array.from({ length: 32 }, (_, n) => f(n));

/** The additional sets of the variants of the language. */
export const SPARC_VARIANTS: Record<string, { name: string; sets: string[]; of: string }> = {
  'sparc:BE:32:V8': { name: 'SPARC V8 (LEON, sun4m: %psr, %wim, %tbr, coprocessors, umac, casa)', sets: ['v8'], of: 'sparc:BE:32:default' },
  'sparc:BE:32:V8plus': { name: 'SPARC V8+: 32-bit programs that use the 64-bit registers of V9', sets: ['v8plus'], of: 'sparc:BE:32:default' },
};

/** VIS and the other instructions with op3 0x36, by their number: name, operands as printed (the last one is written), and what it computes: an
 *  operation of the p-code, or a name for the decompiler to show (more: the other inputs). r: general register, s, d: 4 and 8 bytes. */
type Row = [opf: number, name: string, operands: string, op?: string, more?: 'gsr' | 'mask' | 'old'];
const EDGES = ['edge8', 'edge8n', 'edge8l', 'edge8ln', 'edge16', 'edge16n', 'edge16l', 'edge16ln', 'edge32', 'edge32n', 'edge32l', 'edge32ln'];
const NAMED: Row[] = [
  [0x10, 'array8', 'rrr'], [0x12, 'array16', 'rrr'], [0x14, 'array32', 'rrr'],
  [0x20, 'fcmple16', 'ddr'], [0x22, 'fcmpne16', 'ddr'], [0x24, 'fcmple32', 'ddr'], [0x26, 'fcmpne32', 'ddr'], [0x28, 'fcmpgt16', 'ddr'], [0x2a, 'fcmpeq16', 'ddr'], [0x2c, 'fcmpgt32', 'ddr'], [0x2e, 'fcmpeq32', 'ddr'],
  [0x21, 'fsll16', 'ddd'], [0x23, 'fsrl16', 'ddd'], [0x25, 'fsll32', 'ddd'], [0x27, 'fsrl32', 'ddd'], [0x29, 'fslas16', 'ddd'], [0x2b, 'fsra16', 'ddd'], [0x2d, 'fslas32', 'ddd'], [0x2f, 'fsra32', 'ddd'],
  [0x31, 'fmul8x16', 'sdd'], [0x33, 'fmul8x16au', 'ssd'], [0x35, 'fmul8x16al', 'ssd'], [0x36, 'fmul8sux16', 'ddd'], [0x37, 'fmul8ulx16', 'ddd'], [0x38, 'fmuld8sux16', 'ssd'], [0x39, 'fmuld8ulx16', 'ssd'],
  [0x3a, 'fpack32', 'ddd', '', 'gsr'], [0x3b, 'fpack16', '-ds', '', 'gsr'], [0x3d, 'fpackfix', '-ds', '', 'gsr'], [0x3e, 'pdist', 'ddd', '', 'old'], [0x3f, 'pdistn', 'ddr'], [0x34, 'fpcmple8', 'ddr'], [0x3c, 'fpcmpgt8', 'ddr'],
  [0x40, 'fmean16', 'ddd'], [0x42, 'fpadd64', 'ddd', 'INT_ADD'], [0x44, 'fchksm16', 'ddd'], [0x46, 'fpsub64', 'ddd', 'INT_SUB'], [0x48, 'faligndata', 'ddd', '', 'gsr'], [0x4b, 'fpmerge', 'ssd'], [0x4c, 'bshuffle', 'ddd', '', 'mask'], [0x4d, 'fexpand', '-sd'],
  [0x50, 'fpadd16', 'ddd'], [0x51, 'fpadd16s', 'sss'], [0x52, 'fpadd32', 'ddd'], [0x53, 'fpadd32s', 'sss', 'INT_ADD'], [0x54, 'fpsub16', 'ddd'], [0x55, 'fpsub16s', 'sss'], [0x56, 'fpsub32', 'ddd'], [0x57, 'fpsub32s', 'sss', 'INT_SUB'],
  [0x58, 'fpadds16', 'ddd'], [0x59, 'fpadds16s', 'sss'], [0x5a, 'fpadds32', 'ddd'], [0x5b, 'fpadds32s', 'sss'], [0x5c, 'fpsubs16', 'ddd'], [0x5d, 'fpsubs16s', 'sss'], [0x5e, 'fpsubs32', 'ddd'], [0x5f, 'fpsubs32s', 'sss'],
  [0x11a, 'fpmin8', 'ddd'], [0x11b, 'fpmin16', 'ddd'], [0x11c, 'fpmin32', 'ddd'], [0x11d, 'fpmax8', 'ddd'], [0x11e, 'fpmax16', 'ddd'], [0x11f, 'fpmax32', 'ddd'], [0x15a, 'fpminu8', 'ddd'], [0x15b, 'fpminu16', 'ddd'], [0x15c, 'fpminu32', 'ddd'], [0x15d, 'fpmaxu8', 'ddd'], [0x15e, 'fpmaxu16', 'ddd'], [0x15f, 'fpmaxu32', 'ddd'],
  [0x120, 'fpcmpule8', 'ddr'], [0x122, 'fpcmpne8', 'ddr'], [0x128, 'fpcmpugt8', 'ddr'], [0x12a, 'fpcmpeq8', 'ddr'], [0x12b, 'fpcmpugt16', 'ddr'], [0x12c, 'fpcmpugt32', 'ddr'], [0x12e, 'fpcmpule16', 'ddr'], [0x12f, 'fpcmpule32', 'ddr'],
  [0x123, 'fpaddus16', 'ddd'], [0x124, 'fpadd8', 'ddd'], [0x126, 'fpadds8', 'ddd'], [0x127, 'fpaddus8', 'ddd'], [0x153, 'fpsubus16', 'ddd'], [0x154, 'fpsub8', 'ddd'], [0x156, 'fpsubs8', 'ddd'], [0x157, 'fpsubus8', 'ddd'],
  [0x130, 'aes_kexpand0', 'ddd'], [0x131, 'aes_kexpand2', 'ddd'], [0x13c, 'camellia_fl', 'ddd'], [0x13d, 'camellia_fli', 'ddd'], [0x147, 'crc32c', 'ddd'],
];
/** The logical operations: number (that of the single form is one more), name, and the operation on a and b (~: of the complement). */
const LOGIC: [number, string, string][] = [[0x60, 'fzero', '0'], [0x62, 'fnor', '~(a|b)'], [0x64, 'fandnot2', 'a&~b'], [0x66, 'fnot2', '~b'], [0x68, 'fandnot1', '~a&b'], [0x6a, 'fnot1', '~a'], [0x6c, 'fxor', 'a^b'], [0x6e, 'fnand', '~(a&b)'], [0x70, 'fand', 'a&b'],
  [0x72, 'fxnor', '~(a^b)'], [0x74, 'fsrc1', 'a'], [0x76, 'fornot2', 'a|~b'], [0x78, 'fsrc2', 'b'], [0x7a, 'fornot1', '~a|b'], [0x7c, 'for', 'a|b'], [0x7e, 'fone', '1']];
/** Conditions of a comparison, by their number in the instruction (those from 8 are the opposites of the first ones). */
const CONDITIONS = ['n', 'e', 'le', 'l', 'leu', 'cs', 'neg', 'vs', 'a', 'ne', 'g', 'ge', 'gu', 'cc', 'pos', 'vc'];

export function sparcFixes(g: Grammar, sets: string[] = []): string[] {
  const done: string[] = [], { find, pairs, place, withBits, fix, P, K, R, builds, H, idx } = kit(g, done);
  const engine = 'fixed' in g, XL = g.registerPlace('g1')?.size ?? 4, V8 = sets.includes('v8'), PLUS = sets.includes('v8plus');
  const note = (s: string) => { const t = `sparc: ${s}`; if (!done.includes(t)) done.push(t); };
  const before = () => true as const, must = (ok: boolean, what: string) => { if (!ok) throw new Error(what); };
  const one = (re: RegExp): number => { const l = find(re); if (l.length !== 1) throw new Error(`${re.source}: ${l.length} constructors`); return l[0]; };
  const free = pairs(one(/^faligndata </))[0].pat.ctx, word = (mask: number, value: number): Pat => ({ ctx: free, ins: { m: bytes(mask >>> 0), v: bytes((value & mask) >>> 0) } });
  /** The pattern of the instructions of op, op3 and (bits 13 to 5) opf; more: other bits, as mask and value. */
  const f3 = (op: number, op3: number, opf = -1, mask = 0, value = 0): Pat => word(0xc1f80000 | (opf < 0 ? 0 : 0x3fe0) | mask, (op << 30) | (op3 << 19) | (opf < 0 ? 0 : opf << 5) | value);
  const RD = 0x3e000000, RS1 = 0x7c000, IMM = 0x2000, RS2 = 31;
  /** Operations that keep their results in temporaries, in order. */
  const calc = (from = 0) => { const l: Op[] = []; let n = from; return { l, add: (...o: Op[]) => { l.push(...o); }, op: (code: string, size: number, ...ins: unknown[]) => { const t = g.temp(n++, size); l.push(P(code, t, ...ins)); return t; }, call: (name: string, size: number, ...ins: unknown[]) => { const t = g.temp(n++, size); l.push(P('CALLOTHER', t, g.userop(name), ...ins)); return t; } }; };
  type Calc = ReturnType<typeof calc>;
  const named = (name: string, out: unknown, ...ins: unknown[]) => P('CALLOTHER', out, g.userop(name), ...ins), build = (k: number) => P('BUILD', null, K(k, 4));

  // ------------------------------------------------------------------ operands
  /** The table each kind of operand is read through. */
  const TABLES: Record<string, string> = { rd: 'RD', r1: 'RS1', r2: 'RS2', ri: 'regorimm', sd: 'fsrd', s1: 'fsrs1', s2: 'fsrs2', s3: 'sp_fs3', dd: 'fdrd', d1: 'fdrs1', d2: 'fdrs2', d3: 'sp_fd3', qd: 'sp_qd', q1: 'sp_q1', q2: 'sp_q2', odd: 'sp_odd', od: 'sp_od', fcc: 'fccn2', hd: 'RD_h', h1: 'RS1_h', h2: 'RS2_h', hi: 'regorimm_h', hi10: 'regorimm10_h', hi11: 'regorimm11_h' };
  const BUILT = new Set(['rd', 'r1', 'r2', 'ri', 'hd', 'h1', 'h2', 'hi', 'hi10', 'hi11']);
  const FIELDS: Record<string, [string, [number, number][], { signed?: boolean; shift?: number; rel?: boolean }?]> = { i5: ['imm5', [[0, 5]]], i5h: ['imm5', [[9, 5]]], s5: ['simm5', [[0, 5]], { signed: true }], s13: ['simm13', [[0, 13]], { signed: true }], to10: ['target', [[19, 2], [5, 8]], { signed: true, shift: 2, rel: true }], asi: ['imm_asi', [[5, 8]]], mask7: ['mask', [[0, 7]]], fcn: ['fcn', [[25, 5]]], opf: ['opf', [[5, 9]]], c22: ['disp', [[0, 22]], { signed: true, shift: 2, rel: true }] };
  /** Operand k of constructor c read as kind (k = the number of operands: one more). */
  const put = (c: number, k: number, kind: string) => {
    const f = FIELDS[kind]; if (f) { g.field(c, k, f[0], f[1], f[2]); return; }
    if (k >= g.operandNames(c).length) g.field(c, k, kind, [[0, 5]]);
    must(g.setOperand(c, k, TABLES[kind]), `${kind}: ${TABLES[kind]}`);
  };
  /** One more operand, not printed; the operations that build such operands (of the constructor being made). */
  let hidden: Op[] = [];
  const more = (c: number, kind: string, size?: number): unknown => { const k = g.operandNames(c).length; put(c, k, kind); if (BUILT.has(kind)) hidden.push(build(k)); return g.operand(k, size); };
  const SIZE: Record<string, number> = { s: 4, d: 8, q: 16, h: 4, r: XL, i: 4, a: 4, f: 1 };
  /** Constructor c made the instruction name with the operands listed, in the order they are printed; ops gives its operations from their varnodes. */
  const make = (c: number, name: string, list: string[], ops: (v: unknown[], x: Calc) => Op[] | void, text?: (string | number)[]) => {
    list.forEach((o, k) => put(c, k, o)); hidden = [];
    const x = calc(), v = list.map((o, k) => g.operand(k, BUILT.has(o) ? undefined : o === 'odd' ? XL : o === 'od' ? 64 : o === 'fcc' ? 1 : SIZE[o[0]] ?? 4)), l = ops(v, x) ?? x.l;
    g.setOps(c, [...list.flatMap((o, k) => (BUILT.has(o) ? [build(k)] : [])), ...hidden, ...l]);
    g.setPieces(c, text ?? [name, ...(list.length ? [' '] : []), ...list.flatMap((_, k) => (k ? [',', k] : [k]))]);
  };
  const BASE = one(/^faligndata </);
  /** A new instruction at the pattern at. */
  const add = (at: Pat | Pat[], name: string, list: string[], ops: (v: unknown[], x: Calc) => Op[] | void, text?: (string | number)[]): number => {
    const c = g.clone(BASE, name); make(c, name, list, ops, text); for (const p of Array.isArray(at) ? at : [at]) place(c, p, before); return c;
  };
  /** The instruction already in the grammar at this pattern (what is printed of it: re), or a new one. */
  const existing = (re: RegExp): number => { const l = find(re); return l.length === 1 ? l[0] : -1; };

  // ------------------------------------------------------------------ registers and lists
  const quad = (n: number) => (n & 2 ? null : `fq${((n & 1) << 5) | (n & 28)}`), pair = (n: number) => 'goli'[n >> 3] + (n & 7), gpr = (n: number) => (n === 14 ? 'sp' : n === 30 ? 'fp' : pair(n)), high = (n: number) => `${gpr(n)}_h`;
  fix('sparc:registers', () => {
    const last = g.registerPlace('STICK_CMPR')!, next = last.off + last.size; let n = 0;
    for (const r of ['asr1', 'asr5', 'asr2', 'asr3', 'asr4', 'asr6']) g.addRegister(r, next + XL * n++, XL);
    g.addRegister('GSR_mask', XL === 8 ? g.registerPlace('GSR')!.off : next + XL * n++, 4);
    const at = g.registerPlace('fd0')!.off; for (const k of [0, 16, 32, 48]) g.addRegister(`fo${k}`, at + 4 * k, 64);
    g.registerList('sp_qd', five(quad), 25, 5); g.registerList('sp_q1', five(quad), 14, 5); g.registerList('sp_q2', five(quad), 0, 5);
    g.listAt('sp_fs3', 'fsrs2', 9, 5); g.listAt('sp_fd3', 'fdrs2', 9, 5);
    g.registerList('sp_odd', five((k) => (k & 1 ? null : gpr(k + 1))), 25, 5); g.registerList('sp_od', five((k) => (k & 14 ? null : `fo${((k & 1) << 5) | (k & 16)}`)), 25, 5);
    if (PLUS) {
      // the upper halves of the 64-bit registers, read and written through copies of the tables of the operands: 0 for %g0, the sign of a constant
      const free32 = 0x200, up = five((k) => (k ? high(k) : null)); for (let k = 1; k < 32; k++) g.addRegister(high(k), free32 + 4 * k, 4); g.addRegister('TICK_h', free32 + 132, 4); g.addRegister('STICK_h', free32 + 136, 4);
      g.registerList('sp_rdh', up, 25, 5); g.registerList('sp_rs1h', up, 14, 5); g.registerList('sp_rs2h', up, 0, 5); g.registerList('sp_oddh', five((k) => (k & 1 ? null : high(k + 1))), 25, 5);
      for (const [from, list, lo] of [['RD', 'sp_rdh', 25], ['RS1', 'sp_rs1h', 14], ['RS2', 'sp_rs2h', 0]] as const) {
        g.copyTable(`${from}_h`, from); const t = g.sub(`${from}_h`)!, u = kit(t, done), zero = (c: number) => u.pairs(c).every((e) => span(lo + 4, lo, 0).every(([k]) => u.bitIs(e.pat, k) === 0));
        for (let c = 0; c < t.count(); c++) if (!zero(c)) { must(t.setOperand(c, 0, list), list); if (t.ops(c).length) t.setOps(c, []); } else if (from === 'RD') { const none = t.temp(59, 4); t.setOps(c, [P('COPY', none, K(0, 4))]); t.exportAs(c, none); }
      }
      for (const [from, sign] of [['regorimm', 12], ['regorimm10', 9], ['regorimm11', 10]] as const) { g.copyTable(`${from}_h`, from); const t = g.sub(`${from}_h`)!; must(t.count() === 2 && t.setOperand(0, 0, 'RS2_h'), from); t.field(1, 0, 'sign', [[sign, 1]], { signed: true }); }
    }
    note('quadruple registers above %f31, lists of operands');
  });
  /** A register of the general ones read on 64 bits; written from 64 bits: of the 32-bit grammar, the low half (and the upper one in V8+). */
  const wide = (x: Calc, low: unknown, up?: unknown): unknown => (XL === 8 ? low : up ? x.op('PIECE', 8, up, low) : x.op('INT_ZEXT', 8, low));
  const write = (c: number, x: Calc, rd: unknown, v: unknown) => { if (XL === 8) { x.add(P('COPY', rd, v)); return; } x.add(P('SUBPIECE', rd, v, K(0, 4))); if (PLUS) x.add(P('SUBPIECE', more(c, 'hd', 4), v, K(4, 4))); };
  /** The condition codes of a ± b (+ or − carry), of the operands a and b of the size of a register, as the grammar's own additions; the result. */
  const flags = (x: Calc, a: unknown, b: unknown, sub: boolean, carry?: unknown, size = XL): unknown => {
    const over = sub ? 'INT_LESS' : 'INT_CARRY', signed = sub ? 'INT_SBORROW' : 'INT_SCARRY', sum = sub ? 'INT_SUB' : 'INT_ADD';
    const half = (p: string, n: number, u: unknown, v: unknown): [Op[], unknown] => {
      let r = x.op(sum, n, u, v), cf = x.op(over, 1, u, v), vf = x.op(signed, 1, u, v);
      if (carry) { const c = x.op('INT_ZEXT', n, carry); cf = x.op('BOOL_OR', 1, cf, x.op(over, 1, r, c)); vf = x.op('BOOL_XOR', 1, vf, x.op(signed, 1, r, c)); r = x.op(sum, n, r, c); }
      return [[P('COPY', R(`${p}_cf`), cf), P('COPY', R(`${p}_vf`), vf), P('INT_EQUAL', R(`${p}_zf`), r, K(0, n)), P('INT_SLESS', R(`${p}_nf`), r, K(0, n))], r];
    };
    const low = (v: unknown) => (size === 4 ? v : x.op('SUBPIECE', 4, v, K(0, 4))), [wideOps, r] = half('x', size, a, b), [lowOps] = half('i', 4, low(a), low(b)); x.add(...wideOps, ...lowOps); return r;
  };

  // ------------------------------------------------------------------ jumps
  fix('sparc:delay slots', () => {
    for (const n of ['icc', 'xcc']) {
      const t = g.sub(n); if (!t) throw new Error(n);
      for (let c = 0; c < t.count(); c++) { const f = ({ cs: 'cf', neg: 'nf', vs: 'vf' } as Record<string, string>)[t.text(c)]; if (!f || t.ops(c).length) continue; const v = t.temp(60, 1); t.setOps(c, [P('COPY', v, R(`${n[0]}_${f}`))]); t.exportAs(c, v); note('bcs, bneg, bvs: the condition read before the delay slot'); }
    }
    for (let c = 0; c < g.count(); c++) {
      const l = g.ops(c), k = l.findIndex((o) => o.code === 'DELAY_SLOT'); if (k < 0 || l.length !== k + 3 || !/^INT_(?:NOT)?EQUAL$|^INT_SLESS(?:EQUAL)?$/.test(l[k + 1].code) || l[k + 2].code !== 'CBRANCH') continue;
      [l[k], l[k + 1]] = [l[k + 1], l[k]]; g.setOps(c, l); note('brz, brnz…: the register compared before the delay slot');
    }
    for (const n of ['bpa', 'bpa,a', 'bpn', 'bpn,a']) { const c = find(new RegExp(`^${n}<predict> `)); if (c.length !== 1) throw new Error(n); const d = g.clone(c[0], n.replace('bp', 'fb')); for (const e of pairs(c[0])) place(d, withBits(e.pat, [[24, 1], [21, -1], [20, -1]]), before); note('fba,pt, fbn,pt'); }
    note('delay slots');
  });
  fix('sparc:compare and branch', () => {
    if (V8) return;
    for (const xw of XL === 8 || PLUS ? [0, 1] : [0]) for (let n = 1; n < 16; n++) {
      if (n === 8) continue;
      for (const im of [0, 1]) {
        const at = word(0xc0000000 | (15 << 25) | (1 << 29) | (15 << 22) | (1 << 21) | IMM, ((n >> 3) << 29) | (1 << 28) | ((n & 7) << 25) | (3 << 22) | (xw << 21) | (im << 13));
        add(at, `c${xw ? 'x' : 'w'}b${CONDITIONS[n]}`, ['r1', im ? 's5' : 'r2', 'to10'], (v, x) => {
          const size = xw ? 8 : 4, c = g.count() - 1, val = (o: unknown, up: 'h1' | 'h2') => (xw ? wide(x, o, PLUS ? more(c, up, 4) : undefined) : XL === 8 ? x.op('SUBPIECE', 4, o, K(0, 4)) : o);
          const a = val(v[0], 'h1'), b = im ? g.operand(1, size) : val(v[1], 'h2'), k = n & 7;
          let t: unknown; if (k === 1) t = x.op('INT_EQUAL', 1, a, b); else if (k === 2) t = x.op('INT_SLESSEQUAL', 1, a, b); else if (k === 3) t = x.op('INT_SLESS', 1, a, b); else if (k === 4) t = x.op('INT_LESSEQUAL', 1, a, b); else if (k === 5) t = x.op('INT_LESS', 1, a, b); else if (k === 6) t = x.op('INT_SLESS', 1, x.op('INT_SUB', size, a, b), K(0, size)); else t = x.op('INT_SBORROW', 1, a, b);
          if (n > 8) t = x.op('BOOL_NEGATE', 1, t); x.add(P('CBRANCH', null, g.codeAt(2, XL), t));
        });
      }
    }
    note('compare and branch (cwbe, cxbne…)');
  });

  // ------------------------------------------------------------------ integers
  fix('sparc:products', () => {
    for (const c of find(/^[us]mulcc </)) {
      const l = g.ops(c), p = l.find((o) => o.code === 'INT_MULT')?.out; if (!p) throw new Error('mulcc');
      for (const o of l) if (o.out && (g.same(o.out, R('x_zf')) || g.same(o.out, R('x_nf')))) o.ins = [p, K(0, 8)]; g.setOps(c, l); note('umulcc, smulcc: xcc of the whole product');
    }
    // a quotient that does not fit
    for (const c of find(/^[us]div(cc)? </)) {
      const text = g.text(c), sd = text.startsWith('s'), cc = text.startsWith('div', 1) && text.includes('cc'), l = g.ops(c), k = l.findIndex((o) => o.code === (sd ? 'INT_SDIV' : 'INT_DIV')); if (k < 0) throw new Error(text);
      const q = l[k].out, x = calc(), top = K(sd ? 0x7fffffff : 0xffffffff, 8), low = K(sd ? -0x80000000 : 0, 8), rd = H(c, 'RD');
      const above = x.op(sd ? 'INT_SLESS' : 'INT_LESS', 1, top, q), below = sd ? x.op('INT_SLESS', 1, q, low) : null;
      if (engine) { if (!cc || !sd) continue; g.setOps(c, l.flatMap((o) => (o.out && g.same(o.out, R('i_vf')) ? [...x.l, P('BOOL_OR', R('i_vf'), above, below)] : [o]))); continue; }
      // (the largest number in its place)
      const r = g.temp(30, 8), r4 = g.temp(31, 4); x.add(P('COPY', r, q), P('CBRANCH', null, g.label(0), x.op('BOOL_NEGATE', 1, above)), P('COPY', r, top), P('LABEL', null, K(0, 4)));
      if (below) x.add(P('CBRANCH', null, g.label(1), x.op('BOOL_NEGATE', 1, below)), P('COPY', r, low), P('LABEL', null, K(1, 4)));
      x.add(P('SUBPIECE', r4, r, K(0, 4)));
      if (cc) x.add(P('COPY', R('i_vf'), below ? x.op('BOOL_OR', 1, above, below) : above), P('INT_EQUAL', R('i_zf'), r4, K(0, 4)), P('INT_SLESS', R('i_nf'), r4, K(0, 4)), P('INT_EQUAL', R('x_zf'), r, K(0, 8)), P('INT_SLESS', R('x_nf'), r, K(0, 8)), ...['i_cf', 'x_cf', 'x_vf'].map((f) => P('COPY', R(f), K(0, 1))));
      x.add(XL === 8 ? P('COPY', rd, r) : P('COPY', rd, r4)); g.setOps(c, [...l.slice(0, k + 1), ...x.l]);
    }
    note('division: the overflow');
  });
  fix('sparc:tags', () => {
    for (const c of find(/^t(add|sub)cctv </)) {
      const sub = g.text(c).startsWith('ts'), a = H(c, 'RS1'), b = H(c, 'regorimm'), x = calc(), low = (v: unknown) => (XL === 4 ? v : x.op('SUBPIECE', 4, v, K(0, 4)));
      const tag = x.op('INT_NOTEQUAL', 1, x.op('INT_AND', XL, x.op('INT_OR', XL, a, b), K(3, XL)), K(0, XL)), bad = x.op('BOOL_OR', 1, tag, x.op(sub ? 'INT_SBORROW' : 'INT_SCARRY', 1, low(a), low(b)));
      x.add(P('CBRANCH', null, g.label(0), x.op('BOOL_NEGATE', 1, bad)), named('tag_overflow_trap', null), P('LABEL', null, K(0, 4))); const r = flags(x, a, b, sub); x.add(P('COPY', H(c, 'RD'), r));
      g.setOps(c, [...builds(c), ...x.l]); note('taddcctv, tsubcctv: the trap');
    }
  });
  // two registers of 32 bits; “std %g0” stores %g1 behind the zero
  fix('sparc:pairs', () => {
    const doubles = (c: number, load: boolean) => {
      const l = g.ops(c), o = l.find((y) => y.code === (load ? 'LOAD' : 'STORE')); if (!o) throw new Error(g.text(c));
      const rd = idx(c, 'RD'), odd = more(c, 'odd', XL), [space, at] = o.ins, x = calc(20), kept = builds(c).length ? builds(c) : [build(rd)];
      if (load) { const v = x.op('LOAD', 8, space, at), h = x.op('SUBPIECE', 4, v, K(4, 4)), w = x.op('SUBPIECE', 4, v, K(0, 4)), set = (r: unknown, s: unknown) => P(XL === 8 ? 'INT_ZEXT' : 'COPY', r, s); x.add(set(g.operand(rd), h), set(odd, w)); }
      else { const h = XL === 8 ? x.op('SUBPIECE', 4, g.operand(rd), K(0, 4)) : g.operand(rd), w = XL === 8 ? x.op('SUBPIECE', 4, odd, K(0, 4)) : odd; x.add(P('STORE', null, space, at, x.op('PIECE', 8, h, w))); }
      if (PLUS && load) { const z = K(0, 4), i = g.operandNames(c).length; TABLES.oh = 'sp_oddh'; put(c, i, 'hd'); put(c, i + 1, 'oh'); kept.push(build(i)); x.add(P('COPY', g.operand(i, 4), z), P('COPY', g.operand(i + 1, 4), z)); }
      g.setOps(c, [...kept, ...x.l]);
    };
    for (const c of find(/^ldda? <ea(_alt)?>,<RD>$/)) if (XL === 8 || /_alt/.test(g.text(c)) || PLUS) { doubles(c, true); note('ldd, ldda: two registers'); }
    for (const c of find(/^stda? <RD>,<ea(_alt)?>$/)) if (XL === 8 || /_alt/.test(g.text(c)) || PLUS) { doubles(c, false); note('std, stda: two registers'); }
    // (the other form reads the second register from its number)
    const zero = one(/^clrd </), l = g.ops(zero), s = l.find((o) => o.code === 'STORE')!; l.splice(l.indexOf(s), 1, P('PIECE', g.temp(20, 8), K(0, 4), XL === 8 ? g.temp(21, 4) : R('g1')), P('STORE', null, s.ins[0], s.ins[1], g.temp(20, 8)));
    if (XL === 8) l.splice(l.length - 2, 0, P('SUBPIECE', g.temp(21, 4), R('g1'), K(0, 4))); g.setOps(zero, l); g.setPieces(zero, ['std', ' ', '%g0', ',', idx(zero, 'ea')]); note('std %g0: %g1 is its second word');
  });

  // ------------------------------------------------------------------ address spaces
  const LITTLE: [number, number][] = V8 ? [] : [[0xfc, 0x88], [0xfe, 0x18], [0xfe, 0x1c], [0xff, 0x0c]], asi = (mask: number, value: number): Bit[] => [[13, 0], ...span(12, 5, 255).map(([k]): Bit => [k, (mask >>> (k - 5)) & 1 ? (value >>> (k - 5)) & 1 : -1])];
  fix('sparc:address spaces', () => {
    // the usual one, whatever its byte order (the bytes are reversed in the instruction)
    for (const name of ['ea_alt', 'casa_ea']) {
      const t = g.sub(name); if (!t) throw new Error(name); const k = kit(t, done), c = 0, names = t.operandNames(c), imm = names.indexOf('imm_asi'), r1 = t.operand(names.indexOf('RS1')), r2 = names.indexOf('RS2'); if (imm < 0) throw new Error(name);
      const plainly: [number, number][] = V8 ? [[0xff, 0x0a], [0xff, 0x0b]] : [[0xfd, 0x80], ...LITTLE.slice(0, 1).map((): [number, number] => [0xfd, 0x88])];
      for (const [mask, value] of plainly) {
        const d = t.clone(c, ''), out = t.temp(61, XL), l = t.ops(c).filter((o) => o.code === 'BUILD'); if (r2 >= 0) { t.setOps(d, [...l, P('INT_ADD', out, r1, t.operand(r2))]); t.exportAs(d, out); } else { t.setOps(d, [...l, P('COPY', out, r1)]); t.exportAs(d, out); }
        for (const e of k.pairs(c)) k.place(d, k.withBits(e.pat, asi(mask, value)), before);
      }
      note('the usual address space: plain accesses');
    }
    if (V8) return;
    const ld0 = pairs(one(/^ldda <ea_alt>,<fdrd>$/))[0].pat, st0 = pairs(one(/^stda <fdrd>,<ea_alt>$/))[0].pat, twin = XL === 8 || PLUS ? pairs(one(/^ldda <ea_alt>,<RD>$/))[0].pat : null;
    // little-endian ones: the bytes reversed
    for (const c of [...find(/^(ld|st|swap)\w*a? .*<ea_alt>/), ...find(/^casx?a /)]) {
      const l = g.ops(c), a = l.findIndex((o) => o.code === 'LOAD'), b = l.findIndex((o) => o.code === 'STORE'); if (a < 0 && b < 0 || /^(ld[su]b|stb|ldstub|prefetch)/.test(g.text(c))) continue;
      const at = pairs(c).map((e) => e.pat), d = g.clone(c, ''), m = l.map((o): Op => ({ ...o, ins: [...o.ins] })), size = /^(lds?h|lduh|sth)/.test(g.text(c)) ? 2 : /^(ldx|stx|casx|ldda|stda)/.test(g.text(c)) ? 8 : /^(ldq|stq)/.test(g.text(c)) ? 16 : 4, n = Math.min(size, /^(ldx|stx|casx)/.test(g.text(c)) ? XL : size);
      if (a >= 0) { const out = m[a].out, raw = g.temp(62, n); m[a].out = raw; m.splice(a + 1, 0, named('reversed', out, raw)); }
      if (b >= 0) { const j = m.findIndex((o) => o.code === 'STORE'), raw = g.temp(63, n); m.splice(j, 0, named('reversed', raw, m[j].ins[2])); m[j + 1].ins[2] = raw; }
      // (two words, each with its bytes reversed: those of the eight bytes, exchanged)
      if (/^ldda .*<RD>$/.test(g.text(c))) for (const o of m) { if (o.code === 'SUBPIECE' && a >= 0 && g.same(o.ins[0], l[a].out)) o.ins[1] = K(g.value(o.ins[1]) ? 0 : 4, 4); }
      if (/^stda <RD>/.test(g.text(c))) { const o = m.find((y) => y.code === 'PIECE')!; o.ins.reverse(); }
      g.setOps(d, m); for (const p of at) for (const [mask, value] of LITTLE) place(d, withBits(p, asi(mask, value)), before);
      note('the little-endian address spaces');
    }
    // blocks of 64 bytes, partial stores, short loads and stores of floating-point registers, two registers of 64 bits
    const space = g.ops(one(/^ldub </)).find((o) => o.code === 'LOAD')!.ins[0], addr = (v: unknown[], x: Calc) => x.op('INT_ADD', XL, v[0], v[1]), brackets = (n: string, load: boolean, what: string): (string | number)[] => (load ? [n, ' ', '[', 0, '+', 1, '] ', what, ',', 2] : [n, ' ', 2, ',', '[', 0, '+', 1, '] ', what]);
    for (const [mask, value] of [[0xfe, 0xf0], [0xfe, 0xe0]] as const) { const h = `0x${value.toString(16)}`; if (value === 0xf0) add(withBits(ld0, asi(mask, value)), 'ldda', ['r1', 'r2', 'od'], (v, x) => x.add(P('LOAD', v[2], space, addr(v, x))), brackets('ldda', true, h)); add(withBits(st0, asi(mask, value)), 'stda', ['r1', 'r2', 'od'], (v, x) => x.add(P('STORE', null, space, addr(v, x), v[2])), brackets('stda', false, h)); }
    for (const [value, n] of [[0xc0, 8], [0xc2, 16], [0xc4, 32]] as const) add(withBits(st0, asi(0xfe, value)), 'stda', ['r1', 'r2', 'dd'], (v, x) => x.add(named(`partial_store${n}`, null, v[0], v[2], v[1])), ['stda', ' ', 2, ',', '[', 0, '] ', 1, `,0x${value.toString(16)}`]);
    for (const [value, n] of [[0xd0, 1], [0xd2, 2]] as const) {
      add(withBits(ld0, asi(0xfe, value)), 'ldda', ['r1', 'r2', 'dd'], (v, x) => x.add(P('INT_ZEXT', v[2], x.op('LOAD', n, space, addr(v, x)))), brackets('ldda', true, `0x${value.toString(16)}`));
      add(withBits(st0, asi(0xfe, value)), 'stda', ['r1', 'r2', 'dd'], (v, x) => x.add(P('STORE', null, space, addr(v, x), x.op('SUBPIECE', n, v[2], K(0, 4)))), brackets('stda', false, `0x${value.toString(16)}`));
    }
    if (twin) for (const [mask, value] of [[0xfe, 0x22], [0xff, 0x24], [0xfe, 0x26], [0xfe, 0xe2]] as const) add(withBits(twin, asi(mask, value)), 'ldda', ['r1', 'r2', 'rd', 'odd'], (v, x) => {
      const a = addr(v, x), p = x.op('LOAD', 8, space, a), q = x.op('LOAD', 8, space, x.op('INT_ADD', XL, a, K(8, XL))), c = g.count() - 1; if (XL === 8) { x.add(P('COPY', v[2], p), P('COPY', v[3], q)); return; }
      TABLES.oh = 'sp_oddh'; const h = more(c, 'hd', 4), o = more(c, 'oh', 4); x.add(P('SUBPIECE', v[2], p, K(0, 4)), P('SUBPIECE', h, p, K(4, 4)), P('SUBPIECE', v[3], q, K(0, 4)), P('SUBPIECE', o, q, K(4, 4)));
    }, brackets('ldda', true, `0x${value.toString(16)}`));
    note('blocks, partial stores, short and twin accesses');
  });

  // ------------------------------------------------------------------ floating point
  fix('sparc:quads', () => {
    for (let c = 0; c < g.count(); c++) g.operandNames(c).forEach((n, k) => { const t = ({ fqrd: 'sp_qd', fqrs1: 'sp_q1', fqrs2: 'sp_q2' } as Record<string, string>)[n]; if (t) { must(g.setOperand(c, k, t), n); note('quadruple registers above %f31'); } });
  });
  fix('sparc:conversions', () => {
    const to = (name: string, from: string, result: string) => { const c = one(new RegExp(`^${name} <`)), code = g.ops(c).find((o) => o.code !== 'BUILD')!.code; make(c, name, [`${from}2`, `${result}d`], (v, x) => x.add(P(code, v[1], v[0]))); note('fstox, fqtox, fdtoi, fqtoi, fqtos: the sizes of their registers'); };
    to('fstox', 's', 'd'); to('fqtox', 'q', 'd'); to('fdtoi', 'd', 's'); to('fqtoi', 'q', 's'); to('fqtos', 'q', 's');
  });
  if (!V8) fix('sparc:float', () => {
    // the opposite, but of a value that is not a number (and, for a sum, of zero)
    const one2 = (o: unknown, z: number, x: Calc, how = 'negated') => (engine ? x.op('FLOAT_NEG', z, o) : x.call(how, z, o));
    for (const [z, l, n] of [[4, 's', 0], [8, 'd', 1]] as const) {
      const regs = [`${l}1`, `${l}2`, `${l}d`], half = K(z === 4 ? 0x3f000000 : 0x3fe0000000000000n, z);
      add(f3(2, 0x34, 0x51 + n), `fnadd${l}`, regs, (v, x) => x.add(P('COPY', v[2], one2(x.op('FLOAT_ADD', z, v[0], v[1]), z, x, 'negated_sum'))));
      add(f3(2, 0x34, 0x59 + n), `fnmul${l}`, regs, (v, x) => x.add(P('COPY', v[2], one2(x.op('FLOAT_MULT', z, v[0], v[1]), z, x))));
      // (halved without the loss of a sum that is too large: exact in the emulator)
      for (const [o, name, code] of [[0x61, 'fhadd', 'FLOAT_ADD'], [0x65, 'fhsub', 'FLOAT_SUB'], [0x71, 'fnhadd', 'FLOAT_ADD']] as const) add(f3(2, 0x34, o + n), name + l, regs, (v, x) => {
        const r = engine ? x.op('FLOAT_MULT', z, x.op(code, z, v[0], v[1]), half) : x.call(`${name === 'fhsub' ? 'halved_difference' : 'halved_sum'}`, z, v[0], v[1]); x.add(P('COPY', v[2], name === 'fnhadd' ? one2(r, z, x) : r));
      });
      for (const [k, name] of ['fmadd', 'fmsub', 'fnmsub', 'fnmadd'].entries()) add(f3(2, 0x37, -1, 15 << 5, ((k << 2) | (n + 1)) << 5), name + l, [`${l}1`, `${l}2`, `${l}3`, `${l}d`], (v, x) => { const r = x.op(k === 1 || k === 2 ? 'FLOAT_SUB' : 'FLOAT_ADD', z, x.op('FLOAT_MULT', z, v[0], v[1]), v[2]); x.add(P('COPY', v[3], k > 1 ? one2(r, z, x) : r)); });
      add(f3(2, 0x36, 0x151 + n, 0x38000000, 0), `flcmp${l}`, ['fcc', `${l}1`, `${l}2`], (v, x) => x.add(named('flcmp', v[0], v[1], v[2])), [`flcmp${l}`, ' %', 0, ',', 1, ',', 2]);
    }
    add(f3(2, 0x34, 0x79), 'fnsmuld', ['s1', 's2', 'dd'], (v, x) => x.add(P('COPY', v[2], one2(x.op('FLOAT_MULT', 8, x.op('FLOAT2FLOAT', 8, v[0]), x.op('FLOAT2FLOAT', 8, v[1])), 8, x))));
    for (const [o, name] of [[0, 'fpmaddx'], [4, 'fpmaddxhi']] as const) add(f3(2, 0x37, -1, 15 << 5, o << 5), name, ['d1', 'd2', 'd3', 'dd'], (v, x) => {
      if (!o) { x.add(P('INT_ADD', v[3], x.op('INT_MULT', 8, v[0], v[1]), v[2])); return; }
      const w = (o2: unknown) => x.op('INT_ZEXT', 16, o2); x.add(P('SUBPIECE', v[3], x.op('INT_ADD', 16, x.op('INT_MULT', 16, w(v[0]), w(v[1])), w(v[2])), K(8, 4)));
    });
    note('fused multiply-add, fnadd, fhadd, fnmul, flcmp');
  });

  // ------------------------------------------------------------------ VIS
  const kinds = (s: string) => [...s].map((k, i) => (k === '-' ? '' : k + (i === 2 ? 'd' : i + 1))).filter(Boolean);
  if (!V8) fix('sparc:vis', () => {
    /** The constructor of an instruction that the grammar has (under this name, or with cc), else a new one. */
    const place36 = (opf: number, names: string[], name: string, list: string[], ops: (v: unknown[], x: Calc, c: number) => void, text?: (string | number)[], mask = 0) => {
      let c = -1; for (const n of names) { c = existing(new RegExp(`^${n} <`)); if (c >= 0) break; }
      if (c < 0) { c = g.clone(BASE, name); place(c, f3(2, 0x36, opf, mask, 0), before); } const at = c; make(c, name, list, (v, x) => { ops(v, x, at); }, text);
    };
    const sized = (l: string) => (l === 'r' ? XL : l === 's' ? 4 : 8);
    EDGES.forEach((name, opf) => place36(opf, [`${name}cc`], name, ['r1', 'r2', 'rd'], (v, x, c) => {
      const d = x.call(name, XL, v[0], v[1]); if (!(opf & 1)) { if (PLUS) flags(x, wide(x, v[0], more(c, 'h1', 4)), wide(x, v[1], more(c, 'h2', 4)), true, undefined, 8); else flags(x, v[0], v[1], true); } x.add(P('COPY', v[2], d)); if (PLUS) x.add(P('COPY', more(c, 'hd', 4), K(0, 4)));
    }));
    for (const [opf, name, list, op, extra] of NAMED) place36(opf, [name, name.replace(/^fcmp/, 'fpcmp')], name, kinds(list), (v, x, c) => {
      const out = v[v.length - 1], ins = v.slice(0, -1), last = list[2]; if (extra === 'gsr') ins.push(R('GSR')); else if (extra === 'mask') ins.push(R('GSR_mask')); else if (extra === 'old') ins.push(out);
      if (op) { x.add(P(op, out, ...ins)); return; }
      if (list[0] === 'r') { const w = [wide(x, v[0], PLUS ? more(c, 'h1', 4) : undefined), v[1]]; write(c, x, out, x.call(name, 8, ...w)); return; }
      const r = x.call(name, sized(last), ...ins); x.add(P('COPY', out, r)); if (last === 'r' && PLUS) x.add(P('COPY', more(c, 'hd', 4), K(0, 4)));
    });
    for (const [opf, name, how] of LOGIC) for (const z of [8, 4]) {
      const l = z === 8 ? 'd' : 's', a = how.includes('a'), b = how.includes('b'), list = [...(a ? [`${l}1`] : []), ...(b ? [`${l}2`] : []), `${l}d`];
      place36(opf + (z === 8 ? 0 : 1), [name + l], z === 8 ? name : `${name}s`, list, (v, x) => {
        const out = v[v.length - 1], A = v[0], B = v[a ? 1 : 0], no = (o: unknown) => x.op('INT_NEGATE', z, o), m = /^(~?)\(?(~?)a([&|^])(~?)b\)?$/.exec(how);
        if (!m) { x.add(how === '0' ? P('COPY', out, K(0, z)) : how === '1' ? P('COPY', out, K(z === 8 ? 0xffffffffffffffffn : 0xffffffff, z)) : how[0] === '~' ? P('INT_NEGATE', out, a ? A : B) : P('COPY', out, a ? A : B)); return; }
        const outer = m[1] === '~' && how.startsWith('~('), code = { '&': 'INT_AND', '|': 'INT_OR', '^': 'INT_XOR' }[m[3] as '&' | '|' | '^'], p = !outer && how.startsWith('~a') ? no(A) : A, q = m[4] ? no(B) : B;
        x.add(outer ? P('INT_NEGATE', out, x.op(code, z, p, q)) : P(code, out, p, q));
      });
    }
    // the addresses and the graphics status register
    const G = XL, keep = (x: Calc, m: number, bits: unknown) => x.add(P('INT_OR', R('GSR'), x.op('INT_AND', G, R('GSR'), K(G === 8 ? BigInt.asUintN(64, ~BigInt(m)) : (~m) >>> 0, G)), bits));
    for (const [opf, name] of [[0x18, 'alignaddr'], [0x1a, 'alignaddrl']] as const) place36(opf, [name], name, ['r1', 'r2', 'rd'], (v, x, c) => {
      const t = x.op('INT_ADD', XL, v[0], v[1]), up = PLUS ? x.op('INT_ADD', 4, x.op('INT_ADD', 4, more(c, 'h1', 4), more(c, 'h2', 4)), x.op('INT_ZEXT', 4, x.op('INT_CARRY', 1, v[0], v[1]))) : null;
      keep(x, 7, x.op('INT_AND', G, opf === 0x18 ? t : x.op('INT_2COMP', G, t), K(7, G))); x.add(P('INT_AND', v[2], t, K(XL === 8 ? 0xfffffffffffffff8n : 0xfffffff8, XL))); if (up) x.add(P('COPY', more(c, 'hd', 4), up));
    });
    place36(0x19, [], 'bmask', ['r1', 'r2', 'rd'], (v, x, c) => {
      const t = x.op('INT_ADD', XL, v[0], v[1]), up = PLUS ? x.op('INT_ADD', 4, x.op('INT_ADD', 4, more(c, 'h1', 4), more(c, 'h2', 4)), x.op('INT_ZEXT', 4, x.op('INT_CARRY', 1, v[0], v[1]))) : null; x.add(XL === 8 ? P('SUBPIECE', R('GSR_mask'), t, K(0, 4)) : P('COPY', R('GSR_mask'), t), P('COPY', v[2], t)); if (up) x.add(P('COPY', more(c, 'hd', 4), up));
    });
    for (const [opf, n] of [[0x1b, 8], [0x1d, 16], [0x1f, 32]] as const) place36(opf, [], `cmask${n}`, ['r2'], (v, x) => x.add(named(`cmask${n}`, R('GSR_mask'), v[0])));
    place36(0x81, [], 'siam', ['i5'], (v, x) => keep(x, 0xe000000, x.op('INT_LEFT', G, x.op('INT_AND', G, g.operand(0, G), K(7, G)), K(25, 4))));
    place36(0x80, [], 'shutdown', [], (_v, x) => x.add(named('shutdown', null)));
    place36(0x49, [], 'faligndatai', ['dd', 'd2', 'r1'], (v, x) => x.add(named('faligndata', v[0], v[0], v[1], v[2])), ['faligndatai', ' ', 0, ',', 1, ',', 2, ',', 0]);
    // integers
    const full = XL === 8 || PLUS, w = (x: Calc, c: number, v: unknown, up: 'h1' | 'h2') => wide(x, v, PLUS ? more(c, up, 4) : undefined);
    if (full) for (const [opf, name] of [[0x11, 'addxc'], [0x13, 'addxccc'], [0x41, 'subxc'], [0x43, 'subxccc']] as const) place36(opf, [], name, ['r1', 'r2', 'rd'], (v, x, c) => {
      const a = w(x, c, v[0], 'h1'), b = w(x, c, v[1], 'h2'), sub = name[0] === 's', cf = x.op('COPY', 1, R('x_cf')); if (opf & 2) { write(c, x, v[2], flags(x, a, b, sub, cf, 8)); return; }
      const code = sub ? 'INT_SUB' : 'INT_ADD'; write(c, x, v[2], x.op(code, 8, x.op(code, 8, a, b), x.op('INT_ZEXT', 8, cf)));
    });
    if (full) place36(0x16, [], 'umulxhi', ['r1', 'r2', 'rd'], (v, x, c) => { const z = (o: unknown) => x.op('INT_ZEXT', 16, o), p = x.op('INT_MULT', 16, z(w(x, c, v[0], 'h1')), z(w(x, c, v[1], 'h2'))); write(c, x, v[2], x.op('SUBPIECE', 8, p, K(8, 4))); });
    if (full) place36(0x17, [], 'lzcnt', ['r2', 'rd'], (v, x, c) => { const n = x.op('LZCOUNT', 4, w(x, c, v[0], 'h2')); write(c, x, v[1], x.op('INT_ZEXT', 8, n)); });
    if (full) for (const [opf, name] of [[0x115, 'xmulx'], [0x116, 'xmulxhi']] as const) place36(opf, [], name, ['r1', 'r2', 'rd'], (v, x, c) => { const a = w(x, c, v[0], 'h1'), b = w(x, c, v[1], 'h2'); write(c, x, v[2], x.call(name, 8, a, b)); });
    // moves between the two kinds of registers
    place36(0x110, [], 'movdtox', ['d2', 'rd'], (v, x, c) => write(c, x, v[1], v[0])); place36(0x118, [], 'movxtod', ['r2', 'dd'], (v, x, c) => x.add(P('COPY', v[1], w(x, c, v[0], 'h2'))));
    place36(0x111, [], 'movstouw', ['s2', 'rd'], (v, x, c) => write(c, x, v[1], x.op('INT_ZEXT', 8, v[0]))); place36(0x113, [], 'movstosw', ['s2', 'rd'], (v, x, c) => write(c, x, v[1], x.op('INT_SEXT', 8, v[0])));
    place36(0x119, [], 'movwtos', ['r2', 'sd'], (v, x) => x.add(XL === 8 ? P('SUBPIECE', v[1], v[0], K(0, 4)) : P('COPY', v[1], v[0])));
    note('VIS 1 to 4');
  });

  // ------------------------------------------------------------------ cryptography
  if (!V8) fix('sparc:cryptography', () => {
    const four = (o: number, name: string, list = ['d1', 'd2', 'd3', 'dd']) => add(f3(2, 0x19, -1, 15 << 5, o << 5), name, list, (v, x) => x.add(named(name, v[3], v[0], v[1], v[2])));
    ['aes_eround01', 'aes_eround23', 'aes_dround01', 'aes_dround23', 'aes_eround01_l', 'aes_eround23_l', 'aes_dround01_l', 'aes_dround23_l'].forEach((n, o) => four(o, n)); four(8, 'aes_kexpand1', ['d1', 'd2', 'i5h', 'dd']); four(9, 'des_round'); four(12, 'camellia_f');
    for (const [o, name] of [[0x134, 'des_ip'], [0x135, 'des_iip']] as const) add(f3(2, 0x36, o), name, ['d1', 'dd'], (v, x) => x.add(named(name, v[1], v[0])));
    add(f3(2, 0x36, 0x136), 'des_kexpand', ['d1', 'i5', 'dd'], (v, x) => x.add(named('des_kexpand', v[2], v[0], v[1])));
    // the state in the first registers, the block behind it
    const at = g.registerPlace('fd0')!.off; for (const [n, o, z] of [['f0_4', 0, 24], ['f0_7', 0, 32], ['fo0', 0, 64], ['f8_23', 32, 64], ['f16_47', 64, 128]] as const) g.addRegister(n, at + o, z);
    for (const [o, name, state, block] of [[0x140, 'md5', 'fq0', 'f8_23'], [0x141, 'sha1', 'f0_4', 'f8_23'], [0x142, 'sha256', 'f0_7', 'f8_23'], [0x143, 'sha512', 'fo0', 'f16_47']] as const) add(f3(2, 0x36, o, RD | RS1 | RS2, 0), name, [], (_v, x) => x.add(named(name, R(state), R(state), R(block))));
    for (const [o, name] of [[0x148, 'mpmul'], [0x149, 'montmul'], [0x14a, 'montsqr']] as const) add(f3(2, 0x36, o, RD | RS1, 0), name, ['i5'], (v, x) => x.add(named(name, null, v[0])));
    note('cryptography');
  });

  // ------------------------------------------------------------------ the system
  fix('sparc:system', () => {
    // every ancillary register
    const asr = five((n) => ({ 0: 'Y', 4: 'TICK', 16: 'PCR', 17: 'PIC', 19: 'GSR', 20: 'SOFTINT_SET', 21: 'SOFTINT_CLR', 22: 'SOFTINT', 23: 'TICK_CMPR', 24: 'STICK', 25: 'STICK_CMPR' } as Record<number, string>)[n] ?? `asr${n}`);
    if (V8) for (const [k, n] of [[4, 'asr4'], [16, 'asr16'], [17, 'asr17'], [19, 'asr19'], [20, 'asr20'], [21, 'asr21'], [22, 'asr22'], [23, 'asr23'], [24, 'asr24'], [25, 'asr25']] as const) asr[k] = n;
    g.registerList('sp_rs_asr', asr, 14, 5); g.registerList('sp_rd_asr', asr, 25, 5);
    for (const [name, op, list] of [['rsASR', 'rs_asr', 'sp_rs_asr'], ['wrASR', 'rd_asr', 'sp_rd_asr']] as const) { const t = g.sub(name); if (!t) throw new Error(name); let n = 0; for (let c = 0; c < t.count(); c++) { const k = t.operandNames(c).indexOf(op); if (k >= 0) { must(t.setOperand(c, k, list), name); t.exportAs(c, t.operand(k)); n++; } } must(n === 1, name); }
    note('ancillary registers');
    // the registers of the trap levels
    const swap = [one(/^rdpr <tt>,/), one(/^rdpr <tstate>,/)], at = swap.map((c) => pairs(c)); if (at.some((l) => l.length !== 1)) throw new Error('rdpr');
    const [a, b] = at.map((l) => l[0].pat); for (const c of swap) { const e = pairs(c)[0]; e.leaf.remove(e.k); } place(swap[0], b, before); place(swap[1], a, before); note('rdpr: %tstate and %tt');
    // (their number is that of the trap level: named for the decompiler, found by the decoder's side)
    const level = R('TL'), single: Record<string, string> = { hpstate: 'HPSTATE1', hintp: 'HINTP1', htba: 'HTBA1', hver: 'HVER1', hsys_tick_cmpr: 'HSTICK_CMPR1', resv30: 'RESV30_1' };
    for (const c of find(/^(rdh?pr|wrh?pr) .*<(tpc|tnpc|tt|tstate|htstate|hpstate|hintp|htba|hver|hsys_tick_cmpr|resv30)>/)) {
      const l = g.ops(c), o = l.findIndex((y) => y.code === 'LOAD' || y.code === 'STORE'), n = g.operandNames(c).find((y) => /^(tpc|tnpc|tt|tstate|htstate|hpstate|hintp|htba|hver|hsys_tick_cmpr|resv30)$/.test(y))!; if (o < 0) continue; const load = l[o].code === 'LOAD', r = single[n];
      if (!r && !engine) continue; const k = idx(c, n), rest = l.filter((y, i) => i !== o && !(y.code === 'BUILD' && g.value(y.ins[0]) === k));
      g.setOps(c, [...rest, r ? P('COPY', load ? l[o].out : R(r), load ? R(r) : l[o].ins[2]) : load ? named(n, l[o].out, level) : named(`set_${n}`, null, level, l[o].ins[2])]); note('the registers of the trap levels');
    }
    // instructions that the grammar reads without an effect
    for (const [re, name] of [[/^saved$/, 'saved'], [/^restored$/, 'restored'], [/^flushw$/, 'flushw'], [/^stbar$/, 'stbar']] as const) { const c = existing(re); if (c >= 0) { g.setOps(c, [named(name, null)]); note('instructions without an effect: named'); } }
    { const c = one(/^flush </), k = idx(c, 'ea'); g.setOps(c, [build(k), named('flush', null, g.operand(k))]); }
    for (const c of find(/^prefetcha? </)) { const k = g.operandNames(c).findIndex((n) => /^ea/.test(n)), f = idx(c, 'fcn'); g.setOps(c, [build(k), named('prefetch', null, g.operand(k), g.operand(f, 4))]); }
    { const c = one(/^membar </); put(c, 0, 'mask7'); g.setOps(c, [named('membar', null, g.operand(0, 4))]); g.setPieces(c, ['membar', ' ', 0]); }
    for (const [re, op3] of [[/^impdef1$/, 0x36], [/^impdef2$/, 0x37]] as const) { const c = one(re); put(c, 0, 'opf'); g.setOps(c, [named(op3 === 0x36 ? 'impdef1' : 'impdef2', null, g.operand(0, 4))]); g.setPieces(c, [op3 === 0x36 ? 'impdef1' : 'impdef2', ' ', 0]); }
    if (!V8) ['allclean', 'otherw', 'normalw', 'invalw'].forEach((n, i) => add(f3(2, 0x31, -1, RD, (i + 2) << 25), n, [], (_v, x) => x.add(named(n, null))));
    // “tn”: never taken (the conditions had no name for it)
    add([0, 1].map((k) => f3(2, 0x3a, -1, 0x1e000000 | 3 << 11, k << 12)), 'tn', [], (_v, x) => x.add(named('nop', null)));
  });

  // ------------------------------------------------------------------ V8
  if (V8) fix('sparc:v8', () => v8());
  if (PLUS) fix('sparc:v8plus', () => v8plus());
  if (engine) { fix('sparc:conditions', () => conditions()); if (XL === 8) fix('sparc:bias', () => unbiased()); }
  return done;

  function v8(): void {
    const last = g.registerPlace('STICK_CMPR')!, from = last.off + last.size + 4 * 8, regs = ['PSR', 'WIM', 'TBR', 'CSR']; regs.forEach((n, i) => g.addRegister(n, from + 4 * i, 4));
    const cp = 0x5100; for (let k = 0; k < 32; k++) g.addRegister(`c${k}`, cp + 4 * k, 4); for (let k = 0; k < 32; k += 2) g.addRegister(`c${k}_${k + 1}`, cp + 4 * k, 8);
    g.registerList('sp_cd', five((k) => `c${k}`), 25, 5); g.registerList('sp_cdd', five((k) => (k & 1 ? null : `c${k}_${k + 1}`)), 25, 5); TABLES.cd = 'sp_cd'; TABLES.cdd = 'sp_cdd'; SIZE.c = 4;
    const other = (op3: number, op = 2) => f3(op, op3), space = g.ops(one(/^ldub </)).find((o) => o.code === 'LOAD')!.ins[0], ea = (x: Calc, v: unknown[]) => x.op('INT_ADD', 4, v[0], v[1]);
    // the processor state: the condition codes are bits 23 to 20
    const CODES: [string, number][] = [['i_nf', 23], ['i_zf', 22], ['i_vf', 21], ['i_cf', 20]];
    add(other(0x29), 'rd', ['rd'], (v, x) => { let r = x.op('INT_AND', 4, R('PSR'), K(0xff0fffff, 4)); for (const [n, b] of CODES) r = x.op('INT_OR', 4, r, x.op('INT_LEFT', 4, x.op('INT_ZEXT', 4, R(n)), K(b, 4))); x.add(P('COPY', v[0], r)); }, ['rd', ' ', '%PSR,', 0]);
    add(other(0x2a), 'rd', ['rd'], (v, x) => x.add(P('COPY', v[0], R('WIM'))), ['rd', ' ', '%WIM,', 0]); add(other(0x2b), 'rd', ['rd'], (v, x) => x.add(P('COPY', v[0], R('TBR'))), ['rd', ' ', '%TBR,', 0]);
    add(f3(2, 0x31, -1, RD, 0), 'wr', ['r1', 'ri'], (v, x) => { const r = x.op('INT_XOR', 4, v[0], v[1]); x.add(P('COPY', R('PSR'), r)); for (const [n, b] of CODES) x.add(P('INT_NOTEQUAL', R(n), x.op('INT_AND', 4, r, K(2 ** b, 4)), K(0, 4))); }, ['wr', ' ', 0, ',', 1, ',%PSR']);
    add(f3(2, 0x31, -1, RD, 1 << 25), 'pwr', ['r1', 'ri'], (v, x) => { const r = x.op('INT_XOR', 4, v[0], v[1]); x.add(P('INT_OR', R('PSR'), x.op('INT_AND', 4, R('PSR'), K(0xffffffdf, 4)), x.op('INT_AND', 4, r, K(0x20, 4)))); }, ['pwr', ' ', 0, ',', 1, ',%PSR']);
    for (const [op3, n] of [[0x32, 'WIM'], [0x33, 'TBR']] as const) add(other(op3), 'wr', ['r1', 'ri'], (v, x) => x.add(P('INT_XOR', R(n), v[0], v[1])), ['wr', ' ', 0, ',', 1, `,%${n}`]);
    // multiply and accumulate of LEON: %asr18 and the low half of %y
    for (const [op3, name, ext] of [[0x3e, 'umac', 'INT_ZEXT'], [0x3f, 'smac', 'INT_SEXT']] as const) add(other(op3), name, ['r1', 'ri', 'rd'], (v, x) => {
      const h = (o: unknown) => x.op(ext, 8, x.op('SUBPIECE', 2, o, K(0, 4))), old = x.op('PIECE', 8, x.op('INT_AND', 4, R('Y'), K(0xff, 4)), R('asr18')), s = x.op('INT_ADD', 8, old, x.op('INT_MULT', 8, h(v[0]), h(v[1])));
      x.add(P('INT_AND', R('Y'), x.op('SUBPIECE', 4, s, K(4, 4)), K(0xff, 4)), P('SUBPIECE', R('asr18'), s, K(0, 4)), P('SUBPIECE', v[2], s, K(0, 4)));
    });
    // coprocessors
    const eaText = (l: boolean, n: string, r: number | string): (string | number)[] => (l ? [n, ' ', '[', 0, '+', 1, '],%', r] : [n, ' ', '%', r, ',[', 0, '+', 1, ']']);
    for (const [op3, name, reg, load] of [[0x30, 'ld', 'cd', true], [0x33, 'ldd', 'cdd', true], [0x34, 'st', 'cd', false], [0x37, 'std', 'cdd', false]] as const) add(other(op3, 3), name, ['r1', 'ri', reg], (v, x) => { const z = reg === 'cdd' ? 8 : 4, r = g.operand(2, z), a = ea(x, v); x.add(load ? P('LOAD', r, space, a) : P('STORE', null, space, a, r)); }, eaText(load, name, 2));
    add(other(0x31, 3), 'ld', ['r1', 'ri'], (v, x) => x.add(P('LOAD', R('CSR'), space, ea(x, v))), eaText(true, 'ld', 'CSR')); add(other(0x35, 3), 'st', ['r1', 'ri'], (v, x) => x.add(P('STORE', null, space, ea(x, v), R('CSR'))), eaText(false, 'st', 'CSR')); add(other(0x36, 3), 'std', ['r1', 'ri'], (v, x) => x.add(named('store_coprocessor_queue', null, ea(x, v))), eaText(false, 'std', 'CQ'));
    for (const [op3, name] of [[0x36, 'cpop1'], [0x37, 'cpop2']] as const) add(other(op3), name, ['opf', 'cd'], (v, x) => { const k = g.count() - 1; g.registerList('sp_c1', five((n) => `c${n}`), 14, 5); g.registerList('sp_c2', five((n) => `c${n}`), 0, 5); TABLES.c1 = 'sp_c1'; TABLES.c2 = 'sp_c2'; const a = more(k, 'c1', 4), b = more(k, 'c2', 4); x.add(named(name, v[1], v[0], a, b)); }, [name, ' ', 0, ',%', 2, ',%', 3, ',%', 1]);
    for (let n = 0; n < 16; n++) for (const an of [0, 1]) add(word(0xffc00000, (an << 29) | (n << 25) | (7 << 22)), `cb${n}${an ? ',a' : ''}`, ['c22'], (_v, x) => {
      const go = P('BRANCH', null, g.codeAt(0, 4)), slot = P('DELAY_SLOT', null, K(1, 4)), test = () => x.call('coprocessor_condition', 1, K(n, 4));
      if (n === 8) x.add(...(an ? [go] : [slot, go])); else if (n === 0) { if (an) x.add(named('annul', null)); } else if (an) { const t = test(); x.add(P('CBRANCH', null, g.next(), x.op('BOOL_NEGATE', 1, t)), slot, go); } else { const t = test(); x.add(slot, P('CBRANCH', null, g.codeAt(0, 4), t)); }
    });
    // “rett”: the end of a trap
    const r = one(/^return </); g.setPieces(r, ['rett', ' ', ...g.pieces(r).slice(g.pieces(r).indexOf(' ') + 1)]); { const u = one(/^illtrap </); g.setPieces(u, ['unimp', ' ', ...g.pieces(u).slice(g.pieces(u).indexOf(' ') + 1)]); }
    note('V8: %psr, %wim, %tbr, the coprocessor, LEON');
  }

  /** The registers have 64 bits and the addresses 32: every instruction that writes a register writes its upper half too. */
  function v8plus(): void {
    const Z = K(0, 4), XF = ['x_cf', 'x_vf', 'x_zf', 'x_nf'].map((n) => R(n)), xcc = (v: unknown) => v !== null && XF.some((f) => g.same(v, f)), is = (o: Op, code: string, out?: unknown) => o.code === code && (out === undefined || o.out !== null && g.same(o.out, out));
    /** Constructor c given more hidden operands: its operations (those that build its operands apart), and the varnodes of the new ones. */
    const open = (c: number, ...kinds: string[]) => { const l = g.ops(c), b = l.filter((o) => o.code === 'BUILD'), rest = l.filter((o) => o.code !== 'BUILD'), v = kinds.map((k) => { const n = g.operandNames(c).length; put(c, n, k); b.push(build(n)); return g.operand(n, 4); }); return { b, l: rest, v, x: calc(70) }; };
    const join = (x: Calc, up: unknown, low: unknown) => x.op('PIECE', 8, up, low), parts = (w: unknown, up: unknown, low: unknown) => [P('SUBPIECE', low, w, Z), P('SUBPIECE', up, w, K(4, 4))];
    // sums and logical operations, by halves
    for (const c of find(/^(?:(?:add|sub)c?|andn?|orn?|xn?or|t(?:add|sub)cc(?:tv)?)(?:cc)? <RS1>,<regorimm>,<RD>$|^cmp <RS1>,<regorimm>$|^mov <regorimm>,<RD>$/)) {
      const name = g.text(c).split(' ')[0], cmp = name === 'cmp', cc = cmp || /cc/.test(name), how = name === 'mov' ? 'mov' : /^t?sub|^cmp/.test(name) ? 'sub' : /^t?add/.test(name) ? 'add' : name.replace(/cc$/, '');
      if (how === 'mov') { const { b, l, v: [bh, dh] } = open(c, 'hi', 'hd'); g.setOps(c, [...b, ...l, P('COPY', dh, bh)]); continue; }
      const { b, l, v: [ah, bh, dh], x } = open(c, 'h1', 'hi', ...(cmp ? [] : ['hd'])), lo1 = H(c, 'RS1'), lo2 = H(c, 'regorimm'); let up: unknown, low: unknown, cf: unknown = K(0, 1), vf: unknown = K(0, 1);
      if (how === 'add' || how === 'sub') {
        const sum = how === 'add' ? 'INT_ADD' : 'INT_SUB', over = how === 'add' ? 'INT_CARRY' : 'INT_LESS', signed = how === 'add' ? 'INT_SCARRY' : 'INT_SBORROW'; low = x.op(sum, 4, lo1, lo2); let k = x.op(over, 1, lo1, lo2);
        if (/^(add|sub)c(cc)?$/.test(name) && !/^(add|sub)cc$/.test(name)) { const i = x.op('INT_ZEXT', 4, R('i_cf')); k = x.op('BOOL_OR', 1, k, x.op(over, 1, low, i)); low = x.op(sum, 4, low, i); }
        const w = x.op('INT_ZEXT', 4, k), s = x.op(sum, 4, ah, bh); up = x.op(sum, 4, s, w);
        if (cc) { cf = x.op('BOOL_OR', 1, x.op(over, 1, ah, bh), x.op(over, 1, s, w)); vf = x.op('BOOL_XOR', 1, x.op(signed, 1, ah, bh), x.op(signed, 1, s, w)); }
      } else {
        const f = (p: unknown, q: unknown): unknown => (how === 'and' ? x.op('INT_AND', 4, p, q) : how === 'andn' ? x.op('INT_AND', 4, p, x.op('INT_NEGATE', 4, q)) : how === 'or' ? x.op('INT_OR', 4, p, q) : how === 'orn' ? x.op('INT_OR', 4, p, x.op('INT_NEGATE', 4, q)) : how === 'xor' ? x.op('INT_XOR', 4, p, q) : x.op('INT_NEGATE', 4, x.op('INT_XOR', 4, p, q)));
        up = f(ah, bh); if (cc) low = f(lo1, lo2);
      }
      const zf = cc ? x.op('BOOL_AND', 1, x.op('INT_EQUAL', 1, low, Z), x.op('INT_EQUAL', 1, up, Z)) : null;
      g.setOps(c, [...b, ...x.l, ...l.filter((o) => !xcc(o.out)), ...(cc ? [P('COPY', R('x_cf'), cf), P('COPY', R('x_vf'), vf), P('COPY', R('x_zf'), zf), P('INT_SLESS', R('x_nf'), up, Z)] : []), ...(cmp ? [] : [P('COPY', dh, up)])]);
    }
    // the upper half is 0, or the sign of the lower one
    for (const c of find(/^(?:ld[su][bhw]a?|ldstuba?|swapa?) <ea(?:_alt)?>,<RD>$|^sethi |^casa |^rd <|^rdh?pr .*<RD>$|^mulscc |^[su]div(?:cc)? /)) {
      const { b, l, v: [dh] } = open(c, 'hd'), sign = /^lds[bhw]|^sdiv/.test(g.text(c)); g.setOps(c, [...b, ...l, sign ? P('INT_SRIGHT', dh, H(c, 'RD'), K(31, 4)) : P('COPY', dh, Z)]);
    }
    // the address of a call or a jump, before the delay slot
    for (const c of find(/^jmpl .*<RD>$/)) { const { b, l, v: [dh] } = open(c, 'hd'), k = l.findIndex((o) => is(o, 'COPY')); l.splice(k + 1, 0, P('COPY', dh, Z)); g.setOps(c, [...b, ...l]); }
    for (const c of find(/^call </)) { const l = g.ops(c), k = l.findIndex((o) => is(o, 'COPY', R('o7'))); must(k >= 0, 'call'); l.splice(k + 1, 0, P('COPY', R('o7_h'), Z)); g.setOps(c, l); }
    // 64 bits in memory
    const space = g.ops(one(/^ldub </)).find((o) => o.code === 'LOAD')!.ins[0], backwards = (c: number) => g.ops(c).some((o) => o.code === 'CALLOTHER' && g.same(o.ins[0], g.userop('reversed'))), turned = (x: Calc, c: number, v: unknown) => (backwards(c) ? x.call('reversed', 8, v) : v), place8 = (c: number) => g.operand(g.operandNames(c).findIndex((n) => /ea/.test(n)));
    for (const c of find(/^ldxa? <ea(?:_alt)?>,<RD>$/)) { const back = backwards(c), { b, v: [dh], x } = open(c, 'hd'), m = x.op('LOAD', 8, space, place8(c)), w = back ? x.call('reversed', 8, m) : m; x.add(...parts(w, dh, H(c, 'RD'))); g.setOps(c, [...b, ...x.l]); }
    for (const c of find(/^stxa? <RD>,<ea(?:_alt)?>$/)) { const two = g.operandNames(c).indexOf('rd_d'); if (two >= 0) must(g.setOperand(c, two, 'rd'), 'stx'); const { b, v: [dh], x } = open(c, 'hd'), w = turned(x, c, join(x, dh, H(c, 'RD'))); x.add(P('STORE', null, space, place8(c), w)); g.setOps(c, [...b, ...x.l]); }
    for (const c of find(/^clrxa? /)) { const l = g.ops(c), o = l.find((y) => y.code === 'STORE')!; o.ins[2] = K(0, 8); g.setOps(c, l); }
    for (const c of find(/^casxa /)) {
      const { b, v: [dh, uh], x } = open(c, 'hd', 'h2'), next = join(x, dh, H(c, 'RD')), old = join(x, uh, H(c, 'RS2')), a = x.op('COPY', 4, place8(c)), m = x.op('LOAD', 8, space, a), w = turned(x, c, m), differ = x.op('INT_NOTEQUAL', 1, w, old), put8 = turned(x, c, next);
      x.add(...parts(w, dh, H(c, 'RD')), P('CBRANCH', null, g.label(0), differ), P('STORE', null, space, a, put8), P('LABEL', null, Z)); g.setOps(c, [...b, ...x.l]);
    }
    // shifts, products, divisions, bits set
    for (const c of find(/^s(?:ll|rl|ra)x? <RS1>,/)) {
      const name = g.text(c).split(' ')[0], { b, l, v: [ah, dh], x } = open(c, 'h1', 'hd'), n = H(c, 'reg_or_shcnt'), a = H(c, 'RS1'), code = name.startsWith('sll') ? 'INT_LEFT' : name.startsWith('srl') ? 'INT_RIGHT' : 'INT_SRIGHT';
      if (name.endsWith('x')) { x.add(...parts(x.op(code, 8, join(x, ah, a), n), dh, H(c, 'RD'))); g.setOps(c, [...b, ...x.l]); continue; }
      const up = name === 'sll' ? x.op('SUBPIECE', 4, x.op(code, 8, join(x, ah, a), n), K(4, 4)) : name === 'srl' ? Z : x.op('INT_SRIGHT', 4, a, K(31, 4)); g.setOps(c, [...b, ...x.l, ...l, P('COPY', dh, up)]);
    }
    for (const [name, code] of [['mulx', 'INT_MULT'], ['sdivx', 'INT_SDIV'], ['udivx', 'INT_DIV']] as const) { const c = one(new RegExp(`^${name} <`)), { b, v: [ah, bh, dh], x } = open(c, 'h1', 'hi', 'hd'); x.add(...parts(x.op(code, 8, join(x, ah, H(c, 'RS1')), join(x, bh, H(c, 'regorimm'))), dh, H(c, 'RD'))); g.setOps(c, [...b, ...x.l]); }
    for (const c of find(/^[us]mul(?:cc)? </)) { const { b, l, v: [dh] } = open(c, 'hd'), p = l.find((o) => o.code === 'INT_MULT')!.out; g.setOps(c, [...b, ...l, P('SUBPIECE', dh, p, K(4, 4))]); }
    { const c = one(/^popc </), { b, v: [bh, dh], x } = open(c, 'hi', 'hd'); x.add(P('POPCOUNT', H(c, 'RD'), join(x, bh, H(c, 'regorimm'))), P('COPY', dh, Z)); g.setOps(c, [...b, ...x.l]); }
    // conditions on a register, and conditional moves
    const whole = (t: Grammar, l: Op[], a: unknown, ah: unknown): Op[] => { const w = t.temp(90, 8); let n = 0; const m = l.map((o): Op => { if (!o.ins.some((v) => t.same(v, a)) || !/^INT_/.test(o.code)) return o; n++; return { ...o, ins: o.ins.map((v) => (t.same(v, a) ? w : t.value(v) === 0 ? K(0, 8) : v)) }; }); must(n === 1, 'condition on a register'); const k = m.findIndex((o) => o.ins.some((v) => t.same(v, w))); m.splice(k, 0, P('PIECE', w, ah, a)); return m; };
    for (const c of find(/^br\w+(?:,a)?<predict> <RS1>/)) { const { b, l, v: [ah] } = open(c, 'h1'); g.setOps(c, [...b, ...whole(g, l, H(c, 'RS1'), ah)]); }
    for (const n of ['RCOND', 'fmovrcc']) {
      const t = g.sub(n); if (!t) throw new Error(n);
      for (let c = 0; c < t.count(); c++) { const k = t.operandNames(c).indexOf('RS1'), h = t.operandNames(c).length; if (k < 0) continue; const l = t.ops(c), b = l.filter((o) => o.code === 'BUILD'), rest = l.filter((o) => o.code !== 'BUILD'); t.field(c, h, 'h1', [[0, 5]]); must(t.setOperand(c, h, 'RS1_h'), n); t.setOps(c, [...b, build(h), ...whole(t, rest, t.operand(k), t.operand(h, 4))]); }
    }
    for (const c of find(/^mov.*,<RD>$/)) {
      const k = g.operandNames(c).find((n) => /^regorimm1[01]$/.test(n)); if (!k) continue; const { b, l, v: [bh, dh] } = open(c, k === 'regorimm10' ? 'hi10' : 'hi11', 'hd'), at = l.findIndex((o) => is(o, 'COPY', H(c, 'RD'))); must(at >= 0, g.text(c)); l.splice(at + 1, 0, P('COPY', dh, bh)); g.setOps(c, [...b, ...l]);
    }
    // the register windows: the sum of the old window, and the registers that move with their upper halves
    const moves = (l: Op[], from: string, to: string): void => { const k = l.findIndex((o) => is(o, 'COPY', R(`${to}7`)) && g.same(o.ins[0], R(`${from}7`))); must(k >= 0, 'window'); l.splice(k + 1, 0, ...Array.from({ length: 8 }, (_, i) => P('COPY', R(high((to === 'i' ? 24 : 8) + i)), R(high((from === 'i' ? 24 : 8) + i))))); };
    for (const c of find(/^(?:save|restore) </)) {
      const { b, l, v: [ah, bh, dh], x } = open(c, 'h1', 'hi', 'hd'), k = x.op('INT_ZEXT', 4, x.op('INT_CARRY', 1, H(c, 'RS1'), H(c, 'regorimm'))), up = x.op('INT_ADD', 4, x.op('INT_ADD', 4, ah, bh), k); if (g.text(c).startsWith('save')) moves(l, 'o', 'i'); else moves(l, 'i', 'o'); g.setOps(c, [...b, ...x.l, ...l, P('COPY', dh, up)]);
    }
    for (const c of [one(/^restore$/), one(/^return </)]) { const l = g.ops(c); moves(l, 'i', 'o'); g.setOps(c, l); }
    // the ancillary registers of 64 bits
    const rd = find(/^rd <rsASR>,<RD>$/).find((c) => !g.ops(c).some((o) => /LEFT/.test(o.code)))!, wr = find(/^wr .*<wrASR>/).filter((c) => pairs(c).length);
    for (const [n, h] of [[4, 'TICK_h'], [24, 'STICK_h'], [19, 'GSR_mask']] as const) { const c = g.clone(rd, ''), l = g.ops(c); l[l.length - 1].ins = [R(h)]; g.setOps(c, l); const at = pairs(rd).map((e) => e.pat); for (const p of at) if (meetsAll(p, 18, 14, n)) place(c, withBits(p, span(18, 14, n)), before); }
    if (wr.length) { const from = wr.find((c) => g.ops(c).some((o) => o.code === 'INT_XOR')); if (from !== undefined) { const at = pairs(from).map((e) => e.pat), c = g.clone(from, ''), { b, l, v: [ah, bh], x } = open(c, 'h1', 'hi'); x.add(P('INT_XOR', R('GSR_mask'), ah, bh)); g.setOps(c, [...b, ...x.l, ...l]); for (const p of at) if (meetsAll(p, 29, 25, 19)) place(c, withBits(p, span(29, 25, 19)), before); } }
    // nothing left that writes a register alone
    for (let c = 0; c < g.count(); c++) { const k = g.operandNames(c).indexOf('RD'); if (k < 0 || !pairs(c).length) continue; const v = g.operand(k), l = g.ops(c); if (!l.some((o) => o.out !== null && (g.same(o.out, v) || g.same(o.out, g.operand(k, 4))))) continue; const h = g.operandNames(c).findIndex((_, i) => i !== k && l.some((o) => o.out !== null && g.same(o.out, g.operand(i, 4)))); must(h >= 0, `${g.text(c)}: the upper half`); }
    note('V8+: the registers of 64 bits');
  }
  /** For the decompiler alone: the result of a floating-point comparison as four conditions (less, greater, equal, unordered) in place of a number from 0
   *  to 3, which it could only print as a sum; its tests then read as those of the program. */
  function conditions(): void {
    const FLAGS = ['l', 'g', 'e', 'u'], TEST: Record<string, [string, boolean]> = { u: ['u', false], g: ['g', false], ug: ['le', true], l: ['l', false], ul: ['ge', true], lg: ['lg', false], ne: ['e', true], e: ['e', false], ue: ['lg', true], ge: ['ge', false], uge: ['l', true], le: ['le', false], ule: ['g', true], o: ['u', true] };
    for (let n = 0; n < 4; n++) FLAGS.forEach((f, i) => g.addRegister(`fcc${n}_${f}`, 0x5040 + 4 * n + i, 1));
    for (const f of FLAGS) {
      const four = [0, 1, 2, 3].map((n) => `fcc${n}_${f}`); g.registerList(`sp_w${f}`, four, 25, 2); g.registerList(`sp_b${f}`, four, 20, 2); g.registerList(`sp_m${f}`, four, 11, 2);
      g.copyTable(`sp_c${f}`, 'fcc0_or_fccn'); const t = g.sub(`sp_c${f}`)!; must(t.count() === 2, 'fcc0_or_fccn');
      for (let c = 0; c < 2; c++) if (t.operandNames(c).length) must(t.setOperand(c, 0, `sp_b${f}`), 'fccn'); else t.exportAs(c, R(`fcc0_${f}`));
    }
    for (const [name, list] of [['fcc', 'sp_c'], ['fmfcc', 'sp_m']] as const) {
      const t = g.sub(name)!; let n = 0;
      for (let c = 0; c < t.count(); c++) {
        const test = TEST[t.text(c)]; if (!test) continue; const l: Op[] = [], v: unknown[] = []; n++;
        for (const f of test[0]) { const k = t.operandNames(c).length; t.field(c, k, f, [[0, 5]]); must(t.setOperand(c, k, list + f), list); if (list === 'sp_c') l.push(build(k)); v.push(t.operand(k, 1)); }
        let r = t.temp(40, 1); l.push(v.length > 1 ? P('BOOL_OR', r, v[0], v[1]) : P('COPY', r, v[0])); if (test[1]) { const o = r; r = t.temp(41, 1); l.push(P('BOOL_NEGATE', r, o)); } t.setOps(c, l); t.exportAs(c, r);
      }
      must(n === 14, `${name}: ${n} conditions`);
    }
    const told = (c: number): unknown[] => FLAGS.map((f) => { const k = g.operandNames(c).length; g.field(c, k, f, [[0, 5]]); must(g.setOperand(c, k, `sp_w${f}`), 'fcc'); return g.operand(k, 1); }), number = (x: Calc, n: unknown, out: unknown[]) => [1, 2, 0, 3].forEach((v, i) => x.add(P('INT_EQUAL', out[i], n, K(v, 1))));
    for (const c of find(/^fcmpe?[sdq] /)) { const l = g.ops(c), [a, b] = l.find((o) => o.code === 'FLOAT_LESS')!.ins, nan = l.find((o) => o.code === 'BOOL_OR')!.out, out = told(c); g.setOps(c, [...l, P('FLOAT_LESS', out[0], a, b), P('FLOAT_LESS', out[1], b, a), P('FLOAT_EQUAL', out[2], a, b), P('COPY', out[3], nan)]); }
    for (const c of find(/^flcmp[sd] /)) { const x = calc(70), out = told(c); number(x, g.operand(0, 1), out); g.setOps(c, [...g.ops(c), ...x.l]); }
    for (let c = 0; c < g.count(); c++) { const l = g.ops(c), x = calc(70); for (let n = 0; n < 4; n++) if (l.some((o) => o.out !== null && g.same(o.out, R(`fcc${n}`)))) number(x, R(`fcc${n}`), FLAGS.map((f) => R(`fcc${n}_${f}`))); if (x.l.length) g.setOps(c, [...l, ...x.l]); }
    note('for the decompiler: a floating-point comparison gives four conditions');
  }
  /** For the decompiler alone, on 64 bits: %sp and %fp point 2047 bytes below the stack they describe. Read without that bias, the frame of a function lies
   *  below the value of its entry, as everywhere else (the decompiler cannot have a variable on both sides of it); what an instruction reads is unchanged. */
  function unbiased(): void {
    const BIAS = K(2047, 8), OWN: [number, string, unknown][] = ([[14, 'sp', 0x5060], [30, 'fp', 0x5068]] as const).map(([n, r, at]) => { g.addRegister(`${r}_biased`, at, 8); return [n, r, R(`${r}_biased`)]; });
    g.copyTable('RD_back', 'RD'); { const t = g.sub('RD_back')!; for (let c = 0; c < t.count(); c++) if (t.ops(c).length) t.setOps(c, []); }
    const each = (name: string, lo: number, ops: (t: Grammar, c: number, r: string, own: unknown) => void) => {
      const t = g.sub(name)!, u = kit(t, done), from = Array.from({ length: t.count() }, (_, c) => c).filter((c) => u.pairs(c).some((e) => [lo, lo + 4].every((k) => u.bitIs(e.pat, k) < 0))); must(from.length === 1, name);
      const at = u.pairs(from[0]).map((e) => e.pat); for (const [n, r, own] of OWN) { const c = t.clone(from[0], ''); ops(t, c, r, own); let k = 0; for (const p of at) if (meetsAll(p, lo + 4, lo, n)) { u.place(c, withBits(p, span(lo + 4, lo, n)), before); k++; } must(k > 0, `${name} ${r}`); }
    };
    for (const [name, lo] of [['RS1', 14], ['RS2', 0]] as const) each(name, lo, (t, c, r) => { const v = t.temp(60, 8); t.setOps(c, [P('INT_SUB', v, R(r), BIAS)]); t.exportAs(c, v); });
    each('RD', 25, (t, c, r, own) => { t.setOps(c, [P('INT_SUB', own, R(r), BIAS)]); t.exportAs(c, own); });
    each('RD_back', 25, (t, c, r, own) => { t.setOps(c, [P('INT_ADD', R(r), own, BIAS)]); });
    TABLES.back = 'RD_back'; BUILT.add('back');
    for (let c = 0; c < g.count(); c++) { const k = g.operandNames(c).indexOf('RD'), l = g.ops(c); if (k < 0 || !pairs(c).length || !l.some((o) => o.out !== null && g.same(o.out, g.operand(k))) || l.some((o) => o.code === 'DELAY_SLOT')) continue; const n = g.operandNames(c).length; put(c, n, 'back'); g.setOps(c, [...l, build(n)]); }
    note('for the decompiler: the stack pointer without its bias of 2047');
  }
  /** Whether the fixed bits hi…lo of pattern p agree with the number n. */
  function meetsAll(p: Pat, hi: number, lo: number, n: number): boolean { return span(hi, lo, n).every(([k, v]) => { const j = 3 - (k >> 3), m = 1 << (k & 7); return !((p.ins.m[j] ?? 0) & m) || ((p.ins.v[j] ?? 0) & m ? 1 : 0) === v; }); }
}
