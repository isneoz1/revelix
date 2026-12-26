// MIPS (32 and 64 bits, both byte orders, the old releases and Release 6, micro-MIPS and MIPS16e): errors of the published
// grammars (Ghidra 12.2), corrected where they are read. Checked instruction by instruction against the definitions of the
// architecture, and against the public encodings (facts only).
//
// The p-code, in both readers (mipsFixes: the decoder, and the grammar of the decompiler engine):
//  - dsllv, dsrlv, dsrav: the count not cut to 6 bits; drotrv: 32 − count instead of 64 − count;
//  - clz, clo on 64 bits: counted over the 64 bits; ins, wsbh, aui on 64 bits: the word not extended by its sign;
//  - the condition codes: c.cond, bc1f, bc1t, movf, movt all used bit 23 of FCSR; cc1 to cc7 are its bits 25 to 31;
//    c.ueq and c.ngl false for a NaN; cabs.cond (MIPS-3D) read as c.cond;
//  - recip, rsqrt: the integer 1 divided instead of the number 1.0; nmadd.s, nmsub.s: the sign changed before the addition;
//  - cvt.w, cvt.l: rounded down in every mode but the nearest; trunc.l.s on 32 bits: four bytes written instead of eight;
//  - paired singles: one operation of unknown effect for all; now each half computed;
//  - Release 6: ra written by blezalc, bgezalc… only when the branch is taken; beqzalc taken for a positive register;
//    blezalc and bgtzalc read as bgeuc and bltuc; min, max, maddf, seleqz… read only with f0 as second source; pref, sc, ll…,
//    sdbbp, swc2, sdc2 not read in their encodings of this release; llwp, scwp… read as an early draft had them;
//  - micro-MIPS: jialc a jump instead of a call; deret, eret and eretnc without effect;
//  - coprocessors: mtc0 left its register as it was, dmtc0 was not seen; mfhc0 read as cfc0, mthc0 as ctc0; the numbers of the
//    registers in lwc2, swc2, rdpgpr… and in mfc0, mtc0 of micro-MIPS taken for general registers; prefx with the wrong hint.
import { controlMoves, microFixes, registerJumps, standardFixes, threadMoves, type MicroKit } from './fixmicro.ts';
import { sixteenFixes } from './fixm16.ts';
import { mipsSets } from './fixmipsext.ts';
import { insBit, kit, type Bits, type Grammar, type Op, type Pat, bit, freeBit, setBit } from './fixarm.ts';

/** Context bits: micro-MIPS or MIPS16e (ISA_MODE), which of the two (RELP: MIPS16e), Release 6. */
const ISA_MODE = 1, RELP = 28, REL6 = 29;
/** The sixteen comparisons, by their number: bit 0 true for a NaN, bit 1 equal, bit 2 less, bit 3 invalid with a quiet NaN too. */
const COND = ['f', 'un', 'eq', 'ueq', 'olt', 'ult', 'ole', 'ule', 'sf', 'ngle', 'seq', 'ngl', 'lt', 'nge', 'le', 'ngt'];
/** The operands that hold a double, by the lowest bit of their field; and the one for the same register as the operand named. */
const DOUBLES: Record<string, number> = { fdD: 6, fsD: 11, ftD: 16, frD: 21, mic_ftD_5: 21, mic_fsD: 16, micb_fdD: 11, micb_frD: 6, mic_fdD: 16, mic_fsD_5: 21 };
const WIDE: Record<string, string> = { fd: 'fdD', fs: 'fsD', ft: 'ftD', fr: 'frD', mic_ft_5: 'mic_ftD_5', mic_fs: 'mic_fsD', micb_fd: 'micb_fdD', micb_fr: 'micb_frD', mic_fd: 'mic_fdD', mic_fs_5: 'mic_fsD_5' };

/** Variants of the MIPS languages, by their name: the instructions of a maker, whose encodings those of others have too; and the
 * floating-point registers of 64 bits of a processor of 32 bits (FR = 1). In `on`: byte orders and sizes. A 64-bit one also
 * has its form with addresses of 32 bits (Octeon-32addr), for the conventions n32, o64 and o32. */
const VARIANT: Record<string, { name: string; sets: string[]; on: string }> = {
  Octeon: { name: 'Cavium Octeon (baddu, bbit0, exts, seq, saa, qmac…)', sets: ['octeon'], on: 'BE64 LE64' },
  R5900: { name: 'Emotion Engine of the PlayStation 2 (R5900: lq, sq, paddw, pmfhl.lw, madd1…; vadd.xyz…)', sets: ['r5900', 'vu0'], on: 'LE64' },
  Allegrex: { name: 'Allegrex of the PSP (max, min, bitrev, wsbw, madd…)', sets: ['allegrex'], on: 'LE32' },
  Loongson2: { name: 'Loongson 2E and 2F (mult.g, dmod.g, paddsh…)', sets: ['loongson2'], on: 'LE64' },
  Loongson3: { name: 'Loongson 3 (gsmult, gslq, gsldxc1, campi…)', sets: ['loongson3'], on: 'LE64' },
  VR4100: { name: 'NEC VR4100 family (madd16, dmacc, macchi, standby…)', sets: ['vr4100'], on: 'BE64 LE64' },
  VR5400: { name: 'NEC VR5400 and VR5500 (macc, muls, add.ob…)', sets: ['vr5400'], on: 'BE64 LE64' },
  SB1: { name: 'SiByte SB-1 (div.ps, recip.ps, pabsdiff.ob) with MDMX', sets: ['sb1', 'mdmx'], on: 'BE64 LE64' },
  XLR: { name: 'RMI XLR and XLS (ldaddw, swapd, mfcr, msgsnd…)', sets: ['xlr'], on: 'BE64 LE64' },
  TX49: { name: 'Toshiba TX49 (madd, mult with a destination…)', sets: ['tx39'], on: 'BE64 LE64' },
  TX39: { name: 'Toshiba TX39 (madd, mult with a destination…)', sets: ['tx39'], on: 'BE32 LE32' },
  R4650: { name: 'the R4640 and R4650 (mad, madu, mul)', sets: ['r4650'], on: 'BE64 LE64' },
  R4010: { name: 'LSI R4010 (ffc, flushi, madd, max, min…)', sets: ['r4010'], on: 'BE32 LE32' },
  FP64: { name: 'floating-point registers of 64 bits (FR = 1, -mfp64), with MSA', sets: ['fp64'], on: 'BE32 LE32' },
};
export const MIPS_VARIANTS: Record<string, { name: string; sets: string[]; of: string }> = Object.fromEntries(Object.entries(VARIANT).flatMap(([n, v]) => v.on.split(' ').flatMap((o) => {
  const id = `MIPS:${o.slice(0, 2)}:${o.slice(2)}`, e = { name: `MIPS ${o.slice(2)}: ${v.name}`, sets: v.sets };
  return [[`${id}:${n}`, { ...e, of: `${id}:default` }], ...(o.endsWith('64') ? [[`${id}:${n}-32addr`, { ...e, name: `${e.name}, addresses of 32 bits`, of: `${id}:64-32addr` }]] : [])] as [string, { name: string; sets: string[]; of: string }][];
})));
/** The registers of 64 bits together with micro-MIPS code: MIPS:LE:32:micro+FP64. */
export function mipsJoined(id: string): { of: string; variant: string; name: string; sets: string[] } | null {
  const m = /^(MIPS:[BL]E:32):(micro|16e)\+FP64$/.exec(id); return m && { of: `${m[1]}:${m[2]}`, variant: `${m[2]}+FP64`, name: `${MIPS_VARIANTS[`${m[1]}:FP64`].name}, ${m[2] === 'micro' ? 'micro-MIPS' : 'MIPS16e'}`, sets: ['fp64'] };
}

/** The corrections of the p-code, on either reader of a grammar; returns their list (“error:…” for one that failed). */
export function mipsFixes(g: Grammar, sets: string[] = []): string[] {
  const done: string[] = [], tools = kit(g, done), { find, pairs, place, restrict, fix, P, K, T, R, builds } = tools;
  const xl = g.registerPlace('ra')?.size ?? 4, fl = g.registerPlace('f0')?.size ?? 4;
  const note = (s: string) => { if (!done.includes(`mips: ${s}`)) done.push(`mips: ${s}`); };
  const mn = (c: number) => g.text(c).split(' ')[0];
  /** The first place of each constructor: tells micro-MIPS and MIPS16e from the standard instructions. */
  const where = new Map<number, Pat>();
  const walk = (n: Grammar['root']): void => { if (n.leaf) { for (const p of n.leaf.pats) if (p.id >= 0 && !where.has(p.id)) where.set(p.id, p.pat); } else n.kids.forEach(walk); };
  walk(g.root);
  const compact = (p: Pat | undefined): boolean => !!p && bit(p.ctx, ISA_MODE) === 1, micro = (c: number) => compact(where.get(c)) && bit(where.get(c)!.ctx, RELP) !== 1, sixteen = (c: number) => compact(where.get(c)) && !micro(c);
  const standard = (c: number) => !compact(where.get(c));
  /** Bits of the instruction, numbered as the architecture does, given values (−1: left free). */
  const bitsOf = (p: Pat, l: [number, number][]): Pat => { const m = compact(p); return { ctx: p.ctx, ins: l.reduce((b, [k, v]) => { const i = insBit(k, m, g.big); return v < 0 ? freeBit(b, i) : setBit(b, i, v as 0 | 1); }, p.ins) }; };
  const span = (hi: number, lo: number, v: number): [number, number][] => Array.from({ length: hi - lo + 1 }, (_, i) => [lo + i, v < 0 ? -1 : (v >>> i) & 1]);
  /** Fields as the architecture numbers them, for Grammar.field: in little-endian micro-MIPS the first halfword holds the upper bits. */
  const parts = (c: number, l: [number, number][]): [number, number][] => (standard(c) || g.big ? l : l.flatMap(([lo, n]): [number, number][] => (lo < 16 && lo + n > 16 ? [[16 - 16, lo + n - 16], [lo + 16, 16 - lo]] : [[lo ^ 16, n]])));
  const names = (c: number) => g.operandNames(c), at = (c: number, ...l: string[]): number => { const k = names(c).findIndex((n) => l.includes(n)); if (k < 0) throw new Error(`${g.text(c)}: no ${l.join('/')}`); return k; };
  /** The operands printed, in order. */
  const shown = (c: number): number[] => g.pieces(c).filter((p): p is number => typeof p === 'number' && !/^fmt\d$/.test(names(c)[p]));
  /** Low word of operand k, a general register. */
  const word = (k: number) => (xl === 8 ? g.operandPiece(k, 0, 4, 8) : g.operand(k));
  const single = (k: number) => (fl === 8 ? g.operandPiece(k, 0, 4, 8) : g.operand(k));
  /** The operand of constructor c that holds eight bytes in the register of operand k, added when c has none. */
  const like = new Map<string, [number, number]>();
  const wide = (c: number, k: number): number => {
    const n = WIDE[names(c)[k]] ?? names(c)[k], i = names(c).indexOf(n); if (i >= 0) return i;
    let from = like.get(n); if (!from) { for (let j = 0; j < g.count() && !from; j++) { const q = names(j).indexOf(n); if (q >= 0) from = [j, q]; } if (!from) throw new Error(`no operand ${n}`); like.set(n, from); }
    const j = names(c).length; g.field(c, j, n, [[0, 5]]); if (!g.operandLike(c, j, from[0], from[1])) throw new Error(`operand ${n}`); return j;
  };
  const half = (k: number, hi: boolean | number) => g.operandPiece(k, hi ? 4 : 0, 4, 8);
  const set = (c: number, ops: Op[]) => g.setOps(c, [...builds(c), ...ops]);
  const other = (name: string, out: unknown, ...ins: unknown[]): Op => P('CALLOTHER', out, g.userop(name), ...ins);
  /** The last value v (eight bytes computed, four of them meaningful) put in out with its sign. */
  const signed = (out: unknown, v: unknown, i: number): Op[] => [P('SUBPIECE', T(i, 4), v, K(0, 4)), P('INT_SEXT', out, T(i, 4))];

  // ------------------------------------------------------------------ registers of 64 bits in a 32-bit processor (FR = 1)
  fix('mips:fp64', () => {
    if (!sets.includes('fp64')) return; if (fl === 8) throw new Error('registers of 64 bits already');
    // each in 16 bytes, as with MSA: a single in the low 4 bytes, a double in the low 8; the odd ones get a register for doubles too
    const double = Array.from({ length: 32 }, (_, i) => (i & 1 ? `f${i}_64` : `f${i}_${i + 1}`));
    for (let i = 0; i < 32; i++) { const p = 0x1000 + 16 * i; g.moveRegister(`f${i}`, p + (g.big ? 12 : 0)); if (!(i & 1)) g.moveRegister(double[i], p + (g.big ? 8 : 0)); }
    for (let i = 1; i < 32; i += 2) g.addRegister(double[i], 0x1000 + 16 * i + (g.big ? 8 : 0), 8);
    const lists = new Map<string, string>(); let n = 0;
    for (let c = 0; c < g.count(); c++) names(c).forEach((o, k) => {
      const lo = DOUBLES[o]; if (lo === undefined) return; const at = o.startsWith('mic') && !g.big ? lo ^ 16 : lo, id = `double_${at}`;
      if (!lists.has(o)) { lists.set(o, id); g.registerList(id, double, at, 5); } if (!g.setOperand(c, k, id)) throw new Error(`${g.text(c)}: ${o}`); n++;
    });
    if (!n) throw new Error('no doubles'); note('doubles in the odd registers too');
  });

  // ------------------------------------------------------------------ 64 bits
  fix('mips:shifts', () => {
    if (xl !== 8) return;
    for (const c of find(/^(?:dsllv|dsrlv|dsrav) <RD>/)) {
      const l = g.ops(c), o = l.find((x) => /^INT_(?:LEFT|S?RIGHT)$/.test(x.code)), k = at(c, 'RSsrc'); if (!o || !g.isOperand(o.ins[1], k)) continue;
      set(c, [P('INT_AND', T(0, 8), g.operand(k), K(63, 8)), P(o.code, o.out, o.ins[0], T(0, 8))]); note('dsllv, dsrlv, dsrav: the count cut to six bits');
    }
    for (const c of find(/^drotrv <RD>/)) {
      const l = g.ops(c), s = l.find((x) => x.code === 'INT_SUB' && g.value(x.ins[0]) === 32), a = l[l.length - 1]; if (!s) continue;
      s.ins[0] = K(64, g.size(s.ins[0]) ?? 8); if (a.code === 'INT_ADD') a.code = 'INT_OR'; g.setOps(c, l); note('drotrv: 64 − count');
    }
  });
  fix('mips:words', () => {
    if (xl !== 8) return;
    for (const c of find(/^cl[oz] <RD>, <RSsrc>$/)) {
      const k = at(c, 'RSsrc'), out = g.operand(at(c, 'RD')), l = g.ops(c); if (!l.some((o) => g.isOperand(o.ins[0], k) && g.pieceOf(o.ins[0]) === null)) continue;
      set(c, mn(c) === 'clo' ? [P('INT_NEGATE', T(0, 4), word(k)), P('LZCOUNT', out, T(0, 4))] : [P('LZCOUNT', out, word(k))]); note('clz, clo: the low word counted');
    }
    for (const c of find(/^(?:ins <RT>|wsbh <RD>|aui <RTsrc>)/)) {
      const l = g.ops(c), o = l[l.length - 1]; if (!/^INT_(?:OR|ADD)$/.test(o.code) || !g.isOperand(o.out, g.operandNames(c).findIndex((n) => n === (mn(c) === 'wsbh' ? 'RD' : mn(c) === 'ins' ? 'RT' : 'RTsrc')))) continue;
      const out = o.out; o.out = T(0, 8); g.setOps(c, [...l, ...signed(out, T(0, 8), 1)]); note('ins, wsbh, aui: the word extended by its sign');
    }
  });

  // With addresses of 32 bits (n32, o64, EABI) the stack pointer moves by additions of 32 bits, extended by their sign: a reader
  // that follows the stack loses it there. An address is a number already extended (what they compute is undefined for any other),
  // so the addition of 64 bits gives the same.
  fix('mips:stack', () => {
    if (xl !== 8) return; const SP = 29;
    for (const c of find(/^(?:addiu <RT32>, <RS32src>, <simmed>|(?:addu|subu) <RD32>, <RS32src>, <RT32src>)$/).filter(standard)) {
      const d = g.clone(c, ''), out = at(c, mn(c) === 'addiu' ? 'RT' : 'RD'), by = mn(c) === 'addiu' ? at(c, 'simmed') : at(c, 'RT32src'), lo = mn(c) === 'addiu' ? 16 : 11;
      if (!g.setOperand(d, at(c, 'RS32src'), 'RSsrc') || mn(c) !== 'addiu' && !g.setOperand(d, by, 'RTsrc')) throw new Error('RSsrc');
      set(d, [P(mn(c) === 'subu' ? 'INT_SUB' : 'INT_ADD', g.operand(out), g.operand(at(c, 'RS32src')), g.operand(by, 8))]);
      for (const e of pairs(c)) { where.set(d, e.pat); for (const [hi, low] of [[25, 21], [lo + 4, lo]]) place(d, bitsOf(e.pat, span(hi, low, SP)), () => true); } note('addiu, addu, subu on the stack pointer: 64 bits');
    }
  });

  // ------------------------------------------------------------------ condition codes
  /** Place in FCSR of condition code number k (null: 0): bit 23, then bits 25 to 31. plus: the code after it, of an even one. */
  const ccBit = (k: number | null, i: number, some = false, plus = false): { ops: Op[]; v: unknown } => {
    if (k === null) return { ops: [], v: K(plus ? 25 : 23, 4) };
    if (some || plus) return { ops: [P('INT_ADD', T(i, 4), g.operand(k, 4), K(plus ? 25 : 24, 4))], v: T(i, 4) };
    return { ops: [P('INT_NOTEQUAL', T(i, 1), g.operand(k, 4), K(0, 4)), P('INT_ZEXT', T(i + 1, 4), T(i, 1)), P('INT_ADD', T(i + 2, 4), g.operand(k, 4), K(23, 4)), P('INT_ADD', T(i + 3, 4), T(i + 2, 4), T(i + 1, 4))], v: T(i + 3, 4) };
  };
  const fcsr = () => R('fcsr');
  /** The comparison number n of a and b, put in out (one byte). */
  const compare = (n: number, a: unknown, b: unknown, out: unknown, i: number): Op[] => {
    const code = ['', '', 'FLOAT_EQUAL', 'FLOAT_EQUAL', 'FLOAT_LESS', 'FLOAT_LESS', 'FLOAT_LESSEQUAL', 'FLOAT_LESSEQUAL'][n & 7]; if (!(n & 7)) return [P('COPY', out, K(0, 1))];
    const nan = [P('FLOAT_NAN', T(i, 1), a), P('FLOAT_NAN', T(i + 1, 1), b)];
    if (!code) return [...nan, P('BOOL_OR', out, T(i, 1), T(i + 1, 1))];
    if (!(n & 1)) return [P(code, out, a, b)];
    return [P(code, T(i + 2, 1), a, b), nan[0], P('BOOL_OR', T(i + 3, 1), T(i + 2, 1), T(i, 1)), nan[1], P('BOOL_OR', out, T(i + 3, 1), T(i + 1, 1))];
  };
  /** The truth v put in bit s of FCSR. */
  const flag = (v: unknown, s: { ops: Op[]; v: unknown }, i: number): Op[] => [...s.ops, P('INT_LEFT', T(i, 4), K(1, 4), s.v), P('INT_NEGATE', T(i + 1, 4), T(i, 4)), P('INT_AND', T(i + 2, 4), fcsr(), T(i + 1, 4)), P('INT_ZEXT', T(i + 3, 4), v), P('INT_LEFT', T(i + 4, 4), T(i + 3, 4), s.v), P('INT_OR', fcsr(), T(i + 2, 4), T(i + 4, 4))];
  fix('mips:compare', () => {
    for (const c of find(/^c\.\w+\.(?:S|D|PS) /)) {
      const [, cond, fmt] = /^c\.(\w+)\.(S|D|PS)/.exec(mn(c))!, n = COND.indexOf(cond); if (n < 0) throw new Error(mn(c));
      const mic = micro(c), fs = at(c, 'fs', 'mic_fs'), ft = at(c, 'ft', 'mic_ft_5'), here = where.get(c)!;
      const ops = (x: number, cc: number | null): Op[] => {
        if (fmt !== 'PS') { const [a, b] = fmt === 'S' ? [single(fs), single(ft)] : [g.operand(wide(x, fs)), g.operand(wide(x, ft))]; return [...compare(n, a, b, T(0, 1), 1), ...flag(T(0, 1), ccBit(cc, 10, true), 20)]; }
        const a = wide(x, fs), b = wide(x, ft); return [...compare(n, half(a, 0), half(b, 0), T(0, 1), 1), ...compare(n, half(a, 1), half(b, 1), T(5, 1), 6), ...flag(T(0, 1), ccBit(cc, 10, true), 20), ...flag(T(5, 1), ccBit(cc, 14, true, true), 30)];
      };
      const low = mic ? 13 : 8, none = bitsOf(here, [...span(low + 2, low, 0), ...(mic ? [] : span(7, 6, 0))]), any = bitsOf(here, mic ? [] : span(7, 6, 0));
      const p = g.pieces(c), head = [p[0], ' '], bare = [...head, fs, ', ', ft];
      // cc0, not printed; then the other codes, with their number
      const d = g.clone(c, ''); let k = names(d).indexOf('micb_cc'); if (k < 0) { k = names(d).length; g.field(d, k, 'cc', [[8, 3]]); }
      g.setPieces(d, [...head, k, ', ', fs, ', ', ft]); set(d, ops(d, k));
      g.setPieces(c, bare); set(c, ops(c, null));
      restrict(c, () => [none]); place(d, any); where.set(d, any);
      note('c.cond: each condition code in its bit of FCSR; c.ueq, c.ngl true for a NaN');
    }
  });
  fix('mips:codes', () => {
    for (const c of find(/^(?:bc1[ft]l?|mov[ft](?:\.[SD])?) /)) {
      const l = g.ops(c), i = l.findIndex((o) => o.code === 'INT_RIGHT' && g.value(o.ins[1]) === 23); if (i < 0) continue;
      let k = names(c).findIndex((n) => /^(?:mic_|micb_)?cc$/.test(n)); const table = names(c).includes('COP2CC'); if (k < 0 && !table) continue;
      if (table) { k = names(c).length; g.field(c, k, 'cc', parts(c, [[18, 3]])); }
      const s = ccBit(k, 0, mn(c).startsWith('bc') && !table); l[i].ins[1] = s.v; l.splice(i, 0, ...s.ops); g.setOps(c, l); note('bc1f, bc1t, movf, movt: the bit of their condition code');
    }
  });

  // ------------------------------------------------------------------ floating point
  fix('mips:float', () => {
    for (const c of find(/^r(?:ecip|sqrt)\.[SD] /)) {
      const l = g.ops(c), o = l.find((x) => x.code === 'FLOAT_DIV' && g.value(x.ins[0]) === 1); if (!o) continue;
      o.ins[0] = mn(c).endsWith('.S') ? K(0x3f800000, 4) : K(0x3ff0000000000000n, 8); g.setOps(c, l); note('recip, rsqrt: the number 1.0 divided');
    }
    for (const c of find(/^nm(?:add|sub)\.[SD] /)) {
      const l = g.ops(c), m = l.findIndex((o) => o.code === 'FLOAT_MULT'), n = l[m + 1], a = l[m + 2]; if (n?.code !== 'FLOAT_NEG' || !/^FLOAT_(?:ADD|SUB)$/.test(a?.code ?? '')) continue;
      const t = n.out, out = a.out; l.splice(m + 1, 2, P(a.code, t, l[m].out, a.ins[1]), P('FLOAT_NEG', out, t)); g.setOps(c, l); note('nmadd.s, nmsub.s: the sign changed after the addition');
    }
    for (const c of find(/^trun[ck]\.l\.S /)) {
      const [d, s] = shown(c), l = g.ops(c), o = l[l.length - 1]; if (fl === 8 || o.code !== 'TRUNC' || g.isOperand(o.out, names(c).indexOf(WIDE[names(c)[d]]))) continue;
      const k = wide(c, d); set(c, [P('TRUNC', g.operand(k), single(s))]); note('trunc.l.s: eight bytes written');
    }
    // the rounding mode: 0 nearest, 1 toward zero, 2 up, 3 down
    for (const c of find(/^cvt\.[wl]\.[SD] /)) {
      const [, to, of] = /^cvt\.([wl])\.([SD])/.exec(mn(c))!, l = g.ops(c); if (!l.some((o) => o.code === 'FLOOR')) continue;
      const [d, s] = shown(c), n = of === 'S' ? 4 : 8, v = of === 'S' ? single(s) : g.operand(wide(c, s)), last = l[l.length - 1];
      const out = last.code === 'TRUNC' ? last.out : null, w = to === 'w' ? 4 : 8; void d;
      set(c, [P('INT_AND', T(0, 4), fcsr(), K(3, 4)), P('COPY', T(1, n), v), P('INT_EQUAL', T(2, 1), T(0, 4), K(1, 4)), P('CBRANCH', null, g.label(3), T(2, 1)),
        P('INT_EQUAL', T(3, 1), T(0, 4), K(2, 4)), P('CBRANCH', null, g.label(1), T(3, 1)), P('INT_EQUAL', T(4, 1), T(0, 4), K(3, 4)), P('CBRANCH', null, g.label(2), T(4, 1)),
        P('ROUND', T(1, n), v), P('BRANCH', null, g.label(3)), P('LABEL', null, K(1, 4)), P('CEIL', T(1, n), v), P('BRANCH', null, g.label(3)), P('LABEL', null, K(2, 4)), P('FLOOR', T(1, n), v), P('LABEL', null, K(3, 4)),
        ...(out ? [P('TRUNC', out, T(1, n))] : [P('TRUNC', T(5, w), T(1, n)), P(last.code, last.out, T(5, w))])]);
      note('cvt.w, cvt.l: the four rounding modes');
    }
    for (const c of find(/^rint\.[SD] /)) {
      const l = g.ops(c); if (!l.some((o) => o.code === 'FLOOR')) continue; const [d, s] = shown(c), S = mn(c).endsWith('.S'), last = l.filter((o) => o.out && !/^(?:BUILD|LABEL)$/.test(o.code)).pop()!;
      set(c, last.code === 'INT_ZEXT' ? [P('ROUND', T(0, 4), single(s)), P('INT_ZEXT', last.out, T(0, 4))] : [P('ROUND', S ? single(d) : g.operand(wide(c, d)), S ? single(s) : g.operand(wide(c, s)))]); note('rint: rounded in the current mode');
    }
  });
  fix('mips:pairs', () => {
    if (!find(/^add\.PS /).length) return; const swap = g.big;
    for (const c of find(/^(?:(?:abs|neg|mov|add|sub|mul|madd|msub|nmadd|nmsub|movn|movz|movf|movt)\.PS|alnv\.(?:PS|ps)|p[lu][lu]\.(?:PS|ps)|cvt\.PS(?:\.S)?|cvt\.s\.p[lu]|cvt\.s\.P[LU]) /)) {
      const l = g.ops(c), m = mn(c).toLowerCase().replace(/^cvt\.ps$/, 'cvt.ps.s'), v = shown(c); if (l.length && !l.some((o) => o.code === 'CALLOTHER' && g.same(o.ins[0], g.userop('mipsFloatPS')))) continue;
      const F = (i: number) => wide(c, v[i]), d = m.startsWith('cvt.s.p') ? v[0] : F(0), both = (f: (hi: number) => Op[]): Op[] => [...f(0), ...f(1)];
      const one = (code: string) => { const s = F(1); return both((h) => [P(code, half(d, h), half(s, h))]); }, two = (code: string) => { const s = F(1), t = F(2); return both((h) => [P(code, half(d, h), half(s, h), half(t, h))]); };
      const pick = (hi: unknown, lo: unknown): Op[] => [P('COPY', T(0, 4), hi), P('COPY', T(1, 4), lo), P('COPY', half(d, 1), T(0, 4)), P('COPY', half(d, 0), T(1, 4))];
      let r: Op[];
      switch (m) {
        case 'abs.ps': r = one('FLOAT_ABS'); break; case 'neg.ps': r = one('FLOAT_NEG'); break; case 'mov.ps': r = [P('COPY', g.operand(d), g.operand(F(1)))]; break;
        case 'add.ps': r = two('FLOAT_ADD'); break; case 'sub.ps': r = two('FLOAT_SUB'); break; case 'mul.ps': r = two('FLOAT_MULT'); break;
        case 'madd.ps': case 'msub.ps': case 'nmadd.ps': case 'nmsub.ps': { const a = F(1), s = F(2), t = F(3), code = m.includes('add') ? 'FLOAT_ADD' : 'FLOAT_SUB', n = m[0] === 'n'; r = both((h) => [P('FLOAT_MULT', T(0, 4), half(s, h), half(t, h)), ...(n ? [P(code, T(1, 4), T(0, 4), half(a, h)), P('FLOAT_NEG', half(d, h), T(1, 4))] : [P(code, half(d, h), T(0, 4), half(a, h))])]); break; }
        case 'movn.ps': case 'movz.ps': r = [P(m[3] === 'n' ? 'INT_EQUAL' : 'INT_NOTEQUAL', T(0, 1), g.operand(v[2]), K(0, xl)), P('CBRANCH', null, g.label(0), T(0, 1)), P('COPY', g.operand(d), g.operand(F(1))), P('LABEL', null, K(0, 4))]; break;
        case 'movf.ps': case 'movt.ps': {
          const s = F(1), cc = v[2], go = (h: number): Op[] => { const b = ccBit(cc, 10 * h, false, !!h); return [...b.ops, P('INT_RIGHT', T(5, 4), fcsr(), b.v), P('INT_AND', T(6, 4), T(5, 4), K(1, 4)), P(m[3] === 'f' ? 'INT_NOTEQUAL' : 'INT_EQUAL', T(7, 1), T(6, 4), K(0, 4)), P('CBRANCH', null, g.label(h), T(7, 1)), P('COPY', half(d, h), half(s, h)), P('LABEL', null, K(h, 4))]; };
          r = both(go); break;
        }
        case 'cvt.ps.s': r = pick(single(v[1]), single(v[2])); break;
        case 'cvt.s.pl': case 'cvt.s.pu': r = [P('COPY', single(d), half(F(1), m.endsWith('u') ? 1 : 0))]; break;
        case 'pll.ps': case 'plu.ps': case 'pul.ps': case 'puu.ps': r = pick(half(F(1), m[1] === 'u' ? 1 : 0), half(F(2), m[2] === 'u' ? 1 : 0)); break;
        case 'alnv.ps': {
          // the two pairs side by side, moved by the four or zero bytes that the register asks for
          const s = F(1), t = F(2), sh = [P('INT_AND', T(0, 4), word(v[3]), K(4, 4)), P('INT_LEFT', T(1, 4), T(0, 4), K(3, 4)), P('INT_SUB', T(2, 4), K(64, 4), T(1, 4))];
          r = [...sh, ...(swap ? [P('INT_LEFT', T(3, 8), g.operand(s), T(1, 4)), P('INT_RIGHT', T(4, 8), g.operand(t), T(2, 4))] : [P('INT_RIGHT', T(3, 8), g.operand(s), T(1, 4)), P('INT_LEFT', T(4, 8), g.operand(t), T(2, 4))]), P('INT_OR', g.operand(d), T(3, 8), T(4, 8))]; break;
        }
        default: throw new Error(m);
      }
      set(c, r); note('paired singles: each half computed');
    }
  });

  // ------------------------------------------------------------------ Release 6
  fix('mips:r6 branches', () => {
    for (const c of find(/^b(?:lez|gez|gtz|ltz|eqz|nez)alc </)) {
      const l = g.ops(c), j = l.findIndex((o) => o.code === 'CBRANCH'), t = l[j - 1], ra = l[j + 1]; if (j < 1 || !ra?.out) continue;
      if (mn(c) === 'beqzalc' && t.code === 'INT_SLESS') { t.code = 'INT_NOTEQUAL'; t.ins.reverse(); }
      l.splice(j, 2, ra, l[j]); g.setOps(c, l); note('blezalc, bgezalc, bgtzalc, bltzalc, beqzalc, bnezalc: ra always written; beqzalc: taken for zero');
    }
    for (const c of find(/^b(?:geu|ltu)c <RSsrc>/)) {
      const l = pairs(c).filter((e) => span(25, 21, 0).every(([k]) => bit(e.pat.ins, insBit(k, false, g.big)) === 0)); for (const e of l) e.leaf.remove(e.k); if (l.length) note('blezalc, bgtzalc: no longer read as bgeuc and bltuc');
    }
    for (const c of find(/^nal\b/)) {
      // the return address is written before the delay slot runs, and Release 6 has it too
      const l = g.ops(c), i = l.findIndex((o) => o.code === 'DELAY_SLOT'), p = where.get(c)!; if (i < 0 || !l[i + 1]?.out) continue; l.splice(i, 2, l[i + 1], l[i]); g.setOps(c, l); g.setPieces(c, ['nal']);
      if (standard(c)) place(c, { ctx: setBit(p.ctx, REL6, 1), ins: p.ins }); note('nal: in Release 6 too');
    }
    for (const c of find(/^jialc </)) { const l = g.ops(c), o = l[l.length - 1]; if (o.code !== 'BRANCHIND') continue; o.code = 'CALLIND'; g.setOps(c, l); note('jialc of micro-MIPS: a call'); }
  });
  fix('mips:r6 float', () => {
    // max and mina had each other's encoding
    const l = find(/^(?:max|mina)\.[SD] <fd>/).map((c) => ({ c, at: pairs(c), to: mn(c).startsWith('max') ? 0x1e : 0x1d })).filter((x) => x.at.length && span(5, 0, x.to).some(([k, v]) => bit(x.at[0].pat.ins, insBit(k, false, g.big)) !== v));
    for (const x of l) for (const e of x.at) e.leaf.remove(e.k); for (const x of l) for (const e of x.at) { const p = bitsOf(e.pat, span(5, 0, x.to)); place(x.c, p); where.set(x.c, p); note('max, mina: each its own encoding'); }
    for (const c of find(/^(?:(?:min|max)a?|maddf|msubf|sel(?:eqz|nez))\.[SD] <fd>/)) {
      const p = where.get(c)!; if (!span(20, 16, 0).every(([k]) => bit(p.ins, insBit(k, false, g.big)) === 0)) continue;
      const free = bitsOf(p, span(20, 16, -1)); for (const e of pairs(c)) e.leaf.remove(e.k); place(c, free); where.set(c, free); note('min, max, maddf, seleqz…: any second source');
    }
    for (const c of find(/^(?:min|max)a?\.[SD] </)) {
      const l = g.ops(c); if (l.some((o) => o.code === 'CALLOTHER')) continue; const v = shown(c), S = mn(c).endsWith('.S'), mic = micro(c), [d, s, t] = mic ? [v[2], v[1], v[0]] : v, last = l[l.length - 1], name = `f_${mn(c).slice(0, -2)}`;
      const src = (k: number) => (S ? single(k) : g.operand(wide(c, k)));
      set(c, last.code === 'INT_ZEXT' ? [other(name, T(0, 4), src(s), src(t)), P('INT_ZEXT', last.out, T(0, 4))] : [other(name, src(d), src(s), src(t))]); note('min, max, mina, maxa: named operations (a number wins over a NaN)');
    }
  });

  // ------------------------------------------------------------------ coprocessor 0
  fix('mips:cop0', () => {
    // a register keeps what is written to it, and the write is seen (the published p-code had one or the other)
    for (const c of find(/^d?mtc0 <RTsrc>/)) {
      const d = g.operand(at(c, 'RD0')), s = g.operand(at(c, 'RTsrc')); set(c, [other('setCopReg', null, K(0, 1), d, s), P('COPY', d, s)]); note('mtc0, dmtc0: named, and the register written');
    }
    for (const c of find(/^synci <OFF_BASE>/)) { set(c, [other('synci', null, g.operand(at(c, 'OFF_BASE')))]); note('synci: named'); }
  });

  // ------------------------------------------------------------------ micro-MIPS, and the control registers of the floating-point unit
  const h: MicroKit = { g, k: tools, xl, fl, note, mn, micro, standard, at, parts, bitsOf, span, set, where }; standardFixes(h); controlMoves(h); threadMoves(h); microFixes(h); registerJumps(h); sixteenFixes(h, sixteen);

  // ------------------------------------------------------------------ the additional sets
  fix('mips:sets', () => mipsSets({ g, k: tools, xl, fl, note, micro, standard }, sets));
  return done;
}
