// MIPS16e and MIPS16e2: errors of the published grammars (Ghidra 12.2) and the instructions they lack, on either reader (the
// decoder, and the grammar of the decompiler engine). Compared with the public encodings of an assembler (facts only).
//  - on 64 bits: the shifts of words shifted the whole register; addiu ry, rx, n extended the register it reads instead of the
//    one it writes; beqz and bnez tested the low word; lui, ins, ext and mfc0 left the upper half without the sign; sc stored
//    eight bytes; the addresses relative to the instruction were cut to 32 bits;
//  - the 64-bit instructions (daddiu, daddu, ddiv, dsll, ld, lwu, sd, sew, zew…) were absent;
//  - MIPS16e2: the nine-bit distances of ll, sc, lwl, pref… were read without their sign; the loads and stores relative to gp
//    were absent; mtc0 left its register as it was; ehb did nothing visible;
//  - asmacro had no visible effect; entry and exit (instructions of the first MIPS16 that the system emulates) were absent.
import { insBit, setBit, type Op, type Pat } from './fixarm.ts';
import type { MicroKit } from './fixmicro.ts';

/** Context bits: a jump of 32 bits; an instruction that follows EXTEND, whose eleven bits are 3 (the most significant) to 13; an instruction in a delay slot (two bits: how many halfwords after the jump). */
const JAL = 2, EXTENDED = 14, DELAY = 26;
/** The immediates that EXTEND lengthens: fields of the context, then of the instruction. */
const LONG: [number, number][] = [[9, 5], [3, 6], [0, 5]], LONG15: [number, number][] = [[10, 4], [3, 7], [0, 4]], COUNT6: [number, number][] = [[8, 1], [3, 5]];

export function sixteenFixes(h: MicroKit, sixteen: (c: number) => boolean): void {
  const { g, xl, k: { find, pairs, place, fix, P, K, T, R } } = h, all = (re: RegExp) => find(re).filter(sixteen), base = all(/^and <m16_rx>, <m16_ry>$/)[0]; if (base === undefined) return;
  const at = h.at, op = (c: number, n: string) => g.operand(at(c, n)), word = (k: number) => (xl === 8 ? g.operandPiece(k, 0, 4, 8) : g.operand(k)), low = (c: number, n: string) => word(at(c, n));
  const call = (name: string, out: unknown, ...ins: unknown[]): Op => P('CALLOTHER', out, g.userop(name), ...ins), ones = (n: number) => (1n << BigInt(8 * n)) - 1n;
  /** A word put in a register: extended by its sign. */
  const put = (out: unknown, v: unknown): Op => P(xl === 8 ? 'INT_SEXT' : 'COPY', out, v);
  const ram = g.ops(all(/^lw <m16_ry>, /)[0]).find((o) => o.code === 'LOAD')!.ins[0];

  fix('mips:16 words', () => {
    if (xl !== 8) return;
    for (const c of all(/^s(?:ll|rl|ra)v? </)) {
      const o = g.ops(c).find((x) => /^INT_(?:LEFT|S?RIGHT)$/.test(x.code))!, v = h.mn(c).endsWith('v'), out = op(c, v ? 'm16_ry' : 'm16_rx');
      h.set(c, [...(v ? [P('INT_AND', T(0, 4), low(c, 'm16_rx'), K(31, 4))] : []), P(o.code, T(1, 4), low(c, 'm16_ry'), v ? T(0, 4) : o.ins[1]), put(out, T(1, 4))]); h.note('MIPS16e: the shifts of words on 64 bits');
    }
    for (const c of all(/^addiu <RY32>, <RX32>, /)) {
      const k = at(c, 'RX'), l = g.ops(c), o = l[l.length - 1]; if (!g.isOperand(o.out, k)) continue; if (!g.setOperand(c, k, 'm16_ry')) throw new Error('m16_ry');
      o.ins[0] = op(c, 'RY32'); g.setOps(c, l); h.note('MIPS16e: addiu extends the register it writes');
    }
    for (const c of all(/^b(?:eq|ne)z <RX32>, /)) {
      const k = at(c, 'RX32'), l = g.ops(c), o = l.find((x) => /^INT_(?:NOT)?EQUAL$/.test(x.code))!; if (!g.setOperand(c, k, 'm16_rx')) throw new Error('m16_rx'); o.ins = [g.operand(k), K(0, 8)]; g.setOps(c, l); h.note('MIPS16e: beqz, bnez test the 64 bits');
    }
    for (const c of all(/^lui <m16_rx>/)) { h.set(c, [P('INT_ZEXT', T(0, 4), op(c, 'EXT_LIU8')), P('INT_LEFT', T(1, 4), T(0, 4), K(16, 4)), put(op(c, 'm16_rx'), T(1, 4))]); h.note('MIPS16e2: lui extends its word'); }
    for (const c of all(/^(?:ext|ins) <m16_ry>/)) {
      const l = g.ops(c), o = l[l.length - 1], out = op(c, 'm16_ry'); if (!g.isOperand(o.out, at(c, 'm16_ry'))) throw new Error(g.text(c));
      o.out = T(0, 8); g.setOps(c, [...l, P('SUBPIECE', T(1, 4), T(0, 8), K(0, 4)), P('INT_SEXT', out, T(1, 4))]); h.note('MIPS16e2: ext, ins extend their word');
    }
    for (const c of all(/^sc <m16_rx>/)) { const l = g.ops(c), o = l.find((x) => x.code === 'STORE')!; if (!g.isOperand(o.ins[2], at(c, 'm16_rx'))) throw new Error('sc'); o.ins[2] = low(c, 'm16_rx'); g.setOps(c, l); h.note('MIPS16e2: sc stores four bytes'); }
    for (const c of all(/^mfc0 <m16_ry>/)) { h.set(c, [P('INT_SEXT', op(c, 'm16_ry'), g.operandPiece(at(c, 'm16_RD0'), 0, 4, 8))]); h.note('MIPS16e2: mfc0 extends its word'); }
    const pc = g.sub('OFF_M16PC'); if (!pc) throw new Error('OFF_M16PC');
    for (let c = 0; c < pc.count(); c++) { const l = pc.ops(c); let n = 0; for (const o of l) if (o.code === 'INT_AND' && pc.value(o.ins[1]) === 0xfffffffc) { o.ins[1] = K(ones(8) ^ 3n, 8); n++; } if (n) { pc.setOps(c, l); h.note('MIPS16e: addresses of 64 bits relative to the instruction'); } }
  });

  /** An instruction to add. ext: after EXTEND (true), or alone; its operands by name; x, y, z: the registers of its three fields. */
  interface Form { name: string; val: number; fixed: number; ext: boolean; text: (string | number)[]; zeros?: number; fields?: { name: string; parts: [number, number][]; signed?: boolean; shift?: number; ctx?: number }[]; z?: boolean; ops: (o: { x: unknown; y: unknown; z: unknown; f: (i: number, size: number) => unknown; low: (k: number) => unknown }) => Op[] }
  /** Operand numbers: rx, ry, then the fields of the form (rz last). */
  const X = 0, Y = 1, F = 2;
  const from = pairs(base)[0].pat, make = (f: Form): number => {
    const c = g.clone(base, f.name), n = f.fields?.length ?? 0; f.fields?.forEach((a, i) => g.field(c, F + i, a.name, a.parts, { len: 2, ...(a.signed ? { signed: true } : {}), ...(a.shift ? { shift: a.shift } : {}), ...(a.ctx ? { ctx: a.ctx } : {}) }));
    if (f.z) { g.field(c, F + n, 'm16_rz', [[2, 3]], { len: 2 }); if (!g.setOperand(c, F + n, 'm16_rz')) throw new Error('m16_rz'); }
    g.setPieces(c, f.text.length ? [f.name, ' ', ...f.text] : [f.name]); h.set(c, f.ops({ x: g.operand(X), y: g.operand(Y), z: g.operand(F + n), f: (i, size) => g.operand(F + i, size), low: word }));
    // its bits, and those of EXTEND that must be zero (zeros: from bit 13, the least significant)
    let ctx = setBit(setBit(from.ctx, JAL, 0), EXTENDED, f.ext ? 1 : 0); for (let k = 0; k < 11; k++) if (f.ext && ((f.zeros ?? 0) >> k) & 1) ctx = setBit(ctx, 13 - k, 0);
    const p: Pat = short({ ctx, ins: { m: [], v: [] } }, f.val, f.fixed); h.where.set(c, p); place(c, p); return c;
  };
  /** The sixteen bits of an instruction, those of fixed. */
  const short = (p: Pat, val: number, fixed: number): Pat => ({ ctx: p.ctx, ins: Array.from({ length: 16 }, (_, k) => k).filter((k) => (fixed >> k) & 1).reduce((b, k) => setBit(b, insBit(k + (g.big ? 16 : 0), false, g.big), ((val >> k) & 1) as 0 | 1), p.ins) });
  const longs = { name: 'imm', parts: LONG, signed: true, ctx: 2 };

  fix('mips:16 e2', () => {
    const t = g.sub('E2_REGOFF'); if (!t) return;
    t.field(0, t.operandNames(0).indexOf('imm'), 'imm', [[5, 4], [0, 5]], { signed: true, ctx: 1, len: 2 }); h.note('MIPS16e2: distances of nine bits with their sign');
    for (const c of all(/^mtc0 <m16_ry>/)) { const d = op(c, 'm16_RD0'), s = op(c, 'm16_ry'); h.set(c, [call('setCopReg', null, K(0, 1), d, s), P('COPY', d, s)]); h.note('MIPS16e2: mtc0 writes its register'); }
    for (const c of all(/^ehb/)) { if (g.ops(c).length) continue; h.set(c, [call('hazzard', null)]); h.note('MIPS16e2: ehb is visible'); }
    // relative to gp: n(gp), after EXTEND only
    for (const [name, val, size, signed] of [['lw', 0x9020, 4, true], ['lh', 0x9040, 2, true], ['lhu', 0x9080, 2, false], ['lb', 0x9060, 1, true], ['lbu', 0x90a0, 1, false]] as const)
      make({ name, val, fixed: 0xf8e0, ext: true, text: [X, ', ', F, '(gp)'], fields: [longs], ops: (o) => [P('INT_ADD', T(0, xl), R('gp'), o.f(0, xl)), ...(size === xl ? [P('LOAD', o.x, ram, T(0, xl))] : [P('LOAD', T(1, size), ram, T(0, xl)), P(signed ? 'INT_SEXT' : 'INT_ZEXT', o.x, T(1, size))])] });
    for (const [name, val, size] of [['sw', 0xd020, 4], ['sh', 0xd040, 2], ['sb', 0xd060, 1]] as const)
      make({ name, val, fixed: 0xf8e0, ext: true, text: [X, ', ', F, '(gp)'], fields: [longs], ops: (o) => [P('INT_ADD', T(0, xl), R('gp'), o.f(0, xl)), P('STORE', null, ram, T(0, xl), size === xl ? o.x : g.operandPiece(X, 0, size, xl))] });
    h.note('MIPS16e2: loads and stores relative to gp');
  });

  fix('mips:16 long', () => {
    if (xl !== 8) return;
    const sp = R('sp'), pcOps = g.sub('OFF_M16PC')!, start = pcOps.ops(1).find((o) => o.code === 'INT_ADD')!.ins[0], delay = { name: 'ext_delay', parts: [[DELAY, 2]] as [number, number][], ctx: 1 };
    /** The address that immediates are relative to: of the instruction, or of the jump it follows. */
    const here = (d: unknown, align: bigint, i: number): Op[] => [P('INT_LEFT', T(i, 8), d, K(1, 4)), P('INT_SUB', T(i + 1, 8), start, T(i, 8)), P('INT_AND', T(i + 2, 8), T(i + 1, 8), K(ones(8) ^ (align - 1n), 8))];
    // three registers, two registers
    for (const [name, val, code] of [['daddu', 0xe000, 'INT_ADD'], ['dsubu', 0xe002, 'INT_SUB']] as const) make({ name, val, fixed: 0xf803, ext: false, z: true, text: [F, ', ', X, ', ', Y], ops: (o) => [P(code, o.z, o.x, o.y)] });
    for (const [name, val, code] of [['dsllv', 0xe814, 'INT_LEFT'], ['dsrlv', 0xe816, 'INT_RIGHT'], ['dsrav', 0xe817, 'INT_SRIGHT']] as const) make({ name, val, fixed: 0xf81f, ext: false, text: [Y, ', ', X], ops: (o) => [P('INT_AND', T(0, 8), o.x, K(63, 8)), P(code, o.y, o.y, T(0, 8))] });
    for (const [name, val, ex] of [['dmult', 0xe81c, 'INT_SEXT'], ['dmultu', 0xe81d, 'INT_ZEXT']] as const) make({ name, val, fixed: 0xf81f, ext: false, text: [X, ', ', Y], ops: (o) => [P(ex, T(0, 16), o.x), P(ex, T(1, 16), o.y), P('INT_MULT', T(2, 16), T(0, 16), T(1, 16)), P('SUBPIECE', R('lo'), T(2, 16), K(0, 4)), P('SUBPIECE', R('hi'), T(2, 16), K(8, 4))] });
    for (const [name, val, q, r] of [['ddiv', 0xe81e, 'INT_SDIV', 'INT_SREM'], ['ddivu', 0xe81f, 'INT_DIV', 'INT_REM']] as const) make({ name, val, fixed: 0xf81f, ext: false, text: [X, ', ', Y], ops: (o) => [P('INT_EQUAL', T(0, 1), o.y, K(0, 8)), P('CBRANCH', null, g.label(0), T(0, 1)), P(q, R('lo'), o.x, o.y), P(r, R('hi'), o.x, o.y), P('LABEL', null, K(0, 4))] });
    for (const [name, val, ex] of [['sew', 0xe8d1, 'INT_SEXT'], ['zew', 0xe851, 'INT_ZEXT']] as const) make({ name, val, fixed: 0xf8ff, ext: false, text: [X], ops: (o) => [P(ex, o.x, o.low(X))] });
    // shifts by a constant: three bits, zero for eight; six bits after EXTEND
    for (const [name, val, lo, code] of [['dsll', 0x3001, 2, 'INT_LEFT'], ['dsrl', 0xe808, 8, 'INT_RIGHT'], ['dsra', 0xe813, 8, 'INT_SRIGHT']] as const) {
      const two = lo === 2, fixed = two ? 0xf803 : 0xf81f, text = two ? [X, ', ', Y, ', '] : [Y, ', '], ops = (n: unknown) => (o: { x: unknown; y: unknown }) => [P(code, two ? o.x : o.y, o.y, n)];
      make({ name, val, fixed, ext: false, text: [...text, F], fields: [{ name: 'sa', parts: [[lo, 3]] }], ops: ops(g.operand(F, 4)) }); make({ name, val, fixed: fixed | (7 << lo), ext: false, text: [...text, '0x8'], ops: ops(K(8, 4)) });
      make({ name, val, fixed: fixed | (7 << lo), ext: true, zeros: 0x1f, text: [...text, F], fields: [{ name: 'sa', parts: COUNT6, ctx: 2 }], ops: ops(g.operand(F, 4)) });
    }
    // additions of a constant
    for (const ext of [false, true]) {
      const n = (name: string, bits: number, shift: number, signed = false) => (ext ? { ...longs, name } : { name, parts: [[0, bits]] as [number, number][], signed, shift });
      make({ name: 'daddiu', val: 0x4010, fixed: 0xf810, ext, text: [Y, ', ', X, ', ', F], fields: [ext ? { name: 'imm', parts: LONG15, signed: true, ctx: 2 } : { name: 'imm', parts: [[0, 4]], signed: true }], ops: (o) => [P('INT_ADD', o.y, o.x, o.f(0, 8))] });
      make({ name: 'daddiu', val: 0xfd00, fixed: 0xff00, ext, text: [Y, ', ', F], fields: [n('imm', 5, 0, true)], ops: (o) => [P('INT_ADD', o.y, o.y, o.f(0, 8))] });
      make({ name: 'daddiu', val: 0xfb00, fixed: ext ? 0xffe0 : 0xff00, ext, text: ['sp', ', ', F], fields: [n('imm', 8, 3, true)], ops: (o) => [P('INT_ADD', sp, sp, o.f(0, 8))] });
      make({ name: 'daddiu', val: 0xff00, fixed: 0xff00, ext, text: [Y, ', ', 'sp', ', ', F], fields: [n('imm', 5, 2)], ops: (o) => [P('INT_ADD', o.y, sp, o.f(0, 8))] });
      make({ name: 'daddiu', val: 0xfe00, fixed: 0xff00, ext, text: [Y, ', ', 'pc', ', ', F], fields: [n('imm', 5, 2), delay], ops: (o) => [...here(o.f(1, 8), 4n, 0), P('INT_ADD', o.y, T(2, 8), o.f(0, 8))] });
      // loads and stores
      const ea = (o: { f: (i: number, s: number) => unknown }, b: unknown, i = 0): Op => P('INT_ADD', T(i, 8), b, o.f(0, 8));
      make({ name: 'ld', val: 0x3800, fixed: 0xf800, ext, text: [Y, ', ', F, '(', X, ')'], fields: [n('imm', 5, 3)], ops: (o) => [ea(o, o.x), P('LOAD', o.y, ram, T(0, 8))] });
      make({ name: 'ld', val: 0xf800, fixed: 0xff00, ext, text: [Y, ', ', F, '(sp)'], fields: [n('imm', 5, 3)], ops: (o) => [ea(o, sp), P('LOAD', o.y, ram, T(0, 8))] });
      make({ name: 'ld', val: 0xfc00, fixed: 0xff00, ext, text: [Y, ', ', F, '(pc)'], fields: [n('imm', 5, 3), delay], ops: (o) => [...here(o.f(1, 8), 8n, 1), ea(o, T(3, 8)), P('LOAD', o.y, ram, T(0, 8))] });
      make({ name: 'lwu', val: 0xb800, fixed: 0xf800, ext, text: [Y, ', ', F, '(', X, ')'], fields: [n('imm', 5, 2)], ops: (o) => [ea(o, o.x), P('LOAD', T(1, 4), ram, T(0, 8)), P('INT_ZEXT', o.y, T(1, 4))] });
      make({ name: 'sd', val: 0x7800, fixed: 0xf800, ext, text: [Y, ', ', F, '(', X, ')'], fields: [n('imm', 5, 3)], ops: (o) => [ea(o, o.x), P('STORE', null, ram, T(0, 8), o.y)] });
      make({ name: 'sd', val: 0xf900, fixed: 0xff00, ext, text: [Y, ', ', F, '(sp)'], fields: [n('imm', 5, 3)], ops: (o) => [ea(o, sp), P('STORE', null, ram, T(0, 8), o.y)] });
      make({ name: 'sd', val: 0xfa00, fixed: ext ? 0xffe0 : 0xff00, ext, text: ['ra', ', ', F, '(sp)'], fields: [n('imm', 8, 3)], ops: (o) => [ea(o, sp), P('STORE', null, ram, T(0, 8), R('ra'))] });
    }
    h.note('MIPS16: the 64-bit instructions');
  });

  fix('mips:16 macros', () => {
    // asmacro: what the processor was built with, by its number and five fields (three of EXTEND, two of the instruction)
    for (const c of all(/^asmacro </)) {
      const n = g.operandNames(c).length, parts: [string, [number, number], number][] = [['p0', [0, 5], 0], ['p1', [5, 3], 0], ['p2', [8, 3], 0], ['p3', [9, 5], 1], ['p4', [6, 3], 1]]; parts.forEach(([name, p, ctx], i) => g.field(c, n + i, name, [p], { len: 2, ...(ctx ? { ctx } : {}) }));
      g.setPieces(c, ['asmacro', ' ', at(c, 'ext_value_select'), ...parts.flatMap((_, i): (string | number)[] => [', ', n + i])]); h.set(c, [call('asmacro', null, g.operand(at(c, 'ext_value_select'), 1), ...parts.map((_, i) => g.operand(n + i, 1)))]); h.note('asmacro: named, with its fields');
    }
    // exit is entry with a number of arguments from 5 to 7 (where the result goes)
    for (const [name, val, fixed] of [['entry', 0xe809, 0xf81f], ['exit', 0xed09, 0xff1f], ['exit', 0xee09, 0xff1f], ['exit', 0xef09, 0xff1f]] as const) make({ name, val, fixed, ext: false, text: [F], fields: [{ name: 'list', parts: [[5, 6]] }], ops: (o) => [call(name, null, o.f(0, 1))] });
    h.note('entry, exit: named');
  });
}
