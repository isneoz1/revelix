// PA-RISC (32 bits): errors of the published grammar (Ghidra 12.2), corrected where they are read, in both readers (the
// decoder, and the grammar of the decompiler engine), and the instructions of version 2.0 that 32-bit code uses.
//
//  - an instruction skipped by the one before: a jump inside its p-code to its own end, which the decompiler engine cannot
//    find when the instruction is a jump (“Bad relative branch”): the jump goes to the next instruction;
//  - the conditions of the additions: = compared the operands, < and <= were wrong at the limits, ZNV forgot the carry; the
//    signed overflow of the subtractions of an immediate; the carries of UADDCM; those of SH1ADD…, ADD,C and SUB,B were
//    those of the plain addition; all tested after the result was written, over an operand of the instruction (addi,<> -1,r3,r3);
//  - ADD,C, SUB,B: the carry they give; DS: that of a subtraction of 0;
//  - ADDI,TSV, SUBI,TSV: one bit too many in the immediate; MOVIB: its immediate read from the displacement;
//  - a register stored through an address that changes it (stw,ma r5,4(r5)): the value it had;
//  - LDCW: the index counted in words; STBY: the bytes in the wrong order, at address 0 to 3, and the stored register moved
//    in place of the address;
//  - FLDW, FLDD, FSTW, FSTD: the address after the change of the base, the base changed twice, the scale of the index;
//  - conversions: the formats ignored (a double written as a single), FCNVFXT through single precision;
//  - fr0 is 0 for every operation; its two halves were exchanged; the comparisons with a NaN; FTEST and its forms;
//  - BV through a register other than rp and r31: a jump (tables of a switch, tail calls), BE through rp: a return,
//    BLR without a link: a jump, B,L to the instruction after next: the address of the code, not a call;
//  - MFIA, SSM, RSM: the values they give;
//  - B,N, BV,N, BE,N: the instruction after a jump that skips it is not marked as skipped (it may be a target itself);
//  - shifts, extracted and deposited fields: the same results, written so that the decompiler reads x << n and x >> n in them.
//
// Added: FNEG, FNEGABS, the unsigned conversions, FMPYFADD, FMPYNFADD, FCMP and FTEST with a target, the loads and stores
// with a long displacement, B,L with a long displacement, BVE,L.
import { kit, type Grammar, type Op, type Pat } from './fixarm.ts';

type Bit = [number, number];
const bytes = (v: number): number[] => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
/** Bits hi…lo of an instruction (0: the least significant) holding v. */
const span = (hi: number, lo: number, v: number): Bit[] => Array.from({ length: hi - lo + 1 }, (_, i): Bit => [lo + i, (v >>> i) & 1]);

export function hppaFixes(g: Grammar): string[] {
  const done: string[] = [], { find, pairs, place, restrict, withBits, bitIs, fix, P, K, R, builds, H, idx } = kit(g, done);
  const note = (s: string) => { const t = `pa-risc: ${s}`; if (!done.includes(t)) done.push(t); };
  const before = () => true;
  const must = (ok: boolean, what: string) => { if (!ok) throw new Error(what); };
  const one = (re: RegExp): number => { const l = find(re); if (l.length !== 1) throw new Error(`${re.source}: ${l.length} constructors`); return l[0]; };
  /** The pattern of an instruction read as such (the wrappers of the grammar use the same encodings). */
  const context = pairs(find(/^NOP$/)[0])[0].pat.ctx;
  const word = (mask: number, value: number): Pat => ({ ctx: context, ins: { m: bytes(mask), v: bytes((value & mask) >>> 0) } });
  /** Operations that keep their results in temporaries, in order. */
  const calc = (from = 0) => { const l: Op[] = []; let n = from; return { l, op: (code: string, size: number, ...ins: unknown[]) => { const t = g.temp(n++, size); l.push(P(code, t, ...ins)); return t; } }; };
  type Calc = ReturnType<typeof calc>;
  /** One more operand of constructor c, read through a table; its number. */
  const more = (t: Grammar, c: number, table: string): number => { const k = t.operandNames(c).length; t.field(c, k, table, [[13, 3]]); must(t.setOperand(c, k, table), table); return k; };
  const memory = () => g.ops(one(/^STB <R1>/)).find((o) => o.code === 'STORE')!.ins[0];
  const start = () => g.ops(find(/^B,L</)[0]).find((o) => o.code === 'INT_ADD')!.ins[0];

  fix('hppa:skip', () => {
    for (const c of find(/^<instruction>$/)) {
      const l = g.ops(c), j = l.filter((o) => o.code === 'CBRANCH'); if (l[l.length - 1]?.code !== 'LABEL' || j.length !== 1 || l.filter((o) => o.code === 'LABEL').length !== 1) continue;
      j[0].ins = [g.next(), j[0].ins[1]]; l.pop(); g.setOps(c, l); note('an instruction skipped: the jump goes to the next one');
    }
  });

  // ------------------------------------------------------------------ conditions
  /** The conditions of a table, by their number (bits 15 to 13): f gives the operations before the last one, and it. */
  const tests = (name: string, f: (n: number, x: Calc, v: (operand: string) => unknown, t: Grammar, c: number) => [string, ...unknown[]] | null) => {
    const t = g.sub(name); if (!t) throw new Error(name); const kt = kit(t, done);
    for (let c = 0; c < t.count(); c++) {
      const p = kt.pairs(c)[0]?.pat; if (!p) continue; const n = [15, 14, 13].reduce((a, k) => a * 2 + kt.bitIs(p, k), 0), l = t.ops(c), x = calc();
      const r = f(n, x, (o) => { const k = t.operandNames(c).indexOf(o); return t.operand(k < 0 ? more(t, c, o) : k, 4); }, t, c); if (!r) continue;
      const out = l[l.length - 1]?.out ?? g.temp(40, 1); t.setOps(c, [...l.filter((o) => o.code === 'BUILD'), ...x.l, P(r[0], out, ...r.slice(1))]);
      if (!l.length) t.exportAs(c, out);
    }
  };
  const zero = () => K(0, 4);
  fix('hppa:conditions', () => {
    tests('RegAddCond', (n, x, v) => {
      if (![1, 2, 3, 5].includes(n)) return null; const a = v('R1'), b = v('R2'), s = x.op('INT_ADD', 4, a, b);
      if (n === 1) return ['INT_EQUAL', s, zero()];
      if (n === 5) return ['BOOL_OR', x.op('INT_EQUAL', 1, s, zero()), x.op('BOOL_NEGATE', 1, x.op('INT_CARRY', 1, a, b))];
      const neg = x.op('INT_SLESS', 1, s, zero()), over = x.op('INT_SCARRY', 1, a, b);
      return n === 2 ? ['INT_NOTEQUAL', neg, over] : ['BOOL_OR', x.op('INT_EQUAL', 1, s, zero()), x.op('INT_NOTEQUAL', 1, neg, over)];
    });
    // (with an immediate i, r + i < 0 is r < −i for every r: −i exists)
    const added = (n: number, x: Calc, i: unknown, r: unknown): [string, ...unknown[]] | null => {
      if (n >= 1 && n <= 3) return [['', 'INT_EQUAL', 'INT_SLESS', 'INT_SLESSEQUAL'][n], r, x.op('INT_2COMP', 4, i)];
      if (n === 4) return ['BOOL_NEGATE', x.op('INT_CARRY', 1, i, r)];
      if (n === 5) return ['BOOL_OR', x.op('INT_EQUAL', 1, x.op('INT_ADD', 4, i, r), zero()), x.op('BOOL_NEGATE', 1, x.op('INT_CARRY', 1, i, r))];
      if (n === 6) return ['INT_SCARRY', i, r];
      return n === 7 ? ['INT_NOTEQUAL', x.op('INT_AND', 4, x.op('INT_ADD', 4, i, r), K(1, 4)), zero()] : null;
    };
    const small = (x: Calc, t: Grammar, c: number) => x.op('INT_SEXT', 4, t.operand(t.operandNames(c).indexOf('highlse5'), 1));
    tests('RegAddCondI', (n, x, v, t, c) => (n ? added(n, x, small(x, t, c), v('R2')) : null));
    tests('RegAddCondI11', (n, x, v) => (n ? added(n, x, v('lse11'), v('R2')) : null));
    tests('RegCSCondI', (n, x, v, t, c) => (n === 6 ? ['INT_SBORROW', small(x, t, c), v('R2')] : null));
    tests('RegCSCondI11', (n, _x, v) => (n === 6 ? ['INT_SBORROW', v('lse11'), v('R2')] : null));
    note('the conditions of additions and of immediates');
    const imm = g.sub('lse11'), k = imm?.operandNames(0).indexOf('im11less0') ?? -1; if (!imm || k < 0) throw new Error('lse11');
    imm.field(0, k, 'im11less0', [[1, 10]]); note('ADDI,TSV, SUBI,TSV: the immediate has eleven bits');
    // (the sign of the displacement of a conditional branch, which says whether the next instruction is skipped)
    const by = g.sub('displacement2W'), kt = by?.operandNames(0).indexOf('target') ?? -1; if (!by || kt < 0) throw new Error('displacement2W'); by.field(0, kt, 'target', [[0, 1], [2, 1], [3, 10]], { signed: true, shift: 2 }); note('conditional branches: the longest distance back');
    for (const c of find(/^MOVIB</)) { const k5 = idx(c, 'im5'); must(g.setOperand(c, k5, 'highlse5'), 'MOVIB'); g.setOps(c, [P('BUILD', null, K(k5, 4)), ...g.ops(c)]); note('MOVIB: the immediate'); }
  });
  fix('hppa:order', () => {
    const TESTS = /^(?:(?:Add|CS)Cond(?:I11)?Nullify|CSCond|AddCondI11|CSCondI11)$/;
    for (let c = 0; c < g.count(); c++) {
      const names = g.operandNames(c), l = g.ops(c), first = l.findIndex((o) => o.code !== 'BUILD'); if (first < 0) continue;
      const late = l.filter((o, i) => i > first && o.code === 'BUILD' && TESTS.test(names[g.value(o.ins[0]) ?? -1] ?? '')); if (!late.length) continue;
      const rest = l.filter((o) => !late.includes(o)); rest.splice(first, 0, ...late); g.setOps(c, rest); note('conditions: tested before the result is written over an operand');
    }
  });

  fix('hppa:units', () => {
    // r1 + the complement of r2: conditions on the bytes and halves of the result, on the carries out of its digits, bytes and halves
    for (const c of find(/^UADDCM/)) {
      const a = H(c, 'R1'), b = H(c, 'R2'), trap = g.ops(c).find((o) => o.code === 'CALLOTHER'), names = g.operandNames(c), rest = builds(c).filter((o) => !/^UnitCond(?:Nullify)?$/.test(names[g.value(o.ins[0]) ?? -1] ?? '')), places = pairs(c).map((e) => e.pat);
      for (const n of [0, 2, 3, 4, 6, 7]) for (const f of [0, 1]) {
        const x = calc(), no = x.op('INT_NEGATE', 4, b), r = x.op('INT_ADD', 4, a, no), or = (l: unknown[]) => l.reduce((p, q) => x.op('BOOL_OR', 1, p, q)); let v: unknown;
        if (n === 0) v = K(0, 1); else if (n < 4) v = or((n === 2 ? [0xff, 0xff00, 0xff0000, 0xff000000] : [0xffff, 0xffff0000]).map((m) => x.op('INT_EQUAL', 1, x.op('INT_AND', 4, r, K(m, 4)), zero())));
        else { const p = x.op('INT_ZEXT', 8, a), q = x.op('INT_ZEXT', 8, no), s = x.op('INT_ADD', 8, p, q); v = x.op('INT_NOTEQUAL', 1, x.op('INT_AND', 8, x.op('INT_XOR', 8, x.op('INT_XOR', 8, p, q), s), K(n === 4 ? 0x111111110 : n === 6 ? 0x101010100 : 0x100010000, 8)), K(0, 8)); }
        const cf = n * 2 + f, met = n === 0 ? K(f, 1) : f ? x.op('BOOL_NEGATE', 1, v) : v, end = P('COPY', H(c, 'RT'), r);
        const l = !cf ? [end] : trap ? (cf === 1 ? [{ ...trap }] : [P('CBRANCH', null, g.label(0), x.op('BOOL_NEGATE', 1, met)), { ...trap }, P('LABEL', null, K(0, 4)), end]) : [P('COPY', R('nullifyNextCond'), met), end];
        const d = g.clone(c, ''); g.setOps(d, [...rest, ...x.l, ...l]); for (const p of places) place(d, withBits(p, span(15, 12, cf)), before);
      }
      note('UADDCM: the conditions of its own result and carries');
    }
  });

  // ------------------------------------------------------------------ additions with a shift, a carry or a borrow
  fix('hppa:sums', () => {
    for (const c of find(/^(?:SH[123]ADD[LO]?|ADD,CO?|SUB,BO?)</)) {
      const name = /^[^<]+/.exec(g.text(c))![0], sh = Number(/^SH(\d)/.exec(name)?.[1] ?? 0), sub = name.startsWith('SUB'), chained = !sh, silent = name.endsWith('L'), names = g.operandNames(c);
      const a = H(c, 'R1'), b = H(c, 'R2'), trap = g.ops(c).find((o) => o.code === 'CALLOTHER'), rest = builds(c).filter((o) => !/Nullify$/.test(names[g.value(o.ins[0]) ?? -1] ?? '')), places = pairs(c).map((e) => e.pat);
      if (name.endsWith('O') && !trap) throw new Error(`${name}: no trap`);
      for (let cf = 0; cf < 16; cf++) {
        const x = calc(), n = cf >> 1, s = sh ? x.op('INT_LEFT', 4, a, K(sh, 4)) : a;
        const q = x.op(sub ? 'INT_SUB' : 'INT_ADD', 4, s, b), in_ = chained ? x.op('INT_ZEXT', 4, sub ? x.op('BOOL_NEGATE', 1, R('pswCB')) : R('pswCB')) : null, r = in_ ? x.op(sub ? 'INT_SUB' : 'INT_ADD', 4, q, in_) : q;
        const once = (f: () => unknown) => { let v: unknown; return () => (v ??= f()); };
        const carry = once(() => {
          if (sub) return x.op('BOOL_NEGATE', 1, x.op('BOOL_OR', 1, x.op('INT_LESS', 1, s, b), x.op('INT_LESS', 1, q, in_)));
          const c1 = x.op('INT_CARRY', 1, s, b); return in_ ? x.op('BOOL_OR', 1, c1, x.op('INT_CARRY', 1, q, in_)) : c1;
        });
        const lost = (code: string) => x.op('INT_NOTEQUAL', 1, x.op(code, 4, s, K(sh, 4)), a);
        const over = once(() => (sh ? x.op('BOOL_OR', 1, x.op('INT_SCARRY', 1, s, b), lost('INT_SRIGHT')) : x.op('INT_SLESS', 1, x.op('INT_AND', 4, x.op('INT_XOR', 4, s, sub ? b : r), x.op('INT_XOR', 4, sub ? s : b, r)), zero())));
        const above = once(() => (sh ? x.op('BOOL_OR', 1, carry(), lost('INT_RIGHT')) : carry())), nil = once(() => x.op('INT_EQUAL', 1, r, zero()));
        const less = once(() => x.op('INT_NOTEQUAL', 1, x.op('INT_SLESS', 1, r, zero()), over()));
        const met = [() => K(0, 1), nil, less, () => x.op('BOOL_OR', 1, nil(), less()), () => x.op('BOOL_NEGATE', 1, above()), () => x.op('BOOL_OR', 1, nil(), x.op('BOOL_NEGATE', 1, above())), over, () => x.op('INT_NOTEQUAL', 1, x.op('INT_AND', 4, r, K(1, 4)), zero())];
        const skip = cf === 0 ? null : n === 0 ? K(1, 1) : cf & 1 ? x.op('BOOL_NEGATE', 1, met[n]()) : met[n](), out = silent ? null : carry();
        if (trap && name.endsWith('O')) x.l.push(...((v) => [P('CBRANCH', null, g.label(0), v), { ...trap }, P('LABEL', null, K(0, 4))])(x.op('BOOL_NEGATE', 1, over())));
        const d = cf ? g.clone(c, '') : c; g.setOps(d, [...rest, ...x.l, ...(skip ? [P('COPY', R('nullifyNextCond'), skip)] : []), ...(out ? [P('COPY', R('pswCB'), out)] : []), P('COPY', H(c, 'RT'), r)]);
        if (cf) for (const p of places) place(d, withBits(p, span(15, 12, cf)), before);
      }
      note('SH1ADD…, ADD,C, SUB,B: the carry, the overflow and the conditions of the whole operation');
    }
    const ds = one(/^DS</), l = g.ops(ds), k = l.findIndex((o) => o.code === 'INT_CARRY'), o = l[k]; if (!o) throw new Error('DS');
    const x = calc(), again = x.op('INT_CARRY', 1, ...o.ins), none = x.op('BOOL_AND', 1, x.op('INT_EQUAL', 1, o.ins[1], zero()), R('pswV')); l.splice(k, 1, ...x.l, P('BOOL_OR', o.out, again, none)); g.setOps(ds, l); note('DS: no borrow when 0 is taken away');
  });

  // ------------------------------------------------------------------ memory
  fix('hppa:memory', () => {
    const at = memory();
    { const c = one(/^LDCWX</); must(g.setOperand(c, 0, 'indexedWordAccessCmplt'), 'LDCWX'); note('LDCW: the index in words'); }
    // stbys,b: from the address to the end of the word; stbys,e: from the start of the word to the address. The word is read, then written.
    for (const c of find(/^STBYS</)) for (const m of [0, 1]) {
      const p = pairs(c).map((e) => e.pat).filter((q) => bitIs(q, 5) < 0), end = bitIs(p[0], 13) === 1; if (!p.length) throw new Error('STBYS');
      const d = g.clone(c, ''), rb = more(g, d, 'RB'), x = calc(), b = g.operand(rb, 4), by = x.op('INT_SEXT', 4, g.operand(idx(c, 'lse5'), 1)), moved = x.op('INT_ADD', 4, b, by), ea = m ? b : moved, v = H(c, 'RR');
      const low = x.op('INT_AND', 4, ea, K(3, 4)), from = x.op('INT_AND', 4, ea, K(0xfffffffc, 4)), right = x.op('INT_RIGHT', 4, K(0xffffffff, 4), x.op('INT_LEFT', 4, low, K(3, 4))), left = x.op('INT_NEGATE', 4, right), [new_, old] = end ? [left, right] : [right, left];
      if (end) x.l.push(P('CBRANCH', null, g.label(0), x.op('INT_EQUAL', 1, low, zero())));
      const w = x.op('LOAD', 4, at, from); x.l.push(P('STORE', null, at, from, x.op('INT_OR', 4, x.op('INT_AND', 4, w, old), x.op('INT_AND', 4, v, new_))));
      if (end) x.l.push(P('LABEL', null, K(0, 4)));
      if (m) x.l.push(P('INT_AND', b, moved, K(0xfffffffc, 4)));
      g.setOps(d, [...builds(c).filter((o) => g.value(o.ins[0]) !== 0), ...x.l]); for (const q of p) place(d, withBits(q, [[5, m]]), before); note('STBY: the bytes of the word on one side of the address');
    }
    for (const c of find(/^STWAS</)) { must(g.setOperand(c, 0, 'storeShortDispCmplt'), 'STWAS'); note('STWA: its displacement'); }
    // the register is read before the address changes it
    for (const c of find(/^ST[BHW]/)) {
      const l = g.ops(c), k = l.findIndex((o) => o.code === 'STORE'), names = g.operandNames(c), v = names.findIndex((n) => /^(?:R1|RR)$/.test(n)), moves = l.some((o) => o.code === 'BUILD' && /Cmplt$/.test(names[g.value(o.ins[0]) ?? -1] ?? '')); if (k < 0 || v < 0 || !moves || /^STBYS/.test(g.text(c))) continue;
      const size = g.size(l[k].ins[2]) || 4, old = g.temp(30, 4), first = l.filter((o) => o.code === 'BUILD' && g.value(o.ins[0]) === v), rest = l.filter((o) => !first.includes(o)), at0 = rest.findIndex((o) => o.code === 'STORE'), low = size === 4 ? null : g.temp(31, size);
      rest[at0] = { ...rest[at0], ins: [rest[at0].ins[0], rest[at0].ins[1], low ?? old] }; g.setOps(c, [...first, P('COPY', old, g.operand(v, 4)), ...(low ? [P('SUBPIECE', low, old, K(0, 4))] : []), ...rest]); note('stores that change their address: the register as it was');
    }
    for (const c of find(/^F(?:LD|ST)[WD]<(?:indexed|shortDisp)/)) {
      const k = idx(c, 'FPRT32', 'FPRT64'), size = g.operandNames(c)[k] === 'FPRT64' ? 8 : 4, b = builds(c), all = b.some((o) => g.value(o.ins[0]) === 0) ? b : [...b, P('BUILD', null, K(0, 4))];
      g.setOps(c, [...all, g.text(c).startsWith('FLD') ? P('LOAD', g.operand(k), at, g.operand(0)) : P('STORE', null, at, g.operand(0), g.operand(k, size))]); note('FLDW, FLDD, FSTW, FSTD: one address, one change of the base');
    }
  });
  const half = (s: string) => Array.from({ length: 32 }, (_, i) => (i === 0 ? `fr0${s}` : i < 4 ? `fpe${2 * i + (s === 'R' ? 1 : 0)}` : `fr${i}${s}`)), whole = Array.from({ length: 32 }, (_, i) => (i === 0 ? 'fr0' : i < 4 ? `fpe${2 * i}${2 * i + 1}` : `fr${i}`));
  fix('hppa:long loads', () => {
    const at = memory(), base = find(/^FLDW<shortDispCmplt>/)[0], names = g.operandNames(base), sp = names.indexOf('SPCBASE'), sr = names.indexOf('SRRB'), reg = names.indexOf('FPRT32'), first = builds(base).filter((o) => g.value(o.ins[0]) === sp); if (base === undefined || sp < 0 || sr < 0 || reg < 0) throw new Error('FLDW');
    g.registerList('fr_long_l', half('L'), 16, 5); g.registerList('fr_long_r', half('R'), 16, 5); g.registerList('fr_long', whole, 16, 5);
    /** mode: 0 the address of the instruction, 1 the base then changed, −1 the base changed first. */
    const make = (name: string, list: string, wide: boolean, mode: number, mask: number, value: number, table = false) => {
      const d = g.clone(base, ''), load = /LD/.test(name); g.field(d, 0, 'disp', wide ? [[0, 1], [4, 10]] : [[0, 1], [3, 11]], { signed: true, shift: wide ? 3 : 2 }); must(g.setOperand(d, reg, list), list); g.field(d, 1, 'b', [[21, 5]]); must(g.setOperand(d, 1, 'RB'), 'RB'); void table;
      g.setPieces(d, [name + (mode > 0 ? ',MA' : mode < 0 ? ',MB' : ''), ' ', ...(load ? [0, sr, ',', reg] : [reg, ',', 0, sr])]);
      const x = calc(), b = g.operand(1, 4), sum = x.op('INT_ADD', 4, g.operand(sp, 4), g.operand(0, 4)), ea = mode > 0 ? g.operand(sp, 4) : sum, size = wide ? 8 : 4;
      const access = load ? P('LOAD', g.operand(reg), at, ea) : P('STORE', null, at, ea, g.operand(reg, size)), change = mode ? [P('COPY', b, sum)] : [];
      g.setOps(d, [...first, ...x.l, ...(list.startsWith('fr_') || !load ? [access, ...change] : [...change, access])]); place(d, word(mask, value), before);
    };
    for (const [h, list] of ['fr_long_l', 'fr_long_r'].entries()) for (const [name, plain, moved] of [['FLDW', 0x5c, 0x58], ['FSTW', 0x7c, 0x78]] as const) {
      make(name, list, false, 0, 0xfc000006, (plain * 0x1000000 + h * 2) >>> 0);
      make(name, list, false, 1, 0xfc000006, (moved * 0x1000000 + h * 2) >>> 0); make(name, list, false, -1, 0xfc000006, (moved * 0x1000000 + 4 + h * 2) >>> 0);
    }
    for (const [name, op] of [['FLDD', 0x50], ['FSTD', 0x70]] as const) { make(name, 'fr_long', true, 0, 0xfc00000a, op * 0x1000000 + 2); make(name, 'fr_long', true, 1, 0xfc00000e, op * 0x1000000 + 10); make(name, 'fr_long', true, -1, 0xfc00000e, op * 0x1000000 + 14); }
    for (const [name, op, list] of [['LDW', 0x5c, 'R1dst'], ['STW', 0x7c, 'R1']] as const) for (const neg of [0, 1]) make(name, list, false, neg ? 1 : -1, 0xfc000007, op * 0x1000000 + 4 + neg);
    note('FLDW, FSTW, FLDD, FSTD, LDW,M, STW,M with a long displacement');
  });

  // ------------------------------------------------------------------ jumps, calls and returns
  fix('hppa:returns', () => {
    const RETURN = [2, 31], links = (p: Pat, hi = 25): Pat[] => RETURN.map((r) => withBits(p, span(hi, hi - 4, r))), nop: Bit[] = [...span(20, 16, 0), ...span(12, 2, 0), [0, 0]];
    for (const c of find(/^BV<nullifyForBranch> \(<RB>\)$/)) { restrict(c, (p) => links(p)); note('BV through a register other than rp and r31: a jump'); }
    // be,n 0(sr,rp): the return of a call to another space
    const delayed = find(/^BV<nullifyForBranch> \(<RB>\)$/).find((c) => !g.ops(c).some((o) => o.code === 'RETURN')); if (delayed === undefined) throw new Error('BV');
    for (const c of find(/^BE<nullifyForBranch>/)) {
      const l = g.ops(c), last = l[l.length - 1], jumps = last.code === 'BRANCHIND', d = g.clone(jumps ? c : delayed, ''), places = pairs(c).map((e) => e.pat);
      if (jumps) { last.code = 'RETURN'; g.setOps(d, l); } else {
        const k = more(g, d, 'externalTarget'), n = g.operandNames(d).indexOf('nullifyForBranch'); g.setPieces(d, ['BE', n, ' ', k]); g.setOps(d, [P('BUILD', null, K(k, 4)), P('COPY', R('branchExecuted'), K(1, 1))]);
      }
      for (const p of places) for (const q of links(p)) place(d, withBits(q, nop), before); note('BE through rp or r31: a return');
    }
    for (const c of find(/^BLR</)) {
      const l = g.ops(c), last = l[l.length - 1], out = g.operandNames(c).indexOf('R2dst'), d = g.clone(c, ''), o = l.filter((x) => !g.isOperand(x.out, out)); if (last.code === 'CALLIND') o[o.length - 1] = { ...last, code: 'BRANCHIND' };
      else { const j = g.contextOps(d).findIndex((x) => x.exp === '5'); if (j < 0) throw new Error('BLR'); g.setContextInts(d, j, [4]); }
      g.setOps(d, o); for (const e of pairs(c)) place(d, withBits(e.pat, span(25, 21, 0)), before); note('BLR without a link: a jump');
    }
    // b,l .+8,r1: the address of the code (for n, the instruction between is skipped)
    const calls = find(/^B,L</), far = calls.find((c) => g.ops(c).some((o) => o.code === 'CALL')), near = calls.find((c) => c !== far); if (far === undefined || near === undefined) throw new Error('B,L');
    const link = g.ops(far).filter((o) => o.code !== 'CALL');
    const here = g.clone(far, ''), skip = g.clone(far, ''), target = g.operandNames(far).indexOf('branchTarget3W'); g.setOps(here, link); g.setOps(skip, [...link, P('BRANCH', null, g.operand(target))]);
    for (const e of pairs(near)) place(here, withBits(e.pat, nop), before); for (const e of pairs(far)) place(skip, withBits(e.pat, nop), before); note('B,L .+8: the address of the code');
    // the long displacement of version 2.0, always with rp
    const t = g.sub('branchTarget3W'); if (!t) throw new Error('branchTarget3W'); const kt = kit(t, done), k = t.operandNames(0).indexOf('target'), wide = t.clone(0, ''); if (k < 0) throw new Error('target');
    t.field(wide, k, 'target', [[0, 1], [16, 10], [2, 1], [3, 10]], { signed: true, shift: 2, plus: 8, rel: true }); t.ownContext(wide); for (const e of kt.pairs(0)) kt.place(wide, kt.withBits(e.pat, span(15, 13, 5)), before);
    for (const c of [far, near]) {
      const d = g.clone(c, ''), n = g.operandNames(c).indexOf('R2dst'); g.setPieces(d, g.pieces(c).map((p) => (p === n ? 'rp' : p))); g.setOps(d, g.ops(c).map((o) => (g.isOperand(o.out, n) ? { ...o, out: R('rp') } : o)));
      for (const e of pairs(c)) place(d, withBits(e.pat, span(15, 13, 5)), before); note('B,L with a long displacement');
    }
    // bve,l (b),rp
    for (const c of find(/^BLR</).slice(0, 2)) {
      const names = g.operandNames(c), d = g.clone(c, ''), rr = names.indexOf('RR'), to = names.indexOf('IPRelativeIndexedTarget'), n = names.findIndex((x) => /^nullify/.test(x)), out = names.indexOf('R2dst'); must(g.setOperand(d, to, 'ReturnTarget') && g.setOperand(d, rr, 'RB'), 'BVE,L');
      g.setPieces(d, ['BVE,L', n, ' (', rr, '),rp']); g.setOps(d, g.ops(c).map((o) => (g.isOperand(o.out, out) ? { ...o, out: R('rp') } : o))); for (const e of pairs(c)) place(d, withBits(e.pat, [...span(20, 16, 0), ...span(15, 13, 7), ...span(12, 2, 0x400)]), before); note('BVE,L');
    }
  });

  // ------------------------------------------------------------------ floating point
  /** The tables of floating-point sources give 0 for fr0 (the status register is its first half). */
  fix('hppa:fr0', () => {
    g.moveRegister('fr0L', 0x1000); g.moveRegister('fr0R', 0x1004); note('fr0L is the first half');
    const to = g.sub('FPRT32'); if (!to) throw new Error('FPRT32'); const kd = kit(to, done);
    for (const [half0, name] of ['fr0L', 'fr0R'].entries()) { const l = Array.from({ length: to.count() }, (_, i) => i).filter((i) => kd.pairs(i).some((e) => [...span(4, 0, 0), [6, half0] as Bit].every(([k, v]) => kd.bitIs(e.pat, k) === v))); if (l.length !== 1) throw new Error(`FPRT32: ${l.length} for ${name}`); to.exportAs(l[0], R(name)); }
    for (const [name, size, lo, side] of [['FPR232', 4, 21, 7], ['FPR132', 4, 16, 12], ['FPR264', 8, 21, -1], ['FPR164', 8, 16, -1]] as const) {
      const t = g.sub(name); if (!t) throw new Error(name); const kt = kit(t, done), n = [...span(lo + 4, lo, 0), ...(side < 0 ? [] : [[side, 0] as Bit])], base = kt.pairs(t.count() - 1)[0].pat;
      if (t.count() === 1) { const d = t.clone(0, ''); t.exportAs(d, K(0, size)); kt.place(d, kt.withBits(base, n), before); }
      else { const c = Array.from({ length: t.count() }, (_, i) => i).filter((i) => kt.pairs(i).some((e) => n.every(([k, v]) => kt.bitIs(e.pat, k) === v))); if (c.length !== 1) throw new Error(`${name}: ${c.length} for fr0`); t.exportAs(c[0], K(0, size)); }
      note('fr0 is 0 for every operation');
    }
  });
  fix('hppa:float', () => {
    const old = find(/^(?:FCNV(?:XF|FXT?)?|FCPY|FABS|FSQRT|FRND|FADD|FSUB|FMPY|FDIV|XMPYU)</), base = find(/^FADD<fpfmt> <FPR264>/)[0]; if (base === undefined || g.operandNames(base).length < 6) throw new Error('FADD');
    for (const c of old) for (const e of pairs(c)) e.leaf.remove(e.k);
    /** An instruction: text, operands shown, operands used, operations on these, encoding. */
    const make = (name: string, shown: string[], used: string[], f: (v: unknown[], x: Calc) => void, mask: number, value: number) => {
      const d = g.clone(base, ''), all = [...shown, ...used]; all.forEach((t, k) => must(g.setOperand(d, k, t), t)); const x = calc();
      g.setPieces(d, [name, ' ', ...shown.flatMap((_, k): (string | number)[] => (k ? [',', k] : [k]))]); f(used.map((_, k) => g.operand(shown.length + k)), x); g.setOps(d, x.l); place(d, word(mask, value), before);
    };
    const F = ['SGL', 'DBL'], size = [4, 8];
    /** The four forms of an instruction: opcode 0C (left halves), opcode 0E (either half); sources by their format, destination by its own. */
    const forms = (name: string, n: 1 | 2, sf: number, df: number, mask: number, value: number, f: (v: unknown[], x: Calc) => void) => {
      const s = (k: number, left: boolean) => (sf ? `FPR${k}64` : left ? `FPR${k}64` : `FPR${k}32`), src = n === 1 ? [2] : [2, 1];
      make(name, [...src.map((k) => s(k, true)), 'FPRT64'], [...src.map((k) => (sf ? `FPR${k}64` : `FPR${k}32`)), df ? 'FPRT64' : 'fptsgl'], f, (0xfc000000 | mask | 0x1e0) >>> 0, (0x30000000 | value) >>> 0);
      make(name, [...src.map((k) => s(k, false)), df ? 'FPRT64' : 'FPRT32'], [...src.map((k) => (sf ? `FPR${k}64` : `FPR${k}32`)), df ? 'FPRT64' : 'FPRT32'], f, (0xfc000000 | (n === 2 && !sf ? mask & ~0x1000 : mask) | 0x120 | (sf ? 0x80 : 0) | (df ? 0x40 : 0)) >>> 0, (0x38000000 | value) >>> 0);
    };
    const unary: [number, string, (v: unknown[], x: Calc, n: number) => void][] = [
      [2, 'FCPY', ([a, t], x) => x.l.push(P('COPY', t, a))], [3, 'FABS', ([a, t], x) => x.l.push(P('FLOAT_ABS', t, a))], [4, 'FSQRT', ([a, t], x) => x.l.push(P('FLOAT_SQRT', t, a))], [5, 'FRND', ([a, t], x) => x.l.push(P('ROUND', t, a))],
      [6, 'FNEG', ([a, t], x) => x.l.push(P('FLOAT_NEG', t, a))], [7, 'FNEGABS', ([a, t], x, n) => x.l.push(P('FLOAT_NEG', t, x.op('FLOAT_ABS', n, a)))],
    ];
    for (const [sub, name, f] of unary) for (const d of [0, 1]) forms(`${name},${F[d]}`, 1, d, d, 0x1ffe00, sub << 13 | d << 11, (v, x) => f(v, x, size[d]));
    for (const [sub, name, code] of [[0, 'FADD', 'FLOAT_ADD'], [1, 'FSUB', 'FLOAT_SUB'], [2, 'FMPY', 'FLOAT_MULT'], [3, 'FDIV', 'FLOAT_DIV']] as const) for (const d of [0, 1]) forms(`${name},${F[d]}`, 2, d, d, 0xfe00, sub << 13 | d << 11 | 0x600, ([a, b, t], x) => { x.l.push(P(code, t, a, b)); });
    make('XMPYU', ['FPR232', 'FPR132', 'FPRT64'], ['FPR232', 'FPR132', 'FPRT64'], ([a, b, t], x) => { x.l.push(P('INT_MULT', t, x.op('INT_ZEXT', 8, a), x.op('INT_ZEXT', 8, b))); }, 0xfc00ef60, 0x38004700);
    // the conversions: from sf (bits 12, 11) to df (bits 14, 13)
    for (const s of [0, 1]) for (const d of [0, 1]) {
      const c = (sub: number, name: string, f: (v: unknown[], x: Calc) => void) => forms(name, 1, s, d, 0x1ffe00, sub << 15 | d << 13 | s << 11 | 0x200, f), I = ['SGL', 'DBL'], U = ['UW', 'UDW'];
      if (s !== d) c(0, `FCNVFF,${F[s]},${F[d]}`, ([a, t], x) => { x.l.push(P('FLOAT2FLOAT', t, a)); });
      c(1, `FCNVXF,${I[s]},${F[d]}`, ([a, t], x) => { x.l.push(P('INT2FLOAT', t, a)); });
      c(2, `FCNVFX,${F[s]},${I[d]}`, ([a, t], x) => { x.l.push(P('TRUNC', t, x.op('ROUND', size[s], a))); });
      c(3, `FCNVFXT,${F[s]},${I[d]}`, ([a, t], x) => { x.l.push(P('TRUNC', t, a)); });
      c(5, `FCNV,${U[s]},${F[d]}`, ([a, t], x) => { x.l.push(P('INT2FLOAT', t, x.op('INT_ZEXT', 2 * size[s], a))); });
      c(6, `FCNV,${F[s]},${U[d]}`, ([a, t], x) => { x.l.push(P('SUBPIECE', t, x.op('TRUNC', 2 * size[d], x.op('ROUND', size[s], a)), K(0, 4))); });
      c(7, `FCNV,T,${F[s]},${U[d]}`, ([a, t], x) => { x.l.push(P('SUBPIECE', t, x.op('TRUNC', 2 * size[d], a), K(0, 4))); });
    }
    note('conversions, FNEG, FNEGABS: every format, either half of a register');
    // fmpyfadd rm1,rm2,ra,rt: the third source in bits 15 to 13, 10 and 9
    for (const d of [0, 1]) for (const neg of [0, 1]) for (let low = 0; low < 4; low++) for (const side of d ? [0] : [0, 1]) {
      const list = `fr_ra${d ? '' : 'LR'[side]}${low}`, regs = d ? whole : half('LR'[side]); g.registerList(list, Array.from({ length: 8 }, (_, i) => (4 * i + low ? regs[4 * i + low] : null)), 13, 3);
      const name = `${neg ? 'FMPYNFADD' : 'FMPYFADD'},${F[d]}`, [a, b, t] = d ? ['FPR264', 'FPR164', 'FPRT64'] : ['FPR232', 'FPR132', 'FPRT32'], n = size[d], join = neg ? 'FLOAT_SUB' : 'FLOAT_ADD';
      const mask = (d ? 0xfc001fe0 : 0xfc000f20) >>> 0, value = (0xb8000000 | d << 11 | low << 9 | side << 8 | neg << 5) >>> 0;
      make(name, [a, b, list, t], [], () => {}, mask, value); const c = g.count() - 1, p = (third: unknown) => { const x = calc(); x.l.push(P(join, g.operand(3), third, x.op('FLOAT_MULT', n, g.operand(0), g.operand(1)))); return x.l; };
      g.setOps(c, p(g.operand(2)));
      if (!low) { const z = g.clone(c, ''); must(g.setOperand(z, 2, a), a); g.setPieces(z, [name, ' ', 0, ',', 1, d ? ',fr0,' : `,fr0${'LR'[side]},`, 3]); g.setOps(z, p(K(0, n))); place(z, word((mask | 0xe000) >>> 0, value), before); }
    }
    note('FMPYFADD, FMPYNFADD');
  });
  fix('hppa:compare', () => {
    // greater (16), less (8), equal (4), unordered (2); 1: a NaN is an invalid operation
    for (const [name, first, second] of [['fpcmp', 'FPR232', 'FPR132'], ['fpcmp64', 'FPR264', 'FPR164']] as const) {
      const t = g.sub(name); if (!t) throw new Error(name); const kt = kit(t, done);
      for (let c = 0; c < t.count(); c++) {
        const p = kt.pairs(c)[0]?.pat, l = t.ops(c), out = l[l.length - 1]?.out; if (!p || !out) throw new Error(`${name} ${c}`); const n = [4, 3, 2, 1].reduce((a, k) => a * 2 + kt.bitIs(p, k), 0), x = calc();
        const v = (o: string) => { const k = t.operandNames(c).indexOf(o); return t.operand(k < 0 ? more(t, c, o) : k); }; if (n === 0 || n === 15) { t.setOps(c, [P('COPY', out, K(n ? 1 : 0, 1))]); continue; }
        const a = v(first), b = v(second), f = (code: string, p1: unknown, p2: unknown) => x.op(code, 1, p1, p2), nan = () => x.op('BOOL_OR', 1, x.op('FLOAT_NAN', 1, a), x.op('FLOAT_NAN', 1, b)), other = () => x.op('BOOL_OR', 1, f('FLOAT_LESS', a, b), f('FLOAT_LESS', b, a));
        const ordered: Record<number, () => unknown> = { 2: () => f('FLOAT_EQUAL', a, b), 4: () => f('FLOAT_LESS', a, b), 6: () => f('FLOAT_LESSEQUAL', a, b), 8: () => f('FLOAT_LESS', b, a), 10: () => f('FLOAT_LESSEQUAL', b, a), 12: other };
        if (n === 1) nan(); else if (n === 13) f('FLOAT_NOTEQUAL', a, b); else if (n === 14) x.op('BOOL_NEGATE', 1, nan()); else if (n & 1) x.op('BOOL_NEGATE', 1, ordered[15 & ~n]()); else ordered[n]();
        x.l[x.l.length - 1].out = out; t.setOps(c, x.l);
      }
    }
    note('comparisons: every relation, with a NaN');
    g.addRegister('compareQ', 0x1102, 2); for (let i = 0; i < 7; i++) g.addRegister(`compareA${i}`, 0x1110 + i, 1);
    for (const c of find(/^FCMP</)) restrict(c, (p) => [withBits(p, bitIs(p, 27) === 1 ? [[8, 0], [6, 0], [5, 0]] : [[12, 0], [8, 0], [7, 0], [6, 0], [5, 0]])]);
    for (const c of find(/^FCMP</)) {
      const k = idx(c, 'fpcmp', 'fpcmp64'), b = builds(c), all = b.some((o) => g.value(o.ins[0]) === k) ? b : [...b, P('BUILD', null, K(k, 4))], x = calc(), bitNow = R('compareBit'), q = R('compareQ');
      const next = x.op('INT_AND', 2, x.op('INT_OR', 2, x.op('INT_LEFT', 2, q, K(1, 4)), x.op('INT_ZEXT', 2, bitNow)), K(0x7ff, 2)), places = pairs(c).map((e) => e.pat);
      for (let y = 1; y < 8; y++) { const d = g.clone(c, ''); g.setPieces(d, [...g.pieces(c), `,${(y ^ 1) - 1}`]); g.setOps(d, [...all, P('COPY', R(`compareA${y - 1}`), g.operand(k, 1))]); for (const p of places) place(d, withBits(p, span(15, 13, y)), before); }
      g.setOps(c, [...all, ...x.l, P('COPY', q, next), P('COPY', bitNow, g.operand(k, 1))]);
    }
    const t = one(/^FTEST/), old = pairs(t), places = old.map((e) => withBits(e.pat, [...span(15, 13, 1), ...span(12, 5, 0x21)])); for (const e of old) e.leaf.remove(e.k); for (const p of places) place(t, p, before);
    const form = (text: string, y: number, n: number, f: (x: Calc) => unknown) => { const d = g.clone(t, ''), x = calc(); g.setPieces(d, text.split(/(?= )/)); const v = f(x); g.setOps(d, [...x.l, P('COPY', R('nullifyNextCond'), v)]); for (const p of places) place(d, withBits(p, [...span(15, 13, y), ...(n < 0 ? [] : span(4, 0, n))]), before); };
    for (const [n, name, mask] of [[1, 'ACC', 0x7ff], [2, 'REJ', 0x7ff], [5, 'ACC8', 0xff], [6, 'REJ8', 0xff], [9, 'ACC6', 0x3f], [13, 'ACC4', 0xf], [17, 'ACC2', 3]] as const) form(`FTEST,${name}`, 1, n, (x) => { const some = x.op('BOOL_OR', 1, R('compareBit'), x.op('INT_NOTEQUAL', 1, x.op('INT_AND', 2, R('compareQ'), K(mask, 2)), K(0, 2))); return name.startsWith('REJ') ? x.op('BOOL_NEGATE', 1, some) : some; });
    for (const y of [0, 2, 3, 4, 5, 6, 7]) { const n = (y ^ 1) - 1; form(`FTEST ${n}`, y, -1, () => R(`compareA${n}`)); }
    note('FCMP and FTEST: the queue of eleven results, the targets of version 2.0');
  });

  // ------------------------------------------------------------------ jumps that skip the instruction behind them
  fix('hppa:nullified', () => {
    let n = 0;
    for (const c of find(/^B(?:V|E|VE|LR)?[,<]/)) {
      const k = g.operandNames(c).indexOf('nullifyForBranch'), l = pairs(c); if (k < 0 || !l.length || !l.every((e) => bitIs(e.pat, 1) === 1) || !g.ops(c).some((o) => /^(?:BRANCH|BRANCHIND|RETURN|CALL|CALLIND)$/.test(o.code))) continue;
      must(g.setOperand(c, k, 'nullifySymForBranch'), g.text(c)); n++;
    }
    if (!n) throw new Error('none'); note(`jumps that skip the next instruction: ${n} forms leave it alone`);
  });

  // ------------------------------------------------------------------ shifts and fields
  fix('hppa:shifts', () => {
    /** The decompiler engine sees the whole number moved to the shift amount register, and the five bits kept where it is read: 31 - (31 - n) is n. */
    const engine = 'fixed' in g, sar = () => R('sar'), at31 = (x: Calc, v: unknown) => (engine ? x.op('INT_AND', 4, v, K(31, 4)) : v);
    if (engine) for (const c of find(/^MTSAR /)) { const l = g.ops(c), k = l.findIndex((o) => g.same(o.out, sar())); if (k < 0) throw new Error('MTSAR'); l[k] = P('COPY', sar(), H(c, g.operandNames(c)[0])); g.setOps(c, l); }
    if (engine) { const c = one(/^MFCTL </), d = g.clone(c, ''); g.setOps(d, [...builds(c), P('INT_AND', H(c, 'RT'), sar(), K(31, 4))]); for (const e of pairs(c)) place(d, withBits(e.pat, span(25, 21, 11)), before); }
    for (const c of find(/^(?:SHRPW|EXTRW,[US]|DEPWI?(?:,Z)?)</)) {
      const names = g.operandNames(c), name = /^[A-Z]+/.exec(g.text(c))![0], cond = names.findIndex((n) => /CondNullify$/.test(n)), var_ = names.includes('SAR'), out = names.findIndex((n) => /^(?:RT|R1dst|R2dst)$/.test(n)), x = calc(), len = names.includes('shiftCLen') ? H(c, 'shiftCLen') : null; if (cond < 0 || out < 0) throw new Error(g.text(c));
      const first = builds(c).filter((o) => g.value(o.ins[0]) !== cond), signed = g.text(c).startsWith('EXTRW,S'), old = g.text(c).startsWith('DEPW') && !/^DEPWI?,Z/.test(g.text(c)), done_ = (r: unknown, l = x.l): Op[] => [...first, ...l, P('COPY', R('nullifyCondResult'), r), P('COPY', g.operand(out), r), P('BUILD', null, K(cond, 4))];
      if (name === 'SHRPW') {
        const n = var_ ? at31(x, sar()) : H(c, 'shiftC'), low = x.op('INT_RIGHT', 4, H(c, 'R2'), n), alone = [...x.l], r = x.op('INT_OR', 4, x.op('INT_LEFT', 4, H(c, 'R1'), x.op('INT_SUB', 4, K(32, 4), n)), low); g.setOps(c, done_(r));
        const d = g.clone(c, ''); g.setOps(d, done_(low, alone)); for (const e of pairs(c)) place(d, withBits(e.pat, span(20, 16, 0)), before); continue;
      }
      const n = var_ ? at31(x, x.op('INT_SUB', 4, K(31, 4), sar())) : null, mask = () => x.op('INT_RIGHT', 4, K(0xffffffff, 4), x.op('INT_SUB', 4, K(32, 4), len)); let r: unknown;
      if (name === 'EXTRW') {
        const by = n ?? H(c, 'shiftC'), v = H(c, 'R2');
        if (!signed) r = x.op('INT_AND', 4, x.op('INT_RIGHT', 4, v, by), mask());
        else if (var_) { const k = x.op('INT_SUB', 4, K(32, 4), len); r = x.op('INT_SRIGHT', 4, x.op('INT_LEFT', 4, x.op('INT_SRIGHT', 4, v, by), k), k); }
        // (the bits left of the field: none when it reaches the sign, or would go past it)
        else { const more_ = x.op('INT_SUB', 4, x.op('INT_SUB', 4, K(32, 4), by), len), up = x.op('INT_MULT', 4, more_, x.op('INT_ZEXT', 4, x.op('INT_SLESSEQUAL', 1, K(0, 4), more_))); r = x.op('INT_SRIGHT', 4, x.op('INT_LEFT', 4, v, up), x.op('INT_ADD', 4, up, by)); }
      } else {
        const by = n ?? g.operand(idx(c, 'cp'), 4), v = name === 'DEPWI' ? x.op('INT_SEXT', 4, g.operand(idx(c, 'highlse5'), 1)) : H(c, 'R1'), m = mask(), f = x.op('INT_LEFT', 4, x.op('INT_AND', 4, v, m), by);
        r = old ? x.op('INT_OR', 4, x.op('INT_AND', 4, H(c, 'R2'), x.op('INT_NEGATE', 4, x.op('INT_LEFT', 4, m, by))), f) : f;
      }
      g.setOps(c, done_(r));
    }
    // a bit tested: the sign, or x & 0x20
    const bit = g.sub('BBCond'), by = g.sub('BVBCond'); if (!bit || !by) throw new Error('BBCond');
    const kb = kit(bit, done), kv = kit(by, done);
    for (const c of [0, 1]) {
      const l = bit.ops(c), end = l[l.length - 1], p = kb.pairs(c)[0].pat, clear = kb.bitIs(p, 15) === 1, x = calc(), r1 = bit.operand(bit.operandNames(c).indexOf('R1'), 4), f = x.op('INT_AND', 4, r1, x.op('INT_RIGHT', 4, K(0x80000000, 4), bit.operand(bit.operandNames(c).indexOf('bboffset'), 4))), b = l.filter((o) => o.code === 'BUILD'), z = K(0, 4);
      const d = bit.clone(c, ''); bit.setOps(d, [...b, clear ? P('INT_SLESSEQUAL', end.out, z, r1) : P('INT_SLESS', end.out, r1, z)]); kb.place(d, kb.withBits(p, span(25, 21, 0)), before);
      bit.setOps(c, [...b, ...x.l, P(clear ? 'INT_EQUAL' : 'INT_NOTEQUAL', end.out, f, z)]);
      const w = by.ops(c), last = w[w.length - 1], y = calc(), q = kv.bitIs(kv.pairs(c)[0].pat, 15) === 1, n = y.op('INT_SUB', 4, K(31, 4), sar()), t = y.op('INT_AND', 4, y.op('INT_RIGHT', 4, by.operand(by.operandNames(c).indexOf('R1'), 4), at31(y, n)), K(1, 4));
      by.setOps(c, [...w.filter((o) => o.code === 'BUILD'), ...y.l, P(q ? 'INT_EQUAL' : 'INT_NOTEQUAL', last.out, t, z)]);
    }
    note('shifts and fields: written as shifts');
  });

  // ------------------------------------------------------------------ others
  fix('hppa:others', () => {
    for (const c of find(/^I?DCOR</)) {
      const names = g.operandNames(c), k = names.indexOf('UnitCond'); must(g.setOperand(c, k, 'UnitCondNullify'), 'DCOR'); const cond = P('BUILD', null, K(k, 4));
      g.setOps(c, [...builds(c).filter((o) => g.value(o.ins[0]) !== k), P('CALLOTHER', H(c, 'RT'), g.userop(g.text(c).startsWith('I') ? 'idcor' : 'dcor'), H(c, 'R2')), cond]); note('DCOR, IDCOR: a named operation');
    }
    { const c = find(/^MTSAR /)[0], l = pairs(c), r = g.operandNames(c)[0], x = calc(); if (l.length !== 1) throw new Error('MTSAR'); const d = g.clone(c, 'MTSARCM'); g.setOps(d, [...builds(c), P('INT_AND', R('sar'), x.op('INT_NEGATE', 4, H(c, r)), K(31, 4))].flatMap((o, i, a) => (i === a.length - 1 ? [...x.l, o] : [o]))); place(d, word(0xffe0ffff, 0x016018c0), before); note('MTSARCM'); }
    { const c = one(/^MFIA /); g.setOps(c, [...builds(c), P('COPY', H(c, 'RT'), start())]); note('MFIA: the address of the instruction'); }
    for (const c of find(/^[SR]SM /)) {
      const l = g.ops(c), rt = idx(c, 'RT'), k = l.findIndex((o) => g.isOperand(o.out, rt)); if (k < 0) throw new Error('SSM'); const x = calc(); let v: unknown = null;
      for (const [i, n] of ['pswI', 'pswD', 'pswP', 'pswQ', 'pswR', 'pswF', 'pswG'].entries()) { const b = x.op('INT_ZEXT', 4, R(n)), w = i ? x.op('INT_LEFT', 4, b, K(i, 4)) : b; v = v ? x.op('INT_OR', 4, v, w) : w; }
      g.setOps(c, [...builds(c), ...x.l, P('COPY', H(c, 'RT'), v), ...l.slice(k + 1)]); note('SSM, RSM: the system mask as it was');
    }
  });
  return done;
}
