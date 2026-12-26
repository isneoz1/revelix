// AArch64 (little- and big-endian, Apple Silicon): errors of the published grammar (Ghidra 12.2) in the semantics of
// floating-point and Advanced SIMD instructions, corrected through the description of fixarm.ts, applied to both readers
// of the grammar (the instruction decoder and the grammar given to the decompiler engine). Where p-code has the
// operation, the correction writes it; otherwise a special operation named after the instruction (NEON_frintn…), which the
// emulator computes from the instruction's text (a64vec.ts) and the decompiler shows as a call.
//  – frint with a rounding mode (a, i, m, n, p, x, z; scalar and vector): the grammar converted to an integer (TRUNC: the
//    integer's bits in a floating-point register, whatever the mode). One constructor per mode: FLOOR (m), CEIL (p),
//    ROUND (a), NEON_frintn, NEON_frinti, NEON_frintx, NEON_frintz.
//  – fcvta, fcvtm, fcvtn, fcvtp to an integer, signed or unsigned (scalar, vector, to a general register): truncated
//    whatever the mode. One constructor per mode: ROUND, FLOOR or CEIL before TRUNC; NEON_fcvtns, NEON_fcvtnu.
//  – frint32x, frint32z, frint64x, frint64z: converted to an integer: NEON_frint32x…
//  – bfcvt, bfcvtn, bfcvtn2: converted to IEEE half precision instead of bfloat16; bfcvtn and bfcvtn2 printed their
//    arrangements the other way (bfcvtn v0.4S, v1.4H for bfcvtn v0.4H, v1.4S).
//  – fcvtxn, fcvtxn2: rounded to nearest instead of to odd. fjcvtzs: no modulo 2^32, the flags left as they were (Z set
//    when the conversion is exact, N, C and V cleared).
//  – half-precision fmla and fmls (vector and by element): single-precision elements. fmlal, fmlal2, fmlsl, fmlsl2: wrong
//    elements. fmov Vd.4H and Vd.8H, #imm: the 64-bit integer of the immediate converted (infinity), now its value.
//  – saturating doubling multiplications written in p-code (sqdmulh and sqrdmulh by element, sqdmull, sqdmull2, sqdmlal,
//    sqdmlal2, sqdmlsl, sqdmlsl2): no saturation, sqrdmulh not rounded; srsra and ursra not rounded; suqadd not saturated;
//    sabd .4S: a wrong element.
//  – bsl, bit and bif on 64 bits: the upper half of the destination kept; AArch64 clears it.
//  – shifts by immediate: scalar sqshl, uqshl, sqshlu read the right-shift immediate (esize − shift instead of
//    immh:immb − esize); urshr d, fcvtzu h and d (fixed point), scvtf and ucvtf .4H and .8H (fixed point) the immediate of
//    another element size; scalar sqshrn and sqshrun the destination's register as their source; sli d the vector
//    registers and a 5-bit shift.
//  – halfword elements by element: fmlal, fmlal2, fmlsl, fmlsl2 indexed by H:L instead of H:L:M; bfmlalb and bfmlalt
//    by element did not decode.
//  – by element: usdot (an index of the wrong size) and sudot (not decoded) given nothing for the element, bfdot given
//    nothing and printed with an empty operand, fcmla .4S indexed by H:L (a pair is indexed by H) and given only the real
//    part of the pair, fcmla .4H and .8H only the real part: one constructor per index, given the group or pair.
//  – sdot, udot, bfdot, fcmla and uqrshrn2 computed their destination without reading it (an accumulation).
//  – bic of a shifted immediate printed without its shift; the shifts of orr and bic without their '#'.
//  – dmb #0, #4, #8, #12 and dsb #8, #12 (reserved options) did not decode.
// Each destination clears the rest of its Z register, as AArch64 does (the grammar's own pieces where it had them).
import { freeBit, insBit, kit, setBit, type Bits, type Grammar, type Op, type Pat, xmlGrammar } from './fixarm.ts';

/** The fixed bits of both patterns, or null when no instruction matches both. */
function both(a: Pat, b: Pat): Pat | null {
  const f = (x: Bits, y: Bits): Bits | null => {
    const r: Bits = { m: [], v: [] };
    for (let j = 0; j < Math.max(x.m.length, y.m.length); j++) {
      const mx = x.m[j] ?? 0, my = y.m[j] ?? 0; if (((x.v[j] ?? 0) ^ (y.v[j] ?? 0)) & mx & my) return null;
      if (mx | my) { r.m[j] = mx | my; r.v[j] = ((x.v[j] ?? 0) & mx) | ((y.v[j] ?? 0) & my); }
    }
    return r;
  };
  const ctx = f(a.ctx, b.ctx), ins = f(a.ins, b.ins);
  return ctx && ins ? { ctx, ins } : null;
}
const SIZE: Record<string, number> = { FPR8: 1, FPR16: 2, FPR32: 4, FPR64: 8, GPR32: 4, GPR64: 8, VPR64: 8, VPR128: 16 };
/** Bytes of what an operand named like Rd_FPR32, Rn_VPR64.2S or vRn_VPR128 exports, or null. */
const sizeOf = (n: string): number | null => { const m = /_(FPR8|FPR16|FPR32|FPR64|GPR32|GPR64|VPR64|VPR128)\b/.exec(n); return m ? SIZE[m[1]] : null; };
/** Bytes of a Z register. */
const Z = 32;
/** Operations of p-code that give the rounding of a mode: FLOOR (toward −∞), CEIL (toward +∞), ROUND (to nearest, ties
 *  away from zero). */
const ROUNDING: Record<string, string> = { m: 'FLOOR', p: 'CEIL', a: 'ROUND' };
/** Instruction bits given values ([bit, value] pairs, −1 to leave the bit free): AArch64 instructions are little-endian
 *  in every grammar, the big-endian ones too. */
const withBits = (p: Pat, l: [number, number][]): Pat => ({ ctx: p.ctx, ins: l.reduce((b, [k, v]) => (v < 0 ? freeBit(b, insBit(k, false, false)) : setBit(b, insBit(k, false, false), v as 0 | 1)), p.ins) });
/** Value of the instruction bits hi…lo of a pattern, or −1 when one of them is free. */
const bitsOf = (p: Pat, hi: number, lo: number): number => {
  let v = 0;
  for (let k = hi; k >= lo; k--) { const i = insBit(k, false, false), j = i >> 3, b = 0x80 >> (i & 7); if (!((p.ins.m[j] ?? 0) & b)) return -1; v = v << 1 | ((p.ins.v[j] ?? 0) & b ? 1 : 0); }
  return v;
};
/** Left shifts by immediate (immh:immb − esize) by element size. */
const LEFT: Record<number, string> = { 1: 'Imm_uimm3', 2: 'Imm_uimm4', 4: 'Imm_uimm5', 8: 'Imm_imm0_63' };

/** The corrections, on either reader. Returns what was corrected, one entry per constructor. */
export function a64Fixes(g: Grammar): string[] {
  const done: string[] = [];
  const k = kit(g, done), { find, fix, P, T, R, builds, copyAt, pairs, restrict, isCall, one } = k;
  const names = (c: number) => g.operandNames(c);
  const printed = (c: number) => g.pieces(c).filter((p): p is number => typeof p === 'number');
  /** The operand that holds the value of printed operand k: k, or the register of a name printed alone (vRn_VPR64 for
   *  Rn_VPR64, which the template reads). */
  const exporting = (c: number, i: number) => { const n = names(c)[i], j = n.startsWith('v') ? names(c).indexOf(n.slice(1)) : -1; return j >= 0 ? j : i; };
  const swap = (c: number, i: number, table: string) => { if (i < 0 || !g.setOperand(c, i, table)) throw new Error(`${g.text(c)}: operand ${i} to ${table}`); };
  /** Operand i of c made like operand k of constructor from (a field, which swap cannot give); its build, if any, dropped. */
  const like = (c: number, i: number, from: number, k: number) => {
    if (i < 0 || k < 0 || !g.operandLike(c, i, from, k)) throw new Error(`${g.text(c)}: operand ${i} like ${names(from)[k]} of ${g.text(from)}`);
    const ops = g.ops(c), kept = ops.filter((o) => !(o.code === 'BUILD' && g.value(o.ins[0]) === i)); if (kept.length !== ops.length) g.setOps(c, kept);
  };
  /** Operand i of c printed after a '#' (an immediate). */
  const hash = (c: number, i: number) => g.setPieces(c, g.pieces(c).flatMap((p) => (p === i ? ['#', p] : [p])));
  /** The first constructor of text matching re with an operand n, and the operand's place. */
  const source = (re: RegExp, n: string): [number, number] => { for (const c of find(re)) { const k = names(c).indexOf(n); if (k >= 0) return [c, k]; } throw new Error(`no operand ${n} in ${re.source}`); };
  const seen = new Map<string, number>();
  /** The record of constructor c: its mnemonic and printed operands (a number when two constructors print the same). */
  const record = (c: number, m = g.text(c).split(' ')[0]) => {
    const t = `${m}:${printed(c).map((i) => names(c)[i]).filter((n) => !/mnemonic|mode/.test(n)).join(',')}`, n = (seen.get(t) ?? 0) + 1;
    seen.set(t, n); done.push(n > 1 ? `${t}:${n}` : t);
  };
  const zd = (c: number) => names(c).indexOf('Zd');
  /** The rest of Zd above the first n bytes cleared: up to 8 bytes in one piece, then 8 bytes at a time. */
  const clear = (c: number, n: number): Op[] => {
    const z = zd(c); if (z < 0 || n >= Z) return [];
    const r: Op[] = [];
    for (let at = n; at < Z; at = at < 8 ? 8 : at + 8) { const size = at < 8 ? 8 - at : 8; r.push(P('COPY', g.operandPiece(z, at, size, Z), g.constant(0, size))); }
    return r;
  };
  /** Whether operation o writes zeros to a piece of Zd. */
  const zero = (c: number, o: Op) => o.code === 'COPY' && g.value(o.ins[0]) === 0 && g.pieceOf(o.out)?.k === zd(c);
  /** Constructor c computed whole by the special operation name, its printed destination from its printed sources
   *  (and from itself when it accumulates), the rest of Zd cleared. */
  const whole = (c: number, name: string, reads = false, bytes?: number) => {
    const [d, ...s] = printed(c), n = bytes ?? sizeOf(names(c)[d]); if (n === null) throw new Error(`${g.text(c)}: destination`);
    g.setOps(c, [...builds(c), P('CALLOTHER', g.operand(d), g.userop(name), ...(reads ? [g.operand(d)] : []), ...s.map((i) => g.operand(exporting(c, i)))), ...clear(c, n)]);
    record(c);
  };
  /** Constructor c, whose printed operand e is an element (a register and an index), as one constructor per value of
   *  the index bits (most significant first; fixed: bits every one of them keeps, the others' encodings being
   *  UNDEFINED): the operand replaced by table, which prints the register with its element size and gives the whole
   *  register, the index printed after it, and the template ops(constructor, the element: size bytes at index × size). */
  const perIndex = (c: number, e: number, table: string, idx: number[], size: number, fixed: [number, number][], ops: (cc: number, piece: unknown) => Op[]) => {
    const n = idx.length, at = (i: number): [number, number][] => [...fixed, ...idx.map((b, j): [number, number] => [b, (i >> (n - 1 - j)) & 1])];
    const all = [c, ...Array.from({ length: (1 << n) - 1 }, (_, i) => copyAt(c, (p) => [withBits(p, at(i + 1))]))];
    restrict(c, (p) => [withBits(p, at(0))]);
    all.forEach((cc, i) => {
      swap(cc, e, table); g.setPieces(cc, g.pieces(cc).flatMap((p) => (p === e ? [e, `[${i}]`] : [p])));
      g.setOps(cc, ops(cc, g.operandPiece(e, i * size, size, 16))); record(cc);
    });
  };
  /** The constructors of the instruction table whose text matches re, none written with a special operation already. */
  const inline = (re: RegExp) => find(re).filter((c) => !g.ops(c).some((o) => o.code === 'CALLOTHER'));
  /** Each entry of a mnemonic table: its text and its patterns. */
  const tables = new Map<string, { text: string; pats: Pat[] }[]>();
  const modes = (table: string) => {
    let l = tables.get(table);
    if (!l) {
      const t = g.sub(table); if (!t) throw new Error(`no table ${table}`);
      const tk = kit(t, []); l = Array.from({ length: t.count() }, (_, j) => ({ text: t.text(j), pats: tk.pairs(j).map((e) => e.pat) })); tables.set(table, l);
    }
    return l;
  };
  /** A copy of constructor c for each entry of its mnemonic table (operand table), at the places both match; ops gives
   *  its template from the original's and the entry's text (null: no copy for this entry). */
  const perMode = (c: number, table: string, ops: (o: Op[], text: string) => Op[] | null) => {
    for (const { text, pats } of modes(table)) {
      const next = ops(g.ops(c), text); if (!next) continue;
      const at = (p: Pat) => pats.map((q) => both(p, q)).filter((x): x is Pat => !!x);
      if (!pairs(c).some((e) => at(e.pat).length)) continue;
      const copy = copyAt(c, at); g.setOps(copy, next); record(copy, g.text(c).split(' ')[0].replace(/<[^>]*>/, text));
    }
  };
  /** Size in bytes of a value read by an operation of constructor c: its own, or that of the operand it stands for. */
  const sizeIn = (c: number, v: unknown) => g.size(v) ?? sizeOf(names(c).find((_, i) => g.isOperand(v, i)) ?? '') ?? (() => { throw new Error(`${g.text(c)}: size`); })();

  // frint with a mode: each mode its own constructor
  fix('frint.mode', () => {
    for (const c of find(/^frint<frint_[sv]mode> /)) {
      const table = /<(frint_[sv]mode)>/.exec(g.text(c))![1];
      perMode(c, table, (ops, m) => ops.map((o) => (o.code !== 'TRUNC' ? o : ROUNDING[m] ? P(ROUNDING[m], o.out, o.ins[0]) : P('CALLOTHER', o.out, g.userop(`NEON_frint${m}`), o.ins[0]))));
    }
  });
  // fcvt to an integer with a mode: the rounding, then the truncation (z: the grammar's truncation is right)
  fix('fcvt.mode', () => {
    for (const c of find(/^<fcvt_[sv]mnemonic> /)) {
      const table = /<(fcvt_[sv]mnemonic)>/.exec(g.text(c))![1];
      perMode(c, table, (ops, m) => {
        const mode = m[4], sign = m[5]; if (!/^fcvt[ampnz][su]$/.test(m)) throw new Error(`mnemonic ${m}`); if (mode === 'z') return null;
        return ops.flatMap((o) => (o.code !== 'TRUNC' ? [o] : mode === 'n' ? [P('CALLOTHER', o.out, g.userop(`NEON_fcvtn${sign}`), o.ins[0])] : [P(ROUNDING[mode], T(0, sizeIn(c, o.ins[0])), o.ins[0]), P('TRUNC', o.out, T(0, sizeIn(c, o.ins[0])))]));
      });
    }
  });
  fix('frint32.64', () => { for (const c of inline(/^frint(?:32|64)[xz] /)) whole(c, `NEON_${g.text(c).split(' ')[0]}`); });
  fix('bfcvt', () => {
    for (const c of inline(/^bfcvt <Rd_FPR16>, <Rn_FPR32>$/)) whole(c, 'NEON_bfcvt');
    // bfcvtn Vd.4H, Vn.4S (the lower half; the upper one cleared), bfcvtn2 Vd.8H, Vn.4S (the upper half)
    for (const [re, d, two] of [[/^bfcvtn <Rd_VPR128\.4S>, <Rn_VPR128\.4H>$/, 'Rd_VPR64.4H', false], [/^bfcvtn2 <Rd_VPR128\.4S>, <Rn_VPR128\.8H>$/, 'Rd_VPR128.8H', true]] as const) {
      for (const c of inline(re)) {
        const [kd, kn] = printed(c); if (!g.setOperand(c, kd, d) || !g.setOperand(c, kn, 'Rn_VPR128.4S')) throw new Error(`${g.text(c)}: operands`);
        whole(c, two ? 'NEON_bfcvtn2' : 'NEON_bfcvtn', two, two ? 16 : 8);
      }
    }
  });
  fix('fcvtxn', () => { for (const c of inline(/^fcvtxn2? /)) whole(c, `NEON_${g.text(c).split(' ')[0]}`, g.text(c).startsWith('fcvtxn2')); });
  fix('fjcvtzs', () => {
    for (const c of inline(/^fjcvtzs <Rd_GPR32>, <Rn_FPR64>$/)) {
      const ops = g.ops(c), t = ops.findIndex((o) => o.code === 'TRUNC'); if (t < 0) throw new Error('fjcvtzs: TRUNC');
      const x = ops[t].ins[0]; ops[t] = P('CALLOTHER', ops[t].out, g.userop('NEON_fjcvtzs'), x);
      g.setOps(c, [...ops, P('CALLOTHER', R('ZR'), g.userop('NEON_fjcvtzs_exact'), x), ...['NG', 'CY', 'OV'].map((f) => P('COPY', R(f), g.constant(0, 1)))]); record(c);
    }
  });
  fix('fmla.half', () => { for (const c of inline(/^fml[as] <Rd_VPR(?:64\.4H|128\.8H)>, /)) whole(c, `NEON_${g.text(c).split(' ')[0]}`, true); });
  fix('fmlal', () => { for (const c of inline(/^fml[as]l2? /)) whole(c, `NEON_${g.text(c).split(' ')[0]}`, true); });
  fix('fmov.half', () => {
    for (const c of inline(/^fmov <Rd_VPR(?:64\.4H|128\.8H)>, <Imm_neon_uimm8Shift>$/)) {
      const ops = g.ops(c), i = ops.findIndex((o) => o.code === 'INT2FLOAT'), [, ki] = printed(c); if (i < 0) throw new Error('fmov: INT2FLOAT');
      ops[i] = P('FLOAT2FLOAT', ops[i].out, g.operand(ki, 4)); g.setOps(c, ops); record(c);
    }
  });
  fix('saturating', () => {
    for (const c of inline(/^(?:sq(?:r)?dmulh|sqdmull2?) /)) whole(c, `NEON_${g.text(c).split(' ')[0]}`);
    for (const c of inline(/^sqdml[as]l2? /)) whole(c, `NEON_${g.text(c).split(' ')[0]}`, true);
  });
  fix('rounding.accumulate', () => { for (const c of inline(/^[su]rsra /)) whole(c, `NEON_${g.text(c).split(' ')[0]}`, true); });
  fix('suqadd', () => { for (const c of inline(/^suqadd /)) whole(c, 'NEON_suqadd', true); });
  fix('sabd.4s', () => { for (const c of inline(/^sabd <Rd_VPR128\.4S>, /)) whole(c, 'NEON_sabd'); });
  // bsl, bit, bif on 64 bits: the grammar's formula, the upper part of Zd cleared
  fix('bsl.64', () => {
    for (const c of find(/^(?:bsl|bit|bif) <Rd_VPR64\.8B>, /)) { const ops = g.ops(c); if (ops.some((o) => zero(c, o))) continue; g.setOps(c, [...ops, ...clear(c, 8)]); record(c); }
  });
  // shifts and fixed-point conversions by immediate whose immediate or registers the grammar takes from another form:
  // scalar sqshl, uqshl, sqshlu (the right-shift immediates: esize − shift), urshr and fcvtzu (64 − immh:immb or the
  // single-precision fbits), scvtf and ucvtf on halfwords, sqshrn and sqshrun (the destination read as the source),
  // sli on 64 bits (vector registers, a 5-bit shift)
  fix('shift.imm', () => {
    for (const c of find(/^(?:sq|uq)shlu? <Rd_FPR(?:8|16|32|64)>, <Rn_FPR(?:8|16|32|64)>, <Imm_shr_imm\d+>$/)) {
      const [d, , i] = printed(c), [from, k] = source(/^(?:sq|uq)shlu? <Rd_VPR/, LEFT[sizeOf(names(c)[d])!]); like(c, i, from, k); hash(c, i); record(c);
    }
    const to: [RegExp, string][] = [[/^urshr <Rd_FPR64>, <Rn_FPR64>, <Imm_shr_imm32>$/, 'Imm_shr_imm64'], [/^fcvtzu <Rd_FPR16>, <Rn_FPR16>, <Imm_shr_imm32>$/, 'Imm_shr_imm16'], [/^fcvtzu <Rd_FPR64>, <Rn_FPR64>, <Imm_shr_imm32>$/, 'Imm_shr_imm64'], [/^[su]cvtf <Rd_VPR(?:64\.4H|128\.8H)>, <Rn_VPR(?:64\.4H|128\.8H)>, <Imm_shr_imm32>$/, 'Imm_shr_imm16']];
    for (const [re, t] of to) for (const c of find(re)) { swap(c, printed(c)[2], t); record(c); }
    for (const c of find(/^sqshru?n <Rd_FPR(?:8|16|32)>, <Rd_FPR(?:16|32|64)>, <Imm_shr_imm\d+>$/)) { const i = printed(c)[1]; swap(c, i, names(c)[i].replace(/^Rd_/, 'Rn_')); record(c); }
    for (const c of find(/^sli <Rd_VPR64>, <Rn_VPR64>, <Imm_uimm5>$/)) {
      const [d, n, i] = printed(c), [from, k] = source(/^sli <Rd_VPR128\.2D>/, 'Imm_imm0_63'); swap(c, d, 'Rd_FPR64'); swap(c, n, 'Rn_FPR64'); like(c, i, from, k); hash(c, i); record(c);
    }
  });
  // the index of a halfword element by size: size 10 (fmlal, fmlsl and their upper forms) read H:L instead of H:L:M, size
  // 11 (bfmlalb, bfmlalt) had none (not decoded); H:L:M for every size, in the index and in the place of the element
  fix('index.hlm', () => {
    for (const name of ['vIndexHLM', 'Re_VPR128Lo.H.sel']) {
      const t = g.sub(name); if (!t) throw new Error(`no table ${name}`);
      const tk = kit(t, []), size = (i: number) => tk.pairs(i).map((e) => bitsOf(e.pat, 23, 22)), ids = Array.from({ length: t.count() }, (_, i) => i);
      const hl = ids.find((i) => size(i).every((v) => v === 2) && !t.operandNames(i).includes('b_2020')), hlm = ids.find((i) => size(i).every((v) => v === 1) && t.operandNames(i).includes('b_2020'));
      if (hl === undefined || hlm === undefined) throw new Error(`${name}: constructors`);
      tk.restrict(hl, () => []); tk.move(hlm, (p) => [withBits(p, [[23, 0], [22, 1]]), withBits(p, [[23, 1], [22, 0]]), withBits(p, [[23, 1], [22, 1]])]); done.push(`index:${name}`);
    }
  });
  // dot products by element of mixed signs (usdot, sudot): the element read as a halfword index of the wrong size (usdot)
  // or of none (sudot, not decoded), and given as nothing; bfdot by element given nothing and printed with an empty
  // operand; fcmla by element: the pair of single-precision elements indexed by H:L (an element index, pairs by H) and
  // only its real part given, the pair of halfwords only its real part. Each a constructor per index, given the element;
  // the accumulator read
  fix('dot.element', () => {
    const call = (cc: number, name: string, ...ins: unknown[]) => { const d = printed(cc).find((i) => /^Rd_/.test(names(cc)[i]))!; return [...builds(cc), P('CALLOTHER', g.operand(d), g.userop(name), g.operand(d), ...ins)]; };
    for (const c of find(/^(?:us|su)dot <Rd_VPR128\.(?:2S|4S)>, <Rn_VPR128\.(?:8B|16B)>, <Re_VPR128\.H\.vIndexHL>$/)) {
      const e = names(c).indexOf('Re_VPR128.H.vIndexHL'), n = names(c).findIndex((x) => /^Rn_/.test(x)), m = g.text(c).split(' ')[0];
      perIndex(c, e, 'Re_VPR128.B', [11, 21], 4, [], (cc, piece) => call(cc, `NEON_${m}`, g.operand(n), piece));
    }
    for (const c of find(/^bfdot <Rd_VPR128\.(?:2S|4S)>, <Rn_VPR128\.(?:4H|8H)>, (?:, )?<Re_VPR128\.H\.vIndexHL>$/)) {
      const p = g.pieces(c); g.setPieces(c, p.filter((x, i) => !((x === ',' && p[i + 1] === ' ' && p[i + 2] === ',') || (x === ' ' && p[i - 1] === ',' && p[i + 1] === ','))));
      const e = names(c).indexOf('Re_VPR128.H.vIndexHL'), n = names(c).findIndex((x) => /^Rn_/.test(x));
      perIndex(c, e, 'Re_VPR128.H', [11, 21], 4, [], (cc, piece) => call(cc, 'NEON_bfdot', g.operand(n), piece));
    }
    for (const c of find(/^fcmla <Rd_VPR(?:64\.4H|128\.8H|128\.4S)>, <Rn_VPR\d+\.\w+>, <Re_VPR128\.[HS]\.vIndex(?:HL)?>, <fcmla_rotate>$/)) {
      const t = g.text(c), e = printed(c)[2], s = /\.4S>/.test(t), q = /VPR128/.test(t), ops = g.ops(c), o = ops.find((x) => isCall(x, 'NEON_fcmla'));
      if (!o) throw new Error(`${t}: NEON_fcmla`);
      const [, , , rot, ...rest] = o.ins, n = printed(c)[1];
      // 4S: index H (L zero); 8H: H:L; 4H: L (H zero)
      perIndex(c, e, s ? 'Re_VPR128.S' : 'Re_VPR128.H', s ? [11] : q ? [11, 21] : [21], s ? 8 : 4, s ? [[21, 0]] : q ? [] : [[11, 0]], (cc, piece) => call(cc, 'NEON_fcmla', g.operand(n), piece, rot, ...rest));
    }
  });
  // special operations that compute a destination they also read (sdot, udot, bfdot, fcmla, uqrshrn2) without it
  fix('accumulate', () => {
    for (const c of find(/^(?:[su]dot|bfdot|fcmla|uqrshrn2) <Rd_VPR/)) {
      const d = printed(c)[0], ops = g.ops(c), o = ops.find((x) => x.code === 'CALLOTHER' && g.isOperand(x.out, d));
      if (!o || o.ins.slice(1).some((x) => g.isOperand(x, d))) continue;
      o.ins = [o.ins[0], g.operand(d), ...o.ins.slice(1)]; g.setOps(c, ops); record(c);
    }
  });
  // bic of a shifted immediate: printed without its shift (the value was right); the shifts of orr and bic printed
  // without their '#'
  fix('bic.shift', () => {
    for (const c of find(/^bic <Rd_VPR(?:64\.2S|64\.4H|128\.4S|128\.8H)>, <abcdefgh>$/)) {
      const a = names(c).indexOf('abcdefgh'), s = names(c).indexOf('Imm_neon_uimm8Shift'); if (s < 0) throw new Error(`${g.text(c)}: no Imm_neon_uimm8Shift`);
      g.setPieces(c, g.pieces(c).map((p) => (p === a ? s : p))); record(c);
    }
    const t = g.sub('Imm_neon_uimm8Shift'); if (!t) throw new Error('no table Imm_neon_uimm8Shift');
    for (let c = 0; c < t.count(); c++) {
      const p = t.pieces(c), q = p.map((x) => (typeof x === 'string' ? x.replace(/^, ([LM]SL) (\d+)$/, ', $1 #$2') : x));
      if (q.some((x, i) => x !== p[i])) { t.setPieces(c, q); done.push(`shift:${t.text(c)}:${c}`); }
    }
  });
  // barriers with a reserved option: dmb #0, #4, #8, #12 (not decoded: an operand the form does not print, the name of
  // the option, has none for them), dsb #8 and #12 (the same, in the form that prints it); the option as its number
  fix('barrier.reserved', () => {
    const dmb = one(/^dmb <CRm_CRx>$/), x = names(dmb).indexOf('CRm_CRx');
    like(dmb, names(dmb).indexOf('CRm_dbarrier_op'), dmb, x); hash(dmb, x); record(dmb);
    const dsb = one(/^dsb <CRm_dbarrier_op>$/), copy = copyAt(dsb, (p) => [withBits(p, [[11, 1], [9, 0], [8, 0]])]), o = names(copy).indexOf('CRm_dbarrier_op');
    like(copy, o, dmb, x); hash(copy, o); record(copy);
  });
  return done;
}

/** The corrections in the grammar of the decompiler engine (the XML text of an AArch64 .sla). */
export function a64Xml(xml: string): { xml: string; done: string[] } {
  const fail = (why: string) => ({ xml, done: [`error:${why}`] });
  const r = xmlGrammar(xml); if ('error' in r) return fail(r.error);
  let done: string[];
  try { done = a64Fixes(r.g); } catch (e) { return fail((e as Error).message); }
  return done.length ? { xml: r.text(), done } : { xml, done };
}
