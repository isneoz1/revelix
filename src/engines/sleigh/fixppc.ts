// PowerPC: errors of the published grammars, corrected where they are read.
//
// The text, in the instruction decoder (ppcText): its p-code computes these addresses right (lxv, stxv, lxsd, lxssp), or
// the operation is a special one that the emulator computes from the instruction word (stxsd, stxssp, lfdp, stfdp, mtfsfi,
// cbcdtd: dynamic/ppcvec.ts).
//  - DS-form vector loads and stores of the Power ISA 3.0 (lxsd, lxssp, stxsd, stxssp): the displacement is DS × 4, printed DS;
//  - DQ-form (lxv, stxv): DQ × 16, printed DQ;
//  - lfdp, stfdp: “f4,r1,0x4” for f4,0x10(r1) (DS printed alone, after the base register);
//  - mtfsfi: U is bits 16–19 and W bit 15, the grammar prints bits 17–20 and bit 16 (mtfsfi 7,1 printed 0x7,0x2);
//  - cbcdtd: the operands in the order of the encoding (RS, RA) instead of the instruction's (RA, RS), as cdtbcd prints them.
//
// The p-code, in both readers (ppcFixes: the decoder, and the grammar of the decompiler engine): what the code analysis and
// the decompilers read. The emulator computes these instructions itself and does not depend on it.
//  - lbarx, lharx: the address written into RA, RA read when RA is 0, and a doubleword loaded; now (RA|0) + RB in a
//    temporary, the byte or halfword zero-extended, the reservation noted as lwarx (EH = 1) and ldarx note it;
//  - lwarx (EH = 0): the reservation not noted, while stwcx. stores only when there is one;
//  - stxvw4x: the vector stored as one 16-byte value, its words in reverse order in little-endian; now four words in order;
//  - vextractub, vextractuh, vextractuw: shifted by 16 bits a byte instead of 8; these and vextractd: the element placed
//    in doubleword 1 of the result instead of doubleword 0;
//  - vmsumudm: the two low words multiplied (32 bits by 32) instead of the two doublewords;
//  - fctid, fctiw (and their record forms): converted toward zero, as fctidz and fctiwz; p-code has no conversion in the
//    current rounding mode, so the value is rounded to the nearest integer first, the mode the processor starts in;
//  - bcl 20,31,x (the address of the code read through the link register): a jump for every distance, not only for the next
//    instruction;
//  - mffscdrni read at the place of mffscdrn, mffsl with its number five bits too low (neither decoded where it is), DRN taken
//    from bits 29 to 31 counted from the wrong end; mffsce, mffscrn, mffscrni… in one form, that the decompiler shows by name.
import { kit, type Grammar, type Op } from './fixarm.ts';

const hex = (d: number): string => (d < 0 ? `-0x${(-d).toString(16)}` : `0x${d.toString(16)}`);
const signed = (v: number, bits: number): number => (v << (32 - bits)) >> (32 - bits);

/** Sets the corrections on the decoder's constructors (retext, pieces) and returns their list. */
export function ppcText(syms: any[], s: { bigEndian: boolean }): string[] {
  const root = syms.find((x) => x?.name === 'instruction' && x.ctors && x.tree); if (!root) return [];
  const text = (c: any): string => c.pieces.map((p: any) => (typeof p === 'string' ? p : `<${c.operands[p]?.name}>`)).join('');
  /** The instruction word, as the ISA writes it. */
  const word = (w: any): number => { const b = w.ctx.buf as Uint8Array, o = w.point.offset as number; return (s.bigEndian ? (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3] : b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; };
  const base = (x: number): string => { const a = (x >>> 16) & 31; return a ? `r${a}` : '0'; };
  const done = new Set<string>();
  for (const c of root.ctors) {
    const t = text(c), m = /^(\w+) /.exec(t)?.[1] ?? '';
    if (/^(?:lxsd|lxssp|stxsd|stxssp) <\w+>,<DSs>\(<RA_OR_ZERO>\)$/.test(t)) {
      c.retext = (mn: string, b: string, w: any) => [mn, b.replace(/,-?0x[0-9a-f]+\(/, `,${hex(signed((word(w) >>> 2) & 0x3fff, 14) * 4)}(`)];
      done.add('text: lxsd, lxssp, stxsd, stxssp: the displacement DS × 4');
    } else if (/^(?:lxv|stxv) <\w+>,<DQs>\(<RA_OR_ZERO>\)$/.test(t)) {
      c.retext = (mn: string, b: string, w: any) => [mn, b.replace(/,-?0x[0-9a-f]+\(/, `,${hex(signed((word(w) >>> 4) & 0xfff, 12) * 16)}(`)];
      done.add('text: lxv, stxv: the displacement DQ × 16');
    } else if (/^(?:lfdp|stfdp) <\w+>,<(?:A|RA_OR_ZERO)>,<DS>$/.test(t)) {
      c.retext = (mn: string, b: string, w: any) => { const x = word(w); return [mn, `${b.split(',')[0]},${hex(signed((x >>> 2) & 0x3fff, 14) * 4)}(${base(x)})`]; };
      done.add('text: lfdp, stfdp: displacement DS × 4 before the base register');
    } else if (m === 'mtfsfi') {
      c.retext = (mn: string, _b: string, w: any) => { const x = word(w); return [mn, `${hex((x >>> 23) & 7)},${hex((x >>> 12) & 15)}${(x >>> 16) & 1 ? ',1' : ''}`]; };
      done.add('text: mtfsfi: U from bits 16–19, W from bit 15');
    } else if (t === 'cbcdtd <S>,<A>') {
      const i = c.pieces.indexOf(c.operands.findIndex((o: any) => o.name === 'S')), j = c.pieces.indexOf(c.operands.findIndex((o: any) => o.name === 'A'));
      if (i >= 0 && j >= 0) { c.pieces = [...c.pieces]; [c.pieces[i], c.pieces[j]] = [c.pieces[j], c.pieces[i]]; done.add('text: cbcdtd: RA, RS'); }
    }
  }
  return [...done];
}

/** The corrections of the p-code, made on either reader of a grammar; returns their list (“error:…” for one that failed). */
export function ppcFixes(g: Grammar): string[] {
  const done: string[] = [];
  const { find, fix, P, K, T, pairs, place, move, withBits, builds } = kit(g, done), before = () => true as const;
  const is = (v: unknown, k: number) => g.isOperand(v, k), mn = (ci: number) => g.text(ci).split(' ')[0];
  const rs = g.registerPlace('r0')?.size ?? 8;
  // the reservation, as ldarx notes it: RESERVE, RESERVE_LENGTH, RESERVE_ADDRESS (none in the grammars without them)
  const reserve = (n: number, ea: unknown): Op[] => {
    const r = g.register('RESERVE'), l = g.register('RESERVE_LENGTH'), a = g.register('RESERVE_ADDRESS');
    return r && l && a && g.registerPlace('RESERVE_ADDRESS')?.size === g.size(ea) ? [P('COPY', r, K(1, 1)), P('COPY', l, K(n, 1)), P('COPY', a, ea)] : [];
  };
  const writes = (ops: Op[], n: string) => { const r = g.register(n); return !!r && ops.some((o) => o.out && g.same(o.out, r)); };
  fix('ppc:larx', () => {
    for (const ci of find(/^l[bh]arx </)) {
      const ops = g.ops(ci), [add, ld] = ops, n = mn(ci) === 'lbarx' ? 1 : 2;
      if (ops.length !== 2 || add.code !== 'INT_ADD' || !is(add.out, 1) || !is(add.ins[0], 1) || !is(add.ins[1], 2) || ld.code !== 'LOAD' || !is(ld.out, 0) || !is(ld.ins[1], 1)) continue;
      if (!g.hasTable('RA_OR_ZERO') || !g.setOperand(ci, 1, 'RA_OR_ZERO')) throw new Error(`${g.text(ci)}: RA_OR_ZERO`);
      const ea = T(0, rs), v = T(1, n);
      g.setOps(ci, [P('BUILD', null, K(1, 4)), P('INT_ADD', ea, add.ins[0], add.ins[1]), ...reserve(n, ea), P('LOAD', v, ld.ins[0], ea), P('INT_ZEXT', ld.out, v)]);
      done.push(`p-code: ${mn(ci)}: (RA|0) + RB in a temporary, ${n === 1 ? 'a byte' : 'a halfword'} loaded, the reservation noted`);
    }
    for (const ci of find(/^lwarx <\w+>,<RA_OR_ZERO>,<B>$/)) {
      const ops = g.ops(ci), k = ops.findIndex((o) => o.code === 'INT_ADD' && is(o.ins[0], 1) && is(o.ins[1], 2));
      if (k < 0 || writes(ops, 'RESERVE') || !ops.some((o) => o.code === 'LOAD' && g.same(o.ins[1], ops[k].out))) continue;
      const r = reserve(4, ops[k].out); if (!r.length) continue;
      ops.splice(k + 1, 0, ...r); g.setOps(ci, ops); done.push('p-code: lwarx (EH = 0): the reservation noted');
    }
  });
  fix('ppc:stxvw4x', () => {
    for (const ci of find(/^stxvw4x </)) {
      const ops = g.ops(ci), st = ops[ops.length - 1], add = ops[ops.length - 2];
      if (st?.code !== 'STORE' || !is(st.ins[2], 0) || add?.code !== 'INT_ADD' || !g.same(st.ins[1], add.out)) continue;
      const a = g.size(add.out) ?? rs, out = ops.slice(0, -1);
      // word i (word 0 the most significant) at EA + 4i, in the byte order of the processor
      for (let i = 0; i < 4; i++) { const at = i ? T(i, a) : add.out; if (i) out.push(P('INT_ADD', at, add.out, K(4 * i, a))); out.push(P('STORE', null, st.ins[0], at, g.operandPiece(0, 12 - 4 * i, 4, 16))); }
      g.setOps(ci, out); done.push('p-code: stxvw4x: four words, word 0 first');
    }
  });
  fix('ppc:vextract', () => {
    for (const ci of find(/^vextract(?:u[bhw]|d) </)) {
      const ops = g.ops(ci), mul = ops.find((o) => o.code === 'INT_MULT'), and = ops[ops.length - 1], d = mn(ci) === 'vextractd';
      if (!mul || and?.code !== 'INT_AND' || !is(and.out, 0)) continue;
      const k = mul.ins.findIndex((x) => g.value(x) === (d ? 8 : 16)); if (k < 0) continue;
      if (!d) mul.ins[k] = K(8, g.size(mul.ins[k]) ?? 4);
      const out = and.out, t = T(0, 16); and.out = t; ops.push(P('INT_LEFT', out, t, K(64, 4)));
      g.setOps(ci, ops); done.push(`p-code: ${mn(ci)}: ${d ? '' : '8 bits a byte, '}the element in doubleword 0`);
    }
  });
  fix('ppc:vmsumudm', () => {
    for (const ci of find(/^vmsumudm </)) {
      const ops = g.ops(ci), z = ops.filter((o) => o.code === 'INT_ZEXT' && g.pieceOf(o.ins[0])?.size === 4), at = z.map((o) => g.pieceOf(o.ins[0])!.at);
      if (z.length !== 4 || at.join() !== '0,0,4,4') continue;
      for (const o of z) { const p = g.pieceOf(o.ins[0])!; o.ins[0] = g.operandPiece(p.k, p.at ? 8 : 0, 8, 16); }
      g.setOps(ci, ops); done.push('p-code: vmsumudm: the doublewords multiplied');
    }
  });
  fix('ppc:fcti', () => {
    for (const ci of find(/^fcti[dw]u?\.? </)) {
      const ops = g.ops(ci), k = ops.findIndex((o) => o.code === 'TRUNC' && is(o.ins[0], 1)); if (k < 0) continue;
      const r = T(0, 8); ops.splice(k, 1, P('ROUND', r, ops[k].ins[0]), P('TRUNC', ops[k].out, r));
      g.setOps(ci, ops); done.push(`p-code: ${mn(ci)}: rounded to the nearest integer before the conversion`);
    }
  });
  fix('ppc:bcl', () => {
    // bl <addressBD>: LR = the next instruction, then a jump; its pattern asks for a distance of 4
    const c = find(/^bl <addressBD>$/).filter((i) => g.ops(i).some((o) => o.code === 'BRANCH')); if (c.length !== 1) return;
    const l = pairs(c[0]); if (l.length !== 1) throw new Error('bl'); const free: [number, number][] = Array.from({ length: 14 }, (_, i): [number, number] => [2 + i, -1]);
    const d = g.clone(c[0], ''); place(d, withBits(l[0].pat, [...free, ...[16, 17, 18, 19, 20].map((k): [number, number] => [k, 1])]), before); done.push('p-code: bcl 20,31: a jump that sets LR');
  });
  fix('ppc:mffs', () => {
    const base = find(/^mffs <fD>$/)[0], drn = g.register('fp_drn'); if (base === undefined || !drn) return;
    const engine = 'fixed' in g, R = (n: string) => g.register(n), [acc, one, src] = [T(0, 8), T(1, 8), T(2, 8)]; let n = 0;
    const CONTROL: [string, number][] = [['ve', 7], ['oe', 6], ['ue', 5], ['ze', 4], ['xe', 3], ['ni', 2], ['rn0', 1], ['rn1', 0]], STATUS: [string, number][] = [['fr', 18], ['fi', 17], ['c', 16], ['cc0', 15], ['cc1', 14], ['cc2', 13], ['cc3', 12]];
    const gather = (l: [string, number][]): Op[] => [P('INT_ZEXT', acc, drn), P('INT_LEFT', acc, acc, K(32, 4)), ...l.flatMap(([m, k]) => [P('INT_ZEXT', one, R(`fp_${m}`)), P('INT_LEFT', one, one, K(k, 4)), P('INT_OR', acc, acc, one)])];
    const put = (k: number, mask: number, reg: string): Op[] => [P('INT_RIGHT', one, src, K(k, 4)), P('INT_AND', one, one, K(mask, 8)), P('SUBPIECE', R(reg), one, K(0, 4))], rn = () => [...put(1, 1, 'fp_rn0'), ...put(0, 1, 'fp_rn1')];
    // number of the instruction (bits 20 to 16) and its operand: a register, or 3 or 2 bits from bit 11
    for (const [name, sel, kind] of [['mffsce', 1, ''], ['mffscdrn', 20, 'fB'], ['mffscdrni', 21, 'DRM'], ['mffscrn', 22, 'fB'], ['mffscrni', 23, 'RM'], ['mffsl', 24, '']] as const) {
      const c = find(new RegExp(`^${name} <`))[0]; if (c === undefined) continue;
      const names = g.operandNames(c), D = g.operand(names.findIndex((x) => /^f[DT]$/.test(x)), 8), k = names.indexOf(kind); if (kind && k < 0) throw new Error(name);
      const B: Op[] = !kind ? [] : [kind === 'fB' ? P('COPY', src, g.operand(k, 8)) : P('INT_ZEXT', src, g.operand(k, 1))];
      if (engine) g.setOps(c, [...builds(c), ...B, P('CALLOTHER', D, g.userop(name), ...(kind ? [src] : []))]);
      else if (name !== 'mffsce') g.setOps(c, [...builds(c), ...B, ...gather(name === 'mffsl' ? [...STATUS, ...CONTROL] : CONTROL), P('COPY', D, acc), ...(name === 'mffscdrn' ? put(32, 7, 'fp_drn') : name === 'mffscdrni' ? put(0, 7, 'fp_drn') : /rni?$/.test(name) ? rn() : [])]);
      const free = kind === 'fB' ? 5 : kind === 'DRM' ? 3 : kind === 'RM' ? 2 : 0;
      move(c, (p) => [withBits(p, [...[0, 1, 2, 3, 4].map((i): [number, number] => [16 + i, (sel >> i) & 1]), ...[0, 1, 2, 3, 4].map((i): [number, number] => [11 + i, i < free ? -1 : 0])])], before); n++;
    }
    if (n) done.push('mffsce, mffscdrn, mffscdrni, mffscrn, mffscrni, mffsl: where the Power ISA puts them');
  });
  return [...new Set(done)];
}
