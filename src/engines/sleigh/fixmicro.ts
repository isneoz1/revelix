// micro-MIPS: errors of the published grammars (Ghidra 12.2), corrected on either reader (the decoder, and the grammar of the
// decompiler engine). Compared with the public encodings of two assemblers (facts only); where they disagree on Release 6 (jic
// and jialc, align, lsa), the published grammar and a public emulator agree with each other and are kept.
//  - Release 6: bnezc, bgec, bltc and their forms with one register, jrc16, jalrc16, movep and sel had the encodings of others;
//    jic and jialc took the number of their register for its value; bc and balc lost the upper ten bits of their distance;
//    bc1eqzc and bc1nezc tested the number of the register; dvp and evp printed it;
//  - every release: deret, eret and eretnc had no effect; cfc1 and ctc1 took a floating-point register for a control register;
//    lw16 read its distance with a sign; “b” stood at the encoding of a branch never taken;
//  - the order of the operands of addu16, bovc, bnvc and, in Release 6, min, max, maddf, sel…; the count of dsll32 and the like.
// The loads, stores and prefetches whose distance has another size in each release, and what was absent, are rows of
// mipstable.ts (sets mic, micold, mic6, mic64…).
import { bit, insBit, setBit, type Grammar, type kit, type Op, type Pat } from './fixarm.ts';

/** What fixmips.ts shares with this file. */
export interface MicroKit {
  g: Grammar; k: ReturnType<typeof kit>; xl: number; fl: number; note(s: string): void; mn(c: number): string; micro(c: number): boolean; standard(c: number): boolean;
  at(c: number, ...names: string[]): number; parts(c: number, l: [number, number][]): [number, number][]; bitsOf(p: Pat, l: [number, number][]): Pat; span(hi: number, lo: number, v: number): [number, number][]; set(c: number, ops: Op[]): void;
  /** The first place of each constructor. */ where: Map<number, Pat>;
}
/** Context bit: Release 6. */
const REL6 = 29;
/** The control registers of the floating-point unit that show parts of FCSR: [where they are in it, shift to the left when read] of each part. */
const VIEWS: Record<string, [number, number][]> = { fccr: [[0xfe000000, -24], [0x00800000, -23]], fexr: [[0x0003f07c, 0]], fenr: [[0x00000f83, 0], [0x01000000, -22]] };
const CONTROL: Record<number, string> = { 25: 'fccr', 26: 'fexr', 28: 'fenr' };

/** cfc1 and ctc1, of standard and of micro-MIPS code: the views of FCSR read and written in it, the others by their number. */
export function controlMoves(h: MicroKit): void {
  const { g, k: { find, pairs, place, fix, P, K, T, R } } = h, fcsr = () => R('fcsr');
  fix('mips:cfc1', () => {
    for (const mic of [false, true]) for (const name of ['cfc1', 'ctc1']) {
      const l = find(new RegExp(`^${name} `)).filter((c) => (mic ? h.micro(c) : h.standard(c))); if (!l.length) continue;
      // the register of the unit in bits 15:11 (20:16 in micro-MIPS)
      const lo = mic ? 16 : 11, generic = mic ? l[0] : l.find((c) => g.operandNames(c).includes('fs_unk')), known = l.find((c) => g.operandNames(c).includes('fs_fcr')); if (generic === undefined || !mic && known === undefined) throw new Error(name);
      const pat = pairs(generic)[0].pat, number = g.operandNames(generic).findIndex((n) => /^(?:fs_unk|mic_fs)$/.test(n)), reg = 1 - number, from = (p: Pat, n: number): Pat => h.bitsOf(p, h.span(lo + 4, lo, n));
      const get = (ops: Op[], v: unknown): Op[] => [...ops, P(h.xl === 8 ? 'INT_SEXT' : 'COPY', g.operand(reg), v)], low = () => (h.xl === 8 && !mic ? g.operandPiece(reg, 0, 4, 8) : g.operand(reg));
      // a view of FCSR, or FCSR itself, by name
      const make = (n: number, reader: string): void => {
        const c = g.clone(generic, name), parts = VIEWS[reader]; h.where.set(c, from(pat, n)); g.setPieces(c, [name, ' ', reg, ', ', reader]); g.field(c, number, 'number', h.parts(generic, [[lo, 5]]));
        if (!parts) { h.set(c, name === 'cfc1' ? get([], fcsr()) : [P('COPY', fcsr(), low())]); place(c, from(pat, n)); return; }
        const ops: Op[] = []; let v: unknown = null, i = 0;
        if (name === 'cfc1') {
          for (const [mask, sh] of parts) { const a = T(i++, 4), b = T(i++, 4); ops.push(P('INT_AND', a, fcsr(), K(mask >>> 0, 4)), sh ? P('INT_RIGHT', b, a, K(-sh, 4)) : P('COPY', b, a)); if (v) { const o = T(i++, 4); ops.push(P('INT_OR', o, v, b)); v = o; } else v = b; }
          h.set(c, get(ops, v));
        } else {
          const all = parts.reduce((m, [x]) => (m | x) >>> 0, 0), keep = T(i++, 4); ops.push(P('INT_AND', keep, fcsr(), K(~all >>> 0, 4))); v = keep;
          for (const [mask, sh] of parts) { const a = T(i++, 4), b = T(i++, 4), o = T(i++, 4); ops.push(sh ? P('INT_LEFT', a, low(), K(-sh, 4)) : P('COPY', a, low()), P('INT_AND', b, a, K(mask >>> 0, 4)), P('INT_OR', o, v, b)); v = o; }
          h.set(c, [...ops, P('COPY', fcsr(), v)]);
        }
        place(c, from(pat, n));
      };
      if (known !== undefined) for (const e of pairs(known)) e.leaf.remove(e.k);
      if (mic) {
        g.field(generic, number, 'number', h.parts(generic, [[lo, 5]])); const op = g.userop(name === 'cfc1' ? 'getCopControlWord' : 'setCopControlWord');
        h.set(generic, name === 'cfc1' ? get([P('CALLOTHER', T(0, 4), op, K(1, 1), g.operand(number, 4))], T(0, 4)) : [P('CALLOTHER', null, op, K(1, 1), g.operand(number, 4), low())]);
      }
      for (const [n, v] of Object.entries(CONTROL)) make(Number(n), v); make(31, 'fcsr'); h.note('cfc1, ctc1: fccr, fexr and fenr are parts of fcsr');
    }
  });
}

const GPR = ['zero', 'at', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3', 't0', 't1', 't2', 't3', 't4', 't5', 't6', 't7', 's0', 's1', 's2', 's3', 's4', 's5', 's6', 's7', 't8', 't9', 'k0', 'k1', 'gp', 'sp', 's8', 'ra'], NUM = GPR.map((_, i) => `$${i}`);
/** The registers of another thread in standard code: as the assembler writes them, their number and not the value of a register of this thread; cttc1 read its field elsewhere. */
export function threadMoves(h: MicroKit): void {
  const { g, k: { find, pairs, place, fix } } = h; if (!find(/^mftgpr /).length) return;
  fix('mips:threads', () => {
    // (mftc0 took no notice of a bit that makes it another instruction)
    const c0 = find(/^m[ft]t(?:c0 |<R[td]DSP>)/).filter(h.standard).flatMap((c) => pairs(c).map((e) => ({ c, e }))); for (const { c } of c0) for (const e of pairs(c)) e.leaf.remove(e.k); for (const { c, e } of c0) place(c, h.bitsOf(e.pat, [[4, 0]]));
    const DSP = NUM.map((_, n) => (n === 16 || n < 16 && (n & 3) < 3 ? (n >> 2 && n < 16 ? `, ac${n >> 2}` : '') : null)), FCR = NUM.map((n, i) => ({ 0: 'fir', 25: 'fccr', 26: 'fexr', 28: 'fenr', 31: 'fcsr' })[i] ?? n), FCRS = FCR.map((n) => (n[0] === 'f' ? `thread_${n}` : null));
    for (const c of find(/^(?:m[ft]t|c[ft]tc1|fork )/).filter(h.standard)) {
      const n = h.mn(c), from = /^.ft/.test(n), lo = from ? 16 : 11, names = g.operandNames(c), own = names.indexOf(from ? 'RD' : 'RTsrc');
      const extra = (l: (string | null)[], id: string, at = lo): number => { const k = names.length; g.field(c, k, 'number', [[at, 5]]); if (l.length) { g.nameList(`${id}_${at}`, l, at, 5); if (!g.setOperand(c, k, `${id}_${at}`)) throw new Error(id); } return k; };
      if (n === 'fork') { const k = extra(GPR, 'number', 11), l = g.ops(c), o = l.find((x) => x.code === 'CALLOTHER')!; o.ins[1] = g.operand(k, 4); g.setOps(c, l); g.setPieces(c, ['fork', ' ', k, ', ', names.indexOf('RSsrc'), ', ', names.indexOf('RTsrc')]); }
      else if (/^m[ft]tr$/.test(n)) {
        const k = extra([], ''), l = g.ops(c), o = l.find((x) => x.code === 'CALLOTHER')!, v = ['bit5', 'sel', 'h'].map((x) => g.operand(names.indexOf(x), 1)); o.ins = [o.ins[0], g.operand(k, 4), ...(from ? [] : [g.operand(own)]), ...v]; g.setOps(c, l);
        g.setPieces(c, [n, ' ', own, ', ', k, ...['bit5', 'sel', 'h'].flatMap((x): (string | number)[] => [', ', names.indexOf(x)])]);
      } else if (/c0$/.test(n)) { const s = names.indexOf('sel'); g.setPieces(c, [n, ' ', own, ', ', extra(NUM, 'cop'), ...(s < 0 ? [] : [', ', s])]); }
      else if (/^c/.test(n)) { if (!from) { g.registerList('fcrthread', FCRS, 11, 5); if (!g.setOperand(c, names.indexOf('FCRthread'), 'fcrthread')) throw new Error('fcrthread'); } g.setPieces(c, [n, ' ', own, ', ', extra(FCR, 'fcr')]); }
      else if (/gpr$/.test(n)) g.setPieces(c, [n, ' ', own, ', ', extra(GPR, 'number')]);
      else if (/c1$/.test(n)) g.setPieces(c, [n, ' ', own, ', ', extra(GPR.map((_, i) => `f${i}`), 'fnumber')]);
      else {
        // (number 16 is the control register of the DSP module)
        g.addRegister('thread_DSPControl', h.xl === 8 ? 0x35b0 : 0x3460, h.xl); const l = `threaddsp_${lo}`; g.registerList(l, NUM.map((_, i) => (i === 16 ? 'thread_DSPControl' : i < 16 && (i & 3) < 3 ? `thread_${['lo', 'hi', 'acx'][i & 3]}${i >> 2}` : null)), lo, 5); if (!g.setOperand(c, names.findIndex((x) => /mtdsp$/.test(x)), l)) throw new Error(l);
        const p = g.pieces(c), i = p.indexOf(own); if (i < 0) throw new Error(g.text(c)); g.setPieces(c, [...p.slice(0, i + 1), extra(DSP, 'accnumber')]); }
      h.note('mftr, mttr, mftc0, mftgpr, fork…: the registers of the other thread by their numbers; cttc1: its register');
    }
  });
}

/** Standard code: rdhwr of any register, with any select; the atomic instructions of a draft of Release 6 that took the encodings of others. */
export function standardFixes(h: MicroKit): void {
  const { g, k: { find, pairs, place, fix } } = h;
  fix('mips:rdhwr', () => {
    const l = find(/^rdhwr <RT>, <rd_hw>/); for (const c of l) for (const e of pairs(c)) e.leaf.remove(e.k);
    for (const c of l) { place(c, h.bitsOf({ ctx: { m: [0x40], v: [0] }, ins: { m: [], v: [] } }, [...h.span(31, 21, 0b01111100000), ...h.span(10, 9, 0), ...(g.operandNames(c).length > 2 ? [] : h.span(8, 6, 0)), ...h.span(5, 0, 0x3b)])); h.note('rdhwr: any register, any select'); }
  });
  fix('mips:drafts', () => { for (const c of find(/^(?:llx|lldx|scx|sdcx|scdx) </).filter(h.standard)) { for (const e of pairs(c)) e.leaf.remove(e.k); h.note('llx, scx, lldx, scdx: of a draft, removed (llwp, scwp and st.d have their encodings)'); } });
}

/** Jumps through a register, in standard and in micro-MIPS code: one that writes its return address to register zero is no call, and
 *  through ra they return. */
export function registerJumps(h: MicroKit): void {
  const { g, k: { find, pairs, place, fix } } = h;
  fix('mips:returns', () => {
    for (const c of find(/^(?:jr|jalrs?|jalrc|jic|jrcaddiusp)(?:\.hb)? </)) {
      const l = g.ops(c), last = l[l.length - 1], names = g.operandNames(c), mic = h.micro(c); if (!mic && !h.standard(c) || !/^(?:BRANCH|CALL)IND$/.test(last?.code ?? '')) continue;
      if (h.mn(c) === 'jrcaddiusp') { last.code = 'RETURN'; g.setOps(c, l); h.note('jrcaddiusp: a return'); continue; }
      const link = names.findIndex((n) => /^(?:RD|mic_rt32_5)$/.test(n)), jic = h.mn(c) === 'jic', call = last.code === 'CALLIND'; if (call && link < 0 || !names.some((n) => (mic ? n === 'mic_rs32_0' || jic && n === 'mic_rt32_0' : n === 'RSsrc'))) continue;
      if (mic && /^jalr(?:\.hb)?$/.test(h.mn(c))) continue; // (jr is there)
      /** A copy of the instruction with another end, at its places with the bits given (standard code of Release 6 has jr there already). */
      const copy = (code: string, bits: [number, number][]): void => {
        const pats = pairs(c).map((e) => h.bitsOf(call && !mic ? { ctx: setBit(e.pat.ctx, REL6, 0), ins: e.pat.ins } : e.pat, bits)), d = g.clone(c, ''), o = g.ops(d).filter((x) => !(call && x.out && g.isOperand(x.out, link))); o[o.length - 1] = { ...o[o.length - 1], code }; g.setOps(d, o); h.where.set(d, pats[0]); for (const p of pats) place(d, p);
      };
      // (in standard code bit 10 makes them jr.hb and jalr.hb)
      const own: [number, number][] = !mic && !jic && !h.mn(c).endsWith('.hb') ? [[10, 0]] : [], none = [...own, ...(call ? h.span(mic ? 25 : 15, mic ? 21 : 11, 0) : [])], ra = h.span(mic ? 20 : 25, mic ? 16 : 21, 31);
      if (call) copy('BRANCHIND', none); copy('RETURN', [...none, ...ra, ...(jic ? h.span(15, 0, 0) : [])]); h.note('jr.hb, jic, jalr zero…: a return through ra, a jump otherwise');
    }
  });
  fix('mips:rfe', () => {
    // (that encoding is tlbgp, of the virtualization module, in later processors)
    for (const c of find(/^rfe$/).filter(h.standard)) for (const e of pairs(c)) { e.leaf.remove(e.k); if (h.xl === 4) place(c, { ctx: setBit(e.pat.ctx, REL6, 0), ins: e.pat.ins }); h.note('rfe: of the first processors only'); }
  });
}

export function microFixes(h: MicroKit): void {
  const { g, k: { find, pairs, place, restrict, fix, P, K } } = h, mics = (re: RegExp) => find(re).filter(h.micro); if (!mics(/^addiupc /).length) return;
  /** The places of constructor c changed: all taken out before the new ones go in. */
  const put = (c: number, f: (p: Pat) => Pat) => { const l = pairs(c); for (const e of l) e.leaf.remove(e.k); for (const e of l) place(c, f(e.pat)); };
  const release = (p: Pat, v: 0 | 1): Pat => ({ ctx: setBit(p.ctx, REL6, v), ins: p.ins });
  const opcode = (p: Pat): number => { let v = 0; for (let k = 31; k >= 26; k--) v = v * 2 + Math.max(0, bit(p.ins, insBit(k, true, g.big))); return v; };
  /** Bits of an instruction of 16 bits. */
  const short = (p: Pat, hi: number, lo: number, v: number): Pat => ({ ctx: p.ctx, ins: h.span(hi, lo, v).reduce((b, [k, x]) => setBit(b, insBit(k + (g.big ? 16 : 0), false, g.big), x as 0 | 1), p.ins) });
  const shown = (c: number): number[] => g.pieces(c).filter((p): p is number => typeof p === 'number');
  const order = (c: number, l: number[]) => g.setPieces(c, [g.pieces(c)[0], ' ', ...l.flatMap((k, i): (string | number)[] => (i ? [', ', k] : [k]))]);

  fix('mips:micro branches', () => {
    const TO: Record<number, number> = { 0b010100: 0b101000, 0b111001: 0b111101, 0b110001: 0b110101 };
    for (const c of mics(/^b\w+c </)) {
      const p = pairs(c)[0]?.pat; if (!p || bit(p.ctx, REL6) !== 1) continue; const to = TO[opcode(p)]; if (to === undefined) continue;
      put(c, (q) => h.bitsOf(q, h.span(31, 26, to))); h.note('bnezc, bgec, bltc… of micro-MIPS: their encodings');
    }
    const far = mics(/^(?:bc|balc) <Rel26_mic>$/), t = far.length ? g.sub('Rel26_mic') : null;
    if (t) {
      for (const c of far) { g.field(c, 0, 'target', h.parts(c, [[0, 26]])); if (!g.setOperand(c, 0, 'Rel26_mic')) throw new Error('Rel26_mic'); }
      t.field(0, t.operandNames(0).indexOf('reloc'), 'reloc', h.parts(far[0], [[0, 26]]), { signed: true, shift: 1, plus: 4, rel: true }); h.note('bc, balc of micro-MIPS: the 26 bits of their distance');
    }
    for (const c of mics(/^(?:jic|jialc) <mic_rt32_0>/)) { if (!g.setOperand(c, h.at(c, 'mic_rt32_0'), 'mic_rs32_0')) throw new Error('mic_rs32_0'); h.note('jic, jialc of micro-MIPS: the value of their register'); }
    for (const c of mics(/^bc1(?:eq|ne)zc </)) {
      const k = h.at(c, 'mic_ft_0'), l = g.ops(c), o = l.find((x) => x.code === 'INT_AND' && g.isOperand(x.ins[0], k)); if (!o) throw new Error('bc1eqzc');
      if (!g.setOperand(c, k, 'mic_fs')) throw new Error('mic_fs'); o.ins[0] = g.operandPiece(k, 0, 1, h.fl); g.setOps(c, l); h.note('bc1eqzc, bc1nezc of micro-MIPS: the value of their register');
    }
    for (const c of mics(/^b <Rel16_mic>$/)) { put(c, (p) => (opcode(p) === 0b010000 ? h.bitsOf(p, h.span(25, 21, 0b00010)) : p)); h.note('b of micro-MIPS: bgez zero, not bltz zero'); }
    for (const c of mics(/^b[on]vc </)) { const [a, b, to] = shown(c); order(c, [b, a, to]); h.note('bovc, bnvc of micro-MIPS: the order of their registers'); }
  });
  fix('mips:micro short', () => {
    for (const [re, v] of [[/^jrc16 /, 0b00011], [/^jalrc16 /, 0b01011]] as const) for (const c of mics(re)) { if (bit(pairs(c)[0].pat.ctx, REL6) !== 1) continue; put(c, (p) => short(p, 4, 0, v)); h.note('jrc16, jalrc16: their encodings'); }
    for (const c of mics(/^movep </)) {
      const [old] = pairs(c).map((e) => e.pat), later = short(short({ ctx: setBit(old.ctx, REL6, 1), ins: { m: [], v: [] } }, 15, 10, 0b010001), 2, 2, 1); restrict(c, (q) => [release(q, 0)]);
      // the second source: bits 6:4, or 0 for register zero; the first: bits 3, 1 and 0 in Release 6 (one constructor for each half of them, and for zero)
      const to = [0, 1].map((k) => g.operand(k)), FIRST = [['zero', 's1', 'v0', 'v1'], ['s0', 's2', 's3', 's4']];
      const make = (p: Pat, half: number, none: boolean, last: boolean): void => {
        const n = g.clone(c, 'movep'), two = !none && half >= 0; if (two) { const id = `movep${half}`; g.registerList(id, FIRST[half], 0, 2, 2); if (!g.setOperand(n, 2, id)) throw new Error(id); }
        g.setPieces(n, ['movep', ' ', 0, ', ', 1, ', ', none ? 'zero' : 2, ', ', last ? 'zero' : 3]); h.set(n, [P('COPY', to[0], none ? K(0, h.xl) : g.operand(2)), P('COPY', to[1], last ? K(0, h.xl) : g.operand(3))]); h.where.set(n, p); place(n, p, () => true);
      };
      make(short(release(old, 0), 6, 4, 0), -1, false, true);
      for (const half of [0, 1]) for (const none of half ? [false] : [false, true]) for (const last of [false, true]) { let p = short(later, 3, 3, half); if (none) p = short(p, 1, 0, 0); if (last) p = short(p, 6, 4, 0); make(p, half, none, last); }
      h.note('movep: its encoding in Release 6');
    }
    for (const c of mics(/^lw16 .*EXT_CODE4D/)) {
      const t = g.sub('EXT_CODE4D'); if (!t) throw new Error('EXT_CODE4D'); t.field(0, t.operandNames(0).indexOf('mic_code4s'), 'mic_code4', [[0, 4]], { len: 2 }); h.note('lw16: a distance without sign'); break;
    }
    for (const c of mics(/^addu16 </)) { const [d, a, b] = shown(c); order(c, [d, b, a]); h.note('addu16: the order of its operands'); }
  });
  fix('mips:micro returns', () => {
    for (const n of ['deret', 'eret', 'eretnc']) for (const c of mics(new RegExp(`^${n}$`))) {
      const s = find(new RegExp(`^${n}$`)).find((x) => h.standard(x) && g.ops(x).length); if (g.ops(c).length || s === undefined) continue; g.setOps(c, g.ops(s)); h.note('deret, eret, eretnc of micro-MIPS: the return');
    }
  });
  fix('mips:micro r6', () => {
    for (const c of mics(/^sel\.[SD] </)) { put(c, (p) => release(p, 1)); h.note('sel.s, sel.d: in Release 6'); }
    for (const c of mics(/^(?:min|max|mina|maxa|maddf|msubf|sel|seleqz|selnez)\.[SD] <mic_ft_5>/)) { const [t, s, d] = shown(c); order(c, [d, s, t]); h.note('min, max, maddf, sel… of micro-MIPS: the order of their registers'); }
    for (const c of find(/^[de]vp <(?:RT|STYPE)>$/)) {
      const mic = h.micro(c), k = h.at(c, 'RT', 'STYPE'); if (mic) { if (!g.setOperand(c, k, 'mic_rs32_0')) throw new Error('mic_rs32_0'); put(c, (p) => release(p, 1)); }
      h.set(c, [P('CALLOTHER', g.operand(k), g.userop(h.mn(c) === 'dvp' ? 'disableProcessor' : 'enableProcessor'))]); h.note('dvp, evp: the register that receives VPControl');
    }
    // any select is written, that of register 4 (the counters) alone means something
    const rd = mics(/^rdhwr .*<micb_sel>/)[0]; if (rd !== undefined) { const p = pairs(rd)[0].pat, all: Pat = { ctx: p.ctx, ins: { m: p.ins.m.slice(), v: p.ins.v.slice() } }; for (const [b] of h.span(20, 16, 0)) { const i = insBit(b, true, g.big); all.ins.m[i >> 3] &= ~(0x80 >> (i & 7)); all.ins.v[i >> 3] &= ~(0x80 >> (i & 7)); } place(g.clone(rd, 'rdhwr'), all); h.note('rdhwr of micro-MIPS: with any select'); }
    for (const c of mics(/^bc2(?:eq|ne)zc <mic_ct>/)) { const id = `cop_${g.big ? 16 : 0}`; g.nameList(id, Array.from({ length: 32 }, (_, n) => `$${n}`), g.big ? 16 : 0, 5); if (!g.setOperand(c, h.at(c, 'mic_ct'), id)) throw new Error(id); h.note('bc2eqzc, bc2nezc: the register by its number'); }
  });
  fix('mips:micro 64', () => {
    if (h.xl !== 8) return;
    for (const c of mics(/^dext[mu]? </)) { put(c, (p) => ({ ctx: { m: p.ctx.m.map((m, i) => (i === REL6 >> 3 ? m & ~(0x80 >> (REL6 & 7)) : m)), v: p.ctx.v.map((v, i) => (i === REL6 >> 3 ? v & ~(0x80 >> (REL6 & 7)) : v)) }, ins: p.ins })); h.note('dext, dextm, dextu of micro-MIPS: before Release 6 too'); }
    for (const c of mics(/^d(?:sll|srl|sra|rotr)32 .*<SA32>/)) { const n = g.operandNames(c).length; g.field(c, n, 'sa', h.parts(c, [[11, 5]])); const k = h.at(c, 'SA32'); g.setPieces(c, g.pieces(c).map((p) => (p === k ? n : p))); h.note('dsll32…: the count as the assembler writes it'); }
  });
}
