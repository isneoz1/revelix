// SuperH SH-4 and SH-4A: the floating-point unit of the published grammar (Ghidra 12.2), corrected where it is read, in
// both readers (the decoder, and the grammar of the decompiler engine).
//
// Two bits of FPSCR give the instructions their meaning: PR (single or double precision) and SZ (moves of 4 or 8 bytes).
// The grammar tests them inside each instruction, so that nothing can be read without their value. Here they are two bits
// of the context, FP_PR and FP_SZ, which the analysis follows from instruction to instruction: “fadd dr2,dr4” and
// “fadd fr2,fr4” are two instructions, and so are “fmov.d” and “fmov.s”.
//
//  - fschg, fpchg changed the register FPSCR but not the bits that the other instructions read (FPSCR_SZ, FPSCR_PR);
//    frchg did not exchange the two banks of registers;
//  - fipr, ftrv read memory at the number of the register in place of the registers;
//  - fmac, fipr, ftrv, fsca, fsrra did nothing in double precision (undefined there: read as what they are);
//  - fmov frm,@(r0,rn) has the name of the other stores, fmov.s.
import { insBit, kit, setBit, type Grammar, type Op, type Pat } from './fixarm.ts';

export function sh4Fixes(g: Grammar): string[] {
  const done: string[] = [], { find, pairs, place, fix, P, K, R, idx } = kit(g, done);
  const note = (s: string) => { const t = `sh-4: ${s}`; if (!done.includes(t)) done.push(t); };
  const one = (re: RegExp): number => { const l = find(re); if (l.length !== 1) throw new Error(`${re.source}: ${l.length} constructors`); return l[0]; };
  const PR = 0, SZ = 1, before = () => true as const;
  /** Bit k of an instruction (16 bits) in a pattern. */
  const at = (k: number) => insBit(k + (g.big ? 16 : 0), false, g.big);
  const ins = (p: Pat, l: [number, number][]): Pat => ({ ctx: p.ctx, ins: l.reduce((b, [k, v]) => setBit(b, at(k), v as 0 | 1), p.ins) });
  const mode = (p: Pat, which: number, v: 0 | 1): Pat => ({ ctx: setBit(p.ctx, which, v), ins: p.ins });
  const plain = (l: Op[]) => l.filter((o) => o.code !== 'LABEL' && o.code !== 'BRANCH' && o.code !== 'CBRANCH');

  fix('sh4:modes', () => {
    g.addContext('FP_PR', PR); g.addContext('FP_SZ', SZ);
    /** The two meanings of constructor c: the operations of each, and the text of the second. */
    const split = (c: number, which: number, name: string, text: (string | number)[], even: number[]) => {
      const l = g.ops(c), i = l.findIndex((o) => o.code === 'CBRANCH'), j = l.findIndex((o) => o.code === 'BRANCH'), k = l.findIndex((o) => o.code === 'LABEL');
      if (i < 0 || j < i || k < j) throw new Error(`${g.text(c)}: not two meanings`);
      const build = l.filter((o) => o.code === 'BUILD'), pats = pairs(c).map((x) => x.pat), d = g.clone(c, name);
      g.setOps(c, [...build, ...plain(l.slice(i + 1, j))]); g.setOps(d, [...build, ...plain(l.slice(k + 1))]); g.setPieces(d, [name, ' ', ...text]);
      for (const p of pats) place(d, mode(ins(p, even.map((b): [number, number] => [b, 0])), which, 1), before);
    };
    for (const n of ['fadd', 'fsub', 'fmul', 'fdiv', 'fcmp/eq', 'fcmp/gt']) {
      const c = one(new RegExp(`^${n} <FRM`)), names = g.operandNames(c), m = names.findIndex((x) => /^DRM/.test(x)), r = names.findIndex((x) => /^DRN/.test(x)); if (m < 0 || r < 0) throw new Error(n);
      split(c, PR, n, [m, ',', r], [8, 4]);
    }
    for (const n of ['fabs', 'fneg', 'fsqrt']) { const c = one(new RegExp(`^${n} <FRN`)); split(c, PR, n, [g.operandNames(c).findIndex((x) => /^DRN/.test(x))], [8]); }
    { const c = one(/^float </), k = g.operandNames(c).findIndex((x) => /^DRN/.test(x)); split(c, PR, 'float', [idx(c, 'FPUL'), ',', k], [8]); }
    { const c = one(/^ftrc </), k = g.operandNames(c).findIndex((x) => /^DRN/.test(x)); split(c, PR, 'ftrc', [k, ',', idx(c, 'FPUL')], [8]); }
    note('single and double precision told apart');
    for (const c of find(/^fmov(\.s)? /)) {
      const names = g.operandNames(c), from = names.indexOf('XDRM'), to = names.indexOf('XDRN'), mem = names.findIndex((x) => /_at/.test(x)); if (from < 0 && to < 0) throw new Error(g.text(c));
      if (mem < 0) { split(c, SZ, 'fmov', [from, ',', to], []); continue; }
      g.setPieces(c, from >= 0 ? ['fmov.s', ' ', names.findIndex((x) => /^FRM/.test(x)), ',', mem] : ['fmov.s', ' ', mem, ',', names.findIndex((x) => /^FRN/.test(x))]);
      split(c, SZ, 'fmov.d', from >= 0 ? [from, ',', mem] : [mem, ',', to], []);
    }
    note('moves of 4 and 8 bytes told apart');
    // Only defined in single precision
    for (const c of [one(/^fmac /), one(/^fsrra /), one(/^fsca /)]) g.setOps(c, g.ops(c).filter((o, i, l) => { const t = l.findIndex((x) => x.code === 'CBRANCH'); return o.code === 'BUILD' || (i > t && o.code !== 'LABEL'); }));
    note('fmac, fsrra, fsca');
  });

  fix('sh4:switches', () => {
    const flip = (c: number, part: string, bit: number) => [P('INT_XOR', R(part), R(part), K(1, 1)), P('INT_XOR', R('FPSCR'), R('FPSCR'), K(2 ** bit, 4))];
    { const c = one(/^fschg/); g.setOps(c, flip(c, 'FPSCR_SZ', 20)); }
    { const c = one(/^fpchg/); g.setOps(c, flip(c, 'FPSCR_PR', 19)); }
    const swap = (from: number): Op[] => [0, 2, 4, 6, 8, 10, 12, 14].flatMap((n) => { const t = g.temp(from + n / 2, 8); return [P('COPY', t, R(`dr${n}`)), P('COPY', R(`dr${n}`), R(`xd${n}`)), P('COPY', R(`xd${n}`), t)]; });
    { const c = one(/^frchg/); g.setOps(c, [...swap(0), ...flip(c, 'FPSCR_FR', 21)]); }
    note('fschg, fpchg, frchg');
    // (the other bank through a value put in FPSCR: for the decoder, where it is computed)
    if (!('fixed' in g)) for (const c of find(/^lds(\.l)? <N_0t_fpscr/)) {
      const l = g.ops(c), old = g.temp(20, 1), same = g.temp(21, 1), k = l.findIndex((o) => o.code !== 'BUILD');
      g.setOps(c, [...l.slice(0, k), P('COPY', old, R('FPSCR_FR')), ...l.slice(k), P('INT_EQUAL', same, old, R('FPSCR_FR')), P('CBRANCH', null, g.label(0), same), ...swap(22), P('LABEL', null, K(0, 4))]);
    }
  });

  fix('sh4:vectors', () => {
    const fr = (n: number) => R(`fr${n}`), xf = (n: number) => R(`xf${n}`);
    /** Sum of the products a·b, in order. */
    const sum = (l: [unknown, unknown][], t: number): { l: Op[]; r: unknown } => {
      const ops: Op[] = []; let r: unknown = null;
      l.forEach(([a, b], i) => { const m = g.temp(t + 2 * i, 4); ops.push(P('FLOAT_MULT', m, a, b)); if (r === null) { r = m; return; } const s = g.temp(t + 2 * i + 1, 4); ops.push(P('FLOAT_ADD', s, r, m)); r = s; });
      return { l: ops, r };
    };
    const c = one(/^fipr /), pc = pairs(c).map((x) => x.pat), keep = g.ops(c).filter((o) => o.code === 'BUILD');
    const v = one(/^ftrv /), pv = pairs(v).map((x) => x.pat), keepV = g.ops(v).filter((o) => o.code === 'BUILD');
    for (let n = 0; n < 4; n++) {
      for (let m = 0; m < 4; m++) {
        const d = g.clone(c, ''), s = sum([0, 1, 2, 3].map((i): [unknown, unknown] => [fr(4 * m + i), fr(4 * n + i)]), 0);
        g.setOps(d, [...keep, ...s.l, P('COPY', fr(4 * n + 3), s.r)]);
        for (const p of pc) place(d, ins(p, [[11, n >> 1], [10, n & 1], [9, m >> 1], [8, m & 1]]), before);
      }
      const d = g.clone(v, ''), rows = [0, 1, 2, 3].map((i) => sum([0, 1, 2, 3].map((j): [unknown, unknown] => [xf(4 * j + i), fr(4 * n + j)]), 10 * i));
      g.setOps(d, [...keepV, ...rows.flatMap((s) => s.l), ...rows.map((s, i) => P('COPY', fr(4 * n + i), s.r))]);
      for (const p of pv) place(d, ins(p, [[11, n >> 1], [10, n & 1]]), before);
    }
    note('fipr, ftrv: computed on the registers');
  });
  return done;
}
