// LoongArch (32 and 64 bits): errors of the published grammars (Ghidra 12.2), corrected where they are read, and the
// instructions of version 1.1 of the architecture that they do not have. Checked instruction by instruction against the
// definitions of the reference manual, and against the encodings of the list of the LoongArch community.
//
// The p-code, in both readers (loongFixes: the decoder, and the grammar of the decompiler engine):
//  - rotr.w, rotri.w, rotr.d, rotri.d: the part moved down shifted with its sign;
//  - slli.d, srli.d, srai.d, rotri.d: the count cut to 5 bits instead of 6;
//  - bytepick.w, bytepick.d: the parts of the two registers not moved to their places;
//  - revh.2w: the upper word shifted by 8 bits; revh.d: the register unchanged;
//  - bstrins.w, bstrins.d: the field taken at its place in the source and written at bit 0;
//  - jirl zero, rj, offset: a call; it is a jump (the second half of a far jump);
//  - sc.w, sc.d: no result; the store succeeds, 1 in rd;
//  - amswap_db.w: the old value extended by zeros; movcf2gr, movcf2fr: the rest of the destination kept;
//  - fmadd, fmsub, fnmadd, fnmsub: the number of the third source instead of the register;
//  - fcmp.cne, fcmp.sne: true for a NaN (they are the ordered comparisons);
//  - fmax, fmin, fmaxa, fmina: the second operand when either is a NaN: now operations of their own (f_max…);
//  - ftintrm, ftintrp, ftint, frint: truncated whatever the rounding; the 64-bit results of ftint….l.s cut to 32 bits;
//  - ffint.s.l: the destination read as the source;
//  - jiscr0, jiscr1: a target relative to the instruction; it is relative to a scratch register.
//  - vldrepl, xvldrepl, vstelm, xvstelm: the displacement as the instruction holds it, now in bytes.
//
// Version 1.1: llacq, screl, sc.q, amcas, amswap and amadd on bytes and halfwords, frecipe, frsqrte and their vector forms,
// vmepatmsk.
//
// The text, in the decoder alone (loongText): the syntax of the assembler. The grammar prints beq, blt, bgeu… and the atomic
// operations with their registers in another order, the vector registers as x12 and v12, the displacements as a0(0x10),
// the immediates of lu12i.w, lu32i.d, lu52i.d and addu16i.d already shifted, that of jirl not shifted, the address of a
// control register instead of its name.
import { kit, type Bits, type Grammar, type Op, type Pat } from './fixarm.ts';
import { loongCsr } from '../../native/hwregs.ts';
import { escapeRegExp } from '../../util/bin.ts';

const bytes = (v: number): number[] => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, v >>> 24];
const pattern = (mask: number, value: number): Pat => ({ ctx: { m: [], v: [] }, ins: { m: bytes(mask), v: bytes((value & mask) >>> 0) } as Bits });
const RRR = 0xffff8000, RR = 0xfffffc00;

/** The corrections of the p-code and the instructions of version 1.1, on either reader of a grammar; returns their list
 *  (“error:…” for one that failed). */
export function loongFixes(g: Grammar): string[] {
  const done: string[] = [], { find, fix, P, K, T, H, place, builds } = kit(g, done);
  const xl = g.registerPlace('a0')?.size ?? 8, f8 = (g.registerPlace('fa0')?.size ?? 8) >= 8;
  const only = (m: string): number => find(new RegExp(`^${escapeRegExp(m)}(?= |$)`))[0] ?? -1, all = (re: RegExp) => find(re), mn = (c: number) => g.text(c).split(' ')[0];
  const note = (s: string) => { if (!done.includes(`loong: ${s}`)) done.push(`loong: ${s}`); };
  const set = (c: number, ops: Op[]) => g.setOps(c, [...builds(c), ...ops]);
  const ext = (out: unknown, v: unknown, size: number, signed = true): Op => P(size === xl ? 'COPY' : signed ? 'INT_SEXT' : 'INT_ZEXT', out, v);
  const other = (name: string, out: unknown, ...ins: unknown[]): Op => P('CALLOTHER', out, g.userop(name), ...ins);

  fix('loong:shifts', () => {
    for (const c of all(/^rotri?\.[wd] /)) { const l = g.ops(c), o = l.find((x) => x.code === 'INT_SRIGHT'); if (!o) continue; o.code = 'INT_RIGHT'; g.setOps(c, l); note('rotr, rotri: the lower part shifted without the sign'); }
    for (const c of all(/^(?:s[lr][la]i|rotri)\.d /)) {
      const l = g.ops(c); let k = 0; for (const o of l) if (o.code === 'INT_AND') o.ins = o.ins.map((x) => (g.value(x) === 31 ? (k++, K(63, g.size(x) ?? 1)) : x));
      if (k) { g.setOps(c, l); note('slli.d, srli.d, srai.d, rotri.d: six bits of count'); }
    }
    for (const c of all(/^bytepick\.[wd] /)) {
      const n = mn(c).endsWith('.w') ? 4 : 8, l = g.ops(c), last = l[l.length - 1], sa = g.operand(3, 1), j = g.operand(1), k = g.operand(2); if (l.some((o) => o.code === 'INT_OR')) continue;
      const r = n === 4 && xl === 8 ? T(5, 4) : last.out;
      set(c, [P('INT_MULT', T(0, 1), sa, K(8, 1)), P('INT_SUB', T(1, 1), K(8 * n, 1), T(0, 1)), P('INT_LEFT', T(2, n), k, T(0, 1)), P('INT_RIGHT', T(3, n), j, T(1, 1)), P('INT_OR', r, T(2, n), T(3, n)), ...(r === last.out ? [] : [P('INT_SEXT', last.out, r)])]);
      note('bytepick: the end of rj above the start of rk');
    }
    for (const c of all(/^bstrins\.[wd] /)) {
      const l = g.ops(c), n = mn(c).endsWith('.w') ? 4 : 8, sub = l.filter((o) => o.code === 'INT_SUB' && g.size(o.out) === n)[0], mask = l.filter((o) => o.code === 'INT_LEFT')[1], and = l.find((o) => o.code === 'INT_AND'), right = l.find((o) => o.code === 'INT_RIGHT'), not = l.find((o) => o.code === 'INT_NEGATE');
      if (!sub || !mask || !and || !right || !not) continue;
      and.ins[1] = sub.out; right.code = 'INT_LEFT'; not.ins[0] = mask.out; g.setOps(c, l); note('bstrins: the lowest bits of rj written at the place of the field');
    }
    const w2 = only('revh.2w'), d = only('revh.d');
    if (w2 >= 0) { const l = g.ops(w2), o = l.find((x) => x.code === 'INT_LEFT' && g.value(x.ins[1]) === 8); if (o) { o.ins[1] = K(16, g.size(o.ins[1]) ?? 4); g.setOps(w2, l); note('revh.2w: the halfwords of the upper word'); } }
    if (d >= 0) { const l = g.ops(d), z = l.filter((o) => o.code === 'INT_ZEXT'); if (z.length === 4) { const from = z.map((o) => o.ins[0]); z.forEach((o, i) => { o.ins[0] = from[3 - i]; }); g.setOps(d, l); note('revh.d: the four halfwords in reverse order'); } }
  });

  fix('loong:jirl', () => {
    const c = only('jirl'); if (c < 0) return; const l = g.ops(c), j = l[l.length - 1], k = g.operandNames(c).indexOf('RelJ16'); if (j.code !== 'CALLIND' || k < 0) throw new Error('jirl');
    const n = g.clone(c, ''); place(n, pattern(0xfc00001f, 0x4c000000)); g.setOps(n, [...builds(c), P('BRANCHIND', null, g.operand(k))]); note('jirl zero: a jump');
  });

  fix('loong:atomic', () => {
    for (const c of all(/^sc\.[wd] /)) { const l = g.ops(c); if (l.some((o) => o.out && g.isOperand(o.out, 0))) continue; g.setOps(c, [...l, P('COPY', g.operand(0), K(1, xl))]); note('sc: 1 in rd, the store done'); }
    const c = only('amswap_db.w'); if (c >= 0) { const l = g.ops(c), o = l.find((x) => x.code === 'INT_ZEXT'); if (o) { o.code = 'INT_SEXT'; g.setOps(c, l); note('amswap_db.w: the old value extended by its sign'); } }
  });

  fix('loong:bounds', () => {
    const c = only('ldle.d'); if (c < 0) return; const l = g.ops(c), o = l.find((x) => x.code === 'LOAD'), i = l.findIndex((x) => x.code === 'INT_SEXT' && !!o && g.same(x.ins[0], o.out)); if (!o || i < 0) return;
    o.out = l[i].out; l.splice(i, 1); g.setOps(c, l); note('ldle.d: eight bytes read');
  });
  fix('loong:minmax', () => {
    // LA32: the unsigned forms, which its grammar does not have
    for (const [m, w] of [['ammax', 0x38670000], ['ammin', 0x38680000]] as const) for (const db of ['', '_db']) {
      const from = only(`${m}${db}.w`); if (from < 0 || only(`${m}${db}.wu`) >= 0) continue; const c = g.clone(from, `${m}${db}.wu`), l = g.ops(from).map((o) => ({ ...o, code: o.code.replace(/^INT_S(LESS(?:EQUAL)?)$/, 'INT_$1') }));
      if (!l.some((o) => /^INT_LESS/.test(o.code))) throw new Error(`${m}${db}.w`); place(c, pattern(RRR, w + (db ? 0x90000 : 0))); g.setOps(c, l); note('ammax.wu, ammin.wu');
    }
  });

  fix('loong:conditions', () => {
    for (const m of ['movcf2gr', 'movcf2fr']) {
      const c = only(m); if (c < 0) continue; const l = g.ops(c), z = l.find((o) => o.code === 'INT_ZEXT'), a = l.find((o) => o.code === 'INT_AND' && g.isOperand(o.ins[0], 1)), last = l[l.length - 1]; if (!z || !a || last.code !== 'INT_OR') continue;
      set(c, [a, P('INT_ZEXT', last.out, a.out)]); note('movcf2gr, movcf2fr: zeros above the condition');
    }
    for (const tb of ['fcond', 'dcond']) {
      const t = g.sub(tb); if (!t) continue; const k = kit(t, done);
      for (const c of k.find(/^<\w+>ne$/)) { const l = t.ops(c), i = l.findIndex((o) => o.code === 'FLOAT_NOTEQUAL'); if (i < 0) continue; const o = l[i], [a, b] = o.ins; l.splice(i, 1, P('FLOAT_LESS', T(0, 1), a, b), P('FLOAT_LESS', T(1, 1), b, a), P('BOOL_OR', o.out, T(0, 1), T(1, 1))); t.setOps(c, l); note('fcmp.cne, fcmp.sne: false for a NaN'); }
    }
  });

  fix('loong:float', () => {
    for (const [list, like, from] of [['frA', 'frK', 'frA'], ['drA', 'drK', 'drA']] as const) {
      const l = all(new RegExp(`^fn?m(?:add|sub)\\.[sd] <.*<${from}>$`)); if (!l.length) continue; g.listAt(`${list}15`, like, 15, 5);
      for (const c of l) { const k = g.operandNames(c).indexOf(from); if (!g.setOperand(c, k, `${list}15`)) throw new Error(g.text(c)); } note('fmadd, fmsub, fnmadd, fnmsub: the register of the third source');
    }
    for (const c of all(/^f(?:max|min)a?\.[sd] </)) { const l = g.ops(c); if (l.some((o) => o.code === 'CALLOTHER')) continue; set(c, [other(`f_${mn(c).slice(1, -2)}`, g.operand(0), g.operand(1), g.operand(2))]); note('fmax, fmin, fmaxa, fmina: named operations'); }
    // ftint rounds in the current mode, which p-code cannot say: ROUND, as for the conversions of the other processors
    for (const c of all(/^ftint(?:rm|rp|rz|rne)?\.[wl]\.[sd] </)) {
      const [, how, to, of] = /^ftint(rm|rp|rz|rne|)\.([wl])\.([sd])/.exec(mn(c))!, l = g.ops(c), cut = l.findIndex((o) => o.code === 'SUBPIECE' && g.isOperand(o.out, 0)), w = of === 's' ? 4 : 8;
      if (to === 'l' && of === 's') {
        if (!f8 || !g.hasTable('drD')) continue; if (cut < 0) continue;
        if (!g.setOperand(c, 0, 'drD')) throw new Error(g.text(c)); const o = l.find((x) => x.out && g.same(x.out, l[cut].ins[0])); if (!o) throw new Error(g.text(c)); o.out = g.operand(0); l.splice(cut, 1); g.setOps(c, l); note('ftint….l.s: 64 bits written');
      }
      const op = ({ rm: 'FLOOR', rp: 'CEIL', '': 'ROUND' } as Record<string, string>)[how], k = l.findIndex((o) => o.code === 'TRUNC'); if (!op || k < 0 || !g.isOperand(l[k].ins[0], 1)) continue;
      l.splice(k, 1, P(op, T(0, w), l[k].ins[0]), P('TRUNC', l[k].out, T(0, w))); g.setOps(c, l); note('ftintrm, ftintrp, ftint: rounded before the conversion');
    }
    for (const c of all(/^frint\.[sd] </)) { if (!g.ops(c).some((o) => o.code === 'TRUNC')) continue; set(c, [P('ROUND', g.operand(0), g.operand(1))]); note('frint: an integral value in the same format'); }
    const c = only('ffint.s.l'); if (c >= 0 && g.operandNames(c)[1] === 'drD') { if (!g.setOperand(c, 1, 'drJ')) throw new Error('ffint.s.l'); note('ffint.s.l: its source'); }
  });

  fix('loong:lsx', () => {
    for (const c of all(/^x?v(?:ldrepl|stelm)\.[hwd] </)) {
      const [, what, t] = /^x?v(ldrepl|stelm)\.([hwd])/.exec(mn(c))!, shift = { h: 1, w: 2, d: 3 }[t]!, n = what === 'stelm' ? 8 : 12 - shift, k = g.operandNames(c).indexOf(`simm10_${n}`); if (k < 0) continue;
      g.field(c, k, `offs10_${n}`, [[10, n]], { signed: true, shift }); note('vldrepl, vstelm: displacements in bytes');
    }
  });
  fix('loong:scratch', () => {
    for (const c of all(/^jiscr[01] <Rel26>/)) { g.field(c, 0, 'offs21', [[0, 5], [10, 16]], { signed: true, shift: 2 }); g.setOps(c, [other(mn(c), T(0, xl), g.operand(0, xl)), P('BRANCHIND', null, T(0, xl))]); note('jiscr0, jiscr1: a jump relative to a scratch register'); }
  });

  // ------------------------------------------------------------------ version 1.1
  fix('loong:v1.1', () => {
    const am = only('amswap.w'), st = only('st.b'), at = only('asrtle.d'), rr = only('ext.w.b'); if (am < 0 || st < 0 || only('amcas.w') >= 0) return;
    const load = g.ops(am).find((o) => o.code === 'LOAD'), ram = load?.ins[0], end = at >= 0 ? g.ops(at).find((o) => o.code === 'CBRANCH')?.ins[0] : null; if (!ram) throw new Error('amswap.w');
    const names = g.operandNames(am), wide = only('amswap.d'), base = (n: number) => (n === 8 ? wide : am), rk = (c: number, n: number) => { const s = g.operandNames(c)[2] === 'RK32src' ? 4 : 8; return n === s ? g.operand(2) : g.operandPiece(2, 0, n, s); };
    if (names[1] !== 'RJsrc' || rr < 0) throw new Error('operands of amswap.w');
    const three = (name: string, word: number, from: number, ops: (c: number) => Op[], old = false) => {
      const c = g.clone(from, name); place(c, pattern(RRR, word)); if (old) { g.field(c, 3, 'old', [[0, 5]]); if (!g.operandLike(c, 3, st, 0)) throw new Error('RDsrc'); }
      g.setOps(c, [...g.operandNames(c).map((_, k) => P('BUILD', null, K(k, 4))), ...ops(c)]); return c;
    };
    const barrier = (db: boolean): Op[] => { const o = g.ops(only('amadd_db.w')).find((x) => x.code === 'CALLOTHER'); return db && o ? [o] : []; };
    const L: [string, number][] = [['b', 1], ['h', 2], ['w', 4], ['d', 8]];
    for (const [s, n] of L) for (const db of [false, true]) {
      if (n > xl || base(n) < 0 || !end) continue; const t = db ? '_db' : '', by = Math.log2(n) * 0x8000 + (db ? 0x20000 : 0);
      three(`amcas${t}.${s}`, 0x38580000 + by, base(n), (c) => [...barrier(db), P('COPY', T(0, n), rk(c, n)), P('COPY', T(1, n), n === xl ? g.operand(3) : g.operandPiece(3, 0, n, xl)), P('COPY', T(2, xl), g.operand(1)), P('LOAD', T(3, n), ram, T(2, xl)), P('INT_NOTEQUAL', T(4, 1), T(3, n), T(1, n)), ext(g.operand(0), T(3, n), n), P('CBRANCH', null, end, T(4, 1)), P('STORE', null, ram, T(2, xl), T(0, n))], true);
      if (n > 2) continue;
      for (const [m, w, add] of [['amswap', 0x385c0000, false], ['amadd', 0x385d0000, true]] as const) three(`${m}${t}.${s}`, w + by, am, (c) => [...barrier(db), P('COPY', T(2, xl), g.operand(1)), P('LOAD', T(3, n), ram, T(2, xl)), P(add ? 'INT_ADD' : 'COPY', T(0, n), ...(add ? [T(3, n)] : []), rk(c, n)), ext(g.operand(0), T(3, n), n), P('STORE', null, ram, T(2, xl), T(0, n))]);
    }
    if (xl === 8 && wide >= 0) three('sc.q', 0x38570000, wide, () => [P('STORE', null, ram, g.operand(1), g.operand(3)), P('INT_ADD', T(0, xl), g.operand(1), K(8, xl)), P('STORE', null, ram, T(0, xl), g.operand(2)), P('COPY', g.operand(0), K(1, xl))], true);
    for (const [s, n, w] of [['w', 4, 0x38578000], ['d', 8, 0x38578800]] as const) {
      if (n > xl) continue; const two = (name: string, word: number, f: () => Op[], old = false) => { const c = g.clone(rr, name); place(c, pattern(RR, word)); if (old) { g.field(c, 2, 'old', [[0, 5]]); if (!g.operandLike(c, 2, st, 0)) throw new Error('RDsrc'); } g.setOps(c, [...g.operandNames(c).map((_, k) => P('BUILD', null, K(k, 4))), ...f()]); };
      two(`llacq.${s}`, w, () => [P('LOAD', T(0, n), ram, g.operand(1)), ext(g.operand(0), T(0, n), n)]); two(`screl.${s}`, w + 0x400, () => [P('STORE', null, ram, g.operand(1), n === xl ? g.operand(2) : g.operandPiece(2, 0, n, xl)), P('COPY', g.operand(0), K(1, xl))], true);
    }
    for (const [m, w] of [['frecipe', 0x01147400], ['frsqrte', 0x01148400]] as const) for (const [s, d] of [['s', 0], ['d', 0x400]] as const) { const from = only(`frecip.${s}`); if (from < 0) continue; const c = g.clone(from, `${m}.${s}`); place(c, pattern(RR, w + d)); set(c, [other(`f_${m.slice(1)}`, g.operand(0), g.operand(1))]); }
    for (const x of ['', 'x']) {
      const v = `${x}v`, hi = x ? 0x04000000 : 0;
      for (const [m, w] of [['frecipe', 0x729d1400], ['frsqrte', 0x729d2400]] as const) for (const [s, d] of [['s', 0], ['d', 0x400]] as const) { const from = only(`${v}frecip.${s}`); if (from < 0) continue; const c = g.clone(from, `${v}${m}.${s}`); place(c, pattern(RR, (w + d + hi) >>> 0)); const l = g.ops(c), o = l.find((y) => y.code === 'CALLOTHER'); if (!o) throw new Error(`${v}frecip`); o.ins[0] = g.userop(`${v}${m}.${s}`); g.setOps(c, l); }
      const from = only(`${v}ldi`); if (from >= 0) { const c = g.clone(from, `${v}mepatmsk.v`); g.field(c, 1, 'mode', [[5, 5]]); g.field(c, 2, 'ui5', [[10, 5]]); g.setPieces(c, [`${v}mepatmsk.v`, ' ', 0, ', ', 1, ', ', 2]); place(c, pattern(RRR, (0x729b8000 + hi) >>> 0)); g.setOps(c, [other(`${v}mepatmsk.v`, g.operand(0), g.operand(1, 4), g.operand(2, 4))]); }
    }
    note('instructions of version 1.1');
  });
  return done;
}

const GPR = ['zero', 'ra', 'tp', 'sp', ...Array.from({ length: 8 }, (_, i) => `a${i}`), ...Array.from({ length: 9 }, (_, i) => `t${i}`), 'r21', 'fp', ...Array.from({ length: 9 }, (_, i) => `s${i}`)];
const hex = (v: number): string => (v < 0 ? `-0x${(-v).toString(16)}` : `0x${v.toString(16)}`);
const signed = (v: number, n: number): number => (v << (32 - n)) >> (32 - n);

/** Sets the text of the decoder's instructions to the syntax of the assembler; returns what changed. */
export function loongText(syms: any[]): string[] {
  const root = syms.find((x) => x?.name === 'instruction' && x.ctors && x.tree); if (!root) return [];
  for (const c of root.ctors) {
    const mn = typeof c.pieces[0] === 'string' ? c.pieces[0] : '', vec = /^x?v/.test(mn), form = FORMS.find(([re]) => re.test(mn))?.[1];
    c.retext = (m: string, b: string, w: any): [string, string] => {
      const p = w.ctx.buf as Uint8Array, o = w.point.offset as number, x = (p[o] | (p[o + 1] << 8) | (p[o + 2] << 16) | (p[o + 3] << 24)) >>> 0;
      if (m === 'csrrw') m = 'csrwr';
      if (form) { const t = form(x, b); if (t !== null) return [m, t]; }
      b = b.replace(/_lo\b/g, '').replace(/(\w+)\((-?\w+)\)/, '$1, $2').replace(/,\s*(?=\S)/g, ', ').replace(/,\s*$/, '');
      if (vec) b = b.replace(/\b([xv])(\d+)\b/g, '$1r$2');
      return [m, b];
    };
  }
  return ['text: the syntax of the assembler'];
}
const D = (x: number) => GPR[x & 31], J = (x: number) => GPR[(x >>> 5) & 31], KK = (x: number) => GPR[(x >>> 10) & 31], csr = (x: number) => { const n = (x >>> 10) & 0x3fff; return loongCsr(n) ?? hex(n); };
const swap = (b: string, i: number, j: number): string => { const l = b.split(',').map((s) => s.trim()); [l[i], l[j]] = [l[j], l[i]]; return l.join(', '); };
/** Instructions whose operands the grammar prints in another order, or in another unit than the assembler. */
const FORMS: [RegExp, (x: number, b: string) => string | null][] = [
  [/^(?:beq|bne|blt|bge|bltu|bgeu)$/, (_x, b) => swap(b, 0, 1)],
  [/^am(?:swap|add|and|or|xor|max|min|cas)(?:_db)?\.|^sc\.q$/, (x) => `${D(x)}, ${KK(x)}, ${J(x)}`],
  [/^lu12i\.w$|^lu32i\.d$/, (x) => `${D(x)}, ${hex(signed((x >>> 5) & 0xfffff, 20))}`],
  [/^lu52i\.d$/, (x) => `${D(x)}, ${J(x)}, ${hex(signed((x >>> 10) & 0xfff, 12))}`],
  [/^addu16i\.d$/, (x) => `${D(x)}, ${J(x)}, ${hex(signed((x >>> 10) & 0xffff, 16))}`],
  [/^jirl$/, (x) => `${D(x)}, ${J(x)}, ${hex(signed((x >>> 10) & 0xffff, 16) * 4)}`],
  [/^g?csr(?:rd|wr|rw)$/, (x) => `${D(x)}, ${csr(x)}`], [/^g?csrxchg$/, (x) => `${D(x)}, ${J(x)}, ${csr(x)}`],
  [/^movgr2fcsr$/, (x) => `fcsr${x & 31}, ${J(x)}`], [/^movfcsr2gr$/, (x) => `${D(x)}, fcsr${(x >>> 5) & 31}`],
  [/^movgr2scr$/, (x) => `scr${x & 3}, ${J(x)}`], [/^movscr2gr$/, (x) => `${D(x)}, scr${(x >>> 5) & 3}`],
  [/^cacop$/, (x) => `${hex(x & 31)}, ${J(x)}, ${hex(signed((x >>> 10) & 0xfff, 12))}`], [/^invtlb$/, (x) => `${hex(x & 31)}, ${J(x)}, ${KK(x)}`],
  [/^arm(?:slli|srli|srai|rotri)\.w$/, (_x, b) => swap(b, 1, 2)],
];
