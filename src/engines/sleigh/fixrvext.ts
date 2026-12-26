// RISC-V: the instructions of the makers and of the drafts that real processors carry, added to the grammar in both of its
// readers (fixriscv.ts calls these with its own tools).
//
//  - packed SIMD: the draft that was in processors before the extension was started again (Andes D25F, D45..., T-Head E907,
//    C906..., Nuclei N300...). It moved twice: 21 instructions changed places in 0.5.3 and the opcode, 0x7f, became 0x77 in
//    0.9.2. Andes has it as before the first change, Nuclei as between the two, the others as after. The published grammar
//    has it on 0x3f, where no processor and no version of the draft ever had it, and without p-code;
//  - T-Head (XuanTie C906, C907, C910, C920, E902, E906, E907): xtheadba, bb, bs, cmo, condmov, fmemidx, fmv, int, mac,
//    memidx, mempair, sync, vdot, on custom-0;
//  - Andes (AX25, AX45, D25F, D45, NX27V...): xandesperf, bfhcvt, vbfhcvt, vsintload, vpackfph, vdot, vsinth, vqmac, codense;
//  - Nuclei (N300, NX900, the core of the GD32VW553...): operations on pairs of registers (xxldspn1x, n2x, n3x), xxlcz (bit
//    fields, loads that move their address, branches on a constant...), xxlvqmacc, popxret;
//  - Zclsd: loads and stores of pairs of registers in 16 bits, in place of the single-precision ones;
//  - custom0 to custom3 of an unknown maker: every field shown (the published grammar lost funct7).
//
// Encodings and operations: the draft P (0.5.2, 0.9.3 and 0.9.11), the T-Head extension specification, the AndeStar V5
// instruction extension specification, LLVM, and Nuclei's NMSIS, LLVM, GCC and QEMU, as facts. The emulator computes the
// user operations (dynamic/rvp.ts).
import type { FieldForm, Grammar, Op, Pat } from './fixarm.ts';

/** An immediate added to an instruction: operand number, name, fields ([lowest bit, number of bits], from the most significant), form. */
export type Field = [number, string, [number, number][], FieldForm?];
export interface MakeForm { len?: number; pieces?: (string | number)[]; pats?: Pat[]; over?: (id: number) => boolean | 'after'; fields?: Field[] }
type Ops = (c: number) => Op[];
/** The tools of fixriscv.ts. */
export interface RvKit {
  g: Grammar; W: boolean; xl: number; n: number;
  fix(name: string, f: () => void): void; note(s: string): void; find(re: RegExp): number[]; like(m: string, form?: RegExp): number; has(m: string): boolean; names(c: number): string[];
  make(name: string, from: number, mask: number, val: number, ops: Ops | null, o?: MakeForm): number;
  drop(re: RegExp): number; dropAt(opcode: number, f3?: number[]): number; pat(mask: number, val: number, len?: number): Pat;
  O(c: number, k: string, size?: number): unknown; piece(c: number, k: string, at: number, size: number, total?: number): unknown; set(c: number, ops: Op[]): void;
  ext(out: unknown, v: unknown, size: number, signed?: boolean, to?: number): Op; other(name: string, out: unknown, ...ins: unknown[]): Op; uname(m: string): string; after(): unknown;
  P(code: string, out: unknown, ...ins: unknown[]): Op; K(v: number | bigint, size: number): unknown; T(i: number, size: number): unknown; R(n: string): unknown;
  r(f7: number, f3: number, op?: number): [number, number]; u(f12: number, f3: number, op?: number): [number, number];
}

// ------------------------------------------------------------------------------------------------ packed SIMD
/** name:funct7 of the instructions with two sources, by funct3; name:funct7.rs2 with one source; name:funct7.rs2.bits.funct3
 * with an immediate (its number of bits, from bit 20). Layout 0.9; hexadecimal. */
const R0 = 'add8:24 add16:20 ave:70 bitrev:73 cmpeq8:27 cmpeq16:26 cras16:22 crsa16:23 kadd8:c kadd16:8 kcras16:a kcrsa16:b khm8:47 khmx8:4f khm16:43 khmx16:4b ksll8:36 ksll16:32 kslra8:2f kslra8.u:37 kslra16:2b kslra16.u:33 ksub8:d ksub16:9 maxw:79 minw:78 pbsad:7e pbsada:7f radd8:4 radd16:0 rcras16:2 rcrsa16:3 rsub8:5 rsub16:1 scmple8:f scmple16:e scmplt8:7 scmplt16:6 sll8:2e sll16:2a smaqa:64 smaqa.su:65 smax8:45 smax16:41 smin8:44 smin16:40 smul8:54 smulx8:55 smul16:50 smulx16:51 sra8:2c sra8.u:34 sra16:28 sra16.u:30 srl8:2d srl8.u:35 srl16:29 srl16.u:31 sub8:25 sub16:21 ucmple8:1f ucmple16:1e ucmplt8:17 ucmplt16:16 ukadd8:1c ukadd16:18 ukcras16:1a ukcrsa16:1b uksub8:1d uksub16:19 umaqa:66 umax8:4d umax16:49 umin8:4c umin16:48 umul8:5c umulx8:5d umul16:58 umulx16:59 uradd8:14 uradd16:10 urcras16:12 urcrsa16:13 ursub8:15 ursub16:11 wext:67';
const R1 = 'add64:60 kadd64:48 kaddh:2 kaddw:0 kdmbb:5 kdmbt:d kdmtt:15 kdmabb:69 kdmabt:71 kdmatt:79 khmbb:6 khmbt:e khmtt:16 kmabb:2d kmabt:35 kmatt:3d kmada:24 kmaxda:25 kmads:2e kmadrs:36 kmaxds:3e kmar64:4a kmda:1c kmxda:1d kmmac:30 kmmac.u:38 kmmawb:23 kmmawb.u:2b kmmawb2:67 kmmawb2.u:6f kmmawt:33 kmmawt.u:3b kmmawt2:77 kmmawt2.u:7f kmmsb:21 kmmsb.u:29 kmmwb2:47 kmmwb2.u:4f kmmwt2:57 kmmwt2.u:5f kmsda:26 kmsxda:27 kmsr64:4b ksllw:13 kslraw:37 kslraw.u:3f ksub64:49 ksubh:3 ksubw:1 kwmmul:31 kwmmul.u:39 maddr32:62 msubr32:63 mulr64:78 mulsr64:70 pkbb16:7 pkbt16:f pktt16:17 pktb16:1f radd64:40 raddw:10 rsub64:41 rsubw:11 smal:2f smalbb:44 smalbt:4c smaltt:54 smalda:46 smalxda:4e smalds:45 smaldrs:4d smalxds:55 smar64:42 smbb16:4 smbt16:c smtt16:14 smds:2c smdrs:34 smxds:3c smmul:20 smmul.u:28 smmwb:22 smmwb.u:2a smmwt:32 smmwt.u:3a smslda:56 smslxda:5e smsr64:43 sra.u:12 sub64:61 ukadd64:58 ukaddh:a ukaddw:8 ukmar64:5a ukmsr64:5b uksub64:59 uksubh:b uksubw:9 umar64:52 umsr64:53 uradd64:50 uraddw:18 ursub64:51 ursubw:19 kdmbb16:6d kdmbt16:75 kdmtt16:7d kdmabb16:6c kdmabt16:74 kdmatt16:7c khmbb16:6e khmbt16:76 khmtt16:7e';
const R2 = 'kstas16:62 kstsa16:63 rstas16:5a rstsa16:5b stas16:7a stsa16:7b ukstas16:72 ukstsa16:73 urstas16:6a urstsa16:6b add32:20 cras32:22 crsa32:23 kadd32:8 kcras32:a kcrsa32:b kmabb32:2d kmabt32:35 kmatt32:3d kmaxda32:25 kmda32:1c kmxda32:1d kmads32:2e kmadrs32:36 kmaxds32:3e kmsda32:26 kmsxda32:27 ksll32:32 kslra32:2b kslra32.u:33 kstas32:60 kstsa32:61 ksub32:9 pkbb32:7 pkbt32:f pktt32:17 pktb32:1f radd32:0 rcras32:2 rcrsa32:3 rstas32:58 rstsa32:59 rsub32:1 sll32:2a smax32:49 smbt32:c smtt32:14 smds32:2c smdrs32:34 smxds32:3c smin32:48 sra32:28 sra32.u:30 srl32:29 srl32.u:31 stas32:78 stsa32:79 sub32:21 ukadd32:18 ukcras32:1a ukcrsa32:1b ukstas32:70 ukstsa32:71 uksub32:19 umax32:51 umin32:50 uradd32:10 urcras32:12 urcrsa32:13 urstas32:68 urstsa32:69 ursub32:11';
const ONE = 'clrs8:57.0 clrs16:57.8 clrs32:57.18 clo8:57.3 clo16:57.b clo32:57.1b clz8:57.1 clz16:57.9 clz32:57.19 kabs8:56.10 kabs16:56.11 kabsw:56.14 sunpkd810:56.8 sunpkd820:56.9 sunpkd830:56.a sunpkd831:56.b sunpkd832:56.13 swap8:56.18 zunpkd810:56.c zunpkd820:56.d zunpkd830:56.e zunpkd831:56.f zunpkd832:56.17 kabs32:56.12';
const IMM = 'bitrevi:74.0.6.0 insb:56.0.3.0 kslliw:1b.0.5.1 kslli8:3e.8.3.0 kslli16:3a.10.4.0 sclip8:46.0.3.0 sclip16:42.0.4.0 sclip32:72.0.5.0 slli8:3e.0.3.0 slli16:3a.0.4.0 srai.u:6a.0.6.1 srai8:3c.0.3.0 srai8.u:3c.8.3.0 srai16:38.0.4.0 srai16.u:38.10.4.0 srli8:3d.0.3.0 srli8.u:3d.8.3.0 srli16:39.0.4.0 srli16.u:39.10.4.0 uclip8:46.10.3.0 uclip16:42.10.4.0 uclip32:7a.0.5.0 wexti:6f.0.5.0 kslli32:42.0.5.2 slli32:3a.0.5.2 srai32:38.0.5.2 srai32.u:40.0.5.2 sraiw.u:1a.0.5.1 srli32:39.0.5.2 srli32.u:41.0.5.2';
/** The places of layout 0.5 that are others: name:funct7.funct3. */
const OLD = 'kstas16:a.3 kstsa16:b.3 rstas16:2.3 rstsa16:3.3 stas16:22.3 stsa16:23.3 ukstas16:1a.3 ukstsa16:1b.3 urstas16:12.3 urstsa16:13.3 kstas32:8.3 kstsa32:9.3 rstas32:0.3 rstsa32:1.3 stas32:20.3 stsa32:21.3 ukstas32:18.3 ukstsa32:19.3 urstas32:10.3 urstsa32:11.3';
/** Instructions that read their destination. */
export const ACCUM = /^(?:pbsada|insb|maddr32|msubr32|[us]maqa|kmm(?:ac|sb|aw)|km(?:abb|abt|att|ada|axda|ads|adrs|axds|sda|sxda)(?:32)?$|smal(?!$)|smsl|u?k?[us]?m[as]r64$|kdma)/;
/** 64-bit results, and 64-bit sources: pairs of registers (an even one and the next) on 32 bits. */
export const WIDE = /^(?:(?:u?k|u?r)?(?:add|sub)64|[su]mulx?(?:8|16)|smal|smsl|u?k?[us]?m[as]r64|muls?r64)/, WIDE2 = /^(?:u?k|u?r)?(?:add|sub)64$/, WIDE1 = /^(?:smal|wexti?)$/;
/** Those of 64 bits only. */
const only64 = (m: string, f3: number) => (f3 === 2 && !/16$/.test(m)) || /^k[dh]ma?(?:bb|bt|tt)16$/.test(m) || m === 'kabs32' || m === 'sraiw.u';

/** The packed-SIMD group, on its opcode; old: with the places before the draft 0.5.3. */
export function packed(h: RvKit, op: number, old: boolean): void {
  const { g, W, xl, fix, make, like, names, O, piece, P, K, T, R, ext, other, uname, note, dropAt } = h;
  fix('riscv:packed', () => {
    dropAt(0x3f);
    const A = like('mul'), k = names(A), rd = k.indexOf('rd'), a = k.indexOf('rs1'), b = k.indexOf('rs2'), two = (m: string): (string | number)[] => [m, ' ', rd, ',', a];
    const D = (c: number, x: string) => (W ? O(c, x) : O(c, x, 8)), words = W ? [0, 1] : [0], wd = (c: number, x: string, w: number) => piece(c, x, 4 * w, 4);
    /** What each word gives (a varnode of 4 bytes), in rd. */
    const each = (f: (c: number, w: number, i: number) => [Op[], unknown]): Ops => (c) => { const l = words.map((w) => f(c, w, 4 * w)); return [...l.flatMap((x) => x[0]), W ? P('PIECE', O(c, 'rd'), l[1][1], l[0][1]) : P('COPY', O(c, 'rd'), l[0][1])]; };
    const mul = (c: number, w: number, i: number, signed: boolean): Op[] => { const e = signed ? 'INT_SEXT' : 'INT_ZEXT'; return [P(e, T(i, 8), wd(c, 'rs1', w)), P(e, T(i + 1, 8), wd(c, 'rs2', w)), P('INT_MULT', T(i + 2, 8), T(i, 8), T(i + 1, 8))]; };
    /** The products of the words, added to rd or taken from it. */
    const mac = (signed: boolean, code: string): Ops => (c) => { const ops: Op[] = []; let v = D(c, 'rd'); for (const w of words) { const t = w === words.length - 1 ? D(c, 'rd') : T(3, 8); ops.push(...mul(c, w, 4 * w, signed), P(code, t, v, T(4 * w + 2, 8))); v = t; } return ops; };
    const product = (signed: boolean): Ops => (c) => { const l = mul(c, 0, 0, signed); l[2].out = D(c, 'rd'); return l; };
    const acc = (code: string): Ops => (c) => [P('INT_MULT', T(0, 4), wd(c, 'rs1', 0), wd(c, 'rs2', 0)), P(code, T(1, 4), wd(c, 'rd', 0), T(0, 4)), ext(O(c, 'rd'), T(1, 4), 4, true)];
    /** Halves of the words: the upper one from rs1 (x: its upper half), the lower one from rs2. */
    const pk = (x: number, y: number): Ops => each((c, w, i) => [[P('PIECE', T(i, 4), piece(c, 'rs1', 4 * w + 2 * x, 2), piece(c, 'rs2', 4 * w + 2 * y, 2))], T(i, 4)]);
    const pk32 = (x: number, y: number): Ops => (c) => [P('PIECE', O(c, 'rd'), wd(c, 'rs1', x), wd(c, 'rs2', y))];
    const from64 = (amount: (c: number) => [Op[], unknown]): Ops => (c) => { const [o, s] = amount(c); return [...o, P('INT_RIGHT', T(1, 8), D(c, 'rs1'), s), P('SUBPIECE', T(2, 4), T(1, 8), K(0, 4)), ext(O(c, 'rd'), T(2, 4), 4, true)]; };
    const EXACT: Record<string, Ops> = {
      add64: (c) => [P('INT_ADD', D(c, 'rd'), D(c, 'rs1'), D(c, 'rs2'))], sub64: (c) => [P('INT_SUB', D(c, 'rd'), D(c, 'rs1'), D(c, 'rs2'))],
      smar64: mac(true, 'INT_ADD'), smsr64: mac(true, 'INT_SUB'), umar64: mac(false, 'INT_ADD'), umsr64: mac(false, 'INT_SUB'), mulsr64: product(true), mulr64: product(false),
      maddr32: acc('INT_ADD'), msubr32: acc('INT_SUB'),
      ave: (c) => [P('INT_SRIGHT', T(0, xl), O(c, 'rs1'), K(1, 4)), P('INT_SRIGHT', T(1, xl), O(c, 'rs2'), K(1, 4)), P('INT_OR', T(2, xl), O(c, 'rs1'), O(c, 'rs2')), P('INT_AND', T(3, xl), T(2, xl), K(1, xl)), P('INT_ADD', T(4, xl), T(0, xl), T(1, xl)), P('INT_ADD', O(c, 'rd'), T(4, xl), T(3, xl))],
      smmul: each((c, w, i) => [[...mul(c, w, i, true), P('SUBPIECE', T(8 + w, 4), T(i + 2, 8), K(4, 4))], T(8 + w, 4)]),
      wext: from64((c) => [[P('INT_AND', T(0, 4), piece(c, 'rs2', 0, 4), K(31, 4))], T(0, 4)]), wexti: from64((c) => [[], O(c, 'imm', 4)]),
      pkbb16: pk(0, 0), pkbt16: pk(0, 1), pktb16: pk(1, 0), pktt16: pk(1, 1), pkbb32: pk32(0, 0), pkbt32: pk32(0, 1), pktb32: pk32(1, 0), pktt32: pk32(1, 1),
      swap16: each((c, w, i) => [[P('PIECE', T(i, 4), piece(c, 'rs1', 4 * w, 2), piece(c, 'rs1', 4 * w + 2, 2))], T(i, 4)]),
    };
    if (!W) { EXACT.clz32 = (c) => [P('LZCOUNT', O(c, 'rd'), O(c, 'rs1'))]; EXACT.clo32 = (c) => [P('INT_NEGATE', T(0, 4), O(c, 'rs1')), P('LZCOUNT', O(c, 'rd'), T(0, 4))]; }
    const call = (m: string, src: string[]): Ops => (c) => { const out = WIDE.test(m) ? D(c, 'rd') : O(c, 'rd'); return [other(uname(m), out, ...(ACCUM.test(m) ? [out] : []), ...src.map((x) => (x === 'imm' ? O(c, x, 4) : WIDE2.test(m) || (x === 'rs1' && WIDE1.test(m)) ? D(c, x) : O(c, x))))]; };
    /** Pairs of registers begin with an even one. */
    const even = (m: string, src: string[]) => (W ? 0 : (WIDE.test(m) ? 0x80 : 0) | (WIDE2.test(m) ? 0x108000 : 0) | (WIDE1.test(m) && src.includes('rs1') ? 0x8000 : 0));
    const other05 = new Map(OLD.split(' ').map((x) => { const [m, e] = x.split(':'), [f7, f3] = e.split('.'); return [m, [parseInt(f7, 16), Number(f3)] as const]; }));
    const add = (m: string, f7: number, f3: number, mask: number, src: string[], more: number, o: MakeForm = {}) => { if (!W && only64(m, f3)) return; const at = old ? other05.get(m) : undefined; if (at) [f7, f3] = at; make(m, A, (mask | even(m, src)) >>> 0, ((f7 << 25) | more | (f3 << 12) | op) >>> 0, EXACT[m] ?? call(m, src), o); };
    [R0, R1, R2].forEach((l, f3) => { for (const x of l.split(' ')) { const [m, f7] = x.split(':'); add(m, parseInt(f7, 16), f3, 0xfe00707f, ['rs1', 'rs2'], 0); } });
    // another spelling of mulsr64 in the drafts, an instruction of its own for Andes
    if (old) add('smbb32', 4, 2, 0xfe00707f, ['rs1', 'rs2'], 0);
    for (const x of ONE.split(' ')) { const [m, e] = x.split(':'), [f7, rs2] = e.split('.').map((y) => parseInt(y, 16)); add(m, f7, 0, 0xfff0707f, ['rs1'], rs2 << 20, { pieces: two(m) }); }
    if (op === 0x7f) add('swap16', 0x56, 0, 0xfff0707f, ['rs1'], 0x19 << 20, { pieces: two('swap16') });
    for (const x of IMM.split(' ')) {
      const [m, e] = x.split(':'), [f7, rs2, , ] = e.split('.').map((y) => parseInt(y, 16)), all = Number(e.split('.')[2]), f3 = Number(e.split('.')[3]), bits = W ? all : m === 'insb' ? 2 : Math.min(all, 5);
      add(m, f7, f3, (0xfff0707f & ~(((1 << bits) - 1) << 20)) >>> 0, ['rs1', 'imm'], rs2 << 20, { fields: [[3, 'imm', [[20, bits]]]], pieces: [...two(m), ',', 3] });
    }
    // bpick: rd = rs1 where the bits of rc are set, rs2 elsewhere
    const pick = (c: number, rc: unknown): Op[] => [P('INT_AND', T(0, xl), O(c, 'rs1'), rc), P('INT_NEGATE', T(1, xl), rc), P('INT_AND', T(2, xl), O(c, 'rs2'), T(1, xl)), P('INT_OR', O(c, 'rd'), T(0, xl), T(2, xl))];
    if (!old) { const B4 = like('bpick', /<rs3>/); make('bpick', B4, 0x0600707f, 0x3000 | op, (c) => pick(c, O(c, 'rs3'))); }
    else X.forEach((x, i) => make('bpick', A, 0xfe00707f, ((3 << 30) | (i << 25) | (2 << 12) | op) >>> 0, (c) => pick(c, i ? R(x) : K(0, xl)), { pieces: ['bpick', ' ', rd, ',', a, ',', b, `,${x}`] }));
    note(`packed SIMD: draft ${old ? '0.5.0' : op === 0x7f ? '0.5.4' : '0.9'} on 0x${op.toString(16)}, in place of an opcode no processor has`);
  });
}
/** The integer registers by number. */
export const X = ['zero', 'ra', 'sp', 'gp', 'tp', 't0', 't1', 't2', 's0', 's1', ...Array.from({ length: 8 }, (_, i) => `a${i}`), ...Array.from({ length: 10 }, (_, i) => `s${i + 2}`), 't3', 't4', 't5', 't6'];

// ------------------------------------------------------------------------------------------------ T-Head
export function xthead(h: RvKit): void {
  const { g, W, xl, n, fix, make, like, names, O, piece, P, K, T, ext, other, note, r, u } = h, op = 0x0b;
  fix('riscv:xthead', () => {
    const A = like('mul'), k = names(A), rd = k.indexOf('rd'), a = k.indexOf('rs1'), b = k.indexOf('rs2'), ram = g.ops(like('lw')).find((o) => o.code === 'LOAD')!.ins[0], next = h.after();
    const one = (m: string, f12: number, ops: Ops) => make(`th.${m}`, A, ...u(f12, 1, op), ops, { pieces: [`th.${m}`, ' ', rd, ',', a] }), three = (m: string, f7: number, ops: Ops) => make(`th.${m}`, A, ...r(f7, 1, op), ops);
    const w4 = (c: number, x: string) => piece(c, x, 0, 4), lg = W ? 6 : 5;
    /** With an immediate from bit 20: the shift amount or the bit number (6 bits, 5 on 32 bits). */
    const amount = (m: string, f6: number, bits: number, ops: Ops) => make(`th.${m}`, A, (0xfff0707f & ~(((1 << bits) - 1) << 20)) >>> 0, ((f6 << 26) | (1 << 12) | op) >>> 0, ops, { fields: [[3, 'imm', [[20, bits]]]], pieces: [`th.${m}`, ' ', rd, ',', a, ',', 3] });
    const field = (m: string, f3: number, signed: boolean) => make(`th.${m}`, A, W ? 0x707f : 0x8200707f, (f3 << 12) | op, (c) => (signed
      ? [P('INT_SUB', T(0, 4), K(n - 1, 4), O(c, 'msb', 4)), P('INT_LEFT', T(1, xl), O(c, 'rs1'), T(0, 4)), P('INT_ADD', T(2, 4), T(0, 4), O(c, 'lsb', 4)), P('INT_SRIGHT', O(c, 'rd'), T(1, xl), T(2, 4))]
      : [P('INT_RIGHT', T(0, xl), O(c, 'rs1'), O(c, 'lsb', 4)), P('INT_SUB', T(1, 4), O(c, 'msb', 4), O(c, 'lsb', 4)), P('INT_ADD', T(2, 4), T(1, 4), K(1, 4)), P('INT_LEFT', T(3, xl), K(1, xl), T(2, 4)), P('INT_SUB', T(4, xl), T(3, xl), K(1, xl)), P('INT_AND', O(c, 'rd'), T(0, xl), T(4, xl))]),
    { fields: [[3, 'msb', [[26, lg]]], [4, 'lsb', [[20, lg]]]], pieces: [`th.${m}`, ' ', rd, ',', a, ',', 3, ',', 4] });
    make('th.addsl', A, 0xf800707f, 0x1000 | op, (c) => [P('INT_LEFT', T(0, xl), O(c, 'rs2'), O(c, 'imm2', 4)), P('INT_ADD', O(c, 'rd'), O(c, 'rs1'), T(0, xl))], { fields: [[3, 'imm2', [[25, 2]]]], pieces: ['th.addsl', ' ', rd, ',', a, ',', b, ',', 3] });
    amount('srri', 4, lg, (c) => [P('INT_SUB', T(1, 4), K(n, 4), O(c, 'imm', 4)), P('INT_RIGHT', T(2, xl), O(c, 'rs1'), O(c, 'imm', 4)), P('INT_LEFT', T(3, xl), O(c, 'rs1'), T(1, 4)), P('INT_OR', O(c, 'rd'), T(2, xl), T(3, xl))]);
    amount('tst', 0x22, lg, (c) => [P('INT_RIGHT', T(1, xl), O(c, 'rs1'), O(c, 'imm', 4)), P('INT_AND', O(c, 'rd'), T(1, xl), K(1, xl))]);
    if (W) make('th.srriw', A, 0xfe00707f, ((0x0a << 25) | (1 << 12) | op) >>> 0, (c) => [P('INT_SUB', T(1, 4), K(32, 4), O(c, 'imm', 4)), P('INT_RIGHT', T(2, 4), w4(c, 'rs1'), O(c, 'imm', 4)), P('INT_LEFT', T(3, 4), w4(c, 'rs1'), T(1, 4)), P('INT_OR', T(4, 4), T(2, 4), T(3, 4)), ext(O(c, 'rd'), T(4, 4), 4, true)], { fields: [[3, 'imm', [[20, 5]]]], pieces: ['th.srriw', ' ', rd, ',', a, ',', 3] });
    field('ext', 2, true); field('extu', 3, false);
    one('tstnbz', 0x800, (c) => [other('th_tstnbz', O(c, 'rd'), O(c, 'rs1'))]); one('rev', 0x820, (c) => [other('rev8', O(c, 'rd'), O(c, 'rs1'))]);
    one('ff0', 0x840, (c) => [P('INT_NEGATE', T(0, xl), O(c, 'rs1')), P('LZCOUNT', T(1, 4), T(0, xl)), ext(O(c, 'rd'), T(1, 4), 4)]); one('ff1', 0x860, (c) => [P('LZCOUNT', T(1, 4), O(c, 'rs1')), ext(O(c, 'rd'), T(1, 4), 4)]);
    if (W) one('revw', 0x900, (c) => [other('th_revw', O(c, 'rd'), O(c, 'rs1'))]);
    for (const [m, f7, code] of [['mveqz', 0x20, 'INT_NOTEQUAL'], ['mvnez', 0x21, 'INT_EQUAL']] as const) three(m, f7, (c) => [P(code, T(0, 1), O(c, 'rs2'), K(0, xl)), P('CBRANCH', null, next, T(0, 1)), P('COPY', O(c, 'rd'), O(c, 'rs1'))]);
    // products added to rd: of registers, of words (64 bits), of halfwords
    for (const [m, f7, code] of [['mula', 0x10, 'INT_ADD'], ['muls', 0x11, 'INT_SUB']] as const) {
      three(m, f7, (c) => [P('INT_MULT', T(0, xl), O(c, 'rs1'), O(c, 'rs2')), P(code, O(c, 'rd'), O(c, 'rd'), T(0, xl))]);
      if (W) three(`${m}w`, f7 + 2, (c) => [P('INT_MULT', T(0, 4), w4(c, 'rs1'), w4(c, 'rs2')), P(code, T(1, 4), w4(c, 'rd'), T(0, 4)), ext(O(c, 'rd'), T(1, 4), 4, true)]);
      three(`${m}h`, f7 + 4, (c) => [P('INT_SEXT', T(0, 4), piece(c, 'rs1', 0, 2)), P('INT_SEXT', T(1, 4), piece(c, 'rs2', 0, 2)), P('INT_MULT', T(2, 4), T(0, 4), T(1, 4)), P(code, T(3, 4), w4(c, 'rd'), T(2, 4)), ext(O(c, 'rd'), T(3, 4), 4, true)]);
    }
    // loads and stores: funct5 = unsigned, size, then register index (00), zero-extended index (10), update before (01) or after (11)
    const IDX: Field = [3, 'imm2', [[25, 2]]], UPD: Field[] = [[3, 'imm5', [[20, 5]], { signed: true }], [4, 'imm2', [[25, 2]]]];
    const index = (c: number, wide: boolean): Op[] => [...(wide ? [P('INT_ZEXT', T(0, xl), w4(c, 'rs2')), P('INT_LEFT', T(1, xl), T(0, xl), O(c, 'imm2', 4))] : [P('INT_LEFT', T(1, xl), O(c, 'rs2'), O(c, 'imm2', 4))]), P('INT_ADD', T(2, xl), O(c, 'rs1'), T(1, xl))];
    const val = (f5: number, f3: number) => ((f5 << 27) | (f3 << 12) | op) >>> 0;
    'bhwd'.split('').forEach((s, lz) => { const z = 1 << lz; if (z > xl) return; for (const un of [0, 1]) for (const [how, k2] of [['r', 0], ['ur', 2], ['ia', 3], ['ib', 1]] as const) {
      const f5 = (un << 4) | (lz << 2) | k2; if ((how === 'ur' && !W) || (un && z === xl)) continue;
      const x = how === 'r' || how === 'ur', load = `th.l${x ? how : ''}${s}${un ? 'u' : ''}${x ? '' : how}`, store = `th.s${x ? how : ''}${s}${x ? '' : how}`;
      const form = (m: string): MakeForm => (x ? { fields: [IDX], pieces: [m, ' ', rd, ',', a, ',', b, ',', 3] } : { fields: UPD, pieces: [m, ' ', rd, ',(', a, '),', 3, ',', 4] });
      const step = (c: number) => [P('INT_LEFT', T(1, xl), O(c, 'imm5', xl), O(c, 'imm2', 4)), P('INT_ADD', T(2, xl), O(c, 'rs1'), T(1, xl))];
      const get = (c: number, at: unknown): Op[] => (z === xl ? [P('LOAD', O(c, 'rd'), ram, at)] : [P('LOAD', T(3, z), ram, at), ext(O(c, 'rd'), T(3, z), z, !un)]), put = (c: number, at: unknown): Op[] => [P('STORE', null, ram, at, piece(c, 'rd', 0, z))];
      const run = (mem: (c: number, at: unknown) => Op[]): Ops => (c) => (x ? [...index(c, how === 'ur'), ...mem(c, T(2, xl))] : how === 'ia' ? [...step(c), ...mem(c, O(c, 'rs1')), P('COPY', O(c, 'rs1'), T(2, xl))] : [...step(c), ...mem(c, T(2, xl)), P('COPY', O(c, 'rs1'), T(2, xl))]);
      make(load, A, 0xf800707f, val(f5, 4), run(get), form(load)); if (!un) make(store, A, 0xf800707f, val(f5, 5), run(put), form(store));
    } });
    // two registers: the second one in the place of rs2
    for (const [m, f5, z, signed, store] of [['lwd', 0x1c, 4, true, false], ['lwud', 0x1e, 4, false, false], ['ldd', 0x1f, 8, true, false], ['swd', 0x1c, 4, true, true], ['sdd', 0x1f, 8, true, true]] as const) {
      if (z > xl || (m === 'lwud' && !W)) continue; const lz = z === 8 ? 4 : 3, at = (c: number): Op[] => [P('INT_LEFT', T(0, xl), O(c, 'imm2', xl), K(lz, 4)), P('INT_ADD', T(1, xl), O(c, 'rs1'), T(0, xl)), P('INT_ADD', T(2, xl), T(1, xl), K(z, xl))], o: MakeForm = { fields: [IDX], pieces: [`th.${m}`, ' ', rd, ',', b, ',(', a, '),', 3, `,${lz}`] };
      const load = (both: boolean): Ops => (c) => [...at(c), P('LOAD', T(3, z), ram, T(1, xl)), P('LOAD', T(4, z), ram, T(2, xl)), ext(O(c, 'rd'), T(3, z), z, signed), ...(both ? [ext(O(c, 'rs2'), T(4, z), z, signed)] : [])];
      if (store) make(`th.${m}`, A, 0xf800707f, val(f5, 5), (c) => [...at(c), P('STORE', null, ram, T(1, xl), piece(c, 'rd', 0, z)), P('STORE', null, ram, T(2, xl), piece(c, 'rs2', 0, z))], o);
      else { make(`th.${m}`, A, 0xf800707f, val(f5, 4), load(true), o); make(`th.${m}`, A, 0xf9f0707f, val(f5, 4), load(false), o); }
    }
    // floating-point registers, with a register index
    const F = like('fmin.d'), fd = names(F).indexOf('frd');
    for (const [s, z, lz] of [['w', 4, 2], ['d', 8, 3]] as const) for (const wide of W ? [false, true] : [false]) for (const store of [false, true]) {
      const m = `th.f${store ? 's' : 'l'}${wide ? 'u' : ''}r${s}`; const c = make(m, A, 0xf800707f, val((lz << 2) | (wide ? 2 : 0), store ? 7 : 6), null, { fields: [IDX], pieces: [m, ' ', rd, ',', a, ',', b, ',', 3] });
      if (!g.operandLike(c, rd, F, fd)) throw new Error(`${m}: frd`);
      h.set(c, [...index(c, wide), ...(store ? [P('STORE', null, ram, T(2, xl), piece(c, 'frd', 0, z, 8))] : z === 8 ? [P('LOAD', O(c, 'frd'), ram, T(2, xl))] : [P('LOAD', T(3, 4), ram, T(2, xl)), P('INT_ZEXT', O(c, 'frd'), T(3, 4))])]);
    }
    if (!W) {
      const X1 = like('fmv.w.x'), C = like('fclass.d'), xf = names(X1).indexOf('frd'), xs = names(X1).indexOf('rs1'), cd = names(C).indexOf('rd'), cs = names(C).indexOf('frs1D');
      make('th.fmv.hw.x', X1, 0xfff0707f, 0xa000100b, (c) => [P('PIECE', O(c, 'frd'), O(c, 'rs1'), piece(c, 'frd', 0, 4, 8))], { pieces: ['th.fmv.hw.x', ' ', xf, ',', xs] });
      make('th.fmv.x.hw', C, 0xfff0707f, 0xc000100b, (c) => [P('COPY', O(c, 'rd'), piece(c, 'frs1D', 4, 4, 8))], { pieces: ['th.fmv.x.hw', ' ', cd, ',', cs] });
    }
    // caches, fences, the interrupt stack
    const none = like('wfi'), S = like('hlv.w'), s1 = names(S).indexOf('rs1'), V = like('hsv.w'), v1 = names(V).indexOf('rs1'), v2 = names(V).indexOf('rs2');
    for (const [m, k2] of [['dcache.call', 1], ['dcache.iall', 2], ['dcache.ciall', 3], ['icache.iall', 16], ['icache.ialls', 17], ['l2cache.call', 21], ['l2cache.iall', 22], ['l2cache.ciall', 23], ['sync', 24], ['sync.s', 25], ['sync.i', 26], ['sync.is', 27], ['ipush', 4]] as const) make(`th.${m}`, none, 0xffffffff, (k2 << 20) | op, () => [other(`th_${m.replace(/\./g, '_')}`, null)]);
    make('th.ipop', none, 0xffffffff, (5 << 20) | op, () => [other('th_ipop', null), ...g.ops(like('mret')).filter((o) => o.code !== 'BUILD')]);
    for (const [m, k2] of [['dcache.csw', 1], ['dcache.isw', 2], ['dcache.cisw', 3], ['dcache.cval1', 4], ['dcache.cva', 5], ['dcache.iva', 6], ['dcache.civa', 7], ['dcache.cpal1', 8], ['dcache.cpa', 9], ['dcache.ipa', 10], ['dcache.cipa', 11], ['icache.iva', 16], ['icache.ipa', 24]] as const) make(`th.${m}`, S, 0xfff07fff, ((1 << 25) | (k2 << 20) | op) >>> 0, (c) => [other(`th_${m.replace(/\./g, '_')}`, null, O(c, 'rs1'))], { pieces: [`th.${m}`, ' ', s1] });
    make('th.sfence.vmas', V, 0xfe007fff, ((2 << 25) | op) >>> 0, (c) => [other('th_sfence_vmas', null, O(c, 'rs1'), O(c, 'rs2'))], { pieces: ['th.sfence.vmas', ' ', v1, ',', v2] });
    // vectors: four products of bytes added to a word
    if (h.has('vmacc.vv')) for (const [m, f6, vv] of [['vmaqa.vv', 0x20, 1], ['vmaqa.vx', 0x21, 0], ['vmaqau.vv', 0x22, 1], ['vmaqau.vx', 0x23, 0], ['vmaqasu.vv', 0x24, 1], ['vmaqasu.vx', 0x25, 0], ['vmaqaus.vx', 0x27, 0]] as const) make(`th.${m}`, like(vv ? 'vmacc.vv' : 'vmacc.vx'), 0xfc00707f, ((f6 << 26) | (6 << 12) | op) >>> 0, null);
    note('T-Head: xtheadba, bb, bs, cmo, condmov, fmemidx, fmv, int, mac, memidx, mempair, sync, vdot');
  });
}

// ------------------------------------------------------------------------------------------------ Andes
export function xandes(h: RvKit, renewed: boolean): void {
  const { g, W, xl, n, fix, make, like, names, O, piece, P, K, T, R, ext, other, note, r, dropAt, pat } = h, op = 0x5b;
  fix('riscv:xandes', () => {
    // the drafts of the scalar cryptography and the generic forms leave their encodings
    dropAt(0x0b); dropAt(0x2b);
    const A = like('mul'), k = names(A), rd = k.indexOf('rd'), a = k.indexOf('rs1'), b = k.indexOf('rs2'), ram = g.ops(like('lw')).find((o) => o.code === 'LOAD')!.ins[0], lg = W ? 6 : 5;
    const w4 = (c: number, x: string) => piece(c, x, 0, 4), TO: Field = [4, 'target', [[31, 1], [25, 5], [8, 4]], { signed: true, shift: 1, rel: true }];
    // branches on a bit of a register, or on its equality with a constant
    for (const [m, s, code] of [['bbc', 0, 'INT_EQUAL'], ['bbs', 1, 'INT_NOTEQUAL']] as const) make(`nds.${m}`, A, W ? 0x4000707f : 0x400070ff, ((s << 30) | (7 << 12) | op) >>> 0, (c) => [P('INT_LEFT', T(0, xl), K(1, xl), O(c, 'cimm', 4)), P('INT_AND', T(1, xl), O(c, 'rs1'), T(0, xl)), P(code, T(2, 1), T(1, xl), K(0, xl)), P('CBRANCH', null, g.codeAt(4, xl), T(2, 1))], { fields: [[3, 'cimm', W ? [[7, 1], [20, 5]] : [[20, 5]]], TO], pieces: [`nds.${m}`, ' ', a, ',', 3, ',', 4] });
    for (const [m, f3, code] of [['beqc', 5, 'INT_EQUAL'], ['bnec', 6, 'INT_NOTEQUAL']] as const) make(`nds.${m}`, A, 0x707f, (f3 << 12) | op, (c) => [P(code, T(2, 1), O(c, 'rs1'), O(c, 'cimm', xl)), P('CBRANCH', null, g.codeAt(4, xl), T(2, 1))], { fields: [[3, 'cimm', [[30, 1], [7, 1], [20, 5]]], TO], pieces: [`nds.${m}`, ' ', a, ',', 3, ',', 4] });
    // bit fields: bit 0 put at lsb (msb = 0), the low bits put at msb (msb < lsb), or bits msb to lsb taken
    // (msb < lsb: the bits above bit i are the same, bit i is 0 in msb and 1 in lsb)
    const less: [number, number, number][] = [], base = W ? 0x707f : 0x8200707f;
    for (let i = 0; i < lg; i++) for (let v = 0; v < 1 << (lg - 1 - i); v++) { const hi = v << (i + 1), m = (((1 << lg) - 1) >> i) << i; less.push([m, hi, hi | (1 << i)]); }
    for (const [m, f3, signed] of [['bfos', 3, true], ['bfoz', 2, false]] as const) {
      const o: MakeForm = { fields: [[3, 'msb', [[26, lg]]], [4, 'lsb', [[20, lg]]]], pieces: [`nds.${m}`, ' ', rd, ',', a, ',', 3, ',', 4] }, val = (f3 << 12) | op, M = (c: number) => O(c, 'msb', 4), L = (c: number) => O(c, 'lsb', 4);
      const mask = (i: number, last: unknown): Op[] => [P('INT_ADD', T(i, 4), last, K(1, 4)), P('INT_LEFT', T(i + 1, xl), K(1, xl), T(i, 4)), P('INT_SUB', T(i + 2, xl), T(i + 1, xl), K(1, xl))];
      make(`nds.${m}`, A, base, val, (c) => (signed ? [P('INT_SUB', T(0, 4), K(n - 1, 4), M(c)), P('INT_LEFT', T(1, xl), O(c, 'rs1'), T(0, 4)), P('INT_ADD', T(2, 4), T(0, 4), L(c)), P('INT_SRIGHT', O(c, 'rd'), T(1, xl), T(2, 4))]
        : [P('INT_RIGHT', T(0, xl), O(c, 'rs1'), L(c)), P('INT_SUB', T(1, 4), M(c), L(c)), ...mask(2, T(1, 4)), P('INT_AND', O(c, 'rd'), T(0, xl), T(4, xl))]), o);
      make(`nds.${m}`, A, 0, 0, (c) => [P('INT_SUB', T(0, 4), L(c), M(c)), ...(signed ? [P('INT_SUB', T(1, 4), K(n - 1, 4), T(0, 4)), P('INT_LEFT', T(2, xl), O(c, 'rs1'), T(1, 4)), P('INT_SRIGHT', T(5, xl), T(2, xl), T(1, 4))] : [...mask(1, T(0, 4)), P('INT_AND', T(5, xl), O(c, 'rs1'), T(3, xl))]), P('INT_LEFT', O(c, 'rd'), T(5, xl), M(c))],
        { ...o, pats: less.map(([z, mv, lv]) => pat((base | (z << 26) | (z << 20)) >>> 0, (val | (mv << 26) | (lv << 20)) >>> 0)) });
      make(`nds.${m}`, A, W ? 0xfc00707f : 0xfe00707f, val, (c) => [P('INT_AND', T(0, xl), O(c, 'rs1'), K(1, xl)), ...(signed ? [P('INT_2COMP', T(1, xl), T(0, xl))] : [P('COPY', T(1, xl), T(0, xl))]), P('INT_LEFT', O(c, 'rd'), T(1, xl), L(c))], { ...o, over: () => true });
    }
    for (const [m, f7, s, z] of [['lea.h', 5, 1, 0], ['lea.w', 6, 2, 0], ['lea.d', 7, 3, 0], ['lea.b.ze', 8, 0, 1], ['lea.h.ze', 9, 1, 1], ['lea.w.ze', 10, 2, 1], ['lea.d.ze', 11, 3, 1]] as const) if (W || !z) make(`nds.${m}`, A, ...r(f7, 0, op), (c) => [...(z ? [P('INT_ZEXT', T(0, xl), w4(c, 'rs2'))] : []), P('INT_LEFT', T(1, xl), z ? T(0, xl) : O(c, 'rs2'), K(s, 4)), P('INT_ADD', O(c, 'rd'), O(c, 'rs1'), T(1, xl))]);
    for (const [m, f7] of [['ffb', 16], ['ffzmism', 17], ['ffmism', 18], ['flmism', 19]] as const) make(`nds.${m}`, A, ...r(f7, 0, op), (c) => [other(`nds_${m}`, O(c, 'rd'), O(c, 'rs1'), O(c, 'rs2'))]);
    // from the global pointer
    const HI: [number, number][] = [[15, 2], [17, 3]], LB: [number, number][] = [[31, 1], ...HI, [20, 1], [21, 10], [14, 1]], SB: [number, number][] = [[31, 1], ...HI, [7, 1], [25, 6], [8, 4], [14, 1]];
    const LOADS: Record<number, [[number, number][], number]> = { 1: [LB, 0], 2: [[[31, 1], ...HI, [20, 1], [21, 10]], 1], 4: [[[31, 1], [21, 1], ...HI, [20, 1], [22, 9]], 2], 8: [[[31, 1], [21, 2], ...HI, [20, 1], [23, 8]], 3] };
    const STORES: Record<number, [[number, number][], number]> = { 1: [SB, 0], 2: [[[31, 1], ...HI, [7, 1], [25, 6], [8, 4]], 1], 4: [[[31, 1], [8, 1], ...HI, [7, 1], [25, 6], [9, 3]], 2], 8: [[[31, 1], [8, 2], ...HI, [7, 1], [25, 6], [10, 2]], 3] };
    const near = (c: number): Op => P('INT_ADD', T(0, xl), R('gp'), O(c, 'offset', xl)), form = (m: string, x: number, [f, shift]: [[number, number][], number]): MakeForm => ({ fields: [[3, 'offset', f, { signed: true, shift }]], pieces: [`nds.${m}`, ' ', x, ',', 3] });
    make('nds.addigp', A, 0x307f, 0x1000 | 0x0b, (c) => [P('INT_ADD', O(c, 'rd'), R('gp'), O(c, 'offset', xl))], form('addigp', rd, LOADS[1]));
    for (const [m, mask, v, z, signed] of [['lbgp', 0x307f, 0x0b, 1, true], ['lbugp', 0x307f, 0x200b, 1, false], ['lhgp', 0x707f, 0x102b, 2, true], ['lhugp', 0x707f, 0x502b, 2, false], ['lwgp', 0x707f, 0x202b, 4, true], ['lwugp', 0x707f, 0x602b, 4, false], ['ldgp', 0x707f, 0x302b, 8, true]] as const)
      if (z < xl || (z === xl && signed)) make(`nds.${m}`, A, mask, v, (c) => [near(c), ...(z === xl ? [P('LOAD', O(c, 'rd'), ram, T(0, xl))] : [P('LOAD', T(1, z), ram, T(0, xl)), ext(O(c, 'rd'), T(1, z), z, signed)])], form(m, rd, LOADS[z]));
    for (const [m, mask, v, z] of [['sbgp', 0x307f, 0x300b, 1], ['shgp', 0x707f, 0x002b, 2], ['swgp', 0x707f, 0x402b, 4], ['sdgp', 0x707f, 0x702b, 8]] as const) if (z <= xl) make(`nds.${m}`, A, mask, v, (c) => [near(c), P('STORE', null, ram, T(0, xl), piece(c, 'rs2', 0, z))], form(m, b, STORES[z]));
    // an instruction of the table whose address is in uitb: the cores with Zcb, whose encodings it took, have the second form
    const N = like('c.nop'), low: [number, number][] = [[5, 2], [2, 1], [10, 2], [4, 1]], it = renewed ? 'nds.nexec.it' : 'nds.exec.it';
    make(it, N, renewed ? 0xf003 : 0xe083, renewed ? 0x9000 : 0x8000, (c) => [other('nds_exec_it', null, O(c, 'imm', 4))], { len: 2, over: () => true, fields: [[names(N).length, 'imm', [[8, 1], [renewed ? 7 : 12, 1], [3, 1], [9, 1], ...low], { shift: 2 }]], pieces: [it, ' ', names(N).length] });
    // bfloat16, and the vector extensions
    const F = like('fsgnj.d'), fd = names(F).indexOf('frd'), f2 = names(F).indexOf('frs2D');
    make('nds.fcvt.s.bf16', F, 0xfe0ff07f, 0x1405b, (c) => [P('PIECE', T(0, 4), piece(c, 'frs2D', 0, 2, 8), K(0, 2)), P('INT_ZEXT', O(c, 'frd'), T(0, 4))], { pieces: ['nds.fcvt.s.bf16', ' ', fd, ',', f2] });
    make('nds.fcvt.bf16.s', F, 0xfe0ff07f, 0x1c05b, (c) => [other('fcvt_bf16_s', T(0, 2), piece(c, 'frs2D', 0, 4, 8)), P('INT_ZEXT', O(c, 'frd'), T(0, 2))], { pieces: ['nds.fcvt.bf16.s', ' ', fd, ',', f2] });
    if (h.has('vmacc.vv')) {
      const V1 = like('vfsqrt.v'), LD = like('vle8.v'), vec = (m: string, from: number, mask: number, val: number) => make(`nds.${m}`, from, mask, (val | (4 << 12) | op) >>> 0, null);
      // never masked, though the bit that says so elsewhere is 0
      for (const [m, val] of [['vfwcvt.s.bf16', 0], ['vfncvt.bf16.s', 1 << 15]] as const) g.setPieces(vec(m, V1, 0xfe0ff07f, val), [`nds.${m}`, ' ', names(V1).indexOf('vd'), ',', names(V1).indexOf('vs2')]);
      for (const [m, k2] of [['vfwcvt.f.n.v', 4], ['vfwcvt.f.nu.v', 5], ['vfwcvt.f.b.v', 6], ['vfwcvt.f.bu.v', 7]] as const) vec(m, V1, 0xfc0ff07f, k2 << 15);
      vec('vle4.v', LD, 0xfff0707f, 3 << 25); vec('vln8.v', LD, 0xfdf0707f, (1 << 26) | (2 << 20)); vec('vlnu8.v', LD, 0xfdf0707f, (1 << 26) | (3 << 20));
      vec('vfpmadt.vf', like('vfmacc.vf'), 0xfc00707f, 2 << 26); vec('vfpmadb.vf', like('vfmacc.vf'), 0xfc00707f, 3 << 26);
      for (const [m, f6] of [['vd4dots.vv', 4], ['vd4dotsu.vv', 5], ['vd4dotu.vv', 7]] as const) vec(m, like('vmacc.vv'), 0xfc00707f, f6 << 26);
      for (const c of h.find(/^vqmacc(?:u|us|su)?\.v[vx] </)) { const p = g.pieces(c); p[0] = `nds.${p[0]}`; g.setPieces(c, p); }
      // products of matrices, with their own loads and stores: never masked
      const MM = like('vmacc.vv'), LS = like('vlse8.v'), SS = like('vsse8.v'), at = (c: number, ...l: string[]) => l.map((x) => names(c).indexOf(x));
      ['uu', 'us', 'su', 'ss'].forEach((s, i) => { const m = `vqamm${s}.vv`, [d, x, y] = at(MM, 'vd', 'vs1', 'vs2'); g.setPieces(vec(m, MM, 0xfe00707f, (16 + i) << 25), [`nds.${m}`, ' ', d, ',', x, ',', y]); });
      ['vle8.mk', 'vle8.nk', 'vle8.kn', 'vle32.mn', 'vse8.nk', 'vse8.kn', 'vse32.nm', 'vse32.mn'].forEach((m, i) => { const c = m.startsWith('vs') ? SS : LS, [d, x, y] = at(c, m.startsWith('vs') ? 'vs3' : 'vd', 'rs1', 'rs2'); g.setPieces(vec(m, c, 0xfe00707f, (20 + i) << 25), [`nds.${m}`, ' ', d, ',(', x, '),', y]); });
    }
    note('Andes: xandesperf, codense, bfhcvt, vbfhcvt, vsintload, vpackfph, vdot, vsinth, vqmac, vmm');
  });
}

// ------------------------------------------------------------------------------------------------ Nuclei
/** On 32 bits, the operations that 64-bit processors do on one register, done on pairs of them (dkmada: kmada of 64 bits).
 * name:funct7 with two sources (D7 on opcode 0x7f, DB on 0x7b), name:funct7.rs2 with one, name:funct7.bits with an immediate. */
const D7 = 'dkhm8:47 dkhm16:43 dkadd8:c dkadd16:8 dksub8:d dksub16:9 dkslra8:2f dkslra16:2b', D71 = 'dkabs8:56.10 dkabs16:56.11';
const DB = 'dkhmx8:0 dkhmx16:1 dsmmul:2 dsmmul.u:3 dkwmmul:4 dkwmmul.u:5 dkslra32:7 dkadd32:8 dksub32:9 dkmmac:a dkmmac.u:b dkmmsb:c dkmmsb.u:d dkmada:e dkmaxda:f dkmads:10 dkmadrs:11 dkmaxds:12 dkmsda:13 dkmsxda:14 dsmaqa:15 dsmaqa.su:16 dumaqa:17 dkmda32:18 dkmxda32:19 dkmada32:1a dkmaxda32:1b dkmads32:1c dkmadrs32:1d dkmaxds32:1e dkmsda32:1f dkmsxda32:20 dsmds32:21 dsmdrs32:22 dsmxds32:23 dsmalda:24 dsmalxda:25 dsmalds:26 dsmaldrs:27 dsmalxds:28 dsmslda:29 dsmslxda:2a ddsmaqa:2b ddsmaqa.su:2c ddumaqa:2d dradd16:2e dsub16:2f dradd32:30 dsub32:31 dkmda:32 dkmxda:33 dsmdrs:34 dsmxds:35 dsmbb32:36 dsmbb32.sra14:37 dsmbb32.sra32:38 dsmbt32:39 dsmbt32.sra14:3a dsmbt32.sra32:3b dsmtt32:3c dsmtt32.sra14:3d dsmtt32.sra32:3e dpkbb32:3f dpkbt32:40 dpktt32:41 dpktb32:42 dpktb16:43 dpkbb16:44 dpkbt16:45 dpktt16:46 dsra16:47 dadd16:48 dadd32:49 dsmbb16:4a dsmbt16:4b dsmtt16:4c drcrsa16:4d drcras16:4e dkcrsa16:4f dkcras16:50 drsub16:51 drsub32:52 dstsa32:53 dstas32:54 dkcras32:55 dkcrsa32:56 dcrsa32:57 dcras32:58 dkstsa16:59 dkstas16:5a drcrsa32:5e dmsr16:5f dmsr17:60 dmsr33:61 dsmada16:62 dsmaxda16:63 dksms32.u:64 dmada32:65 dpack32:66 dsma32.u:68 dsmxs32.u:69 dsmxa32.u:6a dsms32.u:6b dsmalbb:6c dsmalbt:6d dsmaltt:6e dkmabb32:6f dkmabt32:70 dkmatt32:71 drcras32:72 dmxsr33:73';
const DB1 = 'dkabs32:6.0 dkclip64:6.1 dredas16:6.2 dredsa16:6.3 dsunpkd810:6.4 dsunpkd820:6.5 dsunpkd830:6.6 dsunpkd831:6.7 dsunpkd832:6.8 dzunpkd810:6.9 dzunpkd820:6.a dzunpkd830:6.b dzunpkd831:6.c dzunpkd832:6.d', DBI = 'dsclip8:5b.3 dsclip16:5c.4 dsclip32:5d.5';
/** Those of the pairs: which of rd, rs1 and rs2 is a pair; null for another instruction. */
export const onPairs = (m: string): { d: boolean; a: boolean; b: boolean; acc: boolean } | null => (!DOUBLE.has(m) ? null : {
  d: !/^(?:dkclip64|dred(?:as|sa)16|dsmax?da16|dmada32|dsmx?[as]32\.u)$/.test(m), a: !/^(?:dmsr1[67]|dpack32)$/.test(m), b: !ALONE.has(m) && !/^(?:dmsr1[67]|dpack32|dkslra\d+|dsra16)$/.test(m),
  acc: /^(?:d?d[su]maqa|dkmm(?:ac|sb)|dkm(?:a(?:da|xda|ds|drs|xds|bb32|bt32|tt32)|s(?:da|xda))|dsma(?:l|x?da16)|dsmsl|dmada32|dksms32)/.test(m) });
const namesOf = (...l: string[]) => new Set(l.flatMap((x) => x.split(' ').map((y) => y.split(':')[0]))), DOUBLE = namesOf(D7, D71, DB, DB1, DBI), ALONE = namesOf(D71, DB1, DBI);

/** Nuclei: the operations on pairs (its sets N1, N2 and N3), the bytes copied in all lanes, and the set Xxlcz, which makes the
 * code smaller: bit fields, loads and stores that move their address, or from the global pointer, branches on a constant. */
export function nuclei(h: RvKit): void {
  const { g, W, xl, n, fix, make, like, names, O, piece, P, K, T, R, ext, other, uname, note, r, u } = h, op = 0x7b;
  fix('riscv:nuclei', () => {
    const A = like('mul'), k = names(A), rd = k.indexOf('rd'), a = k.indexOf('rs1'), b = k.indexOf('rs2'), ram = g.ops(like('lw')).find((o) => o.code === 'LOAD')!.ins[0], two = (m: string): (string | number)[] => [m, ' ', rd, ',', a];
    for (let k = 0; k < (W ? 8 : 4); k++) make(`expd8${k}`, A, ...u((0x12 << 5) | k, 7, 0x7f), (c) => [other(`expd8${k}`, O(c, 'rd'), O(c, 'rs1'))], { pieces: two(`expd8${k}`) });
    if (!W) {
      const wd = (c: number, x: string, w: number) => piece(c, x, 4 * w, 4, 8), pr = (c: number, x: string) => O(c, x, 8);
      /** The products of the words x of rs1 and y of rs2, 64 bits each. */
      const product = (c: number, i: number, x: number, y: number): Op[] => [P('INT_SEXT', T(i, 8), wd(c, 'rs1', x)), P('INT_SEXT', T(i + 1, 8), wd(c, 'rs2', y)), P('INT_MULT', T(i + 2, 8), T(i, 8), T(i + 1, 8))];
      const EXACT: Record<string, Ops> = { dpack32: (c) => [P('PIECE', pr(c, 'rd'), O(c, 'rs1'), O(c, 'rs2'))] };
      for (const [m, code] of [['dadd32', 'INT_ADD'], ['dsub32', 'INT_SUB']] as const) EXACT[m] = (c) => [P(code, T(0, 4), wd(c, 'rs1', 0), wd(c, 'rs2', 0)), P(code, T(1, 4), wd(c, 'rs1', 1), wd(c, 'rs2', 1)), P('PIECE', pr(c, 'rd'), T(1, 4), T(0, 4))];
      for (const [q, x, y] of [['bb', 0, 0], ['bt', 0, 1], ['tb', 1, 0], ['tt', 1, 1]] as const) {
        EXACT[`dpk${q}32`] = (c) => [P('PIECE', T(0, 8), wd(c, 'rs1', x), wd(c, 'rs2', y)), P('COPY', pr(c, 'rd'), T(0, 8))]; EXACT[`dsm${q}32`] = (c) => [...product(c, 0, x, y), P('COPY', pr(c, 'rd'), T(2, 8))];
        for (const s of [14, 32]) EXACT[`dsm${q}32.sra${s}`] = (c) => [...product(c, 0, x, y), P('INT_SRIGHT', pr(c, 'rd'), T(2, 8), K(s, 4))];
      }
      for (const [m, x, y, z, t] of [['dsmds32', 1, 1, 0, 0], ['dsmdrs32', 0, 0, 1, 1], ['dsmxds32', 1, 0, 0, 1]] as const) EXACT[m] = (c) => [...product(c, 0, x, y), ...product(c, 3, z, t), P('INT_SUB', pr(c, 'rd'), T(2, 8), T(5, 8))];
      const add = (m: string, mask: number, val: number, src: string[], o: MakeForm = {}) => {
        const w = onPairs(m)!, of = (c: number, x: string, wide: boolean) => (x === 'imm' ? O(c, x, 4) : wide ? pr(c, x) : O(c, x));
        make(m, A, (mask | (w.d ? 0x80 : 0) | (w.a ? 0x8000 : 0) | (w.b && src.includes('rs2') ? 0x100000 : 0)) >>> 0, val >>> 0, EXACT[m] ?? ((c) => { const out = of(c, 'rd', w.d); return [other(uname(m), out, ...(w.acc ? [out] : []), ...src.map((x) => of(c, x, x === 'rs1' ? w.a : w.b)))]; }), o);
      };
      for (const [l, f3, o] of [[D7, 7, 0x7f], [DB, 0, op]] as const) for (const x of l.split(' ')) { const [m, f7] = x.split(':'); add(m, 0xfe00707f, (parseInt(f7, 16) << 25) | (f3 << 12) | o, ['rs1', 'rs2']); }
      for (const [l, f3, o] of [[D71, 7, 0x7f], [DB1, 0, op]] as const) for (const x of l.split(' ')) { const [m, e] = x.split(':'), [f7, rs2] = e.split('.').map((y) => parseInt(y, 16)); add(m, 0xfff0707f, (f7 << 25) | (rs2 << 20) | (f3 << 12) | o, ['rs1'], { pieces: two(m) }); }
      for (const x of DBI.split(' ')) { const [m, e] = x.split(':'), [f7, bits] = e.split('.').map((y) => parseInt(y, 16)); add(m, (0xfff0707f & ~(((1 << bits) - 1) << 20)) >>> 0, (f7 << 25) | op, ['rs1', 'imm'], { fields: [[3, 'imm', [[20, bits]]]], pieces: [...two(m), ',', 3] }); }
    }

    // loads and stores at rs1, then the displacement added to rs1; a floating-point register keeps ones above a narrow value
    const fa = like('flw'), fs = like('fsd'), bx = (z: number, v: unknown, out: unknown): Op => (z === 8 ? P('COPY', out, v) : P('PIECE', out, K(z === 2 ? 0xffffffffffff : 0xffffffff, 8 - z), v));
    const LD: [number, number][] = [[20, 8]], ST: [number, number][] = [[25, 3], [7, 5]], step = (c: number): Op => P('INT_ADD', O(c, 'rs1'), O(c, 'rs1'), O(c, 'step', xl)), lg = (z: number) => Math.log2(z);
    const moved = (m: string, from: number, x: string, f4: number, f3: number, z: number, f: [number, number][], ops: Ops) => { const l = names(from), i = l.length; make(`xl.${m}`, from, 0xf000707f, ((f4 << 28) | (f3 << 12) | op) >>> 0, ops, { fields: [[i, 'step', f, { signed: true, shift: lg(z) }]], pieces: [`xl.${m}`, ' ', l.indexOf(x), ',', i, '(', l.indexOf('rs1'), ')'] }); };
    for (const [m, f4, z, signed] of [['lb', 0, 1, true], ['lbu', 1, 1, false], ['lh', 2, 2, true], ['lhu', 3, 2, false], ['lw', 4, 4, true], ['lwu', 8, 4, false], ['ld', 9, 8, true]] as const) if (z < xl || (z === xl && signed)) moved(m, A, 'rd', f4, 1, z, LD, (c) => [P('LOAD', T(0, z), ram, O(c, 'rs1')), step(c), ext(O(c, 'rd'), T(0, z), z, signed)]);
    for (const [m, f4, z] of [['sb', 5, 1], ['sh', 6, 2], ['sw', 7, 4], ['sd', 10, 8]] as const) if (z <= xl) moved(m, A, 'rs2', f4, 1, z, ST, (c) => [P('STORE', null, ram, O(c, 'rs1'), piece(c, 'rs2', 0, z)), step(c)]);
    const fdOf = names(fa).find((x) => /^frd/.test(x))!, fsOf = names(fs).find((x) => /^frs2/.test(x))!;
    for (const [m, f4, z] of [['flh', 5, 2], ['flw', 6, 4], ['fld', 7, 8]] as const) moved(m, fa, fdOf, f4, 5, z, LD, (c) => [P('LOAD', T(0, z), ram, O(c, 'rs1')), step(c), bx(z, T(0, z), O(c, fdOf, 8))]);
    for (const [m, f4, z] of [['fsh', 13, 2], ['fsw', 14, 4], ['fsd', 15, 8]] as const) moved(m, fs, fsOf, f4, 5, z, ST, (c) => [P('STORE', null, ram, O(c, 'rs1'), z === 8 ? O(c, fsOf, 8) : piece(c, fsOf, 0, z, 8)), step(c)]);
    // from the global pointer
    const near = (c: number): Op => P('INT_ADD', T(0, xl), R('gp'), O(c, 'offset', xl)), gp = (m: string, mask: number, val: number, x: number, f: [number, number][], z: number, ops: Ops) => make(`xl.${m}`, A, mask, (val | 0x5b) >>> 0, (c) => [near(c), ...ops(c)], { fields: [[3, 'offset', f, { signed: true, shift: lg(z) }]], pieces: [`xl.${m}`, ' ', x, ',', 3], over: () => true });
    const get = (z: number, signed: boolean): Ops => (c) => [P('LOAD', T(1, z), ram, T(0, xl)), ext(O(c, 'rd'), T(1, z), z, signed)], put = (z: number): Ops => (c) => [P('STORE', null, ram, T(0, xl), piece(c, 'rs2', 0, z))];
    gp('lgp.b', 0xc000307f, 0, rd, [[14, 16]], 1, get(1, true)); gp('lgp.bu', 0xc000307f, 0x40000000, rd, [[14, 16]], 1, get(1, false)); gp('sgp.b', 0xc000307f, 0xc0000000, b, [[25, 5], [14, 6], [7, 5]], 1, put(1));
    for (const [m, f3, z, signed] of [['h', 1, 2, true], ['hu', 5, 2, false], ['w', 2, 4, true], ['wu', 6, 4, false], ['d', 3, 8, true]] as const) if (z < xl || (z === xl && signed)) { gp(`lgp.${m}`, 0xc000707f, f3 << 12, rd, [[15, 15]], z, get(z, signed)); if (signed) gp(`sgp.${m}`, 0xc000707f, (2 << 30) | (f3 << 12), b, [[25, 5], [15, 5], [7, 5]], z, put(z)); }

    // bit fields: len bits from bit pos (one more than the number written, for insert, bset and bclr)
    const rrr = (m: string, f7: number, f3: number, ops: Ops) => make(`xl.${m}`, A, ...r(f7, f3, op), ops), one = (m: string, f7: number, ops: Ops) => make(`xl.${m}`, A, ...u(f7 << 5, 1, op), ops, { pieces: two(`xl.${m}`) });
    type Size = (c: number) => [Op[], unknown, unknown];
    const written: Size = (c) => [[], O(c, 'len', 4), O(c, 'pos', 4)], given: Size = (c) => [[P('INT_AND', T(10, 4), piece(c, 'rs2', 0, 4), K(31, 4)), P('INT_RIGHT', T(11, 4), piece(c, 'rs2', 0, 4), K(5, 4)), P('INT_AND', T(12, 4), T(11, 4), K(31, 4))], T(12, 4), T(10, 4)];
    const ones = (i: number, len: unknown): Op[] => [P('INT_LEFT', T(i, xl), K(1, xl), len), P('INT_SUB', T(i + 1, xl), T(i, xl), K(1, xl))];
    const take = (signed: boolean, s: Size): Ops => (c) => { const [o, len, pos] = s(c); return signed ? [...o, P('INT_SRIGHT', T(0, xl), O(c, 'rs1'), pos), P('INT_SUB', T(1, 4), K(n, 4), len), P('INT_LEFT', T(2, xl), T(0, xl), T(1, 4)), P('INT_SRIGHT', O(c, 'rd'), T(2, xl), T(1, 4))] : [...o, P('INT_RIGHT', T(0, xl), O(c, 'rs1'), pos), ...ones(1, len), P('INT_AND', O(c, 'rd'), T(0, xl), T(2, xl))]; };
    const field = (s: Size, c: number): [Op[], unknown, unknown] => { const [o, len, pos] = s(c); return [[...o, P('INT_ADD', T(0, 4), len, K(1, 4)), ...ones(1, T(0, 4)), P('INT_LEFT', T(3, xl), T(2, xl), pos)], T(3, xl), pos]; };
    const setBits = (s: Size): Ops => (c) => { const [o, m] = field(s, c); return [...o, P('INT_OR', O(c, 'rd'), O(c, 'rs1'), m)]; }, clear = (s: Size): Ops => (c) => { const [o, m] = field(s, c); return [...o, P('INT_NEGATE', T(4, xl), m), P('INT_AND', O(c, 'rd'), O(c, 'rs1'), T(4, xl))]; };
    const insert = (s: Size): Ops => (c) => { const [o, m, pos] = field(s, c); return [...o, P('INT_NEGATE', T(4, xl), m), P('INT_AND', T(5, xl), O(c, 'rd'), T(4, xl)), P('INT_LEFT', T(6, xl), O(c, 'rs1'), pos), P('INT_AND', T(7, xl), T(6, xl), m), P('INT_OR', O(c, 'rd'), T(5, xl), T(7, xl))]; };
    for (const [m, top, f3, ops] of [['extract', 0, 5, take(true, written)], ['extractu', 2, 5, take(false, written)], ['insert', 0, 6, insert(written)], ['bset', 2, 6, setBits(written)], ['bclr', 0, 7, clear(written)]] as const) make(`xl.${m}`, A, 0xc000707f, ((top << 30) | (f3 << 12) | op) >>> 0, ops, { fields: [[3, 'len', [[25, 5]]], [4, 'pos', [[20, 5]]]], pieces: [...two(`xl.${m}`), ',', 3, ',', 4] });
    rrr('extractr', 0x20, 5, take(true, given)); rrr('extractur', 0x60, 5, take(false, given)); rrr('insertr', 0x20, 6, insert(given)); rrr('bsetr', 0x60, 6, setBits(given)); rrr('bclrr', 0x20, 7, clear(given));
    // numbers of bits: leading ones that repeat the sign (0 for 0), the highest (ff) or lowest (fl) bit that is 1 or 0, XLEN when none is
    const high = (v: unknown, c: number): Op[] => [P('LZCOUNT', T(1, 4), v), P('INT_SUB', T(2, 4), K(n - 1, 4), T(1, 4)), P('INT_EQUAL', T(3, 1), v, K(0, xl)), P('INT_ZEXT', T(4, 4), T(3, 1)), P('INT_MULT', T(5, 4), T(4, 4), K(n + 1, 4)), P('INT_ADD', T(6, 4), T(2, 4), T(5, 4)), ext(O(c, 'rd'), T(6, 4), 4)];
    const low = (v: unknown, not: unknown, c: number): Op[] => [P('INT_SUB', T(1, xl), v, K(1, xl)), P('INT_AND', T(2, xl), T(1, xl), not), P('POPCOUNT', T(3, 4), T(2, xl)), ext(O(c, 'rd'), T(3, 4), 4)], not = (c: number): Op => P('INT_NEGATE', T(0, xl), O(c, 'rs1'));
    one('abs', 0x72, (c) => [P('INT_SRIGHT', T(0, xl), O(c, 'rs1'), K(n - 1, 4)), P('INT_XOR', T(1, xl), O(c, 'rs1'), T(0, xl)), P('INT_SUB', O(c, 'rd'), T(1, xl), T(0, xl))]);
    one('clb', 0x75, (c) => [P('INT_SRIGHT', T(0, xl), O(c, 'rs1'), K(n - 1, 4)), P('INT_XOR', T(1, xl), O(c, 'rs1'), T(0, xl)), P('LZCOUNT', T(2, 4), T(1, xl)), P('INT_NOTEQUAL', T(3, 1), O(c, 'rs1'), K(0, xl)), P('INT_ZEXT', T(4, 4), T(3, 1)), P('INT_MULT', T(5, 4), T(2, 4), T(4, 4)), ext(O(c, 'rd'), T(5, 4), 4)]);
    one('ff1', 0x77, (c) => high(O(c, 'rs1'), c)); one('ff0', 0x79, (c) => [not(c), ...high(T(0, xl), c)]); one('fl1', 0x76, (c) => [not(c), ...low(O(c, 'rs1'), T(0, xl), c)]); one('fl0', 0x78, (c) => [not(c), ...low(T(0, xl), O(c, 'rs1'), c)]);
    for (const [m, f7] of [['nzmsk', 0x70], ['ffnz', 0x71]] as const) one(m, f7, (c) => [other(`xl_${m}`, O(c, 'rd'), O(c, 'rs1'))]);
    for (let radix = 0; radix < 3; radix++) make('xl.bitrev', A, 0xfe00707f, ((0x58 + radix) << 25 | (1 << 12) | op) >>> 0, (c) => [other('xl_bitrev', O(c, 'rd'), O(c, 'rs1'), K(radix, 4), O(c, 'shift', 4))], { fields: [[3, 'shift', [[20, 5]]]], pieces: [...two('xl.bitrev'), `,${radix},`, 3] });
    make('xl.muli', A, 0xe000707f, 0xc000107b, (c) => [P('INT_MULT', O(c, 'rd'), O(c, 'rs1'), O(c, 'imm', xl))], { fields: [[3, 'imm', [[20, 9]], { signed: true }]], pieces: [...two('xl.muli'), ',', 3] });
    for (const [m, f7, code] of [['slet', 0x73, 'INT_SLESSEQUAL'], ['sletu', 0x74, 'INT_LESSEQUAL']] as const) rrr(m, f7, 1, (c) => [P(code, T(0, 1), O(c, 'rs1'), O(c, 'rs2')), P('INT_ZEXT', O(c, 'rd'), T(0, 1))]);

    // branches: on equality with a constant; when one of two addresses is not aligned; when the bytes of two words differ or
    // one is 0 (t6: their differences); after rd has moved, while it is not rs1 (always backward)
    const TO: [number, number][] = [[31, 1], [7, 1], [25, 6], [8, 4]], rel = { signed: true, shift: 1, rel: true }, go = (c: number): Op => P('CBRANCH', null, g.codeAt(names(c).indexOf('target'), xl), T(9, 1)), M = (x: number) => { let v = 0n; for (let i = 0; i < xl; i++) v = v << 8n | BigInt(x); return K(v, xl); };
    for (const [m, f3, code] of [['beqi', 2, 'INT_EQUAL'], ['bnei', 4, 'INT_NOTEQUAL']] as const) make(`xl.${m}`, A, 0x707f, (f3 << 12) | op, (c) => [P(code, T(9, 1), O(c, 'rs1'), O(c, 'imm', xl)), go(c)], { fields: [[3, 'imm', [[20, 5]], { signed: true }], [4, 'target', TO, rel]], pieces: [`xl.${m}`, ' ', a, ',', 3, ',', 4] });
    const near12: MakeForm['fields'] = [[3, 'target', TO.slice(1), rel]];
    make('xl.addrchk', A, 0x8000707f, 0x3000 | op, (c) => [P('INT_OR', T(0, xl), O(c, 'rs1'), O(c, 'rs2')), P('INT_AND', T(1, xl), T(0, xl), K(xl - 1, xl)), P('INT_NOTEQUAL', T(9, 1), T(1, xl), K(0, xl)), go(c)], { fields: near12, pieces: ['xl.addrchk', ' ', a, ',', b, ',', 3] });
    make('xl.bezm', A, 0x8000707f, (0x80003000 | op) >>> 0, (c) => [P('INT_AND', T(0, xl), O(c, 'rs1'), M(0x7f)), P('INT_AND', T(1, xl), O(c, 'rs2'), M(0x7f)), P('INT_OR', T(2, xl), T(0, xl), M(0x80)), P('INT_SUB', T(3, xl), T(2, xl), T(1, xl)), P('INT_XOR', R('t6'), T(3, xl), M(0x80)),
      P('INT_SUB', T(4, xl), T(0, xl), M(1)), P('INT_AND', T(5, xl), T(4, xl), M(0x80)), P('INT_NOTEQUAL', T(6, 1), T(5, xl), K(0, xl)), P('INT_NOTEQUAL', T(7, 1), T(0, xl), T(1, xl)), P('BOOL_OR', T(9, 1), T(6, 1), T(7, 1)), go(c)], { fields: near12, pieces: ['xl.bezm', ' ', a, ',', b, ',', 3] });
    for (let s = 0; s < 4; s++) for (const zero of [false, true]) make('xl.addibne', A, zero ? 0xfff0707f : 0xe000707f, ((4 + s) * 2 ** 29) + (0x7000 | op), (c) => [P('INT_ADD', T(0, xl), O(c, 'rd'), K(1 << s, xl)), P('INT_NOTEQUAL', T(9, 1), T(0, xl), O(c, 'rs1')), P('COPY', O(c, 'rd'), T(0, xl)), go(c)], { fields: [[3, 'target', zero ? [[20, 9]] : [[31, 1], [20, 9]], zero ? { shift: 1, rel: true } : rel]], over: () => zero, pieces: [...two('xl.addibne'), `,${1 << s},`, 3] });
    // the registers an interrupt saved, loaded again, and the return from it
    const back = g.ops(like('mret')).filter((o) => o.code === 'RETURN'); if (back.length) make('popxret', like('csrrwi'), 0xfff07fff, 0x94c05073, (c) => [other('popxret', T(0, xl), O(c, 'way', 4)), P('RETURN', null, T(0, xl))], { fields: [[names(like('csrrwi')).length, 'way', [[15, 5]]]], pieces: ['popxret', ' ', names(like('csrrwi')).length], over: () => true });
    // products of 4×4 matrices of bytes
    if (h.has('vmacc.vv')) for (const [m, f6] of [['vqmaccu', 0x2e], ['vqmacc', 0x2f], ['vqmaccus', 0x3d], ['vqmaccsu', 0x3e]] as const) make(`xl.${m}.vv`, like('vmacc.vv'), 0xfc00707f, ((f6 << 26) | (1 << 12) | op) >>> 0, null);
    note(`Nuclei: ${W ? '' : 'the operations on pairs of registers (N1, N2, N3), '}expd80 to expd8${W ? 7 : 3}, Xxlcz, Xxlvqmacc, popxret`);
  });
}

/** Nuclei's vector instructions for wireless signals (xxlvw, 32 bits): complex products scaled as they are accumulated, Fourier
 * transforms... They take encodings that the vector extension leaves free, or that Zvbb uses. Named, with their operands. */
const WIDE_FORMS: [mask: number, like: string, operands: string, list: string][] = [
  [0xfc00707f, 'vsub.vv', 'vd,vs2,vs1', 'vdsmul:e4002057 vdsmaco:a8002057 vdscmul:c8000057 vdscmulj:cc000057 vdscmaco:d8000057 vdscmacjo:fc000057 vdscmacor:dc000057 vdscmacjor:f8000057 vdscmacoi:e0000057 vdscmacjoi:d4000057 vdscmulr:e4000057 vdscmuli:e8000057 vdscmuljr:ec000057 vdscmulji:f0000057 vnle:b0002057 vnlm:b8002057 vcpack.vv:a0002057 vredmaxi.vv:4c002057 vredmini.vv:58002057'],
  [0xfc007fff, 'vsub.vv', 'vs2,vs1', 'vdsmac:4000057 vdscmac:d0000057 vdscmacj:d00000d7'], [0xfe00707f, 'vsub.vv', 'vd,vs2,vs1!', 'vfsl.vv:92000057 vfsr.vv:9a000057'],
  [0xfc0ff07f, 'vsub.vv', 'vd,vs2', 'vlsb.v:50000057 vcunpackr.v:44002057 vcunpacki.v:4400a057 vconj.v:f4000057 vdscredsum.v:34002057 vdsredsum.v:54002057'], [0xfc0fffff, 'vsub.vv', 'vs2', 'vdsmacini.v:54000057'], [0xfdf07fff, 'vsub.vx', 'rs1', 'vdsmacini.s:54004057'], [0xfdf07fff, 'vsub.vv', 'imm', 'vdsmacini.i:54003057'],
  [0xfc00707f, 'vsub.vx', 'vd,vs2,rs1', 'vdsredsumn.vs:34004057'], [0xfc00707f, 'vsub.vv', 'vd,vs2,imm', 'vdsredsumn.vi:34003057'], [0xfe00707f, 'vsub.vv', 'vd,vs2,imm', 'vperm.vi:5a003057'],
  [0xfdf0707f, 'vle8.v', 'vd,rs1', 'vlfcb2h.v:1105007 vlfcb2w.v:1206007 vlfch2w.v:1306007 vlfcpa2c.v:1406007 vlfcpb2c.v:1506007'], [0xfdf0707f, 'vse8.v', 'vs3,rs1', 'vsfch2b.v:1105027 vsfcw2b.v:1206027 vsfcw2h.v:1306027 vsfcc2pa.v:1406027 vsfcc2pb.v:1506027'],
  [0xfe0fffff, 'vsub.vv', 'vs2!', 'vlnlp0.v:320020d7 vlnlp1.v:32002157'], [0xfe0ff07f, 'vsub.vv', 'vd,vs2!', 'vfcvt.b2h.v:22083057 vfcvt.b2w.v:2208b057 vfcvt.h2w.v:22093057 vfcvt.p2c.v:2209b057 vfcvt.h2b.v:220c3057 vfcvt.w2b.v:220cb057 vfcvt.w2h.v:220d3057 vfcvt.c2p.v:220db057'],
  [0xfe00707f, 'mul', 'rd,rs2,rs1', 'fft64:100b fft128:200100b fft256:400100b fft512:600100b ifft64:1000100b ifft128:1200100b ifft256:1400100b ifft512:1600100b'], [0xfe0ff07f, 'mul', 'rd,rs2', 'vsync:b'],
];
/** Every one of them has two forms, .vv and .vs (its first source is one element for all), where its name has no suffix. */
const wide = WIDE_FORMS.flatMap(([mask, of, operands, list]) => list.split(' ').flatMap((x) => { const [m, v] = x.split(':'), val = parseInt(v, 16), one = m.includes('.') || of === 'mul'; return one ? [{ m, val, mask, of, operands }] : [{ m: `${m}.vv`, val, mask, of, operands }, { m: `${m}.vs`, val: val + 0x4000, mask, of, operands }]; }));
export const WIRELESS = new Set(wide.map((x) => x.m));
export function wireless(h: RvKit): void {
  const { fix, make, like, names, O, R, other, uname, note, drop } = h; if (h.W || !h.has('vsub.vv')) return;
  fix('riscv:xxlvw', () => {
    drop(/^(?:vqmacc|vdotu?\.v)/); // of drafts of the vector extension, at the same encodings
    for (const { m, val, mask, of, operands } of wide) {
      const from = like(of), l = names(from), at = (x: string) => (x === 'imm' ? l.length : l.indexOf(x)), list = operands.replace('!', '').split(','), masked = of !== 'mul' && !operands.endsWith('!') && !(mask & 0x2000000);
      if (list.some((x) => at(x) < 0)) throw new Error(`${m}: ${operands} in ${l.join(' ')}`);
      // with and without the mask: as precise as the instructions of Zvbb whose encodings they take
      for (const on of masked ? [0, 1] : [1]) make(m, from, (masked ? mask | 0x2000000 : mask) >>> 0, (masked && on ? val | 0x2000000 : val) >>> 0, (c) => [other(uname(m), /^[vr]d$/.test(list[0]) ? O(c, list[0]) : null, ...list.filter((x) => !/^[vr]d$/.test(x)).map((x) => (x === 'imm' ? O(c, x, 4) : O(c, x))), ...(on ? [] : [R('v0')]))],
        { fields: list.includes('imm') ? [[l.length, 'imm', [[15, 5]]]] : [], pieces: [m, ' ', ...list.flatMap((x, i) => (i ? [',', at(x)] : [at(x)])), ...(masked ? [l.indexOf('vm')] : [])], over: () => true });
    }
    note('xxlvw: 84 vector instructions, by name');
  });
}

// ------------------------------------------------------------------------------------------------ Zclsd
/** Pairs of registers in 16 bits (32-bit processors): in place of c.flw, c.fsw, c.flwsp and c.fswsp. */
export function zclsd(h: RvKit): void {
  const { g, W, xl, fix, make, like, names, O, P, K, T, R, note, drop } = h; if (W) return;
  fix('riscv:zclsd', () => {
    drop(/^c\.f(?:lw|sw|lwsp|swsp) </);
    const N = like('c.lw'), i = names(N).length, base = 'cr0709s', bi = names(N).indexOf(base), ram = g.ops(like('lw')).find((o) => o.code === 'LOAD')!.ins[0];
    const run = (store: boolean, reg: number, sp: boolean): Ops => (c) => [P('INT_ADD', T(0, xl), sp ? R('sp') : O(c, base), O(c, 'uimm', xl)), P('INT_ADD', T(1, xl), T(0, xl), K(4, xl)), ...(store ? [P('STORE', null, ram, T(0, xl), reg ? R(X[reg]) : K(0, 4)), P('STORE', null, ram, T(1, xl), reg ? R(X[reg + 1]) : K(0, 4))] : [P('LOAD', T(2, 4), ram, T(0, xl)), P('LOAD', R(X[reg + 1]), ram, T(1, xl)), P('COPY', R(X[reg]), T(2, 4))])];
    const form = (m: string, reg: number, f: [number, number][], sp: boolean): MakeForm => ({ len: 2, fields: [[i, 'uimm', f, { shift: 3 }]], pieces: [m, ' ', `${X[reg]},`, i, ...(sp ? ['(sp)'] : ['(', bi, ')'])] });
    for (let x = 0; x < 8; x += 2) for (const [m, f3, store] of [['c.ld', 3, false], ['c.sd', 7, true]] as const) make(m, N, 0xe01f, (f3 << 13) | (x << 2), run(store, x + 8, false), form(m, x + 8, [[5, 2], [10, 3]], false));
    for (let x = 0; x < 32; x += 2) { if (x) make('c.ldsp', N, 0xef83, 0x6002 | (x << 7), run(false, x, true), form('c.ldsp', x, [[2, 3], [12, 1], [5, 2]], true)); make('c.sdsp', N, 0xe07f, 0xe002 | (x << 2), run(true, x, true), form('c.sdsp', x, [[7, 3], [10, 3]], true)); }
    note('Zclsd');
  });
}

// ------------------------------------------------------------------------------------------------ custom0 to custom3
/** The instructions of an unknown maker, as the assembler writes them: registers by name where funct3 says so (its bits: a
 * destination, a first and a second source), every other field as a number. */
export function custom(h: RvKit, taken: number[] = []): void {
  const { fix, make, like, names, O, K, other, note, drop, has } = h; if (!has('custom0')) return;
  fix('riscv:custom', () => {
    drop(/^custom[0-3](?:\.\w+)*(?: |$)/); const A = like('mul'), k = names(A), at: Record<string, number> = { rd: k.indexOf('rd'), rs1: k.indexOf('rs1'), rs2: k.indexOf('rs2') };
    [0x0b, 0x2b, 0x5b, 0x7b].forEach((op, c) => { if (!taken.includes(op)) for (let f3 = 0; f3 < 8; f3++) {
      const has2 = f3 & 1, has1 = f3 & 2, out = f3 & 4, m = `custom${c}`, fields: Field[] = [[3, 'funct7', [[25, 7]]]], more = (name: string, lo: number) => { fields.push([3 + fields.length, name, [[lo, 5]]]); return 2 + fields.length; };
      const d = out ? at.rd : more('n1', 7), s1 = has1 ? at.rs1 : more('n2', 15), s2 = has2 ? at.rs2 : more('n3', 20);
      make(m, A, 0x707f, (f3 << 12) | op, (x) => [other(m, out ? O(x, 'rd') : null, K(f3, 4), O(x, 'funct7', 4), ...(out ? [] : [O(x, 'n1', 4)]), has1 ? O(x, 'rs1') : O(x, 'n2', 4), has2 ? O(x, 'rs2') : O(x, 'n3', 4))], { fields, pieces: [m, ' ', `0x${f3},`, 3, ',', d, ',', s1, ',', s2], over: () => 'after' });
    } });
    note('custom0 to custom3: every field of the instruction');
  });
}
