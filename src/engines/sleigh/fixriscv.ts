// RISC-V: what the published grammar gets wrong or lacks, corrected where it is read (the instruction decoder and the
// grammar of the decompiler engine). It dates from the drafts of the extensions: bit manipulation 0.92, cryptography
// before its last encodings, vectors before 1.0; and 945 of its 1,230 instructions have no p-code at all, so that sh2add,
// clz, rol or vadd.vv were read as doing nothing, without a word about it.
//
//  - names: those of the ratified specifications (bset for sbset, add.uw for addu.w, vcpop.m for vpopc.m...);
//  - p-code of the ratified scalar extensions (Zba, Zbb, Zbs, Zbkb, Zknh, Zksh, Zicond, Zcb, Zfhmin...), exact; what has no
//    short form in p-code (minimum, carry-less product, a round of AES, a vector instruction) is a user operation named
//    after the instruction, with its operands: visible in the decompiled code, computed by the emulator (dynamic/rvops.ts);
//  - fmv.x.w read memory at the address held by the floating-point register; it moves its 32 low bits;
//  - fcvt to an integer ignored the rounding mode of the instruction (all truncated, lrint included);
//  - vector instructions with a floating-point scalar printed an integer register; shifts, slides and vrgather.vi printed
//    a negative number for an unsigned one; segment loads and stores printed the name of the plain ones;
//  - the instructions the grammar does not know (about 300): vsetivli, vlm.v, vluxei, Zvbb, Zvbc, Zvk*, Zcb, Zcmp, Zcmt,
//    Zicond, Zicbom, Zicboz, Zawrs, Zimop, Zcmop, Zicfiss, Zacas, Zabha, Zalasr, Zilsd, Zfh, Zfa, Zfbfmin, Svinval, Q...
//  - instructions of the drafts at encodings that no version of them has: fsri, saes64, ssha512, the packed SIMD (fixrvext.ts).
//
// Some sets share encodings, so they are read in variants of the language (see VARIANTS): Zcmp and Zcmt and the byte and
// halfword loads of the WCH cores take those of the double-precision compressed ones, Zclsd those of the single-precision
// ones, T-Head and Andes use the opcodes left to the makers (fixrvext.ts).
import { allLeaves, kit, type Bits, type Grammar, type Op, type Pat } from './fixarm.ts';
import { custom, nuclei, packed, wireless, xandes, xthead, zclsd, type MakeForm, type RvKit } from './fixrvext.ts';
import { riscvCsr } from '../../native/hwregs.ts';

/** Variants of RISCV:LE:32 and RISCV:LE:64: the same grammar files with the instructions of other sets, in place of those whose
 * encodings they take. (AndeStar_v5: the name of the published grammar, whose bfos and compressed forms are wrong or old.) */
export const VARIANTS: Record<string, { name: string; sets: string[] }> = {
  'RISCV:LE:32:Nuclei': { name: 'RISC-V 32 of Nuclei (N200, N300, N900: xxldsp with n1x to n3x, xxlcz)', sets: ['xnuclei'] },
  'RISCV:LE:64:Nuclei': { name: 'RISC-V 64 of Nuclei (NX600, NX900, UX900, NX1000: xxldsp, xxlcz, xxlvqmacc)', sets: ['xnuclei'] },
  'RISCV:LE:32:Nuclei+Xxlvw': { name: 'RISC-V 32 of Nuclei with the vector instructions for wireless (xxlvw: vdscmul.vv, fft64…)', sets: ['xnuclei', 'xxlvw'] },
  'RISCV:LE:32:Zcmp': { name: 'RISC-V 32 with Zcmp and Zcmt (cm.push, cm.popret, cm.jt), without D', sets: ['zcmp'] },
  'RISCV:LE:64:Zcmp': { name: 'RISC-V 64 with Zcmp and Zcmt (cm.push, cm.popret, cm.jt), without D', sets: ['zcmp'] },
  'RISCV:LE:32:Zclsd': { name: 'RISC-V 32 with Zclsd (c.ld, c.sd: pairs of registers), Zcmp and Zcmt, without c.flw and D', sets: ['zcmp', 'zclsd'] },
  'RISCV:LE:32:XW': { name: 'RISC-V 32 of WCH (QingKe: xw.c.lbu, xw.c.sh…), without D', sets: ['xw'] },
  'RISCV:LE:32:XThead': { name: 'RISC-V 32 of T-Head (XuanTie E902, E906, E907: th.lrw, th.ext, packed SIMD 0.9)', sets: ['xthead'] },
  'RISCV:LE:64:XThead': { name: 'RISC-V 64 of T-Head (XuanTie C906, C910, C920: th.lrd, th.ldd, th.ext)', sets: ['xthead'] },
  'RISCV:LE:32:AndeStar_v5': { name: 'RISC-V 32 of Andes (D25F, D45: nds.lwgp, nds.bfoz, exec.it, packed SIMD 0.5)', sets: ['xandes'] },
  'RISCV:LE:64:AndeStar_v5': { name: 'RISC-V 64 of Andes (AX25, AX45, NX27V: nds.ldgp, nds.bfoz, exec.it, packed SIMD 0.5)', sets: ['xandes'] },
  'RISCV:LE:32:AndeStar_v5_Zcb': { name: 'RISC-V 32 of Andes, cores with Zcb (nexec.it in place of exec.it)', sets: ['xandes', 'nexec'] },
  'RISCV:LE:64:AndeStar_v5_Zcb': { name: 'RISC-V 64 of Andes, cores with Zcb (AX66: nexec.it in place of exec.it)', sets: ['xandes', 'nexec'] },
};

/** Several sets in one name, as processors combine them: RISCV:LE:32:XThead+Zcmp. Null when the name is not made of known ones. */
export function joined(id: string): { of: string; variant: string; name: string; sets: string[] } | null {
  const m = /^(RISCV:LE:(32|64)):(\w+(?:\+\w+)+)$/.exec(id), l = m?.[3].split('+').map((x) => (x === 'Xxlvw' && m[2] === '32' ? { name: '', sets: ['xxlvw'] } : VARIANTS[`${m[1]}:${x}`])); if (!m || !l?.every(Boolean)) return null;
  return { of: `${m[1]}:default`, variant: m[3], name: `RISC-V ${m[2]} with the sets of ${m[3].split('+').join(' and ')}`, sets: [...new Set(l.flatMap((x) => x.sets))] };
}

/** Names of the drafts, and those of the ratified specifications. */
const NAMES: [RegExp, string][] = [
  [/^bext </, 'bcompress'], [/^bdep </, 'bdecompress'], [/^bextw </, 'bcompressw'], [/^bdepw </, 'bdecompressw'],
  [/^sbset </, 'bset'], [/^sbclr </, 'bclr'], [/^sbinv </, 'binv'], [/^sbext </, 'bext'], [/^sbseti </, 'bseti'], [/^sbclri </, 'bclri'], [/^sbinvi </, 'binvi'], [/^sbexti </, 'bexti'],
  [/^pcnt </, 'cpop'], [/^pcntw </, 'cpopw'], [/^addu\.w </, 'add.uw'], [/^sh1addu\.w </, 'sh1add.uw'], [/^sh2addu\.w </, 'sh2add.uw'], [/^sh3addu\.w </, 'sh3add.uw'], [/^slliu\.w </, 'slli.uw'],
  [/^vmandnot\.mm </, 'vmandn.mm'], [/^vmornot\.mm </, 'vmorn.mm'], [/^vpopc\.m </, 'vcpop.m'], [/^vfredsum\.vs </, 'vfredusum.vs'], [/^vfwredsum\.vs </, 'vfwredusum.vs'],
];

/** Instructions that do nothing the p-code could say (hints, the no-operation). */
const NOTHING = /^(?:nop|c\.nop|unimp|sfence\.vm)(?: |$)/;
/** Vector instructions that read their destination: products added to it, slides that leave its first elements, insertions. */
const READS_VD = /^v(?:f?w?n?m(?:acc|sac|add|sub)(?:su|us|u|bf16)?\.v|fw?n?m(?:acc|sac|add|sub)\.v|qmacc|f?dotu?\.|slideup\.|fslide1up|slide1up|compress|mv\.s\.x|fmv\.s\.f|aes(?:z|df|dm|ef|em|kf2)|sha2|sm4r|sm3c|ghsh|gmul)|^(?:th\.vmaqa|nds\.v(?:d4dot|qmacc)|xl\.vqmacc)/;

/**
 * The corrections, on either reader of a RISC-V grammar; sets: the additional instructions of a variant. Returns what was
 * corrected (“error:…” for a correction that failed).
 */
export function rvFixes(g: Grammar, sets: string[] = []): string[] {
  const done: string[] = [];
  const { find, fix, P, K, T, R, place, move, restrict, pairs, withBits, bitIs } = kit(g, done);
  const xl = g.registerPlace('a0')?.size ?? 8, n = xl * 8, W = xl === 8, H = xl / 2;
  const bytes = (v: number, len: number) => Array.from({ length: len }, (_, i) => (v >>> (8 * i)) & 255);
  const pat = (mask: number, val: number, len = 4): Pat => ({ ctx: { m: [], v: [] }, ins: { m: bytes(mask, len), v: bytes((val & mask) >>> 0, len) } as Bits });
  /** Constructors by their text up to the first operand, read once: the grammar has more than a thousand. */
  const first = new Map<string, number[]>(); const key = (t: string) => t.split(' ')[0].replace(/<.*/, '');
  const index = () => { first.clear(); for (let i = 0; i < g.count(); i++) { const k = key(g.text(i)); (first.get(k) ?? first.set(k, []).get(k)!).push(i); } };
  index();
  const has = (m: string) => first.has(m);
  const like = (m: string, form?: RegExp): number => { const l = (first.get(m) ?? []).filter((i) => !form || form.test(g.text(i))); if (!l.length) throw new Error(`no ${m}${form ? ` ${form.source}` : ''}`); return l[0]; };
  // ---- operands
  const names = (c: number) => g.operandNames(c);
  const O = (c: number, k: string, size?: number) => { const i = names(c).indexOf(k); if (i < 0) throw new Error(`${g.text(c)}: no ${k}`); return g.operand(i, size); };
  const piece = (c: number, k: string, at: number, size: number, total = xl) => { const i = names(c).indexOf(k); if (i < 0) throw new Error(`${g.text(c)}: no ${k}`); return size === total ? g.operand(i) : g.operandPiece(i, at, size, total); };
  const build = (c: number): Op[] => names(c).map((_, k) => P('BUILD', null, K(k, 4)));
  const set = (c: number, ops: Op[]) => g.setOps(c, [...build(c), ...ops]);
  const empty = (c: number) => g.ops(c).every((o) => o.code === 'BUILD');
  /** v (of size bytes) written to an operand of XLEN bits, extended by its sign or by zeros. */
  const ext = (out: unknown, v: unknown, size: number, signed = false, to = xl): Op => P(size === to ? 'COPY' : signed ? 'INT_SEXT' : 'INT_ZEXT', out, v);
  const other = (name: string, out: unknown, ...ins: unknown[]): Op => P('CALLOTHER', out, g.userop(name), ...ins);
  const uname = (m: string) => m.replace(/^c\./, '').replace(/[.<].*$/, (x) => x.replace(/<.*/, '').replace(/\./g, '_'));
  /** Where the instruction ends: the target of the jumps inside a template. */
  const after = () => { const j = g.ops(like('sc.w')).find((o) => o.code === 'CBRANCH'); if (!j) throw new Error('inst_next'); return j.ins[0]; };

  /** A new instruction: like another one (its operands), under its own name, encoding and p-code; pieces: another printed
   * form; fields: immediates that the grammar does not have. */
  const make = (name: string, from: number, mask: number, val: number, ops: ((c: number) => Op[]) | null, o: MakeForm = {}): number => {
    const c = g.clone(from, name); for (const f of o.fields ?? []) g.field(c, ...f);
    if (o.pieces) g.setPieces(c, o.pieces); else if (!g.text(c).startsWith(name)) throw new Error(`${g.text(c)} for ${name}`);
    const l = o.pats ?? [pat(mask, val, o.len ?? 4)];
    for (const p of l) place(c, p, o.over ?? (() => false), true);
    for (const p of l) place(c, p, o.over ?? (() => false));
    if (ops) set(c, ops(c)); else g.setOps(c, []);
    (first.get(name) ?? first.set(name, []).get(name)!).push(c);
    return c;
  };
  const said: string[] = []; const note = (s: string) => { if (!said.includes(s)) { said.push(s); done.push(`riscv: ${s}`); } };
  const drop = (re: RegExp): number => { let k = 0; for (const c of find(re)) { for (const p of pairs(c)) { p.leaf.remove(p.k); k++; } } return k; };
  const opcode = (p: Pat): number => (((p.ins.m[0] ?? 0) & 0x7f) === 0x7f ? (p.ins.v[0] ?? 0) & 0x7f : -1);
  /** Every instruction of an opcode removed. */
  const dropAt = (op: number): number => { let k = 0; allLeaves(g.root, (l) => { for (let i = l.pats.length - 1; i >= 0; i--) if (opcode(l.pats[i].pat) === op) { l.remove(i); k++; } }); return k; };

  // ---- encodings: R-type, one source, I-type of the system instructions
  const r = (f7: number, f3: number, op = 0x33): [number, number] => [0xfe00707f, ((f7 << 25) | (f3 << 12) | op) >>> 0];
  const u = (f12: number, f3: number, op = 0x13): [number, number] => [0xfff0707f, ((f12 << 20) | (f3 << 12) | op) >>> 0];

  // ------------------------------------------------------------------ names
  fix('riscv:names', () => {
    // vamo and the reserved widths of the drafts of the vector extension: their encodings are the byte and halfword atomics now
    if (drop(/^vamo\w+ei\d+\.v </)) note('vector atomics of the drafts removed (encodings of Zabha)');
    if (drop(/^v[ls](?:s|[ou]?x)?ei?(?:128|256|512|1024)(?:ff)?\.v </)) note('vector elements of 128 to 1024 bits removed (reserved)');
    for (const [re, to] of NAMES) for (const c of find(re)) { const p = g.pieces(c); if (typeof p[0] !== 'string') continue; p[0] = to; g.setPieces(c, p); note(`names of the ratified specifications`); }
    for (const c of find(/^v[ls]xei\d+\.v </)) { const p = g.pieces(c); p[0] = String(p[0]).replace(/^v([ls])xei/, 'v$1oxei'); g.setPieces(c, p); }
    index();
  });

  // Encodings that no version of the drafts has: fsri with the opcode of the instructions with two registers, two groups of
  // the cryptography on custom-2; and pollentropy on the encoding of ssha256.sig0 a0 (the draft itself has them collide)
  fix('riscv:drafts', () => {
    const f = find(/^fsri </)[0];
    if (f !== undefined && pairs(f).some((e) => opcode(e.pat) === 0x33)) {
      for (const c of find(/^(?:sroi|gorci|grevi|unshfli|srai|srli|rori|bexti) /)) restrict(c, (p) => (opcode(p) === 0x13 && bitIs(p, 26) < 0 ? [withBits(p, [[26, 0]])] : [p]));
      move(f, (p) => (opcode(p) === 0x33 ? [withBits(p, [[5, 0]])] : [p])); note('fsri on its opcode'); }
    for (const c of find(/^(?:saes64|ssha512)\.\S+ /)) if (pairs(c).some((e) => opcode(e.pat) === 0x5b)) { move(c, (p) => (opcode(p) === 0x5b ? [withBits(p, [[6, 0], [5, 1], [4, 0]])] : [p])); note('saes64 and ssha512 on their opcode'); }
    if (drop(/^pollentropy /)) note('pollentropy removed: ssha256.sig0 a0');
  });

  // ------------------------------------------------------------------ p-code of the scalar instructions without any
  const sh = (c: number, y: string, i = 0): [Op, unknown] => { const t = T(i, xl); return [P('INT_AND', t, O(c, y), K(n - 1, xl)), t]; };
  const imm = (c: number): unknown => { const k = names(c).find((x) => /^(?:op\d{4}|shamt\d)$/.test(x)); if (!k) throw new Error(`${g.text(c)}: no shift amount`); return O(c, k, 4); };
  const w4 = (c: number, k: string) => piece(c, k, 0, 4);
  /** x turned right by s (a constant) of its size·8 bits: two shifts and an or. */
  const ror = (x: unknown, s: number, size: number, i: number): [Op[], unknown] => [[P('INT_RIGHT', T(i, size), x, K(s, 4)), P('INT_LEFT', T(i + 1, size), x, K(size * 8 - s, 4)), P('INT_OR', T(i + 2, size), T(i, size), T(i + 1, size))], T(i + 2, size)];
  /** Exclusive or of turns and shifts of x (sigma functions of SHA-2, P functions of SM3). */
  const sigma = (c: number, x: unknown, size: number, turns: number[], shift = 0, self = false): Op[] => {
    const ops: Op[] = [], parts: unknown[] = self ? [x] : []; let i = 0;
    for (const s of turns) { const [o, v] = ror(x, s, size, i); ops.push(...o); parts.push(v); i += 3; }
    if (shift) { ops.push(P('INT_RIGHT', T(i, size), x, K(shift, 4))); parts.push(T(i, size)); i++; }
    let v = parts[0]; for (const q of parts.slice(1)) { ops.push(P('INT_XOR', T(i, size), v, q)); v = T(i, size); i++; }
    return [...ops, ext(O(c, 'rd'), v, size, true)];
  };
  const SCALAR: Record<string, (c: number) => Op[]> = {
    andn: (c) => [P('INT_NEGATE', T(0, xl), O(c, 'rs2')), P('INT_AND', O(c, 'rd'), O(c, 'rs1'), T(0, xl))],
    orn: (c) => [P('INT_NEGATE', T(0, xl), O(c, 'rs2')), P('INT_OR', O(c, 'rd'), O(c, 'rs1'), T(0, xl))],
    xnor: (c) => [P('INT_XOR', T(0, xl), O(c, 'rs1'), O(c, 'rs2')), P('INT_NEGATE', O(c, 'rd'), T(0, xl))],
    clz: (c) => [P('LZCOUNT', T(0, 4), O(c, 'rs1')), ext(O(c, 'rd'), T(0, 4), 4)],
    clzw: (c) => [P('LZCOUNT', T(0, 4), w4(c, 'rs1')), ext(O(c, 'rd'), T(0, 4), 4)],
    cpop: (c) => [P('POPCOUNT', T(0, 4), O(c, 'rs1')), ext(O(c, 'rd'), T(0, 4), 4)],
    cpopw: (c) => [P('POPCOUNT', T(0, 4), w4(c, 'rs1')), ext(O(c, 'rd'), T(0, 4), 4)],
    ctz: (c) => [P('INT_NEGATE', T(0, xl), O(c, 'rs1')), P('INT_SUB', T(1, xl), O(c, 'rs1'), K(1, xl)), P('INT_AND', T(2, xl), T(0, xl), T(1, xl)), P('POPCOUNT', T(3, 4), T(2, xl)), ext(O(c, 'rd'), T(3, 4), 4)],
    ctzw: (c) => [P('INT_NEGATE', T(0, 4), w4(c, 'rs1')), P('INT_SUB', T(1, 4), w4(c, 'rs1'), K(1, 4)), P('INT_AND', T(2, 4), T(0, 4), T(1, 4)), P('POPCOUNT', T(3, 4), T(2, 4)), ext(O(c, 'rd'), T(3, 4), 4)],
    'sext.b': (c) => [P('INT_SEXT', O(c, 'rd'), piece(c, 'rs1', 0, 1))], 'sext.h': (c) => [P('INT_SEXT', O(c, 'rd'), piece(c, 'rs1', 0, 2))],
    rol: (c) => { const [a, t] = sh(c, 'rs2'); return [a, P('INT_SUB', T(1, xl), K(n, xl), t), P('INT_LEFT', T(2, xl), O(c, 'rs1'), t), P('INT_RIGHT', T(3, xl), O(c, 'rs1'), T(1, xl)), P('INT_OR', O(c, 'rd'), T(2, xl), T(3, xl))]; },
    ror: (c) => { const [a, t] = sh(c, 'rs2'); return [a, P('INT_SUB', T(1, xl), K(n, xl), t), P('INT_RIGHT', T(2, xl), O(c, 'rs1'), t), P('INT_LEFT', T(3, xl), O(c, 'rs1'), T(1, xl)), P('INT_OR', O(c, 'rd'), T(2, xl), T(3, xl))]; },
    rori: (c) => [P('INT_SUB', T(1, 4), K(n, 4), imm(c)), P('INT_RIGHT', T(2, xl), O(c, 'rs1'), imm(c)), P('INT_LEFT', T(3, xl), O(c, 'rs1'), T(1, 4)), P('INT_OR', O(c, 'rd'), T(2, xl), T(3, xl))],
    rolw: (c) => [P('INT_AND', T(0, 4), w4(c, 'rs2'), K(31, 4)), P('INT_SUB', T(1, 4), K(32, 4), T(0, 4)), P('INT_LEFT', T(2, 4), w4(c, 'rs1'), T(0, 4)), P('INT_RIGHT', T(3, 4), w4(c, 'rs1'), T(1, 4)), P('INT_OR', T(4, 4), T(2, 4), T(3, 4)), ext(O(c, 'rd'), T(4, 4), 4, true)],
    rorw: (c) => [P('INT_AND', T(0, 4), w4(c, 'rs2'), K(31, 4)), P('INT_SUB', T(1, 4), K(32, 4), T(0, 4)), P('INT_RIGHT', T(2, 4), w4(c, 'rs1'), T(0, 4)), P('INT_LEFT', T(3, 4), w4(c, 'rs1'), T(1, 4)), P('INT_OR', T(4, 4), T(2, 4), T(3, 4)), ext(O(c, 'rd'), T(4, 4), 4, true)],
    roriw: (c) => [P('INT_SUB', T(1, 4), K(32, 4), imm(c)), P('INT_RIGHT', T(2, 4), w4(c, 'rs1'), imm(c)), P('INT_LEFT', T(3, 4), w4(c, 'rs1'), T(1, 4)), P('INT_OR', T(4, 4), T(2, 4), T(3, 4)), ext(O(c, 'rd'), T(4, 4), 4, true)],
    pack: (c) => [P('PIECE', O(c, 'rd'), piece(c, 'rs2', 0, H), piece(c, 'rs1', 0, H))],
    packh: (c) => [P('PIECE', T(0, 2), piece(c, 'rs2', 0, 1), piece(c, 'rs1', 0, 1)), P('INT_ZEXT', O(c, 'rd'), T(0, 2))],
    packw: (c) => [P('PIECE', T(0, 4), piece(c, 'rs2', 0, 2), piece(c, 'rs1', 0, 2)), ext(O(c, 'rd'), T(0, 4), 4, true)],
    bset: (c) => { const [a, t] = sh(c, 'rs2'); return [a, P('INT_LEFT', T(1, xl), K(1, xl), t), P('INT_OR', O(c, 'rd'), O(c, 'rs1'), T(1, xl))]; },
    bclr: (c) => { const [a, t] = sh(c, 'rs2'); return [a, P('INT_LEFT', T(1, xl), K(1, xl), t), P('INT_NEGATE', T(2, xl), T(1, xl)), P('INT_AND', O(c, 'rd'), O(c, 'rs1'), T(2, xl))]; },
    binv: (c) => { const [a, t] = sh(c, 'rs2'); return [a, P('INT_LEFT', T(1, xl), K(1, xl), t), P('INT_XOR', O(c, 'rd'), O(c, 'rs1'), T(1, xl))]; },
    bext: (c) => { const [a, t] = sh(c, 'rs2'); return [a, P('INT_RIGHT', T(1, xl), O(c, 'rs1'), t), P('INT_AND', O(c, 'rd'), T(1, xl), K(1, xl))]; },
    bseti: (c) => [P('INT_LEFT', T(1, xl), K(1, xl), imm(c)), P('INT_OR', O(c, 'rd'), O(c, 'rs1'), T(1, xl))],
    bclri: (c) => [P('INT_LEFT', T(1, xl), K(1, xl), imm(c)), P('INT_NEGATE', T(2, xl), T(1, xl)), P('INT_AND', O(c, 'rd'), O(c, 'rs1'), T(2, xl))],
    binvi: (c) => [P('INT_LEFT', T(1, xl), K(1, xl), imm(c)), P('INT_XOR', O(c, 'rd'), O(c, 'rs1'), T(1, xl))],
    bexti: (c) => [P('INT_RIGHT', T(1, xl), O(c, 'rs1'), imm(c)), P('INT_AND', O(c, 'rd'), T(1, xl), K(1, xl))],
    'add.uw': (c) => [P('INT_ZEXT', T(0, xl), w4(c, 'rs1')), P('INT_ADD', O(c, 'rd'), T(0, xl), O(c, 'rs2'))],
    'slli.uw': (c) => [P('INT_ZEXT', T(0, xl), w4(c, 'rs1')), P('INT_LEFT', O(c, 'rd'), T(0, xl), imm(c))],
  };
  for (const k of [1, 2, 3]) {
    SCALAR[`sh${k}add`] = (c) => [P('INT_LEFT', T(0, xl), O(c, 'rs1'), K(k, 4)), P('INT_ADD', O(c, 'rd'), T(0, xl), O(c, 'rs2'))];
    SCALAR[`sh${k}add.uw`] = (c) => [P('INT_ZEXT', T(1, xl), w4(c, 'rs1')), P('INT_LEFT', T(0, xl), T(1, xl), K(k, 4)), P('INT_ADD', O(c, 'rd'), T(0, xl), O(c, 'rs2'))];
  }
  // the single-bit operations of the draft on words
  for (const [m, code] of [['sbset', 'INT_OR'], ['sbclr', 'INT_AND'], ['sbinv', 'INT_XOR'], ['sbext', '']] as const) for (const i of [false, true]) SCALAR[`${m}${i ? 'iw' : 'w'}`] = (c) => {
    const [a, s]: [Op[], unknown] = i ? [[], imm(c)] : [[P('INT_AND', T(0, 4), w4(c, 'rs2'), K(31, 4))], T(0, 4)];
    if (!code) return [...a, P('INT_RIGHT', T(1, 4), w4(c, 'rs1'), s), P('INT_AND', T(2, 4), T(1, 4), K(1, 4)), ext(O(c, 'rd'), T(2, 4), 4)];
    return [...a, P('INT_LEFT', T(1, 4), K(1, 4), s), ...(m === 'sbclr' ? [P('INT_NEGATE', T(2, 4), T(1, 4))] : []), P(code, T(3, 4), w4(c, 'rs1'), m === 'sbclr' ? T(2, 4) : T(1, 4)), ext(O(c, 'rd'), T(3, 4), 4, true)];
  };
  fix('riscv:scalar', () => {
    for (const [m, f] of Object.entries(SCALAR)) for (const c of first.get(m) ?? []) if (empty(c)) { set(c, f(c)); note('p-code of Zba, Zbb, Zbs and Zbkb'); }
  });
  // The forms with one encoding of their own among the draft instructions with an immediate
  fix('riscv:bytes', () => {
    const one = (m: string) => like(m), two = (c: number): (string | number)[] => { const p = g.pieces(c), d = names(c).indexOf('rd'), s = names(c).indexOf('rs1'); return [p[0], ' ', d, ',', s]; };
    const un = (name: string, from: string, f12: number, f3: number, ops: (c: number) => Op[], op = 0x13) => { if (!has(name)) { const c0 = one(from), [m, v] = u(f12, f3, op); make(name, c0, m, v, ops, { pieces: [name, ...two(c0).slice(1)] }); note('rev8, brev8, orc.b, zip, unzip, zext.h, zext.w'); } };
    if (!has('grevi')) return;
    un('orc.b', 'gorci', 0x287, 5, (c) => [other('orc_b', O(c, 'rd'), O(c, 'rs1'))]);
    un('brev8', 'grevi', 0x687, 5, (c) => [other('brev8', O(c, 'rd'), O(c, 'rs1'))]);
    un('rev8', 'grevi', W ? 0x6b8 : 0x698, 5, (c) => [other('rev8', O(c, 'rd'), O(c, 'rs1'))]);
    if (!W) { un('zip', 'grevi', 0x08f, 1, (c) => [other('zip', O(c, 'rd'), O(c, 'rs1'))]); un('unzip', 'grevi', 0x08f, 5, (c) => [other('unzip', O(c, 'rd'), O(c, 'rs1'))]); }
    un('zext.h', 'grevi', 0x080, 4, (c) => [P('INT_ZEXT', O(c, 'rd'), piece(c, 'rs1', 0, 2))], W ? 0x3b : 0x33);
    if (W) un('zext.w', 'grevi', 0x080, 0, (c) => [P('INT_ZEXT', O(c, 'rd'), w4(c, 'rs1'))], 0x3b);
  });

  // ------------------------------------------------------------------ new scalar instructions
  fix('riscv:zicond', () => {
    if (has('czero.eqz')) return; const R3 = like('mul');
    for (const [m, f3, t] of [['czero.eqz', 5, 'INT_NOTEQUAL'], ['czero.nez', 7, 'INT_EQUAL']] as const)
      make(m, R3, ...r(7, f3), (c) => [P(t, T(0, 1), O(c, 'rs2'), K(0, xl)), P('INT_ZEXT', T(1, xl), T(0, 1)), P('INT_MULT', O(c, 'rd'), O(c, 'rs1'), T(1, xl))]);
    note('Zicond');
  });
  fix('riscv:crypto', () => {
    const R3 = like('mul'), U = like('clz'), two = (m: string): (string | number)[] => { const c = U; return [m, ' ', names(c).indexOf('rd'), ',', names(c).indexOf('rs1')]; };
    const op3 = (m: string, f7: number, f3 = 0) => { if (!has(m)) make(m, R3, ...r(f7, f3), (c) => [other(uname(m), O(c, 'rd'), O(c, 'rs1'), O(c, 'rs2'))]); };
    const un = (m: string, f12: number, ops: (c: number) => Op[]) => { if (!has(m)) make(m, U, ...u(f12, 1), ops, { pieces: two(m) }); };
    op3('xperm4', 0x14, 2); op3('xperm8', 0x14, 4);
    const x4 = (c: number) => piece(c, 'rs1', 0, 4), x = (c: number) => O(c, 'rs1');
    un('sha256sum0', 0x100, (c) => sigma(c, x4(c), 4, [2, 13, 22])); un('sha256sum1', 0x101, (c) => sigma(c, x4(c), 4, [6, 11, 25]));
    un('sha256sig0', 0x102, (c) => sigma(c, x4(c), 4, [7, 18], 3)); un('sha256sig1', 0x103, (c) => sigma(c, x4(c), 4, [17, 19], 10));
    un('sm3p0', 0x108, (c) => sigma(c, x4(c), 4, [23, 15], 0, true)); un('sm3p1', 0x109, (c) => sigma(c, x4(c), 4, [17, 9], 0, true));
    /** Exclusive or of shifts of rs1 (first list) and rs2: positive to the left, negative to the right. */
    const mix = (a: number[], b: number[]) => (c: number): Op[] => {
      const ops: Op[] = []; let v: unknown = null, i = 0;
      for (const [k, l] of [['rs1', a], ['rs2', b]] as const) for (const s of l) { ops.push(P(s > 0 ? 'INT_LEFT' : 'INT_RIGHT', T(i, xl), O(c, k), K(Math.abs(s), 4))); if (v === null) v = T(i, xl); else { ops.push(P('INT_XOR', T(i + 1, xl), v, T(i, xl))); v = T(i + 1, xl); } i += 2; }
      return [...ops, P('COPY', O(c, 'rd'), v)];
    };
    if (W) {
      un('sha512sum0', 0x104, (c) => sigma(c, x(c), 8, [28, 34, 39])); un('sha512sum1', 0x105, (c) => sigma(c, x(c), 8, [14, 18, 41]));
      un('sha512sig0', 0x106, (c) => sigma(c, x(c), 8, [1, 8], 7)); un('sha512sig1', 0x107, (c) => sigma(c, x(c), 8, [19, 61], 6));
      op3('aes64es', 0x19); op3('aes64esm', 0x1b); op3('aes64ds', 0x1d); op3('aes64dsm', 0x1f); op3('aes64ks2', 0x3f);
      un('aes64im', 0x300, (c) => [other('aes64im', O(c, 'rd'), x(c))]);
      // the round number is in bits 20 to 23
      if (!has('aes64ks1i')) { const s = like('slli'), k = names(s).findIndex((z) => /^shamt/.test(z)); make('aes64ks1i', s, 0xff00707f, 0x31001013, (c) => [P('INT_AND', T(0, 4), g.operand(k, 4), K(15, 4)), other('aes64ks1i', O(c, 'rd'), x(c), T(0, 4))]); }
    } else {
      const m2 = (m: string, f7: number, a: number[], b: number[]) => { if (!has(m)) make(m, R3, ...r(f7, 0), mix(a, b)); };
      m2('sha512sum0r', 0x28, [25, 30, -28], [-7, -2, 4]); m2('sha512sum1r', 0x29, [23, -14, -18], [-9, 18, 14]);
      m2('sha512sig0l', 0x2a, [-1, -7, -8], [31, 25, 24]); m2('sha512sig1l', 0x2b, [3, -6, -19], [-29, 26, 13]);
      m2('sha512sig0h', 0x2e, [-1, -7, -8], [31, 24]); m2('sha512sig1h', 0x2f, [3, -6, -19], [-29, 13]);
    }
    // the byte of the round in bits 30 and 31
    const bs = find(/^saes32\.encs </)[0];
    if (bs !== undefined) for (const [m, f5, rv64] of [['aes32esi', 0x11, false], ['aes32esmi', 0x13, false], ['aes32dsi', 0x15, false], ['aes32dsmi', 0x17, false], ['sm4ed', 0x18, true], ['sm4ks', 0x1a, true]] as const)
      if (!has(m) && (rv64 || !W)) make(m, bs, 0x3e00707f, ((f5 << 25) | 0x33) >>> 0, (c) => [other(m, O(c, 'rd'), O(c, 'rs1'), O(c, 'rs2'), O(c, 'bs', 4))]);
    note('Zkn, Zks and Zbkx: the encodings of the ratified specification');
  });
  // Without operands or with an address: cache blocks, waits, fences
  fix('riscv:system', () => {
    const none = like('wfi'), S = like('hlv.w'), k = names(S).indexOf('rs1');
    const bare = (m: string, w: number, name = uname(m), mask = 0xffffffff) => { if (!has(m)) make(m, none, mask, w, () => [other(name, null)]); };
    bare('wrs.nto', 0x00d00073); bare('wrs.sto', 0x01d00073); bare('pause', 0x0100000f); bare('fence.tso', 0x8330000f);
    bare('sfence.w.inval', 0x18000073); bare('sfence.inval.ir', 0x18100073); bare('sctrclr', 0x10400073);
    if (!has('mnret')) { const m = like('mret'); const c = make('mnret', m, 0xffffffff, 0x70200073, null); g.setOps(c, g.ops(m)); }
    for (const [m, f12] of [['cbo.inval', 0], ['cbo.clean', 1], ['cbo.flush', 2], ['cbo.zero', 4]] as const)
      if (!has(m)) make(m, S, 0xfff07fff, ((f12 << 20) | 0x200f) >>> 0, (c) => [other(uname(m), null, O(c, 'rs1'))], { pieces: [m, ' ', '(', k, ')'] });
    const V = like('hsv.w'), a = names(V).indexOf('rs1'), b = names(V).indexOf('rs2');
    for (const [m, f7] of [['sinval.vma', 0x0b], ['hfence.vvma', 0x11], ['hinval.vvma', 0x13], ['hfence.gvma', 0x31], ['hinval.gvma', 0x33]] as const)
      if (!has(m)) make(m, V, 0xfe007fff, ((f7 << 25) | 0x73) >>> 0, (c) => [other(uname(m), null, O(c, 'rs1'), O(c, 'rs2'))], { pieces: [m, ' ', a, ',', b] });
    note('Zicbom, Zicboz, Zawrs, Svinval, Smrnmi, hypervisor fences, pause, fence.tso');
    // a fence with reserved bits is a fence (the specification asks the processor to ignore them)
    const f = like('fence', /<pred>/); if (pairs(f).some((e) => (e.pat.ins.m[3] ?? 0) !== 0)) { place(f, pat(0x707f, 0x000f), () => false); place(like('fence.i'), pat(0x707f, 0x100f), () => false); note('fence with reserved bits'); }
  });
  // c.jalr wrote ra before it read its target: through ra itself, it called the instruction that follows
  fix('riscv:c.jalr', () => {
    const c = like('c.jalr'), link = g.ops(c).find((o) => o.code === 'COPY'); if (!link) return;
    make('c.jalr', c, 0xffff, 0x9082, () => [P('COPY', T(0, xl), R('ra')), link, P('CALLIND', null, T(0, xl))], { len: 2, pieces: ['c.jalr', ' ', 'ra'] }); note('c.jalr through ra');
  });
  // May-be operations: 0 in the destination, unless an extension gives them a meaning; shadow stack and landing pads
  fix('riscv:mop', () => {
    if (has('mop.r')) return; const S = like('hlv.w'), V = like('mul'), d = names(S).indexOf('rd'), s = names(S).indexOf('rs1');
    make('mop.r', S, 0xb3c0707f, 0x81c04073, (c) => [P('COPY', O(c, 'rd'), K(0, xl))], { pieces: ['mop.r', ' ', d, ',', s] });
    make('mop.rr', V, 0xb200707f, 0x82004073, (c) => [P('COPY', O(c, 'rd'), K(0, xl))]);
    const none = like('wfi'), reg = (m: string, w: number, name: string, r1: string) => make(m, none, 0xffffffff, w, () => [other(name, null, R(r1))], { pieces: [m, ' ', r1] });
    reg('sspopchk', 0xcdc0c073, 'sspopchk', 'ra'); reg('sspopchk', 0xcdc2c073, 'sspopchk', 't0'); reg('sspush', 0xce104073, 'sspush', 'ra'); reg('sspush', 0xce504073, 'sspush', 't0');
    make('ssrdp', S, 0xfffff07f, 0xcdc04073, (c) => [other('ssrdp', O(c, 'rd'))], { pieces: ['ssrdp', ' ', d] });
    const cn = like('c.nop'); make('c.mop', cn, 0xf8ff, 0x6081, () => [], { len: 2, pieces: ['c.mop', ' '] });
    make('c.sspush', cn, 0xffff, 0x6081, () => [other('sspush', null, R('ra'))], { len: 2, pieces: ['c.sspush', ' ', 'ra'] }); make('c.sspopchk', cn, 0xffff, 0x6281, () => [other('sspopchk', null, R('t0'))], { len: 2, pieces: ['c.sspopchk', ' ', 't0'] });
    const ap = like('auipc'); make('lpad', ap, 0xfff, 0x017, () => [], { pieces: ['lpad', ' ', names(ap).indexOf('immU')] });
    note('Zimop, Zcmop, Zicfiss, Zicfilp');
  });

  // ------------------------------------------------------------------ atomics: bytes and halfwords, compare and swap, acquire and release
  fix('riscv:atomics', () => {
    const A = like('amoadd.w'), LR = like('lr.w'), next = after(), ram = g.ops(A).find((o) => o.code === 'LOAD')!.ins[0];
    const amo = (f5: number, f3: number): [number, number] => [0xf800707f, ((f5 << 27) | (f3 << 12) | 0x2f) >>> 0];
    const reg = (c: number, k: string, z: number) => piece(c, k, 0, z);
    for (const [s, f3, z] of [['b', 0, 1], ['h', 1, 2]] as const) for (const [m, f5, code] of [['amoswap', 1, ''], ['amoadd', 0, 'INT_ADD'], ['amoxor', 4, 'INT_XOR'], ['amoand', 12, 'INT_AND'], ['amoor', 8, 'INT_OR'], ['amomin', 16, 'min'], ['amomax', 20, 'max'], ['amominu', 24, 'minu'], ['amomaxu', 28, 'maxu']] as const) {
      const name = `${m}.${s}`; if (has(name)) continue;
      make(name, A, ...amo(f5, f3), (c) => {
        const adr = T(0, xl), v = T(1, z), old = T(2, z), w = T(3, z), base = [P('COPY', adr, O(c, 'rs1')), P('COPY', v, reg(c, 'rs2', z)), P('LOAD', old, ram, adr), ext(O(c, 'rd'), old, z, true)];
        return [...base, code === '' ? P('COPY', w, v) : /^INT/.test(code) ? P(code, w, old, v) : other(code, w, old, v), P('STORE', null, ram, adr, w)];
      }, { pieces: g.pieces(A).map((p, i) => (i === 0 ? name : p)) });
    }
    // compare and swap: rd holds the value expected, and receives the one read
    const cas = (name: string, f3: number, z: number) => { if (!has(name) && z <= xl) make(name, A, ...amo(5, f3), (c) => {
      const adr = T(0, xl), v = T(1, z), old = T(2, z), no = T(3, 1);
      return [P('COPY', adr, O(c, 'rs1')), P('COPY', v, reg(c, 'rs2', z)), P('LOAD', old, ram, adr), P('INT_NOTEQUAL', no, old, reg(c, 'rd', z)), ext(O(c, 'rd'), old, z, true), P('CBRANCH', null, next, no), P('STORE', null, ram, adr, v)];
    }, { pieces: g.pieces(A).map((p, i) => (i === 0 ? name : p)) }); };
    cas('amocas.b', 0, 1); cas('amocas.h', 1, 2); cas('amocas.w', 2, 4); if (W) cas('amocas.d', 3, 8);
    // twice the size of the registers: pairs of registers, as a user operation
    const wide = W ? ['amocas.q', 4] as const : ['amocas.d', 3] as const;
    if (!has(wide[0])) make(wide[0], A, ...amo(5, wide[1]), (c) => [other(uname(wide[0]), O(c, 'rd'), O(c, 'rd'), O(c, 'rs2'), O(c, 'rs1'))], { pieces: g.pieces(A).map((p, i) => (i === 0 ? wide[0] : p)) });
    for (const [s, f3, z] of [['w', 2, 4], ['d', 3, 8]] as const) if (z <= xl && !has(`ssamoswap.${s}`)) make(`ssamoswap.${s}`, A, ...amo(9, f3), (c) => [other(`ssamoswap_${s}`, O(c, 'rd'), O(c, 'rs2'), O(c, 'rs1'))], { pieces: g.pieces(A).map((p, i) => (i === 0 ? `ssamoswap.${s}` : p)) });
    // loads with acquire, stores with release
    const lp = g.pieces(LR), SC = like('sc.w'), q = names(SC);
    for (const [s, f3, z] of [['b', 0, 1], ['h', 1, 2], ['w', 2, 4], ['d', 3, 8]] as const) {
      if (z > xl || has(`l${s}.aq`)) continue;
      make(`l${s}.aq`, LR, 0xfdf0707f, ((6 << 27) | (1 << 26) | (f3 << 12) | 0x2f) >>> 0, (c) => [P('LOAD', T(0, z), ram, O(c, 'rs1')), ext(O(c, 'rd'), T(0, z), z, true)], { pieces: [`l${s}`, ...lp.slice(1)] });
      make(`s${s}.rl`, SC, 0xfa007fff, ((7 << 27) | (1 << 25) | (f3 << 12) | 0x2f) >>> 0, (c) => [P('STORE', null, ram, O(c, 'rs1'), piece(c, 'rs2', 0, z))], { pieces: [`s${s}`, q.indexOf('aqrl'), ' ', q.indexOf('rs2'), ',(', q.indexOf('rs1'), ')'] });
    }
    note('Zabha, Zacas, Zalasr');
  });

  // ------------------------------------------------------------------ compressed instructions
  fix('riscv:zcb', () => {
    if (has('c.lbu')) return;
    const L = like('c.lw'), S = like('c.sw'), A = like('c.and'), ram = g.ops(L).find((o) => o.code === 'LOAD')!.ins[0];
    const dst = 'cr0204s', base = 'cr0709s', di = names(L).indexOf(dst), ba = names(L).indexOf(base);
    const mem = (m: string, from: number, f6: number, z: number, d: number, extra: [number, number], signed: boolean, store: boolean) => {
      make(m, from, 0xfc00 | 3 | extra[0], (f6 << 10) | extra[1], (c) => {
        const at = d ? T(0, xl) : O(c, base), a = d ? [P('INT_ADD', at, O(c, base), K(d, xl))] : [];
        return store ? [...a, P('STORE', null, ram, at, piece(c, dst, 0, z))] : [...a, P('LOAD', T(1, z), ram, at), ext(O(c, dst), T(1, z), z, signed)];
      }, { len: 2, pieces: [m, ' ', store ? names(S).indexOf(dst) : di, `,0x${d.toString(16)}(`, store ? names(S).indexOf(base) : ba, ')'] });
    };
    for (let d = 0; d < 4; d++) { const e: [number, number] = [0x60, ((d & 1) << 6) | ((d >> 1) << 5)]; mem('c.lbu', L, 0x20, 1, d, e, false, false); mem('c.sb', S, 0x22, 1, d, e, false, true); }
    for (let d = 0; d < 4; d += 2) { const e = (k: number): [number, number] => [0x60, (k << 6) | ((d >> 1) << 5)]; mem('c.lhu', L, 0x21, 2, d, e(0), false, false); mem('c.lh', L, 0x21, 2, d, e(1), true, false); mem('c.sh', S, 0x23, 2, d, e(0), false, true); }
    const x = 'cr0709s', xi = names(A).indexOf(x), un = (m: string, k: number, ops: (c: number) => Op[]) => make(m, A, 0xfc7f, 0x9c61 | (k << 2), ops, { len: 2, pieces: [m, ' ', xi] });
    un('c.zext.b', 0, (c) => [P('INT_ZEXT', O(c, x), piece(c, x, 0, 1))]); un('c.sext.b', 1, (c) => [P('INT_SEXT', O(c, x), piece(c, x, 0, 1))]);
    un('c.zext.h', 2, (c) => [P('INT_ZEXT', O(c, x), piece(c, x, 0, 2))]); un('c.sext.h', 3, (c) => [P('INT_SEXT', O(c, x), piece(c, x, 0, 2))]);
    if (W) un('c.zext.w', 4, (c) => [P('INT_ZEXT', O(c, x), piece(c, x, 0, 4))]);
    un('c.not', 5, (c) => [P('INT_NEGATE', O(c, x), O(c, x))]);
    make('c.mul', A, 0xfc63, 0x9c41, (c) => [P('INT_MULT', O(c, x), O(c, x), O(c, dst))], { len: 2 });
    note('Zcb');
  });
  if (sets.includes('zcmp') || sets.includes('xw')) fix('riscv:variant', () => { if (drop(/^c\.f(?:ld|sd|ldsp|sdsp) </)) note('without D: c.fld, c.fsd, c.fldsp, c.fsdsp give their encodings'); });
  // Zcmp: registers saved and restored in one instruction, with the room of the stack frame
  if (sets.includes('zcmp')) fix('riscv:zcmp', () => {
    const N = like('c.nop'), ram = g.ops(like('c.lw')).find((o) => o.code === 'LOAD')!.ins[0], sp = R('sp'), S = ['s0', 's1', ...Array.from({ length: 10 }, (_, i) => `s${i + 2}`)];
    const ret = g.ops(find(/^ret$/)[0]).filter((o) => o.code === 'RETURN')[0], ra = R('ra');
    for (let l = 4; l < 16; l++) {
      const saved = ['ra', ...S.slice(0, l === 15 ? 12 : l - 4)], room = Math.ceil((saved.length * xl) / 16) * 16, text = l === 4 ? '{ra}' : l === 5 ? '{ra, s0}' : `{ra, s0-s${l === 15 ? 11 : l - 5}}`;
      for (let k = 0; k < 4; k++) {
        const size = room + 16 * k, code = (f: number) => (f << 8) | (l << 4) | (k << 2) | 2;
        // the last register of the list goes to the highest address
        const places = saved.map((s, i) => [s, xl * (saved.length - i)] as const);
        make('cm.push', N, 0xffff, code(0xb8), () => [...places.flatMap(([s, d], i) => [P('INT_SUB', T(i, xl), sp, K(d, xl)), P('STORE', null, ram, T(i, xl), R(s))]), P('INT_SUB', sp, sp, K(size, xl))], { len: 2, pieces: ['cm.push', ' ', `${text},-0x${size.toString(16)}`] });
        const load = places.flatMap(([s, d], i) => [P('INT_ADD', T(i, xl), sp, K(size - d, xl)), P('LOAD', R(s), ram, T(i, xl))]), up = P('INT_ADD', sp, sp, K(size, xl));
        for (const [m, f, zero, back] of [['cm.pop', 0xba, false, false], ['cm.popretz', 0xbc, true, true], ['cm.popret', 0xbe, false, true]] as const)
          make(m, N, 0xffff, code(f), () => [...load, up, ...(zero ? [P('COPY', R('a0'), K(0, xl))] : []), ...(back ? [P('RETURN', null, ret ? ra : ra)] : [])], { len: 2, pieces: [m, ' ', `${text},0x${size.toString(16)}`] });
      }
    }
    for (let a = 0; a < 8; a++) for (let b = 0; b < 8; b++) {
      const x = S[a], y = S[b], w = 0xac02 | (a << 7) | (b << 2);
      if (a !== b) make('cm.mvsa01', N, 0xffff, w | 0x20, () => [P('COPY', R(x), R('a0')), P('COPY', R(y), R('a1'))], { len: 2, pieces: ['cm.mvsa01', ' ', `${x},${y}`] });
      make('cm.mva01s', N, 0xffff, w | 0x60, () => [P('COPY', R('a0'), R(x)), P('COPY', R('a1'), R(y))], { len: 2, pieces: ['cm.mva01s', ' ', `${x},${y}`] });
    }
    // Zcmt: jumps through the table whose address is in jvt, with the return address in ra from the 33rd on
    const back = g.ops(like('c.jalr')).find((o) => o.code === 'COPY'); if (!back) throw new Error('ra = inst_next');
    for (let k = 0; k < 256; k++) {
      const link = k >= 32, m = link ? 'cm.jalt' : 'cm.jt';
      make(m, N, 0xffff, 0xa002 | (k << 2), () => [other('jvt_entry', T(0, xl), K(k, 4)), ...(link ? [back] : []), P(link ? 'CALLIND' : 'BRANCHIND', null, T(0, xl))], { len: 2, pieces: [m, ' ', `0x${k.toString(16)}`] });
    }
    note('Zcmp and Zcmt');
  });
  // WCH: bytes and halfwords, with a displacement of 5 bits, or 4 bits from the stack pointer
  if (sets.includes('xw')) fix('riscv:xw', () => {
    const L = like('c.lw'), S = like('c.sw'), ram = g.ops(L).find((o) => o.code === 'LOAD')!.ins[0], dst = 'cr0204s', base = 'cr0709s';
    const mem = (m: string, store: boolean, mask: number, val: number, z: number, d: number, sp: boolean) => { const from = store ? S : L; make(m, from, mask, val, (c) => {
      const b = sp ? R('sp') : O(c, base), at = d ? T(0, xl) : b, a = d ? [P('INT_ADD', at, b, K(d, xl))] : [];
      return store ? [...a, P('STORE', null, ram, at, piece(c, dst, 0, z))] : [...a, P('LOAD', T(1, z), ram, at), ext(O(c, dst), T(1, z), z)];
    }, { len: 2, pieces: [m, ' ', names(from).indexOf(dst), `,0x${d.toString(16)}(`, ...(sp ? ['sp)'] : [names(from).indexOf(base), ')'])] }); };
    for (let d = 0; d < 32; d++) {
      const e = ((d & 1) << 12) | (((d >> 3) & 3) << 10) | (((d >> 1) & 3) << 5); mem('xw.c.lbu', false, 0xfc63, 0x2000 | e, 1, d, false); mem('xw.c.sb', true, 0xfc63, 0xa000 | e, 1, d, false);
      const h = (((d >> 2) & 7) << 10) | ((d & 3) << 5); mem('xw.c.lhu', false, 0xfc63, 0x2002 | h, 2, d * 2, false); mem('xw.c.sh', true, 0xfc63, 0xa002 | h, 2, d * 2, false);
    }
    for (let d = 0; d < 16; d++) {
      // funct6 100000: xw.c.lbusp, xw.c.lhusp, xw.c.sbsp, xw.c.shsp; bytes: displacement in bits 10 to 7; halfwords: its bits 3 to 1 in 10 to 8, its bit 4 in 7
      const at = (k: number) => 0x8000 | (k << 5) | (k & 1 ? ((d & 7) << 8) | ((d >> 3) << 7) : d << 7);
      mem('xw.c.lbusp', false, 0xffe3, at(0), 1, d, true); mem('xw.c.lhusp', false, 0xffe3, at(1), 2, d * 2, true); mem('xw.c.sbsp', true, 0xffe3, at(2), 1, d, true); mem('xw.c.shsp', true, 0xffe3, at(3), 2, d * 2, true);
    }
    note('compressed byte and halfword loads and stores of WCH');
  });
  // Pairs of registers on 32 bits (Zilsd)
  if (!W) fix('riscv:zilsd', () => {
    if (has('ld')) return; const L = like('lw'), S = like('sw'), ram = g.ops(L).find((o) => o.code === 'LOAD')!.ins[0], X = ['zero', 'ra', 'sp', 'gp', 'tp', 't0', 't1', 't2', 's0', 's1', ...Array.from({ length: 8 }, (_, i) => `a${i}`), ...Array.from({ length: 10 }, (_, i) => `s${i + 2}`), 't3', 't4', 't5', 't6'];
    for (let k = 0; k < 32; k += 2) {
      const a = X[k], b = X[k + 1], li = names(L), si = names(S);
      make('ld', L, 0x707f | 0xf80, 0x3003 | (k << 7), (c) => [P('INT_ADD', T(0, xl), O(c, 'immI'), O(c, 'rs1')), P('INT_ADD', T(1, xl), T(0, xl), K(4, xl)), ...(k ? [P('LOAD', R(a), ram, T(0, xl)), P('LOAD', R(b), ram, T(1, xl))] : [P('LOAD', T(2, 4), ram, T(0, xl))])], { pieces: ['ld', ' ', `${a},`, li.indexOf('immI'), '(', li.indexOf('rs1'), ')'] });
      make('sd', S, 0x707f | 0x1f00000, 0x3023 | (k << 20), (c) => [P('INT_ADD', T(0, xl), O(c, 'immS'), O(c, 'rs1')), P('INT_ADD', T(1, xl), T(0, xl), K(4, xl)), P('STORE', null, ram, T(0, xl), k ? R(a) : K(0, 4)), P('STORE', null, ram, T(1, xl), k ? R(b) : K(0, 4))], { pieces: ['sd', ' ', `${a},`, si.indexOf('immS'), '(', si.indexOf('rs1'), ')'] });
    }
    note('Zilsd');
  });

  // ------------------------------------------------------------------ packed SIMD, and the makers' sets (fixrvext.ts)
  const h: RvKit = { g, W, xl, n, fix, note, find, like, has, names, make, drop, dropAt, pat, O, piece, set, ext, other, uname, after, P, K, T, R, r, u };
  const andes = sets.includes('xandes'), head = sets.includes('xthead'), core = sets.includes('xnuclei');
  packed(h, andes || core ? 0x7f : 0x77, andes);
  if (sets.includes('zclsd')) zclsd(h);

  // ------------------------------------------------------------------ floating point
  const fp = (c: number, k: string, z: number, total = 8) => piece(c, k, 0, z, total);
  fix('riscv:fmv.x.w', () => {
    for (const c of find(/^fmv\.x\.[ws] </)) { const o = g.ops(c); if (o.some((x) => x.code === 'LOAD')) { set(c, [ext(O(c, 'rd'), O(c, 'frs1S'), 4, true)]); note('fmv.x.w: the register, not the memory it points to'); } }
  });
  // A conversion to an integer rounds as the instruction says: toward zero for the casts of C, to the nearest or as frm says for lrint
  fix('riscv:fcvt', () => {
    for (const c of find(/^fcvt\.[wl]u?\.[sd] </)) {
      const ops = g.ops(c), t = ops.findIndex((o) => o.code === 'TRUNC'); if (t < 0) continue;
      const src = ops[t].ins[0], z = /\.s /.test(g.text(c)) ? 4 : 8, mode = (rm: number, code: string) => {
        const k = g.clone(c, ''), l = g.ops(k), v = T(0, z), i = l.findIndex((o) => o.code === 'TRUNC'); l.splice(i, 1, P(code, v, src), P('TRUNC', l[i].out, v)); g.setOps(k, l);
        for (const { pat: q } of pairs(c)) place(k, withBits(q, [[12, rm & 1], [13, (rm >> 1) & 1], [14, rm >> 2]]));
      };
      mode(0, 'ROUND'); mode(2, 'FLOOR'); mode(3, 'CEIL'); mode(4, 'ROUND'); mode(7, 'ROUND');
      note('fcvt to an integer: the rounding mode of the instruction');
    }
    index();
  });
  fix('riscv:fclass', () => { for (const c of find(/^fclass\.[sd] </)) if (empty(c)) { set(c, [other(uname(g.text(c).split(' ')[0]), O(c, 'rd'), O(c, names(c).find((x) => /^frs1/.test(x))!))]); note('fclass'); } });
  // Conversions that are exact take any rounding mode
  fix('riscv:fcvt.d', () => {
    for (const c of find(/^fcvt\.d\.(?:s|wu?) </)) for (const { pat: q } of pairs(c)) { const p = withBits(q, [[12, -1], [13, -1], [14, -1]]); if ((q.ins.m[1] ?? 0) !== (p.ins.m[1] ?? 0)) { place(c, p); note('fcvt.d.s, fcvt.d.w: with any rounding mode'); } }
  });

  fix('riscv:zfh', () => {
    if (has('fadd.h')) return;
    const f7 = (hi: number, fmt: number) => ((hi << 2) | fmt) >>> 0, op = 0x53, RM = 0xfe00007f, RMU = 0xfff0007f, H16 = 2;
    const w2 = (hi: number, fmt = H16): [number, number] => [RM, ((f7(hi, fmt) << 25) | op) >>> 0], w1 = (hi: number, rs2: number, fmt = H16): [number, number] => [RMU, ((f7(hi, fmt) << 25) | (rs2 << 20) | op) >>> 0];
    const bin = (c: number, code: string): Op[] => [P(code, T(0, 2), fp(c, 'frs1D', 2), fp(c, 'frs2D', 2)), P('INT_ZEXT', O(c, 'frd'), T(0, 2))];
    for (const [m, hi, code] of [['fadd', 0, 'FLOAT_ADD'], ['fsub', 1, 'FLOAT_SUB'], ['fmul', 2, 'FLOAT_MULT'], ['fdiv', 3, 'FLOAT_DIV']] as const) make(`${m}.h`, like(`${m}.d`), ...w2(hi), (c) => bin(c, code));
    make('fsqrt.h', like('fsqrt.d'), ...w1(11, 0), (c) => [P('FLOAT_SQRT', T(0, 2), fp(c, 'frs1D', 2)), P('INT_ZEXT', O(c, 'frd'), T(0, 2))]);
    for (const [m, o, neg, sub] of [['fmadd', 0x43, false, false], ['fmsub', 0x47, false, true], ['fnmsub', 0x4b, true, false], ['fnmadd', 0x4f, true, true]] as const)
      make(`${m}.h`, like(`${m}.d`), 0x0600007f, ((H16 << 25) | o) >>> 0, (c) => [P('FLOAT_MULT', T(0, 2), fp(c, 'frs1D', 2), fp(c, 'frs2D', 2)), ...(neg ? [P('FLOAT_NEG', T(1, 2), T(0, 2))] : [P('COPY', T(1, 2), T(0, 2))]), P(sub ? 'FLOAT_SUB' : 'FLOAT_ADD', T(2, 2), T(1, 2), fp(c, 'frs3D', 2)), P('INT_ZEXT', O(c, 'frd'), T(2, 2))]);
    const f3 = (hi: number, k: number, fmt = H16): [number, number] => [0xfe00707f, ((f7(hi, fmt) << 25) | (k << 12) | op) >>> 0], sign = 0x8000;
    const sgn = (c: number, how: 'j' | 'n' | 'x'): Op[] => {
      const a = fp(c, 'frs1D', 2), b = fp(c, 'frs2D', 2), s = P('INT_AND', T(0, 2), b, K(sign, 2));
      if (how === 'x') return [s, P('INT_XOR', T(1, 2), a, T(0, 2)), P('INT_ZEXT', O(c, 'frd'), T(1, 2))];
      return [s, ...(how === 'n' ? [P('INT_XOR', T(2, 2), T(0, 2), K(sign, 2))] : [P('COPY', T(2, 2), T(0, 2))]), P('INT_AND', T(1, 2), a, K(0x7fff, 2)), P('INT_OR', T(3, 2), T(1, 2), T(2, 2)), P('INT_ZEXT', O(c, 'frd'), T(3, 2))];
    };
    make('fsgnj.h', like('fsgnj.d'), ...f3(4, 0), (c) => sgn(c, 'j')); make('fsgnjn.h', like('fsgnjn.d'), ...f3(4, 1), (c) => sgn(c, 'n')); make('fsgnjx.h', like('fsgnjx.d'), ...f3(4, 2), (c) => sgn(c, 'x'));
    for (const [m, k] of [['fmin', 0], ['fmax', 1]] as const) make(`${m}.h`, like(`${m}.d`), ...f3(5, k), (c) => [other(`${m}_h`, T(0, 2), fp(c, 'frs1D', 2), fp(c, 'frs2D', 2)), P('INT_ZEXT', O(c, 'frd'), T(0, 2))]);
    for (const [m, k, code] of [['feq', 2, 'FLOAT_EQUAL'], ['flt', 1, 'FLOAT_LESS'], ['fle', 0, 'FLOAT_LESSEQUAL']] as const) make(`${m}.h`, like(`${m}.d`), ...f3(20, k), (c) => [P(code, T(0, 1), fp(c, 'frs1D', 2), fp(c, 'frs2D', 2)), P('INT_ZEXT', O(c, 'rd'), T(0, 1))]);
    make('fclass.h', like('fclass.d'), 0xfff0707f, ((f7(28, 2) << 25) | 0x1053) >>> 0, (c) => [other('fclass_h', O(c, 'rd'), fp(c, 'frs1D', 2))]);
    // to and from integers
    const rd = W ? 'rdL' : 'rd';
    const toInt = (m: string, from: string, rs2: number, z: number, out: string) => { for (const [rm, code] of [[0, 'ROUND'], [1, ''], [2, 'FLOOR'], [3, 'CEIL'], [4, 'ROUND'], [7, 'ROUND']] as const) make(m, like(from), 0xfff0707f, ((f7(24, 2) << 25) | (rs2 << 20) | (rm << 12) | op) >>> 0, (c) => [...(code ? [P(code, T(0, 2), fp(c, 'frs1D', 2)), P('TRUNC', T(1, z), T(0, 2))] : [P('TRUNC', T(1, z), fp(c, 'frs1D', 2))]), ext(O(c, out), T(1, z), z, true)]); };
    toInt('fcvt.w.h', 'fcvt.w.d', 0, 4, 'rd'); toInt('fcvt.wu.h', 'fcvt.wu.d', 1, 4, 'rd'); if (W) { toInt('fcvt.l.h', 'fcvt.l.d', 2, 8, rd); toInt('fcvt.lu.h', 'fcvt.lu.d', 3, 8, rd); }
    // an unsigned integer is converted from one byte more, which keeps it positive
    const fromInt = (m: string, from: string, rs2: number, z: number, src: string, unsigned: boolean) => make(m, like(from), ...w1(26, rs2), (c) => { const v = piece(c, src, 0, z); return unsigned ? [P('INT_ZEXT', T(0, z + 1), v), P('INT2FLOAT', T(1, 2), T(0, z + 1)), P('INT_ZEXT', O(c, 'frd'), T(1, 2))] : [P('INT2FLOAT', T(1, 2), v), P('INT_ZEXT', O(c, 'frd'), T(1, 2))]; });
    fromInt('fcvt.h.w', 'fcvt.s.w', 0, 4, 'rs1', false); fromInt('fcvt.h.wu', 'fcvt.s.wu', 1, 4, 'rs1', true); if (W) { fromInt('fcvt.h.l', 'fcvt.s.l', 2, 8, 'rs1L', false); fromInt('fcvt.h.lu', 'fcvt.s.lu', 3, 8, 'rs1L', true); }
    const FF = like('fsqrt.d'), conv = (m: string, hi: number, rs2: number, fmt: number, a: number, b: number) => make(m, FF, ...w1(hi, rs2, fmt), (c) => [P('FLOAT2FLOAT', b === 8 ? O(c, 'frd') : T(0, b), fp(c, 'frs1D', a)), ...(b === 8 ? [] : [P('INT_ZEXT', O(c, 'frd'), T(0, b))])]);
    conv('fcvt.s.h', 8, 2, 0, 2, 4); conv('fcvt.h.s', 8, 0, 2, 4, 2); conv('fcvt.d.h', 8, 2, 1, 2, 8); conv('fcvt.h.d', 8, 1, 2, 8, 2);
    make('fmv.x.h', like('fclass.d'), 0xfff0707f, ((f7(28, 2) << 25) | op) >>> 0, (c) => [P('INT_SEXT', O(c, 'rd'), fp(c, 'frs1D', 2))]);
    make('fmv.h.x', like('fmv.w.x'), 0xfff0707f, ((f7(30, 2) << 25) | op) >>> 0, (c) => [P('INT_ZEXT', O(c, 'frd'), piece(c, 'rs1', 0, 2))]);
    const L = like('fld'), S = like('fsd'), ram = g.ops(L).find((o) => o.code === 'LOAD')!.ins[0];
    make('flh', L, 0x707f, 0x1007, (c) => [P('INT_ADD', T(0, xl), O(c, 'immI'), O(c, 'rs1')), P('LOAD', T(1, 2), ram, T(0, xl)), P('INT_ZEXT', O(c, 'frd'), T(1, 2))]);
    make('fsh', S, 0x707f, 0x1027, (c) => [P('INT_ADD', T(0, xl), O(c, 'immS'), O(c, 'rs1')), P('STORE', null, ram, T(0, xl), fp(c, 'frs2D', 2))]);
    // bfloat16: the upper half of a single
    make('fcvt.s.bf16', FF, ...w1(8, 6, 0), (c) => [P('PIECE', T(0, 4), fp(c, 'frs1D', 2), K(0, 2)), P('INT_ZEXT', O(c, 'frd'), T(0, 4))]);
    make('fcvt.bf16.s', FF, ...w1(8, 8, 2), (c) => [other('fcvt_bf16_s', T(0, 2), fp(c, 'frs1D', 4)), P('INT_ZEXT', O(c, 'frd'), T(0, 2))]);
    note('Zfh, Zfhmin, Zfbfmin');
  });
  fix('riscv:zfa', () => {
    if (has('fminm.d')) return; const op = 0x53;
    const FMT: [string, number, number][] = [['s', 0, 4], ['d', 1, 8], ['h', 2, 2]];
    for (const [s, fmt, z] of FMT) {
      const f3 = (hi: number, k: number): [number, number] => [0xfe00707f, ((hi << 27) | (fmt << 25) | (k << 12) | op) >>> 0], out = (c: number, v: unknown, i: number): Op[] => (z === 8 ? [P('COPY', O(c, 'frd'), v)] : [P('INT_ZEXT', O(c, 'frd'), v ?? T(i, z))]);
      for (const [m, k] of [['fminm', 2], ['fmaxm', 3]] as const) make(`${m}.${s}`, like('fmin.d'), ...f3(5, k), (c) => [other(`${m}_${s}`, T(0, z), fp(c, 'frs1D', z), fp(c, 'frs2D', z)), ...out(c, T(0, z), 0)]);
      for (const [m, k, code] of [['fleq', 4, 'FLOAT_LESSEQUAL'], ['fltq', 5, 'FLOAT_LESS']] as const) make(`${m}.${s}`, like('feq.d'), ...f3(20, k), (c) => [P(code, T(0, 1), fp(c, 'frs1D', z), fp(c, 'frs2D', z)), P('INT_ZEXT', O(c, 'rd'), T(0, 1))]);
      for (const [m, rs2] of [['fround', 4], ['froundnx', 5]] as const) for (const [rm, code] of [[0, 'ROUND'], [1, ''], [2, 'FLOOR'], [3, 'CEIL'], [4, 'ROUND'], [7, 'ROUND']] as const)
        make(`${m}.${s}`, like('fsqrt.d'), 0xfff0707f, ((8 << 27) | (fmt << 25) | (rs2 << 20) | (rm << 12) | op) >>> 0, (c) => [code ? P(code, T(0, z), fp(c, 'frs1D', z)) : other('trunc', T(0, z), fp(c, 'frs1D', z)), ...out(c, T(0, z), 0)]);
      // the 32 constants of fli
      const W1 = like('fmv.w.x'), d = names(W1).indexOf('frd');
      FLI.forEach((v, k) => { const [hi, lo, text] = fli(v, k, z); make(`fli.${s}`, W1, 0xfffff07f, ((30 << 27) | (fmt << 25) | (1 << 20) | (k << 15) | op) >>> 0, (c) => (z === 8 ? [P('PIECE', O(c, 'frd'), K(hi, 4), K(lo, 4))] : [P('INT_ZEXT', O(c, 'frd'), K(lo, z))]), { pieces: [`fli.${s}`, ' ', d, `,${text}`] }); });
    }
    make('fcvtmod.w.d', like('fclass.d'), 0xfff0707f, 0xc2801053, (c) => [other('fcvtmod_w_d', O(c, 'rd'), O(c, 'frs1D'))], { pieces: ['fcvtmod.w.d', ' ', names(like('fclass.d')).indexOf('rd'), ',', names(like('fclass.d')).indexOf('frs1D'), ',rtz'] });
    if (!W) {
      make('fmvh.x.d', like('fclass.d'), 0xfff0707f, 0xe2100053, (c) => [P('COPY', O(c, 'rd'), g.operandPiece(names(c).indexOf('frs1D'), 4, 4, 8))]);
      const R3 = like('mul'), F = like('fmin.d'); const c = make('fmvp.d.x', R3, 0xfe00707f, 0xb2000053, null); if (!g.operandLike(c, names(c).indexOf('rd'), F, names(F).indexOf('frd'))) throw new Error('fmvp.d.x: frd'); set(c, [P('PIECE', O(c, 'frd'), O(c, 'rs2'), O(c, 'rs1'))]);
    }
    note('Zfa');
  });
  // Quad precision: no processor has it; the names, and user operations (the registers of the grammar hold 64 bits)
  fix('riscv:q', () => {
    if (has('fadd.q')) return; const op = 0x53, F = 3;
    const w2 = (hi: number): [number, number] => [0xfe00007f, ((hi << 27) | (F << 25) | op) >>> 0], w1 = (hi: number, rs2: number, fmt = F): [number, number] => [0xfff0007f, ((hi << 27) | (fmt << 25) | (rs2 << 20) | op) >>> 0], f3 = (hi: number, k: number): [number, number] => [0xfe00707f, ((hi << 27) | (F << 25) | (k << 12) | op) >>> 0];
    const all = (m: string) => (c: number): Op[] => { const l = names(c).filter((x) => !/^FRM$|^frd$|^rdL?$/.test(x)).sort(), d = names(c).find((x) => /^frd$|^rdL?$/.test(x))!; return [other(uname(m), O(c, d), ...l.map((x) => O(c, x)))]; };
    const mk = (m: string, from: string, e: [number, number]) => make(m, like(from), ...e, all(m));
    for (const [m, hi] of [['fadd', 0], ['fsub', 1], ['fmul', 2], ['fdiv', 3]] as const) mk(`${m}.q`, `${m}.d`, w2(hi));
    mk('fsqrt.q', 'fsqrt.d', w1(11, 0)); for (const [m, o] of [['fmadd', 0x43], ['fmsub', 0x47], ['fnmsub', 0x4b], ['fnmadd', 0x4f]] as const) mk(`${m}.q`, `${m}.d`, [0x0600007f, ((F << 25) | o) >>> 0]);
    for (const [m, hi, k] of [['fsgnj', 4, 0], ['fsgnjn', 4, 1], ['fsgnjx', 4, 2], ['fmin', 5, 0], ['fmax', 5, 1], ['feq', 20, 2], ['flt', 20, 1], ['fle', 20, 0], ['fminm', 5, 2], ['fmaxm', 5, 3], ['fleq', 20, 4], ['fltq', 20, 5]] as const) mk(`${m}.q`, `${m}.d`, f3(hi, k));
    mk('fclass.q', 'fclass.d', [0xfff0707f, ((28 << 27) | (F << 25) | 0x1053) >>> 0]);
    for (const [m, rs2, fmt] of [['fcvt.s.q', 3, 0], ['fcvt.q.s', 0, 3], ['fcvt.d.q', 3, 1], ['fcvt.q.d', 1, 3], ['fcvt.q.h', 2, 3], ['fcvt.h.q', 3, 2], ['fround.q', 4, 3], ['froundnx.q', 5, 3]] as const) mk(m, 'fsqrt.d', w1(8, rs2, fmt));
    for (const [m, from, hi, rs2] of [['fcvt.w.q', 'fcvt.w.d', 24, 0], ['fcvt.wu.q', 'fcvt.wu.d', 24, 1], ['fcvt.q.w', 'fcvt.s.w', 26, 0], ['fcvt.q.wu', 'fcvt.s.wu', 26, 1], ...(W ? [['fcvt.l.q', 'fcvt.l.d', 24, 2], ['fcvt.lu.q', 'fcvt.lu.d', 24, 3], ['fcvt.q.l', 'fcvt.s.l', 26, 2], ['fcvt.q.lu', 'fcvt.s.lu', 26, 3]] as const : [])] as const) mk(m, from, w1(hi, rs2));
    const W1 = like('fmv.w.x'), d = names(W1).indexOf('frd');
    FLI.forEach((v, k) => make('fli.q', W1, 0xfffff07f, ((30 << 27) | (F << 25) | (1 << 20) | (k << 15) | op) >>> 0, (c) => [other('fli_q', O(c, 'frd'), K(k, 4))], { pieces: ['fli.q', ' ', d, `,${v}`] }));
    if (W) {
      make('fmvh.x.q', like('fclass.d'), 0xfff0707f, 0xe6100053, all('fmvh.x.q'));
      const R3 = like('mul'), D = like('fmin.d'), c = make('fmvp.q.x', R3, 0xfe00707f, 0xb6000053, null); if (!g.operandLike(c, names(c).indexOf('rd'), D, names(D).indexOf('frd'))) throw new Error('fmvp.q.x: frd'); set(c, all('fmvp.q.x')(c));
    }
    const L = like('fld'), S = like('fsd');
    make('flq', L, 0x707f, 0x4007, (c) => [P('INT_ADD', T(0, xl), O(c, 'immI'), O(c, 'rs1')), other('flq', O(c, 'frd'), T(0, xl))]); make('fsq', S, 0x707f, 0x4027, (c) => [P('INT_ADD', T(0, xl), O(c, 'immS'), O(c, 'rs1')), other('fsq', null, O(c, 'frs2D'), T(0, xl))]);
    note('Q: names only');
  });

  // ------------------------------------------------------------------ vectors
  const OPV = 0x57, OPVE = 0x77;
  fix('riscv:v', () => {
    if (!has('vadd.vv')) return;
    const v3 = (f6: number, f3: number, op = OPV): [number, number] => [0xfc00707f, ((f6 << 26) | (f3 << 12) | op) >>> 0], v2 = (f6: number, vs1: number, f3: number, op = OPV): [number, number] => [0xfc0ff07f, ((f6 << 26) | (vs1 << 15) | (f3 << 12) | op) >>> 0];
    // the ratified instructions that are not in the grammar
    const VV = like('vadd.vv'), VX = like('vadd.vx'), VI = like('vsll.vi'), V1 = like('vfsqrt.v');
    const add = (m: string, from: number, e: [number, number], pieces?: (string | number)[]) => { if (!has(m)) make(m, from, ...e, null, pieces ? { pieces } : {}); };
    for (const [m, f6] of [['vandn', 1], ['vrol', 21], ['vror', 20], ['vwsll', 53]] as const) { add(`${m}.vv`, VV, v3(f6, 0)); add(`${m}.vx`, VX, v3(f6, 4)); }
    add('vwsll.vi', VI, v3(53, 3)); for (const [m, f6] of [['vclmul', 12], ['vclmulh', 13]] as const) { add(`${m}.vv`, VV, v3(f6, 2)); add(`${m}.vx`, VX, v3(f6, 6)); }
    // the amount of vror.vi has a sixth bit, in bit 26 of the instruction
    if (!has('vror.vi')) for (const hi of [0, 1]) make('vror.vi', VI, 0xfc00707f, (((0x14 | hi) << 26) | (3 << 12) | OPV) >>> 0, null);
    for (const [m, k] of [['vbrev8.v', 8], ['vrev8.v', 9], ['vbrev.v', 10], ['vclz.v', 12], ['vctz.v', 13], ['vcpop.v', 14]] as const) add(m, V1, v2(18, k, 2));
    add('vfrsqrt7.v', V1, v2(19, 4, 1)); add('vfrec7.v', V1, v2(19, 5, 1)); add('vfncvtbf16.f.f.w', V1, v2(18, 29, 1)); add('vfwcvtbf16.f.f.v', V1, v2(18, 13, 1)); add('vfwmaccbf16.vv', like('vmacc.vv'), v3(59, 1)); add('vfwmaccbf16.vf', like('vfmacc.vf'), v3(59, 5));
    // without mask: cryptography, on groups of four elements
    const M1 = like('vmv1r.v'), MM = like('vcompress.vm'), un = names(M1), vd = un.indexOf('vd'), vs2 = un.indexOf('vs2');
    const ve2 = (f6: number, vs1: number): [number, number] => [0xfe0ff07f, ((f6 << 26) | (1 << 25) | (vs1 << 15) | (2 << 12) | OPVE) >>> 0], ve3 = (f6: number): [number, number] => [0xfe00707f, ((f6 << 26) | (1 << 25) | (2 << 12) | OPVE) >>> 0];
    // (four of them have the encoding of a packed-SIMD instruction: the 32-bit T-Head cores have the latter, and no vectors)
    const zvk = !(head && !W), crypt = (m: string, from: number, e: [number, number]) => { if (zvk && !has(m)) make(m, from, ...e, null, { over: (id) => /^(?!v)/.test(g.text(id)) }); };
    for (const [m, k] of [['vaesdm', 0], ['vaesdf', 1], ['vaesem', 2], ['vaesef', 3], ['vsm4r', 16]] as const) { crypt(`${m}.vv`, M1, ve2(40, k)); crypt(`${m}.vs`, M1, ve2(41, k)); }
    crypt('vaesz.vs', M1, ve2(41, 7)); crypt('vgmul.vv', M1, ve2(40, 17));
    for (const [m, f6] of [['vghsh.vv', 44], ['vsha2ms.vv', 45], ['vsha2ch.vv', 46], ['vsha2cl.vv', 47], ['vsm3me.vv', 32]] as const) crypt(m, MM, ve3(f6));
    const RVI = like('vmerge.vim'), ri = names(RVI), imm5 = [ri.indexOf('vd'), ', ', ri.indexOf('vs2'), ', ', ri.indexOf('simm5')];
    for (const [m, f6] of [['vaeskf1.vi', 34], ['vaeskf2.vi', 42], ['vsm4k.vi', 33], ['vsm3c.vi', 43]] as const) if (zvk && !has(m)) make(m, RVI, ...ve3(f6), null, { pieces: [m, ' ', ...imm5], over: (id) => /^(?!v)/.test(g.text(id)) });
    // masks in memory, loads and stores with an index, in any order
    const LM = like('vl1re8.v'), SM = like('vs1r.v'); add('vlm.v', LM, [0xfff0707f, 0x02b00007]); add('vsm.v', SM, [0xfff0707f, 0x02b00027]);
    for (const [w, f3] of [[8, 0], [16, 5], [32, 6], [64, 7]] as const) if (!has(`vluxei${w}.v`)) { const c = like(`vloxei${w}.v`); make(`vluxei${w}.v`, c, 0x1c00707f, ((1 << 26) | (f3 << 12) | 0x07) >>> 0, null); }
    // vsetivli: the length in the instruction
    if (!has('vsetivli')) {
      const c = like('vsetvli'), z = find(/^csrrwi </)[0], k = make('vsetivli', c, 0xc000707f, ((3 << 30) | (7 << 12) | OPV) >>> 0, null);
      if (!g.operandLike(k, names(c).indexOf('rs1'), z, names(z).indexOf('op1519'))) throw new Error('vsetivli: length'); }
    note(`vsetivli, vlm.v, vsm.v, vluxei, vfrec7, vfrsqrt7, Zvbb, Zvbc${zvk ? ', Zvkned, Zvknh, Zvksed, Zvksh, Zvkg' : ''}, Zvfbfmin`);
  });
  // the scalar of an instruction with a floating-point operand is a floating-point register
  fix('riscv:v.vf', () => {
    const F = like('fmin.d'), k2 = names(F).indexOf('frs1D'), D = names(F).indexOf('frd');
    for (const c of find(/^vf\w+\.(?:[vw]f|vfm|s\.f|v\.f) .*<rs1>|^vmf\w+\.vf .*<rs1>|^vfwmaccbf16\.vf .*<rs1>/)) { if (!g.operandLike(c, names(c).indexOf('rs1'), F, k2)) throw new Error(`${g.text(c)}: scalar`); note('vector instructions: a floating-point scalar in a floating-point register'); }
    for (const c of find(/^vfmv\.f\.s <rd>/)) { if (!g.operandLike(c, names(c).indexOf('rd'), F, D)) throw new Error('vfmv.f.s'); note('vector instructions: a floating-point scalar in a floating-point register'); }
    const z = find(/^csrrwi </)[0]; if (z === undefined) return; const uk = names(z).indexOf('op1519');
    for (const c of find(/^v(?:n?s(?:ll|rl|ra)|ss(?:rl|ra)|nclipu?|slideup|slidedown|rgather|ror|wsll|aeskf[12]|sm4k|sm3c)\.[vw]i .*<simm5>/)) { if (!g.operandLike(c, names(c).indexOf('simm5'), z, uk)) throw new Error(`${g.text(c)}: amount`); const p = g.pieces(c), at = p.findIndex((x) => typeof x === 'string' && x.startsWith('[4:0]')); if (at >= 0) { p[at] = String(p[at]).slice(5); g.setPieces(c, p.filter((x) => x !== '')); } note('vector instructions: unsigned amounts'); }
  });
  // vmadc and vmsbc without carry in; one name for the plain access and another for the segments
  fix('riscv:v.forms', () => {
    for (const c of find(/^vm(?:adc|sbc)\.v[vxi]m </)) { const p = g.pieces(c), l = names(c), v0 = l.indexOf('v0'), at = p.indexOf(v0); if (at < 1 || !pairs(c).some((e) => (e.pat.ins.m[3] ?? 0) !== 0xfe && ((e.pat.ins.m[3] ?? 0) & 2) === 0)) continue;
      let end = at; while (typeof p[end - 1] === 'string' && /^[, ]*$/.test(String(p[end - 1]))) end--;
      const k = g.clone(c, String(p[0]).replace(/m$/, '')); g.setPieces(k, [String(p[0]).replace(/m$/, ''), ...p.slice(1, end)]); for (const { pat: q } of pairs(c)) place(k, withBits(q, [[25, 1]])); g.setOps(k, []); note('vmadc.vv, vmsbc.vv: without carry in'); }
    for (const c of find(/^v[ls](?:s|[ou]x)?e(?:i)?\d+(?:ff)?\.v </)) { if (!names(c).includes('nf')) continue; const p = g.pieces(c), m = /^v([ls])(s|[ou]x)?(ei?\d+(?:ff)?)\.v$/.exec(String(p[0])); if (!m) continue;
      const seg = `v${m[1]}${m[2] ?? ''}seg.${m[3]}`, k = g.clone(c, seg); g.setOps(k, []);
      const old = pairs(c).map((e) => e.pat); restrict(c, (q) => [withBits(q, [[31, 0], [30, 0], [29, 0]])]);
      for (const q of old) for (const [a, b, d] of [[1, -1, -1], [0, 1, -1], [0, 0, 1]] as const) place(k, withBits(q, [[31, a], [30, b], [29, d]]));
      note('segment loads and stores'); }
    index();
  });

  if (head) xthead(h);
  if (andes) xandes(h, sets.includes('nexec'));
  if (core) nuclei(h);
  custom(h, andes ? [0x0b, 0x2b] : []);

  // ------------------------------------------------------------------ what is left without p-code: a user operation
  fix('riscv:named', () => {
    const OUT = ['rd', 'rdL', 'vd', 'frd', 'crd'], VALUE = /^(?:op\d{4}|bs|imm\d+u|vtypei|nf|rcon|shamt\d)$/;
    const total = g.count();
    for (let c = 0; c < total; c++) {
      const t = g.text(c); if (NOTHING.test(t) || !empty(c) || !pairs1(c)) continue;
      const m = t.split(' ')[0].replace(/<.*/, ''), l = names(c), store = /^vs(?:[seou]|m\.|\dr)/.test(m) && l.includes('vs3');
      if (/^(?:mop\.|c\.mop|lpad)/.test(m)) continue;
      // an instruction that is never masked has the bit of the mask too, and does not print it
      const vset = /^vset/.test(m), printed = g.pieces(c).filter((x): x is number => typeof x === 'number').map((k) => l[k]), mask = printed.includes('vm');

      const out = store ? undefined : printed.find((x) => OUT.includes(x)), ins = printed.filter((x) => x !== out && !/^(?:vm|aqrl|FRM|zero)$/.test(x));
      if (l.includes('nf') && /seg/.test(m)) ins.push('nf');
      const arg = (x: string) => (x === 'v0' ? R('v0') : VALUE.test(x) ? O(c, x, 4) : x === 'simm5' || /^s?op\d{4}$/.test(x) ? O(c, x, xl) : O(c, x));
      const build1 = (cc: number, masked: boolean) => {
        const args = ins.map((x) => (x === 'v0' ? R('v0') : arg(x))); if (vset && l.includes('op1519')) args[0] = O(cc, 'op1519', xl);
        const ops: Op[] = []; if (m === 'vsetivli') { const k = args.length - 1; ops.push(P('INT_AND', T(0, 4), args[k], K(0x3ff, 4))); args[k] = T(0, 4); }
        if (masked) args.push(R('v0')); if (out && l.includes('vd') && out === 'vd' && (masked || READS_VD.test(m))) args.push(O(cc, 'vd'));
        const name = uname(m); set(cc, [...ops, other(name, out ? O(cc, out) : null, ...args)]);
      };
      if (mask && pairs(c).some((e) => ((e.pat.ins.m[3] ?? 0) & 2) === 0)) {
        // two constructors: without mask (bit 25 set), and with v0.t (v0 read, the destination too: its elements masked off stay)
        const k = g.clone(c, ''), old = pairs(c).map((e) => e.pat).filter((p) => ((p.ins.m[3] ?? 0) & 2) === 0);
        restrict(c, (p) => [((p.ins.m[3] ?? 0) & 2) === 0 ? withBits(p, [[25, 1]]) : p]);
        for (const q of old) place(k, withBits(q, [[25, 0]]));
        build1(c, false); build1(k, true);
      } else build1(c, mask && pairs(c).every((e) => ((e.pat.ins.m[3] ?? 0) & 2) !== 0 && ((e.pat.ins.v[3] ?? 0) & 2) === 0));
      note('user operations for the vector instructions and the drafts');
    }
  });
  if (sets.includes('xxlvw')) wireless(h);
  /** Whether constructor c is in the tree (those removed are not). */
  function pairs1(c: number): boolean { return pairs(c).length > 0; }
  return done;
}

/** The constants of fli, in the order of their numbers; the smallest normal number, infinity and the quiet NaN depend on the format. */
const FLI: (number | string)[] = [-1, 'min', 2 ** -16, 2 ** -15, 2 ** -8, 2 ** -7, 0.0625, 0.125, 0.25, 0.3125, 0.375, 0.4375, 0.5, 0.625, 0.75, 0.875, 1, 1.25, 1.5, 1.75, 2, 2.5, 3, 4, 8, 16, 128, 256, 2 ** 15, 2 ** 16, 'inf', 'nan'];
/** Upper and lower 32 bits (or the 16 or 32 bits) of constant k in a format of z bytes, and its text. */
export function fli(v: number | string, k: number, z: number): [number, number, string] {
  const [e, m] = z === 2 ? [5, 10] : z === 4 ? [8, 23] : [11, 52], b = new DataView(new ArrayBuffer(8));
  const value = v === 'min' ? 2 ** (2 - 2 ** (e - 1)) : v === 'inf' ? Infinity : v === 'nan' ? NaN : Number(v);
  if (z === 8) { b.setFloat64(0, value); if (v === 'nan') b.setUint32(0, 0x7ff80000); return [b.getUint32(0), b.getUint32(4), String(v)]; }
  if (z === 4) { b.setFloat32(0, value); if (v === 'nan') b.setUint32(0, 0x7fc00000); return [0, b.getUint32(0), String(v)]; }
  // half: 2^-16 and 2^-15 are subnormal, 2^16 is infinity
  if (v === 'nan') return [0, 0x7e00, 'nan']; if (value === Infinity || value >= 65536) return [0, 0x7c00, String(v)];
  const s = value < 0 ? 0x8000 : 0, a = Math.abs(value); if (a < 2 ** -14) return [0, s | Math.round(a * 2 ** 24), String(v)];
  const x = Math.floor(Math.log2(a)); void m; void k; return [0, s | ((x + 15) << 10) | Math.round((a / 2 ** x - 1) * 1024), String(v)];
}

// ---------------------------------------------------------------------------------------------- printed forms (the decoder)
const COUNTER = /^(?:cycle|time|instret)h?$/;
const SEW = ['e8', 'e16', 'e32', 'e64'], LMUL = ['m1', 'm2', 'm4', 'm8', '', 'mf8', 'mf4', 'mf2'];
/** “e32,m1,ta,ma” for the type of a vsetvli. */
export function vtype(v: number): string { const s = SEW[(v >> 3) & 7], l = LMUL[v & 7]; return v >> 8 || !s || !l ? `0x${v.toString(16)}` : `${s},${l},${v & 64 ? 'ta' : 'tu'},${v & 128 ? 'ma' : 'mu'}`; }
/** The short forms of the assembler manual, by the fields of the instruction (rd, rs1, rs2, the immediate): name and operands kept. */
const SHORT: Record<string, (rd: number, a: number, b: number, imm: number) => [string, string] | null> = {
  andi: (_d, _a, _b, i) => (i === 255 ? ['zext.b', '01'] : null), sltiu: (_d, _a, _b, i) => (i === 1 ? ['seqz', '01'] : null),
  sltu: (_d, a) => (a === 0 ? ['snez', '02'] : null), slt: (_d, a, b) => (b === 0 ? ['sltz', '01'] : a === 0 ? ['sgtz', '02'] : null),
  beq: (_d, _a, b) => (b === 0 ? ['beqz', '02'] : null), bne: (_d, _a, b) => (b === 0 ? ['bnez', '02'] : null),
  bge: (_d, a, b) => (b === 0 ? ['bgez', '02'] : a === 0 ? ['blez', '12'] : null), blt: (_d, a, b) => (b === 0 ? ['bltz', '02'] : a === 0 ? ['bgtz', '12'] : null),
  jal: (d) => (d === 1 ? ['jal', '1'] : null), jalr: (d, _a, _b, i) => (d === 1 && i === 0 ? ['jalr', '1'] : null),
  add: (d, a, b) => (d === 0 && a === 0 && NTL[b] ? [`ntl.${NTL[b]}`, ''] : null),
};
const NTL: Record<number, string> = { 2: 'p1', 3: 'pall', 4: 's1', 5: 'all' };
/** The texts that depend on several fields of the instruction. */
export function rvText(syms: any[], maker?: string): string[] {
  const root = syms.find((x) => x?.name === 'instruction' && x.ctors && x.tree); if (!root) return [];
  const iorw = (v: number) => [...'iorw'].filter((_, i) => v & (8 >> i)).join('') || '0';
  const word = (w: any): number => { const b = w.ctx.buf as Uint8Array, o = w.point.offset as number; return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; };
  const done = new Set<string>(), say = (c: any, f: (mn: string, body: string, w: number) => [string, string], what: string) => { c.retext = (mn: string, b: string, w: any) => f(mn, b, word(w)); done.add(`text: ${what}`); };
  for (const c of root.ctors) {
    const m = typeof c.pieces[0] === 'string' ? c.pieces[0] : '';
    // one form for the operands: no space after a comma (part of the published grammar writes one), none before the mask
    const p = c.pieces.filter((x: unknown, i: number, l: unknown[]) => !(x === ' ' && i > 1 && (/[,(]$/.test(String(l[i - 1])) || c.operands[l[i + 1] as number]?.name === 'vm'))); if (p.length !== c.pieces.length) { c.pieces = p; done.add('text: spaces between the operands'); }
    if (m === 'vsetvli') say(c, (mn, b, w) => [mn, b.replace(/[^,\s]+$/, vtype((w >>> 20) & 0x7ff))], 'the type of vsetvli and vsetivli');
    else if (m === 'vsetivli') say(c, (mn, b, w) => [mn, b.replace(/[^,\s]+$/, vtype((w >>> 20) & 0x3ff))], 'the type of vsetvli and vsetivli');
    else if (m === 'mop.r') say(c, (mn, b, w) => [`${mn}.${((w >>> 30) & 1) * 16 + ((w >>> 26) & 3) * 4 + ((w >>> 20) & 3)}`, b], 'the number of mop');
    else if (m === 'mop.rr') say(c, (mn, b, w) => [`${mn}.${((w >>> 30) & 1) * 4 + ((w >>> 26) & 3)}`, b], 'the number of mop');
    else if (m === 'c.mop') say(c, (mn, b, w) => [`${mn}.${(w >>> 7) & 31}`, b], 'the number of mop');
    else if (m === 'lpad') say(c, (mn, _b, w) => [mn, `0x${(w >>> 12).toString(16)}`], 'the label of lpad');
    else if (/^v[ls]\w*seg\./.test(m)) say(c, (mn, b, w) => [mn.replace('seg.', `seg${(w >>> 29) + 1}`) + '.v', b], 'the number of fields of a segment access');
    else if (m === 'vror.vi') say(c, (mn, b, w) => [mn, b.replace(/(^[^,]+,\s*[^,]+,\s*)[^,\s]+/, `$10x${((((w >>> 26) & 1) << 5) | ((w >>> 15) & 31)).toString(16)}`)], 'the amount of vror.vi');
    else if (SHORT[m]) say(c, (mn, b, w) => { const s = SHORT[m]((w >>> 7) & 31, (w >>> 15) & 31, (w >>> 20) & 31, (w | 0) >> 20), l = b.split(',').map((x) => x.trim()); return s ? [s[0], [...s[1]].map((k) => l[Number(k)]).filter(Boolean).join(',')] : [mn, b]; }, 'the short forms of the assembler manual');
    else if (m === 'c.add') say(c, (mn, b, w) => ((w & 0xf80) === 0 && NTL[(w >>> 2) & 31] ? [`c.ntl.${NTL[(w >>> 2) & 31]}`, ''] : [mn, b]), 'the short forms of the assembler manual');
    else if (m === 'fence' && c.operands.length > 1) say(c, (mn, b, w) => { const q = (w >>> 24) & 15, s = (w >>> 20) & 15; return w >>> 28 || (w >>> 7) & 31 || (w >>> 15) & 31 ? [mn, b] : [mn, q === 15 && s === 15 ? '' : `${iorw(q)},${iorw(s)}`]; }, 'the operands of fence');
    else if (/^csr/.test(m)) say(c, (mn, b, w) => {
      const n = w >>> 20, name = riscvCsr(n, maker), t = name && COUNTER.test(name) && mn.trim() === 'csrr' ? `rd${name}` : ''; if (!name) return [mn, b];
      return t ? [t, b.replace(/,.*/, '')] : [mn, b.replace(/(^|,)\s*0x[0-9a-f]+(?=,|$)/, (x, c0: string) => (parseInt(x.replace(/^,?\s*/, ''), 16) === n ? `${c0}${name}` : x))];
    }, 'the names of the control registers');
    else if (m === 'aes64ks1i') say(c, (mn, b, w) => [mn, b.replace(/[^,\s]+$/, `0x${((w >>> 20) & 15).toString(16)}`)], 'the round of aes64ks1i');
    else if (m === 'ori') say(c, (mn, b, w) => ((w & 0xf80) === 0 && [0, 1, 3].includes((w >>> 20) & 31) ? [`prefetch.${'irxw'[(w >>> 20) & 31]}`, `${(w >> 20) & ~31 ? `${(w >> 25) < 0 ? '-' : ''}0x${Math.abs((w >> 25) * 32).toString(16)}` : '0x0'}(${b.split(',')[1]?.trim() ?? ''})`] : [mn, b]), 'prefetch');
  }
  return [...done];
}
