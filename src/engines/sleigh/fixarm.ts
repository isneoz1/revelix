// 32-bit Arm (Armv4 to Armv8, A and M profiles), Advanced SIMD and floating point: errors of the published grammar
// (Ghidra 12.2), corrected through one description applied to both readers of the grammar: the instruction decoder (its
// objects) and the grammar given to the decompiler engine (its text). Each correction finds its constructors by their
// printed form and checks what it changes, so that a grammar where the error is gone is left alone. Ghidra corrected
// vqabs, vqneg, vfms, fpinst and vcmp after 12.2, and vrint and vsel in 860e20f656 (Apache-2.0); the corrections here give
// the same semantics.
//
// Each correction is applied whole and listed (Sleigh.fixes; both readers give the same list), or listed as an error: when
// it fails, changes the grammar without saying so, says so without a change, or stops half-way on an absent base. An
// instruction of a later architecture goes only to the grammars of that architecture: setpan to Armv8-A, vrint and vsel to
// Armv8 (the grammars with Ghidra's ARMv8.sinc, which sevl marks); the members missing from a family that a grammar has
// (vfmsl beside vfmal, vqrdmlah beside vqrdmulh, half-precision forms) wherever the family is (Ghidra's v7 grammar has the
// half-precision, dot product, BF16 and matrix instructions). In v8-M, the grammar's own M-profile instructions come first.
//
// Decoder and decompiler engine:
//  – vtbl, vtbx: general-register tables (VRd, VRm, VRn) for their D register operands: “vtbl.8 d16,{d22,d23},d25” was read
//    as “vtbl.8 r0,{d22,d23},r9”, writing r0 from r9 and r6.
//  – vqrshl (register): built from the tables of the shift by immediate, it printed and computed an immediate, gave a wrong
//    element size, and did not decode at all for some encodings (8-bit elements with a shift register below d8).
//  – vqabs: a third register that does not exist; vqneg was read as vqabs; the reserved size (64) was accepted.
//  – vfms (vector): missing, it did not decode.
//  – vmrs, vmsr: fpinst and fpinst2 were read and written as mvfr1 and mvfr0.
//  – vcmp, vcmpe: an unordered comparison (a NaN) left the carry flag clear; Arm sets N Z C V to 0 0 1 1.
//  – dot products by element (vsdot, vudot, vsudot, vusdot, vdot.bf16): in Thumb code the element register was read from
//    the first halfword (Vn) instead of the second; vdot.bf16 on Q registers named q(Vm/2) for d(Vm) and refused odd Vm.
//  – accumulating instructions (vmla, vmlal, vqdmlal, vqdmlsl, vaba, vpadal, vfma, the dot and matrix products, vtbx…):
//    their p-code did not read the register they accumulate into, so that the decompiler lost the running sum.
//  – matrix products (vsmmla, vummla, vusmmla): the sources in the order of UAL (Qn, then Qm), as the decoder prints them;
//    the grammar passed Qm first, which reverses the matrices (and, for vusmmla, which one is unsigned).
//  – patterns that took other instructions or missed their own: vcvt between f16 and 16-bit fixed point on Q registers
//    (it took every vshr.s32 and vshr.u32 on Q registers); smuad (read as smlad …,pc); vfmal by a scalar (read as mcr2);
//    vcmla on Q registers in Thumb code; the size bit of vcmla and vcadd (reversed; vcadd never decoded); the scalar
//    tables of Thumb code (vmul, vmla, vqdmulh… by a scalar read the Arm fields); the E bit of Thumb vcmp; Thumb vst4.16
//    of one lane; Sm_3 and vmfSm (the S register and the element of vfmal, vfmsl by a scalar); vld4.32 to all lanes; the
//    offset forms of the Arm pli (read as post-indexed, writing Rn); Thumb pld [pc,#imm] (read as ldrb.w pc); Thumb
//    cmn.w sp (read as adds.w pc); the Thumb nop taken in Arm code; cps with any mode; the Thumb extends with a rotation
//    (bit 6 clear); bti of v8-M (f3af 800f; the grammar took a bl); the generic coprocessor instructions on coprocessors
//    10 and 11, UNDEFINED where no floating-point or Advanced SIMD instruction is (they read as mcr p10, mrc p11…); vmov
//    to a general register with U set for a 32-bit element (UNDEFINED; read as vmov.u32).
//  – semantics: qdsub (the width of its saturation), Thumb ssat and ssat16 (the field plus one), vcvt from unsigned fixed
//    point (the conversion named the other way), Thumb lsr.w #32 (it shifted by 0), Thumb stm (the base written back, also
//    with the base in the list), mrc and mrc2 with Rt 15 on every coprocessor (N, Z, C, V from bits 31–28; the grammar
//    wrote pc), srs (each mode named after the one 8 higher), usad8 and usada8 (Rd and Ra: usad8 wrote pc), vmov from a
//    general register to a lane (a mask of half the element, the value left at lane 0) and MVE's lane moves (a mask of
//    half the element), vtrn, vzip and vuzp (the first register not read, the second not written), vqdmulh by a scalar
//    (the widening operation of vqdmull), Thumb vmov.i8 (the byte exported instead of the value built from it: 0x80 for
//    0x8080808080808080).
//  – element and structure loads and stores (vld1–vld4, vst1–vst4): vld3, vst3, vld4 and vst4 of several registers
//    started one register too low (d31, d0, d1, d2 for {d0,d1,d2,d3}: N steps taken back instead of N − 1); vld4 and vst4
//    of one lane of 16 or 32 bits took the index as a byte offset; the loops over the elements of vld2–vld4 and vst2–vst4
//    of several registers are written out, one element after the other, so that the decompiler follows the register each
//    element goes to; the UNDEFINED encodings (alignments, sizes and spacings the pseudocode rejects, vst to all lanes) no
//    longer decode.
//  – big-endian grammars: the s registers at the places of the D32 layout (s(2n) in the low half of d(n); the grammar
//    kept the places of D16), lanes counted from the low end of a register (vld1–vld4, vst1–vst4 of one lane, vdup by
//    lane), vld1 and vst1 of several registers element by element (the grammar moved each 64-bit register as one value,
//    which reverses its elements).
//  – missing instructions: vrsubhn, vfmsl, vqrdmlah, vqrdmlsh, vjcvt, vmmla.bf16, vrint (Advanced SIMD and floating
//    point), vsel, setpan, the half-precision forms of Advanced SIMD (vsub, vcge, vneg, vmax, vmin, vrecpe, vrecps,
//    vrsqrte, vrsqrts, vmla and vmls by a scalar) and of floating point (vsub, vmla, vmls, vabs, vsqrt, vins, vldr.16,
//    vstr.16, vmov with a general register, vmov.f16 #imm), the unallocated Thumb hints (hint.w #n).
//  – text: subs pc,lr; swp [Rn]; vusdot .s8; vcgt #0 .s; vshll .i; fstmx with the base first; ldaexb [Rn]; vmov.32;
//    tbh [Rn,Rm,lsl #1]; pld, pldw, pli [Rn,#imm]; pop.w and push.w {Rt}; Thumb mcrr2; Thumb dbg #option (4 bits); the
//    condition in an IT block as UAL writes it (addeq; it printed add.eq); ror #n in the Thumb extends; {d0[1]} for one
//    vld1 or vst1 lane; # before the floating-point immediates; lower case (vfmal.f16, smladx, setend be); MVE vmov from
//    a lane to a general register (the lane was printed first).
// Printed text (decoder), in UAL where the grammar's text loses or misstates something: the sign of vqmovn and the signed
// source of vqmovun, the source type and size of the narrowing shifts, the operand order of the matrix products, the
// direction of the half-precision conversion, the dot of vzip and vuzp, the signed source of vqshlu, the operand order of
// Thumb qadd, qsub, qdadd and qdsub, the width of Thumb ssat, two registers for vqabs and vqneg, the type of vorr #imm,
// unsigned Advanced SIMD immediates, the amount alone in Thumb asr.w and ror.w, the rotation of the Thumb extends in
// decimal (none for 0), Thumb adr without brackets, the half-precision value of vmov.f16 #imm.
// ---------------------------------------------------------------------------------------------- fixed bits of patterns
/** Fixed bits of a pattern: one mask and one value byte per byte from the start of the context or of the instruction. */
export interface Bits { m: number[]; v: number[] }
export interface Pat { ctx: Bits; ins: Bits }
/** A pattern block as both readers keep it: big-endian 32-bit words of mask and value from byte off, nz bytes significant. */
export interface Raw { off: number; nz: number; mask: number[]; val: number[] }

export function bitsOf(r?: Raw | null): Bits {
  const b: Bits = { m: [], v: [] }; if (!r || r.nz <= 0) return b;
  for (let i = 0; i < r.mask.length; i++) for (let k = 0; k < 4; k++) { const j = r.off + 4 * i + k, m = (r.mask[i] >>> (24 - 8 * k)) & 0xff; if (m) { b.m[j] = m; b.v[j] = (r.val[i] >>> (24 - 8 * k)) & m; } }
  return b;
}
export function rawOf(b: Bits): Raw | null {
  let lo = -1, hi = -1; for (let j = 0; j < b.m.length; j++) if (b.m[j]) { if (lo < 0) lo = j; hi = j; }
  if (lo < 0) return null;
  const mask: number[] = [], val: number[] = [];
  for (let i = 0; i < Math.ceil((hi - lo + 1) / 4); i++) { let m = 0, v = 0; for (let k = 0; k < 4; k++) { m = (m << 8) | (b.m[lo + 4 * i + k] ?? 0); v = (v << 8) | (b.v[lo + 4 * i + k] ?? 0); } mask.push(m | 0); val.push(v | 0); }
  return { off: lo, nz: hi - lo + 1, mask, val };
}
/** Bit i (counted from the most significant bit of the first byte): 0, 1, or −1 when free. */
export const bit = (b: Bits, i: number): number => { const m = b.m[i >> 3] ?? 0, k = 0x80 >> (i & 7); return m & k ? ((b.v[i >> 3] ?? 0) & k ? 1 : 0) : -1; };
export function setBit(b: Bits, i: number, x: 0 | 1): Bits { const c: Bits = { m: [...b.m], v: [...b.v] }, j = i >> 3, k = 0x80 >> (i & 7); c.m[j] = (c.m[j] ?? 0) | k; c.v[j] = x ? (c.v[j] ?? 0) | k : (c.v[j] ?? 0) & ~k; return c; }
const key = (b: Bits): string => JSON.stringify(rawOf(b));
const samePat = (a: Pat, b: Pat): boolean => key(a.ctx) === key(b.ctx) && key(a.ins) === key(b.ins);
/** Bits fixed, with the same value, in all the patterns. */
export function common(l: Bits[]): Bits {
  const r: Bits = { m: [], v: [] }, n = Math.max(0, ...l.map((b) => b.m.length));
  for (let j = 0; j < n; j++) { let m = 0xff; for (const b of l) m &= (b.m[j] ?? 0) & ~((b.v[j] ?? 0) ^ (l[0].v[j] ?? 0)); if (m) { r.m[j] = m; r.v[j] = (l[0].v[j] ?? 0) & m; } }
  return r;
}
/** Whether value v of the bits start…start+size−1 (most significant first) agrees with the fixed bits. */
export function agrees(b: Bits, start: number, size: number, v: number): boolean { for (let j = 0; j < size; j++) { const f = bit(b, start + j); if (f >= 0 && f !== ((v >>> (size - 1 - j)) & 1)) return false; } return true; }
/** Position among the instruction bytes of bit k of a 32-bit Arm word, or of a Thumb word (first halfword in bits 31…16). */
export function insBit(k: number, thumb: boolean, big: boolean): number {
  const byte = !thumb ? (big ? 3 - (k >> 3) : k >> 3) : 2 * (k >= 16 ? 0 : 1) + (big ? 1 - ((k & 15) >> 3) : (k & 15) >> 3);
  return byte * 8 + (7 - (k & 7));
}
/** Bit i left free. */
export function freeBit(b: Bits, i: number): Bits { const c: Bits = { m: [...b.m], v: [...b.v] }, j = i >> 3, k = 0x80 >> (i & 7); c.m[j] = (c.m[j] ?? 0) & ~k; c.v[j] = (c.v[j] ?? 0) & ~k; return c; }
const meetBits = (a: Bits, b: Bits): boolean => { for (let j = 0; j < Math.max(a.m.length, b.m.length); j++) if (((a.v[j] ?? 0) ^ (b.v[j] ?? 0)) & (a.m[j] ?? 0) & (b.m[j] ?? 0)) return false; return true; };
const inBits = (a: Bits, b: Bits): boolean => { for (let j = 0; j < b.m.length; j++) { const m = b.m[j] ?? 0; if (m && (((a.m[j] ?? 0) & m) !== m || ((a.v[j] ?? 0) ^ (b.v[j] ?? 0)) & m)) return false; } return true; };
/** Whether some instruction matches both patterns. */
export const meets = (a: Pat, b: Pat): boolean => meetBits(a.ctx, b.ctx) && meetBits(a.ins, b.ins);
/** Whether every instruction that matches a matches b (each bit fixed in b is fixed in a, to the same value). */
export const within = (a: Pat, b: Pat): boolean => inBits(a.ctx, b.ctx) && inBits(a.ins, b.ins);
/** The pattern restricted to “not (bit a and bit b both set)”: no, one or two patterns. */
function notBoth(p: Pat, a: number, b: number): Pat[] {
  const x = bit(p.ins, a), y = bit(p.ins, b), w = (ins: Bits): Pat => ({ ctx: p.ctx, ins });
  if (x === 0 || y === 0) return [p];
  if (x === 1 && y === 1) return [];
  if (x === 1) return [w(setBit(p.ins, b, 0))];
  if (y === 1) return [w(setBit(p.ins, a, 0))];
  return [w(setBit(p.ins, a, 0)), w(setBit(setBit(p.ins, a, 1), b, 0))];
}

// ---------------------------------------------------------------------------------------------- one grammar, either reader
/** A leaf of the decision tree: the patterns tried in order, each for constructor id of the instruction table (−1: kept as is). */
export interface Leaf { pats: { id: number; pat: Pat }[]; insert(at: number, id: number, pat: Pat): void; set(k: number, id: number, pat: Pat): void; remove(k: number): void }
export interface Node { ctxd: boolean; start: number; size: number; kids: Node[]; leaf: Leaf | null }
/** A p-code operation of a template; varnodes are kept as each reader has them. */
export interface Op { code: string; out: unknown; ins: unknown[] }
/** Form of an immediate made of fields of the instruction: signed, shifted left, added to the address of the instruction. at: no field, but
 *  the address of the instruction (its bits of mask only, when mask is not 0) plus a constant; for the grammar of the decompiler engine only.
 *  ctx: how many fields, from the first, are bits of the context: [first bit, number of bits], bit 0 the most significant. */
export interface FieldForm { signed?: boolean; shift?: number; plus?: number; rel?: boolean; at?: { mask: number; plus: number }; len?: number; ctx?: number }
/** What the grammar of the decompiler engine can write besides: the varnode at a fixed place, and the one that names a space (LOAD, STORE). */
export interface XmlGrammar extends Grammar { fixed(space: string, off: bigint, size: number): unknown; spaceOf(name: string): unknown }
export interface Grammar {
  /** tmode: the context bit TMode (Thumb code), −1 in the grammars without Thumb code. */
  big: boolean; tmode: number; root: Node;
  count(): number;
  /** Printed form of constructor ci of the instruction table, operands as <name>. */
  text(ci: number): string;
  operandNames(ci: number): string[];
  hasTable(n: string): boolean;
  /** Operand k of constructor ci read through another table or register list. */
  setOperand(ci: number, k: number, table: string): boolean;
  /** Operand k of constructor ci made like operand k2 of constructor from (of the same table): a field, a table or a
   *  register list, read the same way at the same place of the instruction. Only for an operand whose value depends on
   *  no other operand. */
  operandLike(ci: number, k: number, from: number, k2: number): boolean;
  /** Operand k of constructor ci (k = their number: one more) made an immediate named name: fields of the instruction
   *  ([lowest bit, number of bits], from the most significant), signed, shifted left, or added to the address of the
   *  instruction; len: the length of the instruction, 4 bytes by default (it matters in big-endian code). */
  field(ci: number, k: number, name: string, parts: [number, number][], f?: FieldForm): void;
  /** A register list named name (for setOperand): that of like, its number read in n bits from bit lo of the instruction.
   *  len: as for field. */
  listAt(name: string, like: string, lo: number, n: number, len?: number): void;
  /** A new table named name, a copy of table from (its constructors, its decision tree): for sub(name) and setOperand. */
  copyTable(name: string, from: string): void;
  /** Register n of size bytes at offset off of the register space, made when the grammar has none of that name. */
  addRegister(n: string, off: number, size: number): void;
  /** A variable of one bit in the context (bit 0: the most significant), for a grammar that has no context of its own. */
  addContext(n: string, bit: number): void;
  /** A register list named name made of the registers named (null: no register for that number), its number read in n bits
   *  from bit lo of an instruction of len bytes (4 by default). */
  registerList(name: string, of: (string | null)[], lo: number, n: number, len?: number): void;
  /** The same with names in place of registers: an operand printed as the name of its number (its value stays the number). */
  nameList(name: string, of: (string | null)[], lo: number, n: number, len?: number): void;
  /** Varnode at the address that operand k holds, in the memory of the code: the target of a jump. */
  codeAt(k: number, size: number): unknown;
  /** Label number i of a template: the target of its own jumps, set by the operation LABEL i. */
  label(i: number): unknown;
  /** Varnode at the address of the next instruction, in the memory of the code: the target of a jump past the rest of this one. */
  next(): unknown;
  ops(ci: number): Op[]; setOps(ci: number, ops: Op[]): void;
  same(a: unknown, b: unknown): boolean;
  constant(v: number | bigint, size: number): unknown;
  /** Varnode naming a user operation, added to the grammar when missing. */
  userop(name: string): unknown;
  /** Copy of constructor ci at the end of the table, first piece as, operands listed in with read through other tables. */
  clone(ci: number, as: string, with_?: Record<number, string>): number;
  /** The constructor of subtable sub printed as <name> exports register reg; false when nothing was to change. */
  exportRegister(sub: string, name: string, reg: string): boolean;
  /** Whether varnode v of a template of constructor ci stands for its operand k. */
  isOperand(v: unknown, k: number): boolean;
  /** Whether varnode v is a piece of an operand (its bytes at…at+size−1, counted from the least significant): which. */
  pieceOf(v: unknown): { k: number; at: number; size: number } | null;
  /** Bytes at…at+size−1 (from the least significant) of operand k, which is total bytes long. */
  operandPiece(k: number, at: number, size: number, total: number): unknown;
  /** Value of a constant varnode, or null. */
  value(v: unknown): number | null;
  /** Size in bytes of a varnode whose size is fixed, or null. */
  size(v: unknown): number | null;
  /** Varnode standing for operand k (what the operand exports), of the given size in bytes if one is given. */
  operand(k: number, size?: number): unknown;
  /** Printed form of constructor ci: text pieces and operand indexes; the first piece " " ends the mnemonic. */
  pieces(ci: number): (string | number)[];
  setPieces(ci: number, p: (string | number)[]): void;
  /** Varnode of the register named n, or null. */
  register(n: string): unknown;
  /** Temporary varnode number i, of the given size, outside the temporaries of the grammar. */
  temp(i: number, size: number): unknown;
  /** The same view of subtable name (its constructors numbered from 0, its own decision tree), or null when there is none. */
  sub(name: string): Grammar | null;
  /** Names of the tables (the instruction table, the subtables) where a text piece of some constructor matches re. */
  tablesWith(re: RegExp): string[];
  /** Number of changes made so far to the grammar (all its tables), for the check of each correction (fix). */
  edits(): number;
  /** The context operations of constructor ci (not its commits), in order: the field each one sets (word:shift:mask)
   * and its expression as the grammar's text writes it, integers in decimal: sub_exp(contextfield(19,23),mult_exp(4,
   * contextfield(32,33))); fields without operands (inst_start…) are “address”. */
  contextOps(ci: number): { to: string; exp: string }[];
  /** The integers of context operation j of constructor ci given the values v, in the order of its expression. */
  setContextInts(ci: number, j: number, v: number[]): void;
  /** Offset and size of register n in the register space, or null. */
  registerPlace(n: string): { off: number; size: number } | null;
  /** Register n moved to offset off of the register space (its size kept). */
  moveRegister(n: string, off: number): void;
  /** What constructor ci exports: "operand k" (operand k's value as a constant), "temp i" (the temporary written by
   * operation i of its template, as a constant), "other", or "none". */
  exportOf(ci: number): string;
  /** Constructor ci exports, as a constant of size bytes, the temporary written by operation i of its template. */
  exportTemp(ci: number, i: number, size: number): void;
  /** Constructor ci exports the varnode v: a constant, a register or a temporary of its template. */
  exportAs(ci: number, v: unknown): void;
  /** The context operations of constructor ci, a copy, read its own operands (they read those of the original one). */
  ownContext(ci: number): void;
}

function leaves(n: Node, p: Pat, f: (l: Leaf) => void): void {
  if (n.leaf) { f(n.leaf); return; }
  const b = n.ctxd ? p.ctx : p.ins; for (let v = 0; v < n.kids.length; v++) if (agrees(b, n.start, n.size, v)) leaves(n.kids[v], p, f);
}
export function allLeaves(n: Node, f: (l: Leaf) => void): void { if (n.leaf) f(n.leaf); else for (const k of n.kids) allLeaves(k, f); }

const D_OF: Record<string, string> = { VRd: 'Dd', VRm: 'Dm', VRn: 'Dn' };
const ACCUMULATE = /^(vmla\.[ifIF]|vmls\.[ifIF]|vmlal\.|vmlsl\.|vqdmlal\.|vqdmlsl\.|vaba\.|vabal\.|vpadal\.|vfma\.f|vfms\.f|vfmab\.|vfmat\.|vfmal\.|vfmsl\.|vdot\.|vsdot\.|vudot\.|vusdot\.|vsudot\.|vsmmla\.|vummla\.|vusmmla\.|vmmla\.|vtbx\.)/;

/** Pattern p with its fixed instruction bits (in order, most significant first; there must be width of them) given the
 * bits of v. */
function revalue(p: Pat, v: number, width: number): Pat {
  const at: number[] = []; for (let j = 0; j < p.ins.m.length; j++) for (let i = 0; i < 8; i++) if ((p.ins.m[j] ?? 0) & (0x80 >> i)) at.push(j * 8 + i);
  if (at.length !== width) throw new Error(`${at.length} fixed bits, not ${width}`);
  return { ctx: p.ctx, ins: at.reduce((b, k, i) => setBit(b, k, ((v >>> (width - 1 - i)) & 1) as 0 | 1), p.ins) };
}

/** For a pattern that overlaps the pattern q of constructor id, neither more general than the other: whether to place it
 * before (true) or after ('after'); false: an error. */
type Over = (id: number, q: Pat) => boolean | 'after';
/** What a correction needs is not in this grammar (an older architecture, another profile): nothing to correct. */
export class Absent extends Error {}
/** Instructions of the M profile, which only the v8-M grammar has: MVE (its operand tables), PACBTI, low-overhead loops,
 * branch future, the custom datapath extension, the v8.1-M scalar instructions (csel, long shifts) and v8-M system
 * registers. Checked against Ghidra 12.2: all 244 constructors of v8-M that the v8 grammar lacks, none of v8's. */
const MPROFILE = /^(?:pac|pacg|pacbti|aut|autg|bti|bxaut|bf|bfl|bfx|bflx|bfcsel|dls|dlstp|le|letp|lctp|wls|wlstp|vctp|vlldm|vlstm|vpnot|vpsel|vpst|vpt|vscclrm|clrm|csel|csinc|csinv|csneg|cset|csetm|cinc|cinv|cneg|asrl|lsll|lsrl|sqrshrl?|sqshll?|srshrl?|uqrshll?|uqshll?|urshrl?|uqshr|uqrshr|sqshr|cx[123]d?|vcx[123]|vmaxnma|vminnma)(?=[<.\s]|$)|<(?:cor_\w+|VP\w*|qShift|thv_Rda\w*|vldrRn(?:c|Qm)|vstrRn(?:c|Qm)|RZn|RnAddrPat|idx[12]|msplim|psplim|fpccr)>|^v<rm1212>mulh|fpcxt_s|_nzcvq|\bp0\b/;

/** The tools of the corrections, on one table of a grammar (the instruction table or a subtable); done: what was corrected. */
export function kit(g: Grammar, done: string[]) {
  const find = (re: RegExp): number[] => { const r: number[] = []; for (let i = 0; i < g.count(); i++) if (re.test(g.text(i))) r.push(i); return r; };
  /** Places of constructor ci in the tree, last first (so that inserting after one leaves the others in place). */
  const pairs = (ci: number) => { const r: { leaf: Leaf; k: number; pat: Pat }[] = []; allLeaves(g.root, (l) => l.pats.forEach((p, k) => { if (p.id === ci) r.push({ leaf: l, k, pat: p.pat }); })); return r.reverse(); };
  const thumb = (p: Pat): boolean => g.tmode >= 0 && bit(p.ctx, g.tmode) === 1;
  const at = (k: number, p: Pat): number => insBit(k, thumb(p), g.big);
  const add = (ci: number, p: Pat) => leaves(g.root, p, (l) => { if (!l.pats.some((q) => q.id === ci && samePat(q.pat, p))) l.insert(l.pats.length, ci, p); });
  const firstCall = (ops: Op[]) => ops.find((o) => o.code === 'CALLOTHER');
  const form = (ci: number) => (g.text(ci).includes('<Qd>') ? 'Q' : 'D');
  /** Where pattern p of constructor ci goes in leaf l: before the first pattern of another constructor that it overlaps
   * and that is more general, or that it overlaps otherwise when over(that constructor); any other overlap without one
   * being more general than the other is an error, as the order between them would be a guess. Patterns on the context
   * alone (the instructions of an IT block, read again with the context they change) stay first. */
  const none: Over = () => false;
  const mcache = new Map<number, boolean>();
  const mprofile = (id: number): boolean => { let v = mcache.get(id); if (v === undefined) mcache.set(id, (v = MPROFILE.test(g.text(id)))); return v; };
  const shown = (p: Pat) => [p.ctx, p.ins].map((b) => { const r = rawOf(b); return r ? `${r.off}:${r.val.map((v, i) => `${(v >>> 0).toString(16)}/${(r.mask[i] >>> 0).toString(16)}`).join(',')}` : '-'; }).join(' ');
  const slot = (l: Leaf, ci: number, p: Pat, over: Over): number => {
    for (let k = 0; k < l.pats.length; k++) {
      const q = l.pats[k]; if (q.id === ci || !meets(p, q.pat) || !rawOf(q.pat.ins) && rawOf(q.pat.ctx)) continue;
      // the instructions of the M profile keep their encodings (A-profile instructions do not exist there)
      if (q.id >= 0 && mprofile(q.id) && !mprofile(ci)) continue;
      if (within(p, q.pat)) { if (samePat(p, q.pat) && q.id >= 0 && over(q.id, q.pat) === 'after') continue; return k; }
      if (within(q.pat, p)) continue;
      const o = q.id >= 0 ? over(q.id, q.pat) : false;
      if (o === 'after') continue;
      if (o) return k;
      throw new Error(`${g.text(ci)} [${shown(p)}] overlaps ${q.id < 0 ? '?' : g.text(q.id)} [${shown(q.pat)}]`);
    }
    return l.pats.length;
  };
  const place = (ci: number, p: Pat, over = none, dry = false) => leaves(g.root, p, (l) => { const k = slot(l, ci, p, over); if (!dry && !l.pats.some((q) => q.id === ci && samePat(q.pat, p))) l.insert(k, ci, p); });
  /** The places of constructor ci replaced by those of f(pattern) (a place f leaves as it is stays where it is), all
   * checked before anything changes. */
  const move = (ci: number, f: (p: Pat) => Pat[], over = none) => {
    const old = pairs(ci).map((e) => ({ ...e, to: f(e.pat) })).filter((e) => !(e.to.length === 1 && samePat(e.to[0], e.pat)));
    for (const e of old) for (const p of e.to) place(ci, p, over, true);
    for (const { leaf, k } of old) leaf.remove(k);
    for (const e of old) for (const p of e.to) place(ci, p, over);
  };
  /** Each place of constructor ci cut to the parts f(pattern) gives (patterns within it), at the same place in its leaf:
   * the order against the other constructors holds; only the parts that agree with the leaf's path stay there. */
  const restrict = (ci: number, f: (p: Pat) => Pat[]) => {
    const walk = (n: Node, path: [Node, number][]) => {
      if (!n.leaf) { n.kids.forEach((kid, v) => walk(kid, [...path, [n, v]])); return; }
      const l = n.leaf;
      for (let k = l.pats.length - 1; k >= 0; k--) {
        const q = l.pats[k]; if (q.id !== ci) continue;
        const parts = f(q.pat); if (parts.length === 1 && samePat(parts[0], q.pat)) continue;
        if (parts.some((p) => !within(p, q.pat))) throw new Error(`${g.text(ci)}: a part is not within [${shown(q.pat)}]`);
        const here = parts.filter((p) => path.every(([m, v]) => agrees(m.ctxd ? p.ctx : p.ins, m.start, m.size, v)));
        l.remove(k); here.forEach((p, i) => l.insert(k + i, ci, p));
      }
    };
    walk(g.root, []);
  };
  /** Coprocessor instructions: Armv8 gave part of their encodings (coprocessors 8 to 11, 14) to Advanced SIMD and floating point. */
  const coproc: Over = (id) => /^(?:ldc|stc|cdp|mcr|mrc|mcrr|mrrc)2?l?(?:<|\s|$)/.test(g.text(id));
  /** In each leaf, constructor a moved before the first pattern of b that it overlaps. Returns how many were moved. */
  const prefer = (a: number, b: number): number => {
    let n = 0;
    allLeaves(g.root, (l) => {
      for (let k = 0; k < l.pats.length; k++) {
        const e = l.pats[k]; if (e.id !== a) continue;
        const j = l.pats.findIndex((q, i) => i < k && q.id === b && meets(q.pat, e.pat)); if (j < 0) continue;
        l.remove(k); l.insert(j, a, e.pat); n++;
      }
    });
    return n;
  };
  /** Instruction bits (Arm numbering) given values: [bit, value] pairs, −1 to leave the bit free. */
  const withBits = (p: Pat, l: [number, number][]): Pat => ({ ctx: p.ctx, ins: l.reduce((b, [k, v]) => (v < 0 ? freeBit(b, at(k, p)) : setBit(b, at(k, p), v as 0 | 1)), p.ins) });
  const bitIs = (p: Pat, k: number) => bit(p.ins, at(k, p));
  const isCall = (o: Op, name: string) => o.code === 'CALLOTHER' && g.same(o.ins[0], g.userop(name));
  /** Each correction apart: one that fails is listed as an error and the others still apply. A correction records what
   * it changed; it is an error too when it changes the grammar without a record, records without a change, or stops on
   * an absent base after a change (applied in part). */
  const fix = (name: string, f: () => void) => {
    const e0 = g.edits(), d0 = done.length; let absent = false;
    try { f(); } catch (e) { if (!(e instanceof Absent)) { done.push(`error:${name}:${(e as Error).message}`); return; } absent = true; }
    const changed = g.edits() !== e0, said = done.length !== d0;
    if (changed && absent) done.push(`error:${name}:applied in part`);
    else if (changed !== said) done.push(`error:${name}:${changed ? 'a change without a record' : 'a record without a change'}`);
  };
  /** A step of a correction, left out when what it needs is absent (the other steps still apply); a step that stops on
   * an absent base after a change is an error. */
  const opt = (f: () => void) => { const e0 = g.edits(); try { f(); } catch (e) { if (!(e instanceof Absent)) throw e; if (g.edits() !== e0) throw new Error(`applied in part: ${e.message}`); } };
  // printed form
  const say = (ci: number, k: number, t: string) => g.setPieces(ci, g.pieces(ci).map((p) => (p === k ? t : p)));
  const after = (ci: number, k: number, t: string) => g.setPieces(ci, g.pieces(ci).flatMap((p) => (p === k ? [p, t] : [p])));
  /** The literal piece a printed as b. */
  const rename = (ci: number, a: string, b: string) => { const p = g.pieces(ci), i = p.indexOf(a); if (i < 0) throw new Error(`${g.text(ci)}: no ${a}`); p[i] = b; g.setPieces(ci, p); };
  // p-code
  const P = (code: string, out: unknown, ...ins: unknown[]): Op => ({ code, out, ins });
  const K = (v: number | bigint, size: number) => g.constant(v, size), T = (i: number, size: number) => g.temp(i, size);
  const R = (n: string) => { const r = g.register(n); if (!r) throw new Error(`register ${n}`); return r; };
  const idx = (ci: number, ...names: string[]) => { const k = g.operandNames(ci).findIndex((n) => names.includes(n)); if (k < 0) throw new Error(`${g.text(ci)}: no ${names.join('/')}`); return k; };
  const H = (ci: number, ...names: string[]) => g.operand(idx(ci, ...names));
  const builds = (ci: number) => g.ops(ci).filter((o) => o.code === 'BUILD');
  /** Operand k replaced by the varnode v in the operations of the template. */
  const fixOperand = (ci: number, k: number, v: unknown) => { const ops = g.ops(ci); for (const o of ops) if (o.code !== 'BUILD') o.ins = o.ins.map((x) => (g.isOperand(x, k) ? v : x)); g.setOps(ci, ops); };
  /** In the calls of user operations, the constant arguments a replaced by b (same size). */
  const callConst = (ci: number, a: number, b: number) => { const ops = g.ops(ci); for (const o of ops) if (o.code === 'CALLOTHER') o.ins = o.ins.map((x, i) => (i > 0 && g.value(x) === a ? K(b, g.size(x) ?? 1) : x)); g.setOps(ci, ops); };
  const renameCall = (ci: number, a: string, b: string) => { const ops = g.ops(ci), o = ops.find((x) => isCall(x, a)); if (!o) throw new Error(`${g.text(ci)}: no ${a}`); o.ins[0] = g.userop(b); g.setOps(ci, ops); };
  const one = (re: RegExp) => { const l = find(re); if (!l.length) throw new Absent(re.source); if (l.length !== 1) throw new Error(`${re.source}: ${l.length} constructors`); return l[0]; };
  /** A copy of constructor ci placed at f(each place of ci). */
  const copyAt = (ci: number, f: (p: Pat) => Pat[], over = none, with_?: Record<number, string>) => {
    const seen = new Set<string>(), pats: Pat[] = [];
    for (const { pat } of pairs(ci)) for (const p of f(pat)) { const s = `${key(p.ctx)}|${key(p.ins)}`; if (!seen.has(s)) { seen.add(s); pats.push(p); } }
    const c = g.clone(ci, '', with_);
    for (const p of pats) place(c, p, over, true);
    for (const p of pats) place(c, p, over);
    return c;
  };
  return { find, pairs, thumb, at, add, firstCall, form, none, shown, slot, place, move, restrict, opt, coproc, prefer, withBits, bitIs, isCall, fix, say, after, rename, P, K, R, idx, H, builds, fixOperand, callConst, renameCall, one, copyAt, T };
}

/** The corrections, on either reader. Returns what was corrected, one entry per constructor. */
export function armFixes(g: Grammar): string[] {
  const done: string[] = [];
  /** Whether the grammar has the instructions of Armv8 (Ghidra's ARMv8.sinc, which sevl belongs to: v8 and v8-M). Its
   * older grammars have several later extensions (half precision, dot products, BF16, vcvta), not these. */
  const armv8 = () => find(/^sevl/).length > 0;
  const { find, pairs, thumb, at, add, firstCall, form, none, shown, slot, place, move, restrict, opt, coproc, prefer, withBits, bitIs, isCall, fix, say, after, rename, P, K, R, idx, H, builds, fixOperand, callConst, renameCall, one, copyAt, T } = kit(g, done);

  // vtbl, vtbx: the D registers.
  for (const ci of find(/^vtb[lx]\.8 <VRd>,<vtblDdList>,<VRm>$/)) {
    let n = 0; g.operandNames(ci).forEach((name, k) => { const d = D_OF[name]; if (d && g.setOperand(ci, k, d)) n++; });
    if (n) done.push(`vtbl:${g.text(ci).split(' ')[0]}`);
  }

  // vqrshl (register): element size and shift register, then every encoding of it.
  for (const ci of find(/^vqrshl\.<udt><ShiftSize> <([DQ])d>, <\1m>, <ShiftImmLLI>$/)) {
    const q = form(ci), names = g.operandNames(ci);
    if (!g.hasTable('esize2021') || !g.hasTable(`${q}n`)) continue;
    g.setOperand(ci, names.indexOf('ShiftSize'), 'esize2021'); g.setOperand(ci, names.indexOf('ShiftImmLLI'), `${q}n`);
    const groups = new Map<string, Pat[]>();
    for (const { pat } of pairs(ci)) { const k = key(pat.ctx); (groups.get(k) ?? groups.set(k, []).get(k)!).push(pat); }
    for (const l of groups.values()) add(ci, { ctx: l[0].ctx, ins: common(l.map((p) => p.ins)) });
    done.push(`vqrshl:${q}`);
  }

  // vqabs: two registers and no 64-bit elements; vqneg (bit 7 set) apart.
  for (const ci of find(/^vqabs\.s<esize1819> <([DQ])d>,<\1n>,<\1m>$/)) {
    const ops = g.ops(ci), call = firstCall(ops); if (!call || call.ins.length !== 4) continue;
    call.ins.splice(1, 1); g.setOps(ci, ops);
    const neg = g.clone(ci, 'vqneg.s'), nops = g.ops(neg), nc = firstCall(nops)!;
    nc.ins[0] = g.userop('VectorNeg'); nc.ins.splice(2, 0, g.constant(1, 1)); g.setOps(neg, nops);
    for (const { leaf, k, pat } of pairs(ci)) {
      const ok = notBoth(pat, at(19, pat), at(18, pat)), b7 = at(7, pat);
      leaf.remove(k);
      [...ok.map((p) => [ci, setBit(p.ins, b7, 0)] as const), ...ok.map((p) => [neg, setBit(p.ins, b7, 1)] as const)].forEach(([id, ins], i) => leaf.insert(k + i, id, { ctx: pat.ctx, ins }));
    }
    done.push(`vqabs:${form(ci)}`);
  }

  // vfms (vector): vfma with bit 21 set.
  if (!find(/^vfms\.f<fesize2020> </).length) for (const ci of find(/^vfma\.f<fesize2020> <([DQ])d>,<\1n>,<\1m>$/)) {
    const f = g.clone(ci, 'vfms.f'), ops = g.ops(f), call = firstCall(ops); if (!call) continue;
    call.ins[0] = g.userop('vectorFusedMultiplySubtract'); g.setOps(f, ops);
    for (const { pat } of pairs(ci)) add(f, { ctx: pat.ctx, ins: setBit(pat.ins, at(21, pat), 1) });
    done.push(`vfms:${form(ci)}`);
  }

  // Dot products by element: Thumb reads Vm from the second halfword; vdot.bf16 on Q registers takes d(Vm).
  if (g.hasTable('Dm0') && g.hasTable('thv_Dm0')) for (const ci of find(/^v(?:s|u|us|su)dot\.[su]8 <([DQ])d>,<\1n>,<Dm0><Mindex>$|^vdot\.bf16 <([DQ])d>, <\2n>, <[DQ]m0><Mindex>$/)) {
    const k = g.operandNames(ci).findIndex((n) => n === 'Dm0' || n === 'Qm0'); if (k < 0) continue;
    if (g.operandNames(ci)[k] === 'Qm0') g.setOperand(ci, k, 'Dm0');
    const t = g.clone(ci, '', { [k]: 'thv_Dm0' });
    for (const { leaf, k: i, pat } of pairs(ci)) if (thumb(pat)) leaf.set(i, t, pat);
    done.push(`dot:${g.text(ci).split(' ')[0]}:${form(ci)}`);
  }

  // Matrix products: the sources in UAL order.
  for (const ci of find(/^v(s|u|us)mmla\.[su]8 <([DQ])d>, <\2m>, <\2n>$/)) {
    const ops = g.ops(ci), call = firstCall(ops), names = g.operandNames(ci), q = form(ci); if (!call || call.ins.length !== 4) continue;
    const m = names.indexOf(`${q}m`), n = names.indexOf(`${q}n`); if (m < 0 || n < 0) continue;
    [call.ins[1], call.ins[2]] = [call.ins[2], call.ins[1]]; g.setOps(ci, ops); done.push(`mmla:${g.text(ci).split(' ')[0]}:${q}`);
  }

  // vmrs, vmsr: fpinst and fpinst2.
  for (const r of ['fpinst', 'fpinst2']) if (g.exportRegister('vmrsReg', r, r)) done.push(`vmrs:${r}`);

  // vcmp, vcmpe: carry set when unordered.
  for (const ci of find(/^vcmp/)) {
    const ops = g.ops(ci), le = ops.findIndex((o) => o.code === 'FLOAT_LESSEQUAL'), nans = ops.filter((o) => o.code === 'FLOAT_NAN');
    const k = ops.findIndex((o) => o.code === 'INT_OR' && o.ins.length === 2 && o.ins.every((v) => nans.some((x) => g.same(x.out, v))));
    if (le < 0 || k < 0) continue;
    const cy = ops[le].out, ov = ops[k].out;
    if (ops.some((o) => o.code === 'INT_OR' && o.ins.some((v) => g.same(v, cy)) && o.ins.some((v) => g.same(v, ov)))) continue;
    ops.splice(Math.max(k, le) + 1, 0, { code: 'INT_OR', out: cy, ins: [cy, ov] }); g.setOps(ci, ops); done.push('vcmp');
  }

  // Accumulating instructions read their destination (before the call that writes it: vqdmlal saturates it after).
  for (const ci of find(ACCUMULATE)) {
    const ops = g.ops(ci), call = firstCall(ops); if (!call?.out || ops.slice(0, ops.indexOf(call) + 1).some((o) => o.ins.some((v) => g.same(v, call.out)))) continue;
    call.ins.splice(1, 0, call.out); g.setOps(ci, ops); done.push(`accumulate:${g.text(ci).split(/[.<]/)[0]}`);
  }

  // vcvt between half precision and 16-bit fixed point, Q registers: bits 11–9 are 110, not 000 (which took vshr).
  fix('vcvt.f16', () => {
    for (const ci of find(/^vcvt\.f16\.[su]16 <Qd>,<Qm>,<fbits>$/)) {
      if (!pairs(ci).some(({ pat }) => bitIs(pat, 11) === 0 && bitIs(pat, 10) === 0)) continue;
      move(ci, (p) => [bitIs(p, 11) === 0 && bitIs(p, 10) === 0 ? withBits(p, [[11, 1], [10, 1]]) : p]); done.push(`vcvt.f16:${g.text(ci).split(' ')[0]}`);
    }
  });
  // smuad, smuadx: Ra (bits 15–12) is 1111, not bits 19–16 (Rd), which read them as smlad with pc.
  fix('smuad', () => {
    for (const ci of find(/^smuadx?<COND> <smRd>, <smRn>, <smRm>$/)) {
      if (!pairs(ci).some(({ pat }) => [19, 18, 17, 16].every((k) => bitIs(pat, k) === 1) && bitIs(pat, 15) < 0)) continue;
      move(ci, (p) => [withBits(p, [[19, -1], [18, -1], [17, -1], [16, -1], [15, 1], [14, 1], [13, 1], [12, 1]])]); done.push(`smuad:${g.text(ci).split('<')[0]}`);
    }
  });
  // Multiplications by a scalar (vmul, vmla, vqdmulh…): the scalar table of Thumb code read the fields of Arm code.
  fix('scalar', () => {
    if (!g.hasTable('vmlDm')) return;
    for (let ci = 0; ci < g.count(); ci++) g.operandNames(ci).forEach((n, k) => { if (n === 'vmlDmA' && g.setOperand(ci, k, 'vmlDm')) done.push(`scalar:${g.text(ci).split(' ')[0]}`); });
  });
  // qdsub: the saturation of the doubled operand had no width.
  fix('qdsub', () => {
    for (const ci of find(/^qdsub</)) {
      const ops = g.ops(ci), o = ops.find((x) => isCall(x, 'SignedSaturate') && x.ins.length === 2); if (!o) continue;
      o.ins.push(g.constant(32, 2)); g.setOps(ci, ops); done.push(`qdsub:${g.text(ci).split('<')[1] ?? ''}`);
    }
  });
  // usad8, usada8: Rd is bits 19–16 (the grammar wrote bits 15–12, pc for usad8), Ra bits 15–12.
  fix('usad8', () => {
    for (const ci of find(/^usada?8<COND> <Rd>, <Rm>, <Rs>(?:, <Rn>)?$/)) {
      const names = g.operandNames(ci), d = names.indexOf('Rd'), a = names.indexOf('Rn'); if (d < 0) continue;
      g.setOperand(ci, d, 'Rn'); if (a >= 0) g.setOperand(ci, a, 'Rd'); done.push(`usad8:${g.text(ci).split('<')[0]}`);
    }
  });
  // Thumb ssat, ssat16: saturation to the field plus one bit.
  fix('ssat', () => {
    for (const ci of find(/^ssat(?:16)? <Rt0811>, <(?:thMsbImm|Immed4)>, <part2Rd0003>/)) {
      const k = g.operandNames(ci).findIndex((n) => n === 'thMsbImm' || n === 'Immed4'), ops = g.ops(ci), w = g.temp(0, 4);
      if (k < 0 || ops.some((o) => o.code === 'INT_ADD' && o.ins.some((v) => g.isOperand(v, k)))) continue;
      const uses = ops.filter((o) => o.code !== 'BUILD' && o.ins.some((v) => g.isOperand(v, k))); if (!uses.length) continue;
      const src = uses[0].ins.find((v) => g.isOperand(v, k)), after = ops.reduce((a, o, i) => (o.code === 'BUILD' ? i + 1 : a), 0);
      for (const o of uses) o.ins = o.ins.map((v) => (g.isOperand(v, k) ? w : v));
      ops.splice(after, 0, { code: 'INT_ADD', out: w, ins: [src, g.constant(1, 4)] });
      g.setOps(ci, ops); done.push(`ssat:${g.text(ci).split(' ')[0]}`);
    }
  });
  // vcvt from unsigned fixed point to floating point (VFP): the conversion was named the other way.
  fix('vcvt.ufixed', () => {
    for (const ci of find(/^vcvt<COND>\.f(?:16|32|64)\.u(?:16|32) /)) {
      const ops = g.ops(ci), o = ops.find((x) => isCall(x, 'VectorFloatToUnsignedFixed')); if (!o) continue;
      o.ins[0] = g.userop('VectorUnsignedFixedToFloat'); g.setOps(ci, ops); done.push(`vcvt.ufixed:${g.text(ci).split(' ')[0]}`);
    }
  });
  // Thumb lsr.w by an immediate: a field of 0 means 32.
  fix('lsr.w', () => {
    for (const ci of find(/^lsr<thSBIT_CZN><ItCond>\.w <Rd0811>,<Rm0003>,<thLsbImm>$/)) {
      const k = g.operandNames(ci).indexOf('thLsbImm'), zero = (p: Pat) => withBits(p, [[14, 0], [13, 0], [12, 0], [7, 0], [6, 0]]);
      if (k < 0 || pairs(ci).some(({ pat }) => [14, 13, 12, 7, 6].every((b) => bitIs(pat, b) === 0))) continue;
      const c = g.clone(ci, ''), ops = g.ops(c);
      for (const o of ops) if (o.code !== 'BUILD') o.ins = o.ins.map((v) => (g.isOperand(v, k) ? g.constant(32, 4) : v));
      g.setOps(c, ops); say(c, k, '#0x20');
      for (const { pat } of pairs(ci)) place(c, zero(pat));
      done.push('lsr.w:32');
    }
  });
  // Thumb pld [pc,#imm]: not ldrb.w into pc.
  fix('pld', () => {
    const lit = find(/^ldrb<ItCond>\.w <Rt1215>,<PcrelOffset12>$/);
    for (const ci of find(/^pld<ItCond> <PcrelOffset12>$/)) { let n = 0; for (const b of lit) n += prefer(ci, b); if (n) done.push('pld:literal'); }
  });
  // Thumb cmn.w with sp: not adds.w into pc.
  fix('cmn.w', () => {
    for (const [cmn, add] of [[/^cmn<ItCond> <Rn0003>,<ThumbExpandImm12>$/, /^add<thSBIT_CZNO><ItCond>\.w <Rd0811>,<?sp>?,<ThumbExpandImm12>$/], [/^cmn<ItCond>\.w <Rn0003>,<thshift2>$/, /^add<thSBIT_CZNO><ItCond>\.w <Rd0811>,<?sp>?,<thshift2>$/]] as const)
      for (const a of find(cmn)) { let n = 0; for (const b of find(add)) n += prefer(a, b); if (n) done.push(`cmn.w:${g.text(a).includes('Imm') ? 'imm' : 'reg'}`); }
  });
  // vfmal by a scalar: bits 21–20 are 00 (10 is the vector form).
  fix('vfmal', () => {
    for (const ci of find(/^vfmal\.F16 <(?:Dd>,<Sn>,<vmfSm|Qd>,<Dn>,<vmfDm)>$/)) {
      if (!pairs(ci).some(({ pat }) => bitIs(pat, 21) === 1)) continue;
      move(ci, (p) => [withBits(p, [[21, 0], [20, 0]])]); done.push(`vfmal:scalar:${form(ci)}`);
    }
  });
  // vcmla (vector), Q registers in Thumb code: bit 21 set and bit 20 the size (the grammar fixed them to 01).
  fix('vcmla', () => {
    for (const ci of find(/^vcmla\.f<fesize2020> <Qd>,<Qn>,<Qm>,<crot2324>$/)) {
      if (!pairs(ci).some(({ pat }) => thumb(pat) && bitIs(pat, 21) === 0)) continue;
      move(ci, (p) => [thumb(p) && bitIs(p, 21) === 0 ? withBits(p, [[21, 1], [20, -1]]) : p], coproc); done.push('vcmla:thumb:Q');
    }
  });

  // nop (op0=0x46c0, the mov r8,r8 of Thumb code): the grammar gave it no mode, so that in Arm code a word whose low half
  // is 0x46c0 and that nothing else claims (vrintm.f16 q2,q0 for one) read as a nop two bytes long. Kept in its place,
  // for Thumb code only.
  fix('nop', () => {
    if (g.tmode < 0) return;
    for (const ci of find(/^nop$/)) {
      let n = 0;
      allLeaves(g.root, (l) => l.pats.forEach((q, k) => { if (q.id === ci && bit(q.pat.ctx, g.tmode) < 0) { l.set(k, ci, { ctx: setBit(q.pat.ctx, g.tmode, 1), ins: q.pat.ins }); n++; } }));
      if (n) done.push('nop:thumb');
    }
  });

  // vcmla, vcadd: the size bit S is 0 for f16 and 1 for f32, the reverse of the grammar's size table; vcadd has bit 4
  // clear (the grammar wanted it set: vcadd never decoded); vcmla by element: f16 takes d(Vm) and element M, f32 takes
  // d(M:Vm) and element 0 (the grammar printed no element and took a Q register in the Q form).
  fix('complex', () => {
    const sized = (c: number, k: number, bits: number) => { say(c, k, String(bits)); fixOperand(c, k, K(bits === 16 ? 4 : 2, 4)); };
    for (const ci of find(/^vc(?:mla|add)\.f<fesize2020> <([DQ])d>,<\1n>,<\1m>,<crot2[34]24>$/)) {
      const add = g.text(ci).startsWith('vcadd');
      if (add ? !pairs(ci).some(({ pat }) => bitIs(pat, 4) === 1) : !pairs(ci).every(({ pat }) => bitIs(pat, 20) < 0)) continue;
      const k = idx(ci, 'fesize2020'), base = (p: Pat) => (add ? withBits(p, [[4, 0], [21, 0]]) : p);
      const half = copyAt(ci, (p) => [withBits(base(p), [[20, 0]])], coproc);
      move(ci, (p) => [withBits(base(p), [[20, 1]])], coproc);
      sized(ci, k, 32); sized(half, k, 16); done.push(`complex:${add ? 'vcadd' : 'vcmla'}:${form(ci)}`);
    }
    for (const ci of find(/^vcmla\.f<fesize2323> <([DQ])d>,<\1n>,<\1m>,<crot2021>$/)) {
      if (!pairs(ci).every(({ pat }) => bitIs(pat, 23) < 0) || !g.hasTable('Dm0') || !g.hasTable('thv_Dm0')) continue;
      const k = idx(ci, 'fesize2323'), m = idx(ci, 'Dm', 'Qm');
      const element = (c: number, e: number) => { after(c, m, `[${e}]`); const ops = g.ops(c), o = ops.find((x) => x.code === 'CALLOTHER'); if (!o) throw new Error('no call'); o.ins.push(K(e, 4)); g.setOps(c, ops); };
      for (const t of ['Dm0', 'thv_Dm0']) for (const e of [0, 1]) {
        const c = copyAt(ci, (p) => ((t === 'thv_Dm0') === thumb(p) ? [withBits(p, [[23, 0], [5, e]])] : []), coproc, { [m]: t });
        sized(c, k, 16); element(c, e);
      }
      g.setOperand(ci, m, 'Dm'); move(ci, (p) => [withBits(p, [[23, 1]])], coproc); sized(ci, k, 32); element(ci, 0);
      done.push(`complex:vcmla:element:${form(ci)}`);
    }
  });

  // Advanced SIMD in half precision (Armv8.2): vsub.f16 read as vsub.f32 (bit 20 unchecked); vneg.f16 on Q registers,
  // vcge.f16 in Thumb code, vmax, vmin, vrecps, vrsqrts, vrecpe, vrsqrte and vmla, vmls by a scalar did not decode in
  // .f16; vcge passed 32-bit elements for both sizes.
  fix('f16:neon', () => {
    const half = (ci: number, f: (p: Pat) => Pat[], text?: [string, string]) => { const c = copyAt(ci, f); if (text) rename(c, text[0], text[1]); callConst(c, 32, 16); return c; };
    const both = (p: Pat) => (bitIs(p, 19) === 1 && bitIs(p, 18) === 0 ? [p, withBits(p, [[19, 0], [18, 1]])] : [p]);
    for (const ci of find(/^vsub\.f32 <([DQ])d>,<\1n>,<\1m>$/)) {
      if (!pairs(ci).every(({ pat }) => bitIs(pat, 20) < 0)) continue;
      half(ci, (p) => [withBits(p, [[20, 1]])], ['vsub.f32', 'vsub.f16']); move(ci, (p) => [withBits(p, [[20, 0]])]); done.push(`f16:vsub:${form(ci)}`);
    }
    for (const ci of find(/^vcge\.f<fesize2020> <([DQ])d>,<\1n>,<\1m>$/)) {
      if (pairs(ci).some(({ pat }) => bitIs(pat, 20) === 1)) continue;
      half(ci, (p) => [withBits(p, [[20, 1]])]); move(ci, (p) => [withBits(p, [[20, 0]])]); done.push(`f16:vcge:${form(ci)}`);
    }
    for (const ci of find(/^vneg\.f<fesize1819> <Qd>,<Qm>$/)) {
      if (pairs(ci).some(({ pat }) => bitIs(pat, 18) === 1)) continue;
      for (const { pat } of pairs(ci)) for (const p of both(pat)) place(ci, p);
      done.push('f16:vneg:Q');
    }
    for (const [a, b] of [['vmax.f32', 'vmax.f16'], ['vmin.f32', 'vmin.f16'], ['vrecps.f32', 'vrecps.f16'], ['vrsqrts.f32', 'vrsqrts.f16']] as const)
      for (const ci of find(new RegExp(`^${a.replace('.', '\\.')} <([DQ])d>,<\\1n>,<\\1m>$`))) {
        if (find(new RegExp(`^${b.replace('.', '\\.')} <${form(ci)}d>`)).length) continue;
        half(ci, (p) => [withBits(p, [[20, 1]])], [a, b]); done.push(`f16:${b.split('.')[0]}:${form(ci)}`);
      }
    for (const ci of find(/^vml[as]\.f32 <([DQ])d>,<\1n>,<vmlDm>$/)) {
      const a = g.text(ci).slice(0, 8), b = `${a.slice(0, 6)}16`; if (find(new RegExp(`^${b.replace('.', '\\.')} <${form(ci)}d>,<${form(ci)}n>,<vmlDm>`)).length) continue;
      half(ci, (p) => [withBits(p, [[21, 0], [20, 1]])], [a, b]); done.push(`f16:${a.slice(0, 4)}:scalar:${form(ci)}`);
    }
    for (const ci of find(/^vr(?:ecpe|sqrte)\.<fdt>32 <([DQ])d>,<\1m>$/)) {
      const name = g.text(ci).split('.')[0]; if (find(new RegExp(`^${name}\\.f16 <${form(ci)}d>`)).length) continue;
      const c = copyAt(ci, (p) => [withBits(p, [[19, 0], [18, 1], [8, 1]])]), k = idx(c, 'fdt');
      g.setPieces(c, g.pieces(c).flatMap((x, i, l) => (i === 0 ? [`${name}.f16`] : x === k || (x === '32' && l[i - 1] === k) ? [] : [x])));
      done.push(`f16:${name}:${form(ci)}`);
    }
  });

  // vrint (Advanced SIMD, Armv8): did not decode. Each element rounded to an integral value in floating point. The v8-M
  // grammar has the 32-bit forms (vrint<vrint_simd_RM>.f32; MVE has this encoding): there only the 16-bit ones are added.
  fix('vrint:simd', () => {
    if (find(/^vrint[nxazmp]\.f<fesize1819> /).length || !armv8()) return;
    const own = find(/^vrint<vrint_simd_RM>\.f32 /).length > 0, size: [number, number][] = own ? [[19, 0], [18, 1]] : [];
    const modes: [string, number, number, number][] = [['n', 0, 0, 0], ['x', 1, 0, 1], ['a', 2, 4, 0], ['z', 3, 3, 0], ['m', 5, 2, 0], ['p', 7, 1, 0]];
    const both = (p: Pat) => (bitIs(p, 19) === 1 && bitIs(p, 18) === 0 ? [p, withBits(p, [[19, 0], [18, 1]])] : [p]);
    for (const ci of find(/^vneg\.f<fesize1819> <([DQ])d>,<\1m>$/)) {
      const q = form(ci);
      for (const [m, op, mode, exact] of modes) {
        const c = copyAt(ci, (p) => both(withBits(p, [[17, 1], [16, 0], [11, 0], [10, 1], [9, (op >> 2) & 1], [8, (op >> 1) & 1], [7, op & 1], ...size])));
        rename(c, 'vneg.f', `vrint${m}.f`);
        g.setOps(c, [...builds(c), P('CALLOTHER', H(c, `${q}d`), g.userop('VectorFPRoundInt'), H(c, `${q}m`), H(c, 'fesize1819'), K(mode, 1), K(exact, 1))]);
      }
      done.push(`vrint:simd:${q}`);
    }
  });

  // vrint and vsel (floating point, Armv8): absent from the published grammar (an unbalanced conditional in ARMv8.sinc of
  // 12.2 left them to v8-M alone), they read as cdp and cdp2; with their half-precision forms (Armv8.2).
  /** Rounding to an integral value in floating point: the destination from the source register, the mode given. */
  const rounding = (c: number, bits: number, mode: unknown, exact: number): Op[] => {
    const d = H(c, 'Sd', 'Dd'), m = H(c, 'Sm', 'Dm'), call = (out: unknown, x: unknown, w: number) => P('CALLOTHER', out, g.userop('FPRoundInt'), x, K(w, 1), mode, K(exact, 1));
    return [...builds(c), ...(bits === 16 ? [P('SUBPIECE', T(0, 2), m, K(0, 4)), call(T(1, 2), T(0, 2), 16), P('INT_ZEXT', d, T(1, 2))] : [call(d, m, bits)])];
  };
  fix('vrint', () => {
    if (find(/^vrint[anpmrzx]?<?\w*>?<?\w*>?\.f(?:16|32|64) <[SD]d>/).length || !armv8()) return;
    for (const bits of [16, 32, 64]) {
      // a, n, p, m (no condition): vcvt<a|n|p|m>.s32.fNN with bits 18 and 7 clear
      const ci = one(new RegExp(`^vcvt<roundType1617>\\.s32\\.f${bits} <Sd>,<${bits === 64 ? 'D' : 'S'}m>$`));
      const toD = (k: number) => (bits === 64 ? { [idx(k, 'Sd')]: 'Dd' } : undefined);
      const c = copyAt(ci, (p) => [withBits(p, [[18, 0], [7, 0], [6, 1]])], coproc, toD(ci));
      g.setPieces(c, g.pieces(c).map((x, i) => (i === 0 ? 'vrint' : x === `.s32.f${bits}` ? `.f${bits}` : x)));
      g.setOps(c, rounding(c, bits, H(c, 'roundType1617'), 0));
      // r, z (bit 7: zero), x (bit 16: exact): vcvt<r>.s32.fNN with bits 19–16 0110 or 0111
      const cr = one(new RegExp(`^vcvt<roundMode><COND>\\.s32\\.f${bits} <Sd>,<${bits === 64 ? 'D' : 'S'}m>$`));
      for (const [m, b16, b7, exact] of [['r', 0, 0, 0], ['z', 0, 1, 0], ['x', 1, 0, 1]] as const) {
        const x = copyAt(cr, (p) => [withBits(p, [[19, 0], [18, 1], [17, 1], [16, b16], [7, b7]])], coproc, toD(cr));
        const k = idx(x, 'roundMode');
        g.setPieces(x, g.pieces(x).flatMap((y, i) => (i === 0 ? [`vrint${m}`] : y === k ? [] : y === `.s32.f${bits}` ? [`.f${bits}`] : [y])));
        g.setOps(x, rounding(x, bits, g.operand(k), exact));
      }
    }
    done.push('vrint');
  });
  /** Selection on a condition of the flags (vsel): the destination is the first source when it holds, else the second. */
  const select = (c: number, cc: string, size: number, half: boolean): Op[] => {
    const ops = builds(c), d = H(c, 'Sd', 'Dd'), n = H(c, 'Sn', 'Dn'), m = H(c, 'Sm', 'Dm'), b = (i: number) => T(i, 1);
    let t: unknown;
    if (cc === 'eq') t = R('ZR'); else if (cc === 'vs') t = R('OV');
    else { ops.push(P('INT_EQUAL', b(0), R('NG'), R('OV'))); t = b(0); if (cc === 'gt') { ops.push(P('BOOL_NEGATE', b(1), R('ZR')), P('BOOL_AND', b(2), b(1), b(0))); t = b(2); } }
    ops.push(P('INT_ZEXT', T(3, size), t), P('INT_MULT', T(4, size), T(3, size), n), P('BOOL_NEGATE', b(5), t), P('INT_ZEXT', T(6, size), b(5)), P('INT_MULT', T(7, size), T(6, size), m));
    ops.push(...(half ? [P('INT_ADD', T(8, size), T(4, size), T(7, size)), P('INT_AND', d, T(8, size), K(0xffff, size))] : [P('INT_ADD', d, T(4, size), T(7, size))]));
    return ops;
  };
  fix('vsel', () => {
    if (find(/^vsel/).length) return;
    for (const bits of [16, 32, 64]) {
      const ci = one(new RegExp(`^vmaxnm\\.f${bits} <${bits === 64 ? 'D' : 'S'}d>,<${bits === 64 ? 'D' : 'S'}n>,<${bits === 64 ? 'D' : 'S'}m>$`));
      ['eq', 'vs', 'ge', 'gt'].forEach((cc, i) => {
        const c = copyAt(ci, (p) => [withBits(p, [[23, 0], [21, i >> 1], [20, i & 1], [6, 0]])], coproc);
        rename(c, `vmaxnm.f${bits}`, `vsel${cc}.f${bits}`); g.setOps(c, select(c, cc, bits === 64 ? 8 : 4, bits === 16));
      });
    }
    done.push('vsel');
  });

  // Floating point in half precision (Armv8.2): vsub, vmla, vmls, vabs, vsqrt, vins, vstr.16 and vmov between a general
  // register and a half-precision register did not decode; vldr.16 loaded four bytes; vmov.f16 #imm wrote the
  // single-precision value.
  fix('f16:vfp', () => {
    const lo = (x: unknown, i: number) => P('SUBPIECE', T(i, 2), x, K(0, 4));
    opt(() => { if (!find(/^vsub<COND>\.f16 /).length) {
      const c = copyAt(one(/^vadd<COND>\.f16 <Sd>,<Sn>,<Sm>$/), (p) => [withBits(p, [[6, 1]])]); rename(c, 'vadd', 'vsub');
      const ops = g.ops(c), o = ops.find((x) => x.code === 'FLOAT_ADD'); if (!o) throw new Error('vadd.f16'); o.code = 'FLOAT_SUB'; g.setOps(c, ops); done.push('f16:vsub');
    } });
    for (const [name, src, sub] of [['vmla', 'vnmls', false], ['vmls', 'vnmla', true]] as const) opt(() => {
      if (find(new RegExp(`^${name}<COND>\\.f16 `)).length) return;
      const c = copyAt(one(new RegExp(`^${src}<COND>\\.f16 <Sd>,<Sn>,<Sm>$`)), (p) => [withBits(p, [[20, 0]])]), d = H(c, 'Sd'); rename(c, src, name);
      g.setOps(c, [...builds(c), lo(H(c, 'Sn'), 0), lo(H(c, 'Sm'), 1), lo(d, 2), P('FLOAT_MULT', T(3, 2), T(0, 2), T(1, 2)), P(sub ? 'FLOAT_SUB' : 'FLOAT_ADD', T(4, 2), T(2, 2), T(3, 2)), P('INT_ZEXT', d, T(4, 2))]);
      done.push(`f16:${name}`);
    });
    for (const [name, code, b16] of [['vabs', 'FLOAT_ABS', 0], ['vsqrt', 'FLOAT_SQRT', 1]] as const) opt(() => {
      if (find(new RegExp(`^${name}<COND>\\.f16 `)).length) return;
      const c = copyAt(one(/^vneg<COND>\.f16 <Sd>,<Sm>$/), (p) => [withBits(p, [[16, b16], [7, 1]])]); rename(c, 'vneg', name);
      const ops = g.ops(c), o = ops.find((x) => x.code === 'FLOAT_NEG'); if (!o) throw new Error('vneg.f16'); o.code = code; g.setOps(c, ops); done.push(`f16:${name}`);
    });
    opt(() => { if (!find(/^vins/).length) {
      const c = copyAt(one(/^vmovx\.F16 <Sd>,<Sm>$/), (p) => [withBits(p, [[7, 1]])], coproc), d = H(c, 'Sd'); rename(c, 'vmovx.F16', 'vins.f16');
      g.setOps(c, [...builds(c), P('INT_AND', T(0, 4), d, K(0xffff, 4)), P('INT_LEFT', T(1, 4), H(c, 'Sm'), K(16, 4)), P('INT_OR', d, T(0, 4), T(1, 4))]);
      done.push('f16:vins');
    } });
    if (!find(/^vmov<COND>\.f16 <(?:Sn|VRd)>/).length) for (const toS of [true, false]) opt(() => {
      const c = copyAt(one(toS ? /^vmov<COND> <Sn>,<VRd>$/ : /^vmov<COND> <VRd>,<Sn>$/), (p) => [withBits(p, [[11, 1], [10, 0], [9, 0], [8, 1]])], coproc);
      g.setPieces(c, g.pieces(c).flatMap((x) => (x === ' ' ? ['.f16', ' '] : [x])));
      const s = H(c, 'Sn'), r = H(c, 'VRd');
      g.setOps(c, [...builds(c), P('SUBPIECE', T(0, 2), toS ? r : s, K(0, 4)), P('INT_ZEXT', toS ? s : r, T(0, 2))]);
      done.push(`f16:vmov:${toS ? 'to' : 'from'}`);
    });
    opt(() => {
      const ci = one(/^vldr<COND>\.16 <Sd>,<vldrRn16>$/), ops = g.ops(ci), ld = ops.find((o) => o.code === 'LOAD');
      if (ld && g.isOperand(ld.out, idx(ci, 'Sd'))) {
        const sd = ld.out; ld.out = T(0, 2); ops.splice(ops.indexOf(ld) + 1, 0, P('INT_ZEXT', sd, T(0, 2))); g.setOps(ci, ops); done.push('f16:vldr');
        if (!find(/^vstr<COND>\.16 /).length) {
          const c = copyAt(ci, (p) => [withBits(p, [[20, 0]])], coproc); rename(c, 'vldr', 'vstr');
          g.setOps(c, [...builds(c), P('SUBPIECE', T(0, 2), sd, K(0, 4)), P('STORE', null, ld.ins[0], ld.ins[1], T(0, 2))]); done.push('f16:vstr');
        }
      }
    });
    for (const ci of find(/^vmov<COND>\.f16 <Sd>,<vfpExpImm_4>$/)) {
      const ops = g.ops(ci), o = ops.find((x) => x.code === 'COPY' && g.isOperand(x.out, idx(ci, 'Sd'))); if (!o) continue;
      ops.splice(ops.indexOf(o), 1, P('FLOAT2FLOAT', T(0, 2), o.ins[0]), P('INT_ZEXT', o.out, T(0, 2))); g.setOps(ci, ops); done.push('f16:vmov:imm');
    }
  });

  // vfmsl (Armv8.2): missing; vfmal with bit 23 (vector) or bit 20 (by a scalar).
  fix('vfmsl', () => {
    const base = find(/^vfmal\.F16 /); if (find(/^vfmsl/).length || !base.length) return;
    for (const ci of base) {
      const scalar = /<vmf[SD]m>$/.test(g.text(ci)), c = copyAt(ci, (p) => [withBits(p, scalar ? [[21, 0], [20, 1]] : [[23, 1]])], coproc);
      rename(c, 'vfmal.F16', 'vfmsl.F16'); renameCall(c, scalar ? 'VectorMultiplyAddLongScalar' : 'VectorMultiplyAddLongVector', scalar ? 'VectorMultiplySubtractLongScalar' : 'VectorMultiplySubtractLongVector');
    }
    done.push('vfmsl');
  });
  // vqrdmlah, vqrdmlsh (Armv8.1): missing. Vector: vqrdmulh with bit 4 (vqrdmlsh: bits 11–8 1100); by a scalar: bits
  // 11–8 1110, 1111.
  fix('vqrdmlah', () => {
    const base = find(/^vqrdmulh\.S<esize2021> <([DQ])d>, <\1n>, <(?:\1m|vmlDmA?)>$/); if (find(/^vqrdml[as]h/).length || !base.length) return;
    for (const ci of base) {
      const scalar = /vmlDm/.test(g.text(ci));
      for (const [name, bits] of [['vqrdmlah', scalar ? [[11, 1], [10, 1], [9, 1], [8, 0]] : [[4, 1]]], ['vqrdmlsh', scalar ? [[11, 1], [10, 1], [9, 1], [8, 1]] : [[11, 1], [10, 1], [9, 0], [8, 0], [4, 1]]]] as const) {
        const c = copyAt(ci, (p) => [withBits(p, bits as unknown as [number, number][])], coproc); rename(c, 'vqrdmulh.S', `${name}.s`);
        const ops = g.ops(c), o = ops.find((x) => isCall(x, 'VectorRoundDoubleMultiplyHighHalf')); if (!o) throw new Error('vqrdmulh');
        o.ins[0] = g.userop(name === 'vqrdmlah' ? 'VectorRoundDoubleMultiplyAccumulateHighHalf' : 'VectorRoundDoubleMultiplySubtractHighHalf'); o.ins.splice(1, 0, o.out); g.setOps(c, ops);
      }
    }
    done.push('vqrdmlah');
  });
  // vjcvt (Armv8.3, conversion as JavaScript does it): missing; vcvt.s32.f64 toward zero with bits 19–16 1001.
  fix('vjcvt', () => {
    if (find(/^vjcvt/).length) return;
    const c = copyAt(one(/^vcvt<COND>\.s32\.f64 <Sd>,<Dm>$/), (p) => [withBits(p, [[19, 1], [18, 0], [17, 0], [16, 1], [7, 1], [6, 1]])], coproc);
    rename(c, 'vcvt', 'vjcvt'); g.setOps(c, [...builds(c), P('CALLOTHER', H(c, 'Sd'), g.userop('FPToFixedJS'), H(c, 'Dm'))]); done.push('vjcvt');
  });
  // vmmla.bf16 (Armv8.6): missing; vsmmla.s8 (Q) with bits 21–20 00, sources in UAL order.
  fix('vmmla.bf16', () => {
    if (find(/^vmmla/).length) return;
    const c = copyAt(one(/^vsmmla\.s8 <Qd>, <Qm>, <Qn>$/), (p) => [withBits(p, [[23, 0], [21, 0], [20, 0]])], coproc), m = idx(c, 'Qm'), n = idx(c, 'Qn');
    rename(c, 'vsmmla.s8', 'vmmla.bf16'); g.setPieces(c, g.pieces(c).map((x) => (x === m ? n : x === n ? m : x)));
    renameCall(c, 'VectorWidenMultipyAccumulate', 'VectorBFloat16MatrixMultiplyAccumulate'); done.push('vmmla.bf16');
  });
  // vrsubhn: missing; vraddhn with bits 11–8 0110 (and U, bit 24, set: the grammar's vraddhn did not check it in Arm code).
  fix('vrsubhn', () => {
    if (find(/^vrsubhn/).length) return;
    const c = copyAt(one(/^vraddhn\.i<esize2021x2> <Dd>,<Qn>,<Qm>$/), (p) => [withBits(p, [[24, 1], [11, 0], [10, 1], [9, 1], [8, 0]])], coproc);
    rename(c, 'vraddhn.i', 'vrsubhn.i'); renameCall(c, 'VectorRoundAddAndNarrow', 'VectorRoundSubAndNarrow'); done.push('vrsubhn');
  });
  // vcmp, vcmpe in Thumb code: the E bit's table read bit 7 of the first halfword (always set there), so that every
  // vcmp read as vcmpe.
  fix('vcmp.thumb', () => {
    for (const ci of find(/^vcmp<nanx><COND>\.f(?:16|32|64) /)) {
      if (!pairs(ci).some(({ pat }) => thumb(pat))) continue;
      const k = idx(ci, 'nanx');
      for (const e of [0, 1]) { const c = copyAt(ci, (p) => (thumb(p) ? [withBits(p, [[7, e]])] : [])); say(c, k, e ? 'e' : ''); fixOperand(c, k, K(e, 1)); }
      move(ci, (p) => (thumb(p) ? [] : [p])); done.push(`vcmp:thumb:${g.text(ci).replace(/^.*\.(f\d+) <(\w+)>,<(\w+)>$/, '$1:$3')}`);
    }
  });

  // ---- subtables (each a table of its own, with its own decision tree)
  const ids = (t: Grammar) => [...Array(t.count()).keys()];
  // vst4 (single 4-element structure from one lane), 16-bit elements, Thumb code: the element's table ruled Thumb code
  // out ("TMode=0 &" before the choice of mode), so that the instruction never decoded.
  fix('vst4.16', () => {
    const t = g.sub('vst4DdElement2'); if (!t) return; const k = kit(t, done), is = (pat: Pat, b11: number, b10: number) => k.bitIs(pat, 11) === b11 && k.bitIs(pat, 10) === b10;
    const half = ids(t).find((ci) => { const l = k.pairs(ci); return l.length > 0 && l.every(({ pat }) => !k.thumb(pat) && is(pat, 0, 1)); });
    const byte = ids(t).flatMap((ci) => k.pairs(ci)).find(({ pat }) => k.thumb(pat) && is(pat, 0, 0));
    if (half === undefined || !byte) return;
    k.place(half, k.withBits(byte.pat, [[10, 1]])); done.push('vst4.16:thumb');
  });
  // Sm_3 (an S register from Vm<2:0>:M), Thumb code: M was read from bit 5 of the first halfword (the Arm field M5).
  fix('Sm_3', () => {
    const t = g.sub('Sm_3'); if (!t) return; const k = kit(t, done), todo: [number, Pat][] = [];
    for (const ci of ids(t)) for (const { pat } of k.pairs(ci)) if (k.thumb(pat) && k.bitIs(pat, 21) >= 0) todo.push([ci, k.withBits(pat, [[21, -1], [5, k.bitIs(pat, 21)]])]);
    if (!todo.length) return;
    for (const ci of new Set(todo.map(([c]) => c))) k.move(ci, (p) => (k.thumb(p) && k.bitIs(p, 21) >= 0 ? [] : [p]));
    for (const [ci, p] of todo) k.place(ci, p);
    done.push('Sm_3:thumb');
  });
  // vmfSm (vfmal, vfmsl by a scalar of an S register): the element is Vm<3>, 16 bits; the grammar took element M of 32
  // bits, and in Thumb code printed bit 3 of the first halfword as the element.
  fix('vmfSm', () => {
    const t = g.sub('vmfSm'); if (!t) return; const k = kit(t, done);
    const get = (ci: number) => { const ops = t.ops(ci), o = ops.find((x) => k.isCall(x, 'VectorGetElement')); return o && t.value(o.ins[3]) === 4 ? { ops, o } : null; };
    for (let ci = 0, n = t.count(); ci < n; ci++) {
      const r = get(ci); if (!r) continue;
      if (!k.pairs(ci).some(({ pat }) => k.thumb(pat))) { r.o.ins[2] = t.operand(k.idx(ci, 'c0303'), 1); r.o.ins[3] = t.constant(2, 1); t.setOps(ci, r.ops); done.push('vmfSm:arm'); continue; }
      const sm = k.idx(ci, 'Sm_3');
      for (const v of [0, 1]) {
        const c = k.copyAt(ci, (p) => (k.thumb(p) ? [k.withBits(p, [[3, v]])] : [])), x = get(c);
        if (!x) throw new Error('VectorGetElement');
        t.setPieces(c, [sm, `[0x${v}]`]); x.o.ins[2] = t.constant(v, 1); x.o.ins[3] = t.constant(2, 1); t.setOps(c, x.ops);
      }
      k.move(ci, (p) => (k.thumb(p) ? [] : [p])); done.push('vmfSm:thumb');
    }
  });
  // srs: the grammar named each mode by the name of the mode 8 higher (19, svc, printed und); UAL: sp, then #mode.
  fix('srs', () => {
    for (const name of ['SRSMode', 'thSRSMode']) {
      const t = g.sub(name); if (!t) continue; let n = 0;
      for (const ci of ids(t)) { const p = t.pieces(ci); if (p.length === 1 && /^[a-z]{3}$/.test(String(p[0])) && t.operandNames(ci).length === 1) { t.setPieces(ci, ['#', 0]); n++; } }
      if (n) done.push(`srs:${name}`);
    }
    for (const ci of find(/^srs(?:ia|ib|da|db) <SRSMode>!?$/)) {
      const p = g.pieces(ci), wb = p[p.length - 1] === '!';
      g.setPieces(ci, [p[0], ' ', wb ? 'sp!' : 'sp', ',', idx(ci, 'SRSMode')]); done.push(`srs:${p[0]}${wb ? '!' : ''}`);
    }
  });
  // cps: modes the grammar does not list (hyp, 26, and the reserved values) did not decode, nor any mode below 16 (the
  // patterns of the instructions fixed bit 4 of the mode); Thumb code: cpsie.w, cpsid.w without a mode (M clear) did not
  // decode, the forms with a mode did not check M, and cps #mode did not check that imod is 00.
  fix('cps', () => {
    for (const name of ['SetMode', 'th2_SetMode']) {
      const t = g.sub(name); if (!t) continue; const k = kit(t, done), have = new Set<number>(); let model = -1;
      for (const ci of ids(t)) { const p = t.pieces(ci), m = p.length === 1 ? /^#(\d+)$/.exec(String(p[0])) : null; if (m) { have.add(Number(m[1])); if (model < 0) model = ci; } }
      if (model < 0 || have.size === 32) continue;
      for (let v = 0; v < 32; v++) if (!have.has(v)) {
        const c = k.copyAt(model, (p) => [revalue(p, v, 5)]);
        t.setPieces(c, [`#${v}`]);
        t.setOps(c, [v === 26 ? k.P('CALLOTHER', null, t.userop('setHypMode')) : k.P('CALLOTHER', null, t.userop('setProcessorMode'), t.constant(v, 1))]);
      }
      done.push(`cps:${name}`);
    }
    for (const ci of find(/^cps(?:ie|id)? (?:<IFLAGS>, )?<SetMode>$/)) move(ci, (p) => [withBits(p, [[4, -1]])]);
    move(one(/^cps <th2_SetMode>$/), (p) => [withBits(p, [[10, 0], [9, 0], [4, -1]])]);
    for (const ci of [one(/^cpsie <th2_iflags>, <th2_SetMode>$/), one(/^cpsid <th2_iflags>, <th2_SetMode>$/)]) {
      move(ci, (p) => [withBits(p, [[8, 1], [4, -1]])]);
      const c = copyAt(ci, (p) => [withBits(p, [[8, 0], [4, 0], [3, 0], [2, 0], [1, 0], [0, 0]])]), m = idx(c, 'th2_SetMode');
      g.setPieces(c, [`${g.pieces(c)[0]}.w`, ' ', idx(c, 'th2_iflags')]);
      g.setOps(c, g.ops(c).filter((o) => !(o.code === 'BUILD' && g.value(o.ins[0]) === m)));
    }
    done.push('cps');
  });
  // Thumb stm (16 bits) always writes the address back (Rn!), also with Rn in the list (stored first: the lowest); the
  // grammar used the table of ldm, which writes back only when Rn is not in the list. A copy per Rn in its list, after
  // the ThumbEE instructions that take some of these words in ThumbEE state (hb), which need a context bit more.
  fix('stm.thumb', () => {
    const ci = one(/^stmia<ItCond> <Rn_exclaim>,<stbrace>$/), k = idx(ci, 'Rn_exclaim'), w = idx(ci, 'Rn_exclaim_WB'), back = R('mult_addr');
    const fixed = (b: Bits) => b.m.reduce((n, m) => n + [...(m ?? 0).toString(2)].filter((x) => x === '1').length, 0), own = Math.max(...pairs(ci).map(({ pat }) => fixed(pat.ctx)));
    const ee: Over = (_id, q) => (fixed(q.ctx) > own ? 'after' : false);
    for (let n = 0; n < 8; n++) {
      const c = copyAt(ci, (p) => [withBits(p, [[26, (n >> 2) & 1], [25, (n >> 1) & 1], [24, n & 1], [16 + n, 1]])], ee), p = g.pieces(c), at = p.indexOf(k);
      g.setPieces(c, [...p.slice(0, at + 1), '!', ...p.slice(at + 1)]);
      g.setOps(c, g.ops(c).map((o) => (o.code === 'BUILD' && g.value(o.ins[0]) === w ? P('COPY', H(c, 'Rn_exclaim'), back) : o)));
    }
    done.push('stm:thumb');
  });
  // Thumb hint.w #imm: the hints the architecture leaves unallocated execute as nop; they did not decode.
  fix('hint.w', () => {
    if (find(/^hint/).length) return;
    const bits = (hi: number, n: number, v: number) => [...Array(n).keys()].map((i) => [hi - n + 1 + i, (v >> i) & 1] as [number, number]);
    const c = copyAt(one(/^subs?<ItCond> <pc>,<lr>,<Immed8>$/), (p) => [withBits(p, [...bits(31, 16, 0xf3af), ...bits(15, 8, 0x80)])]), it = idx(c, 'ItCond');
    g.setPieces(c, ['hint', it, '.w', ' ', idx(c, 'Immed8')]); g.setOps(c, builds(c).filter((o) => g.value(o.ins[0]) === it)); done.push('hint.w');
  });
  // setpan #imm (Armv8.1-A): did not decode, in Arm code (f110 0000, imm in bit 9) or Thumb code (b610, imm in bit 3).
  // Copies of clrex and nop, which have no operand to resolve; in Arm code before the conditional instructions, which
  // need cond other than 1111. In the Armv8 grammar alone: not before Armv8 (earlier grammars have clrex and nop too),
  // not in M-profile (v8-M has no PAN; b610 is UNDEFINED there).
  fix('setpan', () => {
    if (find(/^setpan/).length || !armv8() || find(MPROFILE).length) return;
    const forms: [RegExp, number, number, number][] = [[/^clrex$/, 0xf1100000, 9, 32], [/^nop<ItCond>$/, 0xb610, 3, 16]];
    const conditional: Over = (id) => /<COND>/.test(g.text(id));
    for (const [re, base, at, width] of forms) for (const v of [0, 1]) {
      const word = (base | (v << at)) >>> 0, bits = [...Array(width).keys()].map((i) => [width === 16 ? 16 + i : i, (word >>> i) & 1] as [number, number]);
      const c = copyAt(one(re), (p) => [withBits(p, bits)], conditional), it = g.operandNames(c).indexOf('ItCond');
      g.setPieces(c, ['setpan', ...(it >= 0 ? [it] : []), ' ', `#0x${v}`]);
      g.setOps(c, [...builds(c).filter((o) => g.value(o.ins[0]) === it), P('CALLOTHER', null, g.userop('setPAN'), K(v, 1))]);
    }
    done.push('setpan');
  });
  // Thumb mcrr2 printed mcrr; Thumb dbg #option: the grammar's field took bit 4 too, always set (dbg #5 read as #0x15;
  // the text: armText).
  fix('mcrr2', () => { for (const ci of find(/^mcrr<ItCond> /)) if (pairs(ci).some(({ pat }) => bitIs(pat, 28) === 1)) { rename(ci, 'mcrr', 'mcrr2'); done.push('mcrr2'); } });
  fix('dbg', () => {
    const ci = one(/^dbg<ItCond> #<thc0004>$/), ops = g.ops(ci), o = ops.find((x) => isCall(x, 'HintDebug')); if (!o) throw new Absent('HintDebug');
    ops.splice(ops.indexOf(o), 0, P('INT_AND', T(0, 1), o.ins[1], K(0xf, 1))); o.ins[1] = T(0, 1); g.setOps(ci, ops); done.push('dbg');
  });
  // mrc, mrc2 with Rt 15 (Arm code): bits 31-28 of the value go to N, Z, C, V (APSR_nzcv), as Ghidra's Thumb forms do;
  // the grammar wrote pc (a jump). Every coprocessor (10 and 11 are cut off by cp10 below); the instructions of Advanced
  // SIMD and floating point that share these words (vfmsl by scalar: mrc2 p8; vmov.f16 Rt, Sn: mrc p9) stay first.
  fix('mrc.apsr', () => {
    if (find(/^mrc2? <cpn>|^mrc<COND> <cpn>/).some((ci) => g.text(ci).includes('APSR_nzcv'))) return;
    const apsr = (v: unknown): Op[] => {
      const ops: Op[] = [P('INT_RIGHT', T(1, 4), v, K(28, 4))];
      ['OV', 'CY', 'ZR', 'NG'].forEach((f, i) => ops.push(P('INT_RIGHT', T(2 + 2 * i, 4), T(1, 4), K(i, 4)), P('INT_AND', T(3 + 2 * i, 4), T(2 + 2 * i, 4), K(1, 4)), P('INT_NOTEQUAL', R(f), T(3 + 2 * i, 4), K(0, 4))));
      return ops;
    };
    // before the forms that name system registers (Rt = 15 is APSR there too), after any other instruction they meet
    const over: Over = (id) => (/^mrc<COND> <mcrOperands>$/.test(g.text(id)) ? true : 'after'); let n = 0;
    // (mrc2 from Armv5)
    for (const re of [/^mrc<COND> <cpn>,<opc1>,<Rd>,<CRn>,<CRm>,<opc2>$/, /^mrc2 <cpn>,<opc1>,<Rd>,<CRn>,<CRm>,<opc2>$/]) {
      if (!find(re).length) continue; n++;
      const ci = one(re), rd = idx(ci, 'Rd'), c = copyAt(ci, (p) => [withBits(p, [[15, 1], [14, 1], [13, 1], [12, 1]])], over);
      g.setPieces(c, g.pieces(c).map((x) => (x === rd ? 'APSR_nzcv' : x)));
      const ops = g.ops(c), o = ops.find((x) => x.code === 'CALLOTHER' && g.isOperand(x.out, rd)); if (!o) throw new Error('mrc call');
      o.out = T(0, 4); g.setOps(c, [...ops, ...apsr(T(0, 4))]);
    }
    if (n) done.push('mrc:APSR_nzcv');
  });
  // vld4 (single 4-element structure to all lanes), size 3 (32-bit elements, 128-bit alignment): no table read the
  // elements (vld234Replicate stopped at size 2), and the list stepped by 8 bytes (esize0607) instead of 4.
  fix('vld4.all', () => {
    const r = g.sub('vld234Replicate'), l = g.sub('buildVld234DdList3'); if (!r || !l) return; const k = kit(r, done);
    const at = (pat: Pat, b7: number, b6: number) => k.bitIs(pat, 7) === b7 && k.bitIs(pat, 6) === b6;
    if (ids(r).some((ci) => k.pairs(ci).some(({ pat }) => at(pat, 1, 1)))) return;
    const w = ids(r).find((ci) => k.pairs(ci).length > 0 && k.pairs(ci).every(({ pat }) => at(pat, 1, 0))); if (w === undefined) throw new Error('32-bit replicate');
    k.copyAt(w, (p) => [k.withBits(p, [[6, 1]])]);
    for (const ci of ids(l)) { const e = l.operandNames(ci).indexOf('esize0607'); if (e >= 0 && !l.setOperand(ci, e, 'vld4size0607')) throw new Error('vld4size0607'); }
    done.push('vld4:all lanes');
  });
  // vld3, vld4, vst3, vst4 (multiple structures): the register list (regNum, from the first register less one step)
  // takes one step per register, then goes back to the first register for the table that transfers them (vld4Dd…): N
  // registers are N−1 steps from the first, and the grammar went back N, so that each register was the one before the
  // one named ({d0,d1,d2,d3} loaded d31,d0,d1,d2; {d16,d18,d20} stored d14,d16,d18).
  fix('vldN.list', () => {
    for (const [tb, N] of [['buildVld3DdList', 3], ['buildvst3DdList', 3], ['buildVld4DdList', 4], ['buildVst4DdList', 4]] as const) {
      const t = g.sub(tb); if (!t) continue;
      const step = /^plus_exp\((contextfield\(\d+,\d+\)),(contextfield\(\d+,\d+\))\)$/, back = /^sub_exp\((contextfield\(\d+,\d+\)),mult_exp\((\d+),(contextfield\(\d+,\d+\))\)\)$/;
      // the steps: regNum = regNum + regInc in the other constructors of the table
      const steps = new Set(ids(t).flatMap((ci) => t.contextOps(ci).map((o) => step.exec(o.exp)).filter((m): m is RegExpExecArray => !!m).map((m) => `${m[1]}+${m[2]}`)));
      for (const ci of ids(t)) {
        if (t.text(ci) !== '' || !/^v(?:ld|st)[34]Dd$/i.test(t.operandNames(ci).join(','))) continue;
        const ops = t.contextOps(ci), m = ops.length === 1 ? back.exec(ops[0].exp) : null;
        if (!m || Number(m[2]) !== N || steps.size !== 1 || !steps.has(`${m[1]}+${m[3]}`)) continue;
        t.setContextInts(ci, 0, [N - 1]); done.push(`${tb.replace(/^build/i, '').replace(/DdList$/, '').toLowerCase()}:register list`);
      }
    }
  });
  // vld1 to vld4, vst1 to vst4: the encodings Arm makes UNDEFINED (reserved sizes, alignments and lane fields; the
  // stores to all lanes) were read as the instruction (vst3.8 with align<1> set, vld1.32 of one lane with index_align
  // 01, vld4 to all lanes of 32-bit elements without :128…). They are cut from its patterns, as Arm's decoding lists
  // them, so that they are no instruction, as on the processor.
  fix('vldN.undefined', () => {
    const T4 = (t: number): [number, number][] => [[11, t >> 3 & 1], [10, t >> 2 & 1], [9, t >> 1 & 1], [8, t & 1]];
    const S = (s: number): [number, number][] => [[7, s >> 1], [6, s & 1]], LS = (s: number, n: number): [number, number][] => [[11, s >> 1], [10, s & 1], [9, n >> 1], [8, n & 1]];
    const M = (t: number, ...b: [number, number][]) => [[23, 0], ...T4(t), ...b] as [number, number][], A = (s: number, n: number, ...b: [number, number][]) => [[23, 1], ...LS(s, n), ...b] as [number, number][];
    const cubes: [number, number][][] = [
      // multiple structures: vld1 (types 0111, 1010, 0110), vld2 (1000, 1001, 0011), vld3 (0100, 0101), vld4 (0000, 0001)
      M(7, [5, 1]), M(10, [5, 1], [4, 1]), M(6, [5, 1]), M(8, ...S(3)), M(8, [5, 1], [4, 1]), M(9, ...S(3)), M(9, [5, 1], [4, 1]), M(3, ...S(3)),
      M(4, ...S(3)), M(4, [5, 1]), M(5, ...S(3)), M(5, [5, 1]), M(0, ...S(3)), M(1, ...S(3)),
      // one lane (index_align in bits 7–4)
      A(0, 0, [4, 1]), A(1, 0, [5, 1]), A(2, 0, [6, 1]), A(2, 0, [5, 0], [4, 1]), A(2, 0, [5, 1], [4, 0]), A(2, 1, [5, 1]),
      A(0, 2, [4, 1]), A(1, 2, [4, 1]), A(2, 2, [4, 1]), A(2, 2, [5, 1]), A(2, 3, [5, 1], [4, 1]),
      // all lanes (bits 11–10 = 11; bits 7–6 the size, bit 4 the alignment); no store to all lanes
      A(3, 0, ...S(3)), A(3, 0, ...S(0), [4, 1]), A(3, 1, ...S(3)), A(3, 2, ...S(3)), A(3, 2, [4, 1]), A(3, 3, ...S(3), [4, 0]), [[23, 1], [21, 0], [11, 1], [10, 1]],
    ];
    /** Pattern p without the encodings of cube c (Arm bit numbers): the parts where one bit of c differs. */
    const minus = (p: Pat, c: [number, number][]): Pat[] => {
      const bits = c.map(([k, v]) => [at(k, p), v] as const); if (bits.some(([b, v]) => { const f = bit(p.ins, b); return f >= 0 && f !== v; })) return [p];
      const out: Pat[] = []; let q = p;
      for (const [b, v] of bits) { if (bit(q.ins, b) < 0) out.push({ ctx: q.ctx, ins: setBit(q.ins, b, (1 - v) as 0 | 1) }); q = { ctx: q.ctx, ins: setBit(q.ins, b, v as 0 | 1) }; }
      return out;
    };
    for (const ci of find(/^v(?:ld|st)[1-4]\./)) {
      const e0 = g.edits(), t = g.text(ci), list = g.operandNames(ci).find((x) => /List|Element/.test(x)) ?? '?';
      restrict(ci, (p) => cubes.reduce((parts, c) => parts.flatMap((q) => minus(q, c)), [p]));
      if (g.edits() !== e0) done.push(`${t.split('.')[0]}:undefined:${list}${t.endsWith('!') ? '!' : t.endsWith('<VRm>') ? ',Rm' : ''}`);
    }
  });
  // vld2 to vld4, vst2 to vst4 (multiple structures): the registers of the list were written (read) element by element
  // through pointers that a loop moves on; the decompiler does not follow registers through a pointer that changes, so
  // that it lost what was loaded (vld2.32 {d0,d1},[r0] then vmov r0,s2 returned the caller's s2). The same transfers in
  // order without a loop, each pointer a constant (which the decompiler reads as the register). In a big-endian grammar,
  // element e of a register is its bits e×size upward as Arm numbers elements (its last bytes for element 0; the grammar
  // put element 0 in the first byte, the most significant).
  fix('vldN.unroll', () => {
    for (const tb of ['vld2Dd', 'vld3Dd', 'vld4Dd', 'vst2Dd', 'vst3Dd', 'vst4Dd']) {
      const t = g.sub(tb); if (!t) continue; const k = kit(t, done), N = Number(tb[3]), isLoad = tb.startsWith('vld');
      for (const ci of ids(t)) {
        const ops = t.ops(ci), names = t.operandNames(ci), d = names.indexOf('Dreg'), ri = names.indexOf('regInc');
        if (d < 0 || ri < 0 || !ops.some((o) => o.code === 'BRANCH')) continue;
        const loads = ops.filter((o) => o.code === 'LOAD'), stores = ops.filter((o) => o.code === 'STORE'), eb = loads.length ? t.size(loads[0].out) : null;
        if (loads.length !== N || stores.length !== N || !eb || 8 % eb) throw new Error(`${tb}: ${loads.length} loads of ${eb}`);
        // the varnodes of the template: &Dreg, regInc, the spaces, mult_addr; the count of the loop (8 / element size)
        const base = ops.find((o) => o.code === 'COPY' && t.isOperand(o.ins[0], d))?.ins[0], inc = ops.find((o) => o.code === 'INT_MULT' && t.isOperand(o.ins[0], ri))?.ins[0];
        const next = ops.find((o) => (o.code === 'INT_ADD' || o.code === 'INT_SUB') && t.isOperand(o.ins[0], d));
        if (!base || !inc || !next || (next.code === 'INT_SUB') !== t.big || !ops.some((o) => o.code === 'COPY' && t.value(o.ins[0]) === 8 / eb)) throw new Error(`${tb}: template`);
        const [ram, reg] = isLoad ? [loads[0].ins[0], stores[0].ins[0]] : [stores[0].ins[0], loads[0].ins[0]], addr = isLoad ? loads[0].ins[1] : stores[0].ins[1];
        const A = k.T(13, 4), P = k.T(12, 4), V = k.T(14, eb), out: Op[] = ops.filter((o) => o.code === 'BUILD');
        const lane = (e: number) => (t.big ? 8 - eb * (e + 1) : eb * e);
        for (let e = 0; e < 8 / eb; e++) for (let r = 0; r < N; r++) {
          if (r === 0) out.push(k.P('INT_ADD', A, base, k.K(lane(e), 4)));
          else out.push(k.P('INT_MULT', P, inc, k.K(8 * r, 4)), k.P(t.big ? 'INT_SUB' : 'INT_ADD', P, base, P), k.P('INT_ADD', A, P, k.K(lane(e), 4)));
          out.push(...(isLoad ? [k.P('LOAD', V, ram, addr), k.P('STORE', null, reg, A, V)] : [k.P('LOAD', V, reg, A), k.P('STORE', null, ram, addr, V)]), k.P('INT_ADD', addr, addr, k.K(eb, 4)));
        }
        t.setOps(ci, out); done.push(`${tb.slice(0, 4)}:unrolled.${8 * eb}`);
      }
    }
  });
  // vmov.i8 #imm in Thumb code: the table of the immediate put the byte in each of the eight bytes of a temporary, then
  // exported the byte alone (export *[const]:8 imm where Arm code exports the temporary), so that vmov.i8 d16,#0x80
  // gave d16 = 0x80, not 0x8080808080808080 (libjpeg-turbo's convsamp subtracted 128 from one byte in eight).
  fix('vmov.i8', () => {
    const t = g.sub('simdExpImm_8'); if (!t) return; const k = kit(t, done);
    for (const ci of ids(t)) {
      const ops = t.ops(ci), imm = t.operandNames(ci).indexOf('imm'); if (imm < 0 || ops.length !== 9 || !k.pairs(ci).length || !k.pairs(ci).every(({ pat }) => k.thumb(pat))) continue;
      if (!(ops[0].code === 'COPY' && t.value(ops[0].ins[0]) === 0 && t.size(ops[0].out) === 8 && ops.slice(1).every((o) => o.code === 'COPY' && t.isOperand(o.ins[0], imm) && t.size(o.out) === 1))) continue;
      if (t.exportOf(ci) !== `operand ${imm}`) continue;
      t.exportTemp(ci, 0, 8); done.push('vmov.i8:thumb');
    }
  });
  // s0 to s31 in the big-endian grammars with 32 D registers: the grammar kept the places of 16 D registers (s0 at 0x37c,
  // inside d0 when d0 is at 0x378) while d0 moved to 0x3f8, so that s0 and s1 were d16 (vldr d0 left s0 and s1 as they
  // were). As Arm defines them, s(2n) is the low half of d(n) and s(2n+1) its high half: in big-endian, the last and the
  // first 4 bytes of d(n).
  fix('s.registers', () => {
    let n = 0;
    for (let i = 0; i < 32; i++) {
      const s = g.registerPlace(`s${i}`), d = g.registerPlace(`d${i >> 1}`); if (!s || !d || s.size !== 4 || d.size !== 8) continue;
      const to = d.off + 4 * ((i & 1) ^ (g.big ? 1 : 0));
      if (s.off !== to) { g.moveRegister(`s${i}`, to); n++; }
    }
    if (n) done.push(`s0-s31:in d0-d15`);
  });
  // vld4, vst4 (one lane): the lane's place in the register is the lane times the size of the element (vld2 and vld3
  // scale it); the grammar added the lane alone, so that lane 1 of 32-bit elements was bytes 1 to 4 of the register.
  fix('vld4.lane', () => {
    for (const tb of ['vld4DdElement2', 'vst4DdElement2']) {
      const t = g.sub(tb); if (!t) continue; const k = kit(t, done);
      for (const ci of ids(t)) {
        const names = t.operandNames(ci), x = names.findIndex((n) => /^v(?:ld|st)4Index$/.test(n)), r = names.indexOf('Dreg'); if (x < 0 || r < 0) continue;
        const ops = t.ops(ci), load = ops.find((o) => o.code === 'LOAD'), size = load ? t.size(load.out) : null; if (!size || size < 2) continue;
        const i = ops.findIndex((o) => o.code === 'INT_ADD' && t.isOperand(o.ins[0], r) && t.isOperand(o.ins[1], x)); if (i < 0) continue;
        const lane = ops[i].ins[1], at = k.T(15, 4);
        ops[i] = { ...ops[i], ins: [ops[i].ins[0], at] }; ops.splice(i, 0, k.P('INT_MULT', at, lane, k.K(size, 4)));
        t.setOps(ci, ops); done.push(`${tb.slice(0, 4)}:lane.${8 * size}`);
      }
    }
  });
  // One lane (vld1 to vld4, vst1 to vst4, vdup by a scalar) in big-endian grammars: element e of a register is its bits
  // e×size upward, its last bytes for element 0 (byte 7 − e of 8-bit elements); the grammar took byte e from the start of
  // the register (the most significant), so that vld1.8 {d0[0]} wrote bits 63–56 and vmov.u8 r0,d0[0] (bits 7–0) did
  // not see it.
  fix('lane.be', () => {
    if (!g.big) return;
    for (const tb of ['vld1DdElement2', 'vld2DdElement2', 'vld3DdElement2', 'vld4DdElement2', 'vst1DdElement2', 'vst2DdElement2', 'vst3DdElement2', 'vst4DdElement2', 'vdupDm']) {
      const t = g.sub(tb); if (!t) continue; const k = kit(t, done);
      for (const ci of ids(t)) {
        const ops = t.ops(ci), r = t.operandNames(ci).findIndex((x) => /^(?:Dreg|Dd|Dm)$/.test(x)); if (r < 0) continue;
        const i = ops.findIndex((o) => o.code === 'INT_ADD' && t.isOperand(o.ins[0], r)); if (i < 0) continue;
        const ptr = ops[i].out, use = ops.find((o) => (o.code === 'LOAD' || o.code === 'STORE') && t.same(o.ins[1], ptr));
        const size = use ? t.size(use.code === 'LOAD' ? use.out : use.ins[2]) : null; if (!size || size >= 8) continue;
        const from = ops.find((o) => o.code === 'INT_SUB' && t.same(o.out, ops[i].ins[1])); if (from && t.value(from.ins[0]) === 8 - size) continue;
        const x = k.T(11, 4);
        ops.splice(i, 1, k.P('INT_SUB', x, k.K(8 - size, 4), ops[i].ins[1]), { ...ops[i], ins: [ops[i].ins[0], x] });
        t.setOps(ci, ops); done.push(`${tb.replace(/Element2$|Dm$/, '').replace(/Dd$/, '')}:lane.be.${8 * size}`);
      }
    }
  });
  // vld1, vst1 (multiple elements) in big-endian grammars: a register was loaded (stored) as one 64-bit value, which is
  // Arm's result for 64-bit elements only: each element is a value of its own size, element e in bits e×size upward
  // (vld1.8 {d0} reverses the bytes of vldr d0). The tables do not see the element size (bits 7–6 of the instruction):
  // each of their constructors gets one copy per size below 64 bits, before it.
  fix('vld1.be', () => {
    if (!g.big) return;
    for (const tb of ['buildVld1DdList', 'buildVst1DdList']) {
      const t = g.sub(tb); if (!t) continue; const k = kit(t, done), isLoad = tb === 'buildVld1DdList';
      for (const ci of ids(t).slice()) {
        const ops = t.ops(ci), r = t.operandNames(ci).indexOf('Dreg'); if (r < 0) continue;
        const j = ops.findIndex((o) => (isLoad ? o.code === 'LOAD' && t.isOperand(o.out, r) : o.code === 'STORE' && t.isOperand(o.ins[2], r)));
        if (j < 0 || k.pairs(ci).some(({ pat }) => k.bitIs(pat, 7) >= 0)) continue;
        const space = ops[j].ins[0], addr = ops[j].ins[1], reg = isLoad ? ops[j].out : ops[j].ins[2];
        for (const size of [0, 1, 2]) {
          const eb = 1 << size, M = k.T(9, 4), L = k.T(10, eb), Z = k.T(11, 8), acc = k.T(12, 8), body: Op[] = [];
          for (let e = 0; e < 8 / eb; e++) {
            const at = e ? M : addr; if (e) body.push(k.P('INT_ADD', M, addr, k.K(e * eb, 4)));
            if (isLoad) {
              body.push(k.P('LOAD', L, space, at), k.P('INT_ZEXT', e ? Z : acc, L));
              if (e) body.push(k.P('INT_LEFT', Z, Z, k.K(8 * eb * e, 4)), k.P('INT_OR', acc, acc, Z));
            } else body.push(...(e ? [k.P('INT_RIGHT', Z, reg, k.K(8 * eb * e, 4)), k.P('SUBPIECE', L, Z, k.K(0, 4))] : [k.P('SUBPIECE', L, reg, k.K(0, 4))]), k.P('STORE', null, space, at, L));
          }
          if (isLoad) body.push(k.P('COPY', reg, acc));
          const pats = (p: Pat) => (g.tmode >= 0 ? [0, 1] : [0]).map((tm) => k.withBits(g.tmode >= 0 ? { ctx: setBit(p.ctx, g.tmode, tm as 0 | 1), ins: p.ins } : p, [[7, size >> 1], [6, size & 1]]));
          const c = k.copyAt(ci, pats); t.setOps(c, [...ops.slice(0, j), ...body, ...ops.slice(j + 1)]); k.prefer(c, ci);
          done.push(`${isLoad ? 'vld1' : 'vst1'}:be.${8 * eb}${t.text(ci).includes(',') ? '' : ':last'}`);
        }
      }
    }
  });
  // pli (Arm code): its encodings have P clear, so addrmode2 read them as post-indexed: the address was Rn alone and Rn
  // was written back (pli [r3,r1,lsl #2] added r1<<2 to r3). The offset forms, for P clear in the unconditional space
  // (where only pli has addrmode2), in the grammars with the pli of Arm code (Armv7 and later).
  fix('pli', () => {
    const t = g.sub('addrmode2'); if (!t || !find(/^pli <addrmode2>$/).length) return; const k = kit(t, done);
    if (ids(t).some((ci) => k.pairs(ci).some(({ pat }) => k.bitIs(pat, 31) === 1))) return;
    const off = ids(t).filter((ci) => { const l = k.pairs(ci); return l.length > 0 && l.every(({ pat }) => k.bitIs(pat, 24) === 1 && k.bitIs(pat, 21) === 0); });
    if (off.length !== 6) throw new Error(`${off.length} offset forms`);
    for (const ci of off) k.copyAt(ci, (p) => [k.withBits(p, [[24, 0], [31, 1], [30, 1], [29, 1], [28, 1]])]);
    done.push('pli');
  });
  // Text: subs pc,lr (an exception return), swp [Rn], vusdot .s8, vcgt #0 .s, vshll by the size .i, fstmx: the base
  // first, Thumb ldaexb [Rn].
  fix('text', () => {
    const e0 = g.edits();
    const bracket = (ci: number, name: string) => { const p = g.pieces(ci), k = idx(ci, name), at = p.indexOf(k); if (at < 1 || p[at - 1] !== ',') throw new Error(g.text(ci)); g.setPieces(ci, [...p.slice(0, at - 1), ',[', k, ']', ...p.slice(at + 1)]); };
    for (const ci of find(/^sub<ItCond> <pc>,<lr>,<Immed8>$/)) rename(ci, 'sub', 'subs');
    for (const ci of find(/^swpb?<COND> <Rd>,<Rm>,<Rn>$/)) bracket(ci, 'Rn');
    for (const ci of find(/^ldaexb <thv_Rt>,<thv_Rn>$/)) bracket(ci, 'thv_Rn');
    for (const ci of find(/^vusdot\.u8 /)) rename(ci, 'vusdot.u8', 'vusdot.s8');
    for (const ci of find(/^vcgt\.i<esize1819> <([DQ])d>,<\1m>,<zero>$/)) rename(ci, 'vcgt.i', 'vcgt.s');
    for (const ci of find(/^vshll\.<udt><esize1819> <Qd>, <Dm>, #<esize1819x3>$/)) g.setPieces(ci, ['vshll.i', ...g.pieces(ci).slice(2)]);
    for (const ci of find(/^fstm(?:ia|db)x<(?:COND|ItCond)> <fstmSet>, <fstmWback>$/)) { const a = idx(ci, 'fstmSet'), b = idx(ci, 'fstmWback'); g.setPieces(ci, g.pieces(ci).map((x) => (x === a ? b : x === b ? a : x))); }
    // vmov Rt, Dn[x] of a 32-bit element: no sign (.32, as the other direction prints it)
    for (const ci of find(/^vmov<COND>\.s32 <VRd>,<dNvmovIndex>$/)) rename(ci, '.s32', '.32');
    // Thumb tbh: the index is shifted by one ([Rn,Rm,lsl #1]); pld, pldw, pli with an offset: the address in brackets;
    // pop.w, push.w of one register: a list
    for (const ci of find(/^tbh<ItCond> \[<Rn0003>,<Rm0003>\]$/)) { const p = g.pieces(ci), at = p.indexOf(idx(ci, 'Rm0003')); g.setPieces(ci, [...p.slice(0, at + 1), ',lsl #0x1', ...p.slice(at + 1)]); }
    for (const ci of find(/^pl(?:d|dw|i)<ItCond> <Rn0003>,#-?<(?:offset12|immed8)>$/)) {
      const p = g.pieces(ci), at = p.indexOf(idx(ci, 'Rn0003')); if (p[at - 1] !== ' ') throw new Error(g.text(ci));
      g.setPieces(ci, [...p.slice(0, at), '[', ...p.slice(at), ']']);
    }
    for (const ci of find(/^(?:pop|push)<ItCond>\.w <Rt1215>$/)) { const p = g.pieces(ci), at = p.indexOf(idx(ci, 'Rt1215')); g.setPieces(ci, [...p.slice(0, at), '{', p[at], '}', ...p.slice(at + 1)]); }
    if (g.edits() !== e0) done.push('text');
  });
  // Text of operand tables: the condition of an instruction in an IT block as UAL and Arm code write it (addeq, vcvttge.f64.f16;
  // it printed add.eq), the rotation of the Thumb extends (ror #n, as Arm code prints it; it printed #n alone), the
  // list of one vld1 or vst1 lane ({d0[1]}, as the lists of vld2 to vld4 and of all lanes), the # of the immediate of
  // the floating-point vmov.
  const edit = (name: string, pairs_: [(string | number)[], (string | number)[]][]) => fix(`text:${name}`, () => {
    const t = g.sub(name); if (!t) throw new Absent(name); let n = 0;
    for (const [from, to] of pairs_) for (const ci of ids(t)) if (JSON.stringify(t.pieces(ci)) === JSON.stringify(from)) { t.setPieces(ci, to); n++; }
    if (!n) throw new Absent(name);
    done.push(`text:${name}`);
  });
  edit('ItCond', [[['.', 1], [1]], [['.', 0], [0]]]);
  edit('ByteRotate', [[['#', 1], ['ror #', 1]]]);
  for (const name of ['vfpExpImm_4', 'vfpExpImm_8']) edit(name, [[[4], ['#', 4]]]);
  for (const name of ['vld1DdElement2', 'vst1DdElement2']) edit(name, [[[0, '[', 1, ']'], ['{', 0, '[', 1, ']', '}']]]);
  // Coprocessors 10 and 11 are the floating-point and Advanced SIMD instructions (coproc 101x): a word of theirs that is
  // none of these is UNDEFINED. The generic coprocessor instructions read such words (mcr p10,0x1,…; mrc p11,… for the
  // UNDEFINED vmov.u32): their patterns are cut to leave coprocessors 10 and 11 out, in grammars with floating point.
  fix('cp10', () => {
    if (!find(/^vmrs/).length) return;
    // p without the words where bits 11, 10, 9 are 1, 0, 1: the parts that differ from it at the first bit that can
    const without = (p: Pat): Pat[] => {
      const out: Pat[] = []; let q = p;
      for (const [k, v] of [[11, 1], [10, 0], [9, 1]] as [number, number][]) {
        const b = bitIs(q, k);
        if (b === (v ^ 1)) return [...out, q];
        if (b < 0) out.push(withBits(q, [[k, v ^ 1]]));
        q = withBits(q, [[k, v]]);
      }
      return out;
    };
    let n = 0;
    for (const ci of find(/^(?:ldc|stc|cdp|mcr|mrc|mcrr|mrrc)2?l?(?:<|\s|$)/)) {
      if (pairs(ci).some(({ pat }) => { const l = without(pat); return !(l.length === 1 && samePat(l[0], pat)); })) { restrict(ci, without); n++; }
    }
    if (n) done.push(`cp10:${n}`);
  });
  // bti (v8.1-M, hint #15) is f3af 800f; the grammar matched f3af f00f, a bl, which then read as bti (ARMv8.sinc of 12.2:
  // thv_c0015=0xf00f; pacbti, pac and aut have their hint numbers, 800d, 801d, 802d).
  fix('bti', () => {
    for (const ci of find(/^bti$/)) {
      if (!pairs(ci).every(({ pat }) => bitIs(pat, 14) === 1 && bitIs(pat, 13) === 1 && bitIs(pat, 12) === 1)) continue;
      move(ci, (p) => [withBits(p, [[15, 1], [14, 0], [13, 0], [12, 0]])]); done.push('bti');
    }
  });
  // vmov Dd[x], Rt (a general register to a lane, Advanced SIMD and VFPv3): the mask had half the bits of the element
  // (0xf, 0xff, 0xffff) and the value stayed at lane 0, so that the lane kept half of its bits and took nothing of Rt
  // (at lane 0, half of it). The mask now covers the element and the value moves to the lane.
  fix('vmov.lane', () => {
    for (const [bits, full] of [[8, 0xff], [16, 0xffff], [32, 0xffffffff]] as const) for (const ci of find(new RegExp(`^vmov<(?:COND|ItCond)>\\.${bits} <dNvmovIndex>,<VRd>$`))) {
      const ops = g.ops(ci), mask = ops.find((o) => o.code === 'INT_LEFT' && g.value(o.ins[0]) === full >>> (bits / 2));
      const z = ops.find((o) => o.code === 'INT_ZEXT'), and = z && ops.find((o) => o.code === 'INT_AND' && g.same(o.ins[0], z.out));
      if (!mask || !z || !and) continue;
      mask.ins[0] = K(full, 8); ops.splice(ops.indexOf(and), 0, P('INT_LEFT', T(0, 8), z.out, mask.ins[1])); and.ins[0] = T(0, 8);
      g.setOps(ci, ops); done.push(`vmov.lane:${bits}`);
    }
  });
  // MVE (v8.1-M) vmov between a lane and a general register: the mask had half the bits of the element (0xf, 0xff,
  // 0xffff), so that an insert kept half of the old lane under the new value and an extract lost half of the lane; the
  // extracts printed the lane first (vmov.s16 q0[1], r0 for r0 = q0[1]; UAL: vmov.s16 r0, q0[1]).
  fix('vmov.mve', () => {
    for (const ci of find(/^vmov<ItCond>\.(?:32|[su]?16|[su]?8) <cor_Q(?:dm|n)>\[<vmov(?:32|16|8)Idx>\], <thv_Rt>$/)) {
      const bits = Number(/^vmov<ItCond>\.[su]?(\d+) /.exec(g.text(ci))![1]), ops = g.ops(ci);
      const m = ops.find((o) => o.code === 'INT_ZEXT' && g.value(o.ins[0]) === 2 ** (bits / 2) - 1 && g.size(o.ins[0]) === bits / 8); if (!m) continue;
      m.ins[0] = K(2 ** bits - 1, bits / 8); g.setOps(ci, ops);
      if (g.operandNames(ci).includes('cor_Qn')) {
        const p = g.pieces(ci), s = p.indexOf(' '), q = idx(ci, 'cor_Qn'), x = idx(ci, 'vmov32Idx', 'vmov16Idx', 'vmov8Idx'), r = idx(ci, 'thv_Rt');
        g.setPieces(ci, [...p.slice(0, s + 1), r, ',', ' ', q, '[', x, ']']);
      }
      done.push(`vmov.mve:${g.pieces(ci)[2]}:${g.operandNames(ci).includes('cor_Qn') ? 'from' : 'to'}`);
    }
  });
  // vtrn, vzip, vuzp write both registers, each from both: the grammar wrote the first from the second alone. Two calls
  // (the last argument 0 for the first register, 1 for the second), the first result kept until the second is computed.
  fix('pair', () => {
    for (const ci of find(/^v(?:trn\.|zip|uzp)<esize1819> <([DQ])d>,<\1m>$/)) {
      const ops = g.ops(ci), call = firstCall(ops); if (!call || ops.filter((o) => o.code === 'CALLOTHER').length !== 1 || call.ins.length !== 3) continue;
      const q = form(ci), d = H(ci, `${q}d`), m = H(ci, `${q}m`), e = H(ci, 'esize1819'), t = T(0, q === 'Q' ? 16 : 8);
      g.setOps(ci, [...builds(ci), P('CALLOTHER', t, call.ins[0], d, m, e, K(0, 1)), P('CALLOTHER', m, call.ins[0], d, m, e, K(1, 1)), P('COPY', d, t)]);
      done.push(`pair:${String(g.pieces(ci)[0]).replace('.', '')}:${q}`);
    }
  });
  // vqdmulh by a scalar: the call of vqdmull (VectorDoubleMultiplyLong, a widening product); the vector form's call, the
  // high half of the doubled product.
  fix('vqdmulh.scalar', () => {
    for (const ci of find(/^vqdmulh\.S<esize2021> <([DQ])d>, <\1n>, <vmlDmA>$/)) {
      if (!g.ops(ci).some((o) => isCall(o, 'VectorDoubleMultiplyLong'))) continue;
      renameCall(ci, 'VectorDoubleMultiplyLong', 'VectorDoubleMultiplyHighHalf'); done.push(`vqdmulh.scalar:${form(ci)}`);
    }
  });
  // vmov Rt, Dn[x] with U set for a 32-bit element (U:opc1:opc2 10x00) is UNDEFINED; the grammar read it as vmov.u32.
  fix('vmov.u32', () => {
    for (const ci of find(/^vmov<COND>\.u32 <VRd>,<dNvmovIndex>$/)) { move(ci, () => []); done.push('vmov.u32:undefined'); }
  });
  // Thumb uxtb, uxth, uxtb16, uxtab, uxtah, uxtab16 with a rotation: bit 6 is 0, as the sxt forms check (the rotation
  // read bits 6 to 4, a rotation of 32 to 56 with it set).
  fix('uxt.rotation', () => {
    for (const ci of find(/^uxta?(?:b|h|b16)<ItCond>(?:\.w)? .*<ByteRotate>$/)) {
      restrict(ci, (p) => (bitIs(p, 6) < 0 ? [withBits(p, [[6, 0]])] : [p])); done.push(`uxt.rotation:${g.pieces(ci)[0]}`);
    }
  });
  // Letters in lower case, as UAL and the disassemblers print them: vfmal.f16, vqdmulh.s16, vmul.f16 by a scalar,
  // vshl.i32, smladx, setend be, uxtw #2 (the grammar printed vfmal.F16, vqdmulh.S16, vmul.F16, vshl.I32, smladX,
  // setend BE, UXTW #2). The status register keeps its name (APSR_nzcv). Last, as the corrections above look for the
  // texts of the grammar.
  fix('text:case', () => {
    const upper = /^(?!.*APSR).*[A-Z]/s; let n = 0;
    for (const name of g.tablesWith(upper)) {
      const t = g.sub(name); if (!t) continue;
      for (const ci of ids(t)) {
        const p = t.pieces(ci); if (!p.some((x) => typeof x === 'string' && upper.test(x))) continue;
        t.setPieces(ci, p.map((x) => (typeof x === 'string' && upper.test(x) ? x.toLowerCase() : x))); n++;
      }
    }
    if (n) done.push(`text:case:${n}`);
  });
  return done;
}

// ---------------------------------------------------------------------------------------------- the decoder's objects
const plain = (x: unknown): string => JSON.stringify(x, (_, v) => (typeof v === 'bigint' ? `${v}n` : v));

/**
 * The decoder's grammar. s: the Sleigh object (userops, registers, ctxVars, bigEndian, pattern()); OP: p-code operation
 * numbers by name.
 */
export function decoderGrammar(syms: any[], s: any, OP: Record<string, number>, E: Record<string, number> = {}): Grammar | null {
  const root = syms.find((x) => x?.name === 'instruction' && x.ctors && x.tree); if (!root || typeof s?.pattern !== 'function') return null;
  const names = Object.fromEntries(Object.entries(OP).map(([k, v]) => [v, k])) as Record<number, string>;
  // the expressions of context operations (classes of sleigh.ts), written as the text of the grammar writes them
  const EXP = Object.fromEntries(Object.entries(E).filter(([k]) => /_EXP$/.test(k)).map(([k, v]) => [v, k.toLowerCase()])) as Record<number, string>;
  const expText = (e: any): string => {
    if (!e || typeof e !== 'object') return '?';
    if ('l' in e && 'r' in e) return `${EXP[e.k] ?? e.k}(${expText(e.l)},${expText(e.r)})`;
    if ('u' in e) return `${EXP[e.k] ?? e.k}(${expText(e.u)})`;
    if ('be2' in e) return `tokenfield(${e.bs},${e.be2})`;
    if ('ys' in e && 'bs' in e) return `contextfield(${e.bs},${e.be})`;
    if ('index' in e && 'table' in e) return `operand_exp(${e.index})`;
    if ('v' in e) return String(e.v);
    return Object.keys(e).length ? '?' : 'address';
  };
  const ints = (e: any, f: (x: any) => any): any => {
    const copy = (x: any, extra: object) => Object.assign(Object.create(Object.getPrototypeOf(x)), x, extra);
    if (!e || typeof e !== 'object') return e;
    if ('l' in e && 'r' in e) return copy(e, { l: ints(e.l, f), r: ints(e.r, f) });
    if ('u' in e) return copy(e, { u: ints(e.u, f) });
    return 'v' in e && Object.keys(e).length === 1 ? copy(e, { v: f(e.v) }) : e;
  };
  const tables = new Map<string, any>();
  const table = (n: string): any => { let t = tables.get(n); if (!t) { t = syms.find((x) => x?.name === n && (x.ctors || x.kind === 'varlist')); if (t) tables.set(n, t); } return t; };
  const pattern = (p: Pat) => s.pattern(rawOf(p.ctx), rawOf(p.ins));
  const text = (c: any): string => c.pieces.map((p: any) => (typeof p === 'string' ? p : `<${c.operands[p]?.name}>`)).join('');
  const constOf = (): any => { for (const c of root.ctors) for (const o of c.tpl?.ops ?? []) if (o.op === OP.CALLOTHER) return o.in[0]; return null; };
  const num = (like: unknown, v: number | bigint) => (typeof like === 'bigint' ? BigInt(v) : typeof v === 'bigint' && v <= Number.MAX_SAFE_INTEGER ? Number(v) : v);
  const withV = (vn: any, v: number | bigint, size: number) => ({ sp: { ...vn.sp }, of: { ...vn.of, v: num(vn.of.v, v) }, sz: { ...vn.sz, v: num(vn.sz.v, size) } });
  /** Kinds of template constants (T of sleigh.ts): a fixed value, a space, an operand. */
  const REAL = 1, SPACEID = 3, HANDLE = 4, RELATIVE = 31;
  const inSpace = (space: number, off: number, size: number) => { const c = constOf(); return { sp: { ...c.sp, t: SPACEID, space }, of: { ...c.of, t: REAL, v: num(c.of.v, off) }, sz: { ...c.sz, t: REAL, v: num(c.sz.v, size) } }; };
  /** Temporaries of the corrections: above those of the grammar, which then starts its own further up. */
  const tempBase = Math.ceil((Number(s.uniqBase) + 1) / 0x100000) * 0x100000;
  const copyOperand = (o: any, triple: any) => Object.assign(Object.create(Object.getPrototypeOf(o)), o, { triple });
  /** Whether an expression reads another operand (whose value would be another constructor's). */
  const refersElsewhere = (e: any): boolean => !!e && typeof e === 'object' && (('index' in e && 'ct' in e) || Object.values(e).some((x) => (Array.isArray(x) ? x.some(refersElsewhere) : refersElsewhere(x))));
  const made = new Map<any, Grammar>(); let edits = 0;
  /** The view of one table: the instruction table, or a subtable. */
  const view = (tab: any): Grammar => {
    const seen = made.get(tab); if (seen) return seen;
    const ids = new Map<any, number>(tab.ctors.map((c: any, i: number) => [c, i]));
    const node = (d: any): Node => {
      if (d.size) return { ctxd: d.ctxd, start: d.start, size: d.size, kids: d.kids.map(node), leaf: null };
      const pats: { id: number; pat: Pat }[] = d.list.map((e: any) => ({ id: e.p.raw ? (ids.get(e.ct) ?? -1) : -1, pat: { ctx: bitsOf(e.p.raw?.ctx), ins: bitsOf(e.p.raw?.ins) } }));
      const leaf: Leaf = {
        pats,
        insert(at, id, pat) { pats.splice(at, 0, { id, pat }); d.list.splice(at, 0, { p: pattern(pat), ct: tab.ctors[id] }); edits++; },
        set(k, id, pat) { pats[k] = { id, pat }; d.list[k] = { p: pattern(pat), ct: tab.ctors[id] }; edits++; },
        remove(k) { pats.splice(k, 1); d.list.splice(k, 1); edits++; },
      };
      return { ctxd: d.ctxd, start: d.start, size: 0, kids: [], leaf };
    };
    const v = grammarOf(tab, ids, node(tab.tree)); made.set(tab, v); return v;
  };
  const grammarOf = (tab: any, ids: Map<any, number>, tree: Node): Grammar => ({
    big: !!s.bigEndian, tmode: s.ctxVars.get('TMode')?.startbit ?? -1, root: tree,
    count: () => tab.ctors.length,
    text: (ci) => text(tab.ctors[ci]),
    operandNames: (ci) => tab.ctors[ci].operands.map((o: any) => o.name),
    hasTable: (n) => !!table(n),
    setOperand(ci, k, n) { const t = table(n), c = tab.ctors[ci]; if (!t || !c.operands[k]) return false; c.operands = [...c.operands]; c.operands[k] = copyOperand(c.operands[k], t); edits++; return true; },
    operandLike(ci, k, from, k2) {
      const c = tab.ctors[ci], old = c?.operands[k], src = tab.ctors[from]?.operands[k2]; if (!old || !src || refersElsewhere(src.defexp)) return false;
      c.operands = [...c.operands]; c.operands[k] = Object.assign(Object.create(Object.getPrototypeOf(src)), src, { index: old.index, ...(src.base < 0 ? {} : { reloff: old.reloff, base: old.base }) }); edits++; return true;
    },
    field(ci, k, name, parts, f) { const c = tab.ctors[ci]; if (!c || k > c.operands.length || f?.at) throw new Error(`field ${name}`); c.operands = [...c.operands]; c.operands[k] = s.field(name, k, parts, f); edits++; },
    listAt(n, like, lo, bits, len) {
      const t = table(like); if (table(n)) return; if (t?.kind !== 'varlist') throw new Error(`list ${like}`);
      syms.push(Object.assign(Object.create(Object.getPrototypeOf(t)), t, { name: n, patval: s.field(n, 0, [[lo, bits]], { len }).defexp })); edits++;
    },
    copyTable(n, from) {
      if (table(n)) return; const t = table(from); if (!t?.ctors) throw new Error(`table ${from}`);
      const like = (x: any, extra: object) => Object.assign(Object.create(Object.getPrototypeOf(x)), x, extra);
      const to = new Map<any, any>(t.ctors.map((c: any) => [c, like(c, { pieces: [...c.pieces], operands: [...c.operands], tpl: c.tpl ? { ...c.tpl, ops: c.tpl.ops.map((o: any) => ({ ...o, in: [...o.in] })) } : c.tpl })]));
      const tree = (d: any): any => like(d, d.size ? { kids: d.kids.map(tree) } : { list: d.list.map((e: any) => ({ ...e, ct: to.get(e.ct) ?? e.ct })) });
      const y = like(t, { name: n, ctors: [...to.values()], tree: tree(t.tree) }); syms.push(y); tables.set(n, y); edits++;
    },
    addContext(n, k) { if (s.ctxVars.has(n)) return; s.ctxVars.set(n, { word: k >> 5, shift: 31 - (k & 31), mask: 1, flow: false, startbit: k, endbit: k }); edits++; },
    addRegister(n, off, size) {
      if (s.registers.has(n)) return; const like = syms.find((x) => x?.kind === 'varnode' && x.space === s.registerSpace); if (!like) throw new Error('no register');
      for (const r of s.registers.values()) if (r.space === s.registerSpace && r.off === off && r.size === size) throw new Error(`${n} is ${r.name}`); // the decompiler engine refuses two names for one place
      syms.push(Object.assign(Object.create(Object.getPrototypeOf(like)), like, { name: n, off: typeof like.off === 'bigint' ? BigInt(off) : off, size })); s.registers.set(n, { ...s.registers.get(like.name), name: n, space: s.registerSpace, off, size }); edits++;
    },
    registerList(n, of, lo, bits, len) {
      if (table(n)) return; const like = syms.find((x) => x?.kind === 'varlist'); if (!like) throw new Error('no list');
      const at = new Map(syms.filter((x) => x?.kind === 'varnode').map((x) => [x.name, x]));
      syms.push(Object.assign(Object.create(Object.getPrototypeOf(like)), like, { name: n, patval: s.field(n, 0, [[lo, bits]], { len }).defexp, table: of.map((r) => { const v = r === null ? undefined : at.get(r); if (r !== null && !v) throw new Error(`register ${r}`); return v; }) })); edits++;
    },
    nameList(n, of, lo, bits, len) {
      if (table(n)) return; const like = syms.find((x) => x?.kind === 'varlist'); if (!like) throw new Error('no list');
      const y = Object.assign(Object.create(Object.getPrototypeOf(like)), like, { name: n, kind: 'name', patval: s.field(n, 0, [[lo, bits]], { len }).defexp, table: of.map((x) => x ?? undefined) }); syms.push(y); tables.set(n, y); edits++;
    },
    label(i) { const c = constOf(); return { sp: { ...c.sp }, of: { ...c.of, t: RELATIVE, v: num(c.of.v, i) }, sz: { ...c.sz, v: num(c.sz.v, 4) } }; },
    next() { const c = constOf(), z = { ...c.of, v: num(c.of.v, 0), s: 0, space: 0 }; return { sp: { ...z, t: 83 }, of: { ...z, t: 81 }, sz: { ...z, t: 84 } }; },
    codeAt(k, size) { const c = constOf(); return { sp: { ...c.sp, t: SPACEID, space: s.codeSpace.index }, of: { ...c.of, t: HANDLE, v: num(c.of.v, k), s: 1, space: 0 }, sz: { ...c.sz, t: REAL, v: num(c.sz.v, size) } }; },
    ops: (ci) => (tab.ctors[ci].tpl?.ops ?? []).map((o: any) => ({ code: names[o.op] ?? String(o.op), out: o.out, ins: [...o.in] })),
    setOps(ci, ops) {
      const c = tab.ctors[ci], n = ops.map((o) => ({ op: OP[o.code] ?? Number(o.code), out: o.out, in: o.ins }));
      if (plain(c.tpl?.ops ?? []) !== plain(n)) { c.tpl = { ...c.tpl, ops: n, labels: Math.max(c.tpl?.labels ?? 0, ops.filter((o) => o.code === 'LABEL').length) }; edits++; }
    },
    same: (a, b) => a === b || plain(a) === plain(b),
    constant: (v, size) => withV(constOf(), v, size),
    userop(n) { let i = s.userops.indexOf(n); if (i < 0) { i = s.userops.length; s.userops.push(n); } return withV(constOf(), i, 4); },
    clone(ci, as, with_ = {}) {
      const c = tab.ctors[ci], n = Object.assign(Object.create(Object.getPrototypeOf(c)), c);
      n.pieces = [...c.pieces]; if (as) n.pieces[0] = as; n.operands = [...c.operands];
      n.tpl = c.tpl ? { ...c.tpl, ops: c.tpl.ops.map((o: any) => ({ ...o, in: [...o.in] })) } : null;
      for (const [k, t] of Object.entries(with_)) { const sym = table(t); if (sym) n.operands[Number(k)] = copyOperand(c.operands[Number(k)], sym); }
      tab.ctors.push(n); ids.set(n, tab.ctors.length - 1); edits++; return tab.ctors.length - 1;
    },
    exportRegister(sub, n, reg) {
      const t = syms.find((x) => x?.name === sub && x.ctors), r = s.registers.get(reg); if (!t || !r) return false;
      let changed = false;
      for (const c of t.ctors) {
        const p = c.tpl?.result?.ptroffset; if (text(c) !== `<${n}>` || !p || Number(p.v) === r.off) continue;
        c.tpl.result = { ...c.tpl.result, ptroffset: { ...p, v: num(p.v, r.off) } }; changed = true;
      }
      if (changed) edits++;
      return changed;
    },
    isOperand: (v: any, k) => v?.of?.t === HANDLE && v.of.s === 1 && Number(v.of.v) === k,
    // a piece: the offset of the handle plus, in its low 16 bits, the byte offset in the space's order and, in its high
    // 16 bits, the byte position from the least significant
    pieceOf: (v: any) => (v?.of?.t === HANDLE && v.of.s === 3 && v.sz?.t === REAL ? { k: Number(v.of.v), at: Number(v.of.plus) >>> 16, size: Number(v.sz.v) } : null),
    operandPiece(k, at, size, total) {
      const c = constOf(), h = (x: any, sel: number) => ({ ...x, t: HANDLE, v: num(x.v, k), s: sel, space: 0 }), plus = (at << 16 | (s.bigEndian ? total - at - size : at)) >>> 0;
      return { sp: h(c.sp, 0), of: { ...h(c.of, 3), plus: num(c.of.plus ?? 0, plus) }, sz: { ...c.sz, t: REAL, v: num(c.sz.v, size) } };
    },
    value: (v: any) => (v?.sp?.t === SPACEID && v.sp.space === constOf()?.sp.space && v.of?.t === REAL ? Number(v.of.v) : null),
    size: (v: any) => (v?.sz?.t === REAL ? Number(v.sz.v) : null),
    operand(k, size) { const c = constOf(), h = (x: any, s: number) => ({ ...x, t: HANDLE, v: num(x.v, k), s, space: 0 }); return { sp: h(c.sp, 0), of: h(c.of, 1), sz: size ? { ...c.sz, t: REAL, v: num(c.sz.v, size) } : h(c.sz, 2) }; },
    pieces: (ci) => [...tab.ctors[ci].pieces],
    setPieces(ci, p) { const c = tab.ctors[ci]; if (JSON.stringify(c.pieces) === JSON.stringify(p)) return; c.pieces = [...p]; c.first = p.indexOf(' '); edits++; },
    register(n) { const r = s.registers.get(n); return r ? inSpace(r.space, r.off, r.size) : null; },
    temp(i, size) { s.uniqBase = Math.max(s.uniqBase, tempBase + ((i | 15) + 1) * 0x10000); return inSpace(s.uniqueSpace, tempBase + i * 0x10000, size); },
    sub(n) { const t = syms.find((x) => x?.name === n && x.ctors && x.tree); return t ? view(t) : null; },
    tablesWith: (re) => syms.filter((x) => x?.ctors && x.tree && x.ctors.some((c: any) => c.pieces.some((p: unknown) => typeof p === 'string' && re.test(p)))).map((x) => x.name),
    edits: () => edits,
    contextOps: (ci) => (tab.ctors[ci].ctx ?? []).filter((c: any) => c.exp).map((c: any) => ({ to: `${c.num}:${c.shift}:0x${(c.mask >>> 0).toString(16)}`, exp: expText(c.exp) })),
    setContextInts(ci, j, v) {
      const c = tab.ctors[ci], op = (c.ctx ?? []).filter((x: any) => x.exp)[j]; if (!op) throw new Error(`${text(c)}: no context operation ${j}`);
      let k = 0, changed = false;
      const exp = ints(op.exp, (x: any) => { if (k >= v.length) throw new Error('context integers'); const y = typeof x === 'bigint' ? BigInt(v[k]) : v[k]; k++; if (y !== x) changed = true; return y; });
      if (k !== v.length) throw new Error('context integers');
      if (changed) { c.ctx = c.ctx.map((x: any) => (x === op ? { ...op, exp } : x)); edits++; }
    },
    exportOf(ci) {
      const c = tab.ctors[ci], r = c.tpl?.result; if (!r) return 'none';
      if (r.ptroffset?.t === HANDLE && r.ptroffset.s === 1 && r.ptrspace?.t === HANDLE) return `operand ${Number(r.ptroffset.v)}`;
      if (r.ptroffset?.t === REAL && r.ptrspace?.t === SPACEID && r.ptrspace.space === s.uniqueSpace) {
        const i = (c.tpl.ops ?? []).findIndex((o: any) => o.out?.sp?.t === SPACEID && o.out.sp.space === s.uniqueSpace && o.out.of?.t === REAL && Number(o.out.of.v) === Number(r.ptroffset.v));
        if (i >= 0) return `temp ${i}`;
      }
      return 'other';
    },
    exportTemp(ci, i, size) {
      const c = tab.ctors[ci], r = c.tpl?.result, o = c.tpl?.ops?.[i]; if (!r || o?.out?.sp?.t !== SPACEID || o.out.sp.space !== s.uniqueSpace) throw new Error(`${text(c)}: no temporary ${i}`);
      const sp = { ...r.ptrspace, t: SPACEID, space: s.uniqueSpace, v: num(r.ptrspace.v, 0), s: 0 }, of = { ...r.ptroffset, t: REAL, v: num(r.ptroffset.v, Number(o.out.of.v)), s: 0 }, sz = { ...r.ptrsize, t: REAL, v: num(r.ptrsize.v, size), s: 0 };
      c.tpl = { ...c.tpl, result: { ...r, ptrspace: sp, ptroffset: of, ptrsize: sz } }; edits++;
    },
    exportAs(ci, v: any) {
      const c = tab.ctors[ci], zero = { ...v.of, t: REAL, v: num(v.of.v, 0), s: 0, plus: num(v.of.plus ?? 0, 0), space: 0 };
      c.tpl = { ...(c.tpl ?? { ops: [], labels: 0 }), result: { space: v.sp, size: v.sz, ptrspace: zero, ptroffset: v.of, ptrsize: zero, tspace: zero, toffset: zero } }; edits++;
    },
    ownContext(ci) {
      const c = tab.ctors[ci], copy = (x: any, extra: object) => Object.assign(Object.create(Object.getPrototypeOf(x)), x, extra);
      const own = (e: any): any => (!e || typeof e !== 'object' ? e : 'index' in e && 'table' in e ? copy(e, { ct: ci }) : 'l' in e && 'r' in e ? copy(e, { l: own(e.l), r: own(e.r) }) : 'u' in e ? copy(e, { u: own(e.u) }) : e);
      c.ctx = (c.ctx ?? []).map((x: any) => (x.exp ? { ...x, exp: own(x.exp) } : x)); edits++;
    },
    registerPlace(n) { const r = s.registers.get(n); return r && r.space === s.registerSpace ? { off: r.off, size: r.size } : null; },
    moveRegister(n, off) {
      const r = s.registers.get(n); if (!r || r.space !== s.registerSpace) throw new Error(`register ${n}`); if (r.off === off) return;
      for (const x of syms) if (x?.kind === 'varnode' && x.name === n && x.space === r.space && Number(x.off) === r.off) x.off = typeof x.off === 'bigint' ? BigInt(off) : off;
      s.registers.set(n, { ...r, off }); edits++;
    },
  });
  return view(root);
}

/** Text of the decoder: UAL where the grammar's text loses or misstates something. */
export function armText(syms: any[], s: any): void {
  const root = syms.find((x) => x?.name === 'instruction' && x.ctors && x.tree); if (!root) return;
  const text = (c: any): string => c.pieces.map((p: any) => (typeof p === 'string' ? p : `<${c.operands[p]?.name}>`)).join('');
  const piece = (c: any, name: string) => c.pieces.indexOf(c.operands.findIndex((o: any) => o.name === name));
  /** The instruction as a 32-bit Arm word (an Advanced SIMD Thumb word is brought to the Arm form: U from bit 28 to bit 24). */
  const word = (w: any): number => {
    const b = w.ctx.buf as Uint8Array, o = w.point.offset as number, big = !!s.bigEndian, h = (i: number) => (big ? (b[o + i] << 8) | b[o + i + 1] : b[o + i] | (b[o + i + 1] << 8));
    if (!s.getCtx(w.ctx.words, 'TMode')) return (big ? (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3] : b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
    const t = ((h(0) << 16) | h(2)) >>> 0;
    return (((t >>> 24) & 0xef) === 0xef ? (t & 0x00ffffff) | 0xf2000000 | (((t >>> 28) & 1) << 24) : t) >>> 0;
  };
  for (const c of root.ctors) {
    const t = text(c);
    // vqmovn: the sign of its elements (bit 6); vqmovun: a signed source.
    if (/^vqmovn\.i<esize1819x2> /.test(t)) c.retext = (m: string, b: string, w: any) => [m.replace('.i', word(w) & 0x40 ? '.u' : '.s'), b];
    else if (/^vqmovun\.i<esize1819x2> /.test(t)) c.retext = (m: string, b: string) => [m.replace('.i', '.s'), b];
    // Narrowing shifts: the grammar prints the size of the result (and 64 for 32); UAL the type and size of the source.
    else if (/^(vshrn|vrshrn|vqshrn|vqrshrn|vqshrun|vqrshrun)\./.test(t)) c.retext = (m: string, b: string, w: any) => {
      const x = word(w), imm6 = (x >>> 16) & 0x3f, e = imm6 >= 32 ? 32 : imm6 >= 16 ? 16 : 8, base = m.split('.')[0];
      const type = /^v(r)?shrn$/.test(base) ? 'i' : /un$/.test(base) ? 's' : (x >>> 24) & 1 ? 'u' : 's';
      return [`${base}.${type}${2 * e}`, b];
    };
    // Matrix products: UAL order Qd, Qn, Qm.
    else if (/^v(s|u|us)mmla\.[su]8 <([DQ])d>, <\2m>, <\2n>$/.test(t)) {
      const q = t.includes('<Qd>') ? 'Q' : 'D', i = piece(c, `${q}m`), j = piece(c, `${q}n`);
      if (i >= 0 && j >= 0) { c.pieces = [...c.pieces]; [c.pieces[i], c.pieces[j]] = [c.pieces[j], c.pieces[i]]; }
    }
    // Half precision to single: the types in UAL order.
    else if (t === 'vcvt.f16.f32 <Qd>,<Dm>') { c.pieces = [...c.pieces]; c.pieces[0] = 'vcvt.f32.f16'; }
    // vzip, vuzp: the dot before the size.
    else if (/^v(zip|uzp)<esize1819> /.test(t)) { c.pieces = [...c.pieces]; c.pieces[0] = `${c.pieces[0]}.`; }
    // vqshlu: a signed source.
    else if (/^vqshlu\.<udt><ShiftSize> /.test(t)) c.retext = (m: string, b: string) => [m.replace(/^vqshlu\.u/, 'vqshlu.s'), b];
    // Thumb qadd, qsub, qdadd, qdsub: UAL order Rd, Rm, Rn (the grammar printed Rn first; it computes them right).
    else if (/^qd?(add|sub)<ItCond> <Rd0811>,<Rn0003>,<Rm0003>$/.test(t)) {
      const i = piece(c, 'Rn0003'), j = piece(c, 'Rm0003');
      if (i >= 0 && j >= 0) { c.pieces = [...c.pieces]; [c.pieces[i], c.pieces[j]] = [c.pieces[j], c.pieces[i]]; }
    }
    // Thumb ssat, ssat16: the width is the field plus one.
    else if (/^ssat(16)? <Rt0811>, <(thMsbImm|Immed4)>, /.test(t)) c.retext = (m: string, b: string) => [m, b.replace(/#(0x[0-9a-f]+|\d+)/i, (_x: string, n: string) => `#0x${(Number(n) + 1).toString(16)}`)];
    // vqabs and vqneg: two registers.
    else if (/^vq(abs|neg)\.s<esize1819> <([DQ])d>,<\2n>,<\2m>$/.test(t)) {
      const i = piece(c, t.includes('<Qd>') ? 'Qn' : 'Dn');
      if (i > 0 && c.pieces[i - 1] === ',') { c.pieces = [...c.pieces]; c.pieces.splice(i - 1, 2); }
    }
    // vorr #imm: the type of the immediate (cmode 0xx1: 32 bits, 10x1: 16 bits).
    else if (/^vorr <([DQ])d>,<simdExpImm_(?:8|16)>$/.test(t)) c.retext = (m: string, b: string, w: any) => [`${m}.i${(word(w) >>> 8) & 8 ? 16 : 32}`, b];
    // Other Advanced SIMD immediates (vmov.i64 #0xff0000ff0000ffff): unsigned, as the bit pattern they are.
    else if (/<simdExpImm_(?:8|16)>$/.test(t)) c.retext = (m: string, b: string) => [m, b.replace(/#-0x([0-9a-f]+)/, (_x: string, h: string) => `#0x${((1n << 64n) - BigInt(`0x${h}`)).toString(16)}`)];
    // Thumb asr.w, ror.w #imm: the amount alone (the grammar printed a shifted operand, "r3, asr #0xc"), 32 in hex as the
    // other amounts and lsr.w (#0x20); ror.w with .w.
    else if (/^asr<thSBIT_CZN><ItCond>\.w <Rd0811>,<thshift2>$/.test(t)) c.retext = (m: string, b: string) => [m, b.replace(/,\s*asr #/, ',#').replace(/#32$/, '#0x20')];
    else if (/^ror<thSBIT_CZN><ItCond> <Rd0811>,<thshift2>$/.test(t)) c.retext = (m: string, b: string) => [`${m}.w`, b.replace(/,\s*ror #/, ',#')];
    // Thumb extends: the rotation in decimal, as Arm code prints it (ror #16).
    else if (/<ByteRotate>$/.test(t)) c.retext = (m: string, b: string) => [m, b.replace(/,\s*ror #0x0$/, "").replace(/ror #0x([0-9a-f]+)$/, (_x: string, h: string) => `ror #${parseInt(h, 16)}`)];
    // Thumb adr (16 bits): the address without brackets (an address, not a memory operand; adr.w prints it so).
    else if (/^adr<ItCond> <Rd0810>,<Pcrel8>$/.test(t)) c.retext = (m: string, b: string) => [m, b.replace(/\[(0x[0-9a-f]+)\]$/, '$1')];
    // Thumb dbg: the option is 4 bits (the grammar's field took bit 4, always set).
    else if (/^dbg<ItCond> #<thc0004>$/.test(t)) c.retext = (m: string, _b: string, w: any) => [m, `#0x${(word(w) & 0xf).toString(16)}`];
    // vmov.f16 #imm: the half-precision value (VFPExpandImm for 16 bits); the grammar printed the single-precision one.
    else if (/^vmov<COND>\.f16 <Sd>,<vfpExpImm_4>$/.test(t)) c.retext = (m: string, b: string, w: any) => {
      const x = word(w), i = (((x >>> 16) & 0xf) << 4) | (x & 0xf), b6 = (i >> 6) & 1;
      const h = (((i >> 7) & 1) << 15) | (((b6 ^ 1) << 4 | (b6 ? 0b1100 : 0) | ((i >> 4) & 3)) << 10) | ((i & 0xf) << 6);
      return [m, b.replace(/#?0x[0-9a-f]+$/, `#0x${h.toString(16)}`)];
    };
  }
}

// ---------------------------------------------------------------------------------------------- the decompiler engine's text
interface XNode extends Node { tag: string; xml: string[] }

/**
 * The corrections on the grammar given to the decompiler engine (the XML text of the .sla). The text comes back unchanged
 * when it is not a 32-bit Arm grammar; done lists what was corrected, or the reason nothing could be.
 */
export function armXml(xml: string): { xml: string; done: string[] } {
  const fail = (why: string) => ({ xml, done: [`error:${why}`] });
  const r = xmlGrammar(xml); if ('error' in r) return fail(r.error);
  let done: string[];
  try { done = armFixes(r.g); } catch (e) { return fail((e as Error).message); }
  return done.length ? { xml: r.text(), done } : { xml, done };
}

/**
 * The view of the grammar of the decompiler engine (the XML text of a 32-bit Arm .sla), and the text written back with
 * what changed through it (each table read through the view is written again). Null when the grammar is not one of
 * 32-bit Arm (no TMode); error: what could not be read.
 */
/** Place of the context register in a grammar that had none: out of the way of the registers. */
const CONTEXT_AT = 0xff00;
export function xmlGrammar(xml: string): { g: XmlGrammar; text: () => string } | { error: string } {
  if (!/<subtable_sym name="instruction" id="0x[0-9a-f]+" scope="0x[0-9a-f]+" numct="\d+">/.test(xml)) return { error: 'instruction table' };
  const big = /bigendian="true"/.test(/<sleigh [^>]*>/.exec(xml.slice(0, 1000))?.[0] ?? ''), codeSpace = /<spaces defaultspace="(\w+)"/.exec(xml)?.[1] ?? 'ram';
  // the context bit of Thumb code (none before Armv4T)
  const tm = Number(/<context_sym name="TMode" [^>]*>\s*<contextfield [^>]*startbit="(\d+)"/.exec(xml)?.[1] ?? -1);
  // symbols: operands (name, text), tables and register lists, user operations; new ones get the next ids
  const opName = new Map<string, string>(), opBody = new Map<string, string>();
  for (const m of xml.matchAll(/<operand_sym name="([^"]+)" id="(0x[0-9a-f]+)"[\s\S]*?<\/operand_sym>/g)) { opName.set(m[2], m[1]); opBody.set(m[2], m[0]); }
  const lists = new Map<string, string>(), tables = new Map<string, string>(), tableId = (n: string) => lists.get(n) ?? tables.get(n);
  for (const m of xml.matchAll(/<(?:subtable_sym|varlist_sym) name="([^"]+)" id="(0x[0-9a-f]+)"/g)) if (!tables.has(m[1])) tables.set(m[1], m[2]);
  const varnodes = new Map<string, { id: string; space: string; off: string; size: number }>();
  for (const m of xml.matchAll(/<varnode_sym name="([^"]+)" id="(0x[0-9a-f]+)" scope="0x0" space="(\w+)" offset="(0x[0-9a-f]+)" size="(\d+)"/g)) if (!varnodes.has(m[1])) varnodes.set(m[1], { id: m[2], space: m[3], off: m[4], size: Number(m[5]) });
  let size = Number(/<symbol_table scopesize="\d+" symbolsize="(\d+)">/.exec(xml)?.[1] ?? NaN); if (Number.isNaN(size)) return { error: 'symbol table' };
  const heads: string[] = [], bodies: string[] = [], userops = new Map<string, number>();
  for (const m of xml.matchAll(/<userop name="([^"]+)" id="0x[0-9a-f]+" scope="0x0" index="(\d+)"\/>/g)) userops.set(m[1], Number(m[2]));
  const hex = (v: number | bigint) => `0x${v.toString(16)}`;
  const vnConst = (v: number | bigint, sz: number) => `<varnode_tpl><const_tpl type="spaceid" name="const"/><const_tpl type="real" val="${hex(v)}"/><const_tpl type="real" val="${hex(sz)}"/></varnode_tpl>`;
  const operIds = (c: string) => [...c.matchAll(/<oper id="(0x[0-9a-f]+)"\/>/g)].map((m) => m[1]);
  const unesc = (s: string) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
  const piecesOf = (c: string): (string | number)[] => [...c.matchAll(/<print piece="([^"]*)"\/>|<opprint id="(\d+)"\/>/g)].map((m) => (m[1] !== undefined ? unesc(m[1]) : Number(m[2])));
  const text = (c: string) => { const ids = operIds(c); return [...c.matchAll(/<print piece="([^"]*)"\/>|<opprint id="(\d+)"\/>/g)].map((m) => (m[1] !== undefined ? unesc(m[1]) : `<${opName.get(ids[Number(m[2])]) ?? '?'}>`)).join(''); };
  // the operations of the main template
  const tplOf = (c: string) => { const a = c.indexOf('<construct_tpl'), b = c.indexOf('</construct_tpl>', a), first = c.indexOf('<op_tpl', a); return { first: first < 0 || first > b ? b : first, b }; };
  const parseOps = (c: string): Op[] => { if (!c.includes('<construct_tpl')) return []; const { first, b } = tplOf(c); return [...c.slice(first, b).matchAll(/<op_tpl code="(\w+)">([\s\S]*?)<\/op_tpl>/g)].map((m) => { const v = m[2].match(/<null\/>|<varnode_tpl>[\s\S]*?<\/varnode_tpl>/g) ?? []; return { code: m[1], out: v[0] === '<null/>' ? null : v[0], ins: v.slice(1) }; }); };
  // (an instruction written without p-code has no template: one is made)
  const writeOps = (c: string, ops: Op[]) => { if (!c.includes('<construct_tpl')) { if (!ops.length) return c; c = c.replace(/<\/constructor>$/, '<construct_tpl><null/></construct_tpl></constructor>'); } const labels = ops.filter((o) => o.code === 'LABEL').length; if (labels) c = c.replace(/<construct_tpl(?: labels="(\d+)")?/, (m, k) => (Number(k ?? 0) >= labels ? m : `<construct_tpl labels="${labels}"`)); const { first, b } = tplOf(c); return c.slice(0, first) + ops.map((o) => `<op_tpl code="${o.code}">${(o.out as string | null) ?? '<null/>'}${(o.ins as string[]).join('')}</op_tpl>`).join('') + c.slice(b); };
  // decision trees
  const blockXml = (b: Bits) => { const r = rawOf(b)!; return `<pat_block offset="${r.off}" nonzero="${r.nz}">${r.mask.map((m, i) => `<mask_word mask="${hex(m >>> 0)}" val="${hex(r.val[i] >>> 0)}"/>`).join('')}</pat_block>`; };
  const patXml = (p: Pat) => {
    const c = rawOf(p.ctx), i = rawOf(p.ins);
    return c && i ? `<combine_pat><context_pat>${blockXml(p.ctx)}</context_pat><instruct_pat>${blockXml(p.ins)}</instruct_pat></combine_pat>` : c ? `<context_pat>${blockXml(p.ctx)}</context_pat>` : `<instruct_pat>${blockXml(p.ins)}</instruct_pat>`;
  };
  const blockBits = (s: string): Bits => { const m = /<pat_block offset="(\d+)" nonzero="(-?\d+)">([\s\S]*?)<\/pat_block>/.exec(s); if (!m) return { m: [], v: [] }; const w = [...m[3].matchAll(/<mask_word mask="(0x[0-9a-f]+)" val="(0x[0-9a-f]+)"\/>/g)]; return bitsOf({ off: Number(m[1]), nz: Number(m[2]), mask: w.map((x) => Number(x[1]) | 0), val: w.map((x) => Number(x[2]) | 0) }); };
  const parsePat = (s: string): Pat | null => {
    if (!/^<(?:combine_pat|context_pat|instruct_pat)>/.test(s)) return null;
    const c = /<context_pat>([\s\S]*?)<\/context_pat>/.exec(s), i = /<instruct_pat>([\s\S]*?)<\/instruct_pat>/.exec(s);
    return { ctx: c ? blockBits(c[1]) : { m: [], v: [] }, ins: i ? blockBits(i[1]) : { m: [], v: [] } };
  };
  // (the text a decision tree is read from: the grammar's, or that of a table being copied)
  let src = xml, pos = 0, close = 0, edits = 0;
  const ws = () => { while (pos < close && /\s/.test(src[pos])) pos++; };
  const parse = (): XNode => {
    ws();
    const end = src.indexOf('>', pos), tag = src.slice(pos, end + 1), a = /^<decision number="\d+" context="(true|false)" start="(\d+)" size="(\d+)"\s*\/?>$/.exec(tag);
    if (!a) throw new Error('decision');
    pos = end + 1;
    const size = Number(a[3]), empty = tag.endsWith('/>'), n: XNode = { tag, ctxd: a[1] === 'true', start: Number(a[2]), size, kids: [], leaf: null, xml: [] };
    if (size) { if (empty) throw new Error('decision'); for (ws(); src.startsWith('<decision', pos); ws()) n.kids.push(parse()); if (n.kids.length !== 1 << size) throw new Error('decision'); }
    else {
      const pats: { id: number; pat: Pat }[] = [];
      if (!empty) for (ws(); src.startsWith('<pair', pos); ws()) {
        const e = src.indexOf('</pair>', pos) + 7, p = src.slice(pos, e), m = /^<pair id="(\d+)">\s*([\s\S]*?)\s*<\/pair>$/.exec(p); if (!m) throw new Error('pair');
        const pat = parsePat(m[2]); pats.push({ id: pat ? Number(m[1]) : -1, pat: pat ?? { ctx: { m: [], v: [] }, ins: { m: [], v: [] } } }); n.xml.push(p); pos = e;
      }
      const pair = (id: number, pat: Pat) => `<pair id="${id}">${patXml(pat)}</pair>`;
      n.leaf = {
        pats,
        insert(at, id, pat) { pats.splice(at, 0, { id, pat }); n.xml.splice(at, 0, pair(id, pat)); edits++; },
        set(k, id, pat) { pats[k] = { id, pat }; n.xml[k] = pair(id, pat); edits++; },
        remove(k) { pats.splice(k, 1); n.xml.splice(k, 1); edits++; },
      };
    }
    if (!empty) { ws(); if (!src.startsWith('</decision>', pos)) throw new Error('decision end'); pos += 11; }
    return n;
  };
  const write = (n: XNode): string => {
    const body = n.size ? n.kids.map((k) => write(k as XNode)).join('') : n.xml.join('');
    return body ? `${n.tag.replace(/\s*\/>$/, '>')}${body}</decision>` : n.tag.endsWith('/>') ? n.tag : `${n.tag}</decision>`;
  };
  /** A table read from the text: where it is, its constructors and its decision tree; each one read is written back. */
  interface Tab { at: number; head: string; close: number; ctors: string[]; tree: XNode; g: XmlGrammar | null }
  const tabs = new Map<string, Tab | null>();
  const load = (name: string): Tab | null => {
    if (tabs.has(name)) return tabs.get(name)!;
    const head = new RegExp(`<subtable_sym name="${name.replace(/[^\w.]/g, '')}" id="0x[0-9a-f]+" scope="0x[0-9a-f]+" numct="(\\d+)">`).exec(xml);
    if (!head) { tabs.set(name, null); return null; }
    const open = head.index + head[0].length, dec = xml.indexOf('<decision', open); close = xml.indexOf('</subtable_sym>', dec);
    const ctors: string[] = [...(xml.slice(open, dec).match(/<constructor [\s\S]*?<\/constructor>/g) ?? [])];
    if (dec < 0 || close < 0 || ctors.length !== Number(head[1])) throw new Error(`constructors of ${name}`);
    pos = dec; const tree = parse(); ws(); if (pos !== close) throw new Error(`decision tree end of ${name}`);
    const t: Tab = { at: head.index, head: head[0], close, ctors, tree, g: null }; t.g = view(t); tabs.set(name, t); return t;
  };
  const exports: [string, string, string][] = [];
  /** Registers moved (name, new offset), and the place of a register as the grammar has it with them. */
  const moved = new Map<string, number>(), added = new Map<string, { id: string; off: number; size: number }>();
  const placeOf = (n: string) => { const m = varnodes.get(n), a = added.get(n); return m?.space === 'register' ? { off: moved.get(n) ?? Number(m.off), size: m.size } : a ? { off: a.off, size: a.size } : null; };
  const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const uniqBase = Number(/<sleigh [^>]*uniqbase="(0x[0-9a-f]+)"/.exec(xml.slice(0, 1000))?.[1] ?? NaN);
  const tempBase = Math.ceil((uniqBase + 1) / 0x100000) * 0x100000; let temps = 0;
  /** Constructor c (number ci of its table) with operand k read through table tb: an operand symbol of its own, of the
   * same name (operand symbols are shared between a constructor and its copies). Null when there is no such table. */
  const retable = (c: string, ci: number, k: number, tb: string): string | null => {
    const old = operIds(c)[k], to = tableId(tb); let body = old && opBody.get(old); if (!body || !to) return null;
    // an operand that is a number (a field of the instruction): it becomes a register of the list
    if (!/ subsym="0x[0-9a-f]+"/.test(body)) { if ((body.match(/<operand_exp /g) ?? []).length !== 1) return null; body = body.replace(/ off="/, ' subsym="0x0" off="').replace(/(<operand_exp [^>]*\/>)[\s\S]*?<\/operand_sym>/, '$1</operand_sym>'); }
    const id = hex(size++), name = /name="([^"]+)"/.exec(body)![1], scope = /scope="(0x[0-9a-f]+)"/.exec(body)![1], text = body.replace(/name="[^"]+" id="0x[0-9a-f]+"/, `name="${name}" id="${id}"`).replace(/subsym="0x[0-9a-f]+"/, `subsym="${to}"`).replace(/ ct="0x[0-9a-f]+"/, ` ct="${hex(ci)}"`);
    heads.push(`<operand_sym_head name="${name}" id="${id}" scope="${scope}"/>`); bodies.push(text); opName.set(id, name); opBody.set(id, text);
    return c.replace(`<oper id="${old}"/>`, `<oper id="${id}"/>`);
  };
  /** A field of an instruction of len bytes: its lowest bit and number of bits. */
  const contextField = ([first, n]: [number, number], signed: boolean) => { const last = first + n - 1; return `<contextfield signbit="${signed}" startbit="${first}" endbit="${last}" startbyte="${first >> 3}" endbyte="${last >> 3}" shift="${7 - (last & 7)}"/>`; };
  const tokenField = ([lo, n]: [number, number], signed: boolean, len = 4) => { const a = lo >> 3, b = (lo + n - 1) >> 3; return `<tokenfield bigendian="${big}" signbit="${signed}" bitstart="${lo}" bitend="${lo + n - 1}" bytestart="${big ? len - 1 - b : a}" byteend="${big ? len - 1 - a : b}" shift="${lo & 7}"/>`; };
  const view = (t: Tab): XmlGrammar => ({
    big, tmode: tm, root: t.tree,
    fixed: (sp, off, sz) => `<varnode_tpl><const_tpl type="spaceid" name="${sp}"/><const_tpl type="real" val="${hex(off)}"/><const_tpl type="real" val="${hex(sz)}"/></varnode_tpl>`,
    spaceOf: (sp) => `<varnode_tpl><const_tpl type="spaceid" name="const"/><const_tpl type="spaceid" name="${sp}"/><const_tpl type="real" val="0x8"/></varnode_tpl>`,
    count: () => t.ctors.length,
    text: (ci) => text(t.ctors[ci]),
    operandNames: (ci) => operIds(t.ctors[ci]).map((id) => opName.get(id) ?? '?'),
    hasTable: (n) => !!tableId(n),
    setOperand(ci, k, n) { const c = retable(t.ctors[ci], ci, k, n); if (!c) return false; t.ctors[ci] = c; edits++; return true; },
    operandLike(ci, k, from, k2) {
      const old = operIds(t.ctors[ci] ?? '')[k], src = operIds(t.ctors[from] ?? '')[k2], ob = old && opBody.get(old), body = src && opBody.get(src);
      const at = / off="-?\d+" base="-?\d+"/, place = body && (/ base="-1"/.test(body) ? body : ob ?? '').match(at)?.[0];
      if (!ob || !place || !body || (body.match(/<operand_exp /g) ?? []).length !== 1) return false;
      const id = hex(size++), name = /name="([^"]+)"/.exec(body)![1], scope = /scope="(0x[0-9a-f]+)"/.exec(ob)![1];
      const text = body.replace(/^<operand_sym name="[^"]+" id="0x[0-9a-f]+" scope="0x[0-9a-f]+"/, `<operand_sym name="${name}" id="${id}" scope="${scope}"`)
        .replace(/ off="-?\d+" base="-?\d+"/, place).replace(/ index="\d+"/, ` index="${k}"`)
        .replace(/<operand_exp index="\d+" table="(0x[0-9a-f]+)" ct="0x[0-9a-f]+"\/>/, `<operand_exp index="${k}" table="$1" ct="${hex(ci)}"/>`);
      heads.push(`<operand_sym_head name="${name}" id="${id}" scope="${scope}"/>`); bodies.push(text); opName.set(id, name); opBody.set(id, text);
      t.ctors[ci] = t.ctors[ci].replace(`<oper id="${old}"/>`, `<oper id="${id}"/>`); edits++; return true;
    },
    field(ci, k, name, parts, f = {}) {
      const c = t.ctors[ci], ids = operIds(c ?? ''), tid = / id="(0x[0-9a-f]+)"/.exec(t.head)?.[1]; if (!c || !tid || k > ids.length) throw new Error(`field ${name}`);
      const token = (p: [number, number], signed: boolean) => (parts.indexOf(p) < (f.ctx ?? 0) ? contextField(p, signed) : tokenField(p, signed, f.len));
      const left = (e: string, by: number) => `<lshift_exp>${e}<intb val="${by}"/></lshift_exp>`;
      let e = f.at ? `<plus_exp>${f.at.mask ? `<and_exp><start_exp/><intb val="${f.at.mask}"/></and_exp>` : '<start_exp/>'}<intb val="${f.at.plus}"/></plus_exp>` : token(parts[0], !!f.signed); for (const p of parts.slice(1)) e = `<or_exp>${left(e, p[1])}${token(p, false)}</or_exp>`;
      if (f.shift) e = left(e, f.shift); if (f.plus) e = `<plus_exp>${e}<intb val="${f.plus}"/></plus_exp>`; if (f.rel) e = `<plus_exp><start_exp/>${e}</plus_exp>`;
      const id = hex(size++), scope = / scope="(0x[0-9a-f]+)"/.exec(opBody.get(ids[Math.min(k, ids.length - 1)] ?? '') ?? '')?.[1] ?? '0x0';
      const text = `<operand_sym name="${name}" id="${id}" scope="${scope}" off="0" base="-1" minlen="0" index="${k}"><operand_exp index="${k}" table="${tid}" ct="${hex(ci)}"/>${e}</operand_sym>`;
      heads.push(`<operand_sym_head name="${name}" id="${id}" scope="${scope}"/>`); bodies.push(text); opName.set(id, name); opBody.set(id, text);
      t.ctors[ci] = k < ids.length ? c.replace(`<oper id="${ids[k]}"/>`, `<oper id="${id}"/>`) : ids.length ? c.replace(`<oper id="${ids[k - 1]}"/>`, `<oper id="${ids[k - 1]}"/><oper id="${id}"/>`) : c.replace(/^<constructor [^>]*>/, (h) => `${h}<oper id="${id}"/>`);
      edits++;
    },
    listAt(n, like, lo, bits, len) {
      if (tableId(n)) return;
      const m = new RegExp(`<varlist_sym name="${like}" id="0x[0-9a-f]+"( scope="0x[0-9a-f]+")?>\\s*<tokenfield [^>]*/>([\\s\\S]*?</varlist_sym>)`).exec(xml); if (!m) throw new Error(`list ${like}`);
      const id = hex(size++), scope = m[1] ?? ''; lists.set(n, id); heads.push(`<varlist_sym_head name="${n}" id="${id}"${scope}/>`); edits++;
      bodies.push(`<varlist_sym name="${n}" id="${id}"${scope}>${tokenField([lo, bits], false, len)}${m[2]}`);
    },
    copyTable(n, from) {
      if (tableId(n)) return; const t0 = load(from); if (!t0) throw new Error(`table ${from}`);
      const id = hex(size++), old = / id="(0x[0-9a-f]+)"/.exec(t0.head)![1], keep = [pos, close]; src = write(t0.tree); pos = 0; close = src.length;
      const tree = parse(); src = xml; [pos, close] = keep;
      const nt: Tab = { at: -1, head: `<subtable_sym name="${n}" id="${id}" scope="0x0" numct="0">`, close: -1, ctors: t0.ctors.map((c) => c.replace(`parent="${old}"`, `parent="${id}"`)), tree, g: null };
      nt.g = view(nt); tabs.set(n, nt); tables.set(n, id); heads.push(`<subtable_sym_head name="${n}" id="${id}" scope="0x0"/>`); edits++;
    },
    addContext(n, k) {
      if (heads.some((x) => x.includes(`<context_sym_head name="${n}"`)) || xml.includes(`<context_sym_head name="${n}"`)) return;
      if (!added.has('contextreg')) { if (placeOf('contextreg')) throw new Error('context'); this.addRegister('contextreg', CONTEXT_AT, 4); }
      const id = hex(size++), b = k & 7; edits++; heads.push(`<context_sym_head name="${n}" id="${id}" scope="0x0"/>`);
      bodies.push(`<context_sym name="${n}" id="${id}" scope="0x0" varnode="${added.get('contextreg')!.id}" low="${k}" high="${k}" flow="false"><contextfield signbit="false" startbit="${k}" endbit="${k}" startbyte="${k >> 3}" endbyte="${k >> 3}" shift="${7 - b}"/></context_sym>`);
    },
    addRegister(n, off, sz) {
      if (added.has(n) || placeOf(n)) return; const twin = [...added.keys(), ...varnodes.keys()].find((x) => { const p = placeOf(x); return p?.off === off && p.size === sz; }); if (twin) throw new Error(`${n} is ${twin}`);
      const id = hex(size++); added.set(n, { id, off, size: sz }); edits++;
      heads.push(`<varnode_sym_head name="${n}" id="${id}" scope="0x0"/>`); bodies.push(`<varnode_sym name="${n}" id="${id}" scope="0x0" space="register" offset="${hex(off)}" size="${sz}"/>`);
    },
    registerList(n, of, lo, bits, len) {
      if (tableId(n)) return; const id = hex(size++); lists.set(n, id); heads.push(`<varlist_sym_head name="${n}" id="${id}" scope="0x0"/>`); edits++;
      const vars = of.map((r) => { if (r === null) return '<null/>'; const v = added.get(r)?.id ?? varnodes.get(r)?.id; if (!v) throw new Error(`register ${r}`); return `<var id="${v}"/>`; });
      bodies.push(`<varlist_sym name="${n}" id="${id}" scope="0x0">${tokenField([lo, bits], false, len)}${vars.join('')}</varlist_sym>`);
    },
    nameList(n, of, lo, bits, len) {
      if (tableId(n)) return; const id = hex(size++); lists.set(n, id); heads.push(`<name_sym_head name="${n}" id="${id}" scope="0x0"/>`); edits++;
      bodies.push(`<name_sym name="${n}" id="${id}" scope="0x0">${tokenField([lo, bits], false, len)}${of.map((x) => (x === null ? '<nametab/>' : `<nametab name="${esc(x)}"/>`)).join('')}</name_sym>`);
    },
    label: (i) => `<varnode_tpl><const_tpl type="spaceid" name="const"/><const_tpl type="relative" val="${hex(i)}"/><const_tpl type="real" val="0x4"/></varnode_tpl>`,
    next: () => '<varnode_tpl><const_tpl type="curspace"/><const_tpl type="next"/><const_tpl type="curspace_size"/></varnode_tpl>',
    codeAt: (k, sz) => `<varnode_tpl><const_tpl type="spaceid" name="${codeSpace}"/><const_tpl type="handle" val="${k}" s="offset"/><const_tpl type="real" val="${hex(sz)}"/></varnode_tpl>`,
    ops: (ci) => parseOps(t.ctors[ci]),
    setOps(ci, ops) { const c = writeOps(t.ctors[ci], ops); if (c !== t.ctors[ci]) { t.ctors[ci] = c; edits++; } },
    same: (a, b) => a === b,
    constant: (v, sz) => vnConst(v, sz),
    userop(n) {
      let i = userops.get(n);
      if (i === undefined) { i = Math.max(-1, ...userops.values()) + 1; userops.set(n, i); const id = hex(size++); heads.push(`<userop_head name="${n}" id="${id}" scope="0x0"/>`); bodies.push(`<userop name="${n}" id="${id}" scope="0x0" index="${i}"/>`); }
      return vnConst(i, 4);
    },
    clone(ci, as, with_ = {}) {
      let c = t.ctors[ci]; const n = t.ctors.length;
      if (as) c = c.replace(/<print piece="[^"]*"\/>/, `<print piece="${as}"/>`);
      for (const [k, tb] of Object.entries(with_)) c = retable(c, n, Number(k), tb) ?? c;
      t.ctors.push(c); edits++; return n;
    },
    exportRegister(sub, n, reg) {
      const at = varnodes.get(reg), off = at?.space === 'register' ? at.off : undefined;
      const s0 = xml.indexOf(`<subtable_sym name="${sub}" `), s1 = xml.indexOf('</subtable_sym>', s0); if (!off || s0 < 0) return false;
      const re = new RegExp(`<constructor [^>]*><oper id="(0x[0-9a-f]+)"/><opprint id="0"/><construct_tpl><handle_tpl>(?:<const_tpl [^>]*/>){3}<const_tpl type="real" val="(0x[0-9a-f]+)"/>`, 'g');
      const hit = [...xml.slice(s0, s1).matchAll(re)].some((m) => opName.get(m[1]) === n && m[2] !== off);
      if (hit) { exports.push([sub, n, off]); edits++; }
      return hit;
    },
    isOperand: (v, k) => typeof v === 'string' && Number(/^<varnode_tpl><const_tpl [^>]*\/><const_tpl type="handle" val="(\d+)" s="offset"\/>/.exec(v)?.[1] ?? -1) === k,
    pieceOf: (v) => { const m = typeof v === 'string' ? /^<varnode_tpl><const_tpl [^>]*\/><const_tpl type="handle" val="(\d+)" s="offset_plus" plus="(0x[0-9a-f]+)"\/><const_tpl type="real" val="(0x[0-9a-f]+)"\/><\/varnode_tpl>$/.exec(v) : null; return m ? { k: Number(m[1]), at: Number(m[2]) >>> 16, size: Number(m[3]) } : null; },
    operandPiece: (k, at, size, total) => `<varnode_tpl><const_tpl type="handle" val="${k}" s="space"/><const_tpl type="handle" val="${k}" s="offset_plus" plus="${hex((at << 16 | (big ? total - at - size : at)) >>> 0)}"/><const_tpl type="real" val="${hex(size)}"/></varnode_tpl>`,
    value: (v) => { const m = typeof v === 'string' ? /^<varnode_tpl><const_tpl type="spaceid" name="const"\/><const_tpl type="real" val="(0x[0-9a-f]+)"\/>/.exec(v) : null; return m ? Number(m[1]) : null; },
    size: (v) => { const m = typeof v === 'string' ? /<const_tpl type="real" val="(0x[0-9a-f]+)"\/><\/varnode_tpl>$/.exec(v) : null; return m ? Number(m[1]) : null; },
    operand: (k, sz) => `<varnode_tpl><const_tpl type="handle" val="${k}" s="space"/><const_tpl type="handle" val="${k}" s="offset"/>${sz ? `<const_tpl type="real" val="${hex(sz)}"/>` : `<const_tpl type="handle" val="${k}" s="size"/>`}</varnode_tpl>`,
    pieces: (ci) => piecesOf(t.ctors[ci]),
    setPieces(ci, p) {
      const c = t.ctors[ci], a = c.search(/<print |<opprint /), m = [...c.matchAll(/<print piece="[^"]*"\/>|<opprint id="\d+"\/>/g)].pop(); if (a < 0 || !m) throw new Error('print pieces');
      if (JSON.stringify(p) === JSON.stringify(piecesOf(c))) return;
      const body = p.map((x) => (typeof x === 'number' ? `<opprint id="${x}"/>` : `<print piece="${esc(x)}"/>`)).join('');
      t.ctors[ci] = (c.slice(0, a) + body + c.slice(m.index! + m[0].length)).replace(/^(<constructor [^>]*first=")-?\d+"/, `$1${p.indexOf(' ')}"`); edits++;
    },
    register(n) {
      const m = varnodes.get(n), at = moved.get(n), a = added.get(n);
      return a ? `<varnode_tpl><const_tpl type="spaceid" name="register"/><const_tpl type="real" val="${hex(a.off)}"/><const_tpl type="real" val="${hex(a.size)}"/></varnode_tpl>` : m ? `<varnode_tpl><const_tpl type="spaceid" name="${m.space}"/><const_tpl type="real" val="${at === undefined ? m.off : hex(at)}"/><const_tpl type="real" val="${hex(m.size)}"/></varnode_tpl>` : null;
    },
    exportOf(ci) {
      const c = t.ctors[ci], h = /<construct_tpl[^>]*><handle_tpl>((?:<const_tpl [^>]*\/>){7})<\/handle_tpl>/.exec(c); if (!h) return /<construct_tpl[^>]*><null\/>|<construct_tpl[^>]*\/>/.test(c) || !/<handle_tpl>/.test(c) ? 'none' : 'other';
      const k = [...h[1].matchAll(/<const_tpl [^>]*\/>/g)].map((m) => m[0]);
      const hv = /^<const_tpl type="handle" val="(\d+)" s="offset"\/>$/.exec(k[3]); if (hv && /type="handle"/.test(k[2])) return `operand ${hv[1]}`;
      const u = /^<const_tpl type="real" val="(0x[0-9a-f]+)"\/>$/.exec(k[3]);
      if (u && k[2] === '<const_tpl type="spaceid" name="unique"/>') { const i = parseOps(c).findIndex((o) => typeof o.out === 'string' && o.out.startsWith(`<varnode_tpl><const_tpl type="spaceid" name="unique"/><const_tpl type="real" val="${u[1]}"/>`)); if (i >= 0) return `temp ${i}`; }
      return 'other';
    },
    exportTemp(ci, i, sz) {
      const c = t.ctors[ci], o = parseOps(c)[i], m = typeof o?.out === 'string' ? /^<varnode_tpl><const_tpl type="spaceid" name="unique"\/><const_tpl type="real" val="(0x[0-9a-f]+)"\/>/.exec(o.out) : null;
      const h = /(<construct_tpl[^>]*><handle_tpl>(?:<const_tpl [^>]*\/>){2})((?:<const_tpl [^>]*\/>){3})/.exec(c); if (!m || !h) throw new Error(`${text(c)}: no temporary ${i}`);
      t.ctors[ci] = c.slice(0, h.index) + h[1] + `<const_tpl type="spaceid" name="unique"/><const_tpl type="real" val="${m[1]}"/><const_tpl type="real" val="${hex(sz)}"/>` + c.slice(h.index + h[0].length); edits++;
    },
    exportAs(ci, v) {
      const c = t.ctors[ci], m = /^<varnode_tpl>(<const_tpl [^>]*\/>)(<const_tpl [^>]*\/>)(<const_tpl [^>]*\/>)<\/varnode_tpl>$/.exec(String(v)), h = /<handle_tpl>[\s\S]*?<\/handle_tpl>/.exec(c), zero = '<const_tpl type="real" val="0x0"/>'; if (!m || !h) throw new Error(`${text(c)}: no export`);
      t.ctors[ci] = c.slice(0, h.index) + `<handle_tpl>${m[1]}${m[3]}${zero}${m[2]}${zero.repeat(3)}</handle_tpl>` + c.slice(h.index + h[0].length); edits++;
    },
    ownContext(ci) {
      const tid = / id="(0x[0-9a-f]+)"/.exec(t.head)?.[1]; if (!tid) throw new Error('table id');
      t.ctors[ci] = t.ctors[ci].replace(/<context_op [^>]*>[\s\S]*?<\/context_op>/g, (x) => x.replace(new RegExp(`(<operand_exp index="\\d+" table="${tid}" ct=")0x[0-9a-f]+(?="/>)`, 'g'), (_, a) => a + hex(ci))); edits++;
    },
    registerPlace: (n) => placeOf(n),
    moveRegister(n, off) { const p = placeOf(n); if (!p) throw new Error(`register ${n}`); if (p.off !== off) { moved.set(n, off); edits++; } },
    temp(i, sz) {
      if (Number.isNaN(uniqBase)) throw new Error('unique base');
      temps = Math.max(temps, (i | 15) + 1); return `<varnode_tpl><const_tpl type="spaceid" name="unique"/><const_tpl type="real" val="${hex(tempBase + i * 0x10000)}"/><const_tpl type="real" val="${hex(sz)}"/></varnode_tpl>`;
    },
    sub: (n) => load(n)?.g ?? null,
    tablesWith(re) {
      const out: string[] = [];
      for (const m of xml.matchAll(/<subtable_sym name="([^"]+)" id="0x[0-9a-f]+" scope="0x[0-9a-f]+" numct="\d+">/g)) {
        const tb = tabs.get(m[1]), body = tb ? tb.ctors.join('') : xml.slice(m.index!, xml.indexOf('<decision', m.index!));
        if ([...body.matchAll(/<print piece="([^"]*)"\/>/g)].some((p) => re.test(unesc(p[1])))) out.push(m[1]);
      }
      return out;
    },
    edits: () => edits,
    contextOps: (ci) => [...t.ctors[ci].matchAll(/<context_op i="(\d+)" shift="(\d+)" mask="(0x[0-9a-f]+)">([\s\S]*?)<\/context_op>/g)].map((m) => ({ to: `${m[1]}:${m[2]}:0x${Number(m[3]).toString(16)}`, exp: xmlExp(m[4]) })),
    setContextInts(ci, j, v) {
      const c = t.ctors[ci], all = [...c.matchAll(/<context_op [^>]*>[\s\S]*?<\/context_op>/g)], m = all[j]; if (!m) throw new Error(`${text(c)}: no context operation ${j}`);
      let k = 0; const body = m[0].replace(/<intb val="([^"]*)"\/>/g, () => { if (k >= v.length) throw new Error('context integers'); return `<intb val="${v[k++]}"/>`; });
      if (k !== v.length) throw new Error('context integers');
      if (body !== m[0]) { t.ctors[ci] = c.slice(0, m.index!) + body + c.slice(m.index! + m[0].length); edits++; }
    },
  });
  /** An expression of a context operation as contextOps writes it. */
  const xmlExp = (x: string): string => {
    let i = 0;
    const node = (): string => {
      const m = /^\s*<(\w+)([^>]*?)(\/?)>/.exec(x.slice(i)); if (!m) throw new Error('context expression');
      i += m[0].length; const [, tag, attrs, empty] = m, at = (n: string) => new RegExp(`\\b${n}="([^"]*)"`).exec(attrs)?.[1] ?? '?';
      const head = tag === 'intb' ? at('val') : tag === 'contextfield' ? `contextfield(${at('startbit')},${at('endbit')})` : tag === 'tokenfield' ? `tokenfield(${at('bitstart')},${at('bitend')})`
        : tag === 'operand_exp' ? `operand_exp(${at('index')})` : /^(?:start|end|next2)_exp$/.test(tag) ? 'address' : tag;
      if (empty) return head;
      const kids: string[] = []; for (;;) { const c = /^\s*<\/(\w+)>/.exec(x.slice(i)); if (c) { if (c[1] !== tag) throw new Error('context expression'); i += c[0].length; break; } kids.push(node()); }
      return kids.length ? `${head}(${kids.join(',')})` : head;
    };
    return node();
  };
  let main: Tab | null;
  try { main = load('instruction'); } catch (e) { return { error: (e as Error).message }; }
  if (!main?.g) return { error: 'instruction table' };
  return { g: main.g, text: () => {
    // reassembly: each table read, from the last in the text to the first (so that the places of the others hold)
    let out = xml; const all = [...tabs.values()].filter((x): x is Tab => !!x), body = (t: Tab) => t.head.replace(/numct="\d+"/, `numct="${t.ctors.length}"`) + t.ctors.join('\n') + '\n' + write(t.tree);
    for (const t of all.filter((x) => x.at >= 0).sort((a, b) => b.at - a.at)) out = out.slice(0, t.at) + body(t) + out.slice(t.close);
    const copies = all.filter((x) => x.at < 0).map((x) => `${body(x)}</subtable_sym>`);
    if (temps) out = out.replace(/(<sleigh [^>]*uniqbase=")0x[0-9a-f]+"/, `$1${hex(tempBase + temps * 0x10000)}"`);
    for (const [n, off] of moved) out = out.replace(new RegExp(`(<varnode_sym name="${n}" id="0x[0-9a-f]+" scope="0x0" space="register" offset=")0x[0-9a-f]+"`), `$1${hex(off)}"`);

    for (const [sub, n, off] of exports) {
      const s0 = out.indexOf(`<subtable_sym name="${sub}" `), s1 = out.indexOf('</subtable_sym>', s0);
      const re = /(<constructor [^>]*><oper id="(0x[0-9a-f]+)"\/><opprint id="0"\/><construct_tpl><handle_tpl>(?:<const_tpl [^>]*\/>){3}<const_tpl type="real" val=")0x[0-9a-f]+("\/>)/g;
      out = out.slice(0, s0) + out.slice(s0, s1).replace(re, (all, a: string, oid: string, b: string) => (opName.get(oid) === n ? `${a}${off}${b}` : all)) + out.slice(s1);
    }
    if (heads.length) {
      out = out.replace(/<symbol_table scopesize="(\d+)" symbolsize="\d+">/, `<symbol_table scopesize="$1" symbolsize="${size}">`);
      const h = out.search(/<\w+_head /); out = out.slice(0, h) + heads.join('\n') + '\n' + out.slice(h);
      const b = out.lastIndexOf('</symbol_table>'); out = out.slice(0, b) + [...bodies, ...copies].join('\n') + '\n' + out.slice(b);
    }
    return out;
  } };
}
