// SLEIGH engine in TypeScript: disassembly and translation into p-code for all the
// Ghidra processors, from the official .sla files. Algorithms after Ghidra
// (Apache-2.0): sleigh.cc, slghsymbol.cc, semantics.cc, context.cc.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SlaReader, A, E, OP, OPCODE_NAMES } from './sla.ts';
import { fixSymbols } from './fixes.ts';
import type { FieldForm } from './fixarm.ts';
import { language, languages, type Language } from './languages.ts';
import { enginesDir } from '../../util/paths.ts';
import { parseXml, child, childrenOf } from '../../util/xml.ts';

type Num = number | bigint;

export interface Space { name: string; index: number; size: number; wordsize: number; bigEndian: boolean; kind: 'const' | 'unique' | 'other' | 'proc' }
export interface Varnode { space: number; off: bigint; size: number }
export interface PcodeOp { op: number; out?: Varnode; in: Varnode[] }
/** by: for an instruction read in a table (nds.exec.it), how the code calls it; word: the instruction of the table. */
export interface Insn { addr: bigint; len: number; mnemonic: string; body: string; delay: number; by?: string; word?: number }
export interface Lifted extends Insn { ops: PcodeOp[]; commits: Commit[] }
export interface Commit { addr: bigint; word: number; mask: number; value: number; flow: boolean }
export interface RegisterInfo { name: string; space: number; off: number; size: number }

export class DecodeError extends Error {}

/** Grammar that reads what another one has no constructor for. The PowerPC "G2" grammars stop at the classic vectors: VSX, the
 * vectors and integer instructions of the POWER7 and later (isel, popcntw, the crypto of the POWER8...) come from the Power ISA 3.0
 * grammar of the same byte order, whose p-code is moved into the first one's registers (#borrow). */
const FALLBACK: Record<string, string> = {
  'PowerPC:BE:32:default': 'PowerPC:BE:64:A2ALT-32addr', 'PowerPC:LE:32:default': 'PowerPC:LE:64:A2ALT-32addr',
  'PowerPC:BE:64:default': 'PowerPC:BE:64:A2ALT', 'PowerPC:LE:64:default': 'PowerPC:LE:64:A2ALT',
  'PowerPC:BE:64:64-32addr': 'PowerPC:BE:64:A2ALT-32addr', 'PowerPC:LE:64:64-32addr': 'PowerPC:LE:64:A2ALT-32addr',
};
/** Unique space of the borrowed p-code: its temporaries, then the registers of the other grammar that this one lacks. */
const BORROW_TEMPS = 0x800000, BORROW_ONLY = 0x900000;

const safe = (v: bigint): Num => (v >= -9007199254740991n && v <= 9007199254740991n ? Number(v) : v);
const B = BigInt;
const arith = (a: Num, b: Num, f: (x: number, y: number) => number, g: (x: bigint, y: bigint) => bigint): Num => {
  if (typeof a === 'number' && typeof b === 'number') { const r = f(a, b); if (Number.isSafeInteger(r)) return r; }
  return safe(BigInt.asIntN(64, g(B(a), B(b))));
};
const bits32 = (a: Num) => typeof a === 'number' && a >= 0 && a <= 0x7fffffff;

// ---------- Pattern expressions ----------
interface Expr { ev(w: Walker): Num; min(): Num; max(): Num }
class TokenField implements Expr {
  be: boolean; signed: boolean; bs: number; be2: number; ys: number; ye: number; sh: number;
  constructor(a: any[]) { this.be = a[A.BIGENDIAN]; this.signed = a[A.SIGNBIT]; this.bs = a[A.STARTBIT]; this.be2 = a[A.ENDBIT]; this.ys = a[A.STARTBYTE]; this.ye = a[A.ENDBYTE]; this.sh = a[A.SHIFT]; }
  ev(w: Walker): Num {
    const n = this.ye - this.ys + 1, buf = w.ctx.buf, base = w.point.offset + this.ys, width = this.be2 - this.bs + 1;
    if (n <= 4) {
      let v = 0;
      if (this.be) for (let i = 0; i < n; i++) v = v * 256 + (buf[base + i] ?? 0);
      else for (let i = n - 1; i >= 0; i--) v = v * 256 + (buf[base + i] ?? 0);
      if (this.sh) v = Math.floor(v / 2 ** this.sh);
      if (width < 32) v = v % 2 ** width;
      if (this.signed && v >= 2 ** (width - 1)) v -= 2 ** width;
      return v;
    }
    let v = 0n;
    if (this.be) for (let i = 0; i < n; i++) v = (v << 8n) | B(buf[base + i] ?? 0);
    else for (let i = n - 1; i >= 0; i--) v = (v << 8n) | B(buf[base + i] ?? 0);
    v >>= B(this.sh);
    return safe(this.signed ? BigInt.asIntN(width, v) : BigInt.asUintN(width, v));
  }
  min() { return 0; }
  max() { return 2 ** Math.min(52, this.be2 - this.bs + 1) - 1; }
}
class ContextField implements Expr {
  signed: boolean; bs: number; be: number; ys: number; ye: number; sh: number;
  constructor(a: any[]) { this.signed = a[A.SIGNBIT]; this.bs = a[A.STARTBIT]; this.be = a[A.ENDBIT]; this.ys = a[A.STARTBYTE]; this.ye = a[A.ENDBYTE]; this.sh = a[A.SHIFT]; }
  ev(w: Walker): Num {
    let v = 0;
    for (let i = this.ys; i <= this.ye; i++) v = v * 256 + ((w.ctx.words[i >> 2] >>> (24 - 8 * (i & 3))) & 0xff);
    const width = this.be - this.bs + 1;
    v = Math.floor(v / 2 ** this.sh) % 2 ** width;
    if (this.signed && v >= 2 ** (width - 1)) v -= 2 ** width;
    return v;
  }
  min() { return 0; }
  max() { return 2 ** (this.be - this.bs + 1) - 1; }
}
class IntB implements Expr { v: Num; constructor(v: Num) { this.v = v; } ev() { return this.v; } min() { return this.v; } max() { return this.v; } }
class StartExp implements Expr { ev(w: Walker) { return safe(w.ctx.addr / w.ctx.ws); } min() { return 0; } max() { return 0; } }
class EndExp implements Expr { ev(w: Walker) { return safe(w.ctx.naddr / w.ctx.ws); } min() { return 0; } max() { return 0; } }
class Next2Exp implements Expr { ev(w: Walker) { return safe(w.ctx.n2addr() / w.ctx.ws); } min() { return 0; } max() { return 0; } }
class BinExp implements Expr {
  k: number; l: Expr; r: Expr;
  constructor(k: number, l: Expr, r: Expr) { this.k = k; this.l = l; this.r = r; }
  ev(w: Walker): Num {
    const a = this.l.ev(w), b = this.r.ev(w);
    switch (this.k) {
      case E.PLUS_EXP: return arith(a, b, (x, y) => x + y, (x, y) => x + y);
      case E.SUB_EXP: return arith(a, b, (x, y) => x - y, (x, y) => x - y);
      case E.MULT_EXP: return arith(a, b, (x, y) => x * y, (x, y) => x * y);
      case E.DIV_EXP: if (!Number(b)) return 0; return arith(a, b, (x, y) => Math.trunc(x / y), (x, y) => x / y);
      case E.LSHIFT_EXP: if (Number(b) >= 64) return 0; return arith(a, b, (x, y) => (y < 22 ? x * 2 ** y : Infinity), (x, y) => x << y);
      case E.RSHIFT_EXP: return arith(a, b, (x, y) => Math.floor(x / 2 ** y), (x, y) => x >> y);
      case E.AND_EXP: if (bits32(a) && bits32(b)) return (a as number) & (b as number); return safe(BigInt.asIntN(64, B(a) & B(b)));
      case E.OR_EXP: if (bits32(a) && bits32(b)) return (a as number) | (b as number); return safe(BigInt.asIntN(64, B(a) | B(b)));
      default: if (bits32(a) && bits32(b)) return (a as number) ^ (b as number); return safe(BigInt.asIntN(64, B(a) ^ B(b)));
    }
  }
  min() { return 0; }
  max() { return Number.MAX_SAFE_INTEGER; }
}
class UnExp implements Expr {
  k: number; u: Expr;
  constructor(k: number, u: Expr) { this.k = k; this.u = u; }
  ev(w: Walker): Num { const a = this.u.ev(w); return this.k === E.MINUS_EXP ? (typeof a === 'number' ? -a : safe(-a)) : typeof a === 'number' ? -a - 1 : safe(~a); }
  min() { return 0; }
  max() { return 0; }
}
class OperandExp implements Expr {
  index: number; table: number; ct: number; sla: Sleigh;
  constructor(a: any[], sla: Sleigh) { this.index = a[A.INDEX]; this.table = a[A.TABLE]; this.ct = a[A.CT]; this.sla = sla; }
  ev(w: Walker): Num {
    const ct = (this.sla.syms[this.table] as Subtable).ctors[this.ct];
    const sym = ct.operands[this.index];
    const e = sym.defexp ?? sym.triple?.patval;
    if (!e) return 0;
    let pt: State = w.point, depth = w.depth;
    while (pt.ct !== ct) { if (depth <= 0 || !pt.parent) return 0; depth--; pt = pt.parent; }
    const off = sym.base < 0 ? pt.offset + sym.reloff : pt.resolve[this.index]?.offset ?? pt.offset + sym.reloff;
    const nw = new Walker(w.ctx);
    nw.point = { ct, parent: null, resolve: [], offset: off, length: pt.length, hand: null };
    nw.depth = 0;
    return e.ev(nw);
  }
  min() { return 0; }
  max() { return 0; }
}

// ---------- Patterns ----------
/** A pattern of the decision tree; raw keeps its fixed bits (context and instruction) for the corrections of fixes.ts. */
export interface Pattern { match(w: Walker): boolean; raw?: { ctx?: PatBlock; ins?: PatBlock } }
export class PatBlock {
  off: number; nz: number; mask: number[] = []; val: number[] = [];
  constructor(a: any[]) { this.off = a[A.OFF]; this.nz = a[A.NONZERO]; }
  static of(off: number, nz: number, mask: number[], val: number[]): PatBlock { const b = new PatBlock([]); b.off = off; b.nz = nz; b.mask = mask; b.val = val; return b; }
  ins(w: Walker): boolean {
    if (this.nz <= 0) return this.nz === 0;
    const buf = w.ctx.buf;
    let p = w.point.offset + this.off;
    for (let i = 0; i < this.mask.length; i++, p += 4) {
      const d = ((buf[p] ?? 0) << 24) | ((buf[p + 1] ?? 0) << 16) | ((buf[p + 2] ?? 0) << 8) | (buf[p + 3] ?? 0);
      if (((d & this.mask[i]) ^ this.val[i]) !== 0) return false;
    }
    return true;
  }
  con(w: Walker): boolean {
    if (this.nz <= 0) return this.nz === 0;
    const words = w.ctx.words;
    let p = this.off;
    for (let i = 0; i < this.mask.length; i++, p += 4) {
      let d = 0;
      for (let k = 0; k < 4; k++) d = (d << 8) | (((words[(p + k) >> 2] ?? 0) >>> (24 - 8 * ((p + k) & 3))) & 0xff);
      if (((d & this.mask[i]) ^ this.val[i]) !== 0) return false;
    }
    return true;
  }
}

// ---------- Symbols ----------
interface Triple { kind: string; name: string; patval?: Expr }
class Operand { kind = 'operand'; name = ''; triple?: any; reloff = 0; base = -1; minlen = 0; code = false; index = 0; local?: Expr; defexp?: Expr; patval?: Expr }
class Subtable { kind = 'subtable'; name = ''; ctors: Ctor[] = []; tree!: Decision }
interface TplConst { t: number; v: Num; s: number; plus: number; space: number }
interface TplVn { sp: TplConst; of: TplConst; sz: TplConst }
interface TplOp { op: number; out: TplVn | null; in: TplVn[] }
interface TplHandle { space: TplConst; size: TplConst; ptrspace: TplConst; ptroffset: TplConst; ptrsize: TplConst; tspace: TplConst; toffset: TplConst }
interface Tpl { delay: number; labels: number; result: TplHandle | null; ops: TplOp[] }
interface CtxOp { num: number; shift: number; mask: number; exp?: Expr; sym?: any; flow?: boolean }
class Ctor {
  parent!: Subtable; first = 0; minlen = 0; line = 0; operands: Operand[] = []; pieces: (string | number)[] = []; ctx: CtxOp[] = [];
  tpl: Tpl | null = null; named: (Tpl | undefined)[] = []; flowthru = -1;
  /** Correction of the printed text (mnemonic, operands) where the grammar's text loses or misstates something. */
  retext: ((mnemonic: string, body: string, w: Walker) => [string, string]) | null = null;
}
/** An operand that is an immediate: fields of an instruction ([lowest bit, number of bits], from the most significant), for
 * the corrections of fixes.ts. be: the bytes of the instruction (f.len of them, 4 by default) come most significant first. */
export function fieldOperand(name: string, index: number, parts: [number, number][], f: FieldForm = {}, be = false): Operand {
  const at = (byte: number) => (be ? (f.len ?? 4) - 1 - byte : byte);
  const field = ([lo, n]: [number, number], signed: boolean): Expr => { const a: any[] = []; a[A.BIGENDIAN] = be; a[A.SIGNBIT] = signed; a[A.STARTBIT] = lo; a[A.ENDBIT] = lo + n - 1; a[A.STARTBYTE] = at(be ? (lo + n - 1) >> 3 : lo >> 3); a[A.ENDBYTE] = at(be ? lo >> 3 : (lo + n - 1) >> 3); a[A.SHIFT] = lo & 7; return new TokenField(a); };
  const context = ([first, n]: [number, number], signed: boolean): Expr => { const a: any[] = [], last = first + n - 1; a[A.SIGNBIT] = signed; a[A.STARTBIT] = first; a[A.ENDBIT] = last; a[A.STARTBYTE] = first >> 3; a[A.ENDBYTE] = last >> 3; a[A.SHIFT] = 7 - (last & 7); return new ContextField(a); };
  const part = (i: number): Expr => (i < (f.ctx ?? 0) ? context : field)(parts[i], !i && !!f.signed);
  let e: Expr = part(0);
  for (let i = 1; i < parts.length; i++) e = new BinExp(E.OR_EXP, new BinExp(E.LSHIFT_EXP, e, new IntB(parts[i][1])), part(i));
  if (f.shift) e = new BinExp(E.LSHIFT_EXP, e, new IntB(f.shift));
  if (f.plus) e = new BinExp(E.PLUS_EXP, e, new IntB(f.plus));
  if (f.rel) e = new BinExp(E.PLUS_EXP, new StartExp(), e);
  const o = new Operand(); o.name = name; o.index = index; o.defexp = e; return o;
}
/** Pattern from fixed bits, for the corrections of fixes.ts. */
export function makePattern(ctx: PatBlock | null, ins: PatBlock | null): Pattern { return { match: (w) => (!ctx || ctx.con(w)) && (!ins || ins.ins(w)), raw: { ctx: ctx ?? undefined, ins: ins ?? undefined } }; }
class Decision { ctxd = false; start = 0; size = 0; list: { p: Pattern; ct: Ctor }[] = []; kids: Decision[] = []; }

interface Handle { space: number; size: number; offSpace: number; off: bigint; offSize: number; tSpace: number; tOff: bigint }
interface State { ct: Ctor | null; parent: State | null; resolve: State[]; offset: number; length: number; hand: Handle | null }

class ParserCtx {
  sla: Sleigh; addr: bigint; naddr = 0n; buf: Uint8Array; words: Uint32Array; root!: State; delay = 0; ws: bigint; len = 0;
  commits: { sym: any; num: number; mask: number; value: number; flow: boolean; point: State }[] = [];
  next2?: bigint; fetch: Fetch;
  constructor(sla: Sleigh, addr: bigint, buf: Uint8Array, words: Uint32Array, fetch: Fetch) { this.sla = sla; this.addr = addr; this.buf = buf; this.words = words; this.fetch = fetch; this.ws = B(sla.codeSpace.wordsize); }
  n2addr(): bigint {
    if (this.next2 === undefined) { try { this.next2 = this.naddr + B(this.sla.parse(this.naddr, this.words, this.fetch).len); } catch { this.next2 = this.naddr; } }
    return this.next2;
  }
}
export class Walker {
  ctx: ParserCtx; point!: State; depth = 0; crumbs: number[] = [0];
  constructor(ctx: ParserCtx) { this.ctx = ctx; }
  base() { this.point = this.ctx.root; this.depth = 0; this.crumbs = [0]; }
  push(i: number) { this.crumbs[this.depth++] = i + 1; this.point = this.point.resolve[i]; this.crumbs[this.depth] = 0; }
  pop() { this.point = this.point.parent!; this.depth--; }
}

/** Reads code. itab: address of the table whose instructions nds.exec.it executes (register uitb of the Andes processors). */
export interface Fetch { (addr: bigint, len: number): Uint8Array | null; readonly itab?: bigint }

const mask64 = (size: number) => (size >= 8 ? 0xffffffffffffffffn : (1n << B(size * 8)) - 1n);
const T = { REAL: 1, SPACEID: 3, HANDLE: 4, RELATIVE: 31, START: 80, NEXT: 81, NEXT2: 82, CURSPACE: 83, CURSPACE_SIZE: 84, FLOWREF: 85, FLOWREF_SIZE: 86, FLOWDEST: 87, FLOWDEST_SIZE: 88 };

export class Sleigh {
  readonly lang: Language;
  spaces: Space[] = [{ name: 'const', index: 0, size: 8, wordsize: 1, bigEndian: false, kind: 'const' }];
  codeSpace!: Space; uniqueSpace = 0; registerSpace = -1;
  bigEndian = false; align = 1; uniqBase = 0; uniqMask = 0;
  syms: any[] = [];
  userops: string[] = [];
  /** Corrections of the published grammar applied at loading (fixes.ts). */
  fixes: string[] = [];
  registers = new Map<string, RegisterInfo>();
  regByLoc = new Map<string, string>();
  ctxVars = new Map<string, { word: number; shift: number; mask: number; flow: boolean; startbit: number; endbit: number }>();
  defaultCtx: Uint32Array = new Uint32Array(2);
  /** Registers with a value imposed by the pspec (e.g. DF=0). */
  tracked: { reg: string; val: bigint }[] = [];
  pc = '';
  #root!: Subtable;

  constructor(lang: Language, sla: Uint8Array, pspec: string) {
    this.lang = lang;
    this.#load(new SlaReader(sla));
    this.#applyPspec(pspec);
  }
  static #cache = new Map<string, Sleigh>();
  static get(langId: string): Sleigh {
    let s = Sleigh.#cache.get(langId);
    if (!s) {
      const l = language(langId);
      const d = join(enginesDir(), 'sleigh');
      s = new Sleigh(l, readFileSync(join(d, l.sla)), readFileSync(join(d, l.pspec), 'utf8'));
      Sleigh.#cache.set(langId, s);
    }
    return s;
  }

  // ---------- Loading the .sla ----------
  #load(r: SlaReader) {
    r.open();
    const a = r.attrs();
    this.bigEndian = a[A.BIGENDIAN]; this.align = a[A.ALIGN]; this.uniqBase = Number(a[A.UNIQBASE]); this.uniqMask = Number(a[A.UNIQMASK] ?? 0);
    r.skip(); // source files
    r.open();
    const def = r.attrs()[A.DEFAULTSPACE];
    while (r.peek()) {
      const e = r.open(), x = r.attrs();
      r.close();
      const sp: Space = { name: x[A.NAME], index: x[A.INDEX], size: x[A.SIZE], wordsize: x[A.WORDSIZE] ?? 1, bigEndian: x[A.BIGENDIAN], kind: e === E.SPACE_UNIQUE ? 'unique' : e === E.SPACE_OTHER ? 'other' : 'proc' };
      this.spaces[sp.index] = sp;
      if (sp.kind === 'unique') this.uniqueSpace = sp.index;
      if (sp.name === 'register') this.registerSpace = sp.index;
      if (sp.name === def) this.codeSpace = sp;
    }
    r.close();
    r.open(); r.attrs(); // symbol_table
    while (r.peek() === E.SCOPE) r.skip();
    // Pass 1: headers
    const KIND: Record<number, string> = { [E.USEROP_HEAD]: 'userop', [E.EPSILON_SYM_HEAD]: 'epsilon', [E.VALUE_SYM_HEAD]: 'value', [E.VALUEMAP_SYM_HEAD]: 'valuemap', [E.NAME_SYM_HEAD]: 'name', [E.VARNODE_SYM_HEAD]: 'varnode', [E.CONTEXT_SYM_HEAD]: 'context', [E.VARLIST_SYM_HEAD]: 'varlist', [E.OPERAND_SYM_HEAD]: 'operand', [E.START_SYM_HEAD]: 'start', [E.END_SYM_HEAD]: 'end', [E.NEXT2_SYM_HEAD]: 'next2', [E.SUBTABLE_SYM_HEAD]: 'subtable' };
    const scopeOf: number[] = [];
    for (;;) {
      const e = r.peek();
      if (!(e in KIND)) break;
      r.open();
      const x = r.attrs();
      r.close();
      const k = KIND[e];
      const s: any = k === 'operand' ? new Operand() : k === 'subtable' ? new Subtable() : { kind: k };
      s.name = x[A.NAME];
      this.syms[x[A.ID]] = s;
      scopeOf[x[A.ID]] = x[A.SCOPE];
      if (k === 'subtable' && s.name === 'instruction' && x[A.SCOPE] === 0) this.#root = s;
    }
    // Pass 2: bodies
    while (r.peek()) this.#symbol(r, scopeOf);
    r.close();
    fixSymbols(this.syms, this.lang.sla, this);
    // Register: name by exact location
    for (const reg of this.registers.values()) this.regByLoc.set(`${reg.space}:${reg.off}:${reg.size}`, reg.name);
  }

  #expr(r: SlaReader): Expr {
    const e = r.open(), a = r.attrs();
    let x: Expr;
    switch (e) {
      case E.TOKENFIELD: x = new TokenField(a); break;
      case E.CONTEXTFIELD: x = new ContextField(a); break;
      case E.INTB: x = new IntB(a[A.VAL]); break;
      case E.START_EXP: x = new StartExp(); break;
      case E.END_EXP: x = new EndExp(); break;
      case E.NEXT2_EXP: x = new Next2Exp(); break;
      case E.OPERAND_EXP: x = new OperandExp(a, this); break;
      case E.MINUS_EXP: case E.NOT_EXP: x = new UnExp(e, this.#expr(r)); break;
      default: { const l = this.#expr(r); x = new BinExp(e, l, this.#expr(r)); }
    }
    r.close();
    return x;
  }

  #const(r: SlaReader): TplConst {
    const t = r.open(), a = r.attrs();
    r.close();
    return { t, v: a[A.VAL] ?? 0, s: a[A.S] ?? 0, plus: Number(a[A.PLUS] ?? 0), space: a[A.SPACE] ?? 0 };
  }
  #vn(r: SlaReader): TplVn { r.open(); r.attrs(); const sp = this.#const(r), of = this.#const(r), sz = this.#const(r); r.close(); return { sp, of, sz }; }
  #tpl(r: SlaReader): { section: number; tpl: Tpl } {
    r.open();
    const a = r.attrs();
    const tpl: Tpl = { delay: a[A.DELAY] ?? 0, labels: a[A.LABELS] ?? 0, result: null, ops: [] };
    if (r.peek() === E.NULL) r.skip();
    else {
      r.open(); r.attrs();
      tpl.result = { space: this.#const(r), size: this.#const(r), ptrspace: this.#const(r), ptroffset: this.#const(r), ptrsize: this.#const(r), tspace: this.#const(r), toffset: this.#const(r) };
      r.close();
    }
    while (r.peek()) {
      r.open();
      const o: TplOp = { op: r.attrs()[A.CODE], out: null, in: [] };
      if (r.peek() === E.NULL) r.skip(); else o.out = this.#vn(r);
      while (r.peek()) o.in.push(this.#vn(r));
      r.close();
      tpl.ops.push(o);
    }
    r.close();
    return { section: a[A.SECTION] ?? -1, tpl };
  }
  #block(r: SlaReader): PatBlock {
    r.open();
    const b = new PatBlock(r.attrs());
    while (r.peek()) { r.open(); const m = r.attrs(); b.mask.push(Number(m[A.MASK]) | 0); b.val.push(Number(m[A.VAL]) | 0); r.close(); }
    r.close();
    return b;
  }
  #pattern(r: SlaReader): Pattern {
    const e = r.open();
    r.attrs();
    let p: Pattern;
    if (e === E.INSTRUCT_PAT) { const b = this.#block(r); p = { match: (w) => b.ins(w), raw: { ins: b } }; }
    else if (e === E.CONTEXT_PAT) { const b = this.#block(r); p = { match: (w) => b.con(w), raw: { ctx: b } }; }
    else if (e === E.COMBINE_PAT) { const c = this.#pattern(r), i = this.#pattern(r); p = { match: (w) => c.match(w) && i.match(w), raw: { ctx: c.raw?.ctx, ins: i.raw?.ins } }; }
    else { const l: Pattern[] = []; while (r.peek()) l.push(this.#pattern(r)); p = { match: (w) => l.some((x) => x.match(w)) }; }
    r.close();
    return p;
  }
  #decision(r: SlaReader, sub: Subtable): Decision {
    r.open();
    const a = r.attrs(), d = new Decision();
    d.ctxd = a[A.CONTEXT]; d.start = a[A.STARTBIT]; d.size = a[A.SIZE];
    while (r.peek()) {
      if (r.peek() === E.PAIR) { r.open(); const id = r.attrs()[A.ID]; const p = this.#pattern(r); r.close(); d.list.push({ p, ct: sub.ctors[id] }); }
      else d.kids.push(this.#decision(r, sub));
    }
    r.close();
    return d;
  }
  #ctor(r: SlaReader, sub: Subtable): Ctor {
    r.open();
    const a = r.attrs(), c = new Ctor();
    c.parent = sub; c.first = a[A.FIRST]; c.minlen = a[A.LENGTH]; c.line = a[A.LINE];
    for (let e = r.peek(); e; e = r.peek()) {
      if (e === E.OPER) { r.open(); c.operands.push(this.syms[r.attrs()[A.ID]]); r.close(); }
      else if (e === E.PRINT) { r.open(); c.pieces.push(r.attrs()[A.PIECE]); r.close(); }
      else if (e === E.OPPRINT) { r.open(); c.pieces.push(r.attrs()[A.ID]); r.close(); }
      else if (e === E.CONTEXT_OP) { r.open(); const x = r.attrs(); c.ctx.push({ num: x[A.I], shift: x[A.SHIFT], mask: Number(x[A.MASK]) >>> 0, exp: this.#expr(r) }); r.close(); }
      else if (e === E.COMMIT) { r.open(); const x = r.attrs(); c.ctx.push({ num: x[A.NUMBER], shift: 0, mask: Number(x[A.MASK]) >>> 0, sym: this.syms[x[A.ID]], flow: x[A.FLOW] }); r.close(); }
      else { const { section, tpl } = this.#tpl(r); if (section < 0) c.tpl = tpl; else c.named[section] = tpl; }
    }
    r.close();
    if (c.pieces.length === 1 && typeof c.pieces[0] === 'number') c.flowthru = c.pieces[0];
    // Some grammars describe “halt” as a jump to itself: what follows runs once an interrupt has come
    if (typeof c.pieces[0] === 'string' && /^(halt|hlt)$/i.test(c.pieces[0]) && c.tpl?.ops.length === 1 && c.tpl.ops[0].op === OP.BRANCH) c.tpl.ops.length = 0;
    return c;
  }
  #symbol(r: SlaReader, scopeOf: number[]) {
    const e = r.open(), a = r.attrs(), id = a[A.ID], s = this.syms[id];
    switch (e) {
      case E.USEROP: this.userops[a[A.INDEX]] = s.name; break;
      case E.VALUE_SYM: s.patval = this.#expr(r); break;
      case E.VALUEMAP_SYM: s.patval = this.#expr(r); s.table = []; while (r.peek()) { r.open(); s.table.push(r.attrs()[A.VAL]); r.close(); } break;
      case E.NAME_SYM: s.patval = this.#expr(r); s.table = []; while (r.peek()) { r.open(); const n = r.attrs()[A.NAME]; s.table.push(n === '_' || n === '\t' ? undefined : n); r.close(); } break;
      case E.VARNODE_SYM:
        s.space = a[A.SPACE]; s.off = B(a[A.OFF]); s.size = a[A.SIZE];
        if (scopeOf[id] === 0) this.registers.set(s.name, { name: s.name, space: s.space, off: Number(s.off), size: s.size });
        break;
      case E.CONTEXT_SYM: {
        s.flow = a[A.FLOW]; s.vn = a[A.VARNODE]; s.low = a[A.LOW]; s.high = a[A.HIGH];
        s.patval = this.#expr(r);
        const f = s.patval as ContextField, word = f.bs >> 5, sb = f.bs & 31, eb = f.be - 32 * word;
        if (scopeOf[id] === 0) this.ctxVars.set(s.name, { word, shift: 31 - eb, mask: eb - sb >= 31 ? 0xffffffff : (1 << (eb - sb + 1)) - 1, flow: !!s.flow, startbit: f.bs, endbit: f.be });
        break;
      }
      case E.VARLIST_SYM: s.patval = this.#expr(r); s.table = []; while (r.peek()) { const x = r.open(), v = r.attrs(); r.close(); s.table.push(x === E.VAR ? this.syms[v[A.ID]] : undefined); } break;
      case E.OPERAND_SYM:
        s.index = a[A.INDEX]; s.reloff = a[A.OFF]; s.base = a[A.BASE]; s.minlen = a[A.MINLEN]; s.code = !!a[A.CODE];
        if (a[A.SUBSYM] !== undefined) s.triple = this.syms[a[A.SUBSYM]];
        s.local = this.#expr(r); s.patval = s.local;
        if (r.peek()) s.defexp = this.#expr(r);
        break;
      case E.SUBTABLE_SYM:
        while (r.peek()) { if (r.peek() === E.CONSTRUCTOR) s.ctors.push(this.#ctor(r, s)); else s.tree = this.#decision(r, s); }
        break;
    }
    r.close();
  }

  #applyPspec(xml: string) {
    let words = 1;
    for (const v of this.ctxVars.values()) words = Math.max(words, v.word + 1);
    this.defaultCtx = new Uint32Array(words);
    const root = parseXml(xml);
    this.pc = child(root, 'programcounter')?.attrs.register ?? '';
    const cd = child(root, 'context_data');
    for (const cs of childrenOf(cd, 'context_set')) for (const s of childrenOf(cs, 'set')) this.setCtx(this.defaultCtx, s.attrs.name, Number(s.attrs.val));
    for (const ts of childrenOf(cd, 'tracked_set')) for (const s of childrenOf(ts, 'set')) this.tracked.push({ reg: s.attrs.name, val: BigInt(s.attrs.val) });
  }
  setCtx(words: Uint32Array, name: string, val: number) {
    const v = this.ctxVars.get(name);
    if (!v) return;
    words[v.word] = ((words[v.word] & ~(v.mask << v.shift)) | ((val & v.mask) << v.shift)) >>> 0;
  }
  getCtx(words: Uint32Array, name: string): number { const v = this.ctxVars.get(name); return v ? (words[v.word] >>> v.shift) & v.mask : 0; }
  field(name: string, index: number, parts: [number, number][], f?: FieldForm): Operand { return fieldOperand(name, index, parts, f, this.bigEndian); }
  /** Pattern from fixed bits (blocks as in the .sla): for the corrections of fixes.ts. */
  pattern(ctx: { off: number; nz: number; mask: number[]; val: number[] } | null, ins: { off: number; nz: number; mask: number[]; val: number[] } | null): Pattern {
    const b = (r: typeof ctx) => (r ? PatBlock.of(r.off, r.nz, r.mask, r.val) : null);
    return makePattern(b(ctx), b(ins));
  }
  /** Default context, possibly modified (e.g. { TMode: 1 }). */
  context(over: Record<string, number> = {}): Uint32Array { const w = this.defaultCtx.slice(); for (const [k, v] of Object.entries(over)) this.setCtx(w, k, v); return w; }

  // ---------- Instruction analysis ----------
  #resolveSub(sub: Subtable, w: Walker): Ctor {
    let d = sub.tree;
    if (!d) throw new DecodeError('empty table');
    while (d.size) {
      let v: number;
      if (d.ctxd) {
        const i = d.start >> 5, bo = d.start & 31;
        v = ((w.ctx.words[i] << bo) >>> 0) >>> (32 - d.size);
        const rem = d.size - 32 + bo;
        if (rem > 0 && i + 1 < w.ctx.words.length) v = (v | (w.ctx.words[i + 1] >>> (32 - rem))) >>> 0;
      } else {
        const buf = w.ctx.buf;
        let p = w.point.offset + (d.start >> 3);
        const sb = d.start & 7, nb = ((sb + d.size - 1) >> 3) + 1;
        if (nb <= 4) {
          let x = 0;
          for (let i = 0; i < nb; i++) x = (x << 8) | (buf[p++] ?? 0);
          v = ((x << ((4 - nb) * 8 + sb)) >>> 0) >>> (32 - d.size);
        } else {
          let x = 0n;
          for (let i = 0; i < nb; i++) x = (x << 8n) | B(buf[p++] ?? 0);
          v = Number(BigInt.asUintN(d.size, x >> B(nb * 8 - sb - d.size)));
        }
      }
      d = d.kids[v];
      if (!d) throw new DecodeError('invalid instruction');
    }
    for (const { p, ct } of d.list) if (p.match(w)) return ct;
    throw new DecodeError('invalid instruction');
  }
  #resolveTriple(t: any, w: Walker): Ctor | null {
    switch (t.kind) {
      case 'subtable': return this.#resolveSub(t, w);
      case 'valuemap': { const i = Number(t.patval.ev(w)); if (i < 0 || i >= t.table.length || t.table[i] === 0xbadbeef) throw new DecodeError('value outside the table'); return null; }
      case 'name': case 'varlist': { const i = Number(t.patval.ev(w)); if (i < 0 || i >= t.table.length || t.table[i] === undefined) throw new DecodeError('value outside the table'); return null; }
      default: return null;
    }
  }
  #applyCtx(ct: Ctor, w: Walker) {
    for (const c of ct.ctx) {
      if (c.exp) {
        const v = Number(BigInt.asUintN(32, B(c.exp.ev(w)) << B(c.shift)));
        w.ctx.words[c.num] = ((w.ctx.words[c.num] & ~c.mask) | (v & c.mask)) >>> 0;
        // The value is the one of this moment: the grammar may put the field back right after (branches of the PA-RISC)
      } else w.ctx.commits.push({ sym: c.sym, num: c.num, mask: c.mask, value: (w.ctx.words[c.num] & c.mask) >>> 0, flow: !!c.flow, point: w.point });
    }
  }
  parse(addr: bigint, ctxWords: Uint32Array, fetch: Fetch): ParserCtx {
    const buf = fetch(addr, 16);
    if (!buf || !buf.length) throw new DecodeError('memory missing');
    const pc = new ParserCtx(this, addr, buf, ctxWords.slice(), fetch);
    const w = new Walker(pc);
    const mk = (parent: State | null): State => ({ ct: null, parent, resolve: [], offset: 0, length: 0, hand: null });
    pc.root = mk(null);
    w.base();
    const ct0 = this.#resolveSub(this.#root, w);
    w.point.ct = ct0;
    this.#applyCtx(ct0, w);
    let guard = 0;
    while (w.point) {
      if (++guard > 400) throw new DecodeError('excessive recursion');
      const ct = w.point.ct!;
      let oper = w.crumbs[w.depth];
      const n = ct.operands.length;
      let descended = false;
      while (oper < n) {
        const sym = ct.operands[oper];
        const off = (sym.base < 0 ? w.point.offset : w.point.resolve[sym.base].offset + w.point.resolve[sym.base].length) + sym.reloff;
        const st = mk(w.point);
        w.point.resolve[oper] = st;
        w.push(oper);
        st.offset = off;
        if (sym.triple) {
          const sub = this.#resolveTriple(sym.triple, w);
          if (sub) { st.ct = sub; this.#applyCtx(sub, w); descended = true; break; }
        }
        st.length = sym.minlen;
        w.pop();
        oper++;
      }
      if (descended) continue;
      let len = ct.minlen + w.point.offset;
      for (let i = 0; i < n; i++) { const s = w.point.resolve[i]; if (s.length + s.offset > len) len = s.length + s.offset; }
      w.point.length = len - w.point.offset;
      if (ct.tpl && ct.tpl.delay > 0) pc.delay = ct.tpl.delay;
      if (!w.point.parent) break;
      w.pop();
    }
    pc.len = pc.root.length;
    if (pc.len <= 0 || pc.len > buf.length) throw new DecodeError('invalid length');
    pc.naddr = addr + B(pc.len);
    return pc;
  }

  // ---------- Display ----------
  #hex(v: Num): string { return typeof v === 'bigint' ? (v < 0n ? '-0x' + (-v).toString(16) : '0x' + v.toString(16)) : v < 0 ? '-0x' + (-v).toString(16) : '0x' + v.toString(16); }
  #printTriple(t: any, w: Walker): string {
    switch (t.kind) {
      case 'varnode': return t.name;
      case 'value': case 'context': return this.#hex(t.patval.ev(w));
      case 'valuemap': return this.#hex(t.table[Number(t.patval.ev(w))] ?? 0);
      case 'name': return t.table[Number(t.patval.ev(w))] ?? '?';
      case 'varlist': return t.table[Number(t.patval.ev(w))]?.name ?? '?';
      case 'start': return this.#hex(safe(w.ctx.addr));
      case 'end': return this.#hex(safe(w.ctx.naddr));
      case 'next2': return this.#hex(safe(w.ctx.n2addr()));
      case 'epsilon': return '0';
      default: return '';
    }
  }
  #printOperand(op: Operand, i: number, w: Walker): string {
    w.push(i);
    let s = '';
    if (op.triple) {
      if (op.triple.kind === 'subtable') s = this.#printPieces(w.point.ct!, w, 0, w.point.ct!.pieces.length);
      else s = this.#printTriple(op.triple, w);
    } else if (op.defexp) s = this.#hex(op.defexp.ev(w));
    w.pop();
    return s;
  }
  #printPieces(ct: Ctor, w: Walker, from: number, to: number): string {
    let s = '';
    for (let i = from; i < to; i++) { const p = ct.pieces[i]; s += typeof p === 'string' ? p : this.#printOperand(ct.operands[p], p, w); }
    return s;
  }
  #print(pc: ParserCtx): { mnemonic: string; body: string } {
    const w = new Walker(pc);
    w.base();
    const descend = (): Ctor => {
      let ct = w.point.ct!;
      while (ct.flowthru >= 0 && ct.operands[ct.flowthru].triple?.kind === 'subtable') { w.push(ct.flowthru); ct = w.point.ct!; }
      return ct;
    };
    const ct = descend();
    const end = ct.first === -1 ? ct.pieces.length : ct.first;
    const mnemonic = this.#printPieces(ct, w, 0, end);
    const body = ct.first === -1 ? '' : this.#printPieces(ct, w, ct.first + 1, ct.pieces.length);
    if (ct.retext) { const [m, b] = ct.retext(mnemonic.trim(), body.trim(), w); return { mnemonic: m, body: b }; }
    return { mnemonic: mnemonic.trim(), body: body.trim() };
  }

  // ---------- Semantics ----------
  #resolveHandles(pc: ParserCtx) {
    const w = new Walker(pc);
    w.base();
    const mkh = (): Handle => ({ space: 0, size: 0, offSpace: -1, off: 0n, offSize: 0, tSpace: 0, tOff: 0n });
    pc.root.hand = mkh();
    for (;;) {
      const ct = w.point.ct!;
      let oper = w.crumbs[w.depth];
      let descended = false;
      while (oper < ct.operands.length) {
        const sym = ct.operands[oper];
        w.push(oper);
        w.point.hand = mkh();
        if (sym.triple) {
          if (sym.triple.kind === 'subtable') { descended = true; break; }
          this.#fixedHandle(sym.triple, w.point.hand, w);
        } else if (sym.defexp) {
          w.point.hand.off = BigInt.asUintN(64, B(sym.defexp.ev(w)));
        }
        w.pop();
        oper++;
      }
      if (descended) continue;
      if (ct.tpl?.result) this.#fixResult(ct.tpl.result, w.point.hand!, w);
      if (!w.point.parent) break;
      w.pop();
    }
  }
  #fixedHandle(t: any, h: Handle, w: Walker) {
    switch (t.kind) {
      case 'varnode': h.space = t.space; h.off = t.off; h.size = t.size; break;
      case 'value': case 'context': h.off = BigInt.asUintN(64, B(t.patval.ev(w))); break;
      case 'valuemap': h.off = BigInt.asUintN(64, B(t.table[Number(t.patval.ev(w))])); break;
      case 'name': h.off = BigInt.asUintN(64, B(t.patval.ev(w))); break;
      case 'varlist': { const v = t.table[Number(t.patval.ev(w))]; h.space = v.space; h.off = v.off; h.size = v.size; break; }
      case 'start': h.space = this.codeSpace.index; h.off = w.ctx.addr; h.size = this.codeSpace.size; break;
      case 'end': h.space = this.codeSpace.index; h.off = w.ctx.naddr; h.size = this.codeSpace.size; break;
      case 'next2': h.space = this.codeSpace.index; h.off = w.ctx.n2addr(); h.size = this.codeSpace.size; break;
      case 'operand': { const x = w.point.parent?.resolve[t.index]?.hand; if (x) Object.assign(h, x); break; }
    }
  }
  #wrap(sp: number, v: bigint): bigint { const s = this.spaces[sp]; if (!s || s.kind === 'const') return BigInt.asUintN(64, v); return s.size >= 8 ? BigInt.asUintN(64, v) : BigInt.asUintN(s.size * 8, v) ; }
  #fix(c: TplConst, w: Walker): bigint {
    switch (c.t) {
      case T.REAL: case T.RELATIVE: return B(c.v);
      case T.HANDLE: {
        const h = w.point.resolve[c.v as number].hand!;
        switch (c.s) {
          case 0: return B(h.offSpace < 0 ? h.space : h.tSpace);
          case 1: return h.offSpace < 0 ? h.off : h.tOff;
          case 2: return B(h.size);
          default: {
            const base = h.offSpace < 0 ? h.off : h.tOff;
            if (h.space !== 0) return base + B(c.plus & 0xffff);
            return base >> B(8 * (c.plus >>> 16));
          }
        }
      }
      case T.START: return w.ctx.addr;
      case T.NEXT: return w.ctx.naddr;
      case T.NEXT2: return w.ctx.n2addr();
      case T.CURSPACE: return B(this.codeSpace.index);
      case T.CURSPACE_SIZE: return B(this.codeSpace.size);
      case T.SPACEID: return B(c.space);
      case T.FLOWREF: case T.FLOWDEST: return w.ctx.addr;
      case T.FLOWREF_SIZE: case T.FLOWDEST_SIZE: return B(this.codeSpace.size);
      default: throw new DecodeError('unknown SLEIGH constant');
    }
  }
  #fixSpace(c: TplConst, w: Walker): number {
    switch (c.t) {
      case T.HANDLE: { const h = w.point.resolve[c.v as number].hand!; return h.offSpace < 0 ? h.space : h.tSpace; }
      case T.SPACEID: return c.space;
      default: return this.codeSpace.index;
    }
  }
  #fixResult(r: TplHandle, h: Handle, w: Walker) {
    if (r.ptrspace.t === T.REAL) {
      if (r.space.t === T.HANDLE) h.space = w.point.resolve[r.space.v as number].hand!.space; else h.space = this.#fixSpace(r.space, w);
      h.size = Number(this.#fix(r.size, w));
      if (r.ptroffset.t === T.HANDLE) {
        const o = w.point.resolve[r.ptroffset.v as number].hand!;
        h.offSpace = o.offSpace; h.off = o.off; h.offSize = o.offSize; h.tSpace = o.tSpace; h.tOff = o.tOff;
        if (r.ptroffset.s === 3) h.off = this.#fix(r.ptroffset, w);
      } else { h.offSpace = -1; h.off = this.#wrap(h.space, this.#fix(r.ptroffset, w)); }
    } else {
      h.space = this.#fixSpace(r.space, w);
      h.size = Number(this.#fix(r.size, w));
      h.off = this.#fix(r.ptroffset, w);
      h.offSpace = this.#fixSpace(r.ptrspace, w);
      if (h.offSpace === 0) { h.offSpace = -1; h.off = this.#wrap(h.space, h.off * B(this.spaces[h.space]?.wordsize ?? 1)); }
      else { h.offSize = Number(this.#fix(r.ptrsize, w)); h.tSpace = this.#fixSpace(r.tspace, w); h.tOff = this.#fix(r.toffset, w); }
    }
  }

  #build(pc: ParserCtx, get: (a: bigint) => ParserCtx): PcodeOp[] {
    const out: PcodeOp[] = [];
    const labels: number[] = [];
    const refs: { i: number; vn: Varnode }[] = [];
    let labelBase = 0, labelCount = 0, uniqOff = this.uniqMask ? B((Number(pc.addr & B(this.uniqMask))) * 256) : 0n;
    let w = new Walker(pc);
    w.base();
    const loc = (v: TplVn): Varnode => {
      const space = this.#fixSpace(v.sp, w), size = Number(this.#fix(v.sz, w));
      let off = this.#fix(v.of, w);
      if (space === 0) off = BigInt.asUintN(64, off) & mask64(size);
      else if (space === this.uniqueSpace) off |= uniqOff;
      else off = this.#wrap(space, off);
      return { space, off, size };
    };
    const dyn = (v: TplVn): Handle | null => { if (v.of.t !== T.HANDLE) return null; const h = w.point.resolve[v.of.v as number].hand!; return h.offSpace >= 0 ? h : null; };
    const ptr = (h: Handle): Varnode => {
      let off = h.off;
      if (h.offSpace === 0) off &= mask64(h.offSize);
      else if (h.offSpace === this.uniqueSpace) off |= uniqOff;
      else off = this.#wrap(h.offSpace, off);
      return { space: h.offSpace, off, size: h.offSize };
    };
    const ptrAdd = (v: TplVn, p: Varnode): Varnode => {
      const plus = v.of.s === 3 ? v.of.plus & 0xffff : 0;
      if (!plus) return p;
      const t: Varnode = { space: this.uniqueSpace, off: B(this.uniqBase + 0x100), size: p.size };
      out.push({ op: OP.INT_ADD, out: t, in: [p, { space: 0, off: B(plus), size: p.size }] });
      return t;
    };
    const dump = (o: TplOp) => {
      const ins: Varnode[] = [];
      for (const v of o.in) {
        const h = dyn(v), l = loc(v);
        // Computed constant (masks of the PowerPC): what the constant space holds at an address is this address
        if (h && h.space === 0) { const p = ptrAdd(v, ptr(h)); out.push(p.size === l.size ? { op: OP.COPY, out: l, in: [p] } : p.size < l.size ? { op: OP.INT_ZEXT, out: l, in: [p] } : { op: OP.SUBPIECE, out: l, in: [p, { space: 0, off: 0n, size: 4 }] }); }
        else if (h) out.push({ op: OP.LOAD, out: l, in: [{ space: 0, off: B(h.space), size: 8 }, ptrAdd(v, ptr(h))] });
        ins.push(l);
      }
      const op: PcodeOp = { op: o.op, in: ins };
      if (ins.length && o.in[0].of.t === T.RELATIVE) { ins[0] = { ...ins[0], off: ins[0].off + B(labelBase) }; refs.push({ i: out.length, vn: ins[0] }); }
      out.push(op);
      if (o.out) {
        const h = dyn(o.out), l = loc(o.out);
        op.out = l;
        if (h) out.push({ op: OP.STORE, in: [{ space: 0, off: B(h.space), size: 8 }, ptrAdd(o.out, ptr(h)), l] });
      }
    };
    const buildEmpty = (ct: Ctor, sec: number) => {
      for (let i = 0; i < ct.operands.length; i++) {
        if (ct.operands[i].triple?.kind !== 'subtable') continue;
        w.push(i);
        const t = w.point.ct!.named[sec];
        if (t) build(t, sec); else buildEmpty(w.point.ct!, sec);
        w.pop();
      }
    };
    const build = (tpl: Tpl | null | undefined, sec: number) => {
      if (!tpl) { out.push({ op: OP.CALLOTHER, in: [{ space: 0, off: 0xffffffffn, size: 4 }] }); return; }
      const old = labelBase;
      labelBase = labelCount;
      labelCount += tpl.labels;
      for (const o of tpl.ops) {
        switch (o.op) {
          case OP.BUILD: {
            const i = Number(o.in[0].of.v);
            if (w.point.ct!.operands[i].triple?.kind !== 'subtable') break;
            w.push(i);
            const ct = w.point.ct!;
            if (sec >= 0) { const t = ct.named[sec]; if (t) build(t, sec); else buildEmpty(ct, sec); } else build(ct.tpl, -1);
            w.pop();
            break;
          }
          case OP.DELAY_SLOT: {
            const sw = w, su = uniqOff;
            let fall = w.ctx.len, bytes = 0;
            do {
              const na = sw.ctx.addr + B(fall);
              uniqOff = this.uniqMask ? B(Number(na & B(this.uniqMask)) * 256) : 0n;
              const p = get(na);
              w = new Walker(p);
              w.base();
              build(w.point.ct!.tpl, -1);
              fall += p.len; bytes += p.len;
            } while (bytes < sw.ctx.delay);
            w = sw; uniqOff = su;
            break;
          }
          case OP.LABEL: labels[Number(o.in[0].of.v) + labelBase] = out.length; break;
          case OP.CROSSBUILD: {
            const s = Number(o.in[1].of.v), a = this.#fix(o.in[0].of, w);
            const sw = w, su = uniqOff;
            uniqOff = this.uniqMask ? B(Number(a & B(this.uniqMask)) * 256) : 0n;
            const p = get(a);
            w = new Walker(p);
            w.base();
            const t = w.point.ct!.named[s];
            if (t) build(t, s); else buildEmpty(w.point.ct!, s);
            w = sw; uniqOff = su;
            break;
          }
          default: dump(o);
        }
      }
      labelBase = old;
    };
    build(pc.root.ct!.tpl, -1);
    for (const { i, vn } of refs) vn.off = BigInt.asUintN(vn.size * 8, B((labels[Number(vn.off)] ?? 0) - i));
    return out;
  }

  // ---------- API ----------
  disasm(addr: bigint, fetch: Fetch, ctx: Uint32Array = this.defaultCtx): Insn & { commits: Commit[] } {
    let pc: ParserCtx;
    try { pc = this.parse(addr, ctx, fetch); } catch (e) {
      const f = e instanceof DecodeError ? this.other() : null; if (!f) throw e;
      try { return { ...f.disasm(addr, fetch, f.defaultCtx), commits: [] }; } catch { throw e; }
    }
    let commits: Commit[] = [];
    if (pc.commits.length) { this.#resolveHandles(pc); commits = this.#commits(pc); }
    const text = this.#print(pc), l = this.#andes && pc.len === 2 ? this.#fromTable(pc, text, fetch) : null; if (l) { const { ops: _, ...i } = l; return i; }
    return { addr, len: pc.len, delay: pc.delay, ...text, commits };
  }
  get #andes(): boolean { return this.lang.id.includes('AndeStar'); }
  /** The instruction nds.exec.it takes from its table, executed where the 16-bit one is: next address two bytes further, and
   *  the target of a jal is in the same 2 MB. Null when it is another instruction or the table is not known. */
  #fromTable(pc: ParserCtx, text: { mnemonic: string; body: string }, fetch: Fetch): Lifted | null {
    if (fetch.itab === undefined || !/^nds\.n?exec\.it$/.test(text.mnemonic)) return null;
    const b = fetch(fetch.itab + B(text.body), 4); if (!b || b.length < 4 || (b[0] & 3) !== 3) return null; const addr = pc.addr, word = (b[0] | b[1] << 8 | b[2] << 16 | b[3] << 24) >>> 0;
    let l: Lifted; try { l = this.lift(addr, (a, n) => { const r = new Uint8Array(n), o = Number(a - addr); for (let i = 0; i < n; i++) r[i] = b[o + i] ?? 0; return r; }, pc.words, true, addr + 2n); } catch { return null; }
    if (l.len !== 4) return null;
    if ((word & 127) === 0x6f) {
      const to = addr >> 21n << 21n | B((word >>> 31) << 20 | (word >> 12 & 255) << 12 | (word >> 20 & 1) << 11 | (word >> 21 & 1023) << 1);
      for (const o of l.ops) if (o.op === OP.BRANCH || o.op === OP.CALL) o.in[0] = { ...o.in[0], off: to }; l.body = l.body.replace(/-?0x[0-9a-f]+$|-?\d+$/i, `0x${to.toString(16)}`);
    }
    return { ...l, len: 2, word, by: `${text.mnemonic} ${text.body}` };
  }
  /** Context changes requested by the instruction. */
  #commits(pc: ParserCtx): Commit[] {
    const commits: Commit[] = [];
    for (const c of pc.commits) {
      let a: bigint;
      if (c.sym.kind === 'operand') { const h = c.point.resolve[c.sym.index]?.hand; if (!h) continue; a = h.space === 0 ? h.off * B(this.codeSpace.wordsize) : h.off; }
      else { const w = new Walker(pc); w.base(); const h: Handle = { space: 0, size: 0, offSpace: -1, off: 0n, offSize: 0, tSpace: 0, tOff: 0n }; this.#fixedHandle(c.sym, h, w); a = h.off; }
      commits.push({ addr: a, word: c.num, mask: c.mask, value: c.value, flow: c.flow });
    }
    return commits;
  }
  /** next: address of the next instruction, when it is not right after this one. */
  lift(addr: bigint, fetch: Fetch, ctx: Uint32Array = this.defaultCtx, print = true, next?: bigint): Lifted {
    let pc: ParserCtx;
    try { pc = this.parse(addr, ctx, fetch); } catch (e) {
      const f = e instanceof DecodeError ? this.other() : null; if (!f) throw e;
      let l: Lifted; try { l = f.lift(addr, fetch, f.defaultCtx, print); } catch { throw e; }
      return this.#borrow(f, l);
    }
    if (next !== undefined) pc.naddr = next; else if (this.#andes && pc.len === 2) { const l = this.#fromTable(pc, this.#print(pc), fetch); if (l) return l; }
    const cache = new Map<bigint, ParserCtx>();
    const get = (a: bigint): ParserCtx => {
      let p = cache.get(a);
      if (!p) { p = this.parse(a, ctx, fetch); this.#resolveHandles(p); cache.set(a, p); }
      return p;
    };
    this.#resolveHandles(pc);
    cache.set(addr, pc);
    const text = print ? this.#print(pc) : { mnemonic: '', body: '' };
    let total = pc.len;
    if (pc.delay) {
      let bytes = 0;
      do { const p = get(addr + B(total)); total += p.len; bytes += p.len; } while (bytes < pc.delay);
      pc.naddr = addr + B(total);
    }
    const ops = this.#build(pc, get);
    return { addr, len: total, delay: pc.delay, ...text, ops, commits: this.#commits(pc) };
  }
  // ---------- Instructions read by another grammar ----------
  #fallback: Sleigh | null | undefined;
  /** The grammar that reads the instructions this one has no constructor for (FALLBACK), loaded at the first need; null when none. */
  other(): Sleigh | null {
    if (this.#fallback === undefined) { const id = FALLBACK[this.lang.id]; this.#fallback = id && languages().has(id) ? Sleigh.get(id) : null; }
    return this.#fallback;
  }
  #moved = new Map<string, { kind: 'same' | 'zero' | 'part'; v: Varnode }>();
  /** Place here of a register varnode of the other grammar: the register of the same name that holds it (same place and size, or
   * the low part of a longer one: 'part' when the varnode goes beyond it, 'zero' when it lies wholly in the missing high part). */
  #move(f: Sleigh, v: Varnode): { kind: 'same' | 'zero' | 'part'; v: Varnode } {
    const key = `${v.off}:${v.size}`, known = this.#moved.get(key); if (known) return known;
    let best: RegisterInfo | undefined, mine: RegisterInfo | undefined;
    for (const r of f.registers.values()) {
      if (r.space !== f.registerSpace || B(r.off) > v.off || B(r.off + r.size) < v.off + B(v.size) || (best && r.size >= best.size)) continue;
      const q = this.registers.get(r.name); if (q && q.space === this.registerSpace) { best = r; mine = q; }
    }
    let res: { kind: 'same' | 'zero' | 'part'; v: Varnode };
    if (!best || !mine) res = { kind: 'same', v: { space: this.uniqueSpace, off: B(BORROW_ONLY) + v.off, size: v.size } };
    else if (mine.off === best.off && mine.size === best.size) res = { kind: 'same', v: { space: this.registerSpace, off: v.off, size: v.size } };
    else {
      const o = Number(v.off), lsb = f.bigEndian ? best.off + best.size - o - v.size : o - best.off;
      if (lsb + v.size <= mine.size) res = { kind: 'same', v: { space: this.registerSpace, off: B(this.bigEndian ? mine.off + mine.size - lsb - v.size : mine.off + lsb), size: v.size } };
      else if (lsb >= mine.size) res = { kind: 'zero', v };
      else res = { kind: 'part', v: { space: this.registerSpace, off: B(this.bigEndian ? mine.off : mine.off + lsb), size: mine.size - lsb } };
    }
    this.#moved.set(key, res); return res;
  }
  /** P-code of the other grammar in this one's places: spaces and user operations by name, registers by name (#move: what this
   * grammar does not hold reads 0 and is dropped when written), addresses wider than this memory cut to its size (32-bit mode). */
  #borrow(f: Sleigh, l: Lifted): Lifted {
    const sp = f.spaces.map((s) => this.spaces.find((x) => x.name === s.name)?.index ?? s.index), wide = this.codeSpace.size;
    let n = 0; const tmp = (size: number): Varnode => ({ space: this.uniqueSpace, off: B(BORROW_TEMPS + n++ * 16), size }), zero: Varnode = { space: 0, off: 0n, size: 4 };
    const ops: PcodeOp[] = [];
    for (const o of l.ops) {
      const pre: PcodeOp[] = [], post: PcodeOp[] = [];
      const ins = o.in.map((v, i): Varnode => {
        if (i === 0 && (o.op === OP.LOAD || o.op === OP.STORE)) return { space: 0, off: B(sp[Number(v.off)] ?? Number(v.off)), size: v.size };
        if (i === 0 && o.op === OP.CALLOTHER) { const name = f.userops[Number(v.off)]; let k = this.userops.indexOf(name); if (k < 0) { k = this.userops.length; this.userops.push(name); } return { space: 0, off: B(k), size: v.size }; }
        if (v.space !== f.registerSpace) return { ...v, space: sp[v.space] ?? v.space };
        const r = this.#move(f, v);
        if (r.kind === 'same') return r.v;
        if (r.kind === 'zero') return { space: 0, off: 0n, size: v.size };
        const t = tmp(v.size); pre.push({ op: OP.INT_ZEXT, out: t, in: [r.v] }); return t;
      });
      if ((o.op === OP.LOAD || o.op === OP.STORE) && ins[1].size > wide) { const t = tmp(wide); pre.push({ op: OP.SUBPIECE, out: t, in: [ins[1], zero] }); ins[1] = t; }
      let out = o.out;
      if (out && out.space !== f.registerSpace) out = { ...out, space: sp[out.space] ?? out.space };
      else if (out) { const r = this.#move(f, out); if (r.kind === 'same') out = r.v; else { const t = tmp(out.size); if (r.kind === 'part') post.push({ op: OP.SUBPIECE, out: r.v, in: [t, zero] }); out = t; } }
      ops.push(...pre, { op: o.op, out, in: ins }, ...post);
    }
    return { ...l, ops, commits: [] };
  }
  regName(v: Varnode): string | undefined { return this.regByLoc.get(`${v.space}:${v.off}:${v.size}`); }
  fmtVarnode(v: Varnode): string {
    if (v.space === 0) return '0x' + v.off.toString(16) + ':' + v.size;
    const r = this.regName(v);
    if (r) return r;
    const s = this.spaces[v.space];
    return s.kind === 'unique' ? `$U${v.off.toString(16)}:${v.size}` : `${s.name}[0x${v.off.toString(16)}]:${v.size}`;
  }
  fmtOp(o: PcodeOp): string {
    let name: string = OPCODE_NAMES[o.op] ?? `OP_${o.op}`;
    let ins = o.in;
    if (o.op === OP.CALLOTHER) { name = `CALLOTHER[${this.userops[Number(o.in[0].off)] ?? 'unimpl'}]`; ins = ins.slice(1); }
    if (o.op === OP.LOAD || o.op === OP.STORE) {
      const sp = this.spaces[Number(o.in[0].off)]?.name ?? '?';
      return o.op === OP.LOAD ? `${this.fmtVarnode(o.out!)} = LOAD ${sp}[${this.fmtVarnode(o.in[1])}]` : `STORE ${sp}[${this.fmtVarnode(o.in[1])}] = ${this.fmtVarnode(o.in[2])}`;
    }
    return (o.out ? this.fmtVarnode(o.out) + ' = ' : '') + name + ' ' + ins.map((v) => this.fmtVarnode(v)).join(', ');
  }
}
