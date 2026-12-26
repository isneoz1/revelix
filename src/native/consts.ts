// Constant flow: what the registers, the stack and the bits read from fixed addresses hold at every instruction of a
// function, followed over the p-code and through the joins of the control flow graph. It answers “which fixed addresses
// does this code read and write, and which bits does it change”, for any processor that has a SLEIGH specification.
import type { Program } from './program.ts';
import type { Analysis, Func } from './analyze.ts';
import { Sleigh, type Lifted, type Varnode } from '../engines/sleigh/sleigh.ts';
import { Contexts } from '../engines/sleigh/context.ts';
import { OP } from '../engines/sleigh/sla.ts';
import { stackRegister, keptRegisters } from '../engines/sleigh/languages.ts';

/** Address relative to the stack pointer at entry (base 0), or to a realigned one. */
interface Stack { k: 's'; base: number; off: number }
/** Content of a fixed address, then changed bit by bit: bits forced to one or to zero, inverted, or computed; then shifted left by “sh”. */
interface Loaded { k: 'l'; space: number; addr: bigint; n: number; set: bigint; clr: bigint; tog: bigint; vary: bigint; /** Bits cleared, then filled with a computed value. */ aim: bigint; sh: number }
/** Result of a comparison made on some bits of a fixed address. */
interface Test { k: 't'; space: number; addr: bigint; n: number; mask: bigint; value?: bigint; /** Instruction that compares. */ by: number }
/** Unknown value whose bits can only be set inside a mask. */
interface Bits { k: 'b'; may: bigint }
/** Content of a fixed address less a constant: the first half of a comparison on many processors. */
interface Less { k: 'm'; of: Loaded; sub: bigint }
export type Val = bigint | Stack | Loaded | Test | Bits | Less | undefined;

export interface MemEvent {
  at: number; space: number; addr: bigint; size: number; write: boolean;
  /** Written value, when it is a constant. */ value?: bigint;
  /** Read, then written back with these bits changed; “vary”: bits that receive a computed value. */ change?: { set: bigint; clear: bigint; toggle: bigint; vary: bigint; /** Field cleared before a computed value is inserted. */ field: bigint };
  /** The value comes from this other fixed address. */ from?: bigint;
  /** Computed value, limited to these bits. */ may?: bigint;
}
export interface TestEvent { at: number; space: number; addr: bigint; size: number; mask: bigint; value?: bigint; /** Instruction that compares, before the jump. */ by: number }
export interface Regs { get(name: string): bigint | undefined }
export interface Hooks {
  mem?(e: MemEvent): void; test?(e: TestEvent): void;
  /** Call or jump to another function, with the registers at that point. */ call?(at: number, target: number, regs: Regs, tail: boolean): void;
  /** Before each instruction. */ insn?(at: number, l: Lifted, regs: Regs): void;
}

const FULL = Array.from({ length: 33 }, (_, n) => (1n << BigInt(n * 8)) - 1n);
const isC = (v: Val): v is bigint => typeof v === 'bigint';
const same = (a: Val, b: Val): boolean => {
  if (a === b) return true;
  if (typeof a !== 'object' || typeof b !== 'object' || a.k !== b.k) return false;
  if (a.k === 's') { const c = b as Stack; return a.base === c.base && a.off === c.off; }
  if (a.k === 'b') return a.may === (b as Bits).may;
  if (a.k === 'm') { const c = b as Less; return a.sub === c.sub && same(a.of, c.of); }
  if (a.k === 't') { const c = b as Test; return a.addr === c.addr && a.space === c.space && a.mask === c.mask && a.value === c.value && a.n === c.n && a.by === c.by; }
  const c = b as Loaded; return a.addr === c.addr && a.space === c.space && a.n === c.n && a.set === c.set && a.clr === c.clr && a.tog === c.tog && a.vary === c.vary && a.aim === c.aim && a.sh === c.sh;
};
/** Positions of a mask seen on the shifted value, brought back to the bits of the memory. */
const back = (m: bigint, sh: number, n: number): bigint => (sh >= 0 ? m >> BigInt(sh) : m << BigInt(-sh)) & FULL[n];
const fwd = (m: bigint, sh: number): bigint => (sh >= 0 ? m << BigInt(sh) : m >> BigInt(-sh));
/** The difference as an ordinary value: every bit may have changed. */
const flat = (v: Val): Exclude<Val, Less> => (typeof v === 'object' && v.k === 'm' ? mix(v.of, FULL[v.of.n]) : v as Exclude<Val, Less>);
/** Bits that can be set in a value. */
const may = (w: Val, size: number, v = flat(w)): bigint => (v === undefined ? FULL[size] : isC(v) ? v : v.k === 'b' ? v.may : v.k === 'l' ? fwd(FULL[v.n] & ~v.clr, v.sh) & FULL[size] : v.k === 't' ? 1n : FULL[size]);
const bits = (m: bigint, size: number): Val => { const x = m & FULL[size]; return x === FULL[size] ? undefined : x === 0n ? 0n : { k: 'b', may: x }; };
const kept = (v: Loaded): bigint => FULL[v.n] & ~(v.set | v.clr | v.vary);
/** Value after a join of two paths. */
function join(a: Val, b: Val, size: number, wide: boolean): Val {
  if (same(a, b)) return a;
  a = flat(a); b = flat(b);
  if (a === undefined || b === undefined || wide) return undefined;
  if (typeof a === 'object' && typeof b === 'object' && a.k === 'l' && b.k === 'l' && a.addr === b.addr && a.space === b.space && a.n === b.n && a.sh === b.sh) {
    const set = a.set & b.set, clr = a.clr & b.clr, tog = a.tog & b.tog, keepA = kept(a) & ~a.tog, keepB = kept(b) & ~b.tog, agree = set | clr | tog | (keepA & keepB);
    return { ...a, set, clr, tog, vary: FULL[a.n] & ~agree, aim: a.aim | b.aim };
  }
  if ((isC(a) || a.k === 'b') && (isC(b) || b.k === 'b')) return bits(may(a, size) | may(b, size), size);
  return undefined;
}

interface Cell { size: number; v: Val }
interface State { r: Map<number, Cell>; s: Map<number, Cell>; /** Lowest stack offset whose address left the function. */ esc: number }
const clone = (x: State): State => ({ r: new Map(x.r), s: new Map(x.s), esc: x.esc });
const key = (s: Stack) => s.base * 2 ** 33 + s.off + 2 ** 32;
/** A cell of at most 8 bytes: exact, part of a larger one, or unknown. */
function read(m: Map<number, Cell>, at: number, size: number, be: boolean): Val {
  const c = m.get(at);
  if (c && c.size === size) return c.v;
  for (let o = at; o > at - 8; o--) {
    const d = m.get(o); if (!d || o + d.size < at + size) continue;
    const sh = (be ? o + d.size - at - size : at - o) * 8;
    return d.v === undefined ? undefined : shift(d.v, -sh, d.size, size);
  }
  // Pointer held in two halves (AVR, 8051), or registers written part by part
  let v = 0n; for (let i = 0; i < size;) { const d = m.get(at + i); if (!d || !isC(d.v) || i + d.size > size) return undefined; v |= d.v << BigInt((be ? size - i - d.size : i) * 8); i += d.size; }
  return v;
}
function write(m: Map<number, Cell>, at: number, size: number, v: Val) {
  const c = m.get(at);
  if (!c || c.size !== size) for (let o = at - 7; o < at + size; o++) { const d = m.get(o); if (d && o + d.size > at) m.delete(o); }
  if (v === undefined || size > 8) m.delete(at); else m.set(at, { size, v });
}
/** Shift by a constant (left if positive) of a value of “n” bytes, kept on “out” bytes; bits pushed out are lost. */
function shift(w: Val, by: number, n: number, out: number): Val {
  if (!by && n === out) return w;
  const v = flat(w);
  if (v === undefined) return bits(fwd(FULL[n], by), out);
  if (isC(v)) return fwd(v, by) & FULL[out];
  if (v.k === 'b') return bits(fwd(v.may, by), out);
  if (v.k === 't') return by ? undefined : v;
  if (v.k === 's') return by || out < n ? undefined : v;
  const sh = v.sh + by, seen = back(FULL[out], sh, v.n) & (sh < 0 ? FULL[v.n] & ~((1n << BigInt(-sh)) - 1n) : FULL[v.n]);
  return { ...v, sh, set: v.set & seen, clr: v.clr | (FULL[v.n] & ~seen), tog: v.tog & seen, vary: v.vary & seen };
}
function and(w: Val, m: bigint, n: number): Val {
  const v = flat(w);
  if (v === undefined) return bits(m, n);
  if (isC(v)) return v & m;
  if (v.k === 'b') return bits(v.may & m, n);
  if (v.k === 't') return m & 1n ? v : 0n;
  if (v.k === 's') return undefined;
  const k = back(m, v.sh, v.n); return { ...v, set: v.set & k, clr: v.clr | (FULL[v.n] & ~k), tog: v.tog & k, vary: v.vary & k };
}
function or(w: Val, m: bigint, n: number): Val {
  if (m === 0n) return w; const v = flat(w);
  if (isC(v)) return v | m;
  if (v === undefined || v.k === 's' || v.k === 't') return undefined;
  if (v.k === 'b') return bits(v.may | m, n);
  const k = back(m, v.sh, v.n); return { ...v, set: v.set | k, clr: v.clr & ~k, tog: v.tog & ~k, vary: v.vary & ~k };
}
function xor(w: Val, m: bigint, n: number): Val {
  if (m === 0n) return w; const v = flat(w);
  if (isC(v)) return v ^ m;
  if (v === undefined || v.k === 's') return undefined;
  if (v.k === 't') return v;
  if (v.k === 'b') return bits(v.may | m, n);
  const k = back(m, v.sh, v.n), free = kept(v); return { ...v, set: (v.set & ~k) | (v.clr & k), clr: (v.clr & ~k) | (v.set & k), tog: v.tog ^ (free & k) };
}
/** Bits taken from another unknown value are inserted. */
function mix(v: Loaded, m: bigint): Loaded { const k = back(m, v.sh, v.n) & ~v.set; return { ...v, clr: v.clr & ~k, tog: v.tog & ~k, vary: v.vary | k, aim: v.aim | (v.clr & k) }; }

const isL = (v: Val): v is Loaded => typeof v === 'object' && v.k === 'l';
const isT = (v: Val): v is Test => typeof v === 'object' && v.k === 't';
const isS = (v: Val): v is Stack => typeof v === 'object' && v.k === 's';
const isM = (v: Val): v is Less => typeof v === 'object' && v.k === 'm';
/** Where the cells of the data memory start in the state of the registers. */
const NEAR = 2 ** 21;

/** Registers that carry the arguments of a call, in order. */
export function argRegisters(p: Program): string[] {
  const l = p.arch.lang, n = (s: string, a: number, b: number) => Array.from({ length: b - a + 1 }, (_, i) => `${s}${a + i}`);
  if (/^ARM:/.test(l)) return n('r', 0, 3);
  if (/^AARCH64:/.test(l)) return n('x', 0, 7);
  if (/^(RISCV|Loongarch):/.test(l)) return n('a', 0, 7);
  if (/^MIPS:/.test(l)) return p.arch.bits === 64 ? [...n('a', 0, 3), 't0', 't1', 't2', 't3'] : n('a', 0, 3);
  if (/^PowerPC:/.test(l)) return n('r', 3, 10);
  if (/^x86:LE:64/.test(l)) return p.arch.compiler === 'windows' ? ['RCX', 'RDX', 'R8', 'R9'] : ['RDI', 'RSI', 'RDX', 'RCX', 'R8', 'R9'];
  if (/^Xtensa:/.test(l)) return n('a', 2, 7);
  if (/^sparc:/.test(l)) return n('o', 0, 5);
  if (/^SuperH/.test(l)) return n('r', 4, 7);
  if (/^V850:/.test(l)) return n('r', 6, 9);
  if (/^tricore:/.test(l)) return [...n('a', 4, 7), ...n('d', 4, 7)];
  if (/^TI_MSP430/.test(l)) return n('R', 12, 15);
  if (/^avr/.test(l)) return ['R25R24', 'R23R22', 'R21R20', 'R19R18'];
  return [];
}

export class Flow {
  readonly p: Program; readonly an: Analysis; readonly sl: Sleigh;
  /** Constants stored at fixed addresses of the writable memory; null once two different ones were seen. */
  readonly ram = new Map<bigint, bigint | null>();
  /** Functions that read such an address before its value was known. */
  readonly waits = new Map<bigint, Set<number>>();
  #base: Uint32Array; #thumb: Uint32Array | null; #cx: Contexts; #keep = new Set<number>(); #sp: { off: number; size: number } | null = null;
  #reg: number; #code: number; #uq: number; #be: boolean; #pop = 0; #argOff: number[]; #xtensa: boolean; #entry: [number, number, bigint][] = [];
  #m: boolean;
  /** Conditional jump of the last instruction run: where to, and its condition. */
  #br: { to: number; c: Val } | null = null;
  /** AVR and PIC: space that holds the data, and which of its addresses are registers of the processor (R0–R31, W0–W15, WREG, BSR, FSR…); on the AVR, pointers are stored there byte by byte from address #halves. */
  #data = -1; #halves = 1n << 40n; #file: (a: number) => boolean = (a) => a < 32;
  /** PIC, 8051 and HC08: data memory the compilers use for want of registers. Its cells are followed inside a function and forgotten at calls; -1 for the other addresses. */
  #near: { space: number; cell(a: number): number } | null = null;

  constructor(p: Program, an: Analysis) {
    this.p = p; this.an = an; this.sl = an.sleigh ?? Sleigh.get(p.arch.lang);
    const s = this.sl; this.#base = s.context(p.context); this.#thumb = p.arch.cpu === 'arm' ? s.context({ ...p.context, TMode: 1 }) : null;
    this.#cx = an.sleigh && an.contexts ? an.contexts : new Contexts(s);
    this.#code = s.codeSpace.index; this.#uq = s.uniqueSpace; this.#be = s.bigEndian; this.#xtensa = p.arch.lang.startsWith('Xtensa'); this.#m = /^ARM:.*(Cortex|v8-m)/.test(p.arch.lang);
    const sp = s.registers.get(stackRegister(p.arch.lang, p.arch.compiler) ?? ''), shared = /^(PIC|dsPIC)/.test(p.arch.lang);
    this.#reg = shared ? s.registerSpace : sp?.space ?? s.registerSpace;
    if (/^avr8/.test(p.arch.lang)) { this.#data = s.spaces.findIndex((x) => x?.name === 'mem'); this.#halves = /xmega/i.test(p.arch.lang) ? 0x2000n : /atmega256/.test(p.arch.lang) ? 0x200n : 0x100n; }
    else if (shared) { const small = /^PIC-1/.test(p.arch.lang); this.#data = s.spaces.findIndex((x) => x?.name === (small ? 'DATA' : 'ram')); if (small) this.#file = p.arch.lang.startsWith('PIC-18') ? (a) => a >= 0xfd8 && a < 0x1000 && (a < 0xff0 || a > 0xff2) : (a) => a === 3 || a === 4 || a === 10; }
    const l = p.arch.lang, near = (name: string, cell: (a: number) => number) => { const i = s.spaces.findIndex((x) => x?.name === name); if (i > 0) this.#near = { space: i, cell }; };
    if (l.startsWith('PIC-18')) near('DATA', (a) => (a < 0xf00 ? a : -1)); else if (/^PIC-1/.test(l)) near('DATA', (a) => { const b = a % 0x80; return b >= 0x70 ? b : b >= 0x20 ? a : -1; });
    else if (/^(8051|80251|80390)/.test(l)) near('INTMEM', (a) => (a >= 0x20 && a < 0x80 ? a : -1)); else if (/^HCS?08/.test(l)) near(s.codeSpace.name, (a) => (a >= 0x80 && a < 0x100 ? a : -1));
    if (sp && this.#cell(sp.space, sp.off) >= 0) this.#sp = { off: this.#cell(sp.space, sp.off), size: sp.size };
    for (const n of keptRegisters(p.arch.lang, p.arch.compiler)) { const r = s.registers.get(n), k = r ? this.#cell(r.space, r.off) : -1; if (k >= 0) for (let i = 0; i < r!.size; i++) this.#keep.add(k + i); }
    if (this.#sp) for (let i = 0; i < this.#sp.size; i++) this.#keep.add(this.#sp.off + i);
    this.#argOff = argRegisters(p).map((n) => { const r = s.registers.get(n); return r ? this.#cell(r.space, r.off) : -1; }).filter((x) => x >= 0);
    for (const a of this.#argOff) this.#keep.delete(a);
    if (p.arch.cpu === 'x64') this.#pop = 8; else if (p.arch.cpu === 'x86') this.#pop = 4;
    for (const x of s.tracked) { const r = s.registers.get(x.reg); if (r && r.space === this.#reg && r.size <= 8) this.#entry.push([r.off, r.size, x.val]); }
    // avr-gcc keeps zero in R1
    if (this.#data >= 0 && !shared && p.segs.some((g) => g.x && Buffer.from(g.data.buffer, g.data.byteOffset, g.data.length).includes(Buffer.from([0x11, 0x24])))) { const r = s.registers.get('R1'); if (r) this.#entry.push([this.#cell(r.space, r.off), 1, 0n]); }
  }
  /** Key of a register in the state, or -1. */
  #cell(space: number, off: number): number { return space === this.#reg ? off : space === this.#data && this.#file(off) ? 2 ** 20 + off : -1; }
  lift(a: number, thumb: boolean, text = false): Lifted | null {
    const base = thumb && this.#thumb ? this.#thumb : this.#base;
    try { const l = this.sl.lift(this.p.va(a), this.p.fetch, this.#cx.get(a, base), text); if (l.commits.length || this.#cx.has(a)) this.#cx.note(a, l.len, l.commits, base, (x) => this.p.toOff(x)); return l; } catch { return null; }
  }
  /** Instructions of each block, in order. */
  lifts(f: Func, text = false): { start: number; succ: number[]; l: { at: number; l: Lifted }[] }[] {
    const thumb = this.an.isThumb(f.addr);
    return [...f.blocks].sort((a, b) => a.start - b.start).map((b) => { const l: { at: number; l: Lifted }[] = []; for (let a = b.start; a < b.end;) { const i = this.lift(a, thumb, text); if (!i || !i.len) break; l.push({ at: a, l: i }); a += i.len; } return { start: b.start, succ: b.succ, l }; });
  }
  /** An address of the image, or of the working memory of a Cortex-M. */
  #aim(v: bigint): boolean { return v > 0xffffn && ((this.#m && v >= 0x20000000n && v < 0x40000000n) || this.inside(v)); }
  /** Is this address part of the image? */
  inside(addr: bigint, space = this.#code): boolean { return space === this.#code && this.p.toOff(addr) >= 0 && this.p.mapped(this.p.toOff(addr)); }
  /** Follows a function to its fixed point, then reports what each instruction does. “entry”: registers known when it starts. */
  run(f: Func, h: Hooks, entry: [string, bigint][] = [], code = this.lifts(f, !!h.insn)): void {
    const at = new Map(code.map((b, i) => [b.start, i])), into: (State | undefined)[] = code.map(() => undefined), seen = new Uint16Array(code.length), own = new Set(at.keys());
    const first = at.get(f.addr) ?? 0; if (!code[first]) return;
    const s0: State = { r: new Map(), s: new Map(), esc: Infinity };
    for (const [o, n, v] of this.#entry) s0.r.set(o, { size: n, v });
    for (const t of this.an.tracked(f)) { const r = this.sl.registers.get(t.name), k = r ? this.#cell(r.space, r.off) : -1; if (k >= 0) s0.r.set(k, { size: r!.size, v: this.p.va(t.val) }); }
    for (const [n, v] of entry) { const r = this.sl.registers.get(n), k = r ? this.#cell(r.space, r.off) : -1; if (k >= 0) s0.r.set(k, { size: r!.size, v }); }
    if (this.#sp) s0.r.set(this.#sp.off, { size: this.#sp.size, v: { k: 's', base: 0, off: 0 } });
    into[first] = s0;
    // With the values a caller gives, a jump whose condition they decide goes one way only: what the other way does is not
    // done for this call (an index the function refuses does not read past its table)
    const fold = entry.length > 0, dirty = new Set([first]);
    for (let guard = code.length * 24 + 64; dirty.size && guard > 0; guard--) {
      let i = Infinity; for (const x of dirty) if (x < i) i = x; dirty.delete(i);
      const st = clone(into[i]!); seen[i]++;
      for (const x of code[i].l) this.#exec(x.at, x.l, st, null, own, f);
      let succ = code[i].succ; const b = this.#br as { to: number; c: Val } | null;
      if (fold && b && isC(b.c) && succ.length === 2 && succ.includes(b.to) && succ[0] !== succ[1]) succ = succ.filter((t) => (t === b.to) === (b.c !== 0n));
      for (const t of succ) {
        const j = at.get(t); if (j === undefined) continue;
        const old = into[j]; if (!old) { into[j] = clone(st); dirty.add(j); continue; }
        if (this.#merge(old, st, seen[j] > 4)) dirty.add(j);
      }
    }
    // Blocks only such jumps lead to; a block that nothing reached for another reason (computed jump) is still read without values
    const cut = new Set<number>();
    if (fold) {
      const pred: number[][] = code.map(() => []); code.forEach((b, k) => { for (const t of b.succ) { const j = at.get(t); if (j !== undefined) pred[j].push(k); } });
      for (let moved = true; moved;) { moved = false; for (let j = 0; j < code.length; j++) if (!into[j] && !cut.has(j) && pred[j].some((q) => seen[q] > 0 || cut.has(q))) { cut.add(j); moved = true; } }
    }
    for (let i = 0; i < code.length; i++) { if (cut.has(i)) continue; const st = into[i] ?? { r: new Map(), s: new Map(), esc: Infinity }; for (const x of code[i].l) this.#exec(x.at, x.l, st, h, own, f); }
  }
  #merge(a: State, b: State, wide: boolean): boolean {
    let moved = false;
    for (const [m, n] of [[a.r, b.r], [a.s, b.s]]) for (const [o, c] of m) {
      const d = n.get(o), v = d && d.size === c.size ? join(c.v, d.v, c.size, wide) : undefined;
      if (v === undefined) { m.delete(o); moved = true; } else if (!same(v, c.v)) { m.set(o, { size: c.size, v }); moved = true; }
    }
    if (b.esc < a.esc) { a.esc = b.esc; moved = true; }
    return moved;
  }
  #nearCell(space: number, addr: bigint): number { const c = this.#near && space === this.#near.space && addr < 0x10000n ? this.#near.cell(Number(addr)) : -1; return c < 0 ? -1 : NEAR + c; }
  /** Reads memory at a fixed address. */
  #load(at: number, space: number, addr: bigint, n: number, h: Hooks | null, f: Func): Val {
    const p = this.p;
    if (space === this.#code) {
      const a = p.toOff(addr), g = a >= 0 ? p.seg(a) : undefined;
      if (g) {
        if ((!g.w || (g.x && p.os === 'baremetal')) && n <= 8) { if (p.importAt.has(a)) return undefined; const x = p.read(a, n); if (!x || x.length < n) return undefined; let v = 0n; if (this.#be) for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(x[i]); else for (let i = n - 1; i >= 0; i--) v = (v << 8n) | BigInt(x[i]); return v; }
        return this.#known(addr, f);
      }
      const r = this.#known(addr, f); if (r !== undefined) { h?.mem?.({ at, space, addr, size: n, write: false }); return r; }
    }
    if (space === this.#data && n === 1 && addr >= this.#halves) { const r = this.#half(addr, f); if (r !== undefined) return r; }
    h?.mem?.({ at, space, addr, size: n, write: false });
    return n <= 8 ? { k: 'l', space, addr, n, set: 0n, clr: 0n, tog: 0n, vary: 0n, aim: 0n, sh: 0 } : undefined;
  }
  /** Peripheral address kept in a variable: known when a single value is ever stored there. */
  #known(addr: bigint, f: Func): Val { const v = this.ram.get(addr); let w = this.waits.get(addr); if (!w) this.waits.set(addr, (w = new Set())); w.add(f.addr); return v ?? undefined; }
  /** Half of a register address kept in a variable: both halves must be known, and make an address of the peripherals. */
  #half(addr: bigint, f: Func): Val {
    const own = this.#known(addr, f); if (!isC(own)) return undefined;
    for (const lo of [addr, addr - 1n]) { const a = this.ram.get(lo), b = this.ram.get(lo + 1n); if (a != null && b != null) { const t = a | (b << 8n); if (t >= 0x20n && t < (this.#halves === 0x2000n ? 0x1400n : 0x200n)) return own; } }
    return undefined;
  }
  #store(at: number, space: number, addr: bigint, n: number, w: Val, h: Hooks | null) {
    const v = flat(w);
    if (space === this.#data && addr >= this.#halves) for (let i = 0; i < n; i++) { const a = addr + BigInt(i), x = isC(v) ? (v >> BigInt(8 * i)) & 0xffn : null, o = this.ram.get(a); if (o === undefined) this.ram.set(a, x); else if (o !== x) this.ram.set(a, null); }
    if (space === this.#code && isC(v) && n === this.p.psize && v > 0xffffn && !this.inside(v)) { const o = this.ram.get(addr); if (o === undefined) this.ram.set(addr, v); else if (o !== v) this.ram.set(addr, null); }
    else if (space === this.#code && n === this.p.psize && this.ram.get(addr) && !isC(v)) this.ram.set(addr, null);
    if (!h?.mem || (space === this.#code && this.p.toOff(addr) >= 0 && this.p.mapped(this.p.toOff(addr)))) return;
    const e: MemEvent = { at, space, addr, size: n, write: true };
    if (isC(v)) e.value = v;
    else if (isL(v)) { if (v.addr === addr && v.space === space && v.n === n && !v.sh) { if (v.set || v.clr || v.tog || v.vary) e.change = { set: v.set, clear: v.clr, toggle: v.tog, vary: v.vary, field: v.aim }; else e.from = addr; } else e.from = v.addr; }
    else if (v && v.k === 'b') e.may = v.may;
    h.mem(e);
  }
  #exec(at: number, l: Lifted, st: State, h: Hooks | null, own: Set<number>, f: Func) {
    const U = new Map<bigint, Cell>(), be = this.#be, code = this.#code, R = this.#reg, uq = this.#uq, p = this.p, spaces = this.sl.spaces;
    let weak = false, window = 0; this.#br = null;
    const regs: Regs = { get: (n) => { const r = this.sl.registers.get(n), k = r ? this.#cell(r.space, r.off) : -1, v = k >= 0 ? read(st.r, k, r!.size, be) : undefined; return isC(v) ? v : undefined; } };
    h?.insn?.(at, l, regs);
    const val = (v: Varnode): Val => {
      if (v.space === 0) return v.off & FULL[Math.min(v.size, 32)];
      if (v.space === uq) { const c = U.get(v.off); if (c && c.size >= v.size) return c.size === v.size ? c.v : shift(c.v, be ? -(c.size - v.size) * 8 : 0, c.size, v.size); for (let k = 1n; k < 8n; k++) { const d = U.get(v.off - k); if (d && BigInt(d.size) >= k + BigInt(v.size)) return shift(d.v, -(be ? d.size - Number(k) - v.size : Number(k)) * 8, d.size, v.size); } return undefined; }
      if (v.space === R) return v.size > 8 ? undefined : read(st.r, Number(v.off), v.size, be);
      if (v.space === this.#data && this.#file(Number(v.off))) return v.size > 8 ? undefined : read(st.r, 2 ** 20 + Number(v.off), v.size, be);
      if (spaces[v.space]?.kind === 'proc') return v.size > 8 ? undefined : fetch(v.space, v.off, v.size);
      return undefined;
    };
    /** A cell of the near memory keeps what the function put there. */
    const fetch = (space: number, off: bigint, size: number): Val => { const x = this.#load(at, space, off, size, h, f), k = this.#nearCell(space, off), c = k >= 0 ? read(st.r, k, size, be) : undefined; return c === undefined ? x : c; };
    const keep = (space: number, off: bigint, size: number, v: Val) => { const k = this.#nearCell(space, off); if (k < 0) return; if (weak) v = join(read(st.r, k, size, be), v, size, false); write(st.r, k, size, v); };
    const put = (o: Varnode, v: Val) => {
      if (o.size > 8) v = undefined;
      if (o.space === uq) { U.set(o.off, { size: o.size, v }); return; }
      const k = this.#cell(o.space, Number(o.off));
      if (k >= 0) { if (weak) v = join(read(st.r, k, o.size, be), v, o.size, false); write(st.r, k, o.size, v); return; }
      if (spaces[o.space]?.kind === 'proc') { this.#store(at, o.space, o.off, o.size, v, h); keep(o.space, o.off, o.size, v); }
    };
    for (const op of l.ops) {
      const i = op.in, n = op.out?.size ?? 0;
      switch (op.op) {
        case OP.COPY: case OP.CAST: put(op.out!, val(i[0])); break;
        case OP.LOAD: {
          const a = val(i[1]), sp = Number(i[0].off); let v: Val;
          if (isC(a)) v = fetch(sp, a, n); else if (isS(a) && n <= 8) v = read(st.s, key(a), n, be);
          put(op.out!, v); break;
        }
        case OP.STORE: {
          const a = val(i[1]), v = val(i[2]), z = i[2].size;
          if (isC(a)) { this.#store(at, Number(i[0].off), a, z, v, h); keep(Number(i[0].off), a, z, v); }
          // An unknown address may be any cell
          else if (a === undefined && this.#near && Number(i[0].off) === this.#near.space) { for (const k of st.r.keys()) if (k >= NEAR) st.r.delete(k); }
          else if (isS(a)) write(st.s, key(a), z, weak ? join(read(st.s, key(a), z, be), v, z, false) : v);
          if (isS(v) && v.base === 0 && v.off < st.esc) st.esc = v.off;
          break;
        }
        case OP.BRANCH: case OP.CBRANCH: {
          if (op.op === OP.CBRANCH) { const t = val(i[1]); if (h?.test && isT(t)) h.test({ at, space: t.space, addr: t.addr, size: t.n, mask: t.mask, value: t.value, by: t.by }); if (i[0].space === code) this.#br = { to: p.toOff(i[0].off), c: t }; }
          if (i[0].space === code) { const t = p.toOff(i[0].off); if (h?.call && t >= 0 && !own.has(t) && t !== at + l.len && this.an.funcs.has(t)) h.call(at, t, regs, true); }
          if (op !== l.ops[l.ops.length - 1]) weak = true;
          break;
        }
        case OP.CALL: case OP.CALLIND: {
          let t = op.op === OP.CALL ? p.toOff(i[0].off) : -1; if (op.op === OP.CALLIND) { const x = val(i[0]); if (isC(x)) { t = p.toOff(x); if (p.arch.cpu === 'arm' && t > 0) t -= t % 2; } }
          if (h?.call && t >= 0 && p.mapped(t)) h.call(at, t, window ? { get: (x) => { const m = /^a(\d+)$/.exec(x); return regs.get(m ? `a${Number(m[1]) + window}` : x); } } : regs, false);
          // What the callee may have changed
          for (const a of this.#argOff) { const v = read(st.r, a, this.#sp?.size ?? 4, be); if (isS(v) && v.base === 0 && v.off < st.esc) st.esc = v.off; }
          if (st.esc !== Infinity) for (const k of st.s.keys()) if (k - 2 ** 32 >= st.esc || k >= 2 ** 33) st.s.delete(k);
          if (this.#xtensa && this.#sp) { const a0 = this.sl.registers.get('a0')!.off; for (const k of st.r.keys()) { const x = (k - a0) / 4; if (!(x >= 0 && x < 16 && (window ? x < window : x === 1 || x >= 12))) st.r.delete(k); } }
          else for (const k of st.r.keys()) if (!this.#keep.has(k)) st.r.delete(k);
          if (this.#pop && this.#sp) { const c = st.r.get(this.#sp.off); if (c && isS(c.v)) st.r.set(this.#sp.off, { size: c.size, v: { ...c.v, off: c.v.off + this.#pop } }); }
          break;
        }
        case OP.CALLOTHER: { if (this.#xtensa) { const u = this.sl.userops[Number(i[0].off)]; if (u && u.startsWith('swap')) window = Number(u.slice(4)); } if (op.out) put(op.out, undefined); break; }
        case OP.BRANCHIND: case OP.RETURN: break;
        case OP.INT_ZEXT: { const v = val(i[0]); put(op.out!, v === undefined ? bits(FULL[i[0].size], n) : v); break; }
        case OP.INT_SEXT: { const v = val(i[0]); put(op.out!, isC(v) ? BigInt.asIntN(i[0].size * 8, v) & FULL[n] : isL(v) || isT(v) ? v : undefined); break; }
        case OP.INT_ADD: case OP.INT_SUB: {
          const a = flat(val(i[0])), b = flat(val(i[1])), neg = op.op === OP.INT_SUB;
          // The sum of two addresses is not one: a value believed known on a path that shows it is not
          if (!neg && n === p.psize && isC(a) && isC(b) && this.#aim(a) && this.#aim(b)) put(op.out!, undefined);
          else if (isC(a) && isC(b)) put(op.out!, (neg ? a - b : a + b) & FULL[n]);
          else if (isS(a) && isC(b)) put(op.out!, { ...a, off: a.off + Number(BigInt.asIntN(n * 8, neg ? -b : b)) });
          else if (isC(a) && isS(b) && !neg) put(op.out!, { ...b, off: b.off + Number(BigInt.asIntN(n * 8, a)) });
          else if (isS(a) && isS(b) && neg && a.base === b.base) put(op.out!, BigInt(a.off - b.off) & FULL[n]);
          else if (isL(a) && isC(b) && b !== 0n && neg && !a.vary) put(op.out!, { k: 'm', of: a, sub: b });
          else if (isL(a) && isC(b)) put(op.out!, b === 0n ? a : !neg && !(back(b, a.sh, a.n) & ~a.clr) ? or(a, b, n) : mix(a, FULL[n]));
          else if (isL(b) && isC(a) && !neg) put(op.out!, a === 0n ? b : !(back(a, b.sh, b.n) & ~b.clr) ? or(b, a, n) : mix(b, FULL[n]));
          else if (isL(a) && b !== undefined && !neg && !(back(may(b, n), a.sh, a.n) & ~a.clr)) put(op.out!, mix(a, may(b, n)));
          else put(op.out!, undefined);
          break;
        }
        case OP.INT_AND: case OP.INT_OR: case OP.INT_XOR: {
          let a = flat(val(i[0])), b = flat(val(i[1]));
          if (isC(a) && !isC(b)) [a, b] = [b, a];
          if (isC(b)) {
            if (isS(a) && op.op === OP.INT_AND) put(op.out!, { k: 's', base: (at % 2 ** 19) + 1, off: 0 });
            else put(op.out!, op.op === OP.INT_AND ? and(a, b, n) : op.op === OP.INT_OR ? or(a, b, n) : xor(a, b, n));
          } else if (op.op === OP.INT_AND) put(op.out!, isT(a) ? a : isT(b) ? b : same(a, b) ? a : bits(may(a, n) & may(b, n), n));
          else if (same(a, b) && a !== undefined) put(op.out!, op.op === OP.INT_OR ? a : 0n);
          else if (op.op === OP.INT_XOR && i[0].space === i[1].space && i[0].off === i[1].off) put(op.out!, 0n);
          else if (isL(a)) put(op.out!, mix(a, may(b, n))); else if (isL(b)) put(op.out!, mix(b, may(a, n)));
          else if (isT(a) || isT(b)) put(op.out!, isT(a) ? a : b);
          else put(op.out!, bits(may(a, n) | may(b, n), n));
          break;
        }
        case OP.INT_NEGATE: { const v = flat(val(i[0])); put(op.out!, isC(v) ? ~v & FULL[n] : isL(v) ? xor(v, FULL[n], n) : undefined); break; }
        case OP.INT_2COMP: { const v = val(i[0]); put(op.out!, isC(v) ? -v & FULL[n] : undefined); break; }
        case OP.INT_LEFT: case OP.INT_RIGHT: case OP.INT_SRIGHT: {
          const a = val(i[0]), b = val(i[1]);
          if (!isC(b)) put(op.out!, undefined);
          else if (b >= BigInt(n * 8)) put(op.out!, op.op === OP.INT_SRIGHT ? undefined : 0n);
          else if (op.op === OP.INT_SRIGHT) put(op.out!, isC(a) ? (BigInt.asIntN(n * 8, a) >> b) & FULL[n] : isL(a) ? shift(a, -Number(b), n, n) : undefined);
          else put(op.out!, shift(a, op.op === OP.INT_LEFT ? Number(b) : -Number(b), n, n));
          break;
        }
        case OP.INT_MULT: { const a = val(i[0]), b = val(i[1]); put(op.out!, isC(a) && isC(b) ? (a * b) & FULL[n] : isC(b) && b === 1n ? a : isC(a) && a === 1n ? b : isC(b) && b > 0n && !(b & (b - 1n)) ? shift(a, b.toString(2).length - 1, n, n) : undefined); break; }
        case OP.INT_DIV: case OP.INT_REM: { const a = val(i[0]), b = val(i[1]); put(op.out!, isC(a) && isC(b) && b ? (op.op === OP.INT_DIV ? a / b : a % b) : undefined); break; }
        case OP.SUBPIECE: { const v = val(i[0]); put(op.out!, i[0].size > 8 ? undefined : shift(v, -Number(i[1].off) * 8, i[0].size, n)); break; }
        case OP.PIECE: { const a = val(i[0]), b = val(i[1]); put(op.out!, isC(a) && isC(b) ? ((a << BigInt(i[1].size * 8)) | b) & FULL[n] : undefined); break; }
        case OP.INT_EQUAL: case OP.INT_NOTEQUAL: case OP.INT_LESS: case OP.INT_LESSEQUAL: case OP.INT_SLESS: case OP.INT_SLESSEQUAL: {
          const z = i[0].size, O = op.op, eq = O === OP.INT_EQUAL || O === OP.INT_NOTEQUAL; let a = val(i[0]), b = val(i[1]);
          // “x - 4 == 0” asks whether x is 4
          if (isM(a) && b === 0n) { b = a.sub; a = a.of; } else { a = flat(a); b = flat(b); }
          if (isC(a) && isC(b)) { const x = O === OP.INT_SLESS || O === OP.INT_SLESSEQUAL ? BigInt.asIntN(z * 8, a) : a, y = O === OP.INT_SLESS || O === OP.INT_SLESSEQUAL ? BigInt.asIntN(z * 8, b) : b; put(op.out!, (O === OP.INT_EQUAL ? x === y : O === OP.INT_NOTEQUAL ? x !== y : O === OP.INT_LESS || O === OP.INT_SLESS ? x < y : x <= y) ? 1n : 0n); break; }
          if (eq && (isT(a) || isT(b))) { put(op.out!, isT(a) ? a : b); break; }
          const v = isL(a) ? a : isL(b) ? b : null, c = isL(a) ? b : a;
          if (!v) { put(op.out!, undefined); break; }
          // Sign test: the top bit alone
          const top = !eq && (O === OP.INT_SLESS || O === OP.INT_SLESSEQUAL) && (c === 0n || c === FULL[z]), mask = kept(v) & (top ? back(1n << BigInt(z * 8 - 1), v.sh, v.n) : FULL[v.n]);
          put(op.out!, mask ? { k: 't', space: v.space, addr: v.addr, n: v.n, mask, value: eq && isC(c) && c !== 0n ? back(c, v.sh, v.n) & mask : undefined, by: at } : undefined); break;
        }
        case OP.INT_CARRY: case OP.INT_SCARRY: case OP.INT_SBORROW: {
          // Carry and overflow of known numbers: the signed comparisons are decided too
          const a = flat(val(i[0])), b = flat(val(i[1])), z = i[0].size;
          if (!isC(a) || !isC(b) || z > 8) { put(op.out!, undefined); break; }
          if (op.op === OP.INT_CARRY) { put(op.out!, a + b > FULL[z] ? 1n : 0n); break; }
          const x = BigInt.asIntN(z * 8, a), y = BigInt.asIntN(z * 8, b), r = op.op === OP.INT_SCARRY ? x + y : x - y, top = 1n << BigInt(z * 8 - 1);
          put(op.out!, r < -top || r >= top ? 1n : 0n); break;
        }
        case OP.BOOL_NEGATE: { const v = val(i[0]); put(op.out!, isC(v) ? v ^ 1n : isT(v) ? v : undefined); break; }
        case OP.BOOL_AND: case OP.BOOL_OR: case OP.BOOL_XOR: { const a = val(i[0]), b = val(i[1]); put(op.out!, isC(a) && isC(b) ? (op.op === OP.BOOL_AND ? a & b : op.op === OP.BOOL_OR ? a | b : a ^ b) : isT(a) ? a : isT(b) ? b : undefined); break; }
        default: if (op.out) put(op.out, undefined);
      }
    }
  }
}
