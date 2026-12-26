// The x87: its stack with the tags and the top in the status word, the flags of its results, and the instructions the published
// grammar computes with the arithmetic of doubles or leaves to a name. Those of trigonometry and logarithms are given to the
// last bit (a processor may be off by one unit), angles reduced with the 66 bits of π it has. The other instructions run as
// the grammar writes them, between what is noted here before and after.
import type { Lifted, Varnode } from '../engines/sleigh/sleigh.ts';
import { OP } from '../engines/sleigh/sla.ts';
import type { Cell, Fpu } from './fpu.ts';
import { known, real } from './bigmath.ts';
import { bitLength, DN, DZ, inf, isNan, NV, NX, pack80, parts, type Parts, RNE, unpack80, X87 as F, zero } from './softfp.ts';

const B = BigInt, M64 = (1n << 64n) - 1n;
/** What an instruction gives when its operand is not there, or has no value. */
const NONE = 0xffffc000000000000000n, NO_BCD = 0xffffc000000000000000n;
const [C0, C1, C2, C3] = [0x100, 0x200, 0x400, 0x4000], CC = C0 | C1 | C2 | C3;
export interface Host { reg(n: string): bigint; setReg(n: string, v: bigint): void; cell(n: string): Cell | null; value(v: Varnode): bigint; load(a: number, n: number): bigint; store(a: number, n: number, v: bigint): void; at(v: bigint): number; fpu: Fpu; /** An unknown function was replaced: an empty stack may come from it. */ guessing(): boolean; wide: boolean }
/** Runs an instruction: what is done before and after its p-code, or instead of it. */
export type Act = (run: () => void) => void;

export class X87 {
  readonly #h: Host; readonly #sw: Cell; readonly #tw: Cell; readonly #cw: Cell; readonly #c: Cell[]; readonly #op: Cell | null;
  /** A register was given a value from outside since the last call. */ given = false;
  constructor(h: Host) { this.#h = h; this.#sw = h.cell('FPUStatusWord')!; this.#tw = h.cell('FPUTagWord')!; this.#cw = h.cell('FPUControlWord')!; this.#c = ['C0', 'C1', 'C2', 'C3'].map((n) => h.cell(n)!); this.#op = h.cell('FPULastInstructionOpcode'); }
  // ---------- the stack
  get #top(): number { return this.#sw.get() >> 11 & 7; }
  set #top(t: number) { this.#sw.set(this.#sw.get() & ~0x3800 | (t & 7) << 11); }
  empty(i: number): boolean { return (this.#tw.get() >> 2 * (this.#top + i & 7) & 3) === 3; }
  #tag(i: number, t: number) { const k = 2 * (this.#top + i & 7); this.#tw.set(this.#tw.get() & ~(3 << k) | t << k); }
  st(i: number): bigint { return this.#h.reg(`ST${i}`); }
  put(i: number, v: bigint) { this.#h.setReg(`ST${i}`, v); this.#tag(i, 0); }
  /** Empty, as when a function starts. */
  reset() { this.#tw.set(0xffff); this.#sw.set(this.#sw.get() & ~0x3800); }
  /** A register given a value from outside. */
  gave(i: number) { this.#tag(i, 0); this.given = true; }
  push(v: bigint) { for (let i = 7; i > 0; i--) this.#h.setReg(`ST${i}`, this.st(i - 1)); this.#top = this.#top - 1; const full = !this.empty(0); this.put(0, full ? NONE : v); if (full) this.#fault(true); }
  pop(): bigint { const v = this.st(0); this.#tag(0, 3); this.#top = this.#top + 1; for (let i = 0; i < 7; i++) this.#h.setReg(`ST${i}`, this.st(i + 1)); this.#h.setReg('ST7', v); return v; }
  /** Stack fault: an operand that is not there, or no room for a result. */
  #fault(over: boolean) { this.#sw.set(this.#sw.get() | 0x40); this.#h.fpu.told(NV); this.#one = over; }
  /** C1 of a stack fault. */ #one = false;
  /** Condition bits, in the status word and in the registers the grammar keeps them in. */
  #cc(v: number, of = CC) { this.#sw.set(this.#sw.get() & ~of | v & of); [C0, C1, C2, C3].forEach((b, i) => { if (of & b) this.#c[i].set(v & b ? 1 : 0); }); }
  #sync() { const v = this.#sw.get(); [C0, C1, C2, C3].forEach((b, i) => this.#c[i].set(v & b ? 1 : 0)); }
  /** Kinds of the contents in the tag word: valid, zero, special, empty. */
  #classes() { for (let i = 0; i < 8; i++) if (!this.empty(i)) { const v = this.st(i), e = Number(v >> 64n & 0x7fffn), m = v & M64; this.#tag(i, !e && !m ? 1 : !e || e === 0x7fff || !(m >> 63n) ? 2 : 0); } }

  // ---------- which instruction
  /** What to do around an instruction, from its bytes; null: one of another unit. */
  of(b: Uint8Array, l: Lifted): Act | null {
    let i = 0; while (i < b.length - 1 && [0x66, 0x67, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65].includes(b[i])) i++; if (this.#h.wide && i < b.length - 1 && b[i] >> 4 === 4) i++; if (b[i] === 0x9b && i < b.length - 1) i++;
    const op = b[i], m = b[i + 1] ?? 0, k = m >> 3 & 7, n = m & 7;
    if (op === 0x0f) { if (m === 0x77 || m === 0x0e) return (run) => { run(); this.reset(); }; return /\bMM[0-7]\b/.test(l.body) ? (run) => { run(); this.#tw.set(0); this.#top = 0; } : null; }
    if (op < 0xd8 || op > 0xdf) return null; const mem = m < 0xc0, note = (act: Act): Act => { const code = (op & 7) << 8 | m, at = mem ? l.ops.find((o) => o.op === OP.LOAD || o.op === OP.STORE)?.in[1] : undefined; return (run) => { act(run); this.#op?.set(code); if (at) this.#h.setReg('FPUDataPointer', this.#h.value(at)); }; };
    const go = (reads: number[], push = 0, pop = 0, compares = false): Act => note(this.#around(reads, push, pop, compares));
    if (mem) switch (op) {
      case 0xd8: case 0xdc: case 0xda: case 0xde: return go([0], 0, k === 3 ? 1 : 0, k === 2 || k === 3);
      case 0xd9: if (k >= 4) return this.#control(op, k, l); return k ? go([0], 0, k === 3 ? 1 : 0) : go([], 1);
      case 0xdb: return k === 0 || k === 5 ? go([], 1) : go([0], 0, k === 2 ? 0 : 1);
      case 0xdd: if (k >= 4) return this.#control(op, k, l); return k ? go([0], 0, k === 2 ? 0 : 1) : go([], 1);
      case 0xdf: return k === 0 || k === 4 || k === 5 ? go([], 1) : go([0], 0, k === 2 ? 0 : 1);
    }
    switch (op) {
      case 0xd8: case 0xdc: return go([0, n], 0, k === 3 ? 1 : 0, k === 2 || k === 3); case 0xde: return m === 0xd9 ? go([0, 1], 0, 2, true) : go([0, n], 0, 1, k === 2);
      case 0xda: return m === 0xe9 ? go([0, 1], 0, 2, true) : go([0, n]);
      case 0xdb: if (k === 4) return m === 0xe3 ? (run) => { run(); this.#sync(); } : null; return k === 5 || k === 6 ? go([0, n], 0, 0, true) : go([0, n]);
      case 0xdd: return k === 0 ? () => this.#tag(n, 3) : k === 1 ? go([0, n]) : k === 2 || k === 3 ? go([0], 0, k - 2) : go([0, n], 0, k - 4, true);
      case 0xdf: return m === 0xe0 ? null : k === 0 ? (run) => { this.#tag(n, 3); this.#around([], 0, 1, false)(run); } : k === 5 || k === 6 ? go([0, n], 0, 1, true) : k === 1 ? go([0, n]) : go([0], 0, 1);
    }
    // D9
    if (k === 0) return go([n], 1); if (k === 1) return go([0, n]); if (m === 0xd0) return null; const f = OWN[m]; if (f) return note(() => this.#own(f));
    if (m === 0xf6 || m === 0xf7) return (run) => { const s = this.#sw.get(), t = this.#tw.get(); run(); this.#sw.set(s); this.#tw.set(t); this.#top = this.#top + (m === 0xf7 ? 1 : -1); this.#cc(0, C1); };
    return m >= 0xe8 && m <= 0xee ? go([], 1) : go([0], 0, 0, m === 0xe4);
  }
  /** An instruction as the grammar writes it: operands read, places taken and given back. */
  #around(reads: number[], push: number, pop: number, compares: boolean): Act {
    return (run) => {
      const u = this.#h.fpu; let fault = false; this.#one = false;
      for (const i of reads) if (this.empty(i)) { if (this.#h.guessing()) continue; this.#h.setReg(`ST${i}`, NONE); if (!fault) this.#fault(false); fault = true; }
      const word = this.#sw.get(), full = push > 0 && !this.empty(-1); u.sf.grew = false; run();
      // the grammar writes the condition bits over the whole word: the rest is put back
      this.#sw.set(this.#sw.get() & CC | word & ~CC); if (push) { this.#top = this.#top - 1; this.#tag(0, 0); if (full) { this.#h.setReg('ST0', NONE); this.#fault(true); } }
      for (let k = 0; k < pop; k++) { this.#tag(0, 3); this.#top = this.#top + 1; }
      if (!push && !pop && !compares) for (const i of reads) this.#tag(i, this.empty(i) && !fault ? 3 : 0);
      if (compares) this.#cc(this.#one ? C1 : 0, C1); else this.#cc(this.#one || u.wide & NX && u.sf.grew ? C1 : 0, C1);
    };
  }
  /** Environment and state: written with the tags of what the registers hold, read back with the condition bits. */
  #control(op: number, k: number, l: Lifted): Act | null {
    const base = l.ops.find((o) => o.op === OP.STORE || o.op === OP.LOAD)?.in[1];
    if (op === 0xd9 && k === 5) return (run) => { run(); this.#cw.set(this.#cw.get() | 0x40); }; if (op === 0xd9 && k === 7 || op === 0xdd && k === 7) return null;
    if (k === 4) return (run) => { run(); this.#sync(); };
    return (run) => { this.#classes(); run(); const at = base && this.#h.at(this.#h.value(base)); if (at !== undefined && l.ops.length > 8) for (const o of [2, 6, 10, 26]) this.#h.store(at + o, 2, 0xffffn); if (op === 0xd9) this.#cw.set(this.#cw.get() | 0x3f); else this.#sync(); };
  }

  // ---------- the instructions computed here
  #own(f: (x: X87) => void) { const { sf } = this.#h.fpu, keep = sf.flags; sf.flags = 0; sf.flush = 0; sf.grew = false; this.#one = false; f(this); this.#h.fpu.told(sf.flags); sf.flags = keep; }
  /** Are these registers there? Otherwise the answer is an invalid number, in the first one, or in the place of the result. */
  has(...l: number[]): boolean { if (l.every((i) => !this.empty(i)) || this.#h.guessing()) return true; this.#fault(false); this.#cc(0, C1 | C2); return false; }
  open(i: number): bigint { const v = unpack80(this.st(i)); if (v && !(v >> 63n & 0x7fffn) && v & (1n << 63n) - 1n) this.flag(DN); return v; }
  flag(f: number) { this.#h.fpu.sf.flags |= f; }
  get mode(): number { return this.#h.fpu.mode(true); }
  get sf() { return this.#h.fpu.sf; }
  /** A function of these numbers, as an 80-bit number; C1 tells whether it was made greater. */
  of80(name: string, args: bigint[]): bigint {
    const sf = this.sf, n = args.filter((v) => isNan(v, F)); if (n.length) return pack80(this.#h.fpu.nan(F, F, ...args)); const r = real(name, args, { from: F, to: F, mode: this.mode, sf, short: true }); return typeof r === 'string' ? NONE : pack80(r);
  }
  /** Condition bits after a result: C1 by the rounding, C2 when the instruction did not finish. */
  done(more = 0) { this.#cc((this.sf.flags & NX && this.sf.grew ? C1 : 0) | more, C1 | C2); }
  cc(v: number) { this.#cc(v); }
  constant(name: Parameters<typeof known>[0]) { const v = pack80(known(name, F, this.mode, this.sf)); this.sf.flags &= ~NX; this.push(v); this.#cc(this.#one ? C1 : 0, C1); }
  /** The partial remainder of the two first numbers. */
  remainder(near: boolean) {
    if (!this.has(0, 1)) { this.put(0, NONE); return; } const u = this.open(0), v = this.open(1), a = parts(u, F), b = parts(v, F);
    if (a.k === 'nan' || b.k === 'nan') { this.put(0, pack80(this.#h.fpu.nan(F, F, u, v))); this.cc(0); return; } if (a.k === 'inf' || b.k === 'num' && !b.m) { this.flag(NV); this.put(0, NONE); this.cc(0); return; }
    if (b.k === 'inf' || !a.m) { this.cc(0); return; } const top = (x: Parts) => x.e + bitLength(x.m), D = top(a) - top(b); let q = 0n, r = a.m, e = a.e, s = a.s;
    // a quotient of 64 bits or more is taken in several times: the program goes on as long as C2 is set
    const k = D < 64 ? 0 : D - (D & 31 | 32), be = b.e + k;
    if (D >= -1) { e = Math.min(a.e, be); const x = a.m << B(a.e - e), y = b.m << B(be - e); q = x / y; r = x - q * y; if (near && !k && (2n * r > y || 2n * r === y && q & 1n)) { q++; r -= y; } if (r < 0n) { s = !s; r = -r; } }
    const f = this.sf.flags; this.put(0, pack80(r ? this.sf.round(s, r, e, F, RNE) : zero(F, a.s))); this.sf.flags = f; this.cc(k ? C2 : (q & 4n ? C0 : 0) | (q & 2n ? C3 : 0) | (q & 1n ? C1 : 0));
  }
  /** Content of the first register: C1 its sign, C3 C2 C0 its kind. */
  examine() {
    const v = this.st(0), e = Number(v >> 64n & 0x7fffn), m = v & M64, s = v >> 79n ? C1 : 0;
    this.cc(s | (this.empty(0) ? C3 | C0 : !e ? m ? C3 | C2 : C3 : !(m >> 63n) ? 0 : e === 0x7fff ? m << 1n & M64 ? C0 : C2 | C0 : C2));
  }
  scale() {
    if (!this.has(0, 1)) { this.put(0, NONE); return; } const u = this.open(0), v = this.open(1), a = parts(u, F), b = parts(v, F), bad = () => { this.flag(NV); this.put(0, NONE); };
    if (a.k === 'nan' || b.k === 'nan') this.put(0, pack80(this.#h.fpu.nan(F, F, u, v))); else if (b.k === 'inf') { if (b.s ? a.k === 'inf' : a.k === 'num' && !a.m) bad(); else if (b.s) this.put(0, pack80(zero(F, a.s))); else this.put(0, pack80(inf(F, a.s))); }
    else if (a.k === 'num' && a.m) { const n = Math.min(65536, b.e >= 0 ? b.m ? Number(b.m) * 2 ** Math.min(b.e, 900) : 0 : Number(b.m >> B(Math.min(-b.e, 20_000)))); this.put(0, pack80(this.sf.round(a.s, a.m, a.e + (b.s ? -n : n), F, this.mode))); }
    this.done();
  }
  /** Exponent and fraction of the first number: the fraction ends up above. */
  extract() {
    if (!this.has(0)) { this.put(0, NONE); this.push(NONE); return; } const u = this.open(0), a = parts(u, F); let x: bigint, m: bigint;
    if (a.k === 'nan') x = m = this.#h.fpu.nan(F, F, u); else if (a.k === 'inf') { x = inf(F); m = u; } else if (!a.m) { this.flag(DZ); x = inf(F, true); m = u; } else { const n = bitLength(a.m) - 1; x = this.sf.fromInt(B(a.e + n), F, RNE); m = this.sf.round(a.s, a.m, -n, F, RNE); }
    this.put(0, pack80(x)); this.push(pack80(m)); this.#cc(this.#one ? C1 : 0, C1);
  }
  /** Sine, cosine or tangent; what they add above, if any. A number of 2^63 or more is left as it is, with C2 set. */
  circle(name: string, more?: 'cos' | 'one') {
    if (!this.has(0)) { this.put(0, NONE); if (more) this.push(NONE); return; } const v = this.open(0), a = parts(v, F); if (a.k === 'num' && a.m && a.e + bitLength(a.m) > 63) { this.done(C2); return; }
    const r = this.of80(name, [v]), none = a.k !== 'num', two = !more ? 0n : more === 'cos' ? this.of80('cos', [v]) : none ? r : ONE; this.put(0, r); this.done(); if (more) { this.push(two); if (this.#one) this.#cc(C1, C1); }
  }
  /** A function of one number in its place. */
  single(name: string) { if (!this.has(0)) { this.put(0, NONE); return; } this.put(0, this.of80(name, [this.open(0)])); this.done(); }
  /** A function of the two first numbers, in the place of the second; the first one leaves. */
  pair(name: string, ordinate: boolean) { const ok = this.has(0, 1), r = ok ? this.of80(name, ordinate ? [this.open(1), this.open(0)] : [this.open(0), this.open(1)]) : NONE; this.put(1, r); this.done(); this.pop(); }

  // ---------- decimal numbers, whole state
  /** Decimal number of 18 digits to a number, and back. */
  bcd(name: string, v: bigint): bigint | null {
    if (name === 'from_bcd') { let x = 0n; for (let k = 17; k >= 0; k--) x = x * 10n + (v >> B(4 * k) & 15n); const s = (v >> 79n & 1n) === 1n; return pack80(x ? this.sf.round(s, x, 0, F, RNE) : zero(F, s)); }
    if (name !== 'to_bcd') return null; let r = NO_BCD; const u = unpack80(v), a = parts(u, F), sf = this.sf, keep = sf.flags; sf.flags = 0; const x = sf.toInt(u, F, 64, true, this.mode), n = x < 0n ? -x : x;
    if (sf.flags & NV || n >= 10n ** 18n) sf.flags = NV; else r = (a.s ? 0x80n << 72n : 0n) | B(`0x${n}`); this.#h.fpu.told(sf.flags); sf.flags = keep; return r;
  }
  /** FXSAVE, XSAVE and their kin; the tags are kept there as one bit for each register that holds something. */
  save(name: string, va: bigint) {
    const h = this.#h, at = h.at(va), x = name.startsWith('x'), mask = x ? Number(h.reg('EAX') & 7n) : 3, q = name.endsWith('64'), n = h.wide ? 16 : 8, put = (o: number, k: number, v: bigint) => h.store(at + o, k, v);
    if (mask & 1) { let t = 0; for (let i = 0; i < 8; i++) if ((this.#tw.get() >> 2 * i & 3) !== 3) t |= 1 << i; put(0, 2, B(this.#cw.get())); put(2, 2, B(this.#sw.get())); put(4, 2, B(t)); put(6, 2, B(this.#op?.get() ?? 0)); put(8, 8, h.reg('FPUInstructionPointer') & (q ? M64 : 0xffffffffn)); put(16, 8, h.reg('FPUDataPointer') & (q ? M64 : 0xffffffffn)); for (let i = 0; i < 8; i++) put(32 + 16 * i, 16, this.st(i)); }
    if (mask & 6 || !x) { put(24, 4, h.reg('MXCSR')); put(28, 4, 0xffffn); } if (mask & 2) for (let i = 0; i < n; i++) put(160 + 16 * i, 16, h.reg(`XMM${i}`));
    if (x) { put(512, 8, B(mask) | h.load(at + 512, 8) & ~7n); if (/^xsave[cs]/.test(name)) put(520, 8, 1n << 63n | B(mask)); if (mask & 4) for (let i = 0; i < n; i++) put(576 + 16 * i, 16, h.reg(`YMM${i}`) >> 128n); }
  }
  restore(name: string, va: bigint) {
    const h = this.#h, at = h.at(va), x = name.startsWith('x'), asked = x ? Number(h.reg('EAX') & 7n) : 3, there = x ? Number(h.load(at + 512, 8) & 7n) : 3, n = h.wide ? 16 : 8, get = (o: number, k: number) => h.load(at + o, k);
    if (asked & 1) {
      const here = there & 1; this.#cw.set(here ? Number(get(0, 2)) | 0x40 : 0x37f); this.#sw.set(here ? Number(get(2, 2)) : 0); const t = here ? Number(get(4, 1)) : 0; let w = 0; for (let i = 0; i < 8; i++) if (!(t >> i & 1)) w |= 3 << 2 * i; this.#tw.set(w); this.#sync();
      if (here) { this.#op?.set(Number(get(6, 2))); h.setReg('FPUInstructionPointer', get(8, 8)); h.setReg('FPUDataPointer', get(16, 8)); } const given = this.given; for (let i = 0; i < 8; i++) h.setReg(`ST${i}`, here ? get(32 + 16 * i, 10) : 0n); this.#tw.set(w); this.given = given;
    }
    if (asked & 6) h.setReg('MXCSR', there & 2 || !x ? get(24, 4) & 0xffffn : 0x1f80n); if (asked & 2) for (let i = 0; i < n; i++) h.setReg(`XMM${i}`, there & 2 ? get(160 + 16 * i, 16) : 0n);
    if (asked & 4) for (let i = 0; i < n; i++) h.setReg(`YMM${i}`, h.reg(`XMM${i}`) | (there & 4 ? get(576 + 16 * i, 16) << 128n : 0n));
  }
}
const ONE = 0x3fff8000000000000000n;
/** Instructions D9 E5 to D9 FF whose p-code is not what the processor does. */
const OWN: Record<number, (x: X87) => void> = {
  0xe5: (x) => x.examine(), 0xe9: (x) => x.constant('log2ten'), 0xea: (x) => x.constant('log2e'), 0xeb: (x) => x.constant('pi'), 0xec: (x) => x.constant('log10two'), 0xed: (x) => x.constant('ln2'),
  0xf0: (x) => x.single('exp2m1'), 0xf1: (x) => x.pair('ylog2', false), 0xf2: (x) => x.circle('tan', 'one'), 0xf3: (x) => x.pair('atan2', true), 0xf4: (x) => x.extract(), 0xf5: (x) => x.remainder(true), 0xf8: (x) => x.remainder(false),
  0xf9: (x) => x.pair('ylog2p1', false), 0xfb: (x) => x.circle('sin', 'cos'), 0xfd: (x) => x.scale(), 0xfe: (x) => x.circle('sin'), 0xff: (x) => x.circle('cos'),
};
