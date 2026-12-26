// P-code emulator: runs code of any supported processor, without ever launching the binary.
import { helper, Jump } from './helpers.ts';
import { makeThread, threadCall, type Thread } from './thread.ts';
import { Pushes, removed } from './cleanup.ts';
import { Sleigh, type Fetch, type Lifted, type Varnode } from '../engines/sleigh/sleigh.ts';
import { OP } from '../engines/sleigh/sla.ts';
import { Contexts } from '../engines/sleigh/context.ts';
import { convention, callInstruction, NONE, type Conv } from './convention.ts';
import { ADDRESS, decode, encode, fromExtended, layout, roomOf, Values, type Arg, type Fp, type Kind, type Num, type Piece } from './floats.ts';
import { libc, type Next } from './libc.ts';
import { segmentRule, type Segments } from '../engines/sleigh/languages.ts';
import type { Import, Program } from '../native/program.ts';
import { descriptorSlots } from '../native/elflink.ts';
import { demangle } from '../native/demangle.ts';
import { plural } from '../util/cut.ts';

import { bytes, big, crc, fromFloat as fromF, fromInt, toFloat as toF } from './simd.ts';
import { type Cell, Fpu } from './fpu.ts';
import { strings, x86Rough, x86Vector } from './x86vec.ts';
import { type Act, X87 } from './x87.ts';
import { loongMemory, loongScalar, loongVector } from './loongvec.ts';
import { alternate, sparcNamed, type SparcHost } from './sparcops.ts';
import { A64_INLINE, A64_WHOLE, a64Plan, type Plan, type PlanMemory } from './a64vec.ts';
import { A32_INLINE, A32_OPS, a32Plan } from './a32vec.ts';
import { PPC_INLINE, PPC_OPS, PPC_WHOLE, ppcPlan } from './ppcvec.ts';
import { Riscv } from './rvops.ts';
import { csrMaker, riscvCsrNumber } from '../native/hwregs.ts';
import { declared } from '../native/declared.ts';

const M = (n: number) => (1n << BigInt(n * 8)) - 1n;
const sx = (v: bigint, n: number) => BigInt.asIntN(n * 8, v);


export { convention, type Conv } from './convention.ts';
export interface EmuOptions { maxSteps?: number; trace?: number; until?: number; signal?: AbortSignal; onCall?: (e: Emulator, target: number, name: string) => boolean | void; /** Number of named arguments of a function that takes a variable number of them. */ named?: number }
/** What the register for a floating-point result holds: as a single, as a double, whichever makes sense there. */
export interface FloatResult { reg: string; single?: number; double?: number; /** The function wrote it. */ set: boolean }
export interface EmuResult { stop: string; steps: number; ret: bigint; pc: number; trace: string[]; calls: string[]; writes: number; out: string; unknown: string[]; /** Operations given exactly where the processor only approximates. */ rough: string[]; /** What was taken for granted about the stack, in words. */ guesses: string[]; /** Processor described to a program that asks with cpuid. */ cpu?: string; /** Memory read before anything was written there, taken as zero. */ blank: number[]; float?: FloatResult }
class Stop extends Error {}
/** An instruction done, that neither calls nor jumps. */
const DONE = { call: undefined, ret: false, jump: false, at: 0 };
/** Operations at which the plan of an instruction without a special operation runs: those that compute in floating point. */
/** ±(a × b) ± c, the product rounded with the sum. */
interface Fused { a: Varnode; b: Varnode; c: Varnode; neg: boolean; sub: boolean }
/** Sums, by their place among the operations, of a product of the same instruction that nothing else reads. */
function fusedIn(ops: Lifted['ops']): Map<number, Fused> | null {
  let r: Map<number, Fused> | null = null; const same = (x: Varnode | null | undefined, y: Varnode) => !!x && x.space === y.space && x.off === y.off && x.size === y.size;
  ops.forEach((o, i) => {
    if (o.op !== OP.FLOAT_ADD && o.op !== OP.FLOAT_SUB) return;
    for (const k of [0, 1]) {
      let v = o.in[k], neg = false, j = i - 1; while (j >= 0 && !same(ops[j].out, v)) j--; if (j >= 0 && ops[j].op === OP.FLOAT_NEG) { neg = true; v = ops[j].in[0]; for (j--; j >= 0 && !same(ops[j].out, v);) j--; }
      const p = ops[j]; if (j < 0 || p.op !== OP.FLOAT_MULT || p.out!.size !== o.out!.size || ops.some((q, x) => x > j && x < i && (same(q.out, p.in[0]) || same(q.out, p.in[1])))) continue;
      const sub = o.op === OP.FLOAT_SUB; (r ??= new Map()).set(i, { a: p.in[0], b: p.in[1], c: o.in[1 - k], neg: neg !== (sub && k === 1), sub: sub && k === 0 }); return;
    }
  });
  return r;
}
const FLOATING = new Set<number>([OP.FLOAT_EQUAL, OP.FLOAT_NOTEQUAL, OP.FLOAT_LESS, OP.FLOAT_LESSEQUAL, OP.FLOAT_NAN, OP.FLOAT_ADD, OP.FLOAT_SUB, OP.FLOAT_MULT, OP.FLOAT_DIV, OP.FLOAT_NEG, OP.FLOAT_ABS, OP.FLOAT_SQRT, OP.INT2FLOAT, OP.FLOAT2FLOAT, OP.TRUNC, OP.CEIL, OP.FLOOR, OP.ROUND]);
const BASE_STACK = 0x7ff0_0000_0000 / 2;
/** The other memory spaces of a processor follow each other far above its main memory. */
const SPACE = 2 ** 44;
/** Call in progress: where it comes back, and what is left to do of the instruction then. */
interface Frame { ret: number; sp: bigint; thumb: boolean; insn: Lifted; rest: number }
const four = (s: string) => Buffer.from(s.padEnd(4, '\0'), 'latin1').readUInt32LE(0);
/** Answers of cpuid (EAX, EBX, EDX, ECX), limited to the instructions simulated here, so that a program picks code that runs. */
const CPUID = new Map<number, number[]>([
  [0, [7, four('Genu'), four('ineI'), four('ntel')]], [1, [0x506e3, 0x10800, 0x07808111, 0x42d82203]], [7, [0, 0x20000308, 0, 0]], [0x80000000, [0x80000008, 0, 0, 0]], [0x80000001, [0, 0, 0x28100800, 0x21]],
  ...['Opsis emulator, ', 'simulated x86 pr', 'ocessor'].map((s, k): [number, number[]] => [0x80000002 + k, [0, 4, 12, 8].map((o) => four(s.slice(o, o + 4)))]), [0x80000006, [0, 0, 0, 0x01006040]], [0x80000008, [0x3027, 0, 0, 0]],
]);
/** Register of the thread area on systems where it is an ordinary one. */
const RESOLVED = new WeakMap<Program, Map<number, bigint>>();
/** Stack pointer to start with on processors whose stack has a place of its own. */
const STACKS: [RegExp, number][] = [[/^80(51|251|390)/, 0x60], [/^8048/, 8], [/^65/, 0x1f0], [/^(6805|HC05)/, 0xf0], [/^PIC-1/, 0], [/^(PIC-24|dsPIC)/, 0x1000], [/^H(C|CS)-12/, 0x3f00], [/^M8C/, 0x80], [/^avr8/, 0x20ff]];

/** Processors whose calls always use the floating-point registers, or never by a choice of the compiler. */
const ALWAYS_HARD = /^(AARCH64|sparc|PowerPC:..:64|pa-risc|x86)/i;
export class Emulator {
  readonly p: Program; readonly s: Sleigh; readonly conv: Conv; readonly regs: Uint8Array; readonly rdv: DataView; readonly uniq: Uint8Array; readonly udv: DataView;
  #pages = new Map<number, Uint8Array>(); #cache = new Map<number, Lifted>(); #ctx: Uint32Array; #cx: Contexts; #ctxT: Uint32Array | null; #thumb = false; #be: boolean; #wrap: number;
  pc = 0; steps = 0; heap: number; out = ''; calls: string[] = []; unknown = new Set<string>(); rough = new Set<string>(); guesses = new Set<string>(); cpu = ''; writes = 0; blank = new Set<number>(); #stackTop: number; #sizes = new Map<number, number>(); files = 0;
  readonly #fpu: Fpu; /** The stack of the x87 and what goes with it. */ readonly #x87: X87 | null;
  /** Bytes of an address of the code, for jumps computed by the program. */
  #unit: number;
  /** Space the pointers of the program designate when it is not the one of the code (AVR, PIC, PIC24), or 0. */
  #data: number; #image = new Set<number>(); #low: boolean;
  #frames: Frame[] = []; #home = -1; #windows: { n: number; regs: bigint[] }[] = []; #saved: bigint[][] = [];
  /** Memory that nothing describes is ordinary RAM: programs without a system. */
  readonly #open: boolean;
  /** Segmented addresses: how the processor joins a segment and an offset. */
  #seg: Segments | null; #paged: boolean;
  /** Registers whose value is known on entry (global pointers). */
  readonly fixed: { name: string; val: number }[];
  constructor(p: Program, fixed: { name: string; val: number }[] = []) {
    this.fixed = fixed;
    this.p = p;
    this.s = Sleigh.get(p.arch.lang);
    this.conv = convention(p.arch.lang, p.arch.compiler);
    this.#be = this.s.bigEndian; this.#x86 = /^x86/.test(p.arch.lang); this.#loong = /^loongarch/i.test(p.arch.lang);
    this.#byText = /^AARCH64/i.test(p.arch.lang) ? { re: /^(NEON_|MP_INT_|a64_TBL|SIMD_PIECE)/, inline: A64_INLINE, whole: A64_WHOLE, plan: a64Plan } : /^ARM:/i.test(p.arch.lang) ? { re: A32_OPS, inline: A32_INLINE, plan: a32Plan }
      : /^PowerPC:/i.test(p.arch.lang) ? { re: PPC_OPS, inline: PPC_INLINE, whole: PPC_WHOLE, plan: ppcPlan } : null;
    let max = 0x10000;
    for (const r of this.s.registers.values()) max = Math.max(max, r.off + r.size);
    this.regs = new Uint8Array(max + 64); this.rdv = new DataView(this.regs.buffer);
    this.uniq = new Uint8Array(1 << 24); this.udv = new DataView(this.uniq.buffer);
    this.#fpu = new Fpu(p.arch.lang, (n) => this.cell(n), (why) => { throw new Stop(why); });
    this.#x87 = this.#x86 && this.s.registers.has('FPUTagWord') && p.arch.bits >= 32 ? new X87({ reg: (n) => this.reg(n), setReg: (n, v) => { const r = this.#register(n); this.#put(this.regs, this.rdv, r.off, r.size, v); }, cell: (n) => this.cell(n), value: (v) => this.#get(v), load: (a, n) => this.load(a, n), store: (a, n, v) => this.store(a, n, v), at: (v) => this.at(v), fpu: this.#fpu, guessing: () => this.unknown.size > 0, wide: p.arch.bits === 64 }) : null;
    this.#rv = /^RISCV:/i.test(p.arch.lang) ? this.#riscv() : null; this.#control = this.#rv ? this.s.spaces.find((x) => x?.name === 'csreg')?.index ?? -1 : -1;
    this.#ctx = this.s.context(p.context);
    // the start-up code sets it before anything else: a function called alone needs it too
    if (p.execTable) this.#rv?.setTable(p.va(p.execTable.at));
    this.#cx = new Contexts(this.s);
    this.#ctxT = p.arch.cpu === 'arm' ? this.s.context({ ...p.context, TMode: 1 }) : null;
    this.#wrap = p.arch.bits >= 64 ? 0 : 2 ** Math.max(16, p.arch.bits === 16 ? 24 : p.arch.bits);
    const lang = p.arch.lang, small = p.arch.bits < 32 || /^TI_MSP430X/.test(lang), own = /^(avr8|PIC-24|dsPIC|PIC-1)/.test(lang) ? this.s.spaces.find((x) => x?.kind === 'proc' && /^(mem|ram|DATA)$/.test(x.name) && x.index !== this.s.codeSpace.index) : undefined;
    this.#seg = segmentRule(lang); this.#paged = /^HCS-12/.test(lang) && this.s.codeSpace.size > 2;
    this.#low = small; this.#unit = this.s.codeSpace.wordsize || 1; this.#data = own?.index ?? 0; this.#open = p.os === 'baremetal' || small;
    for (const x of this.s.spaces) if (x?.kind === 'proc' && x.name === 'codebyte') this.#image.add(x.index);
    this.#slots();
    // x32: the grammar extends the sign of the addresses in 32 bits
    const top = p.psize >= 8 ? BASE_STACK : !small ? p.arch.bits === 64 ? 0x7ffe0000 : 0xbffe0000 : STACKS.find(([re]) => re.test(lang))?.[1] ?? this.#hole(0xff00, 0x440) + 0x400;
    this.#stackTop = top;
    this.heap = p.psize >= 8 ? 0x6000_0000_0000 / 4 : !small ? p.arch.bits === 64 ? 0x40000000 : 0x70000000 : this.#data ? 0x4000 : this.#hole(0x9000, 0x800, top - 0x400);
    // The grammar leaves out what the decompiler need not see: here everything is done. The register windows of the SPARC,
    // saved wrongly by the published grammar (l3 for l2, l6 for l7), are kept by the emulator.
    const spare = /^sparc/i.test(lang), mode = this.s.registers.get('DECOMPILE_MODE'); if (spare) this.#sparc = this.#sparcHost(); if (spare && mode) this.#mode = mode.off;
    for (const t of this.s.tracked) this.setReg(t.reg, t.reg === 'DECOMPILE_MODE' && !spare ? 0n : t.val);
    // Control of the floating point as the system gives it: every exception masked, rounding to the nearest; 53 bits in the x87 on Windows, 64 elsewhere
    if (this.#x86) { this.setReg('FPUControlWord', p.os === 'windows' ? 0x27fn : 0x37fn); if (this.s.registers.has('MXCSR')) this.setReg('MXCSR', 0x1f80n); }
    // SH-4: the precision its functions start with; small numbers are kept on Linux, taken as zero by the start-up code of the other systems
    if (this.s.ctxVars.has('FP_PR')) { this.#fpModes = [0, 1, 2, 3].map((m) => this.s.context({ ...p.context, FP_PR: m >> 1, FP_SZ: m & 1 })); this.setFpscr(BigInt((p.context.FP_PR ?? 0) << 19 | (p.os === 'linux' ? 0 : 1 << 18))); }
    this.setReg(this.conv.sp, BigInt(top));
    for (const [r, v] of Object.entries(p.regs ?? {})) this.setReg(r, BigInt(v));
    for (const { name, val } of fixed) if (this.s.registers.has(name)) this.setReg(name, p.va(val));
    if (p.os === 'windows' && lang === 'x86:LE:32:default') this.#pushes = new Pushes(this.s);
    this.#thread = makeThread(this, { has: (r) => this.s.registers.has(r), free: this.#open, small }); this.writes = 0;
  }
  /** Register by which the SPARC grammar skips the windows, and the windows. */
  #mode = -1; #kept: bigint[][] = [];
  #window9(save: boolean) {
    const h = this.#sparc!, l = [24, 25, 26, 27, 28, 29, 30, 31, 16, 17, 18, 19, 20, 21, 22, 23];
    if (save) this.#kept.push(l.map((n) => h.x(n))); else { const w = this.#kept.pop(); if (w) l.forEach((n, i) => h.setX(n, w[i])); }
  }
  /** What the named operations of the SPARC and its accesses to other address spaces use. */
  #sparc: SparcHost | null = null;
  #sparcHost(): SparcHost {
    const names = Array.from({ length: 32 }, (_, n) => (n === 14 ? 'sp' : n === 30 ? 'fp' : 'goli'[n >> 3] + (n & 7))), split = this.s.registers.has('g1_h'), wide = this.p.arch.bits === 64;
    return {
      x: (n) => (!n ? 0n : split ? this.reg(`${names[n]}_h`) << 32n | this.reg(names[n]) : this.reg(names[n])), setX: (n, v) => { if (!n) return; this.setReg(names[n], v); if (split) this.setReg(`${names[n]}_h`, v >> 32n); },
      reg: (n) => this.reg(n), setReg: (n, v) => this.setReg(n, v), load: (a, n) => this.load(this.#addr(a), n), store: (a, n, v) => this.store(this.#addr(a), n, v),
      windows: this.#kept, address: (v) => BigInt.asUintN(wide ? 64 : 32, v), fpu: this.#fpu, stop: (why) => { throw new Stop(why); },
    };
  }
  /** Operations of the instruction in a delay slot already done by the operation before them. */
  #skip = 0;
  /** An access to an address space that is not plain memory: done from the instruction (this one or the one of its delay slot). */
  #space(asi: number): void {
    const l = this.#fpu.now as Lifted, at = this.pc - l.len, apart = (w: number) => w >>> 30 === 3 && (w >>> 19 & 0x3f) >= 0x10 && (w >>> 19 & 0x10) !== 0 && (w >>> 19 & 0x3f) !== 0x3d; let w = Number(this.load(at, 4));
    if (apart(w)) this.#done = true;
    else { w = Number(this.load(at + 4, 4)); if (!apart(w)) return; const ops = this.#lift(at + 4).ops; this.#skip = ops.length - 1 - ops.findIndex((o) => o.op === OP.CALLOTHER); }
    alternate(w, asi, this.#sparc!);
  }
  /** The current thread: its address and the one of its variables. */
  #thread: Thread = { at: 0, block: 0 };
  /** Slots of the imported functions, page by page, and the address each one leads to. */
  /** Base register of the program, second word of a function descriptor. */
  get #base(): bigint { const r = this.fixed.find((x) => x.name === 'r2' || x.name === 'r19'); return r ? this.p.va(r.val) : 1n; }
  #slotPages = new Map<number, number[]>(); #outside = new Map<number, Import>(); #slotTo = new Map<number, number>(); #beyond: [number, number] = [0, 0];
  #slots() {
    const p = this.p; if (p.psize < 4 || !p.importAt.size) return;
    const n = p.importAt.size * 64, base = (p.psize >= 8 ? [0x5e00_0000_0000, 0x5f00_0000_0000] : [...(p.arch.bits === 64 ? [] : [0xe8000000, 0xd8000000]), 0x68000000, 0x58000000, 0x48000000]).find((a) => !p.segs.some((s) => s.start < a + n && s.end > a)); if (base === undefined) return;
    this.#beyond = [base, base + n]; const words = p.elf ? descriptorSlots(p.elf) && p.elf.machine === 21 : false;
    let at = base; for (const [a, im] of p.importAt) { if (p.isExec(a) && !(p.elf && descriptorSlots(p.elf))) continue; this.#slotTo.set(a, at); this.#outside.set(at, im); const q = Math.floor(a / 4096), l = this.#slotPages.get(q); if (l) l.push(a); else this.#slotPages.set(q, [a]); if (words) this.store(at, p.psize, p.va(at)); at += 64; }
  }
  /** Stand-in of the function a descriptor of a thread-local variable names. */
  #ofDescriptor = 0;
  #descriptorCall(): number { if (!this.#ofDescriptor) { const a = this.#ofDescriptor = this.#beyond[1] || 0x5d00_0000; this.#beyond = [this.#beyond[0] || a, a + 64]; this.#outside.set(a, { name: '_dl_tlsdesc_return', lib: '', addr: a } as Import); } return this.#ofDescriptor; }
  #words(g: Uint8Array, o: number, v: bigint, n: number) { for (let i = 0; i < n; i++) { if (o + i < 4096) g[o + (this.#be ? n - 1 - i : i)] = Number(v & 255n); v >>= 8n; } }
  #put32(g: Uint8Array, o: number, v: bigint) { for (let i = 0, n = this.p.psize; i < n; i++) { if (o + i >= 0 && o + i < 4096) g[o + (this.p.arch.le ? i : n - 1 - i)] = Number(v & 255n); v >>= 8n; } }
  /** Runs a function that chooses another as it is, without going on in its answer. */
  #plain = false;
  /** Address an IFUNC resolver answers: it is run in an emulator of its own. */
  #resolve(fn: number): bigint {
    let known = RESOLVED.get(this.p); if (!known) RESOLVED.set(this.p, (known = new Map())); const hit = known.get(fn); if (hit !== undefined) return hit; known.set(fn, this.p.va(fn));
    try { const e = new Emulator(this.p, this.fixed); e.#plain = true; const r = e.call(fn, [], { maxSteps: 50_000 }), a = this.p.toOff(r.ret); if (r.stop === 'function return' && (this.p.isExec(a - (this.p.arch.cpu === 'arm' ? a % 2 : 0)) || this.#descriptor(a))) known.set(fn, r.ret); } catch { /* the resolver itself */ }
    return known.get(fn)!;
  }
  /** Highest free stretch of a small address space, below “from” (and away from “not”). */
  #hole(from: number, n: number, not = -1): number {
    for (let a = from - n; a >= 0x100; a -= 0x100) { if (not >= 0 && a < not + 0x480 && a + n > not) continue; let used = false; for (let o = 0; o < n && !used; o += 16) used = this.p.mapped(a + o); if (!used) return a; }
    return 0x200;
  }
  /** Place of an address of another space in the memory of the emulator. */
  #place(space: number, a: number): number { return space === this.s.codeSpace.index || this.#image.has(space) ? a : space * SPACE + a; }

  /** Place of an address the program handles as data. */
  dataAt(a: number): number { return this.#data ? this.#place(this.#data, a) : a; }
  /** Address in the 24-bit map of a paged HCS12 of an address the processor handles: its page register gives the middle window. */
  #window(a: number): number { const w = a >> 14; return w === 3 ? 0xfc000 | a & 0x3fff : w === 1 ? 0xf8000 | a & 0x3fff : w === 2 ? Number(this.reg('PPAGE')) << 14 | a & 0x3fff : 0xf4000 | a; }
  /** Place of the top of the stack in the memory of the emulator. */
  stack(): number { const sp = this.#addr(this.reg(this.conv.sp)); return this.p.arch.cpu === 'x16' && this.#seg ? (Number(this.reg('SS')) << this.#seg.shift) + sp : this.#paged ? this.#window(sp % 65536) : this.dataAt(sp); }
  /** Segment of the code at an address of a 16-bit program: the closest one that starts before it. */
  #codeSegment(a: number): number { const at = a, near = (this.p.codeSegs ?? []).filter((s) => s * 16 <= at && at - s * 16 < 0x10000); return near.at(-1) ?? Math.floor(at / 0x10000) * 0x1000; }
  /** Address as the program knows it, with its space when it is not the main one. */
  name(a: number): string { const k = Math.floor(a / SPACE); return k > 0 && this.p.arch.bits < 64 && this.s.spaces[k] ? `${this.s.spaces[k]!.name}:0x${(a - k * SPACE).toString(16)}` : this.p.fmt(a); }
  // ---------- Memory ----------
  #page(n: number, write: boolean): Uint8Array | null {
    let g = this.#pages.get(n);
    if (g) return g;
    const a = n * 4096;
    let any = false;
    for (let o = 0; o < 4096; o += 256) if (this.p.mapped(a + o)) { any = true; break; }
    if (!any && !write && !(a + 4096 > this.#beyond[0] && a < this.#beyond[1])) { if (!this.p.segs.some((s) => s.start < a + 4096 && s.end > a)) return null; any = true; }
    g = new Uint8Array(4096);
    if (any) for (const s of this.p.segs) { const lo = Math.max(a, s.start), hi = Math.min(a + 4096, s.end); if (hi <= lo) continue; const d = s.data.subarray(lo - s.start, hi - s.start); g.set(d, lo - a); }
    // Imported functions: each slot leads to an address of its own, where nothing is
    if (any) for (const s of this.#slotPages.get(n) ?? []) { this.#put32(g, s - a, this.p.va(this.#slotTo.get(s)!)); if (this.p.elf && descriptorSlots(this.p.elf)) this.#put32(g, s - a + this.p.psize, this.#base); }
    // Pointers relocated by the loader
    if (any && this.p.ptrs.size) for (let o = 0; o < 4096; o += this.p.psize >= 8 ? 4 : 2) { const t = this.p.ptrs.get(a + o); if (t !== undefined) this.#put32(g, o, this.p.va(t) | (this.p.arch.cpu === 'arm' && this.p.thumb.has(t) && this.p.isExec(t) ? 1n : 0n)); }
    // Numbers the linker or the loader computes for the thread-local storage, and the function their descriptors name
    const tls = any ? this.p.tls : null; if (tls && (tls.words.size || tls.calls?.length)) { const W = this.#x86 && this.p.arch.bits === 64 ? 8 : this.p.psize; for (let o = 0; o < 4096; o += 2) { const v = tls.words.get(a + o); if (v !== undefined) this.#words(g, o, v, W); } for (const c of tls.calls ?? []) if (c >= a && c < a + 4096) this.#words(g, c - a, this.p.va(this.#descriptorCall()), W); }
    this.#pages.set(n, g);
    if (any && this.p.resolvers.size) for (const [s, fn] of this.p.resolvers) if (s >= a && s < a + 4096) { const v = this.#resolve(fn), d = this.p.pairs.has(s) ? this.#descriptor(this.#addr(v)) : undefined; this.#put32(g, s - a, d ? this.p.va(d.code) : v); if (d) this.#put32(g, s - a + this.p.psize, d.toc); }
    return g;
  }
  /** Makes an area accessible. */
  map(a: number, n: number) { for (let q = Math.floor(a / 4096); q <= Math.floor((a + n - 1) / 4096); q++) this.#page(q, true); }
  alloc(n: number): number { const a = this.heap; n = Math.max(1, n); this.heap += (n + (this.#low ? 16 : 4095 + 32)) & ~15; this.heap = Math.ceil(this.heap / 16) * 16; this.map(this.dataAt(a), n); this.#sizes.set(this.dataAt(a), n); return a; }
  readBytes(a: number, n: number): Uint8Array { const r = new Uint8Array(n); for (let i = 0; i < n;) { const q = Math.floor((a + i) / 4096), o = (a + i) - q * 4096, k = Math.min(n - i, 4096 - o), g = this.#page(q, false); if (!g) { if (Math.abs(a - this.#stackTop) < 0x200000 || a >= SPACE && this.p.arch.bits < 64) { this.map(a + i, k); i += k; continue; } if (this.#open && (this.#low || a + i > 0xff)) { if (this.blank.size < 64) this.blank.add(a + i); i += k; continue; } throw new Stop(`read at unmapped address ${this.p.fmt(a + i)}`); } r.set(g.subarray(o, o + k), i); i += k; } return r; }
  writeBytes(a: number, b: Uint8Array) { for (let i = 0; i < b.length;) { const q = Math.floor((a + i) / 4096), o = (a + i) - q * 4096, k = Math.min(b.length - i, 4096 - o); let g = this.#page(q, false); if (!g) { if ((a > 0xffff || this.#low) && (Math.abs(a - this.#stackTop) < 0x200000) || a >= SPACE && this.p.arch.bits < 64 || this.#open && (this.#low || a + i > 0xff)) g = this.#page(q, true)!; else throw new Stop(`write at unmapped address ${this.p.fmt(a + i)}`); } g.set(b.subarray(i, i + k), o); i += k; } this.writes++; }
  load(a: number, n: number): bigint { const b = this.readBytes(a, n); let v = 0n; if (this.#be) for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(b[i]); else for (let i = n - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); return v; }
  store(a: number, n: number, v: bigint) { const b = new Uint8Array(n); for (let i = 0; i < n; i++) { b[this.#be ? n - 1 - i : i] = Number(v & 255n); v >>= 8n; } this.writeBytes(a, b); }
  cstr(a: number, max = 65536): string { let o = ''; const l: number[] = []; for (let i = 0; i < max; i++) { const c = this.readBytes(a + i, 1)[0]; if (!c) break; l.push(c); } o = Buffer.from(l).toString('utf8'); return o; }
  // ---------- Registers ----------
  #register(name: string): { off: number; size: number; space: number } { const r = this.s.registers.get(name) ?? [...this.s.registers.entries()].find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1] ?? this.#byNumber(name); if (!r) throw new Error(`Unknown register: ${name}`); return r; }
  /** A register as a number, for what is read at each floating-point operation. */
  cell(name: string): Cell | null {
    const r = this.s.registers.get(name), d = this.rdv, g = this.regs, le = !this.#be; if (!r || r.space !== this.s.registerSpace) return null; const { off, size } = r, o = off + (le || size < 4 ? 0 : size - 4);
    if (size === 1) return { get: () => g[off], set: (v) => { g[off] = v; } }; if (size === 2) return { get: () => d.getUint16(off, le), set: (v) => d.setUint16(off, v & 0xffff, le) }; return { get: () => d.getUint32(o, le), set: (v) => d.setUint32(o, v >>> 0, le) };
  }
  setReg(name: string, v: bigint) { const r = this.#register(name); if (r.space === this.s.registerSpace) { this.#put(this.regs, this.rdv, r.off, r.size, v); this.#rv?.gave(r.off); if (this.#x87 && r.size === 10) { const m = name.match(/^ST(\d)$/i); if (m) this.#x87.gave(Number(m[1])); } } else if (r.space === this.#control) this.#rv!.setCsr(r.off / r.size, v); else this.store(this.#place(r.space, r.off), r.size, BigInt.asUintN(r.size * 8, v)); }
  reg(name: string): bigint { const r = this.#register(name); return r.space === this.s.registerSpace ? this.#fetch(this.regs, this.rdv, r.off, r.size) : r.space === this.#control ? this.#rv!.csr(r.off / r.size) : this.load(this.#place(r.space, r.off), r.size); }
  #fetch(b: Uint8Array, d: DataView, o: number, n: number): bigint { const le = !this.#be; switch (n) { case 1: return BigInt(b[o]); case 2: return BigInt(d.getUint16(o, le)); case 4: return BigInt(d.getUint32(o, le)); case 8: return d.getBigUint64(o, le); } let v = 0n; if (le) for (let i = n - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[o + i]); else for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(b[o + i]); return v; }
  #put(b: Uint8Array, d: DataView, o: number, n: number, v: bigint) { const le = !this.#be; switch (n) { case 1: b[o] = Number(v & 255n); return; case 2: d.setUint16(o, Number(v & 0xffffn), le); return; case 4: d.setUint32(o, Number(v & 0xffffffffn), le); return; case 8: d.setBigUint64(o, v & 0xffffffffffffffffn, le); return; } for (let i = 0; i < n; i++) { b[o + (le ? i : n - 1 - i)] = Number(v & 255n); v >>= 8n; } }
  #get(v: Varnode): bigint {
    if (v.space === 0) return v.off & M(v.size);
    if (v.space === this.s.uniqueSpace) return this.#fetch(this.uniq, this.udv, Number(v.off) & 0xffffff, v.size);
    if (v.space === this.s.codeSpace.index) return this.load(this.#addr(v.off), v.size);
    if (v.space === this.s.registerSpace) return this.#fetch(this.regs, this.rdv, Number(v.off), v.size);
    if (v.space === this.#control) return this.#rv!.csr(Number(v.off) / v.size);
    return this.load(this.#place(v.space, Number(v.off)), v.size);
  }
  #set(v: Varnode, x: bigint) {
    x &= M(v.size);
    if (v.space === this.s.uniqueSpace) this.#put(this.uniq, this.udv, Number(v.off) & 0xffffff, v.size, x);
    else if (v.space === this.s.registerSpace) this.#put(this.regs, this.rdv, Number(v.off), v.size, x);
    else if (v.space === this.s.codeSpace.index) this.store(this.#addr(v.off), v.size, x);
    else if (v.space === this.#control) this.#rv!.write(Number(v.off) / v.size, x);
    else if (v.space !== 0) this.store(this.#place(v.space, Number(v.off)), v.size, x);
  }
  #addr(v: bigint): number { const a = this.p.toOff(v); if (a < 0) { const n = Number(v); return Number.isSafeInteger(n) ? n : Number(BigInt.asUintN(47, v)); } return this.#wrap ? a % this.#wrap : a; }
  // ---------- Execution ----------
  /** SH-4: the context for each value of FPSCR.PR and FPSCR.SZ, which give the floating-point instructions their meaning. */
  #fpModes: Uint32Array[] | null = null;
  /** SH-4: FPSCR and its fields. */
  setFpscr(v: bigint) { this.setReg('FPSCR', v & 0x3fffffn); for (const [n, at, bits] of [['RM', 0, 2], ['FLAG', 2, 5], ['ENABLE', 7, 5], ['CAUSE', 12, 6], ['DN', 18, 1], ['PR', 19, 1], ['SZ', 20, 1], ['FR', 21, 1]] as const) this.setReg(`FPSCR_${n}`, (v >> BigInt(at)) & ((1n << BigInt(bits)) - 1n)); }
  #lift(a: number): Lifted {
    const fp = this.#fpModes ? 2 * Number(this.reg('FPSCR_PR')) + Number(this.reg('FPSCR_SZ')) & 3 : 0, k = this.#thumb ? a + 0.5 : a + fp / 4, c = this.#cache.get(k);
    if (c) return c;
    const fetch: Fetch = Object.assign((x: bigint, n: number) => { const o = this.p.toOff(x); if (o < 0) return null; try { return this.readBytes(o, n); } catch { for (let m = n - 1; m > 0; m--) { try { const b = new Uint8Array(n); b.set(this.readBytes(o, m)); return b; } catch { /* shorter */ } } return null; } }, { itab: this.#rv?.table() ?? undefined });
    const base = this.#thumb && this.#ctxT ? this.#ctxT : this.#fpModes ? this.#fpModes[fp] : this.#ctx;
    const l = this.s.lift(this.p.va(a), fetch, this.#cx.get(a, base), true);
    if (l.commits.length || this.#cx.has(a)) for (const t of this.#cx.note(a, l.len, l.commits, base, (x) => this.p.toOff(x))) { this.#cache.delete(t); this.#cache.delete(t + 0.5); }
    if (this.#cache.size > 200_000) this.#cache.clear();
    this.#cache.set(k, l);
    return l;
  }
  // the lowest bit of an address selects Thumb on 32-bit Arm; RISC-V clears it
  #goto(v: bigint) { let a = this.#addr(v); if (this.p.arch.cpu === 'arm') { if (a % 2) { this.#thumb = true; a--; } } else if (this.#rv && a % 2) a--; this.pc = a; }
  /** Jump to an address computed by the program, in units of the code space. */
  #goBy(v: bigint) { this.#goto(this.#unit > 1 ? v * BigInt(this.#unit) : v); }
  /** Return: to the address the program kept, or right after the call when the grammar does not say where it was kept. */
  #comeBack(v: bigint, size: number) {
    this.#goBy(v); const want = this.#frames.at(-1)?.ret ?? this.#home; if (want < 0 || this.pc === want) return;
    // Addresses kept in two bytes: the segment or the page is the one of the caller
    if (this.p.arch.cpu === 'x16' ? this.reg('IP') === BigInt(want % 65536) : this.#paged && size === 2 && v === BigInt(want % 65536)) { this.pc = want; return; }
    if (this.#paged && size === 2) { this.pc = this.#window(Number(v)); return; }
    // SPARC: “call f; restore” comes back to the register itself; behind the call of a function that gives back a structure, its size
    const plus = this.conv.ra.plus; if (plus && this.#addr(v) + plus === want) { this.pc = want; return; }
    if (plus && this.pc === want + 4 && this.p.arch.bits === 32 && this.#frames.length && this.p.mapped(want) && this.load(want, 4) < 0x1000n) { this.#frames.at(-1)!.ret = want + 4; return; }
    const raw = this.#addr(v); if (raw === want || this.#blind || this.pc === want % 4096 && /^8048/.test(this.p.arch.lang)) this.pc = want;
  }
  /** The call instruction keeps no return address the grammar tells about. */
  #blind = false;
  /** Continues at this address (odd: Thumb code). */
  jumpTo(v: bigint) { if (this.p.arch.cpu === 'arm') this.#thumb = (v & 1n) === 1n; this.#goto(v); }
  /** What is known of an instruction: it calls, it belongs to the x87. */
  #known = new WeakMap<Lifted, { calls: boolean; x87: Act | null }>();
  /** Executes an instruction; returns the target of a call, if any. */
  step(): { insn: Lifted; call?: number; ret?: boolean } {
    const at = this.pc, l = this.#lift(at), next = at + l.len, fpu = this.#fpu; let k = this.#known.get(l); if (!k) this.#known.set(l, k = { calls: l.ops.some((o) => o.op === OP.CALL || o.op === OP.CALLIND), x87: this.#x87?.of(this.readBytes(at, l.len), l) ?? null }); const { calls, x87 } = k;
    const sp = calls ? this.reg(this.conv.sp) : 0n, thumb = this.#thumb;
    this.steps++;
    this.pc = next;
    if (this.#byText) this.#prepare(l, at); fpu.now = l;
    // a stop or a fault during the instruction (trap, system call, division by zero, memory): its address is the instruction's
    let r: { call?: number; ret: boolean; jump: boolean; at: number }; try { const own = this.#rv && this.#own(l, at); if (own) { own(); r = DONE; } else if (x87) { r = DONE; x87(() => { r = this.#run(l, 0); }); } else r = this.#run(l, 0); if (fpu.ran) fpu.settle(); } catch (x) { this.#pending = null; fpu.ran = false; fpu.sf.flags = 0; this.pc = at; throw x; }
    this.#pending = null;
    if (r.call !== undefined) { if (this.#frames.length > 50_000) this.#frames.splice(0, 25_000); // The stack as the function finds it: a call that keeps its return address in a register pushes nothing, the instruction in its delay slot may
      this.#frames.push({ ret: next, sp: this.conv.ra.reg ? this.reg(this.conv.sp) : sp, thumb, insn: l, rest: r.at + 1 }); }
    else if (r.ret || r.jump) {
      // Back from a call: what its instruction still had to do is done now
      let f = this.#frames.at(-1); if (f && f.ret !== this.pc && r.ret) { let k = this.#frames.length - 1; while (k >= 0 && k > this.#frames.length - 64 && this.#frames[k].ret !== this.pc) k--; if (k >= 0 && this.#frames[k].ret === this.pc) { this.#frames.length = k + 1; f = this.#frames[k]; } }
      if (f && f.ret === this.pc) { this.#frames.pop(); if (f.rest < f.insn.ops.length) { const to = this.pc; this.#run(f.insn, f.rest); this.pc = to; } }
    }
    for (const c of l.commits) if (this.#ctxT) { const m = this.#cx.mode(c); if (m !== null && this.#addr(c.addr) === this.pc) this.#thumb = m === 1; }
    return { insn: l, call: r.call, ret: r.ret };
  }
  /** Executes the operations of an instruction, from one of them. */
  #run(l: Lifted, from: number): { call?: number; ret: boolean; jump: boolean; at: number } {
    const ops = l.ops; let call: number | undefined, ret = false, go = false, end = ops.length;
    for (let i = from, guard = 0; i < ops.length; i++) {
      if (++guard > 100_000) throw new Stop('endless internal loop');
      const o = ops[i], I = o.in, n = o.out?.size ?? 0;
      const jump = (): boolean => { if (I[0].space === 0) { i += Number(sx(I[0].off, 8 >= I[0].size ? I[0].size : 8)) - 1; return false; } return true; };
      // An instruction computed from its text without a special operation: at its first floating-point operation (its
      // condition, if any, has passed), or at its first operation (whole), the plan writes the whole result and the rest
      // of the p-code is skipped; without a result from the plan, the p-code runs
      if (this.#pending?.inline && (this.#pending.whole || FLOATING.has(o.op))) { const { plan, vals } = this.#pending; this.#pending = null; const w = plan.run(vals, this.#memory()); if (w) { for (const [r, x] of w) this.setReg(r, x); break; } }
      switch (o.op) {
        case OP.COPY: this.#set(o.out!, this.#get(I[0])); break;
        case OP.LOAD: { const sp = Number(I[0].off), a = this.#get(I[1]), ws = this.s.spaces[sp]?.wordsize ?? 1; if (sp === this.s.registerSpace) this.#set(o.out!, this.#fetch(this.regs, this.rdv, Number(a), n)); else this.#set(o.out!, this.load(sp === this.s.codeSpace.index || sp === 0 ? this.#addr(a * BigInt(ws)) : this.#place(sp, Number(a) * ws), n)); break; }
        case OP.STORE: { const sp = Number(I[0].off), a = this.#get(I[1]), v = this.#get(I[2]), ws = this.s.spaces[sp]?.wordsize ?? 1; if (sp === this.s.registerSpace) this.#put(this.regs, this.rdv, Number(a), I[2].size, v); else { const q = sp === this.s.codeSpace.index || sp === 0 ? this.#addr(a * BigInt(ws)) : this.#place(sp, Number(a) * ws); this.store(q, I[2].size, v); } break; }
        case OP.BRANCH: if (jump()) { this.#goto(I[0].off); i = ops.length; } break;
        case OP.CBRANCH:
          if (I[1].space === this.s.registerSpace && Number(I[1].off) === this.#mode) { const next = ops.slice(i + 1, i + 9).find((x) => x.op === OP.STORE || x.op === OP.LOAD); if (next) this.#window9(next.op === OP.STORE); }
          if (this.#get(I[1]) & 1n) { if (jump()) { this.#goto(I[0].off); i = ops.length; } } break;
        case OP.BRANCHIND: this.#goBy(this.#get(I[0])); go = true; i = ops.length; break;
        case OP.CALL: this.#goto(I[0].off); call = this.pc; end = i; i = ops.length; break;
        case OP.CALLIND: this.#goBy(this.#get(I[0])); call = this.pc; end = i; i = ops.length; break;
        case OP.RETURN: this.#comeBack(this.#get(I[0]), I[0].size); ret = true; i = ops.length; break;
        case OP.CALLOTHER: this.#other(this.s.userops[Number(I[0].off)] ?? '?', I.slice(1), o.out, ops[i + 1]); if (this.#done) { this.#done = false; i = ops.length; } if (this.#skip) { i += this.#skip; this.#skip = 0; } break;
        // a product added to another number by an instruction that rounds once
        case OP.FLOAT_ADD: case OP.FLOAT_SUB: { const f = this.#fused(l, i); this.#set(o.out!, f ? this.#fpu.fma(this.#get(f.a), this.#get(f.b), this.#get(f.c), n, f.neg, f.sub) : this.#eval(o.op, I, n)); break; }
        default: if (o.out) this.#set(o.out, this.#eval(o.op, I, n)); else if (o.op !== OP.SEGMENTOP) throw new Stop(`p-code operation ${o.op} not supported`);
      }
    }
    return { call, ret, jump: go, at: end };
  }
  /** Instructions whose product and sum are rounded together (null: none in this one). */
  readonly #products = new WeakMap<Lifted, Map<number, Fused> | null>();
  #fused(l: Lifted, i: number): Fused | undefined {
    if (!this.#fpu.r.fused) return undefined; let m = this.#products.get(l); if (m === undefined) this.#products.set(l, m = fusedIn(l.ops)); return m?.get(i);
  }
  #eval(op: number, I: Varnode[], n: number): bigint {
    const a = this.#get(I[0]), b = I[1] ? this.#get(I[1]) : 0n, s = I[0].size, B = (x: boolean) => (x ? 1n : 0n);
    switch (op) {
      case OP.INT_ADD: return a + b; case OP.INT_SUB: return a - b; case OP.INT_MULT: return a * b;
      case OP.INT_AND: case OP.BOOL_AND: return a & b; case OP.INT_OR: case OP.BOOL_OR: return a | b; case OP.INT_XOR: case OP.BOOL_XOR: return a ^ b;
      case OP.INT_EQUAL: return B(a === b); case OP.INT_NOTEQUAL: return B(a !== b); case OP.INT_LESS: return B(a < b); case OP.INT_LESSEQUAL: return B(a <= b);
      case OP.INT_SLESS: return B(sx(a, s) < sx(b, s)); case OP.INT_SLESSEQUAL: return B(sx(a, s) <= sx(b, s));
      case OP.INT_ZEXT: return a; case OP.INT_SEXT: return sx(a, s);
      case OP.INT_CARRY: return B(a + b > M(s)); case OP.INT_SCARRY: { const r = sx(a, s) + sx(b, s); return B(r !== sx(r, s)); } case OP.INT_SBORROW: { const r = sx(a, s) - sx(b, s); return B(r !== sx(r, s)); }
      case OP.INT_2COMP: return -a; case OP.INT_NEGATE: return ~a; case OP.BOOL_NEGATE: return a ? 0n : 1n;
      case OP.INT_LEFT: return b >= BigInt(s * 8) ? 0n : a << b; case OP.INT_RIGHT: return b >= BigInt(s * 8) ? 0n : a >> b; case OP.INT_SRIGHT: { const x = sx(a, s); return b >= BigInt(s * 8) ? (x < 0n ? -1n : 0n) : x >> b; }
      case OP.INT_DIV: if (!b) throw new Stop('division by zero'); return a / b; case OP.INT_REM: if (!b) throw new Stop('division by zero'); return a % b;
      case OP.INT_SDIV: if (!b) throw new Stop('division by zero'); return sx(a, s) / sx(b, s); case OP.INT_SREM: if (!b) throw new Stop('division by zero'); return sx(a, s) % sx(b, s);
      case OP.PIECE: return (a << BigInt(I[1].size * 8)) | b; case OP.SUBPIECE: return a >> (b * 8n);
      case OP.POPCOUNT: { let c = 0n; for (let v = a; v; v &= v - 1n) c++; return c; } case OP.LZCOUNT: { let c = 0; for (let k = s * 8 - 1; k >= 0 && !((a >> BigInt(k)) & 1n); k--) c++; return BigInt(c); }
      case OP.SEGMENTOP: return a * 16n + b; case OP.CAST: return a;
      default: { const r = this.#fpu.run(op, a, b, s, n); if (r === undefined) throw new Stop(`p-code operation ${op} not supported`); return r; }
    }
  }
  /** Processor-specific operations, described by a name in SLEIGH. */
  #other(name: string, I: Varnode[], out?: Varnode, next?: Lifted['ops'][number]) {
    const set = (v: bigint) => { if (out) this.#set(out, v); }, v = (k: number) => (I[k] ? this.#get(I[k]) : 0n), q = name.toLowerCase();
    let m: RegExpMatchArray | null;
    if (this.#pending && !this.#pending.inline) { const { plan, vals } = this.#pending; this.#pending = null; const w = plan.run(vals, this.#memory()); if (w) { for (const [r, x] of w) this.setReg(r, x); this.#done = true; return; } }
    if (this.#x86 && this.#intel(name, I, out, next)) return;
    if (this.#loong && this.#loongArch(name, I, out)) return;
    if (this.#sparc) { if (name === 'segment') { this.#space(Number(v(0) & 255n)); return set(0n); } const r = sparcNamed(name, I.map((z) => this.#get(z)), I.map((z) => z.size), out?.size ?? 0, this.#sparc); if (r !== undefined) return set(r ?? 0n); }
    if (this.#rv) { const r = this.#rv.named(name, I.map((z) => this.#get(z)), I.map((z) => z.size), out?.size ?? 0); if (r !== undefined) return set(r ?? 0n); }
    // CRC-32 of the processor (Arm): accumulator, data, polynomial written most significant bit first
    if ((m = q.match(/^crc32([bhwx])$/)) && I.length >= 3) { let p = 0n; for (let k = 0n, x = v(2); k < 32n; k++) p |= (x >> k & 1n) << 31n - k; return set(crc(v(0), bytes(v(1), { b: 1, h: 2, w: 4, x: 8 }[m[1]] ?? 4), Number(p))); }
    if (q === 'mp_int_abs' && I[0]) { const x = BigInt.asIntN(I[0].size * 8, v(0)); return set(x < 0n ? -x : x); }
    if (q === 'setisamode') { if (this.#ctxT) this.#thumb = v(0) !== 0n; return; }
    if (/^(datamemorybarrier|datasynchronizationbarrier|instructionsynchronizationbarrier|lock|unlock|hint\w*|nop|pause|endbr|prefetch\w*|clflush|mfence|lfence|sfence|cacheinvalidate\w*|fence\w*|fence|sync|isync|eieio|disable\w*|enable\w*|exclusivemonitor\w*|clearexclusivelocal|hintpreload\w*)$/.test(q)) return set(0n);
    if (/hasexclusiveaccess|exclusivemonitorpass|exclusivemonitorsstatus/.test(q)) return set(/status/.test(q) ? 0n : 1n);
    // 32-bit Arm: barriers and hints without effect here; saturation of a value already computed (the instructions whose
    // text is known are computed whole before, see a32vec.ts)
    if (/^(\w*barrier|sendevent\w*|waitforevent|waitforinterrupt|hintyield|hintdebug)$/.test(q)) return set(0n);
    if ((m = q.match(/^(un)?signed(does)?saturate$/)) && I.length >= 2) {
      const w = I[0].size, x = m[1] ? v(0) & (1n << BigInt(8 * w)) - 1n : BigInt.asIntN(8 * w, v(0)), bits = Number(v(1)), lo = m[1] ? 0n : -(1n << BigInt(bits - 1)), hi = m[1] ? (1n << BigInt(bits)) - 1n : (1n << BigInt(bits - 1)) - 1n;
      if (bits >= (m[1] ? 0 : 1) && bits <= 64) { const r = x < lo ? lo : x > hi ? hi : x; return set(m[2] ? (r !== x ? 1n : 0n) : r); }
    }
    if (q === 'absolute' && I[0]) { const x = BigInt.asIntN(I[0].size * 8, v(0)); return set(x < 0n ? -x : x); }
    if (/^rdtsc|^gettimebase|^rdcycle/.test(q)) return set(BigInt(this.steps));

    if (this.#seg && name === this.#seg.op) { const s = v(0) << BigInt(this.#seg.shift), o = v(1); return set(this.#seg.xor ? s ^ o : s + o); }
    // Register windows of the Xtensa: the callee sees the registers of its caller four, eight or twelve further
    if ((m = q.match(/^(swap|restore)(4|8|12)$/))) {
      const n = Number(m[2]), R = (i: number) => this.reg(`a${i}`);
      if (m[1] === 'swap') { const regs = Array.from({ length: 16 }, (_, i) => R(i)); this.#windows.push({ n, regs }); for (let i = 0; i < 16; i++) if (i !== 1) this.setReg(`a${i}`, i + n < 16 ? regs[i + n] : 0n); }
      else { const w = this.#windows.pop(); if (w) { const now = Array.from({ length: 16 }, (_, i) => R(i)); for (let i = 0; i < 16; i++) this.setReg(`a${i}`, i < w.n || i === 1 ? w.regs[i] : now[i - w.n]); } }
      return;
    }
    if (/^(rotate|restore)regwindow$/.test(q)) return;
    // TriCore: a call saves the upper registers, the return puts them back
    if (/^(save|restore)callerstate$/.test(q)) { const l = [10, 11, 12, 13, 14, 15].map((i) => `a${i}`).concat([8, 9, 10, 11, 12, 13, 14, 15].map((i) => `d${i}`)); if (q[0] === 's') this.#saved.push(l.map((x) => this.reg(x))); else { const r = this.#saved.pop(); if (r) l.forEach((x, i) => this.setReg(x, r[i])); } return; }
    // PowerPC traps (tw, twi, td, tdi): TO selects the comparisons (signed <, >, =, unsigned <, >) of words or doublewords
    if ((m = q.match(/^trap(word|doubleword)(immediate)?$/)) && I.length >= 3) {
      const w = m[1] === 'word' ? 4 : 8, to = Number(v(0)), a = v(1) & M(w), b = BigInt.asUintN(w * 8, sx(v(2), I[2].size)), sa = sx(a, w), sb = sx(b, w);
      if ((to & 16 && sa < sb) || (to & 8 && sa > sb) || (to & 4 && a === b) || (to & 2 && a < b) || (to & 1 && a > b)) throw new Stop(`trap instruction (${name})`);
      return;
    }
    // PowerPC darn: a deterministic sequence (never the error value), 32 bits for L = 0
    if (q === 'random' && /^PowerPC/i.test(this.p.arch.lang)) { let r: bigint; do { this.#seed ^= this.#seed << 13n & M(8); this.#seed ^= this.#seed >> 7n; this.#seed ^= this.#seed << 17n & M(8); r = v(0) ? this.#seed : this.#seed & M(4); } while (r === M(8)); return set(r); }
    if (/^(swi|syscall|software_interrupt|callsupervisor|ecall|trap|sysenter)/.test(q)) throw new Stop(`system call (${name})`);
    if (/breakpoint|invalidinstruction|undefinedinstruction|software_udf|software_bkpt|illegal/.test(q)) throw new Stop(`trap instruction (${name})`);
    this.unknown.add(name);
    set(0n);
  }
  readonly #x86: boolean; readonly #loong: boolean; #cpuid = 0; #seed = 0x9e3779b97f4a7c15n;
  /** Vector instructions computed from their text (the grammar passes incomplete arguments): which special operations,
   *  which mnemonics without one (inline: the grammar computes them inexactly; whole: integer ones, computed before
   *  their p-code), and how. */
  readonly #byText: { re: RegExp; inline: RegExp; whole?: RegExp; plan: (mnemonic: string, body: string, word?: number, psize?: number) => Plan | null } | null;
  #plans = new WeakMap<Lifted, { plan: Plan; inline: boolean; whole: boolean } | null>(); #pending: { plan: Plan; inline: boolean; whole: boolean; vals: Map<string, bigint> } | null = null; #done = false;
  /** Memory as the plans of vector loads and stores see it: virtual addresses, values in the byte order of the program. */
  #mem: PlanMemory | null = null;
  #memory(): PlanMemory { return this.#mem ??= { load: (va, n) => this.load(this.#addr(va), n), store: (va, n, v) => this.store(this.#addr(va), n, v), be: this.#be }; }
  /** Reads the sources of a vector instruction before its p-code runs; its special operation (or, inline, its first
   *  floating-point operation) then writes the whole result. */
  #prepare(l: Lifted, at: number) {
    let p = this.#plans.get(l);
    if (p === undefined) {
      const bt = this.#byText!, first = l.ops.find((o) => o.op === OP.CALLOTHER), name = first ? this.s.userops[Number(first.in[0].off)] ?? '' : '';
      const mn = l.mnemonic.trim().toLowerCase(), special = !!first && bt.re.test(name), whole = !special && !!bt.whole?.test(mn), inline = !special && (whole || bt.inline.test(mn));
      let word: number | undefined; if (l.len >= 4) try { word = Number(this.load(at, 4)); } catch { /* the plan reads the text alone */ }
      const plan = special || inline ? bt.plan(l.mnemonic, l.body, word, this.p.psize) : null;
      p = plan ? { plan, inline, whole } : null; this.#plans.set(l, p);
    }
    this.#pending = null; if (!p) return;
    try { this.#pending = { plan: p.plan, inline: p.inline, whole: p.whole, vals: new Map(p.plan.reads.map((r) => [r, this.reg(r)])) }; } catch { /* a register the grammar does not name: the p-code runs alone */ }
  }
  /** LoongArch: vector operations (LSX, LASX) with their loads and stores, CRC, floating unit, identity of the processor, timer. */
  #loongArch(name: string, I: Varnode[], out?: Varnode): boolean {
    const args = I.map((z) => { const v = this.#get(z); return { b: bytes(v, z.size), imm: z.space === 0 ? Number(BigInt.asIntN(z.size * 8, v)) : undefined }; });
    const mem = loongMemory(name, args);
    if (mem) {
      if (mem.load) { const [at, w, n] = mem.load, b = this.readBytes(this.#addr(at), w), r = new Uint8Array(n); for (let i = 0; i < n; i += w) r.set(b, i); if (out) this.#set(out, big(r)); }
      else this.writeBytes(this.#addr(mem.store![0]), mem.store![1]);
      return true;
    }
    if (name === 'break') throw new Stop(`trap instruction (break ${args[0]?.imm ?? 0})`);
    if (/_exception$/.test(name)) throw new Stop(`address outside the bounds the program checks (${name})`);
    if (/^(dbar|ibar|preldx?_\w+|cacop|uncertain_fcsr)$/.test(name)) return true;
    if (!out) return false;
    if (name === 'rdtime.counter') { const t = BigInt(this.steps); this.#set(out, args[0]?.b[0] === 1 ? t >> 32n : t & M(out.size)); return true; }
    if (name === 'rdtime.counterid') { this.#set(out, 0n); return true; }
    if (name === 'cpucfg') this.cpu = 'LoongArch with LSX, LASX and CRC, without the binary translation extension';
    const r = loongVector(name)?.(args, out.size, this.#fpu) ?? loongScalar(name, args, out.size, this.p.arch.bits === 64, this.#fpu);
    if (r) { this.#set(out, big(r)); return true; }
    return false;
  }
  /** Operations of x86: vectors, strings, floating unit, identity of the processor. */
  #intel(name: string, I: Varnode[], out?: Varnode, next?: Lifted['ops'][number]): boolean {
    const op = x86Vector(name), rough = op ? null : x86Rough(name);
    if ((op || rough) && out) {
      const r = (op ?? rough)!(I.map((z) => { const v = this.#get(z); return { b: bytes(v, z.size), imm: z.space === 0 ? Number(v) : undefined }; }), out.size, this.#fpu);
      if (r) { if (rough) this.rough.add(name); this.#set(out, big(r)); return true; }
    }
    const q = name.toLowerCase().replace(/^v|_avx\w*$/g, ''); let m: RegExpMatchArray | null;
    if ((m = q.match(/^pcmp[ei]str([im])$/)) && out) {
      const len = I.length > 4 ? [3, 4].map((k) => { const n = Number(sx(this.#get(I[k]), I[k].size)); return Math.min(Math.abs(n), 16); }) : [], imm = Number(this.#get(I[2]) & 255n), r = strings(bytes(this.#get(I[0]), 16), bytes(this.#get(I[1]), 16), imm, len[0], len[1]);
      for (const [f, t] of Object.entries(r.flags)) this.setReg(f, t ? 1n : 0n);
      if (m[1] === 'i') this.#set(out, BigInt(r.bits ? (imm & 64 ? 31 - Math.clz32(r.bits) : 31 - Math.clz32(r.bits & -r.bits)) : r.n));
      else { let v = 0n; const w = BigInt(128 / r.n); for (let k = 0; k < r.n; k++) if (r.bits >> k & 1) v |= imm & 64 ? (1n << w) - 1n << BigInt(k) * w : 1n << BigInt(k); this.#set(out, v); }
      return true;
    }
    // Elements chosen by a mask: a load gives zero for the others, a store leaves them as they are
    if ((m = q.match(/^p?maskmov(ps|pd|d|q|dqu)$/)) && out) {
      const w = { ps: 4, pd: 8, d: 4, q: 8, dqu: 1 }[m[1]]!, whole = m[1] === 'dqu', a = this.#get(I[whole ? 0 : 1]), k = this.#get(I[whole ? 1 : 0]), store = next?.op === OP.STORE && next.in[2]?.space === out.space && next.in[2].off === out.off;
      let keep = 0n; for (let i = 0; i < out.size; i += w) if (k >> BigInt(8 * (i + w) - 1) & 1n) keep |= M(w) << BigInt(8 * i);
      const old = store ? this.load(this.#addr(this.#get(next.in[1])), out.size) : 0n; this.#set(out, a & keep | old & ~keep & M(out.size)); return true;
    }
    if (/^cpuid/.test(q) && out) {
      this.#cpuid ||= this.alloc(16); const l = CPUID.get(Number(this.reg('EAX')) >>> 0) ?? [0, 0, 0, 0]; l.forEach((x, i) => this.#raw(this.#cpuid + 4 * i, x)); this.cpu = 'SSE 4.2, AES, SHA and BMI, without AVX'; this.#set(out, this.p.va(this.#cpuid)); return true;
    }
    if (/^rd(rand|seed)(isvalid)?$/.test(q)) { if (q.endsWith('valid')) this.#set(out!, 1n); else { this.#seed ^= this.#seed << 13n & M(8); this.#seed ^= this.#seed >> 7n; this.#seed ^= this.#seed << 17n & M(8); this.#set(out!, this.#seed & M(out!.size)); } return true; }
    if (q === 'rdtscp') { const t = BigInt(this.steps); this.setReg('RAX', t & M(4)); this.setReg('RDX', t >> 32n); this.setReg('RCX', 0n); return true; }
    if (this.#x87) {
      if (out && /^(from|to)_bcd$/.test(name)) { this.#set(out, this.#x87.bcd(name, this.#get(I[0]))!); return true; } const m = name.match(/^_?(fxsave|fxrstor|xsave(?:opt|c|s)?|xrstors?)(64)?$/); if (m && I[0]) { const v = this.#get(I[0]); if (/save/.test(m[1])) this.#x87.save(m[1] + (m[2] ?? ''), v); else this.#x87.restore(m[1] + (m[2] ?? ''), v); return true; }
    }
    return /^(x(acquire|release)|clflush\w*|cldemote|clwb|serialize|monitor\w*|mwait\w*)$/.test(q);
  }
  /** RISC-V: the unit that computes floating point, vectors, control registers and named operations (rvops.ts), the space of its
   *  control registers, and what each instruction it takes over does. */
  readonly #rv: Riscv | null; readonly #control: number;
  /** A control register the grammar has no name for (mscratch, vl). */
  #byNumber(name: string) { const n = this.#control < 0 ? undefined : riscvCsrNumber(name, declared(this.p)?.ids[0], csrMaker(this.p.arch.lang)), size = this.p.arch.bits / 8; return n === undefined ? undefined : { off: n * size, size, space: this.#control }; }
  #owned = new WeakMap<Lifted, (() => void) | null>();
  #riscv(): Riscv {
    const at = (n: string) => this.#register(n).off, A = (a: bigint) => this.#addr(a);
    return new Riscv({
      regs: this.regs, x0: at('zero'), f0: at('ft0'), v0: at('v0'), steps: () => this.steps, load: (a, n) => this.load(A(a), n), store: (a, n, v) => this.store(A(a), n, v), read: (a, n) => this.readBytes(A(a), n), write: (a, b) => this.writeBytes(A(a), b),
      readable: (a, n) => { try { this.readBytes(A(a), n); return true; } catch { return false; } }, stop: (why) => { throw new Stop(why); },
      moved: () => this.#cache.clear(),
    }, this.p.arch.bits);
  }
  #own(l: Lifted, at: number): (() => void) | null {
    let f = this.#owned.get(l); if (f !== undefined) return f; let w = l.word ?? 0; if (l.word === undefined && l.len <= 4) this.readBytes(at, l.len).forEach((x, i) => { w |= x << 8 * i; });
    f = this.#rv!.plan(w, l.word === undefined ? l.len : 4, l.mnemonic); this.#owned.set(l, f); return f;
  }
  /** Writes a word without counting it as a write of the program. */
  #raw(at: number, v: number) { const w = this.writes; this.store(at, 4, BigInt(v >>> 0)); this.writes = w; }
  /** Immediate return from a replaced function. */
  #leave(v: bigint | Num | null) {
    if (v !== null && typeof v !== 'bigint') this.give(v); else { if (v !== null && this.conv.ret) this.setReg(this.conv.ret, v); if (v !== null && this.conv.ptr) this.setReg(this.conv.ptr, v); }
    const f = this.#frames.pop() ?? this.#top; if (!f) throw new Stop(`return from ${this.p.fmt(this.pc)}: no call in progress`);
    this.pc = f.ret; this.#thumb = f.thumb; if (this.#saved.length && /^tricore/.test(this.p.arch.lang)) this.#other('restoreCallerState', []); this.setReg(this.conv.sp, f.sp + this.#popped); this.#popped = 0n;
    // What the call still had to do; when that is a return (SPARC: call, with a restore behind it), the caller goes back to its own caller
    for (let g = f; g.rest < g.insn.ops.length;) {
      const r = this.#run(g.insn, g.rest); if (!r.ret) { this.pc = g.ret; break; }
      const up = this.#frames.at(-1); if (!up || up.ret !== this.pc) break; this.#frames.pop(); g = up;
    }
  }
  /** The call that started the function, for what it hands over to another by a jump. */
  #top: Frame | null = null;
  /** 32-bit Windows: what the program pushes for its calls. */
  #pushes: Pushes | null = null; /** The routine in progress has its own way with the stack. */ #settled = false;
  /** Removes from the stack the arguments of a simulated function that does it itself (32-bit Windows). */
  #clean(name: string) {
    if (!this.#pushes || this.#settled || this.#popped) return; const n = removed(this.p, name); if (n !== undefined) { this.#popped = BigInt(n); return; }
    const f = this.#frames.at(-1) ?? this.#top; if (!f || f === this.#top) return; const k = this.#pushes.pushed; if (!k) return;
    try { const l = this.#lift(f.ret), m = l.mnemonic.trim(); if (m === 'ADD' && /^ESP\s*,/.test(l.body) || m === 'POP' && l.body.trim() === 'ECX') return; } catch { /* nothing readable there */ }
    this.#popped = BigInt(k); this.guesses.add(`${name} removes ${plural(k, 'byte')} from the stack (what was pushed for the call: its convention is unknown)`);
  }
  /** Notes the call of an imported function, with what it answered, and comes back from it. */
  #answer(name: string, r: bigint | Num | Jump | null | undefined) {
    const result = r === undefined ? ' → simulated as 0' : r === null || r instanceof Jump ? '' : ` → ${typeof r === 'bigint' ? `0x${r.toString(16)}` : r.float ? toF(r.bits, r.size) : `0x${r.bits.toString(16)}`}`;
    if (this.calls.length < 2000) this.calls.push(`${name}(${[0, 1, 2, 3].map((i) => { try { return '0x' + this.arg(i).toString(16); } catch { return '?'; } }).join(', ')})${result}`);
    if (r === undefined) this.unknown.add(name);
    if (!(r instanceof Jump)) this.#clean(name); this.#settled = false;
    if (r instanceof Jump) { if (this.#popped) this.setReg(this.conv.sp, this.reg(this.conv.sp) + this.#popped); this.#popped = 0n; if (r.leaves) this.#frames.pop(); this.jumpTo(r.to); return; }
    this.#leave(r === undefined ? 0n : r); this.#pushes?.back(this.#addr(this.reg(this.conv.sp)));
  }
  /** Leaves the function in progress at once, with this result. */
  leave(v: bigint) { this.#leave(v); }
  /** Is a call in progress? */
  get depth(): number { return this.#frames.length + (this.#top ? 1 : 0); }
  /** Sizes of “int”, “long” and “double” in the C of this program. */
  get int(): number { return this.p.arch.bits <= 16 && this.p.psize < 4 ? 2 : 4; }
  get long(): number { return this.p.os === 'windows' || this.p.os === 'efi' || this.p.psize < 8 ? 4 : 8; }
  get dbl(): number { return /^(avr8|PIC-24|dsPIC|PIC-1)/.test(this.p.arch.lang) ? 4 : 8; }
  /** Floating point of the calls: what the file declares, what was asked for, else what the function uses. */
  #values: Values | null = null; fp: Fp | undefined;
  values(fn?: number): Values {
    if (this.#values) return this.#values; const { p } = this, make = (fp: Fp) => this.#make(fp);
    const said = this.fp ?? p.arch.fp ?? (ALWAYS_HARD.test(p.arch.lang) ? 'double' : undefined); if (said) return (this.#values = make(said));
    const hard = make('double'); if (fn === undefined) return hard; return (this.#values = !hard.registers.length || this.#touches(fn, hard) ? hard : make('soft'));
  }
  #make(fp: Fp): Values { const p = this.p; return new Values({ lang: p.arch.lang, compiler: p.arch.compiler, os: p.os, be: this.#be, conv: this.conv, fp, psize: p.psize, has: (r) => { try { return this.#register(r).size; } catch { return 0; } } }); }
  /** Does the code of a function use the registers that would receive floating-point arguments, or give such a result? */
  #touches(fn: number, v: Values): boolean {
    const at = [...v.registers, ...v.result({ size: 8, float: true }).map((x) => x.reg!)].map((r) => this.#register(r)), hit = (z: Varnode | null | undefined) => !!z && z.space === this.s.registerSpace && at.some((r) => Number(z.off) < r.off + r.size && r.off < Number(z.off) + z.size), seen = new Set<number>(), work = [fn];
    while (work.length && seen.size < 4000) for (let a = work.pop()!; !seen.has(a) && this.p.isExec(a);) {
      seen.add(a); let l: Lifted; try { l = this.#lift(a); } catch { break; } if (l.ops.some((o) => hit(o.out) || o.in.some(hit))) return true;
      for (const o of l.ops) if ((o.op === OP.BRANCH || o.op === OP.CBRANCH || o.op === OP.CALL) && o.in[0].space !== 0) work.push(this.#addr(o.in[0].off));
      if (l.ops.some((o) => o.op === OP.RETURN || o.op === OP.BRANCHIND || o.op === OP.BRANCH && o.in[0].space !== 0)) break; a += l.len;
    }
    return false;
  }
  #argAt(p: Piece, sp: number): number { const c = this.conv; return sp + c.stackArg + (c.up ? -(p.stack! + p.size - Math.max(c.align, this.p.psize)) : p.stack!); }
  /** Rules without floating-point registers, that the helper routines of the ARM follow whatever the ABI. */
  #soft: Values | null = null;
  #rules(plain: boolean): Values { return plain ? this.#soft ??= this.#make('soft') : this.values(); }
  /** Type of the result of the simulated function, said before its arguments are taken: a result in memory puts an address before them. */
  returns: Kind | null = null;
  /** Arguments of the function just entered, by their types; those of a variable list start at `named`. */
  take(kinds: readonly Kind[], named = Infinity, plain = false): bigint[] {
    const sp = this.stack(), rules = this.#rules(plain), first = !!this.returns && rules.outAt === 'first' && rules.inMemory(this.returns), by = kinds.map((k) => rules.indirect(k)), all = [...(first ? [ADDRESS] : []), ...kinds.map((k, i) => (by[i] ? ADDRESS : k))];
    const got = rules.place(all, first ? named + 1 : named).map((l, i) => { let v = 0n; for (const p of l) if (!p.copy) v |= p.reg ? decode(this.reg(p.reg), p, all[i].size || p.size) : this.conv.stackArg === NONE ? 0n : this.load(this.#argAt(p, sp), p.size) << BigInt(p.shift); return v; });
    if (first) got.shift(); return got.map((v, i) => (by[i] ? this.number(this.at(v), kinds[i]) : v));
  }
  /** A number in memory, by its type. */
  number(a: number, k: Kind): bigint { return layout(k, this.#be).reduce((v, x) => v | this.load(a + x.at, x.size) << BigInt(x.shift), 0n); }
  putNumber(a: number, k: Kind, v: bigint) { for (const x of layout(k, this.#be)) this.store(a + x.at, x.size, BigInt.asUintN(8 * x.size, v >> BigInt(x.shift))); if (k.size === 10 && this.#be) this.store(a + 2, 2, 0n); }
  /** Address the caller gives for a result in memory. */
  #outAddress(rules: Values): bigint {
    const at = rules.outAt; if (typeof at !== 'string') return 'reg' in at ? this.reg(at.reg) : this.load(this.stack() + at.stack, this.p.psize);
    const p = rules.place([ADDRESS])[0][0]; return p.reg ? this.reg(p.reg) : this.load(this.#argAt(p, this.stack()), p.size);
  }
  /** Writes a result in memory: its parts one after the other, and its address in the register of the results. */
  #giveOut(rules: Values, parts: bigint[], k: Kind) {
    const at = this.#outAddress(rules), a = this.at(at), room = roomOf(k, this.p.psize); parts.forEach((v, i) => this.putNumber(a + i * room, k, v)); if (this.conv.ret) this.setReg(this.conv.ret, at); if (this.conv.ptr) this.setReg(this.conv.ptr, at);
    // The function removes that address from the stack, except on Windows
    if (/^x86:LE:32/.test(this.p.arch.lang) && this.p.os !== 'windows') this.pop(4);
  }
  /** The variable arguments after `n` named ones, in order. */
  rest(n: number): Next { const l: Kind[] = Array.from({ length: n }, () => ({ size: 0, float: false })); return (k) => { l.push(k); return this.take(l, n)[l.length - 1]; }; }
  /** The variable arguments of a list the program made (va_list); null when its form is not known. */
  list(ap: bigint): Next | null {
    const at = this.at(ap), W = this.p.psize, lang = this.p.arch.lang, style = this.values().style, ptr = (o: number) => this.at(this.load(at + o, W)), step = (o: number, by: number) => this.store(at + o, W, this.load(at + o, W) + BigInt(by)), from = (o: number, slot: number, size: number) => { const a = ptr(o); step(o, slot); return this.load(a + (this.#be && size < slot ? slot - size : 0), size); };
    if (/^(SuperH4|Xtensa|Hexagon)/i.test(lang)) return null;
    if (style === 'x64') return (k) => { const o = k.float ? 4 : 0, used = Number(this.load(at + o, 4)); if (used < (k.float ? 176 : 48)) { this.store(at + o, 4, BigInt(used + (k.float ? 16 : 8))); return this.load(this.at(this.load(at + 8 + W, W)) + used, k.size); } return from(8, 8, k.size); };
    if (style === 'aarch64' && !/^(windows|macos|ios)$/.test(this.p.os)) return (k) => { const o = 3 * W + (k.float ? 4 : 0), used = Number(BigInt.asIntN(32, this.load(at + o, 4))), slot = k.float ? 16 : 8; if (used < 0) { this.store(at + o, 4, BigInt(used + slot)); if (used + slot <= 0) return this.load(this.at(this.load(at + (k.float ? 2 : 1) * W, W)) + used + (this.#be ? slot - k.size : 0), k.size); } return from(0, 8, k.size); };
    if (style === 'ppc32' || /^PowerPC:..:32/.test(lang)) return (k) => {
      const fpr = k.float && style === 'ppc32', o = fpr ? 1 : 0; let used = Number(this.load(at + o, 1)); if (!fpr && k.size === 8 && used % 2) used++; const n = fpr ? 1 : Math.ceil(k.size / 4);
      if (used + n <= 8) { this.store(at + o, 1, BigInt(used + n)); return this.load(this.at(this.load(at + 8, 4)) + (fpr ? 32 + 8 * used : 4 * used + (this.#be ? n * 4 - k.size : 0)), k.size); } if (!fpr) this.store(at, 1, 8n); if (k.size === 8) this.store(at + 4, 4, this.load(at + 4, 4) + 7n & ~7n); return from(4, 4 * n, k.size); };
    if (/^pa-risc/i.test(lang)) { let a = ap; return (k) => { a = k.size > 4 ? a - BigInt(k.size) & ~7n : a - 4n; return this.load(this.at(a) + (k.size < 4 ? 4 - k.size : 0), k.size); }; }
    // The other ABIs: a pointer that goes up, one slot after another
    const S = Math.max(this.conv.align, W), even = /^(ARM|MIPS|RISCV:LE:32|NDS32)/i.test(lang) && this.p.os !== 'ios'; let a = ap;
    return (k) => { const slot = Math.max(S, Math.ceil(k.size / S) * S); if (even && k.size > S) a = (a + BigInt(k.size - 1)) & ~BigInt(k.size - 1); const v = this.load(this.at(a) + (this.#be && k.size < slot ? slot - k.size : 0), k.size); a += BigInt(slot); return v; };
  }
  /** Gives a result of any type to the caller. */
  give(v: Num) {
    const rules = this.#rules(!!v.plain); if (rules.inMemory(v)) { this.#giveOut(rules, [v.bits], v); return; } const pieces = rules.result(v); if (v.float && pieces[0]?.reg === 'ST0' && this.#x87) { this.#x87.push(encode(v, pieces[0])); return; }
    for (const p of pieces) if (p.reg) this.setReg(p.reg, encode(v, p)); if (!v.float && this.conv.ptr) this.setReg(this.conv.ptr, v.bits);
  }
  /** Result of the function that just came back, by its type. */
  result(k: Kind, plain = false): bigint { let v = 0n; for (const p of this.#rules(plain).result(k)) v |= decode(this.reg(p.reg!), p, k.size || p.size); return v; }
  /** Places of the two parts of a complex result: see `Values`. */
  pair(size: number, twin = false): [Piece[], Piece[]] | 'memory' | null { return this.values().pair(size, twin); }
  /** Gives a complex result; false when its places are not known. */
  givePair(re: bigint, im: bigint, k: Kind): boolean {
    const { size } = k, p = this.pair(size, k.twin); if (!p) return false; if (p === 'memory') { this.#giveOut(this.values(), [re, im], k); return true; }
    if (p[0][0].form === 'extended' && this.#x87) { this.#x87.push(encode({ size, float: true, bits: im }, p[0][0])); this.#x87.push(encode({ size, float: true, bits: re }, p[0][0])); return true; }
    const put = new Map<string, bigint>(); p.forEach((l, i) => l.forEach((x) => { const v = encode({ size, float: true, bits: i ? im : re }, x) << BigInt(x.skip ?? 0); put.set(x.reg!, (put.get(x.reg!) ?? 0n) | v); })); for (const [r, v] of put) this.setReg(r, v); return true;
  }
  /** Parts of the complex result of the function that just came back; null in memory or unknown. */
  pairResult(size: number, twin = false): [bigint, bigint] | null { const p = this.pair(size, twin); return p === null || p === 'memory' ? null : p.map((l) => l.reduce((v, x) => v | decode(this.reg(x.reg!) >> BigInt(x.skip ?? 0), x, size), 0n)) as [bigint, bigint]; }
  /** Size of a general register. */
  get word(): number { const c = this.conv, r = c.ints[0] ?? c.ret; return (r && this.s.registers.get(r)?.size) || this.p.psize; }
  fail(why: string): never { throw new Stop(why); }
  /** Address after the call in progress, as the processor keeps it. */
  returnsTo(): bigint { return this.reg('lr'); }
  /** Bytes the routine in progress removes from the stack when it comes back, or adds to it. */
  #popped = 0n;
  pop(n: number) { this.#popped += BigInt(n); } grow(n: bigint) { this.#popped -= n; }
  /** Takes the top of the stack of the x87. */
  popFloat(): bigint { return this.#x87 ? this.#x87.pop() : this.reg('ST0'); }
  /** Content of the register for a floating-point result. */
  #floatResult(before: bigint | null): FloatResult | undefined {
    try {
      const v = this.values(), one = v.result({ size: 4, float: true }), two = v.result({ size: this.dbl, float: true }); if (!two.length || !one.length) return undefined; const get = (l: Piece[], size: number) => { let x = 0n; for (const p of l) x |= decode(this.reg(p.reg!), p, size); return x; };
      const reg = two[0].reg!, raw = this.reg(reg), set = before === null || raw !== before; if (one[0].form === 'extended') return { reg, double: fromExtended(raw), set }; if (one[0].form === 'double') return { reg, double: toF(get(two, 8), 8), set };
      const single = toF(get(one, 4), 4), dbl = toF(get(two, this.dbl), this.dbl); if (one[0].form === 'box') return raw >> 32n === 0xffffffffn ? { reg, single, set } : { reg, double: dbl, set }; return this.dbl === 4 ? { reg: two.map((p) => p.reg).join(':'), single, set } : { reg: [...new Set([...one, ...two].map((p) => p.reg))].join(':'), single, double: dbl, set };
    } catch { return undefined; }
  }
  /** Text of the program up to its zero, as bytes. */
  bytesAt(a: number, max = 1 << 20): Uint8Array { const l: number[] = []; for (let i = 0; i < max; i++) { const c = this.readBytes(a + i, 1)[0]; if (!c) break; l.push(c); } return Uint8Array.from(l); }
  /** Place in the emulator of an address of the data of the program. */
  at(v: bigint): number { return this.dataAt(this.#addr(v)); }
  /** Where strtok goes on. */
  token = 0n;
  arg(i: number): bigint { const c = this.conv; if (i < c.ints.length) return this.reg(c.ints[i]); if (c.stackArg === NONE) return 0n; const k = i - c.ints.length; return this.load(this.stack() + c.stackArg + (c.up ? -k : k) * Math.max(c.align, this.p.psize), this.p.psize); }
  #stub(name: string): bigint | Num | Jump | null | undefined {
    const n = name.replace(/^_+/, '').replace(/@\d+$/, '').replace(/^\w+!/, ''), A = (i: number) => this.dataAt(this.#addr(this.arg(i))), N = (i: number) => Number(BigInt.asUintN(32, this.arg(i)));
    this.returns = null; const str = (a: number) => this.readBytes(a, this.#len(a)), own = threadCall(this, name, this.#thread); if (own !== undefined) return own;
    switch (n) {
      case 'malloc': case 'xmalloc': case 'Znwm': case 'Znam': case 'operator new': case 'rust_alloc': case 'LocalAlloc_': return BigInt(this.alloc(N(0)));
      case 'calloc': return BigInt(this.alloc(N(0) * N(1)));
      case 'realloc': { const o = A(0), a = this.alloc(N(1)); if (this.arg(0)) this.writeBytes(this.dataAt(a), this.readBytes(o, Math.min(this.#sizes.get(o) ?? 0, N(1)))); return BigInt(a); }
      case 'free': case 'ZdlPv': case 'ZdaPv': case 'HeapFree': case 'LocalFree': case 'GlobalFree': case 'VirtualFree': return 1n;
      case 'HeapAlloc': case 'RtlAllocateHeap': return BigInt(this.alloc(N(2))); case 'LocalAlloc': case 'GlobalAlloc': case 'VirtualAlloc': return BigInt(this.alloc(N(1)));
      case 'GetProcessHeap': return 0x1000n;
      case 'strlen': case 'lstrlenA': return BigInt(this.#len(A(0)));
      case 'wcslen': case 'lstrlenW': { const w = this.p.os === 'windows' ? 2 : 4; let k = 0; while (this.load(A(0) + k * w, w)) k++; return BigInt(k); }
      case 'memcpy': case 'memmove': case 'memcpy_s': case 'RtlMoveMemory': case 'RtlCopyMemory': case 'memmove_chk': case 'memcpy_chk': if (N(2)) this.writeBytes(A(0), this.readBytes(A(1), N(2))); return this.arg(0);
      case 'memset': case 'RtlFillMemory': case 'memset_chk': if (N(2)) this.writeBytes(A(0), new Uint8Array(N(2)).fill(Number(this.arg(1) & 255n))); return this.arg(0);
      case 'bzero': case 'RtlZeroMemory': if (N(1)) this.writeBytes(A(0), new Uint8Array(N(1))); return this.arg(0);
      case 'memcmp': { const x = this.readBytes(A(0), N(2)), y = this.readBytes(A(1), N(2)); for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return BigInt.asUintN(64, BigInt(x[i] - y[i])); return 0n; }
      case 'memchr': { const x = this.readBytes(A(0), N(2)), k = x.indexOf(Number(this.arg(1) & 255n)); return k < 0 ? 0n : this.arg(0) + BigInt(k); }
      case 'strcpy': case 'lstrcpyA': case 'strcpy_chk': { const s = str(A(1)); this.writeBytes(A(0), Uint8Array.from([...s, 0])); return this.arg(0); }
      case 'strncpy': { const s = str(A(1)), b = new Uint8Array(N(2)); b.set(s.subarray(0, b.length)); this.writeBytes(A(0), b); return this.arg(0); }
      case 'strcat': case 'lstrcatA': { const d = A(0), l = this.#len(d); this.writeBytes(d + l, Uint8Array.from([...str(A(1)), 0])); return this.arg(0); }
      case 'strcmp': case 'lstrcmpA': case 'strcoll': { const x = Buffer.from(str(A(0))), y = Buffer.from(str(A(1))); return BigInt.asUintN(64, BigInt(Buffer.compare(x, y))); }
      case 'strcasecmp': case 'stricmp': case 'lstrcmpiA': { const x = Buffer.from(str(A(0))).toString('latin1').toLowerCase(), y = Buffer.from(str(A(1))).toString('latin1').toLowerCase(); return BigInt.asUintN(64, BigInt(x < y ? -1 : x > y ? 1 : 0)); }
      case 'strncmp': { const x = Buffer.from(str(A(0))).subarray(0, N(2)), y = Buffer.from(str(A(1))).subarray(0, N(2)); return BigInt.asUintN(64, BigInt(Buffer.compare(x, y))); }
      case 'strchr': case 'strrchr': { const s = Buffer.from(str(A(0))), c = Number(this.arg(1) & 255n), k = n === 'strchr' ? (c ? s.indexOf(c) : s.length) : s.lastIndexOf(c); return k < 0 ? 0n : this.arg(0) + BigInt(k); }
      case 'strstr': { const k = Buffer.from(str(A(0))).indexOf(Buffer.from(str(A(1)))); return k < 0 ? 0n : this.arg(0) + BigInt(k); }
      case 'strdup': { const s = str(A(0)), a = this.alloc(s.length + 1); this.writeBytes(this.dataAt(a), Uint8Array.from([...s, 0])); return BigInt(a); }
      case 'atoi': case 'atol': { const x = parseInt(this.cstr(A(0)), 10); return BigInt.asUintN(64, BigInt(Number.isNaN(x) ? 0 : x)); }
      case 'toupper': { const c = N(0); return BigInt(c >= 97 && c <= 122 ? c - 32 : c); } case 'tolower': { const c = N(0); return BigInt(c >= 65 && c <= 90 ? c + 32 : c); }
      case 'isalpha': case 'isdigit': case 'isalnum': case 'isspace': case 'isupper': case 'islower': case 'isxdigit': case 'isprint': { const c = String.fromCharCode(N(0) & 255); return BigInt(({ isalpha: /[A-Za-z]/, isdigit: /\d/, isalnum: /[A-Za-z0-9]/, isspace: /\s/, isupper: /[A-Z]/, islower: /[a-z]/, isxdigit: /[0-9a-fA-F]/, isprint: /[ -~]/ } as any)[n].test(c) ? 1 : 0); }
      case 'abs': return BigInt(Math.abs(N(0) | 0));
      case 'puts': this.out += this.cstr(A(0)) + '\n'; return 1n;
      case 'putchar': this.out += String.fromCharCode(N(0) & 255); return this.arg(0);
      case 'time': case 'GetTickCount': case 'GetTickCount64': case 'clock': return BigInt(this.steps);
      case 'rand': return BigInt((this.steps * 1103515245 + 12345) & 0x7fff); case 'srand': case 'Sleep': case 'fflush': case 'setlocale': case 'InitializeCriticalSection': case 'EnterCriticalSection': case 'LeaveCriticalSection': case 'SetLastError': return 0n;
      case 'GetLastError': return 0n; case 'IsDebuggerPresent': return 0n;
      case 'errno_location': case 'errno': return BigInt(this.#errno ||= this.alloc(16));
      case 'abort': case 'exit': case 'ExitProcess': case 'stack_chk_fail': case 'fastfail': case 'assert_fail': throw new Stop(`stop requested by ${n}`);
    }
    const c = libc(this, n); if (c !== undefined) return c; const h = helper(this, name); if (h !== undefined) this.#settled = true; return h;
  }
  #errno = 0;
  #len(a: number): number { let k = 0; while (this.readBytes(a + k, 1)[0]) { if (++k > 1 << 20) break; } return k; }
  /** Calls a function with the compiler's convention and waits for its return. */
  call(addr: number, args: readonly Arg[], o: EmuOptions = {}): EmuResult {
    // ELFv1: the caller takes the code and the TOC pointer from the descriptor of the function
    const desc = this.#descriptor(addr); if (desc) addr = desc.code; if (this.#x87) { if (!this.#x87.given) this.#x87.reset(); this.#x87.given = false; }
    const c = this.conv, values = this.values(addr); args = args.map((a) => { if (typeof a === 'bigint' || !values.indirect(a)) return a; const at = this.alloc(a.size); this.putNumber(this.dataAt(at), a, a.bits); return this.p.va(at); });
    const kinds = args.map((a): Kind => (typeof a === 'bigint' ? { size: 0, float: false } : a)), places = values.place(kinds, o.named), room = values.room;
    if (c.stackArg === NONE && places.some((l) => l.some((x) => x.stack !== undefined))) throw new Error(`This processor passes ${plural(c.ints.length, 'argument')} in registers and has no stack for the others: write them with mem.`);
    if (!this.#low) {
      const below = Math.ceil((room + Math.max(0, c.stackArg) + 64) / 16) * 16, sp = Math.floor((this.#stackTop - 0x4000) / 16) * 16 - below;
      this.map(sp - 0x8000, 0x8000 + 0x4000); this.setReg(c.sp, BigInt(sp));
    } else if (room && this.#stackTop > 0x400) this.setReg(c.sp, this.reg(c.sp) - BigInt(32 + room));
    const back = this.#enter(addr), at = this.stack() + this.#longer; if (this.p.arch.cpu === 'x16') this.setReg('CS', BigInt(this.#codeSegment(addr)));
    places.forEach((l, i) => { const a = args[i], v: Num = typeof a === 'bigint' ? { size: 8, float: false, bits: a } : a; for (const p of l) if (p.reg) this.setReg(p.reg, typeof a === 'bigint' ? a : encode(v, p)); else this.store(this.#argAt(p, at), p.size, typeof a === 'bigint' ? a : encode(v, { ...p, form: undefined })); });
    // What a function with a variable list looks at: the number of vector registers used (x86-64), a bit of the condition register (32-bit PowerPC)
    if (kinds.some((k) => k.float)) { if (values.style === 'x64') this.setReg('RAX', BigInt(places.filter((l) => /^XMM/.test(l[0]?.reg ?? '')).length)); if (values.style === 'ppc32') this.setReg('cr1', 2n); }
    this.#atEntry(addr);
    if (desc) this.setReg('r2', desc.toc); else if (this.#opd?.segs.length && this.p.toc && !this.fixed.some((x) => x.name === 'r2')) this.setReg('r2', this.p.va(this.p.toc));
    const f = values.result({ size: this.dbl, float: true })[0]?.reg; this.#before = f ? this.reg(f) : null;
    const r = this.run(addr, { ...o }, back); this.#before = null; return r;
  }
  /** Content of the register for a floating-point result before the call. */
  #before: bigint | null = null;
  /** ELFv1 (64-bit PowerPC, big-endian): segments of function descriptors, and the TOC pointer of the code each one leads to. */
  #opd?: { segs: { start: number; end: number }[]; toc: Map<number, bigint> };
  /** Goes to the function a pointer designates: through its descriptor, which gives its base register too, on the big-endian 64-bit PowerPC. */
  #follow(v: bigint) { const a = this.#addr(v), d = this.p.isExec(a) ? undefined : this.#descriptor(a); if (d) { this.setReg('r2', d.toc); v = this.p.va(d.code); } this.jumpTo(v); }
  /** Descriptor of a function: the one at the address, or the one that leads to the code at the address. */
  #descriptor(addr: number): { code: number; toc: bigint } | undefined {
    if (!this.#opd) {
      const segs = /^PowerPC:BE:64/.test(this.p.arch.lang) ? this.p.segs.filter((s) => /(^|:)\.opd$/.test(s.name)) : [], toc = new Map<number, bigint>();
      for (const s of segs) for (let a = s.start; a + 16 <= s.end; a += 8) try { const c = this.p.toOff(this.load(a, 8)), t = this.load(a + 8, 8); if (t && this.p.isExec(c) && !toc.has(c)) toc.set(c, t); } catch { /* not mapped */ }
      this.#opd = { segs, toc };
    }
    if (!this.#opd.segs.length) return undefined;
    if (this.#opd.segs.some((s) => addr >= s.start && addr + 16 <= s.end)) try { const c = this.p.toOff(this.load(addr, 8)); if (this.p.isExec(c)) return { code: c, toc: this.load(addr + 8, 8) }; } catch { /* not mapped */ }
    const t = this.#opd.toc.get(addr); return t === undefined ? undefined : { code: addr, toc: t };
  }
  /** Entry address the ABI gives the callee: t9 for position-independent MIPS code, r12 for the global entry of 64-bit PowerPC (ELFv2). */
  #atEntry(addr = this.pc) { if (this.s.registers.has('t9')) this.setReg('t9', this.p.va(addr)); if (/^PowerPC:[BL]E:64/.test(this.p.arch.lang) && this.s.registers.has('r12')) this.setReg('r12', this.p.va(addr)); }
  #isThumb(addr: number): boolean { return this.p.arch.cpu === 'arm' && (this.p.thumb.has(addr) || !!this.p.context.TMode || addr % 2 === 1); }
  /** Address where nothing is, for the call instruction that starts a function. */
  #free(n: number): number {
    const p = this.p, code = this.s.codeSpace, end = 2 ** Math.min(52, code.size * 8) * this.#unit, free = (a: number) => !p.mapped(a) && !p.mapped(a + n - 1) && !this.#pages.has(Math.floor(a / 4096));
    if (p.arch.bits >= 32 && !this.#low) { for (const a of [Math.ceil(p.imageEnd / 65536) * 65536 + 0x10000, Math.floor(p.imageStart / 65536) * 65536 - 0x10000, 0x10000]) if (a >= 0x1000 && a + n < end && free(a)) return a; }
    const top = /^8048/.test(p.arch.lang) ? 0x1000 : Math.min(end, code.size < 3 ? 0x10000 : 0x10000 * this.#unit); for (let a = top - 64; a > 0; a -= 16) if (free(a)) return a;
    return Math.max(16, Math.min(top, Math.floor(p.imageEnd / 16) * 16) - 32);
  }
  /** Does the function come back with a far return (longer return address)? Seen on its first return. */
  #farReturn(addr: number): boolean {
    const seen = new Set<number>(), work = [addr];
    while (work.length && seen.size < 3000) {
      let a = work.pop()!;
      for (; !seen.has(a) && this.p.isExec(a);) {
        seen.add(a); let l: Lifted; try { l = this.#lift(a); } catch { break; }
        if (l.ops.some((o) => o.op === OP.RETURN)) return /^(retf|rtc|reta|eret)/i.test(l.mnemonic);
        const b = l.ops.find((o) => (o.op === OP.BRANCH || o.op === OP.CBRANCH) && o.in[0].space !== 0); if (b) work.push(this.#addr(b.in[0].off)); if (l.ops.some((o) => o.op === OP.BRANCHIND || o.op === OP.BRANCH && o.in[0].space !== 0)) break; a += l.len;
      }
    }
    return false;
  }
  /** Call instruction that started the function; empty when none is known for the processor. */
  started = '';
  /** Bytes a far call adds to the return address, before the arguments on the stack. */
  #longer = 0;
  /** Runs a call instruction from a free place: the return address goes where the processor puts it. Gives the place where the function comes back. */
  #enter(addr: number): number {
    const lang = this.p.arch.lang, thumb = this.#isThumb(addr), a = addr - (thumb && addr % 2 ? 1 : 0); this.#thumb = thumb; let first = ''; try { first = this.#lift(a).mnemonic.trim(); } catch { /* told when it runs */ }
    const far = !thumb && this.#low && this.#farReturn(a), code = callInstruction(lang, this.#be, thumb ? 'thumb' : /^Xtensa/i.test(lang) && first === 'entry' ? 'window' : far ? 'far' : 'near'), sp = this.reg(this.conv.sp);
    this.#longer = far ? this.p.arch.cpu === 'x16' || /^TI_MSP430X/.test(lang) ? 2 : 1 : 0;
    if (code) {
      const at = this.#free(32), before = this.regs.slice(), w = this.writes; this.map(at, 32); this.writeBytes(at, code); this.#frames.length = 0; this.#thumb = thumb; this.pc = at;
      try {
        // Two steps when the branch happens after the instruction that follows it (PA-RISC)
        for (let i = 0; i < 2; i++) {
          const from = this.pc, { insn, call } = this.step(); this.started ||= insn.mnemonic.trim(); if (call === undefined) continue;
          this.#blind = this.writes === w + 1 && this.regs.every((v, i) => v === before[i]); this.#top = this.#frames.pop() ?? null; this.#frames.length = 0; if (this.#top) this.#top.rest = Infinity; this.steps = 0; this.writes = 0; return (this.#home = from + insn.len);
        }
      } catch { /* the register the specification names, below */ }
      this.regs.set(before); this.started = '';
    }
    // No call instruction known: the register the specification names, else the top of the stack
    const back = this.p.arch.bits >= 64 ? 0x3ff7_6f56_8000 : !this.#low ? 0xfffffff0 : 0xfff0, ps = this.p.psize; this.setReg(this.conv.sp, sp);
    if (this.conv.ra.reg) this.setReg(this.conv.ra.reg, BigInt(back - (this.conv.ra.plus ?? 0))); else { this.setReg(this.conv.sp, sp - BigInt(ps)); this.store(this.dataAt(this.#addr(sp) - ps), ps, BigInt(back)); }
    return (this.#home = back);
  }
  run(addr: number, o: EmuOptions, sent = -1): EmuResult {
    const max = o.maxSteps ?? 1_000_000, trace: string[] = [], start = this.steps;
    let stop = '';
    this.#thumb = this.#isThumb(addr);
    this.pc = addr - (this.#thumb && addr % 2 ? 1 : 0);
    const wrapSent = this.#wrap ? sent % this.#wrap : sent;
    try {
      for (;;) {
        if (this.pc === sent || this.pc === wrapSent || (sent > 0 && this.pc === sent - 1)) { stop = 'function return'; break; }
        if (o.until !== undefined && this.pc === o.until && this.steps > start) { stop = 'stop address reached'; break; }
        if (this.steps - start >= max) { stop = `limit of ${plural(max, 'instruction')}`; break; }
        if ((this.steps & 0x3fff) === 0 && o.signal?.aborted) { stop = 'cancelled'; break; }
        // Import or stub: replaced
        const im = this.p.importAt.get(this.pc) ?? this.#outside.get(this.pc), sy = this.p.symsAt.get(this.pc), to = this.p.redirects.get(this.pc);
        if (to !== undefined) { this.pc = to; continue; }
        if (!this.#plain && this.p.choosers.has(this.pc)) { const from = this.pc, v = this.#resolve(from), a = this.#addr(v); if (a !== from) { this.#follow(v); if (this.calls.length < 2000) this.calls.push(`${this.p.displayName(from) ?? this.p.fmt(from)} chooses ${this.p.displayName(this.pc) ?? this.p.fmt(this.pc)}`); this.#atEntry(); continue; } }
        const name = im?.name ?? (sy && (sy.kind === 'import' || /^(malloc|calloc|free|memcpy|memset|memmove|strlen|strcmp|printf|puts)$/.test(sy.name)) ? sy.name : '');
        if (name || (!this.p.mapped(this.pc) && this.pc !== sent)) {
          if (!name) { const slot = [...this.p.importAt.entries()].find(([a]) => { try { return this.#addr(this.load(a, this.p.psize)) === this.pc && this.pc; } catch { return false; } }); if (!slot && this.pc < 0x10000) { stop = `jump to ${this.p.fmt(this.pc)} (unresolved import or null pointer)`; break; } if (!slot) { stop = `execution outside the program: ${this.p.fmt(this.pc)}`; break; } }
          const r = o.onCall?.(this, this.pc, name) ? null : this.#stub(demangle(name) && /operator new/.test(demangle(name)!) ? 'operator new' : name);
          this.#answer(name, r);
          continue;
        }
        const at = this.pc, { insn, call, ret } = this.step(); if (this.#pushes) this.#pushes.see(insn, call !== undefined, !!ret, this.#addr(this.reg(this.conv.sp)));
        if (o.trace && trace.length < o.trace) trace.push(`${this.p.fmt(at)}  ${insn.mnemonic} ${insn.body}`);
        // Call through an import slot (call [IAT]) of a small processor: the target is the slot itself
        if (call !== undefined && !this.#outside.size && !this.p.mapped(call)) { const l = insn.ops.flatMap((q) => q.in).map((z) => (z.space === this.s.codeSpace.index || z.space === 0 ? this.p.toOff(z.off) : -1)).find((z) => this.p.importAt.has(z)); const im2 = l !== undefined ? this.p.importAt.get(l) : undefined; if (im2) { const r = this.#stub(im2.name); this.#answer(im2.name, r); } }
        else if (call !== undefined && this.calls.length < 2000 && o.trace) this.calls.push(`call ${this.p.displayName(call) ?? this.p.fmt(call)}`);
      }
    } catch (e: any) { stop = e instanceof Stop ? e.message : `error: ${e.message}`; stop += ` (at ${this.p.fmt(this.pc)})`; }
    let ret = 0n;
    try { if (this.conv.ret) ret = this.reg(this.conv.ret); } catch { /* no return register */ }
    return { stop, steps: this.steps - start, ret, pc: this.pc, trace, calls: this.calls, writes: this.writes, out: this.out, unknown: [...this.unknown], rough: [...this.rough], guesses: [...this.guesses], cpu: this.cpu || undefined, blank: [...this.blank], float: this.#floatResult(this.#before) };
  }
}
