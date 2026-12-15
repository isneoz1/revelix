// Code analysis: function discovery, control flow graph, cross-references, call graph.
import { Program } from './program.ts';
import { decodeX86, newInsn, FLOW, x86Padding, x86Prologue, x86WeakPrologue, type X86Insn } from './x86.ts';
import { Sleigh, type Lifted } from '../engines/sleigh/sleigh.ts';
import { OP } from '../engines/sleigh/sla.ts';
import { Contexts } from '../engines/sleigh/context.ts';
import { demangle } from './demangle.ts';
import { stackRegister, keptRegisters } from '../engines/sleigh/languages.ts';
import { recoverSwitch, type SwitchResult } from './switch.ts';
import { pic32, pcThunkReg } from './pic32.ts';

/** Marker: value read in an import slot. */
const IMP = -(2 ** 50);
export const XK = { CALL: 1, JUMP: 2, COND: 3, READ: 4, WRITE: 5, ADDR: 6, PTR: 7 } as const;
export const XK_NAME = ['', 'call', 'jump', 'conditional jump', 'read', 'write', 'address', 'pointer'];
export interface Block { start: number; end: number; succ: number[]; kind: number; insns: number }
export interface Func {
  addr: number; name: string; blocks: Block[]; size: number; end: number; insns: number; calls: { site: number; target: number; next?: number; /** Tail jump, stack restored. */ tail?: boolean; /** Target computed through a register. */ ind?: boolean }[]; icalls: number[]; tail: number[]; /** Calls after which nothing executes, without the callee being known not to return. */ stops?: number[];
  /** Declared end (exception table, symbol), if known. */
  range?: number;
  thunk?: number; noreturn: boolean; source: string; jumpTables: { at: number; targets: number[]; table?: number; esz?: number }[]; unresolved: number[];
  /** Indirect tail jumps (virtual calls in final position). */
  itails: number[]; isImport?: boolean;
}
export interface Step { len: number; flow: number; target: number; refs: [number, number][]; condTaken?: boolean; /** Import slot whose value is called. */ imp?: number; /** Conditional call (ARM). */ maybe?: boolean; /** Target computed through a register (auipc + jalr, GOT…). */ ind?: boolean }

const NORETURN = new Set(['ExitProcess', 'TerminateProcess_self', 'exit', '_exit', '_Exit', 'abort', 'quick_exit', '__stack_chk_fail', '__assert_fail', '__assert', '_assert', '_wassert', '__fortify_fail', '__chk_fail', 'longjmp', '_longjmp', 'siglongjmp', '__cxa_throw', '__cxa_rethrow', '__cxa_bad_cast', '__cxa_bad_typeid', '__cxa_throw_bad_array_new_length', '_CxxThrowException', '__CxxFrameHandler_throw', 'RaiseFailFastException', 'FatalExit', 'FatalAppExitA', 'FatalAppExitW', 'ExitThread', 'FreeLibraryAndExitThread', 'RtlExitUserThread', 'RtlFailFast', 'KeBugCheckEx', 'KeBugCheck', '__report_gsfailure', '__report_rangecheckfailure', '__fastfail', '_invalid_parameter_noinfo_noreturn', '_invoke_watson', 'terminate', '_ZSt9terminatev', '__terminate', 'err', 'errx', 'verr', 'verrx', '_Unwind_Resume', 'pthread_exit', 'execv', 'execve_noreturn', '__libc_start_main', '__libc_fatal', '__libc_init', '__android_log_assert', '__longjmp_chk','panic', '__rust_start_panic', 'rust_panic', 'rust_begin_unwind', '__assert_rtn', 'abort_with_payload', 'os_unfair_lock_assert_fail', 'runtime.throw', 'runtime.gopanic', 'runtime.panicIndex', 'runtime.panicSlice', 'runtime.goPanicIndex', 'runtime.morestack_noctxt_x', 'runtime.fatalthrow', 'runtime.fatal', 'runtime.panicmem', 'runtime.panicdivide', 'runtime.panicshift', 'runtime.goexit0', '__ubsan_handle_builtin_unreachable', 'objc_exception_throw', 'objc_exception_rethrow', 'swift_unexpectedError', 'swift_fatalError']);
const NORETURN_RE = /^(core::panicking::|core::option::(unwrap|expect)_failed|core::result::unwrap_failed|alloc::alloc::handle_alloc_error|alloc::raw_vec::(capacity_overflow|handle_error)|core::slice::index::slice_(start|end|index)\w*_fail|std::process::(exit|abort)|std::sys::abort_internal|std::panicking::(begin_panic|rust_panic)|std::__throw_|std::terminate|__throw_|runtime\.(goPanic|panic(Slice|Index|IndexU)))/;

/** Compact reference table, sorted on demand. */
class XrefTable {
  from: Float64Array = new Float64Array(1 << 14); to: Float64Array = new Float64Array(1 << 14); kind: Uint8Array = new Uint8Array(1 << 14); n = 0;
  #byTo: Uint32Array | null = null; #byFrom: Uint32Array | null = null;
  add(f: number, t: number, k: number) {
    if (this.n === this.from.length) {
      const g = this.n * 2, a = new Float64Array(g), b = new Float64Array(g), c = new Uint8Array(g);
      a.set(this.from); b.set(this.to); c.set(this.kind);
      this.from = a; this.to = b; this.kind = c;
    }
    this.from[this.n] = f; this.to[this.n] = t; this.kind[this.n++] = k;
    this.#byTo = this.#byFrom = null;
  }
  #sorted(key: Float64Array): Uint32Array { const idx = new Uint32Array(this.n); for (let i = 0; i < this.n; i++) idx[i] = i; return idx.sort((a, b) => key[a] - key[b] || this.from[a] - this.from[b] || this.to[a] - this.to[b] || this.kind[a] - this.kind[b]); }
  #range(idx: Uint32Array, key: Float64Array, lo: number, hi: number): number[] {
    let a = 0, b = idx.length;
    while (a < b) { const m = (a + b) >> 1; if (key[idx[m]] < lo) a = m + 1; else b = m; }
    const out: number[] = [];
    for (; a < idx.length && key[idx[a]] < hi; a++) { const q = idx[a], l = out[out.length - 1]; if (l === undefined || this.from[l] !== this.from[q] || this.to[l] !== this.to[q] || this.kind[l] !== this.kind[q]) out.push(q); }
    return out;
  }
  /** Removes the references added after the n-th one. */
  truncate(n: number) { if (n < this.n) { this.n = n; this.#byTo = this.#byFrom = null; } }
  toRange(lo: number, hi = lo + 1) { this.#byTo ??= this.#sorted(this.to); return this.#range(this.#byTo, this.to, lo, hi).map((i) => ({ from: this.from[i], to: this.to[i], kind: this.kind[i] })); }
  fromRange(lo: number, hi = lo + 1) { this.#byFrom ??= this.#sorted(this.from); return this.#range(this.#byFrom, this.from, lo, hi).map((i) => ({ from: this.from[i], to: this.to[i], kind: this.kind[i] })); }
}

export interface AnalysisOptions { maxFunctions?: number; scanGaps?: boolean; deadlineMs?: number; onProgress?: (done: number, total: number, msg: string) => void }

export class Analysis {
  readonly prog: Program;
  readonly funcs = new Map<number, Func>();
  readonly xrefs = new XrefTable();
  /** Decoding context per address (Thumb…). */
  readonly sleigh: Sleigh | null;
  warnings: string[] = [];
  ms = 0;
  #sorted: number[] | null = null;
  #ends = new Map<number, number>();
  #startSet = new Set<number>();
  #insn: X86Insn = newInsn();
  #cover: Map<number, Uint8Array> = new Map();
  #queue: { a: number; src: string }[] = [];
  #noret = new Set<number>();
  #deadline = Infinity;
  #ctxThumb: Uint32Array | null = null;
  #ctxBase: Uint32Array;
  #ptrSeen = new Set<number>();
  #lastTable: { table?: number; esz?: number } = {};
  #infer: boolean;
  /** Code without any possible absolute address (position-independent i386 ELF, without text relocations). */
  #noAbs = false;
  /** GOT base of a dynamic i386 ELF: ebx at the entry of PLT stubs. */
  #pltGot = 0;
  #thunks = new Map<number, number>();

  constructor(prog: Program) {
    this.prog = prog;
    const fast = prog.arch.cpu === 'x86' || prog.arch.cpu === 'x64' || prog.arch.cpu === 'x16' || prog.arch.cpu === 'arm64';
    this.sleigh = fast ? null : Sleigh.get(prog.arch.lang);
    this.#infer = prog.arch.compiler !== 'golang' && !prog.segs.some((s) => /gopclntab/.test(s.name));
    // Position-independent i386 ELF (library, PIE) without text relocations: no absolute address in the code,
    // so an immediate or a displacement is never a reference; accesses go through the GOT base (see pic32.ts).
    const e = prog.elf;
    if (prog.arch.cpu === 'x86' && prog.format === 'ELF' && e && e.type === 3) {
      const textrel = e.dynamic.some((d) => d.tag === 22 || (d.tag === 30 && d.value & 4));
      this.#noAbs = !textrel;
      this.#pltGot = e.sections.find((s) => s.name === '.got.plt')?.addr ?? e.sections.find((s) => s.name === '.got')?.addr ?? e.dynamic.find((d) => d.tag === 3)?.value ?? 0;
    }
    this.#ctxBase = this.sleigh ? this.sleigh.context(prog.context) : new Uint32Array(0);
    this.contexts = this.sleigh ? new Contexts(this.sleigh) : null;
    if (this.sleigh && prog.arch.cpu === 'arm') this.#ctxThumb = this.sleigh.context({ ...prog.context, TMode: 1 });
  }

  // ---------- Single-instruction decoding ----------
  /** PowerPC 64, ELFv2: a call within the module enters 8 bytes after the start, past the two instructions that set r2. Gives the start. */
  globalEntry(t: number): number { return this.#ppc64 && this.#setsToc(t - 8) ? t - 8 : t; }
  /** Second entry point of a function, when it has one. */
  localEntry(a: number): number | undefined { return this.#ppc64 && this.#setsToc(a) ? a + 8 : undefined; }
  get #ppc64(): boolean { return this.prog.arch.cpu === 'other' && this.prog.arch.bits === 64 && this.prog.arch.lang.startsWith('PowerPC'); }
  #setsToc(a: number): boolean { const p = this.prog, x = Math.floor(p.num(a, 4) / 65536); return (x === 0x3c4c || x === 0x3c40) && Math.floor(p.num(a + 4, 4) / 65536) === 0x3842; }
  isThumb(a: number): boolean { return this.prog.thumb.has(a) || !!this.prog.context.TMode; }
  /** Decoding contexts specific to some addresses (IT blocks…). */
  readonly contexts: Contexts | null;
  step(a: number, thumb = false): Step | null {
    const p = this.prog, cpu = p.arch.cpu;
    if (cpu === 'x64' || cpu === 'x86' || cpu === 'x16') {
      const s = p.seg(a);
      if (!s) return null;
      const o = a - s.start, i = this.#insn;
      if (o >= s.data.length || !decodeX86(s.data, o, cpu === 'x64' ? 64 : cpu === 'x86' ? 32 : 16, i)) return null;
      const refs: [number, number][] = [];
      if (i.mem === 1) refs.push([a + i.disp, i.lea ? XK.ADDR : i.flow === FLOW.CALLI || i.flow === FLOW.JMPI ? XK.READ : i.write ? XK.WRITE : XK.READ]);
      else if (i.mem && !this.#noAbs && i.disp > 0x1000 && p.mapped(i.disp)) refs.push([i.disp, i.lea ? XK.ADDR : i.write ? XK.WRITE : XK.READ]);
      else if (i.mem === 3 && cpu === 'x64' && i.disp > 0 && i.disp < 0x40000000 && p.format === 'PE' && p.mapped(p.imageBase + i.disp) && i.op === 0x8b && i.map === 0) refs.push([p.imageBase + i.disp, XK.READ]);
      if (i.immSize && !this.#noAbs && i.imm > 0x1000 && p.mapped(i.imm)) refs.push([i.imm, XK.ADDR]);
      return { len: i.len, flow: i.flow, target: Number.isNaN(i.target) ? NaN : cpu === 'x64' ? a + i.target : cpu === 'x16' ? (a + i.target) & 0xfffff : (a + i.target) >>> 0, refs };
    }
    if (cpu === 'arm64') return this.#stepA64(a);
    return this.#stepSleigh(a, thumb);
  }
  // ----- Fast ARM64 -----
  #adrp = new Float64Array(32).fill(NaN);
  #stepA64(a: number): Step | null {
    const s = this.prog.seg(a);
    if (!s || a % 4) return null;
    const o = a - s.start, d = s.data;
    if (o + 4 > d.length) return null;
    const w = (d[o] | (d[o + 1] << 8) | (d[o + 2] << 16) | (d[o + 3] << 24)) >>> 0;
    const st: Step = { len: 4, flow: FLOW.SEQ, target: NaN, refs: [] };
    const top = w >>> 26, R = this.#adrp, rd = w & 31, rn = (w >>> 5) & 31;
    if (top === 0x05) { st.flow = FLOW.JMP; st.target = a + (((w << 6) >> 6) * 4); }
    else if (top === 0x25) { st.flow = FLOW.CALL; st.target = a + (((w << 6) >> 6) * 4); R.fill(NaN, 0, 19); }
    else if ((w & 0xff000010) >>> 0 === 0x54000000) { st.flow = FLOW.COND; st.target = a + ((((w >>> 5) & 0x7ffff) << 13) >> 13) * 4; }
    else if ((w & 0x7e000000) === 0x34000000) { st.flow = FLOW.COND; st.target = a + ((((w >>> 5) & 0x7ffff) << 13) >> 13) * 4; }
    else if ((w & 0x7e000000) === 0x36000000) { st.flow = FLOW.COND; st.target = a + ((((w >>> 5) & 0x3fff) << 18) >> 18) * 4; }
    else if ((w & 0xfe000000) >>> 0 === 0xd6000000) {
      const op = (w >>> 21) & 0xf;
      if (op === 2 || op === 10 && false) st.flow = FLOW.RET;
      else if ((op & 7) === 2) st.flow = FLOW.RET; else if ((op & 7) === 1) { st.flow = FLOW.CALLI; R.fill(NaN, 0, 19); } else if ((op & 7) === 0) st.flow = FLOW.JMPI; else if (op === 4 || op === 5) st.flow = FLOW.RET;
    } else if ((w & 0xffe0001f) >>> 0 === 0xd4200000 || w === 0 || (w & 0xffe0001f) >>> 0 === 0xd4400000) st.flow = FLOW.STOP;
    else if ((w & 0xffe0001f) >>> 0 === 0xd4000001) st.flow = FLOW.INT;
    else if ((w & 0x9f000000) >>> 0 === 0x90000000) { let imm = ((w >>> 29) & 3) | (((w >>> 5) & 0x7ffff) << 2); if (imm & 0x100000) imm -= 0x200000; R[rd] = a - (a % 4096) + imm * 4096; return st; }
    else if ((w & 0x9f000000) >>> 0 === 0x10000000) { let imm = ((w >>> 29) & 3) | (((w >>> 5) & 0x7ffff) << 2); if (imm & 0x100000) imm -= 0x200000; st.refs.push([a + imm, XK.ADDR]); R[rd] = a + imm; return st; }
    else if ((w & 0xff000000) >>> 0 === 0x91000000) { const v = R[rn]; if (!Number.isNaN(v)) { const t = v + (((w >>> 10) & 0xfff) << ((w >>> 22) & 1 ? 12 : 0)); st.refs.push([t, XK.ADDR]); R[rd] = t; return st; } R[rd] = NaN; return st; }
    else if ((w & 0x3b000000) === 0x18000000) { const imm = (((w >>> 5) & 0x7ffff) << 13) >> 13; st.refs.push([a + imm * 4, XK.READ]); if (!(w & 0x04000000)) R[rd] = NaN; return st; }
    else if ((w & 0x3b000000) === 0x39000000) { // ldr/str unsigned immediate
      const v = R[rn], size = w >>> 30, simd = (w >>> 26) & 1, opc = (w >>> 22) & 3, sc = simd && opc & 2 ? 4 : size;
      const load = simd ? opc & 1 : opc !== 0;
      if (!Number.isNaN(v)) { const t = v + ((w >>> 10) & 0xfff) * 2 ** sc; st.refs.push([t, load ? XK.READ : XK.WRITE]); }
      if (load && !simd) R[rd] = NaN;
      return st;
    }
    // A register written by another instruction: the known page is forgotten.
    if ((w & 0x1f000000) === 0x0b000000 || (w & 0x1f000000) === 0x0a000000 || (w & 0x1f800000) === 0x12800000 || (w & 0x1f000000) === 0x11000000 || (w & 0x1f800000) === 0x12000000 || (w & 0x1f800000) === 0x13000000 || (w & 0x3b200c00) === 0x38000000 || (w & 0x3b200c00) === 0x38200800 || (w & 0x1fe00000) === 0x1a800000 || (w & 0x1fe00000) === 0x1b000000) R[rd] = NaN;
    if ((w & 0x3a000000) === 0x28000000) { if (w & 0x400000 && !(w & 0x04000000)) { R[rd] = NaN; R[(w >>> 10) & 31] = NaN; } }
    return st;
  }
  // ----- Generic through p-code, with constant propagation -----
  #regs = new Map<number, number>();
  /** Does the instruction only set the high part of an address? Its result is not a reference yet. */
  #high(a: number): boolean {
    const p = this.prog, l = p.arch.lang;
    if (l.startsWith('RISCV')) { const w = p.num(a, 4), o = w & 0x7f; if (o === 0x17 || o === 0x37) return true; return (w & 3) === 1 && (w & 0xe003) === 0x6001; }
    if (l.startsWith('Loongarch')) { const t = p.num(a, 4) >>> 25; return t >= 0x0a && t <= 0x0f; }
    if (l.startsWith('MIPS')) return p.num(a, 4) >>> 26 === 0x0f;
    if (l.startsWith('PowerPC')) return p.num(a, 4) >>> 26 === 15;
    if (l.startsWith('sparc')) return (p.num(a, 4) & 0xc1c00000) >>> 0 === 0x01000000;
    return false;
  }
  /** Image based at 0: below, there are only linker tables. */
  #lowEnd = 0;
  #lifts = new Map<number, Lifted | null>();
  #fetch = (x: bigint, n: number) => { const o = this.prog.toOff(x); return o < 0 ? null : this.prog.read(o, n); };
  /** P-code translation of an instruction, kept for a while: a function is often read several times. */
  #lift(a: number, thumb: boolean): Lifted | null {
    const k = thumb ? -a - 1 : a;
    let l = this.#lifts.get(k);
    if (l !== undefined) return l;
    const base = thumb && this.#ctxThumb ? this.#ctxThumb : this.#ctxBase, cx = this.contexts!;
    try { l = this.sleigh!.lift(this.prog.va(a), this.#fetch, cx.get(a, base), false); } catch { l = null; }
    if (l && (l.commits.length || cx.has(a))) {
      const to = cx.has(a) && !thumb ? l.ops.filter((o) => (o.op === OP.BRANCH || o.op === OP.CBRANCH) && o.in[0].space !== 0).map((o) => this.prog.toOff(o.in[0].off)) : [];
      for (const t of cx.note(a, l.len, l.commits, base, (x) => this.prog.toOff(x), to)) { this.#lifts.delete(t); this.#lifts.delete(-t - 1); }
    }
    if (this.#lifts.size > 60_000) this.#lifts.clear();
    this.#lifts.set(k, l);
    return l;
  }
  #stepSleigh(a: number, thumb: boolean): Step | null {
    const p = this.prog, sl = this.sleigh!;
    const l = this.#lift(a, thumb);
    if (!l) return null;
    const part = this.#high(a);
    const st: Step = { len: l.len, flow: FLOW.SEQ, target: NaN, refs: [] };
    let cond = false, skip = 0;
    const R = this.#regs, U = new Map<number, number>();
    const code = sl.codeSpace.index, uq = sl.uniqueSpace;
    const fixed = this.#fixed;
    const bits = (x: number, y: number, n: number, g: (a: bigint, b: bigint) => bigint): number => { if (!Number.isSafeInteger(x) || !Number.isSafeInteger(y)) return NaN; const r = BigInt.asUintN(n * 8, g(BigInt(x), BigInt(y))), q = n >= 8 ? BigInt.asIntN(64, r) : r; const w = Number(q); return Number.isSafeInteger(w) ? w : NaN; };
    const val = (v: any): number => v.space === 0 ? (v.off > 9007199254740991n ? Number(BigInt.asIntN(v.size * 8, v.off)) : Number(v.off)) : v.space === uq ? U.get(Number(v.off)) ?? NaN : v.space === code ? NaN : R.get(v.space * 1e12 + Number(v.off)) ?? NaN;
    const set = (v: any, x: number) => { if (v.space === uq) U.set(Number(v.off), x); else if (v.space !== code) { const o = Number(v.off), k = v.space * 1e12 + o; if (skip && R.get(k) !== x) x = NaN; if (Number.isNaN(x) && fixed.size && fixed.has(k)) x = fixed.get(k)!; if (Number.isNaN(x)) R.delete(k); else R.set(k, x); if (v.size < 8 && o % 8 && v.space !== 0) R.delete(v.space * 1e12 + o - (o % 8)); } };
    const wrap = (x: number, n: number) => (n >= 8 ? x : ((x % 2 ** (n * 8)) + 2 ** (n * 8)) % 2 ** (n * 8));
    const zero = this.#lowEnd, good = (x: number) => Number.isFinite(x) && x > 0xff && x >= zero && p.mapped(x);
    const traps = new Set<string>();
    for (const op of l.ops) {
      if (op.op === OP.CALLOTHER && op.out) traps.add(`${op.out.space}:${op.out.off}`);
      if (op.op !== OP.BRANCH && op.op !== OP.CALL && op.op !== OP.CBRANCH) for (const v of op.in) if (v.space === code && v.off < 9007199254740991n) { const t = p.toOff(v.off); if (good(t)) st.refs.push([t, XK.READ]); }
      if (op.out && op.out.space === code) { const t = p.toOff(op.out.off); if (good(t)) st.refs.push([t, XK.WRITE]); }
      switch (op.op) {
        case OP.BRANCH: if (op.in[0].space !== 0) { const t = p.toOff(op.in[0].off); if (cond || skip) { st.flow = FLOW.COND; } else st.flow = FLOW.JMP; st.target = t; } break;
        case OP.CBRANCH: { const self = op.in[0].space !== 0 && p.toOff(op.in[0].off) === a + l.len; if (op.in[0].space !== 0 && !self) { st.flow = FLOW.COND; st.target = p.toOff(op.in[0].off); } else skip++; cond = op.in[0].space === 0 || self || cond; break; }
        case OP.CALL: st.flow = FLOW.CALL; st.target = p.toOff(op.in[0].off); break;
        case OP.CALLIND: { const t = val(op.in[0]); if (t <= IMP) { st.flow = FLOW.CALLI; st.imp = IMP - t; } else if (good(t) && p.isExec(t - (t % 2 && p.arch.cpu === 'arm' ? 1 : 0))) { st.flow = FLOW.CALL; st.ind = true; st.target = p.arch.cpu === 'arm' ? t - (t % 2) : t; if (p.arch.cpu === 'arm' && t % 2) p.thumb.add(t - 1); } else st.flow = FLOW.CALLI; break; }
        case OP.BRANCHIND: { if (traps.has(`${op.in[0].space}:${op.in[0].off}`)) { st.flow = cond ? FLOW.COND : FLOW.STOP; break; } const t = val(op.in[0]); if (t <= IMP) { st.flow = FLOW.JMPI; st.imp = IMP - t; } else if (good(t) && p.isExec(t - (t % 2))) { st.flow = FLOW.JMP; st.ind = true; st.target = p.arch.cpu === 'arm' ? t - (t % 2) : t; } else st.flow = cond ? FLOW.COND : FLOW.JMPI; break; }
        case OP.RETURN: st.flow = cond && st.flow !== FLOW.COND ? FLOW.COND : FLOW.RET; break;
        case OP.STORE: { const t = val(op.in[1]); if (good(t)) st.refs.push([t, XK.WRITE]); break; }
        case OP.LOAD: { const t = val(op.in[1]); let v = NaN; if (good(t)) { st.refs.push([t, XK.READ]); if (p.importAt.has(t) && op.out!.size === p.psize) { set(op.out!, IMP - t); break; } const sg = p.seg(t); if (sg && !sg.w && op.out!.size <= 4) { v = p.ptrs.get(t) ?? p.num(t, op.out!.size); if (good(v)) st.refs.push([v, XK.ADDR]); } else if (sg && p.ptrs.has(t)) v = p.ptrs.get(t)!; } set(op.out!, v); break; }
        case OP.COPY: { const v = val(op.in[0]); set(op.out!, v); if (op.out!.space !== uq && !part && good(v) && op.out!.size === p.psize) st.refs.push([v, XK.ADDR]); break; }
        case OP.INT_ADD: { const i0 = val(op.in[0]), i1 = val(op.in[1]); if ((i0 <= IMP && i1 === 0) || (i1 <= IMP && i0 === 0)) { set(op.out!, i0 <= IMP ? i0 : i1); break; } const v = wrap(val(op.in[0]) + val(op.in[1]), op.out!.size); set(op.out!, v); if (!part && good(v) && op.out!.size === p.psize) st.refs.push([v, XK.ADDR]); break; }
        case OP.INT_SUB: set(op.out!, wrap(val(op.in[0]) - val(op.in[1]), op.out!.size)); break;
        case OP.INT_LEFT: { const b = val(op.in[1]); set(op.out!, b < 48 ? wrap(val(op.in[0]) * 2 ** b, op.out!.size) : NaN); break; }
        case OP.INT_OR: { const x = val(op.in[0]), y = val(op.in[1]); let v = NaN; if (x >= 0 && y >= 0 && x < 2 ** 32 && y < 2 ** 32) { v = (x | y) >>> 0; if (!part && good(v) && op.out!.size === p.psize) st.refs.push([v, XK.ADDR]); } set(op.out!, v); break; }
        case OP.INT_AND: { const x = val(op.in[0]), y = val(op.in[1]); if (x <= IMP || y <= IMP) { set(op.out!, x <= IMP ? x : y); break; } const v = x >= 0 && y >= 0 && x < 2 ** 32 && y < 2 ** 32 ? (x & y) >>> 0 : bits(x, y, op.out!.size, (a, b) => a & b); set(op.out!, v); break; }
        case OP.INT_XOR: set(op.out!, bits(val(op.in[0]), val(op.in[1]), op.out!.size, (a, b) => a ^ b)); break;
        case OP.INT_NEGATE: set(op.out!, bits(val(op.in[0]), 0, op.out!.size, (a) => ~a)); break;
        case OP.INT_2COMP: set(op.out!, wrap(-val(op.in[0]), op.out!.size)); break;
        case OP.INT_MULT: { const v = val(op.in[0]) * val(op.in[1]); set(op.out!, Number.isSafeInteger(v) ? wrap(v, op.out!.size) : NaN); break; }
        case OP.INT_RIGHT: { const b = val(op.in[1]), x = val(op.in[0]); set(op.out!, x >= 0 && b < 48 ? Math.floor(x / 2 ** b) : NaN); break; }
        case OP.SUBPIECE: { const x = val(op.in[0]), o = val(op.in[1]); set(op.out!, o === 0 && Number.isSafeInteger(x) ? wrap(x, op.out!.size) : NaN); break; }
        case OP.INT_ZEXT: set(op.out!, val(op.in[0])); break;
        case OP.INT_SEXT: { const x = val(op.in[0]), n = op.in[0].size * 8; set(op.out!, n <= 48 && x >= 2 ** (n - 1) ? wrap(x - 2 ** n, op.out!.size) : x); break; }
        default: if (op.out) set(op.out, NaN);
      }
    }
    if (p.arch.cpu === 'arm' && l.len === 4 && !thumb && (p.num(a, 4) & 0x0fffffff) === 0x049df004) st.flow = cond ? FLOW.COND : FLOW.RET;
    if (cond && st.flow === FLOW.SEQ && skip && l.ops.some((o) => o.op === OP.RETURN)) st.flow = FLOW.COND;
    if ((st.flow === FLOW.CALL || st.flow === FLOW.CALLI) && (cond || skip)) st.maybe = true;
    if (st.flow === FLOW.CALL || st.flow === FLOW.CALLI) { R.clear(); for (const [k, v] of fixed) R.set(k, v); }
    for (const c of l.commits) if (this.#ctxThumb && this.contexts!.mode(c) === 1) { const t = p.toOff(c.addr); if (t > 0) p.thumb.add(t); }
    return st;
  }
  #resetState(entry?: number) {
    this.#adrp.fill(NaN);
    this.#regs.clear();
    for (const [k, v] of this.#fixed) this.#regs.set(k, v);
    if (entry !== undefined && this.#entryReg) this.#regs.set(this.#entryReg.space * 1e12 + this.#entryReg.off, entry);
  }
  // ----- Base registers imposed by the ABI (TOC, gp, t9) -----
  #fixed = new Map<number, number>();
  #fixedNames: { name: string; val: number }[] = [];
  #entryReg: { space: number; off: number; size: number; name: string } | null = null;
  #abiRegisters() {
    const p = this.prog, sl = this.sleigh, lang = p.arch.lang;
    if (!sl) return;
    const reg = (n: string) => sl.registers.get(n);
    const fix = (n: string, v: number) => { const r = reg(n); if (r && v > 0) { this.#fixed.set(r.space * 1e12 + r.off, v); this.#fixedNames.push({ name: n, val: v }); } };
    const exec = p.segs.filter((s) => s.x && s.data.length >= 8);
    const best = (m: Map<number, number>) => [...m].sort((a, b) => b[1] - a[1])[0]?.[0];
    if (lang.startsWith('PowerPC') && p.arch.bits === 64) {
      const opd = p.segs.find((s) => s.name === '.opd');
      if (p.toc) { fix('r2', p.toc); const r = reg('r12'); if (r) this.#entryReg = { ...r, name: 'r12' }; }
      else if (opd) { const toc = p.ptrs.get(opd.start + 8) ?? p.num(opd.start + 8, 8); if (toc) fix('r2', toc); }
      else {
        const votes = new Map<number, number>();
        for (const s of exec) { const dv = new DataView(s.data.buffer, s.data.byteOffset, s.data.length), le = p.arch.le; for (let i = 0; i + 8 <= s.data.length; i += 4) { const w = dv.getUint32(i, le); if (w >>> 16 !== 0x3c4c) continue; const v = dv.getUint32(i + 4, le); if (v >>> 16 !== 0x3842) continue; const t = s.start + i + ((w << 16) >> 16) * 65536 + ((v << 16) >> 16); votes.set(t, (votes.get(t) ?? 0) + 1); } }
        const toc = best(votes) ?? (() => { const g = p.elf?.sections.find((s) => s.name === '.got'); return g ? g.addr + 0x8000 : 0; })();
        if (toc) fix('r2', toc);
        const r = reg('r12');
        if (r) this.#entryReg = { ...r, name: 'r12' };
      }
    } else if (lang.startsWith('MIPS')) {
      const t9 = reg('t9');
      if (t9) this.#entryReg = { ...t9, name: 't9' };
      const dt = p.elf?.dynamic.find((d) => d.tag === 3)?.value;
      if (p.gp) fix('gp', p.gp);
      else if (dt) fix('gp', dt + 0x7ff0);
      else {
        const votes = new Map<number, number>();
        for (const s of exec) { const dv = new DataView(s.data.buffer, s.data.byteOffset, s.data.length), le = p.arch.le; for (let i = 0; i + 12 <= s.data.length; i += 4) { const w = dv.getUint32(i, le); if (w >>> 16 !== 0x3c1c) continue; const v = dv.getUint32(i + 4, le); if (v >>> 16 !== 0x279c || (dv.getUint32(i + 8, le) & 0xfc1fffff) >>> 0 === 0x0000e021) continue; const t = ((w & 0xffff) * 65536 + ((v << 16) >> 16)) >>> 0; if (p.mapped(t) || p.mapped(t - 0x7ff0)) votes.set(t, (votes.get(t) ?? 0) + 1); } }
        const g = best(votes) ?? p.byName.get('_gp');
        if (g) fix('gp', g);
      }
    } else if (lang.startsWith('RISCV')) {
      let g = p.byName.get('__global_pointer$');
      if (g === undefined) for (const s of [p.seg(p.entry ?? -1), ...exec]) { if (!s || g !== undefined) continue; const dv = new DataView(s.data.buffer, s.data.byteOffset, s.data.length), from = p.entry !== undefined && s === p.seg(p.entry) ? p.entry - s.start : 0; for (let i = from; i + 8 <= Math.min(s.data.length, from + 256); i += 2) { const w = dv.getUint32(i, true), v = dv.getUint32(i + 4, true); if ((w & 0xfff) === 0x197 && (v & 0xfffff) === 0x18193) { g = s.start + i + (w >> 12) * 4096 + (v >> 20); break; } } }
      if (g) fix('gp', g);
    }
  }
  /** Registers with a known value at the entry of a function, for the decompiler. */
  tracked(f: Func): { name: string; val: number }[] {
    const out = this.#fixedNames.slice();
    if (this.#entryReg) out.push({ name: this.#entryReg.name, val: f.addr });
    return out;
  }
  #initRegs(entry: number) {
    const sl = this.sleigh;
    if (!sl) return [];
    return this.tracked({ addr: entry } as Func).map((x) => { const r = sl.registers.get(x.name)!; return { reg: { space: r.space, off: r.off, size: r.size }, val: BigInt(x.val) }; });
  }
  #kept?: { space: number; off: number; size: number }[];
  /** Known edges to each address of the current function. */
  #edges = new Map<number, number>();
  #swSleigh?: Sleigh; #swCtx?: Uint32Array; #swCache = new Map<string, SwitchResult | null>();
  /** Switch recognized by partial execution of the p-code (any processor). */
  #pcodeSwitch(at: number, entry: number, instrs: Map<number, Step>, ok: (t: number) => boolean, free: ((table: number, esz: number) => number) | undefined, tail: number): number[] {
    if (process.env.OPSIS_NO_PSW) return [];
    const p = this.prog, thumb = this.isThumb(entry), sl = this.sleigh ?? (this.#swSleigh ??= Sleigh.get(p.arch.lang));
    const ctx = this.sleigh ? (thumb && this.#ctxThumb ? this.#ctxThumb : this.#ctxBase) : (this.#swCtx ??= sl.context(p.context));
    const spName = stackRegister(p.arch.lang, p.arch.compiler), sp = spName ? sl.registers.get(spName) ?? null : null;
    this.#kept ??= keptRegisters(p.arch.lang, p.arch.compiler).map((n) => sl.registers.get(n)).filter((r): r is NonNullable<typeof r> => !!r);
    const before = this.#pathTo(at, entry, instrs);
    if (!before) return [];
    const path = [...before, at];
    // Only the last junction of the path counts: what precedes it is not used as a condition
    let hash = path.length, lastJoin = path.length - 1;
    for (const a of path) hash = (Math.imul(hash, 31) + a) | 0;
    while (lastJoin > 0 && (this.#edges.get(path[lastJoin]) ?? 0) < 2) lastJoin--;
    const key = `${at}:${path.length}:${hash}:${lastJoin}`;
    let r = this.#swCache.get(key);
    if (r === undefined) {
      const lift = this.sleigh ? (a: number) => this.#lift(a, thumb) : (a: number): Lifted | null => { let l = this.#lifts.get(a); if (l === undefined) { try { l = sl.lift(p.va(a), this.#fetch, ctx, false); } catch { l = null; } if (this.#lifts.size > 20_000) this.#lifts.clear(); this.#lifts.set(a, l); } return l; };
      const q = { prog: p, sl, lift, init: this.#initRegs(entry), sp, keep: this.#kept, max: 4096, join: (x: number) => (this.#edges.get(x) ?? 0) > 1, ok: (t: number) => p.isExec(t) && Math.abs(t - entry) < 0x200000 };
      r = recoverSwitch({ ...q, path: path.slice(-tail), init: path.length <= tail ? q.init : q.init.filter((x) => !this.#entryReg || x.reg.off !== this.#entryReg.off) });
      if (!r && path.length > tail && path.length <= 1500 && this.#tableLike(path, lift)) r = recoverSwitch({ ...q, path });
      this.#swCache.set(key, r);
    }
    if (!r) return [];
    let t = r.targets;
    if (r.bounded) { if (!t.every(ok)) return []; }
    else {
      if (!free || r.table === undefined) return [];
      t = t.slice(0, free(r.table, r.esz!));
      const k = t.findIndex((x) => !ok(x));
      if (k >= 0) t = t.slice(0, k);
      if (t.length < 2) return [];
    }
    this.#lastTable = r.table !== undefined ? { table: r.table, esz: r.esz } : {};
    return t;
  }
  /** Do the last instructions look like an indexed table read? */
  #tableLike(path: number[], lift: (a: number) => Lifted | null): boolean {
    let load = false, scale = false;
    for (const a of path.slice(-14)) {
      const l = lift(a), k = new Map<bigint, bigint>(), uq = this.sleigh?.uniqueSpace ?? -1;
      if (!l) return false;
      for (const o of l.ops) {
        // Offset carried by a constant temporary value
        if (o.op === OP.COPY && o.out!.space === uq && o.in[0].space === 0) k.set(o.out!.off, o.in[0].off);
        const c = o.in[1] && (o.in[1].space === 0 ? o.in[1].off : o.in[1].space === uq ? k.get(o.in[1].off) : undefined);
        if (o.op === OP.LOAD) load = true;
        else if (o.op === OP.INT_LEFT && (c === undefined ? o.in[1].space === uq : c >= 1n && c <= 3n)) scale = true;
        else if (o.op === OP.INT_MULT && (c === 2n || c === 4n || c === 8n)) scale = true;
      }
    }
    return load && scale;
  }

  // ---------- Discovery ----------
  run(opts: AnalysisOptions = {}): this {
    const t0 = performance.now(), p = this.prog;
    this.#abiRegisters();
    if (p.imageBase === 0 && p.format === 'ELF' && p.elf?.sections.length) { for (const s of p.segs) { if (/^(HEADER|LOAD_0|\.(dynsym|dynstr|gnu\.|hash|rela?\.|note|interp))/.test(s.name)) this.#lowEnd = s.end; else break; } }
    this.#deadline = t0 + (opts.deadlineMs ?? 120_000);
    for (const s of p.starts) { this.#startSet.add(s.addr); if (s.end) this.#ends.set(s.addr, Math.max(s.end, this.#ends.get(s.addr) ?? 0)); }
    for (const s of p.symsAt.values()) {
      const d = demangle(s.name) ?? s.name;
      if ((s.kind === 'import' || s.kind === 'func' || s.kind === 'export') && (NORETURN.has(s.name) || NORETURN.has(s.name.replace(/^_+/, '')) || NORETURN_RE.test(d))) this.#noret.add(s.addr);
    }
    for (const s of p.starts) if (p.isExec(s.addr)) this.#queue.push({ a: s.addr, src: s.source });
    // Relocated pointers to code (vtables, function tables).
    const late: number[] = [];
    for (const [from, t] of p.ptrs) { this.xrefs.add(from, t, XK.PTR); if (p.isExec(t) && !this.#startSet.has(t)) late.push(t); }
    this.#drain(opts);
    if (p.arch.cpu !== 'other' || p.ptrs.size) for (const t of late) if (!this.#covered(t) && this.#solid(t)) this.#queue.push({ a: t, src: 'pointer' });
    this.#drain(opts);
    // Raw pointers in the data (non-relocatable binaries)
    if (!p.ptrs.size && p.psize >= 4 && performance.now() < this.#deadline) this.#scanData();
    this.#drain(opts);
    this.#retryTables(opts);
    if (opts.scanGaps !== false) this.#scanGaps(opts);
    this.#drain(opts);
    this.#retryTables(opts);
    this.#refineNoReturn(opts);
    this.#finish();
    this.#lifts.clear();
    this.#swCache.clear();
    this.ms = performance.now() - t0;
    if (performance.now() > this.#deadline) this.warnings.push(`Analysis interrupted after ${Math.round(this.ms)} ms (time limit reached): partial results.`);
    return this;
  }
  #drain(opts: AnalysisOptions) {
    const max = opts.maxFunctions ?? 500_000;
    let n = 0;
    while (this.#queue.length && this.funcs.size < max) {
      const { a, src } = this.#queue.pop()!;
      if (!this.funcs.has(a) && this.prog.isExec(a)) this.#function(a, src);
      if ((++n & 0x3ff) === 0) { if (performance.now() > this.#deadline) return; opts.onProgress?.(this.funcs.size, this.funcs.size + this.#queue.length, 'functions'); }
    }
  }
  /** Reanalyzes the functions that continued after a call since recognized as non-returning. */
  #refineNoReturn(opts: AnalysisOptions) {
    for (let pass = 0; pass < 60 && performance.now() < this.#deadline; pass++) {
      const redo: Func[] = [];
      for (const f of this.funcs.values()) {
        for (const c of f.calls) {
          if (c.next === undefined) continue;
          if (!this.#noret.has(c.target)) {
            const g = c.next !== f.addr ? this.funcs.get(c.next) : undefined;
            if (g && !/prologue|pointer|user/.test(g.source) && (f.range === undefined || /eh_frame|exidx|pdata|symtab|function_starts|export/.test(g.source)) && f.blocks.some((x) => c.next! >= x.start && c.next! < x.end)) { redo.push(f); break; }
            continue;
          }
          const b = f.blocks.find((x) => c.site >= x.start && c.site < x.end);
          if (b && (c.next < b.end || b.succ.includes(c.next) || (c.next === b.end && f.tail.includes(c.next)))) { redo.push(f); break; }
        }
      }
      const before = this.#noret.size;
      for (const f of redo) { this.#uncover(f); this.funcs.delete(f.addr); this.#function(f.addr, f.source); }
      this.#drain(opts);
      // Functions whose every exit leads to non-returning functions
      if (this.#infer) for (const f of this.funcs.values()) if (!f.noreturn && !this.#noret.has(f.addr) && f.blocks.length && !f.unresolved.length && f.tail.length && f.tail.every((t) => this.#noret.has(t)) && !f.blocks.some((b) => b.kind === FLOW.RET || (b.kind === FLOW.JMPI && !b.succ.length))) { f.noreturn = true; this.#noret.add(f.addr); }
      for (const a of this.#noret) { const f = this.funcs.get(a); if (f) f.noreturn = true; }
      if (!redo.length && this.#noret.size === before) break;
    }
  }
  #bound = 0;
  /** Bounds kept per function, reused if it is reanalyzed. */
  #bounds = new Map<number, { end: number; extra: Set<number> }>();
  #log: number[] | null = null;
  #extra = new Set<number>();
  #refIndex: Float64Array = new Float64Array(0);
  #start(a: number) { if (!this.#startSet.has(a)) { this.#startSet.add(a); this.#log?.push(a); } }
  /** Next referenced data: natural bound of a table. */
  #nextRef(t: number): number { const r = this.#refIndex; let lo = 0, hi = r.length; while (lo < hi) { const m = (lo + hi) >> 1; if (r[m] <= t) lo = m + 1; else hi = m; } let n = lo < r.length ? r[lo] : Infinity; for (const x of this.#extra) if (x > t && x < n) n = x; return n; }
  /** Does the indirect jump look like a switch through a table? */
  #maybeTable(f: Func, at: number): boolean {
    const p = this.prog, blk = f.blocks.find((x) => at >= x.start && at < x.end), from = Math.max(blk?.start ?? at - 64, at - 64);
    if (p.arch.cpu === 'arm64') { for (let x = at - 4; x >= Math.max(f.addr, at - 80); x -= 4) { const w = p.num(x, 4) >>> 0; if ((w & 0x3b200c00) >>> 0 === 0x38200800 && !((w >>> 26) & 1)) return true; } return false; }
    if (this.sleigh) { const thumb = this.isThumb(f.addr), path: number[] = []; for (let x = blk?.start ?? at; x <= at && path.length < 4000;) { path.push(x); const l = this.#lift(x, thumb); if (!l) break; x += l.len; } return path[path.length - 1] === at && (this.#tableLike(path, (x) => this.#lift(x, thumb)) || (p.arch.cpu === 'arm' && thumb)); }
    const d = p.read(from, at - from + 8);
    if (!d) return false;
    const e = at - from;
    if (d[e] === 0xff && d[e + 1] === 0x24) return true;
    for (let i = 0; i < e; i++) if ((d[i] === 0x63 || d[i] === 0x8b || d[i] === 0x03) && (d[i + 1] & 7) === 4 && d[i + 1] >> 6 !== 3 && (d[i + 2] & 0xc0) === 0x80) return true;
    return false;
  }
  /** Jump tables without an explicit bound (exhaustive match): bounded by the next function and the neighboring data. */
  #retryTables(opts: AnalysisOptions) {
    const cpu = this.prog.arch.cpu;
    if (cpu === 'x16') return;
    const tried = new Map<number, string>();
    for (let pass = 0; pass < 4 && performance.now() < this.#deadline; pass++) {
      const refs: number[] = [];
      for (let i = 0; i < this.xrefs.n; i++) { const k = this.xrefs.kind[i]; if ((k === XK.ADDR || k === XK.READ || k === XK.WRITE || k === XK.PTR) && !this.prog.isExec(this.xrefs.to[i])) refs.push(this.xrefs.to[i]); }
      this.#refIndex = Float64Array.from(new Set(refs)).sort();
      const sorted = [...this.funcs.keys()].sort((x, y) => x - y), redo: [Func, number][] = [];
      for (let i = 0; i < sorted.length; i++) {
        const f = this.funcs.get(sorted[i])!, sites = f.unresolved.concat(f.itails).filter((x) => this.#maybeTable(f, x));
        if (!sites.length) continue;
        let end = Infinity;
        for (let k = i + 1; k < sorted.length; k++) if (!/prologue|pointer|alignment/.test(this.funcs.get(sorted[k])!.source)) { end = sorted[k]; break; }
        if (end === Infinity) { const sg = this.prog.seg(f.addr); end = sg ? sg.end : f.addr + 0x10000; }
        redo.push([f, Math.max(end, f.range ?? 0)]);
      }
      let gain = 0;
      for (const [f, end] of redo) {
        if (performance.now() > this.#deadline) break;
        let key = '';
        this.#extra = new Set();
        // Dry runs: each pass reveals other tables, which bound the previous ones
        for (let k = 0; k < 8; k++) {
          const n0 = this.xrefs.n, q0 = this.#queue.length;
          this.#log = [];
          this.#uncover(this.funcs.get(f.addr)!);
          this.funcs.delete(f.addr);
          this.#bound = end;
          this.#function(f.addr, f.source);
          const g = this.funcs.get(f.addr)!, now = g.jumpTables.map((j) => `${j.at}:${j.targets.length}`).join();
          for (let i = n0; i < this.xrefs.n; i++) if (this.xrefs.kind[i] === XK.ADDR || this.xrefs.kind[i] === XK.READ) this.#extra.add(this.xrefs.to[i]);
          this.xrefs.truncate(n0);
          this.#queue.length = q0;
          for (const x of this.#log) this.#startSet.delete(x);
          this.#log = null;
          if (now === key) break;
          key = now;
        }
        this.#uncover(this.funcs.get(f.addr)!);
        this.funcs.delete(f.addr);
        this.#function(f.addr, f.source);
        this.#bound = 0;
        this.#bounds.set(f.addr, { end, extra: this.#extra });
        const k2 = this.funcs.get(f.addr)!.jumpTables.map((j) => `${j.at}:${j.targets.length}`).join();
        if (k2 && tried.get(f.addr) !== k2) { gain++; tried.set(f.addr, k2); }
      }
      this.#extra = new Set();
      this.#drain(opts);
      if (!gain) break;
    }
  }
  #uncover(f: Func) { for (const b of f.blocks) { const c = this.#cov(b.start); if (c) c[0].fill(0, c[1], Math.min(c[0].length, c[1] + b.end - b.start)); } }
  #cov(a: number): [Uint8Array, number] | null {
    const s = this.prog.seg(a);
    if (!s) return null;
    let c = this.#cover.get(s.start);
    if (!c) { c = new Uint8Array(s.end - s.start); this.#cover.set(s.start, c); }
    return [c, a - s.start];
  }
  #covered(a: number): boolean { const c = this.#cov(a); return !!c && c[0][c[1]] !== 0; }
  #plausible(a: number): boolean {
    this.#resetState();
    let x = a;
    for (let i = 0; i < 6; i++) {
      const s = this.step(x, this.isThumb(a));
      if (!s) return false;
      if (this.#odd(x)) return false;
      if (s.flow === FLOW.JMP || s.flow === FLOW.COND) { if (!Number.isNaN(s.target) && !this.prog.isExec(s.target)) return false; }
      if (s.flow === FLOW.RET || s.flow === FLOW.JMP) return true;
      if (s.flow === FLOW.STOP) return i > 0;
      if (s.flow === FLOW.CALL && !this.prog.isExec(s.target)) return false;
      x += s.len;
    }
    const b = this.prog.read(a, 16);
    if (b && b.every((v) => v === b[0])) return false;
    return true;
  }

  /** x86 opcodes that betray data taken for code. */
  #odd(a: number): boolean {
    const cpu = this.prog.arch.cpu;
    if (cpu !== 'x64' && cpu !== 'x86') return false;
    const b = this.prog.read(a, 4);
    if (!b) return true;
    const o = b[0];
    if (o === 0xd6 || o === 0xea || o === 0x9a || (o >= 0x6c && o <= 0x6f) || (o >= 0xe4 && o <= 0xe7) || (o >= 0xec && o <= 0xef) || o === 0x27 || o === 0x2f || o === 0x37 || o === 0x3f || o === 0xf1 || o === 0xce || (o === 0 && b[1] === 0)) return true;
    if (cpu === 'x86' && (o === 0x62 || o === 0x63 || o === 0x06 || o === 0x07 || o === 0x0e || o === 0x16 || o === 0x17 || o === 0x1e || o === 0x1f || o === 0xd4 || o === 0xd5 || ((o === 0xc4 || o === 0xc5) && b[1] >> 6 !== 3))) return true;
    return o === 0xff && ((b[1] >> 3) & 7) === 7;
  }
  /** Addresses of executable areas read as data. */
  #dataIn = new Set<number>();
  /** Thorough check of an assumed start: linear decoding up to an end, without anomaly. */
  #solid(a: number): boolean {
    for (let i = 0; i < 8; i++) if (this.#dataIn.has(a + i)) return false;
    if (!this.#plausible(a) || this.#looksTable(a)) return false;
    this.#resetState();
    const thumb = this.isThumb(a), starts = new Set<number>(), targets: number[] = [];
    let x = a, far = a, zero = 0;
    for (let i = 0; i < 500; i++) {
      const s = this.step(x, thumb);
      if (!s || this.#odd(x) || this.#dataIn.has(x)) return false;
      starts.add(x);
      const b = this.prog.read(x, s.len);
      if (b && b.every((v) => v === 0)) { if (++zero > 1) return false; } else zero = 0;
      if (s.flow === FLOW.CALL && !this.prog.isExec(s.target) && !this.prog.importAt.has(s.target)) return false;
      if ((s.flow === FLOW.COND || s.flow === FLOW.JMP) && !Number.isNaN(s.target)) { if (!this.prog.isExec(s.target)) return false; if (s.target > x && s.target - a < 8192) far = Math.max(far, s.target); if (s.target >= a && s.target < a + 8192) targets.push(s.target); }
      x += s.len;
      if ((s.flow === FLOW.RET || s.flow === FLOW.JMP || s.flow === FLOW.STOP || s.flow === FLOW.JMPI) && x > far) return i > 0 && targets.every((t) => t >= x || starts.has(t));
    }
    return targets.every((t) => t >= x || starts.has(t));
  }
  /** Sequence of increasing addresses or offsets: a table, not code. */
  #looksTable(a: number): boolean {
    const p = this.prog, size = p.imageEnd - p.imageBase;
    if (!p.read(a, 32)) return false;
    const v = Array.from({ length: 8 }, (_, i) => p.num(a + i * 4, 4)), near = (x: number, y: number) => y >= x && y - x < 0x4000;
    if (p.format === 'PE' && v.every((x) => x > 0x1000 && x < size) && v.slice(1).every((x, i) => near(v[i], x))) return true;
    if (p.psize === 4) return v.every((x) => x > 0xffff && p.mapped(x));
    return Array.from({ length: 4 }, (_, i) => p.ptr(a + i * 8)).every((x) => x > 0xffff && p.mapped(x));
  }
  #function(entry: number, src: string) {
    const p = this.prog, f: Func = { addr: entry, name: '', blocks: [], size: 0, end: entry, insns: 0, calls: [], icalls: [], tail: [], noreturn: false, source: src, jumpTables: [], unresolved: [], itails: [] };
    if (this.#ends.has(entry)) f.range = this.#ends.get(entry);
    this.funcs.set(entry, f);
    this.#startSet.add(entry);
    // External symbol of an object: an imported function, without code
    if (p.seg(entry)?.name === '.extern') { f.isImport = true; f.source = 'extern'; if (this.#noret.has(entry)) f.noreturn = true; return; }
    const thumb = this.isThumb(entry), hard = this.#ends.get(entry) ?? Infinity;
    const starts = new Map<number, Block>(), insnAt = new Set<number>(), work = [entry], leaders = new Set<number>([entry]);
    const instrs = new Map<number, Step>(), stopAt = new Set<number>(), edges = new Map<number, number>(), edge = (t: number) => { edges.set(t, (edges.get(t) ?? 0) + 1); };
    this.#edges = edges;
    const tailOk = (from: number, t: number): boolean => {
      if (t === entry) return false;
      if (this.#startSet.has(t)) return true;
      if (hard !== Infinity) return t < entry || t >= hard;
      return t < entry || t - from > 0x40000;
    };
    let guard = 0;
    for (let round = 0; ; round++) {
    while (work.length) {
      let a = work.pop()!;
      this.#resetState(a === entry ? entry : undefined);
      let called = -1;
      while (!insnAt.has(a)) {
        if (++guard > 300_000) break;
        // Known end of the function, or start of another one: after a call, it means that this call does not return
        if (a !== entry && (a === hard || (this.#startSet.has(a) && this.funcs.has(a)))) { if (called >= 0 && a === hard) stopAt.add(called); else f.tail.push(a); break; }
        const s = this.step(a, thumb);
        if (s && (s.flow === FLOW.CALL || s.flow === FLOW.JMP) && s.target % 4 === 0) { const g = this.globalEntry(s.target); if (g !== s.target && (s.flow === FLOW.CALL || g !== entry)) s.target = g; }
        // Nothing readable right after a call: this call does not return
        if (!s) { if (called >= 0) stopAt.add(called); else f.unresolved.push(a); break; }
        called = (s.flow === FLOW.CALL || s.flow === FLOW.CALLI) && !s.maybe ? a : -1;
        insnAt.add(a);
        instrs.set(a, s);
        const c = this.#cov(a);
        if (c) for (let k = 0; k < s.len && c[1] + k < c[0].length; k++) c[0][c[1] + k] = k ? 2 : 1;
        for (const [t, k] of s.refs) { if (p.mapped(t)) { this.xrefs.add(a, t, k); if ((k === XK.READ || k === XK.WRITE) && p.isExec(t)) this.#dataIn.add(t); } }
        f.insns++;
        const next = a + s.len;
        if (next > f.end) f.end = next;
        if (s.flow !== FLOW.JMP && s.flow !== FLOW.RET && s.flow !== FLOW.STOP && s.flow !== FLOW.JMPI) edge(next);
        if ((s.flow === FLOW.JMP || s.flow === FLOW.COND) && !Number.isNaN(s.target)) edge(s.target);
        if (s.flow === FLOW.SEQ || s.flow === FLOW.INT) { a = next; continue; }
        if (s.flow === FLOW.CALL) {
          if (s.target === next && this.#readsPc(next)) { a = next; continue; }
          if (p.isExec(s.target)) {
            this.xrefs.add(a, s.target, XK.CALL);
            f.calls.push({ site: a, target: s.target, next: s.maybe ? undefined : next, ...(s.ind ? { ind: true } : {}) });
            if (s.target !== next || !thumb) { if (!this.funcs.has(s.target)) { this.#start(s.target); if (thumb && p.arch.cpu === 'arm' && !p.thumb.has(s.target) && this.sleigh) p.thumb.add(s.target); this.#queue.push({ a: s.target, src: 'call' }); } }
            if (!s.maybe && this.#noret.has(s.target) || (s.target === next && (p.arch.cpu === 'arm' || p.arch.cpu === 'arm64' || ((p.arch.cpu === 'x64' || p.arch.cpu === 'x86') && !this.#getPc(next))))) { stopAt.add(a); break; }
          } else if (p.mapped(s.target)) this.xrefs.add(a, s.target, XK.CALL);
          a = next;
          continue;
        }
        if (s.flow === FLOW.CALLI) {
          f.icalls.push(a);
          const im = s.imp !== undefined && p.importAt.has(s.imp) ? [s.imp] as const : s.refs.find(([t, k]) => k === XK.READ && p.importAt.has(t));
          // PLT entry: the call through a register is in fact a jump to the import
          if (im && f.insns <= 4 && /^.(plt|iplt)/.test(p.seg(entry)?.name ?? '')) { this.xrefs.add(a, im[0], XK.JUMP); f.calls.push({ site: a, target: im[0], tail: true }); f.thunk = im[0]; f.tail.push(im[0]); break; }
          if (im) { this.xrefs.add(a, im[0], XK.CALL); f.calls.push({ site: a, target: im[0], next }); if (!s.maybe && this.#noret.has(im[0])) { stopAt.add(a); break; } }
          a = next;
          continue;
        }
        if (s.flow === FLOW.JMP) {
          if (p.isExec(s.target)) {
            this.xrefs.add(a, s.target, XK.JUMP);
            if (tailOk(a, s.target)) { f.tail.push(s.target); f.calls.push({ site: a, target: s.target, tail: this.#cleanTail(a, entry, instrs), ...(s.ind ? { ind: true } : {}) }); if (!this.funcs.has(s.target)) { this.#start(s.target); this.#queue.push({ a: s.target, src: 'tail jump' }); } }
            else { leaders.add(s.target); work.push(s.target); }
          }
          break;
        }
        if (s.flow === FLOW.COND) {
          if (!Number.isNaN(s.target) && p.isExec(s.target)) {
            this.xrefs.add(a, s.target, XK.COND);
            if (this.#startSet.has(s.target) && s.target !== entry && tailOk(a, s.target)) f.tail.push(s.target);
            else { leaders.add(s.target); work.push(s.target); }
          }
          leaders.add(next);
          a = next;
          continue;
        }
        if (s.flow === FLOW.JMPI) {
          const im = s.imp !== undefined && p.importAt.has(s.imp) ? [s.imp] as const : s.refs.find(([t, k]) => k === XK.READ && p.importAt.has(t));
          if (im) { this.xrefs.add(a, im[0], XK.JUMP); f.calls.push({ site: a, target: im[0], tail: this.#cleanTail(a, entry, instrs) }); if (f.insns <= 4) f.thunk = im[0]; }
          else {
            const tg = this.#jumpTable(a, entry, hard, instrs);
            if (tg.length && tg.every((t) => t !== entry && this.#startSet.has(t)) && this.#cleanTail(a, entry, instrs)) f.itails.push(a);
            else if (tg.length) { f.jumpTables.push({ at: a, targets: tg, ...this.#lastTable }); for (const t of new Set(tg)) { this.xrefs.add(a, t, XK.JUMP); leaders.add(t); work.push(t); edge(t); } }
            else if (this.#cleanTail(a, entry, instrs)) f.itails.push(a);
            else f.unresolved.push(a);
          }
        }
        break;
      }
    }
    if (round >= 3 || !this.sleigh && p.arch.cpu !== 'x86') break;
    this.#recheck(f, entry, hard, instrs, (t) => { if (!insnAt.has(t)) { leaders.add(t); work.push(t); } else leaders.add(t); edge(t); });
    if (!work.length) break;
    }
    // Splitting into basic blocks
    const addrs = [...insnAt].sort((x, y) => x - y);
    let cur: Block | null = null;
    for (let i = 0; i < addrs.length; i++) {
      const a = addrs[i], s = instrs.get(a)!;
      if (!cur || leaders.has(a) || addrs[i - 1] + instrs.get(addrs[i - 1])!.len !== a) { if (cur && !cur.succ.length && cur.end === a && cur.kind === FLOW.SEQ) cur.succ.push(a); cur = { start: a, end: a, succ: [], kind: FLOW.SEQ, insns: 0 }; starts.set(a, cur); f.blocks.push(cur); }
      cur.end = a + s.len;
      cur.insns++;
      f.size += s.len;
      if (s.flow === FLOW.SEQ || s.flow === FLOW.INT || s.flow === FLOW.CALL || s.flow === FLOW.CALLI) {
        if (stopAt.has(a) || ((s.flow === FLOW.CALL || s.flow === FLOW.CALLI) && !insnAt.has(a + s.len))) { cur.kind = FLOW.STOP; cur = null; }
        continue;
      }
      cur.kind = s.flow;
      if (s.flow === FLOW.JMP) { if (insnAt.has(s.target)) cur.succ.push(s.target); }
      else if (s.flow === FLOW.COND) { if (insnAt.has(s.target)) cur.succ.push(s.target); if (insnAt.has(a + s.len)) cur.succ.push(a + s.len); }
      else if (s.flow === FLOW.JMPI) { const jt = f.jumpTables.find((j) => j.at === a); if (jt) cur.succ.push(...new Set(jt.targets)); }
      cur = null;
    }
    f.blocks.sort((x, y) => (x.start === entry ? -1 : y.start === entry ? 1 : x.start - y.start));
    if (p.arch.cpu === 'x86') this.#pic(f, instrs);
    if (f.insns === 1 || f.insns === 2) { const t = f.tail[0]; if (t !== undefined && f.blocks.length === 1 && !f.calls.some((c) => c.target !== t)) f.thunk ??= t; }
    f.stops = [...stopAt].filter((x) => { const c = f.calls.find((k) => k.site === x); return !c || !this.#noret.has(c.target); });
    const exits = f.blocks.filter((b) => b.kind === FLOW.RET || (b.kind === FLOW.JMPI && !b.succ.length && !(f.thunk !== undefined && this.#noret.has(f.thunk))));
    if (!exits.length && !f.tail.length && !f.unresolved.length && f.blocks.length && src !== 'entry' && this.#infer) { f.noreturn = true; this.#noret.add(entry); }
    else if (this.#infer && !exits.length && f.tail.length && f.tail.every((t) => this.#noret.has(t)) && !f.unresolved.length) { f.noreturn = true; this.#noret.add(entry); }
  }

  /** All the edges of the function are known: the tables read too early are read again. */
  #recheck(f: Func, entry: number, hard: number, instrs: Map<number, Step>, add: (t: number) => void) {
    for (const j of f.jumpTables) {
      const tg = this.#jumpTable(j.at, entry, hard, instrs);
      if (tg.length <= j.targets.length || !j.targets.every((t) => tg.includes(t))) continue;
      const old = new Set(j.targets);
      j.targets = tg;
      Object.assign(j, this.#lastTable);
      for (const t of new Set(tg)) if (!old.has(t)) { this.xrefs.add(j.at, t, XK.JUMP); add(t); }
    }
    for (const at of f.unresolved.slice()) {
      if (instrs.get(at)?.flow !== FLOW.JMPI) continue;
      const tg = this.#jumpTable(at, entry, hard, instrs);
      if (!tg.length) continue;
      f.unresolved.splice(f.unresolved.indexOf(at), 1);
      f.jumpTables.push({ at, targets: tg, ...this.#lastTable });
      for (const t of new Set(tg)) { this.xrefs.add(at, t, XK.JUMP); add(t); }
    }
  }
  /** 32-bit x86: [reg + displacement] access from a known address (next call, get_pc_thunk, GOT of PLT stubs). */
  #pic(f: Func, instrs: Map<number, Step>) {
    const p = this.prog, plt = this.#pltGot > 0 && /^\.(plt|iplt)/.test(p.seg(f.addr)?.name ?? '');
    let getsPc = false;
    for (const [a, s] of instrs) if (s.flow === FLOW.CALL && (s.target === a + s.len || this.#thunkReg(s.target) >= 0)) { getsPc = true; break; }
    if (!getsPc && !plt) return;
    let init: Float64Array | undefined;
    if (plt) { init = new Float64Array(9).fill(NaN); init[3] = this.#pltGot; }
    const refs = pic32({ seg: (a) => p.seg(a), thunk: (t) => this.#thunkReg(t) }, f.blocks, f.addr, init);
    for (const r of refs) {
      if (!p.mapped(r.to)) continue;
      this.xrefs.add(r.at, r.to, r.kind);
      if ((r.kind === XK.READ || r.kind === XK.WRITE) && p.isExec(r.to)) this.#dataIn.add(r.to);
      if (!r.via || !p.importAt.has(r.to) || f.calls.some((c) => c.site === r.at)) continue;
      if (r.via === 'call') { this.xrefs.add(r.at, r.to, XK.CALL); f.calls.push({ site: r.at, target: r.to, next: r.at + r.len }); continue; }
      // jmp [ebx + slot]: PLT stub (or tail jump) to the import
      this.xrefs.add(r.at, r.to, XK.JUMP);
      const stub = plt && f.insns <= 4;
      f.calls.push({ site: r.at, target: r.to, tail: true });
      if (stub) { f.thunk = r.to; f.tail.push(r.to); }
      for (const l of [f.unresolved, f.itails]) { const k = l.indexOf(r.at); if (k >= 0) l.splice(k, 1); }
    }
  }
  #thunkReg(t: number): number { let r = this.#thunks.get(t); if (r === undefined) { r = pcThunkReg(this.prog.read(t, 4)); this.#thunks.set(t, r); } return r; }
  /** x86: “call next” used to read the instruction pointer (pop reg, add [esp], mov reg,[esp]). */
  #readsPc(a: number): boolean { const p = this.prog, c = p.arch.cpu; return c === 'x86' || c === 'x64' ? this.#getPc(a) : p.arch.lang.startsWith('PowerPC') && (p.num(a, 4) & 0xfc1fffff) >>> 0 === 0x7c0802a6; }
  #getPc(a: number): boolean { const b = this.prog.read(a, 4); if (!b) return true; const o = b[0] >= 0x40 && b[0] <= 0x4f && this.prog.arch.cpu === 'x64' ? b[1] : b[0]; return (o >= 0x58 && o <= 0x5f) || o === 0x81 || o === 0x83 || o === 0x8b || o === 0x8f; }
  /**
   * Work of the path searches, per function: bounded, so that a giant function (damaged binary, lost function
   *  starts) does not cost minutes; beyond it, the local heuristics take over.
   */
  #pathWork = new Map<number, number>();
  /**
   * Total work of the path searches: node.exe (98,000 functions) needs 5.5 million; beyond 60 million
   *  (damaged binary), the local heuristics are enough and the analysis reports it.
   */
  #pathTotal = 0;
  #pathCapped = false;
  /** Shortest known path from the entry to an address (excluded). */
  #pathTo(site: number, entry: number, instrs: Map<number, Step>): number[] | null {
    const spent = this.#pathWork.get(entry) ?? 0;
    if (spent > 5_000_000 || this.#pathTotal > 60_000_000) {
      if (!this.#pathCapped) { this.#pathCapped = true; this.warnings.push('Path search capped (abnormally tangled code, binary possibly damaged): stack offsets and switches estimated locally from here on.'); }
      return null;
    }
    const prev = new Map<number, number>([[entry, -1]]), q = [entry], tables = this.funcs.get(entry)?.jumpTables;
    let h = 0;
    for (; h < q.length && !prev.has(site); h++) { const a = q[h], st = instrs.get(a); if (!st) continue; const nx: number[] = []; if (st.flow === FLOW.JMP) nx.push(st.target); else if (st.flow === FLOW.JMPI) nx.push(...(tables?.find((j) => j.at === a)?.targets ?? [])); else { if (st.flow === FLOW.COND && !Number.isNaN(st.target)) nx.push(st.target); if (st.flow !== FLOW.RET && st.flow !== FLOW.STOP) nx.push(a + st.len); } for (const n of nx) if ((instrs.has(n) || n === site) && !prev.has(n)) { prev.set(n, a); q.push(n); } }
    this.#pathWork.set(entry, spent + h);
    this.#pathTotal += h;
    if (!prev.has(site)) return null;
    const path: number[] = [];
    for (let a = prev.get(site)!; a !== -1 && a !== undefined; a = prev.get(a)!) path.push(a);
    return path.reverse();
  }
  #spReg?: { space: number; off: number } | null;
  /** Stack offset at an address, computed on the p-code along a path (any processor). */
  #spDelta(site: number, entry: number, instrs: Map<number, Step>, thumb: boolean): number | null {
    const sl = this.sleigh, p = this.prog, cpu = p.arch.cpu;
    if (!sl && cpu !== 'x64' && cpu !== 'x86' && cpu !== 'arm64') return null;
    if (sl && this.#spReg === undefined) { const n = stackRegister(p.arch.lang, p.arch.compiler), r = n ? sl.registers.get(n) : undefined; this.#spReg = r ? { space: r.space, off: r.off } : null; }
    const sp = this.#spReg;
    if (sl && !sp) return null;
    const path = this.#pathTo(site, entry, instrs);
    if (!path || path.length > 600) return null;
    if (cpu === 'x64' || cpu === 'x86') return spX86(p, path);
    if (cpu === 'arm64') return spA64(p, path);
    if (!sl || !sp) return null;
    // Abstract values: [1, d] = entry stack + d; [0, c] = constant
    type V = [number, number] | undefined;
    const regs = new Map<number, V>(), mem = new Map<number, V>(), key = (v: any) => v.space * 1e9 + Number(v.off), bits = p.psize * 8;
    regs.set(sp.space * 1e9 + sp.off, [1, 0]);
    const val = (v: any): V => (v.space === 0 ? [0, Number(BigInt.asIntN(bits, v.off))] : regs.get(key(v)));
    for (const a of path) {
      const l = this.#lift(a, thumb);
      if (!l) return null;
      const before = regs.get(sp.space * 1e9 + sp.off);
      let call = false;
      for (const o of l.ops) {
        const x = o.in[0] && val(o.in[0]), y = o.in[1] && val(o.in[1]);
        let r: V;
        switch (o.op) {
          case OP.COPY: case OP.INT_ZEXT: case OP.INT_SEXT: r = x; break;
          case OP.INT_ADD: r = x && y && x[0] + y[0] <= 1 ? [x[0] + y[0], x[1] + y[1]] : undefined; break;
          case OP.INT_SUB: r = x && y && x[0] - y[0] >= 0 ? [x[0] - y[0], x[1] - y[1]] : undefined; break;
          case OP.INT_LEFT: r = x && y && !x[0] && !y[0] && y[1] < 31 ? [0, x[1] * 2 ** y[1]] : undefined; break;
          case OP.INT_MULT: r = x && y && !x[0] && !y[0] ? [0, x[1] * y[1]] : undefined; break;
          case OP.LOAD: r = y && y[0] === 1 ? mem.get(y[1]) : undefined; break;
          case OP.STORE: { const at = val(o.in[1]); if (at && at[0] === 1) mem.set(at[1], val(o.in[2])); continue; }
          case OP.CALL: case OP.CALLIND: call = true; continue;
        }
        if (o.out) { if (r) regs.set(key(o.out), r); else regs.delete(key(o.out)); }
      }
      if (call && before) regs.set(sp.space * 1e9 + sp.off, before);
    }
    const v = regs.get(sp.space * 1e9 + sp.off);
    return v && v[0] === 1 ? v[1] : null;
  }
  /** True if the stack seems restored before a tail jump (otherwise it is a fragment of the same function). */
  #cleanTail(site: number, entry: number, instrs: Map<number, Step>): boolean {
    const p = this.prog, cpu = p.arch.cpu;
    const exact = this.#spDelta(site, entry, instrs, this.isThumb(entry));
    if (exact !== null) return exact === 0;
    const prev: number[] = [];
    for (let a = site - 1; a > site - 40 && a >= entry - 64 && prev.length < 4; a--) if (instrs.has(a)) prev.push(a);
    if (cpu === 'x64' || cpu === 'x86') {
      const op = (a: number) => { const b = p.read(a, 8); if (!b) return { o: 0, m: 0 }; let i = 0; while (i < 3 && ((cpu === 'x64' && b[i] >= 0x40 && b[i] <= 0x4f) || b[i] === 0xf3 || b[i] === 0xf2)) i++; return { o: b[i], m: b[i + 1] }; };
      for (const a of prev) { const { o, m } = op(a); if ((o >= 0x58 && o <= 0x5f) || o === 0xc9 || ((o === 0x83 || o === 0x81) && m === 0xc4) || (o === 0x8d && m === 0x65) || (o === 0x8b && m === 0xe5)) return true; }
      // Frameless function: no reservation at the start
      let a = entry;
      for (let i = 0; i < 6; i++) { const st = instrs.get(a); if (!st) break; const { o, m } = op(a); if ((o >= 0x50 && o <= 0x57) || ((o === 0x83 || o === 0x81) && m === 0xec)) return false; a += st.len; if (a > site) break; }
      return true;
    }
    if (cpu === 'arm64') {
      for (const a of prev) { const w = p.num(a, 4); if ((w & 0xffc003e0) >>> 0 === 0xa8c003e0 || (w & 0xffe00fff) >>> 0 === 0xf84007fe || ((w & 0xff0003ff) >>> 0 === 0x910003ff) || (w & 0x7f8003e0) >>> 0 === 0x28c003e0 || w === 0xd50323bf) return true; }
      for (let a = entry, i = 0; i < 6 && a <= site; i++, a += 4) { const w = p.num(a, 4); if ((w & 0xff8003ff) >>> 0 === 0xd10003ff || (w & 0x7fc003e0) >>> 0 === 0x298003e0 || (w & 0xffc003e0) >>> 0 === 0xa98003e0 || (w & 0xffe00fe0) >>> 0 === 0xf8000fe0) return false; }
      return true;
    }
    return false;
  }

  /** Gets the targets of an indirect jump (switch). */
  #jumpTable(at: number, entry: number, hard: number, instrs: Map<number, Step>): number[] {
    const p = this.prog, cpu = p.arch.cpu;
    this.#lastTable = {};
    const inFn = (t: number) => p.isExec(t) && t >= entry - 0x10000 && (hard === Infinity ? t < entry + 0x100000 : t >= entry && t < hard);
    // Data references of the ~14 previous instructions
    const prev: number[] = [];
    for (let a = at - 1, n = 0; a > at - 160 && n < 18; a--) if (instrs.has(a)) { prev.push(a); n++; }
    const refs: number[] = [];
    for (const a of [at, ...prev]) for (const [t] of instrs.get(a)?.refs ?? []) refs.push(t);
    const limit = this.#switchBound(prev);
    const collect = (get: (i: number) => number, max: number): number[] => {
      const out: number[] = [];
      for (let i = 0; i < max; i++) { const t = get(i); if (!inFn(t)) break; if (!this.#validTarget(t)) break; out.push(t); }
      return out;
    };
    const kept = this.#bound ? undefined : this.#bounds.get(entry), bound = this.#bound || kept?.end || 0, max = limit > 0 ? limit : 512, loose = bound > 0 && !limit;
    if (kept) this.#extra = kept.extra;
    const okT = (t: number) => inFn(t) && this.#validTarget(t) && (!bound || limit > 0 || (t >= entry && t < bound));
    const freeT = bound ? (t: number, esz: number) => Math.min(512, Math.max(0, Math.floor((this.#nextRef(t) - t) / esz))) : undefined;
    const ok = (o: number[]) => o.length >= 2 || (limit > 0 && o.length === limit);
    // No bound: wait until the neighboring functions and data are known
    const more = (): number[] => (bound && this.#maybeTable(this.funcs.get(entry)!, at) ? this.#pcodeSwitch(at, entry, instrs, okT, freeT, 120) : []);
    if (!limit && !bound && (cpu === 'x64' || cpu === 'arm64')) return [];
    const room = (t: number, esz: number) => (loose ? Math.min(512, Math.max(0, Math.floor((this.#nextRef(t) - t) / esz))) : max);
    const inB = (o: number[]) => { if (!loose) return o; const k = o.findIndex((t) => t < entry || t >= bound); return k < 0 ? o : o.slice(0, k); };
    const at_ = (t: number, esz: number) => { this.#lastTable = { table: t, esz }; };
    if (cpu !== 'x64' && cpu !== 'arm64' && cpu !== 'x16') { const o = this.#pcodeSwitch(at, entry, instrs, okT, freeT, 160); if (o.length) return o; }
    if (cpu === 'x86' || cpu === 'x16') { for (const t of refs) if (p.seg(t) && !p.isExec(t) || refs.length) { const o = collect((i) => (p.ptrs.get(t + i * 4) ?? p.num(t + i * 4, 4)), max); if (ok(o)) return o; } return []; }
    if (cpu === 'x64') {
      const sw = this.#x64Switch(at, instrs);
      if (sw) {
        // Intermediate index (MSVC): the bound applies to the byte table
        let lim = limit;
        if (sw.bytes && limit) { let hi = -1; for (let i = 0; i < limit && i < 4096; i++) hi = Math.max(hi, p.num(sw.bytes + i, 1)); lim = hi + 1; }
        const free = !lim && loose, n = lim > 0 ? lim : free ? room(sw.table, 4) : 0;
        if (!n) return more();
        const o = inB(collect((i) => sw.base + p.i32(sw.table + i * 4), n));
        if (o.length >= 2 || (lim > 0 && o.length === lim)) { at_(sw.table, 4); return o; }
        return more();
      }
      for (const t of refs) {
        if (!p.initialized(t)) continue;
        const a = inB(collect((i) => t + p.i32(t + i * 4), room(t, 4))); // GCC/Clang: relative to the table
        if (ok(a)) { at_(t, 4); return a; }
        const b = inB(collect((i) => p.imageBase + p.num(t + i * 4, 4), room(t, 4))); // MSVC: RVA
        if (ok(b)) { at_(t, 4); return b; }
        const c = inB(collect((i) => p.ptr(t + i * 8), room(t, 8)));
        if (ok(c)) { at_(t, 8); return c; }
      }
      return more();
    }
    if (cpu === 'arm64') {
      const sw = this.#a64Switch(at, instrs);
      if (sw) {
        const { table, base, size, shift, signed } = sw;
        const o = inB(collect((i) => { const x = table + i * size; if (size === 8) return p.ptr(x); const v = signed ? (size === 4 ? p.i32(x) : size === 2 ? (p.num(x, 2) << 16) >> 16 : (p.num(x, 1) << 24) >> 24) : p.num(x, size); return base + v * 2 ** shift; }, room(table, size)));
        if (ok(o)) { at_(table, size); return o; }
        return more();
      }
      if (!limit) return more();
      for (const t of refs.filter((x) => p.initialized(x))) { const c = collect((i) => t + p.i32(t + i * 4), max); if (ok(c)) return c; const d = collect((i) => p.ptr(t + i * 8), max); if (ok(d)) return d; }
      return more();
    }
    if (cpu === 'arm' && !this.isThumb(entry) && (p.num(at, 4) & 0x0fe0f010) >>> 0 === 0x0080f000) {
      // add pc, rB, rX: offsets relative to the table, which almost always follows the instruction
      for (const t of [...refs.filter((x) => p.isExec(x)), at + 4]) {
        if (!p.initialized(t) || t % 4) continue;
        const o: number[] = [];
        let lo = Infinity;
        for (let i = 0; i < (limit > 0 ? limit : 512) && t + i * 4 < lo; i++) { const v = p.i32(t + i * 4); if (v % 4 || Math.abs(v) > 0x200000 || !inFn(t + v)) break; o.push(t + v); if (t + v > t) lo = Math.min(lo, t + v); }
        if (o.length >= 2) { at_(t, 4); return o; }
      }
    }
    if (!limit && !bound) return [];
    for (const t of refs) {
      if (!p.initialized(t)) continue;
      const a = inB(collect((i) => { const v = p.ptrs.get(t + i * p.psize) ?? p.num(t + i * p.psize, p.psize); return cpu === 'arm' ? v - (v % 2) : v; }, room(t, p.psize)));
      if (ok(a)) return a;
      const b = inB(collect((i) => t + p.i32(t + i * 4), room(t, 4)));
      if (p.isExec(t) && !limit) { let lo = Infinity, k = 0; for (; k < b.length && t + k * 4 < lo; k++) if (b[k] > t) lo = Math.min(lo, b[k]); b.length = k; }
      if (ok(b)) return b;
    }
    if (cpu === 'arm' && this.sleigh) { // tbb / tbh
      const len = instrs.get(at)?.len ?? 4, pc = at + len;
      for (const sz of [1, 2] as const) { const o = collect((i) => pc + 2 * p.num(pc + i * sz, sz), limit > 0 ? limit : 0); if (ok(o)) return o; }
    }
    return [];
  }
  /** “lea ; movsxd/mov ; add ; jmp reg” sequence of an x86-64 switch, even if the base is set far upstream. */
  #x64Switch(at: number, instrs: Map<number, Step>): { table: number; base: number; bytes?: number } | null {
    const p = this.prog, dec = (a: number) => { const b = p.read(a, 15); if (!b) return null; let i = 0; while (i < 3 && (b[i] === 0x66 || b[i] === 0xf2 || b[i] === 0xf3 || b[i] === 0x3e)) i++; const rex = b[i] >= 0x40 && b[i] <= 0x4f ? b[i++] : 0; const m = b[i + 1], mod = m >> 6, rm = m & 7, reg = ((m >> 3) & 7) | ((rex & 4) << 1), sib = mod !== 3 && rm === 4 ? b[i + 2] : -1; return { b, i, rex, o: b[i], m, mod, rm: rm | ((rex & 1) << 3), reg, sib, base: sib >= 0 ? (sib & 7) | ((rex & 1) << 3) : rm | ((rex & 1) << 3), idx: sib >= 0 ? ((sib >> 3) & 7) | ((rex & 2) << 2) : -1, scale: sib >= 0 ? sib >> 6 : 0, disp: (k: number) => b[k] | (b[k + 1] << 8) | (b[k + 2] << 16) | (b[k + 3] << 24) }; };
    const j = dec(at);
    if (!j || j.o !== 0xff || ((j.m >> 3) & 7) !== 4 || j.mod !== 3) return null;
    const r = j.rm, back: number[] = [];
    for (let a = at - 1, n = 0; a > at - 80 && n < 12; a--) if (instrs.has(a)) { back.push(a); n++; }
    let rb = -1, k = 0;
    for (; k < back.length; k++) { const d = dec(back[k]); if (!d) return null; if (d.o === 0x01 && d.mod === 3 && d.rm === r && d.rex & 8) { rb = d.reg; break; } if (d.o === 0x03 && d.mod === 3 && d.reg === r && d.rex & 8) { rb = d.rm; break; } if (d.o === 0x8d && d.reg === r && d.sib >= 0) return null; if ((d.o === 0x8b || d.o === 0x63) && d.reg === r) return null; }
    if (rb < 0) return null;
    let disp = 0, tr = -1, ix = -1, found = -1;
    for (k++; k < back.length; k++) {
      const d = dec(back[k]);
      if (!d) return null;
      if ((d.o === 0x63 || d.o === 0x8b) && d.mod !== 3 && d.sib >= 0 && d.scale === 2 && (d.reg === r || d.reg === rb)) { tr = d.base; ix = d.idx; disp = d.mod === 2 ? d.disp(d.i + 3) : d.mod === 1 ? (d.b[d.i + 3] << 24) >> 24 : 0; found = k; if (d.reg === rb) { const t = rb; rb = r; void t; } break; }
    }
    if (found < 0 || tr < 0) return null;
    const lea = (reg: number, from: number): number | null => { let n = 0; for (let a = from - 1; a > from - 6000 && n < 1200; a--) { if (!instrs.has(a)) continue; n++; const d = dec(a); if (!d) return null; if (d.o === 0x8d && d.reg === reg && d.mod === 0 && (d.m & 7) === 5) return a + instrs.get(a)!.len + d.disp(d.i + 2); if ((d.o === 0x8b || d.o === 0x8d || d.o === 0x03 || d.o === 0x33 || d.o === 0x63) && d.reg === reg && d.rex & 8 | (d.o === 0x33 ? 1 : 0)) return null; if (d.o >= 0xb8 && d.o <= 0xbf && ((d.o & 7) | ((d.rex & 1) << 3)) === reg) return null; } return null; };
    const bv = lea(tr, back[found]);
    if (bv === null) return null;
    const table = bv + disp;
    if (!p.initialized(table)) return null;
    let bytes: number | undefined;
    for (let q = found + 1; q < back.length; q++) { const d = dec(back[q]); if (!d) break; if (d.o === 0x0f && d.b[d.i + 1] === 0xb6) { const m = d.b[d.i + 2], sib = d.b[d.i + 3], rd = ((m >> 3) & 7) | ((d.rex & 4) << 1); if (rd === ix && (m & 7) === 4 && m >> 6 === 2) { const base = (sib & 7) | ((d.rex & 1) << 3), v = base === tr ? bv : lea(base, back[q]); if (v !== null) bytes = v + d.disp(d.i + 4); } break; } }
    return { table, base: bv, bytes };
  }
  /** “ldr(b|h|sw) ; add ; br” sequence of an AArch64 switch. */
  #a64Switch(at: number, instrs: Map<number, Step>): { table: number; base: number; size: number; shift: number; signed: boolean } | null {
    const p = this.prog, W = (a: number) => p.num(a, 4) >>> 0;
    // Instruction that defines a register, going back through the decoded addresses
    const def = (reg: number, from: number): [number, number] | null => { for (let a = from - 4, n = 0; n < 40 && a >= 0; a -= 4, n++) { if (!instrs.has(a)) { if (n > 24) return null; continue; } const w = W(a); if ((w & 31) === reg && !this.#a64NoDef(w)) return [a, w]; } return null; };
    const addrOf = (reg: number, from: number, depth = 0): number | null => {
      const d = def(reg, from);
      if (!d || depth > 4) return null;
      const [a, w] = d;
      if ((w & 0x9f000000) >>> 0 === 0x10000000) { let im = ((w >>> 29) & 3) | (((w >>> 5) & 0x7ffff) << 2); if (im & 0x100000) im -= 0x200000; return a + im; }
      if ((w & 0x9f000000) >>> 0 === 0x90000000) { let im = ((w >>> 29) & 3) | (((w >>> 5) & 0x7ffff) << 2); if (im & 0x100000) im -= 0x200000; return a - (a % 4096) + im * 4096; }
      if ((w & 0xff800000) >>> 0 === 0x91000000) { const b = addrOf((w >>> 5) & 31, a, depth + 1); return b === null ? null : b + (((w >>> 10) & 0xfff) << ((w >>> 22) & 1 ? 12 : 0)); }
      if ((w & 0xffe0ffe0) >>> 0 === 0xaa0003e0) return addrOf((w >>> 16) & 31, a, depth + 1);
      return null;
    };
    const load = (reg: number, from: number) => { const d = def(reg, from); if (!d) return null; const [a, w] = d; if ((w & 0x3b200c00) >>> 0 !== 0x38200800 || (w >>> 26) & 1) return null; const size = 1 << (w >>> 30), opc = (w >>> 22) & 3; if (!opc) return null; const table = addrOf((w >>> 5) & 31, a); return table === null || !p.initialized(table) ? null : { table, size, signed: opc >= 2 }; };
    const d = def((W(at) >>> 5) & 31, at);
    if (!d) return null;
    const [a, w] = d;
    if ((w & 0x3b200c00) >>> 0 === 0x38200800 && w >>> 30 === 3) { const l = load((W(at) >>> 5) & 31, at); return l ? { ...l, base: 0, shift: 0, signed: false } : null; }
    const sh = (w & 0xff200000) >>> 0 === 0x8b000000 ? (w >>> 10) & 63 : (w & 0xffe00000) >>> 0 === 0x8b200000 ? (w >>> 10) & 7 : -1;
    if (sh < 0 || sh > 3) return null;
    const x = (w >>> 5) & 31, y = (w >>> 16) & 31;
    for (const [bReg, tReg] of [[x, y], [y, x]]) { const l = load(tReg, a); if (!l) continue; const base = addrOf(bReg, a); if (base !== null) return { ...l, base, shift: sh, signed: l.signed || (l.size === 4 && base === l.table) || ((w & 0xffe00000) >>> 0 === 0x8b200000 && ((w >>> 13) & 7) >= 4) }; }
    return null;
  }
  /** Instructions whose bits 0-4 do not designate a written register. */
  #a64NoDef(w: number): boolean {
    const top = w >>> 26;
    if (top === 5 || top === 0x25 || (w & 0xfe000000) >>> 0 === 0x54000000 || (w & 0x7e000000) >>> 0 === 0x34000000 || (w & 0x7e000000) >>> 0 === 0x36000000 || (w & 0xfe000000) >>> 0 === 0xd6000000 || (w & 0xff000000) >>> 0 === 0xd5000000 || (w & 0xff000000) >>> 0 === 0xd4000000) return true;
    if ((w & 0x3a000000) >>> 0 === 0x38000000 && !((w >>> 22) & 3)) return true; // str
    if ((w & 0x3a000000) >>> 0 === 0x28000000 && !((w >>> 22) & 1)) return true; // stp
    return false;
  }
  #validTarget(t: number): boolean { const s = this.step(t, false); return this.prog.arch.cpu === 'arm' ? true : !!s; }
  /** Bound of a switch: last “cmp reg, imm” followed by an “above” jump. */
  #switchBound(prev: number[]): number {
    const p = this.prog, cpu = p.arch.cpu;
    if (cpu === 'x64' || cpu === 'x86') {
      let jcc = false;
      for (const a of prev) {
        const b = p.read(a, 12);
        if (!b) continue;
        let i = 0;
        if (b[0] === 0x77 || b[0] === 0x73 || b[0] === 0x76 || b[0] === 0x72 || (b[0] === 0x0f && (b[1] === 0x87 || b[1] === 0x83 || b[1] === 0x86 || b[1] === 0x82))) { jcc = true; continue; }
        if (!jcc) continue;
        while (i < 4 && (b[i] === 0x66 || (cpu === 'x64' && b[i] >= 0x40 && b[i] <= 0x4f))) i++;
        if (b[i] === 0x83 && ((b[i + 1] >> 3) & 7) === 7) { const m = b[i + 1], disp = m >> 6 === 1 ? 1 : m >> 6 === 2 ? 4 : 0, sib = m >> 6 !== 3 && (m & 7) === 4 ? 1 : 0; return b[i + 2 + disp + sib] + 1; }
        if (b[i] === 0x3c) return b[i + 1] + 1;
        if (b[i] === 0x80 && ((b[i + 1] >> 3) & 7) === 7 && b[i + 1] >> 6 === 3) return b[i + 2] + 1;
        if ((b[i] === 0x3d || (b[i] === 0x81 && ((b[i + 1] >> 3) & 7) === 7 && b[i + 1] >> 6 === 3))) { const o = b[i] === 0x3d ? i + 1 : i + 2; const v = (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; if (v < 4096) return v + 1; }
      }
    } else if (cpu === 'arm64') { let bcc = false; for (const a of prev) { const w = p.num(a, 4); if ((w & 0xff000010) >>> 0 === 0x54000000 && [2, 3, 8, 9].includes(w & 15)) bcc = true; else if (bcc && (w & 0x7f80001f) >>> 0 === 0x7100001f) return ((w >>> 10) & 0xfff) + 1; } }
    return 0;
  }

  /** Looks for code pointers in the data. */
  #scanData() {
    const p = this.prog, n = p.psize;
    for (const s of p.segs) {
      if (s.x || s.data.length < n || s.name === 'HEADER') continue;
      const dv = new DataView(s.data.buffer, s.data.byteOffset, s.data.length);
      for (let o = 0; o + n <= s.data.length; o += n) {
        const v = n === 8 ? dv.getUint32(o + (p.arch.le ? 4 : 0), p.arch.le) * 4294967296 + dv.getUint32(o + (p.arch.le ? 0 : 4), p.arch.le) : n === 4 ? dv.getUint32(o, p.arch.le) : dv.getUint16(o, p.arch.le);
        if (v < 0x1000) continue;
        const a = p.bias ? p.toOff(n === 8 ? dv.getBigUint64(o, p.arch.le) : BigInt(v)) : v;
        const t = p.arch.cpu === 'arm' && a % 2 ? a - 1 : a;
        const tg = p.seg(t);
        if (!tg || tg.name === 'HEADER') continue;
        this.xrefs.add(s.start + o, t, XK.PTR);
        if (tg.x && !this.#covered(t) && !this.#ptrSeen.has(t)) { this.#ptrSeen.add(t); if (p.arch.cpu === 'arm' && a % 2) p.thumb.add(t); if (this.#solid(t)) this.#queue.push({ a: t, src: 'pointer' }); }
      }
    }
  }
  /** Walks the uncovered code looking for prologues. */
  #scanGaps(opts: AnalysisOptions) {
    const p = this.prog, x86 = p.arch.cpu === 'x86' || p.arch.cpu === 'x64';
    for (const s of p.execSegs) {
      if (/^\.plt|stubs/.test(s.name)) continue;
      const c = this.#cov(s.start)![0];
      let afterPad = true;
      for (let o = 0; o < s.data.length;) {
        if (performance.now() > this.#deadline) return;
        if (c[o]) { o++; afterPad = false; continue; }
        const a = s.start + o;
        if (x86) {
          const pad = x86Padding(s.data, o, s.data.length);
          if (pad) { o += pad; afterPad = true; continue; }
          const pro = x86Prologue(s.data, o, p.arch.bits);
          const weak = pro && p.arch.cpu === 'x86' && x86WeakPrologue(s.data, o);
          if ((weak ? (afterPad || a % 16 === 0) && this.#solid(a) : pro ? this.#plausible(a) && !this.#dataIn.has(a) : afterPad && a % 16 === 0 && this.#solid(a))) {
            this.#queue.push({ a, src: pro ? 'prologue' : 'alignment' });
            this.#drain(opts);
            if (c[o]) continue;
          }
          o++;
          afterPad = false;
        } else if (p.arch.cpu === 'arm64') {
          const w = p.num(a, 4);
          const pro = (w & 0xffc07fff) >>> 0 === 0xa9807bfd || w === 0xd503237f || w === 0xd503233f || (w & 0xff8003ff) >>> 0 === 0xd10003ff || w === 0xd503245f;
          if (pro && this.#plausible(a)) { this.#queue.push({ a, src: 'prologue' }); this.#drain(opts); if (c[o]) continue; }
          o += 4;
        } else {
          const al = Math.max(1, this.sleigh?.align ?? 1);
          if (o % al) { o++; continue; }
          const w = p.num(a, 4);
          let pro = false;
          if (p.arch.cpu === 'arm') { const h = p.num(a, 2); if (this.#dataIn.has(a) || this.#dataIn.has(a - (a % 4))) { o += al; continue; } if ((w & 0xffff4000) >>> 0 === 0xe92d4000) pro = true; else if (this.#usesThumb() && ((h & 0xff00) === 0xb500 || (h === 0xe92d && p.num(a + 2, 2) & 0x4000))) { p.thumb.add(a); if (h === 0xe92d ? this.#plausible(a) : this.#solid(a)) pro = true; else p.thumb.delete(a); } }
          else if (/^MIPS/.test(p.arch.lang)) pro = (w & 0xffff8000) >>> 0 === 0x27bd8000 || (w & 0xffff8000) >>> 0 === 0x67bd8000;
          else if (/^PowerPC/.test(p.arch.lang)) pro = (w & 0xffff8000) >>> 0 === 0x94218000 || w >>> 0 === 0x7c0802a6;
          else if (/^RISCV/.test(p.arch.lang)) pro = (w & 0x000fffff) === 0x00010113 && !!(w & 0x80000000) || (w & 0xef83) === 0x7101 && !!(w & 0x1000) || (w & 0xff83) === 0x1101;
          else if (/^sparc/.test(p.arch.lang)) pro = (w & 0xffffe000) >>> 0 === 0x9de3a000;
          else if (/^68000|m68/.test(p.arch.lang)) pro = p.num(a, 2) === 0x4e56;
          else if (/^Xtensa/.test(p.arch.lang)) { const x = p.read(a, 3); pro = !!x && a % 4 === 0 && ((x[0] === 0x36 && (x[1] & 15) === 1 && ((x[1] >> 4) + x[2]) > 0) || (x[0] === 0x12 && x[1] === 0xc1 && x[2] >= 0x80)) && this.#solid(a); }
          else if (/^tricore|V850|SuperH/.test(p.arch.lang)) pro = false;
          if (pro && !c[o] && this.#plausible(a)) { this.#queue.push({ a, src: 'prologue' }); this.#drain(opts); if (c[o]) continue; }
          o += al;
        }
      }
    }
  }
  #thumbUse?: boolean;
  /** Does the program really contain Thumb code? */
  #usesThumb(): boolean { return (this.#thumbUse ??= !!this.prog.context.TMode || (() => { let t = 0, n = 0; for (const f of this.funcs.values()) { if (/prologue|pointer/.test(f.source)) continue; n++; if (this.isThumb(f.addr)) t++; } return n ? t / n > 0.02 : this.prog.thumb.size > 0; })()); }
  #finish() {
    const p = this.prog;
    for (const f of this.funcs.values()) {
      const s = p.symsAt.get(f.addr);
      if (s && (s.kind !== 'label' || s.source !== 'symtab' || true)) f.name = s.name;
      if (!f.name || f.name === 'entry' && f.addr !== p.entry) f.name = '';
    }
    for (const f of this.funcs.values()) {
      if (f.thunk !== undefined && !f.name) { const t = p.symsAt.get(f.thunk); const g = this.funcs.get(f.thunk); const n = t?.name ?? g?.name; if (n) { f.name = n.startsWith('thunk_') ? n : p.importAt.has(f.thunk) ? n : `thunk_${n}`; } }
      f.isImport = f.thunk !== undefined && (p.importAt.has(f.thunk) || this.funcs.get(f.thunk)?.source === 'extern') || s_import(p, f.addr);
    }
    for (const f of this.funcs.values()) f.name ||= `sub_${p.va(f.addr).toString(16)}`;
    this.#sorted = [...this.funcs.keys()].sort((a, b) => a - b);
  }
  #ensureSorted() { return (this.#sorted ??= [...this.funcs.keys()].sort((a, b) => a - b)); }

  /** Targets of a switch, stopping at the next data table. */
  switchTargets(j: Func['jumpTables'][0]): number[] {
    if (j.table === undefined || !j.esz || this.prog.isExec(j.table)) return j.targets;
    let n = j.targets.length;
    for (const x of this.xrefs.toRange(j.table + j.esz, j.table + j.esz * n)) if (x.kind === XK.ADDR || x.kind === XK.READ) { n = Math.max(1, Math.floor((x.to - j.table) / j.esz)); break; }
    return j.targets.slice(0, n);
  }
  /** Defines a function manually. */
  define(a: number): Func { if (!this.funcs.has(a)) { this.#function(a, 'user'); this.#drain({}); this.#finish(); } return this.funcs.get(a)!; }
  noreturn(a: number) { return this.#noret.has(a); }
  /** Function containing the address. */
  containing(a: number): Func | undefined {
    const exact = this.funcs.get(a);
    if (exact) return exact;
    const s = this.#ensureSorted();
    let lo = 0, hi = s.length - 1, k = -1;
    while (lo <= hi) { const m = (lo + hi) >> 1; if (s[m] <= a) { k = m; lo = m + 1; } else hi = m - 1; }
    for (let i = k, n = 0; i >= 0 && n < 24; i--, n++) { const f = this.funcs.get(s[i])!; if (a < f.end && f.blocks.some((b) => a >= b.start && a < b.end)) return f; }
    // Distant fragments
    return undefined;
  }
  get list(): Func[] { return this.#ensureSorted().map((a) => this.funcs.get(a)!); }
  display(f: Func): string { return demangle(f.name) ?? f.name; }
  /** Display name of an address (function, symbol, import). */
  nameOf(a: number): string {
    const f = this.funcs.get(a);
    if (f) return this.display(f);
    const s = this.prog.symsAt.get(a);
    if (s) return demangle(s.name) ?? s.name;
    return `sub_${this.prog.va(a).toString(16)}`;
  }
  callers(a: number) { return this.xrefs.toRange(a).filter((x) => x.kind === XK.CALL || (x.kind === XK.JUMP && this.containing(x.from)?.addr !== a)); }
  cyclomatic(f: Func): number { const e = f.blocks.reduce((n, b) => n + b.succ.length, 0); return Math.max(1, e - f.blocks.length + 2); }
  coverage() { let code = 0, total = 0; for (const s of this.prog.execSegs) { const c = this.#cover.get(s.start); total += s.data.length; if (c) for (let i = 0; i < s.data.length; i++) if (c[i]) code++; } return { code, total, percent: total ? (code * 100) / total : 0 }; }
}
/** x86 stack offset along a path; null if an operation is not tracked. */
function spX86(p: Program, path: number[]): number | null {
  const w = p.psize, b64 = w === 8, st = new Map<number, number>();
  let sp: number | null = 0, fp: number | null = null;
  const s32 = (b: Uint8Array, o: number) => b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24), s8 = (v: number) => (v << 24) >> 24;
  for (const a of path) {
    const b = p.read(a, 15);
    if (!b) return null;
    let i = 0;
    while (i < 4 && (b[i] === 0xf2 || b[i] === 0xf3 || b[i] === 0x2e || b[i] === 0x3e)) i++;
    if (b[i] === 0x66) { i++; }
    const rex = b64 && b[i] >= 0x40 && b[i] <= 0x4f ? b[i++] : 0, o = b[i], m = b[i + 1], B = rex & 1, Rx = (rex >> 2) & 1;
    if (o >= 0x50 && o <= 0x57) { if (sp !== null) { sp -= w; if (o === 0x55 && !B && fp !== null) st.set(sp, fp); else st.delete(sp); } }
    else if (o >= 0x58 && o <= 0x5f) { if (o === 0x5c && !B) return null; if (o === 0x5d && !B) fp = sp !== null ? st.get(sp) ?? null : null; if (sp !== null) sp += w; }
    else if (o === 0x68 || o === 0x6a || o === 0x9c) { if (sp !== null) sp -= w; }
    else if (o === 0x9d) { if (sp !== null) sp += w; }
    else if (o === 0xff && ((m >> 3) & 7) === 6) { if (sp !== null) sp -= w; }
    else if (o === 0x8f && ((m >> 3) & 7) === 0) { if (sp !== null) sp += w; }
    else if (o === 0xc9) { sp = fp !== null ? fp + w : null; fp = fp !== null ? st.get(fp) ?? null : null; }
    else if ((o === 0x83 || o === 0x81) && m >> 6 === 3 && (m & 7) === 4 && !B) { const v = o === 0x83 ? s8(b[i + 2]) : s32(b, i + 2), k = (m >> 3) & 7; if (k === 0) { if (sp !== null) sp += v; } else if (k === 5) { if (sp !== null) sp -= v; } else if (k === 4) sp = null; else if (k !== 7) return null; }
    else if (o === 0x8d && (m >> 6 === 1 || m >> 6 === 2)) {
      const sib = (m & 7) === 4, base = sib ? b[i + 2] & 7 : m & 7, idx = sib ? (b[i + 2] >> 3) & 7 : 4, dv = m >> 6 === 1 ? s8(b[i + 2 + (sib ? 1 : 0)]) : s32(b, i + 2 + (sib ? 1 : 0)), rd = (m >> 3) & 7;
      if (rd === 4 && !Rx) { if (idx !== 4 || B) sp = null; else if (base === 4) { if (sp !== null) sp += dv; } else if (base === 5) sp = fp !== null ? fp + dv : null; else sp = null; }
      else if (rd === 5 && !Rx) fp = idx === 4 && base === 4 && !B && sp !== null ? sp + dv : null;
    }
    else if (o === 0x8b && m >> 6 === 3) { const rd = (m >> 3) & 7, rs = m & 7; if (rd === 5 && !Rx) fp = rs === 4 && !B ? sp : null; else if (rd === 4 && !Rx) sp = rs === 5 && !B ? fp : null; }
    else if (o === 0x89 && m >> 6 === 3) { const rs = (m >> 3) & 7, rd = m & 7; if (rd === 5 && !B) fp = rs === 4 && !Rx ? sp : null; else if (rd === 4 && !B) sp = rs === 5 && !Rx ? fp : null; }
    else if (o === 0x29 && m >> 6 === 3 && (m & 7) === 4 && !B) sp = null;
    else if (o === 0x2b && m >> 6 === 3 && ((m >> 3) & 7) === 4 && !Rx) sp = null;
    else if (o === 0x8b && m >> 6 !== 3 && ((m >> 3) & 7) === 5 && !Rx) { const sib = (m & 7) === 4 && m >> 6 < 2; fp = sib && b[i + 2] === 0x24 && sp !== null ? st.get(sp + (m >> 6 === 1 ? s8(b[i + 3]) : 0)) ?? null : null; }
    else if (o === 0x89 && m >> 6 !== 3 && ((m >> 3) & 7) === 5 && !Rx && (m & 7) === 4 && m >> 6 < 2 && b[i + 2] === 0x24 && sp !== null && fp !== null) st.set(sp + (m >> 6 === 1 ? s8(b[i + 3]) : 0), fp);
    else if (o >= 0xb8 && o <= 0xbf && (o === 0xbd && !B)) fp = null;
  }
  return sp;
}
/** AArch64 stack offset along a path. */
function spA64(p: Program, path: number[]): number | null {
  let sp: number | null = 0, fp: number | null = null;
  const st = new Map<number, number | null>();
  for (const a of path) {
    const w = p.num(a, 4) >>> 0, rd = w & 31, rn = (w >>> 5) & 31;
    const imm12 = ((w >>> 10) & 0xfff) << ((w >>> 22) & 1 ? 12 : 0);
    if ((w & 0xff800000) >>> 0 === 0x91000000 || (w & 0xff800000) >>> 0 === 0xd1000000) { // 64-bit add / sub immediate
      const v: number | null = rn === 31 ? sp : rn === 29 ? fp : null, r: number | null = v === null ? null : (w >>> 30) & 1 ? v - imm12 : v + imm12;
      if (rd === 31) sp = r; else if (rd === 29) fp = r;
    } else if ((w & 0xff8003ff) >>> 0 === 0x910003ff) sp = null;
    else if ((w & 0x3a000000) >>> 0 === 0x28000000) { // stp / ldp
      const load = (w >>> 22) & 1, mode = (w >>> 23) & 3, simd = (w >>> 26) & 1, sz = simd ? 4 << (w >>> 30) : (w >>> 31) & 1 ? 8 : 4, im = (((w >>> 15) & 0x7f) << 25 >> 25) * sz, r1 = rd, r2 = (w >>> 10) & 31;
      if (rn === 31 && sp !== null) {
        const ad: number = mode === 1 ? sp : sp + im;
        if (mode === 3) sp = ad;
        if (!simd) { if (load) { if (r1 === 29) fp = st.get(ad) ?? null; if (r2 === 29) fp = st.get(ad + sz) ?? null; } else { if (r1 === 29) st.set(ad, fp); if (r2 === 29) st.set(ad + sz, fp); } }
        if (mode === 1) sp += im;
      } else if (load && !simd && (r1 === 29 || r2 === 29)) fp = null;
      else if (rn === 31 && mode !== 2) sp = null;
    } else if ((w & 0x3b200000) >>> 0 === 0x38000000 && (w & 0x400) && rn === 31) { // pre- or post-indexed ldr / str
      const im = ((w >>> 12) & 0x1ff) << 23 >> 23;
      if (sp !== null) sp += im;
    } else if ((w & 0xffe0ffe0) >>> 0 === 0xaa0003e0 && rd === 29) fp = null;
    else if ((w & 0x1f000000) === 0x0b000000 && rd === 31 && (w & 0x00200000)) sp = null; // extended add/sub on sp
    else if ((w & 0x7f800000) >>> 0 === 0x12000000 + 0 && rd === 31) sp = null;
  }
  return sp;
}
function s_import(p: Program, a: number) { const s = p.symsAt.get(a); return s?.kind === 'import'; }
