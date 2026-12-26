// Code analysis: function discovery, control flow graph, cross-references, call graph.
import { roundNumber } from './objects.ts';
import { Program } from './program.ts';
import { decodeX86, newInsn, FLOW, x86Padding, x86Prologue, x86WeakPrologue, type X86Insn } from './x86.ts';
import { Sleigh, type Lifted } from '../engines/sleigh/sleigh.ts';
import { OP } from '../engines/sleigh/sla.ts';
import { Contexts } from '../engines/sleigh/context.ts';
import { demangle } from './demangle.ts';
import { arithmetic, changes, precision } from './shmode.ts';
import { stackRegister, keptRegisters } from '../engines/sleigh/languages.ts';
import { recoverSwitch, type SwitchResult } from './switch.ts';
import { pic32, pcThunkReg } from './pic32.ts';
import { Page } from './pic16.ts';
import { searchGaps, stackDelta } from './gaps.ts';
import { caseHelper, linkerStub, type CaseHelper } from './stubs.ts';
import { COPROCESSORS, declared } from './declared.ts';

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
export interface Step { /** Holds a return, on a condition or not. */ ret?: boolean; /** A call from Thumb code to ARM code (blx). */ arm?: boolean; len: number; flow: number; target: number; /** Address, kind, and size of the access when known. */ refs: [number, number, number?][]; condTaken?: boolean; /** Import slot whose value is called. */ imp?: number; /** Conditional call (ARM). */ maybe?: boolean; /** Target computed through a register (auipc + jalr, GOT…). */ ind?: boolean }

/** Instructions that fill space, by processor (Thumb, ARM, RISC-V, PowerPC, SPARC, 68000, ARM64, MIPS): repeated, they are no sign of data. */
const NOPS = new Set([0xbf00, 0x46c0, 0xe320f000, 0xe1a00000, 0x13, 1, 0x60000000, 0x01000000, 0x4e71, 0xd503201f, 0]);
/** Sources of function starts that the program itself gives. */
/** Starts that are deduced, not given. */
const GUESS = /^(tail jump|pointer|prologue|alignment|behind|gap|flow)/;
const STRONG = /^(entry|symbol|symtab|export|eh_frame|exidx|function_starts|user|plt|init|fini|objc|stub|coff|import|ifunc|extern|pdata)/;
const NORETURN = new Set([
  /* C and POSIX */ 'exit', '_exit', '_Exit', 'abort', 'quick_exit', 'pthread_exit', 'thrd_exit', 'longjmp', '_longjmp', 'siglongjmp', '__longjmp', '__longjmp_chk', '___longjmp_chk', '__libc_longjmp', '__libc_siglongjmp', 'err', 'errx', 'verr', 'verrx', '__assert', '__assert2', '__assert13', '__assert_fail', '__assert_fail_base', '__assert_perror_fail', '__assert_rtn', '__assert_func', '__eassert', '__libc_fatal', '__libc_start_main', '__libc_start_call_main', '__libc_init', '__uClibc_main', '__stack_chk_fail', '__stack_chk_fail_local', '__stack_smash_handler', '__stack_smash_handler2', '__fortify_fail', '__fortify_fail_abort', '__fortify_fatal', '__chk_fail', '__pthread_unwind', '__pthread_unwind_next', '__exit_thread', '__malloc_assert', '_dl_fatal_printf', '__android_log_assert', 'os_unfair_lock_assert_fail', 'abort_with_payload', 'abort_with_reason', 'exit_with_payload',
  /* C++ and exceptions */ 'terminate', '_ZSt9terminatev', '_ZSt10unexpectedv', '__terminate', '__cxa_throw', '__cxa_rethrow', '__cxa_bad_cast', '__cxa_bad_typeid', '__cxa_throw_bad_array_new_length', '__cxa_throw_bad_array_length', '__cxa_call_unexpected', '__cxa_call_terminate', '__clang_call_terminate', '__cxa_end_cleanup', '__cxa_pure_virtual', '__cxa_deleted_virtual', '_Unwind_Resume', '_Unwind_SjLj_Resume', '_purecall', '__ubsan_handle_builtin_unreachable', '__ubsan_handle_missing_return',
  /* Windows */ 'ExitProcess', 'FatalExit', 'FatalAppExitA', 'FatalAppExitW', 'ExitThread', 'FreeLibraryAndExitThread', 'RtlExitUserThread', 'RtlExitUserProcess', 'RtlFailFast', 'RtlFailFast2', 'RtlRaiseStatus', 'RaiseFailFastException', 'RoFailFastWithErrorContext', 'KeBugCheckEx', 'KeBugCheck', 'KeBugCheck2', 'ExRaiseStatus', 'ExRaiseAccessViolation', 'ExRaiseDatatypeMisalignment', '__report_gsfailure', '__report_rangecheckfailure', '__report_securityfailure', '__report_securityfailureEx', '__fastfail', '__scrt_fastfail', '__std_terminate', '_CxxThrowException', '_assert', '_wassert', '_amsg_exit', '_invoke_watson', '_invalid_parameter_noinfo_noreturn',
  /* Objective-C and Swift */ 'objc_exception_throw', 'objc_exception_rethrow', 'objc_terminate', '_objc_fatal', 'swift_unexpectedError', 'swift_errorInMain', 'swift_fatalError', 'swift_deletedMethodError', 'swift_abortRetainUnowned', 'swift_abortRetainOverflow', 'swift_abortUnownedRetainOverflow', 'swift_abortWeakRetainOverflow', 'swift_dynamicCastFailure',
  /* Rust */ '__rust_start_panic', 'rust_panic', 'rust_begin_unwind', 'rust_oom', '__rust_alloc_error_handler', '__rg_oom', 'rust_eh_unwind_resume',
  /* Go */ 'runtime.throw', 'runtime.fatal', 'runtime.fatalthrow', 'runtime.fatalpanic', 'runtime.gopanic', 'runtime.goexit0', 'runtime.panicmem', 'runtime.panicmemAddr', 'runtime.panicdivide', 'runtime.panicshift', 'runtime.panicoverflow', 'runtime.panicfloat', 'runtime.panicnil', 'runtime.panicdottypeE', 'runtime.panicdottypeI', 'runtime.panicnildottype', 'runtime.panicmakeslicelen', 'runtime.panicmakeslicecap', 'runtime.panicwrap', 'runtime.abort', 'runtime.unreachableMethod', 'runtime.sigpanic0',
  /* Linux kernel, for the modules */ 'panic', 'do_exit', 'do_group_exit', 'make_task_dead', 'do_task_dead', 'kthread_exit', 'kthread_complete_and_exit', '__module_put_and_kthread_exit', 'complete_and_exit', 'fortify_panic', '__fortify_panic', 'usercopy_abort', 'stop_this_cpu', 'machine_real_restart', 'rewind_stack_and_make_dead', 'nmi_panic_self_stop', 'panic_smp_self_stop', 'btrfs_assertfail', '__reiserfs_panic', 'mpt_halt_firmware', 'lbug_with_loc', '__kunit_abort', 'kunit_try_catch_throw', 'cpu_startup_entry', 'rest_init', 'start_kernel', 'hv_ghcb_terminate', 'sev_es_terminate', 'snp_abort', 'rust_helper_BUG',
]);
/** Plain words that a program may also give to functions of its own: when their code is there, the code tells. */
const PLAIN = /^_*(err|errx|verr|verrx|panic|terminate|do_exit)$/;
const NORETURN_RE = /^(?:[\w ]*\b__(?:cdecl|stdcall|fastcall|vectorcall) )?(core::panicking::|core::option::(unwrap|expect)_failed|core::result::unwrap_failed|core::cell::panic_already|core::str::slice_error_fail|core::slice::(index::)?slice_\w*_fail|core::slice::<impl \[T\]>::copy_from_slice::len_mismatch_fail|alloc::alloc::handle_alloc_error|alloc::raw_vec::(capacity_overflow|handle_error)|std::process::(exit|abort)|std::sys::abort_internal|std::panicking::(begin_panic|rust_panic)|std::panic::resume_unwind|std::alloc::rust_oom|std::(?:__\w+::)?__throw_|(?:std::(?:__\w+::)?)?terminate(?:\(|$)|std::unexpected\(|std::_X(length_error|out_of_range|bad_alloc|invalid_argument|bad_function_call|runtime_error|overflow_error|regex_error)|std::_Throw_|std::_Rethrow|__throw_|runtime\.(goPanic|panic(Slice|Index|IndexU)))|::assert_failed$|^_?\$s.*s5NeverO/;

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
  /** Removes the references made from the addresses given (code found to be data). */
  drop(gone: (from: number) => boolean) { let j = 0; for (let i = 0; i < this.n; i++) { if (gone(this.from[i])) continue; if (i !== j) { this.from[j] = this.from[i]; this.to[j] = this.to[i]; this.kind[j] = this.kind[i]; } j++; } if (j !== this.n) { this.n = j; this.#byTo = this.#byFrom = null; } }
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
    if (/^PIC-16:.*PIC-16F?$/.test(prog.arch.lang)) this.#page = new Page();
    const pr = this.sleigh?.ctxVars.get('FP_PR'), sz = this.sleigh?.ctxVars.get('FP_SZ'), key = (n: string) => { const r = this.sleigh!.registers.get(n)!; return r.space * 1e12 + r.off; };
    if (pr && sz) this.#fp = { pr: key('FPSCR_PR'), sz: key('FPSCR_SZ'), prs: pr.shift, szs: sz.shift, r0: key('r0'), rest: ['FPSCR_RM', 'FPSCR_FLAG', 'FPSCR_ENABLE', 'FPSCR_CAUSE', 'FPSCR_DN', 'FPSCR_FR'].map(key) };
  }
  /** SH-4: the modes of the floating-point unit, followed from instruction to instruction (see shmode.ts): places of the registers, of the bits in the context. */
  #fp: { pr: number; sz: number; prs: number; szs: number; r0: number; rest: number[] } | null = null;
  /** SH-4: modes an instruction is read with, null for the other processors. */
  fpModes(a: number): { FP_PR: number; FP_SZ: number } | null { const fp = this.#fp; if (!fp) return null; const w = this.contexts!.get(a, this.#ctxBase)[0]; return { FP_PR: (w >>> fp.prs) & 1, FP_SZ: (w >>> fp.szs) & 1 }; }
  /** SH-4: modes left by an instruction that changes them, for the ones that run after it. */
  #fpNext(a: number, l: Lifted, now: number, target: number, table: number) {
    const fp = this.#fp!, p = this.prog, R = this.#regs, cx = this.contexts!; let pr = R.get(fp.pr), sz = R.get(fp.sz);
    if (table) { pr = table === 1 ? 0 : 1; sz = 0; }
    if (pr === undefined || sz === undefined || Number.isNaN(pr + sz)) {
      // The value is not known: what the code that follows needs; the modes of a function are put back before it ends
      const cur = (now >>> fp.prs) & 1; pr = (this.#ctxBase[0] >>> fp.prs) & 1; sz = 0;
      for (let x = a + l.len, n = 0, sums = false; n < 60; n++, x += 2) {
        const w = p.num(x, 2), k = precision(w); if (k !== null) { pr = k; break; }
        sums ||= arithmetic(w); if (changes(w) || w === 0x000b || w >>> 12 === 10 || w >>> 12 === 11 || (w & 0xf0df) === 0x400b) { if (sums) pr = 1 - cur; break; }
      }
    }
    for (const t of Number.isNaN(target) ? [a + l.len] : [a + l.len, target]) {
      if (this.#covered(t)) continue; const w = this.#ctxBase.slice(); w[0] = ((w[0] & ~(1 << fp.prs) & ~(1 << fp.szs)) | (pr << fp.prs) | (sz << fp.szs)) >>> 0;
      if (cx.set(t, w, this.#ctxBase)) this.#lifts.delete(t);
    }
  }
  /** PIC16: page of the jumps and calls. */
  #page: Page | null = null;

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
      // “hlt” stops an application; a kernel, a driver or a firmware goes on at the next interrupt
      return { len: i.len, flow: i.flow === FLOW.STOP && i.op === 0xf4 && i.map === 0 && p.system ? FLOW.SEQ : i.flow, target: Number.isNaN(i.target) ? NaN : cpu === 'x64' ? a + i.target : cpu === 'x16' ? (a + i.target) & 0xfffff : (a + i.target) >>> 0, refs };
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

  /** P-code translation of an instruction, kept for a while: a function is often read several times. */
  #lift(a: number, thumb: boolean): Lifted | null {
    const k = thumb ? -a - 1 : a;
    let l = this.#lifts.get(k);
    if (l !== undefined) return l;
    const base = thumb && this.#ctxThumb ? this.#ctxThumb : this.#ctxBase, cx = this.contexts!;
    try { l = this.sleigh!.lift(this.prog.va(a), this.prog.fetch, cx.get(a, base), false); } catch { l = null; }
    if (l && (l.commits.length || cx.has(a))) {
      const to = cx.has(a) && !thumb ? l.ops.filter((o) => (o.op === OP.BRANCH || o.op === OP.CBRANCH) && o.in[0].space !== 0).map((o) => this.prog.toOff(o.in[0].off)) : [];
      for (const t of cx.note(a, l.len, l.commits, base, (x) => this.prog.toOff(x), to, this.#fp ? (x) => this.#covered(x) : undefined)) { this.#lifts.delete(t); this.#lifts.delete(-t - 1); }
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
    // cond, skip: the operation depends on a condition of the instruction itself; till: where that part ends (hold: with the instruction)
    let cond = false, skip = 0, till = -1, hold = false, maybe = false, once = false;
    const R = this.#regs, wide = this.#wide, loose = this.#loose, U = new Map<number, number>();
    const code = sl.codeSpace.index, uq = sl.uniqueSpace;
    const fixed = this.#fixed;
    const bits = (x: number, y: number, n: number, g: (a: bigint, b: bigint) => bigint): number => { if (!Number.isSafeInteger(x) || !Number.isSafeInteger(y)) return NaN; const r = BigInt.asUintN(n * 8, g(BigInt(x), BigInt(y))), q = n >= 8 ? BigInt.asIntN(64, r) : r; const w = Number(q); return Number.isSafeInteger(w) ? w : NaN; };
    // A word of memory named by the instruction itself (a literal pool of ARM, an absolute address): its value when nothing writes there
    const word = (v: any): number => { if (v.size > 4 || v.off > 9007199254740991n) return NaN; const t = p.toOff(v.off), sg = t >= 0 ? p.seg(t) : undefined; return sg && !sg.w && p.initialized(t + v.size - 1) ? p.ptrs.get(t) ?? p.num(t, v.size) : NaN; };
    const val = (v: any): number => v.space === 0 ? (v.off > 9007199254740991n ? Number(BigInt.asIntN(v.size * 8, v.off)) : Number(v.off)) : v.space === uq ? U.get(Number(v.off)) ?? NaN : v.space === code ? word(v) : R.get(v.space * 1e12 + Number(v.off)) ?? NaN;
    const set = (v: any, x: number) => { if (v.space === uq) { const o = Number(v.off); U.set(o, skip && U.has(o) && U.get(o) !== x ? NaN : x); } else if (v.space !== code) { const o = Number(v.off), k = v.space * 1e12 + o; if (skip && R.get(k) !== x) x = NaN; if (Number.isNaN(x) && fixed.size && fixed.has(k) && !(k === loose && p.num(a, 4) !== 0x4bd33fc1)) x = fixed.get(k)!; if (Number.isNaN(x)) R.delete(k); else R.set(k, x); if (v.space === 0) return; if (v.size >= 8) { wide.add(k); R.delete(k + 4); } else { const q = o % 8; if (q && wide.has(k - q)) R.delete(k - q); if (v.size < 4 && o % 4) R.delete(k - o % 4); } } };
    const wrap = (x: number, n: number) => (n >= 8 ? x : ((x % 2 ** (n * 8)) + 2 ** (n * 8)) % 2 ** (n * 8));
    const zero = this.#lowEnd, good = (x: number) => Number.isFinite(x) && x > 0xff && x >= zero && p.mapped(x);
    const traps = new Set<string>(), fp = this.#fp; let modes = 0, table = 0;
    if (fp) {
      modes = this.contexts!.get(a, this.#ctxBase)[0]; R.set(fp.pr, (modes >>> fp.prs) & 1); R.set(fp.sz, (modes >>> fp.szs) & 1); for (const k of fp.rest) if (!R.has(k)) R.set(k, 0);
      // The table of the compiler: the value for single precision, then the one for double precision
      const w = p.num(a, 2); if ((w & 0xf0ff) === 0x4066) { const t = R.get(fp.r0 + 4 * ((w >>> 8) & 15)) ?? NaN, at = t <= IMP ? IMP - t : t; for (const k of [0, 4]) if (/fpscr_values$/.test(p.symsAt.get(at - k)?.name ?? '')) table = 1 + k / 4; }
    }
    for (let i = 0; i < l.ops.length; i++) {
      const op = l.ops[i];
      if (till >= 0 && i >= till) { till = -1; if (!hold) { cond = false; skip = 0; } }
      if (op.op === OP.CALLOTHER && op.out) traps.add(`${op.out.space}:${op.out.off}`);
      if (op.op !== OP.BRANCH && op.op !== OP.CALL && op.op !== OP.CBRANCH) for (const v of op.in) if (v.space === code && v.off < 9007199254740991n) { const t = p.toOff(v.off); if (good(t)) st.refs.push([t, XK.READ, v.size]); }
      if (op.out && op.out.space === code) { const t = p.toOff(op.out.off); if (good(t)) st.refs.push([t, XK.WRITE, op.out.size]); }
      switch (op.op) {
        case OP.BRANCH: if (op.in[0].space !== 0) { const t = p.toOff(op.in[0].off); if (cond || skip) { st.flow = FLOW.COND; } else st.flow = FLOW.JMP; st.target = t; } else { const d = Number(BigInt.asIntN(op.in[0].size * 8, op.in[0].off)); if (d > 0) till = Math.max(till, i + d); else hold = true; skip++; cond = once = true; } break;
        case OP.CBRANCH: { const self = op.in[0].space !== 0 && p.toOff(op.in[0].off) === a + l.len; if (op.in[0].space !== 0 && !self) { st.flow = FLOW.COND; st.target = p.toOff(op.in[0].off); } else { skip++; const d = self ? 0 : Number(BigInt.asIntN(op.in[0].size * 8, op.in[0].off)); if (d > 0) till = Math.max(till, i + d); else hold = true; } cond = op.in[0].space === 0 || self || cond; once ||= cond; break; }
        case OP.CALL: st.flow = FLOW.CALL; st.target = p.toOff(op.in[0].off); maybe = cond || skip > 0; break;
        case OP.CALLIND: { maybe = cond || skip > 0; const t = val(op.in[0]); if (t <= IMP) { st.flow = FLOW.CALLI; st.imp = IMP - t; } else if (good(t) && p.isExec(t - (t % 2 && p.arch.cpu === 'arm' ? 1 : 0))) { st.flow = FLOW.CALL; st.ind = true; st.target = p.arch.cpu === 'arm' ? t - (t % 2) : t; if (p.arch.cpu === 'arm' && t % 2) p.thumb.add(t - 1); } else st.flow = FLOW.CALLI; break; }
        case OP.BRANCHIND: { if (traps.has(`${op.in[0].space}:${op.in[0].off}`)) { st.flow = cond ? FLOW.COND : FLOW.STOP; break; } const t = val(op.in[0]); if (t <= IMP) { st.flow = FLOW.JMPI; st.imp = IMP - t; } else if (good(t) && p.isExec(t - (t % 2))) { st.flow = FLOW.JMP; st.ind = true; st.target = p.arch.cpu === 'arm' ? t - (t % 2) : t; } else st.flow = cond ? FLOW.COND : FLOW.JMPI; break; }
        case OP.RETURN: {
          // SPARC: “call; restore” gives the window back before the call, which then returns to the caller of this function (a tail call); any other call goes on
          if (st.flow === FLOW.CALL || st.flow === FLOW.CALLI) { if (this.#leaves(l.ops, i)) st.flow = st.flow === FLOW.CALL ? FLOW.JMP : FLOW.JMPI; break; }
          st.flow = cond && st.flow !== FLOW.COND ? FLOW.COND : FLOW.RET; st.ret = true; break;
        }
        case OP.STORE: { const t = val(op.in[1]); if (good(t)) st.refs.push([t, XK.WRITE, op.in[2].size]); break; }
        case OP.LOAD: { const t = val(op.in[1]); let v = NaN; if (good(t)) { st.refs.push([t, XK.READ, op.out!.size]); if (p.importAt.has(t) && op.out!.size === p.psize) { set(op.out!, IMP - t); break; } const sg = p.seg(t); if (sg && !sg.w && op.out!.size <= 4) { v = p.ptrs.get(t) ?? p.num(t, op.out!.size); if (good(v)) st.refs.push([v, XK.ADDR]); } else if (sg && p.ptrs.has(t)) v = p.ptrs.get(t)!; } set(op.out!, v); break; }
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
    if (once && st.flow === FLOW.SEQ && l.ops.some((o) => o.op === OP.RETURN)) st.flow = FLOW.COND;
    if (this.#page) { const t = this.#page.step(a, p.num(a, 2)); if (t >= 0 && p.mapped(t) && (st.flow === FLOW.CALLI || st.flow === FLOW.JMPI)) { st.flow = st.flow === FLOW.CALLI ? FLOW.CALL : FLOW.JMP; st.target = t; } }
    if ((st.flow === FLOW.CALL || st.flow === FLOW.CALLI) && maybe) st.maybe = true;
    if (fp && l.ops.some((o) => o.out && o.out.space * 1e12 + Number(o.out.off) === fp.pr || o.out && o.out.space * 1e12 + Number(o.out.off) === fp.sz)) this.#fpNext(a, l, modes, st.target, table);
    if (st.flow === FLOW.CALL || st.flow === FLOW.CALLI) { R.clear(); for (const [k, v] of fixed) R.set(k, v); }
    // 32-bit SPARC: after the call of a function that returns a structure, “unimp size” tells how big it is; the function returns behind it
    if ((st.flow === FLOW.CALL || st.flow === FLOW.CALLI) && p.arch.bits === 32 && p.arch.lang.startsWith('sparc') && p.num(a + l.len, 4) < 0x1000 && p.mapped(a + l.len)) st.len += 4;
    if (this.#ctxThumb) for (const c of l.commits) { const m = this.contexts!.mode(c), t = p.toOff(c.addr); if (m === 1 && t > 0) p.thumb.add(t); else if (m === 0 && t === st.target) st.arm = true; }
    return st;
  }
  /** A return behind a call in one instruction: is it reached? Its condition tests a mark that the instruction itself has set. */
  #leaves(ops: Lifted['ops'], at: number): boolean {
    let j = at - 1; while (j >= 0 && ops[j].op !== OP.CBRANCH) j--;
    if (j < 0) return true;
    const same = (a: { space: number; off: bigint }, b: { space: number; off: bigint } | null | undefined) => !!b && a.space === b.space && a.off === b.off, test = ops.slice(0, j).reverse().find((o) => same(ops[j].in[1], o.out));
    if (test?.op !== OP.INT_EQUAL || test.in[1].space !== 0) return false;
    const mark = ops.slice(0, j).reverse().find((o) => same(test.in[0], o.out)); return mark?.op === OP.COPY && mark.in[0].space === 0 && mark.in[0].off !== test.in[1].off;
  }
  /** PA-RISC: r19 holds the linkage table at the entry and when it is read back from -32(sp); in between it is a register like the others. */
  #loose = -1;
  /** Places written as registers of 8 bytes: a write in their second half changes them too. */
  #wide = new Set<number>();
  #resetState(entry?: number) {
    this.#adrp.fill(NaN); this.#page?.reset();
    this.#regs.clear();
    for (const [k, v] of this.#fixed) this.#regs.set(k, v);
    if (entry !== undefined && this.#entryReg) this.#regs.set(this.#entryReg.space * 1e12 + this.#entryReg.off, entry);
  }
  // ----- Base registers imposed by the ABI (TOC, gp, t9) -----
  #fixed = new Map<number, number>();
  #fixedNames: { name: string; val: number }[] = [];
  #entryReg: { space: number; off: number; size: number; name: string } | null = null;
  #abiDone = false;
  #abiRegisters() {
    const p = this.prog, sl = this.sleigh, lang = p.arch.lang;
    if (!sl || this.#abiDone) return;
    this.#abiDone = true;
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
    } else if (lang.startsWith('PowerPC')) {
      // Small data: r13 in its middle; r2 too for the read-only one, unless it holds the thread (Linux)
      const a = p.small?.[0] || p.byName.get('_SDA_BASE_'), b = p.small?.[1] || p.byName.get('_SDA2_BASE_'); if (a) fix('r13', a); if (b && !p.tls) fix('r2', b);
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
    } else if (lang.startsWith('pa-risc')) {
      // Table of the linkage: r19 in shared code, dp in a program
      const g = p.elf?.dynamic.find((d) => d.tag === 3)?.value ?? p.byName.get('$global$') ?? p.gp; if (g) { fix('r19', g); fix('dp', p.byName.get('$global$') ?? g); const r = reg('r19'); if (r) this.#loose = r.space * 1e12 + r.off; }
    } else if (lang.startsWith('RISCV')) {
      let g = p.byName.get('__global_pointer$') ?? (p.objects ? p.gp : undefined);
      if (g === undefined) for (const s of [p.seg(p.entry ?? -1), ...exec]) { if (!s || g !== undefined) continue; const dv = new DataView(s.data.buffer, s.data.byteOffset, s.data.length), from = p.entry !== undefined && s === p.seg(p.entry) ? p.entry - s.start : 0; for (let i = from; i + 8 <= Math.min(s.data.length, from + 256); i += 2) { const w = dv.getUint32(i, true), v = dv.getUint32(i + 4, true); if ((w & 0xfff) === 0x197 && (v & 0xfffff) === 0x18193) { g = s.start + i + (w >> 12) * 4096 + (v >> 20); break; } } }
      if (g) fix('gp', g);
    }
  }
  /** The p-code of the instruction at this address; null when nothing is read there. */
  lifted(a: number, thumb = this.isThumb(a)): Lifted | null { return this.sleigh ? this.#lift(a, thumb) : this.#other(a, this.grammar, (this.#swCtx ??= this.grammar.context(this.prog.context))); }
  /** The grammar of the processor, also where the analysis reads the instructions with a decoder of its own (x86, ARM64). */
  get grammar(): Sleigh { return this.sleigh ?? (this.#swSleigh ??= Sleigh.get(this.prog.arch.lang)); }
  #other(a: number, s: Sleigh, ctx: Uint32Array): Lifted | null { let l = this.#lifts.get(a); if (l === undefined) { try { l = s.lift(this.prog.va(a), this.prog.fetch, ctx, false); } catch { l = null; } if (this.#lifts.size > 20_000) this.#lifts.clear(); this.#lifts.set(a, l); } return l; }
  /** Whether an instruction of the function writes this register. */
  writes(f: Func, name: string): boolean {
    const r = this.sleigh?.registers.get(name), thumb = this.isThumb(f.addr); if (!r) return true;
    for (const b of f.blocks) for (let a = b.start; a < b.end;) {
      const l = this.#lift(a, thumb); if (!l) break; a += l.len;
      if (l.ops.some((o) => o.out?.space === r.space && Number(o.out.off) < r.off + r.size && Number(o.out.off) + o.out.size > r.off)) return true;
    }
    return false;
  }
  /** Registers with a known value at the entry of a function, for the decompiler. */
  tracked(f: { addr: number }): { name: string; val: number }[] {
    this.#abiRegisters();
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
  #pcodeSwitch(at: number, entry: number, instrs: Map<number, Step>, ok: (t: number) => boolean, free: ((table: number, esz: number) => number) | undefined, tail: number, /** Instructions of a helper the jump goes through. */ via: number[] = []): number[] {
    if (process.env.OPSIS_NO_PSW) return [];
    const p = this.prog, thumb = this.isThumb(entry), sl = this.sleigh ?? (this.#swSleigh ??= Sleigh.get(p.arch.lang));
    const ctx = this.sleigh ? (thumb && this.#ctxThumb ? this.#ctxThumb : this.#ctxBase) : (this.#swCtx ??= sl.context(p.context));
    const spName = stackRegister(p.arch.lang, p.arch.compiler), sp = spName ? sl.registers.get(spName) ?? null : null;
    this.#kept ??= keptRegisters(p.arch.lang, p.arch.compiler).map((n) => sl.registers.get(n)).filter((r): r is NonNullable<typeof r> => !!r);
    const before = this.#pathTo(at, entry, instrs);
    if (!before) return [];
    const path = [...before, at, ...via];
    // Only the last junction of the path counts: what precedes it is not used as a condition
    let hash = path.length, lastJoin = path.length - 1;
    for (const a of path) hash = (Math.imul(hash, 31) + a) | 0;
    while (lastJoin > 0 && (this.#edges.get(path[lastJoin]) ?? 0) < 2) lastJoin--;
    const key = `${at}:${path.length}:${hash}:${lastJoin}`;
    let r = this.#swCache.get(key);
    if (r === undefined) {
      const lift = this.sleigh ? (a: number) => this.#lift(a, thumb) : (a: number): Lifted | null => this.#other(a, sl, ctx);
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
      if ((s.kind === 'import' || s.kind === 'func' || s.kind === 'export') && (NORETURN.has(s.name) || NORETURN.has(s.name.replace(/^_+/, '')) || NORETURN_RE.test(d) || NORETURN_RE.test(s.name)) && (s.kind === 'import' || !PLAIN.test(s.name) || p.seg(s.addr)?.name === '.extern')) { this.#noret.add(s.addr); this.#never.add(s.addr); }
    }
    for (const [x, y] of p.tables) for (let a = x; a < y; a += 4) this.#dataIn.add(a);
    // The original of what the start-up code copies to memory is not run where it is
    for (const c of p.copies) if (c.from !== undefined && p.mapped(c.from)) for (let a = c.from; a < c.from + c.size; a += 4) this.#dataIn.add(a);
    for (const s of p.starts) if (p.isExec(s.addr)) this.#queue.push({ a: s.addr, src: s.source });
    // Relocated pointers to code (vtables, function tables).
    const late: number[] = [];
    for (const [from, t] of p.ptrs) { this.xrefs.add(from, t, XK.PTR); if (p.isExec(t) && !this.#startSet.has(t)) late.push(t); }
    this.#drain(opts);
    // What follows is guessed: the code found so far shows what the program uses
    this.#trusted = false;
    if (p.arch.cpu !== 'other' || p.ptrs.size) for (const t of late) if (!this.#covered(t) && this.#solid(t)) this.#queue.push({ a: t, src: 'pointer' });
    this.#drain(opts);
    // Raw pointers in the data (non-relocatable binaries)
    if (!p.ptrs.size && p.psize >= 4 && performance.now() < this.#deadline) this.#scanData();
    this.#drain(opts);
    this.#retryTables(opts);
    if (opts.scanGaps !== false) this.#search(opts);
    this.#drain(opts);
    this.#retryTables(opts);
    // What follows a call that never returns is given back once this is known: functions may hide there
    for (let pass = 0, size = -1; pass < 4 && this.#refineNoReturn(opts) && opts.scanGaps !== false && this.funcs.size !== size && performance.now() < this.#deadline; pass++) { size = this.funcs.size; this.#search(opts); this.#drain(opts); this.#retryTables(opts); }
    this.#prune();
    this.#fragments(opts);
    this.#finish();
    this.#lifts.clear();
    this.#swCache.clear();
    this.ms = performance.now() - t0;
    if (performance.now() > this.#deadline) this.warnings.push(`Analysis interrupted after ${Math.round(this.ms)} ms (time limit reached): partial results.`);
    return this;
  }
  /** Thumb `bl` read as jumps (far jumps of Thumb-1 code). */
  #farJumps = new Set<number>();
  /** The `bl` of a function that are jumps inside it (far jumps of Thumb-1 code). */
  farJumpsIn(f: Func): number[] { return this.#farJumps.size ? [...this.#farJumps].filter((a) => f.blocks.some((b) => a >= b.start && a < b.end)) : []; }
  #spVar?: { space: number; off: number; size: number } | null;
  #sp(): { space: number; off: number; size: number } | null {
    if (this.#spVar === undefined) { const p = this.prog, n = stackRegister(p.arch.lang, p.arch.compiler), r = n && this.sleigh ? this.sleigh.registers.get(n) : undefined; this.#spVar = r ? { space: r.space, off: r.off, size: r.size } : null; }
    return this.#spVar;
  }
  /**
   * Thumb: a `bl` (not `blx`) to a label of the calling function, farther than `b` reaches (GCC writes it for such a jump
   * in Thumb-1 code). Its target ends the function begun before it: every return there gives back stack it never took.
   */
  #farJump(site: number, t: number, entry: number): boolean {
    const p = this.prog; if (p.arch.cpu !== 'arm' || Number.isNaN(t) || t <= entry || Math.abs(t - site) < 1024 || Math.abs(t - site) > 0x10000) return false;
    if ((p.num(site, 2) & 0xf800) !== 0xf000 || (p.num(site + 2, 2) & 0xd000) !== 0xd000 || this.funcs.has(t) || this.#startSet.has(t)) return false;
    return this.#popsFrame(t);
  }
  /** The Thumb code at t reaches a return, and every return it reaches gives back stack it did not take. */
  #popsFrame(t: number): boolean {
    const sp = this.#sp(); if (!sp) return false;
    const depth = new Map<number, number>([[t, 0]]), todo = [t]; let n = 0, pops = false;
    while (todo.length) {
      let x = todo.pop()!, d = depth.get(x)!;
      for (;;) {
        if (++n > 600) return false;
        const s = this.step(x, true), l = s && this.#lift(x, true); if (!s || !l) return false;
        d += stackDelta(l, sp); if (Number.isNaN(d)) return false;
        if (s.flow === FLOW.RET) { if (d <= 0) return false; pops = true; break; }
        if (s.flow === FLOW.JMPI || s.flow === FLOW.STOP || s.flow === FLOW.CALLI) return false;
        const go = (y: number) => { const e = depth.get(y); if (e === undefined) { depth.set(y, d); todo.push(y); return true; } return e === d; };
        if (s.flow === FLOW.JMP) { if (Number.isNaN(s.target) || !go(s.target)) return false; break; }
        if (s.flow === FLOW.COND && (Number.isNaN(s.target) || !go(s.target))) return false;
        x += s.len; const e = depth.get(x); if (e !== undefined) { if (e !== d) return false; break; } depth.set(x, d);
      }
    }
    return pops;
  }
  /**
   * Thumb: a “function” that gives back stack it never took (it pops the frame of another one) is a piece of the function
   * it lies in: the shared exit of a big function, or a label that function reaches by `bl` (GCC writes `bl` for a jump out
   * of the reach of `b` in Thumb-1 code: the return address it leaves is of no use). The pieces found apart are given back
   * to that function, which is read again with those `bl` taken as jumps.
   */
  #fragments(opts: AnalysisOptions) {
    const p = this.prog; if (p.arch.cpu !== 'arm' || !this.sleigh || performance.now() > this.#deadline) return;
    const name = stackRegister(p.arch.lang, p.arch.compiler), r = name ? this.sleigh.registers.get(name) : undefined; if (!r) return;
    const sp = { space: r.space, off: r.off, size: r.size }, memo = new Map<number, number>(), BUSY = -Infinity;
    const strong = (f: Func) => STRONG.test(f.source);
    // Stack given back by the returns beyond what the function took, its tail jumps followed; NaN when it can't be told
    const release = (f: Func): number => {
      // A function met again while it is followed (a loop between pieces) adds nothing
      const known = memo.get(f.addr); if (known !== undefined) return known;
      memo.set(f.addr, BUSY);
      const thumb = this.isThumb(f.addr), blocks = new Map(f.blocks.map((b) => [b.start, b])), depth = new Map<number, number>([[f.addr, 0]]), todo = [f.addr], tails = new Map(f.calls.filter((c) => c.tail).map((c) => [c.site, c.target]));
      let out = -Infinity;
      for (let n = 0; todo.length && n < 4000; n++) {
        const at = todo.pop()!, b = blocks.get(at); if (!b) continue;
        let d = depth.get(at)!, x = b.start, last = x;
        while (x < b.end) { const s = this.step(x, thumb), l = this.#lift(x, thumb); if (!s || !l) { memo.set(f.addr, NaN); return NaN; } d += stackDelta(l, sp); last = x; x += s.len; }
        if (Number.isNaN(d)) { memo.set(f.addr, NaN); return NaN; }
        if (b.kind === FLOW.RET) out = Math.max(out, d);
        const t = tails.get(last); if (t !== undefined) { const g = this.funcs.get(t); const v = g ? release(g) : NaN; if (Number.isNaN(v)) { memo.set(f.addr, NaN); return NaN; } if (v !== BUSY) out = Math.max(out, d + v); }
        for (const s of b.succ) { const e = depth.get(s); if (e === undefined) { depth.set(s, d); todo.push(s); } else if (e !== d) { memo.set(f.addr, NaN); return NaN; } }
      }
      const v = out === -Infinity ? NaN : out; memo.set(f.addr, v); return v;
    };
    // Kept apart from the function they lie in: labels only jumps lead to, and the pieces that pop its frame
    const label = (f: Func) => /^(tail jump|behind)$/.test(f.source);
    const sorted = [...this.funcs.keys()].sort((x, y) => x - y), piece = new Set<number>();
    for (const a of sorted) { const f = this.funcs.get(a)!; if (!strong(f) && !f.isImport && release(f) > 0) piece.add(a); }
    if (!piece.size) return;
    for (let i = 0; i < sorted.length && performance.now() < this.#deadline; i++) {
      const F = this.funcs.get(sorted[i]); if (!F || piece.has(F.addr)) continue;
      // Its region: up to the next function that is neither a piece nor a label
      let next = Infinity; for (let k = i + 1; k < sorted.length; k++) { const g = this.funcs.get(sorted[k]); if (g && !piece.has(sorted[k]) && !label(g)) { next = sorted[k]; break; } }
      const inside = sorted.filter((a) => a > F.addr && a < next && this.funcs.has(a)); if (!inside.some((a) => piece.has(a))) continue;
      const group = inside.filter((a) => piece.has(a) || label(this.funcs.get(a)!)), inGroup = new Set(group), thumb = this.isThumb(F.addr);
      // A far jump: a `bl` (not `blx`) from the function or a piece of it to a piece, farther than `b` reaches
      const far = thumb ? [F, ...group.map((a) => this.funcs.get(a)!)].flatMap((g) => g.calls).filter((c) => !c.tail && inGroup.has(c.target) && Math.abs(c.target - c.site) >= 1024 && (p.num(c.site, 2) & 0xf800) === 0xf000 && (p.num(c.site + 2, 2) & 0xd000) === 0xd000) : [];
      const reach = far.length || F.tail.some((t) => inGroup.has(t)) || F.blocks.some((b) => b.succ.some((t) => inGroup.has(t)));
      if (!reach) continue;
      for (const a of group) { const g = this.funcs.get(a); if (!g) continue; this.#uncover(g); this.funcs.delete(a); this.#startSet.delete(a); }
      for (const c of far) this.#farJumps.add(c.site);
      const kept = this.#bounds.get(F.addr); if (kept) this.#bounds.set(F.addr, { end: next === Infinity ? kept.end : Math.max(kept.end, next), extra: kept.extra });
      this.#uncover(F); this.funcs.delete(F.addr); this.#function(F.addr, F.source);
      // A piece the function does not reach after all stays a function of its own
      for (const a of group) if (!this.#covered(a) && !this.funcs.has(a)) this.#queue.push({ a, src: 'tail jump' });
      this.#drain(opts);
    }
  }
  /** Functions nothing calls, in what is not covered yet. */
  #search(opts: AnalysisOptions) {
    if (this.#noPrologue()) this.#byFlow(opts); else { if (this.#inRow()) this.#byFlow(opts, true); this.#scanGaps(opts); this.#scanMixed(opts); if (this.#inRow()) this.#byFlow(opts, true); }
    if (this.#inRow() || this.#noPrologue()) this.#splitFar(opts);
  }
  #drain(opts: AnalysisOptions) {
    const max = opts.maxFunctions ?? 500_000;
    let n = 0;
    for (;;) {
      while (this.#queue.length && this.funcs.size < max) {
        const { a, src } = this.#queue.pop()!;
        // A guess inside a function of known extent is a label of it
        if (GUESS.test(src) && this.#owner(a) !== undefined) continue;
        if (!this.funcs.has(a) && this.prog.isExec(a)) this.#function(a, src);
        if ((++n & 0x3ff) === 0) { if (performance.now() > this.#deadline) return; opts.onProgress?.(this.funcs.size, this.funcs.size + this.#queue.length, 'functions'); }
      }
      // Functions already read into which another one jumps, at a place that nothing of their own reaches
      if (!this.#again.size || performance.now() > this.#deadline) return;
      const l = [...this.#again]; this.#again.clear();
      for (const a of l) { const f = this.funcs.get(a); if (!f) continue; this.#uncover(f); this.funcs.delete(a); if (!this.#never.has(a)) this.#noret.delete(a); this.#function(a, f.source); }
    }
  }
  /** Labels of functions of known extent that another function jumps to (the usual and the rare part of one function, laid apart). */
  #labels = new Map<number, Set<number>>();
  #again = new Set<number>();
  /** Functions that never return by their name. */
  #never = new Set<number>();
  #label(own: number, t: number) {
    let s = this.#labels.get(own); if (!s) this.#labels.set(own, s = new Set());
    if (s.has(t)) return; s.add(t);
    const c = this.#cov(t); if (this.funcs.has(own) && (!c || c[0][c[1]] === 0)) this.#again.add(own);
  }
  /** Reanalyzes the functions that continued after a call since recognized as non-returning; true when there was one. */
  #refineNoReturn(opts: AnalysisOptions): boolean {
    let any = false;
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
      const before = this.#noret.size; if (redo.length) any = true;
      for (const f of redo) { this.#uncover(f); this.funcs.delete(f.addr); this.#function(f.addr, f.source); }
      this.#drain(opts);
      // Functions whose every exit leads to non-returning functions
      if (this.#infer) for (const f of this.funcs.values()) if (!f.noreturn && !this.#noret.has(f.addr) && f.blocks.length && !f.unresolved.length && f.tail.length && f.tail.every((t) => this.#noret.has(t)) && !f.blocks.some((b) => b.kind === FLOW.RET || (b.kind === FLOW.JMPI && !b.succ.length))) { f.noreturn = true; this.#noret.add(f.addr); }
      for (const a of this.#noret) { const f = this.funcs.get(a); if (f) f.noreturn = true; }
      if (!redo.length && this.#noret.size === before) break;
    }
    return any;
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
  /** Objects: a relocation near the instruction (its own, or the one of its literal) gives a round number. */
  #aimed(a: number): boolean {
    const l = this.#aims ??= Float64Array.from(this.prog.aims ?? []).sort(); let lo = 0, hi = l.length;
    while (lo < hi) { const m = (lo + hi) >> 1; if (l[m] < a - 256) lo = m + 1; else hi = m; } return lo < l.length && l[lo] <= a + 4096;
  }
  #aims: Float64Array | null = null;
  #cov(a: number): [Uint8Array, number] | null {
    const s = this.prog.seg(a);
    if (!s) return null;
    let c = this.#cover.get(s.start);
    if (!c) { c = new Uint8Array(s.end - s.start); this.#cover.set(s.start, c); }
    return [c, a - s.start];
  }
  /** Function of known extent (symbol with a size, unwind table) that holds this address after its first instruction. */
  #owner(t: number): number | undefined {
    if (!this.#ends.size) return undefined;
    if (!this.#extents) { const l = [...this.#ends].filter(([a, e]) => e > a).sort((x, y) => x[0] - y[0]); let top = -Infinity; this.#extents = { at: l.map((x) => x[0]), end: l.map((x) => x[1]), top: l.map((x) => (top = Math.max(top, x[1]))) }; }
    const { at, end, top } = this.#extents; let lo = 0, hi = at.length; while (lo < hi) { const m = (lo + hi) >> 1; if (at[m] <= t) lo = m + 1; else hi = m; }
    for (let i = lo - 1; i >= 0 && top[i] > t; i--) if (t < end[i]) return at[i] === t ? undefined : at[i];
    return undefined;
  }
  #extents: { at: number[]; end: number[]; top: number[] } | null = null;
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
  /** Still reading the code reached from the starts the program gives (entry, symbols, interrupt table), not guessed starts. */
  #trusted = true;
  /** Functions found that way. */
  #sure = new Set<number>();
  /** Cortex-M: instructions of that code, and how many of each rare kind among them. */
  #seenN = 0;
  #rare = new Map<string, number>();
  #learn(x: number, len: number) { this.#seenN++; const k = this.#rareKind(x, len); if (k) this.#rare.set(k, (this.#rare.get(k) ?? 0) + 1); }
  /** Kind of a Cortex-M instruction that only some chips have, or none: '' for the others. */
  #rareKind(x: number, len: number): string {
    const p = this.prog, h = p.num(x, 2);
    if (len !== 4) {
      if ((h & 0xff00) === 0x4700) return h & 7 ? 'bxns' : '';
      // Supervisor call, but for the bare wrapper of a service (svc, bx lr)
      if ((h & 0xff00) === 0xdf00) return p.num(x + 2, 2) === 0x4770 ? '' : 'svc';
      // Undefined on purpose: compilers write udf #0, #1, #254 and #255
      if ((h & 0xff00) === 0xde00) return (h & 0xff) < 2 || (h & 0xff) > 253 ? '' : 'udf';
      if ((h & 0xfff7) === 0xb650) return 'setend';
      if ((h & 0xff0f) === 0xbf00) return (h & 0xf0) > 0x50 ? 'hint' : '';
      // cbz, cbnz and it: not on the Cortex-M0 and M0+
      return (h & 0xf500) === 0xb100 || (h & 0xff00) === 0xbf00 ? 'v7' : '';
    }
    const l = p.num(x + 2, 2);
    // Vector instructions (Advanced SIMD space: Helium only, on Cortex-M55 and M85)
    if ((h & 0xef00) === 0xef00 || (h & 0xff10) === 0xf900) return 'simd';
    if ((h & 0xec00) === 0xec00 && (h & 0x300) !== 0x300) { const k = (l >> 8) & 15; return k === 10 || k === 11 ? 'fpu' : `cp${k}`; }
    // Cortex-M0 and M0+ know no other 32-bit instructions than bl, msr, mrs, the barriers and udf
    if ((h & 0xf800) === 0xf000 && (l & 0xd000) === 0xd000) return '';
    if (((h & 0xffe0) === 0xf380 || h === 0xf3ef) && (l & 0xd000) === 0x8000) return '';
    if (h === 0xf3bf && (l & 0xff00) === 0x8f00) return '';
    if ((h & 0xfff0) === 0xf7f0 && (l & 0xf000) === 0xa000) return '';
    return 'thumb2';
  }
  /** Cortex-M: an instruction the code found from the starts never uses (a few of a kind may be data read as code there too). */
  #refused(x: number, len: number): boolean {
    const k = this.#rareKind(x, len); if (!k) return false;
    const seen = (q: string, n = 3) => (this.#rare.get(q) ?? 0) >= n;
    // No Cortex-M has setend; an svc needs a handler, or the program stops there
    if (k === 'setend') return true;
    if (k === 'svc') return !seen(k, 1) && !this.#svcall();
    if (k === 'udf' || k === 'hint') return this.#seenN >= 50 && !seen(k, 1);
    // Return to the non-secure world: only where a secure gateway (sg) opens the secure code to the other world
    if (k === 'bxns') return !seen(k) && !this.#gateway();
    if (k === 'thumb2' || k === 'fpu' || k === 'v7') return this.#seenN >= 300 && !seen('thumb2') && !seen('fpu') && !seen('v7');
    // A coprocessor the chip has, or that whole runs of instructions of the image use
    if (/^cp[0-7]$/.test(k) && (this.#ofChip(Number(k[2])) || this.#runs().has(Number(k[2])))) return false;
    // Too little code to tell: what no Cortex-M has
    if (this.#seenN < 50) return k === 'simd' || k === 'cp12' || (/^cp[0-8]$/.test(k));
    return !seen(k);
  }
  #cps?: Set<number>;
  #ofChip(n: number): boolean { return (this.#cps ??= new Set((declared(this.prog)?.ids ?? []).flatMap((c) => COPROCESSORS[c] ?? []))).has(n); }
  /**
   * User coprocessors (0 to 7) the image has whole runs of instructions for: three different ones in a row, in three
   * places at least. Data does not hold that; code reached only through pointers (the double-precision routines of the
   * RP2350) does, and the code found from the starts may never use it.
   */
  #runs(): Set<number> {
    if (this.#steady) return this.#steady;
    const n = new Uint32Array(8);
    for (const { data: d } of this.prog.execSegs) for (const first of [0, 2]) {
      let run = 0, cp = -1; const words = new Set<number>();
      for (let o = first; o + 4 <= d.length; o += 4) {
        const h = d[o] | (d[o + 1] << 8), k = (h & 0xec00) === 0xec00 && (h & 0x300) !== 0x300 ? d[o + 3] & 15 : -1;
        if (k < 0 || k > 7) { run = 0; cp = -1; continue; }
        if (k !== cp) { cp = k; run = 0; words.clear(); }
        run++; words.add(((h << 16) | (d[o + 3] << 8) | d[o + 2]) >>> 0); if (words.size === 3 && run >= 3) { n[k]++; words.add(-1); }
      }
    }
    return (this.#steady = new Set([...n.keys()].filter((k) => n[k] >= 3)));
  }
  #steady?: Set<number>;
  /** Does the program answer supervisor calls? Its vector table gives SVCall a handler of its own, not the endless loop or the breakpoint of the others. */
  #svcall(): boolean {
    if (this.#svc !== undefined) return this.#svc;
    const p = this.prog, own = (t: number): boolean => {
      const slot = (i: number) => p.num(t + i * 4, 4) >>> 0, h = slot(11); if (!h) return false;
      const a = p.toOff(BigInt(h - (h % 2))); if (a < 0 || !p.mapped(a)) return true;
      const w = p.num(a, 2); if (w === 0xe7fe || (w & 0xff00) === 0xbe00) return false;
      let same = 0; for (let i = 2; i < 48 && p.mapped(t + i * 4); i++) if (i !== 11 && slot(i) === h) same++;
      return same < 2;
    };
    return (this.#svc = !p.tables.length || p.tables.some(([t]) => p.mapped(t) && own(t)));
  }
  #svc?: boolean;
  #sg?: boolean;
  #gateway(): boolean { return (this.#sg ??= this.prog.execSegs.some((s) => { for (let o = 0; o + 4 <= s.data.length; o += 2) if (s.data[o] === 0x7f && s.data[o + 1] === 0xe9 && s.data[o + 2] === 0x7f && s.data[o + 3] === 0xe9) return true; return false; })); }
  /**
   * Cortex-M: functions guessed in data, betrayed by instructions the code found from the starts never uses. A call from
   * code without such instructions keeps them (code calls code: the oddity is then a flaw of the reading). The guessed
   * functions that jump into them go with them (code does not run into data), and so do those only they led to.
   */
  #prune() {
    const p = this.prog; if (!p.context.TMode || !this.sleigh || this.#seenN < 50) return;
    const len = (x: number) => ((p.num(x, 2) & 0xf800) >= 0xe800 ? 4 : 2), weak = (f: Func) => !this.#sure.has(f.addr) && !STRONG.test(f.source) && !f.isImport;
    // An oddity on bytes the code reads as data, or behind a call of its block, is code that ran into its constants (after a call that does not return, or a bl that jumps), not data taken for code
    const known = (x: number, n: number) => { for (let t = x - 3; t < x + n; t++) if (this.#dataIn.has(t)) return true; return false; };
    const bad = (f: Func): boolean => {
      for (const b of f.blocks) for (let x = b.start, call = false; x < b.end; x += len(x)) {
        const l = len(x), h = p.num(x, 2); if (!call && this.#refused(x, l) && !known(x, l)) return true;
        if (l === 4 ? (h & 0xf800) === 0xf000 && (p.num(x + 2, 2) & 0xd000) === 0xd000 : (h & 0xff87) === 0x4780) call = true;
      }
      return false;
    };
    this.#sorted = null;
    const gone = new Set<number>(), refs = (a: number) => this.xrefs.toRange(a).filter((r) => r.kind === XK.CALL || r.kind === XK.JUMP || r.kind === XK.COND);
    const holder = (x: number) => { const g = this.containing(x); return g && !gone.has(g.addr) ? g : undefined; };
    const odd = new Set([...this.funcs.values()].filter((f) => weak(f) && bad(f)).map((f) => f.addr));
    // Reached by the code found from the starts, or called by code without oddity: kept, whatever it holds
    const kept = (a: number) => refs(a).some((r) => { const g = holder(r.from); return !!g && g.addr !== a && (!weak(g) || (r.kind === XK.CALL && !odd.has(g.addr))); });
    const work = [...odd].filter((a) => !kept(a));
    while (work.length) {
      const a = work.pop()!; if (gone.has(a)) continue; gone.add(a);
      // Code that jumps there is no code either (a direct jump: the targets of a table may be read wrong)
      for (const r of refs(a)) { if (r.kind === XK.CALL) continue; const g = holder(r.from); if (g && g.addr !== a && weak(g) && !g.jumpTables.some((j) => j.at === r.from) && !kept(g.addr)) work.push(g.addr); }
    }
    if (!gone.size) return;
    // What only they led to
    for (let again = true; again;) {
      again = false;
      for (const a of [...gone]) for (const t of new Set([...this.funcs.get(a)!.calls.map((c) => c.target), ...this.funcs.get(a)!.tail])) {
        const g = this.funcs.get(t); if (!g || gone.has(t) || !weak(g) || !/^(call|tail jump)$/.test(g.source)) continue;
        // Kept by a pointer, or by code that calls it or jumps there (code that reads it takes it for data)
        if (this.xrefs.toRange(t).some((r) => r.kind === XK.PTR || r.kind === XK.ADDR || ((r.kind === XK.CALL || r.kind === XK.JUMP || r.kind === XK.COND) && (() => { const h = holder(r.from); return !!h && h.addr !== t; })()))) continue;
        gone.add(t); again = true;
      }
    }
    const at = new Set<number>(), dead = [...gone].map((a) => this.funcs.get(a)!);
    for (const f of dead) { for (const b of f.blocks) for (let x = b.start; x < b.end; x += len(x)) at.add(x); this.#uncover(f); this.funcs.delete(f.addr); this.#startSet.delete(f.addr); }
    this.#sorted = null;
    // Their references go with them, unless a function kept holds the same instruction
    this.xrefs.drop((x) => at.has(x) && !this.containing(x));
    this.#sorted = null;
    this.pruned = dead.map((f) => ({ addr: f.addr, source: f.source, insns: f.insns, blocks: f.blocks.map((b) => [b.start, b.end] as [number, number]) }));
  }
  /** Functions removed by that pass. */
  pruned: { addr: number; source: string; insns: number; blocks: [number, number][] }[] = [];
  /** Data read or written in an executable area: each word of it, an 8-byte constant counting for two. */
  #addData(t: number, n = 0) { this.#dataIn.add(t); for (let k = 4; k < n; k += 4) this.#dataIn.add(t + k); }
  /** Instruction a compiler writes to fill space (Thumb and ARM): what follows a call that does not return. */
  #pad(a: number, thumb: boolean, len: number): boolean { if (this.prog.arch.cpu !== 'arm') return false; if (thumb) return len === 2 && [0xbf00, 0x46c0].includes(this.prog.num(a, 2)); return len === 4 && [0xe320f000, 0xe1a00000].includes(this.prog.num(a, 4) >>> 0); }
  /** Thorough check of an assumed start: linear decoding up to an end, without anomaly. */
  #solid(a: number): boolean {
    for (let i = 0; i < 8; i++) if (this.#dataIn.has(a + i)) return false;
    if (!this.#plausible(a) || this.#looksTable(a) || this.#looksText(a)) return false;
    this.#resetState();
    const thumb = this.isThumb(a), starts = new Set<number>(), targets: number[] = [], x86 = this.prog.arch.cpu === 'x86' || this.prog.arch.cpu === 'x64' || this.prog.arch.cpu === 'x16';
    let x = a, far = a, zero = 0, flows = 0, textTo = 0, shifts = 0, same = 0, last = -1, after = false, run = true;
    const pool = new Set<number>(), cm = thumb && !!this.prog.context.TMode, fits = () => targets.every((t) => t >= x || starts.has(t));
    for (let i = 0; i < 500; i++) {
      // The constants this code loads: it ends there, or goes on behind them. Code does not run into them: a jump, a return or a call that does not come back stands before
      if (cm && pool.has(x)) { if (run) return false; while (pool.has(x)) x += 4; if (x > far) return i > 0 && fits(); after = false; run = true; continue; }
      const s = this.step(x, thumb);
      if (!s || this.#odd(x) || this.#dataIn.has(x)) return false;
      if (cm) {
        if (targets.includes(x)) after = false;
        // Cortex-M: no compiler emits what the code found from the starts never uses. Behind the call of a known function, it is the constants or the table that follow a call which does not come back there
        if (this.#refused(x, s.len)) { if (!after) return false; const to = targets.reduce((m, t) => (t > x && t < m ? t : m), Infinity); if (to === Infinity) return fits(); x = to; after = false; this.#resetState(); continue; }
        const at = this.#loaded(x, s.len); if (at) for (let k = 0; k < at[1]; k += 4) pool.add(at[0] + k);
        if (s.flow !== FLOW.SEQ || !(s.len === 2 && [0, 0xbf00, 0x46c0].includes(this.prog.num(x, 2)))) run = s.flow === FLOW.SEQ || s.flow === FLOW.COND;
        if (s.flow === FLOW.CALL) after ||= this.funcs.has(s.target) || this.#startSet.has(s.target) || (this.prog.num(s.target, 2) & 0xfe00) === 0xb400 || this.prog.num(s.target, 2) === 0xe92d;
      }
      // Text read as instructions (most letters make valid Thumb and ARM instructions, without a branch)
      if (!x86 && x >= textTo) { const n = this.#textRun(x); if (n >= 24) return false; textTo = x + Math.max(n, 1); }
      if (s.flow !== FLOW.SEQ && s.flow !== FLOW.INT) flows++;
      // A table of small numbers read as Thumb: shift after shift; the same instruction again and again (padding aside)
      if (thumb && s.len === 2 && this.prog.num(x, 2) < 0x1800) { if (++shifts >= 12) return false; } else shifts = 0;
      if (!x86 && s.len <= 4) { const w = this.prog.num(x, s.len) >>> 0; if (w === last && !NOPS.has(w)) { if (++same >= 5) return false; } else same = 0; last = w; }
      starts.add(x);
      const b = this.prog.read(x, s.len);
      if (b && b.every((v) => v === 0)) { if (++zero > 1) return false; } else zero = 0;
      if (s.flow === FLOW.CALL && !this.prog.isExec(s.target) && !this.prog.importAt.has(s.target)) return false;
      if ((s.flow === FLOW.COND || s.flow === FLOW.JMP) && !Number.isNaN(s.target)) { if (!this.prog.isExec(s.target)) return false; if (s.target > x && s.target - a < 8192) far = Math.max(far, s.target); if (s.target >= a && s.target < a + 8192) targets.push(s.target); }
      x += s.len;
      if ((s.flow === FLOW.RET || s.flow === FLOW.JMP || s.flow === FLOW.STOP || s.flow === FLOW.JMPI) && x > far) return i > 0 && targets.every((t) => t >= x || starts.has(t));
    }
    // 500 instructions without a single branch, call or return: data
    return flows > 0 && targets.every((t) => t >= x || starts.has(t));
  }
  /** Thumb: the constant an instruction loads from behind the code (ldr, ldrd and vldr relative to pc), with its size. */
  #loaded(x: number, len: number): [number, number] | null {
    const p = this.prog, h = p.num(x, 2), pc = x + 4 - (x % 4);
    if (len === 2) return (h & 0xf800) === 0x4800 ? [pc + (h & 0xff) * 4, 4] : null;
    const l = p.num(x + 2, 2);
    if (h === 0xf8df) return [pc + (l & 0xfff) - ((pc + (l & 0xfff)) % 4), 4];
    if (h === 0xe9df) return [pc + (l & 0xff) * 4, 8];
    if ((h & 0xffbf) === 0xed9f && (l & 0xe00) === 0xa00) return [pc + (l & 0xff) * 4, l & 0x100 ? 8 : 4];
    return null;
  }
  /** Printable bytes from an address, when they make text (mostly letters and spaces): their number, else 0. */
  #textRun(a: number): number {
    const b = this.prog.read(a, 64); if (!b) return 0;
    let n = 0, l = 0; for (; n < b.length; n++) { const v = b[n]; if (!((v >= 32 && v < 127) || v === 9 || v === 10 || v === 13)) break; if ((v | 32) >= 97 && (v | 32) <= 122 || v === 32) l++; }
    return n >= 24 && l >= n * 0.6 ? n : 0;
  }
  /**
   * A string the code points to, kept among the instructions by many firmwares. An odd address makes it look like a
   * Thumb function: the text then starts one byte after “a”. Not on x86, where common prologues are printable.
   */
  #looksText(a: number): boolean {
    const p = this.prog; if (p.arch.cpu === 'x64' || p.arch.cpu === 'x86' || p.arch.cpu === 'x16') return false;
    const thumb = p.arch.cpu === 'arm' && this.isThumb(a), from = thumb ? a + 1 : a, word = (v: number) => (v >= 48 && v < 58) || (v >= 65 && v < 91) || (v >= 97 && v < 123) || v === 95 || v === 32, sign = (v: number) => v === 9 || v === 10 || v === 13 || (v > 32 && v < 127 && v !== 64 && v !== 94 && v !== 96 && v < 123);
    // In the middle of a table of strings: nothing but text and zeros on both sides
    const near = p.read(Math.max(a - 24, p.seg(a)?.start ?? a), 48); let text = 0, zeros = 0; if (near && near.length === 48) { for (const u of near) if (u === 0) zeros++; else if (word(u) || sign(u)) text++; if (text + zeros >= 47 && text >= 30 && zeros <= 16) return true; }
    let n = 0, w = 0, v = p.num(from, 1); while (n < 64 && (word(v) || sign(v))) { if (word(v)) w++; v = p.num(from + ++n, 1); }
    if (n < 2 || (v !== 0 && n < 64) || w < n * 0.6) return false;
    // The end of a longer string, which linkers reuse: “RX” inside “IRQ_RX”
    let m = 0, u = p.num(from - 1, 1); for (; m < 64 && (word(u) || sign(u)); u = p.num(from - 1 - m, 1)) { if (word(u)) w++; m++; }
    // “pG” is also the return instruction of Thumb
    if (thumb) for (let x = from - m; x < from + n - 1; x++) if (x % 2 === 0 && p.num(x, 2) === 0x4770) return false;
    return w >= (n + m) * 0.7 && n + m >= (u === 0 ? 4 : 8);
  }
  /** Registers a Thumb function saves on entry: those a compiler chooses, in a row from r4 (r7 may serve as frame pointer), after a row of r0–r3 for arguments or alignment. */
  #pushList(l: number): boolean { const high = (l >> 4) & 15, low = l & 15; return [0, 1, 3, 7, 8, 9, 11, 15].includes(high) && [0, 1, 2, 3, 4, 6, 7, 8, 12, 14, 15].includes(low); }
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
    if (this.#trusted) this.#sure.add(entry);
    // External symbol of an object: an imported function, without code
    if (p.seg(entry)?.name === '.extern') { f.isImport = true; f.source = 'extern'; if (this.#noret.has(entry)) f.noreturn = true; return; }
    const thumb = this.isThumb(entry), hard = this.#ends.get(entry) ?? Infinity;
    const starts = new Map<number, Block>(), insnAt = new Set<number>(), work = [entry], leaders = new Set<number>([entry]);
    const instrs = new Map<number, Step>(), stopAt = new Set<number>(), edges = new Map<number, number>(), edge = (t: number) => { edges.set(t, (edges.get(t) ?? 0) + 1); };
    // What the function reads in its own area (its constants), and whether an instruction would overlap it
    const own = new Map<number, number>(), clash = (x: number, n: number): boolean => { for (let k = x - 15; k < x + n; k++) { const z = own.get(k); if (z !== undefined && k + (z || p.psize) > x) return true; } return false; };
    this.#edges = edges;
    // The start-up code of a small processor ends with a long jump to the program
    const launch = (entry === p.entry || this.#launch.has(entry)) && this.#noPrologue(), wide = thumb && this.#inRow(), to = p.redirects.get(entry), far = to !== undefined ? { to, thumb: false, at: entry, size: 4 } : linkerStub(p, entry, thumb);
    const tailOk = (from: number, t: number): boolean => {
      if (t === entry) return false;
      if (this.#startSet.has(t)) return true;
      // Thumb: a wide jump where the short one would reach is written for another symbol, never for a label of the function
      if (wide && hard === Infinity && instrs.get(from)!.len === 4 && t > from && t - from < 2048 && (p.num(from, 2) & 0xf800) === 0xf000 && (p.num(from + 2, 2) & 0xd000) === 0x9000) return true;
      if (launch && instrs.get(from)!.len >= 3 && t !== from + instrs.get(from)!.len) { if (f.insns === 1) this.#launch.add(t); return true; }
      if (hard !== Infinity) return t < entry || t >= hard;
      return t < entry || t - from > 0x40000;
    };
    for (const t of this.#labels.get(entry) ?? []) { work.unshift(t); leaders.add(t); edge(t); }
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
        // The constants of the function right after a call (padding aside): this call does not return either
        if (called >= 0 && own.size && clash(a, s.len)) { stopAt.add(called); break; }
        if (s.flow === FLOW.CALL && thumb && (this.#farJumps.has(a) || this.#farJump(a, s.target, entry))) { s.flow = FLOW.JMP; this.#farJumps.add(a); }
        called = (s.flow === FLOW.CALL || s.flow === FLOW.CALLI) && !s.maybe ? a : called >= 0 && s.flow === FLOW.SEQ && this.#pad(a, thumb, s.len) ? called : -1;
        insnAt.add(a);
        instrs.set(a, s);
        if (this.#trusted && thumb && p.context.TMode) this.#learn(a, s.len);
        const c = this.#cov(a);
        if (c) for (let k = 0; k < s.len && c[1] + k < c[0].length; k++) c[0][c[1] + k] = k ? 2 : 1;
        for (const [t, k, n] of s.refs) { if (p.mapped(t) && !(k === XK.ADDR && p.aims && roundNumber(t, p.arch.bits) && !this.#aimed(a))) { this.xrefs.add(a, t, k); if ((k === XK.READ || k === XK.WRITE) && p.isExec(t)) { this.#addData(t, n); if (k === XK.READ) own.set(t, n ?? 0); } } }
        f.insns++;
        const next = a + s.len;
        if (next > f.end) f.end = next;
        if (s.flow !== FLOW.JMP && s.flow !== FLOW.RET && s.flow !== FLOW.STOP && s.flow !== FLOW.JMPI) edge(next);
        if ((s.flow === FLOW.JMP || s.flow === FLOW.COND) && !Number.isNaN(s.target)) edge(s.target);
        // Jump added by the linker, to a function out of reach
        if (far && a === far.at) { this.xrefs.add(a, far.to, XK.JUMP); f.tail.push(far.to); f.calls.push({ site: a, target: far.to, tail: true }); f.thunk = far.to; if (far.thumb) p.thumb.add(far.to); if (!this.funcs.has(far.to)) { this.#start(far.to); this.#queue.push({ a: far.to, src: 'tail jump' }); } break; }
        if (s.flow === FLOW.SEQ || s.flow === FLOW.INT) { a = next; continue; }
        if (s.flow === FLOW.CALL) {
          if (s.target === next && this.#readsPc(next)) { a = next; continue; }
          // Call whose return address is a table of cases: a switch
          const cases = this.#casesAfter(a, s.target, next, entry, hard, instrs);
          if (cases) {
            this.xrefs.add(a, s.target, XK.CALL); f.calls.push({ site: a, target: s.target }); if (!this.funcs.has(s.target)) { this.#start(s.target); this.#queue.push({ a: s.target, src: 'call' }); } this.#noret.add(s.target);
            for (let x = next; x < cases.end; x++) this.#dataIn.add(x);
            f.jumpTables.push({ at: a, targets: cases.targets, table: next, esz: cases.esz }); for (const t of new Set(cases.targets)) { this.xrefs.add(a, t, XK.JUMP); leaders.add(t); work.push(t); edge(t); }
            stopAt.add(a); break;
          }
          if (p.isExec(s.target)) {
            this.xrefs.add(a, s.target, XK.CALL);
            f.calls.push({ site: a, target: s.target, next: s.maybe ? undefined : next, ...(s.ind ? { ind: true } : {}) });
            if (s.target !== next || !thumb) { if (!this.funcs.has(s.target)) { this.#start(s.target); if (thumb && p.arch.cpu === 'arm' && !s.arm && !s.ind && this.sleigh) p.thumb.add(s.target); this.#queue.push({ a: s.target, src: 'call' }); } }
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
          const help = p.arch.cpu === 'other' ? this.#tableHelper(s.target) : [], tg = help.length ? this.#jumpTable(a, entry, hard, instrs, help) : [];
          if (tg.length) { this.xrefs.add(a, s.target, XK.JUMP); if (!this.funcs.has(s.target)) { this.#start(s.target); this.#queue.push({ a: s.target, src: 'tail jump' }); } f.jumpTables.push({ at: a, targets: tg, ...this.#lastTable }); for (const t of new Set(tg)) { this.xrefs.add(a, t, XK.JUMP); leaders.add(t); work.push(t); edge(t); } break; }
          if (p.isExec(s.target)) {
            this.xrefs.add(a, s.target, XK.JUMP);
            const own = this.#startSet.has(s.target) ? undefined : this.#owner(s.target);
            if (own !== undefined && own !== entry) { f.tail.push(own); this.#label(own, s.target); }
            else if (tailOk(a, s.target)) { f.tail.push(s.target); f.calls.push({ site: a, target: s.target, tail: this.#cleanTail(a, entry, instrs), ...(s.ind ? { ind: true } : {}) }); if (!this.funcs.has(s.target)) { this.#start(s.target); this.#queue.push({ a: s.target, src: 'tail jump' }); } }
            else { leaders.add(s.target); work.push(s.target); }
          }
          break;
        }
        if (s.flow === FLOW.COND) {
          if (!Number.isNaN(s.target) && p.isExec(s.target)) {
            this.xrefs.add(a, s.target, XK.COND);
            const own = this.#startSet.has(s.target) || hard === Infinity ? undefined : this.#owner(s.target);
            if (own !== undefined && own !== entry) { f.tail.push(own); this.#label(own, s.target); }
            else if (this.#startSet.has(s.target) && s.target !== entry && tailOk(a, s.target)) f.tail.push(s.target);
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
        if (stopAt.has(a) || ((s.flow === FLOW.CALL || s.flow === FLOW.CALLI) && !insnAt.has(a + s.len))) { const jt = s.flow === FLOW.CALL && (p.arch.cpu === 'other' || p.arch.cpu === 'arm') ? f.jumpTables.find((j) => j.at === a) : undefined; cur.kind = jt ? FLOW.JMPI : FLOW.STOP; if (jt) cur.succ.push(...new Set(jt.targets)); cur = null; }
        continue;
      }
      cur.kind = s.flow;
      if (s.flow === FLOW.JMP) { const jt = this.sleigh && f.jumpTables.find((j) => j.at === a); if (jt) cur.succ.push(...new Set(jt.targets)); else if (insnAt.has(s.target)) cur.succ.push(s.target); }
      else if (s.flow === FLOW.COND) { if (insnAt.has(s.target)) cur.succ.push(s.target); if (insnAt.has(a + s.len)) cur.succ.push(a + s.len); }
      else if (s.flow === FLOW.JMPI) { const jt = f.jumpTables.find((j) => j.at === a); if (jt) cur.succ.push(...new Set(jt.targets)); }
      cur = null;
    }
    f.blocks.sort((x, y) => (x.start === entry ? -1 : y.start === entry ? 1 : x.start - y.start));
    if (p.arch.cpu === 'x86') this.#pic(f, instrs);
    if (f.insns <= 8 && !f.tail.length && f.thunk === undefined && f.blocks.length === 1 && this.#inPlt(entry)) this.#ownEntry(f, entry);
    if (f.insns === 1 || f.insns === 2 || (f.insns <= 8 && this.#inPlt(entry))) { const t = f.tail[0]; if (t !== undefined && f.blocks.length === 1 && !f.calls.some((c) => c.target !== t)) f.thunk ??= t; }
    f.stops = [...stopAt].filter((x) => { const c = f.calls.find((k) => k.site === x); return !c || !this.#noret.has(c.target); });
    const exits = [...instrs.values()].some((s) => s.ret && s.flow === FLOW.COND) ? f.blocks : f.blocks.filter((b) => b.kind === FLOW.RET || (b.kind === FLOW.JMPI && !b.succ.length && !(f.thunk !== undefined && this.#noret.has(f.thunk))));
    if (!exits.length && !f.tail.length && !f.unresolved.length && f.blocks.length && src !== 'entry' && this.#infer) { f.noreturn = true; this.#noret.add(entry); }
    else if (this.#infer && !exits.length && f.tail.length && f.tail.every((t) => this.#noret.has(t)) && !f.unresolved.length) { f.noreturn = true; this.#noret.add(entry); }
  }

  /** An entry of the procedure linkage table that leads to a function of the same file, through a slot the loader fills with its address. */
  #ownEntry(f: Func, entry: number): void {
    const p = this.prog, slots = this.xrefs.fromRange(entry, f.end).filter((x) => x.kind === XK.READ && p.ptrs.has(x.to)); if (slots.length !== 1) return;
    let t = p.ptrs.get(slots[0].to)!; if (p.arch.cpu === 'arm' && t % 2) p.thumb.add(--t); const site = f.itails[0] ?? f.unresolved[0]; if (site === undefined || !p.isExec(t) || this.#inPlt(t)) return;
    f.itails = f.itails.filter((x) => x !== site); f.unresolved = f.unresolved.filter((x) => x !== site); f.tail.push(t); f.calls.push({ site, target: t, tail: true, ind: true }); this.xrefs.add(site, t, XK.JUMP);
    f.thunk = t; if (!this.funcs.has(t)) { this.#start(t); this.#queue.push({ a: t, src: 'tail jump' }); }
  }
  /** An entry of the procedure linkage table. */
  #inPlt(a: number): boolean { return /^\.i?plt/.test(this.prog.seg(a)?.name ?? ''); }
  /** All the edges of the function are known: the tables read too early are read again. */
  #recheck(f: Func, entry: number, hard: number, instrs: Map<number, Step>, add: (t: number) => void) {
    for (const j of f.jumpTables) {
      const st = instrs.get(j.at); if (st?.flow === FLOW.CALL) continue;
      const tg = this.#jumpTable(j.at, entry, hard, instrs, st?.flow === FLOW.JMP ? this.#tableHelper(st.target) : []);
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
    for (; h < q.length && !prev.has(site); h++) { const a = q[h], st = instrs.get(a); if (!st) continue; const nx: number[] = [], jt = tables?.length && (st.flow === FLOW.JMP || st.flow === FLOW.CALL) ? tables.find((j) => j.at === a) : undefined; if (jt) nx.push(...jt.targets); else if (st.flow === FLOW.JMP) nx.push(st.target); else if (st.flow === FLOW.JMPI) nx.push(...(tables?.find((j) => j.at === a)?.targets ?? [])); else { if (st.flow === FLOW.COND && !Number.isNaN(st.target)) nx.push(st.target); if (st.flow !== FLOW.RET && st.flow !== FLOW.STOP) nx.push(a + st.len); } for (const n of nx) if ((instrs.has(n) || n === site) && !prev.has(n)) { prev.set(n, a); q.push(n); } }
    this.#pathWork.set(entry, spent + h);
    this.#pathTotal += h;
    if (!prev.has(site)) return null;
    const path: number[] = [];
    for (let a = prev.get(site)!; a !== -1 && a !== undefined; a = prev.get(a)!) path.push(a);
    return path.reverse();
  }
  #spReg?: { space: number; off: number } | null;
  /** Stack offset at an address, computed on the p-code along a path (any processor). */
  #spDelta(site: number, entry: number, instrs: Map<number, Step>, thumb: boolean, /** The instruction itself counts (what a delay slot does before the jump). */ own = false): number | null {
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
    if (own) path.push(site);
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
    const exact = this.#spDelta(site, entry, instrs, this.isThumb(entry), true);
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

  /** Small processors: the computed jump lands in a row of direct jumps that follows it (PIC), or whose address was just loaded (8051). */
  #jumpsInline(at: number, instrs: Map<number, Step>): number[] {
    const p = this.prog, l = p.arch.lang, out: number[] = [];
    if (/^80(51|251|390)/.test(l) && p.num(at, 1) === 0x73) {
      let base = -1; for (let a = at - 1, n = 0; a > at - 40 && n < 10; a--) { if (!instrs.has(a)) continue; n++; if (p.num(a, 1) === 0x90) { base = p.num(a + 1, 1) * 256 + p.num(a + 2, 1); break; } }
      if (base < 0 || !p.isExec(base)) return [];
      const kind = (o: number) => (o === 2 ? 3 : (o & 0x1f) === 1 ? 2 : o === 0x80 ? 2 : 0), k0 = kind(p.num(base, 1)); let lo = Infinity;
      for (let i = 0; k0 && i < 256; i++) { const a = base + i * k0; if (a >= lo || kind(p.num(a, 1)) !== k0 || (p.num(a, 1) & 0x1f) !== (p.num(base, 1) & 0x1f)) break; const s = this.step(a); if (!s || !p.isExec(s.target)) break; if (s.target > a) lo = Math.min(lo, s.target); out.push(a); }
      this.#lastTable = { table: base, esz: k0 };
    } else if (/^PIC-1[24678]/.test(l)) {
      const wide = /^PIC-18/.test(l), from = at + 2, w0 = p.num(from, 2), kind = (w: number) => (wide ? ((w & 0xff00) === 0x0c00 ? 1 : (w & 0xf800) === 0xd000 ? 2 : (w & 0xff00) === 0xef00 ? 3 : 0) : /PIC-16/.test(l) ? ((w & 0x3c00) === 0x3400 ? 1 : (w & 0x3800) === 0x2800 ? 2 : 0) : 0), k0 = kind(w0), n = k0 === 3 ? 4 : 2; let lo = Infinity;
      for (let i = 0; k0 && i < 256; i++) { const a = from + i * n; if (a >= lo || !p.isExec(a) || kind(p.num(a, 2)) !== k0) break; if (k0 > 1) { this.#page?.reset(); const s = this.step(a); if (s && s.target > a) lo = Math.min(lo, s.target); } out.push(a); }
      this.#lastTable = { table: from, esz: n };
    }
    return out.length >= 2 ? out : [];
  }
  /** Short piece of code that reads an address in a table of the program and jumps there (avr-gcc: __tablejump2__), shared by the switches. */
  #viaTable = new Map<number, number[]>();
  #tableHelper(t: number): number[] {
    let v = this.#viaTable.get(t);
    if (v) return v;
    v = [];
    if (/^avr8/.test(this.prog.arch.lang)) {
      const path: number[] = []; let load = false;
      const rom = new Set(this.sleigh!.spaces.filter((x) => x?.name === 'codebyte').map((x) => BigInt(x.index)));
      for (let a = t, i = 0; i < 12; i++) { const s = this.step(a); if (!s) break; path.push(a); load ||= !!this.#lift(a, false)?.ops.some((o) => o.op === OP.LOAD && rom.has(o.in[0].off)); if (s.flow === FLOW.JMPI) { if (load) v = path; break; } if (s.flow !== FLOW.SEQ) break; a += s.len; }
    }
    this.#viaTable.set(t, v);
    return v;
  }
  /** 8051, Keil: a call followed by its own table of cases (address, value), closed by a null address and the default one. Gives the places to go and the end of the table. */
  #caseHelpers = new Map<number, number>();
  #casesAfter(call: number, target: number, next: number, entry: number, hard: number, instrs: Map<number, Step>): { targets: number[]; end: number; esz: number } | null {
    const p = this.prog; if (p.arch.cpu === 'arm') return this.isThumb(call) ? this.#thumbCases(call, target, next, entry, hard, instrs) : null;
    if (!/^80(51|251|390)/.test(p.arch.lang) || !p.isExec(target)) return null;
    let k = this.#caseHelpers.get(target);
    if (k === undefined) {
      // The helper takes its return address as the address of the table: POP DPH, POP DPL, then ends on JMP @A+DPTR
      const d = p.read(target, 64); k = 0;
      if (d && d[0] === 0xd0 && d[1] === 0x83 && d[2] === 0xd0 && d[3] === 0x82) { const e = d.indexOf(0x73); if (e > 0) { let v = 0; for (let i = 4; i + 2 < 64; i++) if (d[i] === 0x74 && d[i + 2] === 0x93) v = Math.max(v, d[i + 1]); k = v; } }
      this.#caseHelpers.set(target, k);
    }
    if (!k) return null;
    const at = (a: number) => p.num(a, 1) * 256 + p.num(a + 1, 1);
    for (const n of [3, 4, 6]) {
      const out: number[] = []; let a = next;
      for (; out.length < 600; a += n) { const t = at(a); if (!t) break; if (!p.isExec(t)) { out.length = 0; break; } out.push(t); }
      if (!out.length || at(a)) continue;
      const other = at(a + 2); if (!p.isExec(other)) continue;
      return { targets: [...out, other], end: a + 4, esz: n };
    }
    return null;
  }

  #helpers1 = new Map<number, CaseHelper | null>();
  /** Function called in place of a table jump by Thumb-1 code, if this is one. */
  caseHelper(t: number): CaseHelper | null { let v = this.#helpers1.get(t); if (v === undefined) { v = caseHelper(this.prog, t); this.#helpers1.set(t, v); } return v; }
  #thumbCases(call: number, target: number, next: number, entry: number, hard: number, instrs: Map<number, Step>): { targets: number[]; end: number; esz: number } | null {
    const p = this.prog, c = this.caseHelper(target); if (!c) return null;
    const ok = (t: number) => p.isExec(t) && t % 2 === 0 && (t < call || t > next) && (hard === Infinity ? Math.abs(t - call) < 0x20000 : t >= entry && t < hard);
    /** Offsets read one after the other: they cannot run over the first of the places they lead to. */
    const read = (from: number, esz: number, n: number, to: (o: number, at: number) => number): number[] => { const out: number[] = []; let lo = hard; for (let i = 0; i < n; i++) { const at = from + i * esz; if (at + esz > lo) break; const t = to(p.num(at, esz), at); if (!ok(t)) { if (at + 4 > lo && t === from) break; /* filling before the first case */ return []; } if (t > at) lo = Math.min(lo, t); out.push(t); } return out; };
    let targets: number[] = [], table = next, esz = 1;
    if (c.kind === 'switch8') { const n = p.num(next, 1) + 1; table = next + 1; targets = read(table, 1, n, (o) => next + 2 * o); if (targets.length !== n) return null; }
    else {
      targets = this.#pcodeSwitch(call, entry, instrs, ok, undefined, 160, c.path);
      if (targets.length && this.#lastTable.table !== undefined) { table = this.#lastTable.table; esz = this.#lastTable.esz!; if (table < next || table > next + 3) return null; if (esz > 4) esz = 4; }
      else if (c.kind) {
        esz = c.kind.endsWith('qi') ? 1 : c.kind.endsWith('hi') ? 2 : 4; table = c.kind === 'si' ? Math.ceil(next / 4) * 4 : next;
        targets = read(table, esz, 1024, (o) => c.kind === 'si' ? table + (o | 0) : next + 2 * (c.kind === 'sqi' ? (o << 24) >> 24 : c.kind === 'shi' ? (o << 16) >> 16 : o));
      }
      if (!targets.length) return null;
    }
    if (c.name && !p.symsAt.has(c.at)) p.addSym({ addr: c.at, name: c.name, kind: 'func', size: 0, source: 'recognized' });
    const end = table + targets.length * esz; return { targets, end: end + (end % 2), esz };
  }

  /** Gets the targets of an indirect jump (switch). */
  #jumpTable(at: number, entry: number, hard: number, instrs: Map<number, Step>, via: number[] = []): number[] {
    const p = this.prog, cpu = p.arch.cpu;
    this.#lastTable = {};
    if (!via.length && cpu === 'other') { const t = this.#jumpsInline(at, instrs); if (t.length) return t; }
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
    const more = (): number[] => (bound && this.#maybeTable(this.funcs.get(entry)!, at) ? this.#pcodeSwitch(at, entry, instrs, okT, freeT, 120, via) : []);
    if (!limit && !bound && (cpu === 'x64' || cpu === 'arm64')) return [];
    const room = (t: number, esz: number) => (loose ? Math.min(512, Math.max(0, Math.floor((this.#nextRef(t) - t) / esz))) : max);
    const inB = (o: number[]) => { if (!loose) return o; const k = o.findIndex((t) => t < entry || t >= bound); return k < 0 ? o : o.slice(0, k); };
    const at_ = (t: number, esz: number) => { this.#lastTable = { table: t, esz }; };
    if (cpu !== 'x64' && cpu !== 'arm64' && cpu !== 'x16') { const o = this.#pcodeSwitch(at, entry, instrs, okT, freeT, 160, via); if (o.length || via.length) return o; }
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
      const skip = p.linkData.filter(([x, y]) => x < s.end && y > s.start);
      for (let o = 0; o + n <= s.data.length; o += n) {
        if (skip.length) { const k = skip.find(([x, y]) => s.start + o >= x && s.start + o < y); if (k) { o = Math.max(o, Math.floor((k[1] - s.start) / n) * n - n); continue; } }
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
  /** Start-up code reached by the jump of the reset vector. */
  #launch = new Set<number>();
  /** Processors whose functions have no usual first instruction. */
  #noPrologue(): boolean { const l = this.prog.arch.lang; return !!this.sleigh && this.prog.arch.cpu === 'other' && !/^(MIPS|PowerPC|RISCV|sparc|68|Xtensa|Coldfire)/i.test(l); }
  /** Images whose functions follow one another in a single instruction set, with nothing that lists them. */
  #inRow(): boolean { const p = this.prog; return !!this.sleigh && p.arch.cpu !== 'x86' && p.arch.cpu !== 'x16' && p.psize === 4 && (!!p.context.TMode || !p.thumb.size) && (p.os === 'baremetal' || p.format === 'raw'); }
  /** Uncovered code that holds together, for those processors. */
  #byFlow(opts: AnalysisOptions, sureOnly = false) {
    const p = this.prog, n = stackRegister(p.arch.lang, p.arch.compiler), r = n ? this.sleigh!.registers.get(n) : undefined, thumb = !!p.context.TMode;
    searchGaps({
      prog: p, sureOnly, align: thumb ? 2 : this.sleigh!.align ?? 1, sp: r ? { space: r.space, off: r.off, size: r.size } : null,
      step: (a) => this.step(a, thumb), lift: (a) => this.#lift(a, thumb), reset: () => this.#resetState(), isFunc: (a) => this.funcs.has(a) || this.#startSet.has(a),
      mark: (a) => { const c = this.#cov(a); return c ? c[0][c[1]] : 0; }, isData: (a) => this.#dataIn.has(a),
      add: (l) => { for (const x of l) { if (!this.funcs.has(x.a)) { this.#queue.push(x); this.#drain(opts); } } }, late: () => performance.now() > this.#deadline,
    });
  }
  /** A function occupies one stretch of these images: a jump past the start of another function leaves it, as a tail call. */
  #splitFar(opts: AnalysisOptions) {
    for (let pass = 0; pass < 6 && performance.now() < this.#deadline; pass++) {
      const sorted = [...this.funcs.keys()].sort((x, y) => x - y), redo = new Set<Func>(), fresh: number[] = [];
      const next = (a: number) => { let lo = 0, hi = sorted.length; while (lo < hi) { const m = (lo + hi) >> 1; if (sorted[m] <= a) lo = m + 1; else hi = m; } return lo < sorted.length ? sorted[lo] : Infinity; };
      for (const f of this.funcs.values()) {
        // It ran into another function, found since: read again up to there, and what it saw beyond proves nothing
        if (f.blocks.some((b) => { const s = next(b.start - 1) === f.addr ? next(b.start) : next(b.start - 1); return s < b.end; })) { redo.add(f); continue; }
        const tables = new Set(f.jumpTables.flatMap((j) => j.targets));
        for (const b of f.blocks) for (const t of b.succ) if (t > b.end && !tables.has(t) && !this.funcs.has(t) && next(b.start) <= t) { if (!this.#startSet.has(t)) { this.#start(t); fresh.push(t); } redo.add(f); }
      }
      if (!redo.size) break;
      for (const f of redo) { this.#uncover(f); this.funcs.delete(f.addr); }
      for (const t of fresh) this.#queue.push({ a: t, src: 'tail jump' });
      for (const f of redo) this.#queue.push({ a: f.addr, src: f.source });
      this.#drain(opts);
    }
  }
  /** Images without sections: the tables of functions sit between the functions. Read once the code is known, in what nothing covers. */
  #scanMixed(opts: AnalysisOptions) {
    const p = this.prog; if (p.psize !== 4 || p.ptrs.size || p.arch.cpu === 'x86' || p.arch.cpu === 'x16') return;
    const arm = p.arch.cpu === 'arm', mixed = p.segs.filter((s) => s.x && s.data.length > 64 && (s.w || p.os === 'baremetal' || p.format === 'raw' || p.segs.length === 1));
    for (let pass = 0; pass < 6 && mixed.length; pass++) {
      const found: number[] = [];
      for (const s of mixed) {
        const c = this.#cov(s.start)![0], dv = new DataView(s.data.buffer, s.data.byteOffset, s.data.length);
        for (let o = 0; o + 4 <= s.data.length; o += 4) {
          if (c[o] || c[o + 1] || c[o + 2] || c[o + 3]) continue;
          const v = dv.getUint32(o, p.arch.le); if (v < 0x200) continue;
          const a = p.bias ? p.toOff(BigInt(v)) : v, odd = a % 2 === 1; if (arm && !odd && this.#usesThumb()) continue;
          const t = arm && odd ? a - 1 : a; if (!p.isExec(t) || this.#ptrSeen.has(t) || this.funcs.has(t) || this.#covered(t) || this.#dataIn.has(t)) continue;
          if (!arm && t % Math.max(1, this.sleigh?.align ?? 1)) continue;
          this.#ptrSeen.add(t); if (arm && odd) p.thumb.add(t);
          if (this.#solid(t)) { this.xrefs.add(s.start + o, t, XK.PTR); found.push(t); } else if (arm && odd) p.thumb.delete(t);
        }
      }
      if (!found.length || performance.now() > this.#deadline) break;
      for (const t of found) if (!this.#covered(t)) { this.#queue.push({ a: t, src: 'pointer' }); this.#drain(opts); }
    }
  }
  /** Walks the uncovered code looking for prologues. */
  #scanGaps(opts: AnalysisOptions) {
    const p = this.prog, x86 = p.arch.cpu === 'x86' || p.arch.cpu === 'x64';
    for (const s of p.execSegs) {
      if (/^(?:\.plt|.*stubs)/.test(s.name)) continue;
      const c = this.#cov(s.start)![0];
      let afterPad = true;
      /** A few instructions may come before the frame; the function then starts where the previous one ends, constants included. */
      const head = (o: number): number => {
        const thumb = !!p.context.TMode, unit = Math.max(1, thumb ? 2 : this.sleigh?.align ?? 1), far = 96;
        let h = o; while (h > 0 && o - h <= far && !c[h - 1]) h -= 1;
        if (h && !c[h - 1]) return o;
        while (h % unit) h++;
        // Straight reading from there: pieces separated by returns and jumps, and who goes where. The constants that code reads are no code: reading starts again behind them
        for (let tries = 0; tries < 4; tries++) {
          for (let k = h; k < o; k += unit) if (this.#dataIn.has(s.start + k)) { h = k + 4; k = h - unit; } else if (k === h && (s.start + k) % 4 && [0xbf00, 0x46c0, 0, 1].includes(p.num(s.start + k, 2))) h = k + 2;
          if (h >= o) return o;
          const pieces: { at: number; to: number[]; falls: boolean }[] = [{ at: h, to: [], falls: false }];
          this.#resetState(); let x = s.start + h, lit = h;
          while (x < s.start + o) {
            const i = this.step(x, thumb), k = pieces[pieces.length - 1]; if (!i || !p.num(x, 2)) break;
            for (const [t, r, n] of i.refs) if (r === XK.READ && t >= s.start + h && t < s.start + o) lit = Math.max(lit, t - s.start + (n || 4));
            if ((i.flow === FLOW.COND || i.flow === FLOW.JMP) && !Number.isNaN(i.target)) k.to.push(i.target - s.start);
            x += i.len;
            if (i.flow === FLOW.JMP || i.flow === FLOW.RET || i.flow === FLOW.STOP || i.flow === FLOW.JMPI) pieces.push({ at: x - s.start, to: [], falls: false }); else k.falls = x === s.start + o;
          }
          if (lit > h) { h = lit; while (h % unit) h++; continue; }
          if (x !== s.start + o) return o;
          let at = o; for (let k = pieces.length - 1; k >= 0; k--) { const z = pieces[k]; if (z.at < at && (z.falls || z.to.some((t) => t === at || (t >= at && t <= o)))) at = z.at; }
          return at;
        }
        return o;
      };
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
          if (p.arch.cpu === 'arm') { const h = p.num(a, 2); if (this.#dataIn.has(a) || this.#dataIn.has(a - (a % 4))) { o += al; continue; } if ((w & 0xffff4000) >>> 0 === 0xe92d4000) pro = true; else if (this.#usesThumb() && (((h & 0xff00) === 0xb500 && this.#pushList(h & 255)) || (h === 0xe92d && p.num(a + 2, 2) & 0x4000))) { p.thumb.add(a); if (h === 0xe92d ? this.#plausible(a) : this.#solid(a)) pro = true; else p.thumb.delete(a); } }
          else if (/^MIPS/.test(p.arch.lang)) pro = (w & 0xffff8000) >>> 0 === 0x27bd8000 || (w & 0xffff8000) >>> 0 === 0x67bd8000;
          else if (/^PowerPC/.test(p.arch.lang)) pro = (w & 0xffff8000) >>> 0 === 0x94218000 || w >>> 0 === 0x7c0802a6;
          else if (/^RISCV/.test(p.arch.lang)) pro = (w & 0x000fffff) === 0x00010113 && !!(w & 0x80000000) || (w & 0xef83) === 0x6101 && !!(w & 0x1000) || (w & 0xff83) === 0x1101;
          else if (/^sparc/.test(p.arch.lang)) pro = (w & 0xffffe000) >>> 0 === 0x9de3a000;
          else if (/^68000|m68/.test(p.arch.lang)) pro = p.num(a, 2) === 0x4e56;
          else if (/^Xtensa/.test(p.arch.lang)) { const x = p.read(a, 3); pro = !!x && a % 4 === 0 && ((x[0] === 0x36 && (x[1] & 15) === 1 && ((x[1] >> 4) + x[2]) > 0) || (x[0] === 0x12 && x[1] === 0xc1 && x[2] >= 0x80)) && this.#solid(a); }
          else if (/^(?:tricore|V850|SuperH)/.test(p.arch.lang)) pro = false;
          if (pro && !c[o] && this.#plausible(a)) { const at = p.context.TMode || this.#inRow() ? s.start + head(o) : a; this.#queue.push({ a: at, src: 'prologue' }); this.#drain(opts); if (c[o]) continue; }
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
      if (f.thunk !== undefined && !f.name) { const t = p.symsAt.get(f.thunk); const g = this.funcs.get(f.thunk); const n = t?.name ?? g?.name; if (n) { f.name = n.startsWith('thunk_') || p.importAt.has(f.thunk) || (this.#inPlt(f.addr) && !this.#inPlt(f.thunk) && !/^sub_/.test(n)) ? n : `thunk_${n}`; } }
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
  /**
   * Share of the bytes of the executable segments that lie in a function found. Bytes that hold no code are not counted:
   * those the code reads as data (constants next to it, a word long) and its jump tables, the ranges given (an interrupt
   * table…), and runs of erased memory (16 bytes and more of 0xff or of 0x00).
   */
  /** Bytes of the segment that starts at this address that lie in a function found. */
  coveredIn(start: number): number { const c = this.#cover.get(start); let n = 0; if (c) for (let i = 0; i < c.length; i++) if (c[i]) n++; return n; }
  coverage(skip: [number, number][] = []) {
    const data = new Set<number>(), w = this.prog.psize;
    for (const t of this.#dataIn) for (let k = 0; k < w; k++) data.add(t + k);
    for (const f of this.funcs.values()) for (const j of f.jumpTables) if (j.table !== undefined && j.esz) for (let k = 0; k < j.targets.length * j.esz; k++) data.add(j.table + k);
    let code = 0, total = 0;
    for (const s of this.prog.execSegs) {
      const c = this.#cover.get(s.start), d = s.data, copy = s.w && this.prog.copies.some((x) => x.addr === s.start);
      // Memory filled by the start-up code and not taken for code: only what functions cover counts
      if (copy) { const k = this.coveredIn(s.start); code += k; total += k; continue; }
      for (let i = 0; i < d.length; i++) {
        if (c?.[i]) { code++; total++; continue; }
        const a = s.start + i;
        if (data.has(a) || skip.some(([lo, hi]) => a >= lo && a < hi)) continue;
        if (d[i] === 0xff || d[i] === 0) { let j = i; while (j < d.length && d[j] === d[i] && !c?.[j]) j++; if (j - i >= 16) { i = j - 1; continue; } }
        total++;
      }
    }
    return { code, total, percent: total ? (code * 100) / total : 100 };
  }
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
