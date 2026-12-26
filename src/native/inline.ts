// Helpers that work on the registers and the stack of their caller: the frames of exception handling and the stack probes of
// Visual C++, the "where am I" of position-independent code on 32-bit x86, the routines that save and restore registers in code
// optimized for size (PowerPC, RISC-V, V850), the pieces of code that LLVM takes out of several functions. They have no calling
// convention. Taken for an ordinary call, one of them leaves the rest of its caller without a frame, saved registers or
// constants. So the decompiler gets, in place of the call, the instructions of the helper, or a short description of their
// effect when they only build the frame (a "call fixup" of the compiler's specification, engines/sleigh/fixspec.ts).
//
// They are known by their name, by their exact code, by their use (the size of the frame, taken from the stack pointer right
// after the call), or by what they do: a function that ends with the stack pointer moved, that changes a register it should
// keep, or that reads one nobody gave it.
import { OP } from '../engines/sleigh/sla.ts';
import { fixups, keeps } from '../engines/sleigh/fixspec.ts';
import type { Sleigh, Varnode } from '../engines/sleigh/sleigh.ts';
import { convention, NONE } from '../dynamic/convention.ts';
import { pcThunkReg } from './pic32.ts';
import { XK, type Analysis } from './analyze.ts';

/** What the decompiler puts in place of a call. */
export interface Stand {
  /** Name of a description in the compiler's specification; absent: the instructions of the helper themselves. */ inject?: string;
  /** What the helper is for, in a few words. */ about?: string; /** Nothing worth saying: it only reads the address of the code. */ quiet?: boolean;
  /** Jumps that are its return, through a register of its own. */ returns?: number[];
}

const FRAME = 'frame with exception handling', END = 'end of the frame with exception handling', PROBE = 'stack probe', SAVES = 'saves or restores registers', PIECE = 'a piece of code taken out of several functions';
const bytes = (t: string): number[] => t.split(' ').map((x) => (x === '..' ? -1 : parseInt(x, 16)));
const like = (d: Uint8Array | null | undefined, t: number[]): boolean => !!d && d.length >= t.length && t.every((b, i) => b < 0 || b === d[i]);

/** Helpers of Visual C++ on 32-bit x86, by their first bytes (the same in thousands of system libraries). */
const CODE32: { id: string; code: number[] }[] = [
  ['alloca_probe', '51 8d 4c 24 04 2b c8 1b c0 f7 d0 23 c8 8b c4 25 00 f0 ff ff'],
  ['alloca_probe', '51 8d 4c 24 08 2b c8 83 e1 0f 03 c1 1b c9 0b c1 59 e9'],
  ['alloca_probe', '51 8d 4c 24 08 2b c8 83 e1 07 03 c1 1b c9 0b c1 59 e9'],
  ['alloca_probe', '3d 00 10 00 00 73 0e f7 d8 03 c4 83 c0 04 85 00 94 8b 00 50 c3'],
  ['alloca_probe', '51 3d 00 10 00 00 8d 4c 24 08 72 14 81 e9 00 10 00 00 2d 00 10 00 00 85 01'],
  ['SEH_prolog4', '68 .. .. .. .. 64 ff 35 00 00 00 00 8b 44 24 10 89 6c 24 10 8d 6c 24 10 2b e0 53 56 57 a1'],
  ['SEH_prolog', '68 .. .. .. .. 64 a1 00 00 00 00 50 8b 44 24 10 89 6c 24 10 8d 6c 24 10 2b e0 53 56 57 8b 45 f8 89 65 e8 50 8b 45 fc'],
  ['EH_prolog3', '50 64 ff 35 00 00 00 00 8d 44 24 0c 2b 64 24 0c 53 56 57 89 28 8b e8 a1'],
  ['EH_prolog', '6a ff 50 64 a1 00 00 00 00 50 8b 44 24 0c 64 89 25 00 00 00 00 89 6c 24 0c 8d 6c 24 0c 50 c3'],
  ['EH_epilog3', '8b 4d f4 64 89 0d 00 00 00 00 59 5f 5f 5e 5b 8b e5 5d 51'],
  ['EH_epilog3', '8b 4d f0 64 89 0d 00 00 00 00 59 5f 5f 5e 5b 8b e5 5d 51'],
  ['EH_epilog3', '8b 4d f0 64 89 0d 00 00 00 00 59 5f 5e 5b c9 51 c3'],
  // (with a check of the cookie first, then a jump to the plain one)
  ...['f0', 'ec', 'e4'].flatMap((o) => [['EH_epilog3', `8b 4d ${o} 33 cd e8 .. .. .. .. e9`], ['EH_epilog3', `8b 4d ${o} 33 cd f2 e8 .. .. .. .. f2 e9`]]),
  ['__RTC_CheckEsp', '75 01 c3 55 8b ec'],
  // cmp ecx,[cookie]; jne; ret; jmp to the report
  ...['75 01 c3 e9', '75 03 c2 00 00 e9', '75 02 f3 c3 e9', '75 09 f7 c1 00 00 ff ff', 'f2 75 02 f2 c3 f2 e9'].map((t) => ['cookie_check', `3b 0d .. .. .. .. ${t}`]),
].map(([id, code]) => ({ id, code: bytes(code) }));
/** The same on 64 bits: cmp rcx,[cookie]; jne; rol rcx,16; test cx,0xffff. */
const CODE64: { id: string; code: number[] }[] = ['75 .. 48 c1 c1 10 66 f7 c1 ff ff', 'f2 75 .. 48 c1 c1 10 66 f7 c1 ff ff', '75 01 c3 48 83 ec 28 e8'].map((t) => ({ id: 'cookie_check', code: bytes(`48 3b 0d .. .. .. .. ${t}`) }));

/** What each description is for. */
const ABOUT: [RegExp, string][] = [[/^S?EH_prolog/, FRAME], [/^S?EH_epilog/, END], [/probe/, PROBE], [/cookie/, 'check of the stack cookie'], [/^guard_check/, 'check of the target of a call'], [/^guard_dispatch/, 'call through a check'], [/^(fentry|mcount)$/, 'call for tracing'], [/^__RTC/, 'check of the stack pointer']];
const about = (id: string): string | undefined => ABOUT.find(([re]) => re.test(id))?.[1];

/** The instruction that takes the size of the frame from the stack pointer, right after the call of a stack probe. */
const TAKES: [RegExp, number[][]][] = [
  [/^x86:LE:64/, [bytes('48 2b e0'), bytes('48 29 c4')]], [/^x86:LE:32/, [bytes('2b e0'), bytes('29 c4')]],
  [/^AARCH64/, [bytes('ff 73 2f cb'), bytes('ff 63 29 cb')]], [/^ARM/, [bytes('ad eb 04 0d')]],
];

/** Processors whose compilers call pieces of code without a convention, the registers an ordinary function never reads at its beginning, and those with a role
 *  that any function may read or set. (Not the condition flags: many instructions take the carry only to give it back, and no compiler hands flags over in a call.) */
const ODD: {
  lang: RegExp; free: RegExp; role: RegExp; /** Registers in which a function may give a result. */ gives: RegExp;
  /** Register of the return address of the helpers themselves. */ link?: string; /** Kept registers, where the specification is wrong. */ kept?: RegExp;
  /** Register for the address of a result in memory: a function writes there, it does not read. */ out?: string;
  /** The frame of the caller holds nothing for the function besides its arguments. */ bare?: boolean;
}[] = [
  { lang: /^AARCH64/, free: /^x(?:9|1[0-7])$/, role: /^(?:x18|x29|x30|sp|pc)$/, gives: /^(?:x[01]|[qz][0-3])$/, out: 'x8', bare: true },
  { lang: /^ARM/, free: /^$/, role: /^(?:sp|lr|r9|pc)$/, gives: /^(?:r[01]|d[0-3])$/, bare: true },
  { lang: /^RISCV/, free: /^t[1-6]$/, role: /^(?:gp|tp|sp|ra)$/, gives: /^(?:f?a[01]|v8)$/, link: 't0', bare: true },
  { lang: /^PowerPC/, free: /^r(?:0|11)$/, role: /^(?:r1|r2|r2Save|r13|LR)$/, gives: /^(?:r[34]|f[1-8]|vs[1-8]|vs34)$/ },
  { lang: /^V850/, free: /^$/, role: /^(?:sp|gp|tp|ep|lp|r1)$/, gives: /^r1[01]$/, link: 'r10' },
  { lang: /^TI_MSP430/, free: /^$/, role: /^(?:SP|SR|PC|R3)$/, gives: /^R1[2-5]$/, kept: /^R(?:[4-9]|10)$/ },
];
/** Swift gives the object, the error and the context of a method in registers that a C function keeps. */
const SWIFT = /^x2[012]$/;
/** Functions that change the context of the program: they are called as such. */
const CONTEXT = /^_*(?:sig)?(?:set|long)jmp|^_*(?:get|set|swap|make)context|^_*start|switch_to|^swtch|restore_regs|^\$s/;

/** What the walk knows of a value: what a register held at the entry, plus a constant (`reg` null: a constant), or where it was loaded from (`at`: how far from that register). */
interface Val { reg: string | null; k: bigint; from?: string; at?: bigint }
type Role = 'stack' | 'link' | 'kept' | 'given' | 'free' | 'out' | 'other';
interface Reg { name: string; size: number; role: Role }
/** What straight code does with the registers of its caller. */
interface Walk {
  /** Registers whose value it uses or hands over although nobody gave it. */ used: Set<string>;
  /** Registers it changes although it should have saved them. */ broken: Set<string>;
  /** Its end is not that of an ordinary function. */ end: Stand | null; returns: number[];
  /** Registers it changes although no function gives a result there. */ out: number[];
  /** It has no effect and no result an ordinary function could have: it only prepares registers, or the frame of its caller. */ idle: boolean;
}

export class Helpers {
  readonly #an: Analysis; readonly #spec: string; readonly #ids: Map<string, string>; readonly #known = new Map<number, Stand | null>();
  constructor(an: Analysis, spec: string) { this.#an = an; this.#spec = spec; this.#ids = fixups(spec); }

  /** An imported helper (ntoskrnl gives `__chkstk` to the drivers): by its name only. */
  imported(name: string): Stand | null {
    const n = name.replace(/^_imp__?/, '').replace(/@\d+$/, ''), id = [n, `_${n}`, n.replace(/^_/, '')].map((x) => this.#ids.get(x)).find(Boolean); return id ? { inject: id, about: about(id), ...(id.startsWith('get_pc_thunk') ? { quiet: true } : {}) } : null;
  }
  /** What stands for a call of this function; null: the call itself, it is an ordinary function. */
  of(a: number, name: string): Stand | null {
    let r = this.#known.get(a); if (r !== undefined) return r; this.#known.set(a, null);
    try { r = this.#named(a, name) ?? this.#coded(a) ?? this.#used(a) ?? this.#odd(a, name); } catch { r = null; /* unreadable code: an ordinary function */ }
    this.#known.set(a, r); return r;
  }
  #named(a: number, name: string): Stand | null { for (const n of [name, ...this.#an.prog.aliases(a)]) { const r = this.imported(n); if (r) return r; } return null; }
  /** By its code, on x86. */
  #coded(a: number): Stand | null {
    const p = this.#an.prog; if (!/^x86:LE:(?:32|64)/.test(p.arch.lang)) return null;
    // (programs linked for incremental builds call a table of jumps)
    for (let i = 0; i < 3 && p.read(a, 1)?.[0] === 0xe9; i++) a += 5 + (p.num(a + 1, 4) | 0);
    const d = p.read(a, 48), wide = p.arch.bits === 64; if (!wide && pcThunkReg(d) >= 0) return { quiet: true }; const has = new Set(this.#ids.values()), m = (wide ? CODE64 : CODE32).find((x) => has.has(x.id) && like(d, x.code)); return m ? { inject: m.id, about: about(m.id) } : null;
  }
  /** A stack probe, by what follows its calls. */
  #used(a: number): Stand | null {
    const an = this.#an, takes = TAKES.find(([re]) => re.test(an.prog.arch.lang))?.[1]; if (!takes || ![...this.#ids.values()].includes('probe_only')) return null; let n = 0;
    for (const x of an.xrefs.toRange(a)) if (x.kind === XK.CALL) { const l = an.step(x.from, an.isThumb(an.containing(x.from)?.addr ?? x.from))?.len ?? 5; if (takes.some((t) => like(an.prog.read(x.from + l, t.length), t))) return { inject: 'probe_only', about: PROBE }; if (++n > 8) break; }
    return null;
  }

  #sleigh: Sleigh | null = null; #roles: Map<number, Reg> | null | undefined; #sp = 0; #at = new Map<string, number>(); #kind: (typeof ODD)[number] | null = null; #args: number[] = []; #ret = -1; #gives: [number, number][] = [];
  /** The part each register has in a call, by its place; null where nothing of the kind is known. */
  #table(): Map<number, Reg> | null {
    if (this.#roles !== undefined) return this.#roles; this.#roles = null; const { arch } = this.#an.prog, odd = ODD.find((x) => x.lang.test(arch.lang)), c = convention(arch.lang, arch.compiler); if (!odd || c.stackArg === NONE) return null;
    const s = (this.#sleigh = this.#an.grammar), t = new Map<number, Reg>(), kept = new Set(keeps(this.#spec)), word = s.registers.get(c.sp)?.size ?? 4, keep = (n: string) => (odd.kept ? odd.kept.test(n) : kept.has(n));
    for (const r of s.registers.values()) {
      if (r.space !== s.registerSpace) continue; const free = odd.free.test(r.name); if (r.size !== word && !free && !(r.size > word && keep(r.name))) continue;
      const role: Role = r.name === c.sp ? 'stack' : r.name === c.ra.reg ? 'link' : odd.role.test(r.name) ? 'other' : r.name === odd.out ? 'out' : free ? 'free' : keep(r.name) ? 'kept' : 'given'; if (role === 'stack') this.#sp = r.off;
      const old = t.get(r.off); if (!old || (old.role === 'given' && role !== 'given')) t.set(r.off, { name: r.name, size: r.size, role });
    }
    if ([...t.values()].filter((x) => x.role === 'kept').length < 3) return null; const place = (n: string) => s.registers.get(n)?.off ?? -1;
    this.#at = new Map([...t].map(([off, r]) => [r.name, off])); this.#kind = odd; this.#gives = [...s.registers.values()].filter((r) => r.space === s.registerSpace && odd.gives.test(r.name)).map((r) => [r.off, r.off + r.size]); this.#args = c.ints.map(place).filter((k) => t.has(k)); this.#ret = place(c.ret); return (this.#roles = t);
  }

  #own?: Set<string>;
  /** Registers with a role of their own in this program: the goroutine of Go, the thread of ART and Dart, the stack of GHC, the heap of OCaml… Many of its
   *  functions use or change them without a word. (Only functions with branches count: a piece of code taken out of others has none.) */
  #owned(): Set<string> {
    if (this.#own) return this.#own; this.#own = new Set(); const all = this.#an.list.filter((f) => f.blocks.length > 1 && !f.isImport), step = Math.max(1, Math.floor(all.length / 400)), count = new Map<string, number>(); let n = 0;
    for (let i = 0; i < all.length; i += step) { n++; const w = this.#walk(all[i].addr, true); if (w) for (const r of new Set([...w.used, ...w.broken])) count.set(r, (count.get(r) ?? 0) + 1); }
    for (const [r, k] of count) if (k >= 8 && k > n * 0.04) this.#own.add(r); return this.#own;
  }

  /** Straight code that breaks the convention. */
  #odd(a: number, name: string): Stand | null {
    const p = this.#an.prog, f = this.#an.funcs.get(a), table = f && f.insns <= 60 && a !== p.entry && !CONTEXT.test(name) ? this.#table() : null; if (!table) return null;
    // (a function that has a name of its own needs more than registers left with a value: hand-written code does that)
    const nameless = /^(?:sub_|OUTLINED_FUNCTION_|L)\w*\d/.test(name), w = this.#walk(a, false); if (!w) return null;
    const swift = p.format.startsWith('Mach-O') || name.startsWith('$s'), used = [...w.used].filter((r) => !(swift && SWIFT.test(r)) && (nameless || !/^(?:stack|out)$/.test(table.get(this.#at.get(r)!)?.role ?? '')));
    if (!w.end && !used.length && !w.returns.length && !(nameless && (w.idle || (this.#kind!.bare && w.out.length && this.#readAfter(a, w.out))))) return null;
    const own = this.#owned(); if (own.size > 3 || (!w.returns.length && (w.end ? [...w.broken] : used).some((r) => own.has(r)))) return null;
    return { ...(w.end ?? (w.returns.length ? {} : { about: PIECE })), ...(w.returns.length ? { returns: w.returns } : {}) };
  }
  /** Do its callers read, right behind a call, registers that this function changes and that no ordinary one gives back? */
  #readAfter(a: number, out: number[]): boolean {
    const an = this.#an, table = this.#table()!, s = this.#sleigh!; let n = 0;
    for (const x of an.xrefs.toRange(a)) {
      if (x.kind !== XK.CALL) continue; if (++n > 8) break; const thumb = an.isThumb(an.containing(x.from)?.addr ?? x.from), left = new Set(out); let pc = x.from + (an.lifted(x.from, thumb)?.len ?? 4);
      for (let k = 0, more = true; k < 16 && more && left.size; k++) {
        const l = an.lifted(pc, thumb); if (!l) break; pc += l.len;
        for (const o of l.ops) {
          // (a register combined with itself: a zero, or no operation at all)
          const same = (o.op === OP.INT_XOR || o.op === OP.INT_OR || o.op === OP.INT_AND) && (o.in[1].space === 0 ? !o.in[1].off : o.in[0].space === o.in[1].space && o.in[0].off === o.in[1].off);
          if (!same) for (const v of o.in) if (v.space === s.registerSpace) for (const r of left) if (Number(v.off) < r + table.get(r)!.size && Number(v.off) + v.size > r) return true;
          if (o.op >= OP.BRANCH && o.op <= OP.RETURN && o.op !== OP.CALLOTHER) { more = false; break; }
          if (o.out && o.out.space === s.registerSpace) for (const r of [...left]) if (Number(o.out.off) < r + table.get(r)!.size && Number(o.out.off) + o.out.size > r) left.delete(r);
        }
      }
    }
    return false;
  }

  /** Follows code without a condition from its beginning to its end. `first`: only up to its first call. Null: nothing can be said. */
  #walk(a: number, first: boolean): Walk | null {
    const an = this.#an, p = an.prog, table = this.#table(); if (!table) return null; const s = this.#sleigh!, thumb = an.isThumb(a), role = (r: string | null | undefined): Role | undefined => (r ? table.get(this.#at.get(r)!)?.role : undefined);
    const now = new Map<number, Val | null>(), temps = new Map<string, Val | null>(), mem = new Map<string, Val | null>(), saved = new Set<string>(), left = new Set<string>(), used = new Set<string>(), broken = new Set<string>(), returns: number[] = [], frame = new Set<string>(), context = new Set<string>(); let effect = false, gave = false, pc = a;
    const partial = (): Walk => ({ used, broken, end: null, returns, out: [], idle: false });
    /** The register that holds these bytes. */
    const holder = (v: Varnode) => { const o = Number(v.off); for (let k = o; k > o - 16 && k >= 0; k--) { const r = table.get(k); if (r && k + r.size >= o + v.size) return { off: k, r }; } return null; };
    const alien = (r: Role | undefined) => r === 'free' || r === 'kept';
    /** The value of a register that nobody gave to this function is put to use. */
    const use = (v: Val | null | undefined): void => { if (v?.reg && alien(role(v.reg))) used.add(v.reg); };
    /** It is handed over to somebody else, in a register for that purpose; so is an address in the frame of the caller. */
    const hand = (l: number[]): void => { for (const k of l) { const v = now.get(k); if (v?.reg && !v.from && ((!saved.has(v.reg) && alien(role(v.reg))) || (role(v.reg) === 'stack' && v.k >= 0n))) used.add(v.reg); } };
    /** The address of the result in memory is read from, or computed with. */
    const look = (v: Val | null | undefined): void => { if (v?.reg && role(v.reg) === 'out') used.add(v.reg); };
    const read = (v: Varnode): Val | null => {
      if (v.space === 0) return { reg: null, k: BigInt.asIntN(8 * v.size, v.off) }; if (v.space !== s.registerSpace) return temps.get(`${v.space}:${v.off}:${v.size}`) ?? null;
      const h = holder(v); if (!h) return null; const x = now.has(h.off) ? now.get(h.off)! : { reg: h.r.name, k: 0n }; if (h.off === Number(v.off) && h.r.size === v.size) return x; use(x); return null;
    };
    const change = (k: number, r: Reg, x: Val | null): void => { if (r.role === 'kept' && !saved.has(r.name) && !(x?.reg === r.name && !x.from && x.k === 0n)) broken.add(r.name); now.set(k, x); };
    const write = (v: Varnode, x: Val | null): void => {
      if (v.space === s.registerSpace && this.#gives.some(([p0, p1]) => Number(v.off) < p1 && Number(v.off) + v.size > p0)) gave = true;
      if (v.space !== s.registerSpace) { temps.set(`${v.space}:${v.off}:${v.size}`, x); return; } const o = Number(v.off), h = holder(v); if (h && h.off === o && h.r.size === v.size) { change(o, h.r, x); return; }
      for (const [k, r] of table) if (k < o + v.size && k + r.size > o) change(k, r, null);
    };
    const wide = 8 * (table.get(this.#sp)?.size ?? 4), place = (q: Val) => `${q.reg}:${BigInt.asIntN(wide, q.k)}`, zero = (v: Val | null | undefined) => !!v && !v.reg && !v.from && v.k === 0n;
    /** The state of the registers at the end. `back`: what a return takes off the stack; null: the return address comes from elsewhere on the stack. */
    const finish = (back: bigint | null): Walk | null => {
      const of = (r: Role) => [...now].filter(([k]) => table.get(k)!.role === r).map(([k, v]) => ({ name: table.get(k)!.name, v })), moved = of('stack')[0], changed = of('kept').filter((x) => !(x.v && x.v.reg === x.name && x.v.k === 0n && !x.v.from)); let end: Stand | null = null;
      // (setjmp, longjmp, the switch to another thread: many registers kept in, or taken from, a structure that was given; the stack pointer too)
      if (context.size > 3 || changed.filter((x) => role(x.v?.from) === 'given').length > 3 || (moved && (!moved.v || role(moved.v.from) === 'given'))) return null; for (const r of context) used.add(r);
      if (back === null || (moved && (moved.v!.from || moved.v!.reg !== moved.name || moved.v!.k !== back)) || [...left].some((r) => !now.has(this.#at.get(r)!))) end = { about: SAVES };
      else if (changed.length) end = { about: changed.some((x) => role(x.v?.from) === 'stack') ? SAVES : PIECE };
      const out = [...now].filter(([k, v]) => ['given', 'free', 'out'].includes(table.get(k)!.role) && !(v && v.reg === table.get(k)!.name && !v.from && v.k === 0n) && !this.#gives.some(([p0, p1]) => k >= p0 && k < p1)).map(([k]) => k);
      return { used, broken, end, returns, out, idle: !effect && !gave && out.length > 0 };
    };
    for (let n = 0; n < 64; n++) {
      const l = an.lifted(pc, thumb); if (!l) return null; let next = pc + l.len;
      for (const o of l.ops) {
        if (o.op === OP.CBRANCH) return partial(); if (o.op === OP.CALLOTHER) effect = true;
        if (o.op === OP.CALL || o.op === OP.CALLIND) {
          hand(this.#args); effect = true; frame.clear(); if (first) return partial(); const t = o.op === OP.CALL ? p.toOff(o.in[0].off) : -1; if ((t >= 0 && an.noreturn(t)) || an.containing(next) !== an.containing(pc)) return partial(); if (t >= 0 && this.of(t, an.funcs.get(t)?.name ?? '')) return null;
          for (const [k, r] of table) if (r.role === 'given' || r.role === 'free' || r.role === 'out' || r.role === 'link') now.set(k, null); continue;
        }
        if (o.op === OP.BRANCH) {
          if (o.in[0].space !== s.codeSpace.index) return null; const t = p.toOff(o.in[0].off); if (!p.isExec(t)) return null;
          // (a jump to another function: an end; into the middle of one, as the entries of the same routine do: the code goes on there)
          if (an.funcs.has(t) && t !== a) { hand(this.#args); effect = true; return this.of(t, an.funcs.get(t)!.name) ? null : finish(0n); } next = t; break;
        }
        const i = o.op === OP.LOAD || o.op === OP.STORE ? [null, ...o.in.slice(1).map(read)] : o.in.map(read); let v: Val | null = null;
        if (o.op === OP.RETURN) { if (this.#ret >= 0) hand([this.#ret]); if (frame.size) used.add(table.get(this.#sp)!.name); return finish(i[0]?.from && role(i[0].from) === 'stack' && this.#stacked ? (i[0].at === 0n ? BigInt(o.in[0].size) : null) : 0n); }
        if (o.op === OP.BRANCHIND) {
          // (a jump to an address that was loaded or given: a call at the end; to one that was computed: a switch)
          const r = i[0]?.reg; if (!i[0] || (!i[0].from && (!r || i[0].k !== 0n))) return partial(); if (i[0].from || (role(r) !== 'link' && r !== this.#kind!.link)) { use(i[0]); hand(this.#args); effect = true; return finish(0n); }
          if (role(r) !== 'link') returns.push(pc); return finish(0n);
        }
        if (o.op === OP.COPY) v = i[0]!;
        else if (o.op === OP.LOAD) { const q = i[1]; use(q); if (q) { const k = place(q); if (!mem.has(k)) look(q); frame.delete(k); v = mem.has(k) ? mem.get(k)! : { reg: null, k: 0n, from: q.reg ?? 'memory', at: q.k }; } }
        else if (o.op === OP.STORE) {
          const q = i[1], x = i[2]; use(q); if (q) mem.set(place(q), x ?? null);
          // (into the frame of the caller, for the caller to find)
          if (this.#kind!.bare && role(q?.reg) === 'stack' && q!.k >= 0n && !q!.from) { if (!(x?.reg && !x.from && x.k === 0n && role(x.reg) === 'kept')) frame.add(place(q!)); } else effect = true;
          // (into something it was given: the context of a thread, of setjmp)
          if (x?.reg && x.k === 0n && !x.from && role(x.reg) === 'kept') { if (role(q?.reg) === 'given') context.add(x.reg); saved.add(x.reg); if (!(role(q?.reg) === 'stack' && q!.k < 0n)) left.add(x.reg); } else if (role(x?.reg) !== 'free') use(x);
        } else if ((o.op === OP.INT_ADD || o.op === OP.INT_SUB) && i[0] && i[1] && !i[0].from && !i[1].from && (!i[1].reg || (o.op === OP.INT_ADD && !i[0].reg))) v = { reg: i[0].reg ?? i[1].reg, k: BigInt.asIntN(wide, o.op === OP.INT_ADD ? i[0].k + i[1].k : i[0].k - i[1].k) };
        else if (o.op === OP.INT_NEGATE && i[0] && !i[0].reg && !i[0].from) v = { reg: null, k: ~i[0].k };
        else if (o.op === OP.INT_LEFT && i[0] && i[1] && !i[0].reg && !i[0].from && !i[1].reg && !i[1].from) v = { reg: null, k: BigInt.asIntN(wide, i[0].k << (i[1].k & 63n)) };
        // (ori r0,r0,0: no operation)
        else if ((o.op === OP.INT_OR || o.op === OP.INT_XOR) && zero(i[1])) v = i[0];
        // (the pointer rounded to a multiple of 16, or its last bits looked at)
        else if (o.op === OP.INT_AND && role(i[0]?.reg) === 'stack') v = null;
        // (a return address without its last bits)
        else if (o.op === OP.INT_AND && i[0]?.reg && !i[0].from && i[1] && !i[1].reg && !i[1].from && (i[1].k === -2n || i[1].k === -4n)) v = i[0];
        else for (const x of i) { use(x); look(x); }
        if (o.out) write(o.out, v);
      }
      pc = next;
    }
    return null;
  }
  /** The return address is on the stack. */
  get #stacked(): boolean { const { arch } = this.#an.prog, c = convention(arch.lang, arch.compiler); return !c.ra.reg; }
}
