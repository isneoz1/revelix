// 32-bit x86: the convention of each function of a program, read from its code. There is not one ABI there: a function may leave
// its arguments on the stack or remove them, and take some in registers (Windows: ECX and EDX for __fastcall, ECX for the object
// of a method; GCC: EAX, EDX and ECX for the functions a file keeps for itself; programs optimized at link time: any register).
// The decompiler has to know it for every function called: a wrong number of bytes left on the stack spoils all that follows the
// call, and an argument in a register that it does not expect is lost.
import { OP } from '../engines/sleigh/sla.ts';
import type { Varnode } from '../engines/sleigh/sleigh.ts';
import { removed } from '../dynamic/cleanup.ts';
import { demangle } from './demangle.ts';
import type { Analysis, Func } from './analyze.ts';
import type { Stand } from './inline.ts';

/** Registers that may carry an argument, a bit for each. */
export const ECX = 1, EDX = 2, EAX = 4, EBX = 8, ESI = 16, EDI = 32;
const REGS = ['ECX', 'EDX', 'EAX', 'EBX', 'ESI', 'EDI'], LOST = ECX | EDX | EAX, ALL = 63, /** By their number in the instructions. */ BY = [EAX, ECX, EDX, EBX, 0, 0, ESI, EDI];
export interface Taken { /** Registers it reads before it writes anything in them. */ regs: number; /** Bytes of arguments it removes from the stack when it ends; undefined: not known. */ pops?: number }

/** An instruction of a prologue: `mov edi,edi`, `push`, `mov ebp,esp`, `sub esp,n`, `and esp,-16`, `mov eax,n` (for a helper), `endbr32`. */
const opens = (d: Uint8Array): boolean => { const w = (d[0] << 8) | d[1]; return (d[0] >= 0x50 && d[0] <= 0x57) || d[0] === 0x68 || d[0] === 0x6a || d[0] === 0xb8 || w === 0x8bff || w === 0x8bec || w === 0x89e5 || w === 0x83ec || w === 0x81ec || w === 0x83e4 || w === 0xf30f; };
/** An instruction that names a register without using what it holds: `xor r,r`, `sbb r,r`, `or r,-1`, `and r,0`, `mov r,r`, `lea r,[r+0]`. */
const idle = (d: Uint8Array): boolean => {
  const c = d[0], m = d[1], same = m >> 6 === 3 && ((m >> 3) & 7) === (m & 7); if (same && ((c & 0xc4) === 0 && [0x18, 0x28, 0x30].includes(c & 0x38) || c === 0x8b || c === 0x89)) return true;
  if (c === 0x83 && m >> 6 === 3) return (((m >> 3) & 7) === 1 && d[2] === 0xff) || (((m >> 3) & 7) === 4 && d[2] === 0); if (c === 0x0d) return d[1] === 0xff && d[2] === 0xff && d[3] === 0xff && d[4] === 0xff;
  return c === 0x8d && ((m >> 3) & 7) === (m & 7) && ((m >> 6 === 1 && d[2] === 0) || (m >> 6 === 2 && !d[2] && !d[3] && !d[4] && !d[5]));
};

export class Conv32 {
  readonly #an: Analysis; readonly #stand: (a: number) => Stand | null; readonly #regs = new Map<number, number>(); readonly #pops = new Map<number, number | undefined>(); #off: number[] | undefined;
  constructor(an: Analysis, /** What stands for the calls of a helper without a convention (inline.ts). */ stand: (a: number) => Stand | null) { this.#an = an; this.#stand = stand; }
  of(f: Func): Taken { return { regs: this.regs(f), pops: this.pops(f.addr) }; }

  /** Bytes a function removes from the stack besides its return address. */
  pops(a: number, depth = 0): number | undefined {
    const an = this.#an, p = an.prog, im = p.importAt.get(a); if (im) return p.os === 'windows' ? removed(p, im.name) : 0; if (this.#pops.has(a)) return this.#pops.get(a); this.#pops.set(a, undefined);
    const f = an.funcs.get(a); if (!f || depth > 12) return undefined; const seen = new Set<number>(), say = (v: number | undefined): void => { if (v !== undefined) seen.add(v); };
    if (f.thunk !== undefined) say(this.pops(f.thunk, depth + 1));
    else {
      for (const b of f.blocks) if (!b.succ.length) { const last = this.#last(b.start, b.end), d = last === null ? null : p.read(last, 4), o = d?.[0] === 0xf2 || d?.[0] === 0xf3 ? 1 : 0; if (d?.[o] === 0xc3) say(0); else if (d?.[o] === 0xc2) say(d[o + 1] | (d[o + 2] << 8)); }
      if (!seen.size && !f.noreturn) for (const t of f.tail) say(this.pops(t, depth + 1));
    }
    const r = seen.size === 1 ? [...seen][0] : undefined; this.#pops.set(a, r); return r;
  }
  #last(start: number, end: number): number | null { for (let a = start; a < end;) { const s = this.#an.step(a); if (!s?.len) return null; if (a + s.len >= end) return a; a += s.len; } return null; }

  /** Registers an imported function takes, by its decorated name. */
  #imported(name: string): number { const d = /^@[^@?]+@(\d+)$/.exec(name); if (d) return Number(d[1]) >= 8 ? ECX | EDX : Number(d[1]) ? ECX : 0; const m = name[0] === '?' ? /\b__(thiscall|fastcall)\b/.exec(demangle(name) ?? '') : null; return !m ? 0 : m[1] === 'thiscall' ? ECX : ECX | EDX; }
  #called(a: number, depth: number): number { const { prog: p, funcs } = this.#an, im = p.importAt.get(a), g = funcs.get(a); if (im || !g) return im ? this.#imported(im.name) : 0; const r = g.thunk !== undefined ? this.#called(g.thunk, depth + 1) : this.regs(g, depth + 1);
    // (a function that stops the program may write down every register: they are no arguments)
    return this.#an.noreturn(a) ? r & LOST : r;
  }

  /** Registers a function reads at its entry, itself or through what it calls. */
  regs(f: Func, depth = 0): number {
    const had = this.#regs.get(f.addr); if (had !== undefined) return had; this.#regs.set(f.addr, 0); if (depth > 40 || f.isImport) return 0;
    const an = this.#an, p = an.prog, s = an.grammar, off = (this.#off ??= REGS.map((n) => s.registers.get(n)!.off)), blocks = new Map(f.blocks.map((b) => [b.start, b])), calls = new Map(f.calls.map((c) => [c.site, c])), dead = new Map<number, number>([[f.addr, 0]]), todo = [f.addr]; let used = 0, dumped = 0;
    const bit = (v: Varnode): number => { if (v.space !== s.registerSpace) return 0; const o = Number(v.off); for (let i = 0; i < 6; i++) if (o < off[i] + 4 && o + v.size > off[i]) return 1 << i; return 0; };
    for (let n = 0; todo.length && n < 6000;) {
      const b = blocks.get(todo.pop()!); if (!b) continue; let k = dead.get(b.start)!, start = b.start === f.addr, run: number[] = [];
      /** Registers pushed one after the other. At the start they are saved, or make room for a variable; those pushed right before a call are its arguments. */
      const settle = (call: boolean): void => { const from = start ? Math.max(...run.map((r, i) => (r & ~LOST ? i : -1)), -1) + 1 : 0; if (call || !start) for (const r of run.slice(from)) used |= r & LOST; run = []; };
      for (let a = b.start; a < b.end && (used | k) !== ALL; n++) {
        const st = an.step(a), d = p.read(a, 8), c = calls.get(a), at = a; if (!st?.len || !d) break; a += st.len;
        if (d[0] >= 0x50 && d[0] <= 0x57) { run.push(BY[d[0] - 0x50] & ~k); continue; } if (d[0] === 0x68 || d[0] === 0x6a) { run.push(0); continue; }
        const stand = c && this.#stand(c.target);
        if (c && stand) { run = []; k |= stand.quiet ? this.#thunk(c.target) : EAX; continue; }
        settle(!!c); if (start && !opens(d)) start = false;
        if (c) { if (c.target >= 0) used |= this.#called(c.target, depth) & ~k; if (c.ind) for (const o of an.lifted(at)?.ops ?? []) for (const v of o.in) used |= bit(v) & ~k; k |= LOST; if (c.tail) k = ALL; continue; }
        const l = an.lifted(at); if (!l) break; const names = idle(d), cpuid = d[0] === 0x0f && d[1] === 0xa2, dump = (d[0] === 0x89 && (d[1] & 0xc7) === 5) || d[0] === 0xa3;
        if (dump) dumped |= (d[0] === 0xa3 ? EAX : BY[(d[1] >> 3) & 7]) & ~k;
        for (const o of l.ops) { if (!names && !dump) for (const v of o.in) used |= bit(v) & ~k & (cpuid ? EAX : ALL); if (o.out) k |= bit(o.out); if (o.op === OP.CALL || o.op === OP.CALLIND) k |= LOST; }
      }
      if (!b.succ.length) for (const t of f.tail) if ([...an.xrefs.fromRange(b.start, b.end)].some((x) => x.to === t)) used |= this.#called(t, depth) & ~k;
      for (const t of b.succ) { const q = dead.get(t); if (q === undefined) { dead.set(t, k); todo.push(t); } else if (q & ~k) { dead.set(t, q & k); todo.push(t); } }
    }
    // (four registers or more written as they are in fixed places: a report on the state of the processor, not arguments)
    let many = 0; for (let v = dumped; v; v &= v - 1) many++; if (many < 4) used |= dumped; this.#regs.set(f.addr, used); return used;
  }
  /** The register in which `get_pc_thunk` gives the address of the code. */
  #thunk(a: number): number { const d = this.#an.prog.read(a, 2); return d?.[0] === 0x8b ? BY[(d[1] >> 3) & 7] : 0; }
}
