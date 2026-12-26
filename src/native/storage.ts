// The place of each argument and of the result of a function whose prototype is known, given to the decompiler one by one. The
// engine places them itself from the lists of the compiler's specification, which cannot say everything an ABI does: a number of
// 64 bits that starts at an even register and leaves out the one before it, floating-point arguments that use up general
// registers, a result in memory whose address has a register of its own, structures cut between two kinds of registers. The
// rules of the emulator (dynamic/floats.ts), checked against the real C libraries of 20 processors, say them.
import { ADDRESS, Values, type Fp, type Kind, type Piece } from '../dynamic/floats.ts';
import { convention, NONE, type Conv } from '../dynamic/convention.ts';
import type { Sleigh } from '../engines/sleigh/sleigh.ts';
import { entryReads } from './entryregs.ts';
import { strip, type CType, type FuncType, type TypeDb } from './ctypes.ts';
import type { Analysis } from './analyze.ts';

/** A value and its place, in the words of the engine (an <addr> element). */
export interface Placed { name: string; type: CType; at: string; /** On the stack: it is there for the whole function. */ stack: boolean }
export interface Layout { params: Placed[]; /** Absent: no result. */ ret?: { type: CType; at: string } }

/** Processors whose compilers always use their floating-point registers in calls. */
const ALWAYS_HARD = /^(AARCH64|sparc|PowerPC:..:64|pa-risc|x86)/i;
/** Those where the engine places the arguments well by itself, but for the values larger than a register. */
const EASY = /^(x86:LE:64|AARCH64)/i;
/** Those whose rules are known here. */
const RULED = /^(x86:LE:(?:32|64)|AARCH64|ARM|RISCV|Loongarch|MIPS|PowerPC|sparc|SuperH|pa-risc|68|Coldfire|Xtensa|Hexagon|V850|NDS32|tricore)/i;
/** Where a function that returns through an address also gives this address back. */
const GIVES_BACK = /^(x86|MIPS|sparc|68|Coldfire)/i;

/** How a value of this type is passed; null: not known here (structures and unions, but by address). */
export function kindOf(t: CType, types: TypeDb): Kind | null {
  const u = strip(t); switch (u.k) {
    case 'ptr': case 'func': case 'array': return ADDRESS; case 'enum': return { size: u.size, float: false };
    case 'base': return u.name === 'ibm128' ? { size: 16, float: true, twin: true } : { size: Math.max(1, types.size(u)), float: u.meta === 'float' }; default: return null;
  }
}

export class Storage {
  readonly #an: Analysis; readonly #conv: Conv; /** Offset of the first argument on the stack, as the engine counts it. */ readonly #stack: number; readonly #values = new Map<Fp, Values>(); #said: Fp | undefined; readonly #word: number;
  constructor(an: Analysis) { const { arch } = an.prog; this.#an = an; this.#conv = convention(arch.lang, arch.compiler); this.#stack = convention(arch.lang, arch.compiler, true).stackArg; this.#word = Math.max(1, this.#conv.ints.length ? this.#size(this.#conv.ints[0]) : an.prog.psize); }
  get #sleigh(): Sleigh { return this.#an.grammar; }
  #size(r: string): number { return this.#sleigh.registers.get(r)?.size ?? 0; }
  #rules(fp: Fp): Values { let v = this.#values.get(fp); if (!v) { const p = this.#an.prog; this.#values.set(fp, v = new Values({ lang: p.arch.lang, compiler: p.arch.compiler, os: p.os, be: !p.arch.le, conv: this.#conv, fp, psize: p.psize, has: (r) => this.#size(r) })); } return v; }
  /** Unit of floating point the calls of this program count on: what the file says, else what its functions read when they start. */
  get fp(): Fp {
    if (this.#said) return this.#said; const { arch } = this.#an.prog, given = arch.fp ?? (ALWAYS_HARD.test(arch.lang) ? 'double' : undefined); if (given) return (this.#said = given);
    const regs = this.#rules('double').registers.slice(0, 2); let hits = 0, seen = 0; if (regs.length) for (const f of this.#an.funcs.values()) { if (++seen > 6000 || hits > 2) break; if (entryReads(this.#an, f, regs)?.[0]) hits++; }
    return (this.#said = !regs.length || hits > 2 || (hits > 0 && seen < 50) ? 'double' : 'soft');
  }
  /** One place, as an <addr> element: a register or a part of one, the stack, or several of them, the most significant first. */
  #addr(l: Piece[], size: number): string | null {
    const parts = l.filter((x) => !x.copy).sort((a, b) => b.shift - a.shift), le = this.#an.prog.arch.le, one = (x: Piece): { space: string; off: bigint; size: number } | null => {
      if (x.stack !== undefined) { const c = this.#conv; return { space: 'stack', off: BigInt.asUintN(8 * (this.#sleigh.registers.get(c.sp)?.size ?? 4), BigInt(this.#stack + (c.up ? -(x.stack + x.size - Math.max(c.align, this.#an.prog.psize)) : x.stack))), size: x.size }; }
      const r = this.#sleigh.registers.get(x.reg!); if (!r || r.size < x.size) return null; const skip = (x.skip ?? 0) / 8; return { space: 'register', off: BigInt(r.off + (le ? skip : r.size - x.size - skip)), size: x.size };
    };
    if (!parts.length) return null; const p = parts.map(one); if (p.some((x) => !x)) return null; const hex = (v: bigint) => `0x${v.toString(16)}`;
    // A number kept in a wider format than its own: the engine knows it for a conversion
    if (parts.length === 1 && (parts[0].form === 'double' || parts[0].form === 'extended')) { const r = this.#sleigh.registers.get(parts[0].reg!)!, wide = parts[0].form === 'double' ? 8 : Math.min(10, r.size); return size === wide ? `<addr space="register" offset="${hex(BigInt(r.off + (le ? 0 : r.size - wide)))}" size="${wide}"/>` : `<addr space="join" logicalsize="${size}" piece1="register:${hex(BigInt(r.off + (le ? 0 : r.size - wide)))}:${wide}"/>`; }
    if (p.length === 1) return `<addr space="${p[0]!.space}" offset="${hex(p[0]!.off)}" size="${p[0]!.size}"/>`;
    return `<addr space="join" ${p.map((x, i) => `piece${i + 1}="${x!.space}:${hex(x!.off)}:${x!.size}"`).join(' ')}/>`;
  }
  /** Can the engine place the values of this prototype by itself? */
  plain(t: FuncType): boolean {
    const { lang } = this.#an.prog.arch, types = this.#an.prog.types, easy = EASY.test(lang);
    return [t.ret, ...t.params.map((p) => p.type)].every((x) => { const u = strip(x); if (u.k === 'void') return true; const k = kindOf(u, types); return !!k && (k.size <= this.#word && (easy || !k.float)); });
  }
  /** The places of the values of a function; null when the engine finds them by itself, or when they are not known here. */
  of(t: FuncType): Layout | null {
    const p = this.#an.prog, { types } = p, { lang } = p.arch; if (!RULED.test(lang) || (t.cc && !/^__(?:cdecl|stdcall)$/.test(t.cc)) || this.plain(t) || this.#conv.stackArg === NONE) return null;
    const kinds = t.params.map((x) => kindOf(x.type, types)), ret = strip(t.ret), back = ret.k === 'void' ? null : kindOf(ret, types); if (kinds.some((k) => !k) || (ret.k !== 'void' && !back)) return null;
    // (the base rules of the ARM serve every function that takes a variable number of arguments)
    const rules = this.#rules(t.plain || (t.variadic && /^ARM/.test(lang)) ? 'soft' : this.fp), hidden = !!back && rules.inMemory(back), out = rules.outAt, first = hidden && out === 'first', by = kinds.map((k) => rules.indirect(k!)), address: CType = { k: 'ptr', to: t.ret };
    const all = [...(first ? [ADDRESS] : []), ...kinds.map((k, i) => (by[i] ? ADDRESS : k!))], places = rules.place(all, t.variadic ? all.length : Infinity), params: Placed[] = [];
    const add = (name: string, type: CType, l: Piece[]): boolean => {
      // Cut between registers and the stack: two values for the engine, which looks for the arguments of a call on the stack one by one
      if (l.some((x) => x.stack !== undefined) && l.some((x) => x.reg && !x.copy)) { const top = Math.max(...l.map((x) => x.shift)); return [...l].sort((a, b) => a.shift - b.shift).every((x) => add(`${name}_${x.shift === top ? 'hi' : x.shift ? `part${x.shift / 8}` : 'lo'}`, types.base.get(x.size === 8 ? 'ulonglong' : x.size === 4 ? 'uint' : 'undefined')!, [{ ...x, shift: 0 }])); }
      const at = this.#addr(l, types.size(type)); if (at) params.push({ name, type, at, stack: l.some((x) => x.stack !== undefined) }); return !!at;
    };
    if (hidden && typeof out !== 'string' && !add('result', address, [{ ...out, size: p.psize, shift: 0 }])) return null; if (first && !add('result', address, places[0])) return null;
    for (const [i, x] of t.params.entries()) if (!add(x.name, by[i] ? { k: 'ptr', to: x.type } : x.type, places[i + (first ? 1 : 0)])) return null;
    if (!back) return { params }; if (hidden) { const l = GIVES_BACK.test(lang) ? this.#addr(rules.result(ADDRESS), p.psize) : null; return l ? { params, ret: { type: address, at: l } } : { params }; }
    const at = this.#addr(rules.result(back), types.size(ret)); return at ? { params, ret: { type: t.ret, at } } : null;
  }
}
