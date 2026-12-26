// Values in calls, integer and floating point: the place each processor and each ABI gives to every argument, to the
// result, and to the arguments of a function that takes a variable number of them. The specification of the compiler
// names registers, but neither how a single is kept in one, nor what happens when they run out, nor what an ABI without
// floating-point registers does with a double.
import type { Conv } from './convention.ts';
import { NONE } from './convention.ts';
import { fromFloat, toFloat } from './simd.ts';

/** A value with its size: a floating-point number, or an integer wider or narrower than a register. */
export interface Num { /** Bytes: 10 for the 80-bit format of the x87, 16 for quadruple precision. */ size: number; float: boolean; bits: bigint; /** Given in general registers, whatever the ABI. */ plain?: boolean; /** Integer without a sign: what fills the rest of its register on some processors. */ unsigned?: boolean; /** Two doubles whose sum is the number (long double of the PowerPC), the greater one in the upper half of the bits. */ twin?: boolean }
export type Arg = bigint | Num;
/** Size 0: one register, or one place on the stack, whatever its size. Complex: a number of two parts, whose size is that of both. */
export interface Kind { size: number; float: boolean; complex?: boolean; twin?: boolean }
export const ADDRESS: Kind = { size: 0, float: false };
/** Unit of floating point the ABI of a file counts on. */
export type Fp = 'soft' | 'single' | 'double';
/** Part of a value: a register or a place on the stack (bytes from the first argument there), and the bits it holds. */
export interface Piece { reg?: string; stack?: number; size: number; shift: number; /** A single kept with ones above it, as a double, or any number as an 80-bit one; an integer that fills its register. */ form?: 'box' | 'double' | 'extended' | 'sign'; /** Copy of a value that is already elsewhere. */ copy?: boolean; /** A number of 32 bits is extended as if it had a sign. */ always?: boolean; /** Bits of the register below this part. */ skip?: number }

/** Parts of a number in memory: the place of each from its start, its size, and the lowest of its bits. A number is in one piece, but for the pair of doubles
 *  of the PowerPC, whose greater one comes first on every machine, and for the 80-bit format of the 68000, with two empty bytes after its exponent. */
export const layout = (k: Kind, be: boolean): { at: number; size: number; shift: number }[] => k.twin ? [{ at: 0, size: 8, shift: 64 }, { at: 8, size: 8, shift: 0 }] : k.float && k.size === 10 && be ? [{ at: 0, size: 2, shift: 64 }, { at: 4, size: 8, shift: 0 }] : [{ at: 0, size: k.size, shift: 0 }];
/** Bytes from a number to the next one, in a table or in a complex number. */
export const roomOf = (k: Kind, psize: number): number => k.size === 10 ? (psize < 8 ? 12 : 16) : k.size;

export const single = (x: number): Num => ({ size: 4, float: true, bits: fromFloat(x, 4) });
export const double = (x: number): Num => ({ size: 8, float: true, bits: fromFloat(x, 8) });

/** 80-bit extended from a double, and back (rounded). */
export function extended(x: number): bigint {
  const b = fromFloat(x, 8), s = b >> 63n << 79n, e = Number(b >> 52n & 0x7ffn), f = b & 0xfffffffffffffn;
  if (e === 0x7ff) return s | 0x7fffn << 64n | 1n << 63n | f << 11n;
  if (!e) { if (!f) return s; const z = f.toString(2).length; return s | BigInt(16383 - 1074 + z - 1) << 64n | f << BigInt(64 - z); }
  return s | BigInt(e - 1023 + 16383) << 64n | 1n << 63n | f << 11n;
}
export function fromExtended(v: bigint): number {
  const s = v >> 79n & 1n ? -1 : 1, e = Number(v >> 64n & 0x7fffn), m = v & 0xffffffffffffffffn;
  if (e === 0x7fff) return m << 1n & 0xffffffffffffffffn ? NaN : s * Infinity;
  if (!m) return s * 0;
  // Nearest double, ties to even
  const p = e - 16383 - 63; let bits = m.toString(2).length, drop = bits - 53; if (p + bits - 1 < -1022) drop = Math.max(drop, -1074 - p);
  if (drop <= 0) return s * Number(m) * 2 ** p;
  if (drop > 64) return s * 0;
  const d = BigInt(drop), half = 1n << d - 1n, low = m & (1n << d) - 1n; let q = m >> d; if (low > half || low === half && q & 1n) q++;
  const k = p + drop; return s * (k < -1022 ? Number(q) * 2 ** (k + 60) * 2 ** -60 : k > 971 ? Number(q) * 2 ** (k - 60) * 2 ** 60 : Number(q) * 2 ** k);
}

type Style = 'x64' | 'win64' | 'aarch64' | 'arm' | 'riscv' | 'loong' | 'o32' | 'n64' | 'ppc32' | 'ppc64' | 'sparc64' | 'sh4' | 'hppa' | 'stack' | 'words';
/** Processors without floating-point registers for the arguments: a value of 8 bytes starts at an even register. */
const EVEN = /^(ARM|MIPS|PowerPC|tricore|Hexagon|Xtensa|NDS32|PIC-24|dsPIC)/i;
/** Processors that pass the arguments of a variable list on the stack only (the AVR: all those of such a function). */
const UNNAMED = /^(tricore|Hexagon|TI_MSP430)/i;
/** Registers of a result larger than one of them, the low part of the value first (the other way round on a big-endian processor). */
const WIDE: [RegExp, string[]][] = [
  [/^ARM/, ['r0', 'r1']], [/^MIPS/, ['v0', 'v1']], [/^PowerPC/, ['r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10']], [/^sparc/i, ['o0', 'o1']], [/^SuperH/, ['r0', 'r1']], [/^RISCV|^Loongarch/i, ['a0', 'a1']], [/^tricore/, ['d2', 'd3']], [/^Hexagon/i, ['R0', 'R1']], [/^Xtensa/i, ['a2', 'a3']],
  [/^(TI_)?MSP430/, ['R12', 'R13', 'R14', 'R15']], [/^68|^Coldfire/i, ['D0', 'D1']], [/^pa-risc/i, ['r28', 'r29']], [/^x86:LE:32/, ['EAX', 'EDX']], [/^x86:LE:16/, ['AX', 'DX']], [/^avr32/, ['R10', 'R11']], [/^NDS32/, ['a0', 'a1']], [/^x86:LE:64/, ['RAX', 'RDX']], [/^AARCH64/, ['x0', 'x1']], [/^(PIC-24|dsPIC)/, ['W0', 'W1', 'W2', 'W3']], [/^V850/, ['r10', 'r11']],
];

/** Processors of 64 bits whose ABI says what the upper half of a register holds. */
const FILLED = /^(RISCV:..:64|MIPS:..:64|Loongarch:..:64|sparc:BE:64|PowerPC:..:64)/i;

export class Values {
  readonly style: Style; readonly soft: boolean; /** Largest number the floating-point registers of the ABI take. */ readonly flen: number;
  readonly #conv: Conv; readonly #lang: string; readonly #be: boolean; readonly #os: string; readonly #has: (reg: string) => number; readonly #word: number; readonly #dataWord: number;
  /** `has`: size of a register of the processor, 0 when it has none of that name. */
  constructor(o: { lang: string; compiler: string; os: string; be: boolean; conv: Conv; fp: Fp; has: (reg: string) => number; psize: number }) {
    const l = o.lang; this.#conv = o.conv; this.#lang = l; this.#be = o.be; this.#os = o.os; this.#has = o.has; this.soft = o.fp === 'soft'; this.flen = o.fp === 'single' ? 4 : 8;
    this.#word = (o.conv.ints.length && o.has(o.conv.ints[0])) || Math.max(o.conv.align, o.psize); this.#dataWord = Math.max(o.conv.align, o.psize);
    this.style = /^x86:LE:64:(?!compat32)/.test(l) ? (/win/i.test(o.compiler) || o.os === 'windows' || o.os === 'efi' ? 'win64' : 'x64') : /^x86|^68|^Coldfire/i.test(l) ? 'stack'
      : this.soft ? 'words' : /^AARCH64/.test(l) ? 'aarch64' : /^ARM/.test(l) ? 'arm' : /^RISCV/.test(l) ? 'riscv' : /^Loongarch/i.test(l) ? 'loong'
      : /^MIPS/.test(l) ? (this.#word === 8 && !/o32|o64/.test(o.compiler) ? 'n64' : 'o32') : /^PowerPC:..:64/.test(l) ? 'ppc64' : /^PowerPC/.test(l) ? 'ppc32' : /^sparc:BE:64/.test(l) ? 'sparc64' : /^SuperH4|^SuperH:BE:32:SH-2A/.test(l) ? 'sh4' : /^pa-risc/i.test(l) ? 'hppa' : 'words';
  }
  /** Registers that receive floating-point arguments. */
  get registers(): string[] {
    const n = (k: number, f: (i: number) => string) => Array.from({ length: k }, (_, i) => f(i)).filter((x) => this.#has(x));
    switch (this.style) {
      case 'x64': return n(8, (i) => `XMM${i}`); case 'win64': return n(4, (i) => `XMM${i}`); case 'aarch64': return n(8, (i) => `q${i}`); case 'arm': return n(8, (i) => `d${i}`); case 'riscv': case 'loong': return n(8, (i) => `fa${i}`);
      case 'o32': return this.#has('f12_13') ? ['f12_13', 'f14_15'] : ['f12', 'f14']; case 'n64': return n(8, (i) => `f${12 + i}`); case 'ppc32': return n(8, (i) => `f${1 + i}`); case 'ppc64': return n(13, (i) => `f${1 + i}`);
      case 'sparc64': return n(16, (i) => `fd${2 * i}`); case 'sh4': return n(8, (i) => `fr${4 + i}`); case 'hppa': return n(4, (i) => `fr${4 + i}`); default: return [];
    }
  }
  /** Bytes the arguments take on the stack, for the last call to `place`. */
  room = 0;
  /** Places of the arguments, one list for each. From `fixed` on, they are those of a variable list. */
  place(kinds: readonly Kind[], fixed = Infinity): Piece[][] {
    const c = this.#conv, W = this.#word, ints = c.ints, S = this.#dataWord, be = this.#be, style = this.style, out: Piece[][] = [], F = this.registers;
    let g = 0, f = 0, v = 0, top = 0, spilled = false; const used = new Set<number>();
    const push = (size: number, align = S): number => { top = Math.ceil(top / align) * align; const at = top; top += Math.max(S, Math.ceil(size / S) * S); return at; };
    // On the stack, a value smaller than its slot is at its start, or at its end on a big-endian processor
    const stacked = (size: number, align = S): Piece[] => { const slot = Math.max(S, size), at = push(size, align); return [{ stack: at + (be && size < slot ? slot - size : 0), size, shift: 0 }]; };
    /** In registers for integers, word after word; what is left goes on the stack. */
    const words = (size: number, even: boolean, split: boolean): Piece[] => {
      const n = Math.ceil(size / W); if (even && n > 1 && g % 2) g++;
      if (g >= ints.length || (!split && g + n > ints.length)) { if (n > 1 || !split) g = ints.length; return stacked(size, n > 1 && even ? size : S); }
      const r: Piece[] = [], high = be || /^avr8/.test(this.#lang);
      for (let i = 0; i < n; i++) { const shift = 8 * W * (high ? n - 1 - i : i), z = Math.min(W, size); if (g < ints.length) r.push({ reg: ints[g++], size: z, shift }); else r.push({ stack: push(W), size: z, shift }); }
      return r;
    };
    kinds.forEach((k, i) => {
      const more = i >= fixed, { float } = k, size = k.size || (style === 'stack' && !ints.length ? S : g < ints.length ? W : S), place = (): Piece[] => {
        if (more && UNNAMED.test(this.#lang) || Number.isFinite(fixed) && /^avr8/.test(this.#lang)) return stacked(size);
        switch (style) {
          case 'x64': return float && size !== 10 ? (f < F.length ? [{ reg: F[f++], size, shift: 0 }] : stacked(size, Math.max(S, size))) : float ? stacked(16, 16).map((x) => ({ ...x, size: 10 })) : g + Math.ceil(size / W) > ints.length ? stacked(size, Math.max(S, Math.min(16, size))) : words(size, false, false);
          case 'win64': { if (i < 4) { const at: Piece = { reg: ints[i], size: Math.min(size, 8), shift: 0 }; g = i + 1; return float ? [{ reg: F[i], size, shift: 0 }, ...(more ? [{ ...at, copy: true }] : [])] : [at]; } return stacked(size); }
          case 'aarch64': {
            const apple = /^(macos|ios)$/.test(this.#os);
            if (more && apple) return stacked(size, 8);
            if (float && !(more && this.#os === 'windows')) { if (f < F.length) return [{ reg: F[f++], size, shift: 0 }]; if (!apple) return stacked(size); top = Math.ceil(top / size) * size; const at = top; top += size; return [{ stack: at, size, shift: 0 }]; }
            return words(size, true, false);
          }
          case 'arm': {
            // (a function with a variable list takes all its arguments that way, its named ones too)
            if (!float || Number.isFinite(fixed)) return words(size, true, false);
            // Singles fill the holes left by the doubles; once one is on the stack, all of them are
            const n = size / 4; if (!spilled) for (let q = 0; q + n <= 16; q += n) if (!Array.from({ length: n }, (_, j) => used.has(q + j)).some(Boolean)) { for (let j = 0; j < n; j++) used.add(q + j); return [{ reg: n === 1 ? `s${q}` : `d${q / 2}`, size, shift: 0 }]; }
            spilled = true; return stacked(size, size);
          }
          case 'riscv': case 'loong': return float && !more && size <= this.flen && f < F.length ? [{ reg: F[f++], size, shift: 0, form: style === 'riscv' && size === 4 ? 'box' : undefined }] : words(size, more, true);
          case 'o32': {
            // The words of the arguments are counted, whatever takes them; the first two go to the floating-point registers when nothing came before
            const n = Math.max(1, Math.ceil(size / 4)); if (n > 1 && g % 2) g++; const at = g; g += n;
            if (float && !more && f === i && f < 2) { f++; const r = F[f - 1]; return [{ reg: size === 4 && r.includes('_') ? r.split('_')[0] : r, size, shift: 0 }]; }
            return Array.from({ length: n }, (_, j): Piece => { const shift = 32 * (be ? n - 1 - j : j), z = Math.min(4, size); return at + j < 4 ? { reg: ints[at + j], size: z, shift } : { stack: 4 * (at + j - 4) + (be ? 4 - z : 0), size: z, shift }; });
          }
          case 'n64': { if (size === 16) { if (g % 2) g++; const at = g; g += 2; if (at < 8) return [0, 1].map((j): Piece => ({ reg: (float && !more ? F : ints)[at + j], size: 8, shift: 64 * (be ? 1 - j : j) })); top = Math.max(top, 8 * (at - 8)); return stacked(16, 16); } const at = g++; if (at < 8) return [float && !more ? { reg: F[at], size, shift: 0 } : { reg: ints[at], size, shift: 0 }]; top = Math.max(top, 8 * (at - 8)); return stacked(size); }
          case 'ppc32': {
            // Quadruple precision is in a vector register, a pair of doubles in two registers
            if (!float) return words(size, size === 8, false); if (size === 16 && !k.twin) return v < 12 ? [{ reg: `vs${34 + v++}`, size, shift: 0 }] : stacked(16, 16);
            if (k.twin) { if (f + 2 <= F.length) { f += 2; return [{ reg: F[f - 2], size: 8, shift: 64 }, { reg: F[f - 1], size: 8, shift: 0 }]; } f = F.length; return stacked(16, 8); }
            if (f < F.length) return [{ reg: F[f++], size, shift: 0, form: size === 4 ? 'double' : undefined }]; return stacked(size, size); }
          case 'ppc64': {
            // Each argument takes the place of a general register too, which a variable list reads
            if (size === 16 && !float) { const at = g; g += 2; return [0, 1].map((j): Piece => { const shift = 64 * (be ? 1 - j : j); if (at + j >= ints.length) top = Math.max(top, 8 * (at + j - ints.length + 1)); return at + j < ints.length ? { reg: ints[at + j], size: 8, shift } : { stack: 8 * (at + j - ints.length), size: 8, shift }; }); }
            if (size === 16 && !k.twin) {
              if (g % 2) g++; const at = g; g += 2; const own = at < ints.length ? [0, 1].map((j): Piece => ({ reg: ints[at + j], size: 8, shift: 64 * (be ? 1 - j : j) })) : [{ stack: 8 * (at - ints.length), size: 16, shift: 0 }]; if (at >= ints.length) top = Math.max(top, 8 * (at - ints.length + 2));
              return v < 12 && !more ? [{ reg: `vs${34 + v++}`, size, shift: 0 }] : own;
            }
            // Each double of a pair is passed as a double
            return (k.twin ? [64, 0] : [0]).flatMap((shift): Piece[] => {
              const z = Math.min(8, size), at = g++, own: Piece = at < ints.length ? { reg: ints[at], size: z, shift } : { stack: 8 * (at - ints.length) + (be ? 8 - z : 0), size: z, shift };
              if (at >= ints.length) top = Math.max(top, 8 * (at - ints.length + 1));
              return float && f < F.length ? [{ reg: F[f++], size: z, shift, form: size === 4 ? 'double' : undefined }, ...(more ? [{ ...own, copy: true }] : [])] : [own];
            });
          }
          case 'sparc64': {
            if (size === 16) { if (float && g % 2) g++; const at = g; g += 2; if (float && at < 15) return [0, 1].map((j): Piece => ({ reg: `fd${2 * (at + j)}`, size: 8, shift: 64 * (1 - j) })); return [0, 1].map((j): Piece => { if (at + j >= ints.length) top = Math.max(top, 8 * (at + j - ints.length + 1)); return at + j < ints.length ? { reg: ints[at + j], size: 8, shift: 64 * (1 - j) } : { stack: 8 * (at + j - ints.length), size: 8, shift: 64 * (1 - j) }; }); }
            const at = g++; if (float && !more && at < 16) return [{ reg: size === 4 ? `fs${2 * at + 1}` : `fd${2 * at}`, size, shift: 0 }];
            if (at < ints.length) return [{ reg: ints[at], size, shift: 0 }]; top = Math.max(top, 8 * (at - ints.length + 1)); return [{ stack: 8 * (at - ints.length) + 8 - Math.min(8, size), size, shift: 0 }];
          }
          case 'sh4': { if (!float) return words(size, false, true); if (size === 8 && f % 2) f++; if (f + size / 4 > F.length) { f = F.length; return stacked(size); } const at = f; f += size / 4; return [{ reg: size === 8 ? `dr${4 + at}` : `fr${4 + (be ? at : at ^ 1)}`, size, shift: 0 }]; }
          case 'hppa': {
            const n = Math.max(1, Math.ceil(size / 4)); if (n > 1 && g % 2) g++; const at = g; g += n;
            if (at + n > 4) { top = Math.max(top, 4 * (at - 4 + n)); return [{ stack: 4 * (at - 4), size, shift: 0 }]; }
            if (float && !more) return [{ reg: n === 1 ? `fr${4 + at}L` : `fr${5 + at}`, size, shift: 0 }];
            // The upper word is in the register with the lower number, which comes second
            return Array.from({ length: n }, (_, j): Piece => ({ reg: ints[at + j], size: Math.min(4, size), shift: 32 * j }));
          }
          case 'stack': return ints.length && !float && g < ints.length && size <= W ? [{ reg: ints[g++], size, shift: 0 }] : stacked(size === 10 ? 12 : size, size === 16 && /^x86/.test(this.#lang) ? 16 : S);
          default: {
            // Old rules of the ARM and those of Apple's 32-bit ARM do not align the values of 8 bytes, and split them
            const plain = /^ARM/.test(this.#lang) && (this.#os === 'ios' || this.#os === 'macos');
            return words(size, EVEN.test(this.#lang) && !plain, /^(sparc|SuperH|RISCV|Loongarch)/i.test(this.#lang) || plain);
          }
        }
      };
      let l = place(); if (l.length === 1 && l[0].stack !== undefined && float) l = layout(k, be).map((x) => (x.size === size ? l[0] : { stack: l[0].stack! + x.at, size: x.size, shift: x.shift }));
      if (!float && k.size && k.size < W && FILLED.test(this.#lang)) for (const x of l) if (x.reg) { x.form = 'sign'; x.always = !/^(sparc|PowerPC)/i.test(this.#lang); } out.push(l);
    });
    if (style === 'o32') top = Math.max(top, 4 * (g - 4));
    this.room = c.stackArg === NONE ? 0 : top;
    return out;
  }
  /** Given by its address, in the place of an integer: what does not fit in one register (Windows on x86-64) or in two (RISC-V and LoongArch of 32 bits, SPARC of 32 bits). */
  indirect(k: Kind): boolean {
    if (!k.size) return false; if (this.style === 'win64') return ![1, 2, 4, 8].includes(k.size);
    return /^(RISCV|Loongarch)/i.test(this.#lang) ? k.size > 2 * this.#word : /^sparc/i.test(this.#lang) && this.style !== 'sparc64' ? k.size > 8 : false;
  }
  /** A result the caller makes room for. */
  inMemory(k: Kind): boolean {
    if (k.complex) return this.pair(k.size / 2, k.twin) === 'memory'; if (this.style === 'win64') return k.float && k.size > 8;
    return this.style === 'stack' && /^x86/.test(this.#lang) ? k.size > (k.float ? 10 : 8) : this.indirect(k);
  }
  /** Where the caller writes the address of that room: before the arguments, or in a place of its own (a register, or bytes from the stack pointer). */
  get outAt(): 'first' | { reg: string } | { stack: number } {
    const l = this.#lang; return /^AARCH64/.test(l) ? { reg: 'x8' } : /^pa-risc/i.test(l) ? { reg: 'r28' } : /^68|^Coldfire/i.test(l) ? { reg: this.#os === 'baremetal' ? 'A0' : 'A1' } : /^SuperH/.test(l) ? { reg: 'r2' } : /^tricore/.test(l) ? { reg: 'a4' } : /^sparc/i.test(l) && this.style !== 'sparc64' ? { stack: 64 } : 'first';
  }
  /** Places of the two parts of a complex result, of `size` bytes each: pieces of registers for each; 'memory' when the caller makes
   *  room for them; null when this ABI is not known. */
  pair(size: number, twin = false): [Piece[], Piece[]] | 'memory' | null {
    const W = this.#word, lang = this.#lang, one = (reg: string, form?: Piece['form'], shift = 0): Piece[] => [{ reg, size, shift, form }], c = this.#conv, be = this.#be;
    // Both parts together, as one number of the general registers
    const joined = (): [Piece[], Piece[]] => { const l = this.result({ size: 2 * size, float: false }), part = (k: number): Piece[] => { const from = 8 * size * (be ? 1 - k : k); return l.flatMap((x): Piece[] => { const lo = Math.max(from, x.shift), hi = Math.min(from + 8 * size, x.shift + 8 * x.size); return hi > lo ? [{ reg: x.reg, size: (hi - lo) / 8, shift: lo - from, skip: lo - x.shift }] : []; }); }; return [part(0), part(1)]; };
    switch (this.style) {
      case 'x64': return size === 16 ? 'memory' : size === 10 ? [one('ST0', 'extended'), one('ST1', 'extended')] : size === 8 ? [one('XMM0'), one('XMM1')] : [one('XMM0'), [{ reg: 'XMM0', size, shift: 0, skip: 8 * size }]];
      case 'win64': return size > 4 ? 'memory' : joined(); case 'aarch64': return [one('q0'), one('q1')]; case 'arm': return size === 4 ? [one('s0'), one('s1')] : [one('d0'), one('d1')];
      case 'riscv': return size === 16 ? 'memory' : [one('fa0', size === 4 ? 'box' : undefined), one('fa1', size === 4 ? 'box' : undefined)]; case 'loong': return size === 16 ? 'memory' : [one('fa0'), one('fa1')];
      case 'n64': return size === 16 ? 'memory' : [one('f0'), one('f2')]; case 'o32': return size === 8 && this.#has('f0_1') ? [one('f0_1'), one('f2_3')] : [one('f0'), one('f2')];
      case 'ppc32': return size === 16 && !twin ? [one('vs34'), one('vs35')] : joined(); case 'ppc64': if (twin) return [['f1', 'f2'], ['f3', 'f4']].map((l) => l.map((reg, i): Piece => ({ reg, size: 8, shift: 64 * (1 - i) }))) as [Piece[], Piece[]]; return size === 16 ? [one('vs34'), one('vs35')] : [one('f1', size === 4 ? 'double' : undefined), one('f2', size === 4 ? 'double' : undefined)]; case 'sparc64': return size === 16 ? [['fd0', 'fd2'], ['fd4', 'fd6']].map((l) => l.map((reg, i): Piece => ({ reg, size: 8, shift: 64 * (1 - i) }))) as [Piece[], Piece[]] : size === 4 ? [one('fs0'), one('fs1')] : [one('fd0'), one('fd2')];
      case 'sh4': return size === 4 ? [one('fr0'), one('fr1')] : size === 8 ? [one('dr0'), one('dr2')] : null;
      case 'stack': return /^x86/.test(lang) ? (size === 2 && this.#has('XMM0') ? [one('XMM0'), [{ reg: 'XMM0', size, shift: 0, skip: 16 }]] : size <= 4 ? joined() : 'memory') : 'memory';
      case 'hppa': if (size > 4) return 'memory'; // falls through
      default: return /^ARM/.test(lang) ? (size <= 2 ? joined() : 'memory') : 2 * size <= 2 * W && c.ret ? joined() : null;
    }
  }
  /** Places of a result. */
  result(k: Kind): Piece[] {
    const { size, float } = k, c = this.#conv, one = (reg: string, form?: Piece['form']): Piece[] => [{ reg, size, shift: 0, form }];
    if (float) switch (this.style) {
      case 'x64': case 'win64': return size === 10 ? one('ST0', 'extended') : one('XMM0'); case 'aarch64': return one('q0'); case 'arm': return one(size === 4 ? 's0' : 'd0');
      case 'riscv': if (size <= this.flen) return one('fa0', size === 4 ? 'box' : undefined); break; case 'loong': if (size <= this.flen) return one('fa0'); break;
      case 'o32': return one(size === 8 && this.#has('f0_1') ? 'f0_1' : 'f0'); case 'n64': return size === 16 ? ['f0', 'f2'].map((reg, j) => ({ reg, size: 8, shift: 64 * (this.#be ? 1 - j : j) })) : one('f0'); case 'ppc64': case 'ppc32': if (k.twin) return [{ reg: 'f1', size: 8, shift: 64 }, { reg: 'f2', size: 8, shift: 0 }]; if (size === 16) return one('vs34'); return one('f1', size === 4 ? 'double' : undefined);
      case 'sparc64': return size === 16 ? ['fd0', 'fd2'].map((reg, j) => ({ reg, size: 8, shift: 64 * (1 - j) })) : one(size === 4 ? 'fs0' : 'fd0'); case 'sh4': return one(size === 4 ? 'fr0' : 'dr0'); case 'hppa': return one(size === 4 ? 'fr4L' : 'fr4');
      case 'stack': { if (size === 2 && /^x86/.test(this.#lang) && this.#has('XMM0')) return one('XMM0'); const r = /^x86/.test(this.#lang) ? 'ST0' : 'FP0'; if (this.#has(r) && !(this.soft && r === 'FP0')) return one(r, 'extended'); break; }
      default: if (/^sparc/i.test(this.#lang)) return one(size === 4 ? 'fs0' : 'fd0');
    }
    if (this.style === 'win64' && size === 16) return one('XMM0');
    if (/^avr8/.test(this.#lang)) return ['R25R24', 'R23R22', 'R21R20', 'R19R18'].slice(0, Math.ceil(size / 2)).map((reg, i, l) => ({ reg, size: 2, shift: 16 * (l.length - 1 - i) }));
    const W = (c.ret && this.#has(c.ret)) || this.#word, n = Math.ceil(size / W); if (n <= 1) return c.ret ? one(c.ret) : [];
    const l = WIDE.find(([re]) => re.test(this.#lang))?.[1].slice(0, n) ?? []; return l.length < n || l.some((x) => !this.#has(x)) ? [] : l.map((reg, i) => ({ reg, size: W, shift: 8 * W * (this.#be ? n - 1 - i : i) }));
  }
}

/** Content of a register for a piece of a value. */
export function encode(v: Num, p: Piece): bigint {
  // The upper half of a register says the sign of a number of 32 bits, even without one (RISC-V, MIPS, LoongArch), or continues it (PowerPC, SPARC)
  if (p.form === 'sign') return BigInt.asUintN(64, v.unsigned && p.size < 8 && !p.always ? BigInt.asUintN(8 * v.size, v.bits) : v.size === 4 || !v.unsigned ? BigInt.asIntN(8 * v.size, v.bits) : v.bits);
  if (p.form === 'box') return v.bits | 0xffffffffn << 32n;
  if (p.form === 'double') return fromFloat(toFloat(v.bits, 4), 8);
  if (p.form === 'extended') return v.size === 10 ? v.bits : extended(toFloat(v.bits, v.size));
  return v.bits >> BigInt(p.shift) & (1n << BigInt(8 * p.size)) - 1n;
}
/** The piece of a value a register or a place of the stack holds. */
export function decode(raw: bigint, p: Piece, size: number): bigint {
  if (p.form === 'double') return fromFloat(toFloat(raw & 0xffffffffffffffffn, 8), 4);
  if (p.form === 'sign') return raw & (1n << BigInt(8 * p.size)) - 1n;
  if (p.form === 'extended') return size === 10 ? raw : fromFloat(fromExtended(raw), size);
  // A single that is not kept with ones above it is no number
  if (p.form === 'box') return raw >> 32n === 0xffffffffn ? raw & 0xffffffffn : 0x7fc00000n;
  return (raw & (1n << BigInt(8 * p.size)) - 1n) << BigInt(p.shift);
}
