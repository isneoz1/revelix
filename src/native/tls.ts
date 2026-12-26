// Thread-local variables of ELF programs: every thread has its own block, copied from an image in the file. Where the
// block is from the thread pointer depends on the processor; the numbers the linker or the loader writes follow from it.
import type { Elf } from '../formats/elf.ts';

export interface TlsImage {
  /** What a new block receives: place in the program, place in the block, bytes. The rest of the block is zero. */
  parts: { at: number; off: number; size: number }[];
  size: number; align: number; machine: number;
  /** Variables by name, with their place in the block. */
  vars: { name: string; off: number; size: number }[];
  /** Words the linker or the loader fills with numbers (distances from the thread pointer, modules): address → value. */
  words: Map<number, bigint>;
  /** First words of the descriptors the loader fills with a function. */ calls?: number[];
}
/** The block is below the thread pointer (x86, SPARC), or above it after a header; some processors move the pointer further, to reach more with short distances. */
interface Rule { below?: boolean; head: number; bias: number; /** What is taken off the distances given to __tls_get_addr. */ dtv: number }
const RULES: Record<number, Rule> = {
  3: { below: true, head: 0, bias: 0, dtv: 0 }, 62: { below: true, head: 0, bias: 0, dtv: 0 }, 2: { below: true, head: 0, bias: 0, dtv: 0 }, 18: { below: true, head: 0, bias: 0, dtv: 0 }, 43: { below: true, head: 0, bias: 0, dtv: 0 },
  183: { head: 16, bias: 0, dtv: 0 }, 40: { head: 8, bias: 0, dtv: 0 }, 42: { head: 8, bias: 0, dtv: 0 }, 15: { head: 8, bias: 0, dtv: 0 }, 94: { head: 8, bias: 0, dtv: 0 }, 195: { head: 8, bias: 0, dtv: 0 }, 93: { head: 8, bias: 0, dtv: 0 }, 252: { head: 8, bias: 0, dtv: 0 }, 0x9026: { head: 16, bias: 0, dtv: 0 },
  243: { head: 0, bias: 0, dtv: 0x800 }, 258: { head: 0, bias: 0, dtv: 0 }, 8: { head: 0, bias: 0x7000, dtv: 0x8000 }, 20: { head: 0, bias: 0x7000, dtv: 0x8000 }, 21: { head: 0, bias: 0x7000, dtv: 0x8000 }, 4: { head: 0, bias: 0x7000, dtv: 0x8000 },
};
/** Systems where the block is not at a fixed distance from the thread (Windows, Apple): it gets a place of its own. */
export const APART = -1;
RULES[APART] = { head: 0x4000, bias: 0, dtv: 0 };
const rule = (machine: number): Rule => RULES[machine] ?? { head: 0, bias: 0, dtv: 0 }, up = (x: number, a: number) => Math.ceil(x / a) * a;
/** Distance from the thread pointer to a place of the block. */
export function tpOffset(t: Pick<TlsImage, 'machine' | 'size' | 'align'>, off: number): number { const r = rule(t.machine), a = Math.max(1, t.align); return r.below ? off - up(t.size, a) : up(r.head, a) + off - r.bias; }
/** Distance given to __tls_get_addr for a place of the block. */
export const dtvOffset = (machine: number, off: number): number => off - rule(machine).dtv;
export const dtvBias = (machine: number): number => rule(machine).dtv;

/** Relocations of a finished program that fill a word with a number of the thread-local storage: module, distance in the
 *  block, distance from the thread pointer, or a pair of a function and what it is given (descriptor). */
const KINDS: Record<number, [module: number[], block: number[], pointer: number[], descriptor: number]> = {
  3: [[35], [36], [14, 37], 41], 62: [[16], [17], [18], 36], 183: [[1028, 184], [1029, 185], [1030, 186], 1031], 40: [[17], [18], [19], 13], 8: [[38, 40], [39, 41], [47, 48], -1], 20: [[68], [78], [73], -1], 21: [[68], [78], [73], -1],
  243: [[6, 7], [8, 9], [10, 11], 12], 258: [[6, 7], [8, 9], [10, 11], 14], 2: [[74], [76], [78], -1], 18: [[74], [76], [78], -1], 43: [[75], [77], [79], -1], 4: [[40], [41], [42], -1], 42: [[149], [150], [151], -1], 15: [[242, 243], [244, 245], [153, 216], -1],
};
/** Thread-local storage of a finished program, null when it has none. `word` reads a number of the file. */
export function programTls(e: Elf, word: (a: number) => number): TlsImage | null {
  const s = e.segments.find((x) => x.type === 7), k = KINDS[e.machine], of = (t: number): 0 | 1 | 2 | 3 | -1 => (!k ? -1 : k[0].includes(t) ? 0 : k[1].includes(t) ? 1 : k[2].includes(t) ? 2 : k[3] === t ? 3 : -1), used = e.relocs.filter((r) => of(r.type) >= 0); if (!s && !used.length) return null;
  const t: TlsImage = { parts: s?.filesz ? [{ at: s.vaddr, off: 0, size: s.filesz }] : [], size: s?.memsz ?? 0, align: Math.max(1, s?.align ?? 1), machine: e.machine, vars: [], words: new Map(), calls: [] }, seen = new Set<string>();
  for (const y of [...e.symbols, ...e.dynsyms]) if (y.type === 6 && y.shndx !== 0 && y.name && !seen.has(y.name)) { seen.add(y.name); t.vars.push({ name: y.name, off: y.value, size: y.size }); }
  // The variables of other modules (errno) get a place after the block, away from what the distances of the program count on
  const others = new Map<string, number>(), base = t.size; let extra = up(base, 64) + 64;
  const place = (sym: number, add: number): number => { const y = e.dynsyms[sym]; if (!sym || !y) return add; if (y.shndx !== 0) return y.value + add; let o = others.get(y.name); if (o === undefined) { others.set(y.name, (o = extra)); extra += Math.max(16, up(y.size, 16)); t.vars.push({ name: y.name, off: o, size: y.size }); } return o + add; };
  const P = e.is64 || e.machine === 62 ? 8 : 4;
  for (const r of used) {
    const kind = of(r.type); if (kind === 0) { t.words.set(r.off, 1n); continue; }
    const x = place(r.sym, r.addend || (kind === 3 ? 0 : word(r.off)));
    if (kind === 1) t.words.set(r.off, BigInt(dtvOffset(e.machine, x))); else if (kind === 2) t.words.set(r.off, BigInt(tpOffset(t, x))); else { t.words.set(r.off + P, BigInt(tpOffset(t, x))); t.calls!.push(r.off); }
  }
  return t;
}
