// What the dynamic loader does with an ELF file, processor by processor: meaning of the relocations, slots of the
// imported functions, entries of the procedure linkage table, global table of the MIPS, function descriptors.
import type { Elf, ElfSymbol } from '../formats/elf.ts';

/** Kinds of relocations: address of a symbol, address inside the image, slot filled with a symbol, address given by a function of the program (IFUNC). */
interface Kinds { abs: number[]; rel: number[]; glob: number[]; indirect?: number[] }
const SPARC: Kinds = { abs: [3, 23, 32, 54], rel: [22], glob: [20, 21], indirect: [249, 248] }, V850: Kinds = { abs: [], rel: [], glob: [] };
const KINDS: Record<number, Kinds> = {
  3: { abs: [1], rel: [8], glob: [6, 7], indirect: [42] }, 62: { abs: [1, 10], rel: [8, 38], glob: [6, 7], indirect: [37] },
  183: { abs: [257, 1], rel: [1027, 183], glob: [1025, 1026, 181, 182], indirect: [1032, 188] }, 40: { abs: [2], rel: [23], glob: [21, 22], indirect: [160] },
  8: { abs: [2, 3, 18], rel: [3], glob: [51, 127] }, 20: { abs: [1], rel: [22], glob: [20, 21], indirect: [248] }, 21: { abs: [38], rel: [22], glob: [20, 21], indirect: [247, 248] },
  243: { abs: [1, 2], rel: [3], glob: [5], indirect: [58] }, 258: { abs: [1, 2], rel: [3], glob: [5], indirect: [12] },
  2: SPARC, 18: SPARC, 43: SPARC, 4: { abs: [1], rel: [22], glob: [20, 21] }, 42: { abs: [1], rel: [165], glob: [163, 164] },
  // PA-RISC: function pointers (65) and descriptors of two words (129)
  15: { abs: [1, 65, 80, 129], rel: [], glob: [] }, 22: { abs: [4, 22], rel: [12], glob: [10, 11], indirect: [61] }, 0x9026: { abs: [1, 2], rel: [27], glob: [25, 26] },
  94: { abs: [1], rel: [5], glob: [3, 4] }, 164: { abs: [6], rel: [35], glob: [33, 34] }, 167: { abs: [20], rel: [42], glob: [40, 41] },
  92: { abs: [1], rel: [21], glob: [19, 20] }, 189: { abs: [1], rel: [16], glob: [17, 18] }, 195: { abs: [4], rel: [56], glob: [54, 55] }, 252: { abs: [1], rel: [9], glob: [11, 12] }, 87: V850, 36: V850,
};
export type RelocKind = 'abs' | 'rel' | 'glob' | 'indirect' | 'other';
export function relocKind(machine: number, type: number, sym: number): RelocKind {
  const k = KINDS[machine]; if (!k) return 'other';
  if (k.indirect?.includes(type)) return 'indirect';
  if (k.rel.includes(type) && (!sym || !k.abs.includes(type))) return 'rel';
  // Without a symbol, an absolute address is the one of the image
  if (k.abs.includes(type)) return sym ? 'abs' : 'rel';
  return k.glob.includes(type) ? 'glob' : 'other';
}
/** Descriptor of a function (address and base register) instead of its address in a jump slot. */
export const descriptorSlots = (e: Elf): boolean => e.machine === 15 || e.machine === 21 && (e.flags & 3) < 2 && !e.le;

/** Bytes before the first entry of the PLT and bytes of an entry. */
const LAYOUT: Record<number, [number, number][]> = {
  3: [[16, 16]], 62: [[16, 16]], 183: [[32, 16], [32, 24]], 8: [[32, 16], [32, 12], [24, 12], [32, 20]], 243: [[32, 16]], 258: [[32, 16]], 4: [[20, 20], [24, 24]], 42: [[28, 28], [28, 24], [24, 24], [28, 16], [0, 28]],
  22: [[32, 32]], 0x9026: [[36, 4], [32, 12]], 167: [[20, 16], [24, 24], [24, 16]], 164: [[28, 16], [32, 16]], 92: [[20, 20], [16, 16]], 189: [[16, 16]], 195: [[24, 16], [32, 16]], 252: [[16, 16]],
};
/** Entries of the PLT, when its size matches the layout of the processor exactly: a name is never guessed. `own`: the address of the function, when it is one of the same file. */
export function pltByOrder(e: Elf): { addr: number; name: string; own?: number }[] {
  const s = e.sections.find((x) => x.name === '.plt' && x.flags & 4 && x.type === 1), slots = e.relocs.filter((r) => r.plt); if (!s || !slots.length) return [];
  const fit = (LAYOUT[e.machine] ?? []).find(([h, n]) => h + n * slots.length === s.size); if (!fit) return [];
  return slots.map((r, i) => ({ addr: s.addr + fit[0] + i * fit[1], name: r.symName, ...(imported(e.dynsyms[r.sym]) ? {} : { own: e.dynsyms[r.sym]?.value ?? 0 }) })).filter((x) => x.name && x.own !== 0);
}
export const imported = (s: ElfSymbol | undefined): boolean => !!s && s.shndx === 0 && !!s.name;

/** Global offset table of the MIPS: no relocation describes it, its order follows the one of the symbols. Slots by symbol. */
export function mipsGot(e: Elf): { slots: { addr: number; sym: ElfSymbol }[]; stubs: { addr: number; name: string }[] } {
  const at = (t: number) => e.dynamic.find((d) => d.tag === t)?.value, got = at(3), local = at(0x7000000a), total = at(0x70000011), first = at(0x70000013), P = e.is64 ? 8 : 4;
  const slots: { addr: number; sym: ElfSymbol }[] = [], stubs: { addr: number; name: string }[] = []; if (e.machine !== 8 || got === undefined || local === undefined || total === undefined || first === undefined) return { slots, stubs };
  for (let i = first; i < Math.min(total, e.dynsyms.length); i++) slots.push({ addr: got + (local + i - first) * P, sym: e.dynsyms[i] });
  // An imported function that is only called has the address of its lazy stub
  const zone = e.sections.find((s) => s.name === '.MIPS.stubs'); for (const s of e.dynsyms) if (imported(s) && s.value && (!zone || s.value >= zone.addr && s.value < zone.addr + zone.size)) stubs.push({ addr: s.value, name: s.name });
  return { slots, stubs };
}
