// Register names the processor specifications give to fixed addresses. They serve the processors whose chips are not in
// the table of chips.ts: TriCore, 8051, M16C, HC08, Z180, PIC… Each variant of a processor counts as a chip.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { enginesDir } from '../util/paths.ts';
import { language, languages } from '../engines/sleigh/languages.ts';
import { Sleigh } from '../engines/sleigh/sleigh.ts';
import type { Chip, Peripheral, Register } from './chips.ts';

export interface SpecChip { id: string; title: string; /** Registers by address space; '' is the main one. */ spaces: Map<string, Chip>; /** Interrupt vectors by address. */ entries: Map<number, string>; size: number }
const cache = new Map<string, SpecChip | null>();

/** Peripherals made of the names that share a prefix: STM0_TIM0 is register TIM0 of STM0. */
function group(l: { name: string; at: number; size: number }[]): Peripheral[] {
  const by = new Map<string, typeof l>(), plain: typeof l = []; for (const r of l) { const i = r.name.indexOf('_'), k = i > 0 ? r.name.slice(0, i) : ''; if (k) { const g = by.get(k); if (g) g.push(r); else by.set(k, [r]); } else plain.push(r); }
  const out: Peripheral[] = [], put = (name: string, g: typeof l) => { if (!g.length) return; const base = Math.min(...g.map((r) => r.at)), end = Math.max(...g.map((r) => r.at + r.size)); out.push({ name, base, size: end - base, registers: g.map((r): Register => ({ name: name ? r.name.slice(name.length + 1) : r.name, off: r.at - base, size: r.size, fields: [] })).sort((a, b) => a.off - b.off) }); };
  for (const [k, g] of by) if (g.length >= 3) put(k, g); else plain.push(...g);
  put('', plain);
  return out;
}
function read(id: string): SpecChip | null {
  if (cache.has(id)) return cache.get(id)!;
  const l = language(id); let out: SpecChip | null = null;
  try {
    const xml = readFileSync(join(enginesDir(), 'sleigh', l.pspec), 'utf8'), rows = new Map<string, { name: string; at: number; size: number }[]>(), entries = new Map<number, string>(), word = /tricore|nds32|V850/i.test(id) ? 4 : /M16C|PIC-24|dsPIC/i.test(id) ? 2 : 1;
    for (const m of xml.matchAll(/<symbol\s+name="([^"]+)"\s+address="(?:(\w+):)?(?:0x)?([0-9a-fA-F]+)"([^>]*)>/g)) {
      const at = parseInt(m[3], 16); if (/entry="true"|code_ptr/.test(m[4]) && /^(CODE|code|ram|RAM)?$/.test(m[2] ?? '') && !/tricore/.test(id)) { entries.set(at, m[1]); continue; }
      if (/^BANK\d_R\d|^syscall$/.test(m[1]) || m[2] === 'csreg' || m[2] === 'syscall') continue;
      const size = Number(/size="(\d+)"/.exec(m[4])?.[1] ?? word), k = m[2] ?? ''; let r = rows.get(k); if (!r) rows.set(k, (r = [])); r.push({ name: m[1], at, size });
    }
    // Registers the instruction set itself places in a data memory (PIC18)
    const s = Sleigh.get(id); for (const [name, r] of s.registers) { const sp = s.spaces[r.space]; if (r.space === s.registerSpace || sp?.kind !== 'proc' || /^(sfr|R|W)[0-9A-F]+$/.test(name) || sp.name === 'sysreg' || sp.name === 'csreg') continue; let g = rows.get(sp.name); if (!g) rows.set(sp.name, (g = [])); if (!g.some((x) => x.at === r.off)) g.push({ name, at: r.off, size: r.size }); }
    const spaces = new Map<string, Chip>(); let size = 0; for (const [k, r] of rows) { spaces.set(k, { id, title: l.description, cpu: [], interrupts: new Map(), peripherals: group(r) }); size += r.length; }
    if (size || entries.size) out = { id, title: l.description || id, spaces, entries, size };
  } catch { /* specification without names */ }
  cache.set(id, out);
  return out;
}
/** Variants of a processor whose specification names registers: the one in use first. */
export function specChips(lang: string): SpecChip[] {
  const me = language(lang), seen = new Set<string>(), out: SpecChip[] = [];
  const kin = [me, ...[...languages().values()].filter((l) => l.id !== lang && l.processor === me.processor && l.endian === me.endian && l.size === me.size)];
  // A second look at the families that Ghidra splits by size or name
  if (/^(8051|80251|80390)/.test(lang)) kin.push(...[...languages().values()].filter((l) => /^(8051|80251|80390|cip-51)/i.test(l.id)));
  for (const l of kin) { if (seen.has(l.pspec)) continue; seen.add(l.pspec); const c = read(l.id); if (c) out.push(c); }
  return out;
}
