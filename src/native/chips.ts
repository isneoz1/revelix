// Microcontrollers: which peripheral, register and bit an address stands for, and which chip a program was written for,
// judged by the addresses it uses. Table engines/chips/chips.br, made by scripts/gen-chips.ts.
import { readFileSync } from 'node:fs';
import { brotliDecompressSync } from 'node:zlib';
import { join } from 'node:path';
import { enginesDir } from '../util/paths.ts';
import type { Svd, SvdField } from '../formats/svd.ts';

export interface Field { name: string; lsb: number; width: number; values?: Map<number, string> }
export interface Register { name: string; off: number; size: number; fields: Field[] }
export interface Peripheral { name: string; base: number; size: number; registers: Register[] }
export interface Chip { id: string; title: string; cpu: string[]; peripherals: Peripheral[]; interrupts: Map<number, string>; /** End of the program memory, and place of the configuration words (PIC). */ flash?: number; config?: number; /** Memory among the peripherals or where they are looked for (core-coupled RAM, backup SRAM, USB buffers): start and size. */ ram?: [number, number][] }

interface Raw { id: string; title: string; cpu: string[]; rows: string[]; irq: string; flash?: number; config?: number; ram?: [number, number][] }
let raw: { layouts: string[]; chips: Raw[] } | null = null;
const cache = new Map<number, Register[]>(), chips = new Map<string, Chip>();
function load() {
  if (raw) return raw;
  const s = brotliDecompressSync(readFileSync(join(enginesDir(), 'chips', 'chips.br'))).toString('utf8'), cut = s.indexOf('\n!'), layouts: string[] = [], list: Raw[] = [];
  for (const b of `\n${s.slice(0, cut)}`.split('\n=').slice(1)) { const n = b.indexOf('\n'); layouts[Number(b.slice(0, n))] = b.slice(n + 1); }
  for (const b of s.slice(cut).split('\n!').slice(1)) { const l = b.split('\n').filter(Boolean), [id, title, cpu, flash, config] = l[0].split('|'), irq = l.find((x) => x[0] === '?') ?? '', ram = l.find((x) => x[0] === '&'); list.push({ id, title, cpu: cpu.split(' '), rows: l.slice(1).filter((x) => x[0] !== '?' && x[0] !== '&'), irq: irq.slice(1), ...(flash ? { flash: N(flash) } : {}), ...(config ? { config: N(config) } : {}), ...(ram ? { ram: ram.slice(1).split(' ').map((z) => z.split('+').map(N) as [number, number]) } : {}) }); }
  return (raw = { layouts, chips: list });
}
const N = (s: string) => parseInt(s, 36);
/** Registers of a layout; those that repeat are expanded. */
function registers(i: number): Register[] {
  let out = cache.get(i); if (out) return out;
  out = []; let at = 0;
  for (const l of load().layouts[i]?.split('\n') ?? []) {
    if (!l) continue;
    const p = l.split(' '), many = /^(\d*)\*([0-9a-z]+)\+([0-9a-z]+)(?:#(\d+))?$/.exec(p[2] ?? ''), off = p[1] ? N(p[1]) : at, size = many ? Number(many[1] || 4) : Number(p[2] || 4), fields: Field[] = []; let bit = 0;
    for (const f of p.slice(3)) { const m = /^(.*?)(?:@(\d+))?(?::(\d+))?$/.exec(f)!, lsb = m[2] ? Number(m[2]) : bit, width = Number(m[3] || 1); fields.push({ name: m[1], lsb, width }); bit = lsb + width; }
    if (many) for (let k = 0, n = N(many[2]), step = N(many[3]), from = Number(many[4] || 0); k < n; k++) out.push({ name: p[0].replaceAll('%', String(from + k)), off: off + k * step, size, fields });
    else out.push({ name: p[0], off, size, fields });
    at = off + size;
  }
  out.sort((a, b) => a.off - b.off);
  cache.set(i, out);
  return out;
}
export const chipNames = (): { id: string; title: string; cpu: string[] }[] => load().chips.map(({ id, title, cpu }) => ({ id, title, cpu }));
/** A chip by its identifier, or by a part of its name when only one fits. */
export function chip(name: string): Chip | null {
  const w = name.toLowerCase().replace(/[\s_-]+/g, ''), plain = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, ''), l = load().chips;
  // “STM32F407VG” → stm32f407: the longest identifier the request starts with
  const c = l.find((x) => plain(x.id) === w) ?? l.filter((x) => w.startsWith(plain(x.id))).sort((a, b) => b.id.length - a.id.length)[0] ?? (() => { const m = l.filter((x) => plain(x.title).includes(w) || plain(x.id).startsWith(w)); return m.length === 1 ? m[0] : undefined; })();
  return c ? build(c) : null;
}
function build(c: Raw): Chip {
  let k = chips.get(c.id); if (k) return k;
  let at = 0; const peripherals: Peripheral[] = [];
  for (const r of c.rows) { const [name, d, size, lay] = r.split(' '); at += d[0] === '-' ? -N(d.slice(1)) : N(d); const i = Number(lay), p = { name, base: at, size: N(size) } as Peripheral; Object.defineProperty(p, 'registers', { get: () => registers(i), enumerable: false }); peripherals.push(p); }
  k = { id: c.id, title: c.title, cpu: c.cpu, peripherals, ...(c.flash ? { flash: c.flash } : {}), ...(c.config ? { config: c.config } : {}), ...(c.ram ? { ram: c.ram } : {}), interrupts: new Map(c.irq ? c.irq.split(' ').map((x) => { const j = x.indexOf(':'); return [Number(x.slice(0, j)), x.slice(j + 1)] as [number, string]; }) : []) };
  chips.set(c.id, k);
  return k;
}
export const fromSvd = (s: Svd): Chip => ({ id: s.name, title: [s.vendor, s.name].filter(Boolean).join(' '), cpu: [], interrupts: s.interrupts, peripherals: s.peripherals.map((p) => ({ name: p.name, base: p.base, size: p.size, registers: p.registers as (Register & { fields: SvdField[] })[] })) });

export interface Place { peripheral: Peripheral; register?: Register; /** Offset inside the peripheral. */ off: number; alias?: string }
const index = new WeakMap<Chip, Peripheral[]>();
/** What an address stands for: the smallest peripheral that holds it, then its register; of two that share an address, the one of the size accessed. */
export function locate(c: Chip, addr: number, size?: number): Place | null {
  // PIC16: the registers of the processor are seen again in every bank
  if (c.cpu[0] === 'pic16' && addr >= 0x80) { const low = addr % 0x80; if (low < 0xc && (low < 5 || low >= 0xa || /f1\d{3}/.test(c.id))) addr = low; }
  let l = index.get(c); if (!l) index.set(c, (l = [...c.peripherals].sort((a, b) => a.base - b.base)));
  let lo = 0, hi = l.length; while (lo < hi) { const m = (lo + hi) >> 1; if (l[m].base <= addr) lo = m + 1; else hi = m; }
  let best: Place | null = null, rank = -1;
  for (let i = lo - 1, n = 0; i >= 0 && n < 64; i--, n++) {
    const p = l[i], off = addr - p.base; if (off >= Math.max(p.size, 4)) continue;
    const r = (size ? p.registers.find((x) => off === x.off && x.size === size) : undefined) ?? p.registers.find((x) => off === x.off) ?? p.registers.find((x) => off > x.off && off < x.off + x.size), k = !r ? 0 : size && r.off === off && r.size === size ? 3 : r.off === off ? 2 : 1;
    if (k > rank || (k === rank && p.size < best!.peripheral.size)) { best = { peripheral: p, off, register: r }; rank = k; }
    if (r && (!size || k === 3)) break;
  }
  // PIC32: three more addresses after each register clear, set and invert its bits
  if (c.cpu[0] === 'pic32' && addr & 0xc && !best?.register) { const q = locate(c, (addr & ~0xc) >>> 0, size); if (q?.register && q.off === q.register.off) return { ...q, alias: ['', 'CLR', 'SET', 'INV'][(addr >> 2) & 3] }; }
  if (best) return best;
  // RP2040 and RP2350: the same registers again, for atomic exclusive-or, set and clear
  if (/^rp2/.test(c.id) && ((addr >= 0x40000000 && addr < 0x60000000) || (addr >= 0x14000000 && addr < 0x1c000000)) && (addr >> 12) & 3) { const q = locate(c, (addr & ~0x3000) >>> 0, size); return q ? { ...q, alias: ['', 'XOR', 'SET', 'CLR'][(addr >> 12) & 3] } : null; }
  return null;
}
/** Is this address in memory the chip has among its peripherals, or where they are looked for? */
export const inRam = (c: Chip, addr: number): boolean => !!c.ram?.some(([b, s]) => addr >= b && addr < b + s);
const banded = new WeakMap<Chip, boolean>();
/** Does the bit-band region of the Cortex-M3 and M4 mean anything on this chip? Not when it has peripherals of its own there (STM32H5, U5, SAM D/E, PSoC 6…). */
export function bitBanded(c: Chip): boolean { let k = banded.get(c); if (k === undefined) banded.set(c, (k = !c.peripherals.some((p) => p.base >= 0x42000000 && p.base < 0x44000000))); return k; }
/** Cortex-M bit-band region: the bit of the register a word stands for. */
export function bitBand(addr: number): { addr: number; bit: number } | null { return addr >= 0x42000000 && addr < 0x44000000 ? { addr: 0x40000000 + (((addr - 0x42000000) >>> 5) & ~3), bit: ((addr - 0x42000000) >>> 2) & 31 } : null; }

/** Interrupt slots of a program: true, has its own handler; false, empty; undefined, left to the default handler. */
export type Slots = (boolean | undefined)[];
export interface Match { id: string; title: string; known: number; total: number; registers: number; /** Handlers of their own at numbers where the chip has no interrupt. */ misfits?: number; /** Why the chip can't hold the image. */ refused?: string }
/** Where the registers of an 8 or 16-bit chip stop and its memory starts. */
export function registerLimit(c: Chip): number {
  if (c.cpu[0] === 'pic24') return c.peripherals.some((p) => p.base >= 0x800 && p.base < 0x1000) ? 0x1000 : 0x800;
  let last = 0; for (const p of c.peripherals) for (const r of p.registers) { const a = p.base + r.off; if (a > last && !(c.cpu.includes('msp430') && a >= 0x1000)) last = a; }
  if (c.cpu.includes('msp430')) return last < 0x200 ? 0x200 : 0x1000;
  return last < 0x60 ? 0x60 : last < 0x100 ? 0x100 : last < 0x200 ? 0x200 : 0x1400;
}
/** Flash of an AVR, in KiB: the first digits of its name. */
const flashOf = (id: string): number => { const n = /(\d+)(?=\D|$)/.exec(id.replace(/^at90usb/, '').replace(/^\D+/, ''))?.[1] ?? ''; return [256, 128, 64, 48, 32, 16, 8, 4, 2, 1].find((x) => n.startsWith(String(x))) ?? 0; };
/** First address of the main memory of each MSP430. */
const MSP_FLASH: Record<string, number> = { msp430g2553: 0xc000, msp430g2231: 0xf800, msp430f149: 0x1100, msp430f1611: 0x4000, msp430f2274: 0x8000, msp430f2617: 0x3100, msp430f5529: 0x4400, msp430f6659: 0x8000, msp430fr2355: 0x8000, msp430fr2433: 0xc400, msp430fr4133: 0xc400, msp430fr5969: 0x4400, msp430fr5994: 0x4000, msp430fr6989: 0x4400, cc430f6137: 0x8000 };
export interface Image { /** Lowest and highest address the image fills. */ low: number; high: number; /** Entries of its interrupt table. */ slots?: number; /** Is there data at this address? */ has?(a: number): boolean }
/** End of the program memory of the 8051 chips that have one size only. */
const FLASH51: Record<string, number> = { at89x051: 0x1000, at89s8252: 0x2000, at89s8253: 0x3000, at89c5131: 0x8000, efm8bb1: 0x2000, c8051f000: 0x8000, c8051f200: 0x2000, c8051f300: 0x2000, c8051f310: 0x4000, c8051f320: 0x4000, c8051f326: 0x4000, c8051f330: 0x4000, c8051f336: 0x4000, c8051f350: 0x2000, c8051f410: 0x8000, c8051f520: 0x2000, c8051t600: 0x2000, c8051t610: 0x4000, cc1110: 0x8000, cc2510: 0x8000, ch552: 0x4000, p89lpc922: 0x2000, p89lpc932: 0x2000, p89lpc935: 0x4000, p87lpc764: 0x1000, xc866: 0x4000 };
/** Is this address where the registers of a PIC are? */
const picArea = (cpu: string, id: string, a: number, limit: number): boolean => (cpu === 'pic16' ? (/f1\d{3}/.test(id) ? a % 0x80 >= 0xb && a % 0x80 < 0x20 : a < 0x200 && a % 0x80 < 0x20 && ![0, 2, 3, 4, 0xa].includes(a % 0x80)) : cpu === 'pic18' ? (a >= 0xf60 && a < 0x1000) || (/(k4[0-9]|q\d+)$/.test(id) && a >= 0x3800 && a < 0x4000) : cpu === 'pic24' ? a >= 0x60 && a < limit : a >= 0x1f800000 && a < 0x1f900000);
const PIC = /^pic(16|18|24|32)$/;
/** 68HC08: registers at the bottom of the memory, control registers from 0xFE00. */
export const hc08Area = (a: number, id: string) => a < (id === 'mc68hc908ap' ? 0x60 : 0x40) || (a >= 0xfe00 && a < 0xfe10) || a === 0xffff;
/**
 * AVR, MSP430, PIC, 8051 and 68HC08: registers and memory follow each other, so an unknown address where a chip keeps
 * its registers counts against it, and the image must fit its flash. 8051: registers in external memory from 0x10000.
 */
function small(addrs: { addr: number; size: number }[], cpu: string, irqs?: Slots, image?: Image): Match[] {
  const out: (Match & { score: number })[] = [], avr = cpu === 'avr', c51 = cpu === '8051';
  for (const r of load().chips) {
    if (!r.cpu.includes(cpu)) continue;
    const c = build(r), limit = registerLimit(c), recent = avr && limit > 0x200; let known = 0, miss = 0, far = 0;
    for (const a of addrs) {
      // Register file, stack pointer, flags: the same on every AVR
      if (c51) { if (a.addr >= 0x10000) { if (locate(c, a.addr)?.register) far++; continue; } } else if (cpu === 'hc08') { if (!hc08Area(a.addr, c.id)) continue; } else if (PIC.test(cpu)) { if (!picArea(cpu, c.id, a.addr, limit)) continue; } else if (a.addr >= limit || (avr && (recent ? a.addr >= 0x34 && a.addr < 0x40 : a.addr < 0x20 || (a.addr >= 0x5b && a.addr < 0x60)))) continue;
      const q = locate(c, a.addr, a.size); if (q?.register) { if (q.peripheral.name !== 'CPU' || avr) known++; } else miss++;
    }
    if (!known) continue;
    let misfits: number | undefined, refused: string | undefined;
    if (irqs?.length && c.interrupts.size) { misfits = 0; irqs.forEach((x, i) => { if (x !== undefined && (c51 ? x : i > 0) && x !== c.interrupts.has(i)) misfits!++; }); }
    const max = Math.max(...c.interrupts.keys()) + 1;
    if (avr && image) { const k = flashOf(c.id); if (k && image.high > k * 1024) refused = `${k} KiB of flash`; else if (image.slots && image.slots !== max) misfits = (misfits ?? 0) + Math.min(8, Math.abs(image.slots - max)); }
    const flash = c.flash ?? FLASH51[c.id]; if (flash && image && image.high > flash) refused = `${Math.round(flash / 1024)} KiB of program memory`;
    if (cpu === 'msp430' && image && image.low < (MSP_FLASH[c.id] ?? 0)) refused = `main memory from 0x${MSP_FLASH[c.id].toString(16)}`;
    out.push({ id: c.id, title: c.title, known, total: known + far + miss, registers: known + far, ...(misfits !== undefined ? { misfits } : {}), ...(refused ? { refused } : {}), score: known * 2 + Math.min(20, far) - miss * 4 - (misfits ?? 0) - (refused ? 10_000 : 0) + (c.config && image?.has?.(c.config) ? 12 : 0) });
  }
  return out.sort((a, b) => b.score - a.score).map(({ score: _s, ...m }) => m);
}
/**
 * Chips that best explain the addresses a program uses: those whose registers are the most of them. Between relatives,
 * the interrupt table decides: “irqs” says, number by number, whether the program has a handler for it.
 */
export function recognize(addrs: { addr: number; size: number }[], cpu: string, irqs?: Slots, image?: Image): Match[] {
  if (/^(avr|msp430|8051|hc08)$/.test(cpu) || PIC.test(cpu)) return small(addrs, cpu, irqs, image);
  // Bits of the bit-band region count as their register, on the chips that have one
  const plain = [...new Set(addrs.map((a) => a.addr))], bits = cpu === 'arm' ? [...new Set(plain.map((a) => bitBand(a)?.addr ?? a))] : plain, out: Match[] = [];
  // The interrupt table: a handler of its own where a chip has no interrupt is always out of place. The startup files of
  // the vendors fill every interrupt of their chip and leave only the reserved numbers empty, up to the last one: an
  // empty slot where a chip has an interrupt, or an interrupt past the end of the table, is out of place too when the
  // table is one of those (the best chip finds at most a tenth of its interrupts empty). A table written by hand leaves
  // out what it does not use and may end after its last handler: there they say nothing.
  // Between chips that explain the program as well: the one whose interrupt count is the length of the table.
  const span = new Map<string, number>(), slots = new Map<string, { own: number; empty: number; beyond: number; inside: number }>();
  if (!plain.length) return out;
  for (const r of load().chips) {
    if (!r.cpu.includes(cpu)) continue;
    // Memory of the chip among its peripherals (backup SRAM, core-coupled RAM) is not counted: data, not hardware
    const c = build(r), l = bitBanded(c) ? bits : plain; let known = 0, regs = 0, data = 0;
    for (const a of l) { const q = locate(c, a); if (q) { known++; if (q.register) regs++; } else if (inRam(c, a)) data++; }
    let misfits: number | undefined;
    if (irqs?.length && c.interrupts.size) {
      const s = { own: 0, empty: 0, beyond: 0, inside: 0 };
      irqs.forEach((x, i) => { if (x === true && !c.interrupts.has(i)) s.own++; else if (x === false && c.interrupts.has(i)) s.empty++; });
      for (const i of c.interrupts.keys()) if (i >= irqs.length) s.beyond++; else s.inside++;
      slots.set(c.id, s); misfits = s.own;
    }
    if (known) { out.push({ id: c.id, title: c.title, known, total: l.length - data, registers: regs, ...(misfits !== undefined ? { misfits } : {}) }); span.set(c.id, irqs?.length && c.interrupts.size ? Math.abs(irqs.length - (Math.max(...c.interrupts.keys()) + 1)) : 0); }
  }
  const score = (m: Match) => m.registers + m.known - 0.5 * (m.misfits ?? (irqs?.length ? 8 : 0));
  const order = (a: Match, b: Match) => score(b) - score(a) || span.get(a.id)! - span.get(b.id)! || a.id.localeCompare(b.id);
  out.sort(order);
  const best = out[0] && slots.get(out[0].id);
  if (best && best.empty <= 0.1 * best.inside) { for (const m of out) { const s = slots.get(m.id); if (s) m.misfits = s.own + s.empty + s.beyond; } out.sort(order); }
  return out;
}
