// What the image of a microcontroller says of its own chip: the family a UF2 file is for, the image definition of the
// RP2350 (which also gives the processor and the entry point), the boot stage of the RP2040, proven by its checksum.
// Names of the registers and abilities of the processor start from there, before anything is judged by the code.
import { Bin } from '../util/bin.ts';
import type { Program } from './program.ts';

/** Chips of the table (engines/chips) a UF2 family stands for. Families whose chips are not in the table are left out. */
const FAMILIES: Record<string, string[]> = {
  RP2040: ['rp2040'], RP2350: ['rp2350'], 'RP2350 (non-secure)': ['rp2350'], 'RP2350 RISC-V': ['rp2350'],
  nRF52: ['nrf52', 'nrf52840'], nRF52832: ['nrf52'], nRF52840: ['nrf52840'],
  SAMD21: ['atsamd21j18a'], SAMD51: ['atsamd51p20a', 'atsame54p20a'],
  STM32F0: ['stm32f072', 'stm32f091'], STM32F1: ['stm32f103', 'stm32f107'], STM32F2: ['stm32f207'], STM32F3: ['stm32f303', 'stm32f373'],
  STM32F4: ['stm32f407', 'stm32f411', 'stm32f429'], STM32F407: ['stm32f407'], STM32F407VG: ['stm32f407'], STM32F411xE: ['stm32f411'], STM32F411xC: ['stm32f411'],
  STM32F7: ['stm32f767'], STM32G0: ['stm32g071', 'stm32g0b1'], STM32G4: ['stm32g474'], STM32H5: ['stm32h563'], STM32H7: ['stm32h743', 'stm32h7a3'],
  STM32L0: ['stm32l073'], STM32L1: ['stm32l152'], STM32L4: ['stm32l476', 'stm32l4r9'], STM32L5: ['stm32l552'], STM32WB: ['stm32wb55'], STM32WL: ['stm32wl55'],
  GD32VF103: ['gd32vf103'],
};

/** Image definition of the RP2350 (“picobin” block): what the boot ROM reads before it starts the program. */
export interface Picobin {
  /** Place of the first block in the image. */ at: number; chip?: 'rp2040' | 'rp2350'; cpu?: 'Arm' | 'RISC-V'; security?: 'secure' | 'non-secure'; data?: boolean;
  entry?: number; sp?: number; vectors?: number; version?: string; rollback?: number; signed?: boolean; hashed?: boolean; /** Parts the boot ROM copies before it starts the program. */ loads?: number; partitions?: number; /** To be confirmed by the program, else the previous version comes back. */ trial?: boolean; blocks: number;
}
const START = 0xffffded3, END = 0xab123579;
/** Reads one block: its items, and the distance to the next block. */
function block(b: Bin, at: number, r: Picobin): number | null {
  for (let p = at + 4, n = 0; n < 64 && b.has(p, 8); n++) {
    const t = b.u8(p), two = t >= 0x80, size = two ? b.u16(p + 1) : b.u8(p + 1);
    if (t === 0xff) return b.has(p, 12) && b.u32(p + 8) === END && size * 4 === p - at - 4 ? b.u32(p + 4) | 0 : null;
    if (!size || !b.has(p, size * 4)) return null;
    const k = t & 0x7f;
    if (k === 0x42) {
      const f = b.u16(p + 2), kind = f & 15, s = (f >> 4) & 3;
      if (kind === 2) r.data = true; else if (kind === 1) { r.cpu = ((f >> 8) & 7) === 1 ? 'RISC-V' : 'Arm'; const c = (f >> 12) & 7; if (c < 2) r.chip = c ? 'rp2350' : 'rp2040'; if (s) r.security = s === 1 ? 'non-secure' : 'secure'; if (f & 0x8000) r.trial = true; }
    } else if (k === 0x44 && size >= 3) { r.entry ??= b.u32(p + 4); r.sp ??= b.u32(p + 8); }
    else if (k === 0x03 && size >= 2) r.vectors ??= b.u32(p + 4);
    else if (k === 0x48 && size >= 2) { r.version ??= `${b.u16(p + 6)}.${b.u16(p + 4)}`; if (b.u8(p + 3) && size >= 3) r.rollback ??= b.u16(p + 8); }
    else if (k === 0x06) r.loads = (r.loads ?? 0) + (b.u8(p + 3) & 0x7f);
    else if (k === 0x09) r.signed = true; else if (k === 0x4b) r.hashed = true;
    else if (k === 0x0a) r.partitions = (r.partitions ?? 0) + (b.u8(p + 3) & 15);
    p += size * 4;
  }
  return null;
}
/** The image definition of an RP2350 program: a block in its first 4 KiB, and those it leads to (they form a ring). */
export function picobin(d: Uint8Array): Picobin | null {
  const b = new Bin(d);
  for (let at = 0; at + 20 <= Math.min(d.length, 0x1000); at += 4) {
    if (b.u32(at) !== START) continue;
    const r: Picobin = { at, blocks: 1 }; let next = block(b, at, r); if (next === null) continue;
    for (let p = at; next && r.blocks < 32;) { p += next; if (p === at || p < 0 || !b.has(p, 20) || b.u32(p) !== START) break; r.blocks++; next = block(b, p, r); }
    return r;
  }
  return null;
}
/** The image definition in words. */
export function picobinNote(r: Picobin): string {
  return [`${r.chip === 'rp2040' ? 'RP2040' : 'RP2350'} image definition: ${[r.cpu ?? (r.data ? 'data' : undefined), r.security].filter(Boolean).join(', ') || 'no program'}`, r.version ? `version ${r.version}` : '', r.rollback !== undefined ? `rollback version ${r.rollback}` : '',
    r.entry !== undefined ? `entry point 0x${r.entry.toString(16)}` : '', r.signed ? 'signed' : r.hashed ? 'with its hash, not signed' : '', r.loads ? `${r.loads} part${r.loads > 1 ? 's' : ''} copied by the boot ROM` : '', r.partitions ? `partition table (${r.partitions})` : '', r.trial ? 'on trial until the program confirms it (try before you buy)' : ''].filter(Boolean).join(', ');
}
/** Second stage of the RP2040's boot: 252 bytes of code and their CRC-32 (MPEG-2 form), which the boot ROM checks. */
export function bootStage(d: Uint8Array): boolean {
  if (d.length < 256) return false; let c = 0xffffffff, some = false;
  for (let i = 0; i < 252; i++) { if (d[i]) some = true; c ^= d[i] << 24; for (let k = 0; k < 8; k++) c = c & 0x80000000 ? (c << 1) ^ 0x04c11db7 : c << 1; }
  return some && (c >>> 0) === new Bin(d).u32(252);
}

export interface Declared { /** Chips of the table it can be. */ ids: string[]; why: string; picobin?: Picobin }
const known = new WeakMap<Program, Declared | null>();
/** The chip an image names, or null. */
export function declared(p: Program): Declared | null {
  let k = known.get(p); if (k !== undefined) return k;
  k = null;
  if (p.os === 'baremetal' && /^(ARM:LE:32|RISCV:LE:32)/.test(p.arch.lang)) for (const s of p.segs) {
    if (s.data.length < 256) continue;
    const r = picobin(s.data); if (r?.chip) { k = { ids: [r.chip], why: 'its image definition', picobin: r }; break; }
    if (bootStage(s.data)) { k = { ids: ['rp2040'], why: 'its boot stage' }; break; }
  }
  if (!k && p.family && FAMILIES[p.family]) k = { ids: FAMILIES[p.family], why: `the UF2 family ${p.family}` };
  known.set(p, k); return k;
}
/** User coprocessors of a chip: instructions an ordinary Cortex-M does not have. RP2350: GPIO (0), double precision (4, 5), redundancy checks (7). */
export const COPROCESSORS: Record<string, number[]> = { rp2350: [0, 4, 5, 7] };
