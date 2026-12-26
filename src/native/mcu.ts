// Microcontroller firmware: images made of address blocks (Intel HEX, S-Record, UF2, DfuSe, TI-TXT), raw flash dumps,
// ESP images. The processor comes from what the image declares (UF2 family, ESP chip), else from its vector table
// (ARM Cortex-M, AVR, MSP430), else from the instructions themselves; the address always comes from the image when it has one.
import { Bin } from '../util/bin.ts';
import { plural } from '../util/cut.ts';
import { guessCpu } from './cpuguess.ts';
import { rawVariant } from './variants.ts';
import { avrVariant, fitCpu, flowTest, type Part } from './flowtest.ts';
import { picobin, picobinNote } from './declared.ts';
import type { RawImage, RawSeg } from './loaders.ts';

const latin = (b: Uint8Array, o: number, n: number) => Buffer.from(b.buffer, b.byteOffset + o, Math.max(0, Math.min(n, b.length - o))).toString('latin1');
const sub = (b: Uint8Array, o: number, n: number) => b.subarray(Math.min(o, b.length), Math.min(b.length, o + Math.max(0, n)));

// ───── Cortex-M vector tables ─────
/** Where the stack of a Cortex-M starts: on-chip memories of the known families, secure aliases included. */
const RAM: [number, number][] = [[0x1fff0000, 0x20800000], [0x10000000, 0x10200000], [0x24000000, 0x24200000], [0x30000000, 0x30300000], [0x38000000, 0x38010000], [0x02000000, 0x02100000], [0x00800000, 0x00900000], [0x08000000, 0x08100000]];
/** RAM and tightly coupled memories where a handler may have been copied. */
const HANDLERS: [number, number][] = [[0, 0x00040000], [0x1fff0000, 0x20800000], [0x10000000, 0x10200000], [0x24000000, 0x24200000]];
/** Usual start of the flash memory, or of what a boot loader leaves to the application. */
const USUAL = [0x08000000, 0, 0x00400000, 0x10000000, 0x60000000, 0x1a000000, 0x20000000, 0x0c000000, 0x00008000, 0x00026000, 0x0001c000, 0x08004000, 0x08008000, 0x08010000, 0x08020000, 0x10000100];
export interface Vectors { base: number; entry: number; off: number; sp: number; slots: number[] }
/**
 * Plausible vector table at an offset: stack in memory, Reset and the other exceptions with the Thumb bit, all inside
 * the image. “where”: address ranges when the image gives them; otherwise the load base is worked out.
 */
export function vectorsAt(d: Uint8Array, off: number, where?: { start: number; end: number }[], base0?: number): Vectors | null {
  if (d.length < off + 64) return null;
  const b = new Bin(d), sp = b.u32(off), pc = b.u32(off + 4);
  if (sp % 4 || !(pc & 1) || !RAM.some(([x, y]) => sp > x && sp <= y)) return null;
  const v: number[] = [], slots: number[] = [];
  for (let i = 1; i < 16; i++) { const x = b.u32(off + i * 4); slots.push(x); if (x) v.push(x); }
  if (v.length < 4 || v.some((x) => !(x & 1) || x === 0xffffffff)) return null;
  // All the handlers at the same place as Reset: filling, not a table
  if (v.every((x) => x === v[0]) && v.length > 12) return null;
  const lo = Math.min(...v), hi = Math.max(...v), entry = (pc - 1) >>> 0;
  if (where) {
    const inside = (x: number) => where.some((r) => x >= r.start && x < r.end), out = v.filter((x) => !inside(x));
    // Some handlers are copied to RAM at start-up: accepted when Reset and most of the others stay in the image
    return inside(pc) && (!out.length || (out.length * 3 <= v.length && out.every((x) => HANDLERS.some(([a, b]) => x >= a && x < b)))) ? { base: base0 ?? where[0].start, entry, off, sp, slots } : null;
  }
  if (hi - lo > d.length) return null;
  // Base: multiple of 4 KiB that contains all the vectors, preferably one of the usual bases
  for (const base of [...USUAL, (lo & ~0xfff) >>> 0, (lo & ~0xffff) >>> 0, (lo & ~0xfffff) >>> 0]) if (lo > base + off && hi < base + d.length) return { base, entry, off, sp, slots };
  return null;
}
/** Vector table at the start of a raw image, or after a boot stage or an image header (strict check: reserved slots empty, every exception present). */
export function cortexM(d: Uint8Array): Vectors | null {
  if (d.length < 256) return null;
  const first = vectorsAt(d, 0); if (first) return first;
  const b = new Bin(d), boot = b.u32(0) === 0x96f3b83d ? b.u16(8) : 0;
  if (boot) { const r = vectorsAt(d, boot); if (r) return r; }
  for (let off = 0x80; off < Math.min(d.length - 256, 0x10000); off += 0x80) {
    if (!(b.u32(off + 4) & 1) || b.u32(off) % 4 || b.u32(off + 32) || b.u32(off + 36) || b.u32(off + 40)) continue;
    const r = vectorsAt(d, off); if (r && r.slots.filter(Boolean).length >= 6 && r.slots[0] && r.slots[1] && r.slots[2] && r.slots[10] && r.slots[13]) return r;
  }
  return null;
}
/** External interrupts of a table: own handler, empty, or the default one shared by the unused interrupts. “inside”: is it a plausible handler? */
export function irqSlots(d: Uint8Array, at: number, inside: (a: number) => boolean): (boolean | undefined)[] {
  const b = new Bin(d), l: number[] = [];
  for (let i = 16, z = 0; i < 496 && b.has(at + i * 4, 4); i++) { const x = b.u32(at + i * 4); if (x && (!(x & 1) || !(inside(x - 1) || HANDLERS.slice(1).some(([p, q]) => x >= p && x < q)))) break; z = x ? 0 : z + 1; if (z > 32) break; l.push(x); }
  while (l.length && !l[l.length - 1]) l.pop();
  const n = new Map<number, number>(); for (const x of l) if (x) n.set(x, (n.get(x) ?? 0) + 1);
  const stub = [...n].sort((x, y) => y[1] - x[1])[0]; return l.map((x) => (!x ? false : stub && stub[1] > 3 && x === stub[0] ? undefined : true));
}
/** Bytes taken by a vector table, the empty entries between two handlers included. */
export function tableSize(d: Uint8Array, at: number, inside: (a: number) => boolean): number { const b = new Bin(d); let n = 16; for (let i = 16, z = 0; i < 496 && b.has(at + i * 4, 4); i++) { const x = b.u32(at + i * 4); if (x && (!(x & 1) || !(inside(x - 1) || HANDLERS.slice(1).some(([p, q]) => x >= p && x < q)))) break; z = x ? 0 : z + 1; if (z > 32) break; if (x) n = i + 1; } return n * 4; }
export function vectors(d: Uint8Array, at: number): number[] { const b = new Bin(d), out = new Set<number>(); for (let i = 1; i < 496 && b.has(at + i * 4, 4); i++) { const x = b.u32(at + i * 4); if (x === 0xffffffff || (i >= 16 && x !== 0 && !(x & 1))) break; if (x & 1) out.add(x - 1); else if (x && i < 16) break; } return [...out]; }

// ───── ESP images ─────
// None of the RISC-V chips has double precision; the later ones (C5, C6, C61, H2, P4) have Zcmp in its place
const ESP = 'Xtensa:LE:32:default', RV = 'RISCV:LE:32:Zcmp';
const CHIP: Record<number, [string, string]> = { 0: ['ESP32', ESP], 2: ['ESP32-S2', ESP], 9: ['ESP32-S3', ESP], 5: ['ESP32-C3', RV], 12: ['ESP32-C2', RV], 13: ['ESP32-C6', RV], 16: ['ESP32-H2', RV], 18: ['ESP32-P4', RV], 20: ['ESP32-C61', RV], 23: ['ESP32-C5', RV], 25: ['ESP32-H21', RV], 28: ['ESP32-H4', RV] };
/** Complete flash: the largest program (the application) wins over the bootloader. */
export function esp(f: Uint8Array): RawImage | null {
  let best: RawImage | null = null, size = 0, n = 0;
  const total = (r: RawImage) => r.segs.reduce((a, s) => a + s.data.length, 0);
  for (let o = 0; o + 32 < f.length; o += 0x1000) { if (f[o] !== 0xe9 || f[o + 1] < 1 || f[o + 1] > 16) continue; const r = espAt(f.subarray(o)); if (!r) continue; n++; for (const s of r.segs) if (s.off !== undefined) s.off += o; if (total(r) > size) { size = total(r); best = r; if (o) r.notes!.push(`application found at 0x${o.toString(16)} in the flash image`); } }
  if (best && n > 1) best.notes!.push(`${n} programs in the image`);
  // ESP8266: the whole flash is visible from 0x40200000
  if (best && /8266/.test(best.format)) best.segs.push({ name: 'irom', addr: 0x40200000, data: f, x: true, w: false, off: 0 });
  return best;
}
function espAt(f: Uint8Array): RawImage | null {
  const b = new Bin(f), n = f[1], entry = b.u32(4);
  if (f[0] !== 0xe9 || n < 1 || n > 16) return null;
  for (const hdr of [24, 8]) {
    const chip = hdr === 24 ? CHIP[b.u16(12)] : ['ESP8266', 'Xtensa:LE:32:default'] as [string, string];
    if (!chip) continue;
    const segs: RawSeg[] = [];
    let p = hdr, ok = true;
    for (let i = 0; i < n; i++) { if (!b.has(p, 8)) { ok = false; break; } const a = b.u32(p), l = b.u32(p + 4); if (!a || l > f.length - p - 8 || l > 1 << 24) { ok = false; break; } segs.push({ name: `seg${i}`, addr: a, data: sub(f, p + 8, l), w: a >= 0x3ff00000 && a < 0x40000000 && !(a >= 0x3f400000 && a < 0x3f800000), x: a >= 0x40000000 && a < 0x50000000, off: p + 8 }); p += 8 + l; }
    if (!ok || !segs.some((s) => entry >= s.addr && entry < s.addr + s.data.length)) continue;
    return { format: chip[0], lang: chip[1], base: segs[0].addr, entry, segs, os: 'baremetal', notes: [`image ${chip[0]}, ${plural(n, 'segment')}`] };
  }
  return null;
}

// ───── Images made of address blocks ─────
const M = 'ARM:LE:32:Cortex';
/** UF2 family → name and processor (list published with the format by Microsoft). */
const UF2 = new Map<number, [string, string]>([
  ...`16573617 ATmega32|1851780a SAML21|1b57745f nRF52|1e1f432d STM32L1|202e3a91 STM32L0|21460ff0 STM32WL|22e0d6fc RTL8710B|2abc77ec LPC55|300f5633 STM32G0|31d228c6 GD32F350|3379cfe2 RTL8720D|04240bdf STM32L5|4c71240a STM32G4|4fb2d5bd i.MX RT10xx|51e903a8 XR809|53b80f00 STM32F7|55114460 SAMD51|57755a57 STM32F4|5d1a0a2e STM32F2|5ee21072 STM32F1|621e937a nRF52833|647824b6 STM32F0|68ed2b88 SAMD21|6b846188 STM32F3|6d0922fa STM32F407|4e8f1c5d STM32H5|6db66082 STM32H7|70d16653 STM32WB|7f83e793 KL32L2|8fb060fe STM32F407VG|9fffd543 RTL8710A|ada52840 nRF52840|820d9a5f nRF52820|e08f7564 RTL8720C|e48bff56 RP2040|e48bff59 RP2350|e48bff5b RP2350 (non-secure)|00ff6919 STM32L4|4f6ace52 CSK4|6e7348a8 CSK6|2dc309c5 STM32F411xE|06d1097b STM32F411xC|72721d4e nRF52832|6f752678 nRF52832|a0c97b8e AT32F415|7be8976d RA4M1|7410520a MAX32690|d63f8632 MAX32650|f0c30d71 MAX32666|91d3fd18 MAX78002|7d7a66ef PY32F071`.split('|').map((x) => [parseInt(x, 16), [x.slice(9), M]] as [number, [string, string]]),
  ...'1c5f21b0 ESP32|7eab61ed ESP8266|bfdd4eee ESP32-S2|c47e5767 ESP32-S3'.split('|').map((x) => [parseInt(x, 16), [x.slice(9), ESP]] as [number, [string, string]]),
  ...'d42ba06c ESP32-C3|2b88d29c ESP32-C2|332726f6 ESP32-H2|540ddf62 ESP32-C6|3d308e94 ESP32-P4|f71c0343 ESP32-C5|77d850c4 ESP32-C61|e48bff5a RP2350 RISC-V|de1270b7 BL602|9af03e33 GD32VF103|11de784a BL702|4b684d71 BL618|699b62ec CH32V2/V3|7b8c32a7 CH32V4'.split('|').map((x) => [parseInt(x, 16), [x.slice(9), RV]] as [number, [string, string]]),
]);
UF2.set(0x16573617, ['ATmega32', 'avr8:LE:16:default']);
/** UF2 families that say how to write the file, not for which chip. */
const ABSOLUTE = new Set([0xe48bff57, 0xe48bff58]);

/** Image made of address blocks, merged into ranges. */
export interface Blocks { segs: { base: number; data: Uint8Array }[]; entry?: number; family?: number; kind: string; notes: string[]; /** Text an S-Record file starts with. */ title?: string }
/** Processors named in the title of a file. */
const TITLES: [RegExp, string, string][] = [[/HCS08|S08(?![0-9])|MC9S08/i, 'HCS08', 'HCS08:BE:16:default'], [/HCS12|S12X?(?![0-9])|MC9S12/i, 'HCS12', 'HCS-12:BE:24:default'], [/HC08|MC68HC908/i, 'HC08', 'HC08:BE:16:default'], [/HC05/i, 'HC05', 'HC05:BE:16:default'], [/HC12/i, 'HC12', 'HC-12:BE:16:default'], [/atmega|attiny|\bavr\b/i, 'AVR', 'avr8:LE:16:default'], [/msp430/i, 'MSP430', 'TI_MSP430:LE:16:default'], [/coldfire|mcf5/i, 'ColdFire', '68000:BE:32:Coldfire']];
export function blocks(f: Uint8Array): Blocks | null {
  const hd = latin(f, 0, 64), ch: { a: number; d: Uint8Array }[] = [], notes: string[] = [];
  let entry: number | undefined, family: number | undefined, kind = '', bad = 0, title: string | undefined;
  if (/^\s*:[0-9A-Fa-f]{10,}/.test(hd)) {
    kind = 'Intel HEX';
    let base = 0;
    for (const l of latin(f, 0, f.length).split(/\r?\n/)) {
      if (l[0] !== ':') continue;
      const r = Buffer.from(l.slice(1).trim(), 'hex');
      if (r.length < 5) continue;
      const n = r[0], a = (r[1] << 8) | r[2], d = r.subarray(4, 4 + n);
      if (r.length < n + 5 || r.subarray(0, n + 5).reduce((x, y) => (x + y) & 255, 0)) bad++;
      // 0x0D: data of a micro:bit “universal hex”
      if (r[3] === 0 || r[3] === 0x0d) ch.push({ a: base + a, d }); else if (r[3] === 2) base = d.readUInt16BE(0) * 16; else if (r[3] === 4) base = d.readUInt16BE(0) * 65536; else if (r[3] === 5) entry = d.readUInt32BE(0); else if (r[3] === 3) entry = d.readUInt16BE(0) * 16 + d.readUInt16BE(2); else if (r[3] === 1) { if (ch.length) break; }
    }
  } else if (/^S[0-9][0-9A-Fa-f]{6,}/.test(hd)) {
    kind = 'S-Record';
    const t0 = /^S0([0-9A-Fa-f]{8,})/.exec(hd.length < f.length ? latin(f, 0, 600) : hd); if (t0) { const t = Buffer.from(t0[1], 'hex'); title = t.subarray(3, Math.max(3, Math.min(t[0], t.length - 1))).toString('latin1').replace(/[^\x20-\x7e]+/g, ' ').trim() || undefined; }
    for (const l of latin(f, 0, f.length).split(/\r?\n/)) { const m = l.match(/^S([1-3789])([0-9A-Fa-f]+)/); if (!m) continue; const t = Number(m[1]), w = t === 1 || t === 9 ? 2 : t === 2 || t === 8 ? 3 : 4, r = Buffer.from(m[2], 'hex'); if (r.length < w + 2) continue; if (r.reduce((x, y) => (x + y) & 255, 0) !== 255) bad++; const a = r.readUIntBE(1, w); if (t <= 3) ch.push({ a, d: r.subarray(1 + w, r.length - 1) }); else entry = a; }
  } else if (f.length >= 512 && new Bin(f).u32(0) === 0x0a324655) {
    kind = 'UF2';
    const b = new Bin(f), other = new Map<number, number>();
    for (let p = 0; p + 512 <= f.length; p += 512) { if (b.u32(p) !== 0x0a324655 || b.u32(p + 4) !== 0x9e5d5157) continue; const fl = b.u32(p + 8); if (fl & 1) continue; const fam = fl & 0x2000 ? b.u32(p + 28) : undefined; if (family === undefined || ABSOLUTE.has(family)) family = fam ?? family; if (fam !== undefined && fam !== family && !ABSOLUTE.has(fam)) { other.set(fam, (other.get(fam) ?? 0) + 1); continue; } ch.push({ a: b.u32(p + 12), d: sub(f, p + 32, Math.min(476, b.u32(p + 16))) }); }
    for (const [k, n] of other) notes.push(`${plural(n, 'block')} for another chip (${UF2.get(k)?.[0] ?? `family 0x${k.toString(16)}`}) left out`);
  } else if (hd.startsWith('DfuSe') && f.length > 300) {
    kind = 'DfuSe';
    const b = new Bin(f);
    for (let p = 11, t = 0; t < f[10] && b.has(p, 274); t++) { const n = b.u32(p + 270); let q = p + 274; for (let i = 0; i < n && b.has(q, 8); i++) { const z = b.u32(q + 4); ch.push({ a: b.u32(q), d: sub(f, q + 8, z) }); q += 8 + z; } p = q; }
  } else if (/^@[0-9A-Fa-f]{4,8}\r?\n(?:[0-9A-Fa-f]{2} ?){1,16}/.test(hd)) {
    kind = 'TI-TXT';
    let a = 0; for (const l of latin(f, 0, f.length).split(/\r?\n/)) { if (l[0] === '@') a = parseInt(l.slice(1), 16); else if (/^q/i.test(l)) break; else { const d = Buffer.from(l.replace(/\s+/g, ''), 'hex'); if (d.length) { ch.push({ a, d }); a += d.length; } } }
  }
  if (!ch.length) return null;
  if (bad) notes.push(`${plural(bad, 'record')} with a wrong checksum`);
  ch.sort((x, y) => x.a - y.a);
  const runs: { base: number; end: number; l: typeof ch }[] = [];
  for (const c of ch) { const t = runs[runs.length - 1]; if (t && c.a - t.end < 0x1000) { t.l.push(c); t.end = Math.max(t.end, c.a + c.d.length); } else runs.push({ base: c.a, end: c.a + c.d.length, l: [c] }); }
  const segs = runs.filter((r) => r.end - r.base < 1 << 28).map((r) => { const data = new Uint8Array(r.end - r.base).fill(0xff); for (const c of r.l) data.set(c.d, c.a - r.base); return { base: r.base, data }; });
  if (title) notes.push(`title “${title.slice(0, 80)}”`);
  return { segs, entry, family, kind, notes, title };
}
/** AVR: address 0 holds a table of jumps, one per interrupt, all inside the program. */
function avr(segs: Blocks['segs']): { entry: number; starts: number[]; count: number } | null {
  const s = segs.find((x) => x.base === 0); if (!s || s.data.length < 64) return null;
  const b = new Bin(s.data), end = s.data.length, jmp: number[] = [], rj: number[] = [];
  for (let i = 0; i * 4 + 4 <= Math.min(end, 256); i++) { const w = b.u16(i * 4); if ((w & 0xfe0e) !== 0x940c) break; const t = ((((w >> 3) & 0x3e) | (w & 1)) * 65536 + b.u16(i * 4 + 2)) * 2; if (t >= end) break; jmp.push(t); }
  for (let i = 0; i * 2 + 2 <= Math.min(end, 64); i++) { const w = b.u16(i * 2); if (w >> 12 !== 0xc) break; const t = (i * 2 + 2 + (((w & 0xfff) << 20) >> 19)) & 0xffff; if (t >= end) break; rj.push(t); }
  const l = jmp.length >= 15 ? jmp : rj.length >= 8 ? rj : null;
  return l && new Set(l).size > 1 ? { entry: l[0], starts: [...new Set(l)], count: l.length } : null;
}
/** 8051: a jump at address 0, then one every 8 bytes from 3 for the interrupts that are used. */
function mcs51(segs: Blocks['segs']): number[] {
  const s = segs.find((x) => x.base === 0) ?? segs[0], d = s.data, jump = (o: number) => d[o] === 2 || (d[o] & 0x1f) === 1 || d[o] === 0x80, out = [s.base];
  for (let o = 3; o < 0x100 && o + 3 < d.length; o += 8) if (jump(o) && d[o] !== 0 && !(d[o] === 0x80 && d[o + 1] === 0xfe)) out.push(s.base + o); else if (o > 0x2b && !jump(o) && d[o] !== 0x32) break;
  return out;
}
/** Where a processor starts, and the other entry points its vectors give. */
export function launch(lang: string, segs: Part[]): { entry?: number; starts: number[] } {
  const first = segs.find((s) => s.base === 0)?.base ?? segs[0]?.base, has = (a: number) => segs.some((s) => a >= s.base && a < s.base + s.data.length), u = (a: number, n: number, be: boolean) => { const s = segs.find((x) => a >= x.base && a + n <= x.base + x.data.length); let v = 0; if (s) for (let i = 0; i < n; i++) v = v * 256 + s.data[a - s.base + (be ? i : n - 1 - i)]; return v; };
  const at = (...l: number[]) => { const g = [...new Set(l.filter((a) => a > 0 && a !== 0xffff && has(a)))]; return g.length ? { entry: g[0], starts: g } : { entry: first, starts: [] }; }, vec = (lo: number, hi: number, be: boolean) => { const l = [u(hi, 2, be)]; for (let a = hi - 2; a >= lo; a -= 2) l.push(u(a, 2, be)); return l; };
  if (/^avr8/.test(lang)) { const a = avr(segs); return a ? { entry: a.entry, starts: a.starts } : { entry: first, starts: [] }; }
  if (/^80(51|251|390)/.test(lang)) { const l = mcs51(segs); return { entry: l[0], starts: l }; }
  if (/MSP430/.test(lang)) { const m = msp430(segs); return m ?? { entry: first, starts: [] }; }
  if (/^PIC-16/.test(lang)) return { entry: first, starts: has(8) && first === 0 ? [0, 8] : [] };
  if (/^PIC-18/.test(lang)) return { entry: first, starts: first === 0 ? [0, 8, 0x18].filter((a) => a === 0 || u(a, 2, false) % 0xffff !== 0) : [] };
  if (/^(PIC-24|dsPIC)/.test(lang)) { const l: number[] = []; if (first === 0) for (let a = 8; a < 0x400; a += 4) { const t = (u(a, 2, false) + (u(a + 2, 1, false) << 16)) * 2; if (t && has(t) && !(t & 3) && !l.includes(t)) l.push(t); } return { entry: first, starts: first === undefined ? [] : [first, ...l.slice(0, 256)] }; }
  if (/^6(502|5C02)/i.test(lang)) return at(u(0xfffc, 2, false), u(0xfffa, 2, false), u(0xfffe, 2, false));
  if (/^(HC|6809|H6309)/.test(lang)) return /^HC05/.test(lang) ? at(u(0x1ffe, 2, true), u(0x3ffe, 2, true)) : at(...vec(0xff80, 0xfffe, true));
  if (/^680[0-4]0|^68000|^Coldfire/i.test(lang) && first !== undefined) return at(u(first + 4, 4, true), ...Array.from({ length: 62 }, (_, i) => u(first + 8 + i * 4, 4, true)).filter((a) => a % 2 === 0));
  if (/^(z80|z180|z182|z8401x|8085)/.test(lang)) return { entry: first, starts: first === 0 ? [0, 0x38, 0x66].filter((a) => a === 0 || (has(a) && u(a, 1, false) !== 0xff && u(a, 2, false) !== 0)) : [] };
  if (/^MIPS/.test(lang) && has(0xbfc00000)) return { entry: 0xbfc00000, starts: [] };
  return { entry: undefined, starts: [] };
}
/** PIC32 files give physical addresses; the code refers to the cached and uncached windows of the processor. */
const windowed = (segs: Blocks['segs']): Blocks['segs'] => segs.map((s) => (s.base >= 0x1d000000 && s.base < 0x1d800000 ? { ...s, base: s.base + 0x80000000 } : s.base >= 0x1fc00000 && s.base < 0x1fc10000 ? { ...s, base: s.base + 0xa0000000 } : s));
/** Instructions of 24 bits stored in 32, the last byte empty. */
const phantom = (d: Uint8Array): boolean => { let n = 0; for (let i = 3; i < d.length; i += 4) { if (d[i] && d[i] !== 0xff) return false; if (!d[i] && (d[i - 1] || d[i - 2] || d[i - 3])) n++; } return n >= 16; };
/** Family named by the places the image fills: each family of PIC keeps its configuration words somewhere else. */
function byPlaces(segs: Blocks['segs']): { lang: string; why: string; segs?: Blocks['segs'] } | null {
  const has = (a: number, b: number) => segs.some((s) => s.base < b && s.base + s.data.length > a), big = segs.reduce((x, y) => (y.data.length > x.data.length ? y : x));
  if (has(0x1d000000, 0x1d800000) || has(0x1fc00000, 0x1fc10000)) return { lang: 'MIPS:LE:32:default', why: 'PIC32: flash at 0x1D000000 and boot flash at 0x1FC00000', segs: windowed(segs) };
  if (has(0x300000, 0x300010) && has(0, 4)) return { lang: 'PIC-18:LE:24:PIC-18', why: 'PIC18: configuration words at 0x300000' };
  if (has(0x1000e, 0x10014) && has(0, 4) && big.data.length < 0x10000) return { lang: 'PIC-16:LE:16:PIC-16F', why: 'PIC16F1xxx: configuration words at 0x8007' };
  if (has(0x400e, 0x4012) && has(0, 4) && big.data.length < 0x4010) return { lang: 'PIC-16:LE:16:PIC-16', why: 'PIC16: configuration word at 0x2007' };
  // HCS12: vectors at the top of the first 64 KiB, big-endian, and the other pages of 16 KiB far above
  const top = segs.find((s) => s.base <= 0xfffe && s.base + s.data.length === 0x10000), paged = top && segs.some((s) => s.base >= 0x80000 && s.base < 0x800000);
  if (paged) { const l = launch('HCS-12:BE:24:default', segs), t = l.starts.length ? flowTest('HCS-12:BE:24:default', segs, l.starts, { max: 4000 }) : null; if (t && t.insns >= 40 && t.sound >= 0.95) return { lang: 'HCS-12:BE:24:default', why: 'HCS12: vectors at 0xFF80 and pages of 16 KiB' }; }
  if (phantom(big.data) && has(0, 4)) {
    // Configuration words of their own at 0xF80000: dsPIC30F, dsPIC33F and PIC24H; the others keep them at the end of the flash
    const conf = has(0x1f00000, 0x1f00040), l = (conf ? ['dsPIC33F:LE:24:default', 'dsPIC30F:LE:24:default', 'PIC-24F:LE:24:default'] : ['PIC-24F:LE:24:default', 'dsPIC33E:LE:24:default', 'dsPIC33C:LE:24:default', 'dsPIC33F:LE:24:default']).map((x) => flowTest(x, segs, [0], { max: 4000 })).filter((t) => t.insns > 20).sort((a, b) => a.bad - b.bad)[0];
    if (l) return { lang: l.lang, why: `${/^ds/.test(l.lang) ? 'dsPIC or PIC24H' : 'PIC24'}: instructions of 24 bits stored in 32${conf ? ', configuration words at 0xF80000' : ''}` };
  }
  return null;
}
/** Processors recognized but without a disassembler here. */
export function foreign(segs: Part[]): string | null {
  const s = segs.find((x) => x.base === 0x8000) ?? segs[0]; if (!s) return null;
  let n = 0; while (n < 32 && s.data[n * 4] === 0x82 && s.data[n * 4 + 1] < 3) n++; if (n >= 8) return 'STM8 (interrupt table at 0x8000)';
  return null;
}
/** MSP430: the reset address is the last word of the 64 KiB space. */
function msp430(segs: Blocks['segs']): { entry: number; starts: number[] } | null {
  const s = segs.find((x) => x.base <= 0xfffe && x.base + x.data.length === 0x10000); if (!s) return null;
  const w = (a: number) => new Bin(s.data).u16(a - s.base), inside = (a: number) => a && a % 2 === 0 && a !== 0xffff && segs.some((x) => a >= x.base && a < x.base + x.data.length - 2), reset = w(0xfffe);
  if (!inside(reset) || reset > 0xff80) return null;
  const starts = new Set([reset]); for (let a = 0xfffc; a >= Math.max(s.base, 0xffc0); a -= 2) if (inside(w(a)) && w(a) < 0xff80) starts.add(w(a));
  return { entry: reset, starts: [...starts] };
}
/** Vector table of an image whose addresses are known: in each range, at its start or after a boot stage. */
export function tableIn(segs: Blocks['segs']): (Vectors & { seg: number }) | null {
  const where = segs.map((x) => ({ start: x.base, end: x.base + x.data.length }));
  for (let i = 0; i < segs.length; i++) for (const off of [0, 0x100, 0x200, 0x400, 0x1000, 0x2000, 0x4000, 0x8000]) { const r = vectorsAt(segs[i].data, off, where, segs[i].base); if (r) return { ...r, seg: i }; }
  return null;
}
export function fromBlocks(f: Uint8Array): RawImage | null {
  const r = decoded(f), v = r && rawVariant(r.lang, r.segs.map((s) => s.data)); return v ? { ...r!, lang: v.lang, notes: [...(r!.notes ?? []), ...v.notes] } : r;
}
function decoded(f: Uint8Array): RawImage | null {
  const k = blocks(f);
  if (!k || !k.segs.length) return null;
  const fam = k.family !== undefined ? UF2.get(k.family) : undefined, notes = [...k.notes], part = (lang: string, entry: number, starts: number[], thumb: number[], why: string, main = 0): RawImage => ({ format: k.kind, lang, base: k.segs[main].base, entry, segs: k.segs.map((x, i) => ({ name: i === main ? 'flash' : `range${i}`, addr: x.base, data: x.data, x: x.data.length > 64, w: false, off: -1 })), starts, thumb, os: 'baremetal', ...(fam ? { family: fam[0] } : {}), notes: [fam ? `family ${fam[0]}` : why, plural(k.segs.length, 'range'), ...notes] });
  // RP2350: its image definition gives the processor and, in RISC-V mode, the entry point
  let pb: ReturnType<typeof picobin> = null; for (const s of k.segs) if (s.data.length >= 256 && (pb = picobin(s.data))) { notes.push(picobinNote(pb)); break; }
  // ESP: the blocks hold a flash image, whose own header places the code
  if (fam && /^ESP/.test(fam[0])) for (const s of k.segs) { const r = esp(s.data); if (r) return { ...r, notes: [`family ${fam[0]}`, ...(r.notes ?? []), ...notes] }; }
  if (!fam || fam[1] === M) { const t = tableIn(k.segs); if (t) { const v = vectors(k.segs[t.seg].data, t.off), at = k.segs[t.seg].base + t.off; return { ...part(M, t.entry, v, v, `Cortex-M vector table at 0x${at.toString(16)}`, t.seg), tables: [[at, at + tableSize(k.segs[t.seg].data, t.off, (x) => inside(k.segs, x))]] }; } }
  if (!fam || fam[1].startsWith('avr8')) { const a = avr(k.segs); if (a) { const v = avrVariant(k.segs, [0], a.count); return part(v.lang, a.entry, a.starts, [], `AVR interrupt table at 0 (${a.count} entries), ${v.why}`); } }
  const big = k.segs.reduce((x, y) => (y.data.length > x.data.length ? y : x)), main = k.segs.indexOf(big);
  if (!fam && pb?.cpu === 'RISC-V') return part(RV, k.entry ?? pb.entry ?? big.base, [], [], 'RP2350, RISC-V mode', main);
  if (!fam) {
    const w = byPlaces(k.segs); if (w) { if (w.segs) k.segs = w.segs; const l = launch(w.lang, k.segs); return part(w.lang, l.entry ?? k.segs[main].base, l.starts, [], w.why, main); }
    // The code is followed from where each processor starts; only the right instruction set holds together
    const fit = foreign(k.segs) ? [] : fitCpu(k.segs, k.entry !== undefined && inside(k.segs, k.entry) ? k.entry : undefined), f0 = fit[0];
    if (f0 && (!fit[1] || f0.test.proof > 1.5 * fit[1].test.proof || fit[1].lang.startsWith('TI_MSP430'))) {
      const lang = f0.name === 'AVR' ? avrVariant(k.segs, [f0.entry]).lang : f0.lang, l = launch(lang, k.segs), t = f0.test;
      return part(lang, k.entry !== undefined && inside(k.segs, k.entry) ? k.entry : l.entry ?? f0.entry, [...new Set([f0.entry, ...l.starts])], [], `${f0.name}: ${t.insns} instructions followed from 0x${f0.entry.toString(16)}, ${t.bad + t.outside + t.clash} of them inconsistent`, Math.max(0, k.segs.findIndex((s) => f0.entry >= s.base && f0.entry < s.base + s.data.length)));
    }
  }
  if (fam) return part(fam[1], k.entry ?? pb?.entry ?? big.base, [], [], '', main);
  const said = k.title ? TITLES.find(([re]) => re.test(k.title!)) : undefined;
  if (said) { const l = launch(said[2], k.segs); return part(said[2], k.entry && inside(k.segs, k.entry) ? k.entry : l.entry ?? big.base, l.starts, [], `${said[1]}, named by the title of the file`, main); }
  // No known start: the instructions decide, when one processor stands out clearly
  const g = big.data.length >= 2048 && !foreign(k.segs) ? guessCpu(big.data) : [], top = g[0];
  if (top?.language && top.per_kib >= 0.8 && top.patterns >= 12 && (!g[1] || top.score >= 2 * g[1].score)) return part(/v8T$/.test(top.language) ? M : top.language, k.entry ?? big.base, [], [], `${top.processor}, judged by its instructions (${top.per_kib} typical patterns per KiB)`, main);
  return null;
}
const inside = (segs: Part[], a: number) => segs.some((s) => a >= s.base && a < s.base + s.data.length);
