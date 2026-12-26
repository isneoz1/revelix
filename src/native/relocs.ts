// Relocations of the objects of PA-RISC, AVR, Xtensa, MSP430 and Hexagon processors: how each number becomes a value,
// and where its bits go in the instruction. A value that does not fit is reported, never cut.
import type { Obj, ObjReloc } from './objects.ts';

type Sym = { v: number; name: string; ext: boolean; key: string };
/** What the linker lends to a relocation. */
interface Ctx {
  place: number; off: number; r16: (at?: number) => number; r32: (at?: number) => number; w16: (v: number, at?: number) => void; w32: (v: number, at?: number) => void; d: DataView; ptr: (t: number) => void; GOT: () => number; got0: number; bad: () => void;
  T: { tp: (a?: number) => number; dtv: (a?: number) => number; ie: () => number; gd: () => number; ld: () => number }; small: [number, number]; base: number; resolveName: (n: string) => number;
  /** A jump near the caller that leads to a far target; 0 when there is no room for it. */ island: (target: number, reach: number) => number;
}
const fits = (v: number, bits: number) => v >= -(2 ** (bits - 1)) && v < 2 ** (bits - 1);

// ---------- PA-RISC ----------
/** Bits of a value as the instructions of the PA-RISC scatter them. */
const pa21 = (x: number) => (x & 0x100000) >> 20 | (x & 0x0ffe00) >> 8 | (x & 0x180) << 7 | (x & 0x7c) << 14 | (x & 3) << 12;
const pa14 = (x: number) => (x & 0x1fff) << 1 | (x & 0x2000) >> 13, pa17 = (x: number) => (x & 0x10000) >> 16 | (x & 0xf800) << 5 | (x & 0x400) >> 8 | (x & 0x3ff) << 3, pa22 = (x: number) => (x & 0x200000) >> 21 | (x & 0x1f0000) << 5 | (x & 0xf800) << 5 | (x & 0x400) >> 8 | (x & 0x3ff) << 3;
/** ldil L'target,%r1; be,n R'target(%sr4,%r1) */
export const paJump = (target: number): number[] => [0x20200000 | pa21(target >>> 11), 0xe0202002 | pa17((target & 0x7ff) >> 2)].map((x) => x >>> 0);
function hppa(r: ObjReloc, S: Sym, c: Ctx) {
  const { place: P, r32, w32, GOT, got0, T, bad } = c, t = r.type, a = r.addend ?? 0;
  // The upper part is rounded with the addend, so that the parts of neighbouring addresses share it
  const LR = (x: number, add: number) => (x + Math.floor((add + 0x1000) / 0x2000) * 0x2000) >> 11 & 0x1fffff, RR = (x: number, add: number) => (x & 0x7ff) + (((add & 0x1fff) ^ 0x1000) - 0x1000);
  const left = (x: number, add = 0) => w32((r32() & 0xffe00000) | pa21(LR(x, add))), right = (x: number, add = 0) => w32((r32() & 0xffffc000) | pa14(RR(x, add))), L0 = (x: number) => w32((r32() & 0xffe00000) | pa21(x >> 11 & 0x1fffff)), R0 = (x: number) => w32((r32() & 0xffffc000) | pa14(x & 0x7ff));
  const branch = (bits: 17 | 22) => { let x = S.v + a - P - 8; if (!fits(x >> 2, bits)) { const i = c.island(S.v + a, 2 ** (bits + 1) - 64); if (!i) return bad(); x = i - P - 8; } w32(bits === 17 ? (r32() & 0xffe0e002) | pa17(x >> 2 & 0x1ffff) : (r32() & 0xfc00e002) | pa22(x >> 2 & 0x3fffff)); };
  switch (t) {
    case 0: case 128: case 232: case 233: return;
    case 1: w32(S.v + a); c.ptr(S.v + a); return; case 65: w32(S.v + a); c.ptr(S.v + a); return;
    case 2: left(S.v, a); return; case 6: right(S.v, a); return; case 3: w32((r32() & 0xffe0e002) | pa17(RR(S.v, a) >> 2 & 0x1ffff)); return; case 4: w32((r32() & 0xffe0e002) | pa17((S.v + a) >> 2 & 0x1ffff)); return;
    case 9: w32(S.v + a - P); return; case 10: left(S.v - P, a - 8); return; case 14: right(S.v - P, a - 8); return; case 11: w32((r32() & 0xffe0e002) | pa17(RR(S.v - P, a - 8) >> 2 & 0x1ffff)); return;
    case 12: branch(17); return; case 74: branch(22); return;
    case 18: case 26: left(S.v - got0, a); return; case 22: case 30: right(S.v - got0, a); return;
    case 34: L0(GOT() - got0); return; case 38: R0(GOT() - got0); return;
    case 66: L0(S.v + a); return; case 70: R0(S.v + a); return;
    // distances inside a section, for the tables that describe the frames
    case 41: case 49: w32(S.v + a - c.base); return; case 48: return;
    case 153: w32(T.tp(a)); return; case 154: left(T.tp(0), a); return; case 158: right(T.tp(0), a); return; case 162: L0(T.ie() - got0); return; case 166: R0(T.ie() - got0); return;
    case 234: L0(T.gd() - got0); return; case 235: R0(T.gd() - got0); return; case 237: L0(T.ld() - got0); return; case 238: R0(T.ld() - got0); return; case 236: case 239: return; case 240: left(T.dtv(0), a); return; case 241: right(T.dtv(0), a); return;
    case 242: w32(1); return; case 244: w32(T.dtv(a)); return;
    default: return bad();
  }
}

// ---------- AVR ----------
function avr(r: ObjReloc, S: Sym, c: Ctx) {
  const { place: P, r16, w16, bad } = c, t = r.type, v = S.v + (r.addend ?? 0), byte = (x: number) => c.d.setUint8(c.off, x & 255), ldi = (x: number) => w16((r16() & 0xf0f0) | (x & 0xf0) << 4 | x & 15), nth = (x: number, k: number) => Math.floor(x / 256 ** k) & 255;
  // The data are 8 MiB above the code: what an instruction holds is the address in their own space
  const data = v >= 0x800000 ? v - 0x800000 : v, code = v / 2;
  switch (t) {
    case 0: case 30: case 31: case 32: return; case 1: c.w32(v); return;
    case 2: { const x = (v - P - 2) >> 1; if (!fits(x, 7)) return bad(); w16((r16() & 0xfc07) | (x & 127) << 3); return; }
    case 3: { const x = (v - P - 2) >> 1; if (!fits(x, 12)) return bad(); w16((r16() & 0xf000) | x & 4095); return; }
    case 4: w16(data); c.ptr(v); return; case 5: if (code > 0xffff) return bad(); w16(code); c.ptr(v); return;
    case 6: ldi(nth(v, 0)); return; case 7: ldi(nth(v, 1)); return; case 8: ldi(nth(v, 2)); return; case 22: ldi(nth(v, 3)); return; case 19: ldi(v); return;
    case 9: ldi(nth(-v, 0)); return; case 10: ldi(nth(-v, 1)); return; case 11: ldi(nth(-v, 2)); return; case 23: ldi(nth(-v, 3)); return;
    case 12: ldi(nth(code, 0)); return; case 13: ldi(nth(code, 1)); return; case 14: ldi(nth(code, 2)); return; case 24: if (code > 0xffff) return bad(); ldi(nth(code, 0)); return; case 25: if (code > 0xffff) return bad(); ldi(nth(code, 1)); return;
    case 15: ldi(nth(-code, 0)); return; case 16: ldi(nth(-code, 1)); return; case 17: ldi(nth(-code, 2)); return;
    case 18: { const hi = code >> 16; w16((r16() & 0xfe0e) | (hi >> 1 & 31) << 4 | hi & 1); w16(code & 0xffff, c.off + 2); return; }
    case 20: w16((r16() & 0xd3f8) | (data & 0x20) << 8 | (data & 0x18) << 7 | data & 7); return; case 21: w16((r16() & 0xff30) | (data & 0x30) << 2 | data & 15); return;
    case 26: case 27: byte(v); return; case 28: byte(nth(v, 1)); return; case 29: byte(nth(v, 2)); return;
    case 33: w16((r16() & 0xf8f0) | (data >> 4 & 7) << 8 | data & 15); return; case 34: w16((r16() & 0xf9f0) | (data & 0x30) << 5 | data & 15); return; case 35: w16((r16() & 0xff07) | (data & 31) << 3); return;
    default: return bad();
  }
}

// ---------- Xtensa ----------
function xtensa(r: ObjReloc, S: Sym, c: Ctx, le: boolean) {
  const { place: P, bad } = c, t = r.type, v = S.v + (r.addend ?? 0), b = (i: number) => c.d.getUint8(c.off + i), w24 = () => (le ? b(0) | b(1) << 8 | b(2) << 16 : b(0) << 16 | b(1) << 8 | b(2)), set = (x: number) => { for (let i = 0; i < 3; i++) c.d.setUint8(c.off + i, x >>> (le ? 8 * i : 16 - 8 * i) & 255); };
  // The operand is at the end of the instruction: its high bits when the low byte comes first, its low bits otherwise
  const end = (x: number, n: number) => { const m = 2 ** n - 1, w = w24(); set(le ? (w & 2 ** (24 - n) - 1) | (x & m) << (24 - n) : (w & ~m) | x & m); };
  switch (t) {
    // what the linker could shorten, and sizes already known: the code is right as it is
    case 0: case 11: case 12: case 15: case 16: case 17: case 18: case 19: return; default: if (t >= 57 && t <= 65) return; if (t !== 20 && t !== 35) return bad(); break;
    case 1: case 6: { const x = c.r32() + v; c.w32(x); c.ptr(x >>> 0); return; } case 14: c.w32(v - P); return; case 52: c.w32(c.T.dtv(r.addend ?? 0)); return; case 53: c.w32(c.T.tp(r.addend ?? 0)); return;
  }
  const w = w24(), op = le ? w & 15 : w >>> 20, n = le ? w >> 4 & 3 : w >> 18 & 3, near = v - (P + 4);
  if (op === 1) { const x = (v - (P + 3 - (P + 3) % 4)) >> 2; if (x >= 0 || x < -65536) return bad(); end(x, 16); return; }
  // const16: the low half, or the high one for the other number
  if (op === 4) { end(t === 35 ? v >>> 16 : v & 0xffff, 16); return; }
  if (t === 35) return bad();
  if (op === 5) { const x = (v - (P - P % 4) - 4) >> 2; if (!fits(x, 18)) return bad(); end(x, 18); return; }
  if (op === 6 && n === 0) { if (!fits(near, 18)) return bad(); end(near, 18); return; }
  if (op === 6 && n === 1) { if (!fits(near, 12)) return bad(); end(near, 12); return; }
  if (op === 6 || op === 7) { const loop = op === 6 && n === 3; if (loop ? near < 0 || near > 255 : !fits(near, 8)) return bad(); end(near, 8); return; }
  if (op === 12) { if (near < 0 || near > 63) return bad(); if (le) { c.d.setUint8(c.off, (b(0) & 0xcf) | (near >> 4 & 3) << 4); c.d.setUint8(c.off + 1, (b(1) & 15) | (near & 15) << 4); } else { c.d.setUint8(c.off, (b(0) & 0xfc) | near >> 4 & 3); c.d.setUint8(c.off + 1, (b(1) & 0xf0) | near & 15); } return; }
  return bad();
}

// ---------- MSP430 ----------
function msp430(r: ObjReloc, S: Sym, c: Ctx, extended: boolean) {
  const { place: P, r16, w16, bad } = c, v = S.v + (r.addend ?? 0), jump = () => { const x = (v - P - 2) >> 1; if (!fits(x, 10)) return bad(); w16((r16() & 0xfc00) | x & 0x3ff); }, half = (x: number) => { if (x > 0xffff || x < -32768) return bad(); w16(x); }, high = (at: number, shift: number, x: number) => c.w16((r16(at) & ~(15 << shift)) | (x >> 16 & 15) << shift, at);
  if (!extended) switch (r.type) {
    case 0: case 10: return; case 1: c.w32(v); return; case 2: jump(); return; case 3: half(v); c.ptr(v); return; case 5: half(v); return; case 4: case 6: half(v - P); return; case 9: c.d.setUint8(c.off, v & 255); return; default: return bad();
  }
  // The extended processor has addresses of 20 bits: four of them are in the word before, or in the instruction itself
  switch (r.type) {
    case 0: case 18: case 21: return; case 1: c.w32(v); c.ptr(v); return; case 2: case 15: half(v); c.ptr(v); return; case 3: c.d.setUint8(c.off, v & 255); return; case 4: case 13: half(v - P); return; case 19: jump(); return; case 16: w16(v >> 16); return; case 17: c.w32(v - P); return;
    case 5: { const x = v - P; high(c.off, 7, x); w16(x, c.off + 4); return; } case 6: { const x = v - P; high(c.off, 0, x); w16(x, c.off + 4); return; } case 7: { const x = v - P; high(c.off, 0, x); w16(x, c.off + 6); return; }
    case 8: high(c.off, 7, v); w16(v, c.off + 4); return; case 9: high(c.off, 0, v); w16(v, c.off + 4); return; case 10: high(c.off, 0, v); w16(v, c.off + 6); return;
    case 11: high(c.off, 8, v); w16(v, c.off + 2); return; case 12: high(c.off, 0, v); w16(v, c.off + 2); return; case 14: { const x = v - P - 4; high(c.off, 0, x); w16(x, c.off + 2); return; }
    default: return bad();
  }
}

// ---------- Hexagon ----------
/** Bits of the instruction that take the 6 low bits of an extended operand, by its first byte. */
const HEX6: Record<number, number> = {
  0x38: 0x201f, 0x39: 0x201f, 0x3e: 0x1f80, 0x3f: 0x1f80, 0x40: 0x20f8, 0x41: 0x7e0, 0x42: 0x20f8, 0x43: 0x7e0, 0x44: 0x20f8, 0x45: 0x7e0, 0x46: 0x20f8, 0x47: 0x7e0, 0x6a: 0x1f80, 0x7c: 0x1f2000, 0x9a: 0xf60, 0x9b: 0xf60, 0x9c: 0xf60, 0x9d: 0xf60, 0x9f: 0x1f0100, 0xab: 0x3f, 0xad: 0x3f, 0xaf: 0x30078, 0xd7: 0x6020e0, 0xd8: 0x6020e0, 0xdb: 0x6020e0, 0xdf: 0x6020e0,
};
function hexagon(r: ObjReloc, S: Sym, c: Ctx) {
  const { place: P, r32, w32, GOT, got0, T, bad } = c, t = r.type, a = r.addend ?? 0, v = S.v + a, w = r32(), top = w >>> 24, duplex = !(w & 0xc000);
  /** Bits of a value put one by one where the mask has some, from the lowest. */
  const put = (m: number, x: number) => { let n = r32() & ~m; for (let i = 0, k = 0; i < 32; i++) if (m >>> i & 1) n |= (Math.floor(x / 2 ** k++) & 1) << i; w32(n); }, low = (m: number | undefined, x: number) => { if (duplex) m = 0x03f00000; if (!m) return bad(); put(m, x & 63); };
  const m16 = (): number | undefined => (top === 0x48 ? 0x061f20ff : top === 0x49 ? 0x061f3fe0 : top === 0x78 ? 0x00df3fe0 : top === 0xb0 ? 0x0fe03fe0 : top === 0x74 ? 0x1fe0 : HEX6[top]), m11 = top === 0xa1 ? 0x060020ff : 0x06003fe0, rel = v - P, near = (m: number, bits: number) => { if (!fits(rel >> 2, bits)) return bad(); put(m, rel >> 2); };
  // What each family of numbers designates: the table, the global table, the storage of a thread
  const of = (k: number): number => (k >= 37 && k <= 39 || k >= 66 && k <= 68 ? v - got0 : k >= 40 && k <= 43 || k >= 69 && k <= 71 ? GOT() - got0 : k >= 45 && k <= 48 || k >= 72 && k <= 74 ? T.dtv(a) : k >= 50 && k <= 53 || k >= 75 && k <= 77 ? T.gd() - got0 : k >= 54 && k <= 56 || k === 78 || k === 79 ? T.ie() : k >= 57 && k <= 60 || k >= 80 && k <= 82 ? T.ie() - got0 : k >= 61 && k <= 64 || k >= 83 && k <= 85 ? T.tp(a) : k >= 87 && k <= 93 ? T.ld() - got0 : v);
  switch (t) {
    case 0: return; case 1: case 36: near(0x1ff3ffe, 22); return; case 49: case 86: { const x = c.resolveName('__tls_get_addr') + a - P; if (!fits(x >> 2, 22)) return bad(); put(0x1ff3ffe, x >> 2); return; } case 2: near(0xdf20fe, 15); return; case 3: near(0x1f18, 7); return; case 14: near(0x202ffe, 13); return; case 15: near(0x3000fe, 9); return;
    case 6: w32(v); c.ptr(v); return; case 7: c.w16(v); return; case 8: c.d.setUint8(c.off, v & 255); return; case 31: w32(rel); return; case 44: w32(1); return; case 39: case 42: case 47: case 52: case 56: case 59: case 63: case 89: w32(of(t)); return;
    case 4: case 37: case 40: case 45: case 50: case 54: case 57: case 61: case 87: put(0xc03fff, of(t) & 0xffff); return; case 5: case 38: case 41: case 46: case 51: case 55: case 58: case 62: case 88: put(0xc03fff, Math.floor(of(t) / 65536) & 0xffff); return; case 13: put(0xc03fff, Math.floor(v / 65536) & 0xffff); put(0xc03fff, v & 0xffff); return;
    case 9: case 10: case 11: case 12: { const m = m16(), x = (v - c.small[0]) >> (t - 9); if (!m || x < 0 || x > 65535) return bad(); put(m, x); return; } case 43: case 48: case 53: case 60: case 64: case 90: { const m = m16(); if (!m) return bad(); put(m, of(t) & 0xffff); return; }
    // extended operands: 26 bits in the word before, the 6 others here
    case 16: put(0x0fff3fff, Math.floor(rel / 64)); return; case 17: case 66: case 69: case 72: case 75: case 78: case 80: case 83: case 91: put(0x0fff3fff, Math.floor(of(t) / 64)); return;
    case 18: put(0x1ff3ffe, rel & 63); return; case 19: put(0xdf20fe, rel & 63); return; case 20: put(0x202ffe, rel & 63); return; case 21: put(0x3000fe, rel & 63); return; case 22: put(0x1f18, rel & 63); return; case 65: low(HEX6[top], rel); return;
    case 23: case 67: case 70: case 73: case 76: case 79: case 81: case 84: case 92: low(m16(), of(t)); return; case 25: case 68: case 71: case 74: case 77: case 82: case 85: case 93: low(m11, of(t)); return;
    case 24: put(0x7e0, v & 63); return; case 26: put(0x203fe0, v & 63); return; case 27: put(0x3fe0, v & 63); return; case 28: low(top === 0xde ? 0xe020e8 : top === 0x3c ? 0x207f : 0x1fe0, v); return; case 29: low(0x1fe0, v); return; case 30: low(HEX6[top], v); return;
    default: return bad();
  }
}

export function otherReloc(o: Obj, r: ObjReloc, S: Sym, c: Ctx): void {
  switch (o.machine) {
    case 15: return hppa(r, S, c);
    case 83: return avr(r, S, c);
    case 94: return xtensa(r, S, c, o.le);
    // The numbers of the extended processor are others (a file for it, or made by the tools of Texas Instruments)
    case 105: return msp430(r, S, c, (o.flags & 0xff) === 45 || o.entry[7] === 64);
    case 164: return hexagon(r, S, c);
    default: // Others: only absolute addresses are safe
      if (r.addend !== null && r.type === 1 && o.bits === 32) { c.w32(S.v + r.addend); c.ptr(S.v + r.addend); return; }
      return c.bad();
  }
}
