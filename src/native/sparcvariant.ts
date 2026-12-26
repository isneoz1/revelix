// SPARC code that nothing describes (a raw image, a boot loader): V8 (LEON, sun4m), 32-bit code that uses the registers of V9, or
// 64-bit code. Its instructions say it: V8 alone has %psr, %wim and %tbr, V9 has conditions on 64 bits, shifts of 64 bits and its own
// privileged registers, and 64-bit code reaches its stack 2047 bytes above the pointer.
import type { VariantChoice } from './variants.ts';

/** What the code holds: instructions of V8 alone, of V9 alone, and accesses to a stack with the bias of 64-bit code. */
function look(parts: Uint8Array[]): { v8: number; v9: number; biased: number; total: number } {
  const s = { v8: 0, v9: 0, biased: 0, total: 0 }, STEP = 1024;
  for (const d of parts) {
    const w32 = (o: number) => ((d[o] << 24) | (d[o + 1] << 16) | (d[o + 2] << 8) | d[o + 3]) >>> 0;
    for (let a = 0; a + 4 <= d.length; a += STEP) {
      const end = Math.min(d.length - 3, a + STEP); let sure = 0;
      // data must not count: parts that hold the usual instructions (nop, ret, retl, restore, save, clr, mov)
      for (let o = a; o < end; o += 4) { const w = w32(o); if (w === 0x01000000 || w === 0x81c7e008 || w === 0x81c3e008 || w === 0x81e80000 || (w & 0xffffe000) >>> 0 === 0x9de3a000 || (w & 0xc1fff000) >>> 0 === 0x80102000 || (w & 0xc1ffffe0) >>> 0 === 0x80100000) sure++; }
      if (sure < 6 && sure * 4 < (end - a) / 16) continue;
      for (let o = a; o < end; o += 4) {
        const w = w32(o), op = w >>> 30, op3 = w >>> 19 & 63, rd = w >>> 25 & 31, rs1 = w >>> 14 & 31, imm = w >>> 13 & 1; s.total++;
        if (op === 0) { const op2 = w >>> 22 & 7, cc = w >>> 20 & 3, far = (w << 13) >> 13; if (op2 === 1 && !(cc & 1) && Math.abs(far) < 4096 && far) s.v9++; else if (op2 === 3 && !(w >>> 28 & 1) && (rd & 3) && !(w & 0x10000000)) s.v9++; }
        else if (op === 2) {
          if (op3 === 0x29 && !(w & 0x7ffff) || op3 === 0x2b && rd && !(w & 0x7ffff) || op3 === 0x31 && !rd && (w & 0x7ffff) || op3 === 0x38 && !rd && o + 8 <= d.length && (w32(o + 4) & 0xfff80000) >>> 0 === 0x81c80000) s.v8++;
          else if (op3 >= 0x25 && op3 <= 0x27 && (w & 0x1000) && !(w & 0xfc0) || op3 === 0x2c && (w & 0x40000) && !(w & 0x800) || op3 === 0x2f && (w & 0xc00) !== 0 || op3 === 0x32 && rd > 4 && rd < 16 || op3 === 0x2a && rs1 > 4 && rs1 < 16 && !(w & 0x3fff) || (op3 === 0x09 || op3 === 0x0d || op3 === 0x2d) && (imm || !(w & 0x1fe0)) || op3 === 0x3e && !(w & 0x7ffff) && rd < 2) s.v9++;
          if (op3 === 0 && (rs1 === 30 || rs1 === 14) && imm && (w & 0x1fff) >= 1500 && (w & 0x1fff) < 4096) s.biased++;
        } else if (op === 3) { if ((op3 === 0x0b || op3 === 0x0e) && (imm || !(w & 0x1fe0))) s.v9++; if ((rs1 === 14 || rs1 === 30) && imm && (w & 0x1fff) >= 1500 && (w & 0x1fff) < 4096) s.biased++; }
      }
    }
  }
  return s;
}

/** The language that reads these parts of an image, found as SPARC; null when they hold no code. */
export function sparcRaw(parts: Uint8Array[]): VariantChoice | null {
  const s = look(parts); if (s.total < 32) return null; const often = (n: number) => n >= 8 && n > s.total / 1000;
  if (often(s.v9) && often(s.biased) && s.v8 < s.v9 / 4) return { lang: 'sparc:BE:64:default', notes: [`64-bit code: ${s.biased} accesses to the stack 2047 bytes above its pointer, ${s.v9} instructions of V9`] };
  if (often(s.v9) && s.v8 < s.v9 / 4) return { lang: 'sparc:BE:32:V8plus', notes: [`${s.v9} instructions of V9 in 32-bit code: read with its 64-bit registers (V8+)`] };
  return { lang: 'sparc:BE:32:V8', notes: s.v8 ? [`${s.v8} instructions that only V8 has (%psr, %wim, %tbr, rett)`] : [] };
}
