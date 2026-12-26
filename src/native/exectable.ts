// Andes processors: a 16-bit instruction (nds.exec.it, nds.nexec.it) executes a 32-bit one kept in a table, whose address is
// in the control register uitb. The linker fills the table with the instructions the program repeats most, so that a large
// part of the code goes through it. The table is found from the symbol or the section the linker leaves, or else from the
// start-up code, which writes its address to uitb.
import type { Program } from './program.ts';

export interface ExecTable { /** Address of the table. */ at: number; /** Its instructions, 32 bits each. */ words: number[]; /** What says where it is. */ from: string }
/** An index has 10 bits. */
const MOST = 1024;

/** The instructions at an address: they end at the first word that is not a 32-bit one (0x7f, longer elsewhere, is the packed SIMD of Andes). */
function read(p: Program, at: number, most: number): number[] {
  const out: number[] = []; for (let a = at; out.length < Math.min(most, MOST); a += 4) { const b = p.read(a, 4); if (!b || b.length < 4 || (b[0] & 3) !== 3 || ((b[0] & 0x1f) === 0x1f && (b[0] & 0x7f) !== 0x7f)) break; out.push((b[0] | b[1] << 8 | b[2] << 16 | b[3] << 24) >>> 0); }
  return out;
}
/** Addresses written to uitb: csrw uitb, rs, where rs was built by auipc or lui and an addition. */
function written(p: Program): number[] {
  const out: number[] = [];
  for (const s of p.execSegs) for (let o = 0, d = s.data; o + 4 <= d.length; o += 2) {
    if (d[o] !== 0x73 || d[o + 3] !== 0x80 || (d[o + 1] & 0x7f) !== 0x10 || d[o + 2] & 0xf0) continue;
    const rs = d[o + 1] >> 7 | (d[o + 2] & 15) << 1; if (!rs) continue;
    const h = (k: number) => d[k] | d[k + 1] << 8, w = (k: number) => (h(k) | h(k + 2) << 16) >>> 0;
    // back to the last instruction that starts the address, then forward from it to the write
    for (let k = o - 2; k >= Math.max(0, o - 64); k -= 2) {
      const x = k + 4 <= d.length ? w(k) : 0, up = (x & 0xfff) === (rs << 7 | 0x17) || (x & 0xfff) === (rs << 7 | 0x37), short = (h(k) & 0xef83) === (0x6001 | rs << 7) && rs !== 2; if (!up && !short) continue;
      let v = up ? (x & 0xfffff000) + ((x & 0x7f) === 0x17 ? s.start + k : 0) : ((h(k) >> 2 & 31) | (h(k) >> 7 & 32)) << 26 >> 14, at = k + (up ? 4 : 2);
      while (at < o) { const y = h(at); if ((y & 3) === 3) { const z = w(at); if ((z & 0xfffff) === (rs << 15 | rs << 7 | 0x13)) v += (z | 0) >> 20; at += 4; } else { if ((y & 0xef83) === (rs << 7 | 1)) v += ((y >> 2 & 31) | (y >> 7 & 32)) << 26 >> 26; at += 2; } }
      if (at === o) { const a = p.psize === 4 ? v >>> 0 : p.toOff(BigInt.asUintN(64, BigInt(v))); if (a > 0 && !(a & 3) && !out.includes(a)) out.push(a); break; }
    }
  }
  return out;
}
export function findExecTable(p: Program): ExecTable | null {
  const named = p.byName.get('_ITB_BASE_'), sec = p.elf?.sections.find((s) => s.name === '.exec.itable' && s.size >= 4);
  const tries: [number, number, string][] = [...(named ? [[named, sec ? sec.size >> 2 : MOST, 'symbol _ITB_BASE_'] as [number, number, string]] : []), ...(sec ? [[p.toOff(BigInt(sec.addr)), sec.size >> 2, 'section .exec.itable'] as [number, number, string]] : [])];
  for (const [at, most, from] of tries) { const words = at > 0 ? read(p, at, most) : []; if (words.length) return { at, words, from }; }
  for (const at of written(p)) { const words = read(p, at, MOST); if (words.length) return { at, words, from: 'address written to uitb' }; }
  return null;
}
