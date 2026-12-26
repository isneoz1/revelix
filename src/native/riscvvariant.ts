// RISC-V processors do not all have the same instructions: makers add theirs on the same opcodes, and sets of the standard
// share codes too (Zcmp has those of the compressed loads and stores of doubles). A program says which it was built for in
// its attributes (.riscv.attributes); when it says nothing, its code is looked at. Same rules for a program, an object or a
// library. The variants are those of engines/sleigh/fixriscv.ts.
import { Sleigh } from '../engines/sleigh/sleigh.ts';
import { joined, VARIANTS } from '../engines/sleigh/fixriscv.ts';
import { buildAttributes } from './attributes.ts';

/** The architecture a program was built for, as the assembler wrote it: “rv32i2p1_m2p0_c2p0_xtheadba1p0”. Null without one. */
export function riscvArch(attributes: Uint8Array): string | null {
  // 5: the architecture
  const v = buildAttributes(attributes).get('riscv')?.get(5); return typeof v === 'string' && v ? v.toLowerCase() : null;
}

/** The extensions of an architecture, with their versions (two numbers; none written: 0.0). */
export function extensions(arch: string): Map<string, [number, number]> {
  const out = new Map<string, [number, number]>(), m = /^rv(?:32|64|128)(.*)$/.exec(arch.trim()); if (!m) return out;
  const add = (n: string, v?: string) => { const [a, b] = (v ?? '0p0').split('p').map(Number); out.set(n, [a, b || 0]); };
  // single letters (“i2p0”, or “imac” when no version is written), then names that start with z, s or x, one to a part
  for (let part of m[1].split('_')) while (part) {
    const q = /^[zsx][a-z0-9-]/.test(part) ? /^(.+?)(\d+p\d+)?$/.exec(part)! : /^([a-z])(\d+p\d+|\d+)?/.exec(part); if (!q) break;
    add(q[1], q[2] && !q[2].includes('p') ? `${q[2]}p0` : q[2]); part = part.slice(q[0].length);
  }
  return out;
}

/** Makers whose instructions no variant reads: they are shown as custom0 to custom3, with their fields. */
const OTHERS: [RegExp, string][] = [[/^xcv|^xcorev|^xpulp/, 'CORE-V'], [/^xsf|^xsifive/, 'SiFive'], [/^xventana/, 'Ventana'], [/^xqc|^xqi/, 'Qualcomm'], [/^xmips/, 'MIPS'], [/^xesp/, 'Espressif'], [/^xsmt/, 'SpacemiT'], [/^xrivos/, 'Rivos'], [/^xai/, 'Esperanto'], [/^x/, 'an unknown maker']];

export interface RiscvChoice { lang: string; notes: string[] }
const lang = (bits: 32 | 64, parts: string[]): string => `RISCV:LE:${bits}:${parts.length ? parts.join('+') : 'default'}`;
const known = (id: string): boolean => id in VARIANTS || joined(id) !== null || id.endsWith(':default');

/** From what a program declares (several architectures: the objects of a library). */
function declared(archs: string[], bits: 32 | 64): RiscvChoice {
  const all = new Map<string, [number, number]>(); for (const a of archs) for (const [n, v] of extensions(a)) all.set(n, v);
  const names = [...all.keys()], own = (re: RegExp) => names.some((n) => re.test(n)), notes: string[] = [], parts: string[] = [];
  if (own(/^x(?:andes|v5|nds)/)) parts.push(all.has('zcb') ? 'AndeStar_v5_Zcb' : 'AndeStar_v5');
  else if (own(/^xthead/)) parts.push('XThead');
  else if (own(/^xxl/)) parts.push('Nuclei');
  else if (own(/^xw(?:ch|$)/) && bits === 32) parts.push('XW');
  // packed SIMD of a draft before 0.9.2, from nobody in particular: the opcode was the old one
  else { const p = all.get('p'); if (p && p[0] === 0 && p[1] > 0 && p[1] < 9) parts.push('Nuclei'); }
  if (all.has('zclsd') && bits === 32) parts.push('Zclsd'); else if (own(/^zcm[pt]$/)) parts.push('Zcmp');
  if (own(/^xxlvw$/) && bits === 32) parts.push('Xxlvw');
  const read = /^x(?:andes|v5|nds|thead|xl|w(?:ch|$))/, rest = names.filter((n) => n.startsWith('x') && !read.test(n));
  for (const [re, who] of OTHERS) { const mine = rest.filter((n) => re.test(n)); if (mine.length) { notes.push(`built for the instructions of ${who} (${mine.slice(0, 8).join(', ')}${mine.length > 8 ? '…' : ''}): shown as custom0 to custom3 with their fields`); for (const n of mine) rest.splice(rest.indexOf(n), 1); } }
  if (all.has('xtheadvector')) notes.push('built for the vectors of T-Head (xtheadvector, the draft 0.7.1): they are read here as those of the version 1.0, whose encodings and rules differ in part');
  if (own(/^z(?:f|d|h|hf)inx/)) notes.push('floating point kept in the integer registers (Zfinx): the disassembly names f registers where the processor uses the x register of the same number');
  const id = lang(bits, parts); return { lang: known(id) ? id : lang(bits, parts.slice(0, 1)), notes };
}

interface Seen { total: number; doubles: number; singles: number; push: number; pop: number; fld: number; flw: number; ops: Map<number, number>; words: number[] }
/** One pass over code, instruction after instruction. */
function look(code: Uint8Array[]): Seen {
  const s: Seen = { total: 0, doubles: 0, singles: 0, push: 0, pop: 0, fld: 0, flw: 0, ops: new Map(), words: [] };
  for (const d of code) for (let i = 0, n = Math.min(d.length, 8 << 20); i + 2 <= n;) {
    const h = d[i] | d[i + 1] << 8; if (!h) { i += 2; continue; } s.total++;
    if ((h & 3) !== 3) {
      const f3 = h >> 13, k = h & 0xff03; i += 2; if ((h & 3) === 1) continue;
      if (k === 0xb802 && (h >> 4 & 15) >= 4) s.push++; else if ((k === 0xba02 || k === 0xbc02 || k === 0xbe02) && (h >> 4 & 15) >= 4) s.pop++; else if (f3 === 1) s.fld++; else if (f3 === 3 || f3 === 7) s.flw++;
      continue;
    }
    if (i + 4 > n) break; const w = (h | d[i + 2] << 16 | d[i + 3] << 24) >>> 0, op = w & 127, f3 = w >>> 12 & 7; i += 4;
    if (op === 0x53 || op >= 0x43 && op <= 0x4f && (op & 3) === 3) { const f = w >>> 25 & 3; if (f === 1) s.doubles++; else s.singles++; }
    else if (op === 0x07 || op === 0x27) { if (f3 === 3) s.doubles++; else if (f3 === 2 || f3 === 1) s.singles++; }
    else if (op === 0x0b || op === 0x2b || op === 0x5b || op === 0x7b || op === 0x7f) { s.ops.set(op, (s.ops.get(op) ?? 0) + 1); if (s.words.length < 4000) s.words.push(w); }
  }
  return s;
}
/** The part of these words that a variant reads as instructions of its maker. */
function fit(id: string, words: number[]): number {
  const g = Sleigh.get(id); let ok = 0;
  for (const w of words) { const b = Uint8Array.from([w & 255, w >>> 8 & 255, w >>> 16 & 255, w >>> 24, 0, 0, 0, 0]); try { if (!/^custom/.test(g.disasm(0x1000n, (a: bigint, n: number) => { const o = Number(a) - 0x1000, r = new Uint8Array(n); r.set(b.subarray(o, o + n)); return r; }).mnemonic)) ok++; } catch { /* not an instruction there */ } }
  return words.length ? ok / words.length : 0;
}

const MAKER: Record<string, string> = { XThead: 'T-Head', AndeStar_v5: 'Andes', Nuclei: 'Nuclei' };
/** From the code alone. Each rule needs instructions that the usual reading makes impossible or never seen in a program; more of them in a raw image, where some data may pass for code. */
function observed(code: Uint8Array[], bits: 32 | 64, raw = false): RiscvChoice {
  const s = look(code), parts: string[] = [], notes: string[] = [], often = (n: number) => (raw ? n >= 16 && n > s.total / 1000 : n >= 8 && n > s.total / 5000), op = (...l: number[]) => l.reduce((t, x) => t + (s.ops.get(x) ?? 0), 0);
  if (often(op(0x0b, 0x2b, 0x5b, 0x7b, 0x7f))) {
    // T-Head has custom-0 only; Andes custom-0 to custom-2; Nuclei custom-3, and custom-2 from the global pointer
    const c = often(op(0x7b)) ? ['Nuclei'] : often(op(0x2b)) || often(op(0x5b)) ? ['AndeStar_v5', 'Nuclei'] : often(op(0x7f)) ? ['Nuclei', 'AndeStar_v5'] : ['XThead'];
    const best = c.map((x) => [x, fit(lang(bits, [x]), s.words)] as const).sort((a, b) => b[1] - a[1])[0];
    if (best[1] >= 0.9) { parts.push(best[0]); notes.push(`${s.words.length >= 4000 ? 'more than 4000' : s.words.length} instructions of ${MAKER[best[0]]} in the code, nothing declared: ${lang(bits, [best[0]])} reads them`); }
    else notes.push(`${op(0x0b, 0x2b, 0x5b, 0x7b)} instructions of an unknown maker, shown as custom0 to custom3 with their fields`);
  }
  // Without double precision its compressed loads and stores are other instructions (a constant among the code may look like
  // one of its instructions: a few do not count)
  const few = (n: number, of: number) => n <= Math.max(2, of / 20);
  if (few(s.doubles, s.fld + s.push + s.pop)) {
    if (s.push >= 3 && s.pop >= 3 && s.push + s.pop > s.total / 20000) { parts.push('Zcmp'); notes.push(`${s.push} cm.push in the code, nothing declared: read with Zcmp`); }
    else if (bits === 32 && !parts.length && often(s.fld)) { parts.push('XW'); notes.push(`${s.fld} compressed loads of bytes or halfwords of WCH in the code, nothing declared: RISCV:LE:32:XW reads them`); }
  }
  if (bits === 32 && few(s.singles + s.doubles, s.flw) && often(s.flw)) { if (parts[parts.length - 1] === 'Zcmp') parts.pop(); parts.push('Zclsd'); notes.push(`${s.flw} compressed loads and stores of pairs of registers in the code, nothing declared: read with Zclsd`); }
  const id = lang(bits, parts); return { lang: known(id) ? id : lang(bits, parts.slice(0, 1)), notes };
}

/**
 * What an instruction says about being one, in bits: positive when a program would hold it more often than chance would write it.
 * Loads and stores of words have aligned displacements, branches are short, constants small, and many fields allow few values.
 */
function likely(w: number, wide: boolean): number {
  const op = w & 127, f3 = w >>> 12 & 7, f7 = w >>> 25, imm = (w | 0) >> 20, disp = op === 0x23 || op === 0x27 ? ((w | 0) >> 25 << 5) | (w >>> 7 & 31) : imm;
  switch (op) {
    case 0x03: case 0x23: case 0x07: case 0x27: {
      if (op === 0x23 && f3 > (wide ? 3 : 2) || op === 0x03 && (f3 === 7 || !wide && (f3 === 3 || f3 === 6))) return -8; if ((op & 4) && f3 !== 2 && f3 !== 3) return 0;
      const k = f3 & 3; return k === 0 ? 0 : disp & (1 << k) - 1 ? -6 : k; }
    case 0x13: if (f3 === 1 || f3 === 5) { const x = wide ? f7 >> 1 : f7; return (wide ? [0, 0x10, 0x18, 0x0a, 0x12, 0x1a] : [0, 0x20, 0x30, 0x14, 0x24, 0x34]).includes(x) ? 3 : -4; } return imm >= -64 && imm < 64 ? 4 : -0.5;
    case 0x1b: return f3 === 0 ? (imm >= -64 && imm < 64 ? 4 : -0.5) : (f3 === 1 || f3 === 5) && wide && [0, 0x20, 0x30, 0x04].includes(f7) ? 3 : -6;
    case 0x33: return [0, 1, 0x20, 5, 7, 0x10, 4, 0x30, 0x14, 0x24, 0x34].includes(f7) ? 3 : -3;
    case 0x3b: return wide && [0, 1, 0x20, 4, 0x10, 0x30].includes(f7) ? 4 : -4;
    case 0x63: { if (f3 === 2 || f3 === 3) return -8; const d = (w | 0) >> 31 << 12 | (w >>> 7 & 1) << 11 | (w >>> 25 & 63) << 5 | (w >>> 8 & 15) << 1; return d >= -512 && d < 512 ? 3 : -2; }
    case 0x67: return f3 ? -8 : 1; case 0x73: return f3 === 4 && !(w >>> 31) ? -4 : 0; case 0x0f: return f3 > 2 ? -8 : 0;
    case 0x2f: return f3 < 2 || f3 > (wide ? 3 : 2) ? -4 : 0; case 0x17: case 0x37: case 0x6f: return 0;
    case 0x53: case 0x43: case 0x47: case 0x4b: case 0x4f: return 0;
    case 0x0b: case 0x2b: case 0x5b: case 0x7b: case 0x7f: case 0x57: case 0x77: return 0; default: return -4;
  }
}
/** The parts of a raw image that look like code. Data must not count: one word in eight there would be an instruction of a maker. */
export function codeParts(d: Uint8Array, wide: boolean): Uint8Array[] {
  const out: Uint8Array[] = [], STEP = 512; let from = -1, i = 0;
  for (let a = 0; a < d.length; a += STEP) {
    const end = Math.min(d.length, a + STEP); let score = 0, n = 0;
    for (i = Math.max(i, a); i + 2 <= end;) {
      const h = d[i] | d[i + 1] << 8; n++; if ((h & 3) !== 3) { i += 2; if (!h || (h & 0xef83) === 0x4002 || (h & 0xe003) === 0 && !(h & 0x1fe0) || (h & 0xf07f) === 0x6001) score -= 4; continue; }
      if (i + 4 > d.length) break; score += likely((h | d[i + 2] << 16 | d[i + 3] << 24) >>> 0, wide); i += 4;
    }
    const code = score >= 24 && score > n / 4; if (code && from < 0) from = a; if (from >= 0 && (!code || end === d.length)) { out.push(d.subarray(from, code ? end : a)); from = -1; }
  }
  return out;
}
/** The variant that reads a raw image, whose only witness is its code. The language given or found is the usual one. */
export function riscvRaw(id: string, parts: Uint8Array[]): RiscvChoice | null {
  const m = /^RISCV:LE:(32|64):default$/.exec(id); if (!m) return null;
  const code = parts.flatMap((d) => codeParts(d, m[1] === '64')); if (!code.length) return null;
  const r = observed(code, m[1] === '64' ? 64 : 32, true); return r.notes.length ? r : null;
}

/** The variant of RISC-V that reads a program, from its attributes when it has some, else from its code; what is worth saying about it. */
export function riscvVariant(code: Uint8Array[], bits: 32 | 64, attributes: Uint8Array[] = []): RiscvChoice {
  const archs = [...new Set(attributes.map(riscvArch).filter((x): x is string => !!x))];
  return archs.length ? declared(archs, bits) : observed(code, bits);
}
