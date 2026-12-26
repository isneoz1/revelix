// Small pieces of code the tools add around a program: jumps of the linker to a function too far for a direct call, and
// the helpers that stand for the table jump the first Thumb instruction set lacks.
import type { Program } from './program.ts';

export interface Stub { /** Where the stub goes. */ to: number; thumb: boolean; /** Its last instruction. */ at: number; size: number }

/** Jump over a long distance, or from one instruction set to the other (GNU ld, LLD, armlink). */
export function linkerStub(p: Program, a: number, thumb: boolean): Stub | null {
  const cpu = p.arch.cpu; if (cpu !== 'arm' && cpu !== 'arm64' || !p.isExec(a)) return null;
  const w = (o: number) => p.num(a + o, 4), h = (o: number) => p.num(a + o, 2);
  /** The address follows the code, its lowest bit telling the instruction set. */
  const far = (o: number, at: number): Stub | null => { const v = w(o), t = v - (v & 1), to = p.toOff(BigInt(t)); return p.isExec(to) && to !== a ? { to, thumb: (v & 1) === 1, at: a + at, size: o + 4 } : null; };
  if (cpu === 'arm64') {
    const x0 = w(0), wide = (o: number, plus: number, at: number): Stub | null => { const v = p.big(a + o, 8); if (v === undefined) return null; const to = p.toOff(BigInt.asUintN(64, v + BigInt(plus))); return p.isExec(to) ? { to, thumb: false, at: a + at, size: o + 8 } : null; };
    if (x0 === 0x58000050 && w(4) === 0xd61f0200) return wide(8, 0, 4);
    if (x0 === 0x58000090 && w(4) === 0x10000011 && w(8) === 0x8b110210 && w(12) === 0xd61f0200) { const v = p.big(a + 16, 8); if (v === undefined) return null; const to = a + 4 + Number(BigInt.asIntN(64, v)); return p.isExec(to) ? { to, thumb: false, at: a + 12, size: 24 } : null; }
    return null;
  }
  if (thumb) {
    const x0 = h(0), x1 = h(2);
    if (x0 === 0xb401 && x1 === 0x4802 && h(4) === 0x4684 && h(6) === 0xbc01 && h(8) === 0x4760) return far(12, 8);
    if (x0 === 0xb403 && x1 === 0x4801 && h(4) === 0x9001 && h(6) === 0xbd01) return far(8, 6);
    if ((x0 === 0xf85f || x0 === 0xf8df) && x1 === 0xf000) return far(4, 0);
    // movw ip, #low; movt ip, #high; bx ip
    if ((x0 & 0xfbf0) === 0xf240 && (x1 & 0x8f00) === 0x0c00 && (h(4) & 0xfbf0) === 0xf2c0 && (h(6) & 0x8f00) === 0x0c00 && h(8) === 0x4760) {
      const imm = (i: number) => ((h(i) & 15) << 12) | ((h(i) & 0x400) << 1) | ((h(i + 2) & 0x7000) >> 4) | (h(i + 2) & 255), v = imm(4) * 65536 + imm(0), to = p.toOff(BigInt(v - (v & 1)));
      return p.isExec(to) ? { to, thumb: (v & 1) === 1, at: a + 8, size: 10 } : null;
    }
    // “bx pc”: the rest is in the other instruction set
    if (!p.context.TMode && x0 === 0x4778 && a % 4 === 0 && (x1 === 0x46c0 || x1 === 0xe7fd)) return { to: a + 4, thumb: false, at: a, size: 4 };
    return null;
  }
  const x0 = w(0);
  if (x0 === 0xe51ff004) return far(4, 0);
  if (x0 === 0xe59fc000 && w(4) === 0xe12fff1c) return far(8, 4);
  return null;
}

/** Helper called in place of a table jump: it reads, behind its return address, the offset of the case to run. */
export interface CaseHelper { /** Its instructions, the ones of the stubs that lead to it included. */ path: number[]; at: number; /** Kind of its table: name of the libgcc function without its prefix, or of the Arm library. */ kind: 'uqi' | 'sqi' | 'uhi' | 'shi' | 'si' | 'switch8' | ''; name: string }

const GCC: [CaseHelper['kind'], number[]][] = [
  ['uqi', [0xb402, 0x4671, 0x0849, 0x0049, 0x5c09, 0x0049, 0x448e, 0xbc02]], ['sqi', [0xb402, 0x4671, 0x0849, 0x0049, 0x5609, 0x0049, 0x448e, 0xbc02]],
  ['uhi', [0xb403, 0x4671, 0x0849, 0x0040, 0x0049, 0x5a09, 0x0049, 0x448e, 0xbc03]], ['shi', [0xb403, 0x4671, 0x0849, 0x0040, 0x0049, 0x5e09, 0x0049, 0x448e, 0xbc03]],
  ['si', [0xb403, 0x4671, 0x3102, 0x0889, 0x0080, 0x0089, 0x5840, 0x1840, 0x4686, 0xbc03]],
];
const KEIL = [0xb430, 0x4674, 0x1e64, 0x7825, 0x1c64, 0x42ab];

/** Is there such a helper at this address? */
export function caseHelper(p: Program, t: number): CaseHelper | null {
  if (p.arch.cpu !== 'arm') return null;
  const path: number[] = []; let a = t;
  for (let hop = 0; hop < 3; hop++) { const s = linkerStub(p, a, true); if (!s || !s.thumb) break; for (let x = a; x <= s.at; x += (p.num(x, 2) & 0xf800) >= 0xe800 ? 4 : 2) path.push(x); a = s.to; }
  const h = (i: number) => p.num(a + i * 2, 2), is = (l: number[]) => l.every((v, i) => h(i) === v), back = (v: number) => v === 0x4770 || v === 0x46f7;
  if ((h(0) & 0xff00) !== 0xb400) return null;
  if (is(KEIL)) return { path: [...path, a], at: a, kind: 'switch8', name: '__ARM_common_switch8_thumb' };
  for (const [kind, l] of GCC) if (is(l) && back(h(l.length))) return { path: [...path, ...l.map((_, i) => a + i * 2), a + l.length * 2], at: a, kind, name: `__gnu_thumb1_case_${kind}` };
  // The same work written otherwise: the return address is taken first, one value is read with it, no branch
  if ((h(1) & 0xfff8) !== 0x4670) return null;
  const own: number[] = [a, a + 2]; let loads = 0;
  for (let i = 2; i < 16; i++) {
    const v = h(i); own.push(a + i * 2);
    if ((v & 0xf000) === 0x5000 && ((v >> 9) & 7) >= 3) loads++;
    if ((v & 0xff87) === 0x4700 || v === 0x46f7) return loads === 1 ? { path: [...path, ...own], at: a, kind: '', name: '' } : null;
    if ((v & 0xf000) >= 0xd000 || (v & 0xf500) === 0xb100 || (v & 0xff00) === 0xbd00) return null;
  }
  return null;
}
