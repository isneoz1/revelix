// Processor of raw code (firmware, memory excerpt, headerless code): the characteristic instructions
// of each architecture (returns, prologues, epilogues, calls) are counted, on aligned words and in
// both endiannesses, as binwalk -A does, then the density per kilobyte is reported.

interface Sig { m: number; v: number; w: number; n2?: { m: number; v: number } }
interface Arch { id: string; name: string; lang: string; width: 2 | 4; be: boolean; sigs: Sig[] }
const S = (m: number, v: number, w: number, n2?: { m: number; v: number }): Sig => ({ m: m >>> 0, v: v >>> 0, w, n2 });
const both = (id: string, name: string, lang: (be: boolean) => string, width: 2 | 4, sigs: Sig[]): Arch[] => [
  { id: id + '-le', name: name + ' (little-endian)', lang: lang(false), width, be: false, sigs },
  { id: id + '-be', name: name + ' (big-endian)', lang: lang(true), width, be: true, sigs },
];
const ARCHS: Arch[] = [
  ...both('arm', 'ARM 32 bits (A32)', (be) => `ARM:${be ? 'BE' : 'LE'}:32:v8`, 4, [S(0xffffffff, 0xe12fff1e, 3), S(0xffff4000, 0xe92d4000, 2), S(0xffff8000, 0xe8bd8000, 2), S(0xffffffff, 0xe49df004, 2), S(0xffffffff, 0xe1a0f00e, 2), S(0xfffff000, 0xe24dd000, 1), S(0xfffff000, 0xe52de000, 2), S(0xfffff000, 0xe49df000, 2)]),
  ...both('thumb', 'ARM Thumb / Thumb-2', (be) => `ARM:${be ? 'BE' : 'LE'}:32:v8T`, 2, [S(0xffff, 0x4770, 3), S(0xff00, 0xb500, 1), S(0xff00, 0xbd00, 1), S(0xff00, 0xb500, 3, { m: 0xff00, v: 0xaf00 }), S(0xffff, 0xb5f0, 2), S(0xffff, 0xb580, 2), S(0xffff, 0xb510, 2), S(0xffff, 0xb5b0, 2), S(0xffff, 0xb570, 2), S(0xffff, 0xb5f8, 2), S(0xffff, 0xb538, 2), S(0xffff, 0xb530, 2), S(0xffff, 0xbdf0, 2), S(0xffff, 0xbd80, 2), S(0xffff, 0xbd10, 2), S(0xffff, 0xbdb0, 2), S(0xffff, 0xbd70, 2), S(0xffff, 0xbdf8, 2), S(0xffff, 0xbd38, 2), S(0xffff, 0xbd30, 2), S(0xffff, 0xe92d, 2, { m: 0x4000, v: 0x4000 }), S(0xffff, 0xe8bd, 2, { m: 0x8000, v: 0x8000 }), S(0xf800, 0xf000, 0.3, { m: 0xd000, v: 0xd000 })]),
  ...both('arm64', 'ARM 64 bits (AArch64)', (be) => `AARCH64:${be ? 'BE' : 'LE'}:64:v8A`, 4, [S(0xffffffff, 0xd65f03c0, 3), S(0xffc07fff, 0xa9807bfd, 3), S(0xffc07fff, 0xa9007bfd, 2), S(0xffffffff, 0x910003fd, 3), S(0xffffffff, 0xd503233f, 2), S(0xffffffff, 0xd50323bf, 2), S(0xffffffff, 0xd503245f, 1)]),
  ...both('mips', 'MIPS 32 bits', (be) => `MIPS:${be ? 'BE' : 'LE'}:32:default`, 4, [S(0xffffffff, 0x03e00008, 3), S(0xffff8000, 0x27bd8000, 2), S(0xffff0000, 0xafbf0000, 2), S(0xffff0000, 0x8fbf0000, 2)]),
  ...both('mips64', 'MIPS 64 bits', (be) => `MIPS:${be ? 'BE' : 'LE'}:64:default`, 4, [S(0xffffffff, 0x03e00008, 3), S(0xffff8000, 0x67bd8000, 2), S(0xffff0000, 0xffbf0000, 2), S(0xffff0000, 0xdfbf0000, 2)]),
  ...both('ppc', 'PowerPC 32 bits', (be) => `PowerPC:${be ? 'BE' : 'LE'}:32:default`, 4, [S(0xffffffff, 0x4e800020, 3), S(0xffffffff, 0x7c0802a6, 3), S(0xffffffff, 0x7c0803a6, 2), S(0xffff8000, 0x94218000, 2)]),
  ...both('ppc64', 'PowerPC 64 bits', (be) => `PowerPC:${be ? 'BE' : 'LE'}:64:default`, 4, [S(0xffffffff, 0x4e800020, 3), S(0xffffffff, 0x7c0802a6, 3), S(0xffffffff, 0x7c0803a6, 2), S(0xffff8003, 0xf8218001, 2), S(0xffff0003, 0xf8010000, 1)]),
  { id: 'riscv64', name: 'RISC-V 64 bits', lang: 'RISCV:LE:64:default', width: 2, be: false, sigs: [S(0xffff, 0x8067, 3, { m: 0xffff, v: 0x0000 }), S(0xffff, 0x8082, 2), S(0x707f, 0x3023, 2, { m: 0x01ff, v: 0x0011 }), S(0xffff, 0x0113, 2, { m: 0x800f, v: 0x8001 }), S(0xe07f, 0xe006, 2), S(0xef83, 0x6082, 2)] },
  { id: 'riscv32', name: 'RISC-V 32 bits', lang: 'RISCV:LE:32:default', width: 2, be: false, sigs: [S(0xffff, 0x8067, 3, { m: 0xffff, v: 0x0000 }), S(0xffff, 0x8082, 2), S(0x707f, 0x2023, 2, { m: 0x01ff, v: 0x0011 }), S(0xffff, 0x0113, 2, { m: 0x800f, v: 0x8001 }), S(0xe07f, 0xc006, 2), S(0xef83, 0x4082, 2)] },
  { id: 'sparc', name: 'SPARC', lang: 'sparc:BE:32:default', width: 4, be: true, sigs: [S(0xffffffff, 0x81c3e008, 3), S(0xffffffff, 0x81c7e008, 3), S(0xffffffff, 0x81e80000, 2), S(0xffffe000, 0x9de3a000, 2)] },
  ...both('sh4', 'SuperH (SH-4)', (be) => `SuperH4:${be ? 'BE' : 'LE'}:32:default`, 2, [S(0xffff, 0x000b, 3, { m: 0xffff, v: 0x0009 }), S(0xffff, 0x4f22, 3), S(0xffff, 0x4f26, 3), S(0xffff, 0x2fe6, 2), S(0xffff, 0x6ef3, 2)]),
  { id: 'm68k', name: 'Motorola 68000', lang: '68000:BE:32:default', width: 2, be: true, sigs: [S(0xffff, 0x4e75, 2), S(0xffff, 0x4e56, 3), S(0xffff, 0x4e5e, 3), S(0xffff, 0x48e7, 2), S(0xffff, 0x4cdf, 2)] },
  { id: 'avr', name: 'AVR 8 bits', lang: 'avr8:LE:16:default', width: 2, be: false, sigs: [S(0xffff, 0x9508, 3), S(0xffff, 0x9518, 2), S(0xffff, 0x93cf, 2), S(0xffff, 0x93df, 2), S(0xffff, 0x91cf, 2), S(0xffff, 0x91df, 2)] },
  { id: 'msp430', name: 'TI MSP430', lang: 'TI_MSP430:LE:16:default', width: 2, be: false, sigs: [S(0xffff, 0x4130, 3), S(0xffff, 0x1300, 2), S(0xfff0, 0x1200, 1), S(0xfff0, 0x4130, 1)] },
  { id: 'loongarch64', name: 'LoongArch 64 bits', lang: 'Loongarch:LE:64:lp64d', width: 4, be: false, sigs: [S(0xffffffff, 0x4c000020, 3), S(0xffc003ff, 0x02c00063, 2), S(0xffc003ff, 0x29c00061, 2), S(0xffc003ff, 0x28c00061, 2)] },
  { id: 'xtensa', name: 'Xtensa', lang: 'Xtensa:LE:32:default', width: 2, be: false, sigs: [S(0xffff, 0xf00d, 3), S(0xffff, 0xf01d, 3), S(0x0fff, 0x0136, 1)] },
];
/** x86 patterns (variable length): byte search at any position. */
const X86: { id: string; name: string; lang: string; pats: [(number | null)[], number][] }[] = [
  { id: 's390x', name: 'IBM z/Architecture (s390x) — identification only', lang: '', pats: [[[0x07, 0xfe], 2], [[0xeb, null, 0xf0, null, 0x00, 0x24], 3], [[0xeb, null, 0xf0, null, 0x00, 0x04], 3], [[0xa7, 0xfb], 1], [[0xc0, 0xe5], 1], [[0xb9, 0x04, 0x00], 1]] },
  { id: 'x86', name: 'x86 32 bits', lang: 'x86:LE:32:default', pats: [[[0x55, 0x89, 0xe5], 3], [[0x55, 0x8b, 0xec], 3], [[0xc9, 0xc3], 2], [[0x5d, 0xc3], 2], [[0xf3, 0x0f, 0x1e, 0xfb], 3], [[0x83, 0xec], 0.5]] },
  { id: 'x64', name: 'x86-64', lang: 'x86:LE:64:default', pats: [[[0x55, 0x48, 0x89, 0xe5], 3], [[0x48, 0x83, 0xec], 2], [[0x48, 0x89, 0x5c, 0x24], 2], [[0xf3, 0x0f, 0x1e, 0xfa], 3], [[0x41, 0x5f, 0xc3], 2], [[0x41, 0x5e, 0xc3], 2], [[0x41, 0x5c, 0xc3], 2], [[0x48, 0x8b, 0x05], 1], [[0x48, 0x8d, 0x0d], 1]] },
];

export interface CpuGuess { id: string; processor: string; language: string; score: number; per_kib: number; patterns: number; alignment?: number }

const bitsOf = (m: number) => { let k = 0; for (let v = m >>> 0; v; v &= v - 1) k++; return k; };
/** Number of hits that a random draw (Poisson law with mean e) exceeds only once in a thousand. */
function quantile(e: number): number {
  if (e > 40) return Math.ceil(e + 3.1 * Math.sqrt(e));
  let k = 0, p = Math.exp(-e), cdf = p;
  while (1 - cdf >= 0.001 && k < 400) { k++; p *= e / k; cdf += p; }
  return k;
}
/** Share of a pattern beyond chance: only the hits above the 99.9% quantile of a random draw count. */
const lift = (hits: number, positions: number, fixed: number) => Math.max(0, hits - quantile(positions * 2 ** -fixed));

export function guessCpu(b: Uint8Array): CpuGuess[] {
  const n = b.length, kb = Math.max(1, n / 1024), out: CpuGuess[] = [];
  for (const a of ARCHS) {
    let best = { s: 0, hits: 0, al: 0 };
    const steps = a.width === 4 ? [0, 2] : [0];
    for (const al of steps) {
      const cnt = new Float64Array(a.sigs.length);
      let positions = 0;
      for (let i = al; i + a.width <= n; i += a.width) {
        const w = a.width === 4 ? (a.be ? ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0 : (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0) : a.be ? (b[i] << 8) | b[i + 1] : b[i] | (b[i + 1] << 8);
        positions++;
        if (w === 0 || w === (a.width === 4 ? 0xffffffff : 0xffff)) continue;
        for (let k = 0; k < a.sigs.length; k++) {
          const g = a.sigs[k];
          if ((w & g.m) >>> 0 !== g.v) continue;
          if (g.n2) { if (i + 2 * a.width > n) continue; const j2 = i + a.width, w2 = a.width === 4 ? 0 : a.be ? (b[j2] << 8) | b[j2 + 1] : b[j2] | (b[j2 + 1] << 8); if ((w2 & g.n2.m) !== g.n2.v) continue; }
          cnt[k]++;
        }
      }
      let sc = 0, hits = 0;
      a.sigs.forEach((g, k) => { hits += cnt[k]; sc += g.w * lift(cnt[k], positions, bitsOf(g.m) + (g.n2 ? bitsOf(g.n2.m) : 0)); });
      if (sc > best.s) best = { s: sc, hits, al };
    }
    out.push({ id: a.id, processor: a.name, language: a.lang, score: Math.round(best.s * 10) / 10, per_kib: Math.round((best.s / kb) * 100) / 100, patterns: best.hits, ...(best.al ? { alignment: best.al } : {}) });
  }
  for (const x of X86) {
    let sc = 0, hits = 0;
    for (const [p, w] of x.pats) {
      let c = 0;
      const first = p[0]!;
      for (let i = 0; i + p.length <= n; i++) { if (b[i] !== first) continue; let ok = true; for (let k = 1; ok && k < p.length; k++) if (p[k] !== null && b[i + k] !== p[k]) ok = false; if (ok) c++; }
      hits += c; sc += w * lift(c, n, 8 * p.filter((v) => v !== null).length);
    }
    out.push({ id: x.id, processor: x.name, language: x.lang, score: Math.round(sc * 10) / 10, per_kib: Math.round((sc / kb) * 100) / 100, patterns: hits });
  }
  // Real code gives several patterns per kilobyte beyond chance; compressed or encrypted data: nothing
  return out.filter((g) => g.score > 0).sort((p, q) => q.score - p.score);
}
