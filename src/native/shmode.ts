// SuperH SH-4: two bits of the floating-point status register give the instructions their meaning, FPSCR.PR (double or
// single precision) and FPSCR.SZ (moves of 8 or 4 bytes). The calling convention fixes them at the start of a function
// and after a call: SZ = 0 always, PR = 1 for code compiled for double precision (Linux), 0 for the other settings
// (consoles and most small systems). The code tells which: some instructions exist in one precision only.
import type { Program } from './program.ts';

/** Precision that an instruction requires: 1 double, 0 single, null when it says nothing. */
export function precision(w: number): 0 | 1 | null {
  if (w >>> 12 !== 15) return null;
  const op = w & 15, odd = (w & 0x110) !== 0;
  if (op <= 5) return odd ? 0 : null;
  if (op === 14) return 0;
  if (op !== 13) return null;
  switch ((w >>> 4) & 15) {
    case 8: case 9: case 7: case 14: return 0; // fldi0, fldi1, fsrra, fipr
    case 15: return (w & 0x3ff) === 0x1fd || !(w & 0x100) ? 0 : null; // ftrv, fsca
    case 10: case 11: return w & 0x100 ? null : 1; // fcnvsd, fcnvds
    case 2: case 3: case 6: return w & 0x100 ? 0 : null; // float, ftrc, fsqrt (fneg and fabs change the sign bit alone: compilers use them in both modes)
  }
  return null;
}
/** Arithmetic whose operands have the size of the current precision. */
export const arithmetic = (w: number): boolean => w >>> 12 === 15 && ((w & 15) <= 5 || ((w & 15) === 13 && [2, 3, 6].includes((w >>> 4) & 15)));
/** Changes FPSCR by a value (lds, lds.l), or its bit PR (fpchg). */
export const changes = (w: number): boolean => (w & 0xf0ff) === 0x406a || (w & 0xf0ff) === 0x4066 || w === 0xf7fd;

/** Bit PR at the start of the functions of a program. The code is followed from the known functions (a straight reading would
 *  take the constants between them for instructions): what is met before any change of FPSCR decides, then what is met behind one. */
export function entryPrecision(p: Program): 0 | 1 {
  const before = [0, 0], behind = [0, 0], seen = new Set<number>(), starts = new Set<number>(), pool = new Set<number>(), work: [number, number][] = [];
  const inside = (a: number) => p.segs.some((s) => s.x && a >= s.start && a + 2 <= s.start + s.data.length), start = (a: number) => { if (a % 2 === 0 && !starts.has(a) && inside(a)) { starts.add(a); work.push([a, 0]); } };
  const run = () => {
    while (work.length) {
      let [a, flips] = work.pop()!; const held = new Map<number, number>();
      for (let left = -1; left !== 0; a += 2) {
        if (left > 0) left--; if (seen.has(a) || pool.has(a) || !inside(a) || seen.size > 4e6) break; seen.add(a);
        const w = p.num(a, 2), n = (w >>> 8) & 15, k = precision(w);
        if (k !== null) (flips ? behind : before)[k ^ (flips & 1)]++; if (changes(w)) flips++;
        const go = (t: number) => { if (!seen.has(t)) work.push([t, flips]); }, last = () => { left = 1; }; // the delay slot is read, then the path ends
        if (w >>> 12 === 9) pool.add(a + 4 + 2 * (w & 255)); else if (w >>> 8 === 0xc7) for (let c = (a & ~3) + 4 + 4 * (w & 255), i = 0; i < 8; i += 2) pool.add(c + i);
        else if (w >>> 12 === 13) { const c = (a & ~3) + 4 + 4 * (w & 255); pool.add(c); pool.add(c + 2); if (inside(c)) held.set(n, p.toOff(BigInt(p.num(c, 4)))); }
        else if (w >>> 8 === 0x89 || w >>> 8 === 0x8b || w >>> 8 === 0x8d || w >>> 8 === 0x8f) go(a + 4 + 2 * ((w << 24) >> 24));
        else if (w >>> 12 === 10) { go(a + 4 + 2 * ((w << 20) >> 20)); last(); } else if (w >>> 12 === 11) start(a + 4 + 2 * ((w << 20) >> 20));
        else if ((w & 0xf0ff) === 0x400b) start(held.get(n) ?? -1); else if ((w & 0xf0ff) === 0x402b || (w & 0xf0ff) === 0x0023 || w === 0x000b || w === 0x002b) last();
      }
    }
  };
  for (const s of p.starts) start(s.addr); for (const s of p.byName.values()) start(s); if (p.entry !== null && p.entry !== undefined) start(p.entry); run();
  // Few functions known (an image without symbols): what stands behind the end of a function, constants left out, begins another one
  if (before[0] + before[1] < 8) for (const s of p.segs) {
    if (!s.x) continue; const end = s.start + Math.min(s.data.length, 8 << 20) - 6;
    for (let a = s.start; a < end; a += 2) { const w = p.num(a, 2); if (w >>> 12 === 13) { const c = (a & ~3) + 4 + 4 * (w & 255); pool.add(c); pool.add(c + 2); } else if (w >>> 12 === 9) pool.add(a + 4 + 2 * (w & 255)); }
    for (let a = s.start; a < end; a += 2) if (p.num(a, 2) === 0x000b) { let t = a + 4; while (pool.has(t) || t < end && (p.num(t, 2) === 9 || p.num(t, 2) === 0)) t += 2; start(t); }
    run();
  }
  const said = before[0] !== before[1] ? before : behind; return said[0] === said[1] ? (p.os === 'linux' ? 1 : 0) : said[0] > said[1] ? 0 : 1;
}
/** Gives the program the modes its functions start with. */
export function settleModes(p: Program): void {
  if (!/^SuperH4:/.test(p.arch.lang)) return;
  p.context.FP_PR ??= entryPrecision(p); p.context.FP_SZ ??= 0;
}
