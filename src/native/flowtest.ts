// Is this code written for that processor? The code is followed from its entry points, through jumps and calls: with the
// right instruction set every target is the start of an instruction inside the image and the same functions are called
// from several places; with a wrong one the path soon meets invalid instructions, leaves the image or overlaps itself.
import { Sleigh } from '../engines/sleigh/sleigh.ts';
import { Contexts } from '../engines/sleigh/context.ts';
import { OP } from '../engines/sleigh/sla.ts';
import { Page } from './pic16.ts';

export interface Part { base: number; data: Uint8Array }
export interface FlowTest {
  lang: string; /** Instructions followed. */ insns: number; /** Bytes they take. */ bytes: number; /** Invalid ones. */ bad: number; /** Targets outside the image. */ outside: number;
  /** Targets in the middle of an instruction. */ clash: number; calls: number; /** Calls to a function already called. */ again: number; returns: number;
  /** 0 to 1: share of what was met that holds together. */ sound: number; /** Weight of the evidence: functions called, called again, returns, share of the image covered. */ proof: number;
}
export function flowTest(lang: string, parts: Part[], entries: number[], o: { max?: number; context?: Record<string, number>; each?(at: number, data: Uint8Array): void } = {}): FlowTest {
  const s = Sleigh.get(lang), ctx = s.context(o.context ?? {}), cx = new Contexts(s), max = o.max ?? 600, code = s.codeSpace.index;
  const part = (a: number) => parts.find((p) => a >= p.base && a < p.base + p.data.length), fetch = (x: bigint, n: number) => { const a = Number(x), p = part(a); return p ? p.data.subarray(a - p.base, a - p.base + n) : null; };
  const out: FlowTest = { lang, insns: 0, bytes: 0, bad: 0, outside: 0, clash: 0, calls: 0, again: 0, returns: 0, sound: 0, proof: 0 };
  const page = /^PIC-16:.*PIC-16F?$/.test(lang) ? new Page() : null;
  const start = new Map<number, number>(), inner = new Set<number>(), todo = [...entries].reverse(), called = new Set<number>(), seen = new Set<number>(entries);
  while (todo.length && out.insns + out.bad < max) {
    page?.reset();
    for (let a = todo.pop()!; out.insns + out.bad < max;) {
      if (start.has(a)) break;
      if (inner.has(a)) { out.clash++; break; }
      if (!part(a)) { out.outside++; break; }
      let l; try { l = s.lift(BigInt(a), fetch, cx.get(a, ctx), false); } catch { out.bad++; start.set(a, 1); break; }
      if (l.commits.length || cx.has(a)) cx.note(a, l.len, l.commits, ctx, (x) => Number(x));
      out.insns++; out.bytes += l.len; start.set(a, l.len); for (let i = 1; i < l.len; i++) { if (start.has(a + i)) out.clash++; inner.add(a + i); }
      if (o.each) o.each(a, fetch(BigInt(a), l.len)!);
      let stop = false; const last = l.ops[l.ops.length - 1];
      if (page) { const d = fetch(BigInt(a), 2)!, t = page.step(a, d[0] | (d[1] << 8)), call = !(d[1] & 8); if (t >= 0) { if (call) { out.calls++; if (called.has(t)) out.again++; called.add(t); } if (!part(t)) out.outside++; else if (!seen.has(t)) { seen.add(t); todo.push(t); } if (!call) break; a += l.len; continue; } }
      for (const p of l.ops) {
        const t = p.in[0], to = t && t.space === code ? Number(t.off) : undefined;
        // A call of one byte (RST of the Z80) goes to one of eight fixed places: no evidence
        if (p.op === OP.CALL && to !== undefined) { if (l.len > 1) { out.calls++; if (called.has(to)) out.again++; called.add(to); } if (!part(to)) out.outside++; else if (!seen.has(to)) { seen.add(to); todo.push(to); } }
        else if ((p.op === OP.CBRANCH || p.op === OP.BRANCH) && to !== undefined) { if (to !== a) { if (!part(to)) out.outside++; else if (inner.has(to)) out.clash++; else if (!seen.has(to)) { seen.add(to); todo.push(to); } } if (p.op === OP.BRANCH && p === last) stop = true; }
        else if (p.op === OP.RETURN || p.op === OP.BRANCHIND) { if (p.op === OP.RETURN) out.returns++; if (p === last) stop = true; }
      }
      if (stop) break;
      a += l.len;
    }
  }
  const wrong = out.bad * 3 + out.outside + out.clash * 2, fns = out.calls - out.again, size = parts.reduce((x, p) => x + p.data.length, 0); out.sound = out.insns ? Math.max(0, 1 - (wrong * 8) / out.insns) : 0;
  // Functions called once prove little (any number is an address); those called again do, as does reading most of the image
  out.proof = out.sound ** 2 * (Math.min(fns, 2 + out.again * 2) + Math.min(out.again, fns * 2) * 2 + Math.min(out.returns, 2 + out.again) + (12 * out.bytes) / Math.max(1, size));
  return out;
}

// ───── Which processor ─────
const word = (parts: Part[], a: number, n: number, be: boolean): number => { const p = parts.find((x) => a >= x.base && a + n <= x.base + x.data.length); if (!p) return -1; let v = 0; for (let i = 0; i < n; i++) v = v * 256 + p.data[a - p.base + (be ? i : n - 1 - i)]; return v; };
const at = (...l: number[]) => l.filter((x) => x > 0);
/** Processors whose code starts at a known place: a fixed address, or the one kept in a reset vector. */
const CPUS: { name: string; lang: string; from(p: Part[], first: number): number[] }[] = [
  { name: 'AVR', lang: 'avr8:LE:24:xmega', from: (_p, f) => [f] },
  { name: '8051', lang: '8051:BE:16:default', from: (_p, f) => [f] },
  { name: 'MSP430', lang: 'TI_MSP430:LE:16:default', from: (p, f) => (word(p, 0xfffe, 2, false) > 0 ? at(word(p, 0xfffe, 2, false)) : [f]) },
  { name: 'MSP430X', lang: 'TI_MSP430X:LE:32:default', from: (p, f) => (word(p, 0xfffe, 2, false) > 0 ? at(word(p, 0xfffe, 2, false)) : [f]) },
  { name: 'PIC16', lang: 'PIC-16:LE:16:PIC-16F', from: (_p, f) => [f] }, { name: 'PIC18', lang: 'PIC-18:LE:24:PIC-18', from: (_p, f) => [f] }, { name: 'PIC24/dsPIC', lang: 'PIC-24F:LE:24:default', from: (_p, f) => [f] },
  { name: 'Z80', lang: 'z80:LE:16:default', from: (_p, f) => [f] }, { name: '6502', lang: '65C02:LE:16:default', from: (p) => at(word(p, 0xfffc, 2, false)) },
  { name: 'HC08/HCS08', lang: 'HCS08:BE:16:default', from: (p) => at(word(p, 0xfffe, 2, true)) }, { name: 'HC05', lang: 'HC05:BE:16:default', from: (p) => at(word(p, 0x1ffe, 2, true), word(p, 0x3ffe, 2, true)) }, { name: 'HC12/HCS12', lang: 'HCS-12:BE:24:default', from: (p) => at(word(p, 0xfffe, 2, true)) }, { name: '6809', lang: '6809:BE:16:default', from: (p) => at(word(p, 0xfffe, 2, true)) },
  { name: 'ARM', lang: 'ARM:LE:32:v7', from: (_p, f) => [f] }, { name: 'ARM (big-endian)', lang: 'ARM:BE:32:v7', from: (_p, f) => [f] },
  { name: 'MIPS (little-endian)', lang: 'MIPS:LE:32:default', from: (_p, f) => [f] }, { name: 'MIPS (big-endian)', lang: 'MIPS:BE:32:default', from: (_p, f) => [f] },
  { name: 'RISC-V 32 bits', lang: 'RISCV:LE:32:default', from: (_p, f) => [f] }, { name: 'PowerPC', lang: 'PowerPC:BE:32:default', from: (_p, f) => [f] },
  { name: '68000', lang: '68000:BE:32:default', from: (p, f) => at(word(p, f + 4, 4, true)) }, { name: 'SuperH (SH-2)', lang: 'SuperH:BE:32:SH-2', from: (p, f) => at(word(p, f, 4, true)) }, { name: 'SuperH (SH-4)', lang: 'SuperH4:LE:32:default', from: (_p, f) => [f] },
  { name: 'V850', lang: 'V850:LE:32:default', from: (_p, f) => [f] }, { name: 'M16C', lang: 'M16C/60:LE:16:default', from: (p) => at(word(p, 0xffffc, 3, false)) }, { name: 'TriCore', lang: 'tricore:LE:32:default', from: (_p, f) => [f] },
  { name: '8048', lang: '8048:LE:16:default', from: (_p, f) => [f] }, { name: 'x86 (real mode)', lang: 'x86:LE:16:Real Mode', from: (_p, f) => [f] },
];
export interface Fit { name: string; lang: string; entry: number; test: FlowTest }
/** Processors under which the code holds together, the best first. Contents that are not code give none: a short walk discards most processors, a long one the rest. “only”: a language already known by another clue, the only one to follow. */
export function fitCpu(parts: Part[], first = parts[0]?.base ?? 0, only?: string): Fit[] {
  const out: Fit[] = [], big = parts.reduce<Uint8Array>((p, q) => (q.data.length > p.length ? q.data : p), new Uint8Array()); let plain = 0;
  // Texts read as instructions of 8-bit processors: never taken for code
  for (const c of big) if ((c >= 0x20 && c < 0x7f) || c === 10 || c === 13 || c === 9) plain++;
  if (plain > big.length * 0.95) return out;
  for (const c of CPUS) {
    if (only !== undefined && !(c.lang.split(':')[0] === only.split(':')[0] && c.lang.split(':')[2] === only.split(':')[2])) continue;
    const e = c.from(parts, first); if (!e.length) continue;
    let t: FlowTest; try { t = flowTest(c.lang, parts, e); if (t.sound >= 0.85 && t.insns + t.bad >= 600) t = flowTest(c.lang, parts, e, { max: 6000 }); } catch { continue; }
    if (t.sound >= 0.92 && t.proof >= 14 && t.insns >= 40) out.push({ name: c.name, lang: c.lang, entry: e[0], test: t });
  }
  // The plain variant is kept when the extended one finds nothing more
  const rank = (f: Fit) => f.test.proof - (f.name === 'MSP430X' ? 0.01 : 0);
  return out.sort((a, b) => rank(b) - rank(a));
}
/** AVR: the classic parts see their first 64 registers 0x20 higher than IN and OUT do, the recent ones at the same address. Told apart by the registers the code uses. */
export function avrVariant(parts: Part[], entries: number[], vectors = 0): { lang: string; why: string } {
  let old = 0, recent = 0;
  const t = flowTest('avr8:LE:24:xmega', parts, entries, { max: 6000, each: (_a, d) => {
    const w = d[0] | (d[1] << 8), io = (w & 0xf000) === 0xb000 ? ((w >> 5) & 0x30) | (w & 15) : (w & 0xfc00) === 0x9800 ? (w >> 3) & 31 : -1, k = (w & 0xfc0f) === 0x9000 && d.length === 4 ? d[2] | (d[3] << 8) : -1;
    if ((io >= 0x20 && io < 0x2e) || (io >= 0x30 && io < 0x34) || (io >= 0x35 && io < 0x38) || (k >= 0x80 && k < 0x100 && (k & 0xf0) !== 0xa0)) old++; else if ((k >= 0x400 && k < 0x1000) || (k >= 0x40 && k < 0x44)) recent++;
  } });
  if (recent >= 2 && old * 4 < recent) return { lang: 'avr8:LE:24:xmega', why: `recent AVR: registers above 0x400 (${recent} accesses)` };
  const end = Math.max(...parts.map((p) => p.base + p.data.length)), big = vectors >= 55 || end > 0x20000;
  return { lang: big ? 'avr8:LE:16:atmega256' : 'avr8:LE:16:default', why: old ? `classic AVR: ${old} accesses to its registers` : t.insns ? 'classic AVR' : 'AVR' };
}
