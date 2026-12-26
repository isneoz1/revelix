// What a firmware puts in memory when it starts: its reset handler is run in the emulator, and the blocks it copies (or
// unpacks) from the image to RAM are kept. Functions and data then exist at the address where the program uses them.
import { Emulator } from './emulator.ts';
import type { Program } from '../native/program.ts';
import { plural } from '../util/cut.ts';

export interface Copied { addr: number; data: Uint8Array; /** Address of the original in the image, when the copy is plain. */ from?: number; /** Instructions run there by the start-up code (distinct addresses). */ ran: number }
export interface Startup { copied: Copied[]; steps: number; ms: number; stop: string }

class Halt extends Error {}
/** One loop that fills consecutive addresses. */
interface Run { lo: number; hi: number; /** End of what was really copied: zeros after it are only a clearing. */ real: number; bytes: Map<number, number>; delta?: number; plain: boolean; at: number }
/** Instructions of ordinary work after which a new copy belongs to the program itself, not to its start. */
const QUIET = 6000;

/** The emulator with devices that answer: a register gives what was written last, then whatever ends a wait loop. */
class Boot extends Emulator {
  readonly runs: Run[] = []; #run: Run | null = null; #zero = { end: -1, n: 0 }; active = 0;
  /** Last values read from the image or from memory filled earlier. */
  #seen: { a: number; b: Uint8Array; step: number }[] = [];
  #device = new Map<number, Uint8Array>(); #polls = new Map<number, number>(); #ready = false; readonly #memory = new Set<number>();
  readonly #isDevice: (a: number) => boolean; readonly #alias: (a: number) => number;
  constructor(p: Program, isDevice: (a: number) => boolean, alias: (a: number) => number) { super(p); this.#isDevice = isDevice; this.#alias = alias; this.#ready = true; }
  /** Was this page of memory written by the program? */
  written(a: number) { return this.#memory.has(Math.floor(a / 256)); }
  override readBytes(a: number, n: number): Uint8Array {
    if (!this.#ready) return super.readBytes(a, n);
    if (this.#isDevice(a)) {
      const v = this.#device.get(a), k = (this.#polls.get(this.pc) ?? 0) + 1, out = new Uint8Array(n); this.#polls.set(this.pc, k);
      if (v) out.set(v.subarray(0, n)); const turn = k > 3 ? Math.floor(k / 4) % 4 : 0;
      if (turn === 1) out.fill(255); else if (turn === 2) out.fill(0); else if (turn === 3) for (let i = 0; i < n; i++) out[i] ^= 255;
      return out;
    }
    const q = this.p.mapped(a) ? a : this.#alias(a), image = this.p.mapped(q); if (!image) this.map(q, n);
    const b = super.readBytes(q, n);
    // Bytes of the instruction itself are not data
    if (n <= 16 && (q < this.pc || q >= this.pc + 4) && (image || this.written(q))) { this.#seen.push({ a: q, b, step: this.steps }); if (this.#seen.length > 48) this.#seen.splice(0, 24); }
    return b;
  }
  override writeBytes(a: number, b: Uint8Array): void {
    if (!this.#ready) { super.writeBytes(a, b); return; }
    if (this.#isDevice(a)) { this.#device.set(a, b.slice()); return; }
    const q = this.p.mapped(a) ? a : this.#alias(a), n = b.length; if (this.p.mapped(q)) return; // flash memory: nothing changes
    this.map(a, n); super.writeBytes(a, b); this.#memory.add(Math.floor(a / 256));
    // The value just read, at the same distance as the previous one when several are equal
    const r = this.#run, on = r !== null && (a === r.hi || a + n === r.lo), same = (s: { b: Uint8Array }) => s.b.length === n && s.b.every((v, k) => v === b[k]); let hit = -1;
    for (let i = this.#seen.length - 1; i >= 0; i--) { const s = this.#seen[i]; if (this.steps - s.step > 32) break; if (!same(s)) continue; if (on && s.a - a === r!.delta) { hit = i; break; } if (hit < 0 || !on) hit = i; }
    const clear = b.every((v) => v === 0);
    // Zeros right after a copy that were not read at its distance: the clearing that follows it (.bss after .data)
    if (hit >= 0 && on && clear && a === r!.hi && this.#seen[hit].a - a !== r!.delta) hit = -1;
    if (clear) { this.#zero = a === this.#zero.end ? { end: a + n, n: this.#zero.n + n } : { end: a + n, n }; if (this.#zero.n >= 32) this.active = this.steps; }
    if (hit < 0) { if (on && clear && a === r!.hi && a - r!.real < 4096) { for (let i = 0; i < n; i++) r!.bytes.set(a + i, 0); r!.hi = a + n; } return; }
    const s = this.#seen[hit]; this.#seen.splice(hit, 1);
    const into = on ? r! : null, sp = Number(this.reg(this.conv.sp)) - Number(this.p.bias);
    if (!into && (a >= sp - 256 && a < sp + 256 || this.steps - this.active > QUIET)) { this.#run = null; return; }
    const z = into ?? { lo: a, hi: a, real: a, bytes: new Map<number, number>(), delta: s.a - a, plain: this.p.mapped(s.a), at: this.steps }; if (!into) { this.runs.push(z); this.#run = z; }
    for (let i = 0; i < n; i++) z.bytes.set(a + i, b[i]); if (s.a - a !== z.delta) z.plain = false;
    z.lo = Math.min(z.lo, a); z.hi = Math.max(z.hi, a + n); z.real = Math.max(z.real, a + n); if (z.real - z.lo >= 16) this.active = this.steps;
  }
}

/** Runs the start of a firmware until nothing more is copied; null when the program is not a firmware the emulator can start. */
export function startupMemory(p: Program, o: { steps?: number; ms?: number } = {}): Startup | null {
  if (p.os !== 'baremetal' || p.entry === undefined || p.arch.bits !== 32 || !p.isExec(p.entry)) return null;
  const lang = p.arch.lang, mips = lang.startsWith('MIPS'), m = lang.startsWith('ARM:') && !!p.context.TMode;
  if (!m && !mips && !/^(RISCV|ARM:)/.test(lang)) return null;
  // Addresses of the devices, for each family; the rest of the space is memory
  const bias = Number(p.bias), device = mips ? (a: number) => { const x = (a + bias) & 0x1fffffff; return x >= 0x1f800000 && x < 0x1f900000; } : (a: number) => { const x = a + bias; return (x >= 0x40000000 && x < 0x60000000) || x >= 0xa0000000; };
  const alias = mips ? (a: number) => { const x = a >= 0xa0000000 ? a - 0x20000000 : a + 0x20000000; return p.mapped(x) ? x : a; } : (a: number) => a;
  // The instructions bound the run, so that it gives the same memory on every machine; the time only guards against the worst
  // (it is counted once the engine of the processor is loaded)
  const max = o.steps ?? 4_000_000, limit = o.ms ?? 10_000, ran = new Set<number>(); let stop = '', e: Boot;
  try { e = new Boot(p, device, alias); } catch { return null; }
  const t0 = performance.now();
  try {
    const seg = p.seg(p.entry)!, tb = p.tables[0]?.[0] ?? seg.start; if (m) { const sp = p.num(tb, 4); if (sp >= 0x10000000 && sp < 0xa0000000) e.setReg('sp', BigInt(sp)); }
    e.jumpTo(p.va(p.entry) + (m || p.thumb.has(p.entry) ? 1n : 0n));
    for (let idle = 0; ;) {
      if (e.steps >= max) { stop = 'number of instructions'; break; }
      if ((e.steps & 1023) === 0 && performance.now() - t0 > limit) { stop = 'time'; break; }
      if (e.steps - e.active > (e.runs.length ? 20_000 : 400_000)) { stop = 'nothing more is copied'; break; }
      // A function that is not in the image (in the chip's own memory): it returns at once
      if (!p.mapped(e.pc) && !e.written(e.pc) && !p.mapped(alias(e.pc))) { if (++idle > 2000) { stop = 'code outside the image'; break; } const ra = e.conv.ra.reg; if (!ra) throw new Halt('no return address'); if (e.conv.ret) e.setReg(e.conv.ret, 0n); const v = e.reg(ra) + BigInt(e.conv.ra.plus ?? 0); if (p.toOff(v & ~1n) === e.pc) throw new Halt('endless loop'); e.jumpTo(v); continue; }
      const at = e.pc; if (!p.mapped(at) && ran.size < 1e6) ran.add(at); e.step(); if (e.pc === at) { stop = 'endless loop'; break; }
    }
  } catch (x: any) { stop = x.message; }
  const copied: Copied[] = []; let first = true;
  for (const r of e.runs.sort((x, y) => x.at - y.at)) {
    const n = r.real - r.lo; if (n < 16 || !first && n < 64 && !copied.some((c) => Math.abs(c.addr + c.data.length - r.lo) < 256 || Math.abs(r.real - c.addr) < 256)) continue;
    // Written twice: the first content is the one of the image
    if (copied.some((c) => r.lo < c.addr + c.data.length && r.real > c.addr)) continue;
    const data = new Uint8Array(n); for (const [a, v] of r.bytes) if (a < r.real) data[a - r.lo] = v; first = false;
    let n2 = 0; for (const a of ran) if (a >= r.lo && a < r.real) n2++;
    copied.push({ addr: r.lo, data, ...(r.plain && r.delta !== undefined ? { from: r.lo + r.delta } : {}), ran: n2 });
  }
  return { copied: copied.sort((x, y) => x.addr - y.addr), steps: e.steps, ms: Math.round(performance.now() - t0), stop };
}

/**
 * The memory of a firmware image once started: for an image that gives no memory layout of its own (raw binary, Intel HEX,
 * S-Record, UF2, DfuSe…), what its start-up code copies or unpacks to RAM is added to the program, and a loading note
 * says what was added and why the run stopped. Programs whose file gives the layout (ELF, PE, Mach-O) are left as they are.
 */
export function withStartup(p: Program): void {
  if (p.elf || p.pe || p.macho || p.copies.length || process.env.OPSIS_STARTUP === '0') return;
  let r: Startup | null; try { r = startupMemory(p); } catch { return; }
  if (!r) return;
  const n = p.addMemory(r.copied), one = (c: Copied) => `${p.fmt(c.addr)} (${plural(c.data.length, 'byte')}, ${c.from !== undefined ? `copied from ${p.fmt(c.from)}` : 'built by the code'})`;
  const what = n ? `memory filled at ${p.copies.map((c) => one(r.copied.find((x) => x.addr === c.addr)!)).join(', ')} added to the program` : 'no memory filled';
  (p.loadWarnings ??= []).push(`start-up code run in the emulator (${plural(r.steps, 'instruction')}): ${what}; stopped: ${r.stop}`);
}

/**
 * Memory filled at start-up is writable, as RAM is, so that no variable is taken for a constant. A block that the functions
 * found cover for the most part is code (copied to RAM to run faster): it becomes read-only, as the code of the image, and
 * the constants of its code are then known. Answers whether a block changed (the analysis is then to be made again).
 */
export function settleCopies(p: Program, covered: (segStart: number) => number): boolean {
  const code: string[] = [];
  for (const c of p.copies) {
    const s = p.seg(c.addr); if (!s || !s.w || s.start !== c.addr || c.code) continue;
    const k = covered(s.start); if (k * 2 < s.end - s.start) continue;
    s.w = false; c.code = true; code.push(`${p.fmt(c.addr)} (${Math.round((100 * k) / (s.end - s.start))} % in functions)`);
  }
  if (code.length) (p.loadWarnings ??= []).push(`memory filled at start-up taken for code, read-only: ${code.join(', ')}`);
  return code.length > 0;
}
