// Where a raw image was meant to be loaded. Four independent clues, each with what supports it: an interrupt vector
// table (Cortex-M), the dynamic table a linker left behind (objcopy of a relocatable ELF), the addresses of the texts
// (the base under which the most addresses found in the code fall exactly on the start of a string), and the calls to
// fixed addresses (the base under which the functions called start right behind the end of another one).
import { cortexM } from './mcu.ts';
import { Sleigh } from '../engines/sleigh/sleigh.ts';
import { OP } from '../engines/sleigh/sla.ts';
import { plural } from '../util/cut.ts';

export interface BaseGuess { base: number; clue: string; detail: string; /** Share of confidence, 0 to 1. */ sure: number; entry?: number }

// ───── Dynamic table left by the linker ─────
export interface LeftDynamic { at: number; bits: 32 | 64; le: boolean; base: number; strtab: number; symtab: number; symbols: { name: string; value: number; size: number; info: number }[]; needed: string[] }
/** ELF dynamic table of an image without headers: the addresses it gives, its symbols and the base that makes them coincide. */
export function leftDynamic(d: Uint8Array): LeftDynamic | null {
  const b = Buffer.from(d.buffer, d.byteOffset, d.length), n = b.length;
  for (const bits of [32, 64] as const) for (const le of [true, false]) {
    const w = bits / 8, rd = (o: number) => (bits === 32 ? (le ? b.readUInt32LE(o) : b.readUInt32BE(o)) : Number(le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o))), sent = bits === 32 ? 16 : 24;
    // DT_SYMENT (11) with the size of a symbol: rare enough to start from
    const key = Buffer.alloc(w * 2); if (bits === 32) { if (le) { key.writeUInt32LE(11, 0); key.writeUInt32LE(sent, 4); } else { key.writeUInt32BE(11, 0); key.writeUInt32BE(sent, 4); } } else if (le) { key.writeBigUInt64LE(11n, 0); key.writeBigUInt64LE(BigInt(sent), 8); } else { key.writeBigUInt64BE(11n, 0); key.writeBigUInt64BE(BigInt(sent), 8); }
    for (let k = b.indexOf(key), tries = 0; k >= 0 && tries < 64; k = b.indexOf(key, k + 1), tries++) {
      if (k % 4) continue;
      const tag = (o: number) => rd(o), ok = (t: number) => t <= 37 || (t >= 0x60000000 && t <= 0x7fffffff);
      let a = k; while (a >= 2 * w && ok(tag(a - 2 * w)) && tag(a - 2 * w) !== 0 && k - a < 512 * 2 * w) a -= 2 * w;
      const t = new Map<number, number>(), needed: number[] = []; let end = -1;
      for (let o = a; o + 2 * w <= n && o < a + 512 * 2 * w; o += 2 * w) { const g = tag(o); if (g === 0) { end = o; break; } if (!ok(g)) break; if (g === 1) needed.push(rd(o + w)); else if (!t.has(g)) t.set(g, rd(o + w)); }
      const strA = t.get(5), symA = t.get(6), size = t.get(10); if (end < 0 || strA === undefined || symA === undefined || !size || size > n) continue;
      const diff = strA - symA, zero = Buffer.alloc(sent);
      for (let s = b.indexOf(zero); s >= 0; s = b.indexOf(zero, s + 4)) {
        if (s % 4) { s -= s % 4; continue; }
        const str = s + diff; if (str < 0 || str + size > n || b[str] !== 0 || b[str + size - 1] !== 0) continue;
        const base = symA - s, max = t.has(4) && t.get(4)! - base >= 0 && t.get(4)! - base + 8 <= n ? (le ? b.readUInt32LE(t.get(4)! - base + 4) : b.readUInt32BE(t.get(4)! - base + 4)) : diff > 0 ? Math.floor(diff / sent) : 100_000;
        if (base < 0 || base % 16) continue;
        // Every other table it names lies inside the image
        if ([4, 7, 17, 23, 0x6ffffef5].some((g) => t.has(g) && (t.get(g)! < base || t.get(g)! - base >= n))) continue;
        const syms: LeftDynamic['symbols'] = []; let good = true;
        const name = (o: number) => { const e = b.indexOf(0, str + o); return b.toString('latin1', str + o, e); };
        for (let i = 1; i < Math.min(max, 100_000) && s + (i + 1) * sent <= n; i++) { const o = s + i * sent, nm = le ? b.readUInt32LE(o) : b.readUInt32BE(o); if (nm >= size) { if (t.has(4) || i < 2) good = false; break; } const x = name(nm); if (x && !/^[\x21-\x7e]{1,512}$/.test(x)) { if (t.has(4)) good = false; break; } syms.push(bits === 32 ? { name: x, value: rd(o + 4), size: rd(o + 8), info: b[o + 12] } : { name: x, value: rd(o + 8), size: rd(o + 16), info: b[o + 4] }); }
        const named = syms.filter((x) => x.name);
        if (good && named.length && named.length >= syms.length * 0.8 && named.every((x) => /^[A-Za-z_$.][\w$.@]*$/.test(x.name))) return { at: a, bits, le, base, strtab: str, symtab: s, symbols: syms, needed: needed.filter((x) => x < size).map(name) };
      }
    }
  }
  return null;
}

// ───── Addresses of the texts ─────
/** Offsets where a text starts (after a zero byte or at an aligned place), longest first kept. */
function texts(b: Uint8Array, max: number): number[] {
  const out: number[] = [];
  for (let i = 0; i < b.length;) {
    let j = i; while (j < b.length && ((b[j] >= 0x20 && b[j] < 0x7f) || b[j] === 9 || b[j] === 10 || b[j] === 13)) j++;
    if (j - i >= 8 && b[j] === 0 && (i === 0 || b[i - 1] === 0 || i % 4 === 0)) out.push(i);
    i = j + 1;
  }
  if (out.length <= max) return out;
  const step = out.length / max; return Array.from({ length: max }, (_, i) => out[Math.floor(i * step)]);
}
const s16 = (v: number) => (v << 16) >> 16;
/** 32-bit addresses the code uses: words of the literal pools, or pairs of instructions that build them. */
function addresses(b: Buffer, lang: string, max: number): number[] {
  const le = /:LE:/.test(lang), out = new Set<number>(), w32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o));
  if (/^MIPS/.test(lang)) { const hi = new Int32Array(32), at = new Int32Array(32).fill(-1000); for (let o = 0; o + 4 <= b.length; o += 4) { const w = w32(o), op = w >>> 26, rs = (w >>> 21) & 31, rt = (w >>> 16) & 31; if (op === 15) { hi[rt] = w << 16; at[rt] = o; } else if ((op === 9 || op === 13) && rs && o - at[rs] < 64) out.add((op === 9 ? hi[rs] + s16(w) : hi[rs] | (w & 0xffff)) >>> 0); } }
  else if (/^PowerPC/.test(lang)) { const hi = new Int32Array(32), at = new Int32Array(32).fill(-1000); for (let o = 0; o + 4 <= b.length; o += 4) { const w = w32(o), op = w >>> 26, d = (w >>> 21) & 31, a = (w >>> 16) & 31; if (op === 15 && !a) { hi[d] = w << 16; at[d] = o; } else if (op === 14 && a && o - at[a] < 64) out.add((hi[a] + s16(w)) >>> 0); else if (op === 24 && o - at[d] < 64) out.add((hi[d] | (w & 0xffff)) >>> 0); } }
  else if (/^RISCV/.test(lang)) { const hi = new Int32Array(32), at = new Int32Array(32).fill(-1000); for (let o = 0; o + 4 <= b.length;) { const h = b.readUInt16LE(o); if ((h & 3) !== 3) { if ((h & 0xe003) === 0x6001 && ((h >> 7) & 31) > 2) { const r = (h >> 7) & 31; hi[r] = ((((h >> 2) & 31) | ((h >> 7) & 32)) << 26) >> 14; at[r] = o; } else if ((h & 0xe003) === 0x0001) { const r = (h >> 7) & 31; if (r && o - at[r] < 64) out.add((hi[r] + (((((h >> 2) & 31) | ((h >> 7) & 32)) << 26) >> 26)) >>> 0); } o += 2; continue; } const w = b.readUInt32LE(o), op = w & 0x7f, rd = (w >>> 7) & 31, rs = (w >>> 15) & 31; if (op === 0x37) { hi[rd] = w & 0xfffff000; at[rd] = o; } else if (op === 0x13 && !((w >>> 12) & 7) && o - at[rs] < 64) out.add((hi[rs] + (w >> 20)) >>> 0); o += 4; } }
  else if (/^sparc/.test(lang)) { const hi = new Int32Array(32), at = new Int32Array(32).fill(-1000); for (let o = 0; o + 4 <= b.length; o += 4) { const w = w32(o), rd = (w >>> 25) & 31; if (((w & 0xc1c00000) >>> 0) === 0x01000000) { hi[rd] = w << 10; at[rd] = o; } else if (w >>> 30 === 2 && ((w >>> 19) & 63) === 2 && (w >>> 13) & 1 && o - at[(w >>> 14) & 31] < 64) out.add((hi[(w >>> 14) & 31] | (w & 0x3ff)) >>> 0); } }
  if (/:64:/.test(lang)) for (let o = 0; o + 8 <= b.length; o += 8) { const v = Number(le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o)); if (v > 0x1000 && v < 2 ** 52) out.add(v); }
  else for (let o = 0; o + 4 <= b.length; o += 4) { const v = w32(o); if (v > 0x1000 && v !== 0xffffffff && (v & 0xffff) !== 0) out.add(v); }
  const l = [...out]; if (l.length <= max) return l;
  const step = l.length / max; return Array.from({ length: max }, (_, i) => l[Math.floor(i * step)]);
}
export function byTexts(d: Uint8Array, lang: string): { base: number; hits: number; /** Hits left when the base moves by a few bytes. */ near: number; /** Margin of the next best base. */ second: number; texts: number; addresses: number } | null {
  const b = Buffer.from(d.buffer, d.byteOffset, d.length), s = texts(b, 1500), a = addresses(b, lang, 60_000); if (s.length < 8 || a.length < 8) return null;
  const votes = new Map<number, number>();
  // A base is a multiple of 4 KiB: only the pairs with the same low 12 bits can vote for one
  const low: number[][] = Array.from({ length: 4096 }, () => []); for (const x of a) low[x % 4096].push(x);
  for (const o of s) for (const x of low[o & 0xfff]) { const base = x - o; if (base >= 0) votes.set(base, (votes.get(base) ?? 0) + 1); }
  // A dense table of addresses meets any base: what counts is how much is lost when the base moves by a few bytes
  const set = new Set(a), at = (k: number) => { let n = 0; for (const o of s) if (set.has(k + o)) n++; return n; };
  let base = -1, hits = 0, second = 0, best = 0, near = 0;
  for (const [k, v] of [...votes].sort((x, y) => y[1] - x[1]).slice(0, 300)) { if (v < 3 || v <= second) break; const c = v - Math.max(at(k + 4), at(k - 4), at(k + 8), at(k - 8), at(k + 16), at(k - 16)); if (c > best) { second = best; best = c; hits = v; near = v - c; base = k; } else if (c > second) second = c; }
  return base < 0 || hits < 3 ? null : { base, hits, near, second, texts: s.length, addresses: a.length };
}

// ───── Calls to fixed addresses ─────
/** Processors that call by absolute address, and the size of their address space. */
const ABSOLUTE: [RegExp, number][] = [[/^TI_MSP430X/, 0x100000], [/^(TI_MSP430|8051|z80|8085|65\w*|HC\w+|68HC|6805|6809|H6309|M8C|MCS96)/i, 0x10000], [/^HCS-12|^HCS12/, 0x10000], [/^68000|^Coldfire/, 0x1000000], [/^(PIC-1[78]|M16C)/, 0x100000]];
export function byCalls(d: Uint8Array, lang: string): { base: number; hits: number; targets: number; second: number } | null {
  const room = ABSOLUTE.find(([re]) => re.test(lang))?.[1]; if (!room || d.length < 256 || d.length > room) return null;
  const s = Sleigh.get(lang), ctx = s.context({}), n = Math.min(d.length, 0x40000), step = Math.max(1, s.align), MOVE = 0x400 * step;
  const targets = new Map<number, number>(), starts = new Set<number>([0]); let fresh = false;
  const fetch = (by: number) => (x: bigint, k: number) => { const a = Number(x) - by; return a >= 0 && a < d.length ? d.subarray(a, a + k) : null; };
  for (let a = 0; a < n;) {
    if (fresh && (d[a] === 0xff || d[a] === 0)) { a += step; continue; }
    if (fresh) { starts.add(a); fresh = false; }
    let l; try { l = s.lift(BigInt(a), fetch(0), ctx, false); } catch { a += step; continue; }
    const last = l.ops[l.ops.length - 1];
    for (const p of l.ops) if (p.op === OP.CALL && p.in[0]?.space === s.codeSpace.index) {
      // Absolute: the target stays the same when the instruction moves
      const t = Number(p.in[0].off); let m; try { m = s.lift(BigInt(a + MOVE), fetch(MOVE), ctx, false).ops.find((q) => q.op === OP.CALL); } catch { continue; }
      if (m && Number(m.in[0].off) === t && t < room) targets.set(t, (targets.get(t) ?? 0) + 1);
    }
    if (last && (last.op === OP.RETURN || last.op === OP.BRANCH || last.op === OP.BRANCHIND)) fresh = true;
    a += l.len;
  }
  // Functions called several times are certain; those called once may be data read as code
  const all = [...targets].sort((x, y) => y[1] - x[1]), l = (all.filter((x) => x[1] > 1).length >= 8 ? all.filter((x) => x[1] > 1) : all).slice(0, 600).map((x) => x[0]), o = [...starts]; if (l.length < 6 || o.length < 4) return null;
  const votes = new Map<number, number>(); for (const t of l) for (const x of o) { const b = t - x; if (b >= 0 && b + d.length <= room && b % step === 0) votes.set(b, (votes.get(b) ?? 0) + 1); }
  let base = -1, hits = 0, second = 0; for (const [b, v] of votes) if (v > hits || (v === hits && b % 0x100 === 0 && base % 0x100)) { second = Math.max(second, v === hits ? 0 : hits); base = b; hits = v; } else if (v > second) second = v;
  return hits >= 4 ? { base, hits, targets: l.length, second } : null;
}

/** Processors that call by absolute address, tried one by one on an image of unknown origin: only with the right one do the functions called start behind the end of another. */
const CALLERS: [string, string][] = [['MSP430', 'TI_MSP430:LE:16:default'], ['MSP430X', 'TI_MSP430X:LE:32:default'], ['8051', '8051:BE:16:default'], ['Z80', 'z80:LE:16:default'], ['6502', '65C02:LE:16:default'], ['HC08/HCS08', 'HCS08:BE:16:default'], ['HC12/HCS12', 'HCS-12:BE:24:default'], ['6809', '6809:BE:16:default'], ['68000', '68000:BE:32:default'], ['PIC18', 'PIC-18:LE:24:PIC-18'], ['M16C', 'M16C/60:LE:16:default']];
export interface CallFit { name: string; lang: string; base: number; hits: number; targets: number; second: number }
export function cpuByCalls(d: Uint8Array): CallFit[] {
  const out: CallFit[] = [];
  for (const [name, lang] of CALLERS) { let c; try { c = byCalls(d.length > 0x10000 ? d.subarray(0, 0x10000) : d, lang); } catch { continue; } if (c && c.hits >= 6 && c.hits >= 0.6 * c.targets && c.hits > 2 * c.second) out.push({ name, lang, ...c }); }
  return out.sort((a, b) => b.hits - b.second - (a.hits - a.second));
}

/** Load addresses to try, the best supported first. */
export function loadBases(d: Uint8Array, lang: string): BaseGuess[] {
  const out: BaseGuess[] = [], put = (g: BaseGuess) => { const same = out.find((x) => x.base === g.base); if (same) { same.detail += `; ${g.detail}`; same.sure = 1 - (1 - same.sure) * (1 - g.sure); same.entry ??= g.entry; } else out.push(g); };
  if (/^ARM:LE:32/.test(lang)) { const v = cortexM(d); if (v) put({ base: v.base, entry: v.entry, clue: 'vector table', detail: `Cortex-M vector table at offset 0x${v.off.toString(16)}: stack 0x${v.sp.toString(16)}, reset 0x${v.entry.toString(16)}`, sure: 0.8 }); }
  const e = leftDynamic(d); if (e) put({ base: e.base, clue: 'dynamic table', detail: `ELF${e.bits} dynamic table left at offset 0x${e.at.toString(16)}: its ${plural(e.symbols.length, 'symbol')} and their names coincide`, sure: 0.95 });
  const c = byCalls(d, lang); if (c && c.hits >= c.targets * 0.4 && c.hits >= 1.5 * c.second) put({ base: c.base, clue: 'calls to fixed addresses', detail: `${c.hits} of ${plural(c.targets, 'function')} called start right behind the end of another one (${c.second} at best elsewhere)`, sure: Math.min(0.97, 0.45 + (c.hits / c.targets) * 0.35 + Math.min(1, (c.hits - c.second) / 40) * 0.2) });
  if (!ABSOLUTE.some(([re, room]) => re.test(lang) && room <= 0x100000)) { const t = byTexts(d, lang); const m = t ? t.hits - t.near : 0; if (t && m >= 5 && m >= 2 * t.second) put({ base: t.base, clue: 'addresses of the texts', detail: `${t.hits} of ${plural(t.texts, 'text')} examined start exactly at an address the image uses (${t.near} when moved by a few bytes)`, sure: Math.min(0.97, 0.5 + m / 60) }); }
  return out.sort((x, y) => y.sure - x.sure);
}
