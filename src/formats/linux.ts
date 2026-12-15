// Linux kernels: compressed images of every architecture (bzImage, zImage, EFI zboot, uImage, Image), embedded
// configuration, symbol table (kallsyms) rebuilt from the image alone, and loadable modules (.ko).
import * as C from '../archive/codecs.ts';
import { lzopFiles } from '../archive/more.ts';
import { isElf, parseElf } from './elf.ts';
import { ikconfig, modinfo } from './misc.ts';
import { plural } from '../util/cut.ts';
import { kernelKind, type Packed } from './linuxkind.ts';
export { kernelKind, type Packed } from './linuxkind.ts';

export interface Kernel extends Packed {
  /** Decompressed kernel: an ELF (vmlinux) or the raw image that the boot loader jumps into. */
  image: Buffer; form: 'ELF (vmlinux)' | 'raw image'; notes: string[];
}
const MAGIC: [string, string][] = [['1f8b08', 'gzip'], ['fd377a585a00', 'xz'], ['28b52ffd', 'zstd'], ['02214c18', 'lz4'], ['04224d18', 'lz4'], ['894c5a4f000d0a1a0a', 'lzo'], ['425a68', 'bzip2'], ['5d0000', 'lzma']];
const kindOf = (b: Buffer): string | undefined => { const h = b.toString('hex', 0, 9); return MAGIC.find(([m]) => h.startsWith(m))?.[1]; };
/** One compressed kernel payload. The build appends the uncompressed size (4 bytes) to everything but gzip. */
function expand(b: Buffer, how: string): Buffer {
  const run = (d: Buffer): Buffer => { switch (how) { case 'gzip': return C.inflateTolerant(d, 'gzip'); case 'xz': return C.xz(d); case 'zstd': return C.zstd(d); case 'lz4': return C.lz4Frame(d); case 'lzo': return Buffer.concat(lzopFiles(d).map((f) => f.data)); case 'bzip2': return C.bunzip2(d); case 'lzma': return C.lzmaAlone(d); default: throw new Error(`unknown compression “${how}”`); } };
  if (how === 'gzip') return run(b);
  const size = b.length > 8 ? b.readUInt32LE(b.length - 4) : 0;
  try { const r = run(b.subarray(0, b.length - 4)); if (r.length) return size && r.length > size && size > 1 << 16 ? r.subarray(0, size) : r; } catch { /* no size at the end */ }
  return run(b);
}
const BANNER = Buffer.from('Linux version ');
/** “Linux version 6.12.1 (user@host) (gcc …) #1 SMP …”: the line printed at boot. A format string does not count. */
export function banner(b: Buffer): string | undefined { for (let p = b.indexOf(BANNER); p >= 0; p = b.indexOf(BANNER, p + 1)) { const s = b.toString('latin1', p, p + 700), m = /^Linux version \d[^\0\n]{4,680}/.exec(s); if (m) return m[0].trimEnd(); } return undefined; }
export const versionOf = (line?: string): string | undefined => line && /^Linux version (\S+)/.exec(line)?.[1];
export function bannerFacts(line: string): Record<string, string | undefined> {
  const par: string[] = []; let i = line.indexOf('('), rest = line;
  while (i >= 0 && par.length < 2) { let d = 0, k = i; for (; k < line.length; k++) { if (line[k] === '(') d++; else if (line[k] === ')' && !--d) break; } par.push(line.slice(i + 1, k)); rest = line.slice(k + 1).trim(); i = line.indexOf('(', k + 1); if (i > 0 && line.slice(k + 1, i).trim()) break; }
  const n = /#(\S+)\s+(.*)$/.exec(rest), date = n && /((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) .*\d{4}|\d{4}-\d\d-\d\d.*)$/.exec(n[2])?.[1];
  return { release: versionOf(line), built_by: par[0], compiler: par[1], build: n ? `#${n[1]}` : undefined, flags: n ? (date ? n[2].replace(date, '') : n[2]).trim() || undefined : undefined, date: date || undefined };
}

// ---------- Wrappers ----------
/** Compressed payloads hidden in a boot wrapper (ARM zImage, PowerPC or MIPS vmlinuz, vendor loaders): the first that gives a kernel. */
function search(b: Buffer, from = 0): { image: Buffer; how: string; at: number } | null {
  for (const [hex, how] of MAGIC) {
    if (how === 'bzip2') continue;
    const m = Buffer.from(hex, 'hex');
    for (let p = b.indexOf(m, from), k = 0; p >= 0 && k < 4000; p = b.indexOf(m, p + 1), k++) {
      if (how === 'lzma' && !(b.length - p > 64 && [0, 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80].includes(b[p + 3]) && b[p + 4] < 8 && !(b[p + 3] === 0 && b[p + 4] === 0) && (b.readUInt32LE(p + 9) === 0 || b.readUInt32LE(p + 9) === 0xffffffff))) continue;
      try { const d = expand(b.subarray(p), how); if (d.length > 1 << 16 && (banner(d) || ikconfig(d))) return { image: d, how, at: p }; } catch { /* accidental signature */ }
    }
  }
  return null;
}
/** The kernel inside an image, decompressed as many times as needed. Null when there is none. */
export function unwrapKernel(b: Buffer, depth = 0): Kernel | null {
  const form = (d: Buffer) => (isElf(d) ? 'ELF (vmlinux)' as const : 'raw image' as const);
  const k = kernelKind(b), notes: string[] = [];
  if (!k) {
    if (isElf(b)) { const line = banner(b); if (line) return { kind: 'vmlinux (uncompressed)', arch: parseElf(b, { entropies: false }).machineName ?? '', release: versionOf(line), image: b, form: 'ELF (vmlinux)', notes }; }
    const how = kindOf(b);
    if (how && depth < 3) { try { const d = expand(b, how), q = unwrapKernel(d, depth + 1); if (q) return { ...q, compression: q.compression ? `${how}, then ${q.compression}` : how }; } catch { /* not a kernel */ } }
    if (banner(b)) return { kind: 'raw kernel image', arch: '', release: versionOf(banner(b)), image: b, form: form(b), notes };
    const s = depth < 2 ? search(b) : null;
    return s ? { kind: 'boot wrapper with a compressed kernel', arch: isElf(b) ? parseElf(b, { entropies: false }).machineName ?? '' : '', release: versionOf(banner(s.image)), compression: s.how, at: s.at, image: s.image, form: form(s.image), notes } : null;
  }
  if (!k.compression && /^(ARM64|RISC-V) Image/.test(k.kind)) return { ...k, release: versionOf(banner(b)), image: b, form: 'raw image', notes };
  const at = k.at ?? 0, body = b.subarray(at, k.size ? Math.min(b.length, at + k.size) : undefined), how = k.compression && k.compression !== 'none' ? k.compression : kindOf(body);
  if (k.size && at + k.size > b.length) notes.push(`truncated: the header announces ${plural(k.size, 'byte')} of compressed kernel, ${b.length - at} are there`);
  let image: Buffer | undefined, used = how, pos = at;
  if (k.at !== undefined && how && how !== 'none') { try { image = expand(body, how); } catch (e: any) { notes.push(`${how} payload: ${e.message}`); } }
  else if (k.compression === 'none') image = body;
  if (image && !banner(image) && depth < 2) { const q = unwrapKernel(image, depth + 1); if (q) { image = q.image; used = [used, q.compression].filter(Boolean).join(', then '); } }
  if (!image || !image.length) { const s = search(b, k.at ?? 0); if (s) { image = s.image; used = s.how; pos = s.at; } }
  if (!image) return { ...k, image: b, form: 'raw image', notes: [...notes, 'the compressed kernel inside could not be decompressed: only the wrapper is described'] };
  return { ...k, release: versionOf(banner(image)) ?? k.release, compression: used, at: pos, image, form: form(image), notes };
}

// ---------- Symbol table (kallsyms) ----------
export interface Ksym { off: number; type: string; name: string }
export interface Kallsyms { syms: Ksym[]; /** address of the symbol at offset 0 */ base: bigint; layout: string; notes: string[] }
const DIGITS = Buffer.from(Array.from({ length: 10 }, (_, i) => `${i}\0`).join(''), 'latin1');
const up = (v: number, a: number) => Math.ceil(v / a) * a;
/**
 * Names and addresses of the kernel, rebuilt from its tables: names are compressed with a table of 256 tokens, found by
 * the tokens “0” to “9” that always stand for themselves; every other table is located around it and cross-checked.
 */
export function kallsyms(b: Buffer): Kallsyms | null {
  for (let p = b.indexOf(DIGITS); p >= 0; p = b.indexOf(DIGITS, p + 1)) {
    let q = p, n = 48;
    while (n < 256) { const e = b.indexOf(0, q); if (e < 0 || e - q > 200) break; q = e + 1; n++; }
    if (n < 256) continue;
    for (const al of [8, 4, 2, 16, 256]) for (const le of [true, false]) {
      const ti = up(q, al), u16 = (i: number) => (le ? b.readUInt16LE(ti + i * 2) : b.readUInt16BE(ti + i * 2));
      if (ti + 512 > b.length || u16(0) !== 0) continue;
      const tt = p - u16(48); if (tt < 0 || u16(48) < 48) continue;
      const tok: string[] = []; let ok = true;
      for (let i = 0; i < 256 && ok; i++) { const s = tt + u16(i), e = b.indexOf(0, s); if (e < 0 || e - s > 200 || (i && s !== tt + u16(i - 1) + tok[i - 1].length + 1)) ok = false; else tok.push(b.toString('latin1', s, e)); }
      if (!ok) continue;
      const r = names(b, tt, ti, tok, le);
      if (r) return r;
    }
  }
  return null;
}
function names(b: Buffer, tt: number, ti: number, tok: string[], le: boolean): Kallsyms | null {
  const u32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)), u64 = (o: number) => (le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o)), i32 = (o: number) => (le ? b.readInt32LE(o) : b.readInt32BE(o));
  for (const sz of [4, 8]) {
    const rd = (o: number) => (sz === 4 ? u32(o) : Number(u64(o)));
    // Markers: the position in the names of every 256th symbol, just before the tokens; padding may follow the last
    let m = Math.floor(tt / sz) * sz - sz; const floor = Math.max(0, m - 4096);
    while (m > floor && rd(m) === 0) m -= sz;
    let end = m + sz, marks: number[] = [];
    for (let v = rd(m), o = m; o >= 0; ) { marks.push(v); if (v === 0) break; o -= sz; if (o < 0) break; const w = rd(o); if (w >= v || v - w < 256 * 2 || v - w > 256 * 260) { marks.length = 0; break; } v = w; m = o; }
    marks.reverse();
    // Linux 6.2 and 6.3: the order of the names (3 bytes per symbol) comes between the two
    if (marks.length < 4) for (let o = Math.floor(tt / sz) * sz - sz, lo = Math.max(0, tt - 3 * (1 << 21)); o >= lo; o -= sz) {
      if (rd(o) !== 0) continue;
      const run = [0]; let q = o + sz;
      for (; q + sz <= tt; q += sz) { const v = rd(q), w = run[run.length - 1]; if (v <= w || v - w < 256 * 2 || v - w > 256 * 260) break; run.push(v); }
      const left = tt - (o + run.length * sz);
      if (run.length >= 4 && left > 3 * (run.length - 1) * 256 && left <= 3 * run.length * 256 + 16) { marks = run; end = o + run.length * sz; break; }
    }
    if (marks.length < 4) continue;
    const ms = end - marks.length * sz, last = marks[marks.length - 1], nm = marks.length;
    for (let s = Math.floor((ms - last - 1) / 4) * 4, lo = Math.max(8, ms - last - 256 * 260 - 512); s >= lo; s -= 4) {
      const fits = (v: number) => v > (nm - 1) * 256 && v <= nm * 256, c4 = u32(s - 4), c8 = u32(s - 8);
      let count = 0, np = 0;
      if (fits(c4) && !(c8 === 0 && !le && s % 8 === 0)) { count = c4; np = s - 4; } else if (fits(c4) && c8 === 0) { count = c4; np = s - 8; } else if (fits(c8) && c4 === 0) { count = c8; np = s - 8; } else continue;
      for (const big of [true, false]) {
        const syms: Ksym[] = []; let q = s, ok = true;
        for (let i = 0; i < count; i++) {
          if (i % 256 === 0 && q - s !== marks[i >> 8]) { ok = false; break; }
          let len = b[q++]; if (big && len & 0x80) len = (len & 0x7f) | (b[q++] << 7);
          if (!len || q + len > ms) { ok = false; break; }
          let t = ''; for (let k = 0; k < len; k++) t += tok[b[q + k]]; q += len;
          syms.push({ off: 0, type: t[0], name: t.slice(1) });
        }
        if (!ok || ms - q > 4096) continue;
        return addresses(b, syms, np, ti + 512, { u32, u64, i32 }) ?? { syms, base: 0n, layout: 'kallsyms, names only', notes: ['the table of addresses was not found: names without addresses'] };
      }
    }
  }
  return null;
}
type Rd = { u32: (o: number) => number; u64: (o: number) => bigint; i32: (o: number) => number };
/** Addresses: 32-bit offsets and their base (before the names until 6.3, after the tokens since 6.4), or full addresses. */
function addresses(b: Buffer, syms: Ksym[], np: number, after: number, r: Rd): Kallsyms | null {
  const n = syms.length, sample = (f: (i: number) => number | bigint): number => { let good = 0, all = 0; const st = Math.max(1, Math.floor(n / 4000)); for (let i = st; i < n; i += st) { all++; if (f(i) >= f(i - st)) good++; } return all ? good / all : 0; };
  const spread = (f: (i: number) => number | bigint): boolean => new Set(Array.from({ length: Math.min(n, 200) }, (_, i) => String(f(Math.floor((i * n) / Math.min(n, 200)))))).size > Math.min(n, 200) * 0.5;
  const notes: string[] = [];
  const finish = (val: (i: number) => bigint, layout: string): Kallsyms | null => {
    // The lowest address of the code is the reference; offsets stay exact as plain numbers
    const text = syms.findIndex((s) => s.name === '_text'), stext = syms.findIndex((s) => s.name === '_stext' || s.name === '_head'), ref = text >= 0 ? text : stext;
    const base = ref >= 0 ? val(ref) : syms.reduce<bigint>((m, s, i) => (/[tTwW]/.test(s.type) && val(i) > 0xffffn && (m === 0n || val(i) < m) ? val(i) : m), 0n);
    for (let i = 0; i < n; i++) syms[i].off = Number(BigInt.asIntN(64, val(i) - base));
    return { syms, base, layout, notes };
  };
  const tryOff = (o: number, rb: number | null, w: 4 | 8, where: string): Kallsyms | null => {
    if (o < 0 || o + n * 4 > b.length || (rb !== null && rb + w > b.length)) return null;
    if (!spread((i) => r.u32(o + i * 4))) return null;
    const base = rb === null ? 0n : w === 8 ? r.u64(rb) : BigInt(r.u32(rb)), hi = base >> 32n;
    // 32-bit kernel read as 64-bit: the half of a neighbouring value would become part of the base
    if (w === 8 && hi !== 0n && hi < 0xffff0000n && base & 0xffffffn) return null;
    if (sample((i) => r.u32(o + i * 4)) > 0.97) return finish((i) => base + BigInt(r.u32(o + i * 4)), `${where}, 32-bit offsets from 0x${base.toString(16)}`);
    const pc = (i: number): bigint => { const v = r.i32(o + i * 4); return v >= 0 ? BigInt(v) : base - 1n - BigInt(v); };
    if (base > 0xffffn && sample(pc) > 0.97) return finish(pc, `${where}, 32-bit offsets from 0x${base.toString(16)} (per-CPU symbols absolute)`);
    return null;
  };
  for (const al of [8, 4]) { const o = up(after, al), e = up(o + n * 4, al); for (const w of [8, 4] as const) { if (w > al) continue; const k = tryOff(o, e, w, 'kallsyms, layout of Linux 6.4 and later'); if (k) return k; } }
  for (const w of [8, 4] as const) for (const pad of [0, 4, 8, 12]) { const rb = np - w - pad; if (rb < 0 || rb % w) continue; for (const gap of [0, 4, 8, 12]) { const o = rb - n * 4 - gap; if (o % w) continue; const k = tryOff(o, rb, w, 'kallsyms, layout of Linux 4.6 to 6.3'); if (k) return k; } }
  for (const w of [8, 4] as const) for (let pad = 0; pad <= 256; pad += 4) { const o = np - pad - n * w; if (o < 0) continue; const f = (i: number): bigint => (w === 8 ? r.u64(o + i * 8) : BigInt(r.u32(o + i * 4))); if (f(n - 1) > 0xffffn && sample(f) > 0.97 && spread(f)) return finish(f, `kallsyms, full ${w * 8}-bit addresses`); }
  return null;
}
/** Where the bytes of an image live in memory: segments of an ELF, or the whole raw image from 0. */
function layoutOf(b: Buffer): { off: number; va: bigint; size: number; x: boolean }[] {
  if (!isElf(b)) return [{ off: 0, va: 0n, size: b.length, x: true }];
  const is64 = b[4] === 2, le = b[5] !== 2, r16 = (o: number) => (le ? b.readUInt16LE(o) : b.readUInt16BE(o)), r32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)), r64 = (o: number) => (le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o)), ph = is64 ? Number(r64(32)) : r32(28), es = r16(is64 ? 54 : 42), n = r16(is64 ? 56 : 44), out: { off: number; va: bigint; size: number; x: boolean }[] = [];
  for (let i = 0; i < n; i++) { const p = ph + i * es; if (p + es > b.length || r32(p) !== 1) continue; out.push(is64 ? { off: Number(r64(p + 8)), va: r64(p + 16), size: Number(r64(p + 32)), x: (r32(p + 4) & 1) === 1 } : { off: r32(p + 4), va: BigInt(r32(p + 8)), size: r32(p + 16), x: (r32(p + 24) & 1) === 1 }); }
  return out;
}
/** Symbols that the kernel exports to its modules (__ksymtab): what is left when kallsyms was not built in. */
export function ksymtab(b: Buffer): Kallsyms | null {
  // The names are stored together: found by exports that every kernel has, then extended while the text stays a list of names
  let lo = -1, hi = -1;
  for (const w of ['\0init_task\0', '\0loops_per_jiffy\0', '\0kfree\0', '\0jiffies\0']) {
    for (let p = b.indexOf(w, 0, 'latin1'); p >= 0; p = b.indexOf(w, p + 1, 'latin1')) {
      let s = p, e = p + 1; const word = (c: number) => (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || c === 0x5f || (c >= 0x61 && c <= 0x7a) || c === 0x24 || c === 0x2e;
      while (s > 0 && (word(b[s - 1]) || (b[s - 1] === 0 && word(b[s])))) s--;
      while (e < b.length && (word(b[e]) || (b[e] === 0 && b[e - 1] !== 0))) e++;
      if (e - s > hi - lo) { lo = s; hi = e; }
    }
    if (hi - lo > 10_000) break;
  }
  if (hi - lo < 4000) return null;
  const le = !isElf(b) || b[5] !== 2, map = layoutOf(b), i32 = (o: number) => (le ? b.readInt32LE(o) : b.readInt32BE(o)), va = (o: number): bigint | null => { const s = map.find((q) => o >= q.off && o < q.off + q.size); return s ? s.va + BigInt(o - s.off) : null; }, at = (v: bigint): number => { const s = map.find((q) => v >= q.va && v < q.va + BigInt(q.size)); return s ? s.off + Number(v - s.va) : -1; };
  const named = (t: number) => t > lo && t < hi && b[t - 1] === 0 && b[t] !== 0, name = (t: number) => b.toString('latin1', t, b.indexOf(0, t)), seen = new Map<string, { v: bigint }>();
  const take = (n: string, v: bigint) => { if (n && !seen.has(n)) seen.set(n, { v }); };
  let how = '';
  for (const step of [12, 8]) { // { value, name[, namespace] } relative to each field (Linux 4.20 and later)
    let run: [string, bigint][] = [];
    const flush = () => { if (run.length >= 16) { for (const [n, v] of run) take(n, v); how = 'relative entries'; } run = []; };
    for (let o = 0; o + step <= b.length; ) { const t = o + 4 + i32(o + 4); if (named(t)) { const v = va(o); if (v !== null) run.push([name(t), v + BigInt(i32(o))]); o += step; } else { flush(); o += 4; } }
    flush();
    if (seen.size) break;
  }
  if (!seen.size && isElf(b)) { // { address, name } (before)
    const w = b[4] === 2 ? 8 : 4, rd = (o: number): bigint => (w === 8 ? (le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o)) : BigInt(le ? b.readUInt32LE(o) : b.readUInt32BE(o))); let run: [string, bigint][] = [];
    for (let o = 0; o + 2 * w <= b.length; ) { const t = at(rd(o + w)); if (named(t)) { run.push([name(t), rd(o)]); o += 2 * w; } else { if (run.length >= 16) { for (const [n, v] of run) take(n, v); how = 'full addresses'; } run = []; o += w; } }
  }
  if (!seen.size) return null;
  const code = map.filter((q) => q.x), base = code.length ? code.reduce((m, q) => (q.va < m ? q.va : m), code[0].va) : 0n, isCode = (v: bigint) => code.some((q) => v >= q.va && v < q.va + BigInt(q.size));
  const syms = [...seen].map(([n, { v }]) => ({ off: Number(v - base), type: isCode(v) ? 'T' : 'D', name: n })).sort((m, n) => m.off - n.off);
  return { syms, base, layout: `exported symbols only: __ksymtab, ${how}`, notes: ['this kernel was built without kallsyms: only the symbols exported to modules have a name'] };
}
/** Names of a kernel image, and the address where it runs. */
export function kernelSymbols(k: Kernel): Kallsyms | null {
  const s = kallsyms(k.image) ?? ksymtab(k.image);
  if (!s || s.base > 0xffffffn || k.form !== 'raw image') return s;
  // Raw relocatable image: its own base is only written at boot, the relocation table or the usual address gives it
  const r = relocBase(k.image, k.image.length), d = kernelLang(k, ikconfig(k.image));
  if (r) return { ...s, base: r, notes: [...s.notes, 'base address read in the relocation table'] };
  if (/s390/.test(k.arch) && !s.base) return { ...s, base: 0x100000n, notes: [...s.notes, 'base address not stored in the image: the usual one is used (0x100000)'] };
  return d ? { ...s, base: d.base, notes: [...s.notes, `base address not stored in the image: the usual one is used (0x${d.base.toString(16)})`] } : s;
}
/** Address of a relocatable image whose own pointers are empty (filled at boot): read in its relocation table. */
export function relocBase(b: Buffer, size: number): bigint | null {
  let lo = 0n, n = 0;
  const pat = Buffer.from('0304000000000000', 'hex');
  for (let p = b.indexOf(pat); p >= 8 && n < 20_000; p = b.indexOf(pat, p + 1)) { if (p % 8) continue; const at = b.readBigUInt64LE(p - 8), add = p + 16 <= b.length ? b.readBigUInt64LE(p + 8) : 0n; if (at >> 48n !== 0xffffn || add >> 48n !== 0xffffn) continue; n++; const v = at < add ? at : add; if (!lo || v < lo) lo = v; }
  if (n < 100) return null;
  const base = lo & ~0xffffn;
  return base && size ? base : null;
}

// ---------- Report ----------
/** SLEIGH language of a kernel without an ELF header, from its wrapper or its configuration. */
export function kernelLang(k: Kernel, config: string | null): { lang: string; base: bigint } | null {
  const on = (s: string) => !!config && new RegExp(`^CONFIG_${s}=y$`, 'm').test(config), a = k.arch.toLowerCase(), be = /big-endian/.test(a) || on('CPU_BIG_ENDIAN');
  if (/arm64|aarch64/.test(a) || on('ARM64')) { const [x, y] = (k.release ?? '99').split('.').map(Number), v = x * 100 + (y || 0); return { lang: be ? 'AARCH64:BE:64:v8A' : 'AARCH64:LE:64:v8A', base: v >= 605 ? 0xffff800080000000n : v >= 517 ? 0xffff800008000000n : v >= 504 ? 0xffff800010000000n : v >= 406 ? 0xffff000008000000n : 0xffffffc000000000n }; }
  if (/riscv/.test(a) || on('RISCV')) return /32/.test(a) || on('32BIT') ? { lang: 'RISCV:LE:32:default', base: 0xc0000000n } : { lang: 'RISCV:LE:64:default', base: 0xffffffff80000000n };
  if (/^arm\b/.test(a) || on('ARM')) return { lang: be ? 'ARM:BE:32:v7' : 'ARM:LE:32:v7', base: 0xc0008000n };
  if (/mips/.test(a) || on('MIPS')) { const le = on('CPU_LITTLE_ENDIAN'), w = /64/.test(a) || on('64BIT'); return { lang: `MIPS:${le ? 'LE' : 'BE'}:${w ? '64:default' : '32:default'}`, base: w ? 0xffffffff80000000n : 0x80000000n }; }
  if (/ppc|powerpc/.test(a) || on('PPC')) return { lang: `PowerPC:${on('CPU_LITTLE_ENDIAN') ? 'LE' : 'BE'}:${on('PPC64') ? '64:default' : '32:default'}`, base: on('PPC64') ? 0xc000000000000000n : 0xc0000000n };
  if (/x86_64/.test(a) || on('X86_64')) return { lang: 'x86:LE:64:default', base: 0xffffffff81000000n };
  if (/x86/.test(a) || on('X86_32')) return { lang: 'x86:LE:32:default', base: 0xc1000000n };
  return null;
}
/** Options of the configuration that say how the kernel protects itself: facts, one line each. */
const HARDEN: [string, string][] = [['RANDOMIZE_BASE', 'kernel address randomization (KASLR)'], ['STRICT_KERNEL_RWX', 'read-only code and data'], ['STACKPROTECTOR_STRONG', 'stack protector (strong)'], ['FORTIFY_SOURCE', 'checked copies (FORTIFY_SOURCE)'], ['HARDENED_USERCOPY', 'checked user copies'], ['MODULE_SIG', 'signed modules'], ['MODULE_SIG_FORCE', 'unsigned modules refused'], ['SECURITY_LOCKDOWN_LSM', 'lockdown'], ['SECURITY_SELINUX', 'SELinux'], ['SECURITY_APPARMOR', 'AppArmor'], ['SECCOMP_FILTER', 'seccomp filters'], ['CFI_CLANG', 'control-flow integrity (CFI)'], ['SHADOW_CALL_STACK', 'shadow call stack'], ['INIT_ON_ALLOC_DEFAULT_ON', 'memory zeroed when allocated'], ['BPF_UNPRIV_DEFAULT_OFF', 'unprivileged BPF off'], ['KASAN', 'KASAN (debug build)'], ['DEVMEM', '/dev/mem present'], ['KPROBES', 'kprobes'], ['DEBUG_INFO_BTF', 'BTF type information']];
/** Built-in initramfs: a whole header follows the magic number (the kernel also holds the six characters alone). */
function cpioAt(b: Buffer): number { for (let p = b.indexOf('07070', 0, 'latin1'); p >= 0; p = b.indexOf('07070', p + 1, 'latin1')) if (/^07070[12][0-9a-fA-F]{104}/.test(b.toString('latin1', p, p + 110))) return p; return -1; }
export function kernelReport(b: Buffer, k: Kernel, sym: Kallsyms | null): any {
  const line = banner(k.image), cfg = ikconfig(k.image), has = (o: string) => cfg !== null && new RegExp(`^CONFIG_${o}=y$`, 'm').test(cfg), cmd = cfg && /^CONFIG_CMDLINE="(.+)"$/m.exec(cfg)?.[1], cpio = cpioAt(k.image);
  return {
    format: k.kind, ...(line ? bannerFacts(line) : { release: k.release }), architecture: k.arch || kernelLang(k, cfg)?.lang, compression: k.compression ?? 'none', ...(k.compression ? { compressed_at: `0x${(k.at ?? 0).toString(16)}` } : {}), kernel: `${k.form}, ${plural(k.image.length, 'byte')}`, loading: k.loading,
    symbols: sym ? `${plural(sym.syms.length, 'symbol')} (${sym.layout}; view=symbols)` : 'no symbol table found (built without kallsyms, and no export table recognized)',
    configuration: cfg ? `${plural((cfg.match(/^CONFIG_/gm) ?? []).length, 'option')} (view=config)` : 'not embedded (CONFIG_IKCONFIG off)', ...(cmd ? { built_in_command_line: cmd } : {}),
    ...(cfg ? { protections: HARDEN.filter(([o]) => has(o)).map(([, t]) => t) } : {}), ...(cpio > 0 ? { initramfs: `cpio archive at 0x${cpio.toString(16)} of the decompressed kernel` } : {}),
  };
}

// ---------- Modules ----------
export const isModule = (b: Buffer): boolean => isElf(b) && b.readUInt16LE(16) !== 2 && b.readUInt16BE(16) !== 2 && b.includes('.modinfo');
/** One line for a list of modules. */
export function moduleLine(b: Buffer, path: string): any { const m = moduleReport(b); return { module: m.name ?? path.split('/').filter((s) => /\.ko/.test(s)).pop()?.replace(/\.ko.*$/, '') ?? path, description: m.description, license: m.license, depends: m.depends?.join(', ') || undefined, devices: m.devices?.length || undefined, signed: m.signature !== 'none' ? true : undefined, path }; }
const SIGNED = '~Module signature appended~\n';
export function moduleReport(b: Buffer): any {
  const e = parseElf(b, { entropies: false }), sec = (n: string) => e.sections.find((s) => s.name === n), raw = (n: string) => { const s = sec(n); return s ? b.subarray(s.off, s.off + s.size) : null; }, mi = modinfo(raw('.modinfo') ?? Buffer.alloc(0)), one = (k: string) => mi[k]?.[0], be = b[5] === 2, w = b[4] === 2 ? 8 : 4;
  const exp = e.symbols.filter((s) => s.name.startsWith('__ksymtab_')).map((s) => s.name.slice(10)), vs = raw('__versions'), crc: string[] = [];
  if (vs) for (let o = 0; o + 64 <= vs.length; o += 64) { const v = w === 8 ? (be ? vs.readBigUInt64BE(o) : vs.readBigUInt64LE(o)) : BigInt(be ? vs.readUInt32BE(o) : vs.readUInt32LE(o)); crc.push(`${vs.toString('latin1', o + w, o + 64).split('\0')[0]} 0x${v.toString(16).padStart(8, '0')}`); }
  const parm = new Map((mi.parmtype ?? []).map((s) => { const i = s.indexOf(':'); return [s.slice(0, i), s.slice(i + 1)] as const; })), desc = new Map((mi.parm ?? []).map((s) => { const i = s.indexOf(':'); return [s.slice(0, i), s.slice(i + 1)] as const; }));
  let signature: any = 'none';
  if (b.length > 40 && b.toString('latin1', b.length - SIGNED.length) === SIGNED) { const t = b.length - SIGNED.length - 12; signature = { type: ['PGP', 'X.509 key', 'PKCS#7'][b[t + 2]] ?? `type ${b[t + 2]}`, bytes: b.readUInt32BE(t + 8) }; }
  const alias = mi.alias ?? [], known = new Set(['name', 'version', 'description', 'author', 'license', 'vermagic', 'depends', 'alias', 'parm', 'parmtype', 'srcversion', 'firmware', 'intree', 'retpoline', 'softdep', 'import_ns', 'sig_id', 'signer', 'sig_key', 'sig_hashalgo', 'signature']);
  return {
    format: 'Linux kernel module (.ko)', name: one('name'), version: one('version'), description: one('description'), authors: mi.author, license: one('license'), kernel: one('vermagic'), depends: one('depends')?.split(',').filter(Boolean), soft_dependencies: mi.softdep, source_version: one('srcversion'), in_tree: one('intree') === 'Y' ? true : undefined, retpoline: one('retpoline') === 'Y' ? true : undefined,
    parameters: [...new Set([...parm.keys(), ...desc.keys()])].map((n) => ({ name: n, type: parm.get(n) ?? '', description: desc.get(n) ?? '' })), firmware: mi.firmware, devices: alias.length ? alias : undefined, exports: exp.length ? exp : undefined, namespaces: mi.import_ns, imported_symbols: e.symbols.filter((s) => s.shndx === 0 && s.name).length, symbol_versions: crc.length ? crc : undefined, signature,
    other: Object.fromEntries(Object.entries(mi).filter(([q]) => !known.has(q))),
  };
}
