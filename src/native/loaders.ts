// Loaders for old or embedded native formats: DOS, 16-bit Windows, OS/2, Amiga, classic Mac, consoles,
// firmware (Intel HEX, S-Record, UF2, ESP, Cortex-M), TE images, memory dumps.
import { Bin } from '../util/bin.ts';
import { lz4Block } from '../archive/codecs.ts';
import { isSmd, smdLinear, isNds } from '../formats/roms.ts';
import { plural } from '../util/cut.ts';
import { blocks, cortexM, esp, fromBlocks, vectors, tableSize } from './mcu.ts';
import { picobin, picobinNote } from './declared.ts';
export { blocks, cortexM };

export interface RawSeg { name: string; addr: number; data: Uint8Array; size?: number; w?: boolean; x?: boolean; off?: number }
export interface RawImage {
  format: string; lang: string; base: number; entry?: number; segs: RawSeg[]; os?: 'windows' | 'linux' | 'macos' | 'baremetal' | 'efi';
  syms?: { addr: number; name: string; kind: 'func' | 'data' | 'import' }[]; starts?: number[]; imports?: { name: string; lib: string; addr: number }[]; ptrs?: [number, number][]; context?: Record<string, number>; notes?: string[]; thumb?: number[];
  /** Data among the code (vector tables): start and end. */
  tables?: [number, number][];
  /** Registers whose value the file gives: segments and stack of a 16-bit program. */
  regs?: Record<string, number>;
  /** Segments that hold code, when several do (real mode). */
  codeSegs?: number[];
  /** Chip family the file names (UF2). */
  family?: string;
}
const latin = (b: Uint8Array, o: number, n: number) => Buffer.from(b.buffer, b.byteOffset + o, Math.max(0, Math.min(n, b.length - o))).toString('latin1');
const sub = (b: Uint8Array, o: number, n: number) => b.subarray(Math.min(o, b.length), Math.min(b.length, o + Math.max(0, n)));

// ---------- DOS, NE, LE/LX ----------
function mz(f: Uint8Array): RawImage {
  const b = new Bin(f), pages = b.u16(4), last = b.u16(2), hdr = b.u16(8) * 16, size = Math.min(f.length, last ? (pages - 1) * 512 + last : pages * 512) - hdr, P = 0x1000, base = P * 16;
  const data = Uint8Array.from(sub(f, hdr, size)), d = new DataView(data.buffer), rt = b.u16(24), n = b.u16(6);
  // Relocated words: the segment of a far call holds code, the one loaded in a register most often is the data segment
  const code = new Set<number>(), loaded = new Map<number, number>();
  for (let i = 0; i < n && b.has(rt + i * 4, 4); i++) {
    const o = b.u16(rt + i * 4 + 2) * 16 + b.u16(rt + i * 4); if (o + 2 > data.length) continue;
    const v = (d.getUint16(o, true) + P) & 0xffff; d.setUint16(o, v, true);
    if (o >= 3 && (data[o - 3] === 0x9a || data[o - 3] === 0xea)) code.add(v); else if (o >= 1 && data[o - 1] >= 0xb8 && data[o - 1] <= 0xbf) loaded.set(v, (loaded.get(v) ?? 0) + 1);
  }
  const cs = b.u16(22), ip = b.u16(20), entry = base + ((cs << 16) >> 16) * 16 + ip, bss = b.u16(10) * 16, CS = (cs + P) & 0xffff, SS = (b.u16(14) + P) & 0xffff; code.add(CS);
  const DS = [...loaded].filter(([v]) => !code.has(v) || v === SS).sort((x, y) => y[1] - x[1] || (y[0] === SS ? 1 : 0) - (x[0] === SS ? 1 : 0))[0]?.[0] ?? SS;
  return { format: 'MZ', lang: 'x86:LE:16:Real Mode', base, entry, segs: [{ name: 'image', addr: base, data, size: data.length + bss, w: true, x: true, off: hdr }], os: 'baremetal', regs: { CS, DS, ES: DS, SS, SP: b.u16(16) || 0xfffe }, codeSegs: [...code].sort((x, y) => x - y), notes: [`DOS executable, stack ${b.u16(14).toString(16)}:${b.u16(16).toString(16)}, ${plural(n, 'relocation')}`] };
}
function ne(f: Uint8Array): RawImage {
  const b = new Bin(f), h = b.u32(0x3c), nseg = b.u16(h + 28), seg = h + b.u16(h + 34), align = b.u16(h + 50) || 9, names = h + b.u16(h + 42), mods = h + b.u16(h + 40), nmod = b.u16(h + 30);
  const modName = (i: number) => { const o = names + b.u16(mods + (i - 1) * 2); return latin(f, o + 1, f[o]); };
  const segs: RawSeg[] = [], para: number[] = [], syms: RawImage['syms'] = [], imports: NonNullable<RawImage['imports']> = [], notes: string[] = [], starts: number[] = [];
  let at = 0x10000;
  const info: { off: number; len: number; fl: number }[] = [];
  for (let i = 0; i < nseg; i++) { const o = seg + i * 8, off = b.u16(o) << align, len = b.u16(o + 2) || 0x10000, fl = b.u16(o + 4), min = b.u16(o + 6) || 0x10000; info.push({ off, len, fl }); para.push(at >> 4); segs.push({ name: `${fl & 1 ? 'DATA' : 'CODE'}${i + 1}`, addr: at, data: Uint8Array.from(sub(f, off, off ? len : 0)), size: Math.max(min, len), w: !!(fl & 1), x: !(fl & 1), off }); at += Math.ceil(Math.max(min, len) / 16) * 16 + 16; }
  const EXT = 0xf0000, ext = new Map<string, number>();
  const extAddr = (n: string, lib: string) => { let a = ext.get(n); if (a === undefined) { a = EXT + ext.size * 4; ext.set(n, a); imports.push({ name: n, lib, addr: 0 }); syms.push({ addr: a, name: n, kind: 'import' }); } return a; };
  // Entry table
  const entries: (number | undefined)[] = [];
  for (let p = h + b.u16(h + 4), ord = 1; p < f.length;) { const n = f[p++]; if (!n) break; const k = f[p++]; if (!k) { ord += n; continue; } for (let i = 0; i < n; i++, ord++) { if (k === 0xff) { entries[ord] = segs[f[p + 3] - 1] ? segs[f[p + 3] - 1].addr + b.u16(p + 4) : undefined; p += 6; } else { entries[ord] = segs[k - 1] ? segs[k - 1].addr + b.u16(p + 1) : undefined; p += 3; } } }
  const named = (p: number) => { for (let first = true; f[p]; first = false) { const n = latin(f, p + 1, f[p]), o = b.u16(p + 1 + f[p]); if (!first && entries[o]) { syms.push({ addr: entries[o]!, name: n, kind: 'func' }); starts.push(entries[o]!); } p += 3 + f[p]; } };
  named(h + b.u16(h + 38)); if (b.u32(h + 44)) named(b.u32(h + 44));
  for (const e of entries) if (e !== undefined) starts.push(e);
  // Relocations
  info.forEach((s, i) => {
    if (!(s.fl & 0x100)) return;
    const d = segs[i].data, dv = new DataView(d.buffer, d.byteOffset, d.length);
    let p = s.off + s.len;
    const n = b.u16(p); p += 2;
    for (let k = 0; k < n && b.has(p, 8); k++, p += 8) {
      const type = f[p] & 15, fl = f[p + 1], src = b.u16(p + 2), x = b.u16(p + 4), y = b.u16(p + 6), kind = fl & 3;
      let target = 0;
      if (kind === 0) target = (x & 0xff) === 0xff ? entries[y] ?? 0 : (segs[(x & 0xff) - 1]?.addr ?? 0) + y;
      else if (kind === 1) target = extAddr(`${modName(x)}.${y}`, modName(x));
      else if (kind === 2) { const o = names + y; target = extAddr(`${latin(f, o + 1, f[o])}`, modName(x)); }
      else continue;
      const home = segs.find((z) => target >= z.addr && target < z.addr + (z.size ?? 0)), pa = target >= EXT ? EXT >> 4 : home ? home.addr >> 4 : 0, off = target - pa * 16;
      let o = src;
      for (let g = 0; g < 4096 && o + 2 <= d.length; g++) { const next = dv.getUint16(o, true); if (type === 2) dv.setUint16(o, pa, true); else if (type === 3 && o + 4 <= d.length) { dv.setUint16(o, off, true); dv.setUint16(o + 2, pa, true); } else if (type === 5) dv.setUint16(o, off, true); else if (type === 0) d[o] = off & 255; if (fl & 4 || next === 0xffff || next === o) break; o = next; }
    }
  });
  if (ext.size) segs.push({ name: '.extern', addr: EXT, data: new Uint8Array(0), size: ext.size * 4 + 16, x: true });
  const cs = b.u16(h + 22), ip = b.u16(h + 20);
  for (let i = 1; i <= nmod; i++) notes.push(`imported module: ${modName(i)}`);
  // Automatic data segment: the data, the stack and the local heap of the program
  const auto = b.u16(h + 14), ds = segs[auto - 1] ? segs[auto - 1].addr >> 4 : 0, room = ds ? segs[auto - 1].size ?? 0 : 0, regs = ds ? { DS: ds, ES: ds, SS: ds, SP: Math.min(0xfffe, (room + Math.max(b.u16(h + 18), 0x1000)) & ~1) } : undefined;
  return { format: 'NE', lang: 'x86:LE:16:Real Mode', base: 0x10000, entry: segs[cs - 1] ? segs[cs - 1].addr + ip : undefined, segs, syms, imports, starts, os: 'windows', regs, notes };
}
function le(f: Uint8Array): RawImage {
  const b = new Bin(f);
  let h = b.u32(0x3c);
  // DOS extender (DOS/4GW): the LE image sometimes follows a second MZ
  if (!/^L[EX]$/.test(latin(f, h, 2))) { for (let o = 0; o + 64 < f.length; o += 16) if (/^L[EX]$/.test(latin(f, o, 2)) && b.u16(o + 8) <= 4 && b.u32(o + 0x28) === 4096 && b.u32(o + 0x44) < 64) { h = o; break; } }
  const lx = latin(f, h, 2) === 'LX', mzo = 0, psz = b.u32(h + 0x28), npg = b.u32(h + 0x14), ot = h + b.u32(h + 0x40), no = b.u32(h + 0x44), pm = h + b.u32(h + 0x48), data0 = mzo + b.u32(h + 0x80), lastPg = b.u32(h + 0x2c), shift = lx ? lastPg : 0, fpt = h + b.u32(h + 0x68), frt = h + b.u32(h + 0x6c), imod = h + b.u32(h + 0x70), iproc = h + b.u32(h + 0x78), nmod = b.u32(h + 0x74);
  const objs = Array.from({ length: Math.min(no, 64) }, (_, i) => { const o = ot + i * 24; return { vsize: b.u32(o), base: b.u32(o + 4), fl: b.u32(o + 8), pi: b.u32(o + 12), np: b.u32(o + 16) }; });
  const segs: RawSeg[] = objs.map((o, i) => ({ name: `obj${i + 1}`, addr: o.base || 0x10000 * (i + 1), data: new Uint8Array(o.np * psz), size: Math.max(o.vsize, o.np * psz), w: !!(o.fl & 2), x: !!(o.fl & 4) }));
  const mods: string[] = []; for (let p = imod, i = 0; i < nmod && p < f.length; i++) { mods.push(latin(f, p + 1, f[p])); p += 1 + f[p]; }
  const ext = new Map<string, number>(), EXT = 0xe0000000, syms: RawImage['syms'] = [], imports: NonNullable<RawImage['imports']> = [], ptrs: [number, number][] = [];
  const extAddr = (n: string, lib: string) => { let a = ext.get(n); if (a === undefined) { a = EXT + ext.size * 16; ext.set(n, a); imports.push({ name: n, lib, addr: 0 }); syms.push({ addr: a, name: n, kind: 'import' }); } return a; };
  const pageOf: { seg: RawSeg; off: number }[] = [];
  objs.forEach((o, i) => { for (let k = 0; k < o.np; k++) { const pg = o.pi - 1 + k, e = pm + pg * (lx ? 8 : 4); if (pg >= npg || !b.has(e, 4)) continue; const num = lx ? pg : ((f[e] << 16) | (f[e + 1] << 8) | f[e + 2]) - 1, from = lx ? data0 + b.u32(e) * 2 ** shift : data0 + num * psz, len = lx ? b.u16(e + 4) : pg === npg - 1 ? lastPg || psz : psz; segs[i].data.set(sub(f, from, Math.min(len, psz)), k * psz); segs[i].off ??= from; pageOf[pg] = { seg: segs[i], off: k * psz }; } });
  for (let pg = 0; pg < npg; pg++) {
    let p = frt + b.u32(fpt + pg * 4);
    const end = frt + b.u32(fpt + pg * 4 + 4), pl = pageOf[pg];
    for (let g = 0; p < end && p + 4 < f.length && g < 20000; g++) {
      const st = f[p], fl = f[p + 1]; p += 2;
      let cnt = 0, so = 0;
      if (st & 0x20) cnt = f[p++]; else { so = b.i16(p); p += 2; }
      const kind = fl & 3, big = fl & 0x40;
      const obj = big ? b.u16(p) : f[p]; p += big ? 2 : 1;
      let target = 0;
      if (kind === 0) { let to = 0; if ((st & 15) !== 2) { to = fl & 0x10 ? b.u32(p) : b.u16(p); p += fl & 0x10 ? 4 : 2; } target = (segs[obj - 1]?.addr ?? 0) + to; }
      else if (kind === 1) { const ord = fl & 0x80 ? f[p] : fl & 0x10 ? b.u32(p) : b.u16(p); p += fl & 0x80 ? 1 : fl & 0x10 ? 4 : 2; target = extAddr(`${mods[obj - 1] ?? 'mod' + obj}.${ord}`, mods[obj - 1] ?? ''); }
      else if (kind === 2) { const no2 = fl & 0x10 ? b.u32(p) : b.u16(p); p += fl & 0x10 ? 4 : 2; target = extAddr(latin(f, iproc + no2 + 1, f[iproc + no2]), mods[obj - 1] ?? ''); }
      else { p += big ? 1 : 1; }
      if (fl & 4) { target += fl & 0x20 ? b.i32(p) : b.i16(p); p += fl & 0x20 ? 4 : 2; }
      const at: number[] = cnt ? [] : [so];
      for (let k = 0; k < cnt; k++) { at.push(b.i16(p)); p += 2; }
      if (!pl || kind === 3) continue;
      const dv = new DataView(pl.seg.data.buffer);
      for (const a of at) { const o = pl.off + a; if (o < 0 || o + 4 > pl.seg.data.length) continue; const ty = st & 15; if (ty === 7) { dv.setUint32(o, target >>> 0, true); ptrs.push([pl.seg.addr + o, target]); } else if (ty === 8) dv.setUint32(o, (target - (pl.seg.addr + o + 4)) >>> 0, true); else if (ty === 5) dv.setUint16(o, target & 0xffff, true); }
    }
  }
  if (ext.size) segs.push({ name: '.extern', addr: EXT, data: new Uint8Array(0), size: ext.size * 16, x: true });
  const eo = b.u32(h + 0x18), eip = b.u32(h + 0x1c);
  return { format: lx ? 'LX' : 'LE', lang: 'x86:LE:32:default', base: segs[0]?.addr ?? 0, entry: segs[eo - 1] ? segs[eo - 1].addr + eip : undefined, segs, syms, imports, ptrs, os: 'baremetal', notes: mods.map((m) => `imported module: ${m}`) };
}
// ---------- Consoles ----------
function psx(f: Uint8Array): RawImage { const b = new Bin(f), t = b.u32(0x18); return { format: 'PS-X EXE', lang: 'MIPS:LE:32:default', base: t, entry: b.u32(0x10), segs: [{ name: 'text', addr: t, data: sub(f, 0x800, b.u32(0x1c)), w: true, x: true, off: 0x800 }, ...(b.u32(0x2c) ? [{ name: 'bss', addr: b.u32(0x28), data: new Uint8Array(0), size: b.u32(0x2c), w: true, x: false }] : [])], os: 'baremetal' }; }
function gba(f: Uint8Array): RawImage { return { format: 'GBA', lang: 'ARM:LE:32:v4t', base: 0x8000000, entry: 0x8000000, segs: [{ name: 'rom', addr: 0x8000000, data: f, x: true, w: false, off: 0 }, { name: 'ewram', addr: 0x2000000, data: new Uint8Array(0), size: 0x40000, w: true }, { name: 'iwram', addr: 0x3000000, data: new Uint8Array(0), size: 0x8000, w: true }, { name: 'io', addr: 0x4000000, data: new Uint8Array(0), size: 0x400, w: true }], os: 'baremetal', notes: [`title: ${latin(f, 0xa0, 12).replace(/\0.*/, '')}`] }; }
function nds(f: Uint8Array): RawImage { const b = new Bin(f), one = (o: number, n: string): RawSeg => ({ name: n, addr: b.u32(o + 8), data: sub(f, b.u32(o), b.u32(o + 12)), w: true, x: true, off: b.u32(o) }); const s9 = one(0x20, 'arm9'), s7 = one(0x30, 'arm7'); const clash = s7.addr < s9.addr + s9.data.length && s9.addr < s7.addr + s7.data.length; return { format: 'NDS', lang: 'ARM:LE:32:v5t', base: s9.addr, entry: b.u32(0x24), segs: clash ? [s9] : [s9, s7], starts: clash ? [] : [b.u32(0x34)], os: 'baremetal', notes: [`title: ${latin(f, 0, 12).replace(/\0.*/, '')}`, 'ARM9 and ARM7 processors'] }; }
function n64(f: Uint8Array): RawImage {
  const d = Uint8Array.from(f);
  if (d[0] === 0x37) for (let i = 0; i + 1 < d.length; i += 2) { const t = d[i]; d[i] = d[i + 1]; d[i + 1] = t; } else if (d[0] === 0x40) for (let i = 0; i + 3 < d.length; i += 4) { const a = d[i], c = d[i + 1]; d[i] = d[i + 3]; d[i + 3] = a; d[i + 1] = d[i + 2]; d[i + 2] = c; }
  const entry = new Bin(d, false).u32(8);
  return { format: 'N64', lang: 'MIPS:BE:64:64-32addr', base: entry, entry, segs: [{ name: 'boot', addr: entry, data: sub(d, 0x1000, Math.min(0x100000, d.length - 0x1000)), w: true, x: true, off: 0x1000 }], os: 'baremetal', notes: ['first MiB loaded at the boot address (copy made by the boot code)'] };
}
function genesis(f: Uint8Array): RawImage { const b = new Bin(f, false), st: number[] = []; for (let i = 2; i < 64; i++) { const x = b.u32(i * 4) & 0xffffff; if (x && x < f.length && !(x & 1)) st.push(x); } return { format: 'Mega Drive', lang: '68000:BE:32:default', base: 0, entry: b.u32(4) & 0xffffff, segs: [{ name: 'rom', addr: 0, data: f, x: true, w: false, off: 0 }, { name: 'ram', addr: 0xff0000, data: new Uint8Array(0), size: 0x10000, w: true }], starts: [...new Set(st)], os: 'baremetal', notes: [`title: ${latin(f, 0x150, 48).trim()}`] }; }
function ines(f: Uint8Array): RawImage { const prg = f[4] * 16384, o = 16 + (f[6] & 4 ? 512 : 0), last = sub(f, o + prg - 16384, 16384), b = new Bin(last), segs: RawSeg[] = []; if (prg >= 32768) segs.push({ name: 'bank0', addr: 0x8000, data: sub(f, o, 16384), x: true, w: false, off: o }); segs.push({ name: 'last_bank', addr: 0xc000, data: last, x: true, w: false, off: o + prg - 16384 }, { name: 'ram', addr: 0, data: new Uint8Array(0), size: 0x800, w: true }); return { format: 'NES', lang: '6502:LE:16:default', base: 0x8000, entry: b.u16(0x3ffc), segs, starts: [b.u16(0x3ffa), b.u16(0x3ffe)].filter((x) => x >= 0x8000), os: 'baremetal', notes: [`mapper ${(f[6] >> 4) | (f[7] & 0xf0)}, ${plural(f[4], 'PRG bank')}`] }; }
function xbe(f: Uint8Array): RawImage {
  const b = new Bin(f), base = b.u32(0x104), n = b.u32(0x11c), so = b.u32(0x120) - base, segs: RawSeg[] = [];
  for (let i = 0; i < n && i < 64; i++) { const o = so + i * 56, fl = b.u32(o), nm = b.u32(o + 20) - base; segs.push({ name: nm > 0 && nm < f.length ? latin(f, nm, 16).replace(/\0.*/s, '') : `sec${i}`, addr: b.u32(o + 4), data: sub(f, b.u32(o + 12), b.u32(o + 16)), size: b.u32(o + 8), w: !!(fl & 1), x: !!(fl & 4), off: b.u32(o + 12) }); }
  const inside = (a: number) => segs.some((s) => a >= s.addr && a < s.addr + (s.size ?? 0));
  const e = [0xa8fc57ab, 0x94859d4b].map((k) => (b.u32(0x128) ^ k) >>> 0).find(inside), th = [0x5b6d40b6, 0xefb1f152].map((k) => (b.u32(0x158) ^ k) >>> 0).find(inside), imports: NonNullable<RawImage['imports']> = [];
  if (th !== undefined) { const s = segs.find((z) => th >= z.addr && th < z.addr + z.data.length); if (s) { const q = new Bin(s.data); for (let p = th - s.addr; q.has(p, 4); p += 4) { const v = q.u32(p); if (!v) break; if (v & 0x80000000) imports.push({ name: `xboxkrnl_${v & 0x7fffffff}`, lib: 'xboxkrnl', addr: s.addr + p }); } } }
  return { format: 'XBE', lang: 'x86:LE:32:default', base, entry: e, segs, imports, os: 'windows' };
}
function dol(f: Uint8Array): RawImage { const b = new Bin(f, false), segs: RawSeg[] = []; for (let i = 0; i < 18; i++) { const off = b.u32(i * 4), a = b.u32(0x48 + i * 4), n = b.u32(0x90 + i * 4); if (n && off) segs.push({ name: i < 7 ? `text${i}` : `data${i - 7}`, addr: a, data: sub(f, off, n), x: i < 7, w: i >= 7, off }); } if (b.u32(0xdc)) segs.push({ name: 'bss', addr: b.u32(0xd8), data: new Uint8Array(0), size: b.u32(0xdc), w: true }); return { format: 'DOL', lang: 'PowerPC:BE:32:default', base: segs[0]?.addr ?? 0x80000000, entry: b.u32(0xe0), segs: carve(segs), os: 'baremetal', notes: ['GameCube / Wii (paired-single instructions not decoded)'] }; }
/** Removes from empty segments the parts covered by a filled segment. */
function carve(l: RawSeg[]): RawSeg[] { const full = l.filter((s) => s.data.length).sort((a, b) => a.addr - b.addr), out = [...full]; for (const s of l.filter((z) => !z.data.length)) { let at = s.addr; const end = s.addr + (s.size ?? 0); for (const g of full) { const e = g.addr + g.data.length; if (e <= at || g.addr >= end) continue; if (g.addr > at) out.push({ ...s, name: s.name, addr: at, size: g.addr - at }); at = Math.max(at, e); } if (at < end) out.push({ ...s, addr: at, size: end - at }); } return out; }
export const isDol = (f: Uint8Array) => { if (f.length < 0x100) return false; const b = new Bin(f, false), e = b.u32(0xe0); if (e < 0x80003000 || e > 0x81800000 || e % 4) return false; let t = 0, hit = false; for (let i = 0; i < 18; i++) { const o = b.u32(i * 4), a = b.u32(0x48 + i * 4), n = b.u32(0x90 + i * 4); if (!n) continue; if (o < 0x100 || o + n > f.length + 32 || a < 0x80000000 || a > 0x81800000) return false; t++; if (e >= a && e < a + n) hit = true; } return hit && t > 1 && b.u32(0xe4) === 0; };
function nso(f: Uint8Array, kind: string): RawImage {
  const b = new Bin(f), segs: RawSeg[] = [];
  if (kind === 'NSO0') { const fl = b.u32(0xc); ['text', 'ro', 'data'].forEach((n, i) => { const o = 0x10 + i * 16, off = b.u32(o), a = b.u32(o + 4), size = b.u32(o + 8), cs = b.u32(0x60 + i * 4); segs.push({ name: '.' + n, addr: a, data: fl & (1 << i) ? lz4Block(sub(f, off, cs), size) : sub(f, off, size), x: i === 0, w: i === 2, size: i === 2 ? size + b.u32(0x3c) : size }); }); }
  else ['text', 'ro', 'data'].forEach((n, i) => { const o = 0x20 + i * 8, a = b.u32(o), size = b.u32(o + 4); segs.push({ name: '.' + n, addr: a, data: sub(f, a, size), x: i === 0, w: i === 2, size: i === 2 ? size + b.u32(0x38) : size, off: a }); });
  return { format: kind, lang: 'AARCH64:LE:64:v8A', base: 0, entry: segs[0].addr + (kind === 'NRO0' ? 0x80 : 0), segs, os: 'baremetal', notes: ['Nintendo Switch'] };
}
// ---------- Amiga, classic Mac, TE, minidump ----------
function hunk(f: Uint8Array): RawImage {
  const b = new Bin(f, false), segs: RawSeg[] = [], notes: string[] = [], syms: NonNullable<RawImage['syms']> = [], ptrs: [number, number][] = [];
  let p = 4; while (b.u32(p)) p += 4 + b.u32(p) * 4;
  p += 4;
  const n = b.u32(p), first = b.u32(p + 4), last = b.u32(p + 8); p += 12;
  const base: number[] = []; let at = 0x21000;
  for (let i = first; i <= last && i - first < 256; i++, p += 4) { base.push(at); const sz = (b.u32(p) & 0x3fffffff) * 4; segs.push({ name: `hunk${i}`, addr: at, data: new Uint8Array(0), size: sz, w: true, x: false }); at += Math.ceil(sz / 16) * 16 + 16; }
  let cur = 0;
  for (let g = 0; p + 4 <= f.length && g < 20000; g++) {
    const t = b.u32(p) & 0x3fffffff; p += 4;
    const s = segs[cur], dv = () => new DataView(s.data.buffer, s.data.byteOffset, s.data.length);
    if (t === 0x3e9 || t === 0x3ea) { const len = (b.u32(p) & 0x3fffffff) * 4; if (s) { s.data = Uint8Array.from(sub(f, p + 4, len)); s.off = p + 4; s.x = t === 0x3e9; s.name = `${t === 0x3e9 ? 'CODE' : 'DATA'}${cur}`; s.size = Math.max(s.size ?? 0, len); } p += 4 + len; }
    else if (t === 0x3eb) { if (s) s.name = `BSS${cur}`; p += 4; }
    else if (t === 0x3ec) { for (let k; (k = b.u32(p));) { const h = b.u32(p + 4); p += 8; for (let i = 0; i < k; i++, p += 4) { const o = b.u32(p); if (s && o + 4 <= s.data.length) { const v = dv().getUint32(o) + (base[h] ?? 0); dv().setUint32(o, v); ptrs.push([s.addr + o, v]); } } } p += 4; }
    else if (t === 0x3f7 || t === 0x3fc) { const q0 = p; let q = p; for (let k; (k = b.u16(q));) { const h = b.u16(q + 2); q += 4; for (let i = 0; i < k; i++, q += 2) { const o = b.u16(q); if (s && o + 4 <= s.data.length) { const v = dv().getUint32(o) + (base[h] ?? 0); dv().setUint32(o, v); ptrs.push([s.addr + o, v]); } } } p = q + 2; if ((p - q0) % 4) p += 2; }
    else if (t === 0x3f0) { for (let k; (k = b.u32(p));) { const nm = latin(f, p + 4, k * 4).replace(/\0.*/s, ''), v = b.u32(p + 4 + k * 4); if (s) syms.push({ addr: s.addr + v, name: nm, kind: s.x ? 'func' : 'data' }); p += 8 + k * 4; } p += 4; }
    else if (t === 0x3f1) p += 4 + b.u32(p) * 4;
    else if (t === 0x3f2) cur++;
    else { if (cur < segs.length) notes.push(`block 0x${t.toString(16)} ignored`); break; }
    void n;
  }
  return { format: 'Amiga Hunk', lang: '68000:BE:32:default', base: base[0] ?? 0x21000, entry: base[0], segs, syms, ptrs, os: 'baremetal', notes };
}
function te(f: Uint8Array): RawImage | null {
  const b = new Bin(f), m = b.u16(2), n = f[4], strip = b.u16(6), entry = b.u32(8), base = b.n64(16), LANG: Record<number, string> = { 0x14c: 'x86:LE:32:default', 0x8664: 'x86:LE:64:default', 0xaa64: 'AARCH64:LE:64:v8A', 0x1c2: 'ARM:LE:32:v8T', 0x5064: 'RISCV:LE:64:default' };
  if (!LANG[m] || !n || n > 32) return null;
  const segs: RawSeg[] = [];
  for (let i = 0; i < n; i++) { const o = 40 + i * 40, ch = b.u32(o + 36), raw = b.u32(o + 20) - strip + 40; segs.push({ name: latin(f, o, 8).replace(/\0.*/s, ''), addr: base + b.u32(o + 12), data: sub(f, raw, Math.min(b.u32(o + 16), b.u32(o + 8) || b.u32(o + 16))), size: b.u32(o + 8) || b.u32(o + 16), x: !!(ch & 0x20000020), w: !!(ch & 0x80000000), off: raw }); }
  return { format: 'TE', lang: LANG[m], base, entry: base + entry, segs, os: 'efi' };
}
function minidump(f: Uint8Array): RawImage | null {
  const b = new Bin(f), n = b.u32(8), dir = b.u32(12), st = new Map<number, [number, number]>();
  for (let i = 0; i < n && i < 256; i++) st.set(b.u32(dir + i * 12), [b.u32(dir + i * 12 + 8), b.u32(dir + i * 12 + 4)]);
  const si = st.get(7);
  if (!si) return null;
  const LANG: Record<number, string> = { 0: 'x86:LE:32:default', 9: 'x86:LE:64:default', 12: 'AARCH64:LE:64:v8A', 5: 'ARM:LE:32:v8T' }, lang = LANG[b.u16(si[0])];
  if (!lang) return null;
  const segs: RawSeg[] = [], syms: NonNullable<RawImage['syms']> = [], notes: string[] = [], mods: { base: number; size: number; name: string }[] = [];
  const ml = st.get(4);
  if (ml) for (let i = 0, k = b.u32(ml[0]); i < k && i < 4096; i++) { const o = ml[0] + 4 + i * 108, nr = b.u32(o + 20), nm = Buffer.from(f.buffer, f.byteOffset + nr + 4, b.u32(nr)).toString('utf16le').split('\\').pop()!; mods.push({ base: b.n64(o), size: b.u32(o + 8), name: nm }); }
  const add = (a: number, off: number, len: number) => { const m = mods.find((x) => a >= x.base && a < x.base + x.size); segs.push({ name: m ? m.name : 'memory', addr: a, data: sub(f, off, len), w: !m, x: !!m, off }); };
  const m64 = st.get(9), m32 = st.get(5);
  if (m64) { let off = b.n64(m64[0] + 8); for (let i = 0, k = b.n64(m64[0]); i < k && i < 100000; i++) { const o = m64[0] + 16 + i * 16, len = b.n64(o + 8); add(b.n64(o), off, len); off += len; } }
  else if (m32) for (let i = 0, k = b.u32(m32[0]); i < k && i < 100000; i++) { const o = m32[0] + 4 + i * 16; add(b.n64(o), b.u32(o + 12), b.u32(o + 8)); }
  if (!segs.length) return null;
  for (const m of mods) syms.push({ addr: m.base, name: m.name.replace(/\W/g, '_'), kind: 'data' });
  // Context of the faulting thread: start of the analysis
  let entry: number | undefined;
  const ex = st.get(6);
  if (ex) { entry = b.n64(ex[0] + 8 + 16); notes.push(`exception 0x${b.u32(ex[0] + 8).toString(16)} at 0x${entry.toString(16)}`); }
  notes.push(`${plural(mods.length, 'module')}, ${segs.length} memory ranges`);
  return { format: 'Minidump', lang, base: Math.min(...segs.map((s) => s.addr)), entry: entry !== undefined && segs.some((s) => entry! >= s.addr && entry! < s.addr + s.data.length) ? entry : undefined, segs, syms, os: 'windows', notes };
}
/** PEF (classic Mac OS, PowerPC). */
function pef(f: Uint8Array): RawImage {
  const b = new Bin(f, false), n = b.u16(32), segs: RawSeg[] = [], notes: string[] = [];
  let at = 0x10000000, loader = -1;
  for (let i = 0; i < n; i++) {
    const o = 40 + i * 28, total = b.u32(o + 8), unpacked = b.u32(o + 12), packed = b.u32(o + 16), off = b.u32(o + 20), kind = f[o + 24];
    if (kind === 4) { loader = off; continue; }
    let d: Uint8Array = sub(f, off, packed);
    if (kind === 2) { const out = new Uint8Array(unpacked); let p = 0, w = 0; const num = () => { let v = 0; for (;;) { const x = d[p++] ?? 0; v = v * 128 + (x & 127); if (!(x & 128)) return v; } }; while (p < d.length && w < out.length) { const op = d[p] >> 5; let k = d[p++] & 31; if (!k) k = num(); if (op === 0) w += k; else if (op === 1) { out.set(d.subarray(p, p + k), w); p += k; w += k; } else if (op === 2) { const r = num() + 1, pat = d.subarray(p, p + k); p += k; for (let i2 = 0; i2 < r; i2++) { out.set(pat.subarray(0, Math.max(0, Math.min(k, out.length - w))), w); w += k; } } else if (op === 3 || op === 4) { const cs = num(), r = num(), common = op === 3 ? d.subarray(p, p + k) : new Uint8Array(k); if (op === 3) p += k; for (let i2 = 0; i2 < r; i2++) { out.set(common, w); w += k; out.set(d.subarray(p, p + cs), w); p += cs; w += cs; } out.set(common, w); w += k; } else break; } d = out; }
    segs.push({ name: ['code', 'data', 'data', 'constants'][kind] ?? `sec${i}`, addr: at, data: d, size: Math.max(total, d.length), x: kind === 0 || kind === 6, w: kind === 1 || kind === 2, off }); at += Math.ceil(Math.max(total, d.length) / 4096) * 4096 + 4096;
  }
  let entry: number | undefined;
  if (loader >= 0) { const sec = b.i32(loader), off = b.u32(loader + 4); const s = segs[sec]; if (s && off + 8 <= s.data.length) { const v = new Bin(s.data, false).u32(off); entry = segs[0].addr + v; } const libs = b.u32(loader + 24), strs = loader + b.u32(loader + 40); for (let i = 0; i < libs && i < 64; i++) notes.push(`library: ${latin(f, strs + b.u32(loader + 56 + i * 24), 64).replace(/\0.*/s, '')}`); }
  return { format: 'PEF', lang: 'PowerPC:BE:32:default', base: 0x10000000, entry, segs, os: 'macos', notes };
}

/** Recognizes an old or embedded native format; `null` otherwise. */
export function rawImage(f: Uint8Array): RawImage | null {
  if (f.length < 32) return null;
  const b = new Bin(f), m4 = latin(f, 0, 4);
  try {
    if (f[0] === 0x4d && f[1] === 0x5a) { const h = b.has(0x3c, 4) ? b.u32(0x3c) : 0, s = h + 2 <= f.length && b.u16(24) >= 0x40 ? latin(f, h, 2) : ''; if (s === 'NE') return ne(f); if (s === 'LE' || s === 'LX') return le(f); if (s === 'PE') return null; if (f.includes(0x4c) && /L[EX]\0\0\0\0\0\0/.test(latin(f, 0, Math.min(f.length, 1 << 20)))) { const r = le(f); if (r.entry !== undefined) return r; } return mz(f); }
    if (m4 === 'PS-X' && latin(f, 4, 4) === ' EXE') return psx(f);
    if (b.u32(0) === 0xf3030000 || m4 === '\0\0\x03\xf3') return hunk(f);
    if (m4 === 'Joy!' && latin(f, 4, 4) === 'peff') return pef(f);
    if (m4 === 'XBEH') return xbe(f);
    if (m4 === 'NSO0') return nso(f, 'NSO0');
    if (latin(f, 0x10, 4) === 'NRO0') return nso(f, 'NRO0');
    if (m4 === 'NES\x1a') return ines(f);
    if (m4 === 'MDMP') return minidump(f);
    if (f[0] === 0x56 && f[1] === 0x5a && f.length > 80) { const r = te(f); if (r) return r; }
    if ([0x80371240, 0x37804012, 0x40123780].includes(new Bin(f, false).u32(0)) && f.length > 0x2000) return n64(f);
    if (latin(f, 0x100, 4) === 'SEGA') return genesis(f);
    if (isSmd(f)) { const r = genesis(new Uint8Array(smdLinear(f))); return { ...r, format: 'Mega Drive (flattened SMD dump)', notes: [...(r.notes ?? []), 'deinterleaved SMD dump: the addresses follow the linear image, not the file'] }; }
    if (f.length > 0xc0 && f[0xb2] === 0x96 && b.u32(4) === 0x51aeff24) return gba(f);
    if (f.length > 0x200 && isNds(f)) return nds(f);
    if (f[0] === 0xe9) { const r = esp(f); if (r) return r; }
    if (f[0] === 0x3a || f[0] === 0x53 || f[0] === 0x40 || b.u32(0) === 0x0a324655 || m4 === 'DfuS') { const r = fromBlocks(f); if (r) return r; }
    if (isDol(f)) return dol(f);
    const cm = f.length < 1 << 25 ? cortexM(f) : null, pb = f.length >= 256 && f.length < 1 << 25 ? picobin(f) : null;
    // RP2350 in RISC-V mode: no vector table, but an image definition that gives the entry point (else the start of the image)
    if (pb?.cpu === 'RISC-V') { const at = pb.entry ?? 0x10000000, base = at >= 0x20000000 && at < 0x20082000 ? 0x20000000 : 0x10000000; if (at >= base && at < base + f.length) return { format: 'RP2350', lang: 'RISCV:LE:32:Zcmp', base, entry: at, segs: [{ name: 'flash', addr: base, data: f, x: true, w: false, off: 0 }], os: 'baremetal', notes: [picobinNote(pb)] }; }
    if (cm) return { format: 'Cortex-M', lang: 'ARM:LE:32:Cortex', base: cm.base, entry: cm.entry, segs: [{ name: 'flash', addr: cm.base, data: f, x: true, w: false, off: 0 }], starts: vectors(f, cm.off), thumb: vectors(f, cm.off), tables: [[cm.base + cm.off, cm.base + cm.off + tableSize(f, cm.off, (x) => x >= cm.base && x < cm.base + f.length)]], os: 'baremetal', notes: [`Cortex-M vector table recognized${cm.off ? ` at offset 0x${cm.off.toString(16)}` : ''}; base inferred`, ...(pb ? [picobinNote(pb)] : [])] };
  } catch { /* inconsistent format */ }
  return null;
}
