// Shared test tooling: temporary data folder, registry, session, file factories.
import { generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateRawSync } from 'node:zlib';
import { after } from 'node:test';

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
/** Folder of real samples (optional): the tests that need it are skipped without it. */
export const SAMPLES = process.env.OPSIS_SAMPLES ?? '';
export const sample = (...p: string[]): string | null => { const f = SAMPLES ? join(SAMPLES, ...p) : ''; return f && existsSync(f) ? f : null; };

export const home = mkdtempSync(join(tmpdir(), 'opsis-test-'));
process.env.OPSIS_HOME = home;
for (const k of ['EXEC', 'NETWORK', 'DEVICE']) delete process.env[`OPSIS_ALLOW_${k}`];
process.env.OPSIS_ALLOW_WRITE = '1';

const app = await import('../src/app.ts');
export const reg = app.createRegistry();
export const session = app.createSession({ db: ':memory:', cwd: home });
after(async () => { session.dispose(); const { closePools } = await import('../src/engines/ghidra/engine.ts'); closePools(); rmSync(home, { recursive: true, force: true, maxRetries: 5 }); });

/** Writes a test file and returns its path. */
export function put(name: string, data: Uint8Array | string): string { const f = join(home, 'f', name); mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, data); return f; }
export async function call(tool: string, args: any = {}): Promise<any> { return (await reg.call(tool, args, session)).out; }
export async function data(tool: string, args: any = {}): Promise<any> { const o = await call(tool, args); return o.data ?? o.text; }
export async function text(tool: string, args: any = {}): Promise<string> { const r = await reg.call(tool, args, session); return reg.format(r, 1_000_000).text; }

// ---------- Factories ----------
export const u16 = (v: number) => { const b = Buffer.alloc(2); b.writeUInt16LE(v & 0xffff); return b; };
export const u32 = (v: number) => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0); return b; };
export const u64 = (v: number | bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt.asUintN(64, BigInt(v))); return b; };
export const u16b = (v: number) => { const b = Buffer.alloc(2); b.writeUInt16BE(v & 0xffff); return b; };
export const u32b = (v: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(v >>> 0); return b; };
export const cat = (...l: (Uint8Array | string | number[])[]) => Buffer.concat(l.map((x) => (typeof x === 'string' ? Buffer.from(x, 'latin1') : Buffer.from(x as any))));
export const pad = (b: Uint8Array, n: number, v = 0) => Buffer.concat([b, Buffer.alloc((n - (b.length % n)) % n, v)]);
const CRC = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1; return c >>> 0; });
export const crc32 = (b: Uint8Array) => { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

/** ZIP archive (stored or deflated entries). */
export function zip(files: Record<string, Uint8Array | string>, store = false): Buffer {
  const parts: Buffer[] = [], dir: Buffer[] = [];
  let off = 0;
  for (const [n, d] of Object.entries(files)) {
    const body = Buffer.from(d as any), name = Buffer.from(n), z = store ? body : deflateRawSync(body), m = store ? 0 : 8, h = cat(u16(20), u16(0x800), u16(m), u16(0), u16(0x21), u32(crc32(body)), u32(z.length), u32(body.length), u16(name.length), u16(0));
    parts.push(cat('PK\x03\x04', h, name, z));
    dir.push(cat('PK\x01\x02', u16(20), h, u16(0), u16(0), u16(0), u32(0), u32(off), name));
    off += 30 + name.length + z.length;
  }
  const cd = Buffer.concat(dir);
  return cat(...parts, cd, 'PK\x05\x06', u16(0), u16(0), u16(dir.length), u16(dir.length), u32(cd.length), u32(off), u16(0));
}
/** ustar TAR archive. */
export function tar(files: Record<string, Uint8Array | string>): Buffer {
  const out: Buffer[] = [];
  for (const [n, d] of Object.entries(files)) {
    const body = Buffer.from(d as any), h = Buffer.alloc(512);
    h.write(n, 0); h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116); h.write(body.length.toString(8).padStart(11, '0') + '\0', 124); h.write('00000000000\0', 136); h.write('        ', 148); h.write('0', 156); h.write('ustar\0' + '00', 257);
    let s = 0; for (const x of h) s += x;
    h.write(s.toString(8).padStart(6, '0') + '\0 ', 148);
    out.push(h, pad(body, 512));
  }
  return Buffer.concat([...out, Buffer.alloc(1024)]);
}
/** Small little-endian ELF32 (i386 by default): named sections each placed on its own page, symbol table (dynamic if dyn: exports). */
export function elf32(secs: { name: string; addr: number; data: Uint8Array; x?: boolean; w?: boolean }[], o: { machine?: number; type?: number; syms?: Record<string, number>; entry?: number; dyn?: boolean } = {}): Buffer {
  const ST = o.dyn ? '.dynsym' : '.symtab', SS = o.dyn ? '.dynstr' : '.strtab';
  const names = ['', ...secs.map((s) => s.name), ST, SS, '.shstrtab'], shstr = Buffer.from(names.join('\0') + '\0'), nameOff = (n: string) => (n ? shstr.indexOf('\0' + n + '\0') + 1 : 0);
  const strs: Buffer[] = [Buffer.from([0])], syms: Buffer[] = [Buffer.alloc(16)];
  let so = 1;
  for (const [n, at] of Object.entries(o.syms ?? {})) { const k = secs.findIndex((s) => at >= s.addr && at < s.addr + s.data.length); syms.push(cat(u32(so), u32(at), u32(0), [0x12, 0], u16(k + 1))); strs.push(Buffer.from(n + '\0')); so += n.length + 1; }
  const offs = secs.map((s) => s.addr), end = Math.max(...secs.map((s) => s.addr + s.data.length));
  const sym = Buffer.concat(syms), str = Buffer.concat(strs), symOff = (end + 15) & ~15, strOff = symOff + sym.length, shsOff = strOff + str.length, shOff = (shsOff + shstr.length + 3) & ~3;
  const nsh = secs.length + 4, phOff = 52, nph = secs.length;
  const eh = cat([0x7f, 0x45, 0x4c, 0x46, 1, 1, 1, 0], Buffer.alloc(8), u16(o.type ?? 3), u16(o.machine ?? 3), u32(1), u32(o.entry ?? secs[0].addr), u32(phOff), u32(shOff), u32(0), u16(52), u16(32), u16(nph), u16(40), u16(nsh), u16(nsh - 1));
  const out = Buffer.alloc(shOff + 40 * nsh);
  eh.copy(out);
  secs.forEach((s, i) => { cat(u32(1), u32(offs[i]), u32(s.addr), u32(s.addr), u32(s.data.length), u32(s.data.length), u32(4 | (s.w ? 2 : 0) | (s.x ? 1 : 0)), u32(0x1000)).copy(out, phOff + 32 * i); Buffer.from(s.data).copy(out, offs[i]); });
  sym.copy(out, symOff); str.copy(out, strOff); shstr.copy(out, shsOff);
  const sh = (n: string, t: number, fl: number, va: number, off: number, size: number, link = 0, info = 0, ent = 0) => cat(u32(nameOff(n)), u32(t), u32(fl), u32(va), u32(off), u32(size), u32(link), u32(info), u32(ent ? 4 : 1), u32(ent));
  [Buffer.alloc(40), ...secs.map((s, i) => sh(s.name, 1, 2 | (s.w ? 1 : 0) | (s.x ? 4 : 0), s.addr, offs[i], s.data.length)), sh(ST, o.dyn ? 11 : 2, o.dyn ? 2 : 0, 0, symOff, sym.length, nsh - 2, 1, 16), sh(SS, 3, o.dyn ? 2 : 0, 0, strOff, str.length), sh('.shstrtab', 3, 0, 0, shsOff, shstr.length)].forEach((s, i) => s.copy(out, shOff + 40 * i));
  return out;
}
/** Minimal DEX: one class and its native (static) methods, Java descriptors provided. */
/** Symbol of elfObject: sec is the index in secs (undefined: an external), bind 1 global (the default) or 0 local, type 2 function, 1 data, 3 section. */
/** 32-bit Windows program: code at 0x401000; one slot of 4 bytes per imported function from 0x402000 on, a zero after each library; data at 0x403000. */
export function pe32(code: Uint8Array, dlls: [string, string[]][], data: Uint8Array = new Uint8Array(4), exports: Record<string, number> = {}): Buffer {
  const slots = dlls.reduce((n, [, l]) => n + l.length + 1, 0), names: Buffer[] = [], dir = 0x2000 + slots * 8, desc = Buffer.alloc((dlls.length + 1) * 20), iat = Buffer.alloc(slots * 4); let at = dir + desc.length, k = 0;
  const text = (b: Buffer) => { const x = at, p = pad(b, 2); names.push(p); at += p.length; return x; };
  dlls.forEach(([dll, l], i) => { desc.writeUInt32LE(0x2000 + (slots + k) * 4, i * 20); desc.writeUInt32LE(0x2000 + k * 4, i * 20 + 16); for (const n of l) { iat.writeUInt32LE(text(cat(u16(0), n + '\0')), k * 4); k++; } k++; desc.writeUInt32LE(text(Buffer.from(dll + '\0')), i * 20 + 12); });
  const list = Object.entries(exports).sort(([a], [b]) => (a < b ? -1 : 1)); let ex = 0, exn = 0;
  if (list.length) { at = Math.ceil(at / 4) * 4; const gap = at - dir - desc.length - names.reduce((n, b) => n + b.length, 0); if (gap) names.push(Buffer.alloc(gap)); ex = at; const n = list.length, h = Buffer.alloc(40 + 10 * n); names.push(h); at += h.length; h.writeUInt32LE(text(Buffer.from('t.dll\0')), 12); h.writeUInt32LE(1, 16); h.writeUInt32LE(n, 20); h.writeUInt32LE(n, 24); [40, 40 + 4 * n, 40 + 8 * n].forEach((o, i) => h.writeUInt32LE(ex + o, 28 + 4 * i)); list.forEach(([s, v], i) => { h.writeUInt32LE(v - 0x400000, 40 + 4 * i); h.writeUInt32LE(text(Buffer.from(s + '\0')), 40 + 4 * n + 4 * i); h.writeUInt16LE(i, 40 + 8 * n + 2 * i); }); exn = at - ex; }
  const idata = cat(iat, iat, desc, ...names), secs = [['.text', 0x1000, code, 0x60000020], ['.idata', 0x2000, idata, 0xc0000040], ['.data', 0x3000, data, 0xc0000040]] as [string, number, Uint8Array, number][], h = Buffer.alloc(0x400); let off = 0x400;
  h.write('MZ'); h.writeUInt32LE(0x80, 0x3c); h.write('PE\0\0', 0x80, 'latin1'); h.writeUInt16LE(0x14c, 0x84); h.writeUInt16LE(3, 0x86); h.writeUInt16LE(0xe0, 0x94); h.writeUInt16LE(0x102, 0x96); const o = 0x98;
  h.writeUInt16LE(0x10b, o); h.writeUInt32LE(0x1000, o + 16); h.writeUInt32LE(0x400000, o + 28); h.writeUInt32LE(0x1000, o + 32); h.writeUInt32LE(0x200, o + 36); h.writeUInt16LE(6, o + 40); h.writeUInt16LE(6, o + 48); h.writeUInt32LE(0x4000, o + 56); h.writeUInt32LE(0x400, o + 60); h.writeUInt16LE(3, o + 68); h.writeUInt32LE(16, o + 92); h.writeUInt32LE(ex, o + 96); h.writeUInt32LE(exn, o + 100); h.writeUInt32LE(dir, o + 104); h.writeUInt32LE(desc.length, o + 108);
  const body: Buffer[] = []; secs.forEach(([n, va, d, c], i) => { const s = 0x178 + i * 40, p = pad(d, 0x200); h.write(n, s, 'latin1'); h.writeUInt32LE(d.length, s + 8); h.writeUInt32LE(va, s + 12); h.writeUInt32LE(p.length, s + 16); h.writeUInt32LE(off, s + 20); h.writeUInt32LE(c, s + 36); off += p.length; body.push(p); });
  return cat(h, ...body);
}
export interface ObjSym { name: string; sec?: number; value?: number; size?: number; type?: number; bind?: number; other?: number }
/**
 * Relocatable ELF object of either class and byte order: sections, symbols (written locals first) and relocations with addends
 * (.rela, sym by name or 0 for none).
 */
export function elfObject(o: { bits: 32 | 64; le: boolean; machine: number; flags?: number; secs: { name: string; data: Uint8Array; x?: boolean; w?: boolean; align?: number }[]; syms: ObjSym[]; relas: { sec: number; off: number; type: number; sym: string | 0; addend?: number }[] }): Buffer {
  const W = o.bits / 8, le = o.le, syms = [...o.syms.filter((s) => s.bind === 0), ...o.syms.filter((s) => s.bind !== 0)], firstGlobal = 1 + syms.filter((s) => s.bind === 0).length;
  const index = (n: string) => { const i = syms.findIndex((s) => s.name === n); if (i < 0) throw new Error(`no symbol ${n}`); return i + 1; };
  const bytes = (n: number, f: (d: DataView) => void) => { const b = Buffer.alloc(n); f(new DataView(b.buffer, b.byteOffset, n)); return b; };
  const word = (d: DataView, at: number, v: number | bigint) => (W === 8 ? d.setBigUint64(at, BigInt.asUintN(64, BigInt(v)), le) : d.setUint32(at, Number(BigInt.asUintN(32, BigInt(v))), le));
  const strs: string[] = [''], str = (n: string) => { if (!n) return 0; const at = strs.join('\0').length + 1; strs.push(n); return at; };
  const symtab = Buffer.concat([Buffer.alloc(W === 8 ? 24 : 16), ...syms.map((s) => {
    const name = str(s.name), info = ((s.bind ?? 1) << 4) | (s.type ?? 0), shndx = s.sec === undefined ? 0 : s.sec + 1;
    return W === 8 ? bytes(24, (d) => { d.setUint32(0, name, le); d.setUint8(4, info); d.setUint8(5, s.other ?? 0); d.setUint16(6, shndx, le); d.setBigUint64(8, BigInt(s.value ?? 0), le); d.setBigUint64(16, BigInt(s.size ?? 0), le); })
      : bytes(16, (d) => { d.setUint32(0, name, le); d.setUint32(4, s.value ?? 0, le); d.setUint32(8, s.size ?? 0, le); d.setUint8(12, info); d.setUint8(13, s.other ?? 0); d.setUint16(14, shndx, le); });
  })]);
  const strtab = Buffer.from(strs.join('\0') + '\0');
  const relSecs = [...new Set(o.relas.map((r) => r.sec))].sort((a, b) => a - b);
  const relas = relSecs.map((k) => Buffer.concat(o.relas.filter((r) => r.sec === k).map((r) => {
    const s = r.sym ? index(r.sym) : 0;
    return bytes(3 * W, (d) => { word(d, 0, r.off); word(d, W, W === 8 ? (BigInt(s) << 32n) | BigInt(r.type) : (s << 8) | r.type); word(d, 2 * W, r.addend ?? 0); });
  })));
  const names = ['', ...o.secs.map((s) => s.name), ...relSecs.map((k) => `.rela${o.secs[k].name}`), '.symtab', '.strtab', '.shstrtab'], shstr = Buffer.from(names.join('\0') + '\0');
  const nameAt = (i: number) => (i ? names.slice(0, i).join('\0').length + 1 : 0);
  const blobs = [...o.secs.map((s) => Buffer.from(s.data)), ...relas, symtab, strtab, shstr], eh = W === 8 ? 64 : 52, shsize = W === 8 ? 64 : 40;
  const offs: number[] = []; let at = eh; for (const b of blobs) { at = Math.ceil(at / 16) * 16; offs.push(at); at += b.length; }
  const shoff = Math.ceil(at / 16) * 16, n = names.length, ST = 1 + o.secs.length + relSecs.length;
  const out = Buffer.alloc(shoff + n * shsize), d = new DataView(out.buffer, out.byteOffset, out.length);
  out.set([0x7f, 0x45, 0x4c, 0x46, W === 8 ? 2 : 1, le ? 1 : 2, 1, 0]);
  d.setUint16(16, 1, le); d.setUint16(18, o.machine, le); d.setUint32(20, 1, le);
  if (W === 8) { d.setBigUint64(40, BigInt(shoff), le); d.setUint32(48, o.flags ?? 0, le); d.setUint16(52, eh, le); d.setUint16(58, shsize, le); d.setUint16(60, n, le); d.setUint16(62, n - 1, le); }
  else { d.setUint32(32, shoff, le); d.setUint32(36, o.flags ?? 0, le); d.setUint16(40, eh, le); d.setUint16(46, shsize, le); d.setUint16(48, n, le); d.setUint16(50, n - 1, le); }
  blobs.forEach((b, i) => out.set(b, offs[i]));
  const sh = (i: number, type: number, flags: number, k: number, link = 0, info = 0, align = 1, ent = 0) => {
    const p = shoff + i * shsize, size = blobs[k].length, off = offs[k];
    if (W === 8) { d.setUint32(p, nameAt(i), le); d.setUint32(p + 4, type, le); d.setBigUint64(p + 8, BigInt(flags), le); d.setBigUint64(p + 24, BigInt(off), le); d.setBigUint64(p + 32, BigInt(size), le); d.setUint32(p + 40, link, le); d.setUint32(p + 44, info, le); d.setBigUint64(p + 48, BigInt(align), le); d.setBigUint64(p + 56, BigInt(ent), le); }
    else { d.setUint32(p, nameAt(i), le); d.setUint32(p + 4, type, le); d.setUint32(p + 8, flags, le); d.setUint32(p + 16, off, le); d.setUint32(p + 20, size, le); d.setUint32(p + 24, link, le); d.setUint32(p + 28, info, le); d.setUint32(p + 32, align, le); d.setUint32(p + 36, ent, le); }
  };
  o.secs.forEach((s, k) => sh(1 + k, 1, 2 | (s.x ? 4 : 0) | (s.w ? 1 : 0), k, 0, 0, s.align ?? (s.x ? 4 : 8)));
  relSecs.forEach((k, j) => sh(1 + o.secs.length + j, 4, 0x40, o.secs.length + j, ST, 1 + k, W, 3 * W));
  sh(ST, 2, 0, o.secs.length + relSecs.length, ST + 1, firstGlobal, W, W === 8 ? 24 : 16); sh(ST + 1, 3, 0, o.secs.length + relSecs.length + 1); sh(ST + 2, 3, 0, o.secs.length + relSecs.length + 2);
  return out;
}

export function miniDex(cls: string, methods: [string, string[], string][]): Buffer {
  const strs = [...new Set([cls, 'Ljava/lang/Object;', ...methods.flatMap(([n, ps, r]) => [n, r, ...ps]), ...methods.map(([, ps, r]) => (r[0] === '[' ? 'L' : r[0]) + ps.map((t) => (t[0] === '[' ? 'L' : t[0])).join(''))])];
  const types = [...new Set([cls, 'Ljava/lang/Object;', ...methods.flatMap(([, ps, r]) => [r, ...ps])])];
  const si = (s: string) => strs.indexOf(s), ti = (s: string) => types.indexOf(s);
  const H = 0x70, so = H, to = so + strs.length * 4, po = to + types.length * 4, mo = po + methods.length * 12, co = mo + methods.length * 8, dat = co + 32;
  const parts: Buffer[] = [], strOff: number[] = [], tl: number[] = [];
  let p = dat;
  for (const s of strs) { strOff.push(p); const b = cat([s.length], s, [0]); parts.push(b); p += b.length; }
  for (const [, ps] of methods) { const pad = (4 - (p % 4)) % 4; parts.push(Buffer.alloc(pad)); p += pad; tl.push(ps.length ? p : 0); if (ps.length) { const b = Buffer.alloc(4 + ps.length * 2 + (ps.length % 2) * 2); b.writeUInt32LE(ps.length, 0); ps.forEach((t, k) => b.writeUInt16LE(ti(t), 4 + k * 2)); parts.push(b); p += b.length; } }
  const cd = p, cdb = cat([0, 0, methods.length, 0], ...methods.map((_, k) => [k ? 1 : 0, 0x89, 0x02, 0])); parts.push(cdb); p += cdb.length;
  const b = Buffer.alloc(p);
  b.write('dex\n035\0', 0, 'latin1');
  [[32, p], [36, H], [40, 0x12345678], [56, strs.length], [60, so], [64, types.length], [68, to], [72, methods.length], [76, po], [88, methods.length], [92, mo], [96, 1], [100, co]].forEach(([o2, v]) => b.writeUInt32LE(v, o2));
  strOff.forEach((o2, k) => b.writeUInt32LE(o2, so + k * 4));
  types.forEach((t, k) => b.writeUInt32LE(si(t), to + k * 4));
  methods.forEach(([n, ps, r], k) => { const shorty = (r[0] === '[' ? 'L' : r[0]) + ps.map((t) => (t[0] === '[' ? 'L' : t[0])).join(''); b.writeUInt32LE(si(shorty), po + k * 12); b.writeUInt32LE(ti(r), po + k * 12 + 4); b.writeUInt32LE(tl[k], po + k * 12 + 8); b.writeUInt16LE(ti(cls), mo + k * 8); b.writeUInt16LE(k, mo + k * 8 + 2); b.writeUInt32LE(si(n), mo + k * 8 + 4); });
  [ti(cls), 1, ti('Ljava/lang/Object;'), 0, 0xffffffff, 0, cd, 0].forEach((v, k) => b.writeUInt32LE(v >>> 0, co + k * 4));
  Buffer.concat(parts).copy(b, dat);
  return b;
}
/** Small ELF64 executable: one executable segment, symbol table. */
export function elf64(machine: number, code: Uint8Array, o: { base?: number; syms?: Record<string, number>; data?: Uint8Array; type?: number } = {}): Buffer {
  const base = o.base ?? 0x400000, names = ['', '.text', '.data', '.symtab', '.strtab', '.shstrtab'], shstr = Buffer.from(names.join('\0') + '\0'), nameOff = (n: string) => (n ? shstr.indexOf('\0' + n + '\0') + 1 : 0);
  const textOff = 0x1000, data = Buffer.from(o.data ?? []), dataOff = textOff + ((code.length + 0xfff) & ~0xfff), strs: Buffer[] = [Buffer.from([0])], syms: Buffer[] = [Buffer.alloc(24)];
  let so = 1;
  for (const [n, at] of Object.entries(o.syms ?? {})) { syms.push(cat(u32(so), [0x12, 0], u16(1), u64(base + textOff + at), u64(0))); strs.push(Buffer.from(n + '\0')); so += n.length + 1; }
  const sym = Buffer.concat(syms), str = Buffer.concat(strs), symOff = dataOff + ((data.length + 15) & ~15), strOff = symOff + sym.length, shsOff = strOff + str.length, shOff = (shsOff + shstr.length + 7) & ~7;
  const ph = (t: number, fl: number, off: number, va: number, n: number) => cat(u32(t), u32(fl), u64(off), u64(va), u64(va), u64(n), u64(n), u64(0x1000));
  const sh = (n: string, t: number, fl: number, va: number, off: number, size: number, link = 0, info = 0, ent = 0) => cat(u32(nameOff(n)), u32(t), u64(fl), u64(va), u64(off), u64(size), u32(link), u32(info), u64(ent ? 8 : 1), u64(ent));
  const eh = cat([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], Buffer.alloc(8), u16(o.type ?? 2), u16(machine), u32(1), u64(base + textOff), u64(64), u64(shOff), u32(machine === 243 ? 5 : 0), u16(64), u16(56), u16(2), u16(64), u16(6), u16(5));
  const out = Buffer.alloc(shOff + 64 * 6);
  eh.copy(out); ph(1, 5, textOff, base + textOff, code.length).copy(out, 64); ph(1, 6, dataOff, base + dataOff, data.length).copy(out, 120);
  Buffer.from(code).copy(out, textOff); data.copy(out, dataOff); sym.copy(out, symOff); str.copy(out, strOff); shstr.copy(out, shsOff);
  [Buffer.alloc(64), sh('.text', 1, 6, base + textOff, textOff, code.length), sh('.data', 1, 3, base + dataOff, dataOff, data.length), sh('.symtab', 2, 0, 0, symOff, sym.length, 4, 1, 24), sh('.strtab', 3, 0, 0, strOff, str.length), sh('.shstrtab', 3, 0, 0, shsOff, shstr.length)].forEach((s, i) => s.copy(out, shOff + 64 * i));
  return out;
}

// ---------- Compound file (MS-CFB version 3; every stream in regular sectors: mini stream cutoff 0) ----------
export function cfb(files: Record<string, Buffer>): Buffer {
  interface N { name: string; type: number; data?: Buffer; kids: N[]; up?: N }
  const root: N = { name: 'Root Entry', type: 5, kids: [] };
  for (const [path, d] of Object.entries(files)) {
    let cur = root;
    path.split('/').forEach((nm, i, all) => { let k = cur.kids.find((x) => x.name === nm); if (!k) { k = i === all.length - 1 ? { name: nm, type: 2, data: d, kids: [], up: cur } : { name: nm, type: 1, kids: [], up: cur }; cur.kids.push(k); } cur = k; });
  }
  const list: N[] = [], at = new Map<N, number>(), visit = (n: N) => { at.set(n, list.length); list.push(n); n.kids.forEach(visit); };
  visit(root);
  const sectors: Buffer[] = [], fat: number[] = [], start = new Map<N, number>();
  const store = (d: Buffer) => { const s = sectors.length, n = Math.max(1, Math.ceil(d.length / 512)); for (let i = 0; i < n; i++) { const x = Buffer.alloc(512); d.copy(x, 0, i * 512, (i + 1) * 512); sectors.push(x); fat.push(i === n - 1 ? 0xfffffffe : s + i + 1); } return s; };
  for (const n of list) if (n.type === 2 && n.data!.length) start.set(n, store(n.data!));
  const dir = Buffer.alloc(Math.ceil(list.length / 4) * 512);
  list.forEach((n, i) => {
    const o = i * 128, nm = Buffer.from(`${n.name}\0`, 'utf16le'), sib = n.up ? n.up.kids[n.up.kids.indexOf(n) + 1] : undefined;
    nm.copy(dir, o); dir.writeUInt16LE(nm.length, o + 64); dir[o + 66] = n.type; dir[o + 67] = 1;
    dir.writeUInt32LE(0xffffffff, o + 68); dir.writeUInt32LE(sib ? at.get(sib)! : 0xffffffff, o + 72); dir.writeUInt32LE(n.kids.length ? at.get(n.kids[0])! : 0xffffffff, o + 76);
    dir.writeUInt32LE(start.get(n) ?? 0xfffffffe, o + 116); dir.writeUInt32LE(n.data?.length ?? 0, o + 120);
  });
  const dirStart = store(dir);
  let f = 1;
  while (f * 128 < sectors.length + f) f++;
  const fatStart = sectors.length, table = Buffer.alloc(f * 512, 0xff);
  for (let i = 0; i < f; i++) fat.push(0xfffffffd);
  fat.forEach((v, i) => table.writeUInt32LE(v, i * 4));
  for (let i = 0; i < f; i++) sectors.push(table.subarray(i * 512, (i + 1) * 512));
  const h = Buffer.alloc(512);
  Buffer.from('d0cf11e0a1b11ae1', 'hex').copy(h, 0);
  h.writeUInt16LE(0x3e, 24); h.writeUInt16LE(3, 26); h.writeUInt16LE(0xfffe, 28); h.writeUInt16LE(9, 30); h.writeUInt16LE(6, 32);
  h.writeUInt32LE(f, 44); h.writeUInt32LE(dirStart, 48); h.writeUInt32LE(0, 56); h.writeUInt32LE(0xfffffffe, 60); h.writeUInt32LE(0xfffffffe, 68);
  for (let i = 0; i < 109; i++) h.writeUInt32LE(i < f ? fatStart + i : 0xffffffff, 76 + i * 4);
  return Buffer.concat([h, ...sectors]);
}

// ---------- Registry hive (regf: one hive bin of nk, vk and lf cells) ----------
export interface HiveKey { values?: Record<string, string | number | bigint | Buffer | string[]>; keys?: Record<string, HiveKey>; time?: bigint }
/** Hive with REG_SZ (string), REG_DWORD (number), REG_QWORD (bigint), REG_BINARY (Buffer) and REG_MULTI_SZ (string[]) values. */
export function hive(root: HiveKey, rootName = 'ROOT'): Buffer {
  const cells: Buffer[] = [];
  let at = 0x20; // first cell, after the bin header
  const cell = (content: Buffer): number => { const n = (content.length + 4 + 7) & ~7, c = Buffer.alloc(n); c.writeInt32LE(-n, 0); content.copy(c, 4); cells.push(c); const o = at; at += n; return o; };
  const key = (k: HiveKey, name: string): number => {
    const subs = Object.entries(k.keys ?? {}).map(([n, s]) => [n, key(s, n)] as const);
    let list = 0xffffffff;
    if (subs.length) { const l = Buffer.alloc(4 + subs.length * 8); l.write('lf', 0, 'latin1'); l.writeUInt16LE(subs.length, 2); subs.forEach(([n, o], i) => { l.writeUInt32LE(o, 4 + i * 8); l.write(n.slice(0, 4), 8 + i * 8, 'latin1'); }); list = cell(l); }
    const vals = Object.entries(k.values ?? {}).map(([n, v]) => {
      const [type, d]: [number, Buffer] = typeof v === 'string' ? [1, Buffer.from(`${v}\0`, 'utf16le')] : typeof v === 'number' ? [4, u32(v)] : typeof v === 'bigint' ? [11, u64(v)] : Array.isArray(v) ? [7, Buffer.from(`${v.join('\0')}\0\0`, 'utf16le')] : [3, v];
      const vk = Buffer.alloc(20 + n.length);
      vk.write('vk', 0, 'latin1'); vk.writeUInt16LE(n.length, 2);
      if (d.length <= 4) { vk.writeUInt32LE((d.length | 0x80000000) >>> 0, 4); d.copy(vk, 8); } else { vk.writeUInt32LE(d.length, 4); vk.writeUInt32LE(cell(d), 8); }
      vk.writeUInt32LE(type, 12); vk.writeUInt16LE(1, 16); vk.write(n, 20, 'latin1');
      return cell(vk);
    });
    let vlist = 0xffffffff;
    if (vals.length) { const l = Buffer.alloc(vals.length * 4); vals.forEach((o, i) => l.writeUInt32LE(o, i * 4)); vlist = cell(l); }
    const nk = Buffer.alloc(76 + name.length);
    nk.write('nk', 0, 'latin1'); nk.writeUInt16LE(0x20, 2); nk.writeBigUInt64LE(k.time ?? 133_500_000_000_000_000n, 4);
    nk.writeUInt32LE(subs.length, 20); nk.writeUInt32LE(list, 28); nk.writeUInt32LE(vals.length, 36); nk.writeUInt32LE(vlist, 40);
    nk.writeUInt16LE(name.length, 72); nk.write(name, 76, 'latin1');
    return cell(nk);
  };
  const rootOff = key(root, rootName), bins = Buffer.concat(cells), size = (0x20 + bins.length + 4095) & ~4095, bin = Buffer.alloc(size);
  bin.write('hbin', 0, 'latin1'); bin.writeUInt32LE(size, 8); bins.copy(bin, 0x20);
  const h = Buffer.alloc(4096);
  h.write('regf', 0, 'latin1'); h.writeUInt32LE(rootOff, 36); h.writeUInt32LE(size, 40); Buffer.from(rootName.slice(0, 31), 'utf16le').copy(h, 48);
  return Buffer.concat([h, bin]);
}

// ---------- ESE database (4 KiB pages; the catalog on page 4, each table on one leaf page) ----------
export interface EseColumn { id: number; name: string; type: number; size?: number }
export interface EseTable { name: string; columns: EseColumn[]; rows: Record<string, number | bigint | Buffer | null | undefined>[] }
/** Column types: 2 u8, 3 i16, 4 i32, 8 date (OLE automation, days), 9 binary, 10 text, 11 long binary, 15 i64. */
export function ese(tables: EseTable[], state = 3): Buffer {
  const PS = 4096, SIZE: Record<number, number> = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 4, 7: 8, 8: 8, 14: 4, 15: 8, 16: 16, 17: 2 };
  const record = (cols: EseColumn[], row: Record<string, unknown>): Buffer => {
    // Variable columns are numbered from 128 without gaps (a missing number is an empty column), tagged ones are sorted
    const fixed = cols.filter((c) => c.id < 128).sort((a, b) => a.id - b.id), lastVar = Math.max(127, ...cols.filter((c) => c.id >= 128 && c.id < 256).map((c) => c.id));
    const vars = Array.from({ length: lastVar - 127 }, (_, i) => cols.find((c) => c.id === 128 + i) ?? { id: 128 + i, name: '', type: 9 }), tagged = cols.filter((c) => c.id >= 256).sort((a, b) => a.id - b.id);
    const last = fixed.length ? fixed[fixed.length - 1].id : 0, parts: Buffer[] = [], nulls = Buffer.alloc((last + 7) >> 3);
    for (const c of fixed) {
      const z = SIZE[c.type] ?? c.size ?? 0, v = row[c.name], d = Buffer.alloc(z);
      if (v === undefined || v === null) nulls[(c.id - 1) >> 3] |= 1 << ((c.id - 1) & 7);
      else if (Buffer.isBuffer(v)) v.copy(d);
      else if (c.type === 6) d.writeFloatLE(Number(v));
      else if (c.type === 7 || c.type === 8) d.writeDoubleLE(Number(v));
      else if (z === 8) d.writeBigInt64LE(BigInt(v as number | bigint));
      else if (z === 4) d.writeInt32LE(Number(v));
      else if (z === 2) d.writeInt16LE(Number(v));
      else d[0] = Number(v);
      parts.push(d);
    }
    const ends: number[] = [], vdata: Buffer[] = [];
    let e = 0;
    for (const c of vars) { const v = c.name ? row[c.name] : undefined, d = v === undefined || v === null ? Buffer.alloc(0) : Buffer.isBuffer(v) ? v : Buffer.from(String(v), 'latin1'); e += d.length; ends.push(d.length ? e : e | 0x8000); vdata.push(d); }
    const present = tagged.filter((c) => row[c.name] !== undefined && row[c.name] !== null), datas = present.map((c) => row[c.name] as Buffer), head = Buffer.alloc(present.length * 4);
    let o = present.length * 4;
    present.forEach((c, i) => { head.writeUInt16LE(c.id, i * 4); head.writeUInt16LE(o, i * 4 + 2); o += datas[i].length; });
    const fixedBuf = Buffer.concat([...parts, nulls]), offs = Buffer.alloc(ends.length * 2);
    ends.forEach((x, i) => offs.writeUInt16LE(x, i * 2));
    const h = Buffer.alloc(4);
    h[0] = last; h[1] = vars.length ? vars[vars.length - 1].id : 0; h.writeUInt16LE(4 + fixedBuf.length, 2);
    return Buffer.concat([h, fixedBuf, offs, ...vdata, head, ...datas]);
  };
  const page = (records: Buffer[]): Buffer => {
    const p = Buffer.alloc(PS), tags: [number, number][] = [[0, 0]];
    let off = 0;
    for (const r of records) { const d = Buffer.concat([u16(0), r]); if (40 + off + d.length > PS - 4 * (records.length + 1)) throw new Error('ESE test page full'); d.copy(p, 40 + off); tags.push([d.length, off]); off += d.length; }
    tags.forEach(([size, at], i) => { const t = PS - 4 * (i + 1); p.writeUInt16LE(size, t); p.writeUInt16LE(at, t + 2); });
    p.writeUInt16LE(tags.length, 34); p.writeUInt32LE(3, 36); // root and leaf page
    return p;
  };
  const CAT: EseColumn[] = [{ id: 1, name: 'ObjidTable', type: 4 }, { id: 2, name: 'Type', type: 3 }, { id: 3, name: 'Id', type: 4 }, { id: 4, name: 'ColtypOrPgnoFDP', type: 4 }, { id: 5, name: 'SpaceUsage', type: 4 }, { id: 128, name: 'Name', type: 10 }];
  const catalog: Buffer[] = [], pages: Buffer[] = [];
  tables.forEach((t, i) => {
    const obj = 100 + i;
    catalog.push(record(CAT, { ObjidTable: obj, Type: 1, Id: obj, ColtypOrPgnoFDP: 5 + i, SpaceUsage: 0, Name: Buffer.from(t.name, 'latin1') }));
    for (const c of t.columns) catalog.push(record(CAT, { ObjidTable: obj, Type: 2, Id: c.id, ColtypOrPgnoFDP: c.type, SpaceUsage: c.size ?? 0, Name: Buffer.from(c.name, 'latin1') }));
    pages.push(page(t.rows.map((r) => record(t.columns, r))));
  });
  const head = Buffer.alloc(PS);
  head.writeUInt32LE(0x89abcdef, 4); head.writeUInt32LE(state, 52); head.writeUInt32LE(0x11, 232); head.writeUInt32LE(PS, 236);
  // Header, its shadow copy, pages 1 to 3 (unused here), the catalog (page 4), then the tables
  return Buffer.concat([head, Buffer.alloc(PS * 4), page(catalog), ...pages]);
}

// ---------- Windows shortcut (MS-SHLLINK) ----------
/** Shortcut to a local path: link information (fixed volume, base path), optional description and arguments, optional tracker block. */
export function lnk(o: { path: string; description?: string; args?: string; machine?: string; size?: number; time?: bigint }): Buffer {
  const str = (s?: string) => (s === undefined ? Buffer.alloc(0) : Buffer.concat([u16(s.length), Buffer.from(s, 'utf16le')]));
  const h = Buffer.alloc(76);
  h.writeUInt32LE(0x4c, 0); Buffer.from('0114020000000000c000000000000046', 'hex').copy(h, 4);
  h.writeUInt32LE(2 | (o.description !== undefined ? 4 : 0) | (o.args !== undefined ? 32 : 0) | 0x80, 20); h.writeUInt32LE(0x20, 24);
  for (const at of [28, 36, 44]) h.writeBigUInt64LE(o.time ?? 133_500_000_000_000_000n, at);
  h.writeUInt32LE(o.size ?? 0, 52); h.writeUInt32LE(1, 60);
  // Link information: volume (fixed drive, serial 1234ABCD, empty label), local base path, empty common path suffix
  const vol = Buffer.concat([u32(17), u32(3), u32(0x1234abcd), u32(16), Buffer.alloc(1)]), base = Buffer.from(`${o.path}\0`, 'latin1'), li = Buffer.alloc(28);
  li.writeUInt32LE(28 + vol.length + base.length + 1, 0); li.writeUInt32LE(28, 4); li.writeUInt32LE(1, 8); li.writeUInt32LE(28, 12); li.writeUInt32LE(28 + vol.length, 16); li.writeUInt32LE(28 + vol.length + base.length, 24);
  const blocks: Buffer[] = [];
  if (o.machine !== undefined) { const t = Buffer.alloc(96); t.writeUInt32LE(96, 0); t.writeUInt32LE(0xa0000003, 4); t.writeUInt32LE(88, 8); t.write(o.machine, 16, 'latin1'); blocks.push(t); }
  return Buffer.concat([h, li, vol, base, Buffer.alloc(1), str(o.description), str(o.args), ...blocks, u32(0)]);
}

// ---------- Windows property values (MS-OLEPS typed values and property sets, MS-PROPSTORE storages) ----------
const pad4 = (b: Buffer) => pad(b, 4);
/** GUID text to its bytes (first three groups little-endian). */
export function guidBytes(g: string): Buffer { const b = Buffer.from(g.replace(/[{}-]/g, ''), 'hex'); b.subarray(0, 4).reverse(); b.subarray(4, 6).reverse(); b.subarray(6, 8).reverse(); return b; }
/** A typed value: type, padding, value. */
export const tv = (type: number, value: Buffer) => cat(u16(type), u16(0), value);
export const lpwstr = (s: string) => tv(31, pad4(cat(u32(s.length + 1), Buffer.from(`${s}\0`, 'utf16le'))));
/** One serialized property storage (MS-PROPSTORE): integer ids, or names for the format id D5CDD505-…. */
export function storage(fmt: string, values: [number | string, Buffer][]): Buffer {
  const vals = values.map(([id, v]) => {
    if (typeof id === 'number') return cat(u32(9 + v.length), u32(id), [0], v);
    const n = Buffer.from(`${id}\0`, 'utf16le');
    return cat(u32(9 + n.length + v.length), u32(n.length), [0], n, v);
  });
  const body = Buffer.concat([...vals, u32(0)]);
  return cat(u32(24 + body.length), u32(0x53505331), guidBytes(fmt), body);
}
/** OLE property set stream (MS-OLEPS): sections of (id, typed value or raw bytes) pairs. */
export function propertySet(sections: { fmt: string; props: [number, Buffer][] }[]): Buffer {
  let off = 28 + sections.length * 20;
  const heads: Buffer[] = [], bodies: Buffer[] = [];
  for (const s of sections) {
    let vo = 8 + s.props.length * 8;
    const pairs: Buffer[] = [], vals: Buffer[] = [];
    for (const [id, v] of s.props) { pairs.push(u32(id), u32(vo)); const p = pad4(v); vals.push(p); vo += p.length; }
    const body = cat(u32(vo), u32(s.props.length), ...pairs, ...vals);
    heads.push(cat(guidBytes(s.fmt), u32(off))); bodies.push(body); off += body.length;
  }
  return cat(u16(0xfffe), u16(0), u32(0x20006), Buffer.alloc(16), u32(sections.length), ...heads, ...bodies);
}

/** A certificate signed by itself, valid until 2040, for a name and 127.0.0.1 (PEM). */
export function selfSigned(name = 'localhost'): { key: string; cert: string } {
  const der = (tag: number, ...parts: (Uint8Array | number[])[]): Buffer => { const b = Buffer.concat(parts.map((x) => Buffer.from(x))), n = b.length; return Buffer.concat([Buffer.from(n < 128 ? [tag, n] : n < 256 ? [tag, 0x81, n] : [tag, 0x82, n >> 8, n & 255]), b]); };
  const oid = (hex: string): Buffer => der(6, Buffer.from(hex, 'hex')), txt = (tag: number, s: string): Buffer => der(tag, Buffer.from(s)), alg = der(0x30, oid('2a8648ce3d040302'));
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' }), who = der(0x30, der(0x31, der(0x30, oid('550403'), txt(12, name))));
  const ext = (id: string, v: Buffer): Buffer => der(0x30, oid(id), der(4, v)), tbs = der(0x30, der(0xa0, der(2, [2])), der(2, [0x4f, 1, 2, 3]), alg, who, der(0x30, txt(0x17, '200101000000Z'), txt(0x17, '400101000000Z')), who, publicKey.export({ type: 'spki', format: 'der' }),
    der(0xa3, der(0x30, ext('551d11', der(0x30, txt(0x82, name), der(0x87, [127, 0, 0, 1]))), ext('551d13', der(0x30, der(1, [0xff]))))));
  const cert = der(0x30, tbs, alg, der(3, [0], sign('sha256', tbs, privateKey)));
  return { key: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, cert: `-----BEGIN CERTIFICATE-----\n${cert.toString('base64').replace(/.{64}/g, '$&\n').trimEnd()}\n-----END CERTIFICATE-----\n` };
}
