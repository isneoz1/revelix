// Outillage commun des essais : dossier de données temporaire, registre, session, fabriques de fichiers.
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateRawSync } from 'node:zlib';
import { after } from 'node:test';

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
/** Dossier de vrais échantillons (facultatif) : les essais qui en ont besoin sont sautés sans lui. */
export const SAMPLES = process.env.REVELIX_SAMPLES ?? '';
export const sample = (...p: string[]): string | null => { const f = SAMPLES ? join(SAMPLES, ...p) : ''; return f && existsSync(f) ? f : null; };

export const home = mkdtempSync(join(tmpdir(), 'revelix-test-'));
process.env.REVELIX_HOME = home;
for (const k of ['EXEC', 'NETWORK', 'DEVICE']) delete process.env[`REVELIX_ALLOW_${k}`];
process.env.REVELIX_ALLOW_WRITE = '1';

const app = await import('../src/app.ts');
export const reg = app.createRegistry();
export const session = app.createSession({ db: ':memory:', cwd: home });
after(async () => { session.dispose(); const { closePools } = await import('../src/engines/ghidra/engine.ts'); closePools(); rmSync(home, { recursive: true, force: true, maxRetries: 5 }); });

/** Écrit un fichier d'essai et rend son chemin. */
export function put(name: string, data: Uint8Array | string): string { const f = join(home, 'f', name); mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, data); return f; }
export async function call(tool: string, args: any = {}): Promise<any> { return (await reg.call(tool, args, session)).out; }
export async function data(tool: string, args: any = {}): Promise<any> { const o = await call(tool, args); return o.data ?? o.text; }
export async function text(tool: string, args: any = {}): Promise<string> { const r = await reg.call(tool, args, session); return reg.format(r, 1_000_000).text; }

// ---------- Fabriques ----------
export const u16 = (v: number) => { const b = Buffer.alloc(2); b.writeUInt16LE(v & 0xffff); return b; };
export const u32 = (v: number) => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0); return b; };
export const u64 = (v: number | bigint) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt.asUintN(64, BigInt(v))); return b; };
export const u16b = (v: number) => { const b = Buffer.alloc(2); b.writeUInt16BE(v & 0xffff); return b; };
export const u32b = (v: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(v >>> 0); return b; };
export const cat = (...l: (Uint8Array | string | number[])[]) => Buffer.concat(l.map((x) => (typeof x === 'string' ? Buffer.from(x, 'latin1') : Buffer.from(x as any))));
export const pad = (b: Uint8Array, n: number, v = 0) => Buffer.concat([b, Buffer.alloc((n - (b.length % n)) % n, v)]);
const CRC = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1; return c >>> 0; });
export const crc32 = (b: Uint8Array) => { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

/** Archive ZIP (entrées stockées ou dégonflées). */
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
/** Archive TAR ustar. */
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
/** Petit ELF32 petit-boutiste (i386 par défaut) : sections nommées placées chacune à sa propre page, table des symboles (dynamique si dyn : exports). */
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
/** DEX minimal : une classe et ses méthodes natives (statiques), descripteurs Java fournis. */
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
/** Petit exécutable ELF64 : un segment exécutable, table des symboles. */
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
