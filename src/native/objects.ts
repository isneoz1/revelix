// Object files (ELF .o, COFF .obj, Mach-O .o) and static libraries (.a, .lib, .rlib):
// section placement, symbol resolution between objects and application of the relocations,
// as a linker would, so that everything can be decompiled without linking.
import { Bin } from '../util/bin.ts';
import { parseElf, isElf } from '../formats/elf.ts';
import { isMacho } from '../formats/macho.ts';
import { APART, dtvOffset, tpOffset, type TlsImage } from './tls.ts';
import { otherReloc, paJump } from './relocs.ts';

export interface ObjSection { name: string; size: number; align: number; w: boolean; x: boolean; alloc: boolean; data: Uint8Array | null; fileOff: number; addr: number; oldAddr: number; /** Thread-local data; descriptors of thread-local variables (Mach-O). */ tls?: boolean; descriptors?: boolean }
/** sec: section index, −1 external, −2 absolute, −3 common. */
/** Symbol of an object; entry: bytes from the address to the local entry point of a 64-bit PowerPC function (ELFv2), which
 *  the calls that keep the TOC pointer reach. */
export interface ObjSymbol { /** Common symbol of the small data. */ near?: boolean; name: string; sec: number; value: number; size: number; func: boolean; local: boolean; section?: boolean; tls?: boolean; entry?: number; /** The function gives the address of the one to use (IFUNC). */ chooser?: boolean }
export interface ObjReloc { sec: number; off: number; type: number; sym: number; addend: number | null; pcrel?: boolean; len?: number; ext?: boolean }
export interface Obj { name: string; kind: 'elf' | 'coff' | 'macho'; machine: number; bits: number; le: boolean; flags: number; entry: Uint8Array; base: number; sections: ObjSection[]; symbols: ObjSymbol[]; relocs: ObjReloc[] }

const view = (d: Uint8Array, o: number, n: number) => d.subarray(Math.min(d.length, Math.max(0, o)), Math.max(0, Math.min(d.length, o + n)));

// ---------- Reading ----------
export function readElfObject(file: Uint8Array, name = ''): Obj {
  const e = parseElf(file, { entropies: false }), b = new Bin(file, e.le), P = e.is64 ? 8 : 4;
  const sections: ObjSection[] = e.sections.map((s) => ({ name: s.name, size: s.size, align: Math.max(1, s.align), w: !!(s.flags & 1), x: !!(s.flags & 4), alloc: !!(s.flags & 2) && s.size > 0, data: s.type === 8 ? null : view(file, s.off, s.size), fileOff: s.type === 8 ? -1 : s.off, addr: 0, oldAddr: 0, tls: !!(s.flags & 0x400) }));
  // Extended section indices (more than 65,279 sections)
  const st = e.sections.find((s) => s.type === 2), xs = e.sections.find((s) => s.type === 18);
  // Common symbols a processor counts apart: small data (MIPS, Hexagon), large data (x86-64)
  const own = (x: number) => e.machine === 8 && (x === 0xff00 || x === 0xff03) || e.machine === 164 && x >= 0xff00 && x <= 0xff04 || e.machine === 62 && x === 0xff02;
  const symbols: ObjSymbol[] = e.symbols.map((s, i) => { let x = s.shndx; if (x === 0xffff && xs && st) x = b.u32(xs.off + i * 4); return { name: s.name, sec: x === 0 || e.machine === 8 && x === 0xff04 ? -1 : x === 0xfff1 ? -2 : x === 0xfff2 || own(x) ? -3 : x >= 0xff00 && x < 0xffff ? -2 : x, near: own(x) && e.machine !== 62 && x !== 0xff00 || own(x) && e.machine === 164, value: s.value, size: s.size, func: s.type === 2 || s.type === 10, chooser: s.type === 10, local: s.bind === 0, section: s.type === 3, tls: s.type === 6, entry: e.machine === 21 && s.type === 2 ? ((1 << (s.other >> 5 & 7)) >> 2) << 2 : 0 }; });
  const relocs: ObjReloc[] = [];
  for (const r of e.sections) {
    if (r.type !== 4 && r.type !== 9) continue;
    const t = e.sections[r.info];
    if (!t || !(t.flags & 2)) continue;
    const rela = r.type === 4, ent = rela ? 3 * P : 2 * P;
    for (let o = r.off; o + ent <= r.off + r.size && b.has(o, ent); o += ent) {
      const off = e.is64 ? b.n64(o) : b.u32(o);
      let sym: number, ty: number;
      if (e.is64) { if (e.machine === 8 && e.le) { sym = b.u32(o + 8); ty = b.u8(o + 15) | (b.u8(o + 14) << 8) | (b.u8(o + 13) << 16); } else { const i = b.u64(o + 8); sym = Number(i >> 32n); ty = Number(i & 0xffffffffn); } } else { const i = b.u32(o + 4); sym = i >>> 8; ty = i & 0xff; }
      // MIPS n32: the operations that n64 chains in one entry (each on the result of the one before) are entries that follow each other at one place
      const last = relocs[relocs.length - 1]; if (e.machine === 8 && !e.is64 && rela && ty && !sym && last?.off === off && last.sec === r.info && last.type < 0x10000) { last.type += ty * (last.type < 0x100 ? 0x100 : 0x10000); continue; }
      relocs.push({ sec: r.info, off, type: ty, sym, addend: rela ? (e.is64 ? Number(b.i64(o + 16)) : b.i32(o + 8)) : null });
    }
  }
  return { name, kind: 'elf', machine: e.machine, bits: e.is64 ? 64 : 32, le: e.le, flags: e.flags, entry: file, base: 0, sections, symbols, relocs };
}
const COFF_MACHINES = new Set([0x8664, 0x14c, 0xaa64, 0x1c4, 0x1c0, 0x1c2, 0xa641, 0xa64e]);
export const isBigObj = (b: Uint8Array) => b.length > 56 && b[0] === 0 && b[1] === 0 && b[2] === 0xff && b[3] === 0xff && (b[4] | (b[5] << 8)) >= 2 && b[12] === 0xc7 && b[13] === 0xa1;
/** Short import object (DLL .lib): it contains no code. */
export const isShortImport = (b: Uint8Array) => b.length > 20 && b[0] === 0 && b[1] === 0 && b[2] === 0xff && b[3] === 0xff && (b[4] | (b[5] << 8)) < 2;
export const isCoffObject = (b: Uint8Array) => isBigObj(b) || (b.length > 20 && COFF_MACHINES.has(b[0] | (b[1] << 8)) && (b[2] | (b[3] << 8)) > 0 && (b[16] | (b[17] << 8)) === 0);
export function readCoffObject(file: Uint8Array, name = ''): Obj {
  const b = new Bin(file), big = isBigObj(file), machine = b.u16(big ? 6 : 0), ns = big ? b.u32(44) : b.u16(2), sp = b.u32(big ? 48 : 8), nsym = b.u32(big ? 52 : 12), so = big ? 56 : 20 + b.u16(16), rec = big ? 20 : 18;
  const strt = sp + nsym * rec, str = (o: number) => b.cstr(strt + o, 8192, 'utf8');
  const sections: ObjSection[] = [], relocs: ObjReloc[] = [];
  for (let i = 0; i < ns && b.has(so + i * 40, 40); i++) {
    const s = so + i * 40, chars = b.u32(s + 36), rsize = b.u32(s + 16), raw = b.u32(s + 20);
    let n = b.fixstr(s, 8);
    const m = n.match(/^\/(\d+)$/);
    if (m) n = str(Number(m[1]));
    const al = (chars >>> 20) & 15, bss = !!(chars & 0x80) || !raw;
    // Debug info and directives: never loaded
    const alloc = rsize > 0 && !(chars & 0x00000a00) && !/^\.(debug|drectve|llvm|cormeta)/.test(n);
    sections.push({ name: n, size: rsize, align: al ? 1 << (al - 1) : 16, w: !!(chars & 0x80000000), x: !!(chars & 0x20000020), alloc, data: bss ? null : view(file, raw, rsize), fileOff: bss ? -1 : raw, addr: 0, oldAddr: 0, tls: /^\.tls(\$|$)/.test(n) });
    let rp = b.u32(s + 24), nr = b.u16(s + 32);
    if (nr === 0xffff && chars & 0x01000000) { nr = b.u32(rp) - 1; rp += 10; }
    if (alloc) for (let k = 0; k < nr && b.has(rp + k * 10, 10); k++) relocs.push({ sec: i, off: b.u32(rp + k * 10), sym: b.u32(rp + k * 10 + 4), type: b.u16(rp + k * 10 + 8), addend: null });
  }
  const symbols: ObjSymbol[] = [];
  const weak: [number, number][] = [];
  for (let i = 0; i < nsym && b.has(sp + i * rec, rec); i++) {
    const p = sp + i * rec, nm = b.u32(p) ? b.fixstr(p, 8) : str(b.u32(p + 4)), value = b.u32(p + 8), sec = big ? b.i32(p + 12) : b.i16(p + 12), q = big ? p + 16 : p + 14, ty = b.u16(q), cls = b.u8(q + 2), aux = b.u8(q + 3);
    symbols.push({ name: nm, sec: sec > 0 ? sec - 1 : sec === 0 ? (cls === 2 && value > 0 ? -3 : -1) : -2, value, size: sec === 0 ? value : 0, func: ty === 0x20, local: cls !== 2 && cls !== 105, section: cls === 3 && value === 0 && aux > 0 });
    if (cls === 105 && aux) weak.push([i, b.u32(p + rec)]);
    for (let k = 0; k < aux; k++) symbols.push({ name: '', sec: -2, value: 0, size: 0, func: false, local: true });
    i += aux;
  }
  // Weak external symbol: its fallback value
  for (const [i, t] of weak) { const d = symbols[t]; if (d && symbols[i].sec === -1 && d.sec >= 0) { symbols[i].sec = d.sec; symbols[i].value = d.value; symbols[i].func = d.func; } }
  return { name, kind: 'coff', machine, bits: machine === 0x8664 || machine === 0xaa64 || machine === 0xa641 ? 64 : 32, le: true, flags: 0, entry: file, base: 0, sections, symbols, relocs };
}
export const isMachoObject = (b: Uint8Array) => { if (!isMacho(b) || b.length < 32) return false; const le = b[0] === 0xce || b[0] === 0xcf; const dv = new DataView(b.buffer, b.byteOffset, b.length); return dv.getUint32(12, le) === 1; };
export function readMachoObject(file: Uint8Array, name = ''): Obj {
  const le = file[0] === 0xce || file[0] === 0xcf, b = new Bin(file, le), is64 = le ? file[0] === 0xcf : file[3] === 0xcf, machine = b.u32(4), ncmds = b.u32(16);
  const sections: ObjSection[] = [], relocs: ObjReloc[] = [], raw: { off: number; n: number; sec: number }[] = [];
  let p = is64 ? 32 : 28, sym: [number, number, number, number] = [0, 0, 0, 0];
  for (let i = 0; i < ncmds && b.has(p, 8); i++) {
    const cmd = b.u32(p), size = b.u32(p + 4);
    if (cmd === 0x19 || cmd === 1) {
      const n = b.u32(p + (cmd === 0x19 ? 64 : 48)), ent = cmd === 0x19 ? 80 : 68, s0 = p + (cmd === 0x19 ? 72 : 56);
      for (let k = 0; k < n && b.has(s0 + k * ent, ent); k++) {
        const s = s0 + k * ent, q = cmd === 0x19 ? s + 48 : s + 40, addr = cmd === 0x19 ? b.n64(s + 32) : b.u32(s + 32), sz = cmd === 0x19 ? b.n64(s + 40) : b.u32(s + 36), off = b.u32(q), al = b.u32(q + 4), reloff = b.u32(q + 8), nrel = b.u32(q + 12), fl = b.u32(q + 16), ty = fl & 0xff;
        const seg = b.fixstr(s + 16, 16), sn = b.fixstr(s, 16), bss = ty === 1 || ty === 12 || ty === 18;
        sections.push({ name: `${seg}.${sn}`, size: sz, align: 1 << Math.min(al, 12), w: seg === '__DATA', x: !!(fl & 0x80000400), alloc: sz > 0 && !(fl & 0x02000000) && seg !== '__DWARF' && seg !== '__LLVM', data: bss ? null : view(file, off, sz), fileOff: bss ? -1 : off, addr: 0, oldAddr: addr, tls: (fl & 255) === 0x11 || (fl & 255) === 0x12, descriptors: (fl & 255) === 0x13 });
        if (nrel) raw.push({ off: reloff, n: nrel, sec: sections.length - 1 });
      }
    } else if (cmd === 2) sym = [b.u32(p + 8), b.u32(p + 12), b.u32(p + 16), b.u32(p + 20)];
    if (!size) break;
    p += size;
  }
  const symbols: ObjSymbol[] = [], [so, n, stro] = sym, ent = is64 ? 16 : 12;
  for (let i = 0; i < n && b.has(so + i * ent, ent); i++) {
    const o = so + i * ent, ty = b.u8(o + 4), sect = b.u8(o + 5), value = is64 ? b.n64(o + 8) : b.u32(o + 8), s = sections[sect - 1];
    const stab = !!(ty & 0xe0), kind = ty & 0x0e;
    symbols.push({ name: stab ? '' : b.cstr(stro + b.u32(o), 8192, 'utf8'), sec: stab ? -2 : kind === 0x0e && s ? sect - 1 : kind === 0 ? (value ? -3 : -1) : -2, value: kind === 0x0e && s ? value - s.oldAddr : value, size: kind === 0 ? value : 0, func: !!s?.x && kind === 0x0e, local: !(ty & 1) });
  }
  for (const r of raw) for (let k = 0; k < r.n && b.has(r.off + k * 8, 8); k++) {
    const a = b.u32(r.off + k * 8), w = b.u32(r.off + k * 8 + 4);
    if (a & 0x80000000 && !is64) { relocs.push({ sec: r.sec, off: a & 0xffffff, sym: w, type: 0x100 | ((a >>> 24) & 15), addend: null, pcrel: !!(a & 0x40000000), len: (a >>> 28) & 3, ext: false }); continue; }
    relocs.push(le ? { sec: r.sec, off: a, sym: w & 0xffffff, pcrel: !!(w & 0x1000000), len: (w >>> 25) & 3, ext: !!(w & 0x8000000), type: w >>> 28, addend: null } : { sec: r.sec, off: a, sym: w >>> 8, pcrel: !!(w & 0x80), len: (w >>> 5) & 3, ext: !!(w & 0x10), type: w & 15, addend: null });
  }
  return { name, kind: 'macho', machine, bits: is64 ? 64 : 32, le, flags: 0, entry: file, base: 0, sections, symbols, relocs };
}
export function readObject(file: Uint8Array, name = ''): Obj | null {
  try {
    if (isElf(file)) { const t = new Bin(file, file[5] !== 2).u16(16); return t === 1 ? readElfObject(file, name) : null; }
    if (isMachoObject(file)) return readMachoObject(file, name);
    if (isCoffObject(file)) return readCoffObject(file, name);
  } catch { /* unreadable object */ }
  return null;
}
/** Members of an “ar” archive that are objects. */
export function archiveObjects(file: Uint8Array): { name: string; data: Uint8Array }[] {
  const b = Buffer.from(file.buffer, file.byteOffset, file.length), out: { name: string; data: Uint8Array }[] = [];
  let names = '';
  for (let p = 8; p + 60 <= b.length;) {
    let nm = b.toString('latin1', p, p + 16).trimEnd();
    const size = Number(b.toString('latin1', p + 48, p + 58).trim());
    if (!Number.isFinite(size) || size < 0) break;
    let at = p + 60, n = size;
    if (nm === '//') names = b.toString('latin1', at, at + size);
    else if (nm.startsWith('#1/')) { const l = Number(nm.slice(3)); nm = b.toString('utf8', at, at + l).replace(/(?<!\0)\0+$/, ''); at += l; n -= l; }
    else if (/^\/\d+$/.test(nm)) nm = names.slice(Number(nm.slice(1))).split(/\/?\n|\0/)[0];
    const d = file.subarray(at, at + n);
    if (d.length > 20 && (isElf(d) || isMachoObject(d) || isCoffObject(d)) && !isShortImport(d)) out.push({ name: nm.replace(/\/$/, ''), data: d });
    p += 60 + size + (size & 1);
  }
  return out;
}
export const isArchive = (b: Uint8Array) => b.length > 68 && Buffer.from(b.buffer, b.byteOffset, 8).toString('latin1') === '!<arch>\n';
/** Archive containing at least one native object (costs a single header read per member). */
export const isObjectArchive = (b: Uint8Array) => isArchive(b) && archiveObjects(b).some((m) => readObjectKind(m.data));
const readObjectKind = (d: Uint8Array) => (isElf(d) ? new Bin(d, d[5] !== 2).u16(16) === 1 : isMachoObject(d) || isCoffObject(d));

// ---------- Linking ----------
export interface Linked {
  objs: Obj[]; segs: { name: string; start: number; end: number; data: Uint8Array; r: boolean; w: boolean; x: boolean; fileOff: number }[];
  syms: { addr: number; name: string; kind: 'func' | 'data' | 'import'; size: number; source: string }[];
  starts: { addr: number; end?: number; source: string }[]; imports: { name: string; lib: string; addr: number }[]; ptrs: Map<number, number>; thumb: Set<number>; exports: { name: string; addr: number }[];
  warnings: string[]; toc: number; gp: number; /** Values of the registers of the small data: r13 and r2 of the 32-bit PowerPC. */ small: [number, number]; tls: TlsImage | null; /** Places of the relocations whose target is a round number (`roundNumber`): the same number elsewhere in the code is a quantity. */ aims: Set<number>; /** Functions that give the address of the one to use (IFUNC). */ choosers: Set<number>;
}
/** Data that the code reaches from a register: kept together, near the table of addresses. */
/** Sections the code of the 64-bit PowerPC reaches from r2 with 16 bits. */
const TOC = /^\.(toc|tocbss|got|s(data|bss|common))(\.|$)/;
const SMALL = /^\.(s(data|bss|common)2?|lit[48]|PPC\.EMB\.s(data|bss)0)(\.|$)/;
/** Processors whose code and data do not share one space of 32 bits: AVR (data 8 MiB above), MSP430 (memory of 64 KiB). */
const PLACES: Record<number, { code: number; data: number }> = { 83: { code: 0x100, data: 0x800100 }, 105: { code: 0x4400, data: 0x1c00 } };
/** A number made of one run of bits (0x100000, 0xfff00000, 0x3ff000): as likely a quantity or a mask as an address. */
export function roundNumber(v: number | bigint, bits: number): boolean {
  const x = BigInt.asUintN(64, BigInt(v)), w = bits > 32 || x >> 32n ? 64n : 32n; let n = 0, last = x & 1n;
  for (let i = 1n; i < w && n < 3; i++) { const b = x >> i & 1n; if (b !== last) { n++; last = b; } } return n < 3;
}
export function linkObjects(objs: Obj[], start?: number): Linked {
  const bits = objs[0].bits, le = objs[0].le, P = bits / 8, kind = objs[0].kind, machine = objs[0].machine;
  const L: Linked = { objs, segs: [], syms: [], starts: [], imports: [], ptrs: new Map(), thumb: new Set(), exports: [], warnings: [], toc: 0, gp: 0, small: [0, 0], tls: null, choosers: new Set(), aims: new Set() };
  const apart = kind === 'elf' ? PLACES[machine] : undefined, base = start ?? apart?.code ?? 0x100000; let at = base, atData = apart?.data ?? 0;
  const multi = objs.length > 1, isArm = kind === 'elf' && machine === 40;
  // Jumps to far targets, in the reach of the short calls of the PA-RISC
  const islands: { at: number; used: number; to: Map<number, number>; data: Uint8Array }[] = [], ISLAND = 0x4000; let since = base;
  const lay = (o: Obj, s: ObjSection, from: number, gap = 32): number => {
    const al = Math.max(gap ? 16 : 1, s.align); from = Math.ceil(from / al) * al; s.addr = from; s.data = s.data ? Uint8Array.from(s.data) : new Uint8Array(0);
    L.segs.push({ name: multi ? `${o.name}:${s.name}` : s.name, start: from, end: from + s.size, data: s.data, r: true, w: s.w, x: s.x && !/^\.literal/.test(s.name), fileOff: s.fileOff >= 0 ? o.base + s.fileOff : -1 });
    return from + s.size + gap;
  };
  const near = kind === 'elf' && [8, 20, 21, 164].includes(machine) ? objs.flatMap((o) => o.sections.filter((s) => s.alloc && (machine === 21 ? TOC : SMALL).test(s.name)).map((s) => ({ o, s }))) : [], close = new Set(near.map((x) => x.s));
  for (const o of objs) for (const s of o.sections) {
    if (!s.alloc || close.has(s)) continue; if (apart && !s.x) { atData = lay(o, s, atData, 2); continue; }
    at = lay(o, s, at, apart ? 2 : 32); if (kind === 'elf' && machine === 15 && at - since > 0x20000) { islands.push({ at: Math.ceil(at / 16) * 16, used: 0, to: new Map(), data: new Uint8Array(ISLAND) }); since = at = Math.ceil(at / 16) * 16 + ISLAND + 32; }
  }
  // Common symbols (uninitialized)
  if (!apart) at = Math.ceil((at + 0x1000) / 0x1000) * 0x1000;
  const global = new Map<string, number>(), commons = (from: number, small: boolean) => { for (const o of objs) for (const s of o.symbols) if (s.sec === -3 && !!s.near === small && s.name && !global.has(s.name)) { global.set(s.name, from); L.syms.push({ addr: from, name: s.name, kind: 'data', size: s.size, source: 'common' }); from += apart ? s.size : Math.ceil(Math.max(8, s.size) / 16) * 16; } return from; };
  if (apart) { const from = Math.ceil(atData / 2) * 2; atData = commons(from, false); if (atData > from) L.segs.push({ name: '.common', start: from, end: atData, data: new Uint8Array(0), r: true, w: true, x: false, fileOff: -1 }); }
  const common0 = at; if (!apart) at = commons(at, false);
  if (at > common0) { L.segs.push({ name: '.common', start: common0, end: at, data: new Uint8Array(0), r: true, w: true, x: false, fileOff: -1 }); at = Math.ceil((at + 0x1000) / 0x1000) * 0x1000; }
  // Externals: one dummy slot each; then the small data; then the GOT: one pointer per requested symbol
  const slot = apart ? 4 : 16, ext0 = Math.ceil(at / slot) * slot, extern = new Map<string, number>(), known = new Set(global.keys()); for (const o of objs) for (const s of o.symbols) if (s.sec >= 0 && !s.local && s.name && o.sections[s.sec]?.alloc || s.sec === -3 && s.name) known.add(s.name);
  const extAddr = (n: string) => { let a = extern.get(n); if (a === undefined) { a = ext0 + extern.size * slot; extern.set(n, a); } return a; };
  for (const o of objs) for (const s of o.symbols) if (s.sec === -1 && !s.tls && s.name && !known.has(s.name) && !/^(_GLOBAL_OFFSET_TABLE_|_gp|_gp_disp|__gnu_local_gp|\.TOC\.|_GP_DISP|_SDA2?_BASE_|__global_pointer\$|\$.*)$/.test(s.name)) extAddr(s.name);
  const page = apart ? 2 : 0x1000; let low = Math.ceil((ext0 + (extern.size + 64) * slot + (apart ? 0 : 0x1000)) / page) * page;
  const toc0 = low; if (machine === 21 && kind === 'elf') { for (const { o, s } of near) low = lay(o, s, low, 0); low = Math.ceil(low / 16) * 16; }
  else if (near.length || objs.some((o) => o.symbols.some((s) => s.near))) {
    // First the area of r13 (or of the global pointer), what has a value before the rest; then the one of r2
    const group = (s: ObjSection) => (/^\.s(data|bss)2/.test(s.name) ? 2 : 0) + (s.data ? 0 : 1); let mid = 0; L.small = [low + 0x8000, 0];
    for (const g of [0, 1, 2, 3]) { if (g === 2) { mid = Math.ceil(low / 16) * 16; L.small[1] = near.some((x) => group(x.s) > 1) ? mid + 0x8000 : 0; low = mid; } for (const { o, s } of near) if (group(s) === g) low = lay(o, s, low, 0); if (g === 1) { const from = Math.ceil(low / 16) * 16, to = commons(from, true); if (to > from) L.segs.push({ name: '.scommon', start: from, end: (low = to), data: new Uint8Array(0), r: true, w: true, x: false, fileOff: -1 }); } }
    low = Math.ceil(low / 16) * 16;
  }
  const got0 = low, got = new Map<string, number>();
  // Defined symbols
  /** Local entry points of 64-bit PowerPC functions, by address. */
  const local = new Map<number, number>();
  const clean = (n: string) => (kind === 'macho' || (kind === 'coff' && machine === 0x14c && !n.startsWith('?')) ? (n.startsWith('_') ? n.slice(1) : n) : n);
  const secOf = (o: Obj, s: ObjSymbol) => (s.sec >= 0 ? o.sections[s.sec] : undefined);
  for (const o of objs) for (const s of o.symbols) {
    const sec = secOf(o, s);
    if (!s.name || !sec?.alloc || s.section) continue;
    let a = sec.addr + s.value;
    if (isArm && s.name[0] === '$') { if (/^\$t(\.|$)/.test(s.name)) L.thumb.add(a); continue; }
    if (/^\$[adtx](\.|$)/.test(s.name) || /^\.L|^(ltmp|L)\d|^l_|^\.(text|data|bss|rdata|xdata|pdata|debug)\b/.test(s.name)) continue;
    if (isArm && s.func && a & 1) { L.thumb.add(a - 1); a--; }
    if (!s.local && !global.has(s.name)) global.set(s.name, sec.addr + s.value);
    if (s.entry) local.set(a, s.entry); if (s.chooser) L.choosers.add(a);
    const fn = s.func || (sec.x && !s.local && kind !== 'elf');
    L.syms.push({ addr: a, name: clean(s.name), kind: fn ? 'func' : 'data', size: s.size, source: 'symtab' });
    if (fn && sec.x) L.starts.push({ addr: a, end: s.size ? a + s.size : undefined, source: 'symbol' });
    if (!s.local) L.exports.push({ name: clean(s.name), addr: a });
  }
  // 64-bit PowerPC, ELFv1: a function symbol designates its descriptor in .opd, whose first word (relocated) is the code.
  // As the linker does, branches to the descriptor go to the code; the symbol moves to the code and the descriptor stays, as data.
  const opd = new Map<number, number>();
  if (kind === 'elf' && machine === 21 && !le && (objs[0].flags & 3) < 2) {
    for (const o of objs) for (const r of o.relocs) {
      const sec = o.sections[r.sec], s = o.symbols[r.sym], ss = s && secOf(o, s);
      if (sec?.name === '.opd' && r.type === 38 && ss?.x) opd.set(sec.addr + r.off, ss.addr + s.value + (r.addend ?? 0));
    }
    const more: Linked['syms'] = [];
    for (const y of L.syms) { const t = y.kind === 'func' ? opd.get(y.addr) : undefined; if (t === undefined) continue; more.push({ ...y, kind: 'data', size: 24 }); y.addr = t; L.starts.push({ addr: t, end: y.size ? t + y.size : undefined, source: 'symbol' }); }
    L.syms.push(...more);
    for (const x of L.exports) { const t = opd.get(x.addr); if (t !== undefined) x.addr = t; }
    L.choosers = new Set([...L.choosers].map((a) => opd.get(a) ?? a));
  }
  // Thread-local data: one block for all the objects, what has an initial value first; the variables of other modules come after
  const blockAt = new Map<ObjSection, number>(), foreign = new Map<string, number>(), blockOf = new Map<string, number>(), tlsParts = objs.flatMap((o) => o.sections.filter((s) => s.tls && s.alloc && s.addr));
  /** Windows: relocations that give the place of a variable in the block; the symbol alone does not say what it is. */
  const inTls = (o: Obj, r: ObjReloc) => r.type === (o.machine === 0x8664 || o.machine === 0x14c ? 11 : o.machine === 0xaa64 || o.machine === 0xa641 ? 8 : 15) || (o.machine === 0xaa64 || o.machine === 0xa641) && (r.type === 9 || r.type === 10); if (kind === 'coff') for (const o of objs) for (const r of o.relocs) { const s = o.symbols[r.sym]; if (s?.sec === -1 && inTls(o, r)) s.tls = true; }
  if (tlsParts.length || objs.some((o) => o.symbols.some((s) => s.tls))) {
    const T: TlsImage = (L.tls = { parts: [], size: 0, align: 1, machine: kind === 'elf' ? machine : APART, vars: [], words: new Map() });
    for (const s of [...tlsParts.filter((x) => x.data!.length), ...tlsParts.filter((x) => !x.data!.length)]) { const off = Math.ceil(T.size / s.align) * s.align; blockAt.set(s, off); T.align = Math.max(T.align, s.align); T.size = off + s.size; if (s.data!.length) T.parts.push({ at: s.addr, off, size: s.data!.length }); }
    for (const o of objs) for (const s of o.symbols) { const sec = secOf(o, s), at = sec && blockAt.get(sec); if (at === undefined || !s.name || s.section) continue; T.vars.push({ name: clean(s.name), off: at + s.value, size: s.size }); if (!s.local) blockOf.set(s.name, at + s.value); }
    let next = Math.ceil(T.size / 64) * 64 + 64; for (const o of objs) for (const s of o.symbols) if (s.tls && s.sec === -1 && s.name && !blockOf.has(s.name) && !foreign.has(s.name)) { foreign.set(s.name, next); T.vars.push({ name: clean(s.name), off: next, size: s.size || P }); next += Math.max(16, Math.ceil(s.size / 16) * 16); }
  }
  /** Place of a symbol in the block of a thread. */
  const inBlock = (o: Obj, i: number): number => { const s = o.symbols[i], sec = s && secOf(o, s), at = sec && blockAt.get(sec); return at !== undefined ? at + s.value : (s && (blockOf.get(s.name) ?? foreign.get(s.name))) ?? 0; };
  /** Size of a slot of the table. */
  const G = kind === 'elf' && machine === 62 ? 8 : P;
  const gotSlot = (key: string, target: number, name?: string) => { let a = got.get(key); if (a === undefined) { a = got0 + got.size * G; got.set(key, a); if (name) L.imports.push({ name: clean(name), lib: '', addr: a }); L.ptrs.set(a, target); } return a; };
  /** Words of the table that hold numbers of the thread-local storage; their name says which. */
  const gotWords = (key: string, words: (bigint | { to: number })[], name: string): number => { let a = got.get(key); if (a !== undefined) return a; a = got0 + got.size * G; words.forEach((w, i) => { got.set(i ? `${key}/${i}` : key, a! + i * G); if (typeof w === 'bigint') L.tls!.words.set(a! + i * G, w); else L.ptrs.set(a! + i * G, w.to); }); L.syms.push({ addr: a, name, kind: 'data', size: words.length * G, source: 'got' }); return a; };
  const tlsOf = (o: Obj, i: number) => {
    const x = inBlock(o, i), n = o.symbols[i]?.name || 'thread', T = () => { if (!L.tls) throw new Error('no thread-local data'); return L.tls; };
    return { /** From the thread pointer. */ tp: (a = 0) => tpOffset(T(), x + a), /** For __tls_get_addr. */ dtv: (a = 0) => dtvOffset(machine, x + a), ie: () => gotWords(`tp:${x}`, [BigInt(tpOffset(T(), x))], `${n}@tpoff`), below: () => gotWords(`below:${x}`, [BigInt(-tpOffset(T(), x))], `${n}@tpoff`), gd: () => gotWords(`gd:${x}`, [1n, BigInt(dtvOffset(machine, x))], `${n}@tlsgd`), ld: () => gotWords('ld', [1n, 0n], 'module@tlsld'), dtprel: () => gotWords(`dtv:${x}`, [BigInt(dtvOffset(machine, x))], `${n}@dtpoff`), desc: () => gotWords(`desc:${x}`, [{ to: extAddr('_dl_tlsdesc_return') }, BigInt(tpOffset(T(), x))], `${n}@tlsdesc`) };
  };
  L.toc = (machine === 21 && kind === 'elf' ? toc0 : got0) + 0x8000; L.gp = kind !== 'elf' ? 0 : machine === 8 ? L.small[0] ? L.small[0] - 0x10 : got0 + 0x7ff0 : machine === 243 ? got0 + 0x800 : machine === 15 ? got0 : 0;
  const special = (n: string, P_: number): number | undefined => (n === '_GLOBAL_OFFSET_TABLE_' ? got0 : n === '.TOC.' ? L.toc : n === '_gp_disp' ? L.gp - P_ : n === '__gnu_local_gp' || n === '_gp' ? L.gp : n === '_SDA_BASE_' ? L.small[0] : n === '_SDA2_BASE_' ? L.small[1] : n === '__global_pointer$' ? got0 + 0x800 : n === '$global$' ? got0 : kind === 'coff' && machine === 0x14c && n === '__tls_array' ? 0x2c : undefined);
  const island = (to: number, reach: number, from: number, name: string): number => {
    const l = islands.filter((x) => Math.abs(x.at - from) + ISLAND < reach); for (const x of l) { const a = x.to.get(to); if (a !== undefined) return a; } const i = l.sort((x, y) => Math.abs(x.at - from) - Math.abs(y.at - from)).find((x) => x.used + 8 <= ISLAND); if (!i) return 0;
    const a = i.at + i.used, v = new DataView(i.data.buffer); paJump(to).forEach((w, k) => v.setUint32(i.used + 4 * k, w)); i.used += 8; i.to.set(to, a); if (name) L.syms.push({ addr: a, name: `${name}@far`, kind: 'func', size: 8, source: 'stub' }); return a;
  };
  const stat = { bad: new Map<string, number>() };
  for (const o of objs) {
    const resolve = (i: number, place: number): { v: number; name: string; ext: boolean; key: string } => {
      const s = o.symbols[i];
      if (!s) return { v: 0, name: '', ext: false, key: `?${i}` };
      const sec = secOf(o, s);
      if (sec) return { v: sec.addr + s.value, name: s.name, ext: false, key: `${sec.addr + s.value}` };
      if (s.sec === -2) return { v: s.value, name: s.name, ext: false, key: `=${s.value}` };
      const sp = special(s.name, place);
      if (sp !== undefined) return { v: sp, name: s.name, ext: false, key: s.name };
      // __imp_X: import slot
      if (kind === 'coff' && s.name.startsWith('__imp_')) { const t = s.name.slice(6), g = global.get(t); return { v: gotSlot(`imp:${t}`, g ?? extAddr(t), g === undefined ? t : undefined), name: s.name, ext: false, key: s.name }; }
      const g = global.get(s.name);
      return g !== undefined ? { v: g, name: s.name, ext: false, key: `${g}` } : s.name ? { v: extAddr(s.name), name: s.name, ext: true, key: s.name } : { v: 0, name: '', ext: false, key: '' };
    };
    const hi = new Map<number, number>();
    let sub: { v: number; key: number } | null = null, addend = 0;
    for (let ri = 0; ri < o.relocs.length; ri++) {
      const r = o.relocs[ri], sec = o.sections[r.sec];
      if (!sec?.alloc || !sec.data?.length || r.off < 0 || r.off >= sec.data.length) continue;
      const d = new DataView(sec.data.buffer, sec.data.byteOffset, sec.data.length), off = r.off, place = sec.addr + off;
      const room = sec.data.length - off;
      const r16 = (x = off) => (x + 2 <= sec.data!.length ? d.getUint16(x, le) : 0), r32 = (x = off) => (x + 4 <= sec.data!.length ? d.getUint32(x, le) : 0), w16 = (v: number, x = off) => { if (x + 2 <= sec.data!.length) d.setUint16(x, v & 0xffff, le); }, w32 = (v: number, x = off) => { if (x + 4 <= sec.data!.length) d.setUint32(x, v >>> 0, le); };
      const r64 = () => (room >= 8 ? Number(BigInt.asIntN(64, d.getBigUint64(off, le))) : 0), w64 = (v: number) => { if (room >= 8) d.setBigUint64(off, BigInt.asUintN(64, BigInt(Math.trunc(v))), le); };
      const bad = () => { const k = `${o.kind}:${o.machine}:${r.type}`; stat.bad.set(k, (stat.bad.get(k) ?? 0) + 1); };
      const S = resolve(r.sym, place), T = kind === 'elf' ? tlsOf(o, r.sym) : null; if (sec.x && (roundNumber(S.v, bits) || r.addend && roundNumber(S.v + r.addend, bits))) L.aims.add(place);
      const ptr = (t: number) => { if (t > 0) L.ptrs.set(place, isArm && t & 1 ? (L.thumb.add(t - 1), t - 1) : t); };
      const GOT = (plus = 0) => gotSlot(S.key + (plus ? `+${plus}` : ''), S.v + plus, S.ext && !plus ? S.name : undefined);
      try {
        if (o.kind === 'elf') elf(o, r, S, { T, resolveName: (n: string) => global.get(n) ?? extAddr(n), island: (to: number, reach: number) => island(to, reach, place, S.name), small: L.small, isTls: o.symbols[r.sym]?.tls || !!(o.symbols[r.sym]?.sec >= 0 && o.sections[o.symbols[r.sym].sec]?.tls), base, gotSlot, place, off, r16, r32, w16, w32, r64, w64, ptr, GOT, got0, bad, d, hi, ri, L, le, room, resolve, local, opd });
        else if (o.kind === 'coff') coff(o, r, S, { place, off, r16, r32, w16, w32, r64, w64, ptr, bad, base, L, inBlock: secOf(o, o.symbols[r.sym] ?? { sec: -1 } as ObjSymbol)?.tls || o.symbols[r.sym]?.tls || blockOf.has(o.symbols[r.sym]?.name) ? () => inBlock(o, r.sym) : null });
        else {
          // Mach-O
          if (r.type === (machine === 0x0100000c ? 10 : -1)) { addend = (r.sym << 8) >> 8; continue; }
          const isSub = machine === 0x01000007 ? r.type === 5 : machine === 0x0100000c ? r.type === 1 : false;
          const val = r.ext ? S.v : 0;
          if (isSub) { sub = { v: val, key: off }; continue; }
          macho(o, r, S, { TLV: () => { const s = o.symbols[r.sym]; return S.ext && s ? gotSlot(`tlv:${s.name}`, gotWords(`desc:${s.name}`, [{ to: extAddr('__tlv_bootstrap') }, 0n, BigInt(foreign.get(s.name) ?? 0)], `${clean(s.name)}@tlv`)) : GOT(); }, inBlock: (old?: number) => { if (old === undefined) return inBlock(o, r.sym); const x = o.sections.find((s) => s.tls && old >= s.oldAddr && old <= s.oldAddr + s.size); return x ? blockAt.get(x)! + old - x.oldAddr : 0; }, tls: o.sections[r.sec]?.descriptors && (r.ext ? secOf(o, o.symbols[r.sym] ?? { sec: -1 } as ObjSymbol)?.tls : r.sym > 0 && o.sections[r.sym - 1]?.tls), place, off, r32, w32, r64, w64, ptr, GOT, bad, d, sub: sub && sub.key === off ? sub.v : null, addend, sections: o.sections, L });
          sub = null; addend = 0;
        }
      } catch { bad(); }
    }
  }
  for (const i of islands) if (i.used) L.segs.push({ name: '.stub', start: i.at, end: i.at + i.used, data: i.data.subarray(0, i.used), r: true, w: false, x: true, fileOff: -1 });
  // Dummy segments
  const extEnd = ext0 + Math.max(1, extern.size) * slot;
  L.segs.push({ name: '.extern', start: ext0, end: extEnd, data: new Uint8Array(0), r: true, w: false, x: true, fileOff: -1 });
  const named = new Set(L.imports.map((m) => m.name));
  for (const [n, a] of extern) { L.syms.push({ addr: a, name: clean(n), kind: 'import', size: 0, source: 'extern' }); if (!named.has(clean(n))) L.imports.push({ name: clean(n), lib: '', addr: 0 }); }
  if (got.size) {
    const data = new Uint8Array(got.size * G), dv = new DataView(data.buffer);
    for (const a of got.values()) { const t = L.tls?.words.get(a) ?? BigInt(L.ptrs.get(a) ?? 0); if (G === 8) dv.setBigUint64(a - got0, BigInt.asUintN(64, t), le); else dv.setUint32(a - got0, Number(BigInt.asUintN(32, t)), le); }
    L.segs.push({ name: '.got', start: got0, end: got0 + data.length, data, r: true, w: false, x: false, fileOff: -1 });
    for (const m of L.imports) if (m.addr) L.ptrs.delete(m.addr);
  }
  if (stat.bad.size) L.warnings.push(`relocations not applied: ${[...stat.bad].map(([k, n]) => `${k} ×${n}`).slice(0, 8).join(', ')}${stat.bad.size > 8 ? `, and ${stat.bad.size - 8} more kinds` : ''}`);
  return L;
}

// ---------- ELF relocations ----------
/** Where the bits of a displacement go in the instructions of Andes, by relocation: first bit in the instruction, first bit of the value, how many. */
const ANDES_FIELDS: Record<number, [number, number, number][]> = {
  241: [[8, 1, 4], [25, 5, 5], [31, 10, 1]], 246: [[14, 0, 1], [21, 1, 10], [20, 11, 1], [17, 12, 3], [15, 15, 2], [31, 17, 1]], 247: [[21, 1, 10], [20, 11, 1], [17, 12, 3], [15, 15, 2], [31, 17, 1]],
  248: [[22, 2, 9], [20, 11, 1], [17, 12, 3], [15, 15, 2], [21, 17, 1], [31, 18, 1]], 249: [[23, 3, 8], [20, 11, 1], [17, 12, 3], [15, 15, 2], [21, 17, 2], [31, 19, 1]],
  250: [[14, 0, 1], [8, 1, 4], [25, 5, 6], [7, 11, 1], [17, 12, 3], [15, 15, 2], [31, 17, 1]], 251: [[8, 1, 4], [25, 5, 6], [7, 11, 1], [17, 12, 3], [15, 15, 2], [31, 17, 1]],
  252: [[9, 2, 3], [25, 5, 6], [7, 11, 1], [17, 12, 3], [15, 15, 2], [8, 17, 1], [31, 18, 1]], 253: [[10, 3, 2], [25, 5, 6], [7, 11, 1], [17, 12, 3], [15, 15, 2], [8, 17, 2], [31, 19, 1]],
};
const andesObjects = new WeakMap<Obj, boolean>();
/** Whether an object says it is for a processor of Andes: some relocation numbers mean something for this maker only. */
const andes = (o: Obj): boolean => { let v = andesObjects.get(o); if (v === undefined) andesObjects.set(o, v = o.sections.some((s) => s.name === '.riscv.attributes' && !!s.data && /_x(?:andes|v5|nds)/.test(Buffer.from(s.data).toString('latin1')))); return v; };
function elf(o: Obj, r: ObjReloc, S: { v: number; name: string; ext: boolean; key: string }, c: any) {
  const { place: P, r16, r32, w16, w32, r64, w64, ptr, GOT, got0, bad, hi, L, T } = c, t = r.type;
  const A = (f: () => number): number => r.addend ?? f();
  const page = (x: number) => x - (((x % 4096) + 4096) % 4096);
  const i32 = () => r32() | 0;
  switch (o.machine) {
    case 62: { // x86-64
      const a = A(i32);
      switch (t) {
        case 0: return;
        case 1: { const v = S.v + A(r64); w64(v); ptr(v); return; }
        case 2: case 4: w32(S.v + a - P); return;
        case 9: case 41: case 42: w32(GOT() + a - P); return;
        case 3: case 27: w32(GOT() - got0 + a); return;
        case 10: case 11: w32(S.v + a); return;
        case 12: w16(S.v + A(() => r16())); return;
        case 13: w16(S.v + A(() => r16()) - P); return;
        case 14: c.d.setUint8(c.off, (S.v + A(() => c.d.getUint8(c.off))) & 255); return;
        case 15: c.d.setUint8(c.off, (S.v + A(() => c.d.getUint8(c.off)) - P) & 255); return;
        case 19: w32(T.gd() + a - P); return;
        case 20: w32(T.ld() + a - P); return;
        case 22: w32(T.ie() + a - P); return;
        case 17: w64(T.dtv(A(r64))); return;
        case 18: w64(T.tp(A(r64))); return;
        case 21: w32(T.dtv(a)); return;
        case 23: w32(T.tp(a)); return;
        case 16: w64(1); return;
        case 24: w64(S.v + A(r64) - P); return;
        case 25: w64(S.v + A(r64) - got0); return;
        case 26: w32(got0 + a - P); return;
        case 29: w64(got0 + A(r64) - P); return;
        case 28: w64(GOT() + A(r64) - P); return;
        case 30: w64(GOT() + A(r64) - got0); return;
        case 31: w64(S.v + A(r64) - got0); return;
        case 32: w32((o.symbols[r.sym]?.size ?? 0) + a); return;
        case 33: w64((o.symbols[r.sym]?.size ?? 0) + A(r64)); return;
        case 34: w32(T.desc() + a - P); return;
        case 35: return;
        default: return bad();
      }
    }
    case 3: { // i386
      const a = A(i32);
      switch (t) {
        case 0: return;
        case 1: w32(S.v + a); ptr(S.v + a); return;
        case 2: case 4: w32(S.v + a - P); return;
        case 3: w32(GOT() - got0 + a); return;
        // GOT32X without a base register: absolute address of the slot
        case 43: { const mod = c.d.getUint8(Math.max(0, c.off - 1)); w32((mod & 0xc7) === 5 ? GOT() + a : GOT() - got0 + a); return; }
        case 9: w32(S.v + a - got0); return;
        case 10: w32(got0 + a - P); return;
        case 20: w16(S.v + A(() => r16())); return;
        case 21: w16(S.v + A(() => r16()) - P); return;
        case 22: c.d.setUint8(c.off, (S.v + A(() => c.d.getUint8(c.off))) & 255); return;
        case 23: c.d.setUint8(c.off, (S.v + A(() => c.d.getUint8(c.off)) - P) & 255); return;
        case 11: w32(S.v + a - P); return;
        case 14: case 17: w32(T.tp(a)); return;
        case 34: w32(-T.tp(0) + a); return;
        case 15: w32(T.ie() + a); return;
        case 16: { const mod = c.d.getUint8(Math.max(0, c.off - 1)); w32((mod & 0xc7) === 5 ? T.ie() + a : T.ie() - got0 + a); return; }
        case 33: w32(T.below() - got0 + a); return;
        case 18: w32(T.gd() - got0 + a); return;
        case 19: w32(T.ld() - got0 + a); return;
        case 32: w32(T.dtv(a)); return;
        case 38: w32((o.symbols[r.sym]?.size ?? 0) + a); return;
        case 39: w32(T.desc() - got0 + a); return;
        case 40: return;
        default: return bad();
      }
    }
    case 183: return arm64(t, S.v, A(() => (t === 257 ? r64() : t === 258 || t === 261 ? i32() : 0)), c, () => GOT(r.addend ?? 0), page, bad);
    case 40: { // ARM: in-place addends
      const sx = (v: number, n: number) => (v << (32 - n)) >> (32 - n);
      const thumbBit = S.v & 1 || L.thumb.has(S.v) ? 1 : 0, dest = S.v - (S.v & 1);
      switch (t) {
        case 0: case 40: return;
        case 1: case 27: case 28: case 29: {
          const w = r32(), a = r.addend ?? sx(w & 0xffffff, 24) * 4, v = dest + a - P;
          if (t === 28 && thumbBit) { w32(0xfa000000 | ((v & 2) << 23) | ((v >> 2) & 0xffffff)); return; }
          w32((w & 0xff000000) | ((v >> 2) & 0xffffff));
          return;
        }
        case 2: case 38: { const v = S.v + A(i32); w32(v | thumbBit); ptr(v | thumbBit); return; }
        case 3: w32((S.v + A(i32)) - P); return;
        case 41: w32(GOT() + A(i32) - P); return;
        case 42: { const w = r32(), v = dest + A(() => sx(w, 31)) - P; w32((w & 0x80000000) | (v & 0x7fffffff)); return; }
        case 43: case 44: case 45: case 46: { const w = r32(), im = ((w >>> 4) & 0xf000) | (w & 0xfff), a = r.addend ?? sx(im, 16); let v = S.v + a - (t >= 45 ? P : 0); if (t === 43 || t === 45) v |= thumbBit; const h = t === 44 || t === 46 ? (v >>> 16) & 0xffff : v & 0xffff; w32((w & 0xfff0f000) | ((h & 0xf000) << 4) | (h & 0xfff)); return; }
        case 47: case 48: case 49: case 50: { const a0 = r16(), b0 = r16(c.off + 2), im = ((a0 & 15) << 12) | ((a0 & 0x400) << 1) | ((b0 >>> 4) & 0x700) | (b0 & 0xff), a = r.addend ?? sx(im, 16); let v = S.v + a - (t >= 49 ? P : 0); if (t === 47 || t === 49) v |= thumbBit; const h = t === 48 || t === 50 ? (v >>> 16) & 0xffff : v & 0xffff; w16((a0 & 0xfbf0) | (h >>> 12) | ((h & 0x800) >>> 1)); w16((b0 & 0x8f00) | ((h & 0x700) << 4) | (h & 0xff), c.off + 2); return; }
        case 10: case 30: {
          const u = r16(), l = r16(c.off + 2), s = (u >>> 10) & 1, i1 = ~(((l >>> 13) & 1) ^ s) & 1, i2 = ~(((l >>> 11) & 1) ^ s) & 1, a = r.addend ?? sx((s << 24) | (i1 << 23) | (i2 << 22) | ((u & 0x3ff) << 12) | ((l & 0x7ff) << 1), 25);
          let v = dest + a - P;
          let low = l;
          if (t === 10 && !thumbBit && !S.ext) { low &= ~0x1000; v = dest + a - (P - (P & 2)); } // BL → BLX to ARM code
          const S2 = v < 0 ? 1 : 0, j1 = ~(((v >> 23) & 1) ^ S2) & 1, j2 = ~(((v >> 22) & 1) ^ S2) & 1;
          w16((u & 0xf800) | (S2 << 10) | ((v >> 12) & 0x3ff)); w16((low & 0xd000) | (j1 << 13) | (j2 << 11) | ((v >> 1) & 0x7ff), c.off + 2);
          return;
        }
        case 51: { const u = r16(), l = r16(c.off + 2), a = r.addend ?? sx((((u >>> 10) & 1) << 20) | (((l >>> 11) & 1) << 19) | (((l >>> 13) & 1) << 18) | ((u & 0x3f) << 12) | ((l & 0x7ff) << 1), 21), v = dest + a - P; w16((u & 0xfbc0) | ((v >> 20) & 1) << 10 | ((v >> 12) & 0x3f)); w16((l & 0xd000) | (((v >> 18) & 1) << 13) | (((v >> 19) & 1) << 11) | ((v >> 1) & 0x7ff), c.off + 2); return; }
        case 102: { const w = r16(), v = dest + (r.addend ?? sx((w & 0x7ff) << 1, 12)) - P; w16((w & 0xf800) | ((v >> 1) & 0x7ff)); return; }
        case 103: { const w = r16(), v = dest + (r.addend ?? sx((w & 0xff) << 1, 9)) - P; w16((w & 0xff00) | ((v >> 1) & 0xff)); return; }
        case 24: w32(S.v + A(i32) - got0); return;
        case 25: w32(got0 + A(i32) - P); return;
        case 26: w32(GOT() + A(i32) - got0); return;
        case 96: w32(GOT() + A(i32) - P); return;
        case 5: { const w = r32(), v = S.v + A(() => (w & 0xfff) * (w & 0x800000 ? 1 : -1)); w32((w & 0xff7ff000) | (v < 0 ? 0 : 0x800000) | Math.abs(v) & 0xfff); return; }
        case 6: { const v = S.v + A(() => r16()); w16(v); return; }
        case 8: { c.d.setUint8(c.off, (S.v + A(() => c.d.getUint8(c.off))) & 255); return; }
        case 4: { const w = r32(), v = S.v + A(() => (w & 0xfff) * (w & 0x800000 ? 1 : -1)) - P; w32((w & 0xff7ff000) | (v < 0 ? 0 : 0x800000) | Math.abs(v) & 0xfff); return; }
        case 95: w32(GOT() + A(i32)); return;
        case 97: { const w = r32(); w32((w & 0xfffff000) | (GOT() - got0 + A(() => w & 0xfff)) & 0xfff); return; }
        case 98: { const w = r32(); w32((w & 0xfffff000) | (S.v - got0 + A(() => w & 0xfff)) & 0xfff); return; }
        case 99: case 100: case 101: return;
        // group relocations: part of a distance as an 8-bit value turned by an even number of bits
        case 57: case 58: case 59: case 60: case 61: { const w = r32(), rot = (w >>> 8 & 15) * 2, im = w & 255, a = r.addend ?? (rot ? (im >>> rot | im << (32 - rot)) >>> 0 : im) * ((w >>> 21 & 15) === 2 ? -1 : 1); let v = S.v + a - P | thumbBit; const up = v >= 0; v = Math.abs(v); const g = t === 61 ? 2 : t >= 59 ? 1 : 0; let part = 0, k = 0; for (let i = 0; i <= g; i++) { const top = v ? 31 - Math.clz32(v) : 0; k = Math.max(0, Math.ceil((top - 7) / 2) * 2); part = Math.floor(v / 2 ** k) % 256; v -= part * 2 ** k; } w32((w & 0xff3ff000) | (up ? 0x800000 : 0x400000) | ((16 - k / 2) % 16) << 8 | part); return; }
        case 104: w32(T.gd() + A(i32) - P); return;
        case 105: w32(T.ld() + A(i32) - P); return;
        case 106: w32(T.dtv(A(i32))); return;
        case 107: w32(T.ie() + A(i32) - P); return;
        case 108: case 19: w32(T.tp(A(i32))); return;
        case 109: case 110: { const w = r32(), a = A(() => w & 0xfff); w32((w & 0xfffff000) | (t === 109 ? T.dtv(a) : T.tp(a)) & 0xfff); return; }
        // descriptors: the caller computes the place of the pair, the call goes through the first word
        case 90: w32(T.desc() + A(i32) - P + (S.v & 0)); return;
        case 92: case 129: case 130: return;
        default: return bad();
      }
    }
    case 243: { // RISC-V
      const a = r.addend ?? 0, v = S.v + a;
      const uType = (x: number) => w32((r32() & 0xfff) | ((x + 0x800) & 0xfffff000)), iType = (x: number) => w32((r32() & 0xfffff) | ((x & 0xfff) << 20)), sType = (x: number) => w32((r32() & 0x1fff07f) | ((x & 0xfe0) << 20) | ((x & 0x1f) << 7));
      const big = (f: (x: bigint) => bigint) => { if (c.room >= 8) c.d.setBigUint64(c.off, BigInt.asUintN(64, f(c.d.getBigUint64(c.off, true))), true); };
      const nops = (n: number) => { for (let k = 0; k < n && k + 2 <= c.room && n <= 4096;) if (n - k >= 4) { w32(0x13, c.off + k); k += 4; } else { c.d.setUint16(c.off + k, 1, true); k += 2; } };
      switch (t) {
        case 0: case 51: case 58: return;
        // room left for an alignment: the linker fills what it keeps of it with instructions that do nothing (some assemblers leave zeros)
        case 43: nops(a); return;
        case 1: w32(v); if (o.bits === 32) ptr(v); return;
        case 2: w64(v); ptr(v); return;
        case 16: { const x = v - P; w32((r32() & 0x1fff07f) | ((x & 0x1000) << 19) | ((x & 0x7e0) << 20) | ((x & 0x1e) << 7) | ((x & 0x800) >> 4)); return; }
        case 17: { const x = v - P; w32((r32() & 0xfff) | ((x & 0x100000) << 11) | (x & 0xff000) | ((x & 0x800) << 9) | ((x & 0x7fe) << 20)); return; }
        case 18: case 19: { const x = v - P; w32((r32() & 0xfff) | ((x + 0x800) & 0xfffff000)); w32((r32(c.off + 4) & 0xfffff) | ((x & 0xfff) << 20), c.off + 4); return; }
        case 20: case 21: case 22: case 62: { const x = (t === 20 ? GOT() : t === 21 ? T.ie() : t === 22 ? T.gd() : T.desc()) + a - P; hi.set(P, x); uType(x); return; }
        case 23: { const x = v - P; hi.set(P, x); uType(x); return; }
        case 24: case 25: case 63: case 64: { const x = hi.get(S.v); if (x === undefined && t > 60) return bad(); if (x === undefined) { // label of an auipc not yet processed
            const q = o.relocs.find((k) => k.sec === o.symbols[r.sym]?.sec && k.off === o.symbols[r.sym].value && (k.type === 20 || k.type === 23 || k.type === 21 || k.type === 22));
            if (!q) return bad();
            const z = c.resolve(q.sym, S.v), y = z.v + (q.addend ?? 0) - S.v;
            if (t === 24) iType(y); else sType(y);
            return; }
          if (t !== 25) iType(x); else sType(x); return; }
        case 65: return;
        case 6: w32(1); return;
        case 7: w64(1); return;
        case 8: w32(T.dtv(a)); return;
        case 9: w64(T.dtv(a)); return;
        case 10: w32(T.tp(a)); return;
        case 11: w64(T.tp(a)); return;
        case 26: uType(v); return;
        case 27: iType(v); return;
        case 28: sType(v); return;
        case 29: uType(T.tp(a)); return;
        case 30: iType(T.tp(a)); return;
        case 31: sType(T.tp(a)); return;
        case 32: return;
        case 33: c.d.setUint8(c.off, (c.d.getUint8(c.off) + v) & 255); return;
        case 34: w16(r16() + v); return;
        case 35: w32(r32() + v); return;
        case 36: big((x) => x + BigInt(v)); return;
        case 37: c.d.setUint8(c.off, (c.d.getUint8(c.off) - v) & 255); return;
        case 38: w16(r16() - v); return;
        case 39: w32(r32() - v); return;
        case 40: big((x) => x - BigInt(v)); return;
        case 44: { const x = v - P; w16((r16() & 0xe383) | ((x & 0x100) << 4) | ((x & 0x18) << 7) | ((x & 0xc0) >> 1) | ((x & 6) << 2) | ((x & 0x20) >> 3)); return; }
        case 45: { const x = v - P; w16((r16() & 0xe003) | ((x & 0x800) << 1) | ((x & 0x10) << 7) | ((x & 0x300) << 1) | ((x & 0x400) >> 2) | ((x & 0x40) << 1) | ((x & 0x80) >> 1) | ((x & 0xe) << 2) | ((x & 0x20) >> 3)); return; }
        case 52: c.d.setUint8(c.off, (c.d.getUint8(c.off) & 0xc0) | ((c.d.getUint8(c.off) - v) & 0x3f)); return;
        case 53: c.d.setUint8(c.off, (c.d.getUint8(c.off) & 0xc0) | (v & 0x3f)); return;
        case 54: c.d.setUint8(c.off, v & 255); return;
        case 55: w16(v); return;
        case 56: w32(v); return;
        case 57: case 59: w32(v - P); return;
        case 41: w32(GOT() + a - P); return;
        case 60: case 61: { // a number in groups of 7 bits, written then reduced: its length stays
          let n = 0, x = 0; while (n + 1 < c.room && c.d.getUint8(c.off + n) & 128) n++; for (let i = n; i >= 0; i--) x = x * 128 + (c.d.getUint8(c.off + i) & 127);
          x = t === 60 ? v : x - v; for (let i = 0; i <= n; i++) { c.d.setUint8(c.off + i, (x % 128 & 127) | (i < n ? 128 : 0)); x = Math.floor(x / 128); } return; }
        // Numbers left to the makers. Andes: branches of 10 bits (nds.bbc, nds.beqc), addresses, and displacements from the global
        // pointer (nds.lwgp...), on their own instructions only; the others mark places for the linker
        case 191: return;
        case 230: case 237: case 238: case 239: case 242: case 245: case 254: case 255: if (andes(o)) return; return bad();
        case 240: if (!andes(o)) return bad(); nops(a); return;
        case 243: if ((r32() & 0x7f) !== 0x37) return bad(); uType(v); return;
        case 244: if ((r32() & 0x7f) !== 0x13) return bad(); iType(v); return;
        case 241: case 246: case 247: case 248: case 249: case 250: case 251: case 252: case 253: {
          const op = r32() & 0x7f; if (op !== (t === 241 ? 0x5b : t === 246 || t === 250 ? 0x0b : 0x2b)) return bad();
          const g = o.symbols.findIndex((y) => y.name === '__global_pointer$'), gp = g >= 0 ? c.resolve(g, P).v : c.got0 + 0x800, x = t === 241 ? v - P : v - gp; let w = r32();
          for (const [to, from, n] of ANDES_FIELDS[t]) { const m = 2 ** n - 1; w = (w & ~(m * 2 ** to)) | (((x >> from) & m) << to); } w32(w); return; }
        default: return bad();
      }
    }
    case 8: { // MIPS
      // An entry of the 64-bit ABIs chains up to three operations, each working on what the one before gives. The numbers of
      // microMIPS (from 133) and MIPS16 (from 100) mean the same as those of MIPS, on instructions made of two half-words.
      const kinds = [t & 255, t >> 8 & 255, t >> 16 & 255], name = kinds[0], micro = name >= 133 && name <= 177, m16 = name >= 100 && name <= 113, halves = micro || m16;
      const MICRO: Record<number, number> = { 133: 4, 134: 5, 135: 6, 136: 7, 137: 7, 138: 9, 142: 11, 145: 19, 146: 20, 147: 21, 148: 22, 149: 23, 150: 24, 151: 28, 152: 29, 153: 30, 154: 31, 156: 37, 157: 6, 162: 42, 163: 43, 164: 44, 165: 45, 166: 46, 169: 49, 170: 50, 101: 7, 102: 9, 103: 11, 104: 5, 105: 6, 106: 42, 107: 43, 108: 44, 109: 45, 110: 46, 111: 49, 112: 50 }, same = (k: number) => (k >= 100 && k < 200 ? MICRO[k] ?? k : k);
      // Field of 16 bits: at the end of the instruction; in MIPS16, split between the prefix and the instruction
      const raw = (at = c.off): number => { if (!m16) return r16(at + (halves || !o.le ? 2 : 0)); const e = r16(at), l = r16(at + 2); return (e & 31) << 11 | e & 0x7e0 | l & 31; }, put = (v: number) => { v &= 0xffff; if (!m16) { w16(v, c.off + (halves || !o.le ? 2 : 0)); return; } w16((r16() & 0xf800) | v >> 11 & 31 | v & 0x7e0); w16((r16(c.off + 2) & 0xffe0) | v & 31, c.off + 2); }, s16 = (v: number) => (v << 16) >> 16, hi = (v: number) => Math.floor((v + 0x8000) / 65536), gp = L.gp;
      // The low part of an addend kept in the instructions is in the next relocation of the same symbol for the low part
      const whole = (): number => { if (r.addend !== null) return r.addend; const want = halves ? (micro ? 135 : 105) : 6, sec = o.sections[r.sec]; for (let i = c.ri + 1; i < Math.min(o.relocs.length, c.ri + 4000); i++) { const k = o.relocs[i]; if ((k.type & 255) === want && k.sym === r.sym && k.sec === r.sec && k.off + 4 <= sec.data!.length) return (raw() << 16) + s16(raw(k.off)); } return raw() << 16; };
      const local = !!o.symbols[r.sym]?.local && !S.ext;
      // A page entry and the low part that completes it may name the same constant in two ways (its section, or itself): both count from the start of the section, by 64 KiB
      const from = o.sections[o.symbols[r.sym]?.sec ?? -1]?.addr || S.v, pageOf = (x: number) => from + Math.floor((x - from + 0x8000) / 65536) * 65536;
      const branch = (x: number, bits: number, shift: number) => { const m = 2 ** bits - 1, v = Math.floor(x / 2 ** shift) & m; if (halves) { const w = (r16() * 65536 + r16(c.off + 2)) >>> 0, n = ((w & ~m) | v) >>> 0; w16(n >>> 16); w16(n & 0xffff, c.off + 2); } else w32((r32() & ~m) | v); }, field = (bits: number, shift: number) => { const w = halves ? (r16() * 65536 + r16(c.off + 2)) >>> 0 : r32(); return ((w << (32 - bits)) >> (32 - bits)) * 2 ** shift; };
      /** What an operation gives, and how it is written. */
      const step = (k: number, s: number, a: number | null): [number, (v: number) => void] | null => {
        const low = () => a ?? s16(raw()), word = (v: number) => w32(v), full = (v: number) => (v % 2 ? put(v) : put(v));
        switch (same(k)) {
          case 1: return [s + (a ?? s16(r16())), (v) => w16(v)]; case 2: case 3: return [s + (a ?? i32()), (v) => { w32(v); ptr(v); }]; case 18: return [s + (a ?? r64()), (v) => { w64(v); ptr(v); }];
          case 4: return [s + (a ?? (field(26, halves ? 1 : 2) & 0xfffffff)), (v) => { if (m16) { const x = v / 4; w16((r16() & 0xfc00) | (x >> 16 & 31) << 5 | x >> 21 & 31); w16(x & 0xffff, c.off + 2); } else branch(v - v % (halves ? 2 : 4), 26, halves ? 1 : 2); }];
          case 5: return [S.name === '_gp_disp' ? gp - P + (a ?? 0) : s + (a ?? whole()), (v) => put(hi(v))]; case 6: return [S.name === '_gp_disp' ? gp - P + (halves ? 0 : 4) + low() : s + low(), full];
          case 7: case 8: return [s + low() - gp, put]; case 12: return [s + (a ?? i32()) - gp, word]; case 24: return [s - (a ?? 0), (v) => w64(v)];
          // A local symbol of the 32-bit ABI: the table gives its page of 64 KiB, the low part comes from the next relocation
          case 9: case 11: { if (k !== 11 && local && r.addend === null) { const pg = Math.floor((s + whole() + 0x8000) / 65536) * 65536; return [c.gotSlot(`page:${pg}`, pg) - gp, put]; } return [GOT() - gp, put]; }
          case 20: { if (S.ext) return [GOT() - gp, put]; const pg = pageOf(s + (a ?? 0)); return [c.gotSlot(`page:${pg}`, pg) - gp, put]; } case 21: { const x = s + (a ?? 0); return [S.ext ? a ?? 0 : x - pageOf(x), put]; }
          case 19: return [GOT() - gp, put]; case 22: case 30: return [GOT() - gp, (v) => put(hi(v))]; case 23: case 31: return [GOT() - gp, put];
          case 28: return [s + (a ?? 0), (v) => put(Math.floor((v + 0x80008000) / 2 ** 32))]; case 29: return [s + (a ?? 0), (v) => put(Math.floor((v + 0x800080008000) / 2 ** 48))];
          case 10: return [s + (a ?? field(16, 2)) - P, (v) => branch(v, 16, 2)]; case 141: return [s + (a ?? field(16, 1)) - P, (v) => branch(v, 16, 1)]; case 113: return [s + (a ?? s16(raw())) - P, (v) => put(v >> 1)];
          case 139: return [s + (a ?? ((r16() << 25) >> 24)) - P, (v) => w16((r16() & 0xff80) | v >> 1 & 127)]; case 140: return [s + (a ?? ((r16() << 22) >> 21)) - P, (v) => w16((r16() & 0xfc00) | v >> 1 & 1023)];
          case 172: return [s + (a ?? ((r16() << 25) >> 23)) - gp, (v) => w16((r16() & 0xff80) | v >> 2 & 127)]; case 173: return [s + (a ?? field(23, 2)) - (P - P % 4), (v) => branch(v, 23, 2)];
          case 60: return [s + (a ?? field(21, 2)) - P, (v) => branch(v, 21, 2)]; case 61: return [s + (a ?? field(26, 2)) - P, (v) => branch(v, 26, 2)]; case 62: return [s + (a ?? field(18, 3)) - (P - P % 8), (v) => branch(v, 18, 3)]; case 63: return [s + (a ?? field(19, 2)) - P, (v) => branch(v, 19, 2)];
          case 174: return [s + (a ?? field(21, 1)) - P, (v) => branch(v, 21, 1)]; case 175: return [s + (a ?? field(26, 1)) - P, (v) => branch(v, 26, 1)]; case 176: return [s + (a ?? field(18, 3)) - (P - P % 8), (v) => branch(v, 18, 3)]; case 177: return [s + (a ?? field(19, 2)) - P, (v) => branch(v, 19, 2)];
          case 64: return [s + (a ?? whole()) - P, (v) => put(hi(v))]; case 65: return [s + low() - P, put]; case 248: return [s + (a ?? i32()) - P, word];
          case 38: return [1, word]; case 40: return [1, (v) => w64(v)]; case 39: return [T.dtv(a ?? i32()), word]; case 41: return [T.dtv(a ?? r64()), (v) => w64(v)]; case 47: return [T.tp(a ?? i32()), word]; case 48: return [T.tp(a ?? r64()), (v) => w64(v)];
          case 42: return [T.gd() - gp, put]; case 43: return [T.ld() - gp, put]; case 46: return [T.ie() - gp, put]; case 44: return [T.dtv(a ?? raw() << 16), (v) => put(hi(v))]; case 45: return [T.dtv(low()), put]; case 49: return [T.tp(a ?? raw() << 16), (v) => put(hi(v))]; case 50: return [T.tp(low()), put];
          default: return null;
        }
      };
      // 0: nothing; 37: a call through a register, which the linker may shorten; 253, 254: marks for the linker
      if ([0, 37, 156, 253, 254].includes(name)) return; let last = step(name, S.v, r.addend); if (!last) return bad();
      for (const k of kinds.slice(1)) if (k) { const n = step(k, 0, last[0]); if (!n) return bad(); last = [k === 24 ? -last[0] : n[0], k === 18 ? (v) => w64(v) : n[1]]; }
      last[1](last[0]); return;
    }
    case 21: case 20: { // PowerPC
      const a = r.addend ?? 0, v = S.v + a, ha = (x: number) => ((x + 0x8000) >> 16) & 0xffff, half = (x: number) => w16(x & 0xffff), ds = (x: number) => w16((r16() & 3) | (x & 0xfffc)), fits = (x: number, put: (x: number) => void) => { if (x < -32768 || x > 32767) bad(); else put(x); };
      const up = (x: number, n: number) => Math.floor(x / 2 ** n) & 0xffff, b24 = (x: number) => w32((r32() & 0xfc000003) | (x & 0x3fffffc)), b14 = (x: number) => w32((r32() & 0xffff0003) | (x & 0xfffc));
      // Target of a call or branch: the code of a function descriptor (ELFv1), the local entry point of a function when the
      // TOC pointer is kept (ELFv2); the addend of a 32-bit call through the procedure linkage table (PLTREL24) locates the
      // caller's .got2 for the linker's stub, it does not move the target
      const to = () => (c.opd.has(S.v + a) ? c.opd.get(S.v + a) : c.opd.has(S.v) ? c.opd.get(S.v) + a : t === 18 && o.machine === 20 ? S.v : v + (a || L.choosers.has(S.v) ? 0 : c.local.get(S.v) ?? 0));
      if (o.machine === 20) switch (t) {
        // 32-bit: the GOT pointer is _GLOBAL_OFFSET_TABLE_; numbers below that are not those of the 64-bit processor
        case 14: case 15: half(GOT() - c.got0); return;
        case 16: half((GOT() - c.got0) >> 16); return;
        case 17: half(ha(GOT() - c.got0)); return;
        case 23: b24(v - P); return;
        case 67: case 95: case 96: return;
        case 87: case 88: half(T.ie() - c.got0); return;
        case 101: w32(a - S.v); return;
        case 102: case 103: half(a - S.v); return;
        case 104: half((a - S.v) >> 16); return;
        case 105: half(ha(a - S.v)); return;
        // Small data: the instruction gets the register of the area where the symbol is (r13, r2, or none near address 0)
        case 32: case 106: case 107: case 108: case 109: {
          const n = o.sections[o.symbols[r.sym]?.sec]?.name ?? '', area = t === 32 ? 13 : /^\.s(data|bss)2/.test(n) ? 2 : /^\.PPC\.EMB\.s/.test(n) ? 0 : 13;
          if (t === 106 || t === 107) { half(c.gotSlot(S.key + (a ? `+${a}` : ''), v, S.ext && !a ? S.name : undefined) - L.small[t === 106 ? 0 : 1]); return; }
          const x = v - (area === 13 ? L.small[0] : area === 2 ? L.small[1] : 0); if (x < -32768 || x > 32767) return bad(); if (t === 109) w32((r32() & 0xffe00000) | area << 16 | x & 0xffff); else half(x); return;
        }
        default: if (t > 37 && t < 68 && t !== 57 || t > 96 && t < 249) return bad();
      }
      switch (t) {
        case 0: return;
        case 1: w32(v); if (o.machine === 20) ptr(v); return;
        case 24: w32(v); if (o.machine === 20) ptr(v); return;
        case 38: case 43: w64(v); ptr(v); return;
        case 3: case 4: half(v); return;
        case 5: case 110: half(v >> 16); return;
        case 6: case 111: half(ha(v)); return;
        case 25: half(v); return;
        case 39: half(up(v, 32)); return;
        case 40: half(up(v + 0x8000, 32)); return;
        case 41: half(up(v, 48)); return;
        case 42: half(up(v + 0x8000, 48)); return;
        case 2: b24(v); return;
        case 7: case 8: case 9: b14(v); return;
        case 10: case 18: b24(to() - P); return;
        case 11: case 12: case 13: b14(to() - P); return;
        case 26: w32(v - P); return;
        case 44: w64(v - P); return;
        case 47: fits(v - L.toc, half); return; case 48: half(v - L.toc); return;
        case 49: half((v - L.toc) >> 16); return;
        case 50: half(ha(v - L.toc)); return;
        case 63: fits(v - L.toc, ds); return; case 64: ds(v - L.toc); return;
        case 56: case 57: ds(v); return;
        case 51: w64(L.toc); return;
        case 249: half(v - P); return;
        case 250: half(v - P); return;
        case 251: half((v - P) >> 16); return;
        case 252: half(ha(v - P)); return;
        case 14: fits(GOT(r.addend ?? 0) - L.toc, half); return; case 15: half(GOT(r.addend ?? 0) - L.toc); return;
        case 16: half((GOT(r.addend ?? 0) - L.toc) >> 16); return;
        case 17: half(ha(GOT(r.addend ?? 0) - L.toc)); return;
        case 58: fits(GOT(r.addend ?? 0) - L.toc, ds); return; case 59: ds(GOT(r.addend ?? 0) - L.toc); return;
        case 116: b24(v - P); return;
        // markers: the instruction stays as it is (thread-local access, TOC save, entry of a function, calls the linker may shorten)
        case 67: case 107: case 108: case 109: case 118: case 119: case 120: case 121: case 122: case 123: return;
        case 65: case 66: ds(GOT(r.addend ?? 0) - L.toc); return;
        // instructions of 8 bytes: 34 bits in two parts
        case 128: case 129: case 132: case 133: case 134: case 135: case 146: case 147: case 148: case 149: case 150: case 151: {
          const x = t < 130 ? v : t === 146 ? T.tp(a) : t === 147 ? T.dtv(a) : (t === 132 ? v : t < 136 ? GOT() + a : t === 148 ? T.gd() : t === 149 ? T.ld() : t === 150 ? T.ie() : T.dtprel()) - P, z = ((x % 2 ** 34) + 2 ** 34) % 2 ** 34;
          w32((r32() & 0xfffc0000) | Math.floor(z / 65536)); w32((r32(c.off + 4) & 0xffff0000) | z % 65536, c.off + 4); return;
        }
      }
      // Thread-local storage: a distance from the thread pointer or in the block, or the slot of the table that holds it
      const base = o.machine === 20 ? c.got0 : L.toc, wide = o.machine === 21, slot = (f: () => number, k: number, d: boolean) => { const x = f() - base; if (k === 2) half(x >> 16); else if (k === 3) half(ha(x)); else if (d) ds(x); else half(x); };
      switch (t) {
        case 68: wide ? w64(1) : w32(1); return;
        case 73: wide ? w64(T.tp(a)) : w32(T.tp(a)); return;
        case 78: wide ? w64(T.dtv(a)) : w32(T.dtv(a)); return;
        case 69: case 70: half(T.tp(a)); return; case 71: case 112: half(T.tp(a) >> 16); return; case 72: case 113: half(ha(T.tp(a))); return;
        case 74: case 75: half(T.dtv(a)); return; case 76: case 114: half(T.dtv(a) >> 16); return; case 77: case 115: half(ha(T.dtv(a))); return;
        case 95: case 96: ds(T.tp(a)); return; case 101: case 102: ds(T.dtv(a)); return;
        case 97: case 98: case 99: case 100: case 103: case 104: case 105: case 106: { const x = t < 101 ? T.tp(a) : T.dtv(a), k = (t - 97) % 6; half(up(x + (k % 2 ? 0x8000 : 0), k < 2 ? 32 : 48)); return; }
        default: if (t >= 79 && t <= 94) return slot(t < 83 ? T.gd : t < 87 ? T.ld : t < 91 ? T.ie : T.dtprel, (t - 79) % 4, wide && t >= 87); return bad();
      }
    }
    case 258: { // LoongArch
      const a = r.addend ?? 0, v = S.v + a, im20 = (x: number) => w32((r32() & 0xfe00001f) | ((x & 0xfffff) << 5)), im12 = (x: number) => w32((r32() & 0xffc003ff) | ((x & 0xfff) << 10));
      const pcala = (x: number) => Math.floor((page(x + 0x800) - page(P)) / 4096);
      switch (t) {
        case 0: case 100: case 102: case 20: return;
        case 1: w32(v); return;
        case 2: w64(v); ptr(v); return;
        case 47: c.d.setUint8(c.off, (c.d.getUint8(c.off) + v) & 255); return;
        case 48: w16(r16() + v); return;
        case 50: w32(r32() + v); return;
        case 51: c.d.setBigUint64(c.off, BigInt.asUintN(64, c.d.getBigUint64(c.off, true) + BigInt(v)), true); return;
        case 52: c.d.setUint8(c.off, (c.d.getUint8(c.off) - v) & 255); return;
        case 53: w16(r16() - v); return;
        case 55: w32(r32() - v); return;
        case 56: c.d.setBigUint64(c.off, BigInt.asUintN(64, c.d.getBigUint64(c.off, true) - BigInt(v)), true); return;
        case 64: w32((r32() & 0xfc0003ff) | ((((v - P) >> 2) & 0xffff) << 10)); return;
        case 65: { const x = (v - P) >> 2; w32((r32() & 0xfc0003e0) | ((x & 0xffff) << 10) | ((x >> 16) & 0x1f)); return; }
        case 66: { const x = (v - P) >> 2; w32((r32() & 0xfc000000) | ((x & 0xffff) << 10) | ((x >> 16) & 0x3ff)); return; }
        case 67: im20(v >> 12); return;
        case 68: im12(v); return;
        case 71: im20(pcala(v)); return;
        case 72: im12(v); return;
        case 75: im20(pcala(GOT())); return;
        // a thread-local variable: the low part of its pair, which the high part (97) asked for
        case 76: im12(c.isTls ? T.gd() : GOT()); return;
        case 79: im20(GOT() >> 12); return;
        case 80: im12(GOT()); return;
        case 69: case 73: im20(Math.floor((t === 69 ? v : v - page(P)) / 2 ** 32)); return;
        case 70: case 74: im12(Math.floor((t === 70 ? v : v - page(P)) / 2 ** 52)); return;
        case 77: im20(Math.floor(GOT() / 2 ** 32)); return;
        case 78: im12(Math.floor(GOT() / 2 ** 52)); return;
        case 83: case 121: im20(Math.floor((T.tp(a) + (t === 121 ? 0x800 : 0)) / 4096)); return;
        case 84: case 123: im12(T.tp(a)); return;
        case 85: im20(Math.floor(T.tp(a) / 2 ** 32)); return;
        case 86: im12(Math.floor(T.tp(a) / 2 ** 52)); return;
        case 87: im20(pcala(T.ie())); return;
        case 88: case 92: im12(T.ie()); return;
        case 91: im20(T.ie() >> 12); return;
        case 95: im20(pcala(T.ld())); return;
        case 96: im20(T.ld() >> 12); return;
        case 97: im20(pcala(T.gd())); return;
        case 98: im20(T.gd() >> 12); return;
        case 89: case 90: case 93: case 94: return;
        case 111: im20(pcala(T.desc())); return;
        case 112: case 116: im12(T.desc()); return;
        case 115: im20(T.desc() >> 12); return;
        case 119: case 120: case 122: return;
        case 6: w32(1); return; case 7: w64(1); return; case 8: w32(T.dtv(a)); return; case 9: w64(T.dtv(a)); return; case 10: w32(T.tp(a)); return; case 11: w64(T.tp(a)); return;
        case 99: w32(v - P); return;
        case 109: w64(v - P); return;
        case 103: im20((v - P) >> 2); return;
        case 124: case 125: case 126: im20(((t === 124 ? T.ld() : t === 125 ? T.gd() : T.desc()) - P) >> 2); return;
        case 105: c.d.setUint8(c.off, (c.d.getUint8(c.off) & 0xc0) | ((c.d.getUint8(c.off) + v) & 0x3f)); return;
        case 106: c.d.setUint8(c.off, (c.d.getUint8(c.off) & 0xc0) | ((c.d.getUint8(c.off) - v) & 0x3f)); return;
        case 107: case 108: { let n = 0, x = 0; while (n + 1 < c.room && c.d.getUint8(c.off + n) & 128) n++; for (let i = n; i >= 0; i--) x = x * 128 + (c.d.getUint8(c.off + i) & 127); x = t === 107 ? x + v : x - v; for (let i = 0; i <= n; i++) { c.d.setUint8(c.off + i, (((x % 128) + 128) % 128) | (i < n ? 128 : 0)); x = Math.floor(x / 128); } return; }
        case 110: { const x = v - P, h = Math.floor((x + 0x20000) / 0x40000), l = (x - h * 0x40000) >> 2; w32((r32() & 0xfe00001f) | ((h & 0xfffff) << 5)); w32((r32(c.off + 4) & 0xfc0003ff) | ((l & 0xffff) << 10), c.off + 4); return; }
        default: return bad();
      }
    }
    case 2: case 18: case 43: { // SPARC
      // The upper bits of the number are a second addend (OLO10)
      const v = S.v + A(() => 0), k = t & 255, slot = () => GOT(r.addend ?? 0) - got0, g22 = (x: number) => w32((r32() & 0xffc00000) | (Math.floor(x / 1024) & 0x3fffff)), g10 = (x: number) => w32((r32() & 0xfffffc00) | (x & 0x3ff)), hix = (x: number) => g22(x < 0 ? -x - 1 : x), lox = (x: number) => w32((r32() & 0xffffe000) | (x & 0x3ff) | (x < 0 ? 0x1c00 : 0)), call = (x: number) => w32((r32() & 0xc0000000) | (((x - P) >> 2) & 0x3fffffff));
      switch (k) {
        case 0: case 53: case 58: case 62: case 66: case 69: case 70: case 71: case 84: return;
        case 1: c.d.setUint8(c.off, v & 255); return;
        case 2: case 55: w16(v); return;
        case 4: c.d.setUint8(c.off, (v - P) & 255); return;
        case 5: w16(v - P); return;
        case 46: w64(v - P); return;
        case 10: w32((r32() & 0xffc00000) | (v & 0x3fffff)); return;
        case 14: w32((r32() & 0xffffe000) | (slot() & 0x1fff)); return;
        case 16: g10(v - P); return;
        case 17: g22(v - P); return;
        case 24: w32(v); return;
        case 25: case 36: g22(v % 2 ** 32); return;
        case 26: case 30: g10(v); return;
        case 27: w32(v - P); return;
        case 28: g22(v - P); return;
        case 29: g10(v - P); return;
        case 31: w32((r32() & 0xfffff800) | (v & 0x7ff)); return;
        case 33: w32((r32() & 0xffffe000) | (((v & 0x3ff) + ((t << 0) >> 8)) & 0x1fff)); return;
        case 34: g22(Math.floor(v / 2 ** 32)); return;
        case 35: g10(Math.floor(v / 2 ** 32)); return;
        case 37: g22(Math.floor((v - P) / 2 ** 32)); return;
        case 38: g10(Math.floor((v - P) / 2 ** 32)); return;
        case 39: g22((v - P) % 2 ** 32); return;
        case 40: { const x = (v - P) >> 2; w32((r32() & 0xffcfc000) | (x & 0x3fff) | (x & 0xc000) << 6); return; }
        case 88: { const x = (v - P) >> 2; w32((r32() & 0xffe7e01f) | (x & 0xff) << 5 | (x & 0x300) << 11); return; }
        case 43: w32((r32() & 0xffffff80) | (v & 127)); return;
        case 44: w32((r32() & 0xffffffe0) | (v & 31)); return;
        case 45: w32((r32() & 0xffffffc0) | (v & 63)); return;
        case 47: w64(v); return;
        case 48: g22(-v - 1); return;
        case 49: w32((r32() & 0xffffe000) | (v & 0x3ff) | 0x1c00); return;
        case 50: w32((r32() & 0xffc00000) | (Math.floor(v / 2 ** 22) & 0x3fffff)); return;
        case 51: g10(Math.floor(v / 4096)); return;
        case 52: w32((r32() & 0xffffe000) | (v & 0xfff)); return;
        case 85: w32((r32() & 0xffc00000) | (Math.floor(v / 4096) & 0x3fffff)); return;
        case 56: g22(T.gd() - got0); return;
        case 57: g10(T.gd() - got0); return;
        case 60: g22(T.ld() - got0); return;
        case 61: g10(T.ld() - got0); return;
        case 59: case 63: call(c.resolveName('__tls_get_addr')); return;
        case 64: g22(T.dtv(r.addend ?? 0)); return;
        case 65: g10(T.dtv(r.addend ?? 0)); return;
        case 67: g22(T.ie() - got0); return;
        case 68: g10(T.ie() - got0); return;
        case 72: hix(T.tp(r.addend ?? 0)); return;
        case 73: lox(T.tp(r.addend ?? 0)); return;
        case 74: w32(1); return; case 75: w64(1); return; case 76: w32(T.dtv(r.addend ?? 0)); return; case 77: w64(T.dtv(r.addend ?? 0)); return; case 78: w32(T.tp(r.addend ?? 0)); return; case 79: w64(T.tp(r.addend ?? 0)); return;
        case 80: hix(v - got0); return;
        case 81: lox(v - got0); return;
        case 82: hix(slot()); return;
        case 83: lox(slot()); return;
        case 86: w32((o.symbols[r.sym]?.size ?? 0) + (r.addend ?? 0)); return;
        case 87: w64((o.symbols[r.sym]?.size ?? 0) + (r.addend ?? 0)); return;
        case 3: case 23: w32(v); if (o.bits === 32) ptr(v); return;
        case 32: case 54: w64(v); ptr(v); return;
        case 6: w32(v - P); return;
        case 7: case 18: w32((r32() & 0xc0000000) | (((v - P) >> 2) & 0x3fffffff)); return;
        case 8: w32((r32() & 0xffc00000) | (((v - P) >> 2) & 0x3fffff)); return;
        case 9: w32((r32() & 0xffc00000) | ((v >>> 10) & 0x3fffff)); return;
        case 11: w32((r32() & 0xffffe000) | (v & 0x1fff)); return;
        case 12: w32((r32() & 0xfffffc00) | (v & 0x3ff)); return;
        case 13: g10(slot()); return;
        case 15: g22(slot()); return;
        case 41: w32((r32() & 0xfff80000) | (((v - P) >> 2) & 0x7ffff)); return;
        default: return bad();
      }
    }
    case 247: // eBPF
      switch (t) {
        case 0: return;
        case 1: { const a = r32(c.off + 4) | 0, v = S.v + a; w32(v, c.off + 4); w32(Math.floor(v / 4294967296), c.off + 12); return; }
        case 2: w64(S.v + r64()); ptr(S.v + r64()); return;
        case 3: case 4: w32(S.v + i32()); return;
        case 10: { const im = r32(c.off + 4) | 0, v = S.v + (im + 1) * 8; if (!S.ext) w32(Math.round((v - P - 8) / 8), c.off + 4); return; }
        default: return bad();
      }
    case 4: { // 68000
      // The three sizes of each kind follow each other: 32, 16 and 8 bits
      const a = r.addend ?? 0, put = (size: number, v: number) => { if (size === 0) w32(v); else if (size === 1) w16(v); else c.d.setUint8(c.off, v & 255); }, table = S.name === '_GLOBAL_OFFSET_TABLE_';
      if (!t) return; if (t <= 3) { put(t - 1, S.v + a); if (t === 1) ptr(S.v + a); return; } if (t <= 6 || t >= 13 && t <= 15) { put((t - 4) % 3, S.v + a - P); return; }
      if (t <= 9) { put(t - 7, (table ? got0 : GOT()) + a - P); return; } if (t <= 12) { put(t - 10, GOT() - got0 + a); return; } if (t >= 16 && t <= 18) { put(t - 16, S.v + a - got0); return; }
      if (t >= 25 && t <= 39) { const n = (t - 25) % 3, g = Math.floor((t - 25) / 3); put(n, g === 0 ? T.gd() - got0 + a : g === 1 ? T.ld() - got0 + a : g === 2 ? T.dtv(a) : g === 3 ? T.ie() - got0 + a : T.tp(a)); return; }
      if (t === 40) { w32(1); return; } if (t === 41) { w32(T.dtv(a)); return; } if (t === 42) { w32(T.tp(a)); return; } return bad();
    }
    case 42: { // SuperH: what is added is the sum of the word in place and of the field of the entry, whichever of the two the tools filled
      const add = r.addend ?? 0, a = t === 1 || t === 2 || t >= 144 ? add + i32() : add, v = S.v + a;
      switch (t) {
        case 0: case 128: case 129: case 130: case 131: case 27: case 28: case 29: case 30: case 31: case 32: case 34: case 35: return;
        case 1: w32(v); ptr(v); return;
        case 2: case 161: w32(v - P); return;
        case 3: { const x = S.v + add + ((r16() << 24) >> 23) - P; w16((r16() & 0xff00) | x >> 1 & 255); return; }
        case 4: { const x = S.v + add + ((r16() << 20) >> 19) - P; w16((r16() & 0xf000) | x >> 1 & 4095); return; }
        case 5: { const x = S.v + (r.addend ?? 0) - (P - P % 4); w16((r16() & 0xff00) | x >> 2 & 255); return; }
        case 6: { const x = S.v + (r.addend ?? 0) - P; w16((r16() & 0xff00) | x >> 1 & 255); return; }
        case 160: case 168: w32(GOT() - got0 + a); return;
        case 166: w32(v - got0); return;
        case 167: w32(got0 + a - P); return;
        case 144: w32(T.gd() - got0 + a); return;
        case 145: w32(T.ld() - got0 + a); return;
        case 146: w32(T.dtv(a)); return;
        case 147: w32(T.ie() - got0 + a); return;
        case 148: case 151: w32(T.tp(a)); return;
        case 149: w32(1); return;
        case 150: w32(T.dtv(a)); return;
        default: return bad();
      }
    }
    default: return otherReloc(o, r, S, c);
  }
}
function arm64(t: number, S: number, A: number, c: any, GOT: () => number, page: (x: number) => number, bad: () => void) {
  const { place: P, r32, w32, w16, w64, ptr, T, got0 } = c, v = S + A;
  const adr = (x: number) => { const im = Math.trunc(x); w32(((r32() & 0x9f00001f) | ((im & 3) << 29) | (((im >> 2) & 0x7ffff) << 5)) >>> 0); };
  const adrp = (x: number) => { const im = (page(x) - page(P)) / 4096; w32(((r32() & 0x9f00001f) | ((im & 3) << 29) | (((Math.floor(im / 4)) & 0x7ffff) << 5)) >>> 0); };
  const add12 = (x: number, sh: number) => w32(((r32() & 0xffc003ff) | (((x & 0xfff) >> sh) << 10)) >>> 0), movw = (x: number) => w32(((r32() & 0xffe0001f) | ((x & 0xffff) << 5)) >>> 0);
  switch (t) {
    case 0: case 256: return;
    case 257: w64(v); ptr(v); return;
    case 258: w32(v); return;
    case 259: w16(v); return;
    case 260: w64(v - P); return;
    case 261: case 314: w32(v - P); return;
    case 262: w16(v - P); return;
    case 263: case 264: case 270: movw(v); return;
    case 265: case 266: case 271: movw(Math.floor(v / 65536)); return;
    case 267: case 268: case 272: movw(Math.floor(v / 4294967296)); return;
    case 269: movw(Math.floor(v / 281474976710656)); return;
    case 273: case 280: w32(((r32() & 0xff00001f) | ((((v - P) >> 2) & 0x7ffff) << 5)) >>> 0); return;
    case 274: adr(v - P); return;
    case 275: case 276: adrp(v); return;
    case 277: case 278: add12(v, 0); return;
    case 284: add12(v, 1); return;
    case 285: add12(v, 2); return;
    case 286: add12(v, 3); return;
    case 299: add12(v, 4); return;
    case 279: w32(((r32() & 0xfff8001f) | ((((v - P) >> 2) & 0x3fff) << 5)) >>> 0); return;
    case 282: case 283: w32(((r32() & 0xfc000000) | (((v - P) >> 2) & 0x3ffffff)) >>> 0); return;
    case 309: w32(((r32() & 0xff00001f) | ((((GOT() - P) >> 2) & 0x7ffff) << 5)) >>> 0); return;
    case 311: adrp(GOT()); return;
    case 312: add12(GOT(), 3); return;
    case 313: { const g = GOT(); add12(g - page(g), 3); return; }
    case 307: w64(v - got0); return;
    case 308: w32(v - got0); return;
    case 310: add12(GOT() - page(got0), 3); return;
    case 1028: w64(1); return; case 1029: w64(T.dtv(A)); return; case 1030: w64(T.tp(A)); return;
  }
  // Thread-local storage. The distances of a store or load are counted in its size; a move holds 16 bits of the value
  const imm19 = (x: number) => w32(((r32() & 0xff00001f) | ((((x - P) >> 2) & 0x7ffff) << 5)) >>> 0), hi12 = (x: number) => add12(Math.floor(x / 4096), 0), part = (x: number, k: number) => movw(Math.floor(x / 65536 ** k)), D = () => T.dtv(A), K = () => T.tp(A);
  switch (t) {
    case 512: adr(T.gd() - P); return; case 513: adrp(T.gd()); return; case 514: add12(T.gd(), 0); return; case 515: part(T.gd() - got0, 1); return; case 516: part(T.gd() - got0, 0); return;
    case 517: adr(T.ld() - P); return; case 518: adrp(T.ld()); return; case 519: add12(T.ld(), 0); return; case 520: part(T.ld() - got0, 1); return; case 521: part(T.ld() - got0, 0); return; case 522: imm19(T.ld()); return;
    case 523: part(D(), 2); return; case 524: case 525: part(D(), 1); return; case 526: case 527: part(D(), 0); return; case 528: hi12(D()); return; case 529: case 530: add12(D(), 0); return;
    case 539: part(T.ie() - got0, 1); return; case 540: part(T.ie() - got0, 0); return; case 541: adrp(T.ie()); return; case 542: add12(T.ie(), 3); return; case 543: imm19(T.ie()); return;
    case 544: part(K(), 2); return; case 545: case 546: part(K(), 1); return; case 547: case 548: part(K(), 0); return; case 549: hi12(K()); return; case 550: case 551: add12(K(), 0); return;
    case 560: imm19(T.desc()); return; case 561: adr(T.desc() - P); return; case 562: adrp(T.desc()); return; case 563: add12(T.desc(), 3); return; case 564: add12(T.desc(), 0); return; case 565: part(T.desc() - got0, 1); return; case 566: part(T.desc() - got0, 0); return;
    // the call of a descriptor, and marks on the loads around it
    case 567: case 568: case 569: return;
    case 570: case 571: add12(K(), 4); return; case 572: case 573: add12(D(), 4); return;
    default: if (t >= 531 && t <= 538) { add12(D(), Math.floor((t - 531) / 2)); return; } if (t >= 552 && t <= 559) { add12(K(), Math.floor((t - 552) / 2)); return; } return bad();
  }
}
// ---------- COFF relocations ----------
function coff(o: Obj, r: ObjReloc, S: { v: number; name: string }, c: any) {
  const { place: P, r16, r32, w16, w32, r64, w64, ptr, bad, base, L } = c, i32 = () => r32() | 0, t = r.type;
  const secRel = () => { if (c.inBlock) return c.inBlock(); const s = o.symbols[r.sym], sec = s && s.sec >= 0 ? o.sections[s.sec] : undefined; return sec ? S.v - sec.addr : 0; };
  switch (o.machine) {
    case 0x8664:
      switch (t) {
        case 0: return;
        case 1: { const v = S.v + r64(); w64(v); ptr(v); return; }
        case 2: w32(S.v + i32()); return;
        case 3: w32(S.v + i32() - base); return;
        case 4: case 5: case 6: case 7: case 8: case 9: w32(S.v + i32() - (P + 4 + (t - 4))); return;
        case 10: return;
        case 11: w32(secRel() + i32()); return;
        default: return bad();
      }
    case 0x14c:
      switch (t) {
        case 0: return;
        case 1: w16(S.v + r16()); return;
        case 2: w16(S.v + r16() - P - 2); return;
        case 6: { const v = S.v + i32(); w32(v); ptr(v); return; }
        case 7: w32(S.v + i32() - base); return;
        case 10: return;
        case 11: w32(secRel() + i32()); return;
        case 20: w32(S.v + i32() - (P + 4)); return;
        default: return bad();
      }
    case 0xaa64: case 0xa641: {
      const page = (x: number) => x - (x % 4096), w = r32();
      switch (t) {
        case 0: return;
        case 1: w32(S.v + i32()); return;
        case 2: w32(S.v + i32() - base); return;
        case 3: w32(((w & 0xfc000000) | (((S.v + (((w << 6) >> 6) * 4) - P) >> 2) & 0x3ffffff)) >>> 0); return;
        case 4: { const a = ((((w >>> 5) & 0x7ffff) << 2) | ((w >>> 29) & 3)), im = (page(S.v + ((a << 11) >> 11)) - page(P)) / 4096; w32(((w & 0x9f00001f) | ((im & 3) << 29) | ((Math.floor(im / 4) & 0x7ffff) << 5)) >>> 0); return; }
        case 5: { const im = S.v - P; w32(((w & 0x9f00001f) | ((im & 3) << 29) | (((im >> 2) & 0x7ffff) << 5)) >>> 0); return; }
        case 6: w32(((w & 0xffc003ff) | (((S.v + ((w >>> 10) & 0xfff)) & 0xfff) << 10)) >>> 0); return;
        case 7: { const sz = (w & 0x04800000) >>> 0 === 0x04800000 ? 4 : w >>> 30; w32(((w & 0xffc003ff) | ((((S.v + (((w >>> 10) & 0xfff) << sz)) & 0xfff) >> sz) << 10)) >>> 0); return; }
        case 8: w32(secRel() + i32()); return;
        case 9: w32(((w & 0xffc003ff) | ((secRel() & 0xfff) << 10)) >>> 0); return;
        case 10: w32(((w & 0xffc003ff) | (((secRel() >> 12) & 0xfff) << 10)) >>> 0); return;
        case 13: return;
        case 14: { const v = S.v + r64(); w64(v); ptr(v); return; }
        case 15: w32(((w & 0xff00001f) | ((((S.v - P) >> 2) & 0x7ffff) << 5)) >>> 0); return;
        case 16: w32(((w & 0xfff8001f) | ((((S.v - P) >> 2) & 0x3fff) << 5)) >>> 0); return;
        case 17: w32(S.v + i32() - (P + 4)); return;
        default: return bad();
      }
    }
    case 0x1c4: case 0x1c0: case 0x1c2: {
      const d0 = S.v - (S.v & 1);
      L.thumb.add(P - (P & 1));
      switch (t) {
        case 0: return;
        case 1: { const v = S.v + i32(); w32(v); ptr(v); return; }
        case 2: w32(S.v + i32() - base); return;
        case 10: w32(S.v + i32() - (P + 4)); return;
        case 14: return;
        case 15: w32(secRel() + i32()); return;
        case 17: for (const [k, sh] of [[0, 0], [4, 16]] as const) { const a0 = r16(c.off + k), b0 = r16(c.off + k + 2), h = (S.v >>> sh) & 0xffff; w16((a0 & 0xfbf0) | (h >>> 12) | ((h & 0x800) >>> 1), c.off + k); w16((b0 & 0x8f00) | ((h & 0x700) << 4) | (h & 0xff), c.off + k + 2); } return;
        case 18: { const u = r16(), l = r16(c.off + 2), v = d0 - P - 4; w16((u & 0xfbc0) | (((v >> 20) & 1) << 10) | ((v >> 12) & 0x3f)); w16((l & 0xd000) | (((v >> 18) & 1) << 13) | (((v >> 19) & 1) << 11) | ((v >> 1) & 0x7ff), c.off + 2); return; }
        case 20: case 21: { const u = r16(), l = r16(c.off + 2), v = d0 - P - 4, s = v < 0 ? 1 : 0; w16((u & 0xf800) | (s << 10) | ((v >> 12) & 0x3ff)); w16((l & 0xd000) | ((~(((v >> 23) & 1) ^ s) & 1) << 13) | ((~(((v >> 22) & 1) ^ s) & 1) << 11) | ((v >> 1) & 0x7ff), c.off + 2); return; }
        default: return bad();
      }
    }
    default: return bad();
  }
}
// ---------- Mach-O relocations ----------
function macho(o: Obj, r: ObjReloc, S: { v: number; name: string; ext: boolean }, c: any) {
  const { place: P, r32, w32, r64, w64, ptr, GOT, bad, sub, addend, sections } = c, i32 = () => r32() | 0, t = r.type, own = o.sections[r.sec];
  const target = !r.ext && r.sym > 0 ? sections[r.sym - 1] as ObjSection | undefined : undefined;
  /** Current address corresponding to an address of the original object. */
  const moved = (old: number) => { const s = target && old >= target.oldAddr && old <= target.oldAddr + target.size ? target : (sections as ObjSection[]).find((x) => x.size && old >= x.oldAddr && old < x.oldAddr + x.size) ?? target; return s ? old - s.oldAddr + s.addr : old; };
  const oldP = own.oldAddr + c.off;
  if (o.machine === 0x01000007) {
    switch (t) {
      case 0: { const a = r.len === 3 ? r64() : i32(); if (c.tls) { (r.len === 3 ? w64 : w32)(r.ext ? c.inBlock() + a : c.inBlock(a)); return; } if (sub !== null) { const v = (r.ext ? S.v + a : moved(a)) - sub; if (r.len === 3) w64(v); else w32(v); return; } const v = r.ext ? S.v + a : moved(a); if (r.len === 3) { w64(v); ptr(v); } else w32(v); return; }
      case 1: case 6: case 7: case 8: { const n = t === 6 ? 1 : t === 7 ? 2 : t === 8 ? 4 : 0; if (r.ext) w32(S.v + i32() - (P + 4)); else { const old = oldP + 4 + n + i32(); w32(moved(old) - (P + 4 + n)); } return; }
      case 2: if (r.ext) w32(S.v + i32() - (P + 4)); else w32(moved(oldP + 4 + i32()) - (P + 4)); return;
      case 3: case 4: w32(GOT() + i32() - (P + 4)); return;
      case 9: w32(c.TLV() + i32() - (P + 4)); return;
      default: return bad();
    }
  }
  if (o.machine === 0x0100000c) {
    switch (t) {
      case 0: { const a = r.len === 3 ? r64() : i32(); if (c.tls) { (r.len === 3 ? w64 : w32)(r.ext ? c.inBlock() + a : c.inBlock(a)); return; } const v0 = r.ext ? S.v + a : moved(a); if (sub !== null) { if (r.len === 3) w64(v0 - sub); else w32(v0 - sub); return; } if (r.len === 3) { w64(v0); ptr(v0); } else w32(v0); return; }
      case 2: arm64(283, S.v, addend, c, GOT, (x) => x - (x % 4096), bad); return;
      case 3: arm64(275, S.v, addend, c, GOT, (x) => x - (x % 4096), bad); return;
      case 4: { const w = r32(); if ((w & 0x1f000000) === 0x11000000) arm64(277, S.v, addend, c, GOT, (x) => x - (x % 4096), bad); else { const sz = (w & 0x04800000) >>> 0 === 0x04800000 ? 4 : w >>> 30; w32(((w & 0xffc003ff) | ((((S.v + addend) & 0xfff) >> sz) << 10)) >>> 0); } return; }
      case 5: arm64(275, GOT(), 0, c, GOT, (x) => x - (x % 4096), bad); return;
      case 6: w32(((r32() & 0xffc003ff) | (((GOT() & 0xfff) >> 3) << 10)) >>> 0); return;
      case 7: if (r.len === 3) { w64(GOT()); ptr(GOT()); } else w32(GOT() - P); return;
      case 8: arm64(275, c.TLV(), 0, c, GOT, (x) => x - (x % 4096), bad); return;
      case 9: w32(((r32() & 0xffc003ff) | (((c.TLV() & 0xfff) >> 3) << 10)) >>> 0); return;
      default: return bad();
    }
  }
  // i386 and 32-bit ARM: direct forms
  if (o.machine === 7) {
    if (t === 0) { if (r.pcrel) { if (r.ext) w32(S.v + i32() - (P + 4) + (own.oldAddr + c.off + 4)); else w32(moved(oldP + 4 + i32()) - (P + 4)); } else { const v = r.ext ? S.v + i32() : moved(i32()); w32(v); ptr(v); } return; }
    if ((t & 0x100) && (t & 15) === 0) { const v = moved(i32()); w32(v); ptr(v); return; }
    return bad();
  }
  if (o.machine === 12) {
    if (t === 0) { const v = r.ext ? S.v + i32() : moved(i32()); w32(v); ptr(v); return; }
    if (t === 5) { const w = r32(), a = ((w << 8) >> 8) * 4, v = (r.ext ? S.v : moved(oldP + 8 + a) - 8 + 8) - P - 8; w32((w & 0xff000000) | (((r.ext ? S.v + a - P : v) >> 2) & 0xffffff)); return; }
    return bad();
  }
  return bad();
}
