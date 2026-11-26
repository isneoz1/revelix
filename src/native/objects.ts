// Fichiers objets (ELF .o, COFF .obj, Mach-O .o) et bibliothèques statiques (.a, .lib, .rlib) :
// placement des sections, résolution des symboles entre objets et application des relocations,
// comme le ferait un éditeur de liens, pour que tout soit décompilable sans édition de liens.
import { Bin } from '../util/bin.ts';
import { parseElf, isElf } from '../formats/elf.ts';
import { isMacho } from '../formats/macho.ts';

export interface ObjSection { name: string; size: number; align: number; w: boolean; x: boolean; alloc: boolean; data: Uint8Array | null; fileOff: number; addr: number; oldAddr: number }
/** sec : indice de section, −1 externe, −2 absolu, −3 commun. */
export interface ObjSymbol { name: string; sec: number; value: number; size: number; func: boolean; local: boolean; section?: boolean; tls?: boolean }
export interface ObjReloc { sec: number; off: number; type: number; sym: number; addend: number | null; pcrel?: boolean; len?: number; ext?: boolean }
export interface Obj { name: string; kind: 'elf' | 'coff' | 'macho'; machine: number; bits: number; le: boolean; flags: number; entry: Uint8Array; base: number; sections: ObjSection[]; symbols: ObjSymbol[]; relocs: ObjReloc[] }

const view = (d: Uint8Array, o: number, n: number) => d.subarray(Math.min(d.length, Math.max(0, o)), Math.max(0, Math.min(d.length, o + n)));

// ---------- Lecture ----------
export function readElfObject(file: Uint8Array, name = ''): Obj {
  const e = parseElf(file, { entropies: false }), b = new Bin(file, e.le), P = e.is64 ? 8 : 4;
  const sections: ObjSection[] = e.sections.map((s) => ({ name: s.name, size: s.size, align: Math.max(1, s.align), w: !!(s.flags & 1), x: !!(s.flags & 4), alloc: !!(s.flags & 2) && s.size > 0, data: s.type === 8 ? null : view(file, s.off, s.size), fileOff: s.type === 8 ? -1 : s.off, addr: 0, oldAddr: 0 }));
  // Indices de section étendus (plus de 65 279 sections)
  const st = e.sections.find((s) => s.type === 2), xs = e.sections.find((s) => s.type === 18);
  const symbols: ObjSymbol[] = e.symbols.map((s, i) => { let x = s.shndx; if (x === 0xffff && xs && st) x = b.u32(xs.off + i * 4); return { name: s.name, sec: x === 0 ? -1 : x === 0xfff1 ? -2 : x === 0xfff2 ? -3 : x >= 0xff00 && x < 0xffff ? -2 : x, value: s.value, size: s.size, func: s.type === 2 || s.type === 10, local: s.bind === 0, section: s.type === 3, tls: s.type === 6 }; });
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
      relocs.push({ sec: r.info, off, type: ty, sym, addend: rela ? (e.is64 ? Number(b.i64(o + 16)) : b.i32(o + 8)) : null });
    }
  }
  return { name, kind: 'elf', machine: e.machine, bits: e.is64 ? 64 : 32, le: e.le, flags: e.flags, entry: file, base: 0, sections, symbols, relocs };
}
const COFF_MACHINES = new Set([0x8664, 0x14c, 0xaa64, 0x1c4, 0x1c0, 0x1c2, 0xa641, 0xa64e]);
export const isBigObj = (b: Uint8Array) => b.length > 56 && b[0] === 0 && b[1] === 0 && b[2] === 0xff && b[3] === 0xff && (b[4] | (b[5] << 8)) >= 2 && b[12] === 0xc7 && b[13] === 0xa1;
/** Objet d'import court (.lib de DLL) : il ne contient pas de code. */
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
    // Infos de débogage et directives : jamais chargées
    const alloc = rsize > 0 && !(chars & 0x00000a00) && !/^\.(debug|drectve|llvm|cormeta)/.test(n);
    sections.push({ name: n, size: rsize, align: al ? 1 << (al - 1) : 16, w: !!(chars & 0x80000000), x: !!(chars & 0x20000020), alloc, data: bss ? null : view(file, raw, rsize), fileOff: bss ? -1 : raw, addr: 0, oldAddr: 0 });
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
  // Symbole faible externe : sa valeur de repli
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
        sections.push({ name: `${seg}.${sn}`, size: sz, align: 1 << Math.min(al, 12), w: seg === '__DATA', x: !!(fl & 0x80000400), alloc: sz > 0 && !(fl & 0x02000000) && seg !== '__DWARF' && seg !== '__LLVM', data: bss ? null : view(file, off, sz), fileOff: bss ? -1 : off, addr: 0, oldAddr: addr });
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
  } catch { /* objet illisible */ }
  return null;
}
/** Membres d'une archive « ar » qui sont des objets. */
export function archiveObjects(file: Uint8Array): { name: string; data: Uint8Array }[] {
  const b = Buffer.from(file.buffer, file.byteOffset, file.length), out: { name: string; data: Uint8Array }[] = [];
  let names = '';
  for (let p = 8; p + 60 <= b.length;) {
    let nm = b.toString('latin1', p, p + 16).trimEnd();
    const size = Number(b.toString('latin1', p + 48, p + 58).trim());
    if (!Number.isFinite(size) || size < 0) break;
    let at = p + 60, n = size;
    if (nm === '//') names = b.toString('latin1', at, at + size);
    else if (nm.startsWith('#1/')) { const l = Number(nm.slice(3)); nm = b.toString('utf8', at, at + l).replace(/\0+$/, ''); at += l; n -= l; }
    else if (/^\/\d+$/.test(nm)) nm = names.slice(Number(nm.slice(1))).split(/\/?\n|\0/)[0];
    const d = file.subarray(at, at + n);
    if (d.length > 20 && (isElf(d) || isMachoObject(d) || isCoffObject(d)) && !isShortImport(d)) out.push({ name: nm.replace(/\/$/, ''), data: d });
    p += 60 + size + (size & 1);
  }
  return out;
}
export const isArchive = (b: Uint8Array) => b.length > 68 && Buffer.from(b.buffer, b.byteOffset, 8).toString('latin1') === '!<arch>\n';
/** Archive contenant au moins un objet natif (coûte une seule lecture d'en-tête par membre). */
export const isObjectArchive = (b: Uint8Array) => isArchive(b) && archiveObjects(b).some((m) => readObjectKind(m.data));
const readObjectKind = (d: Uint8Array) => (isElf(d) ? new Bin(d, d[5] !== 2).u16(16) === 1 : isMachoObject(d) || isCoffObject(d));

// ---------- Édition de liens ----------
export interface Linked {
  objs: Obj[]; segs: { name: string; start: number; end: number; data: Uint8Array; r: boolean; w: boolean; x: boolean; fileOff: number }[];
  syms: { addr: number; name: string; kind: 'func' | 'data' | 'import'; size: number; source: string }[];
  starts: { addr: number; end?: number; source: string }[]; imports: { name: string; lib: string; addr: number }[]; ptrs: Map<number, number>; thumb: Set<number>; exports: { name: string; addr: number }[];
  warnings: string[]; toc: number; gp: number;
}
export function linkObjects(objs: Obj[], base = 0x100000): Linked {
  const bits = objs[0].bits, le = objs[0].le, P = bits / 8, kind = objs[0].kind, machine = objs[0].machine;
  const L: Linked = { objs, segs: [], syms: [], starts: [], imports: [], ptrs: new Map(), thumb: new Set(), exports: [], warnings: [], toc: 0, gp: 0 };
  let at = base;
  const multi = objs.length > 1, isArm = kind === 'elf' && machine === 40;
  for (const o of objs) for (const s of o.sections) {
    if (!s.alloc) continue;
    const al = Math.max(16, s.align);
    at = Math.ceil(at / al) * al;
    s.addr = at;
    const data = s.data ? Uint8Array.from(s.data) : new Uint8Array(0);
    s.data = data;
    L.segs.push({ name: multi ? `${o.name}:${s.name}` : s.name, start: at, end: at + s.size, data, r: true, w: s.w, x: s.x, fileOff: s.fileOff >= 0 ? o.base + s.fileOff : -1 });
    at += s.size + 32;
  }
  // Symboles communs (non initialisés)
  at = Math.ceil((at + 0x1000) / 0x1000) * 0x1000;
  const common0 = at, global = new Map<string, number>();
  for (const o of objs) for (const s of o.symbols) if (s.sec === -3 && s.name && !global.has(s.name)) { global.set(s.name, at); L.syms.push({ addr: at, name: s.name, kind: 'data', size: s.size, source: 'commun' }); at += Math.ceil(Math.max(8, s.size) / 16) * 16; }
  if (at > common0) { L.segs.push({ name: '.common', start: common0, end: at, data: new Uint8Array(0), r: true, w: true, x: false, fileOff: -1 }); at = Math.ceil((at + 0x1000) / 0x1000) * 0x1000; }
  // Symboles définis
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
    const fn = s.func || (sec.x && !s.local && kind !== 'elf');
    L.syms.push({ addr: a, name: clean(s.name), kind: fn ? 'func' : 'data', size: s.size, source: 'symtab' });
    if (fn && sec.x) L.starts.push({ addr: a, end: s.size ? a + s.size : undefined, source: 'symbol' });
    if (!s.local) L.exports.push({ name: clean(s.name), addr: a });
  }
  // Externes : un emplacement fictif chacun ; GOT : un pointeur par symbole demandé
  const ext0 = at, extern = new Map<string, number>();
  const extAddr = (n: string) => { let a = extern.get(n); if (a === undefined) { a = ext0 + extern.size * 16; extern.set(n, a); } return a; };
  for (const o of objs) for (const s of o.symbols) if (s.sec === -1 && s.name && !global.has(s.name) && !/^(_GLOBAL_OFFSET_TABLE_|_gp_disp|__gnu_local_gp|\.TOC\.|_GP_DISP|__global_pointer\$|\$.*)$/.test(s.name)) extAddr(s.name);
  const got0 = Math.ceil((ext0 + (extern.size + 64) * 16 + 0x1000) / 0x1000) * 0x1000, got = new Map<string, number>();
  const gotSlot = (key: string, target: number, name?: string) => { let a = got.get(key); if (a === undefined) { a = got0 + got.size * P; got.set(key, a); if (name) L.imports.push({ name: clean(name), lib: '', addr: a }); L.ptrs.set(a, target); } return a; };
  L.toc = got0 + 0x8000; L.gp = got0 + 0x7ff0;
  const special = (n: string, P_: number): number | undefined => (n === '_GLOBAL_OFFSET_TABLE_' ? got0 : n === '.TOC.' ? L.toc : n === '_gp_disp' ? L.gp - P_ : n === '__gnu_local_gp' ? L.gp : n === '__global_pointer$' ? got0 + 0x800 : undefined);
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
      // __imp_X : emplacement d'import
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
      const S = resolve(r.sym, place);
      const ptr = (t: number) => { if (t > 0) L.ptrs.set(place, isArm && t & 1 ? (L.thumb.add(t - 1), t - 1) : t); };
      const GOT = (plus = 0) => gotSlot(S.key + (plus ? `+${plus}` : ''), S.v + plus, S.ext && !plus ? S.name : undefined);
      try {
        if (o.kind === 'elf') elf(o, r, S, { place, off, r16, r32, w16, w32, r64, w64, ptr, GOT, got0, bad, d, hi, ri, L, le, room, resolve });
        else if (o.kind === 'coff') coff(o, r, S, { place, off, r16, r32, w16, w32, r64, w64, ptr, bad, base, L });
        else {
          // Mach-O
          if (r.type === (machine === 0x0100000c ? 10 : -1)) { addend = (r.sym << 8) >> 8; continue; }
          const isSub = machine === 0x01000007 ? r.type === 5 : machine === 0x0100000c ? r.type === 1 : false;
          const val = r.ext ? S.v : 0;
          if (isSub) { sub = { v: val, key: off }; continue; }
          macho(o, r, S, { place, off, r32, w32, r64, w64, ptr, GOT, bad, d, sub: sub && sub.key === off ? sub.v : null, addend, sections: o.sections, L });
          sub = null; addend = 0;
        }
      } catch { bad(); }
    }
  }
  // Segments fictifs
  const extEnd = ext0 + Math.max(1, extern.size) * 16;
  L.segs.push({ name: '.extern', start: ext0, end: extEnd, data: new Uint8Array(0), r: true, w: false, x: true, fileOff: -1 });
  const named = new Set(L.imports.map((m) => m.name));
  for (const [n, a] of extern) { L.syms.push({ addr: a, name: clean(n), kind: 'import', size: 0, source: 'extern' }); if (!named.has(clean(n))) L.imports.push({ name: clean(n), lib: '', addr: 0 }); }
  if (got.size) {
    const data = new Uint8Array(got.size * P), dv = new DataView(data.buffer);
    for (const a of got.values()) { const t = L.ptrs.get(a)!; if (P === 8) dv.setBigUint64(a - got0, BigInt(t), le); else dv.setUint32(a - got0, t >>> 0, le); }
    L.segs.push({ name: '.got', start: got0, end: got0 + data.length, data, r: true, w: false, x: false, fileOff: -1 });
    for (const m of L.imports) if (m.addr) L.ptrs.delete(m.addr);
  }
  if (stat.bad.size) L.warnings.push(`relocations non appliquées : ${[...stat.bad].map(([k, n]) => `${k} ×${n}`).slice(0, 8).join(', ')}`);
  return L;
}

// ---------- Relocations ELF ----------
function elf(o: Obj, r: ObjReloc, S: { v: number; name: string; ext: boolean; key: string }, c: any) {
  const { place: P, r16, r32, w16, w32, r64, w64, ptr, GOT, got0, bad, hi, L } = c, t = r.type;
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
        case 19: case 20: case 22: w32(S.v + a - P); return;
        case 17: case 18: w64(S.v + A(r64)); return;
        case 21: case 23: w32(a); return;
        case 24: w64(S.v + A(r64) - P); return;
        case 25: w64(S.v + A(r64) - got0); return;
        case 26: w32(got0 + a - P); return;
        case 29: w64(got0 + A(r64) - P); return;
        case 32: case 33: return;
        case 34: case 35: return;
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
        // GOT32X sans registre de base : adresse absolue de l'emplacement
        case 43: { const mod = c.d.getUint8(Math.max(0, c.off - 1)); w32((mod & 0xc7) === 5 ? GOT() + a : GOT() - got0 + a); return; }
        case 9: w32(S.v + a - got0); return;
        case 10: w32(got0 + a - P); return;
        case 20: w16(S.v + A(() => r16())); return;
        case 21: w16(S.v + A(() => r16()) - P); return;
        case 22: c.d.setUint8(c.off, (S.v + A(() => c.d.getUint8(c.off))) & 255); return;
        case 23: c.d.setUint8(c.off, (S.v + A(() => c.d.getUint8(c.off)) - P) & 255); return;
        case 14: case 17: case 32: case 34: w32(a); return;
        case 15: case 16: case 18: case 19: w32(S.v + a); return;
        default: return bad();
      }
    }
    case 183: return arm64(t, S.v, A(() => (t === 257 ? r64() : t === 258 || t === 261 ? i32() : 0)), c, () => GOT(), page, bad);
    case 40: { // ARM : additions en place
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
          if (t === 10 && !thumbBit && !S.ext) { low &= ~0x1000; v = dest + a - (P - (P & 2)); } // BL → BLX vers du code ARM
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
        case 104: case 105: case 106: case 107: case 108: w32(A(i32)); return;
        default: return bad();
      }
    }
    case 243: { // RISC-V
      const a = r.addend ?? 0, v = S.v + a;
      const uType = (x: number) => w32((r32() & 0xfff) | ((x + 0x800) & 0xfffff000)), iType = (x: number) => w32((r32() & 0xfffff) | ((x & 0xfff) << 20)), sType = (x: number) => w32((r32() & 0x1fff07f) | ((x & 0xfe0) << 20) | ((x & 0x1f) << 7));
      const big = (f: (x: bigint) => bigint) => { if (c.room >= 8) c.d.setBigUint64(c.off, BigInt.asUintN(64, f(c.d.getBigUint64(c.off, true))), true); };
      switch (t) {
        case 0: case 43: case 51: case 58: return;
        case 1: w32(v); if (o.bits === 32) ptr(v); return;
        case 2: w64(v); ptr(v); return;
        case 16: { const x = v - P; w32((r32() & 0x1fff07f) | ((x & 0x1000) << 19) | ((x & 0x7e0) << 20) | ((x & 0x1e) << 7) | ((x & 0x800) >> 4)); return; }
        case 17: { const x = v - P; w32((r32() & 0xfff) | ((x & 0x100000) << 11) | (x & 0xff000) | ((x & 0x800) << 9) | ((x & 0x7fe) << 20)); return; }
        case 18: case 19: { const x = v - P; w32((r32() & 0xfff) | ((x + 0x800) & 0xfffff000)); w32((r32(c.off + 4) & 0xfffff) | ((x & 0xfff) << 20), c.off + 4); return; }
        case 20: case 21: case 22: { const x = GOT() + a - P; hi.set(P, x); uType(x); return; }
        case 23: { const x = v - P; hi.set(P, x); uType(x); return; }
        case 24: case 25: { const x = hi.get(S.v); if (x === undefined) { // étiquette d'un auipc pas encore traité
            const q = o.relocs.find((k) => k.sec === o.symbols[r.sym]?.sec && k.off === o.symbols[r.sym].value && (k.type === 20 || k.type === 23 || k.type === 21 || k.type === 22));
            if (!q) return bad();
            const z = c.resolve(q.sym, S.v), y = z.v + (q.addend ?? 0) - S.v;
            if (t === 24) iType(y); else sType(y);
            return; }
          if (t === 24) iType(x); else sType(x); return; }
        case 26: uType(v); return;
        case 27: iType(v); return;
        case 28: sType(v); return;
        case 29: uType(a); return;
        case 30: iType(a); return;
        case 31: sType(a); return;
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
        case 57: w32(v - P); return;
        default: return bad();
      }
    }
    case 8: { // MIPS
      const one = (ty: number) => {
        const lo16 = () => (r32() << 16) >> 16;
        switch (ty) {
          case 0: case 37: return;
          case 2: { const v = S.v + A(i32); w32(v); ptr(v); return; }
          case 18: { const v = S.v + A(r64); w64(v); ptr(v); return; }
          case 4: { const a = r.addend ?? (r32() & 0x3ffffff) << 2; w32((r32() & 0xfc000000) | (((S.v + a) >>> 2) & 0x3ffffff)); return; }
          case 5: { // HI16 : l'addend complet attend le LO16 qui suit
            let lo: ObjReloc | undefined; const sec = o.sections[r.sec];
            if (r.addend === null) for (let i = c.ri + 1; i < Math.min(o.relocs.length, c.ri + 4000); i++) { const k = o.relocs[i]; if (k.type === 6 && k.sym === r.sym && k.sec === r.sec) { lo = k; break; } }
            const al = lo ? (new DataView(sec.data!.buffer, sec.data!.byteOffset, sec.data!.length).getUint32(lo.off, o.le) << 16) >> 16 : 0;
            const a = r.addend ?? (r32() << 16) + al, v = S.v + a + (S.name === '_gp_disp' ? 0 : 0);
            w32((r32() & 0xffff0000) | (((v + 0x8000) >>> 16) & 0xffff));
            return;
          }
          case 6: { const a = r.addend ?? lo16(), v = S.name === '_gp_disp' ? L.gp - P + 4 + a : S.v + a; w32((r32() & 0xffff0000) | (v & 0xffff)); return; }
          case 7: w32((r32() & 0xffff0000) | ((S.v + (r.addend ?? lo16()) - L.gp) & 0xffff)); return;
          case 9: case 11: case 19: case 20: w32((r32() & 0xffff0000) | ((GOT(S.ext ? 0 : 0) - L.gp) & 0xffff)); return;
          case 21: w32((r32() & 0xffff0000) | ((r.addend ?? 0) & 0xffff)); return;
          case 10: w32((r32() & 0xffff0000) | (((S.v + (r.addend ?? lo16() << 2) - P) >> 2) & 0xffff)); return;
          case 12: w32(S.v + A(i32) - L.gp); return;
          case 24: case 23: case 28: case 29: return;
          default: return bad();
        }
      };
      one(t & 0xff);
      return;
    }
    case 21: case 20: { // PowerPC
      const a = r.addend ?? 0, v = S.v + a, at = c.off & ~3, ha = (x: number) => ((x + 0x8000) >> 16) & 0xffff, half = (x: number) => w16(x & 0xffff), ds = (x: number) => w16((r16() & 3) | (x & 0xfffc));
      void at;
      switch (t) {
        case 0: return;
        case 1: w32(v); if (o.machine === 20) ptr(v); return;
        case 38: w64(v); ptr(v); return;
        case 3: case 4: half(v); return;
        case 5: half(v >> 16); return;
        case 6: half(ha(v)); return;
        case 10: case 18: { const x = v - P; w32((r32() & 0xfc000003) | (x & 0x3fffffc)); return; }
        case 11: { const x = v - P; w32((r32() & 0xffff0003) | (x & 0xfffc)); return; }
        case 26: w32(v - P); return;
        case 44: w64(v - P); return;
        case 47: case 48: half(v - L.toc); return;
        case 49: half((v - L.toc) >> 16); return;
        case 50: half(ha(v - L.toc)); return;
        case 63: case 64: ds(v - L.toc); return;
        case 56: case 57: ds(v); return;
        case 51: w64(L.toc); return;
        case 249: half(v - P); return;
        case 250: half(v - P); return;
        case 251: half((v - P) >> 16); return;
        case 252: half(ha(v - P)); return;
        case 14: case 15: half(GOT() - L.toc); return;
        case 16: half((GOT() - L.toc) >> 16); return;
        case 17: half(ha(GOT() - L.toc)); return;
        case 58: case 59: ds(GOT() - L.toc); return;
        case 116: w32((r32() & 0xfc000003) | ((v - P) & 0x3fffffc)); return;
        case 67: case 118: case 107: case 108: return;
        default: if (t >= 67 && t <= 106) return; return bad();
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
        case 76: im12(GOT()); return;
        case 99: w32(v - P); return;
        case 110: { const x = v - P, h = Math.floor((x + 0x20000) / 0x40000), l = (x - h * 0x40000) >> 2; w32((r32() & 0xfe00001f) | ((h & 0xfffff) << 5)); w32((r32(c.off + 4) & 0xfc0003ff) | ((l & 0xffff) << 10), c.off + 4); return; }
        case 103: case 105: im20(v >> 12); return;
        case 104: case 106: im12(v); return;
        default: if (t >= 73 && t <= 98) return; return bad();
      }
    }
    case 2: case 18: case 43: { // SPARC
      const v = S.v + A(() => 0);
      switch (t) {
        case 0: return;
        case 3: case 23: w32(v); if (o.bits === 32) ptr(v); return;
        case 32: case 54: w64(v); ptr(v); return;
        case 6: w32(v - P); return;
        case 7: case 18: w32((r32() & 0xc0000000) | (((v - P) >> 2) & 0x3fffffff)); return;
        case 8: w32((r32() & 0xffc00000) | (((v - P) >> 2) & 0x3fffff)); return;
        case 9: w32((r32() & 0xffc00000) | ((v >>> 10) & 0x3fffff)); return;
        case 11: w32((r32() & 0xffffe000) | (v & 0x1fff)); return;
        case 12: w32((r32() & 0xfffffc00) | (v & 0x3ff)); return;
        case 13: w32((r32() & 0xfffffc00) | (GOT() & 0x3ff)); return;
        case 15: w32((r32() & 0xffc00000) | ((GOT() >>> 10) & 0x3fffff)); return;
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
      const a = r.addend ?? 0;
      switch (t) { case 0: return; case 1: w32(S.v + a); ptr(S.v + a); return; case 2: w16(S.v + a); return; case 4: case 13: w32(S.v + a - P); return; case 5: case 14: w16(S.v + a - P); return; case 6: c.d.setUint8(c.off, (S.v + a - P) & 255); return; default: return bad(); }
    }
    case 42: { const a = A(i32); switch (t) { case 0: case 128: case 129: case 130: case 131: return; case 1: w32(S.v + a); ptr(S.v + a); return; case 2: w32(S.v + a - P); return; default: return bad(); } } // SuperH
    default: { // Autres : seules les adresses absolues sont sûres
      if (r.addend !== null && t === 1 && o.bits === 32) { w32(S.v + r.addend); ptr(S.v + r.addend); return; }
      return bad();
    }
  }
}
function arm64(t: number, S: number, A: number, c: any, GOT: () => number, page: (x: number) => number, bad: () => void) {
  const { place: P, r32, w32, w16, w64, ptr } = c, v = S + A;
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
    case 549: case 550: case 551: case 552: return;
    default: if (t >= 512 && t <= 573) { if (t === 541 || t === 562 || t === 513) adrp(S); return; } return bad();
  }
}
// ---------- Relocations COFF ----------
function coff(o: Obj, r: ObjReloc, S: { v: number; name: string }, c: any) {
  const { place: P, r16, r32, w16, w32, r64, w64, ptr, bad, base, L } = c, i32 = () => r32() | 0, t = r.type;
  const secRel = () => { const s = o.symbols[r.sym], sec = s && s.sec >= 0 ? o.sections[s.sec] : undefined; return sec ? S.v - sec.addr : 0; };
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
// ---------- Relocations Mach-O ----------
function macho(o: Obj, r: ObjReloc, S: { v: number; name: string; ext: boolean }, c: any) {
  const { place: P, r32, w32, r64, w64, ptr, GOT, bad, sub, addend, sections } = c, i32 = () => r32() | 0, t = r.type, own = o.sections[r.sec];
  const target = !r.ext && r.sym > 0 ? sections[r.sym - 1] as ObjSection | undefined : undefined;
  /** Adresse actuelle correspondant à une adresse de l'objet d'origine. */
  const moved = (old: number) => { const s = target && old >= target.oldAddr && old <= target.oldAddr + target.size ? target : (sections as ObjSection[]).find((x) => x.size && old >= x.oldAddr && old < x.oldAddr + x.size) ?? target; return s ? old - s.oldAddr + s.addr : old; };
  const oldP = own.oldAddr + c.off;
  if (o.machine === 0x01000007) {
    switch (t) {
      case 0: { const a = r.len === 3 ? r64() : i32(); if (sub !== null) { const v = (r.ext ? S.v + a : moved(a)) - sub; if (r.len === 3) w64(v); else w32(v); return; } const v = r.ext ? S.v + a : moved(a); if (r.len === 3) { w64(v); ptr(v); } else w32(v); return; }
      case 1: case 6: case 7: case 8: { const n = t === 6 ? 1 : t === 7 ? 2 : t === 8 ? 4 : 0; if (r.ext) w32(S.v + i32() - (P + 4)); else { const old = oldP + 4 + n + i32(); w32(moved(old) - (P + 4 + n)); } return; }
      case 2: if (r.ext) w32(S.v + i32() - (P + 4)); else w32(moved(oldP + 4 + i32()) - (P + 4)); return;
      case 3: case 4: w32(GOT() + i32() - (P + 4)); return;
      case 9: w32(S.v + i32() - (P + 4)); return;
      default: return bad();
    }
  }
  if (o.machine === 0x0100000c) {
    switch (t) {
      case 0: { const a = r.len === 3 ? r64() : i32(); const v0 = r.ext ? S.v + a : moved(a); if (sub !== null) { if (r.len === 3) w64(v0 - sub); else w32(v0 - sub); return; } if (r.len === 3) { w64(v0); ptr(v0); } else w32(v0); return; }
      case 2: arm64(283, S.v, addend, c, GOT, (x) => x - (x % 4096), bad); return;
      case 3: arm64(275, S.v, addend, c, GOT, (x) => x - (x % 4096), bad); return;
      case 4: { const w = r32(); if ((w & 0x1f000000) === 0x11000000) arm64(277, S.v, addend, c, GOT, (x) => x - (x % 4096), bad); else { const sz = (w & 0x04800000) >>> 0 === 0x04800000 ? 4 : w >>> 30; w32(((w & 0xffc003ff) | ((((S.v + addend) & 0xfff) >> sz) << 10)) >>> 0); } return; }
      case 5: arm64(275, GOT(), 0, c, GOT, (x) => x - (x % 4096), bad); return;
      case 6: w32(((r32() & 0xffc003ff) | (((GOT() & 0xfff) >> 3) << 10)) >>> 0); return;
      case 7: if (r.len === 3) { w64(GOT()); ptr(GOT()); } else w32(GOT() - P); return;
      case 8: arm64(275, S.v, 0, c, GOT, (x) => x - (x % 4096), bad); return;
      case 9: { const w = r32(); if ((w & 0x1f000000) === 0x11000000) arm64(277, S.v, 0, c, GOT, (x) => x - (x % 4096), bad); else w32(((w & 0xffc003ff) | (((S.v & 0xfff) >> 3) << 10)) >>> 0); return; }
      default: return bad();
    }
  }
  // i386 et ARM 32 bits : formes directes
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
