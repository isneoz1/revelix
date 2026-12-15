// PDB files (MSF 7.0): identity, types (TPI), modules, functions, variables, lines.
import { Bin } from '../util/bin.ts';
import { plural } from '../util/cut.ts';
import { matchAt } from '../util/scan.ts';

/**
 * What n.match(/^(.*) (\[[^\]]*\](?: \[[^\]]*\])*)$/) gives, in linear time: the last space, before the first line
 * break, after which come only bracket groups joined by single spaces up to the end.
 */
export function arraySuffix(n: string): RegExpMatchArray | null {
  const len = n.length;
  if (n[len - 1] !== ']') return null;
  // ok[e]: from the "]" at e, the text ends, or goes on with " [" and a group whose own "]" is ok
  const ok = new Uint8Array(len);
  for (let e = len - 1, next = -1; e >= 0; e--) if (n[e] === ']') { ok[e] = e === len - 1 || (n[e + 1] === ' ' && n[e + 2] === '[' && next >= 0 && ok[next] === 1) ? 1 : 0; next = e; }
  const lb = n.search(/(?!.)[\s\S]/), stop = lb < 0 ? len : lb;
  for (let s = len - 2, close = -1; s >= 0; s--) {
    if (n[s + 2] === ']') close = s + 2;
    if (s < stop && n[s] === ' ' && n[s + 1] === '[' && close >= 0 && ok[close] === 1) return matchAt(n, 0, n, n.slice(0, s), n.slice(s + 1));
  }
  return null;
}

const BASIC: Record<number, [string, number]> = { 0x00: ['void', 0], 0x03: ['void', 0], 0x08: ['HRESULT', 4], 0x10: ['char', 1], 0x20: ['unsigned char', 1], 0x68: ['signed char', 1], 0x69: ['unsigned char', 1], 0x70: ['char', 1], 0x71: ['wchar_t', 2], 0x7a: ['char16_t', 2], 0x7b: ['char32_t', 4], 0x7c: ['char', 1], 0x11: ['short', 2], 0x21: ['unsigned short', 2], 0x72: ['short', 2], 0x73: ['unsigned short', 2], 0x12: ['long', 4], 0x22: ['unsigned long', 4], 0x74: ['int', 4], 0x75: ['unsigned int', 4], 0x13: ['long long', 8], 0x23: ['unsigned long long', 8], 0x76: ['long long', 8], 0x77: ['unsigned long long', 8], 0x14: ['__int128', 16], 0x24: ['unsigned __int128', 16], 0x40: ['float', 4], 0x41: ['double', 8], 0x42: ['long double', 10], 0x46: ['half', 2], 0x30: ['bool', 1], 0x31: ['short', 2], 0x32: ['int', 4], 0x33: ['long long', 8] };

export interface PdbFunc { rva: number; size: number; name: string; type: number; module: string; global: boolean; decl?: string; locals?: { name: string; type: string; where: string }[] }
export interface PdbData { rva: number; name: string; type: number; global: boolean }
export interface PdbPublic { rva: number; name: string; func: boolean }
export interface PdbType { id: number; kind: string; name: string; size: number; text: string; fwd: boolean }
interface Member { off: number; type: number; name: string; bit?: [number, number] }

export const isPdb = (b: Uint8Array) => Buffer.from(b.buffer, b.byteOffset, Math.min(b.length, 32)).toString('latin1').startsWith('Microsoft C/C++ MSF 7.00\r\n');

export class Pdb {
  readonly b: Bin; readonly guid: string; readonly age: number; readonly signature: number; readonly machine: number; readonly streams: Buffer[] = []; readonly warnings: string[] = [];
  readonly sections: { name: string; rva: number; size: number }[] = [];
  readonly modules: { name: string; obj: string; stream: number; symSize: number; c11: number; c13: number; files: number }[] = [];
  readonly publics: PdbPublic[] = []; #funcs?: PdbFunc[]; #data?: PdbData[];
  #tpi!: Bin; #tOff: Uint32Array = new Uint32Array(0); #tMin = 0x1000; #ps = 8; #names!: Bin; #byName?: Map<string, number>;
  constructor(buf: Buffer) {
    if (!isPdb(buf)) throw new Error('This is not a PDB (MSF 7.0).');
    const b = (this.b = new Bin(buf)), bs = b.u32(32), nDir = b.u32(44), dirMap = b.u32(52);
    if (bs < 512 || bs > 65536) throw new Error('Invalid PDB block size.');
    const blocks = (n: number, at: (i: number) => number) => Buffer.concat(Array.from({ length: Math.ceil(n / bs) }, (_, i) => b.slice(at(i) * bs, Math.min(bs, n - i * bs))), n);
    const dir = new Bin(blocks(nDir, (i) => b.u32(dirMap * bs + i * 4)));
    const ns = dir.u32(0), sizes = Array.from({ length: ns }, (_, i) => dir.u32(4 + i * 4));
    let p = 4 + ns * 4;
    for (const s of sizes) { const n = s === 0xffffffff ? 0 : s, k = Math.ceil(n / bs), at = p; this.streams.push(n ? blocks(n, (i) => dir.u32(at + i * 4)) : Buffer.alloc(0)); p += k * 4; }
    const info = new Bin(this.streams[1] ?? Buffer.alloc(0));
    this.signature = info.u32(4); this.age = info.u32(8); this.guid = info.guid(12);
    // Stream name table → /names
    const strLen = info.u32(28), strs = 32, h = strs + strLen, cap = info.u32(h + 4), pw = info.u32(h + 8);
    let q = h + 12 + pw * 4;
    const dw = info.u32(q);
    q += 4 + dw * 4;
    let namesStream = -1;
    for (let i = 0, n = info.u32(h); i < n && q + 8 <= info.length; i++, q += 8) if (info.cstr(strs + info.u32(q)) === '/names') namesStream = info.u32(q + 4);
    void cap;
    this.#names = new Bin(namesStream > 0 ? this.streams[namesStream] : Buffer.alloc(12));
    // DBI
    const d = new Bin(this.streams[3] ?? Buffer.alloc(64));
    const symRec = d.u16(20), modSz = d.i32(24), scSz = d.i32(28), smSz = d.i32(32), srcSz = d.i32(36), tsSz = d.i32(40), dbgSz = d.i32(48), ecSz = d.i32(52);
    this.machine = d.u16(58);
    this.#ps = this.machine === 0x14c || this.machine === 0x1c4 ? 4 : 8;
    for (let o = 64; o < 64 + modSz;) { const name = d.cstr(o + 64, 4096, 'utf8'), n2 = o + 64 + Buffer.byteLength(name) + 1, obj = d.cstr(n2, 4096, 'utf8'); this.modules.push({ name, obj, stream: d.u16(o + 34), symSize: d.u32(o + 36), c11: d.u32(o + 40), c13: d.u32(o + 44), files: d.u16(o + 48) }); o = (n2 + Buffer.byteLength(obj) + 1 + 3) & ~3; }
    const dbg = 64 + modSz + scSz + smSz + srcSz + tsSz + ecSz;
    const secStream = dbgSz >= 12 ? d.u16(dbg + 10) : 0xffff;
    if (secStream !== 0xffff && this.streams[secStream]) { const s = new Bin(this.streams[secStream]); for (let o = 0; o + 40 <= s.length; o += 40) this.sections.push({ name: s.fixstr(o, 8), size: s.u32(o + 8), rva: s.u32(o + 12) }); }
    // Types
    const t = (this.#tpi = new Bin(this.streams[2] ?? Buffer.alloc(56)));
    const hdr = t.u32(4), min = t.u32(8), max = t.u32(12);
    this.#tMin = min;
    this.#tOff = new Uint32Array(Math.max(0, Math.min(max - min, 20_000_000)));
    for (let o = hdr, i = 0; i < this.#tOff.length && o + 4 <= t.length; i++) { this.#tOff[i] = o; o += t.u16(o) + 2; }
    // Publics
    const sr = this.streams[symRec];
    if (sr) this.#records(new Bin(sr), 0, sr.length, (k, s, o, n) => { if (k === 0x110e) { const rva = this.#rva(s.u16(o + 8), s.u32(o + 4)); if (rva) this.publics.push({ rva, name: s.cstr(o + 10, n, 'utf8'), func: !!(s.u32(o) & 2) }); } });
    this.symRec = symRec;
  }
  readonly symRec: number;
  #rva(seg: number, off: number): number { const s = this.sections[seg - 1]; return s ? s.rva + off : 0; }
  #records(s: Bin, at: number, end: number, f: (kind: number, s: Bin, o: number, n: number) => void) { for (let o = at; o + 4 <= end;) { const n = s.u16(o); if (n < 2) break; f(s.u16(o + 2), s, o + 4, n - 2); o += n + 2; } }
  name(off: number): string { return this.#names.length > 12 ? this.#names.cstr(12 + off, 4096, 'utf8') : ''; }

  // ---------- Types ----------
  get typeCount() { return this.#tOff.length; }
  #t(id: number): [number, number, number] | null { const i = id - this.#tMin; if (i < 0 || i >= this.#tOff.length) return null; const o = this.#tOff[i]; return [this.#tpi.u16(o + 2), o + 4, o + 2 + this.#tpi.u16(o)]; }
  #num(o: number): [number, number] { const t = this.#tpi, k = t.u16(o); if (k < 0x8000) return [k, o + 2]; switch (k) { case 0x8000: return [t.i8(o + 2), o + 3]; case 0x8001: return [t.i16(o + 2), o + 4]; case 0x8002: return [t.u16(o + 2), o + 4]; case 0x8003: return [t.i32(o + 2), o + 6]; case 0x8004: return [t.u32(o + 2), o + 6]; case 0x8009: case 0x800a: return [t.n64(o + 2), o + 10]; default: return [0, o + 2]; } }
  typeName(id: number, depth = 0): string {
    if (id < this.#tMin) { const m = (id >> 8) & 15, b = BASIC[id & 0xff]?.[0] ?? (id ? `t_${id.toString(16)}` : 'void'); return m ? `${b} *` : b; }
    const r = this.#t(id), t = this.#tpi;
    if (!r || depth > 12) return `t_${id.toString(16)}`;
    const [k, o] = r;
    switch (k) {
      case 0x1001: { const m = t.u16(o + 4); return `${m & 1 ? 'const ' : ''}${m & 2 ? 'volatile ' : ''}${this.typeName(t.u32(o), depth + 1)}`; }
      case 0x1002: { const a = t.u32(o + 4), mode = (a >> 5) & 7, u = t.u32(o), ur = this.#t(u); if (ur && ur[0] === 0x1008) return this.proc(u, '(*)', depth + 1); return `${this.typeName(u, depth + 1)} ${mode === 1 ? '&' : mode === 4 ? '&&' : '*'}${a & 0x400 ? ' const' : ''}`; }
      case 0x1008: return this.proc(id, '', depth + 1);
      case 0x1009: return this.mproc(id, '', depth + 1);
      case 0x1503: { const el = t.u32(o), [n] = this.#num(o + 8), es = this.size(el); return `${this.typeName(el, depth + 1)} [${es ? n / es : n}]`; }
      case 0x1504: case 0x1505: case 0x1519: { const [, e] = this.#num(o + 16); return t.cstr(e, 4096, 'utf8'); }
      case 0x1506: { const [, e] = this.#num(o + 8); return t.cstr(e, 4096, 'utf8'); }
      case 0x1507: return t.cstr(o + 12, 4096, 'utf8');
      case 0x1205: return this.typeName(t.u32(o), depth + 1);
      case 0x1201: return 'list';
      default: return `t_${id.toString(16)}`;
    }
  }
  size(id: number, depth = 0): number {
    if (id < this.#tMin) { const m = (id >> 8) & 15; return m ? (m === 6 ? 8 : 4) : BASIC[id & 0xff]?.[1] ?? 0; }
    const r = this.#t(id), t = this.#tpi;
    if (!r || depth > 12) return 0;
    const [k, o] = r;
    if (k === 0x1001) return this.size(t.u32(o), depth + 1);
    if (k === 0x1002) return (t.u32(o + 4) >> 13) & 63 || this.#ps;
    if (k === 0x1503) return this.#num(o + 8)[0];
    if (k === 0x1504 || k === 0x1505 || k === 0x1519) { if (t.u16(o + 2) & 0x80) { const n = this.find(this.typeName(id)); return n && n !== id ? this.size(n, depth + 1) : 0; } return this.#num(o + 16)[0]; }
    if (k === 0x1506) { if (t.u16(o + 2) & 0x80) { const n = this.find(this.typeName(id)); return n && n !== id ? this.size(n, depth + 1) : 0; } return this.#num(o + 8)[0]; }
    if (k === 0x1507) return this.size(t.u32(o + 4), depth + 1);
    if (k === 0x1205) return this.size(t.u32(o), depth + 1);
    return 0;
  }
  args(id: number): number[] { const r = this.#t(id); if (!r || r[0] !== 0x1201) return []; const n = this.#tpi.u32(r[1]); return Array.from({ length: Math.min(n, 200) }, (_, i) => this.#tpi.u32(r[1] + 4 + i * 4)); }
  proc(id: number, name: string, depth = 0, names: string[] = []): string { const r = this.#t(id); if (!r) return `void ${name}()`; if (r[0] === 0x1009) return this.mproc(id, name, depth, names); const o = r[1], t = this.#tpi, a = this.args(t.u32(o + 8)); return `${this.typeName(t.u32(o), depth + 1)} ${name}(${a.map((x, i) => (x === 0 ? '...' : this.typeName(x, depth + 1) + (names[i] ? ` ${names[i]}` : ''))).join(', ') || 'void'})`; }
  mproc(id: number, name: string, depth = 0, names: string[] = []): string { const r = this.#t(id)!, o = r[1], t = this.#tpi, a = this.args(t.u32(o + 16)), th = t.u32(o + 8); const l = a.map((x, i) => (x === 0 ? '...' : this.typeName(x, depth + 1) + (names[i + (th ? 1 : 0)] ? ` ${names[i + (th ? 1 : 0)]}` : ''))); if (th) l.unshift(`${this.typeName(th, depth + 1)} this`); return `${this.typeName(t.u32(o), depth + 1)} ${name}(${l.join(', ') || 'void'})`; }
  #fields(id: number, out: { members: Member[]; statics: string[]; bases: string[]; methods: string[]; enums: [string, number][]; nested: string[] }, depth = 0) {
    const r = this.#t(id), t = this.#tpi;
    if (!r || r[0] !== 0x1203 || depth > 30) return;
    for (let o = r[1]; o + 2 < r[2];) {
      if (t.u8(o) >= 0xf0) { o += t.u8(o) & 15 || 1; continue; }
      const k = t.u16(o);
      const str = (x: number): [string, number] => { const s = t.cstr(x, 4096, 'utf8'); return [s, x + Buffer.byteLength(s) + 1]; };
      if (k === 0x150d) { const ty = t.u32(o + 4), [off, e] = this.#num(o + 8), [n, z] = str(e), br = this.#t(ty); if (br && br[0] === 0x1205) out.members.push({ off, type: t.u32(br[1]), name: n, bit: [t.u8(br[1] + 5), t.u8(br[1] + 4)] }); else out.members.push({ off, type: ty, name: n }); o = z; }
      else if (k === 0x150e) { const [n, z] = str(o + 8); out.statics.push(`static ${this.typeName(t.u32(o + 4))} ${n}`); o = z; }
      else if (k === 0x1502) { const [v, e] = this.#num(o + 4), [n, z] = str(e); out.enums.push([n, v]); o = z; }
      else if (k === 0x1511) { const at = t.u16(o + 2), intro = ((at >> 2) & 7) === 4 || ((at >> 2) & 7) === 6, [n, z] = str(o + 8 + (intro ? 4 : 0)); out.methods.push(`${((at >> 2) & 7) === 1 || intro ? 'virtual ' : ((at >> 2) & 7) === 2 ? 'static ' : ''}${this.proc(t.u32(o + 4), n)}`); o = z; }
      else if (k === 0x150f) { const [n, z] = str(o + 8); out.methods.push(`${n} (${t.u16(o + 2)} overloads)`); o = z; }
      else if (k === 0x1510) { const [n, z] = str(o + 8); out.nested.push(n); o = z; }
      else if (k === 0x1400) { const [off, e] = this.#num(o + 8); out.bases.push(`${this.typeName(t.u32(o + 4))}${off ? ` (+0x${off.toString(16)})` : ''}`); out.members.push({ off, type: t.u32(o + 4), name: `base_${this.typeName(t.u32(o + 4)).replace(/\W+/g, '_')}` }); o = e; }
      else if (k === 0x1401 || k === 0x1402) { out.bases.push(`virtual ${this.typeName(t.u32(o + 4))}`); const [, e] = this.#num(o + 12), [, z] = this.#num(e); o = z; }
      else if (k === 0x1409) { out.members.push({ off: 0, type: 0x603, name: '__vfptr' }); o += 8; }
      else if (k === 0x1404) { this.#fields(t.u32(o + 4), out, depth + 1); o += 8; }
      else return;
    }
  }
  /** ID of a complete type from its name. */
  find(name: string): number | undefined {
    if (!this.#byName) { this.#byName = new Map(); for (let i = 0; i < this.#tOff.length; i++) { const id = this.#tMin + i, r = this.#t(id)!; if (![0x1504, 0x1505, 0x1519, 0x1506, 0x1507].includes(r[0])) continue; const fwd = this.#tpi.u16(r[1] + 2) & 0x80, n = this.typeName(id); if (!fwd || !this.#byName.has(n)) this.#byName.set(n, id); } }
    return this.#byName.get(name);
  }
  /** Named types (complete). */
  types(filter?: RegExp): { id: number; kind: string; name: string; size: number }[] { this.find(''); const K: Record<number, string> = { 0x1504: 'class', 0x1505: 'struct', 0x1519: 'interface', 0x1506: 'union', 0x1507: 'enum' }, out: any[] = []; for (const [n, id] of this.#byName!) if (!filter || filter.test(n)) out.push({ id, kind: K[this.#t(id)![0]], name: n, size: this.size(id) }); return out; }
  typeText(id: number): string {
    const r = this.#t(id), t = this.#tpi;
    if (!r) return this.typeName(id);
    const [k, o] = r, f = { members: [] as Member[], statics: [] as string[], bases: [] as string[], methods: [] as string[], enums: [] as [string, number][], nested: [] as string[] };
    if (k === 0x1507) { this.#fields(t.u32(o + 8), f); return `enum ${this.typeName(id)} : ${this.typeName(t.u32(o + 4))} {\n${f.enums.map(([n, v]) => `    ${n} = ${v < 0 || v > 9 ? (v < 0 ? v : '0x' + v.toString(16)) : v},`).join('\n')}\n};`; }
    if (![0x1504, 0x1505, 0x1506, 0x1519].includes(k)) return this.typeName(id);
    this.#fields(t.u32(o + 4), f);
    const kw = k === 0x1506 ? 'union' : k === 0x1504 ? 'class' : 'struct';
    const decl = (m: Member) => { const n = this.typeName(m.type), a = arraySuffix(n); return a ? `${a[1]} ${m.name}${a[2].replace(/ /g, '')}` : /\(\*\)/.test(n) ? n.replace('(*)', `(*${m.name})`) : `${n} ${m.name}${m.bit ? ` : ${m.bit[1]}` : ''}`; };
    return `${kw} ${this.typeName(id)}${f.bases.length ? ` : ${f.bases.join(', ')}` : ''} { // ${plural(this.size(id), 'byte')}\n${f.members.sort((x, y) => x.off - y.off).map((m) => `    /* +0x${m.off.toString(16).padStart(3, '0')} */ ${decl(m)};${m.bit ? ` // bit ${m.bit[0]}` : ''}`).join('\n')}${f.statics.length ? '\n' + f.statics.map((s) => `    ${s};`).join('\n') : ''}${f.methods.length ? '\n' + f.methods.slice(0, 200).map((s) => `    ${s};`).join('\n') + (f.methods.length > 200 ? `\n    // … ${f.methods.length - 200} more methods` : '') : ''}\n};`;
  }

  /** Structured form of a type, for conversion. */
  raw(id: number): { k: 'mod'; to: number } | { k: 'ptr'; to: number } | { k: 'array'; of: number; size: number } | { k: 'func'; ret: number; args: number[]; names?: string[]; variadic: boolean; self: boolean } | { k: 'enum'; name: string; size: number; values: [string, number][] } | { k: 'struct'; name: string; size: number; union: boolean; fwd: boolean; members: Member[] } | null {
    const r = this.#t(id), t = this.#tpi;
    if (!r) return null;
    const [k, o] = r, f = { members: [] as Member[], statics: [], bases: [], methods: [], enums: [] as [string, number][], nested: [] };
    if (k === 0x1001) return { k: 'mod', to: t.u32(o) };
    if (k === 0x1002) return { k: 'ptr', to: t.u32(o) };
    if (k === 0x1503) return { k: 'array', of: t.u32(o), size: this.#num(o + 8)[0] };
    if (k === 0x1008) { const a = this.args(t.u32(o + 8)); return { k: 'func', ret: t.u32(o), args: a.filter((x) => x), variadic: a.includes(0), self: false }; }
    if (k === 0x1009) { const a = this.args(t.u32(o + 16)), th = t.u32(o + 8); return { k: 'func', ret: t.u32(o), args: [...(th ? [th] : []), ...a.filter((x) => x)], variadic: a.includes(0), self: !!th }; }
    if (k === 0x1507) { this.#fields(t.u32(o + 8), f as any); return { k: 'enum', name: this.typeName(id), size: this.size(id), values: f.enums }; }
    if (k === 0x1504 || k === 0x1505 || k === 0x1519 || k === 0x1506) { const fwd = !!(t.u16(o + 2) & 0x80); if (!fwd) this.#fields(t.u32(o + 4), f as any); return { k: 'struct', name: this.typeName(id), size: fwd ? 0 : this.size(id), union: k === 0x1506, fwd, members: f.members }; }
    if (k === 0x1205) return { k: 'mod', to: t.u32(o) };
    return null;
  }
  // ---------- Symbols ----------
  #scan() {
    const fs: PdbFunc[] = [], ds: PdbData[] = [], seen = new Set<string>();
    const data = (s: Bin, o: number, n: number, g: boolean) => { const rva = this.#rva(s.u16(o + 8), s.u32(o + 4)); if (!rva) return; const nm = s.cstr(o + 10, n, 'utf8'), k = `${rva}:${nm}`; if (!seen.has(k)) { seen.add(k); ds.push({ rva, name: nm, type: s.u32(o), global: g }); } };
    for (const m of this.modules) {
      const st = this.streams[m.stream];
      if (!st || m.stream === 0xffff) continue;
      let cur: PdbFunc | null = null, depth = 0;
      const params: string[] = [];
      this.#records(new Bin(st), 4, Math.min(st.length, m.symSize), (k, s, o, n) => {
        if (k === 0x1110 || k === 0x110f || k === 0x1147 || k === 0x1146) { const rva = this.#rva(s.u16(o + 32), s.u32(o + 28)); cur = { rva, size: s.u32(o + 12), name: s.cstr(o + 35, n, 'utf8'), type: s.u32(o + 24), module: m.name, global: k === 0x1110 || k === 0x1147, locals: [] }; params.length = 0; depth = 1; if (rva) fs.push(cur); }
        else if (k === 0x1103 || k === 0x114d || k === 0x1102) depth++;
        else if (k === 0x0006 || k === 0x114e || k === 0x114f) { if (depth > 0 && --depth === 0) cur = null; }
        else if (cur && k === 0x1111 && cur.locals!.length < 300) { const nm = s.cstr(o + 10, n, 'utf8'); cur.locals!.push({ name: nm, type: this.typeName(s.u32(o + 4)), where: `rsp+0x${s.u32(o).toString(16)}` }); }
        else if (cur && k === 0x110b && cur.locals!.length < 300) { const of = s.i32(o); cur.locals!.push({ name: s.cstr(o + 8, n, 'utf8'), type: this.typeName(s.u32(o + 4)), where: `bp${of < 0 ? '-' : '+'}0x${Math.abs(of).toString(16)}` }); }
        else if (cur && k === 0x113e && cur.locals!.length < 300) { const nm = s.cstr(o + 6, n, 'utf8'); cur.locals!.push({ name: nm, type: this.typeName(s.u32(o)), where: s.u16(o + 4) & 1 ? 'parameter' : 'variable' }); }
        else if (cur && k === 0x1106 && cur.locals!.length < 300) cur.locals!.push({ name: s.cstr(o + 6, n, 'utf8'), type: this.typeName(s.u32(o)), where: `register ${s.u16(o + 4)}` });
        else if (k === 0x110c) data(s, o, n, false); else if (k === 0x110d) data(s, o, n, true);
      });
    }
    const sr = this.streams[this.symRec];
    if (sr) this.#records(new Bin(sr), 0, sr.length, (k, s, o, n) => { if (k === 0x110d) data(s, o, n, true); else if (k === 0x110c) data(s, o, n, false); });
    this.#funcs = fs; this.#data = ds;
  }
  get funcs(): PdbFunc[] { if (!this.#funcs) this.#scan(); return this.#funcs!; }
  get data(): PdbData[] { if (!this.#data) this.#scan(); return this.#data!; }
  /** Source lines of a module (C13). */
  lines(modIndex: number): { rva: number; file: string; line: number }[] {
    const m = this.modules[modIndex], st = m && this.streams[m.stream], out: { rva: number; file: string; line: number }[] = [];
    if (!st || !m.c13) return out;
    const s = new Bin(st), start = m.symSize + m.c11, end = Math.min(s.length, start + m.c13), files = new Map<number, string>();
    for (let o = start; o + 8 <= end;) { const k = s.u32(o), n = s.u32(o + 4); if (k === 0xf4) for (let p = o + 8; p + 6 <= o + 8 + n;) { files.set(p - o - 8, this.name(s.u32(p))); p = (p + 6 + s.u8(p + 4) + 3) & ~3; } o += 8 + n; }
    for (let o = start; o + 8 <= end;) {
      const k = s.u32(o), n = s.u32(o + 4);
      if (k === 0xf2) { const off = s.u32(o + 8), seg = s.u16(o + 12), rva = this.#rva(seg, off); for (let p = o + 20; p + 12 <= o + 8 + n;) { const file = files.get(s.u32(p)) ?? '', cnt = s.u32(p + 4), sz = s.u32(p + 8); for (let i = 0; i < cnt; i++) { const a = p + 12 + i * 8; if (a + 8 > end) break; const l = s.u32(a + 4) & 0xffffff; if (l !== 0xfeefee && l !== 0xf00f00) out.push({ rva: rva + s.u32(a), file, line: l }); } p += sz || n; } }
      o += 8 + n;
    }
    return out;
  }
}
