// DWARF 2 to 5: units, functions, types, global variables, lines. ELF, Mach-O (dSYM), PE (MinGW).
import { inflateSync, zstdDecompressSync } from 'node:zlib';
import { Bin } from '../util/bin.ts';
import type { Program } from './program.ts';
import { plural } from '../util/cut.ts';

export interface DwarfFunc { addr: number; end: number; name: string; linkage: string; die: number; file: string; line: number; cu: number; external: boolean; noreturn: boolean }
export interface DwarfVar { addr: number; name: string; die: number; cu: number }
export interface Cu { off: number; end: number; die: number; version: number; addrSize: number; dw64: boolean; abbrev: number; name: string; dir: string; producer: string; dwo: string; lang: number; stmt: number; low: number; strOff: number; addrBase: number; rngBase: number }
export interface Die { off: number; tag: number; parent: number; cu: number; name: string; type: number; size: number; kids: number[]; off2: number; spec: number; enc: number; val: bigint | null; upper: number; decl: boolean; bits: number; bitOff: number; dataBit: number; artificial: boolean }
interface Abbrev { tag: number; kids: boolean; at: [number, number, number][] }

const LANG: Record<number, string> = { 1: 'C89', 2: 'C', 3: 'Ada', 4: 'C++', 5: 'COBOL', 7: 'Fortran 77', 8: 'Fortran 90', 9: 'Pascal', 0xb: 'Java', 0xc: 'C99', 0xd: 'Ada 95', 0x10: 'Objective-C', 0x11: 'Objective-C++', 0x13: 'D', 0x14: 'Python', 0x15: 'OpenCL', 0x16: 'Go', 0x1a: 'C++11', 0x1b: 'OCaml', 0x1c: 'Rust', 0x1d: 'C11', 0x1e: 'Swift', 0x1f: 'Julia', 0x21: 'C++14', 0x22: 'Fortran 2003', 0x25: 'Kotlin', 0x26: 'Zig', 0x27: 'Crystal', 0x2a: 'C++17', 0x2b: 'C++20', 0x2c: 'C17', 0x8001: 'Assembly', 0x8e57: 'Objective-C' };
const KEEP = new Set([0x01, 0x02, 0x04, 0x05, 0x0d, 0x0f, 0x10, 0x11, 0x13, 0x15, 0x16, 0x17, 0x1c, 0x21, 0x24, 0x26, 0x28, 0x2e, 0x34, 0x35, 0x37, 0x39, 0x3b, 0x42, 0x47, 0x33, 0x19]);

export class Dwarf {
  readonly p: Program; readonly cus: Cu[] = []; readonly dies = new Map<number, Die>(); readonly funcs: DwarfFunc[] = []; readonly vars: DwarfVar[] = []; readonly warnings: string[] = [];
  #info: Bin; #abbrev: Bin; #str: Bin; #lineStr: Bin; #strOffs: Bin; #addr: Bin; #ranges: Bin; #rng: Bin; #line: Bin; #abCache = new Map<number, Map<number, Abbrev>>(); #files = new Map<number, string[]>(); #full = false; readonly sections: Record<string, number> = {};
  static open(p: Program): Dwarf | null { const s = debugSections(p); return s.get('info')?.length && s.get('abbrev')?.length ? new Dwarf(p, s) : null; }
  constructor(p: Program, s: Map<string, Buffer>) {
    this.p = p;
    const B = (n: string) => new Bin(s.get(n) ?? Buffer.alloc(0), p.arch.le);
    for (const [k, v] of s) this.sections[k] = v.length;
    this.#info = B('info'); this.#abbrev = B('abbrev'); this.#str = B('str'); this.#lineStr = B('line_str'); this.#strOffs = B('str_offsets'); this.#addr = B('addr'); this.#ranges = B('ranges'); this.#rng = B('rnglists'); this.#line = B('line');
    this.#units();
  }
  #abbrevs(off: number): Map<number, Abbrev> {
    const c = this.#abCache.get(off);
    if (c) return c;
    const m = new Map<number, Abbrev>(), b = this.#abbrev;
    let o = off;
    try { for (;;) { let code: number, tag: number; [code, o] = b.uleb(o); if (!code) break; [tag, o] = b.uleb(o); const kids = b.u8(o++) === 1, at: [number, number, number][] = []; for (;;) { let n: number, f: number, v = 0; [n, o] = b.uleb(o); [f, o] = b.uleb(o); if (f === 0x21) [v, o] = b.sleb(o); if (!n && !f) break; at.push([n, f, v]); } m.set(code, { tag, kids, at }); } } catch { /* truncated table */ }
    this.#abCache.set(off, m);
    return m;
  }
  #units() {
    const b = this.#info;
    for (let o = 0; o + 11 < b.length;) {
      let len = b.u32(o), h = o + 4, dw64 = false;
      if (len === 0xffffffff) { len = b.n64(o + 4); h = o + 12; dw64 = true; }
      if (!len || h + len > b.length + 4) break;
      const end = h + len, version = b.u16(h), W = (x: number) => (dw64 ? b.n64(x) : b.u32(x)), w = dw64 ? 8 : 4;
      let abbrev: number, addrSize: number, die: number;
      if (version >= 5) { const ut = b.u8(h + 2); addrSize = b.u8(h + 3); abbrev = W(h + 4); die = h + 4 + w; if (ut === 4 || ut === 5) die += 8; else if (ut === 2 || ut === 6) die += 8 + w; } else { abbrev = W(h + 2); addrSize = b.u8(h + 2 + w); die = h + 3 + w; }
      const cu: Cu = { off: o, end, die, version, addrSize, dw64, abbrev, name: '', dir: '', producer: '', dwo: '', lang: 0, stmt: -1, low: 0, strOff: dw64 ? 16 : 8, addrBase: dw64 ? 16 : 8, rngBase: 0 };
      if (version >= 2 && version <= 5) { try { const a = this.#attrs(cu, die, true); Object.assign(cu, { strOff: a.n(0x72) ?? cu.strOff, addrBase: a.n(0x73) ?? a.n(0x2133) ?? cu.addrBase, rngBase: a.n(0x74) ?? 0 }); const r = this.#attrs(cu, die, false); cu.name = r.s(0x03); cu.dir = r.s(0x1b); cu.producer = r.s(0x25); cu.dwo = r.s(0x76) || r.s(0x2130); cu.lang = r.n(0x13) ?? 0; cu.stmt = r.n(0x10) ?? -1; cu.low = r.n(0x11) ?? 0; this.cus.push(cu); } catch { this.warnings.push(`unreadable unit at 0x${o.toString(16)}`); } }
      o = end;
    }
  }
  #strx(cu: Cu, i: number): string { const w = cu.dw64 ? 8 : 4, o = cu.strOff + i * w; if (!this.#strOffs.has(o, w)) return ''; return this.#str.cstr(w === 8 ? this.#strOffs.n64(o) : this.#strOffs.u32(o), 1 << 16, 'utf8'); }
  #addrx(cu: Cu, i: number): number { const o = cu.addrBase + i * cu.addrSize; return this.#addr.has(o, cu.addrSize) ? this.#addr.ptr(o, cu.addrSize) : 0; }
  /** Reads a value; returns [number, text, bytes, end, class]. */
  #form(cu: Cu, form: number, o: number, implicit: number, lite: boolean): [number, string, Buffer | null, number] {
    const b = this.#info, w = cu.dw64 ? 8 : 4, sec = (x: number) => (w === 8 ? b.n64(x) : b.u32(x));
    switch (form) {
      case 0x01: return [b.ptr(o, cu.addrSize), '', null, o + cu.addrSize];
      case 0x03: { const n = b.u16(o); return [0, '', b.slice(o + 2, n), o + 2 + n]; }
      case 0x04: { const n = b.u32(o); return [0, '', b.slice(o + 4, n), o + 4 + n]; }
      case 0x05: return [b.u16(o), '', null, o + 2]; case 0x06: return [b.u32(o), '', null, o + 4]; case 0x07: return [b.n64(o), '', null, o + 8];
      case 0x08: { const s = b.cstr(o, 1 << 16, 'utf8'); return [0, s, null, o + Buffer.byteLength(s) + 1]; }
      case 0x09: case 0x18: { const [n, p] = b.uleb(o); return [0, '', b.slice(p, n), p + n]; }
      case 0x0a: { const n = b.u8(o); return [0, '', b.slice(o + 1, n), o + 1 + n]; }
      case 0x0b: case 0x0c: return [b.u8(o), '', null, o + 1];
      case 0x0d: { const [v, p] = b.sleb(o); return [v, '', null, p]; }
      case 0x0e: return [0, lite ? '' : this.#str.cstr(sec(o), 1 << 16, 'utf8'), null, o + w];
      case 0x0f: { const [v, p] = b.uleb(o); return [v, '', null, p]; }
      case 0x10: { const s = cu.version === 2 ? cu.addrSize : w; return [s === 8 ? b.n64(o) : b.u32(o), '', null, o + s]; }
      case 0x11: return [cu.off + b.u8(o), '', null, o + 1]; case 0x12: return [cu.off + b.u16(o), '', null, o + 2]; case 0x13: return [cu.off + b.u32(o), '', null, o + 4]; case 0x14: return [cu.off + b.n64(o), '', null, o + 8];
      case 0x15: { const [v, p] = b.uleb(o); return [cu.off + v, '', null, p]; }
      case 0x16: { const [f, p] = b.uleb(o); return this.#form(cu, f, p, implicit, lite); }
      case 0x17: return [sec(o), '', null, o + w];
      case 0x19: return [1, '', null, o];
      case 0x1a: { const [v, p] = b.uleb(o); return [0, lite ? '' : this.#strx(cu, v), null, p]; }
      case 0x1b: { const [v, p] = b.uleb(o); return [this.#addrx(cu, v), '', null, p]; }
      case 0x1c: return [0, '', null, o + 4]; case 0x1d: return [0, '', null, o + w]; case 0x1e: return [0, '', b.slice(o, 16), o + 16];
      case 0x1f: return [0, lite ? '' : this.#lineStr.cstr(sec(o), 1 << 16, 'utf8'), null, o + w];
      case 0x20: return [0, '', null, o + 8];
      case 0x21: return [implicit, '', null, o];
      case 0x22: { const [v, p] = b.uleb(o); return [v, '', null, p]; }
      case 0x23: { const [v, p] = b.uleb(o); const base = cu.rngBase; const e = this.#rng.has(base + v * w, w) ? base + (w === 8 ? this.#rng.n64(base + v * w) : this.#rng.u32(base + v * w)) : 0; return [e, '', null, p]; }
      case 0x24: return [0, '', null, o + 8];
      case 0x25: return [0, lite ? '' : this.#strx(cu, b.u8(o)), null, o + 1]; case 0x26: return [0, lite ? '' : this.#strx(cu, b.u16(o)), null, o + 2]; case 0x27: return [0, lite ? '' : this.#strx(cu, b.u24(o)), null, o + 3]; case 0x28: return [0, lite ? '' : this.#strx(cu, b.u32(o)), null, o + 4];
      case 0x29: return [this.#addrx(cu, b.u8(o)), '', null, o + 1]; case 0x2a: return [this.#addrx(cu, b.u16(o)), '', null, o + 2]; case 0x2b: return [this.#addrx(cu, b.u24(o)), '', null, o + 3]; case 0x2c: return [this.#addrx(cu, b.u32(o)), '', null, o + 4];
      case 0x1f20: case 0x1f21: return [0, '', null, o + w];
      case 0x1f01: { const [v, p] = b.uleb(o); return [this.#addrx(cu, v), '', null, p]; }
      case 0x1f02: { const [v, p] = b.uleb(o); return [0, lite ? '' : this.#strx(cu, v), null, p]; }
      default: throw new Error(`DWARF form 0x${form.toString(16)}`);
    }
  }
  #attrs(cu: Cu, o: number, lite: boolean) {
    const ab = this.#abbrevs(cu.abbrev);
    let [code, p] = this.#info.uleb(o);
    const a = ab.get(code), num = new Map<number, number>(), str = new Map<number, string>(), blk = new Map<number, Buffer>(), forms = new Map<number, number>();
    if (!a) throw new Error('unknown abbreviation');
    for (const [n, f, v] of a.at) { const [x, s, bl, e] = this.#form(cu, f, p, v, lite); p = e; num.set(n, x); if (s) str.set(n, s); if (bl) blk.set(n, bl); forms.set(n, f); }
    return { tag: a.tag, kids: a.kids, end: p, n: (k: number) => num.get(k), s: (k: number) => str.get(k) ?? '', b: (k: number) => blk.get(k), f: (k: number) => forms.get(k) };
  }
  /** Walks all units (once). */
  scan(max = 4_000_000): this {
    if (this.#full) return this;
    this.#full = true;
    let total = 0;
    for (let ci = 0; ci < this.cus.length; ci++) {
      const cu = this.cus[ci], stack: number[] = [];
      let o = cu.die;
      try {
        while (o < cu.end) {
          if (this.#info.u8(o) === 0) { o++; if (stack.length) stack.pop(); if (!stack.length) break; continue; }
          const at = o, a = this.#attrs(cu, o, false), parent = stack.length ? stack[stack.length - 1] : -1;
          o = a.end;
          if (++total > max) { this.warnings.push(`reading limited to ${plural(max, 'entry', 'entries')}`); return this; }
          if (KEEP.has(a.tag)) this.#keep(ci, cu, at, a, parent);
          if (a.kids) stack.push(KEEP.has(a.tag) ? at : a.tag === 0x1d || a.tag === 0x0b || a.tag === 0x48 || a.tag === 0x4109 ? -2 : parent); else if (!stack.length) break;
        }
      } catch (e: any) { this.warnings.push(`unit “${cu.name}”: ${e.message}`); }
    }
    this.funcs.sort((x, y) => x.addr - y.addr);
    return this;
  }
  #keep(ci: number, cu: Cu, at: number, a: any, parent: number) {
    const loc = a.b(0x38), d: Die = { off: at, tag: a.tag, parent, cu: ci, name: a.s(0x03), type: a.n(0x49) ?? -1, size: a.n(0x0b) ?? -1, kids: [], off2: loc ? (loc[0] === 0x23 ? new Bin(loc).uleb(1)[0] : 0) : a.n(0x38) ?? -1, spec: a.n(0x47) ?? a.n(0x31) ?? -1, enc: a.n(0x3e) ?? 0, val: a.n(0x1c) !== undefined ? BigInt(Math.trunc(a.n(0x1c))) : null, upper: a.n(0x37) ?? (a.n(0x2f) !== undefined && a.f(0x2f) !== 0x18 ? a.n(0x2f) + 1 : -1), decl: !!a.n(0x3c), bits: a.n(0x0d) ?? 0, bitOff: a.n(0x0c) ?? -1, dataBit: a.n(0x6b) ?? -1, artificial: !!a.n(0x34) };
    this.dies.set(at, d);
    if (parent >= 0 && a.tag !== 0x2e || (parent >= 0 && a.tag === 0x2e)) this.dies.get(parent)?.kids.push(at);
    if (a.tag === 0x2e) {
      let lo = a.n(0x11) ?? -1, hi = a.n(0x12) ?? 0;
      if (lo < 0 && a.n(0x55) !== undefined) { const r = this.#range(cu, a.n(0x55)); if (r.length) { lo = r[0][0]; hi = r[0][1]; } } else if (hi && a.f(0x12) !== 0x01 && ![0x1b, 0x29, 0x2a, 0x2b, 0x2c].includes(a.f(0x12))) hi = lo + hi;
      const ad = lo >= 0 ? this.p.toOff(BigInt(lo)) : -1;
      if (ad > 0 && this.p.mapped(ad)) {
        let q: Die | undefined = d, name = d.name, link = a.s(0x6e) || a.s(0x2007), file = a.n(0x3a), line = a.n(0x3b) ?? 0, ext = !!a.n(0x3f);
        for (let i = 0; i < 4 && q && q.spec >= 0; i++) { const s: any = this.#peek(cu, q.spec); if (!s) break; name ||= s.s(0x03); link ||= s.s(0x6e) || s.s(0x2007); file ??= s.n(0x3a); line ||= s.n(0x3b) ?? 0; ext ||= !!s.n(0x3f); const sp: number = s.n(0x47) ?? s.n(0x31) ?? -1; q = sp >= 0 ? ({ spec: sp } as Die) : undefined; }
        this.funcs.push({ addr: ad, end: this.p.toOff(BigInt(Math.max(lo, hi))), name: name || link, linkage: link, die: at, file: file !== undefined ? this.fileName(ci, file) : '', line, cu: ci, external: ext, noreturn: !!a.n(0x87) });
      }
    } else if (a.tag === 0x34) {
      const l = a.b(0x02);
      if (l && l[0] === 0x03 && l.length === 1 + cu.addrSize) { const v = this.p.toOff(BigInt(new Bin(l, this.p.arch.le).ptr(1, cu.addrSize))); if (v > 0 && this.p.mapped(v)) { let nm = d.name; if (!nm && d.spec >= 0) nm = this.#peek(cu, d.spec)?.s(0x03) ?? ''; this.vars.push({ addr: v, name: nm, die: at, cu: ci }); } }
      else if (l && (l[0] === 0xa1 || l[0] === 0xfb)) { const v = this.p.toOff(BigInt(this.#addrx(cu, new Bin(l).uleb(1)[0]))); if (v > 0 && this.p.mapped(v)) this.vars.push({ addr: v, name: d.name, die: at, cu: ci }); }
    }
  }
  #peek(cu: Cu, off: number) { const c = off >= cu.off && off < cu.end ? cu : this.cus.find((x) => off >= x.off && off < x.end); if (!c) return null; try { return this.#attrs(c, off, false); } catch { return null; } }
  #range(cu: Cu, off: number): [number, number][] {
    const out: [number, number][] = [], as = cu.addrSize;
    let base = cu.low;
    try {
      if (cu.version >= 5) { const b = this.#rng; let o = off; for (let i = 0; i < 2000; i++) { const k = b.u8(o++); if (!k) break; const U = () => { const [v, p] = b.uleb(o); o = p; return v; }, A = () => { const v = b.ptr(o, as); o += as; return v; }; if (k === 1) base = this.#addrx(cu, U()); else if (k === 2) { const x = this.#addrx(cu, U()); out.push([x, this.#addrx(cu, U())]); } else if (k === 3) { const x = this.#addrx(cu, U()); out.push([x, x + U()]); } else if (k === 4) { const x = U(); out.push([base + x, base + U()]); } else if (k === 5) base = A(); else if (k === 6) { const x = A(); out.push([x, A()]); } else if (k === 7) { const x = A(); out.push([x, x + U()]); } else break; } }
      else { const b = this.#ranges; for (let o = off, i = 0; i < 2000; i++, o += as * 2) { const x = b.ptr(o, as), y = b.ptr(o + as, as); if (!x && !y) break; if (x === (as === 8 ? 18446744073709551615 : 0xffffffff)) { base = y; continue; } out.push([base + x, base + y]); } }
    } catch { /* truncated range */ }
    return out.filter(([x, y]) => y > x);
  }
  // ---------- Lines ----------
  #lineHeader(ci: number) {
    const cu = this.cus[ci], b = this.#line;
    if (cu.stmt < 0 || !b.has(cu.stmt, 16)) return null;
    let o = cu.stmt, len = b.u32(o), w = 4;
    o += 4;
    if (len === 0xffffffff) { len = b.n64(o); o += 8; w = 8; }
    const end = o + len, ver = b.u16(o);
    o += 2;
    if (ver >= 5) o += 2;
    const hl = w === 8 ? b.n64(o) : b.u32(o);
    o += w;
    const prog = o + hl, minInst = b.u8(o++);
    if (ver >= 4) o++;
    const defStmt = b.u8(o++), lineBase = b.i8(o++), lineRange = b.u8(o++), opBase = b.u8(o++), lens: number[] = [];
    for (let i = 1; i < opBase; i++) lens.push(b.u8(o++));
    const dirs: string[] = [], files: string[] = [];
    if (ver >= 5) {
      const table = (): { name: string; dir: number }[] => {
        const nf = b.u8(o++), fm: [number, number][] = [];
        for (let i = 0; i < nf; i++) { let x: number, y: number; [x, o] = b.uleb(o); [y, o] = b.uleb(o); fm.push([x, y]); }
        let n: number;
        [n, o] = b.uleb(o);
        const out: { name: string; dir: number }[] = [];
        for (let i = 0; i < Math.min(n, 200_000); i++) { let name = '', dir = 0; for (const [ct, f] of fm) { let v = 0, s = ''; if (f === 0x08) { s = b.cstr(o, 1 << 16, 'utf8'); o += Buffer.byteLength(s) + 1; } else if (f === 0x0e || f === 0x1f) { s = (f === 0x0e ? this.#str : this.#lineStr).cstr(w === 8 ? b.n64(o) : b.u32(o), 1 << 16, 'utf8'); o += w; } else if (f === 0x0b) v = b.u8(o++); else if (f === 0x05) { v = b.u16(o); o += 2; } else if (f === 0x0f) [v, o] = b.uleb(o); else if (f === 0x1e) o += 16; else if (f === 0x09) { const [q, z] = b.uleb(o); o = z + q; } else if (f === 0x25) { s = this.#strx(cu, b.u8(o)); o++; } else if (f === 0x26) { s = this.#strx(cu, b.u16(o)); o += 2; } else if (f === 0x1a) { const [q, z] = b.uleb(o); s = this.#strx(cu, q); o = z; } if (ct === 1) name = s; else if (ct === 2) dir = v; } out.push({ name, dir }); }
        return out;
      };
      for (const d of table()) dirs.push(d.name);
      for (const f of table()) files.push(join(dirs[f.dir] ?? '', f.name, cu.dir));
    } else {
      dirs.push(cu.dir);
      while (o < end && b.u8(o)) { const s = b.cstr(o, 1 << 16, 'utf8'); dirs.push(s); o += Buffer.byteLength(s) + 1; }
      o++;
      files.push(cu.name);
      while (o < end && b.u8(o)) { const s = b.cstr(o, 1 << 16, 'utf8'); o += Buffer.byteLength(s) + 1; let d: number; [d, o] = b.uleb(o); o = b.uleb(o)[1]; o = b.uleb(o)[1]; files.push(join(dirs[d] ?? '', s, cu.dir)); }
    }
    return { prog, end, minInst, defStmt, lineBase, lineRange, opBase, lens, files, ver };
  }
  fileName(ci: number, i: number): string { let f = this.#files.get(ci); if (!f) { try { f = this.#lineHeader(ci)?.files ?? []; } catch { f = []; } this.#files.set(ci, f); } return f[i] ?? ''; }
  lines(ci: number, limit = 1_000_000): { addr: number; file: string; line: number }[] {
    const h = this.#lineHeader(ci), b = this.#line, out: { addr: number; file: string; line: number }[] = [], cu = this.cus[ci];
    if (!h) return out;
    let o = h.prog, a = 0, file = 1, line = 1;
    const emit = () => { const x = this.p.toOff(BigInt(Math.max(0, a))); if (out.length < limit && x > 0) out.push({ addr: x, file: h.files[file] ?? '', line }); };
    const reset = () => { a = 0; file = 1; line = 1; };
    while (o < h.end) {
      const op = b.u8(o++);
      if (op >= h.opBase) { const k = op - h.opBase; a += Math.floor(k / h.lineRange) * h.minInst; line += h.lineBase + (k % h.lineRange); emit(); }
      else if (op === 0) { const [n, q] = b.uleb(o); const sub = b.u8(q); if (sub === 1) { emit(); reset(); } else if (sub === 2) a = b.ptr(q + 1, n - 1 >= 8 ? 8 : cu.addrSize); o = q + n; }
      else if (op === 1) emit(); else if (op === 2) { const [v, q] = b.uleb(o); a += v * h.minInst; o = q; } else if (op === 3) { const [v, q] = b.sleb(o); line += v; o = q; } else if (op === 4) { const [v, q] = b.uleb(o); file = v; o = q; } else if (op === 8) a += Math.floor((255 - h.opBase) / h.lineRange) * h.minInst; else if (op === 9) { a += b.u16(o); o += 2; } else for (let i = 0; i < (h.lens[op - 1] ?? 0); i++) o = b.uleb(o)[1];
    }
    return out;
  }
  langName(n: number) { return LANG[n] ?? (n ? `0x${n.toString(16)}` : ''); }
  // ---------- Types ----------
  get(off: number): Die | undefined { return this.dies.get(off); }
  qualified(d: Die): string { const parts = [d.name || '(anonymous)']; for (let q = this.dies.get(d.parent); q && [0x39, 0x02, 0x13, 0x17].includes(q.tag); q = this.dies.get(q.parent)) parts.unshift(q.name || '(anonymous)'); return parts.join('::'); }
  typeName(off: number, depth = 0): string {
    if (off < 0) return 'void';
    const d = this.dies.get(off);
    if (!d || depth > 14) return '?';
    const T = () => this.typeName(d.type, depth + 1);
    switch (d.tag) {
      case 0x0f: { const t = this.dies.get(d.type); if (t?.tag === 0x15) return this.procText(t, '(*)', depth + 1); return `${T()} *`; }
      case 0x10: return `${T()} &`; case 0x42: return `${T()} &&`; case 0x26: return `const ${T()}`; case 0x35: return `volatile ${T()}`; case 0x37: case 0x47: return T();
      case 0x01: return `${T()} ${d.kids.map((k) => this.dies.get(k)!).filter((k) => k.tag === 0x21).map((k) => `[${k.upper >= 0 ? k.upper : ''}]`).join('') || '[]'}`;
      case 0x15: return this.procText(d, '', depth + 1);
      default: return d.name ? this.qualified(d) : `${({ 0x13: 'struct', 0x02: 'class', 0x17: 'union', 0x04: 'enum' } as any)[d.tag] ?? 'type'} {…}`;
    }
  }
  procText(d: Die, name: string, depth = 0): string { const ps = d.kids.map((k) => this.dies.get(k)!).filter((k) => k && k.tag === 0x05); const own = (k: Die) => { let n = k.name, t = k.type; if (k.spec >= 0) { const s = this.dies.get(k.spec); n ||= s?.name ?? ''; if (t < 0) t = s?.type ?? -1; } return `${this.typeName(t, depth + 1)}${n ? ` ${n}` : ''}`; }; let ret = d.type; if (ret < 0 && d.spec >= 0) ret = this.dies.get(d.spec)?.type ?? -1; return `${this.typeName(ret, depth + 1)} ${name}(${ps.map(own).join(', ') || 'void'})`; }
  funcText(f: DwarfFunc): string { const d = this.dies.get(f.die); return d ? this.procText(d, f.name) : f.name; }
  size(off: number, depth = 0): number { const d = this.dies.get(off); if (!d || depth > 14) return 0; if (d.size >= 0) return d.size; if (d.tag === 0x0f || d.tag === 0x10 || d.tag === 0x42) return this.p.psize; if (d.tag === 0x01) return d.kids.map((k) => this.dies.get(k)!).filter((k) => k.tag === 0x21).reduce((n, k) => n * Math.max(0, k.upper), this.size(d.type, depth + 1)); return this.size(d.type, depth + 1); }
  types(filter?: RegExp): { off: number; kind: string; name: string; size: number }[] { const K: Record<number, string> = { 0x13: 'struct', 0x02: 'class', 0x17: 'union', 0x04: 'enum', 0x16: 'typedef' }, seen = new Set<string>(), out: any[] = []; for (const d of this.dies.values()) { const k = K[d.tag]; if (!k || !d.name || d.decl) continue; const n = this.qualified(d), key = `${k}:${n}:${d.size}`; if (seen.has(key) || (filter && !filter.test(n))) continue; seen.add(key); out.push({ off: d.off, kind: k, name: n, size: this.size(d.off) }); } return out; }
  typeText(off: number): string {
    const d = this.dies.get(off);
    if (!d) return '?';
    const kids = d.kids.map((k) => this.dies.get(k)!).filter(Boolean);
    if (d.tag === 0x16) return `typedef ${this.typeName(d.type)} ${d.name};`;
    if (d.tag === 0x04) return `enum ${this.qualified(d)}${d.size > 0 ? ` /* ${plural(d.size, 'byte')} */` : ''} {\n${kids.filter((k) => k.tag === 0x28).map((k) => `    ${k.name} = ${k.val},`).join('\n')}\n};`;
    const mem = kids.filter((k) => k.tag === 0x0d), base = kids.filter((k) => k.tag === 0x1c), fn = kids.filter((k) => k.tag === 0x2e);
    return `${d.tag === 0x17 ? 'union' : d.tag === 0x02 ? 'class' : 'struct'} ${this.qualified(d)}${base.length ? ` : ${base.map((k) => this.typeName(k.type)).join(', ')}` : ''} { // ${plural(d.size, 'byte')}\n${mem.map((k) => { const n = this.typeName(k.type), a = n.match(/^(.*?) ((?:\[\d*\])+)$/); return `    /* +0x${Math.max(0, k.off2).toString(16).padStart(3, '0')} */ ${a ? `${a[1]} ${k.name}${a[2]}` : /\(\*\)/.test(n) ? n.replace('(*)', `(*${k.name})`) : `${n} ${k.name}`}${k.bits ? ` : ${k.bits}` : ''};`; }).join('\n')}${fn.length ? '\n' + fn.slice(0, 100).map((k) => `    ${this.procText(k, k.name)};`).join('\n') + (fn.length > 100 ? `\n    // … ${fn.length - 100} more methods` : '') : ''}\n};`;
  }
}
const join = (dir: string, f: string, root: string): string => { if (/^([A-Za-z]:|\/)/.test(f)) return f; const d = /^([A-Za-z]:|\/)/.test(dir) || !root || dir === root ? dir : `${root}/${dir}`; return d ? `${d}/${f}`.replace(/\\/g, '/') : f; };

/** Decompressed .debug_* sections, whatever the container. */
export function debugSections(p: Program): Map<string, Buffer> {
  const out = new Map<string, Buffer>(), file = Buffer.from(p.file.buffer, p.file.byteOffset, p.file.length);
  const put = (n: string, b: Buffer) => { if (b.length && !out.has(n)) out.set(n, b); };
  const zd = (b: Buffer) => { if (b.length > 12 && b.toString('latin1', 0, 4) === 'ZLIB') { try { return inflateSync(b.subarray(12)); } catch { return Buffer.alloc(0); } } return b; };
  if (p.elf) for (const s of p.elf.sections) {
    const m = s.name.match(/^\.(z?)debug_(\w+?)(\.dwo)?$/);
    if (!m || m[3] || s.type === 8) continue;
    let b = file.subarray(s.off, s.off + s.size);
    if (s.flags & 0x800) { const h = new Bin(b, p.arch.le), ty = h.u32(0), hs = p.arch.bits === 64 ? 24 : 12; try { b = ty === 2 ? Buffer.from(zstdDecompressSync(b.subarray(hs))) : inflateSync(b.subarray(hs)); } catch { b = Buffer.alloc(0); } } else if (m[1]) b = zd(b);
    put(m[2], b);
  }
  if (p.macho) for (const s of p.macho.sections) { const m = s.name.match(/__z?debug_(\w+)$/); if (m) { const o = (s as any).off ?? (s as any).offset ?? 0; put(({ str_offs: 'str_offsets', str_offsets: 'str_offsets' } as any)[m[1]] ?? m[1], zd(file.subarray(o, o + s.size))); } }
  if (p.pe) for (const s of p.pe.sections) { const m = s.name.match(/^\.(z?)debug_(\w+)/); if (m) put(m[2], zd(file.subarray(s.raw, s.raw + Math.min(s.rsize, s.vsize || s.rsize)))); }
  return out;
}
