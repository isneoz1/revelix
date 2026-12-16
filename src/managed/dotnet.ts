// .NET: complete CLI metadata, CIL disassembly and decompilation to readable C#.
import { Bin, Cursor, hex, sha1 } from '../util/bin.ts';
import type { Ppdb } from './ppdb.ts';
import { parsePe, type Pe } from '../formats/pe.ts';
import { structure, type SBlock, type Term, type TryRegion } from './structure.ts';
import { cutTail, splitLines } from '../util/scan.ts';

/**
 * What t.replace(/<.*|\[.*|\?.*|.*\./g, '') gives, in linear time: per line, the text after its last dot, cut at its
 * first "<", "[" or "?" (a line starting with one of them goes entirely).
 */
export const typeTail = (t: string): string => splitLines(t).map((l, i) => {
  if (i % 2 || !l) return l;
  if (/^[<[?]/.test(l)) return '';
  const r = l.slice(l.lastIndexOf('.') + 1), k = r.search(/[<[?]/);
  return k < 0 ? r : r.slice(0, k);
}).join('');

type Row = any[];
const CODED: Record<string, [number, number[]]> = {
  TypeDefOrRef: [2, [2, 1, 27]], HasConstant: [2, [4, 8, 23]], HasCustomAttribute: [5, [6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43]], HasFieldMarshal: [1, [4, 8]], HasDeclSecurity: [2, [2, 6, 32]],
  MemberRefParent: [3, [2, 1, 26, 6, 27]], HasSemantics: [1, [20, 23]], MethodDefOrRef: [1, [6, 10]], MemberForwarded: [1, [4, 6]], Implementation: [2, [38, 35, 39]], CustomAttributeType: [3, [-1, -1, 6, 10, -1]], ResolutionScope: [2, [0, 26, 35, 1]], TypeOrMethodDef: [1, [2, 6]],
};
// S=string G=guid B=blob 1/2/4=bytes T#=table index, C:name=coded index
const SCHEMA: Record<number, string[]> = {
  0: ['2', 'S', 'G', 'G', 'G'], 1: ['C:ResolutionScope', 'S', 'S'], 2: ['4', 'S', 'S', 'C:TypeDefOrRef', 'T4', 'T6'], 3: ['T4'], 4: ['2', 'S', 'B'], 5: ['T6'], 6: ['4', '2', '2', 'S', 'B', 'T8'], 7: ['T8'], 8: ['2', '2', 'S'], 9: ['T2', 'C:TypeDefOrRef'],
  10: ['C:MemberRefParent', 'S', 'B'], 11: ['2', 'C:HasConstant', 'B'], 12: ['C:HasCustomAttribute', 'C:CustomAttributeType', 'B'], 13: ['C:HasFieldMarshal', 'B'], 14: ['2', 'C:HasDeclSecurity', 'B'], 15: ['2', '4', 'T2'], 16: ['4', 'T4'], 17: ['B'], 18: ['T2', 'T20'], 19: ['T20'],
  20: ['2', 'S', 'C:TypeDefOrRef'], 21: ['T2', 'T23'], 22: ['T23'], 23: ['2', 'S', 'B'], 24: ['2', 'T6', 'C:HasSemantics'], 25: ['T2', 'C:MethodDefOrRef', 'C:MethodDefOrRef'], 26: ['S'], 27: ['B'], 28: ['2', 'C:MemberForwarded', 'S', 'T26'], 29: ['4', 'T4'], 30: ['4', '4'], 31: ['4'],
  32: ['4', '2', '2', '2', '2', '4', 'B', 'S', 'S'], 33: ['4'], 34: ['4', '4', '4'], 35: ['2', '2', '2', '2', '4', 'B', 'S', 'S', 'B'], 36: ['4', 'T35'], 37: ['4', '4', '4', 'T35'], 38: ['4', 'S', 'B'], 39: ['4', '4', 'S', 'S', 'C:Implementation'], 40: ['4', '4', 'S', 'C:Implementation'], 41: ['T2', 'T2'], 42: ['2', '2', 'C:TypeOrMethodDef', 'S'], 43: ['C:MethodDefOrRef', 'B'], 44: ['T42', 'C:TypeDefOrRef'],
};
export const TABLE_NAMES = ['Module', 'TypeRef', 'TypeDef', 'FieldPtr', 'Field', 'MethodPtr', 'MethodDef', 'ParamPtr', 'Param', 'InterfaceImpl', 'MemberRef', 'Constant', 'CustomAttribute', 'FieldMarshal', 'DeclSecurity', 'ClassLayout', 'FieldLayout', 'StandAloneSig', 'EventMap', 'EventPtr', 'Event', 'PropertyMap', 'PropertyPtr', 'Property', 'MethodSemantics', 'MethodImpl', 'ModuleRef', 'TypeSpec', 'ImplMap', 'FieldRVA', 'ENCLog', 'ENCMap', 'Assembly', 'AssemblyProcessor', 'AssemblyOS', 'AssemblyRef', 'AssemblyRefProcessor', 'AssemblyRefOS', 'File', 'ExportedType', 'ManifestResource', 'NestedClass', 'GenericParam', 'MethodSpec', 'GenericParamConstraint'];
const PRIM: Record<number, string> = { 1: 'void', 2: 'bool', 3: 'char', 4: 'sbyte', 5: 'byte', 6: 'short', 7: 'ushort', 8: 'int', 9: 'uint', 10: 'long', 11: 'ulong', 12: 'float', 13: 'double', 14: 'string', 22: 'TypedReference', 24: 'nint', 25: 'nuint', 28: 'object' };

export interface NetMethod { token: number; name: string; rva: number; flags: number; impl: number; ret: string; params: { name: string; type: string }[]; hasThis: boolean; generics: string[]; access: string; mods: string[]; sig: string; pinvoke?: { module: string; name: string; flags: number }; type: NetType }
export interface NetField { token: number; name: string; type: string; flags: number; access: string; isStatic: boolean; literal?: string; rva?: number; offset?: number }
export interface NetType { token: number; name: string; ns: string; full: string; flags: number; kind: string; base: string; ifaces: string[]; fields: NetField[]; methods: NetMethod[]; props: { name: string; type: string; get?: string; set?: string }[]; events: { name: string; type: string }[]; generics: string[]; nested: string[]; attrs: string[]; declaring?: string; layout?: { pack: number; size: number } }

export class DotNet {
  readonly b: Bin; readonly pe: Pe; readonly tables: Row[][] = []; version = ''; runtime = ''; flags: string[] = []; entryToken = 0;
  #strings = 0; #blob = 0; #guid = 0; #us = 0; #usSize = 0; #strSize = 0;
  #types: NetType[] | null = null;
  streams: { name: string; size: number }[] = [];
  /** Debug information (portable PDB): variable names, lines. */
  debugInfo: Ppdb | null = null;
  readonly enumCache = new Map<string, boolean>();
  resourcesRva = 0; strongName = false; r2r = false; warnings: string[] = [];
  constructor(data: Uint8Array, pe = parsePe(data, { entropies: false, runtime: false })) {
    this.b = new Bin(data);
    this.pe = pe;
    const o = pe.rvaToOff(pe.dirs[14].rva);
    if (!pe.dirs[14].rva || o < 0) throw new Error('No CLI header: this PE is not a .NET assembly');
    const b = this.b, mdRva = b.u32(o + 8);
    const fl = b.u32(o + 16);
    this.flags = [[1, 'ILONLY'], [2, '32BITREQUIRED'], [4, 'IL_LIBRARY'], [8, 'STRONGNAMESIGNED'], [0x10, 'NATIVE_ENTRYPOINT'], [0x10000, 'TRACKDEBUGDATA'], [0x20000, '32BITPREFERRED']].filter(([m]) => fl & (m as number)).map((x) => x[1] as string);
    this.entryToken = b.u32(o + 20);
    this.resourcesRva = b.u32(o + 24);
    this.strongName = b.u32(o + 36) !== 0;
    this.r2r = b.u32(o + 64) !== 0;
    this.runtime = `${b.u16(o + 4)}.${b.u16(o + 6)}`;
    this.#metadata(pe.rvaToOff(mdRva));
  }
  #metadata(md: number) {
    const b = this.b;
    if (b.u32(md) !== 0x424a5342) throw new Error('.NET metadata: BSJB signature missing');
    const vl = b.u32(md + 12);
    this.version = b.fixstr(md + 16, vl);
    let p = md + 16 + vl + 2;
    const n = b.u16(p);
    p += 2;
    let tab = -1;
    for (let i = 0; i < n; i++) {
      const off = md + b.u32(p), size = b.u32(p + 4), name = b.cstr(p + 8, 32);
      p += 8 + ((name.length + 4) & ~3);
      this.streams.push({ name, size });
      if (name === '#Strings') { this.#strings = off; this.#strSize = size; } else if (name === '#Blob') this.#blob = off; else if (name === '#GUID') this.#guid = off; else if (name === '#US') { this.#us = off; this.#usSize = size; } else if (name === '#~' || name === '#-') tab = off;
    }
    if (tab < 0) throw new Error('Table stream missing');
    const heap = b.u8(tab + 6), valid = b.u64(tab + 8);
    const rows: number[] = [];
    p = tab + 24;
    for (let i = 0; i < 64; i++) if ((valid >> BigInt(i)) & 1n) { rows[i] = b.u32(p); p += 4; }
    if (heap & 0x40) p += 4;
    const ss = heap & 1 ? 4 : 2, gs = heap & 2 ? 4 : 2, bs = heap & 4 ? 4 : 2;
    const tsz = (t: number) => ((rows[t] ?? 0) > 0xffff ? 4 : 2);
    for (let t = 0; t < 45; t++) {
      this.tables[t] = [];
      if (!rows[t]) continue;
      const cols = SCHEMA[t].map((c) => {
        if (c === 'S') return { k: 'S', n: ss }; if (c === 'G') return { k: 'G', n: gs }; if (c === 'B') return { k: 'B', n: bs };
        if (c[0] === 'T') return { k: 'T', n: tsz(Number(c.slice(1))) };
        if (c[0] === 'C') { const [bits, ts] = CODED[c.slice(2)]; return { k: 'C', bits, ts, n: ts.some((x) => x >= 0 && (rows[x] ?? 0) >= 2 ** (16 - bits)) ? 4 : 2 }; }
        return { k: 'N', n: Number(c) };
      });
      const rowSize = cols.reduce((a, c) => a + c.n, 0);
      for (let i = 0; i < rows[t]; i++) {
        if (!b.has(p, rowSize)) { this.warnings.push(`Table ${TABLE_NAMES[t]} truncated`); break; }
        const r: Row = [];
        for (const c of cols as any[]) {
          const v = c.n === 4 ? b.u32(p) : b.u16(p);
          p += c.n;
          if (c.k === 'C') { const tg = v & ((1 << c.bits) - 1); r.push([c.ts[tg] ?? -1, v >>> c.bits]); } else r.push(v);
        }
        this.tables[t].push(r);
      }
    }
  }
  str(i: number): string { return i < this.#strSize ? this.b.cstr(this.#strings + i, 2048, 'utf8') : ''; }
  guid(i: number): string { return i ? this.b.guid(this.#guid + (i - 1) * 16) : ''; }
  blob(i: number): Buffer {
    const b = this.b;
    let p = this.#blob + i;
    if (!b.has(p, 1)) return Buffer.alloc(0);
    const c = b.u8(p);
    let n: number;
    if (!(c & 0x80)) { n = c; p += 1; } else if (!(c & 0x40)) { n = ((c & 0x3f) << 8) | b.u8(p + 1); p += 2; } else { n = ((c & 0x1f) << 24) | (b.u8(p + 1) << 16) | (b.u8(p + 2) << 8) | b.u8(p + 3); p += 4; }
    return b.slice(p, n);
  }
  userString(tok: number): string {
    const i = tok & 0xffffff;
    if (i >= this.#usSize) return '';
    const b = this.b;
    let p = this.#us + i;
    const c = b.u8(p);
    let n: number;
    if (!(c & 0x80)) { n = c; p += 1; } else if (!(c & 0x40)) { n = ((c & 0x3f) << 8) | b.u8(p + 1); p += 2; } else { n = ((c & 0x1f) << 24) | (b.u8(p + 1) << 16) | (b.u8(p + 2) << 8) | b.u8(p + 3); p += 4; }
    return n > 1 ? b.slice(p, n - 1).toString('utf16le') : '';
  }
  /** Position of the literal strings in the file (stream #US), and its size. */
  get userStringsAt(): number { return this.#us; }
  get userStringsSize(): number { return this.#usSize; }
  *userStrings(): Generator<{ offset: number; text: string }> {
    for (let i = 1; i < this.#usSize;) { const c = this.b.u8(this.#us + i); const [n, h] = !(c & 0x80) ? [c, 1] : !(c & 0x40) ? [((c & 0x3f) << 8) | this.b.u8(this.#us + i + 1), 2] : [((c & 0x1f) << 24) | (this.b.u8(this.#us + i + 1) << 16) | (this.b.u8(this.#us + i + 2) << 8) | this.b.u8(this.#us + i + 3), 4]; if (n > 1) yield { offset: i, text: this.userString(i) }; i += n + h; if (!n) i = Math.max(i, 1); }
  }
  // ---------- Names ----------
  typeName(t: number, i: number): string {
    if (!i) return '';
    if (t === 2) { const r = this.tables[2][i - 1]; if (!r) return '?'; const ns = this.str(r[2]), nm = this.str(r[1]), enc = this.#enclosing().get(i); return enc ? `${this.typeName(2, enc)}.${nm}` : ns ? `${ns}.${nm}` : nm; }
    if (t === 1) { const r = this.tables[1][i - 1]; if (!r) return '?'; const ns = this.str(r[2]), nm = this.str(r[1]); return r[0][0] === 1 ? `${this.typeName(1, r[0][1])}.${nm}` : ns ? `${ns}.${nm}` : nm; }
    if (t === 27) { const r = this.tables[27][i - 1]; return r ? this.sigType(new Cursor(this.blob(r[0]))) : '?'; }
    return '?';
  }
  #enc?: Map<number, number>;
  #enclosing() { return (this.#enc ??= new Map(this.tables[41].map((r) => [r[0], r[1]]))); }
  #compressed(c: Cursor): number { const a = c.ru8(); if (!(a & 0x80)) return a; if (!(a & 0x40)) return ((a & 0x3f) << 8) | c.ru8(); return ((a & 0x1f) << 24) | (c.ru8() << 16) | (c.ru8() << 8) | c.ru8(); }
  #generic: { type: string[]; method: string[] } = { type: [], method: [] };
  sigType(c: Cursor): string {
    if (c.eof) return '?';
    const e = c.ru8();
    if (PRIM[e]) return PRIM[e];
    switch (e) {
      case 0x0f: return this.sigType(c) + '*';
      case 0x10: return 'ref ' + this.sigType(c);
      case 0x11: case 0x12: { const v = this.#compressed(c); return simplify(this.typeName([2, 1, 27][v & 3], v >>> 2)); }
      case 0x13: { const n = this.#compressed(c); return this.#generic.type[n] ?? `T${n}`; }
      case 0x14: { const t = this.sigType(c), rank = this.#compressed(c), sizes: number[] = []; const ns = this.#compressed(c); for (let i = 0; i < ns; i++) sizes.push(this.#compressed(c)); const nl = this.#compressed(c); for (let i = 0; i < nl; i++) this.#compressed(c); return `${t}[${rank === 1 && sizes.length ? sizes[0] : ','.repeat(Math.max(0, rank - 1))}]`; }
      case 0x15: { c.ru8(); const v = this.#compressed(c), n = this.#compressed(c), a: string[] = []; for (let i = 0; i < n; i++) a.push(this.sigType(c)); const nm = simplify(this.typeName([2, 1, 27][v & 3], v >>> 2)).replace(/`\d+/g, ''); return nm === 'Nullable' ? `${a[0]}?` : `${nm}<${a.join(', ')}>`; }
      case 0x1b: { const s = this.sigMethod(c); return `delegate*<${[...s.params, s.ret].join(', ')}>`; }
      case 0x1d: return this.sigType(c) + '[]';
      case 0x1e: { const n = this.#compressed(c); return this.#generic.method[n] ?? `M${n}`; }
      case 0x1f: case 0x20: { this.#compressed(c); return this.sigType(c); }
      case 0x41: return this.sigType(c);
      case 0x45: return this.sigType(c);
      default: return `?${hex(e)}`;
    }
  }
  sigMethod(c: Cursor): { hasThis: boolean; ret: string; params: string[]; generic: number; vararg: boolean } {
    const f = c.ru8();
    const g = f & 0x10 ? this.#compressed(c) : 0;
    const n = this.#compressed(c), ret = this.sigType(c), params: string[] = [];
    for (let i = 0; i < n && !c.eof; i++) params.push(this.sigType(c));
    return { hasThis: !!(f & 0x20), ret, params, generic: g, vararg: (f & 0xf) === 5 };
  }
  // ---------- Types ----------
  get types(): NetType[] {
    if (this.#types) return this.#types;
    const T = this.tables, out: NetType[] = [];
    const gp = new Map<string, string[]>();
    for (const r of T[42]) { const k = `${r[2][0]}:${r[2][1]}`; const l = gp.get(k) ?? []; l[r[0]] = this.str(r[3]); gp.set(k, l); }
    const consts = new Map<number, string>();
    for (const r of T[11]) if (r[1][0] === 4) consts.set(r[1][1], this.#constant(r[0] & 0xff, this.blob(r[2])));
    const frva = new Map(T[29].map((r) => [r[1], r[0]])), foff = new Map(T[16].map((r) => [r[1], r[0]]));
    const impl = new Map<number, any>();
    for (const r of T[28]) if (r[1][0] === 6) impl.set(r[1][1], { flags: r[0], name: this.str(r[2]), module: this.str(T[26][r[3] - 1]?.[0] ?? 0) });
    const layout = new Map(T[15].map((r) => [r[2], { pack: r[0], size: r[1] }]));
    const ifs = new Map<number, string[]>();
    for (const r of T[9]) ifs.set(r[0], [...(ifs.get(r[0]) ?? []), simplify(this.typeName(r[1][0], r[1][1]))]);
    const attrs = new Map<string, string[]>();
    for (const r of T[12]) { const k = `${r[0][0]}:${r[0][1]}`; if (r[0][0] !== 2 && r[0][0] !== 32) continue; const n = r[1][0] === 10 ? (() => { const m = T[10][r[1][1] - 1]; return m ? this.typeName(m[0][0], m[0][1]) : ''; })() : r[1][0] === 6 ? this.#ownerName(r[1][1]) : ''; if (n) attrs.set(k, [...(attrs.get(k) ?? []), n.split('.').pop()!.replace(/Attribute$/, '')]); }
    const nest = new Map<number, string[]>();
    for (const r of T[41]) nest.set(r[1], [...(nest.get(r[1]) ?? []), this.str(T[2][r[0] - 1]?.[1] ?? 0)]);
    const semGet = new Map<number, [number, number][]>();
    for (const r of T[24]) if (r[2][0] === 23) semGet.set(r[2][1], [...(semGet.get(r[2][1]) ?? []), [r[0], r[1]]]);
    for (let i = 0; i < T[2].length; i++) {
      const r = T[2][i], nx = T[2][i + 1], base = r[3][1] ? this.typeName(r[3][0], r[3][1]) : '';
      const generics = gp.get(`2:${i + 1}`) ?? [];
      this.#generic = { type: generics, method: [] };
      const kind = r[0] & 0x20 ? 'interface' : base === 'System.Enum' ? 'enum' : base === 'System.ValueType' ? 'struct' : base === 'System.MulticastDelegate' ? 'delegate' : 'class';
      const t: NetType = { token: 0x02000001 + i, name: this.str(r[1]), ns: this.str(r[2]), full: this.typeName(2, i + 1), flags: r[0], kind, base, ifaces: ifs.get(i + 1) ?? [], fields: [], methods: [], props: [], events: [], generics, nested: nest.get(i + 1) ?? [], attrs: attrs.get(`2:${i + 1}`) ?? [], declaring: this.#enclosing().has(i + 1) ? this.typeName(2, this.#enclosing().get(i + 1)!) : undefined, layout: layout.get(i + 1) };
      for (let f = r[4]; f < (nx ? nx[4] : T[4].length + 1) && f <= T[4].length; f++) {
        const fr = T[4][f - 1];
        if (!fr) break;
        const c = new Cursor(this.blob(fr[2]));
        let ty = '?';
        try { c.ru8(); ty = this.sigType(c); } catch { /* damaged signature */ }
        t.fields.push({ token: 0x04000000 + f, name: this.str(fr[1]), type: ty, flags: fr[0], access: ACC[fr[0] & 7], isStatic: !!(fr[0] & 0x10), literal: consts.get(f), rva: frva.get(f), offset: foff.get(f) });
      }
      for (let m = r[5]; m < (nx ? nx[5] : T[6].length + 1) && m <= T[6].length; m++) t.methods.push(this.#method(m, t, gp.get(`6:${m}`) ?? [], impl.get(m)));
      out.push(t);
    }
    for (let i = 0; i < T[21].length; i++) { const r = T[21][i], nx = T[21][i + 1], t = out[r[0] - 1]; if (!t) continue; this.#generic = { type: t.generics, method: [] }; for (let p = r[1]; p < (nx ? nx[1] : T[23].length + 1) && p <= T[23].length; p++) { const pr = T[23][p - 1]; let ty = '?'; try { const c = new Cursor(this.blob(pr[2])); c.ru8(); this.#compressed(c); ty = this.sigType(c); } catch { /* ignored */ } const sem = semGet.get(p) ?? []; t.props.push({ name: this.str(pr[1]), type: ty, get: sem.some(([s]) => s === 2) ? 'get' : undefined, set: sem.some(([s]) => s === 1) ? 'set' : undefined }); } }
    for (let i = 0; i < T[18].length; i++) { const r = T[18][i], nx = T[18][i + 1], t = out[r[0] - 1]; if (!t) continue; for (let p = r[1]; p < (nx ? nx[1] : T[20].length + 1) && p <= T[20].length; p++) { const e = T[20][p - 1]; t.events.push({ name: this.str(e[1]), type: simplify(this.typeName(e[2][0], e[2][1])) }); } }
    return (this.#types = out);
  }
  #constant(t: number, v: Buffer): string {
    try {
      switch (t) { case 2: return v[0] ? 'true' : 'false'; case 3: return JSON.stringify(String.fromCharCode(v.readUInt16LE(0))).replace(/^"|"$/g, "'"); case 4: return String(v.readInt8(0)); case 5: return String(v[0]); case 6: return String(v.readInt16LE(0)); case 7: return String(v.readUInt16LE(0)); case 8: return String(v.readInt32LE(0)); case 9: return String(v.readUInt32LE(0)); case 10: return String(v.readBigInt64LE(0)); case 11: return String(v.readBigUInt64LE(0)); case 12: return String(v.readFloatLE(0)); case 13: return String(v.readDoubleLE(0)); case 14: return JSON.stringify(v.toString('utf16le')); case 18: return 'null'; }
    } catch { /* ignored */ }
    return '?';
  }
  #method(m: number, t: NetType, generics: string[], pinvoke?: any): NetMethod {
    const T = this.tables, r = T[6][m - 1], nx = T[6][m];
    const name = this.str(r[3]);
    this.#generic = { type: t.generics, method: generics };
    let sig = { hasThis: false, ret: '?', params: [] as string[] };
    try { sig = this.sigMethod(new Cursor(this.blob(r[4]))); } catch { /* damaged signature */ }
    const names: string[] = [];
    for (let p = r[5]; p < (nx ? nx[5] : T[8].length + 1) && p <= T[8].length; p++) { const pr = T[8][p - 1]; if (pr && pr[1] > 0) names[pr[1] - 1] = this.str(pr[2]); }
    const params = sig.params.map((type, i) => ({ type, name: names[i] || `arg${i}` })), fl = r[2];
    const mods = [fl & 0x10 ? 'static' : '', fl & 0x400 ? 'abstract' : fl & 0x40 && !(fl & 0x100) ? 'virtual' : fl & 0x40 ? 'override' : '', fl & 0x20 && fl & 0x40 ? 'sealed' : '', fl & 0x2000 ? 'extern' : ''].filter(Boolean);
    const shown = name === '.ctor' || name === '.cctor' ? simplify(t.name).replace(/`\d+$/, '') : `${sig.ret} ${name}`;
    return { token: 0x06000000 + m, name, rva: r[0], impl: r[1], flags: fl, ret: sig.ret, params, hasThis: sig.hasThis, generics, access: ACC[fl & 7], mods, pinvoke, type: t, sig: `${ACC[fl & 7]} ${mods.length ? mods.join(' ') + ' ' : ''}${shown}${generics.length ? `<${generics.join(', ')}>` : ''}(${params.map((p) => `${p.type} ${p.name}`).join(', ')})` };
  }
  #owner?: Map<number, NetType>;
  #ownerName(m: number): string { const T = this.tables[2]; let lo = 0; for (let i = 0; i < T.length; i++) if (T[i][5] <= m) lo = i; else break; return this.typeName(2, lo + 1); }
  ownerOf(m: number): NetType | undefined { if (!this.#owner) { this.#owner = new Map(); for (const t of this.types) for (const x of t.methods) this.#owner.set(x.token & 0xffffff, t); } return this.#owner.get(m); }
  findType(q: string): NetType | undefined { const l = q.toLowerCase(); return this.types.find((t) => t.full === q) ?? this.types.find((t) => t.name === q) ?? this.types.find((t) => t.full.toLowerCase() === l || t.name.toLowerCase() === l) ?? this.types.find((t) => t.full.toLowerCase().includes(l)); }
  findMethods(q: string): NetMethod[] { const tok = /^(0x)?0?6[0-9a-f]{6}$/i.test(q) ? parseInt(q.replace(/^0x/, ''), 16) : 0; const out: NetMethod[] = []; const l = q.toLowerCase(); for (const t of this.types) for (const m of t.methods) if (m.token === tok || `${t.full}.${m.name}`.toLowerCase() === l || `${t.full}::${m.name}`.toLowerCase() === l || m.name.toLowerCase() === l) out.push(m); if (!out.length && /\w(?:\.|::)\w/.test(q)) { const tail = '.' + l.replace(/::/g, '.'); for (const t of this.types) for (const m of t.methods) if (`.${t.full}.${m.name}`.toLowerCase().endsWith(tail)) out.push(m); } return out; }
  /** Readable name of a token. */
  token(tok: number): string { return this.tokenInfo(tok).text; }
  tokenInfo(tok: number): { text: string; owner?: string; name?: string; sig?: ReturnType<DotNet['sigMethod']>; ftype?: string; isField?: boolean; targs?: string[] } {
    const t = tok >>> 24, i = tok & 0xffffff, T = this.tables;
    try {
      switch (t) {
        case 1: case 2: case 0x1b: { const n = simplify(this.typeName(t === 0x1b ? 27 : t, i)); return { text: n, name: n }; }
        case 4: { const f = T[4][i - 1]; const ty = this.types.find((x) => x.fields.some((y) => y.token === tok)); const c = new Cursor(this.blob(f[2])); c.ru8(); return { text: `${simplify(ty?.full ?? '?')}.${this.str(f[1])}`, owner: simplify(ty?.full ?? '?'), name: this.str(f[1]), ftype: this.sigType(c), isField: true }; }
        case 6: { const r = T[6][i - 1], o = simplify(this.ownerOf(i)?.full ?? '?'), nm = this.str(r[3]), save = this.#generic; this.#generic = { type: this.ownerOf(i)?.generics ?? [], method: [] }; const s = this.sigMethod(new Cursor(this.blob(r[4]))); this.#generic = save; return { text: `${o}.${nm}(${s.params.join(', ')})`, owner: o, name: nm, sig: s }; }
        case 0x0a: {
          const r = T[10][i - 1], o = r[0][0] === 6 ? this.token(0x06000000 + r[0][1]) : r[0][0] === 26 ? this.str(T[26][r[0][1] - 1]?.[0] ?? 0) : simplify(this.typeName(r[0][0], r[0][1])), nm = this.str(r[1]), bl = this.blob(r[2]);
          if (bl[0] === 6) { const c = new Cursor(bl); c.ru8(); return { text: `${o}.${nm}`, owner: o, name: nm, ftype: this.sigType(c), isField: true }; }
          const s = this.sigMethod(new Cursor(bl));
          return { text: `${o}.${nm}(${s.params.join(', ')})`, owner: o, name: nm, sig: s };
        }
        case 0x2b: { const r = T[43][i - 1], inner = this.tokenInfo((r[0][0] === 6 ? 0x06000000 : 0x0a000000) + r[0][1]); const c = new Cursor(this.blob(r[1])); c.ru8(); const n = this.#compressed(c), a: string[] = []; for (let k = 0; k < n; k++) a.push(this.sigType(c)); return { ...inner, targs: a, text: inner.text.replace(/\(/, `<${a.join(', ')}>(`) }; }
        case 0x11: { const r = T[17][i - 1], s = this.sigMethod(new Cursor(this.blob(r[0]))); return { text: `calli ${s.ret}(${s.params.join(', ')})`, sig: s }; }
        case 0x70: return { text: JSON.stringify(this.userString(tok)) };
      }
    } catch { /* invalid token */ }
    return { text: hex(tok, 8) };
  }
  assembly() { const r = this.tables[32][0]; return r ? { name: this.str(r[7]), version: `${r[1]}.${r[2]}.${r[3]}.${r[4]}`, culture: this.str(r[8]) || 'neutral', publicKeyToken: r[6] && this.blob(r[6]).length > 8 ? sha1(this.blob(r[6])).slice(-16).match(/../g)!.reverse().join('') : null } : null; }
  references() { return this.tables[35].map((r) => ({ name: this.str(r[6]), version: `${r[0]}.${r[1]}.${r[2]}.${r[3]}`, token: this.blob(r[5]).toString('hex') })); }
  resources() {
    return this.tables[40].map((r) => { const name = this.str(r[2]), o = this.pe.rvaToOff(this.resourcesRva + r[0]); const emb = r[3][1] === 0; return { name, embedded: emb, public: (r[1] & 7) === 1, offset: emb && o >= 0 ? o + 4 : -1, size: emb && o >= 0 ? this.b.u32(o) : 0, implementation: emb ? undefined : r[3] }; });
  }
  pinvokes() { return this.types.flatMap((t) => t.methods.filter((m) => m.pinvoke).map((m) => ({ method: `${t.full}.${m.name}`, dll: m.pinvoke!.module, entry: m.pinvoke!.name, sig: m.sig }))); }
  /** Obfuscation hints. */
  obfuscation(): string[] {
    const out: string[] = [], names = this.types.map((t) => t.name), attrs = new Set(this.types.flatMap((t) => t.attrs));
    for (const [re, n] of [[/ConfusedBy|Confuser/i, 'ConfuserEx'], [/Dotfuscator/i, 'Dotfuscator'], [/SmartAssembly/i, 'SmartAssembly'], [/Obfuscar/i, 'Obfuscar'], [/Reactor/i, '.NET Reactor'], [/Babel/i, 'Babel'], [/Eazfuscator/i, 'Eazfuscator'], [/Agile|CliSecure/i, 'Agile.NET'], [/Crypto ?Obfuscator/i, 'Crypto Obfuscator'], [/Costura/i, 'Costura (assembly merging)'], [/Themida|WinLicense/i, 'Themida']] as [RegExp, string][]) if ([...attrs, ...names, ...this.references().map((r) => r.name), ...this.resources().map((r) => r.name)].some((x) => re.test(x))) out.push(n);
    const weird = names.filter((n) => /[^\x20-\x7e]/.test(n) || /^[a-zA-Z]$|^[a-z]{1,2}$/.test(n)).length;
    if (names.length > 10 && weird > names.length * 0.4) out.push(`unreadable names (${Math.round((weird * 100) / names.length)}% of the types)`);
    if (this.streams.some((s) => !['#~', '#-', '#Strings', '#US', '#GUID', '#Blob', '#Pdb', '#JTD', '#Schema'].includes(s.name))) out.push('unusual metadata streams');
    return out;
  }

  // ---------- CIL ----------
  body(m: NetMethod): Body | null {
    if (!m.rva || (m.impl & 3) !== 0) return null;
    const o = this.pe.rvaToOff(m.rva), b = this.b;
    if (o < 0) return null;
    const h = b.u8(o);
    let code: number, size: number, maxStack = 8, locTok = 0, init = false, more = false;
    if ((h & 3) === 2) { size = h >> 2; code = o + 1; }
    else { const f = b.u16(o); maxStack = b.u16(o + 2); size = b.u32(o + 4); locTok = b.u32(o + 8); code = o + (f >> 12) * 4; init = !!(f & 0x10); more = !!(f & 8); }
    this.#generic = { type: m.type.generics, method: m.generics };
    const locals: string[] = [];
    if (locTok >>> 24 === 0x11) { try { const c = new Cursor(this.blob(this.tables[17][(locTok & 0xffffff) - 1][0])); c.ru8(); const n = this.#compressed(c); for (let i = 0; i < n; i++) locals.push(this.sigType(c)); } catch { /* ignored */ } }
    const eh: Body['eh'] = [];
    if (more) {
      let p = (code + size + 3) & ~3;
      for (let k = 0; k < 16 && b.has(p, 4); k++) {
        const kind = b.u8(p), fat = !!(kind & 0x40);
        const dsz = fat ? b.u24(p + 1) : b.u8(p + 1), n = Math.floor((dsz - 4) / (fat ? 24 : 12));
        for (let i = 0; i < n; i++) {
          const q = p + 4 + i * (fat ? 24 : 12);
          if (!b.has(q, fat ? 24 : 12)) break;
          const [fl, ts, tl, hs, hl, ct] = fat ? [b.u32(q), b.u32(q + 4), b.u32(q + 8), b.u32(q + 12), b.u32(q + 16), b.u32(q + 20)] : [b.u16(q), b.u16(q + 2), b.u8(q + 4), b.u16(q + 5), b.u8(q + 7), b.u32(q + 8)];
          eh.push({ kind: fl === 0 ? 'catch' : fl === 1 ? 'filter' : fl === 2 ? 'finally' : 'fault', tryStart: ts, tryEnd: ts + tl, hStart: hs, hEnd: hs + hl, type: fl === 0 ? this.token(ct) : undefined, filter: fl === 1 ? ct : undefined });
        }
        if (!(kind & 0x80)) break;
        p = (p + dsz + 3) & ~3;
      }
    }
    const ins: Ins[] = [], c = new Cursor(b.slice(code, size));
    while (!c.eof) {
      const off = c.pos;
      try {
        let op = c.ru8();
        if (op === 0xfe) op = 0xfe00 | c.ru8();
        const d = OPS.get(op);
        if (!d) { ins.push({ off, op: `.byte ${hex(op)}`, kind: 'none', arg: null, len: c.pos - off }); continue; }
        let arg: any = null;
        switch (d[1]) {
          case 'i1': arg = c.ri8(); break; case 'u1': arg = c.ru8(); break; case 'u2': arg = c.ru16(); break; case 'i4': arg = c.ri32(); break; case 'i8': arg = c.ru64(); arg = BigInt.asIntN(64, arg); break;
          case 'r4': arg = c.f32(c.pos); c.pos += 4; break; case 'r8': arg = c.rf64(); break; case 'tok': arg = c.ru32(); break;
          case 'b1': arg = c.ri8(); arg += c.pos; break; case 'b4': arg = c.ri32(); arg += c.pos; break;
          case 'sw': { const n = c.ru32(), t: number[] = []; for (let i = 0; i < n && i < 65536; i++) t.push(c.ri32()); arg = t.map((x) => x + c.pos); break; }
        }
        ins.push({ off, op: d[0], kind: d[1], arg, len: c.pos - off });
      } catch { break; }
    }
    return { size, maxStack, init, locals, eh, ins };
  }
  il(m: NetMethod): string {
    const b = this.body(m);
    if (!b) return m.pinvoke ? `// P/Invoke ${m.pinvoke.module}!${m.pinvoke.name}` : '// no IL body';
    const L = (o: number) => `IL_${o.toString(16).padStart(4, '0')}`;
    const out = [`// ${m.type.full}::${m.sig}`, `// size ${b.size} B, max stack ${b.maxStack}`];
    if (b.locals.length) out.push(`.locals ${b.init ? 'init ' : ''}(${b.locals.map((l, i) => `[${i}] ${l}`).join(', ')})`);
    for (const e of b.eh) out.push(`// .try ${L(e.tryStart)}-${L(e.tryEnd)} ${e.kind}${e.type ? ' ' + e.type : ''} ${L(e.hStart)}-${L(e.hEnd)}`);
    for (const i of b.ins) {
      const a = i.kind === 'tok' ? this.token(i.arg) : i.kind === 'b1' || i.kind === 'b4' ? L(i.arg) : i.kind === 'sw' ? `(${i.arg.map(L).join(', ')})` : i.arg === null ? '' : String(i.arg);
      out.push(`${L(i.off)}: ${i.op.padEnd(14)} ${a}`.trimEnd());
    }
    return out.join('\n');
  }

  /** Rebuilt C#. */
  csharp(m: NetMethod): string {
    const at = this.debugInfo?.points(m.token & 0xffffff).find((q) => q.line !== 0xfeefee), b = this.body(m), head = `${at ? `// ${this.debugInfo!.docs[at.doc - 1]?.name ?? '?'}:${at.line}\n` : ''}${m.sig}`;
    if (!b) return m.pinvoke ? `[DllImport("${m.pinvoke.module}", EntryPoint = "${m.pinvoke.name}")]\n${head};` : `${head};`;
    try { return new CilDecompiler(this, m, b).run(head); } catch (e: any) { return `${head}\n{\n    // decompilation failed (${e.message}); IL:\n${this.il(m).split('\n').map((l) => '    // ' + l).join('\n')}\n}`; }
  }
  typeSource(t: NetType, withBodies = true): string {
    const acc = ['internal', 'public', 'public', 'private', 'protected', 'internal', 'private protected', 'protected internal'][t.flags & 7];
    const abs = t.flags & 0x80 && t.flags & 0x100 ? 'static ' : t.flags & 0x80 && t.kind === 'class' ? 'abstract ' : t.flags & 0x100 && t.kind === 'class' ? 'sealed ' : '';
    const nm = t.name.replace(/`\d+$/, '') + (t.generics.length ? `<${t.generics.join(', ')}>` : '');
    const bases = [t.kind === 'class' && t.base && t.base !== 'System.Object' ? simplify(t.base) : '', ...t.ifaces].filter(Boolean);
    const out: string[] = [];
    if (t.ns) out.push(`namespace ${t.ns};`, '');
    for (const a of t.attrs) out.push(`[${a}]`);
    if (t.kind === 'enum') { const u = t.fields.find((f) => f.name === 'value__'); out.push(`${acc} enum ${nm} : ${u?.type ?? 'int'}`, '{', ...t.fields.filter((f) => f.literal !== undefined).map((f) => `    ${f.name} = ${f.literal},`), '}'); return out.join('\n'); }
    if (t.kind === 'delegate') { const inv = t.methods.find((x) => x.name === 'Invoke'); out.push(`${acc} delegate ${inv?.ret ?? 'void'} ${nm}(${inv?.params.map((p) => `${p.type} ${p.name}`).join(', ') ?? ''});`); return out.join('\n'); }
    out.push(`${acc} ${abs}${t.kind} ${nm}${bases.length ? ' : ' + bases.join(', ') : ''}`, '{');
    for (const f of t.fields) out.push(`    ${f.access} ${f.literal !== undefined ? 'const ' : f.isStatic ? 'static ' : ''}${f.flags & 0x20 && f.literal === undefined ? 'readonly ' : ''}${f.type} ${f.name}${f.literal !== undefined ? ` = ${f.literal}` : ''};${f.rva ? ` // data at RVA ${hex(f.rva)}` : ''}`);
    if (t.fields.length) out.push('');
    for (const p of t.props) out.push(`    ${p.type} ${p.name} { ${[p.get && 'get;', p.set && 'set;'].filter(Boolean).join(' ')} }`);
    for (const e of t.events) out.push(`    event ${e.type} ${e.name};`);
    if (t.props.length || t.events.length) out.push('');
    for (const x of t.methods) { if (!withBodies) { out.push(`    ${x.sig};`); continue; } out.push(...this.csharp(x).split('\n').map((l) => (l ? '    ' + l : l)), ''); }
    out.push('}');
    return out.join('\n');
  }
}

export interface Ins { off: number; op: string; kind: string; arg: any; len: number }
export interface Body { size: number; maxStack: number; init: boolean; locals: string[]; eh: { kind: string; tryStart: number; tryEnd: number; hStart: number; hEnd: number; type?: string; filter?: number }[]; ins: Ins[] }
const ACC = ['private', 'private', 'private protected', 'internal', 'protected', 'protected internal', 'public', 'public'];
const ALIAS: Record<string, string> = { 'System.Object': 'object', 'System.String': 'string', 'System.Int32': 'int', 'System.UInt32': 'uint', 'System.Int64': 'long', 'System.UInt64': 'ulong', 'System.Int16': 'short', 'System.UInt16': 'ushort', 'System.Byte': 'byte', 'System.SByte': 'sbyte', 'System.Boolean': 'bool', 'System.Char': 'char', 'System.Single': 'float', 'System.Double': 'double', 'System.Void': 'void', 'System.Decimal': 'decimal', 'System.IntPtr': 'nint', 'System.UIntPtr': 'nuint' };
export function simplify(n: string): string { return ALIAS[n] ?? n.replace(/^System\.(Collections\.Generic|Collections|Threading\.Tasks|Threading|IO|Text|Linq|Net|Reflection|Diagnostics|Runtime\.\w+|Globalization|Security\.Cryptography)\./, '').replace(/^System\.(?=[A-Z]\w*$)/, ''); }

const OPS = new Map<number, [string, string]>();
{
  const def = (s: string, start: number) => s.trim().split(/\s+/).forEach((x, i) => { if (x === '-') return; const [n, k] = x.split(':'); OPS.set(start + i, [n, k ?? 'none']); });
  def('nop break ldarg.0 ldarg.1 ldarg.2 ldarg.3 ldloc.0 ldloc.1 ldloc.2 ldloc.3 stloc.0 stloc.1 stloc.2 stloc.3 ldarg.s:u1 ldarga.s:u1 starg.s:u1 ldloc.s:u1 ldloca.s:u1 stloc.s:u1 ldnull ldc.i4.m1 ldc.i4.0 ldc.i4.1 ldc.i4.2 ldc.i4.3 ldc.i4.4 ldc.i4.5 ldc.i4.6 ldc.i4.7 ldc.i4.8 ldc.i4.s:i1 ldc.i4:i4 ldc.i8:i8 ldc.r4:r4 ldc.r8:r8 - dup pop jmp:tok call:tok calli:tok ret br.s:b1 brfalse.s:b1 brtrue.s:b1 beq.s:b1 bge.s:b1 bgt.s:b1 ble.s:b1 blt.s:b1 bne.un.s:b1 bge.un.s:b1 bgt.un.s:b1 ble.un.s:b1 blt.un.s:b1 br:b4 brfalse:b4 brtrue:b4 beq:b4 bge:b4 bgt:b4 ble:b4 blt:b4 bne.un:b4 bge.un:b4 bgt.un:b4 ble.un:b4 blt.un:b4 switch:sw ldind.i1 ldind.u1 ldind.i2 ldind.u2 ldind.i4 ldind.u4 ldind.i8 ldind.i ldind.r4 ldind.r8 ldind.ref stind.ref stind.i1 stind.i2 stind.i4 stind.i8 stind.r4 stind.r8 add sub mul div div.un rem rem.un and or xor shl shr shr.un neg not conv.i1 conv.i2 conv.i4 conv.i8 conv.r4 conv.r8 conv.u4 conv.u8 callvirt:tok cpobj:tok ldobj:tok ldstr:tok newobj:tok castclass:tok isinst:tok conv.r.un - - unbox:tok throw ldfld:tok ldflda:tok stfld:tok ldsfld:tok ldsflda:tok stsfld:tok stobj:tok conv.ovf.i1.un conv.ovf.i2.un conv.ovf.i4.un conv.ovf.i8.un conv.ovf.u1.un conv.ovf.u2.un conv.ovf.u4.un conv.ovf.u8.un conv.ovf.i.un conv.ovf.u.un box:tok newarr:tok ldlen ldelema:tok ldelem.i1 ldelem.u1 ldelem.i2 ldelem.u2 ldelem.i4 ldelem.u4 ldelem.i8 ldelem.i ldelem.r4 ldelem.r8 ldelem.ref stelem.i stelem.i1 stelem.i2 stelem.i4 stelem.i8 stelem.r4 stelem.r8 stelem.ref ldelem:tok stelem:tok unbox.any:tok', 0);
  def('conv.ovf.i1 conv.ovf.u1 conv.ovf.i2 conv.ovf.u2 conv.ovf.i4 conv.ovf.u4 conv.ovf.i8 conv.ovf.u8', 0xb3);
  def('refanyval:tok ckfinite', 0xc2); def('mkrefany:tok', 0xc6);
  def('ldtoken:tok conv.u2 conv.u1 conv.i conv.ovf.i conv.ovf.u add.ovf add.ovf.un mul.ovf mul.ovf.un sub.ovf sub.ovf.un endfinally leave:b4 leave.s:b1 stind.i conv.u', 0xd0);
  def('arglist ceq cgt cgt.un clt clt.un ldftn:tok ldvirtftn:tok - ldarg:u2 ldarga:u2 starg:u2 ldloc:u2 ldloca:u2 stloc:u2 localloc - endfilter unaligned.:u1 volatile. tail. initobj:tok constrained.:tok cpblk initblk no.:u1 rethrow - sizeof:tok refanytype readonly.', 0xfe00);
}

const KEYWORDS = new Set('abstract as base bool break byte case catch char checked class const continue decimal default delegate do double else enum event explicit extern false finally fixed float for foreach goto if implicit in int interface internal is lock long namespace new null object operator out override params private protected public readonly ref return sbyte sealed short sizeof stackalloc static string struct switch this throw true try typeof uint ulong unchecked unsafe ushort using virtual void volatile while'.split(' '));
class CilDecompiler {
  n: DotNet; m: NetMethod; b: Body; names: string[]; args: string[]; tmp = 0;
  /** Known type of an expression (call return, field, created object). */
  readonly ety = new Map<string, string>();
  /** Stack positions (block:rank) fed by different values depending on the path. */
  readonly mixed = new Set<string>();
  readonly stable = new Set<string>(['this']);
  /** Property reads still on the stack. */
  readonly getters = new Set<string>();
  carried = false; grew = false;
  constructor(n: DotNet, m: NetMethod, b: Body) {
    this.n = n; this.m = m; this.b = b;
    const cnt: Record<string, number> = {};
    this.names = b.locals.map((t) => { const k = typeTail(t).replace(/^ref /, '').toLowerCase().replace(/[^a-z]/g, '') || 'v'; const base = ({ int: 'num', string: 'text', bool: 'flag', object: 'obj', long: 'num', uint: 'num', byte: 'b', char: 'c', double: 'num', float: 'num', short: 'num', ushort: 'num', sbyte: 'num', ulong: 'num', decimal: 'num', nint: 'ptr', nuint: 'ptr' } as any)[k] ?? (KEYWORDS.has(k) ? k + 'Value' : k.length > 14 ? k.slice(0, 14) : k); cnt[base] = (cnt[base] ?? 0) + 1; return cnt[base] === 1 ? base : `${base}${cnt[base]}`; });
    this.args = [...(m.hasThis ? ['this'] : []), ...m.params.map((p) => p.name)];
    const dbg = n.debugInfo?.localNames(m.token & 0xffffff);
    if (dbg?.size) { const used = new Set(this.args); this.names = this.names.map((nm, i) => { const d = dbg.get(i)?.replace(/[^\w]/g, '_'); let k = d && /^[A-Za-z_]/.test(d) ? d : nm; while (used.has(k)) k += '_'; used.add(k); return k; }); }
  }
  run(head: string): string {
    const { ins, eh } = this.b;
    const at = new Map(ins.map((x, i) => [x.off, i]));
    const lead = new Set<number>([0]);
    for (const i of ins) {
      const nx = i.off + i.len;
      if (i.kind === 'b1' || i.kind === 'b4') { lead.add(i.arg); lead.add(nx); } else if (i.kind === 'sw') { i.arg.forEach((x: number) => lead.add(x)); lead.add(nx); } else if (/^(ret|throw|rethrow|endfinally|endfilter)$/.test(i.op)) lead.add(nx);
    }
    for (const e of eh) { lead.add(e.tryStart); lead.add(e.tryEnd); lead.add(e.hStart); lead.add(e.hEnd); if (e.filter) lead.add(e.filter); }
    const starts = [...lead].filter((x) => at.has(x)).sort((a, b) => a - b);
    const blocks = new Map<number, SBlock>();
    const build = () => {
      const entry = new Map<number, string[]>();
      this.tmp = 0; this.carried = false;
      for (const e of eh) { if (e.kind === 'catch' || e.kind === 'filter') entry.set(e.hStart, ['ex']); if (e.filter) entry.set(e.filter, ['ex']); }
      for (let s = 0; s < starts.length; s++) {
        const from = at.get(starts[s])!, to = s + 1 < starts.length ? at.get(starts[s + 1])! : ins.length;
        blocks.set(starts[s], this.block(starts[s], ins.slice(from, to), entry, starts[s + 1]));
      }
    };
    // Variables written at most once and never passed by address: their name stands for their value
    const wr = new Map<string, number>(), addr = new Set<string>(), bump = (k: string) => wr.set(k, (wr.get(k) ?? 0) + 1);
    for (const i of ins) { const q = i.op.match(/^(st|ld)(loc|arg)(a?)(?:\.(s|\d))?$/); if (!q) continue; const ix = q[4] !== undefined && q[4] !== 's' ? Number(q[4]) : i.arg, nm = q[2] === 'loc' ? this.names[ix] : this.args[ix]; if (!nm) continue; if (q[3]) addr.add(nm); else if (q[1] === 'st') { bump(nm); if (q[2] === 'arg') bump(nm); } }
    for (const nm of [...this.names, ...this.args]) if ((wr.get(nm) ?? 0) <= 1 && !addr.has(nm)) this.stable.add(nm);
    build();
    // A conflicting position can reveal others: repeat until stable
    for (let g = 0; g < 6 && this.carried && this.grew; g++) { this.grew = false; build(); }
    const tries: TryRegion[] = [];
    const groups = new Map<string, Body['eh']>();
    for (const e of eh) { const k = `${e.tryStart}-${e.tryEnd}`; groups.set(k, [...(groups.get(k) ?? []), e]); }
    for (const g of [...groups.values()].sort((a, b) => (b[0].tryEnd - b[0].tryStart) - (a[0].tryEnd - a[0].tryStart))) {
      const e0 = g[0], end = g.find((e) => e.kind === 'finally' || e.kind === 'fault');
      tries.push({ start: e0.tryStart, blocks: new Set(starts.filter((x) => x >= e0.tryStart && x < e0.tryEnd)), handlers: g.filter((e) => e.kind === 'catch' || e.kind === 'filter').map((e) => ({ head: e.kind === 'filter' ? 'catch (Exception ex) when (filter)' : e.type === 'object' ? 'catch' : `catch (${e.type} ex)`, block: e.hStart })), end: end?.hStart });
    }
    const body = structure(blocks, 0, tries, { temps: /^s\d+_\d+$/, nullable: true }).map((l) => l.replace(/^(\s*)([\w.]+) = \2 ([+-]) 1;$/, '$1$2$3$3;').replace(/^(\s*)([\w.]+) = \2 ([-+*\/%&|^]|<<|>>) ([\w.]+|\([^()]*\));$/, '$1$2 $3= $4;'));
    if (/^return;$/.test(body[body.length - 1]?.trim() ?? '') && !/^\s/.test(body[body.length - 1])) body.pop();
    const used = new Set<number>();
    const text = body.join('\n'), temps = [...new Set(text.match(/\bs\d+_\d+\b/g) ?? [])];
    this.names.forEach((n, i) => { if (new RegExp(`\\b${n}\\b`).test(text)) used.add(i); });
    return [head, '{', ...[...used].map((i) => `    ${this.b.locals[i]} ${this.names[i]};`), ...temps.map((x) => `    var ${x}; // stack value`), ...(used.size + temps.length ? [''] : []), ...body.map((l) => (/^L\d+:/.test(l) ? l : '    ' + l)), '}'].join('\n');
  }
  isEnum(t: string): boolean { let v = this.n.enumCache.get(t); if (v === undefined) { v = this.n.findType(t)?.kind === 'enum'; this.n.enumCache.set(t, v); } return v; }
  /** Kind of a simple expression: bool, number or reference. */
  typeOf(x: string): 'bool' | 'num' | 'ref' | '?' {
    const kind = (t: string): 'bool' | 'num' | 'ref' | '?' => (t === 'bool' ? 'bool' : /^(s?byte|u?short|u?int|u?long|char|nint|nuint|float|double)$/.test(t) ? 'num' : /^(T|M)\d+$|\?/.test(t) ? '?' : this.isEnum(t) ? 'num' : 'ref');
    const et = this.ety.get(x);
    if (et && et !== 'void') return kind(et);
    const l = this.names.indexOf(x);
    if (l >= 0) return kind(this.b.locals[l]);
    const p = this.m.params.find((q) => q.name === x);
    if (p) return kind(p.type);
    if (/^\((?:s?byte|u?short|u?int|u?long|char|nint|nuint)\)/.test(x) && !/ (?:==|!=|<|>|<=|>=|&&|\|\|) /.test(x)) return 'num';
    { const z = x.match(/^(\(.+?\)|[^()\s]+(?:\([^()]*\))?) ([&|^+*\/%-]|<<|>>) (.+)$/); if (z && !/ (?:==|!=|<|>|<=|>=|&&|\|\|) /.test(x)) { if (/[+*\/%-]|<<|>>/.test(z[2])) return 'num'; if (/^-?\d|^0x/.test(z[3]) || /^-?\d|^0x|^\(\((?:u?int|u?long|u?short|s?byte|nuint)\)/.test(z[1])) return 'num'; } }
    if (/^new |^"/.test(x) || / as [\w.<>]+$/.test(x)) return 'ref';
    if (/\.(Length|Count)$/.test(x)) return 'num';
    const fld = x.match(/^(?:this|[\w.]+)\.(\w+)$/);
    if (fld && x.startsWith('this.')) { const t = this.m.type.fields.find((q) => q.name === fld[1])?.type; if (t) return kind(t); }
    return '?';
  }
  block(id: number, ins: Ins[], entry: Map<number, string[]>, nextOff?: number): SBlock {
    const st: string[] = [...(entry.get(id) ?? [])], out: string[] = [], n = this.n;
    let term: Term = nextOff !== undefined ? { k: 'goto', to: nextOff } : { k: 'end' };
    const pop = () => st.pop() ?? 'stack';
    const P = (s: string) => (/^-?\d[\w.]*$|^"(?:[^"\\]|\\.)*"$/.test(s) ? s : /^[\w.$"'<>[\]]+(\(.*\))?$|^\(.*\)$/.test(s) && !/ (?:[-+*/%&|^<>=]|is|as) /.test(s) ? s : `(${s})`);
    /** Freezes the side-effect expressions still on the stack before an instruction. */
    const bare = (x: string) => x.replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)+'|\b\d[\w.]*/g, '0').replace(/\((?:s?byte|u?short|u?int|u?long|char|float|double|bool|nint|nuint)\)/g, '');
    const hasCall = (x: string) => { const b = bare(x); return /[\w>\]]\(|\bnew |\+\+|--|[^=!<>]=[^=]/.test(b); }, hasMem = (x: string) => /[\w)\]]\.[A-Za-z_]|\[|(?:^|[^\w)\] ] ?)\*[\w(]/.test(bare(x));
    const freeze = (i: number) => { const t = `tmp${++this.tmp}`; out.push(`var ${t} = ${st[i]};`); const ty = this.ety.get(st[i]); if (ty) this.ety.set(t, ty); st[i] = t; };
    const mention = (x: string, nm: string) => new RegExp(`(?<![\\w.])${nm.replace(/[^\w]/g, '')}(?!\\w)`).test(bare(x));
    /** Before a memory write or a call: freezes everything that reads memory or calls. */
    const spill = () => { for (let i = 0; i < st.length; i++) if (/^ref /.test(st[i]) ? hasCall(st[i]) : hasCall(st[i]) || hasMem(st[i])) freeze(i); };
    /** Before writing a local variable: freezes what depends on it, and the earlier calls. */
    const spillLocal = (nm: string, v: string) => { const c = hasCall(v); for (let i = 0; i < st.length; i++) if (hasCall(st[i]) || mention(st[i], nm) && st[i] !== `ref ${nm}` || (c && hasMem(st[i]) && !/^ref /.test(st[i]))) freeze(i); };
    const bin = (o: string) => { const b = pop(), a = pop(); st.push(`${P(a)} ${o} ${P(b)}`); };
    const loc = (i: number) => this.names[i] ?? `loc${i}`, arg = (i: number) => this.args[i] ?? `arg${i}`;
    const fixed = (x: string) => this.stable.has(x) || /^(?:-?\d[\w.]*|0x[0-9a-f]+L?|"(?:[^"\\]|\\.)*"|null|true|false|tmp\d+|s\d+_\d+|ex|typeof\([^()]*\))$/.test(x) || (/^ref \w+$/.test(x));
    /** Values left on the stack: a stable value common to all paths goes through as is, otherwise a variable carries it. */
    const carry = (targets: number[]) => {
      if (!st.length) return;
      this.carried = true;
      const vals = st.slice();
      for (const t of new Set(targets)) {
        const have = entry.get(t);
        const names = vals.map((x, k) => {
          const key = `${t}:${k}`, v = `s${t}_${k}`;
          if (!this.mixed.has(key)) {
            if (have ? have[k] !== x : !fixed(x)) { this.mixed.add(key); this.grew = true; }
            else return x;
          }
          return v;
        });
        for (let k = 0; k < vals.length; k++) { if (names[k] === vals[k] || names[k] !== `s${t}_${k}`) continue; for (let j = k + 1; j < vals.length; j++) if (mention(vals[j], names[k])) { const tn = `tmp${++this.tmp}`; out.push(`var ${tn} = ${vals[j]};`); vals[j] = tn; } out.push(`${names[k]} = ${vals[k]};`); const ty = this.ety.get(vals[k]); if (ty) this.ety.set(names[k], ty); if (hasCall(vals[k]) || hasMem(vals[k])) vals[k] = names[k]; }
        if (!have) entry.set(t, names);
      }
    };
    const call = (tok: number, isNew: boolean, virt: boolean) => {
      const inf = n.tokenInfo(tok), s = inf.sig;
      if (!s) { st.push(inf.text); return; }
      const a: string[] = [];
      for (let i = 0; i < s.params.length; i++) a.unshift(pop());
      const fixed = a.map((x, i) => (s.params[i] === 'bool' && (x === '0' || x === '1') ? (x === '1' ? 'true' : 'false') : s.params[i] === 'char' && /^\d+$/.test(x) && Number(x) >= 32 ? JSON.stringify(String.fromCharCode(Number(x))).replace(/^"|"$/g, "'") : x));
      const g = inf.targs?.length ? `<${inf.targs.join(', ')}>` : '';
      if (isNew) { const ex = /\[[,]*\]$/.test(inf.owner ?? '') ? `new ${inf.owner!.replace(/\[[,]*\]$/, '')}[${fixed.join(', ')}]` : `new ${inf.owner}(${fixed.join(', ')})`; this.ety.set(ex, inf.owner!); st.push(ex); return; }
      const o = s.hasThis ? pop() : inf.owner!, nm = inf.name!;
      let e: string;
      const m = nm.match(/^(get|set|add|remove)_(.+)$/);
      const obj = s.hasThis ? P(o.replace(/^ref (\w+)$/, '$1')) : o;
      if (m && m[1] === 'get') e = (m[2] === 'Item' || (m[2] === 'Chars' && inf.owner === 'string')) && fixed.length ? `${obj}[${fixed.join(', ')}]` : fixed.length ? `${obj}.${nm}(${fixed.join(', ')})` : `${obj}.${m[2]}`;
      else if (m && m[1] === 'set' && fixed.length) { e = m[2] === 'Item' && fixed.length > 1 ? `${obj}[${fixed.slice(0, -1).join(', ')}] = ${fixed[fixed.length - 1]}` : `${obj}.${m[2]} = ${fixed[0]}`; }
      else if (m && m[1] === 'add') e = `${obj}.${m[2]} += ${fixed[0]}`;
      else if (m && m[1] === 'remove') e = `${obj}.${m[2]} -= ${fixed[0]}`;
      else if (nm === '.ctor') e = o === 'this' ? `${inf.owner === simplify(this.m.type.full) ? 'this' : 'base'}(${fixed.join(', ')})` : `${obj} = new ${inf.owner}(${fixed.join(', ')})`;
      else if (nm === 'op_Equality') e = `${P(fixed[0])} == ${P(fixed[1])}`; else if (nm === 'op_Inequality') e = `${P(fixed[0])} != ${P(fixed[1])}`;
      else if (nm === 'op_Implicit' || nm === 'op_Explicit') e = nm === 'op_Implicit' ? fixed[0] : `(${s.ret})${P(fixed[0])}`;
      else if (nm === 'op_Addition') e = `${P(fixed[0])} + ${P(fixed[1])}`; else if (nm === 'op_Subtraction') e = `${P(fixed[0])} - ${P(fixed[1])}`;
      else if (nm === 'Concat' && inf.owner === 'string' && s.params.every((x) => x === 'string' || x === 'object')) e = fixed.map(P).join(' + ');
      else e = `${!virt && s.hasThis && o === 'this' && inf.owner !== simplify(this.m.type.full) ? 'base' : obj}.${nm}${g}(${fixed.join(', ')})`;
      if (s.ret === 'void') { spill(); out.push(e + ';'); } else { if (m?.[1] === 'get') this.getters.add(e); if (!/^[TM]\d+$/.test(s.ret)) this.ety.set(e, s.ret); st.push(e); }
    };
    const cmp = (o: string) => { const b = pop(), a = pop(); return `${P(a)} ${o} ${P(b)}`; };
    const truth = (x: string, neg: boolean) => { if (/ (==|!=|<|>|<=|>=|is|&&|\|\|) /.test(x) || /^!/.test(x) || /^(true|false)$/.test(x)) return neg ? `!(${x})`.replace(/^!\((.+) == (.+)\)$/, '$1 != $2').replace(/^!\((.+) != (.+)\)$/, '$1 == $2').replace(/^!\(!(.+)\)$/, '$1') : x; const ty = this.typeOf(x);
      if (ty === 'ref') return `${P(x)} ${neg ? '==' : '!='} null`;
      if (ty === 'num') return `${P(x)} ${neg ? '==' : '!='} 0`;
      return neg ? `!${P(x)}` : x; };
    for (const i of ins) {
      const op = i.op, a = i.arg, nx = i.off + i.len;
      let m: RegExpMatchArray | null;
      if (op === 'nop' || op === 'break' || /^(volatile|tail|unaligned|readonly|constrained|no)\.$/.test(op)) continue;
      if ((m = op.match(/^ldarg(?:\.s|\.(\d))?$/))) st.push(arg(m[1] !== undefined ? Number(m[1]) : a));
      else if (op === 'ldarga.s' || op === 'ldarga') st.push(`ref ${arg(a)}`);
      else if (op === 'starg.s' || op === 'starg') { const v = pop(); spillLocal(arg(a), v); out.push(`${arg(a)} = ${v};`); }
      else if ((m = op.match(/^ldloc(?:\.s|\.(\d))?$/))) st.push(loc(m[1] !== undefined ? Number(m[1]) : a));
      else if (op === 'ldloca.s' || op === 'ldloca') st.push(`ref ${loc(a)}`);
      else if ((m = op.match(/^stloc(?:\.s|\.(\d))?$/))) { const k = m[1] !== undefined ? Number(m[1]) : a, v = pop(); spillLocal(loc(k), v); out.push(`${loc(k)} = ${this.b.locals[k] === 'bool' && /^[01]$/.test(v) ? (v === '1' ? 'true' : 'false') : v};`); }
      else if (op === 'ldnull') st.push('null');
      else if ((m = op.match(/^ldc\.i4(?:\.(m1|\d|s))?$/))) st.push(m[1] === 'm1' ? '-1' : m[1] !== undefined && m[1] !== 's' ? m[1] : Math.abs(a) > 0xffff ? (a < 0 ? String(a) : hex(a)) : String(a));
      else if (op === 'ldc.i8') st.push(`${a}L`); else if (op === 'ldc.r4') st.push(`${a}f`); else if (op === 'ldc.r8') st.push(String(a));
      else if (op === 'dup') { const v = pop(); if (hasCall(v) || (hasMem(v) && !/^ref /.test(v))) { const t = `tmp${++this.tmp}`; if (hasCall(v)) spill(); out.push(`var ${t} = ${v};`); const ty = this.ety.get(v); if (ty) this.ety.set(t, ty); st.push(t, t); } else st.push(v, v); }
      else if (op === 'pop') { const v = pop(); if (hasCall(v)) { spill(); out.push(`${v};`); } else if (this.getters.has(v)) { spill(); out.push(`_ = ${v};`); } }
      else if (op === 'call' || op === 'callvirt') call(a, false, op === 'callvirt'); else if (op === 'newobj') call(a, true, false);
      else if (op === 'calli') { const inf = n.tokenInfo(a), f = pop(), args: string[] = []; for (let k = 0; k < (inf.sig?.params.length ?? 0); k++) args.unshift(pop()); const e = `${P(f)}(${args.join(', ')})`; if (inf.sig?.ret === 'void') { spill(); out.push(e + ';'); } else st.push(e); }
      else if (op === 'ret') { out.push(this.m.ret === 'void' ? 'return;' : `return ${this.m.ret === 'bool' && /^[01]$/.test(st[st.length - 1] ?? '') ? (pop() === '1' ? 'true' : 'false') : pop()};`); term = { k: 'end' }; }
      else if (op === 'throw') { out.push(`throw ${pop()};`); term = { k: 'end' }; } else if (op === 'rethrow') { out.push('throw;'); term = { k: 'end' }; }
      else if (op === 'endfinally' || op === 'endfilter') { if (op === 'endfilter') out.push(`// filter: ${pop()}`); term = { k: 'end' }; }
      else if (/^br(\.s)?$/.test(op)) { carry([a]); term = { k: 'goto', to: a }; } else if (/^leave/.test(op)) { st.length = 0; term = { k: 'goto', to: a }; }
      else if ((m = op.match(/^br(true|false)/))) { const c = truth(pop(), m[1] === 'false'); carry([a, nx]); term = { k: 'if', cond: c, then: a, else: nx }; }
      else if ((m = op.match(/^(beq|bge|bgt|ble|blt|bne)/))) { const c = cmp({ beq: '==', bge: '>=', bgt: '>', ble: '<=', blt: '<', bne: '!=' }[m[1] as 'beq']); carry([a, nx]); term = { k: 'if', cond: c, then: a, else: nx }; }
      else if (op === 'switch') { const e = pop(); carry([...a, nx]); term = { k: 'switch', expr: e, cases: a.map((t: number, k: number) => ({ labels: [String(k)], to: t })), def: nx }; }
      else if (/^ldind|^ldobj/.test(op)) { const p = pop(); st.push(p.startsWith('ref ') ? p.slice(4) : /^\w+$/.test(p) ? p : `*${P(p)}`); }
      else if (/^stind|^stobj/.test(op)) { const v = pop(), p = pop(); spill(); out.push(`${p.startsWith('ref ') ? p.slice(4) : /^\w+$/.test(p) ? p : `*${P(p)}`} = ${v};`); }
      else if (op === 'cpobj') { const v = pop(), p = pop(); out.push(`*${P(p)} = *${P(v)};`); }
      else if ((m = op.match(/^(add|sub|mul|div|rem|and|or|xor|shl|shr)/))) bin({ add: '+', sub: '-', mul: '*', div: '/', rem: '%', and: '&', or: '|', xor: '^', shl: '<<', shr: op === 'shr.un' ? '>>>' : '>>' }[m[1] as 'add']);
      else if (op === 'neg') st.push(`-${P(pop())}`); else if (op === 'not') st.push(`~${P(pop())}`);
      else if (op === 'ceq') { const b = pop(), x = pop(); st.push(b === '0' && (/ (==|!=|<|>|<=|>=|is) /.test(x) || this.typeOf(x) === 'bool') ? truth(x, true) : `${P(x)} == ${P(b)}`); } else if (/^cgt/.test(op)) { const b = pop(), x = pop(); st.push(op === 'cgt.un' && (b === 'null' || b === '0') ? `${P(x)} != ${b}` : `${P(x)} > ${P(b)}`); } else if (/^clt/.test(op)) st.push(cmp('<'));
      else if ((m = op.match(/^conv\.(?:ovf\.)?(\w+?)(?:\.un)?$/))) { const ty: any = { i1: 'sbyte', i2: 'short', i4: 'int', i8: 'long', u1: 'byte', u2: 'ushort', u4: 'uint', u8: 'ulong', r4: 'float', r8: 'double', i: 'nint', u: 'nuint', r: 'double' }; const v = pop(); st.push(m[1] === 'i4' && /\.(Length|Count)$/.test(v) && !/ /.test(v) ? v : `(${ty[m[1]] ?? m[1]})${P(v)}`); }
      else if (op === 'ldstr') st.push(JSON.stringify(n.userString(a)));
      else if (op === 'castclass' || op === 'unbox.any') st.push(`(${n.token(a)})${P(pop())}`); else if (op === 'unbox') st.push(`ref (${n.token(a)})${P(pop())}`); else if (op === 'isinst') { const ex = `${P(pop())} as ${n.token(a)}`; this.ety.set(ex, n.token(a)); st.push(ex); } else if (op === 'box') { /* transparent in C# */ }
      else if (op === 'ldfld' || op === 'ldflda') { const o = pop(), f = n.tokenInfo(a), ex = `${op === 'ldflda' ? 'ref ' : ''}${P(o.replace(/^ref /, ''))}.${f.name}`; if (f.ftype) this.ety.set(ex, f.ftype); st.push(ex); }
      else if (op === 'stfld') { const v = pop(), o = pop(), f = n.tokenInfo(a); spill(); out.push(`${P(o.replace(/^ref /, ''))}.${f.name} = ${f.ftype === 'bool' && /^[01]$/.test(v) ? (v === '1' ? 'true' : 'false') : v};`); }
      else if (op === 'ldsfld' || op === 'ldsflda') { const f = n.tokenInfo(a); const ex = `${op === 'ldsflda' ? 'ref ' : ''}${f.text}`; if (f.ftype) this.ety.set(ex, f.ftype); st.push(ex); } else if (op === 'stsfld') { const v = pop(), f = n.tokenInfo(a); spill(); out.push(`${f.text} = ${f.ftype === 'bool' && /^[01]$/.test(v) ? (v === '1' ? 'true' : 'false') : v};`); }
      else if (op === 'newarr') st.push(`new ${n.token(a)}[${pop()}]`); else if (op === 'ldlen') st.push(`${P(pop())}.Length`);
      else if (/^ldelem/.test(op)) { const k = pop(), x = pop(); st.push(`${op === 'ldelema' ? 'ref ' : ''}${P(x)}[${k}]`); } else if (/^stelem/.test(op)) { const v = pop(), k = pop(), x = pop(); spill(); out.push(`${P(x)}[${k}] = ${v};`); }
      else if (op === 'ldtoken') st.push(`typeof(${n.token(a)})`); else if (op === 'ldftn') st.push(cutTail(n.tokenInfo(a).text, '(')); else if (op === 'ldvirtftn') { const o = pop(); st.push(`${o}.${n.tokenInfo(a).name}`); }
      else if (op === 'initobj') { const p = pop(); spill(); out.push(`${p.replace(/^ref /, '')} = default;`); } else if (op === 'sizeof') st.push(`sizeof(${n.token(a)})`); else if (op === 'localloc') st.push(`stackalloc byte[${pop()}]`);
      else if (op === 'cpblk') { const s = pop(), f = pop(), t = pop(); out.push(`Buffer.MemoryCopy(${f}, ${t}, ${s});`); } else if (op === 'initblk') { const s = pop(), v = pop(), t = pop(); out.push(`memset(${t}, ${v}, ${s});`); }
      else if (op === 'arglist') st.push('__arglist'); else if (op === 'jmp') { out.push(`return ${n.token(a)};`); term = { k: 'end' }; }
      else out.push(`// ${op}`);
    }
    if (st.length && term.k === 'goto' && nextOff !== undefined && term.to === nextOff && !/^br/.test(ins[ins.length - 1]?.op ?? '')) carry([nextOff]);
    return { id, stmts: out, term };
  }
}
