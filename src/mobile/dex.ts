// DEX files (Android): complete reading, smali, cross-references.
import { mutf8, javaType, splitDesc } from '../managed/javaclass.ts';
import { plural } from '../util/cut.ts';

/** [name, format] per opcode. */
export const DOPS: [string, string][] = [];
{
  const F = '10x'; for (let i = 0; i < 256; i++) DOPS[i] = [`unused-${i.toString(16).padStart(2, '0')}`, F];
  const set = (at: number, fmt: string, names: string) => names.split(' ').forEach((n, i) => { DOPS[at + i] = [n, fmt]; });
  const each = (at: number, l: string) => l.split(' ').forEach((x, i) => { const [n, f] = x.split(':'); DOPS[at + i] = [n, f]; });
  each(0, 'nop:10x move:12x move/from16:22x move/16:32x move-wide:12x move-wide/from16:22x move-wide/16:32x move-object:12x move-object/from16:22x move-object/16:32x move-result:11x move-result-wide:11x move-result-object:11x move-exception:11x return-void:10x return:11x return-wide:11x return-object:11x const/4:11n const/16:21s const:31i const/high16:21h const-wide/16:21s const-wide/32:31i const-wide:51l const-wide/high16:21h const-string:21c const-string/jumbo:31c const-class:21c monitor-enter:11x monitor-exit:11x check-cast:21c instance-of:22c array-length:12x new-instance:21c new-array:22c filled-new-array:35c filled-new-array/range:3rc fill-array-data:31t throw:11x goto:10t goto/16:20t goto/32:30t packed-switch:31t sparse-switch:31t');
  set(0x2d, '23x', 'cmpl-float cmpg-float cmpl-double cmpg-double cmp-long');
  set(0x32, '22t', 'if-eq if-ne if-lt if-ge if-gt if-le'); set(0x38, '21t', 'if-eqz if-nez if-ltz if-gez if-gtz if-lez');
  const K = ['', '-wide', '-object', '-boolean', '-byte', '-char', '-short'];
  set(0x44, '23x', [...K.map((k) => 'aget' + k), ...K.map((k) => 'aput' + k)].join(' ')); set(0x52, '22c', [...K.map((k) => 'iget' + k), ...K.map((k) => 'iput' + k)].join(' ')); set(0x60, '21c', [...K.map((k) => 'sget' + k), ...K.map((k) => 'sput' + k)].join(' '));
  set(0x6e, '35c', 'invoke-virtual invoke-super invoke-direct invoke-static invoke-interface'); set(0x74, '3rc', 'invoke-virtual/range invoke-super/range invoke-direct/range invoke-static/range invoke-interface/range');
  set(0x7b, '12x', 'neg-int not-int neg-long not-long neg-float neg-double int-to-long int-to-float int-to-double long-to-int long-to-float long-to-double float-to-int float-to-long float-to-double double-to-int double-to-long double-to-float int-to-byte int-to-char int-to-short');
  const I = 'add sub mul div rem and or xor shl shr ushr'.split(' '), FL = 'add sub mul div rem'.split(' ');
  const bin = [...I.map((x) => x + '-int'), ...I.map((x) => x + '-long'), ...FL.map((x) => x + '-float'), ...FL.map((x) => x + '-double')];
  set(0x90, '23x', bin.join(' ')); set(0xb0, '12x', bin.map((x) => x + '/2addr').join(' '));
  set(0xd0, '22s', 'add-int/lit16 rsub-int mul-int/lit16 div-int/lit16 rem-int/lit16 and-int/lit16 or-int/lit16 xor-int/lit16'); set(0xd8, '22b', 'add-int/lit8 rsub-int/lit8 mul-int/lit8 div-int/lit8 rem-int/lit8 and-int/lit8 or-int/lit8 xor-int/lit8 shl-int/lit8 shr-int/lit8 ushr-int/lit8');
  each(0xfa, 'invoke-polymorphic:45cc invoke-polymorphic/range:4rcc invoke-custom:35c invoke-custom/range:3rc const-method-handle:21c const-method-type:21c');
}
export interface DIns { pc: number; op: number; name: string; fmt: string; regs: number[]; lit?: bigint; idx?: number; idx2?: number; target?: number; len: number; sw?: { keys: number[]; targets: number[] }; arr?: { width: number; data: Buffer; n: number } }
export interface DField { cls: string; name: string; type: string; flags: number; value?: any; idx: number }
export interface DMethod { cls: string; name: string; desc: string; params: string[]; ret: string; flags: number; codeOff: number; idx: number; direct: boolean }
export interface DClass { name: string; flags: number; superName: string; ifaces: string[]; source: string; fields: DField[]; methods: DMethod[]; annOff: number; dex: Dex; idx: number }
export interface DCode { regs: number; ins: number; outs: number; insns: DIns[]; tries: { start: number; end: number; handlers: { type: string | null; addr: number }[] }[]; debugOff: number; size: number }
export interface Ann { vis: number; type: string; values: [string, any][] }
export type EnumVal = { enum: { cls: string; name: string } };

export const accessFlags = (f: number, kind: 'c' | 'm' | 'f') => { const T: [number, string][] = [[1, 'public'], [2, 'private'], [4, 'protected'], [8, 'static'], [0x10, 'final'], ...(kind === 'm' ? ([[0x20, 'synchronized'], [0x40, 'bridge'], [0x80, 'varargs'], [0x100, 'native']] as [number, string][]) : kind === 'f' ? ([[0x40, 'volatile'], [0x80, 'transient']] as [number, string][]) : ([[0x200, 'interface']] as [number, string][])), [0x400, 'abstract'], [0x800, 'strictfp'], [0x1000, 'synthetic'], ...(kind === 'c' ? ([[0x2000, 'annotation']] as [number, string][]) : []), [0x4000, 'enum'], [0x10000, 'constructor'], [0x20000, 'declared-synchronized']]; return T.filter(([b]) => f & b).map(([, n]) => n).join(' '); };

export class Dex {
  readonly b: Buffer; readonly version: string; readonly name: string; readonly nStrings: number; readonly nTypes: number; readonly nProtos: number; readonly nFields: number; readonly nMethods: number; readonly nClasses: number;
  #so: number; #to: number; #po: number; #fo: number; #mo: number; #co: number; #str: (string | undefined)[]; #cls?: DClass[]; #callSites = 0; #handles = 0; #xr?: Map<string, { cls: DClass; m: DMethod; pc: number }[]>;
  constructor(data: Uint8Array, name = 'classes.dex') {
    const b = (this.b = Buffer.isBuffer(data) ? data : Buffer.from(data.buffer, data.byteOffset, data.byteLength));
    this.name = name;
    if (b.toString('latin1', 0, 4) !== 'dex\n') throw new Error(b.toString('latin1', 0, 4) === 'cdex' ? 'Compact DEX (cdex): extract the standard DEX from the VDEX' : 'DEX signature missing');
    this.version = b.toString('latin1', 4, 7);
    const u = (o: number) => b.readUInt32LE(o);
    this.nStrings = u(56); this.#so = u(60); this.nTypes = u(64); this.#to = u(68); this.nProtos = u(72); this.#po = u(76); this.nFields = u(80); this.#fo = u(84); this.nMethods = u(88); this.#mo = u(92); this.nClasses = u(96); this.#co = u(100);
    this.#str = new Array(this.nStrings);
    const mo = u(52);
    if (mo && mo + 4 <= b.length) for (let i = 0, n = Math.min(u(mo), 64); i < n; i++) { const p = mo + 4 + i * 12, t = b.readUInt16LE(p); if (t === 7) this.#callSites = u(p + 8); if (t === 8) this.#handles = u(p + 8); }
  }
  uleb(p: number): [number, number] { let r = 0, s = 0; for (;;) { const x = this.b[p++]; r |= (x & 0x7f) << s; if (x < 0x80) break; s += 7; if (s > 28 && x >= 0x80) { p++; break; } } return [r >>> 0, p]; }
  sleb(p: number): [number, number] { let r = 0, s = 0, x: number; do { x = this.b[p++]; r |= (x & 0x7f) << s; s += 7; } while (x & 0x80 && s < 35); if (s < 32 && x & 0x40) r |= -1 << s; return [r, p]; }
  str(i: number): string { let s = this.#str[i]; if (s === undefined) { if (i >= this.nStrings) return ''; let p = this.b.readUInt32LE(this.#so + i * 4); [, p] = this.uleb(p); const e = this.b.indexOf(0, p); s = this.#str[i] = mutf8(this.b.subarray(p, e)); } return s; }
  type(i: number): string { return i >= this.nTypes ? 'V' : this.str(this.b.readUInt32LE(this.#to + i * 4)); }
  typeList(o: number): string[] { if (!o) return []; const n = this.b.readUInt32LE(o), r: string[] = []; for (let i = 0; i < n; i++) r.push(this.type(this.b.readUInt16LE(o + 4 + i * 2))); return r; }
  proto(i: number): { params: string[]; ret: string; desc: string } { const p = this.#po + i * 12, params = this.typeList(this.b.readUInt32LE(p + 8)), ret = this.type(this.b.readUInt32LE(p + 4)); return { params, ret, desc: `(${params.join('')})${ret}` }; }
  field(i: number): { cls: string; type: string; name: string } { const p = this.#fo + i * 8; return { cls: this.type(this.b.readUInt16LE(p)), type: this.type(this.b.readUInt16LE(p + 2)), name: this.str(this.b.readUInt32LE(p + 4)) }; }
  method(i: number): { cls: string; name: string; desc: string; params: string[]; ret: string } { const p = this.#mo + i * 8, q = this.proto(this.b.readUInt16LE(p + 2)); return { cls: this.type(this.b.readUInt16LE(p)), name: this.str(this.b.readUInt32LE(p + 4)), ...q }; }
  handle(i: number): { kind: number; ref: any } { const p = this.#handles + i * 8, k = this.b.readUInt16LE(p), x = this.b.readUInt16LE(p + 4); return { kind: k, ref: k < 4 ? this.field(x) : this.method(x) }; }
  callSite(i: number): any[] { return this.encodedArray(this.b.readUInt32LE(this.#callSites + i * 4)); }
  get classes(): DClass[] {
    if (this.#cls) return this.#cls;
    const out: DClass[] = (this.#cls = []), b = this.b;
    for (let i = 0; i < this.nClasses; i++) {
      const p = this.#co + i * 32, u = (k: number) => b.readUInt32LE(p + k * 4), name = this.type(u(0));
      const c: DClass = { name, flags: u(1), superName: u(2) === 0xffffffff ? '' : this.type(u(2)), ifaces: this.typeList(u(3)), source: u(4) === 0xffffffff ? '' : this.str(u(4)), fields: [], methods: [], annOff: u(5), dex: this, idx: i };
      out.push(c);
      let q = u(6);
      if (q) {
        let a: number, n1: number, n2: number, n3: number, n4: number;
        [n1, q] = this.uleb(q); [n2, q] = this.uleb(q); [n3, q] = this.uleb(q); [n4, q] = this.uleb(q);
        if (n1 + n2 + n3 + n4 > 500_000) continue;
        const sv = u(7) ? this.encodedArray(u(7)) : [];
        for (const [n, st] of [[n1, true], [n2, false]] as const) { let fi = 0; for (let k = 0; k < n; k++) { let d: number; [d, q] = this.uleb(q); [a, q] = this.uleb(q); fi += d; const f = this.field(fi); c.fields.push({ ...f, flags: a, idx: fi, value: st ? sv[k] : undefined }); } }
        for (const [n, direct] of [[n3, true], [n4, false]] as const) { let mi = 0; for (let k = 0; k < n; k++) { let d: number, co: number; [d, q] = this.uleb(q); [a, q] = this.uleb(q); [co, q] = this.uleb(q); mi += d; const m = this.method(mi); c.methods.push({ ...m, flags: a, codeOff: co, idx: mi, direct }); } }
      }
    }
    return out;
  }
  #val(p: number): [any, number] {
    const h = this.b[p++], t = h & 0x1f, a = h >> 5, n = a + 1;
    const unsig = () => { let v = 0; for (let i = 0; i < n; i++) v += this.b[p + i] * 2 ** (8 * i); p += n; return v; };
    switch (t) {
      case 0x00: return [this.b.readInt8(p), p + 1];
      case 0x02: case 0x04: { let v = 0; for (let i = 0; i < n; i++) v |= this.b[p + i] << (8 * i); v = (v << (32 - 8 * n)) >> (32 - 8 * n); return [v, p + n]; }
      case 0x03: return [{ char: unsig() }, p];
      case 0x06: { let v = 0n; for (let i = 0; i < n; i++) v |= BigInt(this.b[p + i]) << BigInt(8 * i); return [BigInt.asIntN(8 * n, v), p + n]; }
      case 0x10: { const x = Buffer.alloc(4); this.b.copy(x, 4 - n, p, p + n); return [{ float: x.readFloatLE(0), bits: x.readUInt32LE(0) }, p + n]; }
      case 0x11: { const x = Buffer.alloc(8); this.b.copy(x, 8 - n, p, p + n); return [{ double: x.readDoubleLE(0), bits: x.readBigUInt64LE(0) }, p + n]; }
      case 0x15: { const i = unsig(); return [{ proto: this.proto(i) }, p]; }
      case 0x16: { const i = unsig(); return [{ handle: this.handle(i) }, p]; }
      case 0x17: { const i = unsig(); return [this.str(i), p]; }
      case 0x18: { const i = unsig(); return [{ type: this.type(i) }, p]; }
      case 0x19: { const i = unsig(); return [{ field: this.field(i) }, p]; }
      case 0x1a: { const i = unsig(); return [{ method: this.method(i) }, p]; }
      case 0x1b: { const i = unsig(); const f = this.field(i); return [{ enum: { cls: f.cls, name: f.name } }, p]; }
      case 0x1c: return this.#arr(p);
      case 0x1d: { const [x, q] = this.#ann(p); return [{ ann: x }, q]; }
      case 0x1e: return [null, p];
      case 0x1f: return [!!a, p];
    }
    throw new Error(`encoded value ${t}`);
  }
  #arr(p: number): [any[], number] { let n: number; [n, p] = this.uleb(p); const r: any[] = []; for (let i = 0; i < n; i++) { let v: any; [v, p] = this.#val(p); r.push(v); } return [r, p]; }
  encodedArray(o: number): any[] { try { return this.#arr(o)[0]; } catch { return []; } }
  #ann(p: number): [{ type: string; values: [string, any][] }, number] { let t: number, n: number; [t, p] = this.uleb(p); [n, p] = this.uleb(p); const values: [string, any][] = []; for (let i = 0; i < n; i++) { let k: number, v: any; [k, p] = this.uleb(p); [v, p] = this.#val(p); values.push([this.str(k), v]); } return [{ type: this.type(t), values }, p]; }
  annSet(o: number): Ann[] { if (!o) return []; const r: Ann[] = []; try { const n = this.b.readUInt32LE(o); for (let i = 0; i < n && i < 1000; i++) { const p = this.b.readUInt32LE(o + 4 + i * 4); const [a] = this.#ann(p + 1); r.push({ vis: this.b[p], ...a }); } } catch { /* unreadable annotation */ } return r; }
  annotations(c: DClass): { cls: Ann[]; fields: Map<number, Ann[]>; methods: Map<number, Ann[]>; params: Map<number, Ann[][]> } {
    const r = { cls: [] as Ann[], fields: new Map<number, Ann[]>(), methods: new Map<number, Ann[]>(), params: new Map<number, Ann[][]>() };
    if (!c.annOff) return r;
    const u = (k: number) => this.b.readUInt32LE(c.annOff + k);
    r.cls = this.annSet(u(0));
    let p = c.annOff + 16;
    const nf = u(4), nm = u(8), np = u(12);
    for (let i = 0; i < nf; i++, p += 8) r.fields.set(this.b.readUInt32LE(p), this.annSet(this.b.readUInt32LE(p + 4)));
    for (let i = 0; i < nm; i++, p += 8) r.methods.set(this.b.readUInt32LE(p), this.annSet(this.b.readUInt32LE(p + 4)));
    for (let i = 0; i < np; i++, p += 8) { const o = this.b.readUInt32LE(p + 4), n = this.b.readUInt32LE(o); r.params.set(this.b.readUInt32LE(p), Array.from({ length: n }, (_, k) => this.annSet(this.b.readUInt32LE(o + 4 + k * 4)))); }
    return r;
  }
  code(m: DMethod): DCode | null {
    if (!m.codeOff) return null;
    const b = this.b, o = m.codeOff, n = b.readUInt32LE(o + 12), nt = b.readUInt16LE(o + 6);
    const r: DCode = { regs: b.readUInt16LE(o), ins: b.readUInt16LE(o + 2), outs: b.readUInt16LE(o + 4), debugOff: b.readUInt32LE(o + 8), insns: [], tries: [], size: n };
    r.insns = this.#decode(o + 16, n);
    if (nt) {
      const tp = o + 16 + n * 2 + (n & 1 ? 2 : 0), hl = tp + nt * 8;
      for (let i = 0; i < nt; i++) {
        const p = tp + i * 8, start = b.readUInt32LE(p), cnt = b.readUInt16LE(p + 4);
        let q = hl + b.readUInt16LE(p + 6), sz: number;
        [sz, q] = this.sleb(q);
        const handlers: { type: string | null; addr: number }[] = [];
        for (let k = Math.abs(sz); k > 0; k--) { let t: number, a: number; [t, q] = this.uleb(q); [a, q] = this.uleb(q); handlers.push({ type: this.type(t), addr: a }); }
        if (sz <= 0) { const [a] = this.uleb(q); handlers.push({ type: null, addr: a }); }
        r.tries.push({ start, end: start + cnt, handlers });
      }
    }
    return r;
  }
  #decode(base: number, n: number): DIns[] {
    const b = this.b, out: DIns[] = [], u = (i: number) => b.readUInt16LE(base + i * 2), s16 = (i: number) => b.readInt16LE(base + i * 2), s32 = (i: number) => b.readInt32LE(base + i * 2);
    for (let pc = 0; pc < n;) {
      const w = u(pc), op = w & 0xff, A8 = w >> 8, A4 = (w >> 8) & 15, B4 = w >> 12;
      if (op === 0 && A8) {
        // Switch or array data
        if (w === 0x0100) { pc += 4 + u(pc + 1) * 2; continue; }
        if (w === 0x0200) { pc += 2 + u(pc + 1) * 4; continue; }
        if (w === 0x0300) { pc += 4 + ((u(pc + 1) * b.readUInt32LE(base + pc * 2 + 4) + 1) >> 1); continue; }
      }
      const [name, fmt] = DOPS[op];
      const i: DIns = { pc, op, name, fmt, regs: [], len: 1 };
      switch (fmt) {
        case '10x': break;
        case '12x': i.regs = [A4, B4]; break;
        case '11n': i.regs = [A4]; i.lit = BigInt(b.readInt8(base + pc * 2 + 1) >> 4); break;
        case '11x': i.regs = [A8]; break;
        case '10t': i.target = pc + b.readInt8(base + pc * 2 + 1); break;
        case '20t': i.len = 2; i.target = pc + s16(pc + 1); break;
        case '22x': i.len = 2; i.regs = [A8, u(pc + 1)]; break;
        case '21t': i.len = 2; i.regs = [A8]; i.target = pc + s16(pc + 1); break;
        case '21s': i.len = 2; i.regs = [A8]; i.lit = BigInt(s16(pc + 1)); break;
        case '21h': i.len = 2; i.regs = [A8]; i.lit = op === 0x19 ? BigInt.asIntN(64, BigInt(u(pc + 1)) << 48n) : BigInt(u(pc + 1) << 16); break;
        case '21c': i.len = 2; i.regs = [A8]; i.idx = u(pc + 1); break;
        case '23x': i.len = 2; i.regs = [A8, u(pc + 1) & 255, u(pc + 1) >> 8]; break;
        case '22b': i.len = 2; i.regs = [A8, u(pc + 1) & 255]; i.lit = BigInt((u(pc + 1) << 16) >> 24); break;
        case '22t': i.len = 2; i.regs = [A4, B4]; i.target = pc + s16(pc + 1); break;
        case '22s': i.len = 2; i.regs = [A4, B4]; i.lit = BigInt(s16(pc + 1)); break;
        case '22c': i.len = 2; i.regs = [A4, B4]; i.idx = u(pc + 1); break;
        case '30t': i.len = 3; i.target = pc + s32(pc + 1); break;
        case '32x': i.len = 3; i.regs = [u(pc + 1), u(pc + 2)]; break;
        case '31i': i.len = 3; i.regs = [A8]; i.lit = BigInt(s32(pc + 1)); break;
        case '31t': i.len = 3; i.regs = [A8]; i.target = pc + s32(pc + 1); break;
        case '31c': i.len = 3; i.regs = [A8]; i.idx = b.readUInt32LE(base + pc * 2 + 2); break;
        case '35c': case '45cc': { i.len = fmt === '45cc' ? 4 : 3; i.idx = u(pc + 1); const x = u(pc + 2), r = [x & 15, (x >> 4) & 15, (x >> 8) & 15, x >> 12, A4]; i.regs = r.slice(0, Math.min(5, B4)); if (fmt === '45cc') i.idx2 = u(pc + 3); break; }
        case '3rc': case '4rcc': { i.len = fmt === '4rcc' ? 4 : 3; i.idx = u(pc + 1); const c = u(pc + 2); i.regs = Array.from({ length: A8 }, (_, k) => c + k); if (fmt === '4rcc') i.idx2 = u(pc + 3); break; }
        case '51l': i.len = 5; i.regs = [A8]; i.lit = b.readBigInt64LE(base + pc * 2 + 2); break;
      }
      if (fmt === '31t') {
        const t = i.target!, id = u(t);
        if (op === 0x26 && id === 0x0300) { const width = u(t + 1), cnt = b.readUInt32LE(base + t * 2 + 4); i.arr = { width, n: cnt, data: b.subarray(base + t * 2 + 8, base + t * 2 + 8 + width * cnt) }; }
        else if (op === 0x2b && id === 0x0100) { const cnt = u(t + 1), first = s32(t + 2); i.sw = { keys: [], targets: [] }; for (let k = 0; k < cnt; k++) { i.sw.keys.push(first + k); i.sw.targets.push(pc + s32(t + 4 + k * 2)); } }
        else if (op === 0x2c && id === 0x0200) { const cnt = u(t + 1); i.sw = { keys: [], targets: [] }; for (let k = 0; k < cnt; k++) { i.sw.keys.push(s32(t + 2 + k * 2)); i.sw.targets.push(pc + s32(t + 2 + cnt * 2 + k * 2)); } }
        i.target = undefined;
      }
      out.push(i);
      pc += i.len;
    }
    return out;
  }
  /** Debug information: parameter names, variables, lines. */
  debug(m: DMethod, code: DCode): { params: (string | null)[]; lines: Map<number, number>; locals: { reg: number; name: string; type: string; sig?: string; start: number; end: number }[] } {
    const r = { params: [] as (string | null)[], lines: new Map<number, number>(), locals: [] as { reg: number; name: string; type: string; sig?: string; start: number; end: number }[] };
    if (!code.debugOff || code.debugOff >= this.b.length) return r;
    try {
      let p = code.debugOff, line: number, n: number, pc = 0;
      const live = new Map<number, (typeof r.locals)[0]>(), last = new Map<number, (typeof r.locals)[0]>();
      const p1 = (): number => { let v: number; [v, p] = this.uleb(p); return v - 1; };
      [line, p] = this.uleb(p); [n, p] = this.uleb(p);
      for (let i = 0; i < n; i++) { const v = p1(); r.params.push(v >= 0 ? this.str(v) : null); }
      let reg = code.regs - code.ins;
      if (!(m.flags & 8)) { live.set(reg, { reg, name: 'this', type: m.cls, start: 0, end: code.size }); reg++; }
      m.params.forEach((t, i) => { if (r.params[i]) live.set(reg, { reg, name: r.params[i]!, type: t, start: 0, end: code.size }); reg += t === 'J' || t === 'D' ? 2 : 1; });
      const end = (rg: number) => { const l = live.get(rg); if (l) { l.end = pc; r.locals.push(l); last.set(rg, l); live.delete(rg); } };
      for (let g = 0; g < 1_000_000; g++) {
        const o = this.b[p++];
        if (o === 0) break;
        if (o === 1) { let d: number; [d, p] = this.uleb(p); pc += d; }
        else if (o === 2) { let d: number; [d, p] = this.sleb(p); line += d; }
        else if (o === 3 || o === 4) { let rg: number; [rg, p] = this.uleb(p); const nm = p1(), ty = p1(), sg = o === 4 ? p1() : -1; end(rg); live.set(rg, { reg: rg, name: nm >= 0 ? this.str(nm) : '', type: ty >= 0 ? this.type(ty) : '', sig: sg >= 0 ? this.str(sg) : undefined, start: pc, end: code.size }); }
        else if (o === 5) { let rg: number; [rg, p] = this.uleb(p); end(rg); }
        else if (o === 6) { let rg: number; [rg, p] = this.uleb(p); const l = last.get(rg); if (l) live.set(rg, { ...l, start: pc, end: code.size }); }
        else if (o === 9) [, p] = this.uleb(p);
        else if (o >= 10) { const a = o - 10; pc += Math.floor(a / 15); line += -4 + (a % 15); r.lines.set(pc, line); }
      }
      for (const l of live.values()) r.locals.push(l);
    } catch { /* incomplete information */ }
    return r;
  }
  refStr(i: DIns): string {
    if (i.idx === undefined) return '';
    const o = i.op;
    if (o === 0x1a || o === 0x1b) return JSON.stringify(this.str(i.idx));
    if (o === 0x1c || o === 0x1f || o === 0x20 || o === 0x22 || o === 0x23 || o === 0x24 || o === 0x25) return this.type(i.idx);
    if (o >= 0x52 && o <= 0x6d) { const f = this.field(i.idx); return `${f.cls}->${f.name}:${f.type}`; }
    if ((o >= 0x6e && o <= 0x78) || o === 0xfa || o === 0xfb) { const m = this.method(i.idx); return `${m.cls}->${m.name}${m.desc}${i.idx2 !== undefined ? `, ${this.proto(i.idx2).desc}` : ''}`; }
    if (o === 0xfc || o === 0xfd) return `call_site_${i.idx}`;
    if (o === 0xff) return this.proto(i.idx).desc;
    if (o === 0xfe) { const h = this.handle(i.idx); return `${['static-put', 'static-get', 'instance-put', 'instance-get', 'invoke-static', 'invoke-instance', 'invoke-constructor', 'invoke-direct', 'invoke-interface'][h.kind]}@${h.ref.cls}->${h.ref.name}${h.ref.desc ?? ':' + h.ref.type}`; }
    return `#${i.idx}`;
  }
  smali(c: DClass, only?: DMethod): string {
    const out: string[] = [];
    const val = (v: any): string => v === null ? 'null' : typeof v === 'string' ? JSON.stringify(v) : typeof v === 'bigint' ? `${v}L` : Array.isArray(v) ? `{ ${v.map(val).join(', ')} }` : typeof v === 'object' ? (v.char !== undefined ? `'\\u${v.char.toString(16).padStart(4, '0')}'` : v.float !== undefined ? `${v.float}f` : v.double !== undefined ? String(v.double) : v.type ?? (v.enum ? `.enum ${v.enum.cls}->${v.enum.name}` : v.ann ? `.subannotation ${v.ann.type}` : v.method ? `${v.method.cls}->${v.method.name}${v.method.desc}` : v.field ? `${v.field.cls}->${v.field.name}` : JSON.stringify(v))) : String(v);
    const anns = (l: Ann[], ind: string) => l.forEach((a) => out.push(`${ind}.annotation ${['build', 'runtime', 'system'][a.vis] ?? ''} ${a.type}`, ...a.values.map(([k, v]) => `${ind}    ${k} = ${val(v)}`), `${ind}.end annotation`));
    const A = this.annotations(c);
    if (!only) {
      out.push(`.class ${accessFlags(c.flags, 'c')} ${c.name}`, `.super ${c.superName}`);
      if (c.source) out.push(`.source ${JSON.stringify(c.source)}`);
      for (const x of c.ifaces) out.push(`.implements ${x}`);
      anns(A.cls, '');
      for (const f of c.fields) { out.push(`.field ${accessFlags(f.flags, 'f')} ${f.name}:${f.type}${f.value !== undefined ? ` = ${val(f.value)}` : ''}`); anns(A.fields.get(f.idx) ?? [], '    '); }
    }
    for (const m of c.methods) {
      if (only && m !== only) continue;
      out.push('', `.method ${accessFlags(m.flags, 'm')} ${m.name}${m.desc}`);
      anns(A.methods.get(m.idx) ?? [], '    ');
      const k = this.code(m);
      if (k) {
        const dbg = this.debug(m, k), lab = new Map<number, string>();
        for (const i of k.insns) { if (i.target !== undefined) lab.set(i.target, `:l_${i.target.toString(16)}`); i.sw?.targets.forEach((t) => lab.set(t, `:l_${t.toString(16)}`)); }
        for (const t of k.tries) { lab.set(t.start, `:l_${t.start.toString(16)}`); lab.set(t.end, `:l_${t.end.toString(16)}`); for (const h of t.handlers) lab.set(h.addr, `:l_${h.addr.toString(16)}`); }
        out.push(`    .registers ${k.regs}`);
        const pbase = k.regs - k.ins, R = (r: number) => (r >= pbase ? `p${r - pbase}` : `v${r}`);
        for (const i of k.insns) {
          if (lab.has(i.pc)) out.push(`    ${lab.get(i.pc)}`);
          const ln = dbg.lines.get(i.pc);
          if (ln !== undefined) out.push(`    .line ${ln}`);
          const regs = i.fmt === '35c' || i.fmt === '45cc' ? [`{${i.regs.map(R).join(', ')}}`] : i.fmt === '3rc' || i.fmt === '4rcc' ? [i.regs.length ? `{${R(i.regs[0])} .. ${R(i.regs[i.regs.length - 1])}}` : '{}'] : i.regs.map(R);
          const ops = [...regs, ...(i.lit !== undefined ? [(i.lit < 0n ? '-0x' + (-i.lit).toString(16) : '0x' + i.lit.toString(16)) + (i.name.includes('wide') ? 'L' : '')] : []), ...(i.idx !== undefined ? [this.refStr(i)] : []), ...(i.target !== undefined ? [lab.get(i.target)!] : [])];
          out.push(`    ${i.name} ${ops.join(', ')}`.trimEnd());
          if (i.sw) out.push(...i.sw.keys.map((x, n) => `        # ${x} -> ${lab.get(i.sw!.targets[n])}`));
          if (i.arr) out.push(`        # ${plural(i.arr.n, 'element')} of ${plural(i.arr.width, 'byte')}: ${i.arr.data.subarray(0, 48).toString('hex')}${i.arr.data.length > 48 ? '…' : ''}`);
        }
        if (lab.has(k.size)) out.push(`    ${lab.get(k.size)}`);
        for (const t of k.tries) for (const h of t.handlers) out.push(`    ${h.type ? `.catch ${h.type}` : '.catchall'} {${lab.get(t.start)} .. ${lab.get(t.end)}} ${lab.get(h.addr)}`);
      }
      out.push('.end method');
    }
    return out.join('\n');
  }
  /** Reverse index: method, field, string or type → uses. */
  get xrefs() {
    if (this.#xr) return this.#xr;
    const x = (this.#xr = new Map<string, { cls: DClass; m: DMethod; pc: number }[]>());
    const add = (k: string, r: { cls: DClass; m: DMethod; pc: number }) => { const l = x.get(k); if (l) l.push(r); else x.set(k, [r]); };
    for (const c of this.classes) for (const m of c.methods) {
      let k: DCode | null = null;
      try { k = this.code(m); } catch { continue; }
      if (!k) continue;
      for (const i of k.insns) {
        if (i.idx === undefined) continue;
        const o = i.op, r = { cls: c, m, pc: i.pc };
        if (o === 0x1a || o === 0x1b) add('s:' + this.str(i.idx), r);
        else if (o >= 0x52 && o <= 0x6d) { const f = this.field(i.idx); add(`f:${f.cls}->${f.name}`, r); }
        else if ((o >= 0x6e && o <= 0x78) || o === 0xfa || o === 0xfb) { const q = this.method(i.idx); add(`m:${q.cls}->${q.name}${q.desc}`, r); }
        else if (o === 0x1c || o === 0x1f || o === 0x20 || o === 0x22 || o === 0x23) add('t:' + this.type(i.idx), r);
      }
    }
    return x;
  }
  strings(): string[] { return Array.from({ length: this.nStrings }, (_, i) => this.str(i)); }
}
export const dotted = (d: string) => javaType(d);
/** Reference as a person writes it: “android.widget.Button.setText(java.lang.CharSequence)” for “Landroid/widget/Button;->setText(Ljava/lang/CharSequence;)V”. */
export const readable = (ref: string): string => { const i = ref.indexOf('->'); if (i < 0) return javaType(ref); const c = javaType(ref.slice(0, i)), m = ref.slice(i + 2), p = m.indexOf('('); return p < 0 ? `${c}.${m}` : `${c}.${m.slice(0, p)}(${splitDesc(m.slice(p)).params.map(javaType).join(', ')})`; };
export const prettyMethod = (m: { cls: string; name: string; desc: string }) => { const d = splitDesc(m.desc); return `${javaType(m.cls)}.${m.name}(${d.params.map(javaType).join(', ')}): ${javaType(d.ret)}`; };
