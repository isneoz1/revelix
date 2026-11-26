// WebAssembly : lecture complète (MVP, SIMD, threads, GC, exceptions, mémoire 64), WAT et pseudo-code structuré.
import { Cursor } from '../util/bin.ts';
import { demangle } from '../native/demangle.ts';

const NUM = 'i32.eqz i32.eq i32.ne i32.lt_s i32.lt_u i32.gt_s i32.gt_u i32.le_s i32.le_u i32.ge_s i32.ge_u i64.eqz i64.eq i64.ne i64.lt_s i64.lt_u i64.gt_s i64.gt_u i64.le_s i64.le_u i64.ge_s i64.ge_u f32.eq f32.ne f32.lt f32.gt f32.le f32.ge f64.eq f64.ne f64.lt f64.gt f64.le f64.ge i32.clz i32.ctz i32.popcnt i32.add i32.sub i32.mul i32.div_s i32.div_u i32.rem_s i32.rem_u i32.and i32.or i32.xor i32.shl i32.shr_s i32.shr_u i32.rotl i32.rotr i64.clz i64.ctz i64.popcnt i64.add i64.sub i64.mul i64.div_s i64.div_u i64.rem_s i64.rem_u i64.and i64.or i64.xor i64.shl i64.shr_s i64.shr_u i64.rotl i64.rotr f32.abs f32.neg f32.ceil f32.floor f32.trunc f32.nearest f32.sqrt f32.add f32.sub f32.mul f32.div f32.min f32.max f32.copysign f64.abs f64.neg f64.ceil f64.floor f64.trunc f64.nearest f64.sqrt f64.add f64.sub f64.mul f64.div f64.min f64.max f64.copysign i32.wrap_i64 i32.trunc_f32_s i32.trunc_f32_u i32.trunc_f64_s i32.trunc_f64_u i64.extend_i32_s i64.extend_i32_u i64.trunc_f32_s i64.trunc_f32_u i64.trunc_f64_s i64.trunc_f64_u f32.convert_i32_s f32.convert_i32_u f32.convert_i64_s f32.convert_i64_u f32.demote_f64 f64.convert_i32_s f64.convert_i32_u f64.convert_i64_s f64.convert_i64_u f64.promote_f32 i32.reinterpret_f32 i64.reinterpret_f64 f32.reinterpret_i32 f64.reinterpret_i64 i32.extend8_s i32.extend16_s i64.extend8_s i64.extend16_s i64.extend32_s'.split(' ');
const MEM = 'i32.load i64.load f32.load f64.load i32.load8_s i32.load8_u i32.load16_s i32.load16_u i64.load8_s i64.load8_u i64.load16_s i64.load16_u i64.load32_s i64.load32_u i32.store i64.store f32.store f64.store i32.store8 i32.store16 i64.store8 i64.store16 i64.store32'.split(' ');
const FC = 'i32.trunc_sat_f32_s i32.trunc_sat_f32_u i32.trunc_sat_f64_s i32.trunc_sat_f64_u i64.trunc_sat_f32_s i64.trunc_sat_f32_u i64.trunc_sat_f64_s i64.trunc_sat_f64_u memory.init data.drop memory.copy memory.fill table.init elem.drop table.copy table.grow table.size table.fill memory.discard i64.add128 i64.sub128 i64.mul_wide_s i64.mul_wide_u'.split(' ');
const FB = 'struct.new struct.new_default struct.get struct.get_s struct.get_u struct.set array.new array.new_default array.new_fixed array.new_data array.new_elem array.get array.get_s array.get_u array.set array.len array.fill array.copy array.init_data array.init_elem ref.test ref.test_null ref.cast ref.cast_null br_on_cast br_on_cast_fail any.convert_extern extern.convert_any ref.i31 i31.get_s i31.get_u'.split(' ');
const SIMD: string[] = [];
{
  const put = (at: number, s: string, pre = '') => s.split(' ').forEach((x, i) => { if (x !== '-') SIMD[at + i] = pre && !x.includes('.') ? `${pre}.${x}` : x; });
  put(0, 'load load8x8_s load8x8_u load16x4_s load16x4_u load32x2_s load32x2_u load8_splat load16_splat load32_splat load64_splat store const', 'v128');
  put(13, 'i8x16.shuffle i8x16.swizzle i8x16.splat i16x8.splat i32x4.splat i64x2.splat f32x4.splat f64x2.splat i8x16.extract_lane_s i8x16.extract_lane_u i8x16.replace_lane i16x8.extract_lane_s i16x8.extract_lane_u i16x8.replace_lane i32x4.extract_lane i32x4.replace_lane i64x2.extract_lane i64x2.replace_lane f32x4.extract_lane f32x4.replace_lane f64x2.extract_lane f64x2.replace_lane');
  const cmp = 'eq ne lt_s lt_u gt_s gt_u le_s le_u ge_s ge_u';
  put(35, cmp, 'i8x16'); put(45, cmp, 'i16x8'); put(55, cmp, 'i32x4'); put(65, 'eq ne lt gt le ge', 'f32x4'); put(71, 'eq ne lt gt le ge', 'f64x2');
  put(77, 'not and andnot or xor bitselect any_true load8_lane load16_lane load32_lane load64_lane store8_lane store16_lane store32_lane store64_lane load32_zero load64_zero', 'v128');
  put(94, 'f32x4.demote_f64x2_zero f64x2.promote_low_f32x4');
  put(96, 'abs neg popcnt all_true bitmask narrow_i16x8_s narrow_i16x8_u f32x4.ceil f32x4.floor f32x4.trunc f32x4.nearest shl shr_s shr_u add add_sat_s add_sat_u sub sub_sat_s sub_sat_u f64x2.ceil f64x2.floor min_s min_u max_s max_u f64x2.trunc avgr_u i16x8.extadd_pairwise_i8x16_s i16x8.extadd_pairwise_i8x16_u i32x4.extadd_pairwise_i16x8_s i32x4.extadd_pairwise_i16x8_u', 'i8x16');
  put(128, 'abs neg q15mulr_sat_s all_true bitmask narrow_i32x4_s narrow_i32x4_u extend_low_i8x16_s extend_high_i8x16_s extend_low_i8x16_u extend_high_i8x16_u shl shr_s shr_u add add_sat_s add_sat_u sub sub_sat_s sub_sat_u f64x2.nearest mul min_s min_u max_s max_u - avgr_u extmul_low_i8x16_s extmul_high_i8x16_s extmul_low_i8x16_u extmul_high_i8x16_u', 'i16x8');
  put(160, 'abs neg - all_true bitmask - - extend_low_i16x8_s extend_high_i16x8_s extend_low_i16x8_u extend_high_i16x8_u shl shr_s shr_u add - - sub - - - mul min_s min_u max_s max_u dot_i16x8_s - extmul_low_i16x8_s extmul_high_i16x8_s extmul_low_i16x8_u extmul_high_i16x8_u', 'i32x4');
  put(192, 'abs neg - all_true bitmask - - extend_low_i32x4_s extend_high_i32x4_s extend_low_i32x4_u extend_high_i32x4_u shl shr_s shr_u add - - sub - - - mul eq ne lt_s gt_s le_s ge_s extmul_low_i32x4_s extmul_high_i32x4_s extmul_low_i32x4_u extmul_high_i32x4_u', 'i64x2');
  put(224, 'abs neg - sqrt add sub mul div min max pmin pmax', 'f32x4'); put(236, 'abs neg - sqrt add sub mul div min max pmin pmax', 'f64x2');
  put(248, 'i32x4.trunc_sat_f32x4_s i32x4.trunc_sat_f32x4_u f32x4.convert_i32x4_s f32x4.convert_i32x4_u i32x4.trunc_sat_f64x2_s_zero i32x4.trunc_sat_f64x2_u_zero f64x2.convert_low_i32x4_s f64x2.convert_low_i32x4_u i8x16.relaxed_swizzle i32x4.relaxed_trunc_f32x4_s i32x4.relaxed_trunc_f32x4_u i32x4.relaxed_trunc_f64x2_s_zero i32x4.relaxed_trunc_f64x2_u_zero f32x4.relaxed_madd f32x4.relaxed_nmadd f64x2.relaxed_madd f64x2.relaxed_nmadd i8x16.relaxed_laneselect i16x8.relaxed_laneselect i32x4.relaxed_laneselect i64x2.relaxed_laneselect f32x4.relaxed_min f32x4.relaxed_max f64x2.relaxed_min f64x2.relaxed_max i16x8.relaxed_q15mulr_s i16x8.relaxed_dot_i8x16_i7x16_s i32x4.relaxed_dot_i8x16_i7x16_add_s');
}
const FE: string[] = ['memory.atomic.notify', 'memory.atomic.wait32', 'memory.atomic.wait64', 'atomic.fence'];
'i32.atomic.load i64.atomic.load i32.atomic.load8_u i32.atomic.load16_u i64.atomic.load8_u i64.atomic.load16_u i64.atomic.load32_u i32.atomic.store i64.atomic.store i32.atomic.store8 i32.atomic.store16 i64.atomic.store8 i64.atomic.store16 i64.atomic.store32'.split(' ').forEach((x, i) => { FE[0x10 + i] = x; });
'add sub and or xor xchg cmpxchg'.split(' ').forEach((op, g) => ['i32.atomic.rmw', 'i64.atomic.rmw', 'i32.atomic.rmw8', 'i32.atomic.rmw16', 'i64.atomic.rmw8', 'i64.atomic.rmw16', 'i64.atomic.rmw32'].forEach((p, i) => { FE[0x1e + g * 7 + i] = `${p}.${op}${i > 1 ? '_u' : ''}`; }));

const VT: Record<number, string> = { 0x7f: 'i32', 0x7e: 'i64', 0x7d: 'f32', 0x7c: 'f64', 0x7b: 'v128', 0x78: 'i8', 0x77: 'i16', 0x70: 'funcref', 0x6f: 'externref', 0x6e: 'anyref', 0x6d: 'eqref', 0x6c: 'i31ref', 0x6b: 'structref', 0x6a: 'arrayref', 0x69: 'exnref', 0x74: 'nullexnref', 0x73: 'nullfuncref', 0x72: 'nullexternref', 0x71: 'nullref' };
const HT: Record<number, string> = { 0x70: 'func', 0x6f: 'extern', 0x6e: 'any', 0x6d: 'eq', 0x6c: 'i31', 0x6b: 'struct', 0x6a: 'array', 0x69: 'exn', 0x74: 'noexn', 0x73: 'nofunc', 0x72: 'noextern', 0x71: 'none' };

export interface WType { kind: 'func' | 'struct' | 'array'; params: string[]; results: string[]; fields?: { type: string; mut: boolean }[]; supers?: number[] }
export interface WFunc { index: number; type: number; name: string; rawName?: string; import?: { module: string; name: string }; exports: string[]; locals: string[]; start: number; end: number; codeStart: number }
export interface WIns { off: number; op: string; imm: any[]; len: number }
export interface WData { index: number; mem: number; passive: boolean; offset: number; dyn?: string; data: Buffer; fileOff: number; name?: string }

export class Wasm {
  readonly buf: Buffer; version = 1; layer = 0; types: WType[] = []; funcs: WFunc[] = []; nImports = 0;
  imports: { module: string; name: string; kind: string; desc: string }[] = []; exports: { name: string; kind: string; index: number }[] = [];
  tables: { type: string; min: number; max?: number; import?: string }[] = []; mems: { min: number; max?: number; shared: boolean; is64: boolean; import?: string }[] = [];
  globals: { type: string; mut: boolean; init?: string; name?: string; import?: string; exported?: string }[] = []; tags: { type: number; import?: string }[] = [];
  start = -1; elems: { index: number; table: number; offset: number; mode: string; funcs: number[] }[] = []; datas: WData[] = []; customs: { name: string; off: number; size: number }[] = [];
  sections: { id: number; name: string; off: number; size: number }[] = []; producers: Record<string, string[]> = {}; features: string[] = []; sourceMap?: string; debugInfo?: string; localNames = new Map<number, Map<number, string>>(); dataNames = new Map<number, string>(); warnings: string[] = []; moduleName = '';
  #calls?: Map<number, Set<number>>;

  constructor(b: Uint8Array) {
    this.buf = Buffer.isBuffer(b) ? b : Buffer.from(b.buffer, b.byteOffset, b.byteLength);
    if (this.buf.readUInt32LE(0) !== 0x6d736100) throw new Error('Signature WebAssembly absente');
    this.version = this.buf.readUInt16LE(4); this.layer = this.buf.readUInt16LE(6);
    if (this.layer === 1) { this.#component(); return; }
    const NAMES = ['custom', 'type', 'import', 'function', 'table', 'memory', 'global', 'export', 'start', 'element', 'code', 'data', 'datacount', 'tag', 'stringref'];
    const fnTypes: number[] = [];
    let p = 8;
    while (p < this.buf.length) {
      const c = new Cursor(this.buf, true); c.pos = p;
      const id = c.ru8(), size = this.#u(c), off = c.pos, end = off + size;
      if (end > this.buf.length) { this.warnings.push(`section ${NAMES[id] ?? id} tronquée`); break; }
      this.sections.push({ id, name: NAMES[id] ?? `#${id}`, off, size });
      try { this.#section(id, c, end, fnTypes); } catch (e: any) { this.warnings.push(`section ${NAMES[id] ?? id} : ${e.message}`); }
      p = end;
    }
    for (const e of this.exports) { if (e.kind === 'func') { const f = this.funcs[e.index]; if (f) { f.exports.push(e.name); } } if (e.kind === 'global' && this.globals[e.index]) this.globals[e.index].exported = e.name; }
    for (const f of this.funcs) { if (f.rawName) { const d = demangle(f.rawName); f.name = d && d !== f.rawName ? d : f.rawName; } else if (f.exports.length) f.name = f.exports[0]; }
  }
  #u(c: Cursor): number { let r = 0, m = 1; for (let i = 0; i < 10; i++) { const b = c.ru8(); r += (b & 0x7f) * m; if (b < 0x80) return r; m *= 128; } return r; }
  #s(c: Cursor): bigint { let r = 0n, s = 0n; for (let i = 0; i < 10; i++) { const b = c.ru8(); r |= BigInt(b & 0x7f) << s; s += 7n; if (b < 0x80) { if (b & 0x40) r -= 1n << s; return r; } } return r; }
  #str(c: Cursor): string { const n = this.#u(c); return c.rbytes(n).toString('utf8'); }
  #heap(c: Cursor): string { const v = Number(this.#s(c)); if (v >= 0) return `$${v}`; return HT[v & 0x7f] ?? `ht${v}`; }
  #vt(c: Cursor): string { const b = c.ru8(); if (b === 0x64) return `(ref ${this.#heap(c)})`; if (b === 0x63) return `(ref null ${this.#heap(c)})`; const t = VT[b]; if (!t) throw new Error(`type de valeur 0x${b.toString(16)} inconnu`); return t; }
  #limits(c: Cursor) { const f = c.ru8(), min = this.#u(c), max = f & 1 ? this.#u(c) : undefined; if (f & 8) this.#u(c); return { min, max, shared: !!(f & 2), is64: !!(f & 4) }; }
  #comptype(c: Cursor, k: number, supers?: number[]): WType {
    if (k === 0x60) { const params = this.#list(c, () => this.#vt(c)), results = this.#list(c, () => this.#vt(c)); return { kind: 'func', params, results, supers }; }
    const field = () => { const type = this.#vt(c); return { type, mut: c.ru8() === 1 }; };
    if (k === 0x5f) return { kind: 'struct', params: [], results: [], fields: this.#list(c, field), supers };
    if (k === 0x5e) return { kind: 'array', params: [], results: [], fields: [field()], supers };
    throw new Error(`forme de type 0x${k.toString(16)}`);
  }
  #list<T>(c: Cursor, f: (i: number) => T): T[] { const n = this.#u(c), o: T[] = []; if (n > 5_000_000) throw new Error('liste trop longue'); for (let i = 0; i < n; i++) o.push(f(i)); return o; }
  #subtype(c: Cursor) { const k = c.ru8(); if (k === 0x50 || k === 0x4f) { const s = this.#list(c, () => this.#u(c)); this.types.push(this.#comptype(c, c.ru8(), s)); } else this.types.push(this.#comptype(c, k)); }
  #constExpr(c: Cursor): string { const out: string[] = []; for (let g = 0; g < 5_000_000; g++) { const i = this.ins(c); if (i.op === 'end') break; out.push(i.imm.length ? `${i.op} ${i.imm.map((x: any) => this.#fmtImm(x)).join(' ')}` : i.op); } return out.join(' ; '); }
  #fmtImm(x: any): string { return typeof x === 'bigint' ? x.toString() : Array.isArray(x) ? x.map((y) => this.#fmtImm(y)).join(' ') : typeof x === 'object' ? JSON.stringify(x) : String(x); }
  #constVal(e: string): number { const m = e.match(/^i(?:32|64)\.const (-?\d+)$/); return m ? Number(m[1]) >>> 0 : NaN; }
  #section(id: number, c: Cursor, end: number, fnTypes: number[]) {
    switch (id) {
      case 0: this.#custom(c, end); break;
      case 1: { const n = this.#u(c); for (let i = 0; i < n; i++) { const at = c.pos, k = c.ru8(); if (k === 0x4e) { const m = this.#u(c); for (let j = 0; j < m; j++) this.#subtype(c); } else { c.pos = at; this.#subtype(c); } } break; }
      case 2: this.#list(c, () => {
        const module = this.#str(c), name = this.#str(c), k = c.ru8(), q = `${module}.${name}`;
        if (k === 0) { const type = this.#u(c); this.funcs.push({ index: this.funcs.length, type, name: q, import: { module, name }, exports: [], locals: [], start: 0, end: 0, codeStart: 0 }); this.nImports++; this.imports.push({ module, name, kind: 'func', desc: this.sig(type) }); }
        else if (k === 1) { const type = this.#vt(c), l = this.#limits(c); this.tables.push({ type, ...l, import: q }); this.imports.push({ module, name, kind: 'table', desc: `${type} ${l.min}` }); }
        else if (k === 2) { const l = this.#limits(c); this.mems.push({ ...l, import: q }); this.imports.push({ module, name, kind: 'memory', desc: `${l.min}${l.max !== undefined ? '..' + l.max : ''} pages${l.shared ? ' partagée' : ''}` }); }
        else if (k === 3) { const type = this.#vt(c), mut = c.ru8() === 1; this.globals.push({ type, mut, import: q }); this.imports.push({ module, name, kind: 'global', desc: `${mut ? 'mut ' : ''}${type}` }); }
        else if (k === 4) { c.ru8(); const type = this.#u(c); this.tags.push({ type, import: q }); this.imports.push({ module, name, kind: 'tag', desc: this.sig(type) }); }
        else throw new Error(`import de genre ${k}`);
      }); break;
      case 3: this.#list(c, () => { const type = this.#u(c); fnTypes.push(type); const index = this.funcs.length; this.funcs.push({ index, type, name: `func${index}`, exports: [], locals: [], start: 0, end: 0, codeStart: 0 }); }); break;
      case 4: this.#list(c, () => { const at = c.pos; if (c.ru8() === 0x40) { c.ru8(); const type = this.#vt(c), l = this.#limits(c); this.#constExpr(c); this.tables.push({ type, ...l }); } else { c.pos = at; const type = this.#vt(c); this.tables.push({ type, ...this.#limits(c) }); } }); break;
      case 5: this.#list(c, () => this.mems.push(this.#limits(c))); break;
      case 6: this.#list(c, () => { const type = this.#vt(c), mut = c.ru8() === 1; this.globals.push({ type, mut, init: this.#constExpr(c) }); }); break;
      case 7: this.#list(c, () => { const name = this.#str(c), k = ['func', 'table', 'memory', 'global', 'tag'][c.ru8()] ?? '?'; this.exports.push({ name, kind: k, index: this.#u(c) }); }); break;
      case 8: this.start = this.#u(c); break;
      case 9: this.#list(c, (index) => {
        const f = this.#u(c), active = !(f & 1), table = active && f & 2 ? this.#u(c) : 0;
        let offset = NaN;
        if (active) offset = this.#constVal(this.#constExpr(c));
        else if (f & 2) void 0;
        const exprs = !!(f & 4);
        if (f & 3) { if (exprs) this.#vt(c); else c.ru8(); }
        const funcs = this.#list(c, () => { if (!exprs) return this.#u(c); const m = this.#constExpr(c).match(/^ref\.func (\d+)/); return m ? Number(m[1]) : -1; });
        this.elems.push({ index, table, offset, mode: active ? 'actif' : f & 2 ? 'déclaratif' : 'passif', funcs });
      }); break;
      case 10: this.#list(c, (i) => {
        const size = this.#u(c), start = c.pos, f = this.funcs[this.nImports + i];
        if (!f) throw new Error('corps sans fonction');
        this.#list(c, () => { const n = this.#u(c), t = this.#vt(c); if (n > 100000) throw new Error('trop de variables locales'); for (let k = 0; k < n; k++) f.locals.push(t); });
        f.start = start; f.codeStart = c.pos; f.end = start + size; c.pos = f.end;
      }); break;
      case 11: this.#list(c, (index) => {
        const f = this.#u(c), mem = f === 2 ? this.#u(c) : 0, e = f === 1 ? '' : this.#constExpr(c), n = this.#u(c), fileOff = c.pos;
        this.datas.push({ index, mem, passive: f === 1, offset: f === 1 ? -1 : this.#constVal(e), dyn: f !== 1 && Number.isNaN(this.#constVal(e)) ? e : undefined, data: c.rbytes(n), fileOff });
      }); break;
      case 13: this.#list(c, () => { c.ru8(); this.tags.push({ type: this.#u(c) }); }); break;
    }
    if (c.pos > end) throw new Error('lecture au-delà de la section');
  }
  #custom(c: Cursor, end: number) {
    const name = this.#str(c);
    this.customs.push({ name, off: c.pos, size: end - c.pos });
    if (name === 'name') {
      while (c.pos < end) {
        const id = c.ru8(), n = this.#u(c), e = c.pos + n;
        if (id === 0) this.moduleName = this.#str(c);
        else if (id === 1) this.#list(c, () => { const i = this.#u(c), s = this.#str(c); if (this.funcs[i] && s) this.funcs[i].rawName = s; });
        else if (id === 2) this.#list(c, () => { const i = this.#u(c), m = new Map<number, string>(); this.#list(c, () => { const j = this.#u(c); m.set(j, this.#str(c)); }); this.localNames.set(i, m); });
        else if (id === 7) this.#list(c, () => { const i = this.#u(c), s = this.#str(c); if (this.globals[i]) this.globals[i].name = s; });
        else if (id === 9) this.#list(c, () => { const i = this.#u(c); this.dataNames.set(i, this.#str(c)); });
        c.pos = e;
      }
    } else if (name === 'producers') this.#list(c, () => { const f = this.#str(c); this.producers[f] = this.#list(c, () => { const n = this.#str(c), v = this.#str(c); return v ? `${n} ${v}` : n; }); });
    else if (name === 'target_features') this.features = this.#list(c, () => { const p = String.fromCharCode(c.ru8()); return p + this.#str(c); });
    else if (name === 'sourceMappingURL') this.sourceMap = this.#str(c);
    else if (name === 'external_debug_info') this.debugInfo = this.#str(c);
  }
  #component() {
    // Modèle de composants : repère les modules de base inclus.
    const c = new Cursor(this.buf, true); c.pos = 8;
    const N = ['custom', 'module', 'instance', 'alias-core', 'type-core', 'component', 'instance', 'alias', 'type', 'canon', 'start', 'import', 'export', 'value'];
    while (c.pos < this.buf.length) { const id = c.ru8(), size = this.#u(c); this.sections.push({ id, name: N[id] ?? `#${id}`, off: c.pos, size }); c.pos += size; }
    this.warnings.push('Composant WebAssembly : ouvrez le module de base inclus pour son code (sections « module »).');
  }
  sig(t: number): string { const x = this.types[t]; return x ? `(${x.params.join(', ')}) -> ${x.results.length === 1 ? x.results[0] : `(${x.results.join(', ')})`}` : `type ${t}`; }
  ftype(f: WFunc): WType { return this.types[f.type] ?? { kind: 'func', params: [], results: [] }; }

  // ---------- Décodage d'instructions ----------
  #memarg(c: Cursor) { let al = this.#u(c), mem = 0; if (al & 0x40) { al &= ~0x40; mem = this.#u(c); } return { align: al, offset: this.#u(c), mem }; }
  #bt(c: Cursor): any { const at = c.pos, b = c.ru8(); if (b === 0x40) return { params: [], results: [] }; if (VT[b] || b === 0x63 || b === 0x64) { c.pos = at; return { params: [], results: [this.#vt(c)] }; } c.pos = at; const i = Number(this.#s(c)), t = this.types[i]; return { params: t?.params ?? [], results: t?.results ?? [], type: i }; }
  ins(c: Cursor): WIns {
    const off = c.pos, b = c.ru8();
    const r = (op: string, imm: any[] = []): WIns => ({ off, op, imm, len: c.pos - off });
    if (b >= 0x45 && b <= 0xc4) return r(NUM[b - 0x45]);
    if (b >= 0x28 && b <= 0x3e) return r(MEM[b - 0x28], [this.#memarg(c)]);
    switch (b) {
      case 0x00: return r('unreachable'); case 0x01: return r('nop'); case 0x02: return r('block', [this.#bt(c)]); case 0x03: return r('loop', [this.#bt(c)]); case 0x04: return r('if', [this.#bt(c)]); case 0x05: return r('else'); case 0x06: return r('try', [this.#bt(c)]); case 0x07: return r('catch', [this.#u(c)]); case 0x08: return r('throw', [this.#u(c)]); case 0x09: return r('rethrow', [this.#u(c)]); case 0x0a: return r('throw_ref'); case 0x0b: return r('end');
      case 0x0c: return r('br', [this.#u(c)]); case 0x0d: return r('br_if', [this.#u(c)]); case 0x0e: { const l = this.#list(c, () => this.#u(c)); return r('br_table', [l, this.#u(c)]); } case 0x0f: return r('return'); case 0x10: return r('call', [this.#u(c)]); case 0x11: { const t = this.#u(c); return r('call_indirect', [t, this.#u(c)]); } case 0x12: return r('return_call', [this.#u(c)]); case 0x13: { const t = this.#u(c); return r('return_call_indirect', [t, this.#u(c)]); } case 0x14: return r('call_ref', [this.#u(c)]); case 0x15: return r('return_call_ref', [this.#u(c)]);
      case 0x18: return r('delegate', [this.#u(c)]); case 0x19: return r('catch_all'); case 0x1a: return r('drop'); case 0x1b: return r('select'); case 0x1c: return r('select', [this.#list(c, () => this.#vt(c))]); case 0x1f: { const bt = this.#bt(c); return r('try_table', [bt, this.#list(c, () => { const k = c.ru8(); return { k, tag: k < 2 ? this.#u(c) : undefined, label: this.#u(c) }; })]); }
      case 0x20: return r('local.get', [this.#u(c)]); case 0x21: return r('local.set', [this.#u(c)]); case 0x22: return r('local.tee', [this.#u(c)]); case 0x23: return r('global.get', [this.#u(c)]); case 0x24: return r('global.set', [this.#u(c)]); case 0x25: return r('table.get', [this.#u(c)]); case 0x26: return r('table.set', [this.#u(c)]); case 0x3f: return r('memory.size', [this.#u(c)]); case 0x40: return r('memory.grow', [this.#u(c)]);
      case 0x41: return r('i32.const', [Number(BigInt.asIntN(32, this.#s(c)))]); case 0x42: return r('i64.const', [this.#s(c)]); case 0x43: { const v = c.rbytes(4).readFloatLE(0); return r('f32.const', [v]); } case 0x44: { const v = c.rbytes(8).readDoubleLE(0); return r('f64.const', [v]); }
      case 0xd0: return r('ref.null', [this.#heap(c)]); case 0xd1: return r('ref.is_null'); case 0xd2: return r('ref.func', [this.#u(c)]); case 0xd3: return r('ref.eq'); case 0xd4: return r('ref.as_non_null'); case 0xd5: return r('br_on_null', [this.#u(c)]); case 0xd6: return r('br_on_non_null', [this.#u(c)]);
      case 0xfb: {
        const s = this.#u(c), n = FB[s];
        if (!n) throw new Error(`opcode 0xfb ${s}`);
        if (s <= 1 || s === 6 || s === 7 || (s >= 11 && s <= 14) || s === 16) return r(n, [this.#u(c)]);
        if ((s >= 2 && s <= 5) || (s >= 8 && s <= 10) || (s >= 17 && s <= 19)) { const x = this.#u(c); return r(n, [x, this.#u(c)]); }
        if (s >= 20 && s <= 23) return r(n, [this.#heap(c)]);
        if (s === 24 || s === 25) { const fl = c.ru8(), l = this.#u(c), h1 = this.#heap(c); return r(n, [fl, l, h1, this.#heap(c)]); }
        return r(n);
      }
      case 0xfc: { const s = this.#u(c), n = FC[s]; if (!n) throw new Error(`opcode 0xfc ${s}`); if (s === 8 || s === 10 || s === 12 || s === 14) { const x = this.#u(c); return r(n, [x, this.#u(c)]); } if (s >= 9 && s <= 18) return r(n, [this.#u(c)]); return r(n); }
      case 0xfd: {
        const s = this.#u(c), n = SIMD[s];
        if (!n) throw new Error(`opcode SIMD ${s}`);
        if (s <= 11 || s === 92 || s === 93) return r(n, [this.#memarg(c)]);
        if (s === 12 || s === 13) return r(n, [c.rbytes(16).toString('hex')]);
        if (s >= 21 && s <= 34) return r(n, [c.ru8()]);
        if (s >= 84 && s <= 91) { const m = this.#memarg(c); return r(n, [m, c.ru8()]); }
        return r(n);
      }
      case 0xfe: { const s = this.#u(c), n = FE[s]; if (!n) throw new Error(`opcode atomique ${s}`); if (s === 3) { c.ru8(); return r(n); } return r(n, [this.#memarg(c)]); }
    }
    throw new Error(`opcode 0x${b.toString(16)} inconnu à 0x${off.toString(16)}`);
  }
  *body(f: WFunc): Generator<WIns> { const c = new Cursor(this.buf, true); c.pos = f.codeStart; while (c.pos < f.end) yield this.ins(c); }
  get calls(): Map<number, Set<number>> {
    if (!this.#calls) { this.#calls = new Map(); for (const f of this.funcs) { if (f.import) continue; const s = new Set<number>(); try { for (const i of this.body(f)) if (i.op === 'call' || i.op === 'return_call' || i.op === 'ref.func') s.add(i.imm[0]); } catch { /* corps illisible */ } this.#calls.set(f.index, s); } }
    return this.#calls;
  }
  callers(i: number): number[] { const o: number[] = []; for (const [f, s] of this.calls) if (s.has(i)) o.push(f); return o; }
  find(q: string): WFunc {
    const n = /^\d+$/.test(q) ? Number(q) : /^(?:func|\$)?(\d+)$/.test(q) ? Number(q.replace(/\D/g, '')) : -1;
    if (n >= 0 && this.funcs[n]) return this.funcs[n];
    const f = this.funcs.find((x) => x.name === q || x.rawName === q || x.exports.includes(q)) ?? this.funcs.find((x) => x.name.toLowerCase().includes(q.toLowerCase()));
    if (!f) throw new Error(`Fonction WebAssembly introuvable : ${q}`);
    return f;
  }
  #segs?: WData[]; #strMemo = new Map<number, string | null>();
  /** Segment de données contenant une adresse mémoire initiale. */
  segAt(a: number): WData | undefined {
    const l = (this.#segs ??= this.datas.filter((d) => !d.passive && Number.isFinite(d.offset)).sort((x, y) => x.offset - y.offset));
    let lo = 0, hi = l.length - 1;
    while (lo <= hi) { const m = (lo + hi) >> 1; if (l[m].offset > a) hi = m - 1; else if (a >= l[m].offset + l[m].data.length) lo = m + 1; else return l[m]; }
    return undefined;
  }
  /** Chaîne C ou texte imprimable à une adresse mémoire initiale. */
  stringAt(a: number): string | null {
    const hit = this.#strMemo.get(a);
    if (hit !== undefined) return hit;
    const d = this.segAt(a);
    let r: string | null = null;
    if (d) { const o = a - d.offset; let e = o; while (e < d.data.length && e - o < 200 && (d.data[e] >= 0x20 || d.data[e] === 9 || d.data[e] === 10 || d.data[e] === 13) && d.data[e] !== 0x7f) e++; if (e - o >= 4 && (d.data[e] === 0 || e - o >= 12)) { const t = d.data.toString('utf8', o, e); if (!t.includes('\uFFFD')) r = t; } }
    this.#strMemo.set(a, r);
    return r;
  }

  // ---------- WAT ----------
  wat(f: WFunc): string {
    const t = this.ftype(f), q = (n: string) => '$' + n.replace(/[^\w.$<>:+\-*/&|!~@#?^]/g, '_').slice(0, 120);
    const head = `(func ${q(f.name)} (;${f.index};)${f.exports.map((e) => ` (export ${JSON.stringify(e)})`).join('')}${f.import ? ` (import ${JSON.stringify(f.import.module)} ${JSON.stringify(f.import.name)})` : ''} (type ${f.type})${t.params.length ? ` (param ${t.params.join(' ')})` : ''}${t.results.length ? ` (result ${t.results.join(' ')})` : ''}`;
    if (f.import) return head + ')';
    const out = [head];
    if (f.locals.length) out.push(`  (local ${f.locals.join(' ')})`);
    let d = 1;
    for (const i of this.body(f)) {
      if (i.op === 'end' || i.op === 'else' || i.op === 'catch' || i.op === 'catch_all' || i.op === 'delegate') d--;
      if (i.op === 'end' && d < 1) break;
      out.push('  '.repeat(Math.max(1, d)) + this.fmt(i));
      if (['block', 'loop', 'if', 'else', 'try', 'try_table', 'catch', 'catch_all'].includes(i.op)) d++;
    }
    return out.join('\n') + ')';
  }
  fmt(i: WIns): string {
    const m = i.imm;
    if (i.op === 'block' || i.op === 'loop' || i.op === 'if' || i.op === 'try' || i.op === 'try_table') return `${i.op}${m[0].params.length ? ` (param ${m[0].params.join(' ')})` : ''}${m[0].results.length ? ` (result ${m[0].results.join(' ')})` : ''}${m[1] ? ' ' + m[1].map((x: any) => `(${['catch', 'catch_ref', 'catch_all', 'catch_all_ref'][x.k]}${x.tag !== undefined ? ' ' + x.tag : ''} ${x.label})`).join(' ') : ''}`;
    if (i.op === 'call' || i.op === 'return_call' || i.op === 'ref.func') return `${i.op} ${m[0]} ;; ${this.funcs[m[0]]?.name ?? '?'}`;
    if (m.length && typeof m[0] === 'object' && 'offset' in m[0]) return `${i.op}${m[0].mem ? ` mem${m[0].mem}` : ''}${m[0].offset ? ` offset=${m[0].offset}` : ''}${m[1] !== undefined ? ` ${m[1]}` : ''}`;
    if (i.op === 'i32.const') { const s = this.stringAt(m[0] >>> 0); return `i32.const ${m[0]}${s ? ` ;; ${JSON.stringify(s.slice(0, 80))}` : ''}`; }
    if (i.op === 'global.get' || i.op === 'global.set') return `${i.op} ${m[0]}${this.globals[m[0]]?.name ? ` ;; ${this.globals[m[0]].name}` : ''}`;
    if (i.op === 'br_table') return `br_table ${m[0].join(' ')} ${m[1]}`;
    if (i.op === 'call_indirect' || i.op === 'return_call_indirect') return `${i.op} (type ${m[0]})${m[1] ? ` table ${m[1]}` : ''} ;; ${this.sig(m[0])}`;
    return m.length ? `${i.op} ${m.map((x) => this.#fmtImm(x)).join(' ')}` : i.op;
  }
  decompile(f: WFunc): string { try { return new Decomp(this, f).run(); } catch (e) { if (!(e instanceof RangeError)) throw e; return `// imbrication trop profonde pour le pseudo-code : WAT complet
${this.wat(f)}`; } }
}

// ---------- Pseudo-code ----------
export type Node = { k: 's'; t: string } | { k: 'block'; l: string; b: Node[] } | { k: 'loop'; l: string; b: Node[] } | { k: 'if'; c: string; a: Node[]; e: Node[] } | { k: 'br'; l: string } | { k: 'cont'; l: string } | { k: 'switch'; e: string; t: Node[]; d: Node } | { k: 'dowhile'; l: string; b: Node[]; c: string } | { k: 'while'; l: string; b: Node[]; c: string } | { k: 'cases'; l: string; e: string; cs: { vals: string[]; b: Node[] }[] } | { k: 'try'; l: string; b: Node[]; h: { head: string; b: Node[] }[] };
interface Ex { e: string; p: number; reads: Set<string>; imp: boolean; ty: string }
const P = { atom: 20, un: 15, mul: 13, add: 12, sh: 11, rel: 10, eq: 9, and: 8, xor: 7, or: 6, sel: 3, asg: 2 };
const BIN: Record<string, [string, number, string?]> = { add: ['+', P.add], sub: ['-', P.add], mul: ['*', P.mul], div: ['/', P.mul], div_s: ['/', P.mul], div_u: ['/', P.mul, 'u'], rem_s: ['%', P.mul], rem_u: ['%', P.mul, 'u'], and: ['&', P.and], or: ['|', P.or], xor: ['^', P.xor], shl: ['<<', P.sh], shr_s: ['>>', P.sh], shr_u: ['>>', P.sh, 'u'], eq: ['==', P.eq], ne: ['!=', P.eq], lt: ['<', P.rel], gt: ['>', P.rel], le: ['<=', P.rel], ge: ['>=', P.rel], lt_s: ['<', P.rel], lt_u: ['<', P.rel, 'u'], gt_s: ['>', P.rel], gt_u: ['>', P.rel, 'u'], le_s: ['<=', P.rel], le_u: ['<=', P.rel, 'u'], ge_s: ['>=', P.rel], ge_u: ['>=', P.rel, 'u'] };
const NEGOP: Record<string, string> = { '==': '!=', '!=': '==', '<': '>=', '>=': '<', '>': '<=', '<=': '>' };

export class Decomp {
  /** Noms neutres (F12, G3) et constantes brutes, pour une traduction dans un autre langage. */
  raw = false;
  w: Wasm; f: WFunc; names: string[] = []; types: string[] = []; temps: string[] = []; nl = 0; nt = 0; used = new Set<string>();
  stack: Ex[] = [];
  constructor(w: Wasm, f: WFunc) { this.w = w; this.f = f; const t = w.ftype(f), ln = w.localNames.get(f.index); this.types = [...t.params, ...f.locals]; const seen = new Set<string>(); this.names = this.types.map((_, i) => { let n = (ln?.get(i) ?? '').replace(/[^\w]/g, '_').replace(/^(\d)/, '_$1'); if (!n) n = (i < t.params.length ? 'p' : 'v') + i; while (seen.has(n)) n += '_'; seen.add(n); return n; }); }
  ex(e: string, p: number, ty: string, from: Ex[] = [], imp = false): Ex { const reads = new Set<string>(); for (const x of from) { for (const r of x.reads) reads.add(r); imp ||= x.imp; } return { e, p, reads, imp, ty }; }
  wrap(x: Ex, p: number) { return x.p < p ? `(${x.e})` : x.e; }
  pop(): Ex { return this.stack.pop() ?? { e: '⊥', p: P.atom, reads: new Set(), imp: false, ty: 'i32' }; }
  popn(n: number): Ex[] { const r: Ex[] = []; for (let i = 0; i < n; i++) r.unshift(this.pop()); return r; }
  temp(ty: string): string { const n = `t${this.nt++}`; this.temps.push(`${ty} ${n}`); return n; }
  /** Vide les expressions en attente qui doivent être évaluées maintenant. */
  spill(out: Node[], pred: (x: Ex) => boolean, base = 0) { let last = -1; for (let i = this.stack.length - 1; i >= base; i--) if (pred(this.stack[i])) { last = i; break; } for (let i = base; i <= last; i++) { const x = this.stack[i]; if (!x.imp && !pred(x)) continue; if (/^[\w$]+$/.test(x.e) && !x.imp && !pred(x)) continue; const t = this.temp(x.ty); out.push({ k: 's', t: `${t} = ${x.e};` }); this.stack[i] = { e: t, p: P.atom, reads: new Set([t]), imp: false, ty: x.ty }; } }
  num(v: number): string { return Math.abs(v) < 4096 || v < 0 ? String(v) : `0x${v.toString(16)}`; }
  fname(i: number): string { if (this.raw) return `F${i}`; const f = this.w.funcs[i]; return f ? (f.import ? `${f.import.module}.${f.import.name}` : f.name) : `func${i}`; }
  gname(i: number): string { if (this.raw) return `G${i}`; const g = this.w.globals[i]; return g?.name ?? g?.exported ?? (g?.import ? g.import : `g${i}`); }
  neg(c: Ex): Ex { const m = c.e.match(/^([\w.$\[\]]+|\([^()]*\)) (==|!=|<|>=|>|<=) ([\w.$-]+|"(?:[^"\\]|\\.)*")$/); if (m) return { ...c, e: `${m[1]} ${NEGOP[m[2]]} ${m[3]}` }; if (c.e.startsWith('!') && /^!([\w.$]+|\(.*\))$/.test(c.e) && c.p === P.un) return { ...c, e: c.e.slice(1), p: P.un }; return { ...c, e: `!${this.wrap(c, P.un)}`, p: P.un }; }
  cond(x: Ex): string { return x.e; }

  /** Arbre structuré du corps, avant mise en texte. */
  tree(): Node[] {
    const labels: { l: string; kind: 'block' | 'loop' | 'func' | 'if'; res: string[]; pars: string[]; base: number }[] = [{ l: '', kind: 'func', res: [], pars: [], base: 0 }], stmts: Node[] = [];
    this.seq(this.w.body(this.f), stmts, labels, this.w.ftype(this.f).results);
    return simplify(stmts, this.used);
  }
  run(): string {
    const w = this.w, f = this.f, t = w.ftype(f), n = (f.import ? `${f.import.module}.${f.import.name}` : f.name);
    const ret = t.results.length === 0 ? 'void' : t.results.length === 1 ? t.results[0] : `(${t.results.join(', ')})`;
    const head = `${ret} ${n}(${t.params.map((p, i) => `${p} ${this.names[i]}`).join(', ')})`;
    if (f.import) return `import ${head};`;
    const it = w.body(f);
    const labels: { l: string; kind: 'block' | 'loop' | 'func' | 'if'; res: string[]; pars: string[]; base: number }[] = [{ l: '', kind: 'func', res: [], pars: [], base: 0 }];
    const stmts: Node[] = [];
    let note = '';
    try { this.seq(it, stmts, labels, t.results); } catch (e: any) { note = `\n  // décompilation interrompue : ${e.message}`; }
    let body = simplify(stmts, this.used);
    if (body.length && body[body.length - 1].k === 's' && (body[body.length - 1] as any).t === 'return;') body = body.slice(0, -1);
    const lines: string[] = [];
    print(body, 1, lines, this.used);
    const idents = new Set<string>();
    for (const l of lines) for (const m of l.matchAll(/(?<![\w$.])[\w$]+/g)) idents.add(m[0]);
    const locs = this.names.slice(t.params.length).map((x, i) => ({ x, ty: f.locals[i] })).filter(({ x }) => idents.has(x));
    const byTy = new Map<string, string[]>();
    for (const { x, ty } of locs) byTy.set(ty, [...(byTy.get(ty) ?? []), x]);
    for (const s of this.temps) { const [ty, x] = [s.slice(0, s.lastIndexOf(' ')), s.slice(s.lastIndexOf(' ') + 1)]; if (idents.has(x)) byTy.set(ty, [...(byTy.get(ty) ?? []), x]); }
    const decl = [...byTy].map(([ty, xs]) => `  ${ty} ${xs.join(', ')};`);
    return `${f.exports.length ? `// exportée : ${f.exports.join(', ')}\n` : ''}${head} {${decl.length ? '\n' + decl.join('\n') : ''}\n${lines.join('\n')}${note}\n}`;
  }
  /** Émet l'affectation des résultats d'un bloc avant un saut. */
  assignRes(out: Node[], res: string[], vals: Ex[]) { if (res.length > 1 && vals.some((v, i) => [...v.reads].some((r) => res.indexOf(r) >= 0 && res.indexOf(r) < i))) { const ts = vals.map((v) => { const x = this.temp(v.ty); out.push({ k: 's', t: `${x} = ${v.e};` }); return x; }); ts.forEach((x, i) => out.push({ k: 's', t: `${res[i]} = ${x};` })); } else vals.forEach((v, i) => { if (v.e !== res[i]) out.push({ k: 's', t: `${res[i]} = ${v.e};` }); }); }
  retStmt(vals: Ex[]): Node { return { k: 's', t: vals.length ? `return ${vals.length === 1 ? vals[0].e : `(${vals.map((v) => v.e).join(', ')})`};` : 'return;' }; }
  /** Traite une séquence jusqu'à end/else/catch ; renvoie le terminateur. */
  seq(it: Generator<WIns>, out: Node[], labels: any[], fres: string[], depth = 0): WIns | null {
    let dead = 0, isDead = false;
    for (;;) {
      const nx = it.next();
      if (nx.done) return null;
      const i = nx.value, m = i.imm;
      if (isDead) {
        // Code inaccessible : on le saute jusqu'au terminateur correspondant.
        if (['block', 'loop', 'if', 'try', 'try_table'].includes(i.op)) { dead++; continue; }
        if (i.op === 'end' && dead) { dead--; continue; }
        if (dead) continue;
        if (i.op !== 'end' && i.op !== 'else' && i.op !== 'catch' && i.op !== 'catch_all' && i.op !== 'delegate') continue;
      }
      const me = labels[labels.length - 1];
      const jump = (d: number, o: Node[]) => { const L = labels[labels.length - 1 - d]; if (!L) throw new Error('étiquette hors limites'); if (L.kind === 'func') { o.push(this.retStmt(this.stack.slice(Math.max(0, this.stack.length - fres.length)))); return; } const r: string[] = L.kind === 'loop' ? L.pars : L.res; if (r.length) this.assignRes(o, r, this.stack.slice(-r.length)); this.used.add(L.l); o.push(L.kind === 'loop' ? { k: 'cont', l: L.l } : { k: 'br', l: L.l }); };
      switch (i.op) {
        case 'end': case 'else': case 'catch': case 'catch_all': case 'delegate': {
          if (!isDead) { if (me.kind === 'func') { const v = this.popn(fres.length); if (fres.length) out.push(this.retStmt(v)); } else if (me.res.length) { const v = this.popn(me.res.length); this.assignRes(out, me.res, v); } else if (this.stack.length > me.base) this.spill(out, (x) => x.imp, me.base); }
          this.stack.length = Math.min(this.stack.length, me.base);
          return i;
        }
        case 'nop': continue;
        case 'unreachable': this.flushEff(out); out.push({ k: 's', t: 'unreachable();' }); isDead = true; continue;
        case 'block': case 'loop': case 'if': case 'try': case 'try_table': {
          const bt = m[0], l = `L${++this.nl}`;
          const c = i.op === 'if' ? this.pop() : null;
          const pars = this.popn(bt.params.length);
          this.spill(out, (x) => x.imp || x.reads.size > 0);
          let cs = c?.e ?? '';
          if (c && c.imp && pars.length) { const x = this.temp('i32'); out.push({ k: 's', t: `${x} = ${c.e};` }); cs = x; }
          const pn = pars.map((p) => this.temp(p.ty));
          this.assignRes(out, pn, pars);
          const res = bt.results.map((ty: string) => this.temp(ty));
          const base = this.stack.length;
          const lab = { l, kind: i.op === 'loop' ? 'loop' : i.op === 'if' ? 'if' : 'block', res, pars: pn, base };
          labels.push(lab);
          const enter = () => { this.stack.length = base; pn.forEach((x, k) => this.stack.push({ e: x, p: P.atom, reads: new Set([x]), imp: false, ty: bt.params[k] })); };
          const body: Node[] = [];
          enter();
          let term = this.seq(it, body, labels, fres, depth + 1);
          if (i.op === 'if') {
            const els: Node[] = [];
            if (term?.op === 'else') { enter(); term = this.seq(it, els, labels, fres, depth + 1); }
            const node: Node = { k: 'if', c: cs, a: body, e: els };
            out.push(this.used.has(l) ? { k: 'block', l, b: [node] } : node);
          } else if (i.op === 'try') {
            const h: { head: string; b: Node[] }[] = [];
            while (term && (term.op === 'catch' || term.op === 'catch_all')) { const hb: Node[] = []; this.stack.length = base; const head = term.op === 'catch' ? `catch (tag${term.imm[0]}` : 'catch (...'; const ps = term.op === 'catch' ? (this.w.types[this.w.tags[term.imm[0]]?.type]?.params ?? []) : []; const xs = ps.map((ty) => this.temp(ty)); xs.forEach((x, k) => this.stack.push({ e: x, p: P.atom, reads: new Set([x]), imp: false, ty: ps[k] })); term = this.seq(it, hb, labels, fres, depth + 1); h.push({ head: `${head}${xs.length ? ` → ${xs.join(', ')}` : ''})`, b: hb }); }
            if (term?.op === 'delegate') h.push({ head: `delegate ${term.imm[0]}`, b: [] });
            out.push({ k: 'try', l, b: body, h });
          } else if (i.op === 'try_table') { out.push({ k: 'try', l, b: body, h: m[1].map((x: any) => { const L = labels[labels.length - 2 - x.label]; if (L) this.used.add(L.l); return { head: `${['catch', 'catch_ref', 'catch_all', 'catch_all_ref'][x.k]} (${x.tag !== undefined ? 'tag' + x.tag : '...'})`, b: [L?.kind === 'loop' ? { k: 'cont', l: L.l } : { k: 'br', l: L?.l ?? '?' }] as Node[] }; }) }); }
          else out.push(i.op === 'loop' ? { k: 'loop', l, b: body } : { k: 'block', l, b: body });
          labels.pop();
          this.stack.length = base;
          res.forEach((x: string, k: number) => this.stack.push({ e: x, p: P.atom, reads: new Set([x]), imp: false, ty: bt.results[k] }));
          continue;
        }
        case 'br': { const nb = labels[labels.length - 1 - m[0]]; const keep = nb?.kind === 'func' ? fres.length : nb?.kind === 'loop' ? nb.pars.length : nb?.res.length ?? 0; this.flushEff(out, keep); jump(m[0], out); isDead = true; continue; }
        case 'br_if': { const c = this.pop(); const nb = labels[labels.length - 1 - m[0]]; const keep = nb?.kind === 'func' ? fres.length : nb?.kind === 'loop' ? nb.pars.length : nb?.res.length ?? 0; if (keep) this.spill(out, (x) => x.imp); else this.spill(out, (x) => x.imp); const b: Node[] = []; jump(m[0], b); out.push({ k: 'if', c: c.e, a: b, e: [] }); continue; }
        case 'br_table': { const e = this.pop(); this.spill(out, (x) => x.imp); const mk = (d: number): Node => { const b: Node[] = []; jump(d, b); return b.length === 1 ? b[0] : { k: 'block', l: '', b }; }; out.push({ k: 'switch', e: e.e, t: m[0].map(mk), d: mk(m[1]) }); isDead = true; continue; }
        case 'return': { const v = this.popn(fres.length); this.flushEff(out); out.push(this.retStmt(v)); isDead = true; continue; }
        case 'call': case 'return_call': this.call(out, this.fname(m[0]), this.w.ftype(this.w.funcs[m[0]] ?? ({ type: -1 } as any)), i.op !== 'call', fres); if (i.op !== 'call') isDead = true; continue;
        case 'call_indirect': case 'return_call_indirect': { const e = this.pop(), ty = this.w.types[m[0]] ?? { kind: 'func', params: [], results: [] }; this.call(out, `table${m[1] || ''}[${e.e}]`, ty, i.op !== 'call_indirect', fres, e); if (i.op !== 'call_indirect') isDead = true; continue; }
        case 'call_ref': case 'return_call_ref': { const e = this.pop(), ty = this.w.types[m[0]] ?? { kind: 'func', params: [], results: [] }; this.call(out, `(*${this.wrap(e, P.un)})`, ty, i.op !== 'call_ref', fres, e); if (i.op !== 'call_ref') isDead = true; continue; }
        case 'throw': { const a = this.popn(this.w.types[this.w.tags[m[0]]?.type]?.params.length ?? 0); this.flushEff(out); out.push({ k: 's', t: `throw tag${m[0]}(${a.map((x) => x.e).join(', ')});` }); isDead = true; continue; }
        case 'rethrow': this.flushEff(out); out.push({ k: 's', t: 'rethrow;' }); isDead = true; continue;
        case 'throw_ref': { const e = this.pop(); this.flushEff(out); out.push({ k: 's', t: `throw ${e.e};` }); isDead = true; continue; }
        case 'drop': { const x = this.pop(); if (x.imp && /\(/.test(x.e)) { this.spill(out, (y) => y.imp); out.push({ k: 's', t: `${x.e};` }); } continue; }
        case 'select': { const [a, b, c] = this.popn(3); this.stack.push(this.ex(`${this.wrap(c, P.sel + 1)} ? ${this.wrap(a, P.sel + 1)} : ${this.wrap(b, P.sel + 1)}`, P.sel, a.ty, [a, b, c])); continue; }
        case 'local.get': { const n = this.names[m[0]]; this.stack.push({ e: n, p: P.atom, reads: new Set([n]), imp: false, ty: this.types[m[0]] }); continue; }
        case 'local.set': case 'local.tee': { const n = this.names[m[0]], v = this.pop(); this.spill(out, (x) => x.imp || x.reads.has(n)); const cm = v.e.startsWith(`${n} `) ? v.e.slice(n.length).match(/^ ([-+*/%&|^]|<<|>>) (.+)$/s) : null; const simple = cm && /^[\w.$]+$/.test(cm[2]); if (v.e !== n) out.push({ k: 's', t: simple ? `${n} ${cm![1]}= ${cm![2]};` : `${n} = ${v.e};` }); if (i.op === 'local.tee') this.stack.push({ e: n, p: P.atom, reads: new Set([n]), imp: false, ty: this.types[m[0]] }); continue; }
        case 'global.get': this.stack.push({ e: this.gname(m[0]), p: P.atom, reads: new Set([this.gname(m[0])]), imp: !!this.w.globals[m[0]]?.mut, ty: this.w.globals[m[0]]?.type ?? 'i32' }); continue;
        case 'global.set': { const v = this.pop(), n = this.gname(m[0]); this.spill(out, (x) => x.imp || x.reads.has(n)); out.push({ k: 's', t: `${n} = ${v.e};` }); continue; }
        case 'i32.const': { const s = !this.raw && m[0] > 1023 ? this.w.stringAt(m[0] >>> 0) : null; this.stack.push({ e: s ? `${JSON.stringify(s.length > 60 ? s.slice(0, 60) + '…' : s)} /* 0x${(m[0] >>> 0).toString(16)} */` : this.num(m[0]), p: P.atom, reads: new Set(), imp: false, ty: 'i32' }); continue; }
        case 'i64.const': this.stack.push({ e: (m[0] < 4096n && m[0] > -4096n ? m[0].toString() : (m[0] < 0n ? '-0x' + (-m[0]).toString(16) : '0x' + m[0].toString(16))) + 'L', p: P.atom, reads: new Set(), imp: false, ty: 'i64' }); continue;
        case 'f32.const': case 'f64.const': { const v = m[0]; this.stack.push({ e: (Number.isInteger(v) && Math.abs(v) < 1e15 ? v.toFixed(1) : String(v)) + (i.op === 'f32.const' ? 'f' : ''), p: P.atom, reads: new Set(), imp: false, ty: i.op.slice(0, 3) }); continue; }
        case 'memory.size': this.stack.push(this.ex('memory_size()', P.atom, 'i32', [], true)); continue;
        case 'memory.grow': { const a = this.pop(); this.stack.push(this.ex(`memory_grow(${a.e})`, P.atom, 'i32', [a], true)); continue; }
        case 'ref.null': this.stack.push(this.ex('null', P.atom, 'ref')); continue;
        case 'ref.func': this.stack.push(this.ex(`&${this.fname(m[0])}`, P.un, 'funcref')); continue;
        case 'ref.is_null': { const a = this.pop(); this.stack.push(this.ex(`${this.wrap(a, P.eq + 1)} == null`, P.eq, 'i32', [a])); continue; }
        case 'ref.eq': { const [a, b] = this.popn(2); this.stack.push(this.ex(`${this.wrap(a, P.eq)} == ${this.wrap(b, P.eq + 1)}`, P.eq, 'i32', [a, b])); continue; }
        case 'ref.as_non_null': { const a = this.pop(); this.stack.push(this.ex(`non_null(${a.e})`, P.atom, a.ty, [a])); continue; }
        case 'br_on_null': case 'br_on_non_null': { const a = this.pop(); this.spill(out, (x) => x.imp); let e = a.e; if (!/^[\w$]+$/.test(e)) { const x = this.temp(a.ty); out.push({ k: 's', t: `${x} = ${e};` }); e = x; } const b: Node[] = []; if (i.op === 'br_on_non_null') this.stack.push({ e, p: P.atom, reads: new Set([e]), imp: false, ty: a.ty }); jump(m[0], b); if (i.op === 'br_on_non_null') this.stack.pop(); out.push({ k: 'if', c: `${e} ${i.op === 'br_on_null' ? '==' : '!='} null`, a: b, e: [] }); if (i.op === 'br_on_null') this.stack.push({ e, p: P.atom, reads: new Set([e]), imp: false, ty: a.ty }); continue; }
        case 'br_on_cast': case 'br_on_cast_fail': { const a = this.pop(); this.spill(out, (x) => x.imp); let e = a.e; if (!/^[\w$]+$/.test(e)) { const x = this.temp(a.ty); out.push({ k: 's', t: `${x} = ${e};` }); e = x; } this.stack.push({ e: `(${m[3]})${e}`, p: P.un, reads: new Set([e]), imp: false, ty: `ref ${m[3]}` }); const b: Node[] = []; jump(m[1], b); out.push({ k: 'if', c: `${i.op === 'br_on_cast' ? '' : '!'}(${e} instanceof ${m[3]})`, a: b, e: [] }); continue; }
      }
      this.generic(i, out);
    }
  }
  flushEff(out: Node[], keep = 0) { const n = this.stack.length - keep; for (let i = 0; i < n; i++) { const x = this.stack[i]; if (x.imp && /\(/.test(x.e) && !/^\*?\(/.test(x.e)) { out.push({ k: 's', t: `${x.e};` }); this.stack[i] = { ...x, imp: false, e: '⊥' }; } } }
  call(out: Node[], name: string, ty: WType, tail: boolean, fres: string[], callee?: Ex) {
    const a = this.popn(ty.params.length);
    this.spill(out, (x) => x.imp);
    const e = this.ex(`${name}(${a.map((x) => x.e).join(', ')})`, P.atom, ty.results[0] ?? 'void', callee ? [...a, callee] : a, true);
    if (tail) { out.push({ k: 's', t: fres.length ? `return ${e.e};` : `${e.e};` }); if (!fres.length) out.push({ k: 's', t: 'return;' }); return; }
    if (!ty.results.length) { out.push({ k: 's', t: `${e.e};` }); return; }
    if (ty.results.length === 1) { this.stack.push(e); return; }
    const ts = ty.results.map((x) => this.temp(x));
    out.push({ k: 's', t: `(${ts.join(', ')}) = ${e.e};` });
    ts.forEach((x, k) => this.stack.push({ e: x, p: P.atom, reads: new Set([x]), imp: false, ty: ty.results[k] }));
  }
  addr(b: Ex, off: number): string { if (!off) return this.wrap(b, P.add); if (/^-?\d+$|^0x[0-9a-f]+$/.test(b.e)) return '0x' + (Number(b.e) + off).toString(16); return `${this.wrap(b, P.add)} + ${off}`; }
  generic(i: WIns, out: Node[]) {
    const m = i.imm, dot = i.op.indexOf('.'), ty = i.op.slice(0, dot), op = i.op.slice(dot + 1);
    const push = (e: string, p: number, t: string, from: Ex[], imp = false) => this.stack.push(this.ex(e, p, t, from, imp));
    const store = (t: string, a: Ex, v: Ex) => { this.spill(out, (x) => x.imp); out.push({ k: 's', t: `*(${t}*)(${this.addr(a, m[0].offset)}) = ${v.e};` }); };
    if (m.length && typeof m[0] === 'object' && m[0] !== null && 'offset' in m[0]) {
      const mem = m[0].mem ? `mem${m[0].mem}:` : '';
      let k: RegExpMatchArray | null;
      if (/\batomic\b/.test(i.op)) {
        if ((k = op.match(/^atomic\.load(\d*)/))) { const a = this.pop(); push(`atomic_load${k[1]}(${this.addr(a, m[0].offset)})`, P.atom, ty, [a], true); return; }
        if ((k = op.match(/^atomic\.store(\d*)/))) { const [a, v] = this.popn(2); this.spill(out, (x) => x.imp); out.push({ k: 's', t: `atomic_store${k[1]}(${this.addr(a, m[0].offset)}, ${v.e});` }); return; }
        if ((k = op.match(/^atomic\.rmw(\d*)\.(\w+?)(_u)?$/))) { const ar = this.popn(k[2] === 'cmpxchg' ? 3 : 2); push(`atomic_${k[2]}${k[1]}(${this.addr(ar[0], m[0].offset)}, ${ar.slice(1).map((x) => x.e).join(', ')})`, P.atom, ty, ar, true); return; }
        const ar = this.popn(i.op.includes('notify') ? 2 : 3); push(`${i.op.replace(/\./g, '_')}(${this.addr(ar[0], m[0].offset)}, ${ar.slice(1).map((x) => x.e).join(', ')})`, P.atom, 'i32', ar, true); return;
      }
      if (ty === 'v128') { if (op.startsWith('store')) { if (op.endsWith('lane')) { const [a, v] = this.popn(2); this.spill(out, (x) => x.imp); out.push({ k: 's', t: `v128_${op}(${this.addr(a, m[0].offset)}, ${v.e}, ${m[1]});` }); } else { const [a, v] = this.popn(2); store('v128', a, v); } return; } if (op.endsWith('lane')) { const [a, v] = this.popn(2); push(`v128_${op}(${this.addr(a, m[0].offset)}, ${v.e}, ${m[1]})`, P.atom, 'v128', [a, v], true); return; } const a = this.pop(); push(op === 'load' ? `*(v128*)(${this.addr(a, m[0].offset)})` : `v128_${op}(${this.addr(a, m[0].offset)})`, P.un, 'v128', [a], true); return; }
      if ((k = op.match(/^load(\d+)?_?([su])?$/))) { const a = this.pop(), t = k[1] ? `${k[2] === 'u' ? 'u' : 'i'}${k[1]}` : ty; push(`*(${t}*)(${mem}${this.addr(a, m[0].offset)})`, P.un, ty, [a], true); return; }
      if ((k = op.match(/^store(\d+)?$/))) { const [a, v] = this.popn(2); store(k[1] ? `i${k[1]}` : ty, a, v); return; }
    }
    const b = BIN[op];
    if (b && ['i32', 'i64', 'f32', 'f64'].includes(ty)) {
      const [x, y] = this.popn(2), cmp = b[1] === P.rel || b[1] === P.eq;
      if (op === 'sub' && x.e === '0' ) { push(`-${this.wrap(y, P.un)}`, P.un, ty, [y]); return; }
      if (op === 'add' && /^-\d+$/.test(y.e)) { push(`${this.wrap(x, P.add)} - ${y.e.slice(1)}`, P.add, ty, [x, y]); return; }
      if (op === 'xor' && y.e === '-1') { push(`~${this.wrap(x, P.un)}`, P.un, ty, [x]); return; }
      const L = b[2] ? `(u${ty.slice(1)})${this.wrap(x, P.un)}` : this.wrap(x, b[1]), R = this.wrap(y, b[1] + 1);
      push(`${L} ${b[0]} ${R}`, b[1], cmp ? 'i32' : ty, [x, y]);
      return;
    }
    if (op === 'eqz') { const x = this.pop(); const ng = this.neg(x); if (/==|!=|<|>/.test(x.e) && ng.p !== P.un && x.p >= P.eq && x.p <= P.rel) { push(ng.e, ng.p, 'i32', [x]); return; } if (/^\w+$/.test(x.e)) { push(`${x.e} == 0`, P.eq, 'i32', [x]); return; } push(`!${this.wrap(x, P.un)}`, P.un, 'i32', [x]); return; }
    let k: RegExpMatchArray | null;
    if ((k = op.match(/^extend(\d+)?_(?:(i32)_)?([su])$/))) { const x = this.pop(); push(`(${k[1] ? `i${k[1]}` : k[3] === 'u' ? 'u32' : 'i64'})${this.wrap(x, P.un)}`, P.un, ty, [x]); return; }
    if (op === 'wrap_i64') { const x = this.pop(); push(`(i32)${this.wrap(x, P.un)}`, P.un, 'i32', [x]); return; }
    if ((k = op.match(/^(?:trunc|convert)(?:_sat)?_([if]\d+)_([su])$/))) { const x = this.pop(); push(op.startsWith('convert') ? `(${ty})${k[2] === 'u' ? `(u${k[1].slice(1)})` : ''}${this.wrap(x, P.un)}` : `(${k[2] === 'u' ? 'u' + ty.slice(1) : ty})${this.wrap(x, P.un)}`, P.un, ty, [x]); return; }
    if (op === 'demote_f64' || op === 'promote_f32') { const x = this.pop(); push(`(${ty})${this.wrap(x, P.un)}`, P.un, ty, [x]); return; }
    if (op.startsWith('reinterpret')) { const x = this.pop(); push(`bits_as_${ty}(${x.e})`, P.atom, ty, [x]); return; }
    if (op === 'neg') { const x = this.pop(); push(ty.length === 3 ? `-${this.wrap(x, P.un)}` : `${i.op.replace('.', '_')}(${x.e})`, P.un, ty, [x]); return; }
    if (['i32', 'i64', 'f32', 'f64'].includes(ty) && /^(clz|ctz|popcnt|abs|ceil|floor|trunc|nearest|sqrt)$/.test(op)) { const x = this.pop(); push(`${op}(${x.e})`, P.atom, ty, [x]); return; }
    if (['i32', 'i64', 'f32', 'f64'].includes(ty) && /^(rotl|rotr|min|max|copysign)$/.test(op)) { const [x, y] = this.popn(2); push(`${op}(${x.e}, ${y.e})`, P.atom, ty, [x, y]); return; }
    switch (i.op) {
      case 'memory.copy': case 'memory.fill': case 'memory.init': case 'table.copy': case 'table.init': case 'table.fill': { const a = this.popn(3); this.spill(out, (x) => x.imp); out.push({ k: 's', t: `${i.op.replace('.', '_')}(${a.map((x) => x.e).join(', ')}${i.op.endsWith('init') ? `, segment ${m[0]}` : ''});` }); return; }
      case 'data.drop': case 'elem.drop': this.spill(out, (x) => x.imp); out.push({ k: 's', t: `${i.op.replace('.', '_')}(${m[0]});` }); return;
      case 'table.get': { const a = this.pop(); push(`table${m[0] || ''}[${a.e}]`, P.atom, 'ref', [a], true); return; }
      case 'table.set': { const [a, v] = this.popn(2); this.spill(out, (x) => x.imp); out.push({ k: 's', t: `table${m[0] || ''}[${a.e}] = ${v.e};` }); return; }
      case 'table.size': push(`table_size(${m[0]})`, P.atom, 'i32', [], true); return;
      case 'table.grow': { const a = this.popn(2); push(`table_grow(${a.map((x) => x.e).join(', ')})`, P.atom, 'i32', a, true); return; }
      case 'atomic.fence': out.push({ k: 's', t: 'atomic_fence();' }); return;
      case 'v128.const': push(`v128(0x${m[0]})`, P.atom, 'v128', []); return;
      case 'i64.add128': case 'i64.sub128': case 'i64.mul_wide_s': case 'i64.mul_wide_u': { const a = this.popn(i.op.includes('128') ? 4 : 2), ts = [this.temp('i64'), this.temp('i64')]; out.push({ k: 's', t: `(${ts.join(', ')}) = ${op}(${a.map((x) => x.e).join(', ')});` }); ts.forEach((x) => this.stack.push({ e: x, p: P.atom, reads: new Set([x]), imp: false, ty: 'i64' })); return; }
    }
    if (ty === 'struct' || ty === 'array') {
      const T = `$${m[0]}`, fl = this.w.types[m[0]]?.fields ?? [];
      if (op === 'new' && ty === 'struct') { const a = this.popn(fl.length); push(`new ${T}{${a.map((x) => x.e).join(', ')}}`, P.atom, `ref ${T}`, a); return; }
      if (op === 'new_default' && ty === 'struct') { push(`new ${T}{}`, P.atom, `ref ${T}`, []); return; }
      if (/^get/.test(op) && ty === 'struct') { const a = this.pop(); push(`${this.wrap(a, P.atom)}.f${m[1]}`, P.atom, fl[m[1]]?.type ?? 'i32', [a], true); return; }
      if (op === 'set' && ty === 'struct') { const [a, v] = this.popn(2); this.spill(out, (x) => x.imp); out.push({ k: 's', t: `${this.wrap(a, P.atom)}.f${m[1]} = ${v.e};` }); return; }
      if (op === 'new') { const a = this.popn(2); push(`new ${T}[${a[1].e}]{${a[0].e}…}`, P.atom, `ref ${T}`, a); return; }
      if (op === 'new_default') { const a = this.pop(); push(`new ${T}[${a.e}]`, P.atom, `ref ${T}`, [a]); return; }
      if (op === 'new_fixed') { const a = this.popn(m[1]); push(`new ${T}[]{${a.map((x) => x.e).join(', ')}}`, P.atom, `ref ${T}`, a); return; }
      if (op === 'new_data' || op === 'new_elem') { const a = this.popn(2); push(`new ${T}[${a[1].e}] /* ${op === 'new_data' ? 'data' : 'elem'}${m[1]} + ${a[0].e} */`, P.atom, `ref ${T}`, a); return; }
      if (/^get/.test(op)) { const a = this.popn(2); push(`${this.wrap(a[0], P.atom)}[${a[1].e}]`, P.atom, fl[0]?.type ?? 'i32', a, true); return; }
      if (op === 'set') { const a = this.popn(3); this.spill(out, (x) => x.imp); out.push({ k: 's', t: `${this.wrap(a[0], P.atom)}[${a[1].e}] = ${a[2].e};` }); return; }
      if (op === 'len') { const a = this.pop(); push(`${this.wrap(a, P.atom)}.length`, P.atom, 'i32', [a]); return; }
      const n = op === 'copy' ? 5 : 4, a = this.popn(n);
      this.spill(out, (x) => x.imp); out.push({ k: 's', t: `array_${op}(${a.map((x) => x.e).join(', ')});` }); return;
    }
    if (ty === 'ref' || ty === 'i31' || ty === 'any' || ty === 'extern') { const a = this.pop(); push(op.startsWith('test') ? `${this.wrap(a, P.rel)} instanceof ${m[0]}` : op.startsWith('cast') ? `(${m[0]})${this.wrap(a, P.un)}` : `${i.op.replace('.', '_')}(${a.e})`, op.startsWith('test') ? P.rel : P.un, op.startsWith('test') ? 'i32' : `ref ${m[0] ?? ''}`, [a]); return; }
    // SIMD
    const un = /^(abs|neg|not|popcnt|ceil|floor|trunc|nearest|sqrt|splat|extract_lane|all_true|any_true|bitmask|convert|extend|trunc_sat|promote|demote|extadd|relaxed_trunc)/.test(op), tern = /^(bitselect|relaxed_madd|relaxed_nmadd|relaxed_laneselect|relaxed_dot_i8x16_i7x16_add)/.test(op);
    const a = this.popn(tern ? 3 : un ? 1 : 2);
    const rt = /extract_lane/.test(op) ? ({ i8x16: 'i32', i16x8: 'i32', i32x4: 'i32', i64x2: 'i64', f32x4: 'f32', f64x2: 'f64' } as any)[ty] : /all_true|any_true|bitmask/.test(op) ? 'i32' : 'v128';
    push(`${i.op.replace('.', '_')}(${[...a.map((x) => x.e), ...m.map((x) => (typeof x === 'string' ? `0x${x}` : String(x)))].join(', ')})`, P.atom, rt, a);
  }
}

/** Étiquettes libres d'une suite d'instructions (mémorisé). */
const freeMemo = new WeakMap<Node[], Map<string, number>>();
function free(n: Node[]): Map<string, number> {
  let m = freeMemo.get(n);
  if (m) return m;
  m = new Map();
  const add = (x: Map<string, number>) => { for (const [k, v] of x) m!.set(k, (m!.get(k) ?? 0) + v); };
  for (const x of n) {
    if (x.k === 'br' || x.k === 'cont') m.set(x.l, (m.get(x.l) ?? 0) + 1);
    else if (x.k === 'block' || x.k === 'loop' || x.k === 'dowhile' || x.k === 'while') add(free(x.b));
    else if (x.k === 'if') { add(free(x.a)); if (x.e.length) add(free(x.e)); }
    else if (x.k === 'switch') { for (const q of x.t) add(free([q])); add(free([x.d])); }
    else if (x.k === 'cases') for (const c of x.cs) add(free(c.b));
    else if (x.k === 'try') { add(free(x.b)); for (const h of x.h) add(free(h.b)); }
  }
  freeMemo.set(n, m);
  return m;
}
export const uses = (n: Node[], l: string): number => free(n).get(l) ?? 0;
const negStr = (c: string): string => { const m = c.match(/^([^()&|?]+?|\([^()]*\)[^()&|?]*?) (==|!=|<=|>=|<|>) ([^()&|?<>=!]+)$/); if (m && !/ (==|!=|<=|>=|<|>) /.test(m[1])) return `${m[1]} ${NEGOP[m[2]]} ${m[3]}`; if (/^!\w+(\([^()]*\))?$/.test(c)) return c.slice(1); if (/^!\(.*\)$/s.test(c)) { let d = 0, ok = true; const s = c.slice(1); for (let i = 0; i < s.length; i++) { if (s[i] === '(') d++; else if (s[i] === ')' && --d === 0 && i < s.length - 1) { ok = false; break; } } if (ok) return s.slice(1, -1); } return /^\w+$/.test(c) ? `${c} == 0` : /^\w+(\([^()]*\))$/.test(c) ? `!${c}` : `!(${c})`; };
export const term = (n: Node[]): boolean => { const x = n[n.length - 1]; return !!x && (x.k === 'br' || x.k === 'cont' || x.k === 'switch' || (x.k === 's' && /^(return\b|unreachable\(|throw\b|rethrow)/.test(x.t)) || (x.k === 'if' && x.e.length > 0 && term(x.a) && term(x.e))); };
/** Réduit étiquettes et sauts : if/else, while, do-while, switch. */
function simplify(list: Node[], used: Set<string>): Node[] {
  let out: Node[] = [];
  for (const n of list) {
    switch (n.k) {
      case 'if': { const a = simplify(n.a, used), e = simplify(n.e, used); if (!a.length && !e.length) { if (/\(/.test(n.c)) out.push({ k: 's', t: `${n.c};` }); } else if (!a.length) out.push({ k: 'if', c: negStr(n.c), a: e, e: [] }); else out.push({ k: 'if', c: n.c, a, e }); break; }
      case 'block': {
        let b = simplify(n.b, used);
        const sw = !n.l ? null : asSwitch({ k: 'block', l: n.l, b }, used);
        if (sw) { out.push(...sw); break; }
        // « if (c) break L » en tête : devient if (!c) { reste }
        if (n.l) b = foldBreak(b, n.l);
        if (!n.l || !uses(b, n.l)) out.push(...b); else out.push({ k: 'block', l: n.l, b });
        break;
      }
      case 'loop': {
        let b = simplify(n.b, used);
        const last = b[b.length - 1];
        // do { … } while (c)
        if (last?.k === 'if' && last.a.length === 1 && last.a[0].k === 'cont' && (last.a[0] as any).l === n.l && !last.e.length) { const rest = b.slice(0, -1); if (!rest.length || true) { out.push(loopForm(n.l, rest, last.c)); break; } }
        if (last?.k === 'cont' && last.l === n.l) { b = b.slice(0, -1); out.push(whileForm(n.l, b)); break; }
        if (last?.k === 'if' && last.e.length && last.a[last.a.length - 1]?.k === 'cont' && (last.a[last.a.length - 1] as any).l === n.l && !term(last.e)) { const rest = b.slice(0, -1); out.push(whileForm(n.l, [...rest, { k: 'if', c: negStr(last.c), a: [...last.e, { k: 's', t: 'break;' }], e: [] }, ...last.a.slice(0, -1)])); break; }
        if (!uses(b, n.l)) { out.push(...b); break; }
        out.push({ k: 'while', l: n.l, c: 'true', b: term(b) ? b : [...b, { k: 's', t: 'break;' }] });
        break;
      }
      case 'try': out.push({ ...n, b: simplify(n.b, used), h: n.h.map((h) => ({ head: h.head, b: simplify(h.b, used) })) }); break;
      default: out.push(n);
    }
  }
  return out;
}
function loopForm(l: string, b: Node[], c: string): Node { return { k: 'dowhile', l, b, c }; }
function whileForm(l: string, b: Node[]): Node {
  // while (true) { if (c) break X; … } où X suit immédiatement la boucle est traité par foldBreak de l'appelant
  return { k: 'while', l, c: 'true', b };
}
/** Dans le corps d'un bloc L : replie les « break L » terminaux et les « if (c) break L ; suite ». */
function foldBreak(b: Node[], l: string): Node[] {
  const out = b.slice();
  // break L final : inutile
  while (out.length && out[out.length - 1].k === 'br' && (out[out.length - 1] as any).l === l) out.pop();
  const last = out[out.length - 1];
  if (last?.k === 'if') { const a = foldBreak(last.a, l), e = foldBreak(last.e, l); out[out.length - 1] = !a.length && e.length ? { k: 'if', c: negStr(last.c), a: e, e: [] } : { k: 'if', c: last.c, a, e }; if (!a.length && !e.length) out.pop(); }
  else if (last?.k === 'block') { out[out.length - 1] = { ...last, b: foldBreak(last.b, l) }; }
  // Boucle finale : « break L » depuis la boucle = break simple de la boucle
  else if (last && (last.k === 'while' || last.k === 'dowhile')) { out[out.length - 1] = { ...last, b: plainBreak(last.b, l) }; }
  for (let i = 0; i < out.length - 1; i++) {
    const x = out[i];
    if (x.k === 'if' && !x.e.length && x.a.length && x.a[x.a.length - 1].k === 'br' && (x.a[x.a.length - 1] as any).l === l) {
      const rest = foldBreak(out.slice(i + 1), l), a = x.a.slice(0, -1);
      const node: Node = a.length ? { k: 'if', c: x.c, a, e: rest } : { k: 'if', c: negStr(x.c), a: rest, e: [] };
      return [...out.slice(0, i), node];
    }
  }
  return out;
}
/** Remplace « break L » par « break » dans une boucle, hors boucles et aiguillages imbriqués. */
function plainBreak(b: Node[], l: string): Node[] {
  return b.map((x): Node => x.k === 'br' && x.l === l ? { k: 's', t: 'break;' } : x.k === 'if' ? { ...x, a: plainBreak(x.a, l), e: plainBreak(x.e, l) } : x.k === 'block' ? { ...x, b: plainBreak(x.b, l) } : x);
}
/** Blocs imbriqués autour d'un br_table → switch. */
function asSwitch(n: { k: 'block'; l: string; b: Node[] }, _used: Set<string>): Node[] | null {
  const chain: { l: string; rest: Node[] }[] = [];
  let x: Node = n;
  for (;;) {
    if (x.k !== 'block') return null;
    const first: Node | undefined = x.b[0];
    chain.push({ l: x.l, rest: x.b.slice(1) });
    if (!first) return null;
    if (first.k === 'switch') { if (x.b.length > 1) return null; chain[chain.length - 1].rest = []; return build(first); }
    if (first.k !== 'block') return null;
    x = first;
  }
  function build(sw: Extract<Node, { k: 'switch' }>): Node[] | null {
    if (chain.length < 2) return null;
    const inner = chain.slice().reverse(); // du plus interne au plus externe
    // inner[i].l étiquette ; son code de continuation est inner[i+1].rest
    const cont = new Map<string, number>();
    inner.forEach((c, i) => cont.set(c.l, i));
    const vals = inner.map(() => [] as string[]);
    const direct: { vals: string[]; b: Node[] }[] = [];
    sw.t.forEach((t, i) => { const k = t.k === 'br' ? cont.get(t.l) : undefined; if (k !== undefined) vals[k].push(`case ${i}`); else { const s = JSON.stringify(t), d = direct.find((q) => JSON.stringify(q.b[0]) === s); if (d) d.vals.push(`case ${i}`); else direct.push({ vals: [`case ${i}`], b: [t] }); } });
    const dk = sw.d.k === 'br' ? cont.get(sw.d.l) : undefined;
    if (dk !== undefined) vals[dk].push('default'); else direct.push({ vals: ['default'], b: [sw.d] });
    const outer = inner[inner.length - 1].l;
    const cs: { vals: string[]; b: Node[] }[] = [...direct];
    for (let i = 0; i < inner.length - 1; i++) {
      let body = inner[i + 1].rest;
      // saut vers l'étiquette suivante en fin de corps = passage au cas suivant
      const nextL = inner[i + 1].l;
      body = body.filter((q, k) => !(k === body.length - 1 && q.k === 'br' && q.l === nextL));
      if (uses(body, nextL)) body = nextL === outer ? body : [{ k: 'block', l: nextL, b: body }];
      if (!vals[i].length && !body.length) continue;
      cs.push({ vals: vals[i], b: body });
    }
    if (vals[inner.length - 1].length) { const v = vals[inner.length - 1]; cs.push({ vals: v, b: [{ k: 's', t: 'break;' }] }); }
    // Cas sans valeur : code joint au précédent
    const merged: { vals: string[]; b: Node[] }[] = [];
    for (const c of cs) { if (!c.vals.length && merged.length) merged[merged.length - 1].b = [...merged[merged.length - 1].b, ...c.b]; else merged.push(c); }
    return [{ k: 'cases', l: outer, e: sw.e, cs: merged }];
  }
}
function print(list: Node[], d: number, out: string[], used: Set<string>) {
  const I = '  '.repeat(Math.min(d, 60));
  for (const n of list) {
    switch (n.k) {
      case 's': out.push(I + n.t); break;
      case 'br': out.push(`${I}break ${n.l};`); break;
      case 'cont': out.push(`${I}continue ${n.l};`); break;
      case 'block': if (n.l) { out.push(`${I}${n.l}: {`); print(n.b, d + 1, out, used); out.push(`${I}}`); } else print(n.b, d, out, used); break;
      case 'loop': out.push(`${I}${n.l}: while (true) {`); print(n.b, d + 1, out, used); out.push(`${I}}`); break;
      case 'while': { const b = stripCont(n.b, n.l); const h = b[0]; if (n.c === 'true' && h?.k === 'if' && !h.e.length && h.a.length === 1 && h.a[0].k === 's' && h.a[0].t === 'break;') { out.push(`${I}${uses(b, n.l) ? n.l + ': ' : ''}while (${negStr(h.c)}) {`); print(b.slice(1), d + 1, out, used); } else { out.push(`${I}${uses(b, n.l) ? n.l + ': ' : ''}while (${n.c}) {`); print(b, d + 1, out, used); } out.push(`${I}}`); break; }
      case 'dowhile': { const l = uses(n.b, n.l) ? n.l + ': ' : ''; if (l) { out.push(`${I}${l}while (true) {`); print(n.b, d + 1, out, used); out.push(`${I}  if (${negStr(n.c)}) break;`, `${I}}`); } else { out.push(`${I}do {`); print(n.b, d + 1, out, used); out.push(`${I}} while (${n.c});`); } break; }
      case 'if': {
        out.push(`${I}if (${n.c}) {`); print(n.a, d + 1, out, used);
        let e = n.e;
        while (e.length === 1 && e[0].k === 'if') { const q: any = e[0]; out.push(`${I}} else if (${q.c}) {`); print(q.a, d + 1, out, used); e = q.e; }
        if (e.length) { out.push(`${I}} else {`); print(e, d + 1, out, used); }
        out.push(`${I}}`); break;
      }
      case 'switch': out.push(`${I}switch (${n.e}) {`); { const g = new Map<string, number[]>(); n.t.forEach((t, i) => { const s: string[] = []; print([t], d + 2, s, used); const k = s.join('\n'); g.set(k, [...(g.get(k) ?? []), i]); }); for (const [k, v] of g) out.push(`${I}  ${v.map((x) => `case ${x}:`).join(' ')}`, k); } out.push(`${I}  default:`); print([n.d], d + 2, out, used); out.push(`${I}}`); break;
      case 'cases': out.push(`${I}${n.cs.some((c) => uses(c.b, n.l)) ? n.l + ': ' : ''}switch (${n.e}) {`); for (const c of n.cs) { out.push(`${I}  ${c.vals.map((v) => v + ':').join(' ')}`); print(c.b, d + 2, out, used); } out.push(`${I}}`); break;
      case 'try': out.push(`${I}${uses(n.b, n.l) ? n.l + ': ' : ''}try {`); print(n.b, d + 1, out, used); for (const h of n.h) { out.push(`${I}} ${h.head} {`); print(h.b, d + 1, out, used); } out.push(`${I}}`); break;
    }
  }
}
function stripCont(b: Node[], l: string): Node[] { const x = b[b.length - 1]; return x?.k === 'cont' && x.l === l ? b.slice(0, -1) : b; }

/** Comparaison de deux modules. */
export function compareWasm(a: Wasm, b: Wasm) {
  const key = (x: { module: string; name: string; kind: string; desc: string }) => `${x.kind} ${x.module}.${x.name} ${x.desc}`;
  const ex = (w: Wasm) => new Map(w.exports.map((e) => [e.name, `${e.kind}${e.kind === 'func' ? ' ' + w.sig(w.funcs[e.index]?.type ?? -1) : ''}`]));
  const ia = new Set(a.imports.map(key)), ib = new Set(b.imports.map(key)), ea = ex(a), eb = ex(b);
  const body = (w: Wasm, f: WFunc) => { let s = ''; try { for (const i of w.body(f)) s += i.op + (i.op.endsWith('const') ? String(i.imm[0]) : '') + ';'; } catch { s = w.buf.subarray(f.start, f.end).toString('hex'); } return s; };
  const ma = new Map(a.funcs.filter((f) => !f.import).map((f) => [f.name, f])), mb = new Map(b.funcs.filter((f) => !f.import).map((f) => [f.name, f]));
  const changed: string[] = [], named = ![...ma.keys()].every((k) => /^func\d+$/.test(k));
  if (named) for (const [n, f] of ma) { const g = mb.get(n); if (g && body(a, f) !== body(b, g)) changed.push(n); }
  return { imports_ajoutes: [...ib].filter((x) => !ia.has(x)), imports_retires: [...ia].filter((x) => !ib.has(x)), exports_ajoutes: [...eb.keys()].filter((x) => !ea.has(x)), exports_retires: [...ea.keys()].filter((x) => !eb.has(x)), exports_modifies: [...ea].filter(([k, v]) => eb.has(k) && eb.get(k) !== v).map(([k, v]) => `${k} : ${v} → ${eb.get(k)}`), fonctions: { avant: ma.size, apres: mb.size, ajoutees: named ? [...mb.keys()].filter((x) => !ma.has(x)) : undefined, retirees: named ? [...ma.keys()].filter((x) => !mb.has(x)) : undefined, modifiees: changed }, memoire: [a.mems.map((m) => m.min), b.mems.map((m) => m.min)] };
}
