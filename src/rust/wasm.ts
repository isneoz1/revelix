// Rust compiled to WebAssembly: identity (rustc, crates, locations) and translation into Rust, with call checking.
import { Wasm, Decomp, uses, term, type Node, type WFunc } from '../managed/wasm.ts';
import { demangle } from '../native/demangle.ts';
import { escapeRegExp } from '../util/bin.ts';
import { plural } from '../util/cut.ts';
import { replaceDelimited } from '../util/scan.ts';

export interface WasmLoc { addr: number; file: string; line: number; col: number }
export interface WasmRust { isRust: boolean; rustc?: string; commit?: string; crates: { name: string; version: string }[]; files: string[]; locs: Map<number, WasmLoc>; confidence: string[] }
const memo = new WeakMap<Wasm, WasmRust>();
const text = (w: Wasm, a: number, n: number): string | null => { const d = w.segAt(a); if (!d || a + n > d.offset + d.data.length) return null; const o = a - d.offset, b = d.data.subarray(o, o + n), t = b.toString('utf8'); return /\ufffd|[\0-\x08\x0e-\x1f]/.test(t) ? null : t; };
export function wasmRust(w: Wasm): WasmRust {
  const hit = memo.get(w);
  if (hit) return hit;
  const r: WasmRust = { isRust: false, crates: [], files: [], locs: new Map(), confidence: [] };
  const prod = Object.values(w.producers).flat().join('; ');
  const m = prod.match(/rustc\s*(?:version)?\s*([\d.]+[^\s;]*)?/i);
  if (m || /\bRust\b/.test(prod)) { r.isRust = true; r.rustc = m?.[1]; r.confidence.push('section producers'); }
  const crates = new Map<string, string>(), files = new Set<string>();
  for (const d of w.datas) {
    const t = d.data.toString('latin1');
    const c = t.match(/\/rustc\/([0-9a-f]{40})\//);
    if (c) { r.isRust = true; r.commit ??= c[1]; }
    for (const q of t.matchAll(/(?:registry[\\/]src[\\/][^\\/\0]+|\/rust\/deps|vendor)[\\/]([A-Za-z0-9_-]+?)-(\d+\.\d+\.\d+[\w.+-]*)[\\/]/g)) crates.set(q[1], q[2]);
    if (d.passive) continue;
    // Locations: pointer, length, line, column
    for (let o = 0; o + 16 <= d.data.length; o += 4) {
      const p = d.data.readUInt32LE(o), n = d.data.readUInt32LE(o + 4);
      if (n < 4 || n > 300 || p < 16) continue;
      const line = d.data.readUInt32LE(o + 8), col = d.data.readUInt32LE(o + 12);
      if (!line || line > 200_000 || col > 2000) continue;
      const x = text(w, p, n);
      if (x && /\.rs$/.test(x)) { r.locs.set(d.offset + o, { addr: d.offset + o, file: x, line, col }); files.add(x); }
    }
  }
  if (r.locs.size) { r.isRust = true; r.confidence.push(`${r.locs.size} file:line:column locations`); }
  if (r.commit) r.confidence.push('/rustc/ path');
  if (w.funcs.some((f) => /^_ZN4core|^_RNv|core::panicking/.test(f.rawName ?? f.name))) { r.isRust = true; r.confidence.push('function names'); }
  r.crates = [...crates].map(([name, version]) => ({ name, version })).sort((a, b) => a.name.localeCompare(b.name));
  r.files = [...files].sort();
  memo.set(w, r);
  return r;
}

// ---------- Expressions ----------
type E =
  | { k: 'num'; v: string; ty: string } | { k: 'id'; n: string } | { k: 'str'; v: string } | { k: 'un'; op: string; e: E } | { k: 'bin'; op: string; l: E; r: E } | { k: 'cast'; t: string; e: E }
  | { k: 'mem'; t: string; e: E } | { k: 'call'; f: E; a: E[] } | { k: 'idx'; e: E; i: E } | { k: 'tern'; c: E; a: E; b: E };
const PREC: Record<string, number> = { '||': 1, '&&': 2, '|': 3, '^': 4, '&': 5, '==': 6, '!=': 6, '<': 7, '>': 7, '<=': 7, '>=': 7, '<<': 8, '>>': 8, '+': 9, '-': 9, '*': 10, '/': 10, '%': 10 };
const TY = /^(?:[iu](?:8|16|32|64)|f32|f64|v128)$/;
class Parser {
  t: string[]; p = 0;
  constructor(s: string) {
    this.t = [];
    const re = /\s+|\/\*.*?\*\/|("(?:\\.|[^"\\])*"|0x[0-9a-fA-F]+L?|\d+(?:\.\d+)?(?:e[+-]?\d+)?[Lf]?|[A-Za-z_$][\w$]*|>>>|<<|>>|==|!=|<=|>=|&&|\|\||[-+*/%&|^~!<>=?:()[\],.;{}⊥])/gy;
    let i = 0;
    while (i < s.length) { re.lastIndex = i; const m = re.exec(s); if (!m) throw new Error(`symbol “${s.slice(i, i + 12)}”`); if (m[1]) this.t.push(m[1]); i = re.lastIndex; }
  }
  peek(k = 0) { return this.t[this.p + k]; }
  eat(x: string) { if (this.t[this.p] === x) { this.p++; return true; } return false; }
  need(x: string) { if (!this.eat(x)) throw new Error(`“${x}” expected, “${this.peek() ?? 'end'}” found`); }
  expr(): E { const c = this.bin(0); if (this.eat('?')) { const a = this.expr(); this.need(':'); return { k: 'tern', c, a, b: this.expr() }; } return c; }
  bin(min: number): E { let l = this.unary(); for (;;) { const o = this.peek(), p = PREC[o ?? '']; if (!p || p <= min) return l; this.p++; l = { k: 'bin', op: o!, l, r: this.bin(p) }; } }
  unary(): E {
    const a = this.peek();
    if (a === undefined) throw new Error('incomplete expression');
    if (a === '(' && TY.test(this.peek(1) ?? '') && this.peek(2) === ')') { this.p += 3; return { k: 'cast', t: this.t[this.p - 2], e: this.unary() }; }
    if (a === '*' && this.peek(1) === '(' && TY.test(this.peek(2) ?? '') && this.peek(3) === '*' && this.peek(4) === ')') { this.p += 5; return { k: 'mem', t: this.t[this.p - 3], e: this.unary() }; }
    if (a === '-' || a === '~' || a === '!' || a === '&' || a === '+') { this.p++; const e = this.unary(); return a === '+' ? e : a === '-' && e.k === 'num' && !e.v.startsWith('-') ? { ...e, v: '-' + e.v } : { k: 'un', op: a, e }; }
    let e: E;
    if (a === '(') { this.p++; e = this.expr(); this.need(')'); }
    else if (/^"/.test(a)) { this.p++; e = { k: 'str', v: a }; }
    else if (/^\d/.test(a)) { this.p++; const f = a.endsWith('f') && !a.startsWith('0x'), L = a.endsWith('L'); e = { k: 'num', v: a.replace(/[Lf]$/, (z) => (z === 'f' && a.startsWith('0x') ? 'f' : '')), ty: L ? 'i64' : f ? 'f32' : !a.startsWith('0x') && /[.e]/.test(a) ? 'f64' : 'i32' }; }
    else if (/^[A-Za-z_$]/.test(a)) { this.p++; e = { k: 'id', n: a }; }
    else throw new Error(`unexpected token “${a}”`);
    for (;;) {
      if (this.eat('(')) { const args: E[] = []; while (this.peek() !== ')') { args.push(this.expr()); if (!this.eat(',')) break; } this.need(')'); e = { k: 'call', f: e, a: args }; }
      else if (this.eat('[')) { const i = this.expr(); this.need(']'); e = { k: 'idx', e, i }; }
      else return e;
    }
  }
}

// ---------- Translation ----------
interface R { t: string; ty: string; p: number }
const PA = 20, PU = 14, PC = 13;
const INT = /^[iu](32|64)$/;
class Emit {
  w: Wasm; f: WFunc; info: WasmRust; types = new Map<string, string>(); seen = new Set<number>(); indirect = 0; locs = new Set<number>(); params: string[] = []; usedLabels = new Set<string>(); rets: string[];
  constructor(w: Wasm, f: WFunc, d: Decomp, info: WasmRust) {
    this.w = w; this.f = f; this.info = info; this.rets = w.ftype(f).results;
    d.names.forEach((n, i) => this.types.set(n, d.types[i]));
    for (const s of d.temps) { const k = s.lastIndexOf(' '); this.types.set(s.slice(k + 1), s.slice(0, k)); }
  }
  path(i: number): string { const f = this.w.funcs[i]; if (!f) return `func${i}`; if (f.import) return `${f.import.module}::${f.import.name}`.replace(/[^\w:]+/g, '_'); const d = demangle(f.rawName ?? f.name) ?? f.name; return replaceDelimited(d.replace(/::h[0-9a-f]{16}$/, '').replace(/::\{\{closure\}\}/g, '::closure'), '<impl ', '>', (_m, x) => x); }
  name(i: number): string { const p = this.path(i); return /^[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*$/.test(p) ? p : p.includes('::') ? p : p.replace(/\W+/g, '_') || `func${i}`; }
  wrap(x: R, p: number): string { return x.p < p ? `(${x.t})` : x.t; }
  /** Converts a result to the expected type (wasm booleans are i32). */
  to(x: R, ty: string): R {
    if (x.ty === ty || !ty || ty === 'any' || x.ty === 'any') return x;
    if (ty === 'bool') { if (/^-?\d+$/.test(x.t)) return { t: x.t === '0' ? 'false' : 'true', ty, p: PA }; return { t: `${this.wrap(x, 7)} != 0`, ty, p: 6 }; }
    if (/^-?\d+$/.test(x.t) && INT.test(ty) && (ty[0] === 'i' || !x.t.startsWith('-'))) return { t: x.t, ty, p: x.t.startsWith('-') ? PU : PA };
    if (/^0x/.test(x.t) && INT.test(ty)) return { t: x.t, ty, p: PA };
    return { t: `${this.wrap(x, PC)} as ${ty}`, ty, p: PC };
  }
  ptr(e: E, t: string, mut: boolean): string { const a = this.x(e); return `*(${this.wrap(this.to(a, 'u32'), PC)} as *${mut ? 'mut' : 'const'} ${t})`; }
  x(e: E): R {
    switch (e.k) {
      case 'num': if (e.ty === 'i32') { const l = this.info.locs.get(Number(e.v) >>> 0); if (l) { this.locs.add(l.addr); return { t: `${e.v} /* ${l.file.replace(/\\/g, '/')}:${l.line}:${l.col} */`, ty: e.ty, p: PA }; } } return { t: e.v, ty: e.ty, p: e.v.startsWith('-') ? PU : PA };
      case 'str': return { t: e.v, ty: 'any', p: PA };
      case 'id': {
        const g = e.n.match(/^G(\d+)$/);
        if (g && !this.types.has(e.n)) { const gl = this.w.globals[Number(g[1])], n = (gl?.name ?? gl?.exported ?? `G${g[1]}`).replace(/\W+/g, '_').toUpperCase(); return { t: n, ty: gl?.type ?? 'i32', p: PA }; }
        const fn = e.n.match(/^F(\d+)$/);
        if (fn && !this.types.has(e.n)) { this.seen.add(Number(fn[1])); return { t: this.name(Number(fn[1])), ty: 'any', p: PA }; }
        return { t: e.n === 'null' ? 'null' : ident(e.n), ty: this.types.get(e.n) ?? 'any', p: PA };
      }
      case 'un': {
        if (e.op === '!') { const a = this.to(this.x(e.e), 'bool'); return { t: `!${this.wrap(a, PU)}`, ty: 'bool', p: PU }; }
        const a = this.x(e.e);
        if (e.op === '~') { const b = a.ty === 'bool' ? this.to(a, 'i32') : a; return { t: `!${this.wrap(b, PU)}`, ty: b.ty, p: PU }; }
        if (e.op === '&') return { t: a.t, ty: 'any', p: PA };
        const b = a.ty === 'bool' ? this.to(a, 'i32') : a;
        return INT.test(b.ty) ? { t: `${this.wrap(b, PA)}.wrapping_neg()`, ty: b.ty, p: PA } : { t: `-${this.wrap(b, PU)}`, ty: b.ty, p: PU };
      }
      case 'cast': { const a = this.x(e.e), b = a.ty === 'bool' && e.t !== 'i32' ? this.to(a, 'i32') : a; if (b.ty === e.t) return b; return { t: `${this.wrap(b, PC)} as ${e.t}`, ty: e.t, p: PC }; }
      case 'mem': return { t: this.ptr(e.e, e.t, false), ty: e.t, p: PU };
      case 'tern': { const c = this.to(this.x(e.c), 'bool'), a = this.x(e.a), b = this.x(e.b), ty = a.ty === 'bool' && b.ty === 'bool' ? 'bool' : a.ty === 'bool' ? (b.ty === 'any' ? 'i32' : b.ty) : a.ty === 'any' ? b.ty : a.ty; return { t: `if ${c.t} { ${this.to(a, ty).t} } else { ${this.to(b, ty).t} }`, ty, p: 0 }; }
      case 'idx': { const a = this.x(e.e), i = this.to(this.x(e.i), 'u32'); return { t: `${this.wrap(a, PA)}[${i.t} as usize]`, ty: 'any', p: PA }; }
      case 'call': return this.call(e);
      case 'bin': return this.bin(e);
    }
  }
  bin(e: Extract<E, { k: 'bin' }>): R {
    const p = PREC[e.op];
    if (e.op === '&&' || e.op === '||') return { t: `${this.wrap(this.to(this.x(e.l), 'bool'), p)} ${e.op} ${this.wrap(this.to(this.x(e.r), 'bool'), p + 1)}`, ty: 'bool', p };
    let l = this.x(e.l), r = this.x(e.r);
    const cmp = p === 6 || p === 7;
    if (l.ty === 'bool' && r.ty === 'bool' && (cmp && p === 6 || '&|^'.includes(e.op))) return { t: `${this.wrap(l, p)} ${e.op} ${this.wrap(r, p + 1)}`, ty: 'bool', p };
    if (l.ty === 'bool') l = this.to(l, 'i32');
    if (r.ty === 'bool') r = this.to(r, 'i32');
    if (e.op === '<<' || e.op === '>>') {
      const n = e.r.k === 'num' ? r.t : this.wrap(r, 5 + 1) + ` & ${/64/.test(l.ty) ? 63 : 31}`;
      return { t: `${this.wrap(l, p)} ${e.op} ${e.r.k === 'num' ? n : `(${n})`}`, ty: l.ty, p };
    }
    // An unsigned operand imposes the type; a literal follows the other one
    const lit = (z: E) => z.k === 'num' || (z.k === 'un' && z.e.k === 'num');
    const ty = /^u/.test(l.ty) ? l.ty : /^u/.test(r.ty) && cmp ? r.ty : lit(e.l) ? r.ty : l.ty === 'any' ? r.ty : l.ty;
    const wide = (z: R): R => (/^[iu](8|16)$/.test(z.ty) ? { t: `${this.wrap(z, PC)} as i32`, ty: 'i32', p: PC } : z);
    const T = /^[iu](8|16)$/.test(ty) ? 'i32' : ty;
    const L = this.to(wide(l), T), Rr = this.to(wide(r), T);
    // “a as u32 < b” would be read as a generic
    const left = p === 7 || p === 8 ? (L.p === PC ? `(${L.t})` : this.wrap(L, p)) : this.wrap(L, p);
    return { t: `${left} ${e.op} ${this.wrap(Rr, p + 1)}`, ty: cmp ? 'bool' : T, p };
  }
  args(list: E[], tys: string[]): string[] {
    const out: string[] = [];
    for (let i = 0; i < list.length; i++) {
      const a = list[i], b = list[i + 1];
      // Text slice: constant pointer and length
      if (a.k === 'num' && b?.k === 'num' && a.ty === 'i32') { const p = Number(a.v) >>> 0, n = Number(b.v); if (p > 1023 && n > 0 && n < 4000) { const s = text(this.w, p, n); if (s && /[A-Za-z]{2}/.test(s)) { out.push(`${JSON.stringify(s.length > 160 ? s.slice(0, 157) + '…' : s)}.as_ptr() as i32`, b.v); i++; continue; } } }
      out.push(this.to(this.x(a), tys[i] ?? '').t);
    }
    return out;
  }
  call(e: Extract<E, { k: 'call' }>): R {
    if (e.f.k === 'id') {
      const n = e.f.n, g = n.match(/^F(\d+)$/);
      if (g && !this.types.has(n)) {
        const i = Number(g[1]), ty = this.w.ftype(this.w.funcs[i]);
        this.seen.add(i);
        const path = this.name(i), a = this.args(e.a, ty.params), rt = ty.results[0] ?? '()';
        if (/core::panicking::panic(?:_fmt)?$|panic_const|core::option::(?:unwrap|expect)_failed|core::result::unwrap_failed|panic_bounds_check|slice_(?:start|end)_index|slice_index_order|handle_alloc_error|capacity_overflow/.test(path)) return { t: `${path}(${a.join(', ')})`, ty: '!', p: PA };
        return { t: `${path}(${a.join(', ')})`, ty: ty.results.length > 1 ? 'any' : rt, p: PA };
      }
      const a = e.a.map((z) => this.x(z)), s = a.map((z) => z.t), w = (i: number) => this.wrap(a[i], PC), ty = a[0]?.ty === 'bool' ? 'i32' : a[0]?.ty ?? 'any', u = this.wrap(a[0] ?? { t: '', ty, p: PA }, PA);
      let m: RegExpMatchArray | null;
      switch (n) {
        case 'clz': return { t: `${u}.leading_zeros() as ${ty}`, ty, p: PC };
        case 'ctz': return { t: `${u}.trailing_zeros() as ${ty}`, ty, p: PC };
        case 'popcnt': return { t: `${u}.count_ones() as ${ty}`, ty, p: PC };
        case 'rotl': return { t: `${u}.rotate_left(${this.to(a[1], 'u32').t})`, ty, p: PA };
        case 'rotr': return { t: `${u}.rotate_right(${this.to(a[1], 'u32').t})`, ty, p: PA };
        case 'abs': case 'ceil': case 'floor': case 'trunc': case 'sqrt': return { t: `${u}.${n}()`, ty, p: PA };
        case 'nearest': return { t: `${u}.round_ties_even()`, ty, p: PA };
        case 'min': case 'max': case 'copysign': return { t: `${u}.${n}(${s[1]})`, ty, p: PA };
        case 'memory_size': return { t: 'memory_size()', ty: 'i32', p: PA };
        case 'memory_grow': return { t: `memory_grow(${s[0]})`, ty: 'i32', p: PA };
        case 'memory_copy': return { t: `ptr::copy(${w(1)} as *const u8, ${w(0)} as *mut u8, ${w(2)} as usize)`, ty: '()', p: PA };
        case 'memory_fill': return { t: `ptr::write_bytes(${w(0)} as *mut u8, ${w(1)} as u8, ${w(2)} as usize)`, ty: '()', p: PA };
        case 'unreachable': return { t: 'core::arch::wasm32::unreachable()', ty: '!', p: PA };
        case 'bits_as_i32': case 'bits_as_i64': return { t: `${u}.to_bits() as ${n.slice(8)}`, ty: n.slice(8), p: PC };
        case 'bits_as_f32': case 'bits_as_f64': return { t: `${n.slice(8)}::from_bits(${s[0]} as u${n.slice(9)})`, ty: n.slice(8), p: PA };
        case 'atomic_fence': return { t: 'fence(Ordering::SeqCst)', ty: '()', p: PA };
      }
      if ((m = n.match(/^atomic_(load|store|add|sub|and|or|xor|xchg|cmpxchg)(\d*)$/))) {
        const op = { load: 'load', store: 'store', add: 'fetch_add', sub: 'fetch_sub', and: 'fetch_and', or: 'fetch_or', xor: 'fetch_xor', xchg: 'swap', cmpxchg: 'compare_exchange' }[m[1]]!;
        return { t: `(*(${this.wrap(a[0], PC)} as *const AtomicU${m[2] || '32'})).${op}(${[...s.slice(1), 'Ordering::SeqCst', ...(op === 'compare_exchange' ? ['Ordering::SeqCst'] : [])].join(', ')})`, ty: 'any', p: PA };
      }
      return { t: `${n}(${s.join(', ')})`, ty: 'any', p: PA };
    }
    this.indirect++;
    const a = e.a.map((z) => this.x(z).t);
    if (e.f.k === 'idx') return { t: `${this.x(e.f).t}(${a.join(', ')})`, ty: 'any', p: PA };
    return { t: `(${this.x(e.f).t})(${a.join(', ')})`, ty: 'any', p: PA };
  }

  // ---------- Instructions ----------
  stmt(t: string, ctx: Ctx): string[] {
    if (t === 'break;') { const l = ctx.sw ?? ctx.loop; if (!l) throw new Error('break outside a loop'); this.usedLabels.add(l); return [`break '${l};`]; }
    if (t === 'unreachable();') return ['unreachable!();'];
    if (t === 'return;') return ['return;'];
    if (/^(throw|rethrow)\b/.test(t)) throw new Error('WebAssembly exceptions');
    let m = t.match(/^return (.*);$/s);
    if (m) {
      if (this.rets.length > 1) { const p = new Parser(m[1]); p.need('('); const l: string[] = []; do l.push(this.to(this.x(p.expr()), this.rets[l.length]).t); while (p.eat(',')); return [`return (${l.join(', ')});`]; }
      const p = new Parser(m[1]), r = this.x(p.expr());
      return [`return ${this.to(r, r.ty === '!' ? '' : this.rets[0] ?? '').t};`];
    }
    if ((m = t.match(/^\((\w[\w$, ]*)\) = (.*);$/s))) return [`(${m[1].split(', ').map(ident).join(', ')}) = ${this.x(new Parser(m[2]).expr()).t};`];
    // Memory write
    const p = new Parser(t);
    const k = this.split(p.t);
    if (k) {
      const left = new Parser(''), right = new Parser('');
      left.t = p.t.slice(0, k.at); right.t = p.t.slice(k.at + k.len, p.t.length - 1);
      const l = left.expr(), r = right.expr();
      if (l.k === 'mem') { const v = this.to(this.x(r), l.t), a = this.ptr(l.e, l.t, true); return [`${a} ${k.op}= ${v.t};`]; }
      const lv = this.x(l), rv = this.x(r);
      if (k.op && (k.op === '<<' || k.op === '>>')) return [`${lv.t} ${k.op}= ${rv.t};`];
      return [`${lv.t} ${k.op}= ${this.to(rv, lv.ty === '!' ? '' : lv.ty).t};`];
    }
    return [`${this.x(p.expr()).t};`];
  }
  /** Top-level assignment, simple or compound. */
  split(t: string[]): { at: number; len: number; op: string } | null {
    let d = 0;
    for (let i = 0; i < t.length; i++) {
      if (t[i] === '(' || t[i] === '[') d++; else if (t[i] === ')' || t[i] === ']') d--;
      else if (d === 0 && t[i] === '=') { const o = t[i - 1]; return /^(?:[-+*/%&|^]|<<|>>)$/.test(o) && i > 1 ? { at: i - 1, len: 2, op: o } : { at: i, len: 1, op: '' }; }
    }
    return null;
  }
  cond(c: string): string {
    let e = new Parser(c).expr();
    // !(a == b) reads better as a != b (integers only: NaN makes the negation of floats different)
    const INV: Record<string, string> = { '==': '!=', '!=': '==', '<': '>=', '>=': '<', '>': '<=', '<=': '>' };
    while (e.k === 'un' && e.op === '!') { const i: E = e.e; if (i.k === 'un' && i.op === '!') { e = i.e; continue; } if (i.k === 'bin' && INV[i.op] && (i.op === '==' || i.op === '!=' || !/^f/.test(this.x(i.l).ty))) e = { ...i, op: INV[i.op] }; break; }
    return this.to(this.x(e), 'bool').t;
  }
  body(list: Node[], d: number, out: string[], ctx: Ctx) {
    const I = '    '.repeat(Math.min(d, 40)), put = (s: string) => out.push(I + s);
    for (const n of list) {
      switch (n.k) {
        case 's': for (const s of this.stmt(n.t, ctx)) put(s); break;
        case 'br': this.usedLabels.add(n.l); put(`break '${n.l};`); break;
        case 'cont': this.usedLabels.add(n.l); put(`continue '${n.l};`); break;
        case 'block': if (n.l) { put(`'${n.l}: {`); this.body(n.b, d + 1, out, ctx); put('}'); } else this.body(n.b, d, out, ctx); break;
        case 'loop': put(`'${n.l}: loop {`); this.body(n.b, d + 1, out, { loop: n.l, sw: null }); put('}'); break;
        case 'while': put(`'${n.l}: ${n.c === 'true' ? 'loop' : `while ${this.cond(n.c)}`} {`); this.body(n.b, d + 1, out, { loop: n.l, sw: null }); put('}'); break;
        case 'dowhile': put(`'${n.l}: loop {`); this.body(n.b, d + 1, out, { loop: n.l, sw: null }); this.usedLabels.add(n.l); put(`    if ${this.cond(`!(${n.c})`)} { break '${n.l}; }`); put('}'); break;
        case 'if': {
          put(`if ${this.cond(n.c)} {`); this.body(n.a, d + 1, out, ctx);
          let e = n.e;
          while (e.length === 1 && e[0].k === 'if') { put(`} else if ${this.cond(e[0].c)} {`); this.body(e[0].a, d + 1, out, ctx); e = e[0].e; }
          if (e.length) { put('} else {'); this.body(e, d + 1, out, ctx); }
          put('}'); break;
        }
        case 'switch': {
          const g = new Map<string, { v: number[]; n: Node }>(), dk = JSON.stringify(n.d);
          n.t.forEach((t, i) => { const k = JSON.stringify(t); if (k === dk) return; const o = g.get(k); if (o) o.v.push(i); else g.set(k, { v: [i], n: t }); });
          put(`match ${this.x(new Parser(n.e).expr()).t} {`);
          for (const { v, n: t } of g.values()) { put(`    ${ranges(v)} => {`); this.body([t], d + 2, out, ctx); put('    }'); }
          put('    _ => {'); this.body([n.d], d + 2, out, ctx); put('    }'); put('}');
          break;
        }
        case 'cases': this.cases(n, d, out, ctx); break;
        case 'try': throw new Error('WebAssembly exceptions');
      }
    }
  }
  cases(n: Extract<Node, { k: 'cases' }>, d: number, out: string[], ctx: Ctx) {
    const I = '    '.repeat(Math.min(d, 40)), put = (s: string) => out.push(I + s), l = n.l, inner: Ctx = { loop: ctx.loop, sw: l };
    const pat = (v: string[]) => (v.includes('default') ? '_' : ranges(v.map((z) => Number(z.slice(5)))));
    const ends = (b: Node[]) => term(b) || (b[b.length - 1]?.k === 's' && (b[b.length - 1] as any).t === 'break;');
    const cs = n.cs.filter((c) => c.vals.length || c.b.length), e = this.x(new Parser(n.e).expr()).t, hasDef = cs.some((c) => c.vals.includes('default'));
    this.usedLabels.add(l);
    put(`'${l}: {`);
    if (cs.every((c, i) => i === cs.length - 1 || ends(c.b))) {
      put(`    match ${e} {`);
      // “_” must come last
      for (const c of [...cs.filter((z) => !z.vals.includes('default')), ...cs.filter((z) => z.vals.includes('default'))]) { put(`        ${pat(c.vals)} => {`); this.body(c.b, d + 3, out, inner); put('        }'); }
      if (!hasDef) put('        _ => {}');
      put('    }');
    } else {
      // Chained cases: nested labeled blocks
      const name = (i: number) => `${l}c${i}`;
      for (let i = cs.length - 1; i >= 0; i--) { this.usedLabels.add(name(i)); put(`    '${name(i)}: {`); }
      put(`        match ${e} {`);
      const order = cs.map((c, i) => ({ c, i })).filter((z) => z.c.vals.length);
      for (const { c, i } of [...order.filter((z) => !z.c.vals.includes('default')), ...order.filter((z) => z.c.vals.includes('default'))]) put(`            ${pat(c.vals)} => break '${name(i)},`);
      if (!hasDef) put(`            _ => break '${l},`);
      put('        }');
      cs.forEach((c) => { put('    }'); this.body(c.b, d + 1, out, inner); });
    }
    put('}');
  }
}
interface Ctx { loop: string | null; sw: string | null }
const KW = new Set('as break const continue crate else enum extern false fn for if impl in let loop match mod move mut pub ref return self static struct super trait true type unsafe use where while async await dyn box macro yield try union abstract final override priv typeof unsized virtual become do gen'.split(' '));
const ident = (n: string) => { const s = n.replace(/\W+/g, '_'); return KW.has(s) ? `r#${s}` : s; };
/** Compact pattern: 1 | 4..=7 */
function ranges(v: number[]): string {
  const s = [...new Set(v)].sort((a, b) => a - b), out: string[] = [];
  for (let i = 0; i < s.length;) { let j = i; while (j + 1 < s.length && s[j + 1] === s[j] + 1) j++; out.push(j - i >= 2 ? `${s[i]}..=${s[j]}` : s.slice(i, j + 1).join(' | ')); i = j + 1; }
  return out.join(' | ');
}

export interface WasmRustFn { code: string; path: string; ok: boolean; note?: string; calls: [number, number]; locs: [number, number] }
export function rustFromWasm(w: Wasm, f: WFunc): WasmRustFn {
  const info = wasmRust(w), path = (demangle(f.rawName ?? f.name) ?? f.name).replace(/::h[0-9a-f]{16}$/, '');
  if (f.import) return { code: `extern "C" { fn ${ident(f.import.name)}(${w.ftype(f).params.map((t, i) => `a${i}: ${t}`).join(', ')})${w.ftype(f).results.length ? ` -> ${w.ftype(f).results.join(', ')}` : ''}; } // ${f.import.module}`, path, ok: true, calls: [0, 0], locs: [0, 0] };
  // Expected calls and locations, read in the code (excluding dead areas)
  const want = new Set<number>(), wantLocs = new Set<number>();
  let dead = 0, isDead = false;
  for (const i of w.body(f)) {
    if (isDead) { if (/^(block|loop|if|try|try_table)$/.test(i.op)) { dead++; continue; } if (i.op === 'end' || i.op === 'else') { if (dead) { if (i.op === 'end') dead--; continue; } isDead = false; } else continue; }
    if (i.op === 'call' || i.op === 'return_call') want.add(i.imm[0]);
    if (i.op === 'i32.const' && info.locs.has(i.imm[0] >>> 0)) wantLocs.add(i.imm[0] >>> 0);
    if (/^(br|br_table|return|unreachable|throw|rethrow|return_call)$/.test(i.op)) isDead = true;
  }
  const ty = w.ftype(f), local = ident(path.split('::').filter((s) => s && !/^\{/.test(s)).pop()!.replace(/<.*/, '')) || `func${f.index}`;
  const doc = [`/// ${path}`, `/// Function ${f.index}, ${plural(f.end - f.start, 'byte')}${f.exports.length ? `, exported: ${f.exports.join(', ')}` : ''}.`];
  try {
    const d = new Decomp(w, f);
    d.raw = true;
    const tree = d.tree(), em = new Emit(w, f, d, info), lines: string[] = [];
    em.body(tree, 1, lines, { loop: null, sw: null });
    let src = lines.map((l) => l.replace(/^(\s*)'(\w+): /, (x, i, l2) => (em.usedLabels.has(l2) ? x : i))).join('\n');
    if (/\n? {4}return;$/.test(src)) src = src.replace(/\n? {4}return;$/, '');
    src = src.replace(/(^|\n) {4}return (.*);$/, '$1    $2');
    // Variables actually cited
    const ids = new Set([...src.matchAll(/(?<![\w.'])[A-Za-z_]\w*/g)].map((m) => m[0])), n = ty.params.length, names = d.names;
    const decl = (x: string, t: string) => `    let mut ${ident(x)}: ${t} = ${/^f/.test(t) ? '0.0' : /^[iu]/.test(t) ? '0' : 'Default::default()'};`;
    const lets = [...names.slice(n).map((x, i) => [x, f.locals[i]]), ...d.temps.map((s) => [s.slice(s.lastIndexOf(' ') + 1), s.slice(0, s.lastIndexOf(' '))])].filter(([x]) => ids.has(ident(x))).map(([x, t]) => decl(x, t));
    const ret = ty.results.length === 0 ? '' : ` -> ${ty.results.length === 1 ? ty.results[0] : `(${ty.results.join(', ')})`}`;
    const got = [...want].filter((i) => em.seen.has(i)).length, gl = [...wantLocs].filter((a) => em.locs.has(a) || src.includes(String(a))).length;
    const full = got === want.size && gl === wantLocs.size;
    doc.push(`/// Verification: ${full ? 'complete' : 'partial'} (calls ${got}/${want.size}, locations ${gl}/${wantLocs.size}).`);
    const code = `${doc.join('\n')}\nunsafe ${f.exports.length ? 'extern "C" ' : ''}fn ${local}(${names.slice(0, n).map((x, i) => `${new RegExp(`(?<![\\w.'])${escapeRegExp(ident(x))} (?:[-+*/%&|^]|<<|>>)?= `).test(src) ? 'mut ' : ''}${ident(x)}: ${ty.params[i]}`).join(', ')})${ret} {\n${lets.length ? lets.join('\n') + '\n\n' : ''}${src}\n}`;
    return { code, path, ok: full, calls: [got, want.size], locs: [gl, wantLocs.size] };
  } catch (e: any) {
    return { code: `${doc.join('\n')}\n// Rust translation failed (${e.message}); pseudo-code:\n${w.decompile(f).split('\n').map((l) => '// ' + l).join('\n')}`, path, ok: false, note: e.message, calls: [0, want.size], locs: [0, wantLocs.size] };
  }
}
