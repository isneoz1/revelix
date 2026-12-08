// Erlang/Elixir modules (BEAM): atoms, exports, imports, literals, code, abstract code.
import { inflateSync } from 'node:zlib';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { enginesDir } from '../util/paths.ts';
import { cutText } from '../util/cut.ts';
import { Cursor } from '../util/bin.ts';

let OPS: Record<string, [string, number]> | undefined;
export class ErlAtom { v: string; constructor(v: string) { this.v = v; } }
export class ErlTuple { v: any[]; constructor(v: any[]) { this.v = v; } }
export class ErlBin { v: Buffer; bits?: number; constructor(v: Buffer, bits?: number) { this.v = v; this.bits = bits; } }
/** External term format (ETF). */
export function parseEtf(b: Buffer): any {
  const c = new Cursor(b, false);
  if (c.ru8() !== 131) throw new Error('ETF expected');
  const term = (d = 0): any => {
    if (d > 500) throw new Error('ETF nested too deeply');
    const t = c.ru8(), list = (n: number) => Array.from({ length: n }, () => term(d + 1));
    switch (t) {
      case 80: { const n = c.ru32(); return parseEtf(Buffer.concat([Buffer.from([131]), inflateSync(c.rbytes(c.length - c.pos), { maxOutputLength: Math.min(n + 1024, 1 << 28) })])); }
      case 97: return c.ru8(); case 98: return c.ri32(); case 70: { const v = c.dv.getFloat64(c.pos, false); c.pos += 8; return v; } case 99: return Number(c.rbytes(31).toString('latin1').replace(/\0.*$/s, ''));
      case 100: return new ErlAtom(c.rbytes(c.ru16()).toString('latin1')); case 115: return new ErlAtom(c.rbytes(c.ru8()).toString('latin1')); case 118: return new ErlAtom(c.rbytes(c.ru16()).toString('utf8')); case 119: return new ErlAtom(c.rbytes(c.ru8()).toString('utf8'));
      case 104: return new ErlTuple(list(c.ru8())); case 105: return new ErlTuple(list(c.ru32()));
      case 106: return []; case 107: { const n = c.ru16(); return [...c.rbytes(n)]; }
      case 108: { const n = c.ru32(), l = list(n), tail = term(d + 1); if (Array.isArray(tail) && !tail.length) return l; return Object.assign(l, { tail }); }
      case 109: return new ErlBin(c.rbytes(c.ru32())); case 77: { const n = c.ru32(), bits = c.ru8(); return new ErlBin(c.rbytes(n), bits); }
      case 110: case 111: { const n = t === 110 ? c.ru8() : c.ru32(), s = c.ru8(); let v = 0n; const x = c.rbytes(n); for (let i = n - 1; i >= 0; i--) v = (v << 8n) | BigInt(x[i]); return s ? -v : v; }
      case 116: { const n = c.ru32(); return new Map(Array.from({ length: n }, () => [term(d + 1), term(d + 1)])); }
      case 112: { const size = c.ru32(), e = c.pos + size - 4; c.ru8(); c.pos += 16 + 8; const m = term(d + 1); c.pos = e; return { fun: m }; }
      case 113: { const m = term(d + 1), f = term(d + 1), a = term(d + 1); return { export: `${erl(m)}:${erl(f)}/${erl(a)}` }; }
    }
    throw new Error(`ETF: tag ${t}`);
  };
  return term();
}
export function erl(v: any): string {
  if (v instanceof ErlAtom) return /^[a-z][\w@]*$/.test(v.v) ? v.v : `'${v.v.replace(/['\\]/g, '\\$&')}'`;
  if (v instanceof ErlTuple) return `{${v.v.map(erl).join(', ')}}`;
  if (v instanceof ErlBin) { const s = v.v.toString('utf8'); return /^[\x20-\x7e\n\r\t\u00a0-\uffff]*$/.test(s) && !s.includes('\ufffd') ? `<<${JSON.stringify(s)}>>` : `<<${[...v.v.subarray(0, 64)].join(',')}${v.v.length > 64 ? ',…' : ''}>>`; }
  if (Array.isArray(v)) { if (v.length && v.every((x) => typeof x === 'number' && ((x >= 32 && x < 127) || x === 10 || x === 9 || x === 13))) return JSON.stringify(String.fromCharCode(...v)); return `[${v.map(erl).join(', ')}${(v as any).tail !== undefined ? ` | ${erl((v as any).tail)}` : ''}]`; }
  if (v instanceof Map) return `#{${[...v].map(([k, x]) => `${erl(k)} => ${erl(x)}`).join(', ')}}`;
  if (v?.fun) return `#Fun<${erl(v.fun)}>`; if (v?.export) return `fun ${v.export}`;
  return String(v);
}
export interface BFun { name: string; arity: number; label: number; exported: boolean; code: BIns[] }
export interface BIns { op: string; args: string[] }
export class Beam {
  chunks = new Map<string, Buffer>(); atoms: string[] = ['']; exports: { name: string; arity: number; label: number }[] = []; imports: { mod: string; fun: string; arity: number }[] = []; locals: { name: string; arity: number; label: number }[] = []; literals: any[] = []; strings: Buffer = Buffer.alloc(0); funcs: BFun[] = []; lambdas: any[] = []; warnings: string[] = [];
  constructor(b0: Buffer) {
    let b = b0;
    if (b.toString('latin1', 0, 4) !== 'FOR1') throw new Error('BEAM module expected');
    if (b.toString('latin1', 8, 12) !== 'BEAM') throw new Error('BEAM module expected');
    for (let p = 12; p + 8 <= b.length;) { const id = b.toString('latin1', p, p + 4), n = b.readUInt32BE(p + 4); this.chunks.set(id, b.subarray(p + 8, p + 8 + n)); p += 8 + Math.ceil(n / 4) * 4; }
    const at = this.chunks.get('AtU8') ?? this.chunks.get('Atom');
    if (at) {
      const n = at.readInt32BE(0), cnt = Math.abs(n);
      if (n < 0) { const c = new Cursor(at, false); c.pos = 4; for (let i = 0; i < cnt; i++) { const len = this.#int(c); this.atoms.push(c.rbytes(Number(len)).toString('utf8')); } }
      else { let p = 4; for (let i = 0; i < cnt; i++) { const l = at[p++]; this.atoms.push(at.toString(this.chunks.has('AtU8') ? 'utf8' : 'latin1', p, p + l)); p += l; } }
    }
    const trip = (id: string) => { const c = this.chunks.get(id); if (!c) return []; return Array.from({ length: c.readUInt32BE(0) }, (_, i) => [c.readUInt32BE(4 + i * 12), c.readUInt32BE(8 + i * 12), c.readUInt32BE(12 + i * 12)]); };
    this.exports = trip('ExpT').map(([f, a, l]) => ({ name: this.atoms[f], arity: a, label: l }));
    this.locals = trip('LocT').map(([f, a, l]) => ({ name: this.atoms[f], arity: a, label: l }));
    this.imports = trip('ImpT').map(([m, f, a]) => ({ mod: this.atoms[m], fun: this.atoms[f], arity: a }));
    this.strings = this.chunks.get('StrT') ?? Buffer.alloc(0);
    const lt = this.chunks.get('LitT');
    if (lt) { try { const un = lt.readUInt32BE(0), raw = un ? inflateSync(lt.subarray(4), { maxOutputLength: 1 << 28 }) : lt.subarray(4); let p = 4; const n = raw.readUInt32BE(0); for (let i = 0; i < n; i++) { const l = raw.readUInt32BE(p); try { this.literals.push(parseEtf(raw.subarray(p + 4, p + 4 + l))); } catch { this.literals.push('?'); } p += 4 + l; } } catch (e: any) { this.warnings.push(`literals: ${e.message}`); } }
    const ft = this.chunks.get('FunT');
    if (ft) for (let i = 0; i < ft.readUInt32BE(0); i++) { const p = 4 + i * 24; this.lambdas.push({ name: this.atoms[ft.readUInt32BE(p)], arity: ft.readUInt32BE(p + 4), label: ft.readUInt32BE(p + 8) }); }
    try { this.#code(); } catch (e: any) { this.warnings.push(`code: ${e.message}`); }
  }
  get module() { return this.atoms[1] ?? ''; }
  #int(c: Cursor): bigint | number { const v = this.#compact(c); return typeof v.v === 'bigint' ? Number(v.v) : v.v; }
  /** Compact term: tag (3 bits) and value. */
  #compact(c: Cursor): { tag: number; v: any } {
    const b = c.ru8(), tag = b & 7;
    if (tag === 7) {
      const k = b >> 4;
      if (k === 1) { const n = this.#compact(c).v, items: string[] = []; for (let i = 0; i < n; i++) items.push(this.#arg(c)); return { tag: 7, v: `[${items.join(', ')}]` }; }
      if (k === 2) return { tag: 7, v: `fr${this.#compact(c).v}` };
      if (k === 3) { const n = this.#compact(c).v, items: string[] = []; for (let i = 0; i < n; i++) { const t = this.#compact(c).v, q = this.#compact(c).v; items.push(`${['words', 'floats', 'funs'][t] ?? t}:${q}`); } return { tag: 7, v: `{alloc ${items.join(' ')}}` }; }
      if (k === 4) { const i = this.#compact(c).v; return { tag: 7, v: cutText(erl(this.literals[i]), 400) }; }
      if (k === 5) { const r = this.#arg(c); this.#arg(c); return { tag: 7, v: r }; }
      return { tag: 7, v: `ext${k}` };
    }
    if (!(b & 8)) return { tag, v: b >> 4 };
    if (!(b & 16)) return { tag, v: ((b & 0xe0) << 3) | c.ru8() };
    let n = b >> 5;
    n = n === 7 ? Number(this.#compact(c).v) + 9 : n + 2;
    const x = c.rbytes(n);
    let v = 0n;
    for (const y of x) v = (v << 8n) | BigInt(y);
    if (x[0] & 0x80) v -= 1n << BigInt(8 * n);
    return { tag, v: v >= -9007199254740991n && v <= 9007199254740991n ? Number(v) : v };
  }
  #arg(c: Cursor): string { const { tag, v } = this.#compact(c); switch (tag) { case 0: return String(v); case 1: return String(v); case 2: return v === 0 ? '[]' : erl(new ErlAtom(this.atoms[v] ?? `?${v}`)); case 3: return `x${v}`; case 4: return `y${v}`; case 5: return v === 0 ? 'failed' : `L${v}`; case 6: return `$${v}`; default: return String(v); } }
  #code() {
    const cd = this.chunks.get('Code');
    if (!cd) return;
    OPS ??= JSON.parse(readFileSync(join(enginesDir(), 'types', 'beam-opcodes.json'), 'utf8'));
    const c = new Cursor(cd, false), info = c.ru32();
    c.pos = 4 + info;
    const exp = new Set(this.exports.map((e) => `${e.name}/${e.arity}`));
    let cur: BFun | undefined;
    while (c.pos < cd.length) {
      const o = c.ru8(), d = OPS![o];
      if (!d) throw new Error(`unknown opcode ${o}`);
      const raw: string[] = [];
      for (let i = 0; i < d[1]; i++) raw.push(this.#arg(c));
      if (d[0] === 'int_code_end') break;
      if (d[0] === 'func_info') { cur = { name: raw[1], arity: Number(raw[2]), label: 0, exported: exp.has(`${raw[1].replace(/^'|'$/g, '')}/${raw[2]}`), code: [] }; this.funcs.push(cur); continue; }
      const a = raw.slice();
      const imp = (k: number) => { const m = this.imports[Number(raw[k])]; if (m) a[k] = `${m.mod}:${m.fun}/${m.arity}`; };
      if (/^call_ext/.test(d[0])) imp(1); else if (/^(gc_bif1|bif1)$/.test(d[0])) imp(d[0] === 'bif1' ? 1 : 2); else if (/^(gc_bif2|gc_bif3)$/.test(d[0])) imp(2); else if (/^(bif0)$/.test(d[0])) imp(0); else if (d[0] === 'bif2') imp(1); else if (/^make_fun/.test(d[0])) { const l = this.lambdas[Number(raw[0])]; if (l) a[0] = `fun ${l.name}/${l.arity}`; }
      cur?.code.push({ op: d[0], args: a });
    }
  }
  labelName(l: string): string { const n = Number(l.slice(1)); const f = [...this.exports, ...this.locals].find((x) => x.label === n); return f ? `${f.name}/${f.arity}` : l; }
  asm(f: BFun): string { return `${f.exported ? '-export ' : ''}${f.name}/${f.arity}:\n${f.code.filter((i) => i.op !== 'line').map((i) => (i.op === 'label' ? `L${i.args[0]}:` : `    ${i.op} ${i.args.map((a) => (/^call/.test(i.op) && /^L\d+$/.test(a) ? this.labelName(a) : a)).join(', ')}`)).join('\n')}`; }
  /** Pseudo-Erlang: one instruction per line, readable expressions. */
  pseudo(f: BFun): string {
    const out: string[] = [], A = (n: number) => Array.from({ length: n }, (_, i) => `x${i}`).join(', ');
    for (const i of f.code) {
      const a = i.args;
      switch (i.op) {
        case 'line': case 'allocate': case 'allocate_heap': case 'allocate_zero': case 'deallocate': case 'test_heap': case 'init': case 'init_yregs': case 'trim': case 'executable_line': case 'debug_line': break;
        case 'label': out.push(`L${a[0]}:`); break;
        case 'move': out.push(`  ${a[1]} = ${a[0]},`); break; case 'swap': out.push(`  {${a[0]}, ${a[1]}} = {${a[1]}, ${a[0]}},`); break;
        case 'call': out.push(`  x0 = ${this.labelName(a[1]).replace(/\/\d+$/, '')}(${A(Number(a[0]))}),`); break; case 'call_only': case 'call_last': out.push(`  ${this.labelName(a[1]).replace(/\/\d+$/, '')}(${A(Number(a[0]))}).`); break;
        case 'call_ext': out.push(`  x0 = ${a[1].replace(/\/\d+$/, '')}(${A(Number(a[0]))}),`); break; case 'call_ext_only': case 'call_ext_last': out.push(`  ${a[1].replace(/\/\d+$/, '')}(${A(Number(a[0]))}).`); break;
        case 'call_fun': out.push(`  x0 = x${a[0]}(${A(Number(a[0]))}),`); break; case 'call_fun2': out.push(`  x0 = ${a[2]}(${A(Number(a[1]))}),`); break; case 'apply': out.push(`  x0 = apply(${A(Number(a[0]) + 2)}),`); break;
        case 'return': out.push('  x0.'); break; case 'jump': out.push(`  goto ${a[0]},`); break;
        case 'bif0': out.push(`  ${a[1]} = ${a[0]},`); break; case 'bif1': out.push(`  ${a[3]} = ${a[1]}(${a[2]}),`); break; case 'bif2': out.push(`  ${a[4]} = ${a[1]}(${a[2]}, ${a[3]}),`); break; case 'gc_bif1': out.push(`  ${a[4]} = ${a[2]}(${a[3]}),`); break; case 'gc_bif2': out.push(`  ${a[5]} = ${a[2].replace(/^erlang:([-+*/]|div|rem|band|bor|bxor|bsl|bsr)\/2$/, '$1') === a[2] ? `${a[2]}(${a[3]}, ${a[4]})` : `${a[3]} ${a[2].replace(/^erlang:|\/2$/g, '')} ${a[4]}`},`); break;
        case 'put_list': out.push(`  ${a[2]} = [${a[0]} | ${a[1]}],`); break; case 'get_list': out.push(`  [${a[1]} | ${a[2]}] = ${a[0]},`); break; case 'get_hd': out.push(`  ${a[1]} = hd(${a[0]}),`); break; case 'get_tl': out.push(`  ${a[1]} = tl(${a[0]}),`); break;
        case 'put_tuple2': out.push(`  ${a[0]} = {${a[1].slice(1, -1)}},`); break; case 'get_tuple_element': out.push(`  ${a[2]} = element(${Number(a[1]) + 1}, ${a[0]}),`); break;
        case 'is_tagged_tuple': out.push(`  if not (${a[1]} = {${a[3]}, …${a[2]}}) goto ${a[0]},`); break;
        case 'is_eq_exact': case 'is_eq': case 'is_ne_exact': case 'is_ne': case 'is_lt': case 'is_ge': out.push(`  if not (${a[1]} ${({ is_eq_exact: '=:=', is_eq: '==', is_ne_exact: '=/=', is_ne: '/=', is_lt: '<', is_ge: '>=' } as any)[i.op]} ${a[2]}) goto ${a[0]},`); break;
        case 'select_val': case 'select_tuple_arity': { const items = a[2].slice(1, -1).split(', '); out.push(`  case ${a[0]} of`); for (let k = 0; k + 1 < items.length; k += 2) out.push(`    ${items[k]} -> goto ${items[k + 1]};`); out.push(`    _ -> goto ${a[1]} end,`); break; }
        default: if (/^is_/.test(i.op)) out.push(`  if not ${i.op}(${a.slice(1).join(', ')}) goto ${a[0]},`); else out.push(`  ${i.op}(${a.join(', ')}),`);
      }
    }
    return `${f.name}(${A(f.arity)}) ->\n${out.join('\n')}`;
  }
  /** Original abstract code, if it was kept (debug_info). */
  abstract(): any { const c = this.chunks.get('Dbgi') ?? this.chunks.get('Abst'); if (!c || !c.length) return null; try { return parseEtf(c); } catch { return null; } }
  attributes(): any { const r: any = {}; for (const [k, n] of [['Attr', 'attributes'], ['CInf', 'compilation'], ['Docs', 'documentation']]) { const c = this.chunks.get(k); if (c) try { r[n] = cutText(erl(parseEtf(c)), 3000); } catch (e: any) { r[n] = `unreadable: ${e.message}`; } } return r; }
}
