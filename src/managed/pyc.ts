// Bytecode Python (2.7, 3.3 à 3.14) : marshal, objets code, désassemblage, table d'exceptions, numéros de ligne.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { enginesDir } from '../util/paths.ts';

export interface PyVer { ops: Record<string, string>; have: number; const: number[]; name: number[]; local: number[]; free: number[]; jrel: number[]; jabs: number[]; compare: number[]; caches: Record<string, number>; bin: string[] }
let tables: { versions: Record<string, PyVer>; magics: Record<string, string> } | undefined;
export const pyTables = () => (tables ??= JSON.parse(readFileSync(join(enginesDir(), 'types', 'python-opcodes.json'), 'utf8'))!);
export function pyVersionOf(magic: number): string | null { const t = pyTables(); const m = t.magics[magic]; if (m) return m; if (magic >= 62171 && magic <= 62211) return '2.7'; return null; }

export interface PyCode { kind: 'code'; argcount: number; posonly: number; kwonly: number; nlocals: number; stack: number; flags: number; code: Buffer; consts: any[]; names: string[]; varnames: string[]; freevars: string[]; cellvars: string[]; localsplus?: string[]; filename: string; name: string; qualname: string; line: number; lnotab: Buffer; exc?: Buffer; ver: string }
export const isCode = (v: any): v is PyCode => !!v && typeof v === 'object' && v.kind === 'code';
export class PyBytes { b: Buffer; constructor(b: Buffer) { this.b = b; } }
export class PyTuple { v: any[]; constructor(v: any[]) { this.v = v; } }
export class PySet { v: any[]; frozen: boolean; constructor(v: any[], f: boolean) { this.v = v; this.frozen = f; } }
export class PyFloat { v: number; constructor(v: number) { this.v = v; } }
export class PyComplex { re: number; im: number; constructor(r: number, i: number) { this.re = r; this.im = i; } }
export class PySlice { a: any[]; constructor(a: any[]) { this.a = a; } }
export const Ellipsis = Symbol('Ellipsis');

class Marshal {
  b: Buffer; p: number; refs: any[] = []; interned: any[] = []; ver: string; n: number[];
  constructor(b: Buffer, p: number, ver: string) { this.b = b; this.p = p; this.ver = ver; this.n = ver.split('.').map(Number); }
  ge(maj: number, min: number) { return this.n[0] > maj || (this.n[0] === maj && this.n[1] >= min); }
  i32() { const v = this.b.readInt32LE(this.p); this.p += 4; return v; }
  u32() { const v = this.b.readUInt32LE(this.p); this.p += 4; return v; }
  take(n: number) { if (n < 0 || this.p + n > this.b.length) throw new Error('marshal tronqué'); const v = this.b.subarray(this.p, this.p + n); this.p += n; return v; }
  obj(depth = 0): any {
    if (depth > 2000) throw new Error('marshal trop profond');
    const c = this.b[this.p++];
    if (c === undefined) throw new Error('marshal tronqué');
    const flag = c & 0x80, t = String.fromCharCode(c & 0x7f);
    let slot = -1;
    if (flag) { slot = this.refs.length; this.refs.push(null); }
    const ref = (v: any) => { if (slot >= 0) this.refs[slot] = v; return v; };
    const list = (n: number) => { const o: any[] = []; for (let i = 0; i < n; i++) o.push(this.obj(depth + 1)); return o; };
    switch (t) {
      case '0': return undefined;
      case 'N': return null; case 'F': return false; case 'T': return true; case '.': return Ellipsis; case 'S': return { stopIteration: true };
      case 'i': return ref(this.i32());
      case 'I': { const v = this.b.readBigInt64LE(this.p); this.p += 8; return ref(v); }
      case 'f': return ref(new PyFloat(Number(this.take(this.b[this.p++]).toString('latin1'))));
      case 'g': { const v = this.b.readDoubleLE(this.p); this.p += 8; return ref(new PyFloat(v)); }
      case 'x': { const r = Number(this.take(this.b[this.p++]).toString('latin1')); return ref(new PyComplex(r, Number(this.take(this.b[this.p++]).toString('latin1')))); }
      case 'y': { const r = this.b.readDoubleLE(this.p), i = this.b.readDoubleLE(this.p + 8); this.p += 16; return ref(new PyComplex(r, i)); }
      case 'l': { const n = this.i32(); let v = 0n; for (let i = 0; i < Math.abs(n); i++) { v |= BigInt(this.b.readUInt16LE(this.p)) << BigInt(15 * i); this.p += 2; } v = n < 0 ? -v : v; return ref(v >= -9007199254740991n && v <= 9007199254740991n ? Number(v) : v); }
      case 's': { const v = this.take(this.u32()); return ref(this.n[0] === 2 ? v.toString('latin1') : new PyBytes(v)); }
      case 't': { const v = this.take(this.u32()).toString(this.n[0] === 2 ? 'latin1' : 'utf8'); if (this.n[0] === 2) this.interned.push(v); return ref(v); }
      case 'R': return this.interned[this.u32()];
      case 'u': return ref(this.take(this.u32()).toString('utf8'));
      case 'a': case 'A': return ref(this.take(this.u32()).toString('latin1'));
      case 'z': case 'Z': return ref(this.take(this.b[this.p++]).toString('latin1'));
      case '(': return ref(new PyTuple(list(this.u32())));
      case ')': return ref(new PyTuple(list(this.b[this.p++])));
      case '[': return ref(list(this.u32()));
      case '<': return ref(new PySet(list(this.u32()), false));
      case '>': return ref(new PySet(list(this.u32()), true));
      case '{': { const m = new Map<any, any>(); for (;;) { const k = this.obj(depth + 1); if (k === undefined) break; m.set(k, this.obj(depth + 1)); } return ref(m); }
      case ':': return ref(new PySlice(list(3)));
      case 'r': { const i = this.u32(); return this.refs[i]; }
      case 'c': {
        const o: PyCode = { kind: 'code', argcount: this.i32(), posonly: 0, kwonly: 0, nlocals: 0, stack: 0, flags: 0, code: Buffer.alloc(0), consts: [], names: [], varnames: [], freevars: [], cellvars: [], filename: '', name: '', qualname: '', line: 0, lnotab: Buffer.alloc(0), ver: this.ver };
        ref(o);
        const S = (): string => { const v = this.obj(depth + 1); return v instanceof PyBytes ? v.b.toString('latin1') : String(v ?? ''); };
        const L = (): any[] => { const v = this.obj(depth + 1); return v instanceof PyTuple ? v.v : Array.isArray(v) ? v : []; };
        const B = (): Buffer => { const v = this.obj(depth + 1); return v instanceof PyBytes ? v.b : typeof v === 'string' ? Buffer.from(v, 'latin1') : Buffer.alloc(0); };
        if (this.ge(3, 8)) o.posonly = this.i32();
        if (this.ge(3, 0)) o.kwonly = this.i32();
        if (!this.ge(3, 11)) o.nlocals = this.i32();
        o.stack = this.i32(); o.flags = this.i32();
        o.code = B(); o.consts = L(); o.names = L().map(String);
        if (this.ge(3, 11)) {
          const lp = L().map(String), kinds = B();
          o.localsplus = lp;
          lp.forEach((n, i) => { const k = kinds[i]; if (k & 0x20) o.varnames.push(n); if (k & 0x40) o.cellvars.push(n); if (k & 0x80) o.freevars.push(n); });
          o.nlocals = o.varnames.length;
          o.filename = S(); o.name = S(); o.qualname = S(); o.line = this.i32(); o.lnotab = B(); o.exc = B();
        } else { o.varnames = L().map(String); o.freevars = L().map(String); o.cellvars = L().map(String); o.filename = S(); o.name = S(); o.line = this.i32(); o.lnotab = B(); o.qualname = o.name; }
        return o;
      }
    }
    throw new Error(`marshal : type « ${t} » inconnu à 0x${(this.p - 1).toString(16)}`);
  }
}
export interface PycInfo { ver: string; magic: number; flags?: number; mtime?: string; size?: number; hash?: string; code: PyCode }
export function parsePyc(b: Buffer, forceVer?: string): PycInfo {
  const magic = b.readUInt16LE(0), ver = forceVer ?? pyVersionOf(magic);
  if (!ver) throw new Error(`Version de Python inconnue (nombre magique ${magic})`);
  const [M, m] = ver.split('.').map(Number);
  const r: any = { ver, magic };
  let p = 4;
  if (M === 3 && m >= 7) { r.flags = b.readUInt32LE(4); if (r.flags & 1) r.hash = b.toString('hex', 8, 16); else { r.mtime = new Date(b.readUInt32LE(8) * 1000).toISOString(); r.size = b.readUInt32LE(12); } p = 16; }
  else if (M === 3 && m >= 3) { r.mtime = new Date(b.readUInt32LE(4) * 1000).toISOString(); r.size = b.readUInt32LE(8); p = 12; }
  else { r.mtime = new Date(b.readUInt32LE(4) * 1000).toISOString(); p = 8; }
  const base = knownVersion(ver);
  const v = new Marshal(b, p, base).obj();
  if (!isCode(v)) throw new Error('Le fichier ne contient pas d’objet code');
  r.code = v;
  return r;
}
/** Lit un objet marshal sans en-tête (exécutables figés, PyInstaller…). */
export function parseMarshal(b: Buffer, ver: string, off = 0): any { return new Marshal(b, off, knownVersion(ver)).obj(); }
export function knownVersion(v: string): string { const t = pyTables().versions; if (t[v]) return v; const [M, m] = v.split('.').map(Number); if (M === 2) return '2.7'; const l = Object.keys(t).filter((x) => x.startsWith('3.')).map((x) => Number(x.split('.')[1])).sort((a, b) => a - b); return '3.' + (l.filter((x) => x <= m).pop() ?? l[0]); }

export interface PyIns { off: number; op: string; code: number; arg: number; has: boolean; target?: number; len: number; val?: any; text: string; line?: number; start: number }
const CMP = ['<', '<=', '==', '!=', '>', '>=', 'in', 'not in', 'is', 'is not', 'exception match', 'BAD'];
export const BINOPS = ['+', '&', '//', '<<', '@', '*', '%', '|', '**', '>>', '-', '/', '^', '+=', '&=', '//=', '<<=', '@=', '*=', '%=', '|=', '**=', '>>=', '-=', '/=', '^=', '[]'];
export const INTRINSIC1 = ['INVALID', 'PRINT', 'IMPORT_STAR', 'STOPITERATION_ERROR', 'ASYNC_GEN_WRAP', 'UNARY_POSITIVE', 'LIST_TO_TUPLE', 'TYPEVAR', 'PARAMSPEC', 'TYPEVARTUPLE', 'SUBSCRIPT_GENERIC', 'TYPEALIAS'];
export const COMMON = ['AssertionError', 'NotImplementedError', 'tuple', 'all', 'any', 'list', 'set'];
export const SPECIAL = ['__enter__', '__exit__', '__aenter__', '__aexit__'];

export function freeName(c: PyCode, i: number): string { if (c.localsplus) return c.localsplus[i] ?? `free${i}`; return i < c.cellvars.length ? c.cellvars[i] : c.freevars[i - c.cellvars.length] ?? `free${i}`; }
export function disasm(c: PyCode): PyIns[] {
  const V = pyTables().versions[c.ver], [M, m] = c.ver.split('.').map(Number), ge = (a: number, b: number) => M > a || (M === a && m >= b);
  const word = ge(3, 6), out: PyIns[] = [], lines = lineMap(c);
  let ext = 0, start = -1, line: number | undefined;
  for (let p = 0; p < c.code.length;) {
    const off = p, code = c.code[p], op = V.ops[code] ?? `OP_${code}`;
    let arg = 0, has = code >= V.have;
    if (word) { arg = c.code[p + 1] ?? 0; p += 2; if (has) arg |= ext; } else if (has) { arg = (c.code[p + 1] ?? 0) | ((c.code[p + 2] ?? 0) << 8) | ext; p += 3; } else p++;
    if (start < 0) start = off;
    if (op === 'EXTENDED_ARG') { ext = word ? arg << 8 : arg << 16; continue; }
    ext = 0;
    const nc = V.caches[op] ?? 0;
    if (op === 'CACHE') { start = -1; continue; }
    p += nc * 2;
    const i: PyIns = { off, op, code, arg, has, len: p - off, text: '', start };
    start = -1;
    if (lines.has(i.start)) line = lines.get(i.start);
    i.line = line;
    const unit = ge(3, 10) ? 2 : 1;
    if (V.jrel.includes(code)) i.target = /BACKWARD/.test(op) ? p - arg * unit : p + arg * unit;
    else if (V.jabs.includes(code)) i.target = arg * unit;
    if (has) {
      if (i.target !== undefined) i.text = `→ ${i.target}`;
      else if (V.const.includes(code) && op !== 'LOAD_SMALL_INT') { i.val = c.consts[arg]; i.text = pyRepr(i.val); }
      else if (op === 'LOAD_SMALL_INT') { i.val = arg; i.text = String(arg); }
      else if (op === 'LOAD_COMMON_CONSTANT') { i.text = COMMON[arg] ?? String(arg); i.val = i.text; }
      else if (op === 'LOAD_SPECIAL') { i.text = SPECIAL[arg] ?? String(arg); i.val = i.text; }
      else if (op === 'LOAD_GLOBAL' && ge(3, 11)) { i.val = c.names[arg >> 1]; i.text = `${i.val}${arg & 1 ? ' + NULL' : ''}`; }
      else if (op === 'LOAD_ATTR' && ge(3, 12)) { i.val = c.names[arg >> 1]; i.text = `${i.val}${arg & 1 ? ' (méthode)' : ''}`; }
      else if (op === 'LOAD_SUPER_ATTR') { i.val = c.names[arg >> 2]; i.text = String(i.val); }
      else if (V.name.includes(code)) { i.val = c.names[arg]; i.text = String(i.val); }
      else if (/^(LOAD_FAST_LOAD_FAST|LOAD_FAST_BORROW_LOAD_FAST_BORROW|STORE_FAST_LOAD_FAST|STORE_FAST_STORE_FAST)$/.test(op)) { i.val = [c.localsplus?.[arg >> 4], c.localsplus?.[arg & 15]]; i.text = i.val.join(', '); }
      else if (V.local.includes(code) || /_FAST/.test(op)) { i.val = c.localsplus ? c.localsplus[arg] : c.varnames[arg]; i.text = String(i.val); }
      else if (V.free.includes(code) || /DEREF|CLOSURE|MAKE_CELL/.test(op)) { i.val = freeName(c, arg); i.text = String(i.val); }
      else if (V.compare.includes(code)) { i.val = CMP[ge(3, 13) ? arg >> 5 : ge(3, 12) ? arg >> 4 : arg]; i.text = String(i.val); }
      else if (op === 'IS_OP') { i.val = arg ? 'is not' : 'is'; i.text = i.val; }
      else if (op === 'CONTAINS_OP') { i.val = arg ? 'not in' : 'in'; i.text = i.val; }
      else if (op === 'BINARY_OP') { i.val = BINOPS[arg]; i.text = i.val ?? String(arg); }
      else if (op === 'KW_NAMES') { i.val = c.consts[arg]; i.text = pyRepr(i.val); }
      else if (op === 'CALL_INTRINSIC_1') { i.val = INTRINSIC1[arg]; i.text = i.val ?? String(arg); }
    }
    out.push(i);
  }
  return out;
}
/** Décalage → numéro de ligne. */
export function lineMap(c: PyCode): Map<number, number> {
  const r = new Map<number, number>(), [M, m] = c.ver.split('.').map(Number), t = c.lnotab;
  if (M === 3 && m >= 11) {
    let p = 0, off = 0, line = c.line;
    const varint = () => { let b = t[p++], v = b & 63, s = 6; while (b & 64 && p < t.length) { b = t[p++]; v |= (b & 63) << s; s += 6; } return v; };
    const sv = () => { const u = varint(); return u & 1 ? -(u >> 1) : u >> 1; };
    while (p < t.length) { const b = t[p++], k = (b >> 3) & 15, n = ((b & 7) + 1) * 2; if (k === 15) { off += n; continue; } if (k === 14) { line += sv(); varint(); varint(); varint(); } else if (k === 13) line += sv(); else if (k >= 10) { line += k - 10; p += 2; } else p += 1; r.set(off, line); off += n; }
  } else if (M === 3 && m === 10) { let off = 0, line = c.line; for (let p = 0; p + 1 < t.length; p += 2) { const d = t[p], l = t.readInt8(p + 1); if (l !== -128) line += l; if (d && l !== -128) r.set(off, line); off += d; } }
  else { let off = 0, line = c.line; r.set(0, line); for (let p = 0; p + 1 < t.length; p += 2) { off += t[p]; const l = M === 3 && m >= 6 ? t.readInt8(p + 1) : t[p + 1]; line += l; if (l) r.set(off, line); } }
  return r;
}
export interface PyExc { start: number; end: number; target: number; depth: number; lasti: boolean }
export function excTable(c: PyCode): PyExc[] {
  if (!c.exc) return [];
  const out: PyExc[] = [], t = c.exc;
  let p = 0;
  const v = () => { let b = t[p++], r = b & 63; while (b & 64 && p < t.length) { b = t[p++]; r = r * 64 + (b & 63); } return r; };
  while (p < t.length) { const s = v() * 2, l = v() * 2, tg = v() * 2, d = v(); out.push({ start: s, end: s + l, target: tg, depth: d >> 1, lasti: !!(d & 1) }); }
  return out;
}
/** repr() Python. */
export function pyStr(s: string, py2 = false): string { const q = s.includes("'") && !s.includes('"') ? '"' : "'"; let o = ''; for (const ch of s) { const c = ch.codePointAt(0)!; o += ch === q || ch === '\\' ? '\\' + ch : ch === '\n' ? '\\n' : ch === '\r' ? '\\r' : ch === '\t' ? '\\t' : c < 32 || c === 127 || (py2 && c > 126) ? '\\x' + c.toString(16).padStart(2, '0') : (c >= 0x80 && c < 0xa0) || (c >= 0xd800 && c < 0xe000) ? '\\u' + c.toString(16).padStart(4, '0') : ch; } return q + o + q; }
export function pyFloat(v: number): string { if (Number.isNaN(v)) return 'float("nan")'; if (!Number.isFinite(v)) return v > 0 ? '1e309' : '-1e309'; if (Object.is(v, -0)) return '-0.0'; let s = String(v); if (/e/.test(s)) return s.replace(/e([+-])(\d)$/, 'e$10$2'); if (!/[.]/.test(s)) { if (Math.abs(v) >= 1e16) return v.toExponential().replace(/e\+?/, 'e+'); s += '.0'; } return s; }
export function pyRepr(v: any): string {
  if (v === null) return 'None'; if (v === true) return 'True'; if (v === false) return 'False'; if (v === undefined) return 'None'; if (v === Ellipsis) return '...';
  if (typeof v === 'number' || typeof v === 'bigint') return String(v);
  if (typeof v === 'string') return pyStr(v);
  if (v instanceof PyBytes) { const s = v.b.toString('latin1'), q = s.includes("'") && !s.includes('"') ? '"' : "'"; let o = ''; for (const ch of s) { const c = ch.charCodeAt(0); o += ch === q || ch === '\\' ? '\\' + ch : ch === '\n' ? '\\n' : ch === '\r' ? '\\r' : ch === '\t' ? '\\t' : c < 32 || c > 126 ? '\\x' + c.toString(16).padStart(2, '0') : ch; } return `b${q}${o}${q}`; }
  if (v instanceof PyFloat) return pyFloat(v.v);
  if (v instanceof PyComplex) return v.re === 0 && !Object.is(v.re, -0) ? `${pyFloat(v.im).replace(/\.0$/, '')}j` : `(${pyFloat(v.re).replace(/\.0$/, '')}${v.im < 0 ? '-' : '+'}${pyFloat(Math.abs(v.im)).replace(/\.0$/, '')}j)`;
  if (v instanceof PyTuple) return v.v.length === 1 ? `(${pyRepr(v.v[0])},)` : `(${v.v.map(pyRepr).join(', ')})`;
  if (v instanceof PySet) return v.v.length ? `${v.frozen ? 'frozenset(' : ''}{${v.v.map(pyRepr).join(', ')}}${v.frozen ? ')' : ''}` : v.frozen ? 'frozenset()' : 'set()';
  if (v instanceof PySlice) return `slice(${v.a.map(pyRepr).join(', ')})`;
  if (Array.isArray(v)) return `[${v.map(pyRepr).join(', ')}]`;
  if (v instanceof Map) return `{${[...v].map(([k, x]) => `${pyRepr(k)}: ${pyRepr(x)}`).join(', ')}}`;
  if (isCode(v)) return `<code ${v.qualname}>`;
  return String(v);
}
export function disText(c: PyCode): string {
  const ex = excTable(c), ins = disasm(c), tg = new Set([...ins.map((i) => i.target).filter((x) => x !== undefined), ...ex.map((e) => e.target)]);
  let last: number | undefined;
  const out = ins.map((i) => { const l = i.line !== last ? String(i.line ?? '') : ''; last = i.line; return `${l.padStart(6)} ${tg.has(i.start) || tg.has(i.off) ? '>>' : '  '} ${String(i.off).padStart(5)} ${i.op.padEnd(26)} ${i.has ? `${i.arg}${i.text ? ` (${i.text})` : ''}` : ''}`.trimEnd(); });
  if (ex.length) out.push('  table des exceptions :', ...ex.map((e) => `    ${e.start}..${e.end} → ${e.target} (profondeur ${e.depth}${e.lasti ? ', lasti' : ''})`));
  return out.join('\n');
}
export function allCodes(c: PyCode, path = ''): { path: string; code: PyCode }[] { const p = path ? `${path}.${c.name}` : c.name; return [{ path: p, code: c }, ...c.consts.filter(isCode).flatMap((k) => allCodes(k, p))]; }
export const flagNames = (f: number) => [[1, 'OPTIMIZED'], [2, 'NEWLOCALS'], [4, 'VARARGS'], [8, 'VARKEYWORDS'], [0x10, 'NESTED'], [0x20, 'GENERATOR'], [0x40, 'NOFREE'], [0x80, 'COROUTINE'], [0x100, 'ITERABLE_COROUTINE'], [0x200, 'ASYNC_GENERATOR']].filter(([b]) => f & (b as number)).map(([, n]) => n as string);
