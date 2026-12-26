import { plural } from '../util/cut.ts';
// C type system: model, declaration parser, memory layout, display.
// Used for API prototypes, the user's types, DWARF and PDB.

export interface Field { name: string; off: number; type: CType; bits?: number; bitOff?: number }
export interface Param { name: string; type: CType }
export type CType =
  | { k: 'void' }
  | { k: 'base'; name: string; size: number; meta: 'int' | 'uint' | 'float' | 'bool' | 'unknown' | 'code'; char?: boolean; utf?: boolean }
  | { k: 'ptr'; to: CType }
  | { k: 'array'; of: CType; n: number }
  | { k: 'struct'; name: string; union: boolean; size: number; align: number; fields: Field[]; complete: boolean }
  | { k: 'enum'; name: string; size: number; signed: boolean; values: [string, bigint][] }
  | { k: 'func'; ret: CType; params: Param[]; variadic: boolean; cc?: string; /** Its numbers are in general registers, whatever the ABI (routines of the compilers). */ plain?: boolean }
  | { k: 'typedef'; name: string; to: CType };
export type FuncType = Extract<CType, { k: 'func' }>;
export type StructType = Extract<CType, { k: 'struct' }>;
export type EnumType = Extract<CType, { k: 'enum' }>;

export interface Abi { ptr: number; long: number; wchar: number; structAlign?: number; /** Base type of “long double”: it depends on the processor and on the system. */ ldbl?: string }
export const ABI_LP64: Abi = { ptr: 8, long: 8, wchar: 4 };
export const ABI_LLP64: Abi = { ptr: 8, long: 4, wchar: 2 };
export const ABI_ILP32: Abi = { ptr: 4, long: 4, wchar: 4 };
export const ABI_ILP32_WIN: Abi = { ptr: 4, long: 4, wchar: 2 };
export const ABI_16: Abi = { ptr: 2, long: 4, wchar: 2 };

export const VOID: CType = { k: 'void' };
const base = (name: string, size: number, meta: any, extra: object = {}): CType => ({ k: 'base', name, size, meta, ...extra });
export const strip = (t: CType): CType => (t.k === 'typedef' ? strip(t.to) : t);

export class TypeDb {
  abi: Abi;
  base = new Map<string, CType>();
  structs = new Map<string, StructType>();
  enums = new Map<string, EnumType>();
  typedefs = new Map<string, Extract<CType, { k: 'typedef' }>>();
  funcs = new Map<string, FuncType>();
  /** Types shortened for the engine (name → what was kept), reported with the decompiled code. */
  simplified = new Map<string, string>();
  defines = new Map<string, bigint>();
  /** Lazy resolution of an external type or function (Win32 database, libc…). */
  lazy?: (kind: 'type' | 'func', name: string) => boolean;

  constructor(abi: Abi) {
    this.abi = abi;
    const L = abi.long, add = (t: CType) => this.base.set((t as any).name, t);
    add(base('bool', 1, 'bool')); add(base('char', 1, 'int', { char: true })); add(base('schar', 1, 'int')); add(base('uchar', 1, 'uint'));
    add(base('short', 2, 'int')); add(base('ushort', 2, 'uint')); add(base('int', 4, 'int')); add(base('uint', 4, 'uint'));
    add(base('longlong', 8, 'int')); add(base('ulonglong', 8, 'uint')); add(base('int128', 16, 'int')); add(base('uint128', 16, 'uint'));
    add(base('float', 4, 'float')); add(base('double', 8, 'float')); add(base('float10', 10, 'float')); add(base('float16', 16, 'float')); add(base('half', 2, 'float')); add(base('bfloat16', 2, 'float'));
    // Two doubles whose sum is the number (PowerPC)
    if (abi.ldbl === 'ibm128') add(base('ibm128', 16, 'float'));
    add(base('wchar_t', abi.wchar, 'int', { utf: true })); add(base('char16_t', 2, 'int', { utf: true })); add(base('char32_t', 4, 'int', { utf: true }));
    add(base('undefined', 1, 'unknown')); add(base('undefined2', 2, 'unknown')); add(base('undefined4', 4, 'unknown')); add(base('undefined8', 8, 'unknown'));
    add(base('code', 1, 'code'));
    const alias = (n: string, t: string) => this.base.set(n, this.base.get(t)!);
    alias('long', L === 8 ? 'longlong' : 'int'); alias('ulong', L === 8 ? 'ulonglong' : 'uint');
    for (const [n, t] of Object.entries({ int8_t: 'schar', uint8_t: 'uchar', int16_t: 'short', uint16_t: 'ushort', int32_t: 'int', uint32_t: 'uint', int64_t: 'longlong', uint64_t: 'ulonglong', byte: 'uchar', undefined1: 'undefined', _Bool: 'bool', __int8: 'schar', __int16: 'short', __int32: 'int', __int64: 'longlong', __int128: 'int128', _Float16: 'half', u8: 'uchar', u16: 'ushort', u32: 'uint', u64: 'ulonglong', s8: 'schar', s16: 'short', s32: 'int', s64: 'longlong' })) alias(n, t);
    const word = abi.ptr === 8 ? ['longlong', 'ulonglong'] : abi.ptr === 4 ? ['int', 'uint'] : ['short', 'ushort'];
    for (const n of ['intptr_t', 'ssize_t', 'ptrdiff_t', 'off_t']) alias(n, word[0]);
    for (const n of ['uintptr_t', 'size_t']) alias(n, word[1]);
  }

  get(name: string): CType | undefined {
    const hit = this.base.get(name) ?? this.typedefs.get(name) ?? this.structs.get(name) ?? this.enums.get(name);
    if (hit) return hit;
    if (this.lazy?.('type', name)) return this.base.get(name) ?? this.typedefs.get(name) ?? this.structs.get(name) ?? this.enums.get(name);
    return undefined;
  }
  func(name: string): FuncType | undefined {
    const f = this.funcs.get(name);
    if (f) return f;
    if (this.lazy?.('func', name)) return this.funcs.get(name);
    return undefined;
  }
  size(t: CType): number {
    switch (t.k) {
      case 'void': return 0;
      case 'base': case 'enum': case 'struct': return t.size;
      case 'ptr': return this.abi.ptr;
      case 'array': return t.n * this.size(t.of);
      case 'func': return 1;
      case 'typedef': return this.size(t.to);
    }
  }
  align(t: CType): number {
    switch (t.k) {
      case 'array': return this.align(t.of);
      case 'struct': return t.align;
      case 'typedef': return this.align(t.to);
      case 'base': return t.size === 10 ? (this.abi.ptr === 8 ? 16 : 4) : Math.min(t.size, this.abi.ptr === 4 && t.size === 8 && this.abi.wchar === 4 ? 4 : 16) || 1;
      case 'void': case 'func': return 1;
      default: return this.size(t) || 1;
    }
  }
  struct(name: string, union = false): StructType {
    let s = this.structs.get(name);
    if (!s) { s = { k: 'struct', name, union, size: 0, align: 1, fields: [], complete: false }; this.structs.set(name, s); }
    return s;
  }
  /** Computes the offsets and size of a structure. */
  layout(s: StructType, members: { name: string; type: CType; bits?: number }[], pack = 0) {
    let off = 0, align = 1, bitPos = 0, unit = 0, unitOff = 0;
    s.fields = [];
    for (const m of members) {
      const sz = this.size(m.type), al = pack ? Math.min(pack, this.align(m.type)) : this.align(m.type);
      align = Math.max(align, al);
      if (m.bits !== undefined) {
        if (m.bits === 0) { unit = 0; continue; }
        if (!unit || unit !== sz || bitPos + m.bits > sz * 8) { if (!s.union) off = Math.ceil(off / al) * al; unit = sz; unitOff = off; bitPos = 0; if (!s.union) off += sz; }
        if (m.name) s.fields.push({ name: m.name, off: s.union ? 0 : unitOff, type: m.type, bits: m.bits, bitOff: bitPos });
        bitPos += m.bits;
        if (s.union) s.size = Math.max(s.size, sz);
        continue;
      }
      unit = 0;
      if (s.union) { s.fields.push({ name: m.name, off: 0, type: m.type }); s.size = Math.max(s.size, sz); continue; }
      off = Math.ceil(off / al) * al;
      s.fields.push({ name: m.name, off, type: m.type });
      off += sz;
    }
    s.align = align;
    s.size = Math.ceil((s.union ? s.size : off) / align) * align;
    s.complete = true;
  }
  /** Parses C text and records the declarations. Returns the added names. */
  parse(src: string): string[] { return new CParser(this, src).run(); }
  /** Parses a standalone type name, e.g. “const char *” or “struct foo[4]”. */
  parseType(src: string): CType { return new CParser(this, src).typeName(); }
  parseProto(src: string): { name: string; type: FuncType } {
    const p = new CParser(this, src.trim().endsWith(';') ? src : src + ';');
    const names = p.run();
    const n = names[names.length - 1], f = this.funcs.get(n);
    if (!f) throw new Error(`Unrecognized C prototype: ${src}`);
    return { name: n, type: f };
  }

  fmt(t: CType, name = ''): string {
    const n = name ? ' ' + name : '';
    switch (t.k) {
      case 'void': return 'void' + n;
      case 'base': case 'typedef': return t.name + n;
      case 'struct': return (t.union ? 'union ' : 'struct ') + t.name + n;
      case 'enum': return 'enum ' + t.name + n;
      case 'ptr': {
        const u = t.to;
        if (u.k === 'func') return `${this.fmt(u.ret)} (*${name})(${this.#params(u)})`;
        if (u.k === 'array') return this.fmt(u, `(*${name})`);
        return this.fmt(u) + (u.k === 'ptr' ? '*' : ' *') + name;
      }
      case 'array': return this.fmt(t.of, `${name}[${t.n || ''}]`);
      case 'func': return `${this.fmt(t.ret)}${n}(${this.#params(t)})`;
    }
  }
  #params(f: FuncType): string {
    const p = f.params.map((x) => this.fmt(x.type, x.name));
    if (f.variadic) p.push('...');
    return p.join(', ') || 'void';
  }
  fmtStruct(s: StructType): string {
    return `${s.union ? 'union' : 'struct'} ${s.name} { // ${plural(s.size, 'byte')}\n${s.fields.map((f) => `  /* 0x${f.off.toString(16).padStart(2, '0')} */ ${this.fmt(f.type, f.name)}${f.bits ? ` : ${f.bits}` : ''};`).join('\n')}\n};`;
  }
  fmtEnum(e: EnumType): string { return `enum ${e.name} { // ${plural(e.size, 'byte')}\n${e.values.map(([n, v]) => `  ${n} = ${v},`).join('\n')}\n};`; }
}

const QUAL = new Set(['const', 'volatile', 'restrict', '__restrict', '__restrict__', 'register', 'extern', 'static', 'inline', '__inline', '__forceinline', '__extension__', '_Noreturn', '__declspec', 'near', 'far', '__unaligned', '__ptr32', '__ptr64', 'IN', 'OUT', 'OPTIONAL', 'NTSYSAPI', 'WINBASEAPI', 'WINUSERAPI', 'DECLSPEC_IMPORT', 'signed']);
const CC: Record<string, string> = { __cdecl: '__cdecl', __stdcall: '__stdcall', __fastcall: '__fastcall', __thiscall: '__thiscall', __vectorcall: '__vectorcall', WINAPI: '__stdcall', NTAPI: '__stdcall', CALLBACK: '__stdcall', APIENTRY: '__stdcall', PASCAL: '__stdcall', WSAAPI: '__stdcall', _cdecl: '__cdecl', _stdcall: '__stdcall' };

class CParser {
  db: TypeDb; t: string[] = []; i = 0; pack = 0; packStack: number[] = []; added: string[] = []; anon = 0;
  constructor(db: TypeDb, src: string) {
    this.db = db;
    src = src.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/\/\/[^\n]*/g, ' ').replace(/\\\r?\n/g, ' ');
    const out: string[] = [];
    for (const line of src.split('\n')) {
      const m = line.match(/^\s*#\s*(\w+)\s*(.*)$/);
      if (!m) { out.push(line); continue; }
      if (m[1] === 'define') {
        const d = m[2].match(/^(\w+)\s+\(?\s*(-?(?:0x[0-9a-fA-F]+|\d+))[uUlL]*\s*\)?\s*$/);
        if (d) db.defines.set(d[1], BigInt(d[2].startsWith('-') ? -BigInt(d[2].slice(1)) : d[2]));
      } else if (m[1] === 'pragma') {
        const p = m[2].match(/pack\s*\(([^)]*)\)/);
        if (p) out.push(` __pack ( ${p[1].replace(/,/g, ' ')} ) `);
      }
    }
    this.t = out.join('\n').match(/[A-Za-z_$][\w$]*|0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|\.\.\.|<<|>>|[-+*/%&|^~!<>=?:;,.(){}[\]]/g) ?? [];
  }
  peek(o = 0) { return this.t[this.i + o]; }
  next() { return this.t[this.i++]; }
  eat(s: string) { if (this.t[this.i] === s) { this.i++; return true; } return false; }
  need(s: string) { if (!this.eat(s)) throw new Error(`Invalid C declaration: “${s}” expected, “${this.peek() ?? 'end'}” found near “${this.t.slice(Math.max(0, this.i - 6), this.i + 4).join(' ')}”`); }
  skipParens() { if (!this.eat('(')) return; let d = 1; while (d && this.i < this.t.length) { const x = this.next(); if (x === '(') d++; else if (x === ')') d--; } }
  attrs(): string | undefined {
    let cc: string | undefined;
    for (;;) {
      const p = this.peek();
      if (p === '__attribute__' || p === '__declspec' || p === '_Alignas' || p === '__asm__' || p === '__asm' || p === 'asm') { this.i++; this.skipParens(); }
      else if (p !== undefined && CC[p]) { cc = CC[p]; this.i++; }
      else if (p !== undefined && QUAL.has(p) && p !== 'signed') this.i++;
      else return cc;
    }
  }
  run(): string[] {
    while (this.i < this.t.length) {
      if (this.eat(';')) continue;
      if (this.eat('__pack')) {
        this.need('(');
        const a: string[] = [];
        while (!this.eat(')')) a.push(this.next());
        if (a[0] === 'push') { this.packStack.push(this.pack); const n = a.find((x) => /^\d+$/.test(x)); if (n) this.pack = Number(n); }
        else if (a[0] === 'pop') this.pack = this.packStack.pop() ?? 0;
        else this.pack = a.length ? Number(a[0]) : 0;
        continue;
      }
      if (this.peek() === 'extern' && this.peek(1)?.startsWith('"')) { this.i += 2; if (this.eat('{')) { /* extern "C" { */ } continue; }
      if (this.eat('}')) continue;
      this.decl();
    }
    return this.added;
  }
  decl() {
    const isTypedef = this.eat('typedef');
    const { type, cc } = this.spec();
    if (this.eat(';')) return;
    for (;;) {
      const d = this.declarator(type, cc);
      if (isTypedef) { this.db.typedefs.set(d.name, { k: 'typedef', name: d.name, to: d.type }); this.added.push(d.name); }
      else if (d.type.k === 'func') { this.db.funcs.set(d.name, d.type); this.added.push(d.name); }
      else if (d.name) this.added.push(d.name);
      this.attrs();
      if (this.eat('=')) { while (this.peek() !== ',' && this.peek() !== ';' && this.i < this.t.length) this.i++; }
      if (this.eat(',')) continue;
      if (this.peek() === '{') { let depth = 0; do { const x = this.next(); if (x === '{') depth++; else if (x === '}') depth--; } while (depth && this.i < this.t.length); return; }
      if (this.i < this.t.length) this.need(';');
      return;
    }
  }
  /** Type specifiers. */
  spec(): { type: CType; cc?: string } {
    let cc = this.attrs();
    let sign = '', longs = 0, short = false, word = '';
    let type: CType | undefined;
    for (;;) {
      const a = this.attrs();
      if (a) cc = a;
      const p = this.peek();
      if (p === undefined) break;
      if (p === 'unsigned' || p === 'signed' || p === '__signed__') { sign = p === 'unsigned' ? 'u' : 's'; this.i++; }
      else if (p === 'long' && !type) { longs++; this.i++; }
      else if (p === 'short' && !type) { short = true; this.i++; }
      else if ((p === 'int' || p === 'char' || p === 'double' || p === 'float' || p === 'void' || p === '__int64' || p === '__int8' || p === '__int16' || p === '__int32' || p === '__int128') && !type && !word) { word = p; this.i++; }
      else if ((p === 'struct' || p === 'union' || p === 'class') && !type && !word) type = this.structSpec();
      else if (p === 'enum' && !type && !word) type = this.enumSpec();
      else if (!type && !word && !sign && !longs && !short && /^[A-Za-z_$]/.test(p)) {
        const t = this.db.get(p);
        if (!t) throw new Error(`Unknown C type: “${p}”`);
        type = t;
        this.i++;
      } else break;
    }
    if (!type) {
      const b = (n: string) => this.db.base.get(n)!;
      if (word === 'void') type = VOID;
      else if (word === 'char') type = sign === 'u' ? b('uchar') : sign === 's' ? b('schar') : b('char');
      else if (word === 'float') type = b('float');
      else if (word === 'double') type = longs ? b(this.db.abi.ldbl ?? (this.db.abi.wchar === 2 ? 'double' : 'float10')) : b('double');
      else if (word === '__int64') type = b(sign === 'u' ? 'ulonglong' : 'longlong');
      else if (word === '__int128') type = b(sign === 'u' ? 'uint128' : 'int128');
      else if (word === '__int8') type = b(sign === 'u' ? 'uchar' : 'schar');
      else if (word === '__int16' || short) type = b(sign === 'u' ? 'ushort' : 'short');
      else if (longs >= 2) type = b(sign === 'u' ? 'ulonglong' : 'longlong');
      else if (longs === 1) type = b(sign === 'u' ? 'ulong' : 'long');
      else if (word === 'int' || word === '__int32' || sign) type = b(sign === 'u' ? 'uint' : 'int');
      else throw new Error(`Invalid C declaration near “${this.t.slice(this.i, this.i + 5).join(' ')}”`);
    }
    return { type, cc };
  }
  structSpec(): CType {
    const union = this.next() === 'union';
    this.attrs();
    let name = /^[A-Za-z_$]/.test(this.peek() ?? '') ? this.next() : '';
    this.attrs();
    if (this.eat(':')) while (this.peek() !== '{') this.i++;
    if (!name) name = `_anon_${this.db.structs.size}_${this.anon++}`;
    const s = this.db.struct(name, union);
    if (!this.eat('{')) return s;
    s.union = union; s.size = 0;
    const members: { name: string; type: CType; bits?: number }[] = [];
    while (!this.eat('}')) {
      if (this.eat(';')) continue;
      const { type, cc } = this.spec();
      if (this.eat(';')) { if (type.k === 'struct') members.push({ name: `anon_${members.length}`, type }); continue; }
      for (;;) {
        if (this.eat(':')) { members.push({ name: '', type, bits: Number(this.constExpr()) }); }
        else {
          const d = this.declarator(type, cc);
          const m: { name: string; type: CType; bits?: number } = { name: d.name, type: d.type };
          if (this.eat(':')) m.bits = Number(this.constExpr());
          members.push(m);
        }
        this.attrs();
        if (this.eat(',')) continue;
        this.need(';');
        break;
      }
    }
    let pack = this.pack;
    const at = this.i;
    this.attrs();
    if (this.t.slice(at, this.i).some((x) => x.includes('packed'))) pack = 1;
    this.db.layout(s, members, pack);
    this.added.push(name);
    return s;
  }
  enumSpec(): CType {
    this.i++;
    this.attrs();
    if (this.peek() === 'class' || this.peek() === 'struct') this.i++;
    let name = /^[A-Za-z_$]/.test(this.peek() ?? '') ? this.next() : '';
    let size = 4, signed = true;
    if (this.eat(':')) { const t = strip(this.spec().type); size = this.db.size(t); signed = t.k === 'base' && t.meta === 'int'; }
    if (!name) name = `_enum_${this.db.enums.size}_${this.anon++}`;
    let e = this.db.enums.get(name);
    if (!e) { e = { k: 'enum', name, size, signed, values: [] }; this.db.enums.set(name, e); }
    if (this.eat('{')) {
      let v = 0n;
      while (!this.eat('}')) {
        const n = this.next();
        if (this.eat('=')) v = this.constExpr();
        e.values.push([n, v]);
        this.db.defines.set(n, v);
        v++;
        this.eat(',');
      }
      this.added.push(name);
    }
    return e;
  }
  declarator(type: CType, cc?: string): { name: string; type: CType } {
    for (;;) {
      const a = this.attrs();
      if (a) cc = a;
      if (this.eat('*') || this.eat('&')) type = { k: 'ptr', to: type };
      else break;
    }
    // Nested declarator: (*name)(…) or (name)
    if (this.peek() === '(' && (this.peek(1) === '*' || this.peek(1) === '^' || CC[this.peek(1) ?? ''] || (this.peek(1) === '(' ))) {
      this.i++;
      const start = this.i;
      let d = 1;
      while (d && this.i < this.t.length) { const x = this.next(); if (x === '(') d++; else if (x === ')') d--; }
      const end = this.i;
      const outer = this.suffix(type, cc);
      const after = this.i;
      this.i = start;
      const inner = this.declarator(outer, undefined);
      if (this.i !== end - 1 && this.t[this.i] !== ')') throw new Error('C declarator too complex');
      this.i = after;
      return inner;
    }
    let name = '';
    if (/^[A-Za-z_$]/.test(this.peek() ?? '') && !QUAL.has(this.peek()!)) name = this.next();
    return { name, type: this.suffix(type, cc) };
  }
  suffix(type: CType, cc?: string): CType {
    if (this.eat('(')) {
      const params: Param[] = [];
      let variadic = false;
      if (this.peek() === 'void' && this.peek(1) === ')') this.i++;
      while (!this.eat(')')) {
        if (this.eat('...')) { variadic = true; continue; }
        if (this.eat(',')) continue;
        const s = this.spec();
        const d = this.declarator(s.type, s.cc);
        let pt = d.type;
        if (pt.k === 'array') pt = { k: 'ptr', to: pt.of };
        if (pt.k === 'func') pt = { k: 'ptr', to: pt };
        params.push({ name: d.name || `param_${params.length + 1}`, type: pt });
      }
      return { k: 'func', ret: type, params, variadic, cc };
    }
    if (this.eat('[')) {
      let n = 0;
      if (this.peek() !== ']') n = Number(this.constExpr());
      this.need(']');
      return { k: 'array', of: this.suffix(type, cc), n };
    }
    return type;
  }
  typeName(): CType {
    const { type, cc } = this.spec();
    return this.declarator(type, cc).type;
  }
  constExpr(): bigint {
    const prim = (): bigint => {
      const x = this.next();
      if (x === '(') { const v = expr(0); this.need(')'); return v; }
      if (x === '-') return -prim();
      if (x === '+') return prim();
      if (x === '~') return ~prim();
      if (x === 'sizeof') { this.need('('); const t = this.typeName(); this.need(')'); return BigInt(this.db.size(t)); }
      if (/^\d/.test(x ?? '')) { const m = x.replace(/[uUlL]+$/, ''); return BigInt(/^0[0-7]+$/.test(m) ? '0o' + m.slice(1) : m); }
      if (x?.startsWith("'")) { const c = x.slice(1, -1); return BigInt(c.startsWith('\\') ? (c[1] === 'x' ? parseInt(c.slice(2), 16) : c[1] === '0' ? 0 : c[1] === 'n' ? 10 : c.charCodeAt(1)) : c.charCodeAt(0)); }
      const d = this.db.defines.get(x ?? '');
      if (d !== undefined) return d;
      throw new Error(`Unknown C constant: “${x}”`);
    };
    const PREC: Record<string, number> = { '|': 1, '^': 2, '&': 3, '<<': 4, '>>': 4, '+': 5, '-': 5, '*': 6, '/': 6, '%': 6 };
    const expr = (min: number): bigint => {
      let l = prim();
      for (;;) {
        const op = this.peek(), p = PREC[op ?? ''];
        if (!p || p <= min) return l;
        this.i++;
        const r = expr(p);
        l = op === '|' ? l | r : op === '^' ? l ^ r : op === '&' ? l & r : op === '<<' ? l << r : op === '>>' ? l >> r : op === '+' ? l + r : op === '-' ? l - r : op === '*' ? l * r : op === '/' ? (r ? l / r : 0n) : r ? l % r : 0n;
      }
    };
    return expr(0);
  }
}
