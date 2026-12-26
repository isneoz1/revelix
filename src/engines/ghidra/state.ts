// Builds the XML “state” injected into the decompiler: symbols, prototypes, types,
// typed data, external references, read-only areas, comments, context.
import { escapeXml as X } from '../../util/xml.ts';
import { strip, type CType, type FuncType, type TypeDb } from '../../native/ctypes.ts';
import { engineArchId, type Language } from '../../engines/sleigh/languages.ts';
import type { Layout } from '../../native/storage.ts';

export interface StateFn { addr: bigint; name: string; proto?: FuncType; noreturn?: boolean; nocode?: boolean; /** One of the additional calling models (fixspec.ts). */ model?: string; /** Bytes it removes from the stack, its return address included (32-bit x86). */ pops?: number; /** The places of its arguments and of its result, when the engine would not find them by itself. */ layout?: Layout; /** In place of its calls: its own instructions (''), or a description of the compiler's specification. */ stand?: string }
export interface StateData { addr: bigint; name: string; type: CType; readonly?: boolean; /** Other than the space of the code. */ space?: string }
export interface StateInput {
  lang: Language;
  codeSpace: string;
  /** Bytes of an address of that space. */
  pointer?: number;
  types: TypeDb;
  /** The compiler has several calling conventions, known by the names of the declarations (32-bit Windows). */
  models?: boolean;
  funcs: StateFn[];
  data: StateData[];
  externals: { slot: bigint; target: bigint; name: string }[];
  readonly: { start: bigint; end: bigint }[];
  /** Places read and written every time, as the hardware changes them. */
  volatile?: { start: bigint; end: bigint; space?: string }[];
  context?: { addr: bigint; vars: Record<string, number> }[];
  /** Registers of known value at the entry of a function (TOC, gp, t9…). */
  tracked?: { addr: bigint; regs: { name: string; val: bigint }[] }[];
  comments?: { fn: bigint; addr: bigint; text: string }[];
  forceGoto?: { fn: bigint; from: bigint; to: bigint }[];
  indirect?: { fn: bigint; call: bigint; target: bigint }[];
  /** Forced switch tables. */
  tables?: { fn: bigint; at: bigint; targets: bigint[] }[];
  /** Tail jumps to treat as a call followed by a return. */
  tails?: { fn: bigint; at: bigint; /** Disguised return. */ ret?: boolean; /** A call that is a jump inside the function (Thumb-1 far jump). */ branch?: boolean }[];
}

const h = (v: bigint | number) => '0x' + v.toString(16);
export function coreTypes(db: TypeDb): string {
  const seen = new Set<CType>();
  let s = '<coretypes><void/>';
  for (const t of db.base.values()) {
    if (seen.has(t) || t.k !== 'base') continue;
    seen.add(t);
    if (t.size === 2 && t.meta === 'float') continue;
    s += `<type name="${t.name}" size="${t.size}" metatype="${t.meta}"${t.char ? ' char="true"' : ''}${t.utf ? ' utf="true"' : ''} core="true"/>`;
  }
  return s + '</coretypes>';
}

export class TypeWriter {
  db: TypeDb;
  #defs: string[] = [];
  #stubs: string[] = [];
  #done = new Set<string>();
  constructor(db: TypeDb) { this.db = db; }
  ref(t: CType): string {
    switch (t.k) {
      case 'void': return '<void/>';
      // (the engine has no numbers of 16 bits)
      case 'base': return `<typeref name="${t.size === 2 && t.meta === 'float' ? 'undefined2' : t.name}"/>`;
      case 'ptr': return `<type name="" size="${this.db.abi.ptr}" metatype="ptr">${t.to.k === 'func' ? this.#code(t.to) : this.ref(t.to)}</type>`;
      case 'array': { const n = Math.max(1, t.n), sz = this.db.size(t.of); if (!sz) return '<typeref name="undefined"/>'; return `<type name="" size="${n * sz}" metatype="array" arraysize="${n}">${this.ref(t.of)}</type>`; }
      case 'func': return this.#code(t);
      case 'struct': return this.#struct(t);
      case 'enum': return this.#enum(t);
      case 'typedef': {
        const key = 'T' + t.name;
        const inner = strip(t);
        // Aliases of base types keep their name; the rest is resolved directly.
        if (inner.k === 'void' || inner.k === 'func' || inner.k === 'struct') return this.ref(inner);
        if (!this.#done.has(key)) { this.#done.add(key); const r = this.ref(t.to); this.#defs.push(`<def name="${X(t.name)}">${r}</def>`); }
        return `<typeref name="${X(t.name)}"/>`;
      }
    }
  }
  /** C name understood by the console parser. */
  cname(t: CType): string {
    switch (t.k) {
      case 'void': return 'void';
      case 'base': return t.size === 2 && t.meta === 'float' ? 'undefined2' : t.name;
      case 'ptr': { const u = strip(t.to); if (u.k === 'func') return 'code *'; if (u.k === 'struct' && !u.complete) return 'void *'; return this.cname(t.to) + ' *'; }
      case 'array': return this.cname(t.of) + ' *';
      case 'func': return 'code *';
      case 'struct': this.ref(t); return t.complete && t.size ? t.name : 'undefined';
      case 'enum': this.ref(t); return t.name;
      case 'typedef': { const u = strip(t); if (u.k === 'ptr' && strip(u.to).k === 'struct' && !(strip(u.to) as any).complete) return 'void *'; this.ref(t); return u.k === 'void' || u.k === 'func' || u.k === 'struct' ? this.cname(u) : t.name; }
    }
  }
  /** The type of a value whose place is written in the state: the same as `cname`. */
  value(t: CType): string {
    const to = (x: string) => `<type name="" size="${this.db.abi.ptr}" metatype="ptr">${x}</type>`, code = '<typeref name="code"/>'; switch (t.k) {
      case 'ptr': { const u = strip(t.to); return to(u.k === 'func' ? code : u.k === 'struct' && !u.complete ? '<void/>' : this.value(t.to)); } case 'array': return to(this.value(t.of)); case 'func': return to(code);
      case 'typedef': { const u = strip(t); return u.k === 'ptr' || u.k === 'array' || u.k === 'func' ? this.value(u) : this.ref(t); } default: return this.ref(t);
    }
  }
  #codeDepth = 0;
  /** “code” type with its prototype: a call through this pointer (JNI table, vtable) receives typed parameters. */
  #code(f: FuncType): string {
    if (this.#codeDepth > 1) return '<typeref name="code"/>';
    this.#codeDepth++;
    try {
      const ps = f.params.map((p) => `<param${p.name ? ` name="${X(p.name)}"` : ''} typelock="true" namelock="${p.name ? 'true' : 'false'}"><addr/>${this.ref(p.type)}</param>`).join('');
      const body = `<prototype model="default"${f.variadic ? ' dotdotdot="true"' : ''}${!f.params.length && !f.variadic ? ' voidlock="true"' : ''}><returnsym typelock="true"><addr/>${this.ref(f.ret)}</returnsym><internallist>${ps}</internallist></prototype>`;
      // The engine accepts only one definition per “code” type: one name per distinct prototype
      let hsh = 0x811c9dc5;
      for (let k = 0; k < body.length; k++) hsh = Math.imul(hsh ^ body.charCodeAt(k), 0x01000193) >>> 0;
      const name = `fn_${hsh.toString(16).padStart(8, '0')}`;
      if (!this.#done.has('C' + name)) { this.#done.add('C' + name); this.#defs.push(`<type name="${name}" size="1" metatype="code">${body}</type>`); }
      // A “code” type with a prototype has a variable length for the engine: the reference specifies the size
      return `<typeref name="${name}" size="1"/>`;
    } finally { this.#codeDepth--; }
  }
  #struct(t: Extract<CType, { k: 'struct' }>): string {
    if (!t.complete || !t.size) return '<typeref name="undefined"/>';
    const key = 'S' + t.name;
    if (!this.#done.has(key)) {
      this.#done.add(key);
      const meta = t.union ? 'union' : 'struct';
      this.#stubs.push(`<type name="${X(t.name)}" size="0" metatype="${meta}"/>`);
      let fields = '', end = -1;
      for (const f of t.fields) {
        if (!t.union && f.off < end) continue; // overlapping bit fields
        const sz = this.db.size(f.type);
        if (!sz || f.off + sz > t.size) continue;
        fields += `<field name="${X(f.name || `field_${f.off.toString(16)}`)}" offset="${f.off}">${this.ref(f.type)}</field>`;
        end = f.off + sz;
      }
      this.#defs.push(`<type name="${X(t.name)}" size="${t.size}" metatype="${meta}">${fields}</type>`);
    }
    return `<typeref name="${X(t.name)}"/>`;
  }
  #enum(t: Extract<CType, { k: 'enum' }>): string {
    const key = 'E' + t.name;
    if (!this.#done.has(key)) {
      this.#done.add(key);
      const seen = new Set<string>();
      const vals = t.values.filter(([, v]) => { const k = BigInt.asUintN(t.size * 8, v).toString(); if (seen.has(k)) return false; seen.add(k); return true; });
      this.#defs.push(`<type name="${X(t.name)}" size="${t.size}" metatype="${t.signed ? 'int' : 'uint'}" enum="true">${vals.map(([n, v]) => `<val name="${X(n)}" value="${v}"/>`).join('')}</type>`);
    }
    return `<typeref name="${X(t.name)}"/>`;
  }
  group(): string {
    const { abi } = this.db;
    return `<typegrp intsize="${abi.ptr === 2 ? 2 : 4}" longsize="${abi.long}" structalign="${abi.ptr}" enumsize="4" enumsigned="false">${this.#stubs.join('')}${this.#defs.join('')}</typegrp>`;
  }
}

/** Unique internal name (the console only accepts simple identifiers); the real name goes through “label”. */
export const fnAlias = (a: bigint) => 'F' + a.toString(16);
export const dataAlias = (a: bigint) => 'D' + a.toString(16);
const ident = (s: string, i: number) => { const n = s.replace(/\W/g, '_'); return /^[A-Za-z_]/.test(n) && !KEYWORDS.has(n) ? n : 'p_' + (n || i); };
const KEYWORDS = new Set('typedef extern static auto register const restrict volatile inline struct union enum void int char short long float double bool code unsigned signed'.split(' '));
/** Conventions a declaration may name, by the compilers that have several of them. */
const MODELS = new Set(['__cdecl', '__stdcall', '__fastcall', '__thiscall']);
export function protoLine(alias: string, f: FuncType, w: TypeWriter, models = false, model?: string): string {
  const used = new Set<string>();
  const ps = f.params.map((p, i) => { let n = ident(p.name, i); while (used.has(n)) n += '_'; used.add(n); return `${w.cname(p.type)} ${n}`; });
  if (f.variadic) ps.push('...');
  // (the engine reads the convention before the type only: behind the star of a pointer it is an error)
  return `parse line extern ${model ? model + ' ' : models && f.cc && MODELS.has(f.cc) ? f.cc + ' ' : ''}${w.cname(f.ret)} ${alias}(${ps.join(', ') || 'void'});`;
}

export function buildState(i: StateInput): { xml: string; cmds: string[] } {
  const w = new TypeWriter(i.types), sp = i.codeSpace;
  const cmds: string[] = [];
  const at = (a: bigint) => `<addr space="${sp}" offset="${h(a)}"/>`;
  const syms: string[] = [];
  const seen = new Set<string>();
  const overrides = (f: StateFn): string => {
    const g = (i.forceGoto ?? []).filter((x) => x.fn === f.addr), n = (i.indirect ?? []).filter((x) => x.fn === f.addr), tl = (i.tails ?? []).filter((x) => x.fn === f.addr);
    if (!g.length && !n.length && !tl.length) return '';
    return '<override>' + g.map((x) => `<forcegoto>${at(x.from)}${at(x.to)}</forcegoto>`).join('') + n.map((x) => `<indirectoverride>${at(x.call)}${at(x.target)}</indirectoverride>`).join('') + tl.map((x) => `<flow type="${x.branch ? 'branch' : x.ret ? 'return' : 'callreturn'}">${at(x.at)}</flow>`).join('') + '</override>';
  };
  const tables = (f: StateFn): string => {
    const l = (i.tables ?? []).filter((x) => x.fn === f.addr && x.targets.length);
    return l.length ? `<jumptablelist>${l.map((x) => `<jumptable>${at(x.at)}<basicoverride>${[...new Set(x.targets)].map((t) => `<dest space="${sp}" offset="${h(t)}"/>`).join('')}</basicoverride></jumptable>`).join('')}</jumptablelist>` : '';
  };
  /** A function whose values have places of their own: symbols for its arguments, in its scope, and the place of its result. */
  const placed = (f: StateFn, id: string): string => {
    const { params, ret } = f.layout!, used = new Set<string>(), before = h(BigInt.asUintN(8 * (i.pointer ?? 8), f.addr - 1n)), name = (n: string, k: number) => { let x = ident(n, k); while (used.has(x)) x += '_'; used.add(x); return x; };
    // (a register holds its argument at the very start of the function only)
    const l = params.map((p, k) => `<mapsym><symbol name="${name(p.name, k)}" typelock="true" namelock="true" cat="0" index="${k}">${w.value(p.type)}</symbol>${p.at}<rangelist>${p.stack ? '' : `<range space="${sp}" first="${before}" last="${before}"/>`}</rangelist></mapsym>`).join('');
    return `<localdb lock="false" main="stack"><scope name="${fnAlias(f.addr)}" id="${id}"><parent id="0x0"/><rangelist/><symbollist>${l}</symbollist></scope></localdb><prototype model="${f.model ?? 'default'}" modellock="true"${f.proto?.variadic ? ' dotdotdot="true"' : ''}${params.length ? '' : ' voidlock="true"'}${f.noreturn ? ' extrapop="unknown" noreturn="true"' : ''}><returnsym typelock="true">${ret ? ret.at + w.value(ret.type) : '<addr/><void/>'}</returnsym></prototype>`;
  };
  for (const f of i.funcs) {
    const k = f.addr.toString();
    if (seen.has(k)) continue;
    seen.add(k);
    const id = h(0x1000 + seen.size), proto = f.stand !== undefined ? `<prototype model="default"${f.stand ? '' : ' inline="true"'}><returnsym><addr/><void/></returnsym>${f.stand ? `<inject>${X(f.stand)}</inject>` : ''}</prototype>` : f.layout ? placed(f, id) : f.noreturn || f.model || f.pops !== undefined ? `<prototype model="${f.model ?? 'default'}"${f.model ? ' modellock="true"' : ''}${f.noreturn ? ' extrapop="unknown" noreturn="true"' : f.pops !== undefined ? ` extrapop="${f.pops}"` : ''}><returnsym><addr/><void/></returnsym></prototype>` : '';
    syms.push(`<mapsym><function id="${id}" name="${fnAlias(f.addr)}" label="${X(f.name)}" size="1"${f.nocode ? ' nocode="true"' : ''}>${at(f.addr)}${overrides(f)}${proto}${tables(f)}</function>${at(f.addr)}<rangelist/></mapsym>`);
    if (f.proto && !f.layout && f.stand === undefined) cmds.push(protoLine(fnAlias(f.addr), f.proto, w, i.models, f.model));
  }
  for (const e of i.externals) {
    const k = e.slot.toString();
    if (seen.has(k)) continue;
    seen.add(k);
    syms.push(`<mapsym><externrefsymbol name="X${e.slot.toString(16)}" label="${X(e.name)}">${at(e.target)}</externrefsymbol>${at(e.slot)}<rangelist/></mapsym>`);
  }
  for (const d of i.data) {
    if (d.space && d.space !== sp) { if (i.types.size(d.type)) syms.push(`<mapsym><symbol name="${dataAlias(d.addr)}${d.space}" label="${X(d.name)}" typelock="true" namelock="true" cat="-1">${w.ref(d.type)}</symbol><addr space="${d.space}" offset="${h(d.addr)}"/><rangelist/></mapsym>`); continue; }
    const k = d.addr.toString();
    if (seen.has(k) || !i.types.size(d.type)) continue;
    seen.add(k);
    syms.push(`<mapsym><symbol name="${dataAlias(d.addr)}" label="${X(d.name)}" typelock="true" namelock="true"${d.readonly ? ' readonly="true"' : ''} cat="-1">${w.ref(d.type)}</symbol>${at(d.addr)}<rangelist/></mapsym>`);
  }
  const hole = (r: { start: bigint; end: bigint; space?: string }, p: string) => `<hole space="${r.space ?? sp}" first="${h(r.start)}" last="${h(r.end - 1n)}" ${p}="true"/>`;
  const holes = i.readonly.map((r) => hole(r, 'readonly')).join('') + (i.volatile ?? []).map((r) => hole(r, 'volatile')).join('');
  const ctx = (i.context ?? []).map((c) => `<context_pointset space="${sp}" offset="${h(c.addr)}">${Object.entries(c.vars).map(([n, v]) => `<set name="${n}" val="${v}"/>`).join('')}</context_pointset>`).join('');
  const trk = (i.tracked ?? []).filter((c) => c.regs.length).map((c) => `<tracked_pointset space="${sp}" offset="${h(c.addr)}">${c.regs.map((r) => `<set name="${r.name}" val="${h(r.val)}"/>`).join('')}</tracked_pointset>`).join('');
  // The engine only prints this type of comment inside a function
  const com = (i.comments ?? []).map((c) => `<comment type="user2">${at(c.fn)}${at(c.addr)}<text>${X(c.text)}</text></comment>`).join('');
  const xml = `<raw_savefile name="/img.bin" target="${engineArchId(i.lang)}" adjustvma="0x0">${coreTypes(i.types)}<save_state loadersymbols="false">` +
    w.group() +
    `<db scopeidbyname="false"><scope name="" id="0x0"><symbollist>${holes}${syms.join('')}</symbollist></scope></db>` +
    (ctx || trk ? `<context_points>${ctx}${trk}</context_points>` : '') +
    (com ? `<commentdb>${com}</commentdb>` : '') +
    '</save_state></raw_savefile>';
  return { xml, cmds };
}
