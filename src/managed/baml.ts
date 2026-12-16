// WPF documents: BAML (the compiled form of a XAML page, window or dictionary) written back as XAML.
// Record layouts and fixed identifiers follow dotnet/wpf (MIT): BamlRecords.cs, Baml2006Reader.cs, KnownTypes.cs.
import { ATTACHED, BASES, COLORS, ENUM_OF, ENUMS, PROPERTIES, SYSTEM, TYPES } from './bamlnames.ts';
import { plural } from '../util/cut.ts';

const PRES = 'http://schemas.microsoft.com/winfx/2006/xaml/presentation', XAML = 'http://schemas.microsoft.com/winfx/2006/xaml', OPTIONS = `${PRES}/options`;

export interface BamlLink { name?: string; events: [string, string][] }
export interface BamlOpts {
  /** Base class of a type defined in the same assembly (full names). */
  baseOf?: (full: string) => string | undefined;
  /** Is this property of a type of the assembly only meant for other elements (static Get/Set, no instance property)? */
  attached?: (owner: string, name: string) => boolean;
  /** What the generated Connect method of the class does with each connection number. */
  connect?: (cls: string) => Map<number, BamlLink>;
}
export interface BamlDoc {
  version: string; xaml: string; root: string; cls?: string; elements: number;
  named: { name: string; type: string }[]; handlers: { element: string; event: string; handler: string }[];
  bindings: { element: string; property: string; path: string }[]; resources: { kind: string; key: string; property: string }[];
  keys: string[]; sources: string[]; assemblies: string[]; problems: string[];
}
interface T { name: string; ns?: string; asm?: number; known: number }
interface P { owner: T; name: string }
interface Key { text?: string; type?: T; el?: El; at: number; shared?: boolean; statics: Stat[] }
type Stat = { el: El } | { text: string };
interface El { t: T; /** The collection already held by the property: not written in the source. */ got?: boolean; attrs: { p?: P; name?: string; v: V }[]; kids: (El | Prop | V)[]; args?: (El | V)[]; key?: Key; conn?: number; ns: [string, string][]; deferred?: { keys: Key[]; start: number; map: Map<number, Key> }; keyOf?: Key; outer?: El }
interface Prop { p: P; kids: (El | V)[] }
/** A value: plain text, or the inside of a markup extension. */
type V = { s: string } | { ext: string };
const isEl = (k: El | Prop | V): k is El => 't' in k, isProp = (k: El | Prop | V): k is Prop => 'p' in k && 'kids' in k;
const known = (n: string): T => ({ name: n, known: TYPES.indexOf(n) });
const full = (t: T) => (t.ns ? `${t.ns}.${t.name}` : t.name);

const SYS = new Set('Boolean Byte Char DateTime Decimal Double Guid Int16 Int32 Int64 Object SByte Single String TimeSpan UInt16 UInt32 UInt64 Uri Type'.split(' '));
const LANG: Record<string, string> = { StaticExtension: 'Static', TypeExtension: 'Type', NullExtension: 'Null', ArrayExtension: 'Array', ReferenceExtension: 'Reference' };
/** Extensions whose short form is written between braces even without the usual suffix. */
const EXT = /Extension$|^(?:Binding|TemplateBinding|RelativeSource|ComponentResourceKey|DynamicResource|StaticResource)$/;
/** Types that only carry properties set on other elements, when the hierarchy cannot tell. */
const CARRIER = /(?:Helper|Assist|Service|Attach|AttachedProperties|Properties|Behaviors?|Options|Extensions?|Manager|Navigation|Validation|Element)$/;

class Reader {
  p = 0;
  readonly b: Buffer;
  constructor(b: Buffer) { this.b = b; }
  need(n: number) { if (this.p + n > this.b.length) throw new Error(`document cut short at 0x${this.p.toString(16)}`); }
  u8() { this.need(1); return this.b[this.p++]; }
  i16() { this.need(2); const v = this.b.readInt16LE(this.p); this.p += 2; return v; }
  i32() { this.need(4); const v = this.b.readInt32LE(this.p); this.p += 4; return v; }
  f64() { this.need(8); const v = this.b.readDoubleLE(this.p); this.p += 8; return v; }
  len7() { let v = 0, s = 0; for (let i = 0; i < 5; i++) { const x = this.u8(); v |= (x & 0x7f) << s; if (!(x & 0x80)) return v >>> 0; s += 7; } throw new Error(`unreadable length at 0x${this.p.toString(16)}`); }
  str() { const n = this.len7(); this.need(n); const s = this.b.toString('utf8', this.p, this.p + n); this.p += n; return s; }
  /** Compact number of WPF's collections and geometries. */
  num(): number { const k = this.u8(); switch (k) { case 1: return 0; case 2: return 1; case 3: return -1; case 4: return this.i32() / 1e6; case 5: return this.f64(); default: throw new Error(`number of unknown kind ${k}`); } }
}
const nb = (v: number) => String(Object.is(v, -0) ? 0 : Number(v.toPrecision(15)));

/** Geometry written by XamlPathDataSerializer, in the mini-language of XAML. */
function geometry(r: Reader, end: number): string {
  const out: string[] = []; let closed = false, open = false;
  const pt = (f: number) => `${nb(f & 0x40 ? r.i32() / 1e6 : r.num())},${nb(f & 0x80 ? r.i32() / 1e6 : r.num())}`, pair = () => `${nb(r.num())},${nb(r.num())}`;
  const list = (c: string) => { const n = r.i32(); if (n < 0 || n > end - r.p) throw new Error('impossible number of points'); out.push(c + Array.from({ length: n }, pair).join(' ')); };
  for (;;) {
    const f = r.u8();
    switch (f & 15) {
      case 0: if (open && closed) out.push('z'); out.push(`M${pt(f)}`); closed = !!(f & 0x20); open = true; break;
      case 1: out.push(`L${pt(f)}`); break;
      case 2: out.push(`Q${pt(f)} ${pair()}`); break;
      case 3: out.push(`C${pt(f)} ${pair()} ${pair()}`); break;
      case 4: list('L'); break;
      case 5: list('Q'); break;
      case 6: list('C'); break;
      case 7: { const to = pt(f), k = r.u8(), size = pair(), rot = nb(r.num()); out.push(`A${size} ${rot} ${k & 15 ? 1 : 0} ${k & 0xf0 ? 1 : 0} ${to}`); break; }
      case 8: if (open && closed) out.push('z'); return out.join(' ');
      case 9: if (f & 0x10) out.push('F1'); break;
      default: throw new Error(`unknown geometry operation ${f & 15}`);
    }
  }
}

/** System colour, font or parameter named by a negative number. */
function systemName(id: number): string | null {
  const at = (n: string) => SYSTEM.indexOf(n), xs = at('InternalSystemColorsExtendedStart'), xe = at('InternalSystemColorsExtendedEnd'), n = at('InternalSystemThemeStylesEnd');
  let key = true, k = id;
  if (id > n && id < 2 * n) { k = id - n; key = false; } else if (id > 2 * n && id < 2 * n + (xe - xs)) k = id - 2 * n + xs; else if (id > 2 * n + (xe - xs) && id < 2 * n + 2 * (xe - xs)) { k = id - 2 * n - (xe - xs) + xs; key = false; }
  const name = SYSTEM[k];
  if (!name || name.startsWith('Internal')) return null;
  const cls = k < at('InternalSystemColorsEnd') || k > xs ? 'SystemColors' : k < at('InternalSystemFontsEnd') ? 'SystemFonts' : k < at('InternalSystemParametersEnd') ? 'SystemParameters' : name === 'MenuItemSeparatorStyle' ? 'MenuItem' : name === 'StatusBarSeparatorStyle' ? 'StatusBar' : name.startsWith('GridView') ? 'GridView' : 'ToolBar';
  return `${cls}.${/^(?:MenuItem|StatusBar|ToolBar)$/.test(cls) ? name.slice(cls.length) : name}${key ? 'Key' : ''}`;
}

export const isBaml = (b: Uint8Array): boolean => b.length > 28 && Buffer.from(b.buffer, b.byteOffset, 16).toString('latin1') === '\x0c\0\0\0M\0S\0B\0A\0M\0L\0';

export function baml(b: Buffer, o: BamlOpts = {}): BamlDoc {
  if (!isBaml(b)) throw new Error('not a BAML document (MSBAML header missing)');
  const r = new Reader(b), problems = new Map<string, number>(), bad = (s: string) => problems.set(s, (problems.get(s) ?? 0) + 1);
  r.p = 16; const ver = [r.i16(), r.i16()]; r.p = 28;
  if (ver[0] !== 0 || ver[1] !== 96) bad(`format version ${ver.join('.')}: only 0.96 is known, the reading may be wrong`);

  const asms = new Map<number, string>(), types = new Map<number, T>(), attrs = new Map<number, P>(), strings = new Map<number, string>(), maps: { uri: string; ns: string; asm: number }[] = [], uris = new Map<string, number[]>();
  const typ = (id: number): T => { if (id < 0) { const n = TYPES[-id]; if (!n) { bad(`fixed type ${-id} unknown`); return { name: `type${-id}`, known: 0 }; } return { name: n, known: -id }; } const t = types.get(id); if (t) return t; bad(`type #${id} used before its declaration`); return { name: `type${id}`, known: 0 }; };
  const prop = (id: number): P => { if (id < 0) { const n = PROPERTIES[-id], i = n?.indexOf('_') ?? -1; if (i < 0) { bad(`fixed property ${-id} unknown`); return { owner: { name: '', known: 0 }, name: `property${-id}` }; } return { owner: known(n.slice(0, i)), name: n.slice(i + 1) }; } const a = attrs.get(id); if (a) return a; bad(`property #${id} used before its declaration`); return { owner: { name: '', known: 0 }, name: `property${id}` }; };
  const str = (id: number): string => { if (id === -1) return 'Name'; if (id === -2) return 'Uid'; const s = strings.get(id); if (s !== undefined) return s; bad(`text #${id} used before its declaration`); return `#text${id}`; };

  // ── stream → tree ──
  const root: El = { t: { name: '', known: 0 }, attrs: [], kids: [], ns: [] };
  const stack: (El | Prop)[] = [root]; let lastKey: Key | null = null, elements = 0, ended = false;
  const top = () => stack[stack.length - 1], el = (): El => { for (let i = stack.length - 1; i >= 0; i--) if (isEl(stack[i])) return stack[i] as El; return root; };
  const add = (k: El | V) => { const c = top(); if (isEl(c) && argsOf.has(c)) (c.args ??= []).push(k); else c.kids.push(k); };
  const argsOf = new Set<El>(), extra: { el: El; done: () => void }[] = [];
  const attr = (p: P | undefined, v: V, name?: string) => el().attrs.push({ p, v, name });
  const ext = (name: string, inner = '') => ({ ext: inner ? `${name} ${inner}` : name });
  const staticOf = (id: number) => (id < 0 ? systemName(-id) ?? (bad(`system resource ${-id} unknown`), `system resource ${-id}`) : `${mark(prop(id).owner)}.${prop(id).name}`);
  // Types written inside braces get their prefix at the end: placeholder for now
  const held: T[] = [], mark = (t: T) => { held.push(t); return `\u0001${held.length - 1}\u0002`; };
  const statics = (n: number): V => { for (let i = stack.length - 1; i >= 0; i--) { let e: El | undefined = isEl(stack[i]) ? (stack[i] as El) : undefined; for (; e; e = undefined) { const s = e.keyOf?.statics[n]; if (s) return 'el' in s ? inline(s.el) ?? { s: '' } : { ext: s.text }; } } bad(`shared static resource ${n} not found`); return { ext: `StaticResource #${n}` }; };
  const keyTag = (k: Key) => { const c = el(); if (c.deferred && c.deferred.start < 0) { c.deferred.keys.push(k); c.deferred.map.set(k.at, k); } else c.key = k; lastKey = k; };

  /** A nested element as the inside of a brace expression, when it can be written that way. */
  function inline(e: El): V | null {
    const n = e.t.name.replace(/Extension$/, '');
    if (e.ns.length || e.key || e.conn !== undefined) return null;
    const parts: string[] = [], val = (v: El | V): string | null => { if (isEl(v)) { const k = inline(v); return k && 'ext' in k ? `{${k.ext}}` : null; } if ('ext' in v) return `{${v.ext}}`; return /[,={}'"\s]|^$/.test(v.s) ? `'${v.s.startsWith('{') ? '{}' : ''}${v.s.replace(/([\\'])/g, '\\$1')}'` : v.s; };
    const bare = (v: El | V): string | null => (!isEl(v) && 's' in v && !/[,={}"]/.test(v.s) ? v.s : val(v));
    for (const a of e.args ?? []) { const s = bare(a); if (s === null) return null; parts.push(s); }
    for (const a of e.attrs) { const s = val(a.v); if (s === null) return null; const p = a.p ? a.p.name : a.name!; parts.push(p === 'Path' && e.t.name === 'Binding' && !parts.length ? bare(a.v)! : `${p}=${s}`); }
    for (const k of e.kids) { if (!isProp(k)) { if (isEl(k)) return null; if ('s' in k && !k.s.trim()) continue; const s = bare(k); if (s === null) return null; parts.unshift(s); continue; } if (k.kids.length !== 1) return null; const s = val(k.kids[0]); if (s === null) return null; parts.push(`${k.p.name}=${s}`); }
    const tag = LANG[e.t.name] ? `x:${LANG[e.t.name]}` : e.t.known ? n : mark({ ...e.t, name: n });
    return { ext: parts.length ? `${tag} ${parts.join(', ')}` : tag };
  }
  const binary = (p: P, conv: number, n: number): V => {
    const end = r.p + n, kind = TYPES[conv] ?? String(conv);
    try {
      switch (kind) {
        case 'BooleanConverter': return { s: r.u8() ? 'True' : 'False' };
        case 'EnumConverter': {
          let v = 0; for (let i = n - 1; i >= 0; i--) v = v * 256 + b[r.p + i];
          let q = p; if (p.name === 'Value') { const s = el().attrs.find((a) => a.p?.name === 'Property'); if (s && 's' in s.v) { const t = s.v.s.replace(/[\u0001\u0002]/g, ' ').split('.'); q = { owner: held[Number(t[0].trim())] ?? { name: '', known: 0 }, name: t.at(-1)! }; } }
          const e = ENUMS.get(ENUM_OF.get(`${q.owner.name}.${q.name}`) ?? ENUM_OF.get(q.name) ?? '');
          if (e?.has(v)) return { s: e.get(v)! };
          bad(`enumeration value of “${q.owner.name}.${q.name}” left as a number`); return { s: String(v) };
        }
        case 'XamlBrushSerializer': { const k = r.u8(); if (k === 1) { const c = b.readUInt32LE(r.p).toString(16).toUpperCase().padStart(8, '0'); return { s: COLORS.get(c) ?? `#${c}` }; } if (k === 2) return { s: r.str() }; break; }
        case 'StringConverter': return { s: r.str() };
        case 'XamlPathDataSerializer': return { s: geometry(r, end) };
        case 'XamlPointCollectionSerializer': case 'XamlPoint3DCollectionSerializer': case 'XamlVector3DCollectionSerializer': { const c = r.i32(), d = kind === 'XamlPointCollectionSerializer' ? 2 : 3; if (c < 0 || c > n) break; return { s: Array.from({ length: c }, () => Array.from({ length: d }, () => nb(r.num())).join(',')).join(' ') }; }
        case 'XamlInt32CollectionSerializer': { const k = r.u8(), c = r.i32(), l: number[] = []; if (c < 0 || (k !== 1 && c > n)) break; if (k === 1) { const f = r.i32(); for (let i = 0; i < Math.min(c, 1 << 20); i++) l.push(f + i); } else for (let i = 0; i < c; i++) { if (k === 2) l.push(r.u8()); else if (k === 3) l.push(b.readUInt16LE((r.p += 2) - 2)); else l.push(r.i32()); } return { s: l.join(' ') }; }
        case 'UnknownElement': case 'DependencyPropertyConverter': { const t = n === 2 ? prop(r.i16()) : { owner: typ(r.i16()), name: r.str() }; return { s: t.owner.name ? `${mark(t.owner)}.${t.name}` : t.name }; }
      }
    } catch (e: any) { bad(`value of “${p.name}” (${kind}): ${e.message}`); }
    bad(`value stored in binary by ${kind}, shown in hexadecimal`);
    return { s: `0x${b.toString('hex', end - n, end)}` };
  };
  const push = (e: El) => { const c = el(); e.outer = c === root ? undefined : c; e.keyOf = undefined; stack.push(e); elements++; };
  const closeTo = (want: 'el' | 'prop') => { const c = top(); if (c === root || isEl(c) !== (want === 'el')) { bad('element or property closed without having been opened'); return null; } stack.pop(); return c; };
  try {
    while (r.p < b.length && !ended) {
      const at = r.p, k = r.u8();
      const sized = (k >= 5 && k <= 6) || (k >= 15 && k <= 25) || (k >= 27 && k <= 32) || k === 36 || k === 38 || k === 51 || k === 52;
      let end = 0; if (sized) { const p = r.p; end = p + r.len7(); if (end > b.length || end < r.p) throw new Error(`record ${k} at 0x${at.toString(16)} longer than the document`); }
      switch (k) {
        case 1: r.p += 6; break;
        case 2: ended = true; break;
        case 3: {
          const t = typ(r.i16()), fl = r.u8();
          const e: El = { t, attrs: [], kids: [], ns: [], got: !!(fl & 2) }, c = el();
          if (c.deferred) { if (c.deferred.start < 0) c.deferred.start = at; const q = c.deferred.map.get(at - c.deferred.start); if (q) e.keyOf = e.key = q; else bad('element of a dictionary without its key'); }
          add(e); const q = e.keyOf; push(e); e.keyOf = q; break;
        }
        case 47: { const t = typ(r.i16()); const name = r.str(); const e: El = { t, attrs: [{ name: 'x:Name', v: { s: name } }], kids: [], ns: [] }; add(e); push(e); break; }
        case 4: closeTo('el'); break;
        case 5: { const p = prop(r.i16()); attr(p, { s: r.str() }); break; }
        case 6: { const p = prop(r.i16()), conv = r.i16() & ~0x4000; attr(p, binary(p, conv, end - r.p)); break; }
        case 7: case 9: case 11: case 13: { const q: Prop = { p: prop(r.i16()), kids: [] }; const c = top(); if (!isEl(c)) bad('property opened inside another property'); else c.kids.push(q as any); stack.push(q); break; }
        case 8: case 10: case 12: case 14: closeTo('prop'); break;
        case 15: case 16: add({ s: r.str() }); break;
        case 17: { add({ s: r.str() }); r.i16(); break; }
        case 18: { const p = prop(r.i16()); attr(p, { s: r.str() }); break; }
        case 20: { const pre = r.str(), uri = r.str(), n = r.i16(), l: number[] = []; for (let i = 0; i < n; i++) l.push(r.i16()); el().ns.push([pre, uri]); if (l.length) uris.set(uri, [...(uris.get(uri) ?? []), ...l]); break; }
        case 25: { const v = r.str(), n = str(r.i16()); if (n === 'Key' && !lastKeyUsed(el())) el().key = { text: v, at: -1, statics: [] }; else attr(undefined, { s: v }, `x:${n}`); break; }
        case 26: break;
        case 27: maps.push({ uri: r.str(), ns: r.str(), asm: r.i16() }); break;
        case 28: { const id = r.i16(); asms.set(id, r.str()); break; }
        case 29: case 30: { const id = r.i16(), a = r.i16() & 0xfff, n = r.str(), i = n.lastIndexOf('.'); types.set(id, { name: n.slice(i + 1), ns: i > 0 ? n.slice(0, i) : '', asm: a, known: 0 }); break; }
        case 31: { const id = r.i16(), t = typ(r.i16()); r.u8(); attrs.set(id, { owner: t, name: r.str() }); break; }
        case 32: { const id = r.i16(); strings.set(id, r.str()); break; }
        case 33: { const p = prop(r.i16()); attr(p, { s: str(r.i16()) }); break; }
        case 34: { const p = prop(r.i16()); attr(p, ext('x:Type', mark(typ(r.i16())))); break; }
        case 35: {
          const p = prop(r.i16()), e = r.i16(), v = r.i16(), id = e & 0xfff, name = TYPES[id] ?? `type${id}`;
          const inner = e & 0x2000 ? `{x:Static ${staticOf(v)}}` : e & 0x4000 ? `{x:Type ${mark(typ(v))}}` : name === 'TemplateBindingExtension' ? (() => { const q = prop(v); return `${mark(q.owner)}.${q.name}`; })() : name === 'StaticExtension' ? staticOf(v) : name === 'TypeExtension' ? mark(typ(v)) : str(v);
          attr(p, ext(LANG[name] ? `x:${LANG[name]}` : name.replace(/Extension$/, ''), inner)); break;
        }
        case 36: { const p = prop(r.i16()); attr(p, { s: r.str() }); r.i16(); break; }
        case 37: r.i32(); el().deferred = { keys: [], start: -1, map: new Map() }; break;
        case 38: { const s = str(r.i16()), at2 = r.i32(), sh = r.u8(), set = r.u8(); keyTag({ text: s, at: at2, statics: [], ...(set ? { shared: !!sh } : {}) }); break; }
        case 39: { const t = typ(r.i16()); r.u8(); const at2 = r.i32(), sh = r.u8(), set = r.u8(); keyTag({ type: t, at: at2, statics: [], ...(set ? { shared: !!sh } : {}) }); break; }
        case 40: { const t = typ(r.i16()); r.u8(); const at2 = r.i32(), sh = r.u8(), set = r.u8(); const e: El = { t, attrs: [], kids: [], ns: [] }, q: Key = { el: e, at: at2, statics: [], ...(set ? { shared: !!sh } : {}) }; keyTag(q); extra.push({ el: e, done: () => {} }); stack.push(e); break; }
        case 41: case 49: { const c = closeTo('el'); if (c) extra.pop(); break; }
        case 42: argsOf.add(el()); break;
        case 43: argsOf.delete(el()); break;
        case 44: add(ext('x:Type', mark(typ(r.i16())))); break;
        case 45: el().conn = r.i32(); break;
        case 46: r.i16(); break;
        case 48: { const t = typ(r.i16()); r.u8(); const e: El = { t, attrs: [], kids: [], ns: [] }; if (lastKey) (lastKey as Key).statics.push({ el: e }); extra.push({ el: e, done: () => {} }); stack.push(e); break; }
        case 50: add(statics(r.i16())); break;
        case 51: add({ s: str(r.i16()) }); break;
        case 52: { const v = r.str(), n = str(r.i16()); attr(undefined, { s: v }, `po:${n}`); break; }
        case 53: r.p += 8; break;
        case 54: r.p += 4; break;
        case 55: { const f = r.u8(), id = r.i16(), s = f & 1 ? `{x:Type ${mark(typ(id))}}` : f & 2 ? `{x:Static ${staticOf(id)}}` : str(id); if (lastKey) (lastKey as Key).statics.push({ text: `StaticResource ${s}` }); break; }
        case 56: { const p = prop(r.i16()); attr(p, statics(r.i16())); break; }
        case 19: case 21: case 22: case 23: case 24: bad(`record ${k}, never written by WPF, skipped`); break;
        default: throw new Error(`unknown record ${k} at 0x${at.toString(16)}`);
      }
      if (sized) { if (r.p > end) bad(`record ${k} at 0x${at.toString(16)} longer than announced`); r.p = end; }
    }
    if (!ended) bad('end of document missing');
    else if (r.p < b.length) bad(`${plural(b.length - r.p, 'byte')} after the end of the document`);
    if (stack.length > 1) bad(`${plural(stack.length - 1, 'element or property', 'elements or properties')} left open`);
  } catch (e: any) { bad(`${e.message}: what follows could not be read`); }
  function lastKeyUsed(e: El) { return !!e.key; }

  // ── tree → XAML ──
  const doc = root.kids.find(isEl) as El | undefined;
  if (!doc) throw new Error([...problems.keys()][0] ?? 'empty document');
  const out: BamlDoc = { version: ver.join('.'), xaml: '', root: '', elements, named: [], handlers: [], bindings: [], resources: [], keys: [], sources: [], assemblies: [...asms.values()].map((a) => a.split(',')[0]), problems: [] };
  const added = new Map<string, string>(), scopes: [string, string][][] = [];
  const asmName = (t: T) => (t.asm === undefined ? '' : (asms.get(t.asm) ?? '').split(',')[0]);
  const uriPrefix = (uri: string): string | null => { const hid = new Set<string>(); for (let i = scopes.length - 1; i >= 0; i--) for (const [p, u] of scopes[i]) { if (hid.has(p)) continue; hid.add(p); if (u === uri) return p; } return null; };
  const synth = (uri: string, want: string) => { const got = uriPrefix(uri) ?? added.get(uri); if (got !== undefined && got !== null) return got; let p = want, n = 1; const taken = new Set([...scopes.flat().map((s) => s[0]), ...added.values()]); while (taken.has(p)) p = `${want}${++n}`; added.set(uri, p); return p; };
  const q = (pre: string, n: string) => (pre ? `${pre}:${n}` : n);
  function tag(t: T): string {
    const n = t.name.replace(/\+/g, '.');
    if (t.ns === undefined) {
      if (LANG[t.name]) return q(synth(XAML, 'x'), LANG[t.name] === 'Array' ? 'Array' : LANG[t.name]);
      if (SYS.has(t.name)) return q(synth('clr-namespace:System;assembly=mscorlib', 'sys'), n);
      return q(uriPrefix(PRES) ?? uriPrefix('http://schemas.microsoft.com/netfx/2009/xaml/presentation') ?? uriPrefix('http://schemas.microsoft.com/netfx/2007/xaml/presentation') ?? synth(PRES, ''), t.known && EXT.test(n) ? n.replace(/Extension$/, '') : n);
    }
    const a = asmName(t), hid = new Set<string>(); let loose: string | null = null;
    for (let i = scopes.length - 1; i >= 0; i--) for (const [p, u] of scopes[i]) {
      if (hid.has(p)) continue; hid.add(p);
      const m = /^clr-namespace:([^;]*)(?:;assembly=(.*))?$/.exec(u);
      if (m ? m[1] === t.ns && (!m[2] || !a || m[2].toLowerCase() === a.toLowerCase()) : maps.some((x) => x.uri === u && x.ns === t.ns && (t.asm === undefined || x.asm === t.asm))) return q(p, n);
      if (!m && loose === null && t.asm !== undefined && uris.get(u)?.includes(t.asm) && (u !== PRES || /^(?:PresentationFramework|PresentationCore|WindowsBase|System\.Xaml|UIAutomation)/i.test(a))) loose = p;
    }
    if (loose !== null) return q(loose, n);
    if (/^(?:PresentationFramework|PresentationCore|WindowsBase)(?:\.|$)/i.test(a) && /^System\.Windows(?:\.|$)/.test(t.ns)) return q(uriPrefix(PRES) ?? synth(PRES, ''), n);
    return q(synth(`clr-namespace:${t.ns}${a ? `;assembly=${a}` : ''}`, (t.ns.split('.').pop() || 'local').toLowerCase().replace(/\W/g, '') || 'ns'), n);
  }
  /** Is “a” a base of “t”? null when the hierarchy is not known up to the end. */
  function above(a: T, t: T): boolean | null {
    if (a.name === t.name && (a.ns ?? '') === (t.ns ?? '')) return true;
    let k = t.known, ns = t.ns, n = full(t);
    for (let i = 0; i < 40 && !k; i++) { const up = ns === undefined ? undefined : o.baseOf?.(n); if (!up) return null; const j = up.lastIndexOf('.'), s = up.slice(j + 1); if (full(a) === up || (a.known && a.name === s && /^System\.Windows/.test(up))) return true; const z = /^System\.(?:Windows|Object)/.test(up) ? TYPES.indexOf(s) : -1; if (z > 0) k = z; else if (/^System\./.test(up)) return /^System\.Windows/.test(up) ? null : false; n = up; ns = up.slice(0, j); }
    if (!a.known) return a.ns && /^System\.Windows/.test(a.ns) ? null : false;
    for (let i = 0; i < 40 && k; i++) { if (k === a.known) return true; k = BASES[k]; }
    return false;
  }
  /** Does this third-party type mostly carry properties meant for other elements? Only asked when the hierarchy does not tell. */
  const attached = (t: T) => t.ns !== undefined && CARRIER.test(t.name);
  /** Set on other elements only: its owner is always written. */
  const only = (p: P) => (p.owner.ns === undefined ? ATTACHED.has(`${p.owner.name}.${p.name}`) : o.attached?.(full(p.owner), p.name) ?? false);
  const extMemo = new Map<string, boolean>();
  /** Markup extension: by its name, or because it derives from MarkupExtension. */
  const isExt = (t: T): boolean => { if (t.name === 'ArrayExtension') return false; if (EXT.test(t.name)) return true; if (t.ns === undefined) return false; const f = full(t); let v = extMemo.get(f); if (v === undefined) { v = false; for (let n: string | undefined = f, i = 0; n && i < 30; i++) { n = o.baseOf?.(n); if (n === 'System.Windows.Markup.MarkupExtension') { v = true; break; } } extMemo.set(f, v); } return v; };
  const pname = (p: P, on: T): string => {
    if (!p.owner.name) return p.name;
    if (only(p)) return `${tag(p.owner)}.${p.name}`;
    const a = above(p.owner, on);
    return a ?? !attached(p.owner) ? p.name : `${tag(p.owner)}.${p.name}`;
  };
  const unmark = (s: string, target?: T): string => s.replace(/\u0001(\d+)\u0002(\.(\w+))?/g, (_, i, dot, name) => { const t = held[Number(i)]; return !dot ? tag(t) : target && !only({ owner: t, name }) && (above(t, target) ?? !attached(t)) ? name : `${tag(t)}${dot}`; });
  const X = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const A = (s: string) => X(s).replace(/"/g, '&quot;').replace(/[\r\n\t]/g, (c) => `&#x${c.charCodeAt(0).toString(16).toUpperCase()};`);
  const val = (v: V, target?: T) => ('ext' in v ? `{${unmark(v.ext, target)}}` : v.s.includes('\u0001') ? unmark(v.s, target) : v.s.startsWith('{') ? `{}${v.s}` : v.s);
  let links = new Map<number, BamlLink>();

  function note(e: El, label: string, p: string, v: string) {
    const m = /^\{(\w+)(?: (.*))?\}$/s.exec(v); if (!m) return;
    if (m[1] === 'Binding') out.bindings.push({ element: label, property: p, path: /(?:^|[ ,])Path=([^,}]+)/.exec(m[2] ?? '')?.[1] ?? (/^[^,=]+(?=,|$)/.exec(m[2] ?? '')?.[0] || '(the data context itself)') });
    else if (m[1] === 'TemplateBinding') return;
    else if (m[1] === 'StaticResource' || m[1] === 'DynamicResource') out.resources.push({ kind: m[1], key: (m[2] ?? '').replace(/^ResourceKey=/, ''), property: p });
    for (const x of (m[2] ?? '').matchAll(/\{(Static|Dynamic)Resource (?:ResourceKey=)?([^{}]+)\}/g)) out.resources.push({ kind: `${x[1]}Resource`, key: x[2], property: p });
  }
  const typeIn = (e: El): T | undefined => { const a = e.attrs.find((x) => x.p?.name === 'TargetType')?.v; const m = a && 'ext' in a ? /\u0001(\d+)\u0002/.exec(a.ext) : null; return m ? held[Number(m[1])] : undefined; };
  const names = new Map<El, Map<string, T>>();
  /** Elements named inside a template: what its setters and triggers refer to. */
  const namedIn = (e: El): Map<string, T> => { const m = new Map<string, T>(), go = (x: El | Prop | V) => { if (isEl(x)) for (const a of x.attrs) if ((a.name === 'x:Name' || a.p?.name === 'Name') && 's' in a.v && !m.has(a.v.s)) m.set(a.v.s, x.t); if ('kids' in x) x.kids.forEach(go); }; go(e); return m; };
  let inTemplate: Map<string, T> | undefined;
  function write(e: El, pad: string, target?: T, root = false): string {
    const before = inTemplate;
    if (/Template$/.test(e.t.name)) { let m = names.get(e); if (!m) names.set(e, (m = namedIn(e))); inTemplate = m; }
    try { return write1(e, pad, target, root); } finally { inTemplate = before; }
  }
  function write1(e: El, pad: string, target?: T, root = false): string {
    scopes.push(e.ns);
    let t = e.t; const at: [string, string][] = [];
    if (root && t.ns !== undefined) { const cls = full(t), up = o.baseOf?.(cls); if (up) { const i = up.lastIndexOf('.'), s = up.slice(i + 1); t = /^System\.Windows/.test(up) && TYPES.includes(s) ? known(s) : { name: s, ns: up.slice(0, i), known: 0 }; out.cls = cls; at.push([q(synth(XAML, 'x'), 'Class'), cls]); } }
    const name = tag(t); if (root) out.root = name;
    const tt = /^(?:Style|ControlTemplate)$/.test(t.name) ? typeIn(e) ?? target : target, kids: (El | Prop | V)[] = [];
    const to = e.attrs.find((a) => /^(?:TargetName|SourceName)$/.test(a.p?.name ?? ''))?.v, aim = to && 's' in to ? inTemplate?.get(to.s) ?? tt : tt;
    let label = name;
    const k = e.key; let keyEl: El | undefined;
    if (k) { const v = k.text ?? (k.type ? `{x:Type ${tag(k.type)}}` : ''); if (v) { out.keys.push(v); const own = k.type && t.name === 'Style' ? typeIn(e) : undefined; if (!own || full(own) !== full(k.type!)) at.push([q(synth(XAML, 'x'), 'Key'), k.text !== undefined && v.startsWith('{') ? `{}${v}` : v]); } else if (k.el) { const i = inline(k.el); if (i && 'ext' in i) { const s = `{${unmark(i.ext)}}`; out.keys.push(s); at.push([q(synth(XAML, 'x'), 'Key'), s]); } else keyEl = k.el; } if (k.shared !== undefined) at.push([q(synth(XAML, 'x'), 'Shared'), k.shared ? 'True' : 'False']); }
    const link = e.conn !== undefined ? links.get(e.conn) : undefined;
    for (const a of e.attrs) {
      const n = a.p ? pname(a.p, root && e.t.ns !== undefined ? e.t : t) : a.name!.startsWith('x:') ? q(synth(XAML, 'x'), a.name!.slice(2)) : q(synth(OPTIONS, 'po'), a.name!.slice(3)), v = val(a.v, aim);
      if (/(?:^|:)Name$/.test(n) && 's' in a.v && a.v.s) { label = `${name} “${a.v.s}”`; out.named.push({ name: a.v.s, type: name }); }
      if (n === 'Source' && /Dictionary$/.test(t.name)) out.sources.push(v);
      at.push([n, v]);
    }
    if (e.conn !== undefined && !link) at.push([q(synth(XAML, 'x'), 'ConnectionId'), String(e.conn)]);
    for (const [ev, h] of link?.events ?? []) { at.push([ev, h]); out.handlers.push({ element: label === name && link!.name ? `${name} “${link!.name}”` : label, event: ev, handler: h }); }
    for (const c of e.kids) {
      if (!isProp(c)) { kids.push(c); continue; }
      const one = c.kids.length === 1 ? c.kids[0] : null, i = one && isEl(one) && isExt(one.t) ? inline(one) : one && !isEl(one) && 'ext' in one ? one : null;
      if (i) at.push([pname(c.p, t), val(i, tt)]); else kids.push(c);
    }
    for (const [n, v] of at) note(e, label, n, v);
    // Synthetic namespaces are declared on the root once everything is written
    const ns = e.ns.map(([p, u]) => [p ? `xmlns:${p}` : 'xmlns', u] as [string, string]), all = [...(root ? [['\u0003', '']] as [string, string][] : []), ...ns, ...at];
    const one = all.map(([n, v]) => (n === '\u0003' ? n : ` ${n}="${A(v)}"`)).join(''), wide = pad.length + name.length + one.length > 150 && all.length > 1, atts = wide ? all.map(([n, v], i) => (n === '\u0003' ? n : `${i > (root ? 1 : 0) ? `\n${pad}${' '.repeat(name.length + 2)}` : ' '}${n}="${A(v)}"`)).join('') : one;
    const body: string[] = []; let text = '';
    if (keyEl) body.push(`${pad}  <${q(synth(XAML, 'x'), 'Key')}>\n${write(keyEl, `${pad}    `, tt)}\n${pad}  </${q(synth(XAML, 'x'), 'Key')}>`);
    if (e.args?.length) { const a = e.args.map((v) => (isEl(v) ? write(v, `${pad}    `, tt) : `${pad}    ${X(val(v, tt))}`)); body.push(`${pad}  <${q(synth(XAML, 'x'), 'Arguments')}>\n${a.join('\n')}\n${pad}  </${q(synth(XAML, 'x'), 'Arguments')}>`); }
    for (const c of kids) {
      if (isEl(c)) { body.push(write(c, `${pad}  `, tt)); continue; }
      if (isProp(c)) {
        const n = `${name}.${c.p.name}`, own = above(c.p.owner, root ? e.t : t) === false ? `${tag(c.p.owner)}.${c.p.name}` : n;
        // A collection already held by the property is not written in the source: only what it contains
        const c0 = c.kids[0] as El | undefined, bare = c.kids.length === 1 && c0 && isEl(c0) && c0.got && !c0.attrs.length && !c0.ns.length && !c0.key && c0.conn === undefined && !c0.args && c0.kids.every((x) => isEl(x));
        const inner = (bare ? (c0!.kids as El[]) : c.kids).map((x) => (isEl(x) ? write(x, `${pad}    `, tt) : `${pad}    ${X(val(x, tt))}`));
        body.push(inner.length ? `${pad}  <${own}>\n${inner.join('\n')}\n${pad}  </${own}>` : `${pad}  <${own} />`); continue;
      }
      const s = 'ext' in c ? `{${unmark(c.ext, tt)}}` : c.s; if (!s.trim() && kids.some((x) => isEl(x) || isProp(x))) continue;
      if (kids.length === 1) text = X(s); else body.push(`${pad}  ${X(s.trim())}`);
    }
    scopes.pop();
    return body.length ? `${pad}<${name}${atts}>\n${body.join('\n')}\n${pad}</${name}>` : text ? `${pad}<${name}${atts}>${text}</${name}>` : `${pad}<${name}${atts} />`;
  }
  if (doc.t.ns !== undefined && o.connect) links = o.connect(full(doc.t));
  let xaml = write(doc, '', undefined, true);
  // Names given by the generated code to elements that carry none in the document
  xaml = xaml.replace('\u0003', [...added].map(([u, p]) => ` xmlns${p ? `:${p}` : ''}="${A(u)}"`).join(doc.ns.length > 1 ? `\n${' '.repeat(out.root.length + 1)}` : '') + (added.size && doc.ns.length > 1 ? `\n${' '.repeat(out.root.length + 1)}` : ''));
  for (const [s, n] of problems) out.problems.push(n > 1 ? `${s} (${n} times)` : s);
  out.xaml = xaml;
  return out;
}
