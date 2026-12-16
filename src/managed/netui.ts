// What a .NET program offers, read from its metadata and code: WPF documents with their handlers, enumerations and the
// places that use each value, GUIDs, options, settings, keys read from the system, protobuf descriptors.
import { baml, isBaml, type BamlDoc, type BamlLink } from './baml.ts';
import type { Body, DotNet, Ins, NetMethod, NetType } from './dotnet.ts';
import { dotnetResources } from '../formats/packed.ts';

/** Integer pushed by an instruction, if it is a constant. */
export function constOf(i: Ins): number | bigint | null {
  if (!i.op.startsWith('ldc.i')) return null;
  if (i.op === 'ldc.i4.m1') return -1;
  const m = /^ldc\.i4\.(\d)$/.exec(i.op);
  return m ? Number(m[1]) : (i.arg as number | bigint);
}
const isLoad = (i: Ins) => /^ld(?:arg|loc)(?:\.|$)/.test(i.op) && !/^ld(?:arg|loc)a/.test(i.op);
const isStore = (i: Ins) => /^st(?:arg|loc)(?:\.|$)/.test(i.op);

/** Connection numbers of a generated Connect method: where the code of each number starts. */
function cases(b: Body): Map<number, number[]> {
  const at = new Map<number, number[]>(), put = (off: number, id: number) => at.set(off, [...(at.get(off) ?? []), id]), I = b.ins;
  for (let k = 0; k < I.length; k++) {
    const i = I[k];
    if (i.op === 'switch') { let base = 0; if (I[k - 1]?.op === 'sub') base = Number(constOf(I[k - 2]) ?? 0); (i.arg as number[]).forEach((off, n) => put(off, base + n)); continue; }
    if (!/^(?:beq|bne\.un|brfalse|brtrue)(?:\.s)?$/.test(i.op)) continue;
    let j = k - 1; while (j >= 0 && (isStore(I[j]) || (isLoad(I[j]) && j > 0 && isStore(I[j - 1])))) j--;
    const cmp = I[j]?.op === 'ceq', c = constOf(I[cmp ? j - 1 : j] ?? ({ op: '' } as Ins)), next = I[k + 1]?.off ?? b.size;
    if (c === null) continue;
    if (/^beq/.test(i.op)) put(i.arg, Number(c));
    else if (/^bne/.test(i.op)) put(next, Number(c));
    else if (cmp) put(/^brtrue/.test(i.op) ? i.arg : next, Number(c));
  }
  return at;
}
/** What the generated code attaches to each connection number of a document: field that receives the element, events. */
export function connections(n: DotNet, cls: string): Map<number, BamlLink> {
  const out = new Map<number, BamlLink>(), t = n.findType(cls), slot = (id: number) => out.get(id) ?? (out.set(id, { events: [] }), out.get(id)!);
  for (const m of t?.methods ?? []) {
    if (!/(?:^|\.)Connect$/.test(m.name) || m.params.length !== 2) continue;
    const b = n.body(m); if (!b) continue;
    const at = cases(b), starts = [...at.keys()].sort((x, y) => x - y);
    for (const s of starts) {
      const ids = at.get(s)!; let event = '', field = '', handler = '', stop = starts.find((x) => x > s) ?? b.size;
      for (const i of b.ins) {
        if (i.off < s || i.off >= stop) continue;
        if (i.op === 'ret') break;
        if (/^br(?:\.s)?$/.test(i.op)) { if (i.arg > i.off) break; continue; }
        if (i.op === 'ldsfld') { const k = n.tokenInfo(i.arg); if (/Event$/.test(k.name ?? '')) event = k.name!.slice(0, -5); else field = k.name ?? ''; }
        else if (i.op === 'ldftn' || i.op === 'ldvirtftn') handler = n.tokenInfo(i.arg).name ?? '';
        else if (i.op === 'stfld') { const k = n.tokenInfo(i.arg); if (!/^_contentLoaded$/.test(k.name ?? '')) for (const id of ids) slot(id).name ??= k.name; }
        else if (/^call/.test(i.op) && handler) {
          const nm = n.tokenInfo(i.arg).name ?? '';
          const ev = nm.startsWith('add_') ? nm.slice(4) : nm === 'AddHandler' || nm === 'set_Handler' ? event || 'Event' : /^Add\w+Handler$/.test(nm) ? nm.slice(3, -7) : '';
          if (ev) { for (const id of ids) slot(id).events.push([ev, handler]); handler = ''; event = ''; }
        }
      }
    }
  }
  return out;
}

export interface UiDoc { path: string; resource: string; size: number; read: () => Buffer; doc: () => BamlDoc }
/** Documents compiled into the assembly (WPF resource sets). */
export function uiDocs(n: DotNet, data: Buffer): UiDoc[] {
  const out: UiDoc[] = [], base = new Map(n.types.map((t) => [t.full, t.base]));
  const opts = {
    baseOf: (f: string) => base.get(f),
    attached: (f: string, p: string) => { const t = n.types.find((q) => q.full === f); return !!t && !t.props.some((q) => q.name === p) && t.methods.some((m) => m.name === `Get${p}` && !m.hasThis); },
    connect: (cls: string) => connections(n, cls),
  };
  for (const r of n.resources()) {
    if (!r.embedded || !/\.resources$/i.test(r.name)) continue;
    const set = dotnetResources(data.subarray(r.offset, r.offset + r.size));
    for (const e of set?.entries ?? []) {
      if (!/\.baml$/i.test(e.name) || !e.read) continue;
      let memo: BamlDoc | undefined; const read = e.read; let path = e.name; try { path = decodeURIComponent(e.name); } catch { /* kept as stored */ }
      out.push({ path: path.replace(/\.baml$/i, '.xaml'), resource: r.name, size: e.size, read, doc: () => (memo ??= baml(read(), opts)) });
    }
  }
  return out;
}
export { isBaml };

/** Method bodies of an assembly, unreadable ones counted. */
function* bodies(n: DotNet, lost: { n: number }): Generator<{ t: NetType; m: NetMethod; b: Body }> {
  for (const t of n.types) for (const m of t.methods) { let b: Body | null = null; try { b = n.body(m); } catch { lost.n++; } if (b) yield { t, m, b }; }
}
type Cell = { num?: number | bigint; str?: string; off: number } | null;
const PRIM = new Set('bool char sbyte byte short ushort int uint long ulong nint nuint float double string object void decimal'.split(' '));
const POP1PUSH1 = /^(?:ldfld|ldflda|castclass|isinst|box|unbox|unbox\.any|conv\.|neg|not|ldlen|newarr|ldind\.|ldobj|localloc|ldvirtftn|mkrefany|refanyval|refanytype|ckfinite)/;
const POP2PUSH1 = /^(?:add|sub|mul|div|rem|and|or|xor|shl|shr|ceq|cgt|clt|ldelem|ldelema)/;

export interface Features {
  enums: { enum: string; token: string; underlying: string; members: string[]; flags: boolean; argument_sites: number }[];
  enum_arguments: { enum: string; value: string; callee: string; parameter: number; method: string; il: string }[];
  guids: { guid: string; where: string; how: string; il?: string }[];
  options: { option: string; method: string }[];
  keys_read: { api: string; key: string; method: string }[];
  settings: { setting: string; type: string; default?: string }[];
  commands: string[];
  unread: number; indirect: number;
}
const KEY_API = /^(?:Environment\.(?:Get|Set|Expand)EnvironmentVariables?|Registry\.(?:Get|Set)Value|RegistryKey\.(?:OpenSubKey|CreateSubKey|GetValue|SetValue|DeleteValue|DeleteSubKey(?:Tree)?)|ConfigurationManager\.(?:GetSection|get_Item)|NameValueCollection\.(?:get_Item|Get|GetValues)|IConfiguration\.(?:get_Item|GetSection)|ConfigurationExtensions\.(?:GetConnectionString|GetRequiredSection)|ConfigurationBinder\.GetValue|AppContext\.(?:TryGetSwitch|SetSwitch|GetData)|ApplicationDataContainer\.CreateContainer|IsolatedStorageSettings\.\w+)\(/;
const GUID = /^[{(]?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})[})]?$/i;

/** String given to the constructor of a custom attribute (first argument), by owner “table:row”. */
function attrText(n: DotNet, want: RegExp): Map<string, string> {
  const out = new Map<string, string>(), T = n.tables;
  for (const r of T[12] ?? []) {
    try {
      const own = r[1][0] === 10 ? (() => { const m = T[10][r[1][1] - 1]; return n.typeName(m[0][0], m[0][1]); })() : n.ownerOf(r[1][1])?.full ?? '';
      if (!want.test(own)) continue;
      const b = n.blob(r[2]); if (b.length < 4 || b.readUInt16LE(0) !== 1 || b[2] === 0xff) continue;
      let p = 2, len = b[p++]; if (len & 0x80) { if (len & 0x40) { len = ((len & 0x1f) << 24) | (b[p] << 16) | (b[p + 1] << 8) | b[p + 2]; p += 3; } else len = ((len & 0x3f) << 8) | b[p++]; }
      out.set(`${r[0][0]}:${r[0][1]}`, b.toString('utf8', p, p + len));
    } catch { /* unreadable attribute */ }
  }
  return out;
}

export function features(n: DotNet): Features {
  const lost = { n: 0 }, own = new Map(n.types.filter((t) => t.kind === 'enum').map((t) => [t.full, t])), short = new Map<string, string>();
  for (const f of own.keys()) { const s = f.replace(/^.*\./, ''); short.set(s, short.has(s) ? '' : f); }
  const named = (en: string, v: number | bigint): string | null => { const t = own.get(en); if (!t) return null; const hit = t.fields.find((f) => f.literal !== undefined && BigInt.asUintN(64, BigInt(f.literal)) === BigInt.asUintN(64, BigInt(v))); if (hit) return hit.name; let left = BigInt.asUintN(64, BigInt(v)); const l: string[] = []; if (!t.attrs.some((a) => /Flags/.test(a)) || !left) return null; for (const f of [...t.fields].filter((q) => q.literal !== undefined).sort((a, b) => Number(BigInt(b.literal!) - BigInt(a.literal!)))) { const q = BigInt.asUintN(64, BigInt(f.literal!)); if (q && (left & q) === q) { l.push(f.name); left &= ~q; } } return left ? null : l.reverse().join(' | '); };
  const out: Features = { enums: [], enum_arguments: [], guids: [], options: [], keys_read: [], settings: [], commands: [], unread: 0, indirect: 0 };
  const sites = new Map<string, number>(), seenG = new Set<string>(), seenO = new Set<string>(), seenK = new Set<string>();
  const guid = (g: string, where: string, how: string, il?: string) => { const k = `${g}|${where}`; if (seenG.has(k)) return; seenG.add(k); out.guids.push({ guid: g.toLowerCase(), where, how, ...(il ? { il } : {}) }); };
  const memo = new Map<number, ReturnType<DotNet['tokenInfo']>>(), info = (t: number) => memo.get(t) ?? (memo.set(t, n.tokenInfo(t)), memo.get(t)!);
  for (const { t, m, b } of bodies(n, lost)) {
    const where = `${t.full}.${m.name}`, targets = new Set<number>(b.eh.flatMap((e) => [e.hStart, e.tryStart]));
    for (const i of b.ins) if (i.kind === 'b1' || i.kind === 'b4') targets.add(i.arg); else if (i.kind === 'sw') for (const x of i.arg) targets.add(x);
    const cli = m.params.some((p) => p.type === 'string[]') || b.ins.some((i) => i.kind === 'tok' && /^call/.test(i.op) && /GetCommandLineArgs/.test(info(i.arg).name ?? ''));
    let st: Cell[] = []; const pop = (k: number) => { for (; k > 0; k--) st.pop(); };
    for (const i of b.ins) {
      if (targets.has(i.off)) st = []; // two paths meet: what is on the stack is no longer certain
      const c = constOf(i), L = `IL_${i.off.toString(16).padStart(4, '0')}`;
      if (c !== null) { st.push({ num: c, off: i.off }); continue; }
      const op = i.op;
      if (op === 'ldstr') {
        const s = typeof i.arg === 'string' ? i.arg : n.userString(i.arg), g = GUID.exec(s);
        if (g) guid(g[1], where, 'text', L);
        if ((/^--[a-z][\w-]{1,40}[:=]?$/i.test(s) || (cli && /^[-/][a-z?][\w-]{0,30}[:=]?$/i.test(s))) && !seenO.has(`${s}|${where}`)) { seenO.add(`${s}|${where}`); out.options.push({ option: s, method: where }); }
        st.push({ str: s, off: i.off }); continue;
      }
      if (/^(?:ldarg|ldloc|ldsfld|ldsflda|ldnull|ldtoken|ldftn|ldc\.r|sizeof|arglist)/.test(op)) { st.push(null); continue; }
      if (op === 'dup') { st.push(st.at(-1) ?? null); continue; }
      if (/^(?:call|callvirt|newobj)$/.test(op)) {
        const k = info(i.arg), s = k.sig;
        if (!s) { st = []; continue; }
        const args = st.slice(-s.params.length || st.length), full = s.params.length ? (st.length >= s.params.length ? args : [...Array(s.params.length - st.length).fill(null), ...st]) : [];
        const name = `${k.owner ?? ''}.${k.name ?? ''}`.replace(/^.*?([^.]+\.[^.]+)$/, '$1');
        if (op === 'newobj' && /(?:^|\.)Guid$/.test(k.owner ?? '') && s.params.length === 11 && full.every((x) => x?.num !== undefined)) { const v = full.map((x) => Number(x!.num)), h = (x: number, w: number) => (x >>> 0).toString(16).padStart(8, '0').slice(-w); guid(`${h(v[0], 8)}-${h(v[1], 4)}-${h(v[2], 4)}-${h(v[3], 2)}${h(v[4], 2)}-${v.slice(5).map((x) => h(x, 2)).join('')}`, where, 'built from numbers', L); }
        s.params.forEach((ty, p) => {
          const a = full[p]; if (!a) return;
          if (a.num !== undefined && !PRIM.has(ty) && !/[[\]*&<>!?]|^[A-Z]$/.test(ty)) {
            const en = own.has(ty) ? ty : short.get(ty.replace(/^.*\./, '')) || ty;
            if (!own.has(en) && /^(?:IntPtr|UIntPtr|Decimal|DateTime|TimeSpan|Type)$/.test(ty.replace(/^.*\./, ''))) return;
            sites.set(en, (sites.get(en) ?? 0) + 1);
            out.enum_arguments.push({ enum: en, value: named(en, a.num) ?? String(a.num), callee: name, parameter: p, method: where, il: `IL_${a.off.toString(16).padStart(4, '0')}` });
          }
        });
        if (KEY_API.test(`${name}(`)) { const key = full.filter((x) => x?.str !== undefined).map((x) => x!.str).join(' → '); if (key && !seenK.has(`${name}|${key}|${where}`)) { seenK.add(`${name}|${key}|${where}`); out.keys_read.push({ api: name, key, method: where }); } }
        pop(s.params.length + (s.hasThis && op !== 'newobj' ? 1 : 0));
        if (op === 'newobj' || s.ret !== 'void') st.push(null);
        continue;
      }
      if (/^conv\./.test(op)) continue; // a converted constant stays the same constant
      if (POP1PUSH1.test(op)) { pop(1); st.push(null); continue; }
      if (POP2PUSH1.test(op)) { pop(2); st.push(null); continue; }
      if (/^stelem/.test(op)) { pop(3); continue; }
      if (/^(?:stfld|stind|stobj|cpobj|beq|bne|bge|bgt|ble|blt)/.test(op)) { pop(2); continue; }
      if (/^(?:stloc|starg|stsfld|pop|brtrue|brfalse|switch|initobj)/.test(op)) { pop(1); continue; }
      if (/^(?:br|br\.s|leave|leave\.s|ret|throw|rethrow|jmp|endfinally|endfilter|calli)$/.test(op)) st = [];
    }
  }
  for (const t of own.values()) out.enums.push({ enum: t.full, token: `0x${t.token.toString(16)}`, underlying: t.fields.find((f) => f.name === 'value__')?.type ?? 'int', members: t.fields.filter((f) => f.literal !== undefined).map((f) => `${f.name} = ${f.literal}`), flags: t.attrs.some((a) => /Flags/.test(a)), argument_sites: sites.get(t.full) ?? 0 });
  // A subsystem's features are usually listed by an enumeration of kinds
  const kind = (s: string) => (/(?:Type|Kind|Mode|Category|Command|Action|Feature|State|Status|Key)s?$/.test(s) ? 0 : 1);
  out.enums.sort((a, b) => kind(a.enum) - kind(b.enum) || b.argument_sites - a.argument_sites || b.members.length - a.members.length);
  const tally = new Map<string, number>(); for (const s of out.enum_arguments) tally.set(s.enum, (tally.get(s.enum) ?? 0) + 1);
  out.enum_arguments.sort((a, b) => Number(own.has(b.enum)) - Number(own.has(a.enum)) || tally.get(b.enum)! - tally.get(a.enum)! || (a.enum < b.enum ? -1 : a.enum > b.enum ? 1 : 0));
  // Identifiers given by attributes (COM classes and interfaces), settings of the application with their default value
  for (const [k, g] of attrText(n, /InteropServices\.GuidAttribute$/)) { const [tb, i] = k.split(':').map(Number), m = GUID.exec(g); if (m) guid(m[1], tb === 2 ? n.types[i - 1]?.full ?? k : tb === 32 ? '(the assembly itself)' : k, 'attribute'); }
  const def = attrText(n, /Configuration\.DefaultSettingValueAttribute$/), T = n.tables;
  (T[21] ?? []).forEach((r, k) => { const t = n.types[r[0] - 1]; if (!t || !/ApplicationSettingsBase$/.test(t.base)) return; const end = T[21][k + 1]?.[1] ?? (T[23]?.length ?? 0) + 1; for (let i = r[1]; i < end; i++) { const p = T[23][i - 1]; if (!p) break; const nm = n.str(p[1]), q = t.props.find((x) => x.name === nm); if (nm === 'Default' || !q) continue; const d = def.get(`23:${i}`); out.settings.push({ setting: `${t.full}.${nm}`, type: q.type, ...(d !== undefined ? { default: d } : {}) }); } });
  for (const t of n.types) for (const f of t.fields) if (f.isStatic && /(?:^|\.)(?:Routed(?:UI)?Command|ICommand|RelayCommand|DelegateCommand)$/.test(f.type)) out.commands.push(`${t.full}.${f.name.replace(/^<(.+)>k__BackingField$/, '$1')}`);
  out.unread = lost.n;
  return out;
}

/** Protobuf descriptors kept as base64 text by the generated C# code, decoded. */
export function protoTexts(n: DotNet): Buffer[] {
  const out: Buffer[] = [];
  for (const { b } of bodies(n, { n: 0 })) {
    let l: string[] = [];
    for (const i of b.ins) {
      if (i.op === 'ldstr') { const s = typeof i.arg === 'string' ? i.arg : n.userString(i.arg); if (/^[A-Za-z0-9+/]*={0,2}$/.test(s) && s) l.push(s); else l = []; }
      else if (/^call/.test(i.op) && l.length) { const nm = n.tokenInfo(i.arg).name ?? ''; if (nm === 'FromBase64String') { const d = Buffer.from(l.join(''), 'base64'); if (d[0] === 0x0a) out.push(d); l = []; } else if (nm !== 'Concat') l = []; }
    }
  }
  return out;
}
