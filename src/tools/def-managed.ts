// Managed languages and bytecodes: .NET, Java, Android, Python, WebAssembly, EVM, Lua, Hermes, BEAM, IL2CPP, Dart.
import { mkdirSync, writeFileSync, existsSync, readFileSync } from 'node:fs';
import { dirname, extname, join } from 'node:path';
import { createHash } from 'node:crypto';
import { t, InputError } from '../core/schema.ts';
import type { Tool, Ctx } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import type { Target } from '../core/session.ts';
import { embeddedPpdb, Ppdb } from '../managed/ppdb.ts';
import { DotNet, type NetType } from '../managed/dotnet.ts';
import { features, uiDocs } from '../managed/netui.ts';
import { JavaClass } from '../managed/javaclass.ts';
import { decompileClass, type JavaProvider } from '../managed/javaservice.ts';
import { cutMembers } from '../managed/members.ts';
import { fallbackMethod } from '../managed/javafallback.ts';
import { zip, type Archive } from '../archive/archive.ts';
import { Apk, jarSignature, dexProvider } from '../mobile/apk.ts';
import { Dex, prettyMethod, readable, type DClass } from '../mobile/dex.ts';
import { makeEnv } from '../mobile/dex2class.ts';
import { parseAxml, xmlText, Arsc } from '../mobile/axml.ts';
import { parsePyc, disText, allCodes, flagNames, pyRepr, isCode, parseMarshal, knownVersion } from '../managed/pyc.ts';
import { decompilePyc, decompileCode } from '../managed/pydecompile.ts';
import { Wasm, compareWasm } from '../managed/wasm.ts';
import { evmBytes, evmDisasm, evmMetadata, evmInfo, evmDecompile, evmRuntime } from '../managed/evm.ts';
import { parseLua, luaDis, luaDecompile } from '../managed/lua.ts';
import { Hermes, isHermes } from '../managed/hermes.ts';
import { Beam, erl } from '../managed/beam.ts';
import { Il2Cpp } from '../managed/il2cpp.ts';
import { v8Cache } from '../managed/v8cache.ts';
import { writeNew } from '../util/write.ts';
import { capNote, cutList, cutText, topCounts, plural } from '../util/cut.ts';

const PAGE = { offset: t.int('offset', { def: 0, min: 0 }), limit: t.int('count', { def: 100, min: 1, max: 200_000 }) };
const page = <T>(l: T[], a: any) => ({ items: l.slice(a.offset ?? 0, (a.offset ?? 0) + (a.limit ?? 100)), more: l.length > (a.offset ?? 0) + (a.limit ?? 100) ? [`${plural(l.length, 'item')} in all (offset/limit)`] : [] });
const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };
const need = (v: any, what: string) => { if (v === undefined || v === null || v === '') throw new InputError(`Give “${what}”.`); return v; };
const STOP = (n: number, what: string) => `Stopped after ${n.toLocaleString('en-US')} ${what}: the rest was not examined (narrow the search)`;
function outDir(c: Ctx, p: string) { c.session.need('write', 'the export'); const d = c.session.path(p); if (existsSync(d)) throw new InputError(`“${d}” already exists: choose another folder.`); mkdirSync(d, { recursive: true }); return d; }
const put = (dir: string, rel: string, data: string | Uint8Array) => { const clean = rel.split('/').map((x) => x.replace(/[<>:"|?*\u0000-\u001f]/g, '_').replace(/^\.+$/, '_')).join('/'); const f = join(dir, clean.length > 220 ? `${clean.slice(0, 200)}~${createHash('sha256').update(clean).digest('hex').slice(0, 12)}${extname(clean).slice(0, 16)}` : clean); /* a shortened path keeps a hash of the full one: no collision */ mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, data); };
async function pool<T>(list: T[], n: number, f: (x: T, i: number) => Promise<void>) { let i = 0; await Promise.all(Array.from({ length: Math.min(n, list.length) }, async () => { while (i < list.length) { const k = i++; await f(list[k], k); } })); }

// ---------- .NET ----------
const net = (x: Target): DotNet => x.slot('dotnet', () => {
  let n: DotNet;
  try { n = new DotNet(x.data); } catch (e: any) { throw new InputError(`“${x.name}” is not a readable .NET assembly: ${e.message}`); }
  // Portable PDB: embedded in the assembly, otherwise next to it with the same name
  try { const d = embeddedPpdb(x.data, n.pe.debug as any); if (d) n.debugInfo = new Ppdb(d); } catch { /* unreadable embedded PDB */ }
  if (!n.debugInfo && !x.virtual) { const p = x.path.replace(/\.(dll|exe|winmd)$/i, '.pdb'); try { if (p !== x.path && existsSync(p)) { const d = readFileSync(p); if (d.readUInt32LE(0) === 0x424a5342) n.debugInfo = new Ppdb(d); } } catch { /* unreadable neighboring PDB */ } }
  return n;
});
// ---------- Java ----------
interface JavaBag { prov: JavaProvider; names: string[]; archive?: Archive; get: (n: string) => JavaClass }
function java(x: Target): JavaBag {
  return x.slot('java', () => {
    const memo = new Map<string, JavaClass>();
    if (x.ident.type === 'class') { const c = new JavaClass(x.data); return { prov: { variants: 1, bytes: (n) => (n === c.name ? x.data : null), inners: () => [] }, names: [c.name], get: () => c }; }
    if (x.ident.type === 'apk' || x.ident.type === 'dex' || x.ident.type === 'aab') { const a = android(x); return { prov: a.prov, names: a.names, get: (n) => { let c = memo.get(n); if (!c) { const b = a.prov.bytes(n); if (!b) throw new InputError(`Class not found: ${n}`); c = new JavaClass(b); memo.set(n, c); } return c; } }; }
    let z: Archive;
    try { z = zip(x.data); } catch (e: any) { throw new InputError(`Neither a Java class nor a Java archive: ${e.message}`); }
    const m = new Map(z.entries.filter((e) => e.path.endsWith('.class')).map((e) => [e.path.replace(/^(BOOT-INF|WEB-INF)\/classes\//, '').replace(/^META-INF\/versions\/\d+\//, '').slice(0, -6), e]));
    const names = [...m.keys()], inn = new Map<string, string[]>();
    for (const n of names) { const i = n.lastIndexOf('$'); if (i > 0) inn.set(n.slice(0, i), [...(inn.get(n.slice(0, i)) ?? []), n]); }
    return { archive: z, names, prov: { variants: 1, bytes: (n) => { const e = m.get(n); return e ? e.read() : null; }, inners: (n) => inn.get(n) ?? [] }, get: (n) => { let c = memo.get(n); if (!c) { const e = m.get(n); if (!e) throw new InputError(`Class not found: ${n}`); c = new JavaClass(e.read()); memo.set(n, c); } return c; } };
  });
}
function findClass(names: string[], q: string): string {
  const k = q.replace(/^L(.*);$/, '$1').replace(/\./g, '/');
  if (names.includes(k)) return k;
  const d = k.replace(/\/([A-Z]\w*)\/([A-Z])/g, '/$1$$$2');
  if (names.includes(d)) return d;
  const l = k.toLowerCase(), part = names.filter((n) => n.toLowerCase().endsWith('/' + l) || n.toLowerCase() === l || n.toLowerCase().endsWith('$' + l));
  if (part.length === 1) return part[0];
  const any = part.length ? part : names.filter((n) => n.toLowerCase().includes(l));
  if (any.length === 1) return any[0];
  throw new InputError(any.length ? `“${q}” matches ${plural(any.length, 'class', 'classes')}: ${any.slice(0, 10).map((n) => n.replace(/\//g, '.')).join(', ')}${any.length > 10 ? '…' : ''}` : `Class not found: ${q}`);
}
/** “package.Class.method”, “Class::method”, “Class#method” or a class alone; a bare method name is looked up in the classes by the caller. */
function memberOf(names: string[], q: string): { cls: string; name?: string } {
  const s = q.replace(/\(.*$/s, '').replace(/::|#|->/g, '.').replace(/;\./g, '.').trim();
  try { return { cls: findClass(names, s) }; } catch (e) {
    const i = s.lastIndexOf('.');
    if (i <= 0) throw e;
    return { cls: findClass(names, s.slice(0, i)), name: s.slice(i + 1) };
  }
}
/** Source of one method: cut out of the decompiled class, else rebuilt by the fallback decompiler. */
async function methodText(prov: JavaProvider, k: JavaClass, name: string, o: { signal?: AbortSignal; timeoutMs?: number }): Promise<{ text: string; limits: string[] }> {
  const ms = k.methods.filter((m) => m.name === name);
  if (!ms.length) throw new InputError(`Methods of this class: ${cutText(k.methods.map((m) => m.name).join(', '), 600)}`);
  let l: string[] = [], why = '';
  try { const r = await decompileClass(k.name, prov, o); l = cutMembers(r.code, name === '<init>' ? k.name.split(/[/$]/).pop()! : name); } catch (e: any) { if (o.signal?.aborted) throw e; why = e.message; }
  if (l.length) return { text: `// ${k.dotted}\n${l.join('\n\n')}`, limits: [] };
  return { text: ms.map((m) => { try { return `// ${k.dotted}: ${k.decl(m)}\n${fallbackMethod(k, m, '')}`; } catch (e: any) { return `// ${k.decl(m)}: ${e.message}\n${k.asm(m)}`; } }).join('\n\n'), limits: [`rebuilt method by method (${why || 'written differently in the source of the class'})`] };
}
// ---------- Android ----------
interface DroidBag { apk?: Apk; dex: Dex[]; env: ReturnType<typeof makeEnv>; prov: JavaProvider; names: string[] }
function android(x: Target): DroidBag {
  return x.slot('android', () => {
    if (x.data.toString('latin1', 0, 4) === 'dex\n') { const dex = [new Dex(x.data, x.name)], env = makeEnv(dex); return { dex, env, prov: dexProvider(env, new Map()), names: [...env.all.keys()].map((k) => k.slice(1, -1)) }; }
    if (x.data[0] !== 0x50 || x.data[1] !== 0x4b) throw new InputError(`“${x.name}” is neither an APK nor a DEX (${x.ident.desc}).`);
    let apk: Apk;
    try { apk = new Apk(x.data); } catch (e: any) { throw new InputError(`Unreadable APK: ${e.message}`); }
    return { apk, dex: apk.dex, env: apk.env, prov: apk.provider, names: [...apk.env.all.keys()].map((k) => k.slice(1, -1)) };
  });
}
const apkOf = (x: Target): Apk => { const a = android(x).apk; if (!a) throw new InputError('This view needs a complete APK.'); return a; };
/** Java classes of an APK or a DEX (“Lcom/x/Y;” → class), loaded once per target. */
export const androidClasses = (x: Target) => android(x).env.all;
const wasm = (x: Target): Wasm => x.slot('wasm', () => { try { return new Wasm(x.data); } catch (e: any) { throw new InputError(e.message); } });
const py = (x: Target, ver?: string) => x.slot('py' + (ver ?? ''), () => { try { return parsePyc(x.data, ver); } catch (e: any) { throw new InputError(`${e.message}. A version can be forced with “version”.`); } });
function hermes(x: Target): Hermes { return x.slot('hermes', () => { let b = x.data; if (b[0] === 0x50 && b[1] === 0x4b) { const e = zip(b).entries.find((q) => /(index\.android\.bundle|main\.jsbundle)$/.test(q.path)); if (!e) throw new InputError('No React Native bundle in this archive.'); b = e.read(); } if (!isHermes(b)) throw new InputError('This bundle is not Hermes bytecode (plain JavaScript: use “js”).'); return new Hermes(b); }); }

async function exportJava(x: Target, c: Ctx, a: any): Promise<any> {
  const j = java(x), dir = outDir(c, a.out), f = rx(a.filter), all = j.names.filter((n) => !isInner(j, n) && !/^(module|package)-info$/.test(n) && (!f || f.test(n.replace(/\//g, '.')))), list = all.slice(0, a.max ?? 20000);
  let done = 0, sec = 0, vari = 0, stopped = 0;
  const bad: string[] = [];
  const t0 = performance.now();
  await pool(list, 4, async (n) => { if (c.signal.aborted) { stopped++; return; } try { const r = await decompileClass(n, j.prov, { signal: c.signal, timeoutMs: 90_000 }); put(dir, `src/${n}.java`, r.code); for (const q of r.failed) if (/variant/.test(q.how)) vari++; else sec++; } catch (e: any) { bad.push(`${n}: ${e.message}`); } c.progress(++done, list.length, n); });
  const st = { folder: dir, classes: done, failures: bad.length, methods_by_variant: vari, fallback_methods: sec, ...(all.length > list.length ? { not_exported: all.length - list.length } : {}), ...(stopped ? { interrupted: stopped } : {}), duration_s: Math.round((performance.now() - t0) / 100) / 10 };
  put(dir, 'REPORT.md', `# ${x.name}\n\n${Object.entries(st).map(([k, v]) => `- ${k}: ${v}`).join('\n')}\n${bad.length ? `\n## Failures\n\n${bad.join('\n')}\n` : ''}`);
  const limits = [...(all.length > list.length ? [`${plural(all.length - list.length, 'class', 'classes')} beyond the first ${list.length} not exported (raise “max”)`] : []), ...(stopped ? [`Interrupted: ${plural(stopped, 'class', 'classes')} not exported`] : []), ...(bad.length > 10 ? [`${plural(bad.length, 'failure')}: the first 10 are shown, all are in REPORT.md`] : [])];
  return { data: { ...st, failure_examples: bad.slice(0, 10) }, limits };
}
const isInner = (j: JavaBag, n: string) => { const i = n.lastIndexOf('$'); return i > 0 && (j.prov.inners(n.slice(0, i)).includes(n) || j.names.includes(n.slice(0, i))); };
const VIEWS_NET = ['overview', 'types', 'type', 'methods', 'method', 'xrefs', 'il', 'resources', 'references', 'pinvoke', 'strings', 'search', 'xaml', 'features', 'debug', 'sources', 'export'] as const;

export const managedTools: Tool[] = [
  {
    name: 'dotnet', group: 'managed', title: '.NET', core: true, desc: '.NET assembly: types, methods, decompiled C#, IL, cross-references, resources, P/Invoke, references, search, complete export as C#. xaml: the WPF windows and dictionaries compiled into it, back to XAML, each button with the method it calls. features: enumerations and the code that uses each value, GUIDs, command-line options, settings, registry and environment keys.',
    input: { target: TARGET, view: t.oneOf(VIEWS_NET, 'view', { def: 'overview' }), name: t.str('type, method or 0x06… token; document (xaml); list to page (features)'), filter: t.str('regex'), out: t.str('folder (export)'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), n = net(x), f = rx(a.filter);
      const L = (l: any[]) => { const p = page(l, a); return { data: p.items, limits: p.more }; };
      switch (a.view) {
        case 'types': return L(n.types.filter((q) => !f || f.test(q.full)).map((q) => ({ token: '0x' + q.token.toString(16), kind: q.kind, name: q.full, base: q.base, methods: q.methods.length, fields: q.fields.length })));
        case 'type': { const ty = n.findType(need(a.name, 'name')); if (!ty) throw new InputError(`Type not found: ${a.name}`); return { text: n.typeSource(ty, true) }; }
        case 'methods': return L(n.types.flatMap((q) => q.methods.map((m) => ({ q, m }))).filter(({ q, m }) => !f || f.test(`${q.full}.${m.name}`)).map(({ q, m }) => ({ method: `${q.full}.${m.name}`, token: '0x' + m.token.toString(16), signature: m.sig, ...(m.pinvoke ? { native: `${m.pinvoke.module}!${m.pinvoke.name}` } : {}) })));
        case 'method': { const m = n.findMethods(need(a.name, 'name')); if (!m.length) throw new InputError(`Method not found: ${a.name}`); return { text: m.slice(0, 12).map((q) => `// ${n.ownerOf(q.token & 0xffffff)?.full} · 0x${q.token.toString(16)}\n${n.csharp(q)}`).join('\n\n'), limits: m.length > 12 ? [`${plural(m.length, 'method')} match: the first 12 are shown`] : [] }; }
        case 'xrefs': { const q = need(a.name ?? a.filter, 'name').replace(/::/g, '.'), re = rx(q)!, short = rx(q.replace(/^(?:[\w`+]+(?:\\\.|\.))+(?=[\w`+<>]+(?:\\\.|\.)[\w`+<>]+$)/, ''))!, out: any[] = [], memo = new Map<number, string | null>(); let unread = 0; for (const ty of n.types) for (const m of ty.methods) { if (out.length > 5000) break; const b = (() => { try { return n.body(m); } catch { unread++; return null; } })(); for (const i of b?.ins ?? []) { if (i.op === 'ldstr') { const s = typeof i.arg === 'string' ? i.arg : n.userString(i.arg); if (re.test(s)) out.push({ from: `${ty.full}.${m.name}`, instruction: 'ldstr', to: JSON.stringify(cutText(s, 120)) }); continue; } if (typeof i.arg !== 'number' || !/^(?:call|calli|callvirt|jmp|newobj|ldfld|ldflda|stfld|ldsfld|ldsflda|stsfld|ldftn|ldvirtftn|ldtoken|castclass|isinst|newarr|box|unbox|unbox\.any|initobj|ldobj|stobj|ldelema|ldelem|stelem)$/.test(i.op)) continue; let s = memo.get(i.arg); if (s === undefined) { const k = n.tokenInfo(i.arg), full = k.text, own = i.arg >>> 24 === 6 ? `${n.ownerOf(i.arg & 0xffffff)?.full}.${k.name}` : ''; s = re.test(full) || short.test(full) && (!own || re.test(own)) || own && re.test(own) ? full : null; memo.set(i.arg, s); } if (s !== null) out.push({ from: `${ty.full}.${m.name}`, instruction: i.op, to: cutText(s, 160) }); } } const r = L(out); if (out.length > 5000) r.limits.unshift(STOP(5000, 'references')); if (unread) r.limits.push(`${unread} method bodies unreadable: not searched`); return r; }
        case 'il': { const m = n.findMethods(need(a.name, 'name')); if (!m.length) throw new InputError(`Method not found: ${a.name}`); return { text: m.slice(0, 8).map((q) => `// 0x${q.token.toString(16)}\n${n.il(q)}`).join('\n\n'), limits: m.length > 8 ? [`${plural(m.length, 'method')} match: the first 8 are shown`] : [] }; }
        case 'resources': return L(n.resources());
        case 'xaml': {
          const docs = uiDocs(n, x.data), read = (d: (typeof docs)[number]) => { try { return d.doc(); } catch { return null; } };
          if (!docs.length) return { data: 'no WPF document in this assembly (its interface, if any, is built by code, Windows Forms or another toolkit)' };
          if (a.name) {
            const k = a.name.toLowerCase().replace(/\\/g, '/').replace(/\.(?:baml|xaml)$/, ''), is = (d: (typeof docs)[number]) => d.path.toLowerCase().replace(/\.xaml$/, '');
            let hit = docs.filter((d) => is(d) === k); if (!hit.length) hit = docs.filter((d) => is(d).endsWith(`/${k}`)); if (!hit.length) hit = docs.filter((d) => is(d).includes(k) || read(d)?.cls?.toLowerCase().endsWith(k.replace(/\//g, '.')));
            if (hit.length !== 1) throw new InputError(hit.length ? `“${a.name}” matches ${plural(hit.length, 'document')}: ${cutText(hit.map((d) => d.path).join(', '), 600)}` : `Document not found: ${a.name}`);
            const r = hit[0].doc();
            return { text: r.xaml, limits: r.problems, next: r.cls ? [`dotnet view=type name=${r.cls}`] : [] };
          }
          const all = docs.map((d) => ({ d, r: read(d) })), hit = all.filter(({ d, r }) => !f || f.test(d.path) || f.test(r?.cls ?? '') || f.test(r?.xaml ?? '')), p = page(hit, a), bad = all.filter((q) => !q.r).length;
          return { data: p.items.map(({ d, r }) => (r ? { document: d.path, root: r.root, ...(r.cls ? { class: r.cls } : {}), elements: r.elements, ...(r.named.length ? { named: cutList(r.named.map((q) => `${q.name}: ${q.type}`), 12) } : {}), ...(r.handlers.length ? { events: cutList(r.handlers.map((h) => `${h.element} · ${h.event} → ${h.handler}`), 20) } : {}), ...(r.bindings.length ? { bindings: cutList([...new Set(r.bindings.map((q) => q.path))], 12) } : {}), ...(r.sources.length ? { merges: cutList(r.sources, 12) } : {}), ...(r.problems.length ? { problems: r.problems } : {}) } : { document: d.path, problem: 'unreadable' })), limits: [...(bad ? [`${plural(bad, 'document')} unreadable`] : []), ...p.more], next: ['dotnet view=xaml name=<document>'] };
        }
        case 'features': {
          const r = x.slot('net-features', () => features(n)), T = (s: unknown) => !f || f.test(JSON.stringify(s)), lists = ['enums', 'enum_arguments', 'guids', 'options', 'keys_read', 'settings', 'commands'] as const;
          const note = [...(r.unread ? [`${r.unread} method bodies unreadable: what they use is missing`] : []), 'a value computed, taken from a variable or chosen between two branches is not attributed'];
          const row = (e: any) => (e.members ? { ...e, members: cutList(e.members, a.name ? 400 : 14) } : e);
          if (a.name) { const k = a.name.toLowerCase().replace(/[ -]/g, '_') as (typeof lists)[number]; if (!lists.includes(k)) throw new InputError(`Lists: ${lists.join(', ')}`); const o = L((r[k] as any[]).filter(T).map(row)); return { ...o, limits: [...o.limits, ...note] }; }
          const top = (k: (typeof lists)[number], m: number) => { const l = (r[k] as any[]).filter(T); return l.length ? { [k]: cutList(l.map(row), m) } : {}; }, uses = new Map<string, number>(); for (const s of r.enum_arguments) if (T(s)) uses.set(s.enum, (uses.get(s.enum) ?? 0) + 1);
          const data = { ...top('enums', 25), ...(uses.size ? { enum_values_passed: topCounts([...uses], 25) } : {}), ...top('options', 40), ...top('keys_read', 40), ...top('settings', 40), ...top('commands', 40), ...top('guids', 25) };
          return { data: Object.keys(data).length ? data : 'no enumeration, GUID, option, setting or key in this assembly', limits: note, next: ['dotnet view=features name=enum_arguments', 'dotnet view=features name=guids'] };
        }
        case 'debug': if (!n.debugInfo) throw new InputError('No portable PDB: neither embedded nor next to the file (.pdb). A Windows PDB (MSF) opens with pdb.'); return { data: n.debugInfo.overview() };
        case 'sources': { const q = n.debugInfo; if (!q) throw new InputError('No portable PDB.'); if (a.name) { const d = q.docs.find((z) => z.name === a.name) ?? q.docs.find((z) => z.name.toLowerCase().endsWith(a.name!.toLowerCase())); if (!d) throw new InputError('Document not found.'); if (!d.source) throw new InputError('This document is not embedded in the PDB.'); return { text: d.source() }; } return L(q.docs.filter((z) => !f || f.test(z.name)).map((z) => ({ document: z.name, language: z.language, embedded: z.source ? 'yes' : 'no', hash: z.hash }))); }
        case 'references': return L(n.references());
        case 'pinvoke': return L(n.pinvokes());
        case 'strings': { const out: any[] = []; let unread = 0; for (const ty of n.types) for (const m of ty.methods) { if (out.length > 20000) break; const b = (() => { try { return n.body(m); } catch { unread++; return null; } })(); for (const i of b?.ins ?? []) if (i.op === 'ldstr') { const s = typeof i.arg === 'string' ? i.arg : n.userString(i.arg); if (!f || f.test(s)) out.push({ method: `${ty.full}.${m.name}`, string: cutText(s, 300) }); } } const r = L(out); if (out.length > 20000) r.limits.unshift(STOP(20000, 'strings')); if (unread) r.limits.push(`${unread} method bodies unreadable: their strings are missing`); return r; }
        case 'search': { const q = rx(need(a.filter, 'filter'))!, out: any[] = []; for (const ty of n.types) { if (q.test(ty.full)) out.push({ kind: ty.kind, name: ty.full }); for (const m of ty.methods) if (q.test(m.name)) out.push({ kind: 'method', name: `${ty.full}.${m.name}`, token: '0x' + m.token.toString(16) }); for (const g of ty.fields) if (q.test(g.name)) out.push({ kind: 'field', name: `${ty.full}.${g.name}`, type: g.type }); } return L(out); }
        case 'export': { const dir = outDir(c, need(a.out, 'out')); let ok = 0; const bad: string[] = []; const top = n.types.filter((q) => !q.full.includes('+') && !q.full.includes('/') && q.name !== '<Module>' && (!f || f.test(q.full))); for (const ty of top) { try { put(dir, `${(ty.ns || '_').replace(/\./g, '/')}/${ty.name.replace(/[<>`|]/g, '_')}.cs`, n.typeSource(ty, true)); ok++; } catch (e: any) { bad.push(`${ty.full}: ${e.message}`); } c.progress(ok, top.length, ty.full); } let pages = 0; for (const d of uiDocs(n, x.data)) { if (f && !f.test(d.path)) continue; try { put(dir, d.path, d.doc().xaml); pages++; } catch (e: any) { bad.push(`${d.path}: ${e.message}`); } } if (bad.length) put(dir, 'FAILURES.txt', bad.join('\n')); return { data: { folder: dir, types: ok, ...(pages ? { xaml_documents: pages } : {}), failures: bad.length, failure_examples: bad.slice(0, 8) }, limits: bad.length > 8 ? [`${plural(bad.length, 'failure')}: the first 8 are shown, all are in FAILURES.txt`] : [] }; }
      }
      const asm = n.assembly(), ent = n.entryToken ? n.tokenInfo(n.entryToken).text : '', pages = uiDocs(n, x.data).length;
      return { data: { assembly: asm, runtime: n.version, flags: n.flags, entry_point: ent, types: n.types.length, methods: n.types.reduce((s, q) => s + q.methods.length, 0), references: n.references().map((r) => `${r.name} ${r.version}`), resources: n.resources().length, pinvoke: n.pinvokes().length, ...(pages ? { wpf_documents: pages } : {}), namespaces: cutList([...new Set(n.types.map((q: NetType) => q.ns))].filter(Boolean), 60), obfuscation_hints: n.obfuscation() }, next: ['dotnet view=types', 'dotnet view=type name=…', ...(pages ? ['dotnet view=xaml'] : []), 'dotnet view=features', 'dotnet view=export out=…'] };
    },
  },
  {
    name: 'java', group: 'managed', title: 'Java', core: true, desc: 'Class, JAR, WAR, DEX or APK: Java source (embedded Vineflower + fallback decompiler), bytecode, search, references, signature, project export.',
    input: { target: TARGET, view: t.oneOf(['overview', 'classes', 'class', 'methods', 'method', 'bytecode', 'members', 'search', 'xrefs', 'strings', 'signature', 'maven', 'export'] as const, 'view', { def: 'overview' }), name: t.str('class, method “Class.method”, or name to look for'), filter: t.str('regex'), out: t.str('folder (export)'), max: t.int('maximum number of classes (export)', { def: 20000 }), timeout: t.int('seconds per class', { def: 90 }), ...PAGE },
    run: async (a, c) => {
      const x = c.target(), j = java(x), f = rx(a.filter), L = (l: any[], extra: string[] = []) => { const p = page(l, a); return { data: p.items, limits: [...extra, ...p.more] }; };
      switch (a.view) {
        case 'classes': return L(j.names.filter((n) => !f || f.test(n.replace(/\//g, '.'))).map((n) => n.replace(/\//g, '.')));
        case 'class': { const n = findClass(j.names, need(a.name, 'name')); const r = await decompileClass(n, j.prov, { signal: c.signal, timeoutMs: a.timeout * 1000 }); return { text: r.code, limits: r.failed.map((q) => `${q.method}: ${q.how}`) }; }
        case 'methods': { const out: any[] = []; let bad = 0; for (const n of j.names) { let k: JavaClass; try { k = j.get(n); } catch { bad++; continue; } for (const m of k.methods) if (!f || f.test(`${k.dotted}.${m.name}`)) out.push({ method: `${k.dotted}.${m.name}`, signature: k.decl(m), bytes: m.code?.len ?? 0 }); } return L(out, bad ? [`${plural(bad, 'unreadable class', 'unreadable classes')} not listed`] : []); }
        case 'method': { const { cls, name } = memberOf(j.names, need(a.name, 'name')); if (!name) { const r = await decompileClass(cls, j.prov, { signal: c.signal, timeoutMs: a.timeout * 1000 }); return { text: r.code, limits: r.failed.map((q) => `${q.method}: ${q.how}`) }; } return methodText(j.prov, j.get(cls), name, { signal: c.signal, timeoutMs: a.timeout * 1000 }); }
        case 'bytecode': { const { cls, name } = memberOf(j.names, need(a.name, 'name')), k = j.get(cls), l = k.methods.filter((m) => (!name || m.name === name) && (!f || f.test(m.name))); if (!l.length) throw new InputError(`Methods of this class: ${cutText(k.methods.map((m) => m.name).join(', '), 600)}`); return { text: `${k.summary()}  // ${k.javaVersion}\n\n${l.map((m) => k.asm(m)).join('\n\n')}` }; }
        case 'members': { const k = j.get(findClass(j.names, need(a.name, 'name'))); return { text: `${k.summary()}  // ${k.javaVersion}, source ${k.sourceFile || '?'}\n\n${k.fields.map((m) => `  ${k.decl(m)};`).join('\n')}\n\n${k.methods.map((m) => `  ${k.decl(m)};`).join('\n')}` }; }
        case 'search': { const q = rx(need(a.filter ?? a.name, 'filter'))!, out: any[] = []; let bad = 0; for (const n of j.names) { let k: JavaClass; try { k = j.get(n); } catch { bad++; continue; } if (q.test(k.dotted)) out.push({ kind: k.kind, name: k.dotted }); for (const m of k.methods) if (q.test(m.name)) out.push({ kind: 'method', name: `${k.dotted}.${m.name}`, signature: m.desc }); for (const m of k.fields) if (q.test(m.name)) out.push({ kind: 'field', name: `${k.dotted}.${m.name}`, signature: m.desc }); if (out.length > 5000) break; } return L(out, [...(out.length > 5000 ? [STOP(5000, 'matches')] : []), ...(bad ? [`${bad} unreadable classes not searched`] : [])]); }
        case 'xrefs': { const q = rx(need(a.name ?? a.filter, 'name'))!, out: any[] = []; let bad = 0; for (const n of j.names) { let k: JavaClass; try { k = j.get(n); } catch { bad++; continue; } for (const m of k.methods) { if (!m.code) continue; const seen = new Set<string>(); for (const i of k.ins(m)) { const key = i.ref ? `${i.ref.cls.replace(/\//g, '.')}.${i.ref.name}` : i.str; if (key && q.test(key) && !seen.has(key)) { seen.add(key); out.push({ from: `${k.dotted}.${m.name}`, instruction: i.op, to: i.str !== undefined ? JSON.stringify(cutText(i.str, 100)) : cutText(i.args, 140) }); } } } if (out.length > 5000) break; } return L(out, [...(out.length > 5000 ? [STOP(5000, 'references')] : []), ...(bad ? [`${bad} unreadable classes not searched`] : [])]); }
        case 'strings': { const out = new Map<string, string>(); let bad = 0; for (const n of j.names) { try { for (const s of j.get(n).strings()) if (s.length > 2 && (!f || f.test(s)) && !out.has(s)) out.set(s, n.replace(/\//g, '.')); } catch { bad++; } if (out.size > 50000) break; } return L([...out].map(([str, cls]) => ({ string: cutText(str, 300), class: cls })), [...(out.size > 50000 ? [STOP(50000, 'strings')] : []), ...(bad ? [`${bad} unreadable classes not read`] : [])]); }
        case 'signature': return { data: j.archive ? jarSignature(j.archive) : 'not applicable' };
        case 'maven': { const p = page((j.archive?.entries ?? []).filter((e) => /pom\.properties$|META-INF\/MANIFEST\.MF$|build-info/.test(e.path)), a); return { data: p.items.map((e) => ({ file: e.path, content: cutText(e.read().toString('utf8'), 4000) })), limits: p.more }; }
        case 'export': return exportJava(x, c, { ...a, out: need(a.out, 'out') });
      }
      const to = new Map<string, number>(), pk = new Map<string, number>(), cf = x.ident.type !== 'apk' && x.ident.type !== 'dex';
      let unread = 0;
      for (const n of j.names) { const k = n.split('/').slice(0, 3).join('.').replace(/\.[^.]*$/, ''); pk.set(k, (pk.get(k) ?? 0) + 1); }
      if (cf) for (const n of j.names.slice(0, 4000)) { try { const b = j.prov.bytes(n)!; const v = `Java ${Buffer.from(b.buffer, b.byteOffset).readUInt16BE(6) - 44}`; to.set(v, (to.get(v) ?? 0) + 1); } catch { unread++; } }
      const mf = j.archive?.entries.find((e) => e.path === 'META-INF/MANIFEST.MF');
      return { data: { classes: j.names.length, versions: Object.fromEntries(to), packages: topCounts(pk, 25), manifest: cutText(mf?.read().toString('utf8'), 4000), internal_modules: j.archive ? cutList(j.archive.entries.filter((e) => /\.(jar|war)$/.test(e.path)).map((e) => e.path), 50) : undefined }, limits: [...(cf ? capNote(j.names.length, 4000, 'classes').map((s) => `class file versions: ${s}`) : []), ...(unread ? [`${unread} class files unreadable: version not counted`] : [])], next: ['java view=class name=…', 'java view=export out=…'] };
    },
  },
  {
    name: 'android', group: 'mobile', title: 'Android', core: true, desc: 'APK, DEX, AXML, ARSC: manifest, permissions, components, verified signatures (v1–v3.1), resources, classes, Java, smali, references, JNI, frameworks.',
    input: { target: TARGET, view: t.oneOf(['overview', 'manifest', 'signature', 'resources', 'classes', 'class', 'methods', 'method', 'smali', 'search', 'xrefs', 'strings', 'jni', 'files', 'export'] as const, 'view', { def: 'overview' }), name: t.str('class, method “Class.method”, resource or file'), filter: t.str('regex'), out: t.str('folder (export)'), max: t.int('maximum number of classes', { def: 20000 }), ...PAGE },
    run: async (a, c) => {
      const x = c.target(), f = rx(a.filter), L = (l: any[], extra: string[] = []) => { const p = page(l, a); return { data: p.items, limits: [...extra, ...p.more] }; };
      if (x.ident.type === 'axml') return { text: xmlText(parseAxml(x.data)) };
      if (x.ident.type === 'arsc') return L(new Arsc(x.data).find(a.name ?? a.filter ?? '').map((e) => ({ id: '0x' + e.id.toString(16), name: `${e.type}/${e.name}`, values: cutList(e.values.map((v) => `${v.config}=${v.value}`), 20) })));
      const d = android(x);
      const cls = (): DClass => d.env.all.get(`L${findClass(d.names, need(a.name, 'name'))};`)!;
      switch (a.view) {
        case 'manifest': return { text: apkOf(x).manifestXml };
        case 'signature': return { data: apkOf(x).signatures() };
        case 'jni': return { data: apkOf(x).jni() };
        case 'files': return L(apkOf(x).zip.entries.filter((e) => !f || f.test(e.path)).map((e) => ({ file: e.path, size: e.size })));
        case 'resources': { const ar = apkOf(x).arsc; if (!ar) throw new InputError('No resources.arsc.'); if (!a.name && !a.filter) { const by: any = {}; for (const e of ar.entries.values()) by[e.type] = (by[e.type] ?? 0) + 1; return { data: { packages: ar.packages, total: ar.entries.size, types: by } }; } return L(ar.find(a.name ?? a.filter).map((e) => ({ id: '0x' + e.id.toString(16), name: `${e.type}/${e.name}`, values: cutList(e.values.map((v) => cutText(`${v.config}=${v.bag ? v.bag.slice(0, 6).map((q) => `${q.key}:${q.value}`).join(',') + (v.bag.length > 6 ? ` (+${plural(v.bag.length - 6, 'item')})` : '') : v.value}`, 160)), 20) }))); }
        case 'classes': return L(d.names.filter((n) => !f || f.test(n.replace(/\//g, '.'))).map((n) => { const k = d.env.all.get(`L${n};`)!; return { class: n.replace(/\//g, '.'), parent: k.superName.slice(1, -1).replace(/\//g, '.'), methods: k.methods.length, fields: k.fields.length, dex: k.dex.name }; }));
        case 'class': { const r = await decompileClass(cls().name.slice(1, -1), d.prov, { signal: c.signal, timeoutMs: 90_000 }); return { text: r.code, limits: r.failed.map((q) => `${q.method}: ${q.how}`) }; }
        case 'smali': { const { cls: q, name } = memberOf(d.names, need(a.name, 'name')), k = d.env.all.get(`L${q};`)!, l = name ? k.methods.filter((m) => m.name === name) : []; if (name && !l.length) throw new InputError(`Methods of this class: ${cutText(k.methods.map((m) => m.name).join(', '), 600)}`); return { text: name ? l.map((m) => k.dex.smali(k, m).trim()).join('\n\n') : k.dex.smali(k) }; }
        case 'methods': { const out: any[] = []; for (const k of d.env.all.values()) { const nm = k.name.slice(1, -1).replace(/\//g, '.'); for (const m of k.methods) if (!f || f.test(`${nm}.${m.name}`)) out.push({ method: `${nm}.${m.name}`, signature: prettyMethod(m).slice(prettyMethod(m).indexOf('(')), ...(m.flags & 0x100 ? { native: 'yes' } : {}), dex: k.dex.name }); } return L(out); }
        case 'method': { const { cls: q, name } = memberOf(d.names, need(a.name, 'name')); if (!name) { const r = await decompileClass(q, d.prov, { signal: c.signal, timeoutMs: 90_000 }); return { text: r.code, limits: r.failed.map((z) => `${z.method}: ${z.how}`) }; } const k = d.env.all.get(`L${q};`)!, r = await methodText(d.prov, new JavaClass(d.prov.bytes(q)!), name, { signal: c.signal, timeoutMs: 90_000 }); return { text: `${r.text}\n\n/*\n${k.methods.filter((m) => m.name === name).map((m) => k.dex.smali(k, m).trim()).join('\n\n')}\n*/`, limits: r.limits }; }
        case 'search': { const q = rx(need(a.filter ?? a.name, 'filter'))!, out: any[] = []; for (const k of d.env.all.values()) { const nm = k.name.slice(1, -1).replace(/\//g, '.'); if (q.test(nm)) out.push({ kind: 'class', name: nm }); for (const m of k.methods) if (q.test(m.name)) out.push({ kind: 'method', name: `${nm}.${m.name}${m.desc}` }); for (const g of k.fields) if (q.test(g.name)) out.push({ kind: 'field', name: `${nm}.${g.name}`, type: g.type }); if (out.length > 5000) break; } return L(out, out.length > 5000 ? [STOP(5000, 'matches')] : []); }
        case 'xrefs': { const q = rx(need(a.name ?? a.filter, 'name'))!, out: any[] = []; for (const dx of d.dex) for (const [k, l] of dx.xrefs) { const raw = k.slice(2), name = k[0] === 's' ? raw : readable(raw); if (q.test(raw) || (name !== raw && q.test(name))) for (const r of l) { out.push({ target: cutText(k[0] === 's' ? JSON.stringify(raw) : name, 160), kind: ({ s: 'string', f: 'field', m: 'call', t: 'type' } as any)[k[0]], from: prettyMethod(r.m).split('(')[0], position: r.pc }); if (out.length > 5000) return L(out, [STOP(5000, 'references')]); } } return L(out); }
        case 'strings': { const s = new Set<string>(); for (const dx of d.dex) for (const q of dx.strings()) if (q.length > 2 && (!f || f.test(q))) s.add(q); return L([...s].map((q) => cutText(q, 300))); }
        case 'export': return exportJava(x, c, { ...a, out: need(a.out, 'out') });
      }
      if (!d.apk) return { data: { dex: d.dex.map((q) => ({ name: q.name, version: q.version, classes: q.nClasses, methods: q.nMethods, strings: q.nStrings })) }, next: ['android view=classes', 'android view=class name=…'] };
      return { data: d.apk.summary(), next: ['android view=manifest', 'android view=signature', 'android view=jni', 'android view=class name=…'] };
    },
  },
  {
    name: 'python', group: 'managed', title: 'Python', core: true, desc: 'Python bytecode (.pyc 2.7 to 3.14): reconstructed source, disassembly, constants, names; PyInstaller archives.',
    input: { target: TARGET, view: t.oneOf(['source', 'disassemble', 'overview', 'names', 'pyinstaller'] as const, 'view', { def: 'source' }), name: t.str('function or class'), version: t.str('force the version, e.g. 3.11'), out: t.str('folder (PyInstaller extraction)') },
    run: async (a, c) => {
      const x = c.target();
      if (a.view === 'pyinstaller' || (x.isNative && a.view === 'source')) return pyinstaller(x, c, a);
      const p = py(x, a.version), all = allCodes(p.code);
      const pick = a.name ? all.filter((q) => q.path === a.name || q.path.endsWith('.' + a.name) || q.code.name === a.name) : all;
      if (!pick.length) throw new InputError(`Functions: ${cutText(all.map((q) => q.path).join(', '), 800)}`);
      const head = { python: p.ver, magic: p.magic, date: p.mtime, source_size: p.size, hash: p.hash };
      if (a.view === 'overview') return { data: { ...head, file: p.code.filename, codes: all.map(({ path, code: k }) => ({ path: path, line: k.line, arguments: k.argcount, instructions: k.code.length / 2, options: flagNames(k.flags).join(' ') })) } };
      if (a.view === 'names') return { data: all.map(({ path, code: k }) => ({ path: path, names: cutText(k.names.join(' '), 1000), variables: cutText(k.varnames.join(' '), 600), constants: cutText(k.consts.filter((v) => !isCode(v)).map((v) => pyRepr(v)).join(' '), 1000) })) };
      if (a.view === 'disassemble') return { text: pick.map((q) => `# ${q.path} (line ${q.code.line})\n${disText(q.code)}`).join('\n\n') };
      const r = a.name ? decompileCode(pick[0].code) : decompilePyc(p);
      return { text: r.source, limits: [`Python ${p.ver}; functions reconstructed ${r.stats.ok}/${r.stats.total}${r.stats.failed.length ? `; as disassembly: ${r.stats.failed.slice(0, 6).map((q: any) => `${q.path} (${q.why})`).join(', ')}${r.stats.failed.length > 6 ? ` (+${r.stats.failed.length - 6} others)` : ''}` : ''}`] };
    },
  },
  {
    name: 'wasm', group: 'managed', title: 'WebAssembly', core: true, desc: 'WebAssembly module (MVP, SIMD, threads, GC, exceptions): sections, imports, exports, structured pseudo-code, WAT, data, call graph, comparison.',
    input: { target: TARGET, view: t.oneOf(['overview', 'functions', 'decompile', 'wat', 'imports', 'exports', 'types', 'data', 'strings', 'callers', 'custom', 'compare', 'export'] as const, 'view', { def: 'overview' }), name: t.strs('functions (name, export or index)'), filter: t.str('regex'), other: t.str('second module (compare)'), out: t.str('output file (export)'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), w = wasm(x), f = rx(a.filter), L = (l: any[]) => { const p = page(l, a); return { data: p.items, limits: [...p.more, ...w.warnings] }; };
      const fns = () => { if (!a.name?.length) throw new InputError('Give “name”.'); return a.name.map((q: string) => { try { return w.find(q); } catch (e: any) { throw new InputError(e.message); } }); };
      switch (a.view) {
        case 'functions': return L(w.funcs.filter((q) => !f || f.test(q.name)).map((q) => ({ index: q.index, name: q.name, type: w.sig(q.type), size: q.end - q.start, import: q.import ? 'yes' : '', exports: q.exports.join(', ') })));
        case 'decompile': return { text: fns().map((q: any) => `// #${q.index}\n${w.decompile(q)}`).join('\n\n') };
        case 'wat': return { text: fns().map((q: any) => w.wat(q)).join('\n\n') };
        case 'imports': return L(w.imports.filter((q) => !f || f.test(`${q.module}.${q.name}`)));
        case 'exports': return L(w.exports.filter((q) => !f || f.test(q.name)).map((q) => ({ ...q, type: q.kind === 'func' ? w.sig(w.funcs[q.index]?.type ?? -1) : '' })));
        case 'types': return L(w.types.map((q, i) => ({ index: i, shape: q.kind === 'func' ? w.sig(i) : `${q.kind} { ${q.fields!.map((g) => (g.mut ? 'mut ' : '') + g.type).join(', ')} }` })));
        case 'data': return L(w.datas.map((q) => ({ index: q.index, address: q.passive ? 'passive' : Number.isNaN(q.offset) ? q.dyn : '0x' + q.offset.toString(16), size: q.data.length, file: '0x' + q.fileOff.toString(16), start: q.data.subarray(0, 24).toString('latin1').replace(/[^\x20-\x7e]/g, '.') })));
        case 'strings': { const out: any[] = []; for (const q of w.datas) for (const m of q.data.toString('latin1').matchAll(/[\x20-\x7e\t]{5,}/g)) if (!f || f.test(m[0])) out.push({ address: q.passive ? `seg${q.index}+${m.index}` : '0x' + (q.offset + m.index!).toString(16), text: cutText(m[0], 300) }); return L(out); }
        case 'callers': return { data: fns().map((q: any) => ({ function: q.name, callers: w.callers(q.index).map((i) => `${w.funcs[i].name} (#${i})`), callees: [...(w.calls.get(q.index) ?? [])].map((i) => `${w.funcs[i]?.name} (#${i})`) })) };
        case 'custom': return { data: { sections: w.customs, producers: w.producers, features: w.features, source_map: w.sourceMap, debug_info: w.debugInfo } };
        case 'compare': return { data: compareWasm(w, new Wasm(c.session.get(need(a.other, 'other')).data)) };
        case 'export': { c.session.need('write', 'the export'); const o = c.session.path(need(a.out, 'out')); if (existsSync(o)) throw new InputError(`“${o}” already exists.`); let bad = 0; const parts = w.funcs.filter((q) => !q.import && (!f || f.test(q.name))).map((q) => { try { return `// #${q.index}\n${w.decompile(q)}`; } catch (e: any) { bad++; return `// #${q.index} ${q.name}: ${e.message}`; } }); writeNew(o, parts.join('\n\n')); return { data: { file: o, functions: parts.length, failures: bad } }; }
      }
      return { data: { module: w.moduleName || undefined, sections: w.sections.map((s) => `${s.name} ${s.size}`).join(', '), types: w.types.length, imports: w.imports.length, functions: w.funcs.length - w.nImports, exports: w.exports.length, tables: w.tables, memories: w.mems, globals: w.globals.length, data: w.datas.length, startup: w.start >= 0 ? w.funcs[w.start]?.name : undefined, producers: w.producers, features: w.features, source_map: w.sourceMap, warnings: w.warnings }, next: ['wasm view=functions', 'wasm view=decompile name=…'] };
    },
  },
  {
    name: 'evm', group: 'managed', title: 'EVM contracts', desc: 'Ethereum contract (binary, hexadecimal or JSON bytecode): functions, arguments, mutability, storage, proxy, disassembly, pseudo-code.',
    input: { target: TARGET, view: t.oneOf(['overview', 'functions', 'disassemble', 'decompile', 'metadata'] as const, 'view', { def: 'overview' }), name: t.str('selector (8 hex) or offset'), ...PAGE },
    run: async (a, c) => {
      let b = evmBytes(c.target().data);
      const rt = evmRuntime(b);
      const limits = rt ? [`initialization code detected: runtime code at 0x${rt.off.toString(16)}`] : [];
      if (rt) b = rt.code as Buffer;
      if (a.view === 'metadata') return { data: evmMetadata(b) ?? 'no metadata' };
      if (a.view === 'disassemble') { const p = page(evmDisasm(b), { offset: a.offset, limit: a.limit === 100 ? 2000 : a.limit }); return { text: p.items.map((i) => `${i.pc.toString(16).padStart(6, '0')} ${i.op}${i.arg ? ' ' + i.arg : ''}`).join('\n'), limits: [...limits, ...p.more] }; }
      const i = await evmInfo(b);
      if (a.view === 'decompile') { let off = 0; if (a.name) { const s = String(a.name).replace(/^0x/, ''), fn = i.functions?.find((q: any) => q.selector === s.padStart(8, '0')); off = fn ? fn.bytecodeOffset : Number(a.name); } return { text: a.name ? evmDecompile(b, off) : (i.functions ?? []).map((q: any) => `function ${q.selector}(${q.arguments ?? ''}) ${q.stateMutability ?? ''} {\n${evmDecompile(b, q.bytecodeOffset, { maxBlocks: 200 }).split('\n').map((l) => '  ' + l).join('\n')}\n}`).join('\n\n') || evmDecompile(b, 0), limits }; }
      return { data: { size: b.length, functions: (i.functions ?? []).map((q: any) => ({ selector: '0x' + q.selector, arguments: q.arguments, mutability: q.stateMutability, position: q.bytecodeOffset })), storage: i.storage, proxy: i.proxy, metadata: evmMetadata(b) }, limits, next: ['evm view=decompile name=<selector>'] };
    },
  },
  {
    name: 'lua', group: 'managed', title: 'Lua', desc: 'Lua 5.1 to 5.4 and LuaJIT bytecode: pseudo-source, disassembly, constants.', input: { target: TARGET, view: t.oneOf(['source', 'disassemble', 'overview'] as const, 'view', { def: 'source' }) },
    run: (a, c) => { let f; try { f = parseLua(c.target().data); } catch (e: any) { throw new InputError(e.message); } if (a.view === 'overview') return { data: { version: f.ver, stripped: f.stripped, functions: f.all.map((q) => ({ id: q.id, source: q.source, lines: `${q.line}-${q.lastLine}`, parameters: q.params, instructions: q.code.length })) } }; return { text: a.view === 'disassemble' ? f.all.map((q) => luaDis(f, q)).join('\n\n') : luaDecompile(f, f.fn), limits: f.stripped ? ['variable names missing from the file'] : [] }; },
  },
  {
    name: 'hermes', group: 'managed', title: 'Hermes (React Native)', desc: 'Hermes bytecode (bundle or APK): functions, pseudo-JavaScript, disassembly, strings, references, export.', input: { target: TARGET, view: t.oneOf(['overview', 'functions', 'decompile', 'disassemble', 'strings', 'xrefs', 'export'] as const, 'view', { def: 'overview' }), name: t.strs('function identifiers or names'), filter: t.str('regex'), out: t.str('file (export)'), ...PAGE },
    run: (a, c) => {
      const h = hermes(c.target()), f = rx(a.filter), L = (l: any[]) => { const p = page(l, a); return { data: p.items, limits: [...p.more, ...h.warnings] }; };
      const cut: string[] = [], fns = () => { if (!a.name?.length) throw new InputError('Give “name”.'); return a.name.flatMap((q: string) => { const n = Number(q.replace(/^.*#/, '')); const l = /^(\w*#)?\d+$/.test(q) && h.funcs[n] ? [h.funcs[n]] : h.funcs.filter((z) => z.name === q); if (!l.length) throw new InputError(`Function not found: ${q}`); if (l.length > 20) cut.push(`${plural(l.length, 'function')} are named ${q}: the first 20 are shown (give #id)`); return l.slice(0, 20); }); };
      switch (a.view) {
        case 'functions': return L(h.funcs.filter((q) => !f || f.test(q.name)).map((q) => ({ id: q.id, name: q.name, parameters: q.params, bytes: q.size, registers: q.frame })));
        case 'decompile': return { text: fns().map((q: any) => h.decompile(q)).join('\n\n'), limits: cut };
        case 'disassemble': return { text: fns().map((q: any) => h.disasm(q)).join('\n\n'), limits: cut };
        case 'strings': return L(h.strings.map((s, i) => ({ i, s })).filter((q) => q.s.length > 1 && (!f || f.test(q.s))).map((q) => ({ id: q.i, text: cutText(q.s, 300), identifier: h.identifiers.has(q.i) ? 'yes' : '' })));
        case 'xrefs': return L(h.usesOf((s) => (rx(need(a.filter, 'filter'))!).test(s)).map((q) => ({ function: h.fname(q.f.id), string: cutText(q.s, 160) })));
        case 'export': { c.session.need('write', 'the export'); const o = c.session.path(need(a.out, 'out')); if (existsSync(o)) throw new InputError(`“${o}” already exists.`); const parts: string[] = []; let bad = 0; for (const q of h.funcs) { if (f && !f.test(q.name)) continue; try { parts.push(h.decompile(q)); } catch (e: any) { bad++; parts.push(`// #${q.id} ${q.name}: ${e.message}`); } } writeNew(o, parts.join('\n\n')); return { data: { file: o, functions: parts.length, failures: bad } }; }
      }
      return { data: { version: h.version, functions: h.funcs.length, strings: h.strings.length, identifiers: h.identifiers.size, source_hash: h.hash, header: h.header, warnings: h.warnings }, next: ['hermes view=xrefs filter=https', 'hermes view=decompile name=0'] };
    },
  },
  {
    name: 'beam', group: 'managed', title: 'Erlang / Elixir', desc: 'BEAM module: exports, imports, code, pseudo-Erlang, kept abstract code, literals.', input: { target: TARGET, view: t.oneOf(['overview', 'functions', 'source', 'asm', 'abstract', 'literals'] as const, 'view', { def: 'overview' }), name: t.str('function'), ...PAGE },
    run: (a, c) => {
      const b: Beam = c.target().slot('beam', () => { try { return new Beam(c.target().data); } catch (e: any) { throw new InputError(e.message); } });
      const sel = b.funcs.filter((q) => !a.name || q.name === a.name || `${q.name}/${q.arity}` === a.name || q.name.replace(/'/g, '') === a.name);
      if (a.view === 'functions') { const p = page(b.funcs.map((q) => ({ name: `${q.name}/${q.arity}`, exported: q.exported ? 'yes' : '', instructions: q.code.length })), a); return { data: p.items, limits: p.more }; }
      if (a.view === 'source' || a.view === 'asm') return { text: sel.map((q) => (a.view === 'asm' ? b.asm(q) : b.pseudo(q))).join('\n\n') };
      if (a.view === 'abstract') { const v = b.abstract(); return { text: v ? cutText(erl(v), 400_000) : 'Abstract code not kept (compiled without debug_info).' }; }
      if (a.view === 'literals') { const p = page(b.literals.map((v) => cutText(erl(v), 300)), a); return { data: p.items, limits: p.more }; }
      return { data: { module: b.module, exports: b.exports.map((e) => `${e.name}/${e.arity}`), imports: b.imports.map((e) => `${e.mod}:${e.fun}/${e.arity}`), functions: b.funcs.length, anonymous_functions: b.lambdas.length, debug_info: !!b.abstract(), ...b.attributes(), warnings: b.warnings } };
    },
  },
  {
    name: 'il2cpp', group: 'managed', title: 'Unity IL2CPP', desc: 'global-metadata.dat: classes, methods, fields, strings; with the native binary, attaches the names to the functions (renaming possible).', input: { target: TARGET, view: t.oneOf(['overview', 'classes', 'class', 'methods', 'strings', 'link'] as const, 'view', { def: 'overview' }), binary: t.str('libil2cpp.so or GameAssembly.dll (link)'), apply: t.bool('rename the binary\'s functions', { def: false }), name: t.str('class'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), m: Il2Cpp = x.slot('il2cpp', () => { try { return new Il2Cpp(x.data); } catch (e: any) { throw new InputError(e.message); } }), f = rx(a.filter), L = (l: any[]) => { const p = page(l, a); return { data: p.items, limits: [...p.more, ...m.warnings] }; };
      if (a.view === 'classes') return L(m.types.filter((q) => !f || f.test(q.full)).map((q) => ({ class: q.full, image: m.images[q.image]?.name ?? '', methods: q.methodCount, fields: q.fieldCount })));
      if (a.view === 'methods') return L(m.methods.map((q) => m.methodName(q)).filter((q) => !f || f.test(q)).map((q) => ({ method: q })));
      if (a.view === 'class') { const ty = m.types.find((q) => q.full === a.name) ?? m.types.find((q) => q.name === a.name); if (!ty) throw new InputError(`Class not found: ${a.name}`); return { text: m.classText(ty) }; }
      if (a.view === 'strings') return L(m.literals.filter((q) => !f || f.test(q)).map((q) => cutText(q, 300)));
      if (a.view === 'link') { const t2 = c.session.get(need(a.binary, 'binary')), p = t2.program, map = m.link(p); const rows = [...map].map(([i, ad]) => ({ address: p.fmt(ad), method: m.methodName(m.methods[i]) })).filter((q) => !f || f.test(q.method)); if (a.apply) { let n = 0; for (const [i, ad] of map) { const nm = m.methodName(m.methods[i]); p.addSym({ addr: ad, name: nm, kind: 'func', size: 0, source: 'user' }); p.byName.set(nm, ad); n++; } if (t2.analyzed) for (const [i, ad] of map) { const fn = t2.analysis.funcs.get(ad); if (fn) fn.name = m.methodName(m.methods[i]); } c.session.current = x; return { data: { attached: n, examples: rows.slice(0, 10) } }; } c.session.current = x; return L(rows); }
      return { data: { version: m.version, layout: m.sub, images: m.images.map((q) => `${q.name} (${plural(q.typeCount, 'type')})`), types: m.types.length, methods: m.methods.length, fields: m.fields.length, literals: m.literals.length, warnings: m.warnings }, next: ['il2cpp view=link binary=GameAssembly.dll'] };
    },
  },
  { name: 'v8cache', group: 'managed', title: 'V8 code cache', desc: 'JavaScript compiled by V8 (bytenode .jsc, Node.js, Electron and Chrome code cache): exact V8 version found from its hash, Node.js releases or Chrome version that produced it, length of the source, options, names and strings of the script.', input: { target: TARGET, view: t.oneOf(['overview', 'strings'] as const, 'view', { def: 'overview' }), filter: t.str('regex on the strings'), ...PAGE }, run: (a, c) => { let v; try { v = v8Cache(c.target().data); } catch (e: any) { throw new InputError(e.message); } if (a.view === 'strings') { const f = rx(a.filter); const hit = v.strings.filter((s) => !f || f.test(s.text)), p = page(hit, a); return hit.length ? { data: p.items, limits: p.more } : { data: a.filter ? `None of the ${plural(v.strings.length, 'string')} matches ${a.filter}.` : 'No readable string in this cache: the script may be encrypted.' }; } return { data: { ...v.info, first_strings: v.strings.slice(0, 40).map((s) => s.text) }, limits: [...v.notes, ...(v.strings.length > 40 ? [`${v.strings.length} strings: the first 40 are shown (view=strings)`] : [])], next: ['v8cache view=strings'] }; } },
];

/** PyInstaller archives: extraction of the CArchive and the PYZ. */
async function pyinstaller(x: Target, c: Ctx, a: any): Promise<any> {
  const b = x.data, at = b.lastIndexOf(Buffer.from('4d45490c0b0a0b0e', 'hex'));
  if (at < 0) throw new InputError('No PyInstaller archive here (and this is not a .pyc).');
  const { inflateSync } = await import('node:zlib');
  const pkgLen = b.readUInt32BE(at + 8), tocPos = b.readUInt32BE(at + 12), tocLen = b.readUInt32BE(at + 16), pv = b.readUInt32BE(at + 20);
  const tail = b.length >= at + 88 && /python/i.test(b.toString('latin1', at + 24, at + 88)) ? 88 : 24, start = at + tail - pkgLen, ver = pv >= 100 ? `${Math.floor(pv / 100)}.${pv % 100}` : `${Math.floor(pv / 10)}.${pv % 10}`;
  const toc: { name: string; type: string; off: number; clen: number; len: number; comp: boolean }[] = [];
  for (let p = start + tocPos, e = p + tocLen; p + 18 <= e;) { const n = b.readUInt32BE(p); if (n < 18) break; toc.push({ off: start + b.readUInt32BE(p + 4), clen: b.readUInt32BE(p + 8), len: b.readUInt32BE(p + 12), comp: b[p + 16] === 1, type: String.fromCharCode(b[p + 17]), name: b.toString('utf8', p + 18, p + n).replace(/(?<!\0)\0+$/, '') }); p += n; }
  const read = (e: (typeof toc)[0]) => { const d = b.subarray(e.off, e.off + e.clen); return e.comp ? inflateSync(d) : d; };
  const pyz: { name: string; off: number; len: number; pkg: boolean }[] = [];
  let zb: Buffer = Buffer.alloc(0), pyzErr = '';
  const pe = toc.find((e) => e.type === 'z' || e.type === 'Z');
  if (pe) { zb = read(pe); if (zb.toString('latin1', 0, 3) !== 'PYZ') pyzErr = 'no PYZ signature'; else { const tp = zb.readUInt32BE(8); try { const v = parseMarshal(zb, knownVersion(ver), tp); const items: [any, any][] = v instanceof Map ? [...v] : (Array.isArray(v) ? v : []).map((q: any) => [q.v[0], q.v[1]]); for (const [k, q] of items) { const l = q.v ?? q; pyz.push({ name: String(k), pkg: !!l[0], off: Number(l[1]), len: Number(l[2]) }); } } catch (e: any) { pyzErr = e.message; } } }
  const names = [...toc.map((e) => ({ type: ({ s: 'script', m: 'module', M: 'package', z: 'PYZ', b: 'binary', x: 'data', o: 'option', d: 'dependency' } as any)[e.type] ?? e.type, name: e.name, size: e.len })), ...pyz.map((q) => ({ type: 'PYZ', name: q.name, size: q.len }))];
  const pz = pyzErr ? [`PYZ archive unreadable (${pyzErr}): its modules are not listed`] : [];
  if (!a.out) return { data: { python: ver, entries: toc.length, pyz_modules: pyz.length, scripts: toc.filter((e) => e.type === 's').map((e) => e.name), list: cutList(names, 1000) }, limits: pz, next: ['python view=pyinstaller out=<folder>'] };
  const dir = outDir(c, a.out);
  // The .pyc header is removed by PyInstaller: rebuild it
  const { pyTables } = await import('../managed/pyc.ts');
  const mg = Object.entries(pyTables().magics).filter(([, v]) => v === ver).map(([k]) => Number(k)).sort((p, q) => q - p)[0] ?? 0;
  const hdr = Buffer.alloc(Number(ver.split('.')[1]) >= 7 ? 16 : 12);
  hdr.writeUInt16LE(mg, 0); hdr[2] = 0x0d; hdr[3] = 0x0a;
  let n = 0, src = 0, noSrc = 0, notCode = 0, unread = 0, locked = 0;
  const emit = (name: string, body: Buffer) => { put(dir, `${name}.pyc`, Buffer.concat([hdr, body])); n++; try { const r = decompileCode(parseMarshal(body, knownVersion(ver))); put(dir, `source/${name}.py`, r.source); src++; } catch { noSrc++; } };
  for (const e of toc) { try { const d = read(e); if (e.type === 's' || e.type === 'm' || e.type === 'M') { if (isCode(parseMarshal(d, knownVersion(ver)))) emit(e.name, d); else notCode++; } else if (e.type !== 'z' && e.type !== 'Z' && e.type !== 'o') { put(dir, e.name, d); n++; } } catch { try { put(dir, e.name, read(e)); n++; } catch { unread++; } } c.progress(n, toc.length + pyz.length, e.name); }
  for (const q of pyz) { try { emit('PYZ/' + q.name.replace(/\./g, '/') + (q.pkg ? '/__init__' : ''), inflateSync(zb.subarray(q.off, q.off + q.len))); } catch { locked++; } c.progress(n, toc.length + pyz.length, q.name); }
  return { data: { folder: dir, python: ver, files: n, sources: src }, limits: [...pz, ...(noSrc ? [`${plural(noSrc, 'module')} written as .pyc only: source not reconstructed`] : []), ...(notCode ? [`${notCode} script or module entries hold no code object: not written`] : []), ...(unread ? [`${plural(unread, 'entry', 'entries')} unreadable: not written`] : []), ...(locked ? [`${locked} PYZ modules encrypted or unreadable: not written`] : [])] };
}
