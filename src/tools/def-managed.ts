// Langages gérés et bytecodes : .NET, Java, Android, Python, WebAssembly, EVM, Lua, Hermes, BEAM, IL2CPP, Dart.
import { mkdirSync, writeFileSync, existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import type { Tool, Ctx } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import type { Target } from '../core/session.ts';
import { embeddedPpdb, Ppdb } from '../managed/ppdb.ts';
import { DotNet, type NetType } from '../managed/dotnet.ts';
import { JavaClass } from '../managed/javaclass.ts';
import { decompileClass, type JavaProvider } from '../managed/javaservice.ts';
import { zip, type Archive } from '../archive/archive.ts';
import { Apk, jarSignature, dexProvider } from '../mobile/apk.ts';
import { Dex, prettyMethod, type DClass } from '../mobile/dex.ts';
import { makeEnv } from '../mobile/dex2class.ts';
import { parseAxml, xmlText, Arsc } from '../mobile/axml.ts';
import { parsePyc, disText, allCodes, flagNames, pyRepr, isCode, parseMarshal, knownVersion } from '../managed/pyc.ts';
import { decompilePyc, decompileCode } from '../managed/pydecompile.ts';
import { Wasm, compareWasm } from '../managed/wasm.ts';
import { evmBytes, evmDisasm, evmMetadata, evmInfo, evmDecompile, evmRuntime } from '../managed/evm.ts';
import { parseLua, luaDis, luaDecompile } from '../managed/lua.ts';
import { Hermes, isHermes } from '../managed/hermes.ts';
import { Beam, erl } from '../managed/beam.ts';
import { Il2Cpp, dartInfo, v8Cache } from '../managed/il2cpp.ts';
import { writeNew } from '../util/write.ts';

const PAGE = { offset: t.int('décalage', { def: 0, min: 0 }), limit: t.int('nombre', { def: 100, min: 1, max: 200_000 }) };
const page = <T>(l: T[], a: any) => ({ items: l.slice(a.offset ?? 0, (a.offset ?? 0) + (a.limit ?? 100)), more: l.length > (a.offset ?? 0) + (a.limit ?? 100) ? [`${l.length} éléments au total (offset/limit)`] : [] });
const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Expression régulière invalide : ${s}`); } };
const need = (v: any, what: string) => { if (v === undefined || v === null || v === '') throw new InputError(`Indiquez « ${what} ».`); return v; };
function outDir(c: Ctx, p: string) { c.session.need('write', 'l’export'); const d = c.session.path(p); if (existsSync(d)) throw new InputError(`« ${d} » existe déjà : choisissez un autre dossier.`); mkdirSync(d, { recursive: true }); return d; }
const put = (dir: string, rel: string, data: string | Uint8Array) => { const clean = rel.split('/').map((x) => x.replace(/[<>:"|?*\u0000-\u001f]/g, '_').replace(/^\.+$/, '_')).join('/'); const f = join(dir, clean.slice(0, 220)); mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, data); };
async function pool<T>(list: T[], n: number, f: (x: T, i: number) => Promise<void>) { let i = 0; await Promise.all(Array.from({ length: Math.min(n, list.length) }, async () => { while (i < list.length) { const k = i++; await f(list[k], k); } })); }

// ---------- .NET ----------
const net = (x: Target): DotNet => x.slot('dotnet', () => {
  let n: DotNet;
  try { n = new DotNet(x.data); } catch (e: any) { throw new InputError(`« ${x.name} » n’est pas un assemblage .NET lisible : ${e.message}`); }
  // PDB portable : intégré à l'assemblage, sinon voisin de même nom
  try { const d = embeddedPpdb(x.data, n.pe.debug as any); if (d) n.debugInfo = new Ppdb(d); } catch { /* PDB intégré illisible */ }
  if (!n.debugInfo && !x.virtual) { const p = x.path.replace(/\.(dll|exe|winmd)$/i, '.pdb'); try { if (p !== x.path && existsSync(p)) { const d = readFileSync(p); if (d.readUInt32LE(0) === 0x424a5342) n.debugInfo = new Ppdb(d); } } catch { /* PDB voisin illisible */ } }
  return n;
});
// ---------- Java ----------
interface JavaBag { prov: JavaProvider; names: string[]; archive?: Archive; get: (n: string) => JavaClass }
function java(x: Target): JavaBag {
  return x.slot('java', () => {
    const memo = new Map<string, JavaClass>();
    if (x.ident.type === 'class') { const c = new JavaClass(x.data); return { prov: { variants: 1, bytes: (n) => (n === c.name ? x.data : null), inners: () => [] }, names: [c.name], get: () => c }; }
    if (x.ident.type === 'apk' || x.ident.type === 'dex' || x.ident.type === 'aab') { const a = android(x); return { prov: a.prov, names: a.names, get: (n) => { let c = memo.get(n); if (!c) { const b = a.prov.bytes(n); if (!b) throw new InputError(`Classe introuvable : ${n}`); c = new JavaClass(b); memo.set(n, c); } return c; } }; }
    let z: Archive;
    try { z = zip(x.data); } catch (e: any) { throw new InputError(`Ni classe ni archive Java : ${e.message}`); }
    const m = new Map(z.entries.filter((e) => e.path.endsWith('.class')).map((e) => [e.path.replace(/^(BOOT-INF|WEB-INF)\/classes\//, '').replace(/^META-INF\/versions\/\d+\//, '').slice(0, -6), e]));
    const names = [...m.keys()], inn = new Map<string, string[]>();
    for (const n of names) { const i = n.lastIndexOf('$'); if (i > 0) inn.set(n.slice(0, i), [...(inn.get(n.slice(0, i)) ?? []), n]); }
    return { archive: z, names, prov: { variants: 1, bytes: (n) => { const e = m.get(n); return e ? e.read() : null; }, inners: (n) => inn.get(n) ?? [] }, get: (n) => { let c = memo.get(n); if (!c) { const e = m.get(n); if (!e) throw new InputError(`Classe introuvable : ${n}`); c = new JavaClass(e.read()); memo.set(n, c); } return c; } };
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
  throw new InputError(any.length ? `« ${q} » correspond à ${any.length} classes : ${any.slice(0, 10).map((n) => n.replace(/\//g, '.')).join(', ')}${any.length > 10 ? '…' : ''}` : `Classe introuvable : ${q}`);
}
// ---------- Android ----------
interface DroidBag { apk?: Apk; dex: Dex[]; env: ReturnType<typeof makeEnv>; prov: JavaProvider; names: string[] }
function android(x: Target): DroidBag {
  return x.slot('android', () => {
    if (x.data.toString('latin1', 0, 4) === 'dex\n') { const dex = [new Dex(x.data, x.name)], env = makeEnv(dex); return { dex, env, prov: dexProvider(env, new Map()), names: [...env.all.keys()].map((k) => k.slice(1, -1)) }; }
    if (x.data[0] !== 0x50 || x.data[1] !== 0x4b) throw new InputError(`« ${x.name} » n’est ni un APK ni un DEX (${x.ident.desc}).`);
    let apk: Apk;
    try { apk = new Apk(x.data); } catch (e: any) { throw new InputError(`APK illisible : ${e.message}`); }
    return { apk, dex: apk.dex, env: apk.env, prov: apk.provider, names: [...apk.env.all.keys()].map((k) => k.slice(1, -1)) };
  });
}
const apkOf = (x: Target): Apk => { const a = android(x).apk; if (!a) throw new InputError('Cette vue demande un APK complet.'); return a; };
/** Classes Java d'un APK ou d'un DEX (« Lcom/x/Y; » → classe), chargées une fois par cible. */
export const androidClasses = (x: Target) => android(x).env.all;
const wasm = (x: Target): Wasm => x.slot('wasm', () => { try { return new Wasm(x.data); } catch (e: any) { throw new InputError(e.message); } });
const py = (x: Target, ver?: string) => x.slot('py' + (ver ?? ''), () => { try { return parsePyc(x.data, ver); } catch (e: any) { throw new InputError(`${e.message}. Version forcée possible avec « version ».`); } });
function hermes(x: Target): Hermes { return x.slot('hermes', () => { let b = x.data; if (b[0] === 0x50 && b[1] === 0x4b) { const e = zip(b).entries.find((q) => /(index\.android\.bundle|main\.jsbundle)$/.test(q.path)); if (!e) throw new InputError('Aucun bundle React Native dans cette archive.'); b = e.read(); } if (!isHermes(b)) throw new InputError('Ce bundle n’est pas du bytecode Hermes (JavaScript en clair : utilisez « js »).'); return new Hermes(b); }); }

async function exportJava(x: Target, c: Ctx, a: any): Promise<any> {
  const j = java(x), dir = outDir(c, a.out), f = rx(a.filter), list = j.names.filter((n) => !isInner(j, n) && !/^(module|package)-info$/.test(n) && (!f || f.test(n.replace(/\//g, '.')))).slice(0, a.max ?? 20000);
  let done = 0, sec = 0, vari = 0;
  const bad: string[] = [];
  const t0 = performance.now();
  await pool(list, 4, async (n) => { if (c.signal.aborted) return; try { const r = await decompileClass(n, j.prov, { signal: c.signal, timeoutMs: 90_000 }); put(dir, `src/${n}.java`, r.code); for (const q of r.failed) if (/variante/.test(q.how)) vari++; else sec++; } catch (e: any) { bad.push(`${n} : ${e.message}`); } c.progress(++done, list.length, n); });
  const st = { dossier: dir, classes: list.length, echecs: bad.length, methodes_par_variante: vari, methodes_par_secours: sec, duree_s: Math.round((performance.now() - t0) / 100) / 10 };
  put(dir, 'RAPPORT.md', `# ${x.name}\n\n${Object.entries(st).map(([k, v]) => `- ${k} : ${v}`).join('\n')}\n${bad.length ? `\n## Échecs\n\n${bad.join('\n')}\n` : ''}`);
  return { ...st, exemples_echec: bad.slice(0, 10) };
}
const isInner = (j: JavaBag, n: string) => { const i = n.lastIndexOf('$'); return i > 0 && (j.prov.inners(n.slice(0, i)).includes(n) || j.names.includes(n.slice(0, i))); };
const VIEWS_NET = ['overview', 'types', 'type', 'method', 'il', 'resources', 'references', 'pinvoke', 'strings', 'search', 'debug', 'sources', 'export'] as const;

export const managedTools: Tool[] = [
  {
    name: 'dotnet', group: 'managed', title: '.NET', core: true, desc: 'Assemblage .NET : types, C# décompilé, IL, ressources, P/Invoke, références, recherche, export complet en C#.',
    input: { target: TARGET, view: t.oneOf(VIEWS_NET, 'vue', { def: 'overview' }), name: t.str('type, méthode ou jeton 0x06…'), filter: t.str('regex'), out: t.str('dossier (export) ou fichier (resources)'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), n = net(x), f = rx(a.filter);
      const L = (l: any[]) => { const p = page(l, a); return { data: p.items, limits: p.more }; };
      switch (a.view) {
        case 'types': return L(n.types.filter((q) => !f || f.test(q.full)).map((q) => ({ jeton: '0x' + q.token.toString(16), genre: q.kind, nom: q.full, base: q.base, methodes: q.methods.length, champs: q.fields.length })));
        case 'type': { const ty = n.findType(need(a.name, 'name')); if (!ty) throw new InputError(`Type introuvable : ${a.name}`); return { text: n.typeSource(ty, true) }; }
        case 'method': { const m = n.findMethods(need(a.name, 'name')); if (!m.length) throw new InputError(`Méthode introuvable : ${a.name}`); return { text: m.slice(0, 12).map((q) => `// ${n.ownerOf(q.token & 0xffffff)?.full} · 0x${q.token.toString(16)}\n${n.csharp(q)}`).join('\n\n'), limits: m.length > 12 ? [`${m.length} méthodes correspondent`] : [] }; }
        case 'il': { const m = n.findMethods(need(a.name, 'name')); if (!m.length) throw new InputError(`Méthode introuvable : ${a.name}`); return { text: m.slice(0, 8).map((q) => `// 0x${q.token.toString(16)}\n${n.il(q)}`).join('\n\n') }; }
        case 'resources': return L(n.resources());
        case 'debug': if (!n.debugInfo) throw new InputError('Aucun PDB portable : ni intégré, ni voisin (.pdb). Un PDB Windows (MSF) s’ouvre avec pdb.'); return { data: n.debugInfo.overview() };
        case 'sources': { const q = n.debugInfo; if (!q) throw new InputError('Aucun PDB portable.'); if (a.name) { const d = q.docs.find((z) => z.name === a.name) ?? q.docs.find((z) => z.name.toLowerCase().endsWith(a.name!.toLowerCase())); if (!d) throw new InputError('Document introuvable.'); if (!d.source) throw new InputError('Ce document n’est pas intégré au PDB.'); return { text: d.source() }; } return L(q.docs.filter((z) => !f || f.test(z.name)).map((z) => ({ document: z.name, langage: z.language, integre: z.source ? 'oui' : 'non', empreinte: z.hash }))); }
        case 'references': return L(n.references());
        case 'pinvoke': return L(n.pinvokes());
        case 'strings': { const out: any[] = []; for (const ty of n.types) for (const m of ty.methods) { if (out.length > 20000) break; const b = (() => { try { return n.body(m); } catch { return null; } })(); for (const i of b?.ins ?? []) if (i.op === 'ldstr') { const s = typeof i.arg === 'string' ? i.arg : n.userString(i.arg); if (!f || f.test(s)) out.push({ methode: `${ty.full}.${m.name}`, chaine: s.slice(0, 300) }); } } return L(out); }
        case 'search': { const q = rx(need(a.filter, 'filter'))!, out: any[] = []; for (const ty of n.types) { if (q.test(ty.full)) out.push({ genre: ty.kind, nom: ty.full }); for (const m of ty.methods) if (q.test(m.name)) out.push({ genre: 'méthode', nom: `${ty.full}.${m.name}`, jeton: '0x' + m.token.toString(16) }); for (const g of ty.fields) if (q.test(g.name)) out.push({ genre: 'champ', nom: `${ty.full}.${g.name}`, type: g.type }); } return L(out); }
        case 'export': { const dir = outDir(c, need(a.out, 'out')); let ok = 0; const bad: string[] = []; const top = n.types.filter((q) => !q.full.includes('+') && !q.full.includes('/') && q.name !== '<Module>' && (!f || f.test(q.full))); for (const ty of top) { try { put(dir, `${(ty.ns || '_').replace(/\./g, '/')}/${ty.name.replace(/[<>`|]/g, '_')}.cs`, n.typeSource(ty, true)); ok++; } catch (e: any) { bad.push(`${ty.full} : ${e.message}`); } c.progress(ok, top.length, ty.full); } return { data: { dossier: dir, types: ok, echecs: bad.length, exemples: bad.slice(0, 8) } }; }
      }
      const asm = n.assembly(), ent = n.entryToken ? n.tokenInfo(n.entryToken).text : '';
      return { data: { assemblage: asm, runtime: n.version, drapeaux: n.flags, point_entree: ent, types: n.types.length, methodes: n.types.reduce((s, q) => s + q.methods.length, 0), references: n.references().map((r) => `${r.name} ${r.version}`), ressources: n.resources().length, pinvoke: n.pinvokes().length, espaces: [...new Set(n.types.map((q: NetType) => q.ns))].filter(Boolean).slice(0, 60), indices_obfuscation: n.obfuscation() }, next: ['dotnet view=types', 'dotnet view=type name=…', 'dotnet view=export out=…'] };
    },
  },
  {
    name: 'java', group: 'managed', title: 'Java', core: true, desc: 'Classe, JAR, WAR, DEX ou APK : source Java (Vineflower embarqué + décompilateur de secours), bytecode, recherche, références, signature, export du projet.',
    input: { target: TARGET, view: t.oneOf(['overview', 'classes', 'class', 'bytecode', 'members', 'search', 'xrefs', 'strings', 'signature', 'maven', 'export'] as const, 'vue', { def: 'overview' }), name: t.str('classe, ou méthode à chercher'), filter: t.str('regex'), out: t.str('dossier (export)'), max: t.int('classes au maximum (export)', { def: 20000 }), timeout: t.int('secondes par classe', { def: 90 }), ...PAGE },
    run: async (a, c) => {
      const x = c.target(), j = java(x), f = rx(a.filter), L = (l: any[]) => { const p = page(l, a); return { data: p.items, limits: p.more }; };
      switch (a.view) {
        case 'classes': return L(j.names.filter((n) => !f || f.test(n.replace(/\//g, '.'))).map((n) => n.replace(/\//g, '.')));
        case 'class': { const n = findClass(j.names, need(a.name, 'name')); const r = await decompileClass(n, j.prov, { signal: c.signal, timeoutMs: a.timeout * 1000 }); return { text: r.code, limits: r.failed.map((q) => `${q.method} : ${q.how}`) }; }
        case 'bytecode': { const k = j.get(findClass(j.names, need(a.name, 'name'))); return { text: `${k.summary()}  // ${k.javaVersion}\n\n${k.methods.filter((m) => !f || f.test(m.name)).map((m) => k.asm(m)).join('\n\n')}` }; }
        case 'members': { const k = j.get(findClass(j.names, need(a.name, 'name'))); return { text: `${k.summary()}  // ${k.javaVersion}, source ${k.sourceFile || '?'}\n\n${k.fields.map((m) => `  ${k.decl(m)};`).join('\n')}\n\n${k.methods.map((m) => `  ${k.decl(m)};`).join('\n')}` }; }
        case 'search': { const q = rx(need(a.filter ?? a.name, 'filter'))!, out: any[] = []; for (const n of j.names) { let k: JavaClass; try { k = j.get(n); } catch { continue; } if (q.test(k.dotted)) out.push({ genre: k.kind, nom: k.dotted }); for (const m of k.methods) if (q.test(m.name)) out.push({ genre: 'méthode', nom: `${k.dotted}.${m.name}`, signature: m.desc }); for (const m of k.fields) if (q.test(m.name)) out.push({ genre: 'champ', nom: `${k.dotted}.${m.name}`, signature: m.desc }); if (out.length > 5000) break; } return L(out); }
        case 'xrefs': { const q = rx(need(a.name ?? a.filter, 'name'))!, out: any[] = []; for (const n of j.names) { let k: JavaClass; try { k = j.get(n); } catch { continue; } for (const m of k.methods) { if (!m.code) continue; const seen = new Set<string>(); for (const i of k.ins(m)) { const key = i.ref ? `${i.ref.cls.replace(/\//g, '.')}.${i.ref.name}` : i.str; if (key && q.test(key) && !seen.has(key)) { seen.add(key); out.push({ dans: `${k.dotted}.${m.name}`, instruction: i.op, vers: i.str !== undefined ? JSON.stringify(i.str.slice(0, 100)) : i.args.slice(0, 140) }); } } } if (out.length > 5000) break; } return L(out); }
        case 'strings': { const out = new Map<string, string>(); for (const n of j.names) { try { for (const s of j.get(n).strings()) if (s.length > 2 && (!f || f.test(s)) && !out.has(s)) out.set(s, n.replace(/\//g, '.')); } catch { /* classe illisible */ } if (out.size > 50000) break; } return L([...out].map(([chaine, classe]) => ({ chaine: chaine.slice(0, 300), classe }))); }
        case 'signature': return { data: j.archive ? jarSignature(j.archive) : 'sans objet' };
        case 'maven': return { data: (j.archive?.entries ?? []).filter((e) => /pom\.properties$|META-INF\/MANIFEST\.MF$|build-info/.test(e.path)).slice(0, 200).map((e) => ({ fichier: e.path, contenu: e.read().toString('utf8').slice(0, 1500) })) };
        case 'export': return { data: await exportJava(x, c, { ...a, out: need(a.out, 'out') }) };
      }
      const vers = new Map<string, number>(), pk = new Map<string, number>();
      for (const n of j.names.slice(0, 4000)) { pk.set(n.split('/').slice(0, 3).join('.').replace(/\.[^.]*$/, ''), (pk.get(n.split('/').slice(0, 3).join('.').replace(/\.[^.]*$/, '')) ?? 0) + 1); if (x.ident.type !== 'apk' && x.ident.type !== 'dex') { try { const b = j.prov.bytes(n)!; const v = `Java ${Buffer.from(b.buffer, b.byteOffset).readUInt16BE(6) - 44}`; vers.set(v, (vers.get(v) ?? 0) + 1); } catch { /* illisible */ } } }
      const mf = j.archive?.entries.find((e) => e.path === 'META-INF/MANIFEST.MF');
      return { data: { classes: j.names.length, versions: Object.fromEntries(vers), paquets: Object.fromEntries([...pk].sort((p, q) => q[1] - p[1]).slice(0, 25)), manifeste: mf?.read().toString('utf8').slice(0, 1500), modules_internes: j.archive?.entries.filter((e) => /\.(jar|war)$/.test(e.path)).map((e) => e.path).slice(0, 50) }, next: ['java view=class name=…', 'java view=export out=…'] };
    },
  },
  {
    name: 'android', group: 'mobile', title: 'Android', core: true, desc: 'APK, DEX, AXML, ARSC : manifeste, permissions, composants, signatures vérifiées (v1–v3.1), ressources, classes, Java, smali, références, JNI, cadriciels.',
    input: { target: TARGET, view: t.oneOf(['overview', 'manifest', 'signature', 'resources', 'classes', 'class', 'smali', 'method', 'search', 'xrefs', 'strings', 'jni', 'files', 'export'] as const, 'vue', { def: 'overview' }), name: t.str('classe, méthode « Classe.methode », ressource ou fichier'), filter: t.str('regex'), out: t.str('dossier (export)'), max: t.int('classes au maximum', { def: 20000 }), ...PAGE },
    run: async (a, c) => {
      const x = c.target(), f = rx(a.filter), L = (l: any[]) => { const p = page(l, a); return { data: p.items, limits: p.more }; };
      if (x.ident.type === 'axml') return { text: xmlText(parseAxml(x.data)) };
      if (x.ident.type === 'arsc') return L(new Arsc(x.data).find(a.name ?? a.filter ?? '').map((e) => ({ id: '0x' + e.id.toString(16), nom: `${e.type}/${e.name}`, valeurs: e.values.slice(0, 6).map((v) => `${v.config}=${v.value}`) })));
      const d = android(x);
      const cls = (): DClass => d.env.all.get(`L${findClass(d.names, need(a.name, 'name'))};`)!;
      switch (a.view) {
        case 'manifest': return { text: apkOf(x).manifestXml };
        case 'signature': return { data: apkOf(x).signatures() };
        case 'jni': return { data: apkOf(x).jni() };
        case 'files': return L(apkOf(x).zip.entries.filter((e) => !f || f.test(e.path)).map((e) => ({ fichier: e.path, taille: e.size })));
        case 'resources': { const ar = apkOf(x).arsc; if (!ar) throw new InputError('Pas de resources.arsc.'); if (!a.name && !a.filter) { const by: any = {}; for (const e of ar.entries.values()) by[e.type] = (by[e.type] ?? 0) + 1; return { data: { paquets: ar.packages, total: ar.entries.size, types: by } }; } return L(ar.find(a.name ?? a.filter).map((e) => ({ id: '0x' + e.id.toString(16), nom: `${e.type}/${e.name}`, valeurs: e.values.slice(0, 8).map((v) => `${v.config}=${v.bag ? v.bag.slice(0, 6).map((q) => `${q.key}:${q.value}`).join(',') : v.value}`.slice(0, 160)) }))); }
        case 'classes': return L(d.names.filter((n) => !f || f.test(n.replace(/\//g, '.'))).map((n) => { const k = d.env.all.get(`L${n};`)!; return { classe: n.replace(/\//g, '.'), parent: k.superName.slice(1, -1).replace(/\//g, '.'), methodes: k.methods.length, champs: k.fields.length, dex: k.dex.name }; }));
        case 'class': { const r = await decompileClass(cls().name.slice(1, -1), d.prov, { signal: c.signal, timeoutMs: 90_000 }); return { text: r.code, limits: r.failed.map((q) => `${q.method} : ${q.how}`) }; }
        case 'smali': return { text: cls().dex.smali(cls()) };
        case 'method': { const q = need(a.name, 'name'), i = q.lastIndexOf('.'); if (i < 0) throw new InputError('Forme attendue : paquet.Classe.methode'); const k = d.env.all.get(`L${findClass(d.names, q.slice(0, i))};`)!, ms = k.methods.filter((m) => m.name === q.slice(i + 1)); if (!ms.length) throw new InputError(`Méthodes de cette classe : ${k.methods.map((m) => m.name).join(', ').slice(0, 600)}`); const { fallbackMethod } = await import('../managed/javafallback.ts'); const jc = new JavaClass(d.prov.bytes(k.name.slice(1, -1))!); return { text: ms.map((m) => `// ${prettyMethod(m)}\n${(() => { const jm = jc.methods.find((z) => z.name === m.name && z.desc === m.desc); try { return jm ? fallbackMethod(jc, jm, '') : ''; } catch (e: any) { return `// ${e.message}`; } })()}\n\n/*\n${k.dex.smali(k, m).trim()}\n*/`).join('\n\n') }; }
        case 'search': { const q = rx(need(a.filter ?? a.name, 'filter'))!, out: any[] = []; for (const k of d.env.all.values()) { const nm = k.name.slice(1, -1).replace(/\//g, '.'); if (q.test(nm)) out.push({ genre: 'classe', nom: nm }); for (const m of k.methods) if (q.test(m.name)) out.push({ genre: 'méthode', nom: `${nm}.${m.name}${m.desc}` }); for (const g of k.fields) if (q.test(g.name)) out.push({ genre: 'champ', nom: `${nm}.${g.name}`, type: g.type }); if (out.length > 5000) break; } return L(out); }
        case 'xrefs': { const q = rx(need(a.name ?? a.filter, 'name'))!, out: any[] = []; for (const dx of d.dex) for (const [k, l] of dx.xrefs) if (q.test(k.slice(2))) for (const r of l) { out.push({ cible: k.slice(2).slice(0, 120), genre: ({ s: 'chaîne', f: 'champ', m: 'appel', t: 'type' } as any)[k[0]], dans: prettyMethod(r.m).split('(')[0], position: r.pc }); if (out.length > 5000) return L(out); } return L(out); }
        case 'strings': { const s = new Set<string>(); for (const dx of d.dex) for (const q of dx.strings()) if (q.length > 2 && (!f || f.test(q))) s.add(q); return L([...s].map((q) => q.slice(0, 300))); }
        case 'export': return { data: await exportJava(x, c, { ...a, out: need(a.out, 'out') }) };
      }
      if (!d.apk) return { data: { dex: d.dex.map((q) => ({ nom: q.name, version: q.version, classes: q.nClasses, methodes: q.nMethods, chaines: q.nStrings })) }, next: ['android view=classes', 'android view=class name=…'] };
      return { data: d.apk.summary(), next: ['android view=manifest', 'android view=signature', 'android view=jni', 'android view=class name=…'] };
    },
  },
  {
    name: 'python', group: 'managed', title: 'Python', core: true, desc: 'Bytecode Python (.pyc 2.7 à 3.14) : source reconstruite, désassemblage, constantes, noms ; archives PyInstaller.',
    input: { target: TARGET, view: t.oneOf(['source', 'disassemble', 'overview', 'names', 'pyinstaller'] as const, 'vue', { def: 'source' }), name: t.str('fonction ou classe'), version: t.str('forcer la version, ex. 3.11'), out: t.str('dossier (extraction PyInstaller)') },
    run: async (a, c) => {
      const x = c.target();
      if (a.view === 'pyinstaller' || (x.isNative && a.view === 'source')) return pyinstaller(x, c, a);
      const p = py(x, a.version), all = allCodes(p.code);
      const pick = a.name ? all.filter((q) => q.path === a.name || q.path.endsWith('.' + a.name) || q.code.name === a.name) : all;
      if (!pick.length) throw new InputError(`Fonctions : ${all.map((q) => q.path).join(', ').slice(0, 800)}`);
      const head = { python: p.ver, magique: p.magic, date: p.mtime, taille_source: p.size, empreinte: p.hash };
      if (a.view === 'overview') return { data: { ...head, fichier: p.code.filename, codes: all.map(({ path, code: k }) => ({ chemin: path, ligne: k.line, arguments: k.argcount, instructions: k.code.length / 2, options: flagNames(k.flags).join(' ') })) } };
      if (a.view === 'names') return { data: all.map(({ path, code: k }) => ({ chemin: path, noms: k.names.join(' ').slice(0, 400), variables: k.varnames.join(' ').slice(0, 300), constantes: k.consts.filter((v) => !isCode(v)).map((v) => pyRepr(v)).join(' ').slice(0, 500) })) };
      if (a.view === 'disassemble') return { text: pick.map((q) => `# ${q.path} (ligne ${q.code.line})\n${disText(q.code)}`).join('\n\n') };
      const r = a.name ? decompileCode(pick[0].code) : decompilePyc(p);
      return { text: r.source, limits: [`Python ${p.ver} ; fonctions reconstruites ${r.stats.ok}/${r.stats.total}${r.stats.failed.length ? ` ; en désassemblage : ${r.stats.failed.slice(0, 6).map((q: any) => `${q.path} (${q.why})`).join(', ')}` : ''}`] };
    },
  },
  {
    name: 'wasm', group: 'managed', title: 'WebAssembly', core: true, desc: 'Module WebAssembly (MVP, SIMD, threads, GC, exceptions) : sections, imports, exports, pseudo-code structuré, WAT, données, graphe d’appels, comparaison.',
    input: { target: TARGET, view: t.oneOf(['overview', 'functions', 'decompile', 'wat', 'imports', 'exports', 'types', 'data', 'strings', 'callers', 'custom', 'compare', 'export'] as const, 'vue', { def: 'overview' }), name: t.strs('fonctions (nom, export ou indice)'), filter: t.str('regex'), other: t.str('second module (compare)'), out: t.str('fichier de sortie (export)'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), w = wasm(x), f = rx(a.filter), L = (l: any[]) => { const p = page(l, a); return { data: p.items, limits: [...p.more, ...w.warnings] }; };
      const fns = () => { if (!a.name?.length) throw new InputError('Indiquez « name ».'); return a.name.map((q: string) => { try { return w.find(q); } catch (e: any) { throw new InputError(e.message); } }); };
      switch (a.view) {
        case 'functions': return L(w.funcs.filter((q) => !f || f.test(q.name)).map((q) => ({ indice: q.index, nom: q.name, type: w.sig(q.type), taille: q.end - q.start, import: q.import ? 'oui' : '', exports: q.exports.join(', ') })));
        case 'decompile': return { text: fns().map((q: any) => `// #${q.index}\n${w.decompile(q)}`).join('\n\n') };
        case 'wat': return { text: fns().map((q: any) => w.wat(q)).join('\n\n') };
        case 'imports': return L(w.imports.filter((q) => !f || f.test(`${q.module}.${q.name}`)));
        case 'exports': return L(w.exports.filter((q) => !f || f.test(q.name)).map((q) => ({ ...q, type: q.kind === 'func' ? w.sig(w.funcs[q.index]?.type ?? -1) : '' })));
        case 'types': return L(w.types.map((q, i) => ({ indice: i, forme: q.kind === 'func' ? w.sig(i) : `${q.kind} { ${q.fields!.map((g) => (g.mut ? 'mut ' : '') + g.type).join(', ')} }` })));
        case 'data': return L(w.datas.map((q) => ({ indice: q.index, adresse: q.passive ? 'passif' : Number.isNaN(q.offset) ? q.dyn : '0x' + q.offset.toString(16), taille: q.data.length, fichier: '0x' + q.fileOff.toString(16), debut: q.data.subarray(0, 24).toString('latin1').replace(/[^\x20-\x7e]/g, '.') })));
        case 'strings': { const out: any[] = []; for (const q of w.datas) for (const m of q.data.toString('latin1').matchAll(/[\x20-\x7e\t]{5,}/g)) if (!f || f.test(m[0])) out.push({ adresse: q.passive ? `seg${q.index}+${m.index}` : '0x' + (q.offset + m.index!).toString(16), texte: m[0].slice(0, 300) }); return L(out); }
        case 'callers': return { data: fns().map((q: any) => ({ fonction: q.name, appelants: w.callers(q.index).map((i) => `${w.funcs[i].name} (#${i})`), appelles: [...(w.calls.get(q.index) ?? [])].map((i) => `${w.funcs[i]?.name} (#${i})`) })) };
        case 'custom': return { data: { sections: w.customs, producteurs: w.producers, fonctionnalites: w.features, carte_source: w.sourceMap, debogage: w.debugInfo } };
        case 'compare': return { data: compareWasm(w, new Wasm(c.session.get(need(a.other, 'other')).data)) };
        case 'export': { c.session.need('write', 'l’export'); const o = c.session.path(need(a.out, 'out')); if (existsSync(o)) throw new InputError(`« ${o} » existe déjà.`); const parts = w.funcs.filter((q) => !q.import && (!f || f.test(q.name))).map((q) => { try { return `// #${q.index}\n${w.decompile(q)}`; } catch (e: any) { return `// #${q.index} ${q.name} : ${e.message}`; } }); writeNew(o, parts.join('\n\n')); return { data: { fichier: o, fonctions: parts.length } }; }
      }
      return { data: { module: w.moduleName || undefined, sections: w.sections.map((s) => `${s.name} ${s.size}`).join(', '), types: w.types.length, imports: w.imports.length, fonctions: w.funcs.length - w.nImports, exports: w.exports.length, tables: w.tables, memoires: w.mems, globales: w.globals.length, donnees: w.datas.length, demarrage: w.start >= 0 ? w.funcs[w.start]?.name : undefined, producteurs: w.producers, fonctionnalites: w.features, carte_source: w.sourceMap, avertissements: w.warnings }, next: ['wasm view=functions', 'wasm view=decompile name=…'] };
    },
  },
  {
    name: 'evm', group: 'managed', title: 'Contrats EVM', desc: 'Contrat Ethereum (bytecode binaire, hexadécimal ou JSON) : fonctions, arguments, mutabilité, stockage, mandataire, désassemblage, pseudo-code.',
    input: { target: TARGET, view: t.oneOf(['overview', 'functions', 'disassemble', 'decompile', 'metadata'] as const, 'vue', { def: 'overview' }), name: t.str('sélecteur (8 hex) ou décalage'), ...PAGE },
    run: async (a, c) => {
      let b = evmBytes(c.target().data);
      const rt = evmRuntime(b);
      const limits = rt ? [`code d’initialisation détecté : code d’exécution à 0x${rt.off.toString(16)}`] : [];
      if (rt) b = rt.code as Buffer;
      if (a.view === 'metadata') return { data: evmMetadata(b) ?? 'aucune métadonnée' };
      if (a.view === 'disassemble') { const p = page(evmDisasm(b), { offset: a.offset, limit: a.limit === 100 ? 2000 : a.limit }); return { text: p.items.map((i) => `${i.pc.toString(16).padStart(6, '0')} ${i.op}${i.arg ? ' ' + i.arg : ''}`).join('\n'), limits: [...limits, ...p.more] }; }
      const i = await evmInfo(b);
      if (a.view === 'decompile') { let off = 0; if (a.name) { const s = String(a.name).replace(/^0x/, ''), fn = i.functions?.find((q: any) => q.selector === s.padStart(8, '0')); off = fn ? fn.bytecodeOffset : Number(a.name); } return { text: a.name ? evmDecompile(b, off) : (i.functions ?? []).map((q: any) => `function ${q.selector}(${q.arguments ?? ''}) ${q.stateMutability ?? ''} {\n${evmDecompile(b, q.bytecodeOffset, { maxBlocks: 200 }).split('\n').map((l) => '  ' + l).join('\n')}\n}`).join('\n\n') || evmDecompile(b, 0), limits }; }
      return { data: { taille: b.length, fonctions: (i.functions ?? []).map((q: any) => ({ selecteur: '0x' + q.selector, arguments: q.arguments, mutabilite: q.stateMutability, position: q.bytecodeOffset })), stockage: i.storage, mandataire: i.proxy, metadonnees: evmMetadata(b) }, limits, next: ['evm view=decompile name=<sélecteur>'] };
    },
  },
  {
    name: 'lua', group: 'managed', title: 'Lua', desc: 'Bytecode Lua 5.1 à 5.4 et LuaJIT : pseudo-source, désassemblage, constantes.', input: { target: TARGET, view: t.oneOf(['source', 'disassemble', 'overview'] as const, 'vue', { def: 'source' }) },
    run: (a, c) => { let f; try { f = parseLua(c.target().data); } catch (e: any) { throw new InputError(e.message); } if (a.view === 'overview') return { data: { version: f.ver, epure: f.stripped, fonctions: f.all.map((q) => ({ id: q.id, source: q.source, lignes: `${q.line}-${q.lastLine}`, parametres: q.params, instructions: q.code.length })) } }; return { text: a.view === 'disassemble' ? f.all.map((q) => luaDis(f, q)).join('\n\n') : luaDecompile(f, f.fn), limits: f.stripped ? ['noms de variables absents du fichier'] : [] }; },
  },
  {
    name: 'hermes', group: 'managed', title: 'Hermes (React Native)', desc: 'Bytecode Hermes (bundle ou APK) : fonctions, pseudo-JavaScript, désassemblage, chaînes, références, export.', input: { target: TARGET, view: t.oneOf(['overview', 'functions', 'decompile', 'disassemble', 'strings', 'xrefs', 'export'] as const, 'vue', { def: 'overview' }), name: t.strs('identifiants ou noms de fonctions'), filter: t.str('regex'), out: t.str('fichier (export)'), ...PAGE },
    run: (a, c) => {
      const h = hermes(c.target()), f = rx(a.filter), L = (l: any[]) => { const p = page(l, a); return { data: p.items, limits: [...p.more, ...h.warnings] }; };
      const fns = () => { if (!a.name?.length) throw new InputError('Indiquez « name ».'); return a.name.flatMap((q: string) => { const n = Number(q.replace(/^.*#/, '')); const l = /^(\w*#)?\d+$/.test(q) && h.funcs[n] ? [h.funcs[n]] : h.funcs.filter((z) => z.name === q); if (!l.length) throw new InputError(`Fonction introuvable : ${q}`); return l.slice(0, 20); }); };
      switch (a.view) {
        case 'functions': return L(h.funcs.filter((q) => !f || f.test(q.name)).map((q) => ({ id: q.id, nom: q.name, parametres: q.params, octets: q.size, registres: q.frame })));
        case 'decompile': return { text: fns().map((q: any) => h.decompile(q)).join('\n\n') };
        case 'disassemble': return { text: fns().map((q: any) => h.disasm(q)).join('\n\n') };
        case 'strings': return L(h.strings.map((s, i) => ({ i, s })).filter((q) => q.s.length > 1 && (!f || f.test(q.s))).map((q) => ({ id: q.i, texte: q.s.slice(0, 300), identifiant: h.identifiers.has(q.i) ? 'oui' : '' })));
        case 'xrefs': return L(h.usesOf((s) => (rx(need(a.filter, 'filter'))!).test(s)).map((q) => ({ fonction: h.fname(q.f.id), chaine: q.s.slice(0, 160) })));
        case 'export': { c.session.need('write', 'l’export'); const o = c.session.path(need(a.out, 'out')); if (existsSync(o)) throw new InputError(`« ${o} » existe déjà.`); const parts: string[] = []; for (const q of h.funcs) { if (f && !f.test(q.name)) continue; try { parts.push(h.decompile(q)); } catch (e: any) { parts.push(`// #${q.id} ${q.name} : ${e.message}`); } } writeNew(o, parts.join('\n\n')); return { data: { fichier: o, fonctions: parts.length } }; }
      }
      return { data: { version: h.version, fonctions: h.funcs.length, chaines: h.strings.length, identifiants: h.identifiers.size, empreinte_source: h.hash, entete: h.header, avertissements: h.warnings }, next: ['hermes view=xrefs filter=https', 'hermes view=decompile name=0'] };
    },
  },
  {
    name: 'beam', group: 'managed', title: 'Erlang / Elixir', desc: 'Module BEAM : exports, imports, code, pseudo-Erlang, code abstrait conservé, littéraux.', input: { target: TARGET, view: t.oneOf(['overview', 'functions', 'source', 'asm', 'abstract', 'literals'] as const, 'vue', { def: 'overview' }), name: t.str('fonction'), ...PAGE },
    run: (a, c) => {
      const b: Beam = c.target().slot('beam', () => { try { return new Beam(c.target().data); } catch (e: any) { throw new InputError(e.message); } });
      const sel = b.funcs.filter((q) => !a.name || q.name === a.name || `${q.name}/${q.arity}` === a.name || q.name.replace(/'/g, '') === a.name);
      if (a.view === 'functions') { const p = page(b.funcs.map((q) => ({ nom: `${q.name}/${q.arity}`, exportee: q.exported ? 'oui' : '', instructions: q.code.length })), a); return { data: p.items, limits: p.more }; }
      if (a.view === 'source' || a.view === 'asm') return { text: sel.map((q) => (a.view === 'asm' ? b.asm(q) : b.pseudo(q))).join('\n\n') };
      if (a.view === 'abstract') { const v = b.abstract(); return { text: v ? erl(v).slice(0, 400_000) : 'Code abstrait non conservé (compilé sans debug_info).' }; }
      if (a.view === 'literals') return { data: b.literals.map((v) => erl(v).slice(0, 300)) };
      return { data: { module: b.module, exports: b.exports.map((e) => `${e.name}/${e.arity}`), imports: b.imports.map((e) => `${e.mod}:${e.fun}/${e.arity}`), fonctions: b.funcs.length, fonctions_anonymes: b.lambdas.length, debug_info: !!b.abstract(), ...b.attributes(), avertissements: b.warnings } };
    },
  },
  {
    name: 'il2cpp', group: 'managed', title: 'Unity IL2CPP', desc: 'global-metadata.dat : classes, méthodes, champs, chaînes ; avec le binaire natif, rattache les noms aux fonctions (renommage possible).', input: { target: TARGET, view: t.oneOf(['overview', 'classes', 'class', 'strings', 'link'] as const, 'vue', { def: 'overview' }), binary: t.str('libil2cpp.so ou GameAssembly.dll (link)'), apply: t.bool('renommer les fonctions du binaire', { def: false }), name: t.str('classe'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), m: Il2Cpp = x.slot('il2cpp', () => { try { return new Il2Cpp(x.data); } catch (e: any) { throw new InputError(e.message); } }), f = rx(a.filter), L = (l: any[]) => { const p = page(l, a); return { data: p.items, limits: [...p.more, ...m.warnings] }; };
      if (a.view === 'classes') return L(m.types.filter((q) => !f || f.test(q.full)).map((q) => ({ classe: q.full, image: m.images[q.image]?.name ?? '', methodes: q.methodCount, champs: q.fieldCount })));
      if (a.view === 'class') { const ty = m.types.find((q) => q.full === a.name) ?? m.types.find((q) => q.name === a.name); if (!ty) throw new InputError(`Classe introuvable : ${a.name}`); return { text: m.classText(ty) }; }
      if (a.view === 'strings') return L(m.literals.filter((q) => !f || f.test(q)).map((q) => q.slice(0, 300)));
      if (a.view === 'link') { const t2 = c.session.get(need(a.binary, 'binary')), p = t2.program, map = m.link(p); const rows = [...map].map(([i, ad]) => ({ adresse: p.fmt(ad), methode: m.methodName(m.methods[i]) })).filter((q) => !f || f.test(q.methode)); if (a.apply) { let n = 0; for (const [i, ad] of map) { const nm = m.methodName(m.methods[i]); p.addSym({ addr: ad, name: nm, kind: 'func', size: 0, source: 'user' }); p.byName.set(nm, ad); n++; } if (t2.analyzed) for (const [i, ad] of map) { const fn = t2.analysis.funcs.get(ad); if (fn) fn.name = m.methodName(m.methods[i]); } c.session.current = x; return { data: { rattachees: n, exemples: rows.slice(0, 10) } }; } c.session.current = x; return L(rows); }
      return { data: { version: m.version, disposition: m.sub, images: m.images.map((q) => `${q.name} (${q.typeCount} types)`), types: m.types.length, methodes: m.methods.length, champs: m.fields.length, litteraux: m.literals.length, avertissements: m.warnings }, next: ['il2cpp view=link binary=GameAssembly.dll'] };
    },
  },
  { name: 'dart', group: 'managed', title: 'Dart AOT (Flutter)', desc: 'Instantané Dart dans libapp.so / App.framework : empreinte de version, options, symboles.', input: { target: TARGET }, run: (_a, c) => ({ data: dartInfo(c.target().program), limits: ['Les classes et fonctions Dart demandent un outil propre à chaque version (voir external : blutter).'] }) },
  { name: 'v8cache', group: 'managed', title: 'Cache de code V8', desc: 'En-tête d’un cache de code V8 (.jsc, .cache) : version, options, taille.', input: { target: TARGET }, run: (_a, c) => { try { return { data: v8Cache(c.target().data) }; } catch (e: any) { throw new InputError(e.message); } } },
];

/** Archives PyInstaller : extraction du CArchive et du PYZ. */
async function pyinstaller(x: Target, c: Ctx, a: any): Promise<any> {
  const b = x.data, at = b.lastIndexOf(Buffer.from('4d45490c0b0a0b0e', 'hex'));
  if (at < 0) throw new InputError('Aucune archive PyInstaller ici (et ce n’est pas un .pyc).');
  const { inflateSync } = await import('node:zlib');
  const pkgLen = b.readUInt32BE(at + 8), tocPos = b.readUInt32BE(at + 12), tocLen = b.readUInt32BE(at + 16), pv = b.readUInt32BE(at + 20);
  const tail = b.length >= at + 88 && /python/i.test(b.toString('latin1', at + 24, at + 88)) ? 88 : 24, start = at + tail - pkgLen, ver = pv >= 100 ? `${Math.floor(pv / 100)}.${pv % 100}` : `${Math.floor(pv / 10)}.${pv % 10}`;
  const toc: { name: string; type: string; off: number; clen: number; len: number; comp: boolean }[] = [];
  for (let p = start + tocPos, e = p + tocLen; p + 18 <= e;) { const n = b.readUInt32BE(p); if (n < 18) break; toc.push({ off: start + b.readUInt32BE(p + 4), clen: b.readUInt32BE(p + 8), len: b.readUInt32BE(p + 12), comp: b[p + 16] === 1, type: String.fromCharCode(b[p + 17]), name: b.toString('utf8', p + 18, p + n).replace(/\0+$/, '') }); p += n; }
  const read = (e: (typeof toc)[0]) => { const d = b.subarray(e.off, e.off + e.clen); return e.comp ? inflateSync(d) : d; };
  const pyz: { name: string; off: number; len: number; pkg: boolean }[] = [];
  let base = 0, zb: Buffer = Buffer.alloc(0);
  const pe = toc.find((e) => e.type === 'z' || e.type === 'Z');
  if (pe) { zb = read(pe); if (zb.toString('latin1', 0, 3) === 'PYZ') { const tp = zb.readUInt32BE(8); try { const v = parseMarshal(zb, knownVersion(ver), tp); const items: [any, any][] = v instanceof Map ? [...v] : (Array.isArray(v) ? v : []).map((q: any) => [q.v[0], q.v[1]]); for (const [k, q] of items) { const l = q.v ?? q; pyz.push({ name: String(k), pkg: !!l[0], off: Number(l[1]), len: Number(l[2]) }); } } catch { /* PYZ illisible */ } } base = 1; }
  void base;
  const names = [...toc.map((e) => ({ type: ({ s: 'script', m: 'module', M: 'paquet', z: 'PYZ', b: 'binaire', x: 'données', o: 'option', d: 'dépendance' } as any)[e.type] ?? e.type, nom: e.name, taille: e.len })), ...pyz.map((q) => ({ type: 'PYZ', nom: q.name, taille: q.len }))];
  if (!a.out) return { data: { python: ver, entrees: toc.length, modules_pyz: pyz.length, scripts: toc.filter((e) => e.type === 's').map((e) => e.name), liste: names.slice(0, 400) }, next: ['python view=pyinstaller out=<dossier>'] };
  const dir = outDir(c, a.out);
  // L'en-tête .pyc est retiré par PyInstaller : on le reconstruit
  const { pyTables } = await import('../managed/pyc.ts');
  const mg = Object.entries(pyTables().magics).filter(([, v]) => v === ver).map(([k]) => Number(k)).sort((p, q) => q - p)[0] ?? 0;
  const hdr = Buffer.alloc(Number(ver.split('.')[1]) >= 7 ? 16 : 12);
  hdr.writeUInt16LE(mg, 0); hdr[2] = 0x0d; hdr[3] = 0x0a;
  let n = 0, src = 0;
  const emit = (name: string, body: Buffer) => { put(dir, `${name}.pyc`, Buffer.concat([hdr, body])); n++; try { const r = decompileCode(parseMarshal(body, knownVersion(ver))); put(dir, `source/${name}.py`, r.source); src++; } catch { /* source non reconstruite */ } };
  for (const e of toc) { try { const d = read(e); if (e.type === 's' || e.type === 'm' || e.type === 'M') { if (isCode(parseMarshal(d, knownVersion(ver)))) emit(e.name, d); } else if (e.type !== 'z' && e.type !== 'Z' && e.type !== 'o') { put(dir, e.name, d); n++; } } catch { try { put(dir, e.name, read(e)); n++; } catch { /* illisible */ } } c.progress(n, toc.length + pyz.length, e.name); }
  for (const q of pyz) { try { emit('PYZ/' + q.name.replace(/\./g, '/') + (q.pkg ? '/__init__' : ''), inflateSync(zb.subarray(q.off, q.off + q.len))); } catch { /* chiffré ou illisible */ } c.progress(n, toc.length + pyz.length, q.name); }
  return { data: { dossier: dir, python: ver, fichiers: n, sources: src } };
}
