// Comparaison de versions, similitudes entre cibles, report de noms.
import { t, InputError } from '../core/schema.ts';
import type { Tool, Ctx } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import type { Target } from '../core/session.ts';
import { features, match, textDiff, similarity, type Feat, type Diff } from '../native/features.ts';
import { openArchive } from '../archive/archive.ts';
import { sha256 } from '../util/bin.ts';
import { DotNet } from '../managed/dotnet.ts';
import { JavaClass } from '../managed/javaclass.ts';
import { zip } from '../archive/archive.ts';
import { Wasm, compareWasm } from '../managed/wasm.ts';
import { compareJs } from '../web/js.ts';
import { Apk } from '../mobile/apk.ts';

const OTHER = t.req('seconde cible : chemin, identifiant ou nom', { alias: ['b', 'new'] });
const feats = (x: Target, c: Ctx): Feat[] => x.slot('feats', () => { const l = features(x.program, x.analysis, undefined, (n, tot) => c.progress(n, tot, 'empreintes')); try { c.session.db.putFeats(x.sha256, l.filter((q) => q.insns >= 5).map((q) => ({ addr: q.f.addr, name: q.name, exact: q.exact, fuzzy: q.fuzzy, vec: q.vec, size: q.insns }))); } catch { /* base indisponible */ } return l; });
const pair = (x: Target, y: Target, c: Ctx): Diff => x.slot(`diff:${y.sha256}`, () => match(feats(x, c), feats(y, c)));
const setDiff = (a: Iterable<string>, b: Iterable<string>) => { const A = new Set(a), B = new Set(b); return { ajoutes: [...B].filter((q) => !A.has(q)).slice(0, 300), retires: [...A].filter((q) => !B.has(q)).slice(0, 300) }; };
const norm = (s: string) => s.replace(/\b(sub|FUN|thunk_sub|LAB|DAT|g|dat|switchD)_[0-9a-f]+\b/gi, '$1_•').replace(/0x[0-9a-f]{5,}/gi, '0x•');
const entriesOf = (x: Target): Map<string, string> | null => { let a; try { a = openArchive(x.data, x.ident.type, x.name); } catch { return null; } if (!a || a.entries.length < 2) return null; return new Map(a.entries.filter((e) => !e.dir).map((e) => { try { return [e.path, sha256(e.read())]; } catch { return [e.path, `taille ${e.size}`]; } })); };

function managedDiff(x: Target, y: Target): any | null {
  if (x.ident.type === 'dotnet' && y.ident.type === 'dotnet') {
    const A = new DotNet(x.data), B = new DotNet(y.data), m = (n: DotNet) => { const r = new Map<string, string>(); for (const ty of n.types) for (const q of ty.methods) { let il = ''; try { il = n.il(q).replace(/0x[0-9a-f]{8}/g, '').replace(/IL_[0-9a-f]+:?/g, ''); } catch { /* corps absent */ } r.set(`${ty.full}.${q.name}${q.params.map((p) => p.type).join()}`, il); } return r; };
    const a = m(A), b = m(B);
    return { types: setDiff(A.types.map((q) => q.full), B.types.map((q) => q.full)), methodes: { ...setDiff(a.keys(), b.keys()), modifiees: [...a].filter(([k, v]) => b.has(k) && b.get(k) !== v).map(([k]) => k).slice(0, 400) }, references: setDiff(A.references().map((r) => `${r.name} ${r.version}`), B.references().map((r) => `${r.name} ${r.version}`)), versions: [A.assembly(), B.assembly()] };
  }
  if (x.ident.type === 'apk' && y.ident.type === 'apk') {
    const A = new Apk(x.data), B = new Apk(y.data), sa = A.summary(), sb = B.summary(), m = (k: Apk) => { const r = new Map<string, string>(); for (const c of k.env.all.values()) for (const q of c.methods) { let h = ''; try { const d = c.dex.code(q); h = d ? d.insns.map((i) => i.name + (i.idx !== undefined ? c.dex.refStr(i) : '') + (i.lit ?? '')).join(';') : ''; } catch { /* code illisible */ } r.set(`${c.name.slice(1, -1).replace(/\//g, '.')}.${q.name}${q.desc}`, h); } return r; };
    const a = m(A), b = m(B);
    return { versions: [sa.version, sb.version], sdk: [sa.sdk, sb.sdk], permissions: setDiff(sa.permissions.map((q: any) => q.nom), sb.permissions.map((q: any) => q.nom)), composants: setDiff(Object.values<any>(sa.composants).flat().map((q: any) => q.nom), Object.values<any>(sb.composants).flat().map((q: any) => q.nom)), classes: setDiff(A.env.all.keys(), B.env.all.keys()), methodes: { ajoutees: [...b.keys()].filter((k) => !a.has(k)).length, retirees: [...a.keys()].filter((k) => !b.has(k)).length, modifiees: [...a].filter(([k, v]) => b.has(k) && b.get(k) !== v).map(([k]) => k).slice(0, 300) }, natif: setDiff(Object.values<any>(sa.natif).flat() as string[], Object.values<any>(sb.natif).flat() as string[]) };
  }
  if (/^(jar|war|zip)$/.test(x.ident.type) && /^(jar|war|zip)$/.test(y.ident.type)) {
    const cls = (q: Target) => { const r = new Map<string, Map<string, string>>(); for (const e of zip(q.data).entries) { if (!e.path.endsWith('.class')) continue; try { const c = new JavaClass(e.read()); r.set(c.dotted, new Map([...c.methods.map((m) => [m.name + m.desc, m.code ? [...c.ins(m)].map((i) => `${i.op} ${i.args}`).join(';') : ''] as [string, string]), ...c.fields.map((m) => [`champ ${m.name} ${m.desc}`, ''] as [string, string])])); } catch { /* classe illisible */ } } return r; };
    const a = cls(x), b = cls(y);
    if (!a.size || !b.size) return null;
    const mod: any[] = [];
    for (const [k, m] of a) { const n = b.get(k); if (!n) continue; const d = { ajoutes: [...n.keys()].filter((q) => !m.has(q)), retires: [...m.keys()].filter((q) => !n.has(q)), modifies: [...m].filter(([q, v]) => n.has(q) && n.get(q) !== v).map(([q]) => q) }; if (d.ajoutes.length || d.retires.length || d.modifies.length) mod.push({ classe: k, ajoutes: d.ajoutes.slice(0, 12).join(' ; '), retires: d.retires.slice(0, 12).join(' ; '), modifies: d.modifies.slice(0, 12).join(' ; ') }); }
    return { classes: setDiff(a.keys(), b.keys()), classes_modifiees: mod.slice(0, 300) };
  }
  if (x.ident.type === 'wasm' && y.ident.type === 'wasm') return compareWasm(new Wasm(x.data), new Wasm(y.data));
  return null;
}

export const diffTools: Tool[] = [
  {
    name: 'diff', group: 'diff', title: 'Comparer deux versions', core: true, desc: 'Compare deux cibles de même nature : fonctions natives appariées (identiques, modifiées, ajoutées, retirées), imports, exports, chaînes ; .NET, Java, APK, WebAssembly, JavaScript, archives, texte.',
    input: { target: TARGET, other: OTHER, min: t.num('similarité au-dessous de laquelle une fonction est « modifiée »', { def: 0.999 }), filter: t.str('regex sur les noms'), limit: t.int('lignes par liste', { def: 60, max: 2000 }) },
    run: (a, c) => {
      const x = c.target(), y = c.session.get(a.other);
      c.session.current = x;
      const base: any = { avant: `${x.name} (${x.sha256.slice(0, 12)})`, apres: `${y.name} (${y.sha256.slice(0, 12)})` };
      if (x.sha256 === y.sha256) return { data: { ...base, resultat: 'fichiers strictement identiques' } };
      const m = managedDiff(x, y);
      if (m) return { data: { ...base, ...m } };
      if (x.isNative && y.isNative) {
        const d = pair(x, y, c), f = a.filter ? new RegExp(a.filter, 'i') : null, fx = x.program, fy = y.program;
        const same = d.matches.filter((q) => q.score >= 1), ch = d.matches.filter((q) => q.score < a.min && (!f || f.test(q.a.name) || f.test(q.b.name))).sort((p, q) => p.score - q.score);
        return { data: { ...base, fonctions: { avant: d.matches.length + d.onlyA.length, apres: d.matches.length + d.onlyB.length, identiques: same.length, modifiees: d.matches.length - same.length, retirees: d.onlyA.length, ajoutees: d.onlyB.length }, modifiees: ch.slice(0, a.limit).map((q) => ({ avant: `${q.a.name} ${fx.fmt(q.a.f.addr)}`, apres: `${q.b.name} ${fy.fmt(q.b.f.addr)}`, similarite: Math.round(q.score * 1000) / 1000, par: q.how })), ajoutees: d.onlyB.filter((q) => !f || f.test(q.name)).sort((p, q) => q.insns - p.insns).slice(0, a.limit).map((q) => ({ fonction: q.name, adresse: fy.fmt(q.f.addr), instructions: q.insns })), retirees: d.onlyA.filter((q) => !f || f.test(q.name)).sort((p, q) => q.insns - p.insns).slice(0, a.limit).map((q) => ({ fonction: q.name, adresse: fx.fmt(q.f.addr), instructions: q.insns })), imports: setDiff(fx.imports.map((q) => `${q.lib ?? ''}!${q.name}`), fy.imports.map((q) => `${q.lib ?? ''}!${q.name}`)), exports: setDiff(fx.exports.map((q) => q.name ?? ''), fy.exports.map((q) => q.name ?? '')), chaines: (() => { const q = setDiff(x.strings.list.map((s) => s.text), y.strings.list.map((s) => s.text)); return { ajoutees: q.ajoutes.slice(0, a.limit), retirees: q.retires.slice(0, a.limit) }; })() }, next: ['diff_function func=… other=…'] };
      }
      const ea = entriesOf(x), eb = entriesOf(y);
      if (ea && eb) return { data: { ...base, entrees: { ...setDiff(ea.keys(), eb.keys()), modifiees: [...ea].filter(([k, v]) => eb.has(k) && eb.get(k) !== v).map(([k]) => k).slice(0, 500) } } };
      const tx = x.data.toString('utf8'), ty = y.data.toString('utf8');
      if (/\.(m?js|cjs|jsx)$/i.test(x.name)) { try { return { data: { ...base, ...compareJs(tx, ty) } }; } catch { /* diff texte */ } }
      if (!tx.includes('\u0000') && !ty.includes('\u0000')) return { text: textDiff(tx.split(/\r?\n/), ty.split(/\r?\n/)) };
      // Octets bruts
      const n = Math.min(x.data.length, y.data.length), zones: any[] = [];
      for (let i = 0; i < n && zones.length < a.limit;) { if (x.data[i] === y.data[i]) { i++; continue; } const s = i; let e = i; while (i < n && i - e < 16) { if (x.data[i] !== y.data[i]) e = i; i++; } zones.push({ debut: '0x' + s.toString(16), octets: e - s + 1, avant: x.data.toString('hex', s, Math.min(e + 1, s + 24)), apres: y.data.toString('hex', s, Math.min(e + 1, s + 24)) }); }
      return { data: { ...base, tailles: [x.data.length, y.data.length], zones_differentes: zones } };
    },
  },
  {
    name: 'diff_function', group: 'diff', title: 'Comparer une fonction', core: true, desc: 'Différences du pseudo-C d’une fonction entre deux versions (la fonction correspondante est retrouvée automatiquement).', input: { target: TARGET, func: t.req('fonction dans la première cible'), other: OTHER, other_func: t.str('fonction dans la seconde (sinon appariement automatique)'), raw: t.bool('ne pas masquer les adresses', { def: false }) },
    run: async (a, c) => {
      const x = c.target(), y = c.session.get(a.other);
      c.session.current = x;
      const f = x.func(a.func);
      let g = a.other_func ? y.func(a.other_func) : undefined, sc = '';
      if (!g) { const q = pair(x, y, c).matches.find((z) => z.a.f.addr === f.addr); if (!q) throw new InputError('Aucune fonction correspondante dans la seconde cible ; précisez other_func.'); g = q.b.f; sc = `similarité ${Math.round(q.score * 1000) / 1000} (${q.how})`; }
      const [p, q] = await Promise.all([x.decompiler.decompile(f.addr, { signal: c.signal }), y.decompiler.decompile(g.addr, { signal: c.signal })]);
      const n = a.raw ? (s: string) => s : norm;
      return { text: `--- ${x.name} ${x.analysis.display(f)} ${x.program.fmt(f.addr)}\n+++ ${y.name} ${y.analysis.display(g)} ${y.program.fmt(g.addr)}\n${textDiff(n(p.c).split('\n'), n(q.c).split('\n'))}`, limits: [sc].filter(Boolean) };
    },
  },
  {
    name: 'similar', group: 'diff', title: 'Fonctions similaires', desc: 'Cherche une fonction dans toutes les cibles déjà analysées (code identique ou même forme), ou les doublons internes.', input: { target: TARGET, func: t.req('fonction'), limit: t.int('résultats', { def: 40 }) },
    run: (a, c) => {
      const x = c.target(), f = x.func(a.func), l = feats(x, c), q = l.find((z) => z.f.addr === f.addr);
      if (!q) throw new InputError('Fonction sans empreinte.');
      const inside = l.filter((z) => z !== q && z.insns > 4).map((z) => ({ z, s: similarity(q, z) })).filter((z) => z.s > 0.7).sort((m, n) => n.s - m.s).slice(0, a.limit);
      const db = c.session.db, ex = db.featsByHash('exact', q.exact, x.sha256, a.limit), fz = db.featsByHash('fuzzy', q.fuzzy, x.sha256, a.limit).filter((z: any) => !ex.some((e: any) => e.sha === z.sha && e.addr === z.addr));
      return { data: { empreinte: q.exact, dans_la_cible: inside.map((z) => ({ fonction: z.z.name, adresse: x.program.fmt(z.z.f.addr), similarite: Math.round(z.s * 1000) / 1000 })), ailleurs_identique: ex.map((z: any) => ({ cible: z.target, fonction: z.name, adresse: '0x' + z.addr.toString(16) })), ailleurs_meme_forme: fz.map((z: any) => ({ cible: z.target, fonction: z.name, adresse: '0x' + z.addr.toString(16) })) } };
    },
  },
  {
    name: 'port_names', group: 'diff', title: 'Reporter des noms', writes: true, desc: 'Reporte les noms de fonctions d’une cible (avec symboles ou déjà annotée) vers la cible courante, par appariement ; sert aussi à reconnaître une bibliothèque.', input: { target: TARGET, from: t.req('cible source des noms'), min: t.num('similarité minimale', { def: 0.85 }), apply: t.bool('appliquer (sinon aperçu)', { def: false }), limit: t.int('lignes', { def: 100 }) },
    run: (a, c) => {
      const x = c.target(), y = c.session.get(a.from);
      c.session.current = x;
      const d = pair(x, y, c), l = d.matches.filter((q) => q.score >= a.min && q.b.named && !q.a.named);
      if (a.apply) for (const q of l) x.rename(q.a.f.addr, y.analysis.funcs.get(q.b.f.addr)?.name ?? q.b.name);
      return { data: { source: y.name, noms: l.length, applique: a.apply, liste: l.sort((p, q) => q.score - p.score).slice(0, a.limit).map((q) => ({ adresse: x.program.fmt(q.a.f.addr), nom: q.b.name, similarite: Math.round(q.score * 1000) / 1000, par: q.how })) } };
    },
  },
];
