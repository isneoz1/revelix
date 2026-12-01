// Comparaison de versions, similitudes entre cibles, report de noms.
import { t, InputError } from '../core/schema.ts';
import type { Tool, Ctx } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import type { Target } from '../core/session.ts';
import { features, match, textDiff, similarity, type Feat, type Diff } from '../native/features.ts';
import { openArchive } from '../archive/archive.ts';
import { sha256 } from '../util/bin.ts';
import { closeSync, existsSync, fstatSync, openSync, readdirSync, readlinkSync, readSync, statSync, type Dirent } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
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
    name: 'diff', group: 'diff', title: 'Comparer deux versions', core: true, desc: 'Compare deux cibles de même nature : fonctions natives appariées (identiques, modifiées, ajoutées, retirées), imports, exports, chaînes ; .NET, Java, APK, WebAssembly, JavaScript, archives, texte ; deux dossiers (path, other_path) : empreinte de chaque arborescence, fichiers modifiés, ajoutés, retirés, déplacés (même contenu), droits et liens changés.',
    input: { target: TARGET, other: t.str('seconde cible : chemin, identifiant ou nom', { alias: ['b', 'new'] }), path: t.str('dossier « avant » (comparaison de dossiers)'), other_path: t.str('dossier « après »'), max: t.int('fichiers au plus par dossier', { def: 200000 }), min: t.num('similarité au-dessous de laquelle une fonction est « modifiée »', { def: 0.999 }), filter: t.str('regex sur les noms'), limit: t.int('lignes par liste', { def: 60, max: 2000 }) },
    run: (a, c) => {
      if (a.path || a.other_path) { if (!a.path || !a.other_path) throw new InputError('Indiquez path et other_path (deux dossiers).'); const p = c.session.path(a.path), q = c.session.path(a.other_path); for (const d of [p, q]) if (!existsSync(d) || !statSync(d).isDirectory()) throw new InputError(`Dossier introuvable : ${d}`); return dirDiff(p, q, a.limit, a.max, c.signal, a.path, a.other_path); }
      if (!a.other) throw new InputError('Indiquez other (seconde cible), ou path et other_path pour deux dossiers.');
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

// ---------- Comparaison de dossiers ----------
interface TreeItem { size: number; sha: string; mode: number; link?: string }
/** Arborescence d'un dossier : empreinte SHA-256 de chaque fichier (lecture par blocs), cibles des liens (jamais suivis),
 *  fichiers illisibles comptés. */
function tree(root: string, max: number, signal: AbortSignal): { items: Map<string, TreeItem>; unread: string[]; truncated: boolean } {
  const items = new Map<string, TreeItem>(), unread: string[] = [], buf = Buffer.alloc(1 << 20);
  let truncated = false;
  const walk = (dir: string, rel: string, depth: number): void => {
    if (depth > 64 || signal.aborted) return;
    // Nature de chaque entrée donnée par readdir (sans suivre les liens) ; taille, droits et contenu d'un fichier pris sur
    // son descripteur ouvert, donc sur le même fichier
    let ents: Dirent[];
    try { ents = readdirSync(dir, { withFileTypes: true }).sort((p, q) => (p.name < q.name ? -1 : p.name > q.name ? 1 : 0)); } catch { unread.push(rel || '.'); return; }
    for (const e of ents) {
      if (items.size >= max) { truncated = true; return; }
      const f = join(dir, e.name), r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) { let l = ''; try { l = readlinkSync(f); } catch { /* cible illisible */ } items.set(r, { size: 0, sha: '', mode: 0, link: l }); continue; }
      if (e.isDirectory()) { walk(f, r, depth + 1); continue; }
      if (!e.isFile()) continue;
      try {
        const h = createHash('sha256'), fd = openSync(f, 'r');
        try {
          const st = fstatSync(fd);
          for (let n2; (n2 = readSync(fd, buf, 0, buf.length, null)) > 0;) h.update(buf.subarray(0, n2));
          items.set(r, { size: st.size, sha: h.digest('hex'), mode: st.mode });
        } finally { closeSync(fd); }
      } catch { unread.push(r); }
    }
  };
  walk(root, '', 0);
  return { items, unread, truncated };
}
/** Empreinte d'une arborescence : SHA-256 des lignes « chemin NUL empreinte (ou ->lien) » triées. */
const treeDigest = (m: Map<string, TreeItem>) => createHash('sha256').update([...m.keys()].sort().map((k) => `${k}\0${m.get(k)!.link !== undefined ? '->' + m.get(k)!.link : m.get(k)!.sha}\n`).join('')).digest('hex');
export function dirDiff(a: string, b: string, limit: number, max: number, signal: AbortSignal, la = a, lb = b): any {
  const A = tree(a, max, signal), B = tree(b, max, signal), cut = (l: any[]) => (l.length > limit ? { premiers: l.slice(0, limit), non_montres: l.length - limit } : l);
  const same: string[] = [], changed: any[] = [], added: string[] = [], removed: string[] = [], modes: any[] = [], links: any[] = [];
  for (const [k, x] of A.items) {
    const y = B.items.get(k);
    if (!y) { removed.push(k); continue; }
    if (x.link !== undefined || y.link !== undefined) { if (x.link !== y.link) links.push({ chemin: k, avant: x.link ?? '(fichier)', apres: y.link ?? '(fichier)' }); else same.push(k); continue; }
    if (x.sha === y.sha) { same.push(k); if ((x.mode & 0o777) !== (y.mode & 0o777)) modes.push({ chemin: k, avant: (x.mode & 0o777).toString(8), apres: (y.mode & 0o777).toString(8) }); continue; }
    changed.push({ chemin: k, taille_avant: x.size, taille_apres: y.size, ecart: y.size - x.size });
  }
  for (const k of B.items.keys()) if (!A.items.has(k)) added.push(k);
  // Déplacements : même contenu, chemin différent (un retrait apparié à un ajout)
  const byHash = new Map<string, string[]>();
  for (const k of added) { const s = B.items.get(k)!.sha; if (s) (byHash.get(s) ?? byHash.set(s, []).get(s)!).push(k); }
  const moved: any[] = [];
  for (const k of [...removed]) { const s = A.items.get(k)!.sha, l = s ? byHash.get(s) : undefined; if (l?.length) { const to = l.shift()!; moved.push({ avant: k, apres: to }); removed.splice(removed.indexOf(k), 1); added.splice(added.indexOf(to), 1); } }
  const limits = [...(A.truncated || B.truncated ? [`plus de ${max} fichiers : comparaison limitée aux premiers (max=)`] : []), ...(A.unread.length ? [`${A.unread.length} élément(s) illisibles avant : ${A.unread.slice(0, 10).join(', ')}`] : []), ...(B.unread.length ? [`${B.unread.length} élément(s) illisibles après : ${B.unread.slice(0, 10).join(', ')}`] : [])];
  return {
    data: {
      avant: la, apres: lb, empreinte_arborescence: { avant: treeDigest(A.items), apres: treeDigest(B.items) }, resultat: treeDigest(A.items) === treeDigest(B.items) ? 'arborescences identiques' : 'arborescences différentes',
      nombres: { avant: A.items.size, apres: B.items.size, identiques: same.length, modifies: changed.length, ajoutes: added.length, retires: removed.length, deplaces: moved.length, droits_changes: modes.length, liens_changes: links.length },
      modifies: cut(changed.sort((p, q) => Math.abs(q.ecart) - Math.abs(p.ecart))), ajoutes: cut(added), retires: cut(removed), deplaces: cut(moved), ...(modes.length ? { droits: cut(modes) } : {}), ...(links.length ? { liens: cut(links) } : {}),
    },
    limits, next: changed.length ? [`diff target=${join(la, changed[0].chemin)} other=${join(lb, changed[0].chemin)}`] : [],
  };
}
