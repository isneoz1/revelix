// Outils Rust.
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { Wasm } from '../managed/wasm.ts';
import { wasmRust, rustFromWasm } from '../rust/wasm.ts';
import type { Target } from '../core/session.ts';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { rustInfo, decompileRust, exportProject, rustPath, rustHooks } from '../rust/decompile.ts';

export { rustHooks };
const LIMIT = 'Le compilateur efface noms de variables, commentaires, macros, génériques et durées de vie : le résultat est du Rust reconstruit, pas la source d’origine.';

const isWasm = (x: Target) => x.ident.type === 'wasm';
const wasmOf = (x: Target): Wasm => x.slot('wasm', () => new Wasm(x.data));
const wasmFind = (w: Wasm, q: string) => { try { return w.find(q); } catch (e: any) { throw new InputError(e.message); } };
const localFns = (w: Wasm) => w.funcs.filter((f) => !f.import);

export const rustTools: Tool[] = [
  {
    name: 'rust_info', group: 'rust', title: 'Identité Rust', core: true, desc: 'Binaire Rust : version de rustc, crates et versions, fichiers source cités, positions fichier:ligne:colonne, fonctions rattachées.', input: { target: TARGET, files: t.bool('lister les fichiers source', { def: false }), locations: t.str('regex : lister les positions de panique correspondantes'), limit: t.int('nombre', { def: 100 }) },
    run: (a, c) => {
      const x = c.target();
      if (isWasm(x)) { const w = wasmOf(x), i = wasmRust(w); if (!i.isRust) return { data: 'Aucun indice de compilation Rust dans ce module.' }; if (a.locations) { const re = new RegExp(a.locations, 'i'); return { data: [...i.locs.values()].filter((l) => re.test(l.file)).slice(0, a.limit).map((l) => ({ adresse: '0x' + l.addr.toString(16), position: `${l.file}:${l.line}:${l.col}` })) }; } return { data: { cible: 'WebAssembly', rustc: i.rustc ?? 'version non reconnue', commit: i.commit, indices: i.confidence, positions: i.locs.size, fichiers_source: i.files.length, fonctions: localFns(w).length, crates: i.crates.slice(0, a.limit), ...(a.files ? { fichiers: i.files } : {}) } }; }
      const i = rustInfo(x);
      if (!i.isRust) return { data: 'Aucun indice de compilation Rust.' };
      if (a.locations) { const re = new RegExp(a.locations, 'i'), an = x.analysis; return { data: [...i.locs.values()].filter((l) => re.test(l.file)).slice(0, a.limit).map((l) => ({ adresse: x.program.fmt(l.addr), position: `${l.file.replace(/\\/g, '/')}:${l.line}:${l.col}`, fonctions: [...new Set(an.xrefs.toRange(l.addr).map((r) => an.containing(r.from)).filter(Boolean).map((f) => rustPath(x, f!, i)))].slice(0, 4) })) }; }
      const by = { projet: 0, dépendance: 0, std: 0, déduites: 0 };
      for (const v of i.funcs.values()) { by[v.primary.origin]++; if (v.deduced) by.déduites++; }
      return { data: { rustc: i.rustc ?? 'version non reconnue', commit: i.commit, indices: i.confidence, symboles: i.stripped ? 'retirés' : 'présents', panique: i.panicStrategy, positions: i.locs.size, fichiers_source: i.files.length, racine_projet: i.projectRoot, fonctions: x.analysis.funcs.size, rattachees: by, crates: i.crates.map((k) => ({ nom: k.name, version: k.version, source: k.source, fichiers: k.files || '' })), ...(a.files ? { fichiers: i.files } : {}) }, limits: [LIMIT] };
    },
  },
  {
    name: 'rust_decompile', group: 'rust', title: 'Décompiler en Rust', core: true, desc: 'Traduit des fonctions natives en Rust : panic!/assert! avec fichier:ligne, littéraux &str, match, boucles étiquetées sans goto, atomiques, structures déduites. S’applique à tout binaire natif.', input: { target: TARGET, func: t.strs('noms, chemins ou adresses', { req: true, alias: ['address', 'name'] }), timeout: t.int('secondes par fonction', { def: 60 }) },
    run: async (a, c) => {
      const x = c.target(), out: string[] = [], limits = new Set<string>([LIMIT]);
      if (isWasm(x)) { const w = wasmOf(x); for (const q of a.func) { const r = rustFromWasm(w, wasmFind(w, q)); out.push(r.code); if (r.note) limits.add(`${r.path} : repli en pseudo-code (${r.note})`); } return { text: out.join('\n\n'), limits: [...limits] }; }
      for (const q of a.func) { let f; try { f = x.func(q); } catch (e: any) { if (a.func.length === 1) throw e; out.push(`// ${q} : ${e.message}`); limits.add(`introuvable : ${q}`); continue; } const r = await decompileRust(x, f, { signal: c.signal, timeoutMs: a.timeout * 1000 }); out.push(r.code); if (!r.ok) limits.add(`${r.path} : repli en pseudo-C`); }
      return { text: out.join('\n\n'), limits: [...limits] };
    },
  },
  {
    name: 'rust_functions', group: 'rust', title: 'Fonctions Rust', desc: 'Fonctions groupées par origine (projet, dépendance, std), avec chemin et source.', input: { target: TARGET, origin: t.oneOf(['projet', 'dépendance', 'std', 'inconnue', 'toutes'], 'origine', { def: 'projet' }), filter: t.str('regex'), offset: t.int('décalage', { def: 0 }), limit: t.int('nombre', { def: 100 }) },
    run: (a, c) => {
      const x = c.target(), re = a.filter ? new RegExp(a.filter, 'i') : null;
      if (isWasm(x)) { const l = localFns(wasmOf(x)).filter((f) => !re || re.test(f.name)); return { data: l.slice(a.offset, a.offset + a.limit).map((f) => ({ indice: f.index, nom: f.name, taille: f.end - f.start, exports: f.exports.join(', ') })), limits: l.length > a.limit ? [`${l.length} fonctions au total`] : [] }; }
      const i = rustInfo(x);
      if (!i.isRust) throw new InputError('Aucun indice de compilation Rust.');
      const l = x.analysis.list.filter((f) => { if (f.isImport) return false; const s = i.funcs.get(f.addr); const o = s?.primary.origin ?? 'inconnue'; return (a.origin === 'toutes' || o === a.origin) && (!re || re.test(rustPath(x, f, i) + ' ' + (s?.primary.file ?? ''))); });
      return { data: l.slice(a.offset, a.offset + a.limit).map((f) => { const s = i.funcs.get(f.addr); return { adresse: x.program.fmt(f.addr), chemin: rustPath(x, f, i), source: s?.primary.file ? `${s.primary.file}:${s.primary.line}` : '', crate: s ? `${s.primary.crate}${s.primary.version ? ' ' + s.primary.version : ''}${s.deduced ? ' (déduit)' : ''}` : '', taille: f.size }; }), limits: l.length > a.limit ? [`${l.length} fonctions au total`] : [] };
    },
  },
  {
    name: 'rust_project', group: 'rust', title: 'Reconstruire un projet Cargo', slow: true, writes: true, desc: 'Décompile tout le code du projet en Rust dans un nouveau dossier : arborescence des sources retrouvée, Cargo.toml avec dépendances et versions, rapport.', input: { target: TARGET, out: t.req('dossier de sortie (ne doit pas exister)'), deps: t.bool('inclure aussi les dépendances', { def: false }), max: t.int('fonctions au maximum', { def: 20000 }) },
    run: async (a, c) => { c.session.need('write', 'l’export du projet'); if (isWasm(c.target())) return { data: exportWasm(wasmOf(c.target()), c.session.path(a.out), c.target().name, a.max), limits: [LIMIT] }; return { data: await exportProject(c.target(), c.session.path(a.out), { deps: a.deps, max: a.max, signal: c.signal, progress: c.progress }), limits: [LIMIT] }; },
  },
];

/** Projet Rust d'un module WebAssembly : un fichier par paquet de fonctions, rapport de vérification. */
function exportWasm(w: Wasm, out: string, name: string, max: number) {
  if (existsSync(out)) throw new InputError(`« ${out} » existe déjà : choisissez un nouveau dossier.`);
  const info = wasmRust(w), l = localFns(w).slice(0, max), mods = new Map<string, string[]>();
  let ok = 0, rep = 0;
  for (const f of l) { const r = rustFromWasm(w, f); if (r.ok) ok++; if (r.note) rep++; const m = r.path.match(/^(?:<.*? as )?([A-Za-z_]\w*)::/)?.[1] ?? `fonctions_${String(Math.floor(f.index / 200)).padStart(3, '0')}`; mods.set(m, [...(mods.get(m) ?? []), r.code]); }
  mkdirSync(join(out, 'src'), { recursive: true });
  for (const [m, c] of mods) writeFileSync(join(out, 'src', `${m}.rs`), c.join('\n\n') + '\n');
  writeFileSync(join(out, 'src', 'lib.rs'), [...mods.keys()].sort().map((m) => `mod ${m};`).join('\n') + '\n');
  const nm = (w.moduleName || name).replace(/\.wasm$/i, '').replace(/[^\w-]+/g, '-').toLowerCase() || 'module';
  writeFileSync(join(out, 'Cargo.toml'), `[package]\nname = "${nm}"\nversion = "0.0.0"\nedition = "2021"\n\n[lib]\ncrate-type = ["cdylib"]\n\n[dependencies]\n${info.crates.map((k) => `${k.name} = "=${k.version}"`).join('\n')}\n`);
  writeFileSync(join(out, 'RAPPORT.md'), `# ${name}\n\n- cible : WebAssembly\n- rustc : ${info.rustc ?? 'inconnue'}${info.commit ? ` (commit ${info.commit})` : ''}\n- fonctions : ${l.length}, vérifiées complètes : ${ok}, en pseudo-code : ${rep}\n`);
  return { dossier: out, fonctions: l.length, completes: ok, pseudo_code: rep, modules: mods.size, crates: info.crates.length };
}
