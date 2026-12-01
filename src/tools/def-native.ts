// Outils d'analyse du code natif.
import { t, InputError } from '../core/schema.ts';
import type { Tool, Ctx } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { hex } from '../util/bin.ts';
import { XK, XK_NAME, type Func, type Analysis } from '../native/analyze.ts';
import { disassemble, formatAsm, pcode, type AsmLine } from '../native/disasm.ts';
import { classify } from '../native/strings.ts';
import { peCertificates, peVersion, peManifest, authentihash, peChecksum } from '../formats/pe.ts';
import { fatSlices, isFat } from '../formats/macho.ts';
import { peOverlay, machoFunctionStarts, peUnwindChains } from '../native/layout.ts';
import { searchApis, apiDecl, typeDecl, constantName } from '../native/apidb.ts';
import { languages } from '../engines/sleigh/languages.ts';
import { demangle } from '../native/demangle.ts';
import type { Target } from '../core/session.ts';

const page = <T>(l: T[], a: any): { items: T[]; more: string[] } => { const off = a.offset ?? 0, lim = a.limit ?? 100; return { items: l.slice(off, off + lim), more: l.length > off + lim ? [`${l.length} éléments au total, affichés ${off}–${off + lim} (offset/limit)`] : [] }; };
const PAGE = { offset: t.int('décalage', { def: 0, min: 0 }), limit: t.int('nombre', { def: 100, min: 1, max: 200_000 }) };
const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Expression régulière invalide : ${s}`); } };

/** Commentaires de l'utilisateur (annotate, api_hashes apply…) placés en tête de la note de chaque instruction. */
const withComments = (c: Ctx, x: Target, lines: AsmLine[]): AsmLine[] => { const m = new Map(c.session.db.notes(x.sha256, 'comment').map((n) => [n.addr, n.value])); return m.size ? lines.map((l) => (m.has(l.addr) ? { ...l, note: l.note ? `${m.get(l.addr)} ; ${l.note}` : m.get(l.addr)! } : l)) : lines; };

/** Protections du binaire (défense). */
export function hardening(x: Target): any {
  const p = x.program;
  if (p.pe) {
    const d = p.pe, has = (f: string) => d.dllChars.includes(f), guard: string[] = d.loadConfig?.guard ?? [];
    return { format: 'PE', ASLR: has('DYNAMIC_BASE') && !d.chars.includes('RELOCS_STRIPPED'), 'ASLR 64 bits': d.is64 ? has('HIGH_ENTROPY_VA') : undefined, DEP: has('NX_COMPAT'), CFG: has('GUARD_CF') || guard.includes('CF_INSTRUMENTED'), XFG: guard.includes('XFG_ENABLED'), 'EH continuation': guard.includes('EH_CONTINUATION_TABLE_PRESENT'), 'CET (shadow stack)': d.debug.some((e) => e.flags?.includes('CET_COMPAT')), 'cookie de pile': !!d.loadConfig && Number(d.loadConfig.securityCookie ?? 0) !== 0, SafeSEH: d.is64 ? undefined : Number(d.loadConfig?.seHandlerCount ?? 0) > 0 || has('NO_SEH'), 'intégrité forcée': has('FORCE_INTEGRITY'), AppContainer: has('APPCONTAINER'), signé: d.dirs[4].rva !== 0, 'sections W+X': d.sections.filter((s) => s.w && s.x).map((s) => s.name) };
  }
  if (p.elf) {
    const e = p.elf, dt = (n: string) => e.dynamic.find((d) => d.name === n)?.value ?? 0, gs = e.segments.find((s) => s.typeName === 'GNU_STACK'), names = new Set([...e.dynsyms, ...e.symbols].map((s) => s.name));
    const now = e.dynamic.some((d) => d.name === 'BIND_NOW') || !!(dt('FLAGS') & 8) || !!(dt('FLAGS_1') & 1), relro = e.segments.some((s) => s.typeName === 'GNU_RELRO');
    const props = e.notes.filter((n) => n.kind === 'PROPERTY').flatMap((n) => n.value);
    return { format: 'ELF', PIE: e.typeName === 'DYN' ? (e.interp || dt('FLAGS_1') & 0x08000000 ? true : 'bibliothèque partagée (code indépendant de la position)') : e.typeName === 'REL' ? 'objet relogeable' : false, NX: gs ? !(gs.flags & 1) : false, RELRO: relro ? (now ? 'complet' : 'partiel') : 'non', 'canari de pile': names.has('__stack_chk_fail') || names.has('__stack_chk_guard'), FORTIFY: [...names].filter((n) => /_chk$/.test(n) && n !== '__stack_chk_fail').length, RPATH: e.rpath, RUNPATH: e.runpath, CET: props.filter((x: string) => x === 'IBT' || x === 'SHSTK'), 'ARM BTI/PAC': props.filter((x: string) => x === 'BTI' || x === 'PAC'), symboles: e.stripped ? 'retirés' : 'présents', 'segments W+X': e.segments.filter((s) => s.type === 1 && (s.flags & 3) === 3).length };
  }
  if (p.macho) {
    const m = p.macho, n = new Set(m.symbols.map((s) => s.name)), fl = (m.codeSign?.directories ?? []).flatMap((d: any) => d.flags);
    return { format: 'Mach-O', PIE: m.flags.includes('PIE') || (/DYLIB|BUNDLE|KEXT/i.test(m.fileType) ? 'bibliothèque (code indépendant de la position)' : false), 'pile exécutable': m.flags.includes('ALLOW_STACK_EXECUTION'), 'canari de pile': n.has('___stack_chk_fail') || n.has('___stack_chk_guard'), ARC: n.has('_objc_release') || n.has('_objc_storeStrong'), signé: !!m.codeSign, 'hardened runtime': fl.some((x: string) => /RUNTIME/.test(x)), 'validation des bibliothèques': fl.includes('LIBRARY_VALIDATION'), chiffré: m.encrypted?.cryptid ? true : false, 'arm64e (PAC)': m.arch === 'arm64e', rpaths: m.rpaths };
  }
  return { remarque: 'Format sans protections déclarées.' };
}

const VIEWS = ['overview', 'sections', 'imports', 'exports', 'symbols', 'relocations', 'resources', 'version', 'manifest', 'certificates', 'debug', 'rich', 'loadconfig', 'tls', 'dependencies', 'notes', 'dynamic', 'hardening', 'objc', 'codesign', 'slices', 'unwind', 'entropy', 'overlay', 'function_starts', 'data_in_code'] as const;
function inspect(x: Target, a: any): any {
  const p = x.program, f = rx(a.filter);
  const L = (l: any[]) => { const s = f ? l.filter((o) => f.test(Object.values(o).join(' '))) : l; const { items, more } = page(s, a); return { data: items.length ? items : 'aucun élément', limits: more }; };
  switch (a.view) {
    case 'overview': {
      const d: any = { format: p.format, architecture: p.arch.display, langage: p.arch.lang, compilateur: p.arch.compiler, systeme: p.os, base: p.fmt(p.imageBase), entree: p.entry !== undefined ? p.fmt(p.entry) : '', sections: p.segs.length, imports: p.imports.length, exports: p.exports.length };
      if (p.pe) Object.assign(d, { compile: new Date(p.pe.timestamp * 1000).toISOString(), sous_systeme: p.pe.subsystem, editeur_de_liens: p.pe.linker, imphash: p.pe.imphash, authentihash: authentihash(p.file, p.pe), somme_controle: `${hex(p.pe.checksum)}${p.pe.checksum ? (peChecksum(p.file) === p.pe.checksum ? ' (valide)' : ` (calculée ${hex(peChecksum(p.file))})`) : ''}`, pdb: p.pe.pdb ? `${p.pe.pdb.path} {${p.pe.pdb.guid}} age ${p.pe.pdb.age}` : '', superposition: p.pe.overlay ? `${p.pe.overlay.size} octets à ${hex(p.pe.overlay.off)}` : '', avertissements: p.pe.warnings });
      if (p.elf) Object.assign(d, { type_elf: p.elf.typeName, abi: p.elf.osabi, interpreteur: p.elf.interp, soname: p.elf.soname, build_id: p.elf.buildId, besoins: p.elf.needed, compilateurs: p.elf.comment, symboles: p.elf.stripped ? 'retirés' : p.elf.symbols.length, avertissements: p.elf.warnings });
      if (p.macho) Object.assign(d, { type_macho: p.macho.fileType, plateforme: `${p.macho.platform} ≥ ${p.macho.minos} (SDK ${p.macho.sdk})`, uuid: p.macho.uuid, bibliotheques: p.macho.dylibs.length, classes_objc: p.macho.objc.classes.length, swift: p.macho.swift, options: p.macho.flags, avertissements: p.macho.warnings });
      return { data: d };
    }
    case 'sections': return L(p.segs.map((s) => ({ nom: s.name, debut: p.fmt(s.start), fin: p.fmt(s.end), taille: s.end - s.start, droits: `${s.r ? 'r' : '-'}${s.w ? 'w' : '-'}${s.x ? 'x' : '-'}`, fichier: s.fileOff >= 0 ? hex(s.fileOff) : '' })));
    case 'imports': return L(p.imports.map((m) => ({ nom: demangle(m.name) ?? m.name, bibliotheque: m.lib, emplacement: m.addr ? p.fmt(m.addr) : '', ordinal: m.ordinal, options: [m.delay && 'différé', m.weak && 'faible', m.version].filter(Boolean).join(' ') })));
    case 'exports': return L(p.exports.map((e) => ({ nom: demangle(e.name) ?? e.name, adresse: e.addr ? p.fmt(e.addr) : '', ordinal: e.ordinal, renvoi: e.forward })));
    case 'symbols': return L([...p.symsAt.values()].sort((m, n) => m.addr - n.addr).map((s) => ({ adresse: p.fmt(s.addr), nom: demangle(s.name) ?? s.name, genre: s.kind, taille: s.size || '', source: s.source })));
    case 'relocations': return L(p.elf ? p.elf.relocs.map((r) => ({ adresse: hex(r.off), type: r.type, symbole: r.symName, ajout: r.addend })) : [...p.ptrs].map(([m, n]) => ({ adresse: p.fmt(m), vers: p.fmt(n) })));
    case 'resources': return L((p.pe?.resources ?? []).map((r) => ({ type: r.type, nom: r.name, langue: r.lang, taille: r.size, fichier: hex(Math.max(0, r.off)) })));
    case 'version': return { data: p.pe ? peVersion(p.file, p.pe) : 'sans objet' };
    case 'manifest': return { text: p.pe ? peManifest(p.file, p.pe) ?? 'aucun manifeste' : 'sans objet' };
    case 'certificates': return { data: p.pe ? (p.pe.dirs[4].rva ? peCertificates(p.file, p.pe) : 'non signé') : p.macho?.codeSign?.cms ?? 'sans objet' };
    case 'debug': return { data: p.pe ? p.pe.debug : p.elf?.debuglink ?? 'sans objet' };
    case 'rich': return { data: p.pe?.rich.length ? p.pe.rich : 'aucun en-tête Rich' };
    case 'loadconfig': return { data: p.pe?.loadConfig ?? 'sans objet' };
    case 'tls': return { data: p.pe?.tls.map((r) => p.fmt(p.imageBase + r)) ?? p.elf?.segments.filter((s) => s.typeName === 'TLS') ?? 'sans objet' };
    case 'dependencies': { const m = new Map<string, number>(); for (const i of p.imports) m.set(i.lib || '?', (m.get(i.lib || '?') ?? 0) + 1); return { data: { bibliotheques: p.elf?.needed ?? p.macho?.dylibs ?? [...m].map(([bibliotheque, fonctions]) => ({ bibliotheque, fonctions })), versions: p.elf?.versions.needs } }; }
    case 'notes': return { data: p.elf?.notes ?? 'sans objet' };
    case 'dynamic': return { data: p.elf?.dynamic.map((d) => ({ etiquette: d.name, valeur: d.str ?? hex(d.value) })) ?? 'sans objet' };
    case 'hardening': return { data: hardening(x) };
    case 'objc': return L((p.macho?.objc.classes ?? []).map((c) => ({ classe: c.name + (c.category ? `(${c.category})` : ''), parent: c.super, methodes: c.methods.length, protocoles: c.protocols, proprietes: c.props.map((q) => q.name).slice(0, 8) })));
    case 'codesign': return { data: p.macho?.codeSign ?? 'sans objet' };
    case 'slices': return { data: isFat(p.file) ? fatSlices(p.file) : 'non universel' };
    case 'unwind': {
      // PE x64 : entrées de .pdata, fragments chaînés rattachés à leur parent et à l'entrée primaire ; anomalies dites
      if (p.pe) { const u = peUnwindChains(p.pe), at = (v?: number) => (v === undefined ? '' : p.fmt(p.imageBase + v)), r = L(u.rows.map((q) => ({ debut: at(q.start), fin: at(q.end), nature: q.kind, ...(q.parent !== undefined ? { parent: at(q.parent), primaire: q.primary !== undefined ? at(q.primary) : 'introuvable' } : {}), gestionnaire: at(q.handler) }))); const starts = u.rows.filter((q) => q.kind === 'début de fonction').length; return { ...r, limits: [...(r.limits ?? []), `${u.rows.length} entrées : ${starts} débuts de fonctions, ${u.rows.length - starts} fragments chaînés (une fonction feuille n’a pas d’entrée)`, ...u.anomalies] }; }
      return L((p.elf?.fdes ?? p.macho?.fdes ?? []).map((r) => ({ debut: p.fmt(r.start), fin: p.fmt(r.end) })));
    }
    case 'overlay': return { data: p.pe ? peOverlay(Buffer.from(p.file.buffer, p.file.byteOffset, p.file.byteLength), p.pe) : 'sans objet (PE seulement ; ailleurs : scan_embedded)' };
    case 'function_starts': case 'data_in_code': {
      if (!p.macho) return { data: 'sans objet (Mach-O seulement)' };
      const fs = machoFunctionStarts(p.macho, (v) => p.fmt(v)), r = L(a.view === 'function_starts' ? fs.starts : fs.dataInCode);
      return { ...r, data: Array.isArray(r.data) ? { resume: fs.summary, liste: r.data } : { resume: fs.summary, liste: r.data }, limits: [...(r.limits ?? []), ...fs.anomalies] };
    }
    case 'entropy': return { data: (p.pe?.sections ?? p.elf?.sections ?? p.macho?.sections ?? []).map((s: any) => ({ nom: s.name, taille: s.rsize ?? s.size, entropie: s.entropy })) };
  }
}

const row = (x: Target, an: Analysis, f: Func) => ({ adresse: x.program.fmt(f.addr), nom: an.display(f), taille: f.size, blocs: f.blocks.length, complexite: an.cyclomatic(f), appelants: an.callers(f.addr).length, appels: new Set(f.calls.map((k) => k.target)).size });

async function decompileMany(x: Target, list: Func[], c: Ctx): Promise<{ f: Func; c?: string; err?: string; ms: number }[]> {
  const d = x.decompiler;
  let done = 0;
  return Promise.all(list.map(async (f) => {
    try { const r = await d.decompile(f.addr, { signal: c.signal, timeoutMs: 60_000 }); c.progress(++done, list.length, x.analysis.display(f)); return { f, c: r.c, ms: r.ms }; } catch (e: any) { c.progress(++done, list.length, x.analysis.display(f)); return { f, err: e.message, ms: 0 }; }
  }));
}

export const nativeTools: Tool[] = [
  { name: 'inspect', group: 'native', title: 'Inspecter un binaire', core: true, desc: 'Structures d’un PE/ELF/Mach-O/COFF selon la vue : sections, imports, exports, ressources, signatures, protections, Objective-C…', input: { target: TARGET, view: t.oneOf(VIEWS, 'vue', { def: 'overview' }), filter: t.str('filtre (regex)'), ...PAGE }, run: (a, c) => inspect(c.target(), a) },
  {
    name: 'functions', group: 'native', title: 'Lister les fonctions', core: true, desc: 'Fonctions découvertes, avec filtre, tri et mesures.', input: { target: TARGET, filter: t.str('regex sur le nom'), sort: t.oneOf(['address', 'size', 'complexity', 'callers', 'name'], 'tri', { def: 'address' }), named: t.bool('seulement celles qui ont un vrai nom', { def: false }), min_size: t.int('taille minimale'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), an = x.analysis, f = rx(a.filter);
      let l = an.list.filter((g) => (!f || f.test(an.display(g))) && (!a.named || !/^(sub|thunk_sub)_/.test(g.name)) && (!a.min_size || g.size >= a.min_size));
      if (a.sort === 'size') l = l.slice().sort((m, n) => n.size - m.size); else if (a.sort === 'name') l = l.slice().sort((m, n) => an.display(m).localeCompare(an.display(n))); else if (a.sort === 'complexity') l = l.slice().sort((m, n) => an.cyclomatic(n) - an.cyclomatic(m)); else if (a.sort === 'callers') l = l.slice().sort((m, n) => an.callers(n.addr).length - an.callers(m.addr).length);
      const { items, more } = page(l, a), cov = an.coverage();
      return { data: items.map((g) => row(x, an, g)), limits: [...more, ...an.warnings, ...(a.offset ? [] : [`${an.funcs.size} fonctions, ${cov.percent.toFixed(1)} % du code couvert, analyse ${Math.round(an.ms)} ms`])] };
    },
  },
  {
    name: 'function', group: 'native', title: 'Dossier d’une fonction', core: true, desc: 'Tout sur une fonction : pseudo-C, appelants, appelés, chaînes, mesures.', input: { target: TARGET, func: t.req('nom ou adresse', { alias: ['address', 'name'] }), code: t.bool('inclure le pseudo-C', { def: true }) },
    run: async (a, c) => {
      const x = c.target(), an = x.analysis, f = x.func(a.func), p = x.program;
      const d: any = { ...row(x, an, f), source: f.source, sans_retour: f.noreturn, appelants: [...new Set(an.callers(f.addr).map((r) => an.containing(r.from)).filter(Boolean))].slice(0, 30).map((g) => `${an.display(g!)} ${p.fmt(g!.addr)}`), appeles: [...new Set(f.calls.map((k) => k.target))].slice(0, 60).map((k) => `${an.nameOf(k)} ${p.fmt(k)}`), aiguillages: f.jumpTables.map((j) => `${p.fmt(j.at)} → ${new Set(j.targets).size} cas`), non_resolus: f.unresolved.map((k) => p.fmt(k)) };
      let text = '';
      if (a.code && !f.isImport) { try { const r = await x.decompiler.decompile(f.addr, { signal: c.signal }); d.signature = r.signature; d.chaines = r.strings.map((s) => s.text.slice(0, 120)); d.avertissements = r.warnings; text = r.c; } catch (e: any) { d.decompilation = e.message; } }
      const { render } = await import('../core/render.ts');
      return { text: render(d) + (text ? `\n\n${text}` : '') };
    },
  },
  {
    name: 'decompile', group: 'native', title: 'Décompiler', core: true, desc: 'Pseudo-C (moteur Ghidra embarqué, 180 processeurs) d’une ou plusieurs fonctions natives, avec l’adresse de chaque ligne au besoin.', input: { target: TARGET, func: t.strs('noms ou adresses', { req: true, alias: ['address', 'name', 'functions'] }), addresses: t.bool('afficher l’adresse de chaque ligne', { def: false }), timeout: t.int('secondes par fonction', { def: 60 }) },
    run: async (a, c) => {
      const x = c.target(), out: string[] = [], limits = new Set<string>();
      for (const q of a.func) {
        let f;
        try { f = x.func(q); } catch (e: any) { if (a.func.length === 1) throw e; out.push(`// ${q} : ${e.message}`); limits.add(`introuvable : ${q}`); continue; }
        if (f.isImport && f.thunk !== undefined) { out.push(`// ${x.analysis.display(f)} : simple renvoi vers ${x.analysis.nameOf(f.thunk)}`); continue; }
        try { const r = await x.decompiler.decompile(f.addr, { signal: c.signal, timeoutMs: a.timeout * 1000 }); out.push(`// ${r.name} @ ${x.program.fmt(f.addr)}\n${a.addresses ? r.lines.map((l) => `${(l.addr !== undefined ? x.program.fmt(l.addr) : '').padStart(14)}  ${l.text}`).join('\n') : r.c}`); r.warnings.forEach((w) => limits.add(w)); } catch (e: any) { out.push(`// ${x.analysis.display(f)} @ ${x.program.fmt(f.addr)} : ${e.message}`); }
      }
      return { text: out.join('\n\n'), limits: [...limits].slice(0, 6) };
    },
  },
  {
    name: 'decompile_all', group: 'native', title: 'Tout décompiler', slow: true, writes: true, desc: 'Décompile toutes les fonctions en parallèle et écrit des fichiers C dans un nouveau dossier.', input: { target: TARGET, out: t.req('dossier de sortie (ne doit pas exister)'), filter: t.str('regex sur le nom'), max: t.int('nombre maximal de fonctions', { def: 20000 }) },
    run: async (a, c) => {
      const x = c.target(), an = x.analysis, { mkdirSync, writeFileSync, existsSync } = await import('node:fs'), { join } = await import('node:path');
      c.session.need('write', 'l’export du code');
      const dir = c.session.path(a.out), f = rx(a.filter);
      if (existsSync(dir)) throw new InputError(`Le dossier « ${dir} » existe déjà.`);
      const list = an.list.filter((g) => !g.isImport && (!f || f.test(an.display(g)))).slice(0, a.max);
      mkdirSync(dir, { recursive: true });
      const t0 = performance.now(), res = await decompileMany(x, list, c);
      const ok = res.filter((r) => r.c), bad = res.filter((r) => r.err);
      for (let i = 0; i < ok.length; i += 200) writeFileSync(join(dir, `code_${String(i / 200).padStart(3, '0')}.c`), ok.slice(i, i + 200).map((r) => `// ${an.display(r.f)} @ ${x.program.fmt(r.f.addr)}\n${r.c}\n`).join('\n'));
      writeFileSync(join(dir, 'index.json'), JSON.stringify(res.map((r, i) => ({ address: x.program.fmt(r.f.addr), name: an.display(r.f), ok: !!r.c, error: r.err, file: r.c ? `code_${String(Math.floor(ok.indexOf(r) / 200)).padStart(3, '0')}.c` : undefined, n: i })), null, 1));
      return { data: { dossier: dir, fonctions: list.length, reussies: ok.length, echecs: bad.length, duree_s: Math.round((performance.now() - t0) / 100) / 10, exemples_echec: bad.slice(0, 5).map((r) => `${an.display(r.f)} : ${r.err}`) } };
    },
  },
  {
    name: 'disassemble', group: 'native', title: 'Désassembler', core: true, desc: 'Assembleur d’une fonction ou d’une adresse (180 processeurs), avec noms, chaînes et vos commentaires en regard des instructions.', input: { target: TARGET, at: t.req('fonction ou adresse', { alias: ['func', 'address'] }), count: t.int('instructions (sinon toute la fonction)'), bytes: t.bool('afficher les octets', { def: false }), syntax: t.oneOf(['intel', 'nasm', 'masm', 'gas'], 'syntaxe x86', { def: 'intel' }) },
    run: (a, c) => {
      const x = c.target(), p = x.program, an = x.analysis, at = x.addr(a.at), f = an.funcs.get(at);
      if (a.count || !f) return { text: formatAsm(p, withComments(c, x, disassemble(p, an, at, { count: a.count ?? 60, syntax: a.syntax, thumb: an.isThumb(an.containing(at)?.addr ?? at) })), a.bytes) };
      const out: string[] = [`; ${an.display(f)} — ${f.size} octets, ${f.blocks.length} blocs`];
      for (const b of f.blocks.slice().sort((m, n) => m.start - n.start)) { out.push(`${p.fmt(b.start)}:`); out.push(formatAsm(p, withComments(c, x, disassemble(p, an, b.start, { end: b.end, syntax: a.syntax, thumb: an.isThumb(f.addr) })), a.bytes)); if (b.succ.length) out.push(`    ; → ${b.succ.map((s) => p.fmt(s)).join(', ')}`); }
      return { text: out.join('\n') };
    },
  },
  { name: 'pcode', group: 'native', title: 'P-code', desc: 'Représentation intermédiaire SLEIGH (p-code) d’une plage, pour tout processeur.', input: { target: TARGET, at: t.req('adresse ou fonction'), count: t.int('instructions', { def: 40, max: 2000 }) }, run: (a, c) => { const x = c.target(), at = x.addr(a.at); return { text: pcode(x.program, at, { count: a.count, thumb: x.analysis.isThumb(at), an: x.analysis }) }; } },
  {
    name: 'xrefs', group: 'flow', title: 'Références croisées', core: true, desc: 'Qui utilise une adresse, une fonction, un import ou une chaîne (ou ce qu’une fonction utilise).', input: { target: TARGET, at: t.req('adresse, nom, import, ou texte d’une chaîne', { alias: ['name', 'address', 'func'] }), direction: t.oneOf(['to', 'from'], 'vers ou depuis', { def: 'to' }), ...PAGE },
    run: (a, c) => {
      const x = c.target(), p = x.program, an = x.analysis;
      let addrs: number[] = [];
      const im = p.imports.filter((m) => m.name === a.at || demangle(m.name) === a.at);
      if (im.length) addrs = [...im.map((m) => m.addr).filter(Boolean), ...an.list.filter((f) => f.isImport && f.name === im[0].name).map((f) => f.addr)];
      else { try { addrs = [x.addr(a.at)]; } catch (e) { const s = x.strings.list.filter((q) => q.text.includes(a.at)).slice(0, 20); if (!s.length) throw e; addrs = s.map((q) => q.addr); } }
      const out: any[] = [];
      for (const ad of addrs) {
        if (a.direction === 'to') for (const r of an.xrefs.toRange(ad)) { const f = an.containing(r.from); out.push({ depuis: p.fmt(r.from), fonction: f ? an.display(f) : p.seg(r.from)?.name ?? '', genre: XK_NAME[r.kind], vers: p.fmt(r.to) }); }
        else { const f = an.funcs.get(ad); const rs = f ? f.blocks.flatMap((b) => an.xrefs.fromRange(b.start, b.end)) : an.xrefs.fromRange(ad); const seen = new Set<string>(); for (const r of rs) { if (r.kind === XK.COND || (r.kind === XK.JUMP && f && f.blocks.some((b) => b.start === r.to))) continue; const k = `${r.to}:${r.kind}`; if (seen.has(k)) continue; seen.add(k); const st = x.strings.at(r.to); out.push({ depuis: p.fmt(r.from), genre: XK_NAME[r.kind], vers: p.fmt(r.to), nom: p.importAt.get(r.to)?.name ?? (an.funcs.has(r.to) ? an.nameOf(r.to) : st ? JSON.stringify(st.str.text.slice(st.delta, st.delta + 60)) : p.displayName(r.to) ?? '') }); } }
      }
      const { items, more } = page(out, a);
      return { data: items.length ? items : 'aucune référence', limits: more };
    },
  },
  {
    name: 'callgraph', group: 'flow', title: 'Graphe d’appels', core: true, desc: 'Appelants/appelés sur plusieurs niveaux, ou chemins entre deux fonctions.', input: { target: TARGET, func: t.req('fonction de départ'), to: t.str('fonction d’arrivée : cherche les chemins'), direction: t.oneOf(['callees', 'callers'], 'sens', { def: 'callees' }), depth: t.int('profondeur', { def: 3, min: 1, max: 12 }), max: t.int('nœuds', { def: 200 }) },
    run: (a, c) => {
      const x = c.target(), an = x.analysis, f = x.func(a.func);
      const next = (ad: number): number[] => a.direction === 'callees' ? [...new Set((an.funcs.get(ad)?.calls ?? []).map((k) => { const g = an.funcs.get(k.target); return g?.thunk ?? k.target; }))] : [...new Set(an.callers(ad).map((r) => an.containing(r.from)?.addr).filter((v): v is number => v !== undefined))];
      if (a.to) {
        const im = x.program.imports.find((m) => m.name === a.to);
        const goal = im?.addr || x.func(a.to).addr;
        const prev = new Map<number, number>([[f.addr, -1]]), q = [f.addr];
        while (q.length && prev.size < 200000) { const n = q.shift()!; if (n === goal) break; for (const m of next(n)) if (!prev.has(m)) { prev.set(m, n); q.push(m); } }
        if (!prev.has(goal)) return { data: 'aucun chemin d’appels directs (des appels indirects peuvent exister)' };
        const path: string[] = [];
        for (let n = goal; n !== -1; n = prev.get(n)!) path.unshift(`${an.nameOf(n)} (${x.program.fmt(n)})`);
        return { text: path.map((s, i) => '  '.repeat(i) + (i ? '→ ' : '') + s).join('\n') };
      }
      const lines: string[] = [], seen = new Set<number>();
      let n = 0, cut = false;
      const walk = (ad: number, d: number) => { if (n++ >= a.max) { cut = true; return; } const kids = next(ad); lines.push(`${'  '.repeat(d)}${an.nameOf(ad)}${x.program.importAt.has(ad) ? ' [import]' : ` ${x.program.fmt(ad)}`}${seen.has(ad) && kids.length ? ' (déjà développé)' : ''}`); if (seen.has(ad) || d >= a.depth) return; seen.add(ad); for (const k of kids) walk(k, d + 1); };
      walk(f.addr, 0);
      return { text: lines.join('\n'), limits: cut ? [`limité à ${a.max} nœuds`] : [] };
    },
  },
  {
    name: 'cfg', group: 'flow', title: 'Graphe de flot', desc: 'Blocs de base et arêtes d’une fonction (texte, DOT ou Mermaid).', input: { target: TARGET, func: t.req('fonction'), format: t.oneOf(['text', 'dot', 'mermaid'], 'format', { def: 'text' }) },
    run: (a, c) => {
      const x = c.target(), p = x.program, f = x.func(a.func), id = (n: number) => 'b' + n.toString(16);
      if (a.format === 'dot') return { text: `digraph f {\n  node [shape=box fontname=monospace];\n${f.blocks.map((b) => `  ${id(b.start)} [label="${p.fmt(b.start)}\\n${b.insns} instr."];\n${b.succ.map((s) => `  ${id(b.start)} -> ${id(s)};`).join('\n')}`).join('\n')}\n}` };
      if (a.format === 'mermaid') return { text: `graph TD\n${f.blocks.map((b) => `  ${id(b.start)}["${p.fmt(b.start)} (${b.insns})"]\n${b.succ.map((s) => `  ${id(b.start)} --> ${id(s)}`).join('\n')}`).join('\n')}` };
      return { data: f.blocks.map((b) => ({ debut: p.fmt(b.start), fin: p.fmt(b.end), instructions: b.insns, suivants: b.succ.map((s) => p.fmt(s)) })), limits: f.unresolved.length ? [`${f.unresolved.length} saut(s) indirect(s) non résolu(s)`] : [] };
    },
  },
  {
    name: 'strings', group: 'data', title: 'Chaînes', core: true, desc: 'Chaînes de la cible (tout format), classées (url, chemin, clé, format…), avec leur fonction utilisatrice.', input: { target: TARGET, filter: t.str('regex'), kind: t.str('classe : url, ip, email, path, registry, domain, guid, base64, format, sql, crypto, command, key, error'), min: t.int('longueur minimale', { def: 5, min: 2 }), xrefs: t.bool('fonctions qui l’utilisent', { def: false }), ...PAGE },
    run: async (a, c) => {
      const x = c.target(), f = rx(a.filter);
      const list = x.isNative ? x.strings.list : (await import('../native/strings.ts')).scanStrings(x.data, { min: a.min });
      const l = list.filter((s) => s.text.length >= a.min && (!f || f.test(s.text)) && (!a.kind || classify(s.text).includes(a.kind)));
      const { items, more } = page(l, a);
      return { data: items.map((s) => ({ [x.isNative ? 'adresse' : 'decalage']: x.isNative ? x.program.fmt(s.addr) : hex(s.off), texte: s.text.length > 300 ? s.text.slice(0, 297) + '…' : s.text, classe: classify(s.text), codage: s.enc === 'ascii' ? '' : s.enc, ...(a.xrefs && x.isNative ? { fonctions: [...new Set(x.analysis.xrefs.toRange(s.addr, s.addr + 1).map((r) => x.analysis.containing(r.from)).filter(Boolean).map((g) => x.analysis.display(g!)))].slice(0, 5) } : {}) })), limits: more };
    },
  },
  {
    name: 'search_code', group: 'data', title: 'Chercher dans le code', desc: 'Regex dans les noms de fonctions, imports, chaînes, dans les instructions de toutes les fonctions (instructions : mnémonique, opérandes et cible résolue, ex. « rdtsc|cpuid », « call.*VirtualAlloc ») ou dans le pseudo-C (decompiled).', input: { target: TARGET, query: t.req('regex'), where: t.oneOf(['names', 'imports', 'strings', 'all', 'instructions', 'decompiled'], 'où chercher', { def: 'all' }), max_functions: t.int('fonctions à décompiler', { def: 400 }), limit: t.int('résultats', { def: 60 }) },
    run: async (a, c) => {
      const x = c.target(), an = x.analysis, f = rx(a.query)!, out: any[] = [];
      if (a.where === 'instructions') {
        const p = x.program, fns = an.list.filter((g) => !g.isImport);
        let scanned = 0;
        for (const g of fns) {
          if (c.signal.aborted) break;
          if (++scanned % 200 === 0) c.progress(scanned, fns.length, an.display(g));
          for (const b of g.blocks) for (const l of disassemble(p, an, b.start, { end: b.end })) {
            const line = l.note ? `${l.text}   ; ${l.note}` : l.text;
            if (!f.test(line)) continue;
            out.push({ adresse: p.fmt(l.addr), fonction: an.display(g), instruction: line.replace(/\s+/g, ' ').slice(0, 160) });
            if (out.length >= a.limit) return { data: out, limits: [`résultats limités à ${a.limit} (limit)`], next: ['disassemble', 'decompile'] };
          }
        }
        return { data: out.length ? out : 'aucune instruction correspondante', next: out.length ? ['disassemble', 'decompile'] : [] };
      }
      if (a.where === 'decompiled') {
        const res = await decompileMany(x, an.list.filter((g) => !g.isImport).slice(0, a.max_functions), c);
        for (const r of res) { if (!r.c) continue; for (const l of r.c.split('\n')) if (f.test(l)) { out.push({ fonction: an.display(r.f), adresse: x.program.fmt(r.f.addr), ligne: l.trim().slice(0, 160) }); if (out.length >= a.limit) return { data: out, limits: ['résultats limités'] }; } }
        return { data: out.length ? out : 'aucun résultat', limits: an.funcs.size > a.max_functions ? [`${a.max_functions} premières fonctions seulement`] : [] };
      }
      if (a.where === 'all' || a.where === 'names') for (const g of an.list) if (f.test(an.display(g))) out.push({ type: 'fonction', adresse: x.program.fmt(g.addr), nom: an.display(g) });
      if (a.where === 'all' || a.where === 'imports') for (const m of x.program.imports) if (f.test(m.name)) out.push({ type: 'import', adresse: m.addr ? x.program.fmt(m.addr) : '', nom: `${m.lib}!${m.name}` });
      if (a.where === 'all' || a.where === 'strings') for (const s of x.strings.list) if (f.test(s.text)) out.push({ type: 'chaîne', adresse: x.program.fmt(s.addr), nom: s.text.slice(0, 120) });
      return { data: out.length ? out.slice(0, a.limit) : 'aucun résultat', limits: out.length > a.limit ? [`${out.length} résultats au total`] : [] };
    },
  },
  {
    name: 'annotate', group: 'types', title: 'Annoter', core: true, desc: 'Renomme, commente, type ou prototypes : persistant, réappliqué à la décompilation. undo annule.', input: { target: TARGET, at: t.str('adresse ou fonction'), name: t.str('nouveau nom (vide = retirer)'), comment: t.str('commentaire (vide = retirer)'), prototype: t.str('ex. « int connecter(char *hote, ushort port); »'), type: t.str('type C d’une donnée, ex. « struct config * »'), var: t.str('variable locale à modifier'), var_name: t.str('nouveau nom de la variable'), var_type: t.str('nouveau type de la variable'), noreturn: t.bool('la fonction ne revient pas'), bookmark: t.str('signet'), undo: t.int('annule les n dernières annotations'), batch: t.arr(t.obj({ at: t.req('adresse'), name: t.str('nom'), comment: t.str('commentaire') }, ''), 'plusieurs annotations d’un coup') },
    run: (a, c) => {
      const x = c.target(), db = c.session.db, done: string[] = [];
      if (a.undo) { const r = db.undo(x.sha256, a.undo), names = r.map((q) => `${q.kind} ${x.program.fmt(q.addr)} ${q.key}`); if (r.some((q) => ['name', 'type', 'function'].includes(q.kind))) x.trim(); else x.invalidate(); return { data: { annulees: names }, noEvidence: true }; }
      const one = (q: any) => {
        if (!q.at) throw new InputError('« at » est obligatoire.');
        const ad = x.addr(q.at);
        if (q.name !== undefined) { if (q.name && !/^[\w$.@?~:<>,()\- *&[\]]{1,200}$/.test(q.name)) throw new InputError(`Nom invalide : ${q.name}`); x.rename(ad, q.name || null); done.push(`${x.program.fmt(ad)} → ${q.name || '(nom retiré)'}`); }
        if (q.comment !== undefined) { db.setNote(x.sha256, 'comment', ad, '', q.comment || null); done.push(`commentaire ${x.program.fmt(ad)}`); }
        return ad;
      };
      for (const q of a.batch ?? []) one(q);
      if (a.at) {
        const ad = one(a);
        if (a.prototype !== undefined) { if (a.prototype) x.program.types.parseProto(a.prototype); db.setNote(x.sha256, 'proto', ad, '', a.prototype || null); done.push(`prototype ${x.program.fmt(ad)}`); }
        if (a.type !== undefined) { if (a.type) x.program.types.parseType(a.type); db.setNote(x.sha256, 'dtype', ad, '', a.type || null); done.push(`type ${x.program.fmt(ad)}`); }
        if (a.noreturn !== undefined) { db.setNote(x.sha256, 'noreturn', ad, '', a.noreturn ? '1' : null); done.push('sans retour'); }
        if (a.bookmark !== undefined) { db.setNote(x.sha256, 'bookmark', ad, '', a.bookmark || null); done.push('signet'); }
        if (a.var) { db.setNote(x.sha256, 'var', ad, a.var, a.var_name || a.var_type ? JSON.stringify({ newName: a.var_name, type: a.var_type }) : null); done.push(`variable ${a.var}`); }
      }
      if (!done.length) return { data: db.notes(x.sha256).map((n) => ({ genre: n.kind, adresse: x.isNative ? x.program.fmt(n.addr) : n.addr, cle: n.key, valeur: n.value })), noEvidence: true };
      x.invalidate();
      return { data: done, noEvidence: true };
    },
  },
  {
    name: 'types', group: 'types', title: 'Types C', core: true, desc: 'Définit des types C (struct, enum, typedef), les affiche, ou cherche une API/constante (20 000 fonctions Win32 + libc).', input: { target: TARGET, define: t.str('déclarations C'), show: t.str('type ou fonction à afficher'), search: t.str('regex sur les API connues'), constant: t.str('valeur d’un code WM_/ERROR_/STATUS_/HRESULT à nommer') },
    run: (a, c) => {
      if (a.search) return { data: searchApis(a.search) };
      if (a.constant) { const v = Number(a.constant); return { data: (['WM', 'ERROR', 'STATUS', 'HRESULT', 'IOCTL', 'FSCTL'] as const).map((g) => ({ groupe: g, nom: constantName(g, v) ?? '' })).filter((q) => q.nom) }; }
      const x = c.target(), db = x.program.types;
      if (a.define) { const names = db.parse(a.define); for (const n of names) c.session.db.setNote(x.sha256, 'type', 0, n, a.define); x.invalidate(); return { data: names.map((n) => { const s = db.structs.get(n); return s ? db.fmtStruct(s) : db.enums.has(n) ? db.fmtEnum(db.enums.get(n)!) : n; }) }; }
      if (a.show) { const s = (db.get(a.show), db.structs.get(a.show)), e = db.enums.get(a.show), f = db.func(a.show); return { text: s ? db.fmtStruct(s) : e ? db.fmtEnum(e) : f ? db.fmt(f, a.show) : apiDecl(a.show) ?? typeDecl(a.show) ?? `type inconnu : ${a.show}` }; }
      return { data: { definis: c.session.db.notes(x.sha256, 'type').map((n) => n.key) } };
    },
  },
  { name: 'hardening', group: 'security', title: 'Protections', core: true, desc: 'Protections compilées dans un binaire : ASLR/PIE, DEP/NX, RELRO, CFG, CET, canari, signature.', input: { target: TARGET }, run: (_a, c) => ({ data: hardening(c.target()) }) },
  { name: 'languages', group: 'session', title: 'Processeurs', desc: 'Processeurs (langages SLEIGH) pris en charge, pour ouvrir un binaire brut.', input: { filter: t.str('regex') }, run: (a) => { const f = rx(a.filter); return { data: [...languages().values()].filter((l) => !f || f.test(l.id + l.description)).map((l) => ({ id: l.id, description: l.description, compilateurs: l.compilers.map((k) => k.id) })) }; } },
  { name: 'demangle', group: 'data', title: 'Démangler', desc: 'Démangle des noms C++ (Itanium/MSVC), Rust, D, Swift.', input: { names: t.strs('noms', { req: true }) }, run: (a) => ({ data: a.names.map((n: string) => ({ nom: n, lisible: demangle(n) ?? n })) }) },
];
