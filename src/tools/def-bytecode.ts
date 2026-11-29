// Codes intermédiaires : bitcode LLVM, Flash SWF (ActionScript).
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET } from './def-session.ts';
import { findBitcode, LlvmModule, type LFunc } from '../managed/llvmbc.ts';
import { demangle } from '../native/demangle.ts';
import { Abc, Swf, avm1 } from '../managed/swf.ts';
import { writeNew } from '../util/write.ts';

const PAGE = { offset: t.int('décalage', { def: 0, min: 0 }), limit: t.int('nombre', { def: 100, min: 1, max: 200_000 }) };
const page = (l: any[], a: any) => ({ data: l.slice(a.offset ?? 0, (a.offset ?? 0) + (a.limit ?? 100)), limits: l.length > (a.offset ?? 0) + (a.limit ?? 100) ? [`${l.length} éléments au total (offset/limit)`] : [] });
const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Expression régulière invalide : ${s}`); } };
const dem = (s: string): string => { try { return demangle(s) ?? ''; } catch { return ''; } };

interface Mod { name: string; mod: LlvmModule }
function modules(x: Target): Mod[] {
  return x.slot('llvm', () => {
    const l = findBitcode(x.data), out: Mod[] = [];
    if (!l.length) throw new InputError(`Aucun bitcode LLVM dans « ${x.name} ».`);
    let err = '';
    for (const m of l) { try { out.push({ name: m.name, mod: new LlvmModule(m.data) }); } catch (e: any) { err = e.message; } }
    if (!out.length) throw new InputError(`Bitcode illisible : ${err}`);
    return out;
  });
}

function swf(x: Target): { swf: Swf | null; abcs: { name: string; abc: Abc }[] } {
  return x.slot('swf', () => {
    try {
      if (/^[FCZ]WS/.test(x.data.toString('latin1', 0, 3))) { const s = new Swf(x.data); return { swf: s, abcs: s.abcs() }; }
      return { swf: null, abcs: [{ name: x.name, abc: new Abc(x.data) }] };
    } catch (e: any) { throw new InputError(`« ${x.name} » n’est pas un SWF ou un ABC lisible : ${e.message}`); }
  });
}
export const bytecodeTools: Tool[] = [
  {
    name: 'swf', group: 'managed', title: 'Flash SWF', desc: 'Flash SWF ou bytecode ABC : balises, symboles, classes ActionScript 3 décompilées, désassemblage, actions ActionScript 1/2, chaînes ; unpack en extrait images, sons et données.',
    input: { target: TARGET, view: t.oneOf(['overview', 'tags', 'classes', 'class', 'disassemble', 'actions', 'strings', 'search', 'export'] as const, 'vue', { def: 'overview' }), name: t.str('classe'), filter: t.str('regex'), out: t.str('dossier (export)'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), s = swf(x), f = rx(a.filter), all = s.abcs.flatMap((q) => q.abc.classes.map((k) => ({ abc: q.abc, k })));
      const find = () => { if (!a.name) throw new InputError('Indiquez name.'); const h = all.find((q) => q.k.name === a.name) ?? all.find((q) => q.k.name.endsWith('.' + a.name)) ?? all.find((q) => q.k.name.toLowerCase().includes(a.name!.toLowerCase())); if (!h) throw new InputError(`Classe introuvable : ${a.name}`); return h; };
      switch (a.view) {
        case 'tags': return page((s.swf?.tags ?? []).filter((q) => !f || f.test(q.name)).map((q) => ({ position: '0x' + q.off.toString(16), balise: q.name, identifiant: q.id ?? '', taille: q.size })), a);
        case 'classes': return page(all.filter((q) => !f || f.test(q.k.name)).map((q) => ({ classe: q.k.name, parent: q.k.base, interfaces: q.k.iface.join(', '), membres: q.k.traits.length + q.k.statics.length })), a);
        case 'class': { const h = find(); return { text: h.abc.classSource(h.k) }; }
        case 'disassemble': { const h = find(), l = [...h.k.statics, ...h.k.traits].filter((q) => q.kind >= 1 && q.kind <= 3); return { text: [`// constructeur\n${h.abc.dis(h.abc.methods[h.k.init])}`, ...l.map((q) => `// ${h.abc.mn(q.name, false)}\n${h.abc.dis(h.abc.methods[q.b])}`)].join('\n\n') }; }
        case 'actions': return { text: (s.swf?.tags ?? []).filter((q) => q.code === 12 || q.code === 59).map((q) => `// ${q.name} à 0x${q.off.toString(16)}\n${avm1(q.code === 59 ? q.data.subarray(2) : q.data)}`).join('\n\n') || 'Aucune action ActionScript 1/2.' };
        case 'strings': return page([...new Set(s.abcs.flatMap((q) => q.abc.strs))].filter((q) => q && (!f || f.test(q))).map((texte) => ({ texte: texte.slice(0, 400) })), a);
        case 'search': { if (!f) throw new InputError('Indiquez filter.'); const out: any[] = []; for (const q of all) { if (out.length > 3000 || c.signal.aborted) break; q.abc.classSource(q.k).split('\n').forEach((l, i) => { if (f.test(l)) out.push({ classe: q.k.name, ligne: i + 1, texte: l.trim().slice(0, 240) }); }); } return page(out, a); }
        case 'export': { if (!a.out) throw new InputError('Indiquez out.'); c.session.need('write', 'l’export'); const d = c.session.path(a.out); if (existsSync(d)) throw new InputError(`« ${d} » existe déjà.`); for (const q of all) { const p = join(d, ...q.k.name.split('.').map((z) => z.replace(/[^\w$-]/g, '_'))) + '.as'; mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, q.abc.classSource(q.k)); } return { data: { dossier: d, classes: all.length } }; }
      }
      return { data: s.swf ? s.swf.overview() : { format: 'ABC ' + s.abcs[0].abc.version, classes: all.length, methodes: s.abcs[0].abc.methods.length }, next: ['swf view=classes', 'swf view=class name=…', 'unpack'] };
    },
  },
  {
    name: 'llvm', group: 'managed', title: 'Bitcode LLVM', desc: 'Bitcode LLVM (.bc, section .llvmbc d’un objet ou d’une rlib Rust, DXIL, Metal AIR) : modules, fonctions avec fichier:ligne, code intermédiaire lisible, globales, types, métadonnées.',
    input: { target: TARGET, view: t.oneOf(['overview', 'modules', 'functions', 'function', 'globals', 'types', 'search', 'export'] as const, 'vue', { def: 'overview' }), name: t.str('fonction (nom, nom démanglé ou fin de nom)'), module: t.str('module, si le fichier en contient plusieurs'), filter: t.str('regex'), out: t.str('fichier .ll (export)'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), all = modules(x), f = rx(a.filter), sel = a.module ? all.filter((m) => m.name === a.module || m.mod.source === a.module) : all;
      if (!sel.length) throw new InputError(`Module inconnu : ${a.module} (voir view=modules).`);
      const funcs = function* (): Generator<{ m: Mod; f: LFunc }> { for (const m of sel) for (const q of m.mod.funcs) yield { m, f: q }; };
      switch (a.view) {
        case 'modules': return page(all.map((m) => ({ module: m.name, source: m.mod.source, cible: m.mod.triple, fonctions: m.mod.funcs.filter((q) => !q.proto).length, globales: m.mod.globals.length, producteur: m.mod.ident })), a);
        case 'functions': return page([...funcs()].filter(({ f: q }) => !q.proto && (!f || f.test(q.name) || f.test(dem(q.name)))).map(({ m, f: q }) => ({ nom: q.name, ...(dem(q.name) && dem(q.name) !== q.name ? { demangle: dem(q.name) } : {}), signature: `${q.ret} (${q.params.join(', ')})`, source: q.line ?? '', lien: q.linkage.trim(), ...(all.length > 1 ? { module: m.name } : {}) })), a);
        case 'function': {
          if (!a.name) throw new InputError('Indiquez name.');
          const l = [...funcs()], hit = l.filter(({ f: q }) => q.name === a.name), part = hit.length ? hit : l.filter(({ f: q }) => { const d = dem(q.name); return d === a.name || d.endsWith('::' + a.name) || q.name.endsWith(a.name!); }), best = part.filter(({ f: q }) => !q.proto);
          const go = best.length ? best : part;
          if (!go.length) throw new InputError(`Fonction introuvable : ${a.name}`);
          return { text: go.slice(0, 6).map(({ m, f: q }) => `${dem(q.name) && dem(q.name) !== q.name ? `; ${dem(q.name)}\n` : ''}${m.mod.func(q)}`).join('\n\n'), limits: go.length > 6 ? [`${go.length} fonctions correspondent, 6 affichées`] : [] };
        }
        case 'globals': return page(sel.flatMap((m) => m.mod.globals.filter((g) => !f || f.test(g.name)).map((g) => ({ nom: g.name, genre: g.decl ? 'externe' : g.konst ? 'constante' : 'variable', valeur: m.mod.globalText(g).replace(/^[^=]+= /, '').slice(0, 300) }))), a);
        case 'types': return page(sel.flatMap((m) => m.mod.structs()).filter((s) => !f || f.test(s)).map((s) => ({ type: s })), a);
        case 'search': { if (!f) throw new InputError('Indiquez filter.'); const out: any[] = []; for (const { m, f: q } of funcs()) { if (q.proto) continue; if (out.length > 2000 || c.signal.aborted) break; m.mod.func(q).split('\n').forEach((l, i) => { if (i && f.test(l)) out.push({ fonction: dem(q.name) || q.name, ligne: i, texte: l.trim().slice(0, 240) }); }); } return page(out, a); }
        case 'export': { if (!a.out) throw new InputError('Indiquez out.'); c.session.need('write', 'l’export'); const o = c.session.path(a.out); if (existsSync(o)) throw new InputError(`« ${o} » existe déjà.`); if (sel.length === 1) { mkdirSync(dirname(o), { recursive: true }); writeNew(o, sel[0].mod.text(1e9)); } else { mkdirSync(o, { recursive: true }); for (const m of sel) writeFileSync(join(o, `${m.name.replace(/[^\w.-]/g, '_')}.ll`), m.mod.text(1e9)); } return { data: { ecrit: o, modules: sel.length, fonctions: [...funcs()].length } }; }
      }
      if (sel.length === 1) return { data: { ...(sel[0].name !== 'module' ? { trouve: sel[0].name } : {}), ...sel[0].mod.overview() }, next: ['llvm view=functions', 'llvm view=function name=…'] };
      return { data: { modules: sel.length, fonctions: sel.reduce((s, m) => s + m.mod.funcs.filter((q) => !q.proto).length, 0), premier: sel[0].mod.overview() }, next: ['llvm view=modules', 'llvm view=functions'] };
    },
  },
];
