// Intermediate code: LLVM bitcode, Flash SWF (ActionScript).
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
import { cutText, plural } from '../util/cut.ts';

const PAGE = { offset: t.int('offset', { def: 0, min: 0 }), limit: t.int('count', { def: 100, min: 1, max: 200_000 }) };
const page = (l: any[], a: any) => ({ data: l.slice(a.offset ?? 0, (a.offset ?? 0) + (a.limit ?? 100)), limits: l.length > (a.offset ?? 0) + (a.limit ?? 100) ? [`${plural(l.length, 'item')} in all (offset/limit)`] : [] });
const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };
const dem = (s: string): string => { try { return demangle(s) ?? ''; } catch { return ''; } };

interface Mod { name: string; mod: LlvmModule }
function modules(x: Target): Mod[] {
  return x.slot('llvm', () => {
    const l = findBitcode(x.data), out: Mod[] = [];
    if (!l.length) throw new InputError(`No LLVM bitcode in “${x.name}”.`);
    let err = '';
    for (const m of l) { try { out.push({ name: m.name, mod: new LlvmModule(m.data) }); } catch (e: any) { err = e.message; } }
    if (!out.length) throw new InputError(`Unreadable bitcode: ${err}`);
    return out;
  });
}

function swf(x: Target): { swf: Swf | null; abcs: { name: string; abc: Abc }[] } {
  return x.slot('swf', () => {
    try {
      if (/^[FCZ]WS/.test(x.data.toString('latin1', 0, 3))) { const s = new Swf(x.data); return { swf: s, abcs: s.abcs() }; }
      return { swf: null, abcs: [{ name: x.name, abc: new Abc(x.data) }] };
    } catch (e: any) { throw new InputError(`“${x.name}” is not a readable SWF or ABC: ${e.message}`); }
  });
}
export const bytecodeTools: Tool[] = [
  {
    name: 'swf', group: 'managed', title: 'Flash SWF', desc: 'Flash SWF or ABC bytecode: tags, symbols, decompiled ActionScript 3 classes, disassembly, ActionScript 1/2 actions, strings; unpack extracts its images, sounds and data.',
    input: { target: TARGET, view: t.oneOf(['overview', 'tags', 'classes', 'class', 'disassemble', 'actions', 'strings', 'search', 'export'] as const, 'view', { def: 'overview' }), name: t.str('class'), filter: t.str('regex'), out: t.str('folder (export)'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), s = swf(x), f = rx(a.filter), all = s.abcs.flatMap((q) => q.abc.classes.map((k) => ({ abc: q.abc, k })));
      const find = () => { if (!a.name) throw new InputError('Give name.'); const h = all.find((q) => q.k.name === a.name) ?? all.find((q) => q.k.name.endsWith('.' + a.name)) ?? all.find((q) => q.k.name.toLowerCase().includes(a.name!.toLowerCase())); if (!h) throw new InputError(`Class not found: ${a.name}`); return h; };
      switch (a.view) {
        case 'tags': return page((s.swf?.tags ?? []).filter((q) => !f || f.test(q.name)).map((q) => ({ position: '0x' + q.off.toString(16), tag: q.name, identifier: q.id ?? '', size: q.size })), a);
        case 'classes': return page(all.filter((q) => !f || f.test(q.k.name)).map((q) => ({ class: q.k.name, parent: q.k.base, interfaces: q.k.iface.join(', '), members: q.k.traits.length + q.k.statics.length })), a);
        case 'class': { const h = find(); return { text: h.abc.classSource(h.k) }; }
        case 'disassemble': { const h = find(), l = [...h.k.statics, ...h.k.traits].filter((q) => q.kind >= 1 && q.kind <= 3); return { text: [`// constructor\n${h.abc.dis(h.abc.methods[h.k.init])}`, ...l.map((q) => `// ${h.abc.mn(q.name, false)}\n${h.abc.dis(h.abc.methods[q.b])}`)].join('\n\n') }; }
        case 'actions': return { text: (s.swf?.tags ?? []).filter((q) => q.code === 12 || q.code === 59).map((q) => `// ${q.name} at 0x${q.off.toString(16)}\n${avm1(q.code === 59 ? q.data.subarray(2) : q.data)}`).join('\n\n') || 'No ActionScript 1/2 action.' };
        case 'strings': return page([...new Set(s.abcs.flatMap((q) => q.abc.strs))].filter((q) => q && (!f || f.test(q))).map((text) => ({ text: text.slice(0, 400) })), a);
        case 'search': { if (!f) throw new InputError('Give filter.'); const out: any[] = []; for (const q of all) { if (out.length > 3000 || c.signal.aborted) break; q.abc.classSource(q.k).split('\n').forEach((l, i) => { if (f.test(l)) out.push({ class: q.k.name, line: i + 1, text: l.trim().slice(0, 240) }); }); } return page(out, a); }
        case 'export': { if (!a.out) throw new InputError('Give out.'); c.session.need('write', 'the export'); const d = c.session.path(a.out); if (existsSync(d)) throw new InputError(`“${d}” already exists.`); for (const q of all) { const p = join(d, ...q.k.name.split('.').map((z) => z.replace(/[^\w$-]/g, '_'))) + '.as'; mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, q.abc.classSource(q.k)); } return { data: { folder: d, classes: all.length } }; }
      }
      return { data: s.swf ? s.swf.overview() : { format: 'ABC ' + s.abcs[0].abc.version, classes: all.length, methods: s.abcs[0].abc.methods.length }, next: ['swf view=classes', 'swf view=class name=…', 'unpack'] };
    },
  },
  {
    name: 'llvm', group: 'managed', title: 'LLVM bitcode', desc: 'LLVM bitcode (.bc, .llvmbc section of an object or of a Rust rlib, DXIL, Metal AIR): modules, functions with file:line, readable intermediate code, globals, types, metadata.',
    input: { target: TARGET, view: t.oneOf(['overview', 'modules', 'functions', 'function', 'globals', 'types', 'search', 'export'] as const, 'view', { def: 'overview' }), name: t.str('function (name, demangled name or end of name)'), module: t.str('module, if the file contains several'), filter: t.str('regex'), out: t.str('.ll file (export)'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), all = modules(x), f = rx(a.filter), sel = a.module ? all.filter((m) => m.name === a.module || m.mod.source === a.module) : all;
      if (!sel.length) throw new InputError(`Unknown module: ${a.module} (see view=modules).`);
      const funcs = function* (): Generator<{ m: Mod; f: LFunc }> { for (const m of sel) for (const q of m.mod.funcs) yield { m, f: q }; };
      switch (a.view) {
        case 'modules': return page(all.map((m) => ({ module: m.name, source: m.mod.source, target: m.mod.triple, functions: m.mod.funcs.filter((q) => !q.proto).length, globals: m.mod.globals.length, producer: m.mod.ident })), a);
        case 'functions': return page([...funcs()].filter(({ f: q }) => !q.proto && (!f || f.test(q.name) || f.test(dem(q.name)))).map(({ m, f: q }) => ({ name: q.name, ...(dem(q.name) && dem(q.name) !== q.name ? { demangle: dem(q.name) } : {}), signature: `${q.ret} (${q.params.join(', ')})`, source: q.line ?? '', link: q.linkage.trim(), ...(all.length > 1 ? { module: m.name } : {}) })), a);
        case 'function': {
          if (!a.name) throw new InputError('Give name.');
          const l = [...funcs()], hit = l.filter(({ f: q }) => q.name === a.name), part = hit.length ? hit : l.filter(({ f: q }) => { const d = dem(q.name); return d === a.name || d.endsWith('::' + a.name) || q.name.endsWith(a.name!); }), best = part.filter(({ f: q }) => !q.proto);
          const go = best.length ? best : part;
          if (!go.length) throw new InputError(`Function not found: ${a.name}`);
          return { text: go.slice(0, 6).map(({ m, f: q }) => `${dem(q.name) && dem(q.name) !== q.name ? `; ${dem(q.name)}\n` : ''}${m.mod.func(q)}`).join('\n\n'), limits: go.length > 6 ? [`${plural(go.length, 'function')} match, 6 shown`] : [] };
        }
        case 'globals': return page(sel.flatMap((m) => m.mod.globals.filter((g) => !f || f.test(g.name)).map((g) => ({ name: g.name, kind: g.decl ? 'external' : g.konst ? 'constant' : 'variable', value: cutText(m.mod.globalText(g).replace(/^[^=]+= /, ''), 300) }))), a);
        case 'types': return page(sel.flatMap((m) => m.mod.structs()).filter((s) => !f || f.test(s)).map((s) => ({ type: s })), a);
        case 'search': { if (!f) throw new InputError('Give filter.'); const out: any[] = []; for (const { m, f: q } of funcs()) { if (q.proto) continue; if (out.length > 2000 || c.signal.aborted) break; m.mod.func(q).split('\n').forEach((l, i) => { if (i && f.test(l)) out.push({ function: dem(q.name) || q.name, line: i, text: l.trim().slice(0, 240) }); }); } return page(out, a); }
        case 'export': { if (!a.out) throw new InputError('Give out.'); c.session.need('write', 'the export'); const o = c.session.path(a.out); if (existsSync(o)) throw new InputError(`“${o}” already exists.`); if (sel.length === 1) { mkdirSync(dirname(o), { recursive: true }); writeNew(o, sel[0].mod.text(1e9)); } else { mkdirSync(o, { recursive: true }); for (const m of sel) writeFileSync(join(o, `${m.name.replace(/[^\w.-]/g, '_')}.ll`), m.mod.text(1e9)); } return { data: { written: o, modules: sel.length, functions: [...funcs()].length } }; }
      }
      if (sel.length === 1) return { data: { ...(sel[0].name !== 'module' ? { found: sel[0].name } : {}), ...sel[0].mod.overview() }, next: ['llvm view=functions', 'llvm view=function name=…'] };
      return { data: { modules: sel.length, functions: sel.reduce((s, m) => s + m.mod.funcs.filter((q) => !q.proto).length, 0), first: sel[0].mod.overview() }, next: ['llvm view=modules', 'llvm view=functions'] };
    },
  },
];
