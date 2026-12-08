// Symbols and native languages: debug information, Go, C++ / Objective-C / Swift classes.
import { existsSync, mkdirSync } from 'node:fs';
import { basename, join } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import { Ppdb } from '../managed/ppdb.ts';
import type { Ctx, Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import type { Target } from '../core/session.ts';
import { autoDebug, loadDebug, findPdb, findDwarf, type DebugInfo } from '../native/debuginfo.ts';
import { Pdb, isPdb } from '../native/pdb.ts';
import { Dwarf } from '../native/dwarf.ts';
import { GoTypes, goInfo, type GoInfo } from '../native/go.ts';
import { msvcClasses, itaniumClasses, swiftTypes, swiftText, type CppClass } from '../native/classes.ts';
import { subDir } from '../util/paths.ts';
import { writeIfAbsent } from '../util/write.ts';
import { cutList, cutText, plural } from '../util/cut.ts';

const PAGE = { offset: t.int('offset', { def: 0, min: 0 }), limit: t.int('count', { def: 100, min: 1, max: 200_000 }) };
const page = (l: any[], a: any) => ({ data: l.slice(a.offset, a.offset + a.limit), limits: l.length > a.offset + a.limit ? [`${plural(l.length, 'item')} in all (offset/limit)`] : [] });
const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };
const debug = (x: Target): DebugInfo => autoDebug(x, x.program);
const pdbOf = (x: Target): Pdb => { if (isPdb(x.data)) return x.slot('pdbself', () => { try { return new Pdb(x.data); } catch (e: any) { throw new InputError(e.message); } }); const d = debug(x); if (!d.pdb) throw new InputError('No PDB attached (symbols action=load path=… or action=fetch).'); return d.pdb; };
const dwarfOf = (x: Target): Dwarf => { const d = debug(x); const w = d.dwarf ?? (d.dwarf = Dwarf.open(x.program) ?? undefined); if (!w) throw new InputError('No DWARF information in this target (symbols action=load path=… for a separate file).'); return w.scan(); };
const goOf = (x: Target): GoInfo => { const g = debug(x).go ?? goInfo(x.program); if (!g) throw new InputError('This binary does not seem to be written in Go.'); return g; };

async function fetchPdb(c: Ctx, x: Target): Promise<string> {
  const cv = x.program.pe?.pdb;
  if (!cv) throw new InputError('This PE references no PDB.');
  c.session.need('network', 'the symbol download');
  const name = basename(cv.path.replace(/\\/g, '/'));
  if (!/^[\w.+ -]+$/.test(name)) throw new InputError(`Unexpected PDB name: ${name}`);
  const id = cv.guid.replace(/-/g, '') + cv.age.toString(16).toUpperCase(), dir = subDir('symbols', name.replace(/[^\w.-]/g, '_'), id), out = join(dir, name);
  if (existsSync(out)) return out;
  const servers = (process.env.REVELIX_SYMBOL_SERVERS ?? 'https://msdl.microsoft.com/download/symbols').split(';');
  for (const s of servers) {
    c.progress(0, 1, `symbols: ${new URL(s).host}`);
    const r = await fetch(`${s.replace(/\/$/, '')}/${encodeURIComponent(name)}/${id}/${encodeURIComponent(name)}`, { signal: c.signal, redirect: 'follow' });
    if (!r.ok) continue;
    const b = Buffer.from(await r.arrayBuffer());
    if (!isPdb(b)) continue;
    mkdirSync(dir, { recursive: true });
    writeIfAbsent(out, b);
    return out;
  }
  throw new InputError(`Symbols not found on ${servers.join(', ')} for ${name} ${id}.`);
}
const classes = (x: Target): CppClass[] => x.slot('cppclasses', () => { const p = x.program; x.analysis; return p.pe && !p.symsAt.size ? msvcClasses(p) : p.pe ? [...msvcClasses(p), ...itaniumClasses(p)] : itaniumClasses(p); });

export const symbolTools: Tool[] = [
  {
    name: 'symbols', group: 'types', title: 'Debug symbols', core: true, desc: 'Attached debug information (PDB, DWARF, dSYM, Go, mini-symbols); load loads a separate file (PDB, .debug, DWARF, or MSVC, IDA, GNU ld, lld, ld64 map file), fetch downloads the PDB (network permission). Names, types and prototypes then feed the decompiler.',
    input: { target: TARGET, action: t.oneOf(['status', 'load', 'fetch'] as const, 'action', { def: 'status' }), path: t.str('PDB, .debug, DWARF or .map file (load)') },
    run: async (a, c) => {
      const x = c.target(), d = debug(x), done: string[] = [];
      if (a.action === 'load') { if (!a.path) throw new InputError('Give path.'); try { done.push(loadDebug(x, c.session.path(a.path), d)); } catch (e: any) { throw new InputError(`Loading failed: ${e.message}`); } x.reanalyze(); }
      if (a.action === 'fetch') { const f = await fetchPdb(c, x); done.push(loadDebug(x, f, d)); x.reanalyze(); }
      const p = x.program;
      return { data: { expected_pdb: p.pe?.pdb ? `${p.pe.pdb.path} {${p.pe.pdb.guid}} age ${p.pe.pdb.age}` : undefined, pdb: d.pdbPath ?? (p.pe ? findPdb(x) ?? 'not found' : undefined), dwarf: d.dwarfPath ?? (p.pe ? undefined : findDwarf(x) ?? 'absent'), units: d.dwarf?.cus.length, go: d.go?.version, minidebuginfo_symbols: d.mini, symbols: p.symsAt.size, named_functions: x.analyzed ? x.analysis.list.filter((f) => !/^(sub|thunk_sub)_/.test(f.name)).length : undefined, build_id: p.elf?.buildId, uuid: p.macho?.uuid, notes: [...x.notes, ...d.notes, ...done] } };
    },
  },
  {
    name: 'pdb', group: 'types', title: 'PDB', desc: 'Content of a Windows PDB (.pdb target, or PDB attached to a PE): functions with prototypes and variables, types, modules, source lines; .NET portable PDB: documents, methods, variables, lines, embedded sources.',
    input: { target: TARGET, view: t.oneOf(['overview', 'functions', 'function', 'data', 'types', 'type', 'modules', 'lines'] as const, 'view', { def: 'overview' }), name: t.str('function, type or module'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => {
      if (c.target().data.length > 4 && c.target().data.readUInt32LE(0) === 0x424a5342) {
        const x = c.target(), g: Ppdb = x.slot('ppdb', () => new Ppdb(x.data)), f2 = rx(a.filter), row = (m: number) => { const p = g.points(m).filter((z) => z.line !== 0xfeefee); return { token: '0x' + (0x06000000 + m).toString(16), source: p.length ? `${g.docs[p[0].doc - 1]?.name ?? '?'}:${p[0].line}-${p[p.length - 1].endLine}` : '', variables: [...g.localNames(m)].map(([i, n]) => `[${i}] ${n}`).join(', ') }; };
        if (a.view === 'functions') return page(Array.from({ length: g.methods }, (_, i) => row(i + 1)).filter((r) => !f2 || f2.test(r.source + r.variables)), a);
        if (a.view === 'function' || a.view === 'lines') { const m = Number(String(a.name ?? '').replace(/^0x0?6/i, '0x')) & 0xffffff; if (!m) throw new InputError('name: method token (0x0600…).'); return { data: { ...row(m), sequence_points: g.points(m).map((q) => ({ il: 'IL_' + q.il.toString(16).padStart(4, '0'), document: g.docs[q.doc - 1]?.name, line: q.line === 0xfeefee ? '(hidden)' : `${q.line}:${q.col}-${q.endLine}:${q.endCol}` })), scopes: g.scopes(m).map((s) => ({ start: s.start, length: s.length, variables: s.vars.map((v) => `[${v.index}] ${v.name}`).join(', '), constants: s.consts.join(', ') })) } }; }
        if (a.view === 'modules') { if (a.name) { const d = g.docs.find((z) => z.name.toLowerCase().endsWith(a.name!.toLowerCase())); if (d?.source) return { text: d.source() }; throw new InputError('Source not embedded in this PDB.'); } return page(g.docs.filter((d) => !f2 || f2.test(d.name)).map((d) => ({ document: d.name, language: d.language, embedded: d.source ? 'yes' : 'no', hash: d.hash })), a); }
        return { data: g.overview(), next: ['pdb view=functions', 'pdb view=modules'] };
      }
      const q = pdbOf(c.target()), f = rx(a.filter), H = (n: number) => '0x' + n.toString(16);
      switch (a.view) {
        case 'functions': return page(q.funcs.filter((x) => !f || f.test(x.name)).map((x) => ({ rva: H(x.rva), size: x.size, name: x.name, module: basename(x.module) })), a);
        case 'function': { const l = q.funcs.filter((x) => x.name === a.name || x.name.endsWith('::' + a.name)); if (!l.length) throw new InputError(`Function not found: ${a.name}`); return { text: l.slice(0, 8).map((x) => `${x.global ? '' : 'static '}${q.proc(x.type, x.name)}; // rva ${H(x.rva)}, ${plural(x.size, 'byte')}, ${x.module}\n${(x.locals ?? []).map((v) => `    ${v.type} ${v.name}; // ${v.where}`).join('\n')}`).join('\n\n'), limits: l.length > 8 ? [`${plural(l.length, 'function')} match: the first 8 are shown`] : [] }; }
        case 'data': return page(q.data.filter((x) => !f || f.test(x.name)).map((x) => ({ rva: H(x.rva), name: x.name, type: q.typeName(x.type) })), a);
        case 'types': return page(q.types(f ?? undefined).map((x) => ({ kind: x.kind, name: x.name, size: x.size })), a);
        case 'type': { const id = q.find(a.name ?? ''); if (id === undefined) throw new InputError(`Type not found: ${a.name}`); return { text: q.typeText(id) }; }
        case 'modules': return page(q.modules.filter((m) => !f || f.test(m.name)).map((m, i) => ({ n: i, module: m.name, object: m.obj === m.name ? '' : m.obj, symbol_bytes: m.symSize })), a);
        case 'lines': { const i = /^\d+$/.test(a.name ?? '') ? Number(a.name) : q.modules.findIndex((m) => m.name.toLowerCase().includes((a.name ?? '').toLowerCase())); if (i < 0) throw new InputError('Module not found.'); return page(q.lines(i).filter((l) => !f || f.test(l.file)).map((l) => ({ rva: H(l.rva), line: `${l.file}:${l.line}` })), a); }
      }
      return { data: { guid: q.guid, age: q.age, machine: H(q.machine), sections: q.sections.map((s) => s.name), modules: q.modules.length, functions: q.funcs.length, data: q.data.length, publics: q.publics.length, types: q.typeCount, named_types: q.types().length, warnings: q.warnings }, next: ['pdb view=types', 'pdb view=functions'] };
    },
  },
  {
    name: 'dwarf', group: 'types', title: 'DWARF', desc: 'DWARF 2 to 5 information: units, functions with prototypes, types, global variables, source lines, address → file:line.',
    input: { target: TARGET, view: t.oneOf(['overview', 'units', 'functions', 'types', 'type', 'variables', 'lines', 'address'] as const, 'view', { def: 'overview' }), name: t.str('type, unit or address'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), d = dwarfOf(x), p = x.program, f = rx(a.filter);
      switch (a.view) {
        case 'units': return page(d.cus.filter((u) => !f || f.test(u.name)).map((u, i) => ({ n: i, file: u.name, folder: u.dir, language: d.langName(u.lang), dwarf: u.version, producer: cutText(u.producer, 200), ...(u.dwo ? { dwo: u.dwo } : {}) })), a);
        case 'functions': return page(d.funcs.filter((g) => !f || f.test(g.name + ' ' + g.file)).map((g) => ({ address: p.fmt(g.addr), size: g.end - g.addr, prototype: d.funcText(g), source: g.file ? `${g.file}:${g.line}` : '' })), a);
        case 'types': return page(d.types(f ?? undefined).map((q) => ({ kind: q.kind, name: q.name, size: q.size })), a);
        case 'type': { const q = d.types().filter((z) => z.name === a.name || z.name.endsWith('::' + a.name)); if (!q.length) throw new InputError(`Type not found: ${a.name}`); return { text: q.slice(0, 6).map((z) => d.typeText(z.off)).join('\n\n'), limits: q.length > 6 ? [`${plural(q.length, 'type')} match: the first 6 are shown`] : [] }; }
        case 'variables': return page(d.vars.filter((v) => !f || f.test(v.name)).map((v) => ({ address: p.fmt(v.addr), name: v.name, type: d.typeName(d.get(v.die)?.type ?? -1) })), a);
        case 'lines': { const i = /^\d+$/.test(a.name ?? '') ? Number(a.name) : d.cus.findIndex((u) => u.name.includes(a.name ?? '')); if (i < 0) throw new InputError('Unit not found.'); return page(d.lines(i).filter((l) => !f || f.test(l.file)).map((l) => ({ address: p.fmt(l.addr), line: `${l.file}:${l.line}` })), a); }
        case 'address': { const at = x.addr(a.name ?? ''); let best: any; for (let i = 0; i < d.cus.length; i++) for (const l of d.lines(i)) if (l.addr <= at && (!best || l.addr >= best.addr)) best = l; const g = d.funcs.find((z) => at >= z.addr && at < z.end); return { data: { address: p.fmt(at), function: g ? d.funcText(g) : '', source: best ? `${best.file}:${best.line}` : '' } }; }
      }
      const langs = new Map<string, number>();
      for (const u of d.cus) langs.set(d.langName(u.lang), (langs.get(d.langName(u.lang)) ?? 0) + 1);
      return { data: { units: d.cus.length, ...(d.cus.some((u) => u.dwo) ? { dwo_skeleton_units: d.cus.filter((u) => u.dwo).length, dwo_files: cutList([...new Set(d.cus.map((u) => u.dwo).filter(Boolean))], 20) } : {}), languages: [...langs].map(([k, v]) => `${k} (${v})`), producers: cutList([...new Set(d.cus.map((u) => u.producer).filter(Boolean))], 20), functions: d.funcs.length, variables: d.vars.length, types: d.types().length, sections: d.sections, warnings: cutList(d.warnings, 20) } };
    },
  },
  {
    name: 'go', group: 'native', title: 'Go', desc: 'Go binary: version, modules and versions, build options, functions by package with file:line, types (structures, interfaces, methods), implementations.',
    input: { target: TARGET, view: t.oneOf(['overview', 'packages', 'functions', 'files', 'types', 'type', 'itabs'] as const, 'view', { def: 'overview' }), name: t.str('type'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), g = goOf(x), p = x.program, f = rx(a.filter), types = () => x.slot('gotypes', () => new GoTypes(p, g));
      switch (a.view) {
        case 'packages': { const m = new Map<string, { n: number; o: number }>(); for (const q of g.funcs) { const e = m.get(q.pkg) ?? { n: 0, o: 0 }; e.n++; e.o += q.end - q.addr; m.set(q.pkg, e); } return page([...m].filter(([k]) => !f || f.test(k)).sort((y, z) => z[1].o - y[1].o).map(([k, v]) => ({ package: k, functions: v.n, bytes: v.o })), a); }
        case 'functions': return page(g.funcs.filter((q) => !f || f.test(q.name + ' ' + q.file)).map((q) => ({ address: p.fmt(q.addr), size: q.end - q.addr, name: q.name, source: q.file ? `${q.file}:${q.line}` : '' })), a);
        case 'files': return page(g.files.filter((q) => !f || f.test(q)), a);
        case 'types': return page(types().list.filter((q) => !f || f.test(q.name)).map((q) => ({ address: p.fmt(q.addr), kind: q.kind, name: q.name, size: q.size, fields: q.fields?.length ?? '', methods: q.methods?.length ?? '' })), a);
        case 'type': { const l = types().list.filter((q) => q.name === a.name || q.name.endsWith('.' + a.name)); if (!l.length) throw new InputError(`Type not found: ${a.name}`); return { text: l.slice(0, 10).map((q) => types().text(q)).join('\n\n'), limits: l.length > 10 ? [`${plural(l.length, 'type')} match: the first 10 are shown`] : [] }; }
        case 'itabs': return page(types().itabs.filter((q) => !f || f.test(q.iface + ' ' + q.type)).map((q) => ({ interface: q.iface, type: q.type, methods: cutList(q.methods, 12) })), a);
      }
      const main = new Map<string, number>();
      for (const q of g.funcs) { const k = q.pkg.split('/').slice(0, 3).join('/'); main.set(k, (main.get(k) ?? 0) + 1); }
      return { data: { version: g.version, program: g.path, module: g.main, table: `pclntab ${g.tab}`, functions: g.funcs.length, files: g.files.length, types: types().list.length, implemented_interfaces: types().itabs.length, options: g.settings, dependencies: g.deps.map((d) => ({ module: d.path, version: d.version, replaces: d.replace ?? '' })), main_packages: [...main].sort((y, z) => z[1] - y[1]).slice(0, 25).map(([k, v]) => `${k} (${v})`) }, limits: types().warnings };
    },
  },
  {
    name: 'classes', group: 'types', title: 'Classes', core: true, desc: 'Classes recovered from native code: C++ (MSVC and Itanium RTTI: inheritance, virtual tables), Objective-C, Swift (fields, protocols). apply=true names the virtual methods.',
    input: { target: TARGET, view: t.oneOf(['list', 'class', 'hierarchy'] as const, 'view', { def: 'list' }), lang: t.oneOf(['all', 'cpp', 'objc', 'swift'] as const, 'language', { def: 'all' }), name: t.str('class'), filter: t.str('regex'), apply: t.bool('name the C++ virtual methods', { def: false }), ...PAGE },
    run: (a, c) => {
      const x = c.target(), p = x.program, an = x.analysis, f = rx(a.filter), cpp = a.lang === 'all' || a.lang === 'cpp' ? classes(x) : [], sw = p.macho || p.elf ? x.slot('swift', () => swiftTypes(p)) : { types: [], protocols: [] }, oc = p.macho?.objc.classes ?? [];
      const nm = (m: number) => (p.importAt.get(m)?.name ?? (m ? an.nameOf(m) : '(null)'));
      if (a.apply) { let n = 0; for (const k of cpp) for (const v of k.vtables) v.methods.forEach((m, i) => { const g = an.funcs.get(m); if (g && /^sub_/.test(g.name)) { const name = `${k.name.replace(/[^\w:<>,~ ]/g, '_')}::vf${i}${v.offset ? `_${v.offset.toString(16)}` : ''}`; g.name = name; p.addSym({ addr: m, name, kind: 'func', size: 0, source: 'rtti' }); n++; } }); x.invalidate(); return { data: { named_methods: n } }; }
      if (a.view === 'class') {
        if (!a.name) throw new InputError('Give name.');
        const k = cpp.find((q) => q.name === a.name) ?? cpp.find((q) => q.name.endsWith('::' + a.name)), o = oc.find((q) => q.name === a.name), s = sw.types.find((q) => q.name === a.name || q.name.endsWith('.' + a.name)), out: string[] = [];
        if (k) out.push(`class ${k.name}${k.bases.length ? ` : ${k.bases.map((b) => `${b.virtual ? 'virtual ' : ''}${b.name}${b.offset ? ` (+0x${b.offset.toString(16)})` : ''}`).join(', ')}` : ''} // typeinfo ${p.fmt(k.typeinfo)}\n${k.vtables.map((v) => `  virtual table ${p.fmt(v.addr)}${v.offset ? ` (subobject +0x${v.offset.toString(16)})` : ''}\n${v.methods.map((m, i) => `    [${i}] ${m ? p.fmt(m) : ''} ${nm(m)}`).join('\n')}`).join('\n')}`);
        if (o) out.push(`@interface ${o.name}${o.super ? ` : ${o.super}` : ''}${o.protocols.length ? ` <${o.protocols.join(', ')}>` : ''}\n${o.props.map((q: any) => `  @property ${q.name} ${q.attrs ?? ''}`).join('\n')}\n${(o.ivars ?? []).map((q: any) => `  ${q.type ?? ''} ${q.name};`).join('\n')}\n${o.methods.map((m: any) => `  ${m.class ? '+' : '-'} ${m.name}${m.imp ? ` // ${p.fmt(m.imp)}` : ''}`).join('\n')}`);
        if (s) out.push(swiftText(s));
        if (!out.length) throw new InputError(`Class not found: ${a.name}`);
        return { text: out.join('\n\n') };
      }
      if (a.view === 'hierarchy') { const kids = new Map<string, string[]>(); for (const k of cpp) for (const b of k.bases.slice(0, 1)) kids.set(b.name, [...(kids.get(b.name) ?? []), k.name]); for (const o of oc) if (o.super) kids.set(o.super, [...(kids.get(o.super) ?? []), o.name]); const all = new Set([...kids.values()].flat()), roots = [...kids.keys()].filter((k) => !all.has(k) && (!f || f.test(k))).sort(), lines: string[] = []; const w = (n: string, d: number) => { if (lines.length > 4000 || d > 20) return; lines.push('  '.repeat(d) + n); for (const q of (kids.get(n) ?? []).sort()) w(q, d + 1); }; for (const r of roots) w(r, 0); return { text: lines.slice(a.offset, a.offset + Math.max(a.limit, 400)).join('\n') || 'no hierarchy' }; }
      const l: any[] = [...cpp.map((k) => ({ language: `C++ ${k.abi}`, class: k.name, parents: k.bases.map((b) => b.name).slice(0, 3), tables: k.vtables.length, methods: k.vtables.reduce((n, v) => n + v.methods.length, 0) })), ...(a.lang === 'all' || a.lang === 'objc' ? oc.map((o) => ({ language: 'Objective-C', class: o.name + (o.category ? `(${o.category})` : ''), parents: o.super ? [o.super] : [], tables: '', methods: o.methods.length })) : []), ...(a.lang === 'all' || a.lang === 'swift' ? sw.types.map((s) => ({ language: `Swift ${s.kind}`, class: s.name, parents: [s.superclass, ...s.conforms].filter(Boolean).slice(0, 3), tables: '', methods: s.fields.length })) : [])].filter((q) => !f || f.test(q.class));
      const r = page(l, a);
      return { data: r.data.length ? r.data : 'no class (RTTI missing or disabled)', limits: [...r.limits, ...(sw.protocols.length ? [`${sw.protocols.length} Swift protocols`] : [])] };
    },
  },
];
