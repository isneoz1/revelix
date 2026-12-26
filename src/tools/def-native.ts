// Native code analysis tools.
import { t, InputError } from '../core/schema.ts';
import type { Tool, Ctx } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { hex } from '../util/bin.ts';
import { XK, XK_NAME, type Func, type Analysis } from '../native/analyze.ts';
import { disassemble, formatAsm, pcode, type AsmLine } from '../native/disasm.ts';
import { classify } from '../native/strings.ts';
import { stringsIn } from '../formats/strtables.ts';
import { newLeft, leftNotes } from '../archive/contents.ts';
import { isBox, ownStrings, piecesOf, MEDIA } from './inside.ts';
import { peCertificates, peVersion, peManifest, authentihash, peChecksum } from '../formats/pe.ts';
import { fatSlices, isFat } from '../formats/macho.ts';
import { peOverlay, machoFunctionStarts, peUnwindChains } from '../native/layout.ts';
import { searchApis, apiDecl, typeDecl, constantName } from '../native/apidb.ts';
import { languages } from '../engines/sleigh/languages.ts';
import { demangle } from '../native/demangle.ts';
import type { Target } from '../core/session.ts';
import { cutList, cutText, plural } from '../util/cut.ts';

const page = <T>(l: T[], a: any): { items: T[]; more: string[] } => { const off = a.offset ?? 0, lim = a.limit ?? 100; return { items: l.slice(off, off + lim), more: l.length > off + lim ? [`${plural(l.length, 'item')} in all, showing ${off}–${off + lim} (offset/limit)`] : [] }; };
const PAGE = { offset: t.int('offset', { def: 0, min: 0 }), limit: t.int('count', { def: 100, min: 1, max: 200_000 }) };
const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };

/** User comments (annotate, api_hashes apply…) placed first in each instruction's note. */
const withComments = (c: Ctx, x: Target, lines: AsmLine[]): AsmLine[] => { const m = new Map(c.session.db.notes(x.sha256, 'comment').map((n) => [n.addr, n.value])); return m.size ? lines.map((l) => (m.has(l.addr) ? { ...l, note: l.note ? `${m.get(l.addr)}; ${l.note}` : m.get(l.addr)! } : l)) : lines; };

/** Binary protections (defense). */
export function hardening(x: Target): any {
  const p = x.program;
  if (p.pe) {
    const d = p.pe, has = (f: string) => d.dllChars.includes(f), guard: string[] = d.loadConfig?.guard ?? [];
    return { format: 'PE', ASLR: has('DYNAMIC_BASE') && !d.chars.includes('RELOCS_STRIPPED'), '64-bit ASLR': d.is64 ? has('HIGH_ENTROPY_VA') : undefined, DEP: has('NX_COMPAT'), CFG: has('GUARD_CF') || guard.includes('CF_INSTRUMENTED'), XFG: guard.includes('XFG_ENABLED'), 'EH continuation': guard.includes('EH_CONTINUATION_TABLE_PRESENT'), 'CET (shadow stack)': d.debug.some((e) => e.flags?.includes('CET_COMPAT')), 'stack cookie': !!d.loadConfig && Number(d.loadConfig.securityCookie ?? 0) !== 0, SafeSEH: d.is64 ? undefined : Number(d.loadConfig?.seHandlerCount ?? 0) > 0 || has('NO_SEH'), 'forced integrity': has('FORCE_INTEGRITY'), AppContainer: has('APPCONTAINER'), signed: d.dirs[4].rva !== 0, 'W+X sections': d.sections.filter((s) => s.w && s.x).map((s) => s.name) };
  }
  if (p.elf) {
    const e = p.elf, dt = (n: string) => e.dynamic.find((d) => d.name === n)?.value ?? 0, gs = e.segments.find((s) => s.typeName === 'GNU_STACK'), names = new Set([...e.dynsyms, ...e.symbols].map((s) => s.name));
    const now = e.dynamic.some((d) => d.name === 'BIND_NOW') || !!(dt('FLAGS') & 8) || !!(dt('FLAGS_1') & 1), relro = e.segments.some((s) => s.typeName === 'GNU_RELRO');
    const props = e.notes.filter((n) => n.kind === 'PROPERTY').flatMap((n) => n.value);
    return { format: 'ELF', PIE: e.typeName === 'DYN' ? (e.interp || dt('FLAGS_1') & 0x08000000 ? true : 'shared library (position-independent code)') : e.typeName === 'REL' ? 'relocatable object' : false, NX: gs ? !(gs.flags & 1) : false, RELRO: relro ? (now ? 'complete' : 'partial') : 'no', 'stack canary': names.has('__stack_chk_fail') || names.has('__stack_chk_guard'), FORTIFY: [...names].filter((n) => /_chk$/.test(n) && n !== '__stack_chk_fail').length, RPATH: e.rpath, RUNPATH: e.runpath, CET: props.filter((x: string) => x === 'IBT' || x === 'SHSTK'), 'ARM BTI/PAC': props.filter((x: string) => x === 'BTI' || x === 'PAC'), symbols: e.stripped ? 'stripped' : 'present', 'W+X segments': e.segments.filter((s) => s.type === 1 && (s.flags & 3) === 3).length };
  }
  if (p.macho) {
    const m = p.macho, n = new Set(m.symbols.map((s) => s.name)), fl = (m.codeSign?.directories ?? []).flatMap((d: any) => d.flags);
    return { format: 'Mach-O', PIE: m.flags.includes('PIE') || (/DYLIB|BUNDLE|KEXT/i.test(m.fileType) ? 'library (position-independent code)' : false), 'executable stack': m.flags.includes('ALLOW_STACK_EXECUTION'), 'stack canary': n.has('___stack_chk_fail') || n.has('___stack_chk_guard'), ARC: n.has('_objc_release') || n.has('_objc_storeStrong'), signed: !!m.codeSign, 'hardened runtime': fl.some((x: string) => /RUNTIME/.test(x)), 'library validation': fl.includes('LIBRARY_VALIDATION'), encrypted: m.encrypted?.cryptid ? true : false, 'arm64e (PAC)': m.arch === 'arm64e', rpaths: m.rpaths };
  }
  return { note: 'Format without declared protections.' };
}

const VIEWS = ['overview', 'sections', 'imports', 'exports', 'symbols', 'relocations', 'resources', 'version', 'manifest', 'certificates', 'debug', 'rich', 'loadconfig', 'tls', 'dependencies', 'notes', 'dynamic', 'hardening', 'objc', 'codesign', 'slices', 'unwind', 'entropy', 'overlay', 'function_starts', 'data_in_code'] as const;
function inspect(x: Target, a: any): any {
  const p = x.program, f = rx(a.filter);
  const L = (l: any[]) => { const s = f ? l.filter((o) => f.test(Object.values(o).join(' '))) : l; const { items, more } = page(s, a); return { data: items.length ? items : 'no item', limits: more }; };
  switch (a.view) {
    case 'overview': {
      const d: any = { format: p.format, architecture: p.arch.display, language: p.arch.lang, compiler: p.arch.compiler, system: p.os, base: p.fmt(p.imageBase), entry: p.entry !== undefined ? p.fmt(p.entry) : '', sections: p.segs.length, imports: p.imports.length, exports: p.exports.length, ...(p.execTable ? { instruction_table: `${p.execTable.words.length} instructions at ${p.fmt(p.execTable.at)}, each executed from several places by a 16-bit one (nds.exec.it); found by the ${p.execTable.from}` } : {}), ...(p.loadWarnings?.length ? { loading: p.loadWarnings } : {}) };
      if (p.pe) Object.assign(d, { compile: new Date(p.pe.timestamp * 1000).toISOString(), subsystem: p.pe.subsystem, linker: p.pe.linker, imphash: p.pe.imphash, authentihash: authentihash(p.file, p.pe), checksum: `${hex(p.pe.checksum)}${p.pe.checksum ? (peChecksum(p.file) === p.pe.checksum ? ' (valid)' : ` (computed ${hex(peChecksum(p.file))})`) : ''}`, pdb: p.pe.pdb ? `${p.pe.pdb.path} {${p.pe.pdb.guid}} age ${p.pe.pdb.age}` : '', overlay: p.pe.overlay ? `${plural(p.pe.overlay.size, 'byte')} at ${hex(p.pe.overlay.off)}` : '', warnings: p.pe.warnings });
      if (p.elf) Object.assign(d, { elf_type: p.elf.typeName, abi: p.elf.osabi, interpreter: p.elf.interp, soname: p.elf.soname, build_id: p.elf.buildId, needs: p.elf.needed, compilers: p.elf.comment, symbols: p.elf.stripped ? 'stripped' : p.elf.symbols.length, warnings: p.elf.warnings });
      if (p.macho) Object.assign(d, { macho_type: p.macho.fileType, platform: `${p.macho.platform} ≥ ${p.macho.minos} (SDK ${p.macho.sdk})`, uuid: p.macho.uuid, libraries: p.macho.dylibs.length, objc_classes: p.macho.objc.classes.length, swift: p.macho.swift, options: p.macho.flags, warnings: p.macho.warnings });
      return { data: d };
    }
    case 'sections': return L(p.segs.map((s) => ({ name: s.name, start: p.fmt(s.start), end: p.fmt(s.end), size: s.end - s.start, permissions: `${s.r ? 'r' : '-'}${s.w ? 'w' : '-'}${s.x ? 'x' : '-'}`, file: s.fileOff >= 0 ? hex(s.fileOff) : '' })));
    case 'imports': return L(p.imports.map((m) => ({ name: demangle(m.name) ?? m.name, library: m.lib, location: m.addr ? p.fmt(m.addr) : '', ordinal: m.ordinal, options: [m.delay && 'delayed', m.weak && 'weak', m.version].filter(Boolean).join(' ') })));
    case 'exports': return L(p.exports.map((e) => ({ name: demangle(e.name) ?? e.name, address: e.addr ? p.fmt(e.addr) : '', ordinal: e.ordinal, forward: e.forward })));
    case 'symbols': return L([...p.symsAt.values()].sort((m, n) => m.addr - n.addr).map((s) => ({ address: p.fmt(s.addr), name: demangle(s.name) ?? s.name, kind: s.kind, size: s.size || '', source: s.source })));
    case 'relocations': return L(p.elf ? p.elf.relocs.map((r) => ({ address: hex(r.off), type: r.type, symbol: r.symName, addend: r.addend })) : [...p.ptrs].map(([m, n]) => ({ address: p.fmt(m), to: p.fmt(n) })));
    case 'resources': return L((p.pe?.resources ?? []).map((r) => ({ type: r.type, name: r.name, language: r.lang, size: r.size, file: hex(Math.max(0, r.off)) })));
    case 'version': return { data: p.pe ? peVersion(p.file, p.pe) : 'not applicable' };
    case 'manifest': return { text: p.pe ? peManifest(p.file, p.pe) ?? 'no manifest' : 'not applicable' };
    case 'certificates': return { data: p.pe ? (p.pe.dirs[4].rva ? peCertificates(p.file, p.pe) : 'unsigned') : p.macho?.codeSign?.cms ?? 'not applicable' };
    case 'debug': return { data: p.pe ? p.pe.debug : p.elf?.debuglink ?? 'not applicable' };
    case 'rich': return { data: p.pe?.rich.length ? p.pe.rich : 'no Rich header' };
    case 'loadconfig': return { data: p.pe?.loadConfig ?? 'not applicable' };
    case 'tls': return { data: p.pe?.tls.map((r) => p.fmt(p.imageBase + r)) ?? p.elf?.segments.filter((s) => s.typeName === 'TLS') ?? 'not applicable' };
    case 'dependencies': { const m = new Map<string, number>(); for (const i of p.imports) m.set(i.lib || '?', (m.get(i.lib || '?') ?? 0) + 1); return { data: { libraries: p.elf?.needed ?? p.macho?.dylibs ?? [...m].map(([library, functions]) => ({ library, functions })), versions: p.elf?.versions.needs } }; }
    case 'notes': return { data: p.elf?.notes ?? 'not applicable' };
    case 'dynamic': return { data: p.elf?.dynamic.map((d) => ({ label: d.name, value: d.str ?? hex(d.value) })) ?? 'not applicable' };
    case 'hardening': return { data: hardening(x) };
    case 'objc': return L((p.macho?.objc.classes ?? []).map((c) => ({ class: c.name + (c.category ? `(${c.category})` : ''), parent: c.super, methods: c.methods.length, protocols: c.protocols, properties: c.props.map((q) => q.name).slice(0, 8) })));
    case 'codesign': return { data: p.macho?.codeSign ?? 'not applicable' };
    case 'slices': return { data: isFat(p.file) ? fatSlices(p.file) : 'not universal' };
    case 'unwind': {
      // PE x64: .pdata entries, chained fragments attached to their parent and to the primary entry; anomalies reported
      if (p.pe) { const u = peUnwindChains(p.pe), at = (v?: number) => (v === undefined ? '' : p.fmt(p.imageBase + v)), r = L(u.rows.map((q) => ({ start: at(q.start), end: at(q.end), kind: q.kind, ...(q.parent !== undefined ? { parent: at(q.parent), primary: q.primary !== undefined ? at(q.primary) : 'not found' } : {}), handler: at(q.handler) }))); const starts = u.rows.filter((q) => q.kind === 'function start').length; return { ...r, limits: [...(r.limits ?? []), `${plural(u.rows.length, 'entry', 'entries')}: ${starts} function starts, ${u.rows.length - starts} chained fragments (a leaf function has no entry)`, ...u.anomalies] }; }
      return L((p.elf?.fdes ?? p.macho?.fdes ?? []).map((r) => ({ start: p.fmt(r.start), end: p.fmt(r.end) })));
    }
    case 'overlay': return { data: p.pe ? peOverlay(Buffer.from(p.file.buffer, p.file.byteOffset, p.file.byteLength), p.pe) : 'not applicable (PE only; elsewhere: scan_embedded)' };
    case 'function_starts': case 'data_in_code': {
      if (!p.macho) return { data: 'not applicable (Mach-O only)' };
      const fs = machoFunctionStarts(p.macho, (v) => p.fmt(v)), r = L(a.view === 'function_starts' ? fs.starts : fs.dataInCode);
      return { ...r, data: Array.isArray(r.data) ? { summary: fs.summary, list: r.data } : { summary: fs.summary, list: r.data }, limits: [...(r.limits ?? []), ...fs.anomalies] };
    }
    case 'entropy': return { data: (p.pe?.sections ?? p.elf?.sections ?? p.macho?.sections ?? []).map((s: any) => ({ name: s.name, size: s.rsize ?? s.size, entropy: s.entropy })) };
  }
}

const row = (x: Target, an: Analysis, f: Func) => ({ address: x.program.fmt(f.addr), name: an.display(f), size: f.size, blocks: f.blocks.length, complexity: an.cyclomatic(f), callers: an.callers(f.addr).length, calls: new Set(f.calls.map((k) => k.target)).size });

async function decompileMany(x: Target, list: Func[], c: Ctx): Promise<{ f: Func; c?: string; err?: string; ms: number }[]> {
  const d = x.decompiler;
  let done = 0;
  return Promise.all(list.map(async (f) => {
    try { const r = await d.decompile(f.addr, { signal: c.signal, timeoutMs: 60_000 }); c.progress(++done, list.length, x.analysis.display(f)); return { f, c: r.c, ms: r.ms }; } catch (e: any) { c.progress(++done, list.length, x.analysis.display(f)); return { f, err: e.message, ms: 0 }; }
  }));
}

export const nativeTools: Tool[] = [
  { name: 'inspect', group: 'native', title: 'Inspect a binary', core: true, desc: 'Structures of a PE/ELF/Mach-O/COFF by view: sections, imports, exports, resources, signatures, protections, Objective-C…', input: { target: TARGET, view: t.oneOf(VIEWS, 'view', { def: 'overview' }), filter: t.str('filter (regex)'), ...PAGE }, run: (a, c) => inspect(c.target(), a) },
  {
    name: 'functions', group: 'native', title: 'List the functions', core: true, desc: 'Discovered functions, with filter, sort and metrics.', input: { target: TARGET, filter: t.str('regex on the name'), sort: t.oneOf(['address', 'size', 'complexity', 'callers', 'name'], 'sort order', { def: 'address' }), named: t.bool('only those with a real name', { def: false }), min_size: t.int('minimum size'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), an = x.analysis, f = rx(a.filter);
      let l = an.list.filter((g) => (!f || f.test(an.display(g))) && (!a.named || !/^(sub|thunk_sub)_/.test(g.name)) && (!a.min_size || g.size >= a.min_size));
      if (a.sort === 'size') l = l.slice().sort((m, n) => n.size - m.size); else if (a.sort === 'name') l = l.slice().sort((m, n) => an.display(m).localeCompare(an.display(n))); else if (a.sort === 'complexity') l = l.slice().sort((m, n) => an.cyclomatic(n) - an.cyclomatic(m)); else if (a.sort === 'callers') l = l.slice().sort((m, n) => an.callers(n.addr).length - an.callers(m.addr).length);
      const { items, more } = page(l, a), cov = an.coverage();
      return { data: items.map((g) => row(x, an, g)), limits: [...more, ...an.warnings, ...(a.offset ? [] : [`${plural(an.funcs.size, 'function')}, ${cov.percent.toFixed(1)}% of the code covered, analysis ${Math.round(an.ms)} ms`])] };
    },
  },
  {
    name: 'function', group: 'native', title: 'Function overview', core: true, desc: 'Everything about a function: pseudo-C, callers, callees, strings, metrics.', input: { target: TARGET, func: t.req('name or address', { alias: ['address', 'name'] }), code: t.bool('include the pseudo-C', { def: true }) },
    run: async (a, c) => {
      const x = c.target(), an = x.analysis, f = x.func(a.func), p = x.program;
      const d: any = { ...row(x, an, f), aliases: x.isNative && p.aliases(f.addr).length ? cutList(p.aliases(f.addr), 20) : undefined, source: f.source, no_return: f.noreturn, callers: cutList([...new Set(an.callers(f.addr).map((r) => an.containing(r.from)).filter(Boolean))].map((g) => `${an.display(g!)} ${p.fmt(g!.addr)}`), 100), callees: cutList([...new Set(f.calls.map((k) => k.target))].map((k) => `${an.nameOf(k)} ${p.fmt(k)}`), 100), switches: f.jumpTables.map((j) => `${p.fmt(j.at)} → ${new Set(j.targets).size} cases`), unresolved: f.unresolved.map((k) => p.fmt(k)) };
      let text = '';
      if (a.code && !f.isImport) { try { const r = await x.decompiler.decompile(f.addr, { signal: c.signal }); d.signature = r.signature; d.strings = r.strings.map((s) => cutText(s.text, 120)); d.warnings = r.warnings; text = r.c; } catch (e: any) { d.decompilation = e.message; } }
      const { render } = await import('../core/render.ts');
      return { text: render(d) + (text ? `\n\n${text}` : '') };
    },
  },
  {
    name: 'decompile', group: 'native', title: 'Decompile', core: true, desc: 'Pseudo-C (embedded Ghidra engine, 235 processors) of one or more native functions, with each line\'s address if needed.', input: { target: TARGET, func: t.strs('names or addresses', { req: true, alias: ['address', 'name', 'functions'] }), addresses: t.bool('show each line\'s address', { def: false }), timeout: t.int('seconds per function', { def: 60 }) },
    run: async (a, c) => {
      const x = c.target(), out: string[] = [], limits = new Set<string>();
      for (const q of a.func) {
        let f;
        try { f = x.func(q); } catch (e: any) { if (a.func.length === 1) throw e; out.push(`// ${q}: ${e.message}`); limits.add(`not found: ${q}`); continue; }
        if (f.isImport && f.thunk !== undefined) { out.push(`// ${x.analysis.display(f)}: plain jump to ${x.analysis.nameOf(f.thunk)}`); continue; }
        try { const r = await x.decompiler.decompile(f.addr, { signal: c.signal, timeoutMs: a.timeout * 1000 }); out.push(`// ${r.name} @ ${x.program.fmt(f.addr)}\n${a.addresses ? r.lines.map((l) => `${(l.addr !== undefined ? x.program.fmt(l.addr) : '').padStart(14)}  ${l.text}`).join('\n') : r.c}`); r.warnings.forEach((w) => limits.add(w)); } catch (e: any) { out.push(`// ${x.analysis.display(f)} @ ${x.program.fmt(f.addr)}: ${e.message}`); }
      }
      const ty = x.isNative ? x.program.types.simplified : new Map<string, string>();
      if (ty.size) limits.add(`types shortened for the decompiler: ${[...ty].slice(0, 3).map(([k, v]) => `${k} (${v})`).join(', ')}${ty.size > 3 ? ` and ${ty.size - 3} more` : ''}`);
      const L = [...limits];
      return { text: out.join('\n\n'), limits: L.length > 8 ? [...L.slice(0, 8), `(+${L.length - 8} more warnings)`] : L };
    },
  },
  {
    name: 'decompile_all', group: 'native', title: 'Decompile everything', slow: true, writes: true, desc: 'Decompiles every function in parallel and writes C files into a new folder.', input: { target: TARGET, out: t.req('output folder (must not exist)'), filter: t.str('regex on the name'), max: t.int('maximum number of functions', { def: 20000 }) },
    run: async (a, c) => {
      const x = c.target(), an = x.analysis, { mkdirSync, writeFileSync, existsSync } = await import('node:fs'), { join } = await import('node:path');
      c.session.need('write', 'exporting the code');
      const dir = c.session.path(a.out), f = rx(a.filter);
      if (existsSync(dir)) throw new InputError(`The folder “${dir}” already exists.`);
      const all = an.list.filter((g) => !g.isImport && (!f || f.test(an.display(g)))), list = all.slice(0, a.max);
      mkdirSync(dir, { recursive: true });
      const t0 = performance.now(), res = await decompileMany(x, list, c);
      const ok = res.filter((r) => r.c), bad = res.filter((r) => r.err);
      for (let i = 0; i < ok.length; i += 200) writeFileSync(join(dir, `code_${String(i / 200).padStart(3, '0')}.c`), ok.slice(i, i + 200).map((r) => `// ${an.display(r.f)} @ ${x.program.fmt(r.f.addr)}\n${r.c}\n`).join('\n'));
      writeFileSync(join(dir, 'index.json'), JSON.stringify(res.map((r, i) => ({ address: x.program.fmt(r.f.addr), name: an.display(r.f), ok: !!r.c, error: r.err, file: r.c ? `code_${String(Math.floor(ok.indexOf(r) / 200)).padStart(3, '0')}.c` : undefined, n: i })), null, 1));
      return { data: { folder: dir, functions: list.length, succeeded: ok.length, failures: bad.length, duration_s: Math.round((performance.now() - t0) / 100) / 10, failure_examples: bad.slice(0, 5).map((r) => `${an.display(r.f)}: ${r.err}`) }, limits: [...(all.length > list.length ? [`${plural(all.length - list.length, 'function')} beyond the first ${list.length} not decompiled (raise “max”)`] : []), ...(bad.length > 5 ? [`${plural(bad.length, 'failure')}: the first 5 are shown, all are in index.json`] : [])] };
    },
  },
  {
    name: 'disassemble', group: 'native', title: 'Disassemble', core: true, desc: 'Assembly of a function or an address (235 processors), with names, strings and your comments next to the instructions.', input: { target: TARGET, at: t.req('function or address', { alias: ['func', 'address'] }), count: t.int('instructions (otherwise the whole function)'), bytes: t.bool('show the bytes', { def: false }), syntax: t.oneOf(['intel', 'nasm', 'masm', 'gas'], 'x86 syntax', { def: 'intel' }) },
    run: (a, c) => {
      const x = c.target(), p = x.program, an = x.analysis, at = x.addr(a.at), f = an.funcs.get(at);
      if (a.count || !f) return { text: formatAsm(p, withComments(c, x, disassemble(p, an, at, { count: a.count ?? 60, syntax: a.syntax, thumb: an.isThumb(an.containing(at)?.addr ?? at) })), a.bytes) };
      const out: string[] = [`; ${an.display(f)} — ${plural(f.size, 'byte')}, ${plural(f.blocks.length, 'block')}`];
      for (const b of f.blocks.slice().sort((m, n) => m.start - n.start)) { out.push(`${p.fmt(b.start)}:`); out.push(formatAsm(p, withComments(c, x, disassemble(p, an, b.start, { end: b.end, syntax: a.syntax, thumb: an.isThumb(f.addr) })), a.bytes)); if (b.succ.length) out.push(`    ; → ${b.succ.map((s) => p.fmt(s)).join(', ')}`); }
      return { text: out.join('\n') };
    },
  },
  { name: 'pcode', group: 'native', title: 'P-code', desc: 'SLEIGH intermediate representation (p-code) of a range, for any processor.', input: { target: TARGET, at: t.req('address or function'), count: t.int('instructions', { def: 40, max: 2000 }) }, run: (a, c) => { const x = c.target(), at = x.addr(a.at); return { text: pcode(x.program, at, { count: a.count, thumb: x.analysis.isThumb(at), an: x.analysis }) }; } },
  {
    name: 'xrefs', group: 'flow', title: 'Cross-references', core: true, desc: 'Who uses an address, a function, an import or a string (or what a function uses).', input: { target: TARGET, at: t.req('address, name, import, or text of a string', { alias: ['name', 'address', 'func'] }), direction: t.oneOf(['to', 'from'], 'to or from', { def: 'to' }), ...PAGE },
    run: (a, c) => {
      const x = c.target(), p = x.program, an = x.analysis;
      let addrs: number[] = [];
      const note: string[] = [], im = p.imports.filter((m) => m.name === a.at || demangle(m.name) === a.at);
      if (im.length) addrs = [...im.map((m) => m.addr).filter(Boolean), ...an.list.filter((f) => f.isImport && f.name === im[0].name).map((f) => f.addr)];
      else { try { addrs = [x.addr(a.at)]; } catch (e) { const s = x.strings.list.filter((q) => q.text.includes(a.at)); if (!s.length) throw e; addrs = s.slice(0, 200).map((q) => q.addr); if (s.length > 200) note.push(`${plural(s.length, 'string')} contain “${a.at}”: references to the first 200 are listed`); } }
      const out: any[] = [];
      for (const ad of addrs) {
        if (a.direction === 'to') for (const r of an.xrefs.toRange(ad)) { const f = an.containing(r.from); out.push({ from: p.fmt(r.from), function: f ? an.display(f) : p.seg(r.from)?.name ?? '', kind: XK_NAME[r.kind], to: p.fmt(r.to) }); }
        else { const f = an.funcs.get(ad); const rs = f ? f.blocks.flatMap((b) => an.xrefs.fromRange(b.start, b.end)) : an.xrefs.fromRange(ad); const seen = new Set<string>(); for (const r of rs) { if (r.kind === XK.COND || (r.kind === XK.JUMP && f && f.blocks.some((b) => b.start === r.to))) continue; const k = `${r.to}:${r.kind}`; if (seen.has(k)) continue; seen.add(k); const st = x.strings.at(r.to); out.push({ from: p.fmt(r.from), kind: XK_NAME[r.kind], to: p.fmt(r.to), name: p.importAt.get(r.to)?.name ?? (an.funcs.has(r.to) ? an.nameOf(r.to) : st ? JSON.stringify(cutText(st.str.text.slice(st.delta), 60)) : p.displayName(r.to) ?? '') }); } }
      }
      const { items, more } = page(out, a);
      return { data: items.length ? items : 'no reference', limits: [...note, ...more] };
    },
  },
  {
    name: 'callgraph', group: 'flow', title: 'Call graph', core: true, desc: 'Callers/callees over several levels, or paths between two functions.', input: { target: TARGET, func: t.req('starting function'), to: t.str('target function: looks for the paths'), direction: t.oneOf(['callees', 'callers'], 'direction', { def: 'callees' }), depth: t.int('depth', { def: 3, min: 1, max: 12 }), max: t.int('nodes', { def: 200 }) },
    run: (a, c) => {
      const x = c.target(), an = x.analysis, f = x.func(a.func);
      const next = (ad: number): number[] => a.direction === 'callees' ? [...new Set((an.funcs.get(ad)?.calls ?? []).map((k) => { const g = an.funcs.get(k.target); return g?.thunk ?? k.target; }))] : [...new Set(an.callers(ad).map((r) => an.containing(r.from)?.addr).filter((v): v is number => v !== undefined))];
      if (a.to) {
        const im = x.program.imports.find((m) => m.name === a.to);
        const goal = im?.addr || x.func(a.to).addr;
        const prev = new Map<number, number>([[f.addr, -1]]), q = [f.addr];
        while (q.length && prev.size < 200000) { const n = q.shift()!; if (n === goal) break; for (const m of next(n)) if (!prev.has(m)) { prev.set(m, n); q.push(m); } }
        if (!prev.has(goal)) return { data: 'no direct call path (indirect calls may exist)' };
        const path: string[] = [];
        for (let n = goal; n !== -1; n = prev.get(n)!) path.unshift(`${an.nameOf(n)} (${x.program.fmt(n)})`);
        return { text: path.map((s, i) => '  '.repeat(i) + (i ? '→ ' : '') + s).join('\n') };
      }
      const lines: string[] = [], seen = new Set<number>();
      let n = 0, cut = false;
      const walk = (ad: number, d: number) => { if (n++ >= a.max) { cut = true; return; } const kids = next(ad); lines.push(`${'  '.repeat(d)}${an.nameOf(ad)}${x.program.importAt.has(ad) ? ' [import]' : ` ${x.program.fmt(ad)}`}${seen.has(ad) && kids.length ? ' (already expanded)' : ''}`); if (seen.has(ad) || d >= a.depth) return; seen.add(ad); for (const k of kids) walk(k, d + 1); };
      walk(f.addr, 0);
      return { text: lines.join('\n'), limits: cut ? [`limited to ${plural(a.max, 'node')}`] : [] };
    },
  },
  {
    name: 'cfg', group: 'flow', title: 'Control flow graph', desc: 'Basic blocks and edges of a function (text, DOT or Mermaid).', input: { target: TARGET, func: t.req('function'), format: t.oneOf(['text', 'dot', 'mermaid'], 'format', { def: 'text' }) },
    run: (a, c) => {
      const x = c.target(), p = x.program, f = x.func(a.func), id = (n: number) => 'b' + n.toString(16);
      if (a.format === 'dot') return { text: `digraph f {\n  node [shape=box fontname=monospace];\n${f.blocks.map((b) => `  ${id(b.start)} [label="${p.fmt(b.start)}\\n${b.insns} instr."];\n${b.succ.map((s) => `  ${id(b.start)} -> ${id(s)};`).join('\n')}`).join('\n')}\n}` };
      if (a.format === 'mermaid') return { text: `graph TD\n${f.blocks.map((b) => `  ${id(b.start)}["${p.fmt(b.start)} (${b.insns})"]\n${b.succ.map((s) => `  ${id(b.start)} --> ${id(s)}`).join('\n')}`).join('\n')}` };
      return { data: f.blocks.map((b) => ({ start: p.fmt(b.start), end: p.fmt(b.end), instructions: b.insns, successors: b.succ.map((s) => p.fmt(s)) })), limits: f.unresolved.length ? [`${plural(f.unresolved.length, 'unresolved indirect jump')}`] : [] };
    },
  },
  {
    name: 'strings', group: 'data', title: 'Strings', core: true, desc: 'Strings of the target (any format; the files inside a package or an archive included), classified (url, path, key, format…), with the function that uses them.', input: { target: TARGET, filter: t.str('regex'), kind: t.str('class: url, ip, email, path, registry, domain, guid, base64, format, sql, crypto, command, key, error'), min: t.int('minimum length', { def: 5, min: 2 }), xrefs: t.bool('functions that use it', { def: false }), ...PAGE },
    run: async (a, c) => {
      const x = c.target(), f = rx(a.filter);
      const keep = (s: string) => s.length >= a.min && (!f || f.test(s)) && (!a.kind || classify(s).includes(a.kind));
      if (isBox(x)) { // a container: the strings of every file inside, never those of the packed bytes
        const left = newLeft(), rows: any[] = [], from = a.offset ?? 0, lim = a.limit ?? 100; let n = 0;
        for (const p of piecesOf(x, left, { skip: MEDIA, signal: c.signal })) { c.progress(left.files, 0, p.path); for (const s of stringsIn(p.data, p.ident.type, { min: a.min })) { if (!keep(s.text)) continue; if (n >= from && rows.length < lim) rows.push({ file: p.path, offset: hex(s.off), text: s.text.length > 300 ? s.text.slice(0, 297) + '…' : s.text, class: classify(s.text), encoding: s.enc === 'ascii' ? '' : s.enc }); n++; } }
        return { data: rows.length ? rows : n ? `Only ${plural(n, 'string')} in all: offset is past the end.` : 'no matching string', limits: [...(n > from + rows.length ? [`${plural(n, 'string')} in all (offset/limit to continue)`] : []), ...leftNotes(left)] };
      }
      const { list, native } = ownStrings(x, a.min), l = list.filter((s) => keep(s.text));
      const { items, more } = page(l, a);
      return { data: !l.length ? 'no matching string' : items.map((s) => ({ [native ? 'address' : 'offset']: native ? x.program.fmt(s.addr) : hex(s.off), text: s.text.length > 300 ? s.text.slice(0, 297) + '…' : s.text, class: classify(s.text), encoding: s.enc === 'ascii' ? '' : s.enc, ...(a.xrefs && native ? { functions: [...new Set(x.analysis.xrefs.toRange(s.addr, s.addr + 1).map((r) => x.analysis.containing(r.from)).filter(Boolean).map((g) => x.analysis.display(g!)))].slice(0, 5) } : {}) })), limits: more };
    },
  },
  {
    name: 'search_code', group: 'data', title: 'Search the code', desc: 'Regex over function names, imports, strings, over the instructions of every function (instructions: mnemonic, operands and resolved target, e.g. “rdtsc|cpuid”, “call.*VirtualAlloc”) or over the pseudo-C (decompiled).', input: { target: TARGET, query: t.req('regex'), where: t.oneOf(['names', 'imports', 'strings', 'all', 'instructions', 'decompiled'], 'where to search', { def: 'all' }), max_functions: t.int('functions to decompile', { def: 400 }), limit: t.int('results', { def: 60 }) },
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
            out.push({ address: p.fmt(l.addr), function: an.display(g), instruction: line.replace(/\s+/g, ' ').slice(0, 160) });
            if (out.length >= a.limit) return { data: out, limits: [`results limited to ${a.limit} (limit)`], next: ['disassemble', 'decompile'] };
          }
        }
        return { data: out.length ? out : 'no matching instruction', next: out.length ? ['disassemble', 'decompile'] : [] };
      }
      if (a.where === 'decompiled') {
        const res = await decompileMany(x, an.list.filter((g) => !g.isImport).slice(0, a.max_functions), c);
        for (const r of res) { if (!r.c) continue; for (const l of r.c.split('\n')) if (f.test(l)) { out.push({ function: an.display(r.f), address: x.program.fmt(r.f.addr), line: l.trim().slice(0, 160) }); if (out.length >= a.limit) return { data: out, limits: ['results limited'] }; } }
        return { data: out.length ? out : 'no result', limits: an.funcs.size > a.max_functions ? [`first ${plural(a.max_functions, 'function')} only`] : [] };
      }
      if (a.where === 'all' || a.where === 'names') for (const g of an.list) if (f.test(an.display(g))) out.push({ type: 'function', address: x.program.fmt(g.addr), name: an.display(g) });
      if (a.where === 'all' || a.where === 'imports') for (const m of x.program.imports) if (f.test(m.name)) out.push({ type: 'import', address: m.addr ? x.program.fmt(m.addr) : '', name: `${m.lib}!${m.name}` });
      if (a.where === 'all' || a.where === 'strings') for (const s of x.strings.list) if (f.test(s.text)) out.push({ type: 'string', address: x.program.fmt(s.addr), name: s.text.slice(0, 120) });
      return { data: out.length ? out.slice(0, a.limit) : 'no result', limits: out.length > a.limit ? [`${plural(out.length, 'result')} in all`] : [] };
    },
  },
  {
    name: 'annotate', group: 'types', title: 'Annotate', core: true, desc: 'Renames, comments, types or prototypes: persistent, applied again when decompiling. undo cancels.', input: { target: TARGET, at: t.str('address or function'), name: t.str('new name (empty = remove)'), comment: t.str('comment (empty = remove)'), prototype: t.str('e.g. “int connect_to(char *host, ushort port);”'), type: t.str('C type of a data item, e.g. “struct config *”'), var: t.str('local variable to change'), var_name: t.str('new name of the variable'), var_type: t.str('new type of the variable'), noreturn: t.bool('the function does not return'), bookmark: t.str('bookmark'), undo: t.int('cancels the last n annotations'), batch: t.arr(t.obj({ at: t.req('address'), name: t.str('name'), comment: t.str('comment') }, ''), 'several annotations at once') },
    run: (a, c) => {
      const x = c.target(), db = c.session.db, done: string[] = [];
      if (a.undo) { const r = db.undo(x.sha256, a.undo), names = r.map((q) => `${q.kind} ${x.program.fmt(q.addr)} ${q.key}`); if (r.some((q) => ['name', 'type', 'function'].includes(q.kind))) x.trim(); else x.invalidate(); return { data: { cancelled: names }, noEvidence: true }; }
      const one = (q: any) => {
        if (!q.at) throw new InputError('“at” is required.');
        const ad = x.addr(q.at);
        if (q.name !== undefined) { if (q.name && !/^[\w$.@?~:<>,()\- *&[\]]{1,200}$/.test(q.name)) throw new InputError(`Invalid name: ${q.name}`); x.rename(ad, q.name || null); done.push(`${x.program.fmt(ad)} → ${q.name || '(name removed)'}`); }
        if (q.comment !== undefined) { db.setNote(x.sha256, 'comment', ad, '', q.comment || null); done.push(`comment ${x.program.fmt(ad)}`); }
        return ad;
      };
      for (const q of a.batch ?? []) one(q);
      if (a.at) {
        const ad = one(a);
        if (a.prototype !== undefined) { if (a.prototype) x.program.types.parseProto(a.prototype); db.setNote(x.sha256, 'proto', ad, '', a.prototype || null); done.push(`prototype ${x.program.fmt(ad)}`); }
        if (a.type !== undefined) { if (a.type) x.program.types.parseType(a.type); db.setNote(x.sha256, 'dtype', ad, '', a.type || null); done.push(`type ${x.program.fmt(ad)}`); }
        if (a.noreturn !== undefined) { db.setNote(x.sha256, 'noreturn', ad, '', a.noreturn ? '1' : null); done.push('no return'); }
        if (a.bookmark !== undefined) { db.setNote(x.sha256, 'bookmark', ad, '', a.bookmark || null); done.push('bookmark'); }
        if (a.var) { db.setNote(x.sha256, 'var', ad, a.var, a.var_name || a.var_type ? JSON.stringify({ newName: a.var_name, type: a.var_type }) : null); done.push(`variable ${a.var}`); }
      }
      if (!done.length) return { data: db.notes(x.sha256).map((n) => ({ kind: n.kind, address: x.isNative ? x.program.fmt(n.addr) : n.addr, key: n.key, value: n.value })), noEvidence: true };
      x.invalidate();
      return { data: done, noEvidence: true };
    },
  },
  {
    name: 'types', group: 'types', title: 'Types C', core: true, desc: 'Defines C types (struct, enum, typedef), shows them, or looks up an API/constant (20,000 Win32 + libc functions).', input: { target: TARGET, define: t.str('C declarations'), show: t.str('type or function to show'), search: t.str('regex on the known APIs'), constant: t.str('value of a WM_/ERROR_/STATUS_/HRESULT code to name') },
    run: (a, c) => {
      if (a.search) return { data: searchApis(a.search) };
      if (a.constant) { const v = Number(a.constant); return { data: (['WM', 'ERROR', 'STATUS', 'HRESULT', 'IOCTL', 'FSCTL'] as const).map((g) => ({ group: g, name: constantName(g, v) ?? '' })).filter((q) => q.name) }; }
      const x = c.target(), db = x.program.types;
      if (a.define) { const names = db.parse(a.define); for (const n of names) c.session.db.setNote(x.sha256, 'type', 0, n, a.define); x.invalidate(); return { data: names.map((n) => { const s = db.structs.get(n); return s ? db.fmtStruct(s) : db.enums.has(n) ? db.fmtEnum(db.enums.get(n)!) : n; }) }; }
      if (a.show) { const s = (db.get(a.show), db.structs.get(a.show)), e = db.enums.get(a.show), f = db.func(a.show); return { text: s ? db.fmtStruct(s) : e ? db.fmtEnum(e) : f ? db.fmt(f, a.show) : apiDecl(a.show) ?? typeDecl(a.show) ?? `unknown type: ${a.show}` }; }
      return { data: { defined: c.session.db.notes(x.sha256, 'type').map((n) => n.key) } };
    },
  },
  { name: 'hardening', group: 'security', title: 'Protections', core: true, desc: 'Protections compiled into a binary: ASLR/PIE, DEP/NX, RELRO, CFG, CET, canary, signature.', input: { target: TARGET }, run: (_a, c) => ({ data: hardening(c.target()) }) },
  { name: 'languages', group: 'session', title: 'Processors', desc: 'Supported processors (SLEIGH languages), to open a raw binary.', input: { filter: t.str('regex') }, run: (a) => { const f = rx(a.filter); return { data: [...languages().values()].filter((l) => !f || f.test(l.id + l.description)).map((l) => ({ id: l.id, description: l.description, compilers: l.compilers.map((k) => k.id) })) }; } },
  { name: 'demangle', group: 'data', title: 'Demangle', desc: 'Demangles C++ (Itanium/MSVC), Rust, D and Swift names.', input: { names: t.strs('names', { req: true }) }, run: (a) => ({ data: a.names.map((n: string) => ({ name: n, readable: demangle(n) ?? n })) }) },
];
