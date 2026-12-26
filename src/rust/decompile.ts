// Rust decompiler: links the recognition, the Ghidra engine and the Rust emission.
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { Target, Session } from '../core/session.ts';
import { cutText, plural } from '../util/cut.ts';
import { InputError } from '../core/schema.ts';
import type { Func } from '../native/analyze.ts';
import { XK } from '../native/analyze.ts';
import { demangle } from '../native/demangle.ts';
import { analyzeRust, sourceOf, strSlice, suggestName, type RustInfo } from './info.ts';
import { parseC } from './cparse.ts';
import { emitRust } from './emit.ts';
import { verify, verdictLine, type Verdict } from './verify.ts';
import { disassemble, formatAsm } from '../native/disasm.ts';
import type { Decompiled } from '../native/decompile.ts';
import { replaceDelimited } from '../util/scan.ts';

/** Rust information of a target (computed once). */
export function rustInfo(t: Target): RustInfo { return t.slot('rust', () => { const i = analyzeRust(t.program, t.analysis); if (i.isRust) hook(t, i); return i; }); }

function hook(t: Target, info: RustInfo) {
  const p = t.program, un = p.types.base.get('undefined')!;
  const pieceAt = (info as any).pieceAt as (a: number) => string[] | null;
  t.decompiler.extra = (a, kind) => {
    const h = p.va(a).toString(16);
    if (info.locs.has(a)) return { name: `LOC_${h}`, type: un };
    const s = p.seg(a);
    if (!s || s.x || s.name === 'HEADER' || p.importAt.has(a)) return undefined;
    if (p.ptrs.has(a) || (!p.ptrs.size && p.mapped(p.ptr(a)) && p.ptr(a) > 0xffff)) {
      let q = info.pieces.get(a);
      if (!q) { const r = pieceAt(a); if (r && r.some((x) => x.length)) { q = r; info.pieces.set(a, r); } }
      if (q) return { name: `FMT_${h}`, type: un };
    }
    if (!s.w && kind === XK.ADDR) return { name: `R_${h}`, type: un };
    return undefined;
  };
}

const clean = (s: string) => s.replace(/\{\{?closure\}?\}?/g, 'closure').replace(/\{shim[^}]*\}/g, 'shim').replace(/[^\w]+/g, '_').replace(/^_+|_+$/g, '');
/** Readable Rust path of a function. */
export function rustPath(t: Target, f: Func, info: RustInfo): string {
  const d = demangle(f.name);
  if (d && /^(_ZN|_R|__ZN|__R)/.test(f.name)) return d;
  if (!/^(sub|thunk_sub)_/.test(f.name)) return f.name;
  return suggestName(t.program, f, info) ?? f.name;
}
/** A path without its generic arguments, at any depth; the “>” of “->” closes nothing. Left as it is when a “<” is never closed. */
export function withoutGenerics(path: string): string {
  let out = '', depth = 0;
  for (let i = 0; i < path.length; i++) {
    const ch = path[i];
    if (ch === '<') depth++; else if (ch === '>' && depth && path[i - 1] !== '-') depth--; else if (!depth) out += ch;
  }
  return depth ? path : out;
}
/** Last segment, as a valid Rust identifier. */
function localName(path: string): string {
  const b = withoutGenerics(path);
  const seg = b.split('::').filter((x) => x.trim() && !/^\{/.test(x.trim()));
  const cl = /\{\{?closure/.test(path) ? '_closure' : '';
  const n = clean(seg.pop() ?? path) + cl;
  return /^[A-Za-z_]/.test(n) ? n : `fn_${n}`;
}

/** Learns, on a sample, which functions are the allocator, the deallocation, the copy… */
async function calibrate(t: Target, signal?: AbortSignal) {
  if (t.slots.has('rust-calibrated')) return;
  t.slots.set('rust-calibrated', true);
  const info = rustInfo(t);
  if (!info.stripped) return;
  const want = /alloc\/src\/(slice|raw_vec|string|vec|boxed|sync|rc)|bytes\/|hashbrown/;
  const l = t.analysis.list.filter((f) => !f.isImport && f.size > 40 && f.size < 900 && (info.funcs.get(f.addr)?.refs ?? []).some((r) => want.test(r.file))).slice(0, 160);
  const more = l.length < 60 ? t.analysis.list.filter((f) => !f.isImport && f.size > 60 && f.size < 400 && !l.includes(f)).filter((_, i) => i % 7 === 0).slice(0, 120 - l.length) : [];
  for (let pass = 0; pass < 2; pass++) await Promise.all([...l, ...more].map((f) => decompileRust(t, f, { signal, timeoutMs: 20_000 }, true).catch(() => undefined)));
}

/** Last safety net: the complete annotated assembly, so that no function is missing. */
function assembly(t: Target, f: Func, path: string, why: string): RustFn {
  const p = t.program, an = t.analysis, lines: string[] = [];
  for (const b of f.blocks.slice().sort((x, y) => x.start - y.start)) { lines.push(`${p.fmt(b.start)}:`, ...formatAsm(p, disassemble(p, an, b.start, { end: b.end, thumb: an.isThumb(f.addr) })).split('\n'), ...(b.succ.length ? [`    → ${b.succ.map((s) => p.fmt(s)).join(', ')}`] : [])); }
  return { code: `/// ${path}\n/// Address ${p.fmt(f.addr)}, ${plural(f.size, 'byte')}, ${plural(f.blocks.length, 'block')}.\n/// Decompilation failed (${why}); complete annotated assembly:\n${lines.map((l) => '// ' + l).join('\n')}`, path, ok: false, warnings: [why], note: why, verdict: { level: 'fallback', calls: [f.calls.length, f.calls.length], locations: [0, 0], returns: true, missing: [], gotos: 0 } };
}

export interface RustFn { code: string; path: string; ok: boolean; warnings: string[]; note?: string; verdict?: Verdict }
export async function decompileRust(t: Target, f: Func, opts: { signal?: AbortSignal; timeoutMs?: number } = {}, sampling = false): Promise<RustFn> {
  const info = rustInfo(t), p = t.program, an = t.analysis;
  if (!sampling && info.isRust) await calibrate(t, opts.signal);
  const path = rustPath(t, f, info);
  let r: Decompiled;
  try { r = await t.decompiler.decompile(f.addr, { ...opts, rawNames: true }); } catch (e: any) {
    if (opts.signal?.aborted || sampling) throw e;
    return assembly(t, f, path, cutText(e.message.replace(/\s+/g, ' '), 160));
  }
  if (!/\{/.test(r.c)) {
    // Simple forward to another function or an import
    if (f.thunk !== undefined || f.calls.length === 1) { const to = f.thunk ?? f.calls[0].target; return { code: `/// ${path}\n/// Address ${p.fmt(f.addr)}: direct forward to ${an.nameOf(to)}.\nunsafe extern "C" fn ${localName(path)}() {\n    /* jump to */ ${an.nameOf(to)}()\n}`, path, ok: true, warnings: [], verdict: { level: 'complete', calls: [1, 1], locations: [0, 0], returns: true, missing: [], gotos: 0 } }; }
    return assembly(t, f, path, 'no pseudo-code produced');
  }
  const fnOf = (n: string): Func | undefined => { const m = n.match(/^F([0-9a-f]{3,16})$/); return m ? an.funcs.get(p.toOff(BigInt('0x' + m[1]))) : undefined; };
  const src = info.funcs.get(f.addr);
  const doc: string[] = [`${path}`, `Address ${p.fmt(f.addr)}, ${plural(f.size, 'byte')}, ${plural(f.blocks.length, 'block')}.`];
  if (src?.primary.file) doc.push(`Source: ${src.primary.file}:${src.primary.line} (${src.primary.origin}${src.primary.version ? `, ${src.primary.crate} ${src.primary.version}` : ''}).`);
  else if (src?.deduced) doc.push(`Origin inferred from the neighborhood: crate ${src.primary.crate}.`);
  const inl = [...new Set((src?.refs ?? []).filter((x) => x.file !== src!.primary.file).map((x) => x.module))];
  if (inl.length) doc.push(`Code inlined from: ${inl.slice(0, 8).join(', ')}${inl.length > 8 ? '…' : ''}.`);
  try {
    const ast = parseC(r.c);
    const roles = t.slot('rust-roles', () => new Map<number, Map<string, number>>());
    const roleOf = (n: string): string | undefined => { const g = fnOf(n); const m = g && roles.get(g.addr); if (!m) return undefined; const best = [...m].sort((a, b) => b[1] - a[1])[0]; return best[1] >= 2 ? best[0] : undefined; };
    const em = emitRust(ast, {
      learn: (n, role) => { const g = fnOf(n); if (!g) return; const m = roles.get(g.addr) ?? new Map<string, number>(); m.set(role, (m.get(role) ?? 0) + 1); roles.set(g.addr, m); },
      role: roleOf,
      loc: (a) => info.locs.get(p.toOff(BigInt(Math.trunc(a)))) ?? info.locs.get(a),
      str: (a, n) => strSlice(p, a, n),
      pieces: (a) => info.pieces.get(a) ?? null,
      fnName: (n) => { const slot = t.decompiler.aliasSlot(n), im = slot !== undefined ? p.importAt.get(slot) : undefined; if (im) return replaceDelimited(demangle(im.name) ?? im.name, '<impl ', '>', (_m, x) => x); const g = fnOf(n); if (!g) return n; const q = rustPath(t, g, info); return q.includes('::') ? replaceDelimited(q.replace(/::\{\{closure\}\}/g, '::closure'), '<impl ', '>', (_m, x) => x) : q; },
      noreturn: (n) => { const slot = t.decompiler.aliasSlot(n); if (slot !== undefined) return an.noreturn(slot); const g = fnOf(n); return g ? g.noreturn || an.noreturn(g.addr) : false; },
      name: localName(path), module: src?.primary.module ?? '', doc, ptr: p.psize,
    });
    const v = verify(t, f, info, r.c, em.code, em.missing.length, em.gotos, false, r.warnings, r.unreachable);
    const at = em.code.indexOf('unsafe fn ');
    const notes = [`/// ${verdictLine(v)}`, ...v.missing.map((m) => `// WARNING: ${m}`)].join('\n') + '\n';
    return { code: em.code.slice(0, at) + notes + em.code.slice(at), path, ok: true, warnings: r.warnings, verdict: v };
  } catch (e: any) {
    // Fallback: commented pseudo-C, never a missing result
    const c = (await t.decompiler.decompile(f.addr, opts)).c;
    const v = verify(t, f, info, r.c, r.c, 0, 0, true, r.warnings, r.unreachable);
    return { code: `${doc.map((d) => '/// ' + d).join('\n')}\n/// ${verdictLine(v)}\n${v.missing.map((m) => `// WARNING: ${m}\n`).join('')}// Rust translation failed (${e.message}); pseudo-C:\n${c.split('\n').map((l) => '// ' + l).join('\n')}`, path, ok: false, warnings: r.warnings, note: e.message, verdict: v };
  }
}

/** Rebuilds a Cargo project: one file per recovered source module. */
export async function exportProject(t: Target, out: string, opts: { deps: boolean; max: number; signal: AbortSignal; progress: (d: number, n: number, m: string) => void }): Promise<any> {
  const info = rustInfo(t), an = t.analysis, p = t.program;
  if (!info.isRust) throw new InputError('No Rust compilation hint in this target.');
  if (existsSync(out)) throw new InputError(`The folder “${out}” already exists.`);
  const eligible = an.list.filter((f) => !f.isImport && f.insns > 2).filter((f) => { const o = info.funcs.get(f.addr)?.primary.origin; return opts.deps ? o !== 'std' : o === 'project' || o === undefined; }), list = eligible.slice(0, opts.max);
  let done = 0, bad = 0;
  const lv = { complete: 0, partial: 0, fallback: 0 };
  const res = await Promise.all(list.map(async (f) => {
    try { const r = await decompileRust(t, f, { signal: opts.signal, timeoutMs: 60_000 }); opts.progress(++done, list.length, r.path); if (!r.ok) bad++; if (r.verdict) lv[r.verdict.level]++; return { f, r }; } catch (e: any) { opts.progress(++done, list.length, f.name); bad++; return { f, r: { code: `// ${f.name} @ ${p.fmt(f.addr)}: ${e.message}`, path: f.name, ok: false, warnings: [] } as RustFn }; }
  }));
  const files = new Map<string, { line: number; code: string }[]>();
  for (const { f, r } of res) {
    const s = info.funcs.get(f.addr)?.primary;
    let file: string;
    if (!s) file = 'src/unattributed.rs';
    else if (s.origin === 'project') file = s.file ? relSource(s.file, info) : `src/${(s.module || 'no_file').split('::').slice(1).join('/') || s.crate}.rs`;
    else file = `vendor/${s.crate}-${(s.version ?? '0').replace(/[^\w.+-]/g, '_')}/src/${s.file ? s.file.split('/src/').pop() : (s.module.split('::').slice(1).join('/') || 'lib') + '.rs'}`;
    file = file.replace(/\.\.+/g, '_').replace(/[<>:"|?*]/g, '_').replace(/^\/+/, '');
    files.set(file, [...(files.get(file) ?? []), { line: s?.line ?? 0, code: r.code }]);
  }
  const prelude = '// Code rebuilt automatically by Opsis from the binary: to be reviewed, it does not compile as is.\n#![allow(unused, non_snake_case, unsafe_op_in_unsafe_fn)]\nuse core::ptr;\nuse core::sync::atomic::Ordering;\nuse std::alloc::{alloc, alloc_zeroed, dealloc, realloc, Layout};\n';
  for (const [file, fns] of files) { const full = join(out, file); mkdirSync(dirname(full), { recursive: true }); writeFileSync(full, prelude + '\n' + fns.sort((a, b) => a.line - b.line).map((x) => x.code).join('\n\n') + '\n'); }
  const name = (t.name.replace(/\.(exe|dll|so|dylib|node)$/i, '').replace(/[^A-Za-z0-9_-]/g, '-') || 'rebuilt').toLowerCase();
  const direct = info.crates.filter((c) => !/^(core|std|alloc|hashbrown|rustc-demangle|addr2line|gimli|object|miniz_oxide|adler2?|memchr|cfg-if|compiler_builtins)$/.test(c.name));
  writeFileSync(join(out, 'Cargo.toml'), `# Rebuilt from the source paths present in the binary.\n[package]\nname = "${name}"\nversion = "0.0.0"\nedition = "2021"\n\n[dependencies]\n${direct.map((c) => (c.source === 'git' ? `# ${c.name}: ${c.version}` : `${c.name} = "=${c.version}"`)).filter((l, i, a) => a.findIndex((x) => x.split(' ')[0] === l.split(' ')[0]) === i || l.startsWith('#')).join('\n')}\n`);
  const st = { functions: an.funcs.size, translated: res.length - bad, failures: bad, files: files.size, ...(eligible.length > list.length ? { not_translated: `${plural(eligible.length - list.length, 'function')} beyond the first ${list.length} (raise “max”)` } : {}) };
  writeFileSync(join(out, 'REPORT.md'), `# ${t.name}\n\n- sha256: ${t.sha256}\n- rustc: ${info.rustc ?? 'unknown'}${info.commit ? ` (commit ${info.commit})` : ''}\n- hints: ${info.confidence.join(', ')}\n- symbols: ${info.stripped ? 'stripped' : 'present'}\n- panic locations: ${info.locs.size}, source files cited: ${info.files.length}\n- functions: ${an.funcs.size}, translated: ${st.translated}, fallback: ${bad}\n- automatic verification: ${lv.complete} complete, ${lv.partial} partial (each gap is marked “WARNING” in the code), ${lv.fallback} fallback\n\n## What cannot be recovered\n\nCompilation erases comments, macros, lifetimes, generics (duplicated per type) and most variable names. Composite types are inferred from memory accesses.\n\n## Dependencies seen\n\n${info.crates.map((c) => `- ${c.name} ${c.version} (${c.source}${c.files ? `, ${plural(c.files, 'file')}` : ''})`).join('\n')}\n\n## Source files cited\n\n${info.files.map((f) => `- ${f}`).join('\n')}\n`);
  return { folder: out, ...st, verification: lv, rustc: info.rustc, crates: info.crates.length };
}
function relSource(f: string, info: RustInfo): string {
  const n = f.replace(/\\/g, '/').replace(/^[A-Za-z]:/, '');
  const root = (info.projectRoot ?? '').replace(/^[A-Za-z]:/, '');
  const r = root && n.startsWith(root) ? n.slice(root.length) : n.replace(/^\/?(?:home|Users|root|build|workspace|github|runner|tmp)\/[^/]+\//, '');
  return r || 'src/unknown.rs';
}
export { sourceOf };
export function rustHooks(_s: Session) { /* hooks set on the first request, target by target */ }
