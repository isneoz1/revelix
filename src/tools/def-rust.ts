// Rust tools.
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { Wasm } from '../managed/wasm.ts';
import { wasmRust, rustFromWasm } from '../rust/wasm.ts';
import type { Target } from '../core/session.ts';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { rustInfo, decompileRust, exportProject, rustPath, rustHooks } from '../rust/decompile.ts';
import { plural } from '../util/cut.ts';

export { rustHooks };
const LIMIT = 'The compiler erases variable names, comments, macros, generics and lifetimes: the result is reconstructed Rust, not the original source.';

const isWasm = (x: Target) => x.ident.type === 'wasm';
const wasmOf = (x: Target): Wasm => x.slot('wasm', () => new Wasm(x.data));
const wasmFind = (w: Wasm, q: string) => { try { return w.find(q); } catch (e: any) { throw new InputError(e.message); } };
const localFns = (w: Wasm) => w.funcs.filter((f) => !f.import);

export const rustTools: Tool[] = [
  {
    name: 'rust_info', group: 'rust', title: 'Rust identity', core: true, desc: 'Rust binary: rustc version, crates and versions, cited source files, file:line:column positions, attached functions.', input: { target: TARGET, files: t.bool('list the source files', { def: false }), locations: t.str('regex: list the matching panic positions'), limit: t.int('count', { def: 100 }) },
    run: (a, c) => {
      const x = c.target();
      if (isWasm(x)) { const w = wasmOf(x), i = wasmRust(w); if (!i.isRust) return { data: 'No Rust compilation hint in this module.' }; if (a.locations) { const re = new RegExp(a.locations, 'i'); return { data: [...i.locs.values()].filter((l) => re.test(l.file)).slice(0, a.limit).map((l) => ({ address: '0x' + l.addr.toString(16), position: `${l.file}:${l.line}:${l.col}` })) }; } return { data: { target: 'WebAssembly', rustc: i.rustc ?? 'version not recognized', commit: i.commit, signals: i.confidence, positions: i.locs.size, source_files: i.files.length, functions: localFns(w).length, crates: i.crates.slice(0, a.limit), ...(a.files ? { files: i.files } : {}) } }; }
      const i = rustInfo(x);
      if (!i.isRust) return { data: 'No Rust compilation hint.' };
      if (a.locations) { const re = new RegExp(a.locations, 'i'), an = x.analysis; return { data: [...i.locs.values()].filter((l) => re.test(l.file)).slice(0, a.limit).map((l) => ({ address: x.program.fmt(l.addr), position: `${l.file.replace(/\\/g, '/')}:${l.line}:${l.col}`, functions: [...new Set(an.xrefs.toRange(l.addr).map((r) => an.containing(r.from)).filter(Boolean).map((f) => rustPath(x, f!, i)))].slice(0, 4) })) }; }
      const by = { project: 0, dependency: 0, std: 0, inferred: 0 };
      for (const v of i.funcs.values()) { by[v.primary.origin]++; if (v.deduced) by.inferred++; }
      return { data: { rustc: i.rustc ?? 'version not recognized', commit: i.commit, signals: i.confidence, symbols: i.stripped ? 'stripped' : 'present', panic: i.panicStrategy, positions: i.locs.size, source_files: i.files.length, project_root: i.projectRoot, functions: x.analysis.funcs.size, attached: by, crates: i.crates.map((k) => ({ name: k.name, version: k.version, source: k.source, files: k.files || '' })), ...(a.files ? { files: i.files } : {}) }, limits: [LIMIT] };
    },
  },
  {
    name: 'rust_decompile', group: 'rust', title: 'Decompile to Rust', core: true, desc: 'Translates native functions into Rust: panic!/assert! with file:line, &str literals, match, labeled loops without goto, atomics, inferred structures. Applies to any native binary.', input: { target: TARGET, func: t.strs('names, paths or addresses', { req: true, alias: ['address', 'name'] }), timeout: t.int('seconds per function', { def: 60 }) },
    run: async (a, c) => {
      const x = c.target(), out: string[] = [], limits = new Set<string>([LIMIT]);
      if (isWasm(x)) { const w = wasmOf(x); for (const q of a.func) { const r = rustFromWasm(w, wasmFind(w, q)); out.push(r.code); if (r.note) limits.add(`${r.path}: fallback to pseudo-code (${r.note})`); } return { text: out.join('\n\n'), limits: [...limits] }; }
      for (const q of a.func) { let f; try { f = x.func(q); } catch (e: any) { if (a.func.length === 1) throw e; out.push(`// ${q}: ${e.message}`); limits.add(`not found: ${q}`); continue; } const r = await decompileRust(x, f, { signal: c.signal, timeoutMs: a.timeout * 1000 }); out.push(r.code); if (!r.ok) limits.add(`${r.path}: fallback to pseudo-C`); }
      return { text: out.join('\n\n'), limits: [...limits] };
    },
  },
  {
    name: 'rust_functions', group: 'rust', title: 'Rust functions', desc: 'Functions grouped by origin (project, dependency, std), with path and source.', input: { target: TARGET, origin: t.oneOf(['project', 'dependency', 'std', 'unknown', 'all'], 'origin', { def: 'project' }), filter: t.str('regex'), offset: t.int('offset', { def: 0 }), limit: t.int('count', { def: 100 }) },
    run: (a, c) => {
      const x = c.target(), re = a.filter ? new RegExp(a.filter, 'i') : null;
      if (isWasm(x)) { const l = localFns(wasmOf(x)).filter((f) => !re || re.test(f.name)); return { data: l.slice(a.offset, a.offset + a.limit).map((f) => ({ index: f.index, name: f.name, size: f.end - f.start, exports: f.exports.join(', ') })), limits: l.length > a.limit ? [`${plural(l.length, 'function')} in total`] : [] }; }
      const i = rustInfo(x);
      if (!i.isRust) throw new InputError('No Rust compilation hint.');
      const l = x.analysis.list.filter((f) => { if (f.isImport) return false; const s = i.funcs.get(f.addr); const o = s?.primary.origin ?? 'unknown'; return (a.origin === 'all' || o === a.origin) && (!re || re.test(rustPath(x, f, i) + ' ' + (s?.primary.file ?? ''))); });
      return { data: l.slice(a.offset, a.offset + a.limit).map((f) => { const s = i.funcs.get(f.addr); return { address: x.program.fmt(f.addr), path: rustPath(x, f, i), source: s?.primary.file ? `${s.primary.file}:${s.primary.line}` : '', crate: s ? `${s.primary.crate}${s.primary.version ? ' ' + s.primary.version : ''}${s.deduced ? ' (inferred)' : ''}` : '', size: f.size }; }), limits: l.length > a.limit ? [`${plural(l.length, 'function')} in total`] : [] };
    },
  },
  {
    name: 'rust_project', group: 'rust', title: 'Rebuild a Cargo project', slow: true, writes: true, desc: 'Decompiles all the project\'s code into Rust in a new folder: recovered source tree, Cargo.toml with dependencies and versions, report.', input: { target: TARGET, out: t.req('output folder (must not exist)'), deps: t.bool('also include the dependencies', { def: false }), max: t.int('maximum number of functions', { def: 20000 }) },
    run: async (a, c) => { c.session.need('write', 'the project export'); if (isWasm(c.target())) return { data: exportWasm(wasmOf(c.target()), c.session.path(a.out), c.target().name, a.max), limits: [LIMIT] }; return { data: await exportProject(c.target(), c.session.path(a.out), { deps: a.deps, max: a.max, signal: c.signal, progress: c.progress }), limits: [LIMIT] }; },
  },
];

/** Rust project of a WebAssembly module: one file per batch of functions, verification report. */
function exportWasm(w: Wasm, out: string, name: string, max: number) {
  if (existsSync(out)) throw new InputError(`“${out}” already exists: choose a new folder.`);
  const info = wasmRust(w), all = localFns(w), l = all.slice(0, max), mods = new Map<string, string[]>();
  let ok = 0, rep = 0;
  for (const f of l) { const r = rustFromWasm(w, f); if (r.ok) ok++; if (r.note) rep++; const m = r.path.match(/^(?:<.*? as )?([A-Za-z_]\w*)::/)?.[1] ?? `functions_${String(Math.floor(f.index / 200)).padStart(3, '0')}`; mods.set(m, [...(mods.get(m) ?? []), r.code]); }
  mkdirSync(join(out, 'src'), { recursive: true });
  for (const [m, c] of mods) writeFileSync(join(out, 'src', `${m}.rs`), c.join('\n\n') + '\n');
  writeFileSync(join(out, 'src', 'lib.rs'), [...mods.keys()].sort().map((m) => `mod ${m};`).join('\n') + '\n');
  const nm = (w.moduleName || name).replace(/\.wasm$/i, '').replace(/[^\w-]+/g, '-').toLowerCase() || 'module';
  writeFileSync(join(out, 'Cargo.toml'), `[package]\nname = "${nm}"\nversion = "0.0.0"\nedition = "2021"\n\n[lib]\ncrate-type = ["cdylib"]\n\n[dependencies]\n${info.crates.map((k) => `${k.name} = "=${k.version}"`).join('\n')}\n`);
  writeFileSync(join(out, 'REPORT.md'), `# ${name}\n\n- target: WebAssembly\n- rustc: ${info.rustc ?? 'unknown'}${info.commit ? ` (commit ${info.commit})` : ''}\n- functions: ${l.length}, verified complete: ${ok}, in pseudo-code: ${rep}\n`);
  return { folder: out, functions: l.length, ...(all.length > l.length ? { not_exported: `${plural(all.length - l.length, 'function')} beyond the first ${l.length} (raise “max”)` } : {}), verified_complete: ok, pseudo_code: rep, modules: mods.size, crates: info.crates.length };
}
