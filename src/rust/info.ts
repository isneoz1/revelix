// Reconnaissance d'un binaire Rust : compilateur, crates, positions de panique (fichier:ligne:colonne),
// tranches &str, tableaux de format, rattachement des fonctions à leur fichier source.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { inflateSync } from 'node:zlib';
import { enginesDir } from '../util/paths.ts';
import type { Program } from '../native/program.ts';
import type { Analysis, Func } from '../native/analyze.ts';
import { XK } from '../native/analyze.ts';
import { demangle } from '../native/demangle.ts';

export interface RustLoc { addr: number; file: string; line: number; col: number }
export interface SourceRef { file: string; line: number; col: number; origin: 'projet' | 'dépendance' | 'std'; crate: string; version?: string; module: string }
export interface RustInfo {
  isRust: boolean; confidence: string[]; rustc?: string; commit?: string; host?: string; crates: { name: string; version: string; source: string; files: number }[]; files: string[];
  locs: Map<number, RustLoc>; pieces: Map<number, string[]>; funcs: Map<number, { primary: SourceRef; refs: SourceRef[]; deduced: boolean }>; panicStrategy: string; auditable?: any; mainFn?: number; projectRoot?: string; stripped: boolean;
}

/** Correspondance commit → version, tirée des étiquettes officielles du dépôt rust-lang/rust. */
let commits: Record<string, string> | undefined;
export const rustcVersion = (c: string): string | undefined => (commits ??= JSON.parse(readFileSync(join(enginesDir(), 'types', 'rustc.json'), 'utf8')) as Record<string, string>)[c];

const norm = (s: string) => s.replace(/\\/g, '/');
/** Rattache un chemin source à une crate et un module. */
export function sourceOf(file: string, line = 0, col = 0): SourceRef {
  const f = norm(file);
  let m = f.match(/(?:^|\/)rustc\/[0-9a-f]{8,40}\/(?:\/)?library\/([\w-]+)\/src\/(.+)\.rs$/) ?? f.match(/(?:^|\/)library\/(core|alloc|std|proc_macro|test|panic_unwind|panic_abort|unwind|portable-simd|backtrace|stdarch)\/(?:crates\/\w+\/)?src\/(.+)\.rs$/);
  const mod = (p: string) => p.replace(/\/mod$/, '').replace(/^(lib|main)$/, '').split('/').filter(Boolean).map((x) => x.replace(/-/g, '_')).join('::');
  if (m) return { file: f, line, col, origin: 'std', crate: m[1], module: [m[1], mod(m[2])].filter(Boolean).join('::') };
  m = f.match(/(?:registry\/src\/[^/]+|vendor|third_party\/rust[^/]*)\/([A-Za-z][\w-]*?)-(\d+\.\d+\.\d+[^/]*)\/(?:src\/)?(.+)\.rs$/);
  if (m) return { file: f, line, col, origin: 'dépendance', crate: m[1], version: m[2], module: [m[1].replace(/-/g, '_'), mod(m[3])].filter(Boolean).join('::') };
  m = f.match(/git\/checkouts\/([\w-]+?)-[0-9a-f]{8,}\/([0-9a-f]+)\/(?:(.*?)\/)?(?:src\/)?([^/]+(?:\/[^/]+)*)\.rs$/);
  if (m) return { file: f, line, col, origin: 'dépendance', crate: m[1], version: `git ${m[2]}`, module: [m[1].replace(/-/g, '_'), mod(m[4])].filter(Boolean).join('::') };
  m = f.match(/^\/rust\/deps\/([A-Za-z][\w-]*?)-(\d[^/]*)\/src\/(.+)\.rs$/);
  if (m) return { file: f, line, col, origin: 'std', crate: m[1], version: m[2], module: [m[1].replace(/-/g, '_'), mod(m[3])].filter(Boolean).join('::') };
  m = f.match(/(?:^|\/)([\w-]+)\/src\/(.+)\.rs$/);
  if (m && !/^(src)$/.test(m[1])) return { file: f, line, col, origin: 'projet', crate: m[1], module: [m[1].replace(/-/g, '_'), mod(m[2])].filter(Boolean).join('::') };
  m = f.match(/^(?:\.\/)?src\/(.+)\.rs$/);
  return { file: f, line, col, origin: 'projet', crate: 'crate', module: ['crate', m ? mod(m[1]) : mod(f.replace(/\.rs$/, '').split('/').slice(-2).join('/'))].filter(Boolean).join('::') };
}

const TXT = /^[\x20-\x7e\t\n\r -￿]*$/;
/** Lit une tranche &str (pointeur, longueur) à partir d'une adresse de texte. */
export function strSlice(p: Program, a: number, len: number): string | null {
  if (len <= 0 || len > 65536) return null;
  const s = p.seg(a);
  if (!s || a + len > s.start + s.data.length) return null;
  const b = p.read(a, len);
  if (!b || b.length < len) return null;
  const t = Buffer.from(b).toString('utf8');
  if (t.includes('�') || !TXT.test(t)) return null;
  return t;
}

export function analyzeRust(p: Program, an?: Analysis): RustInfo {
  const info: RustInfo = { isRust: false, confidence: [], crates: [], files: [], locs: new Map(), pieces: new Map(), funcs: new Map(), panicStrategy: '', stripped: true };
  const buf = Buffer.from(p.file.buffer, p.file.byteOffset, p.file.byteLength);
  // Indices généraux
  const cm = buf.toString('latin1', 0, Math.min(buf.length, 256 << 20));
  const c = cm.match(/\/rustc\/([0-9a-f]{40})\//);
  if (c) { info.commit = c[1]; info.rustc = rustcVersion(c[1]); info.confidence.push(`chemin /rustc/${c[1].slice(0, 12)}…`); }
  const tc = cm.match(/toolchains[\\/]((?:nightly|beta|stable|\d+\.\d+(?:\.\d+)?)[\w.-]{0,60}?)-((?:x86_64|aarch64|i686|armv7|arm|riscv64gc|powerpc64le|s390x|loongarch64|wasm32)-[\w-]{3,40}?)[\\/]/);
  if (tc) { info.rustc ??= tc[1]; info.host = tc[2]; info.confidence.push(`chaîne d’outils ${tc[1]}`); }
  const v = cm.match(/rustc version (\d+\.\d+\.\d+[^\0)]{0,60}\)?)/);
  if (v) { info.rustc = v[1]; info.confidence.push('commentaire du compilateur'); }
  if (/rust_eh_personality|__rust_alloc|rust_begin_unwind|RUST_BACKTRACE|rust_panic/.test(cm)) info.confidence.push('symboles ou variables d’exécution Rust');
  if (/called `Option::unwrap\(\)` on a `None` value|called `Result::unwrap\(\)` on an `Err` value|index out of bounds: the len is/.test(cm)) info.confidence.push('messages de panique de core');
  if (/\.cargo[\\/]registry[\\/]src/.test(cm)) info.confidence.push('chemins du registre Cargo');
  info.isRust = info.confidence.length > 0;
  if (!info.isRust) return info;
  info.panicStrategy = /rust_eh_personality|panic_unwind/.test(cm) ? 'unwind (probable)' : /panic_abort|panic in a function that cannot unwind/.test(cm) && !/panic_unwind/.test(cm) ? 'abort (possible)' : '';
  info.stripped = ![...p.symsAt.values()].some((s) => /^(_ZN|_R)/.test(s.name) && s.source !== 'plt');
  // cargo-auditable
  for (const s of p.segs) if (/dep-v0/.test(s.name)) { try { info.auditable = JSON.parse(inflateSync(s.data).toString('utf8')); } catch { /* section illisible */ } }

  // Positions core::panic::Location et tableaux &[&str]
  const ps = p.psize, files = new Set<string>();
  const visit = (a: number, t: number) => {
    const s = p.seg(t);
    if (!s || s.name === 'HEADER' || t - s.start >= s.data.length) return;
    const len = p.num(a + ps, ps);
    if (len < 4 || len > 400) return;
    const line = p.num(a + 2 * ps, 4), col = p.num(a + 2 * ps + 4, 4);
    if (line > 0 && line < 1_000_000 && col > 0 && col < 5000) {
      const txt = strSlice(p, t, len);
      if (txt && /\.rs$/.test(txt)) { info.locs.set(a, { addr: a, file: txt, line, col }); files.add(norm(txt)); }
    }
  };
  if (p.ptrs.size) for (const [a, t] of p.ptrs) visit(a, t);
  else for (const s of p.segs) { if (s.x || !s.data.length || s.name === 'HEADER') continue; for (let o = 0; o + 2 * ps + 8 <= s.data.length; o += ps) { const t = p.ptr(s.start + o); if (t > 0x1000 && p.mapped(t)) visit(s.start + o, t); } }
  info.files = [...files].sort();
  const pieceAt = (a: number): string[] | null => {
    const out: string[] = [];
    for (let i = 0; i < 64; i++) {
      const at = a + i * 2 * ps, t = p.ptrs.get(at) ?? (p.ptrs.size ? 0 : p.ptr(at)), len = p.num(at + ps, ps);
      if (!t || !p.mapped(t) || len > 4096) break;
      if (info.locs.has(at) && i > 0) break;
      const s = len === 0 ? '' : strSlice(p, t, len);
      if (s === null) break;
      out.push(s);
    }
    return out.length ? out : null;
  };
  (info as any).pieceAt = pieceAt;

  // Crates
  const crates = new Map<string, { name: string; version: string; source: string; files: number }>();
  for (const f of info.files) { const s = sourceOf(f); if (s.origin === 'dépendance') { const k = `${s.crate}@${s.version}`; const e = crates.get(k) ?? { name: s.crate, version: s.version!, source: s.version!.startsWith('git') ? 'git' : 'crates.io', files: 0 }; e.files++; crates.set(k, e); } }
  for (const m of cm.matchAll(/(?:registry[\\/]src[\\/][^\\/\0]{4,60}|vendor)[\\/]([A-Za-z][\w-]{0,60}?)-(\d+\.\d+\.\d+[\w.+-]{0,30}?)[\\/]/g)) { const k = `${m[1]}@${m[2]}`; if (!crates.has(k)) crates.set(k, { name: m[1], version: m[2], source: 'crates.io', files: 0 }); }
  for (const q of info.auditable?.packages ?? []) { const k = `${q.name}@${q.version}`; if (!crates.has(k)) crates.set(k, { name: q.name, version: q.version, source: q.source ?? 'auditable', files: 0 }); }
  info.crates = [...crates.values()].sort((a, b) => a.name.localeCompare(b.name));
  const proj = info.files.map((f) => sourceOf(f)).filter((s) => s.origin === 'projet').map((s) => s.file);
  if (proj.length) { const pre = proj.reduce((a, b) => { let i = 0; while (i < a.length && a[i] === b[i]) i++; return a.slice(0, i); }); info.projectRoot = pre.slice(0, pre.lastIndexOf('/') + 1); }

  if (an) attribute(p, an, info);
  return info;
}

/** Rattache chaque fonction à son fichier source. */
function attribute(p: Program, an: Analysis, info: RustInfo) {
  const refs = new Map<number, SourceRef[]>();
  for (const l of info.locs.values()) {
    for (const x of an.xrefs.toRange(l.addr)) {
      if (x.kind === XK.PTR) continue;
      const f = an.containing(x.from);
      if (f) refs.set(f.addr, [...(refs.get(f.addr) ?? []), sourceOf(l.file, l.line, l.col)]);
    }
  }
  const rank = { projet: 0, dépendance: 1, std: 2 };
  for (const [a, rs] of refs) {
    // Le code en ligne (std, dépendances) laisse ses propres positions : on garde l'origine la plus proche du projet.
    const best = rs.reduce((m, r) => Math.min(m, rank[r.origin]), 9);
    const cand = rs.filter((r) => rank[r.origin] === best);
    const count = new Map<string, number>();
    for (const r of cand) count.set(r.file, (count.get(r.file) ?? 0) + 1);
    const file = [...count].sort((x, y) => y[1] - x[1])[0][0];
    const primary = cand.filter((r) => r.file === file).sort((x, y) => x.line - y.line)[0];
    info.funcs.set(a, { primary, refs: rs, deduced: false });
  }
  // Symboles présents : le chemin démanglé prime.
  for (const f of an.list) {
    const d = demangle(f.name);
    if (!d || !/^(_ZN|_R|__ZN|__R)/.test(f.name)) continue;
    if (info.funcs.has(f.addr)) continue;
    const root = d.replace(/^<+/, '').replace(/^(?:&|mut |dyn |\*const |\*mut |\[|\()+/, '').split(/::|<| |>/)[0];
    const std = /^(core|alloc|std|compiler_builtins|hashbrown|rustc_demangle|addr2line|gimli|object|miniz_oxide|panic_unwind|memchr)$/.test(root);
    const crate = info.crates.find((c) => c.name.replace(/-/g, '_') === root);
    info.funcs.set(f.addr, { primary: { file: '', line: 0, col: 0, origin: std ? 'std' : crate ? 'dépendance' : 'projet', crate: root, version: crate?.version, module: d.replace(/<.*$/, '').split('::').slice(0, -1).join('::') || root }, refs: [], deduced: false });
  }
  // Voisinage : entre deux fonctions de la même crate, on propose la même origine.
  const list = an.list;
  for (let i = 0; i < list.length; i++) {
    if (info.funcs.has(list[i].addr)) continue;
    let a: any, b: any;
    for (let k = i - 1; k >= 0 && k > i - 8; k--) { const q = info.funcs.get(list[k].addr); if (q && !q.deduced) { a = q; break; } }
    for (let k = i + 1; k < list.length && k < i + 8; k++) { const q = info.funcs.get(list[k].addr); if (q && !q.deduced) { b = q; break; } }
    if (a && b && a.primary.crate === b.primary.crate) info.funcs.set(list[i].addr, { primary: { ...(a.primary.file === b.primary.file ? a.primary : { ...a.primary, file: '', module: a.primary.crate.replace(/-/g, '_') }), line: 0, col: 0 }, refs: [], deduced: true });
  }
}

/** Nom proposé pour une fonction sans symbole. */
export function suggestName(p: Program, f: Func, info: RustInfo): string | null {
  const s = info.funcs.get(f.addr);
  if (!s || s.deduced || !s.primary.file) return null;
  return `${s.primary.module}::fn_l${s.primary.line}_${p.va(f.addr).toString(16)}`;
}
