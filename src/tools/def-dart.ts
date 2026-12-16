// Dart and Flutter: what a compiled application tells about itself, and the source code that a debug build carries.
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET } from './def-session.ts';
import { isBox } from './inside.ts';
import { openArchive } from '../archive/archive.ts';
import { identify } from '../formats/identify.ts';
import { dartKernel, dartNames, dartPackages, dartSnapshots, dartStrings, dartVersion, isKernel, type DartKernel, type Snapshot } from '../managed/dart.ts';
import { cutText, plural } from '../util/cut.ts';

const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };
interface Part { path: string; size: number; read: () => Buffer }
const APP = /(?:^|\/)(?:libapp\.so|app\.so|App\.framework\/(?:Versions\/\w+\/)?App|kernel_blob\.bin|[^/]+\.(?:dill|aot))$/, ENGINE = /(?:^|\/)(?:libflutter\.so|libflutter_linux_gtk\.so|flutter_windows\.dll|Flutter(?:MacOS)?\.framework\/(?:Versions\/\w+\/)?Flutter(?:MacOS)?)$/;
/** Files of a Flutter application: its compiled code for each processor, the engine. Packages inside the package too (XAPK, APKS). */
function partsOf(b: Buffer, type: string, name: string, depth = 0): Part[] {
  const a = openArchive(b, type, name), out: Part[] = []; if (!a) return out;
  for (const e of a.entries) {
    if (e.dir) continue; if (APP.test(e.path) || ENGINE.test(e.path)) out.push({ path: e.path, size: e.size, read: e.read });
    else if (depth < 2 && /\.(?:apk|ipa|aab)$/i.test(e.path) && e.size < 1e9) { try { const d = e.read(); for (const q of partsOf(d, identify(d, e.path).type, e.path, depth + 1)) out.push({ ...q, path: `${e.path}/${q.path}` }); } catch { /* unreadable nested package */ } }
  }
  return out;
}
interface Dart { where?: string; others: string[]; size: number; snaps: Snapshot[]; strings: { off: number; text: string }[]; kernel?: DartKernel; version?: string; engine?: string }
const dartOf = (x: Target): Dart => x.slot('dart', () => {
  let b = x.data, where: string | undefined, others: string[] = [], version: string | undefined, engine: string | undefined;
  if (isBox(x)) {
    const l = partsOf(b, x.ident.type, x.name), apps = l.filter((p) => APP.test(p.path)), eng = l.find((p) => ENGINE.test(p.path)), best = apps.find((p) => /\.(?:bin|dill)$/.test(p.path)) ?? apps.find((p) => /arm64|aarch64/.test(p.path)) ?? apps[0];
    if (!best && !eng) throw new InputError(`“${x.name}” holds no Dart code (no libapp.so, App.framework or kernel file).`);
    if (eng) { version = dartVersion(eng.read()); engine = eng.path; }
    if (best) { b = best.read(); where = best.path; others = apps.filter((p) => p !== best).map((p) => p.path); } else b = Buffer.alloc(0);
  }
  if (isKernel(b)) { let k: DartKernel; try { k = dartKernel(b); } catch (e: any) { throw new InputError(e.message); } return { where, others, size: b.length, snaps: [], strings: k.strings.map((text) => ({ off: -1, text })), kernel: k, version, engine }; }
  const snaps = dartSnapshots(b); version ??= dartVersion(b);
  if (!snaps.length && !version && !where) throw new InputError(`“${x.name}” holds no Dart snapshot.${x.isNative ? ' Flutter puts it in libapp.so (Android, Linux), app.so (Windows) or App.framework/App (iOS, macOS): give the whole package, or that file.' : ''}`);
  const seen = new Set<string>(), strings: Dart['strings'] = []; for (const s of snaps) for (const q of dartStrings(b, s)) if (!seen.has(q.text)) { seen.add(q.text); strings.push(q); }
  return { where, others, size: b.length, snaps, strings, version, engine };
});

export const dartTools: Tool[] = [{
  name: 'dart', group: 'managed', title: 'Dart and Flutter',
  desc: 'Flutter applications and Dart programs, from the whole package (APK, AAB, IPA…), libapp.so, App.framework/App, or a kernel file (.dill, kernel_blob.bin). Compiled code: exact version of the Dart runtime, build options, packages and libraries it is made of, names of classes and members, every string with its offset (read from the snapshot itself). Debug builds: the original source code (view=source, out= writes the files). The machine code is read with the native tools (functions, decompile).',
  input: { target: TARGET, view: t.oneOf(['overview', 'packages', 'libraries', 'classes', 'members', 'strings', 'source'] as const, 'view', { def: 'overview' }), name: t.str('source: file (end of its address), e.g. main.dart'), filter: t.str('regex'), out: t.str('source: folder to write the files in (must not exist)'), offset: t.int('offset', { def: 0, min: 0 }), limit: t.int('count', { def: 100, min: 1, max: 1_000_000 }) },
  run: (a, c) => {
    const x = c.target(), d = dartOf(x), f = rx(a.filter), texts = d.strings.map((s) => s.text), where = d.where ? [`read in ${d.where}${d.others.length ? ` (also there: ${d.others.join(', ')})` : ''}`] : [];
    const list = (l: any[], one: string, key = (v: any): string => String(v)): any => { const hit = l.filter((v) => !f || f.test(key(v))); return hit.length ? { data: hit.slice(a.offset, a.offset + a.limit), limits: [...where, ...(hit.length > a.offset + a.limit ? [`${plural(hit.length, one, one.endsWith('y') ? `${one.slice(0, -1)}ies` : one.endsWith('s') ? `${one}es` : `${one}s`)} in all (offset/limit)`] : [])] } : { data: l.length ? `No ${one} matches ${a.filter}.` : `No ${one} found.`, limits: where }; };
    if (a.view === 'source') {
      const l = d.kernel?.sources.filter((s) => s.text) ?? []; if (!l.length) return { data: d.kernel ? 'This kernel file carries no source text.' : 'Compiled for release: the source code is not in the application. A debug build (kernel_blob.bin) would carry it.', limits: where, next: ['dart view=classes', 'functions'] };
      if (a.out) {
        c.session.need('write', 'writing the sources'); const dir = c.session.path(a.out); if (existsSync(dir)) throw new InputError(`“${dir}” already exists: choose another folder.`); let n = 0;
        for (const s of l) { if (f && !f.test(s.uri)) continue; const rel = s.uri.replace(/^[a-z+.-]+:\/*/i, (m) => `${m.replace(/[:/]+/g, '')}/`).split(/[\\/]+/).map((q) => q.replace(/[<>:"|?*\0-\x1f]/g, '_').replace(/^\.+$/, '_')).filter(Boolean).join('/') || 'unnamed.dart', to = join(dir, rel); mkdirSync(dirname(to), { recursive: true }); writeFileSync(existsSync(to) ? `${to}.${n}` : to, s.text); n++; }
        return { data: { folder: dir, files: n }, limits: where };
      }
      if (a.name) { const hit = l.find((s) => s.uri === a.name) ?? l.find((s) => s.uri.endsWith(`/${a.name}`)) ?? l.find((s) => s.uri.toLowerCase().includes(String(a.name).toLowerCase())); if (!hit) throw new InputError(`No source file “${a.name}” (view=source lists them).`); return { text: hit.text, data: { file: hit.uri, source: hit.text }, limits: where }; }
      return list(l.map((s) => ({ file: s.uri, lines: s.text.split('\n').length, size: s.text.length })), 'file', (v) => v.file);
    }
    if (a.view === 'strings') return list(d.strings.map((s) => ({ ...(s.off >= 0 ? { offset: `0x${s.off.toString(16)}` } : {}), text: cutText(s.text, 400) })), 'string', (v) => v.text);
    const p = dartPackages(d.kernel ? [...texts, ...d.kernel.sources.map((s) => s.uri)] : texts);
    if (a.view === 'packages') return list(p.packages, 'package', (v) => v.package);
    if (a.view === 'libraries') return list([...p.libraries, ...p.core], 'library');
    const n = dartNames(texts); if (a.view === 'classes') return list(n.classes, 'class'); if (a.view === 'members') return list(n.members, 'member');
    const app = p.packages.find((q) => q.kind === 'the application'), main = d.snaps.find((s) => /AOT|JIT/.test(s.kind)) ?? d.snaps[0], bare = !d.kernel && d.strings.length > 500 && p.packages.filter((q) => q.kind !== 'Flutter SDK').length === 0;
    return {
      data: {
        ...(d.where ? { code: `${d.where} (${d.size} bytes)` } : {}), ...(app ? { application: app.package } : {}), ...(d.version ? { dart: d.version } : {}), ...(d.engine ? { engine: d.engine } : {}),
        ...(d.kernel ? { format: `Dart kernel, version ${d.kernel.version}`, libraries: d.kernel.libraries, source_files: d.kernel.sources.filter((s) => s.text).length } : main ? { snapshot: `${main.kind} (${d.snaps.length})`, runtime_hash: main.hash, options: main.options } : {}),
        ...(p.packages.length ? { packages: p.packages.slice(0, 40).map((q) => `${q.package} (${plural(q.libraries, 'library', 'libraries')}${q.kind === 'package' ? '' : `, ${q.kind}`})`) } : {}), strings: d.strings.length, classes: n.classes.length, members: n.members.length, ...(bare ? { names: 'no package address among the strings: names were probably removed (--obfuscate)' } : {}),
      },
      limits: [...where, ...(p.packages.length > 40 ? [`${plural(p.packages.length, 'package')} in all (view=packages)`] : []), ...(d.kernel ? [] : [main ? 'the link between these names and the machine code depends on the exact runtime version: names are listed, functions stay unnamed in the native tools' : 'this file is the Flutter engine: the application is in libapp.so or App.framework'])],
      next: d.kernel ? ['dart view=source', 'dart view=packages'] : ['dart view=packages', 'dart view=classes filter=…', 'dart view=strings filter=http', 'secrets'],
    };
  },
}];
