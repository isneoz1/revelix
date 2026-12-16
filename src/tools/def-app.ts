// Applications and packages: application folder (Electron, Qt, Unity, .NET…), software packages, native dependencies,
// traces left in a shipped build, application graph, endpoints.
import { existsSync, readFileSync, readdirSync, statSync, openSync, readSync, closeSync } from 'node:fs';
import { basename, dirname, extname, join, relative } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import type { Tool, Ctx } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { contents, newLeft, leftNotes } from '../archive/contents.ts';
import { isBox, ownStrings, piecesOf, MEDIA } from './inside.ts';
import { openArchive, asar, type Archive } from '../archive/archive.ts';
import { gunzipTolerant, parsePlistAny, readText } from '../util/files.ts';
import { identify } from '../formats/identify.ts';
import { isPe, parsePe } from '../formats/pe.ts';
import { isElf, parseElf } from '../formats/elf.ts';
import { isMacho, isFat, fatSlices, parseMacho } from '../formats/macho.ts';
import { parseJs, walk } from '../web/js.ts';
import { harSummary } from '../formats/misc.ts';
import { stringsIn } from '../formats/strtables.ts';
import { findSecrets } from '../native/triage.ts';
import { hardening } from './def-native.ts';
import { manifestInfo } from '../formats/manifests.ts';
import { isMitm, mitmFlows, sazSessions } from '../formats/captures.ts';
import { debReport, vsixReport, macPkgReport, ociReport, ociFromArchive, ociFromDir, dockerSaveReport, ociKind } from '../formats/pkginfo.ts';
import { cutList, cutText, plural } from '../util/cut.ts';
import { frameworks, insideBinary, sdks, techLines } from '../formats/frameworks.ts';
import { dated, libraries, technologies } from '../web/tech.ts';
import { fromFiles, parsePages, scriptsIn, seenIn } from '../web/site.ts';
import { sizeText } from '../util/bin.ts';

// Package metadata readers in linear time (each names the expression it stands for)
/** /app[^/]*\.asar$/: "app" in the last path component, which ends with ".asar" after it. */
const asarName = (s: string): boolean => { const c = s.slice(s.lastIndexOf('/') + 1), i = c.indexOf('app'); return c.endsWith('.asar') && i >= 0 && i + 3 <= c.length - 5; };
/** /<K[^>]*>([^<]*)</: the text after the first "<K" tag; the later ones share its outcome. */
export function tagText(s: string, k: string): string | undefined {
  const i = s.indexOf('<' + k);
  if (i < 0) return undefined;
  const g = s.indexOf('>', i + k.length + 1);
  if (g < 0) return undefined;
  const q = s.indexOf('<', g + 1);
  return q < 0 ? undefined : s.slice(g + 1, q);
}
/** /<repository[^>]*url="([^"]+)"/: the last url="..." with a value in the first <repository tag that has one; tags sharing a ">" share the outcome. */
export function repoUrl(s: string): string | undefined {
  for (let i = s.indexOf('<repository'); i >= 0; ) {
    let g = s.indexOf('>', i + 11);
    if (g < 0) g = s.length;
    const tag = s.slice(i + 11, g);
    for (let u = tag.lastIndexOf('url="'); u >= 0; u = u > 0 ? tag.lastIndexOf('url="', u - 1) : -1) {
      const at = i + 11 + u + 5, q = s.indexOf('"', at);
      if (q > at) return s.slice(at, q);
    }
    i = s.indexOf('<repository', g);
  }
  return undefined;
}
/** /version: !ruby[^\n]*\n\s+version: ['"]?([^'"\n]+)/: the occurrences on one line share what follows it. */
export function rubyVersion(s: string): string | undefined {
  const after = /\s+version: ['"]?([^'"\n]+)/y;
  for (let i = s.indexOf('version: !ruby'); i >= 0; ) {
    const nl = s.indexOf('\n', i + 14);
    if (nl < 0) return undefined;
    after.lastIndex = nl + 1;
    const m = after.exec(s);
    if (m) return m[1];
    i = s.indexOf('version: !ruby', nl + 1);
  }
  return undefined;
}

const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };
/** Files of a folder (relative paths, “/”), without following links. */
type Walk = { path: string; size: number }[] & { capped?: boolean; unreadable?: number };
function files(root: string, max = 20000): Walk {
  const out = [] as Walk, todo = [root];
  let bad = 0;
  while (todo.length && out.length < max) { const d = todo.pop()!; let l; try { l = readdirSync(d, { withFileTypes: true }); } catch { bad++; continue; } for (const e of l) { const p = join(d, e.name); if (e.isDirectory()) { if (e.name !== '.git' && e.name !== 'node_modules') todo.push(p); else out.push({ path: relative(root, p).replace(/\\/g, '/') + '/', size: 0 }); } else if (e.isFile()) { try { out.push({ path: relative(root, p).replace(/\\/g, '/'), size: statSync(p).size }); } catch { bad++; } } } }
  if (todo.length) out.capped = true; // folders left unexamined
  if (bad) out.unreadable = bad;
  return out;
}
/** What a folder walk left out, in sentences. */
const walkNote = (l: Walk, max: number): string[] => [...(l.capped ? [`more than ${max.toLocaleString('en-US')} files: the folder walk stopped, deeper folders were not examined`] : []), ...(l.unreadable ? [`${plural(l.unreadable, 'folder')} or files unreadable`] : [])];
const head = (p: string, n = 4096): Buffer => { const b = Buffer.alloc(n), fd = openSync(p, 'r'); try { return b.subarray(0, readSync(fd, b, 0, n, 0)); } finally { closeSync(fd); } };

// ---------- Electron ----------
const FUSES = ['RunAsNode', 'EnableCookieEncryption', 'EnableNodeOptionsEnvironmentVariable', 'EnableNodeCliInspectArguments', 'EnableEmbeddedAsarIntegrityValidation', 'OnlyLoadAppFromAsar', 'LoadBrowserProcessSpecificV8Snapshot', 'GrantFileProtocolExtraPrivileges', 'WasmTrapHandlers'];
export function electronFuses(b: Buffer): Record<string, string> | null {
  const i = b.indexOf('dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX');
  if (i < 0) return null;
  const p = i + 32, n = b[p + 1], out: Record<string, string> = { version: String(b[p]) };
  for (let k = 0; k < n && k < 32; k++) { const c = String.fromCharCode(b[p + 2 + k]); out[FUSES[k] ?? `fuse ${k}`] = c === '1' ? 'enabled' : c === '0' ? 'disabled' : c === 'r' ? 'removed' : `0x${b[p + 2 + k].toString(16)}`; }
  return out;
}
/** IPC channels, window preferences and exposed APIs in the code of an Electron application. */
export function electronCode(list: { path: string; text: string }[]): any {
  const r: any = { windows: [], ipc_main: [], ipc_renderer: [], exposed_apis: [], protocols: [], external_opens: 0, updates: [], alerts: [] };
  for (const { path, text } of list) {
    let ast: any;
    try { ast = parseJs(text); } catch { continue; }
    const str = (n: any): string | undefined => (n?.type === 'Literal' ? String(n.value) : n?.type === 'TemplateLiteral' ? n.quasis.map((q: any) => q.value.cooked).join('${…}') : undefined);
    walk(ast, (n: any) => {
      if (n.type === 'NewExpression' && (n.callee.name === 'BrowserWindow' || n.callee.property?.name === 'BrowserWindow')) {
        const o = n.arguments[0]?.properties?.find((p: any) => (p.key?.name ?? p.key?.value) === 'webPreferences')?.value, prefs: any = {};
        for (const p of o?.properties ?? []) { const k = p.key?.name ?? p.key?.value; if (k && p.value?.type === 'Literal') prefs[k] = p.value.value; else if (k && p.value?.type === 'UnaryExpression') prefs[k] = p.value.operator === '!' ? !p.value.argument.value : undefined; else if (k) prefs[k] = '(computed)'; }
        r.windows.push({ file: path, preferences: prefs });
        if (prefs.nodeIntegration === true) r.alerts.push(`${path}: nodeIntegration enabled`);
        if (prefs.contextIsolation === false) r.alerts.push(`${path}: contextIsolation disabled`);
        if (prefs.webSecurity === false) r.alerts.push(`${path}: webSecurity disabled`);
        if (prefs.sandbox === false) r.alerts.push(`${path}: sandbox disabled`);
      }
      if (n.type !== 'CallExpression' || n.callee.type !== 'MemberExpression') return;
      const m = n.callee.property?.name, o = n.callee.object?.name ?? n.callee.object?.property?.name, a = str(n.arguments[0]);
      if (o === 'ipcMain' && /^(handle|on|once|handleOnce)$/.test(m) && a) r.ipc_main.push(`${a} (${m})`);
      if (o === 'ipcRenderer' && /^(invoke|send|sendSync|on|once)$/.test(m) && a) r.ipc_renderer.push(`${a} (${m})`);
      if (m === 'exposeInMainWorld' && a) r.exposed_apis.push({ name: a, members: (n.arguments[1]?.properties ?? []).map((p: any) => p.key?.name ?? p.key?.value).filter(Boolean), file: path });
      if (o === 'protocol' && /^(handle|register\w+Protocol)$/.test(m) && a) r.protocols.push(a);
      if (m === 'setAsDefaultProtocolClient' && a) r.protocols.push(`${a} (system)`);
      if (o === 'shell' && m === 'openExternal') r.external_opens++;
      if (m === 'setFeedURL') r.updates.push(a ?? '(object)');
    });
  }
  for (const k of ['ipc_main', 'ipc_renderer', 'protocols', 'updates', 'alerts']) r[k] = [...new Set(r[k])];
  return r;
}
interface Part { path: string; size?: number; read: () => Buffer }
/** What the pages, scripts and styles inside an application are made with: the rules of “website”, on its own files. */
function webSide(all: Part[], lim: string[]): any {
  const l = all.filter((f) => /\.(?:html?|xhtml|mjs|cjs|jsx?|css|bundle|jsbundle|webmanifest)$/i.test(f.path) && !/(?:^|\/)node_modules\//.test(f.path)), files: { path: string; data: Buffer }[] = []; let total = 0, left = 0;
  for (const f of l) {
    if ((f.size ?? 0) > 60e6 || total > 300e6 || files.length >= 5000) { left++; continue; }
    let b: Buffer; try { b = f.read(); } catch { left++; continue; }
    // Compiled scripts (Hermes, V8 cache) hold no source: they have their own tools
    if (!b.length || b.subarray(0, 4096).includes(0)) continue;
    total += b.length; files.push({ path: /bundle$/i.test(f.path) ? `${f.path}.js` : f.path, data: b });
  }
  if (left) lim.push(`web content: ${plural(left, 'file')} not examined (over 60 MB, beyond 300 MB or 5,000 files in all, or unreadable)`);
  if (!files.length) return {};
  const s = fromFiles(files, 'application', 'application'), pages = parsePages(s), name = (u: string): string => { try { return decodeURIComponent(u.replace(/^file:\/\/\//, '')); } catch { return u; } }, seen = seenIn(s, pages, scriptsIn(s, pages), { short: name });
  seen.urls.push(...all.slice(0, 50_000).map((f) => `file:///${f.path}`));
  const libs = libraries(seen), tech = dated(technologies(seen), libs), at = (e: string): string => e.replace(/file:\/\/\//g, '');
  return { ...(tech.length ? { web_technologies: tech.map((t) => `${t.name}${t.version ? ` ${t.version}` : ''} (${t.category}) — ${at(t.evidence)}`) } : {}), ...(libs.length ? { web_libraries: cutList(libs.map((x) => `${x.name}${x.version ? ` ${x.version}` : ''} — ${x.how}: ${cutText(name(x.where), 120)}`), 500) } : {}), web_content: `${plural(pages.length, 'page')}, ${plural(seen.scripts.length, 'script')}, ${plural(seen.styles.length, 'style sheet')} (${sizeText(total)})` };
}
function asarReport(b: Buffer, lim: string[] = []): any {
  const a = asar(b), get = (p: string) => a.entries.find((e) => e.path === p || e.path === '/' + p), pj = get('package.json'), pkg = pj ? JSON.parse(pj.read().toString('utf8')) : {};
  const js = a.entries.filter((e) => !e.dir && /\.(js|cjs|mjs)$/.test(e.path) && !/node_modules\//.test(e.path)), small = js.filter((e) => e.size < 6e6);
  let bad = 0;
  const code = small.slice(0, 300).flatMap((e) => { try { return [{ path: e.path, text: e.read().toString('utf8') }]; } catch { bad++; return []; } });
  const skipped = Object.fromEntries(Object.entries({ over_6_MB: js.length - small.length, beyond_first_300: Math.max(0, small.length - 300), unreadable: bad }).filter(([, v]) => v));
  return { name: pkg.name, version: pkg.version, author: typeof pkg.author === 'string' ? pkg.author : pkg.author?.name, main: pkg.main, dependencies: Object.entries(pkg.dependencies ?? {}).map(([n, v]) => `${n} ${v}`), files: a.entries.length, scripts_analyzed: code.length, ...(Object.keys(skipped).length ? { scripts_skipped: skipped } : {}), native_modules: a.entries.filter((e) => e.path.endsWith('.node')).map((e) => e.path), source_maps: a.entries.filter((e) => e.path.endsWith('.map')).length, ...webSide(a.entries.filter((e) => !e.dir).map((e) => ({ path: e.path, size: e.size, read: () => e.read() })), lim), ...electronCode(code) };
}
function application(root: string): any {
  const l = files(root), has = (re: { test(s: string): boolean }) => l.filter((f) => re.test(f.path)), out: any = { folder: root, files: l.length, size: l.reduce((a, f) => a + f.size, 0), technologies: [] as string[] }, lim: string[] = walkNote(l, 20000);
  const found = frameworks(l.map((f) => f.path), (p) => { const f = join(root, p); return statSync(f).size > 600e6 ? null : readFileSync(f); }); out.technologies.push(...techLines(found));
  const cand = l.filter((f) => /\.exe$/i.test(f.path) || /\.app\/Contents\/MacOS\/[^/]+$/.test(f.path) || (!extname(f.path) && f.size > 20000)).sort((a, b) => b.size - a.size), exes = cand.slice(0, 50), bins: any[] = [];
  if (cand.length > 50) lim.push(`${cand.length - 50} smaller executable candidates not examined (the 50 largest are)`);
  let unread = 0;
  for (const e of exes) { try { const h = head(join(root, e.path)); if (!isPe(h) && !isElf(h) && !isMacho(h) && !isFat(h)) continue; bins.push({ file: e.path, size: e.size, type: identify(h, e.path).desc }); } catch { unread++; } }
  if (unread) lim.push(`${unread} executable candidates unreadable`);
  out.executables = bins;
  // macOS
  const pl = has(/(^|\/)Info\.plist$/).sort((a, b) => a.path.length - b.path.length)[0];
  if (pl) { try { const p = parsePlistAny(readFileSync(join(root, pl.path))); out.macos_package = { identifier: p.CFBundleIdentifier, name: p.CFBundleName, version: p.CFBundleShortVersionString, minimum_os: p.LSMinimumSystemVersion, executable: p.CFBundleExecutable, url_schemes: (p.CFBundleURLTypes ?? []).flatMap((u: any) => u.CFBundleURLSchemes ?? []), xpc_services: has(/XPCServices\/[^/]+\.xpc\/Contents\/Info\.plist$/).map((f) => f.path.split('/').find((s) => s.endsWith('.xpc'))), extensions: has(/PlugIns\/[^/]+\.appex\//).map((f) => f.path.match(/(?<![^/])([^/]+\.appex)/)![1]).filter((v, i, z) => z.indexOf(v) === i), frameworks: has(/Frameworks\/[^/]+\.framework\//).map((f) => f.path.match(/(?<![^/])([^/]+)\.framework/)![1]).filter((v, i, z) => z.indexOf(v) === i) }; } catch (er: any) { lim.push(`${pl.path} unreadable: ${er.message}`); } }
  const ax = has(/AppxManifest\.xml$/)[0];
  if (ax) { const x = readFileSync(join(root, ax.path), 'utf8'); out.msix = { identity: cutText(x.match(/<Identity[^>]*>/)?.[0], 400), capabilities: [...x.matchAll(/<(?:\w+:)?Capability[^>]*Name="([^"]+)"/g)].map((m) => m[1]), extensions: [...x.matchAll(/Category="(windows\.[^"]+)"/g)].map((m) => m[1]) }; }
  // Electron
  const asars = has({ test: asarName }), appPkg = has(/resources\/app\/package\.json$/)[0];
  if (asars.length || appPkg) {
    const main = bins.find((b) => /\.exe$/i.test(b.file) ? b.size > 5e7 : b.size > 5e6) ?? bins[0], e: any = { archives: asars.map((a) => a.path) };
    const fw = has(/Electron Framework$/)[0] ?? (main ? { path: main.file } : undefined);
    if (fw) { const b = readFileSync(join(root, fw.path)); e.fuses = electronFuses(b) ?? 'sentinel missing'; if (b.length > 400e6) lim.push(`${fw.path}: only the first 400 MB were searched for the Chrome and Electron versions`); const v = b.toString('latin1', 0, Math.min(b.length, 400e6)).match(/Chrome\/([\d.]+) Electron\/([\d.]+)/); if (v) { e.electron = v[2]; e.chrome = v[1]; } else { const q = b.indexOf('Electron/'); if (q > 0) e.electron = b.toString('latin1', q, q + 24).match(/Electron\/([\d.]+)/)?.[1]; } }
    const vf = has(/(^|\/)version$/)[0]; if (!e.electron && vf && vf.size < 64) e.electron = readFileSync(join(root, vf.path), 'utf8').trim();
    if (asars.length > 8) lim.push(`${asars.length - 8} more ASAR archives not read (the first 8 are)`);
    for (const a of asars.slice(0, 8)) { try { e[a.path] = asarReport(readFileSync(join(root, a.path)), lim); } catch (er: any) { e[a.path] = `unreadable: ${er.message}`; } }
    if (appPkg) { const dir = dirname(join(root, appPkg.path)), all = files(dir), js = all.filter((f) => /\.(c|m)?js$/.test(f.path)), small = js.filter((f) => f.size < 6e6), code = small.slice(0, 300).map((f) => ({ path: f.path, text: readFileSync(join(dir, f.path), 'utf8') })); e.code = electronCode(code); lim.push(...walkNote(all, 20000).map((s) => `resources/app: ${s}`), ...(js.length > code.length ? [`resources/app: ${plural(js.length - code.length, 'script')} not analyzed (${js.length - small.length} over 6 MB, ${Math.max(0, small.length - 300)} beyond the first 300)`] : [])); }
    const up = has(/app-update\.yml$/)[0]; if (up) e.update = cutText(readFileSync(join(root, up.path), 'utf8'), 4000);
    out.electron = e;
  }
  // Pages and scripts shipped as plain files (Cordova, Capacitor, Tauri, a website)
  Object.assign(out, webSide(l.filter((f) => !f.path.endsWith('/')).map((f) => ({ path: f.path, size: f.size, read: () => readFileSync(join(root, f.path)) })), lim));
  const dep = has(/\.deps\.json$/)[0];
  if (dep) { try { const j = JSON.parse(readFileSync(join(root, dep.path), 'utf8')); out.dotnet = { target: j.runtimeTarget?.name, packages: cutList(Object.entries(j.libraries ?? {}).filter(([, v]: any) => v.type === 'package').map(([k]) => k), 1000) }; } catch (er: any) { lim.push(`${dep.path} unreadable: ${er.message}`); } }
  if (!out.technologies.length) { if (out.web_technologies) delete out.technologies; else out.technologies.push('no recognized technology'); }
  const next = [...new Set([...found.map((t) => t.next), ...(out.web_content ? ['website'] : [])].filter(Boolean))] as string[];
  return { data: out, limits: lim, ...(next.length ? { next } : {}) };
}
/** Application in one file: package (APK, IPA, MSIX, JAR…), archive, or a lone executable. */
function applicationFile(b: Buffer, name: string): any {
  const id = identify(b, name), lim: string[] = [], ar = OPENS.has(id.type) || id.category === 'archive' ? openArchive(b, id.type, name) : null;
  if (!ar) { const t = insideBinary(b), f = electronFuses(b); return { data: { file: name, type: id.desc, technologies: t.length ? techLines(t) : ['no recognized technology'], ...(f ? { electron_fuses: f } : {}) }, limits: ['one file only: give the application folder for its libraries, updates and packages'] }; }
  // Split packages (XAPK, APKS) hold several APKs: their files count as the application's
  const all = new Map<string, () => Buffer>(), sizes = new Map<string, number>(); let nested = 0;
  for (const e of ar.entries) { if (e.dir) continue; all.set(e.path, () => e.read()); sizes.set(e.path, e.size); if (/\.(apk|ipa|aab|jar|appx|msix)$/i.test(e.path) && e.size < 800e6) { if (nested++ >= 12) continue; try { const q = e.read(), y = openArchive(q, identify(q, e.path).type, e.path); for (const i of y?.entries ?? []) if (!i.dir) { all.set(`${e.path}/${i.path}`, () => i.read()); sizes.set(`${e.path}/${i.path}`, i.size); } } catch (er: any) { lim.push(`${e.path} unreadable: ${er.message}`); } } }
  if (nested > 12) lim.push(`${nested - 12} more nested packages not opened (the first 12 are)`);
  const paths = [...all.keys()], found = frameworks(paths, (p) => all.get(p)!()), main = paths.filter((p) => /(^|\/)([^/]+)\.app\/(Contents\/MacOS\/)?[^/]+$/.test(p) && basename(p) === (p.match(/([^/]+)\.app\//)?.[1] ?? '')).concat(paths.filter((p) => /\.exe$/i.test(p))).slice(0, 4);
  for (const p of main) try { for (const t of insideBinary(all.get(p)!())) if (!found.some((q) => q.name === t.name)) found.push({ ...t, evidence: [`${p}: ${t.evidence[0]}`] }); } catch (er: any) { lim.push(`${p} unreadable: ${er.message}`); }
  const dex = paths.filter((p) => /\.(dex|vdex)$/.test(p)), code: Buffer[] = []; for (const p of dex) { try { code.push(all.get(p)!()); } catch (er: any) { lim.push(`${p} unreadable: ${er.message}`); } }
  const cls = new Set(paths.filter((p) => p.endsWith('.class')).map((p) => p.slice(0, p.lastIndexOf('/')))), lib = sdks((pre) => code.some((d) => d.includes(`L${pre}/`)) || [...cls].some((k) => k === pre || k.startsWith(`${pre}/`) || k.includes(`/${pre}/`))), abi = [...new Set(paths.map((p) => p.match(/(?:^|\/)lib\/([\w-]+)\/[^/]+\.so$/)?.[1]).filter(Boolean))], native = paths.filter((p) => /\.(so|dylib|dll)$/.test(p) || /\.framework\/([^/]+)$/.test(p) && basename(p) === p.match(/([^/]+)\.framework\//)?.[1]);
  const by: Record<string, string[]> = {}; for (const s of lib) (by[s.kind] ??= []).push(`${s.name} (${s.package})`);
  if (native.length > 200) lim.push(`${plural(native.length, 'native library', 'native libraries')}: the first 200 are listed`);
  const next = [...new Set([...(['apk', 'aab'].includes(id.type) ? ['android'] : id.type === 'ipa' ? ['ios'] : []), ...found.map((t) => t.next)].filter(Boolean))] as string[];
  const web = webSide([...all].map(([path, read]) => ({ path, size: sizes.get(path), read })), lim);
  if (web.web_content && !next.length) next.push('website');
  return { data: { file: name, type: id.desc, files: paths.length, ...(found.length || !web.web_technologies ? { technologies: found.length ? techLines(found) : ['no recognized technology'] } : {}), ...web, ...(lib.length ? { libraries: by } : {}), ...(abi.length ? { processors: abi } : {}), ...(native.length ? { native_libraries: native.slice(0, 200) } : {}) }, limits: lim, next };
}
const OPENS = new Set('apk aab apks xapk ipa hap ohpkg jar war aar appx msix nupkg vsix crx xpi deb rpm snap appimage dmg'.split(' '));

// ---------- Packages ----------
const yaml1 = (s: string, k: string) => s.match(new RegExp(`^${k}:\\s*["']?([^"'\\n]+)`, 'm'))?.[1].trim();
export function packageInfo(b: Buffer, name: string, type: string): any {
  if (b.length < 64 << 20 && b.indexOf(0) < 0) { const m = manifestInfo(name, readText(b)); if (m) return m; }
  const open = (): Archive => { const a = openArchive(b, type, name); if (!a) throw new InputError(`“${name}” is not a recognized package.`); return a; };
  let a = open();
  // Compressed stream around a tar
  for (let g = 0; g < 3 && a.entries.length === 1 && !a.entries[0].dir && !/package\.json$|\.nuspec$/.test(a.entries[0].path); g++) { const d = a.entries[0].read(), id = identify(d, a.entries[0].path); const q = openArchive(d, id.type, a.entries[0].path); if (!q) break; a = q; }
  const find = (re: RegExp) => a.entries.find((e) => !e.dir && re.test(e.path)), text = (re: RegExp) => { const e = find(re); return e ? readText(e.read()) : undefined; };
  // Container images and packages examined in detail (hashes, scripts, signatures)
  const kind = ociKind(a);
  if (kind === 'oci') return ociReport(ociFromArchive(a));
  if (kind === 'docker') return dockerSaveReport(a);
  if (find(/^debian-binary$/)) return debReport(a);
  if (a.type === 'xar' && find(/(^|\/)PackageInfo$|^Distribution$/)) return macPkgReport(a, b);
  if (find(/^extension\.vsixmanifest$|^extension\/package\.json$/)) return vsixReport(a);
  let s: string | undefined;
  const list = (o: any) => Object.entries(o ?? {}).map(([k, v]) => `${k} ${typeof v === 'string' ? v : JSON.stringify(v)}`);
  if ((s = text(/^package\/package\.json$|^[^/]+\/package\.json$|^package\.json$/)) && !find(/\.nuspec$|extension\/package\.json$|^extension\.vsixmanifest$/)) {
    const j = JSON.parse(s), hooks = Object.entries(j.scripts ?? {}).filter(([k]) => /^(pre|post)?install$|^prepare$|^preuninstall$|^postuninstall$/.test(k));
    return { format: 'npm', name: j.name, version: j.version, description: j.description, license: j.license, repository: typeof j.repository === 'string' ? j.repository : j.repository?.url, dependencies: list(j.dependencies), optional_dependencies: list(j.optionalDependencies), peer_dependencies: list(j.peerDependencies), binaries: j.bin, install_scripts: Object.fromEntries(hooks), native: !!(find(/binding\.gyp$|\.node$/)), engines: j.engines, files: a.entries.length, attention: hooks.length ? ['scripts run at installation'] : [] };
  }
  if ((s = text(/\.nuspec$/))) { const g = (k: string) => tagText(s!, k); return { format: 'NuGet', name: g('id'), version: g('version'), authors: g('authors'), description: cutText(g('description'), 4000), license: g('license') ?? g('licenseUrl'), project: g('projectUrl'), repository: repoUrl(s), dependencies: [...s.matchAll(/<dependency\s+id="([^"]+)"(?:\s+version="([^"]+)")?/g)].map((m) => `${m[1]} ${m[2] ?? ''}`.trim()), frameworks: [...new Set(a.entries.map((e) => e.path.match(/^lib\/([^/]+)\//)?.[1]).filter(Boolean))], assemblies: a.entries.filter((e) => /\.dll$/i.test(e.path)).map((e) => e.path), signed: !!find(/^\.signature\.p7s$/), scripts: a.entries.filter((e) => /\.(ps1|targets|props)$/.test(e.path)).map((e) => e.path) }; }
  if ((s = text(/\.dist-info\/METADATA$|\.egg-info\/PKG-INFO$|^[^/]+\/PKG-INFO$/))) { const g = (k: string) => [...s!.matchAll(new RegExp(`^${k}: (.*)$`, 'gm'))].map((m) => m[1]); return { format: 'Python (wheel / sdist)', name: g('Name')[0], version: g('Version')[0], summary: g('Summary')[0], license: g('License')[0] ?? g('License-Expression')[0], python: g('Requires-Python')[0], dependencies: g('Requires-Dist'), tags: text(/\.dist-info\/WHEEL$/)?.match(/Tag: .*/g), native: a.entries.filter((e) => /\.(pyd|so|dylib)$/.test(e.path)).map((e) => e.path), entry_points: cutText(text(/entry_points\.txt$/), 4000), setup_py: !!find(/setup\.py$/) }; }
  if ((s = text(/Cargo\.toml$/)) && !find(/^package\//)) { const dep = [...(s.match(/\[(?:target\.[^\]]+\.)?dependencies(?:\.[^\]]+)?\][\s\S]*?(?=\n\[|$)/g) ?? [])].join('\n'); return { format: 'Rust crate', name: s.match(/^name\s*=\s*"([^"]+)"/m)?.[1], version: s.match(/^version\s*=\s*"([^"]+)"/m)?.[1], edition: s.match(/^edition\s*=\s*"([^"]+)"/m)?.[1], license: s.match(/^license\s*=\s*"([^"]+)"/m)?.[1], dependencies: [...dep.matchAll(/^\[dependencies\.([^\]]+)\]|^([\w-]+)\s*=/gm)].map((m) => m[1] ?? m[2]).filter((x) => !/^(version|features|optional|default-features|package)$/.test(x)), build_rs: !!find(/build\.rs$/) || /^build\s*=/m.test(s), files: a.entries.length }; }
  if (find(/^metadata\.gz$/)) { s = readText(gunzipTolerant(find(/^metadata\.gz$/)!.read())); return { format: 'Ruby gem', name: yaml1(s, 'name'), version: rubyVersion(s), summary: yaml1(s, 'summary'), license: s.match(/licenses:\n- (.*)/)?.[1], dependencies: [...s.matchAll(/!ruby\/object:Gem::Dependency\n\s+name: (\S+)/g)].map((m) => m[1]), extensions: [...s.matchAll(/extensions:\n((?:- .*\n)+)/g)].map((m) => m[1].trim()) }; }
  if (find(/^debian-binary$/)) { const ct = find(/^control\.tar/)!, d = ct.read(); let q = openArchive(d, identify(d, ct.path).type, ct.path)!; if (q.entries.length === 1 && !/control$/.test(q.entries[0].path)) { const z = q.entries[0].read(); q = openArchive(z, 'tar', '')!; } s = readText(q.entries.find((e) => /(^|\/)control$/.test(e.path))!.read()); const g = (k: string) => s!.match(new RegExp(`^${k}: (.*)$`, 'm'))?.[1]; return { format: 'Debian', name: g('Package'), version: g('Version'), architecture: g('Architecture'), maintainer: g('Maintainer'), dependencies: g('Depends')?.split(', '), description: g('Description'), scripts: q.entries.filter((e) => /(pre|post)(inst|rm)$/.test(e.path)).map((e) => e.path) }; }
  if ((s = text(/^\.PKGINFO$/))) return { format: 'Alpine / Arch', ...Object.fromEntries([...s.matchAll(/^(\w+) = (.*)$/gm)].filter((m) => /^(pkgname|pkgver|arch|pkgdesc|license|url|size)$/.test(m[1])).map((m) => [m[1], m[2]])), dependencies: [...s.matchAll(/^depend = (.*)$/gm)].map((m) => m[1]) };
  if ((s = text(/^extension\/package\.json$/))) { const j = JSON.parse(s); return { format: 'VS Code extension', name: `${j.publisher}.${j.name}`, version: j.version, description: j.description, activation: j.activationEvents, main: j.main ?? j.browser, commands: (j.contributes?.commands ?? []).map((c: any) => c.command), dependencies: j.extensionDependencies, engine: j.engines?.vscode, native: a.entries.filter((e) => e.path.endsWith('.node')).map((e) => e.path) }; }
  if ((s = text(/^manifest\.json$/))) { const j = JSON.parse(s); return { format: 'browser extension', name: j.name, version: j.version, manifest: j.manifest_version, permissions: j.permissions, optional_permissions: j.optional_permissions, hosts: j.host_permissions ?? (j.permissions ?? []).filter((p: string) => /:\/\/|<all_urls>/.test(p)), content_scripts: (j.content_scripts ?? []).map((c: any) => ({ pages: c.matches, js: c.js })), background: j.background, web_accessible_resources: j.web_accessible_resources, csp: j.content_security_policy, externally_connectable: j.externally_connectable, attention: [...((j.host_permissions ?? j.permissions ?? []).some((p: string) => p === '<all_urls>' || p === '*://*/*') ? ['access to all sites'] : []), ...((j.permissions ?? []).filter((p: string) => /^(debugger|nativeMessaging|proxy|webRequestBlocking|cookies|history|management|tabCapture|desktopCapture)$/.test(p)).map((p: string) => `sensitive permission: ${p}`))] }; }
  if ((s = text(/^info\/index\.json$/))) { const j = JSON.parse(s); return { format: 'conda', name: j.name, version: j.version, build: j.build, platform: j.subdir, dependencies: j.depends }; }
  if ((s = text(/^META-INF\/MANIFEST\.MF$/))) { const pom = text(/pom\.properties$/), px = text(/pom\.xml$/); return { format: 'JAR', manifest: Object.fromEntries([...s.replace(/\r?\n /g, '').split(/\r?\n\r?\n/)[0].matchAll(/^([\w-]+): (.*)$/gm)].map((m) => [m[1], m[2].trim()])), manifest_entry_sections: s.replace(/\r?\n /g, '').split(/\r?\n\r?\n/).slice(1).filter((q) => q.trim()).length, maven: pom?.match(/(groupId|artifactId|version)=.*/g), dependencies: px ? [...px.matchAll(/<dependency>\s*<groupId>([^<]+)<\/groupId>\s*<artifactId>([^<]+)<\/artifactId>(?:\s*<version>([^<]+))?/g)].map((m) => `${m[1]}:${m[2]}${m[3] ? ':' + m[3] : ''}`) : undefined, classes: a.entries.filter((e) => e.path.endsWith('.class')).length, signed: !!find(/^META-INF\/[^/]+\.(RSA|DSA|EC)$/) }; }
  return { format: a.type, entries: a.entries.length, first: a.entries.slice(0, 20).map((e) => e.path), note: 'no recognized package metadata' };
}

// ---------- Native dependencies ----------
function needs(b: Buffer): { kind: 'pe' | 'elf' | 'macho'; bits: number; libs: string[]; rpath: string[]; delay: string[] } | null {
  if (isPe(b)) { const p = parsePe(b); return { kind: 'pe', bits: p.machine === 0x8664 || p.machine === 0xaa64 ? 64 : 32, libs: [...new Set(p.imports.filter((i: any) => !i.delay).map((i: any) => i.lib ?? i.dll))] as string[], delay: [...new Set(p.imports.filter((i: any) => i.delay).map((i: any) => i.lib ?? i.dll))] as string[], rpath: [] }; }
  if (isElf(b)) { const e = parseElf(b, { entropies: false }); return { kind: 'elf', bits: e.is64 ? 64 : 32, libs: e.needed, delay: [], rpath: [...e.runpath, ...e.rpath] }; }
  let m = b;
  if (isFat(b)) { const s = fatSlices(b); const q = s.find((x) => x.arch.startsWith('arm64')) ?? s[0]; m = b.subarray(q.off, q.off + q.size); }
  if (isMacho(m)) { const x: any = parseMacho(m); return { kind: 'macho', bits: 64, libs: (x.dylibs ?? x.libs ?? []).map((d: any) => d.name ?? d).filter((d: any) => typeof d === 'string'), delay: [], rpath: x.rpaths ?? [] }; }
  return null;
}
function resolveLib(lib: string, kind: string, dir: string, root: string, rpath: string[], bits: number, sys: string[]): { path?: string; how: string } {
  const exists = (p: string) => { try { return existsSync(p) && statSync(p).isFile(); } catch { return false; } };
  if (kind === 'pe') {
    if (/^(api|ext)-ms-/i.test(lib)) return { how: 'Windows API set (resolved by the system)' };
    for (const [d, how] of [[dir, 'same folder'], [root, 'application folder'], ...sys.map((s) => [s, 'given folder']), [join(process.env.SystemRoot ?? 'C:/Windows', bits === 32 ? 'SysWOW64' : 'System32'), 'system']] as [string, string][]) if (exists(join(d, lib))) return { path: join(d, lib), how };
    return { how: 'not found' };
  }
  if (kind === 'elf') {
    const rp = rpath.flatMap((r) => r.split(':')).map((r) => r.replace(/\$\{?ORIGIN\}?/g, dir));
    for (const [d, how] of [...rp.map((r) => [r, 'RUNPATH']), [dir, 'same folder'], ...sys.flatMap((s) => ['', 'lib', 'lib64', 'usr/lib', 'usr/lib64', 'system/lib64', 'system/lib'].map((q) => [join(s, q), 'given root'])), ['/lib', 'system'], ['/usr/lib', 'system'], ['/lib/x86_64-linux-gnu', 'system'], ['/usr/lib/x86_64-linux-gnu', 'system']] as [string, string][]) if (exists(join(d, lib))) return { path: join(d, lib), how };
    return { how: 'not found here' };
  }
  const sub = (s: string) => s.replace('@loader_path', dir).replace('@executable_path', root), cands = lib.startsWith('@rpath/') ? rpath.map((r) => sub(r) + '/' + lib.slice(7)) : [sub(lib)];
  if (/^\/(usr\/lib|System)\//.test(lib)) return { how: 'macOS system (shared cache)' };
  for (const c of [...cands, ...sys.map((s) => join(s, lib.replace(/^@\w+\//, '')))]) if (exists(c)) return { path: c, how: lib.startsWith('@rpath') ? '@rpath' : 'path' };
  return { how: 'not found' };
}

// ---------- Traces left ----------
const PATHS = /(?:[A-Za-z]:\\+Users\\+([^\\"'<>|\0\s]{1,40})\\[^\0"'<>|\r\n]{2,120}|\/(?:home|Users)\/([A-Za-z0-9._-]{1,40})\/[^\0"'<>\s]{2,120})/g;
function exposureOf(name: string, b: Buffer, x: any | null, notes?: string[]): any[] {
  const out: any[] = [], add = (severity: string, finding: string, detail?: any) => out.push({ file: name, severity, finding, ...(detail ? { detail } : {}) });
  const bn = basename(name);
  if (/\.(map)$/.test(bn)) { const s = b.toString('utf8', 0, 400); if (/"mappings"|"sources"/.test(s)) add('medium', 'source map shipped', b.indexOf('"sourcesContent"') >= 0 ? 'contains the complete original code' : 'original names and positions'); }
  if (/(^|\/)\.env(\.|$)/.test(name)) add('high', '.env configuration file shipped');
  if (/(^|\/)(id_rsa|id_ed25519|id_ecdsa)$|\.(pfx|p12|jks|keystore|kdbx)$/i.test(name)) add('high', 'keystore or private key shipped');
  if (/\.(bak|old|orig|swp|tmp)$|~$/i.test(bn)) add('low', 'backup file shipped');
  if (/^(\.DS_Store|Thumbs\.db|desktop\.ini)$/.test(bn)) add('low', 'stray system file');
  if (/\.(pdb|dbg|debug|dSYM)$/i.test(bn)) add('medium', 'debug symbols shipped');
  if (/(^|\/)\.git\/$/.test(name)) add('high', 'Git repository shipped');
  const t = b.toString('latin1', 0, Math.min(b.length, 64e6));
  if (b.length > 64e6) notes?.push(`${name}: only the first 64 MB were searched for text traces`);
  if (/-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/.test(t) && !/openssl|-----BEGIN PRIVATE KEY-----.{0,4}\0/.test(t.slice(0, 200))) { const m = t.match(/-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]{60,}/); if (m) add('high', 'embedded private key (PEM)'); }
  if (!MEDIA.test(bn)) for (const q of findSecrets(stringsIn(b.length > 64e6 ? b.subarray(0, 64e6) : b, identify(b, bn).type, { min: 8 }).map((w) => ({ text: w.text, where: '0x' + w.off.toString(16) })))) if (!/private key/i.test(q.kind)) add(/Google API|Firebase/i.test(q.kind) ? 'medium' : 'high', `secret: ${q.kind}`, `${q.value}${q.position ? ` at ${q.position}` : ''}`);
  const users = new Map<string, string>();
  for (const m of t.matchAll(PATHS)) { const u = m[1] ?? m[2]; if (/^(runner|runneradmin|root|user|build|builder|circleci|vsts|vagrant|Public|Default|ubuntu|linuxbrew|travis|jenkins|shared)$/i.test(u)) continue; if (!users.has(u)) { if (users.size >= 100) { notes?.push(`${name}: more than 100 user names, the first 100 are listed`); break; } users.set(u, cutText(m[0], 200)); } }
  for (const [u, p] of users) add('low', `user name of the build machine: ${u}`, p);
  if (/\.(js|mjs|cjs)$/.test(bn)) { const m = t.match(/\/\/[#@] sourceMappingURL=(\S{1,200})/); if (m) add(m[1].startsWith('data:') ? 'medium' : 'low', 'reference to a source map', cutText(m[1], 80)); if (/\bdebugger\b;/.test(t)) add('low', 'debugger statement'); }
  const dev = [...new Set([...t.matchAll(/https?:\/\/(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|[\w-]+\.(?:local|internal|corp|lan)|(?:staging|preprod|dev|test|qa|uat)[.-][\w.-]+)(?::\d+)?[^\s"'<>\0]{0,60}/g)].map((m) => m[0]))];
  if (dev.length) add('low', 'internal or test addresses', cutList(dev, 20));
  if (x?.isNative) {
    try {
      const p = x.program, h = hardening(x);
      if (p.pe) { const d = p.pe.pdb; if (d?.path ?? d?.file) add('low', 'PDB path', d.path ?? d.file); if (!p.pe.dirs?.security?.size && !h.signed && h['signed'] === false) add('low', 'unsigned binary'); }
      if (p.elf) { if (p.elf.sections.some((s: any) => s.name === '.debug_info')) add('medium', 'DWARF information shipped'); else if (p.elf.symbols.length > 20) add('low', `symbol table kept (${p.elf.symbols.length})`); }
      const off = Object.entries(h).filter(([k, v]) => (v === false || (k === 'RELRO' && v === 'no')) && /ASLR|DEP|NX|PIE|RELRO|CFG|canary|cookie/i.test(k)).map(([k]) => k);
      if (off.length) add('low', `missing protections: ${off.join(', ')}`);
    } catch (e: any) { notes?.push(`${name}: protections not checked (${e.message})`); }
  }
  return out;
}

const URLRE = /\b(?:https?|wss?|ftp):\/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]{4,300}/g, PATHRE = /(?<=["'`\s(]|^)\/(?:api|v\d+|rest|graphql|auth|oauth2?|rpc|services?|admin|user|account|upload|download|ws)\b[A-Za-z0-9._~/{}:$?=&%-]{0,160}/g;

export const appTools: Tool[] = [
  { name: 'app', group: 'format', title: 'Application', core: true, desc: 'What an application is made with: folder (Windows, macOS, Linux), APK, IPA, MSIX, JAR, AppImage, ASAR or lone executable. About 120 engines, frameworks and runtimes with their version and the files that prove it (Electron, Flutter, React Native, Unity, Unreal, Godot, Qt, .NET…), 150 libraries recognized by their classes (measurement, advertising, payment, network…), executables, updates, macOS/MSIX package; Electron: fuses, IPC channels, window preferences, exposed APIs.', input: { path: t.str('folder or file (otherwise: the target)'), target: TARGET },
    run: (a, c) => { const p = a.path ? c.session.path(a.path) : c.target().path; if (existsSync(p) && statSync(p).isDirectory()) return application(p); const b = a.path ? readFileSync(p) : c.target().data; if (/\.asar$/i.test(p) || identify(b, basename(p)).type === 'asar') { const lim: string[] = []; return { data: asarReport(b, lim), limits: lim, next: ['website', 'js'] }; } return applicationFile(b, basename(p)); } },
  { name: 'package', group: 'format', title: 'Software package', desc: 'Metadata of a package (npm, NuGet, wheel/sdist, crate, gem, Alpine apk, JAR/Maven, browser extension, conda) or of a lone manifest (pom.xml, Gradle .module, package.json, Cargo, go.mod, pyproject, lock files, CycloneDX, SPDX…): identity, dependencies, install scripts, native code, permissions. In detail, without installing or running anything: .deb package (relations analyzed, maintainer scripts and their notable commands, conffiles, each file checked against md5sums, setuid); VS Code .vsix extension (identities and mismatches, resolved entry points, immediate activation flagged, contributions, native code and scripts hashed, signature files); OCI image as an archive or a folder (path=) and docker save (index, manifests, configuration: user, variables, commands, ports, history; each blob checked against its hash; root, apparent secrets and “curl | sh” flagged); macOS installer package .pkg (Distribution and its JavaScript checks, each component: identifier, location, pre- and post-install scripts hashed and their actions worth examining, content, bill of materials; xar table hash and RSA signature verified, certificate chain).', input: { target: TARGET, path: t.str('folder of an OCI image (oci-layout, index.json, blobs/)'), env_values: t.bool('show the values of an image\'s environment variables (otherwise only the names)', { def: true }) }, run: (a, c) => { if (a.path) { const root = c.session.path(a.path); if (!existsSync(join(root, 'index.json'))) throw new InputError(`“${root}” is not an OCI layout (index.json missing).`); return { data: ociReport(ociFromDir(root), { envValues: a.env_values }) }; } const x = c.target(); return { data: packageInfo(x.data, x.name, x.ident.type) }; } },
  { name: 'deps', group: 'data', title: 'Native dependencies', desc: 'Library tree of a PE, ELF or Mach-O, resolved as the loader would (folder, RUNPATH/$ORIGIN, @rpath, system); flags the missing ones.', input: { target: TARGET, depth: t.int('levels', { def: 3, min: 1, max: 8 }), roots: t.strs('extra folders to search (root of a system, Frameworks…)') },
    run: (a, c) => {
      const x = c.target(), first = needs(x.data);
      if (!first) throw new InputError('Dependencies: PE, ELF or Mach-O expected.');
      const root = dirname(x.path), sys = (a.roots ?? []).map((r: string) => c.session.path(r)), seen = new Map<string, string>(), missing = new Set<string>();
      const tree = (n: NonNullable<ReturnType<typeof needs>>, dir: string, d: number): any => Object.fromEntries([...n.libs.map((l) => [l, ''] as const), ...n.delay.map((l) => [l, ' (delayed)'] as const)].map(([l, tag]) => {
        const k = l.toLowerCase(), r = resolveLib(l, n.kind, dir, root, n.rpath, n.bits, sys);
        if (r.how.startsWith('not found')) missing.add(l);
        if (seen.has(k) || !r.path || d >= a.depth || r.how === 'system') { const old = seen.has(k); seen.set(k, r.how); return [l + tag, old ? '(already seen)' : `${r.how}${r.path && r.how !== 'system' ? `: ${r.path}` : ''}`]; }
        seen.set(k, r.how);
        let sub: any = null;
        try { if (statSync(r.path).size < 300e6) { const q = needs(readFileSync(r.path)); if (q) sub = tree(q, dirname(r.path), d + 1); } } catch { /* unreadable */ }
        return [l + tag, sub && Object.keys(sub).length ? { origin: r.how, ...sub } : r.how];
      }));
      const out = tree(first, root, 1);
      return { data: { format: first.kind, bits: first.bits, rpath: first.rpath.length ? first.rpath : undefined, not_found: [...missing], total: seen.size, tree: out } };
    } },
  { name: 'exposure', group: 'security', title: 'Traces in a shipped build', desc: 'What a shipped file, package (APK, IPA, JAR, MSIX, ZIP…) or folder reveals and should better be removed before release: symbols and source maps, paths and user names, keys, .env/.git files, internal addresses, missing protections.', input: { target: TARGET, path: t.str('folder or file (otherwise: the target)'), max: t.int('maximum number of files', { def: 2000 }) }, slow: true,
    run: async (a, c: Ctx) => {
      const p = a.path ? c.session.path(a.path) : c.target().path, dir = existsSync(p) && statSync(p).isDirectory(), walked = dir ? files(p, a.max) : null, list = walked ? walked.slice(0, a.max) : [{ path: basename(p), size: 0 }], out: any[] = [], notes: string[] = [];
      let n = 0, big = 0, unread = 0, natSkip = 0; const left = newLeft();
      for (const f of list) {
        if (c.signal.aborted) throw new Error('Cancelled');
        if ((++n & 31) === 0) { c.progress(n, list.length, f.path); await new Promise((r) => setImmediate(r)); }
        if (f.path.endsWith('/')) { out.push(...exposureOf(f.path, Buffer.alloc(0), null)); continue; }
        const full = dir ? join(p, f.path) : p;
        if (f.size > 400e6) { big++; continue; }
        let b: Buffer;
        try { b = !dir && !a.path ? c.target().data : readFileSync(full); } catch { unread++; continue; }
        const nat = isPe(b) || isElf(b) || isMacho(b) || isFat(b);
        let tx = null;
        if (nat && out.length >= 5000) natSkip++;
        else if (nat) { try { tx = c.session.get(full); } catch (e: any) { notes.push(`${f.path}: not opened as a binary (${e.message})`); } }
        out.push(...exposureOf(f.path, b, tx, notes));
        for (const e of contents(b, basename(f.path), left, { maxFiles: a.max, containers: true, signal: c.signal })) { const d = e.data, at = `${f.path}/${e.path}`, en = isPe(d) || isElf(d) || isMacho(d) || isFat(d); let y: any = null; if (en && out.length < 5000) try { y = c.session.add(`${full}/${e.path}`, d, {}, true); } catch { /* read as bytes */ } out.push(...exposureOf(at, d, y, notes)); if (y) c.session.close(y.id); if ((left.files & 63) === 0) { c.progress(left.files, 0, at); await new Promise((r) => setImmediate(r)); } }
        if (nat && dir) { const q = [...c.session.targets.values()].find((z) => z.path === full); if (q) c.session.close(q.id); }
      }
      const g = ['high', 'medium', 'low'];
      out.sort((x, y) => g.indexOf(x.severity) - g.indexOf(y.severity));
      const over = !walked ? [] : walked.capped ? [`more than ${plural(a.max, 'file')} in the folder: the first ${a.max} were examined (raise “max”)`] : walked.length > a.max ? [`${plural(walked.length - a.max, 'file')} beyond the first ${a.max} not examined (raise “max”)`] : [];
      return { data: { files_examined: n + left.files - big - unread, findings: out.length, by_severity: Object.fromEntries(g.map((k) => [k, out.filter((q) => q.severity === k).length])), list: out.slice(0, 400) }, limits: [...over, ...(walked?.unreadable ? [`${plural(walked.unreadable, 'folder')} or files unreadable`] : []), ...(big ? [`${plural(big, 'file')} over 400 MB not examined`] : []), ...(unread ? [`${plural(unread, 'file')} unreadable`] : []), ...leftNotes(left), ...(natSkip ? [`${natSkip} binaries not checked for protections (over 5,000 findings already)`] : []), ...notes, ...(out.length > 400 ? [`${plural(out.length, 'finding')}: the first 400 are listed, by severity`] : [])] };
    } },
  { name: 'appgraph', group: 'workflow', title: 'Application graph', desc: 'Overview as a Mermaid graph: Android components and JNI libraries, iOS extensions and frameworks, .NET references, Java packages, JavaScript modules, native libraries, UEFI services.', input: { target: TARGET, limit: t.int('nodes', { def: 80 }) },
    run: async (a, c) => {
      const x = c.target(), ty = x.ident.type, E: [string, string, string?][] = [], id = new Map<string, string>(), label = (l: any): string => (typeof l === 'string' ? l : String(l?.name ?? l?.library ?? l?.extension ?? l?.module ?? l?.lib ?? l?.path ?? l?.id ?? JSON.stringify(l))).replace(/^.*\/([^/]+\.(?:framework|appex|dylib))(?:\/.*)?$/, '$1'), many = (l: any): string[] => (Array.isArray(l) ? l.map(label) : typeof l === 'string' ? l.split(/\s*,\s*/).filter(Boolean) : []), N = (s: string) => { let k = id.get(s); if (!k) { k = `n${id.size}`; id.set(s, k); } return k; }, sh = (s: string) => s.split('.').pop()!;
      const me = x.name;
      if (['apk', 'aab'].includes(ty)) {
        const d = await c.call('android', { target: x.id }); const G: any = d.components ?? {};
        for (const [k, l] of Object.entries(G) as [string, any[]][]) for (const q of Array.isArray(l) ? l : []) { const n = `${sh(q.name)}${q.exported ? ' (exported)' : ''}`; E.push([d.label ?? me, n, k]); for (const act of q.actions ?? []) E.push([act, n, 'triggers']); }
        const j: any = await c.call('android', { target: x.id, view: 'jni', limit: 100 }).catch(() => null); const libs = Array.isArray(j) ? j : j?.libraries ?? j?.libs ?? [];
        for (const l of Array.isArray(libs) ? libs : []) E.push([d.label ?? me, String(l.library ?? l.lib ?? l.name ?? l), 'JNI']);
      } else if (ty === 'ipa') { const d = await c.call('ios', { target: x.id }), f: any = await c.call('ios', { target: x.id, view: 'frameworks' }).catch(() => []), e: any = await c.call('ios', { target: x.id, view: 'extensions' }).catch(() => []); for (const l of Array.isArray(f) ? f : f.embedded ?? f.libraries ?? []) E.push([d.name, label(l), 'framework']); for (const l of Array.isArray(e) ? e : []) E.push([d.name, label(l), 'extension']); for (const s of d.url_schemes ?? []) E.push([`${s}://`, d.name, 'opens']); }
      else if (ty === 'dotnet') { const r: any = await c.call('dotnet', { target: x.id, view: 'references', limit: 200_000 }); for (const l of Array.isArray(r) ? r : r.references ?? []) E.push([me, label(l), 'reference']); const q: any = await c.call('dotnet', { target: x.id, view: 'pinvoke', limit: 200_000 }).catch(() => []); for (const d of new Set((Array.isArray(q) ? q : []).map((z: any) => z.module ?? z.library ?? z.dll).filter(Boolean))) E.push([me, String(d), 'P/Invoke']); }
      else if (['jar', 'war', 'aar', 'class'].includes(ty)) { const r: any = await c.call('java', { target: x.id, view: 'classes', limit: 200_000 }); const ps = new Map<string, number>(); for (const k of Array.isArray(r) ? r : []) { const s = String(k.name ?? k.class ?? k), q = s.includes('.') ? s.slice(0, s.lastIndexOf('.')) : '(default)'; ps.set(q, (ps.get(q) ?? 0) + 1); } for (const [q, n] of [...ps].sort((m, o) => o[1] - m[1])) E.push([me, `${q} (${n})`]); }
      else if (ty === 'js' || ty === 'ts') { const r: any = await c.call('js', { target: x.id, view: 'modules', limit: 200_000 }); for (const m of Array.isArray(r) ? r : r.modules ?? []) for (const d of many(m.deps ?? m.dependencies)) E.push([label(m) || me, d]); if (!E.length) { const an: any = await c.call('js', { target: x.id }); for (const i of [...many(an.imports), ...many(an.modules)]) E.push([me, i, 'import']); } }
      else if (ty === 'wasm') { const r: any = await c.call('wasm', { target: x.id, view: 'imports', limit: 200_000 }); for (const i of Array.isArray(r) ? r : []) E.push([`${i.module}`, me, i.name]); }
      else if (x.isNative) { const p = x.program, by = new Map<string, number>(); for (const m of p.imports) by.set(m.lib || '(no library)', (by.get(m.lib || '(no library)') ?? 0) + 1); for (const [l, n] of [...by].sort((m, o) => o[1] - m[1])) E.push([me, l, `${n} function${n === 1 ? '' : 's'}`]); for (const e of p.exports) E.push([e.name, me, 'export']); }
      else throw new InputError(`No graph for this kind of target (${x.ident.desc}).`);
      const seen = new Set<string>(), L: string[] = [];
      for (const [s, d, l] of E) { const k = `${s}|${d}|${l ?? ''}`; if (seen.has(k)) continue; seen.add(k); if (L.length < a.limit) L.push(`  ${N(s)} -->${l ? `|${l.replace(/[|"]/g, ' ')}|` : ''} ${N(d)}`); }
      if (!L.length) return { text: `graph LR\n  n0["${me}"]`, limits: ['no link found: this target names no component, library or module it depends on'] };
      const lab = (s: string) => { const q = s.replace(/"/g, '’'); return q.length > 70 ? `${q.slice(0, 69)}…` : q; };
      return { text: `graph LR\n${[...id].map(([s, k]) => `  ${k}["${lab(s)}"]`).join('\n')}\n${L.join('\n')}`, limits: seen.size > L.length ? [`${seen.size} distinct links: the first ${L.length} are drawn (raise “limit”)`] : [] };
    } },
  { name: 'endpoints', group: 'network', title: 'Endpoints', desc: 'Addresses, hosts and API paths found in the target (any format, archives included); with a HAR capture, compares what is planned with what was observed.', input: { target: TARGET, filter: t.str('regex'), capture: t.str('HAR file to compare'), limit: t.int('count', { def: 200 }) },
    run: (a, c) => {
      const x = c.target(), f = rx(a.filter), urls = new Map<string, Set<string>>(), paths = new Set<string>(), eat = (s: string, where: string) => { for (const m of s.matchAll(URLRE)) { const u = m[0].replace(/(?<![.,;:)\]}'"])[.,;:)\]}'"]+$/, ''); if (!/^https?:\/\/(?:www\.)?(?:w3\.org|schemas\.|xmlns\.|xml\.org|purl\.org)/.test(u)) urls.set(u, (urls.get(u) ?? new Set()).add(where)); } for (const m of s.matchAll(PATHRE)) paths.add(m[0]); };
      const ar = isBox(x), left = newLeft();
      if (!ar) for (const s of ownStrings(x, 6).list) eat(s.text, x.name);
      for (const p of piecesOf(x, left, { skip: MEDIA, signal: c.signal })) { c.progress(left.files, 0, p.path); for (const s of stringsIn(p.data, p.ident.type, { min: 6 })) eat(s.text, p.path); }
      const lim = leftNotes(left);
      let list = [...urls].filter(([u]) => !f || f.test(u));
      const host = (u: string) => { try { return new URL(u).host; } catch { return ''; } }, hosts = new Map<string, number>(), pl = [...paths].filter((p) => !f || f.test(p));
      for (const [u] of list) { const h = host(u); if (h) hosts.set(h, (hosts.get(h) ?? 0) + 1); }
      const out: any = { hosts: [...hosts].sort((m, n) => n[1] - m[1]).map(([h, n]) => `${h} (${n})`), addresses: list.slice(0, a.limit).map(([u, w]) => (ar ? { url: u, found_in: [...w].slice(0, 3).join(', ') + (w.size > 3 ? ` (+${w.size - 3} more)` : '') } : u)), paths: pl.slice(0, a.limit) };
      if (a.capture) {
        const j = JSON.parse(readFileSync(c.session.path(a.capture), 'utf8')), seen: string[] = (j.log?.entries ?? []).map((e: any) => e.request.url), sh = new Set(seen.map(host));
        out.comparison = { observed_requests: seen.length, common_hosts: [...hosts.keys()].filter((h) => sh.has(h)), hosts_never_observed: cutList([...hosts.keys()].filter((h) => !sh.has(h)), 100), hosts_not_in_code: [...sh].filter((h) => !hosts.has(h)), paths_observed_and_expected: cutList([...paths].filter((p) => seen.some((u) => u.includes(p))), 100) };
        void harSummary;
      }
      if (!list.length && !pl.length) return { data: { result: `no address, host or API path${f ? ' matches this filter' : ' found'}`, searched: ar ? plural(left.files, 'file') : `${x.data.length} bytes`, ...(a.capture ? { comparison: out.comparison } : {}) }, limits: lim, next: ['strings', 'iocs'] };
      return { data: out, limits: [...lim, ...(list.length > a.limit ? [`${plural(list.length, 'address', 'addresses')}: the first ${a.limit} are listed (raise “limit”)`] : []), ...(pl.length > a.limit ? [`${pl.length} API paths: the first ${a.limit} are listed (raise “limit”)`] : [])] };
    } },
];
