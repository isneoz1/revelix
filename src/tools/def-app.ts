// Applications et paquets : dossier d'application (Electron, Qt, Unity, .NET…), paquets logiciels, dépendances natives,
// traces laissées dans une version livrée, graphe d'application, points d'accès.
import { existsSync, readFileSync, readdirSync, statSync, openSync, readSync, closeSync } from 'node:fs';
import { basename, dirname, extname, join, relative } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import type { Tool, Ctx } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { openArchive, asar, type Archive } from '../archive/archive.ts';
import { gunzipTolerant, parsePlistAny, readText } from '../util/files.ts';
import { identify } from '../formats/identify.ts';
import { isPe, parsePe } from '../formats/pe.ts';
import { isElf, parseElf } from '../formats/elf.ts';
import { isMacho, isFat, fatSlices, parseMacho } from '../formats/macho.ts';
import { parseJs, walk } from '../web/js.ts';
import { harSummary } from '../formats/misc.ts';
import { scanStrings } from '../native/strings.ts';
import { hardening } from './def-native.ts';
import { manifestInfo } from '../formats/manifests.ts';
import { isMitm, mitmFlows, sazSessions } from '../formats/captures.ts';
import { debReport, vsixReport, macPkgReport, ociReport, ociFromArchive, ociFromDir, dockerSaveReport, ociKind } from '../formats/pkginfo.ts';

const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Expression régulière invalide : ${s}`); } };
/** Fichiers d'un dossier (chemins relatifs, « / »), sans suivre les liens. */
function files(root: string, max = 20000): { path: string; size: number }[] {
  const out: { path: string; size: number }[] = [], todo = [root];
  while (todo.length && out.length < max) { const d = todo.pop()!; let l; try { l = readdirSync(d, { withFileTypes: true }); } catch { continue; } for (const e of l) { const p = join(d, e.name); if (e.isDirectory()) { if (e.name !== '.git' && e.name !== 'node_modules') todo.push(p); else out.push({ path: relative(root, p).replace(/\\/g, '/') + '/', size: 0 }); } else if (e.isFile()) { try { out.push({ path: relative(root, p).replace(/\\/g, '/'), size: statSync(p).size }); } catch { /* fichier disparu */ } } } }
  return out;
}
const head = (p: string, n = 4096): Buffer => { const b = Buffer.alloc(n), fd = openSync(p, 'r'); try { return b.subarray(0, readSync(fd, b, 0, n, 0)); } finally { closeSync(fd); } };

// ---------- Electron ----------
const FUSES = ['RunAsNode', 'EnableCookieEncryption', 'EnableNodeOptionsEnvironmentVariable', 'EnableNodeCliInspectArguments', 'EnableEmbeddedAsarIntegrityValidation', 'OnlyLoadAppFromAsar', 'LoadBrowserProcessSpecificV8Snapshot', 'GrantFileProtocolExtraPrivileges', 'WasmTrapHandlers'];
export function electronFuses(b: Buffer): Record<string, string> | null {
  const i = b.indexOf('dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX');
  if (i < 0) return null;
  const p = i + 32, n = b[p + 1], out: Record<string, string> = { version: String(b[p]) };
  for (let k = 0; k < n && k < 32; k++) { const c = String.fromCharCode(b[p + 2 + k]); out[FUSES[k] ?? `fusible ${k}`] = c === '1' ? 'activé' : c === '0' ? 'désactivé' : c === 'r' ? 'retiré' : `0x${b[p + 2 + k].toString(16)}`; }
  return out;
}
/** Canaux IPC, préférences de fenêtre et API exposées dans le code d'une application Electron. */
export function electronCode(list: { path: string; text: string }[]): any {
  const r: any = { fenetres: [], ipc_principal: [], ipc_rendu: [], api_exposees: [], protocoles: [], ouvertures_externes: 0, mises_a_jour: [], alertes: [] };
  for (const { path, text } of list) {
    let ast: any;
    try { ast = parseJs(text); } catch { continue; }
    const str = (n: any): string | undefined => (n?.type === 'Literal' ? String(n.value) : n?.type === 'TemplateLiteral' ? n.quasis.map((q: any) => q.value.cooked).join('${…}') : undefined);
    walk(ast, (n: any) => {
      if (n.type === 'NewExpression' && (n.callee.name === 'BrowserWindow' || n.callee.property?.name === 'BrowserWindow')) {
        const o = n.arguments[0]?.properties?.find((p: any) => (p.key?.name ?? p.key?.value) === 'webPreferences')?.value, prefs: any = {};
        for (const p of o?.properties ?? []) { const k = p.key?.name ?? p.key?.value; if (k && p.value?.type === 'Literal') prefs[k] = p.value.value; else if (k && p.value?.type === 'UnaryExpression') prefs[k] = p.value.operator === '!' ? !p.value.argument.value : undefined; else if (k) prefs[k] = '(calculé)'; }
        r.fenetres.push({ fichier: path, preferences: prefs });
        if (prefs.nodeIntegration === true) r.alertes.push(`${path} : nodeIntegration activé`);
        if (prefs.contextIsolation === false) r.alertes.push(`${path} : contextIsolation désactivé`);
        if (prefs.webSecurity === false) r.alertes.push(`${path} : webSecurity désactivé`);
        if (prefs.sandbox === false) r.alertes.push(`${path} : sandbox désactivé`);
      }
      if (n.type !== 'CallExpression' || n.callee.type !== 'MemberExpression') return;
      const m = n.callee.property?.name, o = n.callee.object?.name ?? n.callee.object?.property?.name, a = str(n.arguments[0]);
      if (o === 'ipcMain' && /^(handle|on|once|handleOnce)$/.test(m) && a) r.ipc_principal.push(`${a} (${m})`);
      if (o === 'ipcRenderer' && /^(invoke|send|sendSync|on|once)$/.test(m) && a) r.ipc_rendu.push(`${a} (${m})`);
      if (m === 'exposeInMainWorld' && a) r.api_exposees.push({ nom: a, membres: (n.arguments[1]?.properties ?? []).map((p: any) => p.key?.name ?? p.key?.value).filter(Boolean), fichier: path });
      if (o === 'protocol' && /^(handle|register\w+Protocol)$/.test(m) && a) r.protocoles.push(a);
      if (m === 'setAsDefaultProtocolClient' && a) r.protocoles.push(`${a} (système)`);
      if (o === 'shell' && m === 'openExternal') r.ouvertures_externes++;
      if (m === 'setFeedURL') r.mises_a_jour.push(a ?? '(objet)');
    });
  }
  for (const k of ['ipc_principal', 'ipc_rendu', 'protocoles', 'mises_a_jour', 'alertes']) r[k] = [...new Set(r[k])];
  return r;
}
function asarReport(b: Buffer): any {
  const a = asar(b), get = (p: string) => a.entries.find((e) => e.path === p || e.path === '/' + p), pj = get('package.json'), pkg = pj ? JSON.parse(pj.read().toString('utf8')) : {};
  const code = a.entries.filter((e) => !e.dir && /\.(js|cjs|mjs)$/.test(e.path) && !/node_modules\//.test(e.path) && e.size < 6e6).slice(0, 300).flatMap((e) => { try { return [{ path: e.path, text: e.read().toString('utf8') }]; } catch { return []; } });
  return { nom: pkg.name, version: pkg.version, auteur: typeof pkg.author === 'string' ? pkg.author : pkg.author?.name, principal: pkg.main, dependances: Object.entries(pkg.dependencies ?? {}).map(([n, v]) => `${n} ${v}`), fichiers: a.entries.length, scripts_analyses: code.length, modules_natifs: a.entries.filter((e) => e.path.endsWith('.node')).map((e) => e.path), cartes_source: a.entries.filter((e) => e.path.endsWith('.map')).length, ...electronCode(code) };
}
function application(root: string): any {
  const l = files(root), has = (re: RegExp) => l.filter((f) => re.test(f.path)), out: any = { dossier: root, fichiers: l.length, taille: l.reduce((a, f) => a + f.size, 0), technologies: [] as string[] }, tech = (n: string, ...ev: { path: string }[]) => out.technologies.push(`${n}${ev.length ? ` — ${ev.slice(0, 3).map((e) => e.path).join(', ')}` : ''}`);
  const T: [string, RegExp][] = [['Electron', /(^|\/)(app\.asar|electron\.asar|resources\/app\/package\.json)$/], ['CEF', /(^|\/)(libcef\.(dll|so)|Chromium Embedded Framework)$/], ['NW.js', /(^|\/)(nw\.dll|package\.nw|nw\.pak)$/], ['Qt 6', /Qt6Core/], ['Qt 5', /Qt5Core/], ['Unity (IL2CPP)', /(^|\/)GameAssembly\.(dll|so|dylib)$|global-metadata\.dat$/], ['Unity (Mono)', /Assembly-CSharp\.dll$/], ['Unreal Engine', /Engine\/Binaries\/|\.(ucas|utoc)$|Content\/Paks\/.*\.pak$/], ['Godot', /\.pck$/], ['SDL', /(^|\/)(SDL[23]?\.dll|libSDL[23]?(-[\d.]+)?\.so(\.[\d.]+)?|libSDL[23]?(-[\d.]+)?\.dylib|SDL[23]?\.framework\/)/], ['wxWidgets', /(^|\/)(wx(msw|base|gtk[23]?|osx_cocoa)\d+u?[\w]*\.(dll|so|dylib)|libwx_[\w.-]+\.(so|dylib)(\.[\d.]+)?)$/], ['GTK', /(^|\/)(libgtk-[34](\.so[\d.]*|-0\.dll|\.\d+\.dylib|\.dylib)|gtk-4(-1)?\.dll|libgtk-win32-2\.0-0\.dll)$/], ['LabVIEW', /(^|\/)(lvrt\.dll|lvanlys\.dll|[^/]+\.lvlibp|[^/]+\.vi|[^/]+\.llb)$/], ['Flutter', /flutter_windows\.dll|libflutter(_linux_gtk)?\.so|App\.framework\/App$|data\/app\.so$/], ['.NET (moderne)', /\.runtimeconfig\.json$|coreclr\.(dll|so)$|libcoreclr/], ['Java', /(^|\/)(jvm\.dll|libjvm\.so|libjvm\.dylib)$|\.jar$/], ['Python', /(^|\/)(python3\d*\.(dll|so)|libpython3[^/]*|base_library\.zip)$/], ['WebView2 / Tauri', /WebView2Loader\.dll$/], ['GTK', /libgtk-[34]/], ['wxWidgets', /wxmsw|libwx_/], ['SDL', /(^|\/)(SDL[23]?\.dll|libSDL)/], ['MFC', /(^|\/)mfc\d+u?\.dll$/i], ['Delphi / VCL', /\.bpl$/], ['FFmpeg', /avcodec-|libavcodec/], ['OpenSSL', /lib(ssl|crypto)[-.]|ssleay32/], ['SQLite', /sqlite3\.(dll|so)|e_sqlite3/], ['Squirrel (mise à jour)', /(^|\/)(Squirrel|Update)\.exe$/], ['electron-updater', /app-update\.yml$/], ['Sparkle (mise à jour)', /Sparkle\.framework\/|WinSparkle/], ['Inno Setup', /unins\d+\.(exe|dat)$/], ['NSIS', /Uninst(all)?\.exe$/i], ['MSIX / Appx', /AppxManifest\.xml$/], ['Pilote noyau', /\.(sys|kext\/)/]];
  for (const [n, re] of T) { const f = has(re); if (f.length) tech(n, ...f); }
  const exes = l.filter((f) => /\.exe$/i.test(f.path) || /\.app\/Contents\/MacOS\/[^/]+$/.test(f.path) || (!extname(f.path) && f.size > 20000)).sort((a, b) => b.size - a.size).slice(0, 20), bins: any[] = [];
  for (const e of exes) { try { const h = head(join(root, e.path)); if (!isPe(h) && !isElf(h) && !isMacho(h) && !isFat(h)) continue; bins.push({ fichier: e.path, taille: e.size, type: identify(h, e.path).desc }); } catch { /* illisible */ } }
  out.executables = bins;
  // macOS
  const pl = has(/(^|\/)Info\.plist$/).sort((a, b) => a.path.length - b.path.length)[0];
  if (pl) { try { const p = parsePlistAny(readFileSync(join(root, pl.path))); out.paquet_macos = { identifiant: p.CFBundleIdentifier, nom: p.CFBundleName, version: p.CFBundleShortVersionString, minimum: p.LSMinimumSystemVersion, executable: p.CFBundleExecutable, schemas: (p.CFBundleURLTypes ?? []).flatMap((u: any) => u.CFBundleURLSchemes ?? []), services_xpc: has(/XPCServices\/[^/]+\.xpc\/Contents\/Info\.plist$/).map((f) => f.path.split('/').find((s) => s.endsWith('.xpc'))), extensions: has(/PlugIns\/[^/]+\.appex\//).map((f) => f.path.match(/([^/]+\.appex)/)![1]).filter((v, i, z) => z.indexOf(v) === i), cadriciels: has(/Frameworks\/[^/]+\.framework\//).map((f) => f.path.match(/([^/]+)\.framework/)![1]).filter((v, i, z) => z.indexOf(v) === i) }; } catch { /* plist illisible */ } }
  const ax = has(/AppxManifest\.xml$/)[0];
  if (ax) { const x = readFileSync(join(root, ax.path), 'utf8'); out.msix = { identite: x.match(/<Identity[^>]*>/)?.[0].slice(0, 200), capacites: [...x.matchAll(/<(?:\w+:)?Capability[^>]*Name="([^"]+)"/g)].map((m) => m[1]), extensions: [...x.matchAll(/Category="(windows\.[^"]+)"/g)].map((m) => m[1]) }; }
  // Electron
  const asars = has(/app[^/]*\.asar$/), appPkg = has(/resources\/app\/package\.json$/)[0];
  if (asars.length || appPkg) {
    const main = bins.find((b) => /\.exe$/i.test(b.fichier) ? b.taille > 5e7 : b.taille > 5e6) ?? bins[0], e: any = { archives: asars.map((a) => a.path) };
    const fw = has(/Electron Framework$/)[0] ?? (main ? { path: main.fichier } : undefined);
    if (fw) { const b = readFileSync(join(root, fw.path)); e.fusibles = electronFuses(b) ?? 'sentinelle absente'; const v = b.toString('latin1', 0, Math.min(b.length, 400e6)).match(/Chrome\/([\d.]+) Electron\/([\d.]+)/); if (v) { e.electron = v[2]; e.chrome = v[1]; } else { const q = b.indexOf('Electron/'); if (q > 0) e.electron = b.toString('latin1', q, q + 24).match(/Electron\/([\d.]+)/)?.[1]; } }
    const vf = has(/(^|\/)version$/)[0]; if (!e.electron && vf && vf.size < 64) e.electron = readFileSync(join(root, vf.path), 'utf8').trim();
    for (const a of asars.slice(0, 3)) { try { e[a.path] = asarReport(readFileSync(join(root, a.path))); } catch (er: any) { e[a.path] = `illisible : ${er.message}`; } }
    if (appPkg) { const dir = dirname(join(root, appPkg.path)), code = files(dir).filter((f) => /\.(c|m)?js$/.test(f.path) && f.size < 6e6).slice(0, 300).map((f) => ({ path: f.path, text: readFileSync(join(dir, f.path), 'utf8') })); e.code = electronCode(code); }
    const up = has(/app-update\.yml$/)[0]; if (up) e.mise_a_jour = readFileSync(join(root, up.path), 'utf8').slice(0, 800);
    out.electron = e;
  }
  const dep = has(/\.deps\.json$/)[0];
  if (dep) { try { const j = JSON.parse(readFileSync(join(root, dep.path), 'utf8')); out.dotnet = { cible: j.runtimeTarget?.name, paquets: Object.entries(j.libraries ?? {}).filter(([, v]: any) => v.type === 'package').map(([k]) => k).slice(0, 200) }; } catch { /* illisible */ } }
  if (!out.technologies.length) out.technologies.push('aucune technologie reconnue');
  return out;
}

// ---------- Paquets ----------
const yaml1 = (s: string, k: string) => s.match(new RegExp(`^${k}:\\s*["']?([^"'\\n]+)`, 'm'))?.[1].trim();
export function packageInfo(b: Buffer, name: string, type: string): any {
  if (b.length < 64 << 20 && b.indexOf(0) < 0) { const m = manifestInfo(name, readText(b)); if (m) return m; }
  const open = (): Archive => { const a = openArchive(b, type, name); if (!a) throw new InputError(`« ${name} » n'est pas un paquet reconnu.`); return a; };
  let a = open();
  // Flux compressé autour d'un tar
  for (let g = 0; g < 3 && a.entries.length === 1 && !a.entries[0].dir && !/package\.json$|\.nuspec$/.test(a.entries[0].path); g++) { const d = a.entries[0].read(), id = identify(d, a.entries[0].path); const q = openArchive(d, id.type, a.entries[0].path); if (!q) break; a = q; }
  const find = (re: RegExp) => a.entries.find((e) => !e.dir && re.test(e.path)), text = (re: RegExp) => { const e = find(re); return e ? readText(e.read()) : undefined; };
  // Images de conteneur et paquets examinés en détail (empreintes, scripts, signatures)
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
    return { format: 'npm', nom: j.name, version: j.version, description: j.description, licence: j.license, depot: typeof j.repository === 'string' ? j.repository : j.repository?.url, dependances: list(j.dependencies), optionnelles: list(j.optionalDependencies), pairs: list(j.peerDependencies), binaires: j.bin, scripts_installation: Object.fromEntries(hooks), natif: !!(find(/binding\.gyp$|\.node$/)), moteurs: j.engines, fichiers: a.entries.length, attention: hooks.length ? ['des scripts s’exécutent à l’installation'] : [] };
  }
  if ((s = text(/\.nuspec$/))) { const g = (k: string) => s!.match(new RegExp(`<${k}[^>]*>([^<]*)<`))?.[1]; return { format: 'NuGet', nom: g('id'), version: g('version'), auteurs: g('authors'), description: g('description')?.slice(0, 400), licence: g('license') ?? g('licenseUrl'), projet: g('projectUrl'), depot: s.match(/<repository[^>]*url="([^"]+)"/)?.[1], dependances: [...s.matchAll(/<dependency\s+id="([^"]+)"(?:\s+version="([^"]+)")?/g)].map((m) => `${m[1]} ${m[2] ?? ''}`.trim()), cadriciels: [...new Set(a.entries.map((e) => e.path.match(/^lib\/([^/]+)\//)?.[1]).filter(Boolean))], assemblages: a.entries.filter((e) => /\.dll$/i.test(e.path)).map((e) => e.path), signe: !!find(/^\.signature\.p7s$/), scripts: a.entries.filter((e) => /\.(ps1|targets|props)$/.test(e.path)).map((e) => e.path) }; }
  if ((s = text(/\.dist-info\/METADATA$|\.egg-info\/PKG-INFO$|^[^/]+\/PKG-INFO$/))) { const g = (k: string) => [...s!.matchAll(new RegExp(`^${k}: (.*)$`, 'gm'))].map((m) => m[1]); return { format: 'Python (wheel / sdist)', nom: g('Name')[0], version: g('Version')[0], resume: g('Summary')[0], licence: g('License')[0] ?? g('License-Expression')[0], python: g('Requires-Python')[0], dependances: g('Requires-Dist'), etiquettes: text(/\.dist-info\/WHEEL$/)?.match(/Tag: .*/g), natif: a.entries.filter((e) => /\.(pyd|so|dylib)$/.test(e.path)).map((e) => e.path), points_entree: text(/entry_points\.txt$/)?.slice(0, 600), setup_py: !!find(/setup\.py$/) }; }
  if ((s = text(/Cargo\.toml$/)) && !find(/^package\//)) { const dep = [...(s.match(/\[(?:target\.[^\]]+\.)?dependencies(?:\.[^\]]+)?\][\s\S]*?(?=\n\[|$)/g) ?? [])].join('\n'); return { format: 'crate Rust', nom: s.match(/^name\s*=\s*"([^"]+)"/m)?.[1], version: s.match(/^version\s*=\s*"([^"]+)"/m)?.[1], edition: s.match(/^edition\s*=\s*"([^"]+)"/m)?.[1], licence: s.match(/^license\s*=\s*"([^"]+)"/m)?.[1], dependances: [...dep.matchAll(/^\[dependencies\.([^\]]+)\]|^([\w-]+)\s*=/gm)].map((m) => m[1] ?? m[2]).filter((x) => !/^(version|features|optional|default-features|package)$/.test(x)), build_rs: !!find(/build\.rs$/) || /^build\s*=/m.test(s), fichiers: a.entries.length }; }
  if (find(/^metadata\.gz$/)) { s = readText(gunzipTolerant(find(/^metadata\.gz$/)!.read())); return { format: 'gem Ruby', nom: yaml1(s, 'name'), version: s.match(/version: !ruby[^\n]*\n\s+version: ['"]?([^'"\n]+)/)?.[1], resume: yaml1(s, 'summary'), licence: s.match(/licenses:\n- (.*)/)?.[1], dependances: [...s.matchAll(/!ruby\/object:Gem::Dependency\n\s+name: (\S+)/g)].map((m) => m[1]), extensions: [...s.matchAll(/extensions:\n((?:- .*\n)+)/g)].map((m) => m[1].trim()) }; }
  if (find(/^debian-binary$/)) { const ct = find(/^control\.tar/)!, d = ct.read(); let q = openArchive(d, identify(d, ct.path).type, ct.path)!; if (q.entries.length === 1 && !/control$/.test(q.entries[0].path)) { const z = q.entries[0].read(); q = openArchive(z, 'tar', '')!; } s = readText(q.entries.find((e) => /(^|\/)control$/.test(e.path))!.read()); const g = (k: string) => s!.match(new RegExp(`^${k}: (.*)$`, 'm'))?.[1]; return { format: 'Debian', nom: g('Package'), version: g('Version'), architecture: g('Architecture'), responsable: g('Maintainer'), dependances: g('Depends')?.split(', '), description: g('Description'), scripts: q.entries.filter((e) => /(pre|post)(inst|rm)$/.test(e.path)).map((e) => e.path) }; }
  if ((s = text(/^\.PKGINFO$/))) return { format: 'Alpine / Arch', ...Object.fromEntries([...s.matchAll(/^(\w+) = (.*)$/gm)].filter((m) => /^(pkgname|pkgver|arch|pkgdesc|license|url|size)$/.test(m[1])).map((m) => [m[1], m[2]])), dependances: [...s.matchAll(/^depend = (.*)$/gm)].map((m) => m[1]) };
  if ((s = text(/^extension\/package\.json$/))) { const j = JSON.parse(s); return { format: 'extension VS Code', nom: `${j.publisher}.${j.name}`, version: j.version, description: j.description, activation: j.activationEvents, principal: j.main ?? j.browser, commandes: (j.contributes?.commands ?? []).map((c: any) => c.command), dependances: j.extensionDependencies, moteur: j.engines?.vscode, natif: a.entries.filter((e) => e.path.endsWith('.node')).map((e) => e.path) }; }
  if ((s = text(/^manifest\.json$/))) { const j = JSON.parse(s); return { format: 'extension de navigateur', nom: j.name, version: j.version, manifeste: j.manifest_version, permissions: j.permissions, permissions_optionnelles: j.optional_permissions, hotes: j.host_permissions ?? (j.permissions ?? []).filter((p: string) => /:\/\/|<all_urls>/.test(p)), scripts_injectes: (j.content_scripts ?? []).map((c: any) => ({ pages: c.matches, js: c.js })), arriere_plan: j.background, accessibles: j.web_accessible_resources, csp: j.content_security_policy, communication_externe: j.externally_connectable, attention: [...((j.host_permissions ?? j.permissions ?? []).some((p: string) => p === '<all_urls>' || p === '*://*/*') ? ['accès à tous les sites'] : []), ...((j.permissions ?? []).filter((p: string) => /^(debugger|nativeMessaging|proxy|webRequestBlocking|cookies|history|management|tabCapture|desktopCapture)$/.test(p)).map((p: string) => `permission sensible : ${p}`))] }; }
  if ((s = text(/^info\/index\.json$/))) { const j = JSON.parse(s); return { format: 'conda', nom: j.name, version: j.version, construction: j.build, plateforme: j.subdir, dependances: j.depends }; }
  if ((s = text(/^META-INF\/MANIFEST\.MF$/))) { const pom = text(/pom\.properties$/), px = text(/pom\.xml$/); return { format: 'JAR', manifeste: Object.fromEntries([...s.replace(/\r?\n /g, '').matchAll(/^([\w-]+): (.*)$/gm)].slice(0, 40).map((m) => [m[1], m[2].trim()])), maven: pom?.match(/(groupId|artifactId|version)=.*/g), dependances: px ? [...px.matchAll(/<dependency>\s*<groupId>([^<]+)<\/groupId>\s*<artifactId>([^<]+)<\/artifactId>(?:\s*<version>([^<]+))?/g)].map((m) => `${m[1]}:${m[2]}${m[3] ? ':' + m[3] : ''}`) : undefined, classes: a.entries.filter((e) => e.path.endsWith('.class')).length, signe: !!find(/^META-INF\/[^/]+\.(RSA|DSA|EC)$/) }; }
  return { format: a.type, entrees: a.entries.length, premieres: a.entries.slice(0, 20).map((e) => e.path), remarque: 'aucune métadonnée de paquet reconnue' };
}

// ---------- Dépendances natives ----------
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
    if (/^(api|ext)-ms-/i.test(lib)) return { how: 'ensemble d’API Windows (résolu par le système)' };
    for (const [d, how] of [[dir, 'même dossier'], [root, 'dossier de l’application'], ...sys.map((s) => [s, 'dossier fourni']), [join(process.env.SystemRoot ?? 'C:/Windows', bits === 32 ? 'SysWOW64' : 'System32'), 'système']] as [string, string][]) if (exists(join(d, lib))) return { path: join(d, lib), how };
    return { how: 'introuvable' };
  }
  if (kind === 'elf') {
    const rp = rpath.flatMap((r) => r.split(':')).map((r) => r.replace(/\$\{?ORIGIN\}?/g, dir));
    for (const [d, how] of [...rp.map((r) => [r, 'RUNPATH']), [dir, 'même dossier'], ...sys.flatMap((s) => ['', 'lib', 'lib64', 'usr/lib', 'usr/lib64', 'system/lib64', 'system/lib'].map((q) => [join(s, q), 'racine fournie'])), ['/lib', 'système'], ['/usr/lib', 'système'], ['/lib/x86_64-linux-gnu', 'système'], ['/usr/lib/x86_64-linux-gnu', 'système']] as [string, string][]) if (exists(join(d, lib))) return { path: join(d, lib), how };
    return { how: 'introuvable ici' };
  }
  const sub = (s: string) => s.replace('@loader_path', dir).replace('@executable_path', root), cands = lib.startsWith('@rpath/') ? rpath.map((r) => sub(r) + '/' + lib.slice(7)) : [sub(lib)];
  if (/^\/(usr\/lib|System)\//.test(lib)) return { how: 'système macOS (cache partagé)' };
  for (const c of [...cands, ...sys.map((s) => join(s, lib.replace(/^@\w+\//, '')))]) if (exists(c)) return { path: c, how: lib.startsWith('@rpath') ? '@rpath' : 'chemin' };
  return { how: 'introuvable' };
}

// ---------- Traces laissées ----------
const PATHS = /(?:[A-Za-z]:\\+Users\\+([^\\"'<>|\0\s]{1,40})\\[^\0"'<>|\r\n]{2,120}|\/(?:home|Users)\/([A-Za-z0-9._-]{1,40})\/[^\0"'<>\s]{2,120})/g;
function exposureOf(name: string, b: Buffer, x: any | null): any[] {
  const out: any[] = [], add = (gravite: string, constat: string, detail?: any) => out.push({ fichier: name, gravite, constat, ...(detail ? { detail } : {}) });
  const bn = basename(name);
  if (/\.(map)$/.test(bn)) { const s = b.toString('utf8', 0, 400); if (/"mappings"|"sources"/.test(s)) add('moyenne', 'carte source livrée', /"sourcesContent"/.test(b.toString('latin1', 0, Math.min(b.length, 2e6))) ? 'contient le code d’origine complet' : 'noms et positions d’origine'); }
  if (/(^|\/)\.env(\.|$)/.test(name)) add('haute', 'fichier de configuration .env livré');
  if (/(^|\/)(id_rsa|id_ed25519|id_ecdsa)$|\.(pfx|p12|jks|keystore|kdbx)$/i.test(name)) add('haute', 'magasin de clés ou clé privée livré');
  if (/\.(bak|old|orig|swp|tmp)$|~$/i.test(bn)) add('faible', 'fichier de sauvegarde livré');
  if (/^(\.DS_Store|Thumbs\.db|desktop\.ini)$/.test(bn)) add('faible', 'fichier système parasite');
  if (/\.(pdb|dbg|debug|dSYM)$/i.test(bn)) add('moyenne', 'symboles de débogage livrés');
  if (/(^|\/)\.git\/$/.test(name)) add('haute', 'dépôt Git livré');
  const t = b.toString('latin1', 0, Math.min(b.length, 64e6));
  if (/-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/.test(t) && !/openssl|-----BEGIN PRIVATE KEY-----.{0,4}\0/.test(t.slice(0, 200))) { const m = t.match(/-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]{60,}/); if (m) add('haute', 'clé privée intégrée (PEM)'); }
  const users = new Map<string, string>();
  for (const m of t.matchAll(PATHS)) { const u = m[1] ?? m[2]; if (/^(runner|runneradmin|root|user|build|builder|circleci|vsts|vagrant|Public|Default|ubuntu|linuxbrew|travis|jenkins|shared)$/i.test(u)) continue; if (!users.has(u)) users.set(u, m[0].slice(0, 120)); if (users.size > 8) break; }
  for (const [u, p] of users) add('faible', `nom d’utilisateur de la machine de construction : ${u}`, p);
  if (/\.(js|mjs|cjs)$/.test(bn)) { const m = t.match(/\/\/[#@] sourceMappingURL=(\S{1,200})/); if (m) add(m[1].startsWith('data:') ? 'moyenne' : 'faible', 'référence à une carte source', m[1].slice(0, 80)); if (/\bdebugger\b;/.test(t)) add('faible', 'instruction debugger'); }
  const dev = [...new Set([...t.matchAll(/https?:\/\/(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|[\w-]+\.(?:local|internal|corp|lan)|(?:staging|preprod|dev|test|qa|uat)[.-][\w.-]+)(?::\d+)?[^\s"'<>\0]{0,60}/g)].map((m) => m[0]))];
  if (dev.length) add('faible', 'adresses internes ou de test', dev.slice(0, 8));
  if (x?.isNative) {
    try {
      const p = x.program, h = hardening(x);
      if (p.pe) { const d = p.pe.pdb; if (d?.path ?? d?.file) add('faible', 'chemin du PDB', d.path ?? d.file); if (!p.pe.dirs?.security?.size && !h.signé && h['signé'] === false) add('faible', 'binaire non signé'); }
      if (p.elf) { if (p.elf.sections.some((s: any) => s.name === '.debug_info')) add('moyenne', 'informations DWARF livrées'); else if (p.elf.symbols.length > 20) add('faible', `table des symboles conservée (${p.elf.symbols.length})`); }
      const off = Object.entries(h).filter(([k, v]) => v === false && /ASLR|DEP|NX|PIE|RELRO|CFG|canari|cookie/i.test(k)).map(([k]) => k);
      if (off.length) add('faible', `protections absentes : ${off.join(', ')}`);
    } catch { /* binaire partiel */ }
  }
  return out;
}

const URLRE = /\b(?:https?|wss?|ftp):\/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]{4,300}/g, PATHRE = /(?<=["'`\s(]|^)\/(?:api|v\d+|rest|graphql|auth|oauth2?|rpc|services?|admin|user|account|upload|download|ws)\b[A-Za-z0-9._~/{}:$?=&%-]{0,160}/g;

export const appTools: Tool[] = [
  { name: 'app', group: 'format', title: 'Application installée', core: true, desc: 'Dossier d’application (Windows, macOS, Linux) ou archive ASAR : technologies (Electron, Qt, Unity, .NET, Flutter…), exécutables, mise à jour, paquet macOS/MSIX ; Electron : fusibles, canaux IPC, préférences des fenêtres, API exposées.', input: { path: t.str('dossier ou fichier (sinon : cible)'), target: TARGET },
    run: (a, c) => { const p = a.path ? c.session.path(a.path) : c.target().path; if (existsSync(p) && statSync(p).isDirectory()) return { data: application(p) }; const b = a.path ? readFileSync(p) : c.target().data; if (/\.asar$/i.test(p) || identify(b, basename(p)).type === 'asar') return { data: asarReport(b) }; const f = electronFuses(b); return { data: { fichier: basename(p), type: identify(b, basename(p)).desc, electron_fusibles: f ?? 'sentinelle absente', conseil: 'indiquez le dossier de l’application pour l’analyse complète' } }; } },
  { name: 'package', group: 'format', title: 'Paquet logiciel', desc: 'Métadonnées d’un paquet (npm, NuGet, wheel/sdist, crate, gem, apk Alpine, JAR/Maven, extension de navigateur, conda) ou d’un manifeste seul (pom.xml, Gradle .module, package.json, Cargo, go.mod, pyproject, verrous, CycloneDX, SPDX…) : identité, dépendances, scripts d’installation, code natif, permissions. En détail, sans rien installer ni exécuter : paquet .deb (relations analysées, scripts de mainteneur et leurs commandes notables, conffiles, chaque fichier vérifié contre md5sums, setuid) ; extension VS Code .vsix (identités et désaccords, points d’entrée résolus, activation immédiate signalée, contributions, code natif et scripts hachés, fichiers de signature) ; image OCI en archive ou en dossier (path=) et docker save (index, manifestes, configuration : utilisateur, variables, commandes, ports, historique ; chaque blob vérifié par son empreinte ; root, secrets apparents et « curl | sh » signalés) ; paquet d’installation macOS .pkg (Distribution et ses contrôles JavaScript, chaque composant : identifiant, emplacement, scripts pré et post-installation hachés et leurs gestes à examiner, contenu, nomenclature ; empreinte de la table xar et signature RSA vérifiées, chaîne de certificats).', input: { target: TARGET, path: t.str('dossier d’une image OCI (oci-layout, index.json, blobs/)'), env_values: t.bool('montrer les valeurs des variables d’environnement d’une image (sinon les noms seuls)', { def: true }) }, run: (a, c) => { if (a.path) { const root = c.session.path(a.path); if (!existsSync(join(root, 'index.json'))) throw new InputError(`« ${root} » n’est pas une disposition OCI (index.json absent).`); return { data: ociReport(ociFromDir(root), { envValues: a.env_values }) }; } const x = c.target(); return { data: packageInfo(x.data, x.name, x.ident.type) }; } },
  { name: 'deps', group: 'data', title: 'Dépendances natives', desc: 'Arbre des bibliothèques d’un PE, ELF ou Mach-O, résolues comme le ferait le chargeur (dossier, RUNPATH/$ORIGIN, @rpath, système) ; signale les manquantes.', input: { target: TARGET, depth: t.int('niveaux', { def: 3, min: 1, max: 8 }), roots: t.strs('dossiers supplémentaires où chercher (racine d’un système, Frameworks…)') },
    run: (a, c) => {
      const x = c.target(), first = needs(x.data);
      if (!first) throw new InputError('Dépendances : PE, ELF ou Mach-O attendu.');
      const root = dirname(x.path), sys = (a.roots ?? []).map((r: string) => c.session.path(r)), seen = new Map<string, string>(), missing = new Set<string>();
      const tree = (n: NonNullable<ReturnType<typeof needs>>, dir: string, d: number): any => Object.fromEntries([...n.libs.map((l) => [l, ''] as const), ...n.delay.map((l) => [l, ' (différée)'] as const)].map(([l, tag]) => {
        const k = l.toLowerCase(), r = resolveLib(l, n.kind, dir, root, n.rpath, n.bits, sys);
        if (r.how.startsWith('introuvable')) missing.add(l);
        if (seen.has(k) || !r.path || d >= a.depth || r.how === 'système') { const old = seen.has(k); seen.set(k, r.how); return [l + tag, old ? '(déjà vue)' : `${r.how}${r.path && r.how !== 'système' ? ` : ${r.path}` : ''}`]; }
        seen.set(k, r.how);
        let sub: any = null;
        try { if (statSync(r.path).size < 300e6) { const q = needs(readFileSync(r.path)); if (q) sub = tree(q, dirname(r.path), d + 1); } } catch { /* illisible */ }
        return [l + tag, sub && Object.keys(sub).length ? { origine: r.how, ...sub } : r.how];
      }));
      const out = tree(first, root, 1);
      return { data: { format: first.kind, bits: first.bits, rpath: first.rpath.length ? first.rpath : undefined, introuvables: [...missing], total: seen.size, arbre: out } };
    } },
  { name: 'exposure', group: 'security', title: 'Traces dans une version livrée', desc: 'Ce qu’un fichier ou un dossier livré laisse voir et qu’il vaut mieux retirer avant publication : symboles et cartes source, chemins et noms d’utilisateur, clés, fichiers .env/.git, adresses internes, protections absentes.', input: { target: TARGET, path: t.str('dossier ou fichier (sinon : cible)'), max: t.int('fichiers au maximum', { def: 2000 }) }, slow: true,
    run: async (a, c: Ctx) => {
      const p = a.path ? c.session.path(a.path) : c.target().path, dir = existsSync(p) && statSync(p).isDirectory(), list = dir ? files(p).slice(0, a.max) : [{ path: basename(p), size: 0 }], out: any[] = [];
      let n = 0, skipped = 0;
      for (const f of list) {
        if (c.signal.aborted) throw new Error('Annulé');
        if ((++n & 31) === 0) { c.progress(n, list.length, f.path); await new Promise((r) => setImmediate(r)); }
        if (f.path.endsWith('/')) { out.push(...exposureOf(f.path, Buffer.alloc(0), null)); continue; }
        const full = dir ? join(p, f.path) : p;
        if (f.size > 400e6) { skipped++; continue; }
        let b: Buffer;
        try { b = !dir && !a.path ? c.target().data : readFileSync(full); } catch { skipped++; continue; }
        const nat = isPe(b) || isElf(b) || isMacho(b) || isFat(b);
        out.push(...exposureOf(f.path, b, nat && out.length < 5000 ? c.session.get(full) : null));
        if (nat && dir) { const q = [...c.session.targets.values()].find((z) => z.path === full); if (q) c.session.close(q.id); }
      }
      const g = ['haute', 'moyenne', 'faible'];
      out.sort((x, y) => g.indexOf(x.gravite) - g.indexOf(y.gravite));
      return { data: { fichiers_examines: n - skipped, constats: out.length, par_gravite: Object.fromEntries(g.map((k) => [k, out.filter((q) => q.gravite === k).length])), liste: out.slice(0, 400) }, limits: [...(skipped ? [`${skipped} fichier(s) ignorés`] : []), ...(out.length > 400 ? ['400 premiers constats'] : [])] };
    } },
  { name: 'appgraph', group: 'workflow', title: 'Graphe d’application', desc: 'Vue d’ensemble en graphe Mermaid : composants Android et bibliothèques JNI, extensions et cadriciels iOS, références .NET, paquets Java, modules JavaScript, bibliothèques natives, services UEFI.', input: { target: TARGET, limit: t.int('nœuds', { def: 80 }) },
    run: async (a, c) => {
      const x = c.target(), ty = x.ident.type, E: [string, string, string?][] = [], cls = new Map<string, string>(), id = new Map<string, string>(), N = (s: string) => { let k = id.get(s); if (!k) { k = `n${id.size}`; id.set(s, k); } return k; }, sh = (s: string) => s.split('.').pop()!;
      const me = x.name;
      if (['apk', 'aab'].includes(ty)) {
        const d = await c.call('android', { target: x.id }); const G: any = d.composants ?? {};
        for (const [k, l] of Object.entries(G) as [string, any[]][]) for (const q of Array.isArray(l) ? l : []) { const n = `${sh(q.nom)}${q.exporte ? ' (exporté)' : ''}`; E.push([d.libelle ?? me, n, k]); for (const act of (q.actions ?? []).slice(0, 2)) E.push([act, n, 'déclenche']); }
        const j: any = await c.call('android', { target: x.id, view: 'jni', limit: 100 }).catch(() => null); const libs = Array.isArray(j) ? j : j?.bibliotheques ?? j?.libs ?? [];
        for (const l of (Array.isArray(libs) ? libs : []).slice(0, 20)) E.push([d.libelle ?? me, String(l.bibliotheque ?? l.lib ?? l.nom ?? l).slice(0, 50), 'JNI']);
      } else if (ty === 'ipa') { const d = await c.call('ios', { target: x.id }), f: any = await c.call('ios', { target: x.id, view: 'frameworks' }).catch(() => []), e: any = await c.call('ios', { target: x.id, view: 'extensions' }).catch(() => []); for (const l of (Array.isArray(f) ? f : f.integrees ?? f.bibliotheques ?? []).slice(0, 60)) E.push([d.nom, String(l.nom ?? l.name ?? l).slice(0, 60), 'cadriciel']); for (const l of (Array.isArray(e) ? e : []).slice(0, 20)) E.push([d.nom, String(l.nom ?? l.name ?? l), 'extension']); for (const s of d.schemas_url ?? []) E.push([`${s}://`, d.nom, 'ouvre']); }
      else if (ty === 'dotnet') { const r: any = await c.call('dotnet', { target: x.id, view: 'references' }); for (const l of (Array.isArray(r) ? r : r.references ?? []).slice(0, 80)) E.push([me, String(l.nom ?? l.name ?? l), 'référence']); const q: any = await c.call('dotnet', { target: x.id, view: 'pinvoke', limit: 400 }).catch(() => []); for (const d of new Set((Array.isArray(q) ? q : []).map((z: any) => z.module ?? z.bibliotheque ?? z.dll).filter(Boolean))) E.push([me, String(d), 'P/Invoke']); }
      else if (['jar', 'war', 'aar', 'class'].includes(ty)) { const r: any = await c.call('java', { target: x.id, view: 'classes', limit: 100000 }); const ps = new Map<string, number>(); for (const k of Array.isArray(r) ? r : []) { const s = String(k.nom ?? k.classe ?? k), q = s.includes('.') ? s.slice(0, s.lastIndexOf('.')) : '(défaut)'; ps.set(q, (ps.get(q) ?? 0) + 1); } for (const [q, n] of [...ps].sort((m, o) => o[1] - m[1]).slice(0, a.limit)) E.push([me, `${q} (${n})`]); }
      else if (ty === 'js' || ty === 'ts') { const r: any = await c.call('js', { target: x.id, view: 'modules', limit: 2000 }); for (const m of (Array.isArray(r) ? r : r.modules ?? []).slice(0, a.limit)) for (const d of (m.deps ?? m.dependances ?? []).slice(0, 12)) E.push([String(m.nom ?? m.name ?? m.id), String(d)]); if (!E.length) { const an: any = await c.call('js', { target: x.id }); for (const i of [...(an.imports ?? []), ...(an.modules ?? [])].slice(0, a.limit)) E.push([me, String(i), 'import']); } }
      else if (ty === 'wasm') { const r: any = await c.call('wasm', { target: x.id, view: 'imports', limit: 400 }); for (const i of Array.isArray(r) ? r : []) E.push([`${i.module}`, me, i.name]); }
      else if (x.isNative) { const p = x.program, by = new Map<string, number>(); for (const m of p.imports) by.set(m.lib || '(sans bibliothèque)', (by.get(m.lib || '(sans bibliothèque)') ?? 0) + 1); for (const [l, n] of [...by].sort((m, o) => o[1] - m[1])) E.push([me, l, `${n} fonctions`]); for (const e of p.exports.slice(0, 30)) E.push([e.name, me, 'export']); }
      else throw new InputError(`Pas de graphe pour ce type de cible (${x.ident.desc}).`);
      const seen = new Set<string>(), L: string[] = [];
      for (const [s, d, l] of E) { const k = `${s}|${d}|${l ?? ''}`; if (seen.has(k) || seen.size >= a.limit) continue; seen.add(k); L.push(`  ${N(s)} -->${l ? `|${l.replace(/[|"]/g, ' ')}|` : ''} ${N(d)}`); }
      void cls;
      return { text: `graph LR\n${[...id].map(([s, k]) => `  ${k}["${s.replace(/"/g, '’').slice(0, 70)}"]`).join('\n')}\n${L.join('\n')}`, limits: E.length > seen.size ? [`${E.length} liaisons, ${seen.size} affichées`] : [] };
    } },
  { name: 'endpoints', group: 'network', title: 'Points d’accès', desc: 'Adresses, hôtes et chemins d’API trouvés dans la cible (tout format, archives comprises) ; avec une capture HAR, compare ce qui est prévu et ce qui a été observé.', input: { target: TARGET, filter: t.str('regex'), capture: t.str('fichier HAR à comparer'), limit: t.int('nombre', { def: 200 }) },
    run: (a, c) => {
      const x = c.target(), f = rx(a.filter), urls = new Map<string, Set<string>>(), paths = new Set<string>(), eat = (s: string, where: string) => { for (const m of s.matchAll(URLRE)) { const u = m[0].replace(/[.,;:)\]}'"]+$/, ''); if (!/^https?:\/\/(?:www\.)?(?:w3\.org|schemas\.|xmlns\.|xml\.org|purl\.org)/.test(u)) urls.set(u, (urls.get(u) ?? new Set()).add(where)); } for (const m of s.matchAll(PATHRE)) paths.add(m[0]); };
      const ar = x.ident.category === 'archive' || ['apk', 'aab', 'ipa', 'jar', 'war', 'asar', 'nupkg', 'vsix', 'crx', 'xpi'].includes(x.ident.type) ? openArchive(x.data, x.ident.type, x.name) : null;
      if (ar) { let tot = 0; for (const e of ar.entries) { if (e.dir || e.size > 60e6 || tot > 800e6 || /\.(png|jpe?g|webp|gif|mp[34]|ttf|otf|woff2?|ogg|wav)$/i.test(e.path)) continue; try { const d = e.read(); tot += d.length; for (const s of scanStrings(d, { min: 6 })) eat(s.text, e.path); } catch { /* entrée illisible */ } } }
      else for (const s of x.isNative ? x.strings.list : scanStrings(x.data, { min: 6 })) eat(s.text, x.name);
      let list = [...urls].filter(([u]) => !f || f.test(u));
      const host = (u: string) => { try { return new URL(u).host; } catch { return ''; } }, hosts = new Map<string, number>();
      for (const [u] of list) { const h = host(u); if (h) hosts.set(h, (hosts.get(h) ?? 0) + 1); }
      const out: any = { hotes: [...hosts].sort((m, n) => n[1] - m[1]).map(([h, n]) => `${h} (${n})`), adresses: list.slice(0, a.limit).map(([u, w]) => (ar ? { url: u, dans: [...w].slice(0, 3).join(', ') } : u)), chemins: [...paths].filter((p) => !f || f.test(p)).slice(0, a.limit) };
      if (a.capture) {
        const j = JSON.parse(readFileSync(c.session.path(a.capture), 'utf8')), seen: string[] = (j.log?.entries ?? []).map((e: any) => e.request.url), sh = new Set(seen.map(host));
        out.comparaison = { requetes_observees: seen.length, hotes_communs: [...hosts.keys()].filter((h) => sh.has(h)), hotes_jamais_observes: [...hosts.keys()].filter((h) => !sh.has(h)).slice(0, 100), hotes_absents_du_code: [...sh].filter((h) => !hosts.has(h)), chemins_observes_et_prevus: [...paths].filter((p) => seen.some((u) => u.includes(p))).slice(0, 100) };
        void harSummary;
      }
      return { data: out, limits: list.length > a.limit ? [`${list.length} adresses`] : [] };
    } },
];
