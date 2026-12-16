// Dependency manifests and lockfiles: Maven, Gradle, npm, Cargo, Go, Python, PHP, Ruby, CocoaPods, Dart, .NET, SBOM.
import { parseXml } from '../util/xml.ts';
import { replaceDelimited } from '../util/scan.ts';
import { otherManifest } from './lockfiles.ts';

/**
 * A line without its comment: what s.replace(/\s+#.*$/, '') gives (with `leading`, /\s+#.*$|^#.*$/), in linear time:
 * the first “#” of the last line that follows a blank goes, with the whole blank run before it (line ends included);
 * with `leading`, a text of one line that starts with “#” is all comment.
 */
const dropComment = (s: string, leading = false): string => {
  const last = /(?<!.).*$/.exec(s)!.index;
  if (leading && last === 0 && s[0] === '#') return '';
  for (let q = s.indexOf('#', last); q >= 0; q = s.indexOf('#', q + 1))
    if (q > 0 && /\s/.test(s[q - 1])) { let p = q - 1; while (p > 0 && /\s/.test(s[p - 1])) p--; return s.slice(0, p); }
  return s;
};

interface Dep { name: string; version?: string; scope?: string }
const uniq = (l: Dep[]): Dep[] => { const s = new Set<string>(); return l.filter((d) => { const k = `${d.name}@${d.version ?? ''}@${d.scope ?? ''}`; if (s.has(k)) return false; s.add(k); return true; }); };
const child = (n: any, k: string) => n?.children?.find((c: any) => c.name.replace(/^.*:/, '') === k);
const kids = (n: any, k: string): any[] => n?.children?.filter((c: any) => c.name.replace(/^.*:/, '') === k) ?? [];
const txt = (n: any, k: string): string | undefined => child(n, k)?.text?.trim() || undefined;

function pom(s: string): any {
  const root = parseXml(s), p = root.name === 'project' ? root : child(root, 'project') ?? root, props: Record<string, string> = {};
  for (const c of child(p, 'properties')?.children ?? []) props[c.name] = c.text?.trim() ?? '';
  const parent = child(p, 'parent');
  props['project.version'] = txt(p, 'version') ?? txt(parent, 'version') ?? '';
  props['project.groupId'] = txt(p, 'groupId') ?? txt(parent, 'groupId') ?? '';
  const sub = (v?: string): string | undefined => { let r = v; for (let i = 0; r && i < 8 && /\$\{/.test(r); i++) r = replaceDelimited(r, '${', '}', (m, k) => props[k] ?? m); return r; };
  const dep = (d: any): Dep => ({ name: `${sub(txt(d, 'groupId'))}:${sub(txt(d, 'artifactId'))}`, version: sub(txt(d, 'version')), scope: txt(d, 'scope') ?? (txt(d, 'optional') === 'true' ? 'optional' : undefined) });
  return {
    format: 'Maven (pom.xml)', name: `${sub(txt(p, 'groupId')) ?? props['project.groupId']}:${txt(p, 'artifactId')}`, version: sub(txt(p, 'version')) ?? props['project.version'], packaging: txt(p, 'packaging') ?? 'jar', title: txt(p, 'name'), license: kids(child(p, 'licenses'), 'license').map((l) => txt(l, 'name')), repository: txt(child(p, 'scm'), 'url'), parent: parent ? `${txt(parent, 'groupId')}:${txt(parent, 'artifactId')}:${txt(parent, 'version')}` : undefined, modules: kids(child(p, 'modules'), 'module').map((m) => m.text?.trim()),
    dependencies: uniq(kids(child(p, 'dependencies'), 'dependency').map(dep)), managed: uniq(kids(child(child(p, 'dependencyManagement'), 'dependencies'), 'dependency').map(dep)), extensions: kids(child(child(p, 'build'), 'plugins'), 'plugin').map((g) => `${sub(txt(g, 'groupId')) ?? 'org.apache.maven.plugins'}:${txt(g, 'artifactId')} ${sub(txt(g, 'version')) ?? ''}`.trim()), repositories: kids(child(p, 'repositories'), 'repository').map((r) => txt(r, 'url')), properties: props,
  };
}
function gradleModule(j: any): any {
  const c = j.component ?? {};
  const ver = (v: any) => (typeof v === 'string' ? v : v?.strictly ?? v?.requires ?? v?.prefers);
  return { format: 'Gradle (.module)', format_version: j.formatVersion, name: `${c.group}:${c.module}`, version: c.version, redirected: c.url, created_by: j.createdBy?.gradle?.version ? `Gradle ${j.createdBy.gradle.version}` : undefined, variants: (j.variants ?? []).map((v: any) => ({ name: v.name, attributes: Object.entries(v.attributes ?? {}).map(([k, x]) => `${k.replace(/^org\.gradle\./, '')}=${x}`).join(', '), dependencies: (v.dependencies ?? []).map((d: any) => `${d.group}:${d.module}:${ver(d.version) ?? '?'}`), constraints: (v.dependencyConstraints ?? []).length, files: (v.files ?? []).map((f: any) => `${f.name} (${f.size})`), capabilities: (v.capabilities ?? []).map((q: any) => `${q.group}:${q.name}:${q.version}`) })) };
}
/**
 * Arrays written over several lines (“= [” then a line break) joined on one line, comments removed. One pass: once
 * no “]” is left, no later array can end either.
 */
function joinArrays(s: string): string {
  let out = '', p = 0;
  const open = /=\s*\[\s*\r?\n/g;
  for (let m = open.exec(s); m; m = open.exec(s)) {
    const close = s.indexOf(']', m.index + m[0].length);
    if (close < 0) break;
    out += `${s.slice(p, m.index)}= [${s.slice(m.index + m[0].length, close).replace(/#.*$/gm, '').replace(/(?<!\s)\s*\r?\n\s*/g, ' ')}]`;
    p = close + 1;
    open.lastIndex = p;
  }
  return out + s.slice(p);
}
/** Sections “[name]” and pairs of a simple TOML (tables, strings, inline tables). */
function toml(s: string): Record<string, Record<string, string>> {
  const out: Record<string, Record<string, string>> = { '': {} };
  let cur = '', n = 0;
  for (const raw of joinArrays(s).split(/\r?\n/)) {
    const l = raw.trim();
    if (!l || l.startsWith('#')) continue;
    const aot = l.match(/^\[\[([^\]]+)\]\]/), sec = l.match(/^\[([^\]]+)\]/);
    if (aot) { cur = `${aot[1].trim()}#${n++}`; out[cur] = {}; continue; }
    if (sec) { cur = sec[1].trim(); out[cur] ??= {}; continue; }
    const m = l.match(/^("[^"]+"|[\w.-]+)\s*=\s*(.*)$/);
    if (m) out[cur][m[1].replace(/"/g, '')] = m[2].replace(/(?<!\s)\s+#.*$/, '').trim();
  }
  return out;
}
const un = (v?: string) => v?.match(/^"([^"]*)"|^'([^']*)'/)?.slice(1).find((x) => x !== undefined) ?? v;
const tver = (v: string): string => (/^\{/.test(v) ? v.match(/version\s*=\s*"([^"]+)"/)?.[1] ?? v.match(/(git|path|workspace)\s*=\s*("[^"]+"|true)/)?.[0] ?? v : un(v) ?? v);
const list = (v?: string) => [...(v ?? '').matchAll(/"([^"]+)"|'([^']+)'/g)].map((m) => m[1] ?? m[2]);

/** Recognizes a manifest by its name or its content; returns null otherwise. */
export function manifestInfo(name: string, s: string): any | null {
  const n = (name.split(/[\\/]/).pop() ?? '').toLowerCase();
  const json = (): any => { try { return JSON.parse(s.replace(/^\ufeff/, '')); } catch { return null; } };
  if (n === 'pom.xml' || /\.pom$/.test(n) || /<project[^>]*maven\.apache\.org\/POM/.test(s.slice(0, 2000))) return pom(s);
  if (/\.module$/.test(n) || /"formatVersion"\s*:[\s\S]{0,400}"component"/.test(s.slice(0, 1500))) { const j = json(); if (j?.component) return gradleModule(j); }
  if (/\.gradle(\.kts)?$/.test(n)) {
    const deps = [...s.matchAll(/^(?:(?=.)\s)*(api|implementation|compileOnly|runtimeOnly|testImplementation|kapt|ksp|annotationProcessor|androidTestImplementation|debugImplementation|classpath|compile)\s*\(?\s*(?:platform\()?\s*["']([^"']+)["']/gm)].map((m) => { const q = m[2].split(':'); return { name: q.slice(0, 2).join(':'), version: q[2], scope: m[1] }; });
    return { format: 'Gradle (script)', extensions: [...s.matchAll(/(?:id\s*\(?\s*["']([^"']+)["']\)?(?:\s*version\s*\(?["']([^"']+)["'])?|apply plugin:\s*["']([^"']+)["'])/g)].map((m) => `${m[1] ?? m[3]} ${m[2] ?? ''}`.trim()), android: Object.fromEntries([...s.matchAll(/\b(applicationId|namespace|minSdk(?:Version)?|targetSdk(?:Version)?|compileSdk(?:Version)?|versionCode|versionName)\s*[=(]?\s*["']?([\w.]+)/g)].map((m) => [m[1], m[2]])), dependencies: uniq(deps), catalog: [...s.matchAll(/\b(api|implementation|compileOnly|testImplementation|ksp)\s*\(?\s*(libs\.[\w.]+)/g)].map((m) => m[2]) };
  }
  if (/^(?:buildscript-)?gradle\.lockfile$/.test(n)) return { format: 'Gradle (lockfile)', dependencies: [...s.matchAll(/^([^#=\s:]+:[^=:\s]+):([^=\s]+)=(.*)$/gm)].map((m) => ({ name: m[1], version: m[2], scope: m[3] })) };
  if (n === 'package.json') { const j = json(); if (j) return { format: 'npm (package.json)', name: j.name, version: j.version, license: j.license, scripts: j.scripts, dependencies: Object.entries(j.dependencies ?? {}).map(([name, version]) => ({ name, version })), dev_dependencies: Object.entries(j.devDependencies ?? {}).map(([name, version]) => ({ name, version })), peer_dependencies: Object.entries(j.peerDependencies ?? {}).map(([name, version]) => ({ name, version })), install_scripts: Object.entries(j.scripts ?? {}).filter(([k]) => /^(pre|post)?install$|^prepare$/.test(k)).map(([k, v]) => `${k}: ${v}`) }; }
  if (n === 'package-lock.json' || n === 'npm-shrinkwrap.json') { const j = json(); if (j) return { format: `npm (lockfile v${j.lockfileVersion})`, name: j.name, dependencies: uniq(j.packages ? Object.entries<any>(j.packages).filter(([k]) => k).map(([k, v]) => ({ name: k.replace(/^.*node_modules\//, ''), version: v.version, scope: v.dev ? 'development' : v.optional ? 'optional' : undefined, ...(v.hasInstallScript ? { install_script: 'yes' } : {}) })) : Object.entries<any>(j.dependencies ?? {}).map(([name, v]) => ({ name, version: v.version }))) }; }
  if (n === 'yarn.lock') return { format: 'Yarn (lockfile)', dependencies: uniq([...s.matchAll(/^"?((?:@[^/\s"]+\/)?[^@\s"]+)@[^\n]*:\r?\n\s+version:? "?([^"\n]+)"?/gm)].map((m) => ({ name: m[1], version: m[2] }))) };
  if (n === 'pnpm-lock.yaml') return { format: 'pnpm (lockfile)', dependencies: uniq([...s.matchAll(/^ {2}['"]?\/?((?:@[^/\s]+\/)?[^@/\s'"(]+)[@/]([0-9][^:('"\s]*)[^\n]*:\s*$/gm)].map((m) => ({ name: m[1], version: m[2] }))) };
  if (n === 'cargo.toml') { const q = toml(s), sec = (re: RegExp) => Object.entries(q).filter(([k]) => re.test(k)).flatMap(([k, v]) => (/dependencies\.[\w-]+$/.test(k) ? [{ name: k.split('.').pop()!, version: un(v.version) }] : Object.entries(v).map(([name, w]) => ({ name, version: tver(w) })))); const p = q.package ?? {}; return { format: 'Cargo.toml', name: un(p.name), version: un(p.version), edition: un(p.edition), license: un(p.license), dependencies: uniq(sec(/(^|\.)dependencies(\.|$)/)), dev_dependencies: uniq(sec(/dev-dependencies/)), build_dependencies: uniq(sec(/build-dependencies/)), features: q.features, members: list(q.workspace?.members) }; }
  if (n === 'cargo.lock') return { format: 'Cargo.lock', dependencies: Object.entries(toml(s)).filter(([k]) => k.startsWith('package#')).map(([, v]) => ({ name: un(v.name)!, version: un(v.version), scope: un(v.source)?.replace(/^registry\+.*/, 'registry') })) };
  if (n === 'go.mod') return { format: 'go.mod', name: s.match(/^module\s+(\S+)/m)?.[1], go: s.match(/^go\s+(\S+)/m)?.[1], dependencies: uniq([...s.matchAll(/^(?:(?=.)\s)*(?:require\s+)?((?=[\w.-][\w-]*\.[\w./~-])[\w./~-]+)\s+(v[\w.+-]+)(\s*\/\/ indirect)?/gm)].map((m) => ({ name: m[1], version: m[2], scope: m[3] ? 'indirect' : undefined }))), replacements: [...s.matchAll(/^(?:(?=.)\s)*(?:replace\s+)?(\S+(?: \S+)?)\s+=>\s+(.+)$/gm)].map((m) => `${m[1]} → ${m[2].trim()}`) };
  if (n === 'go.sum') return { format: 'go.sum', dependencies: uniq([...s.matchAll(/^(\S+) (v\S+?)(?:\/go\.mod)? h1:/gm)].map((m) => ({ name: m[1], version: m[2] }))) };
  if (n === 'pyproject.toml') { const q = toml(s), p = q.project ?? {}, po = q['tool.poetry'] ?? {}; return { format: 'pyproject.toml', name: un(p.name ?? po.name), version: un(p.version ?? po.version), python: un(p['requires-python']), dependencies: [...list(p.dependencies).map((d) => ({ name: d.match(/^[\w.-]+/)?.[0] ?? d, version: d.replace(/^[\w.-]+(\[[^\]]*\])?\s*/, '') || undefined })), ...Object.entries(q['tool.poetry.dependencies'] ?? {}).map(([name, v]) => ({ name, version: tver(v) }))], build_requires: list(q['build-system']?.requires) }; }
  if (n === 'poetry.lock' || n === 'uv.lock') return { format: n, dependencies: Object.entries(toml(s)).filter(([k]) => k.startsWith('package#')).map(([, v]) => ({ name: un(v.name)!, version: un(v.version) })) };
  if (/^requirements.*\.txt$|^constraints.*\.txt$/.test(n)) return { format: 'requirements.txt', dependencies: s.split(/\r?\n/).map((l) => dropComment(l, true).trim()).filter((l) => l && !l.startsWith('-')).map((l) => { const m = /^([\w.-]+)(?:\[[^\]]*\])?\s*/.exec(l), rest = m ? l.slice(m[0].length) : '', semi = rest.indexOf(';'); if (/(?!.)[\s\S]/.test(rest)) return { name: l, version: undefined }; return { name: m?.[1] ?? l, version: (semi < 0 ? rest : rest.slice(0, semi)).replace(/ --hash.*$/, '').trim() || undefined }; }) };
  if (n === 'pipfile.lock') { const j = json(); if (j) return { format: 'Pipfile.lock', dependencies: Object.entries<any>(j.default ?? {}).map(([name, v]) => ({ name, version: v.version })), development: Object.entries<any>(j.develop ?? {}).map(([name, v]) => ({ name, version: v.version })) }; }
  if (n === 'composer.json') { const j = json(); if (j) return { format: 'composer.json', name: j.name, dependencies: Object.entries(j.require ?? {}).map(([name, version]) => ({ name, version })), development: Object.entries(j['require-dev'] ?? {}).map(([name, version]) => ({ name, version })) }; }
  if (n === 'composer.lock') { const j = json(); if (j) return { format: 'composer.lock', dependencies: (j.packages ?? []).map((p: any) => ({ name: p.name, version: p.version })), development: (j['packages-dev'] ?? []).map((p: any) => ({ name: p.name, version: p.version })) }; }
  if (n === 'gemfile.lock') return { format: 'Gemfile.lock', dependencies: uniq([...s.matchAll(/^ {4}([\w.-]+) \(([^)]+)\)$/gm)].map((m) => ({ name: m[1], version: m[2] }))) };
  if (n === 'gemfile') return { format: 'Gemfile', dependencies: [...s.matchAll(/^(?:(?=.)\s)*gem\s+["']([^"']+)["'](?:\s*,\s*["']([^"']+)["'])?/gm)].map((m) => ({ name: m[1], version: m[2] })) };
  if (n === 'podfile.lock') return { format: 'Podfile.lock', dependencies: uniq([...(s.split(/^DEPENDENCIES:/m)[0]).matchAll(/^ {2}- "?([\w+./-]+) \(([^)=<>~]+)\)/gm)].map((m) => ({ name: m[1], version: m[2] }))) };
  if (n === 'package.resolved') { const j = json(); const l = j?.pins ?? j?.object?.pins; if (l) return { format: 'Swift (Package.resolved)', dependencies: l.map((p: any) => ({ name: p.identity ?? p.package, version: p.state?.version ?? p.state?.revision, scope: p.location ?? p.repositoryURL })) }; }
  if (n === 'pubspec.yaml' || n === 'pubspec.lock') { const lock = n.endsWith('.lock'); return { format: n, name: s.match(/^name:\s*(\S+)/m)?.[1], version: s.match(/^version:\s*(\S+)/m)?.[1], dependencies: lock ? [...s.matchAll(/^ {2}(\w+):\r?\n(?: {4}[^\n]*\n)*? {4}version: "([^"]+)"/gm)].map((m) => ({ name: m[1], version: m[2] })) : [...(s.match(/^dependencies:\s*\n((?: {2}.*\n?)*)/m)?.[1] ?? '').matchAll(/^ {2}(\w+):\s*(.*)$/gm)].map((m) => ({ name: m[1], version: m[2] || undefined })) }; }
  if (/\.(cs|fs|vb)proj$|^directory\.packages\.props$|^packages\.config$/.test(n)) return { format: '.NET (project)', target: s.match(/<TargetFrameworks?>([^<]+)/)?.[1], dependencies: uniq([...s.matchAll(/<Package(?:Reference|Version)?\s+(?:Include|Update|id)="([^"]+)"(?:[^>]*?version="([^"]+)")?/gi)].map((m) => ({ name: m[1], version: m[2] }))), projects: [...s.matchAll(/<ProjectReference\s+Include="([^"]+)"/g)].map((m) => m[1]) };
  if (n === 'packages.lock.json') { const j = json(); if (j) return { format: '.NET (lockfile)', dependencies: uniq(Object.entries<any>(j.dependencies ?? {}).flatMap(([fw, l]) => Object.entries<any>(l).map(([name, v]) => ({ name, version: v.resolved, scope: `${fw}${v.type === 'Transitive' ? ', transitive' : ''}` })))) }; }
  if (/\.deps\.json$/.test(n)) { const j = json(); if (j?.libraries) return { format: '.NET (deps.json)', target: j.runtimeTarget?.name, dependencies: Object.entries<any>(j.libraries).map(([k, v]) => ({ name: k.split('/')[0], version: k.split('/')[1], scope: v.type })) }; }
  if (/^conanfile\.txt$|^vcpkg\.json$/.test(n)) { if (n === 'vcpkg.json') { const j = json(); return { format: 'vcpkg', name: j?.name, version: j?.version ?? j?.['version-string'], dependencies: (j?.dependencies ?? []).map((d: any) => ({ name: d.name ?? d, version: d['version>='] })) }; } return { format: 'Conan', dependencies: [...(s.match(/\[requires\]([\s\S]*?)(\n\[|$)/)?.[1] ?? '').matchAll(/^(?:(?=.)\s)*([\w.+-]+)\/(\S+)/gm)].map((m) => ({ name: m[1], version: m[2] })) }; }
  const other = otherManifest(n, s); if (other) return other;
  if (/"bomFormat"\s*:\s*"CycloneDX"/.test(s)) { const j = json(); if (j) return { format: `CycloneDX ${j.specVersion}`, subject: j.metadata?.component?.name, dependencies: (j.components ?? []).map((c: any) => ({ name: `${c.group ? c.group + '/' : ''}${c.name}`, version: c.version, scope: c.type, purl: c.purl })) }; }
  if (/"spdxVersion"\s*:/.test(s)) { const j = json(); if (j) return { format: j.spdxVersion, subject: j.name, dependencies: (j.packages ?? []).map((p: any) => ({ name: p.name, version: p.versionInfo, scope: p.licenseConcluded })) }; }
  if (/<bom[^>]*cyclonedx\.org/.test(s.slice(0, 2000))) { const r = parseXml(s), b = r.name === 'bom' ? r : child(r, 'bom'); return { format: 'CycloneDX (XML)', dependencies: kids(child(b, 'components'), 'component').map((c) => ({ name: txt(c, 'name')!, version: txt(c, 'version'), scope: c.attrs.type })) }; }
  return null;
}
