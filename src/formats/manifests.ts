// Manifestes et verrous de dépendances : Maven, Gradle, npm, Cargo, Go, Python, PHP, Ruby, CocoaPods, Dart, .NET, SBOM.
import { parseXml } from '../util/xml.ts';

interface Dep { nom: string; version?: string; portee?: string }
const uniq = (l: Dep[]): Dep[] => { const s = new Set<string>(); return l.filter((d) => { const k = `${d.nom}@${d.version ?? ''}@${d.portee ?? ''}`; if (s.has(k)) return false; s.add(k); return true; }); };
const child = (n: any, k: string) => n?.children?.find((c: any) => c.name.replace(/^.*:/, '') === k);
const kids = (n: any, k: string): any[] => n?.children?.filter((c: any) => c.name.replace(/^.*:/, '') === k) ?? [];
const txt = (n: any, k: string): string | undefined => child(n, k)?.text?.trim() || undefined;

function pom(s: string): any {
  const root = parseXml(s), p = root.name === 'project' ? root : child(root, 'project') ?? root, props: Record<string, string> = {};
  for (const c of child(p, 'properties')?.children ?? []) props[c.name] = c.text?.trim() ?? '';
  const parent = child(p, 'parent');
  props['project.version'] = txt(p, 'version') ?? txt(parent, 'version') ?? '';
  props['project.groupId'] = txt(p, 'groupId') ?? txt(parent, 'groupId') ?? '';
  const sub = (v?: string): string | undefined => { let r = v; for (let i = 0; r && i < 8 && /\$\{/.test(r); i++) r = r.replace(/\$\{([^}]+)\}/g, (m, k) => props[k] ?? m); return r; };
  const dep = (d: any): Dep => ({ nom: `${sub(txt(d, 'groupId'))}:${sub(txt(d, 'artifactId'))}`, version: sub(txt(d, 'version')), portee: txt(d, 'scope') ?? (txt(d, 'optional') === 'true' ? 'optionnelle' : undefined) });
  return {
    format: 'Maven (pom.xml)', nom: `${sub(txt(p, 'groupId')) ?? props['project.groupId']}:${txt(p, 'artifactId')}`, version: sub(txt(p, 'version')) ?? props['project.version'], emballage: txt(p, 'packaging') ?? 'jar', titre: txt(p, 'name'), licence: kids(child(p, 'licenses'), 'license').map((l) => txt(l, 'name')), depot: txt(child(p, 'scm'), 'url'), parent: parent ? `${txt(parent, 'groupId')}:${txt(parent, 'artifactId')}:${txt(parent, 'version')}` : undefined, modules: kids(child(p, 'modules'), 'module').map((m) => m.text?.trim()),
    dependances: uniq(kids(child(p, 'dependencies'), 'dependency').map(dep)), gerees: uniq(kids(child(child(p, 'dependencyManagement'), 'dependencies'), 'dependency').map(dep)), extensions: kids(child(child(p, 'build'), 'plugins'), 'plugin').map((g) => `${sub(txt(g, 'groupId')) ?? 'org.apache.maven.plugins'}:${txt(g, 'artifactId')} ${sub(txt(g, 'version')) ?? ''}`.trim()), depots: kids(child(p, 'repositories'), 'repository').map((r) => txt(r, 'url')), proprietes: props,
  };
}
function gradleModule(j: any): any {
  const c = j.component ?? {};
  const ver = (v: any) => (typeof v === 'string' ? v : v?.strictly ?? v?.requires ?? v?.prefers);
  return { format: 'Gradle (.module)', version_format: j.formatVersion, nom: `${c.group}:${c.module}`, version: c.version, redirige: c.url, cree_par: j.createdBy?.gradle?.version ? `Gradle ${j.createdBy.gradle.version}` : undefined, variantes: (j.variants ?? []).map((v: any) => ({ nom: v.name, attributs: Object.entries(v.attributes ?? {}).map(([k, x]) => `${k.replace(/^org\.gradle\./, '')}=${x}`).join(', '), dependances: (v.dependencies ?? []).map((d: any) => `${d.group}:${d.module}:${ver(d.version) ?? '?'}`), contraintes: (v.dependencyConstraints ?? []).length, fichiers: (v.files ?? []).map((f: any) => `${f.name} (${f.size})`), capacites: (v.capabilities ?? []).map((q: any) => `${q.group}:${q.name}:${q.version}`) })) };
}
/** Sections « [nom] » et paires d'un TOML simple (tables, chaînes, tables en ligne). */
function toml(s: string): Record<string, Record<string, string>> {
  const out: Record<string, Record<string, string>> = { '': {} };
  let cur = '', n = 0;
  for (const raw of s.replace(/=\s*\[\s*\r?\n([\s\S]*?)\]/g, (_m, b) => `= [${b.replace(/#.*$/gm, '').replace(/\s*\r?\n\s*/g, ' ')}]`).split(/\r?\n/)) {
    const l = raw.trim();
    if (!l || l.startsWith('#')) continue;
    const aot = l.match(/^\[\[([^\]]+)\]\]/), sec = l.match(/^\[([^\]]+)\]/);
    if (aot) { cur = `${aot[1].trim()}#${n++}`; out[cur] = {}; continue; }
    if (sec) { cur = sec[1].trim(); out[cur] ??= {}; continue; }
    const m = l.match(/^("[^"]+"|[\w.-]+)\s*=\s*(.*)$/);
    if (m) out[cur][m[1].replace(/"/g, '')] = m[2].replace(/\s+#.*$/, '').trim();
  }
  return out;
}
const un = (v?: string) => v?.match(/^"([^"]*)"|^'([^']*)'/)?.slice(1).find((x) => x !== undefined) ?? v;
const tver = (v: string): string => (/^\{/.test(v) ? v.match(/version\s*=\s*"([^"]+)"/)?.[1] ?? v.match(/(git|path|workspace)\s*=\s*("[^"]+"|true)/)?.[0] ?? v : un(v) ?? v);
const list = (v?: string) => [...(v ?? '').matchAll(/"([^"]+)"|'([^']+)'/g)].map((m) => m[1] ?? m[2]);

/** Reconnaît un manifeste à son nom ou à son contenu ; rend null sinon. */
export function manifestInfo(name: string, s: string): any | null {
  const n = (name.split(/[\\/]/).pop() ?? '').toLowerCase();
  const json = (): any => { try { return JSON.parse(s.replace(/^﻿/, '')); } catch { return null; } };
  if (n === 'pom.xml' || /\.pom$/.test(n) || /<project[^>]*maven\.apache\.org\/POM/.test(s.slice(0, 2000))) return pom(s);
  if (/\.module$/.test(n) || /"formatVersion"\s*:[\s\S]{0,400}"component"/.test(s.slice(0, 1500))) { const j = json(); if (j?.component) return gradleModule(j); }
  if (/\.gradle(\.kts)?$/.test(n)) {
    const deps = [...s.matchAll(/^\s*(api|implementation|compileOnly|runtimeOnly|testImplementation|kapt|ksp|annotationProcessor|androidTestImplementation|debugImplementation|classpath|compile)\s*\(?\s*(?:platform\()?\s*["']([^"']+)["']/gm)].map((m) => { const q = m[2].split(':'); return { nom: q.slice(0, 2).join(':'), version: q[2], portee: m[1] }; });
    return { format: 'Gradle (script)', extensions: [...s.matchAll(/(?:id\s*\(?\s*["']([^"']+)["']\)?(?:\s*version\s*\(?["']([^"']+)["'])?|apply plugin:\s*["']([^"']+)["'])/g)].map((m) => `${m[1] ?? m[3]} ${m[2] ?? ''}`.trim()), android: Object.fromEntries([...s.matchAll(/\b(applicationId|namespace|minSdk(?:Version)?|targetSdk(?:Version)?|compileSdk(?:Version)?|versionCode|versionName)\s*[=(]?\s*["']?([\w.]+)/g)].map((m) => [m[1], m[2]])), dependances: uniq(deps), catalogue: [...s.matchAll(/\b(api|implementation|compileOnly|testImplementation|ksp)\s*\(?\s*(libs\.[\w.]+)/g)].map((m) => m[2]) };
  }
  if (n === 'gradle.lockfile') return { format: 'Gradle (verrou)', dependances: [...s.matchAll(/^([^#=\s:]+:[^=:\s]+):([^=\s]+)=(.*)$/gm)].map((m) => ({ nom: m[1], version: m[2], portee: m[3] })) };
  if (n === 'package.json') { const j = json(); if (j) return { format: 'npm (package.json)', nom: j.name, version: j.version, licence: j.license, scripts: j.scripts, dependances: Object.entries(j.dependencies ?? {}).map(([nom, version]) => ({ nom, version })), developpement: Object.entries(j.devDependencies ?? {}).map(([nom, version]) => ({ nom, version })), pairs: Object.entries(j.peerDependencies ?? {}).map(([nom, version]) => ({ nom, version })), installation: Object.entries(j.scripts ?? {}).filter(([k]) => /^(pre|post)?install$|^prepare$/.test(k)).map(([k, v]) => `${k} : ${v}`) }; }
  if (n === 'package-lock.json' || n === 'npm-shrinkwrap.json') { const j = json(); if (j) return { format: `npm (verrou v${j.lockfileVersion})`, nom: j.name, dependances: uniq(j.packages ? Object.entries<any>(j.packages).filter(([k]) => k).map(([k, v]) => ({ nom: k.replace(/^.*node_modules\//, ''), version: v.version, portee: v.dev ? 'développement' : v.optional ? 'optionnelle' : undefined, ...(v.hasInstallScript ? { installation: 'oui' } : {}) })) : Object.entries<any>(j.dependencies ?? {}).map(([nom, v]) => ({ nom, version: v.version }))) }; }
  if (n === 'yarn.lock') return { format: 'Yarn (verrou)', dependances: uniq([...s.matchAll(/^"?((?:@[^/\s"]+\/)?[^@\s"]+)@[^\n]*:\r?\n\s+version:? "?([^"\n]+)"?/gm)].map((m) => ({ nom: m[1], version: m[2] }))) };
  if (n === 'pnpm-lock.yaml') return { format: 'pnpm (verrou)', dependances: uniq([...s.matchAll(/^ {2}['"]?\/?((?:@[^/\s]+\/)?[^@/\s'"(]+)[@/]([0-9][^:('"\s]*)[^\n]*:\s*$/gm)].map((m) => ({ nom: m[1], version: m[2] }))) };
  if (n === 'cargo.toml') { const q = toml(s), sec = (re: RegExp) => Object.entries(q).filter(([k]) => re.test(k)).flatMap(([k, v]) => (/dependencies\.[\w-]+$/.test(k) ? [{ nom: k.split('.').pop()!, version: un(v.version) }] : Object.entries(v).map(([nom, w]) => ({ nom, version: tver(w) })))); const p = q.package ?? {}; return { format: 'Cargo.toml', nom: un(p.name), version: un(p.version), edition: un(p.edition), licence: un(p.license), dependances: uniq(sec(/(^|\.)dependencies(\.|$)/)), developpement: uniq(sec(/dev-dependencies/)), construction: uniq(sec(/build-dependencies/)), fonctionnalites: q.features, membres: list(q.workspace?.members) }; }
  if (n === 'cargo.lock') return { format: 'Cargo.lock', dependances: Object.entries(toml(s)).filter(([k]) => k.startsWith('package#')).map(([, v]) => ({ nom: un(v.name)!, version: un(v.version), portee: un(v.source)?.replace(/^registry\+.*/, 'registre') })) };
  if (n === 'go.mod') return { format: 'go.mod', nom: s.match(/^module\s+(\S+)/m)?.[1], go: s.match(/^go\s+(\S+)/m)?.[1], dependances: uniq([...s.matchAll(/^\s*(?:require\s+)?([\w.-]+\.[\w./~-]+)\s+(v[\w.+-]+)(\s*\/\/ indirect)?/gm)].map((m) => ({ nom: m[1], version: m[2], portee: m[3] ? 'indirecte' : undefined }))), remplacements: [...s.matchAll(/^\s*(?:replace\s+)?(\S+(?: \S+)?)\s+=>\s+(.+)$/gm)].map((m) => `${m[1]} → ${m[2].trim()}`) };
  if (n === 'go.sum') return { format: 'go.sum', dependances: uniq([...s.matchAll(/^(\S+) (v\S+?)(?:\/go\.mod)? h1:/gm)].map((m) => ({ nom: m[1], version: m[2] }))) };
  if (n === 'pyproject.toml') { const q = toml(s), p = q.project ?? {}, po = q['tool.poetry'] ?? {}; return { format: 'pyproject.toml', nom: un(p.name ?? po.name), version: un(p.version ?? po.version), python: un(p['requires-python']), dependances: [...list(p.dependencies).map((d) => ({ nom: d.match(/^[\w.-]+/)?.[0] ?? d, version: d.replace(/^[\w.-]+(\[[^\]]*\])?\s*/, '') || undefined })), ...Object.entries(q['tool.poetry.dependencies'] ?? {}).map(([nom, v]) => ({ nom, version: tver(v) }))], construction: list(q['build-system']?.requires) }; }
  if (n === 'poetry.lock' || n === 'uv.lock') return { format: n, dependances: Object.entries(toml(s)).filter(([k]) => k.startsWith('package#')).map(([, v]) => ({ nom: un(v.name)!, version: un(v.version) })) };
  if (/^requirements.*\.txt$|^constraints.*\.txt$/.test(n)) return { format: 'requirements.txt', dependances: s.split(/\r?\n/).map((l) => l.replace(/\s+#.*$|^#.*$/, '').trim()).filter((l) => l && !l.startsWith('-')).map((l) => { const m = l.match(/^([\w.-]+)(?:\[[^\]]*\])?\s*([^;\s].*?)?(?:;.*)?$/); return { nom: m?.[1] ?? l, version: m?.[2]?.replace(/ --hash.*$/, '').trim() || undefined }; }) };
  if (n === 'pipfile.lock') { const j = json(); if (j) return { format: 'Pipfile.lock', dependances: Object.entries<any>(j.default ?? {}).map(([nom, v]) => ({ nom, version: v.version })), developpement: Object.entries<any>(j.develop ?? {}).map(([nom, v]) => ({ nom, version: v.version })) }; }
  if (n === 'composer.json') { const j = json(); if (j) return { format: 'composer.json', nom: j.name, dependances: Object.entries(j.require ?? {}).map(([nom, version]) => ({ nom, version })), developpement: Object.entries(j['require-dev'] ?? {}).map(([nom, version]) => ({ nom, version })) }; }
  if (n === 'composer.lock') { const j = json(); if (j) return { format: 'composer.lock', dependances: (j.packages ?? []).map((p: any) => ({ nom: p.name, version: p.version })), developpement: (j['packages-dev'] ?? []).map((p: any) => ({ nom: p.name, version: p.version })) }; }
  if (n === 'gemfile.lock') return { format: 'Gemfile.lock', dependances: uniq([...s.matchAll(/^ {4}([\w.-]+) \(([^)]+)\)$/gm)].map((m) => ({ nom: m[1], version: m[2] }))) };
  if (n === 'gemfile') return { format: 'Gemfile', dependances: [...s.matchAll(/^\s*gem\s+["']([^"']+)["'](?:\s*,\s*["']([^"']+)["'])?/gm)].map((m) => ({ nom: m[1], version: m[2] })) };
  if (n === 'podfile.lock') return { format: 'Podfile.lock', dependances: uniq([...(s.split(/^DEPENDENCIES:/m)[0]).matchAll(/^ {2}- "?([\w+./-]+) \(([^)=<>~]+)\)/gm)].map((m) => ({ nom: m[1], version: m[2] }))) };
  if (n === 'package.resolved') { const j = json(); const l = j?.pins ?? j?.object?.pins; if (l) return { format: 'Swift (Package.resolved)', dependances: l.map((p: any) => ({ nom: p.identity ?? p.package, version: p.state?.version ?? p.state?.revision, portee: p.location ?? p.repositoryURL })) }; }
  if (n === 'pubspec.yaml' || n === 'pubspec.lock') { const lock = n.endsWith('.lock'); return { format: n, nom: s.match(/^name:\s*(\S+)/m)?.[1], version: s.match(/^version:\s*(\S+)/m)?.[1], dependances: lock ? [...s.matchAll(/^ {2}(\w+):\r?\n(?: {4}[^\n]*\n)*? {4}version: "([^"]+)"/gm)].map((m) => ({ nom: m[1], version: m[2] })) : [...(s.match(/^dependencies:\s*\n((?: {2}.*\n?)*)/m)?.[1] ?? '').matchAll(/^ {2}(\w+):\s*(.*)$/gm)].map((m) => ({ nom: m[1], version: m[2] || undefined })) }; }
  if (/\.(cs|fs|vb)proj$|^directory\.packages\.props$|^packages\.config$/.test(n)) return { format: '.NET (projet)', cible: s.match(/<TargetFrameworks?>([^<]+)/)?.[1], dependances: uniq([...s.matchAll(/<Package(?:Reference|Version)?\s+(?:Include|Update|id)="([^"]+)"(?:[^>]*?version="([^"]+)")?/gi)].map((m) => ({ nom: m[1], version: m[2] }))), projets: [...s.matchAll(/<ProjectReference\s+Include="([^"]+)"/g)].map((m) => m[1]) };
  if (n === 'packages.lock.json') { const j = json(); if (j) return { format: '.NET (verrou)', dependances: uniq(Object.entries<any>(j.dependencies ?? {}).flatMap(([fw, l]) => Object.entries<any>(l).map(([nom, v]) => ({ nom, version: v.resolved, portee: `${fw}${v.type === 'Transitive' ? ', transitive' : ''}` })))) }; }
  if (/\.deps\.json$/.test(n)) { const j = json(); if (j?.libraries) return { format: '.NET (deps.json)', cible: j.runtimeTarget?.name, dependances: Object.entries<any>(j.libraries).map(([k, v]) => ({ nom: k.split('/')[0], version: k.split('/')[1], portee: v.type })) }; }
  if (/^conanfile\.txt$|^vcpkg\.json$/.test(n)) { if (n === 'vcpkg.json') { const j = json(); return { format: 'vcpkg', nom: j?.name, version: j?.version ?? j?.['version-string'], dependances: (j?.dependencies ?? []).map((d: any) => ({ nom: d.name ?? d, version: d['version>='] })) }; } return { format: 'Conan', dependances: [...(s.match(/\[requires\]([\s\S]*?)(\n\[|$)/)?.[1] ?? '').matchAll(/^\s*([\w.+-]+)\/(\S+)/gm)].map((m) => ({ nom: m[1], version: m[2] })) }; }
  if (/"bomFormat"\s*:\s*"CycloneDX"/.test(s)) { const j = json(); if (j) return { format: `CycloneDX ${j.specVersion}`, sujet: j.metadata?.component?.name, dependances: (j.components ?? []).map((c: any) => ({ nom: `${c.group ? c.group + '/' : ''}${c.name}`, version: c.version, portee: c.type, purl: c.purl })) }; }
  if (/"spdxVersion"\s*:/.test(s)) { const j = json(); if (j) return { format: j.spdxVersion, sujet: j.name, dependances: (j.packages ?? []).map((p: any) => ({ nom: p.name, version: p.versionInfo, portee: p.licenseConcluded })) }; }
  if (/<bom[^>]*cyclonedx\.org/.test(s.slice(0, 2000))) { const r = parseXml(s), b = r.name === 'bom' ? r : child(r, 'bom'); return { format: 'CycloneDX (XML)', dependances: kids(child(b, 'components'), 'component').map((c) => ({ nom: txt(c, 'name')!, version: txt(c, 'version'), portee: c.attrs.type })) }; }
  return null;
}
