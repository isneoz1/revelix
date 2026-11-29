// Inventaire logiciel (SBOM) : composants embarqués dans un binaire, une archive ou un dossier, avec leurs versions,
// exportés en CycloneDX 1.5 ou SPDX 2.3 ; vulnérabilités connues en option (OSV.dev, sur autorisation réseau).
import { createHash, randomUUID } from 'node:crypto';
import type { Target } from '../core/session.ts';
import type { Archive } from '../archive/archive.ts';
import { scanStrings } from './strings.ts';
import { VERSION } from '../core/version.ts';

export interface Component { type: 'application' | 'library' | 'framework' | 'file' | 'operating-system'; name: string; version?: string; group?: string; purl?: string; licenses?: string[]; source: string; where: string; sha256?: string }

// ───── Signatures de version (texte présent dans les bibliothèques compilées) ─────
const VERSION_STRINGS: { re: RegExp; name: string | ((m: RegExpMatchArray) => string); purl?: (v: string, m: RegExpMatchArray) => string; type?: Component['type'] }[] = [
  { re: /\bOpenSSL (\d+\.\d+\.\d+[a-z]?)(?:[ -]|$)/, name: 'openssl', purl: (v) => `pkg:generic/openssl@${v}` },
  { re: /\bLibreSSL (\d+\.\d+\.\d+)/, name: 'libressl', purl: (v) => `pkg:generic/libressl@${v}` },
  { re: /\b(?:deflate|inflate) (\d+\.\d+\.\d+(?:\.\d+)?) Copyright/, name: 'zlib', purl: (v) => `pkg:generic/zlib@${v}` },
  { re: /\blibpng version (\d+\.\d+\.\d+)/, name: 'libpng', purl: (v) => `pkg:generic/libpng@${v}` },
  { re: /\bSQLite (?:version )?(3\.\d+\.\d+)\b/, name: 'sqlite', purl: (v) => `pkg:generic/sqlite@${v}` },
  { re: /\blibcurl\/(\d+\.\d+\.\d+)/, name: 'curl', purl: (v) => `pkg:generic/curl@${v}` },
  { re: /\blibjpeg-turbo version (\d+\.\d+\.\d+)/, name: 'libjpeg-turbo', purl: (v) => `pkg:generic/libjpeg-turbo@${v}` },
  { re: /\bmbed TLS (\d+\.\d+\.\d+)/, name: 'mbedtls', purl: (v) => `pkg:generic/mbedtls@${v}` },
  { re: /\bwolfSSL (?:version )?(\d+\.\d+\.\d+)/, name: 'wolfssl', purl: (v) => `pkg:generic/wolfssl@${v}` },
  { re: /\bGnuTLS (\d+\.\d+\.\d+)/, name: 'gnutls', purl: (v) => `pkg:generic/gnutls@${v}` },
  { re: /\blibssh2[/ ](\d+\.\d+\.\d+)/, name: 'libssh2', purl: (v) => `pkg:generic/libssh2@${v}` },
  { re: /\bnghttp2\/(\d+\.\d+\.\d+)/, name: 'nghttp2', purl: (v) => `pkg:generic/nghttp2@${v}` },
  { re: /\bexpat_(\d+\.\d+\.\d+)/, name: 'expat', purl: (v) => `pkg:generic/expat@${v}` },
  { re: /\bLua (5\.\d\.\d+)\b/, name: 'lua', purl: (v) => `pkg:generic/lua@${v}` },
  { re: /\b(3\.\d+\.\d+) \(tags\/v\1/, name: 'cpython', purl: (v) => `pkg:generic/cpython@${v}` },
  { re: /library version Qt (\d+\.\d+\.\d+)/, name: 'qt', purl: (v) => `pkg:generic/qt@${v}`, type: 'framework' },
  { re: /\bElectron\/(\d+\.\d+\.\d+)/, name: 'electron', purl: (v) => `pkg:npm/electron@${v}`, type: 'framework' },
  { re: /\bChrome\/(\d+\.\d+\.\d+\.\d+)/, name: 'chromium', purl: (v) => `pkg:generic/chromium@${v}`, type: 'framework' },
  { re: /\bLavc(\d+\.\d+\.\d+)\b/, name: 'libavcodec (FFmpeg)', purl: (v) => `pkg:generic/libavcodec@${v}` },
  { re: /\bLavf(\d+\.\d+\.\d+)\b/, name: 'libavformat (FFmpeg)', purl: (v) => `pkg:generic/libavformat@${v}` },
  { re: /\bFFmpeg version n?(\d+\.\d+(?:\.\d+)?)/, name: 'ffmpeg', purl: (v) => `pkg:generic/ffmpeg@${v}` },
  { re: /\bx264 - core (\d+)/, name: 'x264', purl: (v) => `pkg:generic/x264@${v}` },
  { re: /\bWebM Project VP[89] (?:Encoder|Decoder) v(\d+\.\d+\.\d+)/, name: 'libvpx', purl: (v) => `pkg:generic/libvpx@${v}` },
  { re: /\bUnity(?:Player)?[ /]?(\d{4}\.\d+\.\d+[fpba]\d+)\b/, name: 'unity', purl: (v) => `pkg:generic/unity@${v}`, type: 'framework' },
  { re: /\bGodot Engine v(\d+\.\d+(?:\.\d+)?)/, name: 'godot', purl: (v) => `pkg:generic/godot@${v}`, type: 'framework' },
  { re: /\+\+UE([45])\+Release-(\d+\.\d+)/, name: 'unreal-engine', purl: (_v, m) => `pkg:generic/unreal-engine@${m[2]}`, type: 'framework' },
  { re: /version (\d+\.\d+\.\d+) of the Protocol Buffer runtime/, name: 'protobuf', purl: (v) => `pkg:generic/protobuf@${v}` },
  { re: /\bgrpc-c\/(\d+\.\d+\.\d+)/, name: 'grpc', purl: (v) => `pkg:generic/grpc@${v}` },
  { re: /\blibarchive (\d+\.\d+\.\d+)/, name: 'libarchive', purl: (v) => `pkg:generic/libarchive@${v}` },
  { re: /\blibgit2 (\d+\.\d+\.\d+)/, name: 'libgit2', purl: (v) => `pkg:generic/libgit2@${v}` },
  { re: /\bc-ares-(\d+\.\d+\.\d+)/, name: 'c-ares', purl: (v) => `pkg:generic/c-ares@${v}` },
  // Bannières des bibliothèques JavaScript empaquetées : « /*! jQuery v3.6.0 », « @license React v18.2.0 »
  { re: /(?:\/\*!|@license)\s+([A-Za-z][\w.-]{1,40}) v(\d+\.\d+\.\d+)\b/, name: (m) => m[1], purl: (v, m) => `pkg:npm/${m[1].toLowerCase()}@${v}` },
];
/** Outils de construction (pas des composants, mais utiles à l'inventaire). */
const TOOLCHAIN: { re: RegExp; name: string }[] = [
  { re: /\bGCC: \([^)]*\) (\d+\.\d+\.\d+)/, name: 'GCC' }, { re: /\bclang version (\d+\.\d+\.\d+)/, name: 'Clang' }, { re: /\brustc version (\d+\.\d+\.\d+)/, name: 'rustc' },
  { re: /\bGo cmd\/compile go(\d+\.\d+(?:\.\d+)?)/, name: 'Go' }, { re: /\bMicrosoft \(R\) C\/C\+\+ Optimizing Compiler Version (\d+\.\d+\.\d+)/, name: 'MSVC' },
];

/** Composants révélés par des chaînes de version dans un contenu brut. */
export function versionStrings(data: Uint8Array, where: string): { comps: Component[]; tools: { name: string; version: string }[] } {
  const comps: Component[] = [], tools: { name: string; version: string }[] = [], seen = new Set<string>();
  for (const s of scanStrings(data, { min: 6, max: 5_000_000 })) {
    for (const v of VERSION_STRINGS) {
      const m = s.text.match(v.re);
      if (!m) continue;
      const ver = v.name === 'unreal-engine' ? m[2] : m[m.length > 2 && typeof v.name === 'function' ? 2 : 1], name = typeof v.name === 'function' ? v.name(m) : v.name, key = `${name}@${ver}`;
      if (seen.has(key)) continue;
      seen.add(key);
      comps.push({ type: v.type ?? 'library', name, version: ver, purl: v.purl?.(ver, m), source: 'chaîne de version', where: `${where} @ 0x${s.off.toString(16)}` });
    }
    for (const t of TOOLCHAIN) { const m = s.text.match(t.re); if (m && !tools.some((q) => q.name === t.name && q.version === m[1])) tools.push({ name: t.name, version: m[1] }); }
  }
  return { comps, tools };
}

const kv = (t: string) => Object.fromEntries(t.split(/\r?\n/).map((l) => /^([\w.-]+)\s*[:=]\s*(.*)$/.exec(l.trim())).filter(Boolean).map((m) => [m![1].toLowerCase(), m![2].trim()]));
/** Composants déclarés dans une archive : Maven, AndroidX/Kotlin, npm, PyPI, NuGet ; bibliothèques natives incluses. */
export function archiveComponents(z: Archive, where: string, deep = true): { comps: Component[]; tools: { name: string; version: string }[] } {
  const comps: Component[] = [], tools: { name: string; version: string }[] = [];
  for (const e of z.entries) {
    if (e.dir) continue;
    const p = e.path;
    try {
      let m: RegExpMatchArray | null;
      if ((m = /^META-INF\/maven\/([^/]+)\/([^/]+)\/pom\.properties$/.exec(p))) { const k = kv(e.read().toString('utf8')); if (k.version) comps.push({ type: 'library', group: k.groupid ?? m[1], name: k.artifactid ?? m[2], version: k.version, purl: `pkg:maven/${k.groupid ?? m[1]}/${k.artifactid ?? m[2]}@${k.version}`, source: 'Maven (pom.properties)', where: `${where}!${p}` }); }
      else if ((m = /^META-INF\/([\w.-]+?)_([\w.-]+)\.version$/.exec(p))) { const v = e.read().toString('utf8').trim(); if (/^\d[\w.-]*$/.test(v)) comps.push({ type: 'library', group: m[1], name: m[2], version: v, purl: `pkg:maven/${m[1]}/${m[2]}@${v}`, source: 'Android/Kotlin (.version)', where: `${where}!${p}` }); }
      else if ((m = /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)\/package\.json$/.exec(p))) { const j = JSON.parse(e.read().toString('utf8')); if (j.name && j.version) comps.push({ type: 'library', name: j.name, version: j.version, purl: `pkg:npm/${j.name.replace(/^@/, '%40')}@${j.version}`, licenses: typeof j.license === 'string' ? [j.license] : undefined, source: 'npm (package.json)', where: `${where}!${p}` }); }
      else if (/\.dist-info\/METADATA$|\.egg-info\/PKG-INFO$|^PKG-INFO$/.test(p)) { const k = kv(e.read().toString('utf8').split(/\r?\n\r?\n/)[0]); if (k.name && k.version) comps.push({ type: 'library', name: k.name, version: k.version, purl: `pkg:pypi/${k.name.toLowerCase().replace(/[_.]+/g, '-')}@${k.version}`, licenses: k.license && k.license !== 'UNKNOWN' ? [k.license] : undefined, source: 'PyPI (métadonnées)', where: `${where}!${p}` }); }
      else if (/^[^/]+\.nuspec$/.test(p)) { const t = e.read().toString('utf8'), id = /<id>([^<]+)<\/id>/.exec(t)?.[1], v = /<version>([^<]+)<\/version>/.exec(t)?.[1]; if (id && v) comps.push({ type: 'library', name: id, version: v, purl: `pkg:nuget/${id}@${v}`, licenses: /<license type="expression">([^<]+)</.exec(t)?.[1] ? [/<license type="expression">([^<]+)</.exec(t)![1]] : undefined, source: 'NuGet (.nuspec)', where: `${where}!${p}` }); }
      else if (deep && /\.(so|dll|dylib)$|\.(js|mjs)$/.test(p) && e.size < 256 << 20) { const r = versionStrings(e.read(), `${where}!${p}`); comps.push(...r.comps); tools.push(...r.tools); }
    } catch { /* entrée illisible : les autres suffisent */ }
  }
  return { comps, tools };
}

/** Composants d'un binaire natif : crates Rust, modules Go, références .NET, dépendances dynamiques. */
export function nativeComponents(x: Target, deps: { rust?: any; go?: any; dotnetRefs?: { name: string; version: string }[] }): Component[] {
  const out: Component[] = [], p = x.program;
  const audit = deps.rust?.auditable?.packages as { name: string; version: string; source?: string; kind?: string }[] | undefined;
  if (audit?.length) for (const k of audit) out.push({ type: 'library', name: k.name, version: k.version, purl: `pkg:cargo/${k.name}@${k.version}`, source: `Rust (cargo-auditable${k.kind && k.kind !== 'runtime' ? `, ${k.kind}` : ''})`, where: x.name });
  else for (const k of deps.rust?.crates ?? []) if (k.version) out.push({ type: 'library', name: k.name, version: k.version, purl: `pkg:cargo/${k.name}@${k.version}`, source: `Rust (${k.source || 'chemins des sources'})`, where: x.name });
  if (deps.go) {
    const g = deps.go;
    if (g.version) out.push({ type: 'library', name: 'stdlib', group: 'golang', version: g.version.replace(/^go/, ''), purl: `pkg:golang/stdlib@${g.version.replace(/^go/, '')}`, source: 'Go (bibliothèque standard)', where: x.name });
    for (const d of g.deps ?? []) out.push({ type: 'library', name: d.path, version: d.version, purl: `pkg:golang/${d.path}@${d.version}`, source: `Go (buildinfo${d.replace ? `, remplacé par ${d.replace}` : ''})`, where: x.name });
  }
  for (const r of deps.dotnetRefs ?? []) out.push({ type: 'library', name: r.name, version: r.version, purl: `pkg:nuget/${r.name}@${r.version}`, source: '.NET (assemblée référencée)', where: x.name });
  const dyn = new Set<string>();
  if (p.pe) for (const i of p.imports) if (i.lib) dyn.add(i.lib.toLowerCase());
  for (const n of p.elf?.needed ?? []) dyn.add(n);
  for (const d of p.macho?.dylibs ?? []) dyn.add(`${d.name}${d.version ? `@${d.version}` : ''}`);
  for (const d of dyn) { const [n, v] = d.split('@'); out.push({ type: 'library', name: n, ...(v ? { version: v } : {}), source: 'dépendance dynamique', where: x.name }); }
  return out;
}

/** Retire les doublons (même nom, même version), en gardant la meilleure source. */
export function dedupe(list: Component[]): Component[] {
  const by = new Map<string, Component>();
  for (const c of list) { const k = `${(c.group ?? '').toLowerCase()}/${c.name.toLowerCase()}@${c.version ?? ''}`; if (!by.has(k) || (!by.get(k)!.purl && c.purl)) by.set(k, c); }
  return [...by.values()];
}

// ───── Exports ─────
const SPDX_IDS = new Set(['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'GPL-2.0', 'GPL-2.0-only', 'GPL-2.0-or-later', 'GPL-3.0', 'GPL-3.0-only', 'GPL-3.0-or-later', 'LGPL-2.1', 'LGPL-2.1-only', 'LGPL-2.1-or-later', 'LGPL-3.0', 'MPL-2.0', 'Unlicense', 'Zlib', 'BSL-1.0', '0BSD', 'CC0-1.0', 'Python-2.0', 'OpenSSL', 'EPL-2.0', 'AGPL-3.0']);
export interface Vuln { id: string; aliases: string[]; summary: string; severity: string; fixed: string[] }
export function cyclonedx(main: Component, comps: Component[], tools: { name: string; version: string }[], vulns?: Map<string, Vuln[]>): string {
  const ref = (i: number) => `c${i + 1}`;
  const comp = (c: Component, r: string) => ({ type: c.type, 'bom-ref': r, ...(c.group ? { group: c.group } : {}), name: c.name, ...(c.version ? { version: c.version } : {}), ...(c.purl ? { purl: c.purl } : {}), ...(c.sha256 ? { hashes: [{ alg: 'SHA-256', content: c.sha256 }] } : {}), ...(c.licenses?.length ? { licenses: c.licenses.map((l) => (SPDX_IDS.has(l) ? { license: { id: l } } : { license: { name: l } })) } : {}), evidence: { occurrences: [{ location: c.where }] }, properties: [{ name: 'revelix:source', value: c.source }] });
  const bom: any = {
    bomFormat: 'CycloneDX', specVersion: '1.5', serialNumber: `urn:uuid:${randomUUID()}`, version: 1,
    metadata: { timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'), tools: { components: [{ type: 'application', author: 'Revelix', name: 'revelix', version: VERSION }, ...tools.map((t) => ({ type: 'application', name: t.name, version: t.version, description: 'outil de construction repéré dans le binaire' }))] }, component: comp(main, 'main') },
    components: comps.map((c, i) => comp(c, ref(i))),
    dependencies: [{ ref: 'main', dependsOn: comps.map((_, i) => ref(i)) }],
  };
  // Notation : vecteur CVSS (méthode selon sa version) ou gravité nommée (GitHub : critical, high, moderate, low)
  const rating = (s: string) => (/^CVSS:4/.test(s) ? { method: 'CVSSv4', vector: s } : /^CVSS:3\.1/.test(s) ? { method: 'CVSSv31', vector: s } : /^CVSS:3/.test(s) ? { method: 'CVSSv3', vector: s } : /^\(?AV:/.test(s) ? { method: 'CVSSv2', vector: s } : /^(critical|high|moderate|medium|low)$/i.test(s) ? { method: 'other', severity: /^moderate$/i.test(s) ? 'medium' : s.toLowerCase() } : { method: 'other', vector: s });
  if (vulns?.size) bom.vulnerabilities = comps.flatMap((c, i) => (c.purl ? vulns.get(c.purl) ?? [] : []).map((v) => ({ id: v.id, source: { name: 'OSV', url: `https://osv.dev/vulnerability/${v.id}` }, description: v.summary, ...(v.severity ? { ratings: [rating(v.severity)] } : {}), ...(v.fixed.length ? { recommendation: `Mettre à jour vers ${v.fixed.join(' ou ')}` } : {}), affects: [{ ref: ref(i) }], ...(v.aliases.length ? { references: v.aliases.map((a) => ({ id: a, source: { name: a.startsWith('CVE-') ? 'NVD' : 'OSV' } })) } : {}) })));
  return JSON.stringify(bom, null, 2) + '\n';
}
export function spdx(main: Component, comps: Component[]): string {
  const created = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'), id = (i: number) => `SPDXRef-Package-${i + 1}`;
  const pkg = (c: Component, sid: string) => ({ SPDXID: sid, name: c.group ? `${c.group}:${c.name}` : c.name, versionInfo: c.version ?? 'NOASSERTION', downloadLocation: 'NOASSERTION', filesAnalyzed: false, ...(c.sha256 ? { checksums: [{ algorithm: 'SHA256', checksumValue: c.sha256 }] } : {}), licenseConcluded: 'NOASSERTION', licenseDeclared: c.licenses?.length === 1 && SPDX_IDS.has(c.licenses[0]) ? c.licenses[0] : 'NOASSERTION', copyrightText: 'NOASSERTION', ...(c.purl ? { externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: c.purl }] } : {}), comment: `${c.source} — ${c.where}` });
  const doc = {
    spdxVersion: 'SPDX-2.3', dataLicense: 'CC0-1.0', SPDXID: 'SPDXRef-DOCUMENT', name: `sbom-${main.name}`, documentNamespace: `https://isneoz1.github.io/revelix/spdx/${encodeURIComponent(main.name)}-${randomUUID()}`,
    creationInfo: { created, creators: [`Tool: revelix-${VERSION}`] },
    packages: [{ ...pkg(main, 'SPDXRef-Package-main'), primaryPackagePurpose: main.type === 'library' ? 'LIBRARY' : 'APPLICATION' }, ...comps.map((c, i) => pkg(c, id(i)))],
    relationships: [{ spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: 'SPDXRef-Package-main' }, ...comps.map((c, i) => ({ spdxElementId: 'SPDXRef-Package-main', relationshipType: c.source === 'dépendance dynamique' ? 'DEPENDS_ON' : 'CONTAINS', relatedSpdxElement: id(i) }))],
  };
  return JSON.stringify(doc, null, 2) + '\n';
}

// ───── Vulnérabilités connues (OSV.dev) ─────
const OSV_TYPES = /^pkg:(cargo|golang|npm|maven|nuget|pypi|gem|composer|hex|pub)\//;
/** Comparaison de versions (numéros séparés par des points ; une pré-version passe avant la version finale). */
export function cmpVer(a: string, b: string): number {
  const norm = (v: string) => { const s = v.trim().replace(/^(?:go|v)(?=\d)/, ''), k = s.search(/[-+]/); return { core: (k < 0 ? s : s.slice(0, k)).split('.').map((t) => parseInt(t, 10) || 0), pre: k >= 0 && s[k] === '-' ? s.slice(k + 1) : '' }; };
  const x = norm(a), y = norm(b);
  for (let i = 0; i < Math.max(x.core.length, y.core.length); i++) { const d = (x.core[i] ?? 0) - (y.core[i] ?? 0); if (d) return d; }
  return x.pre === y.pre ? 0 : !x.pre ? 1 : !y.pre ? -1 : x.pre < y.pre ? -1 : 1;
}
/** Nom du paquet tel qu'OSV le connaît, d'après le purl (Maven : groupe:artefact). */
const osvName = (purl: string) => { const m = /^pkg:([^/]+)\/(.+?)@[^@]*$/.exec(purl); if (!m) return ''; const n = decodeURIComponent(m[2]); return m[1] === 'maven' ? n.replace('/', ':') : n; };
/** Interroge OSV.dev (noms et versions des composants seulement, jamais le contenu du fichier). */
export async function osvLookup(comps: Component[], signal?: AbortSignal, fetcher: typeof fetch = fetch): Promise<{ vulns: Map<string, Vuln[]>; asked: number; skipped: number; undetailed: number }> {
  const asked = comps.filter((c) => c.purl && c.version && OSV_TYPES.test(c.purl)), vulns = new Map<string, Vuln[]>();
  if (!asked.length) return { vulns, asked: 0, skipped: comps.length, undetailed: 0 };
  const ids = new Map<string, string[]>();
  for (let i = 0; i < asked.length; i += 500) {
    const part = asked.slice(i, i + 500);
    const r = await fetcher('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ queries: part.map((c) => ({ package: { purl: c.purl } })) }), signal });
    if (!r.ok) throw new Error(`OSV.dev a répondu ${r.status}`);
    const j: any = await r.json();
    (j.results ?? []).forEach((res: any, k: number) => { const l = (res?.vulns ?? []).map((v: any) => v.id); if (l.length) ids.set(part[k].purl!, l); });
  }
  // Détail de chaque vulnérabilité : alias (CVE), résumé, gravité, et versions corrigées par paquet touché
  const detail = new Map<string, { aliases: string[]; summary: string; severity: string; affected: { name: string; fixed: string[] }[] }>();
  const all = [...new Set([...ids.values()].flat())], MAXD = 300;
  for (const id of all.slice(0, MAXD)) {
    try {
      const r = await fetcher(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, { signal });
      if (!r.ok) continue;
      const v: any = await r.json();
      detail.set(id, { aliases: v.aliases ?? [], summary: v.summary ?? String(v.details ?? '').slice(0, 200), severity: v.severity?.[0]?.score ?? v.database_specific?.severity ?? '', affected: (v.affected ?? []).map((a: any) => ({ name: String(a.package?.name ?? ''), fixed: (a.ranges ?? []).flatMap((g: any) => (g.events ?? []).map((e: any) => e.fixed).filter(Boolean)) })) });
    } catch { /* détail indisponible : l'identifiant suffit */ }
  }
  for (const [purl, l] of ids) {
    const ver = asked.find((c) => c.purl === purl)!.version!, name = osvName(purl).toLowerCase();
    vulns.set(purl, l.map((id) => {
      const d = detail.get(id);
      if (!d) return { id, aliases: [], summary: '', severity: '', fixed: [] };
      // Correctif utile : la plus petite version corrigée au-dessus de la version présente, pour ce paquet-là
      const aff = d.affected.filter((a) => a.name.toLowerCase() === name), fx = [...new Set((aff.length ? aff : d.affected).flatMap((a) => a.fixed))].filter((f) => cmpVer(f, ver) > 0).sort(cmpVer);
      return { id, aliases: d.aliases, summary: d.summary, severity: d.severity, fixed: fx.slice(0, 1) };
    }));
  }
  return { vulns, asked: asked.length, skipped: comps.length - asked.length, undetailed: Math.max(0, all.length - MAXD) };
}

export const sha256 = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
