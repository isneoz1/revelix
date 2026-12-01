// Inventaire logiciel (SBOM) : composants embarqués dans un binaire, une archive ou un dossier, avec leurs versions,
// exportés en CycloneDX 1.5 ou SPDX 2.3 ; vulnérabilités connues en option (OSV.dev, sur autorisation réseau).
import { createHash, randomUUID } from 'node:crypto';
import { lstatSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, posix, relative, sep } from 'node:path';
import type { Target } from '../core/session.ts';
import { openArchive, type Archive } from '../archive/archive.ts';
import { identify } from '../formats/identify.ts';
import { scanStrings } from './strings.ts';
import { goModulesRaw } from './go.ts';
import { VERSION } from '../core/version.ts';

export interface Component {
  type: 'application' | 'library' | 'framework' | 'file' | 'operating-system' | 'container'; name: string; version?: string; group?: string; purl?: string; licenses?: string[]; source: string; where: string; sha256?: string;
  /** Recherche OSV par écosystème de distribution : paquet source, et sa version quand elle diffère */
  osv?: { name: string; ecosystem: string; version?: string };
  /** Paquet du système qui a installé ce fichier ; covered : ses failles relèvent des avis de la distribution */
  owner?: string; covered?: boolean;
  /** Autres emplacements du même composant */
  also?: string[];
}

const STREAM = /^(?:gzip|bzip2|xz|zstd|lzma|lz4|lz4legacy|zlib|lzip)$/;
/** Archive contenue dans des octets : ZIP, TAR, cpio, ar, SquashFS…, et celle d'un flux compressé (.tar.gz, .tar.xz,
 *  .tar.zst). Rend null pour tout autre contenu. */
export function openNested(b: Buffer, name: string, depth = 0): Archive | null {
  if (b.length < 4) return null;
  const id = identify(b, name);
  try {
    if (STREAM.test(id.type)) {
      if (depth > 1) return null;
      const a = openArchive(b, id.type, name), e = a?.entries.length === 1 ? a.entries[0] : undefined;
      return e ? openNested(e.read(), e.path, depth + 1) : null;
    }
    return id.category === 'archive' || id.category === 'filesystem' || id.type === 'ar' ? openArchive(b, id.type, name) : null;
  } catch { return null; }
}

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

/** Composants révélés par des chaînes de version dans un contenu brut. capped : 5 millions de chaînes lues au plus,
 *  la fin du contenu n'a pas été examinée. */
export function versionStrings(data: Uint8Array, where: string): { comps: Component[]; tools: { name: string; version: string }[]; capped?: boolean } {
  const comps: Component[] = [], tools: { name: string; version: string }[] = [], seen = new Set<string>(), strs = scanStrings(data, { min: 6, max: 5_000_000 });
  for (const s of strs) {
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
  return { comps, tools, ...(strs.length >= 5_000_000 ? { capped: true } : {}) };
}
/** Ce qui n'a pas été lu dans un inventaire : compté, puis dit (jamais ignoré en silence). */
export type Skips = Record<string, number>;
const SKIP_TEXT: Record<string, string> = {
  illisible: 'fichier(s) ou entrée(s) illisible(s) (abîmé(s), chiffré(s) ou inaccessible(s)) : non inventorié(s)',
  imbriquee_grosse: 'archive(s) imbriquée(s) de plus de 256 Mio non ouverte(s)',
  imbriquee_profonde: 'archive(s) imbriquée(s) au-delà de 3 niveaux non ouverte(s)',
  grosse_bibliotheque: 'bibliothèque(s) ou script(s) de plus de 256 Mio non lu(s)',
  gros_fichier: 'fichier(s) sans extension ou de dossier de programmes de plus de 64 Mio non examiné(s)',
  chaines: 'fichier(s) aux chaînes trop nombreuses : 5 millions lues au plus, la fin non examinée',
  lien: 'lien(s) symbolique(s) non suivi(s) (leur cible, si elle est dans le dossier, est inventoriée à sa place)',
  dossier_illisible: 'dossier(s) illisible(s) (droits) : non parcouru(s)',
  profondeur: 'dossier(s) au-delà de 40 niveaux non parcouru(s)',
};
export const skipNotes = (s: Skips) => Object.entries(s).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${SKIP_TEXT[k] ?? k}`);

const kv = (t: string) => Object.fromEntries(t.split(/\r?\n/).map((l) => /^([\w.-]+)\s*[:=]\s*(.*)$/.exec(l.trim())).filter(Boolean).map((m) => [m![1].toLowerCase(), m![2].trim()]));
/** Composants déclarés dans une archive : Maven, AndroidX/Kotlin, npm, PyPI, NuGet ; bibliothèques natives incluses. */
// ───── Systèmes : paquets installés (Debian/Ubuntu, Alpine, OpenWrt, RPM), identité du système ─────
export type FileGet = (rel: string) => Buffer | undefined;
export type FileList = (prefix: string) => string[];
/** Paragraphes « Clé: valeur » séparés par une ligne vide (dpkg, opkg) ; continuations indentées rattachées. */
function stanzas(t: string, lower = true): Record<string, string>[] {
  return t.replace(/\r\n/g, '\n').split(/\n{2,}/).map((s) => { const o: Record<string, string> = {}; let last = ''; for (const l of s.split('\n')) { if (/^\s/.test(l) && last) { o[last] += '\n' + l.trim(); continue; } const m = /^([\w.-]+):\s?(.*)$/.exec(l); if (m) { last = lower ? m[1].toLowerCase() : m[1]; o[last] = m[2]; } } return o; }).filter((o) => Object.keys(o).length);
}
const osRelease = (t: string) => Object.fromEntries(t.split(/\r?\n/).map((l) => /^([A-Z_]+)=(.*)$/.exec(l.trim())).filter(Boolean).map((m) => [m![1], m![2].replace(/^["']|["']$/g, '')]));
const ubuntuEco = (v: string) => (/^\d\d\.04$/.test(v) && Number(v.slice(0, 2)) % 2 === 0 ? `Ubuntu:${v}:LTS` : `Ubuntu:${v}`);
/** En-tête RPM (base rpmdb.sqlite) : nom, version, publication, époque, architecture, licence, paquet source, et la
 *  liste des fichiers installés (noms de base, dossiers et leurs index). */
type RpmHeader = Record<number, string | number> & { files?: string[] };
function rpmHeader(b: Buffer): RpmHeader {
  const out: RpmHeader = {};
  if (b.length < 8) return out;
  const il = b.readUInt32BE(0), dl = b.readUInt32BE(4), data = 8 + il * 16, end = data + dl;
  if (il > 100_000 || end > b.length) return out;
  let base: string[] = [], dirs: string[] = [], idx: number[] = [];
  const strings = (p: number, n: number) => { const l: string[] = []; for (let k = 0; k < n && p < end; k++) { const z = b.indexOf(0, p); if (z < 0 || z >= end) break; l.push(b.toString('utf8', p, z)); p = z + 1; } return l; };
  for (let i = 0; i < il; i++) {
    const e = 8 + i * 16, tag = b.readUInt32BE(e), type = b.readUInt32BE(e + 4), off = b.readInt32BE(e + 8), count = Math.min(b.readUInt32BE(e + 12), 1_000_000), p = data + off;
    if (off < 0 || p >= end) continue;
    if (tag === 1117 && type === 8) base = strings(p, count);
    else if (tag === 1118 && type === 8) dirs = strings(p, count);
    else if (tag === 1116 && type === 4) { for (let k = 0; k < count && p + 4 * k + 4 <= end; k++) idx.push(b.readUInt32BE(p + 4 * k)); }
    else if (type === 6 || type === 8 || type === 9) { const z = b.indexOf(0, p); out[tag] = b.toString('utf8', p, z < 0 || z > end ? end : z); } else if (type === 4 && p + 4 <= end) out[tag] = b.readUInt32BE(p);
  }
  if (base.length && base.length === idx.length) out.files = base.map((n, k) => (dirs[idx[k]] ?? '') + n);
  return out;
}
/** Paquets RPM d'une base rpmdb.sqlite (fichier, ou contenu copié dans un fichier temporaire). */
function rpmPackages(db: Buffer | string): RpmHeader[] {
  let tmp: string | undefined, path = typeof db === 'string' ? db : '';
  if (typeof db !== 'string') { tmp = mkdtempSync(join(tmpdir(), 'revelix-rpm-')); path = join(tmp, 'rpmdb.sqlite'); writeFileSync(path, db); }
  try {
    const { DatabaseSync } = process.getBuiltinModule('node:sqlite') as typeof import('node:sqlite');
    const d = new DatabaseSync(path, { readOnly: true });
    try { return (d.prepare('SELECT blob FROM Packages').all() as { blob: Uint8Array }[]).map((r) => rpmHeader(Buffer.from(r.blob))); } finally { d.close(); }
  } finally { if (tmp) rmSync(tmp, { recursive: true, force: true }); }
}
/** Composants d'un système de fichiers : identité du système (os-release) et paquets installés, avec l'écosystème OSV,
 *  et le paquet propriétaire de chaque fichier installé (owned : chemin relatif → paquet), pour ne compter aucun
 *  logiciel deux fois. */
export function systemComponents(get: FileGet, list: FileList, where: string): { comps: Component[]; notes: string[]; owned: Map<string, string> } {
  const comps: Component[] = [], notes: string[] = [], owned = new Map<string, string>();
  // Fusion /usr : un fichier déclaré dans /lib, /bin ou /sbin se trouve aussi sous /usr
  const own = (path: string, pkg: string) => { const p = path.replace(/^\.?\/+/, ''); if (!p || p.endsWith('/')) return; owned.set(p, pkg); if (/^(?:s?bin|lib(?:32|64|x32)?)\//.test(p)) owned.set(`usr/${p}`, pkg); };
  const osr = [get('etc/os-release'), get('usr/lib/os-release')].find((b) => b?.length), os = osr ? osRelease(osr.toString('utf8')) : {};
  const id = String(os.ID ?? '').toLowerCase(), vid = String(os.VERSION_ID ?? ''), q = (s: string) => `${s.includes('?') ? '&' : '?'}`;
  if (id) comps.push({ type: 'operating-system', name: id, ...(vid ? { version: vid } : {}), source: `système d’exploitation (${os.PRETTY_NAME ?? id})`, where: `${where}!etc/os-release` });
  // Debian, Ubuntu : status, et status.d/ des images « distroless ». L'avis de sécurité porte sur le paquet source, à
  // la version du source (« Source: gcc-12 (12.2.0-14) ») quand elle diffère de celle du paquet binaire.
  const debDistro = id || 'debian', debEco = id === 'ubuntu' && vid ? ubuntuEco(vid) : id === 'debian' && vid ? `Debian:${vid.split('.')[0]}` : '';
  for (const f of [get('var/lib/dpkg/status'), ...list('var/lib/dpkg/status.d/').filter((p) => !/\.md5sums$/.test(p)).map(get)]) {
    if (!f) continue;
    for (const s of stanzas(f.toString('utf8'))) {
      if (!s.package || !s.version || (s.status && !/\binstalled\b/.test(s.status))) continue;
      let purl = `pkg:deb/${debDistro}/${s.package}@${encodeURIComponent(s.version)}`;
      if (s.architecture) purl += `${q(purl)}arch=${s.architecture}`;
      if (vid) purl += `${q(purl)}distro=${debDistro}-${vid}`;
      const src = /^(\S+)(?:\s+\(([^)]+)\))?/.exec(s.source ?? '');
      comps.push({ type: 'library', name: s.package, version: s.version, purl, source: 'paquet Debian (dpkg)', where: `${where}!var/lib/dpkg`, ...(debEco ? { osv: { name: src?.[1] ?? s.package, ecosystem: debEco, ...(src?.[2] && src[2] !== s.version ? { version: src[2] } : {}) } } : {}) });
    }
  }
  // Fichiers des paquets Debian : info/<paquet>[:<arch>].list (chemins absolus), status.d/<paquet>.md5sums (distroless)
  // (« : » devient U+F03A quand un système Debian est extrait sous Windows par tar de MSYS ou Cygwin)
  for (const p of list('var/lib/dpkg/info/')) { const m = /\/([^/:\uf03a]+)(?:[:\uf03a][^/]+)?\.list$/.exec(p); const b = m ? get(p) : undefined; if (b) for (const l of b.toString('utf8').split('\n')) own(l.trim(), m![1]); }
  for (const p of list('var/lib/dpkg/status.d/')) { const m = /\/([^/]+?)\.md5sums$/.exec(p); const b = m ? get(p) : undefined; if (b) for (const l of b.toString('utf8').split('\n')) { const f = /^[0-9a-f]{32}\s+(.+)$/.exec(l.trim())?.[1]; if (f) own(f, m![1]); } }
  // Alpine : clés d'une lettre, sensibles à la casse (P nom, V version, A architecture, L licence, o paquet d'origine ;
  // F dossier et R fichier : les fichiers installés)
  const apk = get('lib/apk/db/installed');
  if (apk) {
    const mm = /^(\d+\.\d+)/.exec(vid)?.[1];
    for (const block of apk.toString('utf8').replace(/\r\n/g, '\n').split(/\n{2,}/)) {
      const s: Record<string, string> = {};
      let dir = '';
      for (const l of block.split('\n')) {
        const k = l[0], v = l.slice(2);
        if (l[1] !== ':') continue;
        if (k === 'F') dir = v; else if (k === 'R') { if (s.P) own(dir ? `${dir}/${v}` : v, s.P); } else if (!(k in s)) s[k] = v;
      }
      if (!s.P || !s.V) continue;
      let purl = `pkg:apk/alpine/${s.P}@${encodeURIComponent(s.V)}`;
      if (s.A) purl += `${q(purl)}arch=${s.A}`;
      if (vid) purl += `${q(purl)}distro=alpine-${vid}`;
      comps.push({ type: 'library', name: s.P, version: s.V, purl, ...(s.L ? { licenses: [s.L] } : {}), source: 'paquet Alpine (apk)', where: `${where}!lib/apk/db/installed`, ...(mm ? { osv: { name: s.o || s.P, ecosystem: `Alpine:v${mm}` } } : {}) });
    }
  }
  // OpenWrt (opkg) : pas d'écosystème OSV ; fichiers dans info/<paquet>.list
  for (const base of ['usr/lib/opkg/', 'var/lib/opkg/']) {
    const f = get(`${base}status`);
    if (f) for (const s of stanzas(f.toString('utf8'))) if (s.package && s.version && (!s.status || /\binstalled\b/.test(s.status))) comps.push({ type: 'library', name: s.package, version: s.version, purl: `pkg:generic/openwrt/${s.package}@${encodeURIComponent(s.version)}`, source: 'paquet OpenWrt (opkg)', where: `${where}!${base}status` });
    for (const p of list(`${base}info/`)) { const m = /\/([^/]+)\.list$/.exec(p); const b = m ? get(p) : undefined; if (b) for (const l of b.toString('utf8').split('\n')) own(l.trim(), m![1]); }
  }
  // RPM (Fedora, RHEL, Rocky, Alma, SUSE…) : base SQLite ; les anciennes bases Berkeley DB sont signalées
  for (const rel of ['var/lib/rpm/rpmdb.sqlite', 'usr/lib/sysimage/rpm/rpmdb.sqlite']) {
    const f = get(rel);
    if (!f) continue;
    const distro = id || 'redhat', eco = id === 'rocky' && vid ? `Rocky Linux:${vid.split('.')[0]}` : id === 'almalinux' && vid ? `AlmaLinux:${vid.split('.')[0]}` : '';
    try {
      for (const h of rpmPackages(f)) {
        const name = String(h[1000] ?? ''), ver = String(h[1001] ?? ''), rel2 = String(h[1002] ?? ''), epoch = h[1003], arch = String(h[1022] ?? '');
        if (!name || !ver || name === 'gpg-pubkey') continue;
        const full = `${epoch !== undefined && epoch !== 0 ? `${epoch}:` : ''}${ver}-${rel2}`;
        let purl = `pkg:rpm/${distro}/${name}@${encodeURIComponent(`${ver}-${rel2}`)}`;
        if (arch) purl += `${q(purl)}arch=${arch}`;
        if (epoch) purl += `${q(purl)}epoch=${epoch}`;
        if (vid) purl += `${q(purl)}distro=${distro}-${vid}`;
        comps.push({ type: 'library', name, version: full, purl, ...(h[1014] ? { licenses: [String(h[1014])] } : {}), source: 'paquet RPM', where: `${where}!${rel}`, ...(eco ? { osv: { name, ecosystem: eco } } : {}) });
        for (const p of h.files ?? []) own(p, name);
      }
    } catch (e: any) { notes.push(`base RPM illisible (${rel}) : ${e.message}`); }
  }
  if (get('var/lib/rpm/Packages')) notes.push('base RPM au format Berkeley DB (anciennes distributions) : non lue, seules les bases SQLite le sont');
  return { comps, notes, owned };
}
/** Composants trouvés dans les octets d'un exécutable sans le charger : chaînes de version, modules Go, crates Rust. */
export function rawBinaryComponents(b: Uint8Array, where: string): { comps: Component[]; tools: { name: string; version: string }[]; capped?: boolean } {
  const r = versionStrings(b, where), comps = [...r.comps];
  const g = goModulesRaw(b);
  if (g) {
    if (g.version) comps.push({ type: 'library', group: 'golang', name: 'stdlib', version: g.version.replace(/^go/, ''), purl: `pkg:golang/stdlib@${g.version.replace(/^go/, '')}`, source: 'Go (bibliothèque standard)', where });
    const [mp, mv] = g.main.split(' ');
    if (mp && mv && mv !== '(devel)') comps.push({ type: 'application', name: mp, version: mv, purl: `pkg:golang/${mp}@${mv}`, source: 'Go (module principal)', where });
    for (const d of g.deps) comps.push({ type: 'library', name: d.path, version: d.version, purl: `pkg:golang/${d.path}@${d.version}`, source: 'Go (buildinfo)', where });
  }
  const t = Buffer.from(b.buffer, b.byteOffset, Math.min(b.byteLength, 256 << 20)).toString('latin1'), seen = new Set<string>();
  for (const m of t.matchAll(/(?:registry[\\/]src[\\/][^\\/\0]{4,60}|vendor)[\\/]([A-Za-z][\w-]{0,60}?)-(\d+\.\d+\.\d+[\w.+-]{0,30}?)[\\/]/g)) { const k = `${m[1]}@${m[2]}`; if (seen.has(k)) continue; seen.add(k); comps.push({ type: 'library', name: m[1], version: m[2], purl: `pkg:cargo/${m[1]}@${m[2]}`, source: 'Rust (chemins des sources)', where }); }
  return { comps, tools: r.tools, ...(r.capped ? { capped: true } : {}) };
}
const isExecutable = (b: Uint8Array) => (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) || (b[0] === 0x4d && b[1] === 0x5a) || [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0);
const NESTED = /\.(?:jar|war|ear|aar|whl|nupkg|apk|egg)$/i;
/** Couches d'une image de conteneur (docker save, ou disposition OCI), dans l'ordre, superposées : les fichiers d'une
 *  couche remplacent ceux des précédentes, les marques « .wh. » les retirent. Rend null si ce n'est pas une image. */
function containerLayers(idx: Map<string, Archive['entries'][number]>): { files: Map<string, Archive['entries'][number]>; layers: number; notes: string[] } | null {
  let order: string[] = [];
  const read = (p: string) => { const e = idx.get(p); try { return e ? JSON.parse(e.read().toString('utf8')) : undefined; } catch { return undefined; } };
  const man = read('manifest.json');
  if (Array.isArray(man) && man[0]?.Layers) order = man[0].Layers.map((l: string) => l.replace(/^\.?\/+/, ''));
  else { const ix = read('index.json'); const m = ix?.manifests?.[0]?.digest ? read(`blobs/${String(ix.manifests[0].digest).replace(':', '/')}`) : undefined; if (m?.layers) order = m.layers.map((l: any) => `blobs/${String(l.digest).replace(':', '/')}`); }
  if (!order.length) return null;
  const files = new Map<string, Archive['entries'][number]>(), notes: string[] = [];
  for (const lp of order) {
    const e = idx.get(lp);
    if (!e) { notes.push(`couche absente : ${lp}`); continue; }
    if (e.size > 2 ** 31) { notes.push(`couche de plus de 2 Gio ignorée : ${lp}`); continue; }
    // Couche tar, compressée ou non (gzip pour Docker, zstd pour les images OCI récentes)
    let layer: Archive | null;
    try { const b = e.read(); layer = openNested(b, lp) ?? openArchive(b, 'tar', lp); } catch (x: any) { notes.push(`couche illisible ${lp} : ${x.message}`); continue; }
    if (!layer) { notes.push(`couche illisible ${lp} : ni tar ni tar compressé`); continue; }
    for (const f of layer.entries) {
      const p = f.path.replace(/^\.?\/+/, ''), base = p.split('/').pop() ?? '';
      // Marque « .wh.nom » : le fichier, ou le dossier entier avec tout son contenu, est retiré ; « .wh..wh..opq » vide le dossier
      if (base.startsWith('.wh.')) { const dir = p.slice(0, p.length - base.length); if (base === '.wh..wh..opq') { for (const k of [...files.keys()]) if (k.startsWith(dir)) files.delete(k); } else { const gone = dir + base.slice(4); files.delete(gone); for (const k of [...files.keys()]) if (k.startsWith(gone + '/')) files.delete(k); } continue; }
      if (!f.dir) files.set(p, f);
    }
  }
  return { files, layers: order.length, notes };
}
/** Racines de systèmes de fichiers dans une liste de chemins (rootfs extrait à la racine ou dans un sous-dossier) :
 *  là où se trouvent os-release ou une base de paquets. */
const SYS_MARK = /^(.*?)(?:etc\/os-release|usr\/lib\/os-release|var\/lib\/dpkg\/status(?:\.d\/[^/]+)?|lib\/apk\/db\/installed|(?:var\/lib\/rpm|usr\/lib\/sysimage\/rpm)\/(?:rpmdb\.sqlite|Packages)|(?:usr|var)\/lib\/opkg\/status)$/;
function sysRoots(paths: Iterable<string>): string[] {
  const s = new Set<string>();
  for (const p of paths) { const m = SYS_MARK.exec(p); if (m && (m[1] === '' || m[1].endsWith('/')) && m[1].split('/').length < 8) s.add(m[1]); }
  return [...s];
}
/** Lecture d'un fichier d'un système contenu dans une archive, liens suivis comme sur ce système : symbolique relatif à
 *  son dossier, absolu depuis la racine du système (pas celle de la machine), ou physique (chemin dans l'archive). */
function archiveReader(idx: Map<string, Archive['entries'][number]>, pre: string): FileGet {
  const get = (p: string, hops: number): Buffer | undefined => {
    const e = idx.get(pre + p);
    if (!e) return undefined;
    if (e.link) {
      if (hops > 8) return undefined;
      const l = e.link.replace(/^(?:\.\/)+/, ''), rel = posix.normalize(posix.join(posix.dirname(p), l));
      return get(l.startsWith('/') ? l.replace(/^\/+/, '') : !rel.startsWith('../') && idx.has(pre + rel) ? rel : l, hops + 1);
    }
    try { return e.read(); } catch { return undefined; }
  };
  return (p) => get(p, 0);
}
/** Même lecture dans un dossier : les liens ne sortent jamais du dossier analysé. */
function dirReader(root: string, pre: string): FileGet {
  let top = '';
  try { top = realpathSync(root); } catch { /* dossier disparu : rien à lire */ }
  return (p) => {
    let rel = pre + p;
    for (let hops = 0; hops < 8 && top; hops++) {
      const f = join(root, rel);
      let st;
      try { st = lstatSync(f); } catch { return undefined; }
      if (st.isFile()) { try { const real = realpathSync(f); return real === top || real.startsWith(top.endsWith(sep) ? top : top + sep) ? readFileSync(real) : undefined; } catch { return undefined; } }
      if (!st.isSymbolicLink()) return undefined;
      let l: string;
      try { l = readlinkSync(f).replace(/\\/g, '/'); } catch { return undefined; }
      rel = l.startsWith('/') ? pre + l.replace(/^\/+/, '') : posix.normalize(posix.join(posix.dirname(rel), l));
      if (rel === '..' || rel.startsWith('../') || /^[A-Za-z]:/.test(rel)) return undefined;
    }
    return undefined;
  };
}
/** Paquet d'un système, analysé seul : .deb (control.tar, data.tar), .rpm (en-tête), .apk d'Alpine (.PKGINFO). Rend
 *  son identité et l'archive de ses fichiers. Un .deb de Debian dit sa version de Debian (« +deb12u4 ») : ses failles
 *  se cherchent alors dans les avis de cette version, par paquet source. */
function packageIdentity(z: Archive, idx: Map<string, Archive['entries'][number]>, where: string): { comp?: Component; data?: Archive } {
  if (idx.has('debian-binary')) {
    const ctl = [...idx.keys()].find((k) => /^control\.tar(?:\.\w+)?$/.test(k)), dat = [...idx.keys()].find((k) => /^data\.tar(?:\.\w+)?$/.test(k));
    let comp: Component | undefined, data: Archive | undefined;
    try {
      const ca = ctl ? openNested(idx.get(ctl)!.read(), ctl) ?? openArchive(idx.get(ctl)!.read(), 'tar', ctl) : null, cf = ca?.entries.find((e) => /(?:^|\/)control$/.test(e.path));
      const s = cf ? stanzas(cf.read().toString('utf8'))[0] : undefined;
      if (s?.package && s.version) {
        const src = /^(\S+)(?:\s+\(([^)]+)\))?/.exec(s.source ?? ''), rel = /[+~]deb(\d{1,2})u\d+/.exec(s.version)?.[1];
        comp = { type: 'application', name: s.package, version: s.version, purl: `pkg:deb/debian/${s.package}@${encodeURIComponent(s.version)}${s.architecture ? `?arch=${s.architecture}` : ''}`, source: 'paquet Debian (.deb)', where: `${where}!control`, ...(rel ? { osv: { name: src?.[1] ?? s.package, ecosystem: `Debian:${rel}`, ...(src?.[2] && src[2] !== s.version ? { version: src[2] } : {}) } } : {}) };
      }
    } catch { /* contrôle illisible : les fichiers suffisent */ }
    try { if (dat) { const b = idx.get(dat)!.read(); data = openNested(b, dat) ?? openArchive(b, 'tar', dat) ?? undefined; } } catch { /* données illisibles */ }
    return { comp, data };
  }
  if (z.type === 'rpm' && z.meta?.nom && z.meta.version) {
    const v = `${z.meta.version}${z.meta.edition ? `-${z.meta.edition}` : ''}`;
    return { comp: { type: 'application', name: String(z.meta.nom), version: v, purl: `pkg:rpm/${z.meta.nom}@${encodeURIComponent(v)}`, ...(z.meta.licence ? { licenses: [String(z.meta.licence)] } : {}), source: 'paquet RPM (.rpm)', where: `${where}!en-tête` }, data: z };
  }
  const pi = idx.get('.PKGINFO');
  if (pi) {
    try {
      const k = Object.fromEntries(pi.read().toString('utf8').split('\n').map((l) => /^(\w+)\s*=\s*(.*)$/.exec(l.trim())).filter(Boolean).map((m) => [m![1], m![2]]));
      if (k.pkgname && k.pkgver) return { comp: { type: 'application', name: k.pkgname, version: k.pkgver, purl: `pkg:apk/alpine/${k.pkgname}@${encodeURIComponent(k.pkgver)}${k.arch ? `?arch=${k.arch}` : ''}`, ...(k.license ? { licenses: [k.license] } : {}), source: 'paquet Alpine (.apk)', where: `${where}!.PKGINFO` }, data: z };
    } catch { /* .PKGINFO illisible */ }
  }
  return {};
}
/** Composants trouvés dans un fichier installé par un paquet du système : une chaîne de version y désigne ce paquet
 *  même (déjà compté) ; des métadonnées PyPI, npm ou Maven y décrivent le même logiciel, que la distribution corrige
 *  par ses propres avis (souvent sans changer la version) ; les modules Go et crates Rust liés statiquement restent
 *  des composants réels du binaire. */
function ownedBy(added: Component[], own: string): Component[] {
  const out: Component[] = [];
  for (const q of added) {
    if (q.source === 'chaîne de version') continue;
    if (/^(?:Go|Rust) /.test(q.source)) out.push({ ...q, owner: own, source: `${q.source}, dans un fichier du paquet ${own}` });
    else out.push({ ...q, owner: own, covered: true, source: `${q.source}, installé par le paquet ${own}` });
  }
  return out;
}
export function archiveComponents(z: Archive, where: string, deep = true, depth = 0, opt: { sys?: boolean; owned?: Map<string, string>; skips?: Skips } = {}): { comps: Component[]; tools: { name: string; version: string }[]; notes: string[]; image?: number; pkg?: Component } {
  const comps: Component[] = [], tools: { name: string; version: string }[] = [], notes: string[] = [];
  // Ce qui n'est pas lu est compté ; l'appel le plus haut le dit une fois (sans répétition à chaque niveau)
  const skips = opt.skips ?? {}, top = !opt.skips, finish = <T extends { notes: string[] }>(r: T): T => (top ? { ...r, notes: [...r.notes, ...skipNotes(skips)] } : r);
  const idx = new Map(z.entries.filter((e) => !e.dir).map((e) => [e.path.replace(/^\.?\/+/, ''), e] as const));
  // Image de conteneur : inventaire du système de fichiers obtenu en superposant les couches
  const img = depth === 0 ? containerLayers(idx) : null;
  if (img) {
    notes.push(...img.notes, `image de conteneur : ${img.layers} couche(s) superposée(s), ${img.files.size} fichiers`);
    const r = archiveComponents({ entries: [...img.files.entries()].map(([p, e]) => Object.assign(Object.create(Object.getPrototypeOf(e)), e, { path: p })) } as Archive, where, deep, depth + 1, { skips });
    return finish({ comps: r.comps, tools: r.tools, notes: [...notes, ...r.notes], image: img.layers });
  }
  // Paquet d'un système (.deb, .rpm, .apk d'Alpine) : son identité, puis l'inventaire des fichiers qu'il installe
  // (tous à lui : une chaîne de version y désigne ce paquet même)
  const pk = depth === 0 ? packageIdentity(z, idx, where) : {};
  if (pk.comp || pk.data) {
    const files = pk.data, mine = pk.comp && files ? new Map(files.entries.filter((e) => !e.dir).map((e) => [e.path.replace(/^\.?\/+/, ''), pk.comp!.name] as const)) : undefined;
    const r = files ? archiveComponents(files, files === z ? where : `${where}!data`, deep, depth + 1, { sys: false, owned: mine, skips }) : { comps: [], tools: [], notes: ['fichiers du paquet illisibles : identité seule'] };
    return finish({ comps: r.comps, tools: r.tools, notes: r.notes, ...(pk.comp ? { pkg: pk.comp } : {}) });
  }
  // Systèmes de fichiers contenus (à la racine ou dans un sous-dossier) : identité, paquets installés et leurs fichiers
  const owned = opt.owned ?? new Map<string, string>();
  if (opt.sys !== false) for (const pre of sysRoots(idx.keys())) {
    const r = systemComponents(archiveReader(idx, pre), (d) => [...idx.keys()].filter((k) => k.startsWith(pre + d) && !k.slice((pre + d).length).includes('/')).map((k) => k.slice(pre.length)), pre ? `${where}!${pre.replace(/\/$/, '')}` : where);
    comps.push(...r.comps); notes.push(...r.notes);
    for (const [k, v] of r.owned) owned.set(pre + k, v);
  }
  for (const e of z.entries) {
    if (e.dir) continue;
    const p = e.path.replace(/^\.?\/+/, ''), own = owned.get(p), before = comps.length;
    try {
      let m: RegExpMatchArray | null;
      if ((m = /^META-INF\/maven\/([^/]+)\/([^/]+)\/pom\.properties$/.exec(p))) { const k = kv(e.read().toString('utf8')); if (k.version) comps.push({ type: 'library', group: k.groupid ?? m[1], name: k.artifactid ?? m[2], version: k.version, purl: `pkg:maven/${k.groupid ?? m[1]}/${k.artifactid ?? m[2]}@${k.version}`, source: 'Maven (pom.properties)', where: `${where}!${p}` }); }
      else if ((m = /^META-INF\/([\w.-]+?)_([\w.-]+)\.version$/.exec(p))) { const v = e.read().toString('utf8').trim(); if (/^\d[\w.-]*$/.test(v)) comps.push({ type: 'library', group: m[1], name: m[2], version: v, purl: `pkg:maven/${m[1]}/${m[2]}@${v}`, source: 'Android/Kotlin (.version)', where: `${where}!${p}` }); }
      else if ((m = /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)\/package\.json$/.exec(p))) { const j = JSON.parse(e.read().toString('utf8')); if (j.name && j.version) comps.push({ type: 'library', name: j.name, version: j.version, purl: `pkg:npm/${j.name.replace(/^@/, '%40')}@${j.version}`, licenses: typeof j.license === 'string' ? [j.license] : undefined, source: 'npm (package.json)', where: `${where}!${p}` }); }
      else if (/\.dist-info\/METADATA$|\.egg-info\/PKG-INFO$|^PKG-INFO$/.test(p)) { const k = kv(e.read().toString('utf8').split(/\r?\n\r?\n/)[0]); if (k.name && k.version) comps.push({ type: 'library', name: k.name, version: k.version, purl: `pkg:pypi/${k.name.toLowerCase().replace(/[_.]+/g, '-')}@${k.version}`, licenses: k.license && k.license !== 'UNKNOWN' ? [k.license] : undefined, source: 'PyPI (métadonnées)', where: `${where}!${p}` }); }
      else if (/^[^/]+\.nuspec$/.test(p)) { const t = e.read().toString('utf8'), id = /<id>([^<]+)<\/id>/.exec(t)?.[1], v = /<version>([^<]+)<\/version>/.exec(t)?.[1]; if (id && v) comps.push({ type: 'library', name: id, version: v, purl: `pkg:nuget/${id}@${v}`, licenses: /<license type="expression">([^<]+)</.exec(t)?.[1] ? [/<license type="expression">([^<]+)</.exec(t)![1]] : undefined, source: 'NuGet (.nuspec)', where: `${where}!${p}` }); }
      // Archives dans l'archive : bibliothèques d'un JAR « fat » (BOOT-INF/lib, WEB-INF/lib), APK, roues Python…
      else if (deep && NESTED.test(p)) {
        if (depth >= 3) skips.imbriquee_profonde = (skips.imbriquee_profonde ?? 0) + 1;
        else if (e.size >= 256 << 20) skips.imbriquee_grosse = (skips.imbriquee_grosse ?? 0) + 1;
        else { const nz = openArchive(e.read(), 'zip', p); if (nz) { const r = archiveComponents(nz, `${where}!${p}`, deep, depth + 1, { skips }); comps.push(...r.comps); tools.push(...r.tools); notes.push(...r.notes); } }
      } else if (deep && /\.(so|dll|dylib|node)$|\.(js|mjs)$/.test(p)) {
        if (e.size >= 256 << 20) skips.grosse_bibliotheque = (skips.grosse_bibliotheque ?? 0) + 1;
        else { const b = e.read(), r = /\.(js|mjs)$/.test(p) ? versionStrings(b, `${where}!${p}`) : rawBinaryComponents(b, `${where}!${p}`); comps.push(...r.comps); tools.push(...r.tools); if (r.capped) skips.chaines = (skips.chaines ?? 0) + 1; }
      }
      // Exécutables sans extension d'un système de fichiers (bin, sbin, lib, opt…)
      else if (deep && e.size > 64 && (/(?:^|\/)(?:s?bin|libexec|lib(?:32|64)?|opt|app)\//.test(p) || !/\.[^/]+$/.test(p))) {
        if (e.size >= 64 << 20) skips.gros_fichier = (skips.gros_fichier ?? 0) + 1;
        else { const b = e.read(); if (isExecutable(b)) { const r = rawBinaryComponents(b, `${where}!${p}`); comps.push(...r.comps); tools.push(...r.tools); if (r.capped) skips.chaines = (skips.chaines ?? 0) + 1; } }
      }
    } catch { skips.illisible = (skips.illisible ?? 0) + 1; }
    if (own && comps.length > before) comps.push(...ownedBy(comps.splice(before), own));
  }
  return finish({ comps, tools, notes });
}
/** Inventaire d'un dossier : système de fichiers extrait, installation, image de conteneur décompressée. */
export function dirComponents(root: string, max: number, signal?: AbortSignal, progress?: (i: number, n: number, what: string) => void): { comps: Component[]; tools: { name: string; version: string }[]; notes: string[]; files: number } {
  const all: string[] = [], notes: string[] = [], skips: Skips = {}, inc = (k: string) => { skips[k] = (skips[k] ?? 0) + 1; };
  const walk = (d: string, depth: number) => {
    if (all.length >= max) return;
    if (depth > 40) { inc('profondeur'); return; }
    let names: string[];
    try { names = readdirSync(d); } catch { inc('dossier_illisible'); return; }
    for (const n of names) { if (all.length >= max) break; const f = join(d, n); let st; try { st = lstatSync(f); } catch { inc('illisible'); continue; } if (st.isSymbolicLink()) { inc('lien'); continue; } if (st.isDirectory()) walk(f, depth + 1); else if (st.isFile()) all.push(f); }
  };
  walk(root, 0);
  if (all.length >= max) notes.push(`${max} fichiers au plus (max) : inventaire partiel`);
  // Emplacements relatifs au dossier : un inventaire partagé ne montre pas les chemins de la machine
  const label = basename(root) || 'dossier', rel = (f: string) => relative(root, f).replace(/\\/g, '/');
  const comps: Component[] = [], tools: { name: string; version: string }[] = [], owned = new Map<string, string>();
  for (const pre of sysRoots(all.map(rel))) {
    const list: FileList = (d) => { try { return readdirSync(join(root, pre + d)).map((n) => d + n); } catch { return []; } };
    const r = systemComponents(dirReader(root, pre), list, pre ? `${label}/${pre.replace(/\/$/, '')}` : label);
    comps.push(...r.comps); notes.push(...r.notes);
    for (const [k, v] of r.owned) owned.set(pre + k, v);
  }
  // Chaque fichier passe par les mêmes lecteurs qu'une entrée d'archive (archive virtuelle d'un seul fichier)
  for (let i = 0; i < all.length; i++) {
    if (signal?.aborted) { notes.push('inventaire interrompu'); break; }
    if (i % 200 === 0) progress?.(i, all.length, rel(all[i]));
    const f = all[i], p = rel(f);
    let size = 0;
    try { size = lstatSync(f).size; } catch { inc('illisible'); continue; }
    if (/(?:^|\/)var\/lib\/(?:dpkg|rpm|opkg)\/|(?:^|\/)lib\/apk\/db\/|(?:^|\/)usr\/lib\/sysimage\/rpm\//.test(p)) continue; // déjà lus ci-dessus
    const entry = { path: p, size, dir: false, read: () => readFileSync(f) } as unknown as Archive['entries'][number];
    const r = archiveComponents({ entries: [entry] } as Archive, label, true, 1, { sys: false, owned, skips });
    comps.push(...r.comps); tools.push(...r.tools); notes.push(...r.notes);
  }
  notes.push(...skipNotes(skips));
  return { comps, tools, notes, files: all.length };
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

/** Un composant, une entrée : même nom et même version (ou même paquet du système, architecture comprise) ne font
 *  qu'un, avec la meilleure source et tous les emplacements où il se trouve. */
export function dedupe(list: Component[]): Component[] {
  const by = new Map<string, Component>();
  for (const c of list) {
    const k = c.purl && /^pkg:(?:deb|apk|rpm)\//.test(c.purl) ? c.purl : `${(c.group ?? '').toLowerCase()}/${c.name.toLowerCase()}@${c.version ?? ''}`, o = by.get(k);
    if (!o) { by.set(k, { ...c }); continue; }
    // Garder la source la plus sûre : avec purl plutôt que sans, paquet du système plutôt que fichier qu'il installe
    const best = (!o.purl && c.purl) || (o.covered && !c.covered) ? { ...c } : o, other = best === o ? c : o;
    const at = new Set([...(best.also ?? []), ...(other === o ? [o.where, ...(o.also ?? [])] : [c.where, ...(c.also ?? [])])]);
    at.delete(best.where);
    by.set(k, at.size ? { ...best, also: [...at] } : best);
  }
  return [...by.values()];
}

// ───── Exports ─────
const SPDX_IDS = new Set(['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'GPL-2.0', 'GPL-2.0-only', 'GPL-2.0-or-later', 'GPL-3.0', 'GPL-3.0-only', 'GPL-3.0-or-later', 'LGPL-2.1', 'LGPL-2.1-only', 'LGPL-2.1-or-later', 'LGPL-3.0', 'MPL-2.0', 'Unlicense', 'Zlib', 'BSL-1.0', '0BSD', 'CC0-1.0', 'Python-2.0', 'OpenSSL', 'EPL-2.0', 'AGPL-3.0']);
export interface Vuln {
  id: string; aliases: string[]; summary: string; severity: string; fixed: string[];
  /** Priorité donnée par la distribution (Debian : unimportant, low, medium, high, not yet assigned) */
  urgency?: string;
  /** Faille activement exploitée (catalogue KEV de la CISA) */
  kev?: { cve: string; added: string; ransomware: boolean; due?: string };
  /** Probabilité d'exploitation dans les 30 jours (FIRST EPSS) et rang centile, de 0 à 1 */
  epss?: { cve: string; score: number; percentile: number; date: string };
}
export function cyclonedx(main: Component, comps: Component[], tools: { name: string; version: string }[], vulns?: Map<string, Vuln[]>): string {
  const ref = (i: number) => `c${i + 1}`;
  const comp = (c: Component, r: string) => ({ type: c.type, 'bom-ref': r, ...(c.group ? { group: c.group } : {}), name: c.name, ...(c.version ? { version: c.version } : {}), ...(c.purl ? { purl: c.purl } : {}), ...(c.sha256 ? { hashes: [{ alg: 'SHA-256', content: c.sha256 }] } : {}), ...(c.licenses?.length ? { licenses: c.licenses.map((l) => (SPDX_IDS.has(l) ? { license: { id: l } } : { license: { name: l } })) } : {}), evidence: { occurrences: [c.where, ...(c.also ?? [])].map((location) => ({ location })) }, properties: [{ name: 'revelix:source', value: c.source }, ...(c.owner ? [{ name: 'revelix:installedBy', value: c.owner }] : [])] });
  const bom: any = {
    bomFormat: 'CycloneDX', specVersion: '1.5', serialNumber: `urn:uuid:${randomUUID()}`, version: 1,
    metadata: { timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'), tools: { components: [{ type: 'application', author: 'Revelix', name: 'revelix', version: VERSION }, ...tools.map((t) => ({ type: 'application', name: t.name, version: t.version, description: 'outil de construction repéré dans le binaire' }))] }, component: comp(main, 'main') },
    components: comps.map((c, i) => comp(c, ref(i))),
    dependencies: [{ ref: 'main', dependsOn: comps.map((_, i) => ref(i)) }],
  };
  // Notation : vecteur CVSS (méthode selon sa version) ou gravité nommée (GitHub : critical, high, moderate, low)
  const rating = (s: string) => (/^CVSS:4/.test(s) ? { method: 'CVSSv4', vector: s } : /^CVSS:3\.1/.test(s) ? { method: 'CVSSv31', vector: s } : /^CVSS:3/.test(s) ? { method: 'CVSSv3', vector: s } : /^\(?AV:/.test(s) ? { method: 'CVSSv2', vector: s } : /^(critical|high|moderate|medium|low)$/i.test(s) ? { method: 'other', severity: /^moderate$/i.test(s) ? 'medium' : s.toLowerCase() } : { method: 'other', vector: s });
  // Priorisation en propriétés (CycloneDX n'a pas de champ dédié) : KEV de la CISA, EPSS de FIRST
  const prio = (v: Vuln) => [
    ...(v.urgency ? [{ name: 'revelix:distroUrgency', value: v.urgency }] : []),
    ...(v.kev ? [{ name: 'cisa:kev', value: 'true' }, { name: 'cisa:kev:cve', value: v.kev.cve }, { name: 'cisa:kev:dateAdded', value: v.kev.added }, { name: 'cisa:kev:knownRansomwareCampaignUse', value: v.kev.ransomware ? 'Known' : 'Unknown' }, ...(v.kev.due ? [{ name: 'cisa:kev:dueDate', value: v.kev.due }] : [])] : []),
    ...(v.epss ? [{ name: 'first:epss:cve', value: v.epss.cve }, { name: 'first:epss:score', value: String(v.epss.score) }, { name: 'first:epss:percentile', value: String(v.epss.percentile) }, { name: 'first:epss:date', value: v.epss.date }] : []),
  ];
  // Failles du composant principal (paquet analysé seul) puis de chaque composant
  const targets: [Component, string][] = [[main, 'main'], ...comps.map((c, i): [Component, string] => [c, ref(i)])];
  if (vulns?.size) bom.vulnerabilities = targets.flatMap(([c, r]) => (c.purl ? vulns.get(c.purl) ?? [] : []).map((v) => ({ id: v.id, source: { name: 'OSV', url: `https://osv.dev/vulnerability/${v.id}` }, description: v.summary, ...(v.severity ? { ratings: [rating(v.severity)] } : {}), ...(v.fixed.length ? { recommendation: `Mettre à jour vers ${v.fixed.join(' ou ')}` } : {}), affects: [{ ref: r }], ...(v.aliases.length ? { references: v.aliases.map((a) => ({ id: a, source: { name: a.startsWith('CVE-') ? 'NVD' : 'OSV' } })) } : {}), ...(prio(v).length ? { properties: prio(v) } : {}) })));
  return JSON.stringify(bom, null, 2) + '\n';
}
export function spdx(main: Component, comps: Component[]): string {
  const created = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'), id = (i: number) => `SPDXRef-Package-${i + 1}`;
  const pkg = (c: Component, sid: string) => ({ SPDXID: sid, name: c.group ? `${c.group}:${c.name}` : c.name, versionInfo: c.version ?? 'NOASSERTION', downloadLocation: 'NOASSERTION', filesAnalyzed: false, ...(c.sha256 ? { checksums: [{ algorithm: 'SHA256', checksumValue: c.sha256 }] } : {}), licenseConcluded: 'NOASSERTION', licenseDeclared: c.licenses?.length === 1 && SPDX_IDS.has(c.licenses[0]) ? c.licenses[0] : 'NOASSERTION', copyrightText: 'NOASSERTION', ...(c.purl ? { externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: c.purl }] } : {}), comment: `${c.source} — ${c.where}${c.also?.length ? ` (et ${c.also.length} autre(s) emplacement(s))` : ''}` });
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
/** Comparaison des versions de paquets Debian et Ubuntu (algorithme de dpkg : époque, partie amont, révision ; « ~ »
 *  passe avant tout, les lettres avant les autres signes). */
export function dpkgCmp(a: string, b: string): number {
  const split = (v: string) => { const c = v.indexOf(':'), e = c > 0 && /^\d+$/.test(v.slice(0, c)) ? Number(v.slice(0, c)) : 0, rest = c > 0 && /^\d+$/.test(v.slice(0, c)) ? v.slice(c + 1) : v, h = rest.lastIndexOf('-'); return { e, up: h > 0 ? rest.slice(0, h) : rest, rev: h > 0 ? rest.slice(h + 1) : '' }; };
  const order = (ch: string | undefined) => (ch === undefined || /\d/.test(ch) ? 0 : /[A-Za-z]/.test(ch) ? ch.charCodeAt(0) : ch === '~' ? -1 : ch.charCodeAt(0) + 256);
  const vr = (x: string, y: string): number => {
    let i = 0, j = 0;
    while (i < x.length || j < y.length) {
      while ((i < x.length && !/\d/.test(x[i])) || (j < y.length && !/\d/.test(y[j]))) { const d = order(x[i]) - order(y[j]); if (d) return d; i++; j++; }
      while (x[i] === '0') i++;
      while (y[j] === '0') j++;
      let first = 0;
      while (/\d/.test(x[i] ?? '') && /\d/.test(y[j] ?? '')) { if (!first) first = x.charCodeAt(i) - y.charCodeAt(j); i++; j++; }
      if (/\d/.test(x[i] ?? '')) return 1;
      if (/\d/.test(y[j] ?? '')) return -1;
      if (first) return first;
    }
    return 0;
  };
  const p = split(a), q = split(b);
  return p.e !== q.e ? p.e - q.e : vr(p.up, q.up) || vr(p.rev, q.rev);
}
/** Versions Alpine (apk) : nombres, lettre, suffixes (_alpha < _beta < _pre < _rc < version finale < _cvs < _svn < _git
 *  < _hg < _p), puis publication -rN. */
export function apkCmp(a: string, b: string): number {
  const SUF: Record<string, number> = { alpha: -4, beta: -3, pre: -2, rc: -1, cvs: 1, svn: 2, git: 3, hg: 4, p: 5 };
  const parse = (v: string) => {
    const m = /^(.*?)(?:-r(\d+))?$/.exec(v.trim())!, [core, ...rest] = m[1].split('_'), c = /^([\d.]*)([a-z]?)$/.exec(core);
    return { nums: (c ? c[1] : core).split('.').filter(Boolean).map((n) => Number(n) || 0), letter: c?.[2] ?? '', sufs: rest.map((s) => { const k = /^([a-z]+)(\d*)$/.exec(s); return k ? [SUF[k[1]] ?? 0, Number(k[2] || 0)] : [0, 0]; }), rev: Number(m[2] ?? 0) };
  };
  const x = parse(a), y = parse(b);
  for (let i = 0; i < Math.max(x.nums.length, y.nums.length); i++) { const d = (x.nums[i] ?? -1) - (y.nums[i] ?? -1); if (d) return d; }
  if (x.letter !== y.letter) return x.letter < y.letter ? -1 : 1;
  for (let i = 0; i < Math.max(x.sufs.length, y.sufs.length); i++) { const p = x.sufs[i] ?? [0, 0], q = y.sufs[i] ?? [0, 0]; if (p[0] !== q[0]) return p[0] - q[0]; if (p[1] !== q[1]) return p[1] - q[1]; }
  return x.rev - y.rev;
}
/** Versions RPM (rpmvercmp) : époque, puis version et publication par segments numériques ou alphabétiques ; « ~ »
 *  passe avant tout, « ^ » après la version seule, un segment numérique l'emporte sur un alphabétique. */
export function rpmCmp(a: string, b: string): number {
  const evr = (v: string) => { const m = /^(?:(\d+):)?([^-]*)(?:-(.*))?$/.exec(v.trim())!; return { e: Number(m[1] ?? 0), v: m[2], r: m[3] ?? '' }; };
  const al = (ch: string | undefined) => ch !== undefined && /[A-Za-z0-9]/.test(ch);
  const seg = (x: string, y: string): number => {
    if (x === y) return 0;
    let i = 0, j = 0;
    while (i < x.length || j < y.length) {
      while (i < x.length && !al(x[i]) && x[i] !== '~' && x[i] !== '^') i++;
      while (j < y.length && !al(y[j]) && y[j] !== '~' && y[j] !== '^') j++;
      if (x[i] === '~' || y[j] === '~') { if (x[i] !== '~') return 1; if (y[j] !== '~') return -1; i++; j++; continue; }
      if (x[i] === '^' || y[j] === '^') { if (i >= x.length) return -1; if (j >= y.length) return 1; if (x[i] !== '^') return 1; if (y[j] !== '^') return -1; i++; j++; continue; }
      if (i >= x.length || j >= y.length) break;
      const num = /\d/.test(x[i]), re = num ? /\d/ : /[A-Za-z]/;
      let p = i, q = j;
      while (p < x.length && re.test(x[p])) p++;
      while (q < y.length && re.test(y[q])) q++;
      let s = x.slice(i, p), t = y.slice(j, q);
      if (!t) return num ? 1 : -1;
      if (num) { s = s.replace(/^0+/, ''); t = t.replace(/^0+/, ''); if (s.length !== t.length) return s.length - t.length; }
      if (s !== t) return s < t ? -1 : 1;
      i = p; j = q;
    }
    return i >= x.length && j >= y.length ? 0 : i >= x.length ? -1 : 1;
  };
  const p = evr(a), q = evr(b);
  return p.e - q.e || seg(p.v, q.v) || seg(p.r, q.r);
}
/** Comparateur des versions d'un écosystème de système (Debian/Ubuntu : dpkg ; Alpine : apk ; Rocky, Alma : RPM). */
export const sysCmp = (ecosystem: string) => (/^Alpine/.test(ecosystem) ? apkCmp : /^(?:Rocky|AlmaLinux|Red Hat|openSUSE|SUSE|Mageia)/.test(ecosystem) ? rpmCmp : dpkgCmp);
/** Nom du paquet tel qu'OSV le connaît, d'après le purl (Maven : groupe:artefact). */
const osvName = (purl: string) => { const m = /^pkg:([^/]+)\/(.+?)@[^@]*$/.exec(purl); if (!m) return ''; const n = decodeURIComponent(m[2]); return m[1] === 'maven' ? n.replace('/', ':') : n; };
/** Écosystème OSV d'un purl de langage. */
const PURL_ECO: Record<string, string> = { cargo: 'crates.io', golang: 'Go', npm: 'npm', maven: 'Maven', nuget: 'NuGet', pypi: 'PyPI', gem: 'RubyGems', composer: 'Packagist', hex: 'Hex', pub: 'Pub' };
/** Interroge OSV.dev (noms et versions des composants seulement, jamais le contenu du fichier) : par purl pour les
 *  écosystèmes de langages, par écosystème et paquet source pour les systèmes (Debian, Ubuntu, Alpine, Rocky, Alma).
 *  failed : avis dont le détail n'est pas venu ; paged : composants dont les pages d'avis dépassent la limite. */
export async function osvLookup(comps: Component[], signal?: AbortSignal, fetcher: typeof fetch = fetch, progress?: (i: number, n: number, what: string) => void): Promise<{ vulns: Map<string, Vuln[]>; asked: number; skipped: number; undetailed: number; failed: number; paged: number }> {
  const asked = comps.filter((c) => c.purl && c.version && !c.covered && (c.osv || OSV_TYPES.test(c.purl))), vulns = new Map<string, Vuln[]>();
  if (!asked.length) return { vulns, asked: 0, skipped: comps.length, undetailed: 0, failed: 0, paged: 0 };
  let failed = 0, paged = 0;
  const ids = new Map<string, string[]>(), query = (c: Component) => (c.osv ? { package: { name: c.osv.name, ecosystem: c.osv.ecosystem }, version: c.osv.version ?? c.version } : { package: { purl: c.purl } });
  const post = async (queries: object[]) => {
    const r = await fetcher('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ queries }), signal });
    if (!r.ok) throw new Error(`OSV.dev a répondu ${r.status}`);
    return ((await r.json()) as any)?.results ?? [];
  };
  for (let i = 0; i < asked.length; i += 500) {
    const part = asked.slice(i, i + 500), res = await post(part.map(query));
    for (let k = 0; k < part.length; k++) {
      const l: string[] = (res[k]?.vulns ?? []).map((v: any) => String(v.id));
      // Paquet aux très nombreux avis : pages suivantes, jusqu'à la dernière
      let tok = res[k]?.next_page_token;
      for (let n = 0; tok && n < 50; n++) { const more = (await post([{ ...query(part[k]), page_token: tok }]))[0]; l.push(...(more?.vulns ?? []).map((v: any) => String(v.id))); tok = more?.next_page_token; }
      if (tok) paged++;
      if (l.length) ids.set(part[k].purl!, [...new Set(l)]);
    }
  }
  // Détail de chaque avis (en parallèle) : alias et CVE, résumé, gravité, et pour chaque paquet touché et chaque
  // écosystème (Debian 11, 12, 13… dans un même avis) les versions corrigées et la priorité donnée par la distribution
  type Aff = { name: string; eco: string; fixed: string[]; urgency: string };
  const detail = new Map<string, { aliases: string[]; summary: string; severity: string; affected: Aff[] }>();
  const all = [...new Set([...ids.values()].flat())], MAXD = 5000, todo = all.slice(0, MAXD);
  let next = 0, done = 0;
  const worker = async () => {
    while (next < todo.length) {
      const id = todo[next++];
      try {
        const r = await fetcher(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, { signal });
        if (!r.ok) failed++;
        else {
          const v: any = await r.json();
          // Les avis des distributions (ALPINE-CVE-…, DEBIAN-CVE-…, UBUNTU-CVE-…) portent le CVE dans « upstream »
          detail.set(id, {
            aliases: [...new Set<string>([...(v.aliases ?? []), ...(v.upstream ?? [])].map(String))], summary: v.summary ?? String(v.details ?? '').slice(0, 200), severity: v.severity?.[0]?.score ?? v.database_specific?.severity ?? '',
            affected: (v.affected ?? []).map((a: any) => ({ name: String(a.package?.name ?? ''), eco: String(a.package?.ecosystem ?? ''), urgency: String(a.ecosystem_specific?.urgency ?? ''), fixed: (a.ranges ?? []).filter((g: any) => g.type !== 'GIT').flatMap((g: any) => (g.events ?? []).map((e: any) => e.fixed).filter(Boolean).map(String)) })),
          });
        }
      } catch (e) { if (signal?.aborted) throw e; failed++; /* détail indisponible : l'identifiant reste, compté */ }
      if (++done % 25 === 0) progress?.(done, todo.length, 'détail des avis (OSV.dev)');
    }
  };
  await Promise.all(Array.from({ length: Math.min(16, todo.length) }, worker));
  const norm = (s: string) => s.toLowerCase().replace(/[-_.]+/g, '-');
  for (const [purl, l] of ids) {
    const comp = asked.find((c) => c.purl === purl)!, ver = comp.osv?.version ?? comp.version!, name = norm(comp.osv?.name ?? osvName(purl)), cmp = comp.osv ? sysCmp(comp.osv.ecosystem) : cmpVer;
    const eco = comp.osv?.ecosystem ?? PURL_ECO[/^pkg:([^/]+)\//.exec(purl)?.[1] ?? ''] ?? '';
    vulns.set(purl, mergeVulns(l.map((id) => {
      const d = detail.get(id);
      if (!d) return { id, aliases: [], summary: '', severity: '', fixed: [] };
      // Les entrées de cet écosystème-là seulement (un avis Debian couvre aussi Debian 11, 13…), pour ce paquet-là
      const same = d.affected.filter((a) => !eco || !a.eco || a.eco === eco), aff = same.filter((a) => norm(a.name) === name), use = aff.length ? aff : same.length ? same : comp.osv ? [] : d.affected;
      // Correctif utile : la plus petite version corrigée au-dessus de la version présente
      // (époque 0 implicite retirée : « 0:2.34-100.el9 » s'écrit « 2.34-100.el9 », comme la version installée)
      const fx = [...new Set(use.flatMap((a) => a.fixed).map((f) => (cmp === rpmCmp || cmp === dpkgCmp ? f.replace(/^0:/, '') : f)))].filter((f) => cmp(f, ver) > 0).sort(cmp), urgency = use.map((a) => a.urgency).find(Boolean);
      return { id, aliases: d.aliases, summary: d.summary, severity: d.severity, fixed: fx.slice(0, 1), ...(urgency ? { urgency } : {}) };
    }), cmp));
  }
  return { vulns, asked: asked.length, skipped: comps.length - asked.length, undetailed: Math.max(0, all.length - MAXD), failed, paged };
}
/** Une faille, une entrée : les avis qui se recoupent (même CVE ou alias communs : GHSA et PYSEC, DSA et DEBIAN-CVE,
 *  USN et UBUNTU-CVE…) sont réunis avec tous leurs identifiants ; la version proposée corrige chacun d'eux. */
export function mergeVulns(l: Vuln[], cmp: (a: string, b: string) => number = cmpVer): Vuln[] {
  const parent = l.map((_, i) => i), find = (i: number): number => (parent[i] === i ? i : (parent[i] = find(parent[i])));
  const seen = new Map<string, number>();
  l.forEach((v, i) => { for (const k of new Set([v.id, ...v.aliases, ...cvesOf(v)])) { const j = seen.get(k); if (j === undefined) seen.set(k, i); else parent[find(i)] = find(j); } });
  const groups = new Map<number, Vuln[]>();
  l.forEach((v, i) => { const r = find(i), g = groups.get(r); if (g) g.push(v); else groups.set(r, [v]); });
  return [...groups.values()].map((g) => {
    if (g.length === 1) return g[0];
    // Identifiant principal : l'avis propre à une CVE (ALPINE-CVE-…, DEBIAN-CVE-…), sinon GHSA, sinon le premier
    const main = g.find((v) => /-CVE-\d{4}-\d{4,}$/.test(v.id)) ?? g.find((v) => v.id.startsWith('GHSA-')) ?? g[0];
    const fx = g.map((v) => v.fixed[0]).filter((f): f is string => !!f).sort(cmp);
    const urgency = main.urgency || g.map((v) => v.urgency).find(Boolean);
    return { id: main.id, aliases: [...new Set(g.flatMap((v) => [v.id, ...v.aliases]))].filter((k) => k !== main.id), summary: main.summary || (g.find((v) => v.summary)?.summary ?? ''), severity: main.severity || (g.find((v) => v.severity)?.severity ?? ''), fixed: fx.length ? [fx[fx.length - 1]] : [], ...(urgency ? { urgency } : {}) };
  });
}
/** Identité d'un groupe d'avis : ses CVE (triées), ou son identifiant d'avis à défaut. */
export const vulnKey = (v: Vuln) => cvesOf(v).sort().join(',') || v.id;
/** Failles distinctes d'une liste d'avis : chaque CVE une fois (un avis RLSA ou DSA en regroupe souvent plusieurs),
 *  l'identifiant d'avis pour une faille sans CVE. */
export const faultsOf = (l: Vuln[]) => new Set(l.flatMap((v) => { const c = cvesOf(v); return c.length ? c : [v.id]; }));

// ───── Priorisation : failles exploitées (CISA KEV) et probabilité d'exploitation (FIRST EPSS) ─────
export const KEV_URLS = ['https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json'];
export const EPSS_URL = 'https://api.first.org/data/v1/epss';
type KevEntry = { added: string; ransomware: boolean; due?: string };
let kevMemo: { at: number; map: Map<string, KevEntry> } | undefined;
export const cvesOf = (v: Vuln) => [...new Set([v.id, ...v.aliases].map((s) => /(?:^|-)(CVE-\d{4}-\d{4,})$/.exec(s)?.[1]).filter((s): s is string => !!s))];
/** Marque les vulnérabilités activement exploitées (catalogue KEV de la CISA, gardé un jour en mémoire, avec un miroir
 *  officiel en secours) et leur donne le score EPSS (probabilité d'exploitation dans les 30 jours). Seuls des
 *  identifiants CVE sont envoyés. Un service indisponible laisse une note, jamais une erreur. */
export async function exploitInfo(vulns: Map<string, Vuln[]>, signal?: AbortSignal, fetcher: typeof fetch = fetch): Promise<{ cves: number; kev: number; epss: number; notes: string[] }> {
  const all = [...vulns.values()].flat(), cves = [...new Set(all.flatMap(cvesOf))], notes: string[] = [];
  if (!cves.length) return { cves: 0, kev: 0, epss: 0, notes };
  let kev: Map<string, KevEntry> | undefined = kevMemo && Date.now() - kevMemo.at < 86_400_000 && fetcher === fetch ? kevMemo.map : undefined;
  if (!kev) {
    let j: any, why = '';
    for (const u of KEV_URLS) {
      try { const r = await fetcher(u, { signal }); if (r.ok) { j = await r.json(); if (Array.isArray(j?.vulnerabilities)) break; why = 'réponse sans liste'; j = undefined; } else why = `réponse ${r.status}`; }
      catch (e: any) { if (signal?.aborted) throw e; why = e.message; }
    }
    if (j) {
      kev = new Map(j.vulnerabilities.map((v: any) => [String(v.cveID), { added: String(v.dateAdded ?? ''), ransomware: /^known$/i.test(String(v.knownRansomwareCampaignUse ?? '')), ...(v.dueDate ? { due: String(v.dueDate) } : {}) }] as const));
      if (fetcher === fetch) kevMemo = { at: Date.now(), map: kev };
    } else notes.push(`catalogue KEV de la CISA indisponible (${why}) : failles activement exploitées non marquées`);
  }
  // EPSS par lots de 80 : un lot sans réponse est compté à part, les autres restent acquis
  const epss = new Map<string, { score: number; percentile: number; date: string }>(), wanted = new Set(cves);
  let lost = 0, why = '';
  for (let i = 0; i < cves.length; i += 80) {
    const part = cves.slice(i, i + 80);
    try {
      const r = await fetcher(`${EPSS_URL}?cve=${part.join(',')}&limit=${part.length}`, { signal });
      if (!r.ok) throw new Error(`réponse ${r.status}`);
      const j: any = await r.json();
      for (const d of j?.data ?? []) if (wanted.has(String(d.cve)) && Number.isFinite(Number(d.epss))) epss.set(String(d.cve), { score: Number(d.epss), percentile: Number(d.percentile), date: String(d.date ?? '') });
    } catch (e: any) { if (signal?.aborted) throw e; lost += part.length; why = e.message; }
  }
  if (lost === cves.length) notes.push(`scores EPSS de FIRST indisponibles (${why})`);
  else {
    if (lost) notes.push(`${lost} CVE non notées : FIRST n’a pas répondu pour elles (${why})`);
    // Parmi les CVE pour lesquelles FIRST a répondu, celles qu'il ne note pas sont dites
    const unscored = cves.length - lost - epss.size;
    if (unscored > 0) notes.push(`${unscored} CVE sans score EPSS (trop récentes, réservées ou rejetées) : probabilité d’exploitation inconnue`);
  }
  let nk = 0, ne = 0;
  for (const v of all) {
    const ids = cvesOf(v), k = ids.find((c) => kev?.has(c));
    if (k) { v.kev = { cve: k, ...kev!.get(k)! }; nk++; }
    const best = ids.filter((c) => epss.has(c)).sort((x, y) => epss.get(y)!.score - epss.get(x)!.score)[0];
    if (best) { v.epss = { cve: best, ...epss.get(best)! }; ne++; }
  }
  return { cves: cves.length, kev: nk, epss: ne, notes };
}

export const sha256 = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
