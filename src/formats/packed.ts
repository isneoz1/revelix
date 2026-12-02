// Exécutables qui emportent une application, et documents qui emportent des fichiers : lots .NET « single-file »,
// Node.js SEA, Bun --compile, scripts AutoHotkey compilés (Ahk2Exe), installeurs WiX Burn (conteneurs et manifeste),
// formulaires et unités Delphi (DFM, PACKAGEINFO), ressources .NET (.resources) et scripts PS2EXE, fichiers enfouis dans
// un document OneNote. Formats lus d'après le code source de chaque outil ; rien n'est exécuté, tout ce qui n'est pas
// lu est dit.
import * as zlib from 'node:zlib';
import { inflateRawSync, gunzipSync, brotliDecompressSync } from 'node:zlib';
import { hex } from '../util/bin.ts';
import { parseXml, walkXml, type XNode } from '../util/xml.ts';
import { peVersion, type Pe } from './pe.ts';

export interface PackedFile { path: string; size: number; method?: string; read: () => Buffer }
export interface Packed { kind: string; info: any; files: PackedFile[]; anomalies: string[] }
const MAX_LIST = 300;
const listOf = <T>(l: T[]) => (l.length > MAX_LIST ? { premiers: l.slice(0, MAX_LIST), non_montres: l.length - MAX_LIST } : l);
const printable = (s: string) => /^[^\x00-\x08\x0e-\x1f\x7f]*$/.test(s);
/** Chemin d'extraction sûr : séparateurs normalisés, « .. » et racines retirés. */
const safe = (p: string) => p.replace(/\\/g, '/').split('/').filter((x) => x && x !== '.' && x !== '..').join('/') || 'sans-nom';

// ───── .NET « single-file » (apphost + lot) ─────
// Signature du lot (SHA-256 de « .net core bundle »), précédée du décalage de l'en-tête (0 : lanceur seul)
const NET_SIG = Buffer.from('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae', 'hex');
const NET_TYPES = ['inconnu', 'assemblage', 'binaire natif', 'deps.json', 'runtimeconfig.json', 'symboles'];
/** Chaîne .NET (BinaryWriter) : longueur en entier 7 bits, puis UTF-8. */
function netString(b: Buffer, p: number): [string, number] {
  let len = 0, shift = 0, q = p;
  for (;;) { if (q >= b.length || shift > 28) throw new Error('chaîne .NET tronquée'); const x = b[q++]; len |= (x & 0x7f) << shift; if (!(x & 0x80)) break; shift += 7; }
  if (len < 0 || q + len > b.length) throw new Error('chaîne .NET hors du fichier');
  return [b.toString('utf8', q, q + len), q + len];
}
export function dotnetBundle(b: Buffer): Packed | null {
  const i = b.indexOf(NET_SIG);
  if (i < 8) return null;
  const hdr = Number(b.readBigInt64LE(i - 8));
  if (!(hdr > 0 && hdr + 12 < b.length)) return null;
  const anomalies: string[] = [], files: PackedFile[] = [];
  let p = hdr;
  const major = b.readUInt32LE(p), minor = b.readUInt32LE(p + 4), count = b.readInt32LE(p + 8);
  if (major < 1 || major > 64 || count < 0 || count > 500_000) return null;
  p += 12;
  let id: string; [id, p] = netString(b, p);
  let flags = 0n;
  if (major >= 2) { flags = b.readBigUInt64LE(p + 32); p += 40; }
  const entries: { off: number; size: number; csize: number; type: number; path: string }[] = [];
  for (let k = 0; k < count; k++) {
    if (p + 17 > b.length) { anomalies.push(`manifeste tronqué : ${count - k} entrée(s) non lues`); break; }
    const off = Number(b.readBigInt64LE(p)), size = Number(b.readBigInt64LE(p + 8));
    p += 16;
    let csize = 0;
    if (major >= 6) { csize = Number(b.readBigInt64LE(p)); p += 8; }
    const type = b[p++];
    let path: string; [path, p] = netString(b, p);
    entries.push({ off, size, csize, type, path });
  }
  for (const e of entries) {
    const stored = e.csize || e.size;
    if (e.off < 0 || e.size < 0 || e.off + stored > b.length) { anomalies.push(`${e.path} : déclaré hors du fichier, non listé`); continue; }
    files.push({ path: `lot/${safe(e.path)}`, size: e.size, method: e.csize ? 'deflate' : undefined, read: () => (e.csize ? inflateRawSync(b.subarray(e.off, e.off + e.csize), { maxOutputLength: Math.max(1, e.size) }) : b.subarray(e.off, e.off + e.size)) });
  }
  const json = (type: number): any => { const e = entries.find((x) => x.type === type), f = e && files.find((q) => q.path === `lot/${safe(e.path)}`); if (!f) return null; try { return JSON.parse(f.read().toString('utf8').replace(/^\ufeff/, '')); } catch { anomalies.push(`${NET_TYPES[type]} illisible`); return null; } };
  const rc = json(4)?.runtimeOptions, deps = json(3), by: Record<string, number> = {};
  for (const e of entries) by[NET_TYPES[e.type] ?? `type ${e.type}`] = (by[NET_TYPES[e.type] ?? `type ${e.type}`] ?? 0) + 1;
  const fw = (l: any) => (Array.isArray(l) ? l : l ? [l] : []).map((x: any) => `${x.name} ${x.version}`);
  const libs: Record<string, number> = {};
  for (const v of Object.values<any>(deps?.libraries ?? {})) libs[v.type ?? '?'] = (libs[v.type ?? '?'] ?? 0) + 1;
  const info = {
    format: 'application .NET « single-file » (lot apphost)', version_du_lot: `${major}.${minor}`, identifiant: id, en_tete: hex(hdr),
    fichiers: entries.length, par_type: by, compresses: entries.filter((e) => e.csize).length, octets: entries.reduce((t, e) => t + e.size, 0),
    ...(flags & 1n ? { compat_netcoreapp3: true } : {}),
    ...(rc ? { cadre_cible: rc.tfm, autonome: !!rc.includedFrameworks, ...(rc.includedFrameworks ? { runtime_inclus: fw(rc.includedFrameworks) } : { runtime_requis: fw(rc.frameworks ?? rc.framework) }), ...(rc.configProperties ? { proprietes: Object.keys(rc.configProperties) } : {}) } : {}),
    ...(deps ? { cible_deps: deps.runtimeTarget?.name, bibliotheques: libs } : {}),
    liste: listOf(entries.map((e) => ({ chemin: e.path, type: NET_TYPES[e.type] ?? e.type, taille: e.size, ...(e.csize ? { compresse: e.csize } : {}) }))),
  };
  return { kind: '.NET single-file', info: { ...info, anomalies }, files, anomalies };
}

// ───── Node.js SEA (single executable application) ─────
const SEA_MAGIC = Buffer.from([0x20, 0xda, 0x43, 0x01]);
const SEA_FLAGS: [number, string][] = [[1, 'avertissement expérimental désactivé'], [2, 'instantané V8 (snapshot)'], [4, 'cache de code'], [8, 'ressources'], [16, 'arguments du moteur'], [32, 'système de fichiers virtuel'], [64, 'archive du système de fichiers virtuel']];
const SEA_FUSE = 'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2';
function trySea(b: Buffer, at: number, hs: number): Packed | null {
  const flags = b.readUInt32LE(at + 4);
  if (flags >= 1 << 12) return null;
  const ext = hs >= 9 ? b[at + 8] : undefined, fmt = hs >= 10 ? b[at + 9] : undefined;
  if ((ext !== undefined && ext > 2) || (fmt !== undefined && fmt > 1)) return null;
  let p = at + hs;
  const str = () => { if (p + 8 > b.length) throw new Error('fin'); const n = Number(b.readBigUInt64LE(p)); if (n > b.length - p - 8) throw new Error('longueur'); const s = { off: p + 8, size: n }; p += 8 + n; return s; };
  try {
    const path = str();
    if (!path.size || path.size > 4096) return null;
    const codePath = b.toString('utf8', path.off, path.off + path.size);
    if (!printable(codePath)) return null;
    const code = str();
    if (!(flags & 2) && code.size && !printable(b.toString('latin1', code.off, Math.min(code.off + code.size, code.off + 512)))) return null;
    const cache = flags & 4 ? str() : undefined, assets: { key: string; off: number; size: number }[] = [], argv: string[] = [];
    if (flags & 8) { const n = Number(b.readBigUInt64LE(p)); p += 8; if (n > 1_000_000) return null; for (let k = 0; k < n; k++) { const key = str(), c = str(); assets.push({ key: b.toString('utf8', key.off, key.off + key.size), off: c.off, size: c.size }); } }
    if (flags & 16) { const n = Number(b.readBigUInt64LE(p)); p += 8; if (n > 10_000) return null; for (let k = 0; k < n; k++) { const s = str(); argv.push(b.toString('utf8', s.off, s.off + s.size)); } }
    const files: PackedFile[] = [];
    const base = codePath.split(/[\\/]/).pop() || 'principal.js';
    files.push({ path: flags & 2 ? 'sea/instantane.blob' : `sea/${safe(base)}`, size: code.size, method: flags & 2 ? 'instantané V8' : undefined, read: () => b.subarray(code.off, code.off + code.size) });
    if (cache) files.push({ path: 'sea/cache-de-code.bin', size: cache.size, read: () => b.subarray(cache.off, cache.off + cache.size) });
    for (const a of assets) files.push({ path: `sea-ressources/${safe(a.key)}`, size: a.size, read: () => b.subarray(a.off, a.off + a.size) });
    const fi = b.indexOf(SEA_FUSE), fuse = fi >= 0 ? b.toString('latin1', fi + SEA_FUSE.length, fi + SEA_FUSE.length + 2) : '';
    const info = {
      format: 'exécutable Node.js SEA (single executable application)', blob: hex(at), taille_entete: hs, fusible: fuse === ':1' ? 'basculé (le blob est utilisé)' : fuse === ':0' ? 'non basculé (blob ignoré au lancement)' : 'absent',
      options: SEA_FLAGS.filter(([m]) => flags & m).map(([, n]) => n), ...(ext !== undefined ? { arguments_supplementaires: ['aucun', 'NODE_OPTIONS (environnement)', 'ligne de commande'][ext] } : {}), ...(fmt !== undefined ? { format_du_code: fmt ? 'module ES' : 'CommonJS' } : {}),
      fichier_principal: codePath, taille_du_code: code.size, ...(cache ? { cache_de_code: cache.size } : {}),
      ...(assets.length ? { ressources: assets.map((a) => ({ cle: a.key, taille: a.size })) } : {}), ...(argv.length ? { arguments_du_moteur: argv } : {}),
      ...(!(flags & 2) ? { debut_du_code: b.toString('utf8', code.off, code.off + Math.min(code.size, 400)) } : {}),
    };
    return { kind: 'Node.js SEA', info: { ...info, anomalies: [] }, files, anomalies: [] };
  } catch { return null; }
}
export function nodeSea(b: Buffer): Packed | null {
  // Tout exécutable Node capable de SEA porte le fusible : sans lui, quatre octets égaux au nombre magique ne suffisent pas
  if (b.indexOf(SEA_FUSE) < 0) return null;
  for (let i = b.indexOf(SEA_MAGIC); i >= 0; i = b.indexOf(SEA_MAGIC, i + 4)) for (const hs of [10, 9, 8]) { const r = i + hs + 16 <= b.length ? trySea(b, i, hs) : null; if (r) return r; }
  return null;
}

// ───── Bun --compile (graphe de modules autonome) ─────
// Dispositions relevées dans le code source de Bun (oven-sh/bun, toutes les étiquettes de 1.0.0 à 1.4.5). La queue
// « ---- Bun! ---- » suit la structure Offsets : 24 octets (taille du graphe u64, table des modules, module d'entrée)
// jusqu'à 1.2.20, 32 octets avec les arguments d'exécution (1.2.21) puis les options (1.3.3). Les enregistrements de
// modules suivent la disposition automatique de Zig (pointeurs d'abord, octets ensuite), puis celle de C (1.4).
const BUN_TRAILER = Buffer.from('\n---- Bun! ----\n');
interface BunLayout { versions: string; from: number; to: number; off: 24 | 32; rec: number; nsp: number; enc?: number; ld: number; fmt?: number; side?: number; argv: boolean; flags: number }
const BUN_LAYOUTS: BunLayout[] = [
  { versions: '1.3.9 et suivantes', from: 1_003_009, to: Infinity, off: 32, rec: 52, nsp: 6, enc: 48, ld: 49, fmt: 50, side: 51, argv: true, flags: 15 },
  { versions: '1.3.3 à 1.3.8', from: 1_003_003, to: 1_003_008, off: 32, rec: 36, nsp: 4, enc: 32, ld: 33, fmt: 34, side: 35, argv: true, flags: 4 },
  { versions: '1.2.21 à 1.3.2', from: 1_002_021, to: 1_003_002, off: 32, rec: 36, nsp: 4, enc: 32, ld: 33, fmt: 34, side: 35, argv: true, flags: 0 },
  { versions: '1.2.17 à 1.2.20', from: 1_002_017, to: 1_002_020, off: 24, rec: 36, nsp: 4, enc: 32, ld: 33, fmt: 34, side: 35, argv: false, flags: 0 },
  { versions: '1.1.30 à 1.2.16', from: 1_001_030, to: 1_002_016, off: 24, rec: 36, nsp: 4, enc: 32, ld: 33, fmt: 34, argv: false, flags: 0 },
  { versions: '1.1.22 à 1.1.29', from: 1_001_022, to: 1_001_029, off: 24, rec: 28, nsp: 3, enc: 24, ld: 25, argv: false, flags: 0 },
  { versions: '1.0.0 à 1.1.21', from: 1_000_000, to: 1_001_021, off: 24, rec: 28, nsp: 3, ld: 24, argv: false, flags: 0 },
];
// Chargeurs : jsonc s'insère en 7 à partir de 1.2.5 (toml passe de 7 à 8, etc.) ; bunsh en 13 dès 1.0.24 (1.0.23 seule
// y mettait sqlite) ; html (1.1.43), yaml (1.2.21), json5 (1.3.7), md (1.3.8), xml (1.4.0) s'ajoutent à la fin.
const BUN_LOADERS = ['jsx', 'js', 'ts', 'tsx', 'css', 'file', 'json', 'jsonc', 'toml', 'wasm', 'napi', 'base64', 'dataurl', 'text', 'bunsh', 'sqlite', 'sqlite_embedded', 'html', 'yaml', 'json5', 'md', 'xml'];
const BUN_LOADERS_1_0 = ['jsx', 'js', 'ts', 'tsx', 'css', 'file', 'json', 'toml', 'wasm', 'napi', 'base64', 'dataurl', 'text'];
const bunLoaders = (v: number | undefined, recent: boolean) => (recent ? BUN_LOADERS : v !== undefined && v < 1_000_023 ? BUN_LOADERS_1_0 : v === 1_000_023 ? [...BUN_LOADERS_1_0, 'sqlite', 'sqlite_embedded'] : [...BUN_LOADERS_1_0, 'bunsh', 'sqlite', 'sqlite_embedded', 'html']);
/** Chargeur attendu d'après l'extension, pour départager deux lectures également valides. */
const BUN_EXT: Record<string, string> = { js: 'js', mjs: 'js', cjs: 'js', jsx: 'jsx', ts: 'ts', mts: 'ts', cts: 'ts', tsx: 'tsx', css: 'css', json: 'json', jsonc: 'jsonc', toml: 'toml', wasm: 'wasm', node: 'napi', txt: 'text', html: 'html', htm: 'html', yaml: 'yaml', yml: 'yaml', json5: 'json5', md: 'md', xml: 'xml', sqlite: 'sqlite', db: 'sqlite', sh: 'bunsh' };
const BUN_FLAGS = ['sans .env par défaut', 'sans bunfig', 'sans tsconfig', 'sans package.json', 'source contiguë', 'empreintes des sources', 'bytecode des modules internes', 'table de chaînes du bytecode', 'modules de démarrage comptés', 'table de chaînes des module_info', 'bytecode compilé pour une autre plateforme', 'graphe de modules pré-lié', 'options d’exécution', 'bytecode lié en un bloc', 'programme compilé d’avance'];
interface BunPtr { off: number; len: number }
interface BunMod { name: string; ptrs: BunPtr[]; enc?: number; loader: number; fmt?: number; side?: number }
interface BunRead { L: BunLayout; s: number; byteCount: number; modOff: number; modLen: number; entry: number; argv?: BunPtr; flags: number; mods: BunMod[] }
/** Lit le graphe dont la queue est en `t` selon une disposition ; null si un champ sort des bornes. */
function bunRead(b: Buffer, t: number, L: BunLayout): BunRead | null {
  const o = t - L.off;
  if (o < 0) return null;
  const byteCount = Number(b.readBigUInt64LE(o));
  if (byteCount <= 0 || byteCount > o) return null;
  const s = o - byteCount, modOff = b.readUInt32LE(o + 8), modLen = b.readUInt32LE(o + 12), entry = b.readUInt32LE(o + 16);
  const argv = L.argv ? { off: b.readUInt32LE(o + 20), len: b.readUInt32LE(o + 24) } : undefined;
  const flags = L.flags ? b.readUInt32LE(o + 28) : 0;
  if (!modLen || modLen % L.rec || modOff + modLen > byteCount || (argv && argv.off + argv.len > byteCount) || flags >= 1 << L.flags) return null;
  const n = modLen / L.rec;
  if (entry >= n) return null;
  const mods: BunMod[] = [];
  for (let k = 0; k < n; k++) {
    const r = s + modOff + k * L.rec, ptrs: BunPtr[] = [];
    for (let j = 0; j < L.nsp; j++) { const p = { off: b.readUInt32LE(r + 8 * j), len: b.readUInt32LE(r + 8 * j + 4) }; if (p.off + p.len > byteCount) return null; ptrs.push(p); }
    if (!ptrs[0].len || ptrs[0].len > 4096) return null;
    const name = b.toString('utf8', s + ptrs[0].off, s + ptrs[0].off + ptrs[0].len);
    const m: BunMod = { name, ptrs, loader: b[r + L.ld], ...(L.enc !== undefined ? { enc: b[r + L.enc] } : {}), ...(L.fmt !== undefined ? { fmt: b[r + L.fmt] } : {}), ...(L.side !== undefined ? { side: b[r + L.side] } : {}) };
    if (!printable(name) || m.loader >= 32 || (m.enc ?? 0) > 2 || (m.fmt ?? 0) > 2 || (m.side ?? 0) > 1) return null;
    mods.push(m);
  }
  return { L, s, byteCount, modOff, modLen, entry, argv, flags, mods };
}
/** Nombre de modules dont l'extension s'accorde avec le chargeur lu (départage des lectures possibles). */
function bunScore(mods: BunMod[], names: string[]): number {
  let sc = 0;
  for (const m of mods) { const e = BUN_EXT[m.name.match(/\.([a-z0-9]+)$/i)?.[1].toLowerCase() ?? '']; if (e && names[m.loader] === e) sc++; else if (m.loader >= names.length) sc -= 2; }
  return sc;
}
export function bunGraph(b: Buffer): Packed | null {
  const t0 = b.lastIndexOf(BUN_TRAILER);
  if (t0 < 24) return null;
  // Version de Bun portée par l'exécutable (bannière « Bun v1.2.3 »), qui fixe la disposition attendue
  let ver: string | undefined;
  for (let q = b.indexOf('Bun v'); q >= 0 && !ver; q = b.indexOf('Bun v', q + 5)) ver = b.toString('latin1', q + 5, q + 24).match(/^(\d+\.\d+\.\d+)/)?.[1];
  const vn = ver ? ver.split('.').reduce((a, x) => a * 1000 + Number(x), 0) : undefined;
  const anomalies: string[] = [];
  for (let t = t0; t >= 24; t = b.lastIndexOf(BUN_TRAILER, t - 1)) {
    // Toutes les lectures valides, la disposition de la version annoncée d'abord, puis la meilleure concordance
    const cands: { r: BunRead; names: string[]; score: number; expected: boolean; recent: boolean }[] = [];
    for (const L of BUN_LAYOUTS) {
      const r = bunRead(b, t, L);
      if (!r) continue;
      const expected = vn !== undefined && vn >= L.from && vn <= L.to;
      const recents = L.from >= 1_002_005 ? [true] : L.to < 1_002_005 ? [false] : vn !== undefined ? [vn >= 1_002_005] : [true, false];
      for (const recent of recents) { const names = bunLoaders(vn, recent); cands.push({ r, names, score: bunScore(r.mods, names), expected, recent }); }
    }
    if (!cands.length) continue;
    cands.sort((x, y) => Number(y.expected) - Number(x.expected) || y.score - x.score);
    const { r, names } = cands[0];
    // Sans version, des dispositions qui ne diffèrent que par un champ resté nul se lisent pareil : toutes sont nommées
    const label = vn !== undefined ? r.L.versions : [...new Set(cands.filter((c) => c.score === cands[0].score && c.r.L.rec === r.L.rec && c.r.L.off === r.L.off).map((c) => c.r.L.versions))].join(' ou ');
    if (vn !== undefined && !cands[0].expected) anomalies.push(`la disposition attendue pour Bun ${ver} ne convient pas : lecture retenue, celle de Bun ${r.L.versions}`);
    if (vn === undefined && cands.length > 1) anomalies.push(`version de Bun introuvable dans l’exécutable : disposition retenue d’après la concordance des extensions et des chargeurs (Bun ${label}${r.L.from <= 1_002_005 && r.L.to >= 1_002_005 ? `, chargeurs ${cands[0].recent ? 'de 1.2.5 et suivantes' : 'antérieurs à 1.2.5'}` : ''})`);
    return bunPacked(b, r, names, ver, label, anomalies);
  }
  return null;
}
function bunPacked(b: Buffer, r: BunRead, names: string[], ver: string | undefined, label: string, anomalies: string[]): Packed {
  const { s, byteCount, mods, flags, L } = r, end = s + byteCount, n = mods.length;
  const at = (x: BunPtr) => s + x.off, slice = (x: BunPtr) => b.subarray(at(x), at(x) + x.len);
  const str = (x: BunPtr) => b.toString('utf8', at(x), at(x) + x.len).replace(/\0+$/, '');
  const rel = (name: string) => safe(name.replace(/^([A-Za-z]:)?[\\/](~BUN|\$bunfs)[\\/](root[\\/])?/, ''));
  const files: PackedFile[] = [], extra: Record<string, unknown> = {};
  // Tables qui suivent la table des modules, dans l'ordre des options (Bun 1.4.1 et suivantes)
  let linked: BunPtr | undefined;
  if (flags >> 5) {
    let q = s + r.modOff + r.modLen;
    const u32 = () => { if (q + 4 > end) throw new Error('fin'); const v = b.readUInt32LE(q); q += 4; return v; };
    const ptr = (): BunPtr => { const p = { off: u32(), len: u32() }; if (p.off + p.len > byteCount) throw new Error('hors du graphe'); return p; };
    const blob = (path: string, p: BunPtr, method: string) => { if (p.len) files.push({ path, size: p.len, method, read: () => slice(p) }); };
    try {
      if (flags & 32) { if (q + 4 * n > end) throw new Error('fin'); let h = 0; for (let k = 0; k < n; k++) if (b.readUInt32LE(q + 4 * k)) h++; q += 4 * n; extra.empreintes_des_sources = h; }
      const builtins: { id: number; p: BunPtr }[] = [];
      if (flags & 64) { const c = u32(); if (c > 100_000) throw new Error('compte'); for (let k = 0; k < c; k++) { const id = u32(); builtins.push({ id, p: ptr() }); } extra.bytecode_des_modules_internes = { modules: c, octets: builtins.reduce((a, x) => a + x.p.len, 0) }; }
      if (flags & 128) { const p = ptr(); extra.table_de_chaines_du_bytecode = p.len; blob('bun-graphe/table-de-chaines-bytecode.bin', p, 'table de chaînes JavaScriptCore'); }
      if (flags & 256) extra.modules_de_demarrage = u32();
      if (flags & 512) { const p = ptr(); extra.table_de_chaines_module_info = p.len; blob('bun-graphe/table-de-chaines-module-info.bin', p, 'table de chaînes des module_info'); }
      if (flags & 2048) { const p = ptr(), c = u32(); if (c > n || q + 4 * c > end) throw new Error('graphe pré-lié'); q += 4 * c; extra.graphe_pre_lie = { octets: p.len, modules: c }; blob('bun-graphe/graphe-pre-lie.bin', p, 'graphe de modules pré-lié (JSC)'); }
      if (flags & 4096) { const f = u32(), v = u32(); const scale = new Float32Array(new Uint32Array([v]).buffer)[0]; extra.options_d_execution = f & 2 && Number.isFinite(scale) && scale >= 1 ? { politique_jit: scale } : 'par défaut'; }
      if (flags & 8192) { const p = ptr(), ends = Array.from({ length: 6 }, u32); if (ends[5] === p.len) linked = p; extra.bytecode_lie = { octets: p.len, fins_des_regions: ends }; blob('bun-graphe/bytecode-lie.bin', p, 'bytecode de tous les modules (JSC, lié)'); }
      if (flags & 16384) anomalies.push('programme compilé d’avance : enregistrement présent, non décodé');
      // Bytecode des modules internes : à part, sauf s'il pointe dans le bloc lié (alors il court jusqu'à la fin du bloc)
      for (const x of builtins) if (!linked) blob(`bun-internes/${x.id}.jsc`, x.p, 'bytecode JavaScriptCore d’un module interne de Bun');
    } catch (e: any) { anomalies.push(`tables qui suivent les modules illisibles (${e.message}) : non lues`); }
  }
  for (const m of mods) {
    const base = `bun/${rel(m.name)}`, [, contents, sourcemap, bytecode, moduleInfo] = m.ptrs, utf16 = m.enc === 2;
    // UTF-16 (Bun 1.4.1 et suivantes, sources non ASCII) : rendu en UTF-8, comme Bun le fait pour une lecture de fichier
    const text16 = () => b.toString('utf16le', at(contents), at(contents) + (contents.len & ~1));
    files.push({ path: base, size: utf16 ? Buffer.byteLength(text16(), 'utf8') : contents.len, method: utf16 ? 'UTF-16 → UTF-8' : undefined, read: () => (utf16 ? Buffer.from(text16(), 'utf8') : slice(contents)) });
    if (sourcemap.len) files.push({ path: `${base}.bun-sourcemap`, size: sourcemap.len, method: 'carte de sources sérialisée par Bun', read: () => slice(sourcemap) });
    if (bytecode?.len) files.push({ path: `${base}.jsc`, size: bytecode.len, method: linked ? 'bytecode JavaScriptCore (entrée du bloc lié)' : 'bytecode JavaScriptCore', read: () => slice(bytecode) });
    if (moduleInfo?.len) files.push({ path: `${base}.module-info`, size: moduleInfo.len, method: 'module_info (imports et exports analysés)', read: () => slice(moduleInfo) });
  }
  const loaderName = (m: BunMod) => names[m.loader] ?? `inconnu (${m.loader})`;
  const unknownLoaders = mods.filter((m) => m.loader >= names.length).length;
  if (unknownLoaders) anomalies.push(`${unknownLoaders} module(s) au chargeur inconnu de cette version`);
  const byLoader: Record<string, number> = {};
  for (const m of mods) byLoader[loaderName(m)] = (byLoader[loaderName(m)] ?? 0) + 1;
  const info = {
    format: 'exécutable Bun --compile', ...(ver ? { version_bun: ver } : {}), disposition: `Bun ${label} (enregistrements de ${L.rec} octets)`, graphe: hex(s), octets: byteCount,
    point_d_entree: mods[r.entry].name, modules: n, par_chargeur: byLoader,
    ...(r.argv?.len ? { arguments: str(r.argv) } : {}),
    ...(flags ? { options: BUN_FLAGS.filter((_, k) => flags & (1 << k)) } : {}), ...extra,
    ...(mods.some((m) => m.ptrs[3]?.len) ? { modules_avec_bytecode: mods.filter((m) => m.ptrs[3]?.len).length } : {}),
    ...(mods.some((m) => m.ptrs[2].len) ? { modules_avec_carte_de_sources: mods.filter((m) => m.ptrs[2].len).length } : {}),
    liste: listOf(mods.map((m) => {
      const origin = m.ptrs[5]?.len ? str(m.ptrs[5]) : '';
      return { nom: m.name, chargeur: loaderName(m), taille: m.ptrs[1].len, ...(m.enc === 2 ? { codage: 'UTF-16' } : m.enc === 0 ? { codage: 'binaire' } : {}), ...(m.fmt ? { format: m.fmt === 1 ? 'ESM' : 'CommonJS' } : {}), ...(m.side ? { cote: 'client' } : {}), ...(m.ptrs[2].len ? { carte_de_sources: m.ptrs[2].len } : {}), ...(m.ptrs[3]?.len ? { bytecode: m.ptrs[3].len } : {}), ...(m.ptrs[4]?.len ? { module_info: m.ptrs[4].len } : {}), ...(origin && origin !== m.name ? { origine_du_bytecode: origin } : {}) };
    })),
  };
  return { kind: 'Bun', info: { ...info, anomalies }, files, anomalies };
}

/** Version de Node.js d'un exécutable (adresse des en-têtes de la version, présente dans tout binaire Node officiel). */
function nodeVersionOf(b: Buffer): string | undefined {
  for (let i = b.indexOf('-headers.tar.gz'), k = 0; i >= 0 && k < 8; i = b.indexOf('-headers.tar.gz', i + 1), k++) {
    const v = b.toString('latin1', Math.max(0, i - 24), i).match(/node-v(\d+\.\d+\.\d+)$/)?.[1];
    if (v) return v;
  }
  return undefined;
}

// ───── pkg (vercel/pkg, yao-pkg) : Node.js et système de fichiers virtuel (« snapshot ») ─────
// L'exécutable est un Node modifié suivi de la charge (fichiers à la suite) puis du prélude : du JavaScript qui commence
// toujours par la même ligne et se termine par les valeurs du système de fichiers, une par ligne : VIRTUAL_FILESYSTEM,
// DEFAULT_ENTRYPOINT, puis SYMLINKS (pkg 5.0), DICT et DOCOMPRESS (5.2). Les positions des fichiers sont relatives au
// début de la charge, qui finit là où commence le prélude.
const PKG_PRELUDE = Buffer.from('(function(process, require, console, EXECPATH_FD, PAYLOAD_POSITION, PAYLOAD_SIZE) {');
const PKG_COMP = ['aucune', 'gzip', 'Brotli', 'Zstd'];
const pkgUnpack = (d: Buffer, comp: number): Buffer => {
  if (comp === 1) return gunzipSync(d);
  if (comp === 2) return brotliDecompressSync(d);
  if (comp === 3) { const z = (zlib as any).zstdDecompressSync; if (!z) throw new Error('Zstd indisponible dans ce Node.js (22.15 ou plus récent requis)'); return z(d); }
  return d;
};
/** En-tête d'un cache de code V8 : nombre magique 0xC0DE…, puis empreinte de version, et longueur de la source d'origine. */
function v8Cache(d: Buffer): { source: number; module: boolean } | null {
  if (d.length < 24 || d.readUInt32LE(0) >>> 16 !== 0xc0de) return null;
  const h = d.readUInt32LE(8);
  return { source: h & 0x7fffffff, module: !!(h >>> 31) };
}
export function pkgVfs(b: Buffer): Packed | null {
  const p0 = b.lastIndexOf(PKG_PRELUDE);
  if (p0 < 0) return null;
  // Le prélude est du texte sans octet nul ; il finit par « \n}) » (une signature peut suivre)
  let z = b.indexOf(0, p0);
  if (z < 0) z = b.length;
  const text = b.toString('utf8', p0, z), stop = text.lastIndexOf('\n})');
  if (stop < 0) return null;
  const prelude = text.slice(0, stop + 3), preludeBytes = Buffer.byteLength(prelude);
  const argNames = prelude.match(/return \(function \(([A-Z_, ]+)\)/)?.[1].split(/\s*,\s*/) ?? [];
  const vi = argNames.indexOf('VIRTUAL_FILESYSTEM');
  if (vi < 0) return null;
  const tail = argNames.slice(vi), lines = prelude.slice(0, stop).split('\n');
  let li = lines.length - 1;
  if (lines[li] !== ');') return null;
  const vals: string[] = [];
  for (let k = tail.length - 1; k >= 0; k--) {
    li--;
    if (li < 0) return null;
    vals.unshift(lines[li]);
    if (k > 0) { li--; if (lines[li] !== ',') return null; }
  }
  let parsed: any[];
  try { parsed = vals.map((v) => JSON.parse(v)); } catch { return null; }
  const val = (n: string) => (tail.includes(n) ? parsed[tail.indexOf(n)] : undefined);
  const vfs = val('VIRTUAL_FILESYSTEM'), entry = val('DEFAULT_ENTRYPOINT'), links: Record<string, string> = val('SYMLINKS') ?? {}, dict: Record<string, string> = val('DICT') ?? {}, comp = Number(val('DOCOMPRESS') ?? 0);
  if (!vfs || typeof vfs !== 'object') return null;
  const rev: Record<string, string> = {};
  for (const [k, v] of Object.entries(dict)) rev[v] = k;
  const anomalies: string[] = [];
  let unknownParts = 0;
  const decode = (key: string) => (comp ? key.split('/').map((x) => { const r = rev[x]; if (r === undefined) unknownParts++; return r ?? x; }).join('/') : key).replace(/\\/g, '/');
  // Fin de la charge = début du prélude ; sa taille = fin du dernier fichier
  let payloadSize = 0;
  const recs: { path: string; stores: Record<number, [number, number]> }[] = [];
  for (const [key, st] of Object.entries<any>(vfs)) {
    const stores: Record<number, [number, number]> = {};
    for (const s of [0, 1, 2, 3]) { const x = st?.[s]; if (Array.isArray(x) && x.length === 2 && Number.isSafeInteger(x[0]) && Number.isSafeInteger(x[1]) && x[0] >= 0 && x[1] >= 0) { stores[s] = [x[0], x[1]]; payloadSize = Math.max(payloadSize, x[0] + x[1]); } }
    recs.push({ path: decode(key), stores });
  }
  if (unknownParts) anomalies.push(`${unknownParts} élément(s) de chemin absents du dictionnaire : laissés codés`);
  const pos = p0 - payloadSize;
  if (pos < 0) return null;
  // Les positions injectées dans le Node modifié (nombres complétés d'espaces) confirment le calcul
  const confirmed = b.indexOf(String(pos).padEnd(22, ' ')) >= 0 && b.indexOf(String(payloadSize).padEnd(18, ' ')) >= 0;
  if (!confirmed) anomalies.push('positions de la charge calculées depuis le prélude, sans confirmation par les valeurs injectées');
  const stripe = (x: [number, number]) => b.subarray(pos + x[0], pos + x[0] + x[1]);
  const rel = (p: string) => safe(p.replace(/^([A-Za-z]:)?\/snapshot\//, ''));
  const files: PackedFile[] = [{ path: 'pkg/prelude.js', size: preludeBytes, method: 'amorce de pkg et index du système de fichiers', read: () => b.subarray(p0, p0 + preludeBytes) }];
  let sources = 0, blobs = 0, assets = 0, dirs = 0;
  const listed: any[] = [];
  // Entrée à taille paresseuse : un contenu compressé n'est décompressé que si l'on demande sa taille ou ses octets
  // (open et triage n'ont besoin que du nombre de fichiers) ; une décompression impossible est dite à la lecture
  const lazy = (x: [number, number], path: string, method: string | undefined): PackedFile => {
    let size: number | undefined;
    const read = () => { const d = pkgUnpack(stripe(x), comp); size = d.length; return d; };
    return { path, method, read, get size() { if (size === undefined) { if (!comp) size = x[1]; else try { size = read().length; } catch { size = x[1]; } } return size; } };
  };
  for (const r of recs) {
    const c = r.stores[1], bc = r.stores[0];
    if (r.stores[2]) dirs++;
    if (!c && !bc) continue;
    const isCode = /\.(c|m)?js$|\.json$/i.test(r.path);
    const item: any = { chemin: r.path };
    if (c) {
      if (isCode) sources++; else assets++;
      const f = lazy(c, `pkg/${rel(r.path)}`, comp ? PKG_COMP[comp] : undefined);
      files.push(f);
      if (listed.length < MAX_LIST) { try { item.taille = f.read().length; } catch (e: any) { anomalies.push(`${r.path} : décompression impossible (${e.message})`); } }
    }
    if (bc) {
      if (!c) blobs++;
      const f = lazy(bc, `pkg/${rel(r.path)}.jsc`, 'bytecode V8 (cache de code ; source absente)');
      files.push(f);
      if (listed.length < MAX_LIST) { try { const d = f.read(); item.bytecode = d.length; const h = v8Cache(d); if (h) item.source_d_origine = `${h.source} caractères${h.module ? ' (module ES)' : ''}`; } catch (e: any) { anomalies.push(`${r.path} (bytecode) : décompression impossible (${e.message})`); } }
    }
    listed.push(item);
  }
  const node = nodeVersionOf(b);
  const info = {
    format: 'exécutable pkg (Node.js et système de fichiers virtuel)',
    generation: argNames.includes('REQUIRE_SHARED') ? 'yao-pkg (versions récentes)' : tail.includes('DICT') ? 'pkg 5.2 et suivantes, ou yao-pkg' : tail.includes('SYMLINKS') ? 'pkg 5.0 à 5.1' : 'pkg 4.x',
    ...(node ? { node } : {}), point_d_entree: typeof entry === 'string' ? entry.replace(/\\/g, '/') : entry, compression: PKG_COMP[comp] ?? comp,
    charge: { position: hex(pos), octets: payloadSize, confirmee: confirmed }, prelude: { position: hex(p0), octets: preludeBytes },
    entrees: recs.length, sources, bytecode_seul: blobs, autres_fichiers: assets, dossiers: dirs, ...(Object.keys(links).length ? { liens_symboliques: Object.fromEntries(Object.entries(links).slice(0, 50).map(([k, v]) => [decode(k), decode(String(v))])) } : {}),
    liste: listOf(listed),
  };
  return { kind: 'pkg', info: { ...info, anomalies }, files, anomalies };
}

// ───── nexe : Node.js, code de lancement et ressources ─────
// Queue : « <nexe~~sentinel> », taille du code de lancement et taille des ressources (deux doubles). nexe 3 met l'index
// des ressources dans le code (process.__nexe = {"resources": …}) ; nexe 4 range les fichiers dans une archive ZIP.
const NEXE_SENTINEL = Buffer.from('<nexe~~sentinel>');
export function nexeBundle(b: Buffer, openZip?: (d: Buffer) => { path: string; size: number; read: () => Buffer }[]): Packed | null {
  const f = b.lastIndexOf(NEXE_SENTINEL);
  if (f < 0 || f + 32 > b.length) return null;
  const codeSize = b.readDoubleLE(f + 16), resSize = b.readDoubleLE(f + 24);
  if (!(Number.isSafeInteger(codeSize) && Number.isSafeInteger(resSize) && codeSize > 0 && resSize >= 0 && codeSize + resSize <= f)) return null;
  const codeStart = f - resSize - codeSize, resStart = codeStart + codeSize;
  const code = b.subarray(codeStart, resStart), text = code.toString('utf8'), anomalies: string[] = [];
  const files: PackedFile[] = [{ path: 'nexe/lancement.js', size: code.length, method: 'code de lancement (cales de nexe et programme)', read: () => code }];
  const listed: { chemin: string; taille: number }[] = [];
  let gen: string;
  if (resSize >= 4 && b.readUInt32LE(resStart) === 0x04034b50) {
    gen = 'nexe 4 et suivantes (fichiers en archive ZIP)';
    const zb = b.subarray(resStart, resStart + resSize);
    let ok = false;
    if (openZip) try { for (const e of openZip(zb)) { files.push({ path: `nexe/${safe(e.path.replace(/^\/?snapshot\//, ''))}`, size: e.size, read: e.read }); listed.push({ chemin: e.path, taille: e.size }); } ok = true; } catch (e: any) { anomalies.push(`archive ZIP des fichiers illisible (${e.message}) : rendue en un bloc`); }
    if (!ok) files.push({ path: 'nexe/fichiers.zip', size: resSize, read: () => zb });
  } else {
    gen = 'nexe 3 (ressources à la suite du code)';
    const m = text.match(/process\.__nexe\s*=\s*(\{[^\n]*?\});?\s*\n/);
    let res: Record<string, unknown> = {};
    if (m) { try { res = JSON.parse(m[1]).resources ?? {}; } catch { anomalies.push('index des ressources illisible'); } }
    for (const [p, v] of Object.entries(res)) {
      const [st, len] = Array.isArray(v) ? v.map(Number) : [NaN, NaN];
      if (!(st >= 0 && len >= 0 && st + len <= resSize)) { anomalies.push(`${p} : hors des ressources, non listé`); continue; }
      files.push({ path: `nexe/${safe(p)}`, size: len, read: () => b.subarray(resStart + st, resStart + st + len) });
      listed.push({ chemin: p, taille: len });
    }
    if (!m && resSize) { anomalies.push('index des ressources introuvable dans le code de lancement : ressources rendues en un bloc'); files.push({ path: 'nexe/ressources.bin', size: resSize, read: () => b.subarray(resStart, resStart + resSize) }); }
  }
  const entry = text.match(/path\.resolve\(path\.dirname\(process\.execPath\),\s*("(?:[^"\\]|\\.)*")\)/)?.[1], node = nodeVersionOf(b);
  const info = {
    format: 'exécutable nexe (Node.js et ressources)', generation: gen, ...(node ? { node } : {}), ...(entry ? { point_d_entree: JSON.parse(entry) } : {}),
    code_de_lancement: { position: hex(codeStart), octets: codeSize }, ressources: { position: hex(resStart), octets: resSize, fichiers: listed.length },
    liste: listOf(listed),
  };
  return { kind: 'nexe', info: { ...info, anomalies }, files, anomalies };
}

// ───── Ressources PE (aides) ─────
const res = (b: Buffer, r: { off: number; size: number }) => (r.off >= 0 && r.off + r.size <= b.length ? b.subarray(r.off, r.off + r.size) : null);
const rcdata = (pe: Pe) => pe.resources.filter((r) => r.type === 'RCDATA');

// ───── AutoHotkey compilé (Ahk2Exe) ─────
const AHK_CALLS = ['Run', 'RunWait', 'UrlDownloadToFile', 'Download', 'FileInstall', 'RegWrite', 'RegDelete', 'DllCall', 'ComObjCreate', 'ComObject', 'Send', 'SendInput', 'FileDelete', 'FileAppend', 'FileCopy', 'Process', 'ProcessClose', 'Shutdown', 'WinHttpRequest', 'Clipboard', 'A_Clipboard'];
export function ahkScript(b: Buffer, pe: Pe): Packed | null {
  const rd = rcdata(pe), named = rd.find((r) => r.name === '>AUTOHOTKEY SCRIPT<' || r.name === '>AHK WITH ICON<');
  const cand = named ?? rd.find((r) => r.name === '#1' && /^(\ufeff)?; <COMPILER: v/.test(res(b, r)?.toString('utf8', 0, 64) ?? ''));
  const d = cand && res(b, cand);
  if (!cand || !d) return null;
  const text = d.toString('utf8').replace(/^\ufeff/, ''), compiler = text.match(/^; <COMPILER: v([\d.]+)>/)?.[1];
  // Génération : directive #Requires du script, sinon version de l'exécutable de base (l'AutoHotkey qui porte le script)
  const req = text.match(/^\s*#Requires\s+AutoHotkey\s+v?(\d+(?:\.\d+)*)/im)?.[1], ver = peVersion(b, pe), base = /^AutoHotkey/i.test(ver.FileDescription ?? ver.ProductName ?? '') ? (ver.FileVersion ?? ver.ProductVersion) : undefined;
  const files: PackedFile[] = [{ path: 'script.ahk', size: d.length, read: () => d }];
  const others = rd.filter((r) => r !== cand && !/^#\d+$/.test(r.name));
  for (const r of others) { const x = res(b, r); if (x) files.push({ path: `fichiers/${safe(r.name)}`, size: x.length, method: 'FileInstall ou AddResource', read: () => x }); }
  const calls = Object.fromEntries(AHK_CALLS.map((k) => [k, (text.match(new RegExp(`(^|[\\s,(])${k}\\b`, 'gm')) ?? []).length]).filter(([, n]) => n));
  const urls = [...new Set(text.match(/https?:\/\/[^\s"'`<>)]+/g) ?? [])];
  const info = {
    format: 'script AutoHotkey compilé (Ahk2Exe)', ressource: cand.name, ...(compiler ? { compilateur: `Ahk2Exe lancé sous AutoHotkey v${compiler}` } : {}),
    // Sans directive ni base reconnue : la syntaxe de commande « Nom, arg, … » n'existe qu'en v1 (indice, dit comme tel)
    generation: req ? `AutoHotkey v${req} (directive #Requires)` : base ? `AutoHotkey v${base.split('.')[0]} (version de l’exécutable de base ${base})` : (text.match(/^\s*[A-Z][A-Za-z]+,\s*\S/gm)?.length ?? 0) >= 3 ? 'probablement AutoHotkey v1 (syntaxe de commande « Nom, arguments »)' : 'inconnue', ...(base ? { base } : {}),
    lignes: text.split(/\r?\n/).length, directives: [...new Set(text.match(/^\s*#\w+/gm)?.map((x) => x.trim()) ?? [])].slice(0, 40), commandes_notables: calls, ...(urls.length ? { adresses: urls.slice(0, 50) } : {}),
    fichiers_joints: others.map((r) => ({ nom: r.name, taille: r.size })), debut_du_script: text.slice(0, 400),
  };
  return { kind: 'AutoHotkey', info: { ...info, anomalies: [] }, files, anomalies: [] };
}

// ───── Installeur WiX Burn ─────
const BURN_MAGIC = 0x00f14300;
/** En-tête .wixburn (wix/src/burn/engine/section.cpp) : conteneur d'interface juste après le moteur, conteneurs attachés
 *  après le moteur signé ; manifeste « 0 » du conteneur d'interface lu par openCab. */
export function burnBundle(b: Buffer, pe: Pe, openCab?: (d: Buffer) => { path: string; size?: number; read: () => Buffer }[] | null): Packed | null {
  const sec = pe.sections.find((s) => s.name === '.wixburn');
  if (!sec || sec.raw + 48 > b.length) return null;
  const d = b.subarray(sec.raw, sec.raw + sec.rsize);
  if (d.length < 48 || d.readUInt32LE(0) !== BURN_MAGIC) return null;
  const anomalies: string[] = [], version = d.readUInt32LE(4), guid = d.toString('hex', 8, 24), stub = d.readUInt32LE(24), sigOff = d.readUInt32LE(32), sigSize = d.readUInt32LE(36), fmt = d.readUInt32LE(40), n = d.readUInt32LE(44);
  if (n > (d.length - 48) / 4) { anomalies.push(`${n} conteneurs déclarés pour une section de ${d.length} octets`); return null; }
  const sizes = Array.from({ length: n }, (_, k) => d.readUInt32LE(48 + 4 * k)), engine = sigOff ? sigOff + sigSize : stub + (sizes[0] ?? 0);
  const containers = sizes.map((size, k) => { let off = k === 0 ? stub : engine; for (let j = 1; j < k; j++) off += sizes[j]; return { index: k, off, size, present: off + size <= b.length }; });
  const files: PackedFile[] = [], opened = new Set<number>();
  for (const c of containers) if (!c.present) anomalies.push(`conteneur ${c.index} absent de ce fichier : moteur seul (copie du cache de paquets, ou conteneur détaché fourni à part)`);
  const g = (h: string) => `${h.slice(6, 8)}${h.slice(4, 6)}${h.slice(2, 4)}${h.slice(0, 2)}-${h.slice(10, 12)}${h.slice(8, 10)}-${h.slice(14, 16)}${h.slice(12, 14)}-${h.slice(16, 20)}-${h.slice(20)}`.toUpperCase();
  const info: any = { format: 'installeur WiX Burn (bundle)', version_section: version, bundle: `{${g(guid)}}`, moteur: { taille_stub: stub, taille: engine, signature_originale: sigOff ? { decalage: hex(sigOff), taille: sigSize } : 'aucune' }, conteneurs: containers.map((c) => ({ index: c.index, role: c.index === 0 ? 'interface (UX) et manifeste' : 'paquets attachés', decalage: hex(c.off), taille: c.size, present: c.present })) };
  // Manifeste : fichier « 0 » du conteneur d'interface
  const ux = containers[0];
  if (ux?.present && openCab) {
    try {
      const ents = openCab(b.subarray(ux.off, ux.off + ux.size)), m = ents?.find((e) => e.path === '0');
      if (m) {
        const md = m.read();
        files.push({ path: 'manifeste-burn.xml', size: md.length, read: () => md });
        Object.assign(info, burnManifest(md));
        // Contenu des conteneurs sous les vrais noms : SourcePath (nom dans le cabinet) → FilePath (nom installé)
        const names = new Map<string, string>();
        try { for (const n of walkXml(parseXml(md.toString('utf8').replace(/^﻿/, '')))) if (n.name === 'Payload' && n.attrs.SourcePath) names.set(n.attrs.SourcePath, n.attrs.FilePath ?? n.attrs.SourcePath); } catch { /* manifeste déjà signalé */ }
        let unnamed = 0;
        for (const c of containers) {
          if (!c.present) continue;
          let ents: { path: string; size?: number; read: () => Buffer }[] | null = null;
          try { ents = openCab(b.subarray(c.off, c.off + c.size)); } catch (e: any) { anomalies.push(`conteneur ${c.index} illisible : ${e.message}`); continue; }
          if (ents) opened.add(c.index);
          for (const e of ents ?? []) {
            if (c.index === 0 && e.path === '0') continue;
            const real = names.get(e.path);
            if (!real) unnamed++;
            let cache: Buffer | undefined;
            const read = () => (cache ??= e.read());
            files.push({ path: `${c.index === 0 ? 'interface' : 'charges'}/${safe(real ?? e.path)}`, size: e.size ?? read().length, method: real ? `cabinet ${c.index} : ${e.path}` : `cabinet ${c.index}`, read });
          }
        }
        if (unnamed) anomalies.push(`${unnamed} fichier(s) de conteneur absents du manifeste : gardés sous leur nom de cabinet`);
      } else anomalies.push('manifeste « 0 » absent du conteneur d’interface');
    } catch (e: any) { anomalies.push(`conteneur d’interface illisible : ${e.message}`); }
  }
  // Conteneur brut seulement quand son contenu n'a pas été énuméré (pas de fichier en double)
  for (const c of containers) if (c.present && !opened.has(c.index)) files.unshift({ path: c.index === 0 ? 'conteneurs/0-interface.cab' : `conteneurs/${c.index}.cab`, size: c.size, method: fmt === 1 ? 'cabinet' : `format ${fmt}`, read: () => b.subarray(c.off, c.off + c.size) });
  return { kind: 'WiX Burn', info: { ...info, anomalies }, files, anomalies };
}
/** Manifeste Burn : enregistrement (nom, version, éditeur), chaîne de paquets (type, identifiant, arguments, conditions),
 *  charges utiles (chemin, taille, empreinte, conteneur, adresse de téléchargement). */
export function burnManifest(x: Buffer): any {
  const root = parseXml(x.toString('utf8').replace(/^\ufeff/, '')), all = [...walkXml(root)], a = (n: XNode | undefined, k: string) => n?.attrs[k];
  const reg = all.find((n) => n.name === 'Registration'), arp = all.find((n) => n.name === 'Arp');
  const pk = all.filter((n) => /^(Msi|Exe|Msu|Msp|Bundle)Package$/.test(n.name));
  const pay = all.filter((n) => n.name === 'Payload');
  return {
    enregistrement: reg ? { id: a(reg, 'Id') ?? a(reg, 'Code'), version: a(reg, 'Version'), executable: a(reg, 'ExecutableName'), par_machine: a(reg, 'PerMachine'), ...(arp ? { nom: a(arp, 'DisplayName'), editeur: a(arp, 'Publisher'), aide: a(arp, 'HelpLink'), mise_a_jour: a(arp, 'UpdateLink') } : {}) } : null,
    paquets: pk.map((p) => ({ type: p.name.replace(/Package$/, ''), id: a(p, 'Id'), ...(a(p, 'Version') ? { version: a(p, 'Version') } : {}), ...(a(p, 'ProductCode') ? { produit: a(p, 'ProductCode') } : {}), ...(a(p, 'InstallArguments') ? { arguments: a(p, 'InstallArguments') } : {}), ...(a(p, 'UninstallArguments') ? { arguments_desinstallation: a(p, 'UninstallArguments') } : {}), ...(a(p, 'DetectCondition') ? { detection: a(p, 'DetectCondition') } : {}), ...(a(p, 'InstallCondition') ? { condition: a(p, 'InstallCondition') } : {}), vital: a(p, 'Vital'), permanent: a(p, 'Permanent') })),
    charges: listOf(pay.map((p) => ({ id: a(p, 'Id'), fichier: a(p, 'FilePath'), taille: Number(a(p, 'FileSize') ?? 0), empreinte: a(p, 'Hash') ?? a(p, 'CertificateRootThumbprint'), conteneur: a(p, 'Container'), emballage: a(p, 'Packaging'), ...(a(p, 'DownloadUrl') ? { telechargement: a(p, 'DownloadUrl') } : {}) }))),
    variables: all.filter((n) => n.name === 'Variable').length,
  };
}

// ───── Delphi : formulaires DFM (TPF0) et unités (PACKAGEINFO) ─────
/** Formulaire Delphi binaire (TPF0) → texte, comme ObjectBinaryToText ; gestionnaires d'événements relevés. */
export function dfmText(d: Buffer): { text: string; components: number; events: { composant: string; evenement: string; methode: string }[] } {
  let p = 4;
  const out: string[] = [], events: { composant: string; evenement: string; methode: string }[] = [];
  let components = 0;
  const u8 = () => { if (p >= d.length) throw new Error('DFM tronqué'); return d[p++]; };
  const short = () => { const n = u8(); if (p + n > d.length) throw new Error('DFM tronqué'); const s = d.toString('latin1', p, p + n); p += n; return s; };
  const quote = (s: string) => { if (!s) return "''"; let r = '', inq = false; for (const ch of s) { const c = ch.codePointAt(0)!; if (c >= 32 && c !== 39 && c < 127) { if (!inq) { r += "'"; inq = true; } r += ch; } else if (c === 39) { if (!inq) { r += "'"; inq = true; } r += "''"; } else { if (inq) { r += "'"; inq = false; } r += `#${c}`; } } return inq ? r + "'" : r; };
  const value = (ind: string, comp: string, prop: string): string => {
    const t = u8();
    switch (t) {
      case 0: return '';
      case 1: { const l: string[] = []; while (d[p] !== 0) l.push(value(ind + '  ', comp, prop)); p++; return `(\n${l.map((x) => `${ind}  ${x}`).join('\n')})`; }
      case 2: return String(d.readInt8(p++));
      case 3: { const v = d.readInt16LE(p); p += 2; return String(v); }
      case 4: { const v = d.readInt32LE(p); p += 4; return String(v); }
      case 5: { const m = d.readBigUInt64LE(p), e = d.readUInt16LE(p + 8); p += 10; const sign = e & 0x8000 ? -1 : 1, ex = (e & 0x7fff) - 16383; return String(sign * Number(m) * 2 ** (ex - 63)); }
      case 6: return quote(short());
      case 7: { const s = short(); if (/^On[A-Z]/.test(prop)) events.push({ composant: comp, evenement: prop, methode: s }); return s; }
      case 8: return 'False';
      case 9: return 'True';
      case 10: { const n = d.readUInt32LE(p); p += 4; const h = d.toString('hex', p, p + n).toUpperCase(); p += n; return `{\n${(h.match(/.{1,64}/g) ?? ['']).map((x) => `${ind}  ${x}`).join('\n')}}`; }
      case 11: { const l: string[] = []; for (let s = short(); s; s = short()) l.push(s); return `[${l.join(', ')}]`; }
      case 12: { const n = d.readUInt32LE(p); p += 4; const s = d.toString('latin1', p, p + n); p += n; return quote(s); }
      case 13: return 'nil';
      case 14: { const items: string[] = []; while (d[p] !== 0) { let idx = ''; if (d[p] >= 2 && d[p] <= 4) idx = ` [${value(ind, comp, prop)}]`; if (d[p] === 1) p++; const props: string[] = []; while (d[p] !== 0) { const k = short(); props.push(`${ind}    ${k} = ${value(ind + '    ', comp, k)}`); } p++; items.push(`${ind}  item${idx}\n${props.join('\n')}\n${ind}  end`); } p++; return `<${items.length ? '\n' + items.join('\n') : ''}>`; }
      case 15: { const v = d.readFloatLE(p); p += 4; return String(v); }
      case 16: { const v = d.readBigInt64LE(p); p += 8; return (Number(v) / 10000).toString(); }
      case 17: { const v = d.readDoubleLE(p); p += 8; return String(v); }
      case 18: { const n = d.readUInt32LE(p); p += 4; const s = d.toString('utf16le', p, p + n * 2); p += n * 2; return quote(s); }
      case 19: { const v = d.readBigInt64LE(p); p += 8; return v.toString(); }
      case 20: { const n = d.readUInt32LE(p); p += 4; const s = d.toString('utf8', p, p + n); p += n; return quote(s); }
      case 21: { const v = d.readDoubleLE(p); p += 8; return String(v); }
      default: throw new Error(`type de valeur DFM ${t} inconnu à ${hex(p - 1)}`);
    }
  };
  const component = (ind: string, depth: number): void => {
    if (depth > 64) throw new Error('DFM trop imbriqué');
    let flags = 0;
    if ((d[p] & 0xf0) === 0xf0) { flags = u8() & 0x0f; if (flags & 2) value(ind, '', ''); }
    const cls = short(), name = short();
    components++;
    out.push(`${ind}${flags & 1 ? 'inherited' : flags & 4 ? 'inline' : 'object'} ${name ? `${name}: ` : ''}${cls}`);
    while (d[p] !== 0) { const k = short(); out.push(`${ind}  ${k} = ${value(ind + '  ', name || cls, k)}`); }
    p++;
    while (d[p] !== 0) component(ind + '  ', depth + 1);
    p++;
    out.push(`${ind}end`);
  };
  component('', 0);
  return { text: out.join('\n') + '\n', components, events };
}
/** PACKAGEINFO : unités requises et contenues (noms terminés par NUL). */
function packageInfo(d: Buffer): { requiert: string[]; unites: string[] } | null {
  try {
    let p = 4;
    const req = d.readInt32LE(p); p += 4;
    const z = () => { const e = d.indexOf(0, p); if (e < 0) throw new Error('fin'); const s = d.toString('latin1', p, e); p = e + 1; return s; };
    const requiert: string[] = [];
    for (let k = 0; k < Math.min(req, 4096); k++) { p++; requiert.push(z()); }
    const n = d.readInt32LE(p); p += 4;
    const unites: string[] = [];
    for (let k = 0; k < Math.min(n, 65536) && p < d.length; k++) { p += 2; unites.push(z()); }
    return { requiert, unites };
  } catch { return null; }
}
export function delphi(b: Buffer, pe: Pe): Packed | null {
  const rd = rcdata(pe), forms = rd.filter((r) => res(b, r)?.toString('latin1', 0, 4) === 'TPF0'), pinfo = rd.find((r) => r.name === 'PACKAGEINFO'), dvclal = rd.some((r) => r.name === 'DVCLAL');
  if (!forms.length && !pinfo) return null;
  const anomalies: string[] = [], files: PackedFile[] = [], list: any[] = [];
  for (const r of forms) {
    const d = res(b, r)!;
    try { const t = dfmText(d); files.push({ path: `formulaires/${safe(r.name)}.dfm`, size: Buffer.byteLength(t.text), method: 'DFM binaire → texte', read: () => Buffer.from(t.text, 'latin1') }); list.push({ ressource: r.name, classe: t.text.split('\n')[0].replace(/^\w+ /, ''), composants: t.components, evenements: t.events.length, gestionnaires: t.events.slice(0, 60) }); }
    catch (e: any) { anomalies.push(`formulaire ${r.name} : ${e.message}`); files.push({ path: `formulaires/${safe(r.name)}.dfm.bin`, size: d.length, read: () => d }); }
  }
  const pk = pinfo ? packageInfo(res(b, pinfo) ?? Buffer.alloc(0)) : null;
  if (pinfo && !pk) anomalies.push('PACKAGEINFO illisible');
  const info = { format: 'programme Delphi / C++Builder', formulaires: list, ...(pk ? { unites: pk.unites.length, liste_unites: listOf(pk.unites), paquets_requis: pk.requiert } : {}), ...(dvclal ? { dvclal: 'présent (licence VCL)' } : {}) };
  return { kind: 'Delphi', info: { ...info, anomalies }, files, anomalies };
}

// ───── Ressources .NET (.resources, ResourceReader) ─────
const RES_TYPES: Record<number, string> = { 0: 'null', 1: 'chaîne', 2: 'booléen', 3: 'caractère', 4: 'octet', 5: 'octet signé', 6: 'entier 16 bits', 7: 'entier 16 bits non signé', 8: 'entier 32 bits', 9: 'entier 32 bits non signé', 10: 'entier 64 bits', 11: 'entier 64 bits non signé', 12: 'réel simple', 13: 'réel double', 14: 'décimal', 15: 'date', 16: 'durée', 0x20: 'tableau d’octets', 0x21: 'flux' };
/** Fichier .resources (magie 0xBEEFCACE) : chaque entrée, son type, sa valeur (texte) ou ses octets (tableaux, flux,
 *  objets sérialisés). */
/** Valeur primitive d'un .resources (codes 2 à 16 de ResourceTypeCode), rendue lisible. */
function resValue(tc: number, x: Buffer): string {
  switch (tc) {
    case 2: return String(!!x[0]);
    case 3: return JSON.stringify(String.fromCharCode(x.readUInt16LE(0)));
    case 4: return String(x[0]);
    case 5: return String(x.readInt8(0));
    case 6: return String(x.readInt16LE(0));
    case 7: return String(x.readUInt16LE(0));
    case 8: return String(x.readInt32LE(0));
    case 9: return String(x.readUInt32LE(0));
    case 10: return x.readBigInt64LE(0).toString();
    case 11: return x.readBigUInt64LE(0).toString();
    case 12: return String(x.readFloatLE(0));
    case 13: return String(x.readDoubleLE(0));
    case 14: { // System.Decimal : lo, mid, hi (96 bits), puis échelle (bits 16-23) et signe (bit 31)
      const flags = x.readUInt32LE(12), scale = (flags >> 16) & 0xff, mag = (BigInt(x.readUInt32LE(8)) << 64n) | (BigInt(x.readUInt32LE(4)) << 32n) | BigInt(x.readUInt32LE(0));
      const s = mag.toString().padStart(scale + 1, '0'), v = scale ? `${s.slice(0, -scale)}.${s.slice(-scale)}` : s;
      return (flags >>> 31 ? '-' : '') + v;
    }
    case 15: { // DateTime : 62 bits de graduations de 100 ns depuis l'an 1, puis le genre (local, UTC)
      const raw = x.readBigUInt64LE(0), ticks = raw & 0x3fffffffffffffffn, kind = Number(raw >> 62n);
      const ms = Number((ticks - 621355968000000000n) / 10000n), dt = new Date(ms);
      return `${Number.isNaN(dt.getTime()) ? `${ticks} graduations` : dt.toISOString().replace(/\.000Z$/, 'Z').replace(/Z$/, kind === 1 ? 'Z' : '')}${kind === 2 ? ' (heure locale)' : kind === 0 ? ' (genre non précisé)' : ''}`;
    }
    case 16: { const t = x.readBigInt64LE(0); return `${Number(t) / 1e7} s`; } // TimeSpan : graduations de 100 ns
    default: return x.toString('hex');
  }
}
export function dotnetResources(d: Buffer): { entries: { name: string; type: string; size: number; value?: string; read?: () => Buffer }[]; anomalies: string[] } | null {
  if (d.length < 12 || d.readUInt32LE(0) !== 0xbeefcace) return null;
  const anomalies: string[] = [];
  let p = 8 + d.readUInt32LE(8) + 4;
  const v = d.readUInt32LE(p); p += 4;
  if (v !== 1 && v !== 2) { anomalies.push(`version de RuntimeResourceSet ${v} inconnue`); return { entries: [], anomalies }; }
  const n = d.readInt32LE(p), nt = d.readInt32LE(p + 4); p += 8;
  if (n < 0 || n > 1_000_000 || nt < 0 || nt > 100_000) return null;
  const types: string[] = [];
  for (let k = 0; k < nt; k++) { let s: string; [s, p] = netString(d, p); types.push(s); }
  while (p % 8 && d.toString('latin1', p, p + 1) === 'P') p++;
  while (p % 8) p++;
  p += 4 * n; // empreintes des noms
  const pos = Array.from({ length: n }, (_, k) => d.readInt32LE(p + 4 * k)); p += 4 * n;
  const dataStart = d.readInt32LE(p); p += 4;
  const names = p, entries: { name: string; type: string; size: number; value?: string; read?: () => Buffer }[] = [];
  // Noms et décalages d'abord : la taille d'une valeur sans longueur (objet sérialisé) va jusqu'à la valeur suivante
  const heads: { name: string; off: number }[] = [];
  for (let k = 0; k < n; k++) {
    try {
      let q = names + pos[k], len = 0, shift = 0;
      for (;;) { const x = d[q++]; len |= (x & 0x7f) << shift; if (!(x & 0x80)) break; shift += 7; }
      heads.push({ name: d.toString('utf16le', q, q + len), off: d.readInt32LE(q + len) });
    } catch { anomalies.push(`nom de l’entrée ${k} illisible`); }
  }
  const ends = [...new Set(heads.map((h) => dataStart + h.off))].sort((a, c) => a - c);
  for (const [k, h] of heads.entries()) {
    try {
      const name = h.name;
      let r = dataStart + h.off, tc = 0, shift = 0;
      for (;;) { const x = d[r++]; tc |= (x & 0x7f) << shift; if (!(x & 0x80)) break; shift += 7; }
      const type = v === 1 ? types[tc] ?? `type ${tc}` : RES_TYPES[tc] ?? (tc >= 0x40 ? types[tc - 0x40] ?? `type utilisateur ${tc}` : `code ${tc}`);
      if (v === 2 && tc === 1) { const [s] = netString(d, r); entries.push({ name, type, size: Buffer.byteLength(s), value: s.slice(0, 300), read: () => Buffer.from(s, 'utf8') }); }
      else if (v === 2 && (tc === 0x20 || tc === 0x21)) {
        const m = d.readInt32LE(r), at = r + 4, avail = Math.max(0, Math.min(m, d.length - at));
        if (m < 0 || at + m > d.length) anomalies.push(`entrée « ${name} » : ${m} octets annoncés, ${avail} présents`);
        entries.push({ name, type, size: avail, read: () => d.subarray(at, at + avail) });
      }
      else if (v === 2 && tc >= 2 && tc <= 16) { const sz = [0, 0, 1, 2, 1, 1, 2, 2, 4, 4, 8, 8, 4, 8, 16, 8, 8][tc]; const x = d.subarray(r, r + sz); entries.push({ name, type, size: sz, value: resValue(tc, x) }); }
      else { const start = dataStart + h.off, end = ends.find((x) => x > start) ?? d.length, at = r; entries.push({ name, type, size: end - at, read: () => d.subarray(at, end) }); }
    } catch { anomalies.push(`entrée ${k} (« ${h.name} ») illisible`); }
  }
  return { entries, anomalies };
}

// ───── Document OneNote : fichiers enfouis (FileDataStoreObject, [MS-ONESTORE]) ─────
const ONE_FILE = Buffer.from('e716e3bd65261145a4c48d4d0b7a9eac', 'hex'), ONE_FOOT = Buffer.from('22a7fb71790f0b4abb13899256426b24', 'hex');
export const isOneNote = (b: Uint8Array) => b.length > 16 && Buffer.from(b.buffer, b.byteOffset, 16).toString('hex') === 'e4525c7b8cd8a74daeb15378d02996d3';
export function oneNote(b: Buffer, identifyType: (d: Buffer) => { type: string; desc: string }): Packed {
  const files: PackedFile[] = [], anomalies: string[] = [], list: any[] = [];
  let k = 0;
  for (let i = b.indexOf(ONE_FILE); i >= 0; i = b.indexOf(ONE_FILE, i + 16)) {
    if (i + 36 > b.length) { anomalies.push(`objet de fichier tronqué à ${hex(i)}`); break; }
    const len = Number(b.readBigUInt64LE(i + 16)), at = i + 36;
    if (at + len > b.length) { anomalies.push(`fichier ${k} (${len} octets à ${hex(at)}) au-delà de la fin du document : non listé`); continue; }
    // Bourrage : la structure entière (en-tête de 36 octets, données, bourrage, GUID de fin) fait un multiple de 8 octets
    const foot = at + len + ((8 - ((36 + len) % 8)) % 8), ok = b.subarray(foot, foot + 16).equals(ONE_FOOT);
    if (!ok) anomalies.push(`fichier ${k} : marqueur de fin absent à ${hex(foot)}`);
    const d = b.subarray(at, at + len), id = identifyType(d), ext = /^(data|text|unknown)$/.test(id.type) ? 'bin' : id.type;
    files.push({ path: `fichiers/${k}.${ext}`, size: len, method: id.desc, read: () => d });
    list.push({ n: k, decalage: hex(at), taille: len, format: id.desc });
    k++;
  }
  return { kind: 'OneNote', info: { format: 'document OneNote (section .one)', fichiers_enfouis: list.length, liste: list, remarque: list.length ? 'noms d’origine non relus (propriétés de la page) : chaque fichier est nommé par son rang et son format' : 'aucun fichier enfoui', anomalies }, files, anomalies };
}

// ───── PS2EXE (script PowerShell enveloppé dans un exécutable .NET) ─────
/** Ce que l'exécutable dit des options de PS2EXE : sous-système, manifeste, informations de version. */
export interface Ps2exeHints { gui?: boolean; admin?: boolean; version?: Record<string, string> }
// Chaînes du modèle C# de PS2EXE (MScholtes/PS2EXE, Module/ps2exe.ps1) qui entourent les fichiers embarqués
const PS2EXE_TEMPLATE = /^(\.\\\\?|Error creating '|'\r?\n)$/;
/** Reconnu par ses classes : ModuleNameSpace.MainApp (MScholtes) ou ik.PowerShell.PS2EXEHost (Ingo Karstein). Script :
 *  ressource nommée comme le fichier d'entrée (versions récentes) ou longue chaîne Base64 du tas #US (version d'origine). */
export function ps2exe(types: string[], resources: { name: string; read?: () => Buffer }[], userStrings: string[], hints: Ps2exeHints = {}): Packed | null {
  const modern = types.some((t) => /^ModuleNameSpace\./.test(t)) && types.some((t) => /\.MainApp$/.test(t)), legacy = types.some((t) => /^ik\.PowerShell\./.test(t)) && types.some((t) => /PS2EXEHost/.test(t));
  if (!modern && !legacy) return null;
  const files: PackedFile[] = [], anomalies: string[] = [];
  const readable = resources.filter((r) => r.read);
  // Le script est la ressource nommée comme le fichier d'entrée : .ps1 d'ordinaire, sinon la première ressource textuelle
  let scripts = readable.filter((r) => /\.ps1$/i.test(r.name)), guessed = false;
  if (!scripts.length && readable.length) {
    const text = readable.filter((r) => { const d = r.read!(); return d.length > 0 && printable(d.toString('utf8', 0, Math.min(d.length, 2048)).replace(/^﻿/, '')); });
    if (text.length) { scripts = [text[0]]; guessed = true; anomalies.push(`aucune ressource .ps1 : script supposé être « ${text[0].name} » (première ressource textuelle)`); }
  }
  for (const r of scripts) { const d = r.read!(); files.push({ path: `script/${safe(r.name)}`, size: d.length, method: guessed ? 'ressource supposée être le script' : undefined, read: () => d }); }
  if (!scripts.length) {
    const b64 = userStrings.filter((s) => s.length > 64 && /^[A-Za-z0-9+/=\s]+$/.test(s)).sort((a, c) => c.length - a.length)[0];
    if (b64) { const d = Buffer.from(b64.replace(/\s/g, ''), 'base64'); files.push({ path: 'script/script.ps1', size: d.length, method: 'Base64 (version d’origine de PS2EXE)', read: () => d }); }
    else anomalies.push('script introuvable : ni ressource de script ni chaîne Base64');
  }
  // Fichiers embarqués (-embedFiles) : le chemin de dépôt est la chaîne qui précède le nom de la ressource dans le code
  const others = readable.filter((r) => !scripts.includes(r)), embedded: { ressource: string; taille: number; depot?: string }[] = [];
  for (const r of others) {
    const d = r.read!();
    files.push({ path: `fichiers/${safe(r.name)}`, size: d.length, method: 'fichier embarqué (-embedFiles)', read: () => d });
    const at = userStrings.indexOf(r.name);
    let depot: string | undefined;
    for (let i = at - 1; at > 0 && i >= 0 && i >= at - 4; i--) if (!PS2EXE_TEMPLATE.test(userStrings[i])) { depot = userStrings[i]; break; }
    embedded.push({ ressource: r.name, taille: d.length, ...(depot && /[\\/%]/.test(depot) ? { depot } : {}) });
  }
  const scriptFiles = files.filter((f) => f.path.startsWith('script/'));
  const first = scriptFiles.length ? scriptFiles[0].read().toString('utf8').replace(/^﻿/, '') : '';
  const v = hints.version ?? {};
  const info = {
    format: 'script PowerShell compilé (PS2EXE)', generation: modern ? 'PS2EXE (MScholtes, ModuleNameSpace.MainApp)' : 'PS2EXE d’origine (Ingo Karstein, ik.PowerShell)',
    scripts: scriptFiles.map((f) => ({ fichier: f.path, taille: f.size })),
    options_visibles: { ...(hints.gui !== undefined ? { sans_console: hints.gui } : {}), ...(hints.admin !== undefined ? { exige_administrateur: hints.admin } : {}) },
    ...(Object.keys(v).length ? { version: Object.fromEntries(['FileDescription', 'ProductName', 'CompanyName', 'LegalCopyright', 'FileVersion', 'ProductVersion'].filter((k) => v[k]).map((k) => [k, v[k]])) } : {}),
    ...(embedded.length ? { fichiers_embarques: embedded, note_depot: 'chemin de dépôt : chaîne qui précède le nom de la ressource dans le code compilé (ordre d’émission du compilateur C#)' } : {}),
    lignes: first ? first.split(/\r?\n/).length : 0, debut_du_script: first.slice(0, 600),
  };
  return { kind: 'PS2EXE', info: { ...info, anomalies }, files, anomalies };
}
