// Formats, conteneurs, micrologiciels, documents, réseau, JavaScript et données.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import type { Tool, Ctx } from '../core/registry.ts';
import { preview } from '../util/files.ts';
import { TARGET, identity } from './def-session.ts';
import type { Target } from '../core/session.ts';
import { isUpx } from '../archive/upx.ts';
import { openArchive, extractTo, scanEmbedded, parseDtb, dtsText, type Archive } from '../archive/archive.ts';
import { identify } from '../formats/identify.ts';
import { entropy, human, sha256 } from '../util/bin.ts';
import { parsePlist, unarchive, plain, parseProto, protoText, parseMsgpack, parseCbor, parseBson, parseBencode } from '../formats/serial.ts';
import { Pdf, Ole, vbaHints } from '../formats/docs.ts';
import { readPcap, flows, stream, http, tlsSessions, quicSessions, ja3, ja4, SUITES, TLS_NAMES } from '../formats/pcap.ts';
import { parseLnk, Hive, parseEvtx, evtxStats, evtxGaps, parseMinidump, parseUsn, parseIps } from '../formats/windows.ts';
import { parseGguf, parseSafetensors, parseOnnx, harSummary, openApiSummary, playwrightTrace, cryptoObject, ikconfig, modinfo, sqliteOpen, safeSql } from '../formats/misc.ts';
import { Uefi, signatureLists } from '../formats/uefi.ts';
import { structured } from '../formats/decode.ts';
import { netmonToPcap, snoopToPcap } from '../formats/datafiles.ts';
import { elfCore, isCore } from '../formats/crash.ts';
import { isMitm, isQlog, mitmFlows, qlogSummary, sazSessions } from '../formats/captures.ts';
import { parseAsn1, asn1Text, certInfo } from '../formats/asn1.ts';
import { analyzeJs, parseJs, print, unbundle, deobfuscate, readSourceMap, original, safeSource, compareJs, walk } from '../web/js.ts';
import { jsRoutes } from '../web/routes.ts';
import { parseXml } from '../util/xml.ts';
import { moduleGraph, functions as jsFunctionList, references as jsReferences, imports as jsImports, exportsOf as jsExports, compareExports, traceSemantics } from '../web/graph.ts';
import { writeNew, writeIfAbsent } from '../util/write.ts';

const PAGE = { offset: t.int('décalage', { def: 0, min: 0 }), limit: t.int('nombre', { def: 100, min: 1, max: 200_000 }) };
const page = (l: any[], a: any) => ({ data: l.slice(a.offset ?? 0, (a.offset ?? 0) + (a.limit ?? 100)), limits: l.length > (a.offset ?? 0) + (a.limit ?? 100) ? [`${l.length} éléments au total (offset/limit)`] : [] });
const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Expression régulière invalide : ${s}`); } };
const wrapErr = <T>(f: () => T): T => { try { return f(); } catch (e: any) { if (e instanceof InputError) throw e; throw new InputError(e.message); } };
const bytes = (x: Target): Buffer => x.data;

/** Volumes suivants d'une archive découpée, cherchés dans le même dossier. */
function volumes(x: Target): Buffer[] {
  if (x.virtual) return [];
  const d = dirname(x.path), n = basename(x.path), out: Buffer[] = [], add = (f: string): boolean => { const p = join(d, f); if (!existsSync(p) || statSync(p).size > 2 ** 31) return false; out.push(readFileSync(p)); return true; };
  let m = n.match(/^(.*\.part)(\d+)(\.rar)$/i);
  if (m) { for (let i = Number(m[2]) + 1; i < 1000; i++) if (!add(`${m[1]}${String(i).padStart(m[2].length, '0')}${m[3]}`)) break; return out; }
  m = n.match(/^(.*\.)rar$/i);
  if (m) { for (let i = 0; i < 1000; i++) if (!add(`${m[1]}${String.fromCharCode(114 + Math.floor(i / 100))}${String(i % 100).padStart(2, '0')}`)) break; return out; }
  m = n.match(/^(.*\.)(\d{3,})$/);
  if (m) for (let i = Number(m[2]) + 1; i < 1000; i++) if (!add(`${m[1]}${String(i).padStart(m[2].length, '0')}`)) break;
  return out;
}
function archive(x: Target, password?: string): Archive {
  return x.slot(`archive${password === undefined ? '' : ':' + password}`, () => wrapErr(() => {
    let a = openArchive(bytes(x), x.ident.type, x.name, { password, volumes: /^(rar|7z)$/.test(x.ident.type) ? volumes(x) : undefined });
    if (!a && x.isNative) { // exécutable auto-extractible : archive en fin de fichier
      const z = bytes(x).lastIndexOf('PK\x05\x06', -1, 'latin1');
      if (z > 0) a = openArchive(bytes(x), 'zip', x.name, { password });
      for (const [sig, ty] of [['7z\xbc\xaf\x27\x1c\0', '7z'], ['Rar!\x1a\x07', 'rar']] as const) { if (a) break; const q = bytes(x).indexOf(Buffer.from(sig, 'latin1')); if (q > 0) { try { a = openArchive(bytes(x).subarray(q), ty, x.name, { password, volumes: volumes(x) }); a?.notes.push(`archive à 0x${q.toString(16)} dans l’exécutable`); } catch { /* signature fortuite */ } } }
    }
    if (!a) { const e = scanEmbedded(bytes(x), 60).find((q) => openable(q.type)); if (e) { a = openArchive(bytes(x).subarray(e.offset), e.type, ''); if (a) a.notes.push(`contenu trouvé à 0x${e.offset.toString(16)} (${e.type})`); } }
    if (!a) throw new InputError(`« ${x.name} » (${x.ident.desc}) n’est pas une archive reconnue. Essayez scan_embedded, ou external (7-Zip, binwalk…).`);
    return a;
  }));
}
const OPEN = new Set('zip gzip bzip2 xz lzma zstd lz4 lz4legacy zlib lzip lzop lzfse compress szdd kwaj 7z rar lha arj arc xar pbzx aar warc cab ar cpio tar rpm iso wim chm nsis squashfs cramfs romfs jffs2 ubi ubifs yaffs minix ufs lvm2 btrfsstream uzip partclone minifs ext fat ntfs erofs hfsplus apfs dmg apm sparseimage gpt mbr qcow2 vdi vmdk vhd vhdx ewf im4p img4 ota super vendorboot dtbo bootimg sparse ab unityfs pak wad vpk wxapkg nds pfs0 xci exfat xfs f2fs vdex dfuse ifd optionrom img3 amicap gbl zoo bnk fsb bsa ncch ncsd snappy asar uimage dtb trx uefi uefifv uefivol xalz upx pck'.split(' '));
const openable = (ty: string) => OPEN.has(ty) || ty.startsWith('fw-');
const text = (x: Target) => x.data.toString('utf8').replace(/^\ufeff/, '');
const json = (x: Target): any => wrapErr(() => JSON.parse(text(x)));

/** Écrit une copie temporaire d'un contenu pour un moteur qui exige un fichier, puis la supprime. */
function withTemp<T>(x: Target, name: string, f: (p: string) => T): T { if (!x.virtual && existsSync(x.path)) return f(x.path); const d = mkdtempSync(join(tmpdir(), 'revelix-')); try { const p = join(d, name); writeFileSync(p, x.data); return f(p); } finally { rmSync(d, { recursive: true, force: true }); } }

/** Formats que l'extraction récursive n'ouvre pas : documents, paquets d'application, objets. */
const CLOSED = new Set(['pdf', 'ole', 'doc', 'xls', 'ppt', 'docx', 'xlsx', 'pptx', 'ooxml', 'odf', 'epub', 'jar', 'war', 'apk', 'aab', 'ipa', 'whl', 'nupkg', 'vsix', 'xpi', 'crx', 'pt', 'npz', 'pwtrace', 'saz', 'sigrok', 'bom', 'harmony', 'coff']);
/** Extraction récursive d'un micrologiciel ou d'une archive. */
function extractAll(b: Buffer, type: string, name: string, dir: string, depth: number, c: Ctx, log: any[], max: number, seen: Set<string>, o: { password?: string; volumes?: Buffer[] } = {}): void {
  if (depth > 8 || log.length > max || c.signal.aborted) return;
  const h = sha256(b);
  if (seen.has(h)) return;
  seen.add(h);
  let a: Archive | null = null;
  try { a = openArchive(b, type, name, o); } catch (e: any) { log.push({ niveau: depth, nom: name, type, erreur: e.message }); }
  if (!a || !a.entries.length) { carve(b, type, name, dir, depth, c, log, max, seen, o); return; }
  const out = join(dir, '_' + (name.split(/[\\/]/).pop() || type).replace(/[^\w.-]/g, '_').slice(0, 60));
  if (existsSync(out)) return;
  const r = extractTo(a, out, { maxFiles: 60_000, maxBytes: 3 * 2 ** 30 });
  log.push({ niveau: depth, nom: name, type: a.type, fichiers: r.files, octets: r.bytes, ...(a.notes.length ? { notes: a.notes.slice(0, 3).join(' ; ') } : {}), erreurs: r.errors.slice(0, 3).join(' ; ') });
  c.progress(log.length, log.length + 1, name);
  // Archives découpées en volumes à l'intérieur de l'archive
  const parts = new Map<string, { n: number; e: Archive['entries'][number] }[]>(), later = new Set<string>();
  for (const e of a.entries) { const m = e.dir || e.link !== undefined ? null : e.path.match(/^(.*\.)(\d{3})$/) ?? e.path.match(/^(.*\.part)(\d+)\.rar$/i); if (m) parts.set(m[1], [...(parts.get(m[1]) ?? []), { n: Number(m[2]), e }]); }
  for (const [stem, l] of parts) {
    if (l.length < 2) continue;
    l.sort((x, y) => x.n - y.n);
    try { const bufs = l.map((x) => x.e.read()), rar = /\.part$/i.test(stem), d = rar ? bufs[0] : Buffer.concat(bufs), n = stem.replace(/\.(part)?$/i, ''); for (const x of l) later.add(x.e.path); extractAll(d, identify(d, n).type, n || name, out, depth + 1, c, log, max, seen, { ...o, volumes: rar ? bufs.slice(1) : undefined }); } catch { /* volume illisible */ }
  }
  for (const e of a.entries) {
    if (e.dir || e.link !== undefined || later.has(e.path) || e.size > 512 << 20) continue;
    let d: Buffer;
    try { d = e.read(); } catch { continue; }
    if (d.length < 64) continue;
    const id = identify(d, e.path);
    if (CLOSED.has(id.type) || ['image', 'audio', 'video', 'font', 'text', 'script', 'web', 'document'].includes(id.category)) continue;
    if (id.type === 'elf' || id.type === 'pe') { if (isPacked(d)) extractAll(d, id.type, e.path, out, depth + 1, c, log, max, seen, o); else if (isKernel(d)) carve(d, id.type, e.path, out, depth + 1, c, log, max, seen, o); }
    else if (openable(id.type) || ['archive', 'filesystem', 'firmware'].includes(id.category)) extractAll(d, id.type, e.path, out, depth + 1, c, log, max, seen, o);
    else if (id.type === 'data' && d.length > 20_000 && a.entries.length < 60) carve(d, id.type, e.path, out, depth + 1, c, log, max, seen, o);
  }
}
/** Exécutable paqueté ou installeur : son contenu mérite d'être sorti. */
const isPacked = (b: Buffer): boolean => isUpx(b) || b.indexOf('NullsoftInst', 0, 'latin1') > 0;
/** Noyau Linux non compressé : initramfs et modules y sont inclus. */
const isKernel = (b: Buffer): boolean => b.length > 1 << 20 && b.indexOf('Linux version ', 0, 'latin1') > 0;
function carve(b: Buffer, type: string, name: string, dir: string, depth: number, c: Ctx, log: any[], max: number, seen: Set<string>, o: { password?: string } = {}): void {
  const inner = type === 'elf' || type === 'pe' || type === 'macho';
  let end = 0;
  for (const e of scanEmbedded(b, 400, inner)) {
    if (log.length > max || c.signal.aborted) return;
    if (inner && (e.offset === 0 || ['elf', 'pe', 'png', 'jpeg', 'gif', 'zlib', 'pem'].includes(e.type))) continue;
    if (e.offset < end || (e.offset === 0 && e.size === b.length && e.type === type)) continue;
    const s = b.subarray(e.offset, e.size ? e.offset + e.size : undefined);
    if (openable(e.type) || e.type.startsWith('fw-')) { const n0 = log.length; extractAll(s, e.type, `${e.offset.toString(16)}.${e.type}`, dir, depth + 1, c, log, max, seen, o); if (log.length > n0 && !log[n0].erreur && e.size) end = e.offset + e.size; }
    else if (['elf', 'pe', 'pdf', 'sqlite', 'dex', 'wasm', 'macho', 'pem'].includes(e.type)) { mkdirSync(dir, { recursive: true }); const f = join(dir, `${e.offset.toString(16)}.${e.type}`); if (writeIfAbsent(f, s.subarray(0, Math.min(s.length, 64 << 20)))) { log.push({ niveau: depth, nom: f.split(/[\\/]/).pop(), type: e.type, position: '0x' + e.offset.toString(16), octets: e.size ?? s.length }); } if (e.size) end = e.offset + e.size; }
  }
  void name;
}

export const formatTools: Tool[] = [
  {
    name: 'unpack', group: 'format', title: 'Archives et conteneurs', core: true, desc: 'ZIP, 7z, RAR, TAR, LHA, ARJ, XAR, RPM, DEB, CAB, ISO, WIM, DMG (HFS+, APFS), disques virtuels (QCOW2, VMDK, VDI, VHD, EnCase), SquashFS, EROFS, ext, XFS, F2FS, FAT, exFAT, NTFS, OTA Android, NSIS, CHM, Unity, ASAR, OLE/MSI, PDF, UEFI, images Android, micrologiciels, ar (dont archives minces et .lib), paquets Unity (noms d’origine), ROM Mega Drive/N64/DS, GLB/KTX/DDS/Bink/XMA, LabVIEW, deno compile, applications emportées (Bun --compile, pkg, nexe, Node.js SEA, .NET single-file, AutoIt et .a3x, AutoHotkey, PS2EXE), installeurs WiX Burn (contenu sous les vrais noms) et Inno Setup (textes, script [Code]), formulaires Delphi, ressources .NET, fichiers enfouis dans OneNote… (mots de passe et volumes compris) : lister, lire, ouvrir une entrée comme cible, extraire.',
    input: { target: TARGET, action: t.oneOf(['list', 'read', 'open', 'extract'] as const, 'action', { def: 'list' }), path: t.str('entrée (read, open)'), filter: t.str('regex sur le chemin'), out: t.str('dossier de sortie (extract), ne doit pas exister'), password: t.str('mot de passe (ZIP, 7z, RAR)'), max_bytes: t.int('octets lus au maximum', { def: 65536 }), ...PAGE },
    run: (a, c) => {
      const x = c.target(), ar = archive(x, a.password), f = rx(a.filter);
      const find = () => { if (!a.path) throw new InputError('Indiquez « path ».'); const e = ar.entries.find((q) => q.path === a.path) ?? ar.entries.find((q) => q.path.toLowerCase().endsWith(a.path.toLowerCase())); if (!e) throw new InputError(`Entrée introuvable : ${a.path}`); return e; };
      if (a.action === 'read') { const e = find(), d = wrapErr(() => e.read()), id = identify(d, e.path), s = d.subarray(0, a.max_bytes); return { text: preview(s, e.path, d.length, id.desc), limits: d.length > a.max_bytes ? [`${d.length} octets, ${a.max_bytes} affichés`] : [] }; }
      if (a.action === 'open') { const e = find(), d = wrapErr(() => e.read()); const n = c.session.add(`${x.path}!${e.path}`, d, {}, true); return { data: { ...identity(n), conteneur: x.name }, next: ['inspect', 'strings', 'unpack'] }; }
      if (a.action === 'extract') { c.session.need('write', 'l’extraction'); if (!a.out) throw new InputError('Indiquez « out ».'); const d = c.session.path(a.out); const r = wrapErr(() => extractTo(ar, d, { filter: f ?? undefined })); return { data: { dossier: d, fichiers: r.files, octets: r.bytes, liens_ignores: r.skipped, erreurs: r.errors } }; }
      const l = ar.entries.filter((e) => !f || f.test(e.path));
      const p = page(l.map((e) => ({ chemin: e.path + (e.dir ? (e.path.endsWith('/') ? '' : '/') : ''), taille: e.dir ? '' : e.size, methode: e.method ?? '', lien: e.link ?? '', chiffre: e.encrypted ? 'oui' : '' })), a);
      return { data: p.data, limits: [...p.limits, `${ar.type}, ${l.length} entrées, ${human(l.reduce((s, e) => s + (e.size || 0), 0))}`, ...ar.notes, ...(ar.meta ? [JSON.stringify(ar.meta)] : [])] };
    },
  },
  { name: 'scan_embedded', group: 'firmware', title: 'Contenus enfouis', core: true, desc: 'Cherche des fichiers et systèmes de fichiers cachés dans un binaire ou un micrologiciel (façon binwalk), avec carte d’entropie.', input: { target: TARGET, entropy: t.bool('carte d’entropie', { def: false }), nested: t.bool('chercher aussi à l’intérieur des contenus trouvés', { def: false }), ...PAGE }, run: (a, c) => { const x = c.target(); if (a.entropy) { const n = 64, s = Math.max(1, Math.ceil(x.data.length / n)); return { data: Array.from({ length: Math.ceil(x.data.length / s) }, (_, i) => { const e = entropy(x.data.subarray(i * s, (i + 1) * s)); return { debut: '0x' + (i * s).toString(16), entropie: e, barre: '█'.repeat(Math.round(e * 4)), avis: e > 7.9 ? 'chiffré ou compressé' : e > 7 ? 'compressé' : e < 1 ? 'presque vide' : '' }; }) }; } const r = scanEmbedded(x.data, 2000, a.nested); const p = page(r.map((e) => ({ position: '0x' + e.offset.toString(16), fin: e.size ? '0x' + (e.offset + e.size).toString(16) : '', type: e.type, description: e.desc, taille: e.size ? human(e.size) : '' })), a); return { ...p, next: ['extract_firmware out=…'] }; } },
  { name: 'extract_firmware', group: 'firmware', title: 'Extraire un micrologiciel', slow: true, writes: true, core: true, desc: 'Extraction récursive d’un micrologiciel, d’une image disque ou d’une archive : systèmes de fichiers, partitions, contenus enfouis.', input: { target: TARGET, out: t.req('dossier de sortie (ne doit pas exister)'), password: t.str('mot de passe des archives chiffrées'), max: t.int('nombre maximal d’extractions', { def: 400 }) }, run: (a, c) => { c.session.need('write', 'l’extraction'); const x = c.target(), d = c.session.path(a.out); if (existsSync(d)) throw new InputError(`« ${d} » existe déjà.`); mkdirSync(d, { recursive: true }); const log: any[] = []; extractAll(x.data, x.ident.type, x.name, d, 0, c, log, a.max, new Set(), { password: a.password, volumes: /^(rar|7z)$/.test(x.ident.type) ? volumes(x) : undefined }); return { data: { dossier: d, extractions: log }, limits: log.length >= a.max ? ['limite atteinte'] : [] }; } },
  {
    name: 'uefi', group: 'firmware', title: 'UEFI', desc: 'Micrologiciel UEFI : volumes, modules PEI/DXE/SMM, dépendances, variables NVRAM ; ouvrir un module comme cible.', input: { target: TARGET, view: t.oneOf(['overview', 'modules', 'nvram', 'open'] as const, 'vue', { def: 'overview' }), name: t.str('module (open)'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), u: Uefi = x.slot('uefi', () => new Uefi(x.data)), f = rx(a.filter);
      if (a.view === 'modules') return page(u.files.filter((q) => !f || f.test(q.name + q.guid)).map((q) => ({ nom: q.name, guid: q.guid, type: q.type, taille: q.size, volume: q.volume, sections: q.sections.map((s) => s.kind).join(' '), dependances: q.deps ?? '' })), a);
      if (a.view === 'nvram') return page(u.vars.filter((q) => !f || f.test(q.name)).map((q) => ({ nom: q.name, guid: q.guid, taille: q.size, attributs: q.attrs, etat: q.state, debut: q.data.toString('hex', 0, 24) })), a);
      if (a.view === 'open') { const m = u.files.find((q) => q.name === a.name || q.guid === a.name?.toUpperCase()); const s = m?.sections.find((q) => q.kind === 'pe' || q.kind === 'te'); if (!m || !s) throw new InputError('Module introuvable ou sans code.'); const n = c.session.add(`${x.path}!${m.name || m.guid}.efi`, s.data(), {}, true); return { data: identity(n), next: ['inspect', 'functions', 'decompile'] }; }
      const by: any = {}; for (const q of u.files) by[q.type] = (by[q.type] ?? 0) + 1;
      // Démarrage sécurisé : dernières valeurs valides de SecureBoot, SetupMode, PK, KEK, db, dbx…
      const live = (n: string, g: string) => [...u.vars].reverse().find((v) => v.name === n && v.guid === g && v.state.startsWith('valide') || v.name === n && v.guid === g && v.state.startsWith('en cours'));
      const G = '8BE4DF61-93CA-11D2-AA0D-00E098032B8C', D = 'D719B2CB-3D3A-4596-A3BC-DAD00E67656F', cn = (der: Buffer) => { try { const i = certInfo(der); return i.subject.match(/CN=([^,]+)/)?.[1] ?? i.subject; } catch { return `certificat illisible (${der.length} octets)`; } };
      const sbVars: [string, string][] = [['SecureBoot', G], ['SetupMode', G], ['AuditMode', G], ['DeployedMode', G], ['PK', G], ['KEK', G], ['db', D], ['dbx', D], ['dbt', D], ['dbr', D]];
      const sbFound = sbVars.map(([n, g]) => [n, live(n, g)] as const).filter(([, v]) => v);
      const sb = sbFound.length ? Object.fromEntries(sbFound.map(([n, v]) => [n, /Mode$|^SecureBoot$/.test(n) ? (v!.data[0] ? 'oui' : 'non') : signatureLists(v!.data, cn)])) : undefined;
      return { data: { volumes: u.vols.map((v) => ({ position: '0x' + v.off.toString(16), taille: v.size, systeme: v.fs, chemin: v.path })), modules: by, variables: { total: u.vars.length, ...Object.fromEntries([...new Set(u.vars.map((v) => v.state))].map((k) => [k, u.vars.filter((v) => v.state === k).length])) }, ...(u.stores.length ? { magasins: u.stores.map((m) => ({ position: '0x' + m.off.toString(16), taille: m.size, authentifie: m.auth, format: m.format, etat: m.state })) } : {}), ...(sb ? { demarrage_securise: sb } : {}), avertissements: u.warnings.slice(0, 20), ...(u.warnings.length > 20 ? { avertissements_non_montres: u.warnings.length - 20 } : {}) } };
    },
  },
  {
    name: 'decode', group: 'format', title: 'Décoder des données', core: true, desc: 'Tout format de données : plist (NSKeyedArchiver), protobuf sans schéma, MessagePack, CBOR, BSON, bencode, ASN.1/PEM/X.509, XML, arbre de périphériques, JSON ; Parquet, Avro, ORC, Arrow, HDF5, NumPy, LevelDB, base ESE (name=table) ; images, sons, vidéos, polices (EXIF, GPS, codecs) ; DICOM, courriels, RTF, Kindle ; clés et volumes chiffrés (en-têtes) ; tas Java, Prefetch, journaux EVT/ASL/BSM/systemd, journaux d’audit auditd (commandes, connexions, échecs, SELinux) et Kubernetes (exec, secrets, pods privilégiés, RBAC ; natif, AKS, GKE), Bluetooth HCI, vbmeta ; cartouches (Mega Drive et copies SMD, Nintendo 64 avec CIC et CRC recalculée, Nintendo DS) et paquets de jeux ; textures et modèles DDS, KTX, KTX2, GLB, vidéos Bink 1 et 2, audio XMA/XMA2 et Opus, caches de pipelines Vulkan (faits d’en-tête, régions extractibles, accord des tailles) ; conteneurs LabVIEW (VI, .llb, exécutables construits) ; exécutables deno compile ; applications emportées dans un exécutable (Bun de 1.0 à 1.4, pkg, nexe, Node.js SEA, .NET single-file, AutoIt décompilé, AutoHotkey, PS2EXE, WiX Burn, Inno Setup et son script [Code], Delphi, ressources .NET) ; sections OneNote ; métafichiers EMF et WMF ; bytecode OCaml (sections, primitives, désassemblage, limit=instructions).',
    input: { target: TARGET, as: t.oneOf(['auto', 'plist', 'protobuf', 'msgpack', 'cbor', 'bson', 'bencode', 'asn1', 'x509', 'dtb', 'xml', 'json', 'base64'] as const, 'format', { def: 'auto' }), data: t.str('données directes (hex ou base64) au lieu d’un fichier'), offset: t.int('décalage dans le fichier', { def: 0 }), size: t.int('octets'), name: t.str('table (base ESE)'), limit: t.int('lignes ou éléments affichés', { def: 20, min: 0, max: 100_000 }) },
    run: (a, c) => {
      let b: Buffer, ty = '';
      if (a.data) b = /^(0x)?[0-9a-f\s]+$/i.test(a.data) ? Buffer.from(a.data.replace(/^0x|\s/g, ''), 'hex') : Buffer.from(a.data, 'base64');
      else { const x = c.target(); b = x.data.subarray(a.offset, a.size ? a.offset + a.size : undefined); ty = x.ident.type; }
      let as = a.as;
      if (as === 'auto' && !a.data) { const h = b.toString('latin1', 0, 40), k = /^-----BEGIN PGP/.test(h) ? 'pgp' : /^-----BEGIN OPENSSH PRIVATE/.test(h) ? 'sshkey' : ty, r = wrapErr(() => structured(b, k, c.target().name, { rows: a.limit, table: a.name })); if (r) return { data: r, next: k === 'esedb' && !a.name ? ['decode name=<table> limit=50'] : undefined }; }
      if (as === 'auto') as = /plist/.test(ty) || b.toString('latin1', 0, 6) === 'bplist' ? 'plist' : ty === 'pem' || ty === 'der' || b.toString('latin1', 0, 5) === '-----' ? 'x509' : ty === 'dtb' ? 'dtb' : b[0] === 0x30 && b[1] >= 0x80 ? 'asn1' : /^\s*[{[]/.test(b.toString('utf8', 0, 64)) ? 'json' : /^\s*</.test(b.toString('utf8', 0, 64)) ? 'xml' : /^d\d+:|^l\d+:/.test(b.toString('latin1', 0, 16)) ? 'bencode' : b.length > 8 && b.readInt32LE(0) === b.length ? 'bson' : /^(image|audio|video|font|native|archive|filesystem|firmware)$/.test(a.data ? '' : c.target().ident.category) ? '' : parseProto(b) ? 'protobuf' : 'cbor';
      if (!as) throw new InputError(`Format sans décodeur structuré : ${c.target().ident.desc}. Précisez « as » pour forcer un format.`);
      return wrapErr(() => {
        switch (as) {
          case 'plist': { const v = parsePlist(b); return { data: plain(v?.$archiver ? unarchive(v) : v) }; }
          case 'protobuf': { const r = parseProto(b); if (!r) throw new InputError('Ce n’est pas un message protobuf complet.'); return { text: protoText(r) }; }
          case 'msgpack': return { data: plain(parseMsgpack(b)) };
          case 'cbor': { try { return { data: plain(parseCbor(b)) }; } catch (e: any) { if (a.as === 'cbor') throw e; try { return { data: plain(parseMsgpack(b)) }; } catch { throw new InputError('Format non reconnu : ni plist, protobuf, CBOR, MessagePack, BSON, ASN.1, JSON ou XML. Précisez « as ».'); } } } case 'bson': return { data: plain(parseBson(b)) }; case 'bencode': return { data: plain(parseBencode(b)) };
          case 'asn1': return { text: asn1Text(parseAsn1(b)) }; case 'x509': return { data: cryptoObject(b) }; case 'dtb': return { text: dtsText(parseDtb(b)) };
          case 'xml': { const show = (n: any, d = 0): string => `${'  '.repeat(d)}${n.name}${Object.entries(n.attrs).map(([k, v]) => ` ${k}=${JSON.stringify(v)}`).join('')}${n.text?.trim() ? ` : ${n.text.trim().slice(0, 200)}` : ''}\n${n.children.map((q: any) => show(q, d + 1)).join('')}`; return { text: parseXml(b.toString('utf8')).children.map((q) => show(q)).join('') }; }
          case 'base64': return { text: Buffer.from(b.toString('latin1').replace(/\s/g, ''), 'base64').toString('utf8') };
          default: return { data: JSON.parse(b.toString('utf8')) };
        }
      });
    },
  },
  {
    name: 'sqlite', group: 'format', title: 'SQLite', core: true, desc: 'Base SQLite en lecture seule : schéma, tables, nombre de lignes, requête SELECT.', input: { target: TARGET, query: t.str('requête SELECT'), table: t.str('table à afficher'), limit: t.int('lignes', { def: 100, max: 5000 }) },
    run: (a, c) => {
      const x = c.target();
      return withTemp(x, 'base.sqlite', (p) => wrapErr(() => {
        const db = sqliteOpen(p);
        try {
          const clean = (r: any) => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, v instanceof Uint8Array ? `<${v.length} octets ${Buffer.from(v).toString('hex', 0, 24)}${v.length > 24 ? '…' : ''}>` : typeof v === 'string' && v.length > 500 ? v.slice(0, 500) + '…' : v]));
          if (a.query || a.table) { const q = a.query ? safeSql(a.query) : `SELECT * FROM "${a.table.replace(/"/g, '""')}"`; const st = db.prepare(q); st.setReadBigInts?.(false); const out: any[] = []; for (const r of st.iterate() as any) { out.push(clean(r)); if (out.length >= a.limit) break; } return { data: out.length ? out : 'aucune ligne', limits: out.length >= a.limit ? [`limité à ${a.limit} lignes`] : [] }; }
          const tabs = db.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name").all() as any[];
          return { data: { version_utilisateur: (db.prepare('PRAGMA user_version').get() as any)?.user_version, encodage: (db.prepare('PRAGMA encoding').get() as any)?.encoding, objets: tabs.map((q) => ({ type: q.type, nom: q.name, lignes: q.type === 'table' ? (() => { try { return (db.prepare(`SELECT COUNT(*) n FROM "${q.name.replace(/"/g, '""')}"`).get() as any).n; } catch { return ''; } })() : '', definition: (q.sql ?? '').replace(/\s+/g, ' ').slice(0, 400) })) } };
        } finally { db.close(); }
      }));
    },
  },
  {
    name: 'pdf', group: 'format', title: 'PDF', desc: 'Structure d’un PDF : objets, scripts, actions, fichiers joints, liens, texte, flux décodés.', input: { target: TARGET, view: t.oneOf(['overview', 'objects', 'object', 'scripts', 'urls', 'text'] as const, 'vue', { def: 'overview' }), id: t.int('numéro d’objet'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => { const x = c.target(), p: Pdf = x.slot('pdf', () => new Pdf(x.data)), f = rx(a.filter); switch (a.view) { case 'objects': return page([...p.objs.values()].filter((o) => !f || f.test(o.text)).map((o) => ({ numero: o.num, flux: o.stream?.length ?? '', filtres: p.filters(o).join('+'), contenu: o.text.replace(/\s+/g, ' ').slice(0, 160) })), a); case 'object': { const o = p.objs.get(a.id ?? -1); if (!o) throw new InputError('Objet introuvable.'); let s = ''; if (o.stream) { try { const d = p.decode(o); s = /^[\x09\x0a\x0d\x20-\xff]*$/.test(d.toString('latin1', 0, 400)) ? d.toString('latin1').slice(0, 20000) : `<${d.length} octets ${d.toString('hex', 0, 200)}>`; } catch (e: any) { s = e.message; } } return { text: `${o.num} ${o.gen} obj\n${o.text}\n${s}` }; } case 'scripts': return { data: p.scripts() }; case 'urls': return { data: p.urls() }; case 'text': return { text: p.text() }; } return { data: p.summary(), next: ['pdf view=scripts', 'pdf view=text', 'unpack (flux)'] }; },
  },
  {
    name: 'ole', group: 'format', title: 'Office / OLE2', desc: 'Documents Office (97-2003 et OOXML), MSI : flux, propriétés, macros VBA avec points d’attention, objets inclus.', input: { target: TARGET, view: t.oneOf(['overview', 'macros', 'streams'] as const, 'vue', { def: 'overview' }) },
    run: (a, c) => {
      const x = c.target();
      const list: { nom: string; ole: Ole }[] = [];
      const oox = x.data[0] === 0x50 ? archive(x) : null;
      if (oox) for (const e of oox.entries) if (/vbaProject\.bin$|\.(bin|ole)$/i.test(e.path)) { try { list.push({ nom: e.path, ole: new Ole(e.read()) }); } catch { /* pas un OLE */ } }
      if (!oox) list.push({ nom: x.name, ole: wrapErr(() => new Ole(x.data)) });
      const mac = list.flatMap((q) => q.ole.vba().map((m) => ({ ...m, dans: q.nom })));
      if (a.view === 'macros') return { text: mac.length ? mac.map((m) => `' ===== ${m.dans} / ${m.module} (${m.stream})${vbaHints(m.code).length ? `\n' points d’attention : ${vbaHints(m.code).join(', ')}` : ''}\n${m.code}`).join('\n\n') : 'Aucune macro VBA.' };
      if (a.view === 'streams') return { data: list.flatMap((q) => q.ole.entries.map((e) => ({ dans: q.nom, flux: e.path, type: e.type === 1 ? 'stockage' : 'flux', taille: e.size, modifie: e.mtime?.toISOString() ?? '' }))) };
      const ext = oox?.entries.filter((e) => /externalLinks|\.rels$/.test(e.path)).flatMap((e) => [...e.read().toString('utf8').matchAll(/Target="([^"]+)"[^>]*TargetMode="External"/g)].map((m) => m[1])) ?? [];
      return { data: { format: oox ? 'OOXML' : 'OLE2', proprietes: list[0]?.ole.summary(), flux: list.reduce((s, q) => s + q.ole.entries.length, 0), macros: mac.map((m) => ({ module: m.module, lignes: m.code.split('\n').length, points: vbaHints(m.code) })), liens_externes: [...new Set(ext)], objets: oox?.entries.filter((e) => /embeddings\/|activeX\//.test(e.path)).map((e) => e.path) }, next: mac.length ? ['ole view=macros'] : [] };
    },
  },
  {
    name: 'pcap', group: 'network', title: 'Capture réseau', core: true, desc: 'pcap/pcapng : conversations, paquets, DNS, TLS (SNI, ALPN, version négociée, empreintes JA3, JA3S et JA4 des clients et serveurs, poignées de main réassemblées ; QUIC v1 et v2 : ClientHello lu dans les paquets Initial, empreinte JA4 « q » ; group=true : une ligne par client), HTTP, contenu d’un flux réassemblé, extraction des objets HTTP.', input: { target: TARGET, view: t.oneOf(['overview', 'flows', 'packets', 'dns', 'tls', 'http', 'stream'] as const, 'vue', { def: 'overview' }), flow: t.str('flux (colonne « flux »)'), filter: t.str('regex'), as: t.oneOf(['text', 'hex'] as const, 'affichage du flux', { def: 'text' }), raw: t.bool('view=tls : chaînes complètes de JA3, JA3S et JA4 (forme lisible)', { def: false }), group: t.bool('view=tls : une ligne par empreinte JA4 (connexions réunies)', { def: false }), ...PAGE },
    run: (a, c) => {
      const x = c.target(), p = x.slot('pcap', () => wrapErr(() => readPcap(x.ident.type === 'snoop' ? snoopToPcap(x.data) : x.ident.type === 'netmon' || x.ident.type === 'etl' && x.data.toString('latin1', 0, 4) === 'GMBU' ? netmonToPcap(x.data) : x.data))), f = rx(a.filter), fl = x.slot('flows', () => flows(p.packets));
      const when = (s: number) => (s > 1e6 ? new Date(s * 1000).toISOString() : s.toFixed(6));
      // Les remarques du lecteur (fichier tronqué, plafond de paquets) accompagnent chaque vue
      const view = ((): any => { switch (a.view) {
        case 'flows': return page(fl.filter((q) => !f || f.test(q.key + q.app + q.info.join())).sort((m, n) => n.bytesA + n.bytesB - m.bytesA - m.bytesB).map((q) => ({ flux: q.key, protocole: q.app || q.proto, paquets: q.packets, envoyes: q.bytesA, recus: q.bytesB, duree_s: Math.round((q.end - q.start) * 1000) / 1000, info: q.info.slice(0, 2).join(' ; ') })), a);
        case 'packets': return page(p.packets.filter((q) => !f || f.test(`${q.src} ${q.dst} ${q.proto} ${q.info ?? ''}`)).map((q) => ({ n: q.n, temps: when(q.ts), source: q.sport !== undefined ? `${q.src}:${q.sport}` : q.src ?? '', destination: q.dport !== undefined ? `${q.dst}:${q.dport}` : q.dst ?? '', protocole: q.proto, taille: q.len, info: q.info ?? q.flags ?? '' })), a);
        case 'dns': { const m = new Map<string, Set<string>>(); for (const q of p.packets) if ((q.proto === 'DNS' || q.proto === 'mDNS') && q.info) { const k = q.info.match(/^(?:question|réponse) (\S+ \S+)/)?.[1] ?? q.info; const s = m.get(k) ?? new Set(); const r = q.info.split(' → ').slice(1).join(', '); if (r) s.add(r); m.set(k, s); } return page([...m].filter(([k]) => !f || f.test(k)).map(([question, r]) => ({ question, reponses: [...r].join(' ; ') })), a); }
        case 'tls': {
          // Une ligne par connexion : ClientHello et ServerHello réassemblés, empreintes du client (JA3, JA4) et du serveur (JA3S)
          // TLS sur TCP, et QUIC (ClientHello lu dans les paquets Initial, dont la protection dérive de l'identifiant de connexion)
          const sessions = x.slot('tls', () => [...tlsSessions(p.packets), ...quicSessions(p.packets)]);
          const ja3Text = new WeakMap<object, string>();
          const rows = sessions.filter((s) => s.hello).map((s) => {
            const h = s.hello, sh = s.serverHello, c3 = h && !s.quic ? ja3(h) : undefined, c4 = h ? ja4(h, s.quic ? 'q' : 't') : undefined, s3 = sh ? ja3(sh) : undefined;
            const neg = sh ? (sh.versions[0] ?? sh.legacy) : undefined, suite = sh?.ciphers[0];
            const row = {
              client: s.client, serveur: s.server, ...(s.quic ? { transport: s.quic } : s.starttls ? { transport: 'TLS après STARTTLS' } : {}), ...(h?.sni ? { sni: h.sni } : {}), ...(h?.alpn.length ? { alpn: h.alpn.map((v) => v.toString('latin1')).join(',') } : {}),
              ...(neg !== undefined ? { version: TLS_NAMES[neg] ?? `0x${neg.toString(16)}` } : {}), ...(suite !== undefined ? { suite: SUITES[suite] ?? `0x${suite.toString(16).padStart(4, '0')}` } : {}),
              ...(c4 ? { ja4: c4.ja4 } : {}), ...(c3 ? { ja3: c3.hash } : {}), ...(s3 ? { ja3s: s3.hash } : {}),
              ...(a.raw ? { ...(c4 ? { ja4_r: c4.raw } : {}), ...(c3 ? { ja3_chaine: c3.text } : {}), ...(s3 ? { ja3s_chaine: s3.text } : {}) } : {}),
            };
            if (c3) ja3Text.set(row, c3.text);
            return row;
          }).filter((r) => !f || f.test(Object.values(r).join(' ')));
          // Ce qui n'a pas pu être lu est dit : ClientHello QUIC incomplet (paquets manquants), ou Initial non authentifié
          const partial = sessions.filter((s) => !s.hello).length;
          // group=true : une ligne par empreinte JA4 (un même client, ses connexions réunies, sans répétition)
          let list: any[] = rows;
          if (a.group) {
            const by = new Map<string, { ja4: string; n: number; transport: Set<string>; sni: Set<string>; alpn: Set<string>; ja3: Set<string>; ja3t: Set<string>; servers: Set<string> }>();
            for (const r of rows as any[]) { const k = r.ja4 ?? '—', g = by.get(k) ?? { ja4: k, n: 0, transport: new Set<string>(), sni: new Set<string>(), alpn: new Set<string>(), ja3: new Set<string>(), ja3t: new Set<string>(), servers: new Set<string>() }; g.n++; g.transport.add(r.transport ?? 'TLS'); if (r.sni) g.sni.add(r.sni); if (r.alpn) g.alpn.add(r.alpn); if (r.ja3) { g.ja3.add(r.ja3); g.ja3t.add(ja3Text.get(r) ?? ''); } g.servers.add(r.serveur); by.set(k, g); }
            const few = (s: Set<string>, n = 6) => [...s].slice(0, n).join(', ') + (s.size > n ? ` … (${s.size} au total)` : '');
            // JA3 multiples pour un même JA4 : l'ordre seul des extensions change-t-il (comme chez Chrome), ou autre chose ?
            const why = (t: Set<string>) => (new Set([...t].map((x) => { const f2 = x.split(','); f2[2] = f2[2].split('-').sort().join('-'); return f2.join(','); })).size === 1 ? 'seul l’ordre des extensions change' : 'suites, extensions ou courbes différentes');
            list = [...by.values()].sort((m, n) => n.n - m.n).map((g) => ({ ja4: g.ja4, connexions: g.n, transport: [...g.transport].join(', '), serveurs: g.servers.size, ...(g.sni.size ? { sni: few(g.sni) } : {}), ...(g.alpn.size ? { alpn: [...g.alpn].join(' | ') } : {}), ...(g.ja3.size ? { ja3: g.ja3.size === 1 ? [...g.ja3][0] : `${g.ja3.size} valeurs (${why(g.ja3t)})` } : {}) }));
          }
          const pg = page(list, a);
          return { ...pg, ...(rows.length ? {} : { data: 'aucune poignée de main TLS lisible (TLS sur TCP, QUIC) dans cette capture' }), limits: [...pg.limits, ...(partial ? [`${partial} connexion(s) au ClientHello incomplet dans la capture (segments TCP ou paquets Initial QUIC manquants ou illisibles) : sans empreinte`] : [])] };
        }
        case 'http': { const out: any[] = []; for (const q of fl.filter((z) => z.app === 'HTTP')) { const s = stream(p.packets, q.key); const rq = http(s.a), rs = http(s.b); rq.forEach((r, i) => { const h = r.head.split('\r\n'); out.push({ requete: h[0], hote: h.find((z) => /^host:/i.test(z))?.slice(6) ?? '', reponse: rs[i]?.head.split('\r\n')[0] ?? '', type: rs[i]?.head.match(/^content-type:\s*(.+)$/im)?.[1] ?? '', octets: rs[i]?.body.length ?? '' }); }); } return page(out.filter((q) => !f || f.test(q.requete + q.hote)), a); }
        case 'stream': { if (!a.flow) throw new InputError('Indiquez « flow » (voir view=flows).'); const k = fl.find((q) => q.key === a.flow) ?? fl.find((q) => q.key.includes(a.flow)); if (!k) throw new InputError('Flux introuvable.'); const s = stream(p.packets, k.key), show = (b: Buffer) => (a.as === 'hex' ? b.toString('hex', 0, 20000) : b.toString('utf8', 0, 60000).replace(/[^\x09\x0a\x0d\x20-\x7e -￿]/g, '.')); return { text: `── ${k.a} → ${k.b} (${s.a.length} octets)\n${show(s.a)}\n\n── ${k.b} → ${k.a} (${s.b.length} octets)\n${show(s.b)}` }; }
      } })();
      if (view) return { ...view, limits: [...(view.limits ?? []), ...p.notes] };
      const by: any = {}; for (const q of p.packets) by[q.proto ?? '?'] = (by[q.proto ?? '?'] ?? 0) + 1;
      return { data: { format: p.format, liaison: p.link, paquets: p.packets.length, debut: p.packets[0] && when(p.packets[0].ts), duree_s: p.packets.length ? Math.round((p.packets[p.packets.length - 1].ts - p.packets[0].ts) * 1000) / 1000 : 0, protocoles: by, conversations: fl.length, hotes: [...new Set(p.packets.flatMap((q) => [q.src, q.dst]))].filter(Boolean).length, notes: p.notes }, next: ['pcap view=flows', 'pcap view=dns', 'pcap view=tls', 'pcap view=http'] };
    },
  },
  {
    name: 'windows_artifact', group: 'format', title: 'Artefacts système', desc: 'Raccourci LNK, ruche de registre, journal EVTX, minidump, journal USN ; vidage mémoire ELF (core) : signal, registres, modules, pile ; rapports d’incident Apple (.ips, .crash).', input: { target: TARGET, as: t.oneOf(['auto', 'lnk', 'registry', 'evtx', 'minidump', 'core', 'usn', 'ips'] as const, 'format', { def: 'auto' }), key: t.str('clé de registre, ou identifiant d’un événement EVTX (XML entier)'), value: t.str('nom d’une valeur de la clé : donnée entière'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), b = x.data, f = rx(a.filter);
      let as = a.as;
      if (as === 'auto') as = isCore(b) ? 'core' : b.length > 4 && b.readUInt32LE(0) === 0x4c ? 'lnk' : b.toString('latin1', 0, 4) === 'regf' ? 'registry' : b.toString('latin1', 0, 7) === 'ElfFile' ? 'evtx' : b.toString('latin1', 0, 4) === 'MDMP' ? 'minidump' : /^\s*\{|^Process:|Incident Identifier/.test(b.toString('latin1', 0, 400)) ? 'ips' : 'usn';
      return wrapErr(() => {
        if (as === 'lnk') return { data: parseLnk(b) };
        if (as === 'minidump') return { data: parseMinidump(b) };
        if (as === 'core') return { data: elfCore(b) };
        if (as === 'ips') return { data: parseIps(b.toString('utf8')) };
        if (as === 'usn') return page(parseUsn(b).filter((q) => !f || f.test(q.nom)), a);
        if (as === 'evtx') {
          const r = x.slot('evtx', () => { const st = evtxStats(); return { l: [...parseEvtx(b, st)], st }; }), gaps = evtxGaps(r.st).map(([s, n]) => `${n} ${s}`);
          if (a.key) { const e = r.l.find((q) => q.id === a.key); return { text: e?.xml ?? 'Événement introuvable.', limits: gaps }; }
          const p = page(r.l.filter((q) => !f || f.test(q.xml)).map((q) => ({ id: q.id, date: q.time, evenement: q.event, source: q.provider, niveau: q.level, journal: q.channel, donnees: q.xml.replace(/^.*?<EventData[^>]*>|<\/EventData>.*$/gs, '').replace(/<Data(?: Name="([^"]*)")?[^>]*>([^<]*)<\/Data>/g, '$1=$2; ').replace(/<[^>]+>/g, ' ') })), a);
          let cut = 0;
          for (const q of p.data) if (q.donnees.length > 300) { q.donnees = q.donnees.slice(0, 300); cut++; }
          return { ...p, limits: [...gaps, ...(cut ? [`données de ${cut} événement(s) résumées à 300 caractères : key=<id> donne l’événement entier`] : []), ...p.limits] };
        }
        const h = new Hive(b);
        const full = (v: { data: any }) => (Buffer.isBuffer(v.data) ? v.data.toString('hex') : typeof v.data === 'bigint' ? String(v.data) : v.data);
        if (a.key || a.value !== undefined || !f) {
          const k = h.open(a.key ?? '');
          if (a.value !== undefined) { const v = h.valuesOf(k).find((q) => q.name.toLowerCase() === String(a.value).toLowerCase()); if (!v) throw new InputError(`Valeur introuvable dans « ${k.path || 'racine'} » : ${a.value}`); return { data: { cle: k.path, valeur: v.name, type: v.type, ...(Buffer.isBuffer(v.data) ? { octets: v.data.length } : {}), donnees: full(v) } }; }
          let cut = 0;
          const valeurs = h.valuesOf(k).map((v) => {
            const bin = Buffer.isBuffer(v.data), s = bin ? v.data.toString('hex', 0, 120) : String(v.data);
            if (bin ? v.data.length > 120 : s.length > 500) cut++;
            return { nom: v.name, type: v.type, donnees: bin ? s : s.slice(0, 500) };
          });
          const subs = h.children(k), lim = h.gaps();
          if (cut) lim.push(`${cut} valeur(s) montrée(s) en partie (120 premiers octets ou 500 premiers caractères) : value=<nom> donne la donnée entière`);
          if (subs.length > a.offset + a.limit) lim.push(`${subs.length} sous-clés au total (offset/limit)`);
          return { data: { cle: k.path, modifiee: k.mtime, valeurs, sous_cles: subs.slice(a.offset, a.offset + a.limit).map((q) => ({ nom: q.name, modifiee: q.mtime, sous_cles: q.subs, valeurs: q.values })) }, limits: lim };
        }
        // Recherche dans toute la ruche : chaque résultat est compté, seule la page demandée est gardée (aucun plafond).
        const lo = a.offset ?? 0, hi = lo + (a.limit ?? 100), win: any[] = [];
        let total = 0, cut = 0;
        const add = (o: any) => { if (total >= lo && total < hi) { if (typeof o.donnees === 'string' && o.donnees.length > 200) { o.donnees = o.donnees.slice(0, 200); cut++; } win.push(o); } total++; };
        for (const k of h.walk()) { if (f.test(k.path)) add({ cle: k.path, modifiee: k.mtime }); for (const v of h.valuesOf(k)) { const s = Buffer.isBuffer(v.data) ? '' : String(v.data); if (f.test(v.name) || f.test(s)) add({ cle: k.path, valeur: v.name, donnees: s }); } }
        return { data: win, limits: [...h.gaps(), ...(cut ? [`${cut} donnée(s) résumée(s) à 200 caractères : key=<clé> value=<nom> donne la donnée entière`] : []), ...(total > hi ? [`${total} éléments au total (offset/limit)`] : [])] };
      });
    },
  },
  { name: 'model', group: 'format', title: 'Modèles d’IA', desc: 'GGUF, safetensors, ONNX : architecture, métadonnées, tenseurs, opérateurs.', input: { target: TARGET, view: t.oneOf(['overview', 'tensors'] as const, 'vue', { def: 'overview' }), filter: t.str('regex'), ...PAGE }, run: (a, c) => { const x = c.target(), b = x.data; const m = wrapErr(() => (b.toString('latin1', 0, 4) === 'GGUF' ? parseGguf(b) : b.length > 9 && b[8] === 0x7b ? parseSafetensors(b) : parseOnnx(b))); if (a.view === 'tensors') { const f = rx(a.filter); return page(m.liste.filter((q: any) => !f || f.test(q.nom)), a); } const { liste: _l, ...r } = m; void _l; return { data: r, next: ['model view=tensors'] }; } },
  { name: 'har', group: 'web', title: 'Archive HTTP / API', desc: 'HAR, mitmproxy, Fiddler (SAZ), qlog (QUIC/HTTP3), OpenAPI/Swagger, AsyncAPI, collection Postman, schéma GraphQL, trace Playwright : points d’accès, hôtes, authentification, actions.', input: { target: TARGET, filter: t.str('regex'), ...PAGE }, run: (a, c) => { const x = c.target(); let h0: any = null; if (x.data[0] === 0x50 && x.data[1] === 0x4b) { const z = archive(x), m = new Map(z.entries.map((e) => [e.path, e.read])); if (![...m.keys()].some((k) => /^raw[\\/]\d+_c\.txt$/i.test(k))) return { data: playwrightTrace(m) }; h0 = wrapErr(() => sazSessions(m)); } else if (isMitm(x.data)) h0 = wrapErr(() => mitmFlows(x.data)); if (h0) { const { liste, ...r } = harSummary(JSON.stringify(h0)), f = rx(a.filter); if (f) return page(liste.filter((q: any) => f.test(q.url)), a); return { data: { ...r, ...(h0.autres?.length ? { autres: h0.autres.slice(0, 100) } : {}) }, next: ['har filter=<regex>'] }; } const s = text(x); if (isQlog(s)) return { data: wrapErr(() => qlogSummary(s)) }; if (!/^\s*\{/.test(s)) { const eps = [...s.matchAll(/^ {2}(\/[^\s:]+):\s*$/gm)].map((m) => m[1]); return { data: { format: 'OpenAPI (YAML)', chemins: eps, operations: [...s.matchAll(/^ {4}(get|post|put|delete|patch):/gm)].length } }; } const j = json(x); if (j.log?.entries) { const h = harSummary(s), f = rx(a.filter); const { liste, ...r } = h; if (f) return page(liste.filter((q: any) => f.test(q.url)), a); return { data: r, next: ['har filter=<regex>'] }; } return { data: openApiSummary(j) }; } },
  { name: 'linux_kernel', group: 'firmware', title: 'Noyau Linux', desc: 'Configuration intégrée (IKCONFIG) d’un noyau, informations d’un module .ko.', input: { target: TARGET, filter: t.str('regex') }, run: (a, c) => { const x = c.target(), f = rx(a.filter), k = ikconfig(x.data); if (k) return { text: k.split('\n').filter((l) => !f || f.test(l)).join('\n') }; if (x.isNative && x.program.elf) { const s = x.program.elf.sections.find((q: any) => q.name === '.modinfo') as any; if (s) return { data: { modinfo: modinfo(x.data.subarray(s.offset, s.offset + s.size)), symboles_importes: x.program.imports.length } }; } const banner = x.data.toString('latin1').match(/Linux version [^\x00\n]{10,300}/)?.[0]; return { data: banner ?? 'Ni configuration intégrée ni module de noyau.' }; } },
  {
    name: 'js', group: 'web', title: 'JavaScript', core: true, desc: 'Analyse (API, URL, imports, obfuscation), mise en forme, débundlage (webpack, Metro, Browserify, esbuild, Parcel…), graphe des modules et cycles, fonctions et appels, références à une variable, imports, exports (et leur comparaison), suivi d’un texte, désobfuscation statique sans exécution, source map, recherche, comparaison, routes (Expo Router, React Router, Vue, Angular, Next.js, serveur HTTP).',
    input: { target: TARGET, view: t.oneOf(['analyze', 'beautify', 'modules', 'module', 'graph', 'functions', 'refs', 'imports', 'exports', 'trace', 'deobfuscate', 'sourcemap', 'search', 'compare', 'unbundle', 'routes'] as const, 'vue', { def: 'analyze' }), name: t.str('module, fonction, variable (refs), texte (trace), ou position ligne:colonne (sourcemap)'), filter: t.str('regex'), other: t.str('autre fichier (compare) ou source map'), out: t.str('dossier ou fichier de sortie'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), src = text(x), f = rx(a.filter);
      const write = (p: string, data: string) => { c.session.need('write', 'l’écriture'); const o = c.session.path(p); if (existsSync(o)) throw new InputError(`« ${o} » existe déjà.`); mkdirSync(dirname(o), { recursive: true }); writeNew(o, data); return o; };
      const ub = () => x.slot('unbundle', () => wrapErr(() => unbundle(src)));
      switch (a.view) {
        case 'beautify': { const s = wrapErr(() => print(parseJs(src))); if (a.out) return { data: { fichier: write(a.out, s), lignes: s.split('\n').length } }; return { text: s }; }
        case 'modules': { const u = ub(); const p = page(u.modules.filter((m) => !f || f.test(`${m.id} ${m.name ?? ''} ${m.code}`)).map((m) => ({ id: m.id, nom: m.name ?? '', taille: m.code.length, dependances: m.deps.slice(0, 12).join(', ') })), a); return { data: p.data, limits: [...p.limits, `${u.kind}, ${u.modules.length} modules${u.entry ? `, entrée ${u.entry}` : ''}`] }; }
        case 'module': { const u = ub(), m = u.modules.find((q) => q.id === a.name) ?? u.modules.find((q) => q.name === a.name); if (!m) throw new InputError('Module introuvable (voir view=modules).'); return { text: `// ${m.id}${m.name ? ` (${m.name})` : ''} — dépendances : ${m.deps.join(', ') || 'aucune'}\n${m.code}` }; }
        case 'unbundle': { const u = ub(); if (!a.out) throw new InputError('Indiquez « out ».'); c.session.need('write', 'l’écriture'); const d = c.session.path(a.out); if (existsSync(d)) throw new InputError(`« ${d} » existe déjà.`); mkdirSync(d, { recursive: true }); for (const m of u.modules) { const n = safeSource(/\.(m?js|jsx|tsx?|json|css)$/.test(m.id) ? m.id : `${m.id}${m.name ? '-' + m.name.replace(/[^\w.-]/g, '_') : ''}.js`); const p = join(d, n.slice(0, 180)); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, m.code); } writeFileSync(join(d, 'modules.json'), JSON.stringify(u.modules.map((m) => ({ id: m.id, name: m.name, deps: m.deps })), null, 1)); return { data: { dossier: d, format: u.kind, modules: u.modules.length, entree: u.entry } }; }
        case 'graph': { const g = wrapErr(() => moduleGraph(src)), sel = a.name ? new Set([a.name]) : null; if (sel) { for (const e of g.edges) { if (e.from === a.name) sel.add(e.to); if (e.to === a.name) sel.add(e.from); } } const nodes = g.nodes.filter((n) => (!sel || sel.has(n.id)) && (!f || f.test(`${n.id} ${n.name ?? ''}`))); return { data: { type: g.kind, modules: g.nodes.length, liens: g.edges.length, racines: g.roots.slice(0, 40), cycles: g.cycles.slice(0, 40).map((c2) => c2.join(' → ')), externes: g.external.slice(0, 100), liste: nodes.slice(a.offset, a.offset + a.limit).map((n) => ({ id: n.id, nom: n.name ?? '', octets: n.size, utilise_par: n.in, utilise: n.out })), ...(sel ? { aretes: g.edges.filter((e) => e.from === a.name || e.to === a.name).map((e) => `${e.from} → ${e.to}`) } : {}) } }; }
        case 'functions': return page(wrapErr(() => jsFunctionList(src)).filter((q) => !f || f.test(q.name)).map((q) => ({ nom: q.name, position: q.line, octets: q.size, genre: q.kind, parametres: q.params, appelle: q.calls.slice(0, 12).join(', ') })), a);
        case 'refs': if (!a.name) throw new InputError('Indiquez name.'); return { data: wrapErr(() => jsReferences(src, a.name!)) };
        case 'imports': return page(wrapErr(() => jsImports(src)).filter((q) => !f || f.test(q.module)).map((q) => ({ module: q.module, genre: q.kind, noms: q.names.join(', '), position: q.line })), a);
        case 'exports': if (a.other) { const o = c.session.get(a.other), r = wrapErr(() => compareExports(src, o.data.toString('utf8'))); c.session.current = x; return { data: r }; } return page(wrapErr(() => jsExports(src)).filter((q) => !f || f.test(q.name)).map((q) => ({ nom: q.name, genre: q.kind, forme: q.shape, position: q.line })), a);
        case 'trace': if (!a.name) throw new InputError('Indiquez name (texte ou nom à suivre).'); return { data: wrapErr(() => traceSemantics(src, a.name!)) };
        case 'deobfuscate': { const r = wrapErr(() => deobfuscate(src)); if (a.out) return { data: { fichier: write(a.out, r.code), etapes: r.steps } }; return { text: r.code, limits: r.steps }; }
        case 'sourcemap': {
          let m: any;
          const inl = src.match(/\/\/[#@]\s*sourceMappingURL=(data:\S+)/)?.[1], ref = src.match(/\/\/[#@]\s*sourceMappingURL=(\S+)/)?.[1];
          if (/^\s*\{/.test(src) && src.includes('"mappings"')) m = readSourceMap(src); else if (a.other) m = readSourceMap(c.session.readFile(a.other).toString('utf8')); else if (inl) m = readSourceMap(inl); else if (ref && !/^https?:/.test(ref)) { try { m = readSourceMap(c.session.readFile(join(dirname(x.path), decodeURIComponent(ref))).toString('utf8')); } catch (e: any) { throw new InputError(`Source map « ${ref} » : ${e.message}`); } }
          if (!m) throw new InputError('Aucune source map (option other=fichier.map).');
          if (a.name) { const [l, col] = a.name.split(':').map(Number); return { data: original(m, l, col || 0) ?? 'position inconnue' }; }
          if (a.out) { c.session.need('write', 'l’écriture'); const d = c.session.path(a.out); if (existsSync(d)) throw new InputError(`« ${d} » existe déjà.`); mkdirSync(d, { recursive: true }); let n = 0; m.sources.forEach((s: string, i: number) => { const k = m.sourcesContent?.[i]; if (typeof k !== 'string') return; const p = join(d, safeSource(s).slice(0, 200)); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, k); n++; }); return { data: { dossier: d, sources: n, sans_contenu: m.sources.length - n } }; }
          return page(m.sources.map((s: string, i: number) => ({ source: s, octets: m.sourcesContent?.[i]?.length ?? '' })).filter((q: any) => !f || f.test(q.source)), a);
        }
        case 'search': { if (!f) throw new InputError('Indiquez « filter ».'); const ast = wrapErr(() => parseJs(src)), out: any[] = [], ln: number[] = [0]; for (let i = src.indexOf('\n'); i >= 0; i = src.indexOf('\n', i + 1)) ln.push(i + 1); const line = (p: number) => { let lo = 0, hi = ln.length - 1; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (ln[m] <= p) lo = m; else hi = m - 1; } return `${lo + 1}:${p - ln[lo]}`; }; walk(ast, (n) => { if (out.length > 3000) return false; const s = n.type === 'Identifier' ? n.name : n.type === 'Literal' && typeof n.value === 'string' ? n.value : n.type === 'TemplateElement' ? n.value.cooked : undefined; if (s !== undefined && f.test(s)) out.push({ position: line(n.start), genre: n.type === 'Identifier' ? 'identifiant' : 'chaîne', texte: String(s).slice(0, 160), contexte: src.slice(Math.max(0, n.start - 60), n.end + 60).replace(/\s+/g, ' ') }); }); return page(out, a); }
        case 'routes': { const r = wrapErr(() => jsRoutes(src)), p = page(r.routes.filter((q) => !f || f.test(q.route)).map((q) => ({ route: q.route, ...(q.methode ? { methode: q.methode } : {}), genre: q.genre, source: q.source, ...(q.fichier ? { fichier: q.fichier } : {}) })), a); return { data: p.data, limits: [...p.limits, `cadres reconnus : ${r.cadres.join(', ') || 'aucun'}`, ...(r.non_montrees ? [`${r.non_montrees} route(s) au-delà de 5 000 non listées`] : [])] }; }
        case 'compare': { if (!a.other) throw new InputError('Indiquez « other ».'); const o = c.session.get(a.other); const r = wrapErr(() => compareJs(src, o.data.toString('utf8'))); c.session.current = x; return { data: r }; }
      }
      return { data: analyzeJs(src), next: ['js view=modules', 'js view=deobfuscate', 'js view=beautify'] };
    },
  },
];
