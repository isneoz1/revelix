// Installeurs Inno Setup : table de lancement (ressource RCDATA 11111, ou « Inno » à 0x30 avant 5.1.5), données
// d'installation (setup-0) : identifiant de version, en-tête de chiffrement (6.5 et suivantes), bloc compressé (LZMA1
// ou zlib) découpé en segments à CRC32, en-tête TSetupHeader (chaînes de l'application, compteurs d'entrées), textes
// de licence et d'information, script [Code] compilé (Pascal Script, IFPS). Dispositions : jrsoftware/issrc (table
// générée dans innotab.ts) et innoextract pour les versions antérieures à 5.4.2. Les fichiers installés (setup-1) ne
// sont pas extraits ; c'est dit.
import { inflateSync } from 'node:zlib';
import { crc32 } from '../archive/crc.ts';
import { lzmaUntil } from '../archive/codecs.ts';
import { hex } from '../util/bin.ts';
import { INNO_LAYOUTS, type InnoLayout } from './innotab.ts';
import type { Pe } from './pe.ts';
import type { Packed, PackedFile } from './packed.ts';

const vnum = (s: string) => { const p = s.split('.').map(Number); return ((p[0] ?? 0) * 1_000_000 + (p[1] ?? 0) * 10_000 + (p[2] ?? 0) * 100 + (p[3] ?? 0)); };
// Identifiants de la table de lancement (innoextract, loader/offsets.cpp) et version minimale de chacun
const LDR_MAGICS: [string, string][] = [
  ['72446c507453303287655678', '1.2.10'], ['72446c507453303487655678', '4.0.0'], ['72446c507453303587655678', '4.0.3'],
  ['72446c507453303687655678', '4.0.10'], ['72446c507453303787655678', '4.1.6'], ['72446c507453cde6d77b0b2a', '5.1.5'], ['6e5335573764548aa1b0f6a', '5.1.5'],
];
interface Offsets { at: number; family: string; revision?: number; totalSize: number; exeOffset: number; exeSize: number; exeCrc: number; header: number; data: number; crcOk?: boolean }
function offsetsAt(b: Buffer, pos: number): Offsets | null {
  if (pos < 0 || pos + 40 > b.length) return null;
  const magic = b.toString('hex', pos, pos + 12), fam = LDR_MAGICS.find(([m]) => m === magic)?.[1];
  if (!fam) return null;
  let p = pos + 12;
  const u32 = () => { const v = b.readUInt32LE(p); p += 4; return v; }, i64 = () => { const v = Number(b.readBigInt64LE(p)); p += 8; return v; };
  let revision: number | undefined;
  if (vnum(fam) >= vnum('5.1.5')) revision = u32();
  if (revision === 2) {
    if (pos + 64 > b.length) return null;
    const totalSize = i64(), exeOffset = i64(), exeSize = u32(), exeCrc = u32(), header = i64(), data = i64(); u32();
    const crcOk = crc32(b.subarray(pos, p)) === b.readUInt32LE(p);
    return { at: pos, family: '6.5.0', revision, totalSize, exeOffset, exeSize, exeCrc, header, data, crcOk };
  }
  const totalSize = u32(), exeOffset = u32();
  if (vnum(fam) < vnum('4.1.6')) u32(); // taille compressée du programme d'installation
  const exeSize = u32(), exeCrc = u32();
  let msg = 0;
  if (vnum(fam) < vnum('4.0.0')) { msg = p; u32(); }
  const header = u32(), data = u32();
  let crcOk: boolean | undefined;
  if (vnum(fam) >= vnum('4.0.10')) crcOk = crc32(b.subarray(pos, p)) === b.readUInt32LE(p);
  void msg;
  return { at: pos, family: fam, revision, totalSize, exeOffset, exeSize, exeCrc, header, data, crcOk };
}
/** Bloc compressé : CRC32 de l'en-tête (taille stockée sur 32 ou 64 bits, drapeau), segments de 4096 octets précédés de leur CRC32. */
function readBlock(b: Buffer, pos: number, stored64: boolean, lzma: boolean, anomalies: string[]): { data: Buffer; end: number } {
  const hl = stored64 ? 9 : 5;
  if (pos + 4 + hl > b.length) throw new Error('bloc tronqué');
  const hcrc = b.readUInt32LE(pos), head = b.subarray(pos + 4, pos + 4 + hl);
  if (crc32(head) !== hcrc) throw new Error(`CRC32 de l’en-tête du bloc faux à ${hex(pos)}`);
  const size = stored64 ? Number(head.readBigInt64LE(0)) : head.readUInt32LE(0), compressed = head[hl - 1] !== 0;
  let p = pos + 4 + hl;
  const end = p + size;
  if (size < 0 || end > b.length) throw new Error(`bloc de ${size} octets hors du fichier`);
  const parts: Buffer[] = [];
  let bad = 0;
  while (p < end) {
    const c = b.readUInt32LE(p), len = Math.min(4096, end - p - 4);
    if (len <= 0) throw new Error('segment de bloc tronqué');
    const chunk = b.subarray(p + 4, p + 4 + len);
    if (crc32(chunk) !== c) bad++;
    parts.push(chunk); p += 4 + len;
  }
  if (bad) anomalies.push(`${bad} segment(s) du bloc à ${hex(pos)} au CRC32 faux`);
  const raw = Buffer.concat(parts);
  if (!compressed) return { data: raw, end };
  if (!lzma) return { data: inflateSync(raw), end };
  if (raw.length < 6) throw new Error('flux LZMA trop court');
  return { data: lzmaUntil(raw.subarray(5), raw[0], 512 << 20), end };
}

// Ordre des chaînes avant 5.4.2 (innoextract, setup/header.cpp)
function legacyLayout(v: number, unicode: boolean): { strings: string[]; ansiFirst: string[]; ansi: string[]; counts: string[]; leadBytes: boolean } {
  const s: string[] = [], a1: string[] = [], a2: string[] = [], ge = (x: string) => v >= vnum(x);
  s.push('AppName', 'AppVerName'); if (ge('1.3.0')) s.push('AppId'); s.push('AppCopyright'); if (ge('1.3.0')) s.push('AppPublisher', 'AppPublisherURL');
  if (ge('5.1.13')) s.push('AppSupportPhone'); if (ge('1.3.0')) s.push('AppSupportURL', 'AppUpdatesURL', 'AppVersion');
  s.push('DefaultDirName', 'DefaultGroupName'); if (!ge('3.0.0')) s.push('@UninstallIconName'); s.push('BaseFilename');
  if (ge('1.3.0') && !ge('5.2.5')) s.push('@LicenseText', '@InfoBeforeText', '@InfoAfterText');
  if (ge('1.3.3')) s.push('UninstallFilesDir'); if (ge('1.3.6')) s.push('UninstallDisplayName', 'UninstallDisplayIcon'); if (ge('1.3.14')) s.push('AppMutex');
  if (ge('3.0.0')) s.push('DefaultUserInfoName', 'DefaultUserInfoOrg'); if (ge('4.0.0')) s.push('DefaultUserInfoSerial');
  if (ge('4.0.0') && !ge('5.2.5')) s.push('@CompiledCodeText');
  if (ge('4.2.4')) s.push('AppReadmeFile', 'AppContact', 'AppComments', 'AppModifyPath');
  if (ge('5.3.8')) s.push('CreateUninstallRegKey'); if (ge('5.3.10')) s.push('Uninstallable');
  if (ge('5.2.5')) a2.push('LicenseText', 'InfoBeforeText', 'InfoAfterText');
  if (ge('5.2.1') && !ge('5.3.10')) a2.push('UninstallerSignature');
  if (ge('5.2.5')) a2.push('CompiledCodeText');
  const counts: string[] = [];
  if (ge('4.0.0')) counts.push('NumLanguageEntries'); if (ge('4.2.1')) counts.push('NumCustomMessageEntries'); if (ge('4.1.0')) counts.push('NumPermissionEntries');
  if (ge('2.0.0')) counts.push('NumTypeEntries', 'NumComponentEntries', 'NumTaskEntries');
  counts.push('NumDirEntries', 'NumFileEntries', 'NumFileLocationEntries', 'NumIconEntries', 'NumIniEntries', 'NumRegistryEntries', 'NumInstallDeleteEntries', 'NumUninstallDeleteEntries', 'NumRunEntries', 'NumUninstallRunEntries');
  return { strings: s, ansiFirst: a1, ansi: a2, counts, leadBytes: ge('2.0.6') && !unicode };
}

// ───── Script [Code] compilé (RemObjects Pascal Script, « IFPS ») ─────
const IFPS_EVENTS = ['INITIALIZESETUP', 'INITIALIZEWIZARD', 'DEINITIALIZESETUP', 'CURSTEPCHANGED', 'CURPAGECHANGED', 'CURINSTALLPROGRESSCHANGED', 'NEXTBUTTONCLICK', 'BACKBUTTONCLICK', 'CANCELBUTTONCLICK', 'SHOULDSKIPPAGE', 'PREPARETOINSTALL', 'REGISTERPREVIOUSDATA', 'CHECKPASSWORD', 'CHECKSERIAL', 'NEEDRESTART', 'UPDATEREADYMEMO', 'GETCUSTOMSETUPEXITCODE', 'INITIALIZEUNINSTALL', 'INITIALIZEUNINSTALLPROGRESSFORM', 'DEINITIALIZEUNINSTALL', 'CURUNINSTALLSTEPCHANGED', 'UNINSTALLNEEDRESTART', 'REGISTEREXTRACLOUDFILESMISSINGFILES'];
const IFPS_CALLS = ['EXEC', 'EXECASORIGINALUSER', 'SHELLEXEC', 'SHELLEXECASORIGINALUSER', 'DOWNLOADTEMPORARYFILE', 'DOWNLOADTEMPORARYFILESIZE', 'CREATEDOWNLOADPAGE', 'CREATEOLEOBJECT', 'GETACTIVEOLEOBJECT', 'REGWRITESTRINGVALUE', 'REGWRITEEXPANDSTRINGVALUE', 'REGWRITEDWORDVALUE', 'REGWRITEBINARYVALUE', 'REGDELETEKEYINCLUDINGSUBKEYS', 'REGDELETEVALUE', 'SAVESTRINGTOFILE', 'SAVESTRINGSTOFILE', 'LOADSTRINGFROMFILE', 'FILECOPY', 'DELETEFILE', 'DELTREE', 'RENAMEFILE', 'EXTRACTTEMPORARYFILE', 'EXTRACTTEMPORARYFILES', 'UNLOADDLL', 'LOADDLL', 'CALLDLLPROC', 'MSGBOX', 'SUPPRESSIBLEMSGBOX', 'TASKDIALOGMSGBOX', 'SETINISTRING', 'CREATEINPUTQUERYPAGE', 'CREATEINPUTFILEPAGE', 'ISADMIN', 'ISADMININSTALLMODE', 'GETSHA256OFFILE', 'GETMD5OFFILE', 'ISSIGVERIFY'];
function ifpsInfo(d: Buffer): any {
  if (d.length < 28 || d.toString('latin1', 0, 4) !== 'IFPS') return { format: 'inconnu (signature IFPS absente)', octets: d.length };
  const s = d.toString('latin1'), up = (x: string) => new RegExp(`(?:^|[^A-Z0-9_])${x}(?:[^A-Z0-9_]|$)`).test(s);
  const imports = [...new Set([...s.matchAll(/dll:([^\x00]{1,260})\x00([^\x00]{1,260})\x00/g)].map((m) => `${m[1]}!${m[2]}`))];
  // Chaînes UTF-16 du bytecode : à une position paire ou impaire, les deux alignements sont lus
  const u16 = [0, 1].flatMap((o) => [...d.toString('utf16le', o, o + ((d.length - o) & ~1)).matchAll(/[\x20-\x7e -ɏ]{6,}/g)].map((m) => m[0]));
  const ascii = [...s.matchAll(/[\x20-\x7e]{6,}/g)].map((m) => m[0]);
  const urls = [...new Set([...u16, ...ascii].flatMap((x) => x.match(/https?:\/\/[^\s"'<>)]+/g) ?? []))];
  return {
    format: 'Pascal Script compilé (IFPS)', version: d.readUInt32LE(4), types: d.readUInt32LE(8), procedures: d.readUInt32LE(12), variables: d.readUInt32LE(16), octets: d.length,
    fonctions_d_evenement: IFPS_EVENTS.filter(up), appels_notables: IFPS_CALLS.filter(up), ...(imports.length ? { imports_dll: imports.slice(0, 200) } : {}), ...(urls.length ? { adresses: urls.slice(0, 100) } : {}),
    note: 'lecture par les noms et chaînes du bytecode (pas de désassemblage complet)',
  };
}

/** Désinstalleur Inno Setup (unins???.exe) : « InUn » à 0x30 ; ses données sont dans le unins???.dat voisin. */
export const isInnoUninstaller = (b: Buffer) => b.length > 0x34 && b.readUInt32LE(0x30) === 0x6e556e49 && b.indexOf('Inno Setup') >= 0;
/** Installeur Inno Setup (ou fichier setup-0 isolé). */
export function innoSetup(b: Buffer, pe?: Pe): Packed | null {
  // Table de lancement : ressource 11111 (5.1.5 et suivantes), sinon « Inno » à 0x30 suivi de sa position et de son complément
  let off: Offsets | null = null;
  const r = pe?.resources.find((x) => x.type === 'RCDATA' && (x.name === '#11111' || x.name === '11111'));
  if (r) off = offsetsAt(b, r.off);
  if (!off && b.length > 0x40 && b.readUInt32LE(0x30) === 0x6f6e6e49) { const t = b.readUInt32LE(0x34); if ((t ^ b.readUInt32LE(0x38)) >>> 0 === 0xffffffff) off = offsetsAt(b, t); }
  if (!off) {
    // Désinstalleur (« InUn » à 0x30) : rien d'emporté ; ses formulaires Delphi restent lisibles (voir isInnoUninstaller)
    if (b.toString('latin1', 0, 22) !== 'Inno Setup Setup Data ') return null;
  }
  const anomalies: string[] = [], files: PackedFile[] = [];
  if (off?.crcOk === false) anomalies.push('CRC32 de la table de lancement faux');
  const h0 = off ? off.header : 0;
  if (h0 < 0 || h0 + 64 > b.length) return null;
  const id = b.toString('latin1', h0, h0 + 64).replace(/\0.*$/s, '');
  const m = id.match(/^(?:Inno Setup|My Inno Setup Extensions) Setup Data \(([\d.]+[a-z]?)\)(.*)$/);
  if (!m) { anomalies.push(`identifiant des données inconnu : « ${id.slice(0, 64)} »`); return { kind: 'Inno Setup', info: { format: 'installeur Inno Setup', identifiant: id, anomalies }, files, anomalies }; }
  const verStr = m[1].replace(/[a-z]$/, ''), v = vnum(verStr), unicode = /\((u|U)\)/.test(m[2]) || v >= vnum('6.0.0'), isx = /^My Inno/.test(id) || /ISX/.test(m[2]);
  let layout: InnoLayout | undefined = INNO_LAYOUTS[verStr];
  let note: string | undefined;
  if (!layout && v >= vnum('5.4.2')) {
    // Identifiant absent de la table : la disposition connue la plus proche par en dessous est supposée, et c'est dit
    const near = Object.keys(INNO_LAYOUTS).filter((k) => vnum(k) <= v).sort((x, y) => vnum(y) - vnum(x))[0];
    if (near) { layout = INNO_LAYOUTS[near]; note = `identifiant ${verStr} absent des dispositions connues : celle de ${near} est supposée`; anomalies.push(note); }
  }
  const info: any = {
    format: 'installeur Inno Setup', version: verStr, unicode, ...(isx ? { isx: true } : {}), identifiant: id,
    ...(off ? { table_de_lancement: { position: hex(off.at), famille: off.family, ...(off.revision ? { revision: off.revision } : {}), taille_totale: off.totalSize, programme: { position: hex(off.exeOffset), taille: off.exeSize, crc32: hex(off.exeCrc) }, donnees_0: hex(off.header), donnees_1: off.data ? hex(off.data) : 'disques séparés (setup-1.bin)', ...(off.crcOk !== undefined ? { crc_ok: off.crcOk } : {}) } } : { forme: 'fichier setup-0 isolé' }),
  };
  let p = h0 + 64;
  try {
    if (layout?.encryption) {
      const ecrc = b.readUInt32LE(p), eh = b.subarray(p + 4, p + 4 + 49);
      if (crc32(eh) !== ecrc) anomalies.push('CRC32 de l’en-tête de chiffrement faux');
      const use = eh[0];
      info.chiffrement = ['aucun', 'fichiers (mot de passe)', 'complet (en-têtes et fichiers, mot de passe)'][use] ?? `valeur ${use}`;
      if (use) info.chiffrement_details = { kdf_iterations: eh.readInt32LE(17), sel: eh.toString('hex', 1, 17) };
      p += 4 + 49;
      if (use === 2) { anomalies.push('en-têtes chiffrés (XChaCha20) : illisibles sans le mot de passe'); return { kind: 'Inno Setup', info: { ...info, anomalies }, files, anomalies }; }
    }
    const blk = readBlock(b, p, !!layout?.stored64, v >= vnum('4.1.6'), anomalies);
    const d = blk.data;
    let q = 0;
    const str = (wide: boolean) => { const n = d.readUInt32LE(q); q += 4; if (n > d.length - q) throw new Error(`chaîne de ${n} octets hors de l’en-tête à ${hex(q - 4)}`); const x = d.subarray(q, q + n); q += n; return wide ? x.toString('utf16le') : x.toString('latin1'); };
    const raw = (n: number) => { const x = d.subarray(q, q + n); q += n; return x; };
    const fields: Record<string, string> = {}, ansiBufs: Record<string, Buffer> = {};
    let counts: string[];
    if (layout) {
      for (const f of layout.strings) fields[f] = str(unicode);
      for (const f of layout.ansi) { const n = d.readUInt32LE(q); q += 4; ansiBufs[f] = raw(n); }
      if (!unicode) q += 32; // LeadBytes des versions ANSI
      counts = layout.counts;
    } else {
      if (v < vnum('1.3.0')) q += 4;
      const L = legacyLayout(v, unicode);
      for (const f of L.strings) { if (f.startsWith('@')) { const n = d.readUInt32LE(q); q += 4; ansiBufs[f.slice(1)] = raw(n); } else fields[f] = str(unicode); }
      for (const f of L.ansi) { const n = d.readUInt32LE(q); q += 4; ansiBufs[f] = raw(n); }
      if (L.leadBytes) q += 32;
      counts = L.counts;
      note = 'disposition d’avant 5.4.2 (d’après innoextract)';
    }
    const n: Record<string, number> = {};
    for (const c of counts) { n[c] = d.readInt32LE(q); q += 4; }
    const app = Object.fromEntries(Object.entries(fields).filter(([, x]) => x !== ''));
    info.application = app;
    const nice: Record<string, string> = { NumLanguageEntries: 'langues', NumCustomMessageEntries: 'messages', NumPermissionEntries: 'permissions', NumTypeEntries: 'types', NumComponentEntries: 'composants', NumTaskEntries: 'taches', NumDirEntries: 'dossiers', NumISSigKeyEntries: 'cles_issig', NumFileEntries: 'fichiers', NumFileLocationEntries: 'emplacements_de_donnees', NumIconEntries: 'raccourcis', NumIniEntries: 'entrees_ini', NumRegistryEntries: 'entrees_registre', NumInstallDeleteEntries: 'suppressions_installation', NumUninstallDeleteEntries: 'suppressions_desinstallation', NumRunEntries: 'executions', NumUninstallRunEntries: 'executions_desinstallation' };
    info.entrees = Object.fromEntries(Object.entries(n).map(([k, x]) => [nice[k] ?? k, x]));
    info.donnees_decompressees = d.length;
    for (const [k, x] of Object.entries(ansiBufs)) {
      if (!x.length) continue;
      if (k === 'CompiledCodeText') { files.push({ path: 'code/CompiledCode.ifps', size: x.length, method: 'script [Code] compilé (Pascal Script)', read: () => x }); info.code = ifpsInfo(x); continue; }
      const ext = x.toString('latin1', 0, 5) === '{\\rtf' ? 'rtf' : 'txt';
      files.push({ path: `textes/${k}.${ext}`, size: x.length, read: () => x });
    }
    if (n.NumFileEntries) anomalies.push(`${n.NumFileEntries} fichier(s) installé(s) non extraits : seuls l’en-tête, les textes et le script [Code] sont lus (innoextract extrait les fichiers)`);
  } catch (e: any) { anomalies.push(`en-tête illisible : ${e.message}`); }
  if (note) info.disposition = note;
  return { kind: 'Inno Setup', info: { ...info, anomalies }, files, anomalies };
}
