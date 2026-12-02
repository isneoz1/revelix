// Décodage automatique selon la nature du fichier : un seul point d'entrée pour tous les formats structurés.
import { mediaInfo } from './media.ts';
import { arrow, avro, Ese, hdf5, isLevelTable, levelLog, levelTable, orc, parquet } from './tables.ts';
import { btsnoop, dicom, djvu, dsStore, evt, hprof, kernelDump, keyFile, mailInfo, mobi, npy, rtf, sqliteWal, tflite, vbmeta } from './datafiles.ts';
import { asl, binaryCookies, bsm, mlocate, msiecf, prefetch, systemdJournal, tzif, utmp } from './artefacts.ts';
import { gameInfo } from './game.ts';
import { aeaInfo } from '../archive/extra.ts';
import { ocamlBytecode } from '../managed/ocaml.ts';
import { bink, dds, glb, ktx, vkPipelineCache, type AssetInfo } from './assets.ts';
import { megaDrive, n64Rom, ndsLayout } from './roms.ts';
import { labview, rsrcAll } from './labview.ts';
import { denoAt, denoStandalone } from './deno.ts';
import { packedOf } from '../archive/archive.ts';
import { oneNote } from './packed.ts';
import { autoitScript } from './autoit.ts';
import { innoSetup } from './inno.ts';
import { identify } from './identify.ts';
import { auditd, k8sAudit } from './auditlog.ts';

const ASSETS: Record<string, (b: Buffer) => AssetInfo> = { dds, ktx, glb, bink, vkcache: vkPipelineCache };
/** Ressource à régions : faits d'en-tête, régions déclarées (extractibles par unpack) et désaccords. */
function assetView(b: Buffer, type: string): any | null {
  const f = ASSETS[type];
  if (!f) return null;
  const r = f(b);
  return { ...r.info, regions: r.regions.map((x) => ({ chemin: x.path, decalage: '0x' + x.off.toString(16), taille: x.size })), ...(r.anomalies.length ? { anomalies: r.anomalies } : {}) };
}

export interface DecodeOpts { rows?: number; table?: string }
const KEYS = new Set(['sshpub', 'sshkey', 'ppk', 'jks', 'jceks', 'kdbx', 'kdb', 'luks', 'bitlocker', 'age', 'openssl', 'pgp', 'keychain']);
/** Structure décodée, ou null si ce type n'a pas de décodeur dédié. */
export function structured(b: Buffer, type: string, name = '', o: DecodeOpts = {}): any | null {
  const rows = o.rows ?? 20;
  try {
    const a = assetView(b, type);
    if (a) return a;
    const m = mediaInfo(b, type);
    if (m) return m;
    if (KEYS.has(type)) return keyFile(b, type);
    switch (type) {
      case 'ocaml': return ocamlBytecode(b, rows > 20 ? rows : 300);
      case 'parquet': return parquet(b, rows);
      case 'avro': return avro(b, rows);
      case 'orc': return orc(b);
      case 'arrow': return arrow(b, rows);
      case 'hdf5': return hdf5(b, Math.max(rows, 500));
      case 'esedb': { const e = new Ese(b); if (!o.table) return e.info(); const l: any[] = []; for (const r of e.rows(o.table, rows)) { l.push(r); if (l.length >= rows) break; } return { table: o.table, colonnes: e.tables.find((t) => t.name === o.table)!.cols.map((c) => `${c.name} ${Ese.TYPES[c.type] ?? c.type}`), lignes: l }; }
      case 'leveldb': return isLevelTable(b) ? levelTable(b, Math.max(rows, 100)) : levelLog(b, Math.max(rows, 100));
      case 'npy': return npy(b);
      case 'tflite': { const { liste, ...r } = tflite(b); return { ...r, premiers_tenseurs: liste.slice(0, Math.max(rows, 40)) }; }
      case 'dicom': return dicom(b);
      case 'evt': return evt(b, Math.max(rows, 200));
      case 'dump64': case 'dump32': return kernelDump(b);
      case 'dsstore': return dsStore(b);
      case 'sqlitewal': return sqliteWal(b);
      case 'hprof': return hprof(b);
      case 'rtf': return rtf(b).info;
      case 'eml': case 'mbox': return mailInfo(b);
      case 'mobi': return mobi(b);
      case 'djvu': return djvu(b);
      case 'btsnoop': return btsnoop(b, Math.max(rows, 300));
      case 'vbmeta': return vbmeta(b);
      case 'aea': return aeaInfo(b);
      case 'prefetch': return prefetch(b);
      case 'cookies': return binaryCookies(b);
      case 'asl': return asl(b, Math.max(rows, 200));
      case 'bsm': return bsm(b, Math.max(rows, 200));
      case 'mlocate': return mlocate(b, Math.max(rows, 500));
      case 'msiecf': return msiecf(b, Math.max(rows, 300));
      case 'tzif': return tzif(b);
      case 'utmp': return utmp(b);
      case 'journal': return systemdJournal(b, Math.max(rows, 200));
      case 'md': return megaDrive(b);
      case 'n64': return n64Rom(b);
      case 'nds': { const r = ndsLayout(b); return { ...r.info, contenu: r.files.map((f) => ({ chemin: f.path, decalage: '0x' + f.off.toString(16), taille: f.size, role: f.role, ...(f.extra ?? {}) })) }; }
      case 'labview': return labview(b);
      case 'auditd': return auditd(b.toString('utf8'), Math.max(rows, 50));
      case 'k8saudit': return k8sAudit(b.toString('utf8'), Math.max(rows, 50));
    }
    if ((type === 'pe' || type === 'elf' || type === 'macho') && denoAt(b) >= 0) return denoStandalone(b, Math.max(rows, 200)).info;
    if (type === 'pe' && rsrcAll(b).length) return labview(b);
    if (/^(pe|elf|macho|dotnet)$/.test(type)) { const pk = packedOf(b, type); if (pk) return pk.info; }
    if (type === 'innosetup') return innoSetup(b)?.info ?? null;
    if (type === 'a3x') return autoitScript(b)?.info ?? null;
    if (type === 'onenote') return oneNote(b, (d) => identify(d, '')).info;
    const g = gameInfo(b, type);
    if (g) return g;
    if (type === 'data' && /\.(ldb|sst)$/i.test(name) && isLevelTable(b)) return levelTable(b, Math.max(rows, 100));
    if (type === 'data' && /^(\d{6}\.log|MANIFEST-\d{6})$/i.test(name.split(/[\\/]/).pop() ?? '')) return levelLog(b, Math.max(rows, 100));
    return null;
  } catch (e: any) { if (e instanceof RangeError || e instanceof TypeError || e instanceof SyntaxError || /ERR_OUT_OF_RANGE|ERR_BUFFER_OUT_OF_BOUNDS|ERR_INVALID_ARG/.test(e?.code ?? '')) throw new Error(`Données tronquées ou abîmées (${type})`); throw e; }
}
