// Micrologiciels : table de vecteurs ARM M-profile et RISC-V (mtvec), partition NVS d'ESP-IDF, image Qualcomm MBN
// (segment de hachage, empreintes vérifiées), conteneurs Apple Image4 (IMG4, IM4P, IM4M, IM4R), exécutables uClinux
// bFLT. Lecture seule, rien n'est exécuté ni déchiffré ; chaque anomalie est dite.
import { createHash } from 'node:crypto';
import { crc32 } from 'node:zlib';
import { hex } from '../util/bin.ts';
import { parseAsn1, val, certInfo, type Asn1 } from './asn1.ts';

const u32le = (b: Buffer, o: number) => (o + 4 <= b.length ? b.readUInt32LE(o) : undefined);

// ───── ARM M-profile ─────
export type ArmProfile = 'v6m' | 'v7m' | 'v8m-base' | 'v8m-main';
const SYS: [number, string, ArmProfile[]][] = [
  [1, 'Reset', ['v6m', 'v7m', 'v8m-base', 'v8m-main']], [2, 'NMI', ['v6m', 'v7m', 'v8m-base', 'v8m-main']], [3, 'HardFault', ['v6m', 'v7m', 'v8m-base', 'v8m-main']],
  [4, 'MemManage', ['v7m', 'v8m-main']], [5, 'BusFault', ['v7m', 'v8m-main']], [6, 'UsageFault', ['v7m', 'v8m-main']], [7, 'SecureFault', ['v8m-main']],
  [11, 'SVCall', ['v6m', 'v7m', 'v8m-base', 'v8m-main']], [12, 'DebugMonitor', ['v7m', 'v8m-main']], [14, 'PendSV', ['v6m', 'v7m', 'v8m-base', 'v8m-main']], [15, 'SysTick', ['v6m', 'v7m', 'v8m-base', 'v8m-main']],
];
/** Numéros d'interruption → noms, d'après un fichier CMSIS-SVD (<interrupt><name>…</name><value>n</value>). */
export function svdInterrupts(xml: string, maxNodes = 200_000): Map<number, string> {
  const out = new Map<number, string>();
  let n = 0;
  for (const m of xml.matchAll(/<interrupt>([\s\S]*?)<\/interrupt>/g)) {
    if (++n > maxNodes) break;
    const name = /<name>\s*([^<]+?)\s*<\/name>/.exec(m[1])?.[1], v = /<value>\s*(\d+)\s*<\/value>/.exec(m[1])?.[1];
    if (name && v !== undefined && !out.has(Number(v))) out.set(Number(v), name);
  }
  return out;
}
/** Table de vecteurs ARM M-profile : pile initiale, exceptions du système selon le profil, interruptions externes
 *  jusqu'à la première entrée invraisemblable ; gestionnaires sans bit Thumb, hors image, ou partagés (talon par défaut). */
export function armVectors(b: Buffer, o: { base: number; offset?: number; profile?: ArmProfile | 'auto'; irqNames?: Map<number, string>; maxIrq?: number }): any {
  const off = o.offset ?? 0, base = o.base, end = base + b.length, anomalies: string[] = [];
  if (off + 64 > b.length) throw new Error('table de vecteurs : moins de 16 entrées lisibles');
  const sp = u32le(b, off)!, profile = o.profile && o.profile !== 'auto' ? o.profile : undefined;
  const inImage = (a: number) => a >= base && a < end;
  const handler = (a: number) => (a === 0 ? 'inutilisé (0)' : `${hex((a & ~1) >>> 0)}${a & 1 ? '' : ' (bit Thumb absent)'}${inImage(a & ~1) ? '' : ' (hors image)'}`);
  if (sp & 3) anomalies.push(`pile initiale ${hex(sp)} non alignée sur 4 octets`);
  const rows: any[] = [], uses = new Map<number, string[]>();
  const note = (slot: string, a: number) => { if (!a) return; if (!(a & 1)) anomalies.push(`${slot} : bit Thumb absent (${hex(a)}), le processeur lèverait une faute`); if (!inImage(a & ~1)) anomalies.push(`${slot} : gestionnaire hors de l’image (${hex(a)})`); const k = (a & ~1) >>> 0; uses.set(k, [...(uses.get(k) ?? []), slot]); };
  for (const [i, name, prof] of SYS) {
    const a = u32le(b, off + 4 * i)!, applies = !profile || prof.includes(profile);
    if (!applies && a === 0) continue;
    rows.push({ entree: i, nom: name + (!profile && prof.length < 4 ? ` (${prof.join(', ')})` : !applies ? ` (hors profil ${profile})` : ''), gestionnaire: handler(a) });
    note(name, a);
  }
  for (const i of [8, 9, 10, 13]) { const a = u32le(b, off + 4 * i)!; if (a) anomalies.push(`entrée réservée ${i} non nulle (${hex(a)})`); }
  // Interruptions externes : tant que l'entrée est nulle ou un gestionnaire Thumb plausible dans l'image
  const max = Math.min(o.maxIrq ?? 496, Math.floor((b.length - off) / 4) - 16);
  let irqs = 0, zeros = 0;
  for (let n = 0; n < max; n++) {
    const a = u32le(b, off + 64 + 4 * n)!;
    if (a !== 0 && (!(a & 1) || !inImage(a & ~1))) break;
    zeros = a === 0 ? zeros + 1 : 0;
    if (zeros > 32) break;
    irqs = n + 1;
  }
  irqs -= Math.min(zeros, irqs);
  const irqRows = Array.from({ length: irqs }, (_, n) => { const a = u32le(b, off + 64 + 4 * n)!; note(`IRQ${n}`, a); return { entree: 16 + n, irq: n, nom: o.irqNames?.get(n) ?? null, gestionnaire: handler(a) }; });
  const shared = [...uses].filter(([, l]) => l.length > 1).map(([a, l]) => ({ gestionnaire: hex(a), entrees: l.length, liste: l.length > 12 ? `${l.slice(0, 12).join(', ')} … (${l.length})` : l.join(', ') })).sort((m, n) => n.entrees - m.entrees);
  return {
    architecture: `ARM M-profile${profile ? ` (${profile})` : ' (profil non précisé : entrées propres à v7-M/v8-M signalées)'}`, base: hex(base), decalage_table: hex(off), pile_initiale: hex(sp), reset: handler(u32le(b, off + 4)!),
    exceptions: rows, interruptions: irqRows.length, liste_interruptions: irqRows,
    ...(shared.length ? { gestionnaires_partages: shared } : {}),
    ...(o.irqNames ? { noms_svd: `${irqRows.filter((r) => r.nom).length} sur ${irqRows.length} interruptions nommées (SVD)` } : {}),
    anomalies,
  };
}

// ───── RISC-V : table de sauts de mtvec (mode vectorisé) ─────
const sx = (v: number, bits: number) => (v << (32 - bits)) >> (32 - bits);
/** Saut d'une case : JAL x0, C.J, ou AUIPC + JALR x0 (deux cases) ; null si l'instruction n'est pas un saut. */
function rvJump(b: Buffer, o: number, pc: number): { target: number; how: string; size: number } | null {
  if (o + 2 > b.length) return null;
  const h = b.readUInt16LE(o);
  if ((h & 0xe003) === 0xa001) { // C.J
    const imm = (((h >> 12) & 1) << 11) | (((h >> 11) & 1) << 4) | (((h >> 9) & 3) << 8) | (((h >> 8) & 1) << 10) | (((h >> 7) & 1) << 6) | (((h >> 6) & 1) << 7) | (((h >> 3) & 7) << 1) | (((h >> 2) & 1) << 5);
    return { target: (pc + sx(imm, 12)) >>> 0, how: 'c.j', size: 2 };
  }
  if (o + 4 > b.length || (h & 3) !== 3) return null;
  const i = b.readUInt32LE(o), op = i & 0x7f, rd = (i >> 7) & 31;
  if (op === 0x6f && rd === 0) { const imm = (((i >>> 31) & 1) << 20) | (((i >> 12) & 0xff) << 12) | (((i >> 20) & 1) << 11) | (((i >> 21) & 0x3ff) << 1); return { target: (pc + sx(imm, 21)) >>> 0, how: 'jal', size: 4 }; }
  if (op === 0x17 && o + 8 <= b.length) {
    const j = b.readUInt32LE(o + 4);
    if ((j & 0x7f) === 0x67 && ((j >> 12) & 7) === 0 && ((j >> 7) & 31) === 0 && ((j >> 15) & 31) === rd) return { target: (pc + (i & 0xfffff000) + sx(j >>> 20, 12)) >>> 0, how: 'auipc + jalr', size: 8 };
  }
  return null;
}
const RV_IRQ: Record<number, string> = { 1: 'logicielle (S)', 3: 'logicielle (M)', 5: 'minuterie (S)', 7: 'minuterie (M)', 9: 'externe (S)', 11: 'externe (M)' };
export function riscvVectors(b: Buffer, o: { base: number; offset?: number; slots?: number }): any {
  const off = o.offset ?? 0, max = Math.min(o.slots ?? 64, Math.floor((b.length - off) / 4)), slots: any[] = [], anomalies: string[] = [];
  let skip = 0;
  for (let n = 0; n < max; n++) {
    if (skip) { skip--; continue; }
    const at = off + 4 * n, j = rvJump(b, at, o.base + at);
    if (!j) { if (n === 0) anomalies.push('la première case n’est pas un saut : mode direct (une seule adresse de piège) ou mauvais décalage'); break; }
    if (j.size === 8) skip = 1;
    slots.push({ case: n, adresse: hex(o.base + at), saut: j.how, vers: hex(j.target), role: n === 0 ? 'exceptions (trap_entry)' : RV_IRQ[n] ? `interruption ${RV_IRQ[n]}` : `interruption ${n}`, ...(j.target < o.base || j.target >= o.base + b.length ? { anomalie: 'cible hors de l’image' } : {}) });
  }
  const tgt = new Map<string, number>();
  for (const s of slots) tgt.set(s.vers, (tgt.get(s.vers) ?? 0) + 1);
  return {
    architecture: 'RISC-V (mtvec vectorisé)', base: hex(o.base), decalage_table: hex(off), trap_entry_address: slots[0]?.vers ?? null, reset_code_address: null,
    cases: slots.length, liste: slots, gestionnaires_partages: [...tgt].filter(([, n]) => n > 1).map(([a, n]) => ({ gestionnaire: a, cases: n })), anomalies,
  };
}

// ───── ESP-IDF NVS ─────
const nvsCrc = (d: Buffer) => crc32(d, 0xffffffff) >>> 0;
const NVS_TYPES: Record<number, string> = { 0x01: 'u8', 0x11: 'i8', 0x02: 'u16', 0x12: 'i16', 0x04: 'u32', 0x14: 'i32', 0x08: 'u64', 0x18: 'i64', 0x21: 'chaîne', 0x41: 'blob (v1)', 0x42: 'données de blob (v2)', 0x48: 'index de blob (v2)' };
const PAGE_STATE: Record<number, string> = { 0xffffffff: 'vierge', 0xfffffffe: 'active', 0xfffffffc: 'pleine', 0xfffffff8: 'en libération', 0xfffffff0: 'corrompue', 0: 'invalide' };
/** Partition NVS (v1 et v2) : pages et leurs CRC, espaces de noms, entrées typées (entiers, chaînes, blobs v1, blobs v2
 *  reconstitués depuis leurs morceaux), reprise case par case après un en-tête abîmé, pages chiffrées signalées. */
export function espNvs(b: Buffer, o: { maxValue?: number } = {}): any {
  if (b.length < 4096) throw new Error('NVS : moins d’une page (4 096 octets)');
  const maxValue = o.maxValue ?? 256, pages: any[] = [], items: any[] = [], anomalies: string[] = [], ns = new Map<number, string>([[0, '(espaces de noms)']]);
  type Blob = { chunks: Map<number, Buffer>; index?: { size: number; count: number; start: number } };
  const blobParts = new Map<string, Blob>(), blob = (k: string): Blob => { let r = blobParts.get(k); if (!r) blobParts.set(k, (r = { chunks: new Map() })); return r; };
  const show = (d: Buffer, text: boolean) => (text ? JSON.stringify(d.toString('utf8').replace(/\0+$/, '')).slice(0, maxValue) : d.length > maxValue / 2 ? `${d.subarray(0, maxValue / 2).toString('hex')}… (${d.length} octets)` : d.toString('hex'));
  for (let p = 0; p + 4096 <= b.length; p += 4096) {
    const pg = b.subarray(p, p + 4096), state = pg.readUInt32LE(0), seq = pg.readUInt32LE(4), ver = pg[8], crcOk = nvsCrc(pg.subarray(4, 28)) === pg.readUInt32LE(28);
    if (state === 0xffffffff && pg.every((x) => x === 0xff)) { pages.push({ page: p / 4096, etat: 'vierge' }); continue; }
    const known = state in PAGE_STATE;
    if (!known) {
      // Ni état connu ni CRC : page chiffrée (XTS-AES, octets d'apparence aléatoire) ou abîmée
      const distinct = new Set(pg.subarray(0, 256)).size;
      pages.push({ page: p / 4096, etat: distinct > 200 ? 'chiffrée (XTS-AES) ou illisible' : 'état inconnu', crc_en_tete: crcOk ? 'juste' : 'faux' });
      anomalies.push(`page ${p / 4096} : ${distinct > 200 ? 'contenu d’apparence aléatoire (NVS chiffré ?), non décodé' : `état ${hex(state)} inconnu, non décodée`}`);
      continue;
    }
    pages.push({ page: p / 4096, etat: PAGE_STATE[state], sequence: seq, version: ver === 0xff ? 1 : ver === 0xfe ? 2 : `0x${ver.toString(16)}`, crc_en_tete: crcOk ? 'juste' : 'FAUX' });
    if (!crcOk) anomalies.push(`page ${p / 4096} : CRC de l’en-tête faux`);
    let skip = 0;
    for (let i = 0; i < 126; i++) {
      if (skip) { skip--; continue; }
      const st = (pg[32 + (i >> 2)] >> ((i & 3) * 2)) & 3;
      if (st !== 2) continue; // 3 vide, 0 effacée
      const e = pg.subarray(64 + i * 32, 96 + i * 32), nsIdx = e[0], type = e[1], span = e[2], chunk = e[3], key = e.toString('utf8', 8, 24).replace(/\0[\s\S]*$/, '');
      const okCrc = nvsCrc(Buffer.concat([e.subarray(0, 4), e.subarray(8, 32)])) === e.readUInt32LE(4);
      if (!okCrc || !(type in NVS_TYPES) || span < 1 || i + span > 126) { anomalies.push(`page ${p / 4096}, case ${i} : en-tête d’entrée ${okCrc ? 'incohérent' : 'au CRC faux'}, case ignorée (reprise à la suivante)`); continue; }
      skip = span - 1;
      const nsName = ns.get(nsIdx) ?? `#${nsIdx}`;
      const base = { page: p / 4096, case: i, espace: nsName, cle: key, type: NVS_TYPES[type] };
      if (type <= 0x18 && (type & 0x0f) <= 8 && type !== 0x21) {
        const w = type & 0x0f, signed = !!(type & 0x10), v = w === 8 ? (signed ? e.readBigInt64LE(24) : e.readBigUInt64LE(24)).toString() : String(signed ? e.readIntLE(24, w) : e.readUIntLE(24, w));
        if (nsIdx === 0) ns.set(Number(v), key);
        items.push({ ...base, valeur: v });
        continue;
      }
      if (type === 0x48) { blob(`${nsIdx}/${key}`).index = { size: e.readUInt32LE(24), count: e[28], start: e[29] }; items.push({ ...base, valeur: `blob de ${e.readUInt32LE(24)} octets en ${e[28]} morceau(x)` }); continue; }
      // Chaîne, blob v1, morceau de blob v2 : taille, CRC des données, données dans les cases suivantes
      const size = e.readUInt16LE(24), dcrc = e.readUInt32LE(28), data = pg.subarray(96 + i * 32, 96 + i * 32 + size), dataOk = size <= (span - 1) * 32 && nvsCrc(data) === dcrc;
      if (!dataOk) anomalies.push(`page ${p / 4096}, case ${i} (${key}) : CRC des données faux`);
      if (type === 0x42) { blob(`${nsIdx}/${key}`).chunks.set(chunk, Buffer.from(data)); continue; }
      items.push({ ...base, taille: size, valeur: show(data, type === 0x21), ...(dataOk ? {} : { anomalie: 'CRC des données faux' }) });
    }
  }
  // Blobs v2 : morceaux réunis dans l'ordre de l'index
  for (const [k, r] of blobParts) {
    if (!r.index) { anomalies.push(`${k} : morceaux de blob sans index`); continue; }
    const parts: Buffer[] = [];
    let missing = 0;
    for (let c = r.index.start; c < r.index.start + r.index.count; c++) { const d = r.chunks.get(c); if (d) parts.push(d); else missing++; }
    const all = Buffer.concat(parts), [nsIdx, key] = [Number(k.split('/')[0]), k.slice(k.indexOf('/') + 1)];
    items.push({ espace: ns.get(nsIdx) ?? `#${nsIdx}`, cle: key, type: 'blob (v2, reconstitué)', taille: all.length, valeur: show(all, false), ...(missing || all.length !== r.index.size ? { anomalie: `${missing} morceau(x) manquant(s), ${all.length} octets sur ${r.index.size}` } : {}) });
  }
  return { pages: pages.length, pages_detail: pages, espaces_de_noms: [...ns].filter(([i]) => i).map(([i, n]) => ({ index: i, nom: n })), entrees: items.filter((q) => q.espace !== '(espaces de noms)').length, liste: items.filter((q) => q.espace !== '(espaces de noms)'), anomalies };
}

// ───── Qualcomm MBN ─────
const PT_NULL = 0, SEG_HASH = 2, SEG_HDR = 7;
/** Image Qualcomm signée (ELF avec segment de hachage, en-tête MBN v3, v5, v6 ou v7) : en-tête, empreinte de chaque
 *  segment recalculée et comparée, signatures et chaînes de certificats (OU : SW_ID, HW_ID…). Format brut v3 aussi. */
export function qcomMbn(b: Buffer): any {
  if (b.readUInt32BE(0) !== 0x7f454c46) return mbnRaw(b);
  const is64 = b[4] === 2, le = b[5] === 1;
  if (!le) throw new Error('MBN : ELF gros-boutiste non pris en charge');
  const phoff = is64 ? Number(b.readBigUInt64LE(0x20)) : b.readUInt32LE(0x1c), phsz = b.readUInt16LE(is64 ? 0x36 : 0x2a), phn = b.readUInt16LE(is64 ? 0x38 : 0x2c);
  const ph = Array.from({ length: phn }, (_, i) => { const q = phoff + i * phsz; return is64 ? { type: b.readUInt32LE(q), flags: b.readUInt32LE(q + 4), off: Number(b.readBigUInt64LE(q + 8)), vaddr: Number(b.readBigUInt64LE(q + 16)), filesz: Number(b.readBigUInt64LE(q + 32)) } : { type: b.readUInt32LE(q), off: b.readUInt32LE(q + 4), vaddr: b.readUInt32LE(q + 8), filesz: b.readUInt32LE(q + 16), flags: b.readUInt32LE(q + 24) }; });
  const segType = (f: number) => (f >>> 24) & 7, hs = ph.findIndex((p) => p.type === PT_NULL && segType(p.flags) === SEG_HASH);
  if (hs < 0) return { format: 'ELF sans segment de hachage Qualcomm', segments: ph.length, remarque: 'image non signée au format MBN (ou autre famille de puces)' };
  const h = ph[hs], o = h.off, ver = b.readUInt32LE(o + 4), w = (k: number) => b.readUInt32LE(o + 4 * k);
  let hdrSize: number, hashSize: number, algo: 'sha256' | 'sha384', parts: { name: string; size: number }[], extra: any = {};
  if (ver === 3) { hdrSize = 40; hashSize = w(5); algo = 'sha256'; parts = [{ name: 'empreintes', size: hashSize }, { name: 'signature', size: w(7) }, { name: 'chaîne de certificats', size: w(9) }]; extra = { adresse_flash: hex(w(2)), adresse_destination: hex(w(3)) }; }
  else if (ver === 5 || ver === 6) {
    hdrSize = ver === 5 ? 40 : 48; hashSize = w(5); algo = ver === 5 ? 'sha256' : 'sha384';
    parts = [...(ver === 6 ? [{ name: 'métadonnées Qualcomm', size: w(10) }, { name: 'métadonnées OEM', size: w(11) }] : []), { name: 'empreintes', size: hashSize }, { name: 'signature Qualcomm', size: w(2) }, { name: 'chaîne Qualcomm', size: w(3) }, { name: 'signature OEM', size: w(7) }, { name: 'chaîne OEM', size: w(9) }];
  } else if (ver === 7) {
    hdrSize = 64; hashSize = w(5); algo = w(14) === 2 ? 'sha256' : 'sha384';
    parts = [{ name: 'métadonnées Qualcomm', size: w(3) }, { name: 'métadonnées OEM', size: w(4) }, { name: 'empreintes', size: hashSize }, { name: 'signature Qualcomm', size: w(6) }, { name: 'chaîne Qualcomm', size: w(7) }, { name: 'signature OEM', size: w(8) }, { name: 'chaîne OEM', size: w(9) }];
    extra = { metadonnees_communes: { version: `${w(10)}.${w(11)}`, software_id: hex(w(12)), software_id_secondaire: hex(w(13)), algorithme: w(14) === 2 ? 'SHA-256' : w(14) === 3 ? 'SHA-384' : `#${w(14)}`, registre_de_mesure: w(15) } };
  } else return { format: 'MBN', version: ver, remarque: `version d’en-tête ${ver} inconnue : structure non décodée` };
  // Empreintes : une par en-tête de programme (0 : en-têtes ELF ; segment de hachage : zéros)
  const dlen = algo === 'sha256' ? 32 : 48, at = new Map<string, number>();
  let q = o + hdrSize;
  for (const p of parts) { at.set(p.name, q); q += p.size; }
  const hashesAt = at.get('empreintes')!, n = Math.floor(hashSize / dlen), checks: any[] = [];
  let ok = 0, bad = 0;
  for (let i = 0; i < Math.min(n, ph.length); i++) {
    const want = b.subarray(hashesAt + i * dlen, hashesAt + (i + 1) * dlen), p = ph[i];
    if (i === hs) { checks.push({ segment: i, nature: 'segment de hachage', empreinte: 'non couvert (lui-même)' }); continue; }
    if (!p.filesz || want.every((x) => x === 0)) { checks.push({ segment: i, nature: segType(p.flags) === SEG_HDR ? 'en-têtes ELF' : 'sans données', empreinte: want.every((x) => x === 0) ? 'vide' : 'déclarée sans données' }); continue; }
    if (p.off + p.filesz > b.length) { bad++; checks.push({ segment: i, empreinte: 'segment tronqué dans le fichier' }); continue; }
    const got = createHash(algo).update(b.subarray(p.off, p.off + p.filesz)).digest();
    if (got.equals(want)) ok++; else bad++;
    checks.push({ segment: i, nature: segType(p.flags) === SEG_HDR ? 'en-têtes ELF' : `chargé à ${hex(p.vaddr)}`, taille: p.filesz, empreinte: got.equals(want) ? 'juste' : 'FAUSSE (contenu modifié)' });
  }
  const chain = (name: string) => { const s = at.get(name), size = parts.find((x) => x.name === name)?.size ?? 0; return s !== undefined && size ? certs(b.subarray(s, s + size)) : []; };
  const ou = (l: any[]) => l.flatMap((c) => String(c.sujet).match(/OU=\d\d [0-9A-F]+ [A-Z_]+/g) ?? []);
  const qc = chain('chaîne Qualcomm'), oem = chain('chaîne OEM').length ? chain('chaîne OEM') : chain('chaîne de certificats');
  return {
    format: `Qualcomm MBN v${ver} (ELF ${is64 ? '64' : '32'} bits)`, segment_de_hachage: { index: hs, decalage: hex(o), taille: h.filesz, algorithme: algo.toUpperCase() }, ...extra,
    sections: parts.map((p) => ({ partie: p.name, taille: p.size })), empreintes: { justes: ok, fausses: bad, detail: checks },
    ...(qc.length ? { chaine_qualcomm: qc } : {}), ...(oem.length ? { chaine_oem: oem } : {}), ...(ou([...qc, ...oem]).length ? { champs_ou: ou([...qc, ...oem]) } : {}),
    remarque: 'signatures non vérifiées (clés racines des fabricants absentes) ; seules les empreintes des segments le sont',
    ...(bad ? { alerte: `${bad} segment(s) ne correspondent plus à leur empreinte signée` } : {}),
  };
}
/** En-tête MBN brut v3 (anciens chargeurs SBL/APPSBL), 40 octets en tête du fichier. */
function mbnRaw(b: Buffer): any {
  const w = (k: number) => b.readUInt32LE(4 * k);
  if (b.length < 40 || w(1) !== 3 || w(4) !== w(5) + w(7) + w(9)) throw new Error('ni ELF signé Qualcomm ni en-tête MBN v3 brut');
  return { format: 'Qualcomm MBN v3 brut', image_id: w(0), source: hex(w(2)), destination: hex(w(3)), taille_image: w(4), taille_code: w(5), signature: { adresse: hex(w(6)), taille: w(7) }, chaine: { adresse: hex(w(8)), taille: w(9) } };
}
/** Certificats DER mis bout à bout (bourrage 0xff toléré). */
function certs(d: Buffer): any[] {
  const out: any[] = [];
  for (let p = 0; p + 4 < d.length && out.length < 8;) {
    if (d[p] !== 0x30) break;
    try { const n = parseAsn1(d, p), raw = d.subarray(p, p + n.hdr + n.len), c = certInfo(raw); out.push({ sujet: c.subject, emetteur: c.issuer, du: c.notBefore.slice(0, 10), au: c.notAfter.slice(0, 10), cle: `${c.keyType} ${c.keyBits ?? ''}`.trim() }); p += n.hdr + n.len; } catch { break; }
  }
  return out;
}

// ───── Apple Image4 ─────
const fourcc = (t: number) => String.fromCharCode((t >>> 24) & 255, (t >>> 16) & 255, (t >>> 8) & 255, t & 255).replace(/\0/g, '');
const ia5 = (n?: Asn1) => (n ? val(n).toString('latin1') : '');
/** Valeur d'une propriété d'IM4M : entier, booléen, chaîne ou octets (abrégés). */
function prop(n: Asn1): any {
  const v = val(n);
  if (n.tag === 2) return v.length <= 6 ? v.readUIntBE(0, v.length || 1) : `0x${v.toString('hex')}`;
  if (n.tag === 1) return v[0] !== 0;
  if (n.tag === 22 || n.tag === 12) return v.toString('utf8');
  return v.length > 48 ? `${v.subarray(0, 48).toString('hex')}… (${v.length} octets)` : v.toString('hex');
}
/** Propriétés d'un ensemble IM4M (MANB → MANP et une entrée par image : DGST, EKEY…). */
function im4mProps(set: Asn1): Record<string, any> {
  const out: Record<string, any> = {};
  for (const k of set.kids) {
    const seq = k.kids[0];
    if (!seq || seq.kids.length < 2) continue;
    const name = ia5(seq.kids[0]), v = seq.kids[1];
    out[name] = v.tag === 17 ? im4mProps(v) : prop(v);
  }
  return out;
}
/** Conteneur Image4 : IMG4 (IM4P + IM4M + IM4R), ou IM4P / IM4M seul. */
export function img4(b: Buffer): any {
  const root = parseAsn1(b), kind = ia5(root.kids[0]);
  const im4p = (s: Asn1) => { const [, type, desc, data, ...rest] = s.kids, payload = data ? val(data) : Buffer.alloc(0), comp = rest.find((k) => k.tag === 16 && k.kids.length === 2 && k.kids[0].tag === 2), kbag = rest.find((k) => k.tag === 4);
    return { type: ia5(type), description: ia5(desc), taille: payload.length, compression: payload.toString('latin1', 0, 8) === 'complzss' ? 'LZSS (complzss)' : /^bvx[2n-]/.test(payload.toString('latin1', 0, 4)) ? 'LZFSE' : comp ? `algorithme ${prop(comp.kids[0])}, ${prop(comp.kids[1])} octets décompressés` : 'aucune déclarée', chiffre: kbag ? 'oui (sac de clés KBAG : charge chiffrée)' : 'non', sha384_charge: createHash('sha384').update(payload).digest('hex') }; };
  const im4m = (s: Asn1) => {
    const [, version, set, sig, chain] = s.kids, props = set ? im4mProps(set) : {}, manb = props.MANB ?? {}, manp = manb.MANP ?? {};
    const images = Object.entries(manb).filter(([k]) => k !== 'MANP').map(([k, v]: [string, any]) => ({ image: k, empreinte: v?.DGST ?? null, ...(v?.EKEY !== undefined ? { cle_chiffree: v.EKEY } : {}), ...(v?.EPRO !== undefined ? { production: v.EPRO } : {}) }));
    const cs: any[] = [];
    if (chain) for (const c of chain.kids) { try { const raw = b.subarray(c.off, c.off + c.hdr + c.len), x = certInfo(raw); cs.push({ sujet: x.subject, emetteur: x.issuer, du: x.notBefore.slice(0, 10), au: x.notAfter.slice(0, 10) }); } catch { /* certificat illisible */ } }
    return { version: version ? prop(version) : null, appareil: { CHIP: manp.CHIP ?? null, BORD: manp.BORD ?? null, ECID: manp.ECID ?? null, CPRO: manp.CPRO ?? null, CSEC: manp.CSEC ?? null, SDOM: manp.SDOM ?? null, BNCH: manp.BNCH ?? null, snon: manp.snon ?? null }, proprietes_manp: manp, images, signature: sig ? `${val(sig).length} octets` : null, certificats: cs, remarque: 'signature non vérifiée (clé d’Apple : hors ligne) ; propriétés telles que déclarées' };
  };
  if (kind === 'IM4P') return { format: 'IM4P (charge Image4)', charge: im4p(root) };
  if (kind === 'IM4M') return { format: 'IM4M (manifeste Image4, ticket)', manifeste: im4m(root) };
  if (kind !== 'IMG4') throw new Error('Image4 : en-tête IMG4, IM4P ou IM4M attendu');
  const p = root.kids.find((k) => k.tag === 16 && ia5(k.kids[0]) === 'IM4P'), m = root.kids.find((k) => k.cls === 2 && k.tag === 0)?.kids[0], r = root.kids.find((k) => k.cls === 2 && k.tag === 1)?.kids[0];
  const restore = r ? Object.fromEntries((r.kids[1]?.kids ?? []).map((k) => { const s = k.kids[0]; return [ia5(s?.kids[0]), s?.kids[1] ? prop(s.kids[1]) : null]; })) : undefined;
  return { format: 'IMG4 (conteneur Image4)', charge: p ? im4p(p) : null, manifeste: m ? im4m(m) : null, ...(restore ? { restauration: restore } : {}) };
}

// ───── uClinux bFLT ─────
const BFLT_FLAGS: [number, string][] = [[0x1, 'RAM (chargé en mémoire vive)'], [0x2, 'GOTPIC (table GOT)'], [0x4, 'GZIP (code et données compressés)'], [0x8, 'GZDATA (données compressées)'], [0x10, 'KTRACE'], [0x20, 'L1STK']];
/** Exécutable uClinux bFLT (en-tête de 64 octets, gros-boutiste) : segments, point d'entrée, pile, relocalisations. */
export function bflt(b: Buffer): any {
  if (b.toString('latin1', 0, 4) !== 'bFLT') throw new Error('bFLT : signature absente');
  const w = (k: number) => b.readUInt32BE(4 * k), rev = w(1), flags = w(9), entry = w(2), dataStart = w(3), dataEnd = w(4), bssEnd = w(5), relocStart = w(7), relocCount = w(8);
  const anomalies: string[] = [];
  if (!(dataStart <= dataEnd && dataEnd <= bssEnd)) anomalies.push('segments déclarés dans le désordre');
  const gz = !!(flags & 0x4);
  if (!gz && relocStart + relocCount * 4 > b.length) anomalies.push('table de relocalisations au-delà du fichier');
  const relocs = gz ? [] : Array.from({ length: Math.min(relocCount, 16) }, (_, i) => hex(b.readUInt32BE(relocStart + 4 * i)));
  return {
    format: `uClinux bFLT v${rev}`, point_entree: hex(entry), code: { debut: hex(0x40), fin: hex(dataStart), taille: dataStart - 0x40 }, donnees: { debut: hex(dataStart), fin: hex(dataEnd), taille: dataEnd - dataStart }, bss: bssEnd - dataEnd, pile: w(6),
    relocalisations: { decalage: hex(relocStart), nombre: relocCount, premieres: relocs }, options: BFLT_FLAGS.filter(([m]) => flags & m).map((x) => x[1]), ...(w(10) ? { construit_le: new Date(w(10) * 1000).toISOString() } : {}),
    suite: gz ? 'code compressé (gzip) : unpack le décompresse avant toute analyse' : 'open lang=<processeur> base=0 pour analyser le code (en-tête de 64 octets avant le code)', anomalies,
  };
}

// ───── Image d'application ou d'amorce ESP32 / ESP8266 (esp_image_header_t) ─────
const ESP_CHIP: Record<number, string> = { 0: 'ESP32', 2: 'ESP32-S2', 5: 'ESP32-C3', 9: 'ESP32-S3', 12: 'ESP32-C2', 13: 'ESP32-C6', 16: 'ESP32-H2', 18: 'ESP32-P4', 20: 'ESP32-C61', 23: 'ESP32-C5' };
const ESP_MODE = ['QIO', 'QOUT', 'DIO', 'DOUT', 'FAST_READ', 'SLOW_READ'], ESP_SIZE = ['1 Mo', '2 Mo', '4 Mo', '8 Mo', '16 Mo', '32 Mo', '64 Mo', '128 Mo'], ESP_FREQ: Record<number, string> = { 0: '40 MHz', 1: '26 MHz', 2: '20 MHz', 0xf: '80 MHz' };
export const isEspImage = (b: Uint8Array) => b.length >= 32 && b[0] === 0xe9 && b[1] >= 1 && b[1] <= 16 && b[2] <= 5;
/** En-tête, puce, segments (adresse, taille), somme de contrôle (0xEF xor les données) et SHA-256 ajouté vérifiés,
 *  descripteur d'application (version, projet, date, version d'ESP-IDF). ESP8266 : en-tête court (8 octets). */
export function espImage(b: Buffer): any {
  if (!isEspImage(b)) throw new Error('image ESP : signature 0xE9 absente');
  const anomalies: string[] = [], n = b[1];
  // ESP32 et suivants : en-tête étendu de 24 octets (identifiant de puce connu, octets réservés nuls)
  const ext = b.length >= 24 && ESP_CHIP[b.readUInt16LE(12)] !== undefined && b.subarray(19, 23).every((x) => x === 0) && b[23] <= 1;
  const head = ext ? 24 : 8, segs: any[] = [];
  let p = head, sum = 0xef, desc: any;
  for (let i = 0; i < n; i++) {
    if (p + 8 > b.length) { anomalies.push(`segment ${i} : en-tête au-delà du fichier`); break; }
    const addr = b.readUInt32LE(p), len = b.readUInt32LE(p + 4);
    if (p + 8 + len > b.length) { anomalies.push(`segment ${i} (${hex(addr)}, ${len} octets) au-delà du fichier : non lu`); break; }
    const d = b.subarray(p + 8, p + 8 + len);
    for (const x of d) sum ^= x;
    const region = addr >= 0x3f000000 && addr < 0x3f800000 || addr >= 0x3c000000 && addr < 0x3e000000 ? 'données en flash (DROM)' : addr >= 0x3f800000 && addr < 0x40000000 || addr >= 0x3fc00000 && addr < 0x3ff00000 ? 'RAM de données (DRAM)' : addr >= 0x400c2000 && addr < 0x40c00000 || addr >= 0x42000000 && addr < 0x44000000 ? 'code en flash (IROM)' : addr >= 0x40000000 && addr < 0x400c2000 || addr >= 0x40800000 && addr < 0x40900000 ? 'RAM de code (IRAM)' : addr >= 0x50000000 && addr < 0x50010000 ? 'mémoire RTC' : 'autre';
    segs.push({ n: i, adresse: hex(addr), taille: len, decalage: hex(p + 8), zone: region });
    // Descripteur d'application (esp_app_desc_t) au début du premier segment de données
    if (!desc && len >= 256 && d.readUInt32LE(0) === 0xabcd5432) {
      const str = (o: number, l: number) => d.toString('latin1', o, o + l).replace(/\0[\s\S]*$/, '');
      desc = { version: str(16, 32), projet: str(48, 32), compile_le: `${str(96, 16)} ${str(80, 16)}`, esp_idf: str(112, 32), sha256_elf: d.toString('hex', 144, 176), version_securite: d.readUInt32LE(4) };
    }
    p += 8 + len;
  }
  let checksum: any = null, sha: any = null;
  if (segs.length === n) {
    const ck = p + (15 - (p % 16));
    if (ck < b.length) { checksum = { declaree: hex(b[ck], 2), calculee: hex(sum, 2), accord: b[ck] === sum }; if (b[ck] !== sum) anomalies.push(`somme de contrôle déclarée ${hex(b[ck], 2)}, calculée ${hex(sum, 2)}`); }
    if (ext && b[23] === 1) {
      const end = ck + 1;
      if (end + 32 <= b.length) { const calc = createHash('sha256').update(b.subarray(0, end)).digest('hex'), dec = b.toString('hex', end, end + 32); sha = { accord: calc === dec, declare: dec, ...(calc !== dec ? { calcule: calc } : {}) }; if (calc !== dec) anomalies.push('SHA-256 ajouté en désaccord avec l’image'); }
      else anomalies.push('SHA-256 annoncé mais absent (fichier tronqué)');
    }
  }
  const f3 = b[3];
  // Image de flash complète : amorce, table des partitions à 0x8000 (entrées 0xAA50), applications aux décalages déclarés
  // (l'amorce est en flash à 0x1000 sur ESP32 et ESP32-S2, à 0 ailleurs : la table est donc à 0x7000 ou 0x8000 du fichier)
  let partitions: any[] | undefined, apps: any[] | undefined, flashBase = 0;
  const table = [0x8000, 0x7000].find((t) => b.length >= t + 32 && b[t] === 0xaa && b[t + 1] === 0x50);
  if (table !== undefined) {
    flashBase = 0x8000 - table;
    const TYPES: Record<number, string> = { 0: 'application', 1: 'données' }, DATA: Record<number, string> = { 0: 'ota', 1: 'phy', 2: 'nvs', 3: 'coredump', 4: 'nvs_keys', 5: 'efuse', 0x80: 'esphttpd', 0x81: 'fat', 0x82: 'spiffs', 0x83: 'littlefs' };
    partitions = []; apps = [];
    for (let q = table; q + 32 <= Math.min(b.length, table + 0x1000) && b[q] === 0xaa && b[q + 1] === 0x50; q += 32) {
      const ty = b[q + 2], st = b[q + 3], off = b.readUInt32LE(q + 4), size = b.readUInt32LE(q + 8), label = b.toString('latin1', q + 12, q + 28).replace(/\0[\s\S]*$/, ''), fo = off - flashBase;
      partitions.push({ nom: label, type: TYPES[ty] ?? hex(ty, 2), sous_type: ty === 0 ? (st === 0 ? 'factory' : st >= 0x10 && st < 0x20 ? `ota_${st - 0x10}` : st === 0x20 ? 'test' : hex(st, 2)) : DATA[st] ?? hex(st, 2), adresse_flash: hex(off), taille: size, ...(fo + size > b.length ? { hors_du_fichier: fo >= b.length ? 'entièrement' : 'en partie' } : {}) });
      if (ty === 0 && fo >= 0 && fo < b.length && isEspImage(b.subarray(fo))) { try { const a = espImage(b.subarray(fo, Math.min(b.length, fo + size))); apps.push({ partition: label, ...a, liste: undefined, segments_detail: a.liste }); } catch (e: any) { anomalies.push(`application « ${label} » illisible : ${e.message}`); } }
    }
  }
  return {
    format: ext ? `image ESP (${ESP_CHIP[b.readUInt16LE(12)]})${partitions ? ' : flash complète (amorce, partitions, applications)' : ''}` : 'image ESP8266 (en-tête court)',
    ...(partitions ? { amorce_en_flash: hex(flashBase), partitions, applications: apps } : {}), point_entree: hex(b.readUInt32LE(4)), segments: n,
    flash: { mode: ESP_MODE[b[2]] ?? b[2], frequence: ESP_FREQ[f3 & 0xf] ?? hex(f3 & 0xf), taille: ESP_SIZE[f3 >> 4] ?? hex(f3 >> 4) },
    ...(ext ? { revision_min: (b.readUInt16LE(15) / 100).toFixed(2), revision_max: (b.readUInt16LE(17) / 100).toFixed(2), sha256_ajoute: b[23] === 1 } : {}),
    liste: segs, somme_de_controle: checksum, ...(sha ? { sha256: sha } : {}), ...(desc ? { application: desc } : {}),
    suite: ext ? `open (code ${ESP_CHIP[b.readUInt16LE(12)]} : ${/C[2356]|H2|P4|C61/.test(ESP_CHIP[b.readUInt16LE(12)]) ? 'RISC-V' : 'Xtensa'})` : 'open (code Xtensa LX106)', anomalies,
  };
}
