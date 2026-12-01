// Disposition fine des exécutables : overlay d'un PE (ce qui suit l'image), débuts de fonctions et données dans le code
// d'un Mach-O, chaînes de la table de déroulement x64 d'un PE. Lecture seule ; chaque anomalie est dite.
import { createHash } from 'node:crypto';
import { entropy, hex } from '../util/bin.ts';
import { identify } from '../formats/identify.ts';
import type { Pe } from '../formats/pe.ts';
import type { MachO } from '../formats/macho.ts';

/** Overlay d'un PE : fin de l'image = max(SizeOfHeaders, PointerToRawData + SizeOfRawData de chaque section qui a des
 *  octets) ; la table des certificats (répertoire de sécurité, en décalage de fichier) est séparée du reste ; chaque
 *  autre plage reçoit son empreinte, son entropie (sur 4 096 octets), ses 16 premiers octets et son format reconnu. */
export function peOverlay(file: Buffer, pe: Pe): any {
  const align = (v: number) => (pe.fileAlign >= 0x200 ? v - (v % 0x200) : v);
  const sections = pe.sections.map((s) => ({ nom: s.name, pointeur: hex(s.raw), pointeur_chargeur: hex(align(s.raw)), taille_brute: s.rsize, fin: hex(s.raw + s.rsize), compte: s.rsize > 0 && s.raw > 0 ? 'oui' : 'non (vide ou non initialisée)' }));
  const end = Math.max(pe.headerSize, ...pe.sections.filter((s) => s.rsize > 0 && s.raw > 0).map((s) => s.raw + s.rsize));
  const base = { taille_fichier: file.length, fin_image: hex(end), sections };
  if (end >= file.length) return { ...base, present: false, remarque: end > file.length ? `image déclarée plus longue que le fichier (${end - file.length} octets manquants)` : 'aucun octet après l’image' };
  const sec = pe.dirs[4], ranges: { off: number; size: number }[] = [];
  let cert: any;
  // Table des certificats : seulement si elle tient dans l'overlay et dans le fichier
  if (sec?.size && sec.rva >= end && sec.rva + sec.size <= file.length) {
    cert = { decalage: hex(sec.rva), taille: sec.size };
    if (sec.rva > end) ranges.push({ off: end, size: sec.rva - end });
    if (sec.rva + sec.size < file.length) ranges.push({ off: sec.rva + sec.size, size: file.length - sec.rva - sec.size });
  } else ranges.push({ off: end, size: file.length - end });
  const notes: string[] = [];
  if (sec?.size && !cert) notes.push(sec.rva < end ? 'répertoire de sécurité déclaré avant la fin de l’image (hors overlay)' : 'répertoire de sécurité qui déborde du fichier : ignoré pour le découpage');
  const plages = ranges.map((r) => {
    const d = file.subarray(r.off, r.off + r.size), id = identify(d.subarray(0, 1 << 20), '');
    return { decalage: hex(r.off), taille: r.size, sha256: createHash('sha256').update(d).digest('hex'), entropie_4k: Math.round(entropy(d.subarray(0, 4096)) * 1000) / 1000, debut: d.subarray(0, 16).toString('hex'), ...(id.category !== 'unknown' && id.type !== 'data' ? { format: id.desc } : {}) };
  });
  return { ...base, present: true, taille_overlay: file.length - end, ...(cert ? { table_certificats: cert } : {}), autres_plages: plages, ...(notes.length ? { remarques: notes } : {}) };
}

const DIC_KIND: Record<number, string> = { 1: 'données', 2: 'table de sauts 8 bits', 3: 'table de sauts 16 bits', 4: 'table de sauts 32 bits', 5: 'table de sauts absolue 32 bits' };
/** LC_FUNCTION_STARTS et LC_DATA_IN_CODE : adresses des débuts de fonctions, plages de données au milieu du code et
 *  fonction qui les contient ; anomalies (commande en double, table hors de __LINKEDIT, ULEB128 tronqué, adresse hors
 *  du code, plage qui sort de sa section). Une commande absente est une absence observée. */
export function machoFunctionStarts(m: MachO, fmt: (a: number) => string): { starts: any[]; dataInCode: any[]; summary: any; anomalies: string[] } {
  const anomalies: string[] = [], le = m.segments.find((s) => s.name === '__LINKEDIT'), text = m.segments.find((s) => s.name === '__TEXT');
  const inLe = (t?: { off: number; size: number }) => !t || !le || (t.off >= le.off && t.off + t.size <= le.off + le.fsize);
  const fs = m.linkTables.fstarts, dic = m.linkTables.dic;
  if (fs && fs.count > 1) anomalies.push(`LC_FUNCTION_STARTS présent ${fs.count} fois : seule la première est lue`);
  if (dic && dic.count > 1) anomalies.push(`LC_DATA_IN_CODE présent ${dic.count} fois : seule la première est lue`);
  if (fs && !inLe(fs)) anomalies.push('table des débuts de fonctions hors de __LINKEDIT');
  if (dic && !inLe(dic)) anomalies.push('table des données dans le code hors de __LINKEDIT');
  if (fs?.truncated) anomalies.push('ULEB128 tronqué : table des débuts de fonctions incomplète');
  const execSecs = m.sections.filter((s) => s.flags & 0x80000400 || s.seg === '__TEXT' && /^__text$|^__stubs$|^__stub_helper$/.test(s.name));
  const inCode = (a: number) => execSecs.some((s) => a >= s.addr && a < s.addr + s.size) || (!!text && a >= text.vmaddr && a < text.vmaddr + text.vmsize);
  const outOfText = m.functionStarts.filter((a) => !inCode(a)).length;
  if (outOfText) anomalies.push(`${outOfText} début(s) de fonction hors du code`);
  for (let i = 1; i < m.functionStarts.length; i++) if (m.functionStarts[i] <= m.functionStarts[i - 1]) { anomalies.push('débuts de fonctions non strictement croissants'); break; }
  // Décalage de fichier → adresse : segment qui contient le décalage
  const toVa = (off: number) => { const s = m.segments.find((g) => off >= g.off && off < g.off + g.fsize); return s ? s.vmaddr + (off - s.off) : -1; };
  const owner = (va: number) => { let lo = 0, hi = m.functionStarts.length - 1, r = -1; while (lo <= hi) { const mid = (lo + hi) >> 1; if (m.functionStarts[mid] <= va) { r = mid; lo = mid + 1; } else hi = mid - 1; } return r >= 0 ? m.functionStarts[r] : undefined; };
  let leaving = 0;
  const dataInCode = m.dataInCode.map((d) => {
    const va = toVa(d.off), sec = m.sections.find((s) => va >= s.addr && va < s.addr + s.size), out = !sec || va + d.length > sec.addr + sec.size, own = va >= 0 ? owner(va) : undefined;
    if (out) leaving++;
    return { adresse: va >= 0 ? fmt(va) : `décalage ${hex(d.off)} hors segment`, decalage: hex(d.off), longueur: d.length, nature: DIC_KIND[d.kind] ?? `nature ${d.kind}`, ...(own !== undefined ? { fonction: fmt(own) } : {}), ...(out ? { anomalie: 'sort de sa section' } : {}) };
  });
  if (leaving) anomalies.push(`${leaving} plage(s) de données dans le code qui sortent de leur section`);
  return {
    starts: m.functionStarts.map((a, i) => ({ adresse: fmt(a), taille: i + 1 < m.functionStarts.length ? m.functionStarts[i + 1] - a : '' })),
    dataInCode,
    summary: { debuts_de_fonctions: fs ? m.functionStarts.length : 'commande LC_FUNCTION_STARTS absente', donnees_dans_le_code: dic ? m.dataInCode.length : 'commande LC_DATA_IN_CODE absente' },
    anomalies,
  };
}

/** Table de déroulement x64 (.pdata) : chaque entrée, si elle commence une fonction ou prolonge une autre (fragment
 *  chaîné), son parent et l'entrée primaire de la chaîne ; entrées mal formées, non triées ou qui se chevauchent. */
export function peUnwindChains(pe: Pe): { rows: { start: number; end: number; handler?: number; parent?: number; primary?: number; kind: string }[]; anomalies: string[] } {
  const by = new Map(pe.runtime.map((r) => [r.start, r])), anomalies: string[] = [];
  let unsorted = 0, overlap = 0, bad = 0, broken = 0;
  pe.runtime.forEach((r, i) => {
    if (r.end <= r.start) bad++;
    if (i && r.start < pe.runtime[i - 1].start) unsorted++;
    if (i && r.start < pe.runtime[i - 1].end && r.start >= pe.runtime[i - 1].start) overlap++;
  });
  const rows = pe.runtime.map((r) => {
    if (!r.chained) return { start: r.start, end: r.end, handler: r.handler, kind: 'début de fonction' };
    // Primaire : on remonte les parents (au plus 32 maillons, boucle détectée)
    let p = r.parent, primary = r.parent;
    for (let k = 0; p !== undefined && k < 32; k++) { const q = by.get(p); if (!q) { broken++; primary = undefined; break; } if (!q.chained) { primary = q.start; break; } p = q.parent; primary = p; }
    return { start: r.start, end: r.end, handler: r.handler, parent: r.parent, primary, kind: 'fragment chaîné' };
  });
  if (unsorted) anomalies.push(`${unsorted} entrée(s) hors de l’ordre croissant (le chargeur suppose la table triée)`);
  if (overlap) anomalies.push(`${overlap} entrée(s) qui chevauchent la précédente`);
  if (bad) anomalies.push(`${bad} entrée(s) mal formées (fin ≤ début)`);
  if (broken) anomalies.push(`${broken} fragment(s) chaîné(s) dont le parent n’est pas dans la table`);
  return { rows, anomalies };
}
