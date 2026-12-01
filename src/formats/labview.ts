// Conteneurs LabVIEW (RSRC) : VI, commandes, bibliothèques .llb, et ceux qu'un exécutable construit par LabVIEW range
// dans ses ressources RCDATA. En-tête, version enregistrée par le bloc « vers », inventaire des blocs et de leurs
// sections (codage, taille stockée, taille décodée pour zlib), tas du diagramme (BDH*) et de la face-avant (FPH*).
// Rien n'est exécuté ; aucun diagramme n'est reconstruit.
import { inflateSync } from 'node:zlib';
import { hex } from '../util/bin.ts';

const TYPES: Record<string, string> = { LVIN: 'VI (instrument virtuel)', LVCC: 'commande personnalisée', LVAR: 'bibliothèque de VI (.llb)', LMNU: 'menu de palette', LVSB: 'sous-programme externe (CIN)', iUWl: 'bibliothèque de projet', sVIL: 'bibliothèque de VI', LVRS: 'ressources LabVIEW' };
const SIG = [0x52, 0x53, 0x52, 0x43, 0x0d, 0x0a];
export const isLabview = (b: Uint8Array, at = 0) => b.length >= at + 32 && SIG.every((x, i) => b[at + i] === x) && b[at + 6] === 0 && b[at + 7] > 0 && b[at + 7] < 32 && /^[\x20-\x7e]{4}$/.test(Buffer.from(b.buffer, b.byteOffset + at + 8, 4).toString('latin1'));
export const labviewDesc = (b: Uint8Array) => { const t = Buffer.from(b.buffer, b.byteOffset + 8, 4).toString('latin1'); return `Conteneur LabVIEW (RSRC) : ${TYPES[t] ?? t}`; };

export interface LvSection { block: string; index: number; name?: string; off: number; size: number; coding: 'aucun' | 'zlib' | 'xor' | 'inconnu'; decoded?: number; why?: string }
const MAX_DEC = 64 << 20;
/** Lecture d'un conteneur RSRC à « at » dans b (0 pour un fichier .vi/.ctl/.llb). */
export function rsrc(b: Buffer, at = 0): { info: any; sections: LvSection[]; anomalies: string[] } {
  if (!isLabview(b, at)) throw new Error(`pas de conteneur RSRC à ${hex(at)}`);
  const u = (o: number) => b.readUInt32BE(at + o), anomalies: string[] = [];
  const infoOff = u(16), infoSize = u(20), dataOff = u(24), dataSize = u(28), type = b.toString('latin1', at + 8, at + 12), creator = b.toString('latin1', at + 12, at + 16);
  if (at + infoOff + 52 > b.length) throw new Error(`conteneur RSRC à ${hex(at)} : table des blocs (${hex(at + infoOff)}) hors du fichier`);
  if (at + dataOff + dataSize > b.length) anomalies.push(`zone de données déclarée (${hex(dataOff)} + ${dataSize}) au-delà du fichier`);
  // Copie de l'en-tête, puis liste : trois mots, décalage et taille de la table des blocs
  // Les noms (chaînes Pascal) suivent la table des blocs : décalage de la zone d'information + taille de la table
  const listOff = infoOff + 32, binfo = infoOff + u(listOff + 12), binfoSize = u(listOff + 16), names = infoOff + binfoSize;
  if (at + binfo + 4 > b.length) throw new Error('table des blocs hors du fichier');
  const nBlocks = u(binfo) + 1;
  if (nBlocks > 4096) throw new Error(`conteneur RSRC à ${hex(at)} : ${nBlocks} blocs déclarés (au plus 4 096)`);
  const sections: LvSection[] = [];
  let total = 0;
  for (let i = 0; i < nBlocks; i++) {
    const h = binfo + 4 + i * 12;
    if (at + h + 12 > b.length) { anomalies.push(`en-tête du bloc ${i} hors du fichier`); break; }
    const ident = b.toString('latin1', at + h, at + h + 4), n = u(h + 4) + 1, so = binfo + u(h + 8);
    if ((total += n) > 100_000) throw new Error('conteneur RSRC : plus de 100 000 sections déclarées');
    for (let k = 0; k < n; k++) {
      const d = so + k * 20;
      if (at + d + 20 > b.length) { anomalies.push(`descripteur ${k} du bloc ${ident} hors du fichier`); break; }
      const idx = b.readInt32BE(at + d), nameOff = u(d + 4), dOff = u(d + 12), p = dataOff + dOff;
      let name: string | undefined;
      if (nameOff !== 0xffffffff) { const q = at + names + nameOff; if (q < b.length && q + 1 + b[q] <= b.length) name = b.toString('latin1', q + 1, q + 1 + b[q]); else anomalies.push(`nom de la section ${ident}/${idx} hors du fichier`); }
      if (at + p + 4 > b.length) { anomalies.push(`section ${ident}/${idx} hors du fichier`); continue; }
      const size = u(p), off = at + p + 4;
      if (off + size > b.length) { anomalies.push(`section ${ident}/${idx} (${size} octets) au-delà du fichier`); continue; }
      const s: LvSection = { block: ident, index: idx, ...(name ? { name } : {}), off, size, coding: 'aucun' };
      if (ident === 'LVzp') s.coding = 'xor';
      else if (size >= 6 && b[off + 4] === 0x78 && ((b[off + 4] << 8) | b[off + 5]) % 31 === 0) {
        const want = b.readUInt32BE(off);
        if (b[off + 5] & 0x20) { s.coding = 'inconnu'; s.why = 'flux zlib à dictionnaire prédéfini'; }
        else if (want > MAX_DEC || size > MAX_DEC) { s.coding = 'inconnu'; s.why = 'au-delà de 64 Mio, non décodé'; }
        else { try { const r = inflateSync(b.subarray(off + 4, off + size), { maxOutputLength: MAX_DEC }); if (r.length === want) { s.coding = 'zlib'; s.decoded = r.length; } else { s.coding = 'inconnu'; s.why = `décodé en ${r.length} octets au lieu de ${want}`; } } catch { s.coding = 'inconnu'; s.why = 'flux zlib illisible'; } }
      }
      sections.push(s);
    }
  }
  // Version : premier mot du bloc « vers » — deux chiffres du majeur, un du mineur (BCD), puis le correctif
  const vers = sections.find((s) => s.block === 'vers');
  let version: string | null = null, coverage = 'absente', versionText: string | undefined;
  if (vers && vers.size >= 4) {
    const v = b.readUInt32BE(vers.off), dig = [(v >>> 28) & 15, (v >>> 24) & 15, (v >>> 20) & 15, (v >>> 16) & 15];
    if (dig.every((x) => x <= 9)) { version = `${dig[0] * 10 + dig[1]}.${dig[2]}${dig[3] ? `.${dig[3]}` : ''}`; coverage = 'observée'; } else coverage = 'inconnue (champ non décimal)';
    // Texte de version : chaîne Pascal après le mot de version et le code de langue (2 octets)
    const q = vers.off + 6;
    if (q < vers.off + vers.size && q + 1 + b[q] <= vers.off + vers.size) { const s = b.toString('latin1', q + 1, q + 1 + b[q]); if (/^[\x20-\x7e]+$/.test(s)) versionText = s; }
  } else if (vers) coverage = 'inconnue (bloc trop court)';
  const ids = [...new Set(sections.map((s) => s.block))], lvzp = ids.includes('LVzp');
  // BDPW : empreinte MD5 du mot de passe du diagramme (celle de la chaîne vide quand il n'y en a pas)
  const pw = sections.find((s) => s.block === 'BDPW' && s.size >= 16), pwHash = pw ? b.toString('hex', pw.off, pw.off + 16) : undefined;
  const heap = (p: string) => (ids.some((x) => x.startsWith(p)) ? 'présent' : type === 'LVIN' && !lvzp ? 'absent' : 'inconnu');
  const info = {
    format: 'Conteneur LabVIEW (RSRC)', decalage: hex(at), version_format: b.readUInt16BE(at + 6), type: `${type}${TYPES[type] ? ` (${TYPES[type]})` : ''}`, createur: creator,
    table: { decalage: hex(infoOff), taille: infoSize }, donnees: { decalage: hex(dataOff), taille: dataSize },
    version_labview: version, version_lue: coverage, ...(versionText ? { texte_version: versionText } : {}), tas_diagramme: heap('BDH'), tas_face_avant: heap('FPH'),
    blocs: ids.map((id) => { const l = sections.filter((s) => s.block === id); return { bloc: id, sections: l.length, octets: l.reduce((t, s) => t + s.size, 0), codage: [...new Set(l.map((s) => s.coding))].join(', ') }; }),
    ...(pwHash ? { mot_de_passe_diagramme: pwHash === 'd41d8cd98f00b204e9800998ecf8427e' ? 'aucun (BDPW porte l’empreinte MD5 de la chaîne vide)' : `présent : diagramme protégé (empreinte MD5 ${pwHash})` } : {}),
    ...(lvzp ? { arbre_de_programme: 'bloc LVzp (VI embarqués, codés par XOR) : non décodé' } : {}),
  };
  return { info, sections, anomalies };
}
/** Conteneurs RSRC d'un fichier : le fichier lui-même, ou ceux rangés dans un exécutable (cherchés par signature). */
export function rsrcAll(b: Buffer): number[] {
  if (isLabview(b)) return [0];
  const out: number[] = [], sig = Buffer.from(SIG);
  for (let i = b.indexOf(sig); i >= 0 && out.length < 64; i = b.indexOf(sig, i + 6)) if (isLabview(b, i)) out.push(i);
  return out;
}
export function labview(b: Buffer): any {
  const found = rsrcAll(b);
  if (!found.length) throw new Error('aucun conteneur LabVIEW (RSRC) dans ce fichier');
  // Le plus grand conteneur est décrit (celui d'un exécutable construit), les autres sont comptés
  const size = (at: number) => b.readUInt32BE(at + 24) + b.readUInt32BE(at + 28);
  const at = found.reduce((m, x) => (size(x) > size(m) ? x : m), found[0]), r = rsrc(b, at);
  return { ...r.info, ...(found.length > 1 ? { conteneurs_trouves: found.length, autres: found.filter((x) => x !== at).map((x) => hex(x)) } : {}), sections: r.sections.map((s) => ({ bloc: s.block, index: s.index, ...(s.name ? { nom: s.name } : {}), decalage: hex(s.off), taille: s.size, codage: s.coding, ...(s.decoded !== undefined ? { taille_decodee: s.decoded } : {}), ...(s.why ? { raison: s.why } : {}) })), anomalies: r.anomalies };
}
