// Cartouches de consoles lues hors ligne, sans rien exécuter : Mega Drive / Genesis (image linéaire ou copie SMD
// entrelacée), Nintendo 64 (trois ordres d'octets, variante CIC et paire de CRC recalculée), Nintendo DS (en-tête,
// CRC du logo et de l'en-tête, binaires ARM9/ARM7, recouvrements, tables FNT et FAT). Chaque désaccord est dit.
import { hex } from '../util/bin.ts';
import { crc32 } from '../archive/crc.ts';

/** Champ texte d'en-tête : octets non imprimables remplacés par « ? », espaces de fin retirés ; brut gardé s'il y a eu
 *  remplacement. */
function field(b: Buffer, o: number, n: number, name: string, anomalies: string[]): { texte: string; brut?: string } {
  const d = b.subarray(o, o + n);
  let bad = false, s = '';
  for (const x of d) { if (x >= 0x20 && x < 0x7f) s += String.fromCharCode(x); else { s += '?'; bad = true; } }
  if (bad) anomalies.push(`octets non imprimables dans ${name}`);
  return { texte: s.replace(/ +$/, ''), ...(bad ? { brut: d.toString('hex') } : {}) };
}

// ---------- Mega Drive / Genesis ----------
const SMD_BLOCK = 16384;
/** Copie SMD : en-tête de copieur de 512 octets, puis blocs de 16 Kio (octets impairs puis octets pairs). */
export function isSmd(b: Uint8Array): boolean {
  if (b.length <= 512 || (b.length - 512) % SMD_BLOCK || b[8] !== 0xaa || b[9] !== 0xbb) return false;
  if (b[0] !== ((b.length - 512) / SMD_BLOCK) % 256) return false;
  // « SEGA » à 0x100 de l'image : E et A (impairs) aux octets 640 et 641, S et G (pairs) à 8832 et 8833
  return b[640] === 0x45 && b[641] === 0x41 && (b.length < 8834 || (b[8832] === 0x53 && b[8833] === 0x47));
}
export function smdLinear(b: Uint8Array): Buffer {
  const n = (b.length - 512) / SMD_BLOCK, out = Buffer.alloc(n * SMD_BLOCK);
  for (let k = 0; k < n; k++) {
    const s = 512 + k * SMD_BLOCK, d = k * SMD_BLOCK;
    for (let i = 0; i < SMD_BLOCK / 2; i++) { out[d + 2 * i + 1] = b[s + i]; out[d + 2 * i] = b[s + SMD_BLOCK / 2 + i]; }
  }
  return out;
}
const M68K: Record<number, string> = { 0: 'pile initiale (SSP)', 1: 'Reset (PC initial)', 2: 'erreur de bus', 3: 'erreur d’adresse', 4: 'instruction illégale', 5: 'division par zéro', 6: 'CHK', 7: 'TRAPV', 8: 'violation de privilège', 9: 'trace', 10: 'ligne 1010', 11: 'ligne 1111', 15: 'interruption non initialisée', 24: 'interruption parasite', 25: 'IRQ 1', 26: 'IRQ 2 (externe)', 27: 'IRQ 3', 28: 'IRQ 4 (balayage horizontal)', 29: 'IRQ 5', 30: 'IRQ 6 (balayage vertical)', 31: 'IRQ 7' };
for (let i = 0; i < 16; i++) M68K[32 + i] = `TRAP #${i}`;
const DEVICES: Record<string, string> = { J: 'manette', 6: 'manette 6 boutons', 0: 'manette Master System', 4: 'multitap', K: 'clavier', P: 'imprimante', B: 'boule de commande', F: 'lecteur de disquettes', L: 'Activator', M: 'souris', C: 'CD-ROM', R: 'RS-232', T: 'tablette', V: 'paddle', S: 'analogique' };
const XRAM: Record<number, string> = { 0xa0: 'sans sauvegarde, 16 bits', 0xb0: 'sans sauvegarde, 8 bits (adresses paires)', 0xb8: 'sans sauvegarde, 8 bits (adresses impaires)', 0xe0: 'sauvegardée par pile, 16 bits', 0xf0: 'sauvegardée par pile, 8 bits (adresses paires)', 0xf8: 'sauvegardée par pile, 8 bits (adresses impaires)' };
const REGION_L: Record<string, string> = { J: 'Japon', U: 'Amériques', E: 'Europe', A: 'Asie', B: 'Brésil' };
const regionMask = (m: number) => [m & 1 && 'Japon NTSC', m & 2 && 'Japon PAL', m & 4 && 'Amériques NTSC', m & 8 && 'Europe PAL'].filter(Boolean);

/** Image linéaire d'une ROM Mega Drive (copie SMD désentrelacée). */
export const mdImage = (b: Buffer): Buffer => (isSmd(b) && b.toString('latin1', 0x100, 0x104) !== 'SEGA' ? smdLinear(b) : b);

export function megaDrive(src: Buffer): any {
  const smd = isSmd(src) && src.toString('latin1', 0x100, 0x104) !== 'SEGA', m = smd ? smdLinear(src) : src, anomalies: string[] = [];
  if (m.length < 0x200) throw new Error(`en-tête Mega Drive tronqué : ${m.length} octets sur les 512 nécessaires`);
  if (m.length > 8 << 20) throw new Error(`image de ${m.length} octets : au-delà des 8 Mio d’une cartouche Mega Drive, refusée`);
  const u32 = (o: number) => m.readUInt32BE(o), bus = (a: number) => (a & 0xffffff) >>> 0;
  const sys = field(m, 0x100, 16, 'le système', anomalies), S = sys.texte.toUpperCase();
  const kind = /32X/.test(S) ? '32X' : /SEGA ?CD|MEGA[- ]?CD/.test(S) ? 'Sega CD / Mega-CD' : /MEGA ?DRIVE/.test(S) ? 'Mega Drive' : /GENESIS/.test(S) ? 'Genesis' : 'autre';
  if (kind === '32X' || kind === 'Sega CD / Mega-CD') anomalies.push(`système ${kind} : ses structures propres ne sont pas décodées`);
  if (smd && src[2] === 0x40) anomalies.push('copie SMD découpée (drapeau 0x40) : d’autres parties suivent ce fichier');
  // Périphériques
  const devRaw = m.toString('latin1', 0x190, 0x1a0), devs: string[] = [], unknownDev: string[] = [];
  for (const ch of devRaw) { if (ch === ' ' || ch === '\0') continue; if (DEVICES[ch]) devs.push(DEVICES[ch]); else unknownDev.push(ch); }
  if (unknownDev.length) anomalies.push(`périphériques inconnus : ${unknownDev.map((c) => (c >= ' ' && c < '\x7f' ? c : hex(c.charCodeAt(0)))).join(' ')}`);
  // Région
  const regRaw = m.toString('latin1', 0x1f0, 0x1f3), reg = regRaw.replace(/[ \0]/g, '');
  let region: any;
  if (!reg) region = { style: 'vide' };
  else if (reg.length === 1 && 'ABE'.includes(reg)) { const k = parseInt(reg, 16); region = { style: 'ambigu', lettre: REGION_L[reg], masque: k, selon_masque: regionMask(k) }; anomalies.push(`région « ${reg} » : lettre et chiffre hexadécimal à la fois, les deux lectures sont données`); }
  else if ([...reg].every((c) => REGION_L[c])) region = { style: 'lettres', regions: [...reg].map((c) => REGION_L[c]) };
  else if (/^[0-9A-F]$/i.test(reg)) { const k = parseInt(reg, 16); region = { style: 'hexadécimal', masque: k, regions: regionMask(k) }; }
  else region = { style: 'autre', texte: field(m, 0x1f0, 3, 'la région', anomalies).texte };
  // Plages
  const romS = u32(0x1a0), romE = u32(0x1a4), ramS = u32(0x1a8), ramE = u32(0x1ac), bS = bus(romS), bE = bus(romE), romOk = bE >= bS;
  if (!romOk) anomalies.push(`fin de la ROM (${hex(romE)}) avant son début (${hex(romS)})`);
  else {
    const span = bE - bS + 1;
    if (span > m.length) anomalies.push(`plage ROM déclarée plus longue que l’image : ${span - m.length} octets manquants`);
    else if (m.length > span) anomalies.push(`image plus longue que la plage ROM déclarée : ${m.length - span} octets en plus (gardés dans programme.bin)`);
    if (bE < 0x200) anomalies.push('fin de ROM sous 0x200 : fenêtre de la somme de contrôle vide');
    if (bS !== 0) anomalies.push(`ROM déclarée à partir de ${hex(bS)} : l’octet 0 du fichier est placé à cette adresse`);
  }
  if (bus(ramE) < bus(ramS)) anomalies.push(`fin de la RAM (${hex(ramE)}) avant son début (${hex(ramS)})`);
  const work = bus(ramS) >= 0xe00000 && bus(ramE) <= 0xffffff && bus(ramE) >= bus(ramS) && bus(ramE) - bus(ramS) < 0x10000;
  // Somme : mots gros-boutistes de 0x200 à la fin déclarée (adresses de bus), seulement s'ils sont entiers dans l'image
  let sum = 0;
  if (romOk) { const end = bE - bS; for (let o = 0x200; o + 1 <= end && o + 1 < m.length; o += 2) sum = (sum + m.readUInt16BE(o)) & 0xffff; }
  const declared = m.readUInt16BE(0x18e);
  if (romOk && sum !== declared) anomalies.push(`somme de contrôle déclarée ${hex(declared, 4)}, calculée ${hex(sum, 4)}`);
  // Vecteurs
  const reset = u32(4);
  if (reset & 1) anomalies.push(`vecteur Reset impair (${hex(reset)})`);
  else if (romOk && (bus(reset) < bS || bus(reset) > bE)) anomalies.push(`vecteur Reset ${hex(reset)} hors de la plage ROM déclarée`);
  // RAM externe
  const x = m.subarray(0x1b0, 0x1bc);
  let xram: any = { brut: x.toString('hex') };
  if (x[0] === 0x52 && x[1] === 0x41) {
    const t = x[2], s = x.readUInt32BE(4), e = x.readUInt32BE(8);
    xram = { ...xram, type: XRAM[t] ?? `type inconnu ${hex(t, 2)}`, debut: hex(s), fin: hex(e), bus_debut: hex(bus(s)), bus_fin: hex(bus(e)) };
    if (!XRAM[t]) anomalies.push(`RAM externe de type inconnu (${hex(t, 2)})`);
    if (bus(e) < bus(s)) anomalies.push('fin de la RAM externe avant son début');
  }
  const text = (o: number, n: number, name: string) => { const f = field(m, o, n, name, anomalies); return f.brut ? f : f.texte; };
  return {
    format: 'ROM Mega Drive / Genesis', disposition: smd ? 'copie SMD (entrelacée, remise à plat)' : 'image linéaire', ...(smd ? { blocs_smd: (src.length - 512) / SMD_BLOCK, copieur: hex(src[1], 2) } : {}),
    systeme: sys.brut ? sys : sys.texte, genre: kind, copyright: text(0x110, 16, 'le copyright'), titre_japon: text(0x120, 48, 'le titre japonais'), titre_international: text(0x150, 48, 'le titre international'),
    numero_serie: text(0x180, 12, 'le numéro de série'), revision: text(0x18c, 2, 'la révision'), peripheriques: devs, ...(unknownDev.length ? { peripheriques_inconnus: unknownDev.join('') } : {}),
    region, modem: text(0x1bc, 12, 'le modem'), memo: text(0x1c8, 40, 'le mémo'),
    rom: { debut: hex(romS), fin: hex(romE), bus_debut: hex(bS), bus_fin: hex(bE) },
    ram: { debut: hex(ramS), fin: hex(ramE), bus_debut: hex(bus(ramS)), bus_fin: hex(bus(ramE)), ...(work ? { nature: 'RAM de travail' } : {}) },
    ram_externe: xram, pile_initiale: hex(u32(0)), reset_pc: hex(reset), reset_pc_bus: hex(bus(reset)),
    somme: { declaree: hex(declared, 4), calculee: romOk ? hex(sum, 4) : null, accord: romOk ? sum === declared : null },
    vecteurs: Array.from({ length: 64 }, (_, i) => ({ n: i, nom: M68K[i] ?? 'réservé', valeur: hex(u32(i * 4)) })),
    taille_image: m.length, anomalies,
  };
}

// ---------- Nintendo 64 ----------
const CIC: Record<number, string> = { 0x6170a4a1: '6101', 0x90bb6cb5: '6102/7101', 0x0b050ee0: '6103/7103', 0x98bc2c86: '6105/7105', 0xacc8580a: '6106/7106' };
const SEED: Record<string, number> = { '6101': 0xf8ca4ddc, '6102/7101': 0xf8ca4ddc, '6103/7103': 0xa3886759, '6105/7105': 0xdf26f436, '6106/7106': 0x1fea617a };
const MEDIA: Record<string, string> = { N: 'cartouche', D: 'disque 64DD', C: 'cartouche extensible (64DD)', E: 'extension 64DD', Z: 'Aleck64' };
const DEST: Record<string, string> = { '7': 'bêta', A: 'Asie (NTSC)', B: 'Brésil', C: 'Chine', D: 'Allemagne', E: 'Amérique du Nord', F: 'France', G: 'Gateway 64 (NTSC)', H: 'Pays-Bas', I: 'Italie', J: 'Japon', K: 'Corée', L: 'Gateway 64 (PAL)', N: 'Canada', P: 'Europe', S: 'Espagne', U: 'Australie', W: 'Scandinavie', X: 'Europe', Y: 'Europe' };
export type N64Order = 'z64' | 'v64' | 'n64';
export function n64Order(b: Uint8Array): N64Order | null {
  if (b.length < 4) return null;
  const w = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  return w === 0x80371240 ? 'z64' : w === 0x37804012 ? 'v64' : w === 0x40123780 ? 'n64' : null;
}
/** Image gros-boutiste (.z64) d'une ROM N64, quel que soit l'ordre lu. */
export function n64Image(b: Buffer): Buffer {
  const o = n64Order(b);
  if (o === 'z64' || !o) return b;
  const d = Buffer.from(b);
  if (o === 'v64') for (let i = 0; i + 1 < d.length; i += 2) { const t = d[i]; d[i] = d[i + 1]; d[i + 1] = t; }
  else for (let i = 0; i + 3 < d.length; i += 4) { const a = d[i], c = d[i + 1]; d[i] = d[i + 3]; d[i + 3] = a; d[i + 1] = d[i + 2]; d[i + 2] = c; }
  return d;
}
/** Titre JIS X 0201 : ASCII imprimable, katakana demi-chasse (0xA1–0xDF) ; le reste devient « . ». */
const jisx = (d: Uint8Array) => [...d].map((x) => (x >= 0x20 && x < 0x7f ? String.fromCharCode(x) : x >= 0xa1 && x <= 0xdf ? String.fromCharCode(0xff61 + x - 0xa1) : x === 0 ? '' : '.')).join('').trimEnd();
/** Paire de CRC de la cartouche (algorithme du programme d'amorçage, fenêtre 0x1000–0x101000). */
function n64Crc(d: Buffer, cic: string): { crc: [number, number]; missing: number } {
  const seed = SEED[cic];
  let t1 = seed, t2 = seed, t3 = seed, t4 = seed, t5 = seed, t6 = seed, missing = 0;
  const word = (o: number) => { let w = 0; for (let k = 0; k < 4; k++) { const v = o + k < d.length ? d[o + k] : (missing++, 0); w = (w << 8) | v; } return w >>> 0; };
  const rol = (v: number, n: number) => (n ? ((v << n) | (v >>> (32 - n))) >>> 0 : v);
  for (let i = 0x1000; i < 0x101000; i += 4) {
    const dw = word(i);
    if (((t6 + dw) >>> 0) < t6) t4 = (t4 + 1) >>> 0;
    t6 = (t6 + dw) >>> 0;
    t3 = (t3 ^ dw) >>> 0;
    const r = rol(dw, dw & 0x1f);
    t5 = (t5 + r) >>> 0;
    t2 = t2 > dw ? (t2 ^ r) >>> 0 : (t2 ^ t6 ^ dw) >>> 0;
    if (cic === '6105/7105') { const o = 0x750 + (i & 0xff); t1 = (t1 + ((o + 4 <= d.length ? d.readUInt32BE(o) : 0) ^ dw)) >>> 0; }
    else t1 = (t1 + (t5 ^ dw)) >>> 0;
  }
  if (cic === '6103/7103') return { crc: [((t6 ^ t4) + t3) >>> 0, ((t5 ^ t2) + t1) >>> 0], missing };
  if (cic === '6106/7106') return { crc: [(Math.imul(t6, t4) + t3) >>> 0, (Math.imul(t5, t2) + t1) >>> 0], missing };
  return { crc: [(t6 ^ t4 ^ t3) >>> 0, (t5 ^ t2 ^ t1) >>> 0], missing };
}
export function n64Rom(b: Buffer): any {
  const order = n64Order(b);
  if (!order) throw new Error('ROM N64 : premier mot inconnu');
  if (b.length < 64) throw new Error(`ROM N64 tronquée : ${b.length} octets, l’en-tête en demande 64`);
  if (b.length > 64 << 20) throw new Error(`ROM N64 de ${b.length} octets : au-delà des 64 Mio des cartouches, refusée`);
  if ((order === 'v64' && b.length % 2) || (order === 'n64' && b.length % 4)) throw new Error(`ROM N64 (${order}) de longueur ${b.length} : l’ordre des octets ne peut pas être remis`);
  const d = n64Image(b), u = (o: number) => d.readUInt32BE(o), anomalies: string[] = [];
  const boot = u(8);
  if (boot % 4 || boot < 0x80000000 || boot > 0xbfffffff) anomalies.push(`adresse de départ ${hex(boot)} hors de KSEG0/KSEG1 ou non alignée`);
  for (const [s, e] of [[0x18, 0x20], [0x34, 0x3b]]) { const r = d.subarray(s, e); if (r.some((x) => x)) anomalies.push(`octets réservés ${hex(s)}–${hex(e - 1)} non nuls : ${r.toString('hex')}${/^[\x20-\x7e\0]+$/.test(r.toString('latin1')) ? ` (« ${r.toString('latin1').replace(/\0+$/, '')} » : titre qui déborde ?)` : ''}`); }
  const lib = u(12), libTxt = d[14] >= 10 && d[14] <= 99 && d[15] >= 0x41 && d[15] <= 0x5a && !d[12] && !d[13] ? `${Math.floor(d[14] / 10)}.${d[14] % 10}${String.fromCharCode(d[15])}` : undefined;
  let crc: any, cic = 'inconnue', ipl3: string | null = null;
  if (d.length >= 0x1000) {
    const c = crc32(d.subarray(0x40, 0x1000));
    ipl3 = hex(c, 8);
    cic = CIC[c] ?? 'inconnue';
    if (CIC[c]) {
      const r = n64Crc(d, cic), dec = [u(0x10), u(0x14)];
      crc = { etat: r.crc[0] === dec[0] && r.crc[1] === dec[1] ? 'accord' : 'désaccord', declaree: dec.map((x) => hex(x, 8)), calculee: r.crc.map((x) => hex(x, 8)) };
      if (r.missing) anomalies.push(`fenêtre de la somme plus courte que 1 Mio : ${r.missing} octet(s) au-delà du fichier comptés comme zéro`);
      if (crc.etat === 'désaccord') anomalies.push(`paire de CRC déclarée ${crc.declaree.join(' ')}, calculée ${crc.calculee.join(' ')} (CIC ${cic})`);
    } else { crc = { etat: 'non vérifiée', declaree: [hex(u(0x10), 8), hex(u(0x14), 8)] }; anomalies.push(`programme d’amorçage (IPL3, CRC32 ${ipl3}) inconnu : paire de CRC non vérifiée`); }
  } else { crc = { etat: 'non vérifiée', declaree: [hex(u(0x10), 8), hex(u(0x14), 8)] }; anomalies.push('fichier plus court que 0x1000 : programme d’amorçage incomplet, CIC inconnue, CRC non vérifiée'); }
  const media = String.fromCharCode(d[0x3b]), dest = String.fromCharCode(d[0x3e]), id = d.subarray(0x3c, 0x3e);
  return {
    format: 'ROM Nintendo 64', ordre_source: order, taille: d.length, config_pi: hex(u(0), 8), horloge: hex(u(4), 8), adresse_depart: hex(boot, 8),
    libultra: { brut: hex(lib, 8), ...(libTxt ? { lecture: `${libTxt} (convention n64brew)` } : {}) },
    titre: jisx(d.subarray(0x20, 0x34)), titre_hex: d.subarray(0x20, 0x34).toString('hex'),
    support: MEDIA[media] ?? (d[0x3b] ? `inconnu (${hex(d[0x3b], 2)})` : 'non renseigné'), code_jeu: id.every((x) => !x) ? 'non renseigné' : [...id].map((x) => (x >= 0x20 && x < 0x7f ? String.fromCharCode(x) : '?')).join(''),
    destination: d[0x3e] ? { code: d[0x3e] >= 0x20 && d[0x3e] < 0x7f ? dest : '?', octet: hex(d[0x3e], 2), nom: DEST[dest] ?? null } : 'non renseignée', version: d[0x3f],
    cic, ipl3_crc32: ipl3, crc, anomalies,
  };
}

// ---------- Nintendo DS ----------
/** CRC-16/MODBUS (polynôme 0xA001 réfléchi, départ 0xFFFF), celui des en-têtes de cartouche DS. */
export function crc16Modbus(b: Uint8Array): number {
  let c = 0xffff;
  for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xa001 : c >>> 1; }
  return c;
}
/** ROM Nintendo DS : pas de signature, l'en-tête doit tenir (CRC du logo 0xCF56, unité 0/2/3, ARM9 après l'en-tête,
 *  et logo ou en-tête qui s'accorde avec son CRC). */
export function isNds(b: Uint8Array): boolean {
  if (b.length < 0x160) return false;
  const dv = new DataView(b.buffer, b.byteOffset, b.length);
  if (![0, 2, 3].includes(b[0x12]) || dv.getUint32(0x20, true) < 0x160) return false;
  const head = crc16Modbus(b.subarray(0, 0x15e)) === dv.getUint16(0x15e, true);
  if (dv.getUint16(0x15c, true) === 0xcf56) return head || crc16Modbus(b.subarray(0xc0, 0x15c)) === 0xcf56;
  // Homebrew sans logo Nintendo : CRC de l'en-tête juste et ARM9 chargé en mémoire principale (0x02000000–0x023FFFFF)
  const ram = dv.getUint32(0x28, true);
  return head && ram >= 0x02000000 && ram < 0x02400000;
}
const UNIT: Record<number, string> = { 0: 'Nintendo DS', 2: 'Nintendo DS et DSi', 3: 'DSi seulement' };
export interface NdsFile { path: string; off: number; size: number; role: string; extra?: any }
/** En-tête, binaires, recouvrements et système de fichiers (FNT/FAT) d'une ROM DS ; rien n'est déchiffré. */
export function ndsLayout(b: Buffer): { info: any; files: NdsFile[]; anomalies: string[] } {
  if (b.length < 0x160) throw new Error(`ROM DS tronquée : ${b.length} octets, l’en-tête en demande 0x160`);
  const u = (o: number) => b.readUInt32LE(o), anomalies: string[] = [], files: NdsFile[] = [];
  const txt = (o: number, n: number, name: string) => {
    const d = b.subarray(o, o + n), z = d.indexOf(0), main = z < 0 ? d : d.subarray(0, z), after = z >= 0 && d.subarray(z).some((x) => x);
    const bad = main.some((x) => x < 0x20 || x >= 0x7f);
    if (bad || after) anomalies.push(`${name} : ${bad ? 'octets non imprimables' : 'octets non nuls après le premier NUL'} (brut ${d.toString('hex')})`);
    return [...main].map((x) => (x >= 0x20 && x < 0x7f ? String.fromCharCode(x) : '?')).join('');
  };
  const logo = crc16Modbus(b.subarray(0xc0, 0x15c)), head = crc16Modbus(b.subarray(0, 0x15e)), dLogo = b.readUInt16LE(0x15c), dHead = b.readUInt16LE(0x15e);
  if (logo !== dLogo) anomalies.push(`CRC du logo déclaré ${hex(dLogo, 4)}, calculé ${hex(logo, 4)}`);
  if (dLogo !== 0xcf56) anomalies.push(`pas de logo Nintendo (CRC du logo ${hex(dLogo, 4)} au lieu de 0xcf56) : cartouche homebrew, refusée par une console non modifiée`);
  if (head !== dHead) anomalies.push(`CRC de l’en-tête déclaré ${hex(dHead, 4)}, calculé ${hex(head, 4)} : les champs qui situent les régions peuvent être faux`);
  const cpu = (o: number, name: string) => {
    const off = u(o), entry = u(o + 4), ram = u(o + 8), size = u(o + 12);
    if (size && off + size > b.length) anomalies.push(`${name} déborde du fichier (${hex(off)} + ${size}) : non listé`);
    else if (size) files.push({ path: `${name}.bin`, off, size, role: `binaire ${name.toUpperCase()}`, extra: { adresse_ram: hex(ram), entree: hex(entry) } });
    return { decalage: hex(off), entree: hex(entry), adresse_ram: hex(ram), taille: size };
  };
  const arm9 = cpu(0x20, 'arm9'), arm7 = cpu(0x30, 'arm7');
  const fntOff = u(0x40), fntSize = u(0x44), fatOff = u(0x48), fatSize = u(0x4c), ov9 = [u(0x50), u(0x54)], ov7 = [u(0x58), u(0x5c)], banner = u(0x68);
  // Table d'allocation : début et fin de chaque fichier
  const fat: { s: number; e: number; ok: boolean }[] = [];
  if (fatSize && fatOff >= b.length) anomalies.push('table FAT déclarée au-delà du fichier : non lue');
  else if (fatSize) {
    const end = Math.min(b.length, fatOff + fatSize);
    if (fatOff + fatSize > b.length) anomalies.push('table FAT qui déborde du fichier : lue jusqu’à la fin');
    let bad = 0;
    for (let p = fatOff; p + 8 <= end && fat.length < 61440; p += 8) { const s = u(p), e = u(p + 4), ok = e >= s && e <= b.length; if (!ok && !(s === 0 && e === 0)) bad++; fat.push({ s, e, ok }); }
    if (bad) anomalies.push(`${bad} entrée(s) FAT hors du fichier ou à l’envers : non listées`);
  }
  const claimed = new Map<number, string>();
  // Recouvrements (32 octets par entrée)
  const overlays = (t: number[], cpuName: string) => {
    const [off, size] = t; let n = 0;
    if (!size) return 0;
    if (off >= b.length) { anomalies.push(`table des recouvrements ${cpuName.toUpperCase()} au-delà du fichier : non lue`); return 0; }
    if (off + size > b.length) anomalies.push(`table des recouvrements ${cpuName.toUpperCase()} qui déborde : lue jusqu’à la fin`);
    for (let p = off; p + 32 <= Math.min(b.length, off + size); p += 32) {
      n++;
      const id = u(p), fid = u(p + 24), f = fat[fid];
      if (!f || !f.ok) { anomalies.push(`recouvrement ${cpuName} n°${id} : fichier ${fid} sans entrée FAT valable, non listé`); continue; }
      if (claimed.has(fid)) { anomalies.push(`recouvrement ${cpuName} n°${id} : fichier ${fid} déjà pris par ${claimed.get(fid)}`); continue; }
      const path = `recouvrements/${cpuName}/recouvrement_${id}.bin`;
      claimed.set(fid, path);
      files.push({ path, off: f.s, size: f.e - f.s, role: `recouvrement ${cpuName.toUpperCase()}`, extra: { fichier: fid, adresse_ram: hex(u(p + 4)), taille_ram: u(p + 8), taille_bss: u(p + 12), init_statique: `${hex(u(p + 16))}–${hex(u(p + 20))}`, drapeaux: hex(u(p + 28)) } });
    }
    return n;
  };
  const n9 = overlays(ov9, 'arm9'), n7 = overlays(ov7, 'arm7');
  // Table des noms : répertoires (0xF000 + n), fichiers numérotés à partir du premier identifiant du répertoire
  let dirs = 0;
  if (fntSize && fntOff >= b.length) anomalies.push('table FNT déclarée au-delà du fichier : non lue');
  else if (fntSize) {
    const end = Math.min(b.length, fntOff + fntSize);
    if (fntOff + fntSize > b.length) anomalies.push('table FNT qui déborde : lue jusqu’à la fin');
    const total = fntOff + 8 <= end ? b.readUInt16LE(fntOff + 6) : 0, rows = Math.min(total, 4096, Math.floor((end - fntOff) / 8));
    if (rows < Math.min(total, 4096)) anomalies.push(`table FNT tronquée : ${Math.min(total, 4096) - rows} ligne(s) de répertoire manquantes`);
    const starts = Array.from({ length: rows }, (_, i) => fntOff + u(fntOff + i * 8)), sorted = [...new Set(starts)].sort((a, c) => a - c);
    const subEnd = (s: number) => sorted.find((x) => x > s) ?? end;
    if (rows && starts[0] < fntOff + rows * 8) anomalies.push('sous-table du répertoire racine qui commence dans la table principale');
    const seen = new Set<number>(), unsafe: string[] = [];
    const safe = (nm: string) => nm && nm !== '.' && nm !== '..' && !/[/\\:*?"<>|\x00-\x1f\x7f-\xff]|[. ]$/.test(nm) && !/^(con|prn|aux|nul|com\d|lpt\d)(\..*)?$/i.test(nm);
    const walk = (dir: number, path: string, depth: number): void => {
      const i = dir & 0xfff;
      if (i >= rows || seen.has(i) || depth > 64) return;
      seen.add(i); dirs++;
      const s = starts[i], e = subEnd(s), names = new Set<string>();
      let p = s, fid = b.readUInt16LE(fntOff + i * 8 + 4), closed = false;
      if (starts.filter((x) => x === s).length > 1) { anomalies.push(`répertoire ${hex(dir, 4)} : sous-table partagée, noms omis`); return; }
      while (p < e) {
        const t = b[p++];
        if (!t) { closed = true; break; }
        const l = t & 0x7f;
        if (p + l + (t & 0x80 ? 2 : 0) > e) { anomalies.push(`répertoire ${hex(dir, 4)} : entrée qui dépasse sa sous-table`); break; }
        const nm = b.toString('latin1', p, p + l); p += l;
        const ok = safe(nm) && !names.has(nm); names.add(nm);
        if (t & 0x80) { const sub = b.readUInt16LE(p); p += 2; if (!ok) { unsafe.push(nm); continue; } walk(sub, path ? `${path}/${nm}` : nm, depth + 1); continue; }
        const id = fid++, f = fat[id];
        if (!ok) { unsafe.push(nm); continue; }
        if (!f || !f.ok) continue;
        if (claimed.has(id)) { anomalies.push(`fichier ${id} (« ${nm} ») déjà pris par ${claimed.get(id)}`); continue; }
        const q = `fichiers/${path ? `${path}/` : ''}${nm}`;
        claimed.set(id, q);
        files.push({ path: q, off: f.s, size: f.e - f.s, role: 'fichier', extra: { fichier: id } });
      }
      if (!closed && p >= e) anomalies.push(`répertoire ${hex(dir, 4)} : sous-table sans terminateur`);
    };
    if (rows) walk(0xf000, '', 0);
    if (unsafe.length) anomalies.push(`${unsafe.length} nom(s) non portables ou en double (${unsafe.slice(0, 8).map((x) => JSON.stringify(x)).join(', ')}${unsafe.length > 8 ? ', …' : ''}) : fichiers listés sous fat/`);
  }
  // Fichiers FAT qu'aucun nom ni recouvrement n'a atteints
  fat.forEach((f, id) => { if (f.ok && f.e > f.s && !claimed.has(id)) files.push({ path: `fat/${id}.bin`, off: f.s, size: f.e - f.s, role: 'fichier sans nom', extra: { fichier: id } }); });
  const info = {
    format: 'ROM Nintendo DS', titre: txt(0, 12, 'titre'), code_jeu: txt(0x0c, 4, 'code du jeu'), code_editeur: txt(0x10, 2, 'code de l’éditeur'), unite: UNIT[b[0x12]] ?? `inconnue (${b[0x12]})`,
    capacite: `${128 << Math.min(b[0x14], 20)} Kio`, version: b[0x1e], arm9, arm7,
    tables: { fnt: { decalage: hex(fntOff), taille: fntSize }, fat: { decalage: hex(fatOff), taille: fatSize }, recouvrements_arm9: { decalage: hex(ov9[0]), taille: ov9[1] }, recouvrements_arm7: { decalage: hex(ov7[0]), taille: ov7[1] }, banniere: hex(banner) },
    taille_rom_utilisee: u(0x80), taille_entete: u(0x84),
    crc_logo: { declare: hex(dLogo, 4), calcule: hex(logo, 4) }, crc_entete: { declare: hex(dHead, 4), calcule: hex(head, 4) },
    fichiers_fat: fat.length, repertoires: dirs, recouvrements: { arm9: n9, arm7: n7 },
  };
  if (banner && banner + 0x840 <= b.length) files.push({ path: 'banniere.bin', off: banner, size: 0x840, role: 'icône et titres' });
  // En-tête : 0x200 octets, 0x1000 avec l'en-tête étendu des cartouches DSi (unités 2 et 3)
  files.push({ path: 'entete.bin', off: 0, size: Math.min(b.length, b[0x12] & 2 ? 0x1000 : 0x200), role: 'en-tête' });
  return { info: { ...info, anomalies }, files, anomalies };
}
