// Empreintes floues : ssdeep (CTPH, implémentation indépendante compatible avec ssdeep 2.14) et TLSH (portage
// de l'implémentation de référence de Trend Micro, 128 seaux, somme de contrôle d'un octet, préfixe « T1 »).
// Les deux servent à retrouver des fichiers proches : variantes d'un même programme, versions successives.
// Partie TLSH : traduction en TypeScript de https://github.com/trendmicro/tlsh — Copyright 2013 Trend Micro
// Incorporated, sous licence Apache-2.0 (voir THIRD_PARTY_NOTICES.md et engines/ghidra/LICENSE-APACHE-2.0).
import { createHash } from 'node:crypto';
import { V_TABLE, TOPVAL } from './tlshtables.ts';

// ───────────── ssdeep ─────────────
// Un hachage glissant sur 7 octets découpe le contenu en morceaux ; chaque morceau donne un caractère (6 bits d'un
// hachage FNV). Deux tailles de bloc (b et 2b) sont gardées pour pouvoir comparer des fichiers de tailles voisines.
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const WINDOW = 7, MIN_BLOCK = 3, SIG = 64, FNV_PRIME = 0x01000193, FNV_INIT = 0x28021967;

/** Un passage : signature pour la taille de bloc `bs` (64 caractères au plus) et pour 2·bs (32 au plus). */
function ctphPass(b: Uint8Array, bs: number): { p1: string; p2: string; n1: number } {
  const win = new Uint8Array(WINDOW), d1: string[] = [], d2: string[] = [], bs2 = bs * 2;
  let s1 = 0, s2 = 0, s3 = 0, h1 = FNV_INIT, h2 = FNV_INIT, tail1 = '', tail2 = '', w = 0;
  for (let i = 0; i < b.length; i++) {
    const c = b[i];
    s2 = s2 - s1 + WINDOW * c;
    s1 = s1 + c - win[w];
    win[w] = c; w = w === WINDOW - 1 ? 0 : w + 1;
    s3 = ((s3 << 5) ^ c) >>> 0;
    h1 = (Math.imul(h1, FNV_PRIME) ^ c) >>> 0;
    h2 = (Math.imul(h2, FNV_PRIME) ^ c) >>> 0;
    const r = (s1 + s2 + s3) >>> 0;
    if (r % bs !== bs - 1) continue;
    // Une fois la signature pleine, le dernier caractère couvre tout le reste (il est réécrit, sans remise à zéro).
    if (d1.length < SIG - 1) { d1.push(B64[h1 & 63]); h1 = FNV_INIT; } else tail1 = B64[h1 & 63];
    if (r % bs2 !== bs2 - 1) continue;
    if (d2.length < SIG / 2 - 1) { d2.push(B64[h2 & 63]); h2 = FNV_INIT; } else tail2 = B64[h2 & 63];
  }
  // Le morceau final n'est ajouté que si la fenêtre n'est pas nulle (fin de fichier faite d'au moins 7 zéros sinon).
  const live = ((s1 + s2 + s3) >>> 0) !== 0;
  return { p1: d1.join('') + (live ? B64[h1 & 63] : tail1), p2: d2.join('') + (live ? B64[h2 & 63] : tail2), n1: d1.length };
}

/** Empreinte ssdeep d'un contenu (« taille:signature:signature »). */
export function ssdeep(b: Uint8Array): string {
  let bs = MIN_BLOCK;
  while (bs * SIG < b.length) bs *= 2;
  for (;;) {
    const r = ctphPass(b, bs);
    // Trop peu de morceaux pour cette taille de bloc : on recommence avec un bloc deux fois plus petit.
    if (bs > MIN_BLOCK && r.n1 < SIG / 2) { bs /= 2; continue; }
    return `${bs}:${r.p1}:${r.p2}`;
  }
}

/** ssdeep incrémental, pour un fichier de toute taille lu par blocs (taille totale connue d'avance) : tous les niveaux de
 * bloc utiles sont tenus en un seul passage ; un niveau qui ne peut plus être choisi est abandonné (comme ssdeep 2.14),
 * si bien que quelques niveaux seulement restent actifs. Résultat identique à ssdeep(). */
export class SsdeepStream {
  #win = new Uint8Array(WINDOW); #w = 0; #s1 = 0; #s2 = 0; #s3 = 0; #n = 0; #start = 0;
  #lv: { h: number; half: number; dig: string[]; over: string; halfdig: string }[] = [{ h: FNV_INIT, half: FNV_INIT, dig: [], over: '', halfdig: '' }];
  readonly size: number;
  constructor(size: number) { this.size = size; }
  update(b: Uint8Array): this {
    const lv = this.#lv, win = this.#win;
    for (let k = 0; k < b.length; k++) {
      const c = b[k];
      this.#s2 = this.#s2 - this.#s1 + WINDOW * c;
      this.#s1 = this.#s1 + c - win[this.#w];
      win[this.#w] = c; this.#w = this.#w === WINDOW - 1 ? 0 : this.#w + 1;
      this.#s3 = ((this.#s3 << 5) ^ c) >>> 0;
      for (let i = this.#start; i < lv.length; i++) { const l = lv[i]; l.h = (Math.imul(l.h, FNV_PRIME) ^ c) >>> 0; l.half = (Math.imul(l.half, FNV_PRIME) ^ c) >>> 0; }
      const r = (this.#s1 + this.#s2 + this.#s3) >>> 0;
      for (let i = this.#start; i < lv.length; i++) {
        const bs = MIN_BLOCK * 2 ** i;
        if (r % bs !== bs - 1) break;
        const l = lv[i];
        // Premier morceau de ce niveau : le niveau suivant naît avec le même état (rien n'y a encore été découpé).
        if (!l.dig.length && i === lv.length - 1 && lv.length < 31) lv.push({ h: l.h, half: l.half, dig: [], over: '', halfdig: '' });
        const ch = B64[l.h & 63];
        l.halfdig = B64[l.half & 63];
        if (l.dig.length < SIG - 1) { l.dig.push(ch); l.h = FNV_INIT; l.over = ''; if (l.dig.length < SIG / 2) { l.half = FNV_INIT; l.halfdig = ''; } }
        else {
          l.over = ch;
          // Niveau plein dont le suivant a déjà 32 caractères, sous l'estimation initiale : il ne sera jamais choisi.
          if (lv.length - this.#start >= 2 && MIN_BLOCK * 2 ** this.#start * SIG < this.size && lv[this.#start + 1].dig.length >= SIG / 2) this.#start++;
        }
      }
    }
    this.#n += b.length;
    return this;
  }
  digest(): string {
    const lv = this.#lv, live = ((this.#s1 + this.#s2 + this.#s3) >>> 0) !== 0;
    let bi = 0;
    while (MIN_BLOCK * 2 ** bi * SIG < this.#n && bi < 30) bi++;
    while (bi >= lv.length) bi--;
    while (bi > this.#start && lv[bi].dig.length < SIG / 2) bi--;
    const a = lv[bi];
    let out = `${MIN_BLOCK * 2 ** bi}:${a.dig.join('')}${live ? B64[a.h & 63] : a.over}:`;
    if (bi < lv.length - 1) { const b = lv[bi + 1]; out += b.dig.slice(0, SIG / 2 - 1).join('') + (live ? B64[b.half & 63] : b.halfdig); }
    else if (live) out += B64[a.h & 63];
    return out;
  }
}

/** Plus de trois caractères identiques consécutifs n'apportent rien à la comparaison : on les ramène à trois. */
const squeeze = (s: string) => s.replace(/(.)\1{3,}/g, '$1$1$1');

/** Distance d'édition où une substitution coûte 2 (= suppression + insertion) : n + m − 2·plus longue sous-suite commune. */
function editDistance(a: string, b: string): number {
  const prev = new Uint16Array(b.length + 1), cur = new Uint16Array(b.length + 1);
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) cur[j] = a[i - 1] === b[j - 1] ? prev[j - 1] + 1 : Math.max(prev[j], cur[j - 1]);
    prev.set(cur);
  }
  return a.length + b.length - 2 * prev[b.length];
}
function commonRun(a: string, b: string): boolean {
  if (a.length < WINDOW || b.length < WINDOW) return false;
  const seen = new Set<string>();
  for (let i = 0; i + WINDOW <= a.length; i++) seen.add(a.slice(i, i + WINDOW));
  for (let i = 0; i + WINDOW <= b.length; i++) if (seen.has(b.slice(i, i + WINDOW))) return true;
  return false;
}
function scoreParts(a: string, b: string, bs: number): number {
  // Sans sous-chaîne commune de 7 caractères, la ressemblance n'est pas significative.
  if (a.length > SIG || b.length > SIG || !commonRun(a, b)) return 0;
  let s = Math.floor((editDistance(a, b) * SIG) / (a.length + b.length));
  s = Math.floor((100 * s) / SIG);
  if (s >= 100) return 0;
  s = 100 - s;
  // Petits blocs : on borne le score pour ne pas surestimer la ressemblance de très petits contenus.
  const cap = Math.floor(bs / MIN_BLOCK) * Math.min(a.length, b.length);
  return bs >= Math.floor((99 + WINDOW) / WINDOW) * MIN_BLOCK ? s : Math.min(s, cap);
}
const SSDEEP_RE = /^(\d+):([A-Za-z0-9+/]*):([A-Za-z0-9+/]*)(?:,.*)?$/;
export const isSsdeep = (s: string) => SSDEEP_RE.test(s.trim());

/** Ressemblance de deux empreintes ssdeep, de 0 (rien en commun) à 100 (identiques). */
export function ssdeepCompare(x: string, y: string): number {
  const m = SSDEEP_RE.exec(x.trim()), n = SSDEEP_RE.exec(y.trim());
  if (!m || !n) throw new Error('empreinte ssdeep invalide (attendu « taille:signature:signature »)');
  const b1 = Number(m[1]), b2 = Number(n[1]);
  if (b1 !== b2 && b1 !== b2 * 2 && b2 !== b1 * 2) return 0;
  const a1 = squeeze(m[2]), a2 = squeeze(m[3]), c1 = squeeze(n[2]), c2 = squeeze(n[3]);
  if (b1 === b2 && a1 === c1 && a2 === c2) return 100;
  if (b1 === b2) return Math.max(scoreParts(a1, c1, b1), scoreParts(a2, c2, b1 * 2));
  if (b1 === b2 * 2) return scoreParts(a1, c2, b1);
  return scoreParts(a2, c1, b2);
}

// ───────────── TLSH ─────────────
// Histogramme de 128 seaux alimenté par des triplets d'octets d'une fenêtre de 5 (hachage de Pearson), puis codage
// de chaque seau sur 2 bits selon les quartiles. Distance : 0 = identique ; < 50 très proche ; > 200 sans rapport.
const MIN_TLSH = 50;
const pearson = (salt: number, a: number, b: number, c: number) => V_TABLE[V_TABLE[V_TABLE[salt ^ a] ^ b] ^ c];
function lCapturing(len: number): number {
  let bottom = 0, top = TOPVAL.length, i = 85;
  for (;;) {
    if (i === 0) return 0;
    if (i >= TOPVAL.length) return TOPVAL.length - 1;
    if (len <= TOPVAL[i] && len > TOPVAL[i - 1]) return i;
    if (len < TOPVAL[i]) top = i - 1; else bottom = i + 1;
    i = (bottom + top) >> 1;
  }
}
const swapNibbles = (x: number) => ((x & 0x0f) << 4) | (x >> 4);
const hex2 = (x: number) => x.toString(16).toUpperCase().padStart(2, '0');

/** TLSH incrémental (fichier lu par blocs) : même résultat que tlsh(). */
export class TlshStream {
  #bucket = new Uint32Array(256); #check = 0; #n = 0; #a0 = 0; #a1 = 0; #a2 = 0; #a3 = 0;
  update(b: Uint8Array): this {
    const bucket = this.#bucket;
    let a0 = this.#a0, a1 = this.#a1, a2 = this.#a2, a3 = this.#a3, check = this.#check, n = this.#n;
    for (let k = 0; k < b.length; k++, n++) {
      const a4 = b[k];
      if (n >= 4) {
        check = pearson(1, a4, a3, check);
        bucket[pearson(49, a4, a3, a2)]++; bucket[pearson(12, a4, a3, a1)]++; bucket[pearson(178, a4, a2, a1)]++;
        bucket[pearson(166, a4, a2, a0)]++; bucket[pearson(84, a4, a3, a0)]++; bucket[pearson(230, a4, a1, a0)]++;
      }
      a0 = a1; a1 = a2; a2 = a3; a3 = a4;
    }
    this.#a0 = a0; this.#a1 = a1; this.#a2 = a2; this.#a3 = a3; this.#check = check; this.#n = n;
    return this;
  }
  digest(): string | null { return this.#n < MIN_TLSH ? null : tlshFinal(this.#bucket, this.#check, this.#n); }
}
/** Empreinte TLSH (« T1… », 72 caractères), ou null si le contenu est trop court ou trop uniforme. */
export function tlsh(b: Uint8Array): string | null {
  if (b.length < MIN_TLSH) return null;
  const bucket = new Uint32Array(256);
  let check = 0;
  for (let i = 4; i < b.length; i++) {
    const a4 = b[i], a3 = b[i - 1], a2 = b[i - 2], a1 = b[i - 3], a0 = b[i - 4];
    check = pearson(1, a4, a3, check);
    bucket[pearson(49, a4, a3, a2)]++;
    bucket[pearson(12, a4, a3, a1)]++;
    bucket[pearson(178, a4, a2, a1)]++;
    bucket[pearson(166, a4, a2, a0)]++;
    bucket[pearson(84, a4, a3, a0)]++;
    bucket[pearson(230, a4, a1, a0)]++;
  }
  return tlshFinal(bucket, check, b.length);
}
function tlshFinal(bucket: Uint32Array, check: number, length: number): string | null {
  const sorted = Array.from(bucket.subarray(0, 128)).sort((x, y) => x - y), q1 = sorted[31], q2 = sorted[63], q3 = sorted[95];
  if (q3 === 0) return null;
  let nonzero = 0;
  for (let i = 0; i < 128; i++) if (bucket[i]) nonzero++;
  if (nonzero <= 64) return null;
  const code = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    let h = 0;
    for (let j = 0; j < 4; j++) { const k = bucket[4 * i + j]; h += (q3 < k ? 3 : q2 < k ? 2 : q1 < k ? 1 : 0) << (j * 2); }
    code[i] = h;
  }
  const q1r = Math.floor((q1 * 100) / q3) % 16, q2r = Math.floor((q2 * 100) / q3) % 16;
  let s = 'T1' + hex2(swapNibbles(check)) + hex2(swapNibbles(lCapturing(length))) + hex2(swapNibbles((q2r << 4) | q1r));
  for (let i = 31; i >= 0; i--) s += hex2(code[i]);
  return s;
}
const TLSH_RE = /^(?:T1)?([0-9A-Fa-f]{70})$/;
export const isTlsh = (s: string) => TLSH_RE.test(s.trim());
function tlshParts(s: string) {
  const m = TLSH_RE.exec(s.trim());
  if (!m) throw new Error('empreinte TLSH invalide (attendu « T1 » suivi de 70 chiffres hexadécimaux)');
  const by = Buffer.from(m[1], 'hex'), q = swapNibbles(by[2]);
  return { check: swapNibbles(by[0]), len: swapNibbles(by[1]), q1: q & 15, q2: q >> 4, code: by.subarray(3) };
}
const modDiff = (x: number, y: number, r: number) => { const d = Math.abs(x - y); return Math.min(d, r - d); };
const PAIR = [0, 1, 2, 6];
/** Distance TLSH (0 = identique) ; `withLength` compte aussi l'écart de taille, comme l'outil de référence. */
export function tlshDiff(x: string, y: string, withLength = true): number {
  const a = tlshParts(x), b = tlshParts(y);
  let d = 0;
  if (withLength) { const l = modDiff(a.len, b.len, 256); d = l <= 1 ? l : l * 12; }
  const q1 = modDiff(a.q1, b.q1, 16), q2 = modDiff(a.q2, b.q2, 16);
  d += q1 <= 1 ? q1 : (q1 - 1) * 12;
  d += q2 <= 1 ? q2 : (q2 - 1) * 12;
  if (a.check !== b.check) d++;
  for (let i = 0; i < 32; i++) for (let k = 0; k < 8; k += 2) d += PAIR[Math.abs(((a.code[i] >> k) & 3) - ((b.code[i] >> k) & 3))];
  return d;
}

// ───────────── En-tête Rich (PE) ─────────────
/** MD5 de l'en-tête Rich déchiffré (de 0x80 jusqu'à « Rich »), calculé comme pefile et VirusTotal. */
export function richHash(b: Uint8Array): string | null {
  if (b.length < 0x80 + 16 || b[0] !== 0x4d || b[1] !== 0x5a) return null;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength), lfanew = dv.getUint32(0x3c, true);
  const end = Math.min(b.length, lfanew + 24);
  let at = -1;
  for (let i = 0x80; i + 4 <= end; i++) if (b[i] === 0x52 && b[i + 1] === 0x69 && b[i + 2] === 0x63 && b[i + 3] === 0x68) { at = i; break; }
  if (at < 0 || (at - 0x80) % 4 || at + 8 > b.length) return null;
  const key = dv.getUint32(at + 4, true), check = dv.getUint32(0x84, true);
  if ((dv.getUint32(0x80, true) ^ check) !== 0x536e6144 || dv.getUint32(0x88, true) !== check || dv.getUint32(0x8c, true) !== check) return null;
  const clear = Buffer.alloc(at - 0x80);
  for (let i = 0; i < clear.length; i++) clear[i] = b[0x80 + i] ^ ((key >>> ((i & 3) * 8)) & 0xff);
  return createHash('md5').update(clear).digest('hex');
}
