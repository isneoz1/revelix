// Petits lecteurs partagés : texte, gzip tolérant, plist XML ou binaire, fichier lu sous un plafond, parcours de dossier.
import { openSync, fstatSync, readFileSync, closeSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { identify } from '../formats/identify.ts';
import { inflateTolerant } from '../archive/codecs.ts';
import { parsePlist, parseBplist } from '../formats/serial.ts';

export const gunzipTolerant = (b: Buffer): Buffer => inflateTolerant(b, 'gzip');
/** Contenu d'un fichier lu par son descripteur : la taille vérifiée et les octets lus sont ceux du même fichier (pas de
 *  course entre vérification et lecture) ; null s'il dépasse « max » octets. */
export function readCapped(path: string, max: number): Buffer | null {
  const fd = openSync(path, 'r');
  try { return fstatSync(fd).size > max ? null : readFileSync(fd); } finally { closeSync(fd); }
}
/** Texte d'un fichier, BOM retiré, UTF-16 reconnu. */
export function readText(b: Buffer): string {
  if (b[0] === 0xff && b[1] === 0xfe) return b.toString('utf16le', 2);
  if (b[0] === 0xfe && b[1] === 0xff) return Buffer.from(b.subarray(2)).swap16().toString('utf16le');
  return b.toString('utf8').replace(/^﻿/, '');
}
export const parsePlistAny = (b: Buffer): any => (b.toString('latin1', 0, 6) === 'bplist' ? parseBplist(b) : parsePlist(b));

/** Parcours d'un dossier : fichiers ordinaires (retenus par `keep`, s'il est donné), sur 16 niveaux au plus, `max` au plus.
 *  Ce qui n'a pas été parcouru est compté pour être dit : plafond atteint (un fichier de plus existe), dossiers trop
 *  profonds, entrées illisibles (droits, lien cassé), entrées spéciales (tube, socket, périphérique : jamais lues). */
export interface Walk { files: string[]; capped: boolean; deep: number; unreadable: number; special: number }
export function walkDir(dir: string, max: number, keep?: (f: string) => boolean): Walk {
  const w: Walk = { files: [], capped: false, deep: 0, unreadable: 0, special: 0 };
  const go = (d: string, depth: number) => {
    if (depth > 16) { w.deep++; return; }
    let names: string[];
    try { names = readdirSync(d); } catch { w.unreadable++; return; }
    for (const n of names) {
      if (w.capped) return;
      const f = join(d, n);
      let st; try { st = statSync(f); } catch { w.unreadable++; continue; }
      if (st.isDirectory()) go(f, depth + 1);
      else if (!st.isFile()) w.special++;
      else if (!keep || keep(f)) { if (w.files.length >= max) { w.capped = true; return; } w.files.push(f); }
    }
  };
  go(dir, 0);
  return w;
}
/** Ce que le parcours n'a pas couvert, en phrases. */
export const walkLimits = (w: Walk, max: number, what = 'fichiers'): string[] => [
  ...(w.capped ? [`liste arrêtée à ${max} ${what} (paramètre max) : il y en a davantage`] : []),
  ...(w.deep ? [`${w.deep} dossier(s) au-delà de 16 niveaux non parcouru(s)`] : []),
  ...(w.unreadable ? [`${w.unreadable} entrée(s) de dossier illisible(s) (droits, lien cassé)`] : []),
  ...(w.special ? [`${w.special} entrée(s) spéciale(s) ignorée(s) (tube, socket, périphérique)`] : []),
];

/** Texte tel quel, ou aperçu hexadécimal d'un contenu binaire. */
export function preview(b: Buffer, name = '', total = b.length, desc = ''): string {
  const tx = b.toString('utf8'), head = tx.slice(0, 4000);
  let odd = 0;
  for (let i = 0; i < head.length; i++) { const c = head.charCodeAt(i); if (c === 0xfffd || (c < 32 && c !== 9 && c !== 10 && c !== 12 && c !== 13 && c !== 27) || c === 127) odd++; }
  // Une coupure au milieu d'un caractère ne fait pas un fichier binaire
  if (odd <= 1 + head.length / 400) return tx.slice(0, 200_000);
  const rows = Math.min(64, Math.ceil(b.length / 16)), L = [`${name ? name + ' — ' : ''}${desc || identify(b, name).desc}, ${total} octets`];
  for (let i = 0; i < rows; i++) { const s = b.subarray(i * 16, i * 16 + 16); L.push(`${(i * 16).toString(16).padStart(8, '0')}  ${[...s].map((z) => z.toString(16).padStart(2, '0')).join(' ').padEnd(47)}  ${[...s].map((z) => (z >= 32 && z < 127 ? String.fromCharCode(z) : '.')).join('')}`); }
  return L.join('\n');
}
