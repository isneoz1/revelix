import { identify } from '../formats/identify.ts';
// Petits lecteurs partagés : texte, gzip tolérant, plist XML ou binaire.
import { inflateTolerant } from '../archive/codecs.ts';
import { parsePlist, parseBplist } from '../formats/serial.ts';

export const gunzipTolerant = (b: Buffer): Buffer => inflateTolerant(b, 'gzip');
/** Texte d'un fichier, BOM retiré, UTF-16 reconnu. */
export function readText(b: Buffer): string {
  if (b[0] === 0xff && b[1] === 0xfe) return b.toString('utf16le', 2);
  if (b[0] === 0xfe && b[1] === 0xff) return Buffer.from(b.subarray(2)).swap16().toString('utf16le');
  return b.toString('utf8').replace(/^﻿/, '');
}
export const parsePlistAny = (b: Buffer): any => (b.toString('latin1', 0, 6) === 'bplist' ? parseBplist(b) : parsePlist(b));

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
