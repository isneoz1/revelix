// Small shared readers: text, lenient gzip, XML or binary plist, file read under a cap, folder walk.
import { openSync, fstatSync, readFileSync, readSync, closeSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { identify } from '../formats/identify.ts';
import { inflateTolerant } from '../archive/codecs.ts';
import { parsePlist, parseBplist } from '../formats/serial.ts';
import { plural } from './cut.ts';
import { InputError } from '../core/schema.ts';

export const gunzipTolerant = (b: Buffer): Buffer => inflateTolerant(b, 'gzip');
/**
 * Content of a file read through its descriptor: the checked size and the bytes read belong to the same file (no
 * race between check and read); null if it exceeds “max” bytes, or if “max”, a function given the size, says no.
 */
export function readCapped(path: string, max: number | ((size: number) => boolean)): Buffer | null {
  const fd = openSync(path, 'r');
  try { const n = fstatSync(fd).size; return (typeof max === 'number' ? n <= max : max(n)) ? readFileSync(fd) : null; } finally { closeSync(fd); }
}
/** The first “n” bytes of a file and its whole size, from one opening. */
export function readHead(path: string, n: number): { data: Buffer; size: number } {
  const fd = openSync(path, 'r');
  try { const size = fstatSync(fd).size, b = Buffer.alloc(Math.min(size, n)); return { data: b.subarray(0, readSync(fd, b, 0, b.length, 0)), size }; } finally { closeSync(fd); }
}
/**
 * Text of a file the user named, read in one step (no existence check before the read, so nothing can change in
 * between); null if the path is a folder.
 */
export function readTextOrFolder(path: string, what = ''): string | null {
  try { return readFileSync(path, 'utf8'); } catch (e: any) {
    if (e?.code === 'EISDIR') return null;
    if (e?.code === 'ENOENT') throw new InputError(`${what ? `${what} not found` : 'Not found'}: ${path}`);
    throw e;
  }
}
/** Text of a file, BOM removed, UTF-16 recognized. */
export function readText(b: Buffer): string {
  if (b[0] === 0xff && b[1] === 0xfe) return b.toString('utf16le', 2);
  if (b[0] === 0xfe && b[1] === 0xff) return Buffer.from(b.subarray(2)).swap16().toString('utf16le');
  return b.toString('utf8').replace(/^\ufeff/, '');
}
export const parsePlistAny = (b: Buffer): any => (b.toString('latin1', 0, 6) === 'bplist' ? parseBplist(b) : parsePlist(b));

/**
 * Folder walk: regular files (kept by `keep`, if given), 16 levels deep at most, `max` at most.
 * What was not walked is counted so it can be said: cap reached (one more file exists), folders too
 * deep, unreadable entries (permissions, broken link), special entries (pipe, socket, device: never read).
 */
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
/** What the walk did not cover, in sentences. */
export const walkLimits = (w: Walk, max: number, what = 'file'): string[] => [
  ...(w.capped ? [`list stopped at ${plural(max, what)} (max parameter): there are more`] : []),
  ...(w.deep ? [`${plural(w.deep, 'folder')} beyond 16 levels not walked`] : []),
  ...(w.unreadable ? [`${plural(w.unreadable, 'unreadable folder entry', 'unreadable folder entries')} (permissions, broken link)`] : []),
  ...(w.special ? [`${plural(w.special, 'special entry', 'special entries')} skipped (pipe, socket, device)`] : []),
];

/** Text as is, or hexadecimal preview of binary content. */
export function preview(b: Buffer, name = '', total = b.length, desc = ''): string {
  const tx = b.toString('utf8'), head = tx.slice(0, 4000);
  let odd = 0;
  for (let i = 0; i < head.length; i++) { const c = head.charCodeAt(i); if (c === 0xfffd || (c < 32 && c !== 9 && c !== 10 && c !== 12 && c !== 13 && c !== 27) || c === 127) odd++; }
  // A cut in the middle of a character does not make a file binary
  if (odd <= 1 + head.length / 400) return tx.slice(0, 200_000);
  const rows = Math.min(64, Math.ceil(b.length / 16)), L = [`${name ? name + ' — ' : ''}${desc || identify(b, name).desc}, ${plural(total, 'byte')}`];
  for (let i = 0; i < rows; i++) { const s = b.subarray(i * 16, i * 16 + 16); L.push(`${(i * 16).toString(16).padStart(8, '0')}  ${[...s].map((z) => z.toString(16).padStart(2, '0')).join(' ').padEnd(47)}  ${[...s].map((z) => (z >= 32 && z < 127 ? String.fromCharCode(z) : '.')).join('')}`); }
  return L.join('\n');
}
