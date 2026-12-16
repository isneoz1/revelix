// What the search tools read in a target: the program itself, or every file it holds when it is a container.
import type { Target } from '../core/session.ts';
import { contents, leftNotes, newLeft, openCarrier, peel, type Left, type Piece, type WalkOpts } from '../archive/contents.ts';
import type { Archive } from '../archive/archive.ts';
import type { Str } from '../native/strings.ts';
import { stringsIn, tableStrings } from '../formats/strtables.ts';

/** Images, sounds, fonts: no address, secret or text of interest, and by far the largest part of many packages. */
export const MEDIA = /\.(?:png|jpe?g|webp|avif|heic|gif|bmp|mp[34]|m4[av]|aac|flac|mov|avi|webm|mkv|ttf|otf|ttc|woff2?|eot|ogg|opus|wav)$/i;
/** The container, opened once; why it does not open is kept, to be said. */
const carrier = (x: Target): { archive: Archive | null; error?: string } => x.slot('carrier', () => { try { const a = openCarrier(x.data, x.ident, x.name); return { archive: a && peel(a) }; } catch (e: any) { return { archive: null, error: String(e.message) }; } });
/** A container is searched through its content. Executables keep their own strings; what they carry comes on top. */
export const isBox = (x: Target): boolean => !x.isNative && carrier(x).archive !== null;
export function* piecesOf(x: Target, left: Left, o: WalkOpts = {}): Generator<Piece> {
  const c = carrier(x);
  if (c.error) { left.bad.push(`${x.name} (${c.error})`); return; }
  if (c.archive) yield* contents(x.data, x.name, left, { ident: x.ident, opened: c.archive, ...o });
}

/** Strings of the target itself: those of its string tables, of its sections (native code, with addresses), or of its bytes. */
export function ownStrings(x: Target, min = 5): { list: Str[]; native: boolean } {
  const t = x.isNative && x.ident.type !== 'dotnet' ? null : x.slot('table-strings:' + min, () => ({ l: tableStrings(x.data, x.ident.type, min) })).l;
  return t ? { list: t, native: false } : x.isNative ? { list: x.strings.list, native: true } : { list: stringsIn(x.data, x.ident.type, { min }), native: false };
}
export interface Text { text: string; where: string }
/** Texts of a target, contents included: `where` is an address, an offset, or the file inside and its offset. */
export function* textsOf(x: Target, left: Left, min = 5, o: WalkOpts = {}): Generator<Text> {
  const own = !isBox(x) || x.isNative ? ownStrings(x, min) : null;
  if (own) for (const s of own.list) yield { text: s.text, where: own.native ? x.program.fmt(s.addr) : '0x' + s.off.toString(16) };
  if (x.isNative || isBox(x)) for (const p of piecesOf(x, left, { skip: MEDIA, ...o })) for (const s of stringsIn(p.data, p.ident.type, { min })) yield { text: s.text, where: `${p.path}:0x${s.off.toString(16)}` };
}
/** What a container holds: files by type, programs and scripts to look at first. */
export function boxSummary(x: Target, signal?: AbortSignal): { data: any; limits: string[] } {
  const left = newLeft(), by = new Map<string, number>(), code: { file: string; what: string; size: number }[] = []; let more = 0;
  for (const p of piecesOf(x, left, { containers: true, maxFiles: 20_000, signal })) {
    by.set(p.ident.desc, (by.get(p.ident.desc) ?? 0) + 1);
    if (/^(native|managed|script)$/.test(p.ident.category) || /^(dex|abc|hermes|js|wasm)$/.test(p.ident.type)) { if (code.length < 5000) code.push({ file: p.path, what: p.ident.desc, size: p.data.length }); else more++; }
  }
  code.sort((m, n) => n.size - m.size);
  const kinds = [...by].sort((m, n) => n[1] - m[1]);
  return { data: { files: left.files, by_type: Object.fromEntries(kinds.slice(0, 40)), ...(code.length ? { code: code.slice(0, 40) } : {}) }, limits: [...leftNotes(left), ...(kinds.length > 40 ? [`${kinds.length} types of file: the 40 most frequent are listed`] : []), ...(code.length + more > 40 ? [`${code.length + more} programs and scripts: the 40 largest are listed (unpack lists everything)`] : [])] };
}
