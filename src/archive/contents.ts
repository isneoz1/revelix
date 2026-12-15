// Every file inside a container, nested containers included (a JAR in a ZIP in a .tar.gz): what the search tools go
// through. Searching the packed bytes alone would answer “nothing” about content that was never looked at.
import { openArchive, type Archive } from './archive.ts';
import { identify, type Ident } from '../formats/identify.ts';
import { cutText, plural } from '../util/cut.ts';

/** One readable content: `path` is its place inside the target (outer/inner/file). */
export interface Piece { path: string; data: Buffer; ident: Ident }
/** What was read, and everything that was not: turned into limits by leftNotes(). */
export interface Left { files: number; bytes: number; containers: number; big: string[]; over: number; bad: string[]; locked: string[]; deep: string[]; skipped: number; stopped: boolean }
export interface WalkOpts {
  /** Type of the outer container, when it is already known, and the container itself when it is already open. */
  ident?: Ident; opened?: Archive | null;
  password?: string;
  /** Largest file read, total read, number of files, nesting depth. */
  maxFile?: number; maxTotal?: number; maxFiles?: number; depth?: number;
  /** Names that this search has no use for (images, fonts…). */
  skip?: RegExp;
  /** Also gives the nested containers themselves, before their content. */
  containers?: boolean;
  signal?: AbortSignal;
}
export const newLeft = (): Left => ({ files: 0, bytes: 0, containers: 0, big: [], over: 0, bad: [], locked: [], deep: [], skipped: 0, stopped: false });

const NATIVE = /^(pe|elf|macho|dotnet)$/;
/** Formats that carry other files and are worth reading themselves: a program, a raw kernel. */
const SELF = /^(pe|elf|macho|dotnet|linux)$/;
/** Formats that openArchive() can open but whose own bytes are already readable: a capture, a game image, raw code. */
const PLAIN = /^(md|n64|dds|ktx|glb|bink|vkcache|wav|ico|cur|icns|dtb|optionrom|labview|ihex|srec|uf2)$/;
/** Opens a container, or an executable that carries one (installer, self-extracting archive, packed program). */
export function openCarrier(b: Buffer, id: Ident, name: string, password?: string): Archive | null {
  if (PLAIN.test(id.type)) return null;
  const a = openArchive(b, id.type, name, { password });
  if (a || !NATIVE.test(id.type)) return a?.entries.length ? a : null;
  const z = b.lastIndexOf('PK\x05\x06', -1, 'latin1');
  if (z > 0) { try { const q = openArchive(b, 'zip', name, { password }); if (q?.entries.length) return q; } catch { /* accidental signature */ } }
  for (const [sig, ty] of [['7z\xbc\xaf\x27\x1c\0', '7z'], ['Rar!\x1a\x07', 'rar']] as const) { const q = b.indexOf(Buffer.from(sig, 'latin1')); if (q > 0) { try { const r = openArchive(b.subarray(q), ty, name, { password }); if (r?.entries.length) return r; } catch { /* accidental signature */ } } }
  return null;
}
const STREAM = /^(?:gzip|bzip2|xz|lzma|zstd|lz4|lz4legacy|zlib|lzip|lzop|lzfse|snappy|compress|pbzx|szdd|kwaj|uzip)$/;
/** A compressed stream that holds an archive (.tar.gz, .cpio.xz, .img.zst): the archive itself, without the level in between. */
export function peel(a: Archive, password?: string): Archive {
  for (let k = 0; k < 4; k++) {
    if (!STREAM.test(a.type) || a.entries.length !== 1 || a.entries[0].dir) return a;
    const e = a.entries[0];
    let q: Archive | null;
    try { const d = e.read(), id = identify(d, e.path); if (SELF.test(id.type)) return a; q = openCarrier(d, id, e.path, password); } catch { return a; }
    if (!q) return a;
    a = { ...q, type: STREAM.test(q.type) ? q.type : `${a.type} → ${q.type}`, notes: [...a.notes, ...q.notes] };
  }
  return a;
}
/** A file by its path, through the nested containers: “lib/a.jar/META-INF/MANIFEST.MF”. */
export function inside(a: Archive, path: string, password?: string): { path: string; read: () => Buffer; size: number; mode?: number } | null {
  const want = path.replace(/\\/g, '/').replace(/^\.?\/+/, ''), clean = (s: string) => s.replace(/\\/g, '/').replace(/^\.?\/+/, '').replace(/\/$/, '');
  const hit = a.entries.find((e) => !e.dir && clean(e.path) === want) ?? a.entries.find((e) => !e.dir && clean(e.path).toLowerCase() === want.toLowerCase());
  if (hit) return hit;
  // The longest entry that starts this path is the container to open next
  for (const e of a.entries.filter((q) => !q.dir && want.startsWith(clean(q.path) + '/')).sort((m, n) => n.path.length - m.path.length)) {
    const d = e.read(), q = openCarrier(d, identify(d, e.path), e.path.split('/').pop() ?? e.path, password), r = q && inside(peel(q, password), want.slice(clean(e.path).length + 1), password);
    if (r) return { path: `${clean(e.path)}/${clean(r.path)}`, read: r.read, size: r.size };
  }
  return a.entries.find((e) => !e.dir && clean(e.path).toLowerCase().endsWith('/' + want.toLowerCase())) ?? a.entries.find((e) => !e.dir && clean(e.path).toLowerCase().endsWith(want.toLowerCase())) ?? null;
}
/** Every content of `b`. Nothing is given when `b` is not a container: the caller then reads the bytes themselves. */
export function* contents(b: Buffer, name: string, left: Left, o: WalkOpts = {}): Generator<Piece> {
  const maxFile = o.maxFile ?? 1 << 29, maxTotal = o.maxTotal ?? 2 ** 32, maxFiles = o.maxFiles ?? 200_000, depth = o.depth ?? 6;
  function* walk(data: Buffer, id: Ident, at: string, nm: string, level: number): Generator<Piece> {
    let a: Archive | null;
    try { a = !level && o.opened !== undefined ? o.opened : openCarrier(data, id, nm, o.password); } catch (e: any) { if (level) { left.bad.push(`${at.replace(/\/$/, '')} (${cutText(e.message, 80)})`); yield* leaf(data, id, at.replace(/\/$/, '')); } else throw e; return; }
    if (!a) { if (level) yield* leaf(data, id, at.replace(/\/$/, '')); return; }
    a = peel(a, o.password); left.containers++;
    if (level && (o.containers || SELF.test(id.type))) yield* leaf(data, id, at.replace(/\/$/, ''));
    for (const e of a.entries) {
      if (o.signal?.aborted) { left.stopped = true; return; }
      if (e.dir || e.path.endsWith('/')) continue;
      const path = at + e.path.replace(/^\.?\/+/, '');
      if (o.skip?.test(e.path)) { left.skipped++; continue; }
      if (left.files >= maxFiles || left.bytes >= maxTotal) { left.over++; continue; }
      if (e.size > maxFile) { left.big.push(path); continue; }
      let d: Buffer;
      try { d = e.read(); } catch (err: any) { (e.encrypted ? left.locked : left.bad).push(e.encrypted ? path : `${path} (${cutText(err.message, 80)})`); continue; }
      if (!d.length) continue;
      if (d.length > maxFile) { left.big.push(path); continue; }
      let i: Ident;
      try { i = identify(d, e.path); } catch { i = { type: 'data', category: 'unknown', desc: 'Binary data' }; }
      if (level + 1 >= depth) { left.deep.push(path); yield* leaf(d, i, path); continue; }
      yield* walk(d, i, `${path}/`, e.path.split('/').pop() ?? e.path, level + 1);
    }
  }
  function* leaf(data: Buffer, ident: Ident, path: string): Generator<Piece> { left.files++; left.bytes += data.length; yield { path, data, ident }; }
  yield* walk(b, o.ident ?? identify(b, name), '', name, 0);
}
const some = (l: string[]) => `${l.slice(0, 5).join(', ')}${l.length > 5 ? ` and ${l.length - 5} more` : ''}`;
/** The limits of a walk, in plain words. `skipped` names what the search left out on purpose. */
export function leftNotes(l: Left, skipped = 'images, sounds and fonts'): string[] {
  return [
    ...(l.files ? [`${plural(l.files, 'file')} read inside this container${l.containers > 1 ? ` and ${plural(l.containers - 1, 'nested one')}` : ''}`] : []),
    ...(l.skipped ? [`${plural(l.skipped, 'file')} not searched (${skipped})`] : []),
    ...(l.locked.length ? [`${plural(l.locked.length, 'file')} protected by a password, not read: ${some(l.locked)} (unpack action=open path=… password=… opens one)`] : []),
    ...(l.big.length ? [`${plural(l.big.length, 'file')} too large, not read: ${some(l.big)}`] : []),
    ...(l.bad.length ? [`${plural(l.bad.length, 'file')} unreadable or not opened: ${some(l.bad)}`] : []),
    ...(l.deep.length ? [`${plural(l.deep.length, 'container')} nested too deeply, searched without being opened: ${some(l.deep)}`] : []),
    ...(l.over ? [`${plural(l.over, 'file')} not read: too much content already`] : []),
    ...(l.stopped ? ['stopped before the end'] : []),
  ];
}
