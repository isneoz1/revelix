// Dart: compiled applications (AOT snapshots of Flutter, in libapp.so or App.framework) and kernel files (.dill, and
// kernel_blob.bin of debug builds, which carry their source code). The strings of a snapshot are read as the runtime
// writes them, each with its length, without looking for printable bytes.
export interface Snapshot { at: number; size: number; kind: string; hash: string; options: string }
const KINDS = ['Full', 'FullCore', 'FullJIT', 'FullAOT', 'Module', 'None', 'Invalid'];
/** Snapshots of a file, wherever they are: magic, size, kind, hash of the runtime version, build options. */
export function dartSnapshots(b: Buffer): Snapshot[] {
  const out: Snapshot[] = [], magic = Buffer.from('f5f5dcdc', 'hex');
  for (let p = b.indexOf(magic); p >= 0 && out.length < 64; p = b.indexOf(magic, p + 4)) {
    if (p + 60 > b.length) break;
    const size = Number(b.readBigUInt64LE(p + 4)), kind = Number(b.readBigUInt64LE(p + 12)), hash = b.toString('latin1', p + 20, p + 52);
    if (!(size > 0 && size <= b.length) || kind > 8 || !/^[0-9a-f]{32}$/.test(hash)) continue;
    const z = b.indexOf(0, p + 52); out.push({ at: p, size, kind: KINDS[kind] ?? String(kind), hash, options: b.toString('latin1', p + 52, z < 0 || z > p + 2000 ? p + 52 : z).trim() });
  }
  return out;
}

export interface DartString { off: number; text: string }
interface Entry { off: number; next: number; two: boolean; n: number }
/** One string of the table: twice its length (plus one when UTF-16) in groups of 7 bits, the last one marked, then its text. */
function entry(b: Buffer, p: number, end: number): Entry | null {
  let v = 0, s = 0;
  for (;;) { if (p >= end || s > 28) return null; const c = b[p++]; if (c >= 128) { v += (c - 128) * 2 ** s; break; } v += c * 2 ** s; s += 7; }
  const two = v % 2 === 1, n = Math.floor(v / 2), next = p + (two ? n * 2 : n);
  return next > end || n > 4_000_000 ? null : { off: p, next, two, n };
}
const textOf = (b: Buffer, e: Entry): string => (e.two ? b.toString('utf16le', e.off, e.next) : b.toString('latin1', e.off, e.next));
/** UTF-16 is only used when a character needs it: assigned ones, of few scripts, and not ASCII text read two by two. */
const SCRIPTS = [/\p{sc=Han}|\p{sc=Hiragana}|\p{sc=Katakana}|\p{sc=Bopomofo}/u, /\p{sc=Hangul}/u, /\p{sc=Latin}/u, /\p{sc=Cyrillic}|\p{sc=Greek}/u, /\p{sc=Arabic}|\p{sc=Hebrew}/u, /\p{sc=Thai}|\p{sc=Lao}|\p{sc=Khmer}|\p{sc=Myanmar}/u, /\p{sc=Devanagari}|\p{sc=Bengali}|\p{sc=Tamil}|\p{sc=Telugu}|\p{sc=Gujarati}|\p{sc=Kannada}|\p{sc=Malayalam}|\p{sc=Gurmukhi}|\p{sc=Sinhala}|\p{sc=Oriya}/u, /\p{sc=Ethiopic}|\p{sc=Yi}|\p{sc=Cherokee}|\p{sc=Canadian_Aboriginal}|\p{sc=Vai}|\p{sc=Tai_Viet}|\p{sc=Saurashtra}|\p{sc=Cham}/u];
function plausible(b: Buffer, e: Entry): boolean {
  if (!e.n) return true;
  if (!e.two) { for (let i = e.off; i < e.next; i++) { const c = b[i]; if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || c === 127 || (c > 127 && c < 160)) return false; } return true; }
  const t = textOf(b, e).slice(0, 400); if (!/[^\0-\xff]/.test(t) || /\p{Cs}|\p{Co}|\p{Cn}/u.test(t)) return false;
  if (e.n >= 3) { let a = 0; for (let i = e.off; i < Math.min(e.next, e.off + 400); i++) if (b[i] >= 32 && b[i] < 127) a++; if (a === Math.min(e.next - e.off, 400)) return false; }
  return SCRIPTS.filter((r) => r.test(t)).length <= 3;
}
/** Strings of one snapshot: the longest run of entries that follow one another without a break. */
export function dartStrings(b: Buffer, s: Snapshot): DartString[] {
  const from = s.at + 52 + s.options.length, end = Math.min(b.length, s.at + s.size + 64); let best: DartString[] = [];
  for (let p = from; p < end; p++) {
    let q = p, n = 0, good = 0;
    for (; n < 64; n++) { const e = entry(b, q, end); if (!e || !plausible(b, e)) break; if (e.n > 2) good++; q = e.next; }
    if (n < 64 || good < 32) continue;
    const l: DartString[] = []; let odd = 0; q = p;
    // Binary tables are strings too (regular expressions, trie data): a few odd ones do not end the table
    for (;;) { const e = entry(b, q, end); if (!e) break; const ok = plausible(b, e); if (ok) odd = 0; else if (++odd > 3) break; if (ok && e.n) l.push({ off: e.off, text: textOf(b, e) }); q = e.next; }
    if (l.length > best.length) best = l;
    if (best.length > 400) break; // one table per snapshot
    p = q;
  }
  return best;
}

// ---------- Kernel files ----------
export interface DartSource { uri: string; text: string }
export interface DartKernel { version: number; libraries: number; sources: DartSource[]; strings: string[] }
export const isKernel = (b: Uint8Array): boolean => b.length > 60 && b[0] === 0x90 && b[1] === 0xab && b[2] === 0xcd && b[3] === 0xef;
export function dartKernel(b: Buffer): DartKernel {
  if (!isKernel(b)) throw new Error('This is not a Dart kernel file.');
  const size = b.readUInt32BE(b.length - 4), n = size <= b.length ? size : b.length; if (size !== b.length) throw new Error(size > b.length ? `Truncated kernel file: ${b.length} bytes out of ${size}.` : 'Several kernel files put together: cut them first.');
  const libraries = b.readUInt32BE(n - 8), index = n - 8 - 4 * (libraries + 1); if (index < 40) throw new Error('Damaged kernel file: wrong number of libraries.');
  /** Lengths on 1, 2 or 4 bytes, by their first bits. */
  let p = 0; const num = (): number => { const c = b[p]; if (c < 128) { p++; return c; } if (c < 192) { p += 2; return ((c & 63) << 8) | b[p - 1]; } p += 4; return b.readUInt32BE(p - 4) & 0x3fffffff; };
  const bytes = (): Buffer => { const l = num(), at = p; if (p + l > n) throw new Error('text out of the file'); p += l; return b.subarray(at, p); };
  // Offsets of the parts, before the index: they only grow, the source table comes first
  const parts: number[] = []; for (let i = index - 12; i > 0 && parts.length < 12; i -= 4) { const v = b.readUInt32BE(i); if (!v || v >= n || (parts.length && v >= parts[parts.length - 1])) break; parts.push(v); }
  const sources: DartSource[] = []; p = parts[parts.length - 1] ?? 0; if (!p) throw new Error('Damaged kernel file: no table of sources.');
  const count = b.readUInt32BE(p); p += 4; if (count > 1_000_000) throw new Error('Damaged kernel file: wrong number of sources.');
  try { for (let i = 0; i < count; i++) { const uri = bytes().toString('utf8'), text = bytes().toString('utf8'); for (let k = num(); k > 0; k--) num(); bytes(); for (let k = num(); k > 0; k--) num(); if (uri || text) sources.push({ uri, text }); } } catch { /* the sources read so far are right: the table is in order */ }
  let strings: string[] = [];
  for (const at of parts.slice(0, 2)) {
    try { p = at; const c = num(); if (c < 1 || c > 5_000_000) continue; const ends: number[] = []; let last = 0; for (let i = 0; i < c; i++) { const e = num(); if (e < last) throw new Error('not the string table'); ends.push(last = e); } const base = p; if (base + last > n) continue; strings = ends.map((e, i) => b.toString('utf8', base + (i ? ends[i - 1] : 0), base + e)); break; } catch { /* the other part */ }
  }
  return { version: b.readUInt32BE(4), libraries, sources, strings };
}

// ---------- What the names tell ----------
const SDK = new Set('flutter flutter_localizations flutter_web_plugins sky_engine'.split(' '));
export interface DartPackage { package: string; libraries: number; kind: string }
/** Packages and libraries named by “package:…” and “dart:…” addresses. */
export function dartPackages(l: Iterable<string>): { packages: DartPackage[]; libraries: string[]; core: string[] } {
  const libs = new Set<string>(), core = new Set<string>(), by = new Map<string, number>();
  for (const s of l) { const m = /^package:([a-z_]\w*)\/[\w./$-]+\.dart$/.exec(s); if (m) { if (!libs.has(s)) by.set(m[1], (by.get(m[1]) ?? 0) + 1); libs.add(s); } else if (/^dart:_?[a-z][\w.]*$/.test(s)) core.add(s); }
  const own = [...libs].map((s) => /^package:(\w+)\/main(?:_\w+)?\.dart$/.exec(s)?.[1]).find((k) => k && !SDK.has(k));
  return { packages: [...by].sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ package: k, libraries: n, kind: k === own ? 'the application' : SDK.has(k) ? 'Flutter SDK' : 'package' })), libraries: [...libs].sort(), core: [...core].sort() };
}
/** Names written in the code: classes first (they start with a capital letter), then functions and fields. Private ones lose the key of their library. */
export function dartNames(l: Iterable<string>): { classes: string[]; members: string[] } {
  const cls = new Set<string>(), mem = new Set<string>();
  for (const s of l) { const m = /^((?:get:|set:|init:|dyn:|\[tear-off\] )?)([_$]?[A-Za-z][\w$]{1,120})(?:@\d{4,})?$/.exec(s); if (!m) continue; if (!m[1] && /^[_$]*[A-Z]/.test(m[2]) && /[a-z]/.test(m[2])) cls.add(m[2]); else if (m[1] || s.includes('@') || /^[_a-z]+[A-Z]/.test(m[2])) mem.add(m[1] + m[2]); }
  return { classes: [...cls].sort(), members: [...mem].sort() };
}
/** Version of the Dart runtime, written in the Flutter engine (libflutter.so, Flutter.framework) and in standalone programs. */
export function dartVersion(b: Buffer): string | undefined {
  for (const word of [' (stable) (', ' (beta) (', ' (dev) (', ' (main) (']) for (let p = b.indexOf(word, 0, 'latin1'); p > 0; p = b.indexOf(word, p + 1, 'latin1')) { const m = /(\d+\.\d+\.\d+[\w.-]*) (\(\w+\) \([^)]{10,40}\))(?: on "([\w-]+)")?/.exec(b.toString('latin1', Math.max(0, p - 40), p + 100)); if (m) return `${m[1]} ${m[2]}${m[3] ? ` on ${m[3]}` : ''}`; }
  return undefined;
}
