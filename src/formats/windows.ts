// Windows formats: LNK shortcuts, registry hives, EVTX logs, minidumps, USN journal, Prefetch, Recycle Bin.
import { propertyStore } from './propstore.ts';
import { filetime } from '../util/bin.ts';
import { cutList, plural } from '../util/cut.ts';
/** FILETIME at `o`, with its 100-ns fraction (as Windows renders it); '' when not set. */
const ft = (b: Buffer, o: number): string => filetime(b.readBigUInt64LE(o));
export const guid = (b: Buffer, o: number) => { const h = b.toString('hex', o, o + 16); return `${h.slice(6, 8)}${h.slice(4, 6)}${h.slice(2, 4)}${h.slice(0, 2)}-${h.slice(10, 12)}${h.slice(8, 10)}-${h.slice(14, 16)}${h.slice(12, 14)}-${h.slice(16, 20)}-${h.slice(20)}`.toUpperCase(); };
const z16 = (b: Buffer, o: number, max = 4096) => { let e = o; while (e + 1 < b.length && e - o < max * 2 && (b[e] || b[e + 1])) e += 2; return b.toString('utf16le', o, e); };
// The 8-bit strings of a shortcut are in the code page of the system that wrote it, which the shortcut does not record:
// read as Windows-1252; whether one held non-ASCII bytes is said with the result
const W1252 = new TextDecoder('windows-1252');
let ansiGuess = false;
const z8 = (b: Buffer, o: number) => { const e = b.indexOf(0, o), d = b.subarray(o, e < 0 ? b.length : e); if (d.some((x) => x > 0x7f)) ansiGuess = true; return W1252.decode(d); };

/**
 * A version 1 UUID, such as the object identifiers (“droids”) of the distributed link tracking service: the time it
 * was made and the MAC address of the machine that made it (RFC 4122).
 */
export function uuid1(b: Buffer, o: number): { time: string; mac: string } | undefined {
  if (o + 16 > b.length || b[o + 7] >> 4 !== 1) return undefined;
  const t = (BigInt(b.readUInt16LE(o + 6) & 0x0fff) << 48n) | (BigInt(b.readUInt16LE(o + 4)) << 32n) | BigInt(b.readUInt32LE(o));
  // 100-ns intervals since 1582-10-15; FILETIME counts from 1601-01-01, 6,653 days later
  return { time: filetime(t - 5_748_192_000_000_000n), mac: [...b.subarray(o + 10, o + 16)].map((x) => x.toString(16).padStart(2, '0')).join(':') };
}

/** FAT date and time (the date in the first two bytes, the time in the next two), as ISO 8601; '' when not set. */
function fatTime(b: Buffer, o: number): string {
  if (o + 4 > b.length) return '';
  const d = b.readUInt16LE(o), t = b.readUInt16LE(o + 2), mo = (d >> 5) & 15, da = d & 31, h = t >> 11, mi = (t >> 5) & 63, s = (t & 31) * 2;
  if (!d && !t) return '';
  if (mo < 1 || mo > 12 || da < 1 || h > 23 || mi > 59 || s > 59) return `0x${b.readUInt32LE(o).toString(16).padStart(8, '0')}`;
  return `${new Date(Date.UTC(1980 + (d >> 9), mo - 1, da, h, mi, s)).toISOString().slice(0, 19)}Z`;
}
const BEEF4 = Buffer.from([0x04, 0x00, 0xef, 0xbe]);
/**
 * A file entry shell item (directory or file) with its file entry extension block (0xbeef0004): long and short name,
 * size, modification, creation and access times, NTFS file reference (layout: libfwsi documentation).
 */
function fileEntry(it: Buffer): any {
  const t = it[2], uni = (t & 4) !== 0, primary = uni ? z16(it, 14) : z8(it, 14);
  const o: any = { kind: t & 1 ? 'directory' : t & 2 ? 'file' : 'file entry', name: primary, size: it.readUInt32LE(4), modified: fatTime(it, 8), attributes: `0x${it.readUInt16LE(12).toString(16)}` };
  // The last two bytes give the offset of the first extension block (Windows XP and later)
  let e = it.readUInt16LE(it.length - 2);
  if (!(e >= 14 && e + 18 <= it.length && it.readUInt32LE(e + 4) === 0xbeef0004)) { const k = it.indexOf(BEEF4, 18); e = k >= 0 ? k - 4 : -1; }
  if (e >= 0) {
    const ver = it.readUInt16LE(e + 2), end = Math.min(it.length, e + it.readUInt16LE(e)), x = it.subarray(0, end);
    o.created = fatTime(x, e + 8); o.accessed = fatTime(x, e + 12);
    if (ver >= 7 && e + 28 <= end) { const ref = it.readBigUInt64LE(e + 20); if (ref) { o.mft_entry = Number(ref & 0xffffffffffffn); o.mft_sequence = Number(ref >> 48n); } }
    const ln = it.readUInt16LE(e + 16), long = ver >= 3 && ln >= 18 && e + ln < end ? z16(x, e + ln) : '';
    if (long && long !== primary) { o.short_name = primary; o.name = long; }
    const at = e + (ver >= 7 ? 36 : 18), loc = at + 2 <= end ? it.readUInt16LE(at) : 0;
    if (ver >= 3 && loc && e + loc < end) { const l = ver >= 7 ? z16(x, e + loc) : z8(x, e + loc); if (l) o.localized_name = l; }
  }
  for (const k of ['modified', 'created', 'accessed']) if (o[k] === '') delete o[k];
  return o;
}
const URI = /^[a-z][a-z0-9+.-]*:/i;
/**
 * URI shell item (0x61): the URI, UTF-16 when flag 0x80 is set. Without data (size 0) it starts at offset 8 (seen on
 * Windows 10 and 11, bytes 6 and 7 zero); with data, after it, the data holding a FILETIME at offset 14 (libfwsi).
 */
function uriItem(it: Buffer): any {
  const uni = (it[3] & 0x80) !== 0, ds = it.readUInt16LE(4), str = (o: number) => (o < it.length ? (uni ? z16(it, o) : z8(it, o)) : ''), seen = ansiGuess;
  for (const o of ds ? [6 + ds, 8 + ds] : [8, 6]) {
    ansiGuess = seen; // only the string kept counts
    const u = str(o);
    if (URI.test(u)) { const t = ds >= 16 ? filetime(it.readBigUInt64LE(14)) : ''; return { kind: 'URI', name: u, ...(t ? { time: t } : {}) }; }
  }
  ansiGuess = seen;
  return { kind: 'URI shell item (not decoded)', name: '[0x61]', size: it.length };
}
/** One shell item: root folder, volume, file entry, delegate file entry, URI and control panel item decoded; the others named by their class. */
function shellItem(it: Buffer): any {
  const t = it[2], cls = t & 0x70;
  if (t === 0x1f && it.length >= 20) return { kind: 'root folder', name: `{${guid(it, 4)}}` };
  if (cls === 0x20 && t & 1 && it.length > 3) return { kind: 'volume', name: z8(it.subarray(0, Math.min(it.length, 23)), 3) };
  if (cls === 0x20 && it.length >= 20) return { kind: 'volume', name: `{${guid(it, 4)}}` };
  if (cls === 0x30 && it.length >= 16) return fileEntry(it);
  if (t === 0x61 && it.length >= 8) return uriItem(it);
  if (t === 0x71 && it.length >= 30) return { kind: 'control panel item', name: `{${guid(it, 14)}}` };
  // Delegate item (DELEGATEITEMID) wrapping a file entry (“CFSF”): the entry, then the delegate class and folder
  // identifiers, then the extension blocks of the entry
  if (it.length >= 16 && it.toString('latin1', 6, 10) === 'CFSF') {
    const inner = it.readUInt16LE(4), sz = it.readUInt16LE(10), g = 6 + inner;
    if (12 + sz <= it.length && g + 32 <= it.length) { const e = fileEntry(Buffer.concat([it.subarray(10, 12 + sz), it.subarray(g + 32)])); return { ...e, delegate_folder: `{${guid(it, g + 16)}}` }; }
  }
  return { kind: `shell item of class 0x${t.toString(16)} (not decoded)`, name: `[0x${t.toString(16)}]`, size: it.length };
}
/** Shell items of an ID list from `from` to `to`; damaged ones stop the list, with a note. */
function shellItems(b: Buffer, from: number, to: number, notes: string[]): any[] {
  const out: any[] = [];
  for (let q = from; q + 2 <= to;) {
    const s = b.readUInt16LE(q);
    if (s === 0) break;
    if (s < 3 || q + s > to) { notes.push(`shell item at offset ${q} damaged (size ${s}): the rest of the ID list is not read`); break; }
    try { out.push(shellItem(b.subarray(q, q + s))); } catch (e: any) { out.push({ kind: 'damaged shell item', name: '[damaged]', error: e.message }); notes.push(`shell item at offset ${q} unreadable: ${e.message}`); }
    q += s;
  }
  return out;
}
/** The ID list as a path, when it is a volume followed by directories and files. */
function idPath(items: any[]): string | undefined {
  const v = items.findIndex((x) => x.kind === 'volume');
  if (v < 0 || !items.slice(v + 1).every((x) => /^(directory|file|file entry)$/.test(x.kind))) return undefined;
  return [items[v].name.replace(/\\$/, ''), ...items.slice(v + 1).map((x) => x.name)].join('\\');
}
const LINK_FLAGS = ['ForceNoLinkInfo', 'HasExpString', 'RunInSeparateProcess', 'Unused1', 'HasDarwinID', 'RunAsUser', 'HasExpIcon', 'NoPidlAlias', 'Unused2', 'RunWithShimLayer', 'ForceNoLinkTrack', 'EnableTargetMetadata', 'DisableLinkPathTracking', 'DisableKnownFolderTracking', 'DisableKnownFolderAlias', 'AllowLinkToLink', 'UnaliasOnSave', 'PreferEnvironmentPath', 'KeepLocalIDListForUNCTarget'];
/** Hot key: virtual key code (low byte) and modifiers (high byte: 1 Shift, 2 Ctrl, 4 Alt). */
function hotkey(v: number): string {
  const k = v & 0xff, m = v >> 8;
  const key = (k >= 0x30 && k <= 0x39) || (k >= 0x41 && k <= 0x5a) ? String.fromCharCode(k) : k >= 0x70 && k <= 0x87 ? `F${k - 0x6f}` : k === 0x90 ? 'NumLock' : k === 0x91 ? 'ScrollLock' : `0x${k.toString(16)}`;
  return [m & 2 ? 'Ctrl' : '', m & 4 ? 'Alt' : '', m & 1 ? 'Shift' : '', key].filter(Boolean).join('+');
}
const DRIVES = ['unknown', 'no root directory', 'removable', 'fixed', 'network', 'CD', 'RAM'];
/** Link information: volume, local path or network share, preferring the Unicode fields when present (MS-SHLLINK 2.3). */
function linkInfo(li: Buffer, out: any): void {
  const hs = li.readUInt32LE(4), lf = li.readUInt32LE(8), u32 = (o: number) => li.readUInt32LE(o);
  const ansi = (o: number) => (o ? z8(li, o) : ''), wide = (o: number) => (o ? z16(li, o) : '');
  const suffix = hs >= 0x24 && u32(32) ? wide(u32(32)) : ansi(u32(24));
  if (lf & 1) {
    const vo = u32(12), lo = u32(vo + 12);
    out.volume = { type: DRIVES[u32(vo + 4)] ?? `type ${u32(vo + 4)}`, serial: u32(vo + 8).toString(16).toUpperCase().padStart(8, '0'), label: lo === 0x14 ? z16(li, vo + u32(vo + 16)) : z8(li, vo + lo) };
    out.path = (hs >= 0x24 && u32(28) ? wide(u32(28)) : ansi(u32(16))) + suffix;
  }
  if (lf & 2) {
    const no = u32(20), nn = u32(no + 8), uni = nn > 0x14, net = uni ? z16(li, no + u32(no + 20)) : z8(li, no + nn);
    const dev = u32(no + 4) & 1 ? (uni ? z16(li, no + u32(no + 24)) : z8(li, no + u32(no + 12))) : '';
    out.network = net;
    if (dev) out.network_device = dev;
    if (!out.path) out.path = suffix ? `${net}\\${suffix}` : net;
  }
}
/** Console font size: the height in the high word (TrueType fonts), width x height for raster fonts. */
const fontSize = (v: number): number | string => (v >>> 16 ? (v & 0xffff ? `${v & 0xffff}x${v >>> 16}` : v >>> 16) : v);
/** Extra data blocks (MS-SHLLINK 2.5); a block of another signature is listed by it. */
function lnkBlock(out: any, sig: number, d: Buffer, notes: string[]): void {
  const a = (o: number, n: number) => z8(d.subarray(0, Math.min(d.length, o + n)), o), w = (o: number, n: number) => z16(d.subarray(0, Math.min(d.length, o + n)), o);
  switch (sig) {
    case 0xa0000001: out.variables = w(268, 520) || a(8, 260); return;
    case 0xa0000002: if (d.length >= 0xcc) { out.console = { screen_buffer: `${d.readInt16LE(12)}x${d.readInt16LE(14)}`, window: `${d.readInt16LE(16)}x${d.readInt16LE(18)}`, font: w(44, 64), font_size: fontSize(d.readUInt32LE(32)), full_screen: d.readUInt32LE(112) !== 0, quick_edit: d.readUInt32LE(116) !== 0, insert_mode: d.readUInt32LE(120) !== 0, history_buffer: d.readUInt32LE(128) }; return; } break;
    case 0xa0000003: if (d.length >= 0x60) { const u = uuid1(d, 48); out.tracker = { machine: a(16, 16), volume: guid(d, 32), file: guid(d, 48), birth_volume: guid(d, 64), birth_file: guid(d, 80), ...(u ? { file_time: u.time, mac_address: u.mac } : {}) }; return; } break;
    case 0xa0000004: if (d.length >= 12) { out.code_page = d.readUInt32LE(8); return; } break;
    case 0xa0000005: if (d.length >= 16) { out.special_folder = { id: d.readUInt32LE(8), offset: d.readUInt32LE(12) }; return; } break;
    case 0xa0000006: out.darwin = w(268, 520) || a(8, 260); return;
    case 0xa0000007: out.icon_environment = w(268, 520) || a(8, 260); return;
    case 0xa0000008: out.shim_layer = w(8, d.length - 8); return;
    case 0xa0000009: { const s = propertyStore(d, 8); out.properties = s.properties; notes.push(...s.limits.map((l) => `property store: ${l}`)); return; }
    case 0xa000000b: if (d.length >= 28) { out.known_folder = { id: `{${guid(d, 8)}}`, offset: d.readUInt32LE(24) }; return; } break;
    case 0xa000000c: out.vista_id_list = shellItems(d, 8, d.length, notes); return;
    default: out.blocks.push(`0x${sig.toString(16)}`); return;
  }
  notes.push(`extra block 0x${sig.toString(16)} shorter than its layout (${plural(d.length, 'byte')}): not read`);
}

/**
 * Windows shortcut (MS-SHLLINK): target times, size and attributes, the ID list (file entries with their times and
 * NTFS references), link information (volume, local path or share, Unicode when present), strings, every extra block
 * (tracker with the MAC address of the machine, property store, environment, Darwin, shim, known folder…).
 */
export function parseLnk(b: Buffer): any {
  if (b.length < 76 || b.readUInt32LE(0) !== 0x4c) throw new Error('Windows shortcut expected');
  ansiGuess = false;
  const fl = b.readUInt32LE(20), notes: string[] = [], out: any = { creation: ft(b, 28), access: ft(b, 36), modification: ft(b, 44), target_size: b.readUInt32LE(52), attributes: '0x' + b.readUInt32LE(24).toString(16), window: ({ 1: 'normal', 3: 'maximized', 7: 'minimized' } as any)[b.readUInt32LE(60)] };
  const flags = LINK_FLAGS.filter((_, i) => fl & (0x100 << i)), icon = b.readInt32LE(56), hk = b.readUInt16LE(64);
  if (flags.length) out.flags = flags;
  if (icon) out.icon_index = icon;
  if (hk) out.hotkey = hotkey(hk);
  let p = 76;
  if (fl & 1 && p + 2 <= b.length) { const n = b.readUInt16LE(p); out.id_list = shellItems(b, p + 2, Math.min(b.length, p + 2 + n), notes); const ip = idPath(out.id_list); if (ip) out.id_list_path = ip; p += 2 + n; }
  if (fl & 2 && p + 28 <= b.length) { const n = b.readUInt32LE(p); try { linkInfo(b.subarray(p, p + n), out); } catch (e: any) { notes.push(`link information damaged: ${e.message}`); } p += n; }
  // Strings: a count of characters, then UTF-16 (IsUnicode) or 8-bit text; one cut by the end of the file is said
  const str = (): string => {
    if (p + 2 > b.length) throw new Error(`the strings run past the end of the file (offset ${p})`);
    const n = b.readUInt16LE(p), w = fl & 0x80 ? 2 : 1, e = p + 2 + n * w;
    if (e > b.length) notes.push(`string at offset ${p} cut by the end of the file: ${plural(n, 'character')} announced, ${Math.floor((b.length - p - 2) / w)} present`);
    const d = b.subarray(p + 2, Math.min(e, b.length));
    if (w === 1 && d.some((x) => x > 0x7f)) ansiGuess = true;
    p = e;
    return w === 2 ? d.toString('utf16le') : W1252.decode(d);
  };
  try { if (fl & 4) out.description = str(); if (fl & 8) out.relative_path = str(); if (fl & 16) out.working_directory = str(); if (fl & 32) out.arguments = str(); if (fl & 64) out.icon = str(); } catch (e: any) { notes.push(`strings damaged: ${e.message}`); }
  out.blocks = [];
  while (p + 8 <= b.length) {
    const n = b.readUInt32LE(p);
    if (n < 4) break;
    if (p + n > b.length) { notes.push(`extra block at offset ${p} runs past the end of the file: not read`); p = b.length; break; }
    try { lnkBlock(out, b.readUInt32LE(p + 4), b.subarray(p, p + n), notes); } catch (e: any) { notes.push(`extra block 0x${b.readUInt32LE(p + 4).toString(16)} damaged: ${e.message}`); }
    p += n;
  }
  if (p + 4 < b.length) out.data_after_end = b.length - p - 4;
  if (ansiGuess) out.ansi_text = 'read as Windows-1252: the shortcut does not record the code page of its 8-bit strings, and some hold non-ASCII bytes';
  if (notes.length) out.damaged = notes;
  return out;
}

// ---------- Registry ----------
export interface RegKey { name: string; path: string; mtime: string; off: number; subs: number; values: number }
export class Hive {
  readonly b: Buffer; root: number; name: string;
  /**
   * What the traversal had to leave out (damaged or hostile hive): keys already seen (loop), branches beyond
   *  depth 512, subkey lists nested over more than 8 levels.
   */
  readonly skipped = { loops: 0, deep: 0, nested: 0 };
  constructor(b: Buffer) { this.b = b; if (b.toString('latin1', 0, 4) !== 'regf') throw new Error('Registry hive expected'); this.root = b.readUInt32LE(36); this.name = z16(b, 48, 32); }
  #c(o: number) { return 4096 + o; }
  key(o: number, path = ''): RegKey & { subOff: number; valOff: number } { const p = this.#c(o) + 4, b = this.b, fl = b.readUInt16LE(p + 2), n = b.readUInt16LE(p + 72), nm = fl & 0x20 ? b.toString('latin1', p + 76, p + 76 + n) : b.toString('utf16le', p + 76, p + 76 + n); return { name: nm, path: path ? `${path}\\${nm}` : nm, mtime: ft(b, p + 4), off: o, subs: b.readUInt32LE(p + 20), values: b.readUInt32LE(p + 36), subOff: b.readUInt32LE(p + 28), valOff: b.readUInt32LE(p + 40) }; }
  #list(o: number, d = 0): number[] { if (o === 0xffffffff) return []; if (d > 8) { this.skipped.nested++; return []; } const p = this.#c(o) + 4, b = this.b, t = b.toString('latin1', p, p + 2), n = b.readUInt16LE(p + 2), out: number[] = []; for (let i = 0; i < n; i++) { if (t === 'lf' || t === 'lh') out.push(b.readUInt32LE(p + 4 + i * 8)); else if (t === 'li') out.push(b.readUInt32LE(p + 4 + i * 4)); else if (t === 'ri') out.push(...this.#list(b.readUInt32LE(p + 4 + i * 4), d + 1)); } return out; }
  children(k: RegKey & { subOff: number }) { return this.#list(k.subOff).map((o) => this.key(o, k.path)); }
  valuesOf(k: RegKey & { valOff: number }): { name: string; type: string; data: any }[] {
    const out: { name: string; type: string; data: any }[] = [], b = this.b;
    if (k.valOff === 0xffffffff) return out;
    const T: Record<number, string> = { 0: 'REG_NONE', 1: 'REG_SZ', 2: 'REG_EXPAND_SZ', 3: 'REG_BINARY', 4: 'REG_DWORD', 5: 'REG_DWORD_BE', 6: 'REG_LINK', 7: 'REG_MULTI_SZ', 11: 'REG_QWORD' };
    for (let i = 0; i < k.values; i++) { const p = this.#c(b.readUInt32LE(this.#c(k.valOff) + 4 + i * 4)) + 4, nl = b.readUInt16LE(p + 2), ds = b.readUInt32LE(p + 4), doff = b.readUInt32LE(p + 8), ty = b.readUInt32LE(p + 12), fl = b.readUInt16LE(p + 16); const name = nl ? (fl & 1 ? b.toString('latin1', p + 20, p + 20 + nl) : b.toString('utf16le', p + 20, p + 20 + nl)) : '(default)'; const size = ds & 0x7fffffff; let d: Buffer; if (ds & 0x80000000) d = b.subarray(p + 8, p + 8 + Math.min(4, size)); else { const q = this.#c(doff) + 4; if (size > 16344 && b.toString('latin1', q, q + 2) === 'db') { const n = b.readUInt16LE(q + 2), lo = this.#c(b.readUInt32LE(q + 4)) + 4, parts: Buffer[] = []; for (let z = 0; z < n; z++) { const bo = this.#c(b.readUInt32LE(lo + z * 4)) + 4; parts.push(b.subarray(bo, bo + 16344)); } d = Buffer.concat(parts).subarray(0, size); } else d = b.subarray(q, q + size); } let v: any = d; if (ty === 1 || ty === 2 || ty === 6) v = d.toString('utf16le').replace(/(?<!\0)\0+$/, ''); else if (ty === 7) v = d.toString('utf16le').split('\0').filter(Boolean); else if (ty === 4 && d.length >= 4) v = d.readUInt32LE(0); else if (ty === 11 && d.length >= 8) v = d.readBigUInt64LE(0); out.push({ name, type: T[ty] ?? `type ${ty}`, data: v }); }
    return out;
  }
  open(path: string) { let k = this.key(this.root); k = { ...k, path: '' }; for (const s of path.split(/[\\/]/).filter(Boolean)) { const c = this.children(k).find((x) => x.name.toLowerCase() === s.toLowerCase()); if (!c) throw new Error(`Key not found: ${s}`); k = c; } return k; }
  /** All keys, each only once: a key already seen (loop) is not traversed again, and this is counted. */
  *walk(k = this.open(''), d = 0, seen = new Set<number>()): Generator<RegKey & { subOff: number; valOff: number }> {
    if (seen.has(k.off)) { this.skipped.loops++; return; }
    seen.add(k.off);
    yield k;
    if (d >= 512) { if (k.subs) this.skipped.deep++; return; }
    for (const c of this.children(k)) yield* this.walk(c, d + 1, seen);
  }
  /** What the traversal left out, as sentences. */
  gaps(): string[] {
    const s = this.skipped, r: string[] = [];
    if (s.loops) r.push(`${plural(s.loops, 'already-traversed key')} met again (loop in the hive): not traversed again`);
    if (s.deep) r.push(`${plural(s.deep, 'branch', 'branches')} beyond 512 key levels not traversed`);
    if (s.nested) r.push(`${plural(s.nested, 'subkey list')} nested over more than 8 levels not read`);
    return r;
  }
}

// ---------- EVTX ----------
export interface Evt { id: string; time: string; event: number | string; provider: string; level: string; channel: string; computer: string; xml: string }
/**
 * Reading summary of an EVTX: blocks read, empty or damaged, bytes outside a complete block, records read, unreadable
 *  (BinXML) or announced by the block header but not reached; “pos”: offset reached in the file (progress).
 */
export interface EvtxStats { chunks: number; emptyChunks: number; badChunks: number; tail: number; records: number; unreadable: number; missing: number; pos?: number }
export const evtxStats = (): EvtxStats => ({ chunks: 0, emptyChunks: 0, badChunks: 0, tail: 0, records: 0, unreadable: 0, missing: 0 });
/** What the reading of an EVTX could not provide: [label, count] (nothing silently ignored). */
export function evtxGaps(st: EvtxStats): [string, number][] {
  const r: [string, number][] = [];
  if (st.unreadable) r.push(['unreadable EVTX records (BinXML)', st.unreadable]);
  if (st.missing) r.push(['EVTX records announced by the block header but not reached (damaged block)', st.missing]);
  if (st.badChunks) r.push(['64 KiB EVTX blocks without a signature (damaged)', st.badChunks]);
  if (st.tail) r.push(['bytes at the end of the file outside a complete block', st.tail]);
  return r;
}
export function* parseEvtx(b: Buffer, st?: EvtxStats): Generator<Evt> {
  if (b.toString('latin1', 0, 7) !== 'ElfFile') throw new Error('EVTX log expected');
  if (st) st.tail = b.length > 4096 ? (b.length - 4096) % 65536 : 0;
  for (let c = 4096; c + 65536 <= b.length; c += 65536) {
    if (b.toString('latin1', c, c + 7) !== 'ElfChnk') {
      if (st) { let zero = true; for (let k = c; k < c + 65536; k += 4) if (b.readUInt32LE(k)) { zero = false; break; } if (zero) st.emptyChunks++; else st.badChunks++; }
      continue;
    }
    const chunk = b.subarray(c, c + 65536);
    let got = 0;
    if (st) st.chunks++;
    for (let p = 512; p + 24 < 65536;) {
      if (chunk.readUInt32LE(p) !== 0x2a2a) break;
      const n = chunk.readUInt32LE(p + 4), id = chunk.readBigUInt64LE(p + 8).toString(), t = ft(chunk, p + 16);
      if (n < 28) break;
      let xml = '';
      try { xml = new BinXml(chunk).parse(p + 24, p + n - 4); } catch (e: any) { xml = `<!-- ${e.message} -->`; }
      const g = (re: RegExp) => xml.match(re)?.[1] ?? '';
      got++;
      if (st) { st.records++; st.pos = c + p + n; if (xml.startsWith('<!--')) st.unreadable++; }
      yield { id, time: t, event: Number(g(/<EventID[^>]*>(\d+)/)) || g(/<EventID[^>]*>([^<]*)/), provider: g(/Provider Name="([^"]*)"/), level: ({ 0: 'info', 1: 'critical', 2: 'error', 3: 'warning', 4: 'info', 5: 'detail' } as any)[g(/<Level>(\d)/)] ?? '', channel: g(/<Channel>([^<]*)/), computer: g(/<Computer>([^<]*)/), xml };
      p += n;
    }
    // Block header: first and last record IDs; a gap tells the records not reached
    if (st) { const first = chunk.readBigUInt64LE(24), last = chunk.readBigUInt64LE(32), want = last >= first ? Number(last - first + 1n) : 0; if (want > got && want <= 4096) st.missing += want - got; }
  }
}
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const MAX_STEPS = 1_000_000, MAX_CHARS = 16 << 20, MAX_SUBS = 10_000;
class BinXml {
  c: Buffer;
  /**
   * Work of a record, shared with the BinXML it embeds: a template that refers to itself, or twice to the next one,
   * would expand without end (each level doubling the work). Beyond the budget the record is counted unreadable.
   */
  budget: { steps: number; chars: number };
  constructor(c: Buffer, budget = { steps: 0, chars: 0 }) { this.c = c; this.budget = budget; }
  #step(chars = 0): void {
    const b = this.budget;
    if (++b.steps > MAX_STEPS || (b.chars += chars) > MAX_CHARS) throw new Error(`BinXML expanding beyond ${MAX_STEPS} steps or ${MAX_CHARS >> 20} MiB (template loop or bomb): record not rendered`);
  }
  /** Name of an element, attribute or entity; characters that would break the XML (quotes, brackets, spaces…) become “_”. */
  #name(o: number): string { const n = this.c.toString('utf16le', o + 8, o + 8 + this.c.readUInt16LE(o + 6) * 2); this.#step(n.length); return n.replace(/[\s<>&"'/=]/g, '_'); }
  parse(p: number, end: number): string { const st = { p }; return this.#frag(st, end, null); }
  #frag(s: { p: number }, end: number, subs: string[] | null): string {
    let out = '';
    const c = this.c;
    while (s.p < end) {
      const t = c[s.p];
      if (t === 0) { s.p++; break; }
      if (t === 0x0f) { this.#step(); s.p += 4; continue; }
      if (t === 0x0c) { out += this.#template(s); continue; }
      if (t === 0x01 || t === 0x41) { out += this.#elem(s, end, subs); continue; }
      const v = this.#content(s, subs);
      if (v === null) break;
      out += v;
    }
    return out;
  }
  #content(s: { p: number }, subs: string[] | null): string | null {
    const c = this.c, t = c[s.p];
    this.#step();
    switch (t & 0xbf) {
      case 0x05: { const ty = c[s.p + 1]; if (ty === 1) { const n = c.readUInt16LE(s.p + 2), v = c.toString('utf16le', s.p + 4, s.p + 4 + n * 2); s.p += 4 + n * 2; this.#step(v.length); return esc(v); } s.p += 2; return ''; }
      case 0x0d: case 0x0e: { const i = c.readUInt16LE(s.p + 1), v = subs ? subs[i] ?? '' : `%${i}`; s.p += 4; this.#step(v.length); return v; }
      case 0x08: { const v = `&#${c.readUInt16LE(s.p + 1)};`; s.p += 3; return v; }
      case 0x09: { const o = c.readUInt32LE(s.p + 1), n = this.#name(o); if (o === s.p + 5) s.p += 5 + 10 + c.readUInt16LE(o + 6) * 2; else s.p += 5; return `&${n};`; }
      case 0x07: { const n = c.readUInt16LE(s.p + 1), v = c.toString('utf16le', s.p + 3, s.p + 3 + n * 2); s.p += 3 + n * 2; this.#step(v.length); return esc(v); } // CDATA as escaped text: the same XML, and no raw “<” in the rendering
    }
    return null;
  }
  #elem(s: { p: number }, end: number, subs: string[] | null): string {
    const c = this.c, has = c[s.p] & 0x40;
    const start = s.p;
    this.#step();
    s.p += 3; // token + dependency
    const size = c.readUInt32LE(s.p); s.p += 4;
    const no = c.readUInt32LE(s.p); s.p += 4;
    const nm = this.#name(no);
    if (no === s.p) s.p += 10 + c.readUInt16LE(no + 6) * 2;
    void size; void start;
    let attrs = '';
    if (has) { const al = c.readUInt32LE(s.p); s.p += 4; const ae = s.p + al; while (s.p < ae && (c[s.p] & 0xbf) === 6) { s.p++; const ao = c.readUInt32LE(s.p); s.p += 4; const an = this.#name(ao); if (ao === s.p) s.p += 10 + c.readUInt16LE(ao + 6) * 2; let v = ''; for (;;) { const t = c[s.p] & 0xbf; if (t !== 5 && t !== 0x0d && t !== 0x0e && t !== 8 && t !== 9) break; const q = this.#content(s, subs); if (q === null) break; v += q; } if (v !== '') attrs += ` ${an}="${v}"`; } s.p = Math.max(s.p, ae); }
    if (c[s.p] === 0x03) { s.p++; return `<${nm}${attrs}/>`; }
    if (c[s.p] === 0x02) s.p++;
    let body = '';
    while (s.p < end) { const t = c[s.p]; if (t === 0x04) { s.p++; break; } if (t === 0x01 || t === 0x41) { body += this.#elem(s, end, subs); continue; } if (t === 0x0c) { body += this.#template(s); continue; } const v = this.#content(s, subs); if (v === null) break; body += v; }
    return `<${nm}${attrs}>${body}</${nm}>`;
  }
  #template(s: { p: number }): string {
    const c = this.c;
    this.#step();
    s.p += 2;
    s.p += 4; // identifier
    const def = c.readUInt32LE(s.p); s.p += 4;
    let ds = def + 24;
    const dl = c.readUInt32LE(def + 20);
    if (def === s.p) s.p += 24 + dl;
    const n = c.readUInt32LE(s.p); s.p += 4;
    if (n > MAX_SUBS) throw new Error(`template with ${n} substitutions (more than ${MAX_SUBS}): record not rendered`);
    const desc: { size: number; type: number }[] = [];
    for (let i = 0; i < n; i++) { desc.push({ size: c.readUInt16LE(s.p), type: c[s.p + 2] }); s.p += 4; }
    const subs = desc.map((d) => { const o = s.p; s.p += d.size; this.#step(d.size); return this.#value(d.type, o, d.size); });
    const st = { p: ds };
    return this.#frag(st, ds + dl, subs);
  }
  #value(t: number, o: number, n: number): string {
    const c = this.c;
    if (!n) return '';
    if (t & 0x80) { const it = t & 0x7f; if (it === 1) return c.toString('utf16le', o, o + n).split('\0').filter(Boolean).map(esc).join(', '); return c.toString('hex', o, o + n); }
    switch (t) { case 0: return ''; case 1: return esc(c.toString('utf16le', o, o + n).replace(/(?<!\0)\0+$/, '')); case 2: return esc(c.toString('latin1', o, o + n)); case 3: return String(c.readInt8(o)); case 4: return String(c[o]); case 5: return String(c.readInt16LE(o)); case 6: return String(c.readUInt16LE(o)); case 7: return String(c.readInt32LE(o)); case 8: return String(c.readUInt32LE(o)); case 9: return c.readBigInt64LE(o).toString(); case 10: return c.readBigUInt64LE(o).toString(); case 11: return String(c.readFloatLE(o)); case 12: return String(c.readDoubleLE(o)); case 13: return c.readUInt32LE(o) ? 'true' : 'false'; case 14: return c.toString('hex', o, o + n); case 15: return `{${guid(c, o)}}`; case 16: return n === 8 ? '0x' + c.readBigUInt64LE(o).toString(16) : '0x' + c.readUInt32LE(o).toString(16); case 17: return ft(c, o); case 18: { const y = c.readUInt16LE(o), p2 = (x: number) => String(c.readUInt16LE(o + x)).padStart(2, '0'); return `${y}-${p2(2)}-${p2(6)}T${p2(8)}:${p2(10)}:${p2(12)}`; } case 19: { const k = c[o + 1]; let sid = `S-${c[o]}-${c.readUIntBE(o + 2, 6)}`; for (let i = 0; i < k; i++) sid += '-' + c.readUInt32LE(o + 8 + i * 4); return sid; } case 20: return '0x' + c.readUInt32LE(o).toString(16); case 21: return '0x' + c.readBigUInt64LE(o).toString(16); case 33: return new BinXml(c, this.budget).parse(o, o + n); }
    return c.toString('hex', o, o + Math.min(n, 64));
  }
}

// ---------- Minidump ----------
export function parseMinidump(b: Buffer): any {
  if (b.toString('latin1', 0, 4) !== 'MDMP') throw new Error('Minidump expected');
  const n = b.readUInt32LE(8), dir = b.readUInt32LE(12), out: any = { date: new Date(b.readUInt32LE(20) * 1000).toISOString(), streams: n };
  const S = (o: number) => b.toString('utf16le', o + 4, o + 4 + b.readUInt32LE(o));
  const hx = (o: number) => '0x' + b.readBigUInt64LE(o).toString(16);
  for (let i = 0; i < n; i++) {
    const t = b.readUInt32LE(dir + i * 12), o = b.readUInt32LE(dir + i * 12 + 8);
    try {
      if (t === 7) out.system = { architecture: ({ 0: 'x86', 5: 'ARM', 9: 'x64', 12: 'ARM64' } as any)[b.readUInt16LE(o)], processors: b[o + 6], windows: `${b.readUInt32LE(o + 8)}.${b.readUInt32LE(o + 12)}.${b.readUInt32LE(o + 16)}` };
      else if (t === 4) out.modules = Array.from({ length: b.readUInt32LE(o) }, (_, k) => { const p = o + 4 + k * 108; return { base: hx(p), size: b.readUInt32LE(p + 8), name: S(b.readUInt32LE(p + 20)), date: new Date(b.readUInt32LE(p + 16) * 1000).toISOString() }; });
      else if (t === 3) out.threads = Array.from({ length: b.readUInt32LE(o) }, (_, k) => { const p = o + 4 + k * 48; return { id: b.readUInt32LE(p), suspended: b.readUInt32LE(p + 4), teb: hx(p + 16), stack: hx(p + 24), context: b.readUInt32LE(p + 44) }; });
      else if (t === 6) { const code = b.readUInt32LE(o + 8); out.exception = { thread: b.readUInt32LE(o), code: '0x' + code.toString(16), name: ({ 0xc0000005: 'access violation', 0xc00000fd: 'stack overflow', 0x80000003: 'breakpoint', 0xc0000094: 'division by zero', 0xe06d7363: 'exception C++', 0xe0434352: 'exception .NET', 0xc0000409: 'stack buffer overrun / fail-fast', 0xc0000374: 'heap corruption', 0xc000001d: 'illegal instruction' } as any)[code], address: hx(o + 24), parameters: Array.from({ length: Math.min(15, b.readUInt32LE(o + 32)) }, (_, k) => hx(o + 40 + k * 8)) }; out._ctx = { off: b.readUInt32LE(o + 164), size: b.readUInt32LE(o + 160) }; }
      else if (t === 15) out.process = { id: b.readUInt32LE(o + 8), started: new Date(b.readUInt32LE(o + 12) * 1000).toISOString() };
      else if (t === 10) out.comment = b.toString('latin1', o, o + 200).replace(/\0.*$/s, '');
      else if (t === 11) out.comment = z16(b, o);
      else if (t === 9) out.memory = { regions: b.readUInt32LE(o), complete: true };
      else if (t === 5) out.memory = { regions: b.readUInt32LE(o) };
      else if (t === 14) out.unloaded_modules = b.readUInt32LE(o + 8);
    } catch { /* unreadable stream */ }
  }
  if (out._ctx && out.system?.architecture === 'x64') { const c = out._ctx.off; const R = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'rip']; out.registers = Object.fromEntries(R.map((r, i) => [r, hx(c + 0x78 + i * 8)])); }
  if (out.exception && out.modules) { const a = BigInt(out.exception.address), m = out.modules.find((x: any) => a >= BigInt(x.base) && a < BigInt(x.base) + BigInt(x.size)); if (m) out.exception.module = `${m.name.split('\\').pop()}+0x${(a - BigInt(m.base)).toString(16)}`; }
  delete out._ctx;
  return out;
}
/** USN journal ($UsnJrnl:$J). */
export function parseUsn(b: Buffer, max = 100_000): any[] {
  const R: [number, string][] = [[1, 'data overwritten'], [2, 'data extended'], [4, 'data truncated'], [0x100, 'created'], [0x200, 'deleted'], [0x400, 'extended attributes'], [0x800, 'security'], [0x1000, 'renamed (old name)'], [0x2000, 'renamed (new name)'], [0x4000, 'indexing'], [0x8000, 'attributes'], [0x10000, 'link'], [0x20000, 'compression'], [0x40000, 'encryption'], [0x80000, 'object ID'], [0x100000, 'reparse point'], [0x200000, 'stream'], [0x80000000, 'closed']];
  const out: any[] = [];
  for (let p = 0; p + 60 <= b.length && out.length < max;) { const n = b.readUInt32LE(p); if (!n) { p = (p + 8) & ~7; if (p % 4096 === 0 || b.readUInt32LE(p) === 0) { let q = p; while (q + 4096 <= b.length && b.subarray(q, q + 4096).every((x) => x === 0)) q += 4096; p = q > p ? q : p; } continue; } if (n < 60 || n > 65536 || p + n > b.length) { p += 8; continue; } const v = b.readUInt16LE(p + 4); if (v === 2) { const nl = b.readUInt16LE(p + 56), no = b.readUInt16LE(p + 58), r = b.readUInt32LE(p + 40); out.push({ date: ft(b, p + 32), name: b.toString('utf16le', p + no, p + no + nl), reasons: R.filter(([x]) => r & x).map(([, t]) => t).join(', '), file: (b.readBigUInt64LE(p + 8) & 0xffffffffffffn).toString(), parent: (b.readBigUInt64LE(p + 16) & 0xffffffffffffn).toString(), usn: b.readBigUInt64LE(p + 24).toString() }); } else if (v === 3) { const nl = b.readUInt16LE(p + 72), no = b.readUInt16LE(p + 74), r = b.readUInt32LE(p + 56); out.push({ date: ft(b, p + 48), name: b.toString('utf16le', p + no, p + no + nl), reasons: R.filter(([x]) => r & x).map(([, t]) => t).join(', '), file: b.toString('hex', p + 8, p + 24), usn: b.readBigUInt64LE(p + 40).toString() }); } p += Math.ceil(n / 8) * 8; }
  return out;
}
/** Apple incident reports (.ips) and text .crash files. */
export function parseIps(t: string): any {
  const i = t.indexOf('\n');
  try { const h = JSON.parse(t.slice(0, i)); const j = JSON.parse(t.slice(i + 1)); const im = j.usedImages ?? []; return { header: h, process: j.procName, system: j.osVersion, exception: j.exception, termination: j.termination, faulting_thread: j.faultingThread, stack: cutList((j.threads?.[j.faultingThread]?.frames ?? []).map((f: any) => `${im[f.imageIndex]?.name ?? '?'} +${f.imageOffset}${f.symbol ? ` ${f.symbol}+${f.symbolLocation}` : ''}${f.sourceFile ? ` (${f.sourceFile}:${f.sourceLine})` : ''}`), 200), images: cutList(im.map((x: any) => ({ name: x.name, base: x.base && '0x' + x.base.toString(16), uuid: x.uuid, arch: x.arch })), 1000) }; } catch { /* text format */ }
  const g = (re: RegExp) => t.match(re)?.[1]?.trim();
  return { process: g(/^Process:\s*(.+)$/m), system: g(/^OS Version:\s*(.+)$/m), exception: g(/^Exception Type:\s*(.+)$/m), codes: g(/^Exception Codes:\s*(.+)$/m), termination: g(/^Termination Reason:\s*(.+)$/m), faulting_thread: g(/^(?:Triggered by Thread|Crashed Thread):\s*(\d+)/m), stack: (t.match(/^Thread \d+.*Crashed:.*\n((?:\d+ .*\n)+)/m)?.[1] ?? '').trim().split('\n'), images: cutList([...t.matchAll(/^(?:(?=.)\s)*(0x[0-9a-f]+) -\s+(0x[0-9a-f]+)\s+(\S+).*<([0-9a-fA-F-]+)>/gm)].map((m) => ({ base: m[1], name: m[3], uuid: m[4] })), 1000) };
}
