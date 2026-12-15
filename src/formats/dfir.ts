// Windows forensic artifacts: the NTFS master file table ($MFT), Recycle Bin records ($I, INFO2), jump lists
// (automaticDestinations-ms, customDestinations-ms), the application compatibility cache (ShimCache) of a SYSTEM hive,
// Amcache and the System Resource Usage Monitor (SRUM) database. Layouts: the libyal format documentation (dtformats,
// winreg-kb, esedb-kb) and MS-SHLLINK. What these sources leave unknown is shown raw, not interpreted.
import { Ole } from './docs.ts';
import { Ese } from './tables.ts';
import { guid, Hive, parseLnk, type RegKey, uuid1 } from './windows.ts';
import { propertyStore } from './propstore.ts';
import { filetime } from '../util/bin.ts';
import { plural } from '../util/cut.ts';

export { filetime, uuid1 };
const ftAt = (b: Buffer, o: number): string => (o + 8 <= b.length ? filetime(b.readBigUInt64LE(o)) : '');
/** UTF-16LE text from `from` up to its first NUL character (or `to`). */
const utf16z = (b: Buffer, from: number, to: number): string => { let e = from; const end = Math.min(to, b.length); while (e + 1 < end && (b[e] || b[e + 1])) e += 2; return b.toString('utf16le', from, e); };
const latin1z = (b: Buffer, from: number, to: number): string => { const e = b.indexOf(0, from); return b.toString('latin1', from, e < 0 || e > to ? Math.min(to, b.length) : e); };
const num = (v: bigint): number | string => (v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v.toString());
const hex = (v: number): string => `0x${v.toString(16)}`;
const posix = (s: number): string => (s > 0 && s < 253402300800 ? new Date(s * 1000).toISOString() : '');


/** Windows security identifier (binary) as text: S-1-5-21-…. */
export function sidText(b: Buffer): string {
  if (b.length < 8) return b.toString('hex');
  let auth = 0;
  for (let i = 2; i < 8; i++) auth = auth * 256 + b[i];
  const subs: number[] = [];
  for (let i = 0; i < b[1] && 8 + i * 4 + 4 <= b.length; i++) subs.push(b.readUInt32LE(8 + i * 4));
  return `S-${b[0]}-${auth}${subs.map((s) => `-${s}`).join('')}`;
}

/** Rows counted in full, only the requested window kept. */
class Window<T> {
  total = 0;
  rows: T[] = [];
  readonly offset: number;
  readonly limit: number;
  constructor(offset: number, limit: number) { this.offset = offset; this.limit = limit; }
  add(make: () => T): void { if (this.total >= this.offset && this.rows.length < this.limit) this.rows.push(make()); this.total++; }
  limits(): string[] { return this.total > this.offset + this.limit ? [`${plural(this.total, 'item')} in all (offset/limit)`] : []; }
}
export interface Paging { filter?: RegExp | null; offset: number; limit: number }

// ---------- NTFS master file table ($MFT) ----------
interface MftTimes { created: bigint; modified: bigint; changed: bigint; accessed: bigint }
interface MftName { parent: number; pseq: number; name: string; ns: number; t: MftTimes }
interface MftRecord { recno: number; seq: number; flags: number; links: number; base: number; si?: MftTimes; names: MftName[]; streams: { name: string; size: number | string }[]; size?: number | string; damaged: boolean }
const times = (c: Buffer, o: number): MftTimes => ({ created: c.readBigUInt64LE(o), modified: c.readBigUInt64LE(o + 8), changed: c.readBigUInt64LE(o + 16), accessed: c.readBigUInt64LE(o + 24) });
/** File name namespaces: Win32 names first, then POSIX, DOS 8.3 names last. */
const rank = (ns: number) => (ns === 1 || ns === 3 ? 0 : ns === 0 ? 1 : 2);

/** One record, sector fixups applied on a copy; 'bad' for a record NTFS marked unreadable, null for an empty slot. */
function mftRecord(b: Buffer, at: number, rs: number, index: number): MftRecord | 'bad' | null {
  const sig = b.toString('latin1', at, at + 4);
  if (sig === 'BAAD') return 'bad';
  if (sig !== 'FILE') return null;
  const r = Buffer.from(b.subarray(at, at + rs)), uo = r.readUInt16LE(4), n = r.readUInt16LE(6), stride = n > 1 ? rs / (n - 1) : 0;
  let damaged = false;
  // Update sequence: the last two bytes of each sector hold its number, their real value is kept in the array
  if (n < 2 || uo + n * 2 > rs || !Number.isInteger(stride) || stride < 256) damaged = true;
  else { const usn = r.readUInt16LE(uo); for (let i = 1; i < n; i++) { const p = i * stride - 2; if (r.readUInt16LE(p) !== usn) damaged = true; r.writeUInt16LE(r.readUInt16LE(uo + i * 2), p); } }
  const rec: MftRecord = { recno: uo >= 0x30 ? r.readUInt32LE(44) : index, seq: r.readUInt16LE(16), links: r.readUInt16LE(18), flags: r.readUInt16LE(22), base: Number(r.readBigUInt64LE(32) & 0xffffffffffffn), names: [], streams: [], damaged };
  const used = Math.min(r.readUInt32LE(24) || rs, rs);
  for (let p = r.readUInt16LE(20), k = 0; p + 16 <= used && k < 512; k++) {
    const type = r.readUInt32LE(p);
    if (type === 0xffffffff) break;
    const len = r.readUInt32LE(p + 4);
    if (len < 16 || p + len > rs) { rec.damaged = true; break; }
    const nonres = r[p + 8] !== 0, nl = r[p + 9], no = r.readUInt16LE(p + 10), name = nl && no + nl * 2 <= len ? r.toString('utf16le', p + no, p + no + nl * 2) : '';
    let c: Buffer | null = null;
    if (!nonres && len >= 24) { const cs = r.readUInt32LE(p + 16), co = r.readUInt16LE(p + 20); if (co + cs <= len) c = r.subarray(p + co, p + co + cs); }
    if (type === 0x10 && c && c.length >= 32) rec.si = times(c, 0);
    else if (type === 0x30 && c && c.length >= 66 && 66 + c[64] * 2 <= c.length) rec.names.push({ parent: Number(c.readBigUInt64LE(0) & 0xffffffffffffn), pseq: c.readUInt16LE(6), name: c.toString('utf16le', 66, 66 + c[64] * 2), ns: c[65], t: times(c, 8) });
    else if (type === 0x80) {
      // Size: the content of a resident stream; the real size of the first extent of a non-resident one
      const size = nonres ? (len >= 64 && r.readBigUInt64LE(p + 16) === 0n ? num(r.readBigUInt64LE(p + 48)) : undefined) : c?.length;
      if (size !== undefined) { if (name) rec.streams.push({ name, size }); else rec.size = size; }
    }
    p += len;
  }
  rec.names.sort((x, y) => rank(x.ns) - rank(y.ns));
  return rec;
}
const SEC = 10_000_000n;
/** Signs of timestamps set by a program rather than by the file system (hints, not proof). */
function mftHints(si: MftTimes | undefined, fn: MftName | undefined): string[] {
  if (!si || !fn) return [];
  const out: string[] = [];
  if (si.created && fn.t.created && si.created < fn.t.created) out.push('$SI created before $FN created');
  if (si.created && si.modified && si.created % SEC === 0n && si.modified % SEC === 0n && fn.t.created % SEC !== 0n) out.push('$SI times in whole seconds');
  return out;
}

/**
 * NTFS master file table: every record, its full path rebuilt from the parent references, deleted records, $SI and
 * $FN times with their 100-ns fraction, alternate data streams, hints of timestamp tampering. The filter applies to
 * the path and the markers “deleted”, “damaged”, the hints and the stream names.
 */
export function mft(b: Buffer, pg: Paging): { data: any; limits: string[] } {
  let first = -1;
  for (let o = 0; o + 48 <= b.length && o < 1 << 20; o += 512) if (b.toString('latin1', o, o + 4) === 'FILE') { first = o; break; }
  if (first < 0) throw new Error('NTFS master file table expected (no “FILE” record in the first MiB)');
  const alloc = b.readUInt32LE(first + 28), rs = alloc >= 512 && alloc <= 65536 && (alloc & (alloc - 1)) === 0 ? alloc : 1024;
  const n = Math.floor((b.length - first) / rs), tail = b.length - first - n * rs;
  // First pass: what the paths and the filter need, in compact arrays
  const state = new Uint8Array(n), seqA = new Uint16Array(n), flagsA = new Uint16Array(n), pseqA = new Uint16Array(n), hintA = new Uint8Array(n);
  const recA = new Float64Array(n), parentA = new Float64Array(n), nameA: (string | undefined)[] = new Array(n), byRec = new Map<number, number>();
  const extStreams = new Map<number, string[]>(), ext = new Map<number, number[]>(), ownStreams = new Map<number, string[]>();
  const count = { in_use: 0, deleted: 0, directories: 0, files: 0, extension: 0, without_name: 0, unused: 0, damaged: 0, bad: 0 };
  let hints = 0;
  for (let k = 0; k < n; k++) {
    const r = mftRecord(b, first + k * rs, rs, k);
    if (r === null) { count.unused++; continue; }
    if (r === 'bad') { state[k] = 2; count.bad++; continue; }
    state[k] = 1; recA[k] = r.recno; seqA[k] = r.seq; flagsA[k] = r.flags;
    if (r.recno !== k) byRec.set(r.recno, k);
    if (r.damaged) count.damaged++;
    if (r.base) { count.extension++; const l = ext.get(r.base); if (l) l.push(k); else ext.set(r.base, [k]); if (r.streams.length) extStreams.set(r.base, [...(extStreams.get(r.base) ?? []), ...r.streams.map((s) => s.name)]); continue; }
    if (r.streams.length) ownStreams.set(k, r.streams.map((s) => s.name));
    const fn = r.names[0];
    if (!fn) { count.without_name++; continue; }
    nameA[k] = fn.name; parentA[k] = fn.parent; pseqA[k] = fn.pseq;
    if (r.flags & 1) count.in_use++; else count.deleted++;
    if (r.flags & 2) count.directories++; else count.files++;
    const h = mftHints(r.si, fn);
    if (h.length) { hints++; hintA[k] = (h.includes('$SI created before $FN created') ? 1 : 0) | (h.includes('$SI times in whole seconds') ? 2 : 0); }
  }
  const slot = (rec: number): number => (rec >= 0 && rec < n && state[rec] === 1 && recA[rec] === rec ? rec : byRec.get(rec) ?? -1);
  // Paths: each directory resolved once; a parent absent from the file, reused since (other sequence number) or
  // part of a loop is named instead of guessed. A deleted directory keeps its path (its number went up by one).
  const cache = new Map<number, string>();
  const parentPath = (parent: number, pseq: number): string => {
    const chain: number[] = [], seen = new Set<number>();
    let cur = parent, want = pseq, base: string;
    for (;;) {
      if (cur === 5) { base = ''; break; }
      const k = slot(cur);
      if (k < 0 || nameA[k] === undefined) { base = `[directory ${cur}, absent]`; break; }
      const inUse = (flagsA[k] & 1) !== 0, seq = seqA[k];
      if (want && seq !== want && (inUse || seq !== ((want + 1) & 0xffff))) { base = `[directory ${cur}, reused]`; break; }
      const hit = cache.get(k);
      if (hit !== undefined) { base = hit; break; }
      if (seen.has(k)) { base = '[loop]'; break; }
      seen.add(k); chain.push(k);
      want = pseqA[k]; cur = parentA[k];
    }
    let p = base;
    for (let j = chain.length - 1; j >= 0; j--) { p = `${p}\\${nameA[chain[j]]}`; cache.set(chain[j], p); }
    return p;
  };
  // A directory inside a loop is met again while resolving its own parents: the path kept for it then is the one its
  // children get, so it is the one listed
  const pathOf = (k: number): string => { if (recA[k] === 5) return '\\'; const p = `${parentPath(parentA[k], pseqA[k])}\\${nameA[k]}`; return cache.get(k) ?? p; };
  const win = new Window<any>(pg.offset, pg.limit);
  for (let k = 0; k < n; k++) {
    if (state[k] !== 1 || nameA[k] === undefined) continue;
    const path = pathOf(k);
    if (pg.filter) {
      const marks = [(flagsA[k] & 1) === 0 ? 'deleted' : '', hintA[k] & 1 ? '$SI created before $FN created' : '', hintA[k] & 2 ? '$SI times in whole seconds' : '', ...(ownStreams.get(k) ?? []), ...(extStreams.get(recA[k]) ?? [])];
      if (!pg.filter.test(`${path} ${marks.join(' ')}`)) continue;
    }
    win.add(() => {
      const r = mftRecord(b, first + k * rs, rs, k) as MftRecord;
      for (const e of ext.get(recA[k]) ?? []) {
        const x = mftRecord(b, first + e * rs, rs, e);
        if (!x || x === 'bad') continue;
        r.streams.push(...x.streams);
        if (r.size === undefined && x.size !== undefined) r.size = x.size;
        r.names.push(...x.names);
        if (x.damaged) r.damaged = true;
      }
      const fn = r.names[0], o: any = { record: recA[k], sequence: r.seq, path, type: r.flags & 2 ? 'directory' : 'file' };
      if (!(r.flags & 1)) o.deleted = true;
      if (r.size !== undefined) o.size = r.size;
      if (r.si) Object.assign(o, { created: filetime(r.si.created), modified: filetime(r.si.modified), record_changed: filetime(r.si.changed), accessed: filetime(r.si.accessed) });
      if (fn) Object.assign(o, { fn_created: filetime(fn.t.created), fn_modified: filetime(fn.t.modified), fn_record_changed: filetime(fn.t.changed), fn_accessed: filetime(fn.t.accessed) });
      // Hard links: the other Win32 or POSIX names, with their own directory
      const others = fn ? r.names.slice(1).filter((x) => x.ns !== 2 && !(x.parent === fn.parent && x.name === fn.name)) : [];
      if (others.length) o.other_names = others.map((x) => `${parentPath(x.parent, x.pseq)}\\${x.name}`);
      if (r.links > 1) o.links = r.links;
      if (r.streams.length) o.streams = r.streams.map((s) => `${s.name} (${typeof s.size === 'number' ? plural(s.size, 'byte') : `${s.size} bytes`})`);
      const h = mftHints(r.si, fn);
      if (h.length) o.alerts = h;
      if (r.damaged) o.damaged = true;
      return o;
    });
  }
  const limits = win.limits();
  if (first) limits.push(`${plural(first, 'byte')} before the first record not read`);
  if (tail) limits.push(`${plural(tail, 'byte')} after the last whole record not read`);
  if (count.damaged) limits.push(`${plural(count.damaged, 'record')} with a torn sector or a broken attribute (update sequence mismatch): read as far as possible, marked “damaged”`);
  if (count.bad) limits.push(`${plural(count.bad, 'record')} marked “BAAD” by NTFS (unreadable when written): not read`);
  if (count.without_name) limits.push(`${plural(count.without_name, 'record')} without a file name attribute: counted, not listed`);
  return { data: { format: 'NTFS master file table ($MFT)', record_size: rs, records: { slots: n, ...count }, timestamp_hints: hints, entries: win.rows }, limits };
}

// ---------- Recycle Bin ----------
/**
 * A $I record (Windows Vista and later, versions 1 and 2) or an INFO2 index (Windows 95 to XP): original path, size,
 * deletion time, and the name the deleted content was given.
 */
export function recycleBin(b: Buffer, name = ''): any {
  const base = name.split(/[\\/]/).pop() ?? '';
  if (b.length >= 24) {
    const v = b.readBigUInt64LE(0);
    if (v === 1n || v === 2n) {
      let path: string;
      if (v === 1n) path = utf16z(b, 24, b.length);
      else { const n = b.readUInt32LE(24); if (b.length < 28 || 28 + n * 2 > b.length) throw new Error(`$I record: a path of ${n} characters runs past the end of the file`); path = utf16z(b, 28, 28 + n * 2); }
      const m = /^\$I(.+)$/i.exec(base);
      return { format: `Windows Recycle Bin record ($I, version ${v})`, original_path: path, size: num(b.readBigUInt64LE(8)), deleted: ftAt(b, 16), ...(m ? { content_file: `$R${m[1]}` } : {}) };
    }
  }
  const rsz = b.length >= 20 ? b.readUInt32LE(12) : 0;
  if (rsz !== 280 && rsz !== 800) throw new Error('Recycle Bin record ($I, versions 1 and 2) or INFO2 index expected');
  const rows: any[] = [];
  for (let p = 20; p + rsz <= b.length; p += rsz) {
    const ansi = latin1z(b, p, p + 260), uni = rsz === 800 ? utf16z(b, p + 280, p + 800) : '', idx = b.readUInt32LE(p + 260), drive = b.readUInt32LE(p + 264), path = uni || ansi;
    const letter = drive < 26 ? String.fromCharCode(97 + drive) : '', ext = /\.[^.\\/]*$/.exec(path)?.[0] ?? '';
    rows.push({ index: idx, original_path: path, drive: letter ? `${letter.toUpperCase()}:` : drive, deleted: ftAt(b, p + 268), recorded_size: b.readUInt32LE(p + 276), ...(letter ? { stored_as: `D${letter}${idx}${ext}` } : {}), ...(b[p] === 0 && uni ? { ansi_path_cleared: true } : {}) });
  }
  const rest = (b.length - 20) % rsz;
  return { format: `Windows Recycle Bin index (INFO2, ${rsz}-byte records)`, records: rows.length, entries: rows, notes: ['recorded_size: the size INFO2 keeps (seen rounded up to the cluster size)'], limits: rest ? [`${plural(rest, 'byte')} after the last whole record not read`] : [] };
}

// ---------- Jump lists ----------
const LNK_CLSID = '00021401-0000-0000-C000-000000000046';
/** End of the shortcut (MS-SHLLINK) that starts at `o`: header, item list, link information, strings, extra blocks. */
export function lnkEnd(b: Buffer, o: number): number {
  if (o + 76 > b.length || b.readUInt32LE(o) !== 0x4c) return -1;
  const fl = b.readUInt32LE(o + 20);
  let p = o + 76;
  if (fl & 1) { if (p + 2 > b.length) return -1; p += 2 + b.readUInt16LE(p); }
  if (fl & 2) { if (p + 4 > b.length) return -1; p += b.readUInt32LE(p); }
  for (const bit of [4, 8, 16, 32, 64]) if (fl & bit) { if (p + 2 > b.length) return -1; const n = b.readUInt16LE(p); p += 2 + (fl & 0x80 ? n * 2 : n); }
  for (let k = 0; k < 4096; k++) { if (p + 4 > b.length) return -1; const n = b.readUInt32LE(p); if (n < 4) return p + 4; p += n; }
  return -1;
}
/** What a shortcut says of its target. */
function target(lnk: any): any { const { blocks: _b, data_after_end: _d, ...rest } = lnk; return rest; }

/**
 * Jump list: automaticDestinations-ms (a compound file: the DestList stream, one shortcut per entry) or
 * customDestinations-ms (categories of shortcuts). Each entry with its path, time, pin, host and the MAC address and
 * time kept in its object identifier, and the shortcut's own view of the target.
 */
export function jumpList(b: Buffer, name = ''): { data: any; rows: any[]; limits: string[] } {
  const base = name.split(/[\\/]/).pop() ?? '', app = /^([0-9a-f]{16})\./i.exec(base)?.[1]?.toLowerCase();
  return b.length >= 8 && b.readUInt32LE(0) === 0xe011cfd0 ? automaticDestinations(b, app) : customDestinations(b, app);
}
function automaticDestinations(b: Buffer, app?: string): { data: any; rows: any[]; limits: string[] } {
  const ole = new Ole(b), streams = ole.entries.filter((e) => e.type === 2), limits: string[] = [], rows: any[] = [];
  const lnks = new Map<number, any>(), numbered = streams.filter((e) => /^[1-9a-f][0-9a-f]*$/i.test(e.name));
  for (const e of numbered) { try { lnks.set(parseInt(e.name, 16), parseLnk(ole.read(e))); } catch (x: any) { limits.push(`shortcut stream “${e.name}” unreadable: ${x.message}`); } }
  const dl = streams.find((e) => e.name === 'DestList');
  let version = 0, announced = 0, pinned = 0;
  if (!dl) limits.push('no DestList stream: the entries are the shortcuts alone');
  else {
    const d = ole.read(dl);
    if (d.length < 32) limits.push(`DestList stream of ${plural(d.length, 'byte')}, shorter than its 32-byte header: the entries are the shortcuts alone`);
    else {
      version = d.readUInt32LE(0); announced = d.readUInt32LE(4); pinned = d.readUInt32LE(8);
      // Versions 2 to 4 are documented; version 6 (Windows 11) has their layout: checked on real files, where every
      // entry ended exactly where it should and matched its shortcut stream
      if (version !== 1 && version !== 6 && version > 4) limits.push(`DestList version ${version} is not documented: read with the layout of versions 2 to 4`);
      const fixed = version === 1 ? 114 : 130, trail = version === 1 ? 0 : 4;
      let p = 32, i = 0;
      for (; i < announced && p + fixed <= d.length; i++) {
        const chars = d.readUInt16LE(p + fixed - 2), end = p + fixed + chars * 2;
        if (end > d.length) break;
        const no = d.readUInt32LE(p + 88), pin = d.readUInt32LE(p + 108), host = latin1z(d, p + 72, p + 88), droid = uuid1(d, p + 24), lnk = lnks.get(no);
        const r: any = { entry: no, path: d.toString('utf16le', p + fixed, end), modified: ftAt(d, p + 100) };
        if (pin !== 0xffffffff) r.pinned = pin;
        if (host) r.host = host;
        if (droid) { r.object_time = droid.time; r.mac_address = droid.mac; }
        r.volume_id = guid(d, p + 8); r.object_id = guid(d, p + 24);
        if (lnk) r.target = target(lnk); else r.target = null;
        rows.push(r);
        p = end + trail;
      }
      if (i < announced) limits.push(`${announced - i} of ${plural(announced, 'DestList entry', 'DestList entries')} run past the end of the stream: not read`);
    }
  }
  // Property store of the list (Windows 10 and later), and any other stream: named, not ignored
  let properties: Record<string, unknown> | undefined;
  const ps = streams.find((e) => e.name === 'DestListPropertyStore');
  if (ps) { const d = ole.read(ps); if (d.length > 4) { const s = propertyStore(d); properties = s.properties; limits.push(...s.limits.map((l) => `DestListPropertyStore: ${l}`)); } }
  const others = streams.filter((e) => e.name !== 'DestList' && e.name !== 'DestListPropertyStore' && !numbered.includes(e));
  if (others.length) limits.push(`${plural(others.length, 'other stream')} not interpreted: ${others.map((e) => `“${e.name}” (${plural(e.size, 'byte')})`).join(', ')}`);
  const seen = new Set(rows.map((r) => r.entry));
  const alone = [...lnks.keys()].filter((k) => !seen.has(k)).sort((x, y) => x - y);
  for (const k of alone) rows.push({ entry: k, path: lnks.get(k).path ?? '', target: target(lnks.get(k)), destlist: false });
  if (alone.length) limits.push(`${plural(alone.length, 'shortcut stream')} without a DestList entry: listed with destlist=false`);
  const noLnk = rows.filter((r) => r.target === null).length;
  if (noLnk) limits.push(`${plural(noLnk, 'DestList entry', 'DestList entries')} without a shortcut stream (target=null)`);
  return { data: { format: `Windows jump list (automaticDestinations-ms${version ? `, DestList version ${version}` : ''})`, ...(app ? { app_id: app } : {}), entries: rows.length, pinned, shortcuts: numbered.length, ...(properties && Object.keys(properties).length ? { properties } : {}) }, rows, limits };
}
function customDestinations(b: Buffer, app?: string): { data: any; rows: any[]; limits: string[] } {
  if (b.length < 12 || b.readUInt32LE(0) !== 2) throw new Error('Windows jump list expected (a compound file, or customDestinations-ms version 2)');
  const cats = b.readUInt32LE(4), rows: any[] = [], limits: string[] = [], categories: any[] = [];
  let p = 12, stop = false;
  for (let c = 0; c < cats && !stop; c++) {
    if (p + 4 > b.length) { limits.push(`${cats - c} of ${plural(cats, 'category', 'categories')} past the end of the file`); break; }
    const type = b.readUInt32LE(p);
    p += 4;
    let label: string, count = 0;
    if (type === 0) { const n = b.readUInt16LE(p); label = b.toString('utf16le', p + 2, p + 2 + n * 2); p += 2 + n * 2; count = b.readUInt32LE(p); p += 4; }
    else if (type === 1) { const id = b.readUInt32LE(p); p += 4; label = ({ 1: 'frequent', 2: 'recent' } as Record<number, string>)[id] ?? `known category ${id}`; }
    else if (type === 2) { label = 'tasks'; count = b.readUInt32LE(p); p += 4; }
    else { limits.push(`category of unknown type ${type} at offset ${p - 4}: the rest of the file is not read`); break; }
    let read = 0;
    for (; read < count; read++) {
      if (p + 16 > b.length) { stop = true; break; }
      const cls = guid(b, p);
      if (cls !== LNK_CLSID) { limits.push(`entry of class {${cls}} in “${label}”: its size is not known, the rest of the file is not read`); stop = true; break; }
      const end = lnkEnd(b, p + 16);
      if (end < 0) { limits.push(`damaged shortcut in “${label}” at offset ${p + 16}: the rest of the file is not read`); stop = true; break; }
      rows.push({ category: label, ...target(parseLnk(b.subarray(p + 16, end))) });
      p = end;
    }
    categories.push({ category: label, type: ['custom', 'known', 'tasks'][type], entries: type === 1 ? undefined : count, ...(read < count ? { read } : {}) });
    if (stop) break;
    if (p + 4 <= b.length && b.readUInt32LE(p) === 0xbabffbab) p += 4;
    else { limits.push(`category “${label}” without its end marker (0xBABFFBAB) at offset ${p}: the rest of the file is not read`); break; }
  }
  if (!stop && p < b.length) limits.push(`${plural(b.length - p, 'byte')} after the last category not read`);
  return { data: { format: 'Windows jump list (customDestinations-ms)', ...(app ? { app_id: app } : {}), categories }, rows, limits };
}

// ---------- Application compatibility cache (ShimCache) ----------
export interface ShimEntry { position: number; path: string; modified: string; size?: number | string; updated?: string; executed?: boolean; insertion_flags?: string; shim_flags?: string; data_size?: number | string }
/** The AppCompatCache value: every layout from Windows XP to Windows 10, told apart by its first four bytes. */
export function appCompatCache(d: Buffer): { variant: string; announced?: number; entries: ShimEntry[]; limits: string[] } {
  if (d.length < 8) throw new Error('application compatibility cache expected (value too short)');
  const sig = d.readUInt32LE(0), out: ShimEntry[] = [], limits: string[] = [];
  const short = (n: number, i: number) => limits.push(`${n - i} of ${plural(n, 'announced entry', 'announced entries')} past the end of the value: not read`);
  if (sig === 0xdeadbeef) {
    const n = d.readUInt32LE(4);
    let i = 0;
    for (; i < n; i++) { const o = 400 + i * 552; if (o + 552 > d.length) break; out.push({ position: i, path: utf16z(d, o, o + 528), modified: ftAt(d, o + 528), size: num(d.readBigUInt64LE(o + 536)), updated: ftAt(d, o + 544) }); }
    if (i < n) short(n, i);
    return { variant: 'Windows XP (32-bit)', announced: n, entries: out, limits };
  }
  if (sig === 0xbadc0ffe || sig === 0xbadc0fee) {
    const seven = sig === 0xbadc0fee, h = seven ? 128 : 8, n = d.readUInt32LE(4);
    // 64-bit entries hold padding (zero) where 32-bit ones hold the path offset
    const wide = n > 0 && d.length >= h + 8 && d.readUInt32LE(h + 4) === 0, es = seven ? (wide ? 48 : 32) : wide ? 32 : 24, t = wide ? 16 : 8;
    let i = 0, outside = 0;
    for (; i < n; i++) {
      const o = h + i * es;
      if (o + es > d.length) break;
      const size = d.readUInt16LE(o), off = wide ? Number(d.readBigUInt64LE(o + 8)) : d.readUInt32LE(o + 4);
      if (off + size > d.length) { outside++; continue; }
      const ins = d.readUInt32LE(o + t + 8), shim = d.readUInt32LE(o + t + 12), e: ShimEntry = { position: i, path: d.toString('utf16le', off, off + size), modified: ftAt(d, o + t), insertion_flags: hex(ins), shim_flags: hex(shim) };
      if (ins & 2) e.executed = true;
      if (seven) e.data_size = wide ? num(d.readBigUInt64LE(o + 32)) : d.readUInt32LE(o + 24);
      out.push(e);
    }
    if (i < n) short(n, i);
    if (outside) limits.push(`${plural(outside, 'entry', 'entries')} whose path lies outside the value: not read`);
    if (!seven) limits.push('Windows Server 2003 uses this layout too: there, the 8 bytes read as insertion and shim flags hold the file size, and “executed” does not apply');
    return { variant: seven ? `Windows 7 / Server 2008 R2 (${wide ? 64 : 32}-bit)` : `Windows Vista / Server 2008 (${wide ? 64 : 32}-bit)`, announced: n, entries: out, limits };
  }
  if ((sig === 128 || sig === 48 || sig === 52) && d.length >= sig + 4) {
    const tag = d.toString('latin1', sig, sig + 4), eight = sig === 128;
    if (tag === '00ts' || tag === '10ts') {
      const announced = sig === 48 ? d.readUInt32LE(36) : sig === 52 ? d.readUInt32LE(40) : undefined;
      let o = sig, i = 0;
      while (o + 14 <= d.length) {
        if (d.toString('latin1', o, o + 4) !== tag) { limits.push(`${plural(d.length - o, 'byte')} after entry ${i - 1} without an entry signature: not read`); break; }
        const end = o + 12 + d.readUInt32LE(o + 8), ps = d.readUInt16LE(o + 12);
        let q = o + 14 + ps;
        if (end > d.length || q + (eight ? (tag === '10ts' ? 22 : 20) : 12) > end) { limits.push(`entry ${i} runs past its own size or the end of the value: not read`); break; }
        const e: ShimEntry = { position: i, path: d.toString('utf16le', o + 14, q), modified: '' };
        if (eight) { e.insertion_flags = hex(d.readUInt32LE(q)); e.shim_flags = hex(d.readUInt32LE(q + 4)); q += tag === '10ts' ? 10 : 8; }
        e.modified = ftAt(d, q);
        e.data_size = d.readUInt32LE(q + 8);
        out.push(e);
        o = end; i++;
      }
      if (announced !== undefined && announced !== i) limits.push(`${plural(announced, 'entry', 'entries')} announced by the header, ${i} read`);
      if (eight) limits.push('Windows 8: the meaning of the insertion and shim flags is not documented, they are shown raw');
      return { variant: eight ? (tag === '00ts' ? 'Windows 8.0 / Server 2012' : 'Windows 8.1 / Server 2012 R2') : sig === 48 ? 'Windows 10 before version 1703' : 'Windows 10 version 1703 or later (52-byte header)', ...(announced !== undefined ? { announced } : {}), entries: out, limits };
    }
  }
  throw new Error(`application compatibility cache of an unknown layout (first value ${hex(sig)})`);
}
const tryOpen = (h: Hive, path: string) => { try { return h.open(path); } catch { return undefined; } };
/** Application compatibility cache of each control set of a SYSTEM hive. */
export function shimCache(h: Hive): { data: any; rows: any[]; limits: string[] } {
  const kids = h.children(h.open('')), sel = kids.find((k) => k.name.toLowerCase() === 'select');
  const cur = sel ? h.valuesOf(sel).find((v) => v.name.toLowerCase() === 'current')?.data : undefined;
  const sets = kids.filter((k) => /^controlset\d{3}$/i.test(k.name)), rows: any[] = [], limits: string[] = [], out: any[] = [];
  for (const s of sets) {
    const k = tryOpen(h, `${s.name}\\Control\\Session Manager\\AppCompatCache`) ?? tryOpen(h, `${s.name}\\Control\\Session Manager\\AppCompatibility`);
    const v = k ? h.valuesOf(k).find((x) => x.name.toLowerCase() === 'appcompatcache') : undefined;
    if (!v || !Buffer.isBuffer(v.data)) continue;
    const current = typeof cur === 'number' && Number(s.name.slice(-3)) === cur;
    try {
      const c = appCompatCache(v.data);
      out.push({ control_set: s.name, ...(current ? { current: true } : {}), variant: c.variant, entries: c.entries.length, ...(c.announced !== undefined ? { announced: c.announced } : {}), key_written: k!.mtime });
      for (const e of c.entries) rows.push({ control_set: s.name, ...e });
      limits.push(...c.limits.map((l) => `${s.name}: ${l}`));
    } catch (x: any) { limits.push(`${s.name}: ${x.message}`); }
  }
  if (!out.length) throw new Error('no application compatibility cache in this hive (a SYSTEM hive holds it in ControlSet00N\\Control\\Session Manager\\AppCompatCache)');
  return { data: { format: 'Application compatibility cache (ShimCache)', control_sets: out }, rows, limits: [...new Set(limits)] };
}

// ---------- Amcache ----------
export const AMCACHE_VIEWS: Record<string, string[]> = { files: ['InventoryApplicationFile', 'File'], applications: ['InventoryApplication', 'Programs'], shortcuts: ['InventoryApplicationShortcut'], drivers: ['InventoryDriverBinary'], driver_packages: ['InventoryDriverPackage'], devices: ['InventoryDevicePnp'] };
const amRoot = (h: Hive) => h.children(h.open('')).find((k) => k.name.toLowerCase() === 'root');
/** An Amcache hive: a “Root” key holding the inventory of programs and files. */
export function isAmcache(h: Hive): boolean {
  try { const r = amRoot(h); return !!r && h.children(r).some((k) => /^(InventoryApplicationFile|InventoryApplication|File|Programs)$/i.test(k.name)); } catch { return false; }
}
/** Values of a key, with those of a sub key named `sub` (some layouts keep them there), by lower-case name. */
function valueMap(h: Hive, k: RegKey & { subOff: number; valOff: number }, sub?: string): Map<string, any> {
  const m = new Map<string, any>();
  for (const v of h.valuesOf(k)) m.set(v.name.toLowerCase(), v.data);
  if (sub) for (const c of h.children(k)) if (c.name.toLowerCase() === sub) for (const v of h.valuesOf(c)) if (!m.has(v.name.toLowerCase())) m.set(v.name.toLowerCase(), v.data);
  return m;
}
const sha1 = (v: unknown) => (typeof v === 'string' && /^0000[0-9a-f]{40}$/i.test(v) ? v.slice(4).toLowerCase() : v);
const shown = (v: unknown): unknown => (typeof v === 'bigint' ? num(v) : Buffer.isBuffer(v) ? (v.length > 64 ? `${v.toString('hex', 0, 64)}… (${plural(v.length, 'byte')})` : v.toString('hex')) : v);
const tidy = (o: Record<string, unknown>) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== ''));

/** Amcache: files, applications, shortcuts, drivers, driver packages or devices (“view”), every key read. */
export function amcache(h: Hive, view: string, pg: Paging): { data: any; limits: string[] } {
  const root = amRoot(h);
  if (!root) throw new Error('Amcache hive expected (no “Root” key)');
  const v = view.toLowerCase(), names = AMCACHE_VIEWS[v] ?? [view], kids = h.children(root), win = new Window<any>(pg.offset, pg.limit);
  const present = Object.fromEntries(Object.entries(AMCACHE_VIEWS).map(([k, l]) => [k, l.filter((x) => kids.some((c) => c.name.toLowerCase() === x.toLowerCase()))]).filter(([, l]) => l.length));
  const keep = (row: Record<string, unknown>) => { const r = tidy(row); if (pg.filter && !pg.filter.test(Object.values(r).join(' '))) return; win.add(() => r); };
  const found: string[] = [];
  for (const name of names) {
    const top = kids.find((c) => c.name.toLowerCase() === name.toLowerCase());
    if (!top) continue;
    found.push(top.name);
    for (const k of h.children(top)) {
      if (top.name === 'File') {
        // Windows 8 to 10 (1511): one key per volume, one sub key per file reference; values named by number
        for (const f of h.children(k)) { const g = valueMap(h, f); keep({ source: 'File', path: g.get('15'), sha1: sha1(g.get('101')), size: shown(g.get('6')), product: g.get('0'), company: g.get('1'), description: g.get('c'), version: g.get('5') ?? g.get('2'), modified: typeof g.get('11') === 'bigint' ? filetime(g.get('11')) : undefined, created: typeof g.get('12') === 'bigint' ? filetime(g.get('12')) : undefined, link_time: typeof g.get('f') === 'number' ? posix(g.get('f')) : undefined, program_id: g.get('100'), volume: k.name, file_reference: f.name, key_written: f.mtime }); }
        continue;
      }
      if (top.name === 'InventoryApplicationFile') { const g = valueMap(h, k, 'application'); keep({ source: top.name, path: g.get('lowercaselongpath'), name: g.get('name'), sha1: sha1(g.get('fileid')), size: shown(g.get('size')), version: g.get('version') ?? g.get('binfileversion'), product: g.get('productname'), product_version: g.get('productversion'), publisher: g.get('publisher'), link_date: g.get('linkdate'), binary_type: g.get('binarytype'), language: shown(g.get('language')), os_component: shown(g.get('isoscomponent')), program_id: g.get('programid'), usn: shown(g.get('usn')), key: k.name, key_written: k.mtime }); continue; }
      if (top.name === 'InventoryApplication') { const g = valueMap(h, k, 'application'); keep({ source: top.name, name: g.get('name'), version: g.get('version'), publisher: g.get('publisher'), install_date: g.get('installdate'), install_source: g.get('source'), root_directory: g.get('rootdirpath'), uninstall: g.get('uninstallstring'), msi_product_code: g.get('msiproductcode'), package: g.get('packagefullname'), os_version: g.get('osversionatinstalltime'), registry_key: g.get('registrykeypath'), program_id: k.name, key_written: k.mtime }); continue; }
      if (top.name === 'Programs') { const g = valueMap(h, k, 'program'), files = g.get('files'); keep({ source: top.name, name: g.get('0'), version: g.get('1'), publisher: g.get('2'), install_method: g.get('6'), installed: typeof g.get('a') === 'bigint' ? posix(Number(g.get('a'))) : undefined, uninstalled: typeof g.get('b') === 'bigint' && g.get('b') ? posix(Number(g.get('b'))) : undefined, directories: g.get('d'), uninstall_keys: g.get('7'), files: Array.isArray(files) ? files.length : undefined, program_id: k.name, key_written: k.mtime }); continue; }
      // Other inventories: every value as written
      const row: Record<string, unknown> = { source: top.name, key: k.name, key_written: k.mtime };
      for (const x of h.valuesOf(k)) row[x.name] = shown(x.data);
      keep(row);
    }
  }
  if (!found.length) throw new Error(`no “${names.join('” or “')}” in this Amcache hive; present: ${Object.keys(present).join(', ') || 'none of the known inventories'}`);
  return { data: { format: 'Amcache (Windows program inventory)', view: v in AMCACHE_VIEWS ? v : view, keys: found, views: Object.keys(present), entries: win.rows }, limits: [...win.limits(), ...h.gaps()] };
}

// ---------- SRUM ----------
export const SRUM_VIEWS: Record<string, { table: string; what: string }> = {
  apps: { table: '{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}', what: 'application resource usage (CPU cycles, bytes read and written)' },
  network: { table: '{973F5D5C-1D90-4944-BE8E-24B94231A174}', what: 'network data usage (bytes sent and received per application)' },
  connectivity: { table: '{DD6636C4-8929-4683-974E-22C046A43763}', what: 'network connectivity (interfaces, connection times)' },
  energy: { table: '{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}', what: 'energy usage' },
  energy_lt: { table: '{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT', what: 'energy usage, long term' },
  push: { table: '{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}', what: 'push notifications' },
  estimator: { table: '{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}', what: 'energy estimator (binary data)' },
  timeline: { table: '{5C8CF1C7-7257-4F13-B223-970EF5939312}', what: 'application timelines (meaning of the columns not documented)' },
};
export const isSrum = (e: Ese): boolean => e.tables.some((t) => t.name === 'SruDbIdMapTable');
const SKIP = new Set(['AutoIncId', 'TimeStamp', 'AppId', 'UserId']);
/** SRUM database: one table (“view”), application and user identifiers resolved through SruDbIdMapTable. */
export function srum(e: Ese, view: string, pg: Paging): { data: any; limits: string[] } {
  const ids = new Map<number, string>(), limits: string[] = [];
  let longIds = 0;
  for (const r of e.rows('SruDbIdMapTable', Number.MAX_SAFE_INTEGER, new Set(['IdBlob']))) {
    const i = r.IdIndex, blob = r.IdBlob;
    if (typeof i !== 'number') continue;
    if (Buffer.isBuffer(blob)) ids.set(i, r.IdType === 3 ? sidText(blob) : blob.toString('utf16le').replace(/(?<!\0)\0+$/, ''));
    else if (blob !== undefined && blob !== null) longIds++;
  }
  const v = view.toLowerCase(), known = SRUM_VIEWS[v], table = known && e.tables.some((t) => t.name === known.table) ? known.table : e.tables.find((t) => t.name.toLowerCase() === v)?.name;
  const views = Object.entries(SRUM_VIEWS).filter(([, x]) => e.tables.some((t) => t.name === x.table)).map(([k]) => k);
  if (!table) throw new Error(`no table “${view}” in this SRUM database; views present: ${views.join(', ')} (or a table name)`);
  let unknown = 0;
  const who = (x: unknown) => { if (typeof x !== 'number') return x; const s = ids.get(x); if (s === undefined) { unknown++; return `#${x}`; } return s; };
  const win = new Window<any>(pg.offset, pg.limit);
  for (const r of e.rows(table, Number.MAX_SAFE_INTEGER)) {
    const o: any = { id: r.AutoIncId, time: r.TimeStamp, app: who(r.AppId), user: who(r.UserId) };
    for (const [k, x] of Object.entries(r)) if (!SKIP.has(k)) o[k] = k === 'ConnectStartTime' && (typeof x === 'number' || typeof x === 'string') && /^\d+$/.test(String(x)) ? filetime(BigInt(x)) : x;
    if (pg.filter && !pg.filter.test(`${o.app ?? ''} ${o.user ?? ''}`)) continue;
    win.add(() => o);
  }
  limits.push(...win.limits());
  if (unknown) limits.push(`${plural(unknown, 'application or user identifier')} absent from SruDbIdMapTable: shown as #number`);
  if (longIds) limits.push(`${plural(longIds, 'identifier')} stored as a separate long value: not read (shown as #number where used)`);
  if (e.b.readUInt32LE(52) === 2) limits.push('database in dirty-shutdown state (copied while in use): what is still only in its transaction logs (SRU*.log) is not in this file');
  return { data: { format: 'SRUM database (System Resource Usage Monitor)', view: known ? v : table, table, ...(known ? { content: known.what } : {}), identifiers: ids.size, views, entries: win.rows }, limits };
}
