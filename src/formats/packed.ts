// Executables that carry an application, and documents that carry files: .NET “single-file” bundles,
// Node.js SEA, Bun --compile, compiled AutoHotkey scripts (Ahk2Exe), WiX Burn installers (containers and manifest),
// Delphi forms and units (DFM, PACKAGEINFO), .NET resources (.resources) and PS2EXE scripts, files embedded in
// a OneNote document. Formats read according to the source code of each tool; nothing is executed, everything that is not
// read is stated.
import * as zlib from 'node:zlib';
import { inflateRawSync, gunzipSync, brotliDecompressSync } from 'node:zlib';
import { hex } from '../util/bin.ts';
import { parseXml, walkXml, type XNode } from '../util/xml.ts';
import { peVersion, type Pe } from './pe.ts';
import { plural } from '../util/cut.ts';

export interface PackedFile { path: string; size: number; method?: string; read: () => Buffer }
export interface Packed { kind: string; info: any; files: PackedFile[]; anomalies: string[] }
const MAX_LIST = 300;
const listOf = <T>(l: T[]) => (l.length > MAX_LIST ? { first: l.slice(0, MAX_LIST), not_shown: l.length - MAX_LIST } : l);
const printable = (s: string) => /^[^\x00-\x08\x0e-\x1f\x7f]*$/.test(s);
/** Safe extraction path: normalized separators, “..” and roots removed. */
const safe = (p: string) => p.replace(/\\/g, '/').split('/').filter((x) => x && x !== '.' && x !== '..').join('/') || 'unnamed';

// ───── .NET “single-file” (apphost + bundle) ─────
// Bundle signature (SHA-256 of “.net core bundle”), preceded by the header offset (0: launcher alone)
const NET_SIG = Buffer.from('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae', 'hex');
const NET_TYPES = ['unknown', 'assembly', 'native binary', 'deps.json', 'runtimeconfig.json', 'symbols'];
/** .NET string (BinaryWriter): length as a 7-bit encoded integer, then UTF-8. */
function netString(b: Buffer, p: number): [string, number] {
  let len = 0, shift = 0, q = p;
  for (;;) { if (q >= b.length || shift > 28) throw new Error('truncated .NET string'); const x = b[q++]; len |= (x & 0x7f) << shift; if (!(x & 0x80)) break; shift += 7; }
  if (len < 0 || q + len > b.length) throw new Error('.NET string outside the file');
  return [b.toString('utf8', q, q + len), q + len];
}
export function dotnetBundle(b: Buffer): Packed | null {
  const i = b.indexOf(NET_SIG);
  if (i < 8) return null;
  const hdr = Number(b.readBigInt64LE(i - 8));
  if (!(hdr > 0 && hdr + 12 < b.length)) return null;
  const anomalies: string[] = [], files: PackedFile[] = [];
  let p = hdr;
  const major = b.readUInt32LE(p), minor = b.readUInt32LE(p + 4), count = b.readInt32LE(p + 8);
  if (major < 1 || major > 64 || count < 0 || count > 500_000) return null;
  p += 12;
  let id: string; [id, p] = netString(b, p);
  let flags = 0n;
  if (major >= 2) { flags = b.readBigUInt64LE(p + 32); p += 40; }
  const entries: { off: number; size: number; csize: number; type: number; path: string }[] = [];
  for (let k = 0; k < count; k++) {
    if (p + 17 > b.length) { anomalies.push(`truncated manifest: ${plural(count - k, 'unread entry', 'unread entries')}`); break; }
    const off = Number(b.readBigInt64LE(p)), size = Number(b.readBigInt64LE(p + 8));
    p += 16;
    let csize = 0;
    if (major >= 6) { csize = Number(b.readBigInt64LE(p)); p += 8; }
    const type = b[p++];
    let path: string; [path, p] = netString(b, p);
    entries.push({ off, size, csize, type, path });
  }
  for (const e of entries) {
    const stored = e.csize || e.size;
    if (e.off < 0 || e.size < 0 || e.off + stored > b.length) { anomalies.push(`${e.path}: declared outside the file, not listed`); continue; }
    files.push({ path: `bundle/${safe(e.path)}`, size: e.size, method: e.csize ? 'deflate' : undefined, read: () => (e.csize ? inflateRawSync(b.subarray(e.off, e.off + e.csize), { maxOutputLength: Math.max(1, e.size) }) : b.subarray(e.off, e.off + e.size)) });
  }
  const json = (type: number): any => { const e = entries.find((x) => x.type === type), f = e && files.find((q) => q.path === `bundle/${safe(e.path)}`); if (!f) return null; try { return JSON.parse(f.read().toString('utf8').replace(/^\ufeff/, '')); } catch { anomalies.push(`unreadable ${NET_TYPES[type]}`); return null; } };
  const rc = json(4)?.runtimeOptions, deps = json(3), by: Record<string, number> = {};
  for (const e of entries) by[NET_TYPES[e.type] ?? `type ${e.type}`] = (by[NET_TYPES[e.type] ?? `type ${e.type}`] ?? 0) + 1;
  const fw = (l: any) => (Array.isArray(l) ? l : l ? [l] : []).map((x: any) => `${x.name} ${x.version}`);
  const libs: Record<string, number> = {};
  for (const v of Object.values<any>(deps?.libraries ?? {})) libs[v.type ?? '?'] = (libs[v.type ?? '?'] ?? 0) + 1;
  const info = {
    format: '.NET “single-file” application (apphost bundle)', bundle_version: `${major}.${minor}`, identifier: id, header: hex(hdr),
    files: entries.length, by_type: by, compressed: entries.filter((e) => e.csize).length, bytes: entries.reduce((t, e) => t + e.size, 0),
    ...(flags & 1n ? { compat_netcoreapp3: true } : {}),
    ...(rc ? { target_framework: rc.tfm, standalone: !!rc.includedFrameworks, ...(rc.includedFrameworks ? { included_runtime: fw(rc.includedFrameworks) } : { required_runtime: fw(rc.frameworks ?? rc.framework) }), ...(rc.configProperties ? { properties: Object.keys(rc.configProperties) } : {}) } : {}),
    ...(deps ? { deps_target: deps.runtimeTarget?.name, libraries: libs } : {}),
    list: listOf(entries.map((e) => ({ path: e.path, type: NET_TYPES[e.type] ?? e.type, size: e.size, ...(e.csize ? { compressed: e.csize } : {}) }))),
  };
  return { kind: '.NET single-file', info: { ...info, anomalies }, files, anomalies };
}

// ───── Node.js SEA (single executable application) ─────
const SEA_MAGIC = Buffer.from([0x20, 0xda, 0x43, 0x01]);
const SEA_FLAGS: [number, string][] = [[1, 'experimental warning disabled'], [2, 'V8 snapshot'], [4, 'code cache'], [8, 'resources'], [16, 'engine arguments'], [32, 'virtual file system'], [64, 'virtual file system archive']];
const SEA_FUSE = 'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2';
function trySea(b: Buffer, at: number, hs: number): Packed | null {
  const flags = b.readUInt32LE(at + 4);
  if (flags >= 1 << 12) return null;
  const ext = hs >= 9 ? b[at + 8] : undefined, fmt = hs >= 10 ? b[at + 9] : undefined;
  if ((ext !== undefined && ext > 2) || (fmt !== undefined && fmt > 1)) return null;
  let p = at + hs;
  const str = () => { if (p + 8 > b.length) throw new Error('end of data'); const n = Number(b.readBigUInt64LE(p)); if (n > b.length - p - 8) throw new Error('length'); const s = { off: p + 8, size: n }; p += 8 + n; return s; };
  try {
    const path = str();
    if (!path.size || path.size > 4096) return null;
    const codePath = b.toString('utf8', path.off, path.off + path.size);
    if (!printable(codePath)) return null;
    const code = str();
    if (!(flags & 2) && code.size && !printable(b.toString('latin1', code.off, Math.min(code.off + code.size, code.off + 512)))) return null;
    const cache = flags & 4 ? str() : undefined, assets: { key: string; off: number; size: number }[] = [], argv: string[] = [];
    if (flags & 8) { const n = Number(b.readBigUInt64LE(p)); p += 8; if (n > 1_000_000) return null; for (let k = 0; k < n; k++) { const key = str(), c = str(); assets.push({ key: b.toString('utf8', key.off, key.off + key.size), off: c.off, size: c.size }); } }
    if (flags & 16) { const n = Number(b.readBigUInt64LE(p)); p += 8; if (n > 10_000) return null; for (let k = 0; k < n; k++) { const s = str(); argv.push(b.toString('utf8', s.off, s.off + s.size)); } }
    const files: PackedFile[] = [];
    const base = codePath.split(/[\\/]/).pop() || 'principal.js';
    files.push({ path: flags & 2 ? 'sea/snapshot.blob' : `sea/${safe(base)}`, size: code.size, method: flags & 2 ? 'V8 snapshot' : undefined, read: () => b.subarray(code.off, code.off + code.size) });
    if (cache) files.push({ path: 'sea/code-cache.bin', size: cache.size, read: () => b.subarray(cache.off, cache.off + cache.size) });
    for (const a of assets) files.push({ path: `sea-resources/${safe(a.key)}`, size: a.size, read: () => b.subarray(a.off, a.off + a.size) });
    const fi = b.indexOf(SEA_FUSE), fuse = fi >= 0 ? b.toString('latin1', fi + SEA_FUSE.length, fi + SEA_FUSE.length + 2) : '';
    const info = {
      format: 'Node.js SEA executable (single executable application)', blob: hex(at), header_size: hs, fuse: fuse === ':1' ? 'flipped (the blob is used)' : fuse === ':0' ? 'not flipped (blob ignored at startup)' : 'absent',
      options: SEA_FLAGS.filter(([m]) => flags & m).map(([, n]) => n), ...(ext !== undefined ? { extra_arguments: ['none', 'NODE_OPTIONS (environment)', 'command line'][ext] } : {}), ...(fmt !== undefined ? { code_format: fmt ? 'ES module' : 'CommonJS' } : {}),
      main_file: codePath, code_size: code.size, ...(cache ? { code_cache: cache.size } : {}),
      ...(assets.length ? { resources: assets.map((a) => ({ key: a.key, size: a.size })) } : {}), ...(argv.length ? { engine_arguments: argv } : {}),
      ...(!(flags & 2) ? { code_start: b.toString('utf8', code.off, code.off + Math.min(code.size, 400)) } : {}),
    };
    return { kind: 'Node.js SEA', info: { ...info, anomalies: [] }, files, anomalies: [] };
  } catch { return null; }
}
export function nodeSea(b: Buffer): Packed | null {
  // Every SEA-capable Node executable carries the fuse: without it, four bytes equal to the magic number are not enough
  if (b.indexOf(SEA_FUSE) < 0) return null;
  for (let i = b.indexOf(SEA_MAGIC); i >= 0; i = b.indexOf(SEA_MAGIC, i + 4)) for (const hs of [10, 9, 8]) { const r = i + hs + 16 <= b.length ? trySea(b, i, hs) : null; if (r) return r; }
  return null;
}

// ───── Bun --compile (standalone module graph) ─────
// Layouts taken from the Bun source code (oven-sh/bun, all tags from 1.0.0 to 1.4.5). The trailer
// “---- Bun! ----” follows the Offsets structure: 24 bytes (u64 graph size, module table, entry module)
// up to 1.2.20, 32 bytes with the exec arguments (1.2.21) then the flags (1.3.3). The module records
// follow Zig's automatic layout (pointers first, bytes last), then the C one (1.4).
const BUN_TRAILER = Buffer.from('\n---- Bun! ----\n');
interface BunLayout { versions: string; from: number; to: number; off: 24 | 32; rec: number; nsp: number; enc?: number; ld: number; fmt?: number; side?: number; argv: boolean; flags: number }
const BUN_LAYOUTS: BunLayout[] = [
  { versions: '1.3.9 and later', from: 1_003_009, to: Infinity, off: 32, rec: 52, nsp: 6, enc: 48, ld: 49, fmt: 50, side: 51, argv: true, flags: 15 },
  { versions: '1.3.3 to 1.3.8', from: 1_003_003, to: 1_003_008, off: 32, rec: 36, nsp: 4, enc: 32, ld: 33, fmt: 34, side: 35, argv: true, flags: 4 },
  { versions: '1.2.21 to 1.3.2', from: 1_002_021, to: 1_003_002, off: 32, rec: 36, nsp: 4, enc: 32, ld: 33, fmt: 34, side: 35, argv: true, flags: 0 },
  { versions: '1.2.17 to 1.2.20', from: 1_002_017, to: 1_002_020, off: 24, rec: 36, nsp: 4, enc: 32, ld: 33, fmt: 34, side: 35, argv: false, flags: 0 },
  { versions: '1.1.30 to 1.2.16', from: 1_001_030, to: 1_002_016, off: 24, rec: 36, nsp: 4, enc: 32, ld: 33, fmt: 34, argv: false, flags: 0 },
  { versions: '1.1.22 to 1.1.29', from: 1_001_022, to: 1_001_029, off: 24, rec: 28, nsp: 3, enc: 24, ld: 25, argv: false, flags: 0 },
  { versions: '1.0.0 to 1.1.21', from: 1_000_000, to: 1_001_021, off: 24, rec: 28, nsp: 3, ld: 24, argv: false, flags: 0 },
];
// Loaders: jsonc is inserted at 7 from 1.2.5 on (toml moves from 7 to 8, etc.); bunsh at 13 from 1.0.24 (only 1.0.23
// put sqlite there); html (1.1.43), yaml (1.2.21), json5 (1.3.7), md (1.3.8), xml (1.4.0) are appended at the end.
const BUN_LOADERS = ['jsx', 'js', 'ts', 'tsx', 'css', 'file', 'json', 'jsonc', 'toml', 'wasm', 'napi', 'base64', 'dataurl', 'text', 'bunsh', 'sqlite', 'sqlite_embedded', 'html', 'yaml', 'json5', 'md', 'xml'];
const BUN_LOADERS_1_0 = ['jsx', 'js', 'ts', 'tsx', 'css', 'file', 'json', 'toml', 'wasm', 'napi', 'base64', 'dataurl', 'text'];
const bunLoaders = (v: number | undefined, recent: boolean) => (recent ? BUN_LOADERS : v !== undefined && v < 1_000_023 ? BUN_LOADERS_1_0 : v === 1_000_023 ? [...BUN_LOADERS_1_0, 'sqlite', 'sqlite_embedded'] : [...BUN_LOADERS_1_0, 'bunsh', 'sqlite', 'sqlite_embedded', 'html']);
/** Loader expected from the extension, to decide between two equally valid readings. */
const BUN_EXT: Record<string, string> = { js: 'js', mjs: 'js', cjs: 'js', jsx: 'jsx', ts: 'ts', mts: 'ts', cts: 'ts', tsx: 'tsx', css: 'css', json: 'json', jsonc: 'jsonc', toml: 'toml', wasm: 'wasm', node: 'napi', txt: 'text', html: 'html', htm: 'html', yaml: 'yaml', yml: 'yaml', json5: 'json5', md: 'md', xml: 'xml', sqlite: 'sqlite', db: 'sqlite', sh: 'bunsh' };
const BUN_FLAGS = ['no default .env', 'no bunfig', 'no tsconfig', 'no package.json', 'contiguous source', 'source hashes', 'bytecode of internal modules', 'bytecode string table', 'startup modules counted', 'module_info string table', 'bytecode compiled for another platform', 'pre-linked module graph', 'exec options', 'bytecode linked into one block', 'ahead-of-time compiled program'];
interface BunPtr { off: number; len: number }
interface BunMod { name: string; ptrs: BunPtr[]; enc?: number; loader: number; fmt?: number; side?: number }
interface BunRead { L: BunLayout; s: number; byteCount: number; modOff: number; modLen: number; entry: number; argv?: BunPtr; flags: number; mods: BunMod[] }
/** Reads the graph whose trailer is at `t` according to a layout; null if a field goes out of bounds. */
function bunRead(b: Buffer, t: number, L: BunLayout): BunRead | null {
  const o = t - L.off;
  if (o < 0) return null;
  const byteCount = Number(b.readBigUInt64LE(o));
  if (byteCount <= 0 || byteCount > o) return null;
  const s = o - byteCount, modOff = b.readUInt32LE(o + 8), modLen = b.readUInt32LE(o + 12), entry = b.readUInt32LE(o + 16);
  const argv = L.argv ? { off: b.readUInt32LE(o + 20), len: b.readUInt32LE(o + 24) } : undefined;
  const flags = L.flags ? b.readUInt32LE(o + 28) : 0;
  if (!modLen || modLen % L.rec || modOff + modLen > byteCount || (argv && argv.off + argv.len > byteCount) || flags >= 1 << L.flags) return null;
  const n = modLen / L.rec;
  if (entry >= n) return null;
  const mods: BunMod[] = [];
  for (let k = 0; k < n; k++) {
    const r = s + modOff + k * L.rec, ptrs: BunPtr[] = [];
    for (let j = 0; j < L.nsp; j++) { const p = { off: b.readUInt32LE(r + 8 * j), len: b.readUInt32LE(r + 8 * j + 4) }; if (p.off + p.len > byteCount) return null; ptrs.push(p); }
    if (!ptrs[0].len || ptrs[0].len > 4096) return null;
    const name = b.toString('utf8', s + ptrs[0].off, s + ptrs[0].off + ptrs[0].len);
    const m: BunMod = { name, ptrs, loader: b[r + L.ld], ...(L.enc !== undefined ? { enc: b[r + L.enc] } : {}), ...(L.fmt !== undefined ? { fmt: b[r + L.fmt] } : {}), ...(L.side !== undefined ? { side: b[r + L.side] } : {}) };
    if (!printable(name) || m.loader >= 32 || (m.enc ?? 0) > 2 || (m.fmt ?? 0) > 2 || (m.side ?? 0) > 1) return null;
    mods.push(m);
  }
  return { L, s, byteCount, modOff, modLen, entry, argv, flags, mods };
}
/** Number of modules whose extension agrees with the loader read (to decide between possible readings). */
function bunScore(mods: BunMod[], names: string[]): number {
  let sc = 0;
  for (const m of mods) { const e = BUN_EXT[m.name.match(/\.([a-z0-9]+)$/i)?.[1].toLowerCase() ?? '']; if (e && names[m.loader] === e) sc++; else if (m.loader >= names.length) sc -= 2; }
  return sc;
}
export function bunGraph(b: Buffer): Packed | null {
  const t0 = b.lastIndexOf(BUN_TRAILER);
  if (t0 < 24) return null;
  // Bun version carried by the executable (“Bun v1.2.3” banner), which sets the expected layout
  let ver: string | undefined;
  for (let q = b.indexOf('Bun v'); q >= 0 && !ver; q = b.indexOf('Bun v', q + 5)) ver = b.toString('latin1', q + 5, q + 24).match(/^(\d+\.\d+\.\d+)/)?.[1];
  const vn = ver ? ver.split('.').reduce((a, x) => a * 1000 + Number(x), 0) : undefined;
  const anomalies: string[] = [];
  for (let t = t0; t >= 24; t = b.lastIndexOf(BUN_TRAILER, t - 1)) {
    // All valid readings, the layout of the announced version first, then the best match
    const cands: { r: BunRead; names: string[]; score: number; expected: boolean; recent: boolean }[] = [];
    for (const L of BUN_LAYOUTS) {
      const r = bunRead(b, t, L);
      if (!r) continue;
      const expected = vn !== undefined && vn >= L.from && vn <= L.to;
      const recentFlags = L.from >= 1_002_005 ? [true] : L.to < 1_002_005 ? [false] : vn !== undefined ? [vn >= 1_002_005] : [true, false];
      for (const recent of recentFlags) { const names = bunLoaders(vn, recent); cands.push({ r, names, score: bunScore(r.mods, names), expected, recent }); }
    }
    if (!cands.length) continue;
    cands.sort((x, y) => Number(y.expected) - Number(x.expected) || y.score - x.score);
    const { r, names } = cands[0];
    // Without a version, layouts that differ only by a field left at zero read the same: all are named
    const label = vn !== undefined ? r.L.versions : [...new Set(cands.filter((c) => c.score === cands[0].score && c.r.L.rec === r.L.rec && c.r.L.off === r.L.off).map((c) => c.r.L.versions))].join(' or ');
    if (vn !== undefined && !cands[0].expected) anomalies.push(`the layout expected for Bun ${ver} does not fit: reading kept, that of Bun ${r.L.versions}`);
    if (vn === undefined && cands.length > 1) anomalies.push(`Bun version not found in the executable: layout chosen from the agreement between extensions and loaders (Bun ${label}${r.L.from <= 1_002_005 && r.L.to >= 1_002_005 ? `, loaders ${cands[0].recent ? 'of 1.2.5 and later' : 'before 1.2.5'}` : ''})`);
    return bunPacked(b, r, names, ver, label, anomalies);
  }
  return null;
}
function bunPacked(b: Buffer, r: BunRead, names: string[], ver: string | undefined, label: string, anomalies: string[]): Packed {
  const { s, byteCount, mods, flags, L } = r, end = s + byteCount, n = mods.length;
  const at = (x: BunPtr) => s + x.off, slice = (x: BunPtr) => b.subarray(at(x), at(x) + x.len);
  const str = (x: BunPtr) => b.toString('utf8', at(x), at(x) + x.len).replace(/(?<!\0)\0+$/, '');
  const rel = (name: string) => safe(name.replace(/^([A-Za-z]:)?[\\/](~BUN|\$bunfs)[\\/](root[\\/])?/, ''));
  const files: PackedFile[] = [], extra: Record<string, unknown> = {};
  // Tables that follow the module table, in the order of the flags (Bun 1.4.1 and later)
  let linked: BunPtr | undefined;
  if (flags >> 5) {
    let q = s + r.modOff + r.modLen;
    const u32 = () => { if (q + 4 > end) throw new Error('end of data'); const v = b.readUInt32LE(q); q += 4; return v; };
    const ptr = (): BunPtr => { const p = { off: u32(), len: u32() }; if (p.off + p.len > byteCount) throw new Error('outside the graph'); return p; };
    const blob = (path: string, p: BunPtr, method: string) => { if (p.len) files.push({ path, size: p.len, method, read: () => slice(p) }); };
    try {
      if (flags & 32) { if (q + 4 * n > end) throw new Error('end of data'); let h = 0; for (let k = 0; k < n; k++) if (b.readUInt32LE(q + 4 * k)) h++; q += 4 * n; extra.source_hashes = h; }
      const builtins: { id: number; p: BunPtr }[] = [];
      if (flags & 64) { const c = u32(); if (c > 100_000) throw new Error('count'); for (let k = 0; k < c; k++) { const id = u32(); builtins.push({ id, p: ptr() }); } extra.internal_module_bytecode = { modules: c, bytes: builtins.reduce((a, x) => a + x.p.len, 0) }; }
      if (flags & 128) { const p = ptr(); extra.bytecode_string_table = p.len; blob('bun-graph/bytecode-string-table.bin', p, 'JavaScriptCore string table'); }
      if (flags & 256) extra.startup_modules = u32();
      if (flags & 512) { const p = ptr(); extra.module_info_string_table = p.len; blob('bun-graph/module-info-string-table.bin', p, 'module_info string table'); }
      if (flags & 2048) { const p = ptr(), c = u32(); if (c > n || q + 4 * c > end) throw new Error('pre-linked graph'); q += 4 * c; extra.prelinked_graph = { bytes: p.len, modules: c }; blob('bun-graph/prelinked-graph.bin', p, 'pre-linked module graph (JSC)'); }
      if (flags & 4096) { const f = u32(), v = u32(); const scale = new Float32Array(new Uint32Array([v]).buffer)[0]; extra.exec_options = f & 2 && Number.isFinite(scale) && scale >= 1 ? { jit_policy: scale } : 'default'; }
      if (flags & 8192) { const p = ptr(), ends = Array.from({ length: 6 }, u32); if (ends[5] === p.len) linked = p; extra.linked_bytecode = { bytes: p.len, region_ends: ends }; blob('bun-graph/linked-bytecode.bin', p, 'bytecode of all modules (JSC, linked)'); }
      if (flags & 16384) anomalies.push('ahead-of-time compiled program: record present, not decoded');
      // Bytecode of internal modules: separate, unless it points into the linked block (then it runs to the end of the block)
      for (const x of builtins) if (!linked) blob(`bun-internal/${x.id}.jsc`, x.p, 'JavaScriptCore bytecode of a Bun internal module');
    } catch (e: any) { anomalies.push(`tables following the modules unreadable (${e.message}): not read`); }
  }
  for (const m of mods) {
    const base = `bun/${rel(m.name)}`, [, contents, sourcemap, bytecode, moduleInfo] = m.ptrs, utf16 = m.enc === 2;
    // UTF-16 (Bun 1.4.1 and later, non-ASCII sources): returned as UTF-8, as Bun does for a file read
    const text16 = () => b.toString('utf16le', at(contents), at(contents) + (contents.len & ~1));
    files.push({ path: base, size: utf16 ? Buffer.byteLength(text16(), 'utf8') : contents.len, method: utf16 ? 'UTF-16 → UTF-8' : undefined, read: () => (utf16 ? Buffer.from(text16(), 'utf8') : slice(contents)) });
    if (sourcemap.len) files.push({ path: `${base}.bun-sourcemap`, size: sourcemap.len, method: 'source map serialized by Bun', read: () => slice(sourcemap) });
    if (bytecode?.len) files.push({ path: `${base}.jsc`, size: bytecode.len, method: linked ? 'JavaScriptCore bytecode (entry of the linked block)' : 'JavaScriptCore bytecode', read: () => slice(bytecode) });
    if (moduleInfo?.len) files.push({ path: `${base}.module-info`, size: moduleInfo.len, method: 'module_info (parsed imports and exports)', read: () => slice(moduleInfo) });
  }
  const loaderName = (m: BunMod) => names[m.loader] ?? `unknown (${m.loader})`;
  const unknownLoaders = mods.filter((m) => m.loader >= names.length).length;
  if (unknownLoaders) anomalies.push(`${plural(unknownLoaders, 'module')} with a loader unknown to this version`);
  const byLoader: Record<string, number> = {};
  for (const m of mods) byLoader[loaderName(m)] = (byLoader[loaderName(m)] ?? 0) + 1;
  const info = {
    format: 'Bun --compile executable', ...(ver ? { bun_version: ver } : {}), layout: `Bun ${label} (${L.rec}-byte records)`, graph: hex(s), bytes: byteCount,
    entry_point: mods[r.entry].name, modules: n, by_loader: byLoader,
    ...(r.argv?.len ? { arguments: str(r.argv) } : {}),
    ...(flags ? { options: BUN_FLAGS.filter((_, k) => flags & (1 << k)) } : {}), ...extra,
    ...(mods.some((m) => m.ptrs[3]?.len) ? { modules_with_bytecode: mods.filter((m) => m.ptrs[3]?.len).length } : {}),
    ...(mods.some((m) => m.ptrs[2].len) ? { modules_with_source_map: mods.filter((m) => m.ptrs[2].len).length } : {}),
    list: listOf(mods.map((m) => {
      const origin = m.ptrs[5]?.len ? str(m.ptrs[5]) : '';
      return { name: m.name, loader: loaderName(m), size: m.ptrs[1].len, ...(m.enc === 2 ? { encoding: 'UTF-16' } : m.enc === 0 ? { encoding: 'binary' } : {}), ...(m.fmt ? { format: m.fmt === 1 ? 'ESM' : 'CommonJS' } : {}), ...(m.side ? { side: 'client' } : {}), ...(m.ptrs[2].len ? { source_map: m.ptrs[2].len } : {}), ...(m.ptrs[3]?.len ? { bytecode: m.ptrs[3].len } : {}), ...(m.ptrs[4]?.len ? { module_info: m.ptrs[4].len } : {}), ...(origin && origin !== m.name ? { bytecode_origin: origin } : {}) };
    })),
  };
  return { kind: 'Bun', info: { ...info, anomalies }, files, anomalies };
}

/** Node.js version of an executable (address of the version headers, present in every official Node binary). */
function nodeVersionOf(b: Buffer): string | undefined {
  for (let i = b.indexOf('-headers.tar.gz'), k = 0; i >= 0 && k < 8; i = b.indexOf('-headers.tar.gz', i + 1), k++) {
    const v = b.toString('latin1', Math.max(0, i - 24), i).match(/node-v(\d+\.\d+\.\d+)$/)?.[1];
    if (v) return v;
  }
  return undefined;
}

// ───── pkg (vercel/pkg, yao-pkg): Node.js and virtual file system (“snapshot”) ─────
// The executable is a modified Node followed by the payload (files one after another) then the prelude: JavaScript that always
// starts with the same line and ends with the values of the file system, one per line: VIRTUAL_FILESYSTEM,
// DEFAULT_ENTRYPOINT, then SYMLINKS (pkg 5.0), DICT and DOCOMPRESS (5.2). File positions are relative to the
// start of the payload, which ends where the prelude begins.
const PKG_PRELUDE = Buffer.from('(function(process, require, console, EXECPATH_FD, PAYLOAD_POSITION, PAYLOAD_SIZE) {');
const PKG_COMP = ['none', 'gzip', 'Brotli', 'Zstd'];
const pkgUnpack = (d: Buffer, comp: number): Buffer => {
  if (comp === 1) return gunzipSync(d);
  if (comp === 2) return brotliDecompressSync(d);
  if (comp === 3) { const z = (zlib as any).zstdDecompressSync; if (!z) throw new Error('Zstd unavailable in this Node.js (22.15 or newer required)'); return z(d); }
  return d;
};
/** Header of a V8 code cache: magic number 0xC0DE…, then version hash, and length of the original source. */
function v8Cache(d: Buffer): { source: number; module: boolean } | null {
  if (d.length < 24 || d.readUInt32LE(0) >>> 16 !== 0xc0de) return null;
  const h = d.readUInt32LE(8);
  return { source: h & 0x7fffffff, module: !!(h >>> 31) };
}
export function pkgVfs(b: Buffer): Packed | null {
  const p0 = b.lastIndexOf(PKG_PRELUDE);
  if (p0 < 0) return null;
  // The prelude is text without a null byte; it ends with “\n})” (a signature may follow)
  let z = b.indexOf(0, p0);
  if (z < 0) z = b.length;
  const text = b.toString('utf8', p0, z), stop = text.lastIndexOf('\n})');
  if (stop < 0) return null;
  const prelude = text.slice(0, stop + 3), preludeBytes = Buffer.byteLength(prelude);
  const argNames = prelude.match(/return \(function \(([A-Z_, ]+)\)/)?.[1].split(',').map((x, k, a) => { if (k > 0) x = x.trimStart(); return k < a.length - 1 ? x.trimEnd() : x; }) ?? []; // what split(/\s*,\s*/) gives
  const vi = argNames.indexOf('VIRTUAL_FILESYSTEM');
  if (vi < 0) return null;
  const tail = argNames.slice(vi), lines = prelude.slice(0, stop).split('\n');
  let li = lines.length - 1;
  if (lines[li] !== ');') return null;
  const vals: string[] = [];
  for (let k = tail.length - 1; k >= 0; k--) {
    li--;
    if (li < 0) return null;
    vals.unshift(lines[li]);
    if (k > 0) { li--; if (lines[li] !== ',') return null; }
  }
  let parsed: any[];
  try { parsed = vals.map((v) => JSON.parse(v)); } catch { return null; }
  const val = (n: string) => (tail.includes(n) ? parsed[tail.indexOf(n)] : undefined);
  const vfs = val('VIRTUAL_FILESYSTEM'), entry = val('DEFAULT_ENTRYPOINT'), links: Record<string, string> = val('SYMLINKS') ?? {}, dict: Record<string, string> = val('DICT') ?? {}, comp = Number(val('DOCOMPRESS') ?? 0);
  if (!vfs || typeof vfs !== 'object') return null;
  const rev: Record<string, string> = {};
  for (const [k, v] of Object.entries(dict)) rev[v] = k;
  const anomalies: string[] = [];
  let unknownParts = 0;
  const decode = (key: string) => (comp ? key.split('/').map((x) => { const r = rev[x]; if (r === undefined) unknownParts++; return r ?? x; }).join('/') : key).replace(/\\/g, '/');
  // End of the payload = start of the prelude; its size = end of the last file
  let payloadSize = 0;
  const recs: { path: string; stores: Record<number, [number, number]> }[] = [];
  for (const [key, st] of Object.entries<any>(vfs)) {
    const stores: Record<number, [number, number]> = {};
    for (const s of [0, 1, 2, 3]) { const x = st?.[s]; if (Array.isArray(x) && x.length === 2 && Number.isSafeInteger(x[0]) && Number.isSafeInteger(x[1]) && x[0] >= 0 && x[1] >= 0) { stores[s] = [x[0], x[1]]; payloadSize = Math.max(payloadSize, x[0] + x[1]); } }
    recs.push({ path: decode(key), stores });
  }
  if (unknownParts) anomalies.push(`${plural(unknownParts, 'path element')} missing from the dictionary: left encoded`);
  const pos = p0 - payloadSize;
  if (pos < 0) return null;
  // The positions injected into the modified Node (space-padded numbers) confirm the computation
  const confirmed = b.indexOf(String(pos).padEnd(22, ' ')) >= 0 && b.indexOf(String(payloadSize).padEnd(18, ' ')) >= 0;
  if (!confirmed) anomalies.push('payload positions computed from the prelude, without confirmation by the injected values');
  const stripe = (x: [number, number]) => b.subarray(pos + x[0], pos + x[0] + x[1]);
  const rel = (p: string) => safe(p.replace(/^([A-Za-z]:)?\/snapshot\//, ''));
  const files: PackedFile[] = [{ path: 'pkg/prelude.js', size: preludeBytes, method: 'pkg bootstrap and file system index', read: () => b.subarray(p0, p0 + preludeBytes) }];
  let sources = 0, blobs = 0, assets = 0, dirs = 0;
  const listed: any[] = [];
  // Entry with a lazy size: compressed content is decompressed only when its size or its bytes are requested
  // (open and triage only need the number of files); a failed decompression is stated when reading
  const lazy = (x: [number, number], path: string, method: string | undefined): PackedFile => {
    let size: number | undefined;
    const read = () => { const d = pkgUnpack(stripe(x), comp); size = d.length; return d; };
    return { path, method, read, get size() { if (size === undefined) { if (!comp) size = x[1]; else try { size = read().length; } catch { size = x[1]; } } return size; } };
  };
  for (const r of recs) {
    const c = r.stores[1], bc = r.stores[0];
    if (r.stores[2]) dirs++;
    if (!c && !bc) continue;
    const isCode = /\.(c|m)?js$|\.json$/i.test(r.path);
    const item: any = { path: r.path };
    if (c) {
      if (isCode) sources++; else assets++;
      const f = lazy(c, `pkg/${rel(r.path)}`, comp ? PKG_COMP[comp] : undefined);
      files.push(f);
      if (listed.length < MAX_LIST) { try { item.size = f.read().length; } catch (e: any) { anomalies.push(`${r.path}: decompression failed (${e.message})`); } }
    }
    if (bc) {
      if (!c) blobs++;
      const f = lazy(bc, `pkg/${rel(r.path)}.jsc`, 'V8 bytecode (code cache; source missing)');
      files.push(f);
      if (listed.length < MAX_LIST) { try { const d = f.read(); item.bytecode = d.length; const h = v8Cache(d); if (h) item.original_source = `${plural(h.source, 'character')}${h.module ? ' (ES module)' : ''}`; } catch (e: any) { anomalies.push(`${r.path} (bytecode): decompression failed (${e.message})`); } }
    }
    listed.push(item);
  }
  const node = nodeVersionOf(b);
  const info = {
    format: 'pkg executable (Node.js and virtual file system)',
    generation: argNames.includes('REQUIRE_SHARED') ? 'yao-pkg (recent versions)' : tail.includes('DICT') ? 'pkg 5.2 and later, or yao-pkg' : tail.includes('SYMLINKS') ? 'pkg 5.0 to 5.1' : 'pkg 4.x',
    ...(node ? { node } : {}), entry_point: typeof entry === 'string' ? entry.replace(/\\/g, '/') : entry, compression: PKG_COMP[comp] ?? comp,
    payload: { position: hex(pos), bytes: payloadSize, confirmed: confirmed }, prelude: { position: hex(p0), bytes: preludeBytes },
    entries: recs.length, sources, bytecode_only: blobs, other_files: assets, folders: dirs, ...(Object.keys(links).length ? { symlinks: Object.fromEntries(Object.entries(links).map(([k, v]) => [decode(k), decode(String(v))])) } : {}),
    list: listOf(listed),
  };
  return { kind: 'pkg', info: { ...info, anomalies }, files, anomalies };
}

// ───── nexe: Node.js, launcher code and resources ─────
// Trailer: “<nexe~~sentinel>”, size of the launcher code and size of the resources (two doubles). nexe 3 puts the resource
// index in the code (process.__nexe = {"resources": …}); nexe 4 stores the files in a ZIP archive.
const NEXE_SENTINEL = Buffer.from('<nexe~~sentinel>');
export function nexeBundle(b: Buffer, openZip?: (d: Buffer) => { path: string; size: number; read: () => Buffer }[]): Packed | null {
  const f = b.lastIndexOf(NEXE_SENTINEL);
  if (f < 0 || f + 32 > b.length) return null;
  const codeSize = b.readDoubleLE(f + 16), resSize = b.readDoubleLE(f + 24);
  if (!(Number.isSafeInteger(codeSize) && Number.isSafeInteger(resSize) && codeSize > 0 && resSize >= 0 && codeSize + resSize <= f)) return null;
  const codeStart = f - resSize - codeSize, resStart = codeStart + codeSize;
  const code = b.subarray(codeStart, resStart), text = code.toString('utf8'), anomalies: string[] = [];
  const files: PackedFile[] = [{ path: 'nexe/launcher.js', size: code.length, method: 'launcher code (nexe shims and program)', read: () => code }];
  const listed: { path: string; size: number }[] = [];
  let gen: string;
  if (resSize >= 4 && b.readUInt32LE(resStart) === 0x04034b50) {
    gen = 'nexe 4 and later (files in a ZIP archive)';
    const zb = b.subarray(resStart, resStart + resSize);
    let ok = false;
    if (openZip) try { for (const e of openZip(zb)) { files.push({ path: `nexe/${safe(e.path.replace(/^\/?snapshot\//, ''))}`, size: e.size, read: e.read }); listed.push({ path: e.path, size: e.size }); } ok = true; } catch (e: any) { anomalies.push(`unreadable ZIP archive of the files (${e.message}): returned as one block`); }
    if (!ok) files.push({ path: 'nexe/files.zip', size: resSize, read: () => zb });
  } else {
    gen = 'nexe 3 (resources after the code)';
    const m = text.match(/process\.__nexe\s*=\s*(\{[^\n]*?\});?\s*\n/);
    let res: Record<string, unknown> = {};
    if (m) { try { res = JSON.parse(m[1]).resources ?? {}; } catch { anomalies.push('unreadable resource index'); } }
    for (const [p, v] of Object.entries(res)) {
      const [st, len] = Array.isArray(v) ? v.map(Number) : [NaN, NaN];
      if (!(st >= 0 && len >= 0 && st + len <= resSize)) { anomalies.push(`${p}: outside the resources, not listed`); continue; }
      files.push({ path: `nexe/${safe(p)}`, size: len, read: () => b.subarray(resStart + st, resStart + st + len) });
      listed.push({ path: p, size: len });
    }
    if (!m && resSize) { anomalies.push('resource index not found in the launcher code: resources returned as one block'); files.push({ path: 'nexe/resources.bin', size: resSize, read: () => b.subarray(resStart, resStart + resSize) }); }
  }
  const entry = text.match(/path\.resolve\(path\.dirname\(process\.execPath\),\s*("(?:[^"\\]|\\.)*")\)/)?.[1], node = nodeVersionOf(b);
  const info = {
    format: 'nexe executable (Node.js and resources)', generation: gen, ...(node ? { node } : {}), ...(entry ? { entry_point: JSON.parse(entry) } : {}),
    launch_code: { position: hex(codeStart), bytes: codeSize }, resources: { position: hex(resStart), bytes: resSize, files: listed.length },
    list: listOf(listed),
  };
  return { kind: 'nexe', info: { ...info, anomalies }, files, anomalies };
}

// ───── PE resources (helpers) ─────
const res = (b: Buffer, r: { off: number; size: number }) => (r.off >= 0 && r.off + r.size <= b.length ? b.subarray(r.off, r.off + r.size) : null);
const rcdata = (pe: Pe) => pe.resources.filter((r) => r.type === 'RCDATA');

// ───── Compiled AutoHotkey (Ahk2Exe) ─────
const AHK_CALLS = ['Run', 'RunWait', 'UrlDownloadToFile', 'Download', 'FileInstall', 'RegWrite', 'RegDelete', 'DllCall', 'ComObjCreate', 'ComObject', 'Send', 'SendInput', 'FileDelete', 'FileAppend', 'FileCopy', 'Process', 'ProcessClose', 'Shutdown', 'WinHttpRequest', 'Clipboard', 'A_Clipboard'];
export function ahkScript(b: Buffer, pe: Pe): Packed | null {
  const rd = rcdata(pe), named = rd.find((r) => r.name === '>AUTOHOTKEY SCRIPT<' || r.name === '>AHK WITH ICON<');
  const cand = named ?? rd.find((r) => r.name === '#1' && /^(\ufeff)?; <COMPILER: v/.test(res(b, r)?.toString('utf8', 0, 64) ?? ''));
  const d = cand && res(b, cand);
  if (!cand || !d) return null;
  const text = d.toString('utf8').replace(/^\ufeff/, ''), compiler = text.match(/^; <COMPILER: v([\d.]+)>/)?.[1];
  // Generation: the script's #Requires directive, otherwise the version of the base executable (the AutoHotkey that carries the script)
  const req = text.match(/^(?:(?=.)\s)*#Requires\s+AutoHotkey\s+v?(\d+(?:\.\d+)*)/im)?.[1], ver = peVersion(b, pe), base = /^AutoHotkey/i.test(ver.FileDescription ?? ver.ProductName ?? '') ? (ver.FileVersion ?? ver.ProductVersion) : undefined;
  const files: PackedFile[] = [{ path: 'script.ahk', size: d.length, read: () => d }];
  const others = rd.filter((r) => r !== cand && !/^#\d+$/.test(r.name));
  for (const r of others) { const x = res(b, r); if (x) files.push({ path: `files/${safe(r.name)}`, size: x.length, method: 'FileInstall or AddResource', read: () => x }); }
  const calls = Object.fromEntries(AHK_CALLS.map((k) => [k, (text.match(new RegExp(`(^|[\\s,(])${k}\\b`, 'gm')) ?? []).length]).filter(([, n]) => n));
  const urls = [...new Set(text.match(/https?:\/\/[^\s"'`<>)]+/g) ?? [])];
  const info = {
    format: 'compiled AutoHotkey script (Ahk2Exe)', resource: cand.name, ...(compiler ? { compiler: `Ahk2Exe run under AutoHotkey v${compiler}` } : {}),
    // Without a directive or a recognized base: the command syntax “Name, arg, …” only exists in v1 (a hint, stated as such)
    generation: req ? `AutoHotkey v${req} (#Requires directive)` : base ? `AutoHotkey v${base.split('.')[0]} (version of the base executable, ${base})` : (text.match(/^(?:(?=.)\s)*[A-Z][A-Za-z]+,\s*\S/gm)?.length ?? 0) >= 3 ? 'probably AutoHotkey v1 (“Name, arguments” command syntax)' : 'unknown', ...(base ? { base } : {}),
    lines: text.split(/\r?\n/).length, directives: [...new Set(text.match(/^(?:(?=.)\s)*#\w+/gm)?.map((x) => x.trim()) ?? [])], notable_commands: calls, ...(urls.length ? { addresses: urls } : {}),
    attached_files: others.map((r) => ({ name: r.name, size: r.size })), script_start: text.slice(0, 400),
  };
  return { kind: 'AutoHotkey', info: { ...info, anomalies: [] }, files, anomalies: [] };
}

// ───── WiX Burn installer ─────
const BURN_MAGIC = 0x00f14300;
/**
 * .wixburn header (wix/src/burn/engine/section.cpp): UX container right after the engine, attached containers
 *  after the signed engine; manifest “0” of the UX container read by openCab.
 */
export function burnBundle(b: Buffer, pe: Pe, openCab?: (d: Buffer) => { path: string; size?: number; read: () => Buffer }[] | null): Packed | null {
  const sec = pe.sections.find((s) => s.name === '.wixburn');
  if (!sec || sec.raw + 48 > b.length) return null;
  const d = b.subarray(sec.raw, sec.raw + sec.rsize);
  if (d.length < 48 || d.readUInt32LE(0) !== BURN_MAGIC) return null;
  const anomalies: string[] = [], version = d.readUInt32LE(4), guid = d.toString('hex', 8, 24), stub = d.readUInt32LE(24), sigOff = d.readUInt32LE(32), sigSize = d.readUInt32LE(36), fmt = d.readUInt32LE(40), n = d.readUInt32LE(44);
  if (n > (d.length - 48) / 4) { anomalies.push(`${n} containers declared for a section of ${plural(d.length, 'byte')}`); return null; }
  const sizes = Array.from({ length: n }, (_, k) => d.readUInt32LE(48 + 4 * k)), engine = sigOff ? sigOff + sigSize : stub + (sizes[0] ?? 0);
  const containers = sizes.map((size, k) => { let off = k === 0 ? stub : engine; for (let j = 1; j < k; j++) off += sizes[j]; return { index: k, off, size, present: off + size <= b.length }; });
  const files: PackedFile[] = [], opened = new Set<number>();
  for (const c of containers) if (!c.present) anomalies.push(`container ${c.index} missing from this file: engine alone (copy from the package cache, or detached container supplied separately)`);
  const g = (h: string) => `${h.slice(6, 8)}${h.slice(4, 6)}${h.slice(2, 4)}${h.slice(0, 2)}-${h.slice(10, 12)}${h.slice(8, 10)}-${h.slice(14, 16)}${h.slice(12, 14)}-${h.slice(16, 20)}-${h.slice(20)}`.toUpperCase();
  const info: any = { format: 'WiX Burn installer (bundle)', section_version: version, bundle: `{${g(guid)}}`, engine: { stub_size: stub, size: engine, original_signature: sigOff ? { offset: hex(sigOff), size: sigSize } : 'none' }, containers: containers.map((c) => ({ index: c.index, role: c.index === 0 ? 'interface (UX) and manifest' : 'attached packages', offset: hex(c.off), size: c.size, present: c.present })) };
  // Manifest: file “0” of the UX container
  const ux = containers[0];
  if (ux?.present && openCab) {
    try {
      const ents = openCab(b.subarray(ux.off, ux.off + ux.size)), m = ents?.find((e) => e.path === '0');
      if (m) {
        const md = m.read();
        files.push({ path: 'burn-manifest.xml', size: md.length, read: () => md });
        Object.assign(info, burnManifest(md));
        // Content of the containers under their real names: SourcePath (name in the cabinet) → FilePath (installed name)
        const names = new Map<string, string>();
        try { for (const n of walkXml(parseXml(md.toString('utf8').replace(/^\ufeff/, '')))) if (n.name === 'Payload' && n.attrs.SourcePath) names.set(n.attrs.SourcePath, n.attrs.FilePath ?? n.attrs.SourcePath); } catch { /* manifest already reported */ }
        let unnamed = 0;
        for (const c of containers) {
          if (!c.present) continue;
          let ents: { path: string; size?: number; read: () => Buffer }[] | null = null;
          try { ents = openCab(b.subarray(c.off, c.off + c.size)); } catch (e: any) { anomalies.push(`container ${c.index} unreadable: ${e.message}`); continue; }
          if (ents) opened.add(c.index);
          for (const e of ents ?? []) {
            if (c.index === 0 && e.path === '0') continue;
            const real = names.get(e.path);
            if (!real) unnamed++;
            let cache: Buffer | undefined;
            const read = () => (cache ??= e.read());
            files.push({ path: `${c.index === 0 ? 'interface' : 'payloads'}/${safe(real ?? e.path)}`, size: e.size ?? read().length, method: real ? `cabinet ${c.index}: ${e.path}` : `cabinet ${c.index}`, read });
          }
        }
        if (unnamed) anomalies.push(`${plural(unnamed, 'container file')} missing from the manifest: kept under their cabinet name`);
      } else anomalies.push('manifest “0” missing from the UX container');
    } catch (e: any) { anomalies.push(`unreadable UX container: ${e.message}`); }
  }
  // Raw container only when its content has not been enumerated (no duplicate file)
  for (const c of containers) if (c.present && !opened.has(c.index)) files.unshift({ path: c.index === 0 ? 'containers/0-ux.cab' : `containers/${c.index}.cab`, size: c.size, method: fmt === 1 ? 'cabinet' : `format ${fmt}`, read: () => b.subarray(c.off, c.off + c.size) });
  return { kind: 'WiX Burn', info: { ...info, anomalies }, files, anomalies };
}
/**
 * Burn manifest: registration (name, version, publisher), package chain (type, identifier, arguments, conditions),
 *  payloads (path, size, hash, container, download URL).
 */
export function burnManifest(x: Buffer): any {
  const root = parseXml(x.toString('utf8').replace(/^\ufeff/, '')), all = [...walkXml(root)], a = (n: XNode | undefined, k: string) => n?.attrs[k];
  const reg = all.find((n) => n.name === 'Registration'), arp = all.find((n) => n.name === 'Arp');
  const pk = all.filter((n) => /^(Msi|Exe|Msu|Msp|Bundle)Package$/.test(n.name));
  const pay = all.filter((n) => n.name === 'Payload');
  return {
    registration: reg ? { id: a(reg, 'Id') ?? a(reg, 'Code'), version: a(reg, 'Version'), executable: a(reg, 'ExecutableName'), by_machine: a(reg, 'PerMachine'), ...(arp ? { name: a(arp, 'DisplayName'), publisher: a(arp, 'Publisher'), help: a(arp, 'HelpLink'), update: a(arp, 'UpdateLink') } : {}) } : null,
    packages: pk.map((p) => ({ type: p.name.replace(/Package$/, ''), id: a(p, 'Id'), ...(a(p, 'Version') ? { version: a(p, 'Version') } : {}), ...(a(p, 'ProductCode') ? { product: a(p, 'ProductCode') } : {}), ...(a(p, 'InstallArguments') ? { arguments: a(p, 'InstallArguments') } : {}), ...(a(p, 'UninstallArguments') ? { uninstall_arguments: a(p, 'UninstallArguments') } : {}), ...(a(p, 'DetectCondition') ? { detection: a(p, 'DetectCondition') } : {}), ...(a(p, 'InstallCondition') ? { condition: a(p, 'InstallCondition') } : {}), vital: a(p, 'Vital'), permanent: a(p, 'Permanent') })),
    payloads: listOf(pay.map((p) => ({ id: a(p, 'Id'), file: a(p, 'FilePath'), size: Number(a(p, 'FileSize') ?? 0), hash: a(p, 'Hash') ?? a(p, 'CertificateRootThumbprint'), container: a(p, 'Container'), packaging: a(p, 'Packaging'), ...(a(p, 'DownloadUrl') ? { download_url: a(p, 'DownloadUrl') } : {}) }))),
    variables: all.filter((n) => n.name === 'Variable').length,
  };
}

// ───── Delphi: DFM forms (TPF0) and units (PACKAGEINFO) ─────
/** Binary Delphi form (TPF0) → text, like ObjectBinaryToText; event handlers collected. */
export function dfmText(d: Buffer): { text: string; components: number; events: { component: string; event: string; method: string }[] } {
  let p = 4;
  const out: string[] = [], events: { component: string; event: string; method: string }[] = [];
  let components = 0;
  const u8 = () => { if (p >= d.length) throw new Error('truncated DFM'); return d[p++]; };
  const short = () => { const n = u8(); if (p + n > d.length) throw new Error('truncated DFM'); const s = d.toString('latin1', p, p + n); p += n; return s; };
  const quote = (s: string) => { if (!s) return "''"; let r = '', inq = false; for (const ch of s) { const c = ch.codePointAt(0)!; if (c >= 32 && c !== 39 && c < 127) { if (!inq) { r += "'"; inq = true; } r += ch; } else if (c === 39) { if (!inq) { r += "'"; inq = true; } r += "''"; } else { if (inq) { r += "'"; inq = false; } r += `#${c}`; } } return inq ? r + "'" : r; };
  const value = (ind: string, comp: string, prop: string): string => {
    const t = u8();
    switch (t) {
      case 0: return '';
      case 1: { const l: string[] = []; while (d[p] !== 0) l.push(value(ind + '  ', comp, prop)); p++; return `(\n${l.map((x) => `${ind}  ${x}`).join('\n')})`; }
      case 2: return String(d.readInt8(p++));
      case 3: { const v = d.readInt16LE(p); p += 2; return String(v); }
      case 4: { const v = d.readInt32LE(p); p += 4; return String(v); }
      case 5: { const m = d.readBigUInt64LE(p), e = d.readUInt16LE(p + 8); p += 10; const sign = e & 0x8000 ? -1 : 1, ex = (e & 0x7fff) - 16383; return String(sign * Number(m) * 2 ** (ex - 63)); }
      case 6: return quote(short());
      case 7: { const s = short(); if (/^On[A-Z]/.test(prop)) events.push({ component: comp, event: prop, method: s }); return s; }
      case 8: return 'False';
      case 9: return 'True';
      case 10: { const n = d.readUInt32LE(p); p += 4; const h = d.toString('hex', p, p + n).toUpperCase(); p += n; return `{\n${(h.match(/.{1,64}/g) ?? ['']).map((x) => `${ind}  ${x}`).join('\n')}}`; }
      case 11: { const l: string[] = []; for (let s = short(); s; s = short()) l.push(s); return `[${l.join(', ')}]`; }
      case 12: { const n = d.readUInt32LE(p); p += 4; const s = d.toString('latin1', p, p + n); p += n; return quote(s); }
      case 13: return 'nil';
      case 14: { const items: string[] = []; while (d[p] !== 0) { let idx = ''; if (d[p] >= 2 && d[p] <= 4) idx = ` [${value(ind, comp, prop)}]`; if (d[p] === 1) p++; const props: string[] = []; while (d[p] !== 0) { const k = short(); props.push(`${ind}    ${k} = ${value(ind + '    ', comp, k)}`); } p++; items.push(`${ind}  item${idx}\n${props.join('\n')}\n${ind}  end`); } p++; return `<${items.length ? '\n' + items.join('\n') : ''}>`; }
      case 15: { const v = d.readFloatLE(p); p += 4; return String(v); }
      case 16: { const v = d.readBigInt64LE(p); p += 8; return (Number(v) / 10000).toString(); }
      case 17: { const v = d.readDoubleLE(p); p += 8; return String(v); }
      case 18: { const n = d.readUInt32LE(p); p += 4; const s = d.toString('utf16le', p, p + n * 2); p += n * 2; return quote(s); }
      case 19: { const v = d.readBigInt64LE(p); p += 8; return v.toString(); }
      case 20: { const n = d.readUInt32LE(p); p += 4; const s = d.toString('utf8', p, p + n); p += n; return quote(s); }
      case 21: { const v = d.readDoubleLE(p); p += 8; return String(v); }
      default: throw new Error(`unknown DFM value type ${t} at ${hex(p - 1)}`);
    }
  };
  const component = (ind: string, depth: number): void => {
    if (depth > 64) throw new Error('DFM nested too deeply');
    let flags = 0;
    if ((d[p] & 0xf0) === 0xf0) { flags = u8() & 0x0f; if (flags & 2) value(ind, '', ''); }
    const cls = short(), name = short();
    components++;
    out.push(`${ind}${flags & 1 ? 'inherited' : flags & 4 ? 'inline' : 'object'} ${name ? `${name}: ` : ''}${cls}`);
    while (d[p] !== 0) { const k = short(); out.push(`${ind}  ${k} = ${value(ind + '  ', name || cls, k)}`); }
    p++;
    while (d[p] !== 0) component(ind + '  ', depth + 1);
    p++;
    out.push(`${ind}end`);
  };
  component('', 0);
  return { text: out.join('\n') + '\n', components, events };
}
/** PACKAGEINFO: required and contained units (NUL-terminated names). */
function packageInfo(d: Buffer): { requires: string[]; units: string[] } | null {
  try {
    let p = 4;
    const req = d.readInt32LE(p); p += 4;
    const z = () => { const e = d.indexOf(0, p); if (e < 0) throw new Error('end of data'); const s = d.toString('latin1', p, e); p = e + 1; return s; };
    const requires: string[] = [];
    for (let k = 0; k < Math.min(req, 4096); k++) { p++; requires.push(z()); }
    const n = d.readInt32LE(p); p += 4;
    const units: string[] = [];
    for (let k = 0; k < Math.min(n, 65536) && p < d.length; k++) { p += 2; units.push(z()); }
    return { requires, units };
  } catch { return null; }
}
export function delphi(b: Buffer, pe: Pe): Packed | null {
  const rd = rcdata(pe), forms = rd.filter((r) => res(b, r)?.toString('latin1', 0, 4) === 'TPF0'), pinfo = rd.find((r) => r.name === 'PACKAGEINFO'), dvclal = rd.some((r) => r.name === 'DVCLAL');
  if (!forms.length && !pinfo) return null;
  const anomalies: string[] = [], files: PackedFile[] = [], list: any[] = [];
  for (const r of forms) {
    const d = res(b, r)!;
    try { const t = dfmText(d); files.push({ path: `forms/${safe(r.name)}.dfm`, size: Buffer.byteLength(t.text), method: 'binary DFM → text', read: () => Buffer.from(t.text, 'latin1') }); list.push({ resource: r.name, class: t.text.split('\n')[0].replace(/^\w+ /, ''), components: t.components, events: t.events.length, handlers: t.events }); }
    catch (e: any) { anomalies.push(`form ${r.name}: ${e.message}`); files.push({ path: `forms/${safe(r.name)}.dfm.bin`, size: d.length, read: () => d }); }
  }
  const pk = pinfo ? packageInfo(res(b, pinfo) ?? Buffer.alloc(0)) : null;
  if (pinfo && !pk) anomalies.push('unreadable PACKAGEINFO');
  const info = { format: 'Delphi / C++Builder program', forms: list, ...(pk ? { units: pk.units.length, unit_list: listOf(pk.units), required_packages: pk.requires } : {}), ...(dvclal ? { dvclal: 'present (VCL license)' } : {}) };
  return { kind: 'Delphi', info: { ...info, anomalies }, files, anomalies };
}

// ───── .NET resources (.resources, ResourceReader) ─────
const RES_TYPES: Record<number, string> = { 0: 'null', 1: 'String', 2: 'Boolean', 3: 'Char', 4: 'Byte', 5: 'SByte', 6: 'Int16', 7: 'UInt16', 8: 'Int32', 9: 'UInt32', 10: 'Int64', 11: 'UInt64', 12: 'Single', 13: 'Double', 14: 'Decimal', 15: 'DateTime', 16: 'TimeSpan', 0x20: 'ByteArray', 0x21: 'Stream' };
/**
 * .resources file (magic 0xBEEFCACE): each entry, its type, its value (text) or its bytes (arrays, streams,
 *  serialized objects).
 */
/** Primitive value of a .resources file (ResourceTypeCode codes 2 to 16), made readable. */
function resValue(tc: number, x: Buffer): string {
  switch (tc) {
    case 2: return String(!!x[0]);
    case 3: return JSON.stringify(String.fromCharCode(x.readUInt16LE(0)));
    case 4: return String(x[0]);
    case 5: return String(x.readInt8(0));
    case 6: return String(x.readInt16LE(0));
    case 7: return String(x.readUInt16LE(0));
    case 8: return String(x.readInt32LE(0));
    case 9: return String(x.readUInt32LE(0));
    case 10: return x.readBigInt64LE(0).toString();
    case 11: return x.readBigUInt64LE(0).toString();
    case 12: return String(x.readFloatLE(0));
    case 13: return String(x.readDoubleLE(0));
    case 14: { // System.Decimal: lo, mid, hi (96 bits), then scale (bits 16-23) and sign (bit 31)
      const flags = x.readUInt32LE(12), scale = (flags >> 16) & 0xff, mag = (BigInt(x.readUInt32LE(8)) << 64n) | (BigInt(x.readUInt32LE(4)) << 32n) | BigInt(x.readUInt32LE(0));
      const s = mag.toString().padStart(scale + 1, '0'), v = scale ? `${s.slice(0, -scale)}.${s.slice(-scale)}` : s;
      return (flags >>> 31 ? '-' : '') + v;
    }
    case 15: { // DateTime: 62 bits of 100 ns ticks since year 1, then the kind (local, UTC)
      const raw = x.readBigUInt64LE(0), ticks = raw & 0x3fffffffffffffffn, kind = Number(raw >> 62n);
      const ms = Number((ticks - 621355968000000000n) / 10000n), dt = new Date(ms);
      return `${Number.isNaN(dt.getTime()) ? `${ticks} ticks` : dt.toISOString().replace(/\.000Z$/, 'Z').replace(/Z$/, kind === 1 ? 'Z' : '')}${kind === 2 ? ' (local time)' : kind === 0 ? ' (unspecified kind)' : ''}`;
    }
    case 16: { const t = x.readBigInt64LE(0); return `${Number(t) / 1e7} s`; } // TimeSpan: 100 ns ticks
    default: return x.toString('hex');
  }
}
export function dotnetResources(d: Buffer): { entries: { name: string; type: string; size: number; value?: string; read?: () => Buffer }[]; anomalies: string[] } | null {
  if (d.length < 12 || d.readUInt32LE(0) !== 0xbeefcace) return null;
  const anomalies: string[] = [];
  let p = 8 + d.readUInt32LE(8) + 4;
  const v = d.readUInt32LE(p); p += 4;
  if (v !== 1 && v !== 2) { anomalies.push(`unknown RuntimeResourceSet version ${v}`); return { entries: [], anomalies }; }
  const n = d.readInt32LE(p), nt = d.readInt32LE(p + 4); p += 8;
  if (n < 0 || n > 1_000_000 || nt < 0 || nt > 100_000) return null;
  const types: string[] = [];
  for (let k = 0; k < nt; k++) { let s: string; [s, p] = netString(d, p); types.push(s); }
  while (p % 8 && d.toString('latin1', p, p + 1) === 'P') p++;
  while (p % 8) p++;
  p += 4 * n; // name hashes
  const pos = Array.from({ length: n }, (_, k) => d.readInt32LE(p + 4 * k)); p += 4 * n;
  const dataStart = d.readInt32LE(p); p += 4;
  const names = p, entries: { name: string; type: string; size: number; value?: string; read?: () => Buffer }[] = [];
  // Names and offsets first: the size of a value without a length (serialized object) runs up to the next value
  const heads: { name: string; off: number }[] = [];
  for (let k = 0; k < n; k++) {
    try {
      let q = names + pos[k], len = 0, shift = 0;
      for (;;) { const x = d[q++]; len |= (x & 0x7f) << shift; if (!(x & 0x80)) break; shift += 7; }
      heads.push({ name: d.toString('utf16le', q, q + len), off: d.readInt32LE(q + len) });
    } catch { anomalies.push(`unreadable name of entry ${k}`); }
  }
  const ends = [...new Set(heads.map((h) => dataStart + h.off))].sort((a, c) => a - c);
  for (const [k, h] of heads.entries()) {
    try {
      const name = h.name;
      let r = dataStart + h.off, tc = 0, shift = 0;
      for (;;) { const x = d[r++]; tc |= (x & 0x7f) << shift; if (!(x & 0x80)) break; shift += 7; }
      const type = v === 1 ? types[tc] ?? `type ${tc}` : RES_TYPES[tc] ?? (tc >= 0x40 ? types[tc - 0x40] ?? `user type ${tc}` : `code ${tc}`);
      if (v === 2 && tc === 1) { const [s] = netString(d, r); entries.push({ name, type, size: Buffer.byteLength(s), value: s.length > 300 ? `${s.slice(0, 300)}… (excerpt: ${plural(s.length, 'character')} in total, full text extracted as a file)` : s, read: () => Buffer.from(s, 'utf8') }); }
      else if (v === 2 && (tc === 0x20 || tc === 0x21)) {
        const m = d.readInt32LE(r), at = r + 4, avail = Math.max(0, Math.min(m, d.length - at));
        if (m < 0 || at + m > d.length) anomalies.push(`entry “${name}”: ${plural(m, 'byte')} announced, ${avail} present`);
        entries.push({ name, type, size: avail, read: () => d.subarray(at, at + avail) });
      }
      else if (v === 2 && tc >= 2 && tc <= 16) { const sz = [0, 0, 1, 2, 1, 1, 2, 2, 4, 4, 8, 8, 4, 8, 16, 8, 8][tc]; const x = d.subarray(r, r + sz); entries.push({ name, type, size: sz, value: resValue(tc, x) }); }
      else { const start = dataStart + h.off, end = ends.find((x) => x > start) ?? d.length, at = r; entries.push({ name, type, size: end - at, read: () => d.subarray(at, end) }); }
    } catch { anomalies.push(`entry ${k} (“${h.name}”) unreadable`); }
  }
  return { entries, anomalies };
}

// ───── OneNote document: embedded files (FileDataStoreObject, [MS-ONESTORE]) ─────
const ONE_FILE = Buffer.from('e716e3bd65261145a4c48d4d0b7a9eac', 'hex'), ONE_FOOT = Buffer.from('22a7fb71790f0b4abb13899256426b24', 'hex');
export function oneNote(b: Buffer, identifyType: (d: Buffer) => { type: string; desc: string }): Packed {
  const files: PackedFile[] = [], anomalies: string[] = [], list: any[] = [];
  let k = 0;
  for (let i = b.indexOf(ONE_FILE); i >= 0; i = b.indexOf(ONE_FILE, i + 16)) {
    if (i + 36 > b.length) { anomalies.push(`truncated file object at ${hex(i)}`); break; }
    const len = Number(b.readBigUInt64LE(i + 16)), at = i + 36;
    if (at + len > b.length) { anomalies.push(`file ${k} (${plural(len, 'byte')} at ${hex(at)}) beyond the end of the document: not listed`); continue; }
    // Padding: the whole structure (36-byte header, data, padding, footer GUID) is a multiple of 8 bytes
    const foot = at + len + ((8 - ((36 + len) % 8)) % 8), ok = b.subarray(foot, foot + 16).equals(ONE_FOOT);
    if (!ok) anomalies.push(`file ${k}: end marker missing at ${hex(foot)}`);
    const d = b.subarray(at, at + len), id = identifyType(d), ext = /^(data|text|unknown)$/.test(id.type) ? 'bin' : id.type;
    files.push({ path: `files/${k}.${ext}`, size: len, method: id.desc, read: () => d });
    list.push({ n: k, offset: hex(at), size: len, format: id.desc });
    k++;
  }
  return { kind: 'OneNote', info: { format: 'OneNote document (.one section)', buried_files: list.length, list: list, note: list.length ? 'original names not read back (page properties): each file is named by its rank and its format' : 'no embedded file', anomalies }, files, anomalies };
}

// ───── PS2EXE (PowerShell script wrapped in a .NET executable) ─────
/** What the executable says about the PS2EXE options: subsystem, manifest, version information. */
export interface Ps2exeHints { gui?: boolean; admin?: boolean; version?: Record<string, string> }
// Strings of the PS2EXE C# template (MScholtes/PS2EXE, Module/ps2exe.ps1) that surround the embedded files
const PS2EXE_TEMPLATE = /^(\.\\\\?|Error creating '|'\r?\n)$/;
/**
 * Recognized by its classes: ModuleNameSpace.MainApp (MScholtes) or ik.PowerShell.PS2EXEHost (Ingo Karstein). Script:
 *  resource named like the input file (recent versions) or long Base64 string of the #US heap (original version).
 */
export function ps2exe(types: string[], resources: { name: string; read?: () => Buffer }[], userStrings: string[], hints: Ps2exeHints = {}): Packed | null {
  const modern = types.some((t) => /^ModuleNameSpace\./.test(t)) && types.some((t) => /\.MainApp$/.test(t)), legacy = types.some((t) => /^ik\.PowerShell\./.test(t)) && types.some((t) => /PS2EXEHost/.test(t));
  if (!modern && !legacy) return null;
  const files: PackedFile[] = [], anomalies: string[] = [];
  const readable = resources.filter((r) => r.read);
  // The script is the resource named like the input file: usually .ps1, otherwise the first textual resource
  let scripts = readable.filter((r) => /\.ps1$/i.test(r.name)), guessed = false;
  if (!scripts.length && readable.length) {
    const text = readable.filter((r) => { const d = r.read!(); return d.length > 0 && printable(d.toString('utf8', 0, Math.min(d.length, 2048)).replace(/^\ufeff/, '')); });
    if (text.length) { scripts = [text[0]]; guessed = true; anomalies.push(`no .ps1 resource: script assumed to be “${text[0].name}” (first textual resource)`); }
  }
  for (const r of scripts) { const d = r.read!(); files.push({ path: `script/${safe(r.name)}`, size: d.length, method: guessed ? 'resource assumed to be the script' : undefined, read: () => d }); }
  if (!scripts.length) {
    const b64 = userStrings.filter((s) => s.length > 64 && /^[A-Za-z0-9+/=\s]+$/.test(s)).sort((a, c) => c.length - a.length)[0];
    if (b64) { const d = Buffer.from(b64.replace(/\s/g, ''), 'base64'); files.push({ path: 'script/script.ps1', size: d.length, method: 'Base64 (original PS2EXE version)', read: () => d }); }
    else anomalies.push('script not found: neither a script resource nor a Base64 string');
  }
  // Embedded files (-embedFiles): the drop path is the string that precedes the resource name in the code
  const others = readable.filter((r) => !scripts.includes(r)), embedded: { resource: string; size: number; repository?: string }[] = [];
  for (const r of others) {
    const d = r.read!();
    files.push({ path: `files/${safe(r.name)}`, size: d.length, method: 'embedded file (-embedFiles)', read: () => d });
    const at = userStrings.indexOf(r.name);
    let repository: string | undefined;
    for (let i = at - 1; at > 0 && i >= 0 && i >= at - 4; i--) if (!PS2EXE_TEMPLATE.test(userStrings[i])) { repository = userStrings[i]; break; }
    embedded.push({ resource: r.name, size: d.length, ...(repository && /[\\/%]/.test(repository) ? { repository } : {}) });
  }
  const scriptFiles = files.filter((f) => f.path.startsWith('script/'));
  const first = scriptFiles.length ? scriptFiles[0].read().toString('utf8').replace(/^\ufeff/, '') : '';
  const v = hints.version ?? {};
  const info = {
    format: 'compiled PowerShell script (PS2EXE)', generation: modern ? 'PS2EXE (MScholtes, ModuleNameSpace.MainApp)' : 'original PS2EXE (Ingo Karstein, ik.PowerShell)',
    scripts: scriptFiles.map((f) => ({ file: f.path, size: f.size })),
    visible_options: { ...(hints.gui !== undefined ? { no_console: hints.gui } : {}), ...(hints.admin !== undefined ? { requires_admin: hints.admin } : {}) },
    ...(Object.keys(v).length ? { version: Object.fromEntries(['FileDescription', 'ProductName', 'CompanyName', 'LegalCopyright', 'FileVersion', 'ProductVersion'].filter((k) => v[k]).map((k) => [k, v[k]])) } : {}),
    ...(embedded.length ? { embedded_files: embedded, repository_note: 'drop path: string that precedes the resource name in the compiled code (C# compiler emission order)' } : {}),
    lines: first ? first.split(/\r?\n/).length : 0, script_start: first.slice(0, 600),
  };
  return { kind: 'PS2EXE', info: { ...info, anomalies }, files, anomalies };
}
