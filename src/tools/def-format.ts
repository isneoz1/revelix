// Formats, containers, firmware, documents, network, JavaScript and data.
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, extname, join } from 'node:path';
import { createHash } from 'node:crypto';
import { cutText, plural } from '../util/cut.ts';
import { t, InputError, closest } from '../core/schema.ts';
import type { Tool, Ctx } from '../core/registry.ts';
import { preview, readCapped } from '../util/files.ts';
import { TARGET, identity } from './def-session.ts';
import type { Target } from '../core/session.ts';
import { isUpx } from '../archive/upx.ts';
import { openArchive, extractTo, scanEmbedded, parseDtb, dtsText, type Archive } from '../archive/archive.ts';
import { contents, inside, leftNotes, newLeft, openCarrier, peel } from '../archive/contents.ts';
import { NEXT, bestTool } from './own.ts';
import { isModule, kernelKind, kernelLang, kernelReport, kernelSymbols, moduleLine, moduleReport, unwrapKernel, type Kallsyms, type Kernel, type Ksym } from '../formats/linux.ts';
import { identify } from '../formats/identify.ts';
import { entropy, human, sha256 } from '../util/bin.ts';
import { parsePlist, unarchive, plain, parseProto, protoText, parseMsgpack, parseCbor, parseBson, parseBencode } from '../formats/serial.ts';
import { Pdf, Ole, vbaHints } from '../formats/docs.ts';
import { ooxmlProperties } from '../formats/propstore.ts';
import { readPcap, flows, stream, http, tlsSessions, quicSessions, ja3, ja4, SUITES, TLS_NAMES } from '../formats/pcap.ts';
import { parseLnk, Hive, parseEvtx, evtxStats, evtxGaps, parseMinidump, parseUsn, parseIps } from '../formats/windows.ts';
import { amcache, appCompatCache, isAmcache, isSrum, jumpList, mft, recycleBin, shimCache, srum } from '../formats/dfir.ts';
import { Ese } from '../formats/tables.ts';
import { harSummary, openApiSummary, playwrightTrace, cryptoObject, ikconfig, sqliteOpen, safeSql } from '../formats/misc.ts';
import { Uefi, signatureLists } from '../formats/uefi.ts';
import { structured } from '../formats/decode.ts';
import { baml } from '../managed/baml.ts';
import { netmonToPcap, snoopToPcap } from '../formats/datafiles.ts';
import { elfCore, isCore } from '../formats/crash.ts';
import { isMitm, isQlog, mitmFlows, qlogSummary, sazSessions } from '../formats/captures.ts';
import { parseAsn1, asn1Text, certInfo } from '../formats/asn1.ts';
import { analyzeJs, parseJs, print, unbundle, deobfuscate, readSourceMap, original, safeSource, compareJs, walk } from '../web/js.ts';
import { jsRoutes } from '../web/routes.ts';
import { parseXmlDocument, stripTags } from '../util/xml.ts';
import { moduleGraph, functions as jsFunctionList, functionText as jsFunctionText, references as jsReferences, imports as jsImports, exportsOf as jsExports, compareExports, traceSemantics } from '../web/graph.ts';
import { writeNew, writeIfAbsent } from '../util/write.ts';

/**
 * What matchAll(/Target="([^"]+)"[^>]*TargetMode="External"/g) finds (group 1), in linear time: a Target holds when
 * TargetMode="External" follows in its tag, and the match ends after the last one there; the occurrences of the
 * marker are walked once, forward.
 */
export function externalTargets(s: string): string[] {
  const out: string[] = [], EXT = 'TargetMode="External"';
  let ext = s.indexOf(EXT), lastDeadEnd = -1;
  const nextExt = (x: number): number => { while (ext >= 0 && ext < x) ext = s.indexOf(EXT, ext + 1); return ext; };
  for (let i = s.indexOf('Target="'); i >= 0; ) {
    const q = s.indexOf('"', i + 8);
    if (q < 0) break;
    if (q === i + 8 || q < lastDeadEnd) { i = s.indexOf('Target="', i + 1); continue; }
    let g = s.indexOf('>', q + 1);
    if (g < 0) g = s.length;
    let x = nextExt(q + 1);
    if (x < 0 || x + EXT.length > g) { lastDeadEnd = g; i = s.indexOf('Target="', i + 1); continue; }
    for (let y = nextExt(x + 1); y >= 0 && y + EXT.length <= g; y = nextExt(y + 1)) x = y;
    out.push(s.slice(i + 8, q));
    i = s.indexOf('Target="', x + EXT.length);
  }
  return out;
}

const PAGE = { offset: t.int('offset', { def: 0, min: 0 }), limit: t.int('count', { def: 100, min: 1, max: 200_000 }) };
const page = (l: any[], a: any) => ({ data: l.slice(a.offset ?? 0, (a.offset ?? 0) + (a.limit ?? 100)), limits: l.length > (a.offset ?? 0) + (a.limit ?? 100) ? [`${plural(l.length, 'item')} in all (offset/limit)`] : [] });
/**
 * Kind of a system artifact: from the identification of the file (signature, or name where the format has none) and
 * its content; an Amcache hive gets its own view unless a key or a value is asked.
 */
function artifactKind(x: Target, registryAsked: boolean): 'core' | 'lnk' | 'registry' | 'amcache' | 'evtx' | 'minidump' | 'mft' | 'jumplist' | 'recycle' | 'srum' | 'ips' | 'usn' {
  const b = x.data, head = b.toString('latin1', 0, 8), ty = x.ident.type;
  if (isCore(b)) return 'core';
  if (b.length > 4 && b.readUInt32LE(0) === 0x4c) return 'lnk';
  if (head.startsWith('regf')) { if (!registryAsked) { try { if (isAmcache(new Hive(b))) return 'amcache'; } catch { /* the registry view says what is wrong */ } } return 'registry'; }
  if (head.startsWith('ElfFile')) return 'evtx';
  if (head.startsWith('MDMP')) return 'minidump';
  if (ty === 'mft' || ty === 'jumplist' || ty === 'recycle') return ty;
  if (ty === 'esedb') return 'srum';
  if (/^\s*\{|^Process:|Incident Identifier/.test(b.toString('latin1', 0, 400))) return 'ips';
  return 'usn';
}
const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };
const wrapErr = <T>(f: () => T): T => { try { return f(); } catch (e: any) { if (e instanceof InputError) throw e; throw new InputError(e.message); } };
const bytes = (x: Target): Buffer => x.data;

/** Next volumes of a split archive, looked up in the same folder. */
function volumes(x: Target): Buffer[] {
  if (x.virtual) return [];
  const d = dirname(x.path), n = basename(x.path), out: Buffer[] = [], add = (f: string): boolean => { try { const b = readCapped(join(d, f), 2 ** 31 - 1); if (b) out.push(b); return !!b; } catch (e: any) { if (e?.code === 'ENOENT') return false; throw e; } };
  let m = n.match(/^(.*\.part)(\d+)(\.rar)$/i);
  if (m) { for (let i = Number(m[2]) + 1; i < 1000; i++) if (!add(`${m[1]}${String(i).padStart(m[2].length, '0')}${m[3]}`)) break; return out; }
  m = n.match(/^(.*\.)rar$/i);
  if (m) { for (let i = 0; i < 1000; i++) if (!add(`${m[1]}${String.fromCharCode(114 + Math.floor(i / 100))}${String(i % 100).padStart(2, '0')}`)) break; return out; }
  m = n.match(/^(.*\.)(\d{3,})$/);
  if (m) for (let i = Number(m[2]) + 1; i < 1000; i++) if (!add(`${m[1]}${String(i).padStart(m[2].length, '0')}`)) break;
  return out;
}
function archive(x: Target, password?: string): Archive {
  return x.slot(`archive${password === undefined ? '' : ':' + password}`, () => wrapErr(() => {
    let a = openArchive(bytes(x), x.ident.type, x.name, { password, volumes: /^(rar|7z)$/.test(x.ident.type) ? volumes(x) : undefined });
    if (!a && x.isNative) { // self-extracting executable: archive at the end of the file
      const z = bytes(x).lastIndexOf('PK\x05\x06', -1, 'latin1');
      if (z > 0) a = openArchive(bytes(x), 'zip', x.name, { password });
      for (const [sig, ty] of [['7z\xbc\xaf\x27\x1c\0', '7z'], ['Rar!\x1a\x07', 'rar']] as const) { if (a) break; const q = bytes(x).indexOf(Buffer.from(sig, 'latin1')); if (q > 0) { try { a = openArchive(bytes(x).subarray(q), ty, x.name, { password, volumes: volumes(x) }); a?.notes.push(`archive at 0x${q.toString(16)} in the executable`); } catch { /* accidental signature */ } } }
    }
    if (!a) { const e = scanEmbedded(bytes(x), 60).find((q) => openable(q.type)); if (e) { a = openArchive(bytes(x).subarray(e.offset), e.type, ''); if (a) a.notes.push(`content found at 0x${e.offset.toString(16)} (${e.type})`); } }
    if (!a) throw new InputError(`“${x.name}” (${x.ident.desc}) is not a recognized archive. Try scan_embedded, or external (7-Zip, binwalk…).`);
    return peel(a, password);
  }));
}
const OPEN = new Set('zip gzip bzip2 xz lzma zstd lz4 lz4legacy zlib lzip lzop lzfse compress szdd kwaj 7z rar lha arj arc xar pbzx aar warc cab ar cpio tar rpm iso wim chm nsis squashfs cramfs romfs jffs2 ubi ubifs yaffs minix ufs lvm2 btrfsstream uzip partclone minifs ext fat ntfs erofs hfsplus apfs dmg apm sparseimage gpt mbr qcow2 vdi vmdk vhd vhdx ewf im4p img4 ota super vendorboot dtbo bootimg sparse ab unityfs pak wad vpk wxapkg nds pfs0 xci exfat xfs f2fs vdex dfuse ifd optionrom img3 amicap gbl zoo bnk fsb bsa ncch ncsd snappy asar uimage dtb trx uefi uefifv uefivol xalz upx pck'.split(' '));
const openable = (ty: string) => OPEN.has(ty) || ty.startsWith('fw-');
const text = (x: Target) => x.data.toString('utf8').replace(/^\ufeff/, '');
const json = (x: Target): any => wrapErr(() => JSON.parse(text(x)));

/** Writes a temporary copy of some content for an engine that requires a file, then deletes it. */
function withTemp<T>(x: Target, name: string, f: (p: string) => T): T { if (!x.virtual && existsSync(x.path)) return f(x.path); const d = mkdtempSync(join(tmpdir(), 'opsis-')); try { const p = join(d, name); writeFileSync(p, x.data); return f(p); } finally { rmSync(d, { recursive: true, force: true }); } }

/** Formats that recursive extraction does not open: documents, application packages, objects. */
const CLOSED = new Set(['pdf', 'ole', 'doc', 'xls', 'ppt', 'docx', 'xlsx', 'pptx', 'ooxml', 'odf', 'epub', 'jar', 'war', 'apk', 'aab', 'ipa', 'whl', 'nupkg', 'vsix', 'xpi', 'crx', 'pt', 'npz', 'keras', 'mlpackage', 'mlnet', 'dl4j', 'pwtrace', 'saz', 'har', 'mitm', 'burp', 'mhtml', 'webarchive', 'sigrok', 'bom', 'harmony', 'coff']);
/** One recursive extraction: its log, its bound, the contents opened already and what was left out (said at the end). */
interface Run { c: Ctx; log: any[]; max: number; seen: Set<string>; full: boolean; deep: number; same: number; big: number; blobs: number; scans: string[] }
/** Writes a new file in `dir` under `name`, or under name~2, name~3… when the name is taken: returns its path. */
function writeFree(dir: string, name: string, data: Uint8Array): string {
  const x = extname(name), stem = name.slice(0, name.length - x.length);
  for (let k = 1; k < 100_000; k++) { const f = join(dir, k === 1 ? name : `${stem}~${k}${x}`); if (writeIfAbsent(f, data)) return f; }
  throw new Error(`no free name for ${name} in ${dir}`);
}
/** Recursive extraction of a firmware or an archive. */
function extractAll(b: Buffer, type: string, name: string, dir: string, depth: number, r: Run, o: { password?: string; volumes?: Buffer[] } = {}): void {
  if (r.c.signal.aborted) return;
  if (r.log.length >= r.max) { r.full = true; return; }
  if (depth > 8) { r.deep++; return; }
  const h = sha256(b);
  if (r.seen.has(h)) { r.same++; return; }
  r.seen.add(h);
  let a: Archive | null = null;
  try { a = openArchive(b, type, name, o); } catch (e: any) { r.log.push({ level: depth, name: name, type, error: e.message }); }
  if (!a || !a.entries.length) { carve(b, type, name, dir, depth, r, o); return; }
  // A folder per content: two contents of the same name side by side each get their own (never mixed, never skipped)
  const base = join(dir, '_' + (name.split(/[\\/]/).pop() || type).replace(/[^\w.-]/g, '_').slice(0, 60));
  let out = base;
  for (let k = 2; existsSync(out); k++) out = `${base}~${k}`;
  const w = extractTo(a, out, { maxFiles: 60_000, maxBytes: 3 * 2 ** 30 }), notes = [...a.notes, ...w.notes];
  const item: any = { level: depth, name: name, type: a.type, files: w.files, bytes: w.bytes, ...(notes.length ? { notes: notes.join('; ') } : {}), errors: w.errors.join('; ') };
  r.log.push(item);
  r.c.progress(r.log.length, r.log.length + 1, name);
  // Archives split into volumes inside the archive
  const parts = new Map<string, { n: number; e: Archive['entries'][number] }[]>(), later = new Set<string>();
  for (const e of a.entries) { const m = e.dir || e.link !== undefined ? null : e.path.match(/^(.*\.)(\d{3})$/) ?? e.path.match(/^(.*\.part)(\d+)\.rar$/i); if (m) parts.set(m[1], [...(parts.get(m[1]) ?? []), { n: Number(m[2]), e }]); }
  for (const [stem, l] of parts) {
    if (l.length < 2) continue;
    l.sort((x, y) => x.n - y.n);
    try { const bufs = l.map((x) => x.e.read()), rar = /\.part$/i.test(stem), d = rar ? bufs[0] : Buffer.concat(bufs), n = stem.replace(/\.(part)?$/i, ''); for (const x of l) later.add(x.e.path); extractAll(d, identify(d, n).type, n || name, out, depth + 1, r, { ...o, volumes: rar ? bufs.slice(1) : undefined }); } catch (e: any) { item.errors = [item.errors, `volumes ${stem}…: ${e.message}`].filter(Boolean).join('; '); }
  }
  for (const e of a.entries) {
    if (e.dir || e.link !== undefined || later.has(e.path)) continue;
    if (e.size > 512 << 20) { r.big++; continue; }
    let d: Buffer;
    try { d = e.read(); } catch { continue; } // unreadable: said in the errors of the extraction above
    if (d.length < 64) continue;
    const id = identify(d, e.path);
    if (CLOSED.has(id.type) || ['image', 'audio', 'video', 'font', 'text', 'script', 'web', 'document'].includes(id.category)) continue;
    if (id.type === 'elf' || id.type === 'pe') { if (isPacked(d)) extractAll(d, id.type, e.path, out, depth + 1, r, o); else if (isKernel(d)) carve(d, id.type, e.path, out, depth + 1, r, o); }
    else if (openable(id.type) || ['archive', 'filesystem', 'firmware'].includes(id.category)) extractAll(d, id.type, e.path, out, depth + 1, r, o);
    else if (id.type === 'data' && d.length > 20_000) { if (a.entries.length < 60) carve(d, id.type, e.path, out, depth + 1, r, o); else r.blobs++; }
  }
}
/** Packed executable or installer: its content deserves to be extracted. */
const isPacked = (b: Buffer): boolean => isUpx(b) || b.indexOf('NullsoftInst', 0, 'latin1') > 0;
/** Uncompressed Linux kernel: initramfs and modules are included in it. */
const isKernel = (b: Buffer): boolean => b.length > 1 << 20 && b.indexOf('Linux version ', 0, 'latin1') > 0;
function carve(b: Buffer, type: string, name: string, dir: string, depth: number, r: Run, o: { password?: string } = {}): void {
  const inner = type === 'elf' || type === 'pe' || type === 'macho', cuts: string[] = [];
  let end = 0;
  for (const e of scanEmbedded(b, 400, inner, cuts)) {
    if (r.c.signal.aborted) return;
    if (r.log.length >= r.max) { r.full = true; break; }
    if (inner && (e.offset === 0 || ['elf', 'pe', 'png', 'jpeg', 'gif', 'zlib', 'pem'].includes(e.type))) continue;
    if (e.offset < end || (e.offset === 0 && e.size === b.length && e.type === type)) continue;
    const s = b.subarray(e.offset, e.size ? e.offset + e.size : undefined);
    if (openable(e.type) || e.type.startsWith('fw-')) { const n0 = r.log.length; extractAll(s, e.type, `${e.offset.toString(16)}.${e.type}`, dir, depth + 1, r, o); if (r.log.length > n0 && !r.log[n0].error && e.size) end = e.offset + e.size; }
    else if (['elf', 'pe', 'pdf', 'sqlite', 'dex', 'wasm', 'macho', 'pem'].includes(e.type)) { mkdirSync(dir, { recursive: true }); const w = s.subarray(0, Math.min(s.length, 64 << 20)), f = writeFree(dir, `${e.offset.toString(16)}.${e.type}`, w); r.log.push({ level: depth, name: basename(f), type: e.type, position: '0x' + e.offset.toString(16), bytes: w.length, ...(w.length < s.length ? { note: `first 64 MiB written: the item runs to ${e.size ? `${plural(e.size, 'byte')}` : 'the end of the file'}` } : {}) }); if (e.size) end = e.offset + e.size; }
  }
  for (const s of cuts) r.scans.push(`${name}: ${s}`);
}

export const formatTools: Tool[] = [
  {
    name: 'unpack', group: 'format', title: 'Archives and containers', core: true, desc: 'ZIP, 7z, RAR, TAR, LHA, ARJ, XAR, RPM, DEB, CAB, ISO, WIM, DMG (HFS+, APFS), virtual disks (QCOW2, VMDK, VDI, VHD, EnCase), SquashFS, EROFS, ext, XFS, F2FS, FAT, exFAT, NTFS, Android OTA, NSIS, CHM, Unity, ASAR, OLE/MSI, e-mails (EML, mbox, Outlook MSG, winmail.dat: bodies and attachments under their names), PDF, UEFI, Android images, firmware, ar (thin archives and .lib included), Unity packages (original names), Mega Drive/N64/DS ROMs, GLB/KTX/DDS/Bink/XMA, LabVIEW, deno compile, bundled applications (Bun --compile, pkg, nexe, Node.js SEA, .NET single-file, AutoIt and .a3x, AutoHotkey, PS2EXE), WiX Burn installers (content under the real names) and Inno Setup (texts, [Code] script), Delphi forms, .NET resources, files embedded in OneNote… (passwords and volumes included): list, read, open an entry as a target, extract.',
    input: { target: TARGET, action: t.oneOf(['list', 'read', 'open', 'extract'] as const, 'action', { def: 'list' }), path: t.str('entry (read, open); through nested containers too: lib/a.jar/META-INF/MANIFEST.MF'), filter: t.str('regex on the path'), out: t.str('output folder (extract), must not exist'), password: t.str('password (ZIP, 7z, RAR)'), max_bytes: t.int('maximum number of bytes read', { def: 65536 }), ...PAGE },
    run: (a, c) => {
      const x = c.target(), ar = archive(x, a.password), f = rx(a.filter);
      const find = () => { if (!a.path) throw new InputError('Give “path”.'); const e = ar.entries.find((q) => q.path === a.path) ?? wrapErr(() => inside(ar, a.path, a.password)); if (!e) { const near = closest(a.path, ar.entries.map((q) => q.path), 5); throw new InputError(`Entry not found: ${a.path}${near ? `. Did you mean “${near}”?` : ''}`); } return e; };
      if (a.action === 'read') { const e = find(), d = wrapErr(() => e.read()), id = identify(d, e.path), s = d.subarray(0, a.max_bytes); return { text: preview(s, e.path, d.length, id.desc), limits: d.length > a.max_bytes ? [`${plural(d.length, 'byte')}, ${a.max_bytes} shown`] : [] }; }
      if (a.action === 'open') { const e = find(), d = wrapErr(() => e.read()); const n = c.session.add(`${x.path}!${e.path}`, d, {}, true); return { data: { ...identity(n), container: x.name }, next: ['inspect', 'strings', 'unpack'] }; }
      if (a.action === 'extract') { c.session.need('write', 'the extraction'); if (!a.out) throw new InputError('Give “out”.'); const d = c.session.path(a.out); const r = wrapErr(() => extractTo(ar, d, { filter: f ?? undefined })); return { data: { folder: d, files: r.files, bytes: r.bytes, ignored_links: r.skipped, errors: r.errors, ...(r.notes.length ? { notes: r.notes } : {}) } }; }
      const l = ar.entries.filter((e) => !f || f.test(e.path));
      const p = page(l.map((e) => ({ path: e.path + (e.dir ? (e.path.endsWith('/') ? '' : '/') : ''), size: e.dir ? '' : e.size, method: e.method ?? '', link: e.link ?? '', encrypted: e.encrypted ? 'yes' : '' })), a);
      return { data: p.data, limits: [...p.limits, `${ar.type}, ${plural(l.length, 'entry', 'entries')}, ${human(l.reduce((s, e) => s + (e.size || 0), 0))}`, ...ar.notes, ...(ar.meta ? [JSON.stringify(ar.meta)] : [])] };
    },
  },
  { name: 'scan_embedded', group: 'firmware', title: 'Embedded content', core: true, desc: 'Looks for files and file systems hidden in a binary or a firmware (binwalk style), with an entropy map.', input: { target: TARGET, entropy: t.bool('entropy map', { def: false }), nested: t.bool('also search inside the content found', { def: false }), max: t.int('maximum number of contents found', { def: 2000, min: 1 }), ...PAGE }, run: (a, c) => { const x = c.target(); if (a.entropy) { const n = 64, s = Math.max(1, Math.ceil(x.data.length / n)); return { data: Array.from({ length: Math.ceil(x.data.length / s) }, (_, i) => { const e = entropy(x.data.subarray(i * s, (i + 1) * s)); return { start: '0x' + (i * s).toString(16), entropy: e, bar: '█'.repeat(Math.round(e * 4)), assessment: e > 7.9 ? 'encrypted or compressed' : e > 7 ? 'compressed' : e < 1 ? 'almost empty' : '' }; }) }; } const cuts: string[] = [], r = scanEmbedded(x.data, a.max, a.nested, cuts); const p = page(r.map((e) => ({ position: '0x' + e.offset.toString(16), end: e.size ? '0x' + (e.offset + e.size).toString(16) : '', type: e.type, description: e.desc, size: e.size ? human(e.size) : '' })), a); return { ...p, limits: [...p.limits, ...cuts], next: ['extract_firmware out=…'] }; } },
  { name: 'extract_firmware', group: 'firmware', title: 'Extract a firmware', slow: true, writes: true, core: true, desc: 'Recursive extraction of a firmware, a disk image or an archive: file systems, partitions, embedded content, each nested content opened in turn (documents, application packages and media are extracted as files, not opened); everything left out is counted.', input: { target: TARGET, out: t.req('output folder (must not exist)'), password: t.str('password of encrypted archives'), max: t.int('maximum number of extractions', { def: 400, min: 1 }) }, run: (a, c) => {
    c.session.need('write', 'the extraction');
    const x = c.target(), d = c.session.path(a.out);
    if (existsSync(d)) throw new InputError(`“${d}” already exists.`);
    mkdirSync(d, { recursive: true });
    const r: Run = { c, log: [], max: a.max, seen: new Set(), full: false, deep: 0, same: 0, big: 0, blobs: 0, scans: [] };
    extractAll(x.data, x.ident.type, x.name, d, 0, r, { password: a.password, volumes: /^(rar|7z)$/.test(x.ident.type) ? volumes(x) : undefined });
    const limits = [
      ...(r.full ? [`bound of ${plural(r.max, 'extraction')} reached: the extraction stopped there (raise “max”)`] : []),
      ...(r.deep ? [`${plural(r.deep, 'content')} nested more than 8 levels deep: not opened`] : []),
      ...(r.same ? [`${plural(r.same, 'content')} identical to one opened already: not opened again`] : []),
      ...(r.big ? [`${plural(r.big, 'file')} over 512 MiB: extracted, not examined for nested contents`] : []),
      ...(r.blobs ? [`${plural(r.blobs, 'unidentified file')} over 20 KB in archives of 60 entries or more: extracted, not searched for embedded contents`] : []),
      ...r.scans,
    ];
    return { data: { folder: d, extractions: r.log }, limits };
  } },
  {
    name: 'uefi', group: 'firmware', title: 'UEFI', desc: 'UEFI firmware: volumes, PEI/DXE/SMM modules, dependencies, NVRAM variables; open a module as a target.', input: { target: TARGET, view: t.oneOf(['overview', 'modules', 'nvram', 'open'] as const, 'view', { def: 'overview' }), name: t.str('module (open)'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), u: Uefi = x.slot('uefi', () => new Uefi(x.data)), f = rx(a.filter);
      if (a.view === 'modules') return page(u.files.filter((q) => !f || f.test(q.name + q.guid)).map((q) => ({ name: q.name, guid: q.guid, type: q.type, size: q.size, volume: q.volume, sections: q.sections.map((s) => s.kind).join(' '), dependencies: q.deps ?? '' })), a);
      if (a.view === 'nvram') return page(u.vars.filter((q) => !f || f.test(q.name)).map((q) => ({ name: q.name, guid: q.guid, size: q.size, attributes: q.attrs, state: q.state, start: q.data.toString('hex', 0, 24) })), a);
      if (a.view === 'open') { const m = u.files.find((q) => q.name === a.name || q.guid === a.name?.toUpperCase()); const s = m?.sections.find((q) => q.kind === 'pe' || q.kind === 'te'); if (!m || !s) throw new InputError('Module not found or without code.'); const n = c.session.add(`${x.path}!${m.name || m.guid}.efi`, s.data(), {}, true); return { data: identity(n), next: ['inspect', 'functions', 'decompile'] }; }
      const by: any = {}; for (const q of u.files) by[q.type] = (by[q.type] ?? 0) + 1;
      // Secure Boot: last valid values of SecureBoot, SetupMode, PK, KEK, db, dbx…
      const live = (n: string, g: string) => [...u.vars].reverse().find((v) => v.name === n && v.guid === g && v.state.startsWith('valid') || v.name === n && v.guid === g && v.state.startsWith('running'));
      const G = '8BE4DF61-93CA-11D2-AA0D-00E098032B8C', D = 'D719B2CB-3D3A-4596-A3BC-DAD00E67656F', cn = (der: Buffer) => { try { const i = certInfo(der); return i.subject.match(/CN=([^,]+)/)?.[1] ?? i.subject; } catch { return `unreadable certificate (${plural(der.length, 'byte')})`; } };
      const sbVars: [string, string][] = [['SecureBoot', G], ['SetupMode', G], ['AuditMode', G], ['DeployedMode', G], ['PK', G], ['KEK', G], ['db', D], ['dbx', D], ['dbt', D], ['dbr', D]];
      const sbFound = sbVars.map(([n, g]) => [n, live(n, g)] as const).filter(([, v]) => v);
      const sb = sbFound.length ? Object.fromEntries(sbFound.map(([n, v]) => [n, /Mode$|^SecureBoot$/.test(n) ? (v!.data[0] ? 'yes' : 'no') : signatureLists(v!.data, cn)])) : undefined;
      return { data: { volumes: u.vols.map((v) => ({ position: '0x' + v.off.toString(16), size: v.size, system: v.fs, path: v.path })), modules: by, variables: { total: u.vars.length, ...Object.fromEntries([...new Set(u.vars.map((v) => v.state))].map((k) => [k, u.vars.filter((v) => v.state === k).length])) }, ...(u.stores.length ? { stores: u.stores.map((m) => ({ position: '0x' + m.off.toString(16), size: m.size, authenticated: m.auth, format: m.format, state: m.state })) } : {}), ...(sb ? { secure_boot: sb } : {}), warnings: u.warnings.slice(0, 20), ...(u.warnings.length > 20 ? { warnings_not_shown: u.warnings.length - 20 } : {}) } };
    },
  },
  {
    name: 'decode', group: 'format', title: 'Decode data', core: true, desc: 'Any data format: plist (NSKeyedArchiver), schemaless protobuf, MessagePack, CBOR, BSON, bencode, ASN.1/PEM/X.509, XML, device tree, JSON; Parquet, Avro, ORC, Arrow, HDF5, NumPy, LevelDB, ESE database (name=table); images, sounds, videos, fonts (EXIF, GPS, codecs); DICOM, e-mails (EML, mbox, Outlook MSG, TNEF winmail.dat: sender, route, authentication, attachments, attached messages, links, concerns), RTF, Kindle; keys and encrypted volumes (headers); Java heap, Prefetch, EVT/ASL/BSM/systemd logs, auditd audit logs (commands, logins, failures, SELinux) and Kubernetes audit logs (exec, secrets, privileged pods, RBAC; native, AKS, GKE), Bluetooth HCI, vbmeta; cartridges (Mega Drive and SMD copies, Nintendo 64 with CIC and recomputed CRC, Nintendo DS) and game packages; DDS, KTX, KTX2, GLB textures and models, Bink 1 and 2 videos, XMA/XMA2 and Opus audio, Vulkan pipeline caches (header facts, extractable regions, size cross-checks); LabVIEW containers (VI, .llb, built executables); deno compile executables; applications bundled in an executable (Bun 1.0 to 1.4, pkg, nexe, Node.js SEA, .NET single-file, decompiled AutoIt, AutoHotkey, PS2EXE, WiX Burn, Inno Setup and its [Code] script, Delphi, .NET resources); OneNote sections; EMF and WMF metafiles; OCaml bytecode (sections, primitives, disassembly, limit=instructions).',
    input: { target: TARGET, as: t.oneOf(['auto', 'plist', 'protobuf', 'msgpack', 'cbor', 'bson', 'bencode', 'asn1', 'x509', 'dtb', 'xml', 'json', 'base64'] as const, 'format', { def: 'auto' }), data: t.str('direct data (hex or base64) instead of a file'), offset: t.int('offset in the file', { def: 0 }), size: t.int('bytes'), name: t.str('table (ESE database)'), limit: t.int('rows or items shown', { def: 20, min: 0, max: 100_000 }) },
    run: (a, c) => {
      let b: Buffer, ty = '';
      if (a.data) b = /^(0x)?[0-9a-f\s]+$/i.test(a.data) ? Buffer.from(a.data.replace(/^0x|\s/g, ''), 'hex') : Buffer.from(a.data, 'base64');
      else { const x = c.target(); b = x.data.subarray(a.offset, a.size ? a.offset + a.size : undefined); ty = x.ident.type; }
      let as = a.as;
      if (ty === 'baml' && as === 'auto') return wrapErr(() => { const r = baml(b); return { text: r.xaml, limits: [...r.problems, ...(r.root.includes(':') ? ['the class of the window is in its assembly: open the .exe or .dll with dotnet view=xaml to see the methods its buttons call'] : [])] }; });
      if (as === 'auto' && !a.data) { const h = b.toString('latin1', 0, 40), k = /^-----BEGIN PGP/.test(h) ? 'pgp' : /^-----BEGIN OPENSSH PRIVATE/.test(h) ? 'sshkey' : ty, r = wrapErr(() => structured(b, k, c.target().name, { rows: a.limit, table: a.name })); if (r) return { data: r, next: k === 'esedb' && !a.name ? ['decode name=<table> limit=50'] : undefined }; }
      const whole = a.as === 'auto' && !a.data && !a.offset && !a.size, best = whole ? bestTool(c.target()) : undefined;
      const pass = async (w: [string, any]) => ({ data: await c.call(w[0], { ...w[1], target: c.target().id }), limits: [`${c.target().ident.desc}: read by ${w[0]}`], next: NEXT[ty] });
      if (best && best[0] !== 'decode' && !/plist|^(?:pem|der|dtb|json|xml|cbor)$/.test(ty)) return pass(best);
      if (as === 'auto') as = /plist/.test(ty) || b.toString('latin1', 0, 6) === 'bplist' ? 'plist' : ty === 'pem' || ty === 'der' || b.toString('latin1', 0, 5) === '-----' ? 'x509' : ty === 'dtb' ? 'dtb' : b[0] === 0x30 && b[1] >= 0x80 ? 'asn1' : /^\s*[{[]/.test(b.toString('utf8', 0, 64)) ? 'json' : /^\s*</.test(b.toString('utf8', 0, 64)) ? 'xml' : /^d\d+:|^l\d+:/.test(b.toString('latin1', 0, 16)) ? 'bencode' : b.length > 8 && b.readInt32LE(0) === b.length ? 'bson' : /^(image|audio|video|font|native|archive|filesystem|firmware)$/.test(a.data ? '' : c.target().ident.category) ? '' : parseProto(b) ? 'protobuf' : 'cbor';
      if (!as) throw new InputError(`Format without a structured decoder: ${c.target().ident.desc}. Set “as” to force a format.`);
      return wrapErr(() => {
        switch (as) {
          case 'plist': { const v = parsePlist(b); return { data: plain(v?.$archiver ? unarchive(v) : v) }; }
          case 'protobuf': { const r = parseProto(b); if (!r) throw new InputError('This is not a complete protobuf message.'); return { text: protoText(r) }; }
          case 'msgpack': return { data: plain(parseMsgpack(b)) };
          case 'cbor': { try { return { data: plain(parseCbor(b)) }; } catch (e: any) { if (a.as === 'cbor') throw e; try { return { data: plain(parseMsgpack(b)) }; } catch { throw new InputError('Unrecognized format: not plist, protobuf, CBOR, MessagePack, BSON, ASN.1, JSON or XML. Set “as”.'); } } } case 'bson': return { data: plain(parseBson(b)) }; case 'bencode': return { data: plain(parseBencode(b)) };
          case 'asn1': return { text: asn1Text(parseAsn1(b)) }; case 'x509': return { data: cryptoObject(b) }; case 'dtb': return { text: dtsText(parseDtb(b)) };
          case 'xml': { const show = (n: any, d = 0): string => `${'  '.repeat(d)}${n.name}${Object.entries(n.attrs).map(([k, v]) => ` ${k}=${JSON.stringify(v)}`).join('')}${n.text?.trim() ? ` : ${cutText(n.text.trim(), 400)}` : ''}\n${n.children.map((q: any) => show(q, d + 1)).join('')}`; return { text: parseXmlDocument(b.toString('utf8')).children.filter((q) => q.name).map((q) => show(q)).join('') }; }
          case 'base64': return { text: Buffer.from(b.toString('latin1').replace(/\s/g, ''), 'base64').toString('utf8') };
          default: return { data: JSON.parse(b.toString('utf8')) };
        }
      });
    },
  },
  {
    name: 'sqlite', group: 'format', title: 'SQLite', core: true, desc: 'Read-only SQLite database: schema, tables, row counts, SELECT query.', input: { target: TARGET, query: t.str('SELECT query'), table: t.str('table to show'), limit: t.int('rows', { def: 100, max: 5000 }) },
    run: (a, c) => {
      const x = c.target();
      return withTemp(x, 'base.sqlite', (p) => wrapErr(() => {
        const db = sqliteOpen(p);
        try {
          const clean = (r: any) => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, v instanceof Uint8Array ? `<${plural(v.length, 'byte')} ${Buffer.from(v).toString('hex', 0, 24)}${v.length > 24 ? '…' : ''}>` : typeof v === 'string' && v.length > 500 ? v.slice(0, 500) + '…' : v]));
          if (a.query || a.table) { const q = a.query ? safeSql(a.query) : `SELECT * FROM "${a.table.replace(/"/g, '""')}"`; const st = db.prepare(q); st.setReadBigInts?.(false); const out: any[] = []; for (const r of st.iterate() as any) { out.push(clean(r)); if (out.length >= a.limit) break; } return { data: out.length ? out : 'no row', limits: out.length >= a.limit ? [`limited to ${plural(a.limit, 'row')}`] : [] }; }
          const tabs = db.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name").all() as any[];
          return { data: { user_version: (db.prepare('PRAGMA user_version').get() as any)?.user_version, encoding: (db.prepare('PRAGMA encoding').get() as any)?.encoding, objects: tabs.map((q) => ({ type: q.type, name: q.name, lines: q.type === 'table' ? (() => { try { return (db.prepare(`SELECT COUNT(*) n FROM "${q.name.replace(/"/g, '""')}"`).get() as any).n; } catch { return ''; } })() : '', definition: cutText((q.sql ?? '').replace(/\s+/g, ' '), 1000) })) } };
        } finally { db.close(); }
      }));
    },
  },
  {
    name: 'pdf', group: 'format', title: 'PDF', desc: 'Structure of a PDF: objects, scripts, actions, attached files, links, text, decoded streams.', input: { target: TARGET, view: t.oneOf(['overview', 'objects', 'object', 'scripts', 'urls', 'text'] as const, 'view', { def: 'overview' }), id: t.int('object number'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => { const x = c.target(), p: Pdf = x.slot('pdf', () => new Pdf(x.data)), f = rx(a.filter); switch (a.view) { case 'objects': return page([...p.objs.values()].filter((o) => !f || f.test(o.text)).map((o) => ({ number: o.num, stream: o.stream?.length ?? '', filters: p.filters(o).join('+'), content: cutText(o.text.replace(/\s+/g, ' '), 160) })), a); case 'object': { const o = p.objs.get(a.id ?? -1); if (!o) throw new InputError('Object not found.'); let s = ''; if (o.stream) { try { const d = p.decode(o); s = /^[\x09\x0a\x0d\x20-\xff]*$/.test(d.toString('latin1', 0, 400)) ? cutText(d.toString('latin1'), 20000) : `<${plural(d.length, 'byte')} ${d.toString('hex', 0, 200)}${d.length > 200 ? '…' : ''}>`; } catch (e: any) { s = e.message; } } return { text: `${o.num} ${o.gen} obj\n${o.text}\n${s}` }; } case 'scripts': return { data: p.scripts() }; case 'urls': return { data: p.urls() }; case 'text': return { text: p.text() }; } return { data: p.summary(), next: ['pdf view=scripts', 'pdf view=text', 'unpack (streams)'] }; },
  },
  {
    name: 'ole', group: 'format', title: 'Office / OLE2', desc: 'Office documents (97-2003 and OOXML), MSI: streams, document properties (OLE property sets or OOXML docProps: author, dates, editing time, company, custom properties; those of embedded objects apart), VBA macros with points of attention, embedded objects.', input: { target: TARGET, view: t.oneOf(['overview', 'macros', 'streams'] as const, 'view', { def: 'overview' }) },
    run: (a, c) => {
      const x = c.target();
      const list: { name: string; ole: Ole }[] = [];
      const oox = x.data[0] === 0x50 ? archive(x) : null;
      // Parts that may be compound files (VBA project, embedded objects); a printer settings part is not one: named
      const notOle: string[] = [];
      if (oox) for (const e of oox.entries) if (/vbaProject\.bin$|\.(bin|ole)$/i.test(e.path)) { try { list.push({ name: e.path, ole: new Ole(e.read()) }); } catch { notOle.push(e.path); } }
      if (!oox) list.push({ name: x.name, ole: wrapErr(() => new Ole(x.data)) });
      const mac = list.flatMap((q) => q.ole.vba().map((m) => ({ ...m, document: q.name })));
      if (a.view === 'macros') return { text: mac.length ? mac.map((m) => `' ===== ${m.document} / ${m.module} (${m.stream})${vbaHints(m.code).length ? `\n' points of attention: ${vbaHints(m.code).join(', ')}` : ''}\n${m.code}`).join('\n\n') : 'No VBA macro.' };
      if (a.view === 'streams') return { data: list.flatMap((q) => q.ole.entries.map((e) => ({ document: q.name, path: e.path, type: e.type === 1 ? 'storage' : 'stream', size: e.size, modified: e.mtime?.toISOString() ?? '' }))) };
      const ext = oox?.entries.filter((e) => /(?:externalLinks.*|\.rels)$/.test(e.path)).flatMap((e) => externalTargets(e.read().toString('utf8'))) ?? [];
      // Document properties: docProps/core.xml, app.xml and custom.xml of an OOXML document, the property sets of an OLE one
      const part = (p: string) => { const e = oox?.entries.find((q) => q.path.toLowerCase() === p); return e ? e.read().toString('utf8') : undefined; };
      const props = oox ? ooxmlProperties(part('docprops/core.xml'), part('docprops/app.xml'), part('docprops/custom.xml')) : list[0]?.ole.summary();
      const limits = [...list.flatMap((q) => q.ole.damage.map((s) => `${q.name}: ${s}`)), ...(props?.limits ?? []), ...(notOle.length ? [`${plural(notOle.length, 'part')} named like a compound file but not one (printer settings, for example): ${notOle.slice(0, 20).join(', ')}${notOle.length > 20 ? ` and ${notOle.length - 20} more` : ''}`] : [])];
      return { limits, data: { format: oox ? 'OOXML' : 'OLE2', properties: props?.properties, streams: list.reduce((s, q) => s + q.ole.entries.length, 0), macros: mac.map((m) => ({ module: m.module, lines: m.code.split('\n').length, points: vbaHints(m.code) })), external_links: [...new Set(ext)], objects: oox?.entries.filter((e) => /embeddings\/|activeX\//.test(e.path)).map((e) => e.path) }, next: mac.length ? ['ole view=macros'] : [] };
    },
  },
  {
    name: 'pcap', group: 'network', title: 'Network capture', core: true, desc: 'pcap/pcapng: conversations, packets, DNS, TLS (SNI, ALPN, negotiated version, JA3, JA3S and JA4 fingerprints of clients and servers, reassembled handshakes; QUIC v1 and v2: ClientHello read from Initial packets, JA4 “q” fingerprint; group=true: one row per client), HTTP, content of a reassembled stream, extraction of HTTP objects.', input: { target: TARGET, view: t.oneOf(['overview', 'flows', 'packets', 'dns', 'tls', 'http', 'stream'] as const, 'view', { def: 'overview' }), flow: t.str('flow (“flow” column)'), filter: t.str('regex'), as: t.oneOf(['text', 'hex'] as const, 'stream display', { def: 'text' }), raw: t.bool('view=tls: full JA3, JA3S and JA4 strings (readable form)', { def: false }), group: t.bool('view=tls: one row per JA4 fingerprint (connections grouped)', { def: false }), ...PAGE },
    run: (a, c) => {
      const x = c.target(), p = x.slot('pcap', () => wrapErr(() => readPcap(x.ident.type === 'snoop' ? snoopToPcap(x.data) : x.ident.type === 'netmon' || x.ident.type === 'etl' && x.data.toString('latin1', 0, 4) === 'GMBU' ? netmonToPcap(x.data) : x.data))), f = rx(a.filter), fl = x.slot('flows', () => flows(p.packets));
      const when = (s: number) => (s > 1e6 ? new Date(s * 1000).toISOString() : s.toFixed(6));
      // The reader's remarks (truncated file, packet cap) come with every view
      const view = ((): any => { switch (a.view) {
        case 'flows': return page(fl.filter((q) => !f || f.test(q.key + q.app + q.info.join())).sort((m, n) => n.bytesA + n.bytesB - m.bytesA - m.bytesB).map((q) => ({ flow: q.key, protocol: q.app || q.proto, packets: q.packets, sent: q.bytesA, received: q.bytesB, duration_s: Math.round((q.end - q.start) * 1000) / 1000, info: q.info.slice(0, 2).join('; ') })), a);
        case 'packets': return page(p.packets.filter((q) => !f || f.test(`${q.src} ${q.dst} ${q.proto} ${q.info ?? ''}`)).map((q) => ({ n: q.n, time: when(q.ts), source: q.sport !== undefined ? `${q.src}:${q.sport}` : q.src ?? '', destination: q.dport !== undefined ? `${q.dst}:${q.dport}` : q.dst ?? '', protocol: q.proto, size: q.len, info: q.info ?? q.flags ?? '' })), a);
        case 'dns': { const m = new Map<string, Set<string>>(); for (const q of p.packets) if ((q.proto === 'DNS' || q.proto === 'mDNS') && q.info) { const k = q.info.match(/^(?:question|answer) (\S+ \S+)/)?.[1] ?? q.info; const s = m.get(k) ?? new Set(); const r = q.info.split(' → ').slice(1).join(', '); if (r) s.add(r); m.set(k, s); } return page([...m].filter(([k]) => !f || f.test(k)).map(([question, r]) => ({ question, responses: [...r].join('; ') })), a); }
        case 'tls': {
          // One row per connection: reassembled ClientHello and ServerHello, client (JA3, JA4) and server (JA3S) fingerprints
          // TLS over TCP, and QUIC (ClientHello read from Initial packets, whose protection derives from the connection ID)
          const sessions = x.slot('tls', () => [...tlsSessions(p.packets), ...quicSessions(p.packets)]);
          const ja3Text = new WeakMap<object, string>();
          const rows = sessions.filter((s) => s.hello).map((s) => {
            const h = s.hello, sh = s.serverHello, c3 = h && !s.quic ? ja3(h) : undefined, c4 = h ? ja4(h, s.quic ? 'q' : 't') : undefined, s3 = sh ? ja3(sh) : undefined;
            const neg = sh ? (sh.versions[0] ?? sh.legacy) : undefined, suite = sh?.ciphers[0];
            const row = {
              client: s.client, server: s.server, ...(s.quic ? { transport: s.quic } : s.starttls ? { transport: 'TLS after STARTTLS' } : {}), ...(h?.sni ? { sni: h.sni } : {}), ...(h?.alpn.length ? { alpn: h.alpn.map((v) => v.toString('latin1')).join(',') } : {}),
              ...(neg !== undefined ? { version: TLS_NAMES[neg] ?? `0x${neg.toString(16)}` } : {}), ...(suite !== undefined ? { suite: SUITES[suite] ?? `0x${suite.toString(16).padStart(4, '0')}` } : {}),
              ...(c4 ? { ja4: c4.ja4 } : {}), ...(c3 ? { ja3: c3.hash } : {}), ...(s3 ? { ja3s: s3.hash } : {}),
              ...(a.raw ? { ...(c4 ? { ja4_r: c4.raw } : {}), ...(c3 ? { ja3_string: c3.text } : {}), ...(s3 ? { ja3s_string: s3.text } : {}) } : {}),
            };
            if (c3) ja3Text.set(row, c3.text);
            return row;
          }).filter((r) => !f || f.test(Object.values(r).join(' ')));
          // What could not be read is reported: incomplete QUIC ClientHello (missing packets), or unauthenticated Initial
          const partial = sessions.filter((s) => !s.hello).length;
          // group=true: one row per JA4 fingerprint (one client, its connections grouped, without repetition)
          let list: any[] = rows;
          if (a.group) {
            const by = new Map<string, { ja4: string; n: number; transport: Set<string>; sni: Set<string>; alpn: Set<string>; ja3: Set<string>; ja3t: Set<string>; servers: Set<string> }>();
            for (const r of rows as any[]) { const k = r.ja4 ?? '—', g = by.get(k) ?? { ja4: k, n: 0, transport: new Set<string>(), sni: new Set<string>(), alpn: new Set<string>(), ja3: new Set<string>(), ja3t: new Set<string>(), servers: new Set<string>() }; g.n++; g.transport.add(r.transport ?? 'TLS'); if (r.sni) g.sni.add(r.sni); if (r.alpn) g.alpn.add(r.alpn); if (r.ja3) { g.ja3.add(r.ja3); g.ja3t.add(ja3Text.get(r) ?? ''); } g.servers.add(r.server); by.set(k, g); }
            const few = (s: Set<string>, n = 6) => [...s].slice(0, n).join(', ') + (s.size > n ? ` … (${s.size} in all)` : '');
            // Several JA3 for one JA4: does only the order of the extensions change (as with Chrome), or something else?
            const why = (t: Set<string>) => (new Set([...t].map((x) => { const f2 = x.split(','); f2[2] = f2[2].split('-').sort().join('-'); return f2.join(','); })).size === 1 ? 'only the order of the extensions changes' : 'different suites, extensions or curves');
            list = [...by.values()].sort((m, n) => n.n - m.n).map((g) => ({ ja4: g.ja4, connections: g.n, transport: [...g.transport].join(', '), servers: g.servers.size, ...(g.sni.size ? { sni: few(g.sni) } : {}), ...(g.alpn.size ? { alpn: [...g.alpn].join(' | ') } : {}), ...(g.ja3.size ? { ja3: g.ja3.size === 1 ? [...g.ja3][0] : `${plural(g.ja3.size, 'value')} (${why(g.ja3t)})` } : {}) }));
          }
          const pg = page(list, a);
          return { ...pg, ...(rows.length ? {} : { data: 'no readable TLS handshake (TLS over TCP, QUIC) in this capture' }), limits: [...pg.limits, ...(partial ? [`${plural(partial, 'connection')} with an incomplete ClientHello in the capture (TCP segments or QUIC Initial packets missing or unreadable): no fingerprint`] : [])] };
        }
        case 'http': { const out: any[] = []; for (const q of fl.filter((z) => z.app === 'HTTP')) { const s = stream(p.packets, q.key); const rq = http(s.a), rs = http(s.b); rq.forEach((r, i) => { const h = r.head.split('\r\n'); out.push({ request: h[0], host: h.find((z) => /^host:/i.test(z))?.slice(6) ?? '', response: rs[i]?.head.split('\r\n')[0] ?? '', type: rs[i]?.head.match(/^content-type:\s*(.+)$/im)?.[1] ?? '', bytes: rs[i]?.body.length ?? '' }); }); } return page(out.filter((q) => !f || f.test(q.request + q.host)), a); }
        case 'stream': { if (!a.flow) throw new InputError('Give “flow” (see view=flows).'); const k = fl.find((q) => q.key === a.flow) ?? fl.find((q) => q.key.includes(a.flow)); if (!k) throw new InputError('Flow not found.'); const s = stream(p.packets, k.key), show = (b: Buffer) => (a.as === 'hex' ? b.toString('hex', 0, 20000) : b.toString('utf8', 0, 60000).replace(/[^\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]/g, '.')); return { text: `── ${k.a} → ${k.b} (${plural(s.a.length, 'byte')})\n${show(s.a)}\n\n── ${k.b} → ${k.a} (${plural(s.b.length, 'byte')})\n${show(s.b)}` }; }
      } })();
      if (view) return { ...view, limits: [...(view.limits ?? []), ...p.notes] };
      const by: any = {}; for (const q of p.packets) by[q.proto ?? '?'] = (by[q.proto ?? '?'] ?? 0) + 1;
      return { data: { format: p.format, binding: p.link, packets: p.packets.length, start: p.packets[0] && when(p.packets[0].ts), duration_s: p.packets.length ? Math.round((p.packets[p.packets.length - 1].ts - p.packets[0].ts) * 1000) / 1000 : 0, protocols: by, conversations: fl.length, hosts: [...new Set(p.packets.flatMap((q) => [q.src, q.dst]))].filter(Boolean).length, notes: p.notes }, next: ['pcap view=flows', 'pcap view=dns', 'pcap view=tls', 'pcap view=http'] };
    },
  },
  {
    name: 'windows_artifact', group: 'format', title: 'System artifacts', desc: 'LNK shortcut (target times, ID list with long names, times and NTFS references, Unicode local or network path, every extra block: tracker with machine and MAC address, property store…), registry hive, EVTX log, minidump, USN journal; forensic artifacts: NTFS $MFT (full paths, deleted records, $SI and $FN times, timestamp tampering hints, data streams), Recycle Bin ($I, INFO2), jump lists (DestList joined to its shortcuts, property store), ShimCache (SYSTEM hive), Amcache, SRUM; ELF memory dump (core): signal, registers, modules, stack; Apple crash reports (.ips, .crash). Windows times keep their 100-ns fraction.', input: { target: TARGET, as: t.oneOf(['auto', 'lnk', 'registry', 'evtx', 'minidump', 'core', 'usn', 'ips', 'mft', 'recycle', 'jumplist', 'shimcache', 'amcache', 'srum'] as const, 'format', { def: 'auto' }), key: t.str('registry key, or EVTX event identifier (whole XML)'), value: t.str('name of a value of the key: whole data'), view: t.str('Amcache: files (default), applications, shortcuts, drivers, driver_packages, devices; SRUM: apps (default), network, connectivity, energy, energy_lt, push, estimator, timeline, or a table name'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), b = x.data, f = rx(a.filter), pg = { filter: f, offset: a.offset ?? 0, limit: a.limit ?? 100 };
      const as = a.as === 'auto' ? artifactKind(x, a.key !== undefined || a.value !== undefined) : a.as;
      return wrapErr(() => {
        if (as === 'mft') return mft(b, pg);
        if (as === 'recycle') { const r = recycleBin(b, x.path); if (!r.entries) return { data: r }; const { entries, limits, ...rest } = r, p = page(entries.filter((q: any) => !f || f.test(q.original_path)), a); return { data: { ...rest, entries: p.data }, limits: [...limits, ...p.limits] }; }
        if (as === 'jumplist') { const j = jumpList(b, x.path), p = page(j.rows.filter((q) => !f || f.test([q.path, q.category, q.host, q.target?.path, q.target?.arguments, q.target?.working_directory].filter(Boolean).join(' '))), a); return { data: { ...j.data, list: p.data }, limits: [...j.limits, ...p.limits] }; }
        if (as === 'shimcache') {
          if (b.toString('latin1', 0, 4) !== 'regf') { const v = appCompatCache(b), p = page(v.entries.filter((q) => !f || f.test(q.path)), a); return { data: { format: 'Application compatibility cache (ShimCache)', variant: v.variant, ...(v.announced !== undefined ? { announced: v.announced } : {}), entries: p.data }, limits: [...v.limits, ...p.limits] }; }
          const s = shimCache(new Hive(b)), p = page(s.rows.filter((q) => !f || f.test(q.path)), a);
          return { data: { ...s.data, entries: p.data }, limits: [...s.limits, ...p.limits] };
        }
        if (as === 'amcache') return amcache(new Hive(b), a.view ?? 'files', pg);
        if (as === 'srum') { const e = new Ese(b); if (!isSrum(e)) throw new InputError('ESE database without a SruDbIdMapTable table: not a SRUM database (decode reads the tables of any ESE database)'); return srum(e, a.view ?? 'apps', pg); }
        if (as === 'lnk') return { data: parseLnk(b) };
        if (as === 'minidump') return { data: parseMinidump(b) };
        if (as === 'core') return { data: elfCore(b) };
        if (as === 'ips') return { data: parseIps(b.toString('utf8')) };
        if (as === 'usn') return page(parseUsn(b).filter((q) => !f || f.test(q.name)), a);
        if (as === 'evtx') {
          const r = x.slot('evtx', () => { const st = evtxStats(); return { l: [...parseEvtx(b, st)], st }; }), gaps = evtxGaps(r.st).map(([s, n]) => `${n} ${s}`);
          if (a.key) { const e = r.l.find((q) => q.id === a.key); return { text: e?.xml ?? 'Event not found.', limits: gaps }; }
          const p = page(r.l.filter((q) => !f || f.test(q.xml)).map((q) => ({ id: q.id, date: q.time, event: q.event, source: q.provider, level: q.level, channel: q.channel, data: stripTags(q.xml.replace(/^.*?<EventData[^>]*>|<\/EventData>.*$/gs, '').replace(/<Data(?: Name="([^"]*)")?[^>]*>([^<]*)<\/Data>/g, '$1=$2; ')) })), a);
          let cut = 0;
          for (const q of p.data) if (q.data.length > 300) { q.data = q.data.slice(0, 300); cut++; }
          return { ...p, limits: [...gaps, ...(cut ? [`data of ${plural(cut, 'event')} summarized to 300 characters: key=<id> gives the whole event`] : []), ...p.limits] };
        }
        const h = new Hive(b);
        const full = (v: { data: any }) => (Buffer.isBuffer(v.data) ? v.data.toString('hex') : typeof v.data === 'bigint' ? String(v.data) : v.data);
        if (a.key || a.value !== undefined || !f) {
          const k = h.open(a.key ?? '');
          if (a.value !== undefined) { const v = h.valuesOf(k).find((q) => q.name.toLowerCase() === String(a.value).toLowerCase()); if (!v) throw new InputError(`Value not found in “${k.path || 'root'}”: ${a.value}`); return { data: { key: k.path, value: v.name, type: v.type, ...(Buffer.isBuffer(v.data) ? { bytes: v.data.length } : {}), data: full(v) } }; }
          let cut = 0;
          const values = h.valuesOf(k).map((v) => {
            const bin = Buffer.isBuffer(v.data), s = bin ? v.data.toString('hex', 0, 120) : String(v.data);
            if (bin ? v.data.length > 120 : s.length > 500) cut++;
            return { name: v.name, type: v.type, data: bin ? s : s.slice(0, 500) };
          });
          const subs = h.children(k), lim = h.gaps();
          if (cut) lim.push(`${plural(cut, 'value')} partly shown (first 120 bytes or first 500 characters): value=<name> gives the whole data`);
          if (subs.length > a.offset + a.limit) lim.push(`${subs.length} subkeys in all (offset/limit)`);
          return { data: { key: k.path, modified: k.mtime, values, subkeys: subs.slice(a.offset, a.offset + a.limit).map((q) => ({ name: q.name, modified: q.mtime, subkeys: q.subs, values: q.values })) }, limits: lim };
        }
        // Search over the whole hive: every result is counted, only the requested page is kept (no cap).
        const lo = a.offset ?? 0, hi = lo + (a.limit ?? 100), win: any[] = [];
        let total = 0, cut = 0;
        const add = (o: any) => { if (total >= lo && total < hi) { if (typeof o.data === 'string' && o.data.length > 200) { o.data = o.data.slice(0, 200); cut++; } win.push(o); } total++; };
        for (const k of h.walk()) { if (f.test(k.path)) add({ key: k.path, modified: k.mtime }); for (const v of h.valuesOf(k)) { const s = Buffer.isBuffer(v.data) ? '' : String(v.data); if (f.test(v.name) || f.test(s)) add({ key: k.path, value: v.name, data: s }); } }
        return { data: win, limits: [...h.gaps(), ...(cut ? [`${plural(cut, 'data item')} summarized to 200 characters: key=<key> value=<name> gives the whole data`] : []), ...(total > hi ? [`${plural(total, 'item')} in all (offset/limit)`] : [])] };
      });
    },
  },
  { name: 'har', group: 'web', title: 'HTTP / API archive', desc: 'HAR, mitmproxy, Fiddler (SAZ), qlog (QUIC/HTTP3), OpenAPI/Swagger, AsyncAPI, Postman collection, GraphQL schema, Playwright trace: endpoints, hosts, authentication, actions.', input: { target: TARGET, filter: t.str('regex'), ...PAGE }, run: (a, c) => { const x = c.target(); let h0: any = null; if (x.data[0] === 0x50 && x.data[1] === 0x4b) { const m = new Map((openArchive(x.data, 'zip')?.entries ?? []).map((e) => [e.path, e.read])); if (![...m.keys()].some((k) => /^raw[\\/]\d+_c\.txt$/i.test(k))) return { data: playwrightTrace(m) }; h0 = wrapErr(() => sazSessions(m)); } else if (isMitm(x.data)) h0 = wrapErr(() => mitmFlows(x.data)); if (h0) { const { list, ...r } = harSummary(h0), f = rx(a.filter); if (f) return page(list.filter((q: any) => f.test(q.url)), a); return { data: { ...r, ...(h0.others?.length ? { others: h0.others.slice(0, 100) } : {}) }, next: ['har filter=<regex>'] }; } const s = text(x); if (isQlog(s)) return { data: wrapErr(() => qlogSummary(s)) }; if (!/^\s*\{/.test(s)) { const eps = [...s.matchAll(/^ {2}(\/[^\s:]+):\s*$/gm)].map((m) => m[1]); return { data: { format: 'OpenAPI (YAML)', paths: eps, operations: [...s.matchAll(/^ {4}(get|post|put|delete|patch):/gm)].length } }; } const j = json(x); if (j.log?.entries) { const h = harSummary(j), f = rx(a.filter); const { list, ...r } = h; if (f) return page(list.filter((q: any) => f.test(q.url)), a); return { data: r, next: ['har filter=<regex>'] }; } return { data: openApiSummary(j) }; } },
  {
    name: 'linux_kernel', group: 'firmware', title: 'Linux kernel', desc: 'Linux kernel of any image: vmlinuz (bzImage, zImage, EFI zboot), vmlinux, ARM64 and RISC-V Image, uImage, boot.img, or the kernel inside a firmware or a disk. Decompressed (gzip, xz, zstd, lz4, lzo, lzma, bzip2), version, compiler, configuration (IKCONFIG), protections, and symbol table rebuilt from the image alone (kallsyms, else exported symbols); view=open analyzes it as code, with its names; view=modules lists the drivers of a package or an image. Modules (.ko, .ko.xz, .ko.zst, .ko.gz): parameters, devices, exports, versions, signature.',
    input: { target: TARGET, view: t.oneOf(['overview', 'modules', 'config', 'symbols', 'open'] as const, 'view', { def: 'overview' }), filter: t.str('regex (options, symbols, modules)'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), f = rx(a.filter), limits: string[] = [];
      let from = '', data: Buffer = x.data;
      const look = (b: Buffer): Kernel | null => (isModule(b) ? null : wrapErr(() => unwrapKernel(b)));
      if (a.view === 'modules') {
        const all = x.slot('kernel-modules', () => {
          const left = newLeft(), l: any[] = [], other: string[] = [];
          if (isModule(x.data)) return { l: [moduleLine(x.data, x.name)], left };
          for (const p of contents(x.data, x.name, left, { ident: x.ident, signal: c.signal })) if (isModule(p.data)) { try { l.push(moduleLine(p.data, p.path)); } catch (e: any) { other.push(`${p.path}: ${e.message}`); } }
          left.bad.push(...other); return { l, left };
        }), p = page(all.l.filter((m: any) => !f || f.test(`${m.module} ${m.description ?? ''} ${m.depends ?? ''} ${m.path}`)), a);
        return { data: p.data.length ? p.data : all.l.length ? `No module matches ${a.filter}.` : 'No kernel module (.ko) in this file.', limits: [...leftNotes(all.left), ...p.limits], next: ['unpack action=open path=…', 'linux_kernel'] };
      }
      const r = x.slot('kernel', () => {
        if (isModule(data)) return { module: data };
        const a2 = x.ident.type === 'linux' ? null : openCarrier(data, x.ident, x.name), box = a2 && peel(a2), many = !!box && box.entries.filter((e) => !e.dir).length > 1;
        let k = many ? null : look(data);
        if (!k && box) { // compressed module, or a kernel inside an image (package, boot.img, FIT, ISO, disk, firmware)
          const left = newLeft(); let best: Kernel | null = null;
          for (const p of contents(data, x.name, left, { ident: x.ident, opened: a2, containers: true, skip: /\/modules\/.*\.ko(\.\w+)?$|\.dtbo?$/, signal: c.signal })) {
            if (isModule(p.data) && !many) return { module: p.data, from: p.path };
            if (p.data.length < 1 << 18 || (p.ident.type !== 'linux' && p.ident.type !== 'uimage' && !p.data.includes('Linux version '))) continue;
            const q = look(p.data); if (q && (!best || q.image.length > best.image.length)) { best = q; from = p.path; }
          }
          k = best; for (const s of leftNotes(left, 'kernel modules and device trees')) limits.push(s);
          if (!k && many) k = look(data);
        }
        return k ? { kernel: k, symbols: kernelSymbols(k), from } : null;
      }) as { module?: Buffer; kernel?: Kernel; symbols?: Kallsyms | null; from?: string } | null;
      if (!r) return { data: 'No Linux kernel and no kernel module recognized here.', limits, next: ['extract_firmware out=…', 'scan_embedded'] };
      const inside = r.from ? { found_in: r.from } : {};
      if (r.module) { if (a.view !== 'overview') throw new InputError('This is a kernel module: only view=overview applies (inspect, functions and decompile read its code).'); const m = moduleReport(r.module); for (const k of ['devices', 'exports', 'symbol_versions']) if (Array.isArray(m[k])) { const l = m[k].filter((s: string) => !f || f.test(s)); m[k] = l.slice(0, a.limit); if (l.length > a.limit) limits.push(`${k}: ${l.length} in all (raise “limit”)`); } return { data: { ...inside, ...m }, limits, next: ['functions', 'symbols'] }; }
      const k = r.kernel!, s = r.symbols ?? null; limits.push(...k.notes, ...(s?.notes ?? []));
      if (a.view === 'config') { const cfg = ikconfig(k.image); if (!cfg) return { data: 'This kernel does not embed its configuration (CONFIG_IKCONFIG off).', limits, next: ['linux_kernel view=symbols'] }; const l = cfg.split('\n').filter((q) => q && (!f || f.test(q))); return { text: l.length ? l.join('\n') : `No option matches ${a.filter}.`, limits }; }
      if (a.view === 'symbols') {
        if (!s) return { data: 'No symbol table found in this kernel (built without kallsyms, and no export table recognized).', limits };
        const w = s.base > 0xffffffffn ? 16 : 8, l = s.syms.filter((y) => !f || f.test(y.name)), p = page(l, a);
        return { data: p.data.length ? (p.data as Ksym[]).map((y) => ({ address: '0x' + BigInt.asUintN(64, s.base + BigInt(y.off)).toString(16).padStart(w, '0'), type: y.type, name: y.name })) : `No symbol${a.filter ? ` matches ${a.filter}` : ''}.`, limits: [...limits, ...p.limits], next: ['linux_kernel view=open'] };
      }
      if (a.view === 'open') {
        if (k.image === x.data && x.isNative) return { data: { id: x.id, name: x.name, note: 'already open as code' }, next: ['functions', 'decompile func=start_kernel'] };
        const l = k.form === 'raw image' && !kernelKind(k.image) ? kernelLang(k, ikconfig(k.image)) : null, y = c.session.add(`${x.path}!${r.from ? r.from + '/' : ''}${k.form === 'raw image' ? 'Image' : 'vmlinux'}`, k.image, l ? { lang: l.lang, base: Number(s?.base || l.base) } : {}, true);
        return { data: { ...identity(y), ...(l ? { loaded_as: l.lang, base: '0x' + (s?.base || l.base).toString(16) } : {}), symbols: s ? plural(s.syms.length, 'name') : 'none' }, limits, next: ['functions', 'decompile func=start_kernel', 'strings'] };
      }
      return { data: { ...inside, ...kernelReport(x.data, k, s) }, limits, next: ['linux_kernel view=open', ...(s ? ['linux_kernel view=symbols filter=…'] : []), ...(ikconfig(k.image) ? ['linux_kernel view=config'] : [])] };
    },
  },
  {
    name: 'js', group: 'web', title: 'JavaScript', core: true, desc: 'Analysis (APIs, URLs, imports, obfuscation), formatting, unbundling (webpack, Metro, Browserify, esbuild, Parcel…), module graph and cycles, functions and calls, source of one function, references to a variable, imports, exports (and their comparison), tracing a text, static deobfuscation without execution, source map, search, comparison, routes (Expo Router, React Router, Vue, Angular, Next.js, HTTP server).',
    input: { target: TARGET, view: t.oneOf(['analyze', 'beautify', 'modules', 'module', 'graph', 'functions', 'function', 'refs', 'imports', 'exports', 'trace', 'deobfuscate', 'sourcemap', 'search', 'compare', 'unbundle', 'routes'] as const, 'view', { def: 'analyze' }), name: t.str('module, function, variable (refs), text (trace), or line:column position (sourcemap)'), filter: t.str('regex'), other: t.str('other file (compare) or source map'), out: t.str('output folder or file'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), src = text(x), f = rx(a.filter);
      const write = (p: string, data: string) => { c.session.need('write', 'writing'); const o = c.session.path(p); if (existsSync(o)) throw new InputError(`“${o}” already exists.`); mkdirSync(dirname(o), { recursive: true }); writeNew(o, data); return o; };
      const ub = () => x.slot('unbundle', () => wrapErr(() => unbundle(src)));
      switch (a.view) {
        case 'beautify': { const s = wrapErr(() => print(parseJs(src))); if (a.out) return { data: { file: write(a.out, s), lines: s.split('\n').length } }; return { text: s }; }
        case 'modules': { const u = ub(); const p = page(u.modules.filter((m) => !f || f.test(`${m.id} ${m.name ?? ''} ${m.code}`)).map((m) => ({ id: m.id, name: m.name ?? '', size: m.code.length, dependencies: m.deps.slice(0, 12).join(', ') + (m.deps.length > 12 ? ` (+${m.deps.length - 12} more)` : '') })), a); return { data: p.data, limits: [...p.limits, `${u.kind}, ${plural(u.modules.length, 'module')}${u.entry ? `, entry ${u.entry}` : ''}`, ...(u.stopped ? ['bundle walk stopped after 50,000 modules'] : [])] }; }
        case 'module': { const u = ub(), m = u.modules.find((q) => q.id === a.name) ?? u.modules.find((q) => q.name === a.name); if (!m) throw new InputError('Module not found (see view=modules).'); return { text: `// ${m.id}${m.name ? ` (${m.name})` : ''} — dependencies: ${m.deps.join(', ') || 'none'}\n${m.code}` }; }
        case 'unbundle': { const u = ub(); if (!a.out) throw new InputError('Give “out”.'); c.session.need('write', 'writing'); const d = c.session.path(a.out); if (existsSync(d)) throw new InputError(`“${d}” already exists.`); mkdirSync(d, { recursive: true }); const used = new Set<string>(); for (const m of u.modules) { const n = safeSource(/\.(m?js|jsx|tsx?|json|css)$/.test(m.id) ? m.id : `${m.id}${m.name ? '-' + m.name.replace(/[^\w.-]/g, '_') : ''}.js`); let p = join(d, n.length > 180 ? `${n.slice(0, 160)}~${createHash('sha1').update(n).digest('hex').slice(0, 12)}${extname(n).slice(0, 16)}` : n); if (used.has(p.toLowerCase())) { const e = extname(p); p = `${p.slice(0, p.length - e.length)}~${used.size}${e}`; } used.add(p.toLowerCase()); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, m.code); } writeFileSync(join(d, 'modules.json'), JSON.stringify(u.modules.map((m) => ({ id: m.id, name: m.name, deps: m.deps })), null, 1)); return { data: { folder: d, format: u.kind, modules: u.modules.length, entry: u.entry }, limits: u.stopped ? ['bundle walk stopped after 50,000 modules'] : [] }; }
        case 'graph': { const g = wrapErr(() => moduleGraph(src)), sel = a.name ? new Set([a.name]) : null; if (sel) { for (const e of g.edges) { if (e.from === a.name) sel.add(e.to); if (e.to === a.name) sel.add(e.from); } } const nodes = g.nodes.filter((n) => (!sel || sel.has(n.id)) && (!f || f.test(`${n.id} ${n.name ?? ''}`))); return { data: { type: g.kind, modules: g.nodes.length, links: g.edges.length, roots: g.roots.slice(0, 40), cycles: g.cycles.slice(0, 40).map((c2) => c2.join(' → ')), external: g.external.slice(0, 100), list: nodes.slice(a.offset, a.offset + a.limit).map((n) => ({ id: n.id, name: n.name ?? '', bytes: n.size, used_by: n.in, used: n.out })), ...(sel ? { edges: g.edges.filter((e) => e.from === a.name || e.to === a.name).map((e) => `${e.from} → ${e.to}`) } : {}) } }; }
        case 'functions': return page(wrapErr(() => jsFunctionList(src)).filter((q) => !f || f.test(q.name)).map((q) => ({ name: q.name, position: q.line, bytes: q.size, kind: q.kind, parameters: q.params, calls: q.calls.slice(0, 12).join(', ') + (q.calls.length > 12 ? ` (+${q.calls.length - 12} more)` : '') })), a);
        case 'function': { if (!a.name) throw new InputError('Give name: a function of view=functions, or its line.'); const r = wrapErr(() => jsFunctionText(src, a.name!)); if (!r.found.length) throw new InputError(`Function not found: ${a.name} (view=functions lists them).`); return { text: r.texts.join('\n\n'), limits: r.found.length > r.texts.length ? [`${plural(r.found.length, 'function')} match: the first ${r.texts.length} are shown`] : [] }; }
        case 'refs': if (!a.name) throw new InputError('Give name.'); return { data: wrapErr(() => jsReferences(src, a.name!)) };
        case 'imports': return page(wrapErr(() => jsImports(src)).filter((q) => !f || f.test(q.module)).map((q) => ({ module: q.module, kind: q.kind, names: q.names.join(', '), position: q.line })), a);
        case 'exports': if (a.other) { const o = c.session.get(a.other), r = wrapErr(() => compareExports(src, o.data.toString('utf8'))); c.session.current = x; return { data: r }; } return page(wrapErr(() => jsExports(src)).filter((q) => !f || f.test(q.name)).map((q) => ({ name: q.name, kind: q.kind, shape: q.shape, position: q.line })), a);
        case 'trace': if (!a.name) throw new InputError('Give name (text or name to trace).'); return { data: wrapErr(() => traceSemantics(src, a.name!)) };
        case 'deobfuscate': { const r = wrapErr(() => deobfuscate(src)); if (a.out) return { data: { file: write(a.out, r.code), steps: r.steps } }; return { text: r.code, limits: r.steps }; }
        case 'sourcemap': {
          let m: any;
          const inl = src.match(/\/\/[#@]\s*sourceMappingURL=(data:\S+)/)?.[1], ref = src.match(/\/\/[#@]\s*sourceMappingURL=(\S+)/)?.[1];
          if (/^\s*\{/.test(src) && src.includes('"mappings"')) m = readSourceMap(src); else if (a.other) m = readSourceMap(c.session.readFile(a.other).toString('utf8')); else if (inl) m = readSourceMap(inl); else if (ref && !/^https?:/.test(ref)) { try { m = readSourceMap(c.session.readFile(join(dirname(x.path), decodeURIComponent(ref))).toString('utf8')); } catch (e: any) { throw new InputError(`Source map “${ref}”: ${e.message}`); } }
          if (!m) throw new InputError('No source map (option other=file.map).');
          if (a.name) { const [l, col] = a.name.split(':').map(Number); return { data: original(m, l, col || 0) ?? 'unknown position' }; }
          if (a.out) { c.session.need('write', 'writing'); const d = c.session.path(a.out); if (existsSync(d)) throw new InputError(`“${d}” already exists.`); mkdirSync(d, { recursive: true }); let n = 0; const used = new Set<string>(); m.sources.forEach((s: string, i: number) => { const k = m.sourcesContent?.[i]; if (typeof k !== 'string') return; const r = safeSource(s); let p = join(d, r.length > 200 ? `${r.slice(0, 180)}~${createHash('sha1').update(r).digest('hex').slice(0, 12)}${extname(r).slice(0, 16)}` : r); if (used.has(p.toLowerCase())) { const e = extname(p); p = `${p.slice(0, p.length - e.length)}~${i}${e}`; } used.add(p.toLowerCase()); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, k); n++; }); return { data: { folder: d, sources: n, without_content: m.sources.length - n } }; }
          return page(m.sources.map((s: string, i: number) => ({ source: s, bytes: m.sourcesContent?.[i]?.length ?? '' })).filter((q: any) => !f || f.test(q.source)), a);
        }
        case 'search': { if (!f) throw new InputError('Give “filter”.'); const ast = wrapErr(() => parseJs(src)), out: any[] = [], ln: number[] = [0]; for (let i = src.indexOf('\n'); i >= 0; i = src.indexOf('\n', i + 1)) ln.push(i + 1); const line = (p: number) => { let lo = 0, hi = ln.length - 1; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (ln[m] <= p) lo = m; else hi = m - 1; } return `${lo + 1}:${p - ln[lo]}`; }; let more = 0; walk(ast, (n) => { if (out.length > 3000) { more++; return false; } const s = n.type === 'Identifier' ? n.name : n.type === 'Literal' && typeof n.value === 'string' ? n.value : n.type === 'TemplateElement' ? n.value.cooked : undefined; if (s !== undefined && f.test(s)) out.push({ position: line(n.start), kind: n.type === 'Identifier' ? 'identifier' : 'string', text: cutText(String(s), 160), context: src.slice(Math.max(0, n.start - 60), n.end + 60).replace(/\s+/g, ' ') }); }); const r = page(out, a); if (more) r.limits.unshift('Stopped after 3,000 matches: narrow “filter”'); return r; }
        case 'routes': { const r = wrapErr(() => jsRoutes(src)), p = page(r.routes.filter((q) => !f || f.test(q.route)).map((q) => ({ route: q.route, ...(q.method ? { method: q.method } : {}), kind: q.kind, source: q.source, ...(q.file ? { file: q.file } : {}) })), a); return { data: p.data, limits: [...p.limits, `recognized frameworks: ${r.frames.join(', ') || 'none'}`, ...(r.not_shown ? [`${plural(r.not_shown, 'route')} beyond 5,000 not listed`] : [])] }; }
        case 'compare': { if (!a.other) throw new InputError('Give “other”.'); const o = c.session.get(a.other); const r = wrapErr(() => compareJs(src, o.data.toString('utf8'))); c.session.current = x; return { data: r }; }
      }
      return { data: analyzeJs(src), next: ['js view=modules', 'js view=deobfuscate', 'js view=beautify'] };
    },
  },
];
