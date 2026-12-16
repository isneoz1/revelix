// Containers: safe reading and extraction (anti “zip slip”, anti bomb), without any external tool.
import { mkdirSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, extname, join, resolve, sep } from 'node:path';
import zlib from 'node:zlib';
import { Bin, Cursor, human } from '../util/bin.ts';
import * as C from './codecs.ts';
import { Lzx, unlzw, szdd, inflate64 } from './lz.ts';
import { identify } from '../formats/identify.ts';
import { sevenZip } from './sevenzip.ts';
import { rar } from './rar.ts';
import { ikconfig } from '../formats/misc.ts';
import { kernelSymbols, unwrapKernel } from '../formats/linux.ts';
import { lzip, lzopFiles, arc, lha, arj, xar, pbzx, appleArchive, warc, zipAes, zipCrypto } from './more.ts';
import { crc32 } from './crc.ts';
import { squashfs, isSquash } from './squash.ts';
import { yaffs, ubifs, minix, ufs, lvm, btrfsStream, uzip, partclone, miniFs } from './fwfs.ts';
import { vendorArchive } from './vendor.ts';
import { scan } from './carve.ts';
import { upxArchive, isUpx } from './upx.ts';
import { diskArchive, rawDisk, qcow2, vdi, vmdk, vhd, vhdx, ewf } from './disk.ts';
import { dmg, hfsPlus, apfs, im4p, sparseImage } from './apple.ts';
import { otaPayload, superImage, erofs, vendorBoot, dtbo, adbBackup } from './android.ts';
import { unityFs, quakePak, doomWad, valveVpk, wxapkg, pfs0, xci, chm, nsis, nsisAt, wim } from './containers.ts';
import { carArchive } from '../formats/car.ts';
import { Swf } from '../managed/swf.ts';
import { lzfse } from './lzfse.ts';
import * as F from './fs.ts';
import { amiCapsule, bethesda, dfuse, exfat, f2fs, fmod, gecko, iconArchive, img3, intelFlash, n3ds, palmArchive, pciRom, rtfArchive, ttcArchive, vdex, woffArchive, wwise, xfs, zoo } from './extra.ts';
import { mailArchive, msgArchive, tnefArchive } from '../formats/email.ts';
import { Uefi } from '../formats/uefi.ts';
import { Pdf, Ole } from '../formats/docs.ts';
import { ndsLayout, mdImage, n64Image } from '../formats/roms.ts';
import { bink, dds, glb, ktx, vkPipelineCache, type AssetInfo } from '../formats/assets.ts';
import { rsrc, rsrcAll } from '../formats/labview.ts';
import { denoAt, denoStandalone } from '../formats/deno.ts';
import { dotnetBundle, nodeSea, bunGraph, pkgVfs, nexeBundle, ahkScript, burnBundle, delphi, dotnetResources, ps2exe, oneNote, type Packed, type PackedFile } from '../formats/packed.ts';
import { parsePe, peVersion } from '../formats/pe.ts';
import { autoitScript } from '../formats/autoit.ts';
import { innoSetup, isInnoUninstaller } from '../formats/inno.ts';
import { DotNet } from '../managed/dotnet.ts';
import { plural } from '../util/cut.ts';
import { WalkGaps } from './walk.ts';
import { burpSaved, harParse, harSaved, mhtmlSaved, savedArchive, webarchiveSaved } from '../web/saved.ts';
import { mitmSaved, sazSaved } from '../formats/captures.ts';
import { parsePlistAny } from '../util/files.ts';
import { followedBy } from '../util/scan.ts';

export interface Entry { path: string; size: number; dir?: boolean; link?: string; encrypted?: boolean; method?: string; mode?: number; mtime?: number; read: () => Buffer }
export interface Archive { type: string; entries: Entry[]; notes: string[]; meta?: any }

export interface OpenOpts { password?: string; /** following volumes of a split archive */ volumes?: Buffer[] }
/** Read beyond the limits of a damaged file: a clear message rather than the internal error. */
const clean = (e: any): any => (e?.code === 'ERR_OUT_OF_RANGE' || e?.code === 'ERR_BUFFER_OUT_OF_BOUNDS' || (e instanceof RangeError && !/beyond the limits/.test(e.message)) || e instanceof TypeError ? new C.CodecError('truncated or damaged data') : e);
export function openArchive(b: Buffer, type: string, name = '', o: OpenOpts = {}): Archive | null {
  try {
    let a = openAny(b, type, name, o);
    // NSIS installer: Windows executable carrying the signature
    if (!a && (type === 'pe' || type === 'dotnet') && nsisAt(b) > 0) a = nsis(b);
    if (!a && (type === 'pe' || type === 'elf') && isUpx(b)) a = upxArchive(b);
    // deno compile executable: virtual files, remote modules and metadata
    // Executable built by LabVIEW: RSRC containers stored in its resources
    if (!a && type === 'pe' && rsrcAll(b).length) a = labviewArchive(b);
    // Embedded application (.NET single-file, Node SEA, Bun, pkg, nexe, AutoHotkey, AutoIt, Inno Setup, Burn, Delphi, PS2EXE, .NET resources), OneNote, .a3x, Inno setup-0
    if (!a && /^(pe|elf|macho|dotnet)$/.test(type)) { const pk = packedOf(b, type); if (pk) a = { type: pk.kind, entries: lazyEntries(pk), notes: pk.anomalies }; }
    if (!a && type === 'innosetup') { const pk = innoSetup(b); if (pk) a = { type: pk.kind, entries: lazyEntries(pk), notes: pk.anomalies }; }
    if (!a && type === 'a3x') { const pk = autoitScript(b); if (pk) a = { type: pk.kind, entries: lazyEntries(pk), notes: pk.anomalies }; }
    if (!a && type === 'one') { const pk = oneNote(b, (d) => identify(d, '')); a = { type: pk.kind, entries: lazyEntries(pk), notes: pk.anomalies }; }
    if (!a && (type === 'pe' || type === 'elf' || type === 'macho') && denoAt(b) >= 0) { const r = denoStandalone(b); a = { type: 'deno compile', entries: r.files.map((q) => ({ path: q.path, size: q.size, method: q.role, read: () => b.subarray(q.off, q.off + q.size) })), notes: r.anomalies }; }
    if (a) for (const e of a.entries) { const f = e.read; e.read = () => { try { return f(); } catch (x) { throw clean(x); } }; }
    return a;
  } catch (e) { throw clean(e); }
}
function openAny(b: Buffer, type: string, name: string, o: OpenOpts): Archive | null {
  switch (type) {
    case 'zip': case 'apk': case 'aab': case 'apks': case 'ipa': case 'hap': case 'jar': case 'war': case 'docx': case 'xlsx': case 'pptx': case 'ooxml': case 'nupkg': case 'appx': case 'vsix': case 'whl': case 'epub': case 'odf': case 'xpi': case 'pt': case 'keras': case 'mlpackage': case 'mlnet': case 'dl4j': case 'pwtrace': case 'npz': case 'sigrok': return zip(b, o.password);
    case 'crx': { const n = b.readUInt32LE(4) === 3 ? 12 + b.readUInt32LE(8) : 16 + b.readUInt32LE(8) + b.readUInt32LE(12); return zip(b.subarray(n), o.password); }
    case 'tar': return tar(b);
    case 'linux': return kernelArchive(b);
    case 'ohpkg': return { ...tar(C.gunzip(b)), type: 'HarmonyOS library (HAR)' };
    case 'gzip': return single('gzip', name.replace(/\.(gz|tgz)$/i, (m) => (/tgz/i.test(m) ? '.tar' : '')) || 'content', () => C.gunzip(b), b);
    case 'bzip2': return single('bzip2', name.replace(/\.(bz2|tbz2?)$/i, '') || 'content', () => C.bunzip2(b), b);
    case 'xz': return single('xz', name.replace(/\.(xz|txz)$/i, '') || 'content', () => C.xz(b), b);
    case 'lzma': return single('lzma', name.replace(/\.lzma$/i, '') || 'content', () => C.lzmaAlone(b), b);
    case 'zstd': return single('zstd', name.replace(/\.zst$/i, '') || 'content', () => C.zstd(b), b);
    case 'lz4': case 'lz4legacy': return single('lz4', name.replace(/\.lz4$/i, '') || 'content', () => C.lz4Frame(b), b);
    case 'zlib': return single('zlib', 'content', () => C.inflateTolerant(b, 'zlib'), b);
    case 'ar': return ar(b);
    case 'cpio': return cpio(b);
    case 'asar': return asar(b);
    case 'rpm': return rpm(b);
    case 'cab': return cab(b);
    case 'squashfs': return squashfs(b);
    case 'uimage': return uimage(b);
    case 'dtb': return fit(b);
    case 'bootimg': return bootimg(b);
    case 'sparse': return single('sparse', 'image.raw', () => sparse(b), b);
    case 'ihex': return single('ihex', 'image.bin', () => ihex(b).data, b, () => ihex(b).meta);
    case 'srec': return single('srec', 'image.bin', () => srec(b).data, b, () => srec(b).meta);
    case 'uf2': return single('uf2', 'image.bin', () => uf2(b).data, b, () => uf2(b).meta);
    case 'iso': return iso(b);
    case 'pck': return godot(b);
    case '7z': return sevenZip(o.volumes?.length ? Buffer.concat([b, ...o.volumes]) : b, o.password);
    case 'rar': return rar(b, o.password, o.volumes);
    case 'lzip': return single('lzip', name.replace(/\.(lz|tlz)$/i, (m) => (/tlz/i.test(m) ? '.tar' : '')) || 'content', () => lzip(b), b);
    case 'lzop': { const l = lzopFiles(b), seen = new Map<string, number>(); return { type: 'lzop', entries: l.map((f, i) => { let n = f.name || (l.length === 1 ? name.replace(/\.lzo$/i, '') : '') || `content${l.length > 1 ? i : ''}`; const k = seen.get(n) ?? 0; seen.set(n, k + 1); if (k) n += ` (${k + 1})`; return { path: n, size: f.data.length, read: () => f.data }; }), notes: [] }; }
    case 'arc': return arc(b);
    case 'upx': return upxArchive(b);
    case 'compress': return single('compress', name.replace(/\.(Z|taz)$/i, (m) => (/taz/i.test(m) ? '.tar' : '')) || 'content', () => unlzw(b), b);
    case 'szdd': case 'kwaj': return single(type, name.replace(/_$/, '') || 'content', () => szdd(b).data, b);
    case 'lha': return lha(b);
    case 'arj': return arj(b);
    case 'xar': return xar(b);
    case 'pbzx': return single('pbzx', 'Payload.cpio', () => pbzx(b), b);
    case 'aar': return appleArchive(b);
    case 'warc': return warc(b);
    case 'har': return savedArchive(harSaved(harParse(b)), 'HAR capture');
    case 'mitm': { const m = mitmSaved(b); return savedArchive(m.list, 'mitmproxy capture', m.others.length ? [`${plural(m.others.length, 'other flow')} (TCP, DNS, WebSocket): see har`] : []); }
    case 'saz': return savedArchive(sazSaved(new Map((zip(b, o.password)?.entries ?? []).map((e) => [e.path, e.read]))), 'Fiddler capture');
    case 'burp': return savedArchive(burpSaved(b.toString('latin1')), 'Burp Suite export');
    case 'mhtml': { const m = mhtmlSaved(b); return savedArchive(m.list, 'MHTML page', m.from ? [`saved from ${m.from}${m.date ? ` on ${m.date}` : ''}`] : []); }
    case 'webarchive': return savedArchive(webarchiveSaved(parsePlistAny(b)), 'Safari web archive');
    case 'cramfs': return F.cramfs(b);
    case 'romfs': return F.romfs(b);
    case 'jffs2': return F.jffs2(b);
    case 'ext': return F.ext(b);
    case 'fat': return F.fat(b);
    case 'ntfs': return F.ntfs(b);
    case 'ubi': return F.ubi(b);
    case 'trx': return F.trx(b);
    case 'gpt': case 'mbr': return diskArchive(type, rawDisk(b));
    case 'qcow2': return diskArchive(type, qcow2(b));
    case 'vdi': return diskArchive(type, vdi(b));
    case 'vmdk': return diskArchive(type, vmdk(b));
    case 'vhd': return diskArchive(type, vhd(b));
    case 'vhdx': return diskArchive(type, vhdx(b));
    case 'ewf': return diskArchive(type, ewf(b));
    case 'apm': return dmg(b);
    case 'exfat': return exfat(b);
    case 'xfs': return xfs(b);
    case 'f2fs': return f2fs(b);
    case 'vdex': return vdex(b);
    case 'dfuse': return dfuse(b);
    case 'ifd': return intelFlash(b);
    case 'optionrom': return pciRom(b);
    case 'img3': return img3(b);
    case 'amicap': return amiCapsule(b);
    case 'gbl': return gecko(b);
    case 'zoo': return zoo(b);
    case 'bnk': return wwise(b);
    case 'fsb': return fmod(b);
    case 'bsa': return bethesda(b);
    case 'ncch': case 'ncsd': return n3ds(b);
    case 'eml': return mailArchive(b, false);
    case 'mbox': return mailArchive(b, true);
    case 'msg': return msgArchive(b);
    case 'tnef': return tnefArchive(b);
    case 'rtf': return rtfArchive(b);
    case 'woff': return woffArchive(b);
    case 'ttc': return ttcArchive(b);
    case 'ico': case 'cur': case 'icns': return iconArchive(b, type);
    case 'mobi': return palmArchive(b);
    case 'swf': { const w = new Swf(b); return { type: 'swf', entries: w.files().map((q) => { let d: Buffer | undefined; const get = () => (d ??= q.data()); return { path: q.name, size: 0, method: q.info, read: get }; }), notes: [] }; }
    case 'snappy': return single('snappy', name.replace(/\.(sz|snappy)$/i, '') || 'content', () => C.snappyFramed(b), b);
    case 'sparseimage': return sparseImage(b);
    case 'dmg': return dmg(b);
    case 'hfsplus': return hfsPlus(b);
    case 'apfs': return apfs(b);
    case 'im4p': case 'img4': return im4p(b);
    case 'ota': return otaPayload(b);
    case 'super': return superImage(b);
    case 'erofs': return erofs(b);
    case 'vendorboot': return vendorBoot(b);
    case 'dtbo': return dtbo(b);
    case 'ab': return adbBackup(b, o.password);
    case 'unityfs': return unityFs(b);
    case 'pak': return quakePak(b);
    case 'wad': return doomWad(b);
    case 'vpk': return valveVpk(b);
    case 'wxapkg': return wxapkg(b);
    case 'nds': { const r = ndsLayout(b); return { type: 'nds', entries: r.files.map((f) => ({ path: f.path, size: f.size, method: f.role, read: () => b.subarray(f.off, f.off + f.size) })), notes: r.anomalies }; }
    case 'md': { const m = mdImage(b), smd = m !== b; return { type: smd ? 'Mega Drive (SMD)' : 'Mega Drive', entries: [['vectors.bin', 0, 0x100], ['header.bin', 0x100, 0x100], ['program.bin', 0, m.length]].filter(([, o, n]) => (o as number) + (n as number) <= m.length).map(([p, o, n]) => ({ path: p as string, size: n as number, method: smd ? 'deinterleaved' : undefined, read: () => m.subarray(o as number, (o as number) + (n as number)) })), notes: smd ? ['SMD dump: contents flattened (linear image)'] : [] }; }
    case 'n64': { const d = n64Image(b), sw = d !== b; return { type: 'Nintendo 64', entries: [['header.bin', 0, 0x40], ['ipl3.bin', 0x40, 0xfc0], ['program.z64', 0, d.length]].filter(([, o, n]) => (o as number) + (n as number) <= d.length).map(([p, o, n]) => ({ path: p as string, size: n as number, method: sw ? 'converted to big-endian' : undefined, read: () => d.subarray(o as number, (o as number) + (n as number)) })), notes: sw ? ['ROM with another byte order: contents converted to big-endian (.z64)'] : [] }; }
    case 'dds': case 'ktx': case 'glb': case 'bink': case 'vkcache': { const r = ({ dds, ktx, glb, bink, vkcache: vkPipelineCache } as Record<string, (x: Buffer) => AssetInfo>)[type](b); return { type, entries: r.regions.map((q) => ({ path: q.path, size: q.size, read: () => b.subarray(q.off, q.off + q.size) })), notes: r.anomalies }; }
    case 'labview': return labviewArchive(b);
    case 'wav': return xmaChunks(b);
    case 'pfs0': return pfs0(b);
    case 'xci': return xci(b);
    case 'chm': return chm(b);
    case 'nsis': return nsis(b);
    case 'wim': return wim(b);
    case 'yaffs': return yaffs(b);
    case 'ubifs': return ubifs(b);
    case 'minix': return minix(b);
    case 'ufs': return ufs(b);
    case 'lvm2': return lvm(b);
    case 'btrfsstream': return btrfsStream(b);
    case 'uzip': return single('uzip', 'image.raw', () => uzip(b), b);
    case 'partclone': return partclone(b);
    case 'minifs': return miniFs(b);
    case 'bom': return carArchive(b);
    case 'lzfse': return single('lzfse', name.replace(/\.lzfse$/i, '') || 'content', () => lzfse(b), b);
    case 'uefi': case 'uefifv': case 'uefivol': return new Uefi(b).archive();
    case 'pdf': return new Pdf(b).archive();
    case 'ole': case 'msi': case 'doc': case 'xls': case 'ppt': return new Ole(b).archive();
    default: return vendorArchive(type, b);
  }
}
/** A kernel image as a container: the decompressed kernel, its configuration and its symbols (System.map). */
function kernelArchive(b: Buffer): Archive {
  const k = unwrapKernel(b); if (!k) return { type: 'linux', entries: [], notes: ['no kernel could be decompressed from this image'] };
  const cfg = ikconfig(k.image), sym = kernelSymbols(k), entries: Entry[] = [];
  if (k.image !== b) entries.push({ path: k.form === 'raw image' ? 'Image' : 'vmlinux', size: k.image.length, method: k.compression, read: () => k.image });
  if (cfg) entries.push({ path: 'config', size: Buffer.byteLength(cfg), read: () => Buffer.from(cfg) });
  if (sym) { const map = Buffer.from(sym.syms.map((y) => `${(sym.base + BigInt(y.off)).toString(16).padStart(sym.base > 0xffffffffn ? 16 : 8, '0')} ${y.type} ${y.name}`).join('\n') + '\n'); entries.push({ path: 'System.map', size: map.length, read: () => map }); }
  return { type: 'linux', entries, notes: [...k.notes, ...(sym?.notes ?? [])], meta: { kind: k.kind, release: k.release } };
}
function single(type: string, path: string, read: () => Buffer, b: Buffer, meta?: () => any): Archive { let cache: Buffer | undefined; const r = () => (cache ??= read()); let size = 0; try { if (b.length < 64 << 20) size = r().length; } catch { /* unknown size */ } return { type, entries: [{ path, size, read: r }], notes: [], meta: meta?.() }; }

// ---------- ZIP ----------
export function zip(b: Buffer, password?: string): Archive {
  const notes: string[] = [], entries: Entry[] = [];
  let e = -1;
  for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) if (b.readUInt32LE(i) === 0x06054b50) { e = i; break; }
  const method = (m: number) => ({ 0: 'stored', 8: 'deflate', 9: 'deflate64', 12: 'bzip2', 14: 'lzma', 93: 'zstd', 95: 'xz', 99: 'AES' })[m] ?? `#${m}`;
  const data = (lo: number, cs: number, us: number, m: number, name: string, x: { fl: number; crc: number; time: number; aes?: { strength: number; method: number; v: number } }): Buffer => {
    if (lo + 30 > b.length || b.readUInt32LE(lo) !== 0x04034b50) throw new C.CodecError(`ZIP: local header missing for ${name}`);
    const o = lo + 30 + b.readUInt16LE(lo + 26) + b.readUInt16LE(lo + 28);
    let raw = b.subarray(o, o + cs);
    if (x.fl & 1) {
      if (password === undefined) throw new C.CodecError('encrypted entry: give the password (password)');
      if (x.aes) { raw = zipAes(raw, password, x.aes.strength); m = x.aes.method; } else raw = zipCrypto(raw, password, x.fl & 8 ? (x.time >> 8) & 255 : x.crc >>> 24);
    }
    const r = unpackZip(raw, us, m);
    if (x.crc && !(x.aes && x.aes.v === 2) && crc32(r) !== x.crc) throw new C.CodecError(`${name}: wrong checksum`);
    return r;
  };
  const unpackZip = (raw: Buffer, us: number, m: number): Buffer => {
    if (us > 1 << 30) throw new C.CodecError('ZIP: entry too large');
    switch (m) { case 0: return raw; case 8: return C.inflateRaw(raw); case 9: return inflate64(raw, us); case 12: return C.bunzip2(raw); case 14: return C.lzmaRaw(raw.subarray(4 + raw.readUInt16LE(2)), raw[4], us); case 93: return C.zstd(raw); case 95: return C.xz(raw); default: throw new C.CodecError(`ZIP: method ${method(m)} not supported`); }
  };
  if (e >= 0) {
    let n = b.readUInt16LE(e + 10), off = b.readUInt32LE(e + 16), size = b.readUInt32LE(e + 12), endCd = e;
    // The 64-bit record can be there even when the 32-bit fields are enough (PyTorch writes it always)
    if (e >= 20 && b.readUInt32LE(e - 20) === 0x07064b50) { let z = Number(b.readBigUInt64LE(e - 12)); if (!(z + 56 <= b.length && b.readUInt32LE(z) === 0x06064b50) && e >= 76 && b.readUInt32LE(e - 76) === 0x06064b50) z = e - 76; if (z + 56 <= b.length && b.readUInt32LE(z) === 0x06064b50) { endCd = z; n = Number(b.readBigUInt64LE(z + 32)); size = Number(b.readBigUInt64LE(z + 40)); off = Number(b.readBigUInt64LE(z + 48)); } }
    // Prefixed data (self-extracting executable): the directory is then not at the announced offset
    const there = off + 4 <= b.length && b.readUInt32LE(off) === 0x02014b50, before = endCd - size - off, shift = !there && before > 0 && before < b.length ? before : 0;
    if (shift) notes.push(`${plural(shift, 'byte')} precede the archive`);
    let p = off + shift;
    for (let i = 0; i < n && p + 46 <= b.length && b.readUInt32LE(p) === 0x02014b50; i++) {
      const fl = b.readUInt16LE(p + 8), m = b.readUInt16LE(p + 10), nl = b.readUInt16LE(p + 28), xl = b.readUInt16LE(p + 30), cl = b.readUInt16LE(p + 32), attr = b.readUInt32LE(p + 38);
      let cs = b.readUInt32LE(p + 20), us = b.readUInt32LE(p + 24), lo = b.readUInt32LE(p + 42);
      const nm = b.toString(fl & 0x800 ? 'utf8' : 'latin1', p + 46, p + 46 + nl);
      for (let q = p + 46 + nl; q + 4 <= p + 46 + nl + xl;) { const id = b.readUInt16LE(q), sz = b.readUInt16LE(q + 2); if (id === 1) { let r = q + 4; if (us === 0xffffffff) { us = Number(b.readBigUInt64LE(r)); r += 8; } if (cs === 0xffffffff) { cs = Number(b.readBigUInt64LE(r)); r += 8; } if (lo === 0xffffffff) lo = Number(b.readBigUInt64LE(r)); } q += 4 + sz; }
      const local = lo + shift, mode = attr >>> 16, info: { fl: number; crc: number; time: number; aes?: { strength: number; method: number; v: number } } = { fl, crc: b.readUInt32LE(p + 16), time: b.readUInt16LE(p + 12) };
      for (let q = p + 46 + nl; q + 4 <= p + 46 + nl + xl;) { const id = b.readUInt16LE(q), sz = b.readUInt16LE(q + 2); if (id === 0x9901 && sz >= 7) info.aes = { v: b.readUInt16LE(q + 4), strength: b[q + 8], method: b.readUInt16LE(q + 9) }; q += 4 + sz; }
      entries.push({ path: nm, size: us, dir: nm.endsWith('/'), encrypted: !!(fl & 1), method: method(m), mode, link: (mode & 0xf000) === 0xa000 ? 'link' : undefined, read: () => data(local, cs, us, m, nm, info) });
      p += 46 + nl + xl + cl;
    }
  } else {
    notes.push('central directory missing: sequential reading');
    for (let p = b.indexOf('PK\x03\x04', 0, 'latin1'); p >= 0 && p + 30 <= b.length;) { const m = b.readUInt16LE(p + 8), cs = b.readUInt32LE(p + 18), us = b.readUInt32LE(p + 22), nl = b.readUInt16LE(p + 26), xl = b.readUInt16LE(p + 28), nm = b.toString('latin1', p + 30, p + 30 + nl), lo = p; entries.push({ path: nm, size: us, dir: nm.endsWith('/'), method: method(m), read: () => data(lo, cs, us, m, nm, { fl: b.readUInt16LE(lo + 6), crc: b.readUInt16LE(lo + 6) & 8 ? 0 : b.readUInt32LE(lo + 14), time: b.readUInt16LE(lo + 10) }) }); p = b.indexOf('PK\x03\x04', p + 30 + nl + xl + cs, 'latin1'); }
  }
  return { type: 'zip', entries, notes };
}
// ---------- TAR / AR / CPIO / RPM ----------
export function tar(b: Buffer): Archive {
  const entries: Entry[] = [], notes: string[] = [];
  let long = '', longLink = '', pax: Record<string, string> = {}, global: Record<string, string> = {}, sparse00: [number, number][] = [], zeros = 0;
  const z = (d: Buffer) => { const i = d.indexOf(0); return d.toString('utf8', 0, i < 0 ? d.length : i); };
  /** Sparse file: chunks (position, length) put back into the real size. */
  const build = (data: Buffer, map: [number, number][], real: number): Buffer => { if (real > 1 << 30) throw new C.CodecError('sparse file too large'); const out = Buffer.alloc(real); let p = 0; for (const [o, n] of map) { data.copy(out, o, p, p + n); p += n; } return out; };
  for (let p = 0; p + 512 <= b.length;) {
    const h = b.subarray(p, p + 512);
    if (h.every((x) => x === 0)) { if (++zeros >= 2) break; p += 512; continue; }
    zeros = 0;
    const str = (o: number, n: number) => z(h.subarray(o, o + n)), oct = (o: number, n: number) => (h[o] & 0x80 ? Number(BigInt('0x' + h.subarray(o + 1, o + n).toString('hex'))) : parseInt(str(o, n).trim() || '0', 8));
    const type = String.fromCharCode(h[156] || 48), ex = { ...global, ...pax }, size = Number(/[xgLK]/.test(type) ? oct(124, 12) : ex.size ?? oct(124, 12));
    let at = p + 512;
    if (!Number.isFinite(size) || size < 0) break;
    const sum = h.reduce((q, v, i) => q + (i >= 148 && i < 156 ? 32 : v), 0), want = parseInt(str(148, 8).trim() || '0', 8);
    if (sum !== want) { notes.push(`damaged header at 0x${p.toString(16)}`); break; }
    if (type === 'L') long = z(b.subarray(at, at + size));
    else if (type === 'K') longLink = z(b.subarray(at, at + size));
    else if (type === 'x' || type === 'g') {
      const m: Record<string, string> = {};
      sparse00 = [];
      let off = 0;
      for (let q = at; q < at + size;) { const sp = b.indexOf(32, q), n = Number(b.toString('latin1', q, sp)); if (!(n > 0) || sp < 0) break; const rec = b.toString('utf8', sp + 1, q + n - 1), i = rec.indexOf('='), k = rec.slice(0, i), v = rec.slice(i + 1); if (k === 'GNU.sparse.offset') off = Number(v); else if (k === 'GNU.sparse.numbytes') sparse00.push([off, Number(v)]); m[k] = v; q += n; }
      if (type === 'g') global = { ...global, ...m }; else pax = m;
    } else {
      let next = at + Math.ceil(size / 512) * 512, map: [number, number][] | null = null, real = size, dsize = size;
      if (type === 'S') {
        map = [];
        const take = (d: Buffer, o: number, n: number) => { for (let i = 0; i < n; i++) { const f = d.subarray(o + i * 24, o + i * 24 + 12), l = d.subarray(o + i * 24 + 12, o + i * 24 + 24), v = (x: Buffer) => (x[0] & 0x80 ? Number(BigInt('0x' + x.subarray(1).toString('hex'))) : parseInt(z(x).trim() || '0', 8)); if (!f[0] && !l[0]) break; map!.push([v(f), v(l)]); } };
        take(h, 386, 4);
        real = oct(483, 12);
        for (let more = h[482]; more && at + 512 <= b.length;) { const d = b.subarray(at, at + 512); take(d, 0, 21); more = d[504]; at += 512; next += 512; }
      } else if (ex['GNU.sparse.major'] === '1') {
        // Version 1.0: the map precedes the data, one number per line
        let q = at;
        const num = () => { const e2 = b.indexOf(10, q), v = Number(b.toString('latin1', q, e2)); q = e2 + 1; return v; }, n = num();
        map = [];
        for (let i = 0; i < n && i < 1_000_000; i++) { const o = num(); map.push([o, num()]); }
        const used = Math.ceil((q - at) / 512) * 512;
        at += used; dsize -= used;
        real = Number(ex['GNU.sparse.realsize'] ?? 0);
      } else if (ex['GNU.sparse.map']) { const v = ex['GNU.sparse.map'].split(',').map(Number); map = []; for (let i = 0; i + 1 < v.length; i += 2) map.push([v[i], v[i + 1]]); real = Number(ex['GNU.sparse.size'] ?? ex['GNU.sparse.realsize'] ?? 0); }
      else if (sparse00.length) { map = sparse00; real = Number(ex['GNU.sparse.size'] ?? 0); }
      const pre = str(257, 5) === 'ustar' && h[262] === 0 ? str(345, 155) : '', name = (ex['GNU.sparse.name'] || long || ex.path || (pre ? `${pre}/` : '') + str(0, 100)).replace(/^(\.\/)+/, ''), from = at, sm = map, link = type === '1' || type === '2' ? longLink || ex.linkpath || str(157, 100) : undefined;
      if (name && name !== '.') entries.push({ path: name, size: type === '5' || link ? 0 : sm ? real : size, dir: type === '5' || (type === '0' && name.endsWith('/')), link, method: sm ? 'sparse' : undefined, mode: oct(100, 8), mtime: ex.mtime ? Number(ex.mtime) : oct(136, 12), read: () => (sm ? build(b.subarray(from, from + dsize), sm, real) : b.subarray(from, from + size)) });
      long = ''; longLink = ''; pax = {}; sparse00 = [];
      p = next;
      continue;
    }
    p = at + Math.ceil(size / 512) * 512;
  }
  const unity = unityPaths(entries);
  if (unity) notes.push(unity);
  return { type: unity ? 'tar (Unity package)' : 'tar', entries, notes };
}
/**
 * Unity package (.unitypackage, tar under gzip): “<guid>/asset”, “asset.meta” and “preview.png” take the path
 *  written in “<guid>/pathname” (first line); the pathname files remain, they keep the GUID → path link.
 */
function unityPaths(entries: Entry[]): string | null {
  const re = /^([0-9a-f]{32})\/(asset|asset\.meta|pathname|preview\.png)$/, files = entries.filter((e) => !e.dir);
  if (!files.length || !files.every((e) => re.test(e.path)) || !files.some((e) => e.path.endsWith('/pathname'))) return null;
  const pn = new Map<string, string>();
  let unread = 0;
  for (const e of files) { const m = e.path.match(re)!; if (m[2] !== 'pathname') continue; try { const t = e.read().toString('utf8').split(/\r?\n/)[0].trim(); if (t) pn.set(m[1], t); } catch { unread++; } }
  let renamed = 0;
  for (const e of entries) {
    const m = e.path.match(re), real = m && m[2] !== 'pathname' ? pn.get(m[1]) : undefined;
    if (!m || !real) continue;
    e.path = m[2] === 'asset' ? real : m[2] === 'asset.meta' ? `${real}.meta` : `${real}.preview.png`;
    renamed++;
  }
  return `Unity package: ${plural(pn.size, 'named asset')}, ${plural(renamed, 'entry', 'entries')} renamed from their pathname file${unread ? `, ${plural(unread, 'unreadable pathname')}` : ''}`;
}
/** LabVIEW containers (RSRC) of a file: each section, decoded when it is zlib, raw otherwise. */
function labviewArchive(b: Buffer): Archive {
  const found = rsrcAll(b), entries: Entry[] = [], notes: string[] = [];
  for (const at of found) {
    const r = rsrc(b, at), pre = found.length > 1 ? `rsrc_${at.toString(16)}/` : '';
    notes.push(...r.anomalies);
    for (const s of r.sections) entries.push({ path: `${pre}${s.block}/${s.index}${s.name ? `_${s.name}` : ''}.bin`, size: s.decoded ?? s.size, method: s.coding === 'none' ? undefined : s.coding, read: () => (s.coding === 'zlib' ? C.inflate(b.subarray(s.off + 4, s.off + s.size)) : b.subarray(s.off, s.off + s.size)) });
  }
  if (found.length > 1) notes.push(`${found.length} RSRC containers in this file`);
  return { type: 'labview', entries, notes };
}
/**
 * RIFF WAVE in XMA or XMA2: each chunk of the form becomes an entry (opaque content, never decoded);
 *  the other WAVEs have no archive view.
 */
function xmaChunks(b: Buffer): Archive | null {
  if (b.length < 20 || b.toString('latin1', 0, 4) !== 'RIFF' || b.toString('latin1', 8, 12) !== 'WAVE') return null;
  const end = Math.min(b.length, 8 + b.readUInt32LE(4)), entries: Entry[] = [], notes: string[] = [];
  // XMA: fmt chunk 0x165 (XMA) or 0x166 (XMA2), fmt that contains an XMA2WAVEFORMAT, or “XMA2” chunk
  let kind = '';
  for (let p = 12, k = 0; p + 8 <= end && k < 10_000; k++) {
    const id = b.toString('latin1', p, p + 4), n = b.readUInt32LE(p + 4);
    if (id === 'fmt ' && n >= 2 && p + 10 <= b.length) { const tag = b.readUInt16LE(p + 8); if (tag === 0x165) kind ||= 'XMA'; else if (tag === 0x166 || ((b[p + 8] === 3 || b[p + 8] === 4) && n >= 40)) kind = 'XMA2'; }
    else if (id === 'XMA2') kind = 'XMA2';
    p += 8 + n + (n & 1);
  }
  if (!kind) return null;
  const tag = kind === 'XMA2' ? 0x166 : 0x165;
  let p = 12, i = 0;
  for (; p + 8 <= end; i++) {
    const id = b.toString('latin1', p, p + 4), n = b.readUInt32LE(p + 4), o = p + 8;
    if (o + n > end) { notes.push(`chunk at 0x${p.toString(16)} going past the end of the RIFF form: not listed`); break; }
    const name = /^[A-Za-z0-9 ]{4}$/.test(id) ? id.trim() : 'block';
    entries.push({ path: `chunks/${String(i).padStart(2, '0')}_${name}.bin`, size: n, read: () => b.subarray(o, o + n) });
    if (n & 1 && o + n === end) notes.push(`odd-sized chunk “${name}” without a padding byte at the end of the form`);
    p = o + n + (n & 1);
  }
  if (p < end && p + 8 > end) notes.push('partial chunk header at the end of the form: unknown coverage');
  if (8 + b.readUInt32LE(4) > b.length) notes.push(`RIFF form declared over ${plural(8 + b.readUInt32LE(4), 'byte')}, file of ${b.length}`);
  else if (b.length > end) notes.push(`${plural(b.length - end, 'byte')} after the end of the RIFF form`);
  return { type: tag === 0x166 ? 'RIFF XMA2' : 'RIFF XMA', entries, notes };
}
/**
 * “ar” archive: GNU (“//” table, “/n” names), BSD (“#1/n”), Microsoft (.lib: NUL-terminated long names,
 *  two linker members), GNU thin archives (“!<thin>”: the members designate external files,
 *  never opened; “/n:m”: member of a nested archive). The symbol tables are counted separately.
 */
export function ar(b: Buffer): Archive {
  const entries: Entry[] = [], notes: string[] = [], thin = b.toString('latin1', 0, 8) === '!<thin>\n';
  let names: Buffer | undefined, symtabs = 0, extern = 0, nestedRefs = 0;
  const longName = (off: number): string | undefined => {
    if (!names || off >= names.length) return undefined;
    // Microsoft: table whose last byte is NUL, NUL-terminated strings; GNU: “name/\n”
    const ms = names[names.length - 1] === 0;
    let e = off;
    while (e < names.length && names[e] !== 0 && !(names[e] === 0x0a && !ms)) e++;
    return names.toString('utf8', off, e).replace(/\/$/, '');
  };
  for (let p = 8; p + 60 <= b.length;) {
    if (b[p + 58] !== 0x60 || b[p + 59] !== 0x0a) { notes.push(`malformed member header at 0x${p.toString(16)}: reading stopped, the rest is not listed`); break; }
    let nm = b.toString('latin1', p, p + 16).trimEnd();
    const size = Number(b.toString('latin1', p + 48, p + 58).trim());
    if (!Number.isFinite(size) || size < 0) { notes.push(`unreadable size at 0x${p.toString(16)}: reading stopped`); break; }
    const field = (o: number, n: number, base: number) => { const s = b.toString('latin1', p + o, p + o + n).trim(); const v = parseInt(s, base); return s && Number.isFinite(v) ? v : undefined; };
    const mtime = field(16, 12, 10), mode = field(40, 8, 8);
    let at = p + 60, n = size, nested: number | undefined;
    const table = nm === '//' || nm === '/' || nm === '/SYM64/';
    if (nm === '//') names = b.subarray(at, at + size);
    else if (nm.startsWith('#1/')) { const l = Number(nm.slice(3)); nm = b.toString('utf8', at, at + l).replace(/(?<!\0)\0+$/, ''); at += l; n -= l; }
    else if (/^\/\d+(:\d+)?$/.test(nm)) { const m = nm.match(/^\/(\d+)(?::(\d+))?$/)!, ln = longName(Number(m[1])); if (m[2] !== undefined) { nested = Number(m[2]); nestedRefs++; } nm = ln ?? nm; if (ln === undefined) notes.push(`long name ${nm} outside the name table`); }
    else nm = nm.replace(/\/$/, '');
    const isSym = table && nm !== '//' || /^__\.SYMDEF( SORTED)?$|^__\.SYMDEF_64( SORTED)?$/.test(nm);
    // In a thin archive, only the symbol and name tables are stored
    const stored = !thin || table || isSym;
    if (isSym) symtabs++;
    else if (!table && nm) {
      const path = nm, from = at, len = n;
      if (stored) entries.push({ path, size: len, mode, mtime, read: () => b.subarray(from, from + len) });
      else { extern++; entries.push({ path, size: len, mode, mtime, method: nested !== undefined ? `external file, member at ${nested} in the nested archive` : 'external file (thin archive)', read: () => { throw new C.CodecError(`thin archive: “${path}” is an external file, not stored in the archive (nothing outside the archive is opened)`); } }); }
    }
    p = p + 60 + (stored ? size + (size & 1) : 0);
  }
  if (symtabs) notes.push(`${plural(symtabs, 'symbol table')} (counted separately, not listed)`);
  if (thin) notes.push(`GNU thin archive: ${plural(extern, 'member')} designate external files, only declared (path, size), never opened${nestedRefs ? `; ${plural(nestedRefs, 'member')} of nested archives` : ''}`);
  return { type: thin ? 'thin ar' : 'ar', entries, notes };
}
export function cpio(b: Buffer): Archive {
  const entries: Entry[] = [];
  for (let p = 0; p + 76 <= b.length;) {
    const mg = b.toString('latin1', p, p + 6);
    let nl: number, size: number, mode: number, hs: number, al: number;
    if (mg === '070701' || mg === '070702') { const h = (i: number) => parseInt(b.toString('latin1', p + 6 + i * 8, p + 14 + i * 8), 16); mode = h(1); size = h(6); nl = h(11); hs = 110; al = 4; }
    else if (mg === '070707') { const o = (x: number, n: number) => parseInt(b.toString('latin1', p + x, p + x + n), 8); mode = o(18, 6); nl = o(59, 6); size = o(65, 11); hs = 76; al = 1; }
    else if (b.readUInt16LE(p) === 0x71c7) { mode = b.readUInt16LE(p + 6); nl = b.readUInt16LE(p + 20); size = b.readUInt16LE(p + 22) * 65536 + b.readUInt16LE(p + 24); hs = 26; al = 2; }
    else break;
    const name = b.toString('utf8', p + hs, p + hs + nl - 1), at = p + Math.ceil((hs + nl) / al) * al;
    if (name === 'TRAILER!!!') { const nx = b.indexOf('0707', at); if (nx > 0 && nx - at < 4096) { p = nx; continue; } break; }
    const t = mode & 0xf000, sz = size, o = at;
    entries.push({ path: name.replace(/^\.?\//, ''), size, dir: t === 0x4000, link: t === 0xa000 ? b.toString('utf8', at, at + size) : undefined, mode, read: () => b.subarray(o, o + sz) });
    p = at + Math.ceil(size / al) * al;
  }
  return { type: 'cpio', entries: entries.filter((e) => e.path && e.path !== '.'), notes: [] };
}
function rpm(b: Buffer): Archive {
  let p = 96;
  const header = () => { const n = b.readUInt32BE(p + 8), s = b.readUInt32BE(p + 12); const at = p + 16 + n * 16; const tags: Record<number, string> = {}; for (let i = 0; i < n; i++) { const q = p + 16 + i * 16, t = b.readUInt32BE(q), ty = b.readUInt32BE(q + 4), o = b.readUInt32BE(q + 8); if (ty === 6) { const z = b.indexOf(0, at + o); tags[t] = b.toString('utf8', at + o, z); } } p = at + s; return tags; };
  header();
  p = Math.ceil(p / 8) * 8;
  const t = header(), pl = b.subarray(p), id = identify(pl).type;
  const raw = id === 'gzip' ? C.gunzip(pl) : id === 'xz' ? C.xz(pl) : id === 'zstd' ? C.zstd(pl) : id === 'bzip2' ? C.bunzip2(pl) : id === 'lzma' ? C.lzmaAlone(pl) : pl;
  return { ...cpio(Buffer.from(raw)), type: 'rpm', meta: { name: t[1000], version: t[1001], edition: t[1002], summary: t[1004], license: t[1014], compression: id } };
}
// ---------- ASAR ----------
export function asar(b: Buffer): Archive {
  const hs = b.readUInt32LE(4), js = b.readUInt32LE(12), base = 8 + hs, entries: Entry[] = [];
  const root = JSON.parse(b.toString('utf8', 16, 16 + js));
  const wg = new WalkGaps(64), walk = (n: any, path: string, d: number) => { if (!wg.enter(d)) return; for (const [k, v] of Object.entries<any>(n.files ?? {})) { const p = path ? `${path}/${k}` : k; if (v.files) walk(v, p, d + 1); else if (v.link) entries.push({ path: p, size: 0, link: v.link, read: () => Buffer.alloc(0) }); else { const o = base + Number(v.offset ?? 0), sz = Number(v.size ?? 0); entries.push({ path: p, size: sz, method: v.unpacked ? 'outside the archive' : undefined, read: () => { if (v.unpacked) throw new C.CodecError('file stored alongside (app.asar.unpacked)'); return b.subarray(o, o + sz); } }); } } };
  walk(root, '', 0);
  return { type: 'asar', entries, notes: [...(root.files && JSON.stringify(root).includes('"integrity"') ? ['integrity hashes present'] : []), ...wg.notes()] };
}
// ---------- CAB ----------
function cab(b: Buffer): Archive {
  const nf = b.readUInt16LE(26), nfi = b.readUInt16LE(28), fl = b.readUInt16LE(30), fo = b.readUInt32LE(16);
  let p = 36, rf = 0, rd = 0;
  if (fl & 4) { const rh = b.readUInt16LE(p); rf = b[p + 2]; rd = b[p + 3]; p += 4 + rh; }
  const skip = () => { while (b[p++]); };
  if (fl & 1) { skip(); skip(); }
  if (fl & 2) { skip(); skip(); }
  const folders = Array.from({ length: nf }, (_, i) => { const q = p + i * (8 + rf); return { off: b.readUInt32LE(q), n: b.readUInt16LE(q + 4), type: b.readUInt16LE(q + 6) }; });
  const cache = new Map<number, Buffer>();
  const folder = (i: number): Buffer => {
    let r = cache.get(i);
    if (r) return r;
    const f = folders[i], out: Buffer[] = [];
    if (!f) throw new C.CodecError('CAB: file spread over several volumes');
    let q = f.off, dict: Buffer = Buffer.alloc(0);
    if ((f.type & 15) === 3) {
      let total = 0;
      for (let k = 0, z = q; k < f.n; k++) { total += b.readUInt16LE(z + 6); z += 8 + rd + b.readUInt16LE(z + 4); }
      const lz = new Lzx((f.type >> 8) & 31, total);
      // A block split between two CAB files has no final size
      for (let k = 0; k < f.n; k++) { const cs = b.readUInt16LE(q + 4), un = b.readUInt16LE(q + 6); lz.block(b, q + 8 + rd, q + 8 + rd + cs, un); q += 8 + rd + cs; }
      cache.set(i, (r = lz.output));
      return r;
    }
    for (let k = 0; k < f.n; k++) {
      const cs = b.readUInt16LE(q + 4), raw = b.subarray(q + 8 + rd, q + 8 + rd + cs);
      if ((f.type & 15) === 0) out.push(raw);
      else if ((f.type & 15) === 1) { const d = inflateDict(raw.subarray(2), dict); out.push(d); dict = Buffer.concat([dict, d]).subarray(-32768); }
      else throw new C.CodecError(`CAB: compression ${['', '', 'Quantum', 'LZX'][f.type & 15] ?? '?'} not supported`);
      q += 8 + rd + cs;
    }
    cache.set(i, (r = Buffer.concat(out)));
    return r;
  };
  const entries: Entry[] = [];
  let q = fo;
  for (let i = 0; i < nfi; i++) { const size = b.readUInt32LE(q), off = b.readUInt32LE(q + 4), fi = b.readUInt16LE(q + 8), at = b.readUInt16LE(q + 14), e = b.indexOf(0, q + 16), nm = b.toString(at & 0x80 ? 'utf8' : 'latin1', q + 16, e); entries.push({ path: nm.replace(/\\/g, '/'), size, read: () => folder(fi).subarray(off, off + size) }); q = e + 1; }
  return { type: 'cab', entries, notes: [] };
}
const inflateDict = (b: Buffer, dictionary: Buffer): Buffer => C.inflateRaw(b, dictionary);
// ---------- Firmware ----------
function uimage(b: Buffer): Archive {
  const size = b.readUInt32BE(12), comp = b[31], raw = b.subarray(64, 64 + size), name = b.toString('latin1', 32, 64).replace(/\0.*$/s, '');
  const un = () => (comp === 1 ? C.inflateTolerant(raw, 'gzip') : comp === 2 ? C.bunzip2(raw) : comp === 3 ? C.lzmaAlone(raw) : comp === 5 ? C.lz4Frame(raw) : comp === 6 ? C.zstd(raw) : raw);
  return { type: 'uimage', entries: [{ path: (name || 'image').replace(/[^\w.-]+/g, '_'), size, read: un }], notes: [], meta: { name: name, loading: '0x' + b.readUInt32BE(16).toString(16), entry: '0x' + b.readUInt32BE(20).toString(16), date: new Date(b.readUInt32BE(8) * 1000).toISOString(), os: ['?', 'OpenBSD', 'NetBSD', 'FreeBSD', '4.4BSD', 'Linux', 'SVR4', 'Esix', 'Solaris', 'Irix', 'SCO', 'Dell', 'NCR', 'LynxOS', 'VxWorks', 'pSOS', 'QNX', 'U-Boot', 'RTEMS'][b[28]] ?? b[28], architecture: ['?', 'Alpha', 'ARM', 'x86', 'IA64', 'MIPS', 'MIPS64', 'PowerPC', 'S390', 'SuperH', 'SPARC', 'SPARC64', 'M68K', '', 'MicroBlaze', 'Nios2', 'Blackfin', 'AVR32', 'ST200', 'Sandbox', 'NDS32', 'OpenRISC', 'ARM64', 'ARC', 'x86-64', 'Xtensa', 'RISC-V'][b[29]] ?? b[29], compression: ['none', 'gzip', 'bzip2', 'lzma', 'lzo', 'lz4', 'zstd'][comp] ?? comp } };
}
export interface DtNode { name: string; props: Record<string, Buffer>; kids: DtNode[] }
export function parseDtb(b: Buffer): DtNode {
  if (b.readUInt32BE(0) !== 0xd00dfeed) throw new C.CodecError('DTB: signature missing');
  const so = b.readUInt32BE(8), st = b.readUInt32BE(12);
  const root: DtNode = { name: '', props: {}, kids: [] }, stack: DtNode[] = [];
  let p = so;
  const al = () => { p = Math.ceil(p / 4) * 4; };
  for (let g = 0; g < 2_000_000 && p + 4 <= b.length; g++) {
    const t = b.readUInt32BE(p);
    p += 4;
    if (t === 1) { const e = b.indexOf(0, p); if (e < 0) throw new C.CodecError('truncated device tree'); const n: DtNode = stack.length ? { name: b.toString('latin1', p, e), props: {}, kids: [] } : root; p = e + 1; al(); if (stack.length) stack[stack.length - 1].kids.push(n); stack.push(n); }
    else if (t === 2) { stack.pop(); if (!stack.length) break; }
    else if (t === 3) { const l = b.readUInt32BE(p), no = b.readUInt32BE(p + 4), e = b.indexOf(0, st + no); stack[stack.length - 1].props[b.toString('latin1', st + no, e)] = b.subarray(p + 8, p + 8 + l); p += 8 + l; al(); }
    else if (t === 9) break;
    else if (t !== 4) throw new C.CodecError('DTB: unknown token');
  }
  return root;
}
export function dtsText(n: DtNode, d = 0): string {
  const I = '  '.repeat(d), val = (v: Buffer): string => { if (!v.length) return ''; if (v[v.length - 1] === 0 && v.length > 1 && v.subarray(0, -1).every((c) => c === 0 || (c >= 32 && c < 127)) && !v.subarray(0, 1).equals(Buffer.from([0]))) return ' = ' + v.toString('latin1', 0, v.length - 1).split('\0').map((s) => JSON.stringify(s)).join(', '); if (v.length % 4 === 0 && v.length <= 256) return ` = <${Array.from({ length: v.length / 4 }, (_, i) => '0x' + v.readUInt32BE(i * 4).toString(16)).join(' ')}>`; return v.length > 64 ? ` = /* ${plural(v.length, 'byte')} */` : ` = [${v.toString('hex')}]`; };
  return `${I}${n.name || '/'} {\n${Object.entries(n.props).map(([k, v]) => `${I}  ${k}${val(v)};`).join('\n')}${n.kids.length ? '\n' + n.kids.map((k) => dtsText(k, d + 1)).join('\n') : ''}\n${I}};`;
}
function fit(b: Buffer): Archive {
  const r = parseDtb(b), im = r.kids.find((k) => k.name === 'images'), entries: Entry[] = [];
  for (const k of im?.kids ?? []) { const s = (n: string) => k.props[n]?.toString('latin1').replace(/(?<!\0)\0+$/, ''); let d = k.props.data; const pos = k.props['data-position'], off = k.props['data-offset'], sz = k.props['data-size']; if (!d && sz) { const at = pos ? pos.readUInt32BE(0) : Math.ceil(b.readUInt32BE(4) / 4) * 4 + (off?.readUInt32BE(0) ?? 0); d = b.subarray(at, at + sz.readUInt32BE(0)); } if (d) entries.push({ path: k.name.replace(/[^\w.@-]+/g, '_'), size: d.length, method: s('compression'), read: () => (s('compression') === 'gzip' ? C.inflateTolerant(d!, 'gzip') : s('compression') === 'lzma' ? C.lzmaAlone(d!) : s('compression') === 'lz4' ? C.lz4Frame(d!) : s('compression') === 'bzip2' ? C.bunzip2(d!) : d!) }); }
  return { type: im ? 'fit' : 'dtb', entries, notes: [], meta: im ? undefined : { model: r.props.model?.toString('latin1').replace(/\0.*/, ''), compatible: r.props.compatible?.toString('latin1').split('\0').filter(Boolean) } };
}
function bootimg(b: Buffer): Archive {
  const v = b.readUInt32LE(40), entries: Entry[] = [], meta: any = { version: v };
  const add = (path: string, at: number, size: number) => { if (size) entries.push({ path, size, read: () => b.subarray(at, at + size) }); };
  if (v >= 3) { const ks = b.readUInt32LE(8), rs = b.readUInt32LE(12); const pg = 4096; meta.command_line = b.toString('latin1', 44, 44 + 1536).replace(/\0.*/s, ''); add('kernel', pg, ks); add('ramdisk', pg + Math.ceil(ks / pg) * pg, rs); }
  else { const ks = b.readUInt32LE(8), rs = b.readUInt32LE(16), ss = b.readUInt32LE(24), pg = b.readUInt32LE(36) || 2048, up = (n: number) => Math.ceil(n / pg) * pg; let at = pg; add('kernel', at, ks); at += up(ks); add('ramdisk', at, rs); at += up(rs); add('second', at, ss); at += up(ss); if (v >= 1) { const dz = b.readUInt32LE(1632); add('recovery_dtbo', at, dz); at += up(dz); } if (v >= 2) add('dtb', at, b.readUInt32LE(1648)); meta.name = b.toString('latin1', 48, 64).replace(/\0.*/s, ''); meta.command_line = b.toString('latin1', 64, 576).replace(/\0.*/s, ''); }
  const ov = b.readUInt32LE(44);
  if (v < 3 && ov) meta.android = `${(ov >>> 25) & 0x7f}.${(ov >>> 18) & 0x7f}.${(ov >>> 11) & 0x7f}, patch ${2000 + ((ov >>> 4) & 0x7f)}-${ov & 0xf}`;
  return { type: 'bootimg', entries, notes: [], meta };
}
function sparse(b: Buffer): Buffer {
  const fh = b.readUInt16LE(8), ch = b.readUInt16LE(10), bs = b.readUInt32LE(12), tot = b.readUInt32LE(16), n = b.readUInt32LE(20);
  if (fh < 28 || ch < 12 || !bs || bs % 4) throw new C.CodecError('sparse image: inconsistent header');
  if (tot * bs > 1 << 30) throw new C.CodecError('sparse image too large for memory');
  const out = Buffer.alloc(tot * bs);
  let p = fh, o = 0;
  for (let i = 0; i < n; i++) {
    const t = b.readUInt16LE(p), len = b.readUInt32LE(p + 4) * bs, sz = b.readUInt32LE(p + 8);
    if (sz < ch || (t !== 0xcac4 && o + len > out.length)) throw new C.CodecError('sparse image: inconsistent block');
    if (t === 0xcac1) b.copy(out, o, p + ch, p + sz); else if (t === 0xcac2) out.fill(b.subarray(p + ch, p + ch + 4), o, o + len);
    if (t !== 0xcac4) o += len;
    p += sz;
  }
  return out;
}
function place(chunks: { a: number; d: Buffer }[], entry?: number) { if (!chunks.length) throw new C.CodecError('no data'); let lo = Infinity, hi = 0; for (const c of chunks) { lo = Math.min(lo, c.a); hi = Math.max(hi, c.a + c.d.length); } if (hi - lo > 256 << 20) throw new C.CodecError('address range too wide'); const data = Buffer.alloc(hi - lo, 0xff); for (const c of chunks) c.d.copy(data, c.a - lo); return { data, meta: { base: '0x' + lo.toString(16), end: '0x' + hi.toString(16), entry: entry === undefined ? undefined : '0x' + entry.toString(16), blocks: chunks.length } }; }
export function ihex(b: Buffer) { const ch: { a: number; d: Buffer }[] = []; let base = 0, entry: number | undefined, bad = 0; for (const l of b.toString('latin1').split(/\r?\n/)) { if (!l.startsWith(':')) continue; const r = Buffer.from(l.slice(1), 'hex'); if (r.length < 5) continue; if (r.reduce((s, x) => s + x, 0) & 0xff) bad++; const n = r[0], a = r.readUInt16BE(1), d = r.subarray(4, 4 + n); if (r[3] === 0) ch.push({ a: base + a, d }); else if (r[3] === 2) base = d.readUInt16BE(0) * 16; else if (r[3] === 4) base = d.readUInt16BE(0) * 65536; else if (r[3] === 3) entry = d.readUInt16BE(0) * 16 + d.readUInt16BE(2); else if (r[3] === 5) entry = d.readUInt32BE(0); else if (r[3] === 1) break; } const o = place(ch, entry); return { ...o, meta: { ...o.meta, bad_checksums: bad } }; }
export function srec(b: Buffer) { const ch: { a: number; d: Buffer }[] = []; let entry: number | undefined; for (const l of b.toString('latin1').split(/\r?\n/)) { const m = l.match(/^S([0-9])([0-9A-Fa-f]+)/); if (!m) continue; const r = Buffer.from(m[2], 'hex'), w = { 1: 2, 2: 3, 3: 4, 7: 4, 8: 3, 9: 2 }[Number(m[1]) as 1]; if (!w) continue; const a = r.readUIntBE(1, w); if (Number(m[1]) <= 3) ch.push({ a, d: r.subarray(1 + w, r[0]) }); else entry = a; } return place(ch, entry); }
export function uf2(b: Buffer) { const ch: { a: number; d: Buffer }[] = []; let fam = 0; for (let p = 0; p + 512 <= b.length; p += 512) { if (b.readUInt32LE(p) !== 0x0a324655 || b.readUInt32LE(p + 4) !== 0x9e5d5157) continue; const fl = b.readUInt32LE(p + 8); if (fl & 1) continue; if (fl & 0x2000) fam = b.readUInt32LE(p + 28); ch.push({ a: b.readUInt32LE(p + 12), d: b.subarray(p + 32, p + 32 + Math.min(476, b.readUInt32LE(p + 16))) }); } const F: Record<number, string> = { 0xe48bff56: 'RP2040', 0xe48bff59: 'RP2350 ARM', 0xe48bff5a: 'RP2350 RISC-V', 0x1c5f21b0: 'ESP32', 0xbfdd4eee: 'ESP32-S2', 0xc47e5767: 'ESP32-S3', 0xd42ba06c: 'ESP32-C3', 0x68ed2b88: 'SAMD21', 0x55114460: 'SAMD51', 0xada52840: 'nRF52840', 0x5ee21072: 'STM32F1', 0x57755a57: 'STM32F4' }; const o = place(ch); return { ...o, meta: { ...o.meta, family: F[fam] ?? (fam ? '0x' + fam.toString(16) : '') } }; }
function iso(b: Buffer): Archive { const entries: Entry[] = []; let joliet = false, root = 0, len = 0; for (let s = 16; s < 64; s++) { const p = s * 2048; if (p + 2048 > b.length || b.toString('latin1', p + 1, p + 6) !== 'CD001') break; if (b[p] === 255) break; if (b[p] === 1 && !joliet) { root = b.readUInt32LE(p + 158); len = b.readUInt32LE(p + 166); } if (b[p] === 2 && /%\/[@CE]/.test(b.toString('latin1', p + 88, p + 91))) { joliet = true; root = b.readUInt32LE(p + 158); len = b.readUInt32LE(p + 166); } } const wg = new WalkGaps(24), seen = new Set<number>([root]), walk = (at: number, n: number, path: string, d: number) => { if (!wg.enter(d)) return; for (let p = at * 2048, e = p + n; p < e && p < b.length;) { const l = b[p]; if (!l) { p = Math.ceil((p + 1) / 2048) * 2048; continue; } const lba = b.readUInt32LE(p + 2), sz = b.readUInt32LE(p + 10), fl = b[p + 25], nl = b[p + 32], raw = b.subarray(p + 33, p + 33 + nl); p += l; if (nl === 1 && raw[0] < 2) continue; const nm = (joliet ? Buffer.from(raw).swap16().toString('utf16le') : raw.toString('latin1')).replace(/;\d+$/, ''), q = path ? `${path}/${nm}` : nm; if (fl & 2) { if (!wg.again(seen, lba)) walk(lba, sz, q, d + 1); } else entries.push({ path: q, size: sz, read: () => b.subarray(lba * 2048, lba * 2048 + sz) }); } }; walk(root, len, '', 0); return { type: 'iso', entries, notes: [...(joliet ? ['Joliet'] : []), ...wg.notes()] }; }
function godot(b: Buffer): Archive { const c = new Cursor(b); c.pos = 4; const v = c.ru32(), eng = `${c.ru32()}.${c.ru32()}.${c.ru32()}`; let fl = 0, base = 0; if (v >= 2) { fl = c.ru32(); base = c.rn64(); } if (v >= 3) { const dir = c.rn64(); c.pos = dir; } else c.pos += 64; const n = c.ru32(), entries: Entry[] = []; for (let i = 0; i < n && !c.eof; i++) { const l = c.ru32(), nm = c.rbytes(l).toString('utf8').replace(/(?<!\0)\0+$/, ''), off = c.rn64() + (v >= 2 && (fl & 2 || v >= 3) ? base : 0), sz = c.rn64(); c.pos += 16; const f = v >= 2 ? c.ru32() : 0; entries.push({ path: nm.replace(/^res:\/\//, ''), size: sz, encrypted: !!(f & 1), read: () => b.subarray(off, off + sz) }); } return { type: 'pck', entries, notes: fl & 1 ? ['encrypted directory'] : [], meta: { format: v, engine: eng } }; }

/**
 * Writes an archive into a new folder, without ever leaving it and without ever writing over a file: an entry whose
 * name is taken already (a duplicate, or a name differing only in case on a case-blind disk) gets a ~N suffix. What is
 * not written is said: unreadable entries (the first 50 named, the others counted), entries left out by the bounds,
 * names without a usable part.
 */
export function extractTo(a: Archive, out: string, opts: { filter?: RegExp; maxFiles?: number; maxBytes?: number } = {}): { files: number; bytes: number; errors: string[]; notes: string[]; skipped: number } {
  if (existsSync(out)) throw new Error(`The folder “${out}” already exists.`);
  const root = resolve(out);
  mkdirSync(root, { recursive: true });
  let files = 0, bytes = 0, skipped = 0, failed = 0, unnamed = 0, renamed = 0;
  const errors: string[] = [], notes: string[] = [], maxF = opts.maxFiles ?? 100_000, maxB = opts.maxBytes ?? 4 * 2 ** 30;
  const wanted = (e: Entry) => !e.dir && e.link === undefined && (!opts.filter || opts.filter.test(e.path)), rest = (k: number) => plural(a.entries.slice(k).filter(wanted).length, 'entry', 'entries');
  for (let k = 0; k < a.entries.length; k++) {
    const e = a.entries[k];
    if (opts.filter && !opts.filter.test(e.path)) continue;
    if (e.dir) continue;
    if (e.link !== undefined) { skipped++; continue; } // links are never created
    const clean = e.path.replace(/\\/g, '/').split('/').filter((x) => x && x !== '.' && x !== '..').map((x) => x.replace(/[<>:"|?*\u0000-\u001f]/g, '_').replace(/(?<![. ])[. ]+$/, '_')).map((x) => (/^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(x) ? '_' + x : x)).join(sep);
    if (!clean) { unnamed++; continue; }
    let full = resolve(join(root, clean));
    if (!full.startsWith(root + sep)) { errors.push(`dangerous path ignored: ${e.path}`); continue; }
    if (files >= maxF || bytes + e.size > maxB) { errors.push(`bound reached (${plural(maxF, 'file')}, ${human(maxB)}): ${rest(k)} not extracted`); break; }
    if (existsSync(full)) { const x = extname(full), stem = full.slice(0, full.length - x.length); let n = 2; while (existsSync(`${stem}~${n}${x}`)) n++; full = `${stem}~${n}${x}`; renamed++; }
    try { const d = e.read(); mkdirSync(dirname(full), { recursive: true }); writeFileSync(full, d, { flag: 'wx' }); files++; bytes += d.length; if (bytes > maxB) { errors.push(`size bound reached (${human(maxB)}): ${rest(k + 1)} not extracted`); break; } } catch (x: any) { if (++failed <= 50) errors.push(`${e.path}: ${x.message}`); }
  }
  if (failed > 50) errors.push(`${plural(failed - 50, 'more entry', 'more entries')} not written (the first 50 are named above)`);
  if (unnamed) errors.push(`${plural(unnamed, 'entry', 'entries')} without a usable name (only dots or separators): not extracted`);
  if (renamed) notes.push(`${plural(renamed, 'entry', 'entries')} whose name was taken already (a duplicate, or a name differing only in case): written with a ~N suffix`);
  return { files, bytes, errors, notes, skipped };
}

// ---------- Search for embedded contents ----------
export function scanEmbedded(b: Buffer, max = 500, nested = false, cuts?: string[]): { offset: number; type: string; desc: string; size?: number }[] {
  return scan(b, max, nested, cuts).map((f) => { const id = identify(b.subarray(f.offset, f.offset + Math.min(f.size ?? 70_000, 70_000))); return { ...f, desc: id.type === f.type || !['data', 'text'].includes(id.type) ? id.desc : f.type }; });
}

/**
 * Application embedded in an executable: the first recognized form (.NET single-file bundle, Node SEA, Bun, pkg,
 *  nexe, AutoHotkey script, AutoIt script (EA05, EA06, JB01), Inno Setup installer, Burn installer, Delphi program, PS2EXE, .NET resources), or null.
 */
/** Entries of an embedded application: the size stays computed on demand (compressed contents). */
const lazyEntries = (pk: Packed): Entry[] => pk.files.map((f) => ({ path: f.path, get size() { return f.size; }, method: f.method, read: f.read }));
export function packedOf(b: Buffer, type: string): Packed | null {
  const generic = dotnetBundle(b) ?? nodeSea(b) ?? bunGraph(b) ?? pkgVfs(b) ?? nexeBundle(b, (d) => zip(d).entries.map((e) => ({ path: e.path, size: e.size, read: e.read })));
  if (generic || (type !== 'pe' && type !== 'dotnet')) return generic;
  let pe;
  try { pe = parsePe(b, { entropies: false, runtime: false, relocs: false }); } catch { return null; }
  const native = ahkScript(b, pe) ?? autoitScript(b, pe) ?? innoSetup(b, pe) ?? burnBundle(b, pe, (d) => cab(d).entries.map((e) => ({ path: e.path, size: e.size, read: e.read }))) ?? delphi(b, pe);
  if (native?.kind === 'Delphi' && isInnoUninstaller(b)) native.info = { program: 'Inno Setup uninstaller (unins???.exe): its data is in the neighboring unins???.dat', ...native.info };
  if (native || !pe.dirs[14]?.rva) return native;
  // .NET assembly: manifest resources, unfolded .resources files, PS2EXE script
  let n: DotNet;
  try { n = new DotNet(b, pe); } catch { return null; }
  const mres = n.resources().filter((r) => r.embedded && r.offset >= 0 && r.offset + r.size <= b.length).map((r) => ({ name: r.name, read: () => b.subarray(r.offset, r.offset + r.size) }));
  const types = n.types.map((t) => t.full);
  if (types.some((t) => /^(ModuleNameSpace|ik\.PowerShell)\./.test(t))) {
    // PS2EXE: strings of the code in order (drop paths of the embedded files), options readable in the PE
    const us: string[] = [];
    for (const u of n.userStrings()) { us.push(u.text); if (us.length >= 50_000) break; }
    const man = pe.resources.find((r) => r.type === 'MANIFEST'), mtext = man && man.off >= 0 && man.off + man.size <= b.length ? b.toString('utf8', man.off, man.off + man.size) : '';
    let version: Record<string, string> = {};
    try { version = peVersion(b, pe); } catch { /* no version resource */ }
    const ps = ps2exe(types, mres, us, { gui: pe.subsystem === 'Windows GUI', ...(mtext ? { admin: followedBy(mtext, /requestedExecutionLevel/g, /level=["']requireAdministrator/g, /[^>]*/y) } : {}), version });
    if (ps) return ps;
  }
  if (!mres.length) return null;
  const files: PackedFile[] = [], list: any[] = [], anomalies: string[] = [];
  const clean = (s: string) => s.replace(/[\\/:*?"<>|]/g, '_');
  for (const r of mres) {
    const d = r.read();
    const rr = /\.resources$/i.test(r.name) ? dotnetResources(d) : null;
    // Unfolded .resources file: strings and data as files, simple values gathered in _values.json; the raw
    // file is returned only if it could not be fully unfolded (no duplicate content)
    if (!rr || rr.anomalies.length) files.push({ path: `resources/${clean(r.name)}`, size: d.length, read: () => d });
    if (rr) {
      anomalies.push(...rr.anomalies.map((x) => `${r.name}: ${x}`));
      for (const e of rr.entries) if (e.read) files.push({ path: `resources/${clean(r.name)}.d/${clean(e.name)}${e.type === 'String' ? '.txt' : '.bin'}`, size: e.size, method: e.type, read: e.read });
      const simple = rr.entries.filter((e) => !e.read);
      if (simple.length) { const j = Buffer.from(JSON.stringify(Object.fromEntries(simple.map((e) => [e.name, { type: e.type, value: e.value ?? null }])), null, 1)); files.push({ path: `resources/${clean(r.name)}.d/_values.json`, size: j.length, method: 'simple values (booleans, numbers, dates)', read: () => j }); }
    }
    list.push({ name: r.name, size: d.length, ...(rr ? { entries: rr.entries.length, detail: rr.entries.slice(0, 50).map((e) => ({ name: e.name, type: e.type, size: e.size, ...(e.value !== undefined ? { value: e.value } : {}) })), ...(rr.entries.length > 50 ? { entries_not_shown: rr.entries.length - 50 } : {}) } : {}) });
  }
  return { kind: '.NET resources', info: { format: 'resources of a .NET assembly', resources: list, anomalies }, files, anomalies };
}
