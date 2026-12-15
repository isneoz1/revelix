// Images, sounds, videos and fonts: dimensions, codecs, metadata (EXIF, GPS, ID3, comments), internal structure.
import { inflateSync } from 'node:zlib';
import { Bin } from '../util/bin.ts';
import { human } from '../util/bin.ts';
import { cutList, cutText, plural } from '../util/cut.ts';

const L = (b: Buffer, o: number, n: number) => b.toString('latin1', o, Math.min(b.length, o + n));
const txt8 = (d: Buffer) => { const s = d.toString('utf8'); return s.includes('\ufffd') ? d.toString('latin1') : s; };
const clean = (s: string) => s.replace(/(?<!\0)\0+$/, '').replace(/[\x00-\x08\x0b-\x1f]/g, ' ').trim();

// ---------- EXIF / TIFF ----------
const TAG: Record<number, string> = {
  0x100: 'width', 0x101: 'height', 0x102: 'bits', 0x103: 'compression', 0x106: 'photometric_interpretation', 0x10e: 'description', 0x10f: 'make', 0x110: 'model', 0x112: 'orientation', 0x115: 'samples_per_pixel', 0x11a: 'resolution_x', 0x11b: 'resolution_y', 0x131: 'software', 0x132: 'date', 0x13b: 'artist', 0x13c: 'host_computer', 0x8298: 'copyright', 0x829a: 'exposure_time', 0x829d: 'f_number', 0x8822: 'exposure_program', 0x8827: 'iso', 0x9000: 'exif_version', 0x9003: 'date_taken', 0x9004: 'date_digitized', 0x9010: 'utc_offset', 0x9204: 'exposure_bias', 0x9207: 'metering_mode', 0x9209: 'flash', 0x920a: 'focal_length', 0x9286: 'user_comment', 0xa001: 'color_space', 0xa002: 'pixels_x', 0xa003: 'pixels_y', 0xa20e: 'focal_plane_resolution', 0xa402: 'exposure_mode', 0xa405: 'focal_length_35mm', 0xa420: 'image_unique_id', 0xa430: 'owner', 0xa431: 'serial_number', 0xa432: 'lens', 0xa433: 'lens_make', 0xa434: 'lens_model', 0xa435: 'lens_serial_number', 0x2bc: 'xmp', 0x83bb: 'iptc', 0x8773: 'icc',
};
const COMP: Record<number, string> = { 1: 'none', 2: 'CCITT', 3: 'fax G3', 4: 'fax G4', 5: 'LZW', 6: 'JPEG (old-style)', 7: 'JPEG', 8: 'Deflate', 32773: 'PackBits', 32946: 'Deflate', 34712: 'JPEG 2000', 50000: 'Zstandard', 50001: 'WebP' };
export function tiffTags(b: Buffer): any {
  const le = b[0] === 0x49, r = new Bin(b, le), SZ = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4, 0, 0, 8, 8, 8], big = r.u16(2) === 43;
  const val = (t: number, n: number, o: number): any => {
    const one = (i: number): any => { const p = o + i * (SZ[t] || 1); switch (t) { case 1: case 7: return b[p]; case 3: return r.u16(p); case 4: case 13: return r.u32(p); case 5: { const d = r.u32(p + 4); return d ? Number((r.u32(p) / d).toFixed(6)) : 0; } case 6: return r.i8(p); case 8: return r.i16(p); case 9: return r.i32(p); case 10: { const d = r.i32(p + 4); return d ? Number((r.i32(p) / d).toFixed(6)) : 0; } case 11: return r.f32(p); case 12: return r.f64(p); case 16: case 18: return r.n64(p); default: return b[p]; } };
    if (t === 2) return clean(r.fixstr(o, n, 'utf8'));
    if (t === 7 && n > 8) return r.fixstr(o, 4) === 'ASCI' || r.fixstr(o, 4) === 'UNIC' ? clean(b.toString('utf8', o + 8, o + n)) : `${plural(n, 'byte')}`;
    if (n === 1) return one(0);
    return n > 64 ? `${plural(n, 'value')}` : Array.from({ length: n }, (_, i) => one(i));
  };
  const ifd = (at: number, names: Record<number, string>, depth = 0): { d: any; next: number; raw: Map<number, any> } => {
    const d: any = {}, raw = new Map<number, any>(), n = big ? r.n64(at) : r.u16(at), es = big ? 20 : 12, h = big ? 8 : 2;
    for (let i = 0; i < Math.min(n, 512); i++) {
      const e = at + h + i * es; if (!r.has(e, es)) break;
      const tag = r.u16(e), t = r.u16(e + 2), c = big ? r.n64(e + 4) : r.u32(e + 4), size = (SZ[t] || 1) * c, vo = e + (big ? 12 : 8), o = size <= (big ? 8 : 4) ? vo : big ? r.n64(vo) : r.u32(vo);
      if (!r.has(o, Math.min(size, 1))) continue;
      let v: any; try { v = val(t, c, o); } catch { continue; }
      raw.set(tag, v);
      if (names[tag]) d[names[tag]] = tag === 0x103 ? COMP[v] ?? v : v;
    }
    void depth;
    const nx = at + h + n * es;
    return { d, next: r.has(nx, 4) ? (big ? r.n64(nx) : r.u32(nx)) : 0, raw };
  };
  const pages: any[] = [];
  let at = big ? r.n64(8) : r.u32(4), first: any = null, exif: any, gps: any;
  for (let i = 0; at && i < 200 && r.has(at, 2); i++) {
    const p = ifd(at, TAG); if (!first) first = p;
    const x = p.raw.get(0x8769), g = p.raw.get(0x8825);
    if (typeof x === 'number' && r.has(x, 2) && !exif) exif = ifd(x, TAG).d;
    if (typeof g === 'number' && r.has(g, 2) && !gps) { const q = ifd(g, {}).raw, dms = (v: any, ref: any) => (Array.isArray(v) ? Number(((v[0] + v[1] / 60 + v[2] / 3600) * (/[SW]/.test(ref) ? -1 : 1)).toFixed(7)) : undefined); gps = { latitude: dms(q.get(2), q.get(1)), longitude: dms(q.get(4), q.get(3)), altitude: q.get(6) !== undefined ? q.get(6) * (q.get(5) === 1 ? -1 : 1) : undefined, date: q.get(29), direction: q.get(17) }; }
    pages.push(p.d);
    at = p.next;
  }
  return { ...(pages[0] ?? {}), ...(exif ? { exif } : {}), ...(gps ? { gps } : {}), ...(pages.length > 1 ? { pages: pages.length, others: pages.slice(1, 40) } : {}) };
}

// ---------- Images ----------
function jpeg(b: Buffer): any {
  const out: any = { format: 'JPEG', segments: [] }, SOF: Record<number, string> = { 0xc0: 'baseline', 0xc1: 'extended sequential', 0xc2: 'progressive', 0xc3: 'lossless', 0xc9: 'arithmetic', 0xca: 'progressive arithmetic' };
  let p = 2;
  while (p + 4 <= b.length) {
    if (b[p] !== 0xff) { p++; continue; }
    const m = b[p + 1];
    if (m === 0xff) { p++; continue; }
    if (m === 0xd9) { p += 2; break; }
    if ((m >= 0xd0 && m <= 0xd8) || m === 1 || m === 0) { p += 2; continue; }
    const n = b.readUInt16BE(p + 2), d = b.subarray(p + 4, p + 2 + n);
    if (SOF[m] !== undefined) Object.assign(out, { width: d.readUInt16BE(3), height: d.readUInt16BE(1), bits: d[0], components: d[5], encoding: SOF[m], sampling: Array.from({ length: d[5] }, (_, i) => `${d[7 + i * 3] >> 4}x${d[7 + i * 3] & 15}`).join(' ') });
    else if (m === 0xe0 && L(d, 0, 4) === 'JFIF') out.jfif = `${d[5]}.${String(d[6]).padStart(2, '0')}`;
    else if (m === 0xe1 && L(d, 0, 4) === 'Exif') { try { out.exif = tiffTags(Buffer.from(d.subarray(6))); } catch { out.exif = 'unreadable'; } }
    else if (m === 0xe1 && L(d, 0, 28) === 'http://ns.adobe.com/xap/1.0/') out.xmp = cutText(clean(d.toString('utf8', 29)), 20000);
    else if (m === 0xe2 && L(d, 0, 11) === 'ICC_PROFILE') out.icc_profile = (out.icc_profile ?? 0) + d.length - 14;
    else if (m === 0xed && L(d, 0, 13) === 'Photoshop 3.0') out.photoshop = `${plural(d.length, 'byte')}`;
    else if (m === 0xfe) (out.comments ??= []).push(cutText(clean(d.toString('utf8')), 2000));
    if (out.segments.length < 60) out.segments.push(`${m === 0xda ? 'SOS' : m === 0xdb ? 'DQT' : m === 0xc4 ? 'DHT' : m === 0xdd ? 'DRI' : m >= 0xe0 && m <= 0xef ? 'APP' + (m - 0xe0) : SOF[m] ? 'SOF' + (m - 0xc0) : '0x' + m.toString(16)} ${n}`);
    p += 2 + n;
    if (m === 0xda) { while (p + 1 < b.length && !(b[p] === 0xff && b[p + 1] !== 0 && !(b[p + 1] >= 0xd0 && b[p + 1] <= 0xd7))) p++; }
  }
  if (p < b.length) out.bytes_after_end = b.length - p;
  return out;
}
function png(b: Buffer): any {
  const CT = ['grayscale', '', 'RGB', 'palette', 'grayscale + alpha', '', 'RGBA'], out: any = { format: 'PNG', blocks: [], texts: {} }, cnt = new Map<string, number>();
  let p = 8, end = false;
  while (p + 12 <= b.length && !end) {
    const n = b.readUInt32BE(p), t = L(b, p + 4, 4), d = b.subarray(p + 8, Math.min(b.length, p + 8 + n));
    cnt.set(t, (cnt.get(t) ?? 0) + 1);
    if (t === 'IHDR') Object.assign(out, { width: d.readUInt32BE(0), height: d.readUInt32BE(4), bits: d[8], color: CT[d[9]] ?? d[9], interlaced: d[12] ? 'yes' : 'no' });
    else if (t === 'tEXt') { const z = d.indexOf(0); out.texts[L(d, 0, z)] = cutText(d.toString('latin1', z + 1), 20000); }
    else if (t === 'zTXt') { const z = d.indexOf(0); try { out.texts[L(d, 0, z)] = cutText(inflateSync(d.subarray(z + 2)).toString('latin1'), 20000); } catch { /* damaged text */ } }
    else if (t === 'iTXt') { const z = d.indexOf(0), k = L(d, 0, z), comp = d[z + 1]; let q = d.indexOf(0, z + 3); q = d.indexOf(0, q + 1); try { out.texts[k] = cutText((comp ? inflateSync(d.subarray(q + 1)) : d.subarray(q + 1)).toString('utf8'), 20000); } catch { /* damaged text */ } }
    else if (t === 'pHYs') out.resolution = `${d.readUInt32BE(0)} × ${d.readUInt32BE(4)}${d[8] === 1 ? ' per meter' : ''}`;
    else if (t === 'tIME') out.date = `${d.readUInt16BE(0)}-${String(d[2]).padStart(2, '0')}-${String(d[3]).padStart(2, '0')} ${String(d[4]).padStart(2, '0')}:${String(d[5]).padStart(2, '0')}:${String(d[6]).padStart(2, '0')}`;
    else if (t === 'iCCP') out.icc_profile = L(d, 0, d.indexOf(0));
    else if (t === 'eXIf') { try { out.exif = tiffTags(Buffer.from(d)); } catch { out.exif = 'unreadable'; } }
    else if (t === 'acTL') out.animation = `${plural(d.readUInt32BE(0), 'frame')}, ${d.readUInt32BE(4) ? plural(d.readUInt32BE(4), 'loop') : 'loops forever'}`;
    else if (t === 'CgBI') out.variant = 'iOS-optimized PNG (CgBI)';
    else if (t === 'IEND') end = true;
    p += 12 + n;
  }
  out.blocks = [...cnt].map(([k, v]) => (v > 1 ? `${k}×${v}` : k)).join(' ');
  if (!Object.keys(out.texts).length) delete out.texts;
  if (p < b.length) out.bytes_after_end = b.length - p;
  return out;
}
function gif(b: Buffer): any {
  const out: any = { format: L(b, 0, 6), width: b.readUInt16LE(6), height: b.readUInt16LE(8), colors: b[10] & 0x80 ? 2 << (b[10] & 7) : 0, images: 0 };
  let p = 13 + (b[10] & 0x80 ? 3 * (2 << (b[10] & 7)) : 0), dur = 0;
  const skip = () => { while (p < b.length && b[p]) p += 1 + b[p]; p++; };
  while (p < b.length) {
    const c = b[p++];
    if (c === 0x3b) break;
    if (c === 0x21) { const l = b[p++]; if (l === 0xf9) { dur += b.readUInt16LE(p + 2) * 10; skip(); } else if (l === 0xfe) { const s: string[] = []; while (b[p]) { s.push(L(b, p + 1, b[p])); p += 1 + b[p]; } p++; (out.comments ??= []).push(clean(s.join(''))); } else if (l === 0xff) { const n = L(b, p + 1, 11); if (n === 'NETSCAPE2.0') out.loops = b.readUInt16LE(p + 14) || 'infinite'; else (out.applications ??= []).push(n); skip(); } else skip(); }
    else if (c === 0x2c) { out.images++; const f = b[p + 8]; p += 9 + (f & 0x80 ? 3 * (2 << (f & 7)) : 0) + 1; skip(); }
    else break;
  }
  if (dur) out.duration_ms = dur;
  if (p < b.length) out.bytes_after_end = b.length - p;
  return out;
}
export interface Sub { name: string; off: number; size: number; info: string }
export function icoEntries(b: Buffer): Sub[] { const n = b.readUInt16LE(4), cur = b.readUInt16LE(2) === 2, out: Sub[] = []; for (let i = 0; i < n && 22 + i * 16 <= b.length; i++) { const o = 6 + i * 16, off = b.readUInt32LE(o + 12), size = b.readUInt32LE(o + 8), isPng = b.length > off + 4 && b.readUInt32BE(off) === 0x89504e47, w = b[o] || 256, h = b[o + 1] || 256; out.push({ name: `${i + 1}_${w}x${h}.${isPng ? 'png' : cur ? 'cur' : 'dib'}`, off, size, info: `${w}×${h}${cur ? '' : `, ${plural(b.readUInt16LE(o + 6), 'bit')}`}${isPng ? ', PNG' : ''}` }); } return out; }
export function icnsEntries(b: Buffer): Sub[] { const out: Sub[] = []; for (let p = 8; p + 8 <= b.length;) { const t = L(b, p, 4), n = b.readUInt32BE(p + 4); if (n < 8) break; const m = b.length > p + 12 ? b.readUInt32BE(p + 8) : 0; out.push({ name: `${t.replace(/[^\w-]/g, '_')}.${m === 0x89504e47 ? 'png' : m === 0x0000000c || m === 0xff4fff51 ? 'jp2' : 'bin'}`, off: p + 8, size: n - 8, info: t }); p += n; } return out; }
function psd(b: Buffer): any {
  const M = ['bitmap', 'grayscale', 'indexed', 'RGB', 'CMYK', '', '', 'multichannel', 'duotone', 'Lab'], out: any = { format: b.readUInt16BE(4) === 2 ? 'PSB' : 'PSD', width: b.readUInt32BE(18), height: b.readUInt32BE(14), channels: b.readUInt16BE(12), bits: b.readUInt16BE(22), mode: M[b.readUInt16BE(24)] }, big = out.format === 'PSB';
  let p = 26; p += 4 + b.readUInt32BE(p);
  const rl = b.readUInt32BE(p), re = p + 4 + rl; let q = p + 4; const ids: number[] = [];
  while (q + 12 <= re && L(b, q, 4) === '8BIM') { const id = b.readUInt16BE(q + 4), nl = b[q + 6], nn = q + 6 + ((nl + 2) & ~1), sz = b.readUInt32BE(nn), d = b.subarray(nn + 4, nn + 4 + sz); ids.push(id); if (id === 0x422) { try { out.exif = tiffTags(Buffer.from(d)); } catch { /* unreadable */ } } if (id === 0x424) out.xmp = cutText(clean(d.toString('utf8')), 20000); q = nn + 4 + ((sz + 1) & ~1); }
  out.resources = ids.length;
  p = re; const ll = big ? Number(b.readBigUInt64BE(p)) : b.readUInt32BE(p); p += big ? 8 : 4;
  if (ll) { let s = p + (big ? 8 : 4); const n = Math.abs(b.readInt16BE(s)); s += 2; const layers: string[] = []; for (let i = 0; i < Math.min(n, 2000) && s + 18 < b.length; i++) { const top = b.readInt32BE(s), left = b.readInt32BE(s + 4), bot = b.readInt32BE(s + 8), right = b.readInt32BE(s + 12), ch = b.readUInt16BE(s + 16); s += 18 + ch * (big ? 10 : 6) + 12; const ex = b.readUInt32BE(s), e = s + 4 + ex; let z = s + 4; z += 4 + b.readUInt32BE(z); z += 4 + b.readUInt32BE(z); let nm = L(b, z + 1, b[z]); z += (b[z] + 4) & ~3; while (z + 12 <= e) { const k = L(b, z + 4, 4), sz = b.readUInt32BE(z + 8); if (k === 'luni') { const c = b.readUInt32BE(z + 12), w = Buffer.from(b.subarray(z + 16, z + 16 + c * 2)); w.swap16(); nm = w.toString('utf16le').replace(/(?<!\0)\0+$/, ''); } z += 12 + ((sz + 1) & ~1); } layers.push(`${nm} (${right - left}×${bot - top})`); s = e; } out.layers = layers; }
  return out;
}
const DXGI: Record<number, string> = { 2: 'R32G32B32A32_FLOAT', 10: 'R16G16B16A16_FLOAT', 28: 'R8G8B8A8_UNORM', 29: 'R8G8B8A8_UNORM_SRGB', 61: 'R8_UNORM', 71: 'BC1_UNORM', 72: 'BC1_SRGB', 74: 'BC2_UNORM', 77: 'BC3_UNORM', 78: 'BC3_SRGB', 80: 'BC4_UNORM', 83: 'BC5_UNORM', 87: 'B8G8R8A8_UNORM', 95: 'BC6H_UF16', 98: 'BC7_UNORM', 99: 'BC7_SRGB' };
// Windows metafiles: EMF (MS-EMF) and WMF (MS-WMF)
// Record types (MS-EMF 2.1.1, from 1 to 122; 69, 107 and 117 do not exist)
const EMR: Record<number, string> = Object.fromEntries(('HEADER POLYBEZIER POLYGON POLYLINE POLYBEZIERTO POLYLINETO POLYPOLYLINE POLYPOLYGON SETWINDOWEXTEX SETWINDOWORGEX SETVIEWPORTEXTEX SETVIEWPORTORGEX SETBRUSHORGEX EOF SETPIXELV SETMAPPERFLAGS SETMAPMODE SETBKMODE SETPOLYFILLMODE SETROP2 SETSTRETCHBLTMODE SETTEXTALIGN SETCOLORADJUSTMENT SETTEXTCOLOR SETBKCOLOR OFFSETCLIPRGN MOVETOEX SETMETARGN EXCLUDECLIPRECT INTERSECTCLIPRECT SCALEVIEWPORTEXTEX SCALEWINDOWEXTEX SAVEDC RESTOREDC SETWORLDTRANSFORM MODIFYWORLDTRANSFORM SELECTOBJECT CREATEPEN CREATEBRUSHINDIRECT DELETEOBJECT ANGLEARC ELLIPSE RECTANGLE ROUNDRECT ARC CHORD PIE SELECTPALETTE CREATEPALETTE SETPALETTEENTRIES RESIZEPALETTE REALIZEPALETTE EXTFLOODFILL LINETO ARCTO POLYDRAW SETARCDIRECTION SETMITERLIMIT BEGINPATH ENDPATH CLOSEFIGURE FILLPATH STROKEANDFILLPATH STROKEPATH FLATTENPATH WIDENPATH SELECTCLIPPATH ABORTPATH - COMMENT FILLRGN FRAMERGN INVERTRGN PAINTRGN EXTSELECTCLIPRGN BITBLT STRETCHBLT MASKBLT PLGBLT SETDIBITSTODEVICE STRETCHDIBITS EXTCREATEFONTINDIRECTW EXTTEXTOUTA EXTTEXTOUTW POLYBEZIER16 POLYGON16 POLYLINE16 POLYBEZIERTO16 POLYLINETO16 POLYPOLYLINE16 POLYPOLYGON16 POLYDRAW16 CREATEMONOBRUSH CREATEDIBPATTERNBRUSHPT EXTCREATEPEN POLYTEXTOUTA POLYTEXTOUTW SETICMMODE CREATECOLORSPACE SETCOLORSPACE DELETECOLORSPACE GLSRECORD GLSBOUNDEDRECORD PIXELFORMAT DRAWESCAPE EXTESCAPE - SMALLTEXTOUT FORCEUFIMAPPING NAMEDESCAPE COLORCORRECTPALETTE SETICMPROFILEA SETICMPROFILEW ALPHABLEND SETLAYOUT TRANSPARENTBLT - GRADIENTFILL SETLINKEDUFIS SETTEXTJUSTIFICATION COLORMATCHTOTARGETW CREATECOLORSPACEW').split(' ').map((n, i) => [i + 1, n] as const).filter(([, n]) => n !== '-'));
const EMR_BITMAPS = new Set([76, 77, 78, 79, 80, 81, 93, 94, 114, 116]), EMR_TEXTS = new Set([83, 84, 96, 97, 108]);
function emf(b: Buffer): any {
  const rect = (o: number) => [b.readInt32LE(o), b.readInt32LE(o + 4), b.readInt32LE(o + 8), b.readInt32LE(o + 12)];
  const nDesc = b.readUInt32LE(60), offDesc = b.readUInt32LE(64);
  const desc = nDesc && offDesc + nDesc * 2 <= b.length ? b.toString('utf16le', offDesc, offDesc + nDesc * 2).split('\0').filter(Boolean) : [];
  const hist: Record<string, number> = {};
  let p = 0, k = 0, plus = 0, bitmaps = 0, texts = 0, eof = false, broken = '';
  while (p + 8 <= b.length && k < 1_000_000) {
    const t = b.readUInt32LE(p), sz = b.readUInt32LE(p + 4);
    if (sz < 8 || sz % 4 || p + sz > b.length) { broken = `damaged record at 0x${p.toString(16)}`; break; }
    const n = EMR[t] ?? `type ${t}`;
    hist[n] = (hist[n] ?? 0) + 1;
    if (t === 70 && sz >= 16 && b.readUInt32LE(p + 12) === 0x2b464d45) plus++;
    if (EMR_BITMAPS.has(t)) bitmaps++;
    if (EMR_TEXTS.has(t)) texts++;
    k++; p += sz;
    if (t === 14) { eof = true; break; }
  }
  return {
    format: 'EMF (enhanced metafile)', version: '0x' + b.readUInt32LE(44).toString(16), declared_bytes: b.readUInt32LE(48), declared_records: b.readUInt32LE(52), records_read: k,
    objects: b.readUInt16LE(56), limits: rect(8), frame_hundredths_mm: rect(24), device_pixels: [b.readInt32LE(72), b.readInt32LE(76)], device_mm: [b.readInt32LE(80), b.readInt32LE(84)],
    ...(desc.length ? { description: desc } : {}), by_type: hist, ...(plus ? { emf_plus_comments: plus } : {}), bitmap_images: bitmaps, texts: texts,
    ...(broken ? { anomaly: broken } : !eof ? { anomaly: 'end record (EOF) missing' } : {}), ...(eof && p < b.length ? { bytes_after_end: b.length - p } : {}),
  };
}
const WMF: Record<number, string> = { 0: 'EOF', 0x0103: 'SETMAPMODE', 0x012d: 'SELECTOBJECT', 0x01f0: 'DELETEOBJECT', 0x020b: 'SETWINDOWORG', 0x020c: 'SETWINDOWEXT', 0x02fa: 'CREATEPENINDIRECT', 0x02fb: 'CREATEFONTINDIRECT', 0x02fc: 'CREATEBRUSHINDIRECT', 0x0324: 'POLYGON', 0x0325: 'POLYLINE', 0x0521: 'TEXTOUT', 0x0538: 'POLYPOLYGON', 0x0626: 'ESCAPE', 0x0922: 'BITBLT', 0x0940: 'DIBBITBLT', 0x0a32: 'EXTTEXTOUT', 0x0b23: 'STRETCHBLT', 0x0b41: 'DIBSTRETCHBLT', 0x0d33: 'SETDIBTODEV', 0x0f43: 'STRETCHDIB' };
function wmf(b: Buffer): any {
  const placeable = b.readUInt32LE(0) === 0x9ac6cdd7, h = placeable ? 22 : 0;
  let x = 0;
  if (placeable) for (let i = 0; i < 10; i++) x ^= b.readUInt16LE(i * 2);
  const hist: Record<string, number> = {}, alerts: string[] = [];
  let p = h + b.readUInt16LE(h + 2) * 2, k = 0, eof = false, broken = '';
  while (p + 6 <= b.length && k < 1_000_000) {
    const sz = b.readUInt32LE(p) * 2, fn = b.readUInt16LE(p + 4);
    if (sz < 6 || p + sz > b.length) { broken = `damaged record at 0x${p.toString(16)}`; break; }
    const n = WMF[fn] ?? '0x' + fn.toString(16);
    hist[n] = (hist[n] ?? 0) + 1;
    // SETABORTPROC escape (9): the 2005 WMF vulnerability (CVE-2005-4560) went through it
    if (fn === 0x0626 && sz >= 8 && b.readUInt16LE(p + 6) === 9) alerts.push(`SETABORTPROC escape at 0x${p.toString(16)} (2005 WMF vulnerability, CVE-2005-4560)`);
    k++; p += sz;
    if (fn === 0) { eof = true; break; }
  }
  return {
    format: 'WMF (Windows metafile)', ...(placeable ? { frame: [b.readInt16LE(6), b.readInt16LE(8), b.readInt16LE(10), b.readInt16LE(12)], units_per_inch: b.readUInt16LE(14), checksum: x === b.readUInt16LE(20) ? 'valid' : 'wrong' } : {}),
    storage: b.readUInt16LE(h) === 2 ? 'disk' : 'memory', version: '0x' + b.readUInt16LE(h + 4).toString(16), size_in_words: b.readUInt32LE(h + 6), objects: b.readUInt16LE(h + 10), records_read: k, by_function: hist,
    ...(alerts.length ? { alerts: alerts } : {}), ...(broken ? { anomaly: broken } : !eof ? { anomaly: 'end record (EOF) missing' } : {}), ...(eof && p < b.length ? { bytes_after_end: b.length - p } : {}),
  };
}

function image(b: Buffer, type: string): any | null {
  switch (type) {
    case 'emf': return emf(b);
    case 'wmf': return wmf(b);
    case 'jpeg': return jpeg(b);
    case 'png': return png(b);
    case 'gif': return gif(b);
    case 'tiff': return { format: 'TIFF', ...tiffTags(b) };
    case 'bmp': { const h = b.readUInt32LE(14), os2 = h === 12; return { format: 'BMP', header: h, width: os2 ? b.readUInt16LE(18) : b.readInt32LE(18), height: os2 ? b.readUInt16LE(20) : Math.abs(b.readInt32LE(22)), bits: b.readUInt16LE(os2 ? 24 : 28), compression: os2 ? 'none' : ['none', 'RLE8', 'RLE4', 'bitfields', 'JPEG', 'PNG'][b.readUInt32LE(30)] ?? b.readUInt32LE(30), pixels_at: '0x' + b.readUInt32LE(10).toString(16), bytes_after_end: Math.max(0, b.length - b.readUInt32LE(2)) || undefined }; }
    case 'ico': case 'cur': return { format: b.readUInt16LE(2) === 2 ? 'cursor' : 'icon', images: icoEntries(b).map((e) => ({ name: e.name, size: e.size, infos: e.info })) };
    case 'icns': return { format: 'ICNS', images: icnsEntries(b).map((e) => ({ type: e.info, file: e.name, size: e.size })) };
    case 'psd': return psd(b);
    case 'dds': { const f = L(b, 84, 4); return { format: 'DDS', width: b.readUInt32LE(16), height: b.readUInt32LE(12), depth: b.readUInt32LE(24), levels: b.readUInt32LE(28), texture: f === 'DX10' ? DXGI[b.readUInt32LE(128)] ?? `DXGI ${b.readUInt32LE(128)}` : f.trim().replace(/\0/g, '') || `${plural(b.readUInt32LE(88), 'bit')}`, cube: b.readUInt32LE(112) & 0x200 ? 'yes' : 'no' }; }
    case 'ktx': { if (b[5] === 0x32) return { format: 'KTX2', vkFormat: b.readUInt32LE(12), width: b.readUInt32LE(20), height: b.readUInt32LE(24), depth: b.readUInt32LE(28), layers: b.readUInt32LE(32), faces: b.readUInt32LE(36), levels: b.readUInt32LE(40), overcompression: ['none', 'BasisLZ', 'Zstandard', 'ZLIB'][b.readUInt32LE(44)] }; const le = b.readUInt32LE(12) === 0x04030201, u = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)); return { format: 'KTX', gl_type: '0x' + u(16).toString(16), internal_format: '0x' + u(28).toString(16), width: u(36), height: u(40), depth: u(44), layers: u(48), faces: u(52), levels: u(56) }; }
    case 'astc': { const u = (o: number) => b[o] | (b[o + 1] << 8) | (b[o + 2] << 16); return { format: 'ASTC', block: `${b[4]}×${b[5]}×${b[6]}`, width: u(7), height: u(10), depth: u(13) }; }
    case 'pvr': { const v3 = L(b, 0, 3) === 'PVR'; return v3 ? { format: 'PVR v3', pixels: '0x' + b.readBigUInt64LE(8).toString(16), width: b.readUInt32LE(28), height: b.readUInt32LE(24), depth: b.readUInt32LE(32), surfaces: b.readUInt32LE(36), faces: b.readUInt32LE(40), levels: b.readUInt32LE(44) } : { format: 'PVR v2', height: b.readUInt32LE(4), width: b.readUInt32LE(8) }; }
    case 'qoi': return { format: 'QOI', width: b.readUInt32BE(4), height: b.readUInt32BE(8), channels: b[12], colorspace: b[13] ? 'linear' : 'sRGB' };
    case 'webp': { const out: any = { format: 'WebP', blocks: [] }; for (let p = 12; p + 8 <= b.length;) { const t = L(b, p, 4), n = b.readUInt32LE(p + 4), d = b.subarray(p + 8, p + 8 + n); out.blocks.push(`${t.trim()} ${n}`); if (t === 'VP8X') Object.assign(out, { width: 1 + d.readUIntLE(4, 3), height: 1 + d.readUIntLE(7, 3), alpha: d[0] & 0x10 ? 'yes' : 'no', animation: d[0] & 2 ? 'yes' : 'no' }); else if (t === 'VP8 ' && out.width === undefined) Object.assign(out, { width: d.readUInt16LE(6) & 0x3fff, height: d.readUInt16LE(8) & 0x3fff, encoding: 'lossy' }); else if (t === 'VP8L' && out.width === undefined) { const v = d.readUInt32LE(1); Object.assign(out, { width: (v & 0x3fff) + 1, height: ((v >> 14) & 0x3fff) + 1, encoding: 'lossless' }); } else if (t === 'EXIF') { try { out.exif = tiffTags(Buffer.from(L(d, 0, 4) === 'Exif' ? d.subarray(6) : d)); } catch { /* unreadable */ } } else if (t === 'XMP ') out.xmp = cutText(clean(d.toString('utf8')), 20000); else if (t === 'ANMF') out.images = (out.images ?? 0) + 1; p += 8 + n + (n & 1); } out.blocks = cutList(out.blocks, 200); return out; }
    case 'svg': return null;
    default: return null;
  }
}

// ---------- ISO boxes (MP4, MOV, HEIC, AVIF, JPEG 2000) ----------
const CONT = new Set('moov trak mdia minf stbl udta edts dinf moof traf mvex meta ilst schi sinf rinf strk strd iprp ipco jp2h grpl'.split(' '));
const DRM: Record<string, string> = { 'edef8ba9-79d6-4ace-a3c8-27dcd51d21ed': 'Widevine', '9a04f079-9840-4286-ab92-e65be0885f95': 'PlayReady', '94ce86fb-07ff-4f43-adb8-93d2fa968ca2': 'FairPlay', '1077efec-c0b2-4d02-ace3-3c1e52e2fb4b': 'W3C Clear Key' };
function bmff(b: Buffer): any {
  const out: any = { format: 'ISO container', tracks: [], boxes: [] }, r = new Bin(b, false);
  let tr: any = null, budget = 4000;
  const walk = (s: number, e: number, d: number, path: string) => {
    for (let p = s; p + 8 <= e && budget-- > 0;) {
      let n = r.u32(p), h = 8; const t = L(b, p + 4, 4);
      if (n === 1) { n = r.n64(p + 8); h = 16; } else if (n === 0) n = e - p;
      if (n < h || p + n > e + 8) break;
      const o = p + h, end = Math.min(e, p + n);
      if (d < 2 && out.boxes.length < 200) out.boxes.push(`${'  '.repeat(d)}${t} ${n}`);
      const full = () => b[o];
      switch (t) {
        case 'ftyp': out.brand = L(b, o, 4); out.compatible_brands = Array.from({ length: Math.max(0, (end - o - 8) / 4) }, (_, i) => L(b, o + 8 + i * 4, 4)).join(' '); break;
        case 'mvhd': { const v1 = full(), ts = r.u32(o + (v1 ? 20 : 12)), dur = v1 ? r.n64(o + 24) : r.u32(o + 16), c = v1 ? r.n64(o + 4) : r.u32(o + 4); out.duration_s = ts ? Number((dur / ts).toFixed(3)) : 0; if (c) out.created = new Date((c - 2082844800) * 1000).toISOString(); break; }
        case 'trak': tr = {}; out.tracks.push(tr); break;
        case 'tkhd': { const v1 = full(), q = o + (v1 ? 88 : 76); if (tr && r.has(q, 8)) { tr.id = r.u32(o + (v1 ? 20 : 12)); const w = r.u32(q) / 65536, hh = r.u32(q + 4) / 65536; if (w) tr.dimensions = `${w}×${hh}`; } break; }
        case 'mdhd': { const v1 = full(), ts = r.u32(o + (v1 ? 20 : 12)), dur = v1 ? r.n64(o + 24) : r.u32(o + 16), lg = r.u16(o + (v1 ? 32 : 20)); if (tr) { tr.duration_s = ts ? Number((dur / ts).toFixed(3)) : 0; tr.language = String.fromCharCode(((lg >> 10) & 31) + 96, ((lg >> 5) & 31) + 96, (lg & 31) + 96); } break; }
        case 'hdlr': if (tr && !tr.type) tr.type = ({ vide: 'video', soun: 'audio', subt: 'subtitles', text: 'text', meta: 'metadata', hint: 'hints' } as any)[L(b, o + 8, 4)] ?? L(b, o + 8, 4); break;
        case 'stsd': if (tr) { const f = L(b, o + 12, 4); tr.codec = f; if (tr.type === 'video') tr.image = `${r.u16(o + 8 + 32)}×${r.u16(o + 8 + 34)}`; if (tr.type === 'audio') { tr.channels = r.u16(o + 8 + 24); tr.frequency = r.u32(o + 8 + 32) >>> 16; } const fr = b.indexOf('frma', o, 'latin1'); if (fr > 0 && fr < end) tr.original_codec = L(b, fr + 4, 4); const sc = b.indexOf('schm', o, 'latin1'); if (sc > 0 && sc < end) tr.protection = L(b, sc + 8, 4); } break;
        case 'stsz': if (tr) tr.samples = r.u32(o + 8); break;
        case 'pssh': { const id = r.slice(o + 4, 16).toString('hex').replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/, '$1-$2-$3-$4-$5'); (out.drm ??= []).push(DRM[id] ?? id); break; }
        case 'data': if (/ilst$/.test(path.split('/').slice(0, -1).join('/')) || path.includes('ilst')) { const k = path.split('/').pop()!, ty = r.u32(o); (out.metadata ??= {})[k] = ty === 1 ? cutText(b.toString('utf8', o + 8, end), 2000) : ty === 13 || ty === 14 ? `image (${plural(end - o - 8, 'byte')})` : b.toString('hex', o + 8, Math.min(end, o + 24)); } break;
        case 'ispe': out.width ??= r.u32(o + 4); out.height ??= r.u32(o + 8); break;
        case 'ihdr': out.width = r.u32(o + 4); out.height = r.u32(o); out.components = r.u16(o + 8); break;
        case 'infe': (out.elements ??= []).push(`${L(b, o + (full() >= 3 ? 10 : 8), 4)}`); break;
        case 'uuid': (out.uuid ??= []).push(r.slice(o, 16).toString('hex')); if (b.indexOf('<x:xmpmeta', o, 'latin1') > 0 && b.indexOf('<x:xmpmeta', o, 'latin1') < end) out.xmp = cutText(clean(b.toString('utf8', o + 16, end)), 20000); break;
        case 'Exif': break;
      }
      if (/^\xa9xyz$/.test(t)) out.position = clean(b.toString('utf8', o + 4, end));
      if (CONT.has(t) || path.endsWith('ilst')) { const skip = t === 'meta' ? (L(b, o + 4, 4) === 'hdlr' ? 0 : 4) : 0; walk(o + skip, end, d + 1, `${path}/${t}`); }
      else if (t === 'iinf') walk(o + (full() ? 8 : 6), end, d + 1, `${path}/${t}`);
      p += n;
    }
  };
  walk(0, b.length, 0, '');
  if (out.elements) out.elements = out.elements.slice(0, 200).join(' ') + (out.elements.length > 200 ? ` … (+${out.elements.length - 200} more)` : '');
  const ex = b.indexOf('Exif\0\0', 0, 'latin1');
  if (/^(heic|heix|mif1|avif|msf1|hevc)$/.test(out.brand ?? '') && ex > 0) { try { out.exif = tiffTags(Buffer.from(b.subarray(ex + 6))); } catch { /* unreadable */ } }
  if (!out.tracks.length) delete out.tracks;
  return out;
}

// ---------- EBML (Matroska, WebM) ----------
const EBML: Record<number, [string, 'm' | 'u' | 's' | 'f' | 'b' | 'd']> = { 0x1a45dfa3: ['EBML', 'm'], 0x4282: ['type', 's'], 0x4287: ['version', 'u'], 0x18538067: ['Segment', 'm'], 0x1549a966: ['Info', 'm'], 0x2ad7b1: ['scale', 'u'], 0x4489: ['duration', 'f'], 0x4461: ['date', 'd'], 0x7ba9: ['title', 's'], 0x4d80: ['muxing_app', 's'], 0x5741: ['software', 's'], 0x1654ae6b: ['Tracks', 'm'], 0xae: ['Track', 'm'], 0xd7: ['number', 'u'], 0x83: ['track_type', 'u'], 0x86: ['codec', 's'], 0x22b59c: ['language', 's'], 0x536e: ['name', 's'], 0xe0: ['Video', 'm'], 0xb0: ['width', 'u'], 0xba: ['height', 'u'], 0xe1: ['Audio', 'm'], 0xb5: ['frequency', 'f'], 0x9f: ['channels', 'u'], 0x1941a469: ['Attachments', 'm'], 0x61a7: ['File', 'm'], 0x466e: ['file', 's'], 0x4660: ['mime', 's'], 0x1254c367: ['Tags', 'm'], 0x7373: ['Tag', 'm'], 0x67c8: ['SimpleTag', 'm'], 0x45a3: ['key', 's'], 0x4487: ['value', 's'], 0x6d80: ['Encodings', 'm'], 0x6240: ['Encoding', 'm'], 0x5033: ['typeEnc', 'u'] };
function ebml(b: Buffer): any {
  const out: any = { format: 'Matroska', tracks: [], attachments: [], tags: {} };
  let tr: any = null, key = '', budget = 20000, clusters = 0, scale = 1e6;
  const vint = (p: number, keep: boolean): [number, number] => { const f = b[p]; if (!f) return [-1, 8]; const n = Math.clz32(f) - 23; let v = keep ? f : f & ((1 << (8 - n)) - 1); let ones = !keep && v === (1 << (8 - n)) - 1; for (let i = 1; i < n; i++) { v = v * 256 + b[p + i]; if (b[p + i] !== 255) ones = false; } return [ones ? -2 : v, n]; };
  const walk = (s: number, e: number) => {
    for (let p = s; p < e && budget-- > 0;) {
      const [id, a] = vint(p, true); if (id < 0) break;
      const [sz0, c] = vint(p + a, false), o = p + a + c, sz = sz0 === -2 ? e - o : sz0, end = Math.min(e, o + sz), k = EBML[id];
      if (id === 0x1f43b675) clusters++;
      if (k) {
        const [n, ty] = k, v = ty === 'u' ? Number('0x' + (b.toString('hex', o, end) || '0')) : ty === 's' ? clean(b.toString('utf8', o, end)) : ty === 'f' ? (sz === 4 ? b.readFloatBE(o) : sz === 8 ? b.readDoubleBE(o) : 0) : ty === 'd' ? new Date(Date.UTC(2001, 0, 1) + Number(b.readBigInt64BE(o) / 1000000n)).toISOString() : undefined;
        if (n === 'Track') { tr = {}; out.tracks.push(tr); }
        if (n === 'File') out.attachments.push({});
        if (ty === 'm') walk(o, end);
        else if (n === 'type') out.format = v === 'webm' ? 'WebM' : 'Matroska';
        else if (n === 'scale') scale = v as number;
        else if (n === 'duration') out.duration = v;
        else if (['date', 'title', 'muxing_app', 'software'].includes(n)) out[n] = v;
        else if (n === 'track_type' && tr) tr.kind = ({ 1: 'video', 2: 'audio', 17: 'subtitles' } as any)[v as number] ?? v;
        else if (['number', 'codec', 'language', 'name', 'width', 'height', 'frequency', 'channels'].includes(n) && tr) tr[n] = v;
        else if (n === 'typeEnc' && tr) tr.encoding = v === 1 ? 'encrypted' : 'compressed';
        else if (n === 'file' || n === 'mime') out.attachments[out.attachments.length - 1][n] = v;
        else if (n === 'key') key = v as string;
        else if (n === 'value') out.tags[key] = cutText(String(v), 2000);
      }
      p = sz0 === -2 && k?.[1] !== 'm' ? e : o + sz;
    }
  };
  walk(0, b.length);
  if (out.duration) { out.duration_s = Number((out.duration * scale / 1e9).toFixed(3)); delete out.duration; }
  out.clusters = clusters;
  return out;
}

// ---------- RIFF, IFF, sounds ----------
function riff(b: Buffer): any {
  const le = L(b, 0, 4) !== 'FORM', form = L(b, 8, 4), u = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)), out: any = { format: `${L(b, 0, 4)} ${form}`, blocks: [], infos: {} };
  const FMT: Record<number, string> = { 1: 'PCM', 2: 'Microsoft ADPCM', 3: 'float', 6: 'A-law', 7: 'µ-law', 0x11: 'IMA ADPCM', 0x50: 'MPEG', 0x55: 'MP3', 0x161: 'WMA', 0x162: 'WMA Pro', 0x163: 'WMA Lossless', 0x165: 'XMA', 0x166: 'XMA2', 0x2000: 'AC-3', 0xfffe: 'extensible', 0xffff: 'Wwise Vorbis' };
  /** XMA2WAVEFORMAT (xma2defs.h), big-endian in Xbox 360 files: loop, frequency, blocks, streams. */
  const xma2wf = (o: number, n: number) => {
    const ns = b[o + 1], streams = Array.from({ length: Math.min(ns, 64) }, (_, i) => o + 40 + i * 4).filter((q) => q + 4 <= o + n && q + 4 <= b.length).map((q) => ({ channels: b[q], mask: '0x' + b.readUInt16BE(q + 2).toString(16) }));
    return { version: b[o], streams: ns, loops: b[o + 3] === 255 ? 'infinite' : b[o + 3], loop_start: b.readUInt32BE(o + 4), loop_end: b.readUInt32BE(o + 8), frequency: b.readUInt32BE(o + 12), options: '0x' + b.readUInt32BE(o + 16).toString(16), bytes_per_block: b.readUInt32BE(o + 24), encoded_samples: b.readUInt32BE(o + 28), source_samples: b.readUInt32BE(o + 32), ...(n >= 40 ? { blocks: b.readUInt32BE(o + 36) } : {}), ...(streams.length ? { channels: streams.reduce((s, x) => s + x.channels, 0), stream_details: streams } : {}), order: 'big-endian' };
  };
  const walk = (s: number, e: number, d: number) => {
    for (let p = s; p + 8 <= e && out.blocks.length < 400;) {
      const t = L(b, p, 4), n = u(p + 4), o = p + 8, end = Math.min(e, o + n);
      const list = t === 'LIST' || t === 'RIFF' || t === 'FORM' || t === 'CAT ';
      out.blocks.push(`${'  '.repeat(d)}${t}${list ? ' ' + L(b, o, 4) : ''} ${n}`);
      if (list) walk(o + 4, end, d + 1);
      else if (t === 'fmt ' && n >= 16) {
        const tag = b.readUInt16LE(o), second = out.codec !== undefined;
        if (second) (out.anomalies ??= []).push(`additional fmt chunk at 0x${p.toString(16)}: not interpreted`);
        else if (tag === 0x165) out.codec = FMT[tag];
        // Xbox 360 variant: the fmt chunk directly contains a big-endian XMA2WAVEFORMAT (version 3 or 4)
        else if ((b[o] === 3 || b[o] === 4) && b[o + 1] >= 1 && n >= 40 && b.readUInt32BE(o + 12) >= 8000 && b.readUInt32BE(o + 12) <= 192000) { out.codec = 'XMA2 (XMA2WAVEFORMAT structure in the fmt chunk)'; out.xma2 = xma2wf(o, n); out.frequency = out.xma2.frequency; out.channels = out.xma2.channels; }
        else {
          Object.assign(out, { codec: FMT[tag] ?? '0x' + tag.toString(16), channels: b.readUInt16LE(o + 2), frequency: b.readUInt32LE(o + 4), bytes_per_second: b.readUInt32LE(o + 8), block_align: b.readUInt16LE(o + 12), bits: b.readUInt16LE(o + 14), ...(n >= 18 ? { extra_fmt_bytes: b.readUInt16LE(o + 16) } : {}) });
        }
        if (!second) {
          // XMA2WAVEFORMATEX (52 bytes): streams, channel mask, samples, blocks, play and loop
          if (tag === 0x166 && n >= 52 && o + 52 <= b.length) out.xma2 = { streams: b.readUInt16LE(o + 18), channel_mask: '0x' + b.readUInt32LE(o + 20).toString(16), encoded_samples: b.readUInt32LE(o + 24), bytes_per_block: b.readUInt32LE(o + 28), play_start: b.readUInt32LE(o + 32), play_duration: b.readUInt32LE(o + 36), loop_start: b.readUInt32LE(o + 40), loop_duration: b.readUInt32LE(o + 44), loops: b[o + 48] === 255 ? 'infinite' : b[o + 48], encoder_version: b[o + 49], blocks: b.readUInt16LE(o + 50) };
          // XMAWAVEFORMAT (XMA 1): streams of 20 bytes each
          if (tag === 0x165 && n >= 12) { const ns = b.readUInt16LE(o + 8); out.xma = { options: b.readUInt16LE(o + 4), max_jump: b.readUInt16LE(o + 6), streams: Array.from({ length: Math.min(ns, 64) }, (_, i) => o + 12 + i * 20).filter((q) => q + 20 <= o + n).map((q) => ({ frequency: b.readUInt32LE(q + 4), channels: b[q + 17], loop_start: b.readUInt32LE(q + 8), loop_end: b.readUInt32LE(q + 12) })), loops: b[o + 10], version: b[o + 11] }; Object.assign(out, { channels: out.xma.streams.reduce((s: number, f: any) => s + f.channels, 0), frequency: out.xma.streams[0]?.frequency ?? 0, bits: b.readUInt16LE(o + 2) }); }
        }
      }
      // XMA2 chunk of old Xbox 360 files (XMA2WAVEFORMAT, big-endian)
      else if (t === 'XMA2' && n >= 36) out.xma2 = xma2wf(o, n);
      else if (t === 'seek' && out.xma2) out.xma2.seek_entries = Math.floor(n / 4);
      else if (t === 'data' && out.bytes_per_second) out.duration_s = Number((n / out.bytes_per_second).toFixed(3));
      else if (t === 'avih') Object.assign(out, { width: u(o + 32), height: u(o + 36), images: u(o + 16), frames_per_second: u(o) ? Number((1e6 / u(o)).toFixed(3)) : 0 });
      else if (t === 'strh') (out.streams ??= []).push(`${L(b, o, 4)} ${clean(L(b, o + 4, 4))}`);
      else if (/^I[A-Z]{3}$/.test(t) && d > 0) out.infos[t] = cutText(clean(b.toString('utf8', o, end)), 1000);
      else if (t === 'COMM' && !le) Object.assign(out, { channels: b.readUInt16BE(o), samples: b.readUInt32BE(o + 2), bits: b.readUInt16BE(o + 6), frequency: (() => { const ex = b.readUInt16BE(o + 8) - 16383, m = b.readUInt32BE(o + 10); return Math.round(m * 2 ** (ex - 31)); })() });
      else if (['NAME', 'AUTH', '(c) ', 'ANNO'].includes(t) && !le) out.infos[t.trim()] = cutText(clean(b.toString('latin1', o, end)), 1000);
      p = o + n + (n & 1);
    }
  };
  walk(0, b.length, 0);
  if (!Object.keys(out.infos).length) delete out.infos;
  return out;
}
function comments(b: Buffer, p: number): { tool: string; fields: Record<string, string> } { const n = b.readUInt32LE(p), tool = b.toString('utf8', p + 4, p + 4 + n); p += 4 + n; const c = b.readUInt32LE(p), fields: Record<string, string> = {}; p += 4; for (let i = 0; i < Math.min(c, 300) && p + 4 <= b.length; i++) { const l = b.readUInt32LE(p), s = b.toString('utf8', p + 4, p + 4 + l), k = s.indexOf('='); if (k > 0) fields[s.slice(0, k)] = s.slice(k + 1, k + 400); p += 4 + l; } return { tool, fields }; }
function ogg(b: Buffer): any {
  const out: any = { format: 'Ogg', streams: [] }, st = new Map<number, any>();
  let p = 0, pages = 0;
  while (p + 27 <= b.length && L(b, p, 4) === 'OggS') {
    const ser = b.readUInt32LE(p + 14), ns = b[p + 26]; let n = 0; for (let i = 0; i < ns; i++) n += b[p + 27 + i];
    const d = b.subarray(p + 27 + ns, p + 27 + ns + n);
    let s = st.get(ser); if (!s) { s = { pages: 0 }; st.set(ser, s); out.streams.push(s); }
    s.pages++; pages++;
    if (s.pages === 1) { if (L(d, 1, 6) === 'vorbis') Object.assign(s, { codec: 'Vorbis', channels: d[11], frequency: d.readUInt32LE(12) }); else if (L(d, 0, 8) === 'OpusHead') {
      // First packet only (lacing table), RFC 7845 § 5.1
      let pl = 0; for (let i = 0; i < ns; i++) { pl += b[p + 27 + i]; if (b[p + 27 + i] < 255) break; }
      const h = d.subarray(0, pl), fam = h[18], ch = h[9];
      Object.assign(s, { codec: 'Opus', version: h[8], channels: ch, pre_skip: h.readUInt16LE(10), frequency: h.readUInt32LE(12), output_gain_db: Number((h.readInt16LE(16) / 256).toFixed(2)), channel_family: fam });
      if (fam === 1 || fam === 2 || fam === 255) { if (h.length < 21 + ch) (s.anomalies ??= []).push(`malformed OpusHead: channel mapping table of ${plural(Math.max(0, h.length - 21), 'byte')} for ${ch} channels`); else s.channel_table = { streams: h[19], coupled_streams: h[20], match: [...h.subarray(21, 21 + ch)] }; }
      else if (fam === 3) s.channel_table = 'demixing matrix (family 3): not interpreted';
      if (!(b[p + 5] & 2)) (s.anomalies ??= []).push('OpusHead page without the beginning-of-stream flag');
      if (pl < d.length) (s.anomalies ??= []).push('OpusHead page carrying another packet');
    } else if (L(d, 1, 6) === 'theora') Object.assign(s, { codec: 'Theora', width: d.readUInt16BE(10) * 16, height: d.readUInt16BE(12) * 16 }); else if (L(d, 1, 4) === 'FLAC') s.codec = 'FLAC'; else if (L(d, 0, 5) === 'Speex') s.codec = 'Speex'; }
    if (s.pages === 2) { try { if (L(d, 1, 6) === 'vorbis' || L(d, 1, 6) === 'theora') Object.assign(s, comments(d, 7)); else if (L(d, 0, 8) === 'OpusTags') Object.assign(s, comments(d, 8)); } catch { /* comment spanning several pages */ } }
    const g = Number(b.readBigInt64LE(p + 6)); if (g > 0 && s.frequency) s.duration_s = Number((g / (s.codec === 'Opus' ? 48000 : s.frequency)).toFixed(3));
    p += 27 + ns + n;
  }
  out.pages = pages;
  return out;
}
function flac(b: Buffer): any { const out: any = { format: 'FLAC', blocks: [] }, T = ['STREAMINFO', 'PADDING', 'APPLICATION', 'SEEKTABLE', 'VORBIS_COMMENT', 'CUESHEET', 'PICTURE']; for (let p = 4; p + 4 <= b.length;) { const h = b[p], t = h & 0x7f, n = b.readUIntBE(p + 1, 3), o = p + 4; out.blocks.push(`${T[t] ?? t} ${n}`); if (t === 0) { const v = b.readBigUInt64BE(o + 10), f = Number(v >> 44n), tot = Number(v & 0xfffffffffn); Object.assign(out, { frequency: f, channels: Number((v >> 41n) & 7n) + 1, bits: Number((v >> 36n) & 31n) + 1, samples: tot, duration_s: f ? Number((tot / f).toFixed(3)) : 0, md5: b.toString('hex', o + 18, o + 34) }); } else if (t === 4) Object.assign(out, comments(b, o)); else if (t === 6) { const ml = b.readUInt32BE(o + 4), dl = b.readUInt32BE(o + 8 + ml), q = o + 12 + ml + dl; (out.images ??= []).push(`${L(b, o + 8, ml)} ${b.readUInt32BE(q)}×${b.readUInt32BE(q + 4)}`); } p = o + n; if (h & 0x80) break; } return out; }
function mp3(b: Buffer): any {
  const out: any = { format: 'MP3' };
  let p = 0;
  if (L(b, 0, 3) === 'ID3') {
    const v = b[3], n = (b[6] << 21) | (b[7] << 14) | (b[8] << 7) | b[9], end = 10 + n, tags: Record<string, string> = {};
    out.id3 = `2.${v}.${b[4]}`;
    for (let q = 10; q + 10 < end;) { const il = v === 2 ? 3 : 4, id = L(b, q, il); if (!/^[A-Z0-9]+$/.test(id)) break; const sz = v === 2 ? b.readUIntBE(q + 3, 3) : v === 4 ? (b[q + 4] << 21) | (b[q + 5] << 14) | (b[q + 6] << 7) | b[q + 7] : b.readUInt32BE(q + 4), o = q + (v === 2 ? 6 : 10), d = b.subarray(o, o + sz); const dec = (x: Buffer, e: number) => { if (e === 1) { const s = x[0] === 0xfe ? Buffer.from(x.subarray(2)).swap16() : x.subarray(x[0] === 0xff ? 2 : 0); return s.toString('utf16le'); } if (e === 2) { const s = Buffer.from(x.subarray(0, x.length & ~1)); s.swap16(); return s.toString('utf16le'); } return x.toString(e === 3 ? 'utf8' : 'latin1'); }; if (id[0] === 'T' && d.length > 1) tags[id] = cutText(clean(dec(Buffer.from(d.subarray(1)), d[0])), 1000); else if (id === 'COMM' || id === 'USLT') tags[id] = cutText(clean(dec(Buffer.from(d.subarray(4)), d[0])), 4000); else if (id === 'APIC' || id === 'PIC') tags[id] = `image (${sz} bytes)`; else if (id === 'PRIV' || id === 'WXXX' || id === 'GEOB') tags[id] = clean(L(d, 0, 80)); q = o + sz; }
    out.tags = tags;
    p = end;
  }
  while (p + 4 < b.length && !(b[p] === 0xff && (b[p + 1] & 0xe0) === 0xe0)) p++;
  if (p + 4 < b.length) { const v = (b[p + 1] >> 3) & 3, l = (b[p + 1] >> 1) & 3, br = b[p + 2] >> 4, sr = (b[p + 2] >> 2) & 3, BR = [[0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320], [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160]], SR = [[11025, 12000, 8000], [], [22050, 24000, 16000], [44100, 48000, 32000]]; out.mpeg = `MPEG ${v === 3 ? 1 : v === 2 ? 2 : 2.5} layer ${4 - l}`; out.bitrate_kbps = BR[v === 3 ? 0 : 1][br]; out.frequency = SR[v][sr]; out.mode = ['stereo', 'joint stereo', 'dual channel', 'mono'][b[p + 3] >> 6]; const x = b.indexOf('LAME', p, 'latin1'); if (x > 0 && x < p + 600) out.encoder = clean(L(b, x, 9)); if (out.bitrate_kbps) out.duration_s = Number((((b.length - p) * 8) / (out.bitrate_kbps * 1000)).toFixed(1)); }
  if (b.length > 128 && L(b, b.length - 128, 3) === 'TAG') { const o = b.length - 128; out.id3v1 = { title: clean(L(b, o + 3, 30)), artist: clean(L(b, o + 33, 30)), album: clean(L(b, o + 63, 30)), year: clean(L(b, o + 93, 4)) }; }
  return out;
}
function amf0(b: Buffer, p: number): [any, number] { const t = b[p++]; switch (t) { case 0: return [b.readDoubleBE(p), p + 8]; case 1: return [!!b[p], p + 1]; case 2: { const n = b.readUInt16BE(p); return [b.toString('utf8', p + 2, p + 2 + n), p + 2 + n]; } case 3: case 8: { if (t === 8) p += 4; const o: any = {}; for (let i = 0; i < 500; i++) { const n = b.readUInt16BE(p); if (!n && b[p + 2] === 9) return [o, p + 3]; const k = b.toString('utf8', p + 2, p + 2 + n); let v; [v, p] = amf0(b, p + 2 + n); o[k] = v; } return [o, p]; } case 5: case 6: return [null, p]; case 10: { const n = b.readUInt32BE(p), l: any[] = []; p += 4; for (let i = 0; i < Math.min(n, 5000); i++) { let v; [v, p] = amf0(b, p); l.push(v); } return [l.length > 40 ? `${plural(l.length, 'value')}` : l, p]; } case 11: return [new Date(b.readDoubleBE(p)).toISOString(), p + 10]; default: throw new Error('AMF'); } }
function flv(b: Buffer): any { const out: any = { format: 'FLV', video: b[4] & 1 ? 'yes' : 'no', audio: b[4] & 4 ? 'yes' : 'no', tags: {} }; for (let p = b.readUInt32BE(5) + 4; p + 11 < b.length;) { const t = b[p] & 31, n = b.readUIntBE(p + 1, 3), o = p + 11, k = ({ 8: 'audio', 9: 'video', 18: 'script' } as any)[t] ?? t; out.tags[k] = (out.tags[k] ?? 0) + 1; if (t === 18 && !out.metadata) { try { const [, q] = amf0(b, o); out.metadata = amf0(b, q)[0]; } catch { /* unreadable AMF */ } } out.duration_ms = b.readUIntBE(p + 4, 3) | (b[p + 7] << 24); p = o + n + 4; } return out; }
function midi(b: Buffer): any { const out: any = { format: 'MIDI', type: b.readUInt16BE(8), tracks: b.readUInt16BE(10), division: b.readUInt16BE(12), texts: [] as string[], notes: 0 }; for (let p = 14; p + 8 <= b.length;) { const t = L(b, p, 4), n = b.readUInt32BE(p + 4), e = Math.min(b.length, p + 8 + n); if (t === 'MTrk') { let q = p + 8, st = 0; const v = () => { let x = 0; for (let i = 0; i < 4; i++) { const c = b[q++]; x = (x << 7) | (c & 127); if (c < 128) break; } return x; }; while (q < e) { v(); let c = b[q]; if (c & 0x80) { q++; if (c < 0xf0) st = c; } else c = st; if (c === 0xff) { const m = b[q++], l = v(); if (m >= 1 && m <= 7 && out.texts.length < 60) out.texts.push(`${['', 'text', 'copyright', 'track', 'instrument', 'lyric', 'marker', 'cue point'][m]}: ${clean(txt8(b.subarray(q, q + l)))}`); if (m === 0x51 && !out.tempo) out.tempo = Math.round(60e6 / b.readUIntBE(q, 3)); q += l; } else if (c === 0xf0 || c === 0xf7) q += v(); else { const k = c >> 4; if (k === 9 && b[q + 1]) out.notes++; q += k === 0xc || k === 0xd ? 1 : 2; } } } p = e; } return out; }

// ---------- Fonts ----------
const NAMES = ['copyright', 'family', 'style', 'unique_id', 'full_name', 'version', 'postscript_name', 'trademark', 'manufacturer', 'designer', 'description', 'vendor_url', 'designer_url', 'license', 'license_url'];
function nameTable(d: Buffer): Record<string, string> { const n = d.readUInt16BE(2), so = d.readUInt16BE(4), out: Record<string, string> = {}; for (let i = 0; i < n && 6 + i * 12 + 12 <= d.length; i++) { const o = 6 + i * 12, pl = d.readUInt16BE(o), id = d.readUInt16BE(o + 6), len = d.readUInt16BE(o + 8), off = so + d.readUInt16BE(o + 10); if (!NAMES[id] || out[NAMES[id]]) continue; const s = Buffer.from(d.subarray(off, off + len)); out[NAMES[id]] = cutText(clean(pl === 1 ? s.toString('latin1') : s.length % 2 ? s.toString('latin1') : s.swap16().toString('utf16le')), 1000); } return out; }
export interface FontTable { tag: string; off: number; size: number; orig: number }
export function woffTables(b: Buffer): FontTable[] { return Array.from({ length: b.readUInt16BE(12) }, (_, i) => { const o = 44 + i * 20; return { tag: L(b, o, 4), off: b.readUInt32BE(o + 4), size: b.readUInt32BE(o + 8), orig: b.readUInt32BE(o + 12) }; }); }
/** WOFF → sfnt. */
export function woffToSfnt(b: Buffer): Buffer { const ts = woffTables(b).sort((x, y) => (x.tag < y.tag ? -1 : 1)), n = ts.length, es = Math.floor(Math.log2(n)), head = Buffer.alloc(12 + n * 16); head.writeUInt32BE(b.readUInt32BE(4), 0); head.writeUInt16BE(n, 4); head.writeUInt16BE(2 ** es * 16, 6); head.writeUInt16BE(es, 8); head.writeUInt16BE(n * 16 - 2 ** es * 16, 10); const parts = [head]; let off = head.length; ts.forEach((t, i) => { const raw = b.subarray(t.off, t.off + t.size), d = t.size < t.orig ? inflateSync(raw, { maxOutputLength: Math.max(t.orig, 1) + 64 }) : raw, pd = Buffer.alloc((d.length + 3) & ~3); d.copy(pd); let sum = 0; for (let k = 0; k < pd.length; k += 4) sum = (sum + pd.readUInt32BE(k)) >>> 0; head.write(t.tag, 12 + i * 16, 'latin1'); head.writeUInt32BE(sum, 16 + i * 16); head.writeUInt32BE(off, 20 + i * 16); head.writeUInt32BE(d.length, 24 + i * 16); parts.push(pd); off += pd.length; }); return Buffer.concat(parts); }
function sfnt(b: Buffer, at = 0): any {
  const n = b.readUInt16BE(at + 4), tb = new Map<string, Buffer>(), sizes: string[] = [];
  for (let i = 0; i < n && at + 12 + i * 16 + 16 <= b.length; i++) { const o = at + 12 + i * 16, t = L(b, o, 4), off = b.readUInt32BE(o + 8), sz = b.readUInt32BE(o + 12); tb.set(t, b.subarray(off, off + sz)); sizes.push(`${t.trim()} ${human(sz)}`); }
  const out: any = { format: L(b, at, 4) === 'OTTO' ? 'OpenType (CFF)' : 'TrueType' }, nm = tb.get('name'), hd = tb.get('head'), mx = tb.get('maxp'), os = tb.get('OS/2'), fv = tb.get('fvar');
  if (nm) Object.assign(out, nameTable(nm));
  if (mx && mx.length >= 6) out.glyphs = mx.readUInt16BE(4);
  if (hd && hd.length >= 54) { out.units_per_em = hd.readUInt16BE(18); out.modified = new Date((Number(hd.readBigInt64BE(28)) - 2082844800) * 1000).toISOString().slice(0, 10); }
  if (os && os.length >= 10) { out.weight = os.readUInt16BE(4); const f = os.readUInt16BE(8); out.embedding = f === 0 ? 'installable' : f & 2 ? 'restricted' : f & 4 ? 'preview and print' : f & 8 ? 'editable' : f; }
  if (fv && fv.length >= 16) { const o = fv.readUInt16BE(4), c = fv.readUInt16BE(8), z = fv.readUInt16BE(10); out.axes = Array.from({ length: c }, (_, i) => `${L(fv, o + i * z, 4)} ${fv.readInt32BE(o + i * z + 4) / 65536}…${fv.readInt32BE(o + i * z + 12) / 65536}`); }
  out.tables = sizes.join(', ');
  return out;
}
function font(b: Buffer, type: string): any | null {
  if (type === 'ttf' || type === 'otf') return sfnt(b);
  if (type === 'ttc') { const n = b.readUInt32BE(8); return { format: 'collection', fonts: Array.from({ length: Math.min(n, 64) }, (_, i) => { const { tables: _t, ...r } = sfnt(b, b.readUInt32BE(12 + i * 4)); void _t; return r; }) }; }
  if (type === 'woff') { const s = sfnt(woffToSfnt(b)); return { ...s, format: `WOFF (${s.format})`, compressed: b.length, decompressed: b.readUInt32BE(16) }; }
  if (type === 'woff2') return { format: 'WOFF 2', variant: L(b, 4, 4) === 'OTTO' ? 'CFF' : L(b, 4, 4) === 'ttcf' ? 'collection' : 'TrueType', tables: b.readUInt16BE(12), bytes: b.length, decompressed: b.readUInt32BE(16), version: `${b.readUInt16BE(24)}.${b.readUInt16BE(26)}`, metadata: b.readUInt32BE(32) ? `${plural(b.readUInt32BE(36), 'byte')}` : 'none' };
  return null;
}

/** Structure of a media file; null if the type is not one. */
export function mediaInfo(b: Buffer, type: string): any | null {
  try {
    switch (type) {
      case 'mp4': case 'mov': case 'heic': case 'avif': case 'jp2': return bmff(b);
      case 'mkv': return ebml(b);
      case 'wav': case 'avi': case 'riff': case 'ani': return riff(b);
      case 'iff': case 'aiff': return riff(b);
      case 'ogg': return ogg(b); case 'flac': return flac(b); case 'mp3': return mp3(b); case 'flv': return flv(b); case 'midi': case 'mid': return midi(b);
      case 'amr': return { format: L(b, 0, 9).includes('WB') ? 'AMR wideband' : 'AMR', bytes: b.length };
    }
    return image(b, type) ?? font(b, type);
  } catch (e: any) { if (e instanceof RangeError || e?.code === 'ERR_OUT_OF_RANGE' || e?.code === 'ERR_BUFFER_OUT_OF_BOUNDS') throw new Error('Truncated or damaged media'); throw e; }
}
