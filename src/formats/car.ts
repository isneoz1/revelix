// Extraction of the contents of an Assets.car catalog: vectors, data, recomposed images, atlas pieces.
import { gunzipSync, inflateSync } from 'node:zlib';
import { Bin } from '../util/bin.ts';
import { lzfse, lzvn, isLzfse } from '../archive/lzfse.ts';
import { bomStore } from './apple2.ts';
import { writePng } from './image.ts';
import type { Archive } from '../archive/archive.ts';
import { plural } from '../util/cut.ts';

const txt = (u: Uint8Array) => Buffer.from(u.buffer, u.byteOffset, u.length).toString('utf8').split('\0')[0];
interface Pixels { w: number; h: number; stride: number; fmt: string; data: Buffer }
/** Decompressed pixels; null if the compression is not supported (deepmap2…). */
function pixels(v: Uint8Array): Pixels | null {
  const q = new Bin(v), w = q.u32(12), h = q.u32(16), tvl = q.u32(168), d = v.subarray(184 + tvl, 184 + tvl + q.u32(180)), fmt = txt(v.subarray(24, 28)).split('').reverse().join('').trim();
  if (txt(d.subarray(0, 4)) !== 'MLEC' || !w || !h) return null;
  const x = new Bin(d), comp = x.u32(8), parts: Buffer[] = [];
  if (![0, 2, 3, 4].includes(comp)) return null;
  const one = (u: Uint8Array): Buffer => (isLzfse(u) ? lzfse(u) : comp === 3 ? lzvn(u, w * h * 8 + 4096) : comp === 2 ? (u[0] === 0x1f ? gunzipSync(u) : inflateSync(u)) : Buffer.from(u));
  if (x.has(16, 4) && txt(d.subarray(16, 20)) === 'KCBC') for (let p = 16; p + 20 <= d.length;) { const n = x.u32(p + 16); parts.push(one(d.subarray(p + 20, p + 20 + n))); p += 20 + n; }
  else parts.push(one(d.subarray(16, 16 + x.u32(12))));
  const data = Buffer.concat(parts);
  return { w, h, stride: Math.floor(data.length / h), fmt, data };
}
const BPP: Record<string, number> = { ARGB: 4, GA8: 2, G8: 1, RGB5: 2, RGBW: 8, GA16: 4 };
const half = (v: number) => { const e = (v >> 10) & 31, m = v & 1023, s = v & 0x8000 ? -1 : 1; return s * (e === 0 ? m * 2 ** -24 : e === 31 ? 1 : (1 + m / 1024) * 2 ** (e - 15)); };
const u8 = (v: number) => Math.max(0, Math.min(255, Math.round(v * 255)));
/** Conversion to non-premultiplied RGBA. */
function rgba(p: Pixels): Uint8Array | null {
  const { w, h, stride, fmt, data } = p, out = new Uint8Array(w * h * 4), bpp = BPP[fmt];
  if (!bpp || stride < w * bpp) return null;
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const i = y * stride + x * bpp, o = (y * w + x) * 4;
    let r: number, g: number, b: number, a = 255;
    if (fmt === 'ARGB') { b = data[i]; g = data[i + 1]; r = data[i + 2]; a = data[i + 3]; }
    else if (fmt === 'GA8') { r = g = b = data[i]; a = data[i + 1]; }
    else if (fmt === 'G8') r = g = b = data[i];
    else if (fmt === 'RGB5') { const v = data.readUInt16LE(i); r = (((v >> 10) & 31) * 255) / 31; g = (((v >> 5) & 31) * 255) / 31; b = ((v & 31) * 255) / 31; }
    else if (fmt === 'GA16') { r = g = b = u8(half(data.readUInt16LE(i))); a = u8(half(data.readUInt16LE(i + 2))); }
    else { r = u8(half(data.readUInt16LE(i))); g = u8(half(data.readUInt16LE(i + 2))); b = u8(half(data.readUInt16LE(i + 4))); a = u8(half(data.readUInt16LE(i + 6))); }
    if (a && a < 255) { r = Math.min(255, (r * 255) / a); g = Math.min(255, (g * 255) / a); b = Math.min(255, (b * 255) / a); }
    out[o] = r; out[o + 1] = g; out[o + 2] = b; out[o + 3] = a;
  }
  return out;
}
const DEVICE = ['', 'iphone', 'ipad', 'tv', 'car', 'watch', 'marketing'];
export function carFiles(d: Uint8Array): { files: { name: string; data: Buffer }[]; skipped: { name: string; why: string }[] } {
  const s = bomStore(d), files: { name: string; data: Buffer }[] = [], skipped: { name: string; why: string }[] = [], used = new Set<string>(), names = new Map<number, string>(), kf = s.vars.get('KEYFORMAT');
  const K = kf === undefined ? [] : (() => { const q = new Bin(s.block(kf)); return Array.from({ length: q.u32(8) }, (_, i) => q.u32(12 + i * 4)); })();
  for (const { k, v } of s.tree('FACETKEYS')) { const q = new Bin(v), n = q.u16(4); for (let i = 0; i < n && q.has(6 + i * 4, 4); i++) if (q.u16(6 + i * 4) === 17) names.set(q.u16(8 + i * 4), txt(k)); }
  const list = s.tree('RENDITIONS').map(({ k, v }) => { const kb = new Bin(k), key = new Map<number, number>(); K.forEach((a, i) => { if (kb.has(i * 2, 2)) key.set(a, kb.u16(i * 2)); }); return { v, key }; }), cache = new Map<Uint8Array, Uint8Array | null>();
  const px = (v: Uint8Array) => { let r = cache.get(v); if (r === undefined) { const p = pixels(v); r = p ? rgba(p) : null; cache.set(v, r); } return r; };
  const add = (name: string, data: Buffer, size = '') => { let n = name.replace(/[\\:*?"<>|\x00-\x1f]/g, '_').replace(/\.\.+/g, '_').replace(/^\/+/, ''); const m = n.match(/^(.*?)(\.[a-z0-9]+)$/i), stem = m ? m[1] : n, ext = m ? m[2] : ''; if (size && used.has(n.toLowerCase())) n = `${stem}-${size}${ext}`; for (let i = 2; used.has(n.toLowerCase()); i++) n = `${stem}${size ? `-${size}` : ''} (${i})${ext}`; used.add(n.toLowerCase()); files.push({ name: n, data }); };
  for (const { v, key } of list) {
    try {
      const q = new Bin(v);
      if (txt(v.subarray(0, 4)) !== 'ISTC') continue;
      const layout = q.u16(36), file = txt(v.subarray(40, 168)), tvl = q.u32(168), data = v.subarray(184 + tvl, 184 + tvl + q.u32(180)), tag = txt(data.subarray(0, 4)), scale = q.u32(20) / 100;
      const base = `${names.get(key.get(17) ?? -1) ?? file.replace(/\.[a-z0-9]+$/i, '')}${scale === 0 || scale === 1 ? '' : `@${scale}x`}${key.get(15) ? `~${DEVICE[key.get(15)!] ?? key.get(15)}` : ''}${key.get(7) ? `-appearance${key.get(7)}` : ''}`;
      if (tag === 'DWAR') {
        const n = new Bin(data).u32(8);
        let u: Buffer = Buffer.from(data.subarray(12, 12 + n));
        if (isLzfse(u)) u = lzfse(u);
        if (u.length) add(`${base}.${u.toString('latin1', 0, 4) === '%PDF' ? 'pdf' : u.toString('latin1', 0, 400).includes('<svg') ? 'svg' : (file.match(/\.([a-z0-9]{1,8})$/i)?.[1] ?? 'bin')}`, u);
      } else if (tag === 'MLEC') {
        const w = q.u32(12), h = q.u32(16), im = px(v);
        if (im) { add(`${base}.png`, writePng({ w, h, rgba: im }), `${w}x${h}`); continue; }
        const c = new Bin(data).u32(8), raw = Buffer.from(data.subarray(16, 16 + new Bin(data).u32(12)));
        if (raw[0] === 0xff && raw[1] === 0xd8) add(`${base}.jpg`, raw);
        else if (raw.toString('latin1', 4, 8) === 'ftyp') add(`${base}.heic`, raw);
        else skipped.push({ name: base, why: c === 10 || c === 11 ? 'deepmap compression (Apple proprietary)' : c === 7 ? 'ASTC texture' : `compression ${c}` });
      } else if (layout === 1003) {
        // Atlas piece: frame (origin at the bottom left) and key of the packed image
        for (let p = 184; p + 8 <= 184 + tvl; p += 8 + q.u32(p + 4)) {
          if (q.u32(p) !== 1010 || txt(v.subarray(p + 8, p + 12)) !== 'KLNI') continue;
          const o = p + 16, [x, y, w, h] = [0, 4, 8, 12].map((i) => q.u32(o + i)), kl = q.u32(o + 18), want = new Map<number, number>();
          for (let i = 0; i + 4 <= kl; i += 4) { const a = q.u16(o + 22 + i); if (a) want.set(a, q.u16(o + 24 + i)); }
          const src = list.find((r) => new Bin(r.v).u16(36) === 1004 && K.every((a) => (r.key.get(a) ?? 0) === (want.get(a) ?? 0))), im = src ? px(src.v) : null;
          if (!src || !im) { skipped.push({ name: base, why: src ? 'atlas with Apple proprietary compression' : 'atlas not found' }); break; }
          const sb = new Bin(src.v), sw = sb.u32(12), sh = sb.u32(16), top = sh - y - h, out = new Uint8Array(w * h * 4);
          if (x + w > sw || top < 0) { skipped.push({ name: base, why: 'frame outside the atlas' }); break; }
          for (let r = 0; r < h; r++) out.set(im.subarray(((top + r) * sw + x) * 4, ((top + r) * sw + x + w) * 4), r * w * 4);
          add(`${base}.png`, writePng({ w, h, rgba: out }), `${w}x${h}`);
          break;
        }
      }
    } catch (e: any) { skipped.push({ name: txt(v.subarray(40, 168)), why: e.message }); }
  }
  return { files, skipped };
}
/** Catalog seen as an archive; images with a proprietary encoding are reported in the notes. */
export function carArchive(d: Buffer): Archive {
  if (!bomStore(d).vars.has('CARHEADER')) return { type: 'bom', entries: [], notes: ['BOM file list: no content to extract.'] };
  const r = carFiles(d), why = new Map<string, number>();
  for (const x of r.skipped) why.set(x.why, (why.get(x.why) ?? 0) + 1);
  return { type: 'bom', entries: r.files.map((f) => ({ path: f.name, size: f.data.length, read: () => f.data })), notes: [...why].map(([k, n]) => `${plural(n, 'image')} not extracted: ${k}`) };
}
