// Images PNG : décodage, comparaison pixel à pixel, écriture de l'image des différences.
import { deflateSync } from 'node:zlib';
import { inflateTolerant } from '../archive/codecs.ts';

export interface Image { w: number; h: number; rgba: Uint8Array }
export function readPng(b: Buffer): Image {
  if (b.length < 33 || b.readUInt32BE(0) !== 0x89504e47) throw new Error('image PNG attendue');
  let w = 0, h = 0, depth = 8, color = 6, lace = 0, pal: Buffer | null = null, trns: Buffer | null = null;
  const idat: Buffer[] = [];
  for (let p = 8; p + 12 <= b.length;) { const n = b.readUInt32BE(p), t = b.toString('latin1', p + 4, p + 8), d = b.subarray(p + 8, p + 8 + n); if (t === 'IHDR') { w = d.readUInt32BE(0); h = d.readUInt32BE(4); depth = d[8]; color = d[9]; lace = d[12]; } else if (t === 'PLTE') pal = d; else if (t === 'tRNS') trns = d; else if (t === 'IDAT') idat.push(d); else if (t === 'IEND') break; p += 12 + n; }
  if (!w || !h || w * h > 200e6) throw new Error('dimensions PNG invalides');
  const raw = inflateTolerant(Buffer.concat(idat), 'zlib'), ch = [1, 0, 3, 1, 2, 0, 4][color], bpp = Math.max(1, (ch * depth) >> 3), out = new Uint8Array(w * h * 4);
  let o = 0;
  const pass = (pw: number, ph: number, put: (x: number, y: number) => number) => {
    const stride = Math.ceil((pw * ch * depth) / 8);
    let prev = new Uint8Array(stride);
    for (let y = 0; y < ph; y++) {
      const f = raw[o++], line = new Uint8Array(stride);
      for (let i = 0; i < stride; i++) { const x = raw[o + i] ?? 0, a = i >= bpp ? line[i - bpp] : 0, u = prev[i], c = i >= bpp ? prev[i - bpp] : 0; let v = x; if (f === 1) v += a; else if (f === 2) v += u; else if (f === 3) v += (a + u) >> 1; else if (f === 4) { const q = a + u - c, A = Math.abs(q - a), U = Math.abs(q - u), C = Math.abs(q - c); v += A <= U && A <= C ? a : U <= C ? u : c; } line[i] = v; }
      o += stride; prev = line;
      const s = (i: number) => { if (depth === 8) return line[i]; if (depth === 16) return line[i * 2]; const bit = i * depth; return (line[bit >> 3] >> (8 - depth - (bit & 7))) & ((1 << depth) - 1); }, sc = depth < 8 ? 255 / ((1 << depth) - 1) : 1;
      for (let x = 0; x < pw; x++) {
        const t = put(x, y) * 4;
        if (color === 3) { const k = s(x); out[t] = pal?.[k * 3] ?? 0; out[t + 1] = pal?.[k * 3 + 1] ?? 0; out[t + 2] = pal?.[k * 3 + 2] ?? 0; out[t + 3] = trns?.[k] ?? 255; }
        else if (color === 0 || color === 4) { const g = s(x * ch) * sc; out[t] = out[t + 1] = out[t + 2] = g; out[t + 3] = color === 4 ? s(x * ch + 1) : 255; }
        else { out[t] = s(x * ch); out[t + 1] = s(x * ch + 1); out[t + 2] = s(x * ch + 2); out[t + 3] = color === 6 ? s(x * ch + 3) : 255; }
      }
    }
  };
  if (!lace) pass(w, h, (x, y) => y * w + x);
  else for (const [x0, y0, dx, dy] of [[0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4], [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2]]) { const pw = Math.ceil((w - x0) / dx), ph = Math.ceil((h - y0) / dy); if (pw > 0 && ph > 0) pass(pw, ph, (x, y) => (y0 + y * dy) * w + x0 + x * dx); }
  return { w, h, rgba: out };
}
const CRC = Uint32Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
export function writePng(m: Image): Buffer {
  const raw = Buffer.alloc((m.w * 4 + 1) * m.h), chunk = (t: string, d: Buffer) => { const b = Buffer.alloc(12 + d.length); b.writeUInt32BE(d.length, 0); b.write(t, 4, 'latin1'); d.copy(b, 8); let c = 0xffffffff; for (let i = 4; i < 8 + d.length; i++) c = CRC[(c ^ b[i]) & 255] ^ (c >>> 8); b.writeUInt32BE((c ^ 0xffffffff) >>> 0, 8 + d.length); return b; };
  for (let y = 0; y < m.h; y++) Buffer.from(m.rgba.buffer, m.rgba.byteOffset + y * m.w * 4, m.w * 4).copy(raw, y * (m.w * 4 + 1) + 1);
  const h = Buffer.alloc(13); h.writeUInt32BE(m.w, 0); h.writeUInt32BE(m.h, 4); h[8] = 8; h[9] = 6;
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10]), chunk('IHDR', h), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
/** Différences : proportion, zones (blocs de 32 px réunis), image où elles ressortent. */
export function compareImages(a: Image, b: Image, tol = 8): { pixels: number; percent: number; regions: { x: number; y: number; w: number; h: number; pixels: number }[]; sizes: string; diff: Image } {
  const w = Math.max(a.w, b.w), h = Math.max(a.h, b.h), out = new Uint8Array(w * h * 4), G = 32, gw = Math.ceil(w / G), gh = Math.ceil(h / G), grid = new Uint32Array(gw * gh);
  let n = 0;
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const i = (y * a.w + x) * 4, j = (y * b.w + x) * 4, A = x < a.w && y < a.h, B = x < b.w && y < b.h, t = (y * w + x) * 4, d = A && B ? Math.max(Math.abs(a.rgba[i] - b.rgba[j]), Math.abs(a.rgba[i + 1] - b.rgba[j + 1]), Math.abs(a.rgba[i + 2] - b.rgba[j + 2]), Math.abs(a.rgba[i + 3] - b.rgba[j + 3])) : 255;
    if (d > tol) { n++; grid[Math.floor(y / G) * gw + Math.floor(x / G)]++; out[t] = 255; out[t + 3] = 255; } else { const g = A ? 200 + ((a.rgba[i] + a.rgba[i + 1] + a.rgba[i + 2]) / 3) * 0.2 : 230; out[t] = out[t + 1] = out[t + 2] = g; out[t + 3] = 255; }
  }
  const seen = new Uint8Array(gw * gh), regions: { x: number; y: number; w: number; h: number; pixels: number }[] = [];
  for (let i = 0; i < grid.length; i++) { if (!grid[i] || seen[i]) continue; let x0 = gw, y0 = gh, x1 = 0, y1 = 0, p = 0; const st = [i]; seen[i] = 1; while (st.length) { const k = st.pop()!, x = k % gw, y = (k - x) / gw; p += grid[k]; x0 = Math.min(x0, x); x1 = Math.max(x1, x); y0 = Math.min(y0, y); y1 = Math.max(y1, y); for (const [dx, dy] of [[1, 0], [-1, 0], [0, 1], [0, -1], [1, 1], [-1, -1], [1, -1], [-1, 1]]) { const X = x + dx, Y = y + dy, q = Y * gw + X; if (X >= 0 && Y >= 0 && X < gw && Y < gh && grid[q] && !seen[q]) { seen[q] = 1; st.push(q); } } } regions.push({ x: x0 * G, y: y0 * G, w: Math.min(w, (x1 + 1) * G) - x0 * G, h: Math.min(h, (y1 + 1) * G) - y0 * G, pixels: p }); }
  return { pixels: n, percent: +((n / (w * h)) * 100).toFixed(3), regions: regions.sort((p, q) => q.pixels - p.pixels), sizes: a.w === b.w && a.h === b.h ? `${w}×${h}` : `${a.w}×${a.h} et ${b.w}×${b.h}`, diff: { w, h, rgba: out } };
}
