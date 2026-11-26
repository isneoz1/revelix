// Décompression LZFSE (blocs bvx2, bvx1, bvxn, bvx-), LZVN et LZSS d'Apple.
import { CodecError } from './codecs.ts';

const L_BITS = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8], L_BASE = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60];
const M_BITS = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11], M_BASE = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312];
const D_BITS = Array.from({ length: 64 }, (_, i) => i >> 2), D_BASE = (() => { const o: number[] = []; let v = 0; for (let i = 0; i < 64; i++) { o.push(v); v += 2 ** (i >> 2); } return o; })();
const NB = [2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14], VAL = [0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1, 0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3, 1, -1];

/** Lecture de bits à rebours depuis la fin d'un bloc. */
class Back {
  readonly b: Uint8Array; readonly s: number; pos: number;
  constructor(b: Uint8Array, start: number, end: number, n: number) { this.b = b; this.s = start; this.pos = (end - start) * 8 + n; }
  pull(n: number): number {
    if (!n) return 0;
    this.pos -= n;
    if (this.pos < 0) throw new CodecError('LZFSE : flux de bits épuisé');
    let v = 0, got = 0, p = this.pos;
    while (got < n) { const k = p & 7, take = Math.min(8 - k, n - got); v += ((this.b[this.s + (p >> 3)] >> k) & ((1 << take) - 1)) * 2 ** got; got += take; p += take; }
    return v;
  }
}
interface Fse { k: Uint8Array; sym: Uint8Array; delta: Int16Array; vb: Uint8Array; base: Int32Array }
function table(n: number, freq: Uint16Array, vbits?: number[], vbase?: number[]): Fse {
  const t: Fse = { k: new Uint8Array(n), sym: new Uint8Array(n), delta: new Int16Array(n), vb: new Uint8Array(n), base: new Int32Array(n) }, z = Math.clz32(n);
  let p = 0;
  for (let i = 0; i < freq.length; i++) {
    const f = freq[i];
    if (!f) continue;
    if (p + f > n) throw new CodecError('LZFSE : table de fréquences invalide');
    const k = Math.clz32(f) - z, j0 = ((2 * n) >> k) - f;
    for (let j = 0; j < f; j++, p++) { t.sym[p] = i; t.vb[p] = vbits?.[i] ?? 0; t.base[p] = vbase?.[i] ?? 0; if (j < j0) { t.k[p] = k; t.delta[p] = ((f + j) << k) - n; } else { t.k[p] = k - 1; t.delta[p] = (j - j0) << (k - 1); } }
  }
  return t;
}
/** LZVN, écrit dans « out » à partir de « o » ; les distances peuvent remonter avant « o ». Rend le nombre d'octets produits. */
function lzvnAt(b: Uint8Array, p: number, end: number, out: Buffer, at: number, size: number): number {
  const stop = at + size;
  let o = at, D = 0;
  const need = (n: number) => { if (p + n > end) throw new CodecError('LZVN : données tronquées'); };
  while (o < stop && p < end) {
    const c = b[p];
    let L = 0, M = 0;
    if (c === 6) break;
    if (c === 0x0e || c === 0x16) { p++; continue; }
    if (c >= 0xf0) { if (c === 0xf0) { need(2); M = b[p + 1] + 16; p += 2; } else { M = c & 15; p++; } }
    else if (c >= 0xe0) { if (c === 0xe0) { need(2); L = b[p + 1] + 16; p += 2; } else { L = c & 15; p++; } }
    else if ((c >= 0x70 && c < 0x80) || (c >= 0xd0 && c < 0xe0)) throw new CodecError(`LZVN : code 0x${c.toString(16)} invalide`);
    else if (c >= 0xa0 && c < 0xc0) { need(3); const w = b[p + 1] | (b[p + 2] << 8); L = (c >> 3) & 3; M = (((c & 7) << 2) | (w & 3)) + 3; D = w >> 2; p += 3; }
    else { const lo = c & 7; L = c >> 6; M = ((c >> 3) & 7) + 3; if (lo === 7) { need(3); D = b[p + 1] | (b[p + 2] << 8); p += 3; } else if (lo === 6) { if (c < 0x40) throw new CodecError('LZVN : code invalide'); p++; } else { need(2); D = (lo << 8) | b[p + 1]; p += 2; } }
    if (L) { need(L); const n = Math.min(L, stop - o); out.set(b.subarray(p, p + n), o); o += n; p += L; }
    if (M) { if (!D || D > o) throw new CodecError('LZVN : distance invalide'); for (let i = 0; i < M && o < stop; i++, o++) out[o] = out[o - D]; }
  }
  return o - at;
}
export function lzvn(b: Uint8Array, size: number): Buffer { const out = Buffer.allocUnsafe(size); return out.subarray(0, lzvnAt(b, 0, b.length, out, 0, size)); }

export const isLzfse = (b: Uint8Array, p = 0) => b.length >= p + 4 && b[p] === 0x62 && b[p + 1] === 0x76 && b[p + 2] === 0x78 && [0x32, 0x31, 0x6e, 0x2d, 0x24].includes(b[p + 3]);
/** Flux LZFSE complet : suite de blocs jusqu'à « bvx$ ». */
export function lzfse(b: Uint8Array, max = 1 << 30): Buffer {
  const dv = new DataView(b.buffer, b.byteOffset, b.length), u32 = (p: number) => { if (p + 4 > b.length) throw new CodecError('LZFSE : flux tronqué'); return dv.getUint32(p, true); };
  let out = Buffer.allocUnsafe(Math.min(max, Math.max(1 << 16, b.length * 4))), o = 0, p = 0;
  const room = (n: number) => { if (o + n > max) throw new CodecError('LZFSE : sortie trop grande'); if (o + n > out.length) { const x = Buffer.allocUnsafe(Math.min(max, Math.max(out.length * 2, o + n))); out.copy(x, 0, 0, o); out = x; } };
  for (;;) {
    const m = u32(p);
    if (m === 0x24787662) break;
    const raw = u32(p + 4);
    room(raw);
    if (m === 0x2d787662) { out.set(b.subarray(p + 8, p + 8 + raw), o); o += raw; p += 8 + raw; continue; }
    if (m === 0x6e787662) { const n = u32(p + 8); o += lzvnAt(b, p + 12, Math.min(b.length, p + 12 + n), out, o, raw); p += 12 + n; continue; }
    if (m !== 0x32787662 && m !== 0x31787662) throw new CodecError(`LZFSE : bloc inconnu à ${p}`);
    let nl: number, nm: number, lp: number, mp: number, lb: number, mb: number, ls: number[], st: number[], hdr: number;
    const freq = new Uint16Array(360);
    if (m === 0x32787662) {
      const f = [0, 1, 2].map((i) => dv.getBigUint64(p + 8 + i * 8, true)), g = (i: number, s: number, n: number) => Number((f[i] >> BigInt(s)) & ((1n << BigInt(n)) - 1n));
      nl = g(0, 0, 20); lp = g(0, 20, 20); nm = g(0, 40, 20); lb = g(0, 60, 3) - 7; ls = [0, 10, 20, 30].map((s) => g(1, s, 10)); mp = g(1, 40, 20); mb = g(1, 60, 3) - 7; st = [32, 42, 52].map((s) => g(2, s, 10)); hdr = g(2, 0, 32);
      let q = p + 32, acc = 0, nb = 0;
      const e = p + hdr;
      if (e > q) for (let i = 0; i < 360; i++) { while (q < e && nb + 8 <= 32) { acc = (acc | (b[q++] << nb)) >>> 0; nb += 8; } const k = acc & 31, n = NB[k]; if (n > nb) throw new CodecError('LZFSE : en-tête tronqué'); freq[i] = n === 8 ? 8 + ((acc >>> 4) & 15) : n === 14 ? 24 + ((acc >>> 4) & 1023) : VAL[k]; acc >>>= n; nb -= n; }
    } else {
      nl = u32(p + 12); nm = u32(p + 16); lp = u32(p + 20); mp = u32(p + 24); lb = dv.getInt32(p + 28, true); ls = [0, 1, 2, 3].map((i) => dv.getUint16(p + 32 + i * 2, true)); mb = dv.getInt32(p + 40, true); st = [44, 46, 48].map((i) => dv.getUint16(p + i, true)); hdr = 772;
      for (let i = 0; i < 360; i++) freq[i] = dv.getUint16(p + 50 + i * 2, true);
    }
    const tl = table(64, freq.subarray(0, 20), L_BITS, L_BASE), tm = table(64, freq.subarray(20, 40), M_BITS, M_BASE), td = table(256, freq.subarray(40, 104), D_BITS, D_BASE), tx = table(1024, freq.subarray(104)), a = p + hdr, c = a + lp, e = c + mp;
    if (e > b.length || e <= p) throw new CodecError('LZFSE : bloc tronqué');
    const lit = new Uint8Array(nl + 4), li = new Back(b, a, c, lb);
    for (let i = 0; i < nl; i += 4) for (let k = 0; k < 4; k++) { const s = ls[k]; lit[i + k] = tx.sym[s]; ls[k] = tx.delta[s] + li.pull(tx.k[s]); }
    const mi = new Back(b, c, e, mb), dec = (t: Fse, i: number) => { const s = st[i], v = mi.pull(t.k[s] + t.vb[s]), d = 2 ** t.vb[s]; st[i] = t.delta[s] + Math.floor(v / d); return t.base[s] + (v % d); };
    let D = 0, x = 0;
    for (let i = 0; i < nm; i++) {
      const L = dec(tl, 0), M = dec(tm, 1), nd = dec(td, 2);
      if (nd) D = nd;
      room(L + M);
      for (let k = 0; k < L; k++) out[o++] = lit[x++];
      if (M) { if (!D || D > o) throw new CodecError('LZFSE : distance invalide'); for (let k = 0; k < M; k++, o++) out[o] = out[o - D]; }
    }
    p = e;
  }
  return out.subarray(0, o);
}
/** LZSS des anciens noyaux Apple (« complzss ») : fenêtre de 4096 octets remplie d'espaces. */
export function lzss(b: Uint8Array, size: number): Buffer {
  const N = 4096, F = 18, win = new Uint8Array(N).fill(0x20), out = Buffer.alloc(size);
  let r = N - F, o = 0, p = 0, fl = 0;
  while (o < size && p < b.length) {
    fl >>= 1;
    if (!(fl & 0x100)) fl = b[p++] | 0xff00;
    if (fl & 1) { const c = b[p++]; out[o++] = c; win[r] = c; r = (r + 1) & (N - 1); }
    else { const i = b[p++], j = b[p++], at = i | ((j & 0xf0) << 4), n = (j & 15) + 3; for (let k = 0; k < n && o < size; k++) { const c = win[(at + k) & (N - 1)]; out[o++] = c; win[r] = c; r = (r + 1) & (N - 1); } }
  }
  return out.subarray(0, o);
}
