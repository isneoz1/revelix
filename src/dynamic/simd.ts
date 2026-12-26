// Vector arithmetic shared by the processors: elements of a value, saturation, exact rounding, AES, SHA and CRC steps.
// The grammars only name these operations; what they compute is written here.
export type B = Uint8Array;

const dv = (b: B) => new DataView(b.buffer, b.byteOffset, b.byteLength), fb = new DataView(new ArrayBuffer(8));
/** Elements of a value, unsigned, lowest first. */
export function U(b: B, w: number): bigint[] {
  const r: bigint[] = [], d = dv(b);
  for (let i = 0; i + w <= b.length; i += w) r.push(w === 1 ? BigInt(b[i]) : w === 2 ? BigInt(d.getUint16(i, true)) : w === 4 ? BigInt(d.getUint32(i, true)) : w === 8 ? d.getBigUint64(i, true) : d.getBigUint64(i, true) | d.getBigUint64(i + 8, true) << 64n);
  return r;
}
/** The same, signed. */
export const S = (b: B, w: number): bigint[] => U(b, w).map((x) => BigInt.asIntN(w * 8, x));
/** Value made of these elements, cut to their size, with zeros up to n bytes. */
export function J(l: readonly bigint[], w: number, n = l.length * w): B {
  const r = new Uint8Array(n), d = dv(r);
  l.forEach((x, k) => {
    const i = k * w; if (i + w > n) return;
    if (w === 1) r[i] = Number(x & 255n); else if (w === 2) d.setUint16(i, Number(x & 0xffffn), true); else if (w === 4) d.setUint32(i, Number(x & 0xffffffffn), true);
    else { d.setBigUint64(i, x & 0xffffffffffffffffn, true); if (w === 16) d.setBigUint64(i + 8, x >> 64n & 0xffffffffffffffffn, true); }
  });
  return r;
}
export const F = (b: B, w: number): number[] => U(b, w).map((x) => toFloat(x, w));
export const FJ = (l: readonly number[], w: number, n = l.length * w): B => J(l.map((x) => fromFloat(x, w)), w, n);
export const bytes = (v: bigint, n: number): B => { const r = new Uint8Array(n); for (let i = 0; i < n; i++) { r[i] = Number(v & 255n); v >>= 8n; } return r; };
export function big(b: B): bigint { let v = 0n; for (let i = b.length - 1; i >= 0; i--) v = v << 8n | BigInt(b[i]); return v; }
/** The same value in n bytes. */
export const fit = (b: B, n: number): B => { if (b.length === n) return b; const r = new Uint8Array(n); r.set(b.subarray(0, n)); return r; };
/** Result built by blocks of the same size: most operations of a wide register stay inside its 128-bit halves. */
export const blocks = (n: number, size: number, f: (at: number) => B): B => { const g = Math.min(n, size), r = new Uint8Array(n); for (let i = 0; i < n; i += g) r.set(fit(f(i), g), i); return r; };
export const part = (b: B, at: number, n = 16): B => fit(b.subarray(at, at + n), n);

export const ones = (w: number) => (1n << BigInt(w * 8)) - 1n;
export const satS = (v: bigint, w: number): bigint => { const h = 1n << BigInt(w * 8 - 1); return v >= h ? h - 1n : v < -h ? -h : v; };
export const satU = (v: bigint, w: number): bigint => (v < 0n ? 0n : v > ones(w) ? ones(w) : v);
export const abs = (v: bigint) => (v < 0n ? -v : v);
export const zeros = (v: bigint, w: number): bigint => BigInt(w * 8 - (v ? v.toString(2).length : 0));
export const count = (v: bigint): bigint => { let n = 0n; for (; v; v &= v - 1n) n++; return n; };
export const rotl = (v: bigint, k: bigint, w: number): bigint => { const s = BigInt(w * 8); k = ((k % s) + s) % s; return (v << k | v >> (s - k)) & ones(w); };

// ---------------------------------------------------------------------------------------------- floating point
const PREC: Record<number, [number, number, number]> = { 2: [11, -24, 16], 4: [24, -149, 128], 8: [53, -1074, 1024] };
/** A number as m × 2^e, m a whole number of at most 53 bits. */
export const mantissa = (x: number): [bigint, number] => { fb.setFloat64(0, x); const b = fb.getBigUint64(0), e = Number(b >> 52n & 0x7ffn), f = b & (1n << 52n) - 1n, m = e ? f | 1n << 52n : f; return [b >> 63n ? -m : m, (e || 1) - 1075]; };
/** Power of two just below a number. */
export const exponent = (x: number): number => { const [m, e] = mantissa(Math.abs(x)); return m ? e + m.toString(2).length - 1 : -Infinity; };
/** m × 2^e in a format of w bytes, rounded once: to the nearest, ties to even; or down (1), up (2), towards zero (3), to the
 *  nearest with ties away from zero (4), to odd (5: truncated, the last bit set when something was cut). Past the largest
 *  number: infinity when the rounding goes that way (nearest; up for a positive number, down for a negative one), else the
 *  largest number. */
export function rounded(m: bigint, e: number, w: number, mode = 0): number {
  if (!m) return 0;
  const [p, least, top] = PREC[w] ?? PREC[8], a = m < 0n ? -m : m, lsb = Math.max(e + a.toString(2).length - p, least), k = lsb - e;
  let q = k > 0 ? a >> BigInt(k) : a << BigInt(-k);
  if (k > 0) {
    const rest = a - (q << BigInt(k)), half = 1n << BigInt(k - 1);
    if (mode === 5) { if (rest) q |= 1n; }
    else if (mode === 0 ? rest > half || rest === half && q & 1n : mode === 4 ? rest >= half : rest && (mode === 1 ? m < 0n : mode === 2 ? m > 0n : false)) q++;
  }
  const v = Number(q) * 2 ** lsb, inf = mode === 0 || mode === 4 || (mode === 1 && m < 0n) || (mode === 2 && m > 0n);
  return (m < 0n ? -1 : 1) * (v < 2 ** top ? v : inf ? Infinity : (2 ** p - 1) * 2 ** (top - p));
}
/** Integer as a floating number of w bytes, exactly rounded. */
export const fromInt = (v: bigint, w: number): number => rounded(v, 0, w);
/** a × b + c, rounded once. */
export function fma(a: number, b: number, c: number, w: number): number {
  if (!Number.isFinite(a) || !Number.isFinite(b) || !Number.isFinite(c)) return a * b + c;
  const [ma, ea] = mantissa(a), [mb, eb] = mantissa(b), [mc, ec] = mantissa(c); let m = ma * mb, e = ea + eb; if (!m) return a * b + c;
  if (mc) { const lo = Math.min(e, ec); m = (m << BigInt(e - lo)) + (mc << BigInt(ec - lo)); e = lo; }
  return rounded(m, e, w);
}
/** Number rounded to a format of w bytes. */
export const narrow = (x: number, w: number, mode = 0): number => { if (w === 8 || !Number.isFinite(x) || x === 0) return x; if (w === 4 && !mode) return Math.fround(x); const [m, e] = mantissa(x); const r = rounded(m, e, w, mode); return r === 0 && x < 0 ? -0 : r; };
/** Whole number closest to x: ties to even (0), down (1), up (2), towards zero (3), ties away from zero (4). */
export const whole = (x: number, mode = 0): number => { if (!Number.isFinite(x) || Math.abs(x) >= 2 ** 52) return x; if (mode === 1) return Math.floor(x); if (mode === 2) return Math.ceil(x); if (mode === 3) return Math.trunc(x); const a = Math.abs(x), f = Math.floor(a), d = a - f, r = d > .5 || d === .5 && (mode === 4 || f % 2) ? f + 1 : f; return x < 0 || Object.is(x, -0) ? -r : r; };
export function toFloat(v: bigint, w: number): number {
  if (w === 4) { fb.setUint32(0, Number(v & 0xffffffffn)); return fb.getFloat32(0); }
  if (w === 8) { fb.setBigUint64(0, v & 0xffffffffffffffffn); return fb.getFloat64(0); }
  if (w === 2) { const h = Number(v & 0xffffn), s = h & 0x8000 ? -1 : 1, e = h >> 10 & 31, f = h & 1023; return e === 0 ? s * f * 2 ** -24 : e === 31 ? (f ? NaN : s * Infinity) : s * (1 + f / 1024) * 2 ** (e - 15); }
  if (w === 10) { const m = v & 0xffffffffffffffffn, se = Number(v >> 64n & 0xffffn), e = se & 0x7fff, s = se & 0x8000 ? -1 : 1; if (!m && !e) return s * 0; if (e === 0x7fff) return m << 1n & 0xffffffffffffffffn ? NaN : s * Infinity; return s * Number(m) * 2 ** Math.max(e - 16446, -1000) * 2 ** Math.min(0, e - 15446); }
  if (w === 16) { const m = v & (1n << 112n) - 1n, e = Number(v >> 112n & 0x7fffn), s = v >> 127n ? -1 : 1; if (e === 0x7fff) return m ? NaN : s * Infinity; if (!e) return s * 0; return s * rounded(m | 1n << 112n, e - 16383 - 112, 8); }
  return NaN;
}
export function fromFloat(x: number, w: number): bigint {
  if (w === 8) { fb.setFloat64(0, x); return fb.getBigUint64(0); }
  if (w === 4) { fb.setFloat32(0, x); return BigInt(fb.getUint32(0)); }
  const neg = x < 0 || Object.is(x, -0), sign = neg ? 1n : 0n;
  if (w === 2) {
    if (Number.isNaN(x)) return 0x7e00n; const a = Math.abs(narrow(x, 2)); if (a === Infinity) return sign << 15n | 0x7c00n;
    if (a < 2 ** -14) return sign << 15n | BigInt(a * 2 ** 24); const [m, e] = mantissa(a); return sign << 15n | BigInt(e + 52 + 15) << 10n | m >> 42n & 1023n;
  }
  const bias = 16383n, top = w === 10 ? 64n : 112n;
  if (!Number.isFinite(x)) return w === 10 ? (Number.isNaN(x) ? 0x7fffc000000000000000n : (sign << 15n | 0x7fffn) << 64n | 1n << 63n) : (sign << 15n | 0x7fffn) << 112n | (Number.isNaN(x) ? 1n << 111n : 0n);
  if (x === 0) return sign << top + 15n;
  let [m, e] = mantissa(Math.abs(x)); while (!(m >> 52n)) { m <<= 1n; e--; }
  return (sign << 15n | BigInt(e + 52) + bias) << top | (w === 10 ? m << 11n : (m & (1n << 52n) - 1n) << 60n);
}

// ---------------------------------------------------------------------------------------------- AES
let SB: Uint8Array | undefined, IS: Uint8Array | undefined;
/** Product in the field of AES (0x11b), or in the one of another polynomial. */
export const gmul = (a: number, b: number, poly = 0x11b): number => { let r = 0; for (; b; b >>= 1) { if (b & 1) r ^= a; a <<= 1; if (a & 256) a ^= poly; } return r & 255; };
const inverse = (x: number): number => { let r = 1, p = x; for (let e = 254; e; e >>= 1) { if (e & 1) r = gmul(r, p); p = gmul(p, p); } return x ? r : 0; };
function boxes(): [Uint8Array, Uint8Array] {
  if (!SB || !IS) { SB = new Uint8Array(256); IS = new Uint8Array(256); for (let i = 0; i < 256; i++) { const x = inverse(i); let y = x; for (let k = 1; k < 5; k++) y ^= (x << k | x >> 8 - k) & 255; SB[i] = y ^ 0x63; IS[SB[i]] = i; } }
  return [SB, IS];
}
export const xor = (a: B, b: B): B => a.map((x, i) => x ^ (b[i] ?? 0));
export const aes = {
  sub: (s: B) => s.map((x) => boxes()[0][x]), unsub: (s: B) => s.map((x) => boxes()[1][x]),
  shift: (s: B) => s.map((_, i) => s[(i + 4 * (i & 3)) & 15]), unshift: (s: B) => s.map((_, i) => s[(i - 4 * (i & 3)) & 15]),
  mix: (s: B) => s.map((_, i) => { const c = i & 12, k = i & 3, g = (j: number) => s[c + (k + j & 3)]; return gmul(g(0), 2) ^ gmul(g(1), 3) ^ g(2) ^ g(3); }),
  unmix: (s: B) => s.map((_, i) => { const c = i & 12, k = i & 3, g = (j: number) => s[c + (k + j & 3)]; return gmul(g(0), 14) ^ gmul(g(1), 11) ^ gmul(g(2), 13) ^ gmul(g(3), 9); }),
};
export { inverse };

// ---------------------------------------------------------------------------------------------- SHA
const M32 = 0xffffffffn, M64 = 0xffffffffffffffffn;
export const ror32 = (x: bigint, k: number) => (x >> BigInt(k) | x << BigInt(32 - k)) & M32;
export const ror64 = (x: bigint, k: number) => (x >> BigInt(k) | x << BigInt(64 - k)) & M64;
export const sha = {
  ch: (x: bigint, y: bigint, z: bigint) => x & y ^ ~x & z & M64, maj: (x: bigint, y: bigint, z: bigint) => x & y ^ x & z ^ y & z, par: (x: bigint, y: bigint, z: bigint) => x ^ y ^ z,
  S0: (x: bigint) => ror32(x, 2) ^ ror32(x, 13) ^ ror32(x, 22), S1: (x: bigint) => ror32(x, 6) ^ ror32(x, 11) ^ ror32(x, 25), s0: (x: bigint) => ror32(x, 7) ^ ror32(x, 18) ^ x >> 3n, s1: (x: bigint) => ror32(x, 17) ^ ror32(x, 19) ^ x >> 10n,
  T0: (x: bigint) => ror64(x, 28) ^ ror64(x, 34) ^ ror64(x, 39), T1: (x: bigint) => ror64(x, 14) ^ ror64(x, 18) ^ ror64(x, 41), t0: (x: bigint) => ror64(x, 1) ^ ror64(x, 8) ^ x >> 7n, t1: (x: bigint) => ror64(x, 19) ^ ror64(x, 61) ^ x >> 6n,
};
/** Rounds of SHA-256 on the state a…h; the constants are already added to the words. */
export function sha256(st: bigint[], w: bigint[]): bigint[] {
  let [a, b, c, d, e, f, g, h] = st;
  for (const k of w) { const t = h + sha.S1(e) + (sha.ch(e, f, g) & M32) + k, u = sha.S0(a) + sha.maj(a, b, c); h = g; g = f; f = e; e = d + t & M32; d = c; c = b; b = a; a = t + u & M32; }
  return [a, b, c, d, e, f, g, h];
}
/** Rounds of SHA-1 on the state a…e. */
export function sha1(st: bigint[], w: bigint[], f: (x: bigint, y: bigint, z: bigint) => bigint): bigint[] {
  let [a, b, c, d, e] = st;
  for (const k of w) { const t = ror32(a, 27) + (f(b, c, d) & M32) + e + k & M32; e = d; d = c; c = ror32(b, 2); b = a; a = t; }
  return [a, b, c, d, e];
}
/** Product without carry. */
export function clmul(a: bigint, b: bigint): bigint { let r = 0n; for (let k = 0n; b >> k; k++) if (b >> k & 1n) r ^= a << k; return r; }
/** CRC-32 of a few bytes, lowest first: IEEE by default, Castagnoli with 0x82f63b78. */
export function crc(sum: bigint, data: B, poly = 0xedb88320): bigint { let c = Number(sum & M32) >>> 0; for (const x of data) { c ^= x; for (let k = 0; k < 8; k++) c = c & 1 ? c >>> 1 ^ poly : c >>> 1; } return BigInt(c >>> 0); }
export const CASTAGNOLI = 0x82f63b78;
