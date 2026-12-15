// Bounded binary reading and common tools (hashing, entropy, hexadecimal).
import { createHash } from 'node:crypto';

export class Bin {
  readonly buf: Buffer;
  readonly dv: DataView;
  le: boolean;
  constructor(b: Uint8Array, le = true) {
    this.buf = Buffer.isBuffer(b) ? b : Buffer.from(b.buffer, b.byteOffset, b.byteLength);
    this.dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    this.le = le;
  }
  get length() { return this.buf.length; }
  has(o: number, n = 1) { return o >= 0 && n >= 0 && o + n <= this.buf.length; }
  u8(o: number) { return this.dv.getUint8(o); }
  i8(o: number) { return this.dv.getInt8(o); }
  u16(o: number, le = this.le) { return this.dv.getUint16(o, le); }
  i16(o: number, le = this.le) { return this.dv.getInt16(o, le); }
  u24(o: number, le = this.le) { return le ? this.u8(o) | (this.u8(o + 1) << 8) | (this.u8(o + 2) << 16) : (this.u8(o) << 16) | (this.u8(o + 1) << 8) | this.u8(o + 2); }
  u32(o: number, le = this.le) { return this.dv.getUint32(o, le); }
  i32(o: number, le = this.le) { return this.dv.getInt32(o, le); }
  u64(o: number, le = this.le) { return this.dv.getBigUint64(o, le); }
  i64(o: number, le = this.le) { return this.dv.getBigInt64(o, le); }
  /** u64 as a number (precision lost above 2^53). */
  n64(o: number, le = this.le) { const lo = this.u32(le ? o : o + 4, le), hi = this.u32(le ? o + 4 : o, le); return hi * 4294967296 + lo; }
  f32(o: number) { return this.dv.getFloat32(o, this.le); }
  f64(o: number) { return this.dv.getFloat64(o, this.le); }
  ptr(o: number, size: number) { return size === 8 ? this.n64(o) : size === 4 ? this.u32(o) : this.u16(o); }
  bytes(o: number, n: number): Buffer { if (!this.has(o, n)) throw new RangeError(`Read beyond the limits (0x${o.toString(16)}+${n} of ${this.buf.length})`); return this.buf.subarray(o, o + n); }
  /** Slice clamped to the bounds, never an exception. */
  slice(o: number, n: number): Buffer { return this.buf.subarray(Math.max(0, o), Math.max(0, Math.min(this.buf.length, o + n))); }
  cstr(o: number, max = 4096, enc: BufferEncoding = 'latin1'): string {
    if (o < 0 || o >= this.buf.length) return '';
    let e = this.buf.indexOf(0, o);
    if (e < 0 || e > o + max) e = Math.min(this.buf.length, o + max);
    return this.buf.toString(enc, o, e);
  }
  fixstr(o: number, n: number, enc: BufferEncoding = 'latin1'): string { const s = this.slice(o, n); const z = s.indexOf(0); return s.toString(enc, 0, z < 0 ? s.length : z); }
  utf16(o: number, chars: number, le = this.le): string {
    const s = this.slice(o, chars * 2);
    if (le) return s.toString('utf16le');
    const c = Buffer.from(s);
    return c.swap16().toString('utf16le');
  }
  utf16z(o: number, max = 4096): string { let n = 0; while (n < max && this.has(o + n * 2, 2) && this.u16(o + n * 2)) n++; return this.utf16(o, n); }
  guid(o: number): string {
    const h = (n: number, w: number) => n.toString(16).padStart(w, '0');
    return `${h(this.u32(o, true), 8)}-${h(this.u16(o + 4, true), 4)}-${h(this.u16(o + 6, true), 4)}-${this.slice(o + 8, 2).toString('hex')}-${this.slice(o + 10, 6).toString('hex')}`.toUpperCase();
  }
  uleb(o: number): [number, number] {
    let r = 0, m = 1, i = o;
    for (;;) { const b = this.u8(i++); r += (b & 0x7f) * m; if (b < 0x80) break; m *= 128; if (i - o > 10) break; }
    return [r, i];
  }
  sleb(o: number): [number, number] {
    let r = 0n, s = 0n, i = o, b: number;
    do { b = this.u8(i++); r |= BigInt(b & 0x7f) << s; s += 7n; } while (b & 0x80 && i - o < 11);
    if (b & 0x40) r -= 1n << s;
    return [Number(r), i];
  }
  sub(o: number, n = this.buf.length - o): Bin { return new Bin(this.slice(o, n), this.le); }
}

/** Sequential cursor. */
export class Cursor extends Bin {
  pos = 0;
  constructor(b: Uint8Array, le = true, pos = 0) { super(b, le); this.pos = pos; }
  get eof() { return this.pos >= this.length; }
  ru8() { return this.u8(this.pos++); }
  ri8() { return this.i8(this.pos++); }
  ru16() { const v = this.u16(this.pos); this.pos += 2; return v; }
  ri16() { const v = this.i16(this.pos); this.pos += 2; return v; }
  ru32() { const v = this.u32(this.pos); this.pos += 4; return v; }
  ri32() { const v = this.i32(this.pos); this.pos += 4; return v; }
  ru64() { const v = this.u64(this.pos); this.pos += 8; return v; }
  rn64() { const v = this.n64(this.pos); this.pos += 8; return v; }
  rf64() { const v = this.f64(this.pos); this.pos += 8; return v; }
  rbytes(n: number) { const v = this.bytes(this.pos, n); this.pos += n; return v; }
  ruleb() { const [v, p] = this.uleb(this.pos); this.pos = p; return v; }
  rsleb() { const [v, p] = this.sleb(this.pos); this.pos = p; return v; }
  rcstr(enc: BufferEncoding = 'utf8') { const s = this.cstr(this.pos, 1 << 20, enc); this.pos = Math.min(this.length, this.pos + Buffer.byteLength(s, enc) + 1); return s; }
  align(n: number) { this.pos = Math.ceil(this.pos / n) * n; }
}

export const hex = (v: number | bigint, w = 0) => '0x' + v.toString(16).padStart(w, '0');
export const sha256 = (b: Uint8Array | string) => createHash('sha256').update(b).digest('hex');
export const sha1 = (b: Uint8Array | string) => createHash('sha1').update(b).digest('hex');
export const md5 = (b: Uint8Array | string) => createHash('md5').update(b).digest('hex');

export function entropy(b: Uint8Array): number {
  if (!b.length) return 0;
  const c = new Uint32Array(256);
  for (let i = 0; i < b.length; i++) c[b[i]]++;
  let e = 0;
  for (let i = 0; i < 256; i++) if (c[i]) { const p = c[i] / b.length; e -= p * Math.log2(p); }
  return e;
}

/** Classic hexadecimal view. */
export function hexdump(b: Uint8Array, base: number | bigint = 0, width = 16): string {
  const out: string[] = [], start = BigInt(base), w = (start + BigInt(b.length)).toString(16).length;
  for (let i = 0; i < b.length; i += width) {
    const row = b.subarray(i, i + width);
    let h = '', a = '';
    for (let j = 0; j < width; j++) {
      h += j < row.length ? row[j].toString(16).padStart(2, '0') + ' ' : '   ';
      if (j === 7) h += ' ';
      if (j < row.length) a += row[j] >= 32 && row[j] < 127 ? String.fromCharCode(row[j]) : '.';
    }
    out.push(`${(start + BigInt(i)).toString(16).padStart(Math.max(8, w), '0')}  ${h} ${a}`);
  }
  return out.join('\n');
}

/** Mask “48 8b ?? ?5” → bytes + masks. */
export function parsePattern(p: string): { bytes: Uint8Array; mask: Uint8Array } {
  const t = p.trim().replace(/^0x/i, '').split(/[\s,]+/).flatMap((x) => (x.length > 2 && !x.includes('?') ? x.match(/../g) ?? [] : x === '?' ? ['??'] : x.length > 2 ? x.match(/../g) ?? [] : [x]));
  const bytes = new Uint8Array(t.length), mask = new Uint8Array(t.length);
  t.forEach((x, i) => {
    if (!/^[0-9a-fA-F?]{2}$/.test(x)) throw new Error(`Invalid hexadecimal pattern: “${x}”`);
    const hi = x[0] === '?' ? null : parseInt(x[0], 16), lo = x[1] === '?' ? null : parseInt(x[1], 16);
    bytes[i] = ((hi ?? 0) << 4) | (lo ?? 0);
    mask[i] = (hi === null ? 0 : 0xf0) | (lo === null ? 0 : 0x0f);
  });
  return { bytes, mask };
}
export function findPattern(b: Uint8Array, p: { bytes: Uint8Array; mask: Uint8Array }, from = 0, to = b.length): number {
  const n = p.bytes.length;
  if (!n) return -1;
  const first = p.mask[0] === 0xff ? p.bytes[0] : -1;
  for (let i = from; i + n <= to; i++) {
    if (first >= 0) { i = b.indexOf(first, i); if (i < 0 || i + n > to) return -1; }
    let k = 0;
    while (k < n && (b[i + k] & p.mask[k]) === p.bytes[k]) k++;
    if (k === n) return i;
  }
  return -1;
}
export const human = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KiB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MiB` : `${(n / 1073741824).toFixed(2)} GiB`);
/** Exact size, with the readable form only when it adds something: "64 bytes", "8928 bytes (8.7 KiB)". */
export const sizeText = (n: number) => `${n} ${n === 1 ? 'byte' : 'bytes'}${n >= 1024 ? ` (${human(n)})` : ''}`;

/** Decodes a number “0x…”, decimal, or with an h suffix. */
export function parseNum(s: string | number): number {
  if (typeof s === 'number') return s;
  const t = s.trim().replace(/_/g, '');
  const v = /^-?0x[0-9a-f]+$/i.test(t) ? Number(BigInt(t.startsWith('-') ? t.slice(1) : t)) * (t.startsWith('-') ? -1 : 1) : /^[0-9a-f]+h$/i.test(t) ? parseInt(t, 16) : /^-?\d+$/.test(t) ? Number(t) : /^[0-9a-f]{5,16}$/i.test(t) ? parseInt(t, 16) : NaN;
  if (Number.isNaN(v)) throw new Error(`Invalid number: “${s}”`);
  return v;
}
/** Literal text to insert into a regular expression: all its metacharacters are escaped. */
export const escapeRegExp = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** FILETIME (100 ns since 1601) in ISO 8601 with its seven fraction digits; '' for zero; the raw value beyond year 9999. */
export function filetime(v: bigint): string {
  if (v <= 0n) return '';
  const ms = Number(v / 10000n) - 11644473600000;
  if (ms > 253402300799999) return `0x${v.toString(16)}`;
  return `${new Date(ms).toISOString().slice(0, 19)}.${(v % 10000000n).toString().padStart(7, '0')}Z`;
}
