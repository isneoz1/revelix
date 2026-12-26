// Columnar or record-based data files: Parquet, Avro, ORC, Arrow, LevelDB, ESE (Windows), HDF5.
import { Bin, filetime } from '../util/bin.ts';
import { cutList, cutText, plural } from '../util/cut.ts';
import { parseProto, type PbField } from './serial.ts';
import { CodecError, brotli, bunzip2, gunzip, inflate, inflateRaw, lz4Block, snappy, xz, zstd } from '../archive/codecs.ts';
import { xpressHuff } from '../archive/lz.ts';

const L = (b: Buffer, o: number, n: number) => b.toString('latin1', o, Math.min(b.length, o + n));
const iso = (ms: number) => { try { return new Date(ms).toISOString(); } catch { return String(ms); } };
const show = (v: any): any => (Buffer.isBuffer(v) ? (v.length && /^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]*$/.test(v.toString('utf8')) ? cutText(v.toString('utf8'), 500) : v.length > 40 ? `${v.toString('hex', 0, 40)}… (${plural(v.length, 'byte')})` : v.toString('hex')) : typeof v === 'bigint' ? (v >= -(2n ** 53n) && v <= 2n ** 53n ? Number(v) : v.toString()) : v);

// ---------- Thrift compact, RLE ----------
class Thrift {
  b: Buffer; p: number;
  constructor(b: Buffer, p = 0) { this.b = b; this.p = p; }
  varint(): number { let v = 0, m = 1; for (let i = 0; i < 10; i++) { const c = this.b[this.p++]; if (c === undefined) throw new RangeError('end of data'); v += (c & 127) * m; if (c < 128) break; m *= 128; } return v; }
  zig(): number { const v = this.varint(); return v % 2 ? -(v + 1) / 2 : v / 2; }
  value(t: number, d = 0): any {
    if (d > 60) throw new Error('Thrift nested too deeply');
    switch (t) {
      case 1: return true; case 2: return false; case 3: return this.b.readInt8(this.p++); case 4: case 5: case 6: return this.zig();
      case 7: { const v = this.b.readDoubleLE(this.p); this.p += 8; return v; }
      case 8: { const n = this.varint(); if (this.p + n > this.b.length) throw new RangeError('end of data'); const v = this.b.subarray(this.p, this.p + n); this.p += n; return v; }
      case 9: case 10: { const h = this.b[this.p++], et = h & 15, n = h >> 4 === 15 ? this.varint() : h >> 4, l: any[] = []; if (n > this.b.length - this.p) throw new RangeError('list'); for (let i = 0; i < n; i++) l.push(et <= 2 ? this.b[this.p++] === 1 : this.value(et, d + 1)); return l; }
      case 11: { const n = this.varint(), m: any[] = []; if (n > this.b.length - this.p) throw new RangeError('table'); if (n) { const h = this.b[this.p++]; for (let i = 0; i < n; i++) m.push([this.value(h >> 4, d + 1), this.value(h & 15, d + 1)]); } return m; }
      case 12: return this.struct(d + 1);
      default: throw new Error(`Thrift: type ${t}`);
    }
  }
  struct(d = 0): Record<number, any> { const o: Record<number, any> = {}; let id = 0; for (;;) { const h = this.b[this.p++]; if (h === undefined) throw new RangeError('end of data'); if (!h) return o; const t = h & 15; id = h >> 4 ? id + (h >> 4) : this.zig(); o[id] = this.value(t, d); } }
}
/** RLE / bit-packed (Parquet hybrid). */
function hybrid(b: Buffer, p: number, end: number, w: number, n: number): { v: number[]; p: number } {
  const v: number[] = [], bytes = (w + 7) >> 3;
  if (w > 64 || n > 20_000_000) throw new RangeError('hybrid');
  const vi = () => { let x = 0, m = 1; for (;;) { const c = b[p++]; if (c === undefined) throw new RangeError('end of data'); x += (c & 127) * m; if (c < 128) return x; m *= 128; } };
  while (v.length < n && p < end) {
    const h = vi();
    if (h & 1) { const cnt = Math.min((h >>> 1) * 8, w ? Math.floor(((end - p) * 8) / w) : n); let bit = 0; const base = p; for (let i = 0; i < cnt; i++) { let x = 0; for (let k = 0; k < w; k++, bit++) if ((b[base + (bit >> 3)] >> (bit & 7)) & 1) x += 2 ** k; if (v.length < n) v.push(x); } p = base + Math.max(1, (cnt * w) >> 3); if (!w) p = base; }
    else { let x = 0; for (let k = 0; k < bytes; k++) x += b[p++] * 2 ** (8 * k); for (let i = h >>> 1; i > 0 && v.length < n; i--) v.push(x); }
  }
  return { v, p };
}
const PT = ['BOOLEAN', 'INT32', 'INT64', 'INT96', 'FLOAT', 'DOUBLE', 'BYTE_ARRAY', 'FIXED_LEN_BYTE_ARRAY'], CT = ['UTF8', 'MAP', 'MAP_KEY_VALUE', 'LIST', 'ENUM', 'DECIMAL', 'DATE', 'TIME_MILLIS', 'TIME_MICROS', 'TIMESTAMP_MILLIS', 'TIMESTAMP_MICROS', 'UINT_8', 'UINT_16', 'UINT_32', 'UINT_64', 'INT_8', 'INT_16', 'INT_32', 'INT_64', 'JSON', 'BSON', 'INTERVAL'];
const LT: Record<number, string> = { 1: 'STRING', 2: 'MAP', 3: 'LIST', 4: 'ENUM', 5: 'DECIMAL', 6: 'DATE', 7: 'TIME', 8: 'TIMESTAMP', 10: 'INTEGER', 11: 'NULL', 12: 'JSON', 13: 'BSON', 14: 'UUID', 15: 'FLOAT16' };
const CODEC = ['none', 'Snappy', 'GZIP', 'LZO', 'Brotli', 'LZ4', 'Zstandard', 'raw LZ4'], ENC = ['PLAIN', '', 'PLAIN_DICTIONARY', 'RLE', 'BIT_PACKED', 'DELTA_BINARY_PACKED', 'DELTA_LENGTH_BYTE_ARRAY', 'DELTA_BYTE_ARRAY', 'RLE_DICTIONARY', 'BYTE_STREAM_SPLIT'];
function unpage(c: number, d: Buffer, size: number): Buffer {
  switch (c) {
    case 0: return d; case 1: return snappy(d); case 2: return gunzip(d); case 4: return brotli(d); case 6: return zstd(d); case 7: return lz4Block(d, size);
    case 5: { // Hadoop-style framed LZ4, or raw block
      try { const out: Buffer[] = []; let p = 0, tot = 0; while (p + 8 <= d.length) { const u = d.readUInt32BE(p), n = d.readUInt32BE(p + 4); if (n > d.length - p - 8 || u > size) throw new CodecError('frame'); out.push(lz4Block(d.subarray(p + 8, p + 8 + n), u)); p += 8 + n; tot += u; } if (tot === size) return Buffer.concat(out); } catch { /* raw block */ }
      return lz4Block(d, size);
    }
    default: throw new CodecError(`compression ${CODEC[c] ?? c} not supported`);
  }
}
function deltaInts(b: Buffer, p: number): { v: bigint[]; p: number } {
  const vi = () => { let x = 0n, s = 0n; for (;;) { const c = b[p++]; if (c === undefined) throw new RangeError('end of data'); x |= BigInt(c & 127) << s; if (c < 128) return x; s += 7n; } }, zz = () => { const x = vi(); return (x >> 1n) ^ -(x & 1n); };
  const block = Number(vi()), mini = Number(vi()), total = Number(vi()), first = zz(), per = block / mini;
  if (!block || !mini || block > 1 << 20 || mini > 1024 || !Number.isInteger(per) || total > 20_000_000) throw new RangeError('delta');
  const v: bigint[] = total ? [first] : [];
  while (v.length < total) {
    const min = zz(), w = [...b.subarray(p, p + mini)];
    if (w.length < mini || w.some((x) => x > 64)) throw new RangeError('delta');
    p += mini;
    for (let m = 0; m < mini && v.length < total; m++) { let bit = 0; for (let i = 0; i < per; i++) { let x = 0n; for (let k = 0; k < w[m]; k++, bit++) if ((b[p + (bit >> 3)] >> (bit & 7)) & 1) x |= 1n << BigInt(k); if (v.length < total) v.push(BigInt.asIntN(64, v[v.length - 1] + min + x)); } p += (per * w[m]) >> 3; }
  }
  return { v, p };
}
function plain(b: Buffer, p: number, type: number, n: number, len: number): any[] {
  const v: any[] = [];
  if (n > 20_000_000) throw new RangeError('values');
  if (type === 0) { for (let i = 0; i < n && p + (i >> 3) < b.length; i++) v.push(((b[p + (i >> 3)] >> (i & 7)) & 1) === 1); return v; }
  for (let i = 0; i < n && p < b.length; i++) switch (type) {
    case 1: v.push(b.readInt32LE(p)); p += 4; break; case 2: v.push(b.readBigInt64LE(p)); p += 8; break; case 3: v.push(b.subarray(p, p + 12)); p += 12; break; case 4: v.push(b.readFloatLE(p)); p += 4; break; case 5: v.push(b.readDoubleLE(p)); p += 8; break;
    case 6: { const k = b.readUInt32LE(p); v.push(b.subarray(p + 4, p + 4 + k)); p += 4 + k; break; }
    default: v.push(b.subarray(p, p + len)); p += len;
  }
  return v;
}
interface Leaf { path: string; type: number; len: number; def: number; rep: number; logical: string; scale: number; unit?: string }
export function parquet(b: Buffer, rows = 20): any {
  if (L(b, b.length - 4, 4) === 'PARE') return { format: 'encrypted Parquet', note: 'encrypted footer: the key is needed' };
  if (b.readUInt32LE(b.length - 8) > b.length - 8) throw new RangeError('footer');
  const n = b.readUInt32LE(b.length - 8), meta = new Thrift(b.subarray(b.length - 8 - n, b.length - 8)).struct(), els: any[] = meta[2], leaves: Leaf[] = [], lines: string[] = [];
  let i = 0;
  const walk = (path: string[], def: number, rep: number, depth: number) => {
    const e = els[i++];
    if (!e || depth > 60) return;
    const r = e[3] ?? 0, d2 = depth ? def + (r ? 1 : 0) : 0, r2 = depth ? rep + (r === 2 ? 1 : 0) : 0, name = e[4].toString('utf8'), lk = e[10] ? Number(Object.keys(e[10])[0]) : 0, logical = LT[lk] ?? (e[6] !== undefined ? CT[e[6]] : '') ?? '', p2 = depth ? [...path, name] : [];
    if (depth) lines.push(`${'  '.repeat(depth - 1)}${['required', 'optional', 'repeated'][r]} ${e[1] !== undefined ? PT[e[1]] : 'group'}${e[1] === 7 ? `(${e[2]})` : ''} ${name}${logical ? `: ${logical}${logical === 'DECIMAL' ? `(${e[8] ?? e[10]?.[5]?.[2]}, ${e[7] ?? e[10]?.[5]?.[1] ?? 0})` : ''}` : ''}`);
    if (e[5]) for (let k = 0; k < e[5] && i < els.length; k++) walk(p2, d2, r2, depth + 1);
    else if (depth) leaves.push({ path: p2.join('.'), type: e[1], len: e[2] ?? 0, def: d2, rep: r2, logical, scale: e[7] ?? e[10]?.[5]?.[1] ?? 0, unit: lk === 8 || lk === 7 ? ['', 'ms', 'µs', 'ns'][Number(Object.keys(e[10][lk][2] ?? {})[0] ?? 0)] : /MICROS/.test(logical) ? 'µs' : 'ms' });
  };
  walk([], 0, 0, 0);
  const conv = (v: any, c: Leaf): any => {
    if (v === null || v === undefined) return null;
    if (c.type === 3) { const ns = v.readBigUInt64LE(0), jd = v.readUInt32LE(8); return iso((jd - 2440588) * 864e5 + Number(ns / 1000000n)); }
    if (c.logical === 'DATE') return iso(v * 864e5).slice(0, 10);
    if (/^TIMESTAMP/.test(c.logical) && !Buffer.isBuffer(v)) return iso(Number(v) / (c.unit === 'µs' ? 1e3 : c.unit === 'ns' ? 1e6 : 1));
    if (c.logical === 'DECIMAL') { const x = Buffer.isBuffer(v) ? BigInt.asIntN(v.length * 8, BigInt('0x' + (v.toString('hex') || '0'))) : BigInt(v), s = (x < 0n ? -x : x).toString().padStart(c.scale + 1, '0'); return `${x < 0n ? '-' : ''}${c.scale ? `${s.slice(0, -c.scale)}.${s.slice(-c.scale)}` : s}`; }
    if (c.logical === 'FLOAT16' && Buffer.isBuffer(v) && v.length === 2) { const h = v.readUInt16LE(0), e = (h >> 10) & 31, m = h & 1023, g = h & 0x8000 ? -1 : 1; return e === 31 ? (m ? 'NaN' : g < 0 ? '-Infinity' : 'Infinity') : Number((g * (e ? 2 ** (e - 15) * (1 + m / 1024) : 2 ** -14 * (m / 1024))).toPrecision(4)); }
    if (c.logical === 'UUID' && Buffer.isBuffer(v)) return v.toString('hex').replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/, '$1-$2-$3-$4-$5');
    if (/^(?:UTF8|STRING|ENUM|JSON)$/.test(c.logical) && Buffer.isBuffer(v)) return cutText(v.toString('utf8'), 1000);
    if (c.logical === 'UINT_32') return v >>> 0;
    if (c.logical === 'UINT_64') return show(BigInt.asUintN(64, BigInt(v)));
    return show(v);
  };
  const groups: any[] = meta[4] ?? [], cols: any[] = [], table: any[] = [];
  leaves.forEach((c, ci) => {
    const ms = groups.map((g) => g[1][ci]?.[3]).filter(Boolean), st = ms[0]?.[12], S = (v: any) => (v ? conv(plain(v, 0, c.type, 1, c.type === 6 ? 0 : v.length)[0] ?? v, c) : undefined);
    let lo, hi; try { lo = st ? (c.type === 6 ? conv(st[6] ?? st[2], c) : S(st[6] ?? st[2])) : undefined; hi = st ? (c.type === 6 ? conv(st[5] ?? st[1], c) : S(st[5] ?? st[1])) : undefined; } catch { /* unreadable statistic */ }
    cols.push({ column: c.path, type: PT[c.type] + (c.logical ? ` (${c.logical})` : ''), compression: [...new Set(ms.map((m) => CODEC[m[4]] ?? m[4]))].join(' '), encodings: [...new Set(ms.flatMap((m) => m[2].map((x: number) => ENC[x] ?? x)))].join(' '), values: ms.reduce((s, m) => s + m[5], 0), bytes: ms.reduce((s, m) => s + m[7], 0), min: lo, max: hi, nulls: st?.[3] });
    if (rows <= 0) return;
    // Preview of the first rows
    try {
      const out: any[] = [];
      for (const g of groups) {
        if (out.length >= rows) break;
        const m = g[1][ci]?.[3]; if (!m || g[1][ci][1]) continue;
        let p = m[11] && m[11] < m[9] ? m[11] : m[9], got = 0, dict: any[] = [];
        const codec = m[4];
        while (got < m[5] && out.length < rows + 1) {
          const t = new Thrift(b, p), h = t.struct();
          if (!(h[3] >= 0) || !(h[2] >= 0) || h[2] > 256 << 20 || t.p + h[3] > b.length) throw new RangeError('page');
          const raw = b.subarray(t.p, t.p + h[3]);
          p = t.p + h[3];
          if (h[1] === 2) { dict = plain(unpage(codec, raw, h[2]), 0, c.type, h[7][1], c.len); continue; }
          if (h[1] !== 0 && h[1] !== 3) continue;
          const v2 = h[1] === 3, nv = v2 ? h[8][1] : h[5][1], enc = v2 ? h[8][4] : h[5][2];
          let d: Buffer, q = 0, defs: number[] = [], reps: number[] = [];
          const bw = (x: number) => 32 - Math.clz32(x);
          if (v2) { const rl = h[8][6] ?? 0, dl = h[8][5] ?? 0; if (c.rep) reps = hybrid(raw, 0, rl, bw(c.rep), nv).v; if (c.def) defs = hybrid(raw, rl, rl + dl, bw(c.def), nv).v; const body = raw.subarray(rl + dl); d = h[8][7] === false ? body : unpage(codec, body, h[2] - rl - dl); }
          else { d = unpage(codec, raw, h[2]); if (c.rep) { const l = d.readUInt32LE(q); reps = hybrid(d, q + 4, q + 4 + l, bw(c.rep), nv).v; q += 4 + l; } if (c.def) { const l = d.readUInt32LE(q); defs = hybrid(d, q + 4, q + 4 + l, bw(c.def), nv).v; q += 4 + l; } }
          const present = c.def ? defs.filter((x) => x === c.def).length : nv;
          let vals: any[];
          if (enc === 0) vals = plain(d, q, c.type, present, c.len);
          else if (enc === 2 || enc === 8) vals = present ? hybrid(d, q + 1, d.length, d[q], present).v.map((x) => dict[x]) : [];
          else if (enc === 5) vals = deltaInts(d, q).v.map((x) => (c.type === 1 ? Number(BigInt.asIntN(32, x)) : x));
          else if (enc === 6) { const l = deltaInts(d, q); let z = l.p; vals = l.v.map((x) => { const k = Number(x), s = d.subarray(z, z + k); z += k; return s; }); }
          else if (enc === 7) { const pre = deltaInts(d, q), suf = deltaInts(d, pre.p); let z = suf.p, last = Buffer.alloc(0); vals = pre.v.map((x, k) => { const s = Buffer.concat([last.subarray(0, Number(x)), d.subarray(z, z + Number(suf.v[k]))]); z += Number(suf.v[k]); last = s; return s; }); }
          else if (enc === 9) { const w = c.type === 4 || c.type === 1 ? 4 : c.type === 7 ? c.len : 8, x = Buffer.alloc(present * w); for (let k = 0; k < present; k++) for (let j = 0; j < w; j++) x[k * w + j] = d[q + j * present + k]; vals = plain(x, 0, c.type, present, c.len); }
          else if (enc === 3 && c.type === 0) { const l = d.readUInt32LE(q); vals = hybrid(d, q + 4, q + 4 + l, 1, present).v.map((x) => x === 1); }
          else throw new Error(`encoding ${ENC[enc] ?? enc}`);
          let k = 0;
          for (let j = 0; j < nv; j++) { const has = !c.def || defs[j] === c.def, x = has ? conv(vals[k++], c) : null; if (c.rep) { if (reps[j] === 0 || !out.length) out.push(has || defs[j] > 0 ? (has ? [x] : []) : null); else if (has) (out[out.length - 1] ??= []).push(x); } else out.push(x); }
          got += nv;
        }
      }
      out.slice(0, rows).forEach((v, r) => { (table[r] ??= {})[c.path] = Array.isArray(v) && v.length > 30 ? `${plural(v.length, 'value')}` : v; });
    } catch (e: any) { (table[0] ??= {})[c.path] = `(unreadable: ${e.message})`; }
  });
  const kv = (meta[5] ?? []).filter((x: any) => String(x[1]) !== 'ARROW:schema').map((x: any) => `${x[1]} = ${cutText(String(x[2] ?? ''), 1000)}`);
  return { format: 'Parquet', version: meta[1], created_by: meta[6]?.toString('utf8'), lines: meta[3], groups: groups.length, columns: cols, schema: lines, metadata: kv, preview: table };
}

// ---------- Avro ----------
export function avro(b: Buffer, rows = 20): any {
  let p = 4;
  const D = (buf: Buffer) => { let q = 0; const long = (): bigint => { let x = 0n, s = 0n; for (;;) { const c = buf[q++]; if (c === undefined) throw new RangeError('end of data'); x |= BigInt(c & 127) << s; if (c < 128) break; s += 7n; } return (x >> 1n) ^ -(x & 1n); }; const n = () => Number(long()), bytes = () => { const k = n(); if (k < 0 || q + k > buf.length) throw new RangeError('end of data'); const v = buf.subarray(q, q + k); q += k; return v; }; return { long, n, bytes, fixed: (k: number) => { const v = buf.subarray(q, q + k); q += k; return v; }, f32: () => { q += 4; return buf.readFloatLE(q - 4); }, f64: () => { q += 8; return buf.readDoubleLE(q - 8); }, u8: () => buf[q++], get pos() { return q; }, set pos(v: number) { q = v; } }; };
  const r = D(b);
  r.pos = p;
  const meta: Record<string, Buffer> = {};
  for (;;) { let n = r.n(); if (!n) break; if (n < 0) { n = -n; r.n(); } if (n > 10_000) throw new RangeError('header'); for (let i = 0; i < n; i++) { const k = r.bytes().toString('utf8'); meta[k] = r.bytes(); } }
  const sync = r.fixed(16), codec = meta['avro.codec']?.toString() ?? 'null', schema = JSON.parse(meta['avro.schema'].toString('utf8')), named = new Map<string, any>();
  const reg = (s: any, ns = ''): void => { if (Array.isArray(s)) { s.forEach((x) => reg(x, ns)); return; } if (!s || typeof s !== 'object') return; const sp = s.namespace ?? ns; if (s.name && /record|enum|fixed|error/.test(s.type)) { named.set(s.name, s); named.set(s.name.includes('.') ? s.name : `${sp}.${s.name}`, s); } for (const f of s.fields ?? []) reg(f.type, sp); if (s.items) reg(s.items, sp); if (s.values) reg(s.values, sp); if (typeof s.type === 'object') reg(s.type, sp); };
  reg(schema);
  const read = (d: ReturnType<typeof D>, s: any, depth = 0): any => {
    if (depth > 80) throw new Error('schema nested too deeply');
    if (Array.isArray(s)) return read(d, s[d.n()], depth + 1);
    const ty = typeof s === 'string' ? s : s.type, lg = typeof s === 'object' ? s.logicalType : undefined;
    switch (ty) {
      case 'null': return null; case 'boolean': return d.u8() === 1; case 'float': return d.f32(); case 'double': return d.f64();
      case 'int': { const v = d.n(); return lg === 'date' ? iso(v * 864e5).slice(0, 10) : v; }
      case 'long': { const v = d.long(); return lg === 'timestamp-millis' ? iso(Number(v)) : lg === 'timestamp-micros' ? iso(Number(v / 1000n)) : show(v); }
      case 'bytes': { const v = d.bytes(); if (lg === 'decimal') { const x = BigInt.asIntN(v.length * 8, BigInt('0x' + (v.toString('hex') || '0'))); return Number(x) / 10 ** (s.scale ?? 0); } return show(v); }
      case 'string': return d.bytes().toString('utf8');
      case 'fixed': return show(Buffer.from(d.fixed(s.size)));
      case 'enum': return s.symbols[d.n()];
      case 'record': case 'error': { const o: any = {}; for (const f of s.fields) o[f.name] = read(d, f.type, depth + 1); return o; }
      case 'array': { const l: any[] = []; for (;;) { let n = d.n(); if (!n) return l; if (n < 0) { n = -n; d.n(); } for (let i = 0; i < n; i++) l.push(read(d, s.items, depth + 1)); if (l.length > 1e6) throw new Error('array too long'); } }
      case 'map': { const o: any = {}; for (;;) { let n = d.n(); if (!n) return o; if (n < 0) { n = -n; d.n(); } for (let i = 0; i < n; i++) { const k = d.bytes().toString('utf8'); o[k] = read(d, s.values, depth + 1); } } }
      default: if (typeof ty === 'object') return read(d, ty, depth + 1); { const q = named.get(ty); if (!q) throw new Error(`unknown Avro type: ${ty}`); return read(d, q, depth + 1); }
    }
  };
  const un = (d: Buffer): Buffer => { switch (codec) { case 'null': return d; case 'deflate': return inflateRaw(d); case 'snappy': return snappy(d.subarray(0, d.length - 4)); case 'zstandard': return zstd(d); case 'bzip2': return bunzip2(d); case 'xz': return xz(d); default: throw new Error(`compression ${codec} not supported`); } };
  let total = 0, blocks = 0;
  const out: any[] = [];
  let err: string | undefined;
  while (r.pos < b.length) {
    const cnt = r.n(), size = r.n(); if (size < 0 || cnt < 0 || size > b.length) { err = 'inconsistent block'; break; } const d = r.fixed(size), sy = r.fixed(16);
    if (!sy.equals(sync)) { err = 'unexpected sync marker: damaged file'; break; }
    total += cnt; blocks++;
    if (out.length < rows) { const q = D(un(Buffer.from(d))); for (let i = 0; i < cnt && out.length < rows; i++) out.push(read(q, schema)); }
  }
  void p;
  return { format: 'Avro', compression: codec, records: total, blocks: blocks, schema, metadata: Object.fromEntries(Object.entries(meta).filter(([k]) => !k.startsWith('avro.')).map(([k, v]) => [k, cutText(v.toString('utf8'), 1000)])), preview: out, ...(err ? { error: err } : {}) };
}

// ---------- ORC ----------
export function orc(b: Buffer): any {
  const pl = b[b.length - 1], ps = parseProto(b.subarray(b.length - 1 - pl, b.length - 1)) ?? [], num = (l: PbField[], n: number) => Number(l.find((f) => f.n === n)?.value ?? 0);
  const C = ['none', 'ZLIB', 'Snappy', 'LZO', 'LZ4', 'Zstandard'], comp = num(ps, 2), fl = num(ps, 1), ml = num(ps, 5), bs = num(ps, 3) || 262144;
  const un = (d: Buffer): Buffer => { if (!comp) return d; const out: Buffer[] = []; for (let p = 0; p + 3 <= d.length;) { const h = d.readUIntLE(p, 3), n = h >> 1, c = d.subarray(p + 3, p + 3 + n); out.push(h & 1 ? c : comp === 1 ? inflateRaw(c) : comp === 2 ? snappy(c) : comp === 4 ? lz4Block(c, bs) : comp === 5 ? zstd(c) : (() => { throw new Error('LZO compression'); })()); p += 3 + n; } return Buffer.concat(out); };
  const end = b.length - 1 - pl, ft = parseProto(un(b.subarray(end - fl, end))) ?? [], K = ['boolean', 'tinyint', 'smallint', 'int', 'bigint', 'float', 'double', 'string', 'binary', 'timestamp', 'array', 'map', 'struct', 'union', 'decimal', 'date', 'varchar', 'char', 'timestamp with local time zone'];
  const types = ft.filter((f) => f.n === 4).map((f) => { const l = parseProto(f.value) ?? []; const subs: number[] = []; for (const s of l.filter((x) => x.n === 2)) { if (Buffer.isBuffer(s.value)) { let v = 0, m = 1; for (const c of s.value) { v += (c & 127) * m; if (c < 128) { subs.push(v); v = 0; m = 1; } else m *= 128; } } else subs.push(Number(s.value)); } return { kind: num(l, 1), subs, names: l.filter((x) => x.n === 3).map((x) => x.value.toString('utf8')), len: num(l, 4), prec: num(l, 5), scale: num(l, 6) }; });
  const ty = (i: number, d = 0): string => { const t = types[i]; if (!t || d > 40) return '?'; const k = K[t.kind] ?? `type ${t.kind}`; return k === 'struct' ? `struct<${t.subs.map((s, j) => `${t.names[j]}:${ty(s, d + 1)}`).join(', ')}>` : t.subs.length ? `${k}<${t.subs.map((s) => ty(s, d + 1)).join(', ')}>` : k === 'decimal' ? `decimal(${t.prec},${t.scale})` : /char$/.test(k) ? `${k}(${t.len})` : k; };
  const st = ft.filter((f) => f.n === 3).map((f) => { const l = parseProto(f.value) ?? []; return { position: num(l, 1), index: num(l, 2), data: num(l, 3), lines: num(l, 5) }; });
  const root = types[0];
  return { format: 'ORC', compression: C[comp] ?? comp, version: ps.filter((f) => f.n === 4).map((f) => (Buffer.isBuffer(f.value) ? [...f.value].join('.') : String(f.value))).join('.'), lines: num(ft, 6), bands: st.length, columns: root?.kind === 12 ? root.subs.map((s, j) => ({ column: root.names[j], type: ty(s) })) : [{ column: '(root)', type: ty(0) }], metadata: ft.filter((f) => f.n === 5).map((f) => { const l = parseProto(f.value) ?? []; return `${l.find((x) => x.n === 1)?.value?.toString('utf8')} = ${cutText(l.find((x) => x.n === 2)?.value?.toString('utf8'), 1000)}`; }), statistics: ft.filter((f) => f.n === 7).length, band_details: cutList(st, 200), metadata_bytes: ml };
}

// ---------- FlatBuffers, Arrow ----------
export class Fb {
  b: Buffer; at: number; vt: number; vs: number;
  constructor(b: Buffer, at: number) { this.b = b; this.at = at; this.vt = at - b.readInt32LE(at); this.vs = b.readUInt16LE(this.vt); }
  static root(b: Buffer, o = 0) { return new Fb(b, o + b.readUInt32LE(o)); }
  f(i: number): number { const o = 4 + i * 2; if (o >= this.vs) return 0; const v = this.b.readUInt16LE(this.vt + o); return v ? this.at + v : 0; }
  i8(i: number, d = 0) { const p = this.f(i); return p ? this.b.readInt8(p) : d; }
  u8(i: number, d = 0) { const p = this.f(i); return p ? this.b[p] : d; }
  i16(i: number, d = 0) { const p = this.f(i); return p ? this.b.readInt16LE(p) : d; }
  i32(i: number, d = 0) { const p = this.f(i); return p ? this.b.readInt32LE(p) : d; }
  u32(i: number, d = 0) { const p = this.f(i); return p ? this.b.readUInt32LE(p) : d; }
  i64(i: number, d = 0) { const p = this.f(i); return p ? Number(this.b.readBigInt64LE(p)) : d; }
  str(i: number): string { const p = this.f(i); if (!p) return ''; const q = p + this.b.readUInt32LE(p), n = this.b.readUInt32LE(q); return this.b.toString('utf8', q + 4, q + 4 + n); }
  tab(i: number): Fb | null { const p = this.f(i); return p ? new Fb(this.b, p + this.b.readUInt32LE(p)) : null; }
  vec(i: number): { at: number; n: number } { const p = this.f(i); if (!p) return { at: 0, n: 0 }; const q = p + this.b.readUInt32LE(p); return { at: q + 4, n: this.b.readUInt32LE(q) }; }
  tabs(i: number): Fb[] { const v = this.vec(i); return Array.from({ length: Math.min(v.n, 1e6) }, (_, k) => { const p = v.at + k * 4; return new Fb(this.b, p + this.b.readUInt32LE(p)); }); }
  ints(i: number): number[] { const v = this.vec(i); return Array.from({ length: Math.min(v.n, 1e6) }, (_, k) => this.b.readInt32LE(v.at + k * 4)); }
  longs(i: number): number[] { const v = this.vec(i); return Array.from({ length: Math.min(v.n, 1e6) }, (_, k) => Number(this.b.readBigInt64LE(v.at + k * 8))); }
  /** A vector of strings. */
  vstrs(i: number): string[] { const v = this.vec(i); return Array.from({ length: Math.min(v.n, 1e6) }, (_, k) => { const p = v.at + k * 4, q = p + this.b.readUInt32LE(p), n = this.b.readUInt32LE(q); return this.b.toString('utf8', q + 4, q + 4 + n); }); }
}
const AT = ['', 'null', 'int', 'float', 'binary', 'utf8', 'bool', 'decimal', 'date', 'time', 'timestamp', 'interval', 'list', 'struct', 'union', 'fixed_size_binary', 'fixed_size_list', 'map', 'duration', 'large_binary', 'large_utf8', 'large_list', 'run_end_encoded', 'binary_view', 'utf8_view', 'list_view', 'large_list_view'];
export function arrow(b: Buffer, rows = 20): any {
  const fl = b.readInt32LE(b.length - 10), ft = Fb.root(b, b.length - 10 - fl), sc = ft.tab(1)!;
  const tname = (f: Fb): string => { const t = f.u8(2), x = f.tab(3); switch (AT[t]) { case 'int': return `${x?.u8(1) ? '' : 'u'}int${x?.i32(0)}`; case 'float': return ['float16', 'float32', 'float64'][x?.i16(0) ?? 0]; case 'timestamp': return `timestamp[${['s', 'ms', 'µs', 'ns'][x?.i16(0) ?? 0]}${x?.str(1) ? ', ' + x.str(1) : ''}]`; case 'list': case 'large_list': return `${AT[t]}<${f.tabs(5).map(tname).join('')}>`; case 'struct': return `struct<${f.tabs(5).map((c) => `${c.str(0)}: ${tname(c)}`).join(', ')}>`; case 'decimal': return `decimal(${x?.i32(0)}, ${x?.i32(1)})`; default: return AT[t] ?? `type ${t}`; } };
  const fields = sc.tabs(1), rb = ft.vec(3), batches = Array.from({ length: rb.n }, (_, i) => ({ off: Number(b.readBigInt64LE(rb.at + i * 24)), meta: b.readInt32LE(rb.at + i * 24 + 8) }));
  let total = 0;
  const table: any[] = [];
  batches.forEach((bt) => {
    const pre = b.readUInt32LE(bt.off) === 0xffffffff ? 8 : 4, m = Fb.root(b, bt.off + pre), r = m.tab(2)!, n = r.i64(0), body = bt.off + bt.meta;
    total += n;
    if (table.length >= rows) return;
    const bv = r.vec(2), codec = r.tab(3);
    let k = 0;
    const buf = (): Buffer => { const o = bv.at + k++ * 16, off = Number(b.readBigInt64LE(o)), len = Number(b.readBigInt64LE(o + 8)), d = b.subarray(body + off, body + off + len); if (!codec || len < 8) return d; const u = Number(d.readBigInt64LE(0)); if (u < 0) return d.subarray(8); return codec.i8(0) === 1 ? zstd(d.subarray(8)) : d.subarray(8); };
    const skip = (f: Fb): void => { const t = AT[f.u8(2)]; if (t === 'null') return; buf(); if (/(?:utf8.*|binary)$/.test(t) && !/fixed/.test(t)) { buf(); buf(); } else if (t === 'list' || t === 'map' || t === 'large_list') buf(); else if (!/struct|fixed_size_list/.test(t)) buf(); for (const c of f.tabs(5)) skip(c); };
    const base = table.length, want = Math.min(rows - base, n);
    for (const f of fields) {
      const t = AT[f.u8(2)], x = f.tab(3), nm = f.str(0);
      if (f.tab(4) || !/^(int|float|utf8|large_utf8|bool|timestamp|date)$/.test(t)) { if (f.tab(4)) { buf(); buf(); } else skip(f); for (let i = 0; i < want; i++) (table[base + i] ??= {})[nm] = `(${tname(f)})`; continue; }
      const nullBits = buf(), ok = (i: number) => !nullBits.length || ((nullBits[i >> 3] >> (i & 7)) & 1) === 1;
      if (t === 'utf8' || t === 'large_utf8') { const of = buf(), d = buf(), big = t === 'large_utf8', O = (i: number) => (big ? Number(of.readBigInt64LE(i * 8)) : of.readInt32LE(i * 4)); for (let i = 0; i < want; i++) (table[base + i] ??= {})[nm] = ok(i) ? cutText(d.toString('utf8', O(i), O(i + 1)), 1000) : null; continue; }
      const d = buf(), w = t === 'bool' ? 0 : t === 'int' ? (x!.i32(0) >> 3) : t === 'float' ? [2, 4, 8][x?.i16(0) ?? 0] : t === 'date' ? (x?.i16(0, 1) === 0 ? 4 : 8) : 8, sg = t !== 'int' || !!x!.u8(1);
      for (let i = 0; i < want; i++) { let v: any; if (!ok(i)) v = null; else if (t === 'bool') v = ((d[i >> 3] >> (i & 7)) & 1) === 1; else if (t === 'float') v = w === 8 ? d.readDoubleLE(i * 8) : w === 4 ? d.readFloatLE(i * 4) : d.readUInt16LE(i * 2); else if (w === 8) { const q = sg ? d.readBigInt64LE(i * 8) : d.readBigUInt64LE(i * 8); v = t === 'timestamp' ? iso(Number(q) / [0.001, 1, 1e3, 1e6][x?.i16(0) ?? 0]) : t === 'date' ? iso(Number(q)).slice(0, 10) : show(q); } else { const q = sg ? d.readIntLE(i * w, w) : d.readUIntLE(i * w, w); v = t === 'date' ? iso(q * 864e5).slice(0, 10) : q; } (table[base + i] ??= {})[nm] = v; }
    }
  });
  return { format: 'Arrow / Feather 2', rows: total, batches: batches.length, columns: fields.map((f) => ({ column: f.str(0), type: tname(f), nullable: f.u8(1) ? 'yes' : 'no', dictionary: f.tab(4) ? 'yes' : '' })), preview: table.slice(0, rows) };
}

// ---------- LevelDB ----------
const vint = (b: Buffer, p: number): [number, number] => { let v = 0, m = 1; for (let i = 0; i < 10; i++) { const c = b[p++]; if (c === undefined) throw new RangeError('end of data'); v += (c & 127) * m; if (c < 128) break; m *= 128; } return [v, p]; };
export const isLevelTable = (b: Buffer) => b.length > 48 && b.readBigUInt64LE(b.length - 8) === 0xdb4775248b80fb57n;
export function levelTable(b: Buffer, max = 200): any {
  const block = (off: number, size: number): Buffer => { const t = b[off + size], d = b.subarray(off, off + size); return t === 1 ? snappy(d) : t === 2 ? zstd(d) : t === 0 ? d : (() => { throw new Error(`compressed LevelDB block (type ${t})`); })(); };
  const entries = function* (d: Buffer): Generator<[Buffer, Buffer]> { const nr = d.readUInt32LE(d.length - 4), end = d.length - 4 - nr * 4; let p = 0, key = Buffer.alloc(0); while (p < end) { let sh, ns, vl; [sh, p] = vint(d, p); [ns, p] = vint(d, p); [vl, p] = vint(d, p); key = Buffer.concat([key.subarray(0, sh), d.subarray(p, p + ns)]); p += ns; yield [key, d.subarray(p, p + vl)]; p += vl; } };
  const f = b.length - 48; let p = f, io, is; [, p] = vint(b, p); [, p] = vint(b, p); [io, p] = vint(b, p); [is, p] = vint(b, p);
  const out: any[] = []; let n = 0, del = 0, blocks = 0;
  for (const [, h] of entries(block(io, is))) { const [o, q] = vint(h, 0), [s] = vint(h, q); blocks++; for (const [k, v] of entries(block(o, s))) { n++; const tag = k.length >= 8 ? k.readBigUInt64LE(k.length - 8) : 0n, live = (tag & 0xffn) === 1n; if (!live) del++; if (out.length < max) out.push({ key: show(Buffer.from(k.subarray(0, Math.max(0, k.length - 8)))), value: live ? show(Buffer.from(v)) : '(deleted)', sequence: Number(tag >> 8n) }); } }
  return { format: 'LevelDB (table)', blocks: blocks, entries: n, erased: del, preview: out };
}
export function levelLog(b: Buffer, max = 200): any {
  const recs: Buffer[] = []; let cur: Buffer[] = [], bad = 0;
  for (let blk = 0; blk < b.length; blk += 32768) { const end = Math.min(b.length, blk + 32768); for (let p = blk; p + 7 <= end;) { const n = b.readUInt16LE(p + 4), t = b[p + 6]; if (!t && !n) break; if (p + 7 + n > end || t > 4) { bad++; break; } const d = b.subarray(p + 7, p + 7 + n); if (t === 1) recs.push(d); else { if (t === 2) cur = []; cur.push(d); if (t === 4) { recs.push(Buffer.concat(cur)); cur = []; } } p += 7 + n; } }
  const out: any[] = []; let n = 0, edits = 0;
  for (const r of recs) {
    if (r.length >= 12) { const seq = Number(r.readBigUInt64LE(0)), c = r.readUInt32LE(8); let p = 12, ok = c > 0 && c < 1e7; const tmp: any[] = []; try { for (let i = 0; ok && i < c; i++) { const t = r[p++]; let l; if (t > 1) { ok = false; break; } [l, p] = vint(r, p); if (p + l > r.length) { ok = false; break; } const k = r.subarray(p, p + l); p += l; let v: Buffer | null = null; if (t === 1) { [l, p] = vint(r, p); v = r.subarray(p, p + l); p += l; } tmp.push({ key: show(Buffer.from(k)), value: v ? show(Buffer.from(v)) : '(deleted)', sequence: seq + i }); } ok &&= p === r.length; } catch { ok = false; } if (ok) { n += tmp.length; for (const x of tmp) if (out.length < max) out.push(x); continue; } }
    edits++;
  }
  return { format: edits && !n ? 'LevelDB (manifest)' : 'LevelDB (journal)', records: recs.length, entries: n, others: edits, damaged_blocks: bad, preview: out };
}

// ---------- ESE (JET Blue) ----------
export class Ese {
  b: Buffer; ps: number; big: boolean; rev: number; tables: { name: string; id: number; root: number; cols: { id: number; name: string; type: number; size: number }[]; indexes: string[]; long?: number }[] = [];
  constructor(b: Buffer) {
    if (b.readUInt32LE(4) !== 0x89abcdef) throw new Error('ESE database expected');
    this.b = b; this.ps = b.readUInt32LE(236) || 4096; this.rev = b.readUInt32LE(232); this.big = this.ps > 8192 && this.rev >= 0x11;
    const cat: any[] = [];
    for (const r of this.leaves(4, 100000)) { const d = this.def(r); if (d) cat.push(d); }
    const by = new Map<number, (typeof this.tables)[0]>();
    for (const d of cat) if (d.type === 1) { const t = { name: d.name, id: d.obj, root: d.col, cols: [], indexes: [] }; by.set(d.obj, t); this.tables.push(t); }
    for (const d of cat) { const t = by.get(d.obj); if (!t) continue; if (d.type === 2) t.cols.push({ id: d.id, name: d.name, type: d.col, size: d.space }); else if (d.type === 3) t.indexes.push(d.name); else if (d.type === 4) (t as any).long = d.col; }
  }
  page(n: number): { flags: number; next: number; tags: { d: Buffer; f: number }[] } {
    const o = (n + 1) * this.ps, b = this.b;
    if (o + this.ps > b.length) throw new Error(`page ${n} outside the file`);
    const flags = b.readUInt32LE(o + 36), cnt = b.readUInt16LE(o + 34) & 0xfff, h = this.big ? 80 : 40, tags: { d: Buffer; f: number }[] = [];
    for (let i = 0; i < cnt; i++) { const t = o + this.ps - 4 * (i + 1), sz = b.readUInt16LE(t), off = b.readUInt16LE(t + 2), size = sz & (this.big ? 0x7fff : 0x1fff), at = off & (this.big ? 0x7fff : 0x1fff); let f = off >> 13; const d = Buffer.from(b.subarray(o + h + at, o + h + at + size)); if (this.big && d.length >= 2) { f = d[1] >> 5; d[1] &= 0x1f; } tags.push({ d, f }); }
    return { flags, next: b.readUInt32LE(o + 20), tags };
  }
  *leaves(root: number, max = 1e6): Generator<Buffer> {
    let n = root, guard = 0;
    for (;;) { const p = this.page(n); if (p.flags & 2) break; const e = p.tags[1]; if (!e || guard++ > 20) return; n = this.entry(e).rest.readUInt32LE(0); }
    const seen = new Set<number>(); let k = 0;
    while (n && !seen.has(n)) { seen.add(n); const p = this.page(n); for (let i = 1; i < p.tags.length; i++) { const t = p.tags[i]; if (t.f & 2) continue; if (k++ >= max) return; yield this.entry(t).rest; } n = p.next; }
  }
  entry(t: { d: Buffer; f: number }): { rest: Buffer } { let p = 0; if (t.f & 4) p += 2; const n = t.d.readUInt16LE(p) & 0x1fff; return { rest: t.d.subarray(p + 2 + n) }; }
  /** Fixed and variable columns of a record. */
  split(r: Buffer): { fixed: Buffer; lastFixed: number; vars: Map<number, Buffer>; tagged: Buffer } {
    const lf = r[0], lv = r[1], vo = r.readUInt16LE(2), vars = new Map<number, Buffer>(), nv = lv > 127 ? lv - 127 : 0;
    let start = vo + nv * 2, prev = 0;
    for (let i = 0; i < nv; i++) { const e = r.readUInt16LE(vo + i * 2), end = e & 0x7fff; if (!(e & 0x8000)) vars.set(128 + i, r.subarray(start + prev, start + end)); prev = end; }
    return { fixed: r.subarray(4, vo), lastFixed: lf, vars, tagged: r.subarray(start + prev) };
  }
  def(r: Buffer): any { if (r.length < 8) return null; const s = this.split(r), f = s.fixed; if (f.length < 18) return null; return { obj: f.readUInt32LE(0), type: f.readUInt16LE(4), id: f.readUInt32LE(6), col: f.readUInt32LE(10), space: f.readUInt32LE(14), name: (s.vars.get(128) ?? Buffer.alloc(0)).toString('latin1') }; }
  static TYPES = ['nil', 'boolean', 'u8', 'i16', 'i32', 'currency', 'f32', 'f64', 'date', 'binary', 'text', 'long binary', 'long text', 'super', 'u32', 'i64', 'guid', 'u16'];
  static SIZE: Record<number, number> = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 4, 7: 8, 8: 8, 14: 4, 15: 8, 16: 16, 17: 2 };
  val(d: Buffer, t: number): any {
    if (!d.length) return null;
    switch (t) { case 1: return d[0] !== 0; case 2: return d[0]; case 3: return d.readInt16LE(0); case 4: return d.readInt32LE(0); case 5: case 15: return show(d.readBigInt64LE(0)); case 6: return d.readFloatLE(0); case 7: return d.readDoubleLE(0); case 8: { const v = d.readDoubleLE(0); return v > 1 && v < 110000 ? iso((v - 25569) * 864e5) : (() => { const t = d.readBigUInt64LE(0), ms = Number(t / 10000n) - 11644473600000; return ms > 0 && ms < 4e12 ? filetime(t) : v; })(); } case 14: return d.readUInt32LE(0); case 16: return new Bin(d).guid(0); case 17: return d.readUInt16LE(0); case 10: case 12: return d.length % 2 === 0 && d.length > 1 && d[1] === 0 ? d.toString('utf16le').replace(/(?<!\0)\0+$/, '') : d.toString('utf8').replace(/(?<!\0)\0+$/, ''); default: return show(d); }
  }
  /** Rows of a table; the columns named in `raw` are given as bytes, undecoded. */
  *rows(name: string, max = 100, raw: ReadonlySet<string> = new Set()): Generator<any> {
    const t = this.tables.find((x) => x.name === name); if (!t) throw new Error(`unknown ESE table: ${name}`);
    const fx = t.cols.filter((c) => c.id < 128).sort((a, c) => a.id - c.id);
    for (const r of this.leaves(t.root, max)) {
      const o: any = {}, s = this.split(r);
      let p = 0;
      const bm = s.fixed.subarray(s.fixed.length - ((s.lastFixed + 7) >> 3));
      for (const c of fx) { const z = c.type === 9 || c.type === 10 ? c.size : Ese.SIZE[c.type] ?? c.size; if (c.id > s.lastFixed) break; const nullBits = (bm[(c.id - 1) >> 3] >> ((c.id - 1) & 7)) & 1; if (!nullBits) o[c.name] = raw.has(c.name) ? Buffer.from(s.fixed.subarray(p, p + z)) : this.val(s.fixed.subarray(p, p + z), c.type); p += z; }
      for (const [id, d] of s.vars) { const c = t.cols.find((x) => x.id === id); if (c) o[c.name] = raw.has(c.name) ? Buffer.from(d) : this.val(d, c.type); }
      const g = s.tagged;
      if (g.length >= 4) { const mask = this.big ? 0x7fff : 0x3fff, first = g.readUInt16LE(2) & mask, n = first >> 2; for (let i = 0; i < n && i * 4 + 4 <= g.length; i++) { const id = g.readUInt16LE(i * 4), fo = g.readUInt16LE(i * 4 + 2), off = fo & mask, end = i + 1 < n ? g.readUInt16LE((i + 1) * 4 + 2) & mask : g.length, c = t.cols.find((x) => x.id === id); let d = g.subarray(off, end), fl = 0; if (this.big || fo & 0x4000) { fl = d[0]; d = d.subarray(1); } if (c) { const dec = (x: Buffer) => (raw.has(c.name) ? Buffer.from(x) : this.val(x, c.type)); o[c.name] = fl & 4 ? `(long value ${d.length >= 4 ? d.readUInt32BE(0) : '?'})` : fl & 2 ? dec(this.unpack(d)) : fl & 8 ? `(${plural(d.length, 'byte')}, multiple values)` : dec(d); } } }
      yield o;
    }
  }
  /** Value compression: 7-bit ASCII, 7-bit UTF-16, XPRESS. */
  unpack(d: Buffer): Buffer { const k = d[0] >> 3; if (k === 1 || k === 2) { const n = Math.floor(((d.length - 1) * 8 - ((d[0] & 7) ? 8 - ((d[0] & 7) + 1) : 0)) / 7), out = Buffer.alloc(n); for (let i = 0; i < n; i++) { const bit = i * 7, p = 1 + (bit >> 3), v = ((d[p] | ((d[p + 1] ?? 0) << 8)) >> (bit & 7)) & 0x7f; out[i] = v; } return k === 2 ? Buffer.from(out.toString('latin1'), 'utf16le') : out; } if (k === 3) { try { return xpressHuff(d.subarray(3), d.readUInt16LE(1)); } catch { return d; } } return d.subarray(1); }
  info(): any { return { format: 'ESE database (JET Blue)', revision: '0x' + this.rev.toString(16), page: this.ps, state: ({ 1: 'just created', 2: 'dirty shutdown', 3: 'clean shutdown', 4: 'being converted', 5: 'force detach' } as any)[this.b.readUInt32LE(52)] ?? this.b.readUInt32LE(52), tables: this.tables.map((t) => ({ table: t.name, columns: t.cols.length, index: t.indexes.length, list: t.cols.slice(0, 200).map((c) => `${c.name} ${Ese.TYPES[c.type] ?? c.type}`).join(', ') + (t.cols.length > 200 ? ` … (+${t.cols.length - 200} more)` : '') })) }; }
}

// ---------- HDF5 ----------
/** Objects of an HDF5 file (`max` at most); texts are cut at `long` characters. */
export function hdf5(b: Buffer, max = 2000, long = 4000): any {
  const r = new Bin(b), ver = b[8];
  let so: number, sl: number, root: number, base = 0;
  if (ver <= 1) { so = b[13]; sl = b[14]; const q = 24 + (ver ? 4 : 0); base = r.n64(q); root = r.n64(q + 4 * so + so); } else { so = b[9]; sl = b[10]; base = r.n64(12); root = r.n64(12 + 3 * so); }
  const U = (o: number, n: number) => (n === 8 ? r.n64(o) : n === 4 ? r.u32(o) : n === 2 ? r.u16(o) : b[o]), off = (o: number) => base + U(o, so), BAD = (v: number) => v > b.length || v < 0;
  const out: any[] = [];
  const dtype = (p: number): { t: string; size: number; cls: number; end: number; le: boolean; sg: boolean } => {
    const cls = b[p] & 15, bits = b[p + 1] | (b[p + 2] << 8) | (b[p + 3] << 16), size = r.u32(p + 4);
    switch (cls) {
      case 0: return { t: `${bits & 8 ? '' : 'u'}int${size * 8}`, size, cls, end: p + 12, le: !(bits & 1), sg: !!(bits & 8) };
      case 1: return { t: `float${size * 8}`, size, cls, end: p + 20, le: !(bits & 1), sg: true };
      case 3: return { t: `string[${size}]`, size, cls, end: p + 8, le: true, sg: false };
      case 6: return { t: `compound (${plural(bits & 0xffff, 'field')}, ${size} bytes)`, size, cls, end: p + 8, le: true, sg: false };
      case 8: return { t: `enumeration (${bits & 0xffff})`, size, cls, end: p + 8, le: true, sg: false };
      case 9: return { t: bits & 15 ? 'variable-length string' : 'variable-length sequence', size, cls, end: p + 8, le: true, sg: false };
      case 10: return { t: `array (${size} bytes)`, size, cls, end: p + 8, le: true, sg: false };
      default: return { t: ['', '', 'date', '', 'bitfield', 'opaque', '', 'reference'][cls] || `class ${cls}`, size, cls, end: p + 8, le: true, sg: false };
    }
  };
  const space = (p: number): number[] | null => { const v = b[p], nd = b[p + 1]; let q = p + (v === 1 ? 8 : 4); if (v === 2 && b[p + 3] === 2) return null; return Array.from({ length: nd }, () => { const n = U(q, sl); q += sl; return n; }); };
  const gheap = (p: number): string => { try { const n = r.u32(p), a = off(p + 4), idx = r.u32(p + 4 + so); if (BAD(a) || L(b, a, 4) !== 'GCOL') return ''; const end = a + U(a + 8, sl); for (let q = a + 8 + sl; q + 8 + sl <= end;) { const i = r.u16(q), z = U(q + 8, sl); if (i === idx) return b.toString('utf8', q + 8 + sl, q + 8 + sl + Math.min(z, n)); if (!i) break; q += 8 + sl + ((z + 7) & ~7); } } catch { /* unreadable heap */ } return ''; };
  const value = (p: number, t: ReturnType<typeof dtype>, n: number): any => { const one = (i: number): any => { const q = p + i * t.size; if (t.cls === 0) return t.size === 8 ? show(t.sg ? r.i64(q, t.le) : r.u64(q, t.le)) : t.size === 4 ? (t.sg ? (t.le ? b.readInt32LE(q) : b.readInt32BE(q)) : r.u32(q, t.le)) : t.size === 2 ? (t.sg ? r.i16(q, t.le) : r.u16(q, t.le)) : b[q]; if (t.cls === 1) return t.size === 8 ? (t.le ? b.readDoubleLE(q) : b.readDoubleBE(q)) : t.size === 4 ? Number((t.le ? b.readFloatLE(q) : b.readFloatBE(q)).toPrecision(7)) : r.u16(q); if (t.cls === 3) return cutText(b.toString('utf8', q, q + t.size).replace(/(?<!\0)\0+$/, ''), long); if (t.cls === 9) return cutText(gheap(q), long); return `${plural(t.size, 'byte')}`; }; return n === 1 ? one(0) : Array.from({ length: Math.min(n, 12) }, (_, i) => one(i)); };
  const attr = (p: number): [string, any] => { const v = b[p]; let q: number, nl: number, tl: number, dl: number; if (v === 1) { nl = r.u16(p + 2); tl = r.u16(p + 4); dl = r.u16(p + 6); q = p + 8; const pad = (n: number) => (n + 7) & ~7, nm = r.fixstr(q, nl); q += pad(nl); const t = dtype(q); q += pad(tl); const s = space(q); q += pad(dl); return [nm, value(q, t, s?.reduce((a, c) => a * c, 1) ?? 0)]; } nl = r.u16(p + 2); tl = r.u16(p + 4); dl = r.u16(p + 6); q = p + (v === 3 ? 9 : 8); const nm = r.fixstr(q, nl, 'utf8'); q += nl; const t = dtype(q); q += tl; const s = space(q); q += dl; return [nm, value(q, t, s?.reduce((a, c) => a * c, 1) ?? 0)]; };
  const messages = function* (at: number): Generator<[number, number, number]> {
    if (L(b, at, 4) === 'OHDR') { const fl = b[at + 5]; let p = at + 6 + (fl & 0x20 ? 16 : 0) + (fl & 0x10 ? 4 : 0); const z = U(p, 1 << (fl & 3)); p += 1 << (fl & 3); const segs: [number, number][] = [[p, p + z]]; for (let i = 0; i < segs.length && i < 200; i++) { let [q, e] = segs[i]; while (q + 4 <= e) { const t = b[q], n = r.u16(q + 1), h = 4 + (fl & 4 ? 2 : 0); if (t === 0x10) { const a = off(q + h), l = U(q + h + so, sl); if (!BAD(a)) segs.push([a + 4, a + l - 4]); } else if (t) yield [t, q + h, n]; q += h + n; } } return; }
    const n = r.u16(at + 2), hs = r.u32(at + 8), segs: [number, number][] = [[at + 16, at + 16 + hs]]; let k = 0;
    for (let i = 0; i < segs.length && i < 200; i++) { let [q, e] = segs[i]; while (q + 8 <= e && k < n + 64) { const t = r.u16(q), z = r.u16(q + 2); k++; if (t === 0x10) { const a = off(q + 8), l = U(q + 8 + so, sl); if (!BAD(a)) segs.push([a, a + l]); } else if (t) yield [t, q + 8, z]; q += 8 + z; } }
  };
  const FIL: Record<number, string> = { 1: 'deflate', 2: 'shuffle', 3: 'fletcher32', 4: 'szip', 5: 'nbit', 6: 'scaleoffset', 32001: 'blosc', 32004: 'lz4', 32015: 'zstd' };
  const seen = new Set<number>();
  const visit = (at: number, path: string, depth: number): void => {
    if (out.length >= max || depth > 40 || seen.has(at) || BAD(at)) return;
    seen.add(at);
    const o: any = { path: path || '/', kind: 'group' }, kids: [string, number][] = [], attrs: any = {};
    try {
      for (const [t, p] of messages(at)) {
        if (t === 1) { const s = space(p); o.shape = s ? s.join('×') || 'scalar' : 'empty'; }
        else if (t === 3) { o.kind = 'data'; const d = dtype(p); o.type = d.t; o._d = d; }
        else if (t === 8) { const v = b[p]; if (v === 3) { const c = b[p + 1]; o.storage = ['compact', 'contiguous', 'chunked', 'virtual'][c]; if (c === 1) { o.position = '0x' + off(p + 2).toString(16); o.bytes = U(p + 2 + so, sl); } else if (c === 2) { const nd = b[p + 2]; o.chunk = Array.from({ length: nd - 1 }, (_, i) => r.u32(p + 3 + so + i * 4)).join('×'); } } else if (v === 4) o.storage = ['compact', 'contiguous', 'chunked', 'virtual'][b[p + 1]]; }
        else if (t === 11) { const n = b[p + 1], v = b[p]; let q = p + (v === 1 ? 8 : 2); const l: string[] = []; for (let i = 0; i < n; i++) { const id = r.u16(q), nl = v === 1 || id >= 256 ? r.u16(q + 2) : 0, cv = r.u16(q + (v === 1 || id >= 256 ? 6 : 4)); l.push(FIL[id] ?? String(id)); q += (v === 1 || id >= 256 ? 8 : 6) + (v === 1 ? (nl + 7) & ~7 : nl) + cv * 4 + (v === 1 && cv & 1 ? 4 : 0); } o.filters = l.join(' + '); }
        else if (t === 12) { try { const [k, v] = attr(p); attrs[k] = v; } catch { /* unreadable attribute */ } }
        else if (t === 0x11) { // symbol table (B-tree and local heap)
          const bt = off(p), hp = off(p + so), data = off(hp + 8 + 2 * sl);
          const tree = (a: number, d: number): void => { if (BAD(a) || d > 10) return; if (L(b, a, 4) === 'TREE') { const n = r.u16(a + 6); let q = a + 8 + 2 * so + sl; for (let i = 0; i < n; i++) { tree(off(q), d + 1); q += so + sl; } } else if (L(b, a, 4) === 'SNOD') { const n = r.u16(a + 6); for (let i = 0; i < n; i++) { const q = a + 8 + i * (2 * so + 24); kids.push([r.cstr(data + U(q, so), 500, 'utf8'), off(q + so)]); } } };
          tree(bt, 0);
        } else if (t === 6) { const fl = b[p + 1]; let q = p + 2, lt = 0; if (fl & 8) lt = b[q++]; if (fl & 4) q += 8; if (fl & 16) q++; const w = 1 << (fl & 3), nl = U(q, w); q += w; const nm = b.toString('utf8', q, q + nl); q += nl; if (lt === 0) kids.push([nm, off(q)]); else out.push({ path: `${path}/${nm}`, kind: lt === 1 ? 'symbolic link' : 'external link' }); }
        else if (t === 2) { const fl = b[p + 1], q = p + 2 + (fl & 1 ? 8 : 0), fh = off(q); if (!BAD(fh) && L(b, fh, 4) === 'FRHP') o.note = 'links in dense storage (not listed)'; }
      }
    } catch { o.note = 'unreadable header'; }
    const d = o._d; delete o._d;
    if (d && o.position && /^\d+$/.test(String(o.shape)) && Number(o.shape) <= 12) { try { o.value = value(Number(o.position), d, Number(o.shape)); } catch { /* outside the file */ } }
    if (Object.keys(attrs).length) o.attributes = attrs;
    out.push(o);
    for (const [nm, a] of kids) visit(a, `${path}/${nm}`, depth + 1);
  };
  visit(base + root, '', 0);
  const ds = out.filter((x) => x.kind === 'data');
  return { format: `HDF5 (superblock ${ver})`, groups: out.filter((x) => x.kind === 'group').length, datasets: ds.length, objects: out.map((x) => ({ path: x.path, kind: x.kind, shape: x.shape, type: x.type, storage: x.storage, filters: x.filters, value: x.value, attributes: x.attributes, note: x.note })) };
}
export const dataInflate = { gunzip, inflate };
