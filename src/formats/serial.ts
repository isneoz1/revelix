// Serializations: plist (binary, XML, OpenStep), NSKeyedArchiver archives, protobuf, MessagePack, CBOR, BSON, bencode.
import { Cursor } from '../util/bin.ts';
import { parseXml, childrenOf, type XNode } from '../util/xml.ts';
import { plural } from '../util/cut.ts';

export class Uid { n: number; constructor(n: number) { this.n = n; } }
export function parsePlist(b: Buffer): any {
  if (b.toString('latin1', 0, 6) === 'bplist') return parseBplist(b);
  const t = b.toString('utf8').replace(/^\ufeff/, '');
  if (/^\s*</.test(t)) return plistXml(t);
  return openStep(t);
}
export function parseBplist(b: Buffer): any {
  const tr = b.length - 32, os = b[tr + 6], rs = b[tr + 7], n = Number(b.readBigUInt64BE(tr + 8)), top = Number(b.readBigUInt64BE(tr + 16)), to = Number(b.readBigUInt64BE(tr + 24));
  if (n > 10_000_000 || to > b.length) throw new Error('invalid binary plist');
  const uint = (p: number, k: number): number => { let v = 0; for (let i = 0; i < k; i++) v = v * 256 + b[p + i]; return v; };
  const memo = new Map<number, any>(), busy = new Set<number>();
  const obj = (i: number): any => {
    if (memo.has(i)) return memo.get(i);
    if (busy.has(i)) return `(cycle to ${i})`;
    busy.add(i);
    let p = uint(to + i * os, os);
    const m = b[p++], k = m >> 4;
    let c = m & 15;
    const cnt = () => { if (c === 15) { const z = 1 << (b[p++] & 15); c = uint(p, z); p += z; } return c; };
    let r: any;
    switch (k) {
      case 0: r = c === 8 ? false : c === 9 ? true : null; break;
      case 1: { const z = 1 << c; r = z === 8 ? Number(b.readBigInt64BE(p)) : z === 16 ? (b.readBigUInt64BE(p) << 64n) | b.readBigUInt64BE(p + 8) : uint(p, z); break; }
      case 2: r = c === 2 ? b.readFloatBE(p) : b.readDoubleBE(p); break;
      case 3: r = new Date(978307200000 + b.readDoubleBE(p) * 1000); break;
      case 4: { const z = cnt(); r = b.subarray(p, p + z); break; }
      case 5: { const z = cnt(); r = b.toString('latin1', p, p + z); break; }
      case 6: { const z = cnt(); r = Buffer.from(b.subarray(p, p + z * 2)).swap16().toString('utf16le'); break; }
      case 7: { const z = cnt(); r = b.toString('utf8', p, p + z); break; }
      case 8: r = new Uid(uint(p, c + 1)); break;
      case 10: case 11: case 12: { const z = cnt(); r = []; memo.set(i, r); for (let q = 0; q < z; q++) r.push(obj(uint(p + q * rs, rs))); break; }
      case 13: { const z = cnt(); r = {}; memo.set(i, r); for (let q = 0; q < z; q++) r[String(obj(uint(p + q * rs, rs)))] = obj(uint(p + (z + q) * rs, rs)); break; }
      default: r = null;
    }
    busy.delete(i); memo.set(i, r);
    return r;
  };
  return obj(top);
}
function plistXml(t: string): any {
  const root = parseXml(t), pl = childrenOf(root, 'plist')[0] ?? root;
  const conv = (n: XNode): any => { switch (n.name) { case 'dict': { const o: any = {}; let k = ''; for (const c of n.children) { if (c.name === 'key') k = c.text; else if (c.name !== '#text') o[k] = conv(c); } return o; } case 'array': return n.children.filter((c) => c.name !== '#text').map(conv); case 'string': return n.text; case 'integer': return Number(n.text); case 'real': return Number(n.text); case 'true': return true; case 'false': return false; case 'date': return new Date(n.text); case 'data': return Buffer.from(n.text.replace(/\s/g, ''), 'base64'); } return n.text; };
  const first = pl.children.find((c) => c.name !== '#text');
  return first ? conv(first) : null;
}
function openStep(t: string): any {
  let p = 0;
  const ws = () => { for (;;) { while (/\s/.test(t[p] ?? '')) p++; if (t.startsWith('//', p)) { while (p < t.length && t[p] !== '\n') p++; continue; } if (t.startsWith('/*', p)) { p = t.indexOf('*/', p) + 2; if (p < 2) p = t.length; continue; } break; } };
  const val = (): any => {
    ws();
    const c = t[p];
    if (c === '{') { p++; const o: any = {}; for (;;) { ws(); if (t[p] === '}' || p >= t.length) { p++; return o; } const k = val(); ws(); if (t[p] === '=') { p++; o[k] = val(); } else o[k] = k; ws(); if (t[p] === ';') p++; } }
    if (c === '(') { p++; const a: any[] = []; for (;;) { ws(); if (t[p] === ')' || p >= t.length) { p++; return a; } a.push(val()); ws(); if (t[p] === ',') p++; } }
    if (c === '<') { const e = t.indexOf('>', p); if (e < 0) throw new Error('plist: unterminated data'); const h = t.slice(p + 1, e).replace(/\s/g, ''); p = e + 1; return Buffer.from(h, 'hex'); }
    if (c === '"' || c === "'") { let s = ''; p++; while (p < t.length && t[p] !== c) { if (t[p] === '\\') { p++; const e = t[p++]; s += e === 'n' ? '\n' : e === 't' ? '\t' : e === 'U' ? String.fromCharCode(parseInt(t.slice(p, (p += 4)), 16)) : e; } else s += t[p++]; } p++; return s; }
    const m = /^[\w.\/$:+-]+/.exec(t.slice(p, p + 4096));
    if (!m) throw new Error('invalid OpenStep plist');
    p += m[0].length;
    return m[0];
  };
  return val();
}
/** Unfolds an NSKeyedArchiver archive. */
export function unarchive(p: any): any {
  if (!p || p.$archiver === undefined || !Array.isArray(p.$objects)) throw new Error('Not an NSKeyedArchiver archive');
  const objs = p.$objects, memo = new Map<number, any>(), busy = new Set<number>();
  const get = (u: any): any => {
    if (!(u instanceof Uid)) return Array.isArray(u) ? u.map(get) : u && typeof u === 'object' && !Buffer.isBuffer(u) && !(u instanceof Date) ? Object.fromEntries(Object.entries(u).map(([k, v]) => [k, get(v)])) : u;
    const i = u.n;
    if (i === 0) return null;
    if (memo.has(i)) return memo.get(i);
    if (busy.has(i)) return `(cycle ${i})`;
    busy.add(i);
    const o = objs[i];
    let r: any = o;
    if (o && typeof o === 'object' && !Buffer.isBuffer(o) && !Array.isArray(o) && !(o instanceof Date) && o.$class) {
      const cn = objs[o.$class.n]?.$classname ?? '?';
      if (/^NS(Mutable)?(Array|Set|OrderedSet)$/.test(cn)) r = (o['NS.objects'] ?? []).map(get);
      else if (/^NS(Mutable)?Dictionary$/.test(cn)) { r = {}; (o['NS.keys'] ?? []).forEach((k: any, q: number) => { const kk = get(k); r[typeof kk === 'string' ? kk : JSON.stringify(kk)] = get(o['NS.objects'][q]); }); }
      else if (/^NS(Mutable)?String$/.test(cn)) r = o['NS.string'] ?? get(o['NS.bytes']);
      else if (/^NS(Mutable)?Data$/.test(cn)) r = o['NS.data'];
      else if (cn === 'NSDate') r = new Date(978307200000 + o['NS.time'] * 1000);
      else if (cn === 'NSURL') r = `${o['NS.base'] ? get(o['NS.base']) ?? '' : ''}${get(o['NS.relative'])}`;
      else if (cn === 'NSUUID') r = Buffer.isBuffer(o['NS.uuidbytes']) ? o['NS.uuidbytes'].toString('hex') : o['NS.uuidbytes'];
      else { r = { $class: cn }; memo.set(i, r); for (const [k, v] of Object.entries(o)) if (k !== '$class') r[k] = get(v); }
    } else if (o === '$null') r = null;
    busy.delete(i); memo.set(i, r);
    return r;
  };
  const top = p.$top ?? {};
  const keys = Object.keys(top);
  return keys.length === 1 && keys[0] === 'root' ? get(top.root) : Object.fromEntries(keys.map((k) => [k, get(top[k])]));
}

// ---------- Schema-less Protobuf ----------
export interface PbField { n: number; wire: number; value: any; sub?: PbField[]; text?: string }
export function parseProto(b: Buffer, depth = 0): PbField[] | null {
  const out: PbField[] = [];
  let p = 0;
  const vi = (): bigint | null => { let r = 0n, s = 0n; for (let i = 0; i < 10; i++) { if (p >= b.length) return null; const x = b[p++]; r |= BigInt(x & 0x7f) << s; if (x < 0x80) return r; s += 7n; } return null; };
  while (p < b.length) {
    const k = vi();
    if (k === null) return null;
    const n = Number(k >> 3n), w = Number(k & 7n);
    if (n === 0 || n > 536870911) return null;
    if (w === 0) { const v = vi(); if (v === null) return null; out.push({ n, wire: 0, value: v }); }
    else if (w === 1) { if (p + 8 > b.length) return null; out.push({ n, wire: 1, value: b.readBigUInt64LE(p), text: String(b.readDoubleLE(p)) }); p += 8; }
    else if (w === 5) { if (p + 4 > b.length) return null; out.push({ n, wire: 5, value: b.readUInt32LE(p), text: String(b.readFloatLE(p)) }); p += 4; }
    else if (w === 2) { const l = vi(); if (l === null || p + Number(l) > b.length) return null; const d = b.subarray(p, p + Number(l)); p += Number(l); const f: PbField = { n, wire: 2, value: d }; const t = d.toString('utf8'), printable = d.length > 0 && !t.includes('\ufffd') && /^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]*$/.test(t); const sub = depth < 24 && d.length > 1 ? parseProto(d, depth + 1) : null; if (sub && sub.length && !(printable && d.length > 3 && sub.some((x) => x.n > 1000))) { if (!printable || sub.every((x) => x.n < 100)) f.sub = printable && /^[\w .,:/@+-]{4,}$/.test(t) ? undefined : sub; } if (printable) f.text = t; out.push(f); }
    else return null;
  }
  return out;
}
export function protoText(l: PbField[], d = 0): string { const I = '  '.repeat(d); return l.map((f) => { if (f.wire === 0) { const v = f.value as bigint, z = (v >> 1n) ^ -(v & 1n); return `${I}${f.n}: ${v}${v > 0x7fffffffffffffffn ? ` (signed ${BigInt.asIntN(64, v)})` : v > 1n && v & 1n ? ` (zigzag ${z})` : ''}`; } if (f.wire === 1) return `${I}${f.n}: fixed64 ${f.value} (double ${f.text})`; if (f.wire === 5) return `${I}${f.n}: fixed32 ${f.value} (float ${f.text})`; if (f.sub) return `${I}${f.n} {${f.text !== undefined ? ` // or text ${JSON.stringify(f.text.slice(0, 60))}` : ''}\n${protoText(f.sub, d + 1)}\n${I}}`; return `${I}${f.n}: ${f.text !== undefined ? JSON.stringify(f.text.length > 2000 ? f.text.slice(0, 2000) + '…' : f.text) : `bytes(${f.value.length}) ${f.value.subarray(0, 64).toString('hex')}${f.value.length > 64 ? '…' : ''}`}`; }).join('\n'); }

// ---------- MessagePack, CBOR, BSON, bencode ----------
const num = (v: bigint) => (v >= -9007199254740991n && v <= 9007199254740991n ? Number(v) : v);
export function parseMsgpack(b: Buffer): any {
  const c = new Cursor(b, false);
  const map = (n: number, d: number) => { const o: any = {}; for (let i = 0; i < n; i++) { const k = val(d + 1); o[typeof k === 'string' ? k : JSON.stringify(k)] = val(d + 1); } return o; }, arr = (n: number, d: number) => { const a: any[] = []; for (let i = 0; i < n; i++) a.push(val(d + 1)); return a; }, ext = (n: number) => { const t = c.ri8(), x = c.rbytes(n); return t === -1 ? new Date(n === 4 ? x.readUInt32BE(0) * 1000 : n === 8 ? Number(x.readBigUInt64BE(0) & 0x3ffffffffn) * 1000 : Number(x.readBigInt64BE(4)) * 1000) : { $ext: t, data: x }; };
  const val = (d = 0): any => {
    if (d > 200) throw new Error('excessive nesting');
    const t = c.ru8();
    if (t < 0x80) return t; if (t >= 0xe0) return t - 256; if (t < 0x90) return map(t & 15, d); if (t < 0xa0) return arr(t & 15, d); if (t < 0xc0) return c.rbytes(t & 31).toString('utf8');
    switch (t) { case 0xc0: return null; case 0xc2: return false; case 0xc3: return true; case 0xc4: return c.rbytes(c.ru8()); case 0xc5: return c.rbytes(c.ru16()); case 0xc6: return c.rbytes(c.ru32()); case 0xc7: return ext(c.ru8()); case 0xc8: return ext(c.ru16()); case 0xc9: return ext(c.ru32()); case 0xca: { const v = c.f32(c.pos); c.pos += 4; return v; } case 0xcb: return c.rf64(); case 0xcc: return c.ru8(); case 0xcd: return c.ru16(); case 0xce: return c.ru32(); case 0xcf: return num(c.ru64()); case 0xd0: return c.ri8(); case 0xd1: return c.ri16(); case 0xd2: return c.ri32(); case 0xd3: { const v = c.i64(c.pos); c.pos += 8; return num(v); } case 0xd4: return ext(1); case 0xd5: return ext(2); case 0xd6: return ext(4); case 0xd7: return ext(8); case 0xd8: return ext(16); case 0xd9: return c.rbytes(c.ru8()).toString('utf8'); case 0xda: return c.rbytes(c.ru16()).toString('utf8'); case 0xdb: return c.rbytes(c.ru32()).toString('utf8'); case 0xdc: return arr(c.ru16(), d); case 0xdd: return arr(c.ru32(), d); case 0xde: return map(c.ru16(), d); case 0xdf: return map(c.ru32(), d); }
    throw new Error(`MessagePack: byte 0x${t.toString(16)}`);
  };
  const out: any[] = [];
  while (!c.eof && out.length < 10000) out.push(val());
  return out.length === 1 ? out[0] : out;
}
export function parseCbor(b: Buffer): any {
  const c = new Cursor(b, false);
  const val = (d = 0): any => {
    if (d > 200) throw new Error('excessive nesting');
    const t = c.ru8(), m = t >> 5, a = t & 31;
    if (t === 0xff) return val;
    const len = (): any => (a < 24 ? a : a === 24 ? c.ru8() : a === 25 ? c.ru16() : a === 26 ? c.ru32() : a === 27 ? num(c.ru64()) : a === 31 ? -1 : (() => { throw new Error('invalid CBOR'); })());
    switch (m) {
      case 0: return len(); case 1: { const v = len(); return typeof v === 'bigint' ? -1n - v : -1 - v; }
      case 2: case 3: { const n = len(); let x: Buffer; if (n === -1) { const parts: Buffer[] = []; for (;;) { const q = val(d + 1); if (q === val) break; parts.push(Buffer.isBuffer(q) ? q : Buffer.from(q)); } x = Buffer.concat(parts); } else x = c.rbytes(n); return m === 2 ? x : x.toString('utf8'); }
      case 4: { const n = len(), o: any[] = []; for (let i = 0; n === -1 || i < n; i++) { const q = val(d + 1); if (q === val) break; o.push(q); } return o; }
      case 5: { const n = len(), o: any = {}; for (let i = 0; n === -1 || i < n; i++) { const k = val(d + 1); if (k === val) break; o[typeof k === 'object' ? JSON.stringify(k) : String(k)] = val(d + 1); } return o; }
      case 6: { const g = len(), v = val(d + 1); if (g === 0) return new Date(v); if (g === 1) return new Date(Number(v) * 1000); if ((g === 2 || g === 3) && Buffer.isBuffer(v)) { const n = BigInt('0x' + (v.toString('hex') || '0')); return g === 2 ? n : -1n - n; } return { $label: g, value: v }; }
      default: if (a === 20) return false; if (a === 21) return true; if (a === 22) return null; if (a === 23) return undefined; if (a === 24) return { $simple: c.ru8() }; if (a === 25) { const h = c.ru16(), s = h & 0x8000 ? -1 : 1, e = (h >> 10) & 31, f = h & 1023; return e === 0 ? s * 2 ** -14 * (f / 1024) : e === 31 ? (f ? NaN : s * Infinity) : s * 2 ** (e - 15) * (1 + f / 1024); } if (a === 26) { const v = c.f32(c.pos); c.pos += 4; return v; } if (a === 27) return c.rf64(); return { $simple: a };
    }
  };
  const out: any[] = [];
  while (!c.eof && out.length < 10000) out.push(val());
  return out.length === 1 ? out[0] : out;
}
export function parseBson(b: Buffer): any {
  const doc = (o: number, isArr = false): [any, number] => {
    const end = o + b.readInt32LE(o), r: any = isArr ? [] : {};
    let p = o + 4;
    while (p < end - 1) {
      const t = b[p++], z = b.indexOf(0, p), k = b.toString('utf8', p, z);
      p = z + 1;
      let v: any;
      switch (t) { case 1: v = b.readDoubleLE(p); p += 8; break; case 2: case 13: case 14: { const n = b.readInt32LE(p); v = b.toString('utf8', p + 4, p + 3 + n); p += 4 + n; break; } case 3: [v, p] = doc(p); break; case 4: [v, p] = doc(p, true); break; case 5: { const n = b.readInt32LE(p); v = b.subarray(p + 5, p + 5 + n); p += 5 + n; break; } case 6: case 10: v = null; break; case 7: v = `ObjectId(${b.toString('hex', p, p + 12)})`; p += 12; break; case 8: v = b[p++] === 1; break; case 9: v = new Date(Number(b.readBigInt64LE(p))); p += 8; break; case 11: { const e = b.indexOf(0, p), f = b.indexOf(0, e + 1); v = `/${b.toString('utf8', p, e)}/${b.toString('utf8', e + 1, f)}`; p = f + 1; break; } case 16: v = b.readInt32LE(p); p += 4; break; case 17: case 18: v = num(b.readBigInt64LE(p)); p += 8; break; case 19: v = `Decimal128(${b.toString('hex', p, p + 16)})`; p += 16; break; case 0xff: v = '(MinKey)'; break; case 0x7f: v = '(MaxKey)'; break; default: throw new Error(`BSON: type ${t}`); }
      if (isArr) r.push(v); else r[k] = v;
    }
    return [r, end];
  };
  const out: any[] = [];
  let p = 0;
  while (p + 5 <= b.length) { const [v, e] = doc(p); out.push(v); if (e <= p) break; p = e; }
  return out.length === 1 ? out[0] : out;
}
export function parseBencode(b: Buffer): any {
  let p = 0;
  const val = (d = 0): any => {
    if (d > 200) throw new Error('excessive nesting');
    const c = b[p];
    if (c === 0x69) { const e = b.indexOf(0x65, p); if (e < 0) throw new Error('bencode: unterminated integer'); const v = b.toString('latin1', p + 1, e); p = e + 1; return Number(v); }
    if (c === 0x6c) { p++; const a: any[] = []; while (b[p] !== 0x65 && p < b.length) a.push(val(d + 1)); p++; return a; }
    if (c === 0x64) { p++; const o: any = {}; while (b[p] !== 0x65 && p < b.length) { const k = val(d + 1); o[Buffer.isBuffer(k) ? k.toString('latin1') : String(k)] = val(d + 1); } p++; return o; }
    const e = b.indexOf(0x3a, p), n = Number(b.toString('latin1', p, e));
    if (e < 0 || !Number.isInteger(n) || n < 0) throw new Error('invalid bencode');
    const s = b.subarray(e + 1, e + 1 + n);
    p = e + 1 + n;
    const t = s.toString('utf8');
    return t.includes('\ufffd') ? s : t;
  };
  return val();
}
/** Readable object: buffers in hexadecimal, dates in ISO. */
export function plain(v: any, d = 0): any {
  if (d > 40) return '…';
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) { const b = Buffer.from(v); if (b.toString('latin1', 0, 6) === 'bplist' && b.length > 40) { try { return { $bplist: plain(parseBplist(b), d + 1) }; } catch { /* data */ } } return b.length <= 96 ? `<${b.toString('hex')}>` : `<${plural(b.length, 'byte')} ${b.toString('hex', 0, 48)}…>`; }
  if (v instanceof Date) return Number.isNaN(+v) ? '(invalid date)' : v.toISOString();
  if (v instanceof Uid) return `UID(${v.n})`;
  if (typeof v === 'bigint') return v.toString();
  if (Array.isArray(v)) return v.map((x) => plain(x, d + 1));
  if (v instanceof Map) return Object.fromEntries([...v].map(([k, x]) => [String(k), plain(x, d + 1)]));
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x, d + 1)]));
  return v;
}
