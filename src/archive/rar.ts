// Archives RAR 4 et RAR 5 : lecture, décompression (LZ, PPMd, filtres usuels), chiffrement AES, archives solides.
import { createDecipheriv, createHash, pbkdf2Sync } from 'node:crypto';
import { CodecError } from './codecs.ts';
import { Huff, BitsMsb } from './lz.ts';
import { Ppmd7, RangeRar } from './ppmd.ts';
import type { Archive, Entry } from './archive.ts';

const MAX = 2 ** 31 - 1;
// ---------- Fenêtre glissante commune ----------
class Out {
  buf: Buffer; n = 0; readonly limit: number;
  constructor(size: number) { this.buf = Buffer.allocUnsafe(Math.min(size, 1 << 26)); this.limit = size; }
  #grow(k: number) { if (this.n + k <= this.buf.length) return; const x = Buffer.allocUnsafe(Math.max(this.buf.length * 2, this.n + k)); this.buf.copy(x, 0, 0, this.n); this.buf = x; }
  put(c: number) { if (this.n >= this.buf.length) this.#grow(1); this.buf[this.n++] = c; }
  copy(len: number, dist: number) { this.#grow(len); const b = this.buf; let n = this.n, s = n - dist; if (dist > n || dist <= 0) { for (let i = 0; i < len; i++, s++) b[n++] = s >= 0 && s < n ? b[s] : 0; } else for (let i = 0; i < len; i++) b[n++] = b[s++]; this.n = n; }
}
interface Filter { type: number; start: number; len: number; ch: number; regs?: number[] }
function e8(d: Buffer, off: number, e9: boolean): void { for (let i = 0; i + 4 < d.length;) { const c = d[i++]; if (c === 0xe8 || (e9 && c === 0xe9)) { const o = (i + off) % 0x1000000, a = d.readInt32LE(i); if (a < 0) { if (a + o >= 0) d.writeInt32LE((a + 0x1000000) | 0, i); } else if (a < 0x1000000) d.writeInt32LE((a - o) | 0, i); i += 4; } } }
function deltaF(s: Buffer, ch: number): Buffer { const d = Buffer.alloc(s.length); let q = 0; for (let c = 0; c < ch; c++) { let p = 0; for (let i = c; i < s.length; i += ch) d[i] = p = (p - s[q++]) & 255; } return d; }

// ---------- RAR 5 ----------
class Rar5 {
  #old = [0, 0, 0, 0]; #last = 0; #ld!: Huff; #dd!: Huff; #ldd!: Huff; #rd!: Huff; readonly out: Out; #filters: Filter[] = []; #ready = false;
  constructor(size: number) { this.out = new Out(size); }
  /** Décompresse un fichier ; en mode solide, la fenêtre est celle des fichiers précédents. */
  file(b: Uint8Array, start: number, end: number, size: number, solid: boolean): Buffer {
    if (!solid) { this.#old = [0, 0, 0, 0]; this.#last = 0; this.out.n = 0; this.#ready = false; }
    this.#filters = [];
    const base = this.out.n, o = this.out, stop = base + size, bs = new BitsMsb(b, start, end);
    let blockEnd = 0, lastBlock = false;
    const header = () => {
      bs.pos = (bs.pos + 7) & ~7;
      const fl = bs.get(8), bc = ((fl >> 3) & 3) + 1, ck = bs.get(8);
      if (bc === 4) throw new CodecError('RAR5 : en-tête de bloc');
      let sz = 0;
      for (let i = 0; i < bc; i++) sz += bs.get(8) * 2 ** (8 * i);
      if (((0x5a ^ fl ^ sz ^ (sz >> 8) ^ (sz >> 16)) & 255) !== ck) throw new CodecError('RAR5 : somme de bloc');
      blockEnd = bs.pos + (sz - 1) * 8 + (fl & 7) + 1;
      lastBlock = !!(fl & 0x40);
      if (fl & 0x80) this.#tables(bs); else if (!this.#ready) throw new CodecError('RAR5 : tables absentes');
    };
    const slot = (s: number): number => { if (s < 8) return 2 + s; const k = (s >> 2) - 1; return 2 + ((4 | (s & 3)) << k) + bs.get(k); };
    if (size > 0) header();
    while (o.n < stop) {
      while (bs.pos >= blockEnd) { if (lastBlock) { if (o.n < stop) throw new CodecError('RAR5 : données tronquées'); break; } header(); }
      const s = bs.sym(this.#ld);
      if (s < 256) { o.put(s); continue; }
      if (s >= 262) {
        let len = slot(s - 262), d = 1;
        const ds = bs.sym(this.#dd);
        if (ds < 4) d += ds;
        else { const k = (ds >> 1) - 1; d += (2 | (ds & 1)) * 2 ** k; if (k >= 4) { if (k > 4) d += bs.get(k - 4) * 16; d += bs.sym(this.#ldd); } else d += bs.get(k); }
        if (d > 0x100) { len++; if (d > 0x2000) { len++; if (d > 0x40000) len++; } }
        this.#old = [d, this.#old[0], this.#old[1], this.#old[2]];
        this.#last = len;
        o.copy(len, d);
      } else if (s === 256) {
        const num = () => { const k = bs.get(2) + 1; let v = 0; for (let i = 0; i < k; i++) v += bs.get(8) * 2 ** (8 * i); return v; };
        const st = num(), len = num(), type = bs.get(3), ch = type === 0 ? bs.get(5) + 1 : 0;
        this.#filters.push({ type, start: o.n + st, len: len > 0x400000 ? 0 : len, ch });
      } else if (s === 257) { if (this.#last) o.copy(this.#last, this.#old[0]); }
      else { const i = s - 258, d = this.#old[i]; this.#old.splice(i, 1); this.#old.unshift(d); const len = slot(bs.sym(this.#rd)); this.#last = len; o.copy(len, d); }
    }
    // La fenêtre garde les octets bruts ; les filtres s'appliquent à la sortie
    const res = Buffer.from(o.buf.subarray(base, stop));
    for (const f of this.#filters) {
      const a = f.start - base;
      if (a < 0 || !f.len || a + f.len > res.length) continue;
      const d = res.subarray(a, a + f.len);
      if (f.type === 0) deltaF(Buffer.from(d), f.ch).copy(d);
      else if (f.type === 1 || f.type === 2) e8(d, a, f.type === 2);
      else if (f.type === 3) for (let i = 0; i + 3 < d.length; i += 4) if (d[i + 3] === 0xeb) { const v = (d[i] | (d[i + 1] << 8) | (d[i + 2] << 16)) - Math.floor((a + i) / 4); d[i] = v; d[i + 1] = v >> 8; d[i + 2] = v >> 16; }
    }
    return res;
  }
  #tables(bs: BitsMsb) {
    const bl = new Uint8Array(20), t = new Uint8Array(430);
    for (let i = 0; i < 20; i++) { const l = bs.get(4); if (l === 15) { let z = bs.get(4); if (!z) bl[i] = 15; else { z += 2; while (z-- > 0 && i < 20) bl[i++] = 0; i--; } } else bl[i] = l; }
    const bd = new Huff(bl);
    for (let i = 0; i < 430;) { const n = bs.sym(bd); if (n < 16) t[i++] = n; else if (n < 18) { let k = n === 16 ? bs.get(3) + 3 : bs.get(7) + 11; if (!i) throw new CodecError('RAR5 : table'); while (k-- > 0 && i < 430) { t[i] = t[i - 1]; i++; } } else { let k = n === 18 ? bs.get(3) + 3 : bs.get(7) + 11; while (k-- > 0 && i < 430) t[i++] = 0; } }
    this.#ld = new Huff(t.subarray(0, 306), 306, 11); this.#dd = new Huff(t.subarray(306, 370)); this.#ldd = new Huff(t.subarray(370, 386)); this.#rd = new Huff(t.subarray(386, 430));
    this.#ready = true;
  }
}
// ---------- RAR 3 (méthode 29) ----------
const LD = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224], LB = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5], SDD = [0, 4, 8, 16, 32, 64, 128, 192], SDB = [2, 2, 3, 4, 5, 6, 6, 6], DDEC: number[] = [], DBIT: number[] = [];
{ let d = 0; [4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12].forEach((n, bits) => { for (let i = 0; i < n; i++) { DDEC.push(d); DBIT.push(bits); d += 2 ** bits; } }); }
const CRC = Uint32Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc32 = (b: Uint8Array) => { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
// Programmes de filtrage usuels, reconnus par leur taille et leur somme de contrôle
const STD: Record<string, number> = { '53:ad576887': 1, '57:3cd7e57e': 2, '120:3769893f': 3, '29:0e06077d': 4, '149:1c2c5dc8': 5, '216:bc85e701': 6 };
class Rar3 {
  readonly out: Out; #old = [0, 0, 0, 0]; #last = 0; #ld!: Huff; #dd!: Huff; #ldd!: Huff; #rd!: Huff; #oldT = new Uint8Array(404); #prevLow = 0; #lowRep = 0; #ppm: Ppmd7 | null = null; #rc: RangeRar | null = null; #esc = 2; #isPpm = false; #tables = false; #progs: { type: number; count: number; len: number }[] = []; #lastFilter = 0; #filters: Filter[] = []; unknown = 0;
  constructor(size: number) { this.out = new Out(size); }
  file(b: Uint8Array, start: number, end: number, size: number, solid: boolean): Buffer {
    const bs = new BitsMsb(b, start, end), o = this.out;
    if (!solid) { this.#old = [0, 0, 0, 0]; this.#last = 0; o.n = 0; this.#oldT.fill(0); this.#tables = false; this.#isPpm = false; this.#progs = []; this.#lastFilter = 0; this.#esc = 2; }
    this.#filters = [];
    const base = o.n, stop = base + size, rd = () => bs.get(8);
    if (size && (!solid || !this.#tables)) this.#readTables(bs, rd);
    while (o.n < stop) {
      if (bs.over) throw new CodecError('RAR : données tronquées');
      if (this.#isPpm) {
        const c = this.#ppm!.symbol(this.#rc!);
        if (c < 0) throw new CodecError('RAR : PPMd invalide');
        if (c !== this.#esc) { o.put(c); continue; }
        const n = this.#sym();
        if (n === 0) { this.#readTables(bs, rd); continue; }
        if (n === 2) break;
        if (n === 3) { const fb = this.#sym(); let len = (fb & 7) + 1; if (len === 7) len = this.#sym() + 7; else if (len === 8) len = this.#sym() * 256 + this.#sym(); const code = Buffer.alloc(len); for (let i = 0; i < len; i++) code[i] = this.#sym(); this.#vm(fb, code); continue; }
        if (n === 4) { const d = this.#sym() * 65536 + this.#sym() * 256 + this.#sym(), len = this.#sym(); o.copy(len + 32, d + 2); continue; }
        if (n === 5) { o.copy(this.#sym() + 4, 1); continue; }
        o.put(c);
        continue;
      }
      const s = bs.sym(this.#ld);
      if (s < 256) { o.put(s); continue; }
      if (s >= 271) {
        let len = LD[s - 271] + 3 + bs.get(LB[s - 271]);
        const dn = bs.sym(this.#dd), k = DBIT[dn];
        let d = DDEC[dn] + 1;
        if (k > 0) {
          if (dn > 9) {
            if (k > 4) d += bs.get(k - 4) * 16;
            if (this.#lowRep > 0) { this.#lowRep--; d += this.#prevLow; }
            else { const l = bs.sym(this.#ldd); if (l === 16) { this.#lowRep = 15; d += this.#prevLow; } else { d += l; this.#prevLow = l; } }
          } else d += bs.get(k);
        }
        if (d >= 0x2000) { len++; if (d >= 0x40000) len++; }
        this.#old = [d, this.#old[0], this.#old[1], this.#old[2]];
        this.#last = len;
        o.copy(len, d);
      } else if (s === 256) {
        if (bs.get(1)) { this.#readTables(bs, rd); continue; }
        const nt = bs.get(1);
        this.#tables = !nt;
        break;
      } else if (s === 257) { const fb = rd(); let len = (fb & 7) + 1; if (len === 7) len = rd() + 7; else if (len === 8) len = rd() * 256 + rd(); const code = Buffer.alloc(len); for (let i = 0; i < len; i++) code[i] = rd(); this.#vm(fb, code); }
      else if (s === 258) { if (this.#last) o.copy(this.#last, this.#old[0]); }
      else if (s < 263) { const i = s - 259, d = this.#old[i]; this.#old.splice(i, 1); this.#old.unshift(d); const ln = bs.sym(this.#rd), len = LD[ln] + 2 + bs.get(LB[ln]); this.#last = len; o.copy(len, d); }
      else { const i = s - 263, d = SDD[i] + 1 + bs.get(SDB[i]); this.#old = [d, this.#old[0], this.#old[1], this.#old[2]]; this.#last = 2; o.copy(2, d); }
    }
    if (o.n < stop) throw new CodecError('RAR : données tronquées');
    o.n = Math.max(o.n, stop);
    const res = Buffer.from(o.buf.subarray(base, stop));
    for (const f of this.#filters) {
      const a = f.start - base;
      if (a < 0 || !f.len || a + f.len > res.length) continue;
      const d = res.subarray(a, a + f.len);
      switch (f.type) {
        case 1: case 2: e8(d, a, f.type === 2); break;
        case 4: deltaF(Buffer.from(d), f.ch || 1).copy(d); break;
        case 5: rgb(Buffer.from(d), f.ch - 3, f.regs?.[1] ?? 0).copy(d); break;
        case 6: audio(Buffer.from(d), f.ch || 1).copy(d); break;
        case 3: itanium(d, a); break;
        default: this.unknown++;
      }
    }
    return res;
  }
  #sym(): number { const c = this.#ppm!.symbol(this.#rc!); if (c < 0) throw new CodecError('RAR : PPMd invalide'); return c; }
  #readTables(bs: BitsMsb, rd: () => number) {
    bs.pos = (bs.pos + 7) & ~7;
    if (bs.peek16() & 0x8000) {
      const fl = rd(), reset = !!(fl & 0x20), mb = reset ? rd() : 0;
      if (fl & 0x40) this.#esc = rd();
      if (!reset && !this.#ppm) throw new CodecError('RAR : modèle PPMd absent');
      if (reset) { let ord = (fl & 0x1f) + 1; if (ord > 16) ord = 16 + (ord - 16) * 3; if (ord === 1) throw new CodecError('RAR : ordre PPMd'); this.#ppm = new Ppmd7((mb + 1) << 20); this.#rc = new RangeRar(rd); this.#ppm.init(ord); } else this.#rc = new RangeRar(rd);
      this.#isPpm = true;
      return;
    }
    this.#isPpm = false;
    this.#prevLow = 0; this.#lowRep = 0;
    bs.get(1);
    if (!bs.get(1)) this.#oldT.fill(0);
    const bl = new Uint8Array(20), t = this.#oldT;
    for (let i = 0; i < 20; i++) { const l = bs.get(4); if (l === 15) { let z = bs.get(4); if (!z) bl[i] = 15; else { z += 2; while (z-- > 0 && i < 20) bl[i++] = 0; i--; } } else bl[i] = l; }
    const bd = new Huff(bl);
    for (let i = 0; i < 404;) { const n = bs.sym(bd); if (n < 16) { t[i] = (n + t[i]) & 15; i++; } else if (n < 18) { let k = n === 16 ? bs.get(3) + 3 : bs.get(7) + 11; if (!i) throw new CodecError('RAR : table'); while (k-- > 0 && i < 404) { t[i] = t[i - 1]; i++; } } else { let k = n === 18 ? bs.get(3) + 3 : bs.get(7) + 11; while (k-- > 0 && i < 404) t[i++] = 0; } }
    this.#ld = new Huff(t.subarray(0, 299), 299, 11); this.#dd = new Huff(t.subarray(299, 359)); this.#ldd = new Huff(t.subarray(359, 376)); this.#rd = new Huff(t.subarray(376, 404));
    this.#tables = true;
  }
  /** Appel d'un programme de filtrage : seuls les six programmes usuels de RAR existent en pratique. */
  #vm(fb: number, code: Buffer) {
    const bs = new BitsMsb(code), num = (): number => { const k = bs.get(2); if (k === 0) return bs.get(4); if (k === 1) { const v = bs.get(8); if (v >= 16) return v; return (0xffffff00 | (v << 4) | bs.get(4)) >>> 0; } if (k === 2) return bs.get(16); return bs.get(16) * 65536 + bs.get(16); };
    let pos: number;
    if (fb & 0x80) { pos = num(); if (pos === 0) this.#progs = []; else pos--; } else pos = this.#lastFilter;
    if (pos > this.#progs.length) throw new CodecError('RAR : filtre');
    this.#lastFilter = pos;
    const fresh = pos === this.#progs.length;
    if (fresh) this.#progs.push({ type: 0, count: 0, len: 0 }); else this.#progs[pos].count++;
    const pr = this.#progs[pos];
    let st = num();
    if (fb & 0x40) st += 258;
    const start = this.out.n + st;
    if (fb & 0x20) pr.len = num();
    const regs: number[] = [0, 0, 0, 0, 0, 0, 0];
    if (fb & 0x10) { const mask = bs.get(7); for (let i = 0; i < 7; i++) if ((mask >> i) & 1) regs[i] = num(); }
    if (fresh) { const n = num(), c = Buffer.alloc(Math.min(n, 65536)); for (let i = 0; i < c.length; i++) c[i] = bs.get(8); pr.type = STD[`${c.length}:${crc32(c).toString(16).padStart(8, '0')}`] ?? 0; }
    this.#filters.push({ type: pr.type, start, len: pr.len, ch: regs[0], regs });
  }
}
function itanium(d: Buffer, off: number) {
  const masks = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];
  const get = (p: number, pos: number, n: number) => { let a = pos >> 3, v = 0; const b = pos & 7; for (let i = 0; i < 4; i++) v += (d[p + a++] ?? 0) * 2 ** (8 * i); return Math.floor(v / 2 ** b) % 2 ** n; };
  const set = (p: number, x: number, pos: number, n: number) => { let a = pos >> 3; const b = pos & 7; let and = ~(((2 ** n - 1) * 2 ** b) >>> 0) >>> 0, v = (x << b) >>> 0; for (let i = 0; i < 4; i++) { d[p + a] = (d[p + a] & (and & 255)) | (v & 255); and = ((and >>> 8) | 0xff000000) >>> 0; v >>>= 8; a++; } };
  let fo = off >>> 4;
  for (let cur = 0; cur + 21 < d.length; cur += 16, fo++) { const b = (d[cur] & 0x1f) - 0x10; if (b < 0) continue; const m = masks[b]; if (!m) continue; for (let i = 0; i <= 2; i++) if (m & (1 << i)) { const s = i * 41 + 5; if (get(cur, s + 37, 4) === 5) set(cur, (get(cur, s + 13, 20) - fo) & 0xfffff, s + 13, 20); } }
}
function rgb(s: Buffer, width: number, posR: number): Buffer {
  const n = s.length, d = Buffer.alloc(n);
  let q = 0;
  for (let c = 0; c < 3; c++) { let prev = 0; for (let i = c; i < n; i += 3) { let p = prev; const u = i - width; if (u >= 3) { const up = d[u], ul = d[u - 3], e = prev + up - ul, pa = Math.abs(e - prev), pb = Math.abs(e - up), pc = Math.abs(e - ul); p = pa <= pb && pa <= pc ? prev : pb <= pc ? up : ul; } d[i] = prev = (p - s[q++]) & 255; } }
  for (let i = posR; i < n - 2; i += 3) { const g = d[i + 1]; d[i] += g; d[i + 2] += g; }
  return d;
}
function audio(s: Buffer, ch: number): Buffer {
  const n = s.length, d = Buffer.alloc(n);
  let q = 0;
  for (let c = 0; c < ch; c++) {
    let prev = 0, pd = 0, k1 = 0, k2 = 0, k3 = 0, d1 = 0, d2 = 0, d3 = 0, cnt = 0;
    const dif = [0, 0, 0, 0, 0, 0, 0], i8 = (v: number) => (v << 24) >> 24;
    for (let i = c; i < n; i += ch, cnt++) {
      d3 = d2; d2 = (pd - d1) | 0; d1 = pd;
      let p = (8 * prev + k1 * d1 + k2 * d2 + k3 * d3) >>> 3;
      p &= 255;
      const cur = s[q++];
      p = (p - cur) & 255;
      d[i] = p;
      pd = i8((p - prev) & 255);
      prev = p;
      const D = i8(cur) << 3;
      dif[0] += Math.abs(D); dif[1] += Math.abs(D - d1); dif[2] += Math.abs(D + d1); dif[3] += Math.abs(D - d2); dif[4] += Math.abs(D + d2); dif[5] += Math.abs(D - d3); dif[6] += Math.abs(D + d3);
      if ((cnt & 0x1f) === 0) { let mi = dif[0], mn = 0; dif[0] = 0; for (let j = 1; j < 7; j++) { if (dif[j] < mi) { mi = dif[j]; mn = j; } dif[j] = 0; } switch (mn) { case 1: if (k1 >= -16) k1--; break; case 2: if (k1 < 16) k1++; break; case 3: if (k2 >= -16) k2--; break; case 4: if (k2 < 16) k2++; break; case 5: if (k3 >= -16) k3--; break; case 6: if (k3 < 16) k3++; break; } }
    }
  }
  return d;
}

// ---------- Conteneurs ----------
interface RFile { path: string; size: number; raw: Buffer[]; more: boolean; cont: boolean; method: number; solid: boolean; dir: boolean; enc?: { salt: Buffer; iv?: Buffer; kdf?: number; check?: Buffer }; crc?: number; ver: number; link?: string; mtime?: number }
export function rar(b: Buffer, password?: string, more: Buffer[] = []): Archive {
  const files: RFile[] = [], notes: string[] = [];
  let v5 = false, solid = false;
  for (const v of [b, ...more]) {
    const at = v.indexOf(Buffer.from('Rar!\x1a\x07', 'latin1'));
    if (at < 0) throw new CodecError('RAR : signature absente');
    v5 = v[at + 6] === 1;
    const r = v5 ? rar5(v, at + 8, password) : rar4(v, at + 7, password);
    solid ||= r.solid;
    for (const n of r.notes) if (!notes.includes(n)) notes.push(n);
    // Un fichier coupé continue dans le volume suivant
    for (const f of r.files) { const last = files[files.length - 1]; if (f.cont && last?.more && last.path === f.path) { last.raw.push(...f.raw); last.more = f.more; last.crc = f.crc; } else files.push(f); }
  }
  return finish(files, notes, password, v5, solid);
}
function finish(files: RFile[], notes: string[], password: string | undefined, v5: boolean, solidAll: boolean): Archive {
  let eng: Rar5 | Rar3 | null = null, nextSolid = 0;
  const cache = new Map<number, Buffer>();
  const decrypt = (f: RFile): Buffer => {
    const raw = f.raw.length === 1 ? f.raw[0] : Buffer.concat(f.raw);
    if (!f.enc) return raw;
    if (password === undefined) throw new CodecError('entrée chiffrée : indiquez le mot de passe (password)');
    let key: Buffer, iv: Buffer;
    if (v5) { if (f.enc.check && !checkPw5(password, f.enc)) throw new CodecError('mot de passe incorrect'); key = pbkdf2Sync(Buffer.from(password, 'utf8'), f.enc.salt, 2 ** f.enc.kdf!, 32, 'sha256'); iv = f.enc.iv!; }
    else [key, iv] = key3(password, f.enc.salt);
    const c = createDecipheriv(v5 ? 'aes-256-cbc' : 'aes-128-cbc', key, iv);
    c.setAutoPadding(false);
    return Buffer.concat([c.update(raw.subarray(0, raw.length & ~15)), c.final()]);
  };
  const one = (i: number): Buffer => {
    const f = files[i];
    if (f.more || f.cont) throw new CodecError('fichier réparti sur plusieurs volumes : ouvrez le premier, les suivants doivent être dans le même dossier');
    if (f.size > MAX) throw new CodecError('fichier trop volumineux');
    const d = decrypt(f);
    if (f.method === 0) return d.subarray(0, f.size);
    if (!v5 && f.ver !== 29 && f.ver !== 36) throw new CodecError(`RAR ${f.ver / 10} : méthode ancienne non prise en charge`);
    if (!f.solid || !eng) { eng = v5 ? new Rar5(f.size) : new Rar3(f.size); if (f.solid && !solidAll) throw new CodecError('RAR : suite solide incomplète'); }
    return eng.file(d, 0, d.length, f.size, f.solid);
  };
  const read = (i: number): Buffer => {
    const hit = cache.get(i);
    if (hit) return hit;
    const f = files[i];
    if (!f.solid) { const d = one(i); nextSolid = i + 1; if (files[i + 1]?.solid) cache.set(i, d); return d; }
    // Suite solide : il faut passer par les fichiers précédents
    let s = i;
    while (s > 0 && files[s].solid) s--;
    if (nextSolid > i || nextSolid <= s) { nextSolid = s; eng = null; }
    let d: Buffer = Buffer.alloc(0);
    for (let k = nextSolid; k <= i; k++) { if (files[k].dir) continue; d = one(k); let tot = 0; for (const v of cache.values()) tot += v.length; if (tot + d.length < 256 << 20) cache.set(k, d); }
    nextSolid = i + 1;
    return d;
  };
  const entries: Entry[] = files.map((f, i) => ({ path: f.path, size: f.size, dir: f.dir || undefined, link: f.link, encrypted: !!f.enc || undefined, method: f.method === 0 ? 'stocké' : `méthode ${f.method}${f.solid ? ', solide' : ''}`, mtime: f.mtime, read: () => { if (f.dir) return Buffer.alloc(0); const d = read(i); if (f.crc !== undefined && !(f.enc && v5) && crc32(d) !== f.crc) throw new CodecError(`${f.path} : somme de contrôle fausse${f.enc ? ' (mot de passe incorrect ?)' : ''}`); return d; } }));
  return { type: 'rar', entries, notes };
}
function rar5(b: Buffer, start: number, password?: string): { files: RFile[]; notes: string[]; solid: boolean } {
  const files: RFile[] = [], notes: string[] = ['RAR 5'];
  let buf = b, p = start, solidAll = false;
  const vint = (): number => { let v = 0, m = 1; for (let i = 0; i < 10; i++) { const c = buf[p++]; v += (c & 127) * m; if (!(c & 128)) return v; m *= 128; } throw new CodecError('RAR5 : entier'); };
  let hkey: Buffer | null = null;
  while (p + 7 < buf.length) {
    let real = -1, hdrBuf = buf;
    if (hkey) {
      // En-têtes chiffrés : vecteur de 16 octets puis l'en-tête
      const iv = b.subarray(p, p + 16), first = (() => { const c = createDecipheriv('aes-256-cbc', hkey!, iv); c.setAutoPadding(false); return c.update(b.subarray(p + 16, p + 32)); })();
      let q = 4, sz = 0, m = 1;
      for (let i = 0; i < 3; i++) { const c = first[q++]; sz += (c & 127) * m; if (!(c & 128)) break; m *= 128; }
      const total = (q + sz + 15) & ~15, c = createDecipheriv('aes-256-cbc', hkey, iv);
      c.setAutoPadding(false);
      hdrBuf = Buffer.concat([c.update(b.subarray(p + 16, p + 16 + total)), c.final()]);
      real = p + 16 + total;
      buf = hdrBuf; p = 0;
    }
    const crcAt = p;
    p += 4;
    const hs = vint(), hstart = p, type = vint(), fl = vint(), extra = fl & 1 ? vint() : 0, dsize = fl & 2 ? vint() : 0, hend = hstart + hs, dataAt = real >= 0 ? real : hend;
    if (hend > buf.length || extra > hs) break;
    if (crc32(buf.subarray(crcAt + 4, hend)) !== buf.readUInt32LE(crcAt)) { if (hkey) throw new CodecError('mot de passe incorrect'); notes.push(`en-tête abîmé à 0x${crcAt.toString(16)}`); if (!files.length) throw new CodecError('RAR5 : en-tête abîmé'); break; }
    if (type === 1) { const af = vint(); solidAll = !!(af & 4); if (af & 1) notes.push('archive en plusieurs volumes'); if (solidAll) notes.push('solide'); }
    else if (type === 2) {
      const ff = vint(), size = vint();
      vint();
      const mtime = ff & 2 ? buf.readUInt32LE(p) : undefined;
      if (ff & 2) p += 4;
      const crc = ff & 4 ? buf.readUInt32LE(p) : undefined;
      if (ff & 4) p += 4;
      const ci = vint();
      vint();
      const nl = vint(), f: RFile = { path: buf.toString('utf8', p, p + nl), size: ff & 8 ? 0 : size, raw: [b.subarray(dataAt, dataAt + dsize)], more: !!(fl & 0x10), cont: !!(fl & 8), method: (ci >> 7) & 7, solid: !!(ci & 0x40), dir: !!(ff & 1), crc, ver: 50, mtime };
      p += nl;
      for (let q = hend - extra; q < hend;) { p = q; const es = vint(), eb = p, et = vint(); if (!es) break; if (et === 1) { vint(); const efl = vint(), kdf = buf[p++]; f.enc = { salt: buf.subarray(p, p + 16), iv: buf.subarray(p + 16, p + 32), kdf, check: efl & 1 ? buf.subarray(p + 32, p + 44) : undefined }; } else if (et === 5) { const rt = vint(); vint(); const rl = vint(); if (rt !== 5) f.link = buf.toString('utf8', p, p + rl); } q = eb + es; }
      files.push(f);
    } else if (type === 4) {
      vint();
      const efl = vint(), kdf = buf[p++], salt = buf.subarray(p, p + 16);
      if (password === undefined) throw new CodecError('en-têtes chiffrés : indiquez le mot de passe (password)');
      if (efl & 1 && !checkPw5(password, { salt, kdf, check: buf.subarray(p + 16, p + 28) })) throw new CodecError('mot de passe incorrect');
      hkey = pbkdf2Sync(Buffer.from(password, 'utf8'), salt, 2 ** kdf, 32, 'sha256');
    } else if (type === 5) break;
    buf = b;
    p = dataAt + dsize;
  }
  return { files, notes, solid: solidAll };
}
function checkPw5(pw: string, e: { salt: Buffer; kdf?: number; check?: Buffer }): boolean {
  if (!e.check) return true;
  const k = pbkdf2Sync(Buffer.from(pw, 'utf8'), e.salt, 2 ** e.kdf! + 32, 32, 'sha256'), v = Buffer.alloc(8);
  for (let i = 0; i < 32; i++) v[i % 8] ^= k[i];
  return v.equals(e.check.subarray(0, 8));
}
/** Clé RAR 3 : SHA-1 itéré 262 144 fois. */
function key3(pw: string, salt: Buffer): [Buffer, Buffer] {
  const seed = Buffer.concat([Buffer.from(pw, 'utf16le'), salt]), h = createHash('sha1'), iv = Buffer.alloc(16), N = 0x40000;
  for (let i = 0; i < N; i++) { h.update(seed); h.update(Buffer.from([i & 255, (i >> 8) & 255, (i >> 16) & 255])); if (i % (N / 16) === 0) iv[i / (N / 16)] = h.copy().digest()[19]; }
  const d = h.digest(), key = Buffer.alloc(16);
  for (let i = 0; i < 4; i++) key.writeUInt32LE(d.readUInt32BE(i * 4), i * 4);
  return [key, iv];
}
function rar4(b: Buffer, start: number, password?: string): { files: RFile[]; notes: string[]; solid: boolean } {
  const files: RFile[] = [], notes: string[] = ['RAR 4'];
  let p = start, solidAll = false, hdrEnc = false;
  while (p + 7 <= b.length) {
    let buf = b, o = p, dataFrom = -1;
    if (hdrEnc) {
      if (password === undefined) throw new CodecError('en-têtes chiffrés : indiquez le mot de passe (password)');
      const [k, iv] = key3(password, b.subarray(p, p + 8)), c = createDecipheriv('aes-128-cbc', k, iv);
      c.setAutoPadding(false);
      const first = c.update(b.subarray(p + 8, p + 24)), sz = first.readUInt16LE(5), total = (sz + 15) & ~15;
      buf = Buffer.concat([first, c.update(b.subarray(p + 24, p + 8 + total))]);
      o = 0; dataFrom = p + 8 + total;
    }
    const type = buf[o + 2], fl = buf.readUInt16LE(o + 3), hs = buf.readUInt16LE(o + 5);
    if (hs < 7 || type < 0x72 || type > 0x7b) { if (hdrEnc) throw new CodecError('mot de passe incorrect'); break; }
    let add = fl & 0x8000 ? buf.readUInt32LE(o + 7) : 0;
    if (type === 0x73) { solidAll = !!(fl & 8); hdrEnc = !!(fl & 0x80); if (fl & 1) notes.push('archive en plusieurs volumes'); if (solidAll) notes.push('solide'); }
    else if (type === 0x74 || type === 0x7a) {
      const psLo = buf.readUInt32LE(o + 7), usLo = buf.readUInt32LE(o + 11), crc = buf.readUInt32LE(o + 16), ver = buf[o + 24], meth = buf[o + 25], nl = buf.readUInt16LE(o + 26);
      let q = o + 32, ps = psLo, us = usLo;
      if (fl & 0x100) { ps += buf.readUInt32LE(q) * 2 ** 32; us += buf.readUInt32LE(q + 4) * 2 ** 32; q += 8; }
      const name = rarName(buf.subarray(q, q + nl), !!(fl & 0x200));
      q += nl;
      const salt = fl & 0x400 ? Buffer.from(buf.subarray(q, q + 8)) : null;
      add = ps;
      const dat = dataFrom >= 0 ? dataFrom : p + hs;
      if (type === 0x74) files.push({ path: name.replace(/\\/g, '/'), size: us, raw: [b.subarray(dat, dat + ps)], more: !!(fl & 2), cont: !!(fl & 1), method: meth - 0x30, solid: !!(fl & 0x10), dir: (fl & 0xe0) === 0xe0, crc, ver, enc: fl & 4 ? { salt: salt ?? Buffer.alloc(0) } : undefined });
    } else if (type === 0x7b) break;
    p = (dataFrom >= 0 ? dataFrom : p + hs) + add;
  }
  if (hdrEnc) notes.push('en-têtes chiffrés');
  return { files, notes, solid: solidAll };
}
/** Nom RAR 4 : ASCII suivi d'une forme compacte d'UTF-16. */
function rarName(n: Buffer, uni: boolean): string {
  const z = n.indexOf(0);
  if (!uni || z < 0) return uni ? n.toString('utf8') : n.toString('latin1');
  const asc = n.subarray(0, z), e = n.subarray(z + 1);
  let out = '', p = 1, fl = 0, fb = 0;
  const hi = e[0] ?? 0;
  while (p < e.length) {
    if (!fb) { fl = e[p++]; fb = 8; }
    switch (fl >> 6) {
      case 0: out += String.fromCharCode(e[p++] ?? 0); break;
      case 1: out += String.fromCharCode((e[p++] ?? 0) | (hi << 8)); break;
      case 2: out += String.fromCharCode((e[p] ?? 0) | ((e[p + 1] ?? 0) << 8)); p += 2; break;
      case 3: { let l = e[p++] ?? 0; if (l & 0x80) { const c = e[p++] ?? 0; for (l = (l & 0x7f) + 2; l > 0 && out.length < asc.length; l--) out += String.fromCharCode(((asc[out.length] + c) & 255) | (hi << 8)); } else for (l += 2; l > 0 && out.length < asc.length; l--) out += String.fromCharCode(asc[out.length]); break; }
    }
    fl = (fl << 2) & 255; fb -= 2;
  }
  return out;
}

