// SquashFS 1 à 4, petit et gros boutiste, variantes de constructeurs (sqlz, shsq, tqsh…) et compressions non déclarées.
import * as C from './codecs.ts';
import { lzo1x } from './fs.ts';
import type { Archive, Entry } from './archive.ts';

const none = () => Buffer.alloc(0), MAGICS = ['hsqs', 'sqsh', 'sqlz', 'zlqs', 'qshs', 'shsq', 'tqsh', 'hsqt'];
export const isSquash = (b: Uint8Array) => { if (b.length < 64) return false; const m = String.fromCharCode(b[0], b[1], b[2], b[3]); if (!MAGICS.includes(m)) return false; const l = b[28] | (b[29] << 8), h = (b[28] << 8) | b[29]; return (l >= 1 && l <= 4) || (h >= 1 && h <= 4); };
type Dec = (x: Buffer, max: number) => Buffer;
const COMP = ['', 'gzip', 'lzma', 'lzo', 'xz', 'lz4', 'zstd'];
/** Décodeurs essayés tour à tour quand la compression annoncée n'est pas la bonne (micrologiciels modifiés). */
function candidates(declared: number): { name: string; f: Dec }[] {
  const std: Record<number, Dec> = { 1: (x) => C.inflate(x), 2: (x) => C.lzmaAlone(x), 3: (x, m) => lzo1x(x, m), 4: (x) => C.xz(x), 5: (x, m) => C.lz4Block(x, m), 6: (x) => C.zstd(x) };
  const out: { name: string; f: Dec }[] = [];
  if (std[declared]) out.push({ name: COMP[declared], f: std[declared] });
  if (declared !== 1) out.push({ name: 'gzip', f: std[1] });
  if (declared !== 4) out.push({ name: 'xz', f: (x) => { if (x[0] !== 0xfd) throw new C.CodecError('xz'); return C.xz(x); } });
  if (declared !== 2) out.push({ name: 'lzma', f: (x) => { if (x[0] > 224) throw new C.CodecError('lzma'); return C.lzmaAlone(x); } });
  // En-tête LZMA de 5 octets sans taille, puis flux nus avec les réglages des constructeurs
  out.push({ name: 'lzma (5 octets)', f: (x, m) => { if (x[0] > 224) throw new C.CodecError('lzma'); return C.lzmaUntil(x.subarray(5), x[0], m); } });
  for (const [lc, lp, pb] of [[0, 2, 2], [0, 0, 2], [3, 0, 2], [1, 2, 2], [2, 2, 2], [0, 1, 2], [1, 0, 2], [2, 0, 2], [0, 3, 2], [3, 0, 0], [0, 2, 0], [0, 0, 0]]) for (const skip of [0, 4, 8]) out.push({ name: `lzma nu lc${lc} lp${lp} pb${pb}${skip ? ` +${skip}` : ''}`, f: (x, m) => C.lzmaUntil(x.subarray(skip), (pb * 5 + lp) * 9 + lc, m) });
  if (declared !== 6) out.push({ name: 'zstd', f: (x) => C.zstd(x) });
  if (declared !== 5) out.push({ name: 'lz4', f: (x, m) => C.lz4Block(x, m) });
  if (declared !== 3) out.push({ name: 'lzo', f: (x, m) => lzo1x(x, m) });
  return out;
}
class Squash {
  readonly b: Buffer; readonly le: boolean; readonly maj: number; readonly entries: Entry[] = []; readonly notes: string[] = [];
  bs = 0; #meta = new Map<number, { d: Buffer; next: number }>(); #dec: Dec; #check = false; #seen = new Set<string>();
  #ino = 0; #dir = 0; #frag = 0; #nfr = 0; #root = 0n;
  constructor(b: Buffer, dec: Dec) {
    this.b = b;
    const l = b.readUInt16LE(28);
    this.le = l >= 1 && l <= 4;
    this.maj = this.le ? l : b.readUInt16BE(28);
    this.#dec = dec;
    if (this.maj === 4) { this.bs = this.u32(12); this.#root = this.u64(32); this.#ino = this.n64(64); this.#dir = this.n64(72); this.#frag = this.n64(80); this.#nfr = this.u32(16); }
    else {
      const bytes = this.u32(8);
      this.#check = !!(b[36] & 4);
      this.#root = this.u64(43);
      this.bs = this.maj === 1 ? this.u16(32) : this.u32(51);
      if (this.maj === 3) { this.#ino = this.n64(87); this.#dir = this.n64(95); this.#frag = this.n64(103); this.#nfr = this.u32(55); if (!this.#ino && bytes) { this.#ino = this.u32(20); this.#dir = this.u32(24); this.#frag = this.u32(59); } }
      else { this.#ino = this.u32(20); this.#dir = this.u32(24); if (this.maj === 2) { this.#frag = this.u32(59); this.#nfr = this.u32(55); } }
    }
    if (!this.bs || this.bs > 1 << 24) throw new C.CodecError('SquashFS : taille de bloc');
  }
  u16(o: number, x = this.b) { return this.le ? x.readUInt16LE(o) : x.readUInt16BE(o); }
  u32(o: number, x = this.b) { return this.le ? x.readUInt32LE(o) : x.readUInt32BE(o); }
  u64(o: number, x = this.b) { return this.le ? x.readBigUInt64LE(o) : x.readBigUInt64BE(o); }
  n64(o: number, x = this.b) { return Number(this.u64(o, x)); }
  #block(at: number) {
    let m = this.#meta.get(at);
    if (m) return m;
    const h = this.u16(at), n = h & 0x7fff || 0x8000, s = at + 2 + (this.#check ? 1 : 0), raw = this.b.subarray(s, s + n);
    if (raw.length < n) throw new C.CodecError('SquashFS : métadonnées hors de l’image');
    m = { d: h & 0x8000 ? raw : this.#dec(raw, 8192), next: s + n };
    if (!m.d.length || m.d.length > 8192) throw new C.CodecError('SquashFS : bloc de métadonnées');
    this.#meta.set(at, m);
    return m;
  }
  reader(start: number, off: number) {
    let at = start, o = off;
    return (n: number): Buffer => {
      const out: Buffer[] = [];
      while (n > 0) { const m = this.#block(at), t = Math.min(n, m.d.length - o); if (t <= 0) { o -= m.d.length; at = m.next; if (o < 0) o = 0; continue; } out.push(m.d.subarray(o, o + t)); o += t; n -= t; if (o >= m.d.length) { at = m.next; o = 0; } }
      return out.length === 1 ? out[0] : Buffer.concat(out);
    };
  }
  /** Champ de bits « type 4 + mode 12 » et voisins, selon l'ordre d'écriture. */
  #bits(v: number, hi: number, lo: number): [number, number] { return this.le ? [v & (2 ** hi - 1), Math.floor(v / 2 ** hi) % 2 ** lo] : [Math.floor(v / 2 ** lo) % 2 ** hi, v % 2 ** lo]; }
  #fragment(i: number): { start: number; size: number } {
    const es = this.maj === 2 ? 8 : 16, per = 8192 / es, ix = Math.floor(i / per), at = this.maj === 2 ? this.u32(this.#frag + ix * 4) : this.n64(this.#frag + ix * 8), x = this.reader(at, (i % per) * es)(es);
    return this.maj === 2 ? { start: this.u32(0, x), size: this.u32(4, x) } : { start: this.n64(0, x), size: this.u32(8, x) };
  }
  #file(path: string, mode: number, mtime: number | undefined, start: number, size: number, fi: number, fo: number, sizes: number[]) {
    this.entries.push({ path, size, mode, mtime, read: () => {
      if (size > 2 ** 31 - 4096) throw new C.CodecError('fichier trop volumineux');
      const out: Buffer[] = [];
      let p = start, left = size;
      for (const z of sizes) { const n = z & 0xffffff, t = Math.min(left, this.bs); if (!n && !(z & 0x1000000)) out.push(Buffer.alloc(t)); else { const raw = this.b.subarray(p, p + n); if (raw.length < n) throw new C.CodecError('données hors de l’image'); const d = z & 0x1000000 ? raw : this.#dec(raw, t); out.push(d.length > t ? d.subarray(0, t) : d); p += n; } left -= t; }
      if (left > 0 && fi !== 0xffffffff) { if (fi >= this.#nfr) throw new C.CodecError('SquashFS : fragment'); const f = this.#fragment(fi), n = f.size & 0xffffff, raw = this.b.subarray(f.start, f.start + n), d = f.size & 0x1000000 ? raw : this.#dec(raw, this.bs); out.push(d.subarray(fo, fo + left)); left = 0; }
      const r = Buffer.concat(out);
      if (r.length !== size) throw new C.CodecError(`${path} : ${r.length} octets lus sur ${size}`);
      return r;
    } });
  }
  walk(ref: bigint, path: string, depth: number): void {
    if (depth > 60 || this.entries.length > 300_000) return;
    const key = `${ref}:${path}`;
    if (this.#seen.has(key)) return;
    this.#seen.add(key);
    const r = this.reader(this.#ino + Number(ref >> 16n), Number(ref & 0xffffn));
    let type: number, mode: number, mtime: number | undefined;
    if (this.maj === 4) { const h = r(16); type = this.u16(0, h); mode = this.u16(2, h); mtime = this.u32(8, h); }
    else if (this.maj === 3) { const h = r(12); [type, mode] = this.#bits(this.u16(0, h), 4, 12); mtime = this.u32(4, h); }
    else if (this.maj === 2) { const h = r(4); [type, mode] = this.#bits(this.u16(0, h), 4, 12); }
    else { const h = r(3); [type, mode] = this.#bits(this.u16(0, h), 4, 12); if (type === 0) { const x = r(1); [type] = this.#bits(x[0], 4, 4); type += 5; } else type = ((type - 1) % 5) + 1; }
    // Répertoires
    if (type === 1 || type === 8) {
      let sb: number, so: number, sz: number;
      if (this.maj === 4) { if (type === 1) { const x = r(16); sb = this.u32(0, x); sz = this.u16(8, x); so = this.u16(10, x); } else { const x = r(24); sz = this.u32(4, x); sb = this.u32(8, x); so = this.u16(18, x); } }
      else {
        if (this.maj === 3) r(4); // liens
        const wide = type === 8;
        let v: number;
        if (wide) { const x = r(5); v = this.le ? x.readUIntLE(0, 5) : x.readUIntBE(0, 5); [sz, so] = this.#bits(v, 27, 13); } else { v = this.u32(0, r(4)); [sz, so] = this.#bits(v, 19, 13); }
        if (this.maj <= 2) { mtime = this.u32(0, r(4)); const x = r(3); sb = this.le ? x.readUIntLE(0, 3) : x.readUIntBE(0, 3); } else sb = this.u32(0, r(4));
      }
      if (path) this.entries.push({ path, size: 0, dir: true, mode: 0o40000 | mode, mtime, read: none });
      const d = this.reader(this.#dir + sb, so);
      let left = sz - 3;
      while (left > 0) {
        let n: number, st: number;
        if (this.maj === 4) { const h = d(12); n = this.u32(0, h) + 1; st = this.u32(4, h); left -= 12; }
        else if (this.maj === 3) { const h = d(9); n = h[0] + 1; st = this.u32(1, h); left -= 9; }
        else { const h = d(4); n = h[0] + 1; st = this.le ? h.readUIntLE(1, 3) : h.readUIntBE(1, 3); left -= 4; }
        if (n > 4096) throw new C.CodecError('SquashFS : répertoire');
        for (let i = 0; i < n && left > 0; i++) {
          let o: number, nl: number;
          if (this.maj === 4) { const e = d(8); o = this.u16(0, e); nl = this.u16(6, e) + 1; left -= 8; }
          else { const e = d(this.maj === 3 ? 5 : 3); [o] = this.#bits(this.u16(0, e), 13, 3); nl = e[2] + 1; left -= e.length; }
          const nm = d(nl).toString('utf8');
          left -= nl;
          if (nm.includes('/') || nm === '..' || nm === '.' || nm.includes('\0')) throw new C.CodecError('SquashFS : nom d’entrée');
          this.walk((BigInt(st) << 16n) | BigInt(o), path ? `${path}/${nm}` : nm, depth + 1);
        }
      }
    } else if (type === 2 || type === 9) {
      let st: number, size: number, fi = 0xffffffff, fo = 0;
      if (this.maj === 4) { if (type === 2) { const x = r(16); st = this.u32(0, x); fi = this.u32(4, x); fo = this.u32(8, x); size = this.u32(12, x); } else { const x = r(40); st = this.n64(0, x); size = this.n64(8, x); fi = this.u32(28, x); fo = this.u32(32, x); } }
      else if (this.maj === 3) { if (type === 9) r(4); const x = r(type === 9 ? 24 : 20); st = this.n64(0, x); fi = this.u32(8, x); fo = this.u32(12, x); size = type === 9 ? this.n64(16, x) : this.u32(16, x); }
      else if (this.maj === 2) { const x = r(20); mtime = this.u32(0, x); st = this.u32(4, x); fi = this.u32(8, x); fo = this.u32(12, x); size = this.u32(16, x); }
      else { const x = r(12); mtime = this.u32(0, x); st = this.u32(4, x); size = this.u32(8, x); }
      const nb = fi === 0xffffffff ? Math.ceil(size / this.bs) : Math.floor(size / this.bs);
      if (nb > 4_000_000) throw new C.CodecError('SquashFS : fichier');
      let sizes: number[];
      if (this.maj === 1) { const x = nb ? r(nb * 2) : none(); sizes = Array.from({ length: nb }, (_, i) => { const v = this.u16(i * 2, x); return (v & 0x7fff || 0x8000) | (v & 0x8000 ? 0x1000000 : 0); }); }
      else { const x = nb ? r(nb * 4) : none(); sizes = Array.from({ length: nb }, (_, i) => this.u32(i * 4, x)); }
      this.#file(path, 0o100000 | mode, mtime, st, size, fi, fo, sizes);
    } else if (type === 3 || type === 10) {
      if (this.maj === 4) { const x = r(8); this.entries.push({ path, size: 0, link: r(this.u32(4, x)).toString('utf8'), mode: 0o120000 | mode, mtime, read: none }); }
      else { if (this.maj === 3) r(4); const n = this.u16(0, r(2)); this.entries.push({ path, size: 0, link: r(n).toString('utf8'), mode: 0o120000 | mode, mtime, read: none }); }
    }
  }
  run() { this.walk(this.#root, '', 0); }
}
export function squashfs(b: Buffer): Archive {
  const le = b.readUInt16LE(28) >= 1 && b.readUInt16LE(28) <= 4, maj = le ? b.readUInt16LE(28) : b.readUInt16BE(28), magic = b.toString('latin1', 0, 4), declared = maj === 4 ? (le ? b.readUInt16LE(20) : b.readUInt16BE(20)) : 1;
  if (maj < 1 || maj > 4) throw new C.CodecError(`SquashFS ${maj} inconnu`);
  let first: Error | null = null;
  for (const c of candidates(declared)) {
    const s = new Squash(b, c.f);
    try {
      s.run();
      // Le décodeur doit aussi convenir aux données
      const f = s.entries.filter((e) => !e.dir && !e.link && e.size > 0).slice(0, 3);
      for (const e of f) e.read();
      return { type: 'squashfs', entries: s.entries, notes: [`SquashFS ${maj}${le ? '' : ' gros-boutiste'}${magic === 'hsqs' || magic === 'sqsh' ? '' : ` (${magic})`}, compression ${c.name}, blocs ${s.bs}`] };
    } catch (e: any) { first ??= e; }
  }
  // Image abîmée : ce qui se lit avec la compression annoncée
  const s = new Squash(b, candidates(declared)[0].f);
  try { s.run(); } catch { /* lecture interrompue */ }
  if (s.entries.length > 1) return { type: 'squashfs', entries: s.entries, notes: [`SquashFS ${maj}, lecture partielle : ${first?.message}`] };
  throw first ?? new C.CodecError('SquashFS illisible');
}
