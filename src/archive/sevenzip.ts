// Archives 7z : graphe de codeurs quelconque (LZMA, LZMA2, PPMd, BCJ2, filtres, deflate, bzip2, zstd, AES-256), sommes de contrôle.
import { createDecipheriv, createHash } from 'node:crypto';
import * as C from './codecs.ts';
import { bcj2, branchFilter, inflate64, ia64Filter, riscvFilter } from './lz.ts';
import { ppmd7z } from './ppmd.ts';
import { crc32 } from './crc.ts';
import type { Archive, Entry } from './archive.ts';

interface Coder { id: string; props: Buffer; ins: number; outs: number }
interface Folder { coders: Coder[]; bind: [number, number][]; packed: number[]; unpack: number[]; crc?: number; n: number }
interface Streams { at: number; packs: number[]; folders: Folder[]; sizes: number[]; crcs: (number | undefined)[] }
const METHOD: Record<string, string> = { '00': 'copie', '03': 'delta', '04': 'x86', '05': 'PPC', '06': 'IA64', '07': 'ARM', '08': 'ARM Thumb', '09': 'SPARC', '0a': 'ARM64', '0b': 'RISC-V', '21': 'LZMA2', '030101': 'LZMA', '03030103': 'x86', '0303011b': 'BCJ2', '03030205': 'PPC', '03030401': 'IA64', '03030501': 'ARM', '03030701': 'ARM Thumb', '03030805': 'SPARC', '030401': 'PPMd', '040108': 'deflate', '040109': 'deflate64', '040202': 'bzip2', '04f71101': 'zstd', '04f71102': 'brotli', '04f71104': 'lz4', '06f10701': 'AES' };

/** Clé 7zAES : SHA-256 itéré sur sel, mot de passe UTF-16 et compteur. */
const keys = new Map<string, Buffer>();
function key7(pw: string, salt: Buffer, power: number): Buffer {
  const id = `${power}:${salt.toString('hex')}:${pw}`, hit = keys.get(id);
  if (hit) return hit;
  const p = Buffer.from(pw, 'utf16le');
  let k: Buffer;
  if (power === 0x3f) { k = Buffer.alloc(32); Buffer.concat([salt, p]).copy(k, 0, 0, 32); }
  else {
    const h = createHash('sha256'), unit = salt.length + p.length + 8, per = 512, total = 2 ** power, chunk = Buffer.alloc(unit * per);
    for (let i = 0; i < per; i++) { salt.copy(chunk, i * unit); p.copy(chunk, i * unit + salt.length); }
    for (let n = 0; n < total; n += per) { const m = Math.min(per, total - n); for (let i = 0; i < m; i++) { const q = i * unit + unit - 8, v = n + i; chunk.writeUInt32LE(v >>> 0, q); chunk.writeUInt32LE(Math.floor(v / 2 ** 32), q + 4); } h.update(chunk.subarray(0, m * unit)); }
    k = h.digest();
  }
  if (keys.size > 16) keys.clear();
  keys.set(id, k);
  return k;
}
export function sevenZip(b0: Buffer, password?: string): Archive {
  const z = b0.indexOf(Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]));
  if (z < 0) throw new C.CodecError('7z : signature absente');
  const b = b0.subarray(z), notes: string[] = [], next = 32 + Number(b.readBigUInt64LE(12)), size = Number(b.readBigUInt64LE(20));
  if (next + size > b.length) throw new C.CodecError('7z : archive tronquée');
  if (!size) return { type: '7z', entries: [], notes: ['archive vide'] };
  let h = b.subarray(next, next + size), p = 0;
  const need = (n: number) => { if (p + n > h.length) throw new C.CodecError('7z : en-tête tronqué'); };
  const num = (): number => { need(1); const f = h[p++]; let m = 0x80, v = 0; for (let i = 0; i < 8; i++) { if (!(f & m)) return v + (f & (m - 1)) * 2 ** (8 * i); need(1); v += h[p++] * 2 ** (8 * i); m >>= 1; } return v; };
  const count = (n: number, what: string) => { if (n > 4_000_000 || n > h.length * 8 + 64) throw new C.CodecError(`7z : ${what} invalide`); return n; };
  const bits = (n: number): boolean[] => { const o: boolean[] = []; let m = 0, x = 0; for (let i = 0; i < n; i++) { if (!m) { need(1); x = h[p++]; m = 0x80; } o.push(!!(x & m)); m >>= 1; } return o; };
  const optBits = (n: number): boolean[] => { need(1); return h[p++] ? new Array(n).fill(true) : bits(n); };
  const digests = (n: number): (number | undefined)[] => optBits(n).map((d) => { if (!d) return undefined; need(4); const v = h.readUInt32LE(p); p += 4; return v; });
  const decode = (f: Folder, packs: Buffer[]): Buffer => {
    const inBase: number[] = [], outBase: number[] = [];
    let ti = 0, to = 0;
    for (const c of f.coders) { inBase.push(ti); outBase.push(to); ti += c.ins; to += c.outs; }
    const memo = new Map<number, Buffer>();
    const input = (i: number, depth: number): Buffer => { const bd = f.bind.find(([a]) => a === i); if (bd) return output(bd[1], depth + 1); const k = f.packed.length ? f.packed.indexOf(i) : 0; if (k < 0 || !packs[k]) throw new C.CodecError('7z : flux manquant'); return packs[k]; };
    const output = (o: number, depth: number): Buffer => {
      const hit = memo.get(o);
      if (hit) return hit;
      if (depth > 32) throw new C.CodecError('7z : chaîne de codeurs cyclique');
      const ci = f.coders.findIndex((c, i) => o >= outBase[i] && o < outBase[i] + c.outs), c = f.coders[ci];
      if (!c) throw new C.CodecError('7z : codeur absent');
      const want = f.unpack[o], ins = Array.from({ length: c.ins }, (_, k) => input(inBase[ci] + k, depth)), d = ins[0];
      if (want > 2 ** 31 - 1) throw new C.CodecError('7z : contenu trop volumineux');
      let r: Buffer;
      switch (c.id) {
        case '00': r = d; break;
        case '030101': r = C.lzmaRaw(d, c.props[0], want); break;
        case '21': r = C.lzma2(d).data; break;
        case '030401': r = ppmd7z(d, c.props, want); break;
        case '03': { const n = c.props[0] + 1; r = Buffer.from(d); for (let k = n; k < r.length; k++) r[k] = (r[k] + r[k - n]) & 255; break; }
        case '04': case '03030103': r = C.bcjX86(d); break;
        case '0303011b': if (ins.length !== 4) throw new C.CodecError('7z : BCJ2'); r = bcj2(ins[0], ins[1], ins[2], ins[3], want); break;
        case '05': case '03030205': r = branchFilter('ppc', d); break;
        case '07': case '03030501': r = branchFilter('arm', d); break;
        case '08': case '03030701': r = branchFilter('armt', d); break;
        case '09': case '03030805': r = branchFilter('sparc', d); break;
        case '0a': r = branchFilter('arm64', d, c.props.length >= 4 ? c.props.readUInt32LE(0) : 0); break;
        case '06': case '03030401': r = ia64Filter(d); break;
        case '0b': r = riscvFilter(d); break;
        case '040108': r = C.inflateRaw(d); break;
        case '040109': r = inflate64(d, want); break;
        case '040202': r = C.bunzip2(d); break;
        case '04f71101': r = C.zstd(d); break;
        case '04f71102': r = C.brotli(d); break;
        case '06f10701': {
          if (password === undefined) throw new C.CodecError('contenu chiffré : indiquez le mot de passe (password)');
          const a = c.props[0] ?? 0, e = c.props[1] ?? 0, ss = a & 0xc0 ? ((a >> 7) & 1) + (e >> 4) : 0, vs = a & 0xc0 ? ((a >> 6) & 1) + (e & 15) : 0, iv = Buffer.alloc(16);
          c.props.subarray(2 + ss, 2 + ss + vs).copy(iv);
          const x = createDecipheriv('aes-256-cbc', key7(password, c.props.subarray(2, 2 + ss), a & 0x3f), iv);
          x.setAutoPadding(false);
          r = Buffer.concat([x.update(d.subarray(0, d.length & ~15)), x.final()]);
          break;
        }
        default: throw new C.CodecError(`7z : méthode ${METHOD[c.id] ?? c.id} non prise en charge`);
      }
      if (r.length > want) r = r.subarray(0, want);
      memo.set(o, r);
      return r;
    };
    const main = Array.from({ length: to }, (_, i) => i).find((o) => !f.bind.some(([, x]) => x === o));
    if (main === undefined) throw new C.CodecError('7z : sortie absente');
    const r = output(main, 0);
    if (f.crc !== undefined && crc32(r) !== f.crc) throw new C.CodecError(f.coders.some((c) => c.id === '06f10701') ? '7z : mot de passe incorrect ou données abîmées' : '7z : somme de contrôle fausse');
    return r;
  };
  const mainOut = (f: Folder): number => { let to = 0; for (const c of f.coders) to += c.outs; for (let o = 0; o < to; o++) if (!f.bind.some(([, x]) => x === o)) return o; return to - 1; };
  const streams = (): Streams => {
    const s: Streams = { at: 0, packs: [], folders: [], sizes: [], crcs: [] };
    let sub = false;
    for (;;) {
      const id = num();
      if (id === 0) break;
      if (id === 6) {
        s.at = num();
        const n = count(num(), 'nombre de flux');
        for (;;) { const t = num(); if (t === 0) break; if (t === 9) s.packs = Array.from({ length: n }, num); else if (t === 10) digests(n); else throw new C.CodecError('7z : en-tête de flux'); }
      } else if (id === 7) {
        if (num() !== 11) throw new C.CodecError('7z : dossiers');
        const nf = count(num(), 'nombre de dossiers');
        need(1);
        if (h[p++]) throw new C.CodecError('7z : dossiers externes');
        for (let i = 0; i < nf; i++) {
          const nc = num(), f: Folder = { coders: [], bind: [], packed: [], unpack: [], n: 1 };
          if (!nc || nc > 32) throw new C.CodecError('7z : codeurs');
          let ti = 0, to = 0;
          for (let k = 0; k < nc; k++) { need(1); const fl = h[p++], il = fl & 15; need(il); const cid = h.toString('hex', p, p + il); p += il; let ins = 1, outs = 1; if (fl & 16) { ins = num(); outs = num(); if (ins > 32 || outs > 32) throw new C.CodecError('7z : codeur'); } let props: Buffer = Buffer.alloc(0); if (fl & 32) { const n = num(); need(n); props = h.subarray(p, p + n); p += n; } f.coders.push({ id: cid, props, ins, outs }); ti += ins; to += outs; }
          for (let k = 0; k < to - 1; k++) { const a = num(); f.bind.push([a, num()]); }
          const np = ti - (to - 1);
          if (np > 1) for (let k = 0; k < np; k++) f.packed.push(num()); else { const free = Array.from({ length: ti }, (_, x) => x).find((x) => !f.bind.some(([a]) => a === x)); f.packed.push(free ?? 0); }
          s.folders.push(f);
        }
        if (num() !== 12) throw new C.CodecError('7z : tailles');
        for (const f of s.folders) f.unpack = Array.from({ length: f.coders.reduce((a, c) => a + c.outs, 0) }, num);
        for (let t = num(); t !== 0; t = num()) { if (t !== 10) throw new C.CodecError('7z : dossiers'); digests(nf).forEach((v, i) => { s.folders[i].crc = v; }); }
      } else if (id === 8) {
        sub = true;
        let t = num();
        if (t === 13) { for (const f of s.folders) f.n = count(num(), 'nombre de fichiers'); t = num(); }
        for (const f of s.folders) { let sum = 0; const tot = f.unpack[mainOut(f)]; for (let i = 0; i < f.n; i++) { if (i < f.n - 1) { if (t === 9) { const v = num(); s.sizes.push(v); sum += v; } } else s.sizes.push(tot - sum); } }
        if (t === 9) t = num();
        for (; t !== 0; t = num()) {
          if (t === 10) { const miss = s.folders.reduce((a, f) => a + (f.n === 1 && f.crc !== undefined ? 0 : f.n), 0), d = digests(miss); let k = 0; s.crcs = []; for (const f of s.folders) { if (f.n === 1 && f.crc !== undefined) s.crcs.push(f.crc); else for (let i = 0; i < f.n; i++) s.crcs.push(d[k++]); } }
          else { const n = num(); need(n); p += n; }
        }
      } else throw new C.CodecError(`7z : section ${id}`);
    }
    if (!sub) for (const f of s.folders) { s.sizes.push(f.unpack[mainOut(f)]); s.crcs.push(f.crc); }
    return s;
  };
  const packsOf = (s: Streams): Buffer[][] => { let at = 32 + s.at, k = 0; return s.folders.map((f) => f.packed.map(() => { const n = s.packs[k++] ?? 0, x = b.subarray(at, at + n); at += n; return x; })); };
  for (let g = 0; g < 4 && h[p] === 0x17; g++) { p++; const s = streams(); if (!s.folders.length) throw new C.CodecError('7z : en-tête compressé'); if (s.folders[0].coders.some((c) => c.id === '06f10701')) notes.push('en-têtes chiffrés'); h = decode(s.folders[0], packsOf(s)[0]); p = 0; }
  if (num() !== 1) throw new C.CodecError('7z : en-tête inattendu');
  const entries: Entry[] = [];
  let st: Streams = { at: 0, packs: [], folders: [], sizes: [], crcs: [] };
  for (;;) {
    const id = num();
    if (id === 0) break;
    if (id === 2) { while (num() !== 0) { const n = num(); need(n); p += n; } continue; }
    if (id === 3) { streams(); continue; }
    if (id === 4) { st = streams(); continue; }
    if (id !== 5) throw new C.CodecError(`7z : section ${id}`);
    const n = count(num(), 'nombre d’entrées'), names: string[] = [];
    let empty: boolean[] = new Array(n).fill(false), emptyFile: boolean[] = [], anti: boolean[] = [], attrs: number[] = [], mtimes: (number | undefined)[] = [];
    for (;;) {
      const t = num();
      if (t === 0) break;
      const sz = num(), e = p + sz;
      need(sz);
      if (t === 14) { empty = bits(n); } else if (t === 15) emptyFile = bits(empty.filter(Boolean).length); else if (t === 16) anti = bits(empty.filter(Boolean).length);
      else if (t === 17) { p++; for (let i = 0; i < n; i++) { let q = p; while (q + 1 < e && (h[q] || h[q + 1])) q += 2; names.push(h.toString('utf16le', p, q)); p = q + 2; } }
      else if (t === 20) { const d = optBits(n); p++; mtimes = d.map((x) => { if (!x) return undefined; need(8); const v = h.readBigUInt64LE(p); p += 8; return Number(v / 10000n - 11644473600000n) / 1000; }); }
      else if (t === 21) { const d = optBits(n); p++; attrs = d.map((x) => { if (!x) return 0; need(4); const v = h.readUInt32LE(p); p += 4; return v; }); }
      p = e;
    }
    void anti;
    const cache = new Map<number, Buffer>(), packs = packsOf(st);
    let fi = 0, inF = 0, off = 0, si = 0, ei = 0;
    for (let i = 0; i < n; i++) {
      const path = (names[i] ?? `fichier${i}`).replace(/\\/g, '/'), mode = attrs[i] & 0x8000 ? attrs[i] >>> 16 : undefined, mtime = mtimes[i];
      if (empty[i]) { const isFile = emptyFile[ei++]; entries.push({ path, size: 0, dir: !isFile, mode, mtime, read: () => Buffer.alloc(0) }); continue; }
      while (fi < st.folders.length && inF >= st.folders[fi].n) { fi++; inF = 0; off = 0; }
      const f = fi, o = off, size = st.sizes[si] ?? 0, crc = st.crcs[si], fo = st.folders[f];
      si++; inF++; off += size;
      const enc = !!fo?.coders.some((c) => c.id === '06f10701');
      entries.push({ path, size, mode, mtime, link: mode !== undefined && (mode & 0xf000) === 0xa000 ? 'lien' : undefined, method: fo?.coders.map((c) => METHOD[c.id] ?? c.id).join('+'), encrypted: enc || undefined, read: () => { if (!fo) throw new C.CodecError('7z : dossier absent'); let d = cache.get(f); if (!d) { d = decode(fo, packs[f]); if (d.length < 1 << 28) cache.set(f, d); } const r = d.subarray(o, o + size); if (r.length !== size) throw new C.CodecError(`${path} : données tronquées`); if (crc !== undefined && crc32(r) !== crc) throw new C.CodecError(`${path} : somme de contrôle fausse${enc ? ' (mot de passe incorrect ?)' : ''}`); return r; } });
    }
  }
  return { type: '7z', entries, notes };
}
