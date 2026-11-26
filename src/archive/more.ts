// Archives supplémentaires : lzip, lzop, LHA/LZH, ARJ, XAR (.pkg), pbzx, Apple Archive, WARC, chiffrement ZIP.
import { createCipheriv, createHmac, pbkdf2Sync } from 'node:crypto';
import * as C from './codecs.ts';
import { lzh, arjFast, lzwCore } from './lz.ts';
import { lzo1x } from './fs.ts';
import { lzfse, isLzfse } from './lzfse.ts';
import { crc16, crc32 } from './crc.ts';
import { parseXml, child, childrenOf, type XNode } from '../util/xml.ts';
import type { Archive, Entry } from './archive.ts';

const none = () => Buffer.alloc(0);
// ---------- lzip, lzop ----------
export function lzip(b: Buffer): Buffer {
  const parts: Buffer[] = [];
  for (let p = 0; p + 26 <= b.length && b.toString('latin1', p, p + 4) === 'LZIP';) {
    // Fin de membre : CRC, taille des données, taille du membre
    let e = -1;
    for (let q = p + 26; q <= b.length; q++) { if (b.readUInt32LE(q - 8) === q - p && b.readUInt32LE(q - 4) === 0) { e = q; break; } }
    if (e < 0) throw new C.CodecError('lzip : fin de membre absente');
    const size = Number(b.readBigUInt64LE(e - 16)), d = C.lzmaRaw(b.subarray(p + 6, e - 20), 93, size);
    if (crc32(d) !== b.readUInt32LE(e - 20)) throw new C.CodecError('lzip : somme de contrôle fausse');
    parts.push(d);
    p = e;
  }
  if (!parts.length) throw new C.CodecError('lzip : signature absente');
  return Buffer.concat(parts);
}
export function lzopFiles(b: Buffer): { data: Buffer; name: string }[] {
  const out: { data: Buffer; name: string }[] = [];
  let p = 0;
  while (p + 34 <= b.length && b.toString('latin1', p, p + 4) === '\x89LZO') {
    let q = p + 9;
    const ver = b.readUInt16BE(q), parts: Buffer[] = [];
    q += 4;
    if (ver >= 0x0940) q += 2;
    const method = b[q++];
    if (ver >= 0x0940) q++;
    const fl = b.readUInt32BE(q);
    q += 4;
    let filter = 0;
    if (fl & 0x800) { filter = b.readUInt32BE(q); q += 4; }
    q += 8;
    if (ver >= 0x0940) q += 4;
    const nl = b[q++], name = b.toString('latin1', q, q + nl);
    q += nl + 4;
    if (fl & 0x40) { const n = b.readUInt32BE(q); q += 8 + n; }
    if (method < 1 || method > 3) throw new C.CodecError(`lzop : méthode ${method}`);
    for (;;) {
      if (q + 4 > b.length) { p = b.length; break; }
      const un = b.readUInt32BE(q);
      q += 4;
      if (!un) { p = q; break; }
      const cn = b.readUInt32BE(q);
      q += 4;
      if (fl & 1) q += 4;
      if (fl & 0x100) q += 4;
      if (cn < un) { if (fl & 2) q += 4; if (fl & 0x200) q += 4; }
      const raw = b.subarray(q, q + cn);
      let d = cn < un ? lzo1x(raw, un) : raw;
      // Filtre différentiel : chaque octet ajouté à celui situé « filter » positions plus tôt
      if (filter > 0 && filter <= 16) { d = Buffer.from(d); for (let i = filter; i < d.length; i++) d[i] = (d[i] + d[i - filter]) & 255; }
      parts.push(d);
      q += cn;
    }
    out.push({ data: Buffer.concat(parts), name });
  }
  if (!out.length) throw new C.CodecError('lzop : vide');
  return out;
}
// ---------- ARC ----------
const rle90 = (d: Buffer, size: number): Buffer => { const out = Buffer.alloc(size); let o = 0, prev = 0; for (let i = 0; i < d.length && o < size; i++) { if (d[i] !== 0x90) { out[o++] = prev = d[i]; continue; } const n = d[++i] ?? 0; if (!n) out[o++] = prev = 0x90; else for (let k = 1; k < n && o < size; k++) out[o++] = prev; } return out.subarray(0, o); };
function unsqueeze(d: Buffer): Buffer {
  const n = d.readUInt16LE(0), nodes = Array.from({ length: n }, (_, i) => [d.readInt16LE(2 + i * 4), d.readInt16LE(4 + i * 4)]), out: number[] = [];
  let p = (2 + n * 4) * 8;
  for (const end = d.length * 8; p < end;) { let i = 0; while (i >= 0) { if (i >= n || p >= end) return Buffer.from(out); i = nodes[i][(d[p >> 3] >> (p & 7)) & 1]; p++; } const v = -(i + 1); if (v === 256) break; out.push(v & 255); }
  return Buffer.from(out);
}
export function arc(b: Buffer): Archive {
  const entries: Entry[] = [];
  for (let p = 0; p + 29 <= b.length && b[p] === 0x1a && b[p + 1];) {
    const t = b[p + 1], name = b.toString('latin1', p + 2, p + 15).replace(/[\0\xf0-\xff].*/s, ''), cs = b.readUInt32LE(p + 15), crc = b.readUInt16LE(p + 23), old = t === 1, us = old ? cs : b.readUInt32LE(p + 25), at = p + (old ? 25 : 29), date = b.readUInt16LE(p + 19), time = b.readUInt16LE(p + 21);
    if (at + cs > b.length) break;
    entries.push({ path: name, size: us, method: `méthode ${t}`, mtime: Date.UTC((date >> 9) + 1980, ((date >> 5) & 15) - 1, date & 31, time >> 11, (time >> 5) & 63, (time & 31) * 2) / 1000, read: () => {
      const raw = b.subarray(at, at + cs);
      let d: Buffer;
      switch (t) { case 1: case 2: d = raw; break; case 3: d = rle90(raw, us); break; case 4: d = rle90(unsqueeze(raw), us); break; case 8: d = rle90(lzwCore(raw, 1, Math.min(16, raw[0] || 12), true), us); break; case 9: d = lzwCore(raw, 0, 13, true).subarray(0, us); break; default: throw new C.CodecError(`ARC : méthode ${t} non prise en charge`); }
      if (crc16(d) !== crc) throw new C.CodecError(`${name} : somme de contrôle fausse`);
      return d;
    } });
    p = at + cs;
  }
  if (!entries.length) throw new C.CodecError('ARC : aucune entrée');
  return { type: 'arc', entries, notes: [] };
}
/** Suite d'en-têtes ARC plausible. */
export const isArc = (b: Uint8Array): boolean => { const x = Buffer.from(b.buffer, b.byteOffset, b.length); let p = 0, n = 0; while (p + 2 <= x.length && x[p] === 0x1a) { const t = x[p + 1]; if (!t) return n > 0; if (t > 11 || p + 29 > x.length || !/^[\x21-\x7e]{1,12}[\0\xf0-\xff]/.test(x.toString('latin1', p + 2, p + 15))) return false; p += (t === 1 ? 25 : 29) + x.readUInt32LE(p + 15); n++; } return n > 0 && p === x.length; };
// ---------- LHA ----------
const LHM: Record<string, { dict: number; np: number; pbit: number }> = { '-lh4-': { dict: 12, np: 14, pbit: 4 }, '-lh5-': { dict: 13, np: 14, pbit: 4 }, '-lh6-': { dict: 15, np: 16, pbit: 5 }, '-lh7-': { dict: 16, np: 17, pbit: 5 } };
export function lha(b: Buffer): Archive {
  const entries: Entry[] = [], notes: string[] = [];
  let p = 0;
  const jp = (n: Buffer) => { try { return new TextDecoder('shift_jis', { fatal: true }).decode(n); } catch { return n.toString('latin1'); } };
  while (p + 24 <= b.length && b[p]) {
    if (b[p + 2] !== 0x2d || b[p + 6] !== 0x2d) { // octets étrangers : reprise sur l'en-tête suivant
      const q = b.indexOf('-l', p + 3, 'latin1');
      if (q < 2) break;
      p = q - 2;
      if (b[p + 6] !== 0x2d) { p += 3; continue; }
    }
    const m = b.toString('latin1', p + 2, p + 7), lv = b[p + 20];
    let cs = b.readUInt32LE(p + 7), us = b.readUInt32LE(p + 11), name = '', dir = '', crc = -1, data = 0, ext = 0, extEnd = 0, mode: number | undefined, mtime: number | undefined;
    if (lv > 3) { notes.push(`en-tête de niveau ${lv} inconnu`); break; }
    if (lv <= 1) {
      const nl = b[p + 21], raw = b.subarray(p + 22, p + 22 + nl);
      name = jp(raw.includes(0) ? raw.subarray(0, raw.indexOf(0)) : raw);
      data = p + b[p] + 2;
      if (data >= p + 24 + nl) crc = b.readUInt16LE(p + 22 + nl);
      if (lv === 1) { ext = data - 2; extEnd = -1; }
      const d = b.readUInt32LE(p + 15);
      mtime = Date.UTC((d >>> 25) + 1980, ((d >>> 21) & 15) - 1, (d >>> 16) & 31, (d >>> 11) & 31, (d >>> 5) & 63, (d & 31) * 2) / 1000;
    } else { crc = b.readUInt16LE(p + 21); mtime = b.readUInt32LE(p + 15); if (lv === 2) { data = p + b.readUInt16LE(p); ext = p + 24; extEnd = data; } else { data = p + b.readUInt32LE(p + 24); ext = p + 28; extEnd = data; } }
    if (ext) {
      const w = lv === 3 ? 4 : 2, rd = (q: number) => (q + w > b.length ? 0 : lv === 3 ? b.readUInt32LE(q) : b.readUInt16LE(q));
      let q = ext, n = rd(q), tot = 0;
      q += w;
      while (n > w && q + n - w <= b.length) {
        const t = b[q], d = b.subarray(q + 1, q + n - w);
        if (t === 1) name = jp(d); else if (t === 2) dir = d.toString('latin1').replace(/\xff/g, '/'); else if (t === 0x44) name = d.toString('utf16le'); else if (t === 0x45) dir = d.toString('utf16le').replace(/￿/g, '/'); else if (t === 0x50 && d.length >= 2) mode = d.readUInt16LE(0); else if (t === 0x42 && d.length >= 16) { cs = Number(d.readBigUInt64LE(0)); us = Number(d.readBigUInt64LE(8)); } else if (t === 0x54 && d.length >= 4) mtime = d.readUInt32LE(0);
        tot += n;
        q += n - w;
        n = rd(q);
        q += w;
      }
      if (lv === 1) { data += tot; cs -= tot; }
    }
    if (data <= p || cs < 0) { notes.push('en-tête abîmé'); break; }
    const path = (dir ? (dir.endsWith('/') ? dir : `${dir}/`) : '') + name.replace(/\\/g, '/'), at = data, csz = cs, want = us, c0 = crc, bar = path.indexOf('|'), isLink = mode !== undefined && (mode & 0xf000) === 0xa000;
    entries.push({ path: isLink && bar > 0 ? path.slice(0, bar) : path, size: us, dir: m === '-lhd-' && !isLink, link: isLink && bar > 0 ? path.slice(bar + 1) : undefined, method: m.slice(1, 4), mode, mtime, read: () => {
      if (m === '-lhd-') return none();
      const raw = b.subarray(at, at + csz);
      let d: Buffer;
      if (m === '-lh0-' || m === '-lz4-') d = raw.subarray(0, want); else if (LHM[m]) d = lzh(raw, want, LHM[m]); else throw new C.CodecError(`LHA : méthode ${m} non prise en charge`);
      if (c0 >= 0 && crc16(d) !== c0) throw new C.CodecError(`${path} : somme de contrôle fausse`);
      return d;
    } });
    p = data + cs;
  }
  return { type: 'lha', entries, notes };
}
// ---------- ARJ ----------
export function arj(b: Buffer): Archive {
  const entries: Entry[] = [], notes: string[] = [];
  let p = b.indexOf(Buffer.from([0x60, 0xea]));
  for (let first = true; p >= 0 && p + 4 <= b.length && b.readUInt16LE(p) === 0xea60; first = false) {
    const n = b.readUInt16LE(p + 2);
    if (!n) break;
    const h = p + 4, fh = b[h], flags = b[h + 4], method = b[h + 5], type = b[h + 6], cs = b.readUInt32LE(h + 12), us = b.readUInt32LE(h + 16), crc = b.readUInt32LE(h + 20), ne = b.indexOf(0, h + fh), name = b.toString('latin1', h + fh, ne), d = b.readUInt32LE(h + 8);
    let q = h + n + 4;
    for (let k = 0; k < 64 && q + 2 <= b.length; k++) { const x = b.readUInt16LE(q); q += 2; if (!x) break; q += x + 4; }
    if (first) { notes.push(name || 'ARJ'); p = q; continue; }
    const at = q;
    entries.push({ path: name.replace(/\\/g, '/'), size: us, dir: type === 3, encrypted: !!(flags & 1) || undefined, method: `méthode ${method}`, mtime: Date.UTC((d >>> 25) + 1980, ((d >>> 21) & 15) - 1, (d >>> 16) & 31, (d >>> 11) & 31, (d >>> 5) & 63, (d & 31) * 2) / 1000, read: () => {
      if (type === 3) return none();
      if (flags & 1) throw new C.CodecError('ARJ : entrée chiffrée');
      if (flags & 12) throw new C.CodecError('ARJ : fichier réparti sur plusieurs volumes');
      const raw = b.subarray(at, at + cs), r = method === 0 ? raw : method <= 3 ? lzh(raw, us, { dict: 15, np: 17, pbit: 5 }) : method === 4 ? arjFast(raw, us) : (() => { throw new C.CodecError(`ARJ : méthode ${method}`); })();
      if (crc32(r) !== crc) throw new C.CodecError(`${name} : somme de contrôle fausse`);
      return r;
    } });
    p = q + cs;
  }
  return { type: 'arj', entries, notes };
}
// ---------- XAR, pbzx ----------
export function pbzx(b: Buffer): Buffer {
  const out: Buffer[] = [];
  for (let p = 12; p + 16 <= b.length;) { const n = Number(b.readBigUInt64BE(p + 8)), d = b.subarray(p + 16, p + 16 + n); if (p + 16 + n > b.length) throw new C.CodecError('pbzx : données tronquées'); out.push(d[0] === 0xfd && d[1] === 0x37 ? C.xz(d) : d); p += 16 + n; }
  return Buffer.concat(out);
}
export function xar(b: Buffer): Archive {
  const hs = b.readUInt16BE(4), cl = Number(b.readBigUInt64BE(8)), ul = Number(b.readBigUInt64BE(16));
  if (ul > 1 << 28) throw new C.CodecError('XAR : table trop grande');
  const toc = C.inflateTolerant(b.subarray(hs, hs + cl), 'zlib').toString('utf8'), heap = hs + cl, root = parseXml(toc), entries: Entry[] = [], notes: string[] = [];
  const top = root.name === 'xar' ? root : child(root, 'xar'), tn = child(top, 'toc') ?? child(root, 'toc');
  const num = (n: XNode | undefined, k: string) => { const t = child(n, k)?.text.trim(); return t ? Number(t) : 0; };
  const walk = (n: XNode, path: string, d: number): void => {
    if (d > 64 || entries.length > 300_000) return;
    for (const f of childrenOf(n, 'file')) {
      const nm = child(f, 'name'), raw = nm?.text ?? 'sans nom', name = nm?.attrs.enctype === 'base64' ? Buffer.from(raw, 'base64').toString('utf8') : raw, q = path ? `${path}/${name}` : name, type = child(f, 'type')?.text.trim() ?? 'file', data = child(f, 'data'), mode = child(f, 'mode') ? parseInt(child(f, 'mode')!.text, 8) : undefined;
      if (type === 'directory') entries.push({ path: q, size: 0, dir: true, mode, read: none });
      else if (type === 'symlink') entries.push({ path: q, size: 0, link: child(f, 'link')?.text ?? '', mode, read: none });
      else {
        const off = num(data, 'offset'), len = num(data, 'length'), size = num(data, 'size'), enc = child(data, 'encoding')?.attrs.style ?? '';
        entries.push({ path: q, size, mode, method: enc.replace('application/', ''), read: () => { const r = b.subarray(heap + off, heap + off + len); if (!len) return none(); if (/gzip/.test(enc)) return C.inflateTolerant(r, 'zlib'); if (/bzip2/.test(enc)) return C.bunzip2(r); if (/x-xz/.test(enc)) return C.xz(r); if (/lzma/.test(enc)) return r[0] === 0xfd ? C.xz(r) : C.lzmaAlone(r); return r; } });
      }
      walk(f, q, d + 1);
    }
  };
  if (tn) walk(tn, '', 0); else notes.push('table des matières illisible');
  return { type: 'xar', entries, notes };
}
// ---------- Apple Archive ----------
export function appleArchive(b: Buffer): Archive {
  let d = b;
  const tag = b.toString('latin1', 0, 4);
  if (/^pbz[e4xbz-]$/.test(tag)) { // conteneur compressé par blocs
    const out: Buffer[] = [];
    for (let p = 12; p + 16 <= b.length;) { const un = Number(b.readBigUInt64BE(p)), n = Number(b.readBigUInt64BE(p + 8)), x = b.subarray(p + 16, p + 16 + n); out.push(n === un ? x : isLzfse(x) ? lzfse(x) : tag === 'pbzz' ? C.inflateTolerant(x, 'zlib') : tag === 'pbzx' ? C.xz(x) : tag === 'pbz4' ? C.lz4Block(x, un) : (() => { throw new C.CodecError('Apple Archive : bloc'); })()); p += 16 + n; }
    d = Buffer.concat(out);
  }
  const entries: Entry[] = [], notes: string[] = [];
  for (let p = 0; p + 6 <= d.length;) {
    const mg = d.toString('latin1', p, p + 4);
    if (mg !== 'AA01' && mg !== 'YAA1') break;
    const hs = d.readUInt16LE(p + 4), e = p + hs, f: Record<string, any> = {}, blobs: { k: string; n: number }[] = [];
    if (hs < 6) break;
    for (let q = p + 6; q + 4 <= e;) {
      const k = d.toString('latin1', q, q + 3), t = d[q + 3];
      q += 4;
      if (t === 0x2a) f[k] = true;
      else if (t >= 0x31 && t <= 0x38) { const n = t - 0x30; f[k] = n === 8 ? Number(d.readBigUInt64LE(q)) : d.readUIntLE(q, n); q += n; }
      else if (t >= 0x41 && t <= 0x43) { const n = [2, 4, 8][t - 0x41], v = n === 8 ? Number(d.readBigUInt64LE(q)) : d.readUIntLE(q, n); blobs.push({ k, n: v }); q += n; }
      else if (t === 0x50) { const n = d.readUInt16LE(q); f[k] = d.toString('utf8', q + 2, q + 2 + n); q += 2 + n; }
      else if (t >= 0x46 && t <= 0x4a) q += [4, 20, 32, 48, 64][t - 0x46]; else if (t === 0x53) q += 8; else if (t === 0x54) q += 12; else break;
    }
    let at = e, data: Buffer | null = null;
    for (const x of blobs) { if (x.k === 'DAT') data = d.subarray(at, at + x.n); at += x.n; }
    const typ = f.TYP ? String.fromCharCode(f.TYP) : 'F', path = String(f.PAT ?? '');
    if (path && typ !== 'M') entries.push({ path, size: data?.length ?? 0, dir: typ === 'D', link: f.LNK, mode: f.MOD, read: () => data ?? none() });
    p = at;
  }
  if (!entries.length) notes.push('aucune entrée lisible');
  return { type: 'aar', entries, notes };
}
// ---------- WARC ----------
export function warc(b: Buffer): Archive {
  const entries: Entry[] = [];
  for (let p = b.indexOf('WARC/', 0, 'latin1'), n = 0; p >= 0 && n < 100_000; n++) {
    const e = b.indexOf('\r\n\r\n', p, 'latin1');
    if (e < 0) break;
    const h = Object.fromEntries(b.toString('utf8', p, e).split('\r\n').slice(1).map((l) => [l.slice(0, l.indexOf(':')).toLowerCase(), l.slice(l.indexOf(':') + 1).trim()])), len = Number(h['content-length'] ?? 0), at = e + 4, type = h['warc-type'] ?? '?';
    let from = at;
    if (type === 'response' && b.toString('latin1', at, at + 5) === 'HTTP/') { const x = b.indexOf('\r\n\r\n', at, 'latin1'); if (x > 0 && x < at + len) from = x + 4; }
    const uri = (h['warc-target-uri'] ?? `enregistrement${n}`).replace(/^<|>$/g, '').replace(/^\w+:\/\//, '').replace(/[?#].*$/, '');
    entries.push({ path: `${type}/${uri.replace(/\/$/, '/index')}`, size: at + len - from, method: h['content-type'], read: () => b.subarray(from, at + len) });
    p = b.indexOf('WARC/', at + len, 'latin1');
  }
  return { type: 'warc', entries, notes: [] };
}
// ---------- Chiffrement ZIP ----------
const CT = Uint32Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
/** Chiffrement d'origine de PKZIP ; « check » est l'octet de vérification attendu. */
export function zipCrypto(raw: Buffer, pw: string, check: number): Buffer {
  const k = new Uint32Array([0x12345678, 0x23456789, 0x34567890]), up = (c: number) => { k[0] = CT[(k[0] ^ c) & 255] ^ (k[0] >>> 8); k[1] = (Math.imul(k[1] + (k[0] & 255), 134775813) + 1) >>> 0; k[2] = CT[(k[2] ^ (k[1] >>> 24)) & 255] ^ (k[2] >>> 8); };
  for (const c of Buffer.from(pw, 'utf8')) up(c);
  const out = Buffer.alloc(raw.length);
  for (let i = 0; i < raw.length; i++) { const t = (k[2] | 2) & 0xffff, c = raw[i] ^ ((Math.imul(t, t ^ 1) >>> 8) & 255); out[i] = c; up(c); }
  if (out[11] !== check) throw new C.CodecError('ZIP : mot de passe incorrect');
  return out.subarray(12);
}
/** AES de WinZip (AE-1, AE-2). */
export function zipAes(raw: Buffer, pw: string, strength: number): Buffer {
  const kl = [0, 16, 24, 32][strength], sl = kl / 2, dk = pbkdf2Sync(Buffer.from(pw, 'utf8'), raw.subarray(0, sl), 1000, kl * 2 + 2, 'sha1');
  if (!raw.subarray(sl, sl + 2).equals(dk.subarray(kl * 2))) throw new C.CodecError('ZIP : mot de passe incorrect');
  const data = raw.subarray(sl + 2, raw.length - 10), mac = createHmac('sha1', dk.subarray(kl, kl * 2)).update(data).digest().subarray(0, 10);
  if (!mac.equals(raw.subarray(raw.length - 10))) throw new C.CodecError('ZIP : authentification fausse');
  // Compteur petit-boutiste commençant à 1
  const n = Math.ceil(data.length / 16), ctr = Buffer.alloc(n * 16);
  for (let i = 0; i < n; i++) { ctr.writeUInt32LE((i + 1) >>> 0, i * 16); ctr.writeUInt32LE(Math.floor((i + 1) / 2 ** 32), i * 16 + 4); }
  const c = createCipheriv(`aes-${kl * 8}-ecb` as any, dk.subarray(0, kl), null);
  c.setAutoPadding(false);
  const ks = c.update(ctr), out = Buffer.alloc(data.length);
  for (let i = 0; i < data.length; i++) out[i] = data[i] ^ ks[i];
  return out;
}
