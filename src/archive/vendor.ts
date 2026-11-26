// Micrologiciels de constructeurs : Netgear, D-Link, Xiaomi, EnGenius, HP, Instar, Moxa, Tesla/Marvell, Airoha, QNX, Qualcomm, Xamarin.
import { createDecipheriv } from 'node:crypto';
import * as C from './codecs.ts';
import { lzo1x } from './fs.ts';
import type { Archive, Entry } from './archive.ts';

const z = (b: Buffer, o: number, n: number) => b.toString('utf8', o, o + n).replace(/\0.*/s, '');
const part = (path: string, b: Buffer, at: number, n: number, method?: string): Entry => ({ path, size: n, method, read: () => { const d = b.subarray(at, at + n); if (d.length < n) throw new C.CodecError('données tronquées'); return d; } });
const aes = (key: Buffer, iv: Buffer, d: Buffer): Buffer => { const c = createDecipheriv(`aes-${key.length * 8}-cbc`, key, iv); c.setAutoPadding(false); return Buffer.concat([c.update(d.subarray(0, d.length & ~15)), c.final()]); };

// ---------- Reconnaissance ----------
/** Conteneur de constructeur reconnu par son en-tête : type et description. */
export function vendorKind(b: Buffer): { type: string; desc: string } | null {
  if (b.length < 24) return null;
  const s = b.toString('latin1', 0, 16), u = (o: number) => b.readUInt32BE(o);
  if (s.startsWith('BNEG') && b.readUInt32LE(4) === 1 && b.readUInt32LE(8) === 1) return { type: 'fw-bneg', desc: 'Micrologiciel Instar (BNEG)' };
  if (s.startsWith('XALZ') && b.readUInt32LE(8) > 0) return { type: 'xalz', desc: 'Assemblage Xamarin compressé (XALZ)' };
  if (b.length < 64) return null;
  if (u(0) === 0x2a23245e && u(4) >= 40 && u(4) < 256) return { type: 'fw-chk', desc: 'Micrologiciel Netgear (CHK)' };
  if (u(0) === 0xdeafbead && (b[4] === 0x86 || b[4] === 0x87)) return { type: 'fw-deafbead', desc: 'Micrologiciel D-Link (DEAFBEAD)' };
  if (s.startsWith('encrpted_img')) return { type: 'fw-encrpted', desc: 'Micrologiciel D-Link chiffré (encrpted_img)' };
  if (/^[CF]PKG/.test(s) && u(4) === 0x01000000) return { type: 'fw-fpkg', desc: 'Micrologiciel D-Link (FPKG)' };
  if (s.startsWith('SHRS') && b.length > 0x6dc) return { type: 'fw-shrs', desc: 'Micrologiciel D-Link chiffré (SHRS)' };
  if (b.length > 0x80 && u(0x5c) === 0x12345678 && b.toString('latin1', 0x60, 0x63) === 'all') return { type: 'fw-engenius', desc: 'Micrologiciel EnGenius' };
  if (s.startsWith('ibdl')) return { type: 'fw-bdl', desc: 'Lot de micrologiciels HP (BDL)' };
  if (s.startsWith('ipkg') && b.readUInt16LE(4) === 1) return { type: 'fw-ipkg', desc: 'Paquet de micrologiciel HP (IPKG)' };
  if (s.startsWith('BNEG') && b.readUInt32LE(4) === 1 && b.readUInt32LE(8) === 1) return { type: 'fw-bneg', desc: 'Micrologiciel Instar (BNEG)' };
  if (u(0) === 0x504b0307) return { type: 'fw-instarhd', desc: 'Micrologiciel Instar HD (ZIP modifié)' };
  if (s.startsWith('*FRM') && b.readUInt16LE(12) === 0x60) return { type: 'fw-moxa', desc: 'Micrologiciel Moxa (FRM)' };
  if (/^HDR[12]/.test(s) && b.readUInt32LE(4) > 48 && b.readUInt32LE(4) <= b.length) return { type: 'fw-xiaomi', desc: 'Micrologiciel Xiaomi' };
  if (s.startsWith('SBFH') && b.readUInt32LE(4) === 0x11c) return { type: 'fw-sbfh', desc: 'Micrologiciel Tesla / Marvell (SBFH)' };
  if (b.length > 0x120 && b[0xff] === 0xff && b[0x20] === 0xff && b.readUInt32LE(0x100) === 0x000a0011 && b[0x104] < 3 && b[0x105] < 3) return { type: 'fw-airoha', desc: 'Micrologiciel Airoha' };
  if (s.startsWith('iwlyfmbp') && b[14] <= 1) return { type: 'fw-qnx', desc: 'Fichier compressé QNX (deflate)' };
  if (s.startsWith('XALZ')) return { type: 'xalz', desc: 'Assemblage Xamarin compressé (XALZ)' };
  if (b.readUInt16LE(0) === 3 && b.readUInt16LE(2) === 2 && b.readUInt32LE(4) === 0x1000 && b.readUInt32LE(8) > 0 && b.readUInt32LE(8) <= b.length && b.readUInt32LE(12) >= b.readUInt32LE(8)) return { type: 'fw-qcalzma', desc: 'Micrologiciel Qualcomm (LZMA)' };
  if (b.length > 0xa0 && /^wap[a-z0-9_.]+$/i.test(z(b, 0, 32)) && (u(32) === 0x21030820 || u(32) === 0x20080321)) return { type: 'fw-wrgg', desc: 'Micrologiciel Alpha Networks / D-Link (WRGG)' };
  if (ALPHA[b.toString('hex', 0, 4)]) return { type: 'fw-alpha', desc: `Micrologiciel D-Link chiffré (${ALPHA[b.toString('hex', 0, 4)][0]})` };
  if (b.length > 74 && b.toString('latin1', b.length - 74, b.length - 68) === 'icpnas' && b.readUInt32LE(b.length - 68) <= b.length - 74) return { type: 'fw-qnap', desc: 'Micrologiciel QNAP chiffré' };
  if (s.startsWith('MINIFS\0\0')) return { type: 'minifs', desc: 'Système de fichiers MiniFS' };
  if (s.startsWith('partclone-image\0')) return { type: 'partclone', desc: 'Image partclone' };
  if (s.startsWith('btrfs-stream\0')) return { type: 'btrfsstream', desc: 'Flux « btrfs send »' };
  if (/^#!\/bin\/sh\n#(V2\.0 |L3\.0\n|Z4\.0 )/.test(b.toString('latin1', 0, 24))) return { type: 'uzip', desc: 'Image FreeBSD uzip' };
  return null;
}
// Modèle D-Link d'après les quatre premiers octets chiffrés : signature, clé, vecteur (publiés)
const ALPHA: Record<string, [string, string, string]> = {
  '35666f68': ['wapac25_dlink.2015_dap1665', 'EfCHXytwsC6F0zsedwZc+9vDbCjE3ge4', 'ggPy917jwESpnfXm'], '6801ccfb': ['wapac28_dlink.2015_dap1720', 'qBiz6o/1RVQTtJBd3FS7FDbqogE8yoBm', 'EfDMqWWxHCOhEqgY'], 'df8c390d': ['wrgac43s_dlink.2015_dir822c1', 'KNpsEntCcsep1jdFIs3wnXySKRGNCGmf', 'uph587JdKHrtAUlr'], 'f52aa0b4': ['wrgac65_dlink.2015_dir842', 'xQYoRZeD726UAbRb846kO7TeNw8eZa6u', 'zufEbNF3kUafxFiE'], '21ddda00': ['wrgac65_dlink.2015_dir842EU', 'xQYoRZeD726UAbRb846kO7TeNw8eZa6u', 'zufEbNF3kUafxFiE'], 'e313005b': ['wrgac05_dlob.hans_dir850l', 'BIuS1CVMEQG+0pUeE99jnR+vLlLd9unr', 'f3+odwHhmJL1ceW1'], '0a14e424': ['wrgac25_dlink.2013gui_dir850l', 'qQehHMEmEPQ5izL+cabn8bNHZXHjkp6W', 'Mmb+IKQgnO8OuF4b'], '4c1b95af': ['wrgac37_dlink.2013gui_dir859', 'KY0H9R2PDL3eu1J4uCVd1CK7BJ7vF1kc', 'qbStAzIRvWeQHz5U'],
};
const mangle = (sig: string, d: string): Buffer => { const s = Buffer.from(sig, 'latin1'); return Buffer.from(Buffer.from(d, 'latin1').map((v, i) => v ^ ((i + 1) % 0xfc) ^ s[i % s.length])); };
const alphaDecrypt = (sig: string, key: string, iv: string, d: Buffer) => aes(mangle(sig, key), mangle(sig, iv), d);

/** UCL NRV2B, octets. */
export function nrv2b(b: Buffer): Buffer {
  const out: number[] = [];
  let p = 0, bb = 0, bc = 0, last = 1;
  const byte = () => { if (p >= b.length) throw new C.CodecError('UCL : données tronquées'); return b[p++]; }, bit = () => { if (!bc) { bb = byte(); bc = 8; } return (bb >> --bc) & 1; };
  for (;;) {
    while (bit()) out.push(byte());
    let o = 1;
    do o = o * 2 + bit(); while (!bit());
    if (o === 2) o = last;
    else { o = (o - 3) * 256 + byte(); if (o === 0xffffffff) break; last = ++o; }
    let n = bit() * 2 + bit();
    if (!n) { n = 1; do n = n * 2 + bit(); while (!bit()); n += 2; }
    if (o > 0xd00) n++;
    let s = out.length - o;
    if (s < 0) throw new C.CodecError('UCL : distance invalide');
    for (let i = 0; i <= n; i++) out.push(out[s++]);
    if (out.length > 1 << 28) throw new C.CodecError('UCL : sortie trop grande');
  }
  return Buffer.from(out);
}
/** Chiffrement des micrologiciels QNAP (variante de PC1). */
function qnapDecrypt(d: Buffer, secret: string): Buffer {
  const sec = [...Buffer.from(secret, 'latin1')], n = sec.length >> 1, prom = (c: number) => (c < 0x80 ? c : c - 0x101);
  if (n % 2 === 0) sec.push(0);
  const lcg = (x: number) => (Math.imul(0x4e35, x) + 1) & 0xffff, tab: [number, number][][] = [];
  for (let a = 0; a < 256; a++) { let st = 0; tab.push(Array.from({ length: n }, (_, i) => { const x = st ^ ((prom(sec[2 * i] ^ a) << 8) + (sec[2 * i + 1] ^ a)), y = lcg(x), w = Math.imul(0x15a, x) & 0xffff; st = y; return [w, y] as [number, number]; })); }
  let acc = 0, y = 0, zz = 0;
  const out = Buffer.alloc(d.length);
  for (let k = 0; k < d.length; k++) { const tt = tab[acc]; let res = 0; for (let i = 0; i < n; i++) { const yy = y, t2 = tt[i][1]; y = tt[i][0]; zz = (y + yy + Math.imul(0x4e35, zz + i)) & 0xffff; res ^= t2 ^ zz; } const r = (d[k] ^ (res >> 8) ^ (res & 255)) & 255; out[k] = r; acc ^= r; }
  return out;
}
export function vendorArchive(type: string, b: Buffer): Archive | null {
  const entries: Entry[] = [], notes: string[] = [], le = (o: number) => b.readUInt32LE(o), be = (o: number) => b.readUInt32BE(o), l64 = (o: number) => Number(b.readBigUInt64LE(o)), whole = (name: string, f: () => Buffer, size = 0): Archive => ({ type, entries: [{ path: name, size, read: f }], notes });
  switch (type) {
    case 'fw-chk': { const h = be(4), k = be(24), r = be(28); notes.push(`carte ${z(b, 40, h - 40)}`); if (k) entries.push(part('kernel', b, h, k)); if (r) entries.push(part('rootfs', b, h + k, r)); break; }
    case 'fw-deafbead': for (let p = 4; p + 3 <= b.length && (b[p] === 0x86 || b[p] === 0x87);) { const n = b.readUInt16LE(p + 1), nm = z(b, p + 3, n).replace(/^\/+/, ''), dir = b[p] === 0x86; p += 3 + n; if (dir) { entries.push({ path: nm, size: 0, dir: true, read: () => Buffer.alloc(0) }); continue; } const sz = le(p), at = p + 4; entries.push({ path: nm, size: 0, method: 'gzip', read: () => C.inflateTolerant(b.subarray(at, at + sz), 'gzip') }); p = at + sz; } break;
    case 'fw-encrpted': return whole('image.ubi', () => { const d = aes(Buffer.from('he9-4+M!)d6=m~we1,q2a3d1n&2*Z^%8', 'latin1'), Buffer.from('J%1iQl8$=lm-;8AE', 'latin1'), b.subarray(16)), head = Buffer.from('55424923010000000000000000000000', 'hex'); const out = Buffer.from(d); for (let p = 0; p + 16 <= out.length; p += 0x20000) head.copy(out, p); return out; }, b.length - 16);
    case 'fw-fpkg': for (let p = be(8); p + 28 <= b.length && be(p) === 28;) { const sz = be(p + 8), nm = z(b, p + 12, 16).trim(); entries.push(part(nm || `fichier${entries.length}`, b, p + 28, sz, `type 0x${b.readUInt16BE(p + 4).toString(16)}`)); p += 28 + sz; } break;
    case 'fw-shrs': { const n = be(8); return whole('image.bin', () => aes(Buffer.from('c05fbf1936c99429ce2a0781f08d6ad8', 'hex'), b.subarray(12, 28), b.subarray(0x6dc)).subarray(0, be(4) || undefined), n); }
    case 'fw-engenius': { const key = Buffer.from('ac783c9ecf67b359', 'hex'), ml = be(0x84), at = 0x88 + ml, ref = b.indexOf(key), len = be(32); notes.push(`modèle ${z(b, 0x88, ml)}`, `version ${z(b, 12, 20)}`); return whole('image.bin', () => { const o = Buffer.from(b.subarray(at, Math.max(at, Math.min(b.length, len)))); for (let i = 0; i < o.length; i++) o[i] ^= key[(((at + i - ref) % 8) + 8) % 8]; return o; }, Math.max(0, len - at)); }
    case 'fw-bdl': { const at = le(8), n = le(16); notes.push(z(b, 32, 256), z(b, 288, 256)); for (let i = 0; i < n && i < 4096; i++) entries.push(part(`ipkg${String(i).padStart(3, '0')}`, b, l64(at + i * 16), l64(at + i * 16 + 8))); break; }
    case 'fw-ipkg': { const at = le(8), n = le(16); notes.push(z(b, 32, 256), z(b, 288, 256)); for (let i = 0; i < n && i < 4096; i++) { const o = at + i * 276; entries.push(part(z(b, o, 256).replace(/[\\/]/g, '_'), b, l64(o + 256), l64(o + 264))); } break; }
    case 'fw-bneg': { const a = le(12), c = le(16); entries.push(part('part1', b, 20, a), part('part2', b, 20 + a, c)); break; }
    case 'fw-instarhd': return whole('image.zip', () => { const o = Buffer.from(b); for (const [f, t] of [['504b0307', '504b0304'], ['504b0509', '504b0506'], ['504b0108', '504b0102']]) { const F = Buffer.from(f, 'hex'), T = Buffer.from(t, 'hex'); for (let i = o.indexOf(F); i >= 0; i = o.indexOf(F, i + 4)) T.copy(o, i); } return o; }, b.length);
    case 'fw-moxa': {
      const n = b.readUInt16LE(14);
      for (let i = 0; i < n && i < 64; i++) {
        const o = 64 + i * 16, t = le(o), at = le(o + 4), sz = le(o + 8);
        if (t === 1) entries.push(part('firmware.bin', b, at, sz));
        else if (t === 2) {
          const ft = at + le(at + 48), fh = b.readUInt16LE(at + 56) || 64, cnt = b.readUInt16LE(at + 58) || b.readUInt16LE(at + 66);
          notes.push(`appareil ${z(b, at, 32)}`);
          for (let k = 0; k < cnt && k < 10_000; k++) { const e = ft + k * fh, nm = z(b, e, 48), len = le(e + 56), off = at + le(e + 60); if (nm && off < at + sz) entries.push({ path: nm.replace(/^\/+/, ''), size: 0, read: () => { const d = b.subarray(off, Math.min(at + sz, off + len)); return d[0] === 0x1f && d[1] === 0x8b ? C.inflateTolerant(d, 'gzip') : d; } }); }
        }
      }
      break;
    }
    case 'fw-xiaomi': { const v2 = b[3] === 0x32, at = v2 ? 48 : 16; if (v2) notes.push(`appareil ${z(b, 16, 8)}`, `région ${z(b, 24, 8)}`); for (let i = 0; i < 8; i++) { const o = le(at + i * 4); if (!o) break; if (le(o) !== 0xbabe) throw new C.CodecError('Xiaomi : bloc'); entries.push(part(z(b, o + 16, 32) || `bloc${i}`, b, o + 48, le(o + 8), `type ${b.readUInt16LE(o + 12)}`)); } break; }
    case 'fw-sbfh': { const hs = le(4), m = 0x11c, list = Array.from({ length: Math.min(le(m + 12), 9) }, (_, q) => { const o = m + 20 + q * 20; return { at: hs + le(o + 4), sz: le(o + 8), va: le(o + 12) }; }), base = list.reduce((a, x) => Math.min(a, x.va), 0xffffffff), end = list.reduce((a, x) => Math.max(a, x.va + x.sz), 0); return whole(`firmware_${base.toString(16).padStart(8, '0')}.bin`, () => { if (end - base > 1 << 28) throw new C.CodecError('SBFH : segments'); const o = Buffer.alloc(end - base); for (const x of list) b.copy(o, x.va - base, x.at, x.at + x.sz); return o; }, end - base); }
    case 'fw-airoha': {
      const comp = b[0x104], off = le(0x106), sz = le(0x10a);
      let p = 0x10e;
      for (let g = 0; g < 64 && b.readUInt16LE(p) !== 0x12; g++) p += 4 + b.readUInt16LE(p + 2);
      const n = le(p + 4), secs = Array.from({ length: Math.min(n, 1024) }, (_, i) => ({ src: le(p + 8 + i * 12), sz: le(p + 12 + i * 12), dst: le(p + 16 + i * 12) }));
      if (comp === 2) { notes.push('charge chiffrée (AES)'); entries.push(part('firmware.encrypted.bin', b, off, sz)); break; }
      const base = secs.reduce((a, s) => Math.min(a, s.dst), 0xffffffff), end = secs.reduce((a, s) => Math.max(a, s.dst + s.sz), 0);
      return whole(`firmware_${base.toString(16).padStart(8, '0')}.bin`, () => { const raw = b.subarray(off, off + sz), d = comp === 1 ? (raw[0] === 0xfd ? C.xz(raw) : C.lzmaAlone(raw)) : raw, o = Buffer.alloc(Math.min(end - base, 1 << 28)); for (const s of secs) d.copy(o, s.dst - base, s.src, s.src + s.sz); return o; }, end - base);
    }
    case 'fw-qnx': { const us = b.readInt32LE(8), ct = b[14]; return whole('contenu', () => { const out: Buffer[] = []; let p = 16; for (;;) { const nx = b.readUInt16LE(p + 2), un = b.readUInt16LE(p + 6); if (!nx) break; if (nx < 8) throw new C.CodecError('QNX : bloc'); const d = b.subarray(p + 8, p + nx); out.push(ct === 0 ? lzo1x(d, un || 65536) : nrv2b(d)); p += nx; } return Buffer.concat(out); }, us); }
    case 'xalz': return whole('assemblage.dll', () => C.lz4Block(b.subarray(12), le(8)), le(8));
    case 'fw-qcalzma': return whole('contenu', () => C.lzmaUntil(b.subarray(16, 16 + le(8)), (le(0) >>> 16) * 45 + (le(0) & 0xffff), le(12)), le(12));
    case 'fw-qnap': { const f = b.length - 74, n = le(f + 6), dev = z(b, f + 10, 16), ver = z(b, f + 26, 16); notes.push(`appareil ${dev}`, `version ${ver}`, z(b, f + 42, 16)); const nas = b.readUInt32BE(0) === 0xf57b4703 || /^QNAPNAS/.test(dev); return whole('image.bin', () => { for (const sec of nas ? [`QNAPNASVERSION${ver[0] ?? ''}`, dev] : [dev, `QNAPNASVERSION${ver[0] ?? ''}`]) { const head = qnapDecrypt(b.subarray(0, 16), sec); if ((head[0] === 0x1f && head[1] === 0x8b) || sec === dev) return Buffer.concat([qnapDecrypt(b.subarray(0, n), sec), b.subarray(n, f)]); } return Buffer.concat([qnapDecrypt(b.subarray(0, n), dev), b.subarray(n, f)]); }, f); }
    case 'fw-wrgg': { const sig = z(b, 0, 32), enc = b.subarray(0xa0); notes.push(`signature ${sig}`); const head = enc.subarray(0, 4).toString('hex'); if (['5d000080', 'd00dfeed', '10ec7a0d'].includes(head)) { entries.push(part('image.bin', b, 0xa0, b.length - 0xa0)); break; } return whole('image.bin', () => alphaDecrypt(sig, 'oVhq0hvXHdfaGFLdubM4/QvuVHdKee7v', '0BO5nlYankuVBe4s', enc), enc.length); }
    case 'fw-alpha': { const k = ALPHA[b.toString('hex', 0, 4)]; notes.push(k[0]); return whole('image.bin', () => alphaDecrypt(k[0], k[1], k[2], b), b.length); }
    default: return null;
  }
  return { type, entries, notes: notes.filter(Boolean) };
}
