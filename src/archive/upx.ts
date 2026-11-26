// Dépaquetage statique UPX : ELF (reconstitué à l'identique) et PE (image mémoire remise en fichier), sans exécution.
import * as C from './codecs.ts';
import { adler32 } from './crc.ts';
import type { Archive } from './archive.ts';

export const isUpx = (b: Buffer): boolean => { const i = b.indexOf('UPX!', 0, 'latin1'); return i > 0 && (isElfHead(b) ? i < 4096 || b.lastIndexOf('UPX!', undefined, 'latin1') > b.length - 64 : b.indexOf('UPX0', 0, 'latin1') > 0 || b.indexOf('UPX1', 0, 'latin1') > 0 || i < 4096); };
const isElfHead = (b: Buffer) => b.readUInt32BE(0) === 0x7f454c46;
// ---------- Décompression ----------
/** Famille NRV2 : B, D ou E ; octets de commande lus par paquets de 8 ou 32 bits. */
function nrv(b: Buffer, size: number, kind: 'b' | 'd' | 'e', word: 8 | 16 | 32): Buffer {
  const out = Buffer.alloc(size);
  let p = 0, o = 0, bb = 0, bc = 0, last = 1;
  const byte = () => { if (p >= b.length) throw new C.CodecError('NRV : données tronquées'); return b[p++]; };
  const bit = (): number => { if (!bc) { if (word === 8) bb = byte(); else if (word === 16) { bb = byte(); bb |= byte() << 8; } else { if (p + 4 > b.length) throw new C.CodecError('NRV : données tronquées'); bb = b.readUInt32LE(p); p += 4; } bc = word; } bc--; return (bb >>> bc) & 1; };
  for (;;) {
    while (bit()) { if (o >= size) throw new C.CodecError('NRV : débordement'); out[o++] = byte(); }
    let d = 1, n: number;
    if (kind === 'b') do { d = d * 2 + bit(); if (d > 0x2000000) throw new C.CodecError('NRV : distance'); } while (!bit());
    else for (;;) { d = d * 2 + bit(); if (bit()) break; d = (d - 1) * 2 + bit(); if (d > 0x2000000) throw new C.CodecError('NRV : distance'); }
    let low = -1;
    if (d === 2) { d = last; if (kind !== 'b') low = bit(); }
    else {
      d = (d - 3) * 256 + byte();
      if (d === 0xffffffff) break;
      if (kind === 'b') last = ++d;
      else { low = d % 2 ? 0 : 1; d = Math.floor(d / 2); last = ++d; }
    }
    if (kind === 'b') { n = bit() * 2 + bit(); if (!n) { n = 1; do n = n * 2 + bit(); while (!bit()); n += 2; } if (d > 0xd00) n++; }
    else if (kind === 'd') { n = low * 2 + bit(); if (!n) { n = 1; do n = n * 2 + bit(); while (!bit()); n += 2; } if (d > 0x500) n++; }
    else { if (low) n = 1 + bit(); else if (bit()) n = 3 + bit(); else { n = 1; do n = n * 2 + bit(); while (!bit()); n += 3; } if (d > 0x500) n++; }
    if (d > o) throw new C.CodecError('NRV : distance invalide');
    if (o + n + 1 > size) throw new C.CodecError('NRV : débordement');
    for (let i = 0; i <= n; i++, o++) out[o] = out[o - d];
  }
  if (o !== size) throw new C.CodecError(`NRV : ${o} octets sur ${size}`);
  return out;
}
/** Méthodes d'UPX : 2, 3, 4 NRV2B ; 5, 6, 7 NRV2D ; 8, 9, 10 NRV2E (mots 32, 8, 16 bits) ; 14 LZMA ; 15 deflate. */
function decompress(d: Buffer, method: number, size: number): Buffer {
  if (method === 14) { const p = d[0] & 7, lp = d[1] >> 4, lc = d[1] & 15; return C.lzmaRaw(d.subarray(2), (p * 5 + lp) * 9 + lc, size); }
  if (method === 15) return C.inflateTolerant(d, 'raw').subarray(0, size);
  const k = method >= 2 && method <= 4 ? 'b' : method >= 5 && method <= 7 ? 'd' : method >= 8 && method <= 10 ? 'e' : null;
  if (!k) throw new C.CodecError(`UPX : méthode ${method} non prise en charge`);
  return nrv(d, size, k, [2, 5, 8].includes(method) ? 32 : [4, 7, 10].includes(method) ? 16 : 8);
}
// ---------- Filtres ----------
/** Adresses d'appel rendues relatives (filtres 0x16 à 0x49 de x86, 0x50 ARM, 0x52 ARM64…). */
function unfilter(b: Buffer, id: number, cto: number, base = 0): void {
  if (!id) return;
  const n = b.length;
  if (id === 0x49 || id === 0x46 || id === 0x26 || id === 0x24 || id === 0x25) {
    // CTO : le premier octet de l'adresse porte la marque ; le reste est l'adresse absolue en gros-boutiste
    const jcc = id === 0x49;
    let lastcall = 0;
    for (let i = 0; i + 5 <= n;) {
      const c = b[i], hit = c === 0xe8 || (id !== 0x24 && c === 0xe9) || (id === 0x25 && c === 0xe9) || (jcc && i > 0 && i !== lastcall && b[i - 1] === 0x0f && c >= 0x80 && c <= 0x8f);
      if (!hit || (id === 0x24 && c !== 0xe8) || (id === 0x25 && c !== 0xe9)) { i++; continue; }
      if (b[i + 1] === cto) { const v = ((b.readUInt32BE(i + 1) - (cto * 0x1000000)) >>> 0) - i - 1 - base; b.writeInt32LE(v | 0, i + 1); i += 5; lastcall = i; } else i++;
    }
    return;
  }
  if (id >= 0x11 && id <= 0x19) { // sans marque : petit-boutiste simple
    for (let i = 0; i + 5 <= n;) { const c = b[i]; if (c === 0xe8 || (id !== 0x11 && id !== 0x14 && c === 0xe9)) { const v = id >= 0x14 ? b.readUInt32BE(i + 1) : b.readUInt32LE(i + 1); b.writeInt32LE((v - i - 1) | 0, i + 1); i += 5; } else i++; }
    return;
  }
  if (id === 0x50 || id === 0x51) { const be = id === 0x51; for (let i = 0; i + 4 <= n; i += 4) { const w = be ? b.readUInt32BE(i) : b.readUInt32LE(i); if (((w >>> 24) & 0x0f) !== 0x0b) continue; const v = ((w & 0xff000000) | ((w - (i >>> 2)) & 0xffffff)) >>> 0; if (be) b.writeUInt32BE(v, i); else b.writeUInt32LE(v, i); } return; }
  if (id === 0x52) { for (let i = 0; i + 4 <= n; i += 4) { const w = b.readUInt32LE(i); if (((w >>> 26) & 0x1f) === 5) b.writeUInt32LE(((w & 0xfc000000) | ((w - (i >>> 2)) & 0x3ffffff)) >>> 0, i); } return; }
  if (id === 0xd0 || id === 0xd1) { for (let i = 0; i + 4 <= n; i += 4) { const w = b.readUInt32BE(i); if (w >>> 26 === 18 && (w & 3) === 1) b.writeUInt32BE(((w & 0xfc000003) | (((w & 0x3fffffc) - i) & 0x3fffffc)) >>> 0, i); } return; }
  throw new C.CodecError(`UPX : filtre 0x${id.toString(16)} non pris en charge`);
}

// ---------- ELF ----------
const adlerAdd = (seed: number, d: Buffer): number => { let a = seed & 0xffff, c = seed >>> 16; for (let i = 0; i < d.length;) { const e = Math.min(d.length, i + 3800); for (; i < e; i++) { a += d[i]; c += a; } a %= 65521; c %= 65521; } return ((c << 16) | a) >>> 0; };
interface Seg { off: number; filesz: number; flags: number; type: number }
function unpackElf(b: Buffer): { data: Buffer; note: string } {
  const is64 = b[4] === 2, le = b[5] === 1, u16 = (x: Buffer, o: number) => (le ? x.readUInt16LE(o) : x.readUInt16BE(o)), u32 = (x: Buffer, o: number) => (le ? x.readUInt32LE(o) : x.readUInt32BE(o)), pt = (x: Buffer, o: number) => (is64 ? Number(le ? x.readBigUInt64LE(o) : x.readBigUInt64BE(o)) : u32(x, o));
  // l_info suit les en-têtes de programme du fichier paqueté
  const magic = b.indexOf('UPX!', 0, 'latin1');
  if (magic < 4) throw new C.CodecError('UPX : en-tête absent');
  let p = magic + 8;
  const ver = b[magic + 6], fsize = u32(b, p + 4), bsize = u32(b, p + 8);
  p += 12;
  if (!fsize || fsize > 1 << 30 || !bsize) throw new C.CodecError('UPX : taille annoncée');
  const out = Buffer.alloc(fsize);
  let first: { id: number; cto: number; m: number } | null = null, sum = 1, seen = new Set<number>();
  /** Lit des blocs jusqu'à produire « want » octets. */
  const extent = (want: number): Buffer => {
    const parts: Buffer[] = [];
    let n = 0;
    while (n < want) {
      if (p + 12 > b.length) throw new C.CodecError('UPX : blocs tronqués');
      const un = u32(b, p), cp = u32(b, p + 4), m = b[p + 8], ft = b[p + 9], cto = b[p + 10];
      if (!un || cp > un || p + 12 + cp > b.length || un > bsize + 4096) throw new C.CodecError('UPX : bloc');
      const raw = b.subarray(p + 12, p + 12 + cp), d = cp < un ? Buffer.from(decompress(raw, m, un)) : Buffer.from(raw);
      first ??= { id: ft, cto, m };
      if (ft) seen.add(ft);
      if (ft && cp < un) unfilter(d, ft, cto);
      parts.push(d);
      sum = adlerAdd(sum, d);
      n += un;
      p += 12 + cp;
    }
    return Buffer.concat(parts);
  };
  const hs = u32(b, p), head = extent(hs), phoff = pt(head, is64 ? 32 : 28), phn = u16(head, is64 ? 56 : 44), phs = u16(head, is64 ? 54 : 42);
  if (!isElfHead(head) || phoff + phn * phs > head.length) throw new C.CodecError('UPX : en-tête ELF d’origine');
  head.copy(out, 0);
  const segs: Seg[] = Array.from({ length: phn }, (_, i) => { const o = phoff + i * phs; return { type: u32(head, o), flags: u32(head, o + (is64 ? 4 : 24)), off: pt(head, o + (is64 ? 8 : 4)), filesz: pt(head, o + (is64 ? 32 : 16)) }; }).filter((s) => s.type === 1);
  const place = (off: number, n: number) => { if (n <= 0) return; const d = extent(n); d.copy(out, off, 0, Math.min(d.length, Math.max(0, out.length - off))); };
  const left = new Map<Seg, [number, number]>();
  for (const s of segs) { const a = s.off === 0 ? Math.min(head.length, s.filesz) : 0; left.set(s, [s.off + a, s.filesz - a]); }
  for (const s of segs) { const [a, n] = left.get(s)!; place(a, n); }
  // Espaces entre segments et fin du fichier : rangés après le chargeur (dont l_info donne la taille)
  const lsize = u16(b, magic + 4), gaps = segs.map((s) => { const e = s.off + s.filesz, nx = segs.reduce((m, x) => (x !== s && x.off >= e && x.off < m ? x.off : m), fsize); return [e, nx - e] as [number, number]; }).filter((g) => g[1] > 0);
  const saved = p;
  let note = '';
  for (const start of [((saved + 3) & ~3) + lsize, saved, (saved + 3) & ~3]) { p = start; try { for (const [e, n] of gaps) place(e, n); note = ''; break; } catch { note = ' ; espaces entre segments non retrouvés (sections absentes)'; } }
  // En-tête final : somme Adler-32 des données d'origine
  let check = '';
  for (let q = b.lastIndexOf('UPX!', undefined, 'latin1'); q > 0; q = b.lastIndexOf('UPX!', q - 1, 'latin1')) if (q + 32 <= b.length && u32(b, q + 24) === fsize) { check = u32(b, q + (b[q + 5] >= 128 ? 16 : 8)) === sum ? ', somme de contrôle vérifiée' : ', somme de contrôle différente'; break; }
  return { data: out, note: `UPX ${ver}, méthode ${first!.m}${seen.size ? `, filtre ${[...seen].map((x) => '0x' + x.toString(16)).join(' ')}` : ''}${check}${note}` };
}

// ---------- PE ----------
interface Pack { at: number; version: number; format: number; method: number; level: number; uadler: number; cadler: number; ulen: number; clen: number; ufile: number; filter: number; cto: number; size: number }
function packHeader(b: Buffer): Pack | null {
  for (let i = b.indexOf('UPX!', 0, 'latin1'); i >= 0 && i < 0x2000; i = b.indexOf('UPX!', i + 4, 'latin1')) {
    const version = b[i + 4], format = b[i + 5], method = b[i + 6], level = b[i + 7];
    if (version < 10 || version > 20 || method < 2 || method > 15) continue;
    return { at: i, version, format, method, level, uadler: b.readUInt32LE(i + 8), cadler: b.readUInt32LE(i + 12), ulen: b.readUInt32LE(i + 16), clen: b.readUInt32LE(i + 20), ufile: b.readUInt32LE(i + 24), filter: b[i + 28], cto: b[i + 29], size: 32 };
  }
  return null;
}
interface Sec { name: string; vs: number; va: number; rs: number; ro: number }
function unpackPe(b: Buffer): { data: Buffer; note: string } {
  const h = packHeader(b), pe = b.readUInt32LE(60), notes: string[] = [];
  if (!h) throw new C.CodecError('UPX : en-tête absent');
  const n = b.readUInt16LE(pe + 6), os = b.readUInt16LE(pe + 20), opt = pe + 24, is64 = b.readUInt16LE(opt) === 0x20b, dirAt = is64 ? 112 : 96, secs: Sec[] = Array.from({ length: n }, (_, k) => { const o = opt + os + k * 40; return { name: b.toString('latin1', o, o + 8).replace(/\0.*/s, ''), vs: b.readUInt32LE(o + 8), va: b.readUInt32LE(o + 12), rs: b.readUInt32LE(o + 16), ro: b.readUInt32LE(o + 20) }; });
  if (n < 2) throw new C.CodecError('UPX : sections');
  /** Octet du fichier paqueté à une adresse relative. */
  const at = (rva: number): number => { const x = secs.find((q) => rva >= q.va && rva < q.va + Math.max(q.vs, q.rs)); return x ? x.ro + rva - x.va : -1; }, idir = (k: number): [number, number] => [b.readUInt32LE(opt + dirAt + k * 8), b.readUInt32LE(opt + dirAt + k * 8 + 4)];
  const cstr = (o: number) => { const e = b.indexOf(0, o); return b.toString('latin1', o, e < 0 ? o : e); };
  // Les données compressées sont dans la section UPX1 : leur somme de contrôle donne leur début exact
  const raw = b.subarray(secs[1].ro, secs[1].ro + secs[1].rs);
  let comp: Buffer | null = null;
  for (let o = 0; o + h.clen <= raw.length && o < 4096; o++) if (adler32(raw.subarray(o, o + h.clen)) === h.cadler) { comp = raw.subarray(o, o + h.clen); break; }
  const img = Buffer.from(decompress(comp ?? raw.subarray(0, h.clen), h.method, h.ulen)), okAdler = adler32(img) === h.uadler;
  const tail = img.readUInt32LE(img.length - 4);
  if (tail < 0x40 || tail + 64 > img.length || img.toString('latin1', tail, tail + 4) !== 'PE\0\0') throw new C.CodecError('UPX : en-têtes d’origine absents');
  const oh = Buffer.from(img.subarray(tail)), on = oh.readUInt16LE(6), oos = oh.readUInt16LE(20), osec = Array.from({ length: on }, (_, k) => { const o = 24 + oos + k * 40; return { o, vs: oh.readUInt32LE(o + 8), va: oh.readUInt32LE(o + 12), rs: oh.readUInt32LE(o + 16) }; });
  if (!on || on > 96) throw new C.CodecError('UPX : sections d’origine');
  const rvamin = osec[0].va, total = Math.max(oh.readUInt32LE(24 + 56) - rvamin, img.length), mem = Buffer.alloc(total), odir = (k: number): [number, number] => [oh.readUInt32LE(24 + dirAt + k * 8), oh.readUInt32LE(24 + dirAt + k * 8 + 4)];
  img.copy(mem, 0);
  const cbase = oh.readUInt32LE(24 + 20) - rvamin, csize = oh.readUInt32LE(24 + 4);
  if (h.filter) { try { unfilter(mem.subarray(cbase, Math.min(mem.length, cbase + csize)), h.filter, h.cto, cbase); } catch (e: any) { notes.push(e.message); } }
  let p = tail + 24 + oos + on * 40;
  const guard = (what: string, f: () => void) => { try { f(); } catch (e: any) { notes.push(`${what} : ${e instanceof RangeError || e?.code === 'ERR_OUT_OF_RANGE' ? 'illisible' : e.message}`); } };
  // ---- Imports : descripteurs, noms et tables reconstruits à leur place d'origine
  const imp = odir(1), pimp = idir(1);
  let libs = 0, funcs = 0;
  if (imp[0] && imp[1] > 20) guard('imports', () => {
    const imdata = img.readUInt32LE(p), inames = img.readUInt32LE(p + 4), ps = is64 ? 8 : 4, base = at(pimp[0]);
    p += 8;
    let im = imp[0] - rvamin, q = imdata, sdll = 0, count = 0;
    for (let z = imdata; img.readUInt32LE(z); z++) { sdll += cstr(base + img.readUInt32LE(z)).length + 1; count++; for (z += 8; img[z];) z += img[z] === 1 ? img.indexOf(0, z + 1) - z + 1 : img[z] === 0xff ? 3 : 5; }
    let dll = im + (count + 1) * 20, nm = inames || dll + sdll + (sdll & 1);
    const nm0 = nm;
    for (; img.readUInt32LE(q); q++) {
      const name = cstr(base + img.readUInt32LE(q)), iat = img.readUInt32LE(q + 4) + rvamin;
      if (inames) { mem.write(name + '\0', dll, 'latin1'); mem.writeUInt32LE(dll + rvamin, im + 12); dll += name.length + 1; }
      else { const d = mem.readUInt32LE(im + 12); if (d > rvamin && d - rvamin + name.length < mem.length) mem.write(name + '\0', d - rvamin, 'latin1'); else { mem.write(name + '\0', dll, 'latin1'); mem.writeUInt32LE(dll + rvamin, im + 12); dll += name.length + 1; } }
      mem.writeUInt32LE(iat, im + 16);
      if (!mem.readUInt32LE(im)) mem.writeUInt32LE(iat, im);
      let t = iat - rvamin;
      const put = (v: number, ord = false) => { if (is64) mem.writeBigUInt64LE(BigInt(v) | (ord ? 1n << 63n : 0n), t); else mem.writeUInt32LE((v | (ord ? 0x80000000 : 0)) >>> 0, t); t += ps; funcs++; };
      for (q += 8; img[q];) {
        if (img[q] === 1) { const e = img.indexOf(0, q + 1); if (e < 0) throw new C.CodecError('UPX : noms d’imports tronqués'); const sname = img.toString('latin1', q + 1, e); if (inames) { if ((nm - nm0) & 1) nm++; mem.writeUInt16LE(0, nm); mem.write(sname + '\0', nm + 2, 'latin1'); put(nm + rvamin); nm += 3 + sname.length; } else { const cur = is64 ? Number(mem.readBigUInt64LE(t) & 0x7fffffffn) : mem.readUInt32LE(t) & 0x7fffffff; if (cur > rvamin && cur - rvamin + 2 + sname.length < mem.length) mem.write(sname + '\0', cur - rvamin + 2, 'latin1'); t += ps; funcs++; } q = e + 1; }
        else if (img[q] === 0xff) { put(img.readUInt16LE(q + 1), true); q += 3; }
        else { const o = base + img.readUInt32LE(q + 1); if (is64) mem.writeBigUInt64LE(b.readBigUInt64LE(o), t); else mem.writeUInt32LE(b.readUInt32LE(o), t); t += ps; funcs++; q += 5; }
      }
      if (t + ps <= mem.length) mem.fill(0, t, t + ps);
      im += 20;
      libs++;
    }
  });
  // ---- Relocalisations : pointeurs rangés en gros-boutiste, sans l'adresse de base
  const rel = odir(5), flags = oh.readUInt16LE(22);
  let relocs = 0;
  if (rel[0] && rel[1] > 8 && !(flags & 1) && !(b.readUInt16LE(pe + 22) & 1)) guard('relocalisations', () => {
    const start = img.readUInt32LE(p);
    p += 5;
    const ib = is64 ? oh.readBigUInt64LE(24 + 24) : BigInt(oh.readUInt32LE(24 + 28)), list: number[] = [];
    let jc = -4;
    for (let q = start; img[q]; q++) { if (img[q] < 0xf0) jc += img[q]; else { let d = (img[q] & 15) * 65536 + img.readUInt16LE(q + 1); q += 2; if (!d) { d = img.readUInt32LE(q + 1); q += 4; } jc += d; } if (jc < 0 || jc + 8 > mem.length) throw new C.CodecError('position hors de l’image'); list.push(jc); }
    for (const o of list) { if (is64) mem.writeBigUInt64LE(BigInt.asUintN(64, img.readBigUInt64BE(o) + ib + BigInt(rvamin)), o); else mem.writeUInt32LE(Number((BigInt(img.readUInt32BE(o)) + ib + BigInt(rvamin)) & 0xffffffffn), o); }
    relocs = list.length;
    // Table .reloc régénérée par page
    const out: Buffer[] = [], pages = new Map<number, number[]>();
    for (const o of list) { const a = o + rvamin, g = a & ~0xfff; pages.set(g, [...(pages.get(g) ?? []), a & 0xfff]); }
    for (const [g, l] of [...pages].sort((x, y) => x[0] - y[0])) { const c = l.length + (l.length & 1), x = Buffer.alloc(8 + c * 2); x.writeUInt32LE(g, 0); x.writeUInt32LE(x.length, 4); l.sort((x2, y2) => x2 - y2).forEach((v, k) => x.writeUInt16LE(((is64 ? 10 : 3) << 12) | v, 8 + k * 2)); out.push(x); }
    const tab = Buffer.concat(out), ro = rel[0] - rvamin;
    if (ro + tab.length <= mem.length) { tab.copy(mem, ro); oh.writeUInt32LE(tab.length, 24 + dirAt + 5 * 8 + 4); }
  });
  // ---- Exports : restés en clair dans le fichier paqueté, recopiés à leur place d'origine
  const ex = odir(0), pex = idir(0);
  let exports = 0;
  if (ex[1] && pex[1] && ex[0] !== pex[0]) guard('exports', () => {
    const e = at(pex[0]), nf = b.readUInt32LE(e + 20), nn = b.readUInt32LE(e + 24), fa = at(b.readUInt32LE(e + 28)), na = at(b.readUInt32LE(e + 32)), oa = at(b.readUInt32LE(e + 36)), o0 = ex[0] - rvamin, name = cstr(at(b.readUInt32LE(e + 12)));
    const names = Array.from({ length: nn }, (_, k) => cstr(at(b.readUInt32LE(na + k * 4))));
    let o = o0 + 40;
    const d = Buffer.from(b.subarray(e, e + 40)), T = { f: o, n: o + nf * 4, o: o + nf * 4 + nn * 4 };
    o = T.o + nn * 2;
    const str = (x: string) => { const q = o; mem.write(x + '\0', o, 'latin1'); o += x.length + 1; return q + rvamin; };
    d.writeUInt32LE(str(name), 12); d.writeUInt32LE(T.f + rvamin, 28); d.writeUInt32LE(T.n + rvamin, 32); d.writeUInt32LE(T.o + rvamin, 36);
    for (let k = 0; k < nf; k++) { const v = b.readUInt32LE(fa + k * 4); mem.writeUInt32LE(v >= pex[0] && v < pex[0] + pex[1] ? str(cstr(at(v))) : v, T.f + k * 4); }
    for (let k = 0; k < nn; k++) { mem.writeUInt32LE(str(names[k]), T.n + k * 4); mem.writeUInt16LE(b.readUInt16LE(oa + k * 2), T.o + k * 2); }
    d.copy(mem, o0);
    exports = nf;
  });
  // ---- Ressources laissées en clair : chaque donnée est précédée de son adresse d'origine
  const rs = odir(2), prs = idir(2);
  let res = 0;
  if (rs[1] && prs[1]) guard('ressources', () => {
    const base = at(prs[0]), o0 = rs[0] - rvamin, tree = Buffer.from(b.subarray(base, base + prs[1]));
    let dirEnd = 0;
    const walk = (o: number, d: number): void => { if (d > 4 || o + 16 > tree.length) return; const c = tree.readUInt16LE(o + 12) + tree.readUInt16LE(o + 14); dirEnd = Math.max(dirEnd, o + 16 + c * 8); for (let k = 0; k < c; k++) { const e = o + 16 + k * 8, nmv = tree.readUInt32LE(e), v = tree.readUInt32LE(e + 4); if (nmv & 0x80000000) { const so = nmv & 0x7fffffff; if (so + 2 <= tree.length) dirEnd = Math.max(dirEnd, so + 2 + tree.readUInt16LE(so) * 2); } if (v & 0x80000000) walk(v & 0x7fffffff, d + 1); else { const rva = tree.readUInt32LE(v), sz = tree.readUInt32LE(v + 4); dirEnd = Math.max(dirEnd, v + 16); if (rva > prs[0] && rva < prs[0] + prs[1]) { const src = at(rva), orig = b.readUInt32LE(src - 4); if (orig >= rvamin && orig - rvamin + sz <= mem.length) { b.copy(mem, orig - rvamin, src, src + sz); tree.writeUInt32LE(orig, v); res++; } } } } };
    walk(0, 0);
    if (o0 + dirEnd <= mem.length && mem.readUInt32LE(o0 + 12) === 0) tree.copy(mem, o0, 0, Math.min(dirEnd, tree.length));
  });
  // ---- Remise en fichier, chaque section à sa taille utile
  const fa = oh.readUInt32LE(24 + 36) || 0x200, hdr = Math.ceil((pe + 24 + oos + on * 40) / fa) * fa, head = Buffer.alloc(hdr), parts: Buffer[] = [];
  b.copy(head, 0, 0, Math.min(pe, hdr));
  let ro = hdr;
  osec.forEach((x, k) => {
    const a = x.va - rvamin, size = Math.max(0, Math.min(Math.max(x.vs, x.rs), (osec[k + 1]?.va ?? total + rvamin) - x.va, mem.length - a));
    let e = a + size;
    while (e > a && !mem[e - 1]) e--;
    const len = Math.ceil((e - a) / fa) * fa;
    oh.writeUInt32LE(len, x.o + 16);
    oh.writeUInt32LE(len ? ro : 0, x.o + 20);
    if (len) { const d = Buffer.alloc(len); mem.copy(d, 0, a, e); parts.push(d); ro += len; }
  });
  oh.writeUInt32LE(hdr, 24 + 60);
  oh.writeUInt32LE(0, 24 + dirAt + 4 * 8); oh.writeUInt32LE(0, 24 + dirAt + 4 * 8 + 4); // signature : le fichier a changé
  oh.copy(head, pe, 0, Math.min(oh.length, 24 + oos + on * 40));
  return { data: Buffer.concat([head, ...parts]), note: `UPX ${h.version}, méthode ${h.method}, filtre 0x${h.filter.toString(16)}${okAdler ? ', somme de contrôle vérifiée' : ', somme de contrôle FAUSSE'}, ${funcs} imports de ${libs} bibliothèques${relocs ? `, ${relocs} relocalisations` : ''}${exports ? `, ${exports} exports` : ''}${res ? `, ${res} ressources` : ''}${notes.length ? ' ; ' + notes.join(' ; ') : ''}` };
}
export function upx(b: Buffer): { data: Buffer; note: string } { return isElfHead(b) ? unpackElf(b) : unpackPe(b); }
export function upxArchive(b: Buffer): Archive { const r = upx(b); return { type: 'upx', entries: [{ path: isElfHead(b) ? 'original.elf' : 'original.exe', size: r.data.length, method: 'UPX', read: () => r.data }], notes: [r.note] }; }
