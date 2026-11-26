// Conteneurs d'applications et de jeux : UnityFS, PAK, VPK, WAD, WXAPKG, ROM NDS, NSP/XCI, aide CHM, installeurs NSIS, images WIM.
import * as C from './codecs.ts';
import { Lzx, xpressHuff } from './lz.ts';
import type { Archive, Entry } from './archive.ts';

const none = () => Buffer.alloc(0), LIM = 2 ** 31 - 4096, n64 = (b: Buffer, o: number, le = true) => Number(le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o));
const z = (b: Buffer, o: number, n: number) => b.toString('latin1', o, o + n).replace(/\0.*/s, '');
// ---------- Unity ----------
export function unityFs(b: Buffer): Archive {
  let p = b.indexOf(0) + 1;
  const ver = b.readUInt32BE(p), str = () => { const e = b.indexOf(0, p); if (e < 0) throw new C.CodecError('en-tête tronqué'); const s = b.toString('latin1', p, e); p = e + 1; return s; };
  p += 4;
  const gen = str(), rev = str();
  p += 8;
  const cs = b.readUInt32BE(p), us = b.readUInt32BE(p + 4), fl = b.readUInt32BE(p + 8);
  p += 12;
  if (ver >= 7) p = (p + 15) & ~15;
  const dec = (raw: Buffer, size: number, k: number): Buffer => (k === 0 ? raw : k === 1 ? C.lzmaRaw(raw.subarray(5), raw[0], size) : k === 2 || k === 3 ? C.lz4Block(raw, size) : (() => { throw new C.CodecError(`Unity : compression ${k}`); })());
  const at = fl & 0x80 ? b.length - cs : p, info = dec(b.subarray(at, at + cs), us, fl & 0x3f);
  if (!(fl & 0x80)) p += cs;
  if (fl & 0x200) p = (p + 15) & ~15;
  let q = 16;
  const blocks = Array.from({ length: info.readInt32BE(q) }, (_, i) => ({ u: info.readUInt32BE(q + 4 + i * 10), c: info.readUInt32BE(q + 8 + i * 10), f: info.readUInt16BE(q + 12 + i * 10) }));
  q += 4 + blocks.length * 10;
  const n = info.readInt32BE(q), entries: Entry[] = [];
  q += 4;
  let data: Buffer | null = null;
  const all = (): Buffer => { if (data) return data; let o = p; const parts: Buffer[] = []; for (const k of blocks) { parts.push(dec(b.subarray(o, o + k.c), k.u, k.f & 0x3f)); o += k.c; } return (data = Buffer.concat(parts)); };
  for (let i = 0; i < n && i < 100_000; i++) { const off = n64(info, q, false), size = n64(info, q + 8, false), e = info.indexOf(0, q + 20), path = info.toString('utf8', q + 20, e); entries.push({ path, size, read: () => all().subarray(off, off + size) }); q = e + 1; }
  return { type: 'unityfs', entries, notes: [`Unity ${gen} (${rev})`] };
}
// ---------- Jeux classiques ----------
export function quakePak(b: Buffer): Archive { const at = b.readUInt32LE(4), n = Math.floor(b.readUInt32LE(8) / 64), entries: Entry[] = []; for (let i = 0; i < n; i++) { const e = at + i * 64, o = b.readUInt32LE(e + 56), s = b.readUInt32LE(e + 60); entries.push({ path: z(b, e, 56), size: s, read: () => b.subarray(o, o + s) }); } return { type: 'pak', entries, notes: [] }; }
export function doomWad(b: Buffer): Archive { const n = b.readUInt32LE(4), at = b.readUInt32LE(8), entries: Entry[] = []; let map = ''; for (let i = 0; i < n && i < 200_000; i++) { const e = at + i * 16, o = b.readUInt32LE(e), s = b.readUInt32LE(e + 4), nm = z(b, e + 8, 8); if (/^(E\dM\d|MAP\d\d)$/.test(nm)) map = nm; else if (!/^(THINGS|LINEDEFS|SIDEDEFS|VERTEXES|SEGS|SSECTORS|NODES|SECTORS|REJECT|BLOCKMAP|BEHAVIOR)$/.test(nm)) map = ''; entries.push({ path: map && nm !== map ? `${map}/${nm}` : nm, size: s, read: () => b.subarray(o, o + s) }); } return { type: 'wad', entries, notes: [b.toString('latin1', 0, 4)] }; }
export function valveVpk(b: Buffer): Archive {
  const ver = b.readUInt32LE(4), ts = b.readUInt32LE(8), hs = ver === 2 ? 28 : 12, entries: Entry[] = [];
  let p = hs, other = 0;
  const str = () => { const e = b.indexOf(0, p); if (e < 0 || entries.length > 500_000) throw new C.CodecError('VPK : table des noms tronquée'); const s = b.toString('utf8', p, e); p = e + 1; return s; };
  for (let ext = str(); ext && p < hs + ts; ext = str()) for (let dir = str(); dir; dir = str()) for (let f = str(); f; f = str()) { const pre = b.readUInt16LE(p + 4), ai = b.readUInt16LE(p + 6), off = b.readUInt32LE(p + 8), len = b.readUInt32LE(p + 12), pa = p + 18; p += 18 + pre; if (ai !== 0x7fff && len) other++; entries.push({ path: `${dir === ' ' ? '' : `${dir}/`}${f}${ext === ' ' ? '' : `.${ext}`}`, size: pre + len, method: ai === 0x7fff ? undefined : `archive ${String(ai).padStart(3, '0')}`, read: () => { if (ai !== 0x7fff && len) throw new C.CodecError(`contenu dans l’archive _${String(ai).padStart(3, '0')}.vpk`); return Buffer.concat([b.subarray(pa, pa + pre), b.subarray(hs + ts + off, hs + ts + off + len)]); } }); }
  return { type: 'vpk', entries, notes: [`version ${ver}`, ...(other ? [`${other} fichiers dans d’autres archives`] : [])] };
}
export function wxapkg(b: Buffer): Archive { const n = b.readUInt32BE(14), entries: Entry[] = []; let p = 18; for (let i = 0; i < n && i < 100_000; i++) { const l = b.readUInt32BE(p), nm = b.toString('utf8', p + 4, p + 4 + l), o = b.readUInt32BE(p + 4 + l), s = b.readUInt32BE(p + 8 + l); entries.push({ path: nm.replace(/^\/+/, ''), size: s, read: () => b.subarray(o, o + s) }); p += 12 + l; } return { type: 'wxapkg', entries, notes: [] }; }
export function ndsRom(b: Buffer): Archive {
  const u = (o: number) => b.readUInt32LE(o), entries: Entry[] = [], part = (path: string, o: number, s: number) => { if (s && o + s <= b.length) entries.push({ path, size: s, read: () => b.subarray(o, o + s) }); };
  part('arm9.bin', u(0x20), u(0x2c)); part('arm7.bin', u(0x30), u(0x3c)); part('entete.bin', 0, 0x200); part('banniere.bin', u(0x68), u(0x68) ? 0x840 : 0);
  const fnt = u(0x40), fat = u(0x48), nf = u(0x4c) / 8, walk = (id: number, path: string, d: number): void => { const e = fnt + (id & 0xfff) * 8; let p = fnt + u(e), f = b.readUInt16LE(e + 4); for (let g = 0; g < 20_000 && d < 32; g++) { const t = b[p++]; if (!t) break; const l = t & 0x7f, nm = b.toString('latin1', p, p + l); p += l; const q = path ? `${path}/${nm}` : nm; if (t & 0x80) { const sub = b.readUInt16LE(p); p += 2; entries.push({ path: `data/${q}`, size: 0, dir: true, read: none }); walk(sub, q, d + 1); } else { if (f < nf) part(`data/${q}`, u(fat + f * 8), u(fat + f * 8 + 4) - u(fat + f * 8)); f++; } } };
  try { if (fnt) walk(0xf000, '', 0); } catch { /* table des noms illisible */ }
  return { type: 'nds', entries, notes: [z(b, 0, 12)] };
}
export function pfs0(b: Buffer, base = 0, prefix = '', hfs = false): Archive {
  const n = b.readUInt32LE(base + 4), ss = b.readUInt32LE(base + 8), es = hfs ? 64 : 24, st = base + 16 + n * es, data = st + ss, entries: Entry[] = [], notes: string[] = [];
  for (let i = 0; i < n && i < 10_000; i++) { const e = base + 16 + i * es, o = data + n64(b, e), s = n64(b, e + 8), nm = z(b, st + b.readUInt32LE(e + 16), 512); if (b.toString('latin1', o, o + 4) === 'HFS0') { const a = pfs0(b, o, `${prefix}${nm}/`, true); entries.push(...a.entries); } else entries.push({ path: prefix + nm, size: s, read: () => b.subarray(o, o + s) }); }
  return { type: hfs ? 'xci' : 'pfs0', entries, notes };
}
export const xci = (b: Buffer): Archive => pfs0(b, n64(b, 0x130), '', true);
// ---------- Aide CHM ----------
export function chm(b: Buffer): Archive {
  const dir = n64(b, 0x48), content = b.readUInt32LE(4) >= 3 ? n64(b, 0x58) : n64(b, 0x48) + n64(b, 0x50), cs = b.readUInt32LE(dir + 16), first = b.readUInt32LE(dir + 32), hl = b.readUInt32LE(dir + 8);
  interface F { path: string; sec: number; off: number; len: number }
  const list: F[] = [];
  for (let c = first, g = 0; c !== 0xffffffff && g < 100_000; g++) {
    const at = dir + hl + c * cs;
    if (b.toString('latin1', at, at + 4) !== 'PMGL') break;
    const end = at + cs - b.readUInt32LE(at + 4);
    let p = at + 20;
    const enc = () => { let v = 0; for (let i = 0; i < 9; i++) { const x = b[p++]; v = v * 128 + (x & 127); if (!(x & 128)) break; } return v; };
    while (p < end) { const l = enc(), path = b.toString('utf8', p, p + l); p += l; list.push({ path, sec: enc(), off: enc(), len: enc() }); }
    c = b.readUInt32LE(at + 16);
  }
  const get = (n: string) => list.find((f) => f.path === n), raw = (f: F) => b.subarray(content + f.off, content + f.off + f.len);
  let cache: Buffer | null = null;
  const section = (): Buffer => {
    if (cache) return cache;
    const C0 = get('::DataSpace/Storage/MSCompressed/Content'), K = get('::DataSpace/Storage/MSCompressed/ControlData'), R = list.find((f) => /ResetTable$/.test(f.path));
    if (!C0 || !K || !R) throw new C.CodecError('CHM : section compressée absente');
    const k = raw(K), r = raw(R), v = k.readUInt32LE(8), unit = v === 2 ? 0x8000 : 1, win = k.readUInt32LE(16) * unit, ri = k.readUInt32LE(12) * unit, per = k.readUInt32LE(20) || 1, total = n64(r, 16), clen = n64(r, 24), bl = n64(r, 32), n = r.readUInt32LE(4), to = r.readUInt32LE(12), every = Math.max(1, Math.floor(ri / (win / 2)) * per);
    if (total > LIM) throw new C.CodecError('CHM : contenu trop volumineux');
    const out = Buffer.alloc(total), src = b.subarray(content + C0.off, content + C0.off + C0.len), bits = Math.round(Math.log2(win));
    for (let i = 0; i < n; i += every) {
      const size = Math.min(total - i * bl, every * bl);
      if (size <= 0) break;
      const lz = new Lzx(bits, size);
      for (let j = i; j < Math.min(n, i + every); j++) { const a = n64(r, to + j * 8), e = j + 1 < n ? n64(r, to + (j + 1) * 8) : clen; lz.block(src, a, e, Math.min(bl, total - j * bl)); }
      lz.output.copy(out, i * bl);
    }
    return (cache = out);
  };
  const entries: Entry[] = list.filter((f) => f.path.startsWith('/') && f.path.length > 1).map((f) => (f.path.endsWith('/') ? { path: f.path.slice(1), size: 0, dir: true, read: none } : { path: f.path.slice(1), size: f.len, read: () => (f.sec === 0 ? raw(f) : section().subarray(f.off, f.off + f.len)) }));
  return { type: 'chm', entries, notes: [] };
}
// ---------- NSIS ----------
const NVAR = ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'R0', 'R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'R8', 'R9', 'CMDLINE', 'INSTDIR', 'OUTDIR', 'EXEDIR', 'LANGUAGE', 'TEMP', 'PLUGINSDIR', 'EXEPATH', 'EXEFILE', 'HWNDPARENT', '_CLICK', '_OUTDIR'];
export const nsisAt = (b: Buffer): number => { const i = b.indexOf(Buffer.from('efbeadde4e756c6c736f6674496e7374', 'hex')); return i >= 4 ? i - 4 : -1; };
export function nsis(b: Buffer): Archive {
  const f = nsisAt(b);
  if (f < 0) throw new C.CodecError('NSIS : signature absente');
  const hl = b.readUInt32LE(f + 20), total = b.readUInt32LE(f + 24), body = b.subarray(f + 28, Math.min(b.length, f + total)), notes: string[] = [];
  const isLzma = (d: Buffer, o = 0) => d[o] === 0x5d && d[o + 1] === 0 && d[o + 2] === 0 && d[o + 5] === 0;
  const dec = (d: Buffer, want: number): Buffer => { if (isLzma(d)) return C.lzmaRaw(d.subarray(5), d[0], want); if (d[0] <= 1 && isLzma(d, 1)) { const r = C.lzmaRaw(d.subarray(6), d[1], want); return d[0] ? C.bcjX86(r) : r; } if (d[0] === 0x31) return nsisBzip2(d, want); return C.inflateTolerant(d, 'raw'); };
  // Non solide : chaque bloc est précédé de sa taille ; solide : un seul flux
  const first = body.readUInt32LE(0);
  let head: Buffer, solid: Buffer | null = null, dataAt = 0, kind = '';
  const nm = (d: Buffer) => (isLzma(d) || (d[0] <= 1 && isLzma(d, 1)) ? 'LZMA' : d[0] === 0x31 ? 'bzip2' : 'deflate');
  if (isLzma(body) || (body[0] <= 1 && isLzma(body, 1))) { kind = 'LZMA solide'; solid = dec(body, -1); const n = solid.readUInt32LE(0); head = solid.subarray(4, 4 + n); dataAt = 4 + n; }
  else if (first & 0x80000000 && (first & 0x7fffffff) < body.length) { const n = first & 0x7fffffff, d = body.subarray(4, 4 + n); kind = nm(d); head = dec(d, hl); dataAt = 4 + n; }
  else if (first === hl) { head = body.subarray(4, 4 + hl); dataAt = 4 + hl; kind = 'sans compression'; }
  else { kind = `${nm(body)} solide`; solid = dec(body, -1); const n = solid.readUInt32LE(0); head = solid.subarray(4, 4 + n); dataAt = 4 + n; }
  if (head.length < 68) throw new C.CodecError('NSIS : en-tête');
  const blk = (i: number) => ({ at: head.readUInt32LE(4 + i * 8), n: head.readUInt32LE(8 + i * 8) }), ent = blk(2), strs = blk(3).at, uni = head.readUInt16LE(strs) === 0 && head.length > strs + 4 && (head[strs + 3] === 0 || head[strs + 2] === 0);
  /** Chaîne avec codes de variables, dossiers et langues. */
  const str = (o: number): string => {
    if (o & 0x80000000 || o < 0) return `$(langue${~o & 0xffff})`;
    let s = '';
    if (uni) for (let p = strs + o * 2; p + 2 <= head.length; p += 2) { const c = head.readUInt16LE(p); if (!c) break; if (c >= 1 && c <= 4 || (c >= 0xe000 && c <= 0xe003)) { const k = c >= 0xe000 ? [4, 3, 2, 1][c - 0xe000] : c, v = head.readUInt16LE(p += 2); s += k === 4 ? String.fromCharCode(v) : k === 3 ? `$${NVAR[(v & 0x7f) | ((v >> 1) & 0x3f80)] ?? 'v'}` : k === 2 ? `$DOSSIER${v & 0xff}` : '$(langue)'; } else s += String.fromCharCode(c); }
    else for (let p = strs + o; p < head.length; p++) { const c = head[p]; if (!c) break; if (c <= 4 || c >= 0xfc) { const k = c >= 0xfc ? [4, 3, 2, 1][c - 0xfc] : c, v = head.readUInt16LE(p + 1); p += 2; s += k === 4 ? String.fromCharCode(v & 255) : k === 3 ? `$${NVAR[(v & 0x7f) | ((v >> 1) & 0x3f80)] ?? 'v'}` : k === 2 ? `$DOSSIER${v & 0xff}` : '$(langue)'; } else s += String.fromCharCode(c); }
    return s;
  };
  const entries: Entry[] = [], script: string[] = [], used = new Set<string>();
  let out = '$INSTDIR';
  for (let i = 0; i < ent.n && i < 500_000; i++) {
    const e = ent.at + i * 28;
    if (e + 28 > head.length) break;
    const op = head.readUInt32LE(e), a = (k: number) => head.readInt32LE(e + 4 + k * 4);
    if (op === 11 && a(1)) { out = str(a(0)); script.push(`SetOutPath ${out}`); }
    else if (op === 11) script.push(`CreateDirectory ${str(a(0))}`);
    else if (op === 20) {
      const name = str(a(1)), at = dataAt + (a(2) >>> 0), full = (/^\$|^[A-Za-z]:/.test(name) ? name : `${out}\\${name}`).replace(/\\/g, '/').replace(/^\$/, '');
      script.push(`File ${full}`);
      let path = full;
      for (let k = 2; used.has(path); k++) path = `${full} (${k})`;
      used.add(path);
      const src = solid ?? body, sz = at + 4 <= src.length ? src.readUInt32LE(at) : 0, n = sz & 0x7fffffff;
      entries.push({ path, size: sz & 0x80000000 ? 0 : n, method: solid ? 'solide' : sz & 0x80000000 ? kind : 'brut', read: () => { const d = src.subarray(at + 4, at + 4 + n); if (d.length < n) throw new C.CodecError('données tronquées'); return solid || !(sz & 0x80000000) ? d : dec(d, -1); } });
    } else if (op === 21) script.push(`Delete ${str(a(0))}`);
    else if (op === 40 || op === 41) script.push(`Exec ${str(a(0))}`);
  }
  const text = Buffer.from(script.join('\n') + '\n');
  entries.push({ path: '[script].txt', size: text.length, method: 'instructions lisibles', read: () => text });
  notes.push(`NSIS ${uni ? 'Unicode' : 'ANSI'}, ${kind}, ${ent.n} instructions`);
  return { type: 'nsis', entries, notes };
}
/** bzip2 allégé de NSIS : ni en-tête, ni sommes de contrôle. */
function nsisBzip2(b: Buffer, want: number): Buffer {
  let pos = 0;
  const bit = () => { const v = ((b[pos >> 3] ?? 0) >> (7 - (pos & 7))) & 1; pos++; return v; }, get = (n: number) => { let v = 0; while (n--) v = v * 2 + bit(); return v; }, out: Buffer[] = [];
  let total = 0;
  for (;;) {
    if (pos >> 3 >= b.length) break;
    const m = get(8);
    if (m === 0x17) break;
    if (m !== 0x31) throw new C.CodecError('NSIS bzip2 : bloc');
    const orig = get(24), used: number[] = [], map = get(16);
    for (let i = 0; i < 16; i++) if (map & (0x8000 >> i)) { const q = get(16); for (let j = 0; j < 16; j++) if (q & (0x8000 >> j)) used.push(i * 16 + j); }
    const ng = get(3), ns = get(15), alpha = used.length + 2, mtf = Array.from({ length: ng }, (_, i) => i), sel = new Uint8Array(ns);
    for (let i = 0; i < ns; i++) { let j = 0; while (bit()) { if (++j >= ng) throw new C.CodecError('NSIS bzip2 : sélecteur'); } const v = mtf.splice(j, 1)[0]; mtf.unshift(v); sel[i] = v; }
    const trees = Array.from({ length: ng }, () => { const len = new Uint8Array(alpha); let c = get(5); for (let i = 0; i < alpha; i++) { while (bit()) c += bit() ? -1 : 1; if (c < 1 || c > 20) throw new C.CodecError('NSIS bzip2 : longueur'); len[i] = c; } const cnt = new Int32Array(22), first = new Int32Array(22), idx = new Int32Array(22), sym: number[] = []; for (const l of len) cnt[l]++; let code = 0, k = 0; for (let l = 1; l <= 20; l++) { first[l] = code; idx[l] = k; code = (code + cnt[l]) << 1; k += cnt[l]; } for (let l = 1; l <= 20; l++) for (let i = 0; i < alpha; i++) if (len[i] === l) sym.push(i); return { cnt, first, idx, sym }; });
    const list = used.slice(), tt = new Uint32Array(900_000), freq = new Int32Array(256);
    let n = 0, g = -1, left = 0, rep = 0, inc = 1, t = trees[0];
    for (;;) {
      if (!left) { g++; left = 50; if (g >= ns) throw new C.CodecError('NSIS bzip2 : groupes'); t = trees[sel[g]]; }
      left--;
      let c = 0, l = 1, s = -1;
      for (; l <= 20; l++) { c = (c << 1) | bit(); const d = c - t.first[l]; if (d < t.cnt[l] && d >= 0) { s = t.sym[t.idx[l] + d]; break; } }
      if (s < 0) throw new C.CodecError('NSIS bzip2 : code');
      if (s <= 1) { if (inc > 1 << 20) throw new C.CodecError('NSIS bzip2 : répétition'); rep += inc << s; inc <<= 1; continue; }
      if (rep) { const v = list[0]; freq[v] += rep; if (n + rep > 900_000) throw new C.CodecError('NSIS bzip2 : débordement'); while (rep--) tt[n++] = v; rep = 0; inc = 1; }
      if (s === alpha - 1) break;
      const v = list.splice(s - 1, 1)[0];
      list.unshift(v);
      freq[v]++;
      tt[n++] = v;
      inc = 1; rep = 0;
    }
    let sum = 0;
    const cf = new Int32Array(256);
    for (let i = 0; i < 256; i++) { cf[i] = sum; sum += freq[i]; }
    for (let i = 0; i < n; i++) tt[cf[tt[i] & 255]++] |= i << 8;
    const o = Buffer.alloc(n * 6 + 1024);
    if (orig >= n) throw new C.CodecError('NSIS bzip2 : origine');
    let k = 0, p = tt[orig] >>> 8, prev = -1, run = 0, buf = o;
    const put = (v: number) => { if (k === buf.length) { const x = Buffer.alloc(buf.length * 2); buf.copy(x); buf = x; } buf[k++] = v; };
    for (let i = 0; i < n; i++) { const e = tt[p], v = e & 255; p = e >>> 8; if (run === 4) { for (let j = 0; j < v; j++) put(prev); run = 0; prev = -1; continue; } if (v === prev) run++; else { run = 1; prev = v; } put(v); }
    out.push(buf.subarray(0, k));
    total += k;
    if (want > 0 && total >= want) break;
  }
  const r = Buffer.concat(out);
  return want > 0 ? r.subarray(0, want) : r;
}
// ---------- WIM ----------
export function wim(b: Buffer): Archive {
  const fl = b.readUInt32LE(16), chunk = b.readUInt32LE(20) || 32768, res = (o: number) => ({ size: Number(b.readBigUInt64LE(o) & 0x00ffffffffffffffn), flags: b[o + 7], off: n64(b, o + 8), orig: n64(b, o + 16) }), tabR = res(48), xmlR = res(72), notes: string[] = [], entries: Entry[] = [], comp = fl & 0x20000 ? 'XPRESS' : fl & 0x40000 ? 'LZX' : fl & 0x80000 ? 'LZMS' : 'sans compression';
  if (b.readUInt32LE(12) === 0xe00) throw new C.CodecError('ESD (ressources solides LZMS) non pris en charge');
  const read = (r: { size: number; flags: number; off: number; orig: number }): Buffer => {
    if (r.orig > LIM) throw new C.CodecError('fichier trop volumineux');
    const raw = b.subarray(r.off, r.off + r.size);
    if (!(r.flags & 4)) return raw.subarray(0, r.orig);
    const n = Math.ceil(r.orig / chunk), es = r.orig > 0xffffffff ? 8 : 4, head = (n - 1) * es, out: Buffer[] = [];
    for (let i = 0; i < n; i++) {
      const a = head + (i ? (es === 8 ? n64(raw, (i - 1) * 8) : raw.readUInt32LE((i - 1) * 4)) : 0), e = i + 1 < n ? head + (es === 8 ? n64(raw, i * 8) : raw.readUInt32LE(i * 4)) : raw.length, want = Math.min(chunk, r.orig - i * chunk), d = raw.subarray(a, e);
      if (d.length === want) { out.push(d); continue; }
      if (comp === 'XPRESS') out.push(xpressHuff(d, want));
      else if (comp === 'LZX') { const lz = new Lzx(Math.round(Math.log2(chunk)), want, true); lz.block(d, 0, d.length, want); out.push(lz.output); }
      else throw new C.CodecError(`WIM : compression ${comp} non prise en charge`);
    }
    return Buffer.concat(out);
  };
  const tab = read(tabR), by = new Map<string, { size: number; flags: number; off: number; orig: number }>(), metas: { size: number; flags: number; off: number; orig: number }[] = [];
  for (let p = 0; p + 50 <= tab.length; p += 50) { const r = { size: Number(tab.readBigUInt64LE(p) & 0x00ffffffffffffffn), flags: tab[p + 7], off: n64(tab, p + 8), orig: n64(tab, p + 16) }; if (tab.readUInt16LE(p + 24) > 1) continue; if (r.flags & 2) metas.push(r); else by.set(tab.toString('hex', p + 30, p + 50), r); }
  metas.forEach((mr, ix) => {
    let m: Buffer;
    try { m = read(mr); } catch (e: any) { notes.push(`image ${ix + 1} : ${e.message}`); return; }
    const sec = m.readUInt32LE(0), root = (Math.max(8, sec) + 7) & ~7, pre = metas.length > 1 ? `image${ix + 1}/` : '';
    const walk = (p: number, path: string, d: number): void => {
      for (let g = 0; g < 500_000 && d < 100 && p + 8 <= m.length; g++) {
        const len = n64(m, p);
        if (!len) break;
        const attr = m.readUInt32LE(p + 8), sub = n64(m, p + 16), hash = m.toString('hex', p + 64, p + 84), ns = m.readUInt16LE(p + 96), nl = m.readUInt16LE(p + 100), name = m.toString('utf16le', p + 102, p + 102 + nl), q = path ? `${path}/${name}` : name;
        let end = p + ((len + 7) & ~7), h = hash;
        for (let s = 0; s < ns && end + 38 <= m.length; s++) { const sl = n64(m, end), sn = m.readUInt16LE(end + 36); if (!sn && !/^0+$/.test(m.toString('hex', end + 16, end + 36))) h = m.toString('hex', end + 16, end + 36); end += (sl + 7) & ~7; }
        if (name) { if (attr & 0x10) { entries.push({ path: pre + q, size: 0, dir: true, read: none }); if (sub) walk(sub, q, d + 1); } else { const r = by.get(h); entries.push({ path: pre + q, size: r?.orig ?? 0, method: comp, read: () => (r ? read(r) : none()) }); } }
        else if (sub) walk(sub, path, d + 1);
        p = end;
      }
    };
    walk(root, '', 0);
  });
  try { const x = read(xmlR).toString('utf16le'); for (const t of x.matchAll(/<NAME>([^<]+)<\/NAME>/g)) notes.push(t[1]); } catch { /* description absente */ }
  return { type: 'wim', entries, notes: [comp, ...notes.slice(0, 12)] };
}
