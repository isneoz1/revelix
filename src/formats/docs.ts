// Documents : PDF (objets, flux, actions) et OLE2 (Office, MSI, macros VBA).
import { inflateTolerant } from '../archive/codecs.ts';
import type { Archive, Entry } from '../archive/archive.ts';

// ---------- PDF ----------
export interface PdfObj { num: number; gen: number; text: string; stream?: Buffer; off: number; fromStream?: number }
export class Pdf {
  objs = new Map<number, PdfObj>(); version = ''; trailer = ''; encrypted = false; warnings: string[] = []; readonly b: Buffer; revisions = 0;
  constructor(b: Buffer) {
    this.b = b;
    const s = b.toString('latin1');
    this.version = s.match(/%PDF-([\d.]+)/)?.[1] ?? '?';
    this.revisions = (s.match(/startxref/g) ?? []).length;
    const re = /(\d+)\s+(\d+)\s+obj\b/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(s))) {
      const at = m.index + m[0].length;
      let end = s.indexOf('endobj', at);
      if (end < 0) end = Math.min(s.length, at + 65536);
      const st = s.indexOf('stream', at);
      const o: PdfObj = { num: Number(m[1]), gen: Number(m[2]), text: '', off: m.index };
      if (st >= 0 && st < end && s.slice(at, st).includes('<<')) {
        o.text = s.slice(at, st).trim();
        let ds = st + 6;
        if (s[ds] === '\r') ds++;
        if (s[ds] === '\n') ds++;
        let len = Number(o.text.match(/\/Length\s+(\d+)(?!\s+\d+\s+R)/)?.[1] ?? NaN);
        if (!Number.isFinite(len) || s.slice(ds + len, ds + len + 20).search(/^\s*endstream/) < 0) { const e = s.indexOf('endstream', ds); len = (e < 0 ? s.length : e) - ds; while (len > 0 && (s[ds + len - 1] === '\n' || s[ds + len - 1] === '\r')) len--; }
        o.stream = b.subarray(ds, ds + len);
        end = s.indexOf('endobj', ds + len);
        if (end < 0) end = ds + len;
      } else o.text = s.slice(at, end).trim();
      this.objs.set(o.num, o);
      re.lastIndex = Math.max(re.lastIndex, end);
    }
    this.trailer = [...s.matchAll(/trailer\s*(<<[\s\S]*?>>)\s*startxref/g)].map((x) => x[1]).pop() ?? '';
    this.encrypted = /\/Encrypt\b/.test(this.trailer) || [...this.objs.values()].some((o) => /\/Type\s*\/XRef/.test(o.text) && /\/Encrypt\b/.test(o.text));
    // Flux d'objets
    for (const o of [...this.objs.values()]) if (/\/Type\s*\/ObjStm/.test(o.text) && o.stream) { try { const d = this.decode(o), n = Number(o.text.match(/\/N\s+(\d+)/)?.[1] ?? 0), first = Number(o.text.match(/\/First\s+(\d+)/)?.[1] ?? 0), head = d.toString('latin1', 0, first).trim().split(/\s+/).map(Number); for (let i = 0; i < n; i++) { const num = head[i * 2], off = first + head[i * 2 + 1], end = i + 1 < n ? first + head[i * 2 + 3] : d.length; if (!this.objs.has(num)) this.objs.set(num, { num, gen: 0, text: d.toString('latin1', off, end).trim(), off: o.off, fromStream: o.num }); } } catch (e: any) { this.warnings.push(`flux d'objets ${o.num} : ${e.message}`); } }
  }
  filters(o: PdfObj): string[] { const m = o.text.match(/\/Filter\s*(\[[^\]]*\]|\/\w+)/); return m ? [...m[1].matchAll(/\/(\w+)/g)].map((x) => x[1]) : []; }
  decode(o: PdfObj): Buffer {
    let d = o.stream ?? Buffer.alloc(0);
    for (const f of this.filters(o)) {
      if (f === 'FlateDecode' || f === 'Fl') d = Buffer.from(inflateTolerant(d, 'zlib'));
      else if (f === 'ASCIIHexDecode' || f === 'AHx') d = Buffer.from(d.toString('latin1').replace(/>[\s\S]*$/, '').replace(/\s/g, ''), 'hex');
      else if (f === 'ASCII85Decode' || f === 'A85') d = a85(d.toString('latin1'));
      else if (f === 'LZWDecode' || f === 'LZW') d = lzw(d, !/\/EarlyChange\s+0/.test(o.text));
      else if (f === 'RunLengthDecode' || f === 'RL') d = rle(d);
      else break;
      const pr = Number(o.text.match(/\/Predictor\s+(\d+)/)?.[1] ?? 1);
      if (pr >= 10) d = png(d, Number(o.text.match(/\/Columns\s+(\d+)/)?.[1] ?? 1), Number(o.text.match(/\/Colors\s+(\d+)/)?.[1] ?? 1), Number(o.text.match(/\/BitsPerComponent\s+(\d+)/)?.[1] ?? 8));
    }
    return d;
  }
  summary(): any {
    const count = (re: RegExp) => [...this.objs.values()].filter((o) => re.test(norm(o.text))).map((o) => o.num);
    const KEYS: [string, RegExp][] = [['JavaScript', /\/(JS|JavaScript)\b/], ['OpenAction', /\/OpenAction\b/], ['AA (actions automatiques)', /\/AA\b/], ['Launch', /\/Launch\b/], ['URI', /\/URI\b/], ['SubmitForm', /\/SubmitForm\b/], ['GoToR / GoToE', /\/GoTo[RE]\b/], ['EmbeddedFile', /\/EmbeddedFile\b/], ['RichMedia / Flash', /\/(RichMedia|Flash)\b/], ['AcroForm', /\/AcroForm\b/], ['XFA', /\/XFA\b/], ['ObjStm', /\/ObjStm\b/], ['JBIG2Decode', /\/JBIG2Decode\b/], ['Encrypt', /\/Encrypt\b/], ['Signature', /\/Type\s*\/Sig\b/]];
    return { version: this.version, objets: this.objs.size, revisions: this.revisions, chiffre: this.encrypted, pages: count(/\/Type\s*\/Page\b/).length, elements: Object.fromEntries(KEYS.map(([k, r]) => [k, count(r)]).filter(([, v]) => (v as number[]).length)), filtres: [...new Set([...this.objs.values()].flatMap((o) => this.filters(o)))], metadonnees: this.info(), noms_masques: [...this.objs.values()].filter((o) => /\/\w*#[0-9a-fA-F]{2}/.test(o.text)).map((o) => o.num), avertissements: this.warnings };
  }
  info(): any { const r = this.trailer.match(/\/Info\s+(\d+)/) ?? [...this.objs.values()].map((o) => o.text.match(/\/Info\s+(\d+)\s+\d+\s+R/)).find(Boolean); const o = r ? this.objs.get(Number(r[1])) : undefined; if (!o) return {}; const out: any = {}; for (const m of o.text.matchAll(/\/(Title|Author|Creator|Producer|CreationDate|ModDate|Subject|Keywords)\s*(\((?:[^()\\]|\\.)*\)|<[0-9a-fA-F\s]*>)/g)) out[m[1]] = pdfStr(m[2]); return out; }
  scripts(): { obj: number; code: string }[] { const out: { obj: number; code: string }[] = []; for (const o of this.objs.values()) { const t = norm(o.text), m = t.match(/\/JS\s*(\((?:[^()\\]|\\.|\((?:[^()\\]|\\.)*\))*\)|<[0-9a-fA-F\s]*>|(\d+)\s+\d+\s+R)/s); if (!m) continue; if (m[2]) { const s = this.objs.get(Number(m[2])); if (s) { try { out.push({ obj: o.num, code: s.stream ? this.decode(s).toString('latin1') : pdfStr(s.text) }); } catch { /* illisible */ } } } else out.push({ obj: o.num, code: pdfStr(m[1]) }); } return out; }
  urls(): string[] { const s = new Set<string>(); for (const o of this.objs.values()) for (const m of o.text.matchAll(/\/URI\s*(\((?:[^()\\]|\\.)*\)|<[0-9a-fA-F\s]*>)/g)) s.add(pdfStr(m[1])); return [...s]; }
  /** Texte brut des pages (opérateurs Tj/TJ, sans tables de caractères). */
  text(max = 200_000): string { const out: string[] = []; let n = 0; for (const o of this.objs.values()) { if (!o.stream || /\/Subtype\s*\/Image|\/FontFile|\/Type\s*\/(XRef|ObjStm|Metadata)/.test(o.text)) continue; let d: string; try { d = this.decode(o).toString('latin1'); } catch { continue; } if (!/\bT[jJ]\b/.test(d)) continue; for (const m of d.matchAll(/\[((?:\((?:[^()\\]|\\.)*\)|[^\]])*)\]\s*TJ|(\((?:[^()\\]|\\.)*\))\s*Tj|(T\*|ET|\bTd\b)/g)) { const t = m[1] !== undefined ? [...m[1].matchAll(/\((?:[^()\\]|\\.)*\)/g)].map((x) => pdfStr(x[0])).join('') : m[2] ? pdfStr(m[2]) : '\n'; out.push(t); n += t.length; if (n > max) return out.join(''); } } return out.join('').replace(/\n{3,}/g, '\n\n'); }
  archive(): Archive { const entries: Entry[] = []; for (const o of this.objs.values()) { if (!o.stream) continue; const kind = /\/EmbeddedFile/.test(o.text) ? 'fichier' : /\/Subtype\s*\/Image/.test(o.text) ? 'image' : 'flux'; entries.push({ path: `${kind}/${o.num}.bin`, size: o.stream.length, method: this.filters(o).join('+'), read: () => this.decode(o) }); } return { type: 'pdf', entries, notes: [] }; }
}
const norm = (t: string) => t.replace(/#([0-9a-fA-F]{2})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)));
export function pdfStr(t: string): string { if (t.startsWith('<')) { const b = Buffer.from(t.slice(1, -1).replace(/\s/g, ''), 'hex'); return b[0] === 0xfe && b[1] === 0xff ? Buffer.from(b.subarray(2)).swap16().toString('utf16le') : b.toString('latin1'); } const s = t.replace(/^\(|\)$/g, '').replace(/\\([nrtbf()\\]|[0-7]{1,3}|\r?\n)/g, (_m, c: string) => (/^[0-7]/.test(c) ? String.fromCharCode(parseInt(c, 8)) : ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' } as any)[c] ?? (/\n/.test(c) ? '' : c))); return s.startsWith('\xfe\xff') ? Buffer.from(s.slice(2), 'latin1').swap16().toString('utf16le') : s; }
function a85(s: string): Buffer { const out: number[] = []; let t: number[] = []; for (const ch of s.replace(/^<~/, '')) { if (ch === '~') break; if (/\s/.test(ch)) continue; if (ch === 'z' && !t.length) { out.push(0, 0, 0, 0); continue; } t.push(ch.charCodeAt(0) - 33); if (t.length === 5) { let v = t.reduce((a, x) => a * 85 + x, 0); out.push((v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255); t = []; void v; } } if (t.length > 1) { const n = t.length; while (t.length < 5) t.push(84); const v = t.reduce((a, x) => a * 85 + x, 0); out.push(...[(v / 16777216) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].slice(0, n - 1)); } return Buffer.from(out); }
function lzw(b: Buffer, early: boolean): Buffer { const out: number[] = []; let dict: number[][] = [], w = 9, bit = 0, prev: number[] | null = null; const reset = () => { dict = Array.from({ length: 258 }, (_, i) => (i < 256 ? [i] : [])); w = 9; prev = null; }; reset(); const total = b.length * 8; while (bit + w <= total) { let c = 0; for (let i = 0; i < w; i++, bit++) c = (c << 1) | ((b[bit >> 3] >> (7 - (bit & 7))) & 1); if (c === 256) { reset(); continue; } if (c === 257) break; let e: number[]; if (c < dict.length) e = dict[c]; else if (prev) e = [...prev, prev[0]]; else break; out.push(...e); if (out.length > 1 << 28) break; if (prev) { dict.push([...prev, e[0]]); const n = dict.length + (early ? 1 : 0); w = n >= 2048 ? 12 : n >= 1024 ? 11 : n >= 512 ? 10 : 9; } prev = e; } return Buffer.from(out); }
function rle(b: Buffer): Buffer { const o: Buffer[] = []; for (let p = 0; p < b.length;) { const n = b[p++]; if (n === 128) break; if (n < 128) { o.push(b.subarray(p, p + n + 1)); p += n + 1; } else { o.push(Buffer.alloc(257 - n, b[p++])); } } return Buffer.concat(o); }
function png(d: Buffer, cols: number, colors: number, bpc: number): Buffer { const bpp = Math.max(1, (colors * bpc) >> 3), row = Math.ceil((cols * colors * bpc) / 8), n = Math.floor(d.length / (row + 1)), out = Buffer.alloc(n * row); for (let r = 0; r < n; r++) { const t = d[r * (row + 1)]; for (let i = 0; i < row; i++) { const x = d[r * (row + 1) + 1 + i], a = i >= bpp ? out[r * row + i - bpp] : 0, u = r ? out[(r - 1) * row + i] : 0, c = r && i >= bpp ? out[(r - 1) * row + i - bpp] : 0; let v = x; if (t === 1) v = x + a; else if (t === 2) v = x + u; else if (t === 3) v = x + ((a + u) >> 1); else if (t === 4) { const p = a + u - c, pa = Math.abs(p - a), pb = Math.abs(p - u), pc = Math.abs(p - c); v = x + (pa <= pb && pa <= pc ? a : pb <= pc ? u : c); } out[r * row + i] = v & 255; } } return out; }

// ---------- OLE2 / CFB ----------
export interface OleEntry { name: string; path: string; type: number; size: number; start: number; clsid: string; mtime?: Date }
export class Ole {
  readonly b: Buffer; entries: OleEntry[] = []; #ss: number; #mss: number; #fat: number[] = []; #mfat: number[] = []; #mini: Buffer = Buffer.alloc(0); #cut: number;
  constructor(b: Buffer) {
    this.b = b;
    if (b.readUInt32LE(0) !== 0xe011cfd0) throw new Error('OLE2 attendu');
    this.#ss = 1 << b.readUInt16LE(30); this.#mss = 1 << b.readUInt16LE(32); this.#cut = b.readUInt32LE(56);
    const nfat = b.readUInt32LE(44), difat: number[] = [];
    for (let i = 0; i < 109 && i < nfat; i++) difat.push(b.readUInt32LE(76 + i * 4));
    let d = b.readUInt32LE(68);
    for (let g = 0; d < 0xfffffffa && g < 10000; g++) { const o = this.#off(d); for (let i = 0; i < this.#ss / 4 - 1 && difat.length < nfat; i++) difat.push(b.readUInt32LE(o + i * 4)); d = b.readUInt32LE(o + this.#ss - 4); }
    for (const s of difat) { const o = this.#off(s); for (let i = 0; i < this.#ss / 4; i++) this.#fat.push(o + i * 4 + 4 <= b.length ? b.readUInt32LE(o + i * 4) : 0xffffffff); }
    const dir = this.#chain(b.readUInt32LE(48));
    const mf = this.#chain(b.readUInt32LE(60));
    for (let i = 0; i + 4 <= mf.length; i += 4) this.#mfat.push(mf.readUInt32LE(i));
    const raw: (OleEntry & { l: number; r: number; c: number })[] = [];
    for (let p = 0; p + 128 <= dir.length; p += 128) { const nl = dir.readUInt16LE(p + 64), ft = dir.readBigUInt64LE(p + 108); raw.push({ name: dir.toString('utf16le', p, p + Math.max(0, nl - 2)), path: '', type: dir[p + 66], l: dir.readInt32LE(p + 68), r: dir.readInt32LE(p + 72), c: dir.readInt32LE(p + 76), clsid: dir.toString('hex', p + 80, p + 96), start: dir.readUInt32LE(p + 116), size: dir.readUInt32LE(p + 120), mtime: ft ? new Date(Number(ft / 10000n) - 11644473600000) : undefined }); }
    if (raw[0]) this.#mini = this.#chain(raw[0].start, raw[0].size);
    const seen = new Set<number>();
    const walk = (i: number, path: string) => { if (i < 0 || i >= raw.length || seen.has(i)) return; seen.add(i); const e = raw[i]; walk(e.l, path); e.path = path ? `${path}/${e.name}` : e.name; this.entries.push(e); if (e.type === 1) walk(e.c, e.path); walk(e.r, path); };
    if (raw[0]) walk(raw[0].c, '');
  }
  #off(s: number) { return (s + 1) * this.#ss; }
  #chain(s: number, size = Infinity): Buffer { const o: Buffer[] = []; let n = 0; for (let g = 0; s < 0xfffffffa && g < 5_000_000 && n < size; g++) { const x = this.b.subarray(this.#off(s), this.#off(s) + this.#ss); if (!x.length) break; o.push(x); n += x.length; s = this.#fat[s] ?? 0xffffffff; } const r = Buffer.concat(o); return size < r.length ? r.subarray(0, size) : r; }
  read(e: OleEntry): Buffer { if (e.size >= this.#cut) return this.#chain(e.start, e.size); const o: Buffer[] = []; let s = e.start, n = 0; for (let g = 0; s < 0xfffffffa && n < e.size && g < 1_000_000; g++) { o.push(this.#mini.subarray(s * this.#mss, (s + 1) * this.#mss)); n += this.#mss; s = this.#mfat[s] ?? 0xffffffff; } return Buffer.concat(o).subarray(0, e.size); }
  find(re: RegExp): OleEntry | undefined { return this.entries.find((e) => re.test(e.path)); }
  archive(): Archive { const msi = this.entries.some((e) => /^[㠀-䡀]/.test(e.name)); return { type: 'ole', entries: this.entries.filter((e) => e.type === 2).map((e) => ({ path: (msi ? msiName(e.path) : e.path).replace(/[\x00-\x1f]/g, (c) => `[${c.charCodeAt(0)}]`), size: e.size, read: () => this.read(e) })), notes: msi ? ['base MSI'] : [] }; }
  /** Modules VBA décompressés. */
  vba(): { module: string; stream: string; code: string }[] {
    const dirE = this.find(/(^|\/)VBA\/dir$/i);
    if (!dirE) return [];
    const base = dirE.path.replace(/\/?dir$/i, ''), dir = vbaDecompress(this.read(dirE)), mods: { name: string; stream: string; off: number }[] = [];
    let cur: any = null;
    for (let p = 0; p + 6 <= dir.length;) { const id = dir.readUInt16LE(p); let n = dir.readUInt32LE(p + 2); if (id === 9) n = 6; const v = dir.subarray(p + 6, p + 6 + n); if (id === 0x19) { cur = { name: v.toString('latin1'), stream: v.toString('latin1'), off: 0 }; mods.push(cur); } else if (id === 0x1a && cur) cur.stream = v.toString('latin1'); else if (id === 0x31 && cur) cur.off = v.length >= 4 ? v.readUInt32LE(0) : 0; p += 6 + n; }
    const out: { module: string; stream: string; code: string }[] = [];
    for (const m of mods) { const e = this.entries.find((x) => x.type === 2 && x.path.toLowerCase() === `${base}/${m.stream}`.toLowerCase()); if (!e) continue; try { out.push({ module: m.name, stream: e.path, code: vbaDecompress(this.read(e).subarray(m.off)).toString('latin1').replace(/\r\n/g, '\n') }); } catch (x: any) { out.push({ module: m.name, stream: e.path, code: `' ${x.message}` }); } }
    return out;
  }
  /** Propriétés de résumé. */
  summary(): any { const out: any = {}; const N: Record<number, string> = { 2: 'titre', 3: 'sujet', 4: 'auteur', 5: 'mots_cles', 6: 'commentaires', 7: 'modele', 8: 'dernier_auteur', 9: 'revision', 12: 'creation', 13: 'enregistrement', 18: 'application' }; for (const e of this.entries) { if (!/SummaryInformation$/.test(e.name) || /Document/.test(e.name)) continue; try { const d = this.read(e), so = d.readUInt32LE(44), n = d.readUInt32LE(so + 4); for (let i = 0; i < n && i < 60; i++) { const id = d.readUInt32LE(so + 8 + i * 8), o = so + d.readUInt32LE(so + 12 + i * 8), t = d.readUInt32LE(o); if (!N[id]) continue; if (t === 30) out[N[id]] = d.toString('latin1', o + 8, o + 8 + d.readUInt32LE(o + 4)).replace(/\0+$/, ''); else if (t === 31) out[N[id]] = d.toString('utf16le', o + 8, o + 8 + d.readUInt32LE(o + 4) * 2).replace(/\0+$/, ''); else if (t === 64) out[N[id]] = new Date(Number(d.readBigUInt64LE(o + 4) / 10000n) - 11644473600000).toISOString(); else if (t === 3) out[N[id]] = d.readInt32LE(o + 4); } } catch { /* propriétés illisibles */ } } return out; }
}
export function vbaDecompress(b: Buffer): Buffer {
  if (b[0] !== 1) throw new Error('flux VBA non compressé');
  const out: number[] = [];
  let p = 1;
  while (p + 2 <= b.length) {
    const h = b.readUInt16LE(p), size = (h & 0xfff) + 3, comp = h >> 15, end = Math.min(b.length, p + size), start = out.length;
    p += 2;
    if (!comp) { for (; p < end; p++) out.push(b[p]); continue; }
    while (p < end) {
      const fl = b[p++];
      for (let i = 0; i < 8 && p < end; i++) {
        if (!(fl & (1 << i))) { out.push(b[p++]); continue; }
        const t = b.readUInt16LE(p); p += 2;
        const d = out.length - start;
        let bits = 4;
        while (1 << bits < d) bits++;
        bits = Math.max(4, Math.min(12, bits));
        const len = (t & (0xffff >> bits)) + 3, off = (t >> (16 - bits)) + 1;
        for (let k = 0; k < len; k++) out.push(out[out.length - off] ?? 0);
      }
    }
    if (out.length > 1 << 26) break;
  }
  return Buffer.from(out);
}
function msiName(s: string): string { const T = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._'; let o = ''; for (const ch of s) { const c = ch.charCodeAt(0); if (c >= 0x3800 && c < 0x4800) { const x = c - 0x3800; o += T[x & 63] + T[x >> 6]; } else if (c >= 0x4800 && c < 0x4840) o += T[c - 0x4800]; else if (c === 0x4840) o += '!'; else o += ch; } return o; }
/** Indices à relever dans des macros (lecture défensive). */
export function vbaHints(code: string): string[] { const K: [RegExp, string][] = [[/\b(AutoOpen|Auto_Open|Document_Open|Workbook_Open|AutoExec|AutoClose|Document_Close|Workbook_Activate)\b/i, 'exécution automatique'], [/\bShell\b|\bWScript\.Shell\b|\bShellExecute/i, 'lancement de programme'], [/\bCreateObject\b|\bGetObject\b/i, 'objet COM'], [/URLDownloadToFile|XMLHTTP|WinHttp|InternetOpen/i, 'téléchargement'], [/\bDeclare\s+(PtrSafe\s+)?(Function|Sub)\b/i, 'appel d’API Windows'], [/VirtualAlloc|RtlMoveMemory|CreateThread/i, 'manipulation de mémoire native'], [/powershell|cmd\.exe|mshta|rundll32|regsvr32|certutil/i, 'outil système cité'], [/\bChr[WB]?\s*\(|StrReverse|\bXor\b/i, 'texte dissimulé'], [/\bEnviron\b/i, 'variables d’environnement'], [/\bKill\b|\bFileCopy\b|Scripting\.FileSystemObject|\bOpen\b.+\bFor\s+(Binary|Output)/i, 'écriture de fichiers'], [/RegWrite|RegRead/i, 'registre'], [/\bActiveDocument\.Variables|CustomDocumentProperties|\.Tag\b/i, 'données cachées dans le document']]; return K.filter(([r]) => r.test(code)).map(([, n]) => n); }
