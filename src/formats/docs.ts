// Documents: PDF (objects, streams, actions) and OLE2 (Office, MSI, VBA macros).
import { inflateTolerant } from '../archive/codecs.ts';
import type { Archive, Entry } from '../archive/archive.ts';
import { propertySetStream } from './propstore.ts';
import { followedBy } from '../util/scan.ts';

// ---------- PDF ----------
export interface PdfObj { num: number; gen: number; text: string; stream?: Buffer; off: number; fromStream?: number }
export class Pdf {
  objs = new Map<number, PdfObj>(); version = ''; trailer = ''; encrypted = false; warnings: string[] = []; readonly b: Buffer; revisions = 0;
  constructor(b: Buffer) {
    this.b = b;
    const s = b.toString('latin1');
    this.version = s.match(/%PDF-([\d.]+)/)?.[1] ?? '?';
    this.revisions = (s.match(/startxref/g) ?? []).length;
    const re = /(?<!\d)(\d+)\s+(\d+)\s+obj\b/g;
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
    this.trailer = lastTrailer(s);
    this.encrypted = /\/Encrypt\b/.test(this.trailer) || [...this.objs.values()].some((o) => /\/Type\s*\/XRef/.test(o.text) && /\/Encrypt\b/.test(o.text));
    // Object streams
    for (const o of [...this.objs.values()]) if (/\/Type\s*\/ObjStm/.test(o.text) && o.stream) { try { const d = this.decode(o), n = Number(o.text.match(/\/N\s+(\d+)/)?.[1] ?? 0), first = Number(o.text.match(/\/First\s+(\d+)/)?.[1] ?? 0), head = d.toString('latin1', 0, first).trim().split(/\s+/).map(Number); for (let i = 0; i < n; i++) { const num = head[i * 2], off = first + head[i * 2 + 1], end = i + 1 < n ? first + head[i * 2 + 3] : d.length; if (!this.objs.has(num)) this.objs.set(num, { num, gen: 0, text: d.toString('latin1', off, end).trim(), off: o.off, fromStream: o.num }); } } catch (e: any) { this.warnings.push(`object stream ${o.num}: ${e.message}`); } }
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
    const KEYS: [string, RegExp][] = [['JavaScript', /\/(JS|JavaScript)\b/], ['OpenAction', /\/OpenAction\b/], ['AA (automatic actions)', /\/AA\b/], ['Launch', /\/Launch\b/], ['URI', /\/URI\b/], ['SubmitForm', /\/SubmitForm\b/], ['GoToR / GoToE', /\/GoTo[RE]\b/], ['EmbeddedFile', /\/EmbeddedFile\b/], ['RichMedia / Flash', /\/(RichMedia|Flash)\b/], ['AcroForm', /\/AcroForm\b/], ['XFA', /\/XFA\b/], ['ObjStm', /\/ObjStm\b/], ['JBIG2Decode', /\/JBIG2Decode\b/], ['Encrypt', /\/Encrypt\b/], ['Signature', /\/Type\s*\/Sig\b/]];
    return { version: this.version, objects: this.objs.size, revisions: this.revisions, encrypted: this.encrypted, pages: count(/\/Type\s*\/Page\b/).length, elements: Object.fromEntries(KEYS.map(([k, r]) => [k, count(r)]).filter(([, v]) => (v as number[]).length)), filters: [...new Set([...this.objs.values()].flatMap((o) => this.filters(o)))], metadata: this.info(), masked_names: [...this.objs.values()].filter((o) => /\/\w*#[0-9a-fA-F]{2}/.test(o.text)).map((o) => o.num), warnings: this.warnings };
  }
  info(): any { const r = this.trailer.match(/\/Info\s+(\d+)/) ?? [...this.objs.values()].map((o) => o.text.match(/\/Info\s+(\d+)\s+\d+\s+R/)).find(Boolean); const o = r ? this.objs.get(Number(r[1])) : undefined; if (!o) return {}; const out: any = {}; for (const m of o.text.matchAll(/\/(Title|Author|Creator|Producer|CreationDate|ModDate|Subject|Keywords)\s*(\((?:[^()\\]|\\.)*\)|<[0-9a-fA-F\s]*>)/g)) out[m[1]] = pdfStr(m[2]); return out; }
  scripts(): { obj: number; code: string }[] { const out: { obj: number; code: string }[] = []; for (const o of this.objs.values()) { const t = norm(o.text), m = t.match(/\/JS\s*(\((?:[^()\\]|\\.|\((?:[^()\\]|\\.)*\))*\)|<[0-9a-fA-F\s]*>|(\d+)\s+\d+\s+R)/s); if (!m) continue; if (m[2]) { const s = this.objs.get(Number(m[2])); if (s) { try { out.push({ obj: o.num, code: s.stream ? this.decode(s).toString('latin1') : pdfStr(s.text) }); } catch { /* unreadable */ } } } else out.push({ obj: o.num, code: pdfStr(m[1]) }); } return out; }
  urls(): string[] { const s = new Set<string>(); for (const o of this.objs.values()) for (const m of o.text.matchAll(/\/URI\s*(\((?:[^()\\]|\\.)*\)|<[0-9a-fA-F\s]*>)/g)) s.add(pdfStr(m[1])); return [...s]; }
  /** Raw text of the pages (Tj/TJ operators, without character maps). */
  text(max = 200_000): string { const out: string[] = []; let n = 0; for (const o of this.objs.values()) { if (!o.stream || /\/Subtype\s*\/Image|\/FontFile|\/Type\s*\/(XRef|ObjStm|Metadata)/.test(o.text)) continue; let d: string; try { d = this.decode(o).toString('latin1'); } catch { continue; } if (!/\bT[jJ]\b/.test(d)) continue; for (const t of shownText(d)) { out.push(t); n += t.length; if (n > max) return out.join(''); } } return out.join('').replace(/\n{3,}/g, '\n\n'); }
  archive(): Archive { const entries: Entry[] = []; for (const o of this.objs.values()) { if (!o.stream) continue; const kind = /\/EmbeddedFile/.test(o.text) ? 'file' : /\/Subtype\s*\/Image/.test(o.text) ? 'image' : 'stream'; entries.push({ path: `${kind}/${o.num}.bin`, size: o.stream.length, method: this.filters(o).join('+'), read: () => this.decode(o) }); } return { type: 'pdf', entries, notes: [] }; }
}
const norm = (t: string) => t.replace(/#([0-9a-fA-F]{2})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)));
/** UTF-16BE text; an odd last byte (damaged string) is left out instead of failing the whole extraction. */
const utf16be = (b: Buffer) => Buffer.from(b.subarray(0, b.length & ~1)).swap16().toString('utf16le');
export function pdfStr(t: string): string { if (t.startsWith('<')) { const b = Buffer.from(t.slice(1, -1).replace(/\s/g, ''), 'hex'); return b[0] === 0xfe && b[1] === 0xff ? utf16be(b.subarray(2)) : b.toString('latin1'); } const s = t.replace(/^\(|\)$/g, '').replace(/\\([nrtbf()\\]|[0-7]{1,3}|\r?\n)/g, (_m, c: string) => (/^[0-7]/.test(c) ? String.fromCharCode(parseInt(c, 8)) : ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' } as any)[c] ?? (/\n/.test(c) ? '' : c))); return s.startsWith('\xfe\xff') ? utf16be(Buffer.from(s.slice(2), 'latin1')) : s; }
// Forward scans of untrusted text: lazy expressions read the rest of the file again for every “trailer” or “[”
// left without its end.
/** Dictionary of the last “trailer << … >> startxref”. */
function lastTrailer(s: string): string {
  // Where a trailer dictionary can end: “>>” then blanks then “startxref”
  const ends: [number, number][] = [];
  for (let x = s.indexOf('startxref'); x >= 0; x = s.indexOf('startxref', x + 9)) { let k = x; while (k > 0 && /\s/.test(s[k - 1])) k--; if (k >= 2 && s[k - 1] === '>' && s[k - 2] === '>') ends.push([k - 2, x]); }
  let last = '', j = 0;
  for (let t = s.indexOf('trailer'); t >= 0; ) {
    let a = t + 7;
    while (a < s.length && /\s/.test(s[a])) a++;
    if (!s.startsWith('<<', a)) { t = s.indexOf('trailer', t + 7); continue; }
    while (j < ends.length && ends[j][0] < a + 2) j++;
    if (j >= ends.length) break;
    last = s.slice(a, ends[j][0] + 2);
    t = s.indexOf('trailer', ends[j][1] + 9);
  }
  return last;
}
/**
 * Literal strings of a content stream as the PDF syntax reads them: balanced inner parentheses stay in the string and
 * “\” escapes the next character (read the same way inside and outside strings). One backward pass marks each “(” that
 * no “)” closes (one bit per character); such a “(” is passed over as text, so a stray one does not hide the strings
 * after it. `end` gives the “)” that closes any other “(”.
 */
function literals(d: string): { lone: (i: number) => boolean; end: (i: number) => number } {
  const bits = new Uint8Array((d.length >> 3) + 1), escaped = (k: number) => { let n = 0; while (k - n - 1 >= 0 && d[k - n - 1] === '\\') n++; return (n & 1) === 1; };
  for (let k = d.length - 1, open = 0; k >= 0; k--) {
    const c = d[k];
    if ((c !== '(' && c !== ')') || escaped(k)) continue;
    if (c === ')') open++;
    else if (open > 0) open--;
    else bits[k >> 3] |= 1 << (k & 7);
  }
  return {
    lone: (i) => (bits[i >> 3] & (1 << (i & 7))) !== 0,
    end: (i) => { for (let k = i + 1, depth = 1; k < d.length; k++) { const c = d[k]; if (c === '\\') k++; else if (c === '(') depth++; else if (c === ')' && --depth === 0) return k; } return -1; },
  };
}
/** Text shown by a content stream: “(…) Tj”, “[(…) …] TJ”, and “(…) '” or “(…) "” (next line); “T*”, “ET” and “Td” end a line. */
function* shownText(d: string): Generator<string> {
  const before = (k: number, op: string) => { while (k < d.length && /\s/.test(d[k])) k++; return d.startsWith(op, k); };
  const { lone, end } = literals(d);
  let noClose = false;
  for (let i = 0; i < d.length; i++) {
    const c = d[i];
    if (c === '\\') { i++; continue; }
    if (c === '(') {
      if (lone(i)) continue;
      const e = end(i);
      if (e < 0) continue;
      if (before(e + 1, 'Tj')) yield pdfStr(d.slice(i, e + 1));
      else if (before(e + 1, "'") || before(e + 1, '"')) yield `\n${pdfStr(d.slice(i, e + 1))}`;
      i = e;
      continue;
    }
    if (c === '[' && !noClose) {
      const parts: string[] = [];
      let k = i + 1;
      for (; k < d.length && d[k] !== ']'; k++) {
        if (d[k] === '\\') k++;
        else if (d[k] === '(' && !lone(k)) { const e = end(k); if (e >= 0) { parts.push(d.slice(k, e + 1)); k = e; } }
      }
      if (k >= d.length) { noClose = true; continue; } // no “]” left: no later array can end either
      if (before(k + 1, 'TJ')) yield parts.map(pdfStr).join('');
      i = k;
      continue;
    }
    if ((c === 'T' && d[i + 1] === '*') || (c === 'E' && d[i + 1] === 'T') || (c === 'T' && d[i + 1] === 'd' && !/\w/.test(d[i - 1] ?? '') && !/\w/.test(d[i + 2] ?? ''))) { yield '\n'; i++; }
  }
}
function a85(s: string): Buffer { const out: number[] = []; let t: number[] = []; for (const ch of s.replace(/^<~/, '')) { if (ch === '~') break; if (/\s/.test(ch)) continue; if (ch === 'z' && !t.length) { out.push(0, 0, 0, 0); continue; } t.push(ch.charCodeAt(0) - 33); if (t.length === 5) { let v = t.reduce((a, x) => a * 85 + x, 0); out.push((v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255); t = []; void v; } } if (t.length > 1) { const n = t.length; while (t.length < 5) t.push(84); const v = t.reduce((a, x) => a * 85 + x, 0); out.push(...[(v / 16777216) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].slice(0, n - 1)); } return Buffer.from(out); }
function lzw(b: Buffer, early: boolean): Buffer { const out: number[] = []; let dict: number[][] = [], w = 9, bit = 0, prev: number[] | null = null; const reset = () => { dict = Array.from({ length: 258 }, (_, i) => (i < 256 ? [i] : [])); w = 9; prev = null; }; reset(); const total = b.length * 8; while (bit + w <= total) { let c = 0; for (let i = 0; i < w; i++, bit++) c = (c << 1) | ((b[bit >> 3] >> (7 - (bit & 7))) & 1); if (c === 256) { reset(); continue; } if (c === 257) break; let e: number[]; if (c < dict.length) e = dict[c]; else if (prev) e = [...prev, prev[0]]; else break; out.push(...e); if (out.length > 1 << 28) break; if (prev) { dict.push([...prev, e[0]]); const n = dict.length + (early ? 1 : 0); w = n >= 2048 ? 12 : n >= 1024 ? 11 : n >= 512 ? 10 : 9; } prev = e; } return Buffer.from(out); }
function rle(b: Buffer): Buffer { const o: Buffer[] = []; for (let p = 0; p < b.length;) { const n = b[p++]; if (n === 128) break; if (n < 128) { o.push(b.subarray(p, p + n + 1)); p += n + 1; } else { o.push(Buffer.alloc(257 - n, b[p++])); } } return Buffer.concat(o); }
function png(d: Buffer, cols: number, colors: number, bpc: number): Buffer { const bpp = Math.max(1, (colors * bpc) >> 3), row = Math.ceil((cols * colors * bpc) / 8), n = Math.floor(d.length / (row + 1)), out = Buffer.alloc(n * row); for (let r = 0; r < n; r++) { const t = d[r * (row + 1)]; for (let i = 0; i < row; i++) { const x = d[r * (row + 1) + 1 + i], a = i >= bpp ? out[r * row + i - bpp] : 0, u = r ? out[(r - 1) * row + i] : 0, c = r && i >= bpp ? out[(r - 1) * row + i - bpp] : 0; let v = x; if (t === 1) v = x + a; else if (t === 2) v = x + u; else if (t === 3) v = x + ((a + u) >> 1); else if (t === 4) { const p = a + u - c, pa = Math.abs(p - a), pb = Math.abs(p - u), pc = Math.abs(p - c); v = x + (pa <= pb && pa <= pc ? a : pb <= pc ? u : c); } out[r * row + i] = v & 255; } } return out; }

// ---------- OLE2 / CFB ----------
export interface OleEntry { name: string; path: string; type: number; size: number; start: number; clsid: string; mtime?: Date }
export class Ole {
  readonly b: Buffer; entries: OleEntry[] = [];
  /** Damage met while reading the structure (a sector chain looping back), said with what was read. */
  readonly damage: string[] = [];
  #ss: number; #mss: number; #fat: number[] = []; #mfat: number[] = []; #mini: Buffer = Buffer.alloc(0); #cut: number;
  constructor(b: Buffer) {
    this.b = b;
    if (b.readUInt32LE(0) !== 0xe011cfd0) throw new Error('OLE2 expected');
    this.#ss = 1 << b.readUInt16LE(30); this.#mss = 1 << b.readUInt16LE(32); this.#cut = b.readUInt32LE(56);
    const nfat = b.readUInt32LE(44), difat: number[] = [];
    for (let i = 0; i < 109 && i < nfat; i++) difat.push(b.readUInt32LE(76 + i * 4));
    let d = b.readUInt32LE(68);
    for (let g = 0; d < 0xfffffffa && g < 10000; g++) { const o = this.#off(d); for (let i = 0; i < this.#ss / 4 - 1 && difat.length < nfat; i++) difat.push(b.readUInt32LE(o + i * 4)); d = b.readUInt32LE(o + this.#ss - 4); }
    // The FAT never needs more entries than the file has sectors: a header announcing more (damaged or hostile) does not
    // fill memory with entries no chain can use
    const need = Math.ceil(b.length / this.#ss) + 1;
    for (const s of difat) { if (this.#fat.length >= need) break; const o = this.#off(s); for (let i = 0; i < this.#ss / 4; i++) this.#fat.push(o + i * 4 + 4 <= b.length ? b.readUInt32LE(o + i * 4) : 0xffffffff); }
    const dir = this.#chain(b.readUInt32LE(48), Infinity, 'the directory');
    const mf = this.#chain(b.readUInt32LE(60), Infinity, 'the mini FAT');
    for (let i = 0; i + 4 <= mf.length; i += 4) this.#mfat.push(mf.readUInt32LE(i));
    const raw: (OleEntry & { l: number; r: number; c: number })[] = [];
    for (let p = 0; p + 128 <= dir.length; p += 128) { const nl = dir.readUInt16LE(p + 64), ft = dir.readBigUInt64LE(p + 108); raw.push({ name: dir.toString('utf16le', p, p + Math.max(0, nl - 2)), path: '', type: dir[p + 66], l: dir.readInt32LE(p + 68), r: dir.readInt32LE(p + 72), c: dir.readInt32LE(p + 76), clsid: dir.toString('hex', p + 80, p + 96), start: dir.readUInt32LE(p + 116), size: dir.readUInt32LE(p + 120), mtime: ft ? new Date(Number(ft / 10000n) - 11644473600000) : undefined }); }
    if (raw[0]) this.#mini = this.#chain(raw[0].start, raw[0].size, 'the mini stream');
    // In-order walk of the directory trees (left, entry, its children, right), without recursion: a tree as deep as the
    // directory is long (a writer chaining every entry as a right sibling) does not exhaust the call stack
    const seen = new Set<number>(), stack: [number, string, boolean][] = raw[0] ? [[raw[0].c, '', false]] : [];
    while (stack.length) {
      const [i, path, ready] = stack.pop()!;
      if (ready) { const e = raw[i]; e.path = path ? `${path}/${e.name}` : e.name; this.entries.push(e); stack.push([e.r, path, false]); if (e.type === 1) stack.push([e.c, e.path, false]); continue; }
      if (i < 0 || i >= raw.length || seen.has(i)) continue;
      seen.add(i); stack.push([i, path, true], [raw[i].l, path, false]);
    }
  }
  #off(s: number) { return (s + 1) * this.#ss; }
  /**
   * The sectors of a chain. One met twice (damaged or hostile FAT): a structure (`what`) is read up to the loop, said
   * in `damage`; a stream read fails with the reason.
   */
  #chain(s: number, size = Infinity, what = ''): Buffer {
    const o: Buffer[] = [], met = new Set<number>();
    let n = 0;
    for (; s < 0xfffffffa && n < size; s = this.#fat[s] ?? 0xffffffff) {
      if (met.has(s)) { if (!what) throw new Error(`the sector chain loops back at sector ${s} (damaged file)`); this.damage.push(`the sector chain of ${what} loops back at sector ${s} (damaged file): read up to the loop`); break; }
      met.add(s);
      const x = this.b.subarray(this.#off(s), this.#off(s) + this.#ss);
      if (!x.length) break;
      o.push(x); n += x.length;
    }
    const r = Buffer.concat(o); return size < r.length ? r.subarray(0, size) : r;
  }
  read(e: OleEntry): Buffer {
    if (e.size >= this.#cut) return this.#chain(e.start, e.size);
    const o: Buffer[] = [], met = new Set<number>();
    let s = e.start, n = 0;
    for (; s < 0xfffffffa && n < e.size; s = this.#mfat[s] ?? 0xffffffff) { if (met.has(s)) throw new Error(`the mini sector chain loops back at sector ${s} (damaged file)`); met.add(s); o.push(this.#mini.subarray(s * this.#mss, (s + 1) * this.#mss)); n += this.#mss; }
    return Buffer.concat(o).subarray(0, e.size);
  }
  find(re: RegExp): OleEntry | undefined { return this.entries.find((e) => re.test(e.path)); }
  archive(): Archive { const msi = this.entries.some((e) => /^[㠀-䡀]/.test(e.name)); return { type: 'ole', entries: this.entries.filter((e) => e.type === 2).map((e) => ({ path: (msi ? msiName(e.path) : e.path).replace(/[\x00-\x1f]/g, (c) => `[${c.charCodeAt(0)}]`), size: e.size, read: () => this.read(e) })), notes: [...(msi ? ['MSI database'] : []), ...this.damage] }; }
  /** Decompressed VBA modules. */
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
  /**
   * Document properties: the SummaryInformation and DocumentSummaryInformation property sets at the root, every
   * property, strings in their code page, the user-defined ones under “custom”; those of embedded objects under
   * “embedded_objects” with their storage, never mixed with the document's.
   */
  summary(): { properties: Record<string, unknown>; limits: string[] } {
    const out: Record<string, any> = {}, limits: string[] = [], embedded: Record<string, any>[] = [], ctl = String.fromCharCode(5);
    const clean = (p: string) => p.split(ctl).join('');
    for (const e of this.entries) {
      if (e.type !== 2 || e.name.charCodeAt(0) !== 5 || !/^.(Document)?SummaryInformation$/.test(e.name)) continue;
      let r: ReturnType<typeof propertySetStream>;
      try { r = propertySetStream(this.read(e)); } catch (x: any) { limits.push(`${clean(e.path)}: ${x.message}`); continue; }
      const dir = e.path.includes('/') ? e.path.slice(0, e.path.lastIndexOf('/')) : '';
      let to = out;
      if (dir) { let t = embedded.find((x) => x.storage === dir); if (!t) { t = { storage: dir }; embedded.push(t); } to = t; }
      for (const s of r.sections) {
        const { locale, behavior, ...props } = s.properties;
        if (s.format_id === 'D5CDD505-2E9C-101B-9397-08002B2CF9AE') to.custom = { ...(to.custom ?? {}), ...props };
        else for (const [k, v] of Object.entries(props)) if (!(k in to)) to[k] = v;
        if (locale !== undefined && to.locale === undefined) to.locale = locale;
        if (behavior !== undefined && to.behavior === undefined) to.behavior = behavior;
        if (s.code_page !== undefined && to.code_page === undefined) to.code_page = s.code_page;
      }
      limits.push(...r.limits.map((l) => `${clean(e.path)}: ${l}`));
    }
    if (embedded.length) out.embedded_objects = embedded;
    return { properties: out, limits };
  }
}
export function vbaDecompress(b: Buffer): Buffer {
  if (b[0] !== 1) throw new Error('uncompressed VBA stream');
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
/** Clues worth noting in macros (defensive reading). */
export function vbaHints(code: string): string[] { const K: [{ test(s: string): boolean }, string][] = [[/\b(AutoOpen|Auto_Open|Document_Open|Workbook_Open|AutoExec|AutoClose|Document_Close|Workbook_Activate)\b/i, 'automatic execution'], [/\bShell\b|\bWScript\.Shell\b|\bShellExecute/i, 'program launch'], [/\bCreateObject\b|\bGetObject\b/i, 'COM object'], [/URLDownloadToFile|XMLHTTP|WinHttp|InternetOpen/i, 'download'], [/\bDeclare\s+(PtrSafe\s+)?(Function|Sub)\b/i, 'Windows API call'], [/VirtualAlloc|RtlMoveMemory|CreateThread/i, 'native memory manipulation'], [/powershell|cmd\.exe|mshta|rundll32|regsvr32|certutil/i, 'system tool mentioned'], [/\bChr[WB]?\s*\(|StrReverse|\bXor\b/i, 'hidden text'], [/\bEnviron\b/i, 'environment variables'], [{ test: (c: string) => /\bKill\b|\bFileCopy\b|Scripting\.FileSystemObject/i.test(c) || followedBy(c, /\bOpen\b/gi, /\bFor\s+(?:Binary|Output)/gi, /.*/y, 1) }, 'file writing'], [/RegWrite|RegRead/i, 'registry'], [/\bActiveDocument\.Variables|CustomDocumentProperties|\.Tag\b/i, 'data hidden in the document']]; return K.filter(([r]) => r.test(code)).map(([, n]) => n); }
