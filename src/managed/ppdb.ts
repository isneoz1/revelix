// PDB portable (.NET) : documents, points de séquence, variables et constantes locales, sources intégrées, Source Link.
import { inflateRawSync } from 'node:zlib';
import { Bin } from '../util/bin.ts';

export interface SeqPoint { il: number; line: number; col: number; endLine: number; endCol: number; doc: number }
export interface LocalScope { method: number; start: number; length: number; vars: { index: number; name: string; hidden: boolean }[]; consts: string[] }
const CDI: Record<string, string> = { 'CC110556-A091-4D38-9FEC-25AB9A351A6A': 'sourcelink', '0E8A571B-6926-466E-B4AD-8AB04611F5FE': 'source', 'B5FEEC05-8CD0-4A83-96DA-466284BB4BD8': 'options', '7E4D4708-096E-4C5C-AEDA-10BA6A740F97': 'references', '6DA9A61E-F8C7-4874-BE62-68BC5630DF71': 'portees', '54FD2AC5-E925-401A-9C2A-F94F171072F8': 'asynchrone', '755F52A8-91C5-45BE-B4B8-209571E552BD': 'encLocaux', 'A643004C-0240-496F-A783-30D64F4979DE': 'encLambdas' };
const LANG: Record<string, string> = { '3F5162F8-07C6-11D3-9053-00C04FA302A1': 'C#', '3A12D0B8-C26C-11D0-B442-00A0244A1DD2': 'Visual Basic', 'AB4F38C9-B6E6-43BA-BE3B-58080B2CCCE3': 'F#' };

export class Ppdb {
  readonly b: Bin; readonly docs: { name: string; language: string; hash: string; source?: () => string }[] = []; readonly notes: string[] = [];
  id = ''; entry = 0; sourceLink: any; options: Record<string, string> = {};
  #str = 0; #blob = 0; #guid = 0; #rows: number[] = new Array(64).fill(0); #off: number[] = []; #size: number[] = []; #sc: (o: number, n: number) => number[] = () => [];
  #scopes = new Map<number, LocalScope[]>(); #state = new Map<number, number>();
  constructor(data: Uint8Array) { this.b = new Bin(data); try { this.#read(); } catch (e: any) { if (e instanceof RangeError || e instanceof TypeError) throw new Error('PDB portable tronqué ou abîmé'); throw e; } }
  #read() {
    const b = this.b;
    if (b.u32(0) !== 0x424a5342) throw new Error('PDB portable attendu (signature BSJB)');
    const vl = b.u32(12);
    let p = 16 + vl + 2, tab = -1, pdb = -1;
    const n = b.u16(p); p += 2;
    for (let i = 0; i < n; i++) { const off = b.u32(p), name = b.cstr(p + 8, 32); p += 8 + ((name.length + 4) & ~3); if (name === '#Strings') this.#str = off; else if (name === '#Blob') this.#blob = off; else if (name === '#GUID') this.#guid = off; else if (name === '#~' || name === '#-') tab = off; else if (name === '#Pdb') pdb = off; }
    if (tab < 0) throw new Error('PDB portable sans tables');
    const ext = new Array(64).fill(0);
    if (pdb >= 0) { this.id = b.slice(pdb, 20).toString('hex'); this.entry = b.u32(pdb + 20); const mask = b.u64(pdb + 24); let q = pdb + 32; for (let i = 0; i < 64; i++) if ((mask >> BigInt(i)) & 1n) { ext[i] = b.u32(q); q += 4; } }
    const heap = b.u8(tab + 6), valid = b.u64(tab + 8);
    let q = tab + 24;
    for (let i = 0; i < 64; i++) if ((valid >> BigInt(i)) & 1n) { this.#rows[i] = b.u32(q); q += 4; }
    const all = this.#rows.map((r, i) => r || ext[i]), S = heap & 1 ? 4 : 2, G = heap & 2 ? 4 : 2, B = heap & 4 ? 4 : 2, I = (t: number) => (all[t] > 65535 ? 4 : 2);
    const hcd = [6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43, 0x30, 0x32, 0x33, 0x34, 0x35], C = Math.max(...hcd.map((t) => all[t])) >= 1 << 11 ? 4 : 2;
    const schema: Record<number, number[]> = { 0x30: [B, G, B, G], 0x31: [I(0x30), B], 0x32: [I(6), I(0x35), I(0x33), I(0x34), 4, 4], 0x33: [2, 2, S], 0x34: [S, B], 0x35: [I(0x35), B], 0x36: [I(6), I(6)], 0x37: [C, G, B] };
    for (let i = 0; i < 64; i++) { this.#off[i] = q; const z = schema[i]; if (z) { this.#size[i] = z.reduce((x, y) => x + y, 0); q += this.#rows[i] * this.#size[i]; } else if (this.#rows[i]) this.notes.push(`table ${i} inattendue`); }
    this.#sc = (t, r) => { let o = this.#off[t] + (r - 1) * this.#size[t]; return schema[t].map((w) => { const v = w === 4 ? b.u32(o) : b.u16(o); o += w; return v; }); };
    for (let i = 1; i <= this.#rows[0x30]; i++) { const [nm, , hash, lang] = this.#sc(0x30, i); this.docs.push({ name: this.#docName(nm), language: LANG[this.guid(lang)] ?? this.guid(lang), hash: this.blob(hash).toString('hex') }); }
    for (let i = 1; i <= this.#rows[0x36]; i++) { const [mn, ko] = this.#sc(0x36, i); this.#state.set(mn, ko); }
    for (let i = 1; i <= this.#rows[0x37]; i++) {
      const [par, kind, val] = this.#sc(0x37, i), k = CDI[this.guid(kind)], d = this.blob(val), tag = par & 31, row = par >>> 5;
      if (k === 'sourcelink') { try { this.sourceLink = JSON.parse(d.toString('utf8').replace(/^﻿/, '')); } catch { this.notes.push('Source Link illisible'); } }
      else if (k === 'source' && tag === 22 && this.docs[row - 1]) { const f = d.readInt32LE(0); this.docs[row - 1].source = () => (f > 0 ? inflateRawSync(d.subarray(4), { maxOutputLength: Math.max(f, 1) + 16 }) : d.subarray(4)).toString('utf8').replace(/^﻿/, ''); }
      else if (k === 'options') { const l = d.toString('utf8').split('\0'); for (let j = 0; j + 1 < l.length; j += 2) if (l[j]) this.options[l[j]] = l[j + 1]; }
    }
  }
  #s(i: number): string { return this.b.cstr(this.#str + i, 4096, 'utf8'); }
  guid(i: number): string { return i ? this.b.guid(this.#guid + (i - 1) * 16) : ''; }
  #cu(o: number): [number, number] { const x = this.b.u8(o); if (x < 0x80) return [x, o + 1]; if (x < 0xc0) return [((x & 0x3f) << 8) | this.b.u8(o + 1), o + 2]; return [(((x & 0x1f) << 24) | (this.b.u8(o + 1) << 16) | (this.b.u8(o + 2) << 8) | this.b.u8(o + 3)) >>> 0, o + 4]; }
  blob(i: number): Buffer { if (!i) return Buffer.alloc(0); const [n, o] = this.#cu(this.#blob + i); return this.b.slice(o, n); }
  #docName(i: number): string { const [n, o] = this.#cu(this.#blob + i), end = o + n; if (!n) return ''; const sep = this.b.u8(o) ? String.fromCharCode(this.b.u8(o)) : ''; let p = o + 1; const parts: string[] = []; while (p < end) { let v; [v, p] = this.#cu(p); parts.push(v ? this.blob(v).toString('utf8') : ''); } return parts.join(sep); }
  get methods(): number { return this.#rows[0x31]; }
  kickoff(m: number): number | undefined { return this.#state.get(m); }
  /** Points de séquence d'une méthode (numéro de ligne dans MethodDef). */
  points(m: number): SeqPoint[] { try { return this.#points(m); } catch { return []; } }
  #points(m: number): SeqPoint[] {
    if (m < 1 || m > this.#rows[0x31]) return [];
    const [doc0, bi] = this.#sc(0x31, m), out: SeqPoint[] = [];
    if (!bi) return out;
    const d = this.blob(bi), r = new Bin(d);
    let p = 0, doc = doc0, il = 0, line = 0, col = 0, first = true, il0 = true;
    const u = () => { const x = r.u8(p); let v: number; if (x < 0x80) { v = x; p++; } else if (x < 0xc0) { v = ((x & 0x3f) << 8) | r.u8(p + 1); p += 2; } else { v = (((x & 0x1f) << 24) | (r.u8(p + 1) << 16) | (r.u8(p + 2) << 8) | r.u8(p + 3)) >>> 0; p += 4; } return v; };
    const s = () => { const x = r.u8(p), w = x < 0x80 ? 7 : x < 0xc0 ? 14 : 29, v = u(); const n = v >>> 1; return v & 1 ? n - 2 ** (w - 1) : n; };
    u(); // signature des variables locales
    if (!doc) doc = u();
    while (p < d.length) {
      const di = u();
      if (di === 0 && !il0) { doc = u(); continue; }
      il += di; il0 = false;
      const dl = u(), dc = dl === 0 ? u() : s();
      if (dl === 0 && dc === 0) { out.push({ il, line: 0xfeefee, col: 0, endLine: 0xfeefee, endCol: 0, doc }); continue; }
      if (first) { line = u(); col = u(); first = false; } else { line += s(); col += s(); }
      out.push({ il, line, col, endLine: line + dl, endCol: col + dc, doc });
    }
    return out;
  }
  scopes(m: number): LocalScope[] {
    if (!this.#scopes.size && this.#rows[0x32]) for (let i = 1; i <= this.#rows[0x32]; i++) { const [me, , vl, cl, st, ln] = this.#sc(0x32, i), nx = i < this.#rows[0x32] ? this.#sc(0x32, i + 1) : null, ve = nx ? nx[2] : this.#rows[0x33] + 1, ce = nx ? nx[3] : this.#rows[0x34] + 1, sc: LocalScope = { method: me, start: st, length: ln, vars: [], consts: [] }; for (let k = vl; k < ve && k <= this.#rows[0x33]; k++) { const [at, ix, nm] = this.#sc(0x33, k); sc.vars.push({ index: ix, name: this.#s(nm), hidden: !!(at & 1) }); } for (let k = cl; k < ce && k <= this.#rows[0x34]; k++) sc.consts.push(this.#s(this.#sc(0x34, k)[0])); const l = this.#scopes.get(me); if (l) l.push(sc); else this.#scopes.set(me, [sc]); }
    return this.#scopes.get(m) ?? [];
  }
  /** Noms des variables locales par indice. */
  localNames(m: number): Map<number, string> { const r = new Map<number, string>(); for (const s of this.scopes(m)) for (const v of s.vars) if (v.name && !r.has(v.index)) r.set(v.index, v.name); return r; }
  where(m: number, il: number): string | undefined { let best: SeqPoint | undefined; for (const q of this.points(m)) { if (q.il > il) break; if (q.line !== 0xfeefee) best = q; } return best ? `${this.docs[best.doc - 1]?.name ?? '?'}:${best.line}` : undefined; }
  overview(): any { return { format: 'PDB portable', identifiant: `${this.id.slice(0, 32)} ${this.id.slice(32)}`.trim(), point_entree: this.entry ? '0x' + this.entry.toString(16) : undefined, documents: this.docs.length, methodes: this.methods, portees: this.#rows[0x32], variables: this.#rows[0x33], constantes: this.#rows[0x34], sources_integrees: this.docs.filter((d) => d.source).length, source_link: this.sourceLink?.documents, compilation: Object.keys(this.options).length ? this.options : undefined, langages: [...new Set(this.docs.map((d) => d.language))] }; }
}
/** PDB portable intégré dans un assemblage (entrée de débogage de type 17). */
export function embeddedPpdb(data: Uint8Array, debug: { type: number; off: number; size: number }[]): Buffer | null {
  const b = new Bin(data);
  for (const d of debug) if (d.type === 17 && b.has(d.off, 8) && b.u32(d.off) === 0x4244504d) { const n = b.u32(d.off + 4); if (n > 512 << 20) return null; return inflateRawSync(b.slice(d.off + 8, d.size - 8), { maxOutputLength: n + 16 }); }
  return null;
}
