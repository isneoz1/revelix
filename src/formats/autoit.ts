// Scripts AutoIt compilés (Aut2Exe) et anciens AutoHotkey compilés : conteneur « AU3! » EA05 (données ajoutées),
// EA06 (ressource RCDATA « SCRIPT » ou fichier .a3x), JB01 (AutoHotkey 1.0). Chiffrement, compression et jetons d'après
// AutoIt-Ripper (https://github.com/nazywam/AutoIt-Ripper, MIT, Copyright (c) 2020 Michał Praszmo), réécrits ici ;
// rien n'est exécuté. Le script décompilé, les fichiers ajoutés par FileInstall et les binaires écrits en hexadécimal
// dans le script sont rendus ; tout contrôle en échec est dit.
import { adler32 } from '../archive/crc.ts';
import { hex } from '../util/bin.ts';
import { AU3_KEYWORDS, AU3_FUNCTIONS, AU3_MACROS } from './autoittab.ts';
import type { Pe } from './pe.ts';
import type { Packed, PackedFile } from './packed.ts';

const AU3_GUID = Buffer.from('a3484bbe986c4aa9994c530a86d6487d', 'hex'), AU3_MAGIC = Buffer.concat([AU3_GUID, Buffer.from('AU3!')]);
export const isA3x = (b: Uint8Array) => b.length > 24 && Buffer.from(b.buffer, b.byteOffset, 20).equals(AU3_MAGIC) && /^EA0[56]$/.test(Buffer.from(b.buffer, b.byteOffset + 20, 4).toString('latin1'));

// ───── Générateurs de clés ─────
/** Mots du Mersenne Twister : semis et brassage de MT19937 (vérifiables contre ses valeurs de référence), puis `temper`. */
export function mtWords(seed: number, n: number, temper: (r: number) => number): number[] {
  const s = new Uint32Array(624);
  s[0] = seed >>> 0;
  for (let i = 1; i < 624; i++) { const l = s[i - 1]; s[i] = (Math.imul(0x6c078965, (l ^ (l >>> 30)) >>> 0) + i) >>> 0; }
  const twist = () => {
    const mix = (a: number, b: number, c: number) => { let v = c ^ (((a ^ ((b ^ a) & 0x7ffffffe)) >>> 0) >>> 1); if (b & 1) v ^= 0x9908b0df; return v >>> 0; };
    for (let i = 0; i < 227; i++) s[i] = mix(s[i], s[i + 1], s[i + 397]);
    for (let i = 0; i < 396; i++) s[227 + i] = mix(s[i + 227], s[i + 228], s[i]);
    s[623] = mix(s[623], s[0], s[396]);
  };
  const out: number[] = [];
  for (let i = 0; i < n; i++) { if (i % 624 === 0) twist(); out.push(temper(s[i % 624])); }
  return out;
}
/** Mise en forme propre à AutoIt (EA05, JB01) : un octet par mot (transcription bit à bit d'AutoIt-Ripper). */
const au3Temper = (r: number) => {
  r = (((((r >>> 11) ^ r) & 0xff3a58ad) << 7) ^ (r >>> 11) ^ r) >>> 0;
  const x = ((((r & 0xffffdf8c) << 15) ^ r) >>> 0);
  return ((x ^ (x >>> 18)) >>> 1) & 0xff;
};
const mtBytes = (seed: number, n: number) => Buffer.from(mtWords(seed, n, au3Temper));
/** Générateur « LAME » d'EA06 (RanRot) : deux rotations additionnées, nombre flottant dans [0, 1). */
function lameBytes(seed: number, n: number): Buffer {
  const g = new Uint32Array(17);
  let c0 = 0, c1 = 10;
  const dv = new DataView(new ArrayBuffer(8));
  const rol = (x: number, y: number) => ((x << y) | (x >>> (32 - y))) >>> 0;
  const next = () => {
    const r = (rol(g[c0], 9) + rol(g[c1], 13)) >>> 0;
    g[c0] = r;
    c0 = c0 === 0 ? 16 : c0 - 1; c1 = c1 === 0 ? 16 : c1 - 1;
    dv.setUint32(0, (r << 20) >>> 0, true); dv.setUint32(4, ((r >>> 12) | 0x3ff00000) >>> 0, true);
    return dv.getFloat64(0, true) - 1;
  };
  let x = seed >>> 0;
  for (let i = 0; i < 17; i++) { x = (1 - Math.imul(x, 0x53a9b4fb)) >>> 0; g[i] = x; }
  for (let i = 0; i < 9; i++) next();
  const out = Buffer.alloc(n);
  for (let i = 0; i < n; i++) { next(); out[i] = Math.floor(next() * 256); }
  return out;
}
const xor = (d: Buffer, k: Buffer) => { const o = Buffer.alloc(d.length); for (let i = 0; i < d.length; i++) o[i] = d[i] ^ k[i]; return o; };
/** Chiffrement (symétrique) d'AutoIt : flux MT (EA05, JB01) ou LAME (EA06) combiné par OU exclusif. */
export const au3Crypt = (kind: 'mt' | 'lame', d: Buffer, seed: number) => xor(d, kind === 'mt' ? mtBytes(seed, d.length) : lameBytes(seed, d.length));

interface Keys { unicode: boolean; type: number; sub: [number, number]; name: [number, number]; size: number; crc: number; content: number; crcSize?: number; dec: (d: Buffer, k: number) => Buffer }
const EA05: Keys = { unicode: false, type: 0x16fa, sub: [0x29bc, 0xa25e], name: [0x29ac, 0xf25e], size: 0x45aa, crc: 0xc3d2, content: 0x22af, dec: (d, k) => xor(d, mtBytes(k, d.length)) };
const EA06: Keys = { unicode: true, type: 0x18ee, sub: [0xadbc, 0xb33f], name: [0xf820, 0xf479], size: 0x87bc, crc: 0xa685, content: 0x2477, dec: (d, k) => xor(d, lameBytes(k, d.length)) };
const JB01: Keys = { ...EA05, crcSize: 0xfac1 };

// ───── Décompression ─────
class Bits {
  p = 0;
  d: Buffer;
  constructor(d: Buffer) { this.d = d; }
  get(n: number): number { let v = 0; for (let i = 0; i < n; i++, this.p++) { const byte = this.d[this.p >> 3]; if (byte === undefined) throw new Error('flux compressé tronqué'); v = (v * 2) + ((byte >> (7 - (this.p & 7))) & 1); } return v; }
}
const MAX_OUT = 64 << 20;
/** EA05, EA06, JB00 : LZSS au bit près (drapeau, littéral de 8 bits ou distance et longueur). */
function lzss(src: Buffer, size: number, kind: 'EA05' | 'EA06' | 'JB00'): Buffer {
  const bits = new Bits(src), out = Buffer.alloc(size), literal = kind === 'EA06' ? 1 : 0;
  let o = 0;
  const matchLen = () => {
    const steps: [number, number, number][] = [[3, 2, 3], [6, 3, 7], [13, 5, 31], [44, 8, 255], [299, 8, 255]];
    for (const [len, n, more] of steps) { const add = bits.get(n); if (add !== more) return len + add; }
    let len = 299;
    for (;;) { len += 255; const add = bits.get(8); if (add !== 255) return len + add; }
  };
  while (o < size) {
    if (bits.get(1) === literal) { out[o++] = bits.get(8); continue; }
    let off: number, len: number;
    if (kind === 'JB00') { off = bits.get(13) + 3; len = bits.get(4) + 3; } else { off = bits.get(15); len = matchLen(); }
    if (off <= 0 || off > o) throw new Error(`référence hors des données décompressées (distance ${off} à ${o})`);
    for (let i = 0; i < len && o < size; i++, o++) out[o] = out[o - off];
  }
  return out;
}
/** JB01 (AutoHotkey 1.0) : Huffman adaptatif pour les littéraux et longueurs, puis pour les distances. */
function jb01(src: Buffer, size: number): Buffer {
  const bits = new Bits(src);
  interface Node { f: number; l: number; r: number; p: number; v: number; s: boolean }
  const zero = (n: number): Node[] => Array.from({ length: n }, (_, i) => ({ f: 1, l: i, r: i, p: 0, v: 0, s: false }));
  const generate = (t: Node[], n: number, mod: number): void => {
    const total = n * 2 - 1;
    while (t.length < total) t.push({ f: 1, l: 0, r: 0, p: 0, v: 0, s: false });
    for (let i = 0; i < total; i++) t[i].s = i < n;
    const root = n * 2 - 2;
    for (let next = n; next !== root + 1; next++) {
      let b1 = 0, b2 = 0, f1 = 0xffffffff, f2 = 0xffffffff;
      for (let i = 0; i < next; i++) if (t[i].s && t[i].f < f2) { if (t[i].f < f1) { b2 = b1; f2 = f1; b1 = i; f1 = t[i].f; } else { b2 = i; f2 = t[i].f; } }
      t[b1].s = false; t[b2].s = false;
      Object.assign(t[next], { f: t[b1].f + t[b2].f, s: true, l: b1, r: b2 });
      t[b1].p = next; t[b2].p = next; t[b1].v = 0; t[b2].v = 1;
    }
    for (let i = 0; i < n; i++) {
      let q = i, depth = 0;
      while (q !== root) { depth++; q = t[q].p; }
      if (depth > 16) { for (let j = 0; j < n; j++) t[j].f = (t[j].f >> 2) + 1; generate(t, n, mod); return; }
    }
    if (mod) for (let i = 0; i < n; i++) t[i].f = (t[i].f >> mod) + 1;
  };
  const LIT = 256 + 32, OFF = 32;
  const lit = zero(LIT), off = zero(OFF);
  generate(lit, LIT, 0); generate(off, OFF, 0);
  const st = { lit: { full: false, inc: LIT >> 2, left: LIT >> 2 }, off: { full: false, inc: OFF >> 2, left: OFF >> 2 } };
  const read = (t: Node[], n: number) => { let c = n * 2 - 2; while (t[c].l !== c) c = bits.get(1) ? t[c].r : t[c].l; return c; };
  const after = (t: Node[], n: number, s: { full: boolean; inc: number; left: number }) => {
    if (--s.left) return;
    if (s.full) { s.left = n * 12; generate(t, n, 1); }
    else { s.inc += n >> 2; if (s.inc >= n * 12) s.full = true; s.left = n >> 2; generate(t, n, 0); }
  };
  const out = Buffer.alloc(size);
  let o = 0;
  while (o < size) {
    const c = read(lit, LIT);
    lit[c].f++; after(lit, LIT, st.lit);
    if (c < 256) { out[o++] = c; continue; }
    let len: number;
    if (c <= 263) len = c - 256; else { const k = c - 264, extra = (k >> 2) + 1; len = bits.get(extra) + (1 << (extra + 2)) + ((k & 3) << extra); }
    len += 3;
    const oc = read(off, OFF);
    off[oc].f++;
    let dist: number;
    if (oc <= 3) dist = oc; else { const k = oc - 4, extra = (k >> 1) + 1; dist = bits.get(extra) + (1 << (extra + 1)) + ((k & 1) << extra); }
    after(off, OFF, st.off);
    if (dist <= 0 || dist > o) throw new Error(`référence hors des données décompressées (distance ${dist} à ${o})`);
    for (let i = 0; i < len && o < size; i++, o++) out[o] = out[o - dist];
  }
  return out;
}
function decompress(d: Buffer): { data: Buffer; kind: string } {
  const kind = d.toString('latin1', 0, 4);
  if (!/^(EA05|EA06|JB00|JB01)$/.test(kind) || d.length < 8) throw new Error(`signature de compression « ${kind.replace(/[^\x20-\x7e]/g, '.')} » inconnue`);
  const size = d.readUInt32BE(4);
  if (size > MAX_OUT) throw new Error(`taille décompressée annoncée trop grande (${size} octets)`);
  const body = d.subarray(8);
  return { data: kind === 'JB01' ? jb01(body, size) : lzss(body, size, kind as 'EA05' | 'EA06' | 'JB00'), kind };
}

// ───── Jetons du script compilé (EA06) ─────
const OPS: Record<number, string> = { 0x40: ',', 0x41: '=', 0x42: '>', 0x43: '<', 0x44: '<>', 0x45: '>=', 0x46: '<=', 0x47: '(', 0x48: ')', 0x49: '+', 0x4a: '-', 0x4b: '/', 0x4c: '*', 0x4d: '&', 0x4e: '[', 0x4f: ']', 0x50: '==', 0x51: '^', 0x52: '+=', 0x53: '-=', 0x54: '/=', 0x55: '*=', 0x56: '&=', 0x57: '?', 0x58: ':' };
const caseMap = (l: readonly string[]) => new Map(l.map((x) => [x.trim().toUpperCase(), x.trim()]));
const KW = caseMap(AU3_KEYWORDS), FN = caseMap(AU3_FUNCTIONS), MC = caseMap(AU3_MACROS);
const OPEN = new Set(['While', 'Do', 'For', 'Select', 'Switch', 'Func', 'If', 'With']), CLOSE = new Set(['WEnd', 'Until', 'Next', 'EndSelect', 'EndSwitch', 'EndFunc', 'EndIf', 'EndWith']);
/** Script compilé en jetons → source AutoIt lisible, indentée. */
export function au3Tokens(d: Buffer): { text: string; lines: number; declared: number; error?: string } {
  let p = 0, indent = 0, nextIndent = 0;
  const need = (n: number) => { if (p + n > d.length) throw new Error(`jetons tronqués à ${hex(p)}`); };
  const u32 = () => { need(4); const v = d.readUInt32LE(p); p += 4; return v; };
  const xstr = () => { const k = u32(); if (k > d.length) throw new Error(`chaîne de ${k} caractères hors des jetons à ${hex(p)}`); need(k * 2); let s = ''; for (let i = 0; i < k; i++) s += String.fromCharCode((d.readUInt16LE(p + 2 * i) ^ k) & 0xffff); p += k * 2; return s; };
  const declared = u32(), out: string[] = [];
  let items: { t: string; kind: string }[] = [], line = 0;
  const keyword = (k: string) => {
    if (OPEN.has(k)) nextIndent++;
    if (k === 'Case' || k === 'Else' || k === 'ElseIf') indent--;
    if (CLOSE.has(k)) { nextIndent--; indent--; }
    if (k === 'Then' && d[p] !== 0x7f) nextIndent--; // « If … Then instruction » sur une seule ligne
    if (k === 'EndFunc') nextIndent = 0;
    return k;
  };
  // Espaces : aucun avant « , ) ] » ni après « ( [ », ni entre un nom et sa parenthèse ou son crochet, ni avant « .membre »
  const join = (l: { t: string; kind: string }[]) => l.reduce((acc, cur, i) => {
    if (!i) return cur.t;
    const prev = l[i - 1];
    const tight = /^[,)\]]$/.test(cur.t) || /^[([]$/.test(prev.t) || prev.kind === 'unaire' || cur.kind === 'membre' || ((cur.t === '(' || cur.t === '[') && /^(nom|variable|macro|fonction)$/.test(prev.kind)) || (cur.t === '[' && /^[)\]]$/.test(prev.t));
    return acc + (tight ? '' : ' ') + cur.t;
  }, '');
  // Le compilateur range « -1 » en « + » suivi de la constante négative : on rend « -1 » (unaire) ou « $x - 1 »
  const number = (negative: boolean, text: string) => {
    const last = items[items.length - 1];
    if (negative && last?.t === '+' && last.kind === 'operateur') {
      const before = items[items.length - 2], unary = !before || ((before.kind === 'operateur' || before.kind === 'mot') && !/^[)\]]$/.test(before.t));
      items[items.length - 1] = { t: '-', kind: unary ? 'unaire' : 'operateur' };
      items.push({ t: text.replace(/^-/, ''), kind: 'nombre' });
    } else items.push({ t: text, kind: 'nombre' });
  };
  try {
    while (line < declared) {
      need(1);
      const op = d[p++];
      if (op === 0x7f) { line++; out.push('\t'.repeat(Math.max(0, indent)) + join(items)); items = []; indent = nextIndent; continue; }
      if (op === 0x00) { need(4); const id = d.readInt32LE(p); p += 4; const k = AU3_KEYWORDS[id]; if (k === undefined) throw new Error(`mot-clé ${id} inconnu`); items.push({ t: keyword(k), kind: 'mot' }); continue; }
      if (op === 0x01) { need(4); const id = d.readInt32LE(p); p += 4; const f = AU3_FUNCTIONS[id]; if (f === undefined) throw new Error(`fonction ${id} inconnue`); items.push({ t: f, kind: 'fonction' }); continue; }
      if (op === 0x05) { need(4); const v = d.readInt32LE(p); p += 4; number(v < 0, String(v)); continue; }
      if (op === 0x10) { need(8); const v = d.readBigInt64LE(p); p += 8; number(v < 0n, v.toString()); continue; }
      if (op === 0x20) { need(8); const v = d.readDoubleLE(p); p += 8; number(v < 0, Number.isInteger(v) && Math.abs(v) < 1e15 ? v.toFixed(1) : String(v)); continue; }
      if (op === 0x30) { const s = xstr(); items.push({ t: keyword(KW.get(s.toUpperCase()) ?? s), kind: 'mot' }); continue; }
      if (op === 0x31) { const s = xstr(); items.push({ t: FN.get(s.toUpperCase()) ?? s, kind: 'fonction' }); continue; }
      if (op === 0x32) { const s = xstr(); items.push({ t: '@' + (MC.get(s.toUpperCase()) ?? s), kind: 'macro' }); continue; }
      if (op === 0x33) { items.push({ t: '$' + xstr(), kind: 'variable' }); continue; }
      if (op === 0x34) { items.push({ t: xstr(), kind: 'nom' }); continue; }
      if (op === 0x35) { items.push({ t: '.' + xstr(), kind: 'membre' }); continue; }
      if (op === 0x36) { items.push({ t: `"${xstr().replace(/"/g, '""')}"`, kind: 'chaine' }); continue; }
      if (op === 0x37) { items.push({ t: xstr(), kind: 'directive' }); continue; }
      if (OPS[op]) { items.push({ t: OPS[op], kind: 'operateur' }); continue; }
      throw new Error(`jeton 0x${op.toString(16)} inconnu à ${hex(p - 1)}`);
    }
  } catch (e: any) {
    if (items.length) out.push(join(items));
    return { text: out.join('\r\n') + '\r\n', lines: line, declared, error: e.message };
  }
  return { text: out.join('\r\n') + '\r\n', lines: line, declared };
}

// ───── Conteneur ─────
interface Au3Entry { sub: string; name: string; compressed: boolean; size: number; stored: number; crcOk?: boolean; created?: string; modified?: string; data?: Buffer; error?: string; kind?: string }
const filetime = (hi: number, lo: number) => { const t = hi * 4294967296 + lo; if (!t) return undefined; const ms = t / 10000 - 11644473600000; const d = new Date(ms); return Number.isNaN(d.getTime()) || ms < 0 ? undefined : d.toISOString().replace(/\.000Z$/, 'Z'); };
/** Entrées « FILE » chiffrées qui suivent l'en-tête (16 octets de contrôle pour EA05, puis les fichiers). */
function au3Entries(d: Buffer, start: number, K: Keys, checksum: number, jb = false): { entries: Au3Entry[]; anomalies: string[] } {
  const entries: Au3Entry[] = [], anomalies: string[] = [];
  let p = start;
  const take = (n: number) => { if (n < 0 || p + n > d.length) throw new Error(`entrée tronquée à ${hex(p)}`); const x = d.subarray(p, p + n); p += n; return x; };
  const u32 = () => take(4).readUInt32LE(0);
  const str = (k: [number, number]) => { const n = (u32() ^ k[0]) >>> 0; if (n > 65536) throw new Error(`longueur de nom ${n} invraisemblable`); const bytes = K.unicode ? n * 2 : n; return K.dec(take(bytes), (n + k[1]) >>> 0).toString(K.unicode ? 'utf16le' : 'latin1'); };
  for (let k = 0; k < 100_000 && p + 4 <= d.length; k++) {
    const at = p;
    if (K.dec(d.subarray(p, p + 4), K.type).toString('latin1') !== 'FILE') break;
    p += 4;
    try {
      const sub = str(K.sub), name = str(K.name);
      if (sub === '>>>AUTOIT NO CMDEXECUTE<<<') { take(1); const skip = ((u32() ^ K.size) >>> 0) + 0x18; take(skip); entries.push({ sub, name, compressed: false, size: 0, stored: 0 }); continue; }
      const compressed = take(1)[0] === 1, stored = (u32() ^ K.size) >>> 0, size = (u32() ^ K.size) >>> 0;
      let crc: number | undefined, created: string | undefined, modified: string | undefined;
      if (jb) take(16); else { crc = (u32() ^ K.crc) >>> 0; const c = [u32(), u32()], m = [u32(), u32()]; created = filetime(c[0], c[1]); modified = filetime(m[0], m[1]); }
      const raw = K.dec(take(stored), (checksum + K.content) >>> 0);
      const e: Au3Entry = { sub, name, compressed, size, stored, created, modified };
      if (crc !== undefined) { e.crcOk = adler32(raw) === crc; if (!e.crcOk) anomalies.push(`« ${sub} » : somme Adler-32 fausse (mot de passe de compilation, ou fichier abîmé) ; données gardées telles quelles`); }
      if (compressed && e.crcOk !== false) { try { const r = decompress(raw); e.data = r.data; e.kind = r.kind; } catch (x: any) { e.error = x.message; e.data = raw; anomalies.push(`« ${sub} » : décompression impossible (${x.message}) ; données compressées rendues`); } }
      else e.data = raw;
      entries.push(e);
    } catch (x: any) { anomalies.push(`entrée ${k} à ${hex(at)} illisible : ${x.message}`); break; }
  }
  return { entries, anomalies };
}

const AU3_CALLS = ['Run', 'RunWait', 'ShellExecute', 'ShellExecuteWait', 'InetGet', 'InetRead', 'FileInstall', 'DllCall', 'DllCallAddress', 'DllStructCreate', 'DllStructSetData', 'RegWrite', 'RegDelete', 'ProcessClose', 'ProcessExists', 'FileDelete', 'FileWrite', 'FileCopy', 'FileMove', 'FileSetAttrib', 'TCPConnect', 'TCPSend', 'UDPSend', 'BinaryToString', 'StringToBinary', 'Execute', 'Assign', 'ObjCreate', 'ObjGet', 'ClipGet', 'ClipPut', 'Send', 'WinKill', 'Shutdown', 'Sleep', 'StringReverse', 'Chr', 'ChrW', 'BitXOR'];
/** Script AutoIt (ou AutoHotkey JB01) emporté : dans un exécutable (données ajoutées ou ressource SCRIPT) ou un .a3x. */
export function autoitScript(b: Buffer, pe?: Pe): Packed | null {
  let base = -1, form = '';
  const rsrc = pe?.resources.find((r) => r.type === 'RCDATA' && r.name === 'SCRIPT' && r.off >= 0 && r.off + 24 <= b.length && b.subarray(r.off, r.off + 20).equals(AU3_MAGIC));
  if (rsrc) { base = rsrc.off; form = 'ressource RCDATA « SCRIPT »'; }
  else if (isA3x(b)) { base = 0; form = 'fichier .a3x'; }
  else { const i = b.indexOf(AU3_MAGIC); if (i >= 0 && i + 24 <= b.length) { base = i; form = 'données ajoutées à l’exécutable'; } }
  let jbAt = -1;
  if (base < 0) {
    // JB01 : GUID seul suivi de l'octet 3 (AutoHotkey 1.0, format d'AutoIt v2)
    for (let i = b.indexOf(AU3_GUID); i >= 0 && jbAt < 0; i = b.indexOf(AU3_GUID, i + 1)) if (b[i + 16] === 3) jbAt = i;
    if (jbAt < 0) return null;
  }
  const anomalies: string[] = [];
  let res: { entries: Au3Entry[]; anomalies: string[] }, version: string;
  if (jbAt >= 0) {
    version = 'JB01 (AutoHotkey 1.0, conteneur d’AutoIt v2)';
    let p = jbAt + 17;
    const len = (b.readUInt32LE(p) ^ JB01.crcSize!) >>> 0; p += 4;
    if (len > 4096 || p + len > b.length) return null;
    const sum = [...JB01.dec(b.subarray(p, p + len), (len + JB01.crc) >>> 0)].reduce((a, x) => a + x, 0);
    res = au3Entries(b, p + len, JB01, sum, true);
  } else {
    version = b.toString('latin1', base + 20, base + 24);
    if (!/^EA0[56]$/.test(version)) return null;
    const K = version === 'EA05' ? EA05 : EA06, sum = version === 'EA05' ? [...b.subarray(base + 24, base + 40)].reduce((a, x) => a + x, 0) : 0;
    res = au3Entries(b, base + 40, K, sum);
  }
  anomalies.push(...res.anomalies);
  if (!res.entries.length) return null;
  const files: PackedFile[] = [], list: any[] = [];
  let script = '', scriptName = '', decompiled: ReturnType<typeof au3Tokens> | null = null, n = 0;
  for (const e of res.entries) {
    const item: any = { type: e.sub, chemin_d_origine: e.name, taille: e.data?.length ?? e.size, ...(e.compressed ? { compresse: e.kind ?? true } : {}), ...(e.crcOk === false ? { controle: 'faux' } : {}), ...(e.created ? { cree: e.created } : {}), ...(e.modified ? { modifie: e.modified } : {}) };
    list.push(item);
    if (!e.data) continue;
    const d = e.data;
    if (e.sub === '>>>AUTOIT SCRIPT<<<' && !e.error) {
      decompiled = au3Tokens(d);
      if (decompiled.error) anomalies.push(`décompilation arrêtée à la ligne ${decompiled.lines + 1} sur ${decompiled.declared} : ${decompiled.error}`);
      const t = Buffer.from('﻿' + decompiled.text, 'utf8');
      files.push({ path: 'script.au3', size: t.length, method: 'jetons AutoIt décompilés', read: () => t });
      if (decompiled.error) files.push({ path: 'script.jetons', size: d.length, method: 'jetons bruts (décompilation incomplète)', read: () => d });
      script = decompiled.text; scriptName = e.name;
    } else if (e.sub === '>AUTOIT UNICODE SCRIPT<' || e.sub === '>AUTOIT SCRIPT<') {
      const text = e.sub.includes('UNICODE') ? d.toString('utf16le').replace(/^﻿/, '') : d.toString('latin1');
      const t = Buffer.from(text, 'utf8');
      files.push({ path: 'script.au3', size: t.length, method: e.sub.includes('UNICODE') ? 'script UTF-16 rendu en UTF-8' : 'script en clair', read: () => t });
      script = text; scriptName = e.name;
    } else if (e.sub === '>AUTOHOTKEY SCRIPT<' || e.sub === '>AHK WITH ICON<') {
      files.push({ path: e.sub === '>AHK WITH ICON<' ? 'script-icone.ahk' : 'script.ahk', size: d.length, read: () => d });
      script = d.toString('latin1'); scriptName = e.name;
    } else {
      const leaf = (e.sub.split(/[\\/]/).pop() || `fichier-${n}`).replace(/[<>:"|?*\x00-\x1f]/g, '_');
      files.push({ path: `fichiers/${n++}-${leaf}`, size: d.length, method: `FileInstall (${e.sub})`, read: () => d });
    }
  }
  // Lecture du script : appels notables, appels de DLL, adresses, binaires écrits en hexadécimal (souvent une charge)
  const calls = Object.fromEntries(AU3_CALLS.map((k) => [k, (script.match(new RegExp(`(^|[^\\w$.])${k}\\s*\\(`, 'gim')) ?? []).length]).filter(([, c]) => c));
  const dll = [...new Set([...script.matchAll(/DllCall\s*\(\s*"([^"]+)"\s*,\s*"[^"]*"\s*,\s*"([^"]+)"/gi)].map((m) => `${m[1]}!${m[2]}`))];
  const urls = [...new Set(script.match(/https?:\/\/[^\s"'<>)]+/g) ?? [])];
  const blobs = [...script.matchAll(/"0x([0-9A-Fa-f]{128,})"/g)].map((m) => m[1]).filter((h) => h.length % 2 === 0);
  blobs.forEach((h, k) => { const x = Buffer.from(h, 'hex'); files.push({ path: `binaires-du-script/${k}.bin`, size: x.length, method: 'littéral hexadécimal du script', read: () => x }); });
  const info = {
    format: jbAt >= 0 ? 'script AutoHotkey 1.0 compilé (conteneur JB01)' : 'script AutoIt compilé', version, forme: jbAt >= 0 ? 'données ajoutées à l’exécutable' : form, ...(base >= 0 ? { position: hex(base) } : { position: hex(jbAt) }),
    ...(scriptName ? { chemin_d_origine_du_script: scriptName } : {}),
    ...(decompiled ? { lignes: decompiled.lines, lignes_annoncees: decompiled.declared, note: 'variables et fonctions du script en capitales : le compilateur AutoIt ne garde pas leur casse ; commentaires et espaces d’origine perdus' } : script ? { lignes: script.split(/\r?\n/).length } : {}),
    entrees: list, ...(Object.keys(calls).length ? { appels_notables: calls } : {}), ...(dll.length ? { appels_dll: dll.slice(0, 100) } : {}), ...(urls.length ? { adresses: urls.slice(0, 100) } : {}),
    ...(blobs.length ? { binaires_hexadecimaux: blobs.map((h) => h.length / 2) } : {}),
    ...(script ? { debut_du_script: script.slice(0, 600) } : {}),
  };
  return { kind: jbAt >= 0 ? 'AutoHotkey' : 'AutoIt', info: { ...info, anomalies }, files, anomalies };
}
