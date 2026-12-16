// String constants as each bytecode format stores them. A raw scan of printable bytes is wrong there: Hermes and Unity
// glue their strings together, DEX, class files, Ark, Python and plists put a length before each one (often a printable
// character), .NET code looks like UTF-16 text.
import { scanStrings, type Str } from '../native/strings.ts';
import { mutf8 } from '../managed/javaclass.ts';
import { Hermes } from '../managed/hermes.ts';
import { Il2Cpp } from '../managed/il2cpp.ts';
import { DotNet } from '../managed/dotnet.ts';
import { Beam, ErlBin, ErlTuple, parseEtf } from '../managed/beam.ts';
import { allCodes, isCode, parsePyc } from '../managed/pyc.ts';
import { parseLua } from '../managed/lua.ts';
import { Abc } from '../managed/swf.ts';
import { Wasm } from '../managed/wasm.ts';

type Add = (off: number, text: string, enc?: Str['enc']) => void;
const ascii = (s: string) => { for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) > 0x7e) return false; return true; };

/** Offsets of texts whose reader does not keep them: their bytes are looked for in the order they were met. */
function finder(d: Buffer, from = 0): (text: string) => number {
  let at = from;
  return (text) => { const b = Buffer.from(text.slice(0, 400), 'utf8'); if (!b.length) return at; let i = d.indexOf(b, at); if (i < 0) i = d.indexOf(b, from); if (i >= 0) at = i + b.length; return Math.max(i, 0); };
}
/** Every text inside a decoded value. */
function* textsIn(v: any, depth = 0): Generator<string> {
  if (depth > 60 || v === null || v === undefined) return;
  if (typeof v === 'string') { yield v; return; }
  if (Array.isArray(v)) { if (v.length && v.every((c) => typeof c === 'number' && (c >= 32 && c < 127 || c === 9 || c === 10 || c === 13))) { yield String.fromCharCode(...v.slice(0, 60_000)); return; } for (const q of v) yield* textsIn(q, depth + 1); return; }
  if (v instanceof ErlBin) { const s = v.v.toString('utf8'); if (!s.includes('\ufffd') && /^[\x20-\x7e\t\r\n\u00a0-\uffff]+$/.test(s)) yield s; return; }
  if (v instanceof ErlTuple) { for (const q of v.v) yield* textsIn(q, depth + 1); return; }
  if (v instanceof Map) { for (const [k, q] of v) { yield* textsIn(k, depth + 1); yield* textsIn(q, depth + 1); } return; }
  if (v instanceof Set) { for (const q of v) yield* textsIn(q, depth + 1); return; }
  if (typeof v === 'object' && v.v !== undefined) yield* textsIn(v.v, depth + 1);
}

function dex(d: Buffer, add: Add) {
  const n = d.readUInt32LE(0x38), t = d.readUInt32LE(0x3c);
  for (let i = 0; i < n; i++) { let p = d.readUInt32LE(t + i * 4); while (d[p++] & 0x80); const e = d.indexOf(0, p); add(p, mutf8(d.subarray(p, e < 0 ? d.length : e))); }
}
function javaClass(d: Buffer, add: Add) {
  const n = d.readUInt16BE(8);
  for (let i = 1, p = 10; i < n && p < d.length; i++) {
    const tag = d[p++];
    if (tag === 1) { const l = d.readUInt16BE(p); p += 2; add(p, mutf8(d.subarray(p, p + l))); p += l; } else if (tag === 5 || tag === 6) { p += 8; i++; } else p += tag === 3 || tag === 4 || (tag >= 9 && tag <= 12) || tag === 17 || tag === 18 ? 4 : tag === 15 ? 3 : 2;
  }
}
/** Ark: a length (UTF-16 units × 2, bit 0 for ASCII) in LEB128, the text, a zero. The length tells where the text really starts. */
function ark(d: Buffer, add: Add) {
  const sure = new Set<number>();
  for (const s of scanStrings(d, { min: 2, utf16: false, utf32: false })) {
    const end = s.off + s.len;
    if (d[end] !== 0) continue;
    for (let k = 0; k <= 2 && k < s.len; k++) {
      const at = s.off + k, t = d.toString('utf8', at, end), v = t.length * 2 + (ascii(t) ? 1 : 0), pre = v < 128 ? [v] : v < 16384 ? [v & 127 | 128, v >> 7] : [v & 127 | 128, v >> 7 & 127 | 128, v >> 14];
      if (at >= pre.length && pre.every((q, i) => d[at - pre.length + i] === q)) { if (!sure.has(at)) { sure.add(at); add(at, t); } break; }
    }
  }
}
function net(d: Buffer, add: Add, min: number) {
  const n = new DotNet(d), us = n.userStringsAt;
  for (const s of n.userStrings()) { const at = us + s.offset, c = d[at]; add(at + (c < 0x80 ? 1 : c < 0xc0 ? 2 : 4), s.text, 'utf16le'); }
  // The rest of the file (names, attributes, resources, version), without the code and without the strings already read
  const skip: [number, number][] = [[us, us + n.userStringsSize]];
  for (const t of n.types) for (const m of t.methods) { const o = m.rva ? n.pe.rvaToOff(m.rva) : -1; if (o >= 0 && o + 12 < d.length && (m.impl & 3) === 0) skip.push([o, o + ((d[o] & 3) === 2 ? 1 + (d[o] >> 2) : 12 + d.readUInt32LE(o + 4))]); }
  skip.sort((a, b) => a[0] - b[0]);
  let i = 0;
  for (const s of scanStrings(d, { min }).sort((a, b) => a.off - b.off)) { while (i < skip.length && skip[i][1] <= s.off) i++; if (i < skip.length && s.off >= skip[i][0]) continue; add(s.off, s.text, s.enc); }
}
function python(d: Buffer, add: Add) {
  const at = finder(d, 8), seen = new Set<string>(), put = (s: string) => { if (!seen.has(s)) { seen.add(s); add(at(s), s); } };
  for (const { code: k } of allCodes(parsePyc(d).code)) { for (const v of k.consts) if (!isCode(v)) for (const s of textsIn(v)) put(s); for (const s of [...k.names, ...k.varnames, k.name, k.filename]) if (typeof s === 'string') put(s); }
}
function lua(d: Buffer, add: Add) { const at = finder(d), f = parseLua(d); for (const q of f.all) { if (q.source) add(at(q.source), q.source); for (const v of q.k) for (const s of textsIn(v)) add(at(s), s); } }
function beam(d: Buffer, add: Add) {
  const b = new Beam(d), at = finder(d), where = (id: string) => Math.max(0, d.indexOf(id, 12, 'latin1'));
  for (const a of b.atoms) if (a) add(at(a), a);
  for (const v of b.literals) for (const s of textsIn(v)) add(where('LitT'), s);
  for (const id of ['StrT', 'Attr', 'CInf', 'Docs']) { const c = b.chunks.get(id); if (!c) continue; if (id === 'StrT') for (const s of scanStrings(c, { min: 4, utf16: false, utf32: false })) add(where(id) + 8 + s.off, s.text); else try { for (const s of textsIn(parseEtf(c))) add(where(id), s); } catch { /* damaged chunk: the raw texts are not lost, the atoms and literals hold them */ } }
}
/** AVM2 bytecode (ActionScript 3): constant pool. */
function avm2(d: Buffer, add: Add) { const at = finder(d, 4); for (const s of new Abc(d).strs) if (s) add(at(s), s); }
function plist(d: Buffer, add: Add) {
  const t = d.length - 32, osz = d[t + 6], n = Number(d.readBigUInt64BE(t + 8)), table = Number(d.readBigUInt64BE(t + 24));
  for (let i = 0; i < n; i++) {
    const o = d.readUIntBE(table + i * osz, osz), kind = d[o] >> 4;
    if (kind !== 5 && kind !== 6 && kind !== 4) continue;
    let len = d[o] & 15, p = o + 1;
    if (len === 15) { const z = 1 << (d[p] & 15); len = d.readUIntBE(p + 1, Math.min(z, 6)); p += 1 + z; }
    if (kind === 5) add(p, d.toString('latin1', p, p + len)); else if (kind === 6) add(p, Buffer.from(d.subarray(p, p + len * 2)).swap16().toString('utf16le'), 'utf16be'); else for (const s of scanStrings(d.subarray(p, p + len), { min: 6 })) add(p + s.off, s.text, s.enc);
  }
}
function wasm(d: Buffer, add: Add, min: number) {
  const w = new Wasm(d), at = finder(d, 8), seen = new Set<string>(), put = (s: string) => { if (s && !seen.has(s)) { seen.add(s); add(at(s), s); } };
  for (const q of w.imports) { put(q.module); put(q.name); }
  for (const q of w.exports) put(q.name);
  if (w.funcs.length < 100_000) for (const q of w.funcs) if (!/^func\d+$/.test(q.name)) put(q.name);
  for (const q of w.datas) for (const s of scanStrings(q.data, { min })) add(q.fileOff + s.off, s.text, s.enc);
}

const READERS: Record<string, (d: Buffer, add: Add, min: number) => void> = {
  dex, class: javaClass, abc: ark, dotnet: net, pyc: python, lua, luac: lua, luajit: lua, beam, bplist: plist, webarchive: plist, wasm,
  hermes: (d, add) => { const h = new Hermes(d); h.strings.forEach((s, i) => add(h.stringAt[i], s, h.wide.has(i) ? 'utf16le' : 'ascii')); },
  il2cpp: (d, add, min) => { const m = new Il2Cpp(d), n = m.names; m.literals.forEach((s, i) => add(m.literalAt[i], s, 'utf8')); for (const s of scanStrings(d.subarray(n.off, n.off + n.size), { min, utf16: false, utf32: false })) add(n.off + s.off, s.text, s.enc); },
};
/** The strings of a bytecode file, from its own tables; null when the format has none (or is damaged): the bytes are then scanned. */
export function tableStrings(d: Buffer, type: string, min = 5): Str[] | null {
  const read = READERS[type] ?? (d.length > 8 && d.readUInt32LE(0) === 0x002e0010 ? avm2 : undefined);
  if (!read || type === 'webarchive' && d.toString('latin1', 0, 6) !== 'bplist') return null;
  const out: Str[] = [];
  try { read(d, (off, text, enc) => { if (text.length >= min) out.push({ addr: off, off, text, enc: enc && enc !== 'ascii' ? enc : ascii(text) ? 'ascii' : 'utf8', len: text.length }); }, min); } catch { return null; }
  return out.length ? out : null;
}
/** Strings of any content: its own tables when its format has some, else every readable text of its bytes. */
export const stringsIn = (d: Buffer, type: string, o: Parameters<typeof scanStrings>[1] = {}): Str[] => tableStrings(d, type, o.min) ?? scanStrings(d, o);
