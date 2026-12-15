// UEFI firmware: volumes, FFS files, sections (LZMA, Tiano, Brotli), NVRAM variables.
import { inflateSync, brotliDecompressSync } from 'node:zlib';
import { lzmaAlone, bcjX86 } from '../archive/codecs.ts';
import type { Archive, Entry } from '../archive/archive.ts';
import { plural } from '../util/cut.ts';

const guid = (b: Buffer, o: number) => { const h = b.toString('hex', o, o + 16); return `${h.slice(6, 8)}${h.slice(4, 6)}${h.slice(2, 4)}${h.slice(0, 2)}-${h.slice(10, 12)}${h.slice(8, 10)}-${h.slice(14, 16)}${h.slice(12, 14)}-${h.slice(16, 20)}-${h.slice(20)}`.toUpperCase(); };
const G: Record<string, string> = { '8C8CE578-8A3D-4F1C-9935-896185C32DD3': 'FFSv2', '5473C07A-3DCB-4DCA-BD6F-1E9689E7349A': 'FFSv3', 'FFF12B8D-7696-4C8B-A985-2747075B4F50': 'NVRAM', '7A9354D9-0468-444A-81CE-0BF617D890DF': 'FFSv1', '04ADEEAD-61FF-4D31-B6BA-64F8BF901F5A': 'Apple FFSv2' };
const FT: Record<number, string> = { 1: 'raw', 2: 'free', 3: 'SEC', 4: 'PEI core', 5: 'DXE core', 6: 'PEIM', 7: 'DXE driver', 8: 'PEIM+DXE', 9: 'application', 10: 'SMM', 11: 'volume', 12: 'SMM+DXE', 13: 'SMM core', 14: 'MM standalone', 15: 'MM core', 0xf0: 'padding' };
const ST: Record<number, string> = { 0x10: 'pe', 0x11: 'pic', 0x12: 'te', 0x13: 'depex', 0x14: 'version', 0x15: 'name', 0x16: 'compat16', 0x17: 'volume', 0x18: 'guid', 0x19: 'raw', 0x1b: 'depex-pei', 0x1c: 'depex-mm' };
export interface UefiFile { guid: string; name: string; type: string; off: number; size: number; volume: string; sections: { kind: string; data: () => Buffer; size: number }[]; deps?: string }
export interface UefiVol { off: number; size: number; fs: string; path: string }
export class Uefi {
  vols: UefiVol[] = []; files: UefiFile[] = []; warnings: string[] = []; vars: { name: string; guid: string; size: number; attrs: string; data: Buffer; state: string }[] = []; stores: { off: number; size: number; auth: boolean; format: string; state: string }[] = [];
  constructor(b: Buffer) { this.#scan(b, 'root', 0); }
  #scan(b: Buffer, path: string, depth: number) {
    for (let p = b.indexOf('_FVH', 0, 'latin1'); p >= 0; ) {
      const o = p - 40;
      let next = p + 4;
      if (o >= 0 && o + 56 <= b.length) { const len = Number(b.readBigUInt64LE(o + 32)), hl = b.readUInt16LE(o + 48); if (len >= 72 && hl >= 56 && len <= b.length - o + 65536) { this.#vol(b.subarray(o, Math.min(b.length, o + len)), o, path, depth); next = Math.max(next, Math.min(b.length, o + len)); } }
      p = b.indexOf('_FVH', next, 'latin1');
    }
  }
  #vol(v: Buffer, off: number, path: string, depth: number) {
    const g = guid(v, 16), fs = G[g] ?? g, hl = v.readUInt16LE(48), ext = v.readUInt16LE(52);
    const me = `${path}/${off.toString(16)}`;
    this.vols.push({ off, size: v.length, fs, path: me });
    if (fs === 'NVRAM') { this.#nvram(v.subarray(hl)); return; }
    if (!fs.startsWith('FFS') && !fs.startsWith('Apple')) { this.#nvar(v.subarray(hl)); return; }
    let p = hl;
    if (ext && ext + 20 <= v.length) p = ext + v.readUInt32LE(ext + 16);
    p = (p + 7) & ~7;
    while (p + 24 <= v.length) {
      if (v.subarray(p, p + 24).every((x) => x === 0xff)) break;
      const at = v[p + 19];
      let size = v[p + 20] | (v[p + 21] << 8) | (v[p + 22] << 16), hd = 24;
      if (at & 1 && fs === 'FFSv3') { size = Number(v.readBigUInt64LE(p + 24)); hd = 32; }
      if (size < hd || p + size > v.length) break;
      const t = v[p + 18], f: UefiFile = { guid: guid(v, p), name: '', type: FT[t] ?? `0x${t.toString(16)}`, off: p, size, volume: me, sections: [] };
      if (t !== 0xf0) {
        this.files.push(f);
        const body = v.subarray(p + hd, p + size);
        if (t === 1) { f.sections.push({ kind: 'raw', size: body.length, data: () => body }); if (body.indexOf('NVAR', 0, 'latin1') === 0) this.#nvar(body); if (body.includes('_FVH')) this.#scan(body, `${me}/${f.guid.slice(0, 8)}`, depth + 1); }
        else this.#sections(body, f, me, depth);
      }
      p = (p + size + 7) & ~7;
    }
  }
  #sections(b: Buffer, f: UefiFile, path: string, depth: number) {
    if (depth > 12) return;
    for (let p = 0; p + 4 <= b.length; ) {
      let size = b[p] | (b[p + 1] << 8) | (b[p + 2] << 16), hd = 4;
      const t = b[p + 3];
      if (size === 0xffffff) { size = b.readUInt32LE(p + 4); hd = 8; }
      if (size < hd || p + size > b.length) break;
      const body = b.subarray(p + hd, p + size);
      try {
        if (t === 1) { const un = body.readUInt32LE(0), ct = body[4], d = body.subarray(5); this.#sections(ct === 0 ? d : ct === 1 ? tiano(d, un) : d, f, path, depth + 1); }
        else if (t === 2) { const g = guid(body, 0), doff = body.readUInt16LE(16) - hd, d = body.subarray(Math.max(20, doff)); let r: Buffer | null = null; if (g === 'EE4E5898-3914-4259-9D6E-DC7BD79403CF') r = lzmaAlone(d); else if (g === 'D42AE6BD-1352-4BFB-909A-CA72A6EAE889') r = bcjX86(lzmaAlone(d)); else if (g === 'A31280AD-481E-41B6-95E8-127F4C984779') r = tiano(d, 0); else if (g === '3D532050-5CDA-4FD0-879E-0F7F630D5AFB') r = brotliDecompressSync(d.subarray(16)); else if (g === 'CE3233F5-2CD6-4D87-9152-4A238BB6D1C4') r = inflateSync(d.subarray(d.length > 256 ? 256 : 0)); else r = d; this.#sections(r, f, path, depth + 1); }
        else if (t === 0x15) f.name = body.toString('utf16le').replace(/\0.*$/s, '');
        else if (t === 0x17) { this.#scan(body, `${path}/${(f.name || f.guid).slice(0, 12)}`, depth + 1); f.sections.push({ kind: 'volume', size: body.length, data: () => body }); }
        else if (t === 0x13 || t === 0x1b || t === 0x1c) f.deps = depex(body);
        else f.sections.push({ kind: ST[t] ?? `0x${t.toString(16)}`, size: body.length, data: () => body });
      } catch (e: any) { this.warnings.push(`${f.guid} section 0x${t.toString(16)}: ${e.message}`); f.sections.push({ kind: `unreadable-0x${t.toString(16)}`, size: body.length, data: () => body }); }
      p = (p + size + 3) & ~3;
    }
  }
  #nvram(b: Buffer) {
    for (let p = 0; p + 28 <= b.length; p += 4) {
      const g = guid(b, p), auth = g === 'AAF32C78-947B-439A-A180-2E144EC37792', plain = g === 'DDCF3616-3275-4164-98B6-FE85707FFE7D';
      if (!auth && !plain) continue;
      const size = b.readUInt32LE(p + 16);
      // EDK2 store header: format 0x5A (formatted), state 0xFE (healthy)
      this.stores.push({ off: p, size, auth, format: b[p + 20] === 0x5a ? 'formatted' : `0x${b[p + 20].toString(16)}`, state: b[p + 21] === 0xfe ? 'healthy' : b[p + 21] === 0xff ? 'empty' : `0x${b[p + 21].toString(16)}` });
      for (let q = p + 28, e = Math.min(b.length, p + size); q + 32 <= e;) { if (b.readUInt16LE(q) !== 0x55aa) break; const st = b[q + 2], at = b.readUInt32LE(q + 4), h = auth ? 60 : 32, ns = b.readUInt32LE(q + (auth ? 36 : 8)), ds = b.readUInt32LE(q + (auth ? 40 : 12)), vg = guid(b, q + (auth ? 44 : 16)); if (ns > 4096 || ds > e - q) break; this.vars.push({ name: b.toString('utf16le', q + h, q + h + ns).replace(/(?<!\0)\0+$/, ''), guid: vg, size: ds, attrs: vattr(at), data: b.subarray(q + h + ns, q + h + ns + ds), state: varState(st) }); q = (q + h + ns + ds + 3) & ~3; }
      p += Math.max(0, size - 4);
    }
    this.#nvar(b);
  }
  #nvar(b: Buffer) { for (let p = b.indexOf('NVAR', 0, 'latin1'), n = 0; p >= 0 && n < 5000; n++) { const size = b.readUInt16LE(p + 4), at = b[p + 9]; if (size < 11 || p + size > b.length) { p = b.indexOf('NVAR', p + 4, 'latin1'); continue; } if (at & 0x80) { let q = p + 10; let g = ''; if (!(at & 4)) q += 1; else { g = guid(b, q); q += 16; } if (!(at & 8)) { let nm: string; if (at & 2) { const e = b.indexOf(0, q); nm = b.toString('latin1', q, e); q = e + 1; } else { let e = q; while (e + 1 < p + size && (b[e] || b[e + 1])) e += 2; nm = b.toString('utf16le', q, e); q = e + 2; } if (nm && /^[\x20-\x7e]+$/.test(nm)) this.vars.push({ name: nm, guid: g, size: p + size - q, attrs: `0x${at.toString(16)}`, data: b.subarray(q, p + size), state: 'AMI NVAR' }); } } p = b.indexOf('NVAR', p + size, 'latin1'); } }
  archive(): Archive { const entries: Entry[] = []; for (const f of this.files) f.sections.forEach((s, i) => { if (s.kind === 'volume') return; entries.push({ path: `${(f.name || f.guid).replace(/[^\w.-]/g, '_')}/${s.kind}${i}.${s.kind === 'pe' ? 'efi' : s.kind === 'te' ? 'te' : 'bin'}`, size: s.size, method: f.type, read: s.data }); }); for (const v of this.vars) entries.push({ path: `nvram/${v.name.replace(/[^\w.-]/g, '_')}-${v.guid.slice(0, 8)}.bin`, size: v.size, read: () => v.data }); return { type: 'uefi', entries, notes: [...this.warnings.slice(0, 100), ...(this.warnings.length > 100 ? [`${plural(this.warnings.length - 100, 'more warning')} not shown`] : [])] }; }
}
/**
 * State of an EDK2 variable (bits cleared over its life: 0x7F header only, 0x3F added, ~0x01 in deletion
 *  transition, ~0x02 deleted).
 */
const varState = (s: number) => (s === 0x3f ? 'valid' : s === 0x3e ? 'being deleted (still valid)' : s === 0x7f ? 'header only (unfinished write)' : !(s & 0x02) ? 'deleted' : `state 0x${s.toString(16)}`);
const EFI_GLOBAL = '8BE4DF61-93CA-11D2-AA0D-00E098032B8C', IMAGE_DB = 'D719B2CB-3D3A-4596-A3BC-DAD00E67656F';
const SIGTYPE: Record<string, [string, number]> = { 'A5C059A1-94E4-4AA7-87B5-AB155C2BF072': ['X.509', 0], 'C1C41626-504C-4092-ACA9-41F936934328': ['SHA-256', 32], '826CA512-CF10-4AC9-B187-BE01496631BD': ['SHA-1', 20], '3C5766E8-269C-4E34-AA14-ED776E85B3B6': ['RSA-2048', 256], '3BD2A492-96C0-4079-B420-FCF98EF103ED': ['X.509 SHA-256', 48], '7076876E-80C2-4EE6-AAD2-28B349A6865B': ['X.509 SHA-384', 64], '446DBF63-2502-4CDA-BCFA-2465D2B0FE9D': ['X.509 SHA-512', 80], 'FF3E5307-9FD0-48C9-85F1-8AD56C701E01': ['SHA-384', 48], '093E0FAE-A6C4-4F50-9F1B-D41E2B89C19A': ['SHA-512', 64] };
/** EFI signature lists (EFI_SIGNATURE_LIST) of a PK, KEK, db or dbx variable: certificates and hashes. */
export function signatureLists(d: Buffer, certName: (der: Buffer) => string): { type: string; entries: number; certificates?: string[]; hashes?: string[] }[] {
  const out: any[] = [];
  for (let p = 0; p + 28 <= d.length && out.length < 256;) {
    const t = guid(d, p), ls = d.readUInt32LE(p + 16), hs = d.readUInt32LE(p + 20), ss = d.readUInt32LE(p + 24);
    if (ls < 28 || p + ls > d.length || ss < 16) break;
    const k = SIGTYPE[t]?.[0] ?? t, n = Math.floor((ls - 28 - hs) / ss), row: any = { type: k, entries: n };
    for (let i = 0; i < n && i < 2000; i++) {
      const o = p + 28 + hs + i * ss + 16, v = d.subarray(o, o + ss - 16);
      if (k === 'X.509') (row.certificates ??= []).push(certName(v));
      else if (i < 50) { const h = v.toString('hex'); (row.hashes ??= []).push(h === 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' ? `${h} (SHA-256 of the empty string: padding entry, revokes nothing)` : h); }
    }
    if (n > 50 && row.hashes) row.hashes_not_shown = n - 50;
    out.push(row);
    p += ls;
  }
  return out;
}
const vattr = (a: number) => [[1, 'NV'], [2, 'BS'], [4, 'RT'], [8, 'HR'], [0x20, 'AT']].filter(([x]) => a & (x as number)).map(([, n]) => n).join('+');
function depex(b: Buffer): string { const o: string[] = []; for (let p = 0; p < b.length;) { const c = b[p++]; if (c <= 2) { o.push(`${['BEFORE', 'AFTER', 'PUSH'][c]} ${guid(b, p)}`); p += 16; } else if (c === 8) break; else o.push(['', '', '', 'AND', 'OR', 'NOT', 'TRUE', 'FALSE', 'END', 'SOR'][c] ?? `0x${c.toString(16)}`); } return o.join(' '); }
/** Tiano / EFI 1.1 decompression (tries both variants). */
export function tiano(src: Buffer, want: number): Buffer {
  const cs = src.readUInt32LE(0), os = src.readUInt32LE(4);
  if (os > 1 << 28 || (want && os !== want)) throw new Error('invalid Tiano header');
  for (const pbit of [5, 4]) { try { return run(src.subarray(8, 8 + cs), os, pbit); } catch { /* other variant */ } }
  throw new Error('unreadable Tiano stream');
}
function run(s: Buffer, n: number, pbit: number): Buffer {
  const out = Buffer.alloc(n);
  let bit = 0, o = 0;
  const total = s.length * 8 + 64;
  const get = (k: number): number => { let v = 0; for (let i = 0; i < k; i++, bit++) v = (v << 1) | (((s[bit >> 3] ?? 0) >> (7 - (bit & 7))) & 1); if (bit > total) throw new Error('end of stream'); return v; };
  interface H { one: number; cnt: Uint16Array; sym: number[] }
  const make = (len: number[]): H => { const cnt = new Uint16Array(18); for (const l of len) if (l) cnt[l]++; const sym: number[] = []; for (let l = 1; l <= 16; l++) len.forEach((x, i) => { if (x === l) sym.push(i); }); let left = 1; for (let l = 1; l <= 16; l++) { left = left * 2 - cnt[l]; if (left < 0) throw new Error('table'); } return { one: -1, cnt, sym }; };
  const dec = (h: H): number => { if (h.one >= 0) return h.one; let code = 0, first = 0, idx = 0; for (let l = 1; l <= 16; l++) { code |= get(1); const c = h.cnt[l]; if (code - first < c) return h.sym[idx + code - first]; idx += c; first = (first + c) << 1; code <<= 1; } throw new Error('code'); };
  const readPT = (nn: number, nbit: number, special: number): H => { const num = get(nbit); if (num === 0) return { one: get(nbit), cnt: new Uint16Array(18), sym: [] }; const len: number[] = []; while (len.length < num && len.length < 31) { let c = get(3); if (c === 7) while (get(1)) { c++; if (c > 16) throw new Error('length'); } len.push(c); if (len.length === special) { let k = get(2); while (k-- > 0) len.push(0); } } while (len.length < nn) len.push(0); return make(len); };
  let block = 0, C: H = { one: 0, cnt: new Uint16Array(18), sym: [] }, P: H = C;
  while (o < n) {
    if (block === 0) {
      block = get(16);
      if (block === 0) block = 65536;
      const T = readPT(19, 5, 3), num = get(9);
      if (num === 0) C = { one: get(9), cnt: new Uint16Array(18), sym: [] };
      else { const len: number[] = []; while (len.length < num && len.length < 510) { const c = dec(T); if (c <= 2) { let k = c === 0 ? 1 : c === 1 ? get(4) + 3 : get(9) + 20; while (k-- > 0) len.push(0); } else len.push(c - 2); } while (len.length < 510) len.push(0); C = make(len); }
      P = readPT(31, pbit, -1);
    }
    block--;
    const c = dec(C);
    if (c < 256) { out[o++] = c; continue; }
    let k = c - 253;
    const v = dec(P), pos = v > 1 ? (1 << (v - 1)) + get(v - 1) : v;
    let q = o - pos - 1;
    if (q < 0) throw new Error('distance');
    while (k-- > 0 && o < n) out[o++] = out[q++];
  }
  return out;
}
