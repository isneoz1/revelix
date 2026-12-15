// String extraction: ASCII/UTF-8, UTF-16 LE/BE, UTF-32 LE/BE, with noise filtering and classification.
import type { Program } from './program.ts';
import { followedBy, firstPerRun } from '../util/scan.ts';

export interface Str { addr: number; off: number; text: string; enc: 'ascii' | 'utf8' | 'utf16le' | 'utf16be' | 'utf32le' | 'utf32be'; len: number; seg?: string }

const PRINT = new Uint8Array(256);
for (let i = 0x20; i < 0x7f; i++) PRINT[i] = 1;
PRINT[9] = PRINT[10] = PRINT[13] = 1;

/** Scans a raw buffer. `base` is added to the offsets. */
export function scanStrings(b: Uint8Array, opts: { min?: number; base?: number; utf16?: boolean; utf16be?: boolean; utf32?: boolean; utf32be?: boolean; utf8?: boolean; max?: number; needNul?: boolean; align?: number } = {}): Str[] {
  const min = opts.min ?? 5, base = opts.base ?? 0, max = opts.max ?? 2_000_000, out: Str[] = [];
  const buf = Buffer.from(b.buffer, b.byteOffset, b.byteLength);
  const n = b.length;
  // ASCII / UTF-8
  for (let i = 0; i < n && out.length < max;) {
    if (!PRINT[b[i]] && !(opts.utf8 !== false && b[i] >= 0xc2 && b[i] < 0xf5)) { i++; continue; }
    const s = i;
    let multi = false;
    while (i < n) {
      const c = b[i];
      if (PRINT[c]) { i++; continue; }
      if (opts.utf8 !== false && c >= 0xc2 && c < 0xf5) {
        const k = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
        let ok = i + k < n;
        for (let j = 1; ok && j <= k; j++) if ((b[i + j] & 0xc0) !== 0x80) ok = false;
        if (ok) { i += k + 1; multi = true; continue; }
      }
      break;
    }
    const len = i - s;
    if (len >= min && (!opts.needNul || (i < n && b[i] === 0))) {
      const text = buf.toString(multi ? 'utf8' : 'latin1', s, i);
      if (!multi || utf8Ok(text)) out.push({ addr: base + s, off: s, text, enc: multi ? 'utf8' : 'ascii', len });
    }
    if (i === s) i++;
  }
  if (opts.utf16 !== false) scan16(b, buf, min, base, out, max, false);
  if (opts.utf16be) scan16(b, buf, min, base, out, max, true);
  if (opts.utf32 !== false) scan32(b, min, base, out, max, false);
  if (opts.utf32be) scan32(b, min, base, out, max, true);
  return out;
}
function utf8Ok(t: string): boolean {
  // Rejects random sequences: a majority of letters from the same alphabet or of ASCII is required.
  let ascii = 0, other = 0;
  for (const c of t) { if (c.charCodeAt(0) < 128) ascii++; else other++; }
  return ascii >= other * 2 || (other >= 4 && /^[\p{L}\p{M}\p{N}\p{P}\p{Zs}\p{S}]+$/u.test(t) && !/[\u0080-\u00a0-]/.test(t) && other >= ascii);
}
function scan16(b: Uint8Array, buf: Buffer, min: number, base: number, out: Str[], max: number, be: boolean) {
  const hi = be ? 0 : 1, lo = be ? 1 : 0, n = b.length - 1;
  for (let start = 0; start < 2; start++) {
    for (let i = start; i < n && out.length < max;) {
      if (b[i + hi] !== 0 || !PRINT[b[i + lo]]) { i += 2; continue; }
      const s = i;
      let wide = 0;
      while (i < n) {
        const c = b[i + lo], h = b[i + hi];
        if (h === 0 && PRINT[c]) { i += 2; continue; }
        // accented Latin letters, Greek, Cyrillic
        if ((h === 0 && c >= 0xc0) || (h >= 1 && h <= 4 && c !== 0)) { wide++; i += 2; continue; }
        break;
      }
      const chars = (i - s) / 2;
      if (chars >= min && wide * 3 <= chars) {
        let text: string;
        if (be) { const t = Buffer.from(buf.subarray(s, i)); text = t.swap16().toString('utf16le'); } else text = buf.toString('utf16le', s, i);
        out.push({ addr: base + s, off: s, text, enc: be ? 'utf16be' : 'utf16le', len: i - s });
      }
    }
  }
}

/** Integer arrays taken for text: a single repeated character, a strictly increasing sequence, a mix of scripts, few letters. */
function noise32(t: string): boolean {
  const cps = [...t].map((c) => c.codePointAt(0)!);
  if (cps.every((c) => c === cps[0])) return true;
  let inc = true;
  for (let k = 1; k < cps.length && inc; k++) if (cps[k] <= cps[k - 1]) inc = false;
  if (inc && cps.length >= 4) return true;
  const freq = new Map<number, number>();
  for (const c of cps) freq.set(c, (freq.get(c) ?? 0) + 1);
  if (Math.max(...freq.values()) * 2 > cps.length) return true;
  const hi = cps.filter((c) => c >= 0x80);
  if (!hi.length) return noise(t) || !/[aeiouyAEIOUY]/.test(t);
  // Shifted reading of an ASCII text (“T” becomes U+5400) or round values
  if (hi.filter((c) => (c & 0xff) === 0).length * 2 >= hi.length) return true;
  if (hi.some((c) => script(c) !== script(hi[0]))) return true;
  // Latin accents in a Latin text; otherwise, at least three letters of the same script in a row
  if (hi.every((c) => c >= 0xa0 && c <= 0xff)) return noise(t);
  return !/(?:(?![\x00-\x7f])\p{L}){3}/u.test(t);
}
/** Script of a non-ASCII character (Latin, Greek, Cyrillic…; CJK and Hangul grouped). */
function script(c: number): number {
  if (c < 0x250) return 1;
  if (c >= 0x370 && c < 0x400) return 2;
  if (c >= 0x400 && c < 0x500) return 3;
  if (c >= 0x2010 && c < 0x2070) return 4;
  if ((c >= 0x3000 && c < 0xa000) || (c >= 0xff00 && c < 0xfff0)) return 5;
  if (c >= 0xac00 && c < 0xd7a4) return 6;
  return 0x100 + (c >> 7);
}
/** Allowed UTF-32 character: printable ASCII, or common letters and punctuation (Latin, Greek, Cyrillic, CJK…). */
const wide32 = (c: number) => (c >= 0xa0 && c < 0x2000) || (c >= 0x2010 && c < 0x2070) || (c >= 0x3000 && c < 0xa000) || (c >= 0xac00 && c < 0xd7a4) || (c >= 0xff00 && c < 0xfff0);
function scan32(b: Uint8Array, min: number, base: number, out: Str[], max: number, be: boolean) {
  const n = b.length - 3, rd = be ? (i: number) => ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0 : (i: number) => (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0;
  // Basic Multilingual Plane: the two high-order bytes are zero (quick test before the complete reading)
  const z0 = be ? 0 : 2, z1 = be ? 1 : 3;
  for (let start = 0; start < 4; start++) {
    for (let i = start; i < n && out.length < max;) {
      if (b[i + z0] !== 0 || b[i + z1] !== 0) { i += 4; continue; }
      let c = rd(i);
      if (!(c < 0x80 && PRINT[c]) && !(c >= 0xa0 && wide32(c))) { i += 4; continue; }
      const s = i;
      let wide = 0, chars = 0;
      while (i < n) {
        c = rd(i);
        if (c < 0x80 && PRINT[c]) { i += 4; chars++; continue; }
        if (wide32(c)) { wide++; chars++; i += 4; continue; }
        break;
      }
      // Text mostly ASCII, or of a single other script (checked by noise32), terminated by a null character
      if (chars >= min && (wide * 3 <= chars || (i + 3 < b.length && !rd(i)))) {
        let text = '';
        for (let k = s; k < i; k += 4) text += String.fromCodePoint(rd(k));
        if (!noise32(text)) out.push({ addr: base + s, off: s, text, enc: be ? 'utf32be' : 'utf32le', len: i - s });
      }
    }
  }
}

/** String terminated at a precise address, if it is plausible. */
export function stringAt(p: Program, a: number, min = 2, max = 4096): { text: string; enc: 'ascii' | 'utf8' | 'utf16le' | 'utf32le'; bytes: number } | null {
  const s = p.seg(a);
  if (!s || a - s.start >= s.data.length) return null;
  const d = s.data, o = a - s.start, lim = Math.min(d.length, o + max);
  const c0 = d[o], c1 = d[o + 1];
  if (!PRINT[c0] && c0 < 0xc2) return null;
  // UTF-32 (wchar_t of Unix systems): each character followed by three zeros
  if (c1 === 0 && d[o + 2] === 0 && d[o + 3] === 0 && PRINT[c0] && o + 8 <= lim && PRINT[d[o + 4]] && !d[o + 5] && !d[o + 6] && !d[o + 7] && !(p.arch.bits && a % 4)) {
    let i = o, text = '';
    while (i + 3 < lim) { const c = (d[i] | (d[i + 1] << 8) | (d[i + 2] << 16) | (d[i + 3] << 24)) >>> 0; if (!c) break; if (!(c < 0x80 && PRINT[c]) && !wide32(c)) return null; text += String.fromCodePoint(c); i += 4; }
    if (i + 3 < d.length && (i - o) / 4 >= Math.max(min, 3)) return { text, enc: 'utf32le', bytes: i - o + 4 };
    return null;
  }
  // UTF-16
  if (c1 === 0 && PRINT[c0] && PRINT[d[o + 2]] && d[o + 3] === 0) {
    let i = o;
    while (i + 1 < lim && (d[i] || d[i + 1])) { if (d[i + 1] > 4 || (d[i + 1] === 0 && !PRINT[d[i]] && d[i] < 0xa0)) break; i += 2; }
    if (i + 1 < d.length && !d[i] && !d[i + 1] && (i - o) / 2 >= min) return { text: Buffer.from(d.buffer, d.byteOffset + o, i - o).toString('utf16le'), enc: 'utf16le', bytes: i - o + 2 };
  }
  let i = o, hi = 0;
  for (; i < lim && d[i]; i++) { if (PRINT[d[i]]) continue; if (d[i] >= 0x80) { hi++; continue; } if (d[i] === 0x1b || d[i] === 7) continue; return null; }
  if (i >= d.length || d[i] !== 0 || i - o < min) return null;
  const text = Buffer.from(d.buffer, d.byteOffset + o, i - o).toString('utf8');
  if (hi && text.includes('\ufffd')) return null;
  return { text, enc: hi ? 'utf8' : 'ascii', bytes: i - o + 1 };
}

export class StringIndex {
  readonly list: Str[];
  readonly byAddr = new Map<number, Str>();
  constructor(p: Program, min = 4) {
    const out: Str[] = [];
    for (const s of p.segs) {
      if (!s.data.length || s.name === 'HEADER') continue;
      const exec = s.x;
      for (const x of scanStrings(s.data, { min: exec ? Math.max(min, 8) : min, base: s.start, utf16: !exec || s.data.length < 1 << 20, utf32: !exec || s.data.length < 1 << 20 })) {
        if (exec && noise(x.text)) continue;
        if (!exec && x.len <= 5 && noise(x.text)) continue;
        x.seg = s.name;
        out.push(x);
      }
    }
    out.sort((a, b) => a.addr - b.addr);
    this.list = out;
    for (const s of out) this.byAddr.set(s.addr, s);
  }
  /** String covering the address (start or middle). */
  at(a: number): { str: Str; delta: number } | null {
    const l = this.list;
    let lo = 0, hi = l.length - 1, k = -1;
    while (lo <= hi) { const m = (lo + hi) >> 1; if (l[m].addr <= a) { k = m; lo = m + 1; } else hi = m - 1; }
    for (let i = k; i >= 0 && i > k - 4; i--) if (a >= l[i].addr && a < l[i].addr + l[i].len) return { str: l[i], delta: a - l[i].addr };
    return null;
  }
}
const noise = (t: string) => { let l = 0; for (const c of t) if (/[A-Za-z0-9 _./:-]/.test(c)) l++; return l < t.length * 0.75 || !/[A-Za-z]{3}/.test(t); };

export type StrClass = 'url' | 'ip' | 'email' | 'path' | 'registry' | 'domain' | 'guid' | 'base64' | 'format' | 'sql' | 'crypto' | 'user-agent' | 'command' | 'key' | 'mutex' | 'error';
const TLD = /(?:com|net|org|io|dev|ru|cn|info|biz|co|fr|de|uk|xyz|top|online|site|app|gov|edu|onion|me|tv|cc|pw|su|tk)\b/iy;
const wordAt = (t: string, i: number) => i >= 0 && /\w/.test(t[i]);
/**
 * What /\b(?:[a-z0-9-]{2,}\.)+(?:com|net|...|tk)\b/i tests, in linear time: labels are runs of [a-z0-9-] joined by
 * single dots, each of two characters or more; the first one may start inside its run, on a word boundary.
 */
export function hasDomain(t: string): boolean {
  let prevEnd = -2, prevOk = false;
  for (const m of t.matchAll(/[a-z0-9-]+/gi)) {
    const a = m.index, e = a + m[0].length;
    let ok: boolean = prevOk && a === prevEnd + 1 && t[prevEnd] === '.' && e - a >= 2;
    for (let p = a; !ok && p <= e - 2; p++) if (wordAt(t, p) !== wordAt(t, p - 1)) ok = true;
    if (ok && t[e] === '.') { TLD.lastIndex = e + 1; if (TLD.test(t)) return true; }
    prevEnd = e;
    prevOk = ok;
  }
  return false;
}
const CL: [StrClass, { test(s: string): boolean }][] = [
  ['url', /\b(?:https?|ftp|wss?|tcp|udp|ldap|file|smb|ssh|git|mqtt|redis|mongodb(?:\+srv)?|postgres(?:ql)?|mysql|amqp):\/\/[^\s"'<>]{4,}/i],
  ['email', /\b[\w.+-]{2,64}@[\w-]{2,}(?:\.[\w-]{2,})+\b/],
  ['ip', /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b/],
  ['registry', /\b(?:HKEY_[A-Z_]+|HKLM|HKCU|SOFTWARE\\{1,2}|SYSTEM\\{1,2}CurrentControlSet)/i],
  ['guid', /\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?/i],
  ['path', /(?:^|[\s"'=])(?:[A-Za-z]:\\[^\s"<>|*?]{2,}|\/(?:usr|etc|bin|home|var|tmp|opt|proc|sys|dev|data|system|Library|Applications|private)\/[^\s"']+|%(?:APPDATA|TEMP|TMP|SystemRoot|ProgramFiles|LOCALAPPDATA|USERPROFILE|WINDIR|ProgramData)%)/],
  ['user-agent', /\bMozilla\/\d|\bUser-Agent\b|curl\/\d|python-requests/i],
  ['sql', { test: (t: string) => /\b(?:INSERT\s+INTO|DELETE\s+FROM|CREATE\s+TABLE)\b/i.test(t) || followedBy(t, /\bSELECT\s/gi, /\sFROM\b/gi, /.*/y, 1) || followedBy(t, /\bUPDATE\s/gi, /\sSET\b/gi, /.*/y, 1) }],
  ['command', /\b(?:cmd(?:\.exe)?\s+\/[ck]|powershell|rundll32|regsvr32|schtasks|bitsadmin|certutil|wmic|vssadmin|net\s+(?:user|stop|start)|\/bin\/(?:sh|bash)|chmod\s|wget\s|curl\s|sudo\s|mshta)/i],
  ['key', { test: (t: string) => /-----BEGIN [A-Z ]+-----|\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bgh[pousr]_[0-9A-Za-z]{36}\b|\bsk_live_[0-9a-zA-Z]{24}|\bxox[baprs]-[0-9a-zA-Z-]{10,}/.test(t) || firstPerRun(t, /\beyJ/g, /[\w-]*/y, /eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}/y) !== null }],
  ['crypto', /\b(?:AES|RSA|SHA-?(?:1|224|256|384|512)|MD5|HMAC|ChaCha20|Salsa20|Blowfish|Twofish|DES(?:3|-EDE)?|RC4|ECDSA|ECDH|Curve25519|Ed25519|PBKDF2|bcrypt|scrypt|argon2|BCrypt\w+|Crypt(?:Encrypt|Decrypt|AcquireContext)\w*|OpenSSL|mbedTLS|wolfSSL)\b/],
  ['format', /%[-+ #0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh?|ll?|[jztLqI]|I64|I32)?[diouxXeEfFgGaAcspn]/],
  ['error', /\b(?:error|failed|failure|invalid|exception|cannot|unable to|denied|not found|panic|assert)\b/i],
  ['domain', { test: hasDomain }],
  ['base64', /^(?:[A-Za-z0-9+/]{4}){6,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/],
];
export function classify(t: string): StrClass[] { const r: StrClass[] = []; for (const [k, re] of CL) if (re.test(t)) r.push(k); return r; }
