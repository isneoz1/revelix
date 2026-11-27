// Transformations de données enchaînées, à la manière de CyberChef : codages, opérations bit à bit, déchiffrement,
// empreintes et décompression. « auto » reconnaît et retire les couches successives (Base64, hexadécimal, gzip…).
import { createCipheriv, createDecipheriv, createHash } from 'node:crypto';
import { crc32 } from 'node:zlib';
import { gunzip, inflate, inflateRaw, brotli, zstd, lzmaAlone, xz, bunzip2, lz4Frame, lz4Block, snappy, snappyFramed } from '../archive/codecs.ts';
import { lznt1, xpressHuff, unlzw, szdd } from '../archive/lz.ts';
import { lzfse, lzvn, lzss } from '../archive/lzfse.ts';
import { lzo1x } from '../archive/fs.ts';

export class TransformError extends Error {}
export interface Op { name: string; args: string[]; opts: Record<string, string> }

/** Découpe « a 1 | b key=2 | c "x | y" » en opérations (les guillemets protègent « | » et les espaces). */
export function parseOps(s: string): Op[] {
  const ops: Op[] = [];
  let cur: string[] = [], tok = '', quote = '', had = false;
  const flushTok = () => { if (had) cur.push(tok); tok = ''; had = false; };
  const flushOp = () => { flushTok(); if (cur.length) { const [name, ...rest] = cur, args: string[] = [], opts: Record<string, string> = {}; for (const r of rest) { const m = /^([a-z_]\w*)=(.*)$/is.exec(r); if (m && !r.startsWith('"') && !r.startsWith("'")) opts[m[1].toLowerCase()] = m[2]; else args.push(r); } ops.push({ name: name.toLowerCase(), args, opts }); } cur = []; };
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) { if (ch === '\\' && i + 1 < s.length && (s[i + 1] === quote || s[i + 1] === '\\')) { tok += s[++i]; continue; } if (ch === quote) { quote = ''; tok += ch; continue; } tok += ch; continue; }
    if (ch === '"' || ch === "'") { quote = ch; tok += ch; had = true; continue; }
    if (ch === '|') { flushOp(); continue; }
    if (/\s/.test(ch)) { flushTok(); continue; }
    tok += ch; had = true;
  }
  if (quote) throw new TransformError('guillemet non refermé dans les opérations');
  flushOp();
  return ops;
}
/** Octets d'un argument : 0x41424344, 41424344, "texte", 'texte', b64:…, utf16:"texte". */
export function bytesArg(s: string | undefined, what = 'clé'): Buffer {
  if (s === undefined || s === '') throw new TransformError(`${what} manquante`);
  const q = /^(["'])([\s\S]*)\1$/.exec(s);
  if (q) return Buffer.from(q[2], 'utf8');
  const m = /^(text|utf8|utf16|b64|base64|hex):([\s\S]*)$/i.exec(s);
  if (m) { const v = m[2].replace(/^(["'])([\s\S]*)\1$/, '$2'), k = m[1].toLowerCase(); return k === 'utf16' ? Buffer.from(v, 'utf16le') : k === 'b64' || k === 'base64' ? Buffer.from(v, 'base64') : k === 'hex' ? fromHex(Buffer.from(v)) : Buffer.from(v, 'utf8'); }
  const h = s.replace(/^0x/i, '');
  if (/^(?:[0-9a-f]{2})+$/i.test(h)) return Buffer.from(h, 'hex');
  return Buffer.from(s, 'utf8');
}
export function numArg(s: string | undefined, def?: number): number {
  if (s === undefined || s === '') { if (def !== undefined) return def; throw new TransformError('nombre manquant'); }
  const v = /^-?0x[0-9a-f]+$/i.test(s) ? parseInt(s, 16) : /^-?\d+$/.test(s) ? parseInt(s, 10) : NaN;
  if (!Number.isFinite(v)) throw new TransformError(`nombre invalide : ${s}`);
  return v;
}
const text = (b: Buffer) => b.toString('latin1');

// ───── codages ─────
function fromHex(b: Buffer): Buffer {
  const s = text(b).replace(/0x|\\x|%|[\s,:;{}\[\]"']/gi, '');
  if (!/^[0-9a-f]*$/i.test(s)) throw new TransformError('caractères non hexadécimaux');
  if (s.length % 2) throw new TransformError('nombre impair de chiffres hexadécimaux');
  return Buffer.from(s, 'hex');
}
const STD64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
function fromBase64(b: Buffer, alphabet?: string): Buffer {
  let s = text(b).replace(/\s+/g, '');
  if (alphabet) {
    if (alphabet.length < 64) throw new TransformError('alphabet Base64 : 64 caractères attendus');
    const pad = alphabet[64] ?? '=';
    let o = '';
    for (const ch of s) { if (ch === pad) { o += '='; continue; } const i = alphabet.indexOf(ch); if (i < 0) throw new TransformError(`caractère « ${ch} » hors de l’alphabet Base64 fourni`); o += STD64[i]; }
    s = o;
  } else s = s.replace(/-/g, '+').replace(/_/g, '/');
  s = s.replace(/=+$/, '');
  if (!/^[A-Za-z0-9+/]*$/.test(s)) throw new TransformError('caractères hors de l’alphabet Base64');
  if (s.length % 4 === 1) throw new TransformError('longueur Base64 impossible');
  return Buffer.from(s, 'base64');
}
function fromBase32(b: Buffer, alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'): Buffer {
  const s = text(b).replace(/[\s=]+/g, ''), up = alphabet === 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567' ? s.toUpperCase() : s, out: number[] = [];
  let acc = 0, bits = 0;
  for (const ch of up) { const v = alphabet.indexOf(ch); if (v < 0) throw new TransformError(`caractère « ${ch} » hors de l’alphabet Base32`); acc = (acc << 5) | v; bits += 5; if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 0xff); } acc &= (1 << bits) - 1; }
  return Buffer.from(out);
}
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function fromBase58(s: string): Buffer {
  let v = 0n, zeros = 0;
  for (const ch of s) { const d = B58.indexOf(ch); if (d < 0) throw new TransformError(`caractère « ${ch} » hors de l’alphabet Base58`); v = v * 58n + BigInt(d); }
  for (const ch of s) { if (ch !== '1') break; zeros++; }
  const hex = v ? v.toString(16) : '';
  return Buffer.concat([Buffer.alloc(zeros), Buffer.from(hex.length % 2 ? '0' + hex : hex, 'hex')]);
}
function fromAscii85(b: Buffer): Buffer {
  let s = text(b).replace(/\s+/g, '');
  if (s.startsWith('<~')) s = s.slice(2);
  if (s.endsWith('~>')) s = s.slice(0, -2);
  const out: number[] = [];
  for (let i = 0; i < s.length;) {
    if (s[i] === 'z') { out.push(0, 0, 0, 0); i++; continue; }
    const g = s.slice(i, i + 5), n = g.length;
    if (n === 1) throw new TransformError('groupe Ascii85 tronqué');
    let v = 0;
    for (let k = 0; k < 5; k++) { const c = k < n ? g.charCodeAt(k) - 33 : 84; if (c < 0 || c > 84) throw new TransformError(`caractère « ${g[k]} » hors de l’alphabet Ascii85`); v = v * 85 + c; }
    if (v > 0xffffffff) throw new TransformError('groupe Ascii85 trop grand');
    const w = [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
    out.push(...w.slice(0, n - 1));
    i += n;
  }
  return Buffer.from(out);
}
function urlDecode(b: Buffer, plus: boolean): Buffer {
  const out: number[] = [];
  for (let i = 0; i < b.length; i++) {
    if (b[i] === 0x25 && i + 2 < b.length + 0 && /^[0-9a-f]{2}$/i.test(String.fromCharCode(b[i + 1] ?? 0, b[i + 2] ?? 0))) { out.push(parseInt(String.fromCharCode(b[i + 1], b[i + 2]), 16)); i += 2; continue; }
    out.push(plus && b[i] === 0x2b ? 0x20 : b[i]);
  }
  return Buffer.from(out);
}
const ENT: Record<string, string> = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'", nbsp: ' ' };
function unescape(b: Buffer): Buffer {
  // Travail en latin1 : chaque octet d'origine est conservé ; les points de code décodés sont réécrits en UTF-8.
  const u8 = (s: string) => Buffer.from(s, 'utf8').toString('latin1');
  const s = b.toString('latin1').replace(/\\u\{([0-9a-f]{1,6})\}|\\u([0-9a-f]{4})|%u([0-9a-f]{4})|&#x([0-9a-f]{1,6});|&#(\d{1,7});|&(lt|gt|amp|quot|apos|nbsp);/gi, (_m, a, b2, c, d, e, f) => {
    if (f) return u8(ENT[f.toLowerCase()]);
    const cp = parseInt(a ?? b2 ?? c ?? d ?? e, a || b2 || c || d ? 16 : 10);
    return cp <= 0x10ffff ? u8(String.fromCodePoint(cp)) : '';
  });
  // \xNN et octal restent des octets bruts (pas des points de code).
  const out: number[] = [];
  const raw = Buffer.from(s, 'latin1');
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] !== 0x5c || i + 1 >= raw.length) { out.push(raw[i]); continue; }
    const n = String.fromCharCode(raw[i + 1]);
    const hx = /^x[0-9a-f]{2}$/i.test(String.fromCharCode(raw[i + 1], raw[i + 2] ?? 0, raw[i + 3] ?? 0)) ? parseInt(String.fromCharCode(raw[i + 2], raw[i + 3]), 16) : -1;
    if (hx >= 0) { out.push(hx); i += 3; continue; }
    const oc = /^[0-7]{1,3}/.exec(String.fromCharCode(...raw.subarray(i + 1, i + 4)));
    if (oc && n !== '0' || (oc && oc[0].length > 1)) { out.push(parseInt(oc![0], 8) & 0xff); i += oc![0].length; continue; }
    const simple: Record<string, number> = { n: 10, r: 13, t: 9, '0': 0, a: 7, b: 8, f: 12, v: 11, e: 27, '\\': 92, '"': 34, "'": 39, '/': 47, '`': 96, $: 36 };
    if (n in simple) { out.push(simple[n]); i++; continue; }
    out.push(raw[i]);
  }
  return Buffer.from(out);
}
function charCodes(b: Buffer, base: number): Buffer {
  const re = base === 16 ? /(?:0x)?[0-9a-f]+/gi : base === 8 ? /[0-7]+/g : base === 2 ? /[01]+/g : /\d+/g;
  const vals = (text(b).match(re) ?? []).map((v) => parseInt(v.replace(/^0x/i, ''), base));
  if (!vals.length) throw new TransformError('aucun nombre trouvé');
  return vals.every((v) => v < 256) ? Buffer.from(vals) : Buffer.from(String.fromCodePoint(...vals.filter((v) => v <= 0x10ffff)), 'utf8');
}
function rot(b: Buffer, n: number): Buffer { const o = Buffer.from(b), k = ((n % 26) + 26) % 26; for (let i = 0; i < o.length; i++) { const c = o[i]; if (c >= 65 && c <= 90) o[i] = 65 + ((c - 65 + k) % 26); else if (c >= 97 && c <= 122) o[i] = 97 + ((c - 97 + k) % 26); } return o; }
function rot47(b: Buffer): Buffer { const o = Buffer.from(b); for (let i = 0; i < o.length; i++) if (o[i] >= 33 && o[i] <= 126) o[i] = 33 + ((o[i] - 33 + 47) % 94); return o; }
function swap(b: Buffer, w: number): Buffer { const o = Buffer.from(b); for (let i = 0; i + w <= o.length; i += w) o.subarray(i, i + w).reverse(); return o; }

// ───── chiffrement ─────
export function rc4(key: Buffer, data: Buffer, drop = 0): Buffer {
  if (!key.length) throw new TransformError('clé RC4 vide');
  const S = new Uint8Array(256);
  for (let i = 0; i < 256; i++) S[i] = i;
  for (let i = 0, j = 0; i < 256; i++) { j = (j + S[i] + key[i % key.length]) & 255; [S[i], S[j]] = [S[j], S[i]]; }
  const out = Buffer.alloc(data.length);
  let i = 0, j = 0;
  for (let n = -drop; n < data.length; n++) { i = (i + 1) & 255; j = (j + S[i]) & 255; [S[i], S[j]] = [S[j], S[i]]; if (n >= 0) out[n] = data[n] ^ S[(S[i] + S[j]) & 255]; }
  return out;
}
const rotl = (v: number, c: number) => ((v << c) | (v >>> (32 - c))) >>> 0;
/** Salsa20/20 (clé de 16 ou 32 octets, nonce de 8 octets) : même opération pour chiffrer et déchiffrer. */
export function salsa20(key: Buffer, nonce: Buffer, data: Buffer, counter = 0): Buffer {
  if (key.length !== 16 && key.length !== 32) throw new TransformError('Salsa20 : clé de 16 ou 32 octets');
  if (nonce.length !== 8) throw new TransformError('Salsa20 : nonce de 8 octets');
  const c = Buffer.from(key.length === 32 ? 'expand 32-byte k' : 'expand 16-byte k'), k2 = key.length === 32 ? key.subarray(16) : key;
  const st = new Uint32Array(16);
  st[0] = c.readUInt32LE(0); st[5] = c.readUInt32LE(4); st[10] = c.readUInt32LE(8); st[15] = c.readUInt32LE(12);
  for (let i = 0; i < 4; i++) { st[1 + i] = key.readUInt32LE(4 * i); st[11 + i] = k2.readUInt32LE(4 * i); }
  st[6] = nonce.readUInt32LE(0); st[7] = nonce.readUInt32LE(4);
  st[8] = counter >>> 0; st[9] = Math.floor(counter / 0x100000000) >>> 0;
  const out = Buffer.alloc(data.length), x = new Uint32Array(16), ks = Buffer.alloc(64);
  const q = (a: number, b: number, cc: number, d: number) => { x[b] ^= rotl((x[a] + x[d]) >>> 0, 7); x[cc] ^= rotl((x[b] + x[a]) >>> 0, 9); x[d] ^= rotl((x[cc] + x[b]) >>> 0, 13); x[a] ^= rotl((x[d] + x[cc]) >>> 0, 18); };
  for (let pos = 0; pos < data.length; pos += 64) {
    x.set(st);
    for (let r = 0; r < 10; r++) {
      q(0, 4, 8, 12); q(5, 9, 13, 1); q(10, 14, 2, 6); q(15, 3, 7, 11);
      q(0, 1, 2, 3); q(5, 6, 7, 4); q(10, 11, 8, 9); q(15, 12, 13, 14);
    }
    for (let i = 0; i < 16; i++) ks.writeUInt32LE((x[i] + st[i]) >>> 0, 4 * i);
    for (let i = 0; i < 64 && pos + i < data.length; i++) out[pos + i] = data[pos + i] ^ ks[i];
    if (++st[8] === 0) st[9]++;
  }
  return out;
}
/** TEA et XTEA par blocs de 8 octets (ECB) ; mots de 32 bits gros-boutistes par défaut (vecteurs de référence). */
export function tea(key: Buffer, data: Buffer, o: { xtea: boolean; enc: boolean; le: boolean; rounds: number }): Buffer {
  if (key.length !== 16) throw new TransformError(`${o.xtea ? 'XTEA' : 'TEA'} : clé de 16 octets`);
  if (data.length % 8) throw new TransformError(`${o.xtea ? 'XTEA' : 'TEA'} : longueur multiple de 8 octets attendue`);
  const rd = (b: Buffer, i: number) => (o.le ? b.readUInt32LE(i) : b.readUInt32BE(i)), wr = (b: Buffer, v: number, i: number) => (o.le ? b.writeUInt32LE(v >>> 0, i) : b.writeUInt32BE(v >>> 0, i));
  const k = [rd(key, 0), rd(key, 4), rd(key, 8), rd(key, 12)], D = 0x9e3779b9, out = Buffer.alloc(data.length), n = o.rounds;
  for (let p = 0; p < data.length; p += 8) {
    let v0 = rd(data, p), v1 = rd(data, p + 4);
    if (o.xtea) {
      if (o.enc) { let s = 0; for (let i = 0; i < n; i++) { v0 = (v0 + ((((v1 << 4) ^ (v1 >>> 5)) + v1) ^ (s + k[s & 3]))) >>> 0; s = (s + D) >>> 0; v1 = (v1 + ((((v0 << 4) ^ (v0 >>> 5)) + v0) ^ (s + k[(s >>> 11) & 3]))) >>> 0; } }
      else { let s = Math.imul(D, n) >>> 0; for (let i = 0; i < n; i++) { v1 = (v1 - ((((v0 << 4) ^ (v0 >>> 5)) + v0) ^ (s + k[(s >>> 11) & 3]))) >>> 0; s = (s - D) >>> 0; v0 = (v0 - ((((v1 << 4) ^ (v1 >>> 5)) + v1) ^ (s + k[s & 3]))) >>> 0; } }
    } else if (o.enc) { let s = 0; for (let i = 0; i < n; i++) { s = (s + D) >>> 0; v0 = (v0 + ((((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >>> 5) + k[1])) >>> 0)) >>> 0; v1 = (v1 + ((((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >>> 5) + k[3])) >>> 0)) >>> 0; } }
    else { let s = Math.imul(D, n) >>> 0; for (let i = 0; i < n; i++) { v1 = (v1 - ((((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >>> 5) + k[3])) >>> 0)) >>> 0; v0 = (v0 - ((((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >>> 5) + k[1])) >>> 0)) >>> 0; s = (s - D) >>> 0; } }
    wr(out, v0, p); wr(out, v1, p + 4);
  }
  return out;
}
function block(cipher: 'aes' | 'des3' | 'des', key: Buffer, data: Buffer, op: Op): Buffer {
  const mode = (op.opts.mode ?? (op.opts.iv || op.args[1] ? 'cbc' : 'ecb')).toLowerCase(), enc = 'enc' in op.opts || op.args.includes('enc'), pad = !('nopad' in op.opts || op.args.includes('nopad'));
  let k = key, name: string, ivLen: number;
  if (cipher === 'aes') { if (![16, 24, 32].includes(k.length)) throw new TransformError('AES : clé de 16, 24 ou 32 octets'); name = `aes-${k.length * 8}`; ivLen = 16; }
  else { if (cipher === 'des') { if (k.length !== 8) throw new TransformError('DES : clé de 8 octets'); k = Buffer.concat([k, k, k]); } else if (k.length === 16) k = Buffer.concat([k, k.subarray(0, 8)]); else if (k.length !== 24) throw new TransformError('3DES : clé de 16 ou 24 octets'); name = 'des-ede3'; ivLen = 8; }
  const ivArg = op.opts.iv ?? op.args.find((a, i) => i > 0 && a !== 'enc' && a !== 'nopad');
  const iv = mode === 'ecb' ? null : ivArg ? bytesArg(ivArg, 'IV') : Buffer.alloc(ivLen);
  if (iv && iv.length !== ivLen && !(mode === 'gcm' && cipher === 'aes')) throw new TransformError(`IV de ${ivLen} octets attendu`);
  if (mode === 'gcm') {
    if (cipher !== 'aes') throw new TransformError('GCM : AES seulement');
    // Sans étiquette d'authentification : déchiffrement en CTR à partir du compteur 2 (IV de 12 octets).
    const tag = op.opts.tag ? bytesArg(op.opts.tag, 'étiquette') : null;
    if (tag && !enc) { const d = createDecipheriv(`${name}-gcm` as any, k, iv!) as any; d.setAuthTag(tag); return Buffer.concat([d.update(data), d.final()]); }
    if (iv!.length !== 12) throw new TransformError('GCM sans étiquette : IV de 12 octets attendu');
    const ctr = Buffer.concat([iv!, Buffer.from([0, 0, 0, 2])]), d = createDecipheriv(`${name}-ctr`, k, ctr);
    return Buffer.concat([d.update(data), d.final()]);
  }
  const algo = cipher === 'aes' ? `${name}-${mode}` : mode === 'ecb' ? 'des-ede3' : `des-ede3-${mode}`;
  if (!['ecb', 'cbc', 'ctr', 'cfb', 'ofb'].includes(mode) || (cipher !== 'aes' && mode === 'ctr')) throw new TransformError(`mode « ${mode} » non pris en charge`);
  const c = enc ? createCipheriv(algo, k, iv) : createDecipheriv(algo, k, iv);
  if (mode === 'ecb' || mode === 'cbc') c.setAutoPadding(pad);
  try { return Buffer.concat([c.update(data), c.final()]); } catch (e: any) { throw new TransformError(`${/bad decrypt|wrong final block/i.test(e.message) ? 'remplissage invalide (mauvaise clé, IV ou mode ? essayez nopad)' : e.message}`); }
}

// ───── détection automatique ─────
const printable = (b: Buffer) => { if (!b.length) return 0; let n = 0; for (const c of b) if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13) n++; return n / b.length; };
/** Couche reconnue au début d'un contenu, ou null. */
export function detectLayer(b: Buffer): string | null {
  if (b.length >= 18 && b[0] === 0x1f && b[1] === 0x8b) return 'gzip';
  if (b.length >= 6 && b.subarray(0, 6).equals(Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]))) return 'xz';
  if (b.length >= 4 && b.readUInt32LE(0) === 0xfd2fb528) return 'zstd';
  if (b.length >= 4 && b.readUInt32LE(0) === 0x184d2204) return 'lz4';
  if (b.length >= 10 && b[0] === 0x42 && b[1] === 0x5a && b[2] === 0x68 && b[3] >= 0x31 && b[3] <= 0x39) return 'bzip2';
  if (b.length >= 4 && b[0] === 0x62 && b[1] === 0x76 && b[2] === 0x78 && [0x32, 0x31, 0x6e, 0x2d].includes(b[3])) return 'lzfse';
  if (b.length >= 13 && b[0] === 0x5d && b[1] === 0 && b[2] === 0 && (b[3] | b[4]) !== 0) return 'lzma';
  if (b.length >= 6 && (b[0] & 0x0f) === 8 && b[0] >> 4 <= 7 && ((b[0] << 8) | b[1]) % 31 === 0) { try { inflate(b); return 'zlib'; } catch { /* simple coïncidence */ } }
  if (b.length >= 8 && b.length % 2 === 0) { let z = 0; for (let i = 1; i < b.length; i += 2) if (!b[i]) z++; if (z >= (b.length / 2) * 0.9 && printable(Buffer.from(b.toString('utf16le'), 'latin1')) > 0.85) return 'utf16'; }
  const s = text(b).trim();
  if (s.length >= 8 && printable(b) > 0.97) {
    if (/^(?:0x)?(?:[0-9a-f]{2}[\s,:]?)+$/i.test(s) && s.replace(/0x|[\s,:]/gi, '').length % 2 === 0) return 'hex';
    const c = s.replace(/\s+/g, '');
    if (c.length >= 12 && /^[A-Za-z0-9+/]+={0,2}$/.test(c) && c.length % 4 === 0 && /[A-Z]/.test(c) && /[a-z]/.test(c) && /\d|[+/]/.test(c)) return 'base64';
    if (c.length >= 16 && /^[A-Za-z0-9_-]+$/.test(c) && /[_-]/.test(c) && c.length % 4 !== 1 && /[A-Z]/.test(c) && /[a-z]/.test(c)) return 'base64';
    if (/^(?:[^%]*%[0-9a-f]{2}){3,}/i.test(s) && (s.match(/%[0-9a-f]{2}/gi) ?? []).length * 3 >= s.length * 0.5) return 'url';
    if (/^(?:\d{1,3}\s*,\s*){7,}\d{1,3}$/.test(s)) return 'charcodes';
  }
  return null;
}

interface Def { desc: string; run: (b: Buffer, op: Op) => Buffer }
const D = (desc: string, run: Def['run']): Def => ({ desc, run });
const key = (op: Op) => bytesArg(op.opts.key ?? op.args[0]);
const flag = (op: Op, f: string) => f in op.opts || op.args.includes(f);
const size = (op: Op, def?: number) => numArg(op.opts.size ?? op.args[0], def);
const MAXOUT = 512 << 20;

export const OPS: Record<string, Def> = {
  hex: D('décode du texte hexadécimal (espaces, 0x, \\x, virgules ignorés)', (b) => fromHex(b)),
  tohex: D('écrit en hexadécimal', (b) => Buffer.from(b.toString('hex'))),
  base64: D('décode Base64 (standard ou URL ; alphabet=… pour un alphabet personnalisé)', (b, op) => fromBase64(b, op.opts.alphabet ?? op.args[0])),
  tobase64: D('écrit en Base64', (b) => Buffer.from(b.toString('base64'))),
  base32: D('décode Base32 (RFC 4648 ; alphabet=… sinon)', (b, op) => fromBase32(b, op.opts.alphabet ?? op.args[0])),
  base58: D('décode Base58 (alphabet Bitcoin)', (b) => fromBase58(text(b).trim())),
  base85: D('décode Ascii85 / Base85 (<~ … ~> facultatifs)', (b) => fromAscii85(b)),
  url: D('décode les %XX d’une URL (« plus » : + devient une espace)', (b, op) => urlDecode(b, flag(op, 'plus'))),
  unescape: D('décode \\xNN, \\uNNNN, \\n, %uNNNN, &#NN; et entités HTML', (b) => unescape(b)),
  charcodes: D('liste de codes (« 72,101,108 ») en octets ; base=16 pour 0x48,0x65', (b, op) => charCodes(b, numArg(op.opts.base ?? op.args[0], 10))),
  rot13: D('rotation de 13 lettres', (b) => rot(b, 13)),
  rot: D('rotation de n lettres (rot 3)', (b, op) => rot(b, numArg(op.opts.n ?? op.args[0], 13))),
  rot47: D('rotation ROT47 des caractères imprimables', (b) => rot47(b)),
  reverse: D('inverse l’ordre des octets', (b) => Buffer.from(b).reverse()),
  utf16: D('texte UTF-16 petit-boutiste en UTF-8', (b) => Buffer.from(b.toString('utf16le'), 'utf8')),
  utf16be: D('texte UTF-16 gros-boutiste en UTF-8', (b) => Buffer.from(swap(b, 2).toString('utf16le'), 'utf8')),
  toutf16: D('texte UTF-8 en UTF-16 petit-boutiste', (b) => Buffer.from(b.toString('utf8'), 'utf16le')),
  xor: D('XOR avec une clé répétée (xor 0x5a, xor "clé") ; nullsafe laisse les octets 0 et égaux à la clé ; step=n fait varier une clé d’un octet', (b, op) => {
    const k = key(op), step = numArg(op.opts.step, 0), safe = flag(op, 'nullsafe'), o = Buffer.alloc(b.length);
    for (let i = 0; i < b.length; i++) { const kk = step ? (k[0] + i * step) & 255 : k[i % k.length]; o[i] = safe && (b[i] === 0 || b[i] === kk) ? b[i] : b[i] ^ kk; }
    return o;
  }),
  add: D('ajoute n à chaque octet (modulo 256)', (b, op) => { const n = numArg(op.args[0] ?? op.opts.n); return Buffer.from(b.map((x) => (x + n) & 255)); }),
  sub: D('retranche n de chaque octet (modulo 256)', (b, op) => { const n = numArg(op.args[0] ?? op.opts.n); return Buffer.from(b.map((x) => (x - n) & 255)); }),
  not: D('inverse chaque bit', (b) => Buffer.from(b.map((x) => ~x & 255))),
  rol: D('rotation à gauche de n bits dans chaque octet', (b, op) => { const n = numArg(op.args[0] ?? op.opts.n) & 7; return Buffer.from(b.map((x) => ((x << n) | (x >> (8 - n))) & 255)); }),
  ror: D('rotation à droite de n bits dans chaque octet', (b, op) => { const n = numArg(op.args[0] ?? op.opts.n) & 7; return Buffer.from(b.map((x) => ((x >> n) | (x << (8 - n))) & 255)); }),
  swap16: D('inverse l’ordre des octets par mots de 16 bits', (b) => swap(b, 2)),
  swap32: D('inverse l’ordre des octets par mots de 32 bits', (b) => swap(b, 4)),
  swap64: D('inverse l’ordre des octets par mots de 64 bits', (b) => swap(b, 8)),
  slice: D('garde de début à fin (exclue) ; négatif = depuis la fin (slice 16 -4)', (b, op) => { const s = numArg(op.args[0] ?? op.opts.start, 0), e = op.args[1] ?? op.opts.end; return Buffer.from(b.subarray(s, e === undefined ? undefined : numArg(e))); }),
  skip: D('retire les n premiers octets', (b, op) => Buffer.from(b.subarray(numArg(op.args[0] ?? op.opts.n)))),
  take: D('garde les n premiers octets', (b, op) => Buffer.from(b.subarray(0, numArg(op.args[0] ?? op.opts.n)))),
  strip: D('retire les octets nuls et les espaces aux deux bouts', (b) => { let s = 0, e = b.length; const w = (c: number) => c === 0 || c === 32 || (c >= 9 && c <= 13); while (s < e && w(b[s])) s++; while (e > s && w(b[e - 1])) e--; return Buffer.from(b.subarray(s, e)); }),
  rc4: D('RC4 (rc4 "clé" ; drop=n jette les n premiers octets du flux)', (b, op) => rc4(key(op), b, numArg(op.opts.drop, 0))),
  aes: D('AES : aes CLÉ [iv=…] [mode=cbc|ecb|ctr|cfb|ofb|gcm] [tag=…] [nopad] [enc]', (b, op) => block('aes', key(op), b, op)),
  des3: D('Triple DES : des3 CLÉ [iv=…] [mode=cbc|ecb|cfb|ofb] [nopad] [enc]', (b, op) => block('des3', key(op), b, op)),
  des: D('DES : des CLÉ [iv=…] [mode=cbc|ecb|cfb|ofb] [nopad] [enc]', (b, op) => block('des', key(op), b, op)),
  chacha20: D('ChaCha20 : chacha20 CLÉ NONCE [counter=0] (nonce de 12 ou 8 octets)', (b, op) => {
    const k = key(op), n = bytesArg(op.opts.nonce ?? op.args[1], 'nonce'), ctr = numArg(op.opts.counter, 0);
    if (k.length !== 32) throw new TransformError('ChaCha20 : clé de 32 octets');
    const iv = Buffer.alloc(16);
    if (n.length === 12) { iv.writeUInt32LE(ctr >>> 0, 0); n.copy(iv, 4); } else if (n.length === 8) { iv.writeUInt32LE(ctr >>> 0, 0); iv.writeUInt32LE(Math.floor(ctr / 0x100000000) >>> 0, 4); n.copy(iv, 8); } else throw new TransformError('ChaCha20 : nonce de 12 ou 8 octets');
    const d = createDecipheriv('chacha20', k, iv);
    return Buffer.concat([d.update(b), d.final()]);
  }),
  salsa20: D('Salsa20 : salsa20 CLÉ NONCE [counter=0] (clé de 16 ou 32 octets, nonce de 8)', (b, op) => salsa20(key(op), bytesArg(op.opts.nonce ?? op.args[1], 'nonce'), b, numArg(op.opts.counter, 0))),
  tea: D('TEA (ECB, 32 cycles) : tea CLÉ [le] [enc]', (b, op) => tea(key(op), b, { xtea: false, enc: flag(op, 'enc'), le: flag(op, 'le'), rounds: numArg(op.opts.rounds, 32) })),
  xtea: D('XTEA (ECB) : xtea CLÉ [rounds=32] [le] [enc]', (b, op) => tea(key(op), b, { xtea: true, enc: flag(op, 'enc'), le: flag(op, 'le'), rounds: numArg(op.opts.rounds, 32) })),
  md5: D('empreinte MD5 (16 octets)', (b) => createHash('md5').update(b).digest()),
  sha1: D('empreinte SHA-1 (20 octets)', (b) => createHash('sha1').update(b).digest()),
  sha256: D('empreinte SHA-256 (32 octets)', (b) => createHash('sha256').update(b).digest()),
  sha512: D('empreinte SHA-512 (64 octets)', (b) => createHash('sha512').update(b).digest()),
  crc32: D('CRC32 (4 octets, gros-boutiste)', (b) => { const o = Buffer.alloc(4); o.writeUInt32BE(crc32(b) >>> 0); return o; }),
  zlib: D('décompresse zlib (en-tête 78 xx)', (b) => inflate(b)),
  deflate: D('décompresse Deflate brut', (b) => inflateRaw(b)),
  gzip: D('décompresse gzip', (b) => gunzip(b)),
  brotli: D('décompresse Brotli', (b) => brotli(b)),
  zstd: D('décompresse Zstandard', (b) => zstd(b)),
  lzma: D('décompresse LZMA (format .lzma)', (b) => lzmaAlone(b)),
  xz: D('décompresse XZ', (b) => xz(b)),
  bzip2: D('décompresse bzip2', (b) => bunzip2(b)),
  lz4: D('décompresse LZ4 (trame ; size=n pour un bloc brut)', (b, op) => (op.opts.size || op.args[0] ? lz4Block(b, size(op)) : lz4Frame(b))),
  snappy: D('décompresse Snappy (brut ou tramé)', (b) => (b.length >= 10 && b[0] === 0xff && b.toString('latin1', 4, 10) === 'sNaPpY' ? snappyFramed(b) : snappy(b))),
  lznt1: D('décompresse LZNT1 (Windows RtlDecompressBuffer)', (b) => lznt1(b, MAXOUT)),
  xpress: D('décompresse Xpress Huffman (Windows) : xpress size=n', (b, op) => xpressHuff(b, size(op))),
  lzo: D('décompresse LZO1X (size=n, taille maximale)', (b, op) => lzo1x(b, size(op, 64 << 20))),
  lzfse: D('décompresse LZFSE (Apple)', (b) => lzfse(b, MAXOUT)),
  lzvn: D('décompresse LZVN (Apple) : lzvn size=n', (b, op) => lzvn(b, size(op))),
  lzss: D('décompresse LZSS (Apple, noyau) : lzss size=n', (b, op) => lzss(b, size(op))),
  lzw: D('décompresse LZW (compress, .Z)', (b) => unlzw(b, MAXOUT)),
  szdd: D('décompresse SZDD (compress.exe de Microsoft)', (b) => szdd(b).data),
};
export const ALIASES: Record<string, string> = { b64: 'base64', frombase64: 'base64', fromhex: 'hex', unhex: 'hex', ascii85: 'base85', a85: 'base85', inflate: 'zlib', gunzip: 'gzip', unzlib: 'zlib', bz2: 'bzip2', urldecode: 'url', utf16le: 'utf16', rc4drop: 'rc4', '3des': 'des3', tripledes: 'des3', fromcharcode: 'charcodes', chars: 'charcodes', compress: 'lzw' };

/** Applique une chaîne d'opérations ; « auto » retire les couches reconnues (au plus 12). */
export function runOps(input: Buffer, ops: Op[]): { out: Buffer; steps: { op: string; taille: number }[] } {
  let b = input;
  const steps: { op: string; taille: number }[] = [];
  for (const op of ops) {
    if (op.name === 'auto') {
      const max = numArg(op.opts.max ?? op.args[0], 12);
      for (let i = 0; i < max; i++) {
        const l = detectLayer(b);
        if (!l) break;
        let next: Buffer;
        try { next = OPS[l].run(b, { name: l, args: [], opts: {} }); } catch { break; }
        if (!next.length || next.equals(b)) break;
        b = next; steps.push({ op: `auto → ${l}`, taille: b.length });
      }
      continue;
    }
    const name = ALIASES[op.name] ?? op.name, def = OPS[name];
    if (!def) throw new TransformError(`opération inconnue « ${op.name} » (op=list pour la liste)`);
    try { b = def.run(b, op); } catch (e: any) { throw new TransformError(`« ${op.name} » : ${e instanceof TransformError ? e.message : e?.message ?? e}`); }
    if (b.length > MAXOUT) throw new TransformError(`« ${op.name} » : résultat de plus de 512 Mio`);
    steps.push({ op: [op.name, ...op.args.map((a) => (/^(["']).*\1$/.test(a) ? a : a.length > 40 ? a.slice(0, 37) + '…' : a)), ...Object.entries(op.opts).map(([k, v]) => `${k}=${v.length > 40 ? v.slice(0, 37) + '…' : v}`)].join(' '), taille: b.length });
  }
  return { out: b, steps };
}
export { printable };
