// Addresses of cryptocurrency wallets in a text. Each format carries a checksum, recomputed on every candidate: a random
// word of the right shape is not taken for an address, nor is a damaged one. Two exceptions, told by a note: an Ethereum
// address may be written without its checksum (it is then all in one case), and Solana has none: its addresses are taken only
// when the text around them speaks of Solana.
import { createHash } from 'node:crypto';
import { crc32 } from '../archive/crc.ts';
import { fromBase58 } from './transforms.ts';

export const WALLETS = ['bitcoin', 'ethereum', 'monero', 'litecoin', 'dogecoin', 'dash', 'zcash', 'bitcoin_cash', 'tron', 'ripple', 'stellar', 'cardano', 'nano', 'polkadot', 'algorand', 'tezos', 'ton', 'cosmos', 'solana'] as const;
export type Wallet = (typeof WALLETS)[number];
export interface Found { type: Wallet; note?: string }

// ---------- Hash functions Node does not have ----------
const M64 = (1n << 64n) - 1n, rotl = (v: bigint, n: number) => (n ? ((v << BigInt(n)) | (v >> BigInt(64 - n))) & M64 : v), rotr = (v: bigint, n: number) => rotl(v, 64 - n);
/** The constants of the 24 rounds of Keccak: seven bits of a shift register each. */
const ROUNDS = (() => { let r = 1; return Array.from({ length: 24 }, () => { let c = 0n; for (let j = 0; j < 7; j++) { if (r & 1) c |= 1n << BigInt(2 ** j - 1); r = r & 0x80 ? (r << 1) ^ 0x171 : r << 1; } return c; }); })();
/** Keccak-256 as Ethereum and Monero use it: with the padding of the original submission, not that of SHA-3. */
export function keccak256(data: Uint8Array): Buffer {
  const rate = 136, msg = Buffer.concat([data, Buffer.alloc(rate - (data.length % rate))]), s = new Array<bigint>(25).fill(0n); msg[data.length] ^= 1; msg[msg.length - 1] ^= 0x80;
  for (let o = 0; o < msg.length; o += rate) {
    for (let i = 0; i < rate / 8; i++) s[i] ^= msg.readBigUInt64LE(o + i * 8);
    for (const rc of ROUNDS) {
      const c = [0, 1, 2, 3, 4].map((x) => s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]); for (let i = 0; i < 25; i++) s[i] ^= c[(i + 4) % 5] ^ rotl(c[(i + 1) % 5], 1);
      let x = 1, y = 0, v = s[1]; for (let t = 1; t <= 24; t++) { [x, y] = [y, (2 * x + 3 * y) % 5]; const k = x + 5 * y, had = s[k]; s[k] = rotl(v, ((t * (t + 1)) / 2) % 64); v = had; }
      for (let j = 0; j < 25; j += 5) { const l = s.slice(j, j + 5); for (let i = 0; i < 5; i++) s[j + i] = l[i] ^ (l[(i + 1) % 5] ^ M64) & l[(i + 2) % 5]; }
      s[0] ^= rc;
    }
  }
  const out = Buffer.alloc(32); for (let i = 0; i < 4; i++) out.writeBigUInt64LE(s[i], i * 8); return out;
}
const IV = [0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n, 0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n];
/** The order in which each round of BLAKE2 takes the sixteen words of a block (RFC 7693, 2.7). */
const ORDER = ['0123456789abcdef', 'ea489fd61c02b753', 'b8c052fdae367194', '7931dcbe265a40f8', '905724afe1bc683d', '2c6a0b834d75fe19', 'c51fed4a0763928b', 'db7ec13950f4862a', '6fe9b308c2d714a5', 'a2847615fb9e3cd0'].map((l) => [...l].map((d) => parseInt(d, 16)));
/** BLAKE2b without a key and with a digest of 1 to 64 bytes: its size changes the whole result, and Node only has that of 64. */
export function blake2b(data: Uint8Array, size: number): Buffer {
  const h = [...IV], n = Math.max(1, Math.ceil(data.length / 128)), msg = Buffer.alloc(n * 128); h[0] ^= 0x01010000n ^ BigInt(size); msg.set(data);
  for (let b = 0; b < n; b++) {
    const last = b === n - 1, m = Array.from({ length: 16 }, (_, i) => msg.readBigUInt64LE(b * 128 + i * 8)), v = [...h, ...IV]; v[12] ^= BigInt(last ? data.length : (b + 1) * 128); if (last) v[14] ^= M64;
    const mix = (i: number, j: number, k: number, l: number, x: bigint, y: bigint) => { v[i] = (v[i] + v[j] + x) & M64; v[l] = rotr(v[l] ^ v[i], 32); v[k] = (v[k] + v[l]) & M64; v[j] = rotr(v[j] ^ v[k], 24); v[i] = (v[i] + v[j] + y) & M64; v[l] = rotr(v[l] ^ v[i], 16); v[k] = (v[k] + v[l]) & M64; v[j] = rotr(v[j] ^ v[k], 63); };
    for (let r = 0; r < 12; r++) { const s = ORDER[r % 10]; for (let i = 0; i < 4; i++) mix(i, i + 4, i + 8, i + 12, m[s[2 * i]], m[s[2 * i + 1]]); for (let i = 0; i < 4; i++) mix(i, ((i + 1) % 4) + 4, ((i + 2) % 4) + 8, ((i + 3) % 4) + 12, m[s[2 * i + 8]], m[s[2 * i + 9]]); }
    for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
  }
  const out = Buffer.alloc(64); h.forEach((x, i) => out.writeBigUInt64LE(x, i * 8)); return out.subarray(0, size);
}
const sha256d = (b: Uint8Array) => createHash('sha256').update(createHash('sha256').update(b).digest()).digest();
/** CRC-16/XMODEM: polynomial 0x1021, from zero, most significant bit first. */
const xmodem = (b: Uint8Array) => { let c = 0; for (const x of b) { c ^= x << 8; for (let i = 0; i < 8; i++) c = c & 0x8000 ? ((c << 1) ^ 0x1021) & 0xffff : c << 1; } return c; };

// ---------- Base 58 ----------
/** What begins an address closed by a double SHA-256, before its 20 bytes. */
const VERSIONS: Record<string, Wallet> = { '00': 'bitcoin', '05': 'bitcoin', '30': 'litecoin', '32': 'litecoin', '1e': 'dogecoin', '16': 'dogecoin', '4c': 'dash', '10': 'dash', '1cb8': 'zcash', '1cbd': 'zcash', '41': 'tron', '06a19f': 'tezos', '06a1a1': 'tezos', '06a1a4': 'tezos', '06a1a6': 'tezos', '025a79': 'tezos' };
const BITCOIN = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz', RIPPLE = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
const decode58 = (s: string): Buffer | null => { try { return fromBase58(s); } catch { return null; } };
const closed = (b: Buffer | null): b is Buffer => !!b && b.length >= 25 && b.length <= 27 && sha256d(b.subarray(0, -4)).subarray(0, 4).equals(b.subarray(-4));
/** Monero cuts its address into blocks of 8 bytes, written with 11 characters each; the last one has 5 bytes and 7 characters. */
function monero(s: string): boolean {
  const out: Buffer[] = []; for (let i = 0; i < s.length; i += 11) { const w = s.slice(i, i + 11), size = w.length === 11 ? 8 : 5, h = [...w].reduce((v, c) => v * 58n + BigInt(BITCOIN.indexOf(c)), 0n).toString(16).padStart(size * 2, '0'); if (h.length > size * 2) return false; out.push(Buffer.from(h, 'hex')); }
  const b = Buffer.concat(out); return (b.length === 69 ? b[0] === 18 || b[0] === 42 : b[0] === 19) && keccak256(b.subarray(0, -4)).subarray(0, 4).equals(b.subarray(-4));
}
/** An address of Cardano's first era: a list of two in CBOR, the content (tag 24, a string of bytes) and its CRC-32. */
const byron = (b: Buffer | null): boolean => { if (!b || b.length < 40 || b.readUInt32BE(0) !== 0x82d81858) return false; const e = 5 + b[4]; return b.length === e + 5 && b[e] === 0x1a && b.readUInt32BE(e + 1) === crc32(b.subarray(5, e)); };
const SOLANA = /\bsolana\b|\blamports?\b|\bspl[-_ ]?token\b|\bphantom\b|\bSOL\b/i;
function base58(s: string, around: () => string): Found | null {
  const n = s.length, c = s[0];
  if (n === 95 || n === 106) return (c === '4' || c === '8') && monero(s) ? { type: 'monero' } : null;
  if (n > 48) return /^(?:Ae2|Ddz)/.test(s) && byron(decode58(s)) ? { type: 'cardano' } : null;
  if (c === 'r' && n <= 35 && closed(decode58([...s].map((x) => BITCOIN[RIPPLE.indexOf(x)]).join(''))) && s.length >= 25) return { type: 'ripple' };
  const b = decode58(s); if (!b) return null;
  if (closed(b)) { const t = VERSIONS[b.subarray(0, -24).toString('hex')]; if (t) return { type: t }; }
  // Polkadot (0), Kusama (2) and the form common to their networks (42): one byte, the key, two bytes of BLAKE2b
  if (b.length === 35 && (b[0] === 0 || b[0] === 2 || b[0] === 42) && createHash('blake2b512').update('SS58PRE').update(b.subarray(0, 33)).digest().subarray(0, 2).equals(b.subarray(33))) return { type: 'polkadot', note: b[0] === 2 ? 'Kusama' : b[0] === 42 ? 'generic form of the Polkadot networks' : undefined };
  if (b.length === 32 && n >= 32 && n <= 44 && /[a-z]/.test(s) && /[A-Z]/.test(s) && /\d/.test(s) && SOLANA.test(around())) return { type: 'solana', note: 'this format has no checksum: recognized by its size and the words around it' };
  return null;
}

// ---------- Base 32 ----------
const BECH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l', POLY = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
/** Prefixes of the addresses written in Bech32: Bitcoin, Litecoin, Cardano, the shielded and unified ones of Zcash, the networks of Cosmos. */
const PREFIXES: Record<string, Wallet> = { bc: 'bitcoin', ltc: 'litecoin', addr: 'cardano', stake: 'cardano', zs: 'zcash', u: 'zcash', ...Object.fromEntries('cosmos osmo terra juno inj sei celestia dydx kava secret akash axelar stars noble neutron bnb thor'.split(' ').map((p) => [p, 'cosmos' as Wallet])) };
/** Bech32 (constant 1) or Bech32m (0x2bc830a3): the prefix, the 5-bit values, which of the two; null when the checksum is wrong. */
function bech32(s: string): { prefix: string; data: number[]; m: boolean } | null {
  const low = s.toLowerCase(), p = low.lastIndexOf('1'); if (p < 1 || p + 7 > low.length || (s !== low && s !== s.toUpperCase())) return null;
  const prefix = low.slice(0, p), data = [...low.slice(p + 1)].map((c) => BECH.indexOf(c)), codes = [...prefix].map((c) => c.charCodeAt(0)); if (data.includes(-1)) return null;
  let k = 1; for (const v of [...codes.map((c) => c >> 5), 0, ...codes.map((c) => c & 31), ...data]) { const top = k >>> 25; k = ((k & 0x1ffffff) << 5) ^ v; for (let i = 0; i < 5; i++) if ((top >>> i) & 1) k ^= POLY[i]; }
  return k === 1 || k === 0x2bc830a3 ? { prefix, data: data.slice(0, -6), m: k !== 1 } : null;
}
function segwit(s: string): Found | null {
  const b = bech32(s), type = b && PREFIXES[b.prefix]; if (!type) return null; const bytes = (b.data.length * 5) >> 3;
  // Bitcoin and Litecoin: a version, then 20 or 32 bytes for version 0, 2 to 40 for the others, which use the second checksum
  if (type === 'bitcoin' || type === 'litecoin') { const n = ((b.data.length - 1) * 5) >> 3, v = b.data[0]; return v <= 16 && (v ? b.m && n >= 2 && n <= 40 : !b.m && (n === 20 || n === 32)) ? { type } : null; }
  return bytes >= 20 ? { type } : null;
}
/** Bitcoin Cash: 40 bits of checksum over the prefix, written or not, and the values. */
function cash(s: string): Found | null {
  const v = [...[...'bitcoincash'].map((c) => c.charCodeAt(0) & 31), 0, ...[...s.slice(s.indexOf(':') + 1)].map((c) => BECH.indexOf(c))], G = [0x98f2bc8e61n, 0x79b76d99e2n, 0xf33e5fb3c4n, 0xae2eabe2a8n, 0x1e4f43e470n];
  let c = 1n; for (const d of v) { const top = Number(c >> 35n); c = ((c & 0x07ffffffffn) << 5n) ^ BigInt(d); for (let i = 0; i < 5; i++) if ((top >> i) & 1) c ^= G[i]; } return c === 1n ? { type: 'bitcoin_cash' } : null;
}
/** The bytes of a text in base 32 with this alphabet; the bits beyond the last whole byte are left out. */
const bits = (s: string, alphabet: string): bigint => [...s].reduce((v, c) => (v << 5n) | BigInt(alphabet.indexOf(c)), 0n);
const base32 = (s: string): Buffer => { const extra = (s.length * 5) % 8; return Buffer.from((bits(s, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567') >> BigInt(extra)).toString(16).padStart(((s.length * 5) >> 3) * 2, '0'), 'hex'); };
const stellar = (s: string): Found | null => { const b = base32(s); return b[0] === 48 && xmodem(b.subarray(0, 33)) === b.readUInt16LE(33) ? { type: 'stellar' } : null; };
const algorand = (s: string): Found | null => { const b = base32(s); return createHash('sha512-256').update(b.subarray(0, 32)).digest().subarray(-4).equals(b.subarray(32, 36)) ? { type: 'algorand' } : null; };
/** Nano: 4 bits of zero and the 32 bytes of the key, then their BLAKE2b digest of 5 bytes, last byte first. */
const nano = (s: string): Found | null => { const v = bits(s.slice(s.indexOf('_') + 1), '13456789abcdefghijkmnopqrstuwxyz'), key = Buffer.from((v >> 40n).toString(16).padStart(64, '0'), 'hex'), sum = Buffer.from((v & 0xffffffffffn).toString(16).padStart(10, '0'), 'hex'); return key.length === 32 && blake2b(key, 5).reverse().equals(sum) ? { type: 'nano' } : null; };

// ---------- The others ----------
/** TON: flags (bounceable or not, test network), the chain, 32 bytes, a CRC. */
const ton = (s: string): Found | null => { const b = Buffer.from(s, 'base64'), flag = b[0] & 0x7f; return b.length === 36 && (flag === 0x11 || flag === 0x51) && (b[1] === 0 || b[1] === 0xff) && xmodem(b.subarray(0, 34)) === b.readUInt16BE(34) ? { type: 'ton', note: b[0] & 0x80 ? 'test network' : undefined } : null; };
/** Ethereum and its many relatives (BNB Chain, Polygon, Arbitrum…): the capitals of the address are its checksum (EIP-55). */
function ethereum(s: string): Found | null {
  const a = s.slice(2), low = a.toLowerCase(); if (!/[a-f]/.test(low) || !/\d/.test(low) || new Set(low).size <= 6) return null; if (a === low || a === a.toUpperCase()) return { type: 'ethereum' };
  const h = keccak256(Buffer.from(low)).toString('hex'), right = [...low].every((c, i) => (parseInt(h[i], 16) > 7 ? c.toUpperCase() : c) === a[i]); return { type: 'ethereum', note: right ? undefined : 'its capitals do not match its checksum (EIP-55)' };
}

/** Shapes to look for, and what tells whether a text of that shape is an address. */
export const WALLET_SHAPES: { re: RegExp; find: (m: string, around: () => string) => Found | null }[] = [
  { re: /(?<!\w)[1-9A-HJ-NP-Za-km-z]{25,110}(?!\w)/g, find: base58 },
  { re: /(?<!\w)(?:bc|ltc|addr|stake|zs|u|cosmos|osmo|terra|juno|inj|sei|celestia|dydx|kava|secret|akash|axelar|stars|noble|neutron|bnb|thor)1[02-9ac-hj-np-z]{38,400}(?!\w)|(?<!\w)(?:BC|LTC)1[02-9AC-HJ-NP-Z]{38,71}(?!\w)|(?<!\w)bc1p[02-9ac-hj-np-z]{10,37}(?!\w)/g, find: segwit },
  { re: /(?<!\w)(?:bitcoincash:)?[qp][02-9ac-hj-np-z]{41}(?!\w)/g, find: cash }, { re: /(?<!\w)0x[0-9a-fA-F]{40}(?!\w)/g, find: ethereum },
  { re: /(?<!\w)(?:nano|xrb)_[13][13-9a-km-uw-z]{59}(?!\w)/g, find: nano }, { re: /(?<!\w)G[A-D][A-Z2-7]{54}(?!\w)/g, find: stellar }, { re: /(?<!\w)[A-Z2-7]{58}(?!\w)/g, find: algorand },
  { re: /(?<![\w+/=-])[EUk0][Qf][\w+/-]{46}(?![\w+/=-])/g, find: ton },
];
