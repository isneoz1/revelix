// Cryptographic keys in a file or a memory dump: expanded AES key schedules (in the manner
// of aeskeyfind), RSA / EC / Ed25519 private keys in DER or PEM, X.509 certificates, OpenSSH and PuTTY keys,
// Bitcoin keys in WIF format. Each finding is validated (ASN.1 structure read back by OpenSSL, checksum…).
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { certInfo, pemBlocks } from '../formats/asn1.ts';
import { fromBase58 } from './transforms.ts';
import { plural } from '../util/cut.ts';

export interface KeyHit { type: string; off: number; size: number; detail: Record<string, any>; secret?: Buffer; der?: Buffer; pem?: string; /** file inside the target (package, archive) */ file?: string }

// ───── AES ─────
/** Computed AES S-box (inverse in GF(2^8) then affine transformation). */
export const SBOX = (() => {
  const s = new Uint8Array(256), rot = (x: number, n: number) => ((x << n) | (x >> (8 - n))) & 0xff;
  let p = 1, q = 1;
  do {
    p = (p ^ ((p << 1) & 0xff) ^ (p & 0x80 ? 0x1b : 0)) & 0xff;
    q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff; if (q & 0x80) q ^= 0x09;
    s[p] = q ^ rot(q, 1) ^ rot(q, 2) ^ rot(q, 3) ^ rot(q, 4) ^ 0x63;
  } while (p !== 1);
  s[0] = 0x63;
  return s;
})();
const RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
/** Complete AES key schedule (bytes in FIPS-197 order). */
export function expandKey(key: Uint8Array): Uint8Array {
  const nk = key.length / 4, nr = nk + 6, w = new Uint8Array(16 * (nr + 1));
  w.set(key);
  for (let i = nk; i < 4 * (nr + 1); i++) {
    let a = w[4 * i - 4], b = w[4 * i - 3], c = w[4 * i - 2], d = w[4 * i - 1];
    if (i % nk === 0) { const t = a; a = SBOX[b] ^ RCON[i / nk - 1]; b = SBOX[c]; c = SBOX[d]; d = SBOX[t]; }
    else if (nk > 6 && i % nk === 4) { a = SBOX[a]; b = SBOX[b]; c = SBOX[c]; d = SBOX[d]; }
    const j = 4 * (i - nk);
    w[4 * i] = w[j] ^ a; w[4 * i + 1] = w[j + 1] ^ b; w[4 * i + 2] = w[j + 2] ^ c; w[4 * i + 3] = w[j + 3] ^ d;
  }
  return w;
}
/** AES-128/192/256 key schedules present in clear, bytes in FIPS order or reversed 32-bit words (OpenSSL…). */
export function findAes(b: Uint8Array, o: { align?: number; max?: number; signal?: AbortSignal; progress?: (d: number, t: number) => void } = {}): KeyHit[] {
  const out: KeyHit[] = [], step = o.align ?? 4, end = Math.min(b.length, o.max ?? b.length), seen = new Set<string>();
  // Byte k (FIPS order) of word i of a schedule starting at p, according to the storage order.
  const at = (p: number, i: number, k: number, sw: boolean) => b[p + 4 * i + (sw ? 3 - k : k)];
  for (let p = 0; p + 176 <= end; p += step) {
    if ((p & 0xfffff) === 0) { if (o.signal?.aborted) break; o.progress?.(p, end); }
    if (b[p] === b[p + 1] && b[p] === b[p + 2] && b[p] === b[p + 3] && b[p] === b[p + 4] && b[p] === b[p + 5]) continue;
    for (const nk of [4, 6, 8]) {
      const len = 16 * (nk + 7);
      if (p + len > end) continue;
      for (const sw of [false, true]) {
        // First derived word: w[nk] = w[0] ^ SubWord(RotWord(w[nk-1])) ^ Rcon[1]; compared byte by byte.
        if ((at(p, 0, 0, sw) ^ SBOX[at(p, nk - 1, 1, sw)] ^ 0x01) !== at(p, nk, 0, sw)) continue;
        if ((at(p, 0, 1, sw) ^ SBOX[at(p, nk - 1, 2, sw)]) !== at(p, nk, 1, sw)) continue;
        if ((at(p, 0, 2, sw) ^ SBOX[at(p, nk - 1, 3, sw)]) !== at(p, nk, 2, sw)) continue;
        if ((at(p, 0, 3, sw) ^ SBOX[at(p, nk - 1, 0, sw)]) !== at(p, nk, 3, sw)) continue;
        const key = new Uint8Array(4 * nk);
        for (let i = 0; i < nk; i++) for (let k = 0; k < 4; k++) key[4 * i + k] = at(p, i, k, sw);
        const full = expandKey(key);
        let ok = true;
        for (let i = nk; i < full.length / 4 && ok; i++) for (let k = 0; k < 4; k++) if (full[4 * i + k] !== at(p, i, k, sw)) { ok = false; break; }
        if (!ok) continue;
        const hex = Buffer.from(key).toString('hex');
        if (seen.has(hex)) continue;
        seen.add(hex);
        out.push({ type: `AES-${nk * 32}`, off: p, size: len, detail: { order: sw ? '32-bit words reversed (OpenSSL, mbedTLS…)' : 'FIPS-197 (bytes in order)', table: `${plural(len, 'byte')}` }, secret: Buffer.from(key) });
      }
    }
  }
  return out;
}

// ───── DER / PEM ─────
/** Total length of a DER element starting at i (0 if unreadable). */
function derTotal(b: Uint8Array, i: number): number {
  if (b[i] !== 0x30 || i + 2 > b.length) return 0;
  const l = b[i + 1];
  if (l < 0x80) return 2 + l;
  const n = l & 0x7f;
  if (n < 1 || n > 3 || i + 2 + n > b.length) return 0;
  let v = 0;
  for (let k = 0; k < n; k++) v = v * 256 + b[i + 2 + k];
  return 2 + n + v;
}
/**
 * Possible starts of a SEQUENCE whose header (2 to 4 bytes) ends just before `i` and which contains `i`. The header
 *  must have the form of its length (short, 81 or 82); all plausible starts are returned, because the bytes that
 *  precede a key in a dump are arbitrary and can imitate a longer header.
 */
function seqStarts(b: Uint8Array, i: number): number[] {
  const r: number[] = [];
  for (const h of [2, 3, 4]) {
    const s = i - h;
    if (s < 0 || b[s] !== 0x30) continue;
    const l = b[s + 1];
    if (h === 2 ? l >= 0x80 : l !== (h === 3 ? 0x81 : 0x82)) continue;
    const n = derTotal(b, s);
    if (n && s + n <= b.length && n > i - s) r.push(s);
  }
  return r;
}
const fp = (d: Uint8Array) => createHash('sha256').update(d).digest('hex');
let capped = false;
function indexAll(B: Buffer, pat: Buffer, max: number): number[] { const r: number[] = []; for (let i = B.indexOf(pat); i >= 0 && r.length < max; i = B.indexOf(pat, i + 1)) r.push(i); if (r.length >= max) capped = true; return r; }
const hx = (s: string) => Buffer.from(s.replace(/\s+/g, ''), 'hex');
/** Private keys (PKCS#1, PKCS#8, SEC1) and X.509 certificates in DER. */
export function findDer(b: Uint8Array, max = 50_000): KeyHit[] & { capped?: boolean } {
  capped = false;
  const B = Buffer.from(b.buffer, b.byteOffset, b.byteLength), out: KeyHit[] = [], done = new Set<number>(), pubs = new Map<string, KeyHit>();
  /** Tries a key from `s`; true if it is there (or was already found there). */
  const keyAt = (s: number, type: 'pkcs1' | 'pkcs8' | 'sec1'): boolean => {
    if (done.has(s)) return true;
    const n = derTotal(b, s);
    if (!n || n > 16384 || s + n > b.length) return false;
    const der = Buffer.from(B.subarray(s, s + n));
    try {
      const k = createPrivateKey({ key: der, format: 'der', type } as any), d: any = k.asymmetricKeyDetails ?? {};
      done.add(s);
      // Same key under two envelopes (PKCS#8 contains a PKCS#1 or a SEC1): a single finding.
      const pub = fp(createPublicKey(k).export({ type: 'spki', format: 'der' })), fmt = type === 'pkcs1' ? 'PKCS#1' : type === 'pkcs8' ? 'PKCS#8' : 'SEC1';
      const twin = pubs.get(pub);
      if (twin) { const inner = s >= twin.off && s < twin.off + twin.size; if (!inner) (twin.detail.also ??= []).push(`0x${s.toString(16)} (${fmt})`); return true; }
      const hit: KeyHit = { type: `${String(k.asymmetricKeyType).toUpperCase()} private key`, off: s, size: n, detail: { format: fmt, ...(d.modulusLength ? { bits: d.modulusLength } : {}), ...(d.namedCurve ? { curve: d.namedCurve } : {}), public_key_sha256: pub }, der, pem: k.export({ format: 'pem', type: k.asymmetricKeyType === 'rsa' ? 'pkcs1' : 'pkcs8' }) as string };
      pubs.set(pub, hit);
      out.push(hit);
      return true;
    } catch { return false; /* not a key */ }
  };
  const tryKey = (i: number, type: 'pkcs1' | 'pkcs8' | 'sec1') => { for (const s of seqStarts(b, i)) if (keyAt(s, type)) return; };
  // PKCS#8: SEQUENCE { INTEGER 0, AlgorithmIdentifier … } (first: the most complete envelope)
  for (const oid of ['300d06092a864886f70d0101010500', '301306072a8648ce3d0201', '300506032b6570', '300506032b656e', '301006072a8648ce3d0201']) for (const i of indexAll(B, hx(oid), max)) { if (i >= 3 && b[i - 3] === 0x02 && b[i - 2] === 0x01 && b[i - 1] === 0x00) tryKey(i - 3, 'pkcs8'); }
  // RSA PKCS#1: SEQUENCE { INTEGER 0, INTEGER n (… 02 82 / 02 81) }
  for (const pat of ['020100028201', '020100028181', '0201000282']) for (const i of indexAll(B, hx(pat), max)) tryKey(i, 'pkcs1');
  // EC SEC1: SEQUENCE { INTEGER 1, OCTET STRING (32, 48 or 66 bytes) }
  for (const pat of ['0201010420', '0201010430', '0201010442']) for (const i of indexAll(B, hx(pat), max)) tryKey(i, 'sec1');
  // v3 certificates: SEQUENCE { SEQUENCE { [0] { INTEGER 2 } … (each plausible start of the TBS then of the certificate is tried)
  for (const i of indexAll(B, hx('a003020102'), max)) {
    found: for (const tbs of seqStarts(b, i)) for (const s of seqStarts(b, tbs)) {
      if (done.has(s)) break found;
      const n = derTotal(b, s);
      if (!n || n > 65536) continue;
      try { const der = Buffer.from(B.subarray(s, s + n)), c = certInfo(der); done.add(s); out.push({ type: 'X.509 certificate', off: s, size: n, detail: { subject: c.subject, issuer: c.issuer, valid: `${c.notBefore.slice(0, 10)} → ${c.notAfter.slice(0, 10)}`, key: `${c.keyType} ${c.keyBits ?? ''}`.trim(), self_signed: c.selfSigned, sha256: c.sha256 }, der }); break found; } catch { /* not a certificate */ }
    }
  }
  return Object.assign(out.sort((m, n) => m.off - n.off), { capped });
}
/** Keys as text: PEM (validated), OpenSSH, PuTTY; Bitcoin WIF keys (checksum). */
export function findText(b: Uint8Array, max = 2000): KeyHit[] {
  const s = Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString('latin1'), out: KeyHit[] = [];
  // PEM blocks found in one pass (a bounded lazy expression still read 20,000 characters for every key left open)
  for (const m of pemBlocks(s, /-----BEGIN ((?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY)-----/g, 20, 20000)) {
    if (out.length >= max) break;
    const pem = m.whole, kind = m.type;
    let detail: Record<string, any> = { format: `PEM ${kind}` };
    if (kind === 'ENCRYPTED PRIVATE KEY') detail.encrypted = 'yes (passphrase needed)';
    else if (kind === 'OPENSSH PRIVATE KEY') { const body = Buffer.from(pem.replace(/-----[^-]+-----|\s+/g, ''), 'base64'); const cipher = body.length > 40 ? body.toString('latin1', 19, 19 + body.readUInt32BE(15)) : '?'; detail = { ...detail, encryption: cipher === 'none' ? 'none (plaintext key)' : cipher }; }
    else { try { const k = createPrivateKey(pem), d: any = k.asymmetricKeyDetails ?? {}; detail = { ...detail, algorithm: k.asymmetricKeyType, ...(d.modulusLength ? { bits: d.modulusLength } : {}), ...(d.namedCurve ? { curve: d.namedCurve } : {}) }; } catch { detail.validation = 'unreadable structure'; } }
    out.push({ type: 'PEM private key', off: m.at, size: pem.length, detail, pem });
  }
  for (const m of s.matchAll(/PuTTY-User-Key-File-(\d): ([\w-]+)\r?\nEncryption: ([\w-]+)\r?\nComment: ([^\r\n]*)/g)) if (out.length < max) out.push({ type: 'PuTTY private key', off: m.index!, size: m[0].length, detail: { version: m[1], algorithm: m[2], encryption: m[3] === 'none' ? 'none (plaintext key)' : m[3], comment: m[4] } });
  for (let i = s.indexOf('openssh-key-v1\0'); i >= 0 && out.length < max; i = s.indexOf('openssh-key-v1\0', i + 1)) { if (s.slice(Math.max(0, i - 40), i).includes('BEGIN')) continue; out.push({ type: 'OpenSSH private key (binary)', off: i, size: 15, detail: { format: 'openssh-key-v1' } }); }
  for (const m of s.matchAll(/(?<![1-9A-HJ-NP-Za-km-z])(?:5[HJK][1-9A-HJ-NP-Za-km-z]{49}|[KL][1-9A-HJ-NP-Za-km-z]{51})(?![1-9A-HJ-NP-Za-km-z])/g)) {
    if (out.length >= max) break;
    try { const d = fromBase58(m[0]); const ok = (d.length === 37 || (d.length === 38 && d[33] === 1)) && d[0] === 0x80 && createHash('sha256').update(createHash('sha256').update(d.subarray(0, d.length - 4)).digest()).digest().subarray(0, 4).equals(d.subarray(d.length - 4)); if (ok) out.push({ type: 'Bitcoin private key (WIF)', off: m.index!, size: m[0].length, detail: { compressed: d.length === 38 }, secret: Buffer.from(m[0]) }); } catch { /* */ }
  }
  return out;
}
