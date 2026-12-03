// Clés cryptographiques dans un fichier ou un vidage mémoire : tables de clés AES déroulées (à la manière
// d'aeskeyfind), clés privées RSA / EC / Ed25519 en DER ou PEM, certificats X.509, clés OpenSSH et PuTTY, clés
// Bitcoin au format WIF. Chaque trouvaille est validée (structure ASN.1 relue par OpenSSL, somme de contrôle…).
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { certInfo } from '../formats/asn1.ts';
import { fromBase58 } from './transforms.ts';

export interface KeyHit { type: string; off: number; size: number; detail: Record<string, any>; secret?: Buffer; der?: Buffer; pem?: string }

// ───── AES ─────
/** S-box d'AES calculée (inverse dans GF(2^8) puis transformation affine). */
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
/** Table de clés AES complète (octets dans l'ordre FIPS-197). */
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
/** Tables de clés AES-128/192/256 présentes en clair, octets dans l'ordre FIPS ou mots de 32 bits inversés (OpenSSL…). */
export function findAes(b: Uint8Array, o: { align?: number; max?: number; signal?: AbortSignal; progress?: (d: number, t: number) => void } = {}): KeyHit[] {
  const out: KeyHit[] = [], step = o.align ?? 4, end = Math.min(b.length, o.max ?? b.length), seen = new Set<string>();
  // Octet k (ordre FIPS) du mot i d'une table commençant en p, selon l'ordre de stockage.
  const at = (p: number, i: number, k: number, sw: boolean) => b[p + 4 * i + (sw ? 3 - k : k)];
  for (let p = 0; p + 176 <= end; p += step) {
    if ((p & 0xfffff) === 0) { if (o.signal?.aborted) break; o.progress?.(p, end); }
    if (b[p] === b[p + 1] && b[p] === b[p + 2] && b[p] === b[p + 3] && b[p] === b[p + 4] && b[p] === b[p + 5]) continue;
    for (const nk of [4, 6, 8]) {
      const len = 16 * (nk + 7);
      if (p + len > end) continue;
      for (const sw of [false, true]) {
        // Premier mot dérivé : w[nk] = w[0] ^ SubWord(RotWord(w[nk-1])) ^ Rcon[1] ; on compare octet par octet.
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
        out.push({ type: `AES-${nk * 32}`, off: p, size: len, detail: { ordre: sw ? 'mots de 32 bits inversés (OpenSSL, mbedTLS…)' : 'FIPS-197 (octets dans l’ordre)', table: `${len} octets` }, secret: Buffer.from(key) });
      }
    }
  }
  return out;
}

// ───── DER / PEM ─────
/** Longueur totale d'un élément DER commençant en i (0 si illisible). */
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
/** Débuts possibles d'une SEQUENCE dont l'en-tête (2 à 4 octets) finit juste avant `i` et qui contient `i`. L'en-tête
 *  doit avoir la forme de sa longueur (courte, 81 ou 82) ; tous les débuts plausibles sont rendus, car les octets qui
 *  précèdent une clé dans un vidage sont quelconques et peuvent imiter un en-tête plus long. */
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
/** Clés privées (PKCS#1, PKCS#8, SEC1) et certificats X.509 en DER. */
export function findDer(b: Uint8Array, max = 50_000): KeyHit[] & { capped?: boolean } {
  capped = false;
  const B = Buffer.from(b.buffer, b.byteOffset, b.byteLength), out: KeyHit[] = [], done = new Set<number>(), pubs = new Map<string, KeyHit>();
  /** Essaie une clé à partir de `s` ; vrai si elle y est (ou y a déjà été trouvée). */
  const keyAt = (s: number, type: 'pkcs1' | 'pkcs8' | 'sec1'): boolean => {
    if (done.has(s)) return true;
    const n = derTotal(b, s);
    if (!n || n > 16384 || s + n > b.length) return false;
    const der = Buffer.from(B.subarray(s, s + n));
    try {
      const k = createPrivateKey({ key: der, format: 'der', type } as any), d: any = k.asymmetricKeyDetails ?? {};
      done.add(s);
      // Même clé sous deux enveloppes (PKCS#8 contient un PKCS#1 ou un SEC1) : une seule trouvaille.
      const pub = fp(createPublicKey(k).export({ type: 'spki', format: 'der' })), fmt = type === 'pkcs1' ? 'PKCS#1' : type === 'pkcs8' ? 'PKCS#8' : 'SEC1';
      const twin = pubs.get(pub);
      if (twin) { const inner = s >= twin.off && s < twin.off + twin.size; if (!inner) (twin.detail.aussi ??= []).push(`0x${s.toString(16)} (${fmt})`); return true; }
      const hit: KeyHit = { type: `clé privée ${String(k.asymmetricKeyType).toUpperCase()}`, off: s, size: n, detail: { format: fmt, ...(d.modulusLength ? { bits: d.modulusLength } : {}), ...(d.namedCurve ? { courbe: d.namedCurve } : {}), sha256_cle_publique: pub }, der, pem: k.export({ format: 'pem', type: k.asymmetricKeyType === 'rsa' ? 'pkcs1' : 'pkcs8' }) as string };
      pubs.set(pub, hit);
      out.push(hit);
      return true;
    } catch { return false; /* pas une clé */ }
  };
  const tryKey = (i: number, type: 'pkcs1' | 'pkcs8' | 'sec1') => { for (const s of seqStarts(b, i)) if (keyAt(s, type)) return; };
  // PKCS#8 : SEQUENCE { INTEGER 0, AlgorithmIdentifier … } (d'abord : l'enveloppe la plus complète)
  for (const oid of ['300d06092a864886f70d0101010500', '301306072a8648ce3d0201', '300506032b6570', '300506032b656e', '301006072a8648ce3d0201']) for (const i of indexAll(B, hx(oid), max)) { if (i >= 3 && b[i - 3] === 0x02 && b[i - 2] === 0x01 && b[i - 1] === 0x00) tryKey(i - 3, 'pkcs8'); }
  // RSA PKCS#1 : SEQUENCE { INTEGER 0, INTEGER n (… 02 82 / 02 81) }
  for (const pat of ['020100028201', '020100028181', '0201000282']) for (const i of indexAll(B, hx(pat), max)) tryKey(i, 'pkcs1');
  // EC SEC1 : SEQUENCE { INTEGER 1, OCTET STRING (32, 48 ou 66 octets) }
  for (const pat of ['0201010420', '0201010430', '0201010442']) for (const i of indexAll(B, hx(pat), max)) tryKey(i, 'sec1');
  // Certificats v3 : SEQUENCE { SEQUENCE { [0] { INTEGER 2 } … (chaque début plausible du TBS puis du certificat est essayé)
  for (const i of indexAll(B, hx('a003020102'), max)) {
    found: for (const tbs of seqStarts(b, i)) for (const s of seqStarts(b, tbs)) {
      if (done.has(s)) break found;
      const n = derTotal(b, s);
      if (!n || n > 65536) continue;
      try { const der = Buffer.from(B.subarray(s, s + n)), c = certInfo(der); done.add(s); out.push({ type: 'certificat X.509', off: s, size: n, detail: { sujet: c.subject, emetteur: c.issuer, valide: `${c.notBefore.slice(0, 10)} → ${c.notAfter.slice(0, 10)}`, cle: `${c.keyType} ${c.keyBits ?? ''}`.trim(), autosigne: c.selfSigned, sha256: c.sha256 }, der }); break found; } catch { /* pas un certificat */ }
    }
  }
  return Object.assign(out.sort((m, n) => m.off - n.off), { capped });
}
/** Clés en texte : PEM (validées), OpenSSH, PuTTY ; clés Bitcoin WIF (somme de contrôle). */
export function findText(b: Uint8Array, max = 2000): KeyHit[] {
  const s = Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString('latin1'), out: KeyHit[] = [];
  for (const m of s.matchAll(/-----BEGIN ((?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY)-----[\s\S]{20,20000}?-----END \1-----/g)) {
    if (out.length >= max) break;
    const pem = m[0], kind = m[1];
    let detail: Record<string, any> = { format: `PEM ${kind}` };
    if (kind === 'ENCRYPTED PRIVATE KEY') detail.chiffree = 'oui (phrase secrète nécessaire)';
    else if (kind === 'OPENSSH PRIVATE KEY') { const body = Buffer.from(pem.replace(/-----[^-]+-----|\s+/g, ''), 'base64'); const cipher = body.length > 40 ? body.toString('latin1', 19, 19 + body.readUInt32BE(15)) : '?'; detail = { ...detail, chiffrement: cipher === 'none' ? 'aucun (clé en clair)' : cipher }; }
    else { try { const k = createPrivateKey(pem), d: any = k.asymmetricKeyDetails ?? {}; detail = { ...detail, algorithme: k.asymmetricKeyType, ...(d.modulusLength ? { bits: d.modulusLength } : {}), ...(d.namedCurve ? { courbe: d.namedCurve } : {}) }; } catch { detail.validation = 'structure illisible'; } }
    out.push({ type: 'clé privée PEM', off: m.index!, size: pem.length, detail, pem });
  }
  for (const m of s.matchAll(/PuTTY-User-Key-File-(\d): ([\w-]+)\r?\nEncryption: ([\w-]+)\r?\nComment: ([^\r\n]*)/g)) if (out.length < max) out.push({ type: 'clé privée PuTTY', off: m.index!, size: m[0].length, detail: { version: m[1], algorithme: m[2], chiffrement: m[3] === 'none' ? 'aucun (clé en clair)' : m[3], commentaire: m[4] } });
  for (let i = s.indexOf('openssh-key-v1\0'); i >= 0 && out.length < max; i = s.indexOf('openssh-key-v1\0', i + 1)) { if (s.slice(Math.max(0, i - 40), i).includes('BEGIN')) continue; out.push({ type: 'clé privée OpenSSH (binaire)', off: i, size: 15, detail: { format: 'openssh-key-v1' } }); }
  for (const m of s.matchAll(/(?<![1-9A-HJ-NP-Za-km-z])(?:5[HJK][1-9A-HJ-NP-Za-km-z]{49}|[KL][1-9A-HJ-NP-Za-km-z]{51})(?![1-9A-HJ-NP-Za-km-z])/g)) {
    if (out.length >= max) break;
    try { const d = fromBase58(m[0]); const ok = (d.length === 37 || (d.length === 38 && d[33] === 1)) && d[0] === 0x80 && createHash('sha256').update(createHash('sha256').update(d.subarray(0, d.length - 4)).digest()).digest().subarray(0, 4).equals(d.subarray(d.length - 4)); if (ok) out.push({ type: 'clé privée Bitcoin (WIF)', off: m.index!, size: m[0].length, detail: { compressee: d.length === 38 }, secret: Buffer.from(m[0]) }); } catch { /* */ }
  }
  return out;
}
