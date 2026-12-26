// ASN.1 DER, X.509 and PKCS#7: read only, without cryptographic trust verification.
import { X509Certificate, createHash, verify as cverify, type KeyObject } from 'node:crypto';
import { plural } from '../util/cut.ts';

export interface Asn1 { tag: number; cls: number; cons: boolean; off: number; hdr: number; len: number; buf: Buffer; kids: Asn1[] }

export function parseAsn1(buf: Buffer, off = 0, end = buf.length, depth = 0): Asn1 {
  if (depth > 40 || off + 2 > end) throw new Error('invalid ASN.1');
  let p = off;
  const t = buf[p++];
  let tag = t & 0x1f;
  if (tag === 0x1f) { tag = 0; let b: number; do { b = buf[p++]; tag = tag * 128 + (b & 0x7f); } while (b & 0x80); }
  let len = buf[p++];
  let indef = false;
  if (len === 0x80) { indef = true; len = end - p; }
  else if (len & 0x80) { let n = len & 0x7f; len = 0; while (n--) len = len * 256 + buf[p++]; }
  if (p + len > end) throw new Error('truncated ASN.1');
  const node: Asn1 = { tag, cls: t >> 6, cons: !!(t & 0x20), off, hdr: p - off, len, buf, kids: [] };
  if (node.cons) {
    let q = p;
    const stop = p + len;
    while (q < stop) {
      if (indef && buf[q] === 0 && buf[q + 1] === 0) { node.len = q + 2 - p; break; }
      const k = parseAsn1(buf, q, stop, depth + 1);
      node.kids.push(k);
      q += k.hdr + k.len;
    }
  }
  return node;
}
export const raw = (n: Asn1) => n.buf.subarray(n.off, n.off + n.hdr + n.len);
export const val = (n: Asn1) => n.buf.subarray(n.off + n.hdr, n.off + n.hdr + n.len);
export function oid(n: Asn1): string {
  const v = val(n), out = [Math.min(2, Math.floor(v[0] / 40)), v[0] - 40 * Math.min(2, Math.floor(v[0] / 40))];
  let x = 0;
  for (let i = 1; i < v.length; i++) { x = x * 128 + (v[i] & 0x7f); if (!(v[i] & 0x80)) { out.push(x); x = 0; } }
  return out.join('.');
}
const OIDS: Record<string, string> = { '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.5': 'serialNumber', '1.2.840.113549.1.9.1': 'email', '2.16.840.1.101.3.4.2.1': 'SHA-256', '2.16.840.1.101.3.4.2.2': 'SHA-384', '2.16.840.1.101.3.4.2.3': 'SHA-512', '1.3.14.3.2.26': 'SHA-1', '1.2.840.113549.2.5': 'MD5', '1.2.840.113549.1.1.1': 'RSA', '1.2.840.10045.2.1': 'EC' };
export const oidName = (o: string) => OIDS[o] ?? o;
export function dn(n: Asn1): string {
  return n.kids.map((s) => s.kids.map((a) => `${oidName(oid(a.kids[0]))}=${text(a.kids[1])}`).join('+')).join(', ');
}
export function text(n: Asn1): string { const v = val(n); return n.tag === 30 ? Buffer.from(v).swap16().toString('utf16le') : v.toString('utf8'); }
export function time(n: Asn1): string {
  const s = val(n).toString('latin1');
  const m = n.tag === 23 ? s.match(/^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?/) : s.match(/^\d\d(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?/);
  if (!m) return s;
  const y = n.tag === 23 ? (Number(m[1]) < 50 ? 2000 : 1900) + Number(m[1]) : Number(s.slice(0, 4));
  return `${y}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] ?? '00'}Z`;
}

export function certInfo(der: Uint8Array): Record<string, any> {
  const x = new X509Certificate(der);
  const key: any = x.publicKey.asymmetricKeyDetails ?? {}, plain = (s: string) => s.replaceAll(':', '').toLowerCase();
  return {
    subject: x.subject.replace(/\n/g, ', '), issuer: x.issuer.replace(/\n/g, ', '), serial: x.serialNumber, notBefore: new Date(x.validFrom).toISOString(), notAfter: new Date(x.validTo).toISOString(),
    sha1: plain(x.fingerprint), sha256: plain(x.fingerprint256), keyType: x.publicKey.asymmetricKeyType, keyBits: key.modulusLength ?? key.namedCurve, selfSigned: x.subject === x.issuer, ca: x.ca, san: x.subjectAltName,
    signatureAlgorithm: (x as any).signatureAlgorithm,
  };
}

/** Summary of a PKCS#7 SignedData (Authenticode, META-INF/*.RSA, Apple CMS). */
export function pkcs7Summary(body: Buffer): Record<string, any> {
  try {
    const root = parseAsn1(body);
    const sd = root.kids[1].kids[0];
    const out: Record<string, any> = { digestAlgorithms: sd.kids[1].kids.map((k) => oidName(oid(k.kids[0]))), certificates: [], signers: [] };
    const eci = sd.kids[2];
    out.contentType = oid(eci.kids[0]);
    // Embedded Authenticode digest (SpcIndirectDataContent)
    if (out.contentType === '1.3.6.1.4.1.311.2.1.4') {
      try { const spc = eci.kids[1].kids[0]; const dig = spc.kids[1]; out.authenticode = { algorithm: oidName(oid(dig.kids[0].kids[0])), digest: val(dig.kids[1]).toString('hex') }; } catch { /* optional */ }
    }
    for (const k of sd.kids.slice(3)) {
      if (k.cls === 2 && k.tag === 0) for (const c of k.kids) { try { out.certificates.push(certInfo(raw(c))); } catch (e: any) { out.certificates.push({ error: e.message }); } }
      if (k.cls === 0 && k.tag === 17) {
        for (const si of k.kids) {
          const s: Record<string, any> = {};
          const sid = si.kids[1];
          if (sid.cls === 0 && sid.kids.length === 2) { s.issuer = dn(sid.kids[0]); s.serial = val(sid.kids[1]).toString('hex').toUpperCase(); }
          s.digestAlgorithm = oidName(oid(si.kids[2].kids[0]));
          for (const a of si.kids) {
            if (a.cls !== 2) continue;
            for (const at of a.kids) {
              const o = at.kids[0]?.tag === 6 ? oid(at.kids[0]) : '';
              if (o === '1.2.840.113549.1.9.5') s.signingTime = time(at.kids[1].kids[0]);
              if (o === '1.3.6.1.4.1.311.2.1.12') { const m = raw(at).toString('latin1').match(/[\x20-\x7e]{6,}/); if (m) s.programName = m[0]; }
              if (o === '1.3.6.1.4.1.311.3.3.1') s.timestamp = 'RFC 3161';
              if (o === '1.2.840.113549.1.9.6') s.timestamp = 'countersignature';
              if (o === '1.3.6.1.4.1.311.2.4.1') s.nestedSignature = true;
            }
          }
          out.signers.push(s);
        }
      }
    }
    // Chain: from the signer to the root
    const leaf = out.certificates.find((c: any) => out.signers.some((s: any) => s.serial && c.serial && c.serial.replace(/^0+/, '') === s.serial.replace(/^0+/, '')));
    if (leaf) out.signer = leaf.subject;
    return out;
  } catch (e: any) { return { error: `Unreadable PKCS#7: ${e.message}` }; }
}

const HASH: Record<string, string> = { '1.3.14.3.2.26': 'sha1', '2.16.840.1.101.3.4.2.1': 'sha256', '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512', '1.2.840.113549.2.5': 'md5' };
/** Verifies a CMS SignedData mathematically (without judging the trust given to the certificate). */
export function cmsVerify(der: Buffer, detached?: Buffer): { ok: boolean; why: string; certs: X509Certificate[]; signer?: X509Certificate; content?: Buffer }[] {
  const root = parseAsn1(der), sd = root.kids[1].kids[0], eci = sd.kids[2];
  const inner = eci.kids[1]?.kids[0];
  // The signed content excludes the header of the OCTET STRING (or of the SEQUENCE for Authenticode)
  const content = detached ?? (inner ? (inner.cons && inner.tag === 4 ? Buffer.concat(inner.kids.map(val)) : val(inner)) : Buffer.alloc(0));
  const certs: X509Certificate[] = [];
  const out: ReturnType<typeof cmsVerify> = [];
  for (const k of sd.kids.slice(3)) if (k.cls === 2 && k.tag === 0) for (const c of k.kids) { try { certs.push(new X509Certificate(raw(c))); } catch { /* unreadable certificate */ } }
  for (const k of sd.kids.slice(3)) {
    if (k.cls !== 0 || k.tag !== 17) continue;
    for (const si of k.kids) {
      try {
        const sid = si.kids[1], dalg = HASH[oid(si.kids[2].kids[0])] ?? 'sha256';
        const serial = sid.cls === 0 ? val(sid.kids[1]).toString('hex').replace(/^0+/, '').toUpperCase() : '';
        const signer = sid.cls === 0 ? certs.find((c) => c.serialNumber.replace(/^0+/, '').toUpperCase() === serial) : certs[0];
        if (!signer) { out.push({ ok: false, why: 'signer certificate missing', certs, content }); continue; }
        let i = 3, attrs: Asn1 | undefined;
        if (si.kids[i].cls === 2 && si.kids[i].tag === 0) attrs = si.kids[i++];
        const salg = oid(si.kids[i].kids[0]), sig = val(si.kids[i + 1]);
        let signed = content;
        if (attrs) {
          let md: Buffer | undefined;
          for (const a of attrs.kids) if (oid(a.kids[0]) === '1.2.840.113549.1.9.4') md = val(a.kids[1].kids[0]);
          const h = createHash(dalg).update(content).digest();
          if (!md || !md.equals(h)) { out.push({ ok: false, why: 'content digest differs', certs, signer, content }); continue; }
          signed = Buffer.from(raw(attrs));
          signed[0] = 0x31;
        }
        const key = signer.publicKey;
        const alg = key.asymmetricKeyType === 'ed25519' || key.asymmetricKeyType === 'ed448' ? null : (HASH[salg] ?? dalg);
        const ok = cverify(alg, signed, salg === '1.2.840.113549.1.1.10' ? ({ key, padding: 6, saltLength: -2 } as any) : key, sig);
        out.push({ ok, why: ok ? 'valid signature' : 'invalid signature', certs, signer, content });
      } catch (e: any) { out.push({ ok: false, why: e.message, certs, content }); }
    }
  }
  return out;
}
/** Checks that each certificate is signed by the next one in the list. */
export function chainOk(certs: X509Certificate[], leaf: X509Certificate): { chain: string[]; complete: boolean } { const chain = [leaf]; for (let g = 0; g < 10; g++) { const c = chain[chain.length - 1]; if (c.subject === c.issuer) break; const up = certs.find((x) => x.subject === c.issuer && c.checkIssued(x) && (() => { try { return c.verify(x.publicKey); } catch { return false; } })()); if (!up) break; chain.push(up); } const last = chain[chain.length - 1]; return { chain: chain.map((c) => c.subject.replace(/\n/g, ', ')), complete: last.subject === last.issuer }; }
export type { KeyObject };
/** Readable ASN.1 tree. */
export function asn1Text(n: Asn1, d = 0, max = 2000): string {
  const U: Record<number, string> = { 1: 'BOOLEAN', 2: 'INTEGER', 3: 'BIT STRING', 4: 'OCTET STRING', 5: 'NULL', 6: 'OID', 10: 'ENUMERATED', 12: 'UTF8String', 16: 'SEQUENCE', 17: 'SET', 19: 'PrintableString', 20: 'T61String', 22: 'IA5String', 23: 'UTCTime', 24: 'GeneralizedTime', 26: 'VisibleString', 30: 'BMPString' };
  const out: string[] = [];
  const walk = (x: Asn1, q: number) => {
    if (out.length > max) return;
    const v = val(x), nm = x.cls === 0 ? U[x.tag] ?? `[UNIVERSAL ${x.tag}]` : x.cls === 2 ? `[${x.tag}]` : x.cls === 1 ? `[APPLICATION ${x.tag}]` : `[PRIVATE ${x.tag}]`;
    let t = '';
    if (!x.cons) { if (x.cls === 0) { if (x.tag === 6) t = `${oid(x)} ${oidName(oid(x)) !== oid(x) ? oidName(oid(x)) : ''}`; else if (x.tag === 2) t = v.length <= 8 ? BigInt('0x' + (v.toString('hex') || '0')).toString() : `(${plural(v.length * 8, 'bit')}) ${v.toString('hex', 0, 40)}${v.length > 40 ? '…' : ''}`; else if (x.tag === 1) t = v[0] ? 'TRUE' : 'FALSE'; else if ([12, 19, 20, 22, 26, 30].includes(x.tag)) t = JSON.stringify(text(x)); else if (x.tag === 23 || x.tag === 24) t = time(x); else if (x.tag === 5) t = ''; else t = `(${v.length}) ${v.toString('hex', 0, 40)}${v.length > 40 ? '…' : ''}`; } else t = /^[\x20-\x7e]+$/.test(v.toString('latin1')) ? JSON.stringify(v.toString('latin1')) : `(${v.length}) ${v.toString('hex', 0, 40)}${v.length > 40 ? '…' : ''}`; }
    out.push(`${String(x.off).padStart(6)} ${'  '.repeat(q)}${nm}${t ? ' ' + t : ''}`);
    for (const k of x.kids) walk(k, q + 1);
    // DER nested in an octet string
    if (!x.cons && x.cls === 0 && (x.tag === 4 || x.tag === 3) && v.length > 4) { const b = x.tag === 3 ? v.subarray(1) : v; if (b[0] === 0x30 || b[0] === 0x31 || b[0] === 0x04 || b[0] === 0x02) { try { const k = parseAsn1(b); if (k.hdr + k.len === b.length) walk(k, q + 1); } catch { /* not DER */ } } }
  };
  walk(n, d);
  if (out.length > max) out.push('…');
  return out.join('\n');
}

// ---------- PEM ----------
/**
 * “-----BEGIN X-----…-----END X-----” blocks, in one pass: what /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g
 * finds (another opening expression can be given, its group 1 being the type). Each block takes the first end of its own
 * type after it; with `min` and `max`, what a body of {min,max}? characters asks: the first end at least `min`
 * characters further, none when it is farther than `max`. Every end marker is located first, overlapping ones too (a
 * lazy expression read the rest of the text again for every block left open); an opening without its end is tried
 * again one character further, as the expression does.
 */
export function pemBlocks(t: string, begin = /-----BEGIN ([A-Z0-9 ]+)-----/g, min = 0, max = Infinity): { type: string; at: number; body: string; whole: string }[] {
  const ends = new Map<string, number[]>(), next = new Map<string, number>(), out: { type: string; at: number; body: string; whole: string }[] = [], endRe = /-----END ([A-Z0-9 ]+)-----/g;
  for (let e = endRe.exec(t); e; e = endRe.exec(t)) { endRe.lastIndex = e.index + 1; const l = ends.get(e[1]); if (l) l.push(e.index); else ends.set(e[1], [e.index]); }
  begin.lastIndex = 0;
  for (let m = begin.exec(t); m; m = begin.exec(t)) {
    const type = m[1], from = m.index + m[0].length, l = ends.get(type) ?? [];
    let k = next.get(type) ?? 0;
    while (k < l.length && l[k] < from + min) k++;
    next.set(type, k);
    if (k >= l.length || l[k] - from > max) { begin.lastIndex = m.index + 1; continue; }
    const end = l[k] + type.length + 14; // “-----END ” + type + “-----”
    out.push({ type, at: m.index, body: t.slice(from, l[k]), whole: t.slice(m.index, end) });
    begin.lastIndex = end;
  }
  return out;
}
