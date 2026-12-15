// Code signature verification: Authenticode (PE), Apple code signature (Mach-O, page by page), Linux kernel
// modules. Three questions: is the file intact since the signature? is the signature mathematically
// valid? who signed, with which certificate chain, and when?
import { createHash, X509Certificate } from 'node:crypto';
import { rootCertificates } from 'node:tls';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { cmsVerify, chainOk, parseAsn1, type Asn1 } from '../formats/asn1.ts';
import type { Pe } from '../formats/pe.ts';
import { cutList, plural } from '../util/cut.ts';

const val = (n: Asn1) => n.buf.subarray(n.off + n.hdr, n.off + n.hdr + n.len);
const raw = (n: Asn1) => n.buf.subarray(n.off, n.off + n.hdr + n.len);
function oidStr(n: Asn1): string {
  const b = val(n), out: number[] = [Math.floor(b[0] / 40), b[0] % 40];
  let v = 0;
  for (let i = 1; i < b.length; i++) { v = v * 128 + (b[i] & 0x7f); if (!(b[i] & 0x80)) { out.push(v); v = 0; } }
  return out.join('.');
}
const HASH: Record<string, string> = { '1.3.14.3.2.26': 'sha1', '2.16.840.1.101.3.4.2.1': 'sha256', '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512', '1.2.840.113549.2.5': 'md5' };
/** ASN.1 date (UTCTime or GeneralizedTime) as ISO. */
function asnTime(n: Asn1): string | undefined {
  const s = val(n).toString('latin1');
  const m = n.tag === 23 ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z?/.exec(s) : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z?/.exec(s);
  if (!m) return undefined;
  const y = n.tag === 23 ? (Number(m[1]) >= 50 ? 1900 : 2000) + Number(m[1]) : Number(m[1]);
  return `${y}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] ?? '00'}Z`;
}
function* walk(n: Asn1): Generator<Asn1> { yield n; for (const k of n.kids) yield* walk(k); }
/** Known public roots (Node store, from Mozilla): by subject. */
let roots: X509Certificate[] | undefined;
const publicRoots = () => (roots ??= rootCertificates.flatMap((p) => { try { return [new X509Certificate(p)]; } catch { return []; } }));
/**
 * Code signing roots (Microsoft, Apple, and “code signing” roots of public authorities): missing from the
 *  Mozilla TLS store but present in those of the operating systems; recognized here by their subject.
 */
const VENDOR_ROOTS = [/CN=Microsoft Root Certificate Authority( 20(10|11))?\b/, /CN=Microsoft Code Verification Root/, /CN=Microsoft Identity Verification Root Certificate Authority 2020/, /CN=Apple Root CA\b/, /CN=Developer ID Certification Authority/, /CN=Apple Worldwide Developer Relations Certification Authority/,
  /CN=DigiCert CS (RSA4096|ECC P384) Root G5/, /CN=Sectigo Public Code Signing Root (R46|E46)/, /CN=GlobalSign Code Signing Root (R45|E45)/, /CN=SSL\.com Code Signing (RSA|ECC) Root/, /CN=Entrust Code Signing Root Certification Authority/, /CN=Certum Code Signing (2021 )?CA|CN=Certum Trusted Network CA 2/];

export interface Chain { chain: string[]; root: string; complete: boolean }
function describeChain(certs: X509Certificate[], signer: X509Certificate): Chain {
  const oneLine = (s: string) => s.replace(/\n/g, ', '), c = chainOk(certs, signer), last = oneLine(c.chain[c.chain.length - 1] ?? '');
  const top = certs.find((x) => oneLine(x.subject) === last) ?? signer;
  // Only a root of the Node.js Mozilla store (compared by hash) is confirmed here; a root recognized by its name
  // (Microsoft, Apple, code signing authorities) is confirmed in the system certificate store.
  let root = 'unknown: root missing from the file and from the Mozilla store; to be confirmed in the system store';
  if (top.subject === top.issuer) root = publicRoots().some((r) => r.fingerprint256 === top.fingerprint256) ? `confirmed (Mozilla store): ${oneLine(top.subject)}` : VENDOR_ROOTS.some((r) => r.test(oneLine(top.subject))) ? `included: ${oneLine(top.subject)} — known code signing root, recognized by its name (hash to be confirmed in the system store)` : `included, unknown to the Mozilla store: ${oneLine(top.subject)} (to be confirmed in the system store)`;
  else {
    const trusted = publicRoots().find((r) => { try { return top.checkIssued(r) && top.verify(r.publicKey); } catch { return false; } });
    if (trusted) root = `confirmed (Mozilla store): ${oneLine(trusted.subject)}`;
    else if (VENDOR_ROOTS.some((r) => r.test(oneLine(top.issuer)))) root = `${oneLine(top.issuer)} — known code signing root, recognized by its name (to be confirmed in the system store)`;
  }
  return { chain: c.chain.map(oneLine), root, complete: c.complete };
}
/** First GeneralizedTime date found, including in encapsulated contents (TSTInfo in an OCTET STRING). */
function genTime(n: Asn1, depth = 0): string | undefined {
  for (const q of walk(n)) {
    if (q.cls === 0 && q.tag === 24) return asnTime(q);
    if (q.cls === 0 && q.tag === 4 && !q.cons && q.len > 16 && depth < 3) { try { const t = genTime(parseAsn1(Buffer.from(val(q))), depth + 1); if (t) return t; } catch { /* not DER */ } }
  }
  return undefined;
}
/** SpcSpOpusInfo: name of the signed program and information URL. */
function opusInfo(at: Asn1): { program?: string; url?: string } {
  const out: { program?: string; url?: string } = {}, seq = at.kids[1]?.kids[0];
  for (const k of seq?.kids ?? []) {
    if (k.cls !== 2) continue;
    const s = k.kids[0];
    if (!s) continue;
    // programName: SpcString ([0] BMPString, [1] IA5String); moreInfo: SpcLink ([0] URL as IA5String, [2] SpcString)
    const bmp = (q: Asn1) => { const v = Buffer.from(val(q)); return (v.length % 2 ? v.subarray(0, -1) : v).swap16().toString('utf16le'); };
    if (k.tag === 0) out.program = (s.tag === 0 ? bmp(s) : val(s).toString('latin1')).replace(/(?<!\0)\0+$/, '');
    else if (k.tag === 1) out.url = s.tag === 0 ? val(s).toString('latin1').trim() : s.tag === 2 && s.kids[0] ? (s.kids[0].tag === 0 ? bmp(s.kids[0]) : val(s.kids[0]).toString('latin1')) : undefined;
  }
  return out;
}
/** Timestamp (RFC 3161 or Authenticode countersignature) and nested signatures of a SignerInfo. */
function unsignedAttrs(si: Asn1): { timestamp?: string; authority?: string; nested: Buffer[] } {
  const out: { timestamp?: string; authority?: string; nested: Buffer[] } = { nested: [] };
  for (const a of si.kids) {
    if (a.cls !== 2 || a.tag !== 1) continue;
    for (const at of a.kids) {
      const o = at.kids[0]?.tag === 6 ? oidStr(at.kids[0]) : '';
      const v = at.kids[1]?.kids[0];
      if (!v) continue;
      if (o === '1.3.6.1.4.1.311.3.3.1') {
        // RFC 3161 token: SignedData whose content is a TSTInfo (genTime as GeneralizedTime)
        out.timestamp = genTime(v);
        const tsaCert = [...walk(v)].find((n) => n.cls === 2 && n.tag === 0 && n.kids.some((k) => k.tag === 16));
        if (tsaCert) { try { out.authority = new X509Certificate(raw(tsaCert.kids[tsaCert.kids.length - 1])).subject.replace(/\n/g, ', '); } catch { /* optional */ } }
      } else if (o === '1.2.840.113549.1.9.6') {
        // Countersignature: signingTime among its signed attributes
        for (const n of walk(v)) if (n.tag === 6 && oidStr(n) === '1.2.840.113549.1.9.5') { const p = [...walk(v)].find((q) => q.kids.includes(n)); const t = p?.kids[1]?.kids[0]; if (t) out.timestamp = asnTime(t); break; }
        out.authority ??= 'Authenticode countersignature';
      } else if (o === '1.3.6.1.4.1.311.2.4.1') for (const k of at.kids[1].kids) out.nested.push(Buffer.from(raw(k)));
    }
  }
  return out;
}

/**
 * Authenticode hash with the requested algorithm: whole file except the checksum, the certificate directory
 * entry and the certificate table itself.
 */
export function authenticodeHash(data: Uint8Array, pe: Pe, alg: string): Buffer {
  const b = Buffer.from(data.buffer, data.byteOffset, data.byteLength), lfanew = b.readUInt32LE(0x3c), opt = lfanew + 24, ck = opt + 64;
  const dirSec = opt + (pe.is64 ? 112 : 96) + 32, end = pe.dirs[4].rva ? Math.min(pe.dirs[4].rva, b.length) : b.length;
  const h = createHash(alg);
  h.update(b.subarray(0, ck)); h.update(b.subarray(ck + 4, dirSec)); h.update(b.subarray(dirSec + 8, end));
  // File not aligned on 8 bytes before the table: signtool pads with zeros
  if (pe.dirs[4].rva && end % 8) h.update(Buffer.alloc(8 - (end % 8)));
  return h.digest();
}

export interface SigReport { type: string; verdict: string; integrity?: string; signature?: string; signer?: string; issuer?: string; chain?: Chain; timestamp?: string; authority?: string; validity?: string; program?: string; algorithm?: string; details?: Record<string, any>; nested?: SigReport[] }
function signerDetails(pkcs7: Buffer, content?: Buffer): { ok: boolean; why: string; signer?: X509Certificate; certs: X509Certificate[]; ua: ReturnType<typeof unsignedAttrs>; program?: string; url?: string; signingTime?: string } {
  const res = cmsVerify(pkcs7, content)[0] ?? { ok: false, why: 'no signer', certs: [] as X509Certificate[] };
  const root = parseAsn1(pkcs7), sd = root.kids[1].kids[0];
  let ua: ReturnType<typeof unsignedAttrs> = { nested: [] }, program: string | undefined, url: string | undefined, signingTime: string | undefined;
  for (const k of sd.kids.slice(3)) if (k.cls === 0 && k.tag === 17) for (const si of k.kids) {
    ua = unsignedAttrs(si);
    for (const a of si.kids) if (a.cls === 2 && a.tag === 0) for (const at of a.kids) {
      const o = at.kids[0]?.tag === 6 ? oidStr(at.kids[0]) : '';
      if (o === '1.2.840.113549.1.9.5') signingTime = asnTime(at.kids[1].kids[0]);
      if (o === '1.3.6.1.4.1.311.2.1.12') ({ program: program, url } = opusInfo(at));
    }
    break;
  }
  return { ok: res.ok, why: res.why, signer: (res as any).signer, certs: res.certs, ua, program, url, signingTime };
}
function validityAt(signer: X509Certificate | undefined, when?: string): string | undefined {
  if (!signer) return undefined;
  const from = new Date(signer.validFrom), to = new Date(signer.validTo), t = when ? new Date(when) : new Date();
  const ok = t >= from && t <= to;
  return `${ok ? 'valid' : 'outside validity'} ${when ? 'at the timestamp date' : 'today (no timestamp)'} (certificate from ${from.toISOString().slice(0, 10)} to ${to.toISOString().slice(0, 10)})`;
}

/** An Authenticode signature (and its nested signatures). */
function authenticodeOne(data: Uint8Array, pe: Pe, pkcs7: Buffer, depth = 0): SigReport {
  const root = parseAsn1(pkcs7), sd = root.kids[1].kids[0], eci = sd.kids[2];
  let alg = 'sha256', expected: Buffer | undefined;
  try { const spc = eci.kids[1].kids[0], dig = spc.kids[1]; alg = HASH[oidStr(dig.kids[0].kids[0])] ?? 'sha256'; expected = Buffer.from(val(dig.kids[1])); } catch { /* unexpected content */ }
  const actual = authenticodeHash(data, pe, alg), intact = !!expected && expected.equals(actual);
  const s = signerDetails(pkcs7);
  const r: SigReport = {
    type: depth ? 'Authenticode (nested signature)' : 'Authenticode',
    verdict: !expected ? 'signature without a file hash' : !intact ? 'FILE MODIFIED after signing' : s.ok ? 'valid signature, file intact' : `INVALID signature (${s.why})`,
    integrity: expected ? (intact ? `intact: identical ${alg.toUpperCase()} hash` : `modified: signed hash ${expected.toString('hex')}, current hash ${actual.toString('hex')}`) : undefined,
    signature: s.ok ? 'mathematically valid' : s.why,
    algorithm: alg.toUpperCase(),
    ...(s.signer ? { signer: s.signer.subject.replace(/\n/g, ', '), issuer: s.signer.issuer.replace(/\n/g, ', '), chain: describeChain(s.certs, s.signer) } : {}),
    ...(s.ua.timestamp ? { timestamp: s.ua.timestamp, authority: s.ua.authority } : s.signingTime ? { timestamp: `${s.signingTime} (declared by the signer, not timestamped)` } : {}),
    validity: validityAt(s.signer, s.ua.timestamp),
    ...(s.program || s.url ? { program: [s.program, s.url].filter(Boolean).join(' — ') } : {}),
  };
  if (s.ua.nested.length && depth < 3) r.nested = s.ua.nested.map((n) => authenticodeOne(data, pe, n, depth + 1));
  return r;
}
/** Authenticode signatures of a PE (certificate table). */
export function verifyAuthenticode(data: Uint8Array, pe: Pe): SigReport[] {
  const d = pe.dirs[4], b = Buffer.from(data.buffer, data.byteOffset, data.byteLength), out: SigReport[] = [];
  if (!d?.rva || !d.size) return out;
  for (let p = d.rva; p + 8 <= Math.min(b.length, d.rva + d.size);) {
    const len = b.readUInt32LE(p), type = b.readUInt16LE(p + 6);
    if (len < 8 || p + len > b.length) break;
    if (type === 2) { try { out.push(authenticodeOne(data, pe, Buffer.from(b.subarray(p + 8, p + len)))); } catch (e: any) { out.push({ type: 'Authenticode', verdict: `unreadable signature (${e.message})` }); } }
    p += Math.ceil(len / 8) * 8;
  }
  return out;
}

// ───── Windows: catalog signatures (.cat: signed certificate trust list, CTL) ─────
/** System catalog store (Windows), where the signatures of system files live. */
export function defaultCatalogDir(): string | undefined { const w = process.env.SystemRoot ?? process.env.windir; return w ? join(w, 'System32', 'CatRoot', '{F750E6C3-38EE-11D1-85E5-00C04FC295EE}') : undefined; }
const CTL_OID = '1.3.6.1.4.1.311.10.1';
/** Trust list of a catalog: encapsulated content, as is (Microsoft) or in an OCTET STRING (other tools). */
function ctlOf(cat: Buffer): Asn1 | null {
  const root = parseAsn1(cat), sd = root.kids[1]?.kids[0], eci = sd?.kids[2];
  if (!eci || eci.kids[0]?.tag !== 6 || oidStr(eci.kids[0]) !== CTL_OID) return null;
  const c = eci.kids[1]?.kids[0];
  return !c ? null : c.tag === 4 ? parseAsn1(Buffer.from(val(c))) : c;
}
export interface CatalogInfo { alg: string; members: { hash: string; name?: string }[]; thisUpdate?: string }
/** Members of a catalog: hash of each file (raw identifier or SpcIndirectData), name when given. */
export function catalogInfo(cat: Buffer): CatalogInfo | null {
  const ctl = ctlOf(cat);
  if (!ctl) return null;
  let alg = 'sha1', thisUpdate: string | undefined;
  const members: CatalogInfo['members'] = [];
  for (const k of ctl.kids) {
    if ((k.tag === 23 || k.tag === 24) && !thisUpdate) thisUpdate = asnTime(k);
    // Algorithm of the members (AlgorithmIdentifier), then the list of members (SEQUENCE of SEQUENCE { OCTET STRING, SET })
    if (k.tag === 16 && k.kids.length && k.kids[0].tag === 6 && HASH[oidStr(k.kids[0])]) alg = HASH[oidStr(k.kids[0])];
    if (k.tag === 16 && k.kids.length && k.kids[0].tag === 16 && k.kids[0].kids[0]?.tag === 4) {
      for (const m of k.kids) {
        const id = Buffer.from(val(m.kids[0]));
        let hash = id.length === 20 || id.length === 32 || id.length === 48 || id.length === 64 ? id.toString('hex') : '', name: string | undefined;
        // Old catalogs: identifier in UTF-16 hexadecimal, hash in SpcIndirectData; names in CAT_NAMEVALUE “File”
        if (!hash) { const t = id.toString('utf16le').replace(/(?<!\0)\0+$/, ''); if (/^[0-9A-Fa-f]{40,128}$/.test(t)) hash = t.toLowerCase(); }
        for (const at of m.kids[1]?.kids ?? []) {
          const o = at.kids[0]?.tag === 6 ? oidStr(at.kids[0]) : '', v = at.kids[1]?.kids[0];
          if (!v) continue;
          if (o === '1.3.6.1.4.1.311.2.1.4') { try { hash = Buffer.from(val(v.kids[1].kids[1])).toString('hex'); } catch { /* unreadable hash */ } }
          if (o === '1.3.6.1.4.1.311.12.2.1') { try { const tag = Buffer.from(val(v.kids[0])).swap16().toString('utf16le'), value = Buffer.from(val(v.kids[2])).toString('utf16le').replace(/(?<!\0)\0+$/, ''); if (/^file$/i.test(tag)) name = value; } catch { /* unreadable name */ } }
        }
        if (hash) members.push({ hash, ...(name ? { name } : {}) });
      }
    }
  }
  // The hash algorithm is read from their length (the list's algorithm identifier designates the member type)
  alg = ({ 40: 'sha1', 64: 'sha256', 96: 'sha384', 128: 'sha512' } as Record<number, string>)[members[0]?.hash.length ?? 0] ?? alg;
  return { alg, members, thisUpdate };
}
interface CatIndex { dir: string; sig: string; byHash: Map<string, string>; files: number; members: number; unreadable: number }
let catIndex: CatIndex | undefined;
/**
 * Hash → catalog index of a whole store (Windows: ≈ 5,000 catalogs, 400,000 members, less than a second);
 *  rebuilt when the folder changes.
 */
export function catalogIndex(dir: string): CatIndex {
  const names = readdirSync(dir).filter((n) => /\.cat$/i.test(n)), sig = `${names.length}:${statSync(dir).mtimeMs}`;
  if (catIndex && catIndex.dir === dir && catIndex.sig === sig) return catIndex;
  const byHash = new Map<string, string>();
  let members = 0, unreadable = 0;
  for (const n of names) { try { const info = catalogInfo(readFileSync(join(dir, n))); if (!info) { unreadable++; continue; } for (const m of info.members) { byHash.set(m.hash, n); members++; } } catch { unreadable++; } }
  return (catIndex = { dir, sig, byHash, files: names.length, members, unreadable });
}
/** Signature of a catalog itself: members, signer, chain, timestamp. */
export function verifyCatalog(cat: Buffer): SigReport | null {
  const info = catalogInfo(cat);
  if (!info) return null;
  const s = signerDetails(cat);
  return {
    type: 'Windows catalog (signed trust list)',
    verdict: s.ok ? 'valid signature' : `INVALID signature (${s.why})`,
    signature: s.ok ? 'mathematically valid' : s.why,
    ...(s.signer ? { signer: s.signer.subject.replace(/\n/g, ', '), issuer: s.signer.issuer.replace(/\n/g, ', '), chain: describeChain(s.certs, s.signer) } : {}),
    ...(s.ua.timestamp ? { timestamp: s.ua.timestamp, authority: s.ua.authority } : s.signingTime ? { timestamp: `${s.signingTime} (declared by the signer, not timestamped)` } : {}),
    validity: validityAt(s.signer, s.ua.timestamp ?? s.signingTime),
    details: { members: info.members.length, hashes: info.alg.toUpperCase(), ...(info.thisUpdate ? { published: info.thisUpdate } : {}), ...(info.members.some((m) => m.name) ? { files: cutList(info.members.filter((m) => m.name).map((m) => m.name), 50) } : {}) },
  };
}
/**
 * File signed by catalog: is its hash (Authenticode for a PE, of the content otherwise) listed in a
 *  catalog of the store, and is this catalog validly signed?
 */
export function verifyByCatalog(data: Uint8Array, pe: Pe | null, dir: string): SigReport | null {
  const b = Buffer.from(data.buffer, data.byteOffset, data.byteLength), idx = catalogIndex(dir), tried: [string, string][] = [];
  for (const alg of ['sha256', 'sha1']) { if (pe) tried.push([alg, authenticodeHash(b, pe, alg).toString('hex')]); tried.push([alg, createHash(alg).update(b).digest('hex')]); }
  const hit = tried.find(([, h]) => idx.byHash.has(h));
  if (!hit) return null;
  const name = idx.byHash.get(hit[1])!, cat = verifyCatalog(readFileSync(join(dir, name)))!;
  const ok = /^valid signature/.test(cat.verdict);
  return {
    ...cat,
    type: 'Windows catalog (signature outside the file)',
    verdict: ok ? 'valid signature, file intact (listed in a signed catalog)' : `catalog with an INVALID signature (${cat.signature})`,
    integrity: `${hit[0].toUpperCase()}${pe ? ' Authenticode' : ''} hash listed in ${name}`,
    details: { ...cat.details, catalog: name, store: `${idx.files} catalogs, ${plural(idx.members, 'member')}${idx.unreadable ? `, ${idx.unreadable} unreadable` : ''}` },
  };
}

// ───── Apple: code signature (SuperBlob, CodeDirectory, CMS) ─────
const CD_HASH: Record<number, [string, number]> = { 1: ['sha1', 20], 2: ['sha256', 32], 3: ['sha256', 20], 4: ['sha384', 48], 5: ['sha512', 64] };
/** Verifies the code signature of a Mach-O slice: each code page against the CodeDirectory, then the CMS. */
export function verifyMachO(slice: Uint8Array): SigReport | null {
  const b = Buffer.from(slice.buffer, slice.byteOffset, slice.byteLength), magic = b.readUInt32LE(0);
  const be = magic === 0xcefaedfe || magic === 0xcffaedfe, is64 = magic === 0xfeedfacf || magic === 0xcffaedfe;
  if (![0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(magic)) return null;
  const u32 = (o: number) => (be ? b.readUInt32BE(o) : b.readUInt32LE(o)), ncmds = u32(16);
  let p = is64 ? 32 : 28, sig: { off: number; size: number } | undefined;
  for (let i = 0; i < ncmds && p + 8 <= b.length; i++) { const cmd = u32(p), sz = u32(p + 4); if (cmd === 0x1d) sig = { off: u32(p + 8), size: u32(p + 12) }; if (sz < 8) break; p += sz; }
  if (!sig) return { type: 'Apple code signature', verdict: 'unsigned' };
  const sb = b.subarray(sig.off, sig.off + sig.size);
  if (sb.length < 12 || sb.readUInt32BE(0) !== 0xfade0cc0) return { type: 'Apple code signature', verdict: 'unreadable signature (SuperBlob missing)' };
  const n = sb.readUInt32BE(8), cds: { slot: number; blob: Buffer }[] = [];
  let cms: Buffer | undefined, entitlements: Buffer | undefined;
  for (let i = 0; i < n && 12 + i * 8 + 8 <= sb.length; i++) {
    const slot = sb.readUInt32BE(12 + i * 8), o = sb.readUInt32BE(16 + i * 8);
    if (o + 8 > sb.length) continue;
    const mg = sb.readUInt32BE(o), len = sb.readUInt32BE(o + 4), blob = sb.subarray(o, o + len);
    if (mg === 0xfade0c02) cds.push({ slot, blob });
    else if (mg === 0xfade0b01 && len > 8) cms = blob.subarray(8);
    else if (mg === 0xfade7171) entitlements = blob;
  }
  if (!cds.length) return { type: 'Apple code signature', verdict: 'signature without a CodeDirectory' };
  const pages: string[] = [], bad: string[] = [];
  let ident = '', team = '', flags = 0;
  for (const { slot, blob } of cds) {
    const ver = blob.readUInt32BE(8), hashOff = blob.readUInt32BE(16), identOff = blob.readUInt32BE(20), nSpecial = blob.readUInt32BE(24), nCode = blob.readUInt32BE(28), limit = blob.readUInt32BE(32);
    const [alg, size] = CD_HASH[blob[37]] ?? ['sha256', blob[36]], pageLog = blob[39], page = pageLog ? 2 ** pageLog : limit;
    flags = blob.readUInt32BE(12);
    ident ||= blob.toString('utf8', identOff, blob.indexOf(0, identOff));
    if (ver >= 0x20200 && blob.length >= 52) { const t = blob.readUInt32BE(48); if (t) team ||= blob.toString('utf8', t, blob.indexOf(0, t)); }
    let wrong = 0;
    for (let i = 0; i < nCode; i++) {
      const s = i * page, e = Math.min(s + page, limit), want = blob.subarray(hashOff + i * size, hashOff + (i + 1) * size);
      const got = createHash(alg).update(b.subarray(s, e)).digest().subarray(0, size);
      if (!got.equals(want)) { wrong++; if (bad.length < 5) bad.push(`page ${i} (${alg}, bytes 0x${s.toString(16)}–0x${e.toString(16)})`); }
    }
    // Special slot −5: entitlements
    if (entitlements && nSpecial >= 5) { const want = blob.subarray(hashOff - 5 * size, hashOff - 4 * size), got = createHash(alg).update(entitlements).digest().subarray(0, size); if (!want.every((x) => x === 0) && !got.equals(want)) { wrong++; bad.push('entitlements modified'); } }
    pages.push(`${slot === 0 ? 'primary' : `alternate 0x${slot.toString(16)}`} ${alg.toUpperCase()}${size !== { sha1: 20, sha256: 32, sha384: 48, sha512: 64 }[alg] ? ` truncated ${size}` : ''}: ${nCode - (wrong && nCode ? wrong : 0)}/${nCode} pages matching`);
  }
  const adhoc = (flags & 2) !== 0 || !cms || cms.length < 16;
  const r: SigReport = { type: 'Apple code signature', verdict: bad.length ? 'FILE MODIFIED after signing' : adhoc ? 'ad hoc signature (no identity), code intact' : '', integrity: bad.length ? `modified: ${bad.join('; ')}` : `intact: ${pages.join('; ')}`, details: { identifier: ident, ...(team ? { team: team } : {}), flags: flags } };
  if (!adhoc && cms) {
    try {
      const primary = cds.find((q) => q.slot === 0)?.blob ?? cds[0].blob, s = signerDetails(Buffer.from(cms), Buffer.from(primary));
      Object.assign(r, { signature: s.ok ? 'mathematically valid' : s.why, ...(s.signer ? { signer: s.signer.subject.replace(/\n/g, ', '), issuer: s.signer.issuer.replace(/\n/g, ', '), chain: describeChain(s.certs, s.signer) } : {}), ...(s.signingTime ? { timestamp: s.ua.timestamp ?? `${s.signingTime} (declared by the signer)` } : s.ua.timestamp ? { timestamp: s.ua.timestamp } : {}), validity: validityAt(s.signer, s.ua.timestamp ?? s.signingTime) });
      if (!bad.length) r.verdict = s.ok ? 'valid signature, code intact' : `INVALID signature (${s.why})`;
    } catch (e: any) { r.signature = `unreadable (${e.message})`; if (!bad.length) r.verdict = 'unreadable CMS signature'; }
  }
  return r;
}

// ───── Linux kernel modules (signature appended at the end of the file) ─────
const KMOD_MAGIC = '~Module signature appended~\n';
export function verifyKernelModule(data: Uint8Array): SigReport | null {
  const b = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  if (b.length < 40 || b.toString('latin1', b.length - KMOD_MAGIC.length) !== KMOD_MAGIC) return null;
  const info = b.length - KMOD_MAGIC.length - 12, sigLen = b.readUInt32BE(info + 8), idType = b[info + 2], start = info - sigLen;
  if (start < 0) return { type: 'Linux kernel module', verdict: 'truncated signature' };
  const pkcs7 = Buffer.from(b.subarray(start, info)), content = Buffer.from(b.subarray(0, start));
  const r: SigReport = { type: 'Linux kernel module', verdict: '', details: { format: idType === 2 ? 'PKCS#7' : `type ${idType}`, signed_bytes: content.length } };
  try {
    const s = signerDetails(pkcs7, content);
    // The public key lives in the kernel: the certificate does not usually come with the signature.
    if (!s.signer && /signer certificate missing/.test(s.why)) {
      const root = parseAsn1(pkcs7), sd = root.kids[1].kids[0];
      for (const k of sd.kids.slice(3)) if (k.cls === 0 && k.tag === 17) { const sid = k.kids[0].kids[1]; r.issuer = String(sid.kids[0] ? raw(sid.kids[0]).toString('latin1').match(/[\x20-\x7e]{4,}/g)?.join(' / ') : ''); r.details!.serial_number = val(sid.kids[1]).toString('hex'); r.algorithm = HASH[oidStr(k.kids[0].kids[2].kids[0])]?.toUpperCase(); }
      r.signature = 'present; signer certificate missing (kernel key): verifiable only with the public key of the distribution';
      r.verdict = 'signed (kernel key required to verify)';
    } else { r.signature = s.ok ? 'mathematically valid' : s.why; r.verdict = s.ok ? 'valid signature, module intact' : `INVALID signature (${s.why})`; if (s.signer) Object.assign(r, { signer: s.signer.subject.replace(/\n/g, ', '), chain: describeChain(s.certs, s.signer) }); }
  } catch (e: any) { r.verdict = `unreadable signature (${e.message})`; }
  return r;
}
