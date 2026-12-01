// Vérification des signatures de code : Authenticode (PE), signature de code Apple (Mach-O, page par page), modules du
// noyau Linux. Trois questions : le fichier est-il intact depuis la signature ? la signature est-elle mathématiquement
// valide ? qui a signé, avec quelle chaîne de certificats, et quand ?
import { createHash, X509Certificate } from 'node:crypto';
import { rootCertificates } from 'node:tls';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { cmsVerify, chainOk, parseAsn1, type Asn1 } from '../formats/asn1.ts';
import type { Pe } from '../formats/pe.ts';

const val = (n: Asn1) => n.buf.subarray(n.off + n.hdr, n.off + n.hdr + n.len);
const raw = (n: Asn1) => n.buf.subarray(n.off, n.off + n.hdr + n.len);
function oidStr(n: Asn1): string {
  const b = val(n), out: number[] = [Math.floor(b[0] / 40), b[0] % 40];
  let v = 0;
  for (let i = 1; i < b.length; i++) { v = v * 128 + (b[i] & 0x7f); if (!(b[i] & 0x80)) { out.push(v); v = 0; } }
  return out.join('.');
}
const HASH: Record<string, string> = { '1.3.14.3.2.26': 'sha1', '2.16.840.1.101.3.4.2.1': 'sha256', '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512', '1.2.840.113549.2.5': 'md5' };
/** Date ASN.1 (UTCTime ou GeneralizedTime) en ISO. */
function asnTime(n: Asn1): string | undefined {
  const s = val(n).toString('latin1');
  const m = n.tag === 23 ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z?/.exec(s) : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z?/.exec(s);
  if (!m) return undefined;
  const y = n.tag === 23 ? (Number(m[1]) >= 50 ? 1900 : 2000) + Number(m[1]) : Number(m[1]);
  return `${y}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] ?? '00'}Z`;
}
function* walk(n: Asn1): Generator<Asn1> { yield n; for (const k of n.kids) yield* walk(k); }
/** Racines publiques connues (magasin de Node, issu de Mozilla) : par sujet. */
let roots: X509Certificate[] | undefined;
const publicRoots = () => (roots ??= rootCertificates.flatMap((p) => { try { return [new X509Certificate(p)]; } catch { return []; } }));
/** Racines de signature de code (Microsoft, Apple, et racines « code signing » des autorités publiques) : absentes du
 *  magasin TLS de Mozilla mais présentes dans ceux des systèmes ; reconnues ici par leur sujet. */
const VENDOR_ROOTS = [/CN=Microsoft Root Certificate Authority( 20(10|11))?\b/, /CN=Microsoft Code Verification Root/, /CN=Microsoft Identity Verification Root Certificate Authority 2020/, /CN=Apple Root CA\b/, /CN=Developer ID Certification Authority/, /CN=Apple Worldwide Developer Relations Certification Authority/,
  /CN=DigiCert CS (RSA4096|ECC P384) Root G5/, /CN=Sectigo Public Code Signing Root (R46|E46)/, /CN=GlobalSign Code Signing Root (R45|E45)/, /CN=SSL\.com Code Signing (RSA|ECC) Root/, /CN=Entrust Code Signing Root Certification Authority/, /CN=Certum Code Signing (2021 )?CA|CN=Certum Trusted Network CA 2/];

export interface Chain { chaine: string[]; racine: string; complete: boolean }
function describeChain(certs: X509Certificate[], signer: X509Certificate): Chain {
  const oneLine = (s: string) => s.replace(/\n/g, ', '), c = chainOk(certs, signer), last = oneLine(c.chain[c.chain.length - 1] ?? '');
  const top = certs.find((x) => oneLine(x.subject) === last) ?? signer;
  // Seule une racine du magasin Mozilla de Node.js (comparée par empreinte) est confirmée ici ; une racine reconnue par son nom
  // (Microsoft, Apple, autorités de signature de code) se confirme dans le magasin de certificats du système.
  let racine = 'inconnue : racine absente du fichier et du magasin Mozilla ; à confirmer dans le magasin du système';
  if (top.subject === top.issuer) racine = publicRoots().some((r) => r.fingerprint256 === top.fingerprint256) ? `confirmée (magasin Mozilla) : ${oneLine(top.subject)}` : VENDOR_ROOTS.some((r) => r.test(oneLine(top.subject))) ? `incluse : ${oneLine(top.subject)} — racine de signature de code connue, reconnue par son nom (empreinte à confirmer dans le magasin du système)` : `incluse, inconnue du magasin Mozilla : ${oneLine(top.subject)} (à confirmer dans le magasin du système)`;
  else {
    const root = publicRoots().find((r) => { try { return top.checkIssued(r) && top.verify(r.publicKey); } catch { return false; } });
    if (root) racine = `confirmée (magasin Mozilla) : ${oneLine(root.subject)}`;
    else if (VENDOR_ROOTS.some((r) => r.test(oneLine(top.issuer)))) racine = `${oneLine(top.issuer)} — racine de signature de code connue, reconnue par son nom (à confirmer dans le magasin du système)`;
  }
  return { chaine: c.chain.map(oneLine), racine, complete: c.complete };
}
/** Première date GeneralizedTime trouvée, y compris dans les contenus encapsulés (TSTInfo dans une OCTET STRING). */
function genTime(n: Asn1, depth = 0): string | undefined {
  for (const q of walk(n)) {
    if (q.cls === 0 && q.tag === 24) return asnTime(q);
    if (q.cls === 0 && q.tag === 4 && !q.cons && q.len > 16 && depth < 3) { try { const t = genTime(parseAsn1(Buffer.from(val(q))), depth + 1); if (t) return t; } catch { /* pas du DER */ } }
  }
  return undefined;
}
/** SpcSpOpusInfo : nom du programme signé et adresse d'information. */
function opusInfo(at: Asn1): { programme?: string; url?: string } {
  const out: { programme?: string; url?: string } = {}, seq = at.kids[1]?.kids[0];
  for (const k of seq?.kids ?? []) {
    if (k.cls !== 2) continue;
    const s = k.kids[0];
    if (!s) continue;
    // programName : SpcString ([0] BMPString, [1] IA5String) ; moreInfo : SpcLink ([0] URL en IA5String, [2] SpcString)
    const bmp = (q: Asn1) => { const v = Buffer.from(val(q)); return (v.length % 2 ? v.subarray(0, -1) : v).swap16().toString('utf16le'); };
    if (k.tag === 0) out.programme = (s.tag === 0 ? bmp(s) : val(s).toString('latin1')).replace(/\0+$/, '');
    else if (k.tag === 1) out.url = s.tag === 0 ? val(s).toString('latin1').trim() : s.tag === 2 && s.kids[0] ? (s.kids[0].tag === 0 ? bmp(s.kids[0]) : val(s.kids[0]).toString('latin1')) : undefined;
  }
  return out;
}
/** Horodatage (RFC 3161 ou contre-signature Authenticode) et signatures imbriquées d'un SignerInfo. */
function unsignedAttrs(si: Asn1): { horodatage?: string; autorite?: string; imbriquees: Buffer[] } {
  const out: { horodatage?: string; autorite?: string; imbriquees: Buffer[] } = { imbriquees: [] };
  for (const a of si.kids) {
    if (a.cls !== 2 || a.tag !== 1) continue;
    for (const at of a.kids) {
      const o = at.kids[0]?.tag === 6 ? oidStr(at.kids[0]) : '';
      const v = at.kids[1]?.kids[0];
      if (!v) continue;
      if (o === '1.3.6.1.4.1.311.3.3.1') {
        // Jeton RFC 3161 : SignedData dont le contenu est un TSTInfo (genTime en GeneralizedTime)
        out.horodatage = genTime(v);
        const tsaCert = [...walk(v)].find((n) => n.cls === 2 && n.tag === 0 && n.kids.some((k) => k.tag === 16));
        if (tsaCert) { try { out.autorite = new X509Certificate(raw(tsaCert.kids[tsaCert.kids.length - 1])).subject.replace(/\n/g, ', '); } catch { /* facultatif */ } }
      } else if (o === '1.2.840.113549.1.9.6') {
        // Contre-signature : signingTime parmi ses attributs signés
        for (const n of walk(v)) if (n.tag === 6 && oidStr(n) === '1.2.840.113549.1.9.5') { const p = [...walk(v)].find((q) => q.kids.includes(n)); const t = p?.kids[1]?.kids[0]; if (t) out.horodatage = asnTime(t); break; }
        out.autorite ??= 'contre-signature Authenticode';
      } else if (o === '1.3.6.1.4.1.311.2.4.1') for (const k of at.kids[1].kids) out.imbriquees.push(Buffer.from(raw(k)));
    }
  }
  return out;
}

/** Empreinte Authenticode avec l'algorithme demandé : fichier entier sauf la somme de contrôle, l'entrée du répertoire
 * des certificats et la table des certificats elle-même. */
export function authenticodeHash(data: Uint8Array, pe: Pe, alg: string): Buffer {
  const b = Buffer.from(data.buffer, data.byteOffset, data.byteLength), lfanew = b.readUInt32LE(0x3c), opt = lfanew + 24, ck = opt + 64;
  const dirSec = opt + (pe.is64 ? 112 : 96) + 32, end = pe.dirs[4].rva ? Math.min(pe.dirs[4].rva, b.length) : b.length;
  const h = createHash(alg);
  h.update(b.subarray(0, ck)); h.update(b.subarray(ck + 4, dirSec)); h.update(b.subarray(dirSec + 8, end));
  // Fichier non aligné sur 8 octets avant la table : signtool complète par des zéros
  if (pe.dirs[4].rva && end % 8) h.update(Buffer.alloc(8 - (end % 8)));
  return h.digest();
}

export interface SigReport { type: string; verdict: string; integrite?: string; signature?: string; signataire?: string; emetteur?: string; chaine?: Chain; horodatage?: string; autorite?: string; validite?: string; programme?: string; algorithme?: string; details?: Record<string, any>; imbriquees?: SigReport[] }
function signerDetails(pkcs7: Buffer, content?: Buffer): { ok: boolean; why: string; signer?: X509Certificate; certs: X509Certificate[]; ua: ReturnType<typeof unsignedAttrs>; program?: string; url?: string; signingTime?: string } {
  const res = cmsVerify(pkcs7, content)[0] ?? { ok: false, why: 'aucun signataire', certs: [] as X509Certificate[] };
  const root = parseAsn1(pkcs7), sd = root.kids[1].kids[0];
  let ua: ReturnType<typeof unsignedAttrs> = { imbriquees: [] }, program: string | undefined, url: string | undefined, signingTime: string | undefined;
  for (const k of sd.kids.slice(3)) if (k.cls === 0 && k.tag === 17) for (const si of k.kids) {
    ua = unsignedAttrs(si);
    for (const a of si.kids) if (a.cls === 2 && a.tag === 0) for (const at of a.kids) {
      const o = at.kids[0]?.tag === 6 ? oidStr(at.kids[0]) : '';
      if (o === '1.2.840.113549.1.9.5') signingTime = asnTime(at.kids[1].kids[0]);
      if (o === '1.3.6.1.4.1.311.2.1.12') ({ programme: program, url } = opusInfo(at));
    }
    break;
  }
  return { ok: res.ok, why: res.why, signer: (res as any).signer, certs: res.certs, ua, program, url, signingTime };
}
function validityAt(signer: X509Certificate | undefined, when?: string): string | undefined {
  if (!signer) return undefined;
  const from = new Date(signer.validFrom), to = new Date(signer.validTo), t = when ? new Date(when) : new Date();
  const ok = t >= from && t <= to;
  return `${ok ? 'valide' : 'hors validité'} ${when ? 'à la date de l’horodatage' : 'aujourd’hui (aucun horodatage)'} (certificat du ${from.toISOString().slice(0, 10)} au ${to.toISOString().slice(0, 10)})`;
}

/** Une signature Authenticode (et ses signatures imbriquées). */
function authenticodeOne(data: Uint8Array, pe: Pe, pkcs7: Buffer, depth = 0): SigReport {
  const root = parseAsn1(pkcs7), sd = root.kids[1].kids[0], eci = sd.kids[2];
  let alg = 'sha256', expected: Buffer | undefined;
  try { const spc = eci.kids[1].kids[0], dig = spc.kids[1]; alg = HASH[oidStr(dig.kids[0].kids[0])] ?? 'sha256'; expected = Buffer.from(val(dig.kids[1])); } catch { /* contenu inattendu */ }
  const actual = authenticodeHash(data, pe, alg), intact = !!expected && expected.equals(actual);
  const s = signerDetails(pkcs7);
  const r: SigReport = {
    type: depth ? 'Authenticode (signature imbriquée)' : 'Authenticode',
    verdict: !expected ? 'signature sans empreinte du fichier' : !intact ? 'FICHIER MODIFIÉ après la signature' : s.ok ? 'signature valide, fichier intact' : `signature INVALIDE (${s.why})`,
    integrite: expected ? (intact ? `intact : empreinte ${alg.toUpperCase()} identique` : `modifié : empreinte signée ${expected.toString('hex')}, empreinte actuelle ${actual.toString('hex')}`) : undefined,
    signature: s.ok ? 'mathématiquement valide' : s.why,
    algorithme: alg.toUpperCase(),
    ...(s.signer ? { signataire: s.signer.subject.replace(/\n/g, ', '), emetteur: s.signer.issuer.replace(/\n/g, ', '), chaine: describeChain(s.certs, s.signer) } : {}),
    ...(s.ua.horodatage ? { horodatage: s.ua.horodatage, autorite: s.ua.autorite } : s.signingTime ? { horodatage: `${s.signingTime} (déclarée par le signataire, non horodatée)` } : {}),
    validite: validityAt(s.signer, s.ua.horodatage),
    ...(s.program || s.url ? { programme: [s.program, s.url].filter(Boolean).join(' — ') } : {}),
  };
  if (s.ua.imbriquees.length && depth < 3) r.imbriquees = s.ua.imbriquees.map((n) => authenticodeOne(data, pe, n, depth + 1));
  return r;
}
/** Signatures Authenticode d'un PE (table des certificats). */
export function verifyAuthenticode(data: Uint8Array, pe: Pe): SigReport[] {
  const d = pe.dirs[4], b = Buffer.from(data.buffer, data.byteOffset, data.byteLength), out: SigReport[] = [];
  if (!d?.rva || !d.size) return out;
  for (let p = d.rva; p + 8 <= Math.min(b.length, d.rva + d.size);) {
    const len = b.readUInt32LE(p), type = b.readUInt16LE(p + 6);
    if (len < 8 || p + len > b.length) break;
    if (type === 2) { try { out.push(authenticodeOne(data, pe, Buffer.from(b.subarray(p + 8, p + len)))); } catch (e: any) { out.push({ type: 'Authenticode', verdict: `signature illisible (${e.message})` }); } }
    p += Math.ceil(len / 8) * 8;
  }
  return out;
}

// ───── Windows : signatures par catalogue (.cat : liste de confiance signée, CTL) ─────
/** Magasin des catalogues du système (Windows), où vivent les signatures des fichiers système. */
export function defaultCatalogDir(): string | undefined { const w = process.env.SystemRoot ?? process.env.windir; return w ? join(w, 'System32', 'CatRoot', '{F750E6C3-38EE-11D1-85E5-00C04FC295EE}') : undefined; }
const CTL_OID = '1.3.6.1.4.1.311.10.1';
/** Liste de confiance d'un catalogue : contenu encapsulé, tel quel (Microsoft) ou dans une OCTET STRING (autres outils). */
function ctlOf(cat: Buffer): Asn1 | null {
  const root = parseAsn1(cat), sd = root.kids[1]?.kids[0], eci = sd?.kids[2];
  if (!eci || eci.kids[0]?.tag !== 6 || oidStr(eci.kids[0]) !== CTL_OID) return null;
  const c = eci.kids[1]?.kids[0];
  return !c ? null : c.tag === 4 ? parseAsn1(Buffer.from(val(c))) : c;
}
export interface CatalogInfo { alg: string; members: { hash: string; name?: string }[]; thisUpdate?: string }
/** Membres d'un catalogue : empreinte de chaque fichier (identifiant brut ou SpcIndirectData), nom quand il est donné. */
export function catalogInfo(cat: Buffer): CatalogInfo | null {
  const ctl = ctlOf(cat);
  if (!ctl) return null;
  let alg = 'sha1', thisUpdate: string | undefined;
  const members: CatalogInfo['members'] = [];
  for (const k of ctl.kids) {
    if ((k.tag === 23 || k.tag === 24) && !thisUpdate) thisUpdate = asnTime(k);
    // Algorithme des membres (AlgorithmIdentifier), puis la liste des membres (SEQUENCE de SEQUENCE { OCTET STRING, SET })
    if (k.tag === 16 && k.kids.length && k.kids[0].tag === 6 && HASH[oidStr(k.kids[0])]) alg = HASH[oidStr(k.kids[0])];
    if (k.tag === 16 && k.kids.length && k.kids[0].tag === 16 && k.kids[0].kids[0]?.tag === 4) {
      for (const m of k.kids) {
        const id = Buffer.from(val(m.kids[0]));
        let hash = id.length === 20 || id.length === 32 || id.length === 48 || id.length === 64 ? id.toString('hex') : '', name: string | undefined;
        // Catalogues anciens : identifiant en hexadécimal UTF-16, empreinte dans SpcIndirectData ; noms en CAT_NAMEVALUE « File »
        if (!hash) { const t = id.toString('utf16le').replace(/\0+$/, ''); if (/^[0-9A-Fa-f]{40,128}$/.test(t)) hash = t.toLowerCase(); }
        for (const at of m.kids[1]?.kids ?? []) {
          const o = at.kids[0]?.tag === 6 ? oidStr(at.kids[0]) : '', v = at.kids[1]?.kids[0];
          if (!v) continue;
          if (o === '1.3.6.1.4.1.311.2.1.4') { try { hash = Buffer.from(val(v.kids[1].kids[1])).toString('hex'); } catch { /* empreinte illisible */ } }
          if (o === '1.3.6.1.4.1.311.12.2.1') { try { const tag = Buffer.from(val(v.kids[0])).swap16().toString('utf16le'), value = Buffer.from(val(v.kids[2])).toString('utf16le').replace(/\0+$/, ''); if (/^file$/i.test(tag)) name = value; } catch { /* nom illisible */ } }
        }
        if (hash) members.push({ hash, ...(name ? { name } : {}) });
      }
    }
  }
  // L'algorithme des empreintes se lit à leur longueur (l'identifiant d'algorithme de la liste désigne le type de membre)
  alg = ({ 40: 'sha1', 64: 'sha256', 96: 'sha384', 128: 'sha512' } as Record<number, string>)[members[0]?.hash.length ?? 0] ?? alg;
  return { alg, members, thisUpdate };
}
interface CatIndex { dir: string; sig: string; byHash: Map<string, string>; files: number; members: number; unreadable: number }
let catIndex: CatIndex | undefined;
/** Index empreinte → catalogue de tout un magasin (Windows : ≈ 5 000 catalogues, 400 000 membres, moins d'une seconde) ;
 *  refait quand le dossier change. */
export function catalogIndex(dir: string): CatIndex {
  const names = readdirSync(dir).filter((n) => /\.cat$/i.test(n)), sig = `${names.length}:${statSync(dir).mtimeMs}`;
  if (catIndex && catIndex.dir === dir && catIndex.sig === sig) return catIndex;
  const byHash = new Map<string, string>();
  let members = 0, unreadable = 0;
  for (const n of names) { try { const info = catalogInfo(readFileSync(join(dir, n))); if (!info) { unreadable++; continue; } for (const m of info.members) { byHash.set(m.hash, n); members++; } } catch { unreadable++; } }
  return (catIndex = { dir, sig, byHash, files: names.length, members, unreadable });
}
/** Signature d'un catalogue lui-même : membres, signataire, chaîne, horodatage. */
export function verifyCatalog(cat: Buffer): SigReport | null {
  const info = catalogInfo(cat);
  if (!info) return null;
  const s = signerDetails(cat);
  return {
    type: 'catalogue Windows (liste de confiance signée)',
    verdict: s.ok ? 'signature valide' : `signature INVALIDE (${s.why})`,
    signature: s.ok ? 'mathématiquement valide' : s.why,
    ...(s.signer ? { signataire: s.signer.subject.replace(/\n/g, ', '), emetteur: s.signer.issuer.replace(/\n/g, ', '), chaine: describeChain(s.certs, s.signer) } : {}),
    ...(s.ua.horodatage ? { horodatage: s.ua.horodatage, autorite: s.ua.autorite } : s.signingTime ? { horodatage: `${s.signingTime} (déclarée par le signataire, non horodatée)` } : {}),
    validite: validityAt(s.signer, s.ua.horodatage ?? s.signingTime),
    details: { membres: info.members.length, empreintes: info.alg.toUpperCase(), ...(info.thisUpdate ? { publie: info.thisUpdate } : {}), ...(info.members.some((m) => m.name) ? { fichiers: info.members.filter((m) => m.name).slice(0, 20).map((m) => m.name) } : {}) },
  };
}
/** Fichier signé par catalogue : son empreinte (Authenticode pour un PE, du contenu sinon) est-elle listée dans un
 *  catalogue du magasin, et ce catalogue est-il validement signé ? */
export function verifyByCatalog(data: Uint8Array, pe: Pe | null, dir: string): SigReport | null {
  const b = Buffer.from(data.buffer, data.byteOffset, data.byteLength), idx = catalogIndex(dir), tried: [string, string][] = [];
  for (const alg of ['sha256', 'sha1']) { if (pe) tried.push([alg, authenticodeHash(b, pe, alg).toString('hex')]); tried.push([alg, createHash(alg).update(b).digest('hex')]); }
  const hit = tried.find(([, h]) => idx.byHash.has(h));
  if (!hit) return null;
  const name = idx.byHash.get(hit[1])!, cat = verifyCatalog(readFileSync(join(dir, name)))!;
  const ok = /^signature valide/.test(cat.verdict);
  return {
    ...cat,
    type: 'catalogue Windows (signature hors du fichier)',
    verdict: ok ? 'signature valide, fichier intact (listé dans un catalogue signé)' : `catalogue à la signature INVALIDE (${cat.signature})`,
    integrite: `empreinte ${hit[0].toUpperCase()}${pe ? ' Authenticode' : ''} listée dans ${name}`,
    details: { ...cat.details, catalogue: name, magasin: `${idx.files} catalogues, ${idx.members} membres${idx.unreadable ? `, ${idx.unreadable} illisibles` : ''}` },
  };
}

// ───── Apple : signature de code (SuperBlob, CodeDirectory, CMS) ─────
const CD_HASH: Record<number, [string, number]> = { 1: ['sha1', 20], 2: ['sha256', 32], 3: ['sha256', 20], 4: ['sha384', 48], 5: ['sha512', 64] };
/** Vérifie la signature de code d'une tranche Mach-O : chaque page du code contre le CodeDirectory, puis le CMS. */
export function verifyMachO(slice: Uint8Array): SigReport | null {
  const b = Buffer.from(slice.buffer, slice.byteOffset, slice.byteLength), magic = b.readUInt32LE(0);
  const be = magic === 0xcefaedfe || magic === 0xcffaedfe, is64 = magic === 0xfeedfacf || magic === 0xcffaedfe;
  if (![0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(magic)) return null;
  const u32 = (o: number) => (be ? b.readUInt32BE(o) : b.readUInt32LE(o)), ncmds = u32(16);
  let p = is64 ? 32 : 28, sig: { off: number; size: number } | undefined;
  for (let i = 0; i < ncmds && p + 8 <= b.length; i++) { const cmd = u32(p), sz = u32(p + 4); if (cmd === 0x1d) sig = { off: u32(p + 8), size: u32(p + 12) }; if (sz < 8) break; p += sz; }
  if (!sig) return { type: 'signature de code Apple', verdict: 'non signé' };
  const sb = b.subarray(sig.off, sig.off + sig.size);
  if (sb.length < 12 || sb.readUInt32BE(0) !== 0xfade0cc0) return { type: 'signature de code Apple', verdict: 'signature illisible (SuperBlob absent)' };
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
  if (!cds.length) return { type: 'signature de code Apple', verdict: 'signature sans CodeDirectory' };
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
      if (!got.equals(want)) { wrong++; if (bad.length < 5) bad.push(`page ${i} (${alg}, octets 0x${s.toString(16)}–0x${e.toString(16)})`); }
    }
    // Emplacement spécial −5 : droits (entitlements)
    if (entitlements && nSpecial >= 5) { const want = blob.subarray(hashOff - 5 * size, hashOff - 4 * size), got = createHash(alg).update(entitlements).digest().subarray(0, size); if (!want.every((x) => x === 0) && !got.equals(want)) { wrong++; bad.push('droits (entitlements) modifiés'); } }
    pages.push(`${slot === 0 ? 'principal' : `secondaire 0x${slot.toString(16)}`} ${alg.toUpperCase()}${size !== { sha1: 20, sha256: 32, sha384: 48, sha512: 64 }[alg] ? ` tronqué ${size}` : ''} : ${nCode - (wrong && nCode ? wrong : 0)}/${nCode} pages conformes`);
  }
  const adhoc = (flags & 2) !== 0 || !cms || cms.length < 16;
  const r: SigReport = { type: 'signature de code Apple', verdict: bad.length ? 'FICHIER MODIFIÉ après la signature' : adhoc ? 'signature ad hoc (sans identité), code intact' : '', integrite: bad.length ? `modifié : ${bad.join(' ; ')}` : `intact : ${pages.join(' ; ')}`, details: { identifiant: ident, ...(team ? { equipe: team } : {}), drapeaux: flags } };
  if (!adhoc && cms) {
    try {
      const primary = cds.find((q) => q.slot === 0)?.blob ?? cds[0].blob, s = signerDetails(Buffer.from(cms), Buffer.from(primary));
      Object.assign(r, { signature: s.ok ? 'mathématiquement valide' : s.why, ...(s.signer ? { signataire: s.signer.subject.replace(/\n/g, ', '), emetteur: s.signer.issuer.replace(/\n/g, ', '), chaine: describeChain(s.certs, s.signer) } : {}), ...(s.signingTime ? { horodatage: s.ua.horodatage ?? `${s.signingTime} (déclarée par le signataire)` } : s.ua.horodatage ? { horodatage: s.ua.horodatage } : {}), validite: validityAt(s.signer, s.ua.horodatage ?? s.signingTime) });
      if (!bad.length) r.verdict = s.ok ? 'signature valide, code intact' : `signature INVALIDE (${s.why})`;
    } catch (e: any) { r.signature = `illisible (${e.message})`; if (!bad.length) r.verdict = 'signature CMS illisible'; }
  }
  return r;
}

// ───── Modules du noyau Linux (signature ajoutée en fin de fichier) ─────
const KMOD_MAGIC = '~Module signature appended~\n';
export function verifyKernelModule(data: Uint8Array): SigReport | null {
  const b = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  if (b.length < 40 || b.toString('latin1', b.length - KMOD_MAGIC.length) !== KMOD_MAGIC) return null;
  const info = b.length - KMOD_MAGIC.length - 12, sigLen = b.readUInt32BE(info + 8), idType = b[info + 2], start = info - sigLen;
  if (start < 0) return { type: 'module du noyau Linux', verdict: 'signature tronquée' };
  const pkcs7 = Buffer.from(b.subarray(start, info)), content = Buffer.from(b.subarray(0, start));
  const r: SigReport = { type: 'module du noyau Linux', verdict: '', details: { format: idType === 2 ? 'PKCS#7' : `type ${idType}`, octets_signes: content.length } };
  try {
    const s = signerDetails(pkcs7, content);
    // La clé publique vit dans le noyau : le certificat n'accompagne généralement pas la signature.
    if (!s.signer && /certificat du signataire absent/.test(s.why)) {
      const root = parseAsn1(pkcs7), sd = root.kids[1].kids[0];
      for (const k of sd.kids.slice(3)) if (k.cls === 0 && k.tag === 17) { const sid = k.kids[0].kids[1]; r.emetteur = String(sid.kids[0] ? raw(sid.kids[0]).toString('latin1').match(/[\x20-\x7e]{4,}/g)?.join(' / ') : ''); r.details!.numero_de_serie = val(sid.kids[1]).toString('hex'); r.algorithme = HASH[oidStr(k.kids[0].kids[2].kids[0])]?.toUpperCase(); }
      r.signature = 'présente ; certificat du signataire absent (clé du noyau) : vérifiable seulement avec la clé publique de la distribution';
      r.verdict = 'signé (clé du noyau requise pour vérifier)';
    } else { r.signature = s.ok ? 'mathématiquement valide' : s.why; r.verdict = s.ok ? 'signature valide, module intact' : `signature INVALIDE (${s.why})`; if (s.signer) Object.assign(r, { signataire: s.signer.subject.replace(/\n/g, ', '), chaine: describeChain(s.certs, s.signer) }); }
  } catch (e: any) { r.verdict = `signature illisible (${e.message})`; }
  return r;
}
