// Applications iOS / macOS : IPA, Info.plist, profil, droits (entitlements), bibliothèques, confidentialité.
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import { preview } from '../util/files.ts';
import { TARGET, identity } from './def-session.ts';
import type { Target } from '../core/session.ts';
import { zip, type Archive } from '../archive/archive.ts';
import { parsePlist } from '../formats/serial.ts';
import { loadProgram, type Program } from '../native/program.ts';
import { fatSlices, isFat } from '../formats/macho.ts';
import { swiftTypes } from '../native/classes.ts';

interface App { z: Archive; root: string; info: any; main: string; provision: any | null; program(path: string): Program | null }
const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Expression régulière invalide : ${s}`); } };
const PAGE = { offset: t.int('décalage', { def: 0, min: 0 }), limit: t.int('nombre', { def: 200, min: 1, max: 200_000 }) };
function app(x: Target): App {
  return x.slot('ios', () => {
    if (x.data[0] !== 0x50 || x.data[1] !== 0x4b) throw new InputError(`« ${x.name} » n’est pas un IPA (${x.ident.desc}). Pour un Mach-O seul, utilisez inspect, classes et decompile.`);
    const z = zip(x.data), e = z.entries.find((q) => /^(Payload\/[^/]+\.app\/|Contents\/|[^/]+\.app\/Contents\/)Info\.plist$/.test(q.path));
    if (!e) throw new InputError('Info.plist d’application introuvable dans cette archive.');
    const root = e.path.slice(0, -'Info.plist'.length), info = plain(parsePlist(e.read())), mac = /Contents\/$/.test(root);
    const pr = z.entries.find((q) => q.path === `${root}embedded.mobileprovision` || q.path === `${root}embedded.provisionprofile`);
    let provision: any = null;
    if (pr) { const b = pr.read(), i = b.indexOf('<?xml'), k = b.indexOf('</plist>'); if (i >= 0 && k > i) { try { provision = plain(parsePlist(b.subarray(i, k + 8))); } catch { /* profil illisible */ } } }
    const cache = new Map<string, Program | null>();
    const program = (path: string) => { if (!cache.has(path)) { let p: Program | null = null; try { const q = z.entries.find((v) => v.path === path); if (q) { const b = q.read(); p = loadProgram(b, isFat(b) ? { arch: fatSlices(b).some((s: any) => s.arch === 'arm64') ? 'arm64' : undefined } : {}); } } catch { /* pas un Mach-O */ } cache.set(path, p); } return cache.get(path)!; };
    return { z, root, info, main: `${root}${mac ? 'MacOS/' : ''}${info.CFBundleExecutable ?? ''}`, provision, program };
  });
}
/** Plist → objets simples. */
function plain(v: any): any { if (v instanceof Map) return Object.fromEntries([...v].map(([k, q]) => [String(k), plain(q)])); if (Array.isArray(v)) return v.map(plain); if (v instanceof Uint8Array) return `<${v.length} octets>`; if (v instanceof Date) return v.toISOString(); if (typeof v === 'bigint') return Number.isSafeInteger(Number(v)) ? Number(v) : v.toString(); if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, q]) => [k, plain(q)])); return v; }
/** Présence d'une signature, sans charger tout le binaire. */
function signed(b: Buffer): boolean { let o = 0; if (b.length > 48 && b.readUInt32BE(0) === 0xcafebabe) o = b.readUInt32BE(16); if (b.length < o + 32 || ![0xfeedface, 0xfeedfacf].includes(b.readUInt32LE(o))) return false; const n = b.readUInt32LE(o + 16); let q = o + (b.readUInt32LE(o) === 0xfeedfacf ? 32 : 28); for (let i = 0; i < n && q + 8 <= b.length; i++) { if (b.readUInt32LE(q) === 0x1d) return true; const l = b.readUInt32LE(q + 4); if (!l) break; q += l; } return false; }
const entOf = (p: Program | null): any => { const e: any = p?.macho?.codeSign?.entitlements; if (!e) return null; if (typeof e === 'string') { try { return plain(parsePlist(Buffer.from(e))); } catch { return e; } } return plain(e); };

export const iosTools: Tool[] = [
  {
    name: 'ios', group: 'mobile', title: 'iOS / macOS', core: true, desc: 'Application iOS ou macOS (IPA, .app compressé) : identité, droits, profil, confidentialité, schémas d’URL, sécurité réseau, bibliothèques, extensions, ouverture d’un binaire comme cible.',
    input: { target: TARGET, view: t.oneOf(['overview', 'plist', 'entitlements', 'provision', 'privacy', 'urls', 'frameworks', 'extensions', 'files', 'file', 'classes', 'open'] as const, 'vue', { def: 'overview' }), name: t.str('fichier, bibliothèque ou extension'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), p = app(x), f = rx(a.filter), I = p.info, z = p.z, fw = z.entries.filter((e) => /\.framework\/[^/]+$|\.dylib$/.test(e.path) && !/\/(Info\.plist|_CodeSignature)/.test(e.path)).filter((e) => { const m = e.path.match(/([^/]+)\.framework\/([^/]+)$/); return e.path.endsWith('.dylib') || (m && m[1] === m[2]); });
      const find = () => { if (!a.name) throw new InputError('Indiquez name.'); const e = z.entries.find((q) => q.path === a.name) ?? z.entries.find((q) => q.path === p.root + a.name) ?? z.entries.find((q) => q.path.toLowerCase().endsWith('/' + a.name.toLowerCase())); if (!e) throw new InputError(`Fichier introuvable : ${a.name}`); return e; };
      switch (a.view) {
        case 'plist': return { data: a.name ? plain(parsePlist(find().read())) : I };
        case 'entitlements': { const e = entOf(p.program(p.main)); return { data: e ?? 'aucun droit lisible dans le binaire principal', limits: p.provision ? ['voir aussi view=provision (droits du profil)'] : [] }; }
        case 'provision': return { data: p.provision ? { nom: p.provision.Name, equipe: p.provision.TeamName, identifiants: p.provision.TeamIdentifier, creation: p.provision.CreationDate, expiration: p.provision.ExpirationDate, appareils: p.provision.ProvisionedDevices?.length ?? (p.provision.ProvisionsAllDevices ? 'tous (entreprise)' : 'App Store'), droits: p.provision.Entitlements, certificats: p.provision.DeveloperCertificates?.length } : 'aucun profil intégré' };
        case 'privacy': { const m = z.entries.find((e) => e.path === `${p.root}PrivacyInfo.xcprivacy`); return { data: { demandes: Object.entries(I).filter(([k]) => /UsageDescription$/.test(k)).map(([k, v]) => ({ acces: k.replace(/^NS|UsageDescription$/g, ''), motif: v })), manifeste_de_confidentialite: m ? plain(parsePlist(m.read())) : 'absent', suivi: I.NSUserTrackingUsageDescription ? 'demandé' : 'non demandé' } }; }
        case 'urls': return { data: { schemas: (I.CFBundleURLTypes ?? []).flatMap((u: any) => (u.CFBundleURLSchemes ?? []).map((s: string) => ({ schema: s, nom: u.CFBundleURLName ?? '' }))), schemas_interroges: I.LSApplicationQueriesSchemes ?? [], domaines_associes: entOf(p.program(p.main))?.['com.apple.developer.associated-domains'] ?? [], securite_reseau: I.NSAppTransportSecurity ?? 'réglages par défaut (HTTPS exigé)', types_de_documents: (I.CFBundleDocumentTypes ?? []).map((d: any) => d.CFBundleTypeName) } };
        case 'frameworks': { const main = p.program(p.main); return { data: { integrees: fw.map((e) => ({ bibliotheque: e.path.slice(p.root.length), taille: e.size, signee: signed(e.read()) ? 'oui' : 'non' })), liees: main?.macho?.dylibs ?? [], rpaths: main?.macho?.rpaths ?? [] } }; }
        case 'extensions': return { data: z.entries.filter((e) => /\.appex\/Info\.plist$/.test(e.path)).map((e) => { const q = plain(parsePlist(e.read())); return { extension: e.path.slice(p.root.length).replace(/\/Info\.plist$/, ''), identifiant: q.CFBundleIdentifier, point: q.NSExtension?.NSExtensionPointIdentifier, classe: q.NSExtension?.NSExtensionPrincipalClass ?? '' }; }) };
        case 'files': { const l = z.entries.filter((e) => !e.dir && (!f || f.test(e.path))); return { data: l.slice(a.offset, a.offset + a.limit).map((e) => ({ fichier: e.path, taille: e.size })), limits: l.length > a.offset + a.limit ? [`${l.length} fichiers`] : [] }; }
        case 'file': { const e = find(), b = e.read(); if (/\.(plist|xcprivacy|strings|stringsdict|nib)$/.test(e.path)) { try { return { data: plain(parsePlist(b)) }; } catch { /* texte */ } } return { text: preview(b, e.path) }; }
        case 'classes': { const m = p.program(p.main); if (!m) throw new InputError('Binaire principal illisible.'); const sw = swiftTypes(m), l = [...(m.macho?.objc.classes ?? []).map((k) => ({ langage: 'Objective-C', classe: k.name, parent: k.super, methodes: k.methods.length })), ...sw.types.map((k) => ({ langage: `Swift ${k.kind}`, classe: k.name, parent: k.superclass, methodes: k.fields.length }))].filter((k) => !f || f.test(k.classe)); return { data: l.slice(a.offset, a.offset + a.limit), limits: l.length > a.limit ? [`${l.length} classes`] : [] }; }
        case 'open': { const e = a.name ? find() : z.entries.find((q) => q.path === p.main); if (!e) throw new InputError('Binaire principal introuvable.'); const n = c.session.add(`${x.path}!${e.path}`, e.read(), {}, true); return { data: { ...identity(n), conteneur: x.name }, next: ['inspect', 'classes', 'functions', 'decompile'] }; }
      }
      const m = p.program(p.main), k = m?.macho, fl: string[] = (k?.codeSign?.directories ?? []).flatMap((d: any) => d.flags ?? []);
      return {
        data: {
          nom: I.CFBundleDisplayName ?? I.CFBundleName, identifiant: I.CFBundleIdentifier, version: `${I.CFBundleShortVersionString ?? ''} (${I.CFBundleVersion ?? ''})`, systeme_minimal: I.MinimumOSVersion ?? I.LSMinimumSystemVersion, sdk: I.DTSDKName, xcode: I.DTXcode, appareils: (I.UIDeviceFamily ?? []).map((d: number) => ({ 1: 'iPhone', 2: 'iPad', 3: 'Apple TV', 4: 'Apple Watch', 7: 'Vision' } as any)[d] ?? d),
          binaire: p.main.slice(p.root.length), architecture: k?.arch, chiffre: k?.encrypted?.cryptid ? 'oui (FairPlay) : le code n’est pas lisible' : 'non', signature: k?.codeSign ? `équipe ${k.codeSign.directories?.[0]?.team ?? '?'}` : 'absente', durcissement: { PIE: k?.flags.includes('PIE'), 'canari de pile': k?.symbols.some((s) => s.name === '___stack_chk_fail'), ARC: k?.symbols.some((s) => s.name === '_objc_release'), options_de_signature: fl },
          classes_objc: k?.objc.classes.length, swift: !!k?.swift, bibliotheques_integrees: fw.length, extensions: z.entries.filter((e) => /\.appex\/Info\.plist$/.test(e.path)).length, autorisations: Object.keys(I).filter((q) => /UsageDescription$/.test(q)).map((q) => q.replace(/^NS|UsageDescription$/g, '')), schemas_url: (I.CFBundleURLTypes ?? []).flatMap((u: any) => u.CFBundleURLSchemes ?? []), modes_de_fond: I.UIBackgroundModes ?? [], fichiers: z.entries.length, react_native: z.entries.some((e) => /main\.jsbundle$/.test(e.path)), flutter: z.entries.some((e) => /App\.framework\/App$/.test(e.path)), unity: z.entries.some((e) => /global-metadata\.dat$/.test(e.path)),
        },
        next: ['ios view=open', 'ios view=entitlements', 'ios view=privacy', 'secrets'],
      };
    },
  },
];
