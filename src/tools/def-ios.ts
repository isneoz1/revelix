// iOS / macOS applications: IPA, Info.plist, provisioning profile, entitlements, libraries, privacy.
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
import { plural } from '../util/cut.ts';

interface App { z: Archive; root: string; info: any; main: string; provision: any | null; program(path: string): Program | null }
const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };
const PAGE = { offset: t.int('offset', { def: 0, min: 0 }), limit: t.int('count', { def: 200, min: 1, max: 200_000 }) };
function app(x: Target): App {
  return x.slot('ios', () => {
    if (x.data[0] !== 0x50 || x.data[1] !== 0x4b) throw new InputError(`“${x.name}” is not an IPA (${x.ident.desc}). For a lone Mach-O, use inspect, classes and decompile.`);
    const z = zip(x.data), e = z.entries.find((q) => /^(Payload\/[^/]+\.app\/|Contents\/|[^/]+\.app\/Contents\/)Info\.plist$/.test(q.path));
    if (!e) throw new InputError('Application Info.plist not found in this archive.');
    const root = e.path.slice(0, -'Info.plist'.length), info = plain(parsePlist(e.read())), mac = /Contents\/$/.test(root);
    const pr = z.entries.find((q) => q.path === `${root}embedded.mobileprovision` || q.path === `${root}embedded.provisionprofile`);
    let provision: any = null;
    if (pr) { const b = pr.read(), i = b.indexOf('<?xml'), k = b.indexOf('</plist>'); if (i >= 0 && k > i) { try { provision = plain(parsePlist(b.subarray(i, k + 8))); } catch { /* unreadable profile */ } } }
    const cache = new Map<string, Program | null>();
    const program = (path: string) => { if (!cache.has(path)) { let p: Program | null = null; try { const q = z.entries.find((v) => v.path === path); if (q) { const b = q.read(); p = loadProgram(b, isFat(b) ? { arch: fatSlices(b).some((s: any) => s.arch === 'arm64') ? 'arm64' : undefined } : {}); } } catch { /* not a Mach-O */ } cache.set(path, p); } return cache.get(path)!; };
    return { z, root, info, main: `${root}${mac ? 'MacOS/' : ''}${info.CFBundleExecutable ?? ''}`, provision, program };
  });
}
/** Plist → plain objects. */
function plain(v: any): any { if (v instanceof Map) return Object.fromEntries([...v].map(([k, q]) => [String(k), plain(q)])); if (Array.isArray(v)) return v.map(plain); if (v instanceof Uint8Array) return `<${plural(v.length, 'byte')}>`; if (v instanceof Date) return v.toISOString(); if (typeof v === 'bigint') return Number.isSafeInteger(Number(v)) ? Number(v) : v.toString(); if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, q]) => [k, plain(q)])); return v; }
/** Whether a signature is present, without loading the whole binary. */
function signed(b: Buffer): boolean { let o = 0; if (b.length > 48 && b.readUInt32BE(0) === 0xcafebabe) o = b.readUInt32BE(16); if (b.length < o + 32 || ![0xfeedface, 0xfeedfacf].includes(b.readUInt32LE(o))) return false; const n = b.readUInt32LE(o + 16); let q = o + (b.readUInt32LE(o) === 0xfeedfacf ? 32 : 28); for (let i = 0; i < n && q + 8 <= b.length; i++) { if (b.readUInt32LE(q) === 0x1d) return true; const l = b.readUInt32LE(q + 4); if (!l) break; q += l; } return false; }
const entOf = (p: Program | null): any => { const e: any = p?.macho?.codeSign?.entitlements; if (!e) return null; if (typeof e === 'string') { try { return plain(parsePlist(Buffer.from(e))); } catch { return e; } } return plain(e); };

export const iosTools: Tool[] = [
  {
    name: 'ios', group: 'mobile', title: 'iOS / macOS', core: true, desc: 'iOS or macOS application (IPA, zipped .app): identity, entitlements, provisioning profile, privacy, URL schemes, network security, libraries, extensions, opening a binary as a target.',
    input: { target: TARGET, view: t.oneOf(['overview', 'plist', 'entitlements', 'provision', 'privacy', 'urls', 'frameworks', 'extensions', 'files', 'file', 'classes', 'open'] as const, 'view', { def: 'overview' }), name: t.str('file, library or extension'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), p = app(x), f = rx(a.filter), I = p.info, z = p.z, fw = z.entries.filter((e) => /\.framework\/[^/]+$|\.dylib$/.test(e.path) && !/\/(Info\.plist|_CodeSignature)/.test(e.path)).filter((e) => { const m = e.path.match(/(?<![^/])([^/]+)\.framework\/([^/]+)$/); return e.path.endsWith('.dylib') || (m && m[1] === m[2]); });
      const find = () => { if (!a.name) throw new InputError('Give name.'); const e = z.entries.find((q) => q.path === a.name) ?? z.entries.find((q) => q.path === p.root + a.name) ?? z.entries.find((q) => q.path.toLowerCase().endsWith('/' + a.name.toLowerCase())); if (!e) throw new InputError(`File not found: ${a.name}`); return e; };
      switch (a.view) {
        case 'plist': return { data: a.name ? plain(parsePlist(find().read())) : I };
        case 'entitlements': { const e = entOf(p.program(p.main)); return { data: e ?? 'no readable entitlement in the main binary', limits: p.provision ? ['see also view=provision (entitlements of the profile)'] : [] }; }
        case 'provision': return { data: p.provision ? { name: p.provision.Name, team: p.provision.TeamName, identifiers: p.provision.TeamIdentifier, creation: p.provision.CreationDate, expiration: p.provision.ExpirationDate, devices: p.provision.ProvisionedDevices?.length ?? (p.provision.ProvisionsAllDevices ? 'all (enterprise)' : 'App Store'), entitlements: p.provision.Entitlements, certificates: p.provision.DeveloperCertificates?.length } : 'no embedded profile' };
        case 'privacy': { const m = z.entries.find((e) => e.path === `${p.root}PrivacyInfo.xcprivacy`); return { data: { requested: Object.entries(I).filter(([k]) => /UsageDescription$/.test(k)).map(([k, v]) => ({ access: k.replace(/^NS|UsageDescription$/g, ''), reason: v })), privacy_manifest: m ? plain(parsePlist(m.read())) : 'absent', tracking: I.NSUserTrackingUsageDescription ? 'requested' : 'not requested' } }; }
        case 'urls': return { data: { schemes: (I.CFBundleURLTypes ?? []).flatMap((u: any) => (u.CFBundleURLSchemes ?? []).map((s: string) => ({ scheme: s, name: u.CFBundleURLName ?? '' }))), queried_schemes: I.LSApplicationQueriesSchemes ?? [], associated_domains: entOf(p.program(p.main))?.['com.apple.developer.associated-domains'] ?? [], network_security: I.NSAppTransportSecurity ?? 'default settings (HTTPS required)', document_types: (I.CFBundleDocumentTypes ?? []).map((d: any) => d.CFBundleTypeName) } };
        case 'frameworks': { const main = p.program(p.main); return { data: { embedded: fw.map((e) => ({ library: e.path.slice(p.root.length), size: e.size, signed: signed(e.read()) ? 'yes' : 'no' })), linked: main?.macho?.dylibs ?? [], rpaths: main?.macho?.rpaths ?? [] } }; }
        case 'extensions': return { data: z.entries.filter((e) => /\.appex\/Info\.plist$/.test(e.path)).map((e) => { const q = plain(parsePlist(e.read())); return { extension: e.path.slice(p.root.length).replace(/\/Info\.plist$/, ''), identifier: q.CFBundleIdentifier, extension_point: q.NSExtension?.NSExtensionPointIdentifier, class: q.NSExtension?.NSExtensionPrincipalClass ?? '' }; }) };
        case 'files': { const l = z.entries.filter((e) => !e.dir && (!f || f.test(e.path))); return { data: l.slice(a.offset, a.offset + a.limit).map((e) => ({ file: e.path, size: e.size })), limits: l.length > a.offset + a.limit ? [`${plural(l.length, 'file')}`] : [] }; }
        case 'file': { const e = find(), b = e.read(); if (/\.(plist|xcprivacy|strings|stringsdict|nib)$/.test(e.path)) { try { return { data: plain(parsePlist(b)) }; } catch { /* text */ } } return { text: preview(b, e.path) }; }
        case 'classes': { const m = p.program(p.main); if (!m) throw new InputError('Main binary unreadable.'); const sw = swiftTypes(m), l = [...(m.macho?.objc.classes ?? []).map((k) => ({ language: 'Objective-C', class: k.name, parent: k.super, methods: k.methods.length })), ...sw.types.map((k) => ({ language: `Swift ${k.kind}`, class: k.name, parent: k.superclass, methods: k.fields.length }))].filter((k) => !f || f.test(k.class)); return { data: l.slice(a.offset, a.offset + a.limit), limits: l.length > a.limit ? [`${plural(l.length, 'class', 'classes')}`] : [] }; }
        case 'open': { const e = a.name ? find() : z.entries.find((q) => q.path === p.main); if (!e) throw new InputError('Main binary not found.'); const n = c.session.add(`${x.path}!${e.path}`, e.read(), {}, true); return { data: { ...identity(n), container: x.name }, next: ['inspect', 'classes', 'functions', 'decompile'] }; }
      }
      const m = p.program(p.main), k = m?.macho, fl: string[] = (k?.codeSign?.directories ?? []).flatMap((d: any) => d.flags ?? []);
      return {
        data: {
          name: I.CFBundleDisplayName ?? I.CFBundleName, identifier: I.CFBundleIdentifier, version: `${I.CFBundleShortVersionString ?? ''} (${I.CFBundleVersion ?? ''})`, minimum_os: I.MinimumOSVersion ?? I.LSMinimumSystemVersion, sdk: I.DTSDKName, xcode: I.DTXcode, devices: (I.UIDeviceFamily ?? []).map((d: number) => ({ 1: 'iPhone', 2: 'iPad', 3: 'Apple TV', 4: 'Apple Watch', 7: 'Vision' } as any)[d] ?? d),
          binary: p.main.slice(p.root.length), architecture: k?.arch, encrypted: k?.encrypted?.cryptid ? 'yes (FairPlay): the code is not readable' : 'no', signature: k?.codeSign ? `team ${k.codeSign.directories?.[0]?.team ?? '?'}` : 'missing', hardening: { PIE: k?.flags.includes('PIE'), 'stack canary': k?.symbols.some((s) => s.name === '___stack_chk_fail'), ARC: k?.symbols.some((s) => s.name === '_objc_release'), signing_options: fl },
          objc_classes: k?.objc.classes.length, swift: !!k?.swift, embedded_libraries: fw.length, extensions: z.entries.filter((e) => /\.appex\/Info\.plist$/.test(e.path)).length, permissions: Object.keys(I).filter((q) => /UsageDescription$/.test(q)).map((q) => q.replace(/^NS|UsageDescription$/g, '')), url_schemes: (I.CFBundleURLTypes ?? []).flatMap((u: any) => u.CFBundleURLSchemes ?? []), background_modes: I.UIBackgroundModes ?? [], files: z.entries.length, react_native: z.entries.some((e) => /main\.jsbundle$/.test(e.path)), flutter: z.entries.some((e) => /App\.framework\/App$/.test(e.path)), unity: z.entries.some((e) => /global-metadata\.dat$/.test(e.path)),
        },
        next: ['ios view=open', 'ios view=entitlements', 'ios view=privacy', 'secrets'],
      };
    },
  },
];
