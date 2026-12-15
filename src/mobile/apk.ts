// Android packages: manifest, resources, signatures (v1 to v4), code, JNI bindings, frameworks.
import { createHash, createPublicKey, verify as cverify, constants, X509Certificate } from 'node:crypto';
import { zip, type Archive, type Entry } from '../archive/archive.ts';
import { Arsc, parseAxml, xmlText, attr, findAll, type XNode } from './axml.ts';
import { Dex, type DClass, type DMethod } from './dex.ts';
import { dexToClass, makeEnv, VARIANTS, type Env } from './dex2class.ts';
import type { JavaProvider } from '../managed/javaservice.ts';
import { certInfo, cmsVerify } from '../formats/asn1.ts';
import { loadProgram, isNative, type Program } from '../native/program.ts';
import { plural } from '../util/cut.ts';
import { endsAfter } from '../util/scan.ts';

const PERM_DANGER = new Set('READ_CALENDAR WRITE_CALENDAR CAMERA READ_CONTACTS WRITE_CONTACTS GET_ACCOUNTS ACCESS_FINE_LOCATION ACCESS_COARSE_LOCATION ACCESS_BACKGROUND_LOCATION RECORD_AUDIO READ_PHONE_STATE READ_PHONE_NUMBERS CALL_PHONE ANSWER_PHONE_CALLS READ_CALL_LOG WRITE_CALL_LOG ADD_VOICEMAIL USE_SIP PROCESS_OUTGOING_CALLS BODY_SENSORS SEND_SMS RECEIVE_SMS READ_SMS RECEIVE_WAP_PUSH RECEIVE_MMS READ_EXTERNAL_STORAGE WRITE_EXTERNAL_STORAGE READ_MEDIA_IMAGES READ_MEDIA_VIDEO READ_MEDIA_AUDIO POST_NOTIFICATIONS BLUETOOTH_SCAN BLUETOOTH_CONNECT BLUETOOTH_ADVERTISE NEARBY_WIFI_DEVICES ACTIVITY_RECOGNITION UWB_RANGING'.split(' '));
const PERM_SPECIAL = new Set('SYSTEM_ALERT_WINDOW WRITE_SETTINGS REQUEST_INSTALL_PACKAGES MANAGE_EXTERNAL_STORAGE PACKAGE_USAGE_STATS BIND_ACCESSIBILITY_SERVICE BIND_DEVICE_ADMIN BIND_NOTIFICATION_LISTENER_SERVICE QUERY_ALL_PACKAGES SCHEDULE_EXACT_ALARM INSTALL_PACKAGES DELETE_PACKAGES'.split(' '));
/** What /^(?:assemblies\/|.*libassemblies.*\.blob\.so|.*libmonodroid\.so)/ tests, in linear time (on the first line). */
export function xamarinPath(s: string): boolean {
  const l = /.*/.exec(s)![0], i = l.indexOf('libassemblies');
  return s.startsWith('assemblies/') || (i >= 0 && l.includes('.blob.so', i + 13)) || l.includes('libmonodroid.so');
}
const FRAMES: [{ test(s: string): boolean }, string][] = [[/^lib\/[^/]+\/libflutter\.so$/, 'Flutter'], [/^lib\/[^/]+\/libapp\.so$/, 'Flutter (Dart AOT code: libapp.so)'], [/^assets\/index\.android\.bundle$/, 'React Native'], [/^lib\/[^/]+\/libhermes\w*\.so$/, 'Hermes (JavaScript engine)'], [/^lib\/[^/]+\/libunity\.so$/, 'Unity'], [/^lib\/[^/]+\/libil2cpp\.so$/, 'Unity IL2CPP'], [/global-metadata\.dat$/, 'IL2CPP metadata'], [{ test: xamarinPath }, 'Xamarin / .NET MAUI'], [/^assets\/www\/cordova\.js$/, 'Cordova'], [/^assets\/capacitor\.config\.json$/, 'Capacitor'], [/libgodot_android\.so$/, 'Godot'], [/lib(UE4|Unreal)\.so$/, 'Unreal Engine'], [/libcocos2d(js|lua|cpp)?\.so$/, 'Cocos2d'], [/libQt[56]Core/, 'Qt'], [/libNativeScript\.so$/, 'NativeScript'], [/^assets\/app\/tns_modules/, 'NativeScript'], [/libgdx\.so$/, 'libGDX'], [/^(?:kotlin\/|.*\.kotlin_module$)/, 'Kotlin'], [/androidx\.compose/, 'Jetpack Compose'], [/libjsc\.so$/, 'JavaScriptCore'], [{ test: (s: string) => endsAfter(s, 'libmono', '.so') }, 'Mono']];
const PACKERS: [RegExp, string][] = [[/libjiagu/, 'Qihoo 360 Jiagu'], [/libshell[ax]?-?|libtosprotection|libBSGuard/, 'Tencent Legu'], [/libsecexe|libsecmain|libDexHelper/, 'Bangcle / SecNeo'], [/libexec(main)?\.so/, 'Ijiami'], [/libmobisec/, 'Alibaba'], [/libbaiduprotect/, 'Baidu'], [/libnqshield/, 'NQ Shield'], [/libddog|libfdog/, 'NetEase'], [/libAppGuard|libkwslinker/, 'AppGuard / Kony'], [/libapkprotect/, 'APKProtect'], [/libpairipcore\.so/, 'Google Play PairIP'], [/libcovault/, 'AppSealing'], [/libdexprotector|libdpboot/, 'DexProtector'], [/libarxan|libGuard\b/, 'Arxan'], [/libtoolChecker\.so/, 'RootBeer (root detection)']];
const V2ALG: Record<number, { hash: string; kind: string; sign?: string; pss?: number }> = { 0x0101: { hash: 'sha256', kind: 'RSA-PSS SHA-256', sign: 'sha256', pss: 32 }, 0x0102: { hash: 'sha512', kind: 'RSA-PSS SHA-512', sign: 'sha512', pss: 64 }, 0x0103: { hash: 'sha256', kind: 'RSA PKCS#1 SHA-256', sign: 'sha256' }, 0x0104: { hash: 'sha512', kind: 'RSA PKCS#1 SHA-512', sign: 'sha512' }, 0x0201: { hash: 'sha256', kind: 'ECDSA SHA-256', sign: 'sha256' }, 0x0202: { hash: 'sha512', kind: 'ECDSA SHA-512', sign: 'sha512' }, 0x0301: { hash: 'sha256', kind: 'DSA SHA-256', sign: 'sha256' }, 0x0421: { hash: 'verity', kind: 'RSA PKCS#1 SHA-256 (verity)', sign: 'sha256' }, 0x0423: { hash: 'verity', kind: 'ECDSA SHA-256 (verity)', sign: 'sha256' }, 0x0425: { hash: 'verity', kind: 'DSA SHA-256 (verity)', sign: 'sha256' } };

export class Apk {
  readonly zip: Archive; readonly data: Buffer; #man?: XNode; #arsc?: Arsc | null; #dex?: Dex[]; #env?: ReturnType<typeof makeEnv>; #prov?: JavaProvider; readonly bytesMemo = new Map<string, Uint8Array>();
  constructor(data: Buffer) { this.data = data; this.zip = zip(data); }
  entry(p: string): Entry | undefined { return this.zip.entries.find((e) => e.path === p); }
  get arsc(): Arsc | null { if (this.#arsc === undefined) { const e = this.entry('resources.arsc'); try { this.#arsc = e ? new Arsc(e.read()) : null; } catch { this.#arsc = null; } } return this.#arsc; }
  get manifest(): XNode { if (!this.#man) { const e = this.entry('AndroidManifest.xml'); if (!e) throw new Error('AndroidManifest.xml missing'); this.#man = parseAxml(e.read(), (id) => this.arsc?.nameOf(id)); } return this.#man; }
  get manifestXml(): string { return xmlText(this.manifest); }
  get dex(): Dex[] { if (!this.#dex) { this.#dex = []; for (const e of this.zip.entries) { if (!/\.dex$/.test(e.path)) continue; try { this.#dex.push(new Dex(e.read(), e.path)); } catch { /* unreadable dex */ } } this.#dex.sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true })); } return this.#dex; }
  get env() { return (this.#env ??= makeEnv(this.dex)); }
  get provider(): JavaProvider { return (this.#prov ??= dexProvider(this.env, this.bytesMemo)); }
  text(v: string | undefined): string | undefined { if (!v) return v; const m = v.match(/^@(\w+\/\S+)$/); if (!m || !this.arsc) return v; const e = [...this.arsc.entries.values()].find((x) => `${x.type}/${x.name}` === m[1]); return e ? this.arsc.resolve(e.id) ?? v : v; }
  summary(): any {
    const m = this.manifest, app = findAll(m, 'application')[0], sdk = findAll(m, 'uses-sdk')[0], pkg = attr(m, 'package') ?? '';
    const full = (n?: string) => (n?.startsWith('.') ? pkg + n : n && !n.includes('.') ? `${pkg}.${n}` : n);
    const perms = findAll(m, 'uses-permission').concat(findAll(m, 'uses-permission-sdk-23')).map((x) => attr(x, 'name') ?? '');
    const comp = (tag: string) => findAll(m, tag).map((x) => { const f = findAll(x, 'intent-filter'); const ex = attr(x, 'exported'); return { name: full(attr(x, tag === 'activity-alias' ? 'name' : 'name')), exported: ex !== undefined ? ex === 'true' : f.length > 0, permission: attr(x, 'permission') ?? attr(x, 'readPermission'), actions: f.flatMap((q) => findAll(q, 'action').map((z) => attr(z, 'name') ?? '')), links: f.flatMap((q) => findAll(q, 'data').filter((z) => attr(z, 'scheme')).map((z) => `${attr(z, 'scheme')}://${attr(z, 'host') ?? ''}${attr(z, 'path') ?? attr(z, 'pathPrefix') ?? attr(z, 'pathPattern') ?? ''}`)), authorities: attr(x, 'authorities') }; });
    const main = findAll(m, 'activity').concat(findAll(m, 'activity-alias')).filter((x) => attr(x, 'enabled') !== 'false').find((x) => findAll(x, 'action').some((a) => attr(a, 'name') === 'android.intent.action.MAIN') && findAll(x, 'category').some((a) => /LAUNCHER/.test(attr(a, 'name') ?? '')));
    return { package: pkg, label: this.text(attr(app, 'label')), version: `${attr(m, 'versionName')} (${attr(m, 'versionCode')})`, sdk: { min: attr(sdk, 'minSdkVersion'), target: attr(sdk, 'targetSdkVersion'), compile_sdk: attr(m, 'compileSdkVersion') }, main_activity: full(attr(main, 'name')), application: full(attr(app, 'name')), flags: { debuggable: attr(app, 'debuggable') === 'true', allowBackup: attr(app, 'allowBackup') !== 'false', cleartext_traffic: attr(app, 'usesCleartextTraffic'), networkSecurityConfig: attr(app, 'networkSecurityConfig'), testOnly: attr(app, 'testOnly') === 'true', extractNativeLibs: attr(app, 'extractNativeLibs') }, permissions: perms.map((p) => ({ name: p.replace('android.permission.', ''), level: PERM_DANGER.has(p.replace('android.permission.', '')) ? 'dangerous' : PERM_SPECIAL.has(p.replace('android.permission.', '')) ? 'special' : '—' })), components: { activities: comp('activity').concat(comp('activity-alias')), services: comp('service'), receivers: comp('receiver'), providers: comp('provider') }, dex: this.dex.map((d) => ({ name: d.name, version: d.version, classes: d.nClasses, methods: d.nMethods })), native: this.abis(), frameworks: this.frameworks() };
  }
  abis(): Record<string, string[]> { const r: Record<string, string[]> = {}; for (const e of this.zip.entries) { const m = e.path.match(/^lib\/([^/]+)\/(.+\.so)$/); if (m) (r[m[1]] ??= []).push(m[2]); } return r; }
  frameworks(): string[] { const s = new Set<string>(); for (const e of this.zip.entries) { for (const [re, n] of FRAMES) if (re.test(e.path)) s.add(n); for (const [re, n] of PACKERS) if (re.test(e.path)) s.add(`protection: ${n}`); } return [...s]; }

  /** Cryptographic verification of the signatures. */
  signatures(): any {
    const out: any = { v1: this.#v1(), blocks: [] as any[] };
    const b = this.data;
    let eo = -1;
    for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) if (b.readUInt32LE(i) === 0x06054b50) { eo = i; break; }
    if (eo < 0) return out;
    const cd = b.readUInt32LE(eo + 16);
    if (cd < 32 || b.toString('latin1', cd - 16, cd) !== 'APK Sig Block 42') { out.blocks = 'no v2/v3 signing block'; return out; }
    const size = Number(b.readBigUInt64LE(cd - 24)), start = cd - size - 8;
    if (start < 0) { out.blocks = 'invalid signing block'; return out; }
    const NAMES: Record<number, string> = { 0x7109871a: 'v2', 0xf05368c0: 'v3', 0x1b93ad61: 'v3.1', 0x42726577: 'padding', 0x6dff800d: 'SourceStamp', 0x2146444e: 'Google Play (frosting)', 0x504b4453: 'dependencies (encrypted)', 0x71777777: 'channel (Meituan/Walle)' };
    let p = start + 8;
    const digCache = new Map<string, string>();
    while (p < cd - 24) {
      const len = Number(b.readBigUInt64LE(p)), id = b.readUInt32LE(p + 8), v = b.subarray(p + 12, p + 8 + len), nm = NAMES[id] ?? '0x' + id.toString(16);
      p += 8 + len;
      const r: any = { schema: nm, size: v.length };
      if (nm === 'v2' || nm.startsWith('v3')) { try { r.signers = this.#signers(v, nm.startsWith('v3'), start, cd, eo, digCache); } catch (e: any) { r.error = e.message; } }
      out.blocks.push(r);
    }
    return out;
  }
  #signers(v: Buffer, v3: boolean, start: number, cd: number, eo: number, cache: Map<string, string>): any[] {
    const seq = (b: Buffer): Buffer[] => { const o: Buffer[] = []; let p = 0; while (p + 4 <= b.length) { const n = b.readUInt32LE(p); if (p + 4 + n > b.length) throw new Error('truncated block'); o.push(b.subarray(p + 4, p + 4 + n)); p += 4 + n; } return o; };
    const rd = (b: Buffer, p: number): [Buffer, number] => { const n = b.readUInt32LE(p); return [b.subarray(p + 4, p + 4 + n), p + 4 + n]; };
    return seq(seq(v)[0]).map((s) => {
      let p = 0, signed: Buffer, sigs: Buffer, pk: Buffer, range = '';
      [signed, p] = rd(s, p);
      if (v3) { range = `Android SDK ${s.readUInt32LE(p)} to ${s.readUInt32LE(p + 4) === 0x7fffffff ? '∞' : s.readUInt32LE(p + 4)}`; p += 8; }
      [sigs, p] = rd(s, p); [pk, p] = rd(s, p);
      let q = 0, digests: Buffer, certs: Buffer;
      [digests, q] = rd(signed, 0); [certs, q] = rd(signed, q);
      const key = createPublicKey({ key: pk, format: 'der', type: 'spki' }), chain = seq(certs);
      const checks = seq(sigs).map((x) => { const alg = x.readUInt32LE(0), a = V2ALG[alg], [sig] = rd(x, 4); let ok = false; try { ok = !!a && cverify(a.sign!, signed, a.pss ? { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: a.pss } : key, sig); } catch { ok = false; } return { algorithm: a?.kind ?? '0x' + alg.toString(16), signature: ok ? 'valid' : 'INVALID' }; });
      const digs = seq(digests).map((x) => {
        const alg = x.readUInt32LE(0), a = V2ALG[alg], [d] = rd(x, 4);
        if (!a) return { algorithm: '0x' + alg.toString(16), content: 'unknown algorithm: not verified' };
        const want = cache.get(a.hash) ?? (a.hash === 'verity' ? this.#verity(start, cd, eo) : this.#content(a.hash, start, cd, eo));
        cache.set(a.hash, want);
        if (!want) return { algorithm: 'verity (SHA-256 tree)', content: 'not verifiable: signing block not aligned on 4 KiB' };
        return { algorithm: a.hash === 'verity' ? 'verity (SHA-256 tree)' : a.hash, content: want === d.toString('hex') ? 'intact' : 'MODIFIED' };
      });
      const ci = certInfo(chain[0]);
      const same = createPublicKey({ key: new X509Certificate(chain[0]).publicKey.export({ type: 'spki', format: 'der' }), format: 'der', type: 'spki' }).equals(key);
      return { range: range || undefined, certificate: { subject: ci.subject, sha256: ci.sha256, sha1: ci.sha1, key: `${ci.keyType} ${ci.keyBits ?? ''}`, not_before: ci.notBefore, not_after: ci.notAfter }, certificate_key: same ? 'matching' : 'DIFFERENT', checks: checks, content: digs };
    });
  }
  #content(hash: string, start: number, cd: number, eo: number): string {
    const b = this.data, eocd = Buffer.from(b.subarray(eo));
    eocd.writeUInt32LE(start, 16);
    const parts: Buffer[] = [], MB = 1 << 20;
    for (const sec of [b.subarray(0, start), b.subarray(cd, eo), eocd]) for (let i = 0; i < sec.length; i += MB) { const c = sec.subarray(i, i + MB), h = Buffer.alloc(5); h[0] = 0xa5; h.writeUInt32LE(c.length, 1); parts.push(createHash(hash).update(h).update(c).digest()); }
    const h = Buffer.alloc(5); h[0] = 0x5a; h.writeUInt32LE(parts.length, 1);
    return createHash(hash).update(h).update(Buffer.concat(parts)).digest('hex');
  }
  /**
   * “verity” digest (like apksig): root of the SHA-256 Merkle tree (4 KiB blocks padded with zeros, salt of
   *  8 zero bytes) of the APK without its signing block, the end of the central directory pointing to the start of the block;
   *  followed by the length of this data (64-bit little-endian). Empty if the block is not aligned on 4 KiB.
   */
  #verity(start: number, cd: number, eo: number): string {
    const b = this.data, B = 4096, salt = Buffer.alloc(8);
    if (start % B) return '';
    const eocd = Buffer.from(b.subarray(eo));
    eocd.writeUInt32LE(start, 16);
    const src = Buffer.concat([b.subarray(0, start), b.subarray(cd, eo), eocd]);
    const level = (d: Buffer): Buffer => {
      const n = Math.ceil(d.length / B), out = Buffer.alloc(Math.ceil((n * 32) / B) * B), blk = Buffer.alloc(B);
      for (let i = 0; i < n; i++) { blk.fill(0); d.copy(blk, 0, i * B, Math.min(d.length, (i + 1) * B)); createHash('sha256').update(salt).update(blk).digest().copy(out, i * 32); }
      return out;
    };
    let top = level(src);
    while (top.length > B) top = level(top);
    const len = Buffer.alloc(8);
    len.writeBigUInt64LE(BigInt(src.length));
    return Buffer.concat([createHash('sha256').update(salt).update(top).digest(), len]).toString('hex');
  }
  #v1(): any { return jarSignature(this.zip); }
  /** Native methods and their exported implementations. */
  jni(): any {
    const natives: { cls: string; m: DMethod }[] = [];
    for (const c of this.env.all.values()) for (const m of c.methods) if (m.flags & 0x100) natives.push({ cls: c.name, m });
    const esc = jniEsc;
    const exps = new Map<string, string[]>(), libs: any[] = [];
    const abi = Object.keys(this.abis()).sort((a, b) => ['arm64-v8a', 'x86_64', 'armeabi-v7a', 'x86'].indexOf(a) - ['arm64-v8a', 'x86_64', 'armeabi-v7a', 'x86'].indexOf(b))[0];
    for (const so of abi ? this.abis()[abi] : []) {
      const e = this.entry(`lib/${abi}/${so}`)!;
      try { const d = e.read(); if (!isNative(d)) continue; const p: Program = loadProgram(d, {}); let n = 0, onLoad = false; for (const x of p.exports) { if (x.name?.startsWith('Java_')) { n++; exps.set(x.name, [...(exps.get(x.name) ?? []), `${so}+${p.fmt(x.addr)}`]); } if (x.name === 'JNI_OnLoad') onLoad = true; } libs.push({ library: so, exported_methods: n, JNI_OnLoad: onLoad, needs: p.elf?.needed }); } catch { libs.push({ library: so, error: 'unreadable' }); }
    }
    const rows = natives.map(({ cls, m }) => {
      const base = `Java_${esc(cls.slice(1, -1))}_${esc(m.name)}`, long = `${base}__${esc(m.params.join(''))}`, at = exps.get(long), at2 = at ?? exps.get(base);
      const sym = at ? long : base, self = m.flags & 0x8 ? 'jclass clazz' : 'jobject thiz';
      return { class: cls.slice(1, -1).replace(/\//g, '.'), method: `${m.name}${m.desc}`, implementation: at2?.join(', ') ?? '', prototype: `${jniType(m.ret)} ${sym}(${['JNIEnv *env', self, ...m.params.map((t, i) => `${jniType(t)} p${i}`)].join(', ')})` };
    });
    return { abi, libraries: libs, methods: rows, without_export: rows.filter((r) => !r.implementation).length, advice: rows.some((r) => r.implementation) ? 'A library opened from this APK (unpack action=open) receives these prototypes by itself; otherwise annotate {at: <symbol>, prototype: <prototype>}.' : undefined };
  }
  /** Exact C prototype of each native method, by JNI symbol name (short form if it is unambiguous, and long form). */
  nativePrototypes(): Map<string, string> {
    const out = new Map<string, string>(), shortCount = new Map<string, number>(), all: { base: string; long: string; m: DMethod }[] = [];
    for (const c of this.env.all.values()) for (const m of c.methods) if (m.flags & 0x100) { const base = `Java_${jniEsc(c.name.slice(1, -1))}_${jniEsc(m.name)}`; all.push({ base, long: `${base}__${jniEsc(m.params.join(''))}`, m }); shortCount.set(base, (shortCount.get(base) ?? 0) + 1); }
    for (const { base, long, m } of all) {
      const proto = (sym: string) => `${jniType(m.ret)} ${sym}(${['JNIEnv *env', m.flags & 0x8 ? 'jclass clazz' : 'jobject thiz', ...m.params.map((t, i) => `${jniType(t)} p${i}`)].join(', ')})`;
      out.set(long, proto(long));
      if (shortCount.get(base) === 1) out.set(base, proto(base)); // overload: only the long form designates the right method
    }
    return out;
  }
}
/** Escaping of Java names in JNI symbols (JNI specification, “Resolving Native Method Names”). */
export const jniEsc = (s: string) => [...s].map((ch) => (/[A-Za-z0-9]/.test(ch) ? ch : ch === '/' || ch === '.' ? '_' : ch === '_' ? '_1' : ch === ';' ? '_2' : ch === '[' ? '_3' : '_0' + ch.charCodeAt(0).toString(16).padStart(4, '0'))).join('');
/** JNI C type for a Java descriptor (jni.h). */
export function jniType(d: string): string {
  const prim: Record<string, string> = { Z: 'jboolean', B: 'jbyte', C: 'jchar', S: 'jshort', I: 'jint', J: 'jlong', F: 'jfloat', D: 'jdouble', V: 'void' };
  if (prim[d]) return prim[d];
  if (d.startsWith('[')) return d.length === 2 && prim[d[1]] && d[1] !== 'V' ? `${prim[d[1]]}Array` : 'jobjectArray';
  if (d === 'Ljava/lang/String;') return 'jstring';
  if (d === 'Ljava/lang/Class;') return 'jclass';
  if (d === 'Ljava/lang/Throwable;') return 'jthrowable';
  return 'jobject';
}
/**
 * JAR signature (v1), verified like jarsigner: digest of each file against the manifest; whole manifest against
 *  the .SF, or otherwise section by section (manifest completed after signing); PKCS#7 signature of the .SF.
 */
export function jarSignature(z: Archive): any {
  const mf = z.entries.find((e) => e.path === 'META-INF/MANIFEST.MF');
  const blocks = z.entries.filter((e) => /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(e.path));
  if (!mf || !blocks.length) return 'missing';
  const attrs = (s: string): Record<string, string> => Object.fromEntries(s.replace(/\r\n|\r/g, '\n').replace(/\n /g, '').split('\n').filter((l) => l.includes(': ')).map((l) => { const i = l.indexOf(': '); return [l.slice(0, i), l.slice(i + 2)]; }));
  // Raw sections (exact bytes, final empty line included): the per-entry digests of the .SF cover them
  const sections = (b: Buffer) => { const t = b.toString('latin1'), out: { raw: Buffer; a: Record<string, string> }[] = []; let start = 0; for (const m of t.matchAll(/(?:\r\n|\r(?!\n)|\n)(?:\r\n|\r(?!\n)|\n)+/g)) { const end = m.index! + m[0].length; out.push({ raw: b.subarray(start, end), a: attrs(b.subarray(start, end).toString('utf8')) }); start = end; } if (start < b.length) out.push({ raw: b.subarray(start), a: attrs(b.subarray(start).toString('utf8')) }); return out; };
  const digest = (k: string, suffix: RegExp, d: Uint8Array) => { try { return createHash(k.replace(suffix, '').replace('-', '').toLowerCase()).update(d).digest('base64'); } catch { return ''; } };
  const raw = mf.read(), secs = sections(raw), bad: string[] = [], missing: string[] = [], listed = new Set<string>();
  let ok = 0;
  const byName = new Map(z.entries.map((e) => [e.path, e])), secByName = new Map(secs.filter((s) => s.a.Name).map((s) => [s.a.Name, s.raw]));
  for (const { a: s } of secs) { if (!s.Name) continue; listed.add(s.Name); const e = byName.get(s.Name); if (!e) { missing.push(s.Name); continue; } const k = Object.keys(s).find((q) => /^(SHA-?(256|512|384|1)|MD5)-Digest$/i.test(q)); if (!k) continue; let body: Buffer; try { body = e.read(); } catch { bad.push(s.Name); continue; } /* damaged entry (wrong CRC): modified */ if (digest(k, /-Digest$/i, body) === s[k]) ok++; else bad.push(s.Name); }
  const extra = z.entries.filter((e) => !e.dir && !e.path.startsWith('META-INF/') && !listed.has(e.path)).map((e) => e.path);
  const signatures = blocks.map((b) => {
    const sf = z.entries.find((e) => e.path === b.path.replace(/\.[^.]+$/, '.SF'));
    if (!sf) return { file: b.path, error: '.SF file missing' };
    const sfb = sf.read(), sfs = sections(sfb), head = sfs[0]?.a ?? {}, k = Object.keys(head).find((q) => /-Digest-Manifest$/i.test(q));
    const whole = k ? digest(k, /-Digest-Manifest$/i, raw) === head[k] : undefined;
    let manifest = whole === undefined ? 'not stated' : whole ? 'matching' : 'DIFFERENT', uncovered: string[] = [];
    if (!whole) {
      // Like jarsigner: main header, then each signed section one by one
      const km = Object.keys(head).find((q) => /-Digest-Manifest-Main-Attributes$/i.test(q)), mainOk = !km || digest(km, /-Digest-Manifest-Main-Attributes$/i, secs[0]?.raw ?? Buffer.alloc(0)) === head[km];
      const signed = sfs.slice(1).filter((s) => s.a.Name), each = signed.map((s) => { const kk = Object.keys(s.a).find((q) => /-Digest$/i.test(q)), r = secByName.get(s.a.Name); return !!(kk && r && digest(kk, /-Digest$/i, r) === s.a[kk]); });
      if (mainOk && signed.length && each.every(Boolean)) { manifest = 'matching section by section (manifest completed after signing)'; const cov = new Set(signed.map((s) => s.a.Name)); uncovered = [...listed].filter((n) => !cov.has(n)); }
      else if (signed.length) manifest = `DIFFERENT (${each.filter((x) => !x).length} of ${plural(signed.length, 'signed section')} modified${mainOk ? '' : ', main header modified'})`;
    }
    const v = cmsVerify(b.read(), sfb);
    return { file: b.path, manifest, ...(uncovered.length ? { unsigned: uncovered.slice(0, 50), unsigned_count: uncovered.length } : {}), signature: v.map((x) => x.why), certificate: v[0]?.signer ? (() => { const c = certInfo(v[0].signer!.raw); return { subject: c.subject, sha256: c.sha256, not_before: c.notBefore, not_after: c.notAfter }; })() : undefined };
  });
  const capped = bad.length > 50 || missing.length > 50 || extra.length > 50;
  return { signatures, intact_files: ok, modified_files: bad.slice(0, 50), missing_files: missing.slice(0, 50), not_in_manifest: extra.slice(0, 50), ...(capped ? { limits: `lists limited to 50 names: ${bad.length} modified, ${missing.length} missing, ${extra.length} outside the manifest` } : {}) };
}
export function dexProvider(env: Env & { all: Map<string, DClass> }, memo: Map<string, Uint8Array>): JavaProvider {
  return {
    variants: VARIANTS.length,
    inners: (nm) => env.innersOf(`L${nm};`).map((k) => k.name.slice(1, -1)),
    bytes: (nm, v) => {
      const c = env.find(`L${nm};`);
      if (!c) return null;
      if (v) { const m = new Map<DMethod, number>(); for (const q of c.methods) { const z = v.get(`${nm}.${q.name}${q.desc}`); if (z) m.set(q, z); } if (m.size) return dexToClass(c, env, m).bytes; }
      let b = memo.get(nm);
      if (!b) { b = dexToClass(c, env).bytes as Uint8Array; if (memo.size > 20000) memo.clear(); memo.set(nm, b); }
      return b;
    },
  };
}
