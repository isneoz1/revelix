// Paquets Android : manifeste, ressources, signatures (v1 à v4), code, liaisons JNI, cadriciels.
import { createHash, createPublicKey, verify as cverify, constants, X509Certificate } from 'node:crypto';
import { zip, type Archive, type Entry } from '../archive/archive.ts';
import { Arsc, parseAxml, xmlText, attr, findAll, type XNode } from './axml.ts';
import { Dex, type DClass, type DMethod } from './dex.ts';
import { dexToClass, makeEnv, VARIANTS, type Env } from './dex2class.ts';
import type { JavaProvider } from '../managed/javaservice.ts';
import { certInfo, cmsVerify } from '../formats/asn1.ts';
import { loadProgram, isNative, type Program } from '../native/program.ts';

const PERM_DANGER = new Set('READ_CALENDAR WRITE_CALENDAR CAMERA READ_CONTACTS WRITE_CONTACTS GET_ACCOUNTS ACCESS_FINE_LOCATION ACCESS_COARSE_LOCATION ACCESS_BACKGROUND_LOCATION RECORD_AUDIO READ_PHONE_STATE READ_PHONE_NUMBERS CALL_PHONE ANSWER_PHONE_CALLS READ_CALL_LOG WRITE_CALL_LOG ADD_VOICEMAIL USE_SIP PROCESS_OUTGOING_CALLS BODY_SENSORS SEND_SMS RECEIVE_SMS READ_SMS RECEIVE_WAP_PUSH RECEIVE_MMS READ_EXTERNAL_STORAGE WRITE_EXTERNAL_STORAGE READ_MEDIA_IMAGES READ_MEDIA_VIDEO READ_MEDIA_AUDIO POST_NOTIFICATIONS BLUETOOTH_SCAN BLUETOOTH_CONNECT BLUETOOTH_ADVERTISE NEARBY_WIFI_DEVICES ACTIVITY_RECOGNITION UWB_RANGING'.split(' '));
const PERM_SPECIAL = new Set('SYSTEM_ALERT_WINDOW WRITE_SETTINGS REQUEST_INSTALL_PACKAGES MANAGE_EXTERNAL_STORAGE PACKAGE_USAGE_STATS BIND_ACCESSIBILITY_SERVICE BIND_DEVICE_ADMIN BIND_NOTIFICATION_LISTENER_SERVICE QUERY_ALL_PACKAGES SCHEDULE_EXACT_ALARM INSTALL_PACKAGES DELETE_PACKAGES'.split(' '));
const FRAMES: [RegExp, string][] = [[/^lib\/[^/]+\/libflutter\.so$/, 'Flutter'], [/^lib\/[^/]+\/libapp\.so$/, 'Flutter (code Dart AOT : libapp.so)'], [/^assets\/index\.android\.bundle$/, 'React Native'], [/^lib\/[^/]+\/libhermes\w*\.so$/, 'Hermes (moteur JavaScript)'], [/^lib\/[^/]+\/libunity\.so$/, 'Unity'], [/^lib\/[^/]+\/libil2cpp\.so$/, 'Unity IL2CPP'], [/global-metadata\.dat$/, 'métadonnées IL2CPP'], [/^assemblies\/|libassemblies.*\.blob\.so|libmonodroid\.so/, 'Xamarin / .NET MAUI'], [/^assets\/www\/cordova\.js$/, 'Cordova'], [/^assets\/capacitor\.config\.json$/, 'Capacitor'], [/libgodot_android\.so$/, 'Godot'], [/lib(UE4|Unreal)\.so$/, 'Unreal Engine'], [/libcocos2d(js|lua|cpp)?\.so$/, 'Cocos2d'], [/libQt[56]Core/, 'Qt'], [/libNativeScript\.so$/, 'NativeScript'], [/^assets\/app\/tns_modules/, 'NativeScript'], [/libgdx\.so$/, 'libGDX'], [/^kotlin\/|\.kotlin_module$/, 'Kotlin'], [/androidx\.compose/, 'Jetpack Compose'], [/libjsc\.so$/, 'JavaScriptCore'], [/libmono.*\.so$/, 'Mono']];
const PACKERS: [RegExp, string][] = [[/libjiagu/, 'Qihoo 360 Jiagu'], [/libshell[ax]?-?|libtosprotection|libBSGuard/, 'Tencent Legu'], [/libsecexe|libsecmain|libDexHelper/, 'Bangcle / SecNeo'], [/libexec(main)?\.so/, 'Ijiami'], [/libmobisec/, 'Alibaba'], [/libbaiduprotect/, 'Baidu'], [/libnqshield/, 'NQ Shield'], [/libddog|libfdog/, 'NetEase'], [/libAppGuard|libkwslinker/, 'AppGuard / Kony'], [/libapkprotect/, 'APKProtect'], [/libpairipcore\.so/, 'Google Play PairIP'], [/libcovault/, 'AppSealing'], [/libdexprotector|libdpboot/, 'DexProtector'], [/libarxan|libGuard\b/, 'Arxan'], [/libtoolChecker\.so/, 'RootBeer (détection de root)']];
const V2ALG: Record<number, { hash: string; kind: string; sign?: string; pss?: number }> = { 0x0101: { hash: 'sha256', kind: 'RSA-PSS SHA-256', sign: 'sha256', pss: 32 }, 0x0102: { hash: 'sha512', kind: 'RSA-PSS SHA-512', sign: 'sha512', pss: 64 }, 0x0103: { hash: 'sha256', kind: 'RSA PKCS#1 SHA-256', sign: 'sha256' }, 0x0104: { hash: 'sha512', kind: 'RSA PKCS#1 SHA-512', sign: 'sha512' }, 0x0201: { hash: 'sha256', kind: 'ECDSA SHA-256', sign: 'sha256' }, 0x0202: { hash: 'sha512', kind: 'ECDSA SHA-512', sign: 'sha512' }, 0x0301: { hash: 'sha256', kind: 'DSA SHA-256', sign: 'sha256' }, 0x0421: { hash: 'verity', kind: 'RSA PKCS#1 SHA-256 (verity)', sign: 'sha256' }, 0x0423: { hash: 'verity', kind: 'ECDSA SHA-256 (verity)', sign: 'sha256' }, 0x0425: { hash: 'verity', kind: 'DSA SHA-256 (verity)', sign: 'sha256' } };

export class Apk {
  readonly zip: Archive; readonly data: Buffer; #man?: XNode; #arsc?: Arsc | null; #dex?: Dex[]; #env?: ReturnType<typeof makeEnv>; #prov?: JavaProvider; readonly bytesMemo = new Map<string, Uint8Array>();
  constructor(data: Buffer) { this.data = data; this.zip = zip(data); }
  entry(p: string): Entry | undefined { return this.zip.entries.find((e) => e.path === p); }
  get arsc(): Arsc | null { if (this.#arsc === undefined) { const e = this.entry('resources.arsc'); try { this.#arsc = e ? new Arsc(e.read()) : null; } catch { this.#arsc = null; } } return this.#arsc; }
  get manifest(): XNode { if (!this.#man) { const e = this.entry('AndroidManifest.xml'); if (!e) throw new Error('AndroidManifest.xml absent'); this.#man = parseAxml(e.read(), (id) => this.arsc?.nameOf(id)); } return this.#man; }
  get manifestXml(): string { return xmlText(this.manifest); }
  get dex(): Dex[] { if (!this.#dex) { this.#dex = []; for (const e of this.zip.entries) { if (!/\.dex$/.test(e.path)) continue; try { this.#dex.push(new Dex(e.read(), e.path)); } catch { /* dex illisible */ } } this.#dex.sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true })); } return this.#dex; }
  get env() { return (this.#env ??= makeEnv(this.dex)); }
  get provider(): JavaProvider { return (this.#prov ??= dexProvider(this.env, this.bytesMemo)); }
  text(v: string | undefined): string | undefined { if (!v) return v; const m = v.match(/^@(\w+\/\S+)$/); if (!m || !this.arsc) return v; const e = [...this.arsc.entries.values()].find((x) => `${x.type}/${x.name}` === m[1]); return e ? this.arsc.resolve(e.id) ?? v : v; }
  summary(): any {
    const m = this.manifest, app = findAll(m, 'application')[0], sdk = findAll(m, 'uses-sdk')[0], pkg = attr(m, 'package') ?? '';
    const full = (n?: string) => (n?.startsWith('.') ? pkg + n : n && !n.includes('.') ? `${pkg}.${n}` : n);
    const perms = findAll(m, 'uses-permission').concat(findAll(m, 'uses-permission-sdk-23')).map((x) => attr(x, 'name') ?? '');
    const comp = (tag: string) => findAll(m, tag).map((x) => { const f = findAll(x, 'intent-filter'); const ex = attr(x, 'exported'); return { nom: full(attr(x, tag === 'activity-alias' ? 'name' : 'name')), exporte: ex !== undefined ? ex === 'true' : f.length > 0, permission: attr(x, 'permission') ?? attr(x, 'readPermission'), actions: f.flatMap((q) => findAll(q, 'action').map((z) => attr(z, 'name') ?? '')), liens: f.flatMap((q) => findAll(q, 'data').filter((z) => attr(z, 'scheme')).map((z) => `${attr(z, 'scheme')}://${attr(z, 'host') ?? ''}${attr(z, 'path') ?? attr(z, 'pathPrefix') ?? attr(z, 'pathPattern') ?? ''}`)), autorites: attr(x, 'authorities') }; });
    const main = findAll(m, 'activity').concat(findAll(m, 'activity-alias')).filter((x) => attr(x, 'enabled') !== 'false').find((x) => findAll(x, 'action').some((a) => attr(a, 'name') === 'android.intent.action.MAIN') && findAll(x, 'category').some((a) => /LAUNCHER/.test(attr(a, 'name') ?? '')));
    return { paquet: pkg, libelle: this.text(attr(app, 'label')), version: `${attr(m, 'versionName')} (${attr(m, 'versionCode')})`, sdk: { min: attr(sdk, 'minSdkVersion'), cible: attr(sdk, 'targetSdkVersion'), compilation: attr(m, 'compileSdkVersion') }, activite_principale: full(attr(main, 'name')), application: full(attr(app, 'name')), drapeaux: { debuggable: attr(app, 'debuggable') === 'true', allowBackup: attr(app, 'allowBackup') !== 'false', trafic_en_clair: attr(app, 'usesCleartextTraffic'), networkSecurityConfig: attr(app, 'networkSecurityConfig'), testOnly: attr(app, 'testOnly') === 'true', extractNativeLibs: attr(app, 'extractNativeLibs') }, permissions: perms.map((p) => ({ nom: p.replace('android.permission.', ''), niveau: PERM_DANGER.has(p.replace('android.permission.', '')) ? 'dangereuse' : PERM_SPECIAL.has(p.replace('android.permission.', '')) ? 'spéciale' : '—' })), composants: { activites: comp('activity').concat(comp('activity-alias')), services: comp('service'), recepteurs: comp('receiver'), fournisseurs: comp('provider') }, dex: this.dex.map((d) => ({ nom: d.name, version: d.version, classes: d.nClasses, methodes: d.nMethods })), natif: this.abis(), cadriciels: this.frameworks() };
  }
  abis(): Record<string, string[]> { const r: Record<string, string[]> = {}; for (const e of this.zip.entries) { const m = e.path.match(/^lib\/([^/]+)\/(.+\.so)$/); if (m) (r[m[1]] ??= []).push(m[2]); } return r; }
  frameworks(): string[] { const s = new Set<string>(); for (const e of this.zip.entries) { for (const [re, n] of FRAMES) if (re.test(e.path)) s.add(n); for (const [re, n] of PACKERS) if (re.test(e.path)) s.add(`protection : ${n}`); } return [...s]; }

  /** Vérification cryptographique des signatures. */
  signatures(): any {
    const out: any = { v1: this.#v1(), blocs: [] as any[] };
    const b = this.data;
    let eo = -1;
    for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) if (b.readUInt32LE(i) === 0x06054b50) { eo = i; break; }
    if (eo < 0) return out;
    const cd = b.readUInt32LE(eo + 16);
    if (cd < 32 || b.toString('latin1', cd - 16, cd) !== 'APK Sig Block 42') { out.blocs = 'aucun bloc de signature v2/v3'; return out; }
    const size = Number(b.readBigUInt64LE(cd - 24)), start = cd - size - 8;
    if (start < 0) { out.blocs = 'bloc de signature invalide'; return out; }
    const NAMES: Record<number, string> = { 0x7109871a: 'v2', 0xf05368c0: 'v3', 0x1b93ad61: 'v3.1', 0x42726577: 'remplissage', 0x6dff800d: 'SourceStamp', 0x2146444e: 'Google Play (frosting)', 0x504b4453: 'dépendances (chiffrées)', 0x71777777: 'canal (Meituan/Walle)' };
    let p = start + 8;
    const digCache = new Map<string, string>();
    while (p < cd - 24) {
      const len = Number(b.readBigUInt64LE(p)), id = b.readUInt32LE(p + 8), v = b.subarray(p + 12, p + 8 + len), nm = NAMES[id] ?? '0x' + id.toString(16);
      p += 8 + len;
      const r: any = { schema: nm, taille: v.length };
      if (nm === 'v2' || nm.startsWith('v3')) { try { r.signataires = this.#signers(v, nm.startsWith('v3'), start, cd, eo, digCache); } catch (e: any) { r.erreur = e.message; } }
      out.blocs.push(r);
    }
    return out;
  }
  #signers(v: Buffer, v3: boolean, start: number, cd: number, eo: number, cache: Map<string, string>): any[] {
    const seq = (b: Buffer): Buffer[] => { const o: Buffer[] = []; let p = 0; while (p + 4 <= b.length) { const n = b.readUInt32LE(p); if (p + 4 + n > b.length) throw new Error('bloc tronqué'); o.push(b.subarray(p + 4, p + 4 + n)); p += 4 + n; } return o; };
    const rd = (b: Buffer, p: number): [Buffer, number] => { const n = b.readUInt32LE(p); return [b.subarray(p + 4, p + 4 + n), p + 4 + n]; };
    return seq(seq(v)[0]).map((s) => {
      let p = 0, signed: Buffer, sigs: Buffer, pk: Buffer, range = '';
      [signed, p] = rd(s, p);
      if (v3) { range = `Android SDK ${s.readUInt32LE(p)} à ${s.readUInt32LE(p + 4) === 0x7fffffff ? '∞' : s.readUInt32LE(p + 4)}`; p += 8; }
      [sigs, p] = rd(s, p); [pk, p] = rd(s, p);
      let q = 0, digests: Buffer, certs: Buffer;
      [digests, q] = rd(signed, 0); [certs, q] = rd(signed, q);
      const key = createPublicKey({ key: pk, format: 'der', type: 'spki' }), chain = seq(certs);
      const checks = seq(sigs).map((x) => { const alg = x.readUInt32LE(0), a = V2ALG[alg], [sig] = rd(x, 4); let ok = false; try { ok = !!a && cverify(a.sign!, signed, a.pss ? { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: a.pss } : key, sig); } catch { ok = false; } return { algorithme: a?.kind ?? '0x' + alg.toString(16), signature: ok ? 'valide' : 'INVALIDE' }; });
      const digs = seq(digests).map((x) => { const alg = x.readUInt32LE(0), a = V2ALG[alg], [d] = rd(x, 4); if (!a || a.hash === 'verity') return { algorithme: a?.kind ?? alg, contenu: 'non vérifié (verity)' }; const want = cache.get(a.hash) ?? this.#content(a.hash, start, cd, eo); cache.set(a.hash, want); return { algorithme: a.hash, contenu: want === d.toString('hex') ? 'intact' : 'MODIFIÉ' }; });
      const ci = certInfo(chain[0]);
      const same = createPublicKey({ key: new X509Certificate(chain[0]).publicKey.export({ type: 'spki', format: 'der' }), format: 'der', type: 'spki' }).equals(key);
      return { plage: range || undefined, certificat: { sujet: ci.subject, sha256: ci.sha256, sha1: ci.sha1, cle: `${ci.keyType} ${ci.keyBits ?? ''}`, du: ci.notBefore, au: ci.notAfter }, cle_du_certificat: same ? 'concordante' : 'DIFFÉRENTE', verifications: checks, contenu: digs };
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
  #v1(): any { return jarSignature(this.zip); }
  /** Méthodes natives et leurs implémentations exportées. */
  jni(): any {
    const natives: { cls: string; m: DMethod }[] = [];
    for (const c of this.env.all.values()) for (const m of c.methods) if (m.flags & 0x100) natives.push({ cls: c.name, m });
    const esc = jniEsc;
    const exps = new Map<string, string[]>(), libs: any[] = [];
    const abi = Object.keys(this.abis()).sort((a, b) => ['arm64-v8a', 'x86_64', 'armeabi-v7a', 'x86'].indexOf(a) - ['arm64-v8a', 'x86_64', 'armeabi-v7a', 'x86'].indexOf(b))[0];
    for (const so of abi ? this.abis()[abi] : []) {
      const e = this.entry(`lib/${abi}/${so}`)!;
      try { const d = e.read(); if (!isNative(d)) continue; const p: Program = loadProgram(d, {}); let n = 0, onLoad = false; for (const x of p.exports) { if (x.name?.startsWith('Java_')) { n++; exps.set(x.name, [...(exps.get(x.name) ?? []), `${so}+${p.fmt(x.addr)}`]); } if (x.name === 'JNI_OnLoad') onLoad = true; } libs.push({ bibliotheque: so, methodes_exportees: n, JNI_OnLoad: onLoad, besoins: p.elf?.needed }); } catch { libs.push({ bibliotheque: so, erreur: 'illisible' }); }
    }
    const rows = natives.map(({ cls, m }) => {
      const base = `Java_${esc(cls.slice(1, -1))}_${esc(m.name)}`, long = `${base}__${esc(m.params.join(''))}`, at = exps.get(long), at2 = at ?? exps.get(base);
      const sym = at ? long : base, self = m.flags & 0x8 ? 'jclass clazz' : 'jobject thiz';
      return { classe: cls.slice(1, -1).replace(/\//g, '.'), methode: `${m.name}${m.desc}`, implementation: at2?.join(', ') ?? '', prototype: `${jniType(m.ret)} ${sym}(${['JNIEnv *env', self, ...m.params.map((t, i) => `${jniType(t)} p${i}`)].join(', ')})` };
    });
    return { abi, bibliotheques: libs, methodes: rows, sans_export: rows.filter((r) => !r.implementation).length, conseil: rows.some((r) => r.implementation) ? 'Une bibliothèque ouverte depuis cet APK (unpack action=open) reçoit ces prototypes d’elle-même ; sinon annotate {at: <symbole>, prototype: <prototype>}.' : undefined };
  }
  /** Prototype C exact de chaque méthode native, par nom de symbole JNI (forme courte si elle est sans ambiguïté, et forme longue). */
  nativePrototypes(): Map<string, string> {
    const out = new Map<string, string>(), shortCount = new Map<string, number>(), all: { base: string; long: string; m: DMethod }[] = [];
    for (const c of this.env.all.values()) for (const m of c.methods) if (m.flags & 0x100) { const base = `Java_${jniEsc(c.name.slice(1, -1))}_${jniEsc(m.name)}`; all.push({ base, long: `${base}__${jniEsc(m.params.join(''))}`, m }); shortCount.set(base, (shortCount.get(base) ?? 0) + 1); }
    for (const { base, long, m } of all) {
      const proto = (sym: string) => `${jniType(m.ret)} ${sym}(${['JNIEnv *env', m.flags & 0x8 ? 'jclass clazz' : 'jobject thiz', ...m.params.map((t, i) => `${jniType(t)} p${i}`)].join(', ')})`;
      out.set(long, proto(long));
      if (shortCount.get(base) === 1) out.set(base, proto(base)); // surcharge : seule la forme longue désigne la bonne méthode
    }
    return out;
  }
}
/** Échappement des noms Java dans les symboles JNI (spécification JNI, « Resolving Native Method Names »). */
export const jniEsc = (s: string) => [...s].map((ch) => (/[A-Za-z0-9]/.test(ch) ? ch : ch === '/' || ch === '.' ? '_' : ch === '_' ? '_1' : ch === ';' ? '_2' : ch === '[' ? '_3' : '_0' + ch.charCodeAt(0).toString(16).padStart(4, '0'))).join('');
/** Type C de JNI pour un descripteur Java (jni.h). */
export function jniType(d: string): string {
  const prim: Record<string, string> = { Z: 'jboolean', B: 'jbyte', C: 'jchar', S: 'jshort', I: 'jint', J: 'jlong', F: 'jfloat', D: 'jdouble', V: 'void' };
  if (prim[d]) return prim[d];
  if (d.startsWith('[')) return d.length === 2 && prim[d[1]] && d[1] !== 'V' ? `${prim[d[1]]}Array` : 'jobjectArray';
  if (d === 'Ljava/lang/String;') return 'jstring';
  if (d === 'Ljava/lang/Class;') return 'jclass';
  if (d === 'Ljava/lang/Throwable;') return 'jthrowable';
  return 'jobject';
}
/** Signature JAR (v1) : empreintes et signature vérifiées. */
export function jarSignature(z: Archive): any {
  const mf = z.entries.find((e) => e.path === 'META-INF/MANIFEST.MF');
  const blocks = z.entries.filter((e) => /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(e.path));
  if (!mf || !blocks.length) return 'absente';
  const parse = (t: string) => { const secs = t.replace(/\r\n/g, '\n').replace(/\n /g, '').split(/\n\n+/).map((s) => Object.fromEntries(s.split('\n').filter((l) => l.includes(': ')).map((l) => { const i = l.indexOf(': '); return [l.slice(0, i), l.slice(i + 2)]; }))); return secs; };
  const raw = mf.read(), secs = parse(raw.toString('utf8')), bad: string[] = [], missing: string[] = [], listed = new Set<string>();
  let ok = 0;
  const byName = new Map(z.entries.map((e) => [e.path, e]));
  for (const s of secs) { if (!s.Name) continue; listed.add(s.Name); const e = byName.get(s.Name); if (!e) { missing.push(s.Name); continue; } const k = Object.keys(s).find((q) => /^(SHA-?(256|512|384|1)|MD5)-Digest$/i.test(q)); if (!k) continue; try { const h = createHash(k.replace(/-Digest$/i, '').replace('-', '').toLowerCase()).update(e.read()).digest('base64'); if (h === s[k]) ok++; else bad.push(s.Name); } catch { bad.push(s.Name); } }
  const extra = z.entries.filter((e) => !e.dir && !e.path.startsWith('META-INF/') && !listed.has(e.path)).map((e) => e.path);
  return { signatures: blocks.map((b) => { const sf = z.entries.find((e) => e.path === b.path.replace(/\.[^.]+$/, '.SF')); if (!sf) return { fichier: b.path, erreur: '.SF absent' }; const sfb = sf.read(), head = parse(sfb.toString('utf8'))[0] ?? {}, k = Object.keys(head).find((q) => /-Digest-Manifest$/i.test(q)); const man = k ? createHash(k.replace(/-Digest-Manifest$/i, '').replace('-', '').toLowerCase()).update(raw).digest('base64') === head[k] : undefined; const v = cmsVerify(b.read(), sfb); return { fichier: b.path, manifeste: man === undefined ? 'non indiqué' : man ? 'concordant' : 'DIFFÉRENT', signature: v.map((x) => x.why), certificat: v[0]?.signer ? (() => { const c = certInfo(v[0].signer!.raw); return { sujet: c.subject, sha256: c.sha256, du: c.notBefore, au: c.notAfter }; })() : undefined }; }), fichiers_intacts: ok, fichiers_modifies: bad.slice(0, 50), fichiers_absents: missing.slice(0, 50), hors_manifeste: extra.slice(0, 50) };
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
