// Packages examined without being installed or executed: .deb (control, relationships, maintainer scripts, conffiles,
// files checked against md5sums), VS Code .vsix extension (identities, entry points, activation, contributions,
// native code, signature), OCI image or docker save (index, manifests, configuration, layers, verified digests).
import { createHash, publicDecrypt, constants, X509Certificate } from 'node:crypto';
import { closeSync, lstatSync, openSync, readFileSync, readSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { openArchive, type Archive } from '../archive/archive.ts';
import { gunzipSync, inflateSync } from 'node:zlib';
import { parseXml, walkXml, type XNode } from '../util/xml.ts';
import { certInfo } from './asn1.ts';
import { cutList, cutText, plural } from '../util/cut.ts';
import { openNested } from '../native/sbom.ts';
import { followedBy } from '../util/scan.ts';

type Entry = Archive['entries'][number];
const clean = (p: string) => p.replace(/^\.?\/+/, '');
const sha256 = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');

// ───── Debian ─────
/** “Key: value” fields of a control paragraph (continuations attached). */
function control(t: string): Record<string, string> {
  const o: Record<string, string> = {};
  let last = '';
  for (const l of t.replace(/\r\n/g, '\n').split('\n')) { if (/^\s/.test(l) && last) { o[last] += '\n' + l.trim(); continue; } const m = /^([\w.-]+):\s?(.*)$/.exec(l); if (m) { last = m[1]; o[last] = m[2]; } }
  return o;
}
/** Debian relationships: “a (>= 1.0) | b:any, c [amd64]” → alternatives, operator, version, architecture qualifier. */
export function debRelations(v: string | undefined): any[] | null {
  if (!v) return null;
  return v.split(',').map((g) => g.trim()).filter(Boolean).map((g) => g.split('|').map((alt) => {
    const m = /^([a-z0-9][a-z0-9+.-]*)(?::([a-z0-9-]+))?\s*(?:\(\s*(<<|<=|=|>=|>>)\s*([^)\s]+)\s*\))?\s*(?:\[([^\]]+)\])?\s*(?:<([^>]+)>)?$/i.exec(alt.trim());
    return m ? { package: m[1], ...(m[2] ? { qualified_architecture: m[2] } : {}), ...(m[3] ? { operator: m[3], version: m[4] } : {}), ...(m[5] ? { architectures: m[5].split(/\s+/) } : {}), ...(m[6] ? { profiles: m[6] } : {}) } : { raw: alt.trim() };
  }));
}
const RELS = ['Pre-Depends', 'Depends', 'Recommends', 'Suggests', 'Enhances', 'Breaks', 'Conflicts', 'Replaces', 'Provides', 'Built-Using', 'Static-Built-Using'];
/** Notable commands of a maintainer script (what an analyst wants to see before installing). */
const NOTABLE: [RegExp, string][] = [
  [/\b(?:curl|wget)\b/, 'download (curl/wget)'], [/\bsystemctl\b|\bupdate-rc\.d\b|\binvoke-rc\.d\b|\bdeb-systemd-/, 'system services'], [/\b(?:useradd|adduser|groupadd|addgroup|usermod)\b/, 'system accounts'],
  [/\bchmod\s+[0-7]*[4-7][0-7]{3}\b|\bchmod\s+[ug]?\+s\b/, 'setuid/setgid bit'], [/\bsetcap\b/, 'capabilities (setcap)'], [/\bcrontab\b|\/etc\/cron/, 'scheduled tasks'], [/\bdpkg-divert\b/, 'file diversion (dpkg-divert)'],
  [/\b(?:rm\s+-rf\s+\/(?:\s|$)|mkfs|dd\s+if=)/, 'destructive command'], [/\/etc\/(?:sudoers|passwd|shadow)|\bvisudo\b/, 'authentication files'], [/\bpython3?\s+-c\b|\bperl\s+-e\b|\bbash\s+-c\b|\beval\b/, 'code built at run time'],
];
/** .deb package: ar container, control, scripts, conffiles, installed files and their check against md5sums. */
export function debReport(z: Archive, max = 200_000): any {
  const idx = new Map(z.entries.filter((e) => !e.dir).map((e) => [clean(e.path), e] as const)), members = z.entries.map((e) => ({ member: e.path, size: e.size }));
  const limits: string[] = [], db = idx.get('debian-binary');
  const ctlName = [...idx.keys()].find((k) => /^control\.tar(?:\.\w+)?$/.test(k)), datName = [...idx.keys()].find((k) => /^data\.tar(?:\.\w+)?$/.test(k));
  const open = (n?: string) => { if (!n) return null; try { const b = idx.get(n)!.read(); return openNested(b, n) ?? openArchive(b, 'tar', n); } catch (e: any) { limits.push(`${n} unreadable: ${e.message}`); return null; } };
  const ctl = open(ctlName), cIdx = new Map((ctl?.entries ?? []).filter((e) => !e.dir).map((e) => [clean(e.path), e] as const));
  const f = cIdx.get('control') ? control(cIdx.get('control')!.read().toString('utf8')) : {};
  const ver = f.Version ? /^(?:(\d+):)?(.+?)(?:-([^-]+))?$/.exec(f.Version) : null;
  const scripts = ['preinst', 'postinst', 'prerm', 'postrm', 'config', 'triggers'].filter((s) => cIdx.has(s)).map((s) => {
    const b = cIdx.get(s)!.read(), t = b.toString('utf8'), first = t.split('\n')[0];
    return { script: s, interpreter: first.startsWith('#!') ? first.slice(2).trim() : s === 'triggers' ? '(trigger declarations)' : 'no #! line', size: b.length, sha256: sha256(b), notable: NOTABLE.filter(([re]) => re.test(t)).map(([, w]) => w) };
  });
  const conffiles = cIdx.get('conffiles') ? cIdx.get('conffiles')!.read().toString('utf8').split('\n').map((l) => l.trim()).filter(Boolean) : null;
  const md5 = new Map<string, string>();
  if (cIdx.get('md5sums')) for (const l of cIdx.get('md5sums')!.read().toString('utf8').split('\n')) { const m = /^([0-9a-f]{32})\s+(.+)$/.exec(l.trim()); if (m) md5.set(clean(m[2]), m[1]); }
  // Installed files: inventory, setuid/setgid, links, and verification against md5sums
  const data = open(datName), files: any = { files: 0, folders: 0, links: 0, bytes: 0 }, special: string[] = [], mism: string[] = [], absentFromList: string[] = [];
  let checked = 0, matched = 0;
  const seen = new Set<string>();
  for (const e of data?.entries ?? []) {
    const p = clean(e.path);
    if (e.dir) { files.folders++; continue; }
    if (e.link !== undefined) { files.links++; continue; }
    files.files++; files.bytes += e.size;
    if (e.mode !== undefined && e.mode & 0o6000) special.push(`${p} (${[e.mode & 0o4000 && 'setuid', e.mode & 0o2000 && 'setgid'].filter(Boolean).join('+')}, mode ${(e.mode & 0o7777).toString(8)})`);
    seen.add(p);
    const want = md5.get(p);
    if (!md5.size) continue;
    if (!want) { absentFromList.push(p); continue; }
    if (checked >= max) continue;
    checked++;
    try { if (createHash('md5').update(e.read()).digest('hex') === want) matched++; else mism.push(p); } catch { mism.push(`${p} (unreadable)`); }
  }
  const listedMissing = [...md5.keys()].filter((p) => !seen.has(p));
  if (checked >= max && md5.size > max) limits.push(`at most ${plural(max, 'file')} verified against md5sums`);
  return {
    format: 'Debian package (.deb)', container: { magic: '!<arch>', members: members, debian_binary: db ? db.read().toString('latin1').trim() : null },
    control: Object.keys(f).length ? {
      package: f.Package ?? null, version: f.Version ?? null, ...(ver ? { epoch: ver[1] ? Number(ver[1]) : 0, upstream: ver[2], revision: ver[3] ?? null } : {}), architecture: f.Architecture ?? null, maintainer: f.Maintainer ?? null,
      source: f.Source ?? null, section: f.Section ?? null, priority: f.Priority ?? null, installed_size_kib: f['Installed-Size'] ? Number(f['Installed-Size']) : null, multi_arch: f['Multi-Arch'] ?? null, essential: f.Essential === 'yes' || null, homepage: f.Homepage ?? null,
      description: f.Description ? f.Description.split('\n')[0] : null,
      relations: Object.fromEntries(RELS.filter((k) => f[k]).map((k) => [k, debRelations(f[k])])),
      other_fields: Object.keys(f).filter((k) => !['Package', 'Version', 'Architecture', 'Maintainer', 'Source', 'Section', 'Priority', 'Installed-Size', 'Multi-Arch', 'Essential', 'Homepage', 'Description', ...RELS].includes(k)),
    } : 'control file not found',
    maintainer_scripts: scripts.length ? scripts : 'none',
    conffiles: conffiles ? { count: conffiles.length, list: cutList(conffiles, 200) } : null,
    md5sums: md5.size ? { entries: md5.size, verified: checked, matching: matched, mismatched: cutList(mism, 200), missing_from_list: absentFromList.length, listed_but_missing: cutList(listedMissing, 200) } : null,
    data: data ? { ...files, setuid_setgid: special } : null,
    alerts: [...(mism.length ? [`${plural(mism.length, 'file')} not matching md5sums (content modified)`] : []), ...(listedMissing.length ? [`${plural(listedMissing.length, 'file')} listed in md5sums but missing from the package`] : []), ...(scripts.some((s) => s.notable.length) ? ['maintainer scripts with notable commands (run as root at installation)'] : []), ...(special.length ? [plural(special.length, 'setuid/setgid file')] : [])],
    limits: [...limits, 'package signature not verified (.deb files are not signed; the repository is)'],
  };
}

// ───── VS Code (.vsix) ─────
const EXEC = (b: Uint8Array) => (b[0] === 0x4d && b[1] === 0x5a) || (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) || [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0);
/**
 * VS Code extension: identities (VSIX manifest and package.json, and their disagreements), engine, platform, resolved
 *  entry points, activation (“*” and onStartupFinished reported), contributions, dependencies, untrusted or virtual
 *  workspaces, proposed APIs, content by kind, hashed native code and scripts, signature files.
 */
export function vsixReport(z: Archive): any {
  const idx = new Map(z.entries.filter((e) => !e.dir).map((e) => [clean(e.path), e] as const)), limits: string[] = [];
  const read = (p: string) => { try { return idx.get(p)?.read().toString('utf8'); } catch { limits.push(`${p} unreadable`); return undefined; } };
  const man = read('extension.vsixmanifest'), pj = read('extension/package.json');
  let j: any = null;
  try { j = pj ? JSON.parse(pj) : null; } catch { limits.push('extension/package.json is not valid JSON'); }
  if (!man) limits.push('no extension.vsixmanifest');
  if (!pj) limits.push('no extension/package.json');
  const attr = (k: string) => man ? new RegExp(`<Identity[^>]*\\b${k}="([^"]*)"`).exec(man)?.[1] ?? null : null;
  const mid = { id: attr('Id'), version: attr('Version'), publisher: attr('Publisher'), platform: attr('TargetPlatform') };
  const pid = j ? { id: j.name ?? null, version: j.version ?? null, publisher: j.publisher ?? null } : null;
  const disagree = pid ? (['id', 'version', 'publisher'] as const).filter((k) => mid[k] && pid[k] && String(mid[k]).toLowerCase() !== String(pid[k]).toLowerCase()) : [];
  // Entry points: main (Node) and browser (web), resolved like the loader (.js added, index.js of a folder)
  const resolve = (p?: string) => { if (!p) return null; const base = clean(join('extension', p).replace(/\\/g, '/')), c = [base, `${base}.js`, `${base}/index.js`].find((q) => idx.has(q)); return { declared: p, ...(c ? { file: c } : { anomaly: 'leads to no file of the extension' }) }; };
  const act: string[] = j?.activationEvents ?? [];
  const contributes = j?.contributes ? Object.fromEntries(Object.entries(j.contributes).map(([k, v]) => [k, Array.isArray(v) ? v.length : v && typeof v === 'object' ? Object.keys(v).length : 1])) : {};
  // Content by kind; hashes of native binaries, wasm, executables, shell scripts and nested archives
  const kinds: Record<string, number> = {}, hashed: any[] = [], encrypted: string[] = [];
  for (const e of z.entries) {
    if (e.dir) continue;
    const p = clean(e.path), ext = /\.([^./]+)$/.exec(p)?.[1]?.toLowerCase() ?? '(no extension)';
    kinds[ext] = (kinds[ext] ?? 0) + 1;
    if (e.encrypted) { encrypted.push(p); continue; }
    const risky = /\.(node|wasm|exe|dll|so|dylib|sh|bash|ps1|bat|cmd|jar|zip|vsix|tgz|gz)$/i.test(p);
    if (!risky && e.size > 16 << 20) continue;
    let b: Buffer | undefined;
    try { if (risky || e.size >= 4) b = e.read(); } catch { limits.push(`${p} unreadable`); continue; }
    if (b && (risky || EXEC(b))) hashed.push({ file: p, kind: /\.node$/i.test(p) ? 'Node native module' : /\.wasm$/i.test(p) ? 'WebAssembly' : EXEC(b) ? 'executable' : /\.(sh|bash|ps1|bat|cmd)$/i.test(p) ? 'script' : 'nested archive', size: b.length, sha256: sha256(b) });
  }
  const sig = [...idx.keys()].filter((k) => /^\.signature\.(p7s|manifest|sig)$/i.test(k));
  return {
    format: 'VS Code extension (.vsix)', manifest_identity: mid, package_json_identity: pid, ...(disagree.length ? { mismatches: disagree } : {}),
    vscode_engine: j?.engines?.vscode ?? null, display_name: j?.displayName ?? null, description: j?.description ?? null,
    entry_points: { node: resolve(j?.main), web: resolve(j?.browser) },
    activation: { events: act, immediate: act.filter((a) => a === '*' || a === 'onStartupFinished') },
    contributions: contributes, dependencies: j?.extensionDependencies ?? [], pack: j?.extensionPack ?? [],
    untrusted_workspaces: j?.capabilities?.untrustedWorkspaces ?? null, virtual_workspaces: j?.capabilities?.virtualWorkspaces ?? null, proposed_apis: j?.enabledApiProposals ?? [],
    resources: man ? [...man.matchAll(/<Asset\s+Type="([^"]+)"\s+Path="([^"]+)"/g)].map((m) => ({ type: m[1], path: m[2] })) : [],
    content: { files: z.entries.filter((e) => !e.dir).length, by_kind: kinds }, native_and_scripts: hashed, encrypted: encrypted, signature_files: sig.length ? sig : 'none',
    alerts: [...(act.some((a) => a === '*') ? ['activation “*”: the extension starts with the editor, unconditionally'] : []), ...(hashed.some((h) => h.kind !== 'nested archive') ? ['embedded native code, WebAssembly or scripts'] : []), ...(disagree.length ? ['identities of the manifest and of package.json disagree'] : [])],
    limits: [...limits, 'signature files reported, not verified'],
  };
}

// ───── OCI images and docker save ─────
interface BlobSource { has(digest: string): boolean; size(digest: string): number | undefined; read(digest: string): Buffer; hash(digest: string, algo: 'sha256' | 'sha512'): string; list(): string[]; json(path: string): any; symlink?(digest: string): boolean }
const MT_INDEX = /^application\/vnd\.(?:oci\.image\.index\.v1\+json|docker\.distribution\.manifest\.list\.v2\+json)$/, MT_MANIFEST = /^application\/vnd\.(?:oci\.image\.manifest\.v1\+json|docker\.distribution\.manifest\.v2\+json)$/;
const KNOWN_MT = /^application\/vnd\.(?:oci\.image\.(?:index|manifest|config|layer)|docker\.(?:distribution|container\.image)|oci\.empty|in-toto|dev\.sigstore|cncf\.helm|oci\.artifact)/;
const SECRETISH = /(?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth)/i;
/**
 * OCI layout (folder or archive): index and nested indexes, manifests, configuration (user, variables,
 *  commands, ports, volumes, labels, history), layers, and each blob present verified (SHA-256 or SHA-512,
 *  size); missing blobs, extra blobs, links, unknown types reported.
 */
export function ociReport(src: BlobSource, o: { envValues?: boolean; maxDepth?: number } = {}): any {
  const findings: string[] = [], indexes: any[] = [], images: any[] = [], referenced = new Set<string>(), checked = new Map<string, string>();
  const layout = (() => { try { return src.json('oci-layout'); } catch { return null; } })();
  const verify = (d: any) => {
    const digest = String(d.digest ?? ''), m = /^(sha256|sha512):([0-9a-f]+)$/.exec(digest);
    referenced.add(digest);
    if (checked.has(digest)) return checked.get(digest)!;
    let r: string;
    if (!m) { r = 'unsupported algorithm'; findings.push(`digest ${digest}: unsupported algorithm`); }
    else if (!src.has(digest)) { r = 'absent'; findings.push(`blob ${digest.slice(0, 19)}… referenced but missing`); }
    else if (src.symlink?.(digest)) { r = 'symbolic link (not followed)'; findings.push(`blob ${digest.slice(0, 19)}… is a symbolic link`); }
    else {
      const size = src.size(digest), ok = src.hash(digest, m[1] as 'sha256' | 'sha512') === m[2];
      r = ok && (d.size === undefined || size === d.size) ? 'verified' : !ok ? 'WRONG DIGEST' : `WRONG SIZE (${size} instead of ${d.size})`;
      if (r !== 'verified') findings.push(`blob ${digest.slice(0, 19)}…: ${r}`);
    }
    if (d.mediaType && !KNOWN_MT.test(d.mediaType)) findings.push(`unknown media type: ${d.mediaType}`);
    checked.set(digest, r);
    return r;
  };
  const manifest = (d: any, depth: number) => {
    const state = verify(d);
    if (state !== 'verified') return;
    let doc: any;
    try { doc = JSON.parse(src.read(d.digest).toString('utf8')); } catch { findings.push(`${d.digest.slice(0, 19)}…: unreadable JSON`); return; }
    if (MT_INDEX.test(doc.mediaType ?? d.mediaType ?? '') || Array.isArray(doc.manifests)) {
      indexes.push({ digest: d.digest, entries: (doc.manifests ?? []).length, depth: depth });
      if (depth >= (o.maxDepth ?? 4)) { findings.push(`nested index beyond ${plural(o.maxDepth ?? 4, 'level')}: not followed`); return; }
      for (const m of doc.manifests ?? []) manifest(m, depth + 1);
      return;
    }
    const cfgState = doc.config ? verify(doc.config) : 'missing';
    let cfg: any = null;
    if (cfgState === 'verified') { try { cfg = JSON.parse(src.read(doc.config.digest).toString('utf8')); } catch { findings.push('unreadable configuration'); } }
    const c = cfg?.config ?? {}, env: string[] = c.Env ?? [];
    images.push({
      manifest: d.digest, platform: d.platform ? `${d.platform.os}/${d.platform.architecture}${d.platform.variant ? '/' + d.platform.variant : ''}` : cfg ? `${cfg.os}/${cfg.architecture}${cfg.variant ? '/' + cfg.variant : ''}` : null,
      created: cfg?.created ?? null, author: cfg?.author ?? null, user: c.User || '(root by default)',
      variables: env.map((v) => { const k = v.split('=')[0]; return o.envValues === false ? k : v; }), sensitive_variables: env.map((v) => v.split('=')[0]).filter((k) => SECRETISH.test(k)),
      entry_point: c.Entrypoint ?? null, command: c.Cmd ?? null, folder: c.WorkingDir || null, ports: Object.keys(c.ExposedPorts ?? {}), volumes: Object.keys(c.Volumes ?? {}), labels: c.Labels ?? {}, stop_signal: c.StopSignal ?? null,
      diff_ids: cfg?.rootfs?.diff_ids ?? [], history: (cfg?.history ?? []).map((h: any) => ({ created: h.created, created_by: cutText(String(h.created_by ?? '').replace(/^\/bin\/sh -c #\(nop\)\s*/, ''), 2000), ...(h.empty_layer ? { empty_layer: true } : {}) })),
      layers: (doc.layers ?? []).map((l: any) => ({ digest: l.digest, type: l.mediaType, size: l.size, state: verify(l) })),
      configuration: cfgState, annotations: { ...(d.annotations ?? {}), ...(doc.annotations ?? {}) },
    });
  };
  const index = (() => { try { return src.json('index.json'); } catch { return null; } })();
  if (index) { indexes.push({ digest: 'index.json', entries: (index.manifests ?? []).length, depth: 0 }); for (const m of index.manifests ?? []) manifest(m, 1); }
  const unref = src.list().filter((d) => !referenced.has(d));
  if (unref.length) findings.push(`${plural(unref.length, 'blob')} present but referenced by nothing`);
  const alerts = images.flatMap((i) => [...(i.user === '(root by default)' || /^(?:0|root)(?::|$)/.test(i.user) ? [`${i.platform ?? 'image'}: runs as root`] : []), ...(i.sensitive_variables.length ? [`${i.platform ?? 'image'}: secret-looking variables (${i.sensitive_variables.join(', ')})`] : []), ...(i.history.some((h: any) => followedBy(String(h.created_by), /\b(?:curl|wget)\b/g, /\|\s*(?:ba)?sh\b/g, /[^|]*/y)) ? [`${i.platform ?? 'image'}: script downloaded then executed during the build`] : [])]);
  return { format: 'OCI image', layout_version: layout?.imageLayoutVersion ?? null, index: indexes, images, blobs: { references: referenced.size, verified: [...checked.values()].filter((v) => v === 'verified').length, unreferenced: cutList(unref, 200) }, findings: findings, alerts: alerts };
}
/** Blob source: archive (OCI layout tar) or folder. */
export function ociFromArchive(z: Archive): BlobSource {
  const idx = new Map(z.entries.filter((e) => !e.dir).map((e) => [clean(e.path), e] as const)), path = (d: string) => `blobs/${d.replace(':', '/')}`;
  return {
    has: (d) => idx.has(path(d)), size: (d) => idx.get(path(d))?.size, read: (d) => idx.get(path(d))!.read(),
    hash: (d, a) => createHash(a).update(idx.get(path(d))!.read()).digest('hex'), symlink: (d) => idx.get(path(d))?.link !== undefined,
    list: () => [...idx.keys()].filter((k) => /^blobs\/[a-z0-9]+\/[0-9a-f]+$/.test(k)).map((k) => k.slice(6).replace('/', ':')), json: (p) => JSON.parse(idx.get(p)!.read().toString('utf8')),
  };
}
export function ociFromDir(root: string): BlobSource {
  const path = (d: string) => join(root, 'blobs', ...d.split(':'));
  const hash = (f: string, a: string) => { const h = createHash(a), fd = openSync(f, 'r'), buf = Buffer.allocUnsafe(1 << 20); try { for (let n; (n = readSync(fd, buf, 0, buf.length, null)) > 0;) h.update(buf.subarray(0, n)); } finally { closeSync(fd); } return h.digest('hex'); };
  return {
    has: (d) => existsSync(path(d)), size: (d) => { try { return lstatSync(path(d)).size; } catch { return undefined; } }, read: (d) => readFileSync(path(d)),
    hash: (d, a) => hash(path(d), a), symlink: (d) => { try { return lstatSync(path(d)).isSymbolicLink(); } catch { return false; } },
    list: () => { const out: string[] = []; try { for (const a of readdirSync(join(root, 'blobs'))) for (const h of readdirSync(join(root, 'blobs', a))) out.push(`${a}:${h}`); } catch { /* no blobs */ } return out; },
    json: (p) => JSON.parse(readFileSync(join(root, p), 'utf8')),
  };
}
/** “docker save” archive: manifest.json, configuration and layers (tar), layer digests not declared. */
export function dockerSaveReport(z: Archive): any {
  const idx = new Map(z.entries.filter((e) => !e.dir).map((e) => [clean(e.path), e] as const)), man = JSON.parse(idx.get('manifest.json')!.read().toString('utf8')) as any[];
  return {
    format: 'docker save image', images: man.map((m) => {
      let cfg: any = null;
      try { cfg = JSON.parse(idx.get(clean(m.Config))!.read().toString('utf8')); } catch { /* configuration missing */ }
      const c = cfg?.config ?? {}, env: string[] = c.Env ?? [];
      return {
        repo_tags: m.RepoTags ?? [], platform: cfg ? `${cfg.os}/${cfg.architecture}` : null, created: cfg?.created ?? null, user: c.User || '(root by default)', variables: env, sensitive_variables: env.map((v) => v.split('=')[0]).filter((k) => SECRETISH.test(k)),
        entry_point: c.Entrypoint ?? null, command: c.Cmd ?? null, ports: Object.keys(c.ExposedPorts ?? {}), image_labels: c.Labels ?? {},
        history: (cfg?.history ?? []).map((h: any) => ({ created: h.created, created_by: cutText(String(h.created_by ?? '').replace(/^\/bin\/sh -c #\(nop\)\s*/, ''), 2000) })),
        layers: (m.Layers ?? []).map((l: string, i: number) => { const e = idx.get(clean(l)), diff = cfg?.rootfs?.diff_ids?.[i]; if (!e) return { layer: l, state: 'missing' }; let h: string | null = null; if (diff) { try { const b = e.read(), raw = b[0] === 0x1f && b[1] === 0x8b ? gunzipSync(b) : b; h = `sha256:${sha256(raw)}`; } catch { h = null; } } return { layer: l, size: e.size, ...(diff ? { diff_id: diff, state: h === null ? 'unreadable: diff_id not recomputed' : h === diff ? 'verified (diff_id)' : 'WRONG DIFF_ID (content modified)' } : {}) }; }),
      };
    }),
  };
}
/** Is an archive an OCI layout or a docker save? */
export const ociKind = (z: Archive): 'oci' | 'docker' | null => { const n = new Set(z.entries.map((e) => clean(e.path))); return n.has('index.json') && [...n].some((p) => p.startsWith('blobs/')) ? 'oci' : n.has('manifest.json') && [...n].some((p) => /\.json$/.test(p)) ? 'docker' : null; };

// ───── macOS installer package (“flat package”, xar) ─────
/** What malicious installer scripts often do: download, indirect execution, persistence. */
const PKG_RISK: [{ test(s: string): boolean }, string][] = [
  [{ test: (s: string) => followedBy(s, /\b(?:curl|wget)\b/g, /https?:\/\//g, /[^\n]*/y) }, 'download'], [/\bosascript\b/, 'AppleScript'], [/\blaunchctl\s+(load|bootstrap|submit)/, 'launchd service loaded'],
  [/\/Library\/Launch(Agents|Daemons)\//, 'launchd persistence'], [/\bbase64\s+(-d|--decode|-D)\b/, 'base64 decoding'], [/\b(python3?|perl|ruby)\s+-[ce]\b/, 'inline interpreter'],
  [/\b(bash|sh|zsh)\s+-c\b/, 'inline shell'], [/\bchmod\s+[+0-7]*[x7]/, 'made executable'], [/\bxattr\s+-[dr]+\s+com\.apple\.quarantine/, 'quarantine removed'],
  [/\bspctl\s+--master-disable|\bcsrutil\b/, 'system protections'], [/\/tmp\/|\/private\/tmp\//, 'temporary files'], [/\bsudo\b|\bsetuid\b|chmod\s+[0-7]*4[0-7]{3}/, 'privileges'],
  [{ test: (s: string) => followedBy(s, /\bdscl\b/g, /-create/g, /[^\n]*/y) }, 'account created'], [/\bsecurity\s+(add-trusted-cert|import)/, 'trusted certificate added'], [/\bkillall\b|\bpkill\b/, 'processes killed'],
];
export function macPkgReport(z: Archive, file: Buffer): any {
  const byPath = new Map(z.entries.map((e) => [clean(e.path), e])), read = (p: string) => { const e = byPath.get(p); try { return e && !e.dir ? e.read() : undefined; } catch { return undefined; } };
  const notes: string[] = [];
  const xml = (p: string) => { const d = read(p); return d ? parseXml(d.toString('utf8')) : undefined; };
  const attrs = (n: XNode | undefined) => n?.attrs ?? {};
  // Distribution (product package): title, component references, JavaScript installation checks
  const dist = xml('Distribution');
  let distribution: any;
  if (dist) {
    const all = [...walkXml(dist)], refs = all.filter((n) => n.name === 'pkg-ref'), scripts = all.filter((n) => n.name === 'script').map((n) => n.text).join('\n');
    const checks = all.filter((n) => n.name === 'installation-check' || n.name === 'volume-check').map((n) => `${n.name}${n.attrs.script ? ` → ${n.attrs.script}` : ''}`);
    distribution = {
      title: all.find((n) => n.name === 'title')?.text.trim(), options: attrs(all.find((n) => n.name === 'options')), minimum_os: all.find((n) => n.name === 'os-version')?.attrs.min,
      components: refs.filter((r) => r.text.trim()).map((r) => ({ id: r.attrs.id, version: r.attrs.version, kib: r.attrs.installKBytes, path: r.text.trim() })),
      ...(checks.length ? { checks: checks } : {}),
      ...(scripts.trim() ? { javascript: { bytes: Buffer.byteLength(scripts), system_commands: [...scripts.matchAll(/system\.run(?:Once)?\s*\(([^)]{0,200})\)/g)].map((m) => m[1].trim()), functions: [...scripts.matchAll(/function\s+(\w+)/g)].map((m) => m[1]) } } : {}),
    };
  }
  // Components: PackageInfo, scripts (pre/post-installation), content (Payload), bill of materials (Bom)
  const comps = [...byPath.keys()].filter((p) => /(^|\/)PackageInfo$/.test(p)).map((p) => p.replace(/\/?PackageInfo$/, ''));
  const components = comps.map((dir) => {
    const at = (n: string) => (dir ? `${dir}/${n}` : n), pi = xml(at('PackageInfo')), root = pi && pi.name === 'pkg-info' ? pi : pi?.children.find((c) => c.name === 'pkg-info') ?? pi;
    const sc = root?.children.find((c) => c.name === 'scripts'), declared = (sc?.children ?? []).map((c) => `${c.name} ${c.attrs.file ?? ''}`.trim());
    const out: any = { path: dir || '(root)', identifier: root?.attrs.identifier, version: root?.attrs.version, location: root?.attrs['install-location'], auth: root?.attrs.auth, ...(root?.attrs['postinstall-action'] ? { post_install: root.attrs['postinstall-action'] } : {}), declared_scripts: declared, bundles: [...walkXml(root ?? { name: '', attrs: {}, children: [], text: '' })].filter((n) => n.name === 'bundle').map((n) => `${n.attrs.id} ${n.attrs.CFBundleShortVersionString ?? n.attrs.CFBundleVersion ?? ''}`.trim()) };
    const scripts = read(at('Scripts'));
    if (scripts) {
      const sa = openNested(scripts, 'Scripts');
      if (!sa) notes.push(`${at('Scripts')}: unreadable script archive`);
      else out.scripts = sa.entries.filter((e) => !e.dir).map((e) => {
        let d: Buffer; try { d = e.read(); } catch (err) { return { file: clean(e.path), error: `unreadable: ${(err as Error).message}` }; }
        const t = d.subarray(0, 1 << 20).toString('latin1'), risks = PKG_RISK.filter(([r]) => r.test(t)).map(([, n]) => n);
        return { file: clean(e.path), size: d.length, sha256: sha256(d), ...(t.startsWith('#!') ? { interpreter: t.slice(2, t.indexOf('\n') < 0 ? 200 : t.indexOf('\n')).trim() } : {}), ...(risks.length ? { to_review: risks } : {}), ...(d.length > 1 << 20 ? { scanned: 'first MiB only' } : {}) };
      });
    }
    const payload = read(at('Payload'));
    if (payload) {
      const pa = openNested(payload, 'Payload');
      if (pa) { const files = pa.entries.filter((e) => !e.dir); out.content = { files: files.length, bytes: files.reduce((t, e) => t + (e.size || 0), 0), executables: files.filter((e) => e.mode !== undefined && e.mode & 0o111 && !e.link).length, first: files.slice(0, 15).map((e) => clean(e.path)) }; }
      else out.content = { compressed_bytes: payload.length, reading: 'unrecognized Payload format' };
    }
    out.bom = byPath.has(at('Bom')) ? 'present' : 'missing';
    return out;
  });
  // Signature of the xar table of contents: certificates, hash agreement, RSA signature verified
  const sig: any = {};
  try {
    const hs = file.readUInt16BE(4), cl = Number(file.readBigUInt64BE(8)), tocz = file.subarray(hs, hs + cl), heap = hs + cl, toc = parseXml(inflateSync(tocz).toString('utf8'));
    const all = [...walkXml(toc)], ck = all.find((n) => n.name === 'checksum' && n.children.some((c) => c.name === 'offset')), num = (n: XNode | undefined, k: string) => Number(n?.children.find((c) => c.name === k)?.text.trim() ?? NaN);
    if (ck) {
      const algo = (ck.attrs.style ?? 'sha1').toLowerCase(), o = num(ck, 'offset'), n = num(ck, 'size'), stored = file.subarray(heap + o, heap + o + n), comp = createHash(algo === 'sha256' ? 'sha256' : algo === 'md5' ? 'md5' : 'sha1').update(tocz).digest();
      sig.table_hash = { algorithm: algo, consistency: stored.equals(comp) };
      if (!stored.equals(comp)) notes.push('table of contents hash mismatch: package modified or damaged');
      const s = all.find((x) => x.name === 'signature'), xs = all.find((x) => x.name === 'x-signature');
      if (s) {
        const certs = [...walkXml(s)].filter((x) => x.name === 'X509Certificate').map((x) => Buffer.from(x.text.replace(/\s/g, ''), 'base64'));
        const chain = certs.map((d) => { try { return certInfo(d); } catch { return null; } }).filter(Boolean) as any[];
        sig.style = s.attrs.style; sig.chain = chain.map((c) => ({ subject: c.subject, issuer: c.issuer, start: c.notBefore, end: c.notAfter, sha256: c.sha256 }));
        const so = num(s, 'offset'), sn = num(s, 'size'), sv = file.subarray(heap + so, heap + so + sn);
        if (certs[0] && sv.length) {
          try {
            const plain = publicDecrypt({ key: new X509Certificate(certs[0]).publicKey, padding: constants.RSA_PKCS1_PADDING }, sv);
            sig.signature_rsa = plain.subarray(plain.length - comp.length).equals(comp) ? 'valid (the signed hash is that of the table)' : 'invalid (different signed hash)';
          } catch { sig.signature_rsa = 'invalid (cannot be decrypted with the certificate key)'; }
        }
        sig.note = 'chain read; neither revocation nor system trust verified offline';
      } else sig.signature = 'none (unsigned package)';
      if (xs) sig.signature_cms = `present (${xs.attrs.style ?? 'CMS'})`;
    }
  } catch (e: any) { notes.push(`unreadable signature: ${e.message}`); }
  return { format: 'macOS installer package (flat package)', signature: sig, ...(notes.length ? { notes: notes } : {}), ...(distribution ? { distribution } : {}), components: components };
}
