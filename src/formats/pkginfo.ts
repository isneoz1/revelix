// Paquets examinés sans être installés ni exécutés : .deb (contrôle, relations, scripts de mainteneur, conffiles,
// fichiers vérifiés contre md5sums), extension VS Code .vsix (identités, points d'entrée, activation, contributions,
// code natif, signature), image OCI ou docker save (index, manifestes, configuration, couches, empreintes vérifiées).
import { createHash, publicDecrypt, constants, X509Certificate } from 'node:crypto';
import { closeSync, lstatSync, openSync, readFileSync, readSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { openArchive, type Archive } from '../archive/archive.ts';
import { gunzipSync, inflateSync } from 'node:zlib';
import { parseXml, walkXml, type XNode } from '../util/xml.ts';
import { certInfo } from './asn1.ts';
import { openNested } from '../native/sbom.ts';

type Entry = Archive['entries'][number];
const clean = (p: string) => p.replace(/^\.?\/+/, '');
const sha256 = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');

// ───── Debian ─────
/** Champs « Clé: valeur » d'un paragraphe de contrôle (continuations rattachées). */
function control(t: string): Record<string, string> {
  const o: Record<string, string> = {};
  let last = '';
  for (const l of t.replace(/\r\n/g, '\n').split('\n')) { if (/^\s/.test(l) && last) { o[last] += '\n' + l.trim(); continue; } const m = /^([\w.-]+):\s?(.*)$/.exec(l); if (m) { last = m[1]; o[last] = m[2]; } }
  return o;
}
/** Relations Debian : « a (>= 1.0) | b:any, c [amd64] » → alternatives, opérateur, version, qualificatif d'architecture. */
export function debRelations(v: string | undefined): any[] | null {
  if (!v) return null;
  return v.split(',').map((g) => g.trim()).filter(Boolean).map((g) => g.split('|').map((alt) => {
    const m = /^([a-z0-9][a-z0-9+.-]*)(?::([a-z0-9-]+))?\s*(?:\(\s*(<<|<=|=|>=|>>)\s*([^)\s]+)\s*\))?\s*(?:\[([^\]]+)\])?\s*(?:<([^>]+)>)?$/i.exec(alt.trim());
    return m ? { paquet: m[1], ...(m[2] ? { architecture_qualifiee: m[2] } : {}), ...(m[3] ? { operateur: m[3], version: m[4] } : {}), ...(m[5] ? { architectures: m[5].split(/\s+/) } : {}), ...(m[6] ? { profils: m[6] } : {}) } : { brut: alt.trim() };
  }));
}
const RELS = ['Pre-Depends', 'Depends', 'Recommends', 'Suggests', 'Enhances', 'Breaks', 'Conflicts', 'Replaces', 'Provides', 'Built-Using', 'Static-Built-Using'];
/** Commandes notables d'un script de mainteneur (ce qu'un analyste veut voir avant d'installer). */
const NOTABLE: [RegExp, string][] = [
  [/\b(?:curl|wget)\b/, 'téléchargement (curl/wget)'], [/\bsystemctl\b|\bupdate-rc\.d\b|\binvoke-rc\.d\b|\bdeb-systemd-/, 'services système'], [/\b(?:useradd|adduser|groupadd|addgroup|usermod)\b/, 'comptes système'],
  [/\bchmod\s+[0-7]*[4-7][0-7]{3}\b|\bchmod\s+[ug]?\+s\b/, 'bit setuid/setgid'], [/\bsetcap\b/, 'capacités (setcap)'], [/\bcrontab\b|\/etc\/cron/, 'tâches planifiées'], [/\bdpkg-divert\b/, 'détournement de fichiers (dpkg-divert)'],
  [/\b(?:rm\s+-rf\s+\/(?:\s|$)|mkfs|dd\s+if=)/, 'commande destructrice'], [/\/etc\/(?:sudoers|passwd|shadow)|\bvisudo\b/, 'fichiers d’authentification'], [/\bpython3?\s+-c\b|\bperl\s+-e\b|\bbash\s+-c\b|\beval\b/, 'code construit à l’exécution'],
];
/** Paquet .deb : conteneur ar, contrôle, scripts, conffiles, fichiers installés et leur contrôle par md5sums. */
export function debReport(z: Archive, max = 200_000): any {
  const idx = new Map(z.entries.filter((e) => !e.dir).map((e) => [clean(e.path), e] as const)), members = z.entries.map((e) => ({ membre: e.path, taille: e.size }));
  const limits: string[] = [], db = idx.get('debian-binary');
  const ctlName = [...idx.keys()].find((k) => /^control\.tar(?:\.\w+)?$/.test(k)), datName = [...idx.keys()].find((k) => /^data\.tar(?:\.\w+)?$/.test(k));
  const open = (n?: string) => { if (!n) return null; try { const b = idx.get(n)!.read(); return openNested(b, n) ?? openArchive(b, 'tar', n); } catch (e: any) { limits.push(`${n} illisible : ${e.message}`); return null; } };
  const ctl = open(ctlName), cIdx = new Map((ctl?.entries ?? []).filter((e) => !e.dir).map((e) => [clean(e.path), e] as const));
  const f = cIdx.get('control') ? control(cIdx.get('control')!.read().toString('utf8')) : {};
  const ver = f.Version ? /^(?:(\d+):)?(.+?)(?:-([^-]+))?$/.exec(f.Version) : null;
  const scripts = ['preinst', 'postinst', 'prerm', 'postrm', 'config', 'triggers'].filter((s) => cIdx.has(s)).map((s) => {
    const b = cIdx.get(s)!.read(), t = b.toString('utf8'), first = t.split('\n')[0];
    return { script: s, interpreteur: first.startsWith('#!') ? first.slice(2).trim() : s === 'triggers' ? '(déclarations de déclencheurs)' : 'aucune ligne #!', taille: b.length, sha256: sha256(b), notables: NOTABLE.filter(([re]) => re.test(t)).map(([, w]) => w) };
  });
  const conffiles = cIdx.get('conffiles') ? cIdx.get('conffiles')!.read().toString('utf8').split('\n').map((l) => l.trim()).filter(Boolean) : null;
  const md5 = new Map<string, string>();
  if (cIdx.get('md5sums')) for (const l of cIdx.get('md5sums')!.read().toString('utf8').split('\n')) { const m = /^([0-9a-f]{32})\s+(.+)$/.exec(l.trim()); if (m) md5.set(clean(m[2]), m[1]); }
  // Fichiers installés : inventaire, setuid/setgid, liens, et vérification contre md5sums
  const data = open(datName), files: any = { fichiers: 0, dossiers: 0, liens: 0, octets: 0 }, special: string[] = [], mism: string[] = [], absentFromList: string[] = [];
  let checked = 0, matched = 0;
  const seen = new Set<string>();
  for (const e of data?.entries ?? []) {
    const p = clean(e.path);
    if (e.dir) { files.dossiers++; continue; }
    if (e.link !== undefined) { files.liens++; continue; }
    files.fichiers++; files.octets += e.size;
    if (e.mode !== undefined && e.mode & 0o6000) special.push(`${p} (${[e.mode & 0o4000 && 'setuid', e.mode & 0o2000 && 'setgid'].filter(Boolean).join('+')}, mode ${(e.mode & 0o7777).toString(8)})`);
    seen.add(p);
    const want = md5.get(p);
    if (!md5.size) continue;
    if (!want) { absentFromList.push(p); continue; }
    if (checked >= max) continue;
    checked++;
    try { if (createHash('md5').update(e.read()).digest('hex') === want) matched++; else mism.push(p); } catch { mism.push(`${p} (illisible)`); }
  }
  const listedMissing = [...md5.keys()].filter((p) => !seen.has(p));
  if (checked >= max && md5.size > max) limits.push(`${max} fichiers vérifiés au plus contre md5sums`);
  return {
    format: 'paquet Debian (.deb)', conteneur: { magie: '!<arch>', membres: members, debian_binary: db ? db.read().toString('latin1').trim() : null },
    controle: Object.keys(f).length ? {
      paquet: f.Package ?? null, version: f.Version ?? null, ...(ver ? { epoque: ver[1] ? Number(ver[1]) : 0, amont: ver[2], revision: ver[3] ?? null } : {}), architecture: f.Architecture ?? null, mainteneur: f.Maintainer ?? null,
      source: f.Source ?? null, section: f.Section ?? null, priorite: f.Priority ?? null, taille_installee_kio: f['Installed-Size'] ? Number(f['Installed-Size']) : null, multi_arch: f['Multi-Arch'] ?? null, essentiel: f.Essential === 'yes' || null, page: f.Homepage ?? null,
      description: f.Description ? f.Description.split('\n')[0] : null,
      relations: Object.fromEntries(RELS.filter((k) => f[k]).map((k) => [k, debRelations(f[k])])),
      autres_champs: Object.keys(f).filter((k) => !['Package', 'Version', 'Architecture', 'Maintainer', 'Source', 'Section', 'Priority', 'Installed-Size', 'Multi-Arch', 'Essential', 'Homepage', 'Description', ...RELS].includes(k)),
    } : 'fichier control introuvable',
    scripts_de_mainteneur: scripts.length ? scripts : 'aucun',
    conffiles: conffiles ? { nombre: conffiles.length, liste: conffiles.slice(0, 50) } : null,
    md5sums: md5.size ? { entrees: md5.size, verifies: checked, conformes: matched, differents: mism.slice(0, 50), absents_de_la_liste: absentFromList.length, listes_mais_absents: listedMissing.slice(0, 50) } : null,
    donnees: data ? { ...files, setuid_setgid: special } : null,
    alertes: [...(mism.length ? [`${mism.length} fichier(s) qui ne correspondent pas à md5sums (contenu modifié)`] : []), ...(listedMissing.length ? [`${listedMissing.length} fichier(s) listés dans md5sums mais absents du paquet`] : []), ...(scripts.some((s) => s.notables.length) ? ['scripts de mainteneur aux commandes notables (exécutés en root à l’installation)'] : []), ...(special.length ? [`${special.length} fichier(s) setuid/setgid`] : [])],
    limites: [...limits, 'signature du paquet non vérifiée (les .deb ne sont pas signés ; c’est le dépôt qui l’est)'],
  };
}

// ───── VS Code (.vsix) ─────
const EXEC = (b: Uint8Array) => (b[0] === 0x4d && b[1] === 0x5a) || (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) || [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0);
/** Extension VS Code : identités (manifeste VSIX et package.json, et leurs désaccords), moteur, plateforme, points
 *  d'entrée résolus, activation (« * » et onStartupFinished signalés), contributions, dépendances, espaces de travail
 *  non approuvés ou virtuels, API proposées, contenu par nature, code natif et scripts hachés, fichiers de signature. */
export function vsixReport(z: Archive): any {
  const idx = new Map(z.entries.filter((e) => !e.dir).map((e) => [clean(e.path), e] as const)), limits: string[] = [];
  const read = (p: string) => { try { return idx.get(p)?.read().toString('utf8'); } catch { limits.push(`${p} illisible`); return undefined; } };
  const man = read('extension.vsixmanifest'), pj = read('extension/package.json');
  let j: any = null;
  try { j = pj ? JSON.parse(pj) : null; } catch { limits.push('extension/package.json n’est pas du JSON valide'); }
  if (!man) limits.push('extension.vsixmanifest absent');
  if (!pj) limits.push('extension/package.json absent');
  const attr = (k: string) => man ? new RegExp(`<Identity[^>]*\\b${k}="([^"]*)"`).exec(man)?.[1] ?? null : null;
  const mid = { id: attr('Id'), version: attr('Version'), editeur: attr('Publisher'), plateforme: attr('TargetPlatform') };
  const pid = j ? { id: j.name ?? null, version: j.version ?? null, editeur: j.publisher ?? null } : null;
  const disagree = pid ? (['id', 'version', 'editeur'] as const).filter((k) => mid[k] && pid[k] && String(mid[k]).toLowerCase() !== String(pid[k]).toLowerCase()) : [];
  // Points d'entrée : main (Node) et browser (web), résolus comme le chargeur (.js ajouté, index.js d'un dossier)
  const resolve = (p?: string) => { if (!p) return null; const base = clean(join('extension', p).replace(/\\/g, '/')), c = [base, `${base}.js`, `${base}/index.js`].find((q) => idx.has(q)); return { declare: p, ...(c ? { fichier: c } : { anomalie: 'ne mène à aucun fichier de l’extension' }) }; };
  const act: string[] = j?.activationEvents ?? [];
  const contributes = j?.contributes ? Object.fromEntries(Object.entries(j.contributes).map(([k, v]) => [k, Array.isArray(v) ? v.length : v && typeof v === 'object' ? Object.keys(v).length : 1])) : {};
  // Contenu par nature ; empreintes des binaires natifs, wasm, exécutables, scripts shell et archives imbriquées
  const kinds: Record<string, number> = {}, hashed: any[] = [], encrypted: string[] = [];
  for (const e of z.entries) {
    if (e.dir) continue;
    const p = clean(e.path), ext = /\.([^./]+)$/.exec(p)?.[1]?.toLowerCase() ?? '(sans extension)';
    kinds[ext] = (kinds[ext] ?? 0) + 1;
    if (e.encrypted) { encrypted.push(p); continue; }
    const risky = /\.(node|wasm|exe|dll|so|dylib|sh|bash|ps1|bat|cmd|jar|zip|vsix|tgz|gz)$/i.test(p);
    if (!risky && e.size > 16 << 20) continue;
    let b: Buffer | undefined;
    try { if (risky || e.size >= 4) b = e.read(); } catch { limits.push(`${p} illisible`); continue; }
    if (b && (risky || EXEC(b))) hashed.push({ fichier: p, nature: /\.node$/i.test(p) ? 'module natif Node' : /\.wasm$/i.test(p) ? 'WebAssembly' : EXEC(b) ? 'exécutable' : /\.(sh|bash|ps1|bat|cmd)$/i.test(p) ? 'script' : 'archive imbriquée', taille: b.length, sha256: sha256(b) });
  }
  const sig = [...idx.keys()].filter((k) => /^\.signature\.(p7s|manifest|sig)$/i.test(k));
  return {
    format: 'extension VS Code (.vsix)', identite_manifeste: mid, identite_package_json: pid, ...(disagree.length ? { desaccords: disagree } : {}),
    moteur_vscode: j?.engines?.vscode ?? null, nom_affiche: j?.displayName ?? null, description: j?.description ?? null,
    points_entree: { node: resolve(j?.main), web: resolve(j?.browser) },
    activation: { evenements: act, immediate: act.filter((a) => a === '*' || a === 'onStartupFinished') },
    contributions: contributes, dependances: j?.extensionDependencies ?? [], pack: j?.extensionPack ?? [],
    espaces_non_approuves: j?.capabilities?.untrustedWorkspaces ?? null, espaces_virtuels: j?.capabilities?.virtualWorkspaces ?? null, api_proposees: j?.enabledApiProposals ?? [],
    ressources: man ? [...man.matchAll(/<Asset\s+Type="([^"]+)"\s+Path="([^"]+)"/g)].map((m) => ({ type: m[1], chemin: m[2] })) : [],
    contenu: { fichiers: z.entries.filter((e) => !e.dir).length, par_nature: kinds }, natif_et_scripts: hashed, chiffres: encrypted, fichiers_de_signature: sig.length ? sig : 'absents',
    alertes: [...(act.some((a) => a === '*') ? ['activation « * » : l’extension démarre avec l’éditeur, sans condition'] : []), ...(hashed.some((h) => h.nature !== 'archive imbriquée') ? ['code natif, WebAssembly ou scripts embarqués'] : []), ...(disagree.length ? ['identités du manifeste et de package.json en désaccord'] : [])],
    limites: [...limits, 'fichiers de signature signalés, non vérifiés'],
  };
}

// ───── Images OCI et docker save ─────
interface BlobSource { has(digest: string): boolean; size(digest: string): number | undefined; read(digest: string): Buffer; hash(digest: string, algo: 'sha256' | 'sha512'): string; list(): string[]; json(path: string): any; symlink?(digest: string): boolean }
const MT_INDEX = /^application\/vnd\.(?:oci\.image\.index\.v1\+json|docker\.distribution\.manifest\.list\.v2\+json)$/, MT_MANIFEST = /^application\/vnd\.(?:oci\.image\.manifest\.v1\+json|docker\.distribution\.manifest\.v2\+json)$/;
const KNOWN_MT = /^application\/vnd\.(?:oci\.image\.(?:index|manifest|config|layer)|docker\.(?:distribution|container\.image)|oci\.empty|in-toto|dev\.sigstore|cncf\.helm|oci\.artifact)/;
const SECRETISH = /(?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|auth)/i;
/** Disposition OCI (dossier ou archive) : index et index imbriqués, manifestes, configuration (utilisateur, variables,
 *  commandes, ports, volumes, étiquettes, historique), couches, et chaque blob présent vérifié (SHA-256 ou SHA-512,
 *  taille) ; blobs manquants, en trop, liens, types inconnus signalés. */
export function ociReport(src: BlobSource, o: { envValues?: boolean; maxDepth?: number } = {}): any {
  const findings: string[] = [], indexes: any[] = [], images: any[] = [], referenced = new Set<string>(), checked = new Map<string, string>();
  const layout = (() => { try { return src.json('oci-layout'); } catch { return null; } })();
  const verify = (d: any) => {
    const digest = String(d.digest ?? ''), m = /^(sha256|sha512):([0-9a-f]+)$/.exec(digest);
    referenced.add(digest);
    if (checked.has(digest)) return checked.get(digest)!;
    let r: string;
    if (!m) { r = 'algorithme non pris en charge'; findings.push(`empreinte ${digest} : algorithme non pris en charge`); }
    else if (!src.has(digest)) { r = 'absent'; findings.push(`blob ${digest.slice(0, 19)}… référencé mais absent`); }
    else if (src.symlink?.(digest)) { r = 'lien symbolique (non suivi)'; findings.push(`blob ${digest.slice(0, 19)}… est un lien symbolique`); }
    else {
      const size = src.size(digest), ok = src.hash(digest, m[1] as 'sha256' | 'sha512') === m[2];
      r = ok && (d.size === undefined || size === d.size) ? 'vérifié' : !ok ? 'EMPREINTE FAUSSE' : `TAILLE FAUSSE (${size} au lieu de ${d.size})`;
      if (r !== 'vérifié') findings.push(`blob ${digest.slice(0, 19)}… : ${r}`);
    }
    if (d.mediaType && !KNOWN_MT.test(d.mediaType)) findings.push(`type de média inconnu : ${d.mediaType}`);
    checked.set(digest, r);
    return r;
  };
  const manifest = (d: any, depth: number) => {
    const state = verify(d);
    if (state !== 'vérifié') return;
    let doc: any;
    try { doc = JSON.parse(src.read(d.digest).toString('utf8')); } catch { findings.push(`${d.digest.slice(0, 19)}… : JSON illisible`); return; }
    if (MT_INDEX.test(doc.mediaType ?? d.mediaType ?? '') || Array.isArray(doc.manifests)) {
      indexes.push({ digest: d.digest, entrees: (doc.manifests ?? []).length, profondeur: depth });
      if (depth >= (o.maxDepth ?? 4)) { findings.push(`index imbriqué au-delà de ${o.maxDepth ?? 4} niveaux : non suivi`); return; }
      for (const m of doc.manifests ?? []) manifest(m, depth + 1);
      return;
    }
    const cfgState = doc.config ? verify(doc.config) : 'absente';
    let cfg: any = null;
    if (cfgState === 'vérifié') { try { cfg = JSON.parse(src.read(doc.config.digest).toString('utf8')); } catch { findings.push('configuration illisible'); } }
    const c = cfg?.config ?? {}, env: string[] = c.Env ?? [];
    images.push({
      manifeste: d.digest, plateforme: d.platform ? `${d.platform.os}/${d.platform.architecture}${d.platform.variant ? '/' + d.platform.variant : ''}` : cfg ? `${cfg.os}/${cfg.architecture}${cfg.variant ? '/' + cfg.variant : ''}` : null,
      cree: cfg?.created ?? null, auteur: cfg?.author ?? null, utilisateur: c.User || '(root par défaut)',
      variables: env.map((v) => { const k = v.split('=')[0]; return o.envValues === false ? k : v; }), variables_sensibles: env.map((v) => v.split('=')[0]).filter((k) => SECRETISH.test(k)),
      point_entree: c.Entrypoint ?? null, commande: c.Cmd ?? null, dossier: c.WorkingDir || null, ports: Object.keys(c.ExposedPorts ?? {}), volumes: Object.keys(c.Volumes ?? {}), etiquettes: c.Labels ?? {}, signal_arret: c.StopSignal ?? null,
      diff_ids: cfg?.rootfs?.diff_ids ?? [], historique: (cfg?.history ?? []).map((h: any) => ({ cree: h.created, par: String(h.created_by ?? '').replace(/^\/bin\/sh -c #\(nop\)\s*/, '').slice(0, 240), ...(h.empty_layer ? { sans_couche: true } : {}) })),
      couches: (doc.layers ?? []).map((l: any) => ({ digest: l.digest, type: l.mediaType, taille: l.size, etat: verify(l) })),
      configuration: cfgState, annotations: { ...(d.annotations ?? {}), ...(doc.annotations ?? {}) },
    });
  };
  const index = (() => { try { return src.json('index.json'); } catch { return null; } })();
  if (index) { indexes.push({ digest: 'index.json', entrees: (index.manifests ?? []).length, profondeur: 0 }); for (const m of index.manifests ?? []) manifest(m, 1); }
  const unref = src.list().filter((d) => !referenced.has(d));
  if (unref.length) findings.push(`${unref.length} blob(s) présents mais référencés par rien`);
  const alerts = images.flatMap((i) => [...(i.utilisateur === '(root par défaut)' || /^(?:0|root)(?::|$)/.test(i.utilisateur) ? [`${i.plateforme ?? 'image'} : s’exécute en root`] : []), ...(i.variables_sensibles.length ? [`${i.plateforme ?? 'image'} : variables d’apparence secrète (${i.variables_sensibles.join(', ')})`] : []), ...(i.historique.some((h: any) => /\b(?:curl|wget)\b[^|]*\|\s*(?:ba)?sh\b/.test(h.par)) ? [`${i.plateforme ?? 'image'} : script téléchargé puis exécuté pendant la construction`] : [])]);
  return { format: 'image OCI', version_disposition: layout?.imageLayoutVersion ?? null, index: indexes, images, blobs: { references: referenced.size, verifies: [...checked.values()].filter((v) => v === 'vérifié').length, non_references: unref.slice(0, 50) }, constats: findings, alertes: alerts };
}
/** Source de blobs : archive (tar de disposition OCI) ou dossier. */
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
    list: () => { const out: string[] = []; try { for (const a of readdirSync(join(root, 'blobs'))) for (const h of readdirSync(join(root, 'blobs', a))) out.push(`${a}:${h}`); } catch { /* pas de blobs */ } return out; },
    json: (p) => JSON.parse(readFileSync(join(root, p), 'utf8')),
  };
}
/** Archive « docker save » : manifest.json, configuration et couches (tar), empreintes des couches non déclarées. */
export function dockerSaveReport(z: Archive): any {
  const idx = new Map(z.entries.filter((e) => !e.dir).map((e) => [clean(e.path), e] as const)), man = JSON.parse(idx.get('manifest.json')!.read().toString('utf8')) as any[];
  return {
    format: 'image docker save', images: man.map((m) => {
      let cfg: any = null;
      try { cfg = JSON.parse(idx.get(clean(m.Config))!.read().toString('utf8')); } catch { /* configuration absente */ }
      const c = cfg?.config ?? {}, env: string[] = c.Env ?? [];
      return {
        etiquettes: m.RepoTags ?? [], plateforme: cfg ? `${cfg.os}/${cfg.architecture}` : null, cree: cfg?.created ?? null, utilisateur: c.User || '(root par défaut)', variables: env, variables_sensibles: env.map((v) => v.split('=')[0]).filter((k) => SECRETISH.test(k)),
        point_entree: c.Entrypoint ?? null, commande: c.Cmd ?? null, ports: Object.keys(c.ExposedPorts ?? {}), etiquettes_image: c.Labels ?? {},
        historique: (cfg?.history ?? []).map((h: any) => ({ cree: h.created, par: String(h.created_by ?? '').replace(/^\/bin\/sh -c #\(nop\)\s*/, '').slice(0, 240) })),
        couches: (m.Layers ?? []).map((l: string, i: number) => { const e = idx.get(clean(l)), diff = cfg?.rootfs?.diff_ids?.[i]; if (!e) return { couche: l, etat: 'absente' }; let h: string | null = null; if (diff) { try { const b = e.read(), raw = b[0] === 0x1f && b[1] === 0x8b ? gunzipSync(b) : b; h = `sha256:${sha256(raw)}`; } catch { h = null; } } return { couche: l, taille: e.size, ...(diff ? { diff_id: diff, etat: h === null ? 'illisible : diff_id non recalculé' : h === diff ? 'vérifiée (diff_id)' : 'DIFF_ID FAUX (contenu modifié)' } : {}) }; }),
      };
    }),
  };
}
/** Une archive est-elle une disposition OCI ou un docker save ? */
export const ociKind = (z: Archive): 'oci' | 'docker' | null => { const n = new Set(z.entries.map((e) => clean(e.path))); return n.has('index.json') && [...n].some((p) => p.startsWith('blobs/')) ? 'oci' : n.has('manifest.json') && [...n].some((p) => /\.json$/.test(p)) ? 'docker' : null; };

// ───── Paquet d'installation macOS (« flat package », xar) ─────
/** Ce que font souvent les scripts d'installation malveillants : téléchargement, exécution détournée, persistance. */
const PKG_RISK: [RegExp, string][] = [
  [/\b(curl|wget)\b[^\n]*https?:\/\//, 'téléchargement'], [/\bosascript\b/, 'AppleScript'], [/\blaunchctl\s+(load|bootstrap|submit)/, 'service launchd chargé'],
  [/\/Library\/Launch(Agents|Daemons)\//, 'persistance launchd'], [/\bbase64\s+(-d|--decode|-D)\b/, 'décodage base64'], [/\b(python3?|perl|ruby)\s+-[ce]\b/, 'interpréteur en ligne'],
  [/\b(bash|sh|zsh)\s+-c\b/, 'shell en ligne'], [/\bchmod\s+[+0-7]*[x7]/, 'rendu exécutable'], [/\bxattr\s+-[dr]+\s+com\.apple\.quarantine/, 'quarantaine retirée'],
  [/\bspctl\s+--master-disable|\bcsrutil\b/, 'protections système'], [/\/tmp\/|\/private\/tmp\//, 'fichiers temporaires'], [/\bsudo\b|\bsetuid\b|chmod\s+[0-7]*4[0-7]{3}/, 'privilèges'],
  [/\bdscl\b[^\n]*-create/, 'compte créé'], [/\bsecurity\s+(add-trusted-cert|import)/, 'certificat de confiance ajouté'], [/\bkillall\b|\bpkill\b/, 'processus arrêtés'],
];
export function macPkgReport(z: Archive, file: Buffer): any {
  const byPath = new Map(z.entries.map((e) => [clean(e.path), e])), read = (p: string) => { const e = byPath.get(p); try { return e && !e.dir ? e.read() : undefined; } catch { return undefined; } };
  const notes: string[] = [];
  const xml = (p: string) => { const d = read(p); return d ? parseXml(d.toString('utf8')) : undefined; };
  const attrs = (n: XNode | undefined) => n?.attrs ?? {};
  // Distribution (paquet produit) : titre, références de composants, contrôles d'installation en JavaScript
  const dist = xml('Distribution');
  let distribution: any;
  if (dist) {
    const all = [...walkXml(dist)], refs = all.filter((n) => n.name === 'pkg-ref'), scripts = all.filter((n) => n.name === 'script').map((n) => n.text).join('\n');
    const checks = all.filter((n) => n.name === 'installation-check' || n.name === 'volume-check').map((n) => `${n.name}${n.attrs.script ? ` → ${n.attrs.script}` : ''}`);
    distribution = {
      titre: all.find((n) => n.name === 'title')?.text.trim(), options: attrs(all.find((n) => n.name === 'options')), os_minimum: all.find((n) => n.name === 'os-version')?.attrs.min,
      composants: refs.filter((r) => r.text.trim()).map((r) => ({ id: r.attrs.id, version: r.attrs.version, kio: r.attrs.installKBytes, chemin: r.text.trim() })),
      ...(checks.length ? { controles: checks } : {}),
      ...(scripts.trim() ? { javascript: { octets: Buffer.byteLength(scripts), commandes_systeme: [...scripts.matchAll(/system\.run(?:Once)?\s*\(([^)]{0,200})\)/g)].map((m) => m[1].trim()), fonctions: [...scripts.matchAll(/function\s+(\w+)/g)].map((m) => m[1]) } } : {}),
    };
  }
  // Composants : PackageInfo, scripts (pré/post-installation), contenu (Payload), nomenclature (Bom)
  const comps = [...byPath.keys()].filter((p) => /(^|\/)PackageInfo$/.test(p)).map((p) => p.replace(/\/?PackageInfo$/, ''));
  const components = comps.map((dir) => {
    const at = (n: string) => (dir ? `${dir}/${n}` : n), pi = xml(at('PackageInfo')), root = pi && pi.name === 'pkg-info' ? pi : pi?.children.find((c) => c.name === 'pkg-info') ?? pi;
    const sc = root?.children.find((c) => c.name === 'scripts'), declared = (sc?.children ?? []).map((c) => `${c.name} ${c.attrs.file ?? ''}`.trim());
    const out: any = { chemin: dir || '(racine)', identifiant: root?.attrs.identifier, version: root?.attrs.version, emplacement: root?.attrs['install-location'], droits: root?.attrs.auth, ...(root?.attrs['postinstall-action'] ? { apres_installation: root.attrs['postinstall-action'] } : {}), scripts_declares: declared, bundles: [...walkXml(root ?? { name: '', attrs: {}, children: [], text: '' })].filter((n) => n.name === 'bundle').map((n) => `${n.attrs.id} ${n.attrs.CFBundleShortVersionString ?? n.attrs.CFBundleVersion ?? ''}`.trim()) };
    const scripts = read(at('Scripts'));
    if (scripts) {
      const sa = openNested(scripts, 'Scripts');
      if (!sa) notes.push(`${at('Scripts')} : archive de scripts illisible`);
      else out.scripts = sa.entries.filter((e) => !e.dir).map((e) => {
        let d: Buffer; try { d = e.read(); } catch { return { fichier: clean(e.path), lecture: 'impossible' }; }
        const t = d.subarray(0, 1 << 20).toString('latin1'), risks = PKG_RISK.filter(([r]) => r.test(t)).map(([, n]) => n);
        return { fichier: clean(e.path), taille: d.length, sha256: sha256(d), ...(t.startsWith('#!') ? { interpreteur: t.slice(2, t.indexOf('\n') < 0 ? 200 : t.indexOf('\n')).trim() } : {}), ...(risks.length ? { a_examiner: risks } : {}) };
      });
    }
    const payload = read(at('Payload'));
    if (payload) {
      const pa = openNested(payload, 'Payload');
      if (pa) { const files = pa.entries.filter((e) => !e.dir); out.contenu = { fichiers: files.length, octets: files.reduce((t, e) => t + (e.size || 0), 0), executables: files.filter((e) => e.mode !== undefined && e.mode & 0o111 && !e.link).length, premiers: files.slice(0, 15).map((e) => clean(e.path)) }; }
      else out.contenu = { octets_compresses: payload.length, lecture: 'format de Payload non reconnu' };
    }
    out.nomenclature = byPath.has(at('Bom')) ? 'présente' : 'absente';
    return out;
  });
  // Signature de la table des matières xar : certificats, accord de l'empreinte, signature RSA vérifiée
  const sig: any = {};
  try {
    const hs = file.readUInt16BE(4), cl = Number(file.readBigUInt64BE(8)), tocz = file.subarray(hs, hs + cl), heap = hs + cl, toc = parseXml(inflateSync(tocz).toString('utf8'));
    const all = [...walkXml(toc)], ck = all.find((n) => n.name === 'checksum' && n.children.some((c) => c.name === 'offset')), num = (n: XNode | undefined, k: string) => Number(n?.children.find((c) => c.name === k)?.text.trim() ?? NaN);
    if (ck) {
      const algo = (ck.attrs.style ?? 'sha1').toLowerCase(), o = num(ck, 'offset'), n = num(ck, 'size'), stored = file.subarray(heap + o, heap + o + n), comp = createHash(algo === 'sha256' ? 'sha256' : algo === 'md5' ? 'md5' : 'sha1').update(tocz).digest();
      sig.empreinte_table = { algorithme: algo, accord: stored.equals(comp) };
      if (!stored.equals(comp)) notes.push('empreinte de la table des matières en désaccord : paquet modifié ou abîmé');
      const s = all.find((x) => x.name === 'signature'), xs = all.find((x) => x.name === 'x-signature');
      if (s) {
        const certs = [...walkXml(s)].filter((x) => x.name === 'X509Certificate').map((x) => Buffer.from(x.text.replace(/\s/g, ''), 'base64'));
        const chain = certs.map((d) => { try { return certInfo(d); } catch { return null; } }).filter(Boolean) as any[];
        sig.style = s.attrs.style; sig.chaine = chain.map((c) => ({ sujet: c.subject, emetteur: c.issuer, debut: c.notBefore, fin: c.notAfter, sha256: c.sha256 }));
        const so = num(s, 'offset'), sn = num(s, 'size'), sv = file.subarray(heap + so, heap + so + sn);
        if (certs[0] && sv.length) {
          try {
            const plain = publicDecrypt({ key: new X509Certificate(certs[0]).publicKey, padding: constants.RSA_PKCS1_PADDING }, sv);
            sig.signature_rsa = plain.subarray(plain.length - comp.length).equals(comp) ? 'valide (l’empreinte signée est celle de la table)' : 'invalide (empreinte signée différente)';
          } catch { sig.signature_rsa = 'invalide (déchiffrement impossible avec la clé du certificat)'; }
        }
        sig.remarque = 'chaîne lue, ni révocation ni confiance système vérifiées hors ligne';
      } else sig.signature = 'aucune (paquet non signé)';
      if (xs) sig.signature_cms = `présente (${xs.attrs.style ?? 'CMS'})`;
    }
  } catch (e: any) { notes.push(`signature illisible : ${e.message}`); }
  return { format: 'paquet d’installation macOS (flat package)', signature: sig, ...(notes.length ? { remarques: notes } : {}), ...(distribution ? { distribution } : {}), composants: components };
}
