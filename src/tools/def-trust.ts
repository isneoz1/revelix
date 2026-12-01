// Confiance et inventaire : signatures de code vérifiées, inventaire logiciel (SBOM) et vulnérabilités connues,
// empreintes d'API des codes d'injection.
import { existsSync, readdirSync, statSync } from 'node:fs';
import { readCapped } from '../util/files.ts';
import { basename, join, relative } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import type { Ctx, Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET } from './def-session.ts';
import { verifyAuthenticode, verifyMachO, verifyKernelModule, verifyByCatalog, verifyCatalog, defaultCatalogDir, type SigReport } from '../native/codesign.ts';
import { versionStrings, archiveComponents, dirComponents, nativeComponents, openNested, dedupe, cyclonedx, spdx, osvLookup, exploitInfo, cmpVer, sysCmp, cvesOf, vulnKey, faultsOf, type Component, type Vuln } from '../native/sbom.ts';
import { hashTable, trivial, ALGOS } from '../native/apihash.ts';
import { openArchive } from '../archive/archive.ts';
import { Apk, jarSignature } from '../mobile/apk.ts';
import { fatSlices, isFat } from '../formats/macho.ts';
import { peVersion } from '../formats/pe.ts';
import { analyzeRust } from '../rust/info.ts';
import { goInfo } from '../native/go.ts';
import { DotNet } from '../managed/dotnet.ts';
import { disassemble } from '../native/disasm.ts';
import { writeNew } from '../util/write.ts';

const ZIPLIKE = /^(?:zip|jar|apk|aab|aar|war|ear|xapk|apks|ipa|nupkg|whl|egg|crx|xpi|vsix|appx|msix)$/;
function zipOf(x: Target): ReturnType<typeof openArchive> | null {
  if (x.data.length < 4 || x.data[0] !== 0x50 || x.data[1] !== 0x4b) return null;
  try { return openArchive(x.data, 'zip', x.name); } catch { return null; }
}

// ───── verify_signature ─────
/** Signature par catalogue d'un fichier qui n'en porte pas (fichiers système Windows) ; null sans magasin de catalogues. */
function byCatalog(x: Target, catDir: string | undefined, pe: Parameters<typeof verifyByCatalog>[1]): SigReport | 'absent' | null {
  if (!catDir || !existsSync(catDir)) return null;
  return verifyByCatalog(x.data, pe, catDir) ?? 'absent';
}
function verifyTarget(x: Target, catDir?: string): { format: string; signatures: SigReport[] | any } {
  const b = x.data;
  if (b[0] === 0x4d && b[1] === 0x5a && x.isNative && x.program.pe) {
    const r = verifyAuthenticode(x.program.file, x.program.pe);
    if (r.length) return { format: 'PE (Authenticode)', signatures: r };
    // Pas de signature dans le fichier : les fichiers système de Windows sont signés par catalogue
    const c = byCatalog(x, catDir, x.program.pe);
    if (c && c !== 'absent') return { format: 'PE (Authenticode, signature par catalogue)', signatures: [c] };
    let ms = false;
    try { ms = /^Microsoft/i.test(peVersion(x.program.file, x.program.pe).CompanyName ?? ''); } catch { /* sans ressource de version */ }
    return {
      format: 'PE (Authenticode)',
      signatures: [c === 'absent'
        ? { type: 'Authenticode', verdict: ms ? 'ABSENT DES CATALOGUES : fichier annoncé de Microsoft mais listé dans aucun catalogue de ce système (modifié, ou d’une autre version de Windows)' : 'non signé (ni signature dans le fichier, ni catalogue de ce système)' }
        : { type: 'Authenticode', verdict: 'non signé dans le fichier', remarque: 'les fichiers système Windows sont signés par catalogue (.cat) : catalogs=<dossier CatRoot> les vérifie hors de Windows' }],
    };
  }
  // Catalogue Windows lui-même
  if (b[0] === 0x30) { try { const cat = verifyCatalog(Buffer.from(b.buffer, b.byteOffset, b.byteLength)); if (cat) return { format: 'catalogue Windows (.cat)', signatures: [cat] }; } catch { /* pas un catalogue */ } }
  if (isFat(b)) return { format: 'Mach-O universel', signatures: fatSlices(b).map((s) => ({ tranche: s.arch, ...(verifyMachO(b.subarray(s.off, s.off + s.size)) ?? { verdict: 'tranche illisible' }) })) };
  const mo = verifyMachO(b);
  if (mo) return { format: 'Mach-O', signatures: [mo] };
  const ko = verifyKernelModule(b);
  if (ko) return { format: 'module du noyau Linux', signatures: [ko] };
  if (b[0] === 0x7f && b[1] === 0x45) return { format: 'ELF', signatures: [{ type: 'ELF', verdict: 'non signé (ELF n’a pas de signature standard en dehors des modules du noyau)' }] };
  const z = zipOf(x);
  if (z) {
    // APK : schémas v2, v3 et v3.1 (bloc de signature avant le répertoire central), en plus de la signature JAR v1
    const apkBlocks = /^(?:apk|apks)$/.test(x.ident.type) || z.entries.some((e) => e.path === 'AndroidManifest.xml') ? apkSchemes(x) : [];
    const j = jarSignature(z), fmt = apkBlocks.length ? `APK (schémas ${[...(j === 'absente' ? [] : ['v1']), ...apkBlocks.map((q) => q.type.replace('APK ', ''))].join(', ')})` : `archive ${x.ident.type} (signature JAR v1)`;
    if (j === 'absente') return { format: apkBlocks.length ? fmt : `archive ${x.ident.type} (signature JAR v1)`, signatures: apkBlocks.length ? apkBlocks : [{ type: 'JAR v1', verdict: 'non signé (ni v1 ni bloc de signature APK)' }] };
    // Présentation commune : verdict d'abord, puis le détail de chaque bloc de signature
    const sigs = (j.signatures ?? []) as any[], cryptoOk = (q: any) => !q.erreur && [q.signature].flat().every((w: string) => /signature valide/.test(w));
    const tampered = (j.fichiers_modifies?.length ?? 0) + (j.fichiers_absents?.length ?? 0);
    return {
      format: fmt,
      signatures: [...apkBlocks, ...sigs.map((q) => {
        const manBad = /^DIFFÉRENT/.test(q.manifeste ?? ''), unsigned = [...(j.hors_manifeste ?? []), ...(q.hors_signature ?? [])];
        return {
          type: 'JAR v1',
          verdict: tampered || manBad ? `ARCHIVE MODIFIÉE après la signature${manBad && !tampered ? ' (manifeste)' : ''}` : cryptoOk(q) ? `signature valide, ${j.fichiers_intacts - (q.nb_hors_signature ?? 0)} fichiers intacts` : `signature INVALIDE${q.erreur ? ` (${q.erreur})` : ''}`,
          integrite: tampered ? `modifiés : ${[...(j.fichiers_modifies ?? []), ...(j.fichiers_absents ?? []).map((f: string) => `${f} (absent)`)].slice(0, 10).join(', ')}${tampered > 10 ? ` … (${tampered} en tout)` : ''}` : manBad ? `manifeste ${q.manifeste.replace(/^DIFFÉRENT/, 'différent de celui qui a été signé')}` : `${j.fichiers_intacts - (q.nb_hors_signature ?? 0)} fichiers conformes au manifeste signé${unsigned.length ? ` ; ${(j.hors_manifeste?.length ?? 0) + (q.nb_hors_signature ?? 0)} fichier(s) non couverts par la signature v1 : ${unsigned.slice(0, 5).join(', ')}` : ''}`,
          signature: [q.signature ?? q.erreur].flat().join(' ; '), bloc: q.fichier, manifeste: q.manifeste,
          ...(q.certificat ? { signataire: q.certificat.sujet, validite: `certificat du ${String(q.certificat.du).slice(0, 10)} au ${String(q.certificat.au).slice(0, 10)}`, empreinte_certificat: q.certificat.sha256 } : {}),
        };
      })],
      ...(j.limites ? { limites: j.limites } : {}),
    };
  }
  // Fichier quelconque (INF, script…) listé par son empreinte dans un catalogue Windows
  const c = byCatalog(x, catDir, null);
  if (c && c !== 'absent') return { format: `${x.ident.type} (signature par catalogue)`, signatures: [c] };
  return { format: x.ident.type, signatures: [{ verdict: 'format sans signature de code reconnue' }] };
}
/** Schémas de signature APK v2, v3 et v3.1 : un verdict par signataire (empreintes du contenu et signature contrôlées). */
function apkSchemes(x: Target): any[] {
  let r: any;
  try { r = new Apk(Buffer.from(x.data.buffer, x.data.byteOffset, x.data.byteLength)).signatures(); } catch (e: any) { return [{ type: 'APK v2/v3', verdict: `bloc de signature illisible (${e.message})` }]; }
  if (!Array.isArray(r.blocs)) return [];
  return r.blocs.filter((q: any) => /^v[23]/.test(q.schema)).flatMap((q: any) => {
    if (q.erreur) return [{ type: `APK ${q.schema}`, verdict: `signature illisible (${q.erreur})` }];
    return (q.signataires ?? []).map((s: any) => {
      const sigOk = s.verifications.length > 0 && s.verifications.every((v: any) => v.signature === 'valide'), modified = s.contenu.some((d: any) => d.contenu === 'MODIFIÉ'), checked = s.contenu.filter((d: any) => /^(intact|MODIFIÉ)$/.test(d.contenu));
      return {
        type: `APK ${q.schema}`,
        verdict: modified ? 'APK MODIFIÉ après la signature' : !sigOk ? 'signature INVALIDE' : s.cle_du_certificat !== 'concordante' ? 'signature INVALIDE (clé différente de celle du certificat)' : checked.length ? 'signature valide, contenu intact' : 'signature valide, contenu non vérifié',
        integrite: s.contenu.map((d: any) => `${d.algorithme} : ${d.contenu}`).join(' ; '),
        signature: s.verifications.map((v: any) => `${v.algorithme} : ${v.signature}`).join(' ; '),
        ...(s.plage ? { plage: s.plage } : {}),
        signataire: s.certificat.sujet, validite: `certificat du ${String(s.certificat.du).slice(0, 10)} au ${String(s.certificat.au).slice(0, 10)}`, empreinte_certificat: s.certificat.sha256,
      };
    });
  });
}
function files(dir: string, max: number, out: string[] = [], depth = 0): string[] {
  if (depth > 16) return out;
  let names: string[]; try { names = readdirSync(dir); } catch { return out; }
  for (const n of names) { if (out.length >= max) break; const f = join(dir, n); let st; try { st = statSync(f); } catch { continue; } if (st.isDirectory()) files(f, max, out, depth + 1); else if (st.isFile()) out.push(f); }
  return out;
}

// ───── sbom ─────
async function inventory(x: Target, c: Ctx): Promise<{ main: Component; comps: Component[]; tools: { name: string; version: string }[]; notes: string[] }> {
  const notes: string[] = [], comps: Component[] = [], tools: { name: string; version: string }[] = [];
  const main: Component = { type: /\.(dll|so|dylib)$|^(?:dex|aar|jar)$/i.test(x.name) || x.ident.type === 'aar' ? 'library' : 'application', name: x.name, source: 'fichier analysé', where: x.name, sha256: x.sha256 };
  if (x.isNative) {
    const p = x.program;
    if (p.pe) { try { const v = peVersion(p.file, p.pe); main.version = v.ProductVersion ?? v.FileVersion ?? v['#ProductVersion'] ?? v['#FileVersion']; if (v.ProductName) main.name = `${v.ProductName}${v.OriginalFilename && v.OriginalFilename !== v.ProductName ? ` (${v.OriginalFilename})` : ''}`; if (v.CompanyName) main.group = v.CompanyName; } catch { /* sans ressource de version */ } }
    let rust: any, go: any, dotnetRefs: { name: string; version: string }[] | undefined;
    // Version légère de rust_info : crates et compilateur se lisent sans l'analyse complète des fonctions
    try { const r = analyzeRust(p); if (r.isRust) { rust = r; if (r.rustc) tools.push({ name: 'rustc', version: r.rustc }); } } catch (e: any) { notes.push(`Rust : ${e.message}`); }
    try {
      const g = goInfo(p);
      if (g) {
        go = g;
        if (g.path) main.name = `${x.name} (${g.path})`;
        const [mp, mv] = g.main.split(' ');
        if (mp && mv && mv !== '(devel)') { main.version ??= mv; main.purl = `pkg:golang/${mp}@${mv}`; }
      }
    } catch (e: any) { notes.push(`Go : ${e.message}`); }
    if (p.pe && /dotnet|\.net/i.test(`${x.ident.type} ${x.ident.desc}`)) { try { const n = new DotNet(x.data); dotnetRefs = n.references(); } catch (e: any) { notes.push(`.NET : ${e.message}`); } }
    comps.push(...nativeComponents(x, { rust, go, dotnetRefs }));
  }
  // Archives : ZIP et dérivés, TAR (images de conteneur comprises), .deb, cpio, SquashFS, et tar compressés
  const z = ZIPLIKE.test(x.ident.type) || x.ident.category === 'archive' || x.ident.category === 'filesystem' ? zipOf(x) ?? openNested(x.data, x.name) : null;
  if (z) {
    const r = archiveComponents(z, x.name);
    comps.push(...r.comps); tools.push(...r.tools); notes.push(...r.notes);
    if (r.image) main.type = 'container';
    // Paquet d'un système analysé seul : il est le composant principal (et, pour un .deb de Debian, se vérifie lui-même)
    if (r.pkg) { main.name = r.pkg.name; main.version = r.pkg.version; main.purl = r.pkg.purl; main.source = r.pkg.source; if (r.pkg.licenses) main.licenses = r.pkg.licenses; if (r.pkg.osv) main.osv = r.pkg.osv; }
  } else { const r = versionStrings(x.data, x.name); comps.push(...r.comps); tools.push(...r.tools); if (r.capped) notes.push('5 millions de chaînes lues au plus : la fin du fichier n’a pas été examinée'); }
  return { main, comps: dedupe(comps), tools: tools.filter((q, i) => tools.findIndex((r) => r.name === q.name && r.version === q.version) === i), notes };
}

/** Priorités données par la distribution (« not yet assigned » ne dit rien : non affichée). */
const URGENCY: Record<string, string> = { unimportant: 'sans importance', low: 'faible', medium: 'moyenne', high: 'haute', 'end-of-life': 'fin de vie' };
/** Pourcentage sans arrondi trompeur : 99.99 % ne devient pas 100 %, 0.04 % ne devient pas 0 %. */
const pct = (x: number) => { const v = x * 100; return `${v >= 99.95 || v < 1 ? (Math.floor(v * 100) / 100).toFixed(2) : (Math.floor(v * 10) / 10).toFixed(1)} %`; };
/** Ordre d'urgence des failles d'un composant : exploitées, puis plus probables, les « sans importance » en dernier. */
const vulnRank = (v: Vuln) => (v.kev ? 10 : 0) + (v.epss?.score ?? 0) - (v.urgency === 'unimportant' ? 5 : 0);
/** Cellules de vulnérabilités d'un composant : chaque faille (CVE et avis), la version qui corrige tout ce qui peut
 *  l'être, et la priorité (faille activement exploitée, probabilité d'exploitation). Les comptes portent sur les
 *  failles (CVE), pas sur les avis qui les regroupent. */
function vulnCells(list: Vuln[], cmp: (a: string, b: string) => number, distro = ''): Record<string, string> {
  const l = [...list].sort((m, n) => vulnRank(n) - vulnRank(m)), fx = l.flatMap((v) => v.fixed).sort(cmp);
  const total = faultsOf(l).size, open = faultsOf(l.filter((v) => !v.fixed.length)).size, fixable = total - open;
  const kev = l.filter((v) => v.kev), ep = l.filter((v) => v.epss).sort((m, n) => n.epss!.score - m.epss!.score)[0];
  return {
    // Chaque faille une fois : ses CVE, puis les avis qui la décrivent (DSA, GHSA, USN…) sauf ceux qui ne font que
    // reprendre la CVE (ALPINE-CVE-…, DEBIAN-CVE-…)
    vulnerabilites: l.map((v) => {
      const cves = cvesOf(v), adv = [v.id, ...v.aliases].filter((s) => !/(?:^|-)CVE-\d{4}-\d{4,}$/.test(s));
      const more = cves.length ? adv : adv.filter((s) => s !== v.id), urg = v.urgency && URGENCY[v.urgency] ? `priorité ${distro || 'distribution'} : ${URGENCY[v.urgency]}` : '';
      const tags = [...more, ...(urg ? [urg] : [])];
      return `${cves.length ? cves.join(', ') : v.id}${tags.length ? ` (${tags.join(', ')})` : ''}${v.kev ? ' [EXPLOITÉE]' : ''}${v.fixed.length ? ` → ${v.fixed[0]}` : ''}`;
    }).join(' ; '),
    mise_a_jour: fx.length ? `${fx[fx.length - 1]} corrige ${open ? `${fixable} faille(s) sur ${total} (${open} sans correctif publié)` : total === 1 ? 'la faille' : `les ${total} failles`}` : `aucun correctif publié (${total} faille(s))`,
    ...(kev.length ? { exploitee: kev.map((v) => `${v.kev!.cve} (catalogue KEV depuis le ${v.kev!.added}${v.kev!.ransomware ? ', utilisée par des rançongiciels' : ''})`).join(' ; ') } : {}),
    ...(ep ? { epss: `${pct(ep.epss!.score)} de probabilité d’exploitation sous 30 jours (${ep.epss!.cve}, au-dessus de ${pct(ep.epss!.percentile)} des failles notées)` } : {}),
  };
}
/** Rang d'urgence d'un composant : failles exploitées d'abord, puis la plus forte probabilité d'exploitation. */
const urgency = (l: Vuln[] | undefined) => (l?.length ? (l.some((v) => v.kev) ? 2 : 0) + Math.max(0, ...l.map((v) => v.epss?.score ?? 0)) + l.length / 1e6 : -1);

// ───── api_hashes ─────
interface Hit { at: number; where: string; value: number; algo: string; api: string; dll: string; func: string; kind: string }
function scanHashes(x: Target, c: Ctx): { hits: Hit[]; notes: string[] } {
  const tab = hashTable(), hits: Hit[] = [], notes: string[] = [], seen = new Set<string>(), imm = new Set<string>();
  const add = (at: number, where: string, v: number, func: string, kind: string) => {
    if (trivial(v)) return;
    for (const m of tab.get(v) ?? []) { const k = `${at}:${m.algo}:${m.api}`; if (seen.has(k)) continue; seen.add(k); hits.push({ at, where, value: v, algo: m.algo, api: m.api, dll: m.dll, func, kind }); }
  };
  if (x.isNative) {
    const p = x.program, an = x.analysis, fns = an.list.filter((f) => !f.isImport);
    for (let i = 0; i < fns.length; i++) {
      if (c.signal.aborted) { notes.push('recherche interrompue'); break; }
      if (i % 500 === 0) c.progress(i, fns.length, 'immédiats du code');
      const f = fns[i];
      for (const bl of f.blocks) for (const l of disassemble(p, null, bl.start, { end: bl.end })) for (const m of l.text.matchAll(/0x([0-9a-f]{5,16})/gi)) {
        const big = BigInt('0x' + m[1]), v = Number(big & 0xffffffffn);
        if (tab.has(v)) imm.add(`${an.display(f)}:${v}`);
        add(l.addr, p.fmt(l.addr), v, an.display(f), 'instruction');
      }
    }
    // Tableaux d'empreintes en données (et constantes en réserve littérale) : valeurs alignées
    for (const s of p.segs) {
      if (!s.data.length || s.name === 'HEADER') continue;
      const d = Buffer.from(s.data.buffer, s.data.byteOffset, s.data.byteLength);
      for (let o = 0; o + 4 <= d.length; o += 4) { const v = d.readUInt32LE(o); if (!tab.has(v)) continue; const f = an.containing(s.start + o), fn = f ? an.display(f) : '—'; if (s.x && imm.has(`${fn}:${v}`)) continue; /* immédiat déjà vu dans l'instruction */ add(s.start + o, p.fmt(s.start + o), v, fn, 'donnée'); }
    }
  } else {
    // Code brut (shellcode) : valeurs placées par push imm32, mov reg, imm32, cmp eax/reg, imm32 ; et valeurs alignées
    const d = x.data;
    for (let o = 0; o + 5 <= d.length; o++) {
      const op = d[o];
      let at = -1;
      if (op === 0x68 || (op >= 0xb8 && op <= 0xbf) || op === 0x3d) at = o + 1;
      else if (op === 0x81 && o + 6 <= d.length && d[o + 1] >= 0xf8) at = o + 2;
      if (at >= 0 && at + 4 <= d.length && tab.has(d.readUInt32LE(at))) { imm.add(String(at)); add(o, `0x${o.toString(16)}`, d.readUInt32LE(at), '—', 'instruction (x86)'); }
    }
    for (let o = 0; o + 4 <= d.length; o += 4) { const v = d.readUInt32LE(o); if (tab.has(v) && !imm.has(String(o))) add(o, `0x${o.toString(16)}`, v, '—', 'donnée'); }
  }
  return { hits, notes };
}

export const trustTools: Tool[] = [
  {
    name: 'verify_signature', group: 'security', title: 'Vérifier la signature', core: true,
    desc: 'Vérifie une signature de code : Authenticode des exécutables Windows (empreinte du fichier recalculée, signature contrôlée, chaîne de certificats, horodatage, signatures imbriquées), signature de code Apple (chaque page du code contre le CodeDirectory, puis le CMS), modules du noyau Linux, APK (schémas v2, v3 et v3.1 : empreintes SHA-256 et verity), archives JAR et APK v1 (comme jarsigner), et fichiers système Windows signés par catalogue (empreinte cherchée dans les quelque 5 000 catalogues du système, catalogue vérifié ; un fichier de Microsoft absent des catalogues est signalé). Dit si le fichier a été modifié après la signature. path= vérifie tout un dossier ; un fichier .cat se vérifie lui-même.',
    input: { target: TARGET, path: t.str('dossier : vérifier chaque fichier signable'), max: t.int('fichiers au plus (dossier)', { def: 2000, min: 1, max: 100000 }), catalogs: t.str('dossier de catalogues .cat (par défaut, celui de Windows : CatRoot)') },
    run: (a, c) => {
      const catDir = a.catalogs ? c.session.path(a.catalogs) : defaultCatalogDir();
      if (a.catalogs && !existsSync(catDir!)) throw new InputError(`Dossier de catalogues introuvable : ${catDir}`);
      if (!a.path) { const x = c.target(), { limites, ...r } = verifyTarget(x, catDir) as any; return { data: { fichier: x.name, ...r }, limits: limites ? [limites] : [], next: ['hashes', 'inspect view=certificates'] }; }
      const root = c.session.path(a.path);
      if (!existsSync(root) || !statSync(root).isDirectory()) throw new InputError(`Dossier introuvable : ${root}`);
      const list = files(root, a.max).filter((f) => /\.(exe|dll|sys|ocx|cpl|scr|efi|msi|mui|drv|winmd|node|dylib|so|ko|jar|apk|appx|msix|cat)$|\/[^./]+$/i.test(f.replace(/\\/g, '/'))), rows: any[] = [];
      for (let i = 0; i < list.length; i++) {
        if (c.signal.aborted) break;
        c.progress(i, list.length, relative(root, list[i]));
        try {
          const d = readCapped(list[i], 1 << 30);
          if (!d) { rows.push({ fichier: relative(root, list[i]), verdict: 'plus de 1 Gio : à vérifier seul' }); continue; }
          const x = c.session.add(list[i], d, {}, true), r = verifyTarget(x, catDir), s = Array.isArray(r.signatures) ? r.signatures[0] : r.signatures;
          rows.push({ fichier: relative(root, list[i]), format: r.format, verdict: s?.verdict ?? '—', signataire: s?.signataire ? String(s.signataire).replace(/^.*CN=/, '') : '' });
          c.session.close(x.id);
        } catch (e: any) { rows.push({ fichier: relative(root, list[i]), verdict: `illisible (${e.message})` }); }
      }
      const by: Record<string, number> = {};
      for (const r of rows) { const k = /MODIFIÉ|INVALIDE/.test(r.verdict) ? 'ALERTE' : /ABSENT DES CATALOGUES/.test(r.verdict) ? 'à vérifier (fichier de Microsoft absent des catalogues)' : /valide|intact/.test(r.verdict) ? 'valides' : /format sans signature/.test(r.verdict) ? 'non concernés (format sans signature de code)' : /non signé|sans signature/.test(r.verdict) ? 'non signés' : 'autres'; by[k] = (by[k] ?? 0) + 1; }
      rows.sort((m, n) => Number(/MODIFIÉ|INVALIDE/.test(n.verdict)) - Number(/MODIFIÉ|INVALIDE/.test(m.verdict)));
      return { data: { dossier: root, bilan: by, fichiers: rows }, limits: list.length >= a.max ? [`${a.max} fichiers au plus (max)`] : [] };
    },
  },
  {
    name: 'sbom', group: 'security', title: 'Inventaire logiciel (SBOM)', core: true,
    desc: 'Inventaire des composants, avec leurs versions : crates Rust (cargo-auditable compris), modules Go, assemblées .NET référencées, bibliothèques Maven/AndroidX/Kotlin (JAR « fat » imbriqués compris), paquets npm, PyPI et NuGet, bibliothèques natives reconnues à leur chaîne de version (OpenSSL, zlib, SQLite, curl, FFmpeg, Qt, Electron, Unity…), dépendances dynamiques, outils de construction. Systèmes entiers : paquets installés (Debian/Ubuntu, Alpine, RPM, OpenWrt) et identité du système, d’une image de conteneur (docker save, OCI, couches superposées), d’un .deb, d’un tar ou d’un dossier (path=). Exports CycloneDX 1.5 et SPDX 2.3. vulns=true interroge OSV.dev (par paquet source et version de la distribution pour les systèmes) et priorise : failles activement exploitées (catalogue KEV de la CISA) et probabilité d’exploitation (EPSS de FIRST) ; seuls des noms, versions et identifiants CVE sortent, sur autorisation réseau.',
    input: { target: TARGET, format: t.oneOf(['table', 'cyclonedx', 'spdx'] as const, 'présentation ou export', { def: 'table' }), vulns: t.bool('chercher les vulnérabilités connues et les prioriser (OSV.dev, CISA KEV, FIRST EPSS ; réseau)', { def: false }), out: t.str('fichier d’export (cyclonedx ou spdx)'), limit: t.int('composants affichés', { def: 300, min: 1, max: 100000 }), path: t.str('dossier : système de fichiers extrait, installation, image décompressée'), max: t.int('fichiers au plus (dossier)', { def: 200000, min: 1, max: 5000000 }) },
    slow: true,
    run: async (a, c) => {
      let inv: Awaited<ReturnType<typeof inventory>>, sha: string | undefined, files = 0;
      if (a.path) {
        const root = c.session.path(a.path);
        if (!existsSync(root) || !statSync(root).isDirectory()) throw new InputError(`Dossier introuvable : ${root}`);
        const r = dirComponents(root, a.max, c.signal, c.progress), label = basename(root) || 'dossier';
        files = r.files;
        inv = { main: { type: 'file', name: label, source: 'dossier analysé', where: label }, comps: dedupe(r.comps), tools: r.tools.filter((q, i) => r.tools.findIndex((s) => s.name === q.name && s.version === q.version) === i), notes: [...new Set(r.notes)] };
      } else { const x = c.target(); inv = await inventory(x, c); sha = x.sha256; }
      const notes = [...inv.notes];
      let vulns: Map<string, Vuln[]> | undefined, prio: Awaited<ReturnType<typeof exploitInfo>> | undefined;
      if (a.vulns) {
        c.session.need('network', 'la recherche de vulnérabilités (OSV.dev, CISA KEV, FIRST EPSS)');
        c.progress(0, 2, 'OSV.dev');
        try {
          const pool = inv.main.osv ? [inv.main, ...inv.comps] : inv.comps;
          const r = await osvLookup(pool, c.signal, fetch, c.progress), covered = inv.comps.filter((q) => q.covered).length;
          vulns = r.vulns;
          if (covered) notes.push(`${covered} composant(s) installé(s) par un paquet du système : leurs failles sont celles de ce paquet (avis de la distribution, correctifs reportés compris), sans recherche en double`);
          if (r.skipped - covered > 0) notes.push(`${r.skipped - covered} composant(s) sans écosystème connu d’OSV (bibliothèques reconnues à leur chaîne de version, dépendances dynamiques, OpenWrt, système lui-même) : non interrogés`);
          if (r.undetailed) notes.push(`${r.undetailed} avis au-delà des 5 000 premiers : identifiant seul, sans détail ni correctif`);
          if (r.failed) notes.push(`${r.failed} avis dont OSV.dev n’a pas rendu le détail : identifiant seul, sans CVE, gravité ni correctif`);
          if (r.paged) notes.push(`${r.paged} composant(s) aux avis si nombreux que 50 pages ont été lues au plus : liste peut-être incomplète`);
        }
        catch (e: any) { if (c.signal.aborted) throw e; throw new InputError(`Recherche de vulnérabilités impossible : ${e.message}`); }
        if (vulns.size) { c.progress(1, 2, 'CISA KEV et FIRST EPSS'); prio = await exploitInfo(vulns, c.signal); notes.push(...prio.notes); }
      }
      if (a.format !== 'table') {
        const text = a.format === 'cyclonedx' ? cyclonedx(inv.main, inv.comps, inv.tools, vulns) : spdx(inv.main, inv.comps);
        if (a.out) {
          const o = c.session.path(a.out);
          if (existsSync(o)) throw new InputError(`« ${o} » existe déjà : choisissez un autre nom.`);
          c.session.need('write', 'l’export de l’inventaire');
          writeNew(o, text);
          return { data: { fichier: o, format: a.format, composants: inv.comps.length }, limits: notes, noEvidence: true };
        }
        return { text, data: { format: a.format, composants: inv.comps.length }, limits: notes };
      }
      if (a.out) throw new InputError('out= demande un format d’export : format=cyclonedx ou spdx.');
      const all = vulns ? [...vulns.values()].flat() : [], hit = vulns ? [inv.main, ...inv.comps].filter((q) => q.purl && vulns!.get(q.purl)?.length).length : 0;
      const mainV = vulns && inv.main.purl ? vulns.get(inv.main.purl) : undefined;
      // Comptes sans doublon : une faille partagée par plusieurs paquets (libssl3 et libcrypto3, issus d'openssl) compte une fois
      const distinct = faultsOf(all), kevCves = [...new Set(all.filter((v) => v.kev).map((v) => v.kev!.cve))], ransom = all.some((v) => v.kev?.ransomware);
      const top = all.filter((v) => v.epss).sort((m, n) => n.epss!.score - m.epss!.score)[0];
      // Avec les vulnérabilités : composants les plus urgents en tête (failles exploitées, puis probabilité d'exploitation)
      const order = vulns ? [...inv.comps].sort((m, n) => urgency(vulns!.get(n.purl ?? '')) - urgency(vulns!.get(m.purl ?? ''))) : inv.comps;
      const firstOf = new Map<string, string>();
      const rows = order.slice(0, a.limit).map((q) => {
        const name = q.group ? `${q.group}:${q.name}` : q.name, l = vulns && q.purl ? vulns.get(q.purl) : undefined;
        const row = { composant: name, version: q.version ?? '—', origine: q.source, ...(q.purl ? { purl: q.purl } : {}), ...(q.also?.length ? { autres_emplacements: q.also.length } : {}) };
        if (!l?.length) return row;
        const cells = vulnCells(l, q.osv ? sysCmp(q.osv.ecosystem) : cmpVer, q.osv?.ecosystem.split(':')[0]), sig = q.osv ? `${q.osv.ecosystem}|${q.osv.name}|${l.map(vulnKey).sort().join(';')}` : '', first = sig ? firstOf.get(sig) : undefined;
        // Paquets d'un même source aux mêmes failles : la liste n'est donnée qu'une fois
        if (first) return { ...row, vulnerabilites: `les ${faultsOf(l).size} mêmes failles que ${first} (même paquet source : ${q.osv!.name})`, mise_a_jour: cells.mise_a_jour };
        if (sig) firstOf.set(sig, name);
        return { ...row, ...cells };
      });
      const by: Record<string, number> = {};
      for (const q of inv.comps) by[q.source.replace(/\s*\(.*$/, '')] = (by[q.source.replace(/\s*\(.*$/, '')] ?? 0) + 1;
      const os = inv.comps.find((q) => q.type === 'operating-system'), osName = os ? os.source.replace(/^système d’exploitation \((.*)\)$/, '$1') : '';
      const head = a.path
        ? { dossier: { nom: inv.main.name, fichiers: files, ...(os ? { systeme: osName } : {}) } }
        : { fichier: { nom: inv.main.name, ...(inv.main.version ? { version: inv.main.version } : {}), ...(inv.main.group ? { editeur: inv.main.group } : {}), ...(inv.main.type === 'container' ? { nature: 'image de conteneur' } : /^paquet /.test(inv.main.source) ? { nature: inv.main.source } : {}), ...(os ? { systeme: osName } : {}), sha256: sha, ...(mainV?.length ? { failles: vulnCells(mainV, inv.main.osv ? sysCmp(inv.main.osv.ecosystem) : cmpVer, inv.main.osv?.ecosystem.split(':')[0]) } : {}) } };
      const vsum = !vulns ? {} : {
        vulnerabilites: all.length ? `${distinct.size} faille(s) connue(s), distinctes, touchant ${hit} composant(s)${(() => { const minor = faultsOf(all.filter((v) => v.urgency === 'unimportant')).size; return minor ? `, dont ${minor} jugée(s) sans importance par la distribution` : ''; })()}` : 'aucune vulnérabilité connue d’OSV pour ces versions',
        ...(prio?.cves ? { priorite: [kevCves.length ? `${kevCves.length} activement exploitée(s) selon la CISA (KEV) : ${kevCves.join(', ')}${ransom ? ' — dont utilisée(s) par des rançongiciels' : ''}` : 'aucune n’est au catalogue des failles activement exploitées (CISA KEV)', ...(top ? [`plus forte probabilité d’exploitation sous 30 jours (EPSS) : ${pct(top.epss!.score)} pour ${top.epss!.cve}`] : [])] } : {}),
      };
      return {
        data: { ...head, composants: inv.comps.length, par_origine: by, ...(inv.tools.length ? { outils_de_construction: inv.tools.map((q) => `${q.name} ${q.version}`) } : {}), ...vsum, liste: rows.length ? rows : 'aucun composant reconnu' },
        limits: [...notes, ...(inv.comps.length > a.limit ? [`${inv.comps.length} composants, ${a.limit} affichés (limit)`] : [])],
        next: vulns ? ['sbom format=cyclonedx'] : ['sbom vulns=true', 'sbom format=cyclonedx', 'sbom format=spdx'],
      };
    },
    writes: true,
  },
  {
    name: 'api_hashes', group: 'triage', title: 'Empreintes d’API',
    desc: 'Reconnaît les API Windows résolues par empreinte, procédé des codes d’injection et de nombreux logiciels malveillants : ROR13 (classique et Metasploit), CRC32, DJB2, FNV-1/1a, SDBM, ROL5/XOR, ROR7… calculées pour 20 600 API connues et cherchées dans les instructions et les données. Confiance forte quand plusieurs API partagent le même algorithme. apply=true commente chaque instruction concernée.',
    input: { target: TARGET, all: t.bool('montrer aussi les correspondances isolées (confiance faible)', { def: false }), apply: t.bool('commenter les instructions (API trouvée et algorithme)', { def: false }), limit: t.int('résultats', { def: 300, min: 1, max: 100000 }) },
    slow: true,
    run: (a, c) => {
      const x = c.target(), { hits, notes } = scanHashes(x, c);
      // Un algorithme est confirmé quand il désigne au moins deux API différentes dans la cible.
      const apisBy = new Map<string, Set<string>>();
      for (const h of hits) { const s = apisBy.get(h.algo) ?? new Set<string>(); s.add(h.api); apisBy.set(h.algo, s); }
      const strong = (h: Hit) => (apisBy.get(h.algo)?.size ?? 0) >= 2;
      const shown = hits.filter((h) => a.all || strong(h)).sort((m, n) => Number(strong(n)) - Number(strong(m)) || m.at - n.at);
      const weak = hits.filter((h) => !strong(h)).length;
      if (a.apply && x.isNative) {
        for (const h of shown.filter(strong)) c.session.db.setNote(x.sha256, 'comment', h.at, '', `API par empreinte : ${h.dll ? h.dll + '!' : ''}${h.api} (${h.algo}, 0x${h.value.toString(16)})`);
        x.invalidate();
      }
      const algos = Object.fromEntries([...apisBy].filter(([k]) => a.all || (apisBy.get(k)?.size ?? 0) >= 2).map(([k, s]) => [k, `${s.size} API — ${ALGOS[k]?.desc ?? (k === 'metasploit' ? 'Metasploit block_api (module + fonction, ROR 13)' : k === 'ror13_module' ? 'nom de module, ROR 13 UTF-16' : k)}`]));
      return {
        data: shown.length ? { algorithmes: algos, ...(shown.some(strong) ? { attack: 'T1027.007 Obfuscated Files or Information: Dynamic API Resolution' } : {}), resultats: shown.slice(0, a.limit).map((h) => ({ adresse: h.where, valeur: '0x' + h.value.toString(16).padStart(8, '0'), algorithme: h.algo, api: `${h.dll ? h.dll + '!' : ''}${h.api}`, fonction: h.func, nature: h.kind, confiance: strong(h) ? 'forte' : 'faible' })) } : 'aucune empreinte d’API reconnue',
        limits: [...notes, ...(!a.all && weak ? [`${weak} correspondance(s) isolée(s) non affichée(s) (confiance faible, all=true pour les voir)`] : []), ...(shown.length > a.limit ? [`${shown.length} résultats, ${a.limit} affichés (limit)`] : [])],
        next: shown.length ? ['api_hashes apply=true', 'decompile', 'emulate'] : [],
      };
    },
    writes: false,
  },
];
