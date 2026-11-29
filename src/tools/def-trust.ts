// Confiance et inventaire : signatures de code vérifiées, inventaire logiciel (SBOM) et vulnérabilités connues,
// empreintes d'API des codes d'injection.
import { existsSync, readdirSync, statSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { t, InputError } from '../core/schema.ts';
import type { Ctx, Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET } from './def-session.ts';
import { verifyAuthenticode, verifyMachO, verifyKernelModule, type SigReport } from '../native/codesign.ts';
import { versionStrings, archiveComponents, nativeComponents, dedupe, cyclonedx, spdx, osvLookup, cmpVer, type Component, type Vuln } from '../native/sbom.ts';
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
function verifyTarget(x: Target): { format: string; signatures: SigReport[] | any } {
  const b = x.data;
  if (b[0] === 0x4d && b[1] === 0x5a && x.isNative && x.program.pe) {
    const r = verifyAuthenticode(x.program.file, x.program.pe);
    return { format: 'PE (Authenticode)', signatures: r.length ? r : [{ type: 'Authenticode', verdict: 'non signé dans le fichier', remarque: 'les fichiers système Windows sont souvent signés par catalogue (.cat) : cette signature-là vit hors du fichier' }] };
  }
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
  const z = ZIPLIKE.test(x.ident.type) || x.ident.category === 'archive' ? zipOf(x) : null;
  if (z) { const r = archiveComponents(z, x.name); comps.push(...r.comps); tools.push(...r.tools); }
  else { const r = versionStrings(x.data, x.name); comps.push(...r.comps); tools.push(...r.tools); }
  return { main, comps: dedupe(comps), tools: tools.filter((q, i) => tools.findIndex((r) => r.name === q.name && r.version === q.version) === i), notes };
}

/** Cellules de vulnérabilités d'un composant : chaque identifiant (CVE, correctif) et la version qui corrige tout. */
function vulnCells(l: Vuln[]): Record<string, string> {
  const fx = l.flatMap((v) => v.fixed).sort(cmpVer), none = l.filter((v) => !v.fixed.length).length;
  return {
    vulnerabilites: l.map((v) => `${v.id}${v.aliases.find((al) => al.startsWith('CVE-')) ? ` (${v.aliases.find((al) => al.startsWith('CVE-'))})` : ''}${v.fixed.length ? ` → ${v.fixed[0]}` : ''}`).join(' ; '),
    mise_a_jour: fx.length ? `${fx[fx.length - 1]} corrige ${none ? `${l.length - none} sur ${l.length} (${none} sans correctif publié)` : l.length === 1 ? 'la vulnérabilité' : `les ${l.length}`}` : 'aucun correctif publié',
  };
}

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
    desc: 'Vérifie une signature de code : Authenticode des exécutables Windows (empreinte du fichier recalculée, signature contrôlée, chaîne de certificats, horodatage, signatures imbriquées), signature de code Apple (chaque page du code contre le CodeDirectory, puis le CMS), modules du noyau Linux, APK (schémas v2, v3 et v3.1 : empreintes SHA-256 et verity), archives JAR et APK v1 (comme jarsigner). Dit si le fichier a été modifié après la signature. path= vérifie tout un dossier.',
    input: { target: TARGET, path: t.str('dossier : vérifier chaque fichier signable'), max: t.int('fichiers au plus (dossier)', { def: 2000, min: 1, max: 100000 }) },
    run: (a, c) => {
      if (!a.path) { const x = c.target(), { limites, ...r } = verifyTarget(x) as any; return { data: { fichier: x.name, ...r }, limits: limites ? [limites] : [], next: ['hashes', 'inspect view=certificates'] }; }
      const root = c.session.path(a.path);
      if (!existsSync(root) || !statSync(root).isDirectory()) throw new InputError(`Dossier introuvable : ${root}`);
      const list = files(root, a.max).filter((f) => /\.(exe|dll|sys|ocx|cpl|scr|efi|msi|node|dylib|so|ko|jar|apk|appx|msix)$|\/[^./]+$/i.test(f.replace(/\\/g, '/'))), rows: any[] = [];
      for (let i = 0; i < list.length; i++) {
        if (c.signal.aborted) break;
        c.progress(i, list.length, relative(root, list[i]));
        try {
          if (statSync(list[i]).size > 1 << 30) { rows.push({ fichier: relative(root, list[i]), verdict: 'plus de 1 Gio : à vérifier seul' }); continue; }
          const x = c.session.add(list[i], readFileSync(list[i]), {}, true), r = verifyTarget(x), s = Array.isArray(r.signatures) ? r.signatures[0] : r.signatures;
          rows.push({ fichier: relative(root, list[i]), format: r.format, verdict: s?.verdict ?? '—', signataire: s?.signataire ? String(s.signataire).replace(/^.*CN=/, '') : '' });
          c.session.close(x.id);
        } catch (e: any) { rows.push({ fichier: relative(root, list[i]), verdict: `illisible (${e.message})` }); }
      }
      const by: Record<string, number> = {};
      for (const r of rows) { const k = /MODIFIÉ|INVALIDE/.test(r.verdict) ? 'ALERTE' : /valide|intact/.test(r.verdict) ? 'valides' : /format sans signature/.test(r.verdict) ? 'non concernés (format sans signature de code)' : /non signé|sans signature/.test(r.verdict) ? 'non signés' : 'autres'; by[k] = (by[k] ?? 0) + 1; }
      rows.sort((m, n) => Number(/MODIFIÉ|INVALIDE/.test(n.verdict)) - Number(/MODIFIÉ|INVALIDE/.test(m.verdict)));
      return { data: { dossier: root, bilan: by, fichiers: rows }, limits: list.length >= a.max ? [`${a.max} fichiers au plus (max)`] : [] };
    },
  },
  {
    name: 'sbom', group: 'security', title: 'Inventaire logiciel (SBOM)', core: true,
    desc: 'Inventaire des composants embarqués, avec leurs versions : crates Rust (cargo-auditable compris), modules Go, assemblées .NET référencées, bibliothèques Maven/AndroidX/Kotlin, paquets npm, PyPI et NuGet d’une archive, bibliothèques natives reconnues à leur chaîne de version (OpenSSL, zlib, SQLite, curl, FFmpeg, Qt, Electron, Unity…), dépendances dynamiques, outils de construction. Exports CycloneDX 1.5 et SPDX 2.3 ; vulns=true interroge OSV.dev (noms et versions seulement, autorisation réseau requise).',
    input: { target: TARGET, format: t.oneOf(['table', 'cyclonedx', 'spdx'] as const, 'présentation ou export', { def: 'table' }), vulns: t.bool('chercher les vulnérabilités connues (OSV.dev, réseau)', { def: false }), out: t.str('fichier d’export (cyclonedx ou spdx)'), limit: t.int('composants affichés', { def: 300, min: 1, max: 100000 }) },
    slow: true,
    run: async (a, c) => {
      const x = c.target(), inv = await inventory(x, c), notes = [...inv.notes];
      let vulns: Map<string, Vuln[]> | undefined;
      if (a.vulns) {
        c.session.need('network', 'la recherche de vulnérabilités (OSV.dev)');
        c.progress(0, 1, 'OSV.dev');
        try { const r = await osvLookup(inv.comps, c.signal); vulns = r.vulns; if (r.skipped) notes.push(`${r.skipped} composant(s) sans écosystème connu d’OSV (bibliothèques natives, dépendances dynamiques) : non interrogés`); if (r.undetailed) notes.push(`${r.undetailed} vulnérabilité(s) au-delà des 300 premières : identifiant seul, sans détail`); }
        catch (e: any) { throw new InputError(`Recherche de vulnérabilités impossible : ${e.message}`); }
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
      const vcount = vulns ? [...vulns.values()].reduce((s, l) => s + l.length, 0) : 0;
      const rows = inv.comps.slice(0, a.limit).map((q) => ({ composant: q.group ? `${q.group}:${q.name}` : q.name, version: q.version ?? '—', origine: q.source, ...(q.purl ? { purl: q.purl } : {}), ...(vulns && q.purl && vulns.get(q.purl)?.length ? vulnCells(vulns.get(q.purl)!) : {}) }));
      const by: Record<string, number> = {};
      for (const q of inv.comps) by[q.source.replace(/\s*\(.*$/, '')] = (by[q.source.replace(/\s*\(.*$/, '')] ?? 0) + 1;
      return {
        data: { fichier: { nom: inv.main.name, ...(inv.main.version ? { version: inv.main.version } : {}), ...(inv.main.group ? { editeur: inv.main.group } : {}), sha256: x.sha256 }, composants: inv.comps.length, par_origine: by, ...(inv.tools.length ? { outils_de_construction: inv.tools.map((q) => `${q.name} ${q.version}`) } : {}), ...(vulns ? { vulnerabilites: vcount ? `${vcount} vulnérabilité(s) connue(s)` : 'aucune vulnérabilité connue d’OSV pour ces versions' } : {}), liste: rows.length ? rows : 'aucun composant reconnu' },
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
