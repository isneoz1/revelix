// Trust and inventory: verified code signatures, software inventory (SBOM) and known vulnerabilities,
// API hashes of injection code.
import { existsSync, statSync } from 'node:fs';
import { readCapped, walkDir, walkLimits } from '../util/files.ts';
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
import { plural } from '../util/cut.ts';
import { cutTail } from '../util/scan.ts';

const ZIPLIKE = /^(?:zip|jar|apk|aab|aar|war|ear|xapk|apks|ipa|nupkg|whl|egg|crx|xpi|vsix|appx|msix)$/;
function zipOf(x: Target): ReturnType<typeof openArchive> | null {
  if (x.data.length < 4 || x.data[0] !== 0x50 || x.data[1] !== 0x4b) return null;
  try { return openArchive(x.data, 'zip', x.name); } catch { return null; }
}

// ───── verify_signature ─────
/** Catalog signature of a file that carries none (Windows system files); null without a catalog store. */
function byCatalog(x: Target, catDir: string | undefined, pe: Parameters<typeof verifyByCatalog>[1]): SigReport | 'absent' | null {
  if (!catDir || !existsSync(catDir)) return null;
  return verifyByCatalog(x.data, pe, catDir) ?? 'absent';
}
function verifyTarget(x: Target, catDir?: string): { format: string; signatures: SigReport[] | any } {
  const b = x.data;
  if (b[0] === 0x4d && b[1] === 0x5a && x.isNative && x.program.pe) {
    const r = verifyAuthenticode(x.program.file, x.program.pe);
    if (r.length) return { format: 'PE (Authenticode)', signatures: r };
    // No signature in the file: Windows system files are signed by catalog
    const c = byCatalog(x, catDir, x.program.pe);
    if (c && c !== 'absent') return { format: 'PE (Authenticode, catalog signature)', signatures: [c] };
    let ms = false;
    try { ms = /^Microsoft/i.test(peVersion(x.program.file, x.program.pe).CompanyName ?? ''); } catch { /* no version resource */ }
    return {
      format: 'PE (Authenticode)',
      signatures: [c === 'absent'
        ? { type: 'Authenticode', verdict: ms ? 'NOT IN CATALOGS: file claims to be from Microsoft but is listed in no catalog of this system (modified, or from another version of Windows)' : 'unsigned (no signature in the file, no catalog of this system)' }
        : { type: 'Authenticode', verdict: 'unsigned in the file', note: 'Windows system files are signed by catalog (.cat): catalogs=<CatRoot folder> checks them outside Windows' }],
    };
  }
  // A Windows catalog itself
  if (b[0] === 0x30) { try { const cat = verifyCatalog(Buffer.from(b.buffer, b.byteOffset, b.byteLength)); if (cat) return { format: 'Windows catalog (.cat)', signatures: [cat] }; } catch { /* not a catalog */ } }
  if (isFat(b)) return { format: 'universal Mach-O', signatures: fatSlices(b).map((s) => ({ slice: s.arch, ...(verifyMachO(b.subarray(s.off, s.off + s.size)) ?? { verdict: 'unreadable slice' }) })) };
  const mo = verifyMachO(b);
  if (mo) return { format: 'Mach-O', signatures: [mo] };
  const ko = verifyKernelModule(b);
  if (ko) return { format: 'Linux kernel module', signatures: [ko] };
  if (b[0] === 0x7f && b[1] === 0x45) return { format: 'ELF', signatures: [{ type: 'ELF', verdict: 'unsigned (ELF has no standard signature outside kernel modules)' }] };
  const z = zipOf(x);
  if (z) {
    // APK: schemes v2, v3 and v3.1 (signing block before the central directory), on top of the JAR v1 signature
    const apkBlocks = /^(?:apk|apks)$/.test(x.ident.type) || z.entries.some((e) => e.path === 'AndroidManifest.xml') ? apkSchemes(x) : [];
    const j = jarSignature(z), fmt = apkBlocks.length ? `APK (signature schemes ${[...(j === 'missing' ? [] : ['v1']), ...apkBlocks.map((q) => q.type.replace('APK ', ''))].join(', ')})` : `${x.ident.type} archive (JAR v1 signature)`;
    if (j === 'missing') return { format: apkBlocks.length ? fmt : `${x.ident.type} archive (JAR v1 signature)`, signatures: apkBlocks.length ? apkBlocks : [{ type: 'JAR v1', verdict: 'unsigned (neither v1 nor an APK signing block)' }] };
    // Common layout: verdict first, then the details of each signature block
    const sigs = (j.signatures ?? []) as any[], cryptoOk = (q: any) => !q.error && [q.signature].flat().every((w: string) => /valid signature/.test(w));
    const tampered = (j.modified_files?.length ?? 0) + (j.missing_files?.length ?? 0);
    return {
      format: fmt,
      signatures: [...apkBlocks, ...sigs.map((q) => {
        const manBad = /^DIFFERENT/.test(q.manifest ?? ''), unsigned = [...(j.not_in_manifest ?? []), ...(q.unsigned ?? [])];
        return {
          type: 'JAR v1',
          verdict: tampered || manBad ? `ARCHIVE MODIFIED after signing${manBad && !tampered ? ' (manifest)' : ''}` : cryptoOk(q) ? `valid signature, ${j.intact_files - (q.unsigned_count ?? 0)} intact files` : `INVALID signature${q.error ? ` (${q.error})` : ''}`,
          integrity: tampered ? `modified: ${[...(j.modified_files ?? []), ...(j.missing_files ?? []).map((f: string) => `${f} (missing)`)].slice(0, 10).join(', ')}${tampered > 10 ? ` … (${tampered} in all)` : ''}` : manBad ? `manifest ${q.manifest.replace(/^DIFFERENT/, 'different from the one that was signed')}` : `${plural(j.intact_files - (q.unsigned_count ?? 0), 'file')} match the signed manifest${unsigned.length ? `; ${plural((j.not_in_manifest?.length ?? 0) + (q.unsigned_count ?? 0), 'file')} not covered by the v1 signature: ${unsigned.slice(0, 5).join(', ')}` : ''}`,
          signature: [q.signature ?? q.error].flat().join('; '), block: q.file, manifest: q.manifest,
          ...(q.certificate ? { signer: q.certificate.subject, validity: `certificate from ${String(q.certificate.not_before).slice(0, 10)} to ${String(q.certificate.not_after).slice(0, 10)}`, certificate_fingerprint: q.certificate.sha256 } : {}),
        };
      })],
      ...(j.limits ? { limits: j.limits } : {}),
    };
  }
  // Any file (INF, script…) listed by its hash in a Windows catalog
  const c = byCatalog(x, catDir, null);
  if (c && c !== 'absent') return { format: `${x.ident.type} (catalog signature)`, signatures: [c] };
  return { format: x.ident.type, signatures: [{ verdict: 'format with no recognized code signature' }] };
}
/** APK signature schemes v2, v3 and v3.1: one verdict per signer (content digests and signature checked). */
function apkSchemes(x: Target): any[] {
  let r: any;
  try { r = new Apk(Buffer.from(x.data.buffer, x.data.byteOffset, x.data.byteLength)).signatures(); } catch (e: any) { return [{ type: 'APK v2/v3', verdict: `unreadable signing block (${e.message})` }]; }
  if (!Array.isArray(r.blocks)) return [];
  return r.blocks.filter((q: any) => /^v[23]/.test(q.schema)).flatMap((q: any) => {
    if (q.error) return [{ type: `APK ${q.schema}`, verdict: `unreadable signature (${q.error})` }];
    return (q.signers ?? []).map((s: any) => {
      const sigOk = s.checks.length > 0 && s.checks.every((v: any) => v.signature === 'valid'), modified = s.content.some((d: any) => d.content === 'MODIFIED'), checked = s.content.filter((d: any) => /^(intact|MODIFIED)$/.test(d.content));
      return {
        type: `APK ${q.schema}`,
        verdict: modified ? 'APK MODIFIED after signing' : !sigOk ? 'INVALID signature' : s.certificate_key !== 'matching' ? 'INVALID signature (key differs from the certificate\'s)' : checked.length ? 'valid signature, content intact' : 'valid signature, content not checked',
        integrity: s.content.map((d: any) => `${d.algorithm}: ${d.content}`).join('; '),
        signature: s.checks.map((v: any) => `${v.algorithm}: ${v.signature}`).join('; '),
        ...(s.range ? { range: s.range } : {}),
        signer: s.certificate.subject, validity: `certificate from ${String(s.certificate.not_before).slice(0, 10)} to ${String(s.certificate.not_after).slice(0, 10)}`, certificate_fingerprint: s.certificate.sha256,
      };
    });
  });
}

// ───── sbom ─────
async function inventory(x: Target, c: Ctx): Promise<{ main: Component; comps: Component[]; tools: { name: string; version: string }[]; notes: string[] }> {
  const notes: string[] = [], comps: Component[] = [], tools: { name: string; version: string }[] = [];
  const main: Component = { type: /\.(dll|so|dylib)$|^(?:dex|aar|jar)$/i.test(x.name) || x.ident.type === 'aar' ? 'library' : 'application', name: x.name, source: 'analyzed file', where: x.name, sha256: x.sha256 };
  if (x.isNative) {
    const p = x.program;
    if (p.pe) { try { const v = peVersion(p.file, p.pe); main.version = v.ProductVersion ?? v.FileVersion ?? v['#ProductVersion'] ?? v['#FileVersion']; if (v.ProductName) main.name = `${v.ProductName}${v.OriginalFilename && v.OriginalFilename !== v.ProductName ? ` (${v.OriginalFilename})` : ''}`; if (v.CompanyName) main.group = v.CompanyName; } catch { /* no version resource */ } }
    let rust: any, go: any, dotnetRefs: { name: string; version: string }[] | undefined;
    // Light version of rust_info: crates and compiler are read without the full function analysis
    try { const r = analyzeRust(p); if (r.isRust) { rust = r; if (r.rustc) tools.push({ name: 'rustc', version: r.rustc }); } } catch (e: any) { notes.push(`Rust: ${e.message}`); }
    try {
      const g = goInfo(p);
      if (g) {
        go = g;
        if (g.path) main.name = `${x.name} (${g.path})`;
        const [mp, mv] = g.main.split(' ');
        if (mp && mv && mv !== '(devel)') { main.version ??= mv; main.purl = `pkg:golang/${mp}@${mv}`; }
      }
    } catch (e: any) { notes.push(`Go: ${e.message}`); }
    if (p.pe && /dotnet|\.net/i.test(`${x.ident.type} ${x.ident.desc}`)) { try { const n = new DotNet(x.data); dotnetRefs = n.references(); } catch (e: any) { notes.push(`.NET: ${e.message}`); } }
    comps.push(...nativeComponents(x, { rust, go, dotnetRefs }));
  }
  // Archives: ZIP and derivatives, TAR (container images included), .deb, cpio, SquashFS, and compressed tar
  const z = ZIPLIKE.test(x.ident.type) || x.ident.category === 'archive' || x.ident.category === 'filesystem' ? zipOf(x) ?? openNested(x.data, x.name) : null;
  if (z) {
    const r = archiveComponents(z, x.name);
    comps.push(...r.comps); tools.push(...r.tools); notes.push(...r.notes);
    if (r.image) main.type = 'container';
    // A system package analyzed on its own: it is the main component (and, for a Debian .deb, it checks itself)
    if (r.pkg) { main.name = r.pkg.name; main.version = r.pkg.version; main.purl = r.pkg.purl; main.source = r.pkg.source; if (r.pkg.licenses) main.licenses = r.pkg.licenses; if (r.pkg.osv) main.osv = r.pkg.osv; }
  } else { const r = versionStrings(x.data, x.name); comps.push(...r.comps); tools.push(...r.tools); if (r.capped) notes.push('5 million strings read at most: the end of the file was not examined'); }
  return { main, comps: dedupe(comps), tools: tools.filter((q, i) => tools.findIndex((r) => r.name === q.name && r.version === q.version) === i), notes };
}

/** Priorities given by the distribution (“not yet assigned” says nothing: not shown). */
const URGENCY: Record<string, string> = { unimportant: 'unimportant', low: 'low', medium: 'medium', high: 'high', 'end-of-life': 'end of life' };
/** Percentage without misleading rounding: 99.99% does not become 100%, 0.04% does not become 0%. */
const pct = (x: number) => { const v = x * 100; return `${v >= 99.95 || v < 1 ? (Math.floor(v * 100) / 100).toFixed(2) : (Math.floor(v * 10) / 10).toFixed(1)}%`; };
/** Urgency order of a component's flaws: exploited first, then the most likely, the “unimportant” ones last. */
const vulnRank = (v: Vuln) => (v.kev ? 10 : 0) + (v.epss?.score ?? 0) - (v.urgency === 'unimportant' ? 5 : 0);
/**
 * Vulnerability cells of a component: each flaw (CVE and advisory), the version that fixes everything that can
 * be fixed, and the priority (actively exploited flaw, exploitation probability). Counts are about
 * flaws (CVE), not about the advisories that group them.
 */
function vulnCells(list: Vuln[], cmp: (a: string, b: string) => number, distro = ''): Record<string, string> {
  const l = [...list].sort((m, n) => vulnRank(n) - vulnRank(m)), fx = l.flatMap((v) => v.fixed).sort(cmp);
  const total = faultsOf(l).size, open = faultsOf(l.filter((v) => !v.fixed.length)).size, fixable = total - open;
  const kev = l.filter((v) => v.kev), ep = l.filter((v) => v.epss).sort((m, n) => n.epss!.score - m.epss!.score)[0];
  return {
    // Each flaw once: its CVEs, then the advisories that describe it (DSA, GHSA, USN…) except those that only
    // repeat the CVE (ALPINE-CVE-…, DEBIAN-CVE-…)
    vulnerabilities: l.map((v) => {
      const cves = cvesOf(v), adv = [v.id, ...v.aliases].filter((s) => !/(?:^|-)CVE-\d{4}-\d{4,}$/.test(s));
      const more = cves.length ? adv : adv.filter((s) => s !== v.id), urg = v.urgency && URGENCY[v.urgency] ? `${distro || 'distribution'} priority: ${URGENCY[v.urgency]}` : '';
      const tags = [...more, ...(urg ? [urg] : [])];
      return `${cves.length ? cves.join(', ') : v.id}${tags.length ? ` (${tags.join(', ')})` : ''}${v.kev ? ' [EXPLOITED]' : ''}${v.fixed.length ? ` → ${v.fixed[0]}` : ''}`;
    }).join('; '),
    update: fx.length ? `${fx[fx.length - 1]} fixes ${open ? `${plural(fixable, 'flaw')} out of ${total} (${open} with no published fix)` : total === 1 ? 'the flaw' : `all ${total} flaws`}` : `no published fix (${plural(total, 'flaw')})`,
    ...(kev.length ? { exploited: kev.map((v) => `${v.kev!.cve} (KEV catalog since ${v.kev!.added}${v.kev!.ransomware ? ', used by ransomware' : ''})`).join('; ') } : {}),
    ...(ep ? { epss: `${pct(ep.epss!.score)} probability of exploitation within 30 days (${ep.epss!.cve}, above ${pct(ep.epss!.percentile)} of scored flaws)` } : {}),
  };
}
/** Urgency rank of a component: exploited flaws first, then the highest exploitation probability. */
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
      if (c.signal.aborted) { notes.push('search interrupted'); break; }
      if (i % 500 === 0) c.progress(i, fns.length, 'code immediates');
      const f = fns[i];
      for (const bl of f.blocks) for (const l of disassemble(p, null, bl.start, { end: bl.end })) for (const m of l.text.matchAll(/0x([0-9a-f]{5,16})/gi)) {
        const big = BigInt('0x' + m[1]), v = Number(big & 0xffffffffn);
        if (tab.has(v)) imm.add(`${an.display(f)}:${v}`);
        add(l.addr, p.fmt(l.addr), v, an.display(f), 'instruction');
      }
    }
    // Hash tables in data (and constants in a literal pool): aligned values
    for (const s of p.segs) {
      if (!s.data.length || s.name === 'HEADER') continue;
      const d = Buffer.from(s.data.buffer, s.data.byteOffset, s.data.byteLength);
      for (let o = 0; o + 4 <= d.length; o += 4) { const v = d.readUInt32LE(o); if (!tab.has(v)) continue; const f = an.containing(s.start + o), fn = f ? an.display(f) : '—'; if (s.x && imm.has(`${fn}:${v}`)) continue; /* immediate already seen in the instruction */ add(s.start + o, p.fmt(s.start + o), v, fn, 'data'); }
    }
  } else {
    // Raw code (shellcode): values set by push imm32, mov reg, imm32, cmp eax/reg, imm32; and aligned values
    const d = x.data;
    for (let o = 0; o + 5 <= d.length; o++) {
      const op = d[o];
      let at = -1;
      if (op === 0x68 || (op >= 0xb8 && op <= 0xbf) || op === 0x3d) at = o + 1;
      else if (op === 0x81 && o + 6 <= d.length && d[o + 1] >= 0xf8) at = o + 2;
      if (at >= 0 && at + 4 <= d.length && tab.has(d.readUInt32LE(at))) { imm.add(String(at)); add(o, `0x${o.toString(16)}`, d.readUInt32LE(at), '—', 'instruction (x86)'); }
    }
    for (let o = 0; o + 4 <= d.length; o += 4) { const v = d.readUInt32LE(o); if (tab.has(v) && !imm.has(String(o))) add(o, `0x${o.toString(16)}`, v, '—', 'data'); }
  }
  return { hits, notes };
}

export const trustTools: Tool[] = [
  {
    name: 'verify_signature', group: 'security', title: 'Verify the signature', core: true,
    desc: 'Verifies a code signature: Authenticode of Windows executables (file hash recomputed, signature checked, certificate chain, timestamp, nested signatures), Apple code signature (each code page against the CodeDirectory, then the CMS), Linux kernel modules, APK (schemes v2, v3 and v3.1: SHA-256 digests and verity), JAR archives and APK v1 (like jarsigner), and Windows system files signed by catalog (hash looked up in the roughly 5,000 catalogs of the system, catalog verified; a Microsoft file missing from the catalogs is flagged). Says whether the file was modified after signing. path= checks a whole folder; a .cat file checks itself.',
    input: { target: TARGET, path: t.str('folder: verify every signable file'), max: t.int('maximum number of files (folder)', { def: 2000, min: 1, max: 100000 }), catalogs: t.str('folder of .cat catalogs (default: the Windows one, CatRoot)') },
    run: (a, c) => {
      const catDir = a.catalogs ? c.session.path(a.catalogs) : defaultCatalogDir();
      if (a.catalogs && !existsSync(catDir!)) throw new InputError(`Catalog folder not found: ${catDir}`);
      if (!a.path) { const x = c.target(), { limits, ...r } = verifyTarget(x, catDir) as any; return { data: { file: x.name, ...r }, limits: limits ? [limits] : [], next: ['hashes', 'inspect view=certificates'] }; }
      const root = c.session.path(a.path);
      if (!existsSync(root) || !statSync(root).isDirectory()) throw new InputError(`Folder not found: ${root}`);
      // The cap applies to the signable files kept (not to everything the folder contains)
      const w = walkDir(root, a.max, (f) => /\.(exe|dll|sys|ocx|cpl|scr|efi|msi|mui|drv|winmd|node|dylib|so|ko|jar|apk|appx|msix|cat)$|\/[^./]+$/i.test(f.replace(/\\/g, '/'))), list = w.files, rows: any[] = [];
      for (let i = 0; i < list.length; i++) {
        if (c.signal.aborted) break;
        c.progress(i, list.length, relative(root, list[i]));
        try {
          const d = readCapped(list[i], 1 << 30);
          if (!d) { rows.push({ file: relative(root, list[i]), verdict: 'over 1 GiB: verify it on its own' }); continue; }
          const x = c.session.add(list[i], d, {}, true), r = verifyTarget(x, catDir), s = Array.isArray(r.signatures) ? r.signatures[0] : r.signatures;
          rows.push({ file: relative(root, list[i]), format: r.format, verdict: s?.verdict ?? '—', signer: s?.signer ? String(s.signer).replace(/^.*CN=/, '') : '' });
          c.session.close(x.id);
        } catch (e: any) { rows.push({ file: relative(root, list[i]), verdict: `unreadable (${e.message})` }); }
      }
      const by: Record<string, number> = {};
      for (const r of rows) { const k = /MODIFIED|INVALID/.test(r.verdict) ? 'ALERT' : /NOT IN CATALOGS/.test(r.verdict) ? 'to check (Microsoft file missing from the catalogs)' : /valid|intact/.test(r.verdict) ? 'valid' : /format with no/.test(r.verdict) ? 'not applicable (format without code signing)' : /unsigned|no signature/.test(r.verdict) ? 'unsigned' : 'others'; by[k] = (by[k] ?? 0) + 1; }
      rows.sort((m, n) => Number(/MODIFIED|INVALID/.test(n.verdict)) - Number(/MODIFIED|INVALID/.test(m.verdict)));
      return { data: { folder: root, summary: by, files: rows }, limits: [...walkLimits(w, a.max, 'signable file'), ...(rows.length < list.length ? [`verification stopped before the end: ${plural(list.length - rows.length, 'file')} not verified`] : [])] };
    },
  },
  {
    name: 'sbom', group: 'security', title: 'Software inventory (SBOM)', core: true,
    desc: 'Inventory of components, with their versions: Rust crates (cargo-auditable included), Go modules, referenced .NET assemblies, Maven/AndroidX/Kotlin libraries (nested “fat” JARs included), npm, PyPI and NuGet packages, native libraries recognized by their version string (OpenSSL, zlib, SQLite, curl, FFmpeg, Qt, Electron, Unity…), dynamic dependencies, build tools. Whole systems: installed packages (Debian/Ubuntu, Alpine, RPM, OpenWrt) and system identity, of a container image (docker save, OCI, stacked layers), of a .deb, a tar or a folder (path=). CycloneDX 1.5 and SPDX 2.3 exports. vulns=true queries OSV.dev (by source package and distribution version for systems) and prioritizes: actively exploited flaws (CISA KEV catalog) and exploitation probability (FIRST EPSS); only names, versions and CVE identifiers leave the machine, with network permission.',
    input: { target: TARGET, format: t.oneOf(['table', 'cyclonedx', 'spdx'] as const, 'display or export', { def: 'table' }), vulns: t.bool('look up known vulnerabilities and prioritize them (OSV.dev, CISA KEV, FIRST EPSS; network)', { def: false }), out: t.str('export file (cyclonedx or spdx)'), limit: t.int('components shown', { def: 300, min: 1, max: 100000 }), path: t.str('folder: extracted file system, installation, unpacked image'), max: t.int('maximum number of files (folder)', { def: 200000, min: 1, max: 5000000 }) },
    slow: true,
    run: async (a, c) => {
      let inv: Awaited<ReturnType<typeof inventory>>, sha: string | undefined, files = 0;
      if (a.path) {
        const root = c.session.path(a.path);
        if (!existsSync(root) || !statSync(root).isDirectory()) throw new InputError(`Folder not found: ${root}`);
        const r = dirComponents(root, a.max, c.signal, c.progress), label = basename(root) || 'folder';
        files = r.files;
        inv = { main: { type: 'file', name: label, source: 'analyzed folder', where: label }, comps: dedupe(r.comps), tools: r.tools.filter((q, i) => r.tools.findIndex((s) => s.name === q.name && s.version === q.version) === i), notes: [...new Set(r.notes)] };
      } else { const x = c.target(); inv = await inventory(x, c); sha = x.sha256; }
      const notes = [...inv.notes];
      let vulns: Map<string, Vuln[]> | undefined, prio: Awaited<ReturnType<typeof exploitInfo>> | undefined;
      if (a.vulns) {
        c.session.need('network', 'the vulnerability lookup (OSV.dev, CISA KEV, FIRST EPSS)');
        c.progress(0, 2, 'OSV.dev');
        try {
          const pool = inv.main.osv ? [inv.main, ...inv.comps] : inv.comps;
          const r = await osvLookup(pool, c.signal, fetch, c.progress), covered = inv.comps.filter((q) => q.covered).length;
          vulns = r.vulns;
          if (covered) notes.push(`${plural(covered, 'component')} installed by a system package: their flaws are those of that package (distribution advisories, backported fixes included), not looked up twice`);
          if (r.skipped - covered > 0) notes.push(`${plural(r.skipped - covered, 'component')} with no ecosystem known to OSV (libraries recognized by their version string, dynamic dependencies, OpenWrt, the system itself): not queried`);
          if (r.undetailed) notes.push(`${plural(r.undetailed, 'advisory', 'advisories')} beyond the first 5,000: identifier only, no details or fix`);
          if (r.failed) notes.push(`${plural(r.failed, 'advisory', 'advisories')} whose details OSV.dev did not return: identifier only, no CVE, severity or fix`);
          if (r.paged) notes.push(`${plural(r.paged, 'component')} with so many advisories that 50 pages were read at most: the list may be incomplete`);
        }
        catch (e: any) { if (c.signal.aborted) throw e; throw new InputError(`Vulnerability lookup failed: ${e.message}`); }
        if (vulns.size) { c.progress(1, 2, 'CISA KEV and FIRST EPSS'); prio = await exploitInfo(vulns, c.signal); notes.push(...prio.notes); }
      }
      if (a.format !== 'table') {
        const text = a.format === 'cyclonedx' ? cyclonedx(inv.main, inv.comps, inv.tools, vulns) : spdx(inv.main, inv.comps);
        if (a.out) {
          const o = c.session.path(a.out);
          if (existsSync(o)) throw new InputError(`“${o}” already exists: choose another name.`);
          c.session.need('write', 'exporting the inventory');
          writeNew(o, text);
          return { data: { file: o, format: a.format, components: inv.comps.length }, limits: notes, noEvidence: true };
        }
        return { text, data: { format: a.format, components: inv.comps.length }, limits: notes };
      }
      if (a.out) throw new InputError('out= needs an export format: format=cyclonedx or spdx.');
      const all = vulns ? [...vulns.values()].flat() : [], hit = vulns ? [inv.main, ...inv.comps].filter((q) => q.purl && vulns!.get(q.purl)?.length).length : 0;
      const mainV = vulns && inv.main.purl ? vulns.get(inv.main.purl) : undefined;
      // Counts without duplicates: a flaw shared by several packages (libssl3 and libcrypto3, from openssl) counts once
      const distinct = faultsOf(all), kevCves = [...new Set(all.filter((v) => v.kev).map((v) => v.kev!.cve))], ransom = all.some((v) => v.kev?.ransomware);
      const top = all.filter((v) => v.epss).sort((m, n) => n.epss!.score - m.epss!.score)[0];
      // With vulnerabilities: most urgent components first (exploited flaws, then exploitation probability)
      const order = vulns ? [...inv.comps].sort((m, n) => urgency(vulns!.get(n.purl ?? '')) - urgency(vulns!.get(m.purl ?? ''))) : inv.comps;
      const firstOf = new Map<string, string>();
      const rows = order.slice(0, a.limit).map((q) => {
        const name = q.group ? `${q.group}:${q.name}` : q.name, l = vulns && q.purl ? vulns.get(q.purl) : undefined;
        const row = { component: name, version: q.version ?? '—', origin: q.source, ...(q.purl ? { purl: q.purl } : {}), ...(q.also?.length ? { other_locations: q.also.length } : {}) };
        if (!l?.length) return row;
        const cells = vulnCells(l, q.osv ? sysCmp(q.osv.ecosystem) : cmpVer, q.osv?.ecosystem.split(':')[0]), sig = q.osv ? `${q.osv.ecosystem}|${q.osv.name}|${l.map(vulnKey).sort().join(';')}` : '', first = sig ? firstOf.get(sig) : undefined;
        // Packages of the same source with the same flaws: the list is given only once
        if (first) return { ...row, vulnerabilities: `the same ${faultsOf(l).size} flaws as ${first} (same source package: ${q.osv!.name})`, update: cells.update };
        if (sig) firstOf.set(sig, name);
        return { ...row, ...cells };
      });
      const by: Record<string, number> = {};
      for (const q of inv.comps) { const k = cutTail(q.source, '(', true); by[k] = (by[k] ?? 0) + 1; }
      const os = inv.comps.find((q) => q.type === 'operating-system'), osName = os ? os.source.replace(/^operating system \((.*)\)$/, '$1') : '';
      const head = a.path
        ? { folder: { name: inv.main.name, files: files, ...(os ? { system: osName } : {}) } }
        : { file: { name: inv.main.name, ...(inv.main.version ? { version: inv.main.version } : {}), ...(inv.main.group ? { publisher: inv.main.group } : {}), ...(inv.main.type === 'container' ? { kind: 'container image' } : /^(?:Debian|Alpine|RPM|OpenWrt) package\b/.test(inv.main.source) ? { kind: inv.main.source } : {}), ...(os ? { system: osName } : {}), sha256: sha, ...(mainV?.length ? { flaws: vulnCells(mainV, inv.main.osv ? sysCmp(inv.main.osv.ecosystem) : cmpVer, inv.main.osv?.ecosystem.split(':')[0]) } : {}) } };
      const vsum = !vulns ? {} : {
        vulnerabilities: all.length ? `${plural(distinct.size, 'distinct known flaw')}, affecting ${plural(hit, 'component')}${(() => { const minor = faultsOf(all.filter((v) => v.urgency === 'unimportant')).size; return minor ? `, including ${minor} rated unimportant by the distribution` : ''; })()}` : 'no vulnerability known to OSV for these versions',
        ...(prio?.cves ? { priority: [kevCves.length ? `${kevCves.length} actively exploited according to CISA (KEV): ${kevCves.join(', ')}${ransom ? ' — some of them used by ransomware' : ''}` : 'none is in the catalog of actively exploited flaws (CISA KEV)', ...(top ? [`highest exploitation probability within 30 days (EPSS): ${pct(top.epss!.score)} for ${top.epss!.cve}`] : [])] } : {}),
      };
      return {
        data: { ...head, components: inv.comps.length, by_origin: by, ...(inv.tools.length ? { build_tools: inv.tools.map((q) => `${q.name} ${q.version}`) } : {}), ...vsum, list: rows.length ? rows : 'no recognized component' },
        limits: [...notes, ...(inv.comps.length > a.limit ? [`${plural(inv.comps.length, 'component')}, ${a.limit} shown (limit)`] : [])],
        next: vulns ? ['sbom format=cyclonedx'] : ['sbom vulns=true', 'sbom format=cyclonedx', 'sbom format=spdx'],
      };
    },
    writes: true,
  },
  {
    name: 'api_hashes', group: 'triage', title: 'API hashes',
    desc: 'Recognizes Windows APIs resolved by hash, a technique of injection code and of many malware families: ROR13 (classic and Metasploit), CRC32, DJB2, FNV-1/1a, SDBM, ROL5/XOR, ROR7… computed for 20,600 known APIs and searched in instructions and data. High confidence when several APIs share the same algorithm. apply=true comments each instruction involved.',
    input: { target: TARGET, all: t.bool('also show isolated matches (low confidence)', { def: false }), apply: t.bool('comment the instructions (API found and algorithm)', { def: false }), limit: t.int('results', { def: 300, min: 1, max: 100000 }) },
    slow: true,
    run: (a, c) => {
      const x = c.target(), { hits, notes } = scanHashes(x, c);
      // An algorithm is confirmed when it designates at least two different APIs in the target.
      const apisBy = new Map<string, Set<string>>();
      for (const h of hits) { const s = apisBy.get(h.algo) ?? new Set<string>(); s.add(h.api); apisBy.set(h.algo, s); }
      const strong = (h: Hit) => (apisBy.get(h.algo)?.size ?? 0) >= 2;
      const shown = hits.filter((h) => a.all || strong(h)).sort((m, n) => Number(strong(n)) - Number(strong(m)) || m.at - n.at);
      const weak = hits.filter((h) => !strong(h)).length;
      if (a.apply && x.isNative) {
        for (const h of shown.filter(strong)) c.session.db.setNote(x.sha256, 'comment', h.at, '', `API by hash: ${h.dll ? h.dll + '!' : ''}${h.api} (${h.algo}, 0x${h.value.toString(16)})`);
        x.invalidate();
      }
      const algos = Object.fromEntries([...apisBy].filter(([k]) => a.all || (apisBy.get(k)?.size ?? 0) >= 2).map(([k, s]) => [k, `${s.size} API — ${ALGOS[k]?.desc ?? (k === 'metasploit' ? 'Metasploit block_api (module + function, ROR 13)' : k === 'ror13_module' ? 'module name, ROR 13 UTF-16' : k)}`]));
      return {
        data: shown.length ? { algorithms: algos, ...(shown.some(strong) ? { attack: 'T1027.007 Obfuscated Files or Information: Dynamic API Resolution' } : {}), results: shown.slice(0, a.limit).map((h) => ({ address: h.where, value: '0x' + h.value.toString(16).padStart(8, '0'), algorithm: h.algo, api: `${h.dll ? h.dll + '!' : ''}${h.api}`, function: h.func, kind: h.kind, confidence: strong(h) ? 'high' : 'low' })) } : 'no recognized API hash',
        limits: [...notes, ...(!a.all && weak ? [`${plural(weak, 'isolated match', 'isolated matches')} not shown (low confidence, all=true to see them)`] : []), ...(shown.length > a.limit ? [`${plural(shown.length, 'result')}, ${a.limit} shown (limit)`] : [])],
        next: shown.length ? ['api_hashes apply=true', 'decompile', 'emulate'] : [],
      };
    },
    writes: false,
  },
];
