// Exécutables produits par « deno compile » : section de données « d3n0l4nd » (placée par libsui : ressource PE
// RT_RCDATA « D3N0L4ND », note ELF « SUI », section Mach-O __SUI ou queue « <~sui-data~> »). Lecture d'après
// cli/rt/binary.rs et cli/lib/standalone/virtual_fs.rs (Deno 2) : métadonnées, instantané npm (longueur seulement),
// spécificateurs, redirections, modules distants, système de fichiers virtuel. Rien n'est exécuté ; une partie
// illisible (autre version de Deno) arrête la lecture et le point d'arrêt est dit.
const MAGIC = Buffer.from('d3n0l4nd');
const MEDIA = ['JavaScript', 'JSX', 'MJS', 'CJS', 'TypeScript', 'MTS', 'CTS', 'Dts', 'Dmts', 'Dcts', 'TSX', 'JSON', 'JSONC', 'JSON5', 'Markdown', 'Wasm', 'CSS', 'HTML', 'SourceMap', 'SQL', 'inconnu'];
const EXT = ['js', 'jsx', 'mjs', 'cjs', 'ts', 'mts', 'cts', 'd.ts', 'd.mts', 'd.cts', 'tsx', 'json', 'jsonc', 'json5', 'md', 'wasm', 'css', 'html', 'map', 'sql', 'bin'];

/** Début des données « d3n0l4nd » : signature, longueur u64 plausible, puis un objet JSON. */
export function denoAt(b: Buffer): number {
  for (let i = b.indexOf(MAGIC); i >= 0; i = b.indexOf(MAGIC, i + 8)) {
    if (i + 17 > b.length) break;
    const n = Number(b.readBigUInt64LE(i + 8));
    if (n > 1 && i + 16 + n <= b.length && b[i + 16] === 0x7b) return i;
  }
  return -1;
}
export interface DenoFile { path: string; off: number; size: number; role: string }
function carrier(b: Buffer): string {
  if (b.indexOf(Buffer.from('D\0' + '3\0N\0' + '0\0L\0' + '4\0N\0D\0', 'latin1')) >= 0) return 'ressource PE RT_RCDATA « D3N0L4ND »';
  if (b.indexOf('<~sui-data~>') >= 0) return 'queue Mach-O Intel « <~sui-data~> »';
  if (b[0] === 0x7f && b[1] === 0x45) return 'données ELF ajoutées par libsui (note « SUI » ou ajout en fin de fichier selon la version)';
  if (b.indexOf('__SUI') >= 0) return 'section Mach-O __SUI';
  return 'repérée par sa signature';
}
/** Chemin sûr pour un module distant : « deno-remote/hôte/chemin », caractères gênants encodés en %XX. */
const remotePath = (s: string, i: number) => { try { const u = new URL(s); return `deno-remote/${encodeURIComponent(u.host)}${u.pathname.split('/').map((p) => encodeURIComponent(decodeURIComponent(p))).join('/')}`; } catch { return `deno-remote/${i}`; } };

export function denoStandalone(b: Buffer, rows = 200): { info: any; files: DenoFile[]; anomalies: string[] } {
  const at = denoAt(b);
  if (at < 0) throw new Error('pas de section « d3n0l4nd » : ce n’est pas un exécutable deno compile reconnu');
  const anomalies: string[] = [], files: DenoFile[] = [];
  let p = at + 8, stop = '';
  const need = (n: number, what: string) => { if (p + n > b.length) throw new Error(`${what} : au-delà de la fin du fichier`); };
  const u32 = (what: string) => { need(4, what); const v = b.readUInt32LE(p); p += 4; return v; };
  const u64 = (what: string) => { need(8, what); const v = Number(b.readBigUInt64LE(p)); p += 8; return v; };
  const bytes = (n: number, what: string) => { need(n, what); const d = b.subarray(p, p + n); p += n; return d; };
  // 1. Métadonnées
  const metaLen = u64('métadonnées'), metaOff = p, meta = JSON.parse(bytes(metaLen, 'métadonnées').toString('utf8'));
  files.push({ path: 'deno/metadata.json', off: metaOff, size: metaLen, role: 'métadonnées' });
  const info: any = { format: 'exécutable deno compile', porteur: carrier(b), decalage: '0x' + at.toString(16) };
  const perms = meta.permissions ?? {}, allow = Object.entries(perms).filter(([k, v]) => /^allow_/.test(k) && v !== null && v !== undefined && v !== false).map(([k, v]) => `${k.replace(/^allow_/, '')}${Array.isArray(v) && v.length ? ` (${v.slice(0, 20).join(', ')}${v.length > 20 ? ', …' : ''})` : v === true || Array.isArray(v) ? ' (tout)' : ` (${String(v)})`}`);
  const env = Object.keys(meta.env_vars_from_env_file ?? {});
  Object.assign(info, {
    point_d_entree: meta.entrypoint_key, arguments: meta.argv ?? [], options_v8: meta.v8_flags ?? [], permissions: allow.length ? allow : 'aucune permission accordée d’avance',
    ...(perms.no_prompt !== undefined ? { sans_demande: !!perms.no_prompt } : {}), ...(meta.unstable_config && Object.values(meta.unstable_config).some((v: any) => v && (!Array.isArray(v) || v.length)) ? { instable: meta.unstable_config } : {}),
    ...(meta.app_name ? { nom_application: meta.app_name } : {}), ...(meta.app_version ? { version_application: meta.app_version } : {}), ...(meta.self_extracting ? { auto_extractible: meta.self_extracting } : {}),
    ...(meta.location ? { location: meta.location } : {}), ...(meta.error_reporting_url ? { rapport_d_erreurs: meta.error_reporting_url } : {}), ...(meta.release_base_url ? { mises_a_jour: meta.release_base_url } : {}),
    ...(meta.vfs_case_sensitivity ? { casse_vfs: meta.vfs_case_sensitivity === 's' ? 'sensible' : 'insensible' } : {}),
    ...(env.length ? { variables_d_environnement: { noms: env, remarque: 'valeurs inscrites à la compilation (--env-file) : présentes dans deno/metadata.json' } } : {}),
    ...(meta.ca_data ? { certificats_ajoutes: `${Array.isArray(meta.ca_data) ? meta.ca_data.length : 0} octets` } : {}), ...(meta.unsafely_ignore_certificate_errors ? { certificats_ignores: meta.unsafely_ignore_certificate_errors.length ? meta.unsafely_ignore_certificate_errors : 'tous' } : {}),
    ...(meta.preload_modules?.length ? { prechargement: meta.preload_modules } : {}), ...(meta.node_modules ? { node_modules: Object.keys(meta.node_modules)[0] } : {}),
    version_deno: 'inconnue (les métadonnées ne la portent pas)',
  });
  // 2. Instantané npm : longueur seulement
  let npm = 0;
  try { npm = u64('instantané npm'); bytes(npm, 'instantané npm'); info.instantane_npm = npm; } catch (e: any) { stop = e.message; }
  const start = p, mark = files.length;
  /** Modules distants, disposition Deno 2.2 et suivantes : tables de spécificateurs, redirections et modules. */
  const recent = () => {
    const ns = u32('spécificateurs'); if (ns > 1_000_000) throw new Error(`${ns} spécificateurs`);
    const spec = new Map<number, string>();
    for (let i = 0; i < ns; i++) { const l = u32('spécificateur'); const s = bytes(l, 'spécificateur').toString('utf8'); spec.set(u32('identifiant'), s); }
    const nr = u32('redirections'); if (nr > 1_000_000) throw new Error(`${nr} redirections`);
    const redirects: string[] = [];
    for (let i = 0; i < nr; i++) { const a = u32('redirection'), z = u32('redirection'); if (redirects.length < rows) redirects.push(`${spec.get(a) ?? a} → ${spec.get(z) ?? z}`); }
    const nm = u32('modules'); if (nm > 1_000_000) throw new Error(`${nm} modules`);
    const mods: any[] = [], taken = new Set<string>();
    for (let i = 0; i < nm; i++) {
      const id = u32('module'); need(1, 'type de module'); const mt = b[p++];
      if (mt > 20) throw new Error(`type de module ${mt} inconnu`);
      const len = u32('module'), off = p; bytes(len, 'module'); need(1, 'drapeaux'); const fl = b[p++];
      const s = spec.get(id) ?? '', base = (() => { let q = remotePath(s, i); if (taken.has(q)) q = `deno-remote/${i}`; taken.add(q); return q; })();
      files.push({ path: base, off, size: len, role: `module distant ${MEDIA[mt]}` });
      for (const [flag, suf] of [[1, 'deno-transpile.js'], [2, 'deno-sourcemap.json'], [4, 'deno-cjs.json']] as const) if (fl & flag) { const l = u32(suf), o = p; bytes(l, suf); files.push({ path: `${base}.${suf}`, off: o, size: l, role: suf }); }
      if (mods.length < rows) mods.push({ specificateur: s || `#${id}`, type: MEDIA[mt], taille: len });
    }
    return { ns, nr, nm, mods, redirects };
  };
  /** Disposition Deno 2.0 et 2.1 : longueur u64 du bloc, puis spécificateurs (avec décalage), redirections (texte),
   *  enregistrements « type, longueur u64, données ». */
  const older = () => {
    const rl = u64('modules distants'), r0 = p, rend = r0 + rl;
    if (rend > b.length) throw new Error('modules distants : au-delà de la fin du fichier');
    const ns = u32('spécificateurs'), nr = u32('redirections');
    if (ns > 1_000_000 || nr > 1_000_000) throw new Error('tables de modules invraisemblables');
    const spec: [string, number][] = [];
    for (let i = 0; i < ns; i++) { const l = u32('spécificateur'); spec.push([bytes(l, 'spécificateur').toString('utf8'), u32('décalage')]); }
    const redirects: string[] = [];
    for (let i = 0; i < nr; i++) { const a = bytes(u32('redirection'), 'redirection').toString('utf8'), z = bytes(u32('redirection'), 'redirection').toString('utf8'); if (redirects.length < rows) redirects.push(`${a} → ${z}`); }
    const d0 = p, at2 = new Map<number, { mt: number; off: number; len: number }>();
    while (p < rend) { const o = p - d0; need(9, 'enregistrement de module'); const mt = b[p++]; const len = u64('module'), off = p; bytes(len, 'module'); at2.set(o, { mt, off, len }); }
    if (p !== rend) throw new Error('bloc des modules distants incohérent');
    const mods: any[] = [], taken = new Set<string>();
    spec.forEach(([s, o], i) => { const r = at2.get(o); if (!r) return; let q = remotePath(s, i); if (taken.has(q)) q = `deno-remote/${i}`; taken.add(q); files.push({ path: q, off: r.off, size: r.len, role: `module distant ${MEDIA[r.mt] ?? r.mt}` }); if (mods.length < rows) mods.push({ specificateur: s, type: MEDIA[r.mt] ?? r.mt, taille: r.len }); });
    return { ns, nr, nm: at2.size, mods, redirects };
  };
  /** Système de fichiers virtuel : en-tête JSON (tableau d'entrées, ou dossier racine en 2.0/2.1), données, signature. */
  const vfsRead = () => {
    const vl = u64('système de fichiers virtuel'), vfs = JSON.parse(bytes(vl, 'système de fichiers virtuel').toString('utf8'));
    const dl = u64('données du système de fichiers'), data0 = p; bytes(dl, 'données du système de fichiers');
    need(8, 'signature de fin');
    if (!b.subarray(p, p + 8).equals(MAGIC)) throw new Error('signature de fin « d3n0l4nd » absente');
    let nfiles = 0, ndirs = 0, nlinks = 0, bad = 0;
    const span = (o: any): [number, number] | null => (Array.isArray(o) ? [Number(o[0]), Number(o[1])] : o && typeof o === 'object' && 'o' in o ? [Number(o.o), Number(o.l)] : null);
    const walk = (entries: any[], dir: string, depth: number): void => {
      if (depth > 512) { anomalies.push('système de fichiers virtuel : plus de 512 niveaux, la suite n’est pas lue'); return; }
      for (const e of entries ?? []) {
        const [kind, v] = Object.entries(e)[0] ?? [];
        const v2 = v as any, name = String(v2?.n ?? ''), path = dir ? `${dir}/${name}` : name;
        if (kind === 'Dir') { ndirs++; walk(v2.e, path, depth + 1); }
        else if (kind === 'Symlink') nlinks++;
        else if (kind === 'File') {
          nfiles++;
          const add = (o: any, suf: string, role: string) => { const s = span(o); if (!s) return; if (s[0] + s[1] > dl) { bad++; return; } files.push({ path: `deno-vfs/${path}${suf}`, off: data0 + s[0], size: s[1], role }); };
          add(v2.o, '', v2.x ? 'fichier exécutable' : 'fichier'); if (JSON.stringify(v2.m) !== JSON.stringify(v2.o)) add(v2.m, '.deno-transpile.js', 'transpilé'); add(v2.s, '.deno-sourcemap.json', 'carte de sources'); add(v2.c, '.deno-cjs.json', 'analyse CommonJS');
        }
      }
    };
    walk(Array.isArray(vfs) ? vfs : [{ Dir: vfs }], '', 0);
    if (bad) anomalies.push(`${bad} région(s) du système de fichiers virtuel au-delà de ses données : non listées`);
    return { fichiers: nfiles, dossiers: ndirs, liens: nlinks, octets: dl };
  };
  if (!stop) {
    let layout = '', first = '';
    for (const [name, fn] of [['Deno 2.2 et suivants', recent], ['Deno 2.0 ou 2.1', older]] as const) {
      p = start; files.length = mark;
      try { const r = fn(); const v = vfsRead(); layout = name; info.disposition = name; info.modules_distants = { nombre: r.nm, ...(r.nm > r.mods.length ? { non_montres: r.nm - r.mods.length } : {}), liste: r.mods }; if (r.nr) info.redirections = { nombre: r.nr, liste: r.redirects }; if (r.ns) info.specificateurs = r.ns; info.systeme_de_fichiers = v; break; } catch (e: any) { first ||= e.message; }
    }
    if (!layout) { p = start; files.length = mark; stop = first; }
  }
  if (stop) { anomalies.push(`lecture arrêtée après les métadonnées (${stop}) : disposition d’une autre version de Deno ou section abîmée ; la suite n’est pas listée`); info.couverture = 'partielle'; }
  else info.couverture = 'complète';
  return { info: { ...info, anomalies }, files, anomalies };
}
