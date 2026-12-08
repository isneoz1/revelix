import { plural } from '../util/cut.ts';
// Executables produced by “deno compile”: “d3n0l4nd” data section (placed by libsui: PE resource
// RT_RCDATA “D3N0L4ND”, ELF note “SUI”, Mach-O section __SUI or “<~sui-data~>” trailer). Read after
// cli/rt/binary.rs and cli/lib/standalone/virtual_fs.rs (Deno 2): metadata, npm snapshot (length only),
// specifiers, redirects, remote modules, virtual file system. Nothing is executed; an unreadable
// part (another Deno version) stops the reading and the stopping point is stated.
const MAGIC = Buffer.from('d3n0l4nd');
const MEDIA = ['JavaScript', 'JSX', 'MJS', 'CJS', 'TypeScript', 'MTS', 'CTS', 'Dts', 'Dmts', 'Dcts', 'TSX', 'JSON', 'JSONC', 'JSON5', 'Markdown', 'Wasm', 'CSS', 'HTML', 'SourceMap', 'SQL', 'unknown'];
const EXT = ['js', 'jsx', 'mjs', 'cjs', 'ts', 'mts', 'cts', 'd.ts', 'd.mts', 'd.cts', 'tsx', 'json', 'jsonc', 'json5', 'md', 'wasm', 'css', 'html', 'map', 'sql', 'bin'];

/** Start of the “d3n0l4nd” data: signature, plausible u64 length, then a JSON object. */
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
  if (b.indexOf(Buffer.from('D\0' + '3\0N\0' + '0\0L\0' + '4\0N\0D\0', 'latin1')) >= 0) return 'PE resource RT_RCDATA “D3N0L4ND”';
  if (b.indexOf('<~sui-data~>') >= 0) return 'Intel Mach-O trailer “<~sui-data~>”';
  if (b[0] === 0x7f && b[1] === 0x45) return 'ELF data appended by libsui (“SUI” note or appended at the end of the file depending on the version)';
  if (b.indexOf('__SUI') >= 0) return 'Mach-O section __SUI';
  return 'located by its signature';
}
/** Safe path for a remote module: “deno-remote/host/path”, troublesome characters encoded as %XX. */
const remotePath = (s: string, i: number) => { try { const u = new URL(s); return `deno-remote/${encodeURIComponent(u.host)}${u.pathname.split('/').map((p) => encodeURIComponent(decodeURIComponent(p))).join('/')}`; } catch { return `deno-remote/${i}`; } };

export function denoStandalone(b: Buffer, rows = 200): { info: any; files: DenoFile[]; anomalies: string[] } {
  const at = denoAt(b);
  if (at < 0) throw new Error('no “d3n0l4nd” section: this is not a recognized deno compile executable');
  const anomalies: string[] = [], files: DenoFile[] = [];
  let p = at + 8, stop = '';
  const need = (n: number, what: string) => { if (p + n > b.length) throw new Error(`${what}: beyond the end of the file`); };
  const u32 = (what: string) => { need(4, what); const v = b.readUInt32LE(p); p += 4; return v; };
  const u64 = (what: string) => { need(8, what); const v = Number(b.readBigUInt64LE(p)); p += 8; return v; };
  const bytes = (n: number, what: string) => { need(n, what); const d = b.subarray(p, p + n); p += n; return d; };
  // 1. Metadata
  const metaLen = u64('metadata'), metaOff = p, meta = JSON.parse(bytes(metaLen, 'metadata').toString('utf8'));
  files.push({ path: 'deno/metadata.json', off: metaOff, size: metaLen, role: 'metadata' });
  const info: any = { format: 'deno compile executable', bearer: carrier(b), offset: '0x' + at.toString(16) };
  const perms = meta.permissions ?? {}, allow = Object.entries(perms).filter(([k, v]) => /^allow_/.test(k) && v !== null && v !== undefined && v !== false).map(([k, v]) => `${k.replace(/^allow_/, '')}${Array.isArray(v) && v.length ? ` (${v.slice(0, 20).join(', ')}${v.length > 20 ? ', …' : ''})` : v === true || Array.isArray(v) ? ' (all)' : ` (${String(v)})`}`);
  const env = Object.keys(meta.env_vars_from_env_file ?? {});
  Object.assign(info, {
    entry_point: meta.entrypoint_key, arguments: meta.argv ?? [], v8_flags: meta.v8_flags ?? [], permissions: allow.length ? allow : 'no permission granted in advance',
    ...(perms.no_prompt !== undefined ? { no_prompt: !!perms.no_prompt } : {}), ...(meta.unstable_config && Object.values(meta.unstable_config).some((v: any) => v && (!Array.isArray(v) || v.length)) ? { unstable: meta.unstable_config } : {}),
    ...(meta.app_name ? { app_name: meta.app_name } : {}), ...(meta.app_version ? { app_version: meta.app_version } : {}), ...(meta.self_extracting ? { self_extracting: meta.self_extracting } : {}),
    ...(meta.location ? { location: meta.location } : {}), ...(meta.error_reporting_url ? { error_report: meta.error_reporting_url } : {}), ...(meta.release_base_url ? { updates: meta.release_base_url } : {}),
    ...(meta.vfs_case_sensitivity ? { vfs_case_sensitivity: meta.vfs_case_sensitivity === 's' ? 'sensitive' : 'insensitive' } : {}),
    ...(env.length ? { environment_variables: { names: env, note: 'values set at compile time (--env-file): present in deno/metadata.json' } } : {}),
    ...(meta.ca_data ? { added_certificates: `${plural(Array.isArray(meta.ca_data) ? meta.ca_data.length : 0, 'byte')}` } : {}), ...(meta.unsafely_ignore_certificate_errors ? { ignored_certificates: meta.unsafely_ignore_certificate_errors.length ? meta.unsafely_ignore_certificate_errors : 'all' } : {}),
    ...(meta.preload_modules?.length ? { preload_modules: meta.preload_modules } : {}), ...(meta.node_modules ? { node_modules: Object.keys(meta.node_modules)[0] } : {}),
    deno_version: 'unknown (the metadata does not carry it)',
  });
  // 2. npm snapshot: length only
  let npm = 0;
  try { npm = u64('npm snapshot'); bytes(npm, 'npm snapshot'); info.npm_snapshot = npm; } catch (e: any) { stop = e.message; }
  const start = p, mark = files.length;
  /** Remote modules, layout of Deno 2.2 and later: tables of specifiers, redirects and modules. */
  const recent = () => {
    const ns = u32('specifiers'); if (ns > 1_000_000) throw new Error(`${ns} specifiers`);
    const spec = new Map<number, string>();
    for (let i = 0; i < ns; i++) { const l = u32('specifier'); const s = bytes(l, 'specifier').toString('utf8'); spec.set(u32('identifier'), s); }
    const nr = u32('redirections'); if (nr > 1_000_000) throw new Error(`${nr} redirections`);
    const redirects: string[] = [];
    for (let i = 0; i < nr; i++) { const a = u32('redirection'), z = u32('redirection'); if (redirects.length < rows) redirects.push(`${spec.get(a) ?? a} → ${spec.get(z) ?? z}`); }
    const nm = u32('modules'); if (nm > 1_000_000) throw new Error(`${plural(nm, 'module')}`);
    const mods: any[] = [], taken = new Set<string>();
    for (let i = 0; i < nm; i++) {
      const id = u32('module'); need(1, 'module type'); const mt = b[p++];
      if (mt > 20) throw new Error(`unknown module type ${mt}`);
      const len = u32('module'), off = p; bytes(len, 'module'); need(1, 'flags'); const fl = b[p++];
      const s = spec.get(id) ?? '', base = (() => { let q = remotePath(s, i); if (taken.has(q)) q = `deno-remote/${i}`; taken.add(q); return q; })();
      files.push({ path: base, off, size: len, role: `remote module ${MEDIA[mt]}` });
      for (const [flag, suf] of [[1, 'deno-transpile.js'], [2, 'deno-sourcemap.json'], [4, 'deno-cjs.json']] as const) if (fl & flag) { const l = u32(suf), o = p; bytes(l, suf); files.push({ path: `${base}.${suf}`, off: o, size: l, role: suf }); }
      if (mods.length < rows) mods.push({ specifier: s || `#${id}`, type: MEDIA[mt], size: len });
    }
    return { ns, nr, nm, mods, redirects };
  };
  /**
   * Layout of Deno 2.0 and 2.1: u64 length of the block, then specifiers (with offset), redirects (text),
   * records “type, u64 length, data”.
   */
  const older = () => {
    const rl = u64('remote modules'), r0 = p, rend = r0 + rl;
    if (rend > b.length) throw new Error('remote modules: beyond the end of the file');
    const ns = u32('specifiers'), nr = u32('redirections');
    if (ns > 1_000_000 || nr > 1_000_000) throw new Error('implausible module tables');
    const spec: [string, number][] = [];
    for (let i = 0; i < ns; i++) { const l = u32('specifier'); spec.push([bytes(l, 'specifier').toString('utf8'), u32('offset')]); }
    const redirects: string[] = [];
    for (let i = 0; i < nr; i++) { const a = bytes(u32('redirection'), 'redirection').toString('utf8'), z = bytes(u32('redirection'), 'redirection').toString('utf8'); if (redirects.length < rows) redirects.push(`${a} → ${z}`); }
    const d0 = p, at2 = new Map<number, { mt: number; off: number; len: number }>();
    while (p < rend) { const o = p - d0; need(9, 'module record'); const mt = b[p++]; const len = u64('module'), off = p; bytes(len, 'module'); at2.set(o, { mt, off, len }); }
    if (p !== rend) throw new Error('inconsistent remote-module block');
    const mods: any[] = [], taken = new Set<string>();
    spec.forEach(([s, o], i) => { const r = at2.get(o); if (!r) return; let q = remotePath(s, i); if (taken.has(q)) q = `deno-remote/${i}`; taken.add(q); files.push({ path: q, off: r.off, size: r.len, role: `remote module ${MEDIA[r.mt] ?? r.mt}` }); if (mods.length < rows) mods.push({ specifier: s, type: MEDIA[r.mt] ?? r.mt, size: r.len }); });
    return { ns, nr, nm: at2.size, mods, redirects };
  };
  /** Virtual file system: JSON header (array of entries, or root folder in 2.0/2.1), data, signature. */
  const vfsRead = () => {
    const vl = u64('virtual file system'), vfs = JSON.parse(bytes(vl, 'virtual file system').toString('utf8'));
    const dl = u64('file system data'), data0 = p; bytes(dl, 'file system data');
    need(8, 'end signature');
    if (!b.subarray(p, p + 8).equals(MAGIC)) throw new Error('end signature “d3n0l4nd” missing');
    let nfiles = 0, ndirs = 0, nlinks = 0, bad = 0;
    const span = (o: any): [number, number] | null => (Array.isArray(o) ? [Number(o[0]), Number(o[1])] : o && typeof o === 'object' && 'o' in o ? [Number(o.o), Number(o.l)] : null);
    const walk = (entries: any[], dir: string, depth: number): void => {
      if (depth > 512) { anomalies.push('virtual file system: more than 512 levels, the rest is not read'); return; }
      for (const e of entries ?? []) {
        const [kind, v] = Object.entries(e)[0] ?? [];
        const v2 = v as any, name = String(v2?.n ?? ''), path = dir ? `${dir}/${name}` : name;
        if (kind === 'Dir') { ndirs++; walk(v2.e, path, depth + 1); }
        else if (kind === 'Symlink') nlinks++;
        else if (kind === 'File') {
          nfiles++;
          const add = (o: any, suf: string, role: string) => { const s = span(o); if (!s) return; if (s[0] + s[1] > dl) { bad++; return; } files.push({ path: `deno-vfs/${path}${suf}`, off: data0 + s[0], size: s[1], role }); };
          add(v2.o, '', v2.x ? 'executable file' : 'file'); if (JSON.stringify(v2.m) !== JSON.stringify(v2.o)) add(v2.m, '.deno-transpile.js', 'transpiled'); add(v2.s, '.deno-sourcemap.json', 'source map'); add(v2.c, '.deno-cjs.json', 'CommonJS analysis');
        }
      }
    };
    walk(Array.isArray(vfs) ? vfs : [{ Dir: vfs }], '', 0);
    if (bad) anomalies.push(`${plural(bad, 'region')} of the virtual file system beyond its data: not listed`);
    return { files: nfiles, folders: ndirs, links: nlinks, bytes: dl };
  };
  if (!stop) {
    let layout = '', first = '';
    for (const [name, fn] of [['Deno 2.2 and later', recent], ['Deno 2.0 or 2.1', older]] as const) {
      p = start; files.length = mark;
      try { const r = fn(); const v = vfsRead(); layout = name; info.layout = name; info.remote_modules = { count: r.nm, ...(r.nm > r.mods.length ? { not_shown: r.nm - r.mods.length } : {}), list: r.mods }; if (r.nr) info.redirections = { count: r.nr, list: r.redirects }; if (r.ns) info.specifiers = r.ns; info.filesystem = v; break; } catch (e: any) { first ||= e.message; }
    }
    if (!layout) { p = start; files.length = mark; stop = first; }
  }
  if (stop) { anomalies.push(`reading stopped after the metadata (${stop}): layout of another Deno version or damaged section; the rest is not listed`); info.coverage = 'partial'; }
  else info.coverage = 'complete';
  return { info: { ...info, anomalies }, files, anomalies };
}
