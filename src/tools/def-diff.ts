// Version comparison, similarities between targets, carrying names over.
import { t, InputError } from '../core/schema.ts';
import type { Tool, Ctx } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import type { Target } from '../core/session.ts';
import { features, match, textDiff, similarity, type Feat, type Diff } from '../native/features.ts';
import { openArchive } from '../archive/archive.ts';
import { sha256 } from '../util/bin.ts';
import { closeSync, existsSync, fstatSync, openSync, readdirSync, readlinkSync, readSync, statSync, type Dirent } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { DotNet } from '../managed/dotnet.ts';
import { JavaClass } from '../managed/javaclass.ts';
import { zip } from '../archive/archive.ts';
import { Wasm, compareWasm } from '../managed/wasm.ts';
import { compareJs } from '../web/js.ts';
import { Apk } from '../mobile/apk.ts';
import { cutList, plural } from '../util/cut.ts';

const OTHER = t.req('second target: path, identifier or name', { alias: ['b', 'new'] });
const feats = (x: Target, c: Ctx): Feat[] => x.slot('feats', () => { const l = features(x.program, x.analysis, undefined, (n, tot) => c.progress(n, tot, 'hashes')); try { c.session.db.putFeats(x.sha256, l.filter((q) => q.insns >= 5).map((q) => ({ addr: q.f.addr, name: q.name, exact: q.exact, fuzzy: q.fuzzy, vec: q.vec, size: q.insns }))); } catch { /* database unavailable */ } return l; });
const pair = (x: Target, y: Target, c: Ctx): Diff => x.slot(`diff:${y.sha256}`, () => match(feats(x, c), feats(y, c)));
const setDiffAll = (a: Iterable<string>, b: Iterable<string>) => { const A = new Set(a), B = new Set(b); return { added: [...B].filter((q) => !A.has(q)), removed: [...A].filter((q) => !B.has(q)) }; };
const setDiff = (a: Iterable<string>, b: Iterable<string>) => { const d = setDiffAll(a, b); return { added: cutList(d.added, 500), removed: cutList(d.removed, 500) }; };
const norm = (s: string) => s.replace(/\b(sub|FUN|thunk_sub|LAB|DAT|g|dat|switchD)_[0-9a-f]+\b/gi, '$1_•').replace(/0x[0-9a-f]{5,}/gi, '0x•');
const entriesOf = (x: Target): Map<string, string> | null => { let a; try { a = openArchive(x.data, x.ident.type, x.name); } catch { return null; } if (!a || a.entries.length < 2) return null; return new Map(a.entries.filter((e) => !e.dir).map((e) => { try { return [e.path, sha256(e.read())]; } catch { return [e.path, `size ${e.size}`]; } })); };

function managedDiff(x: Target, y: Target): any | null {
  if (x.ident.type === 'dotnet' && y.ident.type === 'dotnet') {
    const A = new DotNet(x.data), B = new DotNet(y.data), bad = [0, 0], m = (n: DotNet, i: number) => { const r = new Map<string, string>(); for (const ty of n.types) for (const q of ty.methods) { let il = ''; try { il = n.il(q).replace(/0x[0-9a-f]{8}/g, '').replace(/IL_[0-9a-f]+:?/g, ''); } catch { bad[i]++; } r.set(`${ty.full}.${q.name}${q.params.map((p) => p.type).join()}`, il); } return r; };
    const a = m(A, 0), b = m(B, 1);
    return { ...(bad[0] || bad[1] ? { unreadable_methods: { before: bad[0], after: bad[1] } } : {}), types: setDiff(A.types.map((q) => q.full), B.types.map((q) => q.full)), methods: { ...setDiff(a.keys(), b.keys()), modified: cutList([...a].filter(([k, v]) => b.has(k) && b.get(k) !== v).map(([k]) => k), 400) }, references: setDiff(A.references().map((r) => `${r.name} ${r.version}`), B.references().map((r) => `${r.name} ${r.version}`)), versions: [A.assembly(), B.assembly()] };
  }
  if (x.ident.type === 'apk' && y.ident.type === 'apk') {
    const A = new Apk(x.data), B = new Apk(y.data), sa = A.summary(), sb = B.summary(), bad = [0, 0], m = (k: Apk, i: number) => { const r = new Map<string, string>(); for (const c of k.env.all.values()) for (const q of c.methods) { let h = ''; try { const d = c.dex.code(q); h = d ? d.insns.map((i) => i.name + (i.idx !== undefined ? c.dex.refStr(i) : '') + (i.lit ?? '')).join(';') : ''; } catch { bad[i]++; } r.set(`${c.name.slice(1, -1).replace(/\//g, '.')}.${q.name}${q.desc}`, h); } return r; };
    const a = m(A, 0), b = m(B, 1);
    return { ...(bad[0] || bad[1] ? { unreadable_methods: { before: bad[0], after: bad[1] } } : {}), versions: [sa.version, sb.version], sdk: [sa.sdk, sb.sdk], permissions: setDiff(sa.permissions.map((q: any) => q.name), sb.permissions.map((q: any) => q.name)), components: setDiff(Object.values<any>(sa.components).flat().map((q: any) => q.name), Object.values<any>(sb.components).flat().map((q: any) => q.name)), classes: setDiff(A.env.all.keys(), B.env.all.keys()), methods: { added: [...b.keys()].filter((k) => !a.has(k)).length, removed: [...a.keys()].filter((k) => !b.has(k)).length, modified: cutList([...a].filter(([k, v]) => b.has(k) && b.get(k) !== v).map(([k]) => k), 400) }, native: setDiff(Object.values<any>(sa.native).flat() as string[], Object.values<any>(sb.native).flat() as string[]) };
  }
  if (/^(jar|war|zip)$/.test(x.ident.type) && /^(jar|war|zip)$/.test(y.ident.type)) {
    const bad = [0, 0], cls = (q: Target, i: number) => { const r = new Map<string, Map<string, string>>(); for (const e of zip(q.data).entries) { if (!e.path.endsWith('.class')) continue; try { const c = new JavaClass(e.read()); r.set(c.dotted, new Map([...c.methods.map((m) => [m.name + m.desc, m.code ? [...c.ins(m)].map((i) => `${i.op} ${i.args}`).join(';') : ''] as [string, string]), ...c.fields.map((m) => [`field ${m.name} ${m.desc}`, ''] as [string, string])])); } catch { bad[i]++; } } return r; };
    const a = cls(x, 0), b = cls(y, 1);
    if (!a.size || !b.size) return null;
    const mod: any[] = [], some = (l: string[]) => l.slice(0, 12).join('; ') + (l.length > 12 ? ` (+${l.length - 12} more)` : '');
    for (const [k, m] of a) { const n = b.get(k); if (!n) continue; const d = { added: [...n.keys()].filter((q) => !m.has(q)), removed: [...m.keys()].filter((q) => !n.has(q)), modified: [...m].filter(([q, v]) => n.has(q) && n.get(q) !== v).map(([q]) => q) }; if (d.added.length || d.removed.length || d.modified.length) mod.push({ class: k, added: some(d.added), removed: some(d.removed), modified: some(d.modified) }); }
    return { ...(bad[0] || bad[1] ? { unreadable_classes: { before: bad[0], after: bad[1] } } : {}), classes: setDiff(a.keys(), b.keys()), modified_classes: cutList(mod, 300) };
  }
  if (x.ident.type === 'wasm' && y.ident.type === 'wasm') return compareWasm(new Wasm(x.data), new Wasm(y.data));
  return null;
}

export const diffTools: Tool[] = [
  {
    name: 'diff', group: 'diff', title: 'Compare two versions', core: true, desc: 'Compares two targets of the same kind: matched native functions (identical, modified, added, removed), imports, exports, strings; .NET, Java, APK, WebAssembly, JavaScript, archives, text; two folders (path, other_path): hash of each tree, files modified, added, removed, moved (same content), permissions and links changed.',
    input: { target: TARGET, other: t.str('second target: path, identifier or name', { alias: ['b', 'new'] }), path: t.str('“before” folder (folder comparison)'), other_path: t.str('“after” folder'), max: t.int('maximum number of files per folder', { def: 200000 }), min: t.num('similarity below which a function is “modified”', { def: 0.999 }), filter: t.str('regex on the names'), limit: t.int('rows per list', { def: 60, max: 2000 }) },
    run: (a, c) => {
      if (a.path || a.other_path) { if (!a.path || !a.other_path) throw new InputError('Give path and other_path (two folders).'); const p = c.session.path(a.path), q = c.session.path(a.other_path); for (const d of [p, q]) if (!existsSync(d) || !statSync(d).isDirectory()) throw new InputError(`Folder not found: ${d}`); return dirDiff(p, q, a.limit, a.max, c.signal, a.path, a.other_path); }
      if (!a.other) throw new InputError('Give other (second target), or path and other_path for two folders.');
      const x = c.target(), y = c.session.get(a.other);
      c.session.current = x;
      const base: any = { before: `${x.name} (${x.sha256.slice(0, 12)})`, after: `${y.name} (${y.sha256.slice(0, 12)})` };
      if (x.sha256 === y.sha256) return { data: { ...base, result: 'strictly identical files' } };
      const m = managedDiff(x, y);
      if (m) return { data: { ...base, ...m } };
      if (x.isNative && y.isNative) {
        const d = pair(x, y, c), f = a.filter ? new RegExp(a.filter, 'i') : null, fx = x.program, fy = y.program;
        const same = d.matches.filter((q) => q.score >= 1), ch = d.matches.filter((q) => q.score < a.min && (!f || f.test(q.a.name) || f.test(q.b.name))).sort((p, q) => p.score - q.score), addF = d.onlyB.filter((q) => !f || f.test(q.name)).sort((p, q) => q.insns - p.insns), remF = d.onlyA.filter((q) => !f || f.test(q.name)).sort((p, q) => q.insns - p.insns), lim = (n: number, what: string) => (n > a.limit ? [`${n} ${what}: the first ${a.limit} are listed (raise “limit”)`] : []);
        return { data: { ...base, functions: { before: d.matches.length + d.onlyA.length, after: d.matches.length + d.onlyB.length, identical: same.length, modified: d.matches.length - same.length, removed: d.onlyA.length, added: d.onlyB.length }, modified: ch.slice(0, a.limit).map((q) => ({ before: `${q.a.name} ${fx.fmt(q.a.f.addr)}`, after: `${q.b.name} ${fy.fmt(q.b.f.addr)}`, similarity: Math.round(q.score * 1000) / 1000, matched_by: q.how })), added: addF.slice(0, a.limit).map((q) => ({ function: q.name, address: fy.fmt(q.f.addr), instructions: q.insns })), removed: remF.slice(0, a.limit).map((q) => ({ function: q.name, address: fx.fmt(q.f.addr), instructions: q.insns })), imports: setDiff(fx.imports.map((q) => `${q.lib ?? ''}!${q.name}`), fy.imports.map((q) => `${q.lib ?? ''}!${q.name}`)), exports: setDiff(fx.exports.map((q) => q.name ?? ''), fy.exports.map((q) => q.name ?? '')), strings: (() => { const q = setDiffAll(x.strings.list.map((s) => s.text), y.strings.list.map((s) => s.text)); return { added: cutList(q.added, a.limit), removed: cutList(q.removed, a.limit) }; })() }, limits: [...lim(ch.length, 'functions below the similarity threshold'), ...lim(addF.length, 'added functions'), ...lim(remF.length, 'removed functions')], next: ['diff_function func=… other=…'] };
      }
      const ea = entriesOf(x), eb = entriesOf(y);
      if (ea && eb) return { data: { ...base, entries: { ...setDiff(ea.keys(), eb.keys()), modified: cutList([...ea].filter(([k, v]) => eb.has(k) && eb.get(k) !== v).map(([k]) => k), 500) } } };
      const tx = x.data.toString('utf8'), ty = y.data.toString('utf8');
      if (/\.(m?js|cjs|jsx)$/i.test(x.name)) { try { return { data: { ...base, ...compareJs(tx, ty) } }; } catch { /* text diff */ } }
      if (!tx.includes('\u0000') && !ty.includes('\u0000')) return { text: textDiff(tx.split(/\r?\n/), ty.split(/\r?\n/)) };
      // Raw bytes
      const n = Math.min(x.data.length, y.data.length), zones: any[] = [];
      for (let i = 0; i < n && zones.length < a.limit;) { if (x.data[i] === y.data[i]) { i++; continue; } const s = i; let e = i; while (i < n && i - e < 16) { if (x.data[i] !== y.data[i]) e = i; i++; } zones.push({ start: '0x' + s.toString(16), bytes: e - s + 1, before: x.data.toString('hex', s, Math.min(e + 1, s + 24)), after: y.data.toString('hex', s, Math.min(e + 1, s + 24)) }); }
      return { data: { ...base, sizes: [x.data.length, y.data.length], differing_regions: zones } };
    },
  },
  {
    name: 'diff_function', group: 'diff', title: 'Compare a function', core: true, desc: 'Differences in a function\'s pseudo-C between two versions (the matching function is found automatically).', input: { target: TARGET, func: t.req('function in the first target'), other: OTHER, other_func: t.str('function in the second one (otherwise automatic matching)'), raw: t.bool('do not mask the addresses', { def: false }) },
    run: async (a, c) => {
      const x = c.target(), y = c.session.get(a.other);
      c.session.current = x;
      const f = x.func(a.func);
      let g = a.other_func ? y.func(a.other_func) : undefined, sc = '';
      if (!g) { const q = pair(x, y, c).matches.find((z) => z.a.f.addr === f.addr); if (!q) throw new InputError('No matching function in the second target; give other_func.'); g = q.b.f; sc = `similarity ${Math.round(q.score * 1000) / 1000} (${q.how})`; }
      const [p, q] = await Promise.all([x.decompiler.decompile(f.addr, { signal: c.signal }), y.decompiler.decompile(g.addr, { signal: c.signal })]);
      const n = a.raw ? (s: string) => s : norm;
      return { text: `--- ${x.name} ${x.analysis.display(f)} ${x.program.fmt(f.addr)}\n+++ ${y.name} ${y.analysis.display(g)} ${y.program.fmt(g.addr)}\n${textDiff(n(p.c).split('\n'), n(q.c).split('\n'))}`, limits: [sc].filter(Boolean) };
    },
  },
  {
    name: 'similar', group: 'diff', title: 'Similar functions', desc: 'Looks for a function across every target already analyzed (identical code or same shape), or for internal duplicates.', input: { target: TARGET, func: t.req('function'), limit: t.int('results', { def: 40 }) },
    run: (a, c) => {
      const x = c.target(), f = x.func(a.func), l = feats(x, c), q = l.find((z) => z.f.addr === f.addr);
      if (!q) throw new InputError('Function without a hash.');
      const inside = l.filter((z) => z !== q && z.insns > 4).map((z) => ({ z, s: similarity(q, z) })).filter((z) => z.s > 0.7).sort((m, n) => n.s - m.s).slice(0, a.limit);
      const db = c.session.db, ex = db.featsByHash('exact', q.exact, x.sha256, a.limit), fz = db.featsByHash('fuzzy', q.fuzzy, x.sha256, a.limit).filter((z: any) => !ex.some((e: any) => e.sha === z.sha && e.addr === z.addr));
      return { data: { hash: q.exact, in_target: inside.map((z) => ({ function: z.z.name, address: x.program.fmt(z.z.f.addr), similarity: Math.round(z.s * 1000) / 1000 })), identical_elsewhere: ex.map((z: any) => ({ target: z.target, function: z.name, address: '0x' + z.addr.toString(16) })), same_shape_elsewhere: fz.map((z: any) => ({ target: z.target, function: z.name, address: '0x' + z.addr.toString(16) })) } };
    },
  },
  {
    name: 'port_names', group: 'diff', title: 'Carry names over', writes: true, desc: 'Carries the function names of a target (with symbols or already annotated) over to the current target, by matching; also serves to recognize a library.', input: { target: TARGET, from: t.req('source target of the names'), min: t.num('minimum similarity', { def: 0.85 }), apply: t.bool('apply (otherwise preview)', { def: false }), limit: t.int('rows', { def: 100 }) },
    run: (a, c) => {
      const x = c.target(), y = c.session.get(a.from);
      c.session.current = x;
      const d = pair(x, y, c), l = d.matches.filter((q) => q.score >= a.min && q.b.named && !q.a.named);
      if (a.apply) for (const q of l) x.rename(q.a.f.addr, y.analysis.funcs.get(q.b.f.addr)?.name ?? q.b.name);
      return { data: { source: y.name, names: l.length, applied: a.apply, list: l.sort((p, q) => q.score - p.score).slice(0, a.limit).map((q) => ({ address: x.program.fmt(q.a.f.addr), name: q.b.name, similarity: Math.round(q.score * 1000) / 1000, matched_by: q.how })) } };
    },
  },
];

// ---------- Folder comparison ----------
interface TreeItem { size: number; sha: string; mode: number; link?: string }
/**
 * Tree of a folder: SHA-256 of each file (read in blocks), link targets (never followed),
 * unreadable files counted.
 */
function tree(root: string, max: number, signal: AbortSignal): { items: Map<string, TreeItem>; unread: string[]; truncated: boolean } {
  const items = new Map<string, TreeItem>(), unread: string[] = [], buf = Buffer.alloc(1 << 20);
  let truncated = false;
  const walk = (dir: string, rel: string, depth: number): void => {
    if (depth > 64 || signal.aborted) return;
    // Kind of each entry given by readdir (without following links); size, permissions and content of a file taken from
    // its open descriptor, hence from the same file
    let ents: Dirent[];
    try { ents = readdirSync(dir, { withFileTypes: true }).sort((p, q) => (p.name < q.name ? -1 : p.name > q.name ? 1 : 0)); } catch { unread.push(rel || '.'); return; }
    for (const e of ents) {
      if (items.size >= max) { truncated = true; return; }
      const f = join(dir, e.name), r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) { let l = ''; try { l = readlinkSync(f); } catch { /* unreadable target */ } items.set(r, { size: 0, sha: '', mode: 0, link: l }); continue; }
      if (e.isDirectory()) { walk(f, r, depth + 1); continue; }
      if (!e.isFile()) continue;
      try {
        const h = createHash('sha256'), fd = openSync(f, 'r');
        try {
          const st = fstatSync(fd);
          for (let n2; (n2 = readSync(fd, buf, 0, buf.length, null)) > 0;) h.update(buf.subarray(0, n2));
          items.set(r, { size: st.size, sha: h.digest('hex'), mode: st.mode });
        } finally { closeSync(fd); }
      } catch { unread.push(r); }
    }
  };
  walk(root, '', 0);
  return { items, unread, truncated };
}
/** Hash of a tree: SHA-256 of the sorted lines “path NUL hash (or ->link)”. */
const treeDigest = (m: Map<string, TreeItem>) => createHash('sha256').update([...m.keys()].sort().map((k) => `${k}\0${m.get(k)!.link !== undefined ? '->' + m.get(k)!.link : m.get(k)!.sha}\n`).join('')).digest('hex');
export function dirDiff(a: string, b: string, limit: number, max: number, signal: AbortSignal, la = a, lb = b): any {
  const A = tree(a, max, signal), B = tree(b, max, signal), cut = (l: any[]) => (l.length > limit ? { first: l.slice(0, limit), not_shown: l.length - limit } : l);
  const same: string[] = [], changed: any[] = [], added: string[] = [], removed: string[] = [], modes: any[] = [], links: any[] = [];
  for (const [k, x] of A.items) {
    const y = B.items.get(k);
    if (!y) { removed.push(k); continue; }
    if (x.link !== undefined || y.link !== undefined) { if (x.link !== y.link) links.push({ path: k, before: x.link ?? '(file)', after: y.link ?? '(file)' }); else same.push(k); continue; }
    if (x.sha === y.sha) { same.push(k); if ((x.mode & 0o777) !== (y.mode & 0o777)) modes.push({ path: k, before: (x.mode & 0o777).toString(8), after: (y.mode & 0o777).toString(8) }); continue; }
    changed.push({ path: k, size_before: x.size, size_after: y.size, gap: y.size - x.size });
  }
  for (const k of B.items.keys()) if (!A.items.has(k)) added.push(k);
  // Moves: same content, different path (a removal matched with an addition)
  const byHash = new Map<string, string[]>();
  for (const k of added) { const s = B.items.get(k)!.sha; if (s) (byHash.get(s) ?? byHash.set(s, []).get(s)!).push(k); }
  const moved: any[] = [];
  for (const k of [...removed]) { const s = A.items.get(k)!.sha, l = s ? byHash.get(s) : undefined; if (l?.length) { const to = l.shift()!; moved.push({ before: k, after: to }); removed.splice(removed.indexOf(k), 1); added.splice(added.indexOf(to), 1); } }
  const limits = [...(A.truncated || B.truncated ? [`more than ${plural(max, 'file')}: comparison limited to the first ones (max=)`] : []), ...(A.unread.length ? [`${plural(A.unread.length, 'unreadable item')} before: ${A.unread.slice(0, 10).join(', ')}${A.unread.length > 10 ? ` (+${A.unread.length - 10} more)` : ''}`] : []), ...(B.unread.length ? [`${plural(B.unread.length, 'unreadable item')} after: ${B.unread.slice(0, 10).join(', ')}${B.unread.length > 10 ? ` (+${B.unread.length - 10} more)` : ''}`] : [])];
  return {
    data: {
      before: la, after: lb, tree_hash: { before: treeDigest(A.items), after: treeDigest(B.items) }, result: treeDigest(A.items) === treeDigest(B.items) ? 'identical trees' : 'different trees',
      numbers: { before: A.items.size, after: B.items.size, identical: same.length, modified: changed.length, added: added.length, removed: removed.length, moved: moved.length, changed_permissions: modes.length, changed_links: links.length },
      modified: cut(changed.sort((p, q) => Math.abs(q.gap) - Math.abs(p.gap))), added: cut(added), removed: cut(removed), moved: cut(moved), ...(modes.length ? { permissions: cut(modes) } : {}), ...(links.length ? { links: cut(links) } : {}),
    },
    limits, next: changed.length ? [`diff target=${join(la, changed[0].path)} other=${join(lb, changed[0].path)}`] : [],
  };
}
