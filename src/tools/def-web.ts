// Websites: what a site serves, read without a login and without getting around anything. Same views whatever the
// source: a live address, the same page opened in the installed browser, a HAR, a saved page, a WARC, a folder, a ZIP.
import { existsSync, mkdirSync, statSync } from 'node:fs';
import { basename, dirname, extname, join, relative, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { t, InputError } from '../core/schema.ts';
import type { Ctx, Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { TARGET } from './def-session.ts';
import { isBox, piecesOf } from './inside.ts';
import { newLeft, leftNotes } from '../archive/contents.ts';
import { openArchive } from '../archive/archive.ts';
import { mitmSaved, sazSaved } from '../formats/captures.ts';
import { parsePlistAny, readCapped, walkDir } from '../util/files.ts';
import { bundler, safeSource } from '../web/js.ts';
import { jsFacts, type JsFacts } from '../web/api.ts';
import { dated, libraries, techCount, technologies, type Lib, type Seen, type Tech } from '../web/tech.ts';
import { burpSaved, exchanges, harParse, layout, webarchiveSaved, type Saved } from '../web/saved.ts';
import { capture, extOf, fromFiles, fromHar, fromMhtml, fromPage, fromSaved, fromWarc, head, parsePages, scriptsIn, seenIn, sourcesOf, text, toHar, type Code, type Res, type Site, type Sources } from '../web/site.ts';
import { render } from '../external/render.ts';
import type { Page } from '../web/html.ts';
import { cutList, cutText, plural, topCounts } from '../util/cut.ts';
import { sizeText } from '../util/bin.ts';
import { writeNew } from '../util/write.ts';

const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };
const wrap = <T>(f: () => T): T => { try { return f(); } catch (e: any) { if (e instanceof InputError) throw e; throw new InputError(e.message); } };
const hostOf = (u: string): string => { try { return new URL(u).host; } catch { return ''; } };
/** Domain without its subdomains, as far as a short list of public suffixes tells. */
const apex = (h: string): string => { const p = h.replace(/:\d+$/, '').split('.'); if (p.length < 3 || /^\d+$/.test(p[p.length - 1])) return p.join('.'); return p.slice(/^(?:co|com|org|net|gov|gouv|ac|edu|or|ne|go|asso)$/.test(p[p.length - 2]) && p[p.length - 1].length === 2 ? -3 : -2).join('.'); };

// ---------- The site of a target ----------
function build(x: Target): Site {
  const b = x.data;
  switch (x.ident.type) {
    case 'har': return fromHar(harParse(b), x.name);
    case 'mitm': return fromSaved(mitmSaved(b).list, 'mitmproxy capture');
    case 'saz': return fromSaved(sazSaved(new Map((openArchive(b, 'zip')?.entries ?? []).map((e) => [e.path, e.read]))), 'Fiddler capture');
    case 'burp': return fromSaved(burpSaved(b.toString('latin1')), 'Burp Suite export');
    case 'mhtml': return fromMhtml(b, x.name);
    case 'webarchive': return fromSaved(webarchiveSaved(parsePlistAny(b)), 'Safari web archive');
    case 'warc': return fromWarc([b]);
    case 'html': return fromPage(b, x.name, x.virtual ? [] : beside(x.path));
    case 'js': case 'ts': case 'css': case 'wasm': case 'sourcemap': return fromFiles([{ path: x.name, data: b }], x.name, 'single file');
  }
  if (isBox(x)) {
    const left = newLeft(), files: { path: string; data: Buffer }[] = [], warcs: Buffer[] = [];
    for (const p of piecesOf(x, left, { maxTotal: 2 ** 30, maxFiles: 50_000 })) { if (p.ident.type === 'warc') warcs.push(p.data); else files.push(p); }
    if (warcs.length) return fromWarc(warcs);
    if (!files.some((f) => /\.(?:html?|js|mjs|css|wasm|php|aspx?|jsp)$/i.test(f.path))) throw new InputError(`“${x.name}” (${x.ident.desc}) holds no web page, script or style.`);
    const s = fromFiles(files, x.name, x.ident.desc); s.limits.push(...leftNotes(left)); return s;
  }
  throw new InputError(`“${x.name}” (${x.ident.desc}) is not web content. Give “url” (a live site), or a HAR, saved page (.html, .mhtml, .webarchive), WARC, ZIP, Burp, Fiddler or mitmproxy capture, or “dir” (a folder).`);
}
/** Files that a browser saves next to a page: “page_files”, “page.files”, “page-Dateien”… */
function beside(path: string): { path: string; data: Buffer }[] {
  const stem = path.slice(0, path.length - extname(path).length), out: { path: string; data: Buffer }[] = [];
  for (const s of ['_files', '.files', '_fichiers', '-Dateien', '_archivos', '_bestanden', '_file', '_arquivos']) {
    const d = stem + s; if (!existsSync(d) || !statSync(d).isDirectory()) continue;
    for (const f of walkDir(d, 5000).files) { const data = readCapped(f, (64 << 20) - 1); if (data) out.push({ path: relative(dirname(path), f).replace(/\\/g, '/'), data }); }
  }
  return out;
}
const siteOf = (x: Target): Site => x.slot('site', () => wrap(() => build(x)));

// ---------- What the views compute, once ----------
const pagesOf = (x: Target): Page[] => x.slot('site-pages', () => parsePages(siteOf(x)));
const scriptsOf = (x: Target): Code[] => x.slot('site-scripts', () => scriptsIn(siteOf(x), pagesOf(x)));
const isCode = (s: Code): boolean => !s.inline || s.type === '' || /javascript|ecmascript|module|babel|jsx|^text\/partytown/.test(s.type);
const factsOf = (x: Target, c?: Ctx): Map<string, JsFacts> => x.slot('site-facts', () => { const m = new Map<string, JsFacts>(), l = scriptsOf(x).filter(isCode); l.forEach((s, i) => { if (c?.signal.aborted) return; c?.progress(i, l.length, s.url); m.set(s.url, jsFacts(s.text, short(x, s.url))); }); return m; });
interface Cookie { name: string; domain: string; path: string; secure: boolean; http_only: boolean; same_site: string; expires: string; set_by: string }
const cookiesOf = (s: Site): Cookie[] => {
  const out = new Map<string, Cookie>();
  for (const r of s.res.values()) for (const [k, v] of r.headers) if (k === 'set-cookie') for (const one of v.split(/\n/)) {
    const [nv, ...at] = one.split(';').map((q) => q.trim()), name = nv.slice(0, Math.max(0, nv.indexOf('='))) || nv, g = (n: string) => at.find((q) => q.toLowerCase().startsWith(n + '='))?.slice(n.length + 1), f = (n: string) => at.some((q) => q.toLowerCase() === n);
    if (!out.has(name)) out.set(name, { name, domain: g('domain') ?? hostOf(r.url), path: g('path') ?? '/', secure: f('secure'), http_only: f('httponly'), same_site: g('samesite') ?? 'not set', expires: g('max-age') ? `${g('max-age')} s` : g('expires') ?? 'session', set_by: r.url });
  }
  return [...out.values()];
};
const sameSite = (s: Site, u: string): boolean => !/^https?:/.test(s.url) || apex(hostOf(u)) === apex(hostOf(s.url));
const seenOf = (x: Target): Seen => x.slot('site-seen', () => { const s = siteOf(x); return seenIn(s, pagesOf(x), scriptsOf(x), { short: (u) => short(x, u), own: (u) => sameSite(s, u), cookies: [...cookiesOf(s).map((k) => k.name), ...(s.rendered?.cookies ?? []).map((k) => k.name)] }); });
const libsOf = (x: Target): Lib[] => x.slot('site-libs', () => libraries(seenOf(x)));
const techOf = (x: Target): Tech[] => x.slot('site-tech', () => dated(technologies(seenOf(x)), libsOf(x)));
const mapsOf = (x: Target): Sources[] => x.slot('site-maps', () => sourcesOf(siteOf(x)));
/** Address without what every line would repeat: the origin of the site. */
const short = (x: Target, u: string): string => {
  let o = ''; try { const v = new URL(siteOf(x).url); o = v.protocol === 'file:' ? 'file:///' : v.origin; } catch { /* raw */ }
  if (!o || !u.startsWith(o)) return u; const r = u.slice(o.length) || '/'; if (o !== 'file:///') return r; try { return decodeURIComponent(r); } catch { return r; }
};
const bytes = (l: Iterable<{ size: number }>): number => { let n = 0; for (const r of l) n += r.size; return n; };

/** Resource named by its address, its path or the end of it. */
function pick(x: Target, name: string): Res {
  const l = [...siteOf(x).res.values()].filter((r) => r.body), q = name.replace(/#(?!rendered$).*$/, ''), first = (f: (r: Res) => boolean): Res | undefined => l.find(f);
  const hit = first((r) => r.url === q) ?? first((r) => short(x, r.url) === q) ?? first((r) => short(x, r.url).split('?')[0] === (q.startsWith('/') ? q : `/${q}`)); if (hit) return hit;
  const end = l.filter((r) => r.url.split('?')[0].endsWith(q)); if (end.length === 1) return end[0];
  const any = end.length ? end : l.filter((r) => r.url.toLowerCase().includes(q.toLowerCase())); if (any.length === 1) return any[0];
  throw new InputError(any.length ? `${plural(any.length, 'file')} match “${name}”: ${any.slice(0, 8).map((r) => short(x, r.url)).join(', ')}${any.length > 8 ? '…' : ''}` : `No file “${name}” in this site (view=resources lists them).`);
}

// ---------- Opening ----------
const key = (u: string): string => u.trim().replace(/^https?:\/\//i, '').replace(/#.*$/, '').replace(/\/$/, '').toLowerCase();
/** A site is read again only when asked: the previous capture of the session is given back. */
async function live(a: any, c: Ctx): Promise<Target> {
  if (!a.refresh) { const old = [...c.session.targets.values()].reverse().find((q) => { const s = q.slots.get('site') as Site | undefined; return !!s?.source.startsWith('live') && !!s.rendered === !!a.render && (s.pagesAsked ?? 1) >= a.pages && (key(s.asked) === key(a.url) || key(s.url) === key(a.url)); }); if (old) { c.session.current = old; return old; } }
  const u = /^https?:\/\//i.test(a.url) ? a.url : `https://${a.url}`; c.session.need('network', `reading ${hostOf(u) || a.url}`); let s: Site;
  if (a.render) {
    c.session.need('exec', 'opening the page in the installed browser (its scripts run there, in a throwaway profile)');
    const seconds = Math.min(300, a.timeout * 2), r = await render(u, { seconds, agent: a.agent, signal: c.signal, progress: (w) => c.progress(0, 0, w) }).catch((e) => { throw new InputError(`${hostOf(u)}: ${e.message}`); });
    s = wrap(() => fromHar(r.har, hostOf(u))); Object.assign(s, { source: `live, in ${r.browser} (headless)`, asked: a.url, url: r.url.split('#')[0], at: new Date().toISOString() });
    const html = Buffer.from(r.html); s.rendered = { browser: r.browser, console: r.console, errors: r.errors, cookies: r.cookies, storage: r.storage, served: s.res.get(s.url)?.size ?? 0, final: html.length };
    if (html.length > 60) s.res.set(`${s.url}#rendered`, { url: `${s.url}#rendered`, status: 200, mime: 'text/html; charset=utf-8', kind: 'page', headers: [], body: html, size: html.length, note: 'final page, after its scripts ran' });
    if (!r.settled) s.limits.push(`the page was still loading when the time was up (${seconds} s: raise “timeout”)`);
    s.limits.push('what the page loads only after a click, a login or a longer stay is not there');
  } else s = await capture(a.url, { pages: a.pages, files: a.files, bytes: a.mb * 2 ** 20, timeout: a.timeout * 1000, agent: a.agent, images: a.images, signal: c.signal, progress: (n, m, w) => c.progress(n, m, w) }).catch((e) => { throw new InputError(e.message); });
  s.pagesAsked = a.pages;
  const x = c.session.add(`${(hostOf(s.url) || 'site').replace(/[:[\]]/g, '_')}.har`, toHar(s), {}, true); x.slot('site', () => s); return x;
}
function folder(a: any, c: Ctx): Target {
  const d = c.session.path(a.dir); if (!existsSync(d) || !statSync(d).isDirectory()) throw new InputError(`“${d}” is not a folder.`);
  const old = a.refresh ? undefined : [...c.session.targets.values()].reverse().find((q) => (q.slots.get('site') as Site | undefined)?.asked === d); if (old) { c.session.current = old; return old; }
  const skip = { big: 0, dep: 0, over: 0 }, max = a.files > 400 ? a.files : 20_000, files: { path: string; data: Buffer }[] = []; let total = 0;
  const w = walkDir(d, max, (f) => { if (/[\\/](?:node_modules|\.git)[\\/]/.test(f.slice(d.length))) { skip.dep++; return false; } return true; });
  const fits = (n: number): boolean => { if (n > 128 << 20) { skip.big++; return false; } if (total + n > a.mb * 4 * 2 ** 20) { skip.over++; return false; } total += n; return true; };
  for (const f of w.files) { const data = readCapped(f, fits); if (data) files.push({ path: relative(d, f), data }); }
  const s = wrap(() => fromFiles(files, d, 'folder')); s.asked = d;
  s.limits.push(...[w.capped && `${plural(w.files.length, 'file')} read, there are more (raise “files”)`, w.deep && `${plural(w.deep, 'folder')} beyond 16 levels not walked`, w.unreadable && plural(w.unreadable, 'unreadable entry', 'unreadable entries'), skip.dep && `${plural(skip.dep, 'file')} of node_modules and .git not read`, skip.big && `${plural(skip.big, 'file')} over 128 MB not read`, skip.over && `${plural(skip.over, 'file')} beyond ${a.mb * 4} MB in total not read (raise “mb”)`].filter((v): v is string => !!v));
  const x = c.session.add(`${basename(d)}.har`, toHar(s), {}, true); x.slot('site', () => s); return x;
}

// ---------- Views ----------
const page = <T>(l: T[], a: any, what: string): { data: T[]; limits: string[] } => ({ data: l.slice(a.offset, a.offset + a.limit), limits: l.length > a.offset + a.limit ? [`${l.length} ${what}: ${a.offset + 1} to ${a.offset + a.limit} shown (offset, limit, filter)`] : a.offset ? [`${l.length} ${what} in total`] : [] });
/** Address with its identifiers replaced, so that the calls to one endpoint are counted together. */
const pattern = (u: string): string => { try { const v = new URL(u); return `${v.origin}${v.pathname.replace(/\/(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{16,}|(?=[^/]*\d)[A-Za-z0-9_-]{22,})(?=\/|$)/gi, '/{id}')}`; } catch { return u; } };
const isApi = (q: Saved): boolean => (/json|graphql|protobuf|xml|grpc|octet/.test(q.mime) && !/html|svg|xhtml|manifest/.test(q.mime)) || (!!q.method && q.method !== 'GET') || !!q.messages;
function overview(x: Target, c: Ctx): any {
  const s = siteOf(x), P = pagesOf(x), main = P.find((p) => p.url === `${s.url}#rendered`) ?? P.find((p) => p.url === s.url) ?? P[0], own = s.res.get(s.url), by = new Map<string, Res[]>(), sc = scriptsOf(x), T = techOf(x), cats: Record<string, string[]> = {}, facts = factsOf(x, c), maps = mapsOf(x), libs = libsOf(x);
  for (const r of s.res.values()) { const l = by.get(r.kind); if (l) l.push(r); else by.set(r.kind, [r]); }
  for (const q of T) (cats[q.category] ??= []).push(`${q.name}${q.version ? ` ${q.version}` : ''}${q.implied ? ' (implied)' : ''}`);
  const calls = [...facts.values()].flatMap((f) => f.calls), third = new Map<string, number>(); if (/^https?:/.test(s.url)) for (const u of seenOf(x).urls) { const h = hostOf(u); if (h && !sameSite(s, u)) third.set(h, (third.get(h) ?? 0) + 1); }
  const observed = new Set((s.traffic ?? []).filter(isApi).map((q) => `${q.method} ${pattern(q.url)}`)), inl = sc.filter((q) => q.inline && isCode(q)), files = maps.reduce((n, m) => n + m.files.length, 0), withText = maps.reduce((n, m) => n + m.files.filter((f) => f.text !== null).length, 0), chars = main?.text.length ?? 0;
  const forms = P.flatMap((p) => p.forms), sw = [...new Set([...facts.values()].flatMap((f) => f.workers).filter((w) => w.via === 'service worker').map((w) => w.url))], server = { ...(s.ip ? { address: s.ip } : {}), ...(s.protocols ? { protocols: s.protocols.join(', ') } : {}), ...(own && head(own, 'server') ? { software: head(own, 'server') } : {}), ...(s.tls ? { tls: `${s.tls.protocol}, certificate by ${s.tls.issuer}, until ${s.tls.to.slice(0, 10)}${s.tls.valid ? '' : ` — NOT VALID: ${s.tls.problem}`}` } : {}) };
  return {
    target: x.id, address: s.url, ...(s.asked && s.asked !== s.url ? { asked: s.asked } : {}), source: s.source, ...(s.at ? { read_at: s.at } : {}),
    ...(s.gate ? { stopped_by: { what: s.gate.what, kind: s.gate.kind, evidence: s.gate.evidence, way_on: s.gate.kind === 'unavailable' ? 'try again later (refresh=true)' : 'Opsis does not get around this. Open the site in your own browser, save the network log as a HAR with content (DevTools), and give that file to website.' } } : {}),
    ...(main?.title ? { title: main.title } : {}), ...(main?.description ? { description: cutText(main.description, 300) } : {}), ...(main?.lang ? { language: main.lang } : {}), ...(own?.status ? { status: own.status } : {}), ...(s.hops.length > 1 ? { redirects: s.hops.map((h) => `${h.status} ${h.url}`) } : {}), ...(Object.keys(server).length ? { server } : {}),
    technologies: T.length ? cats : 'none recognized',
    content: Object.fromEntries([...by].sort((m, n) => bytes(n[1]) - bytes(m[1])).map(([k, l]) => [k, `${l.length}, ${sizeText(bytes(l))}`])), ...(inl.length ? { scripts_in_the_pages: `${inl.length}, ${sizeText(inl.reduce((n, q) => n + q.text.length, 0))}` } : {}),
    ...(libs.length ? { libraries: cutList(libs.map((l) => `${l.name}${l.version ? ` ${l.version}` : ''}`), 40) } : {}), ...(third.size ? { other_sites_used: cutList([...third].sort((m, n) => n[1] - m[1]).map(([h, n]) => `${h} (${n})`), 40) } : {}),
    ...(calls.length || observed.size ? { network_calls: { ...(observed.size ? { observed: observed.size } : {}), in_the_code: calls.length, ...(calls.length ? { examples: calls.filter((q) => !/^\{/.test(q.url)).slice(0, 8).map((q) => `${q.method} ${q.url}`) } : {}) } } : {}),
    ...(files ? { original_sources: `${plural(files, 'file')} named by ${plural(maps.filter((m) => m.files.length).length, 'source map')}, ${withText} with their text` } : {}), ...(forms.length ? { forms: `${forms.length}${forms.some((f) => f.password) ? ', one asks for a password' : ''}` } : {}), ...(sw.length ? { service_worker: sw } : {}),
    ...(s.robots ? { robots: `${plural(s.robots.groups.reduce((n, g) => n + g.rules.length, 0), 'rule')}, ${plural(s.sitemaps.length, 'sitemap')}${s.announced ? ` (${plural(s.announced, 'address', 'addresses')} announced)` : ''}` } : {}),
    ...(s.rendered ? { in_the_browser: { page_served: sizeText(s.rendered.served), page_built: sizeText(s.rendered.final), ...(s.rendered.errors.length ? { script_errors: s.rendered.errors.slice(0, 10) } : {}), ...(s.rendered.console.length ? { console: cutList(s.rendered.console, 15) } : {}), ...(s.rendered.storage.length ? { stored: cutList(s.rendered.storage, 30) } : {}) } } : {}),
    ...(!s.rendered && P.length && sc.length && !s.gate && (chars < 60 || (chars < 400 && /<(div|main|section)[^>]*\sid=["']?(?:root|app|__next|__nuxt|___gatsby|q-app|main-app|mount|application|react-root|svelte)["']?[^>]*>\s*(?:<!--[^>]*-->\s*)?<\/\1>|<(app-root|flt-glass-pane|flutter-view)[^>]*>\s*<\/\2>/i.test(own ? text(own) : ''))) ? { note: `the page holds almost no text (${chars} characters): its scripts build it. render=true opens it in the installed browser, and reads the result and the real network calls` } : {}),
  };
}
const SECURITY = ['strict-transport-security', 'content-security-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'cross-origin-opener-policy', 'cross-origin-embedder-policy', 'cross-origin-resource-policy'];
function headersView(x: Target): any {
  const s = siteOf(x), r = s.res.get(s.url) ?? [...s.res.values()][0], meta = pagesOf(x).flatMap((p) => p.meta).find(([k]) => k === 'content-security-policy')?.[1], csp = head(r, 'content-security-policy') ?? meta, ck = s.rendered?.cookies.length ? s.rendered.cookies : cookiesOf(s), names = [...new Set(r.headers.map(([k]) => k))].filter((k) => k !== 'set-cookie');
  return {
    address: r.url, status: r.status, headers: r.headers.length ? Object.fromEntries(names.map((k) => [k, cutText(r.headers.filter(([n]) => n === k).map(([, v]) => v).join(', '), 2000)])) : 'this source keeps no header',
    ...(r.headers.length ? { security_headers: Object.fromEntries(SECURITY.map((k) => [k, head(r, k) ? cutText(head(r, k)!, 300) : k === 'content-security-policy' && meta ? 'set in the page (meta)' : 'absent'])) } : {}),
    ...(csp ? { content_security_policy: Object.fromEntries(csp.split(';').map((d) => d.trim().split(/\s+/)).filter((d) => d[0]).map(([k, ...v]) => [k, cutList(v, 60)])) } : {}), cookies: ck.length ? ck : 'none set',
  };
}
function apiView(x: Target, a: any, c: Ctx): { data: any; limits: string[] } {
  const s = siteOf(x), facts = factsOf(x, c), F = [...facts.values()], f = rx(a.filter), ok = (v: { method?: string; url: string }) => !f || f.test(`${v.method ?? ''} ${v.url}`), calls = F.flatMap((q) => q.calls).filter(ok), seen = new Map<string, { method: string; url: string; status: Set<number>; type: string; n: number; sent?: string; params: Set<string>; messages: number }>();
  for (const q of s.traffic ?? []) {
    if (!isApi(q)) continue; const u = pattern(q.url), k = `${q.method} ${u}`, e = seen.get(k) ?? { method: q.messages ? 'WebSocket' : q.method ?? 'GET', url: u, status: new Set<number>(), type: q.mime.split(';')[0], n: 0, params: new Set<string>(), messages: 0 };
    e.n++; e.status.add(q.status); e.sent ??= q.sent; e.messages += q.messages?.length ?? 0; try { for (const p of new URL(q.url).searchParams.keys()) e.params.add(p); } catch { /* raw */ } seen.set(k, e);
  }
  const ob = [...seen.values()].filter(ok).sort((m, n) => n.n - m.n), g = F.flatMap((q) => q.graphql).filter((q) => !f || f.test(`${q.kind} ${q.name}`)), so = F.flatMap((q) => q.sockets).filter(ok), wk = F.flatMap((q) => q.workers).filter(ok), conf: Record<string, Record<string, string>> = {}, env: Record<string, string> = {}, bases = [...new Set(F.flatMap((q) => q.bases))];
  for (const q of F) { for (const [k, v] of Object.entries(q.config)) if (Object.keys(v).length) conf[k] = { ...conf[k], ...v }; Object.assign(env, q.env); }
  const bad = [...facts].filter(([, q]) => !q.parsed).map(([u]) => short(x, u)), p = page(calls.map((q) => ({ method: q.method, url: q.url, call: q.via, at: q.at, ...(q.sends ? { sends: q.sends.join(', ') } : {}) })), a, 'calls in the code');
  const data = {
    ...(ob.length ? { observed: cutList(ob.map((q) => ({ method: q.method, url: q.url, calls: q.n, status: [...q.status].join(', '), type: q.type, ...(q.params.size ? { parameters: [...q.params].slice(0, 30).join(', ') } : {}), ...(q.sent ? { sent: cutText(q.sent, 300) } : {}), ...(q.messages ? { messages: q.messages } : {}) })), 500) } : {}),
    ...(calls.length ? { in_the_code: p.data } : {}), ...(g.length ? { graphql: cutList(g.map((q) => `${q.kind} ${q.name} — ${q.at}`), 500) } : {}), ...(so.length ? { sockets: so.map((q) => `${q.via} ${q.url} — ${q.at}`) } : {}), ...(wk.length ? { workers: wk.map((q) => `${q.via} ${q.url} — ${q.at}`) } : {}),
    ...(bases.length ? { base_addresses: bases } : {}), ...(Object.keys(conf).length ? { services_configured: conf } : {}), ...(Object.keys(env).length ? { build_variables: env } : {}),
  };
  return { data: Object.keys(data).length ? data : { result: `no network call ${f ? 'matches this filter' : 'found in the code'}`, scripts_read: F.length }, limits: [...p.limits, ...(bad.length ? [`${plural(bad.length, 'script')} not parsed, searched as text only: ${bad.slice(0, 4).join(', ')}${bad.length > 4 ? '…' : ''}`] : []), ...(calls.length ? ['{name} stands for a value known only when the code runs'] : [])] };
}
const OWN = /^(?:https?|file|mailto|tel|javascript|data|blob|about):/i;
function linksView(x: Target, a: any): { data: any; limits: string[] } {
  const s = siteOf(x), P = pagesOf(x), f = rx(a.filter), all = new Map<string, string>(); for (const p of P) for (const l of p.anchors) if (!all.get(l.href)) all.set(l.href, l.text);
  const L = [...all].filter(([u, n]) => !f || f.test(`${u} ${n}`)), web = L.filter(([u]) => /^(?:https?|file):/.test(u)), out = web.filter(([u]) => !sameSite(s, u)), k = (re: RegExp): string[] => [...new Set(L.filter(([u]) => re.test(u)).map(([u]) => { try { return decodeURIComponent(u.replace(re, '').split('?')[0]); } catch { return u; } }))];
  const mails = [...new Set([...k(/^mailto:/i), ...P.flatMap((p) => p.text.match(/\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{2,63}){1,4}\b/g) ?? [])])].filter((m) => m && (!f || f.test(m))), p = page(web.filter(([u]) => sameSite(s, u)).map(([u, n]) => ({ address: short(x, u), text: cutText(n, 80) })), a, 'links inside the site');
  const links = P.flatMap((q) => q.links), feeds = links.filter((l) => /rss|atom|opensearch/.test(l.type ?? '')), lang = links.filter((l) => l.hreflang), forms = P.flatMap((q) => q.forms.map((z) => ({ page: short(x, q.url), method: z.method, action: short(x, z.action), fields: z.fields.map((y) => `${y.name}${y.type === 'text' ? '' : ` (${y.type})`}`).slice(0, 60).join(', ') }))), frames = [...new Set(P.flatMap((q) => q.frames))], apps = [...new Set(L.filter(([u]) => /^[a-z][\w+.-]*:/i.test(u) && !OWN.test(u)).map(([u]) => u))];
  return { data: {
    inside: p.data, ...(out.length ? { outside: cutList(out.map(([u, n]) => `${u}${n ? ` — ${cutText(n, 60)}` : ''}`), 200) } : {}), ...(forms.length ? { forms: cutList(forms, 100) } : {}), ...(mails.length ? { mail_addresses: cutList(mails, 200) } : {}), ...(k(/^tel:/i).length ? { phone_numbers: k(/^tel:/i) } : {}),
    ...(feeds.length ? { feeds: [...new Set(feeds.map((l) => l.href))] } : {}), ...(lang.length ? { languages: cutList([...new Set(lang.map((l) => `${l.hreflang} ${l.href}`))], 100) } : {}), ...(frames.length ? { frames } : {}), ...(apps.length ? { application_links: cutList(apps, 100) } : {}),
  }, limits: [...p.limits, ...(P.length === 1 && /^live/.test(s.source) && !s.rendered ? ['one page read: pages=20 follows the links of the site'] : [])] };
}
function filesView(x: Target): any {
  const s = siteOf(x), P = pagesOf(x), out: any[] = [], all = [...s.res.values()], get = (re: RegExp) => all.filter((r) => r.body && re.test(r.url.split('?')[0]));
  if (s.robots) out.push({ file: 'robots.txt', rules: s.robots.groups.map((g) => ({ visitors: g.agents.join(', '), disallow: cutList(g.rules.filter((r) => !r.allow).map((r) => r.path), 100), ...(g.rules.some((r) => r.allow) ? { allow: cutList(g.rules.filter((r) => r.allow).map((r) => r.path), 50) } : {}), ...(g.delay ? { delay_s: g.delay } : {}) })), sitemaps: s.robots.sitemaps });
  for (const r of get(/\/(?:\.well-known\/)?(?:security|humans|ads|app-ads|llms|llms-full)\.txt$/)) out.push({ file: short(x, r.url), text: cutText(text(r), 3000) });
  for (const r of get(/\.well-known\/(?!security)[\w./-]+$/)) { let j: any; try { j = JSON.parse(text(r)); } catch { j = text(r); } const w = typeof j === 'string' ? j : JSON.stringify(j); out.push({ file: short(x, r.url), content: w.length > 6000 ? cutText(w, 6000) : j }); }
  for (const r of get(/sitemap[\w-]*\.xml$/)) { const w = text(r); out.push({ file: short(x, r.url), kind: /<sitemapindex/.test(w) ? 'index of sitemaps' : 'list of pages', addresses: cutList([...w.matchAll(/<loc>\s*(?:<!\[CDATA\[)?([^<\]]+)/g)].map((m) => m[1].trim()), 100) }); }
  for (const r of all.filter((q) => q.body && (q.kind === 'manifest' || P.some((p) => p.links.some((l) => /\bmanifest\b/.test(l.rel) && l.href === q.url))))) {
    try { const j = JSON.parse(text(r)); out.push({ file: short(x, r.url), kind: j.manifest_version ? 'browser extension manifest' : 'application manifest', name: j.name ?? j.short_name, ...(j.version ? { version: j.version } : {}), display: j.display, start: j.start_url, scope: j.scope, related: j.related_applications, shortcuts: j.shortcuts?.map((q: any) => `${q.name}: ${q.url}`), ...(j.permissions ? { permissions: j.permissions, host_permissions: j.host_permissions } : {}) }); }
    catch { out.push({ file: short(x, r.url), kind: 'application manifest', note: 'unreadable JSON' }); }
  }
  for (const r of get(/\.ico$/)) out.push({ file: short(x, r.url), kind: 'icon', bytes: r.size, sha256: createHash('sha256').update(r.body!).digest('hex') });
  for (const r of get(/\.LICENSE\.txt$/)) out.push({ file: short(x, r.url), kind: 'licenses of the bundled code', text: cutText(text(r), 4000) });
  const types = new Map<string, number>(); for (const j of P.flatMap((p) => p.data)) for (const q of Array.isArray(j?.['@graph']) ? j['@graph'] : [j]) { const k = [q?.['@type']].flat().join(', ') || '?'; types.set(k, (types.get(k) ?? 0) + 1); }
  if (types.size) out.push({ file: '(in the pages)', kind: 'structured data (JSON-LD)', types: topCounts(types, 40) });
  const com = [...new Set(P.flatMap((p) => p.comments))].filter((k) => !/^\[if |^<!\[|^\/?wp:|^\/?ko\b|^\$|^[\s\-[\]/]*$/.test(k)); if (com.length) out.push({ file: '(in the pages)', kind: 'comments left in the source', comments: cutList(com.map((k) => cutText(k.replace(/\s+/g, ' '), 300)), 60) });
  return out.length ? out : { result: 'none of the conventional files (robots.txt, sitemap.xml, security.txt, manifest…)' };
}
/** Writes files under a folder: never outside it, never over something that exists, long paths counted. */
function writer(dir: string): { put: (p: string, b: Buffer | string) => void; n: number; long: number } {
  const dirs = new Set<string>(), w = { n: 0, long: 0, put: (p: string, b: Buffer | string): void => {
    const f = resolve(dir, p), rel = relative(dir, f); if (!rel || rel.startsWith('..')) return; if (process.platform === 'win32' && f.length > 255) { w.long++; return; }
    const d = dirname(f); if (!dirs.has(d)) { mkdirSync(d, { recursive: true }); dirs.add(d); } writeNew(f, b); w.n++;
  } };
  mkdirSync(dir, { recursive: true }); return w;
}
const tooLong = (n: number): string[] => (n ? [`${plural(n, 'file')} not written: path longer than Windows accepts (choose a shorter folder)`] : []);
/** Original sources under their own paths; two different files of the same name both stay. */
function putSources(put: (p: string, b: string) => void, l: { path: string; text: string | null }[], under = ''): number {
  const used = new Map<string, string>(); let n = 0;
  for (const q of l) { if (q.text === null) continue; const base = safeSource(q.path) || 'source'; let r = base; for (let k = 2; used.has(r.toLowerCase()) && used.get(r.toLowerCase()) !== q.text; k++) r = `${base}~${k}`; if (used.has(r.toLowerCase())) continue; used.set(r.toLowerCase(), q.text); put(under ? join(under, r) : r, q.text); n++; }
  return n;
}
function save(x: Target, a: any, c: Ctx): any {
  if (!a.out) throw new InputError('Give “out”: a file ending with .har, or a folder to create.');
  c.session.need('write', 'saving the site'); const o = c.session.path(a.out), s = siteOf(x); if (existsSync(o)) throw new InputError(`“${o}” already exists.`);
  if (/\.har$/i.test(o)) { mkdirSync(dirname(o), { recursive: true }); writeNew(o, x.ident.type === 'har' ? x.data : toHar(s)); return { data: { file: o, answers: s.res.size }, limits: s.limits }; }
  const w = writer(o); for (const { path, item } of layout([...s.res.values()].filter((r) => r.body?.length))) w.put(path, item.body!);
  const src = putSources(w.put, mapsOf(x).flatMap((m) => m.files), '_sources'); w.put('_exchanges.json', exchanges(s.traffic ?? [...s.res.values()]));
  return { data: { folder: o, files: w.n, ...(src ? { original_sources: `${src} in _sources` } : {}) }, limits: [...s.limits, ...tooLong(w.long)] };
}
function sourcesView(x: Target, a: any, c: Ctx): any {
  const s = siteOf(x), M = mapsOf(x), f = rx(a.filter), all = M.flatMap((m) => m.files.map((q) => ({ ...q, map: m.map, of: m.of }))), l = all.filter((q) => !f || f.test(q.path)), without = all.filter((q) => q.text === null).length, lack = without ? [`${plural(without, 'source')} named without its text`] : [];
  if (!all.length) return { data: { result: 'no source map served with this site', scripts_and_styles_looked_at: [...s.res.values()].filter((r) => r.kind === 'script' || r.kind === 'style').length, ...(M.some((m) => m.note) ? { unreadable: M.filter((m) => m.note).map((m) => `${m.map}: ${m.note}`) } : {}) }, limits: s.limits, next: ['website view=scripts', 'js view=unbundle'] };
  if (a.path) {
    const q = all.find((z) => z.path === a.path) ?? all.find((z) => safeSource(z.path) === a.path) ?? all.find((z) => z.path.endsWith(a.path)); if (!q) throw new InputError(`No original source “${a.path}” (view=sources lists them).`);
    if (q.text === null) throw new InputError(`“${q.path}” is named by ${short(x, q.map)}, which does not carry its text.`); return { text: q.text };
  }
  if (a.out) { c.session.need('write', 'writing the original sources'); const d = c.session.path(a.out); if (existsSync(d)) throw new InputError(`“${d}” already exists.`); const w = writer(d); putSources(w.put, l); return { data: { folder: d, files: w.n }, limits: [...lack, ...tooLong(w.long)] }; }
  const p = page(l.map((q) => ({ source: q.path, bytes: q.text?.length ?? 'text not in the map', map: short(x, q.map === '(inside the file)' ? q.of : q.map) })), a, 'original sources');
  return { data: p.data.length ? p.data : { result: 'no source matches this filter' }, limits: [...p.limits, ...lack, ...s.limits], next: ['website view=sources path=<source>', 'website view=sources out=<folder>'] };
}
const EXTS: Record<string, string> = { script: 'js', style: 'css', page: 'html', wasm: 'wasm', json: 'json', map: 'map', text: 'txt', manifest: 'json' };
function openView(x: Target, a: any, c: Ctx): any {
  if (!a.path) throw new InputError('Give “path”: a file of the site (view=resources lists them), or an original source.');
  const inl = /#script(\d+)$/.exec(a.path), q = inl ? scriptsOf(x).find((z) => z.inline && (z.url === a.path || short(x, z.url) === a.path)) : undefined; let r: Res | undefined, err: any;
  if (!q) try { r = pick(x, a.path); } catch (e) { err = e; }
  const o = !r && !q ? mapsOf(x).flatMap((m) => m.files).find((z) => z.text !== null && (z.path === a.path || z.path.endsWith(a.path))) : undefined; if (!r && !q && !o) throw err;
  const last = (u: string): string => { let n = ''; try { n = decodeURIComponent(new URL(u).pathname.split('/').pop() ?? ''); } catch { /* raw */ } return n || 'index.html'; };
  let n = q ? `${last(q.url).replace(/\.\w+$/, '')}-script${inl![1]}.js` : r ? last(r.url) : basename(safeSource(o!.path)); if (r && !extOf(n) && EXTS[r.kind]) n += `.${EXTS[r.kind]}`;
  const body = q ? Buffer.from(q.text) : r ? r.body! : Buffer.from(o!.text!), y = c.session.add(n, body, {}, true);
  return { data: { target: y.id, name: y.name, type: y.ident.desc, bytes: body.length, from: r?.url ?? q?.url ?? o!.path, site: x.id }, next: y.ident.type === 'js' ? ['js', 'js view=beautify', 'js view=unbundle'] : y.ident.type === 'wasm' ? ['wasm', 'wasm view=functions'] : ['identify', 'strings', 'decode'] };
}

export const webTools: Tool[] = [
  { name: 'website', group: 'web', title: 'Website', core: true, slow: true, desc: 'Any website, from its address (url=https://…), in the installed browser (render=true, for pages built by their scripts), or from a HAR, saved page, MHTML, WARC, ZIP, Burp, Fiddler or mitmproxy file, or a folder: technologies with version and evidence, files, scripts, network calls and APIs found in the code, original sources (source maps), headers and cookies, links and forms, certificate and DNS. Reads only what the site serves: a login, CAPTCHA or bot protection is named, never bypassed.',
    input: {
      url: t.str('web address to read (network permission)'), target: TARGET, dir: t.str('folder of a saved or built site'),
      view: t.oneOf(['overview', 'technologies', 'resources', 'scripts', 'api', 'sources', 'headers', 'links', 'files', 'certificate', 'open', 'save'] as const, 'view', { def: 'overview' }),
      path: t.str('file of the site (open), or original source to read (sources)'), filter: t.str('regex'), out: t.str('file.har or folder to create (save, sources)'),
      render: t.bool('open the page in the installed Chrome, Edge or Brave, without a window (exec permission)', { def: false }),
      pages: t.int('pages to read, following the links of the site', { def: 1, min: 1, max: 5000 }), files: t.int('files fetched at most', { def: 400, min: 1, max: 50_000 }), mb: t.int('megabytes fetched at most', { def: 100, min: 1, max: 1500 }),
      timeout: t.int('seconds per request', { def: 20, min: 1, max: 300 }), images: t.bool('fetch the images too', { def: false }), agent: t.str('User-Agent to send'), refresh: t.bool('read the site again', { def: false }),
      offset: t.int('offset', { def: 0, min: 0 }), limit: t.int('count', { def: 200, min: 1, max: 200_000 }),
    },
    run: async (a, c) => {
      const x = a.url ? await live(a, c) : a.dir ? folder(a, c) : /^https?:\/\//i.test(a.target ?? '') ? await live({ ...a, url: a.target }, c) : c.target(), s = siteOf(x), f = rx(a.filter), L = s.limits;
      switch (a.view) {
        case 'technologies': {
          const l = techOf(x).filter((q) => !f || f.test(`${q.name} ${q.category}`)), b = libsOf(x).filter((q) => !f || f.test(q.name));
          return { data: l.length || b.length ? { technologies: l.sort((m, n) => m.category.localeCompare(n.category) || m.name.localeCompare(n.name)).map((q) => ({ name: q.name, version: q.version ?? '', category: q.category, evidence: q.evidence })), ...(b.length ? { libraries: b.map((q) => ({ name: q.name, version: q.version ?? '', from: q.how, where: cutText(short(x, q.where), 160) })) } : {}) } : { result: `none of the ${techCount()} known technologies recognized${f ? ' with this filter' : ''}` }, limits: L };
        }
        case 'resources': {
          const l = [...s.res.values()].filter((r) => !f || f.test(`${r.url} ${r.kind} ${r.mime} ${r.status}`)).sort((m, n) => m.kind.localeCompare(n.kind) || n.size - m.size), p = page(l.map((r) => ({ address: short(x, r.url), kind: r.kind, status: r.status || '', type: r.mime.split(';')[0], bytes: r.size, ...(r.wire !== undefined && r.wire !== r.size ? { transferred: r.wire } : {}), ...(r.by ? { asked_by: cutText(short(x, r.by), 120) } : {}), ...(r.note ? { note: r.note } : {}) })), a, 'files');
          return { data: p.data.length ? p.data : { result: 'no file matches this filter' }, limits: [...p.limits, ...L], next: ['website view=open path=<address>'] };
        }
        case 'scripts': {
          const F = factsOf(x, c), maps = new Map(mapsOf(x).map((m) => [m.of, m])), l = scriptsOf(x).filter((q) => !f || f.test(`${q.url}\n${q.text}`)).map((q) => { const k = F.get(q.url), lines = q.text.split('\n').length, m = maps.get(q.url); return { script: short(x, q.url), bytes: q.text.length, ...(q.inline ? { in_the_page: q.type || 'yes' } : {}), bundler: (isCode(q) && bundler(q.text)) || '', minified: q.text.length > 2000 && q.text.length / lines > 400, calls: k?.calls.length ?? 0, ...(m ? { original_sources: m.files.length } : {}), ...(k && !k.parsed ? { note: `not parsed (${cutText(k.error, 80)})` } : {}) }; }).sort((m, n) => n.bytes - m.bytes), p = page(l, a, 'scripts');
          return { data: p.data.length ? p.data : { result: f ? 'no script matches this filter (address or code)' : 'no script' }, limits: [...p.limits, ...L], next: ['website view=open path=<script>', 'website view=api'] };
        }
        case 'api': { const r = apiView(x, a, c); return { data: r.data, limits: [...r.limits, ...L], next: ['website view=open path=<script>', 'endpoints'] }; }
        case 'sources': return sourcesView(x, a, c);
        case 'headers': return { data: headersView(x), limits: L };
        case 'links': { const r = linksView(x, a); return { data: r.data, limits: [...r.limits, ...L] }; }
        case 'files': return { data: filesView(x), limits: L };
        case 'certificate': return { data: s.tls || s.dns ? { ...(s.tls ? { certificate: s.tls } : {}), ...(s.ip ? { address: s.ip } : {}), ...(s.protocols ? { protocols: s.protocols } : {}), ...(s.dns ? { dns: Object.fromEntries(Object.entries(s.dns).filter(([, v]) => v)) } : {}) } : { result: /^live/.test(s.source) && /^http:/.test(s.url) ? 'no certificate: this site answers over HTTP, without encryption' : 'this source keeps no certificate: read the live address (url=…)' }, limits: L };
        case 'save': return save(x, a, c);
        case 'open': return openView(x, a, c);
        default: return { data: overview(x, c), limits: L, next: [...(s.gate ? [] : ['website view=api', ...(mapsOf(x).some((m) => m.files.length) ? ['website view=sources'] : []), 'website view=technologies', 'website view=scripts']), 'website view=open path=<file>', 'secrets'] };
      }
    } },
];
