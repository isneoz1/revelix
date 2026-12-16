// A website as a set of files, wherever they come from: a live address, a HAR capture, a saved page (.html, .mhtml), a
// folder, a WARC or a ZIP. Nothing is run: scripts are read, and the files they name are fetched like a browser would.
import { parseExpressionAt } from 'acorn';
import { alpn, follow, hangUp, isLocal, LocalAddress, records, type Dns, type NetOpts, type Reply, type Tls } from './net.ts';
import { harFile, harSaved, mhtmlSaved, warcSaved, type Saved } from './saved.ts';
import { readPage, textOf, type Page } from './html.ts';
import { readSourceMap, type SourceMap } from './js.ts';
import type { Seen } from './tech.ts';
import { cutText, plural } from '../util/cut.ts';

export type Kind = 'page' | 'script' | 'style' | 'wasm' | 'json' | 'map' | 'manifest' | 'text' | 'image' | 'font' | 'media' | 'other';
export interface Res extends Saved { kind: Kind }
export interface Gate { kind: 'login' | 'CAPTCHA' | 'bot protection' | 'refused' | 'rate limit' | 'unavailable'; what: string; evidence: string }
export interface Hop { url: string; status: number; to?: string }
export interface Site {
  asked: string; url: string; source: string; at: string; res: Map<string, Res>; hops: Hop[]; tls?: Tls; protocols?: string[]; dns?: Dns; ip?: string; gate?: Gate; limits: string[];
  robots?: Robots; sitemaps: string[]; /** pages announced by the sitemaps */ announced: number;
  /** what was really exchanged, when the source is a capture: an address can be asked many times */ traffic?: Saved[];
  /** the page as the installed browser built it */ rendered?: { browser: string; console: string[]; errors: string[]; cookies: any[]; storage: string[]; served: number; final: number };
  pagesAsked?: number;
}
export const head = (r: { headers: [string, string][] }, k: string): string | undefined => r.headers.find(([n]) => n === k)?.[1];

const EXT: Record<string, Kind> = { js: 'script', mjs: 'script', cjs: 'script', jsx: 'script', ts: 'script', css: 'style', wasm: 'wasm', json: 'json', map: 'map', webmanifest: 'manifest', html: 'page', htm: 'page', xhtml: 'page', php: 'page', asp: 'page', aspx: 'page', jsp: 'page', txt: 'text', xml: 'text', svg: 'image', png: 'image', jpg: 'image', jpeg: 'image', gif: 'image', webp: 'image', avif: 'image', ico: 'image', bmp: 'image', woff: 'font', woff2: 'font', ttf: 'font', otf: 'font', eot: 'font', mp4: 'media', webm: 'media', mp3: 'media', ogg: 'media', m3u8: 'media', mpd: 'media', wav: 'media', m4a: 'media' };
export const extOf = (u: string): string => /\.([a-z0-9]{1,12})$/i.exec(u.split(/[?#]/)[0].split('/').pop() ?? '')?.[1].toLowerCase() ?? '';
export function kindOf(url: string, mime: string, b: Buffer | null): Kind {
  const e = EXT[extOf(url)], m = mime.toLowerCase();
  if (b && b.length > 4 && b.readUInt32BE(0) === 0x0061736d) return 'wasm';
  if (/html/.test(m)) return 'page'; if (/javascript|ecmascript/.test(m)) return 'script'; if (/css/.test(m)) return 'style'; if (/wasm/.test(m)) return 'wasm'; if (/manifest\+json/.test(m)) return 'manifest';
  if (/json/.test(m)) return e === 'map' || e === 'manifest' ? e : 'json'; if (/^image\//.test(m)) return 'image'; if (/font/.test(m)) return 'font'; if (/^(audio|video)\//.test(m)) return 'media';
  if (e && e !== 'page') return e; if (/xml|^text\//.test(m)) return e ?? 'text';
  if (b && /^\s*(?:<!doctype html|<html)/i.test(b.toString('latin1', 0, 200))) return 'page';
  return e ?? 'other';
}
const strip = (u: string): string => u.split('#')[0];
export const text = (r: Res): string => (r.body ? textOf(r.body, r.mime) : '');

// ---------- What stops the reading ----------
/** A page that stands in the way: login, CAPTCHA, protection against automated visits. It is named, never worked around. */
export function gateOf(r: { status: number; headers: [string, string][]; body: Buffer | null; url: string }, asked?: string): Gate | undefined {
  const h = (k: string) => head(r, k) ?? '', t = r.body ? r.body.toString('utf8', 0, 300_000) : '', title = /<title[^>]*>([^<]{0,200})/i.exec(t)?.[1]?.trim() ?? '', st = r.status, no = st === 401 || st === 403 || st === 405 || st === 406 || st === 429 || st === 503 || st === 202, cf = (what: string, evidence: string, kind: Gate['kind'] = 'bot protection'): Gate => ({ kind, what, evidence });
  if (/challenge/.test(h('cf-mitigated')) || (no && /\/cdn-cgi\/challenge-platform\/|_cf_chl_opt/.test(t))) return cf('Cloudflare asks for a browser check', h('cf-mitigated') ? `header cf-mitigated: ${h('cf-mitigated')}` : `status ${st}, title “${title}”`);
  if (no && /Attention Required! \| Cloudflare|error code: 10\d\d|cf-error-details/.test(t)) return cf('Cloudflare refuses this visit', `status ${st}, “${title || cutText(t, 60)}”`);
  if (no && (h('x-datadome') || h('x-dd-b') || /captcha-delivery\.com/.test(t))) return cf('DataDome asks for a check', `status ${st}, ${h('x-datadome') ? 'header x-datadome' : 'captcha-delivery.com in the page'}`);
  if (/_Incapsula_Resource/.test(t) && t.length < 5000) return cf('Imperva asks for a check', `status ${st}, _Incapsula_Resource in the page`);
  if (no && /px-captcha|_pxAppId|perimeterx/i.test(t)) return cf('HUMAN (PerimeterX) asks for a check', `status ${st}, PerimeterX script in the page`);
  if (h('x-amzn-waf-action')) return cf('AWS WAF asks for a check', `header x-amzn-waf-action: ${h('x-amzn-waf-action')}`);
  if (/challenge/.test(h('x-vercel-mitigated'))) return cf('Vercel asks for a browser check', `header x-vercel-mitigated: ${h('x-vercel-mitigated')}`);
  if (h('x-kpsdk-ct') && no) return cf('Kasada asks for a check', `status ${st}, header x-kpsdk-ct`);
  if (no && /Sucuri WebSite Firewall/.test(t)) return cf('Sucuri refuses this visit', `status ${st}, “${title}”`);
  if (no && /Reference&#32;&#35;|Access Denied[\s\S]{0,400}Reference/.test(t)) return cf('Akamai refuses this visit', `status ${st}, “${title || 'Access Denied'}”`);
  if (/\/\.within\.website\/x\/cmd\/anubis/.test(t) && /not a bot|Anubis/i.test(t) && t.length < 60_000) return cf('Anubis asks for a computation before showing the page', `“${title}”`);
  if (/The requested URL was rejected\. Please consult with your administrator/.test(t)) return cf('An F5 firewall refuses this visit', 'text of the page');
  if (no && /(?:g-recaptcha|h-captcha|cf-turnstile|geetest|arkoselabs|funcaptcha|frc-captcha)/i.test(t) && t.length < 100_000) return cf('A CAPTCHA protects this page', `status ${st}, “${title}”`, 'CAPTCHA');
  if (st === 401) return { kind: 'login', what: 'the server asks for a login', evidence: `status 401${h('www-authenticate') ? `, www-authenticate: ${cutText(h('www-authenticate'), 120)}` : ''}` };
  if (st === 429) return { kind: 'rate limit', what: 'too many requests', evidence: `status 429${h('retry-after') ? `, retry after ${h('retry-after')} s` : ''}` };
  if (st === 403 || st === 406) return { kind: 'refused', what: 'the server refuses this visit', evidence: `status ${st}${title ? `, “${cutText(title, 80)}”` : ''}` };
  if (st === 451) return { kind: 'refused', what: 'unavailable for legal reasons', evidence: 'status 451' };
  if (st >= 500) return { kind: 'unavailable', what: 'the server answers an error', evidence: `status ${st}${title ? `, “${cutText(title, 80)}”` : ''}` };
  if (asked && st === 200 && strip(asked) !== strip(r.url)) { const u = new URL(r.url), a = new URL(asked); if (/\b(?:log-?in|sign-?in|signin|sso|auth|authorize|connexion|cas|adfs|oauth2?|session\/new)\b/i.test(u.pathname) && !/\b(?:log-?in|sign-?in|sso|auth)\b/i.test(a.pathname) && (/type=["']?password/i.test(t) || u.hostname !== a.hostname)) return { kind: 'login', what: 'the address leads to a login page', evidence: `redirected to ${u.origin}${u.pathname}` }; }
  return undefined;
}

// ---------- robots.txt ----------
export interface Robots { found: boolean; text: string; groups: { agents: string[]; rules: { allow: boolean; path: string }[]; delay?: number }[]; sitemaps: string[] }
export function readRobots(t: string): Robots {
  const groups: Robots['groups'] = [], sitemaps: string[] = []; let g: Robots['groups'][0] | undefined, open = false;
  for (const l of t.split(/\r?\n/)) {
    const m = /^\s*([\w-]+)\s*:\s*(.*?)\s*(?:#.*)?$/.exec(l); if (!m) continue;
    const k = m[1].toLowerCase(), v = m[2];
    if (k === 'user-agent') { if (!g || !open) { g = { agents: [], rules: [] }; groups.push(g); open = true; } g.agents.push(v.toLowerCase()); }
    else if (k === 'sitemap') sitemaps.push(v);
    else if (g) { open = false; if ((k === 'disallow' || k === 'allow') && v) g.rules.push({ allow: k === 'allow', path: v }); else if (k === 'crawl-delay') g.delay = Number(v) || undefined; }
  }
  return { found: true, text: t, groups, sitemaps };
}
/** Rules of every visitor (“*”): the longest one wins, as the standard says (RFC 9309). */
export function allowed(r: Robots | undefined, path: string): boolean {
  const rules = r?.groups.filter((g) => g.agents.includes('*')).flatMap((g) => g.rules) ?? []; let best = -1, ok = true;
  for (const x of rules) { const re = new RegExp('^' + x.path.replace(/[.+?^{}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\$$|\$/g, (m, i, s) => (i === s.length - 1 ? '$' : '\\$'))); if (re.test(path) && (x.path.length > best || (x.path.length === best && x.allow))) { best = x.path.length; ok = x.allow; } }
  return ok;
}

// ---------- Files named by the scripts ----------
/** Value of the small functions that give the name of a chunk: literals, the identifier, {id: "name"}[id], ||, ?:, +. */
function evalName(n: any, p: string, id: string): string | undefined {
  switch (n?.type) {
    case 'Literal': return String(n.value);
    case 'Identifier': return n.name === p ? id : undefined;
    case 'TemplateLiteral': { let s = ''; for (let i = 0; i < n.quasis.length; i++) { s += n.quasis[i].value.cooked; if (n.expressions[i]) { const v = evalName(n.expressions[i], p, id); if (v === undefined) return undefined; s += v; } } return s; }
    case 'BinaryExpression': { const l = evalName(n.left, p, id), r = evalName(n.right, p, id); if (n.operator === '+') return l === undefined || r === undefined ? undefined : l + r; if (n.operator === '===' || n.operator === '==') return l === r ? 'true' : ''; return undefined; }
    case 'LogicalExpression': { const l = evalName(n.left, p, id); return n.operator === '||' ? l || evalName(n.right, p, id) : n.operator === '&&' ? (l ? evalName(n.right, p, id) : l) : l ?? evalName(n.right, p, id); }
    case 'ConditionalExpression': return evalName(n.test, p, id) ? evalName(n.consequent, p, id) : evalName(n.alternate, p, id);
    case 'MemberExpression': if (n.computed && n.object.type === 'ObjectExpression') { const k = evalName(n.property, p, id), q = n.object.properties.find((x: any) => String(x.key?.name ?? x.key?.value) === k); return q ? evalName(q.value, p, id) : undefined; } return undefined;
    case 'CallExpression': return undefined;
  }
  return undefined;
}
const keysIn = (n: any, out: Set<string>): void => { if (!n || typeof n !== 'object') return; if (n.type === 'ObjectExpression') for (const p of n.properties) if (p.key) out.add(String(p.key.name ?? p.key.value)); if (n.type === 'BinaryExpression' && /^={2,3}$/.test(n.operator)) for (const q of [n.left, n.right]) if (q.type === 'Literal') out.add(String(q.value)); for (const k of Object.keys(n)) { const v = n[k]; if (Array.isArray(v)) v.forEach((x) => keysIn(x, out)); else if (v && typeof v.type === 'string') keysIn(v, out); } };
/** Chunks of a webpack, Rspack or Next.js runtime: the function that names them is evaluated on every identifier it knows. */
export function runtimeChunks(src: string, ids: Iterable<string> = []): string[] {
  const out = new Set<string>();
  for (const m of src.matchAll(/\.(?:u|miniCssF|tu)\s*=\s*(?:function\s*\w*\s*\(([\w$]+)\)\s*\{\s*return\s*|\(?([\w$]+)\)?\s*=>\s*\(?)/g)) {
    const p = m[1] ?? m[2]; let e: any;
    try { e = parseExpressionAt(src, m.index + m[0].length, { ecmaVersion: 'latest' }); } catch { continue; }
    const keys = new Set<string>(ids); keysIn(e, keys);
    for (const k of [...keys].slice(0, 20_000)) { const v = evalName(e, p, k); if (v && /^[\w@./~%+-]+\.(?:m?js|css)(?:\?[\w=&.-]*)?$/.test(v) && !/(?:^|\/)undefined\b/.test(v)) out.add(v); }
  }
  return [...out];
}
export const chunkIds = (src: string): string[] => [...new Set([...src.matchAll(/\b[\w$]+\.e\((\d{1,7}|"[\w./@-]{1,120}")\)/g)].map((m) => m[1].replace(/"/g, '')))];
/** Addresses of the other files of the site that a script names. */
export function named(src: string, url: string, ids: Iterable<string>): string[] {
  const out = new Set<string>(), add = (f: string, base: string): void => { try { out.add(new URL(f, base).href); } catch { /* not an address */ } };
  const next = /^(.*\/_next\/)static\//.exec(url)?.[1], pub = /\b[\w$]+\.p\s*=\s*"((?:https?:)?\/[^"]{0,300})"/.exec(src)?.[1], root = next ?? (pub ? new URL(pub, url).href : undefined);
  for (const c of runtimeChunks(src, ids)) add(c, root ?? (c.includes('/') && /\/static\//.test(url) && c.startsWith('static/') ? url.slice(0, url.indexOf('/static/') + 1) : url));
  for (const m of src.matchAll(/["'`]((?:https?:\/\/|\.{0,2}\/)?[\w@~%+-][\w@./~%+-]{0,250}\.(?:m?js|wasm|css))(?:\?[\w=&.-]{0,80})?["'`]/g)) {
    const f = m[1], h = /[.-]([\w-]{6,})\.(?:m?js|css|wasm)$/.exec(f)?.[1], hashed = !!h && (/\d/.test(h) || (/[a-z]/.test(h) && /[A-Z]/.test(h))); if (/^[\w.-]+\.js$/.test(f) && !hashed) continue; // “react.js” alone is the name of a module
    if (/node_modules|^\.{1,2}\/(?:src|lib|dist|locale)\//.test(f)) continue;
    if (next && /^static\//.test(f)) add(f, next); else if (/^assets\//.test(f)) add(f, /^(.*\/)assets\//.exec(url)?.[1] ?? new URL('/', url).href); else if (/^(?:https?:|\.{0,2}\/)/.test(f) || hashed || /\.wasm$/.test(f)) add(f, url);
  }
  return [...out];
}
/** Source map announced by a file: inline, by its last line, or by a header. */
export function mapRef(r: Res, t = text(r)): string | undefined { const h = head(r, 'sourcemap') ?? head(r, 'x-sourcemap'), m = [...t.slice(-3_000_000).matchAll(/[#@]\s*sourceMappingURL=([^\s'"*`\\]+)/g)].map((q) => q[1]).filter((q) => !/[${}]/.test(q)).pop(); const u = m ?? h; if (!u) return undefined; if (u.startsWith('data:')) return u; try { return new URL(u, r.url).href; } catch { return undefined; } }

// ---------- Live capture ----------
export interface CaptureOpts { pages: number; files: number; bytes: number; timeout: number; agent?: string; images: boolean; signal?: AbortSignal; progress?: (n: number, total: number, what: string) => void }
const WELL = ['robots.txt', '.well-known/security.txt', 'humans.txt', 'ads.txt', 'llms.txt', '.well-known/assetlinks.json', '.well-known/apple-app-site-association', '.well-known/openid-configuration', '.well-known/nodeinfo', 'sitemap.xml', 'favicon.ico'];
/** Does this answer really contain the file asked for? Many sites answer their home page to everything. */
function genuine(path: string, r: Reply): boolean {
  if (r.status !== 200 || !r.body.length) return false; const t = r.body.toString('utf8', 0, 4000), html = /^\s*<(?:!doctype html|html)/i.test(t);
  if (/robots\.txt$/.test(path)) return /^\s*(?:user-agent|sitemap|disallow|allow|#)/im.test(t) && !html; if (/security\.txt$/.test(path)) return /^contact:/im.test(t); if (/sitemap.*\.xml$/.test(path)) return /<(?:urlset|sitemapindex)/.test(t);
  if (/assetlinks|apple-app-site|openid-configuration|nodeinfo/.test(path)) return /^\s*[[{]/.test(t); if (/favicon/.test(path)) return !html && !/^\s*[{<]/.test(t); return !html;
}
export async function capture(address: string, o: CaptureOpts): Promise<Site> {
  const asked = /^https?:\/\//i.test(address) ? address : `https://${address.replace(/^\/+/, '')}`, net: NetOpts = { agent: o.agent, timeout: o.timeout, signal: o.signal }, limits: string[] = [];
  let u: URL; try { u = new URL(asked); } catch { throw new Error(`“${address}” is not a web address`); }
  if (u.username || u.password) { u.username = u.password = ''; limits.push('the login written in the address was not sent'); }
  let first: { hops: Reply[]; last: Reply };
  const big = { ...net, max: Math.max(32 << 20, o.bytes) };
  try { first = await follow(u.href, big); }
  catch (e: any) { if (/^https?:\/\//i.test(address) || o.signal?.aborted) throw new Error(`${u.href}: ${why(e)}`); try { first = await follow(u.href.replace(/^https:/, 'http:'), big); limits.push(`no answer over HTTPS (${why(e)}): read over HTTP`); } catch (e2: any) { throw new Error(`${u.host}: ${why(e)}${e2.message === e.message ? '' : `; over HTTP: ${why(e2)}`}`); } }
  const { hops, last } = first, pub = !!last.ip && !isLocal(last.ip), N: NetOpts = { ...net, publicOnly: pub }, site: Site = { asked: address, url: last.url, source: 'live', at: new Date().toISOString(), res: new Map(), hops: hops.map((h) => ({ url: h.url, status: h.status, to: head(h, 'location') })), tls: last.tls, ip: last.ip, limits, sitemaps: [], announced: 0 };
  let total = 0, failed: string[] = [], asks = 0; const seen = new Set<string>();
  const put = (r: Reply, by?: string): Res => { const mime = (head(r, 'content-type') ?? '').trim(), q: Res = { url: strip(r.url), status: r.status, mime, kind: kindOf(r.url, mime, r.body), headers: r.headers, body: r.body, size: r.body.length, wire: r.wire, ms: r.ms, by, ip: r.ip, http: r.http, ...(r.cut ? { note: 'cut: larger than the limit' } : r.note ? { note: r.note } : {}) }; site.res.set(q.url, q); total += r.wire; return q; };
  for (const h of hops) { seen.add(strip(h.url)); put(h); }
  site.gate = gateOf(last, u.href);
  const origin = new URL(last.url).origin, host = new URL(last.url).hostname, more = { files: 0, bytes: 0, robots: 0, pages: 0 };
  // A name found in the code is a guess: kept only when the answer is really such a file (many sites answer their page to everything)
  const lost: string[] = [], miss = new Map<string, number>(), WANT: Partial<Record<string, RegExp>> = { js: /script|json/, mjs: /script/, css: /style/, wasm: /wasm|other/ };
  const fetchOne = async (url: string, by: string, accept?: string, guess = false): Promise<Res | null> => {
    const k = strip(url); if (seen.has(k) || !/^https?:/.test(k)) return null;
    if (guess && (miss.get(by) ?? 0) >= 25) { seen.add(k); lost.push(k); return null; }
    if (asks >= o.files) { more.files++; return null; } if (total >= o.bytes) { more.bytes++; return null; }
    seen.add(k); asks++; o.progress?.(asks, Math.min(o.files, seen.size), k);
    try {
      const f = await follow(k, { ...N, accept }), what = guess && WANT[extOf(k)];
      if (guess && (f.last.status >= 400 || (what && !what.test(kindOf(f.last.url, head(f.last, 'content-type') ?? '', f.last.body))))) { lost.push(k); total += f.last.wire; miss.set(by, (miss.get(by) ?? 0) + 1); return null; }
      if (guess) miss.set(by, -1e9); const r = put(f.last, by); if (f.last.url !== k) site.res.set(k, { ...r, url: k, note: `redirected to ${f.last.url}` }); return r;
    }
    catch (e: any) { if (o.signal?.aborted) throw e; if (e instanceof LocalAddress) limits.push(e.message); else failed.push(`${k} (${why(e)})`); return null; }
  };
  const pool = async <T>(l: T[], f: (x: T) => Promise<unknown>, n = 6): Promise<void> => { let i = 0; await Promise.all(Array.from({ length: Math.min(n, l.length) }, async () => { while (i < l.length) await f(l[i++]); })); };
  // Public records, protocols and the conventional files of the site
  const [dns, proto] = await Promise.all([pub ? records(host).catch(() => undefined) : undefined, last.tls ? alpn(host, Number(new URL(last.url).port) || 443) : null]);
  site.dns = dns; site.protocols = [...(proto ? [proto === 'h2' ? 'HTTP/2' : 'HTTP/1.1'] : [`HTTP/${last.http}`]), ...(/\bh3\b/.test(head(last, 'alt-svc') ?? '') ? ['HTTP/3'] : [])];
  // A refusal is respected: only the files written for automated visitors are still asked
  const closed = !!site.gate && site.gate.kind !== 'unavailable', lone = kindOf(last.url, head(last, 'content-type') ?? '', last.body) !== 'page';
  await pool(lone ? [] : closed ? WELL.filter((p) => /robots|security/.test(p)) : WELL, async (p) => {
    try { asks++; const r = await follow(`${origin}/${p}`, { ...N, accept: '*/*', timeout: Math.min(o.timeout, 10_000) }); seen.add(`${origin}/${p}`); if (p === 'robots.txt' && genuine(p, r.last)) site.robots = readRobots(r.last.body.toString('utf8')); if (genuine(p, r.last)) put(r.last, 'conventional address'); } catch (e: any) { if (o.signal?.aborted) throw e; /* absent */ }
  });
  site.sitemaps = [...new Set([...(site.robots?.sitemaps ?? []), ...(site.res.has(`${origin}/sitemap.xml`) ? [`${origin}/sitemap.xml`] : [])])];
  if (!closed && !lone) await pool(site.sitemaps.filter((s) => !site.res.has(strip(s))).slice(0, 10), (s) => fetchOne(s, 'robots.txt', '*/*'));
  if (site.sitemaps.length > 10) limits.push(`${site.sitemaps.length} sitemaps: the first 10 are read`);
  for (const s of site.sitemaps) { const r = site.res.get(strip(s)); if (r?.body) site.announced += (text(r).match(/<loc>/g) ?? []).length; }
  // Pages, then everything they load, then everything that what they load names
  const pages: Res[] = [], queue = [strip(last.url)], known = new Set(queue), scripts: Res[] = [], ids = new Set<string>(); let waiting: [string, string, boolean?][] = [];
  const same = (a: string): boolean => { try { return new URL(a).hostname.replace(/^www\./, '') === host.replace(/^www\./, ''); } catch { return false; } };
  if (closed) { queue.length = 0; limits.push('the site refused this visit: nothing more was asked'); }
  while (queue.length && pages.length < o.pages) {
    const batch = queue.splice(0, Math.min(6, o.pages - pages.length));
    await pool(batch, async (p) => { const r = site.res.get(p) ?? (await fetchOne(p, 'link', 'text/html,*/*;q=0.5')); if (r?.kind === 'page' && r.body) pages.push(r); });
    for (const p of pages.slice(-batch.length)) {
      const g = readPage(text(p), p.url);
      for (const s of g.scripts) if (s.src) waiting.push([s.src, p.url]);
      for (const s of g.styles) if (s.href) waiting.push([s.href, p.url]);
      for (const l of g.links) if (/(?:^|\s)(?:manifest|modulepreload|prefetch|preload)(?:\s|$)/.test(l.rel) ? !/font|image|video|audio|fetch/.test(l.as ?? '') : /search|alternate/.test(l.rel) && /opensearch/.test(l.type ?? '')) waiting.push([l.href, p.url]); else if (o.images && /icon/.test(l.rel)) waiting.push([l.href, p.url]);
      if (o.images) for (const i of g.images) waiting.push([i, p.url]);
      for (const a of g.anchors) { const k = strip(a.href); if (known.has(k) || !/^https?:/.test(k) || !same(k) || (EXT[extOf(k)] && EXT[extOf(k)] !== 'page')) continue; known.add(k); if (!allowed(site.robots, new URL(k).pathname + new URL(k).search)) { more.robots++; continue; } queue.push(k); }
    }
  }
  more.pages = queue.length;
  if (more.pages && o.pages > 1) limits.push(`${plural(more.pages, 'page')} of this site linked but not read (raise “pages”)`);
  if (more.robots && o.pages > 1) limits.push(`${plural(more.robots, 'page')} not read: robots.txt asks automated visitors not to`);
  if (lone && !closed) { const r = site.res.get(strip(last.url)); if (r?.kind === 'script') scripts.push(r); }
  for (let round = 0; (waiting.length || scripts.length) && round < 12; round++) {
    const l = waiting; waiting = [];
    await pool(l, async ([a, by, guess]) => { const r = await fetchOne(a, by, '*/*', guess); if (r?.status === 200 && r.kind === 'script') scripts.push(r); });
    const fresh = scripts.splice(0);
    for (const s of fresh) for (const i of chunkIds(text(s))) ids.add(i);
    for (const s of fresh) {
      const t = text(s), third = !same(s.url) && new URL(s.url).hostname !== host;
      const map = mapRef(s, t); if (map && !map.startsWith('data:')) waiting.push([map, s.url]);
      for (const m of t.matchAll(/serviceWorker\s*\.\s*register\(\s*["'`]([^"'`\s]{1,300})["'`]/g)) { try { waiting.push([new URL(m[1], origin).href, s.url]); } catch { /* not an address */ } }
      if (!third || pages.some((p) => text(p).includes(new URL(s.url).host))) for (const f of named(t, s.url, ids)) { const h = new URL(f).hostname; if (h === new URL(s.url).hostname || h === host) waiting.push([f, s.url, true]); }
      const lic = /For license information please see ([\w.@-]+\.LICENSE\.txt)/.exec(t.slice(0, 300))?.[1]; if (lic) waiting.push([new URL(lic, s.url).href, s.url]);
    }
    for (const r of [...site.res.values()]) if (r.kind === 'style' && r.status === 200 && !r.headers.some(([k]) => k === 'x-read')) { r.headers.push(['x-read', '1']); const t = text(r), map = mapRef(r, t); if (map && !map.startsWith('data:')) waiting.push([map, r.url]); for (const m of t.matchAll(/@import\s+(?:url\()?["']?([^"')\s;]{1,500})/g)) { try { waiting.push([new URL(m[1], r.url).href, r.url]); } catch { /* not an address */ } } }
  }
  for (const r of site.res.values()) r.headers = r.headers.filter(([k]) => k !== 'x-read');
  // Scripts written in the pages name files too (worker, WebAssembly…)
  if (more.files) limits.push(`${plural(more.files, 'file')} named by the site not fetched: limit of ${o.files} reached (raise “files”)`);
  if (more.bytes) limits.push(`${plural(more.bytes, 'file')} not fetched: limit of ${Math.round(o.bytes / 2 ** 20)} MB reached (raise “mb”)`);
  if (lost.length) limits.push(`${plural(lost.length, 'file name')} found in the code led nowhere, ignored: ${lost.slice(0, 3).join(', ')}${lost.length > 3 ? '…' : ''}`);
  if (failed.length) limits.push(`${plural(failed.length, 'file')} could not be fetched: ${failed.slice(0, 3).join('; ')}${failed.length > 3 ? ` and ${failed.length - 3} more` : ''}`);
  const gone = [...site.res.values()].filter((r) => r.status >= 400 && r.by && r.by !== 'conventional address'); if (gone.length) limits.push(`${plural(gone.length, 'file')} answered with an error: ${gone.slice(0, 3).map((r) => `${r.url} (${r.status})`).join('; ')}${gone.length > 3 ? ` and ${gone.length - 3} more` : ''}`);
  hangUp();
  return site;
}
const why = (e: any): string => ({ ENOTFOUND: 'this name does not exist (DNS)', EAI_AGAIN: 'the DNS does not answer', ECONNREFUSED: 'connection refused', ECONNRESET: 'connection closed by the server', ETIMEDOUT: 'no answer', EHOSTUNREACH: 'unreachable', ENETUNREACH: 'network unreachable', EPROTO: 'TLS negotiation failed', ERR_SSL_WRONG_VERSION_NUMBER: 'no TLS on this port' } as Record<string, string>)[e.code] ?? (e.name === 'AbortError' ? 'stopped' : e.message);

// ---------- From files ----------
const blank = (asked: string, url: string, source: string): Site => ({ asked, url, source, at: '', res: new Map(), hops: [], limits: [], sitemaps: [], announced: 0 });
const finish = (s: Site): Site => {
  for (const r of s.res.values()) { if (/\/robots\.txt$/.test(r.url) && r.body) s.robots ??= readRobots(text(r)); if (/sitemap[\w-]*\.xml$/.test(r.url) && r.body) { s.sitemaps.push(r.url); s.announced += (text(r).match(/<loc>/g) ?? []).length; } }
  return s;
};
/** Answers kept by a browser, a proxy or an archiver. An address asked several times keeps its best answer; the exchanges stay in `traffic`. */
export function fromSaved(l: Saved[], source: string, o: { url?: string; asked?: string; at?: string } = {}): Site {
  if (!l.length) throw new Error('No web address in this file.');
  const main = (o.url && l.find((s) => strip(s.url) === strip(o.url!))) || l.find((s) => /html/.test(s.mime) && s.status === 200 && s.body?.length) || l.find((s) => kindOf(s.url, s.mime, s.body) === 'page') || l[0], s = blank(o.asked ?? main.url, strip(main.url), source);
  s.at = o.at ?? main.when ?? ''; s.ip = main.ip; s.traffic = l;
  for (const a of l) { const url = strip(a.url), old = s.res.get(url); if (old && (old.body?.length ?? 0) >= (a.body?.length ?? 0)) continue; s.res.set(url, { ...a, url, kind: kindOf(url, a.mime, a.body) }); }
  const none = l.filter((a) => !a.body && a.size > 0).length; if (none) s.limits.push(`${plural(none, 'answer')} without content in this file: export it “with content” to have them read`);
  const f = s.res.get(s.url); if (f) s.gate = gateOf(f);
  return finish(s);
}
/** HAR of a browser (DevTools “Save all as HAR with content”, Playwright, Opsis itself). */
export function fromHar(j: any, name: string): Site {
  const l = harSaved(j), o = j?.log?._opsis; if (!l.length) throw new Error('This HAR holds no request.');
  const s = fromSaved(l, o?.source ?? `HAR capture ${name}`, { url: o?.url, asked: o?.asked, at: o?.at });
  if (o) { Object.assign(s, { hops: o.hops ?? [], tls: o.tls ?? undefined, dns: o.dns ?? undefined, protocols: o.protocols ?? undefined, gate: o.gate ?? undefined, limits: o.limits ?? [] }); if (o.source === 'live') s.traffic = undefined; }
  return s;
}
export function fromMhtml(b: Buffer, name: string): Site { const m = mhtmlSaved(b), s = fromSaved(m.list, 'MHTML page', { url: m.from, at: m.date }); s.traffic = undefined; if (!/^https?:/.test(s.url)) s.asked = name; return s; }
export function fromWarc(l: Buffer[]): Site {
  const all = l.map(warcSaved), s = fromSaved(all.flatMap((w) => w.list), 'web archive (WARC)'), again = all.reduce((n, w) => n + w.revisits, 0); s.traffic = undefined;
  if (again) s.limits.push(`${plural(again, 'record')} “revisit”: same content as an earlier capture, not stored again`);
  return s;
}
/** Files with their path in the site: folder, ZIP, extension, application package. */
export function fromFiles(files: Iterable<{ path: string; data: Buffer }>, name: string, what: string): Site {
  const s = blank(name, '', what), pages: string[] = [];
  for (const f of files) {
    const url = `file:///${f.path.replace(/\\/g, '/').replace(/^\.?\/+/, '').split('/').map((x) => encodeURIComponent(x).replace(/%40/g, '@')).join('/')}`, kind = kindOf(url, '', f.data);
    s.res.set(url, { url, status: 200, mime: '', headers: [], kind, body: f.data, size: f.data.length }); if (kind === 'page') pages.push(url);
  }
  if (!s.res.size) throw new Error('No file to read.');
  s.url = pages.sort((a, b) => a.split('/').length - b.split('/').length || Number(/index\.html?$/.test(b)) - Number(/index\.html?$/.test(a)) || a.length - b.length)[0] ?? [...s.res.keys()][0];
  if (!pages.length) s.limits.push('no page among these files: scripts, styles and data only');
  return finish(s);
}
/** One saved page, with the files kept next to it. The address it was saved from is kept when the browser wrote it. */
export function fromPage(b: Buffer, name: string, around: Iterable<{ path: string; data: Buffer }> = []): Site {
  const t = textOf(b).slice(0, 4000), from = /<!-- saved from url=\(\d+\)(\S+) -->/.exec(t)?.[1] ?? /Page saved with SingleFile\s*url:\s*(\S+)/i.exec(t)?.[1], s = fromFiles([{ path: name, data: b }, ...around], from ?? name, 'saved page');
  s.url = `file:///${encodeURIComponent(name)}`; s.limits = from ? [`saved from ${from}`] : [];
  return s;
}
/** The site as a HAR, readable by every tool that reads one (browsers included). */
export const toHar = (s: Site): Buffer => harFile(s.traffic ?? [...s.res.values()].map((r) => ({ ...r, when: s.at })), 'Opsis', { _opsis: { asked: s.asked, url: s.url, source: s.source, at: s.at, hops: s.hops, tls: s.tls, dns: s.dns, protocols: s.protocols, gate: s.gate, limits: s.limits } });

// ---------- Original sources ----------
export interface Sources { map: string; of: string; files: { path: string; text: string | null }[]; note?: string }
/** Source maps of the site: those fetched, and those written inside the files. */
export function sourcesOf(s: Site): Sources[] {
  const out: Sources[] = [], take = (m: SourceMap, map: string, of: string): void => { const all = m.sections ? m.sections.map((x: any) => x.map).filter(Boolean) : [m]; out.push({ map, of, files: all.flatMap((q: any) => (q.sources ?? []).map((p: string, i: number) => ({ path: (q.sourceRoot ? q.sourceRoot.replace(/\/?$/, '/') : '') + p, text: typeof q.sourcesContent?.[i] === 'string' ? q.sourcesContent[i] : null }))) }); };
  const by = new Map<string, string>();
  for (const r of s.res.values()) if ((r.kind === 'script' || r.kind === 'style') && r.body) { const m = mapRef(r); if (!m) continue; if (m.startsWith('data:')) { try { take(readSourceMap(m), '(inside the file)', r.url); } catch (e: any) { out.push({ map: '(inside the file)', of: r.url, files: [], note: e.message }); } } else by.set(strip(m), r.url); }
  for (const r of s.res.values()) if (r.body && r.status === 200 && (r.kind === 'map' || by.has(r.url))) { if (!/"mappings"|"sections"/.test(r.body.toString('latin1', 0, 1 << 20)) && !/"mappings"/.test(r.body.toString('latin1'))) continue; try { take(readSourceMap(text(r)), r.url, by.get(r.url) ?? ''); } catch (e: any) { out.push({ map: r.url, of: by.get(r.url) ?? '', files: [], note: e.message }); } }
  return out;
}
/** A script of the site: a file, or the text between two tags of a page. */
export interface Code { res: Res | null; url: string; text: string; inline: boolean; type: string }
export function scriptsIn(s: Site, pages: Page[]): Code[] {
  const out: Code[] = [];
  for (const r of s.res.values()) if (r.kind === 'script' && r.body && (r.status === 200 || r.status === 0 || r.status === 304)) out.push({ res: r, url: r.url, text: text(r), inline: false, type: '' });
  for (const p of pages) p.scripts.forEach((q, i) => { if (q.text && q.text.trim().length > 8) out.push({ res: null, url: `${p.url}#script${i + 1}`, text: q.text, inline: true, type: q.type }); });
  return out;
}
const hostsIn = (l: Iterable<string>): string[] => { const h = new Set<string>(); for (const s of l) for (const m of s.matchAll(/(?:https?:|wss?:)?\/\/((?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]{1,30})(?=[/:?#"'`\s\\)<]|$)/gi)) h.add(m[1].toLowerCase()); return [...h]; };
/** Everything the technology rules look at, taken from a site. */
export function seenIn(s: Site, pages: Page[], scripts: Code[], o: { short?: (u: string) => string; cookies?: string[]; own?: (u: string) => boolean } = {}): Seen {
  const urls = new Set<string>(), short = o.short ?? ((u: string) => u);
  for (const r of s.res.values()) urls.add(r.url);
  for (const p of pages) {
    for (const q of p.scripts) if (q.src) urls.add(q.src); for (const q of p.styles) if (q.href) urls.add(q.href);
    for (const q of p.links) if (/stylesheet|icon|preload|prefetch|preconnect|manifest/.test(q.rel)) urls.add(q.href); for (const q of [...p.images, ...p.frames, ...p.media]) urls.add(q);
  }
  const styles = [...[...s.res.values()].filter((r) => r.kind === 'style' && r.body).map((r) => ({ url: r.url, text: text(r) })), ...pages.flatMap((p) => p.styles.filter((q) => q.text).map((q, i) => ({ url: `${p.url}#style${i + 1}`, text: q.text! })))];
  return {
    pages: pages.map((p) => ({ url: p.url, html: text(s.res.get(p.url)!), meta: p.meta, elements: p.elements })), headers: [...s.res.values()].filter((r) => r.headers.length && (!o.own || o.own(r.url))).map((r) => ({ url: r.url, list: r.headers })),
    cookies: o.cookies ?? [], urls: [...urls], hosts: hostsIn(scripts.map((q) => q.text)), scripts: scripts.map((q) => ({ url: short(q.url), text: q.text })), styles, dns: s.dns as any, cert: s.tls?.issuer,
  };
}
export const parsePages = (s: Site): Page[] => [...s.res.values()].filter((r) => r.kind === 'page' && r.body && r.status > 0 && !(r.status >= 300 && r.status < 400)).map((r) => readPage(text(r), r.url));
