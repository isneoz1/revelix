// HTML read without running anything: tags, attributes, raw texts, comments, then what a page is made of (scripts,
// styles, links, forms, metadata, structured data, frames). Tolerant like a browser, linear in the size of the page.

export interface Tag { name: string; attrs: Map<string, string>; at: number; close: boolean; /** content of script, style, title, textarea… */ text?: string }
export type Token = { tag: Tag } | { text: string; at: number } | { comment: string; at: number } | { doctype: string };
const ENT: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', copy: '©', reg: '®', trade: '™', hellip: '…', mdash: '—', ndash: '–', lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', laquo: '«', raquo: '»', middot: '·', bull: '•', times: '×', euro: '€', pound: '£', yen: '¥', cent: '¢', sect: '§', deg: '°', eacute: 'é', egrave: 'è', ecirc: 'ê', agrave: 'à', acirc: 'â', ccedil: 'ç', ocirc: 'ô', ouml: 'ö', uuml: 'ü', auml: 'ä', szlig: 'ß', ntilde: 'ñ', iacute: 'í', oacute: 'ó', uacute: 'ú', aacute: 'á', rarr: '→', larr: '←' };
export const entities = (s: string): string => (s.includes('&') ? s.replace(/&(?:#x([0-9a-f]{1,6})|#(\d{1,7})|([a-z]{2,8}));?/gi, (m, h, d, n) => { if (n) return ENT[n] ?? ENT[n.toLowerCase()] ?? m; const c = h ? parseInt(h, 16) : Number(d); return c > 0 && c <= 0x10ffff && !(c >= 0xd800 && c < 0xe000) ? String.fromCodePoint(c) : m; }) : s);
const RAW = new Set(['script', 'style', 'title', 'textarea', 'noscript', 'template', 'xmp', 'iframe', 'noembed', 'noframes']), INNER = new Set(['noscript', 'template']);
const WS = /\s/;
/** Tokens of a document. `noscript` and `template` give their own content too: it is part of what the site serves. */
export function* tokens(s: string): Generator<Token> {
  const n = s.length, ends = new Map<string, number>(); let p = 0, t0 = 0;
  /** Closing tag that follows; kept, so that thousands of unclosed tags cost one search only. */
  const closing = (name: string, from: number): number => { const k = ends.get(name); if (k !== undefined && k >= from) return k; const re = new RegExp(`</${name}(?=[\\s>/])`, 'gi'); re.lastIndex = from; const e = re.exec(s)?.index ?? n; ends.set(name, e); return e; };
  while (p < n) {
    const lt = s.indexOf('<', p);
    if (lt < 0) break;
    const c = s.charCodeAt(lt + 1), name = (c | 32) >= 97 && (c | 32) <= 122, close = c === 47, other = c === 33 || c === 63;
    if (!name && !close && !other) { p = lt + 1; continue; }
    if (lt > t0) yield { text: s.slice(t0, lt), at: t0 };
    if (other) {
      if (s.startsWith('<!--', lt)) { const e = s.indexOf('-->', lt + 4); yield { comment: s.slice(lt + 4, e < 0 ? n : e), at: lt }; p = t0 = e < 0 ? n : e + 3; continue; }
      const e = s.startsWith('<![CDATA[', lt) ? s.indexOf(']]>', lt) + 2 : s.indexOf('>', lt); const end = e < lt ? n : e;
      if (/^<!doctype/i.test(s.slice(lt, lt + 9))) yield { doctype: s.slice(lt + 9, end).trim() };
      p = t0 = end + 1; continue;
    }
    let q = lt + (close ? 2 : 1); const s0 = q;
    while (q < n && !WS.test(s[q]) && s[q] !== '>' && s[q] !== '/') q++;
    const tag: Tag = { name: s.slice(s0, q).toLowerCase(), attrs: new Map(), at: lt, close };
    while (q < n && s[q] !== '>') {
      if (WS.test(s[q]) || s[q] === '/') { q++; continue; }
      const a0 = q; while (q < n && !WS.test(s[q]) && s[q] !== '=' && s[q] !== '>' && s[q] !== '/') q++;
      if (q === a0) { q++; continue; }
      const k = s.slice(a0, q).toLowerCase(); while (q < n && WS.test(s[q])) q++;
      let v = '';
      if (s[q] === '=') {
        q++; while (q < n && WS.test(s[q])) q++;
        if (s[q] === '"' || s[q] === "'") { const e = s.indexOf(s[q], q + 1), end = e < 0 ? n : e; v = s.slice(q + 1, end); q = end + 1; }
        else { const v0 = q; while (q < n && !WS.test(s[q]) && s[q] !== '>') q++; v = s.slice(v0, q); }
      }
      if (!tag.attrs.has(k)) tag.attrs.set(k, entities(v));
    }
    p = t0 = q + 1;
    if (!close && RAW.has(tag.name) && s[q - 1] !== '/') {
      const end = closing(tag.name, p); tag.text = s.slice(p, end);
      if (!INNER.has(tag.name)) p = t0 = end;
    }
    yield { tag };
  }
  if (t0 < n) yield { text: s.slice(t0), at: t0 };
}

export interface Script { src?: string; text?: string; type: string; attrs: string[]; at: number }
export interface Field { name: string; type: string }
export interface Form { action: string; method: string; fields: Field[]; password: boolean; file: boolean }
export interface Page {
  url: string; base: string; title?: string; lang?: string; charset?: string; description?: string; canonical?: string; doctype?: string;
  meta: [string, string][]; scripts: Script[]; styles: { href?: string; text?: string }[]; links: { rel: string; href: string; type?: string; as?: string; title?: string; hreflang?: string; media?: string }[];
  anchors: { href: string; text: string }[]; images: string[]; media: string[]; frames: string[]; forms: Form[]; data: any[]; comments: string[]; elements: string[]; handlers: number; tags: number; text: string; refresh?: string; noscript: string[];
}
const abs = (h: string, base: string): string => { try { return new URL(h.trim(), base).href; } catch { return h; } };
export function readPage(html: string, url: string): Page {
  const p: Page = { url, base: url, meta: [], scripts: [], styles: [], links: [], anchors: [], images: [], media: [], frames: [], forms: [], data: [], comments: [], elements: [], handlers: 0, tags: 0, text: '', noscript: [] };
  const custom = new Set<string>(), imgs = new Set<string>(), words: string[] = []; let form: Form | null = null, link: { href: string; text: string } | null = null, size = 0;
  for (const t of tokens(html)) {
    if ('text' in t) { if (link && link.text.length < 200) link.text += t.text; if (size < 200_000) { const w = t.text.replace(/\s+/g, ' '); if (w.trim()) { words.push(w); size += w.length; } } continue; }
    if ('comment' in t) { const c = t.comment.trim(); if (c.length > 2 && p.comments.length < 2000) p.comments.push(c); continue; }
    if ('doctype' in t) { p.doctype ??= t.doctype; continue; }
    const { tag } = t, g = (k: string) => tag.attrs.get(k), name = tag.name;
    if (tag.close) { if (name === 'form' && form) { p.forms.push(form); form = null; } if (name === 'a' && link) { link.text = entities(link.text).replace(/\s+/g, ' ').trim(); p.anchors.push(link); link = null; } continue; }
    p.tags++;
    for (const k of tag.attrs.keys()) if (/^on[a-z]{3,}$/.test(k)) p.handlers++;
    if (name.includes('-') && /^[a-z][\w.-]*$/.test(name)) custom.add(name);
    switch (name) {
      case 'html': p.lang = g('lang') || undefined; break;
      case 'base': if (g('href')) p.base = abs(g('href')!, url); break;
      case 'title': p.title ??= entities(tag.text ?? '').replace(/\s+/g, ' ').trim() || undefined; break;
      case 'meta': {
        if (g('charset')) p.charset = g('charset')!.toLowerCase();
        const k = (g('name') ?? g('property') ?? g('http-equiv') ?? g('itemprop') ?? '').toLowerCase(), v = g('content') ?? '';
        if (!k) break;
        p.meta.push([k, v]);
        if (k === 'description') p.description ??= v; if (k === 'refresh') p.refresh = v; if (k === 'content-type') p.charset ??= /charset=([\w-]+)/i.exec(v)?.[1]?.toLowerCase();
        break;
      }
      case 'script': {
        const type = (g('type') ?? '').toLowerCase(), src = g('src');
        if (/ld\+json/.test(type)) { try { const j = JSON.parse(tag.text ?? ''); p.data.push(...(Array.isArray(j) ? j : [j])); } catch { /* invalid structured data */ } break; }
        p.scripts.push({ ...(src ? { src: abs(src, p.base) } : { text: tag.text ?? '' }), type, attrs: [...tag.attrs.keys()].filter((k) => k !== 'src' && k !== 'type'), at: tag.at }); break;
      }
      case 'style': p.styles.push({ text: tag.text ?? '' }); break;
      case 'link': {
        const rel = (g('rel') ?? '').toLowerCase(), href = g('href'); if (!href) break;
        const l = { rel, href: abs(href, p.base), type: g('type'), as: g('as'), title: g('title'), hreflang: g('hreflang'), media: g('media') };
        p.links.push(l); if (/\bstylesheet\b/.test(rel)) p.styles.push({ href: l.href }); if (rel === 'canonical') p.canonical = l.href; break;
      }
      case 'a': case 'area': if (link) { p.anchors.push(link); link = null; } if (g('href')) { const l = { href: abs(g('href')!, p.base), text: g('aria-label') ?? '' }; if (name === 'a') link = l; else p.anchors.push(l); } break;
      case 'img': case 'source': case 'image': for (const v of [g('src'), g('data-src'), g('xlink:href'), ...(g('srcset') ?? '').split(/,\s+/).map((x) => x.trim().split(/\s+/)[0])]) if (v && !v.startsWith('data:')) imgs.add(abs(v, p.base)); break;
      case 'video': case 'audio': case 'track': case 'embed': case 'object': { const v = g('src') ?? g('data'); if (v) p.media.push(abs(v, p.base)); if (g('poster')) imgs.add(abs(g('poster')!, p.base)); break; }
      case 'iframe': case 'frame': if (g('src')) p.frames.push(abs(g('src')!, p.base)); else if (g('srcdoc')) p.frames.push('(inline document)'); break;
      case 'form': if (form) p.forms.push(form); form = { action: abs(g('action') ?? '', p.base), method: (g('method') ?? 'get').toUpperCase(), fields: [], password: false, file: false }; break;
      case 'input': case 'select': case 'textarea': case 'button': {
        const ty = name === 'input' ? (g('type') ?? 'text').toLowerCase() : name; if (form) { if (form.fields.length < 300 && g('name')) form.fields.push({ name: g('name')!, type: ty }); if (ty === 'password') form.password = true; if (ty === 'file') form.file = true; }
        else if (ty === 'password') p.forms.push({ action: '', method: '(script)', fields: [{ name: g('name') ?? g('id') ?? '', type: ty }], password: true, file: false });
        break;
      }
      case 'noscript': if (tag.text?.trim()) p.noscript.push(tag.text.trim().slice(0, 2000)); break;
    }
  }
  if (form) p.forms.push(form); if (link) p.anchors.push(link);
  p.elements = [...custom]; p.images = [...imgs]; p.text = entities(words.join(' ')).replace(/\s+/g, ' ').trim();
  return p;
}
/** Text of a response, in its own encoding: byte-order mark, then HTTP header, then the page itself. */
export function textOf(b: Buffer, type = ''): string {
  if (b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) return b.toString('utf8', 3);
  if (b[0] === 0xff && b[1] === 0xfe) return b.toString('utf16le', 2);
  const cs = (/charset=["']?([\w-]+)/i.exec(type)?.[1] ?? /<meta[^>]{0,200}charset=["']?([\w-]+)/i.exec(b.toString('latin1', 0, 2048))?.[1] ?? 'utf-8').toLowerCase();
  if (/^utf-?8$|^us-ascii$/.test(cs)) return b.toString('utf8');
  try { return new TextDecoder(cs).decode(b); } catch { return b.toString('utf8'); }
}
