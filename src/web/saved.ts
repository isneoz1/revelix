// What a browser, a proxy or an archiver keeps of the web: HAR, MHTML, WARC, Safari web archive, raw HTTP messages.
// Each one becomes a list of answers with their address, headers and decoded body, shared by every tool that reads them.
import * as zlib from 'node:zlib';
import { cutText } from '../util/cut.ts';

export interface Saved { url: string; status: number; mime: string; headers: [string, string][]; body: Buffer | null; size: number; method?: string; sent?: string; asked?: [string, string][]; ms?: number; ip?: string; http?: string; wire?: number; by?: string; when?: string; note?: string; /** program that asked, when the capture names it */ process?: string; /** WebSocket messages, → sent, ← received */ messages?: string[] }

// ---------- HTTP messages ----------
/** Decodes a body as its headers announce it; what cannot be decoded is kept as received, and said. */
export function decodeBody(b: Buffer, how: string, max = 2 ** 30): { body: Buffer; note?: string } {
  for (const h of how.toLowerCase().split(',').map((s) => s.trim()).filter((s) => s && s !== 'identity').reverse()) {
    const o = { maxOutputLength: max, finishFlush: zlib.constants.Z_SYNC_FLUSH };
    try {
      if (h === 'gzip' || h === 'x-gzip') b = zlib.gunzipSync(b, o);
      else if (h === 'deflate') { try { b = zlib.inflateSync(b, o); } catch { b = zlib.inflateRawSync(b, o); } }
      else if (h === 'br') b = zlib.brotliDecompressSync(b, { maxOutputLength: max });
      else if (h === 'zstd') b = zlib.zstdDecompressSync(b, { maxOutputLength: max });
      else return { body: b, note: `content encoding “${h}” not decoded` };
    } catch (e: any) { return { body: b, note: `${h} content not decoded (${e.code === 'ERR_BUFFER_TOO_LARGE' ? 'larger than the limit' : e.message})` }; }
  }
  return { body: b };
}
/** Chunked transfer: the pieces put end to end; the bytes as they are when they are not really chunked. */
export function dechunk(b: Buffer): Buffer {
  const out: Buffer[] = []; let p = 0;
  for (;;) {
    const e = b.indexOf('\r\n', p, 'latin1'), m = e < 0 || e - p > 200 ? null : /^\s*([0-9a-f]{1,8})\s*(?:;.*)?$/i.exec(b.toString('latin1', p, e));
    if (!m) return out.length ? Buffer.concat(out) : b;
    const n = parseInt(m[1], 16); if (!n) return Buffer.concat(out);
    out.push(b.subarray(e + 2, e + 2 + n)); p = e + 2 + n + 2; if (p >= b.length) return Buffer.concat(out);
  }
}
/** Raw HTTP message: first line, headers, body as it was meant to be read. */
export function httpMessage(b: Buffer): { first: string; headers: [string, string][]; body: Buffer; note?: string } {
  let e = b.indexOf('\r\n\r\n', 0, 'latin1'), gap = 4; const f = b.indexOf('\n\n', 0, 'latin1'); if (f >= 0 && (e < 0 || f < e)) { e = f; gap = 2; } if (e < 0) { e = b.length; gap = 0; }
  const l = b.toString('latin1', 0, e).replace(/\r?\n[ \t]+/g, ' ').split(/\r?\n/), headers = l.slice(1).map((s): [string, string] => { const i = s.indexOf(':'); return [s.slice(0, i).trim().toLowerCase(), s.slice(i + 1).trim()]; }).filter(([k]) => k), g = (k: string) => headers.find(([n]) => n === k)?.[1] ?? '';
  let body = b.subarray(e + gap); if (/chunked/i.test(g('transfer-encoding'))) body = dechunk(body);
  const d = body.length ? decodeBody(body, g('content-encoding')) : { body };
  // An archiver may have decoded the body without touching the header that announced its encoding
  return { first: l[0] ?? '', headers, body: d.body, ...((d as any).note && !/^\s*[<{[(/"'!#@.:\w]/.test(body.toString('latin1', 0, 1)) ? { note: (d as any).note } : {}) };
}
const answer = (url: string, raw: Buffer, o: Partial<Saved> = {}): Saved => { const m = httpMessage(raw), v = /^HTTP\/([\d.]+)\s+(\d{3})/.exec(m.first); return { url, status: Number(v?.[2]) || 0, mime: m.headers.find(([k]) => k === 'content-type')?.[1] ?? '', headers: m.headers, body: m.body, size: m.body.length, http: v?.[1], ...(m.note ? { note: m.note } : {}), ...o }; };

// ---------- HAR ----------
const pairs = (l: any): [string, string][] => (Array.isArray(l) ? l.map((h: any): [string, string] => [String(h.name ?? '').toLowerCase(), String(h.value ?? '')]) : []);
export function harSaved(j: any): Saved[] {
  return (j?.log?.entries ?? []).filter((e: any) => e?.request?.url).map((e: any): Saved => {
    const r = e.response ?? {}, c = r.content ?? {}, b = typeof c.text === 'string' ? Buffer.from(c.text, c.encoding === 'base64' ? 'base64' : 'utf8') : null, sent = e.request.postData;
    return { url: String(e.request.url), status: r.status ?? 0, mime: c.mimeType ?? '', headers: pairs(r.headers), body: b, size: c.size > 0 ? c.size : b?.length ?? 0, method: e.request.method ?? 'GET', asked: pairs(e.request.headers), sent: typeof sent?.text === 'string' ? sent.text : sent?.params ? sent.params.map((p: any) => `${p.name}=${p.value ?? ''}`).join('&') : undefined, ms: Math.round(e.time ?? 0), ip: e.serverIPAddress || undefined, http: String(r.httpVersion ?? '').replace(/^HTTP\//i, '') || undefined, wire: r._transferSize ?? (r.bodySize >= 0 ? r.bodySize : undefined), by: e._initiator?.url || e._initiator?.stack?.callFrames?.[0]?.url || undefined, ...(Array.isArray(e._webSocketMessages) ? { messages: e._webSocketMessages.map((m: any) => `${m.type === 'send' ? '→' : '←'} ${m.data}`) } : {}), when: e.startedDateTime, ...(e._process ? { process: e._process } : {}), ...(e._note ? { note: e._note } : {}) };
  });
}
const readable = (mime: string, b: Buffer): boolean => { if (!/^(?:text\/|.*(?:json|javascript|ecmascript|xml|svg|x-www-form))/i.test(mime) && b.subarray(0, 4096).includes(0)) return false; try { new TextDecoder('utf-8', { fatal: true }).decode(b); return true; } catch { return false; } };
/** One answer as a HAR entry: its text when it is one, else base64. Nothing is lost either way. */
export function harEntry(s: Saved): any {
  const http = `HTTP/${s.http || '1.1'}`, h = (l?: [string, string][]) => (l ?? []).map(([name, value]) => ({ name, value }));
  return {
    startedDateTime: s.when || new Date(0).toISOString(), time: s.ms ?? 0,
    request: { method: s.method ?? 'GET', url: s.url, httpVersion: http, headers: h(s.asked), queryString: [], cookies: [], headersSize: -1, bodySize: s.sent?.length ?? 0, ...(s.sent ? { postData: { mimeType: s.asked?.find(([k]) => k === 'content-type')?.[1] ?? '', text: s.sent } } : {}) },
    response: { status: s.status, statusText: '', httpVersion: http, headers: h(s.headers), cookies: [], redirectURL: s.headers.find(([k]) => k === 'location')?.[1] ?? '', headersSize: -1, bodySize: s.wire ?? -1, content: { size: s.size, mimeType: s.mime, ...(s.body ? (readable(s.mime, s.body) ? { text: s.body.toString('utf8') } : { text: s.body.toString('base64'), encoding: 'base64' }) : {}) } },
    cache: {}, timings: { send: 0, wait: s.ms ?? 0, receive: 0 }, ...(s.ip ? { serverIPAddress: s.ip } : {}), ...(s.by ? { _initiator: { type: 'other', url: s.by } } : {}), ...(s.process ? { _process: s.process } : {}), ...(s.messages ? { _webSocketMessages: s.messages.map((m) => ({ type: m[0] === '→' ? 'send' : 'receive', opcode: 1, data: m.slice(2) })) } : {}), ...(s.note ? { _note: s.note } : {}),
  };
}
/** HAR written entry by entry: a capture larger than the longest text that JavaScript holds is still written. */
export function harFile(l: Saved[], creator: string, extra: Record<string, unknown> = {}): Buffer {
  const out: Buffer[] = [Buffer.from(`{"log":{"version":"1.2","creator":${JSON.stringify({ name: creator, version: '3' })},${Object.entries(extra).map(([k, v]) => `${JSON.stringify(k)}:${JSON.stringify(v ?? null)},`).join('')}"entries":[`)];
  l.forEach((s, i) => out.push(Buffer.from((i ? ',\n' : '\n') + JSON.stringify(harEntry(s))))); out.push(Buffer.from('\n]}}\n'));
  return Buffer.concat(out);
}
/** A HAR, whatever its size: entries are read one at a time beyond 400 MB. */
export function harParse(b: Buffer): any {
  if (b.length < 400 << 20) return JSON.parse(b.toString('utf8').replace(/^﻿/, ''));
  const k = b.indexOf('"entries"', 0, 'latin1'), a = b.indexOf('[', k, 'latin1'), entries: any[] = []; if (k < 0 || a < 0) throw new Error('HAR without entries');
  let depth = 0, text = false, from = -1, p = a + 1;
  for (; p < b.length; p++) { const c = b[p]; if (text) { if (c === 92) p++; else if (c === 34) text = false; continue; } if (c === 34) text = true; else if (c === 123) { if (!depth++) from = p; } else if (c === 125) { if (!--depth) entries.push(JSON.parse(b.toString('utf8', from, p + 1))); } else if (c === 93 && !depth) break; }
  return { log: { ...JSON.parse(b.toString('utf8', 0, a) + ']}}').log, entries } };
}

// ---------- MHTML ----------
export const isMhtml = (head: string, ext = ''): boolean => /^(?:From: <Saved by |Snapshot-Content-Location:)/m.test(head) || (/^content-type:\s*multipart\/related\b/im.test(head) && (/^(?:mht|mhtml)$/.test(ext) || /type=["']?text\/html/i.test(head)) && !/^(?:received|return-path):/im.test(head));
export function mhtmlSaved(b: Buffer): { list: Saved[]; date: string; title?: string; from?: string } {
  const all = b.toString('latin1'), hd = all.slice(0, Math.max(0, all.search(/\r?\n\r?\n/))).replace(/\r?\n[ \t]+/g, ' '), bd = /boundary="?([^"\r\n;]+)"?/i.exec(hd)?.[1], G = (n: string, t: string) => new RegExp(`^${n}:\\s*(.+)$`, 'im').exec(t)?.[1].trim();
  if (!bd) throw new Error('MHTML without a boundary');
  const list: Saved[] = [], root = G('snapshot-content-location', hd) ?? G('content-location', hd); let n = 0;
  for (const part of all.split(`--${bd}`).slice(1)) {
    const k = part.search(/\r?\n\r?\n/); if (k < 0) continue;
    const h = part.slice(0, k).replace(/\r?\n[ \t]+/g, ' '), raw = part.slice(k).replace(/^\r?\n\r?\n/, '').replace(/\r?\n$/, ''), enc = (G('content-transfer-encoding', h) ?? '').toLowerCase(), loc = G('content-location', h) ?? (G('content-id', h) ? `cid:${G('content-id', h)!.replace(/[<>]/g, '')}` : `part${++n}`);
    const body = enc === 'base64' ? Buffer.from(raw, 'base64') : enc === 'quoted-printable' ? Buffer.from(raw.replace(/=\r?\n/g, '').replace(/=([0-9A-F]{2})/gi, (_, x) => String.fromCharCode(parseInt(x, 16))), 'latin1') : Buffer.from(raw, 'latin1');
    let url = loc; try { url = new URL(loc, root ?? list[0]?.url).href; } catch { /* not an address: name kept */ }
    const mime = G('content-type', h) ?? ''; list.push({ url, status: 200, mime, headers: mime ? [['content-type', mime]] : [], body, size: body.length });
  }
  return { list, date: G('date', hd) ?? '', title: G('subject', hd), from: root };
}

// ---------- WARC ----------
export interface WarcRecord { type: string; uri: string; date: string; headers: Record<string, string>; block: Buffer }
export function* warcRecords(b: Buffer): Generator<WarcRecord> {
  for (let p = b.indexOf('WARC/', 0, 'latin1'); p >= 0;) {
    let e = b.indexOf('\r\n\r\n', p, 'latin1'), gap = 4; if (e < 0) { e = b.indexOf('\n\n', p, 'latin1'); gap = 2; } if (e < 0) return;
    const headers = Object.fromEntries(b.toString('utf8', p, e).split(/\r?\n/).slice(1).map((l) => [l.slice(0, l.indexOf(':')).trim().toLowerCase(), l.slice(l.indexOf(':') + 1).trim()])), len = Number(headers['content-length'] ?? 0) || 0, at = e + gap;
    yield { type: headers['warc-type'] ?? '?', uri: (headers['warc-target-uri'] ?? '').replace(/^<|>$/g, ''), date: headers['warc-date'] ?? '', headers, block: b.subarray(at, at + len) };
    p = b.indexOf('WARC/', at + len, 'latin1');
  }
}
/** Answers of a WARC: HTTP messages decoded, resources as they are. Requests and metadata keep their own records. */
export function warcSaved(b: Buffer): { list: Saved[]; info?: string; revisits: number; records: number } {
  const list: Saved[] = [], req = new Map<string, WarcRecord>(); let info: string | undefined, revisits = 0, records = 0;
  for (const r of warcRecords(b)) {
    records++;
    if (r.type === 'warcinfo') info ??= r.block.toString('utf8').trim(); else if (r.type === 'revisit') revisits++; else if (r.type === 'request') req.set(r.headers['warc-concurrent-to'] ?? r.uri, r);
    else if (r.type === 'response') list.push(r.block.toString('latin1', 0, 5) === 'HTTP/' ? answer(r.uri, r.block, { when: r.date, ip: r.headers['warc-ip-address'], wire: r.block.length, by: r.headers['warc-record-id'] }) : { url: r.uri, status: 0, mime: r.headers['content-type'] ?? '', headers: [], body: r.block, size: r.block.length, when: r.date });
    else if (r.type === 'resource' || r.type === 'conversion') list.push({ url: r.uri, status: 200, mime: r.headers['content-type'] ?? '', headers: [], body: r.block, size: r.block.length, when: r.date });
  }
  for (const s of list) { const q = req.get(s.by ?? '') ?? req.get(s.url); delete s.by; if (!q) continue; const m = httpMessage(q.block); s.method = m.first.split(' ')[0]; s.asked = m.headers; if (m.body.length) s.sent = m.body.toString('utf8'); }
  return { list, info, revisits, records };
}

// ---------- Safari web archive, Burp ----------
/** .webarchive: property list with the main resource, its sub-resources and its frames. */
export function webarchiveSaved(o: any): Saved[] {
  const out: Saved[] = [], one = (r: any): void => { if (!r?.WebResourceData) return; const body = Buffer.from(r.WebResourceData), enc = r.WebResourceTextEncodingName; out.push({ url: String(r.WebResourceURL ?? 'part'), status: 200, mime: `${r.WebResourceMIMEType ?? ''}${enc ? `; charset=${enc}` : ''}`, headers: [], body, size: body.length }); };
  const go = (a: any, d: number): void => { one(a?.WebMainResource); for (const r of a?.WebSubresources ?? []) one(r); if (d < 20) for (const f of a?.WebSubframeArchives ?? []) go(f, d + 1); };
  go(o, 0); return out;
}
/** Items exported by Burp Suite (XML, requests and answers in base64 or as text). */
export function burpSaved(x: string): Saved[] {
  const out: Saved[] = [], tag = (s: string, n: string): { v: string; b64: boolean } | undefined => { const m = new RegExp(`<${n}(\\s[^>]*)?>`).exec(s); if (!m) return undefined; const e = s.indexOf(`</${n}>`, m.index); const v = s.slice(m.index + m[0].length, e < 0 ? undefined : e); return { v: /^\s*<!\[CDATA\[/.test(v) ? v.trim().slice(9, -3) : v.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&'), b64: /base64="true"/.test(m[1] ?? '') }; };
  const raw = (t?: { v: string; b64: boolean }): Buffer | null => (t?.v ? Buffer.from(t.v, t.b64 ? 'base64' : 'latin1') : null);
  for (let p = x.indexOf('<item>'); p >= 0; p = x.indexOf('<item>', p + 6)) {
    const e = x.indexOf('</item>', p), s = x.slice(p, e < 0 ? undefined : e), url = tag(s, 'url')?.v ?? '', q = raw(tag(s, 'request')), r = raw(tag(s, 'response')), m = q && httpMessage(q);
    const a: Saved = r ? answer(url, r) : { url, status: 0, mime: '', headers: [], body: null, size: 0 };
    out.push({ ...a, method: tag(s, 'method')?.v ?? m?.first.split(' ')[0], asked: m?.headers, sent: m?.body.length ? m.body.toString('utf8') : undefined, ip: /\bip="([^"]+)"/.exec(s)?.[1], when: tag(s, 'time')?.v });
  }
  return out;
}

// ---------- As files ----------
const part = (s: string): string => { let t = s; try { t = decodeURIComponent(s); } catch { /* kept as written */ } t = t.replace(/[<>:"|?*\\/\x00-\x1f]/g, '_').replace(/[. ]+$/, (m) => '_'.repeat(m.length)); if (/^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i.test(t)) t = `_${t}`; return t.length > 120 ? `${t.slice(0, 80)}~${t.slice(-39)}` : t || '_'; };
/** Place of an address in a folder: host/path, the query after an @ (as wget writes it on Windows). */
export function sitePath(u: string): string {
  let x: URL; try { x = new URL(u); } catch { return part(u); }
  const dirs = x.pathname.split('/').slice(1).map((s, i, l) => (s || i < l.length - 1 ? part(s) : 'index.html')).filter((s, i, l) => s !== '_' || i === l.length - 1), file = x.protocol === 'file:', q = x.search.length > 1 ? `@${part(x.search.slice(1))}` : '';
  return `${file ? '' : `${part(x.host || x.protocol.replace(':', ''))}/`}${(dirs.length ? dirs : ['index.html']).join('/')}${q}`;
}
/** Answers with their place in a folder: never twice the same, never a file where a folder must be. */
export function layout<T extends { url: string }>(l: T[]): { path: string; item: T }[] {
  const raw = l.map((item) => ({ path: sitePath(item.url), item })), dirs = new Set<string>(), used = new Map<string, number>();
  for (const r of raw) { const p = r.path.toLowerCase().split('/'); for (let i = 1; i < p.length; i++) dirs.add(p.slice(0, i).join('/')); }
  for (const r of raw) {
    if (dirs.has(r.path.toLowerCase())) r.path += '/_content';
    const k = r.path.toLowerCase(), n = (used.get(k) ?? 0) + 1; used.set(k, n);
    if (n > 1) { const i = r.path.lastIndexOf('/') + 1, name = r.path.slice(i), d = name.lastIndexOf('.'); r.path = `${r.path.slice(0, i)}${d > 0 ? `${name.slice(0, d)}~${n}${name.slice(d)}` : `${name}~${n}`}`; }
  }
  return raw;
}
/** Everything about the exchanges that is not in the bodies: addresses, headers, what was sent. */
export const exchanges = (l: Saved[]): Buffer => Buffer.from(JSON.stringify(l.map((s) => ({ method: s.method ?? 'GET', url: s.url, status: s.status, type: s.mime, size: s.size, ...(s.when ? { time: s.when } : {}), ...(s.ip ? { address: s.ip } : {}), ...(s.process ? { process: s.process } : {}), ...(s.asked?.length ? { request_headers: Object.fromEntries(s.asked) } : {}), ...(s.sent ? { sent: s.sent } : {}), ...(s.messages?.length ? { messages: s.messages } : {}), ...(s.headers.length ? { answer_headers: s.headers.map(([k, v]) => `${k}: ${v}`) } : {}) })), null, 1));
/** Container view of saved web content: one file for each answer, and one for the exchanges themselves. */
export function savedArchive(l: Saved[], type: string, notes: string[] = []): { type: string; entries: { path: string; size: number; method?: string; read: () => Buffer }[]; notes: string[] } {
  const withBody = l.filter((s) => s.body?.length), none = l.filter((s) => !s.body?.length && s.size > 0).length;
  const entries: { path: string; size: number; method?: string; read: () => Buffer }[] = layout(withBody).map(({ path, item }) => ({ path, size: item.body!.length, method: cutText(item.mime.split(';')[0], 60), read: () => item.body! }));
  if (l.some((s) => s.asked?.length || s.headers.length || s.sent)) { const d = exchanges(l); entries.push({ path: '_exchanges.json', size: d.length, method: 'addresses, headers and data sent', read: () => d }); }
  return { type, entries, notes: [...notes, ...(none ? [`${none} answer${none > 1 ? 's' : ''} without content in this file (exported without the bodies)`] : [])] };
}
