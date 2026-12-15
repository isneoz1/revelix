// E-mail: MIME messages (.eml), mbox mailboxes, Outlook messages (MSG, MS-OXMSG) and TNEF (winmail.dat, MS-OXTNEF).
// One report for all of them: sender, recipients, route (Received), authentication results, parts with their hashes,
// links, attached messages with their own headers, and concerns (points of attention, not a verdict). Every limit
// reached is said in “notes”: nothing is dropped in silence.
import { filetime as fileTimeText } from '../util/bin.ts';
import { createHash } from 'node:crypto';
import { cutList, cutText, plural, topCounts } from '../util/cut.ts';
import { Ole } from './docs.ts';
import { rtf } from './datafiles.ts';
import { stripTags } from '../util/xml.ts';
import type { Archive, Entry } from '../archive/archive.ts';

const REPLACEMENT = String.fromCharCode(0xfffd), RLO = String.fromCharCode(0x202e), BS = String.fromCharCode(92);
const MAX_DEPTH = 20, MAX_MBOX = 20_000, MAX_RTF = 64 << 20, MAX_HTML_SCAN = 4 << 20, MAX_HEADERS = 256 << 10;

type Headers = [string, string][];
export interface MailPart { name: string; type: string; data: Buffer; headers: Map<string, string>; /** container the part was taken from (winmail.dat) */ inside?: string; /** size when the content is not a single buffer (message kept as a storage) */ size?: number }
export interface MailMessage { headers: Headers; parts: MailPart[]; attached: MailMessage[]; notes: string[]; /** what MSG and TNEF give outside the headers */ given?: Given }
/** What the headers do not give, for MSG and TNEF: sender, recipients, dates, identifier, and fields of their own. */
interface Given { from?: string; to?: string; cc?: string; bcc?: string; subject?: string; date?: string; id?: string; extra?: Record<string, unknown> }

const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
const textPart = (s: string, type = 'text/plain'): MailPart => ({ name: '', type, data: Buffer.from(s, 'utf8'), headers: new Map([['content-type', `${type}; charset=utf-8`]]) });
/** Lower case for the ASCII letters only: the length, hence every offset, stays that of the text (some letters, like the dotted capital I, lower to two characters). */
const asciiLower = (s: string) => s.replace(/[A-Z]+/g, (m) => m.toLowerCase());

// ---------- Character sets ----------
const CODEPAGES: Record<number, string> = { 65001: 'utf-8', 1200: 'utf-16le', 1201: 'utf-16be', 1250: 'windows-1250', 1251: 'windows-1251', 1252: 'windows-1252', 1253: 'windows-1253', 1254: 'windows-1254', 1255: 'windows-1255', 1256: 'windows-1256', 1257: 'windows-1257', 1258: 'windows-1258', 874: 'windows-874', 932: 'shift_jis', 936: 'gbk', 949: 'euc-kr', 950: 'big5', 20127: 'us-ascii', 20866: 'koi8-r', 21866: 'koi8-u', 28591: 'iso-8859-1', 28592: 'iso-8859-2', 28595: 'iso-8859-5', 28597: 'iso-8859-7', 28599: 'iso-8859-9', 28605: 'iso-8859-15', 50220: 'iso-2022-jp', 51932: 'euc-jp', 54936: 'gb18030' };
/** Text in a declared character set; Latin-1 (said in the notes) when this runtime does not know the set. */
export function decodeCharset(b: Buffer, cs: string | undefined, notes?: Set<string>): string {
  const name = (cs ?? '').trim().replace(/^["']|["']$/g, '').toLowerCase();
  if (!name || name === 'utf-8' || name === 'utf8') return b.toString('utf8');
  try { return new TextDecoder(name).decode(b); } catch { notes?.add(`character set “${name}” unknown: read as Latin-1`); return b.toString('latin1'); }
}
/** Character set declared by the first meta tag that has one (one pass: no tag is read twice). */
function metaCharset(head: string): string | undefined {
  const low = asciiLower(head);
  for (let p = low.indexOf('<meta'); p >= 0; ) {
    const gt = low.indexOf('>', p), cs = /charset\s*=\s*["']?([\w-]+)/.exec(low.slice(p, gt < 0 ? low.length : gt))?.[1];
    if (cs) return cs;
    if (gt < 0) return undefined;
    p = low.indexOf('<meta', gt);
  }
  return undefined;
}
/** An HTML body stored as bytes: the character set its meta tag declares, else UTF-8 if it is valid, else `fallback`. */
function htmlDecode(b: Buffer, fallback: string, notes?: Set<string>): string {
  const meta = metaCharset(b.toString('latin1', 0, Math.min(b.length, 8192)));
  if (meta) return decodeCharset(b, meta, notes);
  const u = b.toString('utf8');
  return u.includes(REPLACEMENT) ? decodeCharset(b, fallback, notes) : u;
}
const qp = (s: string) => s.replace(/=\r?\n/g, '').replace(/=([0-9A-F]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
// RFC 2047 encoded words; the space between two adjacent encoded words is not part of the text.
const EW = /=\?([^?\s]+)\?([bq])\?([^?]*)\?=(?:[ \t\r\n]+(?==\?[^?\s]+\?[bq]\?[^?]*\?=))?/gi;
const words = (s: string, notes?: Set<string>) => s.replace(EW, (_m, cs: string, e: string, t: string) => decodeCharset(e.toLowerCase() === 'b' ? Buffer.from(t, 'base64') : Buffer.from(qp(t.replace(/_/g, ' ')), 'latin1'), cs.replace(/\*.*$/, ''), notes));
/** A header read as Latin-1 that holds UTF-8 bytes (RFC 6532) becomes UTF-8 text. */
const raw8 = (v: string): string => { if (!/[\x80-\xff]/.test(v)) return v; const s = Buffer.from(v, 'latin1').toString('utf8'); return s.includes(REPLACEMENT) ? v : s; };

// ---------- MIME ----------
function split(s: string, notes?: Set<string>): { h: Headers; body: string } {
  const m = /\r?\n\r?\n/.exec(s), e = m ? m.index : s.length;
  const h = s.slice(0, e).replace(/\r?\n[ \t]+/g, ' ').split(/\r?\n/).map((l): [string, string] => { const i = l.indexOf(':'); return i > 0 ? [l.slice(0, i).trim(), words(raw8(l.slice(i + 1).trim()), notes)] : ['', '']; }).filter((x) => x[0] && !/\s/.test(x[0]));
  return { h, body: m ? s.slice(e + m[0].length) : '' };
}
/** A parameter of a header value (name, filename, boundary, charset): quoted, RFC 2231 continuations and character set included. */
export function param(h: string, key: string, notes?: Set<string>): string | undefined {
  const segs: { i: number; v: string; ext: boolean }[] = [];
  for (const m of h.matchAll(new RegExp(`(?:^|;)\\s*${key}(?:\\*(\\d+))?(\\*)?\\s*=\\s*(?:"((?:[^"\\\\]|\\\\.)*)"|([^;\\s]*))`, 'gi'))) segs.push({ i: m[1] === undefined ? -1 : Number(m[1]), v: m[3] !== undefined ? m[3].replace(/\\(.)/g, '$1') : m[4], ext: m[2] === '*' });
  if (!segs.length) return undefined;
  const cont = segs.filter((s) => s.i >= 0).sort((a, b) => a.i - b.i), list = cont.length ? cont : [segs.find((s) => s.ext) ?? segs[0]];
  if (!list.some((s) => s.ext)) return list.map((s) => s.v).join('');
  let cs = '';
  const bytes: number[] = [];
  list.forEach((s, k) => {
    let v = s.v;
    if (!s.ext) { bytes.push(...Buffer.from(v, 'utf8')); return; }
    if (k === 0) { const q = /^([^']*)'[^']*'([\s\S]*)$/.exec(v); if (q) { cs = q[1]; v = q[2]; } }
    for (let p = 0; p < v.length; p++) { if (v[p] === '%' && /^[0-9a-f]{2}$/i.test(v.slice(p + 1, p + 3))) { bytes.push(parseInt(v.slice(p + 1, p + 3), 16)); p += 2; } else bytes.push(...Buffer.from(v[p], 'utf8')); }
  });
  return decodeCharset(Buffer.from(bytes), cs || 'utf-8', notes);
}
function partData(H: Map<string, string>, body: string): Buffer {
  const enc = (H.get('content-transfer-encoding') ?? '').trim().toLowerCase();
  return enc === 'base64' ? Buffer.from(body.replace(/[^A-Za-z0-9+/=]/g, ''), 'base64') : enc === 'quoted-printable' ? Buffer.from(qp(body), 'latin1') : Buffer.from(body, 'latin1');
}
/** A MIME message: headers, leaf parts (attachments named), attached messages read with their own headers, winmail.dat opened. */
export function mail(b: Buffer, depth = 0): MailMessage {
  const notes = new Set<string>(), top = split(b.toString('latin1'), notes), parts: MailPart[] = [], attached: MailMessage[] = [];
  const rec = (h: Headers, body: string, d: number): void => {
    const H = new Map(h.map(([k, v]) => [k.toLowerCase(), v])), ct = H.get('content-type') ?? 'text/plain', type = ct.split(';')[0].trim().toLowerCase() || 'text/plain', bd = param(ct, 'boundary');
    if (/^multipart\//.test(type) && bd) {
      if (depth + d >= MAX_DEPTH) { notes.add(`parts nested deeper than ${MAX_DEPTH} levels not read`); return; }
      for (const p of body.split(`--${bd}`).slice(1)) { if (p.startsWith('--')) break; const q = split(p.replace(/^[ \t]*\r?\n/, ''), notes); rec(q.h, q.body, d + 1); }
      return;
    }
    const data = partData(H, body), name = param(H.get('content-disposition') ?? '', 'filename', notes) ?? param(ct, 'name', notes) ?? '';
    if (type === 'message/rfc822' || type === 'message/global') {
      parts.push({ name: name || `message-${attached.length + 1}.eml`, type, data, headers: H });
      if (depth + d + 1 >= MAX_DEPTH) notes.add(`attached message nested deeper than ${MAX_DEPTH} levels not read`); else attached.push(mail(data, depth + d + 1));
      return;
    }
    parts.push({ name, type, data, headers: H });
    if (type === 'application/ms-tnef' || /^winmail\.dat$/i.test(name)) {
      const where = name || 'winmail.dat';
      try { const t = tnef(data); const m = tnefMessage(t); for (const p of m.parts) parts.push({ ...p, inside: where }); attached.push(...m.attached); m.notes.forEach((n) => notes.add(`${where}: ${n}`)); } catch (e: any) { notes.add(`${where} unreadable: ${e.message}`); }
    }
  };
  rec(top.h, top.body, 0);
  return { headers: top.h, parts, attached, notes: [...notes] };
}

// ---------- Report ----------
const dom = (s: string) => /@([\w.-]+)/.exec(s)?.[1]?.toLowerCase();
/** The first address of a text: in angle brackets, else bare (scans around each “@”: no backtracking on a long value). */
function addr(s: string): string {
  const m = /<([^<>@\s]+@[^<>\s]+)>/.exec(s);
  if (m) return m[1];
  for (let at = s.indexOf('@'); at >= 0; at = s.indexOf('@', at + 1)) {
    let a = at, z = at + 1;
    while (a > 0 && !/[\s<>()[\]"',;:@]/.test(s[a - 1])) a--;
    while (z < s.length && /[\w.-]/.test(s[z])) z++;
    if (a < at && z > at + 1) return s.slice(a, z);
  }
  return '';
}
/** Quoted strings and comments replaced by spaces (same length): what they hold is display text, never the address. */
function blankQuoted(s: string): string {
  let out = '', from = 0;
  for (let i = 0; i < s.length; ) {
    if (s[i] !== '"' && s[i] !== '(') { i++; continue; }
    const start = i;
    if (s[i] === '"') { i++; while (i < s.length && s[i] !== '"') i += s[i] === BS ? 2 : 1; i++; }
    else for (let d = 0; i < s.length; i++) { if (s[i] === BS) { i++; continue; } if (s[i] === '(') d++; else if (s[i] === ')' && --d === 0) { i++; break; } }
    i = Math.min(i, s.length);
    out += s.slice(from, start) + ' '.repeat(i - start);
    from = i;
  }
  return out + s.slice(from);
}
/**
 * The real address of a mailbox header and the address its display name shows, if any. The real one is the last
 * angle address outside quotes and comments: a display name may itself hold “<someone@bank.example>”, quoted or
 * encoded (RFC 2047), to pass for the sender.
 */
function mailbox(s: string): { address: string; shown: string } {
  const bare = blankQuoted(s), lt = bare.lastIndexOf('<');
  if (lt >= 0) { const address = addr(bare.slice(lt)); if (address) return { address, shown: addr(s.slice(0, lt)) }; }
  const address = addr(bare), at = address ? bare.indexOf(address) : -1;
  return { address, shown: at < 0 ? '' : addr(`${s.slice(0, at)} ${s.slice(at + address.length)}`) };
}
// Types that run code, install, or carry programs past filters when opened (disk images, OneNote, macro documents…)
const RISKY = /\.(exe|scr|com|pif|cpl|msi|msix|msixbundle|appx|appxbundle|dll|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|url|scf|iso|img|vhd|vhdx|one|onepkg|chm|jar|reg|xll|library-ms|settingcontent-ms|application|appref-ms|docm|dotm|xlsm|xltm|xlam|pptm|potm|ppam|sldm)$/i;
const DOUBLE = /\.(pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|zip|rar|html?)\s*\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|msi|ps1)$/i;
const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };
// Linear scans (no regular expression that could backtrack on a hostile body)
function stripBlocks(s: string): string {
  const low = asciiLower(s);
  let out = '', p = 0;
  for (let i = low.indexOf('<s', 0); i >= 0 && p < s.length; i = low.indexOf('<s', Math.max(i + 2, p))) {
    const tag = /^<(style|script)(?![\w-])/.exec(low.slice(i, i + 8))?.[1];
    if (!tag || i < p) continue;
    out += s.slice(p, i);
    const e = low.indexOf(`</${tag}`, i + 1), gt = e < 0 ? -1 : low.indexOf('>', e);
    p = gt < 0 ? s.length : gt + 1;
  }
  return out + s.slice(p);
}
/** Anchors of an HTML body whose text shows an address: [target, shown]. */
function anchors(html: string): [string, string][] {
  const low = asciiLower(html), out: [string, string][] = [];
  for (let p = low.indexOf('<a'); p >= 0; p = low.indexOf('<a', p + 2)) {
    if (!/[\s>]/.test(low[p + 2] ?? '')) continue;
    const gt = low.indexOf('>', p);
    if (gt < 0) break;
    const href = /\bhref\s*=\s*["']?(https?:\/\/[^"'\s>]+)/i.exec(html.slice(p, gt + 1))?.[1], next = low.indexOf('<a', gt), lim = next < 0 ? html.length : next, close = low.slice(gt, lim).indexOf('</a'), end = close < 0 ? lim : gt + close;
    const shown = href ? /https?:\/\/[^\s<>"']+/i.exec(stripTags(html.slice(gt + 1, end)))?.[0] : undefined;
    if (href && shown) out.push([href, shown]);
    p = gt - 1;
  }
  return out;
}
const hostOf = (u: string) => (/^https?:\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^/:?#]+)/i.exec(u)?.[1] ?? '').toLowerCase();
const rtfText = (s: string) => s.replace(/\{\\\*[^{}]*\}/g, '').replace(/\\par[d]?\b ?/g, '\n').replace(/\\'([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16))).replace(/\\[a-z]+-?\d* ?/gi, '').replace(/[{}]/g, '');
/** Blank runs folded in one pass: spaces and tabs to one space, lines trimmed, at most one empty line in a row. */
function tidy(s: string): string {
  const out: string[] = [];
  let gap = false;
  for (const l of s.split('\n')) { const t = l.replace(/[ \t]+/g, ' ').trim(); if (!t) { gap = out.length > 0; continue; } if (gap) out.push(''); gap = false; out.push(t); }
  return out.join('\n');
}
const htmlText = (s: string) => stripTags(stripBlocks(s)).replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e: string) => { const l = e.toLowerCase(); if (l[0] === '#') { const n = l[1] === 'x' ? parseInt(l.slice(2), 16) : Number(l.slice(1)); return n > 0 && n < 0x110000 ? String.fromCodePoint(n) : m; } return ENTITIES[l] ?? m; });

function concerns(from: string, g: (k: string) => string[], texts: string[], urls: string[], parts: MailPart[], notes: Set<string>): string[] {
  // Domains of the real addresses (in angle brackets), not of a display name that may itself look like an address
  const c = new Set<string>(), sender = mailbox(from), rp = g('return-path')[0] ?? '', rt = g('reply-to')[0] ?? '';
  const fd = dom(sender.address || from), rpd = dom(mailbox(rp).address || rp), rtd = dom(mailbox(rt).address || rt);
  if (rpd && fd && rpd !== fd) c.add(`Return-Path (${rpd}) differs from the sender (${fd})`);
  if (rtd && rtd !== fd) c.add(`Reply-To (${rtd}) differs from the sender (${fd ?? 'no sender'})`);
  const { shown, address: real } = sender;
  if (shown && real && shown.toLowerCase() !== real.toLowerCase()) c.add(`the sender's display name shows another address (${shown}) than the real one (${real})`);
  if (fd && /(^|\.)xn--/.test(fd)) c.add(`internationalized (punycode) sender domain: ${fd}`);
  for (const a of [...g('authentication-results'), ...g('arc-authentication-results')]) for (const k of a.match(/\b(spf|dkim|dmarc)=\w+/gi) ?? []) if (!/=(pass|none)$/i.test(k)) c.add(k.toLowerCase());
  for (const s of g('received-spf')) { const v = /^\s*(\w+)/.exec(s)?.[1]?.toLowerCase(); if (v && v !== 'pass' && v !== 'none') c.add(`received-spf=${v}`); }
  for (const t of texts) for (const [href, shown] of anchors(t)) if (hostOf(href) !== hostOf(shown)) c.add(`link displayed as ${hostOf(shown)} but leading to ${hostOf(href)}`);
  for (const u of urls) {
    const rest = u.replace(/^https?:\/\//i, ''), host = hostOf(u);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[')) c.add(`link to a bare IP address: ${host}`);
    if (/(^|\.)xn--/.test(host)) c.add(`link to an internationalized (punycode) domain: ${host}`);
    if (/^[^/?#]*@/.test(rest)) c.add(`link with a user name before the host (hides the real destination): ${cutText(u, 200)}`);
  }
  for (const p of parts) {
    const n = p.name;
    if (!n) continue;
    if (n.includes(RLO)) c.add(`right-to-left override character in an attachment name (hides its real extension): ${n.split(RLO).join('[RLO]')}`);
    if (DOUBLE.test(n)) c.add(`double extension: ${n}`);
    else if (RISKY.test(n)) c.add(`attachment of a type that can run code: ${n}`);
    if (p.data.length >= 64 && p.data[0] === 0x4d && p.data[1] === 0x5a && !/\.(exe|dll|scr|com|sys|cpl|ocx|efi|mui|drv|msi)$/i.test(n)) c.add(`attachment “${n}” is a Windows program (MZ header)`);
    if (p.data.length >= 30 && p.data.readUInt32LE(0) === 0x04034b50 && (p.data.readUInt16LE(6) & 1)) c.add(`password-protected ZIP attachment: ${n}`);
    if (/\.(s?html?|xht(ml)?|svg)$/i.test(n) && p.data.length > MAX_HTML_SCAN) notes.add(`attachment “${n}” larger than ${MAX_HTML_SCAN >> 20} MiB: only its start checked for scripts and forms`);
    if (/\.(s?html?|xht(ml)?|svg)$/i.test(n) && /<script\b|<form\b|window\.location|document\.write|atob\(/i.test(p.data.toString('latin1', 0, Math.min(p.data.length, MAX_HTML_SCAN)))) c.add(`HTML or SVG attachment with a script or a form: ${n}`);
  }
  for (const p of parts) if (p.type === 'text/rtf' && !p.name) for (const a of rtfConcerns(p.data)) c.add(`RTF body: ${a}`);
  return [...c];
}
function rtfConcerns(b: Buffer): string[] { try { return rtf(b).info.concerns ?? []; } catch { return []; } }

/** The common report of a message; `o` holds what MSG and TNEF give outside the headers. */
function report(format: string, m: MailMessage, o: Given = m.given ?? {}): any {
  const g = (k: string) => m.headers.filter(([n]) => n.toLowerCase() === k).map(([, v]) => v), notes = new Set(m.notes);
  const bodies = m.parts.filter((p) => !p.name && /^text\//.test(p.type));
  const texts = bodies.map((p) => decodeCharset(p.data, param(p.headers.get('content-type') ?? '', 'charset'), notes));
  const urls = [...new Set(texts.join('\n').match(/https?:\/\/[^\s"'<>)\]]+/gi) ?? [])], from = g('from')[0] ?? o.from ?? '';
  const pick = ['text/plain', 'text/html', 'text/rtf'].map((t) => bodies.findIndex((p, i) => p.type === t && texts[i].trim())).find((i) => i >= 0) ?? -1;
  const text = pick < 0 ? '' : bodies[pick].type === 'text/html' ? htmlText(texts[pick]) : bodies[pick].type === 'text/rtf' ? rtfText(texts[pick]) : texts[pick];
  const c = concerns(from, g, texts, urls, m.parts, notes);
  return {
    format, from, to: g('to')[0] ?? o.to, cc: g('cc')[0] ?? o.cc, ...(g('bcc')[0] ?? o.bcc ? { bcc: g('bcc')[0] ?? o.bcc } : {}), subject: g('subject')[0] ?? o.subject, date: g('date')[0] ?? o.date,
    identifier: g('message-id')[0] ?? o.id, client: g('x-mailer')[0] ?? g('user-agent')[0], ...o.extra,
    path: g('received').map((r) => cutText(r.replace(/\s+/g, ' '), 500)), authentication: [...g('authentication-results'), ...g('received-spf').map((s) => `Received-SPF: ${s}`)],
    signature_dkim: g('dkim-signature').map((d) => `${d.match(/\bd=([^;]+)/)?.[1]?.trim()} (${d.match(/\bs=([^;]+)/)?.[1]?.trim()})`),
    parts: m.parts.map((p, i) => ({ n: i + 1, type: p.type, name: p.name, size: p.size ?? p.data.length, sha256: p.name ? sha(p.data) : '', ...(p.inside ? { inside: p.inside } : {}) })),
    links: cutList(urls, 500), ...(m.attached.length ? { attached_messages: m.attached.map((a) => report('Attached message', a)) } : {}), concerns: c, ...(notes.size ? { notes: [...notes] } : {}),
    text: cutText(tidy(text), 50_000),
  };
}
export const mailInfo = (b: Buffer): any => report('E-mail message', mail(b));

// ---------- mbox ----------
/** Where each message of an mbox mailbox starts (its “From ” line). */
export const mboxStarts = (b: Buffer): number[] => [...b.toString('latin1').matchAll(/^From \S+ .*\d{4}\r?$/gm)].map((m) => m.index!);
const mboxMessage = (b: Buffer, at: number[], i: number): Buffer => { const nl = b.indexOf(0x0a, at[i]); return b.subarray(nl < 0 ? b.length : nl + 1, at[i + 1] ?? b.length); };
/** Every message counted, senders tallied over all of them; the first `rows` messages analyzed one by one. */
export function mboxInfo(b: Buffer, rows: number): any {
  const at = mboxStarts(b), senders = new Map<string, number>(), list: any[] = [];
  let long = 0;
  for (let i = 0; i < at.length; i++) {
    const m = mboxMessage(b, at, i), head = m.toString('latin1', 0, Math.min(m.length, MAX_HEADERS));
    if (m.length > MAX_HEADERS && !/\r?\n\r?\n/.test(head)) long++;
    const f = split(head).h.find(([k]) => k.toLowerCase() === 'from')?.[1] ?? '', k = mailbox(f).address.toLowerCase() || f || '(no sender)';
    senders.set(k, (senders.get(k) ?? 0) + 1);
  }
  for (let i = 0; i < Math.min(rows, at.length); i++) { const r = mailInfo(mboxMessage(b, at, i)); list.push({ n: i + 1, from: r.from, to: r.to, subject: r.subject, date: r.date, attachments: r.parts.filter((p: any) => p.name).map((p: any) => p.name), concerns: r.concerns }); }
  return { format: 'Mailbox (mbox)', messages: at.length, senders: topCounts(senders, 20), list: at.length > list.length ? { first: list, not_shown: at.length - list.length } : list, ...(long ? { notes: [`${plural(long, 'message')} with headers longer than ${MAX_HEADERS >> 10} KiB: sender taken from the first ${MAX_HEADERS >> 10} KiB`] } : {}) };
}

// ---------- Compressed RTF (MS-OXRTFCP) ----------
// Dictionary preset: the 207 characters every “LZFu” stream starts from (“^” stands for the backslash).
const RTF_DICT = ('{^rtf1^ansi^mac^deff0^deftab720{^fonttbl;}{^f0^fnil ^froman ^fswiss ^fmodern ^fscript ^fdecor MS Sans SerifSymbolArialTimes New RomanCourier{^colortbl^red0^green0^blue0' + String.fromCharCode(13, 10) + '^par ^pard^plain^f0^fs20^b^i^u^tab^tx').split('^').join(BS);
/** RTF body of an Outlook message: compressed (“LZFu”) or stored (“MELA”). */
export function lzfu(b: Buffer, notes?: Set<string>): Buffer {
  if (b.length < 16) throw new Error('compressed RTF too short');
  const comp = b.readUInt32LE(0), raw = b.readUInt32LE(4), type = b.readUInt32LE(8), end = Math.min(b.length, comp + 4), cap = Math.min(raw, MAX_RTF);
  if (raw > MAX_RTF) notes?.add(`RTF body of ${raw} bytes: only the first ${MAX_RTF} read`);
  if (type === 0x414c454d) return b.subarray(16, Math.min(b.length, 16 + cap));
  if (type !== 0x75465a4c) throw new Error(`compressed RTF of unknown type 0x${type.toString(16)}`);
  const dict = Buffer.alloc(4096), out = Buffer.alloc(cap);
  dict.write(RTF_DICT, 'latin1');
  let w = RTF_DICT.length, n = 0;
  for (let p = 16; p < end && n < cap;) {
    const ctl = b[p++];
    for (let bit = 0; bit < 8 && p < end && n < cap; bit++) {
      if (!(ctl & (1 << bit))) { const c = b[p++]; out[n++] = c; dict[w] = c; w = (w + 1) & 4095; continue; }
      if (p + 2 > end) break;
      const ref = b.readUInt16BE(p), off = ref >> 4, len = (ref & 15) + 2;
      p += 2;
      if (off === w) return out.subarray(0, n);
      for (let i = 0; i < len && n < cap; i++) { const c = dict[(off + i) & 4095]; out[n++] = c; dict[w] = c; w = (w + 1) & 4095; }
    }
  }
  return out.subarray(0, n);
}

// ---------- Outlook MSG (MS-OXMSG) ----------
interface Prop { type: number; v: Buffer }
const hex4 = (n: number) => n.toString(16).toUpperCase().padStart(4, '0');
/** A PT_SYSTIME property: FILETIME with its 100-ns fraction. */
const filetime = (v: Buffer | undefined): string | undefined => { if (!v || v.length < 8) return undefined; const t = v.readBigUInt64LE(0); return t ? fileTimeText(t) : undefined; };
class Msg {
  readonly ole: Ole;
  #by: Map<string, { e: Ole['entries'][number] }>;
  constructor(ole: Ole) { this.ole = ole; this.#by = new Map(ole.entries.map((e) => [e.path.toUpperCase(), { e }])); }
  #at(base: string, name: string) { return this.#by.get(`${base ? `${base}/` : ''}${name}`.toUpperCase())?.e; }
  stream(base: string, name: string): Buffer | undefined { const e = this.#at(base, name); return e && e.type === 2 ? this.ole.read(e) : undefined; }
  isStorage(base: string, name: string): boolean { return this.#at(base, name)?.type === 1; }
  /** Storages right under `base` whose name starts with `prefix` (recipients, attachments), in order. */
  storages(base: string, prefix: string): string[] { const pre = base ? `${base}/` : ''; return this.ole.entries.filter((e) => e.type === 1 && e.path.startsWith(pre) && !e.path.slice(pre.length).includes('/') && e.name.toLowerCase().startsWith(prefix.toLowerCase())).map((e) => e.path).sort(); }
  /** Fixed-size properties (__properties_version1.0) after a header of `skip` bytes: 32 (message), 24 (embedded message), 8 (recipient, attachment). */
  props(base: string, skip: number): Map<number, Prop> { const d = this.stream(base, '__properties_version1.0'), m = new Map<number, Prop>(); if (d) for (let p = skip; p + 16 <= d.length; p += 16) { const tag = d.readUInt32LE(p); m.set(tag >>> 16, { type: tag & 0xffff, v: d.subarray(p + 8, p + 16) }); } return m; }
  str(base: string, id: number, cp: string): string | undefined {
    const u = this.stream(base, `__substg1.0_${hex4(id)}001F`);
    if (u) return u.toString('utf16le').replace(/(?<!\0)\0+$/, '');
    const a = this.stream(base, `__substg1.0_${hex4(id)}001E`);
    return a ? decodeCharset(a, cp).replace(/(?<!\0)\0+$/, '') : undefined;
  }
  bin(base: string, id: number): Buffer | undefined { return this.stream(base, `__substg1.0_${hex4(id)}0102`); }
  /** Total size of the streams inside a storage (a message attached as a storage has no single buffer). */
  storageSize(base: string): number { const pre = `${base}/`.toUpperCase(); return this.ole.entries.filter((e) => e.type === 2 && e.path.toUpperCase().startsWith(pre)).reduce((s, e) => s + e.size, 0); }
}
interface MsgRead { m: MailMessage; given: Given; files: { name: string; data: Buffer; message?: MsgRead }[] }
function readMsg(r: Msg, base: string, skip: number, depth: number): MsgRead {
  const notes = new Set<string>(), props = r.props(base, skip), long = (id: number) => (props.has(id) ? props.get(id)!.v.readInt32LE(0) : undefined);
  const cp = CODEPAGES[long(0x3ffd) ?? long(0x3fde) ?? 1252] ?? 'windows-1252', s = (id: number) => r.str(base, id, cp) || undefined;
  const raw = s(0x007d), headers = raw ? split(`${raw.replace(/\r?\n?$/, '')}\r\n\r\n`, notes).h : [];
  const recipients = r.storages(base, '__recip_version1.0_#').map((rb) => { const p = r.props(rb, 8), t = (p.get(0x0c15)?.v.readUInt32LE(0) ?? 1) & 0xf; return { type: ({ 0: 'from', 1: 'to', 2: 'cc', 3: 'bcc' } as Record<number, string>)[t] ?? `type ${t}`, name: r.str(rb, 0x3001, cp) ?? '', address: r.str(rb, 0x39fe, cp) ?? r.str(rb, 0x3003, cp) ?? '' }; });
  const who = (name?: string, address?: string) => (name && address && name !== address ? `${name} <${address}>` : name || address || undefined);
  const sender = who(s(0x0c1a), s(0x5d01) ?? s(0x0c1f)), representing = who(s(0x0042), s(0x5d02) ?? s(0x0065));
  const parts: MailPart[] = [], attached: MailMessage[] = [], files: MsgRead['files'] = [];
  const body = s(0x1000), html = r.bin(base, 0x1013), rtfc = r.bin(base, 0x1009);
  if (body) parts.push(textPart(body));
  if (html) parts.push(textPart(htmlDecode(html, CODEPAGES[long(0x3fde) ?? long(0x3ffd) ?? 65001] ?? 'utf-8', notes), 'text/html'));
  else { const h = s(0x1013); if (h) parts.push(textPart(h, 'text/html')); }
  if (rtfc) { try { parts.push({ name: '', type: 'text/rtf', data: lzfu(rtfc, notes), headers: new Map([['content-type', 'text/rtf; charset=windows-1252']]) }); } catch (e: any) { notes.add(`RTF body unreadable: ${e.message}`); } }
  r.storages(base, '__attach_version1.0_#').forEach((ab, k) => {
    const p = r.props(ab, 8), method = p.get(0x3705)?.v.readInt32LE(0), name = r.str(ab, 0x3707, cp) || r.str(ab, 0x3704, cp) || r.str(ab, 0x3001, cp) || `attachment-${k + 1}`, mime = r.str(ab, 0x370e, cp);
    if (r.isStorage(ab, '__substg1.0_3701000D')) {
      const inner = `${ab}/__substg1.0_3701000D`;
      if (method === 5 || r.stream(inner, '__properties_version1.0')) {
        if (depth + 1 >= MAX_DEPTH) { notes.add(`attached message nested deeper than ${MAX_DEPTH} levels not read: ${name}`); return; }
        const x = readMsg(r, inner, 24, depth + 1);
        attached.push(x.m);
        files.push({ name, data: Buffer.alloc(0), message: x });
        parts.push({ name, type: 'message/rfc822', data: Buffer.alloc(0), headers: new Map(), size: r.storageSize(inner) });
      } else notes.add(`attachment “${name}” is an embedded OLE object: its streams are under streams/ in the content`);
      return;
    }
    const data = r.bin(ab, 0x3701) ?? Buffer.alloc(0);
    if (method !== undefined && method !== 1 && !data.length) notes.add(`attachment “${name}” is a reference (method ${method}), not stored in the message`);
    parts.push({ name, type: mime || 'application/octet-stream', data, headers: new Map() });
    files.push({ name, data });
  });
  const given: Given = {
    from: representing ?? sender, to: s(0x0e04), cc: s(0x0e03), bcc: s(0x0e02), subject: s(0x0037), date: filetime(props.get(0x0039)?.v), id: s(0x1035),
    extra: { class: s(0x001a), ...(sender && representing && sender !== representing ? { sent_by: sender } : {}), delivered: filetime(props.get(0x0e06)?.v), recipients },
  };
  return { m: { headers, parts, attached, notes: [...notes], given }, given, files };
}
export function msgInfo(b: Buffer): any { const x = readMsg(new Msg(new Ole(b)), '', 32, 0); return report('Outlook message (MSG)', x.m, x.given); }

// ---------- TNEF (winmail.dat, MS-OXTNEF) ----------
const FIXED: Record<number, number> = { 0x1: 4, 0x2: 4, 0x3: 4, 0x4: 4, 0xa: 4, 0xb: 4, 0x5: 8, 0x6: 8, 0x7: 8, 0x14: 8, 0x40: 8, 0x48: 16 };
const VARIABLE = new Set([0x1e, 0x1f, 0x102, 0x0d]);
const pad4 = (n: number) => (4 - (n % 4)) % 4;
/** MAPI property list of a TNEF attribute (attMAPIProps, attAttachment): id → type and values. */
function mapiProps(d: Buffer, notes: string[]): Map<number, { type: number; v: Buffer[] }> {
  const m = new Map<number, { type: number; v: Buffer[] }>();
  if (d.length < 4) return m;
  const n = d.readUInt32LE(0);
  let p = 4;
  try {
    for (let i = 0; i < n && p + 4 <= d.length; i++) {
      const type = d.readUInt16LE(p), id = d.readUInt16LE(p + 2), base = type & 0x0fff, mv = (type & 0x1000) !== 0, v: Buffer[] = [];
      p += 4;
      if (id >= 0x8000) { p += 16; const kind = d.readUInt32LE(p); p += 4; if (kind === 0) p += 4; else { const l = d.readUInt32LE(p); p += 4 + l + pad4(l); } }
      if (VARIABLE.has(base)) { const c = d.readUInt32LE(p); p += 4; for (let k = 0; k < c && p + 4 <= d.length; k++) { const l = d.readUInt32LE(p); p += 4; v.push(d.subarray(p, p + l)); p += l + pad4(l); } }
      else if (FIXED[base] !== undefined) { const c = mv ? d.readUInt32LE(p) : 1; if (mv) p += 4; for (let k = 0; k < c && p + FIXED[base] <= d.length; k++) { v.push(d.subarray(p, p + FIXED[base])); p += FIXED[base]; } }
      else { notes.push(`MAPI property 0x${id.toString(16)} of unknown type 0x${type.toString(16)}: the rest of its list not read`); break; }
      m.set(id, { type: base, v });
    }
  } catch { notes.push('MAPI property list cut short'); }
  return m;
}
const mapiStr = (x: { type: number; v: Buffer[] } | undefined, cp: string) => (!x?.v[0] ? undefined : (x.type === 0x1f ? x.v[0].toString('utf16le') : decodeCharset(x.v[0], cp)).replace(/(?<!\0)\0+$/, '') || undefined);
export interface Tnef { subject?: string; body?: string; html?: Buffer; rtf?: Buffer; attachments: { name: string; data: Buffer; mime?: string; message?: Tnef }[]; notes: string[] }
/** TNEF stream: message subject and bodies, attachments with their real names (long names from the MAPI properties). */
export function tnef(b: Buffer, depth = 0): Tnef {
  if (b.length < 6 || b.readUInt32LE(0) !== 0x223e9f78) throw new Error('TNEF signature expected');
  const out: Tnef = { attachments: [], notes: [] }, cp = 'windows-1252', z = (d: Buffer) => d.toString('latin1').replace(/\0[\s\S]*$/, '');
  let cur: Tnef['attachments'][number] | null = null, bad = 0;
  for (let p = 6; p + 9 <= b.length;) {
    const level = b[p], id = b.readUInt32LE(p + 1) & 0xffff, len = b.readUInt32LE(p + 5), d = p + 9;
    if (d + len + 2 > b.length) { out.notes.push(`attribute 0x${id.toString(16)} at offset ${p} cut short: the rest not read`); break; }
    const data = b.subarray(d, d + len);
    let sum = 0;
    for (const x of data) sum = (sum + x) & 0xffff;
    if (sum !== b.readUInt16LE(d + len)) bad++;
    p = d + len + 2;
    if (level === 2) {
      if (id === 0x9002) { cur = { name: '', data: Buffer.alloc(0) }; out.attachments.push(cur); }
      else if (!cur) continue;
      else if (id === 0x8010) cur.name ||= z(data);
      else if (id === 0x800f) cur.data = data;
      else if (id === 0x9005) {
        const m = mapiProps(data, out.notes), long = mapiStr(m.get(0x3707), cp), obj = m.get(0x3701);
        if (long) cur.name = long;
        cur.mime = mapiStr(m.get(0x370e), cp) ?? cur.mime;
        if (obj?.type === 0x0d && obj.v[0]?.length > 16) {
          if (depth + 1 >= MAX_DEPTH) out.notes.push(`attached message nested deeper than ${MAX_DEPTH} levels not read`);
          else try { cur.message = tnef(obj.v[0].subarray(16), depth + 1); } catch (e: any) { out.notes.push(`attached object of “${cur.name}” unreadable: ${e.message}`); }
        } else if (obj?.type === 0x102 && !cur.data.length && obj.v[0]) cur.data = obj.v[0];
      }
    } else if (level === 1) {
      if (id === 0x8004) out.subject = z(data);
      else if (id === 0x800c) out.body = data.toString('latin1');
      else if (id === 0x9003) {
        const m = mapiProps(data, out.notes);
        out.subject = mapiStr(m.get(0x0037), cp) ?? out.subject;
        out.body = mapiStr(m.get(0x1000), cp) ?? out.body;
        const h = m.get(0x1013)?.v[0], r = m.get(0x1009)?.v[0];
        if (h) out.html = h;
        if (r) out.rtf = r;
      }
    }
  }
  if (bad) out.notes.push(`${plural(bad, 'attribute')} with a wrong checksum (read anyway)`);
  return out;
}
/** A TNEF stream as a message: bodies, attachments, attached messages. */
function tnefMessage(t: Tnef): MailMessage {
  const notes = new Set(t.notes), parts: MailPart[] = [], attached: MailMessage[] = [];
  if (t.body) parts.push(textPart(t.body));
  if (t.html) parts.push(textPart(htmlDecode(t.html, 'windows-1252', notes), 'text/html'));
  if (t.rtf) { try { parts.push({ name: '', type: 'text/rtf', data: lzfu(t.rtf, notes), headers: new Map([['content-type', 'text/rtf; charset=windows-1252']]) }); } catch (e: any) { notes.add(`RTF body unreadable: ${e.message}`); } }
  t.attachments.forEach((a, k) => {
    const name = a.name || `attachment-${k + 1}`;
    if (a.message) { attached.push(tnefMessage(a.message)); parts.push({ name, type: 'message/rfc822', data: Buffer.alloc(0), headers: new Map() }); }
    else parts.push({ name, type: a.mime || 'application/octet-stream', data: a.data, headers: new Map() });
  });
  return { headers: [], parts, attached, notes: [...notes], given: { subject: t.subject } };
}
export function tnefInfo(b: Buffer): any { return report('TNEF message (winmail.dat)', tnefMessage(tnef(b))); }

// ---------- Content (unpack) ----------
const safe = (s: string) => s.replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').replace(new RegExp(RLO, 'g'), '[RLO]').slice(0, 160) || '_';
const file = (path: string, data: () => Buffer, size: number, extra: Partial<Entry> = {}): Entry => ({ path, size, read: data, ...extra });
/** Unique names within a folder: a second “a.pdf” becomes “a (2).pdf”. */
const namer = () => { const used = new Set<string>(); return (n: string) => { let x = n, k = 1; while (used.has(x.toLowerCase())) { k++; const dot = n.lastIndexOf('.'); x = dot > 0 ? `${n.slice(0, dot)} (${k})${n.slice(dot)}` : `${n} (${k})`; } used.add(x.toLowerCase()); return x; }; };
const ext = (type: string) => (/html/.test(type) ? '.html' : /rtf/.test(type) ? '.rtf' : /^text\//.test(type) ? '.txt' : '.bin');
/** Parts of a message (bodies, attachments, winmail.dat content), attached messages in their own folders. */
function messageEntries(m: MailMessage, pre: string, out: Entry[], notes: string[]): void {
  const namers = new Map<string, (n: string) => string>(), unique = (folder: string, n: string) => { if (!namers.has(folder)) namers.set(folder, namer()); return namers.get(folder)!(n); };
  let att = 0;
  m.parts.forEach((p, i) => {
    if (p.type === 'message/rfc822' && !p.data.length) return;
    const folder = p.inside ? `${safe(p.inside)} (content)/` : '';
    out.push(file(`${pre}${folder}${unique(folder, p.name ? safe(p.name) : `part${i + 1}${ext(p.type)}`)}`, () => p.data, p.data.length, { method: p.type }));
  });
  for (const a of m.attached) { att++; messageEntries(a, `${pre}message-${att}/`, out, notes); }
  for (const n of m.notes) notes.push(pre ? `${pre.replace(/\/$/, '')}: ${n}` : n);
}
export function mailArchive(b: Buffer, mbox: boolean): Archive {
  const out: Entry[] = [], notes: string[] = [];
  if (!mbox) messageEntries(mail(b), '', out, notes);
  else {
    const at = mboxStarts(b);
    for (let i = 0; i < Math.min(at.length, MAX_MBOX); i++) messageEntries(mail(mboxMessage(b, at, i)), `message${String(i + 1).padStart(5, '0')}/`, out, notes);
    if (at.length > MAX_MBOX) notes.push(`${plural(at.length - MAX_MBOX, 'message')} beyond the first ${MAX_MBOX} not extracted`);
  }
  return { type: mbox ? 'mbox' : 'eml', entries: out, notes };
}
/** Outlook message: bodies, attachments under their names, attached messages in folders, and every raw stream under streams/. */
export function msgArchive(b: Buffer): Archive {
  const ole = new Ole(b), x = readMsg(new Msg(ole), '', 32, 0), out: Entry[] = [], notes: string[] = [];
  const walk = (r: MsgRead, pre: string) => {
    const unique = namer();
    r.m.parts.filter((p) => !p.name).forEach((p) => out.push(file(`${pre}${unique(`body${ext(p.type)}`)}`, () => p.data, p.data.length, { method: p.type })));
    for (const f of r.files) { const n = unique(safe(f.name)); if (f.message) walk(f.message, `${pre}${n} (message)/`); else out.push(file(`${pre}${n}`, () => f.data, f.data.length)); }
    for (const n of r.m.notes) notes.push(pre ? `${pre.replace(/\/$/, '')}: ${n}` : n);
  };
  walk(x, '');
  for (const e of ole.archive().entries) out.push({ ...e, path: `streams/${e.path}` });
  return { type: 'msg', entries: out, notes };
}
export function tnefArchive(b: Buffer): Archive { const out: Entry[] = [], notes: string[] = []; messageEntries(tnefMessage(tnef(b)), '', out, notes); return { type: 'tnef', entries: out, notes }; }
