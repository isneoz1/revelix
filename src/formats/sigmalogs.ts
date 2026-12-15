// Logs read by the Sigma engine (sigma.ts): EVTX; Windows events in XML (Splunk rendering, wevtutil /f:xml,
// Get-WinEvent ToXml) or in JSON (evtx_dump, python-evtx, Velociraptor, Winlogbeat, NXLog, flat tables); Sysmon for
// Linux in syslog; auditd; Kubernetes audit; cloud logs in JSON (AWS CloudTrail, Google Cloud, Azure, Okta,
// Microsoft 365, GitHub, Bitbucket); Zeek (JSON and TSV); OpenCanary; web servers (Apache, Nginx, IIS and W3C);
// proxies (Squid, W3C); key=value (FortiGate…); text line by line. gzip decompressed, UTF-16 converted. Read from the
// buffer, line by line or object by object: no giant string. Nothing is silently dropped: lines, objects or
// records not read are counted by reason, and the event shapes encountered too.
import { gunzipSync } from 'node:zlib';
import { cutText, plural } from '../util/cut.ts';
import { cutTail, nextBreak, nextOf } from '../util/scan.ts';
import { parseEvtx, evtxStats, evtxGaps } from './windows.ts';
import { newFields, addField, addAlias, fieldKey, type Fields, type SigmaEvent, type LogKind } from './sigma.ts';

/** What s.replace(/ msg=audit\([^)]*\):/, '') gives, in linear time: the stamps before one ")" share it. */
const dropAuditStamp = (s: string): string => {
  for (let i = s.indexOf(' msg=audit('); i >= 0; ) {
    const j = s.indexOf(')', i + 11);
    if (j < 0) break;
    if (s[j + 1] === ':') return s.slice(0, i) + s.slice(j + 2);
    i = s.indexOf(' msg=audit(', j + 1);
  }
  return s;
};

export interface SigmaLog {
  log: LogKind; format: string; events: Iterable<SigmaEvent>;
  /**
   * Size read (bytes, after decompression and conversion to UTF-8) and position reached by the reading of the events
   *  (progress).
   */
  size: number; at: { pos: number };
  /** Lines, objects or records not read, by reason (filled while reading the events). */
  skipped: Record<string, number>;
  /** Event shapes encountered (filled while reading the events). */
  shapes: Record<string, number>;
  notes: string[];
}
const isMap = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const bump = (o: Record<string, number>, k: string, n = 1) => { o[k] = (o[k] ?? 0) + n; };
/** Maximum decompressed size of a gzip log (beyond: stated error, never a silent cut). */
const GZ_MAX = 2 ** 31;
/** ISO date from a string or a number (seconds, or milliseconds since 1970). */
function iso(v: unknown): string | undefined {
  if (typeof v === 'string') return v || undefined;
  if (typeof v === 'number' && Number.isFinite(v) && v > 0) { const d = new Date(v > 1e12 ? v : v * 1000); return Number.isNaN(+d) ? undefined : d.toISOString(); }
  return undefined;
}

// ───── Windows event XML (EVTX, Splunk XML rendering, wevtutil, Sysmon for Linux) ─────
/** XML entities decoded; a character reference beyond Unicode (“&#xFFFFFFFF;”) stays as written instead of failing the event. */
const xmlUnescape = (s: string) => s.replace(/&(lt|gt|amp|quot|apos|#x[0-9a-f]+|#\d+);/gi, (m, e: string) => {
  if (e[0] !== '#') return ({ lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" } as Record<string, string>)[e.toLowerCase()];
  const n = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : Number(e.slice(1));
  return n <= 0x10ffff ? String.fromCodePoint(n) : m;
});
// The XML below comes from untrusted logs: forward scans only (indexOf). A lazy regular expression would read the
// rest of the text again for each opening tag left without its end tag.
/** Content of the first `<name>` element, up to the next `</name>` ('' when there is none). */
const section = (x: string, name: string): string => { const a = x.indexOf(`<${name}>`), b = a < 0 ? -1 : x.indexOf(`</${name}>`, a); return b < 0 ? '' : x.slice(a + name.length + 2, b); };
/** Text of the first `name` element that holds text only (attributes allowed). */
function leafText(x: string, name: string): string | undefined {
  for (let p = x.indexOf(`<${name}`); p >= 0; ) {
    const after = p + name.length + 1;
    if (x[after] !== '>' && !/\s/.test(x[after] ?? '')) { p = x.indexOf(`<${name}`, after); continue; }
    const gt = x.indexOf('>', after), lt = gt < 0 ? -1 : x.indexOf('<', gt);
    if (lt < 0) return undefined;
    if (x.startsWith(`</${name}>`, lt)) return x.slice(gt + 1, lt);
    p = x.indexOf(`<${name}`, lt);
  }
  return undefined;
}
/**
 * Attribute `a` of the first `el` element that has it (names without case, value in either quotes): what
 * /<EL\b[^>]*?\sA=(["'])(.*?)\1/i finds. The keys of a tag are tried in order, a value ending at the next quote of its
 * kind on the same line; positions only move forward, so each quote and line end is looked for once.
 */
function attrValue(x: string, el: string, a: string): string | undefined {
  const open = new RegExp(`<${el}(?!\\w)`, 'gi'), key = new RegExp(`\\s${a}=(["'])`, 'gi'), quote: Record<string, (from: number) => number> = { '"': nextOf(x, '"'), "'": nextOf(x, "'") }, brk = nextBreak(x);
  for (let m = open.exec(x); m; m = open.exec(x)) {
    const after = m.index + m[0].length, gt = x.indexOf('>', after), tag = x.slice(after, gt < 0 ? x.length : gt);
    key.lastIndex = 0;
    for (let k = key.exec(tag); k; k = key.exec(tag)) {
      const v = after + k.index + k[0].length, close = quote[k[1]](v);
      if (close < brk(v)) return x.slice(v, close);
    }
    if (gt < 0) return undefined;
    open.lastIndex = gt;
  }
  return undefined;
}
/**
 * “<Data Name=…>value</Data>” and “<Data Name=…/>” fields, in their order: what
 * /<Data Name=(["'])(.*?)\1\s*(?:\/>|>([\s\S]*?)<\/Data>)/g finds. A name ends at a quote of its kind on the same line:
 * the first one followed by “/>”, or by “>” and a later “</Data>”. When no quote of the line fits, a later field with
 * the same quote starting on that line would try the same quotes: it is passed at once.
 */
function namedData(x: string, add: (k: string, v: string) => void): void {
  const ends: number[] = [];
  for (let e = x.indexOf('</Data>'); e >= 0; e = x.indexOf('</Data>', e + 7)) ends.push(e);
  const endAt = (from: number): number => { let lo = 0, hi = ends.length; while (lo < hi) { const mid = (lo + hi) >> 1; if (ends[mid] < from) lo = mid + 1; else hi = mid; } return lo < ends.length ? ends[lo] : -1; };
  const quote: Record<string, (from: number) => number> = { '"': nextOf(x, '"'), "'": nextOf(x, "'") }, dead: Record<string, number> = { '"': -1, "'": -1 }, brk = nextBreak(x);
  for (let p = x.indexOf('<Data Name='); p >= 0; ) {
    const q = x[p + 11], at = p + 12;
    let next = at;
    if ((q === '"' || q === "'") && at >= dead[q]) {
      const b = brk(at);
      let hit = false;
      for (let ne = quote[q](at); ne < b; ne = quote[q](ne + 1)) {
        let k = ne + 1;
        while (k < x.length && /\s/.test(x[k])) k++;
        if (x.startsWith('/>', k)) { add(xmlUnescape(x.slice(at, ne)), ''); next = k + 2; hit = true; break; }
        if (x[k] === '>') { const e = endAt(k + 1); if (e >= 0) { add(xmlUnescape(x.slice(at, ne)), xmlUnescape(x.slice(k + 1, e))); next = e + 7; hit = true; break; } }
      }
      if (!hit) dead[q] = b;
    }
    p = x.indexOf('<Data Name=', next);
  }
}
/**
 * Elements that hold text only, at any depth: name and text, what /<([A-Za-z_][\w.-]*)(?:\s[^>]*)?>([^<]*)<\/\1>/g
 * finds. A “<” that starts none is passed by one character, as the expression does; the next “>” and the “<” after it
 * only move forward, so each is looked for once.
 */
function leaves(x: string, out: (name: string, text: string) => void): void {
  const nm = /[A-Za-z_][\w.-]*/y, gtAt = nextOf(x, '>'), ltAt = nextOf(x, '<');
  for (let p = x.indexOf('<'); p >= 0; ) {
    nm.lastIndex = p + 1;
    const name = nm.exec(x)?.[0] ?? '', after = p + 1 + name.length;
    let next = p + 1;
    if (name && (x[after] === '>' || /\s/.test(x[after] ?? ''))) {
      const gt = gtAt(after), lt = gt === Infinity ? Infinity : ltAt(gt + 1);
      if (lt === Infinity) return; // no “>”, or no “<” after it: no later element can end either
      if (x.startsWith(`</${name}>`, lt)) { out(name, x.slice(gt + 1, lt)); next = lt + name.length + 3; }
    }
    p = x.indexOf('<', next);
  }
}
/**
 * Fields of a Windows event in XML: System (EventID, Provider_Name, Channel…), EventData (Data Name=…), UserData.
 *  Attributes in double or single quotes (Splunk rendering, Sysmon for Linux).
 */
export function evtxFields(xml: string): Fields {
  const f = newFields(), add = (k: string, v: string) => addField(f, k, v), sys = section(xml, 'System');
  for (const t of ['EventID', 'Version', 'Level', 'Task', 'Opcode', 'Keywords', 'EventRecordID', 'Channel', 'Computer']) { const v = leafText(sys, t); if (v !== undefined) add(t, xmlUnescape(v)); }
  const attr = (el: string, a: string) => attrValue(sys, el, a);
  const prov = attr('Provider', 'Name'); if (prov !== undefined) add('Provider_Name', xmlUnescape(prov));
  const guid = attr('Provider', 'Guid'); if (guid !== undefined) add('Provider_Guid', guid);
  const time = attr('TimeCreated', 'SystemTime'); if (time !== undefined) add('TimeCreated', time);
  const pid = attr('Execution', 'ProcessID'); if (pid !== undefined) add('ExecutionProcessID', pid);
  const sid = attr('Security', 'UserID'); if (sid !== undefined) add('SecurityUserID', sid);
  namedData(xml, add);
  const ed = section(xml, 'EventData'), anon: string[] = [];
  for (let p = ed.indexOf('<Data>'); p >= 0; ) { const e = ed.indexOf('</Data>', p + 6); if (e < 0) break; anon.push(xmlUnescape(ed.slice(p + 6, e))); p = ed.indexOf('<Data>', e + 7); }
  anon.forEach((v, k) => add(`Data${k + 1}`, v));
  leaves(section(xml, 'UserData'), (k, v) => add(k, xmlUnescape(v)));
  return f;
}
const OPEN = Buffer.from('<Event'), CLOSE = Buffer.from('</Event>');
const nl = (b: Buffer, s: number, e: number) => { let n = 0; for (let i = b.indexOf(10, s); i >= 0 && i < e; i = b.indexOf(10, i + 1)) n++; return n; };
/**
 * A line without its XML declarations (“<?xml … ?>”, whose first “>” must follow “?”) and its “<Events>” and
 * “</Events>” tags, in one pass: what .replace(/<\?xml[^>]*\?>|<\/?Events>/g, '') gives.
 */
function noDecl(l: string): string {
  const gtAt = nextOf(l, '>');
  let out = '', p = 0;
  for (let i = l.indexOf('<'); i >= 0; ) {
    let end = -1;
    if (l.startsWith('<?xml', i)) { const e = gtAt(i + 5); if (e !== Infinity && l[e - 1] === '?') end = e + 1; }
    else if (l.startsWith('<Events>', i)) end = i + 8;
    else if (l.startsWith('</Events>', i)) end = i + 9;
    if (end < 0) { i = l.indexOf('<', i + 1); continue; }
    out += l.slice(p, i);
    p = end;
    i = l.indexOf('<', end);
  }
  return out + l.slice(p);
}
/** “<Event …>…</Event>” blocks of a text; the text between blocks (except the XML declaration and “<Events>”) is counted. */
function* xmlBlocks(b: Buffer, sk: Record<string, number>, at: { pos: number }): Generator<{ xml: string; line: number }> {
  let i = 0, line = 1, junk = 0, ex = '';
  for (;;) {
    let s = b.indexOf(OPEN, i);
    while (s >= 0 && ![0x20, 0x3e, 0x0a, 0x0d, 0x09].includes(b[s + 6])) s = b.indexOf(OPEN, s + 6);
    const gapEnd = s < 0 ? b.length : s;
    // Text between two blocks, line by line (without converting it in one piece)
    for (let p = i; p < gapEnd;) {
      let q = b.indexOf(10, p);
      if (q < 0 || q > gapEnd) q = gapEnd;
      const l = noDecl(b.toString('utf8', p, Math.min(q, p + 4096))).trim();
      if (l) { junk++; ex ||= cutText(l, 120); }
      if (q < gapEnd) line++;
      p = q + 1;
    }
    if (s < 0) break;
    const e = b.indexOf(CLOSE, s);
    if (e < 0) { bump(sk, 'XML event without an end tag “</Event>”'); break; }
    const end = e + CLOSE.length;
    at.pos = end;
    yield { xml: b.toString('utf8', s, end), line };
    line += nl(b, s, end);
    i = end;
  }
  if (junk) bump(sk, `text lines outside XML events (for example “${ex}”)`, junk);
}

// ───── Lines ─────
/** Lines of a UTF-8 buffer, without converting it into a single string; “at.pos” follows the reading. */
function* lines(b: Buffer, at: { pos: number }): Generator<{ s: string; n: number }> {
  let i = 0, n = 0;
  while (i < b.length) { let e = b.indexOf(10, i); if (e < 0) e = b.length; n++; let s = b.toString('utf8', i, e); if (s.endsWith('\r')) s = s.slice(0, -1); at.pos = e + 1; yield { s, n }; i = e + 1; }
}
const leadTime = (s: string) => s.match(/^\S*?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/)?.[1];
// Product of a text line: Cisco message (“%FACILITY-n-MNEMONIC:”), or syslog (RFC 3164 or 5424) whose
// program gives the Sigma service (sshd, sudo, cron, vsftpd, clamav, guacamole, auth, otherwise syslog)
const CISCO = /%[A-Z][A-Z0-9_]*-\d-[A-Z0-9_]+:/;
const RFC3164 = /^(?:<\d{1,3}>)?(?:[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}(?:\.\d+)?|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) \S+ \(?([A-Za-z_][\w.\/-]*?)\)?(?:\[\d+\])?: /;
const RFC5424 = /^<\d{1,3}>1 \S+ \S+ (\S+) \S+ \S+ /;
const PROG_SERVICE: [RegExp, string][] = [[/^sshd$/, 'sshd'], [/^sudo$/, 'sudo'], [/^(cron|crond|anacron)$/i, 'cron'], [/^vsftpd$/, 'vsftpd'], [/^(clamd|freshclam|clamonacc|clamav.*)$/, 'clamav'], [/^(guacd|guacamole.*)$/, 'guacamole'], [/^(su|login|passwd|useradd|userdel|usermod|groupadd|groupdel|chpasswd|chage|gpasswd|systemd-logind|unix_chkpwd|polkitd|pkexec)$/, 'auth']];
function lineProduct(s: string): { product?: string; service?: string; shape: string } {
  if (CISCO.test(s)) return { product: 'cisco', shape: 'Cisco line (IOS, NX-OS, ASA)' };
  const m = s.match(RFC3164) ?? s.match(RFC5424);
  if (m) { const svc = PROG_SERVICE.find(([re]) => re.test(m[1]))?.[1] ?? 'syslog'; return { product: 'linux', service: svc, shape: `syslog line (Linux or Unix), service ${svc}` }; }
  return { shape: 'text line (product not recognized)' };
}

// ───── auditd ─────
const AUDITD = /(?:^|\s)type=\S+ msg=audit\(/;
/**
 * auditd record: “type=… msg=audit(…): key=value…” (syslog prefix or “node=” allowed), hexadecimal values
 *  decoded, “msg='…'” unfolded.
 */
export function auditdFields(line: string): Fields | null {
  const at = line.search(AUDITD);
  if (at < 0) return null;
  const f = newFields(), add = (k: string, v: string) => addField(f, k, v);
  const node = line.slice(0, at + 1).match(/(?:^|\s)node=(\S+)/)?.[1];
  if (node) add('node', node);
  const pairs = (s: string) => {
    for (const m of s.matchAll(/(?<![A-Za-z0-9_-])([A-Za-z0-9_-]+)=("([^"]*)"|'([^']*)'|(\S+))/g)) {
      const k = m[1];
      if (m[4] !== undefined && k === 'msg') { pairs(m[4]); continue; }
      let v = m[3] ?? m[4] ?? m[5] ?? '';
      // Process arguments and titles written in hexadecimal (special characters): decoded, NUL → space
      if (m[5] !== undefined && /^(a\d+|proctitle|cmd|comm|exe|name|cwd|data)$/.test(k) && /^([0-9A-F]{2})+$/.test(v)) { const t = Buffer.from(v, 'hex').toString('utf8'); if (/^[\x20-\x7e\x00\t\n\u00a0-\uffff]*$/.test(t)) v = t.replace(/\0/g, ' ').trim(); }
      add(k, v);
    }
  };
  pairs(dropAuditStamp(line.slice(at)));
  return f;
}

// ───── JSON ─────
/**
 * JSON object flattened into dotted fields (“objectRef.resource”); arrays give several values. Returns true if
 *  a part nested too deeply (more than 64 levels) was not read.
 */
function flatten(o: unknown, cb: (path: string, v: string) => void, path = '', depth = 0): boolean {
  if (depth > 64) return true;
  if (o === null || o === undefined) { if (path) cb(path, ''); return false; }
  let deep = false;
  if (Array.isArray(o)) { for (const x of o) deep = flatten(x, cb, path, depth + 1) || deep; return deep; }
  // “{}” of Splunk multivalued field names (“authorizationInfo{}.permission”) removed
  if (typeof o === 'object') { for (const [k, x] of Object.entries(o)) { const kk = k.includes('{}') ? k.replace(/\{\}/g, '') : k; deep = flatten(x, cb, path ? `${path}.${kk}` : kk, depth + 1) || deep; } return deep; }
  cb(path, String(o));
  return false;
}
const DEEP = 'JSON objects nested over more than 64 levels (deep parts not read)';
export function jsonFields(o: unknown, sk?: Record<string, number>): Fields {
  const f = newFields();
  if (flatten(o, (p, v) => addField(f, p, v)) && sk) bump(sk, DEEP);
  return f;
}
const TEXT_KEYS = ['#text', 'Value', 'value', '#value', '$', '_'];
/** Text values of a JSON node coming from XML (“#text”, “Value”…). */
function vals(v: unknown): string[] {
  if (v === null || v === undefined) return [''];
  if (Array.isArray(v)) return v.flatMap(vals);
  if (isMap(v)) { for (const k of TEXT_KEYS) if (k in v) return vals(v[k]); return []; }
  return [String(v)];
}
/** Attributes of a JSON node coming from XML (“#attributes”, “@Name”, neighboring “Name_attributes”). */
function attrsOf(...vs: unknown[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const v of vs) if (isMap(v)) for (const [k, x] of [...Object.entries(v), ...Object.entries(isMap(v['#attributes']) ? v['#attributes'] : {})]) if (k !== '#attributes' && k !== '#text') out[k.replace(/^@/, '')] = x;
  return out;
}
function systemFields(sys: Record<string, any>, add: (k: string, v: string) => void): string | undefined {
  for (const t of ['EventID', 'Version', 'Level', 'Task', 'Opcode', 'Keywords', 'EventRecordID', 'Channel', 'Computer']) if (sys[t] !== undefined && sys[t] !== null) for (const s of vals(sys[t])) add(t, s);
  const prov = attrsOf(sys.Provider, sys.Provider_attributes);
  if (prov.Name !== undefined) add('Provider_Name', String(prov.Name));
  if (prov.Guid !== undefined) add('Provider_Guid', String(prov.Guid));
  const time = iso(attrsOf(sys.TimeCreated, sys.TimeCreated_attributes).SystemTime);
  if (time) add('TimeCreated', time);
  const ex = attrsOf(sys.Execution, sys.Execution_attributes);
  if (ex.ProcessID !== undefined) add('ExecutionProcessID', String(ex.ProcessID));
  const se = attrsOf(sys.Security, sys.Security_attributes), uid = se.UserID ?? se.UserId;
  if (uid !== undefined) add('SecurityUserID', String(uid));
  return time;
}
/** EventData: named fields, anonymous “Data” (Data1, Data2…) or named by attribute, or XML as text (Azure Event table). */
function dataFields(d: unknown, add: (k: string, v: string) => void): void {
  if (typeof d === 'string') { namedData(d, add); return; }
  if (!isMap(d)) return;
  let n = 0;
  for (const [k, v] of Object.entries(d)) {
    if (k === '#attributes' || k.endsWith('_attributes') || k.startsWith('@')) continue;
    if (k !== 'Data') { for (const s of vals(v)) add(k, s); continue; }
    for (const it of Array.isArray(v) ? v : [v]) {
      if (!isMap(it)) { for (const s of vals(it)) add(`Data${++n}`, s); continue; }
      const name = attrsOf(it).Name, texts = vals(it);
      if (name !== undefined) add(String(name), texts.join(''));
      else for (const s of texts) add(`Data${++n}`, s);
    }
  }
}
/** UserData and other trees: each leaf under its own name (like the XML). */
function leafFields(v: unknown, add: (k: string, v: string) => void, key?: string, depth = 0): void {
  if (depth > 32 || v === undefined) return;
  if (Array.isArray(v)) { for (const x of v) leafFields(x, add, key, depth + 1); return; }
  if (isMap(v)) {
    if (key && TEXT_KEYS.some((k) => k in v)) { for (const s of vals(v)) add(key, s); return; }
    for (const [k, x] of Object.entries(v)) if (k !== '#attributes' && !k.startsWith('@') && !k.endsWith('_attributes')) leafFields(x, add, k, depth + 1);
    return;
  }
  if (key !== undefined) add(key, v === null ? '' : String(v));
}
type WinShape = 'xml' | 'evtx_dump' | 'system' | 'winlogbeat' | 'winlogbeat6' | 'flat';
const WIN_SHAPE_NAMES: Record<WinShape, string> = { xml: 'Windows XML (“_raw” field of a Splunk export)', evtx_dump: 'Windows “Event.System / EventData” (evtx_dump, python-evtx, Chainsaw)', system: 'Windows “System / EventData” (Velociraptor…)', winlogbeat: 'Windows Winlogbeat (“winlog”)', winlogbeat6: 'Windows Winlogbeat 5-6 (“event_data”)', flat: 'flat Windows (EventID + channel: NXLog, Sentinel tables…)' };
const lowerKeys = (o: Record<string, any>) => new Map(Object.keys(o).map((k) => [k.toLowerCase(), k]));
function winShape(o: unknown): WinShape | null {
  if (!isMap(o)) return null;
  if (typeof o.__xml === 'string') return 'xml';
  if (isMap(o.Event) && isMap(o.Event.System)) return 'evtx_dump';
  if (isMap(o.System) && (o.System.EventID !== undefined || o.System.Channel !== undefined)) return 'system';
  if (isMap(o.winlog) && (o.winlog.event_id !== undefined || o.winlog.channel !== undefined)) return 'winlogbeat';
  if (o.event_id !== undefined && (o.log_name !== undefined || o.source_name !== undefined)) return 'winlogbeat6';
  const k = lowerKeys(o);
  return (k.has('eventid') || k.has('eventcode')) && (k.has('channel') || k.has('eventlog') || k.has('logname')) ? 'flat' : null;
}
/**
 * Windows event written in JSON → same fields as EVTX (EventID, Channel, Provider_Name, named data); the
 *  original JSON paths remain readable (hidden aliases), for the rules and pipelines that name them.
 */
export function winJsonFields(o: unknown, sk?: Record<string, number>): { fields: Fields; time?: string; shape: string } | null {
  const shape = winShape(o);
  if (!shape || !isMap(o)) return null;
  if (shape === 'xml') { const f = evtxFields(o.__xml), time = f.get('timecreated')?.[0]; return { fields: f, ...(time ? { time } : {}), shape: WIN_SHAPE_NAMES.xml }; }
  const f = newFields(), add = (k: string, v: string) => addField(f, k, v);
  let time: string | undefined, consumed: (p: string) => boolean;
  if (shape === 'evtx_dump' || shape === 'system') {
    const ev = shape === 'evtx_dump' ? o.Event : o;
    time = systemFields(ev.System, add); dataFields(ev.EventData, add); leafFields(ev.UserData, add);
    consumed = shape === 'evtx_dump' ? (p) => p === 'Event' || p.startsWith('Event.') : (p) => /^(System|EventData|UserData)(\.|$)/.test(p);
  } else if (shape === 'winlogbeat' || shape === 'winlogbeat6') {
    const w = shape === 'winlogbeat' ? o.winlog : o, pre = shape === 'winlogbeat' ? 'winlog.' : '';
    const map: Record<string, string> = shape === 'winlogbeat' ? { event_id: 'EventID', channel: 'Channel', provider_name: 'Provider_Name', provider_guid: 'Provider_Guid', computer_name: 'Computer', record_id: 'EventRecordID', version: 'Version' } : { event_id: 'EventID', log_name: 'Channel', source_name: 'Provider_Name', computer_name: 'Computer', record_number: 'EventRecordID' };
    for (const [k, n] of Object.entries(map)) if (w[k] !== undefined && w[k] !== null) for (const s of vals(w[k])) add(n, s);
    if (shape === 'winlogbeat' && w.process?.pid !== undefined) add('ExecutionProcessID', String(w.process.pid));
    if (shape === 'winlogbeat' && w.user?.identifier !== undefined) add('SecurityUserID', String(w.user.identifier));
    dataFields(w.event_data, add); leafFields(w.user_data, add);
    time = iso(o['@timestamp']);
    const used = new Set([...Object.keys(map), ...(shape === 'winlogbeat' ? ['process.pid', 'user.identifier'] : [])].map((k) => pre + k));
    consumed = (p) => used.has(p) || p.startsWith(`${pre}event_data.`) || p.startsWith(`${pre}user_data.`) || p === `${pre}event_data` || p === `${pre}user_data`;
  } else {
    // Flat: EventID and channel at the top level, named data beside them
    const k = lowerKeys(o), pick = (...n: string[]) => n.map((x) => k.get(x)).find((x) => x !== undefined);
    const id = pick('eventid', 'eventcode')!, ch = pick('channel', 'eventlog', 'logname')!, prov = pick('provider_name', 'providername', 'sourcename', 'provider', 'source'), host = pick('computer', 'hostname', 'computername');
    for (const s of vals(o[id])) add('EventID', s);
    for (const s of vals(o[ch])) add('Channel', s);
    if (prov && !isMap(o[prov])) for (const s of vals(o[prov])) add('Provider_Name', s);
    if (host) for (const s of vals(o[host])) add('Computer', s);
    const data = pick('eventdata');
    if (data && typeof o[data] === 'string') dataFields(o[data], add);
    time = iso(o[pick('eventtime', 'timegenerated', 'timecreated', '@timestamp', 'timestamp') ?? '']);
    const used = new Set([id, ch, prov, host, data].filter((x): x is string => !!x));
    consumed = (p) => used.has(p);
  }
  // Original paths: displayed if they are not already returned under a Windows name, hidden (but readable) otherwise
  if (flatten(o, (p, v) => (consumed(p) ? addAlias(f, p, v) : addField(f, p, v))) && sk) bump(sk, DEEP);
  return { fields: f, time, shape: WIN_SHAPE_NAMES[shape] };
}
interface Product { product: string; service?: string; name: string; ocsf?: boolean }
const AZURE_SERVICE: Record<string, string> = { signinlogs: 'signinlogs', noninteractiveusersigninlogs: 'signinlogs', aadnoninteractiveusersigninlogs: 'signinlogs', serviceprincipalsigninlogs: 'signinlogs', aadserviceprincipalsigninlogs: 'signinlogs', managedidentitysigninlogs: 'signinlogs', aadmanagedidentitysigninlogs: 'signinlogs', auditlogs: 'auditlogs', administrative: 'activitylogs', azureactivity: 'activitylogs', riskyusers: 'riskdetection', userriskevents: 'riskdetection', aaduserriskevents: 'riskdetection', aadriskyusers: 'riskdetection' };
const scalarOf = (v: unknown) => (isMap(v) ? v.value : v);
/** Zeek service of an object without “_path”, inferred from its characteristic fields (conn, dns, http, dce_rpc…). */
function zeekService(o: Record<string, any>): string | undefined {
  if (typeof o._path === 'string') return o._path;
  const has = (k: string) => o[k] !== undefined;
  if (has('query') && (has('qtype') || has('qtype_name') || has('rcode') || has('trans_id'))) return 'dns';
  if (has('method') && has('uri')) return 'http';
  if (has('endpoint') && has('operation')) return 'dce_rpc';
  if (has('cookie') || (has('security_protocol') && has('result'))) return 'rdp';
  if (has('request_type') && has('client')) return 'kerberos';
  if (has('fuid') && has('action') && has('path')) return 'smb_files';
  if (has('conn_state') || (has('proto') && has('duration'))) return 'conn';
  if (has('server_name') && (has('cipher') || has('version'))) return 'ssl';
  if (has('certificate.serial') || isMap(o.certificate)) return 'x509';
  return undefined;
}
/** Product of a JSON object (Sigma taxonomy), recognized by characteristic fields; null if nothing is certain. */
function jsonProduct(o: Record<string, any>): Product | null {
  if (typeof o.apiVersion === 'string' && /^audit\.k8s\.io\//.test(o.apiVersion)) return { product: 'kubernetes', service: 'audit', name: 'Kubernetes audit' };
  if (typeof o.eventSource === 'string' && o.eventName !== undefined && (o.awsRegion !== undefined || o.eventVersion !== undefined || isMap(o.userIdentity))) return { product: 'aws', service: 'cloudtrail', name: 'AWS CloudTrail' };
  if (isMap(o.metadata) && /cloudtrail/i.test(String(o.metadata.product?.name ?? '')) && isMap(o.api)) return { product: 'aws', service: 'cloudtrail', name: 'AWS CloudTrail in the OCSF schema (Amazon Security Lake)', ocsf: true };
  if ((isMap(o.protoPayload) && /AuditLog/.test(String(o.protoPayload['@type'] ?? ''))) || (typeof o.logName === 'string' && /(?:^|\/)cloudaudit\.googleapis\.com(?:%2[Ff]|\/)/.test(o.logName)) || Object.keys(o).some((k) => k.startsWith('data.protoPayload.') || k.startsWith('protoPayload.'))) {
    // Native object or flat export (Splunk: “data.protoPayload.serviceName”); Workspace forwarded to Cloud Logging
    const s = String(o.protoPayload?.serviceName ?? o['protoPayload.serviceName'] ?? o['data.protoPayload.serviceName'] ?? '');
    return { product: 'gcp', service: /login\.googleapis/.test(s) ? 'google_workspace.login' : /admin\.googleapis/.test(s) ? 'google_workspace.admin' : 'gcp.audit', name: 'Google Cloud (audit log)' };
  }
  if (isMap(o.gcp) && isMap(o.gcp.audit)) return { product: 'gcp', service: 'gcp.audit', name: 'Google Cloud (audit log, Filebeat / Elastic format)' };
  if (typeof o.kind === 'string' && o.kind.startsWith('admin#reports#activity')) return { product: 'gcp', service: `google_workspace.${String(o.id?.applicationName ?? 'admin')}`, name: 'Google Workspace (activity reports)' };
  if (o.eventType !== undefined && isMap(o.actor) && o.published !== undefined && (o.displayMessage !== undefined || o.outcome !== undefined)) return { product: 'okta', service: 'okta', name: 'Okta (System Log)' };
  if (o.Workload !== undefined && o.Operation !== undefined && (o.RecordType !== undefined || o.CreationTime !== undefined)) return { product: 'm365', name: 'Microsoft 365 (unified audit log)' };
  if (o.operationName !== undefined && (o.resourceId !== undefined || o.tenantId !== undefined || o.subscriptionId !== undefined) && (o.time !== undefined || o.eventTimestamp !== undefined || o.category !== undefined || o.caller !== undefined)) { const s = AZURE_SERVICE[String(scalarOf(o.category) ?? '').toLowerCase()]; return { product: 'azure', ...(s ? { service: s } : {}), name: 'Azure (activity, sign-in or audit logs)' }; }
  if (typeof o.Type === 'string' && AZURE_SERVICE[o.Type.toLowerCase()] && o.TenantId !== undefined) return { product: 'azure', service: AZURE_SERVICE[o.Type.toLowerCase()], name: 'Azure (Log Analytics table)' };
  if (isMap(o.auditType) && o.auditType.action !== undefined) return { product: 'bitbucket', service: 'audit', name: 'Bitbucket (audit)' };
  if (o.action !== undefined && (o.actor !== undefined || o.actor_id !== undefined) && (o.org !== undefined || o.repo !== undefined || o.business !== undefined || o.user !== undefined) && (o['@timestamp'] !== undefined || o.created_at !== undefined)) return { product: 'github', service: 'audit', name: 'GitHub (audit log)' };
  if (o.logtype !== undefined && o.dst_host !== undefined && (o.local_time !== undefined || o.utc_time !== undefined)) return { product: 'opencanary', name: 'OpenCanary' };
  if ((typeof o._path === 'string' && o.ts !== undefined) || (o.uid !== undefined && o.ts !== undefined && (o['id.orig_h'] !== undefined || isMap(o.id)))) { const s = zeekService(o); return { product: 'zeek', ...(s ? { service: s } : {}), name: `Zeek ${s ?? '(log type not recognized)'}` }; }
  return null;
}
/**
 * GCP audit fields named by Filebeat / Elastic (“gcp.audit.x”) ↔ native names under “protoPayload” (matching
 *  keys, case-insensitive).
 */
const GCP_FILEBEAT: Record<string, string> = { methodname: 'method_name', servicename: 'service_name', resourcename: 'resource_name', 'authenticationinfo.principalemail': 'authentication_info.principal_email', 'authorizationinfo.permission': 'authorization_info.permission', 'authorizationinfo.granted': 'authorization_info.granted', 'authorizationinfo.resource': 'authorization_info.resource' };
const GCP_NATIVE = Object.fromEntries(Object.entries(GCP_FILEBEAT).map(([a, b]) => [b, a]));
/**
 * GCP audit log under its three namings, which SigmaHQ rules mix: native object (“protoPayload.x”),
 *  Splunk export (“data.protoPayload.x”, “data.x”), Filebeat / Elastic (“gcp.audit.x”); each field receives as
 *  hidden aliases the missing names, and Workspace forwarded to Cloud Logging the names of the “admin” rules (eventService,
 *  eventName). “logName” and “resource.*”, fields of the log entry, are also given under “protoPayload”
 *  where a SigmaHQ rule looks for them.
 */
function gcpAliases(f: Fields): void {
  const put = (k: string, v: string[]) => { if (!f.has(fieldKey(k))) for (const s of v) addAlias(f, k, s); };
  for (const [k, v] of [...f.entries()]) {
    const bare = k.startsWith('data.') ? k.slice(5) : k;
    if (k !== bare) put(bare, v);
    if (bare === 'logname' || bare.startsWith('resource.')) { put(`data.${bare}`, v); put(`protoPayload.${bare}`, v); put(`data.protoPayload.${bare}`, v); continue; }
    const pp = bare.startsWith('protopayload.') ? bare.slice(13) : bare.startsWith('gcp.audit.') ? GCP_NATIVE[bare.slice(10)] : undefined;
    if (pp === undefined) continue;
    put(`protoPayload.${pp}`, v); put(`data.protoPayload.${pp}`, v);
    if (GCP_FILEBEAT[pp]) put(`gcp.audit.${GCP_FILEBEAT[pp]}`, v);
    if (pp === 'servicename') put('eventService', v);
    if (pp === 'metadata.event.eventname') put('eventName', v);
  }
}
/**
 * Names from other widespread schemas, added as hidden aliases: Filebeat and Splunk exports (GCP), Workspace reports,
 *  Azure properties promoted as in Log Analytics, OCSF brought back to CloudTrail names.
 */
function productAliases(p: Product, o: Record<string, any>, f: Fields): void {
  const al = (k: string, v: unknown) => { if (v !== undefined && v !== null && v !== '') for (const s of vals(v)) addAlias(f, k, s); };
  const params = (l: unknown) => { for (const x of Array.isArray(l) ? l : []) if (isMap(x) && x.name !== undefined) al(String(x.name), x.value ?? x.multiValue ?? x.boolValue ?? x.intValue ?? x.multiIntValue ?? x.messageValue); };
  if (p.product === 'gcp') {
    const pp = o.protoPayload;
    // Workspace forwarded to Cloud Logging: event parameters under their name (“new_value”, “setting_name”…)
    if (isMap(pp)) for (const ev of Array.isArray(pp.metadata?.event) ? pp.metadata.event : isMap(pp.metadata?.event) ? [pp.metadata.event] : []) if (isMap(ev)) params(ev.parameter);
    if (typeof o.kind === 'string') {
      // Activity reports (Admin SDK): service, event name and parameters under both styles of SigmaHQ rules
      const svc = `${String(o.id?.applicationName ?? 'admin')}.googleapis.com`;
      al('eventService', svc); al('protoPayload.serviceName', svc);
      for (const ev of Array.isArray(o.events) ? o.events : isMap(o.event) ? [o.event] : []) if (isMap(ev)) { al('eventName', ev.name); al('protoPayload.metadata.event.eventName', ev.name); params(ev.parameters); }
    }
    gcpAliases(f);
  }
  if (p.product === 'azure') {
    // Event Hub format: { value, localizedValue } → value; properties promoted like the Log Analytics columns
    for (const [k, v] of Object.entries(o)) if (isMap(v) && 'value' in v && !isMap(v.value)) al(k, v.value);
    if (isMap(o.properties)) flatten(o.properties, (path, v) => addAlias(f, path, v));
  }
  if (p.ocsf) {
    const user = o.actor?.user ?? o.identity?.user ?? {}, sess = o.actor?.session ?? o.identity?.session ?? {}, arn = [user.uid, user.uuid].find((x) => typeof x === 'string' && x.startsWith('arn:'));
    al('eventName', o.api?.operation); al('eventSource', o.api?.service?.name); al('awsRegion', o.cloud?.region); al('sourceIPAddress', o.src_endpoint?.ip); al('userAgent', o.http_request?.user_agent);
    al('userIdentity.type', user.type); al('userIdentity.arn', arn); al('userIdentity.accountId', user.account?.uid ?? user.account_uid); al('userIdentity.userName', user.name);
    al('errorCode', o.api?.response?.error); al('errorMessage', o.api?.response?.message); al('eventType', o.metadata?.event_code);
    const mfa = sess.is_mfa ?? sess.mfa; if (typeof mfa === 'boolean') al('additionalEventData.MFAUsed', mfa ? 'Yes' : 'No');
    for (const [k, v] of [['requestParameters', o.api?.request?.data], ['responseElements', o.api?.response?.data]] as const) {
      if (typeof v === 'string' && /^\s*[{[]/.test(v)) { try { flatten(JSON.parse(v), (path, s) => addAlias(f, `${k}.${path}`, s)); } catch { al(k, v); } } else if (isMap(v)) flatten(v, (path, s) => addAlias(f, `${k}.${path}`, s)); else al(k, v);
    }
    // “unmapped”: original CloudTrail fields kept as is by the OCSF conversion
    for (const u of Array.isArray(o.unmapped) ? o.unmapped : []) if (isMap(u) && typeof u.key === 'string') al(u.key, u.value);
    if (isMap(o.unmapped)) flatten(o.unmapped, (path, s) => addAlias(f, path, s));
  }
}
/**
 * Date of a JSON object: usual fields (Kubernetes, CloudTrail, Elastic, GCP, Azure, Okta, M365, GitHub, Log Analytics,
 *  Zeek, OCSF), Workspace reports (“id.time”), Splunk exports (“_time”), OpenCanary (“utc_time”).
 */
const timeOf = (o: Record<string, any>) => iso(o.requestReceivedTimestamp ?? o.eventTime ?? o['@timestamp'] ?? o.timestamp ?? o.time ?? o.published ?? o.CreationTime ?? o.created_at ?? o.TimeGenerated ?? o.ts ?? (isMap(o.id) ? o.id.time : undefined) ?? o._time ?? o.utc_time ?? o.local_time ?? o.receiveTimestamp);
/**
 * Batch envelopes: CloudTrail “Records”, Azure “records”, Microsoft Graph “value”, Kubernetes “items”
 *  (…List), Elasticsearch “hits.hits[]._source”.
 */
function unwrap(v: Record<string, any>): { key: string; list: unknown[] } | null {
  if (Array.isArray(v.Records)) return { key: 'Records', list: v.Records };
  if (Array.isArray(v.records)) return { key: 'records', list: v.records };
  if (Array.isArray(v.value) && Object.keys(v).every((k) => k === 'value' || k.startsWith('@odata'))) return { key: 'value', list: v.value };
  if (Array.isArray(v.items) && typeof v.kind === 'string' && /List$/.test(v.kind)) return { key: 'items', list: v.items };
  if (isMap(v.hits) && Array.isArray(v.hits.hits)) return { key: 'hits.hits', list: v.hits.hits.map((h: unknown) => (isMap(h) && isMap(h._source) ? h._source : h)) };
  return null;
}
/**
 * Top-level JSON values of a buffer, without making a single string of it: objects end to end (JSON lines, indented
 *  objects, evtx_dump output with its “Record N” lines), elements of an enclosing array. The text outside objects and the
 *  invalid objects are counted.
 */
function* jsonValues(b: Buffer, sk: Record<string, number>, at: { pos: number } = { pos: 0 }): Generator<{ o: unknown; ref: string }> {
  const n = b.length;
  let i = 0, line = 1, inArray = false, idx = 0, junk = 0, ex = '', rec = '';
  const eol = (from: number) => { const e = b.indexOf(10, from); return e < 0 ? n : e; };
  while (i < n) {
    const c = b[i];
    if (c === 0x0a) { line++; i++; continue; }
    if (c === 0x20 || c === 0x09 || c === 0x0d || c === 0x2c) { i++; continue; }
    if (c === 0x5b && !inArray) { inArray = true; i++; continue; }
    if (c === 0x5d && inArray) { inArray = false; i++; continue; }
    if (c === 0x7b || c === 0x5b) {
      const s = i, sl = line;
      let depth = 0, str = false, ok = false;
      for (; i < n; i++) {
        const ch = b[i];
        if (str) { if (ch === 0x5c) { i++; continue; } if (ch === 0x22) str = false; else if (ch === 0x0a) break; continue; }
        if (ch === 0x22) str = true;
        else if (ch === 0x7b || ch === 0x5b) depth++;
        else if (ch === 0x7d || ch === 0x5d) { if (--depth === 0) { i++; ok = true; break; } }
        else if (ch === 0x0a) line++;
      }
      if (!ok) { bump(sk, 'truncated or invalid JSON objects (reading resumed at the next line)'); i = eol(s) + 1; line = sl + 1; continue; }
      let v: unknown;
      try { v = JSON.parse(b.toString('utf8', s, i)); } catch { bump(sk, 'invalid JSON objects'); continue; }
      at.pos = i;
      yield { o: v, ref: rec ? `${rec} (line ${sl})` : inArray ? `element ${++idx} (line ${sl})` : `line ${sl}` };
      rec = '';
      continue;
    }
    // Text outside objects: evtx_dump “Record N” separator (reused as reference), other text counted
    const e = eol(i), seg = b.toString('utf8', i, Math.min(e, i + 256)).trim(), m = seg.match(/^Record (\d+)$/);
    if (m) rec = `record ${m[1]}`;
    else if (inArray) { bump(sk, 'values of a JSON array that are not objects'); const k = b.indexOf(0x2c, i); i = k < 0 || k > e ? e : k + 1; continue; }
    else if (seg) { junk++; ex ||= cutText(seg, 120); }
    i = e;
  }
  if (junk) bump(sk, `lines outside JSON objects (for example “${ex}”)`, junk);
}
/**
 * Objects of a top-level JSON value: array → elements; batch envelope → its elements; Splunk export
 *  result → its “_raw” (JSON or Windows XML) or its fields; object → itself.
 */
function* expand(x: { o: unknown; ref: string }): Generator<{ o: unknown; ref: string }> {
  if (Array.isArray(x.o)) { let k = 0; for (const o of x.o) yield { o, ref: `${x.ref}, element ${++k}` }; return; }
  if (isMap(x.o) && isMap(x.o.result) && ('preview' in x.o || 'lastrow' in x.o || 'offset' in x.o)) {
    const res = x.o.result, raw = typeof res._raw === 'string' ? res._raw : undefined;
    if (raw && /^\s*[{[]/.test(raw)) { try { yield* expand({ o: JSON.parse(raw), ref: `${x.ref} (_raw)` }); return; } catch { /* _raw that is not JSON: fields of the result */ } }
    if (raw && /<Event[\s>]/.test(raw) && /<System>/.test(raw)) { yield { o: { __xml: raw }, ref: `${x.ref} (_raw)` }; return; }
    yield { o: res, ref: x.ref };
    return;
  }
  const w = isMap(x.o) ? unwrap(x.o) : null;
  if (w) { let k = 0; for (const o of w.list) yield { o, ref: `${x.ref}, ${w.key}[${k++}]` }; return; }
  yield x;
}
function jsonLog(b: Buffer, sk: Record<string, number>, shapes: Record<string, number>, notes: string[], at: { pos: number }): SigmaLog | null {
  const sample: Record<string, any>[] = [];
  for (const x of jsonValues(b, {})) { for (const y of expand(x)) if (isMap(y.o)) sample.push(y.o); if (sample.length >= 200) break; }
  if (!sample.length) return null;
  const win = sample.filter((o) => winShape(o)).length, prods = new Map<string, { n: number; p: Product }>();
  for (const o of sample) { const p = winShape(o) ? null : jsonProduct(o); if (p) prods.set(p.product, { n: (prods.get(p.product)?.n ?? 0) + 1, p }); }
  const top = [...prods.values()].sort((a, c) => c.n - a.n)[0];
  const windows = win > 0 && win >= sample.length / 2, product = !windows && top && top.n >= sample.length / 2 ? top.p : null;
  const log: LogKind = windows ? { kind: 'windows' } : product?.product === 'kubernetes' ? { kind: 'kubernetes', product: 'kubernetes' } : { kind: 'json', ...(product ? { product: product.product } : {}) };
  return {
    log, format: windows ? 'Windows events in JSON' : product ? `${product.name} JSON log` : 'JSON log', skipped: sk, shapes, notes, size: b.length, at,
    events: (function* () {
      for (const x of jsonValues(b, sk, at)) for (const { o, ref } of expand(x)) {
        if (!isMap(o)) { bump(sk, 'JSON values that are not objects'); continue; }
        if (windows) {
          const w = winJsonFields(o, sk);
          if (w) { bump(shapes, w.shape); yield { fields: w.fields, ref, ...(w.time ? { time: w.time } : {}) }; continue; }
          bump(shapes, 'JSON object that is not a Windows event (JSON fields as is)');
        }
        const p = jsonProduct(o), f = jsonFields(o, sk);
        if (p) productAliases(p, o, f);
        if (!windows) bump(shapes, p ? p.name : 'JSON object (dotted fields)');
        const time = timeOf(o);
        yield { fields: f, ref, ...(time ? { time } : {}), ...(p?.service ? { service: p.service } : {}) };
      }
    })(),
  };
}

// ───── Web servers and proxies ─────
const APACHE = /^(?:(\S+:\d+) )?(\S+) (\S+) (\S+) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}|-) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?/;
const SQUID = /^(\d+\.\d+)\s+(-?\d+)\s+(\S+)\s+([A-Za-z_]+)\/(\d{3})\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(\S+))?/;
const MONTHS: Record<string, string> = { jan: '01', feb: '02', mar: '03', apr: '04', may: '05', jun: '06', jul: '07', aug: '08', sep: '09', oct: '10', nov: '11', dec: '12' };
/** “10/Oct/2000:13:55:36 -0700” → ISO. */
const apacheTime = (t: string) => { const m = t.match(/^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}:\d{2}:\d{2}(?:\.\d+)?)(?: ([+-]\d{2})(\d{2}))?/); const mo = m && MONTHS[m[2].toLowerCase()]; return m && mo ? `${m[3]}-${mo}-${m[1]}T${m[4]}${m[5] ? `${m[5]}:${m[6]}` : 'Z'}` : undefined; };
const unApache = (s: string) => s.replace(/\\(x[0-9a-fA-F]{2}|.)/g, (_, e: string) => (e.length === 3 ? String.fromCharCode(parseInt(e.slice(1), 16)) : e));
/** URL → host, port, path, query (without normalization: the rule sees the URL as written). */
function urlParts(u: string): { scheme?: string; host?: string; port?: string; path: string; query?: string } {
  const m = u.match(/^([A-Za-z][\w+.-]*):\/\/([^/:?#]*)(?::(\d+))?([^?#]*)(?:\?([^#]*))?/);
  if (m) return { scheme: m[1], host: m[2], ...(m[3] ? { port: m[3] } : {}), path: m[4] || '/', ...(m[5] !== undefined ? { query: m[5] } : {}) };
  const hp = u.match(/^([^/:?#\s]+):(\d+)$/); // CONNECT host:port
  if (hp) return { host: hp[1], port: hp[2], path: '' };
  const q = u.indexOf('?');
  return q < 0 ? { path: u } : { path: u.slice(0, q), query: u.slice(q + 1) };
}
const extOf = (path: string) => path.match(/\.([A-Za-z0-9]{1,16})$/)?.[1] ?? '';
/**
 * Sigma “webserver” fields (W3C names): cs-uri-query carries the query and the full URI (path + query), SigmaHQ
 *  rules using both directions (“startswith: 'cmd='” and “endswith: 'a.aspx'”).
 */
function webFields(rec: [string, string][]): Fields {
  const f = newFields(), get = (k: string) => rec.find(([n]) => n === k)?.[1];
  const stem = get('cs-uri-stem'), q = get('cs-uri-query');
  for (const [k, v] of rec) {
    if (k === 'cs-uri-query') continue;
    addField(f, k, v);
    if (k === 'cs-uri-stem') {
      const full = q !== undefined && q !== '' ? `${v}${q.startsWith('?') ? '' : '?'}${q}` : v;
      addField(f, 'cs-uri-query', full);
      if (q !== undefined && q !== '' && q !== full) addField(f, 'cs-uri-query', q.replace(/^\?/, ''));
      addAlias(f, 'cs-uri', full);
    }
  }
  if (stem === undefined && q !== undefined) addField(f, 'cs-uri-query', q);
  const ua = get('cs-user-agent'); if (ua !== undefined) addAlias(f, 'c-useragent', ua);
  const ref = get('cs-referer'); if (ref !== undefined) addAlias(f, 'cs-referrer', ref);
  return f;
}
/** Sigma “proxy” fields: c-uri (full URL), c-uri-stem, c-uri-query, c-uri-extension, cs-host, r-dns, c-useragent… */
function proxyFields(rec: [string, string][]): Fields {
  const f = newFields(), get = (k: string) => rec.find(([n]) => n === k)?.[1];
  let url = get('cs-uri') ?? get('c-uri');
  const host = get('cs-host') ?? get('r-host');
  if (url === undefined && (host !== undefined || get('cs-uri-path') !== undefined || get('cs-uri-stem') !== undefined)) {
    const scheme = get('cs-uri-scheme'), port = get('cs-uri-port'), path = get('cs-uri-path') ?? get('cs-uri-stem') ?? '', q = get('cs-uri-query');
    url = `${scheme ? `${scheme}://` : ''}${host ?? ''}${port && !['80', '443'].includes(port) ? `:${port}` : ''}${path}${q ? (q.startsWith('?') ? q : `?${q}`) : ''}`;
  }
  const u = url !== undefined ? urlParts(url) : undefined;
  for (const [k, v] of rec) if (k !== 'cs-uri' && k !== 'c-uri') addField(f, k, v);
  if (url !== undefined) {
    addField(f, 'c-uri', url); addAlias(f, 'cs-uri', url);
    if (u!.path) { addField(f, 'c-uri-stem', u!.path); const x = extOf(u!.path); if (x) addField(f, 'c-uri-extension', x); }
    if (u!.query !== undefined) addField(f, 'c-uri-query', u!.query);
    if (host === undefined && u!.host) addField(f, 'cs-host', u!.host);
  }
  const h = host ?? u?.host;
  if (h) addAlias(f, 'r-dns', h);
  const ua = get('c-useragent') ?? get('cs-user-agent'); if (ua !== undefined) { addAlias(f, 'c-useragent', ua); addAlias(f, 'cs-user-agent', ua); }
  const rip = get('r-ip') ?? get('s-supplier-ip'); if (rip !== undefined) addAlias(f, 'dst_ip', rip);
  const cip = get('c-ip'); if (cip !== undefined) addAlias(f, 'src_ip', cip);
  return f;
}
/** Apache or Nginx line (“common”, “combined”, “vhost_combined” formats) → W3C record. */
function apacheRec(m: RegExpMatchArray): { rec: [string, string][]; time?: string } {
  const [, vhost, ip, , user, ts, req, status, bytes, ref, ua] = m, rec: [string, string][] = [['c-ip', ip]];
  if (user !== '-') rec.push(['cs-username', user]);
  if (vhost) rec.push(['cs-host', vhost.replace(/:\d+$/, '')], ['s-port', vhost.replace(/^.*:/, '')]);
  const r = unApache(req), parts = r.match(/^(\S+) (\S+)(?: (HTTP\/[\d.]+))?$/);
  if (parts) { const u = urlParts(parts[2]); rec.push(['cs-method', parts[1]], ['cs-uri-stem', u.host !== undefined && u.scheme ? cutTail(parts[2], '?') : u.path]); if (u.query !== undefined) rec.push(['cs-uri-query', u.query]); if (parts[3]) rec.push(['cs-version', parts[3]]); }
  else rec.push(['cs-uri-query', r]); // malformed request (probes, raw bytes): kept as is for the rules
  if (status !== '-') rec.push(['sc-status', status]);
  rec.push(['sc-bytes', bytes === '-' ? '0' : bytes]);
  if (ref !== undefined && ref !== '-') rec.push(['cs-referer', unApache(ref)]);
  if (ua !== undefined && ua !== '-') rec.push(['cs-user-agent', unApache(ua)]);
  return { rec, time: apacheTime(ts) };
}
/** Squid line (native format) → proxy record. */
function squidRec(m: RegExpMatchArray): { rec: [string, string][]; time?: string } {
  const [, ts, , ip, action, status, bytes, method, url, user, hier, type] = m, rec: [string, string][] = [['c-ip', ip], ['s-action', action], ['sc-status', status], ['sc-bytes', bytes], ['cs-method', method], ['cs-uri', url]];
  if (user !== '-') rec.push(['cs-username', user]);
  // “HIER_DIRECT/203.0.113.9”: hierarchy code, then contacted server (address → r-ip, name → s-supplier-name)
  const h = hier.match(/^([A-Za-z_]+)\/(.+)$/);
  if (h) { rec.push(['s-hierarchy', h[1]]); if (h[2] !== '-') rec.push(/^[\d.]+$|:/.test(h[2]) ? ['r-ip', h[2]] : ['s-supplier-name', h[2]]); } else rec.push(['s-hierarchy', hier]);
  if (type && type !== '-') rec.push(['rs(Content-Type)', type]);
  return { rec, time: iso(Number(ts)) };
}
/** W3C header fields → Sigma taxonomy names (cs(User-Agent) → cs-user-agent…); “-” = missing. */
function w3cRec(names: string[], values: { v: string; quoted: boolean }[]): [string, string][] {
  const rec: [string, string][] = [];
  names.forEach((name, k) => {
    const x = values[k];
    if (!x || (x.v === '-' && !x.quoted)) return;
    const n = name.toLowerCase();
    if (n === 'cs(user-agent)') rec.push(['cs-user-agent', x.quoted ? x.v : x.v.replace(/\+/g, ' ')]); // IIS writes spaces as “+”
    else if (n === 'cs(referer)') rec.push(['cs-referer', x.v]);
    else if (n === 'cs(cookie)') rec.push(['cs-cookie', x.v]);
    else rec.push([name, x.v]);
  });
  return rec;
}
const W3C_PROXY = /^(s-action|cs-uri-scheme|cs-categories|sc-filter-result|r-ip|rs-status|s-supplier-name|s-supplier-ip|s-hierarchy|cs-uri|x-.*)$/i;

// ───── Reading ─────
/** UTF-8 text (UTF-16 and BOM converted); null if binary. */
function asText(b: Buffer, notes: string[]): Buffer | null {
  const conv = (s: () => string, what: string) => { try { const t = Buffer.from(s(), 'utf8'); notes.push(`${what} converted to UTF-8`); return t; } catch (e: any) { throw new Error(`${what} log too large to be converted (${e.message}): convert it to UTF-8`); } };
  if (b[0] === 0xff && b[1] === 0xfe) return conv(() => b.toString('utf16le', 2), 'UTF-16LE');
  if (b[0] === 0xfe && b[1] === 0xff) return conv(() => { const c = Buffer.from(b.subarray(2, 2 + ((b.length - 2) & ~1))); c.swap16(); return c.toString('utf16le'); }, 'UTF-16BE');
  if (b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) b = b.subarray(3);
  const n = Math.min(b.length & ~1, 4096);
  let z0 = 0, z1 = 0;
  for (let i = 0; i < n; i += 2) { if (b[i] === 0) z0++; if (b[i + 1] === 0) z1++; }
  if (n >= 64 && z1 > n * 0.45 && z0 < n * 0.05) return conv(() => b.toString('utf16le'), 'UTF-16LE (no BOM)');
  const m = Math.min(b.length, 65536);
  let ctl = 0;
  for (let i = 0; i < m; i++) { const c = b[i]; if (c < 9 || (c > 13 && c < 32 && c !== 27)) ctl++; }
  return ctl > m * 0.01 ? null : b;
}
const kvCount = (s: string) => (s.match(/(?:^|[\s>])[A-Za-z_][\w.-]*=/g) ?? []).length;
function kvFields(s: string): Fields {
  const f = newFields();
  for (const m of s.matchAll(/(?<![\w.-])[0-9.-]*([A-Za-z_][\w.-]*)=("((?:[^"\\]|\\.)*)"|(\S*))/g)) addField(f, m[1], m[3] !== undefined ? m[3].replace(/\\(.)/g, '$1') : m[4]);
  return f;
}

/** Events of a log for Sigma, format recognized by content. */
export function sigmaEvents(input: Buffer): SigmaLog {
  const skipped: Record<string, number> = {}, shapes: Record<string, number> = {}, notes: string[] = [], at = { pos: 0 };
  let b = input;
  if (b.length >= 2 && b[0] === 0x1f && b[1] === 0x8b) {
    try { b = gunzipSync(b, { maxOutputLength: GZ_MAX }); } catch (e: any) { throw new Error(/maxOutputLength|larger than|too large/i.test(String(e.message)) ? `gzip log larger than ${GZ_MAX / 2 ** 30} GiB once decompressed: decompress it and split it` : `unreadable gzip log: ${e.message}`); }
    notes.push(`gzip-compressed log, decompressed (${plural(b.length, 'byte')})`);
  }
  if (b.length >= 8 && b.toString('latin1', 0, 7) === 'ElfFile') {
    const st = evtxStats();
    return {
      log: { kind: 'windows' }, format: 'Windows EVTX log', skipped, shapes, notes, size: b.length, at,
      events: (function* () {
        for (const e of parseEvtx(b, st)) { at.pos = st.pos ?? at.pos; if (e.xml.startsWith('<!--')) continue; yield { fields: evtxFields(e.xml), ref: `record ${e.id}`, ...(e.time ? { time: e.time } : {}) }; }
        at.pos = b.length;
        for (const [label, n] of evtxGaps(st)) bump(skipped, label, n);
        shapes['EVTX records'] = st.records - st.unreadable;
      })(),
    };
  }
  const t = asText(b, notes);
  if (!t) throw new Error('unrecognized log: neither EVTX nor text (JSON, XML, auditd, syslog, web or proxy log, key=value…)');
  b = t;
  const head = b.toString('utf8', 0, Math.min(b.length, 1 << 20)), sample: string[] = [];
  for (const l of head.split(/\r?\n/)) { if (l.trim() && !l.startsWith('#')) sample.push(l); if (sample.length >= 50) break; }
  const ratio = (f: (l: string) => boolean) => (sample.length ? sample.filter(f).length / sample.length : 0);
  const base = { skipped, shapes, notes, size: b.length, at };

  // JSON: “{” or “[” at the start, or evtx_dump output (“Record 1” then an object)
  if (/^\s*[{[]/.test(head) || /^\s*Record \d+\r?\n\s*[{[]/.test(head)) { const r = jsonLog(b, skipped, shapes, notes, at); if (r) return r; }

  if (/<Event[\s>]/.test(head) && /<System>/.test(head)) {
    let linux = 0, total = 0;
    const open = /<Event[\s>]/g;
    for (let m = open.exec(head); m && total < 50; m = open.exec(head)) { const e = head.indexOf('</Event>', m.index); if (e < 0) break; total++; if (/<Channel>\s*Linux-Sysmon\//i.test(head.slice(m.index, e))) linux++; open.lastIndex = e + 8; }
    if (linux && linux >= total / 2) return {
      ...base, log: { kind: 'linux', product: 'linux' }, format: 'Linux log (syslog) with Sysmon for Linux events',
      events: (function* () {
        for (const { s, n } of lines(b, at)) {
          if (!s.trim()) continue;
          const a = s.search(/<Event[\s>]/), z = s.lastIndexOf('</Event>');
          if (a >= 0 && z > a) { const f = evtxFields(s.slice(a, z + 8)); bump(shapes, 'Sysmon for Linux event'); yield { fields: f, ref: `line ${n}`, text: [s], product: 'linux', service: 'syslog', ...(f.get('timecreated') ? { time: f.get('timecreated')![0] } : {}) }; continue; }
          const lp = lineProduct(s), time = leadTime(s);
          bump(shapes, lp.shape);
          yield { fields: newFields(), ref: `line ${n}`, text: [s], ...(lp.product ? { product: lp.product } : {}), ...(lp.service ? { service: lp.service } : {}), ...(time ? { time } : {}) };
        }
      })(),
    };
    return {
      ...base, log: { kind: 'windows' }, format: 'Windows events in XML (Splunk, wevtutil, Get-WinEvent rendering)',
      events: (function* () { let k = 0; for (const { xml, line } of xmlBlocks(b, skipped, at)) { const f = evtxFields(xml); bump(shapes, 'Windows event in XML'); yield { fields: f, ref: `event ${++k} (line ${line})`, ...(f.get('timecreated') ? { time: f.get('timecreated')![0] } : {}) }; } })(),
    };
  }

  if (ratio((l) => AUDITD.test(l)) >= 0.5) return {
    ...base, log: { kind: 'auditd', product: 'linux' }, format: 'auditd log',
    events: (function* () {
      for (const { s, n } of lines(b, at)) {
        if (!s.trim()) continue;
        const f = auditdFields(s);
        if (!f) { bump(skipped, 'lines that are not auditd records'); continue; }
        bump(shapes, 'auditd record');
        const sec = s.match(/msg=audit\((\d+)\.\d+:/)?.[1];
        yield { fields: f, ref: `line ${n}`, ...(sec ? { time: new Date(Number(sec) * 1000).toISOString() } : {}) };
      }
    })(),
  };

  if (/^#separator /m.test(head) && /^#fields\t/m.test(head)) return {
    ...base, log: { kind: 'json', product: 'zeek' }, format: 'Zeek log (TSV)',
    events: (function* () {
      let sep = '\t', set = ',', empty = '(empty)', unset = '-', path = '', names: string[] = [], types: string[] = [];
      const unesc = (s: string) => s.replace(/\\x([0-9a-fA-F]{2})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
      for (const { s, n } of lines(b, at)) {
        if (!s.trim()) continue;
        if (s.startsWith('#')) {
          const k = s.split(/\s/, 1)[0], v = s.slice(k.length + 1);
          if (k === '#separator') sep = unesc(v.trim()); else if (k === '#set_separator') set = v.split(sep)[0]; else if (k === '#empty_field') empty = v.split(sep)[0]; else if (k === '#unset_field') unset = v.split(sep)[0]; else if (k === '#path') path = v.split(sep)[0]; else if (k === '#fields') names = s.split(sep).slice(1); else if (k === '#types') types = s.split(sep).slice(1);
          continue;
        }
        if (!names.length) { bump(skipped, 'Zeek lines before the #fields header'); continue; }
        const vs = s.split(sep);
        if (vs.length !== names.length) { bump(skipped, 'Zeek lines whose number of values differs from #fields'); continue; }
        const f = newFields();
        names.forEach((name, k) => { const v = vs[k]; if (v === unset) return; if (v === empty) { addField(f, name, ''); return; } if (/^(set|vector)\[/.test(types[k] ?? '')) for (const x of v.split(set)) addField(f, name, x); else addField(f, name, v); });
        bump(shapes, `Zeek ${path || '(no #path)'}`);
        const ts = Number(f.get('ts')?.[0]);
        yield { fields: f, ref: `line ${n}`, ...(path ? { service: path } : {}), ...(Number.isFinite(ts) && ts > 0 ? { time: iso(ts) } : {}) };
      }
    })(),
  };

  if (/^#Fields:/m.test(head)) {
    const first = head.match(/^#Fields:(.*)$/m)![1].trim().split(/\s+/), proxy = first.some((x) => W3C_PROXY.test(x));
    return {
      ...base, log: { kind: proxy ? 'proxy' : 'webserver' }, format: proxy ? 'W3C proxy log (ELFF)' : 'W3C web server log (IIS…)',
      events: (function* () {
        let names: string[] = [];
        for (const { s, n } of lines(b, at)) {
          if (!s.trim()) continue;
          if (s.startsWith('#')) { if (s.startsWith('#Fields:')) names = s.slice(8).trim().split(/\s+/); else bump(shapes, 'W3C directives (#Software, #Date…), no event'); continue; }
          if (!names.length) { bump(skipped, 'W3C lines before the #Fields header'); continue; }
          const values = [...s.matchAll(/"([^"]*)"|(\S+)/g)].map((m) => (m[1] !== undefined ? { v: m[1], quoted: true } : { v: m[2], quoted: false }));
          if (values.length !== names.length) { bump(shapes, 'W3C line whose number of values differs from #Fields (text only)'); yield { fields: newFields(), ref: `line ${n}`, text: [s] }; continue; }
          const rec = w3cRec(names, values), get = (k: string) => rec.find(([x]) => x === k)?.[1];
          bump(shapes, proxy ? 'proxy request (W3C)' : 'web request (W3C)');
          const d = get('date'), tm = get('time');
          yield { fields: proxy ? proxyFields(rec) : webFields(rec), ref: `line ${n}`, text: [s], ...(d && tm ? { time: `${d}T${tm}Z` } : {}) };
        }
      })(),
    };
  }

  const web = ratio((l) => APACHE.test(l)), squid = ratio((l) => SQUID.test(l));
  if (web >= 0.5 || squid >= 0.5) {
    const isWeb = web >= squid;
    return {
      ...base, log: { kind: isWeb ? 'webserver' : 'proxy' }, format: isWeb ? 'Apache or Nginx access log' : 'Squid access log',
      events: (function* () {
        for (const { s, n } of lines(b, at)) {
          if (!s.trim()) continue;
          const m = s.match(isWeb ? APACHE : SQUID);
          if (!m) { bump(shapes, 'unrecognized line (text only)'); yield { fields: newFields(), ref: `line ${n}`, text: [s] }; continue; }
          const { rec, time } = isWeb ? apacheRec(m) : squidRec(m);
          bump(shapes, isWeb ? 'web request' : 'proxy request');
          yield { fields: isWeb ? webFields(rec) : proxyFields(rec), ref: `line ${n}`, text: [s], ...(time ? { time } : {}) };
        }
      })(),
    };
  }

  if (ratio((l) => kvCount(l) >= 3) >= 0.5) {
    const forti = sample.some((l) => /\bdevname=/.test(l) && /\blogid=/.test(l));
    return {
      ...base, log: { kind: 'kv', ...(forti ? { product: 'fortigate' } : {}) }, format: forti ? 'FortiGate log (key=value)' : 'key=value log',
      events: (function* () {
        for (const { s, n } of lines(b, at)) {
          if (!s.trim()) continue;
          if (kvCount(s) < 1) { bump(shapes, 'line without key=value (text only)'); yield { fields: newFields(), ref: `line ${n}`, text: [s] }; continue; }
          const f = kvFields(s), d = f.get('date')?.[0], tm = f.get('time')?.[0], type = forti ? f.get('type')?.[0] : undefined;
          bump(shapes, 'key=value line');
          yield { fields: f, ref: `line ${n}`, text: [s], ...(type ? { service: type } : {}), ...(d && tm ? { time: `${d}T${tm}` } : leadTime(s) ? { time: leadTime(s) } : {}) };
        }
      })(),
    };
  }

  return {
    ...base, log: { kind: 'text' }, format: 'text log (one line = one event; keyword rules only, product recognized line by line: syslog, Cisco)',
    events: (function* () {
      for (const { s, n } of lines(b, at)) {
        if (!s.trim()) continue;
        const lp = lineProduct(s), time = leadTime(s);
        bump(shapes, lp.shape);
        yield { fields: newFields(), ref: `line ${n}`, text: [s], ...(lp.product ? { product: lp.product } : {}), ...(lp.service ? { service: lp.service } : {}), ...(time ? { time } : {}) };
      }
    })(),
  };
}
