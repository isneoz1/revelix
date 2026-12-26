// Indicators of compromise taken from the strings of a file: network (URLs, domains, IPs, emails), host
// (registry, paths, named objects, pipes), wallets (validated by their checksum), hashes, CVEs.
// Common false positives are dropped: version numbers, file names, Java packages, namespaces.
import { randomUUID } from 'node:crypto';
import { WALLETS, WALLET_SHAPES, type Found, type Wallet } from './wallets.ts';
import { cutText, plural } from '../util/cut.ts';

/**
 * What v.replace(/^((?:.*[\\/])?[^\\/\s]*\.[A-Za-z0-9]{1,8})\s.*$/, '$1') gives, in linear time: a path cut after a
 * file name (a dot then 1 to 8 letters or digits) that a blank follows, when the text after that blank holds no line
 * end. The slashes of the first line are tried from the last one, then the start of the text, as the expression
 * backtracks.
 */
function pathHead(v: string): string {
  const first = /^.*/.exec(v)![0].length, lastBreak = /(?<!.).*$/.exec(v)!.index - 1;
  const cut = (k: number): number => {
    let j = k + 1;
    while (j < v.length && v[j] !== '/' && v[j] !== '\\' && !/\s/.test(v[j])) j++;
    if (j >= v.length || !/\s/.test(v[j]) || lastBreak > j) return -1;
    let d = j - 1;
    while (d > k && d >= j - 9 && v[d] !== '.') d--;
    return d > k && v[d] === '.' && /^[A-Za-z0-9]{1,8}$/.test(v.slice(d + 1, j)) ? j : -1;
  };
  for (let k = first - 1; k >= -1; k--) {
    if (k >= 0 && v[k] !== '/' && v[k] !== '\\') continue;
    const j = cut(k);
    if (j >= 0) return v.slice(0, j);
  }
  return v;
}

export type IocType = 'url' | 'domain' | 'ipv4' | 'ipv6' | 'email' | 'registry' | 'path' | 'named_object' | 'named_pipe' | 'user_agent' | Wallet | 'hash' | 'cve';
/** Every type, in the order in which they are shown. */
export const IOC_TYPES: IocType[] = ['url', 'domain', 'ipv4', 'ipv6', 'email', 'registry', 'path', 'named_object', 'named_pipe', 'user_agent', ...WALLETS, 'hash', 'cve'];
const isWallet = (k: string): k is Wallet => (WALLETS as readonly string[]).includes(k);
export interface Ioc { type: IocType; value: string; where: string; context: string; count: number; benign?: boolean; note?: string }

// Common top-level domains (generic and new); two-letter country codes are accepted separately.
const GTLD = new Set(('com net org info biz edu gov mil int arpa name pro aero coop museum mobi asia tel travel jobs cat post xxx ' +
  'app dev page xyz top site online club shop store tech space website live life world today email link click help win bid loan work men date party review trade science ' +
  'racing download stream cricket accountant faculty webcam cloud host press fun icu buzz monster cyou rest bond sbs cfd quest beauty hair skin lol pics best uno ink kim wiki one zone ' +
  'ltd group company services solutions systems network digital media news blog agency social design studio art global center support tools software codes computer expert guru ninja ' +
  'rocks tips cam vip red blue pink green black gold plus run fit cool city land land money cash bank finance capital fund credit market trading exchange crypto bet casino poker game games ' +
  'chat community dating love sex porn adult tube video photo photos pictures gallery music radio show events ticket tickets travel tours hotel cafe bar pub pizza food rent house homes ' +
  'mail inc llc corp foundation ngo ong org gmbh onion bit i2p local localhost lan internal corp home ovh moe nyc paris london berlin tokyo amsterdam').split(' '));
// Country codes that are also frequent file extensions: refused when the “domain” has only two labels.
const FILEISH = new Set(['py', 'md', 'so', 'rs', 'cc', 'sh', 'pl', 'ps', 'mk', 'la', 'mo', 'ml', 'tf', 'id', 'rc', 'sc', 'ts', 'cs', 'cr', 'hs', 'ex', 'gz', 'bz', 'xz', 'js', 'go', 'rb', 'kt', 'ui', 'db', 'ch', 'am', 'in', 'it', 'is', 'do', 'me', 'pm', 'vi', 'ko', 'ar', 'mp', 'ai', 'pk', 'nl', 'st', 'lu', 'im', 'ms', 'sx', 'tk', 'tm', 'tv', 'ws', 'zip', 'mov', 'app']);
const REVERSED = /^(?:com|org|net|edu|gov|io|android|androidx|java|javax|kotlin|kotlinx|dalvik|sun|jdk|scala|groovy|okhttp3|retrofit2|dagger|butterknife|me|de|fr|uk|ru|cn|jp|br|it|nl|in)\./i;
const BENIGN = /(?:^|\.)(?:microsoft|windows|windowsupdate|msftncsi|msftconnecttest|msn|live|office|office365|bing|azure|azureedge|xboxlive|skype|w3|xmlsoap|apple|icloud|digicert|verisign|globalsign|sectigo|comodo|comodoca|symantec|symcb|symcd|thawte|entrust|usertrust|letsencrypt|lencr|identrust|godaddy|starfieldtech|amazontrust|openssl|gnu|python|mozilla|unicode|ietf|iana|purl|openxmlformats|adobe|oracle|java|example|schemas|ocsp|crl)\.(?:com|org|net|io|edu)$/i;

/** Country-code domains delegated in the root (IANA): an arbitrary two-letter code is not one (.xt, .uh…). */
const CCTLD = new Set(('ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo bq br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz ' +
  'de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ' +
  'ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py ' +
  'qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw').split(' '));
function validDomain(d: string, standalone: boolean): boolean {
  if (d.length > 253 || d.length < 4) return false;
  const labels = d.split('.');
  if (labels.length < 2 || labels.some((l) => !l || l.length > 63 || /^-|-$/.test(l))) return false;
  const tld = labels[labels.length - 1].toLowerCase();
  if (/^xn--[a-z0-9-]{2,}$/.test(tld)) return true;
  if (!/^[a-z]{2,24}$/i.test(tld)) return false;
  if (!GTLD.has(tld) && !(tld.length === 2 && CCTLD.has(tld))) return false;
  if (standalone) {
    if (/[a-z][A-Z]/.test(d) || /^[A-Z][a-z]+\.[A-Z]/.test(d)) return false;               // Name.Space.Parts, identifiers
    if (labels.some((l) => /[A-Z]/.test(l) && /[a-z]/.test(l))) return false;               // object.Method (o.Run, wsh.Exec)
    if (labels.length === 2 && labels[0].length < 3) return false;                       // x.dll, o.run
    if (labels.length === 2 && FILEISH.has(tld)) return false;                          // setup.py, readme.md, file.zip
    if (labels.length >= 3 && REVERSED.test(d)) return false;                           // com.google.gson, org.apache.io
    if (!/[a-z]/i.test(labels[labels.length - 2])) return false;
    if (labels.every((l) => /^\d+$/.test(l))) return false;
  }
  return true;
}
function ipv4Ok(ip: string, priv: boolean): { ok: boolean; reserved: boolean } {
  const o = ip.split('.').map(Number);
  if (o.length !== 4 || o.some((x) => !(x >= 0 && x <= 255))) return { ok: false, reserved: false };
  if (o[2] === 0 && o[3] === 0) return { ok: false, reserved: false };                     // 2.0.0.0: version number
  const reserved = o[0] === 0 || o[0] === 10 || o[0] === 127 || (o[0] === 169 && o[1] === 254) || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168) || (o[0] === 100 && o[1] >= 64 && o[1] <= 127) || o[0] >= 224 || (o[0] === 192 && o[1] === 0 && o[2] === 2) || (o[0] === 198 && o[1] === 51 && o[2] === 100) || (o[0] === 203 && o[1] === 0 && o[2] === 113);
  return { ok: priv || !reserved, reserved };
}

interface Rule { type: IocType; re: RegExp; check?: (m: string, s: string, i: number) => boolean | string; /** Which wallet it is, for a shape several currencies share. */ find?: (m: string, around: () => string) => Found | null }
const RULES: Rule[] = [
  { type: 'url', re: /\b(?:https?|ftps?|wss?|sftp|smb|ldaps?|rtsp|irc|mqtt|tcp|udp|gopher):\/\/[^\s"'<>\\^`{|}\x00-\x1f\x7f]{3,2000}/gi, check: (m) => !/%(?![0-9a-f]{2})/i.test(m) },
  { type: 'email', re: /\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b/g, check: (m) => validDomain(m.slice(m.indexOf('@') + 1), false) },
  { type: 'ipv4', re: /(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?::\d{1,5})?(?![\w.]*\d)/g, check: (m, s, i) => !/(?:v|ver|version|build)\s*[:=]?\s*$/i.test(s.slice(Math.max(0, i - 12), i)) },
  { type: 'ipv6', re: /(?<![\w:.])(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}(?![\w:])|(?<![\w:.])(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4}(?![\w:])/gi, check: (m) => m.split(':').filter(Boolean).length >= 3 && /[a-f]/i.test(m) || m.split(':').filter(Boolean).length >= 5 },
  { type: 'domain', re: /(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,30})(?![\w-]|\.[a-z0-9])/gi, check: (m, s, i) => validDomain(m, true) && s[i + m.length] !== '(' },
  { type: 'registry', re: /\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU)\\[^\s"'<>|\x00-\x1f]{2,400}|\b(?:SOFTWARE|SYSTEM)\\(?:Microsoft|CurrentControlSet|Classes|Policies|Wow6432Node|ControlSet00\d)\\[^\s"'<>|\x00-\x1f]{2,400}/gi },
  { type: 'path', re: /(?<![\w\\])[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n\x00-\x1f]+\\)*[^\\/:*?"<>|\r\n\x00-\x1f]*|%(?:APPDATA|LOCALAPPDATA|TEMP|TMP|USERPROFILE|PROGRAMDATA|ProgramFiles(?:\(x86\))?|SystemRoot|WINDIR|PUBLIC|ALLUSERSPROFILE|COMMONPROGRAMFILES|SystemDrive|HOMEPATH)%(?:\\[^\\/:*?"<>|\r\n\x00-\x1f]+)+|(?<![\w/])\/(?:etc|tmp|var|usr|bin|sbin|home|root|opt|dev\/shm|proc|Library|Users|private|System|Applications|data\/local)\/[^\s"'<>|:;,\x00-\x1f]{1,400}/g, check: (m) => m.length >= 6 },
  { type: 'named_object', re: /\b(?:Global|Local|Session\\\d+)\\[\w.{}\-$ ]{3,120}|\\BaseNamedObjects\\[\w.{}\-$]{3,120}/g },
  { type: 'named_pipe', re: /\\\\[.?]\\pipe\\[\w.{}\-$]{2,120}/gi },
  { type: 'user_agent', re: /Mozilla\/\d\.\d \([^)\r\n]{5,200}\)[^"\r\n\x00]{0,200}|\b(?:curl|Wget|python-requests|python-urllib|Go-http-client|okhttp|libwww-perl|WinHTTP|Java)\/\d[\w.]*/g },
  ...WALLET_SHAPES.map((w): Rule => ({ type: 'bitcoin', ...w })),
  { type: 'hash', re: /(?<![\w])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32}|[A-F0-9]{64}|[A-F0-9]{40}|[A-F0-9]{32})(?![\w])/g, check: (m) => /\d/.test(m) && /[a-f]/i.test(m) && new Set(m.toLowerCase()).size >= 10 },
  { type: 'cve', re: /\bCVE-(?:19|20)\d{2}-\d{4,7}\b/gi },
];
const clean = (t: IocType, v: string) => {
  if (t === 'url') return v.replace(/(?<![.,;:!?)\]}>'"])[.,;:!?)\]}>'"]+$/, '');
  if (t === 'path') v = pathHead(v);   // “updater.exe and what follows”
  // Object names (mutexes, events) can contain spaces, never at the end of the name
  return t === 'path' || t === 'registry' ? v.replace(/(?<![.,;)\]])[.,;)\]]+$/, '').trimEnd() : t === 'named_object' || t === 'named_pipe' ? v.trimEnd() : v;
};

/**
 * Text to search; `base` and `fmt` give the exact location of each finding, `until` ignores what starts
 * beyond (overlapping windows).
 */
/**
 * revealed: text read again after unmasking (deobfuscated script and its layers); its values already seen are not
 *  counted again, only the new ones are added.
 */
export interface Source { text: string; where: string; base?: number; fmt?: (n: number) => string; scale?: number; until?: number; revealed?: boolean }
/** Line (or 160-character window) around a finding. */
function around(t: string, i: number, n: number): string {
  let a = t.lastIndexOf('\n', i - 1) + 1, b = t.indexOf('\n', i + n);
  if (b < 0) b = t.length;
  if (b - a > 160) { a = Math.max(a, i - 60); b = Math.min(b, Math.max(i + n + 60, a + 160)); }
  return (a > 0 && t[a - 1] !== '\n' ? '…' : '') + t.slice(a, b).replace(/[\r\n\t]+/g, ' ').trim() + (b < t.length && t[b] !== '\n' ? '…' : '');
}
/** Legitimate services often abused: a DNS rule on them would fire constantly. */
export const SHARED = /(?:^|\.)(?:discord(?:app)?\.com|telegram\.org|t\.me|pastebin\.com|paste\.ee|github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|dropbox(?:usercontent)?\.com|google\.com|googleapis\.com|googleusercontent\.com|live\.com|1drv\.ms|sharepoint\.com|mega\.nz|transfer\.sh|ngrok(?:-free)?\.(?:io|app)|cloudfront\.net|amazonaws\.com|azurewebsites\.net|blob\.core\.windows\.net|herokuapp\.com|firebaseio\.com|firebasestorage\.app|workers\.dev|pages\.dev|vercel\.app|netlify\.app|ipify\.org|ipinfo\.io|ip-api\.com|icanhazip\.com|ifconfig\.me|duckdns\.org|no-ip\.(?:com|org)|ddns\.net|hopto\.org)$/i;
/** Indicators found in strings; `priv` keeps the private or reserved addresses. */
export function extractIocs(src: Iterable<Source>, o: { priv?: boolean; benign?: boolean } = {}): { iocs: Ioc[]; hidden: { benign: number; reserved: number } } {
  const map = new Map<string, Ioc>(), hidden = { benign: 0, reserved: 0 };
  let reread = false;
  const add = (type: IocType, value: string, where: string, context: string, extra: Partial<Ioc> = {}) => {
    const k = `${type}:${type === 'domain' || type === 'email' || type === 'hash' || type === 'ethereum' ? value.toLowerCase() : value}`, have = map.get(k);
    if (have) { if (!reread) have.count++; return; }
    map.set(k, { type, value, where, context: context.length > 160 ? context.slice(0, 157) + '…' : context, count: 1, ...extra });
  };
  for (const s of src) {
    const t = s.text;
    reread = !!s.revealed;
    if (t.length < 6) continue;
    const taken: [number, number][] = [], at = (i: number) => (s.fmt && s.base !== undefined ? s.fmt(s.base + Math.round(i * (s.scale ?? 1))) : s.where);
    for (const r of RULES) {
      r.re.lastIndex = 0;
      for (let m = r.re.exec(t); m; m = r.re.exec(t)) {
        const i = m.index, v = clean(r.type, m[0]);
        if (v.length < 4 || (s.until !== undefined && i >= s.until)) continue;
        const where = at(i), ctx = around(t, i, m[0].length);
        // A domain or an IP already included in a URL or an email is not counted twice.
        if ((r.type === 'domain' || r.type === 'ipv4' || r.type === 'hash' || r.type === 'ipv6') && taken.some(([a, b]) => i >= a && i < b)) continue;
        if (r.check && !r.check(v, t, i)) continue;
        const wallet = r.find?.(v, () => t.slice(Math.max(0, i - 200), i + m[0].length + 200)); if (r.find && !wallet) continue;
        let benign = false, note = wallet?.note;
        if (r.type === 'ipv4') { const q = ipv4Ok(v.replace(/:\d+$/, ''), !!o.priv); if (!q.ok) { if (q.reserved) hidden.reserved++; continue; } if (q.reserved) note = 'private or reserved address'; }
        if (r.type === 'url' || r.type === 'domain' || r.type === 'email') {
          const host = r.type === 'url' ? (/^[a-z]+:\/\/(?:[^@/]*@)?([^/:?#]+)/i.exec(v)?.[1] ?? '') : r.type === 'email' ? v.slice(v.indexOf('@') + 1) : v;
          benign = BENIGN.test(host);
          if (r.type === 'url') {
            // From the real host and path, not a substring of the address (https://trap.example/?api.telegram.org/bot…)
            const h = host.toLowerCase(), path = /^[a-z]+:\/\/[^/?#]*(\/[^?#]*)?/i.exec(v)?.[1] ?? '';
            if (/(?:^|\.)discord(?:app)?\.com$/.test(h) && /^\/api\/webhooks\//i.test(path)) note = 'Discord webhook';
            else if (h === 'api.telegram.org' && /^\/bot/i.test(path)) note = 'Telegram bot';
            else if (/(?:^|\.)(?:pastebin\.com|paste\.ee|hastebin\.[a-z]{2,}(?:\.[a-z]{2,})?|ghostbin\.[a-z]{2,}|rentry\.(?:co|org))$/.test(h)) note = 'paste site';
            else if (/\.onion$/.test(h)) note = 'Tor service';
            if (host && !benign) { if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) { if (ipv4Ok(host, !!o.priv).ok) add('ipv4', host, where, ctx, { note: 'host of a URL' }); } else if (validDomain(host, false)) add('domain', host, where, ctx, { note: SHARED.test(host) ? 'host of a URL (legitimate service often abused)' : 'host of a URL' }); }
          }
          if (benign && !o.benign) { hidden.benign++; taken.push([i, i + m[0].length]); continue; }
        }
        if (r.type === 'url' || r.type === 'email') taken.push([i, i + m[0].length]);
        if (r.type === 'path' && /\.pdb$/i.test(v)) note = 'PDB path (build machine)';
        add(wallet?.type ?? r.type, v, where, ctx, { ...(benign ? { benign } : {}), ...(note ? { note } : {}) });
      }
    }
  }
  // Piece of a longer domain (“ple.xyz” in “'il.exam'+'ple.xyz'”): concatenation fragment, dropped.
  const doms = [...map.values()].filter((q) => q.type === 'domain').map((q) => q.value.toLowerCase());
  for (const [k, q] of map) {
    if (q.type !== 'domain') continue;
    const v = q.value.toLowerCase();
    if (doms.some((d) => d.length > v.length && d.endsWith(v) && d[d.length - v.length - 1] !== '.')) map.delete(k);
  }
  return { iocs: [...map.values()], hidden };
}

// ───── presentation and exports ─────
export function defang(t: IocType, v: string): string {
  if (t === 'url') return v.replace(/^http/i, 'hxxp').replace(/^ftp/i, 'fxp').replace(/^([a-z]+:\/\/[^/]*)/i, (h) => h.replace(/\./g, '[.]'));
  if (t === 'domain' || t === 'ipv4') return v.replace(/\./g, '[.]');
  if (t === 'email') return v.replace('@', '[@]').replace(/\.(?=[^.]*$)/, '[.]');
  return v;
}
const csvCell = (s: string) => (/[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
export function toCsv(list: Ioc[], fang: boolean): string {
  return ['type,value,occurrences,location,note,context', ...list.map((q) => [q.type, fang ? defang(q.type, q.value) : q.value, String(q.count), q.where, q.note ?? '', q.context].map(csvCell).join(','))].join('\r\n') + '\r\n';
}
const stixStr = (s: string) => `'${s.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
function stixPattern(q: Ioc): string | null {
  switch (q.type) {
    case 'url': return `[url:value = ${stixStr(q.value)}]`;
    case 'domain': return `[domain-name:value = ${stixStr(q.value)}]`;
    case 'ipv4': return `[ipv4-addr:value = ${stixStr(q.value.replace(/:\d+$/, ''))}]`;
    case 'ipv6': return `[ipv6-addr:value = ${stixStr(q.value)}]`;
    case 'email': return `[email-addr:value = ${stixStr(q.value)}]`;
    case 'registry': return `[windows-registry-key:key = ${stixStr(q.value)}]`;
    case 'named_object': return `[mutex:name = ${stixStr(q.value)}]`;
    case 'path': { const n = q.value.split(/[\\/]/).pop(); return n && /\.\w{1,8}$/.test(n) ? `[file:name = ${stixStr(n)}]` : null; }
    case 'user_agent': return `[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = ${stixStr(q.value)}]`;
    case 'hash': return `[file:hashes.'${q.value.length === 32 ? 'MD5' : q.value.length === 40 ? 'SHA-1' : 'SHA-256'}' = ${stixStr(q.value.toLowerCase())}]`;
    default: return null;
  }
}
/** What an export cannot express, told with it: STIX has no pattern for a wallet or a CVE, Suricata only watches the network. */
export function leftOut(format: string, list: Ioc[]): string | null {
  const lost = list.filter((q) => (format === 'stix' ? !stixPattern(q) : format === 'misp' ? !mispAttr(q) : format === 'suricata' ? !/^(?:url|domain|ipv[46])$/.test(q.type) : false)); if (!lost.length) return null;
  const by = new Map<string, number>(); for (const q of lost) by.set(q.type, (by.get(q.type) ?? 0) + 1);
  return `${plural(lost.length, 'value')} without an equivalent in this format, left out: ${[...by].map(([k, n]) => `${n} ${k}`).join(', ')} (format=csv or json keeps everything)`;
}
/** STIX 2.1 bundle: one indicator per value expressible as a STIX pattern. */
export function toStix(list: Ioc[], source: { name: string; sha256: string }): string {
  const now = new Date().toISOString(), objects: any[] = [];
  for (const q of list) {
    const pattern = stixPattern(q);
    if (!pattern) continue;
    objects.push({ type: 'indicator', spec_version: '2.1', id: `indicator--${randomUUID()}`, created: now, modified: now, name: `${q.type}: ${cutText(q.value, 200)}`, description: `Extracted by Opsis from ${source.name}${source.sha256 && source.sha256 !== '-' ? ` (sha256 ${source.sha256})` : ''} at ${q.where}${q.note ? ` (${q.note})` : ''}. Static extraction: review before blocking.`, indicator_types: ['unknown'], pattern, pattern_type: 'stix', valid_from: now });
  }
  return JSON.stringify({ type: 'bundle', id: `bundle--${randomUUID()}`, objects }, null, 2) + '\n';
}
/** MISP type and category of each indicator; to_ids only for what can be used to detect without noise. */
function mispAttr(q: Ioc): { type: string; category: string; value: string; to_ids: boolean } | null {
  const ids = !q.benign;
  switch (q.type) {
    case 'url': return { type: 'url', category: 'Network activity', value: q.value, to_ids: ids };
    case 'domain': return { type: 'domain', category: 'Network activity', value: q.value, to_ids: ids && !SHARED.test(q.value) };
    case 'ipv4': { const m = /^(.*):(\d+)$/.exec(q.value); return m ? { type: 'ip-dst|port', category: 'Network activity', value: `${m[1]}|${m[2]}`, to_ids: ids } : { type: 'ip-dst', category: 'Network activity', value: q.value, to_ids: ids }; }
    case 'ipv6': return { type: 'ip-dst', category: 'Network activity', value: q.value, to_ids: ids };
    case 'email': return { type: 'email', category: 'Network activity', value: q.value, to_ids: false };
    case 'registry': return { type: 'regkey', category: 'Artifacts dropped', value: q.value, to_ids: false };
    case 'path': return { type: 'filename', category: 'Artifacts dropped', value: q.value, to_ids: false };
    case 'named_object': return { type: 'mutex', category: 'Artifacts dropped', value: q.value, to_ids: ids };
    case 'named_pipe': return { type: 'named pipe', category: 'Artifacts dropped', value: q.value, to_ids: ids };
    case 'user_agent': return { type: 'user-agent', category: 'Network activity', value: q.value, to_ids: false };
    case 'bitcoin': return { type: 'btc', category: 'Financial fraud', value: q.value, to_ids: ids };
    case 'monero': return { type: 'xmr', category: 'Financial fraud', value: q.value, to_ids: ids };
    case 'dash': return { type: 'dash', category: 'Financial fraud', value: q.value, to_ids: ids };
    case 'hash': return { type: q.value.length === 32 ? 'md5' : q.value.length === 40 ? 'sha1' : q.value.length === 64 ? 'sha256' : 'sha512', category: 'Payload delivery', value: q.value.toLowerCase(), to_ids: ids };
    case 'cve': return { type: 'vulnerability', category: 'External analysis', value: q.value.toUpperCase(), to_ids: false };
    // MISP has no type of its own for the other currencies: a text, whose comment names the currency
    default: return isWallet(q.type) ? { type: 'text', category: 'Financial fraud', value: q.value, to_ids: false } : null;
  }
}
/**
 * MISP event (“Add event” import JSON and MISP feed format): not published, distribution limited to
 *  the organization, the analyzed file first (name and hashes), then one attribute per indicator, with its
 *  location as a comment. To be reviewed before publication.
 */
export function toMisp(list: Ioc[], source: { name: string; md5?: string; sha1?: string; sha256?: string; imphash?: string }): string {
  const now = new Date(), ts = String(Math.floor(now.getTime() / 1000)), attrs: any[] = [], seen = new Set<string>();
  const add = (a: { type: string; category: string; value: string; to_ids: boolean }, comment: string) => { const k = `${a.type}|${a.value}`; if (seen.has(k)) return; seen.add(k); attrs.push({ uuid: randomUUID(), type: a.type, category: a.category, value: a.value, to_ids: a.to_ids, comment, timestamp: ts, distribution: '5', disable_correlation: false }); };
  for (const [t, h] of [['md5', source.md5], ['sha1', source.sha1], ['sha256', source.sha256]] as const) if (h) add({ type: `filename|${t}`, category: 'Payload delivery', value: `${source.name}|${h.toLowerCase()}`, to_ids: true }, 'Analyzed file');
  if (source.imphash) add({ type: 'imphash', category: 'Payload delivery', value: source.imphash, to_ids: false }, 'Import hash of the analyzed file');
  for (const q of list) { const a = mispAttr(q); if (a) add(a, `${a.type === 'text' ? `Wallet address (${q.type}). ` : ''}Extracted by Opsis at ${q.where}${q.note ? ` (${q.note})` : ''}${q.count > 1 ? `, ${plural(q.count, 'occurrence')}` : ''}${q.benign ? ', known benign infrastructure' : ''}. Static extraction: review before blocking.`); }
  return JSON.stringify({ Event: { uuid: randomUUID(), info: `Opsis: indicators extracted from ${source.name}`, date: now.toISOString().slice(0, 10), timestamp: ts, published: false, analysis: '0', threat_level_id: '4', distribution: '0', Attribute: attrs } }, null, 2) + '\n';
}
const surStr = (s: string) => s.replace(/[;"\\|\x00-\x1f\x7f-\uffff]/g, (ch) => `|${[...Buffer.from(ch, 'utf8')].map((b) => b.toString(16).padStart(2, '0')).join(' ')}|`);
const msg = (s: string) => s.replace(/[^\x20-\x7e]|[;"\\]/g, '_').slice(0, 120);
/** Suricata rules (7.x): DNS queries, HTTP hosts and paths, IP addresses. To be reviewed before deployment. */
export function toSuricata(list: Ioc[], sid = 9_100_001): string {
  const out: string[] = ['# Rules generated by Opsis from static indicators. Review before deployment.'];
  for (const q of list) {
    if (q.benign) continue;
    if (q.type === 'domain' && !SHARED.test(q.value)) out.push(`alert dns $HOME_NET any -> any any (msg:"Opsis IOC domain ${msg(q.value)}"; dns.query; content:"${surStr(q.value.toLowerCase())}"; nocase; endswith; classtype:trojan-activity; sid:${sid++}; rev:1;)`);
    else if (q.type === 'ipv4') { const ip = q.value.replace(/:\d+$/, ''), port = /:(\d+)$/.exec(q.value)?.[1] ?? 'any'; out.push(`alert ip $HOME_NET any -> ${ip} ${port === 'any' ? 'any' : port} (msg:"Opsis IOC ip ${msg(q.value)}"; classtype:trojan-activity; sid:${sid++}; rev:1;)`); }
    else if (q.type === 'url' && /^https?:\/\//i.test(q.value)) {
      const m = /^https?:\/\/(?:[^@/]*@)?([^/:?#]+)(?::\d+)?([^#]*)/i.exec(q.value);
      if (!m) continue;
      const path = m[2] || '/';
      out.push(`alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Opsis IOC url ${msg(m[1] + path)}"; flow:established,to_server; http.host; content:"${surStr(m[1].toLowerCase())}"; nocase; endswith;${path !== '/' ? ` http.uri; content:"${surStr(path)}"; startswith;` : ''} classtype:trojan-activity; sid:${sid++}; rev:1;)`);
    }
  }
  return out.join('\n') + '\n';
}
