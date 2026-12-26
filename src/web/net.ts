// HTTP client of the website tool: one request at a time, nothing hidden (redirects, raw headers, certificate, sizes,
// timings). No cookie is kept, no credential is sent, and it never pretends to be a person's browser.
import { Agent as HttpAgent, request as httpRequest, type IncomingMessage } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { lookup } from 'node:dns';
import { promises as dns } from 'node:dns';
import { BlockList, isIP } from 'node:net';
import { connect as tlsConnect, type TLSSocket } from 'node:tls';
import { decodeBody } from './saved.ts';

/** Sent when the caller gives none: says what it is, without naming anyone. */
export const AGENT = 'Mozilla/5.0 (compatible; site-analysis; static, no script execution)';
export interface Tls { protocol: string; cipher: string; valid: boolean; problem?: string; subject: string; issuer: string; from: string; to: string; names: string[]; chain: string[]; sha256: string; key: string }
export interface Reply { url: string; status: number; reason: string; http: string; headers: [string, string][]; body: Buffer; wire: number; cut: boolean; ip?: string; ms: number; first: number; tls?: Tls; note?: string }
export interface NetOpts { agent?: string; timeout?: number; max?: number; signal?: AbortSignal; publicOnly?: boolean; accept?: string; lang?: string; method?: 'GET' | 'HEAD'; /** bytes received so far, and the size announced */ onData?: (n: number, total: number) => void }

const LOCAL = new BlockList();
for (const [n, p] of [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['127.0.0.0', 8], ['169.254.0.0', 16], ['100.64.0.0', 10], ['0.0.0.0', 8], ['192.0.0.0', 24], ['198.18.0.0', 15], ['224.0.0.0', 3]] as const) LOCAL.addSubnet(n, p, 'ipv4');
for (const [n, p] of [['::1', 128], ['::', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8]] as const) LOCAL.addSubnet(n, p, 'ipv6');
/** Address of this computer or of its network: a public site has no reason to lead there. */
export function isLocal(ip: string): boolean { const v4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip)?.[1] ?? ip, f = isIP(v4); return f === 4 ? LOCAL.check(v4, 'ipv4') : f === 6 ? LOCAL.check(v4, 'ipv6') : false; }
export class LocalAddress extends Error {}

const opts = { keepAlive: true, maxSockets: 6, timeout: 30_000, proxyEnv: process.env } as any;
// The certificate is checked first. A site whose certificate is refused is read all the same — what is wrong with it is part
// of the answer —, on a second connection that is not authenticated: `tls.valid` and `tls.problem` say so.
const secure = (verify: boolean) => new HttpsAgent({ ...opts, rejectUnauthorized: verify });
const agents = { http: new HttpAgent(opts), checked: secure(true), unchecked: secure(false) };
const REFUSED = /^(?!ERR_SSL_).*(?:CERT|ISSUER|SIGNATURE|SELF_SIGNED|INVALID_CA|INVALID_PURPOSE|PATH_LENGTH|HOSTNAME_MISMATCH)/, refused = new Set<string>();
const place = (host: string, port: string | number): string => `${host.replace(/^\[|\]$/g, '').toLowerCase()} ${port || 443}`;
/** Closes the connections kept open. */
export const hangUp = (): void => { agents.http.destroy(); agents.checked.destroy(); agents.unchecked.destroy(); refused.clear(); };

const day = (s: string): string => { const d = new Date(s); return Number.isNaN(d.getTime()) ? s : d.toISOString().slice(0, 19) + 'Z'; };
function tlsFacts(s: TLSSocket): Tls | undefined {
  const c = s.getPeerCertificate?.(true); if (!c?.raw) return undefined;
  const nm = (o: any) => [o?.CN, o?.O].flat().filter(Boolean).join(', '), chain: string[] = []; let k: any = c.issuerCertificate;
  for (let i = 0; k?.raw && i < 6 && k !== k.issuerCertificate; i++) { chain.push(nm(k.subject)); k = k.issuerCertificate; }
  return { protocol: s.getProtocol() ?? '', cipher: s.getCipher()?.name ?? '', valid: s.authorized, problem: s.authorized ? undefined : String((s as any).authorizationError ?? 'not verified'), subject: nm(c.subject), issuer: nm(c.issuer), from: day(c.valid_from), to: day(c.valid_to), names: (c.subjectaltname ?? '').split(', ').map((x) => x.replace(/^DNS:/, '')).filter(Boolean), chain, sha256: c.fingerprint256?.replace(/:/g, '').toLowerCase() ?? '', key: c.asn1Curve ? `EC ${c.nistCurve ?? c.asn1Curve}` : c.bits ? `RSA ${c.bits}` : '' };
}
/** One request. Redirects are given back, never followed here. */
export function get(url: string, o: NetOpts = {}): Promise<Reply> {
  const u = new URL(url), https = u.protocol === 'https:', max = o.max ?? 32 << 20, t0 = performance.now();
  if (!https && u.protocol !== 'http:') return Promise.reject(new Error(`“${u.protocol}” is not a web address`));
  const bare = u.hostname.replace(/^\[|\]$/g, ''), at = place(bare, u.port), checked = https && !refused.has(at);
  if (o.publicOnly && (isLocal(bare) || /(^|\.)(localhost|local|internal|lan|home\.arpa)$/i.test(bare))) return Promise.reject(new LocalAddress(`${u.host}: address of the local network, not followed from a public site`));
  return new Promise((res, rej) => {
    const check = (host: string, lo: any, cb: any): void => lookup(host, lo, (e, a: any, f) => {
      if (e) return cb(e, a, f);
      const l = Array.isArray(a) ? a.map((x: any) => x.address) : [a];
      if (o.publicOnly && l.some(isLocal)) return cb(new LocalAddress(`${host} resolves to an address of the local network: not followed from a public site`), a, f);
      cb(null, a, f);
    });
    const r = (https ? httpsRequest : httpRequest)({
      protocol: u.protocol, hostname: bare, port: u.port || undefined, path: u.pathname + u.search, method: o.method ?? 'GET', agent: !https ? agents.http : checked ? agents.checked : agents.unchecked, lookup: check as any, signal: o.signal, servername: https && !isIP(bare) ? bare : undefined,
      headers: { host: u.host, 'user-agent': o.agent || AGENT, accept: o.accept ?? 'text/html,application/xhtml+xml,application/json,text/javascript,*/*;q=0.8', 'accept-language': o.lang || 'en,*;q=0.5', 'accept-encoding': 'gzip, br, zstd, deflate' },
    } as any, (m: IncomingMessage) => {
      const first = performance.now() - t0, parts: Buffer[] = [], headers: [string, string][] = []; let n = 0, cut = false, done = false;
      for (let i = 0; i + 1 < m.rawHeaders.length; i += 2) headers.push([m.rawHeaders[i].toLowerCase(), m.rawHeaders[i + 1]]);
      const ip = m.socket.remoteAddress, tls = https ? tlsFacts(m.socket as TLSSocket) : undefined;
      const end = (): void => {
        if (done) return; done = true; stop();
        const raw = Buffer.concat(parts), d = raw.length ? decodeBody(raw, String(m.headers['content-encoding'] ?? ''), max * 4) : { body: raw };
        res({ url, status: m.statusCode ?? 0, reason: m.statusMessage ?? '', http: m.httpVersion, headers, body: d.body, wire: n, cut, ip, ms: Math.round(performance.now() - t0), first: Math.round(first), tls, note: (d as any).note });
      };
      const size = Number(m.headers['content-length']) || 0;
      m.on('data', (b: Buffer) => { n += b.length; wait(); o.onData?.(n, size); if (n > max) { cut = true; m.destroy(); end(); return; } parts.push(b); });
      m.on('end', end); m.on('close', end); m.on('error', (e) => { if (!done) { done = true; stop(); rej(e); } });
    });
    // Silence is what is timed, so that a large file on a slow line is not cut; a trickle is, after thirty times that
    const ms = o.timeout ?? 20_000, quiet = (): void => { r.destroy(new Error(`no answer within ${Math.round(ms / 1000)} s`)); }, all = setTimeout(() => r.destroy(new Error(`not finished after ${Math.round(ms * 30 / 1000)} s`)), ms * 30); let clock = setTimeout(quiet, ms);
    const wait = (): void => { clearTimeout(clock); clock = setTimeout(quiet, ms); }, stop = (): void => { clearTimeout(clock); clearTimeout(all); };
    r.on('error', (e: any) => {
      stop(); const x = e instanceof AggregateError ? e.errors[0] : e;
      if (checked && REFUSED.test(String(x?.code ?? ''))) { refused.add(at); get(url, o).then(res, rej); } else rej(x);
    });
    r.end();
  });
}
/** Redirects followed one by one; every hop is kept. */
export async function follow(url: string, o: NetOpts = {}): Promise<{ hops: Reply[]; last: Reply }> {
  const hops: Reply[] = [], seen = new Set<string>(); let at = url, openTo = o.publicOnly ?? false;
  for (;;) {
    const r = await get(at, { ...o, publicOnly: openTo }); hops.push(r); seen.add(at);
    const loc = r.status >= 300 && r.status < 400 ? r.headers.find(([k]) => k === 'location')?.[1] : undefined;
    if (!loc) return { hops, last: r };
    if (r.ip && !isLocal(r.ip)) openTo = true; // from a public site, never back to the local network
    const next = new URL(Buffer.from(loc, 'latin1').toString('utf8'), at).href;
    if (seen.has(next)) { r.note = `redirects to an address already visited: ${next}`; return { hops, last: r }; }
    if (hops.length >= 12) { r.note = 'more than 12 redirects: stopped'; return { hops, last: r }; }
    at = next;
  }
}
/** Name of a downloaded file: the one the server gives, else the end of its address. */
export function fileName(r: Reply): string {
  const d = r.headers.find(([k]) => k === 'content-disposition')?.[1] ?? '', star = /filename\*\s*=\s*[\w-]*'[^']*'([^;]+)/i.exec(d)?.[1], plain = /filename\s*=\s*(?:"([^"]*)"|([^;]+))/i.exec(d);
  let n = star ?? plain?.[1] ?? plain?.[2] ?? new URL(r.url).pathname.split('/').pop() ?? ''; try { n = decodeURIComponent(n.trim()); } catch { /* as written */ }
  return n.split(/[\\/]/).pop()!.replace(/[<>:"|?*\x00-\x1f]/g, '_').slice(0, 200) || new URL(r.url).hostname;
}
/** Protocols that the server accepts (TLS handshake only, nothing is asked). */
export function alpn(host: string, port = 443, timeout = 8000): Promise<string | null> {
  return new Promise((res) => {
    const s = tlsConnect({ host, port, servername: isIP(host) ? undefined : host, ALPNProtocols: ['h2', 'http/1.1'], rejectUnauthorized: !refused.has(place(host, port)) }, () => { const p = s.alpnProtocol; s.destroy(); res(p || null); });
    s.setTimeout(timeout, () => { s.destroy(); res(null); }); s.on('error', () => res(null));
  });
}
export interface Dns { a?: string[]; aaaa?: string[]; cname?: string[]; mx?: string[]; ns?: string[]; txt?: string[]; caa?: string[]; reverse?: string[] }
/** Public records of a domain. What does not answer is simply absent. */
export async function records(host: string): Promise<Dns> {
  if (isIP(host)) return { reverse: await dns.reverse(host).catch(() => undefined) };
  const apex = host.split('.').slice(/^(co|com|org|net|gov|ac|edu)\.\w\w$/.test(host.split('.').slice(-2).join('.')) ? -3 : -2).join('.');
  const q = <T>(p: Promise<T>): Promise<T | undefined> => Promise.race([p.catch(() => undefined), new Promise<undefined>((r) => { setTimeout(() => r(undefined), 6000).unref(); })]);
  const [a, aaaa, cname, mx, ns, txt, caa] = await Promise.all([q(dns.resolve4(host)), q(dns.resolve6(host)), q(dns.resolveCname(host)), q(dns.resolveMx(apex)), q(dns.resolveNs(apex)), q(dns.resolveTxt(apex)), q(dns.resolveCaa(apex))]);
  return { a, aaaa, cname, mx: mx?.sort((x, y) => x.priority - y.priority).map((m) => `${m.priority} ${m.exchange}`), ns: ns?.sort(), txt: txt?.map((l) => l.join('')), caa: caa?.map((c) => Object.entries(c).map(([k, v]) => `${k}=${v}`).join(' ')) };
}
