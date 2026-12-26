// Local server: MCP over HTTP (“streamable”) and web interface. Loopback, token, Host/Origin check.
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomBytes, timingSafeEqual, createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { spawn } from 'node:child_process';
import { dirname, extname, join, parse, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { McpServer } from '../mcp/server.ts';
import { VERSION } from '../mcp/server.ts';
import { GROUPS, type Registry } from '../core/registry.ts';
import { PolicyError, type Session } from '../core/session.ts';
import { InputError } from '../core/schema.ts';
import { dataDir } from '../util/paths.ts';
import { uiApi } from './api.ts';

const MIME: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };
const MAX_BODY = 8 << 20, maxUpload = () => Number(process.env.OPSIS_MAX_FILE) || 2 ** 31 - 1;
const json = (_k: string, v: any) => (typeof v === 'bigint' ? '0x' + v.toString(16) : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v);

/** Access token, kept from one run to the next. */
export function httpToken(): string {
  if (process.env.OPSIS_TOKEN) return process.env.OPSIS_TOKEN;
  const f = join(dataDir(), 'http-token');
  try { const s = readFileSync(f, 'utf8').trim(); if (s.length >= 32) return s; } catch { /* created below */ }
  const s = randomBytes(24).toString('base64url');
  writeFileSync(f, s, { mode: 0o600 });
  return s;
}
export const webDir = () => { for (const d of ['./web/', '../ui/web/', '../src/ui/web/']) { const p = fileURLToPath(new URL(d, import.meta.url)); if (existsSync(join(p, 'index.html'))) return p; } throw new Error('Web interface files not found'); };
function body(req: IncomingMessage, max: number): Promise<Buffer> {
  return new Promise((res, rej) => { const l: Buffer[] = []; let n = 0; req.on('data', (d: Buffer) => { n += d.length; if (n > max) { rej(new InputError('Content too large.')); req.destroy(); return; } l.push(d); }); req.on('end', () => res(Buffer.concat(l))); req.on('error', rej); });
}
const same = (a: string, b: string) => { const h = (s: string) => createHash('sha256').update(s).digest(); return timingSafeEqual(h(a), h(b)); };

export interface Http { url: string; port: number; token: string; close(): Promise<void> }
export async function serveHttp(srv: McpServer, reg: Registry, session: Session, o: { port: number; open: boolean; quiet?: boolean }): Promise<Http> {
  const token = httpToken(), dir = webDir(), api = uiApi(reg, session);
  let port = o.port;
  const okHost = (h?: string) => !!h && [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`].includes(h.toLowerCase());
  const okOrigin = (h?: string) => !h || [`http://127.0.0.1:${port}`, `http://localhost:${port}`, `http://[::1]:${port}`].includes(h.toLowerCase());
  const authed = (req: IncomingMessage) => { const h = req.headers; const t = h.authorization?.startsWith('Bearer ') ? h.authorization.slice(7) : ((h['x-opsis-token'] ?? h['x-revelix-token'] ?? h['x-rea2-token']) as string | undefined); return !!t && same(t, token); };
  const head = (res: ServerResponse, code: number, type: string, extra: Record<string, string> = {}) => res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'cross-origin-resource-policy': 'same-origin', 'cross-origin-opener-policy': 'same-origin', 'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", ...extra });
  const send = (res: ServerResponse, code: number, v: any) => { head(res, code, 'application/json; charset=utf-8'); res.end(JSON.stringify(v, json)); };
  const fail = (res: ServerResponse, e: any) => send(res, e instanceof InputError ? 400 : e instanceof PolicyError ? 403 : 500, { error: e instanceof Error ? e.message : `${e}`, policy: e instanceof PolicyError ? e.perm : undefined });

  const mcp = async (req: IncomingMessage, res: ServerResponse) => {
    if (req.method === 'GET') { head(res, 405, 'text/plain', { allow: 'POST, DELETE' }); res.end(); return; }
    if (req.method === 'DELETE') { head(res, 200, 'text/plain'); res.end(); return; }
    if (req.method !== 'POST') { head(res, 405, 'text/plain'); res.end(); return; }
    let msg: any;
    try { msg = JSON.parse((await body(req, MAX_BODY)).toString('utf8')); } catch { send(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Invalid JSON' } }); return; }
    const list = Array.isArray(msg) ? msg : [msg], expects = list.filter((m) => m?.id !== undefined && m?.method !== undefined).length;
    if (!expects) { for (const m of list) await srv.handle(m, () => undefined); head(res, 202, 'text/plain'); res.end(); return; }
    const sid: Record<string, string> = list.some((m) => m?.method === 'initialize') ? { 'mcp-session-id': randomBytes(16).toString('hex') } : {};
    if (/text\/event-stream/.test(String(req.headers.accept ?? ''))) {
      head(res, 200, 'text/event-stream', sid);
      let open = true;
      res.on('close', () => { if (open) { open = false; for (const m of list) if (m?.id !== undefined) void srv.handle({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: m.id } }, () => undefined); } });
      const beat = setInterval(() => { if (open) res.write(': .\n\n'); }, 15_000);
      await Promise.all(list.map((m) => srv.handle(m, (x) => { if (open) res.write(`event: message\ndata: ${JSON.stringify(x, json)}\n\n`); })));
      clearInterval(beat);
      open = false;
      res.end();
      return;
    }
    const out: any[] = [];
    await Promise.all(list.map((m) => srv.handle(m, (x) => { if (x.id !== undefined && (x.result !== undefined || x.error)) out.push(x); })));
    head(res, 200, 'application/json; charset=utf-8', sid);
    res.end(JSON.stringify(Array.isArray(msg) ? out : out[0], json));
  };

  const call = async (req: IncomingMessage, res: ServerResponse) => {
    const { name, args } = JSON.parse((await body(req, MAX_BODY)).toString('utf8'));
    head(res, 200, 'application/x-ndjson; charset=utf-8');
    const ac = new AbortController();
    res.on('close', () => ac.abort());
    const line = (v: any) => { if (!res.destroyed) res.write(JSON.stringify(v, json) + '\n'); };
    let last = 0;
    try {
      const r = await reg.call(String(name), args ?? {}, session, { signal: ac.signal, progress: (done, total, message) => { const n = Date.now(); if (n - last < 120 && done !== total) return; last = n; line({ type: 'progress', done, total, message }); } });
      const f = reg.format(r, 2_000_000);
      line({ type: 'result', text: f.text, data: r.out.data, body: r.out.text, image: r.out.image, limits: r.out.limits, next: r.out.next, evidence: r.evidence, ms: Math.round(r.ms), target: r.target?.id });
    } catch (e: any) { line({ type: 'error', message: e.message ?? String(e), policy: e instanceof PolicyError ? e.perm : undefined }); }
    res.end();
  };

  const browse = (d: string) => {
    const root = d ? resolve(d) : homedir(), real = realpathSync(session.path(root));
    const l = readdirSync(real, { withFileTypes: true }).map((e) => { let dirE = e.isDirectory(), size = 0; try { const s = statSync(join(real, e.name)); dirE = s.isDirectory(); size = s.size; } catch { return null; } return { name: e.name, dir: dirE, size }; }).filter((x): x is { name: string; dir: boolean; size: number } => !!x && !/^(\$|System Volume)/.test(x.name)).sort((a, b) => Number(b.dir) - Number(a.dir) || a.name.localeCompare(b.name));
    return { path: real, parent: dirname(real) !== real ? dirname(real) : '', sep: process.platform === 'win32' ? '\\' : '/', roots: process.platform === 'win32' ? 'CDEFGHIJ'.split('').map((x) => `${x}:\\`).filter((x) => existsSync(x)) : ['/'], home: homedir(), root: parse(real).root, items: l.slice(0, 4000), more: Math.max(0, l.length - 4000) };
  };

  const server = createServer((req, res) => {
    void (async () => {
      try {
        if (!okHost(req.headers.host)) { head(res, 403, 'text/plain; charset=utf-8'); res.end('Host refused'); return; }
        if (!okOrigin(req.headers.origin)) { head(res, 403, 'text/plain; charset=utf-8'); res.end('Origin refused'); return; }
        const u = new URL(req.url ?? '/', `http://127.0.0.1:${port}`), p = u.pathname;
        if (req.method === 'GET' && !p.startsWith('/api/') && p !== '/mcp') {
          const f = p === '/' ? 'index.html' : p.slice(1);
          if (!/^[\w.-]+$/.test(f) || !MIME[extname(f)] || !existsSync(join(dir, f))) { head(res, 404, 'text/plain; charset=utf-8'); res.end('Not found'); return; }
          head(res, 200, MIME[extname(f)]);
          res.end(readFileSync(join(dir, f)));
          return;
        }
        if (!authed(req)) { head(res, 401, 'application/json; charset=utf-8', { 'www-authenticate': 'Bearer realm="opsis"' }); res.end('{"error":"Token required: use the link shown by “opsis ui”."}'); return; }
        if (p === '/mcp') { await mcp(req, res); return; }
        if (p === '/api/call' && req.method === 'POST') { await call(req, res); return; }
        if (p === '/api/hello') { send(res, 200, { version: VERSION, groups: GROUPS, policy: session.policy, cwd: session.cwd, tools: reg.list().map((x) => ({ name: x.name, group: x.group, title: x.title, desc: x.desc, perm: x.perm, writes: x.writes, slow: x.slow, schema: reg.schema(x) })) }); return; }
        if (p === '/api/browse') { send(res, 200, browse(u.searchParams.get('dir') ?? '')); return; }
        if (p === '/api/upload' && req.method === 'POST') { const b = await body(req, maxUpload()); const x = session.add(String(u.searchParams.get('name') ?? 'file').replace(/[\\/]/g, '_'), b, {}, true); send(res, 200, { id: x.id }); return; }
        const h = api[p.slice(5)];
        if (!h) { send(res, 404, { error: 'Not found' }); return; }
        const q: any = Object.fromEntries(u.searchParams);
        if (req.method === 'POST') Object.assign(q, JSON.parse((await body(req, MAX_BODY)).toString('utf8') || '{}'));
        const ac = new AbortController();
        res.on('close', () => ac.abort());
        send(res, 200, await h(q, ac.signal));
      } catch (e: any) { if (!res.headersSent) fail(res, e); else res.end(); }
    })();
  });
  server.requestTimeout = 0;
  const listen = (p: number) => new Promise<void>((ok, no) => { server.once('error', no); server.listen(p, '127.0.0.1', () => { server.removeListener('error', no); ok(); }); });
  try { await listen(port); } catch (e: any) { if (e.code !== 'EADDRINUSE') throw e; await listen(0); }
  port = (server.address() as any).port;
  const url = `http://127.0.0.1:${port}/#${token}`;
  if (!o.quiet) process.stderr.write(`Opsis — interface: ${url}\n           MCP HTTP: http://127.0.0.1:${port}/mcp   (Authorization header: Bearer <token>)\nCtrl+C to stop.\n`);
  if (o.open) openBrowser(url);
  const stop = () => { server.close(); server.closeAllConnections(); session.dispose(); process.exit(0); };
  if (!o.quiet) { process.once('SIGINT', stop); process.once('SIGTERM', stop); }
  return { url, port, token, close: () => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); }) };
}
/** Opens the default browser, without going through a shell. */
function openBrowser(url: string) {
  try {
    const p = process.platform === 'win32' ? spawn('rundll32', ['url.dll,FileProtocolHandler', url], { stdio: 'ignore', detached: true, windowsHide: true }) : process.platform === 'darwin' ? spawn('open', [url], { stdio: 'ignore', detached: true }) : spawn('xdg-open', [url], { stdio: 'ignore', detached: true });
    p.on('error', () => undefined);
    p.unref();
  } catch { /* the link is shown */ }
}
