// MCP server (stdio and HTTP), command-line interface, local access security.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createInterface } from 'node:readline';
import { request } from 'node:http';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, home, put, reg, session } from './helpers.ts';
import { McpServer } from '../src/mcp/server.ts';
import { serveHttp } from '../src/ui/http.ts';

const BIN = join(ROOT, 'bin', 'opsis.mjs'), env = { ...process.env, OPSIS_HOME: home, OPSIS_SRC: '1' };
const cli = (...a: string[]) => { const r = spawnSync(process.execPath, [BIN, ...a], { env, encoding: 'utf8', timeout: 120_000 }); return { code: r.status, out: r.stdout, err: r.stderr }; };

test('CLI: version, help, clean error, JSON output', () => {
  assert.equal(cli('--version').out.trim(), `Opsis ${JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version} — created by NeoZ`);
  assert.match(cli('help', 'decompile').out, /--func/);
  const bad = cli('decompil', 'x');
  assert.notEqual(bad.code, 0); assert.match(bad.err, /decompile/);
  const j = JSON.parse(cli('identify', put('c.json', '{"a":1}'), '--json').out);
  assert.equal(j.ok, true); assert.match(j.data.type, /json/);
  const e = JSON.parse(cli('identify', join(home, 'absent.bin'), '--json').out);
  assert.equal(e.ok, false);
});

function client(args: string[] = []) {
  const p = spawn(process.execPath, [BIN, 'mcp', ...args], { env, stdio: ['pipe', 'pipe', 'pipe'] }), wait = new Map<number, (m: any) => void>(), notes: any[] = [];
  let n = 0;
  createInterface({ input: p.stdout! }).on('line', (l) => { const m = JSON.parse(l); const w = m.id !== null && m.id !== undefined ? wait.get(m.id) : undefined; if (w && (m.result !== undefined || m.error)) { wait.delete(m.id); w(m); } else notes.push(m); });
  return { p, notes, raw: (s: string) => p.stdin!.write(s + '\n'), req: (method: string, params: any = {}): Promise<any> => new Promise((ok) => { const id = ++n; wait.set(id, ok); p.stdin!.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n'); }) };
}
test('MCP stdio: initialization, catalog, calls, errors, concurrency, shutdown', async () => {
  const c = client();
  try {
    const i = await c.req('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
    assert.equal(i.result.protocolVersion, '2025-06-18');
    const l = await c.req('tools/list');
    const names = l.result.tools.map((t: any) => t.name);
    for (const k of ['open', 'decompile', 'rust_decompile', 'find_tools', 'call_tool']) assert.ok(names.includes(k), k);
    assert.ok(JSON.stringify(l.result).length < 60_000, 'compact catalog');
    const f = put('m.json', '{"key":[1,2]}'), o = await c.req('tools/call', { name: 'open', arguments: { path: f } });
    assert.match(o.result.content[0].text, /json/);
    assert.match((await c.req('tools/call', { name: 'find_tools', arguments: { query: 'decompile rust' } })).result.content[0].text, /rust_decompile/);
    assert.match((await c.req('tools/call', { name: 'call_tool', arguments: { name: 'decode', args: {} } })).result.content[0].text, /key/);
    assert.equal((await c.req('tools/call', { name: 'decompil', arguments: {} })).result.isError, true);
    assert.match((await c.req('tools/call', { name: 'decode', arguments: { limt: 1 } })).result.content[0].text, /Unknown parameter “limt”\. Did you mean “limit”\?/);
    assert.equal((await c.req('nothing/at/all')).error.code, -32601);
    c.raw('not json');
    const many = await Promise.all(Array.from({ length: 20 }, () => c.req('tools/call', { name: 'decode', arguments: {} })));
    assert.ok(many.every((m) => !m.result.isError));
    assert.ok(c.notes.some((x) => x.error?.code === -32700));
    const code = new Promise((ok) => c.p.on('exit', ok));
    c.p.stdin!.end();
    assert.equal(await code, 0);
  } finally { c.p.kill(); }
});
test('MCP: full profile, no guided prompts', async () => {
  const s = new McpServer(reg, session, 'full'), out: any[] = [];
  await s.handle({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, (m: any) => out.push(m));
  await s.handle({ jsonrpc: '2.0', id: 2, method: 'prompts/list' }, (m: any) => out.push(m));
  assert.equal(out[0].result.tools.length, reg.list().length);
  assert.ok(out[1].error || out[1].result.prompts.length === 0);
  for (const t of out[0].result.tools) assert.equal(t.inputSchema.additionalProperties, false, t.name);
});

const http = await serveHttp(new McpServer(reg, session, 'full'), reg, session, { port: 47_311, open: false, quiet: true });
after(() => http.close());
const call = (path: string, o: { headers?: Record<string, string>; method?: string; body?: string; host?: string } = {}): Promise<{ status: number; body: string; headers: any }> => new Promise((ok, ko) => { const r = request({ host: '127.0.0.1', port: http.port, path, method: o.method ?? 'GET', headers: { ...(o.host ? { host: o.host } : {}), ...o.headers } }, (s) => { let b = ''; s.on('data', (d) => { b += d; }); s.on('end', () => ok({ status: s.statusCode!, body: b, headers: s.headers })); }); r.on('error', ko); r.end(o.body); });
const auth = { authorization: `Bearer ${http.token}`, 'content-type': 'application/json', accept: 'application/json' };
test('HTTP: token, host, origin, MCP', async () => {
  const init = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' });
  assert.ok((await call('/mcp', { method: 'POST', body: init, headers: { 'content-type': 'application/json' } })).status >= 401, 'no token');
  assert.ok((await call('/mcp', { method: 'POST', body: init, headers: { ...auth, authorization: 'Bearer wrong' } })).status >= 401, 'wrong token');
  assert.ok((await call('/mcp', { method: 'POST', body: init, headers: auth, host: 'pirate.example' })).status >= 400, 'foreign host');
  assert.ok((await call('/mcp', { method: 'POST', body: init, headers: { ...auth, origin: 'https://pirate.example' } })).status >= 400, 'foreign origin');
  const r = await call('/mcp', { method: 'POST', body: init, headers: auth });
  assert.equal(r.status, 200); assert.deepEqual(JSON.parse(r.body).result, {});
  // The token header, under its name and those of the previous names (Revelix 2.x, REA V2)
  for (const h of ['x-opsis-token', 'x-revelix-token', 'x-rea2-token']) assert.equal((await call('/mcp', { method: 'POST', body: init, headers: { 'content-type': 'application/json', accept: 'application/json', [h]: http.token } })).status, 200, h);
  assert.ok((await call('/mcp', { method: 'POST', body: init, headers: { 'content-type': 'application/json', 'x-opsis-token': 'wrong' } })).status >= 401, 'wrong token in the header');
  const pg = await call('/');
  assert.equal(pg.headers['x-content-type-options'], 'nosniff');
  assert.equal(pg.headers['access-control-allow-origin'], undefined);
  for (const p of ['/..%2f..%2fpackage.json', '/%2e%2e/%2e%2e/package.json', '/../../package.json']) { const q = await call(p); assert.ok(q.status >= 400 || !q.body.includes('"opsis"'), p); }
});
