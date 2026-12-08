// End-to-end MCP protocol (stdio): initialization, catalog, calls, cancellation, concurrency, errors.
// node scripts/dev/mcptest.mjs   (from the repository root; test data in REVELIX_SP or the temporary folder)
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const R = process.cwd().replace(/\\\\/g, '/') + '/', SP = (process.env.REVELIX_SP ?? mkdtempSync(join(tmpdir(), 'revelix-mcptest-')));
const client = (args, env = {}) => {
  const p = spawn(process.execPath, [R + '/bin/revelix.mjs', 'mcp', ...args], { stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, REVELIX_HOME: SP + '/home', ...env } });
  const wait = new Map(), notes = [];
  let n = 0, bad = 0;
  createInterface({ input: p.stdout }).on('line', (l) => { let m; try { m = JSON.parse(l); } catch { bad++; console.log('NON-JSON LINE', l.slice(0, 100)); return; } if (m.id !== undefined && wait.has(m.id)) { wait.get(m.id)(m); wait.delete(m.id); } else notes.push(m); });
  let err = ''; p.stderr.on('data', (d) => { err += d; });
  return { p, notes, get err() { return err; }, get bad() { return bad; }, req: (method, params) => new Promise((ok) => { const id = ++n; wait.set(id, ok); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n'); }), note: (method, params) => p.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n'), lastId: () => n };
};
const say = (l, v) => console.log(l.padEnd(34), typeof v === 'string' ? v : JSON.stringify(v).slice(0, 220));
const c = client([]);
let r = await c.req('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
say('initialize', { v: r.result.protocolVersion, caps: r.result.capabilities, si: r.result.serverInfo, inst: r.result.instructions.length });
c.note('notifications/initialized');
r = await c.req('tools/list', {}); say('tools/list core', { n: r.result.tools.length, bytes: JSON.stringify(r.result).length, cursor: r.result.nextCursor });
r = await c.req('ping', {}); say('ping', r);
r = await c.req('tools/call', { name: 'open', arguments: { path: 'C:/Windows/System32/notepad.exe' } }); say('open', r.result.content[0].text);
r = await c.req('tools/call', { name: 'find_tools', arguments: { query: 'decompile rust' } }); say('find_tools', r.result.content[0].text.replace(/\n/g, ' | '));
r = await c.req('tools/call', { name: 'call_tool', arguments: { name: 'hardening', args: {} } }); say('call_tool hardening', r.result.content[0].text.replace(/\n/g, ' | '));
r = await c.req('tools/call', { name: 'functions', arguments: { limit: 3, sort: 'size' }, _meta: { progressToken: 'p1' } }); say('functions', r.result.content[0].text.replace(/\n/g, ' | '));
r = await c.req('tools/call', { name: 'decompile', arguments: { func: ['wWinMain', '0x140028010'] } }); say('decompile', r.result.content[0].text.replace(/\n/g, ' | '));
r = await c.req('tools/call', { name: 'decompil', arguments: {} }); say('unknown tool', r);
r = await c.req('tools/call', { name: 'xrefs', arguments: {} }); say('missing argument', r);
r = await c.req('tools/call', { name: 'functions', arguments: { limit: 3 } }); say('unknown argument', r);
r = await c.req('unknown/method', {}); say('unknown method', r);
r = await c.req('resources/list', {}); say('resources/list', r.result ?? r.error);
r = await c.req('resources/templates/list', {}); say('resources/templates', r.result ?? r.error);
r = await c.req('prompts/list', {}); say('prompts/list', r.result ?? r.error);
r = await c.req('completion/complete', { ref: { type: 'ref/resource', uri: 'x' }, argument: { name: 'a', value: 'b' } }); say('completion', r.result ?? r.error);
r = await c.req('logging/setLevel', { level: 'info' }); say('logging', r.result ?? r.error);
// Cancellation of a long job
const t0 = Date.now();
const long = c.req('tools/call', { name: 'call_tool', arguments: { name: 'decompile_all', args: { out: SP + '/out/mcpcancel' + Date.now() } }, _meta: { progressToken: 'p2' } });
const id = c.lastId();
setTimeout(() => c.note('notifications/cancelled', { requestId: id, reason: 'test' }), 1500);
const done = await Promise.race([long.then((x) => ['answer', x]), new Promise((ok) => setTimeout(() => ok(['no response (compliant)']), 4000))]);
say('cancellation', { ms: Date.now() - t0, done: JSON.stringify(done).slice(0, 160), progress: c.notes.filter((x) => x.method === 'notifications/progress').length, der: c.notes.filter((x) => x.method === 'notifications/progress').at(-1)?.params });
r = await c.req('tools/call', { name: 'functions', arguments: { limit: 1 } }); say('after cancellation', r.result.content[0].text.replace(/\n/g, ' | '));
// Concurrent requests
const ts = Date.now(), many = await Promise.all(Array.from({ length: 30 }, (_, i) => c.req('tools/call', { name: 'functions', arguments: { limit: 1, offset: i } })));
say('30 concurrent calls', { ms: Date.now() - ts, ok: many.filter((m) => !m.result.isError).length });
c.p.stdin.write('not json\n'); await new Promise((ok) => setTimeout(ok, 200)); say('invalid line', c.notes.at(-1));
say('non-JSON lines', String(c.bad)); say('stderr', c.err.slice(0, 200));
const ex = new Promise((ok) => c.p.on('exit', (code) => ok(code))); c.p.stdin.end(); say('end', `code ${await Promise.race([ex, new Promise((ok) => setTimeout(() => ok('STILL RUNNING'), 5000))])}`);
const f = client(['--profile', 'full']);
await f.req('initialize', { protocolVersion: '1999-01-01', capabilities: {}, clientInfo: { name: 'x', version: '1' } }).then((x) => say('unknown version', x.result.protocolVersion));
r = await f.req('tools/list', {}); say('tools/list full', { n: r.result.tools.length, bytes: JSON.stringify(r.result).length });
f.p.kill();
