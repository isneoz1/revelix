// Compatibility with the previous names (Revelix 2.x, REA V2): commands, variables, data folder, database, MCP
// client entries and resource addresses. The token header is checked with the HTTP server (server.test.ts).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { platform, tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { ROOT, home, reg, session } from './helpers.ts';
import { dataDir } from '../src/util/paths.ts';
import { Db } from '../src/core/db.ts';
import { merged } from '../src/cli/setup.ts';
import { McpServer } from '../src/mcp/server.ts';

const VERSION = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version;

/** Runs `f` with some environment variables changed, then puts them back. */
function withEnv<T>(vars: Record<string, string | undefined>, f: () => T): T {
  const saved = Object.fromEntries(Object.keys(vars).map((k) => [k, process.env[k]]));
  for (const [k, v] of Object.entries(vars)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
  try { return f(); } finally { for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v; }
}

test('commands of the previous names: revelix and rea2 run Opsis', () => {
  for (const bin of ['opsis.mjs', 'revelix.mjs', 'rea2.mjs']) {
    const r = spawnSync(process.execPath, [join(ROOT, 'bin', bin), '--version'], { env: { ...process.env, OPSIS_HOME: home }, encoding: 'utf8', timeout: 120_000 });
    assert.equal(r.stdout.trim(), `Opsis ${VERSION} — created by NeoZ`, bin);
  }
});

test('variables of the previous names become OPSIS_* unless redefined, the more recent name first', () => {
  const env: Record<string, string | undefined> = { ...process.env, REVELIX_COMPAT_A: 'revelix', REA2_COMPAT_A: 'rea2', REA2_COMPAT_B: 'rea2', REVELIX_COMPAT_C: 'revelix', OPSIS_COMPAT_C: 'opsis' };
  delete env.OPSIS_COMPAT_A; delete env.OPSIS_COMPAT_B;
  const code = `await import(${JSON.stringify(pathToFileURL(join(ROOT, 'src', 'util', 'env.ts')).href)}); console.log(JSON.stringify(['A', 'B', 'C'].map((k) => process.env['OPSIS_COMPAT_' + k])));`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], { env, encoding: 'utf8', timeout: 60_000 });
  assert.deepEqual(JSON.parse(r.stdout), ['revelix', 'rea2', 'opsis'], r.stderr);
});

test('data folder: one of a previous name stays in use until an Opsis one exists', () => {
  const base = mkdtempSync(join(tmpdir(), 'opsis-compat-'));
  // Where each system keeps application data (the same rule as dataDir)
  const at = (name: string) => (platform() === 'win32' ? join(base, name) : platform() === 'darwin' ? join(base, 'Library', 'Application Support', name) : join(base, name.toLowerCase()));
  try {
    withEnv({ OPSIS_HOME: undefined, LOCALAPPDATA: base, XDG_DATA_HOME: base, HOME: base }, () => {
      mkdirSync(at('REA2'), { recursive: true });
      assert.equal(dataDir(), at('REA2'));
      mkdirSync(at('Revelix'), { recursive: true });
      assert.equal(dataDir(), at('Revelix'), 'the more recent previous name first');
      mkdirSync(at('Opsis'), { recursive: true });
      assert.equal(dataDir(), at('Opsis'));
    });
  } finally { rmSync(base, { recursive: true, force: true, maxRetries: 5 }); }
});

test('database: revelix.db or rea2.db is taken over when it is the only one', () => {
  const dir = mkdtempSync(join(tmpdir(), 'opsis-db-'));
  try {
    withEnv({ OPSIS_HOME: dir }, () => {
      const open = () => { const d = new Db(); const p = d.path; d.close(); return p; };
      writeFileSync(join(dir, 'rea2.db'), '');
      assert.equal(open(), join(dir, 'rea2.db'));
      writeFileSync(join(dir, 'revelix.db'), '');
      assert.equal(open(), join(dir, 'revelix.db'), 'the more recent previous name first');
      writeFileSync(join(dir, 'opsis.db'), '');
      assert.equal(open(), join(dir, 'opsis.db'));
    });
  } finally { rmSync(dir, { recursive: true, force: true, maxRetries: 5 }); }
});

test('setup replaces the MCP entries of the previous names instead of adding a second server', () => {
  const dir = mkdtempSync(join(tmpdir(), 'opsis-setup-')), e = { command: 'node', args: ['opsis.mjs', 'mcp'] };
  try {
    const json = join(dir, 'mcp.json');
    writeFileSync(json, JSON.stringify({ mcpServers: { revelix: { command: 'node', args: ['revelix.mjs', 'mcp'] }, rea2: { command: 'node', args: ['rea2.mjs', 'mcp'] }, other: { command: 'x' } } }));
    const j = JSON.parse(merged({ id: 't', name: 't', file: json, key: 'mcpServers', kind: 'json' }, e).after);
    assert.deepEqual(Object.keys(j.mcpServers).sort(), ['opsis', 'other']);
    assert.deepEqual(j.mcpServers.opsis, e);
    const toml = join(dir, 'config.toml');
    writeFileSync(toml, '[mcp_servers.revelix]\ncommand = "node"\nargs = ["revelix.mjs", "mcp"]\n\n[mcp_servers.other]\ncommand = "x"\n\n[mcp_servers.rea2]\ncommand = "node"\n');
    const t = merged({ id: 't', name: 't', file: toml, key: 'mcp_servers', kind: 'toml' }, e).after;
    assert.doesNotMatch(t, /revelix|rea2/);
    assert.match(t, /\[mcp_servers\.other\]\ncommand = "x"/);
    assert.equal(t.match(/\[mcp_servers\.opsis\]/g)?.length, 1);
  } finally { rmSync(dir, { recursive: true, force: true, maxRetries: 5 }); }
});

test('MCP resources: opsis:// addresses, revelix:// ones still read', async () => {
  const s = new McpServer(reg, session, 'full'), out: any[] = [];
  for (const [id, uri] of [[1, 'opsis://tools'], [2, 'revelix://tools']] as const) await s.handle({ jsonrpc: '2.0', id, method: 'resources/read', params: { uri } }, (m: any) => out.push(m));
  const by = (id: number) => out.find((m) => m.id === id);
  assert.match(by(1).result.contents[0].text, /\*\*open\*\*/);
  assert.equal(by(2).result.contents[0].text, by(1).result.contents[0].text);
});
