// Client MCP : permet de monter d'autres serveurs (dont le serveur REA d'origine) dans Revelix.
import { spawn, type ChildProcess } from 'node:child_process';
import { createInterface } from 'node:readline';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { VERSION } from '../core/version.ts';
import { join } from 'node:path';
import { dataDir } from '../util/paths.ts';

export interface Remote { name: string; command?: string; args?: string[]; env?: Record<string, string>; url?: string; headers?: Record<string, string>; note?: string }
const file = () => join(dataDir(), 'remotes.json');
export function remotes(): Remote[] { try { return existsSync(file()) ? JSON.parse(readFileSync(file(), 'utf8')) : []; } catch { return []; } }
export function saveRemotes(l: Remote[]) { writeFileSync(file(), JSON.stringify(l, null, 2)); }
/** Serveurs connus, ajoutables d'un mot. */
export const PRESETS: Remote[] = [
  { name: 'rea', command: 'npx', args: ['-y', 'rea-agents@6.10.1', 'mcp'], note: 'serveur REA d’origine (263 outils : Hopper, Cutter, JEB, IDA, Frida, appareils…)' },
  { name: 'chrome', command: 'npx', args: ['-y', 'chrome-devtools-mcp@latest'], note: 'outils de développement Chrome' },
  { name: 'playwright', command: 'npx', args: ['-y', '@playwright/mcp@latest'], note: 'pilotage de navigateur' },
  { name: 'ida', command: 'ida-pro-mcp', args: [], note: 'IDA Pro (pip install ida-pro-mcp)' },
  { name: 'r2', command: 'r2', args: ['-q', '-c', 'r2mcp', '-'], note: 'radare2 avec le greffon r2mcp' },
];

export class McpClient {
  readonly r: Remote; #p?: ChildProcess; #n = 0; #wait = new Map<number, { res: (v: any) => void; rej: (e: Error) => void; t: NodeJS.Timeout }>(); tools: any[] = []; info: any; err = ''; #session = '';
  constructor(r: Remote) { this.r = r; }
  get alive() { return this.r.url ? this.tools.length > 0 : !!this.#p && this.#p.exitCode === null; }
  async start(timeoutMs = 90_000): Promise<void> {
    if (!this.r.url) {
      let cmd = this.r.command!, args = this.r.args ?? [];
      const opt: any = { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, shell: false, env: { ...process.env, ...this.r.env } };
      // npx / npm sont des .cmd sous Windows : on appelle directement le script Node correspondant
      if (process.platform === 'win32' && /^(npx|npm)$/.test(cmd)) { const js = join(process.execPath, '..', 'node_modules', 'npm', 'bin', `${cmd}-cli.js`); if (!existsSync(js)) throw new Error(`npm introuvable à côté de ${process.execPath}`); args = [js, ...args]; cmd = process.execPath; }
      const p = (this.#p = spawn(cmd, args, opt));
      p.on('error', (e) => this.#fail(new Error(`lancement impossible : ${e.message}`)));
      p.on('exit', (c) => this.#fail(new Error(`serveur arrêté (code ${c}) ${this.err.slice(-400)}`)));
      p.stderr!.on('data', (d) => { this.err = (this.err + d).slice(-8000); });
      p.stdin!.on('error', () => undefined);
      createInterface({ input: p.stdout!, crlfDelay: Infinity }).on('line', (l) => { let m: any; try { m = JSON.parse(l); } catch { return; } this.#on(m); });
    }
    this.info = await this.request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'revelix', version: VERSION } }, timeoutMs);
    await this.notify('notifications/initialized', {});
    let cursor: string | undefined;
    do { const r: any = await this.request('tools/list', cursor ? { cursor } : {}, timeoutMs); this.tools.push(...(r.tools ?? [])); cursor = r.nextCursor; } while (cursor);
  }
  #on(m: any) { if (m.id === undefined || m.method) { if (m.id !== undefined && m.method) void this.#send({ jsonrpc: '2.0', id: m.id, error: { code: -32601, message: 'non pris en charge' } }); return; } const w = this.#wait.get(m.id); if (!w) return; this.#wait.delete(m.id); clearTimeout(w.t); if (m.error) w.rej(new Error(m.error.message ?? 'erreur')); else w.res(m.result); }
  #fail(e: Error) { for (const [id, w] of this.#wait) { this.#wait.delete(id); clearTimeout(w.t); w.rej(e); } }
  async #send(m: any): Promise<void> {
    if (!this.r.url) { this.#p!.stdin!.write(JSON.stringify(m) + '\n'); return; }
    const res = await fetch(this.r.url, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...(this.#session ? { 'mcp-session-id': this.#session } : {}), ...this.r.headers }, body: JSON.stringify(m) });
    this.#session = res.headers.get('mcp-session-id') ?? this.#session;
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const t = await res.text();
    if (/text\/event-stream/.test(res.headers.get('content-type') ?? '')) { for (const l of t.split('\n')) if (l.startsWith('data:')) { try { this.#on(JSON.parse(l.slice(5))); } catch { /* fragment */ } } } else if (t.trim()) { const j = JSON.parse(t); for (const x of Array.isArray(j) ? j : [j]) this.#on(x); }
  }
  request(method: string, params: any, timeoutMs = 120_000): Promise<any> { return new Promise((res, rej) => { const id = ++this.#n; const t = setTimeout(() => { this.#wait.delete(id); rej(new Error(`délai dépassé (${method})`)); }, timeoutMs); this.#wait.set(id, { res, rej, t }); this.#send({ jsonrpc: '2.0', id, method, params }).catch((e) => { this.#wait.delete(id); clearTimeout(t); rej(e); }); }); }
  async notify(method: string, params: any) { await this.#send({ jsonrpc: '2.0', method, params }).catch(() => undefined); }
  async call(name: string, args: any, timeoutMs = 300_000): Promise<{ text: string; isError: boolean; image?: { mime: string; data: string } }> { const r = await this.request('tools/call', { name, arguments: args ?? {} }, timeoutMs); const c: any[] = r.content ?? []; const im = c.find((x) => x.type === 'image'); return { text: c.filter((x) => x.type === 'text').map((x) => x.text).join('\n') || (r.structuredContent ? JSON.stringify(r.structuredContent, null, 1) : ''), isError: !!r.isError, image: im ? { mime: im.mimeType, data: im.data } : undefined }; }
  close() { try { this.#p?.kill(); } catch { /* arrêté */ } }
}
const open = new Map<string, McpClient>();
export async function client(name: string): Promise<McpClient> { const c = open.get(name); if (c?.alive) return c; const r = remotes().find((x) => x.name === name); if (!r) throw new Error(`Serveur inconnu « ${name} ». Ajoutez-le d'abord (federate action=add).`); const n = new McpClient(r); open.set(name, n); try { await n.start(); } catch (e) { open.delete(name); n.close(); throw e; } return n; }
export function closeClients() { for (const c of open.values()) c.close(); open.clear(); }
export const opened = () => [...open.values()];
