// External tools, interactive sessions, MCP federation, browser and devices.
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, basename } from 'node:path';
import { t, InputError, closest } from '../core/schema.ts';
import type { Ctx, Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { CATALOG, locate, installCommand, clearLocate, type Ext } from '../external/catalog.ts';
import { run, Repl, type RunResult } from '../external/process.ts';
import { client, remotes, saveRemotes, PRESETS, opened, closeClients, type Remote } from '../external/mcpclient.ts';
import { cdpHar, cdpScenario, cdpWebMcp, cdpEnvironment, cdpScripts, cdpModules, STEPS } from '../external/scenario.ts';
import { winUi, uiDiff, uiLine, uiLimits } from '../external/winui.ts';
import { cutList, cutText, plural } from '../util/cut.ts';
import { cdpTargets, cdpPage, cdpObserve, cdpCoverage, cdpListeners, cdpScreenshot, cdpSource, cdpEval, cdpStorage, type CdpTarget } from '../external/cdp.ts';
import { writeAfter, writeNew } from '../util/write.ts';
import { readCapped } from '../util/files.ts';

const ext = (id: string): Ext => { const e = CATALOG.find((x) => x.id === id || x.bin.includes(id) || x.name.toLowerCase() === id.toLowerCase()); if (!e) { const c = closest(id, CATALOG.map((x) => x.id), 3); throw new InputError(`Unknown external tool “${id}”${c ? `. Did you mean “${c}”?` : ''}`); } return e; };
const show = (r: RunResult): string => [r.out.trim(), r.err.trim() && `--- errors ---\n${r.err.trim()}`, r.timedOut ? '[stopped: time limit exceeded]' : r.code ? `[exit code ${r.code}]` : '', r.cut ? '[output cut]' : ''].filter(Boolean).join('\n') || '(no output)';
/** Path of a real file for the target (an in-memory target is written to a temporary folder). */
function realPath(c: Ctx): string {
  const x = c.target();
  if (!x.virtual && existsSync(x.path)) return x.path;
  const d = mkdtempSync(join(tmpdir(), 'opsis-')), f = join(d, basename(x.name).replace(/[^\w.-]/g, '_') || 'target.bin');
  writeFileSync(f, x.data);
  return f;
}
const repls = new Map<string, Repl>();
let replN = 0;
process.on('exit', () => { for (const r of repls.values()) { try { r.proc.kill('SIGKILL'); } catch { /* already stopped */ } } closeClients(); });

async function cdpPick(a: any): Promise<CdpTarget> {
  const l = (await cdpTargets(a.port)).filter((x) => x.ws), q = String(a.page ?? '');
  if (!l.length) throw new InputError('No open page.');
  if (!q) return l.find((x) => x.type === 'page') ?? l[0];
  const hit = l.find((x) => x.id === q) ?? l.find((x) => (x.title + ' ' + x.url).toLowerCase().includes(q.toLowerCase()));
  if (!hit) throw new InputError(`Page not found: ${q}. Pages: ${l.map((x) => x.title || x.url).slice(0, 20).join(' | ')}${l.length > 20 ? ` (+${l.length - 20} more: action=pages)` : ''}`);
  return hit;
}
async function adb(c: Ctx, args: string[], o: { serial?: string; timeoutMs?: number; max?: number } = {}): Promise<string> {
  const f = locate(ext('adb'));
  if (!f) throw new InputError(`adb not found. Install: ${installCommand(ext('adb'))?.join(' ') ?? ext('adb').url}`);
  const r = await run(f, [...(o.serial ? ['-s', o.serial] : []), ...args], { signal: c.signal, timeoutMs: o.timeoutMs ?? 30_000, max: o.max });
  if (r.code && !r.out.trim()) throw new InputError(r.err.trim() || `adb failed (code ${r.code})`);
  return r.out;
}
const q1 = (s: string) => { if (!/^[\w./:@=+,-]+$/.test(s)) throw new InputError(`Value refused: ${s}`); return s; };

export const externalTools: Tool[] = [
  {
    name: 'external', group: 'external', title: 'External programs', desc: `Catalog of ${CATALOG.length} reverse engineering programs (Ghidra, IDA, rizin, x64dbg, Frida, jadx, Wireshark, Volatility…): presence, built-in equivalent, install command.`,
    input: { filter: t.str('name, category or keyword'), installed: t.bool('only the installed ones', { def: false }), tool: t.str('details of one program') },
    run: (a) => {
      if (a.tool) { const e = ext(a.tool), p = locate(e); return { data: { id: e.id, name: e.name, category: e.cat, role: e.what, site: e.url, free: e.free, present: p ?? 'no', builtin_equivalent: e.builtin ?? 'none', install: installCommand(e)?.join(' ') ?? `see ${e.url}`, templates: e.run ? Object.entries(e.run).map(([k, v]) => `${k}: ${v.join(' ')}`) : 'none', console: !!e.repl }, next: p ? ['external_run', ...(e.repl ? ['console'] : [])] : ['external_install'] }; }
      const f = a.filter?.toLowerCase();
      const l = CATALOG.filter((e) => !f || `${e.id} ${e.name} ${e.cat} ${e.what}`.toLowerCase().includes(f)).map((e) => ({ e, p: locate(e) })).filter((x) => !a.installed || x.p);
      return { data: l.map(({ e, p }) => ({ id: e.id, name: e.name, category: e.cat, role: e.what, present: p ? 'yes' : e.bin.length ? 'no' : 'library', embedded: e.builtin ?? '' })), limits: [`${l.filter((x) => x.p).length} present out of ${l.length}`] };
    },
  },
  {
    name: 'external_install', group: 'external', title: 'Install a program', perm: 'exec', writes: true, slow: true, desc: 'Installs a catalog program through the package manager. Without confirm=true, only shows the command.',
    input: { tool: t.req('catalog identifier'), confirm: t.bool('really run the installation', { def: false }) },
    run: async (a, c) => {
      const e = ext(a.tool), cmd = installCommand(e);
      if (!cmd) return { data: { note: `No automatic installation for ${e.name}: ${e.url}` } };
      if (!a.confirm) return { data: { command: cmd.join(' '), note: 'Run again with confirm=true to execute it.' } };
      c.session.need('network', 'the installation');
      const r = await run(cmd[0], cmd.slice(1), { signal: c.signal, timeoutMs: 900_000 });
      clearLocate();
      return { text: `${cmd.join(' ')}\n${show(r)}\npresent: ${locate(e) ?? 'not found in the PATH (reopening the terminal may be needed)'}` };
    },
  },
  {
    name: 'external_run', group: 'external', title: 'Run an external program', perm: 'exec', slow: true, desc: 'Runs a catalog program on the target, with a ready template (preset) or arguments ({in} = target, {out} = output folder). No shell.',
    input: { tool: t.req('catalog identifier'), target: TARGET, preset: t.str('argument template (see external tool=…)'), args: t.strs('arguments'), program: t.str('another executable of the same program, e.g. frida-ps'), out: t.str('output folder or file'), timeout: t.int('seconds', { def: 300 }) },
    run: async (a, c) => {
      const e = ext(a.tool);
      if (a.program && !e.bin.includes(a.program)) throw new InputError(`Possible executables: ${e.bin.join(', ')}`);
      const f = locate(e, a.program);
      if (!f) throw new InputError(`${e.name} is not installed. Install: ${installCommand(e)?.join(' ') ?? e.url}${e.builtin ? `. Built-in equivalent: ${e.builtin}` : ''}`);
      const tpl = a.preset ? e.run?.[a.preset] : a.args;
      if (!tpl) throw new InputError(a.preset ? `Templates of ${e.name}: ${Object.keys(e.run ?? {}).join(', ') || 'none'}` : 'Give preset or args.');
      const out = a.out ? c.session.path(a.out) : tpl.some((x: string) => x.includes('{out}')) ? join(mkdtempSync(join(tmpdir(), 'opsis-')), 'output') : '';
      if (a.out) c.session.need('write', 'the tool\'s output');
      const args = tpl.map((x: string) => x.replaceAll('{in}', x.includes('{in}') ? realPath(c) : '').replaceAll('{out}', out));
      c.progress(0, 1, `${e.name} running`);
      const r = await run(f, args, { signal: c.signal, timeoutMs: a.timeout * 1000 });
      const files = out && existsSync(out) ? (statSync(out).isDirectory() ? ((l: string[]) => l.slice(0, 200).join('\n') + (l.length > 200 ? `\n… (+${l.length - 200} more files)` : ''))(readdirSync(out, { recursive: true }).map(String)) : out) : '';
      return { text: `$ ${basename(f)} ${args.join(' ')}\n${show(r)}${files ? `\n--- output: ${out} ---\n${files}` : ''}` };
    },
  },
  {
    name: 'console', group: 'runtime', title: 'Interactive console', perm: 'exec', desc: 'Persistent session with a debugger or a command-line tool (gdb, lldb, cdb, rizin, radare2, frida, adb shell…): start, send, read, list, close.',
    input: { action: t.oneOf(['start', 'send', 'read', 'list', 'close'], 'action', { def: 'list' }), tool: t.str('catalog program (start)'), program: t.str('another executable of the same program'), target: TARGET, args: t.strs('arguments ({in} = target); otherwise the default ones'), id: t.str('session (send, read, close)'), command: t.str('command to send'), wait: t.int('wait in ms after the last output', { def: 1500 }) },
    run: async (a, c) => {
      if (a.action === 'list') return { data: repls.size ? [...repls.values()].map((r) => ({ id: r.id, tool: r.name, state: r.closed ? `ended (${r.code})` : 'open', since_s: Math.round((Date.now() - r.started) / 1000) })) : 'no session' };
      if (a.action === 'start') {
        if (!a.tool) throw new InputError('Give tool.');
        const e = ext(a.tool), f = locate(e, a.program);
        if (!f) throw new InputError(`${e.name} is not installed. Install: ${installCommand(e)?.join(' ') ?? e.url}`);
        const tpl: string[] = a.args ?? e.repl ?? [];
        const args = tpl.map((x) => (x.includes('{in}') ? x.replaceAll('{in}', realPath(c)) : x));
        const r = new Repl(`c${++replN}`, e.name, f, args);
        repls.set(r.id, r);
        const text = await r.send(a.command ?? '', a.wait);
        return { text: `session ${r.id} (${e.name})\n${text || '(ready)'}` };
      }
      const r = repls.get(a.id ?? [...repls.keys()].pop() ?? '');
      if (!r) throw new InputError('Unknown session (console action=list).');
      if (a.action === 'close') { r.close(); repls.delete(r.id); return { data: { closed: r.id } }; }
      if (a.action === 'read') return { text: r.buf.slice(-20_000) };
      if (a.command === undefined) throw new InputError('Give command.');
      return { text: (await r.send(a.command, a.wait)) || '(no output)' };
    },
  },
  {
    name: 'federate', group: 'external', title: 'MCP federation', desc: 'Mounts other MCP servers (original REA, IDA, Chrome DevTools, Playwright…): presets, add, list, tools, call, remove, close.',
    input: { action: t.oneOf(['presets', 'list', 'add', 'remove', 'tools', 'call', 'close'], 'action', { def: 'list' }), server: t.str('server name'), command: t.str('command (add)'), args: t.strs('command arguments (add)'), url: t.str('HTTP address (add)'), tool: t.str('remote tool (call)'), input: t.any('remote tool arguments (call)'), filter: t.str('filter (tools)'), schema: t.bool('show the parameters (tools)', { def: false }), timeout: t.int('seconds', { def: 300 }) },
    run: async (a, c) => {
      if (a.action === 'presets') return { data: PRESETS.map((r) => ({ name: r.name, command: `${r.command} ${(r.args ?? []).join(' ')}`, role: r.note })), next: ['federate action=add server=rea'] };
      const l = remotes();
      if (a.action === 'list') return { data: l.length ? l.map((r) => ({ name: r.name, access: r.url ?? `${r.command} ${(r.args ?? []).join(' ')}`, connected: opened().some((o) => o.r.name === r.name && o.alive) })) : 'no server added (federate action=presets)' };
      if (a.action === 'close') { closeClients(); return { data: 'connections closed' }; }
      if (!a.server) throw new InputError('Give server.');
      if (a.action === 'add') {
        const p = PRESETS.find((x) => x.name === a.server);
        const r: Remote = a.url ? { name: a.server, url: a.url } : a.command ? { name: a.server, command: a.command, args: a.args ?? [] } : p ?? (() => { throw new InputError('Give command or url.'); })();
        if (r.url && !/^https?:\/\//.test(r.url)) throw new InputError('url must start with http:// or https://');
        c.session.need('write', 'adding a server');
        saveRemotes([...l.filter((x) => x.name !== a.server), r]);
        return { data: { added: r.name }, next: [`federate action=tools server=${r.name}`] };
      }
      if (a.action === 'remove') { saveRemotes(l.filter((x) => x.name !== a.server)); return { data: { removed: a.server } }; }
      const r = l.find((x) => x.name === a.server);
      if (!r) throw new InputError(`Unknown server “${a.server}”.${PRESETS.some((p) => p.name === a.server) ? ` Add it: federate action=add server=${a.server}` : ''}`);
      c.session.need(r.url ? 'network' : 'exec', `the server “${r.name}”`);
      c.progress(0, 1, `connection to ${r.name}`);
      const k = await client(a.server);
      if (a.action === 'tools') {
        const f = a.filter?.toLowerCase(), ts = k.tools.filter((x) => !f || `${x.name} ${x.description ?? ''}`.toLowerCase().includes(f));
        return { text: `${k.info?.serverInfo?.name ?? r.name} ${k.info?.serverInfo?.version ?? ''} — ${plural(ts.length, 'tool')} out of ${k.tools.length}\n${ts.map((x) => `${x.name} — ${String(x.description ?? '').split('\n')[0].slice(0, a.schema ? 400 : 140)}${a.schema ? `\n    ${JSON.stringify(x.inputSchema?.properties ?? {})}` : ''}`).join('\n')}` };
      }
      if (!a.tool) throw new InputError('Give tool.');
      const input = typeof a.input === 'string' ? JSON.parse(a.input) : a.input ?? {};
      const o = await k.call(a.tool, input, a.timeout * 1000);
      return { text: `${o.isError ? '[remote server error] ' : ''}${o.text}`, image: o.image };
    },
  },
  {
    name: 'browser', group: 'runtime', title: 'Browser and Electron', perm: 'network', desc: 'Observes or drives a running Chrome, Edge, Electron or Node.js (DevTools protocol, local port): pages, scripts, network, HAR export, console, storage, listeners, coverage, screenshot, scenario of steps, WebMCP tools, environment, modules, matching against files, evaluation.',
    input: { port: t.int('debugging port', { def: 9222 }), action: t.oneOf(['pages', 'inspect', 'observe', 'har', 'scenario', 'coverage', 'listeners', 'screenshot', 'source', 'storage', 'webmcp', 'environment', 'modules', 'reconcile', 'eval'], 'action', { def: 'pages' }), page: t.str('page: identifier, title or address'), seconds: t.int('observation time', { def: 8, min: 1, max: 300 }), reload: t.bool('reload the page (observe, har)', { def: false }), bodies: t.bool('keep response bodies (har)', { def: false }), steps: t.any(`scenario: steps, e.g. [{"do":"goto","url":"…"},{"do":"click","selector":"#ok"},{"do":"snapshot"}] — ${STEPS}`), selector: t.str('CSS selector (listeners)', { def: 'document' }), match: t.str('regex on the script URL (source, reconcile)', { def: '.' }), dir: t.str('folder of the expected files (reconcile)'), expression: t.str('JavaScript expression (eval)'), out: t.str('folder (source) or file to create (har, environment, scenario: HAR)'), full: t.bool('whole page (screenshot)', { def: false }) },
    run: async (a, c) => {
      if (a.action === 'pages') return { data: (await cdpTargets(a.port)).map((x) => ({ id: x.id, type: x.type, title: x.title, url: x.url })) };
      const p = await cdpPick(a);
      const save = (what: string, body: string): string => { c.session.need('write', what); const f = c.session.path(a.out!); if (existsSync(f)) throw new InputError(`“${f}” already exists.`); writeNew(f, body); return f; };
      switch (a.action) {
        case 'inspect': return { data: await cdpPage(p) };
        case 'observe': return { data: await cdpObserve(p, a.seconds, c.signal, a.reload) };
        case 'har': { const h = await cdpHar(p, a.seconds, a.reload, a.bodies, c.signal); if (a.out) return { data: { file: save('the HAR capture', JSON.stringify(h, null, 1)), requests: h.log.entries.length }, next: ['har', 'endpoints capture=…'] }; return { data: { requests: h.log.entries.length, list: h.log.entries.map((e: any) => ({ method: e.request.method, url: cutText(e.request.url, 500), status: e.response.status, type: e._resourceType, bytes: e.response.content.size, ms: e.time })) } }; }
        case 'scenario': {
          const st = Array.isArray(a.steps) ? a.steps : typeof a.steps === 'string' ? (() => { try { return JSON.parse(a.steps); } catch { throw new InputError('“steps” must be a JSON array.'); } })() : null;
          if (!Array.isArray(st) || !st.length) throw new InputError(`Give “steps”. Possible steps: ${STEPS}`);
          c.session.need('exec', 'driving the browser');
          const r = await cdpScenario(p, st, c.signal, !!a.out);
          return { data: { steps: r.steps, ...(r.har ? { har_file: save('the HAR capture', JSON.stringify(r.har, null, 1)) } : {}) }, ...(r.images.length ? { image: { mime: 'image/png', data: r.images[r.images.length - 1].data } } : {}) };
        }
        case 'coverage': return { data: await cdpCoverage(p, a.seconds, c.signal) };
        case 'listeners': return { data: await cdpListeners(p, a.selector) };
        case 'screenshot': return { text: `${p.title} — ${p.url}`, image: await cdpScreenshot(p, a.full) };
        case 'storage': return { data: await cdpStorage(p) };
        case 'webmcp': return { data: await cdpWebMcp(p) };
        case 'environment': { const e = await cdpEnvironment(p); return a.out ? { data: { file: save('the environment', JSON.stringify(e, null, 1)) } } : { data: e }; }
        case 'modules': return { data: await cdpModules(p) };
        case 'reconcile': {
          if (!a.dir) throw new InputError('Give “dir”: the folder of the expected files.');
          const files = new Map<string, string>(), byName = new Map<string, string[]>(), root = c.session.path(a.dir), skip = { cap: false, deep: 0, large: 0, unreadable: 0 };
          const walkDir = (d: string, n: number): void => { let l; try { l = readdirSync(d, { withFileTypes: true }); } catch { skip.unreadable++; return; } for (const e of l) { if (files.size >= 20_000) { skip.cap = true; return; } const q = join(d, e.name); if (e.isDirectory()) { if (e.name === '.git') continue; if (n < 12) walkDir(q, n + 1); else skip.deep++; } else if (/\.(m?js|cjs|jsx|ts|tsx)$/i.test(e.name)) { try { const b = readCapped(q, (32 << 20) - 1); if (!b) { skip.large++; continue; } const h = createHash('sha256').update(b).digest('hex'); if (!files.has(h)) files.set(h, q); byName.set(e.name, [...(byName.get(e.name) ?? []), q]); } catch { skip.unreadable++; } } } };
          walkDir(root, 0);
          const got = await cdpScripts(p), re = new RegExp(a.match, 'i'), l = got.scripts.filter((x) => !x.url.startsWith('(script') && re.test(x.url)), base = (u: string) => decodeURIComponent(u.split(/[?#]/)[0]).split('/').pop() ?? '';
          const rows = l.map((x) => { const f = files.get(x.hash), n = f ? [] : (byName.get(base(x.url)) ?? []); return { script: x.url, bytes: x.size, state: f ? 'identical' : n.length ? 'modified' : 'missing from the folder', file: f ?? n[0] ?? '' }; }), seen = new Set(l.map((x) => x.hash));
          const lim = [...(skip.cap ? ['folder walk stopped at 20,000 script files: there are more'] : []), ...(skip.deep ? [`${plural(skip.deep, 'folder')} beyond 12 levels not walked`] : []), ...(skip.large ? [`${plural(skip.large, 'script file')} of 32 MiB or more not hashed`] : []), ...(skip.unreadable ? [`${plural(skip.unreadable, 'unreadable folder or file', 'unreadable folders or files')}`] : []), ...(got.not_fetched ? [`${plural(got.not_fetched, 'loaded script')} beyond the first 5,000 not fetched`] : []), ...(got.released ? [`${plural(got.released, 'script')} released by the page before their source could be read`] : [])];
          return { data: { loaded_scripts: rows.length, identical: rows.filter((r) => r.state === 'identical').length, modified: rows.filter((r) => r.state === 'modified').length, missing: rows.filter((r) => r.state.startsWith('missing')).length, files_never_loaded: [...files].filter(([h]) => !seen.has(h)).length, list: rows.sort((x, y) => x.state.localeCompare(y.state)) }, limits: lim };
        }
        case 'eval': { if (!a.expression) throw new InputError('Give expression.'); c.session.need('exec', 'evaluating code'); return { data: await cdpEval(p, a.expression) }; }
        default: {
          const r = await cdpSource(p, a.match), l = r.scripts, lim = [...(r.not_fetched ? [`${plural(r.not_fetched, 'matching script')} beyond the first 1,000 not fetched: narrow match=…`] : []), ...(r.released ? [`${plural(r.released, 'script')} released by the page before their source could be read`] : [])];
          if (!a.out) return { text: l.map((s) => `// ${s.url} (${plural(s.source.length, 'byte')})\n${s.source}`).join('\n\n') || 'no script', limits: lim };
          c.session.need('write', 'exporting the scripts');
          const d = c.session.path(a.out);
          mkdirSync(d, { recursive: true });
          return { data: l.map((s, i) => { const f = join(d, `${String(i).padStart(4, '0')}_${basename(s.url.split(/[?#]/)[0]).replace(/[^\w.-]/g, '_').slice(-60) || 'script.js'}`); writeFileSync(f, s.source); return { file: f, url: s.url, bytes: s.source.length }; }), limits: lim };
        }
      }
    },
  },
  {
    name: 'device', group: 'runtime', title: 'Android device', perm: 'device', desc: 'Android device through adb: list, identity, properties, applications, components, files (list, pull, push), processes, services, features, screen, window, UI, settings, log, full bug report, screenshot, install, uninstall, start, stop, command.',
    input: { action: t.oneOf(['list', 'client', 'info', 'props', 'packages', 'package', 'resolve', 'pull_apk', 'ls', 'pull', 'push', 'ps', 'features', 'services', 'display', 'window', 'ui', 'setting', 'logcat', 'bugreport', 'screenshot', 'install', 'uninstall', 'start', 'activity', 'stop', 'shell'], 'action', { def: 'list' }), serial: t.str('device'), name: t.str('package'), filter: t.str('filter'), path: t.str('path on the device (ls, pull, push)'), file: t.str('local file (push, install)'), out: t.str('folder (pull_apk) or file to create (pull, bugreport)'), component: t.str('activity “package/.Class” (activity)'), intent: t.str('intent action (activity, resolve), e.g. android.intent.action.VIEW'), data: t.str('data URI passed along (activity, resolve)'), space: t.oneOf(['system', 'secure', 'global'], 'settings namespace (setting)', { def: 'global' }), key: t.str('setting (setting); all of them if missing'), command: t.str('command (shell)'), lines: t.int('log lines', { def: 300 }), reinstall: t.bool('replace if present (install)', { def: false }), keep: t.bool('keep the data (uninstall)', { def: false }) },
    run: async (a, c) => {
      const o = { serial: a.serial ? q1(a.serial) : undefined }, sh = (...w: string[]) => adb(c, ['shell', ...w], o), pkg = () => { if (!a.name) throw new InputError('Give name (package name).'); return q1(a.name); }, on = (p: string | undefined) => { if (!p) throw new InputError('Give path (path on the device).'); if (/[\r\n'"`$;&|<>\\]/.test(p)) throw new InputError(`Path refused: ${p}`); return p; }, quote = (p: string) => `'${p}'`;
      const newFile = (what: string): string => { if (!a.out) throw new InputError('Give out.'); c.session.need('write', what); const f = c.session.path(a.out); if (existsSync(f)) throw new InputError(`“${f}” already exists.`); return f; };
      const local = (): string => { if (!a.file) throw new InputError('Give file (local file).'); const f = c.session.path(a.file); if (!existsSync(f)) throw new InputError(`File not found: ${f}`); return f; };
      switch (a.action) {
        case 'list': return { data: (await adb(c, ['devices', '-l'])).split('\n').slice(1).map((l) => l.trim()).filter(Boolean).map((l) => { const [series, state, ...r] = l.split(/\s+/); return { series, state, details: r.join(' ') }; }) };
        case 'client': { const f = locate(ext('adb')); if (!f) throw new InputError(`adb not found. Install: ${installCommand(ext('adb'))?.join(' ') ?? ext('adb').url}`); return { data: { path: f, version: (await adb(c, ['version'])).trim().split('\n'), functions: (await adb(c, ['host-features']).catch(() => '')).trim().split(',').filter(Boolean) } }; }
        case 'info': { const p = Object.fromEntries([...(await sh('getprop')).matchAll(/\[(.+?)\]: \[(.*?)\]/g)].map((m) => [m[1], m[2]])), g = (k: string) => p[k] || undefined; return { data: { model: `${g('ro.product.manufacturer') ?? ''} ${g('ro.product.model') ?? ''}`.trim(), device: g('ro.product.device'), android: g('ro.build.version.release'), api: g('ro.build.version.sdk'), patch: g('ro.build.version.security_patch'), version: g('ro.build.display.id'), fingerprint: g('ro.build.fingerprint'), processors: g('ro.product.cpu.abilist'), debuggable: g('ro.debuggable') === '1', type: g('ro.build.type'), verified_boot: g('ro.boot.verifiedbootstate'), bootloader: g('ro.boot.flash.locked') === '0' ? 'unlocked' : g('ro.boot.flash.locked') === '1' ? 'locked' : undefined, encryption: g('ro.crypto.state'), kernel: (await sh('uname', '-a').catch(() => '')).trim(), selinux: (await sh('getenforce').catch(() => '')).trim(), language: g('persist.sys.locale'), timezone: g('persist.sys.timezone') } }; }
        case 'props': return { data: Object.fromEntries([...(await sh('getprop')).matchAll(/\[(.+?)\]: \[(.*?)\]/g)].filter((m) => !a.filter || m[1].includes(a.filter)).map((m) => [m[1], m[2]])) };
        case 'packages': return { data: (await sh('pm', 'list', 'packages', '-f', '-U')).split('\n').map((l) => l.trim().match(/^package:(.+)=([\w.]+)(?:\s+uid:(\d+))?/)).filter((m) => !!m && (!a.filter || m[2].includes(a.filter))).map((m) => ({ package: m![2], apk: m![1], uid: m![3] ?? '' })) };
        case 'package': {
          const tx = await sh('dumpsys', 'package', pkg()), one = (re: RegExp) => tx.match(re)?.[1], perms = [...new Set([...tx.matchAll(/^(?:(?=.)\s)*\s([\w.]+\.permission\.[\w.]+)(?:: granted=(true|false))?/gm)].map((m) => `${m[1]}${m[2] === 'true' ? ' (granted)' : m[2] === 'false' ? ' (denied)' : ''}`))];
          return { data: { package: a.name, version: one(/versionName=(\S+)/), code: one(/versionCode=(\d+)/), api_min: one(/minSdk=(\d+)/), target_api: one(/targetSdk=(\d+)/), uid: one(/userId=(\d+)/) ?? one(/appId=(\d+)/), path: one(/codePath=(\S+)/), libraries: one(/legacyNativeLibraryDir=(\S+)/), abi: one(/primaryCpuAbi=(\S+)/), installed: one(/firstInstallTime=([^\n]+)/), updated: one(/lastUpdateTime=([^\n]+)/), installer: one(/installerPackageName=(\S+)/), flags: one(/\bflags=\[ ?([^\]]*)\]/), signature: one(/signatures=\[([^\]]*)\]/) ?? one(/signatures:\[([^\]]*)\]/), permissions: cutList(perms, 500) } };
        }
        case 'resolve': { const w = [...(a.intent ? ['-a', q1(a.intent)] : []), ...(a.data ? ['-d', quote(on(a.data))] : [])], act = await sh('cmd', 'package', 'query-activities', '--brief', ...w, ...(a.name ? ['-p', pkg()] : [])).catch(() => ''), svc = await sh('cmd', 'package', 'query-services', '--brief', ...w, ...(a.name ? ['-p', pkg()] : [])).catch(() => ''), pick = (s: string) => s.split('\n').map((l) => l.trim()).filter((l) => /^[\w.]+\/[\w.$]+$/.test(l)); return { data: { activities: pick(act), services: pick(svc) } }; }
        case 'pull_apk': {
          if (!a.out) throw new InputError('Give out.');
          const n = pkg();
          c.session.need('write', 'retrieving the APK');
          const d = c.session.path(a.out);
          mkdirSync(d, { recursive: true });
          const paths = (await sh('pm', 'path', n)).split('\n').map((l) => l.trim().replace(/^package:/, '')).filter(Boolean), out: string[] = [];
          if (!paths.length) throw new InputError(`Package not found: ${n}`);
          for (const p of paths) { const f = join(d, `${n}_${basename(p)}`); await adb(c, ['pull', p, f], { ...o, timeoutMs: 600_000 }); out.push(f); }
          return { data: out, next: ['open', 'android'] };
        }
        case 'ls': return { data: (await sh('ls', '-la', quote(on(a.path ?? '/sdcard')))).split('\n').map((l) => l.trim().match(/^([bcdlps-][rwxstST-]{9})\S*\s+(?:\d+\s+)?(\S+)\s+(\S+)\s+(?:(\d+)(?:,\s*\d+)?\s+)?(\d{4}-\d\d-\d\d \d\d:\d\d)\s+(.+)$/)).filter((m) => !!m).map((m) => ({ permissions: m![1], owner: `${m![2]}:${m![3]}`, size: m![4] ? Number(m![4]) : '', date: m![5], name: m![6] })) };
        case 'pull': { const f = newFile('copying from the device'), r = await adb(c, ['pull', on(a.path), f], { ...o, timeoutMs: 600_000 }); return { data: { file: f, bytes: existsSync(f) && statSync(f).isFile() ? statSync(f).size : undefined, output: r.trim().split('\n').pop() }, next: ['open'] }; }
        case 'push': { c.session.need('exec', 'putting a file on the device'); return { text: (await adb(c, ['push', local(), on(a.path)], { ...o, timeoutMs: 600_000 })).trim() }; }
        case 'ps': return { data: (await sh('ps', '-A', '-o', 'USER,PID,PPID,RSS,NAME').catch(() => sh('ps'))).split('\n').slice(1).map((l) => l.trim().split(/\s+/)).filter((w) => w.length >= 5 && (!a.filter || w.join(' ').includes(a.filter))).map((w) => ({ user: w[0], pid: Number(w[1]), parent: Number(w[2]), memory_kb: Number(w[3]), name: w.slice(4).join(' ') })) };
        case 'features': return { data: (await sh('pm', 'list', 'features')).split('\n').map((l) => l.trim().replace(/^feature:/, '')).filter((l) => l && (!a.filter || l.includes(a.filter))) };
        case 'services': return { data: [...(await sh('service', 'list')).matchAll(/^\d+\s+([^:]+): \[(.*?)\]/gm)].filter((m) => !a.filter || m[0].includes(a.filter)).map((m) => ({ service: m[1], interface: m[2] })) };
        case 'display': { const d = await sh('dumpsys', 'display'); return { data: { size: (await sh('wm', 'size')).trim().split('\n'), density: (await sh('wm', 'density')).trim().split('\n'), screens: [...new Set([...d.matchAll(/DisplayDeviceInfo\{"([^"]*)"[^}]*?(\d+ x \d+)/g)].map((m) => `${m[1]} ${m[2]}`))], rotation: d.match(/mCurrentOrientation=(\d)/)?.[1], frequency: d.match(/fps=([\d.]+)/)?.[1] } }; }
        case 'window': { const d = await sh('dumpsys', 'window'), act = await sh('dumpsys', 'activity', 'activities').catch(() => ''); return { data: { active_window: d.match(/mCurrentFocus=Window\{\S+ \S+ ([^}]+)\}/)?.[1], application: d.match(/mFocusedApp=.*?([\w.]+\/[\w.$]+)/)?.[1], screen_on: /mAwake=true|screenState=SCREEN_STATE_ON/.test(d) || undefined, locked: /mDreamingLockscreen=true|isKeyguardShowing=true/.test(d), activities: cutList([...new Set([...act.matchAll(/ActivityRecord\{\S+ \S+ ([\w.]+\/[\w.$]+)/g)].map((m) => m[1]))], 200), windows: cutList([...new Set([...d.matchAll(/Window #\d+ Window\{\S+ \S+ ([^}]+)\}/g)].map((m) => m[1]))], 200) } }; }
        case 'ui': {
          const xml = await adb(c, ['exec-out', 'uiautomator', 'dump', '/dev/tty'], { ...o, timeoutMs: 60_000 }), root = xml.match(/<hierarchy[\s\S]*<\/hierarchy>/)?.[0];
          if (!root) throw new InputError(cutText(xml.trim(), 300) || 'Unreadable UI dump.');
          const L: string[] = [], at = (s: string, k: string) => s.match(new RegExp(`\\b${k}="([^"]*)"`))?.[1] ?? '';
          let d = 0;
          for (const m of root.matchAll(/<(\/?)node\b([^>]*?)(\/?)>/g)) { if (m[1]) { d--; continue; } const s = m[2], tx = at(s, 'text') || at(s, 'content-desc'); if (L.length < 1500) L.push(`${'  '.repeat(d)}${at(s, 'class').split('.').pop()}${at(s, 'resource-id') ? ` #${at(s, 'resource-id').split('/').pop()}` : ''}${tx ? ` “${cutText(tx, 120)}”` : ''}${at(s, 'clickable') === 'true' ? ' [clickable]' : ''} ${at(s, 'bounds')}`); if (!m[3]) d++; }
          return { text: L.join('\n') };
        }
        case 'setting': return a.key ? { data: { namespace: a.space, setting: a.key, value: (await sh('settings', 'get', a.space, q1(a.key))).trim() } } : { data: Object.fromEntries((await sh('settings', 'list', a.space)).split('\n').map((l) => l.trim().split('=')).filter((w) => w.length > 1 && (!a.filter || w[0].includes(a.filter))).map((w) => [w[0], cutText(w.slice(1).join('='), 500)])) };
        case 'logcat': return { text: await adb(c, ['logcat', '-d', '-t', String(a.lines), ...(a.filter ? ['-s', q1(a.filter)] : [])], { ...o, max: 8 << 20 }) };
        case 'bugreport': { const f = newFile('the report'); await adb(c, ['bugreport', f], { ...o, timeoutMs: 900_000 }); const real = existsSync(f) ? f : existsSync(`${f}.zip`) ? `${f}.zip` : null; if (!real) throw new InputError('The report was not produced.'); return { data: { file: real, bytes: statSync(real).size }, next: ['open', 'unpack'] }; }
        case 'screenshot': {
          const f = locate(ext('adb'));
          if (!f) throw new InputError('adb not found.');
          const b = await new Promise<Buffer>((res, rej) => { const p = spawn(f, [...(o.serial ? ['-s', o.serial] : []), 'exec-out', 'screencap', '-p'], { windowsHide: true }), l: Buffer[] = [], k = setTimeout(() => { p.kill('SIGKILL'); rej(new InputError('Screenshot: time limit exceeded.')); }, 30_000); p.stdout.on('data', (d) => l.push(d)); p.on('error', rej); p.on('close', () => { clearTimeout(k); res(Buffer.concat(l)); }); });
          if (b.subarray(1, 4).toString() !== 'PNG') throw new InputError('Screenshot failed.');
          return { text: `screenshot ${plural(b.length, 'byte')}`, image: { mime: 'image/png', data: b.toString('base64') } };
        }
        case 'install': { c.session.need('exec', 'installing an application'); return { text: (await adb(c, ['install', ...(a.reinstall ? ['-r'] : []), local()], { ...o, timeoutMs: 600_000 })).trim() }; }
        case 'uninstall': { c.session.need('exec', 'uninstalling an application'); return { text: (await adb(c, ['uninstall', ...(a.keep ? ['-k'] : []), pkg()], { ...o, timeoutMs: 120_000 })).trim() }; }
        case 'start': { c.session.need('exec', 'starting an application'); return { text: (await sh('monkey', '-p', pkg(), '-c', 'android.intent.category.LAUNCHER', '1')).trim().split('\n').slice(-3).join('\n') }; }
        case 'activity': { c.session.need('exec', 'starting an activity'); if (!a.component && !a.intent) throw new InputError('Give component or intent.'); if (a.component && !/^[\w.]+\/[\w.$]+$/.test(a.component)) throw new InputError(`Component refused: ${a.component}`); return { text: (await sh('am', 'start', '-W', ...(a.component ? ['-n', quote(a.component)] : []), ...(a.intent ? ['-a', q1(a.intent)] : []), ...(a.data ? ['-d', quote(on(a.data))] : []))).trim() }; }
        case 'stop': { c.session.need('exec', 'stopping an application'); await sh('am', 'force-stop', pkg()); return { data: { stopped: a.name } }; }
        default: { if (!a.command) throw new InputError('Give command.'); c.session.need('exec', 'a command on the device'); return { text: await adb(c, ['shell', a.command], { ...o, timeoutMs: 120_000 }) }; }
      }
    },
  },
  {
    name: 'process', group: 'runtime', title: 'Processes', desc: 'Local processes: list, loaded modules; windows, ui and ui_action observe or drive the interface of a Windows program (UI Automation); run starts a program and records output, code and duration, capture saves that record, compare sets two records side by side.',
    input: { action: t.oneOf(['list', 'modules', 'run', 'capture', 'compare', 'windows', 'ui', 'ui_action'], 'action', { def: 'list' }), filter: t.str('name (list, ui: regex)'), pid: t.int('process (modules, ui)'), title: t.str('window title (ui)'), id: t.str('AutomationId (ui_action)'), name: t.str('element name (ui_action)'), value: t.str('value to type (ui_action); otherwise the element is invoked'), wait: t.int('milliseconds: watch for changes (ui) or wait for the effect (ui_action)', { min: 0, max: 60_000 }), target: TARGET, args: t.strs('arguments (run, capture)'), input: t.str('text sent to standard input (run, capture)'), cwd: t.str('working folder (run, capture)'), timeout: t.int('seconds (run, capture)', { def: 60 }), out: t.str('JSON file to create (capture)'), other: t.str('second record (compare); the first one is “out”') },
    run: async (a, c) => {
      const win = process.platform === 'win32';
      if (a.action === 'windows') return { data: (await winUi({ mode: 'windows', pid: a.pid, title: a.title }, c.signal)).map((w: any) => ({ title: w.name, pid: w.pid, class: w.cls, frame: w.box })) };
      if (a.action === 'ui') {
        if (!a.pid && !a.title) throw new InputError('Give pid or title.');
        const r = await winUi({ mode: 'tree', pid: a.pid, title: a.title, wait: a.wait ?? 0 }, c.signal), re = a.filter ? new RegExp(a.filter, 'i') : null;
        if (r.before) return { data: { elements: r.after.length, ...uiDiff(r.before, r.after) }, limits: uiLimits(r) };
        return { text: r.after.map(uiLine).filter((l: string) => !re || re.test(l)).join('\n'), limits: uiLimits(r) };
      }
      if (a.action === 'ui_action') {
        if (!a.pid && !a.title) throw new InputError('Give pid or title.');
        if (!a.id && !a.name) throw new InputError('Give id or name.');
        c.session.need('exec', 'an action on a program\'s interface');
        const r = await winUi({ mode: 'act', pid: a.pid, title: a.title, id: a.id, name: a.name, value: a.value, wait: a.wait ?? 600 }, c.signal);
        return { data: { action: `${a.id ? '#' + a.id : a.name}${a.value !== undefined ? ' = ' + a.value : ''}`, ...uiDiff(r.before ?? [], r.after) }, limits: uiLimits(r) };
      }
      if (a.action === 'compare') {
        if (!a.out || !a.other) throw new InputError('Give out (first record) and other (second).');
        const rd = (p: string) => { try { return JSON.parse(readFileSync(c.session.path(p), 'utf8')); } catch (e: any) { throw new InputError(`Unreadable record: ${e.message}`); } }, A = rd(a.out), B = rd(a.other), lines = (x: string, y: string) => { const X = new Set(x.split(/\r?\n/)), Y = new Set(y.split(/\r?\n/)); return { added: cutList([...Y].filter((l) => !X.has(l)), 500), removed: cutList([...X].filter((l) => !Y.has(l)), 500) }; }, files = (x: any) => new Map<string, string>((x.files ?? []).map((f: any) => [f.path, f.sha256])), FA = files(A), FB = files(B);
        return { data: { code: A.code === B.code ? A.code : `${A.code} → ${B.code}`, duration_ms: `${A.duration_ms} → ${B.duration_ms}`, output: lines(A.output, B.output), errors: lines(A.errors, B.errors), files: { added: [...FB.keys()].filter((k) => !FA.has(k)), removed: [...FA.keys()].filter((k) => !FB.has(k)), modified: [...FB].filter(([k, h]) => FA.has(k) && FA.get(k) !== h).map(([k]) => k) } } };
      }
      if (a.action === 'capture') {
        c.session.need('exec', 'starting a program');
        if (!a.out) throw new InputError('Give out (JSON file to create).');
        c.session.need('write', 'the record');
        const dst = c.session.path(a.out);
        const f = realPath(c), cwd = a.cwd ? c.session.path(a.cwd) : undefined, watch = { capped: false, deep: 0, big: new Set<string>(), shut: new Set<string>() }, snap = (): Map<string, string> => { const m = new Map<string, string>(); if (!cwd) return m; const w = (d: string, n: number): void => { for (const e of readdirSync(d, { withFileTypes: true })) { if (m.size > 5000) { watch.capped = true; return; } const q = join(d, e.name); if (e.isDirectory()) { if (n < 8) w(q, n + 1); else watch.deep++; } else if (e.isFile()) { try { const b = readCapped(q, (64 << 20) - 1); if (b) m.set(q, createHash('sha256').update(b).digest('hex')); else watch.big.add(q); } catch { watch.shut.add(q); } } } }; w(cwd, 0); return m; };
        return writeAfter(dst, async () => {
        const before = snap(), r = await run(f, a.args ?? [], { signal: c.signal, timeoutMs: a.timeout * 1000, cwd, input: a.input }), after = snap(), changed = [...after].filter(([k, h]) => before.get(k) !== h);
        const rec = { program: f, sha256: c.target().sha256, arguments: a.args ?? [], date: new Date().toISOString(), code: r.code, duration_ms: Math.round(r.ms), timed_out: r.timedOut, output: r.out, errors: r.err, files: changed.map(([k, h]) => ({ path: k.slice((cwd ?? '').length + 1), sha256: h, created: !before.has(k) })), deleted: [...before.keys()].filter((k) => !after.has(k)).map((k) => k.slice((cwd ?? '').length + 1)), ...(watch.capped || watch.deep || watch.big.size || watch.shut.size ? { watch_limits: [...(watch.capped ? ['more than 5,000 files in the folder: the rest was not watched'] : []), ...(watch.deep ? [`${plural(watch.deep, 'folder')} deeper than 8 levels not watched`] : []), ...(watch.big.size ? [`${plural(watch.big.size, 'file')} over 64 MiB not hashed`] : []), ...(watch.shut.size ? [`${plural(watch.shut.size, 'file')} locked or gone when read: not compared`] : [])] } : {}) };
        return { text: JSON.stringify(rec, null, 1), result: { data: { recording: dst, code: rec.code, duration_ms: rec.duration_ms, output: cutText(r.out, 4000), files: rec.files.length, deleted: rec.deleted.length }, limits: (rec as any).watch_limits ?? [], next: ['process action=compare out=… other=…'] } };
        });
      }
      if (a.action === 'run') { c.session.need('exec', 'starting a program'); const f = realPath(c); const r = await run(f, a.args ?? [], { signal: c.signal, timeoutMs: a.timeout * 1000, cwd: a.cwd ? c.session.path(a.cwd) : undefined, input: a.input }); return { data: { program: f, arguments: a.args ?? [], code: r.code, duration_ms: Math.round(r.ms), timed_out: r.timedOut, output: r.out, errors: r.err } }; }
      if (a.action === 'modules') {
        if (!a.pid) throw new InputError('Give pid.');
        if (win) { const r = await run('tasklist', ['/m', '/fi', `PID eq ${a.pid}`, '/fo', 'csv', '/nh'], { signal: c.signal }); const m = r.out.match(/"([^"]*)","(\d+)","([^"]*)"/); if (!m) throw new InputError('Process not found or access denied.'); return { data: { process: m[1], pid: Number(m[2]), modules: m[3].split(',').map((s) => s.trim()) } }; }
        const maps = readFileSync(`/proc/${a.pid}/maps`, 'utf8');
        return { data: [...new Set([...maps.matchAll(/\s(\/\S+)$/gm)].map((m) => m[1]))] };
      }
      const f = a.filter?.toLowerCase();
      if (win) { const r = await run('tasklist', ['/fo', 'csv', '/nh'], { signal: c.signal }); return { data: [...r.out.matchAll(/^"([^"]*)","(\d+)","([^"]*)","(\d+)","([^"]*)"/gm)].filter((m) => !f || m[1].toLowerCase().includes(f)).map((m) => ({ name: m[1], pid: Number(m[2]), memory: m[5].replace(/[^\dKMko]/g, ' ').trim() })) }; }
      const r = await run('ps', ['-eo', 'pid,comm,args'], { signal: c.signal });
      return { data: r.out.split('\n').slice(1).map((l) => l.trim().match(/^(\d+)\s+(\S+)\s+(.*)$/)).filter((m) => !!m && (!f || m[0].toLowerCase().includes(f))).map((m) => ({ pid: Number(m![1]), name: m![2], command: cutText(m![3], 500) })) };
    },
  },
];
