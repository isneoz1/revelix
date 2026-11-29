// Interface en ligne de commande : chaque outil du registre est une commande.
import '../util/env.ts';
import { createRegistry, createSession } from '../app.ts';
import { McpServer, VERSION } from '../mcp/server.ts';
import { GROUPS, type Tool } from '../core/registry.ts';
import { InputError, closest } from '../core/schema.ts';
import { readPolicy, writePolicy, PolicyError, type Permission } from '../core/session.ts';
import { existsSync, statSync } from 'node:fs';

const isTty = process.stdout.isTTY && !process.env.NO_COLOR;
const C = (n: number) => (s: string) => (isTty ? `\x1b[${n}m${s}\x1b[0m` : s);
const bold = C(1), dim = C(2), cyan = C(36), red = C(31), green = C(32);

function parseArgs(tool: Tool, argv: string[]): { args: any; json: boolean; tokens?: number } {
  const args: any = {}, pos: string[] = [];
  let json = false, tokens: number | undefined;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') { json = true; continue; }
    if (a === '--full') { tokens = 10_000_000; continue; }
    const m = a.match(/^--(no-)?([\w-]+)(?:=(.*))?$/s);
    if (m) {
      const k = m[2].replace(/-/g, '_');
      if (k === 'max_tokens') { tokens = Number(m[3] ?? argv[++i]); continue; }
      const f = tool.input[k];
      const push = (v: any) => { if (f?.type === 'array' && args[k] !== undefined) args[k] = [...[args[k]].flat(), v]; else args[k] = f?.type === 'array' && typeof v === 'string' && !v.startsWith('[') ? [v] : v; };
      // Booléen : « --x », « --no-x », « --x=false », et aussi « --x true » / « --x non » (valeur explicite à la suite)
      const yn = (s: string | undefined) => (s === undefined ? undefined : /^(true|yes|oui|1|on)$/i.test(s) ? true : /^(false|no|non|0|off)$/i.test(s) ? false : undefined);
      if (m[1]) args[k] = false; else if (m[3] !== undefined) push(f?.type === 'boolean' ? yn(m[3]) ?? m[3] : m[3]); else if (f?.type === 'boolean') { const v = yn(argv[i + 1]); if (v !== undefined) i++; args[k] = v ?? true; }
      else { if (i + 1 >= argv.length) throw new InputError(`« --${m[2]} » attend une valeur.`); push(argv[++i]); }
    } else pos.push(a);
  }
  // Données fournies directement (--data) : pas de cible, le premier argument va au premier paramètre obligatoire.
  const order = [...(tool.input.path && !tool.input.path.opt ? ['path'] : tool.input.target && !(tool.input.data && args.data !== undefined) ? ['target'] : []), ...Object.entries(tool.input).filter(([k, f]) => !f.opt && k !== 'path').map(([k]) => k)];
  const rest = Object.keys(tool.input).filter((k) => !order.includes(k));
  for (const k of [...order, ...rest]) { if (!pos.length) break; if (args[k] !== undefined) continue; const f = tool.input[k]; if (f.type === 'array') { args[k] = pos.splice(0); } else if (f.type === 'boolean') continue; else args[k] = pos.shift(); }
  if (pos.length) throw new InputError(`Argument en trop : ${pos.join(' ')}`);
  return { args, json, tokens };
}
function toolHelp(t: Tool): string {
  return `${bold('revelix ' + t.name)} — ${t.title}\n${t.desc}\n\n${Object.entries(t.input).map(([k, f]) => `  --${k.padEnd(16)} ${f.desc}${f.enum ? ` {${f.enum.join(' | ')}}` : ''}${f.def !== undefined ? dim(` (défaut : ${JSON.stringify(f.def)})`) : f.opt ? '' : cyan(' (obligatoire)')}`).join('\n')}\n\n  --json  sortie JSON    --full  sans limite de longueur`;
}

export async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  if (cmd === '--version' || cmd === '-v' || cmd === 'version') { console.log(`Revelix ${VERSION}`); return 0; }
  const reg = createRegistry();
  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') {
    if (rest[0]) { console.log(toolHelp(reg.get(rest[0]))); return 0; }
    console.log(`${bold('Revelix')} — rétro-ingénierie universelle\n\n${bold('Utilisation')}\n  revelix <fichier>                          ouvre et résume le fichier, avec la suite conseillée\n  revelix <outil> <fichier> [arguments]      ex. revelix decompile app.exe main\n  revelix help <outil>                       aide d’un outil\n  revelix mcp [--http] [--profile full]      serveur MCP pour une IA\n  revelix ui                                 interface web locale\n  revelix setup [client] [--write]           configure Claude Code, Cursor, VS Code…\n  revelix policy [allow|deny] <droit>        exec, network, device, write\n  revelix doctor                             vérifie l’installation\n`);
    for (const [g, n] of Object.entries(GROUPS)) { const l = reg.list((t) => t.group === g); if (l.length) console.log(`${bold(n)}\n${l.map((t) => `  ${cyan(t.name.padEnd(20))} ${t.desc.length > 100 ? t.desc.slice(0, 97) + '…' : t.desc}`).join('\n')}\n`); }
    return 0;
  }
  if (cmd === 'mcp') {
    const session = createSession();
    const pi = rest.indexOf('--profile');
    const srv = new McpServer(reg, session, pi >= 0 ? rest[pi + 1] : undefined);
    if (rest.includes('--http')) { const { serveHttp } = await import('../ui/http.ts'); await serveHttp(srv, reg, session, { port: Number(process.env.REVELIX_PORT) || 7332, open: false }); return -1; }
    await srv.stdio();
    return 0;
  }
  if (cmd === 'ui') { const session = createSession(); const { serveHttp } = await import('../ui/http.ts'); await serveHttp(new McpServer(reg, session, 'full'), reg, session, { port: Number(process.env.REVELIX_PORT) || 7332, open: !rest.includes('--no-open') }); return -1; }
  if (cmd === 'policy') {
    const p = readPolicy();
    if (rest[0] === 'allow' || rest[0] === 'deny') { const k = rest[1] as Permission; if (!['exec', 'network', 'device', 'write'].includes(k)) throw new InputError('Droit attendu : exec, network, device ou write.'); p[k] = rest[0] === 'allow'; writePolicy(p); }
    console.log(Object.entries(p).map(([k, v]) => `  ${k.padEnd(10)} ${Array.isArray(v) ? v.join(', ') || '(tous les dossiers)' : v ? green('autorisé') : red('interdit')}`).join('\n'));
    return 0;
  }
  if (cmd === 'setup') { const { setup } = await import('./setup.ts'); return setup(rest); }
  if (cmd === 'doctor') { const { doctor } = await import('./doctor.ts'); return doctor(); }
  // Le plus simple : « revelix fichier » ouvre et résume le fichier (un dossier : identification de tout son contenu)
  if (!reg.tools.has(cmd) && existsSync(cmd)) return main([statSync(cmd).isDirectory() ? 'identify' : 'open', cmd, ...rest]);
  if (!reg.tools.has(cmd)) { const c = closest(cmd, [...reg.tools.keys(), 'mcp', 'ui', 'policy', 'setup', 'doctor', 'help'], 4); console.error(red(`Commande inconnue : ${cmd}`) + (c ? ` — vouliez-vous dire « ${c} » ?` : '') + '\nVoir : revelix help'); return 2; }
  const tool = reg.get(cmd);
  if (rest.includes('--help') || rest.includes('-h')) { console.log(toolHelp(tool)); return 0; }
  const { args, json, tokens } = parseArgs(tool, rest);
  const session = createSession();
  const ac = new AbortController();
  process.once('SIGINT', () => ac.abort());
  try {
    const r = await reg.call(cmd, args, session, { signal: ac.signal, progress: (d, t, m) => { if (process.stderr.isTTY) process.stderr.write(`\r\x1b[K${dim(`${d}/${t} ${m}`.slice(0, 100))}`); } });
    if (process.stderr.isTTY && tool.slow) process.stderr.write('\r\x1b[K');
    if (json) console.log(JSON.stringify({ ok: true, tool: cmd, evidence: r.evidence, ms: Math.round(r.ms), data: r.out.data ?? r.out.text, limits: r.out.limits, next: r.out.next }, (_k, v) => (typeof v === 'bigint' ? '0x' + v.toString(16) : v), 1));
    else console.log(reg.format(r, tokens ?? 50_000).text);
    return 0;
  } finally { session.dispose(); }
}

export async function run(argv: string[]) {
  try {
    const code = await main(argv);
    if (code >= 0) process.exit(code);
  } catch (e: any) {
    const soft = e instanceof InputError || e instanceof PolicyError;
    if (argv.includes('--json')) console.log(JSON.stringify({ ok: false, error: e.message }));
    else console.error(red('Erreur : ') + e.message + (!process.env.REVELIX_DEBUG || (soft && !e.cause) ? '' : `\n${(e.cause ?? e).stack}`));
    process.exit(soft ? 2 : 1);
  }
}
