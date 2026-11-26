// Configure les clients MCP. Par défaut, montre seulement ce qui serait écrit ; --write l'applique.
import { existsSync, mkdirSync, readFileSync, writeFileSync, copyFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { packageRoot } from '../util/paths.ts';
import { InputError } from '../core/schema.ts';

interface Client { id: string; name: string; file: string; key: string; kind: 'json' | 'toml'; shape?: (e: Entry) => any; project?: boolean }
interface Entry { command: string; args: string[] }
const H = homedir(), AD = process.env.APPDATA ?? join(H, 'AppData', 'Roaming'), MAC = join(H, 'Library', 'Application Support'), XDG = process.env.XDG_CONFIG_HOME ?? join(H, '.config');
const os = (w: string, m: string, l: string) => (process.platform === 'win32' ? w : process.platform === 'darwin' ? m : l);

export function clients(cwd = process.cwd()): Client[] {
  return [
    { id: 'project', name: 'Projet courant (.mcp.json)', file: join(cwd, '.mcp.json'), key: 'mcpServers', kind: 'json', project: true },
    { id: 'claude', name: 'Claude Code (utilisateur)', file: join(H, '.claude.json'), key: 'mcpServers', kind: 'json', shape: (e) => ({ type: 'stdio', ...e }) },
    { id: 'claude-desktop', name: 'Claude Desktop', file: os(join(AD, 'Claude', 'claude_desktop_config.json'), join(MAC, 'Claude', 'claude_desktop_config.json'), join(XDG, 'Claude', 'claude_desktop_config.json')), key: 'mcpServers', kind: 'json' },
    { id: 'cursor', name: 'Cursor', file: join(H, '.cursor', 'mcp.json'), key: 'mcpServers', kind: 'json' },
    { id: 'vscode', name: 'VS Code (dossier courant)', file: join(cwd, '.vscode', 'mcp.json'), key: 'servers', kind: 'json', shape: (e) => ({ type: 'stdio', ...e }), project: true },
    { id: 'windsurf', name: 'Windsurf', file: join(H, '.codeium', 'windsurf', 'mcp_config.json'), key: 'mcpServers', kind: 'json' },
    { id: 'gemini', name: 'Gemini CLI', file: join(H, '.gemini', 'settings.json'), key: 'mcpServers', kind: 'json' },
    { id: 'codex', name: 'Codex CLI', file: join(H, '.codex', 'config.toml'), key: 'mcp_servers', kind: 'toml' },
    { id: 'opencode', name: 'OpenCode', file: join(XDG, 'opencode', 'opencode.json'), key: 'mcp', kind: 'json', shape: (e) => ({ type: 'local', command: [e.command, ...e.args], enabled: true }) },
    { id: 'zed', name: 'Zed', file: os(join(AD, 'Zed', 'settings.json'), join(XDG, 'zed', 'settings.json'), join(XDG, 'zed', 'settings.json')), key: 'context_servers', kind: 'json', shape: (e) => ({ source: 'custom', command: e.command, args: e.args }) },
    { id: 'cline', name: 'Cline (VS Code)', file: os(join(AD, 'Code', 'User', 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json'), join(MAC, 'Code', 'User', 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json'), join(XDG, 'Code', 'User', 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json')), key: 'mcpServers', kind: 'json' },
    { id: 'lmstudio', name: 'LM Studio', file: join(H, '.lmstudio', 'mcp.json'), key: 'mcpServers', kind: 'json' },
  ];
}
export const entry = (): Entry => ({ command: process.execPath, args: [join(packageRoot(), 'bin', 'revelix.mjs'), 'mcp'] });
/** JSON tolérant : commentaires et virgules finales (VS Code, Zed). */
function lenient(s: string): any {
  try { return JSON.parse(s); } catch { /* avec commentaires */ }
  let out = '', q = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (q) { out += ch; if (ch === '\\') out += s[++i] ?? ''; else if (ch === '"') q = false; continue; }
    if (ch === '"') { q = true; out += ch; } else if (ch === '/' && s[i + 1] === '/') { while (i < s.length && s[i] !== '\n') i++; out += '\n'; } else if (ch === '/' && s[i + 1] === '*') { i = s.indexOf('*/', i + 2) + 1; if (i <= 0) break; } else out += ch;
  }
  return JSON.parse(out.replace(/,(\s*[}\]])/g, '$1'));
}
export function merged(c: Client, e: Entry): { before: string; after: string; commented: boolean } {
  const before = existsSync(c.file) ? readFileSync(c.file, 'utf8') : '';
  if (c.kind === 'toml') {
    const block = `[mcp_servers.revelix]\ncommand = ${JSON.stringify(e.command)}\nargs = ${JSON.stringify(e.args)}\n`;
    // L'entrée de l'ancien nom (rea2) est remplacée, pas doublée
    const rest = before.replace(/(^|\n)\[mcp_servers\.(?:revelix|rea2)\][^\n]*\n(?:(?!\[)[^\n]*\n?)*/g, '$1').trimEnd();
    return { before, after: (rest ? rest + '\n\n' : '') + block, commented: false };
  }
  const commented = (() => { try { JSON.parse(before || '{}'); return false; } catch { return true; } })();
  const j = before.trim() ? lenient(before) : {};
  const { rea2: _old, ...others } = (j[c.key] ?? {}) as Record<string, unknown>;
  j[c.key] = { ...others, revelix: c.shape ? c.shape(e) : e };
  return { before, after: JSON.stringify(j, null, 2) + '\n', commented };
}
export async function setup(rest: string[]): Promise<number> {
  const write = rest.includes('--write'), ids = rest.filter((x) => !x.startsWith('-')), all = clients();
  if (!ids.length) {
    console.log(`Clients pris en charge :\n${all.map((c) => `  ${c.id.padEnd(16)} ${c.name.padEnd(28)} ${existsSync(c.file) ? 'présent' : '—'}  ${c.file}`).join('\n')}\n\nAperçu : revelix setup <client>      Écriture : revelix setup <client> --write\n\nConfiguration générique :\n${JSON.stringify({ mcpServers: { revelix: entry() } }, null, 2)}`);
    return 0;
  }
  for (const id of ids) {
    const c = all.find((x) => x.id === id);
    if (!c) throw new InputError(`Client inconnu « ${id} ». Choix : ${all.map((x) => x.id).join(', ')}`);
    const m = merged(c, entry());
    if (m.before === m.after) { console.log(`${c.name} : déjà configuré (${c.file})`); continue; }
    if (!write) {
      const block = c.kind === 'toml' ? m.after.slice(m.after.lastIndexOf('[mcp_servers.revelix]')) : JSON.stringify({ [c.key]: { revelix: c.shape ? c.shape(entry()) : entry() } }, null, 2);
      console.log(`${c.name} — ${c.file}\nSera ajouté :\n${block}\n(rien n’a été écrit ; relancer avec --write)`);
      continue;
    }
    if (m.commented) { console.log(`${c.name} : ${c.file} contient des commentaires JSON ; ajoutez vous-même l’entrée pour ne pas les perdre :\n${JSON.stringify({ [c.key]: { revelix: c.shape ? c.shape(entry()) : entry() } }, null, 2)}`); continue; }
    mkdirSync(dirname(c.file), { recursive: true });
    if (m.before) { const bak = `${c.file}.revelix-${new Date().toISOString().replace(/[:.]/g, '-')}.bak`; copyFileSync(c.file, bak); console.log(`copie de sauvegarde : ${bak}`); }
    writeFileSync(c.file, m.after);
    console.log(`${c.name} : configuré (${c.file}). Redémarrez le client.`);
  }
  return 0;
}
