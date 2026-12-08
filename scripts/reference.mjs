// Complete reference of the tools, taken from the registry: docs/REFERENCE.md (npm run docs).
// Each tool: role, MCP profile, requested permissions, parameters (type, default, allowed values, required).
import { writeFileSync } from 'node:fs';
const ROOT = new URL('../', import.meta.url);
const { createRegistry } = await import(new URL('src/app.ts', ROOT).href);
const { GROUPS } = await import(new URL('src/core/registry.ts', ROOT).href);
const reg = createRegistry();
const all = reg.list(() => true).filter((t) => !t.hidden);
const typ = (p) => (p.enum ? p.enum.map((v) => `\`${v}\``).join(' · ') : p.type === 'array' ? `list of ${p.items?.type ?? 'values'}` : p.type ?? 'value');
const out = [
  '# Tool reference',
  '',
  `The ${all.length} tools of Revelix, group by group. Each one is called the same way from an AI (MCP), the command line (\`revelix <tool> <file> --parameter value\`) and the web interface. Document produced by \`npm run docs\` from the registry: it always follows the code.`,
  '',
  '**Legend** — ⭐ in the default MCP profile (the others stay reachable through `find_tools` then `call_tool`, or with `--profile full`) · ⏳ long (progress, cancellable) · ✍️ writes a file or the local database · 🔒 requires a permission (`revelix policy allow …`).',
  '',
  '## Contents',
  '',
];
for (const [g, n] of Object.entries(GROUPS)) { const l = all.filter((t) => t.group === g); if (l.length) out.push(`- [${n}](#${n.toLowerCase().replace(/[^\p{L}\p{N} -]/gu, '').replace(/ /g, '-')}) —${l.map((t) => `[\`${t.name}\`](#${t.name})`).join(', ')}`); }
out.push('');
for (const [g, n] of Object.entries(GROUPS)) {
  const l = all.filter((t) => t.group === g);
  if (!l.length) continue;
  out.push(`## ${n}`, '');
  for (const t of l) {
    const s = reg.schema(t), req = new Set(s.required ?? []), flags = [t.core ? '⭐' : '', t.slow ? '⏳' : '', t.writes ? '✍️' : '', t.perm ? `🔒 ${t.perm}` : ''].filter(Boolean).join(' ');
    out.push(`<a id="${t.name}"></a>`, `### \`${t.name}\` — ${t.title}${flags ? ' ' + flags : ''}`, '', t.desc, '');
    const props = Object.entries(s.properties ?? {});
    if (props.length) {
      out.push('| Parameter | Type | Default | Description |', '|---|---|---|---|');
      for (const [k, p] of props) out.push(`| \`${k}\`${req.has(k) ? ' *(required)*' : ''} | ${typ(p)} | ${p.default !== undefined ? '`' + JSON.stringify(p.default) + '`' : ''} | ${String(p.description ?? '').replace(/[\\|]/g, '\\$&')}${p.minimum !== undefined || p.maximum !== undefined ? ` (${[p.minimum !== undefined ? `min ${p.minimum}` : '', p.maximum !== undefined ? `max ${p.maximum}` : ''].filter(Boolean).join(', ')})` : ''} |`);
      out.push('');
    }
    const ex = props.filter(([k]) => k !== 'target').slice(0, 2).map(([k, p]) => (p.enum ? `--${k} ${p.default ?? p.enum[0]}` : req.has(k) ? `--${k} …` : '')).filter(Boolean).join(' ');
    out.push('```sh', `revelix ${t.name}${props.some(([k]) => k === 'target') ? ' target' : ''}${ex ? ' ' + ex : ''}`, '```', '');
  }
}
writeFileSync(new URL('docs/REFERENCE.md', ROOT), out.join('\n'));
// Short catalog: one line per tool
const cat = ['# Tool catalog', '', 'List produced by `revelix tools`. Detailed help: `revelix help <tool>`; parameters of each tool: [REFERENCE.md](REFERENCE.md).'.replace('rea2', 'revelix'), ''];
for (const [g, n] of Object.entries(GROUPS)) { const l = all.filter((t) => t.group === g); if (l.length) cat.push(`## ${n} (${g})`, ...l.map((t) => `- **${t.name}** — ${t.desc}`), ''); }
writeFileSync(new URL('docs/TOOLS.md', ROOT), cat.join('\n'));
console.log(`docs/REFERENCE.md and docs/TOOLS.md: ${all.length} tools`);
process.exit(0);
