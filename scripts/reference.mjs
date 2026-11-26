// Référence complète des outils, tirée du registre : docs/REFERENCE.md (npm run docs).
// Chaque outil : rôle, profil MCP, droits demandés, paramètres (type, défaut, valeurs admises, obligatoire).
import { writeFileSync } from 'node:fs';
const ROOT = new URL('../', import.meta.url);
const { createRegistry } = await import(new URL('src/app.ts', ROOT).href);
const { GROUPS } = await import(new URL('src/core/registry.ts', ROOT).href);
const reg = createRegistry();
const all = reg.list(() => true).filter((t) => !t.hidden);
const typ = (p) => (p.enum ? p.enum.map((v) => `\`${v}\``).join(' · ') : p.type === 'array' ? `liste de ${p.items?.type ?? 'valeurs'}` : p.type ?? 'valeur');
const out = [
  '# Référence des outils',
  '',
  `Les ${all.length} outils de Revelix, groupe par groupe. Chacun s'appelle de la même façon depuis une IA (MCP), la ligne de commande (\`revelix <outil> <fichier> --paramètre valeur\`) et l'interface web. Document produit par \`npm run docs\` à partir du registre : il suit toujours le code.`,
  '',
  '**Légende** — ⭐ présent dans le profil MCP par défaut (les autres restent joignables par `find_tools` puis `call_tool`, ou avec `--profile full`) · ⏳ long (progression, annulable) · ✍️ écrit un fichier ou la base locale · 🔒 demande un droit (`revelix policy allow …`).',
  '',
  '## Sommaire',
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
      out.push('| Paramètre | Type | Défaut | Description |', '|---|---|---|---|');
      for (const [k, p] of props) out.push(`| \`${k}\`${req.has(k) ? ' *(obligatoire)*' : ''} | ${typ(p)} | ${p.default !== undefined ? '`' + JSON.stringify(p.default) + '`' : ''} | ${String(p.description ?? '').replace(/\|/g, '\\|')}${p.minimum !== undefined || p.maximum !== undefined ? ` (${[p.minimum !== undefined ? `min ${p.minimum}` : '', p.maximum !== undefined ? `max ${p.maximum}` : ''].filter(Boolean).join(', ')})` : ''} |`);
      out.push('');
    }
    const ex = props.filter(([k]) => k !== 'target').slice(0, 2).map(([k, p]) => (p.enum ? `--${k} ${p.default ?? p.enum[0]}` : req.has(k) ? `--${k} …` : '')).filter(Boolean).join(' ');
    out.push('```sh', `revelix ${t.name}${props.some(([k]) => k === 'target') ? ' cible' : ''}${ex ? ' ' + ex : ''}`, '```', '');
  }
}
writeFileSync(new URL('docs/REFERENCE.md', ROOT), out.join('\n'));
// Catalogue court : une ligne par outil
const cat = ['# Catalogue des outils', '', 'Liste produite par `rea2 tools`. Aide détaillée : `revelix help <outil>` ; paramètres de chaque outil : [REFERENCE.md](REFERENCE.md).'.replace('rea2', 'revelix'), ''];
for (const [g, n] of Object.entries(GROUPS)) { const l = all.filter((t) => t.group === g); if (l.length) cat.push(`## ${n} (${g})`, ...l.map((t) => `- **${t.name}** — ${t.desc}`), ''); }
writeFileSync(new URL('docs/OUTILS.md', ROOT), cat.join('\n'));
console.log(`docs/REFERENCE.md et docs/OUTILS.md : ${all.length} outils`);
process.exit(0);
