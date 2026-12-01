// Table de parité : docs/parite.txt → docs/PARITE.md (node scripts/parity.mjs)
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

/** @param {string} s @returns {any[]} */
export function parityRows(s) {
  return s.split(/\r?\n/).filter((l) => l && !l.startsWith('#')).map((l) => {
    const m = l.match(/^(\w+) ([=~-])\s*(.*)$/);
    if (!m) throw new Error(`Ligne illisible : ${l}`);
    const to = m[3] ? m[3].split(/, (?![^(]*\))/).map((x) => { const w = x.replace(/\(.*?\)/g, '').trim().split(/\s+/), args = {}; for (const k of w.slice(1)) { const [a, v] = k.split('='); args[a] = v; } const note = x.match(/\((.*?)\)/)?.[1]; return { tool: w[0], args, text: x, note }; }) : [];
    return { name: m[1], kind: m[2], to };
  });
}
/** @param {any[]} rows @returns {string} */
export function parityMarkdown(rows) {
  const n = (k) => rows.filter((r) => r.kind === k).length;
  const line = (r) => `| \`${r.name}\` | ${r.kind === '-' ? 'non repris' : `${r.kind === '~' ? 'indirect : ' : ''}${r.to.map((t) => `\`${t.text.replace(/\s*\(.*?\)/, '')}\`${t.note ? ` (${t.note})` : ''}`).join(', ')}`} |`;
  return `# Parité avec REA 6.10.1 et 7.0.0

Chaque outil de REA d'origine (${rows.length} : les 263 de la version 6.10.1 et les 11 ajoutés par la 7.0.0) et ce qui le remplace dans Revelix. Table vérifiée par \`tests/parity.test.ts\` : les outils, vues et actions cités existent.

- repris nativement : ${n('=')}
- accessibles par la fédération ou un logiciel externe installé : ${n('~')}
- non repris : ${n('-')} (sessions Cutter, machines de construction agentenv)

Les outils non repris ou indirects restent utilisables en montant REA d'origine : \`federate\` (action \`add\`), si les logiciels qu'ils demandent (JEB, Cutter, agentenv…) sont installés.

| Outil d'origine | Revelix |
|---|---|
${rows.map(line).join('\n')}
`;
}
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const d = join(fileURLToPath(new URL('..', import.meta.url)), 'docs');
  const rows = parityRows(readFileSync(join(d, 'parite.txt'), 'utf8'));
  writeFileSync(join(d, 'PARITE.md'), parityMarkdown(rows));
  console.log(`${rows.length} outils → docs/PARITE.md`);
}
