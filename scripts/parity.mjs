// Parity table: docs/parity.txt → docs/PARITY.md (node scripts/parity.mjs)
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

/** @param {string} s @returns {any[]} */
export function parityRows(s) {
  return s.split(/\r?\n/).filter((l) => l && !l.startsWith('#')).map((l) => {
    const m = l.match(/^(\w+) ([=~-])\s*(.*)$/);
    if (!m) throw new Error(`Unreadable line: ${l}`);
    const to = m[3] ? m[3].split(/, (?![^(]*\))/).map((x) => { const w = x.replace(/\(.*?\)/g, '').trim().split(/\s+/), args = {}; for (const k of w.slice(1)) { const [a, v] = k.split('='); args[a] = v; } const note = x.match(/\((.*?)\)/)?.[1]; return { tool: w[0], args, text: x, note }; }) : [];
    return { name: m[1], kind: m[2], to };
  });
}
/** @param {any[]} rows @returns {string} */
export function parityMarkdown(rows) {
  const n = (k) => rows.filter((r) => r.kind === k).length;
  const line = (r) => `| \`${r.name}\` | ${r.kind === '-' ? 'not carried over' : `${r.kind === '~' ? 'indirect: ' : ''}${r.to.map((t) => `\`${t.text.replace(/\s*\(.*?\)/, '')}\`${t.note ? ` (${t.note})` : ''}`).join(', ')}`} |`;
  return `# Parity with REA 6.10.1 and 7.0.0

Each tool of the original REA (${rows.length}: the 263 of version 6.10.1 and the 11 added by 7.0.0) and what replaces it in Revelix. Table checked by \`tests/parity.test.ts\`: the tools, views and actions cited exist.

- carried over natively: ${n('=')}
- reachable through federation or an installed external software: ${n('~')}
- not carried over: ${n('-')} (Cutter sessions, agentenv build machines)

The tools that are not carried over or indirect stay usable by mounting the original REA: \`federate\` (action \`add\`), if the software they need (JEB, Cutter, agentenv…) is installed.

| Original tool | Revelix |
|---|---|
${rows.map(line).join('\n')}
`;
}
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const d = join(fileURLToPath(new URL('..', import.meta.url)), 'docs');
  const rows = parityRows(readFileSync(join(d, 'parity.txt'), 'utf8'));
  writeFileSync(join(d, 'PARITY.md'), parityMarkdown(rows));
  console.log(`${rows.length} tools → docs/PARITY.md`);
}
