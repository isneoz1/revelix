// Release notes taken from the CHANGELOG: the section of the given version becomes notes.md, and its bold title
// (“**Trust and inventory.**”) completes the title of the release, written to title.txt. The title is kept as
// written: lowering its first letter would also lower a name (“Revelix is now Opsis”).
import { readFileSync, writeFileSync } from 'node:fs';

const v = process.argv[2];
if (!v) throw new Error('Usage: node scripts/release-notes.mjs <version>');
const log = readFileSync(new URL('../CHANGELOG.md', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const start = log.indexOf(`\n## ${v} `);
if (start < 0) throw new Error(`Section “${v}” missing from the CHANGELOG`);
const rest = log.slice(start + 1), end = rest.indexOf('\n## ', 3);
const body = (end < 0 ? rest : rest.slice(0, end)).split('\n').slice(1).join('\n').trim();
const tagline = /^\*\*(.+?)\.?\*\*/m.exec(body)?.[1];
writeFileSync('notes.md', `${body}\n\n---\nVerify the package: \`gh attestation verify opsis-${v}.tgz --repo isneoz1/opsis\` (build provenance signed by GitHub Actions through Sigstore), or compare its SHA-256 with \`opsis-${v}.tgz.sha256\`.\n`);
writeFileSync('title.txt', `Opsis ${v}${tagline ? ` — ${tagline}` : ''}`);
console.log(readFileSync('title.txt', 'utf8'));
