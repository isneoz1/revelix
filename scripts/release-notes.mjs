// Notes de version tirées du CHANGELOG : la section de la version donnée devient notes.md, et son titre en gras
// (« **Trust and inventory.** ») complète le titre de la publication, écrit dans title.txt.
import { readFileSync, writeFileSync } from 'node:fs';

const v = process.argv[2];
if (!v) throw new Error('Usage : node scripts/release-notes.mjs <version>');
const log = readFileSync(new URL('../CHANGELOG.md', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const start = log.indexOf(`\n## ${v} `);
if (start < 0) throw new Error(`Section « ${v} » absente du CHANGELOG`);
const rest = log.slice(start + 1), end = rest.indexOf('\n## ', 3);
const body = (end < 0 ? rest : rest.slice(0, end)).split('\n').slice(1).join('\n').trim();
const tagline = /^\*\*(.+?)\.?\*\*/m.exec(body)?.[1];
writeFileSync('notes.md', `${body}\n\n---\nVerify the package: \`gh attestation verify revelix-${v}.tgz --repo isneoz1/revelix\` (build provenance signed by GitHub Actions through Sigstore), or compare its SHA-256 with \`revelix-${v}.tgz.sha256\`.\n`);
writeFileSync('title.txt', `Revelix ${v}${tagline ? ` — ${tagline.replace(/^./, (c) => c.toLowerCase())}` : ''}`);
console.log(readFileSync('title.txt', 'utf8'));
