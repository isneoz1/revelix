// Génère docs/i18n/README.<langue>.md : présentation courte de Revelix dans chaque langue, à partir d'un seul modèle
// (commandes et liens identiques partout). Les textes sont des traductions assistées par IA ; le README anglais fait foi.
// Usage : node scripts/i18n.mjs
import { writeFileSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const T = JSON.parse(readFileSync(join(ROOT, 'docs', 'i18n', 'strings.json'), 'utf8'));
const version = readFileSync(join(ROOT, 'src', 'core', 'version.ts'), 'utf8').match(/VERSION = '([^']+)'/)?.[1] ?? '';
const tools = (readFileSync(join(ROOT, 'docs', 'OUTILS.md'), 'utf8').match(/^- \*\*[a-z_0-9]+\*\* — /gm) ?? []).length;
const langs = Object.keys(T);
const bar = (cur) => ['<p align="center">🌐 ', [`<a href="../../README.md">English</a>`, `<a href="../../README.fr.md">Français</a>`, ...langs.map((c) => c === cur ? `<b>${T[c].name}</b>` : `<a href="README.${c}.md">${T[c].name}</a>`)].join(' · '), '</p>'].join('');
mkdirSync(join(ROOT, 'docs', 'i18n'), { recursive: true });
for (const c of langs) {
  const t = T[c], rtl = t.rtl ? ' dir="rtl"' : '';
  const md = `<!-- Fichier généré par scripts/i18n.mjs à partir de docs/i18n/strings.json : modifier ces fichiers-là. -->
<p align="center"><img src="../media/banner.svg" alt="Revelix" width="100%"></p>

${bar(c)}

<div${rtl}>

# Revelix

**${t.tagline}**

${t.intro}

${t.created.replace('isneoz1', '[isneoz1](https://github.com/isneoz1)')} · ${t.version} ${version} · ${tools} ${t.tools}

> ${t.note}

## ${t.h_quick}

${t.requires}

</div>

\`\`\`sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # ${t.c_doctor}
node bin/revelix.mjs app.exe         # ${t.c_open}
node bin/revelix.mjs ui              # ${t.c_ui}
\`\`\`

<div${rtl}>

${t.global} \`npm install -g github:isneoz1/revelix\`

## ${t.h_ai}

</div>

\`\`\`sh
revelix setup                    # ${t.c_setup}
revelix setup claude --write     # ${t.c_write}
\`\`\`

<div${rtl}>

${t.ai_text}

## ${t.h_what}

${t.what.map((x) => `- ${x}`).join('\n')}

## ${t.h_limits}

${t.limits}

## ${t.h_more}

- [${t.l_en}](../../README.md) · [${t.l_fr}](../../README.fr.md)
- [${t.l_site}](https://isneoz1.github.io/revelix/)
- [${t.l_tools}](../REFERENCE.md) · [MCP](../MCP.md) · [${t.l_contrib}](../../CONTRIBUTING.md)

${t.star}

</div>
`;
  writeFileSync(join(ROOT, 'docs', 'i18n', `README.${c}.md`), md);
}
// Barre des langues des deux README principaux (entre les marqueurs)
const line = (prefix) => `<!-- langues -->\n<p align="center">🌐 ${[`<a href="${prefix}README.md">English</a>`, `<a href="${prefix}README.fr.md">Français</a>`, ...langs.map((c) => `<a href="${prefix}docs/i18n/README.${c}.md">${T[c].name}</a>`)].join(' · ')}</p>\n<!-- /langues -->`;
for (const f of ['README.md', 'README.fr.md']) {
  const p = join(ROOT, f), s = readFileSync(p, 'utf8');
  if (!/<!-- langues -->[\s\S]*?<!-- \/langues -->/.test(s)) throw new Error(`${f} : marqueurs <!-- langues --> absents`);
  writeFileSync(p, s.replace(/<!-- langues -->[\s\S]*?<!-- \/langues -->/, line('')));
}
console.log(`${langs.length} langues générées (plus l'anglais et le français) : ${langs.join(', ')}`);
