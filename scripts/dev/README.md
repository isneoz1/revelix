# Vérificateurs de développement

Outils de contrôle qualité, à lancer depuis la racine du dépôt. Les fichiers à éprouver se passent en argument et ne sont jamais modifiés ; les données d'essai vont dans le dossier temporaire du système.

| Script | Rôle | Exemple |
|---|---|---|
| `typefuzz.ts` | Données hostiles pour chacun des types reconnus : ni blocage, ni explosion mémoire, ni erreur interne. | `node --max-old-space-size=1200 scripts/dev/typefuzz.ts 42 12` |
| `toolfuzz.ts` | Fichiers abîmés au hasard puis passés aux outils (`fichier=>outil:vue:{json}`) : un message clair est admis, une erreur interne non. | `node scripts/dev/toolfuzz.ts 7 30 "lib.so=>functions=>strings"` |
| `fuzz2.ts`, `fuzz3.ts` | Mutations aléatoires des lecteurs d’archives et de formats sur les fichiers d’un dossier. | `node scripts/dev/fuzz2.ts 1 dossier` ; `node scripts/dev/fuzz3.ts 1 200 dossier` |
| `errstat.mjs` | Décompile toutes les fonctions d'un binaire : échecs et avertissements regroupés. | `node scripts/dev/errstat.mjs app.exe` |
| `anstat.mjs` | Mesures de l'analyse : fonctions, couverture, appels, tables de sauts, sauts non résolus. | `node scripts/dev/anstat.mjs app.exe` |
| `loss.ts` | Tout ce que le bytecode appelle, écrit ou cite doit se retrouver dans le texte décompilé (`java`, `wasm`, `hermes`, `beam`, `py`). | `node scripts/dev/loss.ts py 10 module.pyc` |
| `netloss.ts` | Même contrôle pour le C# décompilé depuis l’IL .NET (le premier nombre : exemples affichés). | `node scripts/dev/netloss.ts 10 lib.dll` |
| `ruststat.mjs` | Niveau atteint par le décompilateur Rust (complet, partiel, secours) sur un binaire. | `node scripts/dev/ruststat.mjs app` |
| `mcptest.mjs` | Protocole MCP de bout en bout : catalogue, appels, annulation, 30 appels simultanés, erreurs. | `node scripts/dev/mcptest.mjs` |

Les essais automatiques complets : `npm test`.
