# Revelix

Plateforme de rétro-ingénierie qui tient dans un seul paquet Node.js : décompilateur natif pour 137 spécifications de processeur, décompilateur Rust, .NET, Java, Android, Python, WebAssembly, Flash, Hermes, Lua, Erlang, Ethereum, bitcode LLVM, nuanceurs graphiques, et plusieurs centaines de formats de fichiers.

La même boîte à outils s'utilise de trois façons :

- **serveur MCP** pour une IA (Claude Code, Cursor, VS Code…) ;
- **ligne de commande** `revelix` ;
- **interface web** locale.

Aucun Java, Python, compilateur ni service distant n'est nécessaire. Les moteurs (Ghidra, Vineflower, Z3, YARA-X…) sont embarqués en WebAssembly ou en JavaScript. Rien n'est exécuté ni envoyé sur le réseau sans autorisation.

Projet indépendant, inspiré de [REA](https://github.com/morluto/rea) (MIT). La correspondance avec ses 263 outils est dans [docs/PARITE.md](docs/PARITE.md).

## Installation

Node.js 22.18 ou plus récent.

```sh
npm install
node scripts/build.mjs      # facultatif : démarrage plus rapide (0,1 s)
node bin/revelix.mjs doctor    # vérifie les moteurs
```

Pour disposer de la commande `revelix` partout : `npm link`.

## Premiers pas

```sh
revelix open app.exe                       # identité et étapes conseillées
revelix functions app.exe --sort size      # fonctions
revelix decompile app.exe main             # pseudo-C
revelix rust_info app.exe                  # rustc, crates, versions
revelix rust_decompile app.exe ma_crate::run
revelix rust_project app.exe --out sortie  # tout le code du projet en Rust
revelix dotnet lib.dll --view type --name Espace.Classe
revelix android app.apk --view manifest
revelix unpack firmware.bin                # contenu d'une archive, d'une image, d'un micrologiciel
revelix extract_firmware firmware.bin --out sortie
revelix decode fichier                     # tout format de données
revelix call_args app.exe GetProcAddress   # ce que reçoit chaque appel d'une API
revelix read app.exe 0x140000000 --type IMAGE_DOS_HEADER   # mémoire lue selon un type C
revelix cpu_guess dump.bin                 # processeur d'un code brut, puis open --lang
revelix stack_strings app.exe              # chaînes construites sur la pile
revelix xor_search app.exe                 # texte masqué par XOR ou addition d'un octet
revelix export_names app.exe --format idapython   # noms et commentaires vers IDA, Ghidra, x64dbg…
revelix help <outil>                       # aide d'un outil
revelix tools                              # catalogue complet
```

## Avec une IA (MCP)

Le fichier `.mcp.json` du projet suffit pour Claude Code ouvert dans ce dossier. Ailleurs :

```sh
revelix setup                  # montre la configuration de chaque client détecté
revelix setup claude --write   # l'écrit (une copie de l'ancien fichier est gardée)
```

Le serveur présente 45 outils essentiels, plus `find_tools` et `call_tool` pour atteindre les autres : le catalogue reste petit. `revelix mcp --profile full` les montre tous ; `revelix mcp --http` ouvre un point d'accès HTTP local protégé par jeton.

## Interface web

`revelix ui` ouvre une interface locale : arbre des fonctions ou des classes, pseudo-C, Rust, assembleur, graphes, références, chaînes, hexadécimal, annotations, et tous les outils.

## Ce qui est couvert

| Domaine | Contenu |
|---|---|
| Natif | PE, ELF, Mach-O, COFF, bibliothèques statiques, DOS, NE, LE, Amiga, Mac classique, consoles, micrologiciels (Cortex-M, ESP32, RP2040…) ; désassemblage, pseudo-C, p-code, graphes, références, types, PDB, DWARF, dSYM, Go, RTTI C++, Objective-C, Swift |
| Rust | version de rustc, crates, positions source, fonctions par origine, traduction en Rust vérifiée, projet complet ; aussi pour WebAssembly et les rlib |
| Langages gérés | .NET (C#, IL, PDB portables), Java/Kotlin, DEX/smali, Python 2.7 à 3.14, WebAssembly, Hermes, Lua 5.1 à 5.4 et LuaJIT, BEAM, EVM, IL2CPP, Dart (instantanés), V8 (en-têtes), bitcode LLVM, Flash ActionScript 3 |
| Formats | archives (ZIP, 7z, RAR, TAR, CAB, NSIS, UPX, MSI…), disques virtuels, systèmes de fichiers (ext, XFS, F2FS, FAT, exFAT, NTFS, HFS+, APFS, SquashFS, EROFS, UBIFS…), images Android et Apple, micrologiciels de constructeurs, documents Office et PDF, SQLite, Parquet, Avro, ORC, Arrow, HDF5, registre et journaux Windows, médias, polices, clés, modèles d'IA |
| Graphique | SPIR-V (désassemblage et GLSL reconstitué), DXBC (SM4/SM5), DXIL, Metal, CUDA, AMD |
| Mobile | APK (manifeste, ressources, signatures, JNI), IPA, NIB, Assets.car, HarmonyOS |
| Web | JavaScript (débundlage, désobfuscation sans exécution, graphe), HAR, mitmproxy, Fiddler, qlog, OpenAPI, navigateur en direct (DevTools), Electron |
| Réseau et matériel | pcap, Bluetooth HCI, protobuf, 23 décodeurs de signaux logiques (UART, I²C, SPI, CAN, USB…) |
| Analyse | émulation, solveur Z3, YARA, constantes de chiffrement, comparaison de versions, transfert de noms, couverture, recherche de fonctions semblables |
| Défense | protections compilées, secrets et traces laissés dans une version livrée |
| Traçabilité | preuves identifiées par empreinte, questions ouvertes, export, import, comparaison, vérification d'attentes |

## Droits

Tout ce qui agit hors de l'analyse demande un accord explicite :

| Droit | Par défaut | Permet |
|---|---|---|
| `write` | autorisé | écrire des fichiers (jamais par-dessus un fichier existant) |
| `exec` | interdit | lancer un logiciel externe, un débogueur |
| `network` | interdit | télécharger des symboles, monter un serveur distant |
| `device` | interdit | agir sur un appareil Android |

```sh
revelix policy                 # état
revelix policy allow exec      # accorder
revelix policy deny exec       # retirer
```

Les droits ne se changent jamais depuis une IA. Le contenu des cibles est toujours traité comme des données : un texte qui ressemble à des instructions est signalé.

## Réglages

`revelix settings` montre et change les limites (processus, durée d'analyse, mémoire, longueur des résultats). Variables utiles : `REVELIX_HOME` (dossier de données), `REVELIX_WORKERS`, `REVELIX_ANALYSIS_MS`, `REVELIX_MAX_TOKENS`, `REVELIX_MAX_FILE`, `REVELIX_PORT`, `REVELIX_TOKEN`, `REVELIX_PROFILE`, `REVELIX_SYMBOL_SERVERS`, `REVELIX_DEBUG`.

Les données (annotations, preuves, cache) sont dans le dossier indiqué par `revelix status`. `revelix forget` les efface.

## Limites à connaître

- Une décompilation ne rend pas le source d'origine : noms de variables, commentaires, macros et types effacés à la compilation sont perdus, sauf informations de débogage. Le Rust produit est vérifié (appels, littéraux, positions, flot), pas garanti compilable tel quel.
- `rust_decompile` indique pour chaque fonction le niveau atteint (complet, partiel, secours) et ce qui manque.
- Un binaire protégé par une machine virtuelle commerciale reste illisible sans travail manuel. Les contenus chiffrés demandent leur clé.
- Reconnus mais non ouverts : StuffIt 5, ACE, cromfs, Pack200, bytecode mruby, YARV et GDScript, cache PHP. Le bytecode OCaml est désassemblé (exécutables ocamlrun, objets .cmo) mais pas décompilé. `revelix external` indique le logiciel adapté.
- s390x : identification seulement, sans désassemblage.
- L'observation d'interface graphique est limitée à Windows ; macOS et Linux ne sont pas couverts nativement.

## Développement

```sh
npm run typecheck
npm test                                     # essais autonomes
REVELIX_SAMPLES=/chemin/echantillons npm test   # plus, sur de vrais fichiers
npm run build
```

Le code est en TypeScript exécuté directement par Node. Un outil est une seule définition (`src/tools/def-*.ts`), reprise par MCP, la ligne de commande et l'interface web. Vérificateurs supplémentaires (fuzz, pertes de décompilation, protocole MCP) : [scripts/dev](scripts/dev/README.md).

| Dossier | Rôle |
|---|---|
| `src/core` | registre, schémas, session, base de connaissances, réglages |
| `src/native`, `src/engines` | analyse native, SLEIGH, moteur Ghidra |
| `src/rust` | décompilateur Rust |
| `src/managed`, `src/mobile`, `src/web` | langages gérés, mobile, JavaScript |
| `src/archive`, `src/formats` | conteneurs et formats |
| `src/dynamic`, `src/external` | émulation, navigateur, appareils, logiciels externes |
| `src/mcp`, `src/cli`, `src/ui` | serveur, ligne de commande, interface web |

## Licence

[MIT](LICENSE). Composants tiers : [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
