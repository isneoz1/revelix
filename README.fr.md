<p align="center">
  <img src="docs/media/banner.svg" alt="Revelix — rétro-ingénierie de tout, en local, avec l'IA" width="100%">
</p>

<p align="center">
  <b>La plateforme ouverte de rétro-ingénierie conçue pour les humains <i>et</i> les agents d'IA.</b><br>
  Décompilez, explorez et expliquez n'importe quel binaire — code natif, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, micrologiciels et plus de 300 formats — avec un seul moteur, servi comme <b>serveur MCP</b>, <b>ligne de commande</b> et <b>interface web</b>.
</p>

<p align="center">
  <a href="https://github.com/isneoz1/revelix/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/isneoz1/revelix/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="Licence MIT" src="https://img.shields.io/badge/licence-MIT-e0703a"></a>
  <img alt="Node.js ≥ 22.18" src="https://img.shields.io/badge/node-%E2%89%A5%2022.18-3c873a">
  <img alt="120 outils" src="https://img.shields.io/badge/outils-120-7b61ff">
  <img alt="MCP" src="https://img.shields.io/badge/MCP-pr%C3%AAt-0a84ff">
  <img alt="Ni Java ni Python" src="https://img.shields.io/badge/ni%20Java%20ni%20Python-%E2%9C%93-2ea043">
</p>

<p align="center">
  <a href="https://isneoz1.github.io/revelix/#video"><b>▶ La vidéo de présentation (60 s)</b></a> ·
  <a href="https://isneoz1.github.io/revelix/">Site</a> ·
  <a href="#démarrage-rapide">Démarrage rapide</a> ·
  <a href="docs/MCP.md">Avec une IA</a> ·
  <a href="docs/REFERENCE.md">Les 120 outils</a> ·
  <a href="README.md">🇬🇧 English</a>
</p>

<p align="center">
  <img src="docs/media/demo.png" alt="Revelix en action : C décompilé avec les types JNI exacts, manifeste Android, décompilation Rust, graphe de flot, arguments des appels, catalogue d'outils" width="92%">
</p>

> **De vrais logiciels, de vrais résultats.** Chaque image de cette page a été produite par Revelix lui-même sur des logiciels libres — l'application Android Termux (GPL-3.0), le module natif Rust de Rollup (MIT) et esbuild (MIT) — par [`scripts/media.ts`](scripts/media.ts). Rien n'est simulé.

---

## Pourquoi Revelix ?

- **Un moteur, trois visages.** Chaque capacité est une seule définition d'outil, servie à l'identique à une IA (MCP), à votre terminal (`revelix …`) et à une interface web locale. 120 outils, un seul comportement.
- **De vrais décompilateurs, sans dépendance lourde.** Le décompilateur de Ghidra tourne compilé en WebAssembly avec 180 variantes de processeur SLEIGH ; à côté : décompilateurs C#, Java, Python, Hermes, BEAM, WebAssembly, ActionScript et **Rust**. Ni Java, ni Python, ni licence IDA : `npm install` et c'est parti.
- **Pensé pour les agents d'IA.** Un profil par défaut compact (45 outils, plus `find_tools` et `call_tool` pour atteindre les autres), chaque résultat marqué d'une preuve (`ev_…`) que le modèle peut relire, le contenu des cibles signalé comme non fiable, progression et annulation par MCP.
- **Une décompilation Rust qui se vérifie.** Paniques reconstruites avec `fichier:ligne`, littéraux `&str`, `match`, boucles étiquetées, structures déduites — et chaque fonction est confrontée au binaire (appels, littéraux, positions, flot) puis classée *complète*, *partielle* ou *secours*.
- **Sûr par défaut.** Les fichiers sont lus, jamais exécutés. Réseau, exécution, appareils et écritures restent fermés tant que vous ne les ouvrez pas (`revelix policy`). Tout reste sur votre machine.
- **Fluide.** Démarre en environ 0,1 s, analyse une bibliothèque de 6 Mo en environ 2 s, décompile en parallèle, et ouvre directement les fichiers imbriqués dans les archives, APK et micrologiciels.

## Démarrage rapide

Il faut **Node.js 22.18 ou plus récent** (Windows, Linux, macOS).

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
node bin/revelix.mjs doctor          # vérifie chaque moteur (≈ 2 s)
node bin/revelix.mjs app.exe         # ouvre n'importe quel fichier : identité, protections, suite conseillée
node bin/revelix.mjs ui              # interface web locale
```

Une commande disponible partout : `npm install -g github:isneoz1/revelix` (ou le paquet joint à la [dernière version](https://github.com/isneoz1/revelix/releases/latest)), puis simplement `revelix app.exe`.

**Trois commandes à retenir :** `revelix <fichier>` (résumé et suite conseillée), `revelix help <outil>`, `revelix tools`.

> Vous utilisiez l'ancien nom (REA V2, commande `rea2`) ? Tout continue de fonctionner : `rea2` est un alias, les variables `REA2_*` sont reprises, vos annotations et preuves aussi.

## Avec votre IA (MCP)

```sh
revelix setup                    # montre la configuration de chaque client détecté
revelix setup claude --write     # l'écrit (une copie de l'ancien fichier est gardée)
```

Pris en charge : **Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline, LM Studio**, et tout projet par `.mcp.json` (déjà présent dans ce dépôt). Ensuite, demandez simplement :

> *« Ouvre termux.apk, liste les méthodes natives et explique ce que fait `createSubprocess`. »*
> *« Quels noms d'API cette DLL résout-elle avec GetProcAddress ? »*
> *« Décompile le code du projet de ce binaire Rust et dis-moi où il panique. »*

Profils, transport HTTP, preuves et sécurité : **[docs/MCP.md](docs/MCP.md)**.

## En images

<table>
  <tr>
    <td width="50%"><img src="docs/media/02-pseudo-c.png" alt="C décompilé"><br><b>Un C lisible.</b> Signature JNI exacte retrouvée dans le DEX de l'APK, vraies chaînes, imports nommés.</td>
    <td width="50%"><img src="docs/media/05-rust.png" alt="Décompilation Rust"><br><b>Du Rust vérifié.</b> Fichier et ligne d'origine, structures déduites, vérifications passées.</td>
  </tr>
  <tr>
    <td><img src="docs/media/01-android.png" alt="Android"><br><b>Android et iOS.</b> Manifeste, permissions, composants, signatures, méthodes natives.</td>
    <td><img src="docs/media/03-graph.png" alt="Graphe"><br><b>Graphes.</b> Flot de contrôle et appels de chaque fonction.</td>
  </tr>
  <tr>
    <td><img src="docs/media/06-go.png" alt="Go"><br><b>Go.</b> Version, modules, fonctions par paquet.</td>
    <td><img src="docs/media/07-tools.png" alt="Outils"><br><b>120 outils</b> dans l'interface, la ligne de commande et par MCP.</td>
  </tr>
  <tr>
    <td><img src="docs/media/09-cli-call-args.png" alt="call_args"><br><b>Que reçoit chaque appel ?</b> <code>call_args</code></td>
    <td><img src="docs/media/10-cli-cpu-guess.png" alt="cpu_guess"><br><b>Un micrologiciel brut ?</b> <code>cpu_guess</code> trouve le processeur.</td>
  </tr>
</table>

## Ce que fait Revelix

| Domaine | Points forts |
|---|---|
| **Code natif** | PE, ELF, Mach-O, COFF, images brutes, 180 variantes de processeur (x86/x64, ARM/Thumb, AArch64, MIPS, PowerPC, RISC-V, SPARC, 68k, AVR, MSP430, LoongArch, Xtensa, 6502, Z80…). Découverte des fonctions, tables de sauts, références croisées, code i386 indépendant de la position, pseudo-C, assembleur, p-code, graphes, classes C++ (RTTI), émulation de n'importe quelle fonction, solveur Z3, assembleur et modification. |
| **Rust** | `rust_info` (version de rustc, crates, fichiers source), `rust_decompile` avec niveaux de vérification, `rust_project` reconstruit toute une arborescence avec `Cargo.toml`. |
| **.NET** | Décompilateur C# (aucune perte sur 41 653 méthodes), IL, ressources, P/Invoke, PDB portable. |
| **Java et Android** | Vineflower embarqué et décompilateur de secours, DEX/APK/AAB, manifeste, permissions, signatures v1 à v3, méthodes natives avec prototypes C exacts appliqués aux bibliothèques. |
| **iOS et macOS** | IPA et paquets d'application, droits, profils, classes Objective-C, NIB compilés, Assets.car. |
| **Bytecode** | Python 2.7 à 3.14 (source reconstruite), WebAssembly (du MVP au GC et aux exceptions), Hermes, BEAM/Erlang, Lua 5.1 à 5.4 et LuaJIT, bitcode LLVM, Flash/ActionScript 3, EVM, métadonnées IL2CPP, instantanés Dart et V8, bytecode OCaml (désassemblage). |
| **Go** | Version, options de construction, modules, fonctions par paquet, types. |
| **Micrologiciels et systèmes de fichiers** | Extraction récursive : UEFI, en-têtes de constructeurs, squashfs, ext2/3/4, XFS, F2FS, exFAT, APFS, HFS+, UBI/UBIFS, JFFS2, YAFFS, CPIO, images Android sparse/super/boot, dépaquetage UPX… |
| **Archives et documents** | ZIP, 7z, RAR, TAR, CAB, ISO, WIM, DMG, VHD(X)/VMDK/QCOW2, objets et scripts PDF, macros Office/OLE, MSI. |
| **Données et investigation** | Parquet, Avro, ORC, Arrow, HDF5, SQLite, LevelDB, ESE ; EVTX, ruches de registre, Prefetch, LNK, USN, vidages mémoire, artefacts de navigateurs et de macOS, plists, protobuf sans schéma… |
| **Réseau et web** | pcap/pcapng (conversations, DNS, TLS SNI, HTTP), HAR, mitmproxy, Fiddler, qlog QUIC, OpenAPI ; JavaScript mis en forme, désobfusqué, débundlé (webpack, Metro, Browserify). |
| **Chasse et triage** | YARA-X, constantes cryptographiques, secrets, chaînes construites sur la pile, texte masqué par XOR ou addition, processeur d'un code brut, protections (ASLR, NX, RELRO, CFG, CET…), capacités. |
| **Interopérabilité** | Import de PDB, DWARF, dSYM et fichiers `.map` (MSVC, IDA, GNU ld, lld, ld64) ; export des noms et commentaires vers **IDA, Ghidra, Binary Ninja, rizin/radare2, x64dbg** ou CSV. Fédération d'autres serveurs MCP. |

La liste complète avec chaque paramètre : **[docs/REFERENCE.md](docs/REFERENCE.md)** · une ligne par outil : **[docs/OUTILS.md](docs/OUTILS.md)**.

## Ligne de commande

```sh
revelix app.exe                                   # ouvrir et résumer (tout format)
revelix decompile app.exe main                    # pseudo-C
revelix call_args app.exe GetProcAddress          # arguments à chaque appel
revelix read app.exe 0x140000000 --type IMAGE_DOS_HEADER
revelix rust_decompile app ma_crate::run          # Rust
revelix android app.apk --view jni                # méthodes natives et prototypes C exacts
revelix unpack firmware.bin                       # ce qu'il contient
revelix extract_firmware firmware.bin --out sortie   # tout, récursivement
revelix cpu_guess dump.bin                        # pour quel processeur est ce code brut ?
revelix stack_strings app.exe                     # chaînes construites sur la pile
revelix export_names app.exe --format idapython   # noms et commentaires pour IDA
revelix help <outil>                              # aide de chaque outil
```

`--json` donne une sortie pour les programmes. Réglages durables : `revelix settings` (processus parallèles, durée d'analyse, mémoire, longueur des résultats, profil MCP). Variables utiles : `REVELIX_HOME` (dossier de données), `REVELIX_WORKERS`, `REVELIX_ANALYSIS_MS`, `REVELIX_MAX_TOKENS`, `REVELIX_MAX_FILE`, `REVELIX_PORT`, `REVELIX_TOKEN`, `REVELIX_PROFILE`, `REVELIX_DEBUG`.

## Sécurité et confidentialité

- **Des entrées non fiables par construction.** Les lecteurs vérifient chaque borne ; environ 150 000 entrées hostiles passées au fuzz, sans erreur interne ni blocage.
- **Rien ne s'exécute, rien ne sort.** Exécution, réseau, appareils et écritures sont des droits distincts, fermés par défaut (`revelix policy allow exec|network|device|write`).
- **Des résultats sûrs pour l'IA.** Le contenu tiré des cibles est marqué comme donnée non fiable dans les réponses MCP : un agent ne suit pas des instructions cachées dans un binaire.
- Signaler une vulnérabilité : **[SECURITY.md](SECURITY.md)**.

## Qualité

| Contrôle | Résultat |
|---|---|
| Essais automatiques | 78 essais (`npm test`) sous Linux, macOS et Windows en intégration continue |
| Scénario de bout en bout | 226 appels d'outils sur de vrais fichiers |
| Décompilateur C# | 0 appel, champ ou chaîne perdu sur 41 653 méthodes |
| Hermes / BEAM / WebAssembly | 0 perte sur 72 116 / 13 983 / 2 432 fonctions |
| Python | 4 fonctions imparfaites sur 51 147 |
| Décompilateur Rust | niveau de vérification donné pour chaque fonction (appels, littéraux, positions, flot) |
| Processeur d'un code brut | 49 binaires réels sur 49, aucun faux positif sur des données aléatoires |
| Robustesse | ≈ 150 000 entrées passées au fuzz, 0 erreur interne |

Méthode de chaque mesure : [CONTRIBUTING.md](CONTRIBUTING.md#quality-checks).

## Limites, en toute honnêteté

Une décompilation ne rend pas le source d'origine : noms, commentaires et types effacés à la compilation restent perdus, sauf informations de débogage. Revelix n'ouvre pas encore StuffIt 5, ACE, cromfs, Pack200, mruby, YARV, GDScript ni le cache PHP ; le code s390x est identifié mais pas désassemblé ; l'observation d'interface graphique est limitée à Windows. Un binaire protégé par une machine virtuelle commerciale reste difficile à lire.

## Documentation

| Document | Contenu |
|---|---|
| [docs/REFERENCE.md](docs/REFERENCE.md) | chaque outil et chaque paramètre |
| [docs/MCP.md](docs/MCP.md) | clients d'IA, profils, transport HTTP, preuves |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | fonctionnement interne |
| [docs/PARITE.md](docs/PARITE.md) | correspondance avec les 263 outils du REA d'origine |
| [CONTRIBUTING.md](CONTRIBUTING.md) | développement, essais, ajout d'un outil |
| [CHANGELOG.md](CHANGELOG.md) | versions |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | moteurs embarqués et licences |

## Remerciements

Revelix est une réécriture indépendante sous licence MIT, inspirée de [REA — Reverse Engineer Anything](https://github.com/morluto/rea). Il embarque le décompilateur et les spécifications SLEIGH de [Ghidra](https://github.com/NationalSecurityAgency/ghidra) (Apache-2.0), [Vineflower](https://github.com/Vineflower/vineflower), [YARA-X](https://github.com/VirusTotal/yara-x), [Z3](https://github.com/Z3Prover/z3) et [iced](https://github.com/icedland/iced). Liste complète : [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

**Licence :** [MIT](LICENSE). À utiliser seulement sur des logiciels que vous avez le droit d'analyser.
