<p align="center">
  <img src="docs/media/banner.svg" alt="Opsis — rétro-ingénierie de tout, en local, avec l'IA" width="100%">
</p>

<p align="center">
  <b>La plateforme ouverte de rétro-ingénierie conçue pour les humains <i>et</i> les agents d'IA.</b><br>
  Décompilez, explorez et expliquez n'importe quel binaire — code natif, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, micrologiciels et plus de 300 formats — avec un seul moteur, servi comme <b>serveur MCP</b>, <b>ligne de commande</b> et <b>interface web</b>.
</p>

<p align="center">
  Créé par <a href="https://github.com/isneoz1"><b>NeoZ</b></a> · libre et gratuit (MIT) · <a href="https://github.com/isneoz1/opsis/stargazers">⭐ une étoile</a> s’il vous fait gagner du temps, elle aide les autres à le trouver
</p>

<p align="center">
  <a href="https://github.com/isneoz1/opsis/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/isneoz1/opsis/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/isneoz1/opsis/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/isneoz1/opsis/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/isneoz1/opsis"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/isneoz1/opsis/badge"></a>
  <a href="https://github.com/isneoz1/opsis/releases/latest"><img alt="Dernière version" src="https://img.shields.io/github/v/release/isneoz1/opsis?color=e0703a&label=version"></a>
  <a href="LICENSE"><img alt="Licence MIT" src="https://img.shields.io/badge/licence-MIT-e0703a"></a>
  <img alt="Node.js ≥ 22.18" src="https://img.shields.io/badge/node-%E2%89%A5%2022.18-3c873a">
  <img alt="138 outils" src="https://img.shields.io/badge/outils-138-7b61ff">
  <img alt="MCP" src="https://img.shields.io/badge/MCP-pr%C3%AAt-0a84ff">
  <img alt="Ni Java ni Python" src="https://img.shields.io/badge/ni%20Java%20ni%20Python-%E2%9C%93-2ea043">
</p>

<p align="center">
  <a href="https://isneoz1.github.io/opsis/#video"><b>▶ La démonstration en vidéo (2 min)</b></a> ·
  <a href="https://isneoz1.github.io/opsis/">Site</a> ·
  <a href="#démarrage-rapide">Démarrage rapide</a> ·
  <a href="docs/MCP.md">Avec une IA</a> ·
  <a href="docs/REFERENCE.md">Les 138 outils</a> ·
  <a href="README.md">🇬🇧 English</a>
</p>

<!-- languages -->
<p align="center">🌐 <a href="README.md">English</a> · <a href="README.fr.md">Français</a> · <a href="docs/i18n/README.es.md">Español</a> · <a href="docs/i18n/README.pt-BR.md">Português</a> · <a href="docs/i18n/README.de.md">Deutsch</a> · <a href="docs/i18n/README.it.md">Italiano</a> · <a href="docs/i18n/README.nl.md">Nederlands</a> · <a href="docs/i18n/README.pl.md">Polski</a> · <a href="docs/i18n/README.uk.md">Українська</a> · <a href="docs/i18n/README.ru.md">Русский</a> · <a href="docs/i18n/README.tr.md">Türkçe</a> · <a href="docs/i18n/README.ar.md">العربية</a> · <a href="docs/i18n/README.fa.md">فارسی</a> · <a href="docs/i18n/README.ur.md">اردو</a> · <a href="docs/i18n/README.hi.md">हिन्दी</a> · <a href="docs/i18n/README.bn.md">বাংলা</a> · <a href="docs/i18n/README.ta.md">தமிழ்</a> · <a href="docs/i18n/README.id.md">Bahasa Indonesia</a> · <a href="docs/i18n/README.vi.md">Tiếng Việt</a> · <a href="docs/i18n/README.th.md">ไทย</a> · <a href="docs/i18n/README.zh-CN.md">简体中文</a> · <a href="docs/i18n/README.zh-TW.md">繁體中文</a> · <a href="docs/i18n/README.ja.md">日本語</a> · <a href="docs/i18n/README.ko.md">한국어</a> · <a href="docs/i18n/README.sw.md">Kiswahili</a></p>
<!-- /languages -->

<p align="center">
  <img src="docs/media/demo.png" alt="Opsis en action : C décompilé avec les types JNI exacts, manifeste Android, décompilation Rust, graphe de flot, arguments des appels, catalogue d'outils" width="92%">
</p>

> **De vrais logiciels, de vrais résultats.** Chaque image de cette page — et la vidéo, une vraie session enregistrée avec la souris, le clavier et les outils au travail — a été produite par Opsis lui-même sur des logiciels libres (l'application Android Termux, GPL-3.0 ; le module natif Rust de Rollup, MIT ; esbuild, MIT) et sur un script PowerShell obscurci inoffensif écrit pour la démonstration, par [`scripts/media.ts`](scripts/media.ts). Rien n'est simulé.

> **Nouveau en 3.1.0** — **Revelix devient Opsis**, créé par NeoZ : vos commandes, variables, données et entrées MCP continuent de fonctionner, et tout est désormais en anglais (les clés JSON renommées sont listées dans le [journal des versions](CHANGELOG.md)).
>
> - **Chaque registre touché par un micrologiciel, nommé** — `hardware` reconnaît la puce (287 familles) et nomme registres et bits, dans son rapport comme dans le C décompilé.
> - **N’importe quel site web ou capture enregistrée** — `website` : technologies, API, sources d’origine, en-têtes, certificat ; uniquement ce que le site sert.
> - **Des moteurs vérifiés contre des références** — décodeurs, émulateur et décompilateur comparés aux vraies bibliothèques mathématiques de 20 plateformes et aux encodages publiés, puis corrigés : Arm, RISC-V, MIPS, PowerPC, SPARC, SuperH, PA-RISC, LoongArch.
> - **Des lecteurs plus profonds** — modèles d’IA d’une trentaine d’outils, applications Flutter, noyaux Linux avec leurs symboles, 60 protocoles de captures logiques, recherches dans les conteneurs imbriqués.
> - **Investigation Windows**, chasse **Sigma** hors ligne, **applications emportées** déballées (Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt, Inno Setup, WiX Burn), et plus rien de coupé en silence.

---

## Pourquoi Opsis ?

- **Un moteur, trois visages.** Chaque capacité est une seule définition d'outil, servie à l'identique à une IA (MCP), à votre terminal (`opsis …`) et à une interface web locale. 138 outils, un seul comportement.
- **De vrais décompilateurs, sans dépendance lourde.** Le décompilateur de Ghidra tourne compilé en WebAssembly avec 235 variantes de processeur SLEIGH ; à côté : décompilateurs C#, Java, Python, Hermes, BEAM, WebAssembly, ActionScript et **Rust**. Ni Java, ni Python, ni licence IDA : `npm install` et c'est parti.
- **Pensé pour les agents d'IA.** Un profil par défaut compact (51 outils, plus `find_tools` et `call_tool` pour atteindre les autres), chaque résultat marqué d'une preuve (`ev_…`) que le modèle peut relire, le contenu des cibles signalé comme non fiable, progression et annulation par MCP.
- **Une décompilation Rust qui se vérifie.** Paniques reconstruites avec `fichier:ligne`, littéraux `&str`, `match`, boucles étiquetées, structures déduites — et chaque fonction est confrontée au binaire (appels, littéraux, positions, flot) puis classée *complète*, *partielle* ou *secours*.
- **Sûr par défaut.** Les fichiers sont lus, jamais exécutés. Réseau, exécution, appareils et écritures restent fermés tant que vous ne les ouvrez pas (`opsis policy`). Tout reste sur votre machine.
- **Rien de caché.** Chaque limite, borne, entrée écartée, boucle ou structure abîmée est comptée et dite dans le résultat — jamais écartée en silence. Les refus de sécurité disent pourquoi, et les bornes principales sont des paramètres que l'on peut relever (`limit`, `max`, `regex_ms`…).
- **Fluide.** Démarre en environ 0,1 s, analyse une bibliothèque de 6 Mo en environ 2 s, décompile en parallèle, et ouvre directement les fichiers imbriqués dans les archives, APK et micrologiciels.

## Démarrage rapide

Il faut **Node.js 22.18 ou plus récent** (Windows, Linux, macOS).

```sh
git clone https://github.com/isneoz1/opsis && cd opsis
npm install
node bin/opsis.mjs doctor          # vérifie chaque moteur (≈ 2 s)
node bin/opsis.mjs app.exe         # ouvre n'importe quel fichier : identité, protections, suite conseillée
node bin/opsis.mjs ui              # interface web locale
```

Une commande disponible partout ? La [dernière version](https://github.com/isneoz1/opsis/releases/latest) est déjà compilée et n'exécute aucun script d'installation :

```sh
npm install -g https://github.com/isneoz1/opsis/releases/latest/download/opsis.tgz
opsis app.exe
```

**Trois commandes à retenir :** `opsis <fichier>` (résumé et suite conseillée), `opsis help <outil>`, `opsis tools <mots>` (quel outil le fait : `opsis tools protobuf`).

> Vous utilisiez Revelix (ou REA V2) ? Tout continue de fonctionner : `revelix` et `rea2` restent des alias d'`opsis`, les variables `REVELIX_*` et `REA2_*` sont reprises, votre dossier de données, vos annotations et vos preuves aussi.

## Avec votre IA (MCP)

```sh
opsis setup                    # montre la configuration de chaque client détecté
opsis setup claude --write     # l'écrit (une copie de l'ancien fichier est gardée)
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
    <td><img src="docs/media/07-tools.png" alt="Outils"><br><b>138 outils</b> dans l'interface, la ligne de commande et par MCP.</td>
  </tr>
  <tr>
    <td><img src="docs/media/09-cli-call-args.png" alt="call_args"><br><b>Que reçoit chaque appel ?</b> <code>call_args</code></td>
    <td><img src="docs/media/10-cli-cpu-guess.png" alt="cpu_guess"><br><b>Un micrologiciel brut ?</b> <code>cpu_guess</code> trouve le processeur.</td>
  </tr>
  <tr>
    <td><img src="docs/media/12-yara-gen.png" alt="yara_gen"><br><b>Une règle YARA en un clic.</b> <code>yara_gen</code>, compilée et vérifiée par YARA-X.</td>
    <td><img src="docs/media/13-deobfuscate.png" alt="deobfuscate"><br><b>PowerShell obscurci, déroulé.</b> <code>deobfuscate</code>, couche par couche, rien n'est exécuté.</td>
  </tr>
  <tr>
    <td><img src="docs/media/14-iocs.png" alt="iocs"><br><b>Les indicateurs, même cachés.</b> <code>iocs</code> → STIX 2.1, MISP, Suricata, CSV.</td>
    <td><img src="docs/media/15-cli-transform.png" alt="transform"><br><b>Chaînes de décodage à la CyberChef.</b> <code>transform</code> : Base64, XOR, AES, ChaCha20, zlib…</td>
  </tr>
  <tr>
    <td><img src="docs/media/17-cli-verify-signature.png" alt="verify_signature"><br><b>Signé — et toujours intact ?</b> <code>verify_signature</code> : APK v1 à v3.1 avec verity, Authenticode, catalogues Windows, Apple, JAR, modules du noyau.</td>
    <td><img src="docs/media/18-cli-sbom.png" alt="sbom"><br><b>Qu’y a-t-il dedans ?</b> <code>sbom</code> → CycloneDX 1.5, SPDX 2.3, vulnérabilités connues d’OSV.dev.</td>
  </tr>
  <tr>
    <td><img src="docs/media/22-cli-sbom-system.png" alt="sbom d'une image de conteneur"><br><b>Un système entier, failles exploitées en tête.</b> Image Debian 12.1 : 219 failles connues distinctes le 15 décembre 2026, CVE-2023-4911 signalée par le catalogue KEV de la CISA, EPSS pour chacune.</td>
    <td><img src="docs/media/23-cli-pcap-tls.png" alt="empreintes TLS"><br><b>Qui parle ?</b> <code>pcap view=tls</code> : JA4, JA3, JA3S — paquets Initial QUIC déchiffrés. Edge, curl et Node.js enregistrés en local.</td>
  </tr>
  <tr>
    <td><img src="docs/media/19-cli-explain.png" alt="explain"><br><b>Expliqué en mots simples.</b> <code>explain</code> : ce que c’est, ce qu’il peut faire, avec qui il parle, quelle attention il mérite.</td>
    <td><img src="docs/media/20-cli-syscalls.png" alt="syscalls"><br><b>Appels système directs, nommés.</b> <code>syscalls</code> : Linux sur 9 processeurs et macOS, d’après les tables du noyau.</td>
  </tr>
  <tr>
    <td><img src="docs/media/21-cli-hooks.png" alt="hooks"><br><b>L’observer pendant qu’il tourne.</b> <code>hooks</code> écrit des scripts Frida, GDB ou LLDB : arguments et valeur de retour à chaque appel.</td>
    <td><img src="docs/media/16-cli-signature.png" alt="signature"><br><b>Signatures d’octets uniques.</b> <code>signature</code> : formes IDA, x64dbg, C et YARA, retrouvées dans la version suivante.</td>
  </tr>
  <tr>
    <td><img src="docs/media/24-cli-uefi-secure-boot.png" alt="uefi démarrage sécurisé"><br><b>Les clés du démarrage sécurisé, lues dans le micrologiciel.</b> <code>uefi</code> : PK, KEK, db et dbx de l'OVMF de Debian, certificats nommés.</td>
    <td><img src="docs/media/25-cli-macos-pkg.png" alt="paquet macOS"><br><b>Que va faire cet installeur ?</b> <code>package</code> : scripts d'un .pkg macOS et leurs gestes, contenu, signature RSA vérifiée (Munki).</td>
  </tr>
  <tr>
    <td><img src="docs/media/26-cli-autoit.png" alt="script AutoIt décompilé"><br><b>Un script AutoIt compilé, décompilé.</b> <code>decode</code> et <code>unpack</code> : EA05, EA06 et .a3x rendus en source lisible, fichiers FileInstall extraits (WhyNotWin11).</td>
    <td><img src="docs/media/27-cli-bun.png" alt="exécutable Bun déballé"><br><b>Que transporte cet exécutable ?</b> Bun, pkg, nexe, Node.js SEA, .NET single-file, Inno Setup, Burn… déballés et vérifiés (opencode : 1 357 modules).</td>
  </tr>
  <tr>
    <td><img src="docs/media/28-cli-sigma.png" alt="règles Sigma sur un journal Sysmon"><br><b>Chasser dans les journaux avec des règles Sigma.</b> <code>sigma</code> : règles SigmaHQ et pipelines pySigma, hors ligne, sur EVTX, Sysmon, auditd, CloudTrail, Okta, Zeek, journaux web et proxy — une règle de corrélation qu'il ne sait pas évaluer est nommée, pas écartée.</td>
    <td><img src="docs/media/29-cli-sigma-alert.png" alt="alerte Sigma et son événement"><br><b>Chaque alerte avec l'événement qui la porte.</b> Les champs lus par la règle viennent en premier ; un tiret demi-cadratin dans <code>–enc</code> correspond toujours à <code>-enc</code> (<code>windash</code>).</td>
  </tr>
</table>

## Ce que fait Opsis

| Domaine | Points forts |
|---|---|
| **Code natif** | PE, ELF, Mach-O, COFF, images brutes, 235 variantes de processeur (x86/x64, ARM/Thumb, AArch64, MIPS, PowerPC, RISC-V, SPARC, SuperH, PA-RISC, LoongArch, 68k, AVR, MSP430, Xtensa, 6502, Z80… et les jeux d’instructions des fabricants : T-Head, Andes, Nuclei, WCH, Octeon, Loongson, PlayStation 2, PSP). Découverte des fonctions, tables de sauts, références croisées, code i386 indépendant de la position, pseudo-C, assembleur, p-code, graphes, classes C++ (RTTI), émulation de n'importe quelle fonction, solveur Z3, assembleur et modification. `syscalls` nomme les appels système directs (Linux sur x86, x86-64, ARM, arm64, MIPS, PowerPC, RISC-V, LoongArch, et macOS) d'après les tables des noyaux eux-mêmes. |
| **Rust** | `rust_info` (version de rustc, crates, fichiers source), `rust_decompile` avec niveaux de vérification, `rust_project` reconstruit toute une arborescence avec `Cargo.toml`. |
| **.NET** | Décompilateur C# (aucune perte sur 41 653 méthodes), IL, ressources, P/Invoke, PDB portable. |
| **Java et Android** | Vineflower embarqué et décompilateur de secours, DEX/APK/AAB, manifeste, permissions, signatures v1 à v3, méthodes natives avec prototypes C exacts appliqués aux bibliothèques. |
| **iOS et macOS** | IPA et paquets d'application, droits, profils, classes Objective-C, NIB compilés, Assets.car. |
| **Bytecode** | Python 2.7 à 3.14 (source reconstruite), WebAssembly (du MVP au GC et aux exceptions), Hermes, BEAM/Erlang, Lua 5.1 à 5.4 et LuaJIT, bitcode LLVM, Flash/ActionScript 3, EVM, métadonnées IL2CPP, instantanés et caches de code V8, bytecode OCaml (désassemblage). **Dart et Flutter** : `dart` lit la version exacte du moteur, les paquets, classes et chaînes d’une version publiée, et les sources d’origine d’une version de débogage. |
| **Go** | Version, options de construction, modules, fonctions par paquet, types. |
| **Micrologiciels et systèmes de fichiers** | Extraction récursive : UEFI, en-têtes de constructeurs, squashfs, ext2/3/4, XFS, F2FS, exFAT, APFS, HFS+, UBI/UBIFS, JFFS2, YAFFS, CPIO, images Android sparse/super/boot, dépaquetage UPX… `firmware` lit les tables de vecteurs ARM Cortex-M et RISC-V (interruptions nommées d’après un fichier CMSIS-SVD), les partitions NVS de l’ESP32 (CRC vérifiés, blobs reconstitués), les images Qualcomm MBN (empreinte de chaque segment recalculée), Apple Image4 et bFLT ; `uefi` lit les magasins de variables EDK2 et résume le **démarrage sécurisé** (PK, KEK, db, dbx avec certificats et empreintes révoquées). |
| **Matériel** | `hardware` : la puce reconnue d’après les adresses utilisées par le programme (287 familles : STM32, nRF, SAM, RP2040, ESP32, Kinetis, i.MX RT, AVR, MSP430, PIC, dsPIC, 8051…, PC et consoles) ou décrite par n’importe quel fichier CMSIS-SVD ; chaque registre lu, écrit ou testé, nommé avec ses bits, gestionnaires d’interruptions, instructions privilégiées expliquées sur tous les processeurs. `signal` décode les captures d’analyseur logique : environ 60 protocoles trouvés d’eux-mêmes, de l’UART, l’I²C, le SPI et le CAN FD à l’USB Power Delivery, au NFC et aux télécommandes infrarouges. |
| **Noyaux Linux** | `linux_kernel` : le noyau de n’importe quelle image ou micrologiciel, décompressé, sa configuration, ses protections, ses pilotes et modules, et sa table des symboles reconstruite à partir de l’image seule : il s’ouvre comme du code nommé. |
| **Modèles d’IA** | `model` : PyTorch, pickle, Keras, TensorFlow, TF Lite, ONNX, GGUF, safetensors, Core ML, XGBoost, CatBoost, PaddlePaddle, OpenVINO, ML.NET et d’autres, lus sans les exécuter : architecture, couches, tenseurs, code embarqué réécrit en Python, et ce que le chargement du fichier exécuterait. |
| **Jeux et consoles** | Mega Drive/Genesis (copies SMD désentrelacées, somme recalculée), Nintendo 64 (tout ordre d’octets, CIC tirée du code d’amorçage, CRC de cartouche recalculée), Nintendo DS (recouvrements, arborescence), Game Boy, Switch, 3DS, PSX, Xbox ; Unity, Unreal, Godot, Wwise, FMOD ; textures et médias **DDS, KTX, KTX2, glTF/GLB, Bink 1/2, XMA/XMA2, Opus**, caches de pipelines Vulkan — faits d’en-tête, régions embarquées extractibles. |
| **Installeurs et paquets** | `.pkg` macOS (scripts d’installation et leurs gestes, contenu, empreinte xar et signature RSA vérifiées), `.deb` (chaque fichier vérifié contre `md5sums`), `.vsix` de VS Code, images de conteneur (OCI, docker save, chaque blob vérifié), npm, PyPI, NuGet, crates, gems, conda ; VI LabVIEW et programmes construits par LabVIEW ; exécutables `deno compile` (sources et permissions retrouvées). |
| **Applications emportées** | Ce qu'un exécutable unique transporte, déballé et vérifié : **Bun `--compile`** (les sept dispositions, de Bun 1.0 à 1.4), **pkg** et yao-pkg, **nexe**, **Node.js SEA**, lots **.NET single-file**, scripts **AutoIt** (EA05, EA06, `.a3x` — déchiffrés et **décompilés** en source lisible, fichiers `FileInstall` extraits), **AutoHotkey**, **PS2EXE**, formulaires **Delphi**, ressources .NET ; installeurs **Inno Setup** 5 à 7 (métadonnées, nombres d'entrées, script `[Code]` compilé avec ses appels et adresses) et **WiX Burn** (chaque charge sous son vrai nom). |
| **Archives et documents** | ZIP, 7z, RAR, TAR, CAB, ISO, WIM, DMG, VHD(X)/VMDK/QCOW2, objets et scripts PDF, macros Office et **propriétés de documents** (jeux de propriétés OLE et `docProps` OOXML : auteur, dates, temps d'édition, société, propriétés personnalisées), MSI. **E-mails** (EML, mbox, Outlook MSG, TNEF `winmail.dat`) : chemin suivi, résultats SPF/DKIM/DMARC, pièces jointes avec leurs empreintes, messages transférés en pièce jointe lus avec leurs propres en-têtes, points d'attention d'hameçonnage (nom affiché montrant une autre adresse, liens dont le texte et la cible diffèrent, doubles extensions, caractère de renversement droite-à-gauche, ZIP protégés par mot de passe, programmes déguisés en documents). |
| **Données et investigation** | **Investigation Windows** : `$MFT` NTFS (chemins complets, enregistrements supprimés, heures `$SI` et `$FN` avec indices de falsification d'horodatage, flux de données), Corbeille (`$I`, `INFO2`), listes de raccourcis (DestList jointe à ses raccourcis), ShimCache (Windows XP → 11), Amcache, SRUM ; **raccourcis (LNK) lus en entier** — chaque élément shell, chaque bloc supplémentaire, le nom de machine et l'adresse MAC du suivi de liens, heures à 100 ns près. Parquet, Avro, ORC, Arrow, HDF5, SQLite, LevelDB, ESE ; EVTX, ruches de registre, Prefetch, USN, vidages mémoire, artefacts de navigateurs et de macOS, plists, protobuf sans schéma… **Journaux d’audit** : auditd sous Linux (commandes lancées, connexions, échecs, refus SELinux) et Kubernetes (exec dans les pods, accès aux secrets, pods privilégiés, changements RBAC — natif, AKS et GKE). `diff` compare deux dossiers entiers (empreintes d’arborescence, fichiers modifiés, ajoutés, retirés, déplacés). |
| **Réseau et web** | **`website`** lit un site depuis son adresse, depuis le navigateur installé ou depuis une capture (HAR, MHTML, WARC, Burp…) : technologies avec version et preuve, scripts, appels réseau et API trouvés dans le code, sources d’origine (source maps), en-têtes, formulaires, certificat, DNS — uniquement ce que le site sert. pcap/pcapng (conversations, DNS, HTTP, flux réassemblés) avec les **empreintes TLS** : **JA4**, **JA3** et **JA3S**, poignées de main réassemblées sur plusieurs segments, STARTTLS, et paquets Initial **QUIC** déchiffrés (RFC 9001/9369) pour le JA4 « q » ; HAR, mitmproxy, Fiddler, qlog QUIC, OpenAPI ; JavaScript mis en forme, désobfusqué, débundlé (webpack, Metro, Browserify) et ses routes (Expo Router, React Router, Vue, Angular, Next.js, Express). Code GPU : SPIR-V, DXBC/DXIL, Metal, fatbins CUDA (noyaux PTX, entrées compressées décodées), objets de code AMD (cible gfx, noyaux et registres), lots HIP. |
| **Chasse et triage** | YARA-X, constantes cryptographiques, secrets, chaînes construites sur la pile, texte masqué par XOR ou addition, processeur d'un code brut, protections (ASLR, NX, RELRO, CFG, CET…), capacités rattachées aux techniques **MITRE ATT&CK** (seulement quand les API les impliquent vraiment : lire un autre processus n'est pas l'injecter), `api_hashes` pour les API Windows résolues par empreinte (ROR13, `block_api` de Metasploit, CRC32, DJB2, FNV… sur 20 600 API). **`explain`** dit à tout le monde, en mots simples, ce qu'est un fichier, ce qu'il peut faire, avec qui il communique et quelle attention il mérite. |
| **Confiance et chaîne d'approvisionnement** | `verify_signature` vérifie vraiment les signatures de code : **Authenticode** (empreinte du fichier recalculée, signature CMS, chaîne de certificats, horodatage RFC 3161, signatures imbriquées), **signature de code Apple** (chaque page contre le CodeDirectory, puis le CMS), modules du noyau Linux, **APK v2/v3/v3.1** (empreintes SHA-256 par tranches et verity) et **JAR/APK v1** (comme jarsigner, section par section), et les **signatures par catalogue de Windows** (les 5 000 fichiers `.cat` du système) — et dit si le fichier a été modifié après la signature, pour un fichier ou tout un dossier. `sbom` inventorie ce qui est embarqué (crates Rust, cargo-auditable compris, modules Go même sans en-tête buildinfo, références .NET, Maven/AndroidX/Kotlin, npm, PyPI, NuGet, bibliothèques natives reconnues à leur chaîne de version, dépendances dynamiques, outils de construction) — et des **systèmes entiers** : images de conteneur (docker save, OCI), paquets `.deb`/`.rpm`/`.apk`, systèmes de fichiers extraits, avec les paquets installés de Debian, Ubuntu, Alpine, de la famille RHEL et d'OpenWrt. Exports **CycloneDX 1.5** ou **SPDX 2.3** ; `vulns=true` interroge **OSV.dev** par distribution et paquet source, réunit les avis d'une même faille, et met en tête ce que le catalogue **KEV de la CISA** dit exploité et ce que l'**EPSS de FIRST** dit probable. Rien n'est compté deux fois : un fichier installé par un paquet, c'est ce paquet. |
| **Détection** | `yara_gen` écrit des règles YARA (chaînes caractéristiques et code à jokers, compilées et vérifiées par YARA-X, faux positifs écartés grâce à un dossier de fichiers sains) ; `signature` produit la signature d'octets unique la plus courte (IDA, x64dbg, C, YARA) et la retrouve dans une autre version ; `iocs` extrait URL, domaines, IP, clés de registre, mutex, tubes nommés, portefeuilles (sommes de contrôle vérifiées), empreintes et CVE, exportés en CSV, JSON, **STIX 2.1**, **MISP** et règles **Suricata** ; `hashes` donne MD5/SHA/CRC, **ssdeep** et **TLSH**, imphash, authentihash, empreinte Rich, identifiants de construction, et regroupe les fichiers semblables ; **`sigma`** chasse hors ligne dans les journaux avec des règles **Sigma** — tout le dépôt SigmaHQ d'un coup, **pipelines pySigma** facultatifs (correspondance de champs, conditions ajoutées) — sur les EVTX de Windows et leurs exports XML/JSON (evtx_dump, Velociraptor, Winlogbeat, NXLog, Splunk), Sysmon pour Linux, syslog, auditd, l'audit Kubernetes, AWS CloudTrail (et OCSF), Google Cloud, Azure, Okta, Microsoft 365, GitHub, Zeek, les serveurs web (Apache, Nginx, IIS), les proxys (Squid, W3C) et FortiGate ; chaque règle qui ne s'applique pas, chaque corrélation ou modificateur qu'il ne sait pas évaluer, chaque source ou champ absent du journal est compté et dit. |
| **Décodage et récupération** | `transform` enchaîne des opérations à la CyberChef (Base64/32/58/85, XOR, RC4, AES, DES/3DES, ChaCha20, Salsa20, TEA/XTEA, 20 décompresseurs, détection automatique des couches) et ouvre le résultat comme une nouvelle cible ; `deobfuscate` déroule PowerShell, VBScript et macros VBA, batch, sans rien exécuter ; `find_keys` retrouve tables de clés AES, clés privées RSA/EC/Ed25519, certificats et clés de portefeuille dans un vidage mémoire ; `infer_struct` reconstruit une structure C à partir des accès à un pointeur et l'applique au pseudo-C. |
| **Analyse dynamique, préparée** | `hooks` écrit des scripts **Frida** (code natif et méthodes Java d'un APK), **GDB** et **LLDB** prêts à lancer, qui affichent arguments et valeur de retour des fonctions choisies, types tirés des prototypes connus ; `coverage` importe les traces d'exécution que vous enregistrez (drcov de DynamoRIO, Frida ou Lighthouse) et montre ce qui a tourné ; `emulate` exécute une seule fonction dans un émulateur isolé, sans lancer le programme. |
| **Interopérabilité** | Import de PDB, DWARF, dSYM et fichiers `.map` (MSVC, IDA, GNU ld, lld, ld64) ; export des noms et commentaires vers **IDA, Ghidra, Binary Ninja, rizin/radare2, x64dbg** ou CSV. Fédération d'autres serveurs MCP. |

La liste complète avec chaque paramètre : **[docs/REFERENCE.md](docs/REFERENCE.md)** · une ligne par outil : **[docs/TOOLS.md](docs/TOOLS.md)**.

## Ligne de commande

```sh
opsis app.exe                                   # ouvrir et résumer (tout format)
opsis explain suspect.exe                       # en mots simples : ce que c’est, ce qu’il peut faire, niveau d’attention
opsis decompile app.exe main                    # pseudo-C
opsis call_args app.exe GetProcAddress          # arguments à chaque appel
opsis read app.exe 0x140000000 --type IMAGE_DOS_HEADER
opsis rust_decompile app ma_crate::run          # Rust
opsis android app.apk --view jni                # méthodes natives et prototypes C exacts
opsis unpack firmware.bin                       # ce qu'il contient
opsis extract_firmware firmware.bin --out sortie   # tout, récursivement
opsis cpu_guess dump.bin                        # pour quel processeur est ce code brut ?
opsis stack_strings app.exe                     # chaînes construites sur la pile
opsis export_names app.exe --format idapython   # noms et commentaires pour IDA
opsis yara_gen echantillon.exe --exclude sains/ # règle YARA vérifiée sur des fichiers sains
opsis iocs echantillon.exe --format stix --out iocs.json   # indicateurs en lot STIX 2.1
opsis deobfuscate chargeur.ps1                  # PowerShell, VBScript, batch : couche par couche
opsis transform blob.bin "base64 | xor 0x5a | zlib"   # chaîne de décodage à la CyberChef
opsis signature app.exe sub_401000 --in app-v2.exe   # signature unique, retrouvée dans la v2
opsis infer_struct app.exe sub_401000 --apply   # structure reconstruite : param->champ dans le C
opsis find_keys memoire.dmp                     # tables AES, clés privées, certificats
opsis hashes echantillon.exe --with variante.exe   # ressemblance ssdeep et TLSH
opsis verify_signature setup.exe                # Authenticode : intact ? qui a signé ? quand ?
opsis verify_signature C:\Windows\System32\cmd.exe   # fichier système : présent dans un catalogue signé ?
opsis sbom app.apk --vulns                      # composants embarqués et vulnérabilités connues
opsis sbom app --format cyclonedx --out app.cdx.json   # CycloneDX 1.5 (ou --format spdx)
opsis api_hashes shellcode.bin                  # API résolues par empreinte ROR13 / CRC32 / DJB2
opsis syscalls busybox                          # appels système directs, nommés (Linux, macOS)
opsis hooks libapp.so --at Java_com_app_Native_check   # script Frida (ou --format gdb / lldb)
opsis sbom image.tar --vulns                    # image de conteneur entière : failles exploitées en tête (KEV, EPSS)
opsis sbom --path rootfs/ --format cyclonedx --out systeme.cdx.json   # un système extrait
opsis pcap capture.pcapng --view tls --group    # JA4 / JA3 / JA3S, QUIC compris, une ligne par client
opsis iocs echantillon.exe --format misp --out evenement.json   # indicateurs en événement MISP
opsis firmware stm32.bin                        # table de vecteurs Cortex-M, interruptions nommées avec --svd
opsis hardware stm32.bin                        # la puce reconnue, chaque registre touché, nommé
opsis hardware stm32.bin --view accesses --at "RCC->CR"   # qui lit, écrit et teste ce registre
opsis linux_kernel boot.img                     # version, configuration, symboles du noyau contenu
opsis model model.pt                            # modèle d’IA : couches, tenseurs, code que son chargement exécuterait
opsis signal capture.sr --decoder auto          # capture logique : protocole, voies et débit trouvés
opsis package installeur.pkg                    # installeur macOS : scripts, contenu, signature vérifiée
opsis decode audit.log                          # journal d’audit auditd ou Kubernetes, résumé
opsis sigma Security.evtx --file sigma/rules --level high   # toutes les règles SigmaHQ sur un journal Windows, hors ligne
opsis windows_artifact '$MFT' --filter Temp     # table MFT de NTFS : chemins complets, fichiers supprimés, indices de falsification
opsis windows_artifact SYSTEM --as shimcache    # ShimCache d'une ruche SYSTEM (Windows XP → 11)
opsis windows_artifact Amcache.hve --view applications   # programmes installés, fichiers, pilotes, périphériques
opsis windows_artifact rapport.lnk              # un raccourci en entier : cible, éléments shell, adresse MAC du suivi
opsis ole contrat.docx                          # propriétés du document, macros, liens externes
opsis decode jeu.z64                            # ROM N64 : CIC, CRC recalculée (aussi Mega Drive, DS)
opsis unpack modele.glb                         # glTF binaire : JSON, tampons, images embarquées
opsis diff --path v1/ --other_path v2/          # deux dossiers : ce qui a changé, bougé, apparu
opsis js bundle.js --view routes                # routes Expo Router / React Router / Next.js
opsis website --url https://example.com         # technologies, scripts, API, en-têtes (autorisation network)
opsis dart app.apk --view packages              # application Flutter : paquets, classes, chaînes
opsis help <outil>                              # aide de chaque outil
```

`--json` donne une sortie pour les programmes. Les résultats des outils, les messages et l'interface web sont en anglais ; ce README existe aussi en anglais et en 23 autres langues (voir la barre en haut). Réglages durables : `opsis settings` (processus parallèles, durée d'analyse, mémoire, longueur des résultats, profil MCP). Variables utiles : `OPSIS_HOME` (dossier de données), `OPSIS_WORKERS`, `OPSIS_ANALYSIS_MS`, `OPSIS_MAX_TOKENS`, `OPSIS_MAX_FILE`, `OPSIS_PORT`, `OPSIS_TOKEN`, `OPSIS_PROFILE`, `OPSIS_DEBUG`.

## Sécurité et confidentialité

- **Des entrées non fiables par construction.** Les lecteurs vérifient chaque borne ; environ 150 000 entrées hostiles passées au fuzz, sans erreur interne ni blocage.
- **Rien ne s'exécute, rien ne sort.** Exécution, réseau, appareils et écritures sont des droits distincts, fermés par défaut (`opsis policy allow exec|network|device|write`).
- **Des résultats sûrs pour l'IA.** Le contenu tiré des cibles est marqué comme donnée non fiable dans les réponses MCP : un agent ne suit pas des instructions cachées dans un binaire.
- **Publications vérifiables.** Chaque publication est immuable et son paquet porte une provenance de construction SLSA signée par GitHub Actions via Sigstore (`.intoto.jsonl`, `.sigstore.json`) — à vérifier par `gh attestation verify opsis-<version>.tgz --repo isneoz1/opsis` — et son SHA-256 à côté. CodeQL et l'OpenSSF Scorecard passent sur chaque changement ; les actions sont épinglées par commit, les dépendances suivies par Dependabot, et les lecteurs passent au fuzz (essais par propriétés avec fast-check, et les campagnes de `scripts/dev/`).
- Signaler une vulnérabilité : **[SECURITY.md](SECURITY.md)** (signalement privé par GitHub). Citer Opsis : **[CITATION.cff](CITATION.cff)**.

## Qualité

| Contrôle | Résultat |
|---|---|
| Essais automatiques | 374 essais (`npm test`) sous Linux, macOS et Windows en intégration continue — aucun laissé de côté : l’intégration continue télécharge les vrais fichiers nécessaires (bibliothèque standard de Rust, Newtonsoft.Json) depuis leurs archives officielles |
| Scénario de bout en bout | 451 appels d’outils sur de vrais fichiers : 441 résultats, 10 refus attendus vérifiés mot pour mot, 0 échec |
| Décompilateur C# | 0 appel, champ ou chaîne perdu sur 41 653 méthodes |
| Hermes / BEAM / WebAssembly | 0 perte sur 72 116 / 13 983 / 2 432 fonctions |
| Python | 4 fonctions imparfaites sur 51 147 |
| Décompilateur Rust | niveau de vérification donné pour chaque fonction (appels, littéraux, positions, flot) |
| Processeur d'un code brut | 49 binaires réels sur 49, aucun faux positif sur des données aléatoires |
| Empreintes floues | TLSH : 80 empreintes sur 80 et 3 160 distances sur 3 160 identiques au jeu d'essai de référence de Trend Micro ; ssdeep : vecteurs publiés, deux formulations indépendantes d'accord sur 1 200 contenus |
| Chiffrement et décodage | vecteurs FIPS-197 (AES-128/192/256), RFC 8439 (ChaCha20), eSTREAM (Salsa20), RC4, TEA, XTEA, DES |
| Signatures de code | Authenticode valide sur Newtonsoft.Json, node.exe et msedge.exe, un seul octet changé détecté ; catalogues Windows : cmd.exe, notepad.exe, kernel32.dll, ntoskrnl.exe, tcpip.sys et powershell.exe retrouvés et vérifiés parmi les 5 055 catalogues du système, une copie altérée signalée ; signatures Apple ad hoc : 2 305 pages sur 2 305 contrôlées ; trois APK F-Droid : schémas v1, v2 et v3 intacts, empreintes verity comprises (735, 1 248 et 1 610 fichiers) ; signatures de référence faites avec OpenSSL pour les modules du noyau et les JAR (intacts, altérés, manifeste complété ou falsifié) |
| Nouveaux formats sur de vrais fichiers | Duck.glb de Khronos (deux blocs, son PNG de 16 302 octets extrait), un KTX BC3 à 7 couches et des KTX2 BasisLZ, les échantillons Bink 1, Bink 2 et XMA2 Xbox 360 de FFmpeg (nombre de blocs égal à la table de recherche), des VI de National Instruments (LabVIEW 20.0, sections nommées), une ROM N64 homebrew dont la paire de CRC recalculée égale l'en-tête, des homebrews DS de devkitPro (CRC du logo et de l'en-tête), une publication deno compile (son source retrouvé), l'OVMF de Debian (PK, KEK, db, dbx nommés), un paquet macOS signé (signature RSA valide jusqu'à l'autorité racine Apple), des images MicroPython ESP32, ESP32-C3 et ESP8266 (sommes et SHA-256 justes), les journaux d'essai auditd et Kubernetes d'Elastic |
| Émulateur | la vraie bibliothèque mathématique C (glibc) de 20 plateformes exécutée fonction par fonction : aucune réponse fausse sur 19 — sur le 68000, 38 fonctions sur 67 restent fausses — ; la vraie bibliothèque du compilateur (libgcc) de 22 processeurs : résultats identiques sur 20 (restent le 68000 et l’Xtensa) ; cryptographie RISC-V d’OpenSSL : 221 réponses justes |
| Descriptions de processeurs | formes d’instructions comparées aux définitions des architectures : PA-RISC 1 232 formes en 235 041 exécutions, SPARC 672 formes en 26 880 exécutions par variante, LoongArch 589 instructions et les 13 086 réponses connues des essais vectoriels de GCC — 0 erreur après correction |
| Noyaux Linux | symboles reconstruits à partir de l’image seule face au System.map officiel de dix noyaux sur sept architectures : 792 480 symboles, aucune adresse fausse |
| Systèmes entiers | Images Alpine 3.20.3, Debian 12.1 et Rocky Linux 9.3 (docker save et OCI) : 15, 89 et 119 composants ; le 30 novembre 2026, 30, 209 et 249 CVE distinctes d’après les avis des distributions elles-mêmes, CVE-2023-4911 (glibc) signalée comme exploitée par le catalogue KEV de la CISA ; aucun composant compté deux fois |
| Investigation Windows | 539 raccourcis réels sur 539 (un dossier Recent et les raccourcis de ses listes de raccourcis) lus sans erreur ni note de dommage — 2 éléments d’une classe non documentée gardés bruts ; 113 listes de raccourcis réelles sur 113 (24 automatiques, 89 personnalisées) ; les 5 enregistrements réels d’une corbeille ; $MFT, AppCompatCache (toutes les dispositions de Windows XP à 10), Amcache, SRUM, magasins de propriétés et jeux de propriétés OLE sur des données construites d’après les formats publiés |
| Règles Sigma | les 3 724 règles de SigmaHQ chargées ; 341 contrôles de non-régression sans écart ; 169 paires sur 169 d’exports EVTX et JSON des mêmes événements donnant les mêmes correspondances ; 14 formats de journaux Windows réécrits identiques |
| Empreintes TLS | JA4 : l’exemple complet de la spécification et ses huit cas d’ALPN reproduits ; JA3 : l’exemple du README (`ada70206…`) ; le JA4 publié de Chrome retrouvé dans de vraies captures, en TCP et en QUIC ; QUIC : clés et paquet Initial de l’annexe A de la RFC 9001 déchiffrés à l’octet près, un paquet altéré refusé |
| Appels système | esbuild pour 8 processeurs Linux : 32 à 45 appels directs chacun, 79 % à 93 % nommés (les autres ont un numéro calculé à l’exécution, et c’est dit) ; sa version macOS : aucun, à juste titre (Go y passe par libSystem) |
| Applications emportées | Les exécutables autonomes de Tailwind CSS sur huit versions de Bun (1.1.26 à 1.4.3) et opencode 1.4.4 pour Windows, Linux et macOS (1 357 modules, chaque taille exacte) ; Tailwind 3, pnpm 8 et 9 (bytecode V8, longueur de la source d'origine), JSPaint et gitlab-ci-local (pkg) ; Bicep (.NET single-file, 337 fichiers) ; WhyNotWin11 et MSEdgeRedirect (AutoIt : 3 361 et 3 619 lignes décompilées — toutes les lignes annoncées) ; les installeurs de Git pour Windows 2.20.1 et d'Inno Setup 6.7.4 et 7.1.1 ; le redistribuable Visual C++ (Burn, 47 fichiers) ; Steam Commander (PS2EXE) |
| SBOM et empreintes d'API | exports CycloneDX 1.5 et SPDX 2.3 de structure valide (champs requis, identifiants, références) sur des cibles Rust, Go, Android et .NET ; valeurs publiées de ROR13 et de Metasploit retrouvées ; aucune correspondance sûre d'empreinte d'API sur cmd.exe |
| Robustesse | ≈ 150 000 entrées passées au fuzz, 0 erreur interne ; outils 2.2 : 543 appels de plus ; outils 2.3 : 4 660 appels sur des copies abîmées de vrais PE, ELF, Mach-O, APK, binaires Go et Rust et des signatures de référence — 0 erreur interne, aucun appel de plus de 4 s, une fois corrigés les cas Mach-O qu’ils ont révélés ; outils 2.4 : 11 180 appels sur des copies abîmées d’images de conteneur, de paquets, de captures, de binaires, de catalogues, de fichiers glTF/KTX/DDS/Bink/XMA/Opus, de VI, de ROM, d’un exécutable Deno, de journaux d’audit, de paquets macOS, de magasins UEFI et d’images ESP32 — 0 erreur interne, aucun appel de plus de 4 s une fois corrigé le cas DDS qu’ils ont révélé ; lecteurs de 3.0 : 1 095 appels sur des copies abîmées des applications emportées et installeurs (Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt, AutoHotkey, Inno Setup, Burn, Delphi, ressources .NET, OneNote, PS2EXE) — 0 erreur interne, 0 appel de plus de 4 s une fois corrigé le cas révélé (répertoire de relocations PE abîmé lu entrée par entrée) ; lecteurs de parcours et d’investigation de 3.0 : 11 520 passages de données hostiles sur les 320 signatures des 267 types reconnus (identification, décodage et ouverture ; graine 42, 12 tours) — 0 erreur interne, aucun passage de plus de 1,5 s |

Méthode de chaque mesure : [CONTRIBUTING.md](CONTRIBUTING.md#quality-checks).

## Limites, en toute honnêteté

Une décompilation ne rend pas le source d'origine : noms, commentaires et types effacés à la compilation restent perdus, sauf informations de débogage. Opsis n'ouvre pas encore StuffIt 5, ACE, cromfs, Pack200, mruby, YARV, GDScript ni le cache PHP ; le code s390x est identifié mais pas désassemblé ; le code MIPS16e et micro-MIPS mêlé au code MIPS standard n’est pas suivi, et la variante d’un fabricant MIPS (Octeon, PlayStation 2…) se choisit à la main ; quelques jeux d’instructions sont nommés mais pas calculés par l’émulateur (DSP et MSA de MIPS, matrices d’Andes) ; l'observation d'interface graphique est limitée à Windows. Les signatures sont vérifiées hors ligne : la révocation des certificats n'est pas interrogée. Les anciennes bases RPM au format Berkeley DB (RHEL/CentOS 7 et 8) sont signalées mais pas lues, et les avis des distributions sont interrogés pour Debian, Ubuntu, Alpine, Rocky Linux et AlmaLinux (les autres systèmes sont inventoriés sans eux). KEV et EPSS demandent l'autorisation `network`, comme OSV. `hooks` écrit des scripts mais ne les lance jamais ; les empreintes QUIC viennent des paquets Initial, les seuls qu'un tiers puisse lire, par conception. L’arbre de programme des exécutables construits par LabVIEW (`LVzp`, codé par XOR) est listé mais non décodé ; les exécutables `deno compile` antérieurs à Deno 2.0 (queue eszip) sont reconnus sans que leurs fichiers soient listés ; les installeurs Inno Setup sont décrits (métadonnées, script `[Code]`, nombres) sans que les fichiers installés soient extraits (innoextract le fait), et les exécutables Nuitka « onefile » ne sont pas encore lus ; Bun 1.0 à 1.1.21, nexe 4 et AutoIt EA05/JB01 n'ont été vérifiés que sur des exemples construits d'après les sources ; un code d’amorçage N64 hors des cinq variantes CIC classiques laisse la CRC non vérifiée (dit, jamais deviné). Les règles Sigma de corrélation, les agrégations et le modificateur `expand` sont nommés et comptés, pas évalués. Les artefacts Windows qui demandent les droits d'administrateur pour être collectés (`$MFT`, SRUM, Amcache, la ruche SYSTEM) ont été vérifiés sur des exemples construits ; les clés de propriété AppUserModel sont montrées brutes et les éléments shell de classe 0x01 ne sont pas décodés. Les parcours de systèmes de fichiers s'arrêtent à une profondeur (de 24 à 128 niveaux selon le format) et à un nombre d'entrées annoncés. Un binaire protégé par une machine virtuelle commerciale reste difficile à lire.

## Documentation

| Document | Contenu |
|---|---|
| [docs/REFERENCE.md](docs/REFERENCE.md) | chaque outil et chaque paramètre |
| [docs/MCP.md](docs/MCP.md) | clients d'IA, profils, transport HTTP, preuves |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | fonctionnement interne |
| [docs/PARITY.md](docs/PARITY.md) | correspondance avec les 274 outils du REA d'origine (6.10.1 et 7.0.0) |
| [CONTRIBUTING.md](CONTRIBUTING.md) | développement, essais, ajout d'un outil |
| [CHANGELOG.md](CHANGELOG.md) | versions |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | moteurs embarqués et licences |

## Remerciements

Opsis est créé et maintenu par **NeoZ** ([github.com/isneoz1](https://github.com/isneoz1)). Son nom vient du grec ὄψις, « la vue » : voir à l’intérieur de ce qui a été construit pour rester opaque. Il s’appelait **Revelix** jusqu’à la 3.0 (et *REA V2* avant) : les commandes `revelix` et `rea2`, les variables `REVELIX_*` et `REA2_*`, le dossier de données et la base existants, ainsi que les entrées des clients MCP continuent de fonctionner ou sont repris. C’est une réécriture indépendante sous licence MIT, inspirée de [REA — Reverse Engineer Anything](https://github.com/morluto/rea). Il embarque le décompilateur et les spécifications SLEIGH de [Ghidra](https://github.com/NationalSecurityAgency/ghidra) (Apache-2.0), [Vineflower](https://github.com/Vineflower/vineflower), [YARA-X](https://github.com/VirusTotal/yara-x), [Z3](https://github.com/Z3Prover/z3), [iced](https://github.com/icedland/iced) et un portage de [TLSH](https://github.com/trendmicro/tlsh) (Apache-2.0) ; le calcul compatible ssdeep est une implémentation indépendante. Liste complète : [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

**Licence :** [MIT](LICENSE). À utiliser seulement sur des logiciels que vous avez le droit d'analyser.
