# Référence des outils

Les 136 outils de Revelix, groupe par groupe. Chacun s'appelle de la même façon depuis une IA (MCP), la ligne de commande (`revelix <outil> <fichier> --paramètre valeur`) et l'interface web. Document produit par `npm run docs` à partir du registre : il suit toujours le code.

**Légende** — ⭐ présent dans le profil MCP par défaut (les autres restent joignables par `find_tools` puis `call_tool`, ou avec `--profile full`) · ⏳ long (progression, annulable) · ✍️ écrit un fichier ou la base locale · 🔒 demande un droit (`revelix policy allow …`).

## Sommaire

- [Session et cibles](#session-et-cibles) —[`open`](#open), [`targets`](#targets), [`close`](#close), [`status`](#status), [`languages`](#languages), [`settings`](#settings), [`tools`](#tools)
- [Code natif](#code-natif) —[`inspect`](#inspect), [`functions`](#functions), [`function`](#function), [`decompile`](#decompile), [`decompile_all`](#decompile_all), [`disassemble`](#disassemble), [`pcode`](#pcode), [`instruction`](#instruction), [`go`](#go), [`signature`](#signature)
- [Flot et graphes](#flot-et-graphes) —[`xrefs`](#xrefs), [`callgraph`](#callgraph), [`cfg`](#cfg), [`call_args`](#call_args), [`calls`](#calls), [`trace`](#trace), [`slice`](#slice)
- [Données et recherche](#données-et-recherche) —[`read`](#read), [`search_bytes`](#search_bytes), [`strings`](#strings), [`search_code`](#search_code), [`demangle`](#demangle), [`address`](#address), [`deps`](#deps), [`stack_strings`](#stack_strings), [`xor_search`](#xor_search), [`transform`](#transform)
- [Types et annotations](#types-et-annotations) —[`annotate`](#annotate), [`types`](#types), [`symbols`](#symbols), [`pdb`](#pdb), [`dwarf`](#dwarf), [`classes`](#classes), [`export_names`](#export_names), [`infer_struct`](#infer_struct)
- [Protections des binaires](#protections-des-binaires) —[`hardening`](#hardening), [`exposure`](#exposure), [`verify_signature`](#verify_signature), [`sbom`](#sbom), [`secrets`](#secrets)
- [Triage et identification](#triage-et-identification) —[`identify`](#identify), [`cpu_guess`](#cpu_guess), [`hashes`](#hashes), [`yara_gen`](#yara_gen), [`deobfuscate`](#deobfuscate), [`iocs`](#iocs), [`find_keys`](#find_keys), [`api_hashes`](#api_hashes), [`syscalls`](#syscalls), [`yara`](#yara), [`sigma`](#sigma), [`crypto`](#crypto), [`triage`](#triage)
- [Émulation](#émulation) —[`coverage`](#coverage), [`hooks`](#hooks), [`emulate`](#emulate), [`solve`](#solve)
- [Modification](#modification) —[`assemble`](#assemble), [`patch`](#patch)
- [Comparaison](#comparaison) —[`image_diff`](#image_diff), [`har_diff`](#har_diff), [`diff`](#diff), [`diff_function`](#diff_function), [`similar`](#similar), [`port_names`](#port_names)
- [Formats et conteneurs](#formats-et-conteneurs) —[`app`](#app), [`package`](#package), [`unpack`](#unpack), [`decode`](#decode), [`sqlite`](#sqlite), [`pdf`](#pdf), [`ole`](#ole), [`windows_artifact`](#windows_artifact), [`model`](#model), [`gpu`](#gpu)
- [Langages gérés](#langages-gérés) —[`dotnet`](#dotnet), [`java`](#java), [`python`](#python), [`wasm`](#wasm), [`evm`](#evm), [`lua`](#lua), [`hermes`](#hermes), [`beam`](#beam), [`il2cpp`](#il2cpp), [`dart`](#dart), [`v8cache`](#v8cache), [`swf`](#swf), [`llvm`](#llvm)
- [Rust](#rust) —[`rust_info`](#rust_info), [`rust_decompile`](#rust_decompile), [`rust_functions`](#rust_functions), [`rust_project`](#rust_project)
- [Mobile](#mobile) —[`android`](#android), [`ios`](#ios), [`apple_resources`](#apple_resources), [`harmony`](#harmony)
- [Web et JavaScript](#web-et-javascript) —[`har`](#har), [`js`](#js)
- [Réseau et protocoles](#réseau-et-protocoles) —[`endpoints`](#endpoints), [`pcap`](#pcap), [`signal`](#signal), [`protobuf_schemas`](#protobuf_schemas)
- [Micrologiciels](#micrologiciels) —[`firmware`](#firmware), [`scan_embedded`](#scan_embedded), [`extract_firmware`](#extract_firmware), [`uefi`](#uefi), [`linux_kernel`](#linux_kernel)
- [Exécution et appareils](#exécution-et-appareils) —[`console`](#console), [`browser`](#browser), [`device`](#device), [`process`](#process)
- [Outils externes](#outils-externes) —[`external`](#external), [`external_install`](#external_install), [`external_run`](#external_run), [`federate`](#federate)
- [Pilotage automatique](#pilotage-automatique) —[`appgraph`](#appgraph), [`report`](#report), [`batch`](#batch), [`job`](#job), [`explain`](#explain), [`guide`](#guide), [`check`](#check)
- [Connaissances](#connaissances) —[`evidence`](#evidence), [`evidence_export`](#evidence_export), [`unknown`](#unknown), [`progress`](#progress), [`evidence_import`](#evidence_import), [`forget`](#forget), [`evidence_compare`](#evidence_compare)

## Session et cibles

<a id="open"></a>
### `open` — Ouvrir une cible ⭐

Ouvre un fichier (tout format) : identité, empreintes, architecture et étapes conseillées. Binaire brut : préciser lang (ex. ARM:LE:32:Cortex) et base.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `path` *(obligatoire)* | string |  | chemin du fichier |
| `arch` | string |  | tranche d’un Mach-O universel (arm64, x86_64) |
| `lang` | string |  | langage SLEIGH pour un binaire brut (voir languages) |
| `base` | integer |  | adresse de base d’un binaire brut |
| `entry` | integer |  | point d’entrée d’un binaire brut |

```sh
revelix open --path …
```

<a id="targets"></a>
### `targets` — Cibles ⭐

Liste les cibles ouvertes et celles déjà vues.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `known` | boolean | `false` | inclure les cibles des sessions passées |

```sh
revelix targets
```

<a id="close"></a>
### `close` — Fermer une cible

Ferme une cible et libère sa mémoire (annotations et preuves conservées).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |

```sh
revelix close cible
```

<a id="status"></a>
### `status` — État

État de Revelix : cibles, base de connaissances, moteurs, politique.

```sh
revelix status
```

<a id="languages"></a>
### `languages` — Processeurs

Processeurs (langages SLEIGH) pris en charge, pour ouvrir un binaire brut.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `filter` | string |  | regex |

```sh
revelix languages
```

<a id="settings"></a>
### `settings` — Réglages

Réglages durables : processus parallèles, longueur des résultats, durée d’analyse, mémoire, profil MCP, serveurs de symboles. Les droits (exécution, réseau, appareil, écriture) ne se changent que par « revelix policy ».

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `action` | `list` · `set` · `reset` | `"list"` | action |
| `key` | string |  | réglage |
| `value` | string |  | valeur (set) |

```sh
revelix settings --action list
```

<a id="tools"></a>
### `tools` — Catalogue

Liste tous les outils par groupe.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `group` | string |  | groupe |

```sh
revelix tools
```

## Code natif

<a id="inspect"></a>
### `inspect` — Inspecter un binaire ⭐

Structures d’un PE/ELF/Mach-O/COFF selon la vue : sections, imports, exports, ressources, signatures, protections, Objective-C…

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `sections` · `imports` · `exports` · `symbols` · `relocations` · `resources` · `version` · `manifest` · `certificates` · `debug` · `rich` · `loadconfig` · `tls` · `dependencies` · `notes` · `dynamic` · `hardening` · `objc` · `codesign` · `slices` · `unwind` · `entropy` · `overlay` · `function_starts` · `data_in_code` | `"overview"` | vue |
| `filter` | string |  | filtre (regex) |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix inspect cible --view overview
```

<a id="functions"></a>
### `functions` — Lister les fonctions ⭐

Fonctions découvertes, avec filtre, tri et mesures.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `filter` | string |  | regex sur le nom |
| `sort` | `address` · `size` · `complexity` · `callers` · `name` | `"address"` | tri |
| `named` | boolean | `false` | seulement celles qui ont un vrai nom |
| `min_size` | integer |  | taille minimale |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix functions cible --sort address
```

<a id="function"></a>
### `function` — Dossier d’une fonction ⭐

Tout sur une fonction : pseudo-C, appelants, appelés, chaînes, mesures.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `func` *(obligatoire)* | string |  | nom ou adresse |
| `code` | boolean | `true` | inclure le pseudo-C |

```sh
revelix function cible --func …
```

<a id="decompile"></a>
### `decompile` — Décompiler ⭐

Pseudo-C (moteur Ghidra embarqué, 180 processeurs) d’une ou plusieurs fonctions natives, avec l’adresse de chaque ligne au besoin.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `func` *(obligatoire)* | liste de string |  | noms ou adresses |
| `addresses` | boolean | `false` | afficher l’adresse de chaque ligne |
| `timeout` | integer | `60` | secondes par fonction |

```sh
revelix decompile cible --func …
```

<a id="decompile_all"></a>
### `decompile_all` — Tout décompiler ⏳ ✍️

Décompile toutes les fonctions en parallèle et écrit des fichiers C dans un nouveau dossier.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `out` *(obligatoire)* | string |  | dossier de sortie (ne doit pas exister) |
| `filter` | string |  | regex sur le nom |
| `max` | integer | `20000` | nombre maximal de fonctions |

```sh
revelix decompile_all cible --out …
```

<a id="disassemble"></a>
### `disassemble` — Désassembler ⭐

Assembleur d’une fonction ou d’une adresse (180 processeurs), avec noms, chaînes et vos commentaires en regard des instructions.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `at` *(obligatoire)* | string |  | fonction ou adresse |
| `count` | integer |  | instructions (sinon toute la fonction) |
| `bytes` | boolean | `false` | afficher les octets |
| `syntax` | `intel` · `nasm` · `masm` · `gas` | `"intel"` | syntaxe x86 |

```sh
revelix disassemble cible --at …
```

<a id="pcode"></a>
### `pcode` — P-code

Représentation intermédiaire SLEIGH (p-code) d’une plage, pour tout processeur.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `at` *(obligatoire)* | string |  | adresse ou fonction |
| `count` | integer | `40` | instructions (max 2000) |

```sh
revelix pcode cible --at …
```

<a id="instruction"></a>
### `instruction` — Détail d’une instruction

Une instruction en détail : octets, opérandes lus et écrits, drapeaux, jeu d’instructions requis, effet sur la pile, p-code.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `at` *(obligatoire)* | string |  | adresse |

```sh
revelix instruction cible --at …
```

<a id="go"></a>
### `go` — Go

Binaire Go : version, modules et versions, options de construction, fonctions par paquet avec fichier:ligne, types (structures, interfaces, méthodes), implémentations.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `packages` · `functions` · `files` · `types` · `type` · `itabs` | `"overview"` | vue |
| `name` | string |  | type |
| `filter` | string |  | regex |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix go cible --view overview
```

<a id="signature"></a>
### `signature` — Signature d’octets

Signature d’octets la plus courte qui désigne une fonction ou une adresse de façon unique, les octets dépendant des adresses remplacés par des jokers : écritures IDA, x64dbg / Cheat Engine, C (octets + masque) et YARA. in= la cherche dans une autre version ; find= cherche une signature existante.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `at` | string |  | fonction ou adresse |
| `find` | string |  | signature à chercher (IDA « 48 8B ? ? », x64dbg « 48 8B ?? ?? » ou YARA « { 48 8B [2] } ») |
| `in` | string |  | autre cible où chercher la signature |
| `mode` | `strict` · `normal` · `loose` | `"normal"` | jokers : strict (adresses et appels lointains), normal (+ tous les sauts), loose (+ toutes les constantes) |
| `max` | integer | `96` | longueur maximale (octets) (min 8, max 1024) |
| `limit` | integer | `20` | résultats d’une recherche (min 1, max 1000) |

```sh
revelix signature cible
```

## Flot et graphes

<a id="xrefs"></a>
### `xrefs` — Références croisées ⭐

Qui utilise une adresse, une fonction, un import ou une chaîne (ou ce qu’une fonction utilise).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `at` *(obligatoire)* | string |  | adresse, nom, import, ou texte d’une chaîne |
| `direction` | `to` · `from` | `"to"` | vers ou depuis |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix xrefs cible --at … --direction to
```

<a id="callgraph"></a>
### `callgraph` — Graphe d’appels ⭐

Appelants/appelés sur plusieurs niveaux, ou chemins entre deux fonctions.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `func` *(obligatoire)* | string |  | fonction de départ |
| `to` | string |  | fonction d’arrivée : cherche les chemins |
| `direction` | `callees` · `callers` | `"callees"` | sens |
| `depth` | integer | `3` | profondeur (min 1, max 12) |
| `max` | integer | `200` | nœuds |

```sh
revelix callgraph cible --func …
```

<a id="cfg"></a>
### `cfg` — Graphe de flot

Blocs de base et arêtes d’une fonction (texte, DOT ou Mermaid).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `func` *(obligatoire)* | string |  | fonction |
| `format` | `text` · `dot` · `mermaid` | `"text"` | format |

```sh
revelix cfg cible --func … --format text
```

<a id="call_args"></a>
### `call_args` — Arguments des appels ⭐ ⏳

Valeurs passées à chaque appel d’une fonction ou d’un import (chaînes, constantes, noms), lues dans le pseudo-C des appelants : ce que reçoivent GetProcAddress, dlsym, LoadLibrary, open, RegOpenKeyEx, CreateFile…

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `func` *(obligatoire)* | string |  | fonction ou import appelé |
| `filter` | string |  | regex sur les arguments |
| `limit` | integer | `30` | fonctions appelantes décompilées (min 1, max 500) |
| `offset` | integer | `0` | décalage dans la liste des appelants (min 0) |
| `timeout` | integer | `120` | secondes par fonction (min 5, max 900) |

```sh
revelix call_args cible --func …
```

<a id="calls"></a>
### `calls` — Sites d’appel

Tous les appels d’une fonction : cible directe, import, calculée par registre ; pour les appels indirects, candidats tirés des tables virtuelles et des tables de pointeurs.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `func` *(obligatoire)* | string |  | fonction |
| `candidates` | integer | `8` | candidats par appel indirect |

```sh
revelix calls cible --func …
```

<a id="trace"></a>
### `trace` — Suivre une fonctionnalité ⭐

Part d’un mot (texte affiché, nom, import, constante) et remonte : chaînes et symboles correspondants, fonctions qui les utilisent, appelants jusqu’aux points d’entrée et exports.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `query` *(obligatoire)* | string |  | texte, regex, nom ou import |
| `depth` | integer | `6` | niveaux d’appelants (min 1, max 20) |
| `limit` | integer | `20` | fonctions au maximum |

```sh
revelix trace cible --query …
```

<a id="slice"></a>
### `slice` — Flot de données

Suit une variable ou un paramètre dans le pseudo-C d’une fonction : d’où vient sa valeur (backward) ou ce qu’elle influence (forward). Approximation textuelle, sans analyse d’alias.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `func` *(obligatoire)* | string |  | fonction |
| `variable` | string |  | variable ou paramètre (sinon : liste) |
| `direction` | `backward` · `forward` | `"backward"` | sens |

```sh
revelix slice cible --func …
```

## Données et recherche

<a id="read"></a>
### `read` — Lire des octets ⭐

Lit la mémoire ou le fichier : hexadécimal, entiers, chaînes, pointeurs ; ou applique un type C à l’adresse (type=« IMAGE_DOS_HEADER », « struct foo[4] »…) et montre chaque champ.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `at` *(obligatoire)* | string |  | adresse, nom, ou file:0x… (décalage dans le fichier) |
| `size` | integer | `128` | octets (min 1, max 65536) |
| `as` | `hex` · `u8` · `u16` · `u32` · `u64` · `f32` · `f64` · `ptr` · `string` · `utf16` · `base64` | `"hex"` | interprétation |
| `type` | string |  | type C appliqué à l’adresse (struct, union, tableau, pointeur, énumération…) ; types définis par « types » ou connus (Win32, libc, JNI) |

```sh
revelix read cible --at …
```

<a id="search_bytes"></a>
### `search_bytes` — Chercher des octets

Cherche un motif hexadécimal (?? = libre), un texte ASCII/UTF-16 ou un entier dans le fichier.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `hex` | string |  | motif, ex. « 48 8b ?? 05 » |
| `text` | string |  | texte |
| `utf16` | boolean | `false` | texte en UTF-16 |
| `limit` | integer | `50` | résultats |

```sh
revelix search_bytes cible
```

<a id="strings"></a>
### `strings` — Chaînes ⭐

Chaînes de la cible (tout format), classées (url, chemin, clé, format…), avec leur fonction utilisatrice.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `filter` | string |  | regex |
| `kind` | string |  | classe : url, ip, email, path, registry, domain, guid, base64, format, sql, crypto, command, key, error |
| `min` | integer | `5` | longueur minimale (min 2) |
| `xrefs` | boolean | `false` | fonctions qui l’utilisent |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix strings cible
```

<a id="search_code"></a>
### `search_code` — Chercher dans le code

Regex dans les noms de fonctions, imports, chaînes, dans les instructions de toutes les fonctions (instructions : mnémonique, opérandes et cible résolue, ex. « rdtsc|cpuid », « call.*VirtualAlloc ») ou dans le pseudo-C (decompiled).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `query` *(obligatoire)* | string |  | regex |
| `where` | `names` · `imports` · `strings` · `all` · `instructions` · `decompiled` | `"all"` | où chercher |
| `max_functions` | integer | `400` | fonctions à décompiler |
| `limit` | integer | `60` | résultats |

```sh
revelix search_code cible --query … --where all
```

<a id="demangle"></a>
### `demangle` — Démangler

Démangle des noms C++ (Itanium/MSVC), Rust, D, Swift.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `names` *(obligatoire)* | liste de string |  | noms |

```sh
revelix demangle --names …
```

<a id="address"></a>
### `address` — Contexte d’une adresse ⭐

Tout sur une ou plusieurs adresses : VA, RVA, position dans le fichier, segment, fonction, nom, chaîne, pointeur, références, annotations ; signets de la cible sans argument.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `at` | liste de string |  | adresses, noms, file:0x400, rva:0x1000 |
| `step` | integer | `0` | avance (+n) ou recule (-n) de n objets analysés (fonctions, noms, chaînes) |

```sh
revelix address cible
```

<a id="deps"></a>
### `deps` — Dépendances natives

Arbre des bibliothèques d’un PE, ELF ou Mach-O, résolues comme le ferait le chargeur (dossier, RUNPATH/$ORIGIN, @rpath, système) ; signale les manquantes.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `depth` | integer | `3` | niveaux (min 1, max 8) |
| `roots` | liste de string |  | dossiers supplémentaires où chercher (racine d’un système, Frameworks…) |

```sh
revelix deps cible
```

<a id="stack_strings"></a>
### `stack_strings` — Chaînes construites sur la pile

Chaînes écrites octet par octet dans le cadre de pile (mov [rsp+n], imm ; registre chargé puis copié ; push imm32), invisibles pour strings : x86 et x64. Par fonction, avec l’adresse de la première écriture.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `func` | string |  | fonction (sinon : toutes) |
| `min` | integer | `4` | caractères au moins (min 2, max 64) |
| `filter` | string |  | regex sur le texte |
| `limit` | integer | `200` | résultats (min 1, max 20000) |

```sh
revelix stack_strings cible
```

<a id="xor_search"></a>
### `xor_search` — Chaînes masquées par XOR

Texte masqué par un XOR ou une addition d’un octet (adresses, URL, API, chemins, en-tête PE « This program… ») : clé, position et texte décodé. Une seule passe quel que soit le nombre de clés.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `min` | integer | `6` | caractères au moins (min 4, max 200) |
| `filter` | string |  | regex sur le texte décodé |
| `limit` | integer | `100` | résultats (min 1, max 5000) |

```sh
revelix xor_search cible
```

<a id="transform"></a>
### `transform` — Transformer des données ⭐

Décode, déchiffre et décompresse en chaîne, à la manière de CyberChef : Base64 (alphabet libre), Base32, Base58, Ascii85, hexadécimal, URL, échappements, codes de caractères, XOR, ROT, RC4, AES (ECB, CBC, CTR, CFB, OFB, GCM), DES, 3DES, ChaCha20, Salsa20, TEA, XTEA, empreintes, zlib, gzip, LZMA, XZ, bzip2, LZ4, Zstandard, Brotli, Snappy, LZNT1, Xpress, LZO, LZFSE, LZVN, LZW. « auto » retire seul les couches reconnues. Sur un texte (data=), la cible ou une plage (at=, size=) ; open=true analyse le résultat comme une nouvelle cible.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `ops` *(obligatoire)* | string |  | opérations séparées par « \| », ex. « base64 \| xor 0x5a \| zlib » ; « auto » devine les couches ; « list » donne la liste |
| `data` | string |  | texte à transformer (au lieu de la cible) |
| `at` | string |  | début dans la cible : adresse, nom ou file:0x… (défaut : début du fichier) |
| `size` | integer |  | octets à lire (défaut : jusqu’à la fin du segment ou du fichier ; 512 Mio au plus, le reste est signalé) (min 1) |
| `as` | `auto` · `text` · `hex` · `base64` · `strings` | `"auto"` | affichage du résultat |
| `limit` | integer | `4096` | octets affichés (min 16, max 1048576) |
| `out` | string |  | fichier où écrire le résultat |
| `open` | boolean | `false` | ouvrir le résultat comme une nouvelle cible |

```sh
revelix transform cible --ops …
```

## Types et annotations

<a id="annotate"></a>
### `annotate` — Annoter ⭐

Renomme, commente, type ou prototypes : persistant, réappliqué à la décompilation. undo annule.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `at` | string |  | adresse ou fonction |
| `name` | string |  | nouveau nom (vide = retirer) |
| `comment` | string |  | commentaire (vide = retirer) |
| `prototype` | string |  | ex. « int connecter(char *hote, ushort port); » |
| `type` | string |  | type C d’une donnée, ex. « struct config * » |
| `var` | string |  | variable locale à modifier |
| `var_name` | string |  | nouveau nom de la variable |
| `var_type` | string |  | nouveau type de la variable |
| `noreturn` | boolean |  | la fonction ne revient pas |
| `bookmark` | string |  | signet |
| `undo` | integer |  | annule les n dernières annotations |
| `batch` | liste de object |  | plusieurs annotations d’un coup |

```sh
revelix annotate cible
```

<a id="types"></a>
### `types` — Types C ⭐

Définit des types C (struct, enum, typedef), les affiche, ou cherche une API/constante (20 000 fonctions Win32 + libc).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `define` | string |  | déclarations C |
| `show` | string |  | type ou fonction à afficher |
| `search` | string |  | regex sur les API connues |
| `constant` | string |  | valeur d’un code WM_/ERROR_/STATUS_/HRESULT à nommer |

```sh
revelix types cible
```

<a id="symbols"></a>
### `symbols` — Symboles de débogage ⭐

Informations de débogage rattachées (PDB, DWARF, dSYM, Go, mini-symboles) ; load charge un fichier séparé (PDB, .debug, DWARF, ou fichier map MSVC, IDA, GNU ld, lld, ld64), fetch télécharge le PDB (droit réseau). Noms, types et prototypes servent ensuite au décompilateur.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `action` | `status` · `load` · `fetch` | `"status"` | action |
| `path` | string |  | fichier PDB, .debug, DWARF ou .map (load) |

```sh
revelix symbols cible --action status
```

<a id="pdb"></a>
### `pdb` — PDB

Contenu d’un PDB Windows (cible .pdb, ou PDB rattaché à un PE) : fonctions avec prototypes et variables, types, modules, lignes source ; PDB portable .NET : documents, méthodes, variables, lignes, sources intégrées.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `functions` · `function` · `data` · `types` · `type` · `modules` · `lines` | `"overview"` | vue |
| `name` | string |  | fonction, type ou module |
| `filter` | string |  | regex |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix pdb cible --view overview
```

<a id="dwarf"></a>
### `dwarf` — DWARF

Informations DWARF 2 à 5 : unités, fonctions avec prototypes, types, variables globales, lignes source, adresse → fichier:ligne.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `units` · `functions` · `types` · `type` · `variables` · `lines` · `address` | `"overview"` | vue |
| `name` | string |  | type, unité ou adresse |
| `filter` | string |  | regex |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix dwarf cible --view overview
```

<a id="classes"></a>
### `classes` — Classes ⭐

Classes retrouvées dans le code natif : C++ (RTTI MSVC et Itanium : héritage, tables virtuelles), Objective-C, Swift (champs, protocoles). apply=true nomme les méthodes virtuelles.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `list` · `class` · `hierarchy` | `"list"` | vue |
| `lang` | `all` · `cpp` · `objc` · `swift` | `"all"` | langage |
| `name` | string |  | classe |
| `filter` | string |  | regex |
| `apply` | boolean | `false` | nommer les méthodes virtuelles C++ |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix classes cible --view list --lang all
```

<a id="export_names"></a>
### `export_names` — Exporter vers d’autres outils ✍️

Noms, commentaires et prototypes (analyse et annotations) en script prêt à charger : IDA (IDC, IDAPython), Ghidra, Binary Ninja, rizin/radare2, base x64dbg, CSV. Adresses relatives à la base de l’image quand l’outil le permet. Sans path, le script est rendu.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `format` | `idc` · `idapython` · `ghidra` · `binja` · `rizin` · `x64dbg` · `csv` | `"idapython"` | format |
| `source` | `all` · `annotations` | `"all"` | noms à reporter : tous les noms choisis, ou seulement les annotations |
| `filter` | string |  | regex sur les noms et textes |
| `path` | string |  | fichier de sortie (sinon : texte rendu) |

```sh
revelix export_names cible --format idapython --source all
```

<a id="infer_struct"></a>
### `infer_struct` — Reconstruire une structure ⏳

Reconstruit la structure C pointée par un paramètre d’une fonction à partir de ses accès dans le pseudo-C (décalages, tailles, types, lectures/écritures, tableaux, table virtuelle), en suivant les fonctions appelées qui reçoivent ce pointeur ou une sous-structure. apply=true définit le type et l’applique au paramètre : le pseudo-C montre alors param->champ. Tous les processeurs.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `func` *(obligatoire)* | string |  | fonction |
| `param` | string | `"1"` | paramètre : numéro (1 = premier) ou nom (param_1) |
| `depth` | integer | `2` | profondeur de suivi dans les fonctions appelées (min 0, max 4) |
| `name` | string |  | nom de la structure (défaut : s_<fonction>_<paramètre>) |
| `apply` | boolean | `false` | définir la structure et typer le paramètre |

```sh
revelix infer_struct cible --func …
```

## Protections des binaires

<a id="hardening"></a>
### `hardening` — Protections ⭐

Protections compilées dans un binaire : ASLR/PIE, DEP/NX, RELRO, CFG, CET, canari, signature.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |

```sh
revelix hardening cible
```

<a id="exposure"></a>
### `exposure` — Traces dans une version livrée ⏳

Ce qu’un fichier ou un dossier livré laisse voir et qu’il vaut mieux retirer avant publication : symboles et cartes source, chemins et noms d’utilisateur, clés, fichiers .env/.git, adresses internes, protections absentes.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `path` | string |  | dossier ou fichier (sinon : cible) |
| `max` | integer | `2000` | fichiers au maximum |

```sh
revelix exposure cible
```

<a id="verify_signature"></a>
### `verify_signature` — Vérifier la signature ⭐

Vérifie une signature de code : Authenticode des exécutables Windows (empreinte du fichier recalculée, signature contrôlée, chaîne de certificats, horodatage, signatures imbriquées), signature de code Apple (chaque page du code contre le CodeDirectory, puis le CMS), modules du noyau Linux, APK (schémas v2, v3 et v3.1 : empreintes SHA-256 et verity), archives JAR et APK v1 (comme jarsigner), et fichiers système Windows signés par catalogue (empreinte cherchée dans les quelque 5 000 catalogues du système, catalogue vérifié ; un fichier de Microsoft absent des catalogues est signalé). Dit si le fichier a été modifié après la signature. path= vérifie tout un dossier ; un fichier .cat se vérifie lui-même.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `path` | string |  | dossier : vérifier chaque fichier signable |
| `max` | integer | `2000` | fichiers au plus (dossier) (min 1, max 100000) |
| `catalogs` | string |  | dossier de catalogues .cat (par défaut, celui de Windows : CatRoot) |

```sh
revelix verify_signature cible
```

<a id="sbom"></a>
### `sbom` — Inventaire logiciel (SBOM) ⭐ ⏳ ✍️

Inventaire des composants, avec leurs versions : crates Rust (cargo-auditable compris), modules Go, assemblées .NET référencées, bibliothèques Maven/AndroidX/Kotlin (JAR « fat » imbriqués compris), paquets npm, PyPI et NuGet, bibliothèques natives reconnues à leur chaîne de version (OpenSSL, zlib, SQLite, curl, FFmpeg, Qt, Electron, Unity…), dépendances dynamiques, outils de construction. Systèmes entiers : paquets installés (Debian/Ubuntu, Alpine, RPM, OpenWrt) et identité du système, d’une image de conteneur (docker save, OCI, couches superposées), d’un .deb, d’un tar ou d’un dossier (path=). Exports CycloneDX 1.5 et SPDX 2.3. vulns=true interroge OSV.dev (par paquet source et version de la distribution pour les systèmes) et priorise : failles activement exploitées (catalogue KEV de la CISA) et probabilité d’exploitation (EPSS de FIRST) ; seuls des noms, versions et identifiants CVE sortent, sur autorisation réseau.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `format` | `table` · `cyclonedx` · `spdx` | `"table"` | présentation ou export |
| `vulns` | boolean | `false` | chercher les vulnérabilités connues et les prioriser (OSV.dev, CISA KEV, FIRST EPSS ; réseau) |
| `out` | string |  | fichier d’export (cyclonedx ou spdx) |
| `limit` | integer | `300` | composants affichés (min 1, max 100000) |
| `path` | string |  | dossier : système de fichiers extrait, installation, image décompressée |
| `max` | integer | `200000` | fichiers au plus (dossier) (min 1, max 5000000) |

```sh
revelix sbom cible --format table
```

<a id="secrets"></a>
### `secrets` — Secrets oubliés

Cherche des secrets laissés dans un fichier (clés privées, jetons, mots de passe) pour les faire retirer ; valeurs masquées. Accepte un dossier.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `path` | string |  | dossier |
| `max` | integer | `3000` | fichiers au maximum |

```sh
revelix secrets cible
```

## Triage et identification

<a id="identify"></a>
### `identify` — Identifier ⭐

Identifie un fichier ou un dossier entier : format, empreintes, entropie.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `path` | string |  | dossier à inventorier |
| `limit` | integer | `200` | nombre maximal de fichiers |

```sh
revelix identify cible
```

<a id="cpu_guess"></a>
### `cpu_guess` — Deviner le processeur

Code brut (micrologiciel, extrait mémoire, code sans en-tête) : processeur et boutisme les plus probables d’après les retours, prologues et appels caractéristiques de 25 architectures (ARM, Thumb, AArch64, MIPS, PowerPC, RISC-V, x86, SPARC, SuperH, 68000, AVR, MSP430, LoongArch, Xtensa, s390x…), au-delà du hasard ; langage à passer à open.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `offset` | integer | `0` | début de la zone dans le fichier (min 0) |
| `size` | integer | `0` | octets examinés (0 : jusqu’à la fin, 64 Mo au plus) (min 0) |
| `top` | integer | `5` | candidats (min 1, max 30) |

```sh
revelix cpu_guess cible
```

<a id="hashes"></a>
### `hashes` — Empreintes

Toutes les empreintes d’un fichier : MD5, SHA-1, SHA-256, SHA-512, CRC32, ssdeep et TLSH (empreintes floues), imphash, authentihash et en-tête Rich (PE), identifiants de construction (PDB, build-id, UUID, Go). with= compare à une autre cible ou à une empreinte ssdeep/TLSH ; path= regroupe les fichiers semblables d’un dossier.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `with` | string |  | autre cible, ou empreinte ssdeep / TLSH, à comparer |
| `path` | string |  | dossier : empreintes de chaque fichier et groupes de fichiers semblables |
| `sections` | boolean | `false` | empreintes de chaque section |
| `threshold` | integer | `70` | distance TLSH maximale pour regrouper (dossier) (min 0, max 400) |
| `max` | integer | `500` | fichiers au maximum (dossier) (min 1, max 20000) |

```sh
revelix hashes cible
```

<a id="yara_gen"></a>
### `yara_gen` — Générer une règle YARA ⏳ ✍️

Écrit une règle YARA pour la cible : chaînes les plus caractéristiques (sans noms d’API ni chaînes des bibliothèques usuelles), motifs de code à jokers des fonctions qui les utilisent, en-tête et taille du fichier. La règle est compilée par YARA-X et vérifiée sur la cible ; exclude=dossier de fichiers sains écarte ce qui y figure aussi et y vérifie l’absence de faux positifs.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `name` | string |  | nom de la règle |
| `strings` | integer | `10` | chaînes au plus (min 0, max 60) |
| `code` | integer | `3` | motifs de code au plus (min 0, max 20) |
| `funcs` | string |  | fonctions à signer, séparées par des virgules (sinon : choisies d’après les chaînes) |
| `exclude` | string |  | dossier de fichiers sains (faux positifs à éviter) |
| `condition` | `auto` · `all` · `any` | `"auto"` | condition : auto (moitié des chaînes ou les motifs de code), all, any |
| `imphash` | boolean | `false` | ajouter « ou pe.imphash() == … » (PE) |
| `mode` | `strict` · `normal` · `loose` | `"normal"` | jokers : strict (adresses et appels lointains), normal (+ tous les sauts), loose (+ toutes les constantes) |
| `max` | integer | `1000` | fichiers sains au plus (min 1, max 100000) |
| `out` | string |  | fichier .yar à écrire |

```sh
revelix yara_gen cible
```

<a id="deobfuscate"></a>
### `deobfuscate` — Désobscurcir un script ✍️

Désobscurcit sans rien exécuter un script PowerShell, VBScript/VBA (macros d’un document Office comprises), batch ou JavaScript simple : concaténations, [char], -f, -join, -replace, inversions, Base64, flux compressés, -EncodedCommand, constantes propagées, $env:ComSpec[4,15,25], Chr(), StrReverse(), carets et %VAR:~n,m%. Les charges décodées deviennent des couches, désobscurcies à leur tour ; comportements et indicateurs relevés.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `data` | string |  | script à désobscurcir (au lieu de la cible) |
| `lang` | `auto` · `powershell` · `vbscript` · `batch` · `javascript` | `"auto"` | langage |
| `layer` | integer |  | couche à afficher en entier (0 = le script) (min 0, max 100) |
| `limit` | integer | `8000` | caractères affichés par couche (min 200, max 4194304) |
| `out` | string |  | fichier où écrire le résultat (script et couches) |

```sh
revelix deobfuscate cible --lang auto
```

<a id="iocs"></a>
### `iocs` — Indicateurs de compromission ⭐ ⏳ ✍️

Indicateurs tirés de la cible ou d’un dossier : URL, domaines, IPv4/IPv6, courriels, clés de registre, chemins, mutex, tubes nommés, agents HTTP, portefeuilles (Bitcoin vérifiés par somme de contrôle, Ethereum, Monero), empreintes, CVE, y compris dans les chaînes masquées par XOR, construites sur la pile ou codées en Base64. Infrastructure bénigne et adresses privées écartées. Exports CSV, JSON, STIX 2.1 et règles Suricata.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `path` | string |  | dossier à analyser (au lieu de la cible) |
| `type` | string |  | types à garder, séparés par des virgules (url, domaine, ipv4, ipv6, courriel, registre, chemin, objet_nomme, tube_nomme, user_agent, bitcoin, ethereum, monero, empreinte, cve) |
| `format` | `table` · `csv` · `json` · `stix` · `misp` · `suricata` | `"table"` | présentation ou export |
| `defang` | boolean | `false` | neutraliser les valeurs (hxxp://, [.]) pour les partager sans lien actif |
| `private` | boolean | `false` | garder les adresses IP privées ou réservées |
| `benign` | boolean | `false` | garder l’infrastructure bénigne (Microsoft, autorités de certification, W3C…) |
| `hidden` | boolean | `true` | chercher aussi dans les chaînes masquées (XOR, pile, Base64) |
| `limit` | integer | `200` | valeurs affichées par type (min 1, max 100000) |
| `max` | integer | `2000` | fichiers au plus (dossier) (min 1, max 100000) |
| `out` | string |  | fichier d’export (csv, json, stix ou suricata) |

```sh
revelix iocs cible
```

<a id="find_keys"></a>
### `find_keys` — Clés cryptographiques ⏳ ✍️

Clés présentes dans un fichier ou un vidage mémoire : tables de clés AES-128/192/256 déroulées (ordre FIPS ou mots inversés), clés privées RSA, EC et Ed25519 (PKCS#1, PKCS#8, SEC1, PEM), certificats X.509, clés OpenSSH et PuTTY, clés Bitcoin WIF ; chacune validée. Valeurs masquées sauf reveal=true ; out=dossier les extrait (PEM, DER, hexadécimal).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `aes` | boolean | `true` | chercher les tables de clés AES |
| `align` | `4` · `1` | `"4"` | pas de recherche AES : 4 (rapide, alignement usuel) ou 1 (tout décalage) |
| `max_mb` | integer | `0` | mégaoctets examinés pour AES (0 = tout le fichier) (min 0, max 1048576) |
| `reveal` | boolean | `false` | montrer les clés en entier |
| `out` | string |  | dossier où extraire les clés trouvées |
| `limit` | integer | `500` | résultats (min 1, max 100000) |

```sh
revelix find_keys cible --align 4
```

<a id="api_hashes"></a>
### `api_hashes` — Empreintes d’API ⏳

Reconnaît les API Windows résolues par empreinte, procédé des codes d’injection et de nombreux logiciels malveillants : ROR13 (classique et Metasploit), CRC32, DJB2, FNV-1/1a, SDBM, ROL5/XOR, ROR7… calculées pour 20 600 API connues et cherchées dans les instructions et les données. Confiance forte quand plusieurs API partagent le même algorithme. apply=true commente chaque instruction concernée.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `all` | boolean | `false` | montrer aussi les correspondances isolées (confiance faible) |
| `apply` | boolean | `false` | commenter les instructions (API trouvée et algorithme) |
| `limit` | integer | `300` | résultats (min 1, max 100000) |

```sh
revelix api_hashes cible
```

<a id="syscalls"></a>
### `syscalls` — Appels système ⏳

Appels système directs du code (sans passer par une bibliothèque) : Linux x86, x86-64, ARM, arm64, MIPS, PowerPC, RISC-V, LoongArch et macOS, nommés d’après les tables officielles du noyau (Linux 6.12, XNU) ; Windows : appels directs signalés avec leur numéro de service (procédé de contournement des surveillances). Regroupés par appel, avec ce qui mérite l’attention (ptrace, chargement de module, exécution sans fichier, réseau…). Utile pour les binaires statiques, Go, le shellcode et les logiciels malveillants pour objets connectés.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `all` | boolean | `false` | chaque site plutôt que le regroupement par appel |
| `limit` | integer | `300` | lignes (min 1, max 100000) |

```sh
revelix syscalls cible
```

<a id="yara"></a>
### `yara` — YARA ⭐

Analyse avec des règles YARA (moteur YARA-X embarqué) : règles en texte, fichier ou dossier ; sur la cible ou sur tous les fichiers d’un dossier.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `rules` | string |  | règles YARA |
| `file` | string |  | fichier ou dossier de règles (.yar, .yara) |
| `path` | string |  | dossier à analyser (au lieu de la cible) |
| `max` | integer | `2000` | fichiers au maximum |
| `timeout` | integer | `60` | secondes par fichier |

```sh
revelix yara cible
```

<a id="sigma"></a>
### `sigma` — Règles Sigma

Chasse hors ligne avec des règles Sigma (YAML : texte, fichier ou dossier, par exemple le dépôt SigmaHQ), et pipelines pySigma facultatifs (renommage de champs…), sur un journal : Windows (EVTX ; XML de Splunk ou wevtutil ; JSON evtx_dump, Velociraptor, Winlogbeat, NXLog), Sysmon pour Linux, auditd, audit Kubernetes, nuage en JSON (AWS CloudTrail, Google Cloud, Azure, Okta, Microsoft 365, GitHub, Bitbucket), Zeek, serveur web (Apache, Nginx, IIS), proxy (Squid, W3C), clé=valeur (FortiGate) ou texte ; gzip accepté. Correspondances par règle et niveau, techniques ATT&CK, événements en exemple ; règles non applicables, non prises en charge (agrégations, corrélations), sources et champs absents du journal, lignes non lues : tout est compté et dit.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `rules` | string |  | règles Sigma en YAML |
| `file` | string |  | fichier ou dossier de règles (.yml, .yaml) |
| `pipeline` | liste de string |  | pipelines pySigma (fichiers YAML) : renommage de champs, conditions ajoutées, changement de source |
| `level` | `informational` · `low` · `medium` · `high` · `critical` | `"informational"` | niveau minimal |
| `examples` | integer | `5` | événements montrés par règle |
| `max` | integer | `50000` | fichiers de règles au maximum |

```sh
revelix sigma cible
```

<a id="crypto"></a>
### `crypto` — Cryptographie ⭐

Constantes de chiffrement, d’empreinte, de contrôle, de codage et de compression, avec les fonctions qui les utilisent.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |

```sh
revelix crypto cible
```

<a id="triage"></a>
### `triage` — Triage ⭐

Première lecture d’un binaire : compilateur, empaqueteur, capacités (réseau, fichiers, processus, registre…) avec les fonctions concernées et les techniques MITRE ATT&CK qu’elles trahissent.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `family` | string |  | famille de capacités |

```sh
revelix triage cible
```

## Émulation

<a id="coverage"></a>
### `coverage` — Couverture d’exécution

Importe une trace (drcov de DynamoRIO/Frida/Lighthouse, ou liste d’adresses) et montre fonctions et blocs exécutés ; différence entre deux traces.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `path` *(obligatoire)* | string |  | fichier de trace |
| `minus` | string |  | seconde trace à soustraire |
| `limit` | integer | `60` | fonctions |

```sh
revelix coverage cible --path …
```

<a id="hooks"></a>
### `hooks` — Scripts d’observation ✍️

Écrit un script prêt à lancer pour observer des fonctions pendant l’exécution, arguments et valeur de retour à chaque appel : Frida pour un binaire natif (ELF, PE, Mach-O, bibliothèque .so d’un APK) ou des méthodes Java d’un APK/DEX, GDB (Python) et LLDB pour le natif. Décalages calculés depuis la base du module, types des arguments tirés des prototypes connus (chaînes lues, entiers, pointeurs). Sans at=, suit les fonctions exportées.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `at` | liste de string |  | fonctions ou adresses (natif), classes ou méthodes com.x.Classe[.methode] (Java) |
| `format` | `frida` · `gdb` · `lldb` | `"frida"` | outil d’observation |
| `args` | integer | `4` | arguments montrés quand le prototype est inconnu (min 0, max 8) |
| `out` | string |  | fichier du script (sinon affiché) |

```sh
revelix hooks cible --format frida
```

<a id="emulate"></a>
### `emulate` — Émuler une fonction ⭐

Exécute une fonction dans un émulateur isolé (tout processeur, sans lancer le binaire) : déchiffrer des chaînes, vérifier un calcul. Arguments : 42, 0x10, str:texte, wstr:texte, hex:0102, buf:64, ou un nom/adresse. Imports courants simulés (malloc, memcpy, strlen, printf…).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `func` *(obligatoire)* | string |  | fonction ou adresse de départ |
| `args` | liste de string |  | arguments |
| `regs` | liste de string |  | registres, ex. « RAX=5 » |
| `mem` | liste de string |  | mémoire à écrire, ex. « 0x404000=hex:0102 » |
| `until` | string |  | adresse d’arrêt (au lieu du retour) |
| `read` | liste de string |  | zones à relire à la fin, ex. « 0x404000:32 » |
| `steps` | integer | `2000000` | instructions au maximum (max 100000000) |
| `trace` | integer | `0` | instructions tracées (max 20000) |

```sh
revelix emulate cible --func …
```

<a id="solve"></a>
### `solve` — Contraintes (Z3)

Solveur Z3 embarqué : prouve que deux expressions C sont équivalentes (MBA, prédicats opaques) ou résout un script SMT-LIB2.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `left` | string |  | expression C, ex. « (x ^ y) + 2*(x & y) » |
| `right` | string |  | seconde expression, ex. « x + y » |
| `bits` | integer | `32` | largeur en bits (min 1, max 128) |
| `signed` | boolean | `false` | comparaisons, divisions et décalages à droite signés |
| `smt` | string |  | script SMT-LIB2 complet |
| `timeout` | integer | `30` | secondes (max 600) |

```sh
revelix solve
```

## Modification

<a id="assemble"></a>
### `assemble` — Assembler

Traduit de l’assembleur en octets (x86, x86-64, ARM64) et vérifie le résultat en le désassemblant.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `code` *(obligatoire)* | string |  | instructions, séparées par des retours à la ligne ou « ; » |
| `at` | string |  | adresse (sauts relatifs) |
| `arch` | `auto` · `x64` · `x86` · `arm64` | `"auto"` | processeur |

```sh
revelix assemble cible --code …
```

<a id="patch"></a>
### `patch` — Modifier une copie ✍️

Écrit une COPIE modifiée du fichier (l’original reste intact) : octets, assembleur, nop, inversion de saut, retour constant, texte. Corrige la somme de contrôle PE et signale les signatures rompues.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `out` *(obligatoire)* | string |  | fichier de sortie (ne doit pas exister) |
| `edits` *(obligatoire)* | liste de object |  | modifications |

```sh
revelix patch cible --out … --edits …
```

## Comparaison

<a id="image_diff"></a>
### `image_diff` — Comparer deux images

Compare deux captures PNG pixel à pixel : proportion modifiée, zones, et image des différences (out).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `other` *(obligatoire)* | string |  | seconde image PNG |
| `tolerance` | integer | `8` | écart toléré par canal (min 0, max 255) |
| `out` | string |  | fichier PNG à écrire (ne doit pas exister) |

```sh
revelix image_diff cible --other …
```

<a id="har_diff"></a>
### `har_diff` — Comparer deux captures web

Compare deux captures HAR : requêtes ajoutées, disparues, statuts, tailles et en-têtes de réponse modifiés.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `other` *(obligatoire)* | string |  | seconde capture HAR |
| `limit` | integer | `100` | nombre |

```sh
revelix har_diff cible --other …
```

<a id="diff"></a>
### `diff` — Comparer deux versions ⭐

Compare deux cibles de même nature : fonctions natives appariées (identiques, modifiées, ajoutées, retirées), imports, exports, chaînes ; .NET, Java, APK, WebAssembly, JavaScript, archives, texte ; deux dossiers (path, other_path) : empreinte de chaque arborescence, fichiers modifiés, ajoutés, retirés, déplacés (même contenu), droits et liens changés.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `other` | string |  | seconde cible : chemin, identifiant ou nom |
| `path` | string |  | dossier « avant » (comparaison de dossiers) |
| `other_path` | string |  | dossier « après » |
| `max` | integer | `200000` | fichiers au plus par dossier |
| `min` | number | `0.999` | similarité au-dessous de laquelle une fonction est « modifiée » |
| `filter` | string |  | regex sur les noms |
| `limit` | integer | `60` | lignes par liste (max 2000) |

```sh
revelix diff cible
```

<a id="diff_function"></a>
### `diff_function` — Comparer une fonction ⭐

Différences du pseudo-C d’une fonction entre deux versions (la fonction correspondante est retrouvée automatiquement).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `func` *(obligatoire)* | string |  | fonction dans la première cible |
| `other` *(obligatoire)* | string |  | seconde cible : chemin, identifiant ou nom |
| `other_func` | string |  | fonction dans la seconde (sinon appariement automatique) |
| `raw` | boolean | `false` | ne pas masquer les adresses |

```sh
revelix diff_function cible --func … --other …
```

<a id="similar"></a>
### `similar` — Fonctions similaires

Cherche une fonction dans toutes les cibles déjà analysées (code identique ou même forme), ou les doublons internes.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `func` *(obligatoire)* | string |  | fonction |
| `limit` | integer | `40` | résultats |

```sh
revelix similar cible --func …
```

<a id="port_names"></a>
### `port_names` — Reporter des noms ✍️

Reporte les noms de fonctions d’une cible (avec symboles ou déjà annotée) vers la cible courante, par appariement ; sert aussi à reconnaître une bibliothèque.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `from` *(obligatoire)* | string |  | cible source des noms |
| `min` | number | `0.85` | similarité minimale |
| `apply` | boolean | `false` | appliquer (sinon aperçu) |
| `limit` | integer | `100` | lignes |

```sh
revelix port_names cible --from …
```

## Formats et conteneurs

<a id="app"></a>
### `app` — Application installée ⭐

Dossier d’application (Windows, macOS, Linux) ou archive ASAR : technologies (Electron, Qt, Unity, .NET, Flutter…), exécutables, mise à jour, paquet macOS/MSIX ; Electron : fusibles, canaux IPC, préférences des fenêtres, API exposées.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `path` | string |  | dossier ou fichier (sinon : cible) |
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |

```sh
revelix app cible
```

<a id="package"></a>
### `package` — Paquet logiciel

Métadonnées d’un paquet (npm, NuGet, wheel/sdist, crate, gem, apk Alpine, JAR/Maven, extension de navigateur, conda) ou d’un manifeste seul (pom.xml, Gradle .module, package.json, Cargo, go.mod, pyproject, verrous, CycloneDX, SPDX…) : identité, dépendances, scripts d’installation, code natif, permissions. En détail, sans rien installer ni exécuter : paquet .deb (relations analysées, scripts de mainteneur et leurs commandes notables, conffiles, chaque fichier vérifié contre md5sums, setuid) ; extension VS Code .vsix (identités et désaccords, points d’entrée résolus, activation immédiate signalée, contributions, code natif et scripts hachés, fichiers de signature) ; image OCI en archive ou en dossier (path=) et docker save (index, manifestes, configuration : utilisateur, variables, commandes, ports, historique ; chaque blob vérifié par son empreinte ; root, secrets apparents et « curl | sh » signalés) ; paquet d’installation macOS .pkg (Distribution et ses contrôles JavaScript, chaque composant : identifiant, emplacement, scripts pré et post-installation hachés et leurs gestes à examiner, contenu, nomenclature ; empreinte de la table xar et signature RSA vérifiées, chaîne de certificats).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `path` | string |  | dossier d’une image OCI (oci-layout, index.json, blobs/) |
| `env_values` | boolean | `true` | montrer les valeurs des variables d’environnement d’une image (sinon les noms seuls) |

```sh
revelix package cible
```

<a id="unpack"></a>
### `unpack` — Archives et conteneurs ⭐

ZIP, 7z, RAR, TAR, LHA, ARJ, XAR, RPM, DEB, CAB, ISO, WIM, DMG (HFS+, APFS), disques virtuels (QCOW2, VMDK, VDI, VHD, EnCase), SquashFS, EROFS, ext, XFS, F2FS, FAT, exFAT, NTFS, OTA Android, NSIS, CHM, Unity, ASAR, OLE/MSI, PDF, UEFI, images Android, micrologiciels, ar (dont archives minces et .lib), paquets Unity (noms d’origine), ROM Mega Drive/N64/DS, GLB/KTX/DDS/Bink/XMA, LabVIEW, deno compile, applications emportées (Bun --compile, pkg, nexe, Node.js SEA, .NET single-file, AutoIt et .a3x, AutoHotkey, PS2EXE), installeurs WiX Burn (contenu sous les vrais noms) et Inno Setup (textes, script [Code]), formulaires Delphi, ressources .NET, fichiers enfouis dans OneNote… (mots de passe et volumes compris) : lister, lire, ouvrir une entrée comme cible, extraire.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `action` | `list` · `read` · `open` · `extract` | `"list"` | action |
| `path` | string |  | entrée (read, open) |
| `filter` | string |  | regex sur le chemin |
| `out` | string |  | dossier de sortie (extract), ne doit pas exister |
| `password` | string |  | mot de passe (ZIP, 7z, RAR) |
| `max_bytes` | integer | `65536` | octets lus au maximum |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix unpack cible --action list
```

<a id="decode"></a>
### `decode` — Décoder des données ⭐

Tout format de données : plist (NSKeyedArchiver), protobuf sans schéma, MessagePack, CBOR, BSON, bencode, ASN.1/PEM/X.509, XML, arbre de périphériques, JSON ; Parquet, Avro, ORC, Arrow, HDF5, NumPy, LevelDB, base ESE (name=table) ; images, sons, vidéos, polices (EXIF, GPS, codecs) ; DICOM, courriels, RTF, Kindle ; clés et volumes chiffrés (en-têtes) ; tas Java, Prefetch, journaux EVT/ASL/BSM/systemd, journaux d’audit auditd (commandes, connexions, échecs, SELinux) et Kubernetes (exec, secrets, pods privilégiés, RBAC ; natif, AKS, GKE), Bluetooth HCI, vbmeta ; cartouches (Mega Drive et copies SMD, Nintendo 64 avec CIC et CRC recalculée, Nintendo DS) et paquets de jeux ; textures et modèles DDS, KTX, KTX2, GLB, vidéos Bink 1 et 2, audio XMA/XMA2 et Opus, caches de pipelines Vulkan (faits d’en-tête, régions extractibles, accord des tailles) ; conteneurs LabVIEW (VI, .llb, exécutables construits) ; exécutables deno compile ; applications emportées dans un exécutable (Bun de 1.0 à 1.4, pkg, nexe, Node.js SEA, .NET single-file, AutoIt décompilé, AutoHotkey, PS2EXE, WiX Burn, Inno Setup et son script [Code], Delphi, ressources .NET) ; sections OneNote ; métafichiers EMF et WMF ; bytecode OCaml (sections, primitives, désassemblage, limit=instructions).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `as` | `auto` · `plist` · `protobuf` · `msgpack` · `cbor` · `bson` · `bencode` · `asn1` · `x509` · `dtb` · `xml` · `json` · `base64` | `"auto"` | format |
| `data` | string |  | données directes (hex ou base64) au lieu d’un fichier |
| `offset` | integer | `0` | décalage dans le fichier |
| `size` | integer |  | octets |
| `name` | string |  | table (base ESE) |
| `limit` | integer | `20` | lignes ou éléments affichés (min 0, max 100000) |

```sh
revelix decode cible --as auto
```

<a id="sqlite"></a>
### `sqlite` — SQLite ⭐

Base SQLite en lecture seule : schéma, tables, nombre de lignes, requête SELECT.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `query` | string |  | requête SELECT |
| `table` | string |  | table à afficher |
| `limit` | integer | `100` | lignes (max 5000) |

```sh
revelix sqlite cible
```

<a id="pdf"></a>
### `pdf` — PDF

Structure d’un PDF : objets, scripts, actions, fichiers joints, liens, texte, flux décodés.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `objects` · `object` · `scripts` · `urls` · `text` | `"overview"` | vue |
| `id` | integer |  | numéro d’objet |
| `filter` | string |  | regex |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix pdf cible --view overview
```

<a id="ole"></a>
### `ole` — Office / OLE2

Documents Office (97-2003 et OOXML), MSI : flux, propriétés, macros VBA avec points d’attention, objets inclus.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `macros` · `streams` | `"overview"` | vue |

```sh
revelix ole cible --view overview
```

<a id="windows_artifact"></a>
### `windows_artifact` — Artefacts système

Raccourci LNK, ruche de registre, journal EVTX, minidump, journal USN ; vidage mémoire ELF (core) : signal, registres, modules, pile ; rapports d’incident Apple (.ips, .crash).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `as` | `auto` · `lnk` · `registry` · `evtx` · `minidump` · `core` · `usn` · `ips` | `"auto"` | format |
| `key` | string |  | clé de registre, ou identifiant d’un événement EVTX (XML entier) |
| `value` | string |  | nom d’une valeur de la clé : donnée entière |
| `filter` | string |  | regex |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix windows_artifact cible --as auto
```

<a id="model"></a>
### `model` — Modèles d’IA

GGUF, safetensors, ONNX : architecture, métadonnées, tenseurs, opérateurs.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `tensors` | `"overview"` | vue |
| `filter` | string |  | regex |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix model cible --view overview
```

<a id="gpu"></a>
### `gpu` — Code GPU

SPIR-V (désassemblage, GLSL reconstitué, entrées, ressources), DXBC/DXIL (assembleur SM4/SM5, code LLVM), bibliothèques Metal, CUDA (fatbin, cubin, PTX), AMD HSA ; cherche aussi ces contenus dans un binaire.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `code` · `source` | `"overview"` | vue : code = désassemblage, source = GLSL reconstitué (SPIR-V) ou code LLVM (DXIL, Metal) |
| `name` | string |  | point d’entrée (source) |
| `at` | integer |  | décalage d’un contenu intégré |

```sh
revelix gpu cible --view overview
```

## Langages gérés

<a id="dotnet"></a>
### `dotnet` — .NET ⭐

Assemblage .NET : types, C# décompilé, IL, ressources, P/Invoke, références, recherche, export complet en C#.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `types` · `type` · `method` · `il` · `resources` · `references` · `pinvoke` · `strings` · `search` · `debug` · `sources` · `export` | `"overview"` | vue |
| `name` | string |  | type, méthode ou jeton 0x06… |
| `filter` | string |  | regex |
| `out` | string |  | dossier (export) ou fichier (resources) |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix dotnet cible --view overview
```

<a id="java"></a>
### `java` — Java ⭐

Classe, JAR, WAR, DEX ou APK : source Java (Vineflower embarqué + décompilateur de secours), bytecode, recherche, références, signature, export du projet.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `classes` · `class` · `bytecode` · `members` · `search` · `xrefs` · `strings` · `signature` · `maven` · `export` | `"overview"` | vue |
| `name` | string |  | classe, ou méthode à chercher |
| `filter` | string |  | regex |
| `out` | string |  | dossier (export) |
| `max` | integer | `20000` | classes au maximum (export) |
| `timeout` | integer | `90` | secondes par classe |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix java cible --view overview
```

<a id="python"></a>
### `python` — Python ⭐

Bytecode Python (.pyc 2.7 à 3.14) : source reconstruite, désassemblage, constantes, noms ; archives PyInstaller.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `source` · `disassemble` · `overview` · `names` · `pyinstaller` | `"source"` | vue |
| `name` | string |  | fonction ou classe |
| `version` | string |  | forcer la version, ex. 3.11 |
| `out` | string |  | dossier (extraction PyInstaller) |

```sh
revelix python cible --view source
```

<a id="wasm"></a>
### `wasm` — WebAssembly ⭐

Module WebAssembly (MVP, SIMD, threads, GC, exceptions) : sections, imports, exports, pseudo-code structuré, WAT, données, graphe d’appels, comparaison.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `functions` · `decompile` · `wat` · `imports` · `exports` · `types` · `data` · `strings` · `callers` · `custom` · `compare` · `export` | `"overview"` | vue |
| `name` | liste de string |  | fonctions (nom, export ou indice) |
| `filter` | string |  | regex |
| `other` | string |  | second module (compare) |
| `out` | string |  | fichier de sortie (export) |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix wasm cible --view overview
```

<a id="evm"></a>
### `evm` — Contrats EVM

Contrat Ethereum (bytecode binaire, hexadécimal ou JSON) : fonctions, arguments, mutabilité, stockage, mandataire, désassemblage, pseudo-code.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `functions` · `disassemble` · `decompile` · `metadata` | `"overview"` | vue |
| `name` | string |  | sélecteur (8 hex) ou décalage |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix evm cible --view overview
```

<a id="lua"></a>
### `lua` — Lua

Bytecode Lua 5.1 à 5.4 et LuaJIT : pseudo-source, désassemblage, constantes.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `source` · `disassemble` · `overview` | `"source"` | vue |

```sh
revelix lua cible --view source
```

<a id="hermes"></a>
### `hermes` — Hermes (React Native)

Bytecode Hermes (bundle ou APK) : fonctions, pseudo-JavaScript, désassemblage, chaînes, références, export.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `functions` · `decompile` · `disassemble` · `strings` · `xrefs` · `export` | `"overview"` | vue |
| `name` | liste de string |  | identifiants ou noms de fonctions |
| `filter` | string |  | regex |
| `out` | string |  | fichier (export) |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix hermes cible --view overview
```

<a id="beam"></a>
### `beam` — Erlang / Elixir

Module BEAM : exports, imports, code, pseudo-Erlang, code abstrait conservé, littéraux.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `functions` · `source` · `asm` · `abstract` · `literals` | `"overview"` | vue |
| `name` | string |  | fonction |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix beam cible --view overview
```

<a id="il2cpp"></a>
### `il2cpp` — Unity IL2CPP

global-metadata.dat : classes, méthodes, champs, chaînes ; avec le binaire natif, rattache les noms aux fonctions (renommage possible).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `classes` · `class` · `strings` · `link` | `"overview"` | vue |
| `binary` | string |  | libil2cpp.so ou GameAssembly.dll (link) |
| `apply` | boolean | `false` | renommer les fonctions du binaire |
| `name` | string |  | classe |
| `filter` | string |  | regex |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix il2cpp cible --view overview
```

<a id="dart"></a>
### `dart` — Dart AOT (Flutter)

Instantané Dart dans libapp.so / App.framework : empreinte de version, options, symboles.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |

```sh
revelix dart cible
```

<a id="v8cache"></a>
### `v8cache` — Cache de code V8

En-tête d’un cache de code V8 (.jsc, .cache) : version, options, taille.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |

```sh
revelix v8cache cible
```

<a id="swf"></a>
### `swf` — Flash SWF

Flash SWF ou bytecode ABC : balises, symboles, classes ActionScript 3 décompilées, désassemblage, actions ActionScript 1/2, chaînes ; unpack en extrait images, sons et données.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `tags` · `classes` · `class` · `disassemble` · `actions` · `strings` · `search` · `export` | `"overview"` | vue |
| `name` | string |  | classe |
| `filter` | string |  | regex |
| `out` | string |  | dossier (export) |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix swf cible --view overview
```

<a id="llvm"></a>
### `llvm` — Bitcode LLVM

Bitcode LLVM (.bc, section .llvmbc d’un objet ou d’une rlib Rust, DXIL, Metal AIR) : modules, fonctions avec fichier:ligne, code intermédiaire lisible, globales, types, métadonnées.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `modules` · `functions` · `function` · `globals` · `types` · `search` · `export` | `"overview"` | vue |
| `name` | string |  | fonction (nom, nom démanglé ou fin de nom) |
| `module` | string |  | module, si le fichier en contient plusieurs |
| `filter` | string |  | regex |
| `out` | string |  | fichier .ll (export) |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix llvm cible --view overview
```

## Rust

<a id="rust_info"></a>
### `rust_info` — Identité Rust ⭐

Binaire Rust : version de rustc, crates et versions, fichiers source cités, positions fichier:ligne:colonne, fonctions rattachées.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `files` | boolean | `false` | lister les fichiers source |
| `locations` | string |  | regex : lister les positions de panique correspondantes |
| `limit` | integer | `100` | nombre |

```sh
revelix rust_info cible
```

<a id="rust_decompile"></a>
### `rust_decompile` — Décompiler en Rust ⭐

Traduit des fonctions natives en Rust : panic!/assert! avec fichier:ligne, littéraux &str, match, boucles étiquetées sans goto, atomiques, structures déduites. S’applique à tout binaire natif.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `func` *(obligatoire)* | liste de string |  | noms, chemins ou adresses |
| `timeout` | integer | `60` | secondes par fonction |

```sh
revelix rust_decompile cible --func …
```

<a id="rust_functions"></a>
### `rust_functions` — Fonctions Rust

Fonctions groupées par origine (projet, dépendance, std), avec chemin et source.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `origin` | `projet` · `dépendance` · `std` · `inconnue` · `toutes` | `"projet"` | origine |
| `filter` | string |  | regex |
| `offset` | integer | `0` | décalage |
| `limit` | integer | `100` | nombre |

```sh
revelix rust_functions cible --origin projet
```

<a id="rust_project"></a>
### `rust_project` — Reconstruire un projet Cargo ⏳ ✍️

Décompile tout le code du projet en Rust dans un nouveau dossier : arborescence des sources retrouvée, Cargo.toml avec dépendances et versions, rapport.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `out` *(obligatoire)* | string |  | dossier de sortie (ne doit pas exister) |
| `deps` | boolean | `false` | inclure aussi les dépendances |
| `max` | integer | `20000` | fonctions au maximum |

```sh
revelix rust_project cible --out …
```

## Mobile

<a id="android"></a>
### `android` — Android ⭐

APK, DEX, AXML, ARSC : manifeste, permissions, composants, signatures vérifiées (v1–v3.1), ressources, classes, Java, smali, références, JNI, cadriciels.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `manifest` · `signature` · `resources` · `classes` · `class` · `smali` · `method` · `search` · `xrefs` · `strings` · `jni` · `files` · `export` | `"overview"` | vue |
| `name` | string |  | classe, méthode « Classe.methode », ressource ou fichier |
| `filter` | string |  | regex |
| `out` | string |  | dossier (export) |
| `max` | integer | `20000` | classes au maximum |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix android cible --view overview
```

<a id="ios"></a>
### `ios` — iOS / macOS ⭐

Application iOS ou macOS (IPA, .app compressé) : identité, droits, profil, confidentialité, schémas d’URL, sécurité réseau, bibliothèques, extensions, ouverture d’un binaire comme cible.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `plist` · `entitlements` · `provision` · `privacy` · `urls` · `frameworks` · `extensions` · `files` · `file` · `classes` · `open` | `"overview"` | vue |
| `name` | string |  | fichier, bibliothèque ou extension |
| `filter` | string |  | regex |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `200` | nombre (min 1, max 200000) |

```sh
revelix ios cible --view overview
```

<a id="apple_resources"></a>
### `apple_resources` — Ressources Apple

NIB compilé (arbre des vues, textes, connexions, classes) et catalogue Assets.car (images, couleurs, tailles, appareils) ; liste de fichiers BOM.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `objects` | `"overview"` | vue |
| `filter` | string |  | regex sur le nom |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `200` | nombre (min 1, max 200000) |

```sh
revelix apple_resources cible --view overview
```

<a id="harmony"></a>
### `harmony` — HarmonyOS

Paquet HAP/HSP (module, abilités, permissions, bibliothèques) et bytecode Ark .abc (classes, méthodes, champs, chaînes).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `classes` · `class` · `strings` · `open` | `"overview"` | vue |
| `name` | string |  | classe, ou .abc à ouvrir |
| `filter` | string |  | regex |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `200` | nombre (min 1, max 200000) |

```sh
revelix harmony cible --view overview
```

## Web et JavaScript

<a id="har"></a>
### `har` — Archive HTTP / API

HAR, mitmproxy, Fiddler (SAZ), qlog (QUIC/HTTP3), OpenAPI/Swagger, AsyncAPI, collection Postman, schéma GraphQL, trace Playwright : points d’accès, hôtes, authentification, actions.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `filter` | string |  | regex |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix har cible
```

<a id="js"></a>
### `js` — JavaScript ⭐

Analyse (API, URL, imports, obfuscation), mise en forme, débundlage (webpack, Metro, Browserify, esbuild, Parcel…), graphe des modules et cycles, fonctions et appels, références à une variable, imports, exports (et leur comparaison), suivi d’un texte, désobfuscation statique sans exécution, source map, recherche, comparaison, routes (Expo Router, React Router, Vue, Angular, Next.js, serveur HTTP).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `analyze` · `beautify` · `modules` · `module` · `graph` · `functions` · `refs` · `imports` · `exports` · `trace` · `deobfuscate` · `sourcemap` · `search` · `compare` · `unbundle` · `routes` | `"analyze"` | vue |
| `name` | string |  | module, fonction, variable (refs), texte (trace), ou position ligne:colonne (sourcemap) |
| `filter` | string |  | regex |
| `other` | string |  | autre fichier (compare) ou source map |
| `out` | string |  | dossier ou fichier de sortie |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix js cible --view analyze
```

## Réseau et protocoles

<a id="endpoints"></a>
### `endpoints` — Points d’accès

Adresses, hôtes et chemins d’API trouvés dans la cible (tout format, archives comprises) ; avec une capture HAR, compare ce qui est prévu et ce qui a été observé.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `filter` | string |  | regex |
| `capture` | string |  | fichier HAR à comparer |
| `limit` | integer | `200` | nombre |

```sh
revelix endpoints cible
```

<a id="pcap"></a>
### `pcap` — Capture réseau ⭐

pcap/pcapng : conversations, paquets, DNS, TLS (SNI, ALPN, version négociée, empreintes JA3, JA3S et JA4 des clients et serveurs, poignées de main réassemblées ; QUIC v1 et v2 : ClientHello lu dans les paquets Initial, empreinte JA4 « q » ; group=true : une ligne par client), HTTP, contenu d’un flux réassemblé, extraction des objets HTTP.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `flows` · `packets` · `dns` · `tls` · `http` · `stream` | `"overview"` | vue |
| `flow` | string |  | flux (colonne « flux ») |
| `filter` | string |  | regex |
| `as` | `text` · `hex` | `"text"` | affichage du flux |
| `raw` | boolean | `false` | view=tls : chaînes complètes de JA3, JA3S et JA4 (forme lisible) |
| `group` | boolean | `false` | view=tls : une ligne par empreinte JA4 (connexions réunies) |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix pcap cible --view overview
```

<a id="signal"></a>
### `signal` — Signaux logiques

Capture d’analyseur logique (sigrok .sr, VCD, CSV, brut) : voies, débits, et décodage UART, Modbus, MIDI, LIN, DMX512, I²C, SPI, flash SPI, carte SD, 1-Wire, JTAG, SWD, CAN, DHT, infrarouge NEC/RC-5, PS/2, MDIO, I²S, PWM, WS2812, bus parallèle, USB.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `decoder` | `none` · `list` · `uart` · `modbus` · `midi` · `lin` · `dmx512` · `i2c` · `spi` · `spiflash` · `sdcard` · `onewire` · `jtag` · `swd` · `can` · `dht` · `ir_nec` · `ir_rc5` · `ps2` · `mdio` · `i2s` · `pwm` · `ws2812` · `parallel` · `usb` | `"none"` | protocole |
| `rate` | number |  | échantillons par seconde (capture brute ou sans fréquence) |
| `channels` | integer | `8` | voies (capture brute) |
| `rx` | string |  | voie unique (UART, CAN, 1-Wire, DHT, infrarouge, PWM…) |
| `baud` | integer |  | débit (sinon deviné) |
| `data_baud` | integer |  | CAN FD : débit des données |
| `bits` | integer |  | bits par mot |
| `parity` | `auto` · `none` · `even` · `odd` | `"auto"` | parité |
| `invert` | boolean |  | signal inversé (sinon deviné) |
| `scl` | string |  | I²C : horloge |
| `sda` | string |  | I²C : données |
| `clk` | string |  | horloge (SPI, SWD, PS/2, MDIO, I²S, parallèle) |
| `mosi` | string |  | SPI : MOSI |
| `miso` | string |  | SPI : MISO |
| `cs` | string |  | SPI : sélection |
| `mode` | integer | `0` | SPI : mode 0 à 3 (min 0, max 3) |
| `lsb` | boolean | `false` | SPI : bit de poids faible d’abord |
| `cs_high` | boolean | `false` | SPI : sélection active à l’état haut |
| `tck` | string |  | JTAG |
| `tms` | string |  | JTAG |
| `tdi` | string |  | JTAG |
| `tdo` | string |  | JTAG |
| `data` | string |  | données (SWD, PS/2, MDIO, I²S) |
| `ws` | string |  | I²S : choix de voie |
| `lines` | liste de string |  | bus parallèle : voies, bit 0 d’abord |
| `dp` | string |  | USB D+ |
| `dm` | string |  | USB D- |
| `speed` | `auto` · `low` · `full` | `"auto"` | USB |
| `transfers` | boolean | `true` | I²C, SPI : regrouper par échange |
| `out` | string |  | écrit les octets décodés (ou le contenu lu de la flash) dans un nouveau fichier |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `200` | nombre (min 1, max 200000) |

```sh
revelix signal cible --decoder none
```

<a id="protobuf_schemas"></a>
### `protobuf_schemas` — Schémas protobuf

Retrouve les fichiers .proto d’origine (FileDescriptorProto) dans n’importe quel binaire, APK, JAR ou archive Go/C++/Python, et les réécrit.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `out` | string |  | dossier de sortie (ne doit pas exister) |
| `filter` | string |  | regex sur le nom |

```sh
revelix protobuf_schemas cible
```

## Micrologiciels

<a id="firmware"></a>
### `firmware` — Structures de micrologiciel

Structures propres aux micrologiciels, reconnues seules : table de vecteurs ARM M-profile (pile initiale, exceptions selon le profil v6-M à v8.1-M, interruptions externes, bit Thumb, talons partagés ; noms des interruptions tirés d’un fichier CMSIS-SVD) ou RISC-V (cases de mtvec : JAL, C.J, AUIPC+JALR) ; partition NVS d’ESP-IDF (pages, CRC vérifiés, espaces de noms, entiers, chaînes, blobs v1 et v2 reconstitués, pages chiffrées signalées) ; image Qualcomm MBN v3, v5, v6, v7 (segment de hachage : empreinte de chaque segment recalculée, chaînes de certificats et champs OU) ; conteneur Apple Image4 (IM4P : type, compression, chiffrement ; IM4M : appareil, ECID, empreintes des images, certificats ; IM4R) ; exécutable uClinux bFLT ; image d’application ou d’amorce ESP32/ESP8266 (puce, segments et zones mémoire, somme et SHA-256 vérifiés, version, projet et ESP-IDF du descripteur d’application). Rien n’est exécuté ni déchiffré.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `auto` · `vectors` · `riscv` · `nvs` · `mbn` · `img4` · `bflt` · `esp` | `"auto"` | structure |
| `base` | string |  | adresse de chargement de l’image (vecteurs : sinon déduite) |
| `offset` | string |  | décalage de la table de vecteurs dans le fichier (0 par défaut) |
| `profile` | `auto` · `v6m` · `v7m` · `v8m-base` · `v8m-main` | `"auto"` | profil ARM M (noms des exceptions) |
| `svd` | string |  | fichier CMSIS-SVD : noms des interruptions |
| `slots` | integer | `64` | cases RISC-V lues au plus (min 1, max 4096) |

```sh
revelix firmware cible --view auto
```

<a id="scan_embedded"></a>
### `scan_embedded` — Contenus enfouis ⭐

Cherche des fichiers et systèmes de fichiers cachés dans un binaire ou un micrologiciel (façon binwalk), avec carte d’entropie.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `entropy` | boolean | `false` | carte d’entropie |
| `nested` | boolean | `false` | chercher aussi à l’intérieur des contenus trouvés |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix scan_embedded cible
```

<a id="extract_firmware"></a>
### `extract_firmware` — Extraire un micrologiciel ⭐ ⏳ ✍️

Extraction récursive d’un micrologiciel, d’une image disque ou d’une archive : systèmes de fichiers, partitions, contenus enfouis.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `out` *(obligatoire)* | string |  | dossier de sortie (ne doit pas exister) |
| `password` | string |  | mot de passe des archives chiffrées |
| `max` | integer | `400` | nombre maximal d’extractions |

```sh
revelix extract_firmware cible --out …
```

<a id="uefi"></a>
### `uefi` — UEFI

Micrologiciel UEFI : volumes, modules PEI/DXE/SMM, dépendances, variables NVRAM ; ouvrir un module comme cible.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `view` | `overview` · `modules` · `nvram` · `open` | `"overview"` | vue |
| `name` | string |  | module (open) |
| `filter` | string |  | regex |
| `offset` | integer | `0` | décalage (min 0) |
| `limit` | integer | `100` | nombre (min 1, max 200000) |

```sh
revelix uefi cible --view overview
```

<a id="linux_kernel"></a>
### `linux_kernel` — Noyau Linux

Configuration intégrée (IKCONFIG) d’un noyau, informations d’un module .ko.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `filter` | string |  | regex |

```sh
revelix linux_kernel cible
```

## Exécution et appareils

<a id="console"></a>
### `console` — Console interactive 🔒 exec

Session durable avec un débogueur ou un outil en ligne de commande (gdb, lldb, cdb, rizin, radare2, frida, adb shell…) : start, send, read, list, close.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `action` | `start` · `send` · `read` · `list` · `close` | `"list"` | action |
| `tool` | string |  | logiciel du catalogue (start) |
| `program` | string |  | autre exécutable du même logiciel |
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `args` | liste de string |  | arguments ({in} = cible) ; sinon ceux par défaut |
| `id` | string |  | session (send, read, close) |
| `command` | string |  | commande à envoyer |
| `wait` | integer | `1500` | attente en ms après la dernière sortie |

```sh
revelix console cible --action list
```

<a id="browser"></a>
### `browser` — Navigateur et Electron 🔒 network

Observe ou pilote Chrome, Edge, Electron ou Node.js en marche (protocole DevTools, port local) : pages, scripts, réseau, export HAR, console, stockage, écouteurs, couverture, capture, scénario d’étapes, outils WebMCP, environnement, modules, rapprochement avec des fichiers, évaluation.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `port` | integer | `9222` | port de débogage |
| `action` | `pages` · `inspect` · `observe` · `har` · `scenario` · `coverage` · `listeners` · `screenshot` · `source` · `storage` · `webmcp` · `environment` · `modules` · `reconcile` · `eval` | `"pages"` | action |
| `page` | string |  | page : identifiant, titre ou adresse |
| `seconds` | integer | `8` | durée d’observation (min 1, max 300) |
| `reload` | boolean | `false` | recharger la page (observe, har) |
| `bodies` | boolean | `false` | garder le contenu des réponses (har) |
| `steps` | valeur |  | scenario : étapes, ex. [{"do":"goto","url":"…"},{"do":"click","selector":"#ok"},{"do":"snapshot"}] — goto url \| click selector \| type selector text \| press key \| select selector value \| wait ms \| wait_for selector \| scroll y \| hover selector \| snapshot \| screenshot \| assert selector\|text |
| `selector` | string | `"document"` | sélecteur CSS (listeners) |
| `match` | string | `"."` | regex sur l’adresse du script (source, reconcile) |
| `dir` | string |  | dossier des fichiers attendus (reconcile) |
| `expression` | string |  | expression JavaScript (eval) |
| `out` | string |  | dossier (source) ou fichier à créer (har, environment, scenario : HAR) |
| `full` | boolean | `false` | page entière (screenshot) |

```sh
revelix browser --action pages
```

<a id="device"></a>
### `device` — Appareil Android 🔒 device

Appareil Android par adb : liste, identité, propriétés, applications, composants, fichiers (lister, prendre, déposer), processus, services, fonctions, écran, fenêtre, interface, réglages, journal, rapport complet, capture, installer, désinstaller, lancer, arrêter, commande.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `action` | `list` · `client` · `info` · `props` · `packages` · `package` · `resolve` · `pull_apk` · `ls` · `pull` · `push` · `ps` · `features` · `services` · `display` · `window` · `ui` · `setting` · `logcat` · `bugreport` · `screenshot` · `install` · `uninstall` · `start` · `activity` · `stop` · `shell` | `"list"` | action |
| `serial` | string |  | appareil |
| `name` | string |  | paquet |
| `filter` | string |  | filtre |
| `path` | string |  | chemin sur l’appareil (ls, pull, push) |
| `file` | string |  | fichier local (push, install) |
| `out` | string |  | dossier (pull_apk) ou fichier à créer (pull, bugreport) |
| `component` | string |  | activité « paquet/.Classe » (activity) |
| `intent` | string |  | action d’intention (activity, resolve), ex. android.intent.action.VIEW |
| `data` | string |  | adresse transmise (activity, resolve) |
| `space` | `system` · `secure` · `global` | `"global"` | espace de réglages (setting) |
| `key` | string |  | réglage (setting) ; tous si absent |
| `command` | string |  | commande (shell) |
| `lines` | integer | `300` | lignes du journal |
| `reinstall` | boolean | `false` | remplacer si présent (install) |
| `keep` | boolean | `false` | garder les données (uninstall) |

```sh
revelix device --action list
```

<a id="process"></a>
### `process` — Processus

Processus locaux : liste, modules chargés ; windows, ui et ui_action observent ou actionnent l’interface d’un programme Windows (UI Automation) ; run lance un programme et relève sortie, code et durée, capture enregistre ce relevé, compare en confronte deux.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `action` | `list` · `modules` · `run` · `capture` · `compare` · `windows` · `ui` · `ui_action` | `"list"` | action |
| `filter` | string |  | nom (list, ui : regex) |
| `pid` | integer |  | processus (modules, ui) |
| `title` | string |  | titre de fenêtre (ui) |
| `id` | string |  | AutomationId (ui_action) |
| `name` | string |  | nom de l’élément (ui_action) |
| `value` | string |  | valeur à saisir (ui_action) ; sinon l’élément est actionné |
| `wait` | integer |  | millisecondes : observer les changements (ui) ou attendre l’effet (ui_action) (min 0, max 60000) |
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `args` | liste de string |  | arguments (run, capture) |
| `input` | string |  | texte envoyé sur l’entrée standard (run, capture) |
| `cwd` | string |  | dossier de travail (run, capture) |
| `timeout` | integer | `60` | secondes (run, capture) |
| `out` | string |  | fichier JSON à créer (capture) |
| `other` | string |  | second relevé (compare) ; le premier est « out » |

```sh
revelix process cible --action list
```

## Outils externes

<a id="external"></a>
### `external` — Logiciels externes

Catalogue de 84 logiciels de rétro-ingénierie (Ghidra, IDA, rizin, x64dbg, Frida, jadx, Wireshark, Volatility…) : présence, équivalent intégré, commande d’installation.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `filter` | string |  | nom, catégorie ou mot-clé |
| `installed` | boolean | `false` | seulement ceux présents |
| `tool` | string |  | détail d’un logiciel |

```sh
revelix external
```

<a id="external_install"></a>
### `external_install` — Installer un logiciel ⏳ ✍️ 🔒 exec

Installe un logiciel du catalogue par le gestionnaire de paquets. Sans confirm=true, montre seulement la commande.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `tool` *(obligatoire)* | string |  | identifiant du catalogue |
| `confirm` | boolean | `false` | lancer réellement l’installation |

```sh
revelix external_install --tool …
```

<a id="external_run"></a>
### `external_run` — Lancer un logiciel externe ⏳ 🔒 exec

Lance un logiciel du catalogue sur la cible, avec un modèle prêt (preset) ou des arguments ({in} = cible, {out} = dossier de sortie). Sans shell.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `tool` *(obligatoire)* | string |  | identifiant du catalogue |
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `preset` | string |  | modèle d’arguments (voir external tool=…) |
| `args` | liste de string |  | arguments |
| `program` | string |  | autre exécutable du même logiciel, ex. frida-ps |
| `out` | string |  | dossier ou fichier de sortie |
| `timeout` | integer | `300` | secondes |

```sh
revelix external_run cible --tool …
```

<a id="federate"></a>
### `federate` — Fédération MCP

Monte d’autres serveurs MCP (REA d’origine, IDA, Chrome DevTools, Playwright…) : presets, add, list, tools, call, remove, close.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `action` | `presets` · `list` · `add` · `remove` · `tools` · `call` · `close` | `"list"` | action |
| `server` | string |  | nom du serveur |
| `command` | string |  | commande (add) |
| `args` | liste de string |  | arguments de la commande (add) |
| `url` | string |  | adresse HTTP (add) |
| `tool` | string |  | outil distant (call) |
| `input` | valeur |  | arguments de l’outil distant (call) |
| `filter` | string |  | filtre (tools) |
| `schema` | boolean | `false` | montrer les paramètres (tools) |
| `timeout` | integer | `300` | secondes |

```sh
revelix federate --action list
```

## Pilotage automatique

<a id="appgraph"></a>
### `appgraph` — Graphe d’application

Vue d’ensemble en graphe Mermaid : composants Android et bibliothèques JNI, extensions et cadriciels iOS, références .NET, paquets Java, modules JavaScript, bibliothèques natives, services UEFI.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `limit` | integer | `80` | nœuds |

```sh
revelix appgraph cible
```

<a id="report"></a>
### `report` — Rapport complet ⭐ ⏳

Analyse automatique complète : identité, structure, protections, compilateur, symboles, fonctions, capacités, cryptographie, chaînes, annotations. Texte, Markdown ou page HTML autonome (out).

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `format` | `text` · `markdown` · `html` · `json` | `"text"` | format |
| `out` | string |  | fichier de sortie (ne doit pas exister) |
| `sections` | liste de string |  | sections à garder |

```sh
revelix report cible --format text
```

<a id="batch"></a>
### `batch` — Traitement par lots ⏳

Applique un outil à tous les fichiers d’un dossier (filtre possible) et rassemble les résultats.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `path` *(obligatoire)* | string |  | dossier |
| `tool` *(obligatoire)* | string |  | outil |
| `args` | valeur |  | arguments de l’outil |
| `filter` | string |  | regex sur le chemin |
| `max` | integer | `200` | fichiers au maximum (max 10000) |
| `chars` | integer | `600` | caractères gardés par fichier |

```sh
revelix batch --path … --tool …
```

<a id="job"></a>
### `job` — Tâche de fond

Lance un outil long en arrière-plan (start), suit son avancement (status), lit le résultat (result), l’annule (cancel) ou liste les tâches.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `action` | `start` · `status` · `result` · `cancel` · `list` | `"list"` | action |
| `tool` | string |  | outil (start) |
| `args` | valeur |  | arguments (start) |
| `id` | string |  | tâche |
| `wait` | integer | `0` | secondes d’attente (status, result) (max 300) |

```sh
revelix job --action list
```

<a id="explain"></a>
### `explain` — Explication en clair ⭐ ⏳

Explique un fichier en langage simple, pour quelqu’un qui n’est pas spécialiste : ce que c’est, qui l’a signé, ce qu’il peut faire (et les techniques MITRE ATT&CK correspondantes), avec qui il communique, ce qu’il embarque, quelles protections lui manquent, et un niveau d’attention justifié par des indices nommés (jamais une preuve). Programmes de tous systèmes, applications Android, scripts, archives.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |

```sh
revelix explain cible
```

<a id="guide"></a>
### `guide` — Mode d’emploi

Que faire avec cette cible : suite d’outils conseillée selon son type.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |

```sh
revelix guide cible
```

<a id="check"></a>
### `check` — Vérifier des attentes

Vérifie une liste d’attentes : chacune lance un outil (ou relit une preuve) et compare un champ de son résultat. Ex. [{"outil":"hardening","champ":"pie","op":"=","valeur":"oui"}]. Opérations : = != > >= < <= contient absent regex existe manque.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `checks` | valeur |  | liste JSON d’attentes {nom, outil, args, preuve, champ, op, valeur} |
| `path` | string |  | fichier JSON contenant cette liste |

```sh
revelix check cible
```

## Connaissances

<a id="evidence"></a>
### `evidence` — Preuves ⭐

Relit une preuve (ev_…) par morceaux, ou liste les preuves de la cible.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `id` | string |  | identifiant ev_… |
| `offset` | integer | `0` | décalage en caractères |
| `size` | integer | `24000` | caractères |
| `tool` | string |  | filtrer par outil |
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `limit` | integer | `40` | nombre |

```sh
revelix evidence cible
```

<a id="evidence_export"></a>
### `evidence_export` — Exporter les preuves ✍️

Écrit un lot JSON de toutes les preuves, annotations et questions de la cible.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `path` *(obligatoire)* | string |  | fichier de sortie |

```sh
revelix evidence_export cible --path …
```

<a id="unknown"></a>
### `unknown` — Questions ouvertes ⭐

Registre des questions non résolues : ajouter, résoudre, lister.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `add` | string |  | nouvelle question |
| `id` | integer |  | question à mettre à jour |
| `status` | `ouverte` · `résolue` · `abandonnée` |  | nouvel état |
| `resolution` | string |  | réponse |
| `evidence` | string |  | preuve ev_… |

```sh
revelix unknown cible
```

<a id="progress"></a>
### `progress` — Avancement

Où en est l’analyse de la cible : fonctions nommées, commentées, typées, preuves recueillies, questions ouvertes, plus grosses fonctions encore anonymes.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `limit` | integer | `15` | fonctions proposées |

```sh
revelix progress cible
```

<a id="evidence_import"></a>
### `evidence_import` — Importer des preuves ✍️

Relit un lot JSON produit par evidence_export (même cible, reconnue par son empreinte) : annotations, questions et preuves.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `path` *(obligatoire)* | string |  | fichier JSON |

```sh
revelix evidence_import cible --path …
```

<a id="forget"></a>
### `forget` — Effacer des connaissances ✍️

Efface de la base locale les preuves, annotations, questions, signatures ou caches d’une cible (ou de toutes). Sans confirm=true, montre seulement ce qui serait effacé. La cible elle-même n’est jamais touchée.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `target` | string |  | cible : chemin, identifiant (t1), nom ou empreinte ; par défaut la cible courante |
| `what` | `evidence` · `notes` · `unknowns` · `signatures` · `journal` · `cache` · `all` | `"evidence"` | quoi |
| `everything` | boolean | `false` | toutes les cibles |
| `older_days` | integer |  | seulement ce qui date de plus de n jours (preuves, cache, questions, annotations) |
| `confirm` | boolean | `false` | effacer pour de bon |

```sh
revelix forget cible --what evidence
```

<a id="evidence_compare"></a>
### `evidence_compare` — Comparer deux lots de preuves

Compare deux lots écrits par evidence_export : preuves communes, ajoutées, disparues ou au résultat changé, annotations et questions.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `first` *(obligatoire)* | string |  | premier lot JSON |
| `second` *(obligatoire)* | string |  | second lot JSON |
| `limit` | integer | `100` | nombre |

```sh
revelix evidence_compare --first … --second …
```
