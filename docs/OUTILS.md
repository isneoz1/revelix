# Catalogue des outils

Liste produite par `revelix tools`. Aide détaillée : `revelix help <outil>` ; paramètres de chaque outil : [REFERENCE.md](REFERENCE.md).

## Session et cibles (session)
- **open** — Ouvre un fichier (tout format) : identité, empreintes, architecture et étapes conseillées. Binaire brut : préciser lang (ex. ARM:LE:32:Cortex) et base.
- **targets** — Liste les cibles ouvertes et celles déjà vues.
- **close** — Ferme une cible et libère sa mémoire (annotations et preuves conservées).
- **status** — État de Revelix : cibles, base de connaissances, moteurs, politique.
- **languages** — Processeurs (langages SLEIGH) pris en charge, pour ouvrir un binaire brut.
- **settings** — Réglages durables : processus parallèles, longueur des résultats, durée d’analyse, mémoire, profil MCP, serveurs de symboles. Les droits (exécution, réseau, appareil, écriture) ne se changent que par « revelix policy ».
- **tools** — Liste tous les outils par groupe.

## Code natif (native)
- **inspect** — Structures d’un PE/ELF/Mach-O/COFF selon la vue : sections, imports, exports, ressources, signatures, protections, Objective-C…
- **functions** — Fonctions découvertes, avec filtre, tri et mesures.
- **function** — Tout sur une fonction : pseudo-C, appelants, appelés, chaînes, mesures.
- **decompile** — Pseudo-C (moteur Ghidra embarqué, 180 processeurs) d’une ou plusieurs fonctions natives, avec l’adresse de chaque ligne au besoin.
- **decompile_all** — Décompile toutes les fonctions en parallèle et écrit des fichiers C dans un nouveau dossier.
- **disassemble** — Assembleur d’une fonction ou d’une adresse (180 processeurs), avec noms, chaînes et vos commentaires en regard des instructions.
- **pcode** — Représentation intermédiaire SLEIGH (p-code) d’une plage, pour tout processeur.
- **instruction** — Une instruction en détail : octets, opérandes lus et écrits, drapeaux, jeu d’instructions requis, effet sur la pile, p-code.
- **go** — Binaire Go : version, modules et versions, options de construction, fonctions par paquet avec fichier:ligne, types (structures, interfaces, méthodes), implémentations.
- **signature** — Signature d’octets la plus courte qui désigne une fonction ou une adresse de façon unique, les octets dépendant des adresses remplacés par des jokers : écritures IDA, x64dbg / Cheat Engine, C (octets + masque) et YARA. in= la cherche dans une autre version ; find= cherche une signature existante.

## Flot et graphes (flow)
- **xrefs** — Qui utilise une adresse, une fonction, un import ou une chaîne (ou ce qu’une fonction utilise).
- **callgraph** — Appelants/appelés sur plusieurs niveaux, ou chemins entre deux fonctions.
- **cfg** — Blocs de base et arêtes d’une fonction (texte, DOT ou Mermaid).
- **call_args** — Valeurs passées à chaque appel d’une fonction ou d’un import (chaînes, constantes, noms), lues dans le pseudo-C des appelants : ce que reçoivent GetProcAddress, dlsym, LoadLibrary, open, RegOpenKeyEx, CreateFile…
- **calls** — Tous les appels d’une fonction : cible directe, import, calculée par registre ; pour les appels indirects, candidats tirés des tables virtuelles et des tables de pointeurs.
- **trace** — Part d’un mot (texte affiché, nom, import, constante) et remonte : chaînes et symboles correspondants, fonctions qui les utilisent, appelants jusqu’aux points d’entrée et exports.
- **slice** — Suit une variable ou un paramètre dans le pseudo-C d’une fonction : d’où vient sa valeur (backward) ou ce qu’elle influence (forward). Approximation textuelle, sans analyse d’alias.

## Données et recherche (data)
- **read** — Lit la mémoire ou le fichier : hexadécimal, entiers, chaînes, pointeurs ; ou applique un type C à l’adresse (type=« IMAGE_DOS_HEADER », « struct foo[4] »…) et montre chaque champ.
- **search_bytes** — Cherche un motif hexadécimal (?? = libre), un texte ASCII/UTF-16 ou un entier dans le fichier.
- **strings** — Chaînes de la cible (tout format), classées (url, chemin, clé, format…), avec leur fonction utilisatrice.
- **search_code** — Regex dans les noms de fonctions, imports, chaînes, dans les instructions de toutes les fonctions (instructions : mnémonique, opérandes et cible résolue, ex. « rdtsc|cpuid », « call.*VirtualAlloc ») ou dans le pseudo-C (decompiled).
- **demangle** — Démangle des noms C++ (Itanium/MSVC), Rust, D, Swift.
- **address** — Tout sur une ou plusieurs adresses : VA, RVA, position dans le fichier, segment, fonction, nom, chaîne, pointeur, références, annotations ; signets de la cible sans argument.
- **deps** — Arbre des bibliothèques d’un PE, ELF ou Mach-O, résolues comme le ferait le chargeur (dossier, RUNPATH/$ORIGIN, @rpath, système) ; signale les manquantes.
- **stack_strings** — Chaînes écrites octet par octet dans le cadre de pile (mov [rsp+n], imm ; registre chargé puis copié ; push imm32), invisibles pour strings : x86 et x64. Par fonction, avec l’adresse de la première écriture.
- **xor_search** — Texte masqué par un XOR ou une addition d’un octet (adresses, URL, API, chemins, en-tête PE « This program… ») : clé, position et texte décodé. Une seule passe quel que soit le nombre de clés.
- **transform** — Décode, déchiffre et décompresse en chaîne, à la manière de CyberChef : Base64 (alphabet libre), Base32, Base58, Ascii85, hexadécimal, URL, échappements, codes de caractères, XOR, ROT, RC4, AES (ECB, CBC, CTR, CFB, OFB, GCM), DES, 3DES, ChaCha20, Salsa20, TEA, XTEA, empreintes, zlib, gzip, LZMA, XZ, bzip2, LZ4, Zstandard, Brotli, Snappy, LZNT1, Xpress, LZO, LZFSE, LZVN, LZW. « auto » retire seul les couches reconnues. Sur un texte (data=), la cible ou une plage (at=, size=) ; open=true analyse le résultat comme une nouvelle cible.

## Types et annotations (types)
- **annotate** — Renomme, commente, type ou prototypes : persistant, réappliqué à la décompilation. undo annule.
- **types** — Définit des types C (struct, enum, typedef), les affiche, ou cherche une API/constante (20 000 fonctions Win32 + libc).
- **symbols** — Informations de débogage rattachées (PDB, DWARF, dSYM, Go, mini-symboles) ; load charge un fichier séparé (PDB, .debug, DWARF, ou fichier map MSVC, IDA, GNU ld, lld, ld64), fetch télécharge le PDB (droit réseau). Noms, types et prototypes servent ensuite au décompilateur.
- **pdb** — Contenu d’un PDB Windows (cible .pdb, ou PDB rattaché à un PE) : fonctions avec prototypes et variables, types, modules, lignes source ; PDB portable .NET : documents, méthodes, variables, lignes, sources intégrées.
- **dwarf** — Informations DWARF 2 à 5 : unités, fonctions avec prototypes, types, variables globales, lignes source, adresse → fichier:ligne.
- **classes** — Classes retrouvées dans le code natif : C++ (RTTI MSVC et Itanium : héritage, tables virtuelles), Objective-C, Swift (champs, protocoles). apply=true nomme les méthodes virtuelles.
- **export_names** — Noms, commentaires et prototypes (analyse et annotations) en script prêt à charger : IDA (IDC, IDAPython), Ghidra, Binary Ninja, rizin/radare2, base x64dbg, CSV. Adresses relatives à la base de l’image quand l’outil le permet. Sans path, le script est rendu.
- **infer_struct** — Reconstruit la structure C pointée par un paramètre d’une fonction à partir de ses accès dans le pseudo-C (décalages, tailles, types, lectures/écritures, tableaux, table virtuelle), en suivant les fonctions appelées qui reçoivent ce pointeur ou une sous-structure. apply=true définit le type et l’applique au paramètre : le pseudo-C montre alors param->champ. Tous les processeurs.

## Protections des binaires (security)
- **hardening** — Protections compilées dans un binaire : ASLR/PIE, DEP/NX, RELRO, CFG, CET, canari, signature.
- **exposure** — Ce qu’un fichier ou un dossier livré laisse voir et qu’il vaut mieux retirer avant publication : symboles et cartes source, chemins et noms d’utilisateur, clés, fichiers .env/.git, adresses internes, protections absentes.
- **verify_signature** — Vérifie une signature de code : Authenticode des exécutables Windows (empreinte du fichier recalculée, signature contrôlée, chaîne de certificats, horodatage, signatures imbriquées), signature de code Apple (chaque page du code contre le CodeDirectory, puis le CMS), modules du noyau Linux, APK (schémas v2, v3 et v3.1 : empreintes SHA-256 et verity), archives JAR et APK v1 (comme jarsigner), et fichiers système Windows signés par catalogue (empreinte cherchée dans les quelque 5 000 catalogues du système, catalogue vérifié ; un fichier de Microsoft absent des catalogues est signalé). Dit si le fichier a été modifié après la signature. path= vérifie tout un dossier ; un fichier .cat se vérifie lui-même.
- **sbom** — Inventaire des composants, avec leurs versions : crates Rust (cargo-auditable compris), modules Go, assemblées .NET référencées, bibliothèques Maven/AndroidX/Kotlin (JAR « fat » imbriqués compris), paquets npm, PyPI et NuGet, bibliothèques natives reconnues à leur chaîne de version (OpenSSL, zlib, SQLite, curl, FFmpeg, Qt, Electron, Unity…), dépendances dynamiques, outils de construction. Systèmes entiers : paquets installés (Debian/Ubuntu, Alpine, RPM, OpenWrt) et identité du système, d’une image de conteneur (docker save, OCI, couches superposées), d’un .deb, d’un tar ou d’un dossier (path=). Exports CycloneDX 1.5 et SPDX 2.3. vulns=true interroge OSV.dev (par paquet source et version de la distribution pour les systèmes) et priorise : failles activement exploitées (catalogue KEV de la CISA) et probabilité d’exploitation (EPSS de FIRST) ; seuls des noms, versions et identifiants CVE sortent, sur autorisation réseau.
- **secrets** — Cherche des secrets laissés dans un fichier (clés privées, jetons, mots de passe) pour les faire retirer ; valeurs masquées. Accepte un dossier.

## Triage et identification (triage)
- **identify** — Identifie un fichier ou un dossier entier : format, empreintes, entropie.
- **cpu_guess** — Code brut (micrologiciel, extrait mémoire, code sans en-tête) : processeur et boutisme les plus probables d’après les retours, prologues et appels caractéristiques de 25 architectures (ARM, Thumb, AArch64, MIPS, PowerPC, RISC-V, x86, SPARC, SuperH, 68000, AVR, MSP430, LoongArch, Xtensa, s390x…), au-delà du hasard ; langage à passer à open.
- **hashes** — Toutes les empreintes d’un fichier : MD5, SHA-1, SHA-256, SHA-512, CRC32, ssdeep et TLSH (empreintes floues), imphash, authentihash et en-tête Rich (PE), identifiants de construction (PDB, build-id, UUID, Go). with= compare à une autre cible ou à une empreinte ssdeep/TLSH ; path= regroupe les fichiers semblables d’un dossier.
- **yara_gen** — Écrit une règle YARA pour la cible : chaînes les plus caractéristiques (sans noms d’API ni chaînes des bibliothèques usuelles), motifs de code à jokers des fonctions qui les utilisent, en-tête et taille du fichier. La règle est compilée par YARA-X et vérifiée sur la cible ; exclude=dossier de fichiers sains écarte ce qui y figure aussi et y vérifie l’absence de faux positifs.
- **deobfuscate** — Désobscurcit sans rien exécuter un script PowerShell, VBScript/VBA (macros d’un document Office comprises), batch ou JavaScript simple : concaténations, [char], -f, -join, -replace, inversions, Base64, flux compressés, -EncodedCommand, constantes propagées, $env:ComSpec[4,15,25], Chr(), StrReverse(), carets et %VAR:~n,m%. Les charges décodées deviennent des couches, désobscurcies à leur tour ; comportements et indicateurs relevés.
- **iocs** — Indicateurs tirés de la cible ou d’un dossier : URL, domaines, IPv4/IPv6, courriels, clés de registre, chemins, mutex, tubes nommés, agents HTTP, portefeuilles (Bitcoin vérifiés par somme de contrôle, Ethereum, Monero), empreintes, CVE, y compris dans les chaînes masquées par XOR, construites sur la pile ou codées en Base64. Infrastructure bénigne et adresses privées écartées. Exports CSV, JSON, STIX 2.1 et règles Suricata.
- **find_keys** — Clés présentes dans un fichier ou un vidage mémoire : tables de clés AES-128/192/256 déroulées (ordre FIPS ou mots inversés), clés privées RSA, EC et Ed25519 (PKCS#1, PKCS#8, SEC1, PEM), certificats X.509, clés OpenSSH et PuTTY, clés Bitcoin WIF ; chacune validée. Valeurs masquées sauf reveal=true ; out=dossier les extrait (PEM, DER, hexadécimal).
- **api_hashes** — Reconnaît les API Windows résolues par empreinte, procédé des codes d’injection et de nombreux logiciels malveillants : ROR13 (classique et Metasploit), CRC32, DJB2, FNV-1/1a, SDBM, ROL5/XOR, ROR7… calculées pour 20 600 API connues et cherchées dans les instructions et les données. Confiance forte quand plusieurs API partagent le même algorithme. apply=true commente chaque instruction concernée.
- **syscalls** — Appels système directs du code (sans passer par une bibliothèque) : Linux x86, x86-64, ARM, arm64, MIPS, PowerPC, RISC-V, LoongArch et macOS, nommés d’après les tables officielles du noyau (Linux 6.12, XNU) ; Windows : appels directs signalés avec leur numéro de service (procédé de contournement des surveillances). Regroupés par appel, avec ce qui mérite l’attention (ptrace, chargement de module, exécution sans fichier, réseau…). Utile pour les binaires statiques, Go, le shellcode et les logiciels malveillants pour objets connectés.
- **yara** — Analyse avec des règles YARA (moteur YARA-X embarqué) : règles en texte, fichier ou dossier ; sur la cible ou sur tous les fichiers d’un dossier.
- **sigma** — Chasse hors ligne avec des règles Sigma (YAML : texte, fichier ou dossier, par exemple le dépôt SigmaHQ), et pipelines pySigma facultatifs (renommage de champs…), sur un journal : Windows (EVTX ; XML de Splunk ou wevtutil ; JSON evtx_dump, Velociraptor, Winlogbeat, NXLog), Sysmon pour Linux, auditd, audit Kubernetes, nuage en JSON (AWS CloudTrail, Google Cloud, Azure, Okta, Microsoft 365, GitHub, Bitbucket), Zeek, serveur web (Apache, Nginx, IIS), proxy (Squid, W3C), clé=valeur (FortiGate) ou texte ; gzip accepté. Correspondances par règle et niveau, techniques ATT&CK, événements en exemple ; règles non applicables, non prises en charge (agrégations, corrélations), sources et champs absents du journal, lignes non lues : tout est compté et dit.
- **crypto** — Constantes de chiffrement, d’empreinte, de contrôle, de codage et de compression, avec les fonctions qui les utilisent.
- **triage** — Première lecture d’un binaire : compilateur, empaqueteur, capacités (réseau, fichiers, processus, registre…) avec les fonctions concernées et les techniques MITRE ATT&CK qu’elles trahissent.

## Émulation (dynamic)
- **coverage** — Importe une trace (drcov de DynamoRIO/Frida/Lighthouse, ou liste d’adresses) et montre fonctions et blocs exécutés ; différence entre deux traces.
- **hooks** — Écrit un script prêt à lancer pour observer des fonctions pendant l’exécution, arguments et valeur de retour à chaque appel : Frida pour un binaire natif (ELF, PE, Mach-O, bibliothèque .so d’un APK) ou des méthodes Java d’un APK/DEX, GDB (Python) et LLDB pour le natif. Décalages calculés depuis la base du module, types des arguments tirés des prototypes connus (chaînes lues, entiers, pointeurs). Sans at=, suit les fonctions exportées.
- **emulate** — Exécute une fonction dans un émulateur isolé (tout processeur, sans lancer le binaire) : déchiffrer des chaînes, vérifier un calcul. Arguments : 42, 0x10, str:texte, wstr:texte, hex:0102, buf:64, ou un nom/adresse. Imports courants simulés (malloc, memcpy, strlen, printf…).
- **solve** — Solveur Z3 embarqué : prouve que deux expressions C sont équivalentes (MBA, prédicats opaques) ou résout un script SMT-LIB2.

## Modification (patch)
- **assemble** — Traduit de l’assembleur en octets (x86, x86-64, ARM64) et vérifie le résultat en le désassemblant.
- **patch** — Écrit une COPIE modifiée du fichier (l’original reste intact) : octets, assembleur, nop, inversion de saut, retour constant, texte. Corrige la somme de contrôle PE et signale les signatures rompues.

## Comparaison (diff)
- **image_diff** — Compare deux captures PNG pixel à pixel : proportion modifiée, zones, et image des différences (out).
- **har_diff** — Compare deux captures HAR : requêtes ajoutées, disparues, statuts, tailles et en-têtes de réponse modifiés.
- **diff** — Compare deux cibles de même nature : fonctions natives appariées (identiques, modifiées, ajoutées, retirées), imports, exports, chaînes ; .NET, Java, APK, WebAssembly, JavaScript, archives, texte ; deux dossiers (path, other_path) : empreinte de chaque arborescence, fichiers modifiés, ajoutés, retirés, déplacés (même contenu), droits et liens changés.
- **diff_function** — Différences du pseudo-C d’une fonction entre deux versions (la fonction correspondante est retrouvée automatiquement).
- **similar** — Cherche une fonction dans toutes les cibles déjà analysées (code identique ou même forme), ou les doublons internes.
- **port_names** — Reporte les noms de fonctions d’une cible (avec symboles ou déjà annotée) vers la cible courante, par appariement ; sert aussi à reconnaître une bibliothèque.

## Formats et conteneurs (format)
- **app** — Dossier d’application (Windows, macOS, Linux) ou archive ASAR : technologies (Electron, Qt, Unity, .NET, Flutter…), exécutables, mise à jour, paquet macOS/MSIX ; Electron : fusibles, canaux IPC, préférences des fenêtres, API exposées.
- **package** — Métadonnées d’un paquet (npm, NuGet, wheel/sdist, crate, gem, apk Alpine, JAR/Maven, extension de navigateur, conda) ou d’un manifeste seul (pom.xml, Gradle .module, package.json, Cargo, go.mod, pyproject, verrous, CycloneDX, SPDX…) : identité, dépendances, scripts d’installation, code natif, permissions. En détail, sans rien installer ni exécuter : paquet .deb (relations analysées, scripts de mainteneur et leurs commandes notables, conffiles, chaque fichier vérifié contre md5sums, setuid) ; extension VS Code .vsix (identités et désaccords, points d’entrée résolus, activation immédiate signalée, contributions, code natif et scripts hachés, fichiers de signature) ; image OCI en archive ou en dossier (path=) et docker save (index, manifestes, configuration : utilisateur, variables, commandes, ports, historique ; chaque blob vérifié par son empreinte ; root, secrets apparents et « curl | sh » signalés) ; paquet d’installation macOS .pkg (Distribution et ses contrôles JavaScript, chaque composant : identifiant, emplacement, scripts pré et post-installation hachés et leurs gestes à examiner, contenu, nomenclature ; empreinte de la table xar et signature RSA vérifiées, chaîne de certificats).
- **unpack** — ZIP, 7z, RAR, TAR, LHA, ARJ, XAR, RPM, DEB, CAB, ISO, WIM, DMG (HFS+, APFS), disques virtuels (QCOW2, VMDK, VDI, VHD, EnCase), SquashFS, EROFS, ext, XFS, F2FS, FAT, exFAT, NTFS, OTA Android, NSIS, CHM, Unity, ASAR, OLE/MSI, PDF, UEFI, images Android, micrologiciels, ar (dont archives minces et .lib), paquets Unity (noms d’origine), ROM Mega Drive/N64/DS, GLB/KTX/DDS/Bink/XMA, LabVIEW, deno compile, applications emportées (Bun --compile, pkg, nexe, Node.js SEA, .NET single-file, AutoIt et .a3x, AutoHotkey, PS2EXE), installeurs WiX Burn (contenu sous les vrais noms) et Inno Setup (textes, script [Code]), formulaires Delphi, ressources .NET, fichiers enfouis dans OneNote… (mots de passe et volumes compris) : lister, lire, ouvrir une entrée comme cible, extraire.
- **decode** — Tout format de données : plist (NSKeyedArchiver), protobuf sans schéma, MessagePack, CBOR, BSON, bencode, ASN.1/PEM/X.509, XML, arbre de périphériques, JSON ; Parquet, Avro, ORC, Arrow, HDF5, NumPy, LevelDB, base ESE (name=table) ; images, sons, vidéos, polices (EXIF, GPS, codecs) ; DICOM, courriels, RTF, Kindle ; clés et volumes chiffrés (en-têtes) ; tas Java, Prefetch, journaux EVT/ASL/BSM/systemd, journaux d’audit auditd (commandes, connexions, échecs, SELinux) et Kubernetes (exec, secrets, pods privilégiés, RBAC ; natif, AKS, GKE), Bluetooth HCI, vbmeta ; cartouches (Mega Drive et copies SMD, Nintendo 64 avec CIC et CRC recalculée, Nintendo DS) et paquets de jeux ; textures et modèles DDS, KTX, KTX2, GLB, vidéos Bink 1 et 2, audio XMA/XMA2 et Opus, caches de pipelines Vulkan (faits d’en-tête, régions extractibles, accord des tailles) ; conteneurs LabVIEW (VI, .llb, exécutables construits) ; exécutables deno compile ; applications emportées dans un exécutable (Bun de 1.0 à 1.4, pkg, nexe, Node.js SEA, .NET single-file, AutoIt décompilé, AutoHotkey, PS2EXE, WiX Burn, Inno Setup et son script [Code], Delphi, ressources .NET) ; sections OneNote ; métafichiers EMF et WMF ; bytecode OCaml (sections, primitives, désassemblage, limit=instructions).
- **sqlite** — Base SQLite en lecture seule : schéma, tables, nombre de lignes, requête SELECT.
- **pdf** — Structure d’un PDF : objets, scripts, actions, fichiers joints, liens, texte, flux décodés.
- **ole** — Documents Office (97-2003 et OOXML), MSI : flux, propriétés, macros VBA avec points d’attention, objets inclus.
- **windows_artifact** — Raccourci LNK, ruche de registre, journal EVTX, minidump, journal USN ; vidage mémoire ELF (core) : signal, registres, modules, pile ; rapports d’incident Apple (.ips, .crash).
- **model** — GGUF, safetensors, ONNX : architecture, métadonnées, tenseurs, opérateurs.
- **gpu** — SPIR-V (désassemblage, GLSL reconstitué, entrées, ressources), DXBC/DXIL (assembleur SM4/SM5, code LLVM), bibliothèques Metal, CUDA (fatbin, cubin, PTX), AMD HSA ; cherche aussi ces contenus dans un binaire.

## Langages gérés (managed)
- **dotnet** — Assemblage .NET : types, C# décompilé, IL, ressources, P/Invoke, références, recherche, export complet en C#.
- **java** — Classe, JAR, WAR, DEX ou APK : source Java (Vineflower embarqué + décompilateur de secours), bytecode, recherche, références, signature, export du projet.
- **python** — Bytecode Python (.pyc 2.7 à 3.14) : source reconstruite, désassemblage, constantes, noms ; archives PyInstaller.
- **wasm** — Module WebAssembly (MVP, SIMD, threads, GC, exceptions) : sections, imports, exports, pseudo-code structuré, WAT, données, graphe d’appels, comparaison.
- **evm** — Contrat Ethereum (bytecode binaire, hexadécimal ou JSON) : fonctions, arguments, mutabilité, stockage, mandataire, désassemblage, pseudo-code.
- **lua** — Bytecode Lua 5.1 à 5.4 et LuaJIT : pseudo-source, désassemblage, constantes.
- **hermes** — Bytecode Hermes (bundle ou APK) : fonctions, pseudo-JavaScript, désassemblage, chaînes, références, export.
- **beam** — Module BEAM : exports, imports, code, pseudo-Erlang, code abstrait conservé, littéraux.
- **il2cpp** — global-metadata.dat : classes, méthodes, champs, chaînes ; avec le binaire natif, rattache les noms aux fonctions (renommage possible).
- **dart** — Instantané Dart dans libapp.so / App.framework : empreinte de version, options, symboles.
- **v8cache** — En-tête d’un cache de code V8 (.jsc, .cache) : version, options, taille.
- **swf** — Flash SWF ou bytecode ABC : balises, symboles, classes ActionScript 3 décompilées, désassemblage, actions ActionScript 1/2, chaînes ; unpack en extrait images, sons et données.
- **llvm** — Bitcode LLVM (.bc, section .llvmbc d’un objet ou d’une rlib Rust, DXIL, Metal AIR) : modules, fonctions avec fichier:ligne, code intermédiaire lisible, globales, types, métadonnées.

## Rust (rust)
- **rust_info** — Binaire Rust : version de rustc, crates et versions, fichiers source cités, positions fichier:ligne:colonne, fonctions rattachées.
- **rust_decompile** — Traduit des fonctions natives en Rust : panic!/assert! avec fichier:ligne, littéraux &str, match, boucles étiquetées sans goto, atomiques, structures déduites. S’applique à tout binaire natif.
- **rust_functions** — Fonctions groupées par origine (projet, dépendance, std), avec chemin et source.
- **rust_project** — Décompile tout le code du projet en Rust dans un nouveau dossier : arborescence des sources retrouvée, Cargo.toml avec dépendances et versions, rapport.

## Mobile (mobile)
- **android** — APK, DEX, AXML, ARSC : manifeste, permissions, composants, signatures vérifiées (v1–v3.1), ressources, classes, Java, smali, références, JNI, cadriciels.
- **ios** — Application iOS ou macOS (IPA, .app compressé) : identité, droits, profil, confidentialité, schémas d’URL, sécurité réseau, bibliothèques, extensions, ouverture d’un binaire comme cible.
- **apple_resources** — NIB compilé (arbre des vues, textes, connexions, classes) et catalogue Assets.car (images, couleurs, tailles, appareils) ; liste de fichiers BOM.
- **harmony** — Paquet HAP/HSP (module, abilités, permissions, bibliothèques) et bytecode Ark .abc (classes, méthodes, champs, chaînes).

## Web et JavaScript (web)
- **har** — HAR, mitmproxy, Fiddler (SAZ), qlog (QUIC/HTTP3), OpenAPI/Swagger, AsyncAPI, collection Postman, schéma GraphQL, trace Playwright : points d’accès, hôtes, authentification, actions.
- **js** — Analyse (API, URL, imports, obfuscation), mise en forme, débundlage (webpack, Metro, Browserify, esbuild, Parcel…), graphe des modules et cycles, fonctions et appels, références à une variable, imports, exports (et leur comparaison), suivi d’un texte, désobfuscation statique sans exécution, source map, recherche, comparaison, routes (Expo Router, React Router, Vue, Angular, Next.js, serveur HTTP).

## Réseau et protocoles (network)
- **endpoints** — Adresses, hôtes et chemins d’API trouvés dans la cible (tout format, archives comprises) ; avec une capture HAR, compare ce qui est prévu et ce qui a été observé.
- **pcap** — pcap/pcapng : conversations, paquets, DNS, TLS (SNI, ALPN, version négociée, empreintes JA3, JA3S et JA4 des clients et serveurs, poignées de main réassemblées ; QUIC v1 et v2 : ClientHello lu dans les paquets Initial, empreinte JA4 « q » ; group=true : une ligne par client), HTTP, contenu d’un flux réassemblé, extraction des objets HTTP.
- **signal** — Capture d’analyseur logique (sigrok .sr, VCD, CSV, brut) : voies, débits, et décodage UART, Modbus, MIDI, LIN, DMX512, I²C, SPI, flash SPI, carte SD, 1-Wire, JTAG, SWD, CAN, DHT, infrarouge NEC/RC-5, PS/2, MDIO, I²S, PWM, WS2812, bus parallèle, USB.
- **protobuf_schemas** — Retrouve les fichiers .proto d’origine (FileDescriptorProto) dans n’importe quel binaire, APK, JAR ou archive Go/C++/Python, et les réécrit.

## Micrologiciels (firmware)
- **firmware** — Structures propres aux micrologiciels, reconnues seules : table de vecteurs ARM M-profile (pile initiale, exceptions selon le profil v6-M à v8.1-M, interruptions externes, bit Thumb, talons partagés ; noms des interruptions tirés d’un fichier CMSIS-SVD) ou RISC-V (cases de mtvec : JAL, C.J, AUIPC+JALR) ; partition NVS d’ESP-IDF (pages, CRC vérifiés, espaces de noms, entiers, chaînes, blobs v1 et v2 reconstitués, pages chiffrées signalées) ; image Qualcomm MBN v3, v5, v6, v7 (segment de hachage : empreinte de chaque segment recalculée, chaînes de certificats et champs OU) ; conteneur Apple Image4 (IM4P : type, compression, chiffrement ; IM4M : appareil, ECID, empreintes des images, certificats ; IM4R) ; exécutable uClinux bFLT ; image d’application ou d’amorce ESP32/ESP8266 (puce, segments et zones mémoire, somme et SHA-256 vérifiés, version, projet et ESP-IDF du descripteur d’application). Rien n’est exécuté ni déchiffré.
- **scan_embedded** — Cherche des fichiers et systèmes de fichiers cachés dans un binaire ou un micrologiciel (façon binwalk), avec carte d’entropie.
- **extract_firmware** — Extraction récursive d’un micrologiciel, d’une image disque ou d’une archive : systèmes de fichiers, partitions, contenus enfouis.
- **uefi** — Micrologiciel UEFI : volumes, modules PEI/DXE/SMM, dépendances, variables NVRAM ; ouvrir un module comme cible.
- **linux_kernel** — Configuration intégrée (IKCONFIG) d’un noyau, informations d’un module .ko.

## Exécution et appareils (runtime)
- **console** — Session durable avec un débogueur ou un outil en ligne de commande (gdb, lldb, cdb, rizin, radare2, frida, adb shell…) : start, send, read, list, close.
- **browser** — Observe ou pilote Chrome, Edge, Electron ou Node.js en marche (protocole DevTools, port local) : pages, scripts, réseau, export HAR, console, stockage, écouteurs, couverture, capture, scénario d’étapes, outils WebMCP, environnement, modules, rapprochement avec des fichiers, évaluation.
- **device** — Appareil Android par adb : liste, identité, propriétés, applications, composants, fichiers (lister, prendre, déposer), processus, services, fonctions, écran, fenêtre, interface, réglages, journal, rapport complet, capture, installer, désinstaller, lancer, arrêter, commande.
- **process** — Processus locaux : liste, modules chargés ; windows, ui et ui_action observent ou actionnent l’interface d’un programme Windows (UI Automation) ; run lance un programme et relève sortie, code et durée, capture enregistre ce relevé, compare en confronte deux.

## Outils externes (external)
- **external** — Catalogue de 84 logiciels de rétro-ingénierie (Ghidra, IDA, rizin, x64dbg, Frida, jadx, Wireshark, Volatility…) : présence, équivalent intégré, commande d’installation.
- **external_install** — Installe un logiciel du catalogue par le gestionnaire de paquets. Sans confirm=true, montre seulement la commande.
- **external_run** — Lance un logiciel du catalogue sur la cible, avec un modèle prêt (preset) ou des arguments ({in} = cible, {out} = dossier de sortie). Sans shell.
- **federate** — Monte d’autres serveurs MCP (REA d’origine, IDA, Chrome DevTools, Playwright…) : presets, add, list, tools, call, remove, close.

## Pilotage automatique (workflow)
- **appgraph** — Vue d’ensemble en graphe Mermaid : composants Android et bibliothèques JNI, extensions et cadriciels iOS, références .NET, paquets Java, modules JavaScript, bibliothèques natives, services UEFI.
- **report** — Analyse automatique complète : identité, structure, protections, compilateur, symboles, fonctions, capacités, cryptographie, chaînes, annotations. Texte, Markdown ou page HTML autonome (out).
- **batch** — Applique un outil à tous les fichiers d’un dossier (filtre possible) et rassemble les résultats.
- **job** — Lance un outil long en arrière-plan (start), suit son avancement (status), lit le résultat (result), l’annule (cancel) ou liste les tâches.
- **explain** — Explique un fichier en langage simple, pour quelqu’un qui n’est pas spécialiste : ce que c’est, qui l’a signé, ce qu’il peut faire (et les techniques MITRE ATT&CK correspondantes), avec qui il communique, ce qu’il embarque, quelles protections lui manquent, et un niveau d’attention justifié par des indices nommés (jamais une preuve). Programmes de tous systèmes, applications Android, scripts, archives.
- **guide** — Que faire avec cette cible : suite d’outils conseillée selon son type.
- **check** — Vérifie une liste d’attentes : chacune lance un outil (ou relit une preuve) et compare un champ de son résultat. Ex. [{"outil":"hardening","champ":"pie","op":"=","valeur":"oui"}]. Opérations : = != > >= < <= contient absent regex existe manque.

## Connaissances (knowledge)
- **evidence** — Relit une preuve (ev_…) par morceaux, ou liste les preuves de la cible.
- **evidence_export** — Écrit un lot JSON de toutes les preuves, annotations et questions de la cible.
- **unknown** — Registre des questions non résolues : ajouter, résoudre, lister.
- **progress** — Où en est l’analyse de la cible : fonctions nommées, commentées, typées, preuves recueillies, questions ouvertes, plus grosses fonctions encore anonymes.
- **evidence_import** — Relit un lot JSON produit par evidence_export (même cible, reconnue par son empreinte) : annotations, questions et preuves.
- **forget** — Efface de la base locale les preuves, annotations, questions, signatures ou caches d’une cible (ou de toutes). Sans confirm=true, montre seulement ce qui serait effacé. La cible elle-même n’est jamais touchée.
- **evidence_compare** — Compare deux lots écrits par evidence_export : preuves communes, ajoutées, disparues ou au résultat changé, annotations et questions.
