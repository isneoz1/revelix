# Composants tiers

Revelix est une réécriture indépendante sous licence MIT. L'idée et le périmètre viennent de [REA](https://github.com/morluto/rea) (MIT) ; aucun de ses fichiers n'est repris.

## Moteurs embarqués (`engines/`)

| Composant | Licence | Usage |
|---|---|---|
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra), décompilateur compilé en WebAssembly (paquet `romdev-analysis-decompiler`), modifié par `scripts/patch-ghidra.mjs` | Apache-2.0 (`engines/ghidra/LICENSE-APACHE-2.0`, `engines/ghidra/NOTICE-romdev.txt`) | pseudo-C |
| Spécifications SLEIGH de Ghidra | Apache-2.0 | 137 spécifications de processeur |
| GhidraBoy (SM83) et ghidra-snes (65816), cités dans `NOTICE-romdev.txt` | Apache-2.0, MIT | processeurs de consoles |
| [windows-bindgen](https://github.com/microsoft/windows-rs), métadonnées des API Windows | MIT (`engines/types/LICENSE-windows-bindgen-MIT.txt`) | prototypes et constantes Win32 |
| Tables d'instructions de CPython | PSF-2.0 | bytecode Python |
| Tables d'instructions de Hermes | MIT | bytecode Hermes |
| Tables d'instructions d'Erlang/OTP | Apache-2.0 | bytecode BEAM |

Le fichier WebAssembly du décompilateur est modifié : le script `scripts/patch-ghidra.mjs` décrit exactement les octets changés.

## Dépendances npm

| Paquet | Licence |
|---|---|
| [@run-slicer/vf](https://www.npmjs.com/package/@run-slicer/vf) (Vineflower) | Apache-2.0, MIT |
| [@virustotal/yara-x](https://github.com/VirusTotal/yara-x) | BSD-3-Clause |
| [acorn](https://github.com/acornjs/acorn) | MIT |
| [astring](https://github.com/davidbonnet/astring) | MIT |
| [evmole](https://github.com/cdump/evmole) | MIT |
| [iced-x86](https://github.com/icedland/iced) | MIT |
| [z3-solver](https://github.com/Z3Prover/z3) | MIT |
| esbuild, typescript, @types/node, [fast-check](https://github.com/dubzzz/fast-check) (développement et essais) | MIT, Apache-2.0, MIT, MIT |

## Formats décrits par d'autres projets

Les lecteurs de formats sont écrits pour ce projet. Les dispositions suivantes ont été vérifiées à l'aide de la documentation ou du code publié par :

| Projet | Licence | Formats |
|---|---|---|
| [unblob](https://github.com/onekey-sec/unblob) | MIT | en-têtes de micrologiciels de constructeurs, systèmes de fichiers embarqués |
| [LZFSE](https://github.com/lzfse/lzfse) | BSD-3-Clause | compression Apple |
| [UPX](https://github.com/upx/upx) | GPL-2.0 (format seulement, aucun code repris) | exécutables paquetés |
| [libyal](https://github.com/libyal) (documentation) | — | EWF, VHDX, ESE, EVT |
| [sigrok](https://sigrok.org) (documentation des protocoles) | — | signaux logiques |
| [Khronos SPIR-V](https://registry.khronos.org/SPIR-V/), LLVM Bitcode, Adobe AVM2 et SWF, Apache Parquet, Avro, ORC, Arrow, HDF5 (spécifications publiques) | — | formats correspondants |
| [OCaml](https://github.com/ocaml/ocaml) (`runtime/caml/instruct.h`) | LGPL-2.1 avec exception (jeu d'instructions seulement, aucun code repris) | bytecode OCaml |
| Spécification JNI (Oracle) et `jni.h` | — (interface publique) | prototypes des fonctions JNI |
| [Bun](https://github.com/oven-sh/bun) (`StandaloneModuleGraph`, étiquettes 1.0.0 à 1.4.5) | MIT | graphe de modules des exécutables `bun build --compile` (sept dispositions) |
| [pkg](https://github.com/vercel/pkg) et [yao-pkg](https://github.com/yao-pkg/pkg), [nexe](https://github.com/nexe/nexe), [Node.js](https://github.com/nodejs/node) (SEA), [.NET runtime](https://github.com/dotnet/runtime) (lots « single-file ») | MIT | applications Node.js et .NET emportées dans un exécutable |
| [Inno Setup](https://github.com/jrsoftware/issrc) (`Shared.Struct.pas`, `Compression.Base.pas` de chaque version publiée) et [innoextract](https://github.com/dscharrer/innoextract) | licence d'Inno Setup ; zlib (format seulement, aucun code repris) | installeurs Inno Setup : table de lancement, blocs, en-tête ; `src/formats/innotab.ts` reprend les noms et l'ordre des champs, générés par un script |
| [WiX Toolset](https://github.com/wixtoolset/wix) (`burn/engine/section.cpp`), [PS2EXE](https://github.com/MScholtes/PS2EXE), [AutoHotkey Ahk2Exe](https://github.com/AutoHotkey/Ahk2Exe) | MS-RL (WiX), MS-LPL 1.1 (PS2EXE), WTFPL (Ahk2Exe) — format seulement, aucun code repris | installeurs Burn, scripts PowerShell et AutoHotkey compilés |
| Spécifications [MS-ONESTORE], [MS-EMF] et [MS-WMF] (Microsoft), format DFM de Delphi, format `.resources` de .NET | spécifications publiques | sections OneNote, métafichiers, formulaires et ressources |

## Algorithmes repris ou réimplémentés

| Projet | Licence | Usage |
|---|---|---|
| [TLSH](https://github.com/trendmicro/tlsh), Copyright 2013 Trend Micro Incorporated | Apache-2.0 ou BSD-3-Clause, au choix : Revelix suit l’Apache-2.0 (texte : `engines/ghidra/LICENSE-APACHE-2.0`) | `src/native/fuzzy.ts` en est une traduction en TypeScript (seule modification) ; `src/native/tlshtables.ts` reprend ses tables (`v_table`, `topval`) extraites automatiquement de `tlsh_impl.cpp` et `tlsh_util.cpp`. Résultats identiques au jeu d'essai de référence. |
| [ssdeep](https://github.com/ssdeep-project/ssdeep) (algorithme CTPH de J. Kornblum, d'après spamsum d'A. Tridgell) | GPL-2.0 (aucun code repris) | `src/native/fuzzy.ts` est une implémentation indépendante de l'algorithme publié, vérifiée sur les vecteurs de la documentation de python-ssdeep. |
| FIPS-197 (AES), RFC 8439 (ChaCha20), Salsa20 (D. J. Bernstein, domaine public), TEA et XTEA (Wheeler et Needham), RC4, Base58 et Bech32 (BIP-173, BIP-350), STIX 2.1 (OASIS), syntaxe des règles Suricata (OISF) | spécifications publiques | `transform`, `iocs`, `find_keys` |
| Authenticode (spécification Microsoft), signature de code Apple (structures publiées dans les sources libres de Security et de ld64), signature des modules du noyau Linux (`scripts/sign-file.c`, GPL-2.0, format seulement, aucun code repris), signature JAR (spécification du format JAR d'Oracle), CMS (RFC 5652), horodatage (RFC 3161) | spécifications publiques | `verify_signature` |
| [CycloneDX](https://cyclonedx.org) 1.5, [SPDX](https://spdx.dev) 2.3, [Package URL](https://github.com/package-url/purl-spec) | spécifications publiques | exports de `sbom` |
| Empreintes d'API : ROR13 et `block_api` de Metasploit (BSD-3-Clause, algorithme seulement), noms d'algorithmes repris des catalogues [shellcode_hashes](https://github.com/mandiant/flare-ida) (Apache-2.0) et [HashDB](https://github.com/OALabs/hashdb) | algorithmes publiés, aucun code repris | `api_hashes` |
| [JA3 et JA3S](https://github.com/salesforce/ja3), Copyright (c) 2017, Salesforce.com, Inc. | BSD-3-Clause (méthode seulement, aucun code repris) | empreintes TLS de `pcap view=tls` |
| [JA4](https://github.com/FoxIO-LLC/ja4) (empreinte du ClientHello), Copyright (c) 2023, FoxIO, LLC | BSD-3-Clause (méthode seulement, aucun code repris). Les autres méthodes « JA4+ » (JA4S, JA4H, JA4X…), sous FoxIO License 1.1, ne sont **pas** implémentées. | empreinte JA4 de `pcap view=tls` |
| QUIC : RFC 9000, 9001 (protection des paquets Initial) et 9369 (version 2) de l'IETF ; vecteurs de l'annexe A de la RFC 9001 repris dans les essais | spécifications publiques ; extraits de code des RFC sous licence BSD révisée (IETF Trust) | déchiffrement des paquets Initial de `pcap view=tls` |
| Comparaison des versions de dpkg (`verrevcmp`), d'apk-tools et de rpm (`rpmvercmp`) | algorithmes publiés (GPL-2.0 et LGPL-2.1 pour leurs implémentations, aucun code repris) | `sbom` : versions corrigées des paquets de distributions |
| Format d'événement [MISP](https://www.misp-project.org) (MISP core format) | spécification publique | `iocs format=misp` |
| [AutoIt-Ripper](https://github.com/nazywam/AutoIt-Ripper), Copyright (c) 2020 Michał Praszmo | MIT | `src/formats/autoittab.ts` reprend ses tables de jetons (mots-clés, fonctions, macros) générées par un script ; `src/formats/autoit.ts` réécrit en TypeScript ses générateurs de clés (Mersenne Twister d'AutoIt, « LAME »), ses décompresseurs (EA05/EA06/JB00, Huffman de JB01) et sa lecture des conteneurs et des jetons. Le cœur MT19937 est vérifié sur les valeurs de référence (graine 5489). |

## Données et services

| Source | Conditions | Usage |
|---|---|---|
| [MITRE ATT&CK®](https://attack.mitre.org) | © The MITRE Corporation. Ce travail reproduit des identifiants et des noms de techniques d'ATT&CK avec l'autorisation de The MITRE Corporation ([conditions d'utilisation](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)). | techniques rattachées aux capacités (`triage`, `report`, `api_hashes`) |
| [OSV.dev](https://osv.dev) (Google, base ouverte de vulnérabilités) | API publique ; données sous les licences de leurs sources ([conditions](https://google.github.io/osv.dev/faq/)) | `sbom vulns=true`, sur autorisation réseau : seuls les noms et versions des composants sont envoyés |
| [Catalogue KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) de la CISA (failles activement exploitées) et son miroir officiel [cisagov/kev-data](https://github.com/cisagov/kev-data) | œuvre du gouvernement des États-Unis, domaine public ; miroir sous CC0 1.0 | `sbom vulns=true` : priorisation ; le catalogue est téléchargé, rien n'est envoyé |
| [EPSS](https://www.first.org/epss) de FIRST (probabilité d'exploitation) | API publique et gratuite ; FIRST demande de citer la source : « FIRST, Exploit Prediction Scoring System (EPSS), https://www.first.org/epss » | `sbom vulns=true` : seuls des identifiants CVE sont envoyés |
| Tables des appels système de Linux 6.12 (`arch/*/entry/syscalls/*.tbl`, `scripts/syscall.tbl`, tables MIPS et PowerPC) | GPL-2.0 WITH Linux-syscall-note ; seuls les numéros et les noms sont repris, extraits par `scripts/gen-syscalls.mjs` dans `src/native/syscalltab.ts` | `syscalls` |
| Table des appels système de XNU (`bsd/kern/syscalls.master`, Apple) | APSL-2.0 ; seuls les numéros et les noms sont repris | `syscalls` (macOS) |

Les marques citées appartiennent à leurs propriétaires.
