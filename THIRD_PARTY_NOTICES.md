# Composants tiers

REA V2.0 est une réécriture indépendante sous licence MIT. L'idée et le périmètre viennent de [REA](https://github.com/morluto/rea) (MIT) ; aucun de ses fichiers n'est repris.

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
| esbuild, typescript, @types/node (développement) | MIT, Apache-2.0, MIT |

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

Les marques citées appartiennent à leurs propriétaires.
