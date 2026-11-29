# Changelog

All notable changes. Versions follow [semantic versioning](https://semver.org).

## 2.3.0 — 2026-11-29

**Trust and supply chain.** Three new tools (131 in total, 49 in the default MCP profile), MITRE ATT&CK mapping, verifiable releases.

### Added
- `verify_signature`: code signatures verified offline. **Authenticode** — the file hash is recomputed and compared with the signed one, the CMS signature and certificate chain are checked, the RFC 3161 or Authenticode timestamp is read, the certificate is judged at the signing time, nested signatures and the program name and URL are reported. **Apple code signing** — every page of every slice against its CodeDirectory, then the CMS signature; ad hoc signatures recognised; universal binaries slice by slice. **Linux kernel modules** (appended PKCS#7). **APK schemes v2, v3 and v3.1**: content digests (chunked SHA-256 and the *verity* Merkle tree) and signatures, with the certificate. **JAR/APK v1** like jarsigner: each file against the manifest, the whole manifest or, when it was completed after signing, each signed section. The verdict says whether the file was modified after signing; `path=` checks a whole folder and lists alerts first.
- `sbom`: software bill of materials — Rust crates (cargo-auditable when present), Go modules, .NET referenced assemblies, Maven/AndroidX/Kotlin libraries, npm, PyPI and NuGet packages inside archives, native libraries recognised by their version strings (OpenSSL, zlib, SQLite, curl, FFmpeg, Qt, Electron, Unity, about 30 more), JavaScript library banners, dynamic dependencies and build tools. Exports **CycloneDX 1.5** and **SPDX 2.3** with package URLs; `vulns=true` asks **OSV.dev** (component names and versions only, `network` right required) and gives, for each vulnerability, the closest fixed version on the component's own branch, plus the version that fixes them all.
- `api_hashes`: Windows APIs resolved by hash, as shellcode and many malware families do — ROR13 (classic and Metasploit `block_api`), CRC32, DJB2, FNV-1/1a, SDBM, ROL5-XOR, ROR7 and variants, computed for 20,600 known APIs and searched in instruction immediates and data tables; confidence is high when several APIs share one algorithm; `apply=true` comments each instruction.
- `triage` and `report`: each capability carries its **MITRE ATT&CK** techniques, and the report lists them. Techniques are attributed only on APIs that really imply them (reading another process is not injection; `IsDebuggerPresent`, `GetKeyState`, `BitBlt` or `OpenSCManager` alone imply nothing).
- Verifiable releases: the release workflow runs the whole test suite on the three systems, packs, and publishes an **immutable release** with the SHA-256 and the **SLSA build provenance** signed through Sigstore (`.intoto.jsonl`, `.sigstore.json`; `gh attestation verify revelix-2.3.0.tgz --repo isneoz1/revelix`). CodeQL and OpenSSF Scorecard workflows, Dependabot, actions pinned by commit, `CITATION.cff`, `CODEOWNERS`.
- Property-based tests with fast-check (`tests/properties.test.ts`): format identification on real signatures followed by random content, Mach-O headers mutated at random, transform round trips, text rendering of any JSON value, version ordering, API-hash algebra.

### Improved
- Go: module list read even when the build-info header is gone (as in esbuild's published binaries), from the `modinfo` string framed by `cmd/go`'s sentinels — something `go version -m` cannot do; the main module version enters the inventory.
- `disassemble` shows your comments (from `annotate` or `api_hashes apply=true`) next to the instructions.
- Universal Mach-O slices are named like `lipo` does: `x86_64h`, `arm64e`, `armv7s`…
- APK signatures (`android view=signature`): the *verity* content digest of schemes v2/v3 is now verified too (SHA-256 Merkle tree of 4 KiB blocks, as apksig computes it), instead of being reported as unchecked.
- JAR v1 verification (`android`, `java`, `verify_signature`) follows jarsigner when the manifest was completed after signing, and states when its lists are shortened.
- Command line: boolean options also accept an explicit value (`--vulns true`, `--all non`, `--x=oui`).
- `triage`: no more silent cut in capability evidence; long lists end with their total.
- Text output (CLI and MCP): a list whose table rows would exceed 300 characters is shown item by item instead of as an unreadable wide table.
- Dependencies: YARA-X 1.25; development with TypeScript 7, esbuild 0.28 and the Node.js 26 type definitions (the first Dependabot update, made compatible).
- Certificate chains: code-signing roots of the public authorities (DigiCert, Sectigo, GlobalSign, SSL.com, Entrust, Certum) are recognised beside Microsoft's and Apple's, with clearer wording on what is confirmed offline.

### Fixed
- Mach-O, found by fuzzing the new tools on corrupted copies of real binaries: a damaged section count no longer makes the parser read the whole file as sections (out of memory), a damaged section size no longer lets a stub section swallow its neighbours and turn data into code (analysis from 300 s back to 3 s), and the stub, lazy-pointer and initializer walks are bounded by the indirect symbol table and the bytes actually present. Sections stay within their load command, their segment and before the next section, with a warning when a size is cut.
- Found by the new CodeQL analysis: files written by tools are now created exclusively (O_EXCL), so an existing file or a symbolic link placed between the check and the write is refused instead of being overwritten or followed; `iocs` labels Discord webhooks, Telegram bots and paste sites from the real host and path, not from a substring anywhere in the URL; the C-declaration tokenizer no longer backtracks exponentially on an unterminated string; Hermes regular-expression literals are escaped exactly like `RegExp.prototype.toString`, LLVM inline-assembly strings use LLVM's `\XX` escapes, names inserted into internal regular expressions are fully escaped, and a Java constant whose class name contains “Infinity” or starts with “E” is no longer taken for a number.
- Analysis: path searches (stack depth at tail jumps, switch recovery) have a work budget — 11 times what node.exe needs — after which local heuristics take over, with a warning.

## 2.2.0 — 2026-11-27

**Detection, decoding and recovery.** Eight new tools (128 in total, 47 in the default MCP profile).

### Added
- `yara_gen`: YARA rule for a target — distinctive strings (API names and runtime/library strings left out), wildcarded code windows taken after the function prologue, file header and size bound. The rule is compiled by YARA-X and checked on the target; `exclude=` a folder of clean files removes every string or code pattern found there and verifies the rule has no false positive.
- `signature`: shortest byte pattern that identifies a function or address uniquely, with address-dependent bytes wildcarded (iced-x86 operand offsets on x86/x64; cross-references and PC-relative forms on the other processors); IDA, x64dbg/Cheat Engine, C bytes + mask and YARA forms; falls back to a direct call site; `in=` finds it in another version; `find=` searches an existing signature.
- `hashes`: MD5, SHA-1, SHA-256, SHA-512, CRC32, **ssdeep** (independent implementation, compatible with ssdeep 2.14) and **TLSH** (port of the Trend Micro reference: 80/80 hashes and 3,160/3,160 distances identical on its test set), imphash, authentihash, Rich header MD5, PE checksum, symbol-server keys, PDB/build-id/UUID/Go build ID; comparison with another target or a hash; similar-file groups in a folder.
- `transform`: CyberChef-style chains — Base64 (custom alphabets), Base32, Base58, Ascii85, hex, URL, escapes, char codes, ROT, XOR (rolling, null-preserving), ADD/SUB/NOT/ROL/ROR, byte swaps, slicing, RC4, AES (ECB/CBC/CTR/CFB/OFB/GCM), DES, 3DES, ChaCha20, Salsa20, TEA, XTEA, MD5/SHA/CRC32, and zlib, Deflate, gzip, Brotli, Zstandard, LZMA, XZ, bzip2, LZ4, Snappy, LZNT1, Xpress, LZO, LZFSE, LZVN, LZSS, LZW, SZDD; `auto` peels recognised layers; `open=true` analyses the result as a new target.
- `iocs`: URLs, domains, IPv4/IPv6, e-mails, registry keys, paths, mutexes, named pipes, user agents, Bitcoin (checksums verified), Ethereum and Monero wallets, hashes, CVE ids — also inside XOR-hidden, stack-built and Base64 strings; versions, file names, Java packages, .NET namespaces, private addresses and benign infrastructure are filtered out; exports to CSV, JSON, STIX 2.1 and Suricata rules, defanging.
- `deobfuscate`: static deobfuscation of PowerShell, VBScript/VBA (macros read straight from Office documents), batch and simple JavaScript — concatenations, `[char]`, `-f`, `-join`, `-replace`, reversals, Base64, compressed streams, `-EncodedCommand`, constant propagation, `$env:ComSpec[4,15,25]`, `Chr()`, `StrReverse()`, carets and `%VAR:~n,m%`; decoded payloads become layers, deobfuscated in turn; behaviours and indicators listed. Nothing is executed.
- `infer_struct`: rebuilds the C structure a function parameter points to from the pseudo-C (offsets, sizes, types, reads/writes, arrays, vtable), following callees that receive the pointer or a sub-structure; `apply=true` defines the type and retypes the parameter, so the pseudo-C reads `param->field`.
- `find_keys`: AES-128/192/256 key schedules (FIPS order or byte-swapped words), RSA/EC/Ed25519 private keys (PKCS#1, PKCS#8, SEC1, PEM), X.509 certificates, OpenSSH and PuTTY keys, Bitcoin WIF keys in files and memory dumps; everything validated, masked unless `reveal=true`, extractable to PEM/DER files.
- `search_code where=instructions`: regex over the disassembly of every function, with resolved call targets.

### Improved
- `status` reports the real version; a single version constant is shared by the CLI, the MCP server and client, and checked against `package.json` by the tests.
- `open` suggests `deobfuscate` for scripts and Office documents, `find_keys` for memory dumps.
- `iocs` also reads Base64 blocks in UTF-16 (PowerShell `-EncodedCommand`) or compressed, and the deobfuscated text and layers of scripts; concatenation fragments and URLs with unexpanded variables are discarded.
- Web UI: in any listing of an archive's content (APK files, ZIP, firmware…), a double-click opens the entry as a new target; the raw strings tab is named « Chaînes brutes » when the format already has its own « Chaînes » tab.
- Nothing is left out silently: `hashes path=` hashes files of any size (SHA-256, ssdeep and TLSH computed incrementally, identical to the in-memory results); `iocs path=` reads files of any size in overlapping 64 MiB blocks; `find_keys` searches AES schedules in the whole file by default; every remaining cap (`transform` input beyond 512 MiB, YARA-X goodware files beyond 512 MiB, deobfuscation beyond 4 MiB or 40 layers, `infer_struct` negative offsets…) is stated in the result.
- Command line: with `--data`, the first positional argument goes to the first required parameter (`revelix transform --data "…" "base64 | zlib"`).
- Continuous integration downloads the real files the sample-based tests need (Rust standard library, Newtonsoft.Json) from their official archives: no test is skipped on any system.
- Media: new screenshots (YARA rule, deobfuscation, indicators, transforms, signatures) and a new two-minute video that is a real recorded session — mouse, keyboard, tools at work — captured frame by frame from the web interface and the terminal, with every local path masked; `scripts/mp4.ts` turns the browser's fragmented MP4 into a standard, seekable MP4 without re-encoding.

## 2.1.0 — 2026-11-26

**Revelix.** The project formerly published as *REA V2.0* is now **Revelix**.

### Added
- New tools: `call_args` (arguments at every call site of a function or import), `cpu_guess` (processor and endianness of raw code, 25 architectures, statistical noise rejection), `stack_strings` (strings built on the stack, x86/x64), `xor_search` (text hidden by single-byte XOR or addition), `export_names` (names, comments and prototypes for IDA IDC/IDAPython, Ghidra, Binary Ninja, rizin/radare2, x64dbg, CSV). 120 tools in total, 45 in the default MCP profile.
- `read --type`: memory read through any C type (structures, unions, arrays, enums, pointers to strings), with Win32, libc and JNI types available.
- `symbols load` accepts linker map files: MSVC, IDA, GNU ld, LLVM lld, Apple ld64.
- Native libraries opened from their APK receive the exact JNI prototypes of their native methods; `android --view jni` shows the C prototype of every native method.
- `revelix <file>`: open and summarise a file in one command.
- Documentation: English README and French README, full tool reference generated from the registry (`docs/REFERENCE.md`), MCP guide, architecture, security policy, contributing guide; screenshots, animated demo and a 60-second video produced on open-source software by `scripts/media.ts`.
- Continuous integration on Linux, macOS and Windows (Node 22 and 24).

### Improved
- Position-independent i386 code: GOT-based references (`call/pop`, `get_pc_thunk`, PLT stubs); on eight real Android x86 libraries, the share of referenced data strings rose from 11–53 % to 50–94 % (libssl 46 → 94 %, libcrypto 53 → 93 %), with 99.8 % of the new references landing exactly on string starts.
- Decompiler: complete prototypes for the 233 JNI functions and function-pointer fields; constants that point to referenced strings are printed as literals even in images loaded at address 0; about 150 more C prototypes (fortified glibc/bionic, Android NDK, EGL/GLES, ARM EABI…); bionic `struct dirent`.
- UTF-32 strings (`L"…"` on Linux/macOS) in any script, with noise rejection.
- OCaml bytecode executables and `.cmo` objects are disassembled (validated on OCaml 4.13 and 5.5).
- `pcode` uses the analysis contexts (Thumb-2 IT blocks).
- Rust output: unusual integer sizes (`unkuint7`, `int3`…) mapped to valid Rust integers.
- Web UI: compact tables for lists of records; `window.revelix` automation entry point.

### Compatibility
- `rea2` stays available as an alias of `revelix`; `REA2_*` environment variables, the existing data folder and database are picked up automatically; `revelix setup` replaces old `rea2` entries in MCP client configurations.

## 2.0.0 — 2026-11-26

First public release (as *REA V2.0*): an independent TypeScript rewrite inspired by REA — Reverse Engineer Anything. One registry of tools served over MCP, the command line and a local web interface; Ghidra decompiler embedded in WebAssembly with SLEIGH processor specifications; Rust decompiler with verification; .NET, Java/Android, iOS, Python, WebAssembly, Hermes, BEAM, Lua, LLVM bitcode, SWF, Go; firmware, file systems, archives, documents, forensic artefacts, data formats, network captures; YARA-X, Z3, emulation, patching, binary diffing; persistent annotations and evidence.
