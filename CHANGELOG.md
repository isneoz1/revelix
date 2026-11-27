# Changelog

All notable changes. Versions follow [semantic versioning](https://semver.org).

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
