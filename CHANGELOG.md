# Changelog

All notable changes. Versions follow [semantic versioning](https://semver.org).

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
