# Architecture

Opsis is a single Node.js package written in TypeScript and executed directly by Node (type stripping, no build step needed). One registry of tools feeds three front ends; heavy engines run as WebAssembly in worker threads.

```mermaid
flowchart LR
  subgraph Front["Front ends"]
    AI["AI client<br/>MCP stdio / HTTP"]
    CLI["opsis CLI"]
    UI["Web UI<br/>(local, token)"]
  end
  subgraph Core["Core"]
    REG["Registry<br/>138 tools · schemas · validation"]
    SES["Session<br/>targets · policy · slots cache"]
    DB[("Knowledge base<br/>SQLite: notes, evidence,<br/>questions, signatures")]
  end
  subgraph Readers["Readers (pure TypeScript)"]
    FMT["formats/ · archive/<br/>300+ types, nested files"]
    NAT["native/<br/>PE · ELF · Mach-O · raw"]
    MAN["managed/ · mobile/ · web/<br/>.NET · Java/DEX · Python · Wasm ·<br/>Hermes · BEAM · Lua · LLVM · SWF · JS"]
  end
  subgraph Engines["Engines (WebAssembly / JS)"]
    GH["Ghidra decompiler<br/>worker pool"]
    SL["SLEIGH<br/>lifter · disassembler"]
    OTH["iced-x86 · YARA-X · Z3 ·<br/>Vineflower · evmole"]
  end
  RUST["rust/<br/>C → Rust · verification"]
  AI --> REG
  CLI --> REG
  UI --> REG
  REG --> SES
  SES --> DB
  SES --> FMT
  SES --> NAT
  SES --> MAN
  NAT --> SL
  NAT --> GH
  GH --> RUST
  MAN --> OTH
  NAT --> OTH
```

## One tool, three front ends

A tool is one object in `src/tools/def-*.ts`:

```ts
{ name: 'call_args', group: 'flow', title: 'Call arguments', core: true, slow: true,
  desc: '…', input: { target: TARGET, func: t.req('called function or import'), … },
  run: async (args, ctx) => ({ data, text, limits, next }) }
```

- `src/core/schema.ts` turns `input` into a JSON Schema (MCP), command-line options (CLI) and form fields (web UI), and validates every call.
- `src/core/registry.ts` runs the tool, applies the permission it declares (`perm`), turns low-level read errors into clear messages, stores the result as evidence (`ev_…`) and computes the `next` suggestions.
- `src/mcp/server.ts` (MCP over stdio/HTTP), `src/cli/main.ts` and `src/ui/` (HTTP API + static UI) are thin adapters around the registry.

## Session and knowledge

`src/core/session.ts` holds the open **targets** (a file, a nested entry such as `app.apk!lib/x86/libfoo.so`, or a raw image with a chosen processor). Each target lazily builds what tools need — program, analysis, strings, decompiler — and caches derived objects in **slots**, released under memory pressure. The **policy** (exec, network, device, write) is checked here.

`src/core/db.ts` is a SQLite database (Node's built-in `node:sqlite`) in the data folder: annotations (names, comments, prototypes, types, bookmarks), evidence, open questions, function signatures. Everything is keyed by the file's SHA-256, so work survives across sessions and is re-applied to the decompiler.

## Native pipeline

1. **Loading** (`src/native/program.ts`, `loaders.ts`, `objects.ts`): PE, ELF, Mach-O (fat), COFF objects and archives, raw images, firmware maps. Imports, exports, relocations, PLT stubs, symbols.
2. **Debug information** (`debuginfo.ts`, `pdb.ts`, `dwarf.ts`, `go.ts`, `linkmap.ts`): PDB, DWARF 2–5, dSYM, Go pclntab, MiniDebugInfo, linker map files.
3. **Analysis** (`analyze.ts`): function discovery from entry points, symbols, exception tables and prologues; a fast x86/x64 decoder (`x86.ts`) and an ARM64 decoder; every other processor goes through SLEIGH p-code with constant propagation. Jump tables, tail calls, no-return functions, position-independent i386 code (`pic32.ts`), cross-references.
4. **Processor descriptions** (`src/engines/sleigh/`): the SLEIGH files stay as published; `fix*.ts` corrects them when they are read, once for the instruction decoder and once for the decompiler's grammar (a test records the digest of every corrected grammar, `FIXES`), adds the instruction sets of the makers as language variants, and gives the assembler's syntax.
5. **Decompilation** (`decompile.ts`, `src/engines/ghidra/`): the Ghidra decompiler compiled to WebAssembly runs in a pool of worker threads. Opsis sends it a state document (`state.ts`): functions, prototypes from the API database (`apidb.ts`: Win32, libc, JNI…), typed data, strings, jump tables, user annotations. The C output is post-processed (names, string literals, Objective-C syntax).
   What the engine cannot know comes from Opsis: prototypes known by rule (`rtproto.ts`: C mathematics library, compiler routines, C++ runtime), the exact place of each argument (`storage.ts`), the convention of each 32-bit x86 function (`conv32.ts`), helpers and shared pieces of code written in place of their calls (`inline.ts`).
6. **Hardware** (`hardware.ts`, `consts.ts`, `chips.ts`): constants are followed through every function to the addresses it reads and writes; the chip is recognized from them and its registers named (`engines/chips/chips.br`, or a CMSIS-SVD file).
7. **Emulation** (`src/dynamic/`): one function at a time, with the calling convention of its platform (`convention.ts`, `floats.ts`), exact floating point (`softfp.ts`, `fpu.ts`, `x87.ts`), vector units by processor, the C library (`libc.ts`) and the start-up code it needs (`startup.ts`).
8. **Rust** (`src/rust/`): the C output is parsed (`cparse.ts`) and rewritten as Rust (`emit.ts`, `control.ts`) with structures inferred from field accesses, panics rebuilt from their locations, then checked against the binary (`verify.ts`: calls, literals, positions, flow).

## Managed and bytecode

Each language has its own reader and decompiler in `src/managed/` (`.NET` IL → C#, Python, WebAssembly, Hermes, BEAM, Lua, LLVM bitcode, SWF/ABC, OCaml…) and `src/mobile/` (APK, AXML, DEX, DEX → class files for Vineflower). They share a control-flow structurer (`managed/structure.ts`) that rebuilds `if`, loops, `switch`, short-circuit conditions and ternaries.

## Formats and containers

`src/formats/identify.ts` recognizes more than 300 types by signature, footer and structure. `src/archive/` opens containers recursively (archives, disk images, file systems, firmware, mobile packages) with codecs written in TypeScript (`codecs.ts`, `lzfse.ts`: LZMA/LZMA2/XZ, bzip2, LZ4, LZFSE, Snappy…) plus Node's built-in deflate, brotli and zstd. `src/formats/decode.ts` gives a structured view of data formats.

Nothing is dropped in silence. Every directory walk of an image counts what it leaves out through `archive/walk.ts` (`WalkGaps`): directories beyond its depth or entry bound, links back to a directory already walked (a damaged or hostile image looping back, which would otherwise fan out without end), entries of kinds it does not list; these go into the archive's notes. Cluster and sector chains (FAT, exFAT, OLE) are followed once each, partition tables say what a truncated image lacks, and extraction never writes over a file (a name taken gets a `~N` suffix) and counts every entry it could not write.

## Performance

- `node scripts/build.mjs` bundles everything into `dist/` (startup ≈ 0.1 s); without it, Node runs the TypeScript sources directly.
- The Ghidra decompiler and Vineflower run in pools of worker threads (`src/util/workers.ts`, `OPSIS_WORKERS`), so several functions or classes are decompiled at once.
- Analysis has a time budget (`OPSIS_ANALYSIS_MS`) and partial results are reported as such.
- Results are cut at `OPSIS_MAX_TOKENS` for AI clients, with `offset`/`limit` and evidence to continue.
- Regular expressions run under a guard (`src/util/regexguard.ts`, switched on by `src/util/env.ts`, the first import of every entry point): a match that backtracks too much is finished by V8's linear-time engine, and the expressions the analyzed content writes itself (a PowerShell `-replace`, a JavaScript `RegExp`, a Sigma `|re`) run under a time budget (`regex_ms`, `OPSIS_REGEX_MS`).

## Directory map

| Folder | Role |
|---|---|
| `bin/` | `opsis` launcher (`revelix` and `rea2` kept as aliases) |
| `src/core/` | registry, schemas, session, database, rendering, settings |
| `src/tools/` | the 138 tool definitions |
| `src/native/` | binary loading, analysis, decompiler front end, types, symbols; fuzzy hashes (ssdeep, TLSH), byte signatures, transforms, IOC extraction, script deobfuscation, key recovery; code signatures and Windows catalogs (`codesign.ts`); software inventories of files, archives, container images and whole systems, with vulnerability lookup and prioritization (`sbom.ts`); direct system calls (`syscalls.ts`, with `syscalltab.ts` generated from the kernels' tables by `scripts/gen-syscalls.mjs`) |
| `src/engines/` | Ghidra WebAssembly host and SLEIGH |
| `src/rust/` | Rust translation and verification |
| `src/managed/`, `src/mobile/`, `src/web/` | managed languages, Android, JavaScript (routes: `web/routes.ts`) |
| `src/archive/`, `src/formats/` | containers and file formats; network captures with TLS fingerprints (JA3, JA3S, JA4) and QUIC Initial decryption (`formats/pcap.ts`); firmware structures (`fwinfo.ts`: vector tables, NVS, MBN, Image4, ESP images); console ROMs (`roms.ts`); GPU and media assets with extractable regions (`assets.ts`); LabVIEW RSRC (`labview.ts`); deno compile (`deno.ts`); audit logs (`auditlog.ts`); the offline Sigma rule engine and its log readers (`sigma.ts`, `sigmalogs.ts`, `yaml.ts`); packages (`pkginfo.ts`: .deb, .vsix, OCI, macOS .pkg); applications packed into an executable (`packed.ts`: Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoHotkey, WiX Burn, Delphi forms, .NET resources, PS2EXE, OneNote; `autoit.ts` with its token tables `autoittab.ts`; `inno.ts` with the per-version layouts `innotab.ts`), all reached through `packedOf` in `archive/archive.ts` for `open`, `decode`, `unpack` and `triage`; Windows forensic artifacts (`dfir.ts`: $MFT, Recycle Bin, jump lists, ShimCache, Amcache, SRUM), shortcuts, registry hives and EVTX (`windows.ts`), property stores and typed values (`propstore.ts`), e-mail (`email.ts`); the shared accounting of directory walks (`archive/walk.ts`) |
| `src/util/` | shared helpers: binary reading and Windows times (`bin.ts`), XML, the regular-expression guard (`regexguard.ts`, switched on by `env.ts` before anything else, which also takes over the variables of the previous names), worker pools, count wording (`cut.ts`), writes that never overwrite (`write.ts`) |
| `src/dynamic/`, `src/external/` | emulator, DevTools, devices, external tools, federation |
| `src/mcp/`, `src/cli/`, `src/ui/` | front ends |
| `engines/` | WebAssembly decompiler, SLEIGH specifications, type databases |
| `tests/` | automated tests (`npm test`) |
| `scripts/` | build, documentation, media and data generators; `scripts/dev/` quality checkers |
| `docs/` | reference, guides, media |
