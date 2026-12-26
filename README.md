<p align="center">
  <img src="docs/media/banner.svg" alt="Opsis — reverse engineer anything, natively, with AI" width="100%">
</p>

<p align="center">
  <b>The open reverse-engineering platform built for humans <i>and</i> AI agents.</b><br>
  Decompile, explore and explain any binary — native code, Rust, .NET, Java/Android, iOS, Python, WebAssembly, Go, firmware and 300+ file formats — from one engine, served as an <b>MCP server</b>, a <b>command line</b> and a <b>web interface</b>.
</p>

<p align="center">
  Created by <a href="https://github.com/isneoz1"><b>NeoZ</b></a> · free and open source (MIT) · <a href="https://github.com/isneoz1/opsis/stargazers">⭐ star it</a> if it saves you time, it helps others find it
</p>

<p align="center">
  <a href="https://github.com/isneoz1/opsis/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/isneoz1/opsis/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/isneoz1/opsis/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/isneoz1/opsis/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/isneoz1/opsis"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/isneoz1/opsis/badge"></a>
  <a href="https://github.com/isneoz1/opsis/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/isneoz1/opsis?color=e0703a"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-e0703a"></a>
  <img alt="Node.js ≥ 22.18" src="https://img.shields.io/badge/node-%E2%89%A5%2022.18-3c873a">
  <img alt="138 tools" src="https://img.shields.io/badge/tools-138-7b61ff">
  <img alt="MCP ready" src="https://img.shields.io/badge/MCP-ready-0a84ff">
  <img alt="No Java, no Python" src="https://img.shields.io/badge/no%20Java%20%C2%B7%20no%20Python-%E2%9C%93-2ea043">
</p>

<p align="center">
  <a href="https://isneoz1.github.io/opsis/#video"><b>▶ Watch the 2-minute demo</b></a> ·
  <a href="https://isneoz1.github.io/opsis/">Website</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/MCP.md">Use with AI</a> ·
  <a href="docs/REFERENCE.md">All 138 tools</a> ·
  <a href="CHANGELOG.md">What's new</a>
</p>

<!-- languages -->
<p align="center">🌐 <a href="README.md">English</a> · <a href="README.fr.md">Français</a> · <a href="docs/i18n/README.es.md">Español</a> · <a href="docs/i18n/README.pt-BR.md">Português</a> · <a href="docs/i18n/README.de.md">Deutsch</a> · <a href="docs/i18n/README.it.md">Italiano</a> · <a href="docs/i18n/README.nl.md">Nederlands</a> · <a href="docs/i18n/README.pl.md">Polski</a> · <a href="docs/i18n/README.uk.md">Українська</a> · <a href="docs/i18n/README.ru.md">Русский</a> · <a href="docs/i18n/README.tr.md">Türkçe</a> · <a href="docs/i18n/README.ar.md">العربية</a> · <a href="docs/i18n/README.fa.md">فارسی</a> · <a href="docs/i18n/README.ur.md">اردو</a> · <a href="docs/i18n/README.hi.md">हिन्दी</a> · <a href="docs/i18n/README.bn.md">বাংলা</a> · <a href="docs/i18n/README.ta.md">தமிழ்</a> · <a href="docs/i18n/README.id.md">Bahasa Indonesia</a> · <a href="docs/i18n/README.vi.md">Tiếng Việt</a> · <a href="docs/i18n/README.th.md">ไทย</a> · <a href="docs/i18n/README.zh-CN.md">简体中文</a> · <a href="docs/i18n/README.zh-TW.md">繁體中文</a> · <a href="docs/i18n/README.ja.md">日本語</a> · <a href="docs/i18n/README.ko.md">한국어</a> · <a href="docs/i18n/README.sw.md">Kiswahili</a></p>
<!-- /languages -->

<p align="center">
  <img src="docs/media/demo.png" alt="Opsis in action: decompiled C with exact JNI types, Android manifest, Rust decompilation, control-flow graph, call arguments, tool catalog" width="92%">
</p>

> **Real software, real output.** Every image on this page — and the demo video, a real recorded session with the mouse, the keyboard and the tools at work — was produced by Opsis itself on open-source programs (the Termux Android app, GPL-3.0; Rollup's Rust native module, MIT; esbuild, MIT) and on a harmless obfuscated PowerShell script written for the demo, by [`scripts/media.ts`](scripts/media.ts). Nothing is mocked.

> **New in 3.1.0** — **Revelix is now Opsis**, created by NeoZ: your commands, variables, data and MCP entries keep working, and everything is in English (renamed JSON keys are listed in the [changelog](CHANGELOG.md)).
>
> - **Every register a firmware touches, named** — `hardware` recognizes the chip (287 families) and names registers and bits, in its report and in the decompiled C.
> - **Any website or saved capture** — `website`: technologies, APIs, original sources, headers, certificate; only what the site serves.
> - **Engines checked against references** — decoders, emulator and decompiler compared with the real mathematics libraries of 20 platforms and the published encodings, and corrected: Arm, RISC-V, MIPS, PowerPC, SPARC, SuperH, PA-RISC, LoongArch.
> - **Deeper readers** — AI models of some 30 frameworks, Flutter applications, Linux kernels with their symbols, 60 protocols of logic captures, searches inside nested containers.
> - **Windows forensics**, offline **Sigma** hunting, **packed applications** unpacked (Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt, Inno Setup, WiX Burn), and nothing cut in silence.

---

## Why Opsis?

- **One engine, three faces.** Every capability is a single tool definition served identically to an AI (MCP), to your terminal (`opsis …`) and to a local web UI. 138 tools, one behavior.
- **Real decompilers, zero heavy dependencies.** The Ghidra decompiler runs compiled to WebAssembly with 235 SLEIGH processor variants; a C#, Java, Python, Hermes, BEAM, WebAssembly, ActionScript and **Rust** decompiler sit beside it. No Java, no Python, no IDA license: `npm install` and go.
- **Made for AI agents.** A compact default profile (51 tools + `find_tools` / `call_tool` to reach the rest), every result stamped with an evidence id (`ev_…`) the model can re-read, content from targets flagged as untrusted, progress and cancellation over MCP.
- **Rust decompilation that checks itself.** Panics rebuilt with `file:line`, `&str` literals, `match`, labeled loops, inferred structs — and each function is verified against the binary (calls, literals, positions, flow) and labeled *complete*, *partial* or *fallback*.
- **Safe by default.** Samples are parsed, never executed. Network, execution, device access and writes are off until you allow them (`opsis policy`). Everything stays on your machine.
- **Nothing hidden.** Every limit, bound, skipped entry, loop and damaged structure is counted and said in the result — never dropped in silence. Safety refusals say why, and the main bounds are parameters you can raise (`limit`, `max`, `regex_ms`…).
- **Fluid.** Starts in about 0.1 s, analyzes a 6 MB library in about 2 s, decompiles in parallel workers, and opens nested files straight from archives, APKs and firmware.

## Quick start

Requires **Node.js 22.18 or newer** (Windows, Linux, macOS).

```sh
git clone https://github.com/isneoz1/opsis && cd opsis
npm install
node bin/opsis.mjs doctor          # checks every engine (≈ 2 s)
node bin/opsis.mjs app.exe         # open any file: identity, protections, next steps
node bin/opsis.mjs ui              # local web interface
```

Prefer a global command? The [latest release](https://github.com/isneoz1/opsis/releases/latest) is already built and runs no install script:

```sh
npm install -g https://github.com/isneoz1/opsis/releases/latest/download/opsis.tgz
opsis app.exe
```

**Three commands to remember:** `opsis <file>` (summary + suggested next steps), `opsis help <tool>`, `opsis tools <words>` (which tool does it: `opsis tools protobuf`).

> Coming from Revelix (or REA V2)? Everything keeps working: `revelix` and `rea2` stay as aliases of `opsis`, the `REVELIX_*` and `REA2_*` variables are taken over, and so are your data folder, annotations and evidence.

## Use it with your AI (MCP)

```sh
opsis setup                    # shows the configuration for each detected client
opsis setup claude --write     # writes it (a backup of the previous file is kept)
```

Supported out of the box: **Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline, LM Studio**, and any project via `.mcp.json` (already present in this repository). Then just ask:

> *“Open termux.apk, list the native methods and explain what `createSubprocess` does.”*
> *“Which API names does this DLL resolve with GetProcAddress?”*
> *“Decompile this Rust binary's project code and tell me where it panics.”*

Details, profiles, the HTTP transport and the security model: **[docs/MCP.md](docs/MCP.md)**.

## See it

<table>
  <tr>
    <td width="50%"><img src="docs/media/02-pseudo-c.png" alt="Decompiled C"><br><b>Readable C.</b> Exact JNI signature recovered from the APK's DEX, real strings, named imports.</td>
    <td width="50%"><img src="docs/media/05-rust.png" alt="Rust decompilation"><br><b>Rust, verified.</b> Source file and line, inferred structs, checks passed.</td>
  </tr>
  <tr>
    <td><img src="docs/media/01-android.png" alt="Android"><br><b>Android & iOS.</b> Manifest, permissions, components, signatures, JNI map.</td>
    <td><img src="docs/media/03-graph.png" alt="Graph"><br><b>Graphs.</b> Control flow and call graphs for every function.</td>
  </tr>
  <tr>
    <td><img src="docs/media/06-go.png" alt="Go"><br><b>Go.</b> Version, modules, functions by package.</td>
    <td><img src="docs/media/07-tools.png" alt="Tools"><br><b>138 tools</b> in the UI, the CLI and over MCP.</td>
  </tr>
  <tr>
    <td><img src="docs/media/09-cli-call-args.png" alt="call_args"><br><b>What does each call receive?</b> <code>call_args</code></td>
    <td><img src="docs/media/10-cli-cpu-guess.png" alt="cpu_guess"><br><b>Raw firmware?</b> <code>cpu_guess</code> finds the processor.</td>
  </tr>
  <tr>
    <td><img src="docs/media/12-yara-gen.png" alt="yara_gen"><br><b>A YARA rule in one click.</b> <code>yara_gen</code>, compiled and checked by YARA-X.</td>
    <td><img src="docs/media/13-deobfuscate.png" alt="deobfuscate"><br><b>Obfuscated PowerShell, unwrapped.</b> <code>deobfuscate</code>, layer by layer, nothing executed.</td>
  </tr>
  <tr>
    <td><img src="docs/media/14-iocs.png" alt="iocs"><br><b>Indicators, even hidden ones.</b> <code>iocs</code> → STIX 2.1, MISP, Suricata, CSV.</td>
    <td><img src="docs/media/15-cli-transform.png" alt="transform"><br><b>CyberChef-style chains.</b> <code>transform</code>: Base64, XOR, AES, ChaCha20, zlib…</td>
  </tr>
  <tr>
    <td><img src="docs/media/17-cli-verify-signature.png" alt="verify_signature"><br><b>Signed — and still intact?</b> <code>verify_signature</code>: APK v1–v3.1 with verity, Authenticode, Windows catalogs, Apple, JAR, kernel modules.</td>
    <td><img src="docs/media/18-cli-sbom.png" alt="sbom"><br><b>What is inside?</b> <code>sbom</code> → CycloneDX 1.5, SPDX 2.3, known vulnerabilities from OSV.dev.</td>
  </tr>
  <tr>
    <td><img src="docs/media/22-cli-sbom-system.png" alt="sbom of a container image"><br><b>A whole system, exploited flaws first.</b> Debian 12.1 image: 219 distinct known flaws on 2026-12-15, CVE-2023-4911 flagged by the CISA KEV catalog, EPSS for each.</td>
    <td><img src="docs/media/23-cli-pcap-tls.png" alt="TLS fingerprints"><br><b>Who is talking?</b> <code>pcap view=tls</code>: JA4, JA3, JA3S — QUIC Initial packets decrypted. Edge, curl and Node.js recorded locally.</td>
  </tr>
  <tr>
    <td><img src="docs/media/19-cli-explain.png" alt="explain"><br><b>Explained in plain words.</b> <code>explain</code>: what it is, what it can do, who it talks to, how much attention it deserves.</td>
    <td><img src="docs/media/20-cli-syscalls.png" alt="syscalls"><br><b>Direct system calls, named.</b> <code>syscalls</code>: Linux on 9 processors and macOS, from the kernel's own tables.</td>
  </tr>
  <tr>
    <td><img src="docs/media/21-cli-hooks.png" alt="hooks"><br><b>Watch it run — your way.</b> <code>hooks</code> writes Frida, GDB or LLDB scripts: arguments and return value at every call.</td>
    <td><img src="docs/media/16-cli-signature.png" alt="signature"><br><b>Unique byte signatures.</b> <code>signature</code>: IDA, x64dbg, C and YARA forms, found again in the next version.</td>
  </tr>
  <tr>
    <td><img src="docs/media/24-cli-uefi-secure-boot.png" alt="uefi Secure Boot"><br><b>Secure Boot keys, read from the firmware.</b> <code>uefi</code>: PK, KEK, db and dbx of Debian's OVMF, certificates named.</td>
    <td><img src="docs/media/25-cli-macos-pkg.png" alt="macOS package"><br><b>What will this installer do?</b> <code>package</code>: macOS .pkg scripts and what they do, payload, RSA signature verified (Munki).</td>
  </tr>
  <tr>
    <td><img src="docs/media/26-cli-autoit.png" alt="AutoIt script decompiled"><br><b>A compiled AutoIt script, decompiled.</b> <code>decode</code> and <code>unpack</code>: EA05, EA06 and .a3x turned back into readable source, FileInstall files extracted (WhyNotWin11).</td>
    <td><img src="docs/media/27-cli-bun.png" alt="Bun executable unpacked"><br><b>What does this executable carry?</b> Bun, pkg, nexe, Node.js SEA, .NET single-file, Inno Setup, Burn… unpacked and checked (opencode: 1,357 modules).</td>
  </tr>
  <tr>
    <td><img src="docs/media/28-cli-sigma.png" alt="Sigma rules over a Sysmon log"><br><b>Hunt through logs with Sigma rules.</b> <code>sigma</code>: SigmaHQ rules and pySigma pipelines, offline, on EVTX, Sysmon, auditd, CloudTrail, Okta, Zeek, web and proxy logs — a correlation rule it cannot evaluate is named, not dropped.</td>
    <td><img src="docs/media/29-cli-sigma-alert.png" alt="Sigma alert with its event"><br><b>Every alert with the event behind it.</b> The fields the rule reads come first; an en dash in <code>–enc</code> still matches <code>-enc</code> (<code>windash</code>).</td>
  </tr>
</table>

## What it does

| Area | Highlights |
|---|---|
| **Native code** | PE, ELF, Mach-O, COFF, raw images, 235 processor variants (x86/x64, ARM/Thumb, AArch64, MIPS, PowerPC, RISC-V, SPARC, SuperH, PA-RISC, LoongArch, 68k, AVR, MSP430, Xtensa, 6502, Z80… and the instruction sets of the makers: T-Head, Andes, Nuclei, WCH, Octeon, Loongson, PlayStation 2, PSP). Function discovery, jump tables, cross-references, position-independent i386 code, pseudo-C with the calling convention of each platform and function, assembly, p-code, CFG/call graphs, C++ RTTI classes, emulation of any function with the floating-point rules of its processor, Z3 solver, assembler and patching. `syscalls` names the direct system calls (Linux on x86, x86-64, ARM, arm64, MIPS, PowerPC, RISC-V, LoongArch, and macOS) from the kernels' own tables. |
| **Rust** | `rust_info` (rustc version, crates, source files), `rust_decompile` with verification levels, `rust_project` rebuilds a whole source tree with `Cargo.toml`. |
| **.NET** | C# decompiler (no-loss checked on 41,653 methods), IL, resources, P/Invoke, portable PDB. |
| **Java & Android** | Vineflower embedded + fallback decompiler, DEX/APK/AAB, manifest, permissions, v1–v3 signatures, JNI map with exact C prototypes applied to the native libraries. |
| **iOS & macOS** | IPA/app bundles, entitlements, provisioning, Objective-C classes, compiled NIBs, Assets.car. |
| **Bytecode** | Python 2.7–3.14 (source rebuilt), WebAssembly (MVP→GC/exceptions), Hermes, BEAM/Erlang, Lua 5.1–5.4 & LuaJIT, LLVM bitcode, Flash/ActionScript 3, EVM, IL2CPP metadata, V8 snapshots and code caches, OCaml bytecode (disassembly). **Dart and Flutter**: `dart` reads the exact runtime version, packages, classes and strings of a release build, and the original sources of a debug one. |
| **Go** | Version, build settings, modules, functions by package, types. |
| **Firmware & file systems** | Recursive extraction: UEFI, vendor headers, squashfs, ext2/3/4, XFS, F2FS, exFAT, APFS, HFS+, UBI/UBIFS, JFFS2, YAFFS, CPIO, Android sparse/super/boot images, UPX unpacking… `firmware` reads ARM Cortex-M and RISC-V vector tables (interrupts named from CMSIS-SVD), ESP32 NVS partitions (CRCs checked, blobs rebuilt), Qualcomm MBN (every segment hash recomputed), Apple Image4 and bFLT; `uefi` reads EDK2 variable stores and summarizes **Secure Boot** (PK, KEK, db, dbx with certificates and revoked hashes). |
| **Hardware** | `hardware`: the chip recognized from the addresses the program uses (287 families: STM32, nRF, SAM, RP2040, ESP32, Kinetis, i.MX RT, AVR, MSP430, PIC, dsPIC, 8051…, PCs and consoles) or described by any CMSIS-SVD file; every register read, written or tested named with its bits, interrupt handlers, privileged instructions explained on every processor. `signal` decodes logic-analyzer captures: about 60 protocols found by themselves, from UART, I²C, SPI and CAN FD to USB Power Delivery, NFC and infrared remotes. |
| **Linux kernels** | `linux_kernel`: the kernel of any image or firmware, decompressed, its configuration, protections, drivers and modules, and its symbol table rebuilt from the image alone, so that it opens as named code. |
| **AI models** | `model`: PyTorch, pickle, Keras, TensorFlow, TF Lite, ONNX, GGUF, safetensors, Core ML, XGBoost, CatBoost, PaddlePaddle, OpenVINO, ML.NET and more, read without running them: architecture, layers, tensors, embedded code rebuilt as Python, and what loading the file would run. |
| **Games & consoles** | Mega Drive/Genesis (SMD dumps de-interleaved, checksum recomputed), Nintendo 64 (any byte order, CIC from the boot code, cartridge CRC recomputed), Nintendo DS (overlays, file tree), Game Boy, Switch, 3DS, PSX, Xbox; Unity, Unreal, Godot, Wwise, FMOD; textures and media **DDS, KTX, KTX2, glTF/GLB, Bink 1/2, XMA/XMA2, Opus**, Vulkan pipeline caches — header facts, embedded regions extractable. |
| **Installers & packages** | macOS `.pkg` (install scripts and what they do, payload, xar checksum and RSA signature verified), `.deb` (every file checked against `md5sums`), VS Code `.vsix`, container images (OCI, docker save, every blob verified), npm, PyPI, NuGet, crates, gems, conda; LabVIEW VIs and LabVIEW-built programs; `deno compile` executables (sources and permissions recovered). |
| **Packed applications** | What a single executable carries, unpacked and checked: **Bun `--compile`** (all seven layouts, Bun 1.0 → 1.4), **pkg** and yao-pkg, **nexe**, **Node.js SEA**, **.NET single-file** bundles, **AutoIt** scripts (EA05, EA06, `.a3x` — decrypted and **decompiled** to readable source, `FileInstall` files extracted), **AutoHotkey**, **PS2EXE**, **Delphi** forms, .NET resources; installers **Inno Setup** 5 → 7 (metadata, entry counts, compiled `[Code]` script with its calls and URLs) and **WiX Burn** (every payload under its real name). |
| **Archives & documents** | ZIP, 7z, RAR, TAR, CAB, ISO, WIM, DMG, VHD(X)/VMDK/QCOW2, PDF objects and scripts, Office macros and **document properties** (OLE property sets and OOXML `docProps`: author, dates, editing time, company, custom properties), MSI. **E-mails** (EML, mbox, Outlook MSG, TNEF `winmail.dat`): route, SPF/DKIM/DMARC results, attachments with their hashes, messages forwarded as attachments read with their own headers, phishing concerns (display name showing another address, links whose text and target differ, double extensions, right-to-left override, password-protected ZIPs, programs disguised as documents). |
| **Data & forensics** | **Windows forensics**: NTFS `$MFT` (full paths, deleted records, `$SI` and `$FN` times with timestamp-tampering hints, data streams), Recycle Bin (`$I`, `INFO2`), jump lists (DestList joined to its shortcuts), ShimCache (Windows XP → 11), Amcache, SRUM; **shortcuts (LNK) read in full** — every shell item, every extra block, the link tracker's machine name and MAC address, times to the 100 ns. Parquet, Avro, ORC, Arrow, HDF5, SQLite, LevelDB, ESE; EVTX, registry hives, Prefetch, USN, minidumps, browser and macOS artifacts, plists, protobuf without schema… **Audit logs**: Linux auditd (commands run, logins, failures, SELinux denials) and Kubernetes (exec into pods, secret access, privileged pods, RBAC changes — native, AKS and GKE). `diff` compares two whole folders (tree digests, modified, added, removed and moved files). |
| **Network & web** | **`website`** reads a site from its address, from the installed browser or from a saved capture (HAR, MHTML, WARC, Burp…): technologies with version and evidence, scripts, network calls and APIs found in the code, original sources from source maps, headers, forms, certificate, DNS — only what the site serves. pcap/pcapng (flows, DNS, HTTP, reassembled streams) with **TLS fingerprints**: **JA4**, **JA3** and **JA3S**, handshakes reassembled across segments, STARTTLS, and **QUIC** Initial packets decrypted (RFC 9001/9369) for JA4 “q”; HAR, mitmproxy, Fiddler, QUIC qlog, OpenAPI; JavaScript beautify/deobfuscate/debundle (webpack, Metro, Browserify) and routes (Expo Router, React Router, Vue, Angular, Next.js, Express). GPU code: SPIR-V, DXBC/DXIL, Metal, CUDA fatbins (PTX kernels, compressed entries decoded), AMD code objects (gfx target, kernels and registers), HIP bundles. |
| **Hunting & triage** | YARA-X, crypto constants, secrets, stack strings, XOR/ADD-hidden text, CPU guessing for raw code, protections (ASLR, NX, RELRO, CFG, CET…), capabilities mapped to **MITRE ATT&CK** techniques (only when the API really implies them: reading another process is not injection), `api_hashes` for Windows APIs resolved by hash (ROR13, Metasploit `block_api`, CRC32, DJB2, FNV… over 20,600 APIs). **`explain`** tells anyone, in plain words, what a file is, what it can do, who it talks to and how much attention it deserves. |
| **Trust & supply chain** | `verify_signature` checks code signatures for real: **Authenticode** (file hash recomputed, CMS signature, certificate chain, RFC 3161 timestamp, nested signatures), **Apple code signing** (every page against the CodeDirectory, then the CMS), Linux kernel modules, **APK v2/v3/v3.1** (chunked SHA-256 and verity digests) and **JAR/APK v1** (like jarsigner, section by section) — and **Windows catalog signatures** (the system's 5,000 `.cat` files) — and says whether the file was modified after signing, for one file or a whole folder. `sbom` inventories what is embedded (Rust crates incl. cargo-auditable, Go modules even when the build-info header is gone, .NET references, Maven/AndroidX/Kotlin, npm, PyPI, NuGet, native libraries recognized by their version strings, dynamic dependencies, build tools) — and **whole systems**: container images (docker save, OCI), `.deb`/`.rpm`/`.apk` packages, root file systems, with the installed packages of Debian, Ubuntu, Alpine, RHEL-family and OpenWrt. Exports **CycloneDX 1.5** or **SPDX 2.3**; `vulns=true` asks **OSV.dev** per distribution and source package, merges the advisories of one flaw, and puts first what the **CISA KEV** catalog says is exploited and what **FIRST EPSS** says is likely to be. Nothing is counted twice: a file installed by a package is that package. |
| **Detection engineering** | `yara_gen` writes YARA rules (distinctive strings + wildcarded code, compiled and checked by YARA-X, false positives removed against a goodware folder); `signature` builds the shortest unique byte pattern (IDA, x64dbg, C, YARA) and finds it in another version; `iocs` extracts URLs, domains, IPs, registry keys, mutexes, pipes, wallets (checksums verified), hashes and CVEs — exported to CSV, JSON, **STIX 2.1**, **MISP** and **Suricata** rules; `hashes` gives MD5/SHA/CRC, **ssdeep** and **TLSH**, imphash, authentihash, Rich hash, build IDs, and clusters similar files; **`sigma`** hunts offline through logs with **Sigma** rules — the whole SigmaHQ repository at once, optional **pySigma pipelines** (field mapping, added conditions) — on Windows EVTX and its XML/JSON exports (evtx_dump, Velociraptor, Winlogbeat, NXLog, Splunk), Sysmon for Linux, syslog, auditd, Kubernetes audit, AWS CloudTrail (and OCSF), Google Cloud, Azure, Okta, Microsoft 365, GitHub, Zeek, web servers (Apache, Nginx, IIS), proxies (Squid, W3C) and FortiGate; every rule that does not apply, every correlation or modifier it cannot evaluate, every log source or field the log lacks is counted and said. |
| **Decoding & recovery** | `transform` chains CyberChef-style operations (Base64/32/58/85, XOR, RC4, AES, DES/3DES, ChaCha20, Salsa20, TEA/XTEA, 20 decompressors, `auto` layer detection) and opens the result as a new target; `deobfuscate` unwraps PowerShell, VBScript/VBA macros and batch without running them; `find_keys` recovers AES key schedules, RSA/EC/Ed25519 private keys, certificates and wallet keys from memory dumps; `infer_struct` rebuilds C structures from pointer accesses and applies them to the pseudo-C. |
| **Dynamic analysis, prepared** | `hooks` writes ready-to-run **Frida** (native code and Java methods of an APK), **GDB** and **LLDB** scripts that print the arguments and return value of the functions you choose, with argument types taken from known prototypes; `coverage` imports the execution traces you record (drcov from DynamoRIO, Frida or Lighthouse) and shows what ran; `emulate` runs a single function in an isolated emulator, without launching the program. |
| **Interop** | Import PDB, DWARF, dSYM and linker `.map` files (MSVC, IDA, GNU ld, lld, ld64); export names and comments to **IDA, Ghidra, Binary Ninja, rizin/radare2, x64dbg** or CSV. Federate other MCP servers. |

The complete list, with every parameter: **[docs/REFERENCE.md](docs/REFERENCE.md)** · one line per tool: **[docs/TOOLS.md](docs/TOOLS.md)**.

## Command line

```sh
opsis app.exe                                   # open & summarize (any format)
opsis explain suspicious.exe                    # in plain words: what it is, what it can do, attention level
opsis decompile app.exe main                    # pseudo-C
opsis call_args app.exe GetProcAddress          # arguments at every call site
opsis read app.exe 0x140000000 --type IMAGE_DOS_HEADER
opsis rust_decompile app my_crate::run          # Rust
opsis android app.apk --view jni                # native methods + exact C prototypes
opsis unpack firmware.bin                       # what is inside
opsis extract_firmware firmware.bin --out out   # everything, recursively
opsis cpu_guess dump.bin                        # which CPU is this raw code for?
opsis stack_strings malware.exe                 # strings built on the stack
opsis export_names app.exe --format idapython   # names & comments for IDA
opsis yara_gen sample.exe --exclude goodware/   # YARA rule, checked against clean files
opsis iocs sample.exe --format stix --out iocs.json   # indicators as a STIX 2.1 bundle
opsis deobfuscate loader.ps1                    # PowerShell / VBScript / batch, layer by layer
opsis transform blob.bin "base64 | xor 0x5a | zlib"   # CyberChef-style decoding chain
opsis signature app.exe sub_401000 --in app-v2.exe   # unique byte pattern, found again in v2
opsis infer_struct app.exe sub_401000 --apply   # rebuild the struct, get param->field in C
opsis find_keys memory.dmp                      # AES schedules, private keys, certificates
opsis hashes sample.exe --with variant.exe      # ssdeep + TLSH similarity
opsis verify_signature setup.exe                # Authenticode: intact? who signed? when?
opsis verify_signature C:\Windows\System32\cmd.exe   # system file: found in a signed catalog?
opsis sbom app.apk --vulns                      # embedded components + known vulnerabilities
opsis sbom app --format cyclonedx --out app.cdx.json   # CycloneDX 1.5 (or --format spdx)
opsis api_hashes shellcode.bin                  # APIs resolved by ROR13 / CRC32 / DJB2 hashes
opsis syscalls busybox                          # direct system calls, named (Linux, macOS)
opsis hooks libapp.so --at Java_com_app_Native_check   # Frida script (or --format gdb / lldb)
opsis sbom image.tar --vulns                    # whole container image: exploited flaws first (KEV, EPSS)
opsis sbom --path rootfs/ --format cyclonedx --out system.cdx.json   # an extracted system
opsis pcap capture.pcapng --view tls --group    # JA4 / JA3 / JA3S, QUIC included, one line per client
opsis iocs sample.exe --format misp --out event.json   # indicators as a MISP event
opsis firmware stm32.bin                        # Cortex-M vector table, interrupts named with --svd
opsis hardware stm32.bin                        # the chip recognized, every register it touches, named
opsis hardware stm32.bin --view accesses --at "RCC->CR"   # who reads, writes and tests this register
opsis linux_kernel boot.img                     # version, configuration, symbols of the kernel inside
opsis model model.pt                            # AI model: layers, tensors, code that loading it would run
opsis signal capture.sr --decoder auto          # logic capture: protocol, lanes and rate found
opsis package installer.pkg                     # macOS installer: scripts, payload, signature verified
opsis decode audit.log                          # auditd or Kubernetes audit log, summarized
opsis sigma Security.evtx --file sigma/rules --level high   # every SigmaHQ rule over a Windows log, offline
opsis windows_artifact '$MFT' --filter Temp     # NTFS master file table: full paths, deleted files, timestomping hints
opsis windows_artifact SYSTEM --as shimcache    # ShimCache of a SYSTEM hive (Windows XP → 11)
opsis windows_artifact Amcache.hve --view applications   # installed programs, files, drivers, devices
opsis windows_artifact report.lnk               # a shortcut in full: target, shell items, tracker MAC address
opsis ole contract.docx                         # document properties, macros, external links
opsis decode game.z64                           # N64 ROM: CIC, CRC recomputed (also Mega Drive, DS)
opsis unpack model.glb                          # glTF binary: JSON, buffers, embedded images
opsis diff --path v1/ --other_path v2/          # two folders: what changed, moved, was added or removed
opsis js bundle.js --view routes                # Expo Router / React Router / Next.js routes
opsis website --url https://example.com         # technologies, scripts, APIs, headers (network permission)
opsis dart app.apk --view packages              # Flutter application: packages, classes, strings
opsis help <tool>                               # help for any tool
```

Add `--json` for machine-readable output. Tool output, messages and the web interface are in English; this README also exists in 24 other languages (see the bar at the top).

## Security and privacy

- **Untrusted input by design.** Files are parsed by memory-safe readers with bounds checks; fuzzed with more than 150,000 hostile inputs without an internal error or hang.
- **Nothing runs, nothing leaves.** Execution, network, device access and file writes are separate permissions, off by default (`opsis policy allow exec|network|device|write`).
- **AI-safe output.** Content extracted from targets is marked as untrusted data in MCP results, so agents do not follow instructions hidden in binaries.
- **Verifiable releases.** Every release is immutable and its package carries SLSA build provenance signed by GitHub Actions through Sigstore (`.intoto.jsonl`, `.sigstore.json`) — check it with `gh attestation verify opsis-<version>.tgz --repo isneoz1/opsis` — and its SHA-256 beside it. CodeQL and the OpenSSF Scorecard run on every change; actions are pinned by commit, dependencies watched by Dependabot, and the parsers are fuzzed (property-based tests with fast-check, plus the campaigns in `scripts/dev/`).
- Report a vulnerability: **[SECURITY.md](SECURITY.md)** (private reporting through GitHub). Citing Opsis: **[CITATION.cff](CITATION.cff)**.

## Quality

| Check | Result |
|---|---|
| Automated tests | 374 tests (`npm test`) on Linux, macOS and Windows in CI — none skipped: CI fetches the real files they need (Rust standard library, Newtonsoft.Json) from their official archives |
| End-to-end scenario | 451 tool calls on real files: 441 results, 10 expected refusals checked word for word, 0 failure |
| C# decompiler | 0 lost calls/fields/strings on 41,653 methods |
| Hermes / BEAM / WebAssembly | 0 losses on 72,116 / 13,983 / 2,432 functions |
| Python | 4 imperfect functions out of 51,147 |
| Rust decompiler | verification levels reported per function (calls, literals, positions, flow) |
| CPU guessing | 49 / 49 real binaries, 0 false positive on random data |
| Emulator | the real C mathematics library (glibc) of 20 platforms run function by function: no wrong answer on 19 — on the 68000, 38 functions of 67 are still wrong —; the real compiler runtime (libgcc) of 22 processors: identical results on 20 (68000 and Xtensa left); OpenSSL's RISC-V cryptography: 221 answers right |
| Processor descriptions | instruction forms compared with the definitions of the architectures: PA-RISC 1,232 forms in 235,041 runs, SPARC 672 forms in 26,880 runs per variant, LoongArch 589 instructions and the 13,086 known answers of GCC's vector tests — 0 wrong after correction |
| Linux kernels | symbols rebuilt from the image alone against the official System.map of ten kernels on seven architectures: 792,480 symbols, no wrong address |
| Fuzzy hashes | TLSH: 80 / 80 hashes and 3,160 / 3,160 distances identical to Trend Micro's reference test set; ssdeep: published vectors, two independent formulations agreeing on 1,200 inputs |
| Crypto & decoding | FIPS-197 (AES-128/192/256), RFC 8439 (ChaCha20), eSTREAM (Salsa20), RC4, TEA, XTEA, DES vectors |
| Code signatures | Authenticode valid on Newtonsoft.Json, node.exe and msedge.exe, one flipped byte detected; Windows catalogs: cmd.exe, notepad.exe, kernel32.dll, ntoskrnl.exe, tcpip.sys and powershell.exe found and verified among the 5,055 system catalogs, an altered copy flagged; Apple ad hoc signatures: 2,305 / 2,305 pages checked; three F-Droid APKs: schemes v1, v2 and v3 intact, verity digests included (735, 1,248 and 1,610 files); reference signatures made with OpenSSL for kernel modules and JAR files (intact, altered, manifest completed or forged) |
| Whole systems | Alpine 3.20.3, Debian 12.1 and Rocky Linux 9.3 images (docker save and OCI): 15, 89 and 119 components; on 2026-11-30, 30, 209 and 249 distinct CVEs from the distributions' own advisories, CVE-2023-4911 (glibc) flagged as exploited by the CISA KEV catalog; no component counted twice |
| Windows forensics | 539 / 539 real shortcuts (a Recent folder and the shortcuts inside its jump lists) read without an error or a damage note — 2 shell items of an undocumented class kept raw; 113 / 113 real jump lists (24 automatic, 89 custom); the 5 real records of a Recycle Bin; $MFT, AppCompatCache (every layout from Windows XP to 10), Amcache, SRUM, property stores and OLE property sets on fixtures built from the published formats |
| Sigma rules | the 3,724 rules of SigmaHQ loaded; 341 regression checks with 0 deviation; 169 / 169 EVTX and JSON exports of the same events giving identical matches; 14 rewritten Windows log formats identical |
| TLS fingerprints | JA4: the specification's full example and its eight ALPN cases reproduced; JA3: the README example (`ada70206…`); Chrome's published JA4 found in real captures over TCP and QUIC; QUIC: RFC 9001 Appendix A keys and client Initial decrypted byte for byte, an altered packet refused |
| System calls | esbuild for 8 Linux processors: 32 to 45 direct calls each, 79% to 93% named (the rest have their number computed at run time, and say so); its macOS build: none, correctly (Go goes through libSystem there) |
| New formats on real files | Khronos Duck.glb (two chunks, its 16,302-byte PNG extracted), a 7-layer BC3 KTX and BasisLZ KTX2 files, FFmpeg's Bink 1, Bink 2 and Xbox 360 XMA2 samples (block count equal to the seek table), National Instruments VIs (LabVIEW 20.0, sections named), a homebrew N64 ROM whose recomputed CRC pair matches the header, devkitPro DS homebrew (logo and header CRCs), a deno-compiled release (its source recovered), Debian's OVMF (PK, KEK, db, dbx named), a signed macOS package (RSA signature valid up to Apple Root CA), MicroPython ESP32, ESP32-C3 and ESP8266 images (checksums and SHA-256 match), Elastic's auditd and Kubernetes test logs |
| Packed applications | Tailwind CSS standalone builds over eight Bun versions (1.1.26 → 1.4.3) and opencode 1.4.4 for Windows, Linux and macOS (1,357 modules, every size exact); Tailwind 3, pnpm 8 and 9 (V8 bytecode, original source length), JSPaint and gitlab-ci-local (pkg); Bicep (.NET single-file, 337 files); WhyNotWin11 and MSEdgeRedirect (AutoIt: 3,361 and 3,619 lines decompiled — every declared line); Git for Windows 2.20.1 and Inno Setup 6.7.4 and 7.1.1 installers; the Visual C++ redistributable (Burn, 47 files); Steam Commander (PS2EXE) |
| SBOM & API hashes | CycloneDX 1.5 and SPDX 2.3 exports structurally valid (required fields, identifiers, references) on Rust, Go, Android and .NET targets; published ROR13 and Metasploit hash values reproduced; no confident API-hash match on cmd.exe |
| Robustness | ≈ 150,000 fuzzed inputs, 0 internal error; 2.2 tools: 543 more calls; 2.3 tools: 4,660 calls on corrupted copies of real PE, ELF, Mach-O, APK and Go/Rust binaries and of the reference signatures — 0 internal error, 0 call over 4 s, once the Mach-O cases they revealed were fixed; 2.4 tools: 11,180 calls on corrupted copies of container images, packages, captures, binaries, catalogs, glTF/KTX/DDS/Bink/XMA/Opus files, VIs, ROMs, a Deno executable, audit logs, macOS packages, UEFI stores and ESP32 images — 0 internal error, 0 call over 4 s once the DDS case it revealed was fixed; 3.0 readers: 1,095 calls on corrupted copies of the packed applications and installers (Bun, pkg, nexe, Node.js SEA, .NET single-file, AutoIt, AutoHotkey, Inno Setup, Burn, Delphi, .NET resources, OneNote, PS2EXE) — 0 internal error, 0 call over 4 s once the case it revealed was fixed (a damaged PE relocation directory read entry by entry); 3.0 walkers and forensics readers: 11,520 runs of hostile data on the 320 signatures of the 267 recognized types (identification, decoding and opening; seed 42, 12 rounds) — 0 internal error, 0 run over 1.5 s |

How each number is measured: [CONTRIBUTING.md](CONTRIBUTING.md#quality-checks).

## Honest limits

A decompiler cannot give back the original source: names, comments and types erased by the compiler stay lost unless debug information exists. Opsis does not open StuffIt 5, ACE, cromfs, Pack200, mruby, YARV, GDScript or the PHP opcache yet; s390x code is identified but not disassembled; MIPS16e and micro-MIPS code mixed with standard MIPS code is not followed, and the variant of a MIPS maker (Octeon, PlayStation 2…) is chosen by hand; a few instruction sets are named but not computed by the emulator (MIPS DSP and MSA, Andes matrix); GUI observation is Windows-only. Signature checks are offline: certificate revocation is not queried. Old RPM databases in Berkeley DB format (RHEL/CentOS 7 and 8) are reported but not read, and distribution advisories are queried for Debian, Ubuntu, Alpine, Rocky Linux and AlmaLinux (other systems are inventoried without them). KEV and EPSS need the `network` permission, like OSV. `hooks` writes scripts but never runs them; QUIC fingerprints come from the Initial packets, the only ones a third party can read by design. The program tree of LabVIEW-built executables (`LVzp`, XOR-coded) is listed but not decoded; `deno compile` executables older than Deno 2.0 (eszip trailer) are recognized but their files are not listed; Inno Setup installers are described (metadata, `[Code]` script, counts) but their installed files are not extracted (innoextract does), and Nuitka onefile executables are not read yet; Bun 1.0–1.1.21, nexe 4 and AutoIt EA05/JB01 were checked on fixtures built from the sources only; N64 boot codes outside the five classic CIC variants leave the CRC unchecked (said, never guessed). Sigma correlation rules, aggregations and the `expand` modifier are named and counted, not evaluated. The Windows artifacts that need administrator rights to collect (`$MFT`, SRUM, Amcache, the SYSTEM hive) were checked on built fixtures; AppUserModel property keys are shown raw and class 0x01 shell items are not decoded. File-system walks stop at a stated depth (24 to 128 levels depending on the format) and entry count. `hardware` counts, without naming them, the registers reached only through an address computed at run time. Binaries protected by commercial virtualization stay hard to read.

## Documentation

| Document | Content |
|---|---|
| [docs/REFERENCE.md](docs/REFERENCE.md) | every tool and parameter |
| [docs/MCP.md](docs/MCP.md) | AI clients, profiles, HTTP transport, evidence |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | how it works inside |
| [docs/PARITY.md](docs/PARITY.md) | mapping with the 274 tools of the original REA (6.10.1 and 7.0.0) |
| [CONTRIBUTING.md](CONTRIBUTING.md) | development, tests, adding a tool |
| [CHANGELOG.md](CHANGELOG.md) | versions |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | embedded engines and licenses |

## Credits

Opsis is created and maintained by **NeoZ** ([github.com/isneoz1](https://github.com/isneoz1)). Its name is the Greek ὄψις, “sight”: seeing inside what was built to stay opaque. It was called **Revelix** until 3.0 (and *REA V2* before that): the `revelix` and `rea2` commands, the `REVELIX_*` and `REA2_*` variables, the existing data folder and database, and the MCP client entries keep working or are taken over. It is an independent MIT-licensed rewrite inspired by [REA — Reverse Engineer Anything](https://github.com/morluto/rea). It embeds the [Ghidra](https://github.com/NationalSecurityAgency/ghidra) decompiler and SLEIGH specifications (Apache-2.0), [Vineflower](https://github.com/Vineflower/vineflower), [YARA-X](https://github.com/VirusTotal/yara-x), [Z3](https://github.com/Z3Prover/z3), [iced](https://github.com/icedland/iced) and a port of [TLSH](https://github.com/trendmicro/tlsh) (Apache-2.0); ssdeep-compatible hashing is an independent implementation. Full list: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

**License:** [MIT](LICENSE). Use it only on software you are allowed to analyze.
