# Tool catalog

List produced by `opsis tools`. Detailed help: `opsis help <tool>`; parameters of each tool: [REFERENCE.md](REFERENCE.md).

## Session and targets (session)
- **open** — Opens a file (any format) or a web address (https://…, network permission): identity, hashes, architecture and recommended steps. Raw binary: give lang (e.g. ARM:LE:32:Cortex) and base.
- **targets** — Lists the open targets and those already seen.
- **close** — Closes a target and frees its memory (annotations and evidence kept).
- **status** — Opsis status: targets, knowledge base, engines, policy.
- **languages** — Supported processors (SLEIGH languages), to open a raw binary.
- **settings** — Persistent settings: parallel processes, result length, analysis time, memory, MCP profile, symbol servers. Permissions (execution, network, device, writing) only change through “opsis policy”.
- **tools** — Lists every tool by group, or the tools that answer to a few words: “opsis tools minidump”.

## Native code (native)
- **inspect** — Structures of a PE/ELF/Mach-O/COFF by view: sections, imports, exports, resources, signatures, protections, Objective-C…
- **functions** — Discovered functions, with filter, sort and metrics.
- **function** — Everything about a function: pseudo-C, callers, callees, strings, metrics.
- **decompile** — Pseudo-C (embedded Ghidra engine, 235 processors) of one or more native functions, with each line's address if needed.
- **decompile_all** — Decompiles every function in parallel and writes C files into a new folder.
- **disassemble** — Assembly of a function or an address (235 processors), with names, strings and your comments next to the instructions.
- **pcode** — SLEIGH intermediate representation (p-code) of a range, for any processor.
- **instruction** — One instruction in detail: bytes, operands read and written, flags, required instruction set, stack effect, p-code.
- **go** — Go binary: version, modules and versions, build options, functions by package with file:line, types (structures, interfaces, methods), implementations.
- **signature** — Shortest byte signature that designates a function or an address uniquely, with address-dependent bytes replaced by wildcards: IDA, x64dbg / Cheat Engine, C (bytes + mask) and YARA notations. in= looks for it in another version; find= looks for an existing signature.

## Flow and graphs (flow)
- **xrefs** — Who uses an address, a function, an import or a string (or what a function uses).
- **callgraph** — Callers/callees over several levels, or paths between two functions.
- **cfg** — Basic blocks and edges of a function (text, DOT or Mermaid).
- **call_args** — Values passed to each call of a function or an import (strings, constants, names), read in the callers' pseudo-C: what GetProcAddress, dlsym, LoadLibrary, open, RegOpenKeyEx, CreateFile… receive.
- **calls** — All the calls of a function: direct target, import, computed through a register; for indirect calls, candidates drawn from virtual tables and pointer tables.
- **trace** — Starts from a word (displayed text, name, import, constant) and walks back: matching strings and symbols, functions that use them, callers up to the entry points and exports.
- **slice** — Follows a variable or a parameter in a function's pseudo-C: where its value comes from (backward) or what it influences (forward). Textual approximation, without alias analysis.

## Data and search (data)
- **read** — Reads memory or the file: hexadecimal, integers, strings, pointers; or applies a C type at the address (type=“IMAGE_DOS_HEADER”, “struct foo[4]”…) and shows each field.
- **search_bytes** — Looks for a hexadecimal pattern (?? = any) or an ASCII/UTF-16 text in the file, and in every file inside a package or an archive.
- **strings** — Strings of the target (any format; the files inside a package or an archive included), classified (url, path, key, format…), with the function that uses them.
- **search_code** — Regex over function names, imports, strings, over the instructions of every function (instructions: mnemonic, operands and resolved target, e.g. “rdtsc|cpuid”, “call.*VirtualAlloc”) or over the pseudo-C (decompiled).
- **demangle** — Demangles C++ (Itanium/MSVC), Rust, D and Swift names.
- **address** — Everything about one or more addresses: VA, RVA, position in the file, segment, function, name, string, pointer, references, annotations; the target's bookmarks without an argument.
- **deps** — Library tree of a PE, ELF or Mach-O, resolved as the loader would (folder, RUNPATH/$ORIGIN, @rpath, system); flags the missing ones.
- **stack_strings** — Strings written byte by byte into the stack frame (mov [rsp+n], imm; register loaded then copied; push imm32), invisible to strings: x86 and x64. Per function, with the address of the first write.
- **xor_search** — Text masked by a one-byte XOR or addition (addresses, URLs, APIs, paths, PE header “This program…”): key, position and decoded text. A single pass whatever the number of keys.
- **transform** — Decodes, decrypts and decompresses in a chain, CyberChef style: Base64 (any alphabet), Base32, Base58, Ascii85, hexadecimal, URL, escapes, character codes, XOR, ROT, RC4, AES (ECB, CBC, CTR, CFB, OFB, GCM), DES, 3DES, ChaCha20, Salsa20, TEA, XTEA, hashes, zlib, gzip, LZMA, XZ, bzip2, LZ4, Zstandard, Brotli, Snappy, LZNT1, Xpress, LZO, LZFSE, LZVN, LZW. “auto” removes the recognized layers by itself. On a text (data=), the target or a range (at=, size=); open=true analyzes the result as a new target.

## Types and annotations (types)
- **annotate** — Renames, comments, types or prototypes: persistent, applied again when decompiling. undo cancels.
- **types** — Defines C types (struct, enum, typedef), shows them, or looks up an API/constant (20,000 Win32 + libc functions).
- **symbols** — Attached debug information (PDB, DWARF, dSYM, Go, mini-symbols); load loads a separate file (PDB, .debug, DWARF, or MSVC, IDA, GNU ld, lld, ld64 map file), fetch downloads the PDB (network permission). Names, types and prototypes then feed the decompiler.
- **pdb** — Content of a Windows PDB (.pdb target, or PDB attached to a PE): functions with prototypes and variables, types, modules, source lines; .NET portable PDB: documents, methods, variables, lines, embedded sources.
- **dwarf** — DWARF 2 to 5 information: units, functions with prototypes, types, global variables, source lines, address → file:line.
- **classes** — Classes recovered from native code: C++ (MSVC and Itanium RTTI: inheritance, virtual tables), Objective-C, Swift (fields, protocols). apply=true names the virtual methods.
- **export_names** — Names, comments and prototypes (analysis and annotations) as a ready-to-load script: IDA (IDC, IDAPython), Ghidra, Binary Ninja, rizin/radare2, x64dbg database, CSV. Addresses relative to the image base when the tool allows it. Without path, the script is shown.
- **infer_struct** — Reconstructs the C structure pointed to by a function parameter from its accesses in the pseudo-C (offsets, sizes, types, reads/writes, arrays, virtual table), following the called functions that receive this pointer or a sub-structure. apply=true defines the type and applies it to the parameter: the pseudo-C then shows param->field. All processors.

## Binary protections (security)
- **hardening** — Protections compiled into a binary: ASLR/PIE, DEP/NX, RELRO, CFG, CET, canary, signature.
- **exposure** — What a shipped file, package (APK, IPA, JAR, MSIX, ZIP…) or folder reveals and should better be removed before release: symbols and source maps, paths and user names, keys, .env/.git files, internal addresses, missing protections.
- **verify_signature** — Verifies a code signature: Authenticode of Windows executables (file hash recomputed, signature checked, certificate chain, timestamp, nested signatures), Apple code signature (each code page against the CodeDirectory, then the CMS), Linux kernel modules, APK (schemes v2, v3 and v3.1: SHA-256 digests and verity), JAR archives and APK v1 (like jarsigner), and Windows system files signed by catalog (hash looked up in the roughly 5,000 catalogs of the system, catalog verified; a Microsoft file missing from the catalogs is flagged). Says whether the file was modified after signing. path= checks a whole folder; a .cat file checks itself.
- **sbom** — Inventory of components, with their versions: Rust crates (cargo-auditable included), Go modules, referenced .NET assemblies, Maven/AndroidX/Kotlin libraries (nested “fat” JARs included), npm, PyPI and NuGet packages, native libraries recognized by their version string (OpenSSL, zlib, SQLite, curl, FFmpeg, Qt, Electron, Unity…), dynamic dependencies, build tools. Whole systems: installed packages (Debian/Ubuntu, Alpine, RPM, OpenWrt) and system identity, of a container image (docker save, OCI, stacked layers), of a .deb, a tar or a folder (path=). CycloneDX 1.5 and SPDX 2.3 exports. vulns=true queries OSV.dev (by source package and distribution version for systems) and prioritizes: actively exploited flaws (CISA KEV catalog) and exploitation probability (FIRST EPSS); only names, versions and CVE identifiers leave the machine, with network permission.
- **secrets** — Looks for secrets left in a file (private keys, tokens, passwords) so they can be removed; values masked. Accepts a folder.

## Triage and identification (triage)
- **identify** — Identifies a file or a whole folder: format, hashes, entropy.
- **cpu_guess** — Raw code (firmware, memory dump, headerless code): processor and endianness from two independent clues, the returns, prologues and calls typical of 25 architectures, and the code itself followed from its start under 26 processors (only the right one holds together: AVR, 8051, MSP430, PIC, Z80, HC08, HCS12… are told apart this way). Then the load address (vector table, dynamic table left by the linker, addresses of the texts) and the exact command that opens the file. Intel HEX, S-Record, UF2, DfuSe and TI-TXT are decoded first; a U-Boot header is read.
- **hashes** — All the hashes of a file: MD5, SHA-1, SHA-256, SHA-512, CRC32, ssdeep and TLSH (fuzzy hashes), imphash, authentihash and Rich header (PE), build identifiers (PDB, build-id, UUID, Go). with= compares with another target or with an ssdeep/TLSH hash; path= groups the similar files of a folder.
- **yara_gen** — Writes a YARA rule for the target: the most characteristic strings (no API names nor strings of common libraries), wildcard code patterns of the functions that use them, file header and size. The rule is compiled by YARA-X and checked against the target; exclude=folder of clean files sets aside what also appears there and checks it for false positives.
- **deobfuscate** — Deobfuscates, without running anything, a PowerShell, VBScript/VBA (macros of an Office document included), batch or simple JavaScript script: concatenations, [char], -f, -join, -replace, reversals, Base64, compressed streams, -EncodedCommand, propagated constants, $env:ComSpec[4,15,25], Chr(), StrReverse(), carets and %VAR:~n,m%. Decoded payloads become layers, deobfuscated in turn; behaviors and indicators collected.
- **iocs** — Indicators drawn from the target or a folder: URLs, domains, IPv4/IPv6, emails, registry keys, paths, mutexes, named pipes, HTTP user agents, wallets of 19 cryptocurrencies recognized by their checksum (Bitcoin, Ethereum, Monero, Litecoin, Tron, XRP, Nano…), hashes, CVEs, including in strings masked by XOR, built on the stack or encoded in Base64. Benign infrastructure and private addresses set aside. CSV, JSON, STIX 2.1, MISP and Suricata rule exports.
- **find_keys** — Keys present in a file or a memory dump: expanded AES-128/192/256 key schedules (FIPS order or reversed words), RSA, EC and Ed25519 private keys (PKCS#1, PKCS#8, SEC1, PEM), X.509 certificates, OpenSSH and PuTTY keys, Bitcoin WIF keys; each one validated. Values masked unless reveal=true; out=folder extracts them (PEM, DER, hexadecimal).
- **api_hashes** — Recognizes Windows APIs resolved by hash, a technique of injection code and of many malware families: ROR13 (classic and Metasploit), CRC32, DJB2, FNV-1/1a, SDBM, ROL5/XOR, ROR7… computed for 20,600 known APIs and searched in instructions and data. High confidence when several APIs share the same algorithm. apply=true comments each instruction involved.
- **syscalls** — Direct system calls of the code (without going through a library): Linux x86, x86-64, ARM, arm64, MIPS, PowerPC, RISC-V, LoongArch and macOS, named from the official kernel tables (Linux 6.12, XNU); Windows: direct calls flagged with their service number (a technique to evade monitoring). Grouped by call, with what deserves attention (ptrace, module loading, fileless execution, network…). Useful for static binaries, Go, shellcode and IoT malware.
- **yara** — Scan with YARA rules (embedded YARA-X engine): rules as text, file or folder; on the target or on every file of a folder.
- **sigma** — Offline hunting with Sigma rules (YAML: text, file or folder, for example the SigmaHQ repository) and optional pySigma pipelines (field renaming…), over a log: Windows (EVTX; Splunk or wevtutil XML; evtx_dump, Velociraptor, Winlogbeat, NXLog JSON), Sysmon for Linux, auditd, Kubernetes audit, cloud JSON (AWS CloudTrail, Google Cloud, Azure, Okta, Microsoft 365, GitHub, Bitbucket), Zeek, web server (Apache, Nginx, IIS), proxy (Squid, W3C), key=value (FortiGate) or text; gzip accepted. Matches by rule and level, ATT&CK techniques, example events; rules that do not apply, unsupported ones (aggregations, correlations), sources and fields absent from the log, unread lines: everything is counted and said.
- **crypto** — Encryption, hash, checksum, encoding and compression constants, with the functions that use them.
- **triage** — First look at a binary: compiler, packer, capabilities (network, files, processes, registry…) with the functions involved and the MITRE ATT&CK techniques they point to.

## Emulation (dynamic)
- **coverage** — Imports a trace (drcov from DynamoRIO/Frida/Lighthouse, or a list of addresses) and shows the functions and blocks executed; difference between two traces.
- **hooks** — Writes a ready-to-run script to observe functions during execution, arguments and return value on each call: Frida for a native binary (ELF, PE, Mach-O, .so library of an APK) or Java methods of an APK/DEX, GDB (Python) and LLDB for native code. Offsets computed from the module base, argument types taken from known prototypes (strings read, integers, pointers). Without at=, follows the exported functions.
- **emulate** — Runs a function in an isolated emulator (any processor, without launching the binary): decrypt strings, check a computation. Arguments: 42, 0x10, str:text, wstr:text, hex:0102, buf:64, or a name/address. Common imports simulated (malloc, memcpy, strlen, printf…).
- **solve** — Embedded Z3 solver: proves that two C expressions are equivalent (MBA, opaque predicates) or solves an SMT-LIB2 script.

## Modification (patch)
- **assemble** — Translates assembly into bytes (x86, x86-64, ARM64) and checks the result by disassembling it.
- **patch** — Writes a patched COPY of the file (the original stays intact): bytes, assembly, nop, jump inversion, constant return, text. Fixes the PE checksum and reports broken signatures.

## Comparison (diff)
- **image_diff** — Compares two PNG screenshots pixel by pixel: changed proportion, areas, and difference image (out).
- **har_diff** — Compares two HAR captures: added and removed requests, statuses, sizes and changed response headers.
- **diff** — Compares two targets of the same kind: matched native functions (identical, modified, added, removed), imports, exports, strings; .NET, Java, APK, WebAssembly, JavaScript, archives, text; two folders (path, other_path): hash of each tree, files modified, added, removed, moved (same content), permissions and links changed.
- **diff_function** — Differences in a function's pseudo-C between two versions (the matching function is found automatically).
- **similar** — Looks for a function across every target already analyzed (identical code or same shape), or for internal duplicates.
- **port_names** — Carries the function names of a target (with symbols or already annotated) over to the current target, by matching; also serves to recognize a library.

## Formats and containers (format)
- **app** — What an application is made with: folder (Windows, macOS, Linux), APK, IPA, MSIX, JAR, AppImage, ASAR or lone executable. About 120 engines, frameworks and runtimes with their version and the files that prove it (Electron, Flutter, React Native, Unity, Unreal, Godot, Qt, .NET…), 150 libraries recognized by their classes (measurement, advertising, payment, network…), executables, updates, macOS/MSIX package; Electron: fuses, IPC channels, window preferences, exposed APIs.
- **package** — Metadata of a package (npm, NuGet, wheel/sdist, crate, gem, Alpine apk, JAR/Maven, browser extension, conda) or of a lone manifest (pom.xml, Gradle .module, package.json, Cargo, go.mod, pyproject, lock files, CycloneDX, SPDX…): identity, dependencies, install scripts, native code, permissions. In detail, without installing or running anything: .deb package (relations analyzed, maintainer scripts and their notable commands, conffiles, each file checked against md5sums, setuid); VS Code .vsix extension (identities and mismatches, resolved entry points, immediate activation flagged, contributions, native code and scripts hashed, signature files); OCI image as an archive or a folder (path=) and docker save (index, manifests, configuration: user, variables, commands, ports, history; each blob checked against its hash; root, apparent secrets and “curl | sh” flagged); macOS installer package .pkg (Distribution and its JavaScript checks, each component: identifier, location, pre- and post-install scripts hashed and their actions worth examining, content, bill of materials; xar table hash and RSA signature verified, certificate chain).
- **unpack** — ZIP, 7z, RAR, TAR, LHA, ARJ, XAR, RPM, DEB, CAB, ISO, WIM, DMG (HFS+, APFS), virtual disks (QCOW2, VMDK, VDI, VHD, EnCase), SquashFS, EROFS, ext, XFS, F2FS, FAT, exFAT, NTFS, Android OTA, NSIS, CHM, Unity, ASAR, OLE/MSI, e-mails (EML, mbox, Outlook MSG, winmail.dat: bodies and attachments under their names), PDF, UEFI, Android images, firmware, ar (thin archives and .lib included), Unity packages (original names), Mega Drive/N64/DS ROMs, GLB/KTX/DDS/Bink/XMA, LabVIEW, deno compile, bundled applications (Bun --compile, pkg, nexe, Node.js SEA, .NET single-file, AutoIt and .a3x, AutoHotkey, PS2EXE), WiX Burn installers (content under the real names) and Inno Setup (texts, [Code] script), Delphi forms, .NET resources, files embedded in OneNote… (passwords and volumes included): list, read, open an entry as a target, extract.
- **decode** — Any data format: plist (NSKeyedArchiver), schemaless protobuf, MessagePack, CBOR, BSON, bencode, ASN.1/PEM/X.509, XML, device tree, JSON; Parquet, Avro, ORC, Arrow, HDF5, NumPy, LevelDB, ESE database (name=table); images, sounds, videos, fonts (EXIF, GPS, codecs); DICOM, e-mails (EML, mbox, Outlook MSG, TNEF winmail.dat: sender, route, authentication, attachments, attached messages, links, concerns), RTF, Kindle; keys and encrypted volumes (headers); Java heap, Prefetch, EVT/ASL/BSM/systemd logs, auditd audit logs (commands, logins, failures, SELinux) and Kubernetes audit logs (exec, secrets, privileged pods, RBAC; native, AKS, GKE), Bluetooth HCI, vbmeta; cartridges (Mega Drive and SMD copies, Nintendo 64 with CIC and recomputed CRC, Nintendo DS) and game packages; DDS, KTX, KTX2, GLB textures and models, Bink 1 and 2 videos, XMA/XMA2 and Opus audio, Vulkan pipeline caches (header facts, extractable regions, size cross-checks); LabVIEW containers (VI, .llb, built executables); deno compile executables; applications bundled in an executable (Bun 1.0 to 1.4, pkg, nexe, Node.js SEA, .NET single-file, decompiled AutoIt, AutoHotkey, PS2EXE, WiX Burn, Inno Setup and its [Code] script, Delphi, .NET resources); OneNote sections; EMF and WMF metafiles; OCaml bytecode (sections, primitives, disassembly, limit=instructions).
- **sqlite** — Read-only SQLite database: schema, tables, row counts, SELECT query.
- **pdf** — Structure of a PDF: objects, scripts, actions, attached files, links, text, decoded streams.
- **ole** — Office documents (97-2003 and OOXML), MSI: streams, document properties (OLE property sets or OOXML docProps: author, dates, editing time, company, custom properties; those of embedded objects apart), VBA macros with points of attention, embedded objects.
- **windows_artifact** — LNK shortcut (target times, ID list with long names, times and NTFS references, Unicode local or network path, every extra block: tracker with machine and MAC address, property store…), registry hive, EVTX log, minidump, USN journal; forensic artifacts: NTFS $MFT (full paths, deleted records, $SI and $FN times, timestamp tampering hints, data streams), Recycle Bin ($I, INFO2), jump lists (DestList joined to its shortcuts, property store), ShimCache (SYSTEM hive), Amcache, SRUM; ELF memory dump (core): signal, registers, modules, stack; Apple crash reports (.ips, .crash). Windows times keep their 100-ns fraction.
- **gpu** — SPIR-V (disassembly, reconstructed GLSL, entry points, resources), DXBC/DXIL (SM4/SM5 assembly, LLVM code), Metal libraries, CUDA (fatbin, cubin, PTX), AMD HSA; also looks for this content inside a binary.
- **model** — AI models of every common framework, read without running them: PyTorch (.pt, TorchScript, exported program), pickle (scikit-learn, joblib), Keras, TensorFlow, TF Lite, TF.js, ONNX, ONNX Runtime, GGUF, GGML, safetensors, Core ML, XGBoost, LightGBM, CatBoost, PaddlePaddle, Caffe, Caffe2, MXNet, CNTK, ML.NET, Deeplearning4j, ncnn, MNN, RKNN, ExecuTorch, OpenVINO, PMML, Torch7, Darknet, Flax, SentencePiece: architecture, layers, tensors, embedded code, and what loading the file would run. Finds the models stored in an application or an archive.

## Managed languages (managed)
- **dotnet** — .NET assembly: types, methods, decompiled C#, IL, cross-references, resources, P/Invoke, references, search, complete export as C#. xaml: the WPF windows and dictionaries compiled into it, back to XAML, each button with the method it calls. features: enumerations and the code that uses each value, GUIDs, command-line options, settings, registry and environment keys.
- **java** — Class, JAR, WAR, DEX or APK: Java source (embedded Vineflower + fallback decompiler), bytecode, search, references, signature, project export.
- **python** — Python bytecode (.pyc 2.7 to 3.14): reconstructed source, disassembly, constants, names; PyInstaller archives.
- **wasm** — WebAssembly module (MVP, SIMD, threads, GC, exceptions): sections, imports, exports, structured pseudo-code, WAT, data, call graph, comparison.
- **evm** — Ethereum contract (binary, hexadecimal or JSON bytecode): functions, arguments, mutability, storage, proxy, disassembly, pseudo-code.
- **lua** — Lua 5.1 to 5.4 and LuaJIT bytecode: pseudo-source, disassembly, constants.
- **hermes** — Hermes bytecode (bundle or APK): functions, pseudo-JavaScript, disassembly, strings, references, export.
- **beam** — BEAM module: exports, imports, code, pseudo-Erlang, kept abstract code, literals.
- **il2cpp** — global-metadata.dat: classes, methods, fields, strings; with the native binary, attaches the names to the functions (renaming possible).
- **v8cache** — JavaScript compiled by V8 (bytenode .jsc, Node.js, Electron and Chrome code cache): exact V8 version found from its hash, Node.js releases or Chrome version that produced it, length of the source, options, names and strings of the script.
- **dart** — Flutter applications and Dart programs, from the whole package (APK, AAB, IPA…), libapp.so, App.framework/App, or a kernel file (.dill, kernel_blob.bin). Compiled code: exact version of the Dart runtime, build options, packages and libraries it is made of, names of classes and members, every string with its offset (read from the snapshot itself). Debug builds: the original source code (view=source, out= writes the files). The machine code is read with the native tools (functions, decompile).
- **swf** — Flash SWF or ABC bytecode: tags, symbols, decompiled ActionScript 3 classes, disassembly, ActionScript 1/2 actions, strings; unpack extracts its images, sounds and data.
- **llvm** — LLVM bitcode (.bc, .llvmbc section of an object or of a Rust rlib, DXIL, Metal AIR): modules, functions with file:line, readable intermediate code, globals, types, metadata.

## Rust (rust)
- **rust_info** — Rust binary: rustc version, crates and versions, cited source files, file:line:column positions, attached functions.
- **rust_decompile** — Translates native functions into Rust: panic!/assert! with file:line, &str literals, match, labeled loops without goto, atomics, inferred structures. Applies to any native binary.
- **rust_functions** — Functions grouped by origin (project, dependency, std), with path and source.
- **rust_project** — Decompiles all the project's code into Rust in a new folder: recovered source tree, Cargo.toml with dependencies and versions, report.

## Mobile (mobile)
- **android** — APK, DEX, AXML, ARSC: manifest, permissions, components, verified signatures (v1–v3.1), resources, classes, Java, smali, references, JNI, frameworks.
- **ios** — iOS or macOS application (IPA, zipped .app): identity, entitlements, provisioning profile, privacy, URL schemes, network security, libraries, extensions, opening a binary as a target.
- **apple_resources** — Compiled NIB (view tree, texts, connections, classes) and Assets.car catalog (images, colors, sizes, devices); BOM file list.
- **harmony** — HarmonyOS and OpenHarmony: applications (HAP, HSP, APP: module, abilities, permissions, libraries), library packages (HAR: version, author, license, dependencies, sources or bytecode) and Ark bytecode .abc (classes, methods, fields, strings), read directly inside the package.

## Web and JavaScript (web)
- **har** — HAR, mitmproxy, Fiddler (SAZ), qlog (QUIC/HTTP3), OpenAPI/Swagger, AsyncAPI, Postman collection, GraphQL schema, Playwright trace: endpoints, hosts, authentication, actions.
- **js** — Analysis (APIs, URLs, imports, obfuscation), formatting, unbundling (webpack, Metro, Browserify, esbuild, Parcel…), module graph and cycles, functions and calls, source of one function, references to a variable, imports, exports (and their comparison), tracing a text, static deobfuscation without execution, source map, search, comparison, routes (Expo Router, React Router, Vue, Angular, Next.js, HTTP server).
- **website** — Any website, from its address (url=https://…), in the installed browser (render=true, for pages built by their scripts), or from a HAR, saved page, MHTML, WARC, ZIP, Burp, Fiddler or mitmproxy file, or a folder: technologies with version and evidence, files, scripts, network calls and APIs found in the code, original sources (source maps), headers and cookies, links and forms, certificate and DNS. Reads only what the site serves: a login, CAPTCHA or bot protection is named, never bypassed.

## Network and protocols (network)
- **endpoints** — Addresses, hosts and API paths found in the target (any format, archives included); with a HAR capture, compares what is planned with what was observed.
- **pcap** — pcap/pcapng: conversations, packets, DNS, TLS (SNI, ALPN, negotiated version, JA3, JA3S and JA4 fingerprints of clients and servers, reassembled handshakes; QUIC v1 and v2: ClientHello read from Initial packets, JA4 “q” fingerprint; group=true: one row per client), HTTP, content of a reassembled stream, extraction of HTTP objects.
- **signal** — Logic analyzer capture (sigrok .sr, VCD, CSV, raw): channels, rates, and decoding of UART, Modbus, MIDI, LIN, DMX512, I²C, SPI, SPI flash, SD card, 1-Wire, JTAG, SWD, CAN, DHT, NEC/RC-5 infrared, PS/2, MDIO, I²S, TDM, PWM, WS2812, parallel bus, USB, USB Power Delivery, CAN FD, FlexRay, SENT, J1850, HDMI-CEC, S/PDIF, AC97, DALI, DCC, DCF77, Qi, every usual infrared and 433 MHz remote, Wiegand, EM4100, NFC, smart cards, ARM SWO, AVR ISP and PDI, STM8 SWIM, GPIB, LPC and more (decoder=list). Finds the protocol, the lanes and the rates by itself (decoder=auto); analog captures are read too.
- **protobuf_schemas** — Recovers the original .proto files (FileDescriptorProto) from any binary, APK, JAR or Go/C++/Python archive, and writes them back out.

## Firmware (firmware)
- **firmware** — Firmware-specific structures, recognized automatically: ARM M-profile vector table (initial stack, exceptions according to the v6-M to v8.1-M profile, external interrupts, Thumb bit, shared stubs; interrupt names taken from a CMSIS-SVD file) or RISC-V (mtvec slots: JAL, C.J, AUIPC+JALR); ESP-IDF NVS partition (pages, verified CRCs, namespaces, integers, strings, v1 and v2 blobs reassembled, encrypted pages reported); Qualcomm MBN v3, v5, v6, v7 image (hash segment: hash of each segment recomputed, certificate chains and OU fields); Apple Image4 container (IM4P: type, compression, encryption; IM4M: device, ECID, image hashes, certificates; IM4R); uClinux bFLT executable; ESP32/ESP8266 application or bootloader image (chip, segments and memory areas, checksum and SHA-256 verified, version, project and ESP-IDF of the application descriptor). Nothing is executed or decrypted.
- **hardware** — What code does to the machine, for any processor. Firmware: the chip is recognized from the addresses the program uses and its interrupt table (287 families: STM32, nRF, SAM, RP2040, ESP32, Kinetis, i.MX RT, AVR, MSP430, PIC, dsPIC, 8051…, also PC, consoles, HCS12; or any CMSIS-SVD file), then every register read, written or tested at a fixed address gets its name and the bits concerned (“RCC->CR |= 0x10000, HSEON=1”), addresses followed through calls. Drivers, kernels, boot code and applications: privileged and system instructions (control registers, MSRs, I/O ports, coprocessors, traps, hypervisor and secure-world calls, interrupt masks, sleep). Views: overview (chip, facts such as flash unlocked, watchdog, debugger check, reset; peripherals with their role), registers, accesses, instructions, vectors (interrupt handlers), chips (the table itself: registers and bits of a chip, even without a file). The names then appear in decompile, disassemble, xrefs and address.
- **scan_embedded** — Looks for files and file systems hidden in a binary or a firmware (binwalk style), with an entropy map.
- **extract_firmware** — Recursive extraction of a firmware, a disk image or an archive: file systems, partitions, embedded content, each nested content opened in turn (documents, application packages and media are extracted as files, not opened); everything left out is counted.
- **uefi** — UEFI firmware: volumes, PEI/DXE/SMM modules, dependencies, NVRAM variables; open a module as a target.
- **linux_kernel** — Linux kernel of any image: vmlinuz (bzImage, zImage, EFI zboot), vmlinux, ARM64 and RISC-V Image, uImage, boot.img, or the kernel inside a firmware or a disk. Decompressed (gzip, xz, zstd, lz4, lzo, lzma, bzip2), version, compiler, configuration (IKCONFIG), protections, and symbol table rebuilt from the image alone (kallsyms, else exported symbols); view=open analyzes it as code, with its names; view=modules lists the drivers of a package or an image. Modules (.ko, .ko.xz, .ko.zst, .ko.gz): parameters, devices, exports, versions, signature.

## Execution and devices (runtime)
- **console** — Persistent session with a debugger or a command-line tool (gdb, lldb, cdb, rizin, radare2, frida, adb shell…): start, send, read, list, close.
- **browser** — Observes or drives a running Chrome, Edge, Electron or Node.js (DevTools protocol, local port): pages, scripts, network, HAR export, console, storage, listeners, coverage, screenshot, scenario of steps, WebMCP tools, environment, modules, matching against files, evaluation.
- **device** — Android device through adb: list, identity, properties, applications, components, files (list, pull, push), processes, services, features, screen, window, UI, settings, log, full bug report, screenshot, install, uninstall, start, stop, command.
- **process** — Local processes: list, loaded modules; windows, ui and ui_action observe or drive the interface of a Windows program (UI Automation); run starts a program and records output, code and duration, capture saves that record, compare sets two records side by side.

## External tools (external)
- **external** — Catalog of 84 reverse engineering programs (Ghidra, IDA, rizin, x64dbg, Frida, jadx, Wireshark, Volatility…): presence, built-in equivalent, install command.
- **external_install** — Installs a catalog program through the package manager. Without confirm=true, only shows the command.
- **external_run** — Runs a catalog program on the target, with a ready template (preset) or arguments ({in} = target, {out} = output folder). No shell.
- **federate** — Mounts other MCP servers (original REA, IDA, Chrome DevTools, Playwright…): presets, add, list, tools, call, remove, close.

## Automation (workflow)
- **appgraph** — Overview as a Mermaid graph: Android components and JNI libraries, iOS extensions and frameworks, .NET references, Java packages, JavaScript modules, native libraries, UEFI services.
- **report** — Complete automatic analysis: identity, structure, protections, compiler, symbols, functions, capabilities, cryptography, strings, annotations. Text, Markdown or standalone HTML page (out).
- **batch** — Applies a tool to every file of a folder (optional filter) and gathers the results.
- **job** — Runs a long tool in the background (start), follows its progress (status), reads the result (result), cancels it (cancel) or lists the jobs.
- **explain** — Explains a file in plain language, for a non-specialist: what it is, who signed it, what it can do (and the matching MITRE ATT&CK techniques), who it talks to, what it embeds, which protections it lacks, and an attention level justified by named clues (never a proof). Programs for every system, Android applications, scripts, archives.
- **guide** — What to do with this target: the recommended sequence of tools for its type.
- **check** — Checks a list of expectations: each runs a tool (or reads back a piece of evidence) and compares a field of its result. E.g. [{"tool":"hardening","field":"PIE","op":"=","value":true}]. Operations: = != > >= < <= contains absent regex exists missing.

## Knowledge (knowledge)
- **evidence** — Reads back a piece of evidence (ev_…) in chunks, or lists the target's evidence.
- **evidence_export** — Writes a JSON export of all the evidence, annotations and questions of the target.
- **unknown** — Register of unresolved questions: add, resolve, list.
- **progress** — Where the analysis of the target stands: functions named, commented, typed, evidence collected, open questions, largest functions still anonymous.
- **evidence_import** — Reads back a JSON export produced by evidence_export (same target, recognized by its hash): annotations, questions and evidence.
- **forget** — Erases from the local database the evidence, annotations, questions, signatures or caches of a target (or of all targets). Without confirm=true, only shows what would be erased. The target itself is never touched.
- **evidence_compare** — Compares two exports written by evidence_export: common evidence, added, removed or with a changed result, annotations and questions.
