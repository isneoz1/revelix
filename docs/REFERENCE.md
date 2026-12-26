# Tool reference

The 138 tools of Opsis, group by group. Each one is called the same way from an AI (MCP), the command line (`opsis <tool> <file> --parameter value`) and the web interface. Document produced by `npm run docs` from the registry: it always follows the code.

**Legend** — ⭐ in the default MCP profile (the others stay reachable through `find_tools` then `call_tool`, or with `--profile full`) · ⏳ long (progress, cancellable) · ✍️ writes a file or the local database · 🔒 requires a permission (`opsis policy allow …`).

## Contents

- [Session and targets](#session-and-targets) —[`open`](#open), [`targets`](#targets), [`close`](#close), [`status`](#status), [`languages`](#languages), [`settings`](#settings), [`tools`](#tools)
- [Native code](#native-code) —[`inspect`](#inspect), [`functions`](#functions), [`function`](#function), [`decompile`](#decompile), [`decompile_all`](#decompile_all), [`disassemble`](#disassemble), [`pcode`](#pcode), [`instruction`](#instruction), [`go`](#go), [`signature`](#signature)
- [Flow and graphs](#flow-and-graphs) —[`xrefs`](#xrefs), [`callgraph`](#callgraph), [`cfg`](#cfg), [`call_args`](#call_args), [`calls`](#calls), [`trace`](#trace), [`slice`](#slice)
- [Data and search](#data-and-search) —[`read`](#read), [`search_bytes`](#search_bytes), [`strings`](#strings), [`search_code`](#search_code), [`demangle`](#demangle), [`address`](#address), [`deps`](#deps), [`stack_strings`](#stack_strings), [`xor_search`](#xor_search), [`transform`](#transform)
- [Types and annotations](#types-and-annotations) —[`annotate`](#annotate), [`types`](#types), [`symbols`](#symbols), [`pdb`](#pdb), [`dwarf`](#dwarf), [`classes`](#classes), [`export_names`](#export_names), [`infer_struct`](#infer_struct)
- [Binary protections](#binary-protections) —[`hardening`](#hardening), [`exposure`](#exposure), [`verify_signature`](#verify_signature), [`sbom`](#sbom), [`secrets`](#secrets)
- [Triage and identification](#triage-and-identification) —[`identify`](#identify), [`cpu_guess`](#cpu_guess), [`hashes`](#hashes), [`yara_gen`](#yara_gen), [`deobfuscate`](#deobfuscate), [`iocs`](#iocs), [`find_keys`](#find_keys), [`api_hashes`](#api_hashes), [`syscalls`](#syscalls), [`yara`](#yara), [`sigma`](#sigma), [`crypto`](#crypto), [`triage`](#triage)
- [Emulation](#emulation) —[`coverage`](#coverage), [`hooks`](#hooks), [`emulate`](#emulate), [`solve`](#solve)
- [Modification](#modification) —[`assemble`](#assemble), [`patch`](#patch)
- [Comparison](#comparison) —[`image_diff`](#image_diff), [`har_diff`](#har_diff), [`diff`](#diff), [`diff_function`](#diff_function), [`similar`](#similar), [`port_names`](#port_names)
- [Formats and containers](#formats-and-containers) —[`app`](#app), [`package`](#package), [`unpack`](#unpack), [`decode`](#decode), [`sqlite`](#sqlite), [`pdf`](#pdf), [`ole`](#ole), [`windows_artifact`](#windows_artifact), [`gpu`](#gpu), [`model`](#model)
- [Managed languages](#managed-languages) —[`dotnet`](#dotnet), [`java`](#java), [`python`](#python), [`wasm`](#wasm), [`evm`](#evm), [`lua`](#lua), [`hermes`](#hermes), [`beam`](#beam), [`il2cpp`](#il2cpp), [`v8cache`](#v8cache), [`dart`](#dart), [`swf`](#swf), [`llvm`](#llvm)
- [Rust](#rust) —[`rust_info`](#rust_info), [`rust_decompile`](#rust_decompile), [`rust_functions`](#rust_functions), [`rust_project`](#rust_project)
- [Mobile](#mobile) —[`android`](#android), [`ios`](#ios), [`apple_resources`](#apple_resources), [`harmony`](#harmony)
- [Web and JavaScript](#web-and-javascript) —[`har`](#har), [`js`](#js), [`website`](#website)
- [Network and protocols](#network-and-protocols) —[`endpoints`](#endpoints), [`pcap`](#pcap), [`signal`](#signal), [`protobuf_schemas`](#protobuf_schemas)
- [Firmware](#firmware) —[`firmware`](#firmware), [`hardware`](#hardware), [`scan_embedded`](#scan_embedded), [`extract_firmware`](#extract_firmware), [`uefi`](#uefi), [`linux_kernel`](#linux_kernel)
- [Execution and devices](#execution-and-devices) —[`console`](#console), [`browser`](#browser), [`device`](#device), [`process`](#process)
- [External tools](#external-tools) —[`external`](#external), [`external_install`](#external_install), [`external_run`](#external_run), [`federate`](#federate)
- [Automation](#automation) —[`appgraph`](#appgraph), [`report`](#report), [`batch`](#batch), [`job`](#job), [`explain`](#explain), [`guide`](#guide), [`check`](#check)
- [Knowledge](#knowledge) —[`evidence`](#evidence), [`evidence_export`](#evidence_export), [`unknown`](#unknown), [`progress`](#progress), [`evidence_import`](#evidence_import), [`forget`](#forget), [`evidence_compare`](#evidence_compare)

## Session and targets

<a id="open"></a>
### `open` — Open a target ⭐

Opens a file (any format) or a web address (https://…, network permission): identity, hashes, architecture and recommended steps. Raw binary: give lang (e.g. ARM:LE:32:Cortex) and base.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `path` *(required)* | string |  | file path, or web address |
| `arch` | string |  | slice of a universal Mach-O (arm64, x86_64) |
| `lang` | string |  | SLEIGH language for a raw binary (see languages) |
| `base` | integer |  | base address of a raw binary |
| `entry` | integer |  | entry point of a raw binary |

```sh
opsis open --path …
```

<a id="targets"></a>
### `targets` — Targets ⭐

Lists the open targets and those already seen.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `known` | boolean | `false` | include the targets of past sessions |

```sh
opsis targets
```

<a id="close"></a>
### `close` — Close a target

Closes a target and frees its memory (annotations and evidence kept).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |

```sh
opsis close target
```

<a id="status"></a>
### `status` — Status

Opsis status: targets, knowledge base, engines, policy.

```sh
opsis status
```

<a id="languages"></a>
### `languages` — Processors

Supported processors (SLEIGH languages), to open a raw binary.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `filter` | string |  | regex |

```sh
opsis languages
```

<a id="settings"></a>
### `settings` — Settings

Persistent settings: parallel processes, result length, analysis time, memory, MCP profile, symbol servers. Permissions (execution, network, device, writing) only change through “opsis policy”.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `action` | `list` · `set` · `reset` | `"list"` | action |
| `key` | string |  | setting |
| `value` | string |  | value (set) |

```sh
opsis settings --action list
```

<a id="tools"></a>
### `tools` — Catalog

Lists every tool by group, or the tools that answer to a few words: “opsis tools minidump”.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `query` | string |  | words to look for (name, description, parameters), or a group |
| `group` | string |  | this group only |

```sh
opsis tools
```

## Native code

<a id="inspect"></a>
### `inspect` — Inspect a binary ⭐

Structures of a PE/ELF/Mach-O/COFF by view: sections, imports, exports, resources, signatures, protections, Objective-C…

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `sections` · `imports` · `exports` · `symbols` · `relocations` · `resources` · `version` · `manifest` · `certificates` · `debug` · `rich` · `loadconfig` · `tls` · `dependencies` · `notes` · `dynamic` · `hardening` · `objc` · `codesign` · `slices` · `unwind` · `entropy` · `overlay` · `function_starts` · `data_in_code` | `"overview"` | view |
| `filter` | string |  | filter (regex) |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis inspect target --view overview
```

<a id="functions"></a>
### `functions` — List the functions ⭐

Discovered functions, with filter, sort and metrics.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `filter` | string |  | regex on the name |
| `sort` | `address` · `size` · `complexity` · `callers` · `name` | `"address"` | sort order |
| `named` | boolean | `false` | only those with a real name |
| `min_size` | integer |  | minimum size |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis functions target --sort address
```

<a id="function"></a>
### `function` — Function overview ⭐

Everything about a function: pseudo-C, callers, callees, strings, metrics.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `func` *(required)* | string |  | name or address |
| `code` | boolean | `true` | include the pseudo-C |

```sh
opsis function target --func …
```

<a id="decompile"></a>
### `decompile` — Decompile ⭐

Pseudo-C (embedded Ghidra engine, 235 processors) of one or more native functions, with each line's address if needed.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `func` *(required)* | list of string |  | names or addresses |
| `addresses` | boolean | `false` | show each line's address |
| `timeout` | integer | `60` | seconds per function |

```sh
opsis decompile target --func …
```

<a id="decompile_all"></a>
### `decompile_all` — Decompile everything ⏳ ✍️

Decompiles every function in parallel and writes C files into a new folder.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `out` *(required)* | string |  | output folder (must not exist) |
| `filter` | string |  | regex on the name |
| `max` | integer | `20000` | maximum number of functions |

```sh
opsis decompile_all target --out …
```

<a id="disassemble"></a>
### `disassemble` — Disassemble ⭐

Assembly of a function or an address (235 processors), with names, strings and your comments next to the instructions.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `at` *(required)* | string |  | function or address |
| `count` | integer |  | instructions (otherwise the whole function) |
| `bytes` | boolean | `false` | show the bytes |
| `syntax` | `intel` · `nasm` · `masm` · `gas` | `"intel"` | x86 syntax |

```sh
opsis disassemble target --at …
```

<a id="pcode"></a>
### `pcode` — P-code

SLEIGH intermediate representation (p-code) of a range, for any processor.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `at` *(required)* | string |  | address or function |
| `count` | integer | `40` | instructions (max 2000) |

```sh
opsis pcode target --at …
```

<a id="instruction"></a>
### `instruction` — Instruction details

One instruction in detail: bytes, operands read and written, flags, required instruction set, stack effect, p-code.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `at` *(required)* | string |  | address |

```sh
opsis instruction target --at …
```

<a id="go"></a>
### `go` — Go

Go binary: version, modules and versions, build options, functions by package with file:line, types (structures, interfaces, methods), implementations.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `packages` · `functions` · `files` · `types` · `type` · `itabs` | `"overview"` | view |
| `name` | string |  | type |
| `filter` | string |  | regex |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis go target --view overview
```

<a id="signature"></a>
### `signature` — Byte signature

Shortest byte signature that designates a function or an address uniquely, with address-dependent bytes replaced by wildcards: IDA, x64dbg / Cheat Engine, C (bytes + mask) and YARA notations. in= looks for it in another version; find= looks for an existing signature.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `at` | string |  | function or address |
| `find` | string |  | signature to look for (IDA “48 8B ? ?”, x64dbg “48 8B ?? ??” or YARA “{ 48 8B [2] }”) |
| `in` | string |  | other target where to look for the signature |
| `mode` | `strict` · `normal` · `loose` | `"normal"` | wildcards: strict (addresses and far calls), normal (+ all jumps), loose (+ all constants) |
| `max` | integer | `96` | maximum length (bytes) (min 8, max 1024) |
| `limit` | integer | `20` | results of a search (min 1, max 1000) |

```sh
opsis signature target
```

## Flow and graphs

<a id="xrefs"></a>
### `xrefs` — Cross-references ⭐

Who uses an address, a function, an import or a string (or what a function uses).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `at` *(required)* | string |  | address, name, import, or text of a string |
| `direction` | `to` · `from` | `"to"` | to or from |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis xrefs target --at … --direction to
```

<a id="callgraph"></a>
### `callgraph` — Call graph ⭐

Callers/callees over several levels, or paths between two functions.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `func` *(required)* | string |  | starting function |
| `to` | string |  | target function: looks for the paths |
| `direction` | `callees` · `callers` | `"callees"` | direction |
| `depth` | integer | `3` | depth (min 1, max 12) |
| `max` | integer | `200` | nodes |

```sh
opsis callgraph target --func …
```

<a id="cfg"></a>
### `cfg` — Control flow graph

Basic blocks and edges of a function (text, DOT or Mermaid).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `func` *(required)* | string |  | function |
| `format` | `text` · `dot` · `mermaid` | `"text"` | format |

```sh
opsis cfg target --func … --format text
```

<a id="call_args"></a>
### `call_args` — Call arguments ⭐ ⏳

Values passed to each call of a function or an import (strings, constants, names), read in the callers' pseudo-C: what GetProcAddress, dlsym, LoadLibrary, open, RegOpenKeyEx, CreateFile… receive.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `func` *(required)* | string |  | called function or import |
| `filter` | string |  | regex on the arguments |
| `limit` | integer | `30` | calling functions decompiled (min 1, max 500) |
| `offset` | integer | `0` | offset in the list of callers (min 0) |
| `timeout` | integer | `120` | seconds per function (min 5, max 900) |

```sh
opsis call_args target --func …
```

<a id="calls"></a>
### `calls` — Call sites

All the calls of a function: direct target, import, computed through a register; for indirect calls, candidates drawn from virtual tables and pointer tables.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `func` *(required)* | string |  | function |
| `candidates` | integer | `8` | candidates per indirect call |

```sh
opsis calls target --func …
```

<a id="trace"></a>
### `trace` — Follow a feature ⭐

Starts from a word (displayed text, name, import, constant) and walks back: matching strings and symbols, functions that use them, callers up to the entry points and exports.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `query` *(required)* | string |  | text, regex, name or import |
| `depth` | integer | `6` | levels of callers (min 1, max 20) |
| `limit` | integer | `20` | maximum number of functions |

```sh
opsis trace target --query …
```

<a id="slice"></a>
### `slice` — Data flow

Follows a variable or a parameter in a function's pseudo-C: where its value comes from (backward) or what it influences (forward). Textual approximation, without alias analysis.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `func` *(required)* | string |  | function |
| `variable` | string |  | variable or parameter (otherwise: list) |
| `direction` | `backward` · `forward` | `"backward"` | direction |

```sh
opsis slice target --func …
```

## Data and search

<a id="read"></a>
### `read` — Read bytes ⭐

Reads memory or the file: hexadecimal, integers, strings, pointers; or applies a C type at the address (type=“IMAGE_DOS_HEADER”, “struct foo[4]”…) and shows each field.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `at` *(required)* | string |  | address, name, or file:0x… (offset in the file) |
| `size` | integer | `128` | bytes (min 1, max 65536) |
| `as` | `hex` · `u8` · `u16` · `u32` · `u64` · `f32` · `f64` · `ptr` · `string` · `utf16` · `base64` | `"hex"` | interpretation |
| `type` | string |  | C type applied at the address (struct, union, array, pointer, enumeration…); types defined with “types” or known ones (Win32, libc, JNI) |

```sh
opsis read target --at …
```

<a id="search_bytes"></a>
### `search_bytes` — Search bytes

Looks for a hexadecimal pattern (?? = any) or an ASCII/UTF-16 text in the file, and in every file inside a package or an archive.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `hex` | string |  | pattern, e.g. “48 8b ?? 05” |
| `text` | string |  | text |
| `utf16` | boolean | `false` | text in UTF-16 |
| `limit` | integer | `50` | results |

```sh
opsis search_bytes target
```

<a id="strings"></a>
### `strings` — Strings ⭐

Strings of the target (any format; the files inside a package or an archive included), classified (url, path, key, format…), with the function that uses them.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `filter` | string |  | regex |
| `kind` | string |  | class: url, ip, email, path, registry, domain, guid, base64, format, sql, crypto, command, key, error |
| `min` | integer | `5` | minimum length (min 2) |
| `xrefs` | boolean | `false` | functions that use it |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis strings target
```

<a id="search_code"></a>
### `search_code` — Search the code

Regex over function names, imports, strings, over the instructions of every function (instructions: mnemonic, operands and resolved target, e.g. “rdtsc|cpuid”, “call.*VirtualAlloc”) or over the pseudo-C (decompiled).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `query` *(required)* | string |  | regex |
| `where` | `names` · `imports` · `strings` · `all` · `instructions` · `decompiled` | `"all"` | where to search |
| `max_functions` | integer | `400` | functions to decompile |
| `limit` | integer | `60` | results |

```sh
opsis search_code target --query … --where all
```

<a id="demangle"></a>
### `demangle` — Demangle

Demangles C++ (Itanium/MSVC), Rust, D and Swift names.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `names` *(required)* | list of string |  | names |

```sh
opsis demangle --names …
```

<a id="address"></a>
### `address` — Context of an address ⭐

Everything about one or more addresses: VA, RVA, position in the file, segment, function, name, string, pointer, references, annotations; the target's bookmarks without an argument.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `at` | list of string |  | addresses, names, file:0x400, rva:0x1000 |
| `step` | integer | `0` | moves forward (+n) or back (-n) by n analyzed objects (functions, names, strings) |

```sh
opsis address target
```

<a id="deps"></a>
### `deps` — Native dependencies

Library tree of a PE, ELF or Mach-O, resolved as the loader would (folder, RUNPATH/$ORIGIN, @rpath, system); flags the missing ones.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `depth` | integer | `3` | levels (min 1, max 8) |
| `roots` | list of string |  | extra folders to search (root of a system, Frameworks…) |

```sh
opsis deps target
```

<a id="stack_strings"></a>
### `stack_strings` — Strings built on the stack

Strings written byte by byte into the stack frame (mov [rsp+n], imm; register loaded then copied; push imm32), invisible to strings: x86 and x64. Per function, with the address of the first write.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `func` | string |  | function (otherwise: all) |
| `min` | integer | `4` | characters at least (min 2, max 64) |
| `filter` | string |  | regex on the text |
| `limit` | integer | `200` | results (min 1, max 20000) |

```sh
opsis stack_strings target
```

<a id="xor_search"></a>
### `xor_search` — XOR-masked strings

Text masked by a one-byte XOR or addition (addresses, URLs, APIs, paths, PE header “This program…”): key, position and decoded text. A single pass whatever the number of keys.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `min` | integer | `6` | characters at least (min 4, max 200) |
| `filter` | string |  | regex on the decoded text |
| `limit` | integer | `100` | results (min 1, max 5000) |

```sh
opsis xor_search target
```

<a id="transform"></a>
### `transform` — Transform data ⭐

Decodes, decrypts and decompresses in a chain, CyberChef style: Base64 (any alphabet), Base32, Base58, Ascii85, hexadecimal, URL, escapes, character codes, XOR, ROT, RC4, AES (ECB, CBC, CTR, CFB, OFB, GCM), DES, 3DES, ChaCha20, Salsa20, TEA, XTEA, hashes, zlib, gzip, LZMA, XZ, bzip2, LZ4, Zstandard, Brotli, Snappy, LZNT1, Xpress, LZO, LZFSE, LZVN, LZW. “auto” removes the recognized layers by itself. On a text (data=), the target or a range (at=, size=); open=true analyzes the result as a new target.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `ops` *(required)* | string |  | operations separated by “\|”, e.g. “base64 \| xor 0x5a \| zlib”; “auto” guesses the layers; “list” gives the list |
| `data` | string |  | text to transform (instead of the target) |
| `at` | string |  | start in the target: address, name or file:0x… (default: start of the file) |
| `size` | integer |  | bytes to read (default: up to the end of the segment or of the file; 512 MiB at most, the rest is reported) (min 1) |
| `as` | `auto` · `text` · `hex` · `base64` · `strings` | `"auto"` | result display |
| `limit` | integer | `4096` | bytes shown (min 16, max 1048576) |
| `out` | string |  | file where to write the result |
| `open` | boolean | `false` | open the result as a new target |

```sh
opsis transform target --ops …
```

## Types and annotations

<a id="annotate"></a>
### `annotate` — Annotate ⭐

Renames, comments, types or prototypes: persistent, applied again when decompiling. undo cancels.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `at` | string |  | address or function |
| `name` | string |  | new name (empty = remove) |
| `comment` | string |  | comment (empty = remove) |
| `prototype` | string |  | e.g. “int connect_to(char *host, ushort port);” |
| `type` | string |  | C type of a data item, e.g. “struct config *” |
| `var` | string |  | local variable to change |
| `var_name` | string |  | new name of the variable |
| `var_type` | string |  | new type of the variable |
| `noreturn` | boolean |  | the function does not return |
| `bookmark` | string |  | bookmark |
| `undo` | integer |  | cancels the last n annotations |
| `batch` | list of object |  | several annotations at once |

```sh
opsis annotate target
```

<a id="types"></a>
### `types` — Types C ⭐

Defines C types (struct, enum, typedef), shows them, or looks up an API/constant (20,000 Win32 + libc functions).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `define` | string |  | C declarations |
| `show` | string |  | type or function to show |
| `search` | string |  | regex on the known APIs |
| `constant` | string |  | value of a WM_/ERROR_/STATUS_/HRESULT code to name |

```sh
opsis types target
```

<a id="symbols"></a>
### `symbols` — Debug symbols ⭐

Attached debug information (PDB, DWARF, dSYM, Go, mini-symbols); load loads a separate file (PDB, .debug, DWARF, or MSVC, IDA, GNU ld, lld, ld64 map file), fetch downloads the PDB (network permission). Names, types and prototypes then feed the decompiler.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `action` | `status` · `load` · `fetch` | `"status"` | action |
| `path` | string |  | PDB, .debug, DWARF or .map file (load) |

```sh
opsis symbols target --action status
```

<a id="pdb"></a>
### `pdb` — PDB

Content of a Windows PDB (.pdb target, or PDB attached to a PE): functions with prototypes and variables, types, modules, source lines; .NET portable PDB: documents, methods, variables, lines, embedded sources.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `functions` · `function` · `data` · `types` · `type` · `modules` · `lines` | `"overview"` | view |
| `name` | string |  | function, type or module |
| `filter` | string |  | regex |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis pdb target --view overview
```

<a id="dwarf"></a>
### `dwarf` — DWARF

DWARF 2 to 5 information: units, functions with prototypes, types, global variables, source lines, address → file:line.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `units` · `functions` · `types` · `type` · `variables` · `lines` · `address` | `"overview"` | view |
| `name` | string |  | type, unit or address |
| `filter` | string |  | regex |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis dwarf target --view overview
```

<a id="classes"></a>
### `classes` — Classes ⭐

Classes recovered from native code: C++ (MSVC and Itanium RTTI: inheritance, virtual tables), Objective-C, Swift (fields, protocols). apply=true names the virtual methods.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `list` · `class` · `hierarchy` | `"list"` | view |
| `lang` | `all` · `cpp` · `objc` · `swift` | `"all"` | language |
| `name` | string |  | class |
| `filter` | string |  | regex |
| `apply` | boolean | `false` | name the C++ virtual methods |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis classes target --view list --lang all
```

<a id="export_names"></a>
### `export_names` — Export to other tools ✍️

Names, comments and prototypes (analysis and annotations) as a ready-to-load script: IDA (IDC, IDAPython), Ghidra, Binary Ninja, rizin/radare2, x64dbg database, CSV. Addresses relative to the image base when the tool allows it. Without path, the script is shown.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `format` | `idc` · `idapython` · `ghidra` · `binja` · `rizin` · `x64dbg` · `csv` | `"idapython"` | format |
| `source` | `all` · `annotations` | `"all"` | names to carry over: all chosen names, or only the annotations |
| `filter` | string |  | regex on the names and texts |
| `path` | string |  | output file (otherwise: rendered text) |

```sh
opsis export_names target --format idapython --source all
```

<a id="infer_struct"></a>
### `infer_struct` — Reconstruct a structure ⏳

Reconstructs the C structure pointed to by a function parameter from its accesses in the pseudo-C (offsets, sizes, types, reads/writes, arrays, virtual table), following the called functions that receive this pointer or a sub-structure. apply=true defines the type and applies it to the parameter: the pseudo-C then shows param->field. All processors.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `func` *(required)* | string |  | function |
| `param` | string | `"1"` | parameter: number (1 = first) or name (param_1) |
| `depth` | integer | `2` | tracking depth into the called functions (min 0, max 4) |
| `name` | string |  | name of the structure (default: s_<function>_<parameter>) |
| `apply` | boolean | `false` | define the structure and type the parameter |

```sh
opsis infer_struct target --func …
```

## Binary protections

<a id="hardening"></a>
### `hardening` — Protections ⭐

Protections compiled into a binary: ASLR/PIE, DEP/NX, RELRO, CFG, CET, canary, signature.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |

```sh
opsis hardening target
```

<a id="exposure"></a>
### `exposure` — Traces in a shipped build ⏳

What a shipped file, package (APK, IPA, JAR, MSIX, ZIP…) or folder reveals and should better be removed before release: symbols and source maps, paths and user names, keys, .env/.git files, internal addresses, missing protections.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `path` | string |  | folder or file (otherwise: the target) |
| `max` | integer | `2000` | maximum number of files |

```sh
opsis exposure target
```

<a id="verify_signature"></a>
### `verify_signature` — Verify the signature ⭐

Verifies a code signature: Authenticode of Windows executables (file hash recomputed, signature checked, certificate chain, timestamp, nested signatures), Apple code signature (each code page against the CodeDirectory, then the CMS), Linux kernel modules, APK (schemes v2, v3 and v3.1: SHA-256 digests and verity), JAR archives and APK v1 (like jarsigner), and Windows system files signed by catalog (hash looked up in the roughly 5,000 catalogs of the system, catalog verified; a Microsoft file missing from the catalogs is flagged). Says whether the file was modified after signing. path= checks a whole folder; a .cat file checks itself.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `path` | string |  | folder: verify every signable file |
| `max` | integer | `2000` | maximum number of files (folder) (min 1, max 100000) |
| `catalogs` | string |  | folder of .cat catalogs (default: the Windows one, CatRoot) |

```sh
opsis verify_signature target
```

<a id="sbom"></a>
### `sbom` — Software inventory (SBOM) ⭐ ⏳ ✍️

Inventory of components, with their versions: Rust crates (cargo-auditable included), Go modules, referenced .NET assemblies, Maven/AndroidX/Kotlin libraries (nested “fat” JARs included), npm, PyPI and NuGet packages, native libraries recognized by their version string (OpenSSL, zlib, SQLite, curl, FFmpeg, Qt, Electron, Unity…), dynamic dependencies, build tools. Whole systems: installed packages (Debian/Ubuntu, Alpine, RPM, OpenWrt) and system identity, of a container image (docker save, OCI, stacked layers), of a .deb, a tar or a folder (path=). CycloneDX 1.5 and SPDX 2.3 exports. vulns=true queries OSV.dev (by source package and distribution version for systems) and prioritizes: actively exploited flaws (CISA KEV catalog) and exploitation probability (FIRST EPSS); only names, versions and CVE identifiers leave the machine, with network permission.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `format` | `table` · `cyclonedx` · `spdx` | `"table"` | display or export |
| `vulns` | boolean | `false` | look up known vulnerabilities and prioritize them (OSV.dev, CISA KEV, FIRST EPSS; network) |
| `out` | string |  | export file (cyclonedx or spdx) |
| `limit` | integer | `300` | components shown (min 1, max 100000) |
| `path` | string |  | folder: extracted file system, installation, unpacked image |
| `max` | integer | `200000` | maximum number of files (folder) (min 1, max 5000000) |

```sh
opsis sbom target --format table
```

<a id="secrets"></a>
### `secrets` — Leftover secrets

Looks for secrets left in a file (private keys, tokens, passwords) so they can be removed; values masked. Accepts a folder.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `path` | string |  | folder |
| `max` | integer | `3000` | maximum number of files |

```sh
opsis secrets target
```

## Triage and identification

<a id="identify"></a>
### `identify` — Identifier ⭐

Identifies a file or a whole folder: format, hashes, entropy.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `path` | string |  | folder to inventory |
| `limit` | integer | `200` | maximum number of files |

```sh
opsis identify target
```

<a id="cpu_guess"></a>
### `cpu_guess` — Guess the processor

Raw code (firmware, memory dump, headerless code): processor and endianness from two independent clues, the returns, prologues and calls typical of 25 architectures, and the code itself followed from its start under 26 processors (only the right one holds together: AVR, 8051, MSP430, PIC, Z80, HC08, HCS12… are told apart this way). Then the load address (vector table, dynamic table left by the linker, addresses of the texts) and the exact command that opens the file. Intel HEX, S-Record, UF2, DfuSe and TI-TXT are decoded first; a U-Boot header is read.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `offset` | integer | `0` | start of the area in the file (min 0) |
| `size` | integer | `0` | bytes examined (0: up to the end, 64 MiB at most) (min 0) |
| `top` | integer | `5` | candidates (min 1, max 30) |

```sh
opsis cpu_guess target
```

<a id="hashes"></a>
### `hashes` — Hashes

All the hashes of a file: MD5, SHA-1, SHA-256, SHA-512, CRC32, ssdeep and TLSH (fuzzy hashes), imphash, authentihash and Rich header (PE), build identifiers (PDB, build-id, UUID, Go). with= compares with another target or with an ssdeep/TLSH hash; path= groups the similar files of a folder.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `with` | string |  | other target, or ssdeep / TLSH hash, to compare |
| `path` | string |  | folder: hashes of each file and groups of similar files |
| `sections` | boolean | `false` | hashes of each section |
| `threshold` | integer | `70` | maximum TLSH distance to group (folder) (min 0, max 400) |
| `max` | integer | `500` | maximum number of files (folder) (min 1, max 20000) |

```sh
opsis hashes target
```

<a id="yara_gen"></a>
### `yara_gen` — Generate a YARA rule ⏳ ✍️

Writes a YARA rule for the target: the most characteristic strings (no API names nor strings of common libraries), wildcard code patterns of the functions that use them, file header and size. The rule is compiled by YARA-X and checked against the target; exclude=folder of clean files sets aside what also appears there and checks it for false positives.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `name` | string |  | rule name |
| `strings` | integer | `10` | maximum number of strings (min 0, max 60) |
| `code` | integer | `3` | maximum number of code patterns (min 0, max 20) |
| `funcs` | string |  | functions to sign, separated by commas (otherwise: chosen from the strings) |
| `exclude` | string |  | folder of clean files (false positives to avoid) |
| `condition` | `auto` · `all` · `any` | `"auto"` | condition: auto (half of the strings or the code patterns), all, any |
| `imphash` | boolean | `false` | add “or pe.imphash() == …” (PE) |
| `mode` | `strict` · `normal` · `loose` | `"normal"` | wildcards: strict (addresses and far calls), normal (+ all jumps), loose (+ all constants) |
| `max` | integer | `1000` | maximum number of clean files (min 1, max 100000) |
| `out` | string |  | .yar file to write |

```sh
opsis yara_gen target
```

<a id="deobfuscate"></a>
### `deobfuscate` — Deobfuscate a script ✍️

Deobfuscates, without running anything, a PowerShell, VBScript/VBA (macros of an Office document included), batch or simple JavaScript script: concatenations, [char], -f, -join, -replace, reversals, Base64, compressed streams, -EncodedCommand, propagated constants, $env:ComSpec[4,15,25], Chr(), StrReverse(), carets and %VAR:~n,m%. Decoded payloads become layers, deobfuscated in turn; behaviors and indicators collected.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `data` | string |  | script to deobfuscate (instead of the target) |
| `lang` | `auto` · `powershell` · `vbscript` · `batch` · `javascript` | `"auto"` | language |
| `layer` | integer |  | layer to show in full (0 = the script) (min 0, max 100) |
| `limit` | integer | `8000` | characters shown per layer (min 200, max 4194304) |
| `out` | string |  | file where to write the result (script and layers) |

```sh
opsis deobfuscate target --lang auto
```

<a id="iocs"></a>
### `iocs` — Indicators of compromise ⭐ ⏳ ✍️

Indicators drawn from the target or a folder: URLs, domains, IPv4/IPv6, emails, registry keys, paths, mutexes, named pipes, HTTP user agents, wallets of 19 cryptocurrencies recognized by their checksum (Bitcoin, Ethereum, Monero, Litecoin, Tron, XRP, Nano…), hashes, CVEs, including in strings masked by XOR, built on the stack or encoded in Base64. Benign infrastructure and private addresses set aside. CSV, JSON, STIX 2.1, MISP and Suricata rule exports.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `path` | string |  | folder to scan (instead of the target) |
| `type` | string |  | types to keep, separated by commas (url, domain, ipv4, ipv6, email, registry, path, named_object, named_pipe, user_agent, bitcoin, ethereum, monero, litecoin, dogecoin, dash, zcash, bitcoin_cash, tron, ripple, stellar, cardano, nano, polkadot, algorand, tezos, ton, cosmos, solana, hash, cve; wallet: every currency) |
| `format` | `table` · `csv` · `json` · `stix` · `misp` · `suricata` | `"table"` | display or export |
| `defang` | boolean | `false` | defang the values (hxxp://, [.]) to share them without a live link |
| `private` | boolean | `false` | keep private or reserved IP addresses |
| `benign` | boolean | `false` | keep benign infrastructure (Microsoft, certificate authorities, W3C…) |
| `hidden` | boolean | `true` | also search the masked strings (XOR, stack, Base64) |
| `limit` | integer | `200` | values shown per type (min 1, max 100000) |
| `max` | integer | `2000` | maximum number of files (folder) (min 1, max 100000) |
| `out` | string |  | export file (csv, json, stix or suricata) |

```sh
opsis iocs target
```

<a id="find_keys"></a>
### `find_keys` — Cryptographic keys ⏳ ✍️

Keys present in a file or a memory dump: expanded AES-128/192/256 key schedules (FIPS order or reversed words), RSA, EC and Ed25519 private keys (PKCS#1, PKCS#8, SEC1, PEM), X.509 certificates, OpenSSH and PuTTY keys, Bitcoin WIF keys; each one validated. Values masked unless reveal=true; out=folder extracts them (PEM, DER, hexadecimal).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `aes` | boolean | `true` | search for AES key schedules |
| `align` | `4` · `1` | `"4"` | AES search step: 4 (fast, usual alignment) or 1 (every offset) |
| `max_mb` | integer | `0` | megabytes examined for AES (0 = the whole file) (min 0, max 1048576) |
| `reveal` | boolean | `false` | show the keys in full |
| `out` | string |  | folder where the found keys are extracted |
| `limit` | integer | `500` | results (min 1, max 100000) |

```sh
opsis find_keys target --align 4
```

<a id="api_hashes"></a>
### `api_hashes` — API hashes ⏳

Recognizes Windows APIs resolved by hash, a technique of injection code and of many malware families: ROR13 (classic and Metasploit), CRC32, DJB2, FNV-1/1a, SDBM, ROL5/XOR, ROR7… computed for 20,600 known APIs and searched in instructions and data. High confidence when several APIs share the same algorithm. apply=true comments each instruction involved.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `all` | boolean | `false` | also show isolated matches (low confidence) |
| `apply` | boolean | `false` | comment the instructions (API found and algorithm) |
| `limit` | integer | `300` | results (min 1, max 100000) |

```sh
opsis api_hashes target
```

<a id="syscalls"></a>
### `syscalls` — System calls ⏳

Direct system calls of the code (without going through a library): Linux x86, x86-64, ARM, arm64, MIPS, PowerPC, RISC-V, LoongArch and macOS, named from the official kernel tables (Linux 6.12, XNU); Windows: direct calls flagged with their service number (a technique to evade monitoring). Grouped by call, with what deserves attention (ptrace, module loading, fileless execution, network…). Useful for static binaries, Go, shellcode and IoT malware.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `all` | boolean | `false` | each site rather than grouping by call |
| `limit` | integer | `300` | rows (min 1, max 100000) |

```sh
opsis syscalls target
```

<a id="yara"></a>
### `yara` — YARA ⭐

Scan with YARA rules (embedded YARA-X engine): rules as text, file or folder; on the target or on every file of a folder.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `rules` | string |  | YARA rules |
| `file` | string |  | rule file or folder (.yar, .yara) |
| `path` | string |  | folder to scan (instead of the target) |
| `max` | integer | `2000` | maximum number of files |
| `timeout` | integer | `60` | seconds per file |

```sh
opsis yara target
```

<a id="sigma"></a>
### `sigma` — Sigma rules

Offline hunting with Sigma rules (YAML: text, file or folder, for example the SigmaHQ repository) and optional pySigma pipelines (field renaming…), over a log: Windows (EVTX; Splunk or wevtutil XML; evtx_dump, Velociraptor, Winlogbeat, NXLog JSON), Sysmon for Linux, auditd, Kubernetes audit, cloud JSON (AWS CloudTrail, Google Cloud, Azure, Okta, Microsoft 365, GitHub, Bitbucket), Zeek, web server (Apache, Nginx, IIS), proxy (Squid, W3C), key=value (FortiGate) or text; gzip accepted. Matches by rule and level, ATT&CK techniques, example events; rules that do not apply, unsupported ones (aggregations, correlations), sources and fields absent from the log, unread lines: everything is counted and said.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `rules` | string |  | Sigma rules in YAML |
| `file` | string |  | rule file or folder (.yml, .yaml) |
| `pipeline` | list of string |  | pySigma pipelines (YAML files): field renaming, added conditions, source change |
| `level` | `informational` · `low` · `medium` · `high` · `critical` | `"informational"` | minimum level |
| `examples` | integer | `5` | events shown per rule |
| `max` | integer | `50000` | maximum number of rule files |

```sh
opsis sigma target
```

<a id="crypto"></a>
### `crypto` — Cryptography ⭐

Encryption, hash, checksum, encoding and compression constants, with the functions that use them.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |

```sh
opsis crypto target
```

<a id="triage"></a>
### `triage` — Triage ⭐

First look at a binary: compiler, packer, capabilities (network, files, processes, registry…) with the functions involved and the MITRE ATT&CK techniques they point to.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `family` | string |  | capability family |

```sh
opsis triage target
```

## Emulation

<a id="coverage"></a>
### `coverage` — Execution coverage

Imports a trace (drcov from DynamoRIO/Frida/Lighthouse, or a list of addresses) and shows the functions and blocks executed; difference between two traces.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `path` *(required)* | string |  | trace file |
| `minus` | string |  | second trace to subtract |
| `limit` | integer | `60` | functions |

```sh
opsis coverage target --path …
```

<a id="hooks"></a>
### `hooks` — Observation scripts ✍️

Writes a ready-to-run script to observe functions during execution, arguments and return value on each call: Frida for a native binary (ELF, PE, Mach-O, .so library of an APK) or Java methods of an APK/DEX, GDB (Python) and LLDB for native code. Offsets computed from the module base, argument types taken from known prototypes (strings read, integers, pointers). Without at=, follows the exported functions.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `at` | list of string |  | functions or addresses (native), classes or methods com.x.Class[.method] (Java) |
| `format` | `frida` · `gdb` · `lldb` | `"frida"` | observation tool |
| `args` | integer | `4` | arguments shown when the prototype is unknown (min 0, max 8) |
| `out` | string |  | script file (otherwise shown) |

```sh
opsis hooks target --format frida
```

<a id="emulate"></a>
### `emulate` — Emulate a function ⭐

Runs a function in an isolated emulator (any processor, without launching the binary): decrypt strings, check a computation. Arguments: 42, 0x10, str:text, wstr:text, hex:0102, buf:64, or a name/address. Common imports simulated (malloc, memcpy, strlen, printf…).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `func` *(required)* | string |  | starting function or address |
| `args` | list of string |  | arguments |
| `regs` | list of string |  | registers, e.g. “RAX=5” |
| `mem` | list of string |  | memory to write, e.g. “0x404000=hex:0102”; data:0x100 names the data memory of AVR, 8051, PIC and other processors with a separate one |
| `until` | string |  | stop address (instead of the return) |
| `read` | list of string |  | areas to read back at the end, e.g. “0x404000:32” or “data:0x100:16” |
| `steps` | integer | `2000000` | maximum number of instructions (max 100000000) |
| `trace` | integer | `0` | traced instructions (max 20000) |

```sh
opsis emulate target --func …
```

<a id="solve"></a>
### `solve` — Constraints (Z3)

Embedded Z3 solver: proves that two C expressions are equivalent (MBA, opaque predicates) or solves an SMT-LIB2 script.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `left` | string |  | C expression, e.g. “(x ^ y) + 2*(x & y)” |
| `right` | string |  | second expression, e.g. “x + y” |
| `bits` | integer | `32` | width in bits (min 1, max 128) |
| `signed` | boolean | `false` | signed comparisons, divisions and right shifts |
| `smt` | string |  | complete SMT-LIB2 script |
| `timeout` | integer | `30` | seconds (max 600) |

```sh
opsis solve
```

## Modification

<a id="assemble"></a>
### `assemble` — Assembler

Translates assembly into bytes (x86, x86-64, ARM64) and checks the result by disassembling it.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `code` *(required)* | string |  | instructions, separated by line breaks or “;” |
| `at` | string |  | address (relative jumps) |
| `arch` | `auto` · `x64` · `x86` · `arm64` | `"auto"` | processor |

```sh
opsis assemble target --code …
```

<a id="patch"></a>
### `patch` — Patch a copy ✍️

Writes a patched COPY of the file (the original stays intact): bytes, assembly, nop, jump inversion, constant return, text. Fixes the PE checksum and reports broken signatures.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `out` *(required)* | string |  | output file (must not exist) |
| `edits` *(required)* | list of object |  | modifications |

```sh
opsis patch target --out … --edits …
```

## Comparison

<a id="image_diff"></a>
### `image_diff` — Compare two images

Compares two PNG screenshots pixel by pixel: changed proportion, areas, and difference image (out).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `other` *(required)* | string |  | second PNG image |
| `tolerance` | integer | `8` | tolerated deviation per channel (min 0, max 255) |
| `out` | string |  | PNG file to write (must not exist) |

```sh
opsis image_diff target --other …
```

<a id="har_diff"></a>
### `har_diff` — Compare two web captures

Compares two HAR captures: added and removed requests, statuses, sizes and changed response headers.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `other` *(required)* | string |  | second HAR capture |
| `limit` | integer | `100` | count |

```sh
opsis har_diff target --other …
```

<a id="diff"></a>
### `diff` — Compare two versions ⭐

Compares two targets of the same kind: matched native functions (identical, modified, added, removed), imports, exports, strings; .NET, Java, APK, WebAssembly, JavaScript, archives, text; two folders (path, other_path): hash of each tree, files modified, added, removed, moved (same content), permissions and links changed.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `other` | string |  | second target: path, identifier or name |
| `path` | string |  | “before” folder (folder comparison) |
| `other_path` | string |  | “after” folder |
| `max` | integer | `200000` | maximum number of files per folder |
| `min` | number | `0.999` | similarity below which a function is “modified” |
| `filter` | string |  | regex on the names |
| `limit` | integer | `60` | rows per list (max 2000) |

```sh
opsis diff target
```

<a id="diff_function"></a>
### `diff_function` — Compare a function ⭐

Differences in a function's pseudo-C between two versions (the matching function is found automatically).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `func` *(required)* | string |  | function in the first target |
| `other` *(required)* | string |  | second target: path, identifier or name |
| `other_func` | string |  | function in the second one (otherwise automatic matching) |
| `raw` | boolean | `false` | do not mask the addresses |

```sh
opsis diff_function target --func … --other …
```

<a id="similar"></a>
### `similar` — Similar functions

Looks for a function across every target already analyzed (identical code or same shape), or for internal duplicates.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `func` *(required)* | string |  | function |
| `limit` | integer | `40` | results |

```sh
opsis similar target --func …
```

<a id="port_names"></a>
### `port_names` — Carry names over ✍️

Carries the function names of a target (with symbols or already annotated) over to the current target, by matching; also serves to recognize a library.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `from` *(required)* | string |  | source target of the names |
| `min` | number | `0.85` | minimum similarity |
| `apply` | boolean | `false` | apply (otherwise preview) |
| `limit` | integer | `100` | rows |

```sh
opsis port_names target --from …
```

## Formats and containers

<a id="app"></a>
### `app` — Application ⭐

What an application is made with: folder (Windows, macOS, Linux), APK, IPA, MSIX, JAR, AppImage, ASAR or lone executable. About 120 engines, frameworks and runtimes with their version and the files that prove it (Electron, Flutter, React Native, Unity, Unreal, Godot, Qt, .NET…), 150 libraries recognized by their classes (measurement, advertising, payment, network…), executables, updates, macOS/MSIX package; Electron: fuses, IPC channels, window preferences, exposed APIs.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `path` | string |  | folder or file (otherwise: the target) |
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |

```sh
opsis app target
```

<a id="package"></a>
### `package` — Software package

Metadata of a package (npm, NuGet, wheel/sdist, crate, gem, Alpine apk, JAR/Maven, browser extension, conda) or of a lone manifest (pom.xml, Gradle .module, package.json, Cargo, go.mod, pyproject, lock files, CycloneDX, SPDX…): identity, dependencies, install scripts, native code, permissions. In detail, without installing or running anything: .deb package (relations analyzed, maintainer scripts and their notable commands, conffiles, each file checked against md5sums, setuid); VS Code .vsix extension (identities and mismatches, resolved entry points, immediate activation flagged, contributions, native code and scripts hashed, signature files); OCI image as an archive or a folder (path=) and docker save (index, manifests, configuration: user, variables, commands, ports, history; each blob checked against its hash; root, apparent secrets and “curl | sh” flagged); macOS installer package .pkg (Distribution and its JavaScript checks, each component: identifier, location, pre- and post-install scripts hashed and their actions worth examining, content, bill of materials; xar table hash and RSA signature verified, certificate chain).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `path` | string |  | folder of an OCI image (oci-layout, index.json, blobs/) |
| `env_values` | boolean | `true` | show the values of an image's environment variables (otherwise only the names) |

```sh
opsis package target
```

<a id="unpack"></a>
### `unpack` — Archives and containers ⭐

ZIP, 7z, RAR, TAR, LHA, ARJ, XAR, RPM, DEB, CAB, ISO, WIM, DMG (HFS+, APFS), virtual disks (QCOW2, VMDK, VDI, VHD, EnCase), SquashFS, EROFS, ext, XFS, F2FS, FAT, exFAT, NTFS, Android OTA, NSIS, CHM, Unity, ASAR, OLE/MSI, e-mails (EML, mbox, Outlook MSG, winmail.dat: bodies and attachments under their names), PDF, UEFI, Android images, firmware, ar (thin archives and .lib included), Unity packages (original names), Mega Drive/N64/DS ROMs, GLB/KTX/DDS/Bink/XMA, LabVIEW, deno compile, bundled applications (Bun --compile, pkg, nexe, Node.js SEA, .NET single-file, AutoIt and .a3x, AutoHotkey, PS2EXE), WiX Burn installers (content under the real names) and Inno Setup (texts, [Code] script), Delphi forms, .NET resources, files embedded in OneNote… (passwords and volumes included): list, read, open an entry as a target, extract.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `action` | `list` · `read` · `open` · `extract` | `"list"` | action |
| `path` | string |  | entry (read, open); through nested containers too: lib/a.jar/META-INF/MANIFEST.MF |
| `filter` | string |  | regex on the path |
| `out` | string |  | output folder (extract), must not exist |
| `password` | string |  | password (ZIP, 7z, RAR) |
| `max_bytes` | integer | `65536` | maximum number of bytes read |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis unpack target --action list
```

<a id="decode"></a>
### `decode` — Decode data ⭐

Any data format: plist (NSKeyedArchiver), schemaless protobuf, MessagePack, CBOR, BSON, bencode, ASN.1/PEM/X.509, XML, device tree, JSON; Parquet, Avro, ORC, Arrow, HDF5, NumPy, LevelDB, ESE database (name=table); images, sounds, videos, fonts (EXIF, GPS, codecs); DICOM, e-mails (EML, mbox, Outlook MSG, TNEF winmail.dat: sender, route, authentication, attachments, attached messages, links, concerns), RTF, Kindle; keys and encrypted volumes (headers); Java heap, Prefetch, EVT/ASL/BSM/systemd logs, auditd audit logs (commands, logins, failures, SELinux) and Kubernetes audit logs (exec, secrets, privileged pods, RBAC; native, AKS, GKE), Bluetooth HCI, vbmeta; cartridges (Mega Drive and SMD copies, Nintendo 64 with CIC and recomputed CRC, Nintendo DS) and game packages; DDS, KTX, KTX2, GLB textures and models, Bink 1 and 2 videos, XMA/XMA2 and Opus audio, Vulkan pipeline caches (header facts, extractable regions, size cross-checks); LabVIEW containers (VI, .llb, built executables); deno compile executables; applications bundled in an executable (Bun 1.0 to 1.4, pkg, nexe, Node.js SEA, .NET single-file, decompiled AutoIt, AutoHotkey, PS2EXE, WiX Burn, Inno Setup and its [Code] script, Delphi, .NET resources); OneNote sections; EMF and WMF metafiles; OCaml bytecode (sections, primitives, disassembly, limit=instructions).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `as` | `auto` · `plist` · `protobuf` · `msgpack` · `cbor` · `bson` · `bencode` · `asn1` · `x509` · `dtb` · `xml` · `json` · `base64` | `"auto"` | format |
| `data` | string |  | direct data (hex or base64) instead of a file |
| `offset` | integer | `0` | offset in the file |
| `size` | integer |  | bytes |
| `name` | string |  | table (ESE database) |
| `limit` | integer | `20` | rows or items shown (min 0, max 100000) |

```sh
opsis decode target --as auto
```

<a id="sqlite"></a>
### `sqlite` — SQLite ⭐

Read-only SQLite database: schema, tables, row counts, SELECT query.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `query` | string |  | SELECT query |
| `table` | string |  | table to show |
| `limit` | integer | `100` | rows (max 5000) |

```sh
opsis sqlite target
```

<a id="pdf"></a>
### `pdf` — PDF

Structure of a PDF: objects, scripts, actions, attached files, links, text, decoded streams.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `objects` · `object` · `scripts` · `urls` · `text` | `"overview"` | view |
| `id` | integer |  | object number |
| `filter` | string |  | regex |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis pdf target --view overview
```

<a id="ole"></a>
### `ole` — Office / OLE2

Office documents (97-2003 and OOXML), MSI: streams, document properties (OLE property sets or OOXML docProps: author, dates, editing time, company, custom properties; those of embedded objects apart), VBA macros with points of attention, embedded objects.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `macros` · `streams` | `"overview"` | view |

```sh
opsis ole target --view overview
```

<a id="windows_artifact"></a>
### `windows_artifact` — System artifacts

LNK shortcut (target times, ID list with long names, times and NTFS references, Unicode local or network path, every extra block: tracker with machine and MAC address, property store…), registry hive, EVTX log, minidump, USN journal; forensic artifacts: NTFS $MFT (full paths, deleted records, $SI and $FN times, timestamp tampering hints, data streams), Recycle Bin ($I, INFO2), jump lists (DestList joined to its shortcuts, property store), ShimCache (SYSTEM hive), Amcache, SRUM; ELF memory dump (core): signal, registers, modules, stack; Apple crash reports (.ips, .crash). Windows times keep their 100-ns fraction.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `as` | `auto` · `lnk` · `registry` · `evtx` · `minidump` · `core` · `usn` · `ips` · `mft` · `recycle` · `jumplist` · `shimcache` · `amcache` · `srum` | `"auto"` | format |
| `key` | string |  | registry key, or EVTX event identifier (whole XML) |
| `value` | string |  | name of a value of the key: whole data |
| `view` | string |  | Amcache: files (default), applications, shortcuts, drivers, driver_packages, devices; SRUM: apps (default), network, connectivity, energy, energy_lt, push, estimator, timeline, or a table name |
| `filter` | string |  | regex |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis windows_artifact target --as auto
```

<a id="gpu"></a>
### `gpu` — GPU code

SPIR-V (disassembly, reconstructed GLSL, entry points, resources), DXBC/DXIL (SM4/SM5 assembly, LLVM code), Metal libraries, CUDA (fatbin, cubin, PTX), AMD HSA; also looks for this content inside a binary.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `code` · `source` | `"overview"` | view: code = disassembly, source = reconstructed GLSL (SPIR-V) or LLVM code (DXIL, Metal) |
| `name` | string |  | entry point (source) |
| `at` | integer |  | offset of embedded content |

```sh
opsis gpu target --view overview
```

<a id="model"></a>
### `model` — AI models

AI models of every common framework, read without running them: PyTorch (.pt, TorchScript, exported program), pickle (scikit-learn, joblib), Keras, TensorFlow, TF Lite, TF.js, ONNX, ONNX Runtime, GGUF, GGML, safetensors, Core ML, XGBoost, LightGBM, CatBoost, PaddlePaddle, Caffe, Caffe2, MXNet, CNTK, ML.NET, Deeplearning4j, ncnn, MNN, RKNN, ExecuTorch, OpenVINO, PMML, Torch7, Darknet, Flax, SentencePiece: architecture, layers, tensors, embedded code, and what loading the file would run. Finds the models stored in an application or an archive.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `layers` · `tensors` · `code` · `source` · `models` | `"overview"` | view (models: those inside an archive; source: a pickle rewritten as Python) |
| `name` | string |  | model inside an archive or an application (view=models lists them) |
| `filter` | string |  | regex |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis model target --view overview
```

## Managed languages

<a id="dotnet"></a>
### `dotnet` — .NET ⭐

.NET assembly: types, methods, decompiled C#, IL, cross-references, resources, P/Invoke, references, search, complete export as C#. xaml: the WPF windows and dictionaries compiled into it, back to XAML, each button with the method it calls. features: enumerations and the code that uses each value, GUIDs, command-line options, settings, registry and environment keys.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `types` · `type` · `methods` · `method` · `xrefs` · `il` · `resources` · `references` · `pinvoke` · `strings` · `search` · `xaml` · `features` · `debug` · `sources` · `export` | `"overview"` | view |
| `name` | string |  | type, method or 0x06… token; document (xaml); list to page (features) |
| `filter` | string |  | regex |
| `out` | string |  | folder (export) |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis dotnet target --view overview
```

<a id="java"></a>
### `java` — Java ⭐

Class, JAR, WAR, DEX or APK: Java source (embedded Vineflower + fallback decompiler), bytecode, search, references, signature, project export.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `classes` · `class` · `methods` · `method` · `bytecode` · `members` · `search` · `xrefs` · `strings` · `signature` · `maven` · `export` | `"overview"` | view |
| `name` | string |  | class, method “Class.method”, or name to look for |
| `filter` | string |  | regex |
| `out` | string |  | folder (export) |
| `max` | integer | `20000` | maximum number of classes (export) |
| `timeout` | integer | `90` | seconds per class |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis java target --view overview
```

<a id="python"></a>
### `python` — Python ⭐

Python bytecode (.pyc 2.7 to 3.14): reconstructed source, disassembly, constants, names; PyInstaller archives.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `source` · `disassemble` · `overview` · `names` · `pyinstaller` | `"source"` | view |
| `name` | string |  | function or class |
| `version` | string |  | force the version, e.g. 3.11 |
| `out` | string |  | folder (PyInstaller extraction) |

```sh
opsis python target --view source
```

<a id="wasm"></a>
### `wasm` — WebAssembly ⭐

WebAssembly module (MVP, SIMD, threads, GC, exceptions): sections, imports, exports, structured pseudo-code, WAT, data, call graph, comparison.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `functions` · `decompile` · `wat` · `imports` · `exports` · `types` · `data` · `strings` · `callers` · `custom` · `compare` · `export` | `"overview"` | view |
| `name` | list of string |  | functions (name, export or index) |
| `filter` | string |  | regex |
| `other` | string |  | second module (compare) |
| `out` | string |  | output file (export) |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis wasm target --view overview
```

<a id="evm"></a>
### `evm` — EVM contracts

Ethereum contract (binary, hexadecimal or JSON bytecode): functions, arguments, mutability, storage, proxy, disassembly, pseudo-code.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `functions` · `disassemble` · `decompile` · `metadata` | `"overview"` | view |
| `name` | string |  | selector (8 hex) or offset |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis evm target --view overview
```

<a id="lua"></a>
### `lua` — Lua

Lua 5.1 to 5.4 and LuaJIT bytecode: pseudo-source, disassembly, constants.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `source` · `disassemble` · `overview` | `"source"` | view |

```sh
opsis lua target --view source
```

<a id="hermes"></a>
### `hermes` — Hermes (React Native)

Hermes bytecode (bundle or APK): functions, pseudo-JavaScript, disassembly, strings, references, export.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `functions` · `decompile` · `disassemble` · `strings` · `xrefs` · `export` | `"overview"` | view |
| `name` | list of string |  | function identifiers or names |
| `filter` | string |  | regex |
| `out` | string |  | file (export) |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis hermes target --view overview
```

<a id="beam"></a>
### `beam` — Erlang / Elixir

BEAM module: exports, imports, code, pseudo-Erlang, kept abstract code, literals.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `functions` · `source` · `asm` · `abstract` · `literals` | `"overview"` | view |
| `name` | string |  | function |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis beam target --view overview
```

<a id="il2cpp"></a>
### `il2cpp` — Unity IL2CPP

global-metadata.dat: classes, methods, fields, strings; with the native binary, attaches the names to the functions (renaming possible).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `classes` · `class` · `methods` · `strings` · `link` | `"overview"` | view |
| `binary` | string |  | libil2cpp.so or GameAssembly.dll (link) |
| `apply` | boolean | `false` | rename the binary's functions |
| `name` | string |  | class |
| `filter` | string |  | regex |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis il2cpp target --view overview
```

<a id="v8cache"></a>
### `v8cache` — V8 code cache

JavaScript compiled by V8 (bytenode .jsc, Node.js, Electron and Chrome code cache): exact V8 version found from its hash, Node.js releases or Chrome version that produced it, length of the source, options, names and strings of the script.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `strings` | `"overview"` | view |
| `filter` | string |  | regex on the strings |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis v8cache target --view overview
```

<a id="dart"></a>
### `dart` — Dart and Flutter

Flutter applications and Dart programs, from the whole package (APK, AAB, IPA…), libapp.so, App.framework/App, or a kernel file (.dill, kernel_blob.bin). Compiled code: exact version of the Dart runtime, build options, packages and libraries it is made of, names of classes and members, every string with its offset (read from the snapshot itself). Debug builds: the original source code (view=source, out= writes the files). The machine code is read with the native tools (functions, decompile).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `packages` · `libraries` · `classes` · `members` · `strings` · `source` | `"overview"` | view |
| `name` | string |  | source: file (end of its address), e.g. main.dart |
| `filter` | string |  | regex |
| `out` | string |  | source: folder to write the files in (must not exist) |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 1000000) |

```sh
opsis dart target --view overview
```

<a id="swf"></a>
### `swf` — Flash SWF

Flash SWF or ABC bytecode: tags, symbols, decompiled ActionScript 3 classes, disassembly, ActionScript 1/2 actions, strings; unpack extracts its images, sounds and data.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `tags` · `classes` · `class` · `disassemble` · `actions` · `strings` · `search` · `export` | `"overview"` | view |
| `name` | string |  | class |
| `filter` | string |  | regex |
| `out` | string |  | folder (export) |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis swf target --view overview
```

<a id="llvm"></a>
### `llvm` — LLVM bitcode

LLVM bitcode (.bc, .llvmbc section of an object or of a Rust rlib, DXIL, Metal AIR): modules, functions with file:line, readable intermediate code, globals, types, metadata.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `modules` · `functions` · `function` · `globals` · `types` · `search` · `export` | `"overview"` | view |
| `name` | string |  | function (name, demangled name or end of name) |
| `module` | string |  | module, if the file contains several |
| `filter` | string |  | regex |
| `out` | string |  | .ll file (export) |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis llvm target --view overview
```

## Rust

<a id="rust_info"></a>
### `rust_info` — Rust identity ⭐

Rust binary: rustc version, crates and versions, cited source files, file:line:column positions, attached functions.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `files` | boolean | `false` | list the source files |
| `locations` | string |  | regex: list the matching panic positions |
| `limit` | integer | `100` | count |

```sh
opsis rust_info target
```

<a id="rust_decompile"></a>
### `rust_decompile` — Decompile to Rust ⭐

Translates native functions into Rust: panic!/assert! with file:line, &str literals, match, labeled loops without goto, atomics, inferred structures. Applies to any native binary.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `func` *(required)* | list of string |  | names, paths or addresses |
| `timeout` | integer | `60` | seconds per function |

```sh
opsis rust_decompile target --func …
```

<a id="rust_functions"></a>
### `rust_functions` — Rust functions

Functions grouped by origin (project, dependency, std), with path and source.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `origin` | `project` · `dependency` · `std` · `unknown` · `all` | `"project"` | origin |
| `filter` | string |  | regex |
| `offset` | integer | `0` | offset |
| `limit` | integer | `100` | count |

```sh
opsis rust_functions target --origin project
```

<a id="rust_project"></a>
### `rust_project` — Rebuild a Cargo project ⏳ ✍️

Decompiles all the project's code into Rust in a new folder: recovered source tree, Cargo.toml with dependencies and versions, report.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `out` *(required)* | string |  | output folder (must not exist) |
| `deps` | boolean | `false` | also include the dependencies |
| `max` | integer | `20000` | maximum number of functions |

```sh
opsis rust_project target --out …
```

## Mobile

<a id="android"></a>
### `android` — Android ⭐

APK, DEX, AXML, ARSC: manifest, permissions, components, verified signatures (v1–v3.1), resources, classes, Java, smali, references, JNI, frameworks.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `manifest` · `signature` · `resources` · `classes` · `class` · `methods` · `method` · `smali` · `search` · `xrefs` · `strings` · `jni` · `files` · `export` | `"overview"` | view |
| `name` | string |  | class, method “Class.method”, resource or file |
| `filter` | string |  | regex |
| `out` | string |  | folder (export) |
| `max` | integer | `20000` | maximum number of classes |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis android target --view overview
```

<a id="ios"></a>
### `ios` — iOS / macOS ⭐

iOS or macOS application (IPA, zipped .app): identity, entitlements, provisioning profile, privacy, URL schemes, network security, libraries, extensions, opening a binary as a target.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `plist` · `entitlements` · `provision` · `privacy` · `urls` · `frameworks` · `extensions` · `files` · `file` · `classes` · `open` | `"overview"` | view |
| `name` | string |  | file, library or extension |
| `filter` | string |  | regex |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `200` | count (min 1, max 200000) |

```sh
opsis ios target --view overview
```

<a id="apple_resources"></a>
### `apple_resources` — Apple resources

Compiled NIB (view tree, texts, connections, classes) and Assets.car catalog (images, colors, sizes, devices); BOM file list.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `objects` | `"overview"` | view |
| `filter` | string |  | regex on the name |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `200` | count (min 1, max 200000) |

```sh
opsis apple_resources target --view overview
```

<a id="harmony"></a>
### `harmony` — HarmonyOS

HarmonyOS and OpenHarmony: applications (HAP, HSP, APP: module, abilities, permissions, libraries), library packages (HAR: version, author, license, dependencies, sources or bytecode) and Ark bytecode .abc (classes, methods, fields, strings), read directly inside the package.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `classes` · `class` · `strings` · `open` | `"overview"` | view |
| `name` | string |  | class, or .abc to open |
| `filter` | string |  | regex |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `200` | count (min 1, max 200000) |

```sh
opsis harmony target --view overview
```

## Web and JavaScript

<a id="har"></a>
### `har` — HTTP / API archive

HAR, mitmproxy, Fiddler (SAZ), qlog (QUIC/HTTP3), OpenAPI/Swagger, AsyncAPI, Postman collection, GraphQL schema, Playwright trace: endpoints, hosts, authentication, actions.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `filter` | string |  | regex |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis har target
```

<a id="js"></a>
### `js` — JavaScript ⭐

Analysis (APIs, URLs, imports, obfuscation), formatting, unbundling (webpack, Metro, Browserify, esbuild, Parcel…), module graph and cycles, functions and calls, source of one function, references to a variable, imports, exports (and their comparison), tracing a text, static deobfuscation without execution, source map, search, comparison, routes (Expo Router, React Router, Vue, Angular, Next.js, HTTP server).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `analyze` · `beautify` · `modules` · `module` · `graph` · `functions` · `function` · `refs` · `imports` · `exports` · `trace` · `deobfuscate` · `sourcemap` · `search` · `compare` · `unbundle` · `routes` | `"analyze"` | view |
| `name` | string |  | module, function, variable (refs), text (trace), or line:column position (sourcemap) |
| `filter` | string |  | regex |
| `other` | string |  | other file (compare) or source map |
| `out` | string |  | output folder or file |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis js target --view analyze
```

<a id="website"></a>
### `website` — Website ⭐ ⏳

Any website, from its address (url=https://…), in the installed browser (render=true, for pages built by their scripts), or from a HAR, saved page, MHTML, WARC, ZIP, Burp, Fiddler or mitmproxy file, or a folder: technologies with version and evidence, files, scripts, network calls and APIs found in the code, original sources (source maps), headers and cookies, links and forms, certificate and DNS. Reads only what the site serves: a login, CAPTCHA or bot protection is named, never bypassed.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `url` | string |  | web address to read (network permission) |
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `dir` | string |  | folder of a saved or built site |
| `view` | `overview` · `technologies` · `resources` · `scripts` · `api` · `sources` · `headers` · `links` · `files` · `certificate` · `open` · `save` | `"overview"` | view |
| `path` | string |  | file of the site (open), or original source to read (sources) |
| `filter` | string |  | regex |
| `out` | string |  | file.har or folder to create (save, sources) |
| `render` | boolean | `false` | open the page in the installed Chrome, Edge or Brave, without a window (exec permission) |
| `pages` | integer | `1` | pages to read, following the links of the site (min 1, max 5000) |
| `files` | integer | `400` | files fetched at most (min 1, max 50000) |
| `mb` | integer | `100` | megabytes fetched at most (min 1, max 1500) |
| `timeout` | integer | `20` | seconds per request (min 1, max 300) |
| `images` | boolean | `false` | fetch the images too |
| `agent` | string |  | User-Agent to send |
| `refresh` | boolean | `false` | read the site again |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `200` | count (min 1, max 200000) |

```sh
opsis website target
```

## Network and protocols

<a id="endpoints"></a>
### `endpoints` — Endpoints

Addresses, hosts and API paths found in the target (any format, archives included); with a HAR capture, compares what is planned with what was observed.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `filter` | string |  | regex |
| `capture` | string |  | HAR file to compare |
| `limit` | integer | `200` | count |

```sh
opsis endpoints target
```

<a id="pcap"></a>
### `pcap` — Network capture ⭐

pcap/pcapng: conversations, packets, DNS, TLS (SNI, ALPN, negotiated version, JA3, JA3S and JA4 fingerprints of clients and servers, reassembled handshakes; QUIC v1 and v2: ClientHello read from Initial packets, JA4 “q” fingerprint; group=true: one row per client), HTTP, content of a reassembled stream, extraction of HTTP objects.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `flows` · `packets` · `dns` · `tls` · `http` · `stream` | `"overview"` | view |
| `flow` | string |  | flow (“flow” column) |
| `filter` | string |  | regex |
| `as` | `text` · `hex` | `"text"` | stream display |
| `raw` | boolean | `false` | view=tls: full JA3, JA3S and JA4 strings (readable form) |
| `group` | boolean | `false` | view=tls: one row per JA4 fingerprint (connections grouped) |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis pcap target --view overview
```

<a id="signal"></a>
### `signal` — Logic signals

Logic analyzer capture (sigrok .sr, VCD, CSV, raw): channels, rates, and decoding of UART, Modbus, MIDI, LIN, DMX512, I²C, SPI, SPI flash, SD card, 1-Wire, JTAG, SWD, CAN, DHT, NEC/RC-5 infrared, PS/2, MDIO, I²S, TDM, PWM, WS2812, parallel bus, USB, USB Power Delivery, CAN FD, FlexRay, SENT, J1850, HDMI-CEC, S/PDIF, AC97, DALI, DCC, DCF77, Qi, every usual infrared and 433 MHz remote, Wiegand, EM4100, NFC, smart cards, ARM SWO, AVR ISP and PDI, STM8 SWIM, GPIB, LPC and more (decoder=list). Finds the protocol, the lanes and the rates by itself (decoder=auto); analog captures are read too.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `decoder` | `none` · `auto` · `list` · `uart` · `modbus` · `midi` · `lin` · `dmx512` · `i2c` · `spi` · `spiflash` · `sdcard` · `onewire` · `jtag` · `swd` · `can` · `dht` · `ir_nec` · `ir_rc5` · `ps2` · `mdio` · `i2s` · `pwm` · `ws2812` · `parallel` · `usb` · `cec` · `dcf77` · `dcc` · `dali` · `sent` · `em4100` · `spdif` · `usb_pd` · `j1850` · `qi` · `infrared` · `ook` · `wiegand` · `sd` · `microwire` · `tdm` · `quadrature` · `gpib` · `lpc` · `avr_isp` · `ac97` · `flexray` · `swim` · `sht` · `sle4442` · `step_dir` · `xy2_100` · `nfc` · `sdq` · `oregon` · `swo` · `pdi` · `caliper` · `seven_segments` · `signature` · `nrf24` · `maple` | `"none"` | protocol (auto: found from the lanes and checked by decoding) |
| `rate` | number |  | samples per second (raw capture or capture without a rate) |
| `channels` | integer | `8` | channels (raw capture) |
| `rx` | string |  | single channel (UART, CAN, 1-Wire, DHT, infrared, PWM…); without it, every lane that changes |
| `baud` | integer |  | rate (otherwise guessed) |
| `data_baud` | integer |  | CAN FD: data rate |
| `bits` | integer |  | bits per word |
| `parity` | `auto` · `none` · `even` · `odd` | `"auto"` | parity |
| `invert` | boolean |  | inverted signal (otherwise guessed) |
| `scl` | string |  | I²C: clock |
| `sda` | string |  | I²C: data |
| `clk` | string |  | clock (SPI, SWD, PS/2, MDIO, I²S, parallel…) |
| `a` | string |  | first lane of a pair (encoder A, Wiegand D0, step) |
| `b` | string |  | second lane of a pair (encoder B, Wiegand D1, direction) |
| `mosi` | string |  | SPI: MOSI |
| `miso` | string |  | SPI: MISO |
| `cs` | string |  | SPI: chip select |
| `mode` | integer |  | SPI: mode 0 to 3 (otherwise found) (min 0, max 3) |
| `lsb` | boolean | `false` | SPI: least significant bit first |
| `cs_high` | boolean |  | SPI: chip select active high (otherwise found) |
| `tck` | string |  | JTAG |
| `tms` | string |  | JTAG |
| `tdi` | string |  | JTAG |
| `tdo` | string |  | JTAG |
| `data` | string |  | data (SWD, PS/2, MDIO, I²S, SD: CMD) |
| `ws` | string |  | word select or synchronization (I²S, TDM, AC97) |
| `lines` | list of string |  | parallel bus: channels, bit 0 first |
| `dp` | string |  | USB D+ |
| `dm` | string |  | USB D- |
| `speed` | `auto` · `low` · `full` | `"auto"` | USB |
| `transfers` | boolean | `true` | I²C, SPI: group by transaction |
| `out` | string |  | writes the decoded bytes (or the content read from the flash) into a new file |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `200` | count (min 1, max 200000) |

```sh
opsis signal target --decoder none
```

<a id="protobuf_schemas"></a>
### `protobuf_schemas` — Protobuf schemas

Recovers the original .proto files (FileDescriptorProto) from any binary, APK, JAR or Go/C++/Python archive, and writes them back out.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `out` | string |  | output folder (must not exist) |
| `filter` | string |  | regex on the name |

```sh
opsis protobuf_schemas target
```

## Firmware

<a id="firmware"></a>
### `firmware` — Firmware structures

Firmware-specific structures, recognized automatically: ARM M-profile vector table (initial stack, exceptions according to the v6-M to v8.1-M profile, external interrupts, Thumb bit, shared stubs; interrupt names taken from a CMSIS-SVD file) or RISC-V (mtvec slots: JAL, C.J, AUIPC+JALR); ESP-IDF NVS partition (pages, verified CRCs, namespaces, integers, strings, v1 and v2 blobs reassembled, encrypted pages reported); Qualcomm MBN v3, v5, v6, v7 image (hash segment: hash of each segment recomputed, certificate chains and OU fields); Apple Image4 container (IM4P: type, compression, encryption; IM4M: device, ECID, image hashes, certificates; IM4R); uClinux bFLT executable; ESP32/ESP8266 application or bootloader image (chip, segments and memory areas, checksum and SHA-256 verified, version, project and ESP-IDF of the application descriptor). Nothing is executed or decrypted.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `auto` · `vectors` · `riscv` · `nvs` · `mbn` · `img4` · `bflt` · `esp` | `"auto"` | structure |
| `base` | string |  | load address of the image (vectors: otherwise inferred) |
| `offset` | string |  | offset of the vector table in the file (0 by default) |
| `profile` | `auto` · `v6m` · `v7m` · `v8m-base` · `v8m-main` | `"auto"` | ARM M profile (exception names) |
| `svd` | string |  | CMSIS-SVD file: interrupt names |
| `slots` | integer | `64` | RISC-V slots read at most (min 1, max 4096) |

```sh
opsis firmware target --view auto
```

<a id="hardware"></a>
### `hardware` — Hardware access

What code does to the machine, for any processor. Firmware: the chip is recognized from the addresses the program uses and its interrupt table (287 families: STM32, nRF, SAM, RP2040, ESP32, Kinetis, i.MX RT, AVR, MSP430, PIC, dsPIC, 8051…, also PC, consoles, HCS12; or any CMSIS-SVD file), then every register read, written or tested at a fixed address gets its name and the bits concerned (“RCC->CR |= 0x10000, HSEON=1”), addresses followed through calls. Drivers, kernels, boot code and applications: privileged and system instructions (control registers, MSRs, I/O ports, coprocessors, traps, hypervisor and secure-world calls, interrupt masks, sleep). Views: overview (chip, facts such as flash unlocked, watchdog, debugger check, reset; peripherals with their role), registers, accesses, instructions, vectors (interrupt handlers), chips (the table itself: registers and bits of a chip, even without a file). The names then appear in decompile, disassemble, xrefs and address.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `registers` · `accesses` · `instructions` · `vectors` · `chips` | `"overview"` | view |
| `func` | string |  | only this function |
| `at` | string |  | one register, by name or address: RCC->CR, PORTB, 0x40023800 |
| `chip` | string |  | use this chip (stm32f407, atmega328p…; remembered for this file; auto: recognize it again) |
| `svd` | string |  | CMSIS-SVD file that describes the chip (remembered for this file) |
| `filter` | string |  | regex |
| `all` | boolean | `false` | also what is ordinary: atomics and barriers, reads that prepare a write, unused interrupts, unnamed addresses outside the peripherals |
| `seconds` | integer | `60` | time allowed to go through the whole program (min 1, max 3600) |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 100000) |

```sh
opsis hardware target --view overview
```

<a id="scan_embedded"></a>
### `scan_embedded` — Embedded content ⭐

Looks for files and file systems hidden in a binary or a firmware (binwalk style), with an entropy map.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `entropy` | boolean | `false` | entropy map |
| `nested` | boolean | `false` | also search inside the content found |
| `max` | integer | `2000` | maximum number of contents found (min 1) |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis scan_embedded target
```

<a id="extract_firmware"></a>
### `extract_firmware` — Extract a firmware ⭐ ⏳ ✍️

Recursive extraction of a firmware, a disk image or an archive: file systems, partitions, embedded content, each nested content opened in turn (documents, application packages and media are extracted as files, not opened); everything left out is counted.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `out` *(required)* | string |  | output folder (must not exist) |
| `password` | string |  | password of encrypted archives |
| `max` | integer | `400` | maximum number of extractions (min 1) |

```sh
opsis extract_firmware target --out …
```

<a id="uefi"></a>
### `uefi` — UEFI

UEFI firmware: volumes, PEI/DXE/SMM modules, dependencies, NVRAM variables; open a module as a target.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `modules` · `nvram` · `open` | `"overview"` | view |
| `name` | string |  | module (open) |
| `filter` | string |  | regex |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis uefi target --view overview
```

<a id="linux_kernel"></a>
### `linux_kernel` — Linux kernel

Linux kernel of any image: vmlinuz (bzImage, zImage, EFI zboot), vmlinux, ARM64 and RISC-V Image, uImage, boot.img, or the kernel inside a firmware or a disk. Decompressed (gzip, xz, zstd, lz4, lzo, lzma, bzip2), version, compiler, configuration (IKCONFIG), protections, and symbol table rebuilt from the image alone (kallsyms, else exported symbols); view=open analyzes it as code, with its names; view=modules lists the drivers of a package or an image. Modules (.ko, .ko.xz, .ko.zst, .ko.gz): parameters, devices, exports, versions, signature.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `view` | `overview` · `modules` · `config` · `symbols` · `open` | `"overview"` | view |
| `filter` | string |  | regex (options, symbols, modules) |
| `offset` | integer | `0` | offset (min 0) |
| `limit` | integer | `100` | count (min 1, max 200000) |

```sh
opsis linux_kernel target --view overview
```

## Execution and devices

<a id="console"></a>
### `console` — Interactive console 🔒 exec

Persistent session with a debugger or a command-line tool (gdb, lldb, cdb, rizin, radare2, frida, adb shell…): start, send, read, list, close.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `action` | `start` · `send` · `read` · `list` · `close` | `"list"` | action |
| `tool` | string |  | catalog program (start) |
| `program` | string |  | another executable of the same program |
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `args` | list of string |  | arguments ({in} = target); otherwise the default ones |
| `id` | string |  | session (send, read, close) |
| `command` | string |  | command to send |
| `wait` | integer | `1500` | wait in ms after the last output |

```sh
opsis console target --action list
```

<a id="browser"></a>
### `browser` — Browser and Electron 🔒 network

Observes or drives a running Chrome, Edge, Electron or Node.js (DevTools protocol, local port): pages, scripts, network, HAR export, console, storage, listeners, coverage, screenshot, scenario of steps, WebMCP tools, environment, modules, matching against files, evaluation.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `port` | integer | `9222` | debugging port |
| `action` | `pages` · `inspect` · `observe` · `har` · `scenario` · `coverage` · `listeners` · `screenshot` · `source` · `storage` · `webmcp` · `environment` · `modules` · `reconcile` · `eval` | `"pages"` | action |
| `page` | string |  | page: identifier, title or address |
| `seconds` | integer | `8` | observation time (min 1, max 300) |
| `reload` | boolean | `false` | reload the page (observe, har) |
| `bodies` | boolean | `false` | keep response bodies (har) |
| `steps` | value |  | scenario: steps, e.g. [{"do":"goto","url":"…"},{"do":"click","selector":"#ok"},{"do":"snapshot"}] — goto url \| click selector \| type selector text \| press key \| select selector value \| wait ms \| wait_for selector \| scroll y \| hover selector \| snapshot \| screenshot \| assert selector\|text |
| `selector` | string | `"document"` | CSS selector (listeners) |
| `match` | string | `"."` | regex on the script URL (source, reconcile) |
| `dir` | string |  | folder of the expected files (reconcile) |
| `expression` | string |  | JavaScript expression (eval) |
| `out` | string |  | folder (source) or file to create (har, environment, scenario: HAR) |
| `full` | boolean | `false` | whole page (screenshot) |

```sh
opsis browser --action pages
```

<a id="device"></a>
### `device` — Android device 🔒 device

Android device through adb: list, identity, properties, applications, components, files (list, pull, push), processes, services, features, screen, window, UI, settings, log, full bug report, screenshot, install, uninstall, start, stop, command.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `action` | `list` · `client` · `info` · `props` · `packages` · `package` · `resolve` · `pull_apk` · `ls` · `pull` · `push` · `ps` · `features` · `services` · `display` · `window` · `ui` · `setting` · `logcat` · `bugreport` · `screenshot` · `install` · `uninstall` · `start` · `activity` · `stop` · `shell` | `"list"` | action |
| `serial` | string |  | device |
| `name` | string |  | package |
| `filter` | string |  | filter |
| `path` | string |  | path on the device (ls, pull, push) |
| `file` | string |  | local file (push, install) |
| `out` | string |  | folder (pull_apk) or file to create (pull, bugreport) |
| `component` | string |  | activity “package/.Class” (activity) |
| `intent` | string |  | intent action (activity, resolve), e.g. android.intent.action.VIEW |
| `data` | string |  | data URI passed along (activity, resolve) |
| `space` | `system` · `secure` · `global` | `"global"` | settings namespace (setting) |
| `key` | string |  | setting (setting); all of them if missing |
| `command` | string |  | command (shell) |
| `lines` | integer | `300` | log lines |
| `reinstall` | boolean | `false` | replace if present (install) |
| `keep` | boolean | `false` | keep the data (uninstall) |

```sh
opsis device --action list
```

<a id="process"></a>
### `process` — Processes

Local processes: list, loaded modules; windows, ui and ui_action observe or drive the interface of a Windows program (UI Automation); run starts a program and records output, code and duration, capture saves that record, compare sets two records side by side.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `action` | `list` · `modules` · `run` · `capture` · `compare` · `windows` · `ui` · `ui_action` | `"list"` | action |
| `filter` | string |  | name (list, ui: regex) |
| `pid` | integer |  | process (modules, ui) |
| `title` | string |  | window title (ui) |
| `id` | string |  | AutomationId (ui_action) |
| `name` | string |  | element name (ui_action) |
| `value` | string |  | value to type (ui_action); otherwise the element is invoked |
| `wait` | integer |  | milliseconds: watch for changes (ui) or wait for the effect (ui_action) (min 0, max 60000) |
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `args` | list of string |  | arguments (run, capture) |
| `input` | string |  | text sent to standard input (run, capture) |
| `cwd` | string |  | working folder (run, capture) |
| `timeout` | integer | `60` | seconds (run, capture) |
| `out` | string |  | JSON file to create (capture) |
| `other` | string |  | second record (compare); the first one is “out” |

```sh
opsis process target --action list
```

## External tools

<a id="external"></a>
### `external` — External programs

Catalog of 84 reverse engineering programs (Ghidra, IDA, rizin, x64dbg, Frida, jadx, Wireshark, Volatility…): presence, built-in equivalent, install command.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `filter` | string |  | name, category or keyword |
| `installed` | boolean | `false` | only the installed ones |
| `tool` | string |  | details of one program |

```sh
opsis external
```

<a id="external_install"></a>
### `external_install` — Install a program ⏳ ✍️ 🔒 exec

Installs a catalog program through the package manager. Without confirm=true, only shows the command.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `tool` *(required)* | string |  | catalog identifier |
| `confirm` | boolean | `false` | really run the installation |

```sh
opsis external_install --tool …
```

<a id="external_run"></a>
### `external_run` — Run an external program ⏳ 🔒 exec

Runs a catalog program on the target, with a ready template (preset) or arguments ({in} = target, {out} = output folder). No shell.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `tool` *(required)* | string |  | catalog identifier |
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `preset` | string |  | argument template (see external tool=…) |
| `args` | list of string |  | arguments |
| `program` | string |  | another executable of the same program, e.g. frida-ps |
| `out` | string |  | output folder or file |
| `timeout` | integer | `300` | seconds |

```sh
opsis external_run target --tool …
```

<a id="federate"></a>
### `federate` — MCP federation

Mounts other MCP servers (original REA, IDA, Chrome DevTools, Playwright…): presets, add, list, tools, call, remove, close.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `action` | `presets` · `list` · `add` · `remove` · `tools` · `call` · `close` | `"list"` | action |
| `server` | string |  | server name |
| `command` | string |  | command (add) |
| `args` | list of string |  | command arguments (add) |
| `url` | string |  | HTTP address (add) |
| `tool` | string |  | remote tool (call) |
| `input` | value |  | remote tool arguments (call) |
| `filter` | string |  | filter (tools) |
| `schema` | boolean | `false` | show the parameters (tools) |
| `timeout` | integer | `300` | seconds |

```sh
opsis federate --action list
```

## Automation

<a id="appgraph"></a>
### `appgraph` — Application graph

Overview as a Mermaid graph: Android components and JNI libraries, iOS extensions and frameworks, .NET references, Java packages, JavaScript modules, native libraries, UEFI services.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `limit` | integer | `80` | nodes |

```sh
opsis appgraph target
```

<a id="report"></a>
### `report` — Full report ⭐ ⏳

Complete automatic analysis: identity, structure, protections, compiler, symbols, functions, capabilities, cryptography, strings, annotations. Text, Markdown or standalone HTML page (out).

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `format` | `text` · `markdown` · `html` · `json` | `"text"` | format |
| `out` | string |  | output file (must not exist) |
| `sections` | list of string |  | sections to keep |

```sh
opsis report target --format text
```

<a id="batch"></a>
### `batch` — Batch processing ⏳

Applies a tool to every file of a folder (optional filter) and gathers the results.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `path` *(required)* | string |  | folder |
| `tool` *(required)* | string |  | tool |
| `args` | value |  | tool arguments |
| `filter` | string |  | regex on the path |
| `max` | integer | `200` | maximum number of files (max 10000) |
| `chars` | integer | `600` | characters kept per file |

```sh
opsis batch --path … --tool …
```

<a id="job"></a>
### `job` — Background job

Runs a long tool in the background (start), follows its progress (status), reads the result (result), cancels it (cancel) or lists the jobs.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `action` | `start` · `status` · `result` · `cancel` · `list` | `"list"` | action |
| `tool` | string |  | tool (start) |
| `args` | value |  | arguments (start) |
| `id` | string |  | job |
| `wait` | integer | `0` | seconds to wait (status, result) (max 300) |

```sh
opsis job --action list
```

<a id="explain"></a>
### `explain` — Plain-language explanation ⭐ ⏳

Explains a file in plain language, for a non-specialist: what it is, who signed it, what it can do (and the matching MITRE ATT&CK techniques), who it talks to, what it embeds, which protections it lacks, and an attention level justified by named clues (never a proof). Programs for every system, Android applications, scripts, archives.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |

```sh
opsis explain target
```

<a id="guide"></a>
### `guide` — How to proceed

What to do with this target: the recommended sequence of tools for its type.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |

```sh
opsis guide target
```

<a id="check"></a>
### `check` — Check expectations

Checks a list of expectations: each runs a tool (or reads back a piece of evidence) and compares a field of its result. E.g. [{"tool":"hardening","field":"PIE","op":"=","value":true}]. Operations: = != > >= < <= contains absent regex exists missing.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `checks` | value |  | JSON list of expectations {name, tool, args, evidence, field, op, value} |
| `path` | string |  | JSON file containing this list |

```sh
opsis check target
```

## Knowledge

<a id="evidence"></a>
### `evidence` — Evidence ⭐

Reads back a piece of evidence (ev_…) in chunks, or lists the target's evidence.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `id` | string |  | ev_… identifier |
| `offset` | integer | `0` | offset in characters |
| `size` | integer | `24000` | characters |
| `tool` | string |  | filter by tool |
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `limit` | integer | `40` | count |

```sh
opsis evidence target
```

<a id="evidence_export"></a>
### `evidence_export` — Export the evidence ✍️

Writes a JSON export of all the evidence, annotations and questions of the target.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `path` *(required)* | string |  | output file |

```sh
opsis evidence_export target --path …
```

<a id="unknown"></a>
### `unknown` — Open questions ⭐

Register of unresolved questions: add, resolve, list.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `add` | string |  | new question |
| `id` | integer |  | question to update |
| `status` | `open` · `resolved` · `abandoned` |  | new state |
| `resolution` | string |  | answer |
| `evidence` | string |  | ev_… evidence |

```sh
opsis unknown target
```

<a id="progress"></a>
### `progress` — Progress

Where the analysis of the target stands: functions named, commented, typed, evidence collected, open questions, largest functions still anonymous.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `limit` | integer | `15` | functions suggested |

```sh
opsis progress target
```

<a id="evidence_import"></a>
### `evidence_import` — Import evidence ✍️

Reads back a JSON export produced by evidence_export (same target, recognized by its hash): annotations, questions and evidence.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `path` *(required)* | string |  | JSON file |

```sh
opsis evidence_import target --path …
```

<a id="forget"></a>
### `forget` — Erase knowledge ✍️

Erases from the local database the evidence, annotations, questions, signatures or caches of a target (or of all targets). Without confirm=true, only shows what would be erased. The target itself is never touched.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | string |  | target: path, identifier (t1), name or hash; the current target by default |
| `what` | `evidence` · `notes` · `unknowns` · `signatures` · `cache` · `all` | `"evidence"` | what to erase |
| `everything` | boolean | `false` | all targets |
| `older_days` | integer |  | only what is older than n days (evidence, cache, questions, annotations) |
| `confirm` | boolean | `false` | erase for good |

```sh
opsis forget target --what evidence
```

<a id="evidence_compare"></a>
### `evidence_compare` — Compare two evidence exports

Compares two exports written by evidence_export: common evidence, added, removed or with a changed result, annotations and questions.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `first` *(required)* | string |  | first JSON export |
| `second` *(required)* | string |  | second JSON export |
| `limit` | integer | `100` | count |

```sh
opsis evidence_compare --first … --second …
```
