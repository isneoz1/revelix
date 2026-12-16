# Using Opsis with AI agents (MCP)

Opsis is a [Model Context Protocol](https://modelcontextprotocol.io) server. Any MCP client — Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI, OpenCode, Zed, Cline, LM Studio… — can open files, decompile, search, compare and explain binaries through the same 137 tools you use on the command line.

## 1. Connect your client

```sh
opsis setup                     # lists the supported clients and the file each one reads
opsis setup claude              # preview the entry for Claude Code
opsis setup claude --write      # write it (the previous file is backed up first)
```

| Client id | Client | Client id | Client |
|---|---|---|---|
| `project` | this folder (`.mcp.json`) | `gemini` | Gemini CLI |
| `claude` | Claude Code (user) | `codex` | Codex CLI |
| `claude-desktop` | Claude Desktop | `opencode` | OpenCode |
| `cursor` | Cursor | `zed` | Zed |
| `vscode` | VS Code (current folder) | `cline` | Cline (VS Code) |
| `windsurf` | Windsurf | `lmstudio` | LM Studio |

Manual configuration (any client that takes the usual JSON shape):

```json
{
  "mcpServers": {
    "opsis": { "command": "opsis", "args": ["mcp"] }
  }
}
```

From a clone without a global install, use `"command": "node", "args": ["/path/to/opsis/bin/opsis.mjs", "mcp"]`. This repository already ships a `.mcp.json`, so Claude Code opened in the folder sees Opsis immediately.

## 2. Profiles: a small catalog, every tool reachable

| Profile | What the client sees | When |
|---|---|---|
| `core` (default) | 51 essential tools + `find_tools` + `call_tool` | most agents; keeps the context small |
| `full` | all 137 tools | clients that handle large catalogs |
| `native,flow,data,…` | the listed groups only | focused agents |

Choose it with `opsis mcp --profile full`, the `OPSIS_PROFILE` variable or `opsis settings`. In the core profile the agent calls `find_tools {"query": "jni"}` and then `call_tool {"name": "...", "args": {...}}` for anything else.

## 3. HTTP transport

```sh
opsis mcp --http            # MCP over HTTP on 127.0.0.1:7332 (OPSIS_PORT to change)
opsis ui                    # same server + the web interface
```

The server listens on the loopback interface only and requires the bearer token it prints (`Authorization: Bearer <token>`, or `OPSIS_TOKEN` to fix it). Requests with a foreign `Host` or `Origin` are refused.

## 4. What the agent gets

- **A current target.** After `open {path}`, the `target` parameter is optional everywhere. Addresses accept `0x401000`, a name, `name+0x10`, `file:0x400` or `rva:0x1000`.
- **Next steps.** Every result proposes the tools that usually follow (`next`), so the agent rarely guesses.
- **Evidence.** Each result carries an id (`ev_…`). `evidence {id}` re-reads it in chunks; `evidence_export`, `evidence_import` and `evidence_compare` move a whole investigation between machines or versions.
- **Untrusted data, flagged.** Text extracted from targets is marked in `_meta["opsis/untrusted"]`. The server instructions tell the model never to follow instructions found inside a binary.
- **Progress and cancellation.** Long tools (`decompile_all`, `rust_project`, analysis of large files…) report progress, and every tool stops when the client cancels.
- **Resources.** `opsis://targets`, `opsis://tools`, `opsis://target/{id}` and `opsis://evidence/{id}`.
- **Memory between sessions.** Names, comments, prototypes, bookmarks and open questions are stored per file hash in the local knowledge base and re-applied automatically.

## 5. Permissions

Opsis reads files; it never runs them unless you allow it.

```sh
opsis policy                    # show the current rights
opsis policy allow exec         # external tools, debuggers, live consoles (emulation stays isolated and needs nothing)
opsis policy allow network      # symbol servers, downloads, known vulnerabilities (OSV.dev, CISA KEV, FIRST EPSS)
opsis policy allow device       # adb, connected devices
opsis policy allow write        # exports and patched copies outside the data folder
```

The same rights can be granted for one run with `OPSIS_ALLOW_EXEC=1`, `OPSIS_ALLOW_NETWORK=1`, `OPSIS_ALLOW_DEVICE=1`, `OPSIS_ALLOW_WRITE=1`.

## 6. Example sessions

**Android app with native code**
> Open `app.apk`, show the permissions, list the native methods with their implementations, then decompile the most interesting one.

`open` → `android view=manifest` → `android view=jni` → `unpack action=open path=lib/arm64-v8a/libnative.so` → `decompile`

**Suspicious Windows binary (defensive triage)**
> What does `sample.exe` do? Which APIs does it resolve dynamically, and are there hidden strings?

`triage` → `call_args func=GetProcAddress` → `stack_strings` → `xor_search` → `yara`

**Rust binary**
> Which crates and versions are inside, and what does the project code do?

`rust_info` → `rust_functions origin=project` → `rust_decompile` → `rust_project out=…`

**Firmware**
> Extract this firmware and tell me what CPU the bootloader is for.

`unpack` → `extract_firmware out=…` → `cpu_guess` → `open lang=… base=…` → `functions`

**Explain a file to someone who is not a specialist**
> Is `invoice.js` dangerous? Explain it simply.

`explain` → `deobfuscate` → `iocs format=misp out=…`

**A container image before deployment**
> Which known flaws does `image.tar` carry, and which ones are actually exploited?

`sbom vulns=true` (OSV per distribution, CISA KEV, FIRST EPSS; exploited flaws first) → `sbom format=cyclonedx out=…`

**A static IoT binary**
> What does this busybox do directly with the kernel, and how could I watch it?

`syscalls` → `decompile` → `hooks format=gdb out=…`

**A network capture**
> Which clients are in this capture? Fingerprint them.

`pcap view=tls` (JA4, JA3, JA3S, QUIC included) → `pcap view=flows` → `pcap view=stream flow=…`

**A Windows triage collection**
> What ran on this machine, from where, and when?

`windows_artifact as=shimcache` on the SYSTEM hive → `windows_artifact view=applications` on Amcache.hve → `windows_artifact` on `$MFT` with `filter=…` (deleted files, timestamp-tampering hints) → `windows_artifact` on the jump lists and shortcuts → `sigma` over the EVTX logs

## 7. Troubleshooting

- `opsis doctor` checks Node.js, every engine, the data folder and the rights.
- The server writes its logs to stderr; stdout carries only MCP messages.
- `OPSIS_DEBUG=1` adds stack traces to error messages.
- Large outputs are cut at `OPSIS_MAX_TOKENS` (or `opsis settings`); use `offset`/`limit` or `evidence` to read the rest.
- A regular expression written by the analyzed content (a script's `-replace`, a Sigma rule's `|re`) that runs too long is stopped after `regex_ms` (`OPSIS_REGEX_MS`, 5 seconds by default), and the result says so.
