# Contributing to Opsis

Thank you for helping! Bug reports with a sample file, new format readers, decompiler improvements, translations and documentation are all welcome.

## Set up

```sh
git clone https://github.com/isneoz1/opsis && cd opsis
npm install
npm run typecheck      # TypeScript, no emit
npm test               # the automated test suite (a few minutes)
node bin/opsis.mjs doctor
```

Node.js 22.18 or newer runs the TypeScript sources directly; `npm run build` only produces the faster `dist/` bundle.

## Project layout

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). In short: tools live in `src/tools/def-*.ts`, readers in `src/formats`, `src/archive`, `src/managed`, `src/mobile`, `src/native`, and the front ends in `src/mcp`, `src/cli`, `src/ui`.

## Adding a tool

1. Pick the file of its group in `src/tools/` (or create one and register it in `src/app.ts`).
2. Declare it once — name, group, title, description, input schema (`t.str`, `t.int`, `t.req`, `t.oneOf`…), `run`:

   ```ts
   { name: 'my_tool', group: 'data', title: 'My tool', desc: 'What it does, in one sentence.',
     input: { target: TARGET, limit: t.int('results', { def: 50 }) },
     run: (a, c) => { const x = c.target(); return { data: … , next: ['decompile'] }; } }
   ```

   It is immediately available over MCP, on the command line (`opsis my_tool file --limit 10`) and in the web UI.
3. Add a test in `tests/` with a small synthetic file (see the helpers in `tests/helpers.ts`: ELF/DEX/ZIP builders).
4. Run `npm run docs` to refresh [docs/REFERENCE.md](docs/REFERENCE.md), [docs/TOOLS.md](docs/TOOLS.md) and the translated READMEs.

Guidelines: no new heavy runtime dependency (no Java, no Python, no native addons); bounds-check every read on untrusted data; give clear error messages; keep tool output compact (AI clients pay for every token).

## Quality checks

The numbers in the README come from these tools (all in `scripts/dev/`, run from the repository root):

| Check | Command |
|---|---|
| Hostile data for every recognized type | `node --max-old-space-size=1200 scripts/dev/typefuzz.ts <seed> <rounds>` |
| Damaged files passed to tools | `node scripts/dev/toolfuzz.ts <seed> <rounds> "file=>tool:view:{json}"` |
| Archive and format readers under mutation | `node scripts/dev/fuzz2.ts <seed> <folder>` · `node scripts/dev/fuzz3.ts <seed> <rounds> <folder>` |
| Decompiler losses (calls, fields, strings that must appear in the output) | `node scripts/dev/loss.ts java\|wasm\|hermes\|beam\|py <examples> <files…>` · `node scripts/dev/netloss.ts <examples> <assemblies…>` |
| Native decompilation errors and warnings | `node scripts/dev/errstat.mjs <binary>` |
| Analysis coverage | `node scripts/dev/anstat.mjs <binaries…>` |
| Rust verification levels | `node scripts/dev/ruststat.mjs <binary>` |
| MCP protocol end to end | `node scripts/dev/mcptest.mjs` |
| Property-based tests (fast-check: identification, Mach-O mutations, transform round trips, rendering, version order, API hashes) | `node --test tests/properties.test.ts` |
| Code signatures, SBOM, API hashes, ATT&CK | `node --test tests/trust.test.ts` — reference signatures made once with OpenSSL (kernel modules, JAR, APK v2 with verity, a Windows catalog), Authenticode and Apple signatures on real files from `OPSIS_SAMPLES`, OSV.dev answers replayed |
| Whole-system inventories, OSV per distribution, KEV and EPSS | `node --test tests/systems.test.ts` — Debian, Alpine and Rocky systems, docker and OCI images, a `.deb` and an RPM SQLite database built in the test; rpm's own version-comparison cases; OSV, CISA and FIRST answers replayed |
| System calls, observation scripts, explanation, MISP, TLS fingerprints, QUIC | `node --test tests/behavior.test.ts` — the JA4 specification examples, the JA3 README example, RFC 9001 Appendix A keys and packet |
| Console ROMs, GPU and media assets, LabVIEW, deno compile, audit logs, macOS packages, UEFI Secure Boot, folder diff, routes, YARA counts | `node --test tests/formats24.test.ts` — fixtures built from the specifications (an N64 IPL3 forged to a known CIC, a CRC pair computed independently, NDS FNT/FAT trees, KTX/KTX2, GLB, Bink, XMA2, Opus, RSRC, Deno 2 data section, xar with a cpio payload) |
| Firmware, Mach-O function starts, PE overlay and unwind chains, .deb/.vsix/OCI reports | `node --test tests/firmware24.test.ts` |
| Packed applications and installers: Bun (seven layouts), pkg, nexe, Node.js SEA, .NET single-file, AutoIt, AutoHotkey, Inno Setup, WiX Burn, Delphi forms, .NET resources, OneNote, PS2EXE, EMF/WMF; identification and triage regressions | `node --test tests/packed25.test.ts` — fixtures built from each packer's own source code (Bun module tables with uninitialized padding, pkg preludes of both generations, AutoIt containers encrypted with the reimplemented generators and checked against the MT19937 reference values, Inno Setup blocks with chunk CRCs) |
| Sigma rules: wildcards, every modifier (windash, base64offset…), conditions, pySigma pipelines, missing sources and fields, every log reader | `node --test tests/sigma.test.ts` — events built from the public specifications and formats |
| Windows forensics: $MFT, Recycle Bin, jump lists, AppCompatCache and ShimCache, Amcache, SRUM, shortcuts, property stores, OLE and Office Open XML document properties | `node --test tests/dfir.test.ts tests/lnk.test.ts tests/propstore.test.ts` — fixtures built from the published formats; on a Windows machine's own shortcuts, jump lists and Recycle Bin: `node scripts/dev/dfirstat.ts` (counts only: no name, path or identifier is printed) |
| E-mail: messages and their route, mbox, Outlook MSG, TNEF (winmail.dat), compressed RTF | `node --test tests/email.test.ts` — the MS-OXRTFCP specification example |
| Regular-expression guard: V8's linear-time fallback, time budgets in the JavaScript interpreter, PowerShell `-replace` and Sigma | `node --test tests/guard.test.ts` |
| Walks that drop nothing in silence: links, loops, depth, special files, damaged chains and partition tables, extraction bounds | `node --test tests/walkers.test.ts` — romfs, cramfs, FAT12, exFAT, ext2, ISO 9660, OLE, ASAR, Minix, JFFS2 and MBR images built in the test |
| Public pages: version, date, figures, links, anchors, images, shared image | `node --test tests/docs.test.ts` — after adding a tool or a test: `npm run figures` (recomputes every figure and rewrites it everywhere), then `npm run docs` and `npm run social` |
| WPF documents, handlers, feature inventory, protobuf of a .NET assembly | `node --test tests/dotnet.test.ts` — a small assembly compiled from the source kept in `scripts/dev/netfixture.ts`, with a document written byte by byte (`tests/baml.ts`) |
| Web sites: pages, scripts, technologies, refusals, saved captures | `node --test tests/web.test.ts` — a local server built in the test, no request leaves the machine |
| Manifests and lock files of every package manager | `node --test tests/lockfiles.test.ts` |
| Containers inside containers, frameworks, Linux kernels, V8 cache, HarmonyOS packages | `node --test tests/inside.test.ts tests/kernel.test.ts` |
| Processor descriptions, emulator, C library, Linux and Windows conventions; chips and their registers | `node --test tests/native.test.ts tests/calls.test.ts tests/emulator.test.ts tests/hardware.test.ts` — published vectors (AES, SHA-256, CRC-32C…), instructions of every corrected processor, the same firmware in five containers. A correction of a processor description changes the digest checked there: raise `FIXES.version` in `src/engines/sleigh/fixes.ts` with it |
| Machine-learning models, logic signals | `node --test tests/models.test.ts tests/signals.test.ts` |
| Previous names (Revelix, REA V2): commands, variables, data folder, database, MCP entries and resources | `node --test tests/compat.test.ts` |
| End-to-end scenario on real files | `node scripts/dev/e2e.mjs [group]` with `OPSIS_SP` pointing at a folder holding `samples/` (definitions: `scripts/dev/e2e.json`; relative paths are looked up under `samples/`, then under `OPSIS_SP`; configuration isolated in `OPSIS_SP/home`). A call whose third element is a message must be refused with that message (security policy, missing parameter): such refusals are verified, not counted as failures; the exit code is non-zero on any failure |

Screenshots and the demo video are regenerated with `npm run media -- --apk <termux.apk> --rust <rollup.node> --go <esbuild-linux-x64> [--image <docker-save.tar>] [--ovmf <OVMF_VARS_4M.ms.fd>] [--pkg <munkitools.pkg>] [--autoit <WhyNotWin11.exe>] [--bun <opencode.exe>]` (all free software; see the header of `scripts/media.ts`). The TLS capture they show is made on the spot: Edge (TCP and QUIC), curl and Node.js connect to a local recorder, nothing leaves the machine. With `--image`, the vulnerability lookup sends component names, versions and CVE identifiers to OSV.dev, CISA and FIRST.

## Releases

Push a `vX.Y.Z` tag matching `package.json`: `.github/workflows/release.yml` runs the whole test suite on the three systems, then publishes the package with its SHA-256 and a build provenance attestation (Sigstore). The release notes are the matching section of the [changelog](CHANGELOG.md). Anyone can check a package with `gh attestation verify opsis-X.Y.Z.tgz --repo isneoz1/opsis`.

## Translations

Opsis itself is in English: tool output, messages, the web UI and the documentation. The README also exists in 24 other languages: [README.fr.md](README.fr.md) is written by hand, and the 23 pages of [docs/i18n/](docs/i18n/) are generated by `npm run docs` (`scripts/i18n.mjs`) from [docs/i18n/strings.json](docs/i18n/strings.json). Corrections by native speakers and new languages are very welcome there; the English README stays authoritative.

## Pull requests

- One topic per pull request, with a test when behavior changes.
- `npm run typecheck` and `npm test` must pass (CI runs them on Linux, macOS and Windows).
- Describe what you checked and on which files.

By contributing you agree that your contribution is licensed under the [MIT license](LICENSE). Please follow the [code of conduct](CODE_OF_CONDUCT.md).
