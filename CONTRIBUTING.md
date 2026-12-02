# Contributing to Revelix

Thank you for helping! Bug reports with a sample file, new format readers, decompiler improvements, translations and documentation are all welcome.

## Set up

```sh
git clone https://github.com/isneoz1/revelix && cd revelix
npm install
npm run typecheck      # TypeScript, no emit
npm test               # automated tests (160, a few seconds to a minute)
node bin/revelix.mjs doctor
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

   It is immediately available over MCP, on the command line (`revelix my_tool file --limit 10`) and in the web UI.
3. Add a test in `tests/` with a small synthetic file (see the helpers in `tests/helpers.ts`: ELF/DEX/ZIP builders).
4. Run `npm run docs` to refresh [docs/REFERENCE.md](docs/REFERENCE.md) and the catalogue.

Guidelines: no new heavy runtime dependency (no Java, no Python, no native addons); bounds-check every read on untrusted data; give clear error messages; keep tool output compact (AI clients pay for every token).

## Quality checks

The numbers in the README come from these tools (all in `scripts/dev/`, run from the repository root):

| Check | Command |
|---|---|
| Hostile data for every recognised type | `node --max-old-space-size=1200 scripts/dev/typefuzz.ts <seed> <rounds>` |
| Damaged files passed to tools | `node scripts/dev/toolfuzz.ts <seed> <rounds> "file=>tool:view:{json}"` |
| Archive and format readers under mutation | `node scripts/dev/fuzz2.ts <seed> <folder>` · `node scripts/dev/fuzz3.ts <seed> <rounds> <folder>` |
| Decompiler losses (calls, fields, strings that must appear in the output) | `node scripts/dev/loss.ts java\|wasm\|hermes\|beam\|py <examples> <files…>` · `node scripts/dev/netloss.ts <examples> <assemblies…>` |
| Native decompilation errors and warnings | `node scripts/dev/errstat.mjs <binary>` |
| Analysis coverage | `node scripts/dev/anstat.mjs <binaries…>` |
| Rust verification levels | `node scripts/dev/ruststat.mjs <binary>` |
| MCP protocol end to end | `node scripts/dev/mcptest.mjs` |
| Property-based tests (fast-check: identification, Mach-O mutations, transform round trips, rendering, version order, API hashes) | `node --test tests/properties.test.ts` |
| Code signatures, SBOM, API hashes, ATT&CK | `node --test tests/trust.test.ts` — reference signatures made once with OpenSSL (kernel modules, JAR, APK v2 with verity, a Windows catalogue), Authenticode and Apple signatures on real files from `REVELIX_SAMPLES`, OSV.dev answers replayed |
| Whole-system inventories, OSV per distribution, KEV and EPSS | `node --test tests/systems.test.ts` — Debian, Alpine and Rocky systems, docker and OCI images, a `.deb` and an RPM SQLite database built in the test; rpm's own version-comparison cases; OSV, CISA and FIRST answers replayed |
| System calls, observation scripts, explanation, MISP, TLS fingerprints, QUIC | `node --test tests/behavior.test.ts` — the JA4 specification examples, the JA3 README example, RFC 9001 Appendix A keys and packet |
| Console ROMs, GPU and media assets, LabVIEW, deno compile, audit logs, macOS packages, UEFI Secure Boot, folder diff, routes, YARA counts | `node --test tests/formats24.test.ts` — fixtures built from the specifications (an N64 IPL3 forged to a known CIC, a CRC pair computed independently, NDS FNT/FAT trees, KTX/KTX2, GLB, Bink, XMA2, Opus, RSRC, Deno 2 data section, xar with a cpio payload) |
| Firmware, Mach-O function starts, PE overlay and unwind chains, .deb/.vsix/OCI reports | `node --test tests/firmware24.test.ts` |
| Packed applications and installers: Bun (seven layouts), pkg, nexe, Node.js SEA, .NET single-file, AutoIt, AutoHotkey, Inno Setup, WiX Burn, Delphi forms, .NET resources, OneNote, PS2EXE, EMF/WMF; identification and triage regressions | `node --test tests/packed25.test.ts` — fixtures built from each packer's own source code (Bun module tables with uninitialised padding, pkg preludes of both generations, AutoIt containers encrypted with the reimplemented generators and checked against the MT19937 reference values, Inno Setup blocks with chunk CRCs) |
| End-to-end scenario on real files | `node scripts/dev/e2e.mjs [group]` with `REA2_SP` pointing at a folder holding `samples/` (definitions: `scripts/dev/e2e.json`; relative paths are looked up under `samples/`, then under `REA2_SP`; configuration isolated in `REA2_SP/home`). A call whose third element is a message must be refused with that message (security policy, missing parameter): such refusals are verified, not counted as failures; the exit code is non-zero on any failure |

Screenshots and the demo video are regenerated with `npm run media -- --apk <termux.apk> --rust <rollup.node> --go <esbuild-linux-x64> [--image <docker-save.tar>]`. The TLS capture they show is made on the spot: Edge (TCP and QUIC), curl and Node.js connect to a local recorder, nothing leaves the machine. With `--image`, the vulnerability lookup sends component names, versions and CVE identifiers to OSV.dev, CISA and FIRST.

## Releases

Push a `vX.Y.Z` tag matching `package.json`: `.github/workflows/release.yml` runs the whole test suite on the three systems, then publishes the package with its SHA-256 and a build provenance attestation (Sigstore). The release notes are the matching section of the [changelog](CHANGELOG.md). Anyone can check a package with `gh attestation verify revelix-X.Y.Z.tgz --repo isneoz1/revelix`.

## Translations

The interface and tool output are in French. An English (or any other) localisation is very welcome: start with the tool titles and descriptions in `src/tools/`, then the web UI (`src/ui/web/`).

## Pull requests

- One topic per pull request, with a test when behaviour changes.
- `npm run typecheck` and `npm test` must pass (CI runs them on Linux, macOS and Windows).
- Describe what you checked and on which files.

By contributing you agree that your contribution is licensed under the [MIT licence](LICENSE). Please follow the [code of conduct](CODE_OF_CONDUCT.md).
