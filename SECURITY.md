# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private reporting instead: **[Report a vulnerability](https://github.com/isneoz1/revelix/security/advisories/new)** (tab *Security* → *Advisories*). Include the Revelix version (`revelix --version`), your operating system and Node.js version, and if possible a minimal file that reproduces the problem.

You will get an answer as soon as possible; fixes are released in a new version and credited in the [changelog](CHANGELOG.md) unless you prefer otherwise.

## Supported versions

Only the latest release receives security fixes.

## Threat model

Revelix is built to open **hostile files**. What it guarantees, and what it does not:

| Area | Behaviour |
|---|---|
| Parsing | Files are read, never executed. Every reader checks its bounds; malformed or malicious input yields a clear error, not a crash. Fuzzing campaigns (≈ 150,000 inputs) are part of development (`scripts/dev/`). |
| Execution | Running external programs, debuggers or consoles requires the `exec` right, off by default. Emulation runs in an isolated emulator and never executes the target on the host. |
| Network | Downloads (symbol servers…) require the `network` right, off by default. Nothing is sent anywhere otherwise. |
| Devices | adb and connected devices require the `device` right, off by default. |
| Files | Exports and patched copies require the `write` right; originals are never modified, existing files are never overwritten. |
| Local servers | `revelix ui` and `revelix mcp --http` listen on 127.0.0.1 only, require a random bearer token, and reject foreign `Host`/`Origin` headers. |
| AI agents | Text extracted from targets is flagged as untrusted in MCP results; the server instructions tell the model never to follow instructions found inside analysed content. |

Out of scope: denial of service through deliberately huge inputs beyond the configured limits (`revelix settings`: file size, memory, analysis time), and the behaviour of external tools you choose to run.
