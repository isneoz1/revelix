# Development checkers

Quality-control tools, run from the repository root. The files to test are passed as arguments and are never modified; test data goes to the system's temporary folder.

| Script | Role | Example |
|---|---|---|
| `typefuzz.ts` | Hostile data for every recognized type: no hang, no memory blow-up, no internal error. | `node --max-old-space-size=1200 scripts/dev/typefuzz.ts 42 12` |
| `toolfuzz.ts` | Files damaged at random, then passed to the tools (`file=>tool:view:{json}=>…`): a clear message is accepted, an internal error is not. | `node scripts/dev/toolfuzz.ts 7 30 "lib.so=>functions=>strings"` |
| `fuzz2.ts`, `fuzz3.ts` | Random mutations of the archive and format readers on the files of a folder. | `node scripts/dev/fuzz2.ts 1 folder` ; `node scripts/dev/fuzz3.ts 1 200 folder` |
| `errstat.mjs` | Decompiles every function of a binary: failures and warnings grouped. | `node scripts/dev/errstat.mjs app.exe` |
| `anstat.mjs` | Analysis measurements: functions, coverage, calls, jump tables, unresolved jumps. | `node scripts/dev/anstat.mjs app.exe` |
| `loss.ts` | Everything the bytecode calls, writes or cites must appear in the decompiled text (`java`, `wasm`, `hermes`, `beam`, `py`). | `node scripts/dev/loss.ts py 10 module.pyc` |
| `netloss.ts` | The same check for the C# decompiled from .NET IL (the first number: examples shown). | `node scripts/dev/netloss.ts 10 lib.dll` |
| `ruststat.mjs` | Level reached by the Rust decompiler (complete, partial, fallback) on a binary. | `node scripts/dev/ruststat.mjs app` |
| `mcptest.mjs` | MCP protocol end to end: catalog, calls, cancellation, 30 simultaneous calls, errors. | `node scripts/dev/mcptest.mjs` |
| `e2e.mjs` | End-to-end scenario on real files, defined in `e2e.json` (`[group, file, [[tool, parameters, expected refusal?], …]]`); intended refusals are verified word for word; non-zero exit code on any failure. | `OPSIS_SP=<folder holding samples/> node scripts/dev/e2e.mjs [group]` |

The complete automated tests: `npm test`.
