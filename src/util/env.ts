// Process setup, imported first by the entry points (src/app.ts, src/cli/main.ts): the regular-expression guard
// (switched on before any expression runs), then compatibility with the previous names: every REVELIX_* (Revelix)
// or REA2_* (REA V2) variable not redefined becomes OPSIS_*, the more recent name first.
import './regexguard.ts';

for (const old of ['REVELIX_', 'REA2_']) {
  for (const [k, v] of Object.entries(process.env)) {
    if (k.startsWith(old) && v !== undefined) {
      const n = 'OPSIS_' + k.slice(old.length);
      if (process.env[n] === undefined) process.env[n] = v;
    }
  }
}
export {};
