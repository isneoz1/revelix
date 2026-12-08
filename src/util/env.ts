// Compatibility with the old name (REA V2): every REA2_* variable not redefined becomes REVELIX_*.
// Imported first by the entry points (bin/revelix.mjs, src/app.ts, src/cli/main.ts).
for (const [k, v] of Object.entries(process.env)) {
  if (k.startsWith('REA2_') && v !== undefined) {
    const n = 'REVELIX_' + k.slice(5);
    if (process.env[n] === undefined) process.env[n] = v;
  }
}
export {};
