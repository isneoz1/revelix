// Compatibilité avec l'ancien nom (REA V2) : chaque variable REA2_* non redéfinie devient REVELIX_*.
// Importé en premier par les points d'entrée (bin/revelix.mjs, src/app.ts, src/cli/main.ts).
for (const [k, v] of Object.entries(process.env)) {
  if (k.startsWith('REA2_') && v !== undefined) {
    const n = 'REVELIX_' + k.slice(5);
    if (process.env[n] === undefined) process.env[n] = v;
  }
}
export {};
