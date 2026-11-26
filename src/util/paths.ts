// Emplacements de REA V2 : ressources embarquées, données utilisateur, outils externes.
import { existsSync, mkdirSync } from 'node:fs';
import { homedir, platform } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

let root: string | undefined;
/** Racine du paquet (dossier contenant `engines/`). */
export function packageRoot(): string {
  if (root) return root;
  let d = dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 6; i++) {
    if (existsSync(join(d, 'engines', 'sleigh', 'x86.ldefs'))) return (root = d);
    d = dirname(d);
  }
  throw new Error('Dossier « engines » introuvable : installation incomplète de REA V2');
}
export const enginesDir = () => join(packageRoot(), 'engines');

/** Données persistantes de l'utilisateur (hors OneDrive). Modifiable via REA2_HOME. */
export function dataDir(): string {
  const d = process.env.REA2_HOME
    ?? (platform() === 'win32' ? join(process.env.LOCALAPPDATA ?? join(homedir(), 'AppData', 'Local'), 'REA2')
      : platform() === 'darwin' ? join(homedir(), 'Library', 'Application Support', 'REA2')
      : join(process.env.XDG_DATA_HOME ?? join(homedir(), '.local', 'share'), 'rea2'));
  mkdirSync(d, { recursive: true });
  return d;
}
export function subDir(...parts: string[]): string {
  const d = join(dataDir(), ...parts);
  mkdirSync(d, { recursive: true });
  return d;
}
export const toolsDir = () => subDir('tools');
