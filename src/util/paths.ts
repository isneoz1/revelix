// Emplacements de Revelix : ressources embarquées, données utilisateur, outils externes.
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
  throw new Error('Dossier « engines » introuvable : installation incomplète de Revelix');
}
export const enginesDir = () => join(packageRoot(), 'engines');

/** Données persistantes de l'utilisateur (hors dossier synchronisé). Modifiable via REVELIX_HOME. */
export function dataDir(): string {
  if (process.env.REVELIX_HOME) { mkdirSync(process.env.REVELIX_HOME, { recursive: true }); return process.env.REVELIX_HOME; }
  const at = (name: string) => (platform() === 'win32' ? join(process.env.LOCALAPPDATA ?? join(homedir(), 'AppData', 'Local'), name)
    : platform() === 'darwin' ? join(homedir(), 'Library', 'Application Support', name)
    : join(process.env.XDG_DATA_HOME ?? join(homedir(), '.local', 'share'), name.toLowerCase()));
  // Dossier de l'ancien nom (REA V2) déjà rempli : il reste utilisé, annotations et preuves comprises
  const d = at('Revelix'), old = at('REA2');
  const use = !existsSync(d) && existsSync(old) ? old : d;
  mkdirSync(use, { recursive: true });
  return use;
}
export function subDir(...parts: string[]): string {
  const d = join(dataDir(), ...parts);
  mkdirSync(d, { recursive: true });
  return d;
}
export const toolsDir = () => subDir('tools');
