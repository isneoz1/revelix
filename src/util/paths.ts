// Revelix locations: embedded resources, user data, external tools.
import { existsSync, mkdirSync } from 'node:fs';
import { homedir, platform } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

let root: string | undefined;
/** Package root (folder containing `engines/`). */
export function packageRoot(): string {
  if (root) return root;
  let d = dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 6; i++) {
    if (existsSync(join(d, 'engines', 'sleigh', 'x86.ldefs'))) return (root = d);
    d = dirname(d);
  }
  throw new Error('“engines” folder not found: incomplete Revelix installation');
}
export const enginesDir = () => join(packageRoot(), 'engines');

/** Persistent user data (outside synchronized folders). Can be changed with REVELIX_HOME. */
export function dataDir(): string {
  if (process.env.REVELIX_HOME) { mkdirSync(process.env.REVELIX_HOME, { recursive: true }); return process.env.REVELIX_HOME; }
  const at = (name: string) => (platform() === 'win32' ? join(process.env.LOCALAPPDATA ?? join(homedir(), 'AppData', 'Local'), name)
    : platform() === 'darwin' ? join(homedir(), 'Library', 'Application Support', name)
    : join(process.env.XDG_DATA_HOME ?? join(homedir(), '.local', 'share'), name.toLowerCase()));
  // Folder with the old name (REA V2) already filled: it stays in use, annotations and evidence included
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
