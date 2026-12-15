// Opsis locations: embedded resources, user data, external tools.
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
  throw new Error('“engines” folder not found: incomplete Opsis installation');
}
export const enginesDir = () => join(packageRoot(), 'engines');

/** Persistent user data (outside synchronized folders). Can be changed with OPSIS_HOME. */
export function dataDir(): string {
  if (process.env.OPSIS_HOME) { mkdirSync(process.env.OPSIS_HOME, { recursive: true }); return process.env.OPSIS_HOME; }
  const at = (name: string) => (platform() === 'win32' ? join(process.env.LOCALAPPDATA ?? join(homedir(), 'AppData', 'Local'), name)
    : platform() === 'darwin' ? join(homedir(), 'Library', 'Application Support', name)
    : join(process.env.XDG_DATA_HOME ?? join(homedir(), '.local', 'share'), name.toLowerCase()));
  // Folder of a previous name already filled (Revelix, then REA V2): it stays in use, annotations and evidence included
  const d = at('Opsis'), old = [at('Revelix'), at('REA2')].find((x) => existsSync(x));
  const use = !existsSync(d) && old ? old : d;
  mkdirSync(use, { recursive: true });
  return use;
}
export function subDir(...parts: string[]): string {
  const d = join(dataDir(), ...parts);
  mkdirSync(d, { recursive: true });
  return d;
}
export const toolsDir = () => subDir('tools');
