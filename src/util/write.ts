// Writes without overwriting: exclusive creation (O_CREAT | O_EXCL), atomic. A file that appeared between a check
// and the write, or a symbolic link planted in between, makes the write fail instead of being overwritten or followed.
import { writeFileSync } from 'node:fs';
import { InputError } from '../core/schema.ts';

/** Creates a file that must not exist; otherwise a clear refusal. */
export function writeNew(f: string, data: string | Uint8Array): void {
  try { writeFileSync(f, data, { flag: 'wx' }); } catch (e: any) { if (e?.code === 'EEXIST') throw new InputError(`“${f}” already exists: choose another name.`); throw e; }
}
/** Creates a file if it does not exist yet (cache, extraction); returns false if it already existed. */
export function writeIfAbsent(f: string, data: string | Uint8Array): boolean {
  try { writeFileSync(f, data, { flag: 'wx' }); return true; } catch (e: any) { if (e?.code === 'EEXIST') return false; throw e; }
}
