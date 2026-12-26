// Writes without overwriting: exclusive creation (O_CREAT | O_EXCL), atomic. A file that appeared between a check
// and the write, or a symbolic link planted in between, makes the write fail instead of being overwritten or followed.
import { closeSync, openSync, rmSync, writeFileSync } from 'node:fs';
import { extname } from 'node:path';
import { InputError } from '../core/schema.ts';

/** Creates a file that must not exist; otherwise a clear refusal. */
export function writeNew(f: string, data: string | Uint8Array): void {
  try { writeFileSync(f, data, { flag: 'wx' }); } catch (e: any) { if (e?.code === 'EEXIST') throw new InputError(`“${f}” already exists: choose another name.`); throw e; }
}
/** Creates a file if it does not exist yet (cache, extraction); returns false if it already existed. */
export function writeIfAbsent(f: string, data: string | Uint8Array): boolean {
  try { writeFileSync(f, data, { flag: 'wx' }); return true; } catch (e: any) { if (e?.code === 'EEXIST') return false; throw e; }
}
/** Creates a file under a name of its own: when the name is taken, name~2.ext, name~3.ext… Returns the name used. */
export function writeFree(f: string, data: string | Uint8Array): string {
  const x = extname(f), stem = f.slice(0, f.length - x.length);
  for (let n = 1; ; n++) { const to = n === 1 ? f : `${stem}~${n}${x}`; if (writeIfAbsent(to, data)) return to; }
}
/** Creates a file before a long work, so that a name already taken is refused at once, then fills it with the result; the empty file is removed if the work fails. */
export async function writeAfter<T>(f: string, work: () => Promise<{ text: string; result: T }>): Promise<T> {
  let fd: number; try { fd = openSync(f, 'wx'); } catch (e: any) { if (e?.code === 'EEXIST') throw new InputError(`“${f}” already exists: choose another name.`); throw e; }
  let done = false;
  try { const r = await work(); writeFileSync(fd, r.text); done = true; return r.result; } finally { closeSync(fd); if (!done) rmSync(f, { force: true }); }
}
