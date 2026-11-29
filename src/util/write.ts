// Écritures sans écrasement : création exclusive (O_CREAT | O_EXCL), atomique. Un fichier apparu entre une vérification
// et l'écriture, ou un lien symbolique posé entre-temps, fait échouer l'écriture au lieu d'être écrasé ou suivi.
import { writeFileSync } from 'node:fs';
import { InputError } from '../core/schema.ts';

/** Crée un fichier qui ne doit pas exister ; sinon refus clair. */
export function writeNew(f: string, data: string | Uint8Array): void {
  try { writeFileSync(f, data, { flag: 'wx' }); } catch (e: any) { if (e?.code === 'EEXIST') throw new InputError(`« ${f} » existe déjà : choisissez un autre nom.`); throw e; }
}
/** Crée un fichier s'il n'existe pas encore (cache, extraction) ; rend faux s'il existait déjà. */
export function writeIfAbsent(f: string, data: string | Uint8Array): boolean {
  try { writeFileSync(f, data, { flag: 'wx' }); return true; } catch (e: any) { if (e?.code === 'EEXIST') return false; throw e; }
}
