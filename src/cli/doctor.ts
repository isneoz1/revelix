// Vérifie l'installation : moteurs, données, base, droits, logiciels externes.
import { existsSync, readdirSync, statSync, writeFileSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { enginesDir, dataDir, packageRoot } from '../util/paths.ts';
import { createRegistry, createSession } from '../app.ts';
import { readPolicy } from '../core/session.ts';
import { CATALOG, locate } from '../external/catalog.ts';
import { human } from '../util/bin.ts';

const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const col = (n: number, s: string) => (tty ? `\x1b[${n}m${s}\x1b[0m` : s);
export interface Check { name: string; ok: boolean; info: string; warn?: boolean }

/** Petit programme x86-64 : eax = 3*ecx + 7, plus 1 si > 10 ; sert à vérifier toute la chaîne. */
const SAMPLE = Buffer.from('8d44490783f80a7e0383c001c3', 'hex');

export async function checks(deep = true): Promise<Check[]> {
  const out: Check[] = [];
  const add = async (name: string, f: () => any) => { try { const r = await f(); out.push({ name, ok: true, info: String(r ?? '') }); } catch (e: any) { out.push({ name, ok: false, info: e.message ?? String(e) }); } };
  await add('Node.js', () => { const [M, m] = process.versions.node.split('.').map(Number); if (M < 22 || (M === 22 && m < 18)) throw new Error(`${process.version} : il faut 22.18 ou plus récent`); return process.version; });
  await add('Paquet', () => packageRoot());
  await add('Processeurs SLEIGH', () => { const n = readdirSync(join(enginesDir(), 'sleigh')).filter((f) => f.endsWith('.sla')).length; if (n < 100) throw new Error(`${n} fichiers seulement`); return `${n} spécifications`; });
  await add('Décompilateur Ghidra (WASM)', () => { const d = join(enginesDir(), 'ghidra'); const w = readdirSync(d).filter((f) => f.endsWith('.wasm')); if (!w.length) throw new Error('fichier absent'); return `${w[0]} ${human(statSync(join(d, w[0])).size)}`; });
  await add('Types et API', () => readdirSync(join(enginesDir(), 'types')).join(', '));
  const req = createRequire(join(packageRoot(), 'package.json'));
  for (const [m, what] of [['iced-x86', 'désassembleur x86'], ['@virustotal/yara-x', 'YARA-X'], ['evmole', 'EVM'], ['z3-solver', 'solveur Z3'], ['acorn', 'JavaScript'], ['astring', 'JavaScript'], ['@run-slicer/vf', 'Vineflower (Java)']] as const) await add(`Module ${m}`, () => { req.resolve(m === '@run-slicer/vf' ? '@run-slicer/vf/package.json' : m); return what; }).catch(() => undefined);
  await add('Dossier de données', () => { const f = join(dataDir(), '.essai'); writeFileSync(f, 'ok'); rmSync(f); return dataDir(); });
  await add('Base de connaissances', () => { const s = createSession(); try { const st = s.db.stats(); return Object.entries(st).map(([k, v]) => `${k} ${v}`).join(', '); } finally { s.db.close(); } });
  await add('Outils', () => { const l = createRegistry().list(); return `${l.length} outils, ${l.filter((x) => x.core).length} dans le profil par défaut`; });
  if (deep) await add('Décompilation de bout en bout', async () => { const s = createSession({ db: ':memory:' }); try { const x = s.add('essai.bin', SAMPLE, { lang: 'x86:LE:64:default', base: 0x1000, entry: 0x1000 }, true); const t0 = performance.now(), r = await x.decompiler.decompile(0x1000, { timeoutMs: 60_000 }); if (!/return/.test(r.c)) throw new Error('résultat inattendu'); return `${Math.round(performance.now() - t0)} ms`; } finally { s.dispose(); } });
  const p = readPolicy();
  out.push({ name: 'Droits', ok: true, info: (['exec', 'network', 'device', 'write'] as const).map((k) => `${k} ${p[k] ? 'autorisé' : 'interdit'}`).join(', ') });
  const ext = CATALOG.filter((e) => e.bin.length && locate(e));
  out.push({ name: 'Logiciels externes (facultatifs)', ok: true, info: ext.length ? ext.map((e) => e.name).join(', ') : 'aucun' });
  return out;
}
export async function doctor(): Promise<number> {
  const l = await checks();
  for (const c of l) console.log(`${c.ok ? col(32, '✓') : col(31, '✗')} ${c.name.padEnd(34)} ${c.info}`);
  const bad = l.filter((c) => !c.ok);
  console.log(bad.length ? col(31, `\n${bad.length} problème(s).`) : col(32, '\nTout est en place.'));
  return bad.length ? 1 : 0;
}
export { existsSync };
