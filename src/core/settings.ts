// Réglages durables : limites de calcul et de sortie. Une variable d'environnement l'emporte toujours ; aucun droit ne se règle ici.
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { cpus, totalmem } from 'node:os';
import { join } from 'node:path';
import { dataDir } from '../util/paths.ts';
import { InputError, closest } from './schema.ts';

export interface Setting { key: string; env: string; desc: string; def: () => number | string; min?: number; max?: number; values?: string[] }
export const SETTINGS: Setting[] = [
  { key: 'workers', env: 'REVELIX_WORKERS', desc: 'processus de décompilation en parallèle', def: () => Math.max(1, Math.min(12, Math.floor(cpus().length / 2))), min: 1, max: 64 },
  { key: 'java_workers', env: 'REVELIX_VF_WORKERS', desc: 'processus de décompilation Java', def: () => 2, min: 1, max: 4 },
  { key: 'max_tokens', env: 'REVELIX_MAX_TOKENS', desc: 'longueur maximale d’un résultat affiché (jetons)', def: () => 12_000, min: 500, max: 1_000_000 },
  { key: 'max_file', env: 'REVELIX_MAX_FILE', desc: 'taille maximale d’un fichier ouvert (octets)', def: () => 2 ** 31 - 1, min: 1024, max: 2 ** 31 - 1 },
  { key: 'analysis_ms', env: 'REVELIX_ANALYSIS_MS', desc: 'durée maximale de l’analyse d’un binaire (ms)', def: () => 180_000, min: 1000, max: 86_400_000 },
  { key: 'max_memory_mb', env: 'REVELIX_MAX_MEMORY_MB', desc: 'mémoire au-delà de laquelle les cibles anciennes sont allégées (Mio)', def: () => Math.round(Math.min(4096, Math.max(1024, totalmem() / 2 ** 21))), min: 256, max: 262_144 },
  { key: 'profile', env: 'REVELIX_PROFILE', desc: 'outils présentés au client MCP : core (essentiels + find_tools) ou full (tous)', def: () => 'core', values: ['core', 'full'] },
  { key: 'symbol_servers', env: 'REVELIX_SYMBOL_SERVERS', desc: 'serveurs de symboles, séparés par « ; »', def: () => 'https://msdl.microsoft.com/download/symbols' },
];
const file = () => join(dataDir(), 'settings.json');
const fromEnv = new Map<string, string>();
function read(): Record<string, number | string> { try { return JSON.parse(readFileSync(file(), 'utf8')); } catch { return {}; } }
/** Applique les réglages enregistrés, sans écraser l'environnement. */
export function loadSettings(): void {
  const s = read();
  for (const d of SETTINGS) {
    if (process.env[d.env] !== undefined && !fromEnv.has(d.env)) fromEnv.set(d.env, process.env[d.env]!);
    if (fromEnv.has(d.env) && process.env[d.env] === fromEnv.get(d.env) && s[d.key] === undefined) continue;
    if (process.env[d.env] === undefined && s[d.key] !== undefined) process.env[d.env] = String(s[d.key]);
  }
}
export function listSettings(): any[] {
  const s = read();
  return SETTINGS.map((d) => { const src = fromEnv.has(d.env) ? `variable ${d.env}` : s[d.key] !== undefined ? 'réglage enregistré' : 'valeur par défaut'; return { cle: d.key, valeur: process.env[d.env] ?? d.def(), origine: src, defaut: d.def(), ...(d.min !== undefined ? { bornes: `${d.min} à ${d.max}` } : d.values ? { bornes: d.values.join(' | ') } : {}), description: d.desc }; });
}
function find(key: string): Setting { const d = SETTINGS.find((x) => x.key === key); if (!d) { const c = closest(key, SETTINGS.map((x) => x.key)); throw new InputError(`Réglage inconnu « ${key} »${c ? `. Vouliez-vous dire « ${c} » ?` : ''}`); } return d; }
export function setSetting(key: string, value: string): any {
  const d = find(key), s = read();
  let v: number | string = value;
  if (typeof d.def() === 'number') { const n = Number(value); if (!Number.isFinite(n) || !Number.isInteger(n)) throw new InputError(`« ${key} » attend un nombre entier.`); if ((d.min !== undefined && n < d.min) || (d.max !== undefined && n > d.max)) throw new InputError(`« ${key} » doit être compris entre ${d.min} et ${d.max}.`); v = n; }
  else if (d.values && !d.values.includes(value)) throw new InputError(`« ${key} » : valeurs possibles ${d.values.join(', ')}.`);
  s[key] = v;
  writeFileSync(file(), JSON.stringify(s, null, 2));
  if (!fromEnv.has(d.env)) process.env[d.env] = String(v);
  return { cle: key, valeur: v, effet: fromEnv.has(d.env) ? `enregistré, mais la variable ${d.env} l’emporte dans cette session` : 'immédiat pour les nouveaux travaux' };
}
export function resetSetting(key?: string): any {
  const s = read(), keys = key ? [find(key).key] : SETTINGS.map((d) => d.key);
  for (const k of keys) { const d = find(k); delete s[k]; if (!fromEnv.has(d.env)) delete process.env[d.env]; }
  if (Object.keys(s).length) writeFileSync(file(), JSON.stringify(s, null, 2)); else if (existsSync(file())) rmSync(file());
  return { remis_par_defaut: keys };
}
