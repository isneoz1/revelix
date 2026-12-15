// Durable settings: computation and output limits. An environment variable always wins; no permission is set here.
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { cpus, totalmem } from 'node:os';
import { join } from 'node:path';
import { dataDir } from '../util/paths.ts';
import { InputError, closest } from './schema.ts';

export interface Setting { key: string; env: string; desc: string; def: () => number | string; min?: number; max?: number; values?: string[] }
export const SETTINGS: Setting[] = [
  { key: 'workers', env: 'OPSIS_WORKERS', desc: 'decompilation processes in parallel', def: () => Math.max(1, Math.min(12, Math.floor(cpus().length / 2))), min: 1, max: 64 },
  { key: 'java_workers', env: 'OPSIS_VF_WORKERS', desc: 'Java decompilation processes', def: () => 2, min: 1, max: 4 },
  { key: 'max_tokens', env: 'OPSIS_MAX_TOKENS', desc: 'maximum length of a displayed result (tokens)', def: () => 12_000, min: 500, max: 1_000_000 },
  { key: 'max_file', env: 'OPSIS_MAX_FILE', desc: 'maximum size of an opened file (bytes)', def: () => 2 ** 31 - 1, min: 1024, max: 2 ** 31 - 1 },
  { key: 'analysis_ms', env: 'OPSIS_ANALYSIS_MS', desc: 'maximum duration of the analysis of a binary (ms)', def: () => 180_000, min: 1000, max: 86_400_000 },
  { key: 'regex_ms', env: 'OPSIS_REGEX_MS', desc: 'time one match by a regular expression written by the analyzed content (script, JavaScript program, Sigma rule) may take before it is stopped and stated (ms)', def: () => 5000, min: 100, max: 3_600_000 },
  { key: 'max_memory_mb', env: 'OPSIS_MAX_MEMORY_MB', desc: 'memory above which old targets are lightened (MiB)', def: () => Math.round(Math.min(4096, Math.max(1024, totalmem() / 2 ** 21))), min: 256, max: 262_144 },
  { key: 'profile', env: 'OPSIS_PROFILE', desc: 'tools presented to the MCP client: core (essentials + find_tools) or full (all)', def: () => 'core', values: ['core', 'full'] },
  { key: 'symbol_servers', env: 'OPSIS_SYMBOL_SERVERS', desc: 'symbol servers, separated by “;”', def: () => 'https://msdl.microsoft.com/download/symbols' },
];
const file = () => join(dataDir(), 'settings.json');
const fromEnv = new Map<string, string>();
function read(): Record<string, number | string> { try { return JSON.parse(readFileSync(file(), 'utf8')); } catch { return {}; } }
/** Applies the saved settings, without overriding the environment. */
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
  return SETTINGS.map((d) => { const src = fromEnv.has(d.env) ? `variable ${d.env}` : s[d.key] !== undefined ? 'saved setting' : 'default value'; return { key: d.key, value: process.env[d.env] ?? d.def(), origin: src, default: d.def(), ...(d.min !== undefined ? { bounds: `${d.min} to ${d.max}` } : d.values ? { bounds: d.values.join(' | ') } : {}), description: d.desc }; });
}
function find(key: string): Setting { const d = SETTINGS.find((x) => x.key === key); if (!d) { const c = closest(key, SETTINGS.map((x) => x.key)); throw new InputError(`Unknown setting “${key}”${c ? `. Did you mean “${c}”?` : ''}`); } return d; }
export function setSetting(key: string, value: string): any {
  const d = find(key), s = read();
  let v: number | string = value;
  if (typeof d.def() === 'number') { const n = Number(value); if (!Number.isFinite(n) || !Number.isInteger(n)) throw new InputError(`“${key}” expects an integer.`); if ((d.min !== undefined && n < d.min) || (d.max !== undefined && n > d.max)) throw new InputError(`“${key}” must be between ${d.min} and ${d.max}.`); v = n; }
  else if (d.values && !d.values.includes(value)) throw new InputError(`“${key}”: possible values ${d.values.join(', ')}.`);
  s[key] = v;
  writeFileSync(file(), JSON.stringify(s, null, 2));
  if (!fromEnv.has(d.env)) process.env[d.env] = String(v);
  return { key: key, value: v, effect: fromEnv.has(d.env) ? `saved, but the ${d.env} variable wins in this session` : 'immediate for new jobs' };
}
export function resetSetting(key?: string): any {
  const s = read(), keys = key ? [find(key).key] : SETTINGS.map((d) => d.key);
  for (const k of keys) { const d = find(k); delete s[k]; if (!fromEnv.has(d.env)) delete process.env[d.env]; }
  if (Object.keys(s).length) writeFileSync(file(), JSON.stringify(s, null, 2)); else if (existsSync(file())) rmSync(file());
  return { reset_to_default: keys };
}
