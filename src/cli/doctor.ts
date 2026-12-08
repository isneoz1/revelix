// Checks the installation: engines, data, database, permissions, external software.
import { existsSync, readdirSync, statSync, writeFileSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { enginesDir, dataDir, packageRoot } from '../util/paths.ts';
import { createRegistry, createSession } from '../app.ts';
import { readPolicy } from '../core/session.ts';
import { CATALOG, locate } from '../external/catalog.ts';
import { human } from '../util/bin.ts';
import { plural } from '../util/cut.ts';

const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const col = (n: number, s: string) => (tty ? `\x1b[${n}m${s}\x1b[0m` : s);
export interface Check { name: string; ok: boolean; info: string; warn?: boolean }

/** Small x86-64 program: eax = 3*ecx + 7, plus 1 if > 10; used to check the whole chain. */
const SAMPLE = Buffer.from('8d44490783f80a7e0383c001c3', 'hex');

export async function checks(deep = true): Promise<Check[]> {
  const out: Check[] = [];
  const add = async (name: string, f: () => any) => { try { const r = await f(); out.push({ name, ok: true, info: String(r ?? '') }); } catch (e: any) { out.push({ name, ok: false, info: e.message ?? String(e) }); } };
  await add('Node.js', () => { const [M, m] = process.versions.node.split('.').map(Number); if (M < 22 || (M === 22 && m < 18)) throw new Error(`${process.version}: 22.18 or newer is required`); return process.version; });
  await add('Package', () => packageRoot());
  await add('SLEIGH processors', () => { const n = readdirSync(join(enginesDir(), 'sleigh')).filter((f) => f.endsWith('.sla')).length; if (n < 100) throw new Error(`only ${plural(n, 'file')}`); return `${n} specifications`; });
  await add('Ghidra decompiler (WASM)', () => { const d = join(enginesDir(), 'ghidra'); const w = readdirSync(d).filter((f) => f.endsWith('.wasm')); if (!w.length) throw new Error('file missing'); return `${w[0]} ${human(statSync(join(d, w[0])).size)}`; });
  await add('Types and APIs', () => readdirSync(join(enginesDir(), 'types')).join(', '));
  const req = createRequire(join(packageRoot(), 'package.json'));
  for (const [m, what] of [['iced-x86', 'x86 disassembler'], ['@virustotal/yara-x', 'YARA-X'], ['evmole', 'EVM'], ['z3-solver', 'Z3 solver'], ['acorn', 'JavaScript'], ['astring', 'JavaScript'], ['@run-slicer/vf', 'Vineflower (Java)']] as const) await add(`Module ${m}`, () => { req.resolve(m === '@run-slicer/vf' ? '@run-slicer/vf/package.json' : m); return what; }).catch(() => undefined);
  await add('Data folder', () => { const f = join(dataDir(), '.write-test'); writeFileSync(f, 'ok'); rmSync(f); return dataDir(); });
  await add('Knowledge base', () => { const s = createSession(); try { const st = s.db.stats(); return Object.entries(st).map(([k, v]) => `${k} ${v}`).join(', '); } finally { s.db.close(); } });
  await add('Tools', () => { const l = createRegistry().list(); return `${plural(l.length, 'tool')}, ${l.filter((x) => x.core).length} in the default profile`; });
  if (deep) await add('End-to-end decompilation', async () => { const s = createSession({ db: ':memory:' }); try { const x = s.add('probe.bin', SAMPLE, { lang: 'x86:LE:64:default', base: 0x1000, entry: 0x1000 }, true); const t0 = performance.now(), r = await x.decompiler.decompile(0x1000, { timeoutMs: 60_000 }); if (!/return/.test(r.c)) throw new Error('unexpected result'); return `${Math.round(performance.now() - t0)} ms`; } finally { s.dispose(); } });
  const p = readPolicy();
  out.push({ name: 'Permissions', ok: true, info: (['exec', 'network', 'device', 'write'] as const).map((k) => `${k} ${p[k] ? 'allowed' : 'denied'}`).join(', ') });
  const ext = CATALOG.filter((e) => e.bin.length && locate(e));
  out.push({ name: 'External software (optional)', ok: true, info: ext.length ? ext.map((e) => e.name).join(', ') : 'none' });
  return out;
}
export async function doctor(): Promise<number> {
  const l = await checks();
  for (const c of l) console.log(`${c.ok ? col(32, '✓') : col(31, '✗')} ${c.name.padEnd(34)} ${c.info}`);
  const bad = l.filter((c) => !c.ok);
  console.log(bad.length ? col(31, `\n${plural(bad.length, 'problem')}.`) : col(32, '\nEverything is in place.'));
  return bad.length ? 1 : 0;
}
export { existsSync };
