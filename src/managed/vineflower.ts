// Décompilation Java par Vineflower embarqué (aucun Java requis).
import { Worker } from 'node:worker_threads';
import { workerUrl } from '../util/workers.ts';

export type ClassSource = (name: string) => Uint8Array | null | undefined;
const OPTIONS: Record<string, string> = { 'decompile-inner': '1', 'rename-members': '0', 'use-debug-var-names': '1', 'log-level': 'WARN', 'indent-string': '    ', 'ascii-strings': '0', 'bytecode-source-mapping': '0', 'remove-synthetic': '1', 'remove-bridge': '1', 'decompile-generics': '1', 'decompile-enums': '1', 'decompile-assert': '1', 'pattern-matching': '1', 'decompile-switch-expressions': '1', banner: '' };

interface Job { source: ClassSource; res: (r: { code: Record<string, string>; messages: string[] }) => void; rej: (e: Error) => void; timer?: NodeJS.Timeout }
class Vf {
  #w?: Worker; #jobs = new Map<number, Job>(); #n = 0; #tail: Promise<unknown> = Promise.resolve();
  #worker(): Worker {
    if (this.#w) return this.#w;
    const w = new Worker(workerUrl('java', import.meta.url, './vf-worker.ts'), { resourceLimits: { maxOldGenerationSizeMb: 4096, stackSizeMb: 64 }, execArgv: ['--no-warnings'] });
    w.unref();
    w.on('message', (m: any) => {
      const j = this.#jobs.get(m.job);
      if (m.type === 'need') { let data: Uint8Array | null = null; try { const d = j?.source(m.name); data = d ? new Uint8Array(d) : null; } catch { data = null; } w.postMessage({ type: 'class', id: m.id, data }); return; }
      if (!j) return;
      this.#jobs.delete(m.job);
      clearTimeout(j.timer);
      if (m.type === 'done') j.res({ code: m.res, messages: m.messages }); else j.rej(new Error(m.error));
    });
    const dead = (e: Error) => { if (this.#w === w) this.#w = undefined; for (const [id, j] of this.#jobs) { this.#jobs.delete(id); clearTimeout(j.timer); j.rej(e); } };
    w.on('error', (e) => dead(e instanceof Error ? e : new Error(String(e))));
    w.on('exit', (c) => { if (this.#w === w) dead(new Error(`moteur Java arrêté (${c})`)); });
    return (this.#w = w);
  }
  run(names: string[], source: ClassSource, o: { timeoutMs?: number; signal?: AbortSignal; options?: Record<string, string>; resources?: string[] } = {}): Promise<{ code: Record<string, string>; messages: string[] }> {
    const go = () => new Promise<{ code: Record<string, string>; messages: string[] }>((res, rej) => {
      if (o.signal?.aborted) { rej(new Error('annulé')); return; }
      const w = this.#worker(), id = ++this.#n;
      w.ref();
      const j: Job = { source, res: (r) => { w.unref(); res(r); }, rej: (e) => { w.unref(); rej(e); } };
      const kill = (why: string) => { this.#jobs.delete(id); clearTimeout(j.timer); if (this.#w === w) this.#w = undefined; void w.terminate(); rej(new Error(why)); };
      j.timer = setTimeout(() => kill(`décompilation Java trop longue (> ${Math.round((o.timeoutMs ?? 120000) / 1000)} s)`), o.timeoutMs ?? 120_000);
      o.signal?.addEventListener('abort', () => { if (this.#jobs.has(id)) kill('annulé'); }, { once: true });
      this.#jobs.set(id, j);
      w.postMessage({ type: 'run', job: id, names, options: { ...OPTIONS, ...o.options }, resources: o.resources ?? [] });
    });
    // Un seul travail à la fois par moteur
    const p = this.#tail.then(go, go);
    this.#tail = p.catch(() => undefined);
    return p;
  }
  close() { const w = this.#w; this.#w = undefined; if (w) void w.terminate(); }
}
const pool: Vf[] = [];
let next = 0;
const size = Math.max(1, Math.min(4, Number(process.env.REVELIX_VF_WORKERS) || 2));
/** Décompile des classes (noms internes, ex. « java/lang/Object »). */
export function decompileJava(names: string[], source: ClassSource, o: { timeoutMs?: number; signal?: AbortSignal; options?: Record<string, string>; resources?: string[] } = {}) { if (pool.length < size) pool.push(new Vf()); const v = pool[next++ % pool.length]; return v.run(names, source, o); }
export function closeJava() { for (const p of pool.splice(0)) p.close(); }
