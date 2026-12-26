// Decompiler client: thread pools shared per processor, queue, timeouts, cancellation.
import { Worker, MessageChannel, type MessagePort } from 'node:worker_threads';
import { cpus } from 'node:os';
import { readFileSync, statSync, writeFileSync, existsSync, renameSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { enginesDir, subDir } from '../../util/paths.ts';
import { workerUrl } from '../../util/workers.ts';
import { language } from '../sleigh/languages.ts';
import { FIXES } from '../sleigh/fixes.ts';
import { places } from './places.ts';
import type { WorkerInit, WorkerRequest, WorkerResponse } from './worker.ts';

/** `off` is the address of a segment: a big integer beyond 2^52, where ordinary numbers lose their last digits. */
export interface EngineImage { segments: { off: number | bigint; data: Uint8Array; len: number }[]; size: number }
export interface ExecOptions { timeoutMs?: number; signal?: AbortSignal }
export interface ExecResult { outs: string[]; ms: number }

interface Job { owner: GhidraEngine; req: WorkerRequest; resolve: (r: ExecResult) => void; reject: (e: Error) => void; opts: ExecOptions; timer?: NodeJS.Timeout; onAbort?: () => void }
interface Slot { worker: Worker; port: MessagePort; signal: Int32Array; job: Job | null; booted: boolean; dead: boolean; served: number; mem: number; image: GhidraEngine | null; idle: number }

let wasmModule: WebAssembly.Module | undefined;
const slaCache = new Map<string, SharedArrayBuffer>();
/** Converted grammar, kept on disk from one run to the next. */
function cacheFile(langId: string): string { const l = language(langId), st = statSync(join(enginesDir(), 'sleigh', l.sla)); return join(subDir('cache'), `sla-${createHash('sha1').update(`${FIXES.version}:${langId}:${l.sla}:${st.size}:${st.mtimeMs}`).digest('hex').slice(0, 16)}.xml`); }
function loadSla(langId: string) {
  if (slaCache.has(langId)) return;
  try { const f = cacheFile(langId); if (!existsSync(f)) return; const b = readFileSync(f); if (b.length < 1000 || b.toString('latin1', b.length - 10).trim().endsWith('</sleigh>') === false) return; const s = new SharedArrayBuffer(b.length); new Uint8Array(s).set(b); slaCache.set(langId, s); } catch { /* cache unavailable */ }
}
function saveSla(langId: string, s: SharedArrayBuffer) { try { const f = cacheFile(langId); if (existsSync(f)) return; const t = `${f}.${process.pid}`; writeFileSync(t, new Uint8Array(s)); renameSync(t, f); } catch { /* optional */ } }

const MAX = () => Number(process.env.OPSIS_WORKERS) || Math.max(1, Math.min(12, Math.floor(cpus().length / 2)));
const IDLE_MS = 600_000;

/** Threads shared by all the targets of the same processor: the grammar is loaded only once. */
class Pool {
  readonly langId: string; readonly compiler: string; readonly plain: boolean;
  /** The grammar of one program: that of its processor and the instructions of its table (see sleigh/exectable.ts). */
  readonly table?: number[]; #own?: SharedArrayBuffer;
  slots: Slot[] = [];
  queue: Job[] = [];
  #sweep?: NodeJS.Timeout;
  constructor(langId: string, compiler: string, plain: boolean, table?: number[]) { this.langId = langId; this.compiler = compiler; this.plain = plain; this.table = table; loadSla(langId); }

  pump() {
    while (this.queue.length) {
      const next = this.queue[0];
      let s = this.slots.find((x) => !x.job && !x.dead && x.image === next.owner) ?? this.slots.find((x) => !x.job && !x.dead);
      if (!s) {
        if (this.slots.length >= MAX()) return;
        // Avoids starting several cold threads before the first one has converted the grammar.
        if (this.slots.some((x) => !x.booted) && (this.table ? !this.#own : !slaCache.has(this.langId))) return;
        s = this.spawn();
      }
      const job = this.queue.shift()!;
      s.job = job;
      const ms = job.opts.timeoutMs ?? 60_000;
      job.timer = setTimeout(() => this.cancel(job, new Error(`Decompilation interrupted after ${ms} ms`)), ms + (s.booted ? 0 : 15_000));
      const req: WorkerRequest = s.image === job.owner ? job.req : { ...job.req, segments: job.owner.image.segments, imageSize: job.owner.image.size };
      s.image = job.owner;
      s.port.postMessage(req);
      Atomics.add(s.signal, 0, 1);
      Atomics.notify(s.signal, 0);
    }
  }
  spawn(): Slot {
    wasmModule ??= new WebAssembly.Module(readFileSync(join(enginesDir(), 'ghidra', 'decompile.wasm')));
    const { port1, port2 } = new MessageChannel();
    const sab = new SharedArrayBuffer(4);
    const init: WorkerInit = { port: port2, signal: sab, langId: this.langId, compiler: this.compiler, plain: this.plain, places: places(this.langId), slaXml: this.#own ?? slaCache.get(this.langId), ...(this.table && !this.#own ? { table: this.table } : {}), wasm: wasmModule, segments: [], imageSize: 0 };
    const worker = new Worker(workerUrl('ghidra', import.meta.url, './worker.ts'), { workerData: init, transferList: [port2], stdout: false, stderr: false, execArgv: ['--no-warnings'] });
    const slot: Slot = { worker, port: port1, signal: new Int32Array(sab), job: null, booted: false, dead: false, served: 0, mem: 0, image: null, idle: Date.now() };
    worker.unref();
    port1.unref();
    port1.on('message', (m: WorkerResponse) => {
      if (m.boot?.slaXml) { if (!slaCache.has(this.langId)) { slaCache.set(this.langId, m.boot.slaXml); saveSla(this.langId, m.boot.slaXml); } if (this.table) return; slot.booted = true; this.pump(); return; }
      if (m.boot?.tableXml) { this.#own ??= m.boot.tableXml; slot.booted = true; this.pump(); return; }
      slot.booted = true;
      const job = slot.job;
      if (!job) return;
      slot.job = null;
      slot.served++;
      slot.idle = Date.now();
      slot.mem = m.mem ?? 0;
      this.settle(job);
      if (m.error) { this.drop(slot); job.reject(new Error(m.error)); } else job.resolve({ outs: m.outs!, ms: m.ms ?? 0 });
      // Recycles the threads that have become too greedy.
      if (slot.mem > 1.5e9 && !slot.job) this.drop(slot);
      this.pump();
      this.#idle();
    });
    const fail = (e: Error) => {
      if (slot.dead) return;
      const job = slot.job;
      this.drop(slot);
      if (job) { this.settle(job); job.reject(e); }
      this.pump();
    };
    worker.on('error', fail);
    worker.on('exit', (c) => fail(new Error(`Decompiler thread ended (code ${c})`)));
    this.slots.push(slot);
    return slot;
  }
  /** Frees the memory of the threads that stayed unused for a long time. */
  #idle() { this.#sweep ??= setInterval(() => { for (const s of this.slots.filter((x) => !x.job && Date.now() - x.idle > IDLE_MS)) this.drop(s); if (!this.slots.length) { clearInterval(this.#sweep); this.#sweep = undefined; } }, 60_000).unref(); }
  settle(job: Job) { clearTimeout(job.timer); if (job.onAbort) job.opts.signal?.removeEventListener('abort', job.onAbort); }
  drop(slot: Slot) {
    slot.dead = true;
    slot.job = null;
    slot.image = null;
    this.slots = this.slots.filter((s) => s !== slot);
    slot.port.close();
    void slot.worker.terminate();
  }
  cancel(job: Job, e: Error) {
    this.settle(job);
    const q = this.queue.indexOf(job);
    if (q >= 0) this.queue.splice(q, 1);
    const slot = this.slots.find((s) => s.job === job);
    if (slot) this.drop(slot);
    job.reject(e);
    this.pump();
  }
}
const pools = new Map<string, Pool>();
const poolOf = (langId: string, compiler: string, plain = false, table?: number[]): Pool => { const k = `${langId}|${compiler}${plain ? '|plain' : ''}${table ? `|${createHash('sha1').update(table.join()).digest('hex')}` : ''}`; let p = pools.get(k); if (!p) pools.set(k, (p = new Pool(langId, compiler, plain, table))); return p; };
/** Prepares a background thread for a processor. */
export function prewarm(langId: string, compiler: string, plain = false, table?: number[]) { try { const p = poolOf(langId, compiler, plain, table); if (!p.slots.length) p.spawn(); } catch { /* optional preparation */ } }
/** Stops all the threads (end of program, tests). */
export function closePools() { for (const p of pools.values()) { for (const j of p.queue.splice(0)) { p.settle(j); j.reject(new Error('Decompiler closed')); } for (const s of [...p.slots]) p.drop(s); } pools.clear(); }

export class GhidraEngine {
  readonly langId: string;
  readonly compiler: string;
  readonly image: EngineImage;
  readonly plain: boolean;
  readonly table?: number[];
  #pool: Pool;
  #nextId = 1;
  #closed = false;

  constructor(langId: string, compiler: string, image: EngineImage, plain = false, table?: number[]) {
    this.langId = langId;
    this.compiler = compiler;
    this.image = image;
    this.plain = plain;
    this.table = table;
    this.#pool = poolOf(langId, compiler, plain, table);
  }
  /** Prepares a thread in advance (the first loading of a processor takes 0.1 to 2 s). */
  warm() { if (!this.#closed) prewarm(this.langId, this.compiler, this.plain, this.table); }
  get stats() { return { workers: this.#pool.slots.length, busy: this.#pool.slots.filter((s) => s.job).length, queued: this.#pool.queue.length, max: MAX() }; }

  exec(cmds: string[], state?: string, opts: ExecOptions = {}): Promise<ExecResult> {
    if (this.#closed) return Promise.reject(new Error('Decompiler closed'));
    return new Promise((resolve, reject) => {
      const job: Job = { owner: this, req: { id: this.#nextId++, cmds, state }, resolve, reject, opts };
      if (opts.signal?.aborted) return reject(new Error('Cancelled'));
      job.onAbort = () => this.#pool.cancel(job, new Error('Cancelled'));
      opts.signal?.addEventListener('abort', job.onAbort, { once: true });
      this.#pool.queue.push(job);
      this.#pool.pump();
    });
  }
  close() {
    if (this.#closed) return;
    this.#closed = true;
    for (const j of this.#pool.queue.filter((x) => x.owner === this)) this.#pool.cancel(j, new Error('Decompiler closed'));
    for (const s of [...this.#pool.slots]) { if (s.job?.owner === this) this.#pool.cancel(s.job, new Error('Decompiler closed')); else if (s.image === this && !s.job) s.image = null; }
  }
}
