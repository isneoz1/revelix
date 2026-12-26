// Running external tools: never a shell, separate arguments, bounded duration and output.
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { join } from 'node:path';

export interface RunResult { code: number | null; out: string; err: string; ms: number; cut: boolean; timedOut: boolean }
/** .cmd / .bat files: passed through cmd.exe with strictly escaped arguments. */
function command(file: string, args: string[]): [string, string[], any] {
  if (process.platform === 'win32' && /\.(cmd|bat)$/i.test(file)) {
    if (/[\r\n"%]/.test(file)) throw new Error(`Path refused for a .cmd script (it holds a character that cmd.exe would interpret): ${file}`);
    for (const a of args) if (/[\r\n"%!^&|<>]/.test(a)) throw new Error(`Argument refused for a .cmd script: ${a}`);
    return [join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'cmd.exe'), ['/d', '/v:off', '/s', '/c', `"${[file, ...args].map((a) => `"${a}"`).join(' ')}"`], { windowsVerbatimArguments: true }];
  }
  return [file, args, {}];
}
export function run(file: string, args: string[], o: { timeoutMs?: number; signal?: AbortSignal; max?: number; cwd?: string; input?: string | Buffer; env?: Record<string, string> } = {}): Promise<RunResult> {
  return new Promise((res, rej) => {
    const t0 = performance.now(), max = o.max ?? 4 << 20;
    let [f, a, x] = command(file, args);
    let out = '', err = '', cut = false, timedOut = false;
    const p = spawn(f, a, { cwd: o.cwd, shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, ...o.env }, ...x });
    const add = (k: 'o' | 'e') => (d: Buffer) => { if ((k === 'o' ? out : err).length > max) { cut = true; return; } if (k === 'o') out += d.toString('utf8'); else err += d.toString('utf8'); };
    p.stdout.on('data', add('o')); p.stderr.on('data', add('e'));
    p.on('error', (e) => rej(new Error(`Cannot start: ${e.message}`)));
    const kill = () => { try { if (process.platform === 'win32' && p.pid) spawn('taskkill', ['/pid', String(p.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' }); else p.kill('SIGKILL'); } catch { /* already finished */ } };
    const t = setTimeout(() => { timedOut = true; kill(); }, o.timeoutMs ?? 120_000);
    o.signal?.addEventListener('abort', kill, { once: true });
    p.on('close', (code) => { clearTimeout(t); res({ code, out, err, ms: performance.now() - t0, cut, timedOut }); });
    if (o.input !== undefined) p.stdin.end(o.input); else p.stdin.end();
  });
}
/** Interactive session (debugger, rizin, frida…). */
export class Repl {
  readonly id: string; readonly name: string; readonly proc: ChildProcessWithoutNullStreams; buf = ''; closed = false; code: number | null = null; readonly started = Date.now(); last = Date.now();
  constructor(id: string, name: string, file: string, args: string[], cwd?: string) {
    this.id = id; this.name = name;
    const [f, a, x] = command(file, args);
    this.proc = spawn(f, a, { cwd, shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], ...x }) as ChildProcessWithoutNullStreams;
    const add = (d: Buffer) => { this.buf += d.toString('utf8'); if (this.buf.length > 4 << 20) this.buf = this.buf.slice(-(2 << 20)); this.last = Date.now(); };
    this.proc.stdout.on('data', add); this.proc.stderr.on('data', add);
    this.proc.on('close', (c) => { this.closed = true; this.code = c; });
    this.proc.on('error', (e) => { this.closed = true; this.buf += `\n[error: ${e.message}]`; });
    this.proc.stdin.on('error', () => undefined);
  }
  /** Sends a command and waits for the output to settle. */
  async send(cmd: string, waitMs = 1500, maxMs = 30_000): Promise<string> {
    const at = this.buf.length;
    if (!this.closed) this.proc.stdin.write(cmd + '\n');
    const t0 = Date.now();
    this.last = t0;
    while (!this.closed && Date.now() - t0 < maxMs) { await new Promise((r) => setTimeout(r, 60)); const quiet = Date.now() - this.last; if (this.buf.length > at ? quiet > Math.min(waitMs, 700) : quiet > waitMs) break; }
    return this.buf.slice(at);
  }
  close() { try { this.proc.stdin.end(); } catch { /* closed */ } setTimeout(() => { if (!this.closed) this.proc.kill('SIGKILL'); }, 500).unref(); }
}
