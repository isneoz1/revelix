// Worker thread of the Vineflower Java decompiler (WebAssembly, or JavaScript otherwise).
import { parentPort } from 'node:worker_threads';

const port = parentPort!;
const waiting = new Map<number, (b: Uint8Array | null) => void>();
let seq = 0;
let vf: any;
port.on('message', async (m: any) => {
  if (m.type === 'class') { waiting.get(m.id)?.(m.data); waiting.delete(m.id); return; }
  if (m.type !== 'run') return;
  const messages: string[] = [];
  try {
    const warn = console.warn;
    console.warn = () => {};
    vf ??= await import('@run-slicer/vf');
    console.warn = warn;
    const res = await vf.decompile(m.names, {
      source: (name: string) => new Promise<Uint8Array | null>((res) => { const id = ++seq; waiting.set(id, res); port.postMessage({ type: 'need', id, job: m.job, name }); }),
      resources: m.resources ?? [],
      options: m.options ?? {},
      logger: { writeMessage: (level: string, text: string, e?: unknown) => { if ((level === 'warn' || level === 'error') && messages.length < 50) messages.push(`${text}${e ? ` : ${(e as any)?.message ?? e}` : ''}`); } },
    });
    port.postMessage({ type: 'done', job: m.job, res, messages });
  } catch (e: any) { port.postMessage({ type: 'fail', job: m.job, error: String(e?.message ?? e), messages }); }
});
