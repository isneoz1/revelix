// Thread hosting a Ghidra decompiler console (sandboxed WASM).
// The console is synchronous: requests are awaited with Atomics.wait, without yielding.
import { workerData, receiveMessageOnPort, type MessagePort } from 'node:worker_threads';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { GhidraHost, type VFile } from './wasmhost.ts';
import { slaToXmlV3, type OverflowFix } from '../sleigh/sla.ts';
import { Sleigh } from '../sleigh/sleigh.ts';
import { language, engineSpec, minimalLdefs } from '../sleigh/languages.ts';
import { enginesDir } from '../../util/paths.ts';
import { addPlaces, type Places } from './places.ts';
import { fixXml } from '../sleigh/fixes.ts';
import { tableXml } from '../sleigh/exectable.ts';

export interface WorkerInit {
  port: MessagePort;
  signal: SharedArrayBuffer;
  langId: string;
  compiler: string;
  /** Without the register names the specification gives to one chip. */
  plain?: boolean;
  /** Ports, control registers and memories the specifications forget. */
  places: Places;
  slaXml?: SharedArrayBuffer;
  /** Instructions of the table that nds.exec.it executes, to add to slaXml: a grammar for this program alone. */
  table?: number[];
  wasm?: WebAssembly.Module;
  segments: { off: number | bigint; data: Uint8Array; len: number }[];
  imageSize: number;
}
export interface WorkerRequest { id: number; state?: string; cmds: string[]; /** New image: the thread switches from one target to another. */ segments?: WorkerInit['segments']; imageSize?: number }
export interface WorkerResponse { id: number; outs?: string[]; error?: string; ms?: number; boot?: { slaXml?: SharedArrayBuffer; tableXml?: SharedArrayBuffer }; mem?: number }

const init = workerData as WorkerInit;
const signal = new Int32Array(init.signal);
const lang = language(init.langId);
const comp = lang.compilers.find((c) => c.id === init.compiler) ?? lang.compilers[0];

let xml: Uint8Array;
if (init.slaXml) xml = new Uint8Array(init.slaXml);
else {
  let fix: OverflowFix | undefined;
  if (lang.processor === 'x86') {
    const sl = Sleigh.get(lang.id), of = sl.registers.get('OF'), sh = sl.registers.get('F15') ?? sl.registers.get('NT');
    if (of && sh) fix = { space: sl.spaces[of.space].name, of: of.off, shadow: sh.off };
  }
  const b = fixXml(slaToXmlV3(readFileSync(join(enginesDir(), 'sleigh', lang.sla)), fix), lang.sla, lang.sets);
  const sab = new SharedArrayBuffer(b.length);
  xml = new Uint8Array(sab);
  xml.set(b);
  init.port.postMessage({ id: 0, boot: { slaXml: sab } } satisfies WorkerResponse);
}
if (init.table) {
  const b = Buffer.from(tableXml(Buffer.from(xml.buffer, xml.byteOffset, xml.length).toString('utf8'), lang.id, init.table).xml, 'utf8'), sab = new SharedArrayBuffer(b.length); xml = new Uint8Array(sab); xml.set(b);
  init.port.postMessage({ id: 0, boot: { tableXml: sab } } satisfies WorkerResponse);
}

let state: Uint8Array = new Uint8Array(0);
type Seg = { off: number; data: Uint8Array; len: number };
let segs: Seg[] = [], far: { off: bigint; data: Uint8Array; len: number }[] = [], imageSize = 0;
/** Segments beyond 2^52 are kept apart, with exact addresses. */
function setImage(l: WorkerInit['segments'], size: number) {
  const wide = l.some((s) => typeof s.off === 'bigint');
  far = wide ? l.map((s) => ({ ...s, off: BigInt(s.off) })).sort((a, b) => (a.off < b.off ? -1 : a.off > b.off ? 1 : 0)) : [];
  segs = wide ? [] : (l as Seg[]).slice().sort((a, b) => a.off - b.off);
  imageSize = size;
}
setImage(init.segments, init.imageSize);
const image: VFile = {
  get size() { return imageSize; },
  get wide() { return far.length ? readFar : null; },
  read(off, len) {
    const out = new Uint8Array(len);
    let lo = 0, hi = segs.length - 1, i = -1;
    while (lo <= hi) { const m = (lo + hi) >> 1; if (segs[m].off <= off) { i = m; lo = m + 1; } else hi = m - 1; }
    for (let k = Math.max(0, i); k < segs.length && segs[k].off < off + len; k++) {
      const s = segs[k], a = Math.max(off, s.off), b = Math.min(off + len, s.off + s.len);
      if (b > a) out.set(s.data.subarray(a - s.off, b - s.off), a - off);
    }
    return out;
  },
};
function readFar(off: bigint, len: number): Uint8Array {
  const out = new Uint8Array(len), end = off + BigInt(len);
  for (const s of far) { const e = s.off + BigInt(s.len); if (s.off >= end) break; if (e <= off) continue; const a = off > s.off ? off : s.off, b = end < e ? end : e; out.set(s.data.subarray(Number(a - s.off), Number(b - s.off)), Number(a - off)); }
  return out;
}
const files = new Map<string, VFile | Uint8Array>([
  ['/spec/lang.sla', xml], ['/spec/lang.pspec', Buffer.from(addPlaces(engineSpec(lang.pspec, lang.sla, init.plain).toString(), init.places, 'pspec'))], ['/spec/lang.cspec', Buffer.from(addPlaces(engineSpec(comp.spec, lang.sla).toString(), init.places, 'cspec'))],
  ['/spec/lang.ldefs', minimalLdefs(lang)], ['/img.bin', image],
  ['/state.xml', { get size() { return state.length; }, read: (o: number, l: number) => state.subarray(o, Math.min(state.length, o + l)) }],
]);

let req: WorkerRequest | null = null, queue: string[] = [], outs: string[] = [], cur = '', t0 = 0;
const clean = (s: string) => {
  const nl = s.indexOf('\n');
  s = nl < 0 ? '' : s.slice(nl + 1);
  return s.endsWith('[decomp]> ') ? s.slice(0, -10) : s;
};
let host: GhidraHost;
function next(): string | null {
  if (req) {
    outs.push(clean(cur));
    cur = '';
    if (queue.length) return queue.shift()! + '\n';
    init.port.postMessage({ id: req.id, outs, ms: performance.now() - t0, mem: host?.memoryBytes } satisfies WorkerResponse);
    req = null;
  }
  for (;;) {
    const seq = Atomics.load(signal, 0);
    const m = receiveMessageOnPort(init.port);
    if (m) {
      const r = m.message as WorkerRequest | { stop: true };
      if ('stop' in r) return null;
      if (!r.cmds.length) { init.port.postMessage({ id: r.id, outs: [] } satisfies WorkerResponse); continue; }
      req = r;
      t0 = performance.now();
      if (r.segments) setImage(r.segments, r.imageSize ?? 0);
      if (r.state !== undefined) state = new TextEncoder().encode(r.state);
      queue = [...r.cmds];
      outs = [];
      cur = '';
      return queue.shift()! + '\n';
    }
    Atomics.wait(signal, 0, seq);
  }
}

try {
  const wasm = init.wasm ?? new WebAssembly.Module(readFileSync(join(enginesDir(), 'ghidra', 'decompile.wasm')));
  host = new GhidraHost(wasm, { files, stdin: next, stdout: (s) => { cur += s; } });
  host.run(['-s', '/spec']);
} catch (e: any) {
  init.port.postMessage({ id: (req as WorkerRequest | null)?.id ?? -1, error: String(e?.stack ?? e) + (cur ? `\n${cur.slice(-400)}` : '') } satisfies WorkerResponse);
}
init.port.close();
