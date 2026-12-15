// Logic analyzer captures: sigrok (.sr), VCD, CSV, raw; decoding of serial, instrumentation and debug buses.
import { zip } from '../archive/archive.ts';
import { plural } from '../util/cut.ts';
import { firstPerRun } from '../util/scan.ts';

/** Samples: one bit mask per sample (32 channels at most). */
export interface Capture { rate: number; names: string[]; data: Uint32Array; format: string; notes?: string[] }
const UNIT: Record<string, number> = { '': 1, k: 1e3, K: 1e3, M: 1e6, G: 1e9 };
const PREFIX: Record<string, number> = { '': 1, m: 1e-3, u: 1e-6, n: 1e-9, p: 1e-12, f: 1e-15 };
const words = (raw: Buffer, unit: number) => { const out = new Uint32Array(Math.floor(raw.length / unit)), n = Math.min(unit, 4); for (let i = 0; i < out.length; i++) { let v = 0; for (let k = n - 1; k >= 0; k--) v = (v << 8) | raw[i * unit + k]; out[i] = v >>> 0; } return out; };
const MAXS = 60_000_000;

export function readCapture(b: Buffer, o: { rate?: number; channels?: number } = {}): Capture {
  if (b[0] === 0x50 && b[1] === 0x4b) return readSigrok(b, o.rate);
  const t = b.toString('latin1', 0, 8192);
  if (/\$timescale|\$enddefinitions/.test(t)) return readVcd(b);
  if (/^[^\n]*[,;\t]/.test(t) && firstPerRun(t, /\n/g, /\s*/y, /\n\s*-?[\d.eE+-]+\s*[,;\t]/y) !== null) return readCsv(b, o.rate);
  // One 0/1 value per line, under a header or not: what /(?:\s*[01]\s*\r?\n){n}/ accepts (blanks with a line feed
  // between the values), written so that each blank run splits one way only: the old form split them in every way
  // before failing, exponential in the number of values.
  if (/^\s*"?[A-Za-z][^\n]{0,60}\r?\n\s*(?:[01](?:(?!\n)\s)*\n\s*){3}[01](?:(?!\n)\s)*\n/.test(t) || /^\s*(?:[01](?:(?!\n)\s)*\n\s*){7}[01](?:(?!\n)\s)*\n/.test(t)) return readCsv(b, o.rate);
  const ch = Math.min(32, o.channels ?? 8);
  return { rate: o.rate ?? 1e6, names: Array.from({ length: ch }, (_, i) => `D${i}`), data: words(b, Math.ceil(ch / 8)), format: 'raw' };
}
function readSigrok(b: Buffer, rate?: number): Capture {
  const a = zip(b), meta = a.entries.find((e) => e.path === 'metadata');
  if (!meta) throw new Error('archive without “metadata”: not a sigrok capture');
  const m = meta.read().toString('utf8'), g = (k: string) => m.match(new RegExp(`^(?:(?=.)\\s)*${k}\\s*=\\s*(.*)$`, 'm'))?.[1]?.trim(), unit = Number(g('unitsize') ?? 1) || 1, rs = (g('samplerate') ?? '').match(/([\d.]+)\s*([kKMG]?)/), cap = g('capturefile') ?? 'logic-1';
  const num = (p: string) => Number(p.split('-')[2] ?? 0), parts = a.entries.filter((e) => e.path === cap || (e.path.startsWith(`${cap}-`) && /^\d+$/.test(e.path.slice(cap.length + 1)))).sort((x, y) => num(x.path) - num(y.path)), data = words(Buffer.concat(parts.map((p) => p.read())), unit), names: string[] = [];
  for (const q of m.matchAll(/^(?:(?=.)\s)*probe(\d+)\s*=\s*(.*)$/gm)) names[Number(q[1]) - 1] = q[2].trim();
  for (let i = 0; i < Math.min(unit * 8, 32); i++) names[i] = names[i] ? (/^\d+$/.test(names[i]) ? `D${i}` : names[i]) : `D${i}`;
  const hz = rate ?? (rs ? Number(rs[1]) * UNIT[rs[2]] : 1e6);
  // Analog channels (32-bit floats, one file per channel and per block): turned into levels by their own two states
  const ana = new Map<number, { path: string; block: number }[]>(); for (const e of a.entries) { const q = e.path.match(/^analog-1-(\d+)(?:-(\d+))?$/); if (q) { const l = ana.get(Number(q[1])) ?? []; l.push({ path: e.path, block: Number(q[2] ?? 1) }); ana.set(Number(q[1]), l); } }
  if (!ana.size) return { rate: hz, names: names.slice(0, 32), data, format: 'sigrok' };
  const col: { name: string; v: Uint8Array; cut: string }[] = [];
  for (const [ch, l] of [...ana].sort((x, y) => x[0] - y[0])) { const raw = Buffer.concat(l.sort((x, y) => x.block - y.block).map((x) => a.entries.find((e) => e.path === x.path)!.read())), f = levels(raw); col.push({ name: m.match(new RegExp(`^\\s*analog${ch}\\s*=\\s*(.*)$`, 'm'))?.[1]?.trim() ?? `A${ch}`, v: f.v, cut: f.text }); }
  const keep = data.length ? names.slice(0, Math.max(0, 32 - col.length)) : [], n = Math.max(data.length, ...col.map((x) => x.v.length)), out = new Uint32Array(n);
  for (let i = 0; i < n; i++) { let v = keep.length ? ((data[i] ?? 0) & (keep.length >= 32 ? 0xffffffff : 2 ** keep.length - 1)) >>> 0 : 0; for (let k = 0; k < col.length && keep.length + k < 32; k++) if (col[k].v[i]) v = (v | (1 << (keep.length + k))) >>> 0; out[i] = v; }
  return { rate: hz, names: [...keep, ...col.map((x) => x.name)].slice(0, 32), data: out, format: `sigrok, analog (${col.map((x) => `${x.name}: ${x.cut}`).join('; ')})` };
}
/** Levels of an analog channel: the two states are the 5th and 95th percentiles, the change is taken with hysteresis. */
function levels(raw: Buffer): { v: Uint8Array; text: string } {
  const n = raw.length >> 2, x = new Float32Array(n), step = Math.max(1, Math.floor(n / 100_000)), s: number[] = [];
  for (let i = 0; i < n; i++) { x[i] = raw.readFloatLE(i * 4); if (i % step === 0 && Number.isFinite(x[i])) s.push(x[i]); }
  s.sort((a, b) => a - b); const lo = s[Math.floor(s.length * 0.05)] ?? 0, hi = s[Math.floor(s.length * 0.95)] ?? 0, min = s[0] ?? 0, max = s[s.length - 1] ?? 0, a = hi - lo > 0.25 * (max - min) ? lo : min, b = hi - lo > 0.25 * (max - min) ? hi : max, up = a + (b - a) * 0.6, down = a + (b - a) * 0.4, v = new Uint8Array(n);
  let q = x[0] > (up + down) / 2 ? 1 : 0; for (let i = 0; i < n; i++) { if (q ? x[i] < down : x[i] > up) q ^= 1; v[i] = q; }
  return { v, text: `${+a.toFixed(3)} to ${+b.toFixed(3)} V, threshold ${+((up + down) / 2).toFixed(3)} V` };
}
function readVcd(b: Buffer): Capture {
  const s = b.toString('utf8'), ts = s.match(/\$timescale\s+(\d+)\s*([munpf]?)s/), unit = Number(ts?.[1] ?? 1) * PREFIX[ts?.[2] ?? 'n'], ids = new Map<string, number[]>(), names: string[] = []; let left = 0;
  for (const m of s.matchAll(/\$var\s+\w+\s+(\d+)\s+(\S+)\s+([^$]+?)\s*\$end/g)) if (!ids.has(m[2]) && /^\d+$/.test(m[1]) && m[0].split(/\s+/)[1] !== 'real') { // a bus gives one lane per bit, bit 0 first
    const w = Number(m[1]), l: number[] = [], name = m[3].trim().replace(/\s*\[\d+:\d+\]$/, ''); for (let q = 0; q < w; q++) { if (names.length >= 32) { left++; continue; } l.push(names.length); names.push(w === 1 ? m[3].trim() : `${name}${q}`); } ids.set(m[2], l);
  }
  const ev: [number, number][] = [];
  let now = 0, v = 0;
  let bus = '';
  for (const l of s.slice(Math.max(0, s.indexOf('$enddefinitions'))).split(/\s+/)) { if (bus) { const k = ids.get(l) ?? [], x = bus.slice(1).replace(/[xz]/gi, '0'); bus = ''; k.forEach((q, i) => { v = x[x.length - 1 - i] === '1' ? (v | (1 << q)) >>> 0 : (v & ~(1 << q)) >>> 0; }); } else if (/^[bB][01xzXZ]+$/.test(l)) bus = l; else if (l[0] === '#') { if (!ev.length || ev[ev.length - 1][1] !== v) ev.push([now, v]); now = Number(l.slice(1)); } else if (/^[01xzXZ]/.test(l) && ids.has(l.slice(1))) { const k = ids.get(l.slice(1))![0] ?? 32; if (k < 32) v = l[0] === '1' ? (v | (1 << k)) >>> 0 : (v & ~(1 << k)) >>> 0; } }
  ev.push([now, v]);
  const c = resample(ev.map(([t, x]) => [t * unit, x]), names, 'VCD', undefined, 1 / unit); if (left) c.notes = [`${plural(left, 'lane')} beyond the first 32 not read`]; return c;
}
function readCsv(b: Buffer, rate?: number): Capture {
  const L = b.toString('utf8').split(/\r?\n/).filter((x) => x && !x.startsWith('#') && !/^;\s/.test(x)), sep = ['\t', ';', ','].find((c) => L[0].includes(c)) ?? ',', head = /[A-Za-z]/.test(L[0]) ? L.shift()!.split(sep).map((x) => x.trim().replace(/^"|"$/g, '')) : L[0].split(sep).map((_, i) => (i ? `D${i - 1}` : 'Time')), rows = L.map((x) => x.split(sep).map(Number)).filter((r) => !r.some(Number.isNaN)), timed = /time|temps|^t$/i.test(head[0]) || rows.some((r) => r[0] !== 0 && r[0] !== 1), bits = (r: number[]) => r.reduce((a, v, i) => (v ? a | (1 << i) : a), 0) >>> 0;
  if (!timed) return { rate: rate ?? 1e6, names: head.slice(0, 32), data: Uint32Array.from(rows, bits), format: 'CSV' };
  const z = rows[0]?.[0] ?? 0;
  return resample(rows.map((r) => [r[0] - z, bits(r.slice(1, 33))]), head.slice(1, 33), 'timestamped CSV', rate);
}
/** Timestamped events (seconds) to regular samples, fine enough for the shortest interval. */
function resample(ev: [number, number][], names: string[], format: string, rate?: number, finest = Infinity): Capture {
  let step = Infinity;
  for (let i = 1; i < ev.length; i++) { const d = ev[i][0] - ev[i - 1][0]; if (d > 0) step = Math.min(step, d); }
  const total = ev[ev.length - 1]?.[0] ?? 0, fit = (n: number) => Math.max(1, n / Math.max(total, 1e-12)), r = rate ?? (step === Infinity ? Math.min(1e6, fit(MAXS - 2)) : Math.min(finest, 64 / step, Math.max(Math.min(8 / step, fit(MAXS - 2)), fit(4e6)))), want = Math.ceil(total * r) + 2, n = Math.min(MAXS, want), data = new Uint32Array(n);
  let k = 0;
  for (let i = 0; i < n; i++) { const t = (i + 0.5) / r; while (k + 1 < ev.length && ev[k + 1][0] <= t) k++; data[i] = ev[k]?.[1] ?? 0; }
  return { rate: r, names, data, format, ...(want > n ? { notes: [`only the first ${(n / r).toPrecision(4)} s are read at this rate (${total.toPrecision(4)} s in the file): give a lower rate`] } : {}) };
}
export function channel(c: Capture, q: string | number): number {
  if (typeof q === 'string') { const i = c.names.findIndex((n) => n.toLowerCase() === q.toLowerCase()); if (i >= 0) return i; }
  if (/^\d+$/.test(String(q)) && Number(q) < 32) return Number(q);
  throw new Error(`unknown channel “${q}” (present: ${c.names.join(', ')})`);
}
/** Positions of the level changes of a channel; “first” is the starting level. */
const EDGES = new WeakMap<Capture, Map<number, { first: number; at: Uint32Array }>>();
export function edges(c: Capture, k: number): { first: number; at: Uint32Array } { let m = EDGES.get(c); if (!m) EDGES.set(c, (m = new Map())); let e = m.get(k); if (!e) m.set(k, (e = findEdges(c, k))); return e; }
function findEdges(c: Capture, k: number): { first: number; at: Uint32Array } {
  const at: number[] = [], d = c.data;
  let p = d.length ? (d[0] >>> k) & 1 : 0;
  const first = p;
  for (let i = 1; i < d.length; i++) { const v = (d[i] >>> k) & 1; if (v !== p) { at.push(i); p = v; } }
  return { first, at: Uint32Array.from(at) };
}
/** Successive pulses of a channel: level, start, duration (samples). */
export interface Pulse { v: number; s: number; n: number }
export function pulses(c: Capture, k: number): Pulse[] { const e = edges(c, k), out: Pulse[] = []; let v = e.first, s = 0; for (const p of e.at) { out.push({ v, s, n: p - s }); v ^= 1; s = p; } out.push({ v, s, n: c.data.length - s }); return out; }
const BAUD = [50, 75, 110, 150, 300, 600, 1200, 2400, 4800, 7200, 9600, 10400, 14400, 19200, 28800, 31250, 38400, 57600, 74880, 76800, 115200, 125000, 128000, 230400, 250000, 256000, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000, 3000000, 4000000, 6000000, 8000000, 10000000, 12000000, 16000000, 20000000, 24000000];
/** Most likely baud rate: the one whose bit duration best divides the observed pulses. */
export function guessBaud(c: Capture, k: number): number | undefined {
  const w = pulses(c, k).slice(1, -1).map((p) => p.n).sort((a, b) => a - b);
  if (w.length < 6) return undefined;
  const lo = w[Math.floor(w.length * 0.03)], near = w.filter((n) => n <= lo * 12);
  let best: number | undefined, score = Infinity;
  for (const b of BAUD) {
    const T = c.rate / b;
    if (T < 1.5 || T < lo * 0.75 || T > lo * 1.35) continue;
    let e = 0;
    for (const n of near) { const q = n / T; e += Math.abs(q - Math.max(1, Math.round(q))); }
    e /= near.length;
    if (e < score - 1e-9) { score = e; best = b; }
  }
  return best ?? Math.round(c.rate / lo);
}
export function stats(c: Capture): any[] {
  return c.names.map((n, k) => {
    const p = pulses(c, k), mid = p.slice(1, -1).map((x) => x.n), hi = p.filter((x) => x.v).reduce((a, x) => a + x.n, 0);
    return { lane: n, edges: p.length - 1, high_level: c.data.length ? `${((hi / c.data.length) * 100).toFixed(1)}%` : '', ...(mid.length ? { min_pulse_us: +((mid.reduce((a, b) => Math.min(a, b)) / c.rate) * 1e6).toFixed(3), max_pulse_us: +((mid.reduce((a, b) => Math.max(a, b)) / c.rate) * 1e6).toFixed(1) } : {}), ...(mid.length > 8 ? { probable_uart_baud: guessBaud(c, k) } : {}) };
  });
}
export interface Ev { t: number; text: string; byte?: number; miso?: number; kind?: string }
const hx = (v: number, n = 2) => '0x' + (v >>> 0).toString(16).padStart(n, '0'), ascii = (v: number) => (v >= 32 && v < 127 ? ` '${String.fromCharCode(v)}'` : '');
const num = (b: number[]) => b.reduce((a, v) => a * 2 + v, 0), lsb = (b: number[]) => b.reduce((a, v, i) => a + v * 2 ** i, 0);

// ---------- UART and derived protocols ----------
export interface UartOpts { baud?: number; bits?: number; parity?: 'none' | 'even' | 'odd' | 'auto'; invert?: boolean }
export interface UartResult { events: Ev[]; baud: number; bits: number; parity: string; invert: boolean; errors: number; capped?: boolean }
export function uart(c: Capture, k: number, o: UartOpts): UartResult {
  const baud = o.baud ?? guessBaud(c, k) ?? 115200, idleLow = (() => { let best = 0, v = 1; for (const p of pulses(c, k)) if (p.n > best) { best = p.n; v = p.v; } return v === 0; })();
  const run = (bits: number, parity: string, inv: boolean): UartResult => {
    const T = c.rate / baud, out: Ev[] = [], d = c.data, n = d.length, x = inv ? 1 : 0, lv = (i: number) => ((d[i] >>> k) & 1) ^ x, at = (q: number) => { const i = Math.floor(q); return i < n ? lv(i) : 1; };
    let errors = 0, capped = false;
    for (let i = 1; i < n;) {
      if (!(lv(i - 1) === 1 && lv(i) === 0)) { i++; continue; }
      const mid = i + T / 2;
      if (at(mid) !== 0) { i++; continue; }
      let v = 0, ones = 0, p = mid, note = '', kind: string | undefined;
      for (let q = 0; q < bits; q++) { p += T; const b = at(p); v |= b << q; ones += b; }
      if (parity !== 'none') { p += T; if ((ones + at(p)) % 2 !== (parity === 'even' ? 0 : 1)) { note = ' (wrong parity)'; errors++; } }
      p += T;
      if (at(p) !== 1) {
        // Line held low: break
        let e = Math.floor(p);
        while (e < n && lv(e) === 0) e++;
        if (v === 0 && e - i > T * (bits + 2.5)) { out.push({ t: i / c.rate, text: `break (${(((e - i) / c.rate) * 1e6).toFixed(0)} µs)`, kind: 'break' }); i = e; continue; }
        note += ' (wrong stop bit)'; errors++;
      }
      if (note) kind = 'error';
      out.push({ t: i / c.rate, byte: v, text: `${hx(v, bits > 8 ? 3 : 2)}${ascii(v)}${note}`, kind });
      i = Math.max(i + 1, Math.floor(p + T * 0.2));
      if (out.length > 1_000_000) { capped = true; break; }
    }
    return { events: out, baud, bits, parity, invert: inv, errors, ...(capped ? { capped } : {}) };
  };
  const pop = (v: number) => { let n = 0; for (; v; v >>= 1) n += v & 1; return n; }, forced = o.bits !== undefined || (o.parity !== undefined && o.parity !== 'auto');
  const best = (inv: boolean): UartResult => {
    if (forced) return run(o.bits ?? 8, o.parity && o.parity !== 'auto' ? o.parity : 'none', inv);
    const a = run(8, 'none', inv), by = a.events.filter((e) => e.byte !== undefined).map((e) => e.byte!);
    if (by.length >= 8 && by.some((v) => v & 0x80) && by.some((v) => !(v & 0x80))) { if (by.every((v) => pop(v) % 2 === 0)) return run(7, 'even', inv); if (by.every((v) => pop(v) % 2 === 1)) return run(7, 'odd', inv); }
    if (a.errors > by.length * 0.15) { const alt = [run(8, 'even', inv), run(8, 'odd', inv), run(5, 'none', inv)].sort((x, y) => x.errors - y.errors)[0]; if (alt.errors < a.errors * 0.3) return alt; }
    return a;
  };
  if (o.invert !== undefined) return best(o.invert);
  const a = best(idleLow), b = best(!idleLow), rate = (u: UartResult) => (u.errors + 0.5) / (u.events.length + 1);
  return rate(b) < rate(a) * 0.5 ? b : a;
}
const crc16 = (b: number[]) => { let c = 0xffff; for (const v of b) { c ^= v; for (let i = 0; i < 8; i++) c = c & 1 ? (c >>> 1) ^ 0xa001 : c >>> 1; } return c; };
const MODBUS: Record<number, string> = { 1: 'read coils', 2: 'read discrete inputs', 3: 'read holding registers', 4: 'read input registers', 5: 'write single coil', 6: 'write single register', 15: 'write multiple coils', 16: 'write multiple registers', 17: 'report server ID', 22: 'mask write register', 23: 'read/write multiple registers', 43: 'identification' };
/** Frames separated by a silence of at least “chars” characters. */
function frames(u: UartResult, chars: number): { t: number; b: number[] }[] { const T = (u.bits + 2) / u.baud, out: { t: number; b: number[] }[] = []; let last = -Infinity; for (const e of u.events) { if (e.byte === undefined) continue; if (e.t - last > T * chars || !out.length) out.push({ t: e.t, b: [] }); out[out.length - 1].b.push(e.byte); last = e.t; } return out; }
export function modbus(u: UartResult): Ev[] { return frames(u, 2.6).map(({ t, b }) => { const ok = b.length >= 4 && crc16(b.slice(0, -2)) === (b[b.length - 2] | (b[b.length - 1] << 8)), f = b[1] & 0x7f; return { t, kind: ok ? 'frame' : 'error', text: b.length < 4 ? `short frame ${Buffer.from(b).toString('hex')}` : `slave ${b[0]}, ${b[1] & 0x80 ? `exception ${b[2]} on ` : ''}${MODBUS[f] ?? `function ${f}`} ${Buffer.from(b.slice(2, -2)).toString('hex')}  CRC ${ok ? 'correct' : 'WRONG'}` }; }); }
const MIDI1: Record<number, [string, number]> = { 0x80: ['note off', 2], 0x90: ['note on', 2], 0xa0: ['key pressure', 2], 0xb0: ['control change', 2], 0xc0: ['program change', 1], 0xd0: ['channel pressure', 1], 0xe0: ['pitch bend', 2], 0xf1: ['time code', 1], 0xf2: ['song position', 2], 0xf3: ['song select', 1] };
const MIDIS: Record<number, string> = { 0xf6: 'tune request', 0xf8: 'clock', 0xfa: 'start', 0xfb: 'continue', 0xfc: 'stop', 0xfe: 'active sensing', 0xff: 'reset' };
const MIDIC: Record<number, string> = { 120: 'all sound off', 121: 'reset all controllers', 122: 'local control', 123: 'all notes off', 124: 'omni off', 125: 'omni on', 126: 'mono', 127: 'poly' };
export function midi(u: UartResult): Ev[] {
  const out: Ev[] = [];
  let st = 0, args: number[] = [], t0 = 0, sx: number[] | null = null;
  for (const e of u.events) {
    const v = e.byte;
    if (v === undefined) continue;
    if (v >= 0xf8) { out.push({ t: e.t, text: MIDIS[v] ?? hx(v) }); continue; }
    if (sx) { if (v < 0x80) { sx.push(v); continue; } out.push({ t: t0, text: `system exclusive ${v === 0xf7 ? '' : 'interrupted '}${Buffer.from(sx).toString('hex')}` }); sx = null; if (v === 0xf7) continue; }
    if (v === 0xf0) { sx = []; t0 = e.t; st = 0; continue; }
    if (v & 0x80) { st = v; args = []; t0 = e.t; if (v === 0xf6) { out.push({ t: e.t, text: MIDIS[v] }); st = 0; } continue; }
    if (!st) continue;
    if (!args.length) t0 = e.t;
    args.push(v);
    const d = MIDI1[st >= 0xf0 ? st : st & 0xf0];
    if (!d || args.length < d[1]) continue;
    out.push({ t: t0, text: `${d[0]}${st < 0xf0 ? ` channel ${(st & 15) + 1}` : ''} ${(st & 0xf0) === 0xb0 && MIDIC[args[0]] ? `${MIDIC[args[0]]} (${args[1]})` : (st & 0xf0) === 0xe0 ? (args[0] | (args[1] << 7)) - 8192 : args.join(' ')}` });
    args = [];
    if (st >= 0xf0) st = 0;
  }
  return out;
}
export function lin(u: UartResult): Ev[] {
  const out: Ev[] = [], groups: { t: number; b: number[] }[] = [], sum = (b: number[]) => { let s = 0; for (const v of b) { s += v; if (s > 255) s -= 255; } return ~s & 255; };
  for (const e of u.events) { if (e.kind === 'break') groups.push({ t: e.t, b: [] }); else if (e.byte !== undefined && groups.length) groups[groups.length - 1].b.push(e.byte); }
  for (const { t, b } of groups) {
    if (b[0] !== 0x55) { out.push({ t, text: `sync missing: ${Buffer.from(b).toString('hex')}`, kind: 'error' }); continue; }
    const pid = b[1] ?? 0, id = pid & 63, bit = (n: number) => (id >> n) & 1, p = (bit(0) ^ bit(1) ^ bit(2) ^ bit(4)) | ((1 ^ bit(1) ^ bit(3) ^ bit(4) ^ bit(5)) << 1), d = b.slice(2, -1), ck = b[b.length - 1];
    out.push({ t, text: `ID ${hx(id)}${p === pid >> 6 ? '' : ' (wrong parity)'}${b.length > 3 ? ` data ${Buffer.from(d).toString('hex')} checksum ${ck === sum(d) ? 'classic, correct' : ck === sum([pid, ...d]) ? 'enhanced, correct' : 'WRONG'}` : ' no response'}` });
  }
  return out;
}
export function dmx(u: UartResult): Ev[] { const out: Ev[] = []; let cur: number[] | null = null, t = 0; const end = () => { if (cur?.length) out.push({ t, text: `code ${hx(cur[0])}, ${cur.length - 1} channels: ${cur.slice(1, 33).join(' ')}${cur.length > 33 ? '…' : ''}` }); }; for (const e of u.events) { if (e.kind === 'break') { end(); cur = []; t = e.t; } else if (cur && e.byte !== undefined) cur.push(e.byte); } end(); return out; }

// ---------- I²C ----------
export function i2c(c: Capture, scl: number, sda: number): Ev[] {
  const out: Ev[] = [];
  let bit = 0, v = 0, on = false, first = true, pc = 1, pd = 1;
  for (let i = 0; i < c.data.length && out.length < 1_000_000; i++) {
    const C = (c.data[i] >>> scl) & 1, D = (c.data[i] >>> sda) & 1;
    if (C && pc && pd !== D) { if (!D) { out.push({ t: i / c.rate, text: on ? 'repeated start' : 'start', kind: 'start' }); on = true; first = true; } else { if (on) out.push({ t: i / c.rate, text: `stop${bit > 1 ? ` (byte cut after ${plural(bit - 1, 'bit')})` : ''}`, kind: 'stop' }); on = false; } bit = 0; v = 0; }
    else if (on && C && !pc) { if (bit < 8) { v = (v << 1) | D; bit++; } else { out.push(first ? { t: i / c.rate, kind: `addr${v & 1 ? 'R' : 'W'}${D ? '-' : '+'}`, miso: v >> 1, text: `address ${hx(v >> 1)} ${v & 1 ? 'read' : 'write'} ${D ? 'NACK' : 'ACK'}` } : { t: i / c.rate, byte: v, text: `${hx(v)} ${D ? 'NACK' : 'ACK'}` }); first = false; bit = 0; v = 0; } }
    pc = C; pd = D;
  }
  return out;
}
/** Grouped I²C transactions: address, bytes written, bytes read. */
export function i2cTransfers(ev: Ev[]): Ev[] {
  const out: Ev[] = [];
  let cur: string[] = [], t = 0, data: number[] = [];
  const flush = () => { if (data.length) { cur.push(data.map((v) => v.toString(16).padStart(2, '0')).join(' ')); data = []; } };
  for (const e of ev) {
    if (e.kind === 'start') { if (!cur.length) t = e.t; flush(); }
    else if (e.kind?.startsWith('addr')) { flush(); cur.push(`${cur.length ? '→ ' : ''}${hx(e.miso!)} ${e.kind[4] === 'R' ? 'reads' : 'writes'}${e.kind[5] === '-' ? ' (no response)' : ''}`); }
    else if (e.byte !== undefined) data.push(e.byte);
    else if (e.kind === 'stop') { flush(); if (cur.length) out.push({ t, text: cur.join(' ') }); cur = []; }
  }
  flush();
  if (cur.length) out.push({ t, text: `${cur.join(' ')} (incomplete)` });
  return out;
}

// ---------- SPI and memories ----------
export interface SpiOpts { clk: number; mosi?: number; miso?: number; cs?: number; mode?: number; bits?: number; lsb?: boolean; csHigh?: boolean }
export function spi(c: Capture, o: SpiOpts): Ev[] {
  const out: Ev[] = [], cpol = (o.mode ?? 0) >> 1, cpha = (o.mode ?? 0) & 1, bits = o.bits ?? 8, edge = cpol ^ cpha ? 0 : 1, hn = Math.ceil(bits / 4);
  let a = 0, b = 0, n = 0, prev = c.data.length ? (c.data[0] >>> o.clk) & 1 : 0, sel = false;
  for (let i = 1; i < c.data.length && out.length < 1_000_000; i++) {
    const x = c.data[i], cs = o.cs === undefined ? 0 : ((x >>> o.cs) & 1) ^ (o.csHigh ? 1 : 0), k = (x >>> o.clk) & 1;
    if (o.cs !== undefined) { if (!cs && !sel) { sel = true; n = a = b = 0; out.push({ t: i / c.rate, text: 'chip select', kind: 'start' }); } else if (cs && sel) { sel = false; out.push({ t: i / c.rate, text: n ? `end (${n} pending bits)` : 'end', kind: 'stop' }); } }
    if (!cs && k !== prev && k === edge) { const m = o.mosi === undefined ? 0 : (x >>> o.mosi) & 1, s = o.miso === undefined ? 0 : (x >>> o.miso) & 1; if (o.lsb) { a += m * 2 ** n; b += s * 2 ** n; } else { a = a * 2 + m; b = b * 2 + s; } if (++n === bits) { out.push({ t: i / c.rate, byte: o.mosi !== undefined ? a : b, miso: o.miso !== undefined ? b : undefined, text: [o.mosi !== undefined ? `MOSI ${hx(a, hn)}` : '', o.miso !== undefined ? `MISO ${hx(b, hn)}` : ''].filter(Boolean).join('  ') }); n = a = b = 0; } }
    prev = k;
  }
  return out;
}
/** SPI transfers grouped by chip select. */
export function spiTransfers(ev: Ev[]): { t: number; mosi: number[]; miso: number[] }[] { const out: { t: number; mosi: number[]; miso: number[] }[] = []; let cur: { t: number; mosi: number[]; miso: number[] } | null = null; for (const e of ev) { if (e.kind === 'start') { cur = { t: e.t, mosi: [], miso: [] }; out.push(cur); } else if (e.byte !== undefined) { if (!cur) { cur = { t: e.t, mosi: [], miso: [] }; out.push(cur); } cur.mosi.push(e.byte); cur.miso.push(e.miso ?? 0); } } return out.filter((x) => x.mosi.length); }
// command → name, address bytes, dummy bytes
const FLASH: Record<number, [string, number, number]> = { 0x01: ['write status', 0, 0], 0x02: ['page program', 3, 0], 0x03: ['read', 3, 0], 0x04: ['write disable', 0, 0], 0x05: ['read status', 0, 0], 0x06: ['write enable', 0, 0], 0x0b: ['fast read', 3, 1], 0x12: ['page program (4-byte)', 4, 0], 0x13: ['read (4-byte)', 4, 0], 0x15: ['read status 3', 0, 0], 0x1f: ['Adesto ID', 0, 0], 0x20: ['erase 4 KiB sector', 3, 0], 0x35: ['read status 2', 0, 0], 0x3b: ['dual read', 3, 1], 0x4b: ['unique ID', 3, 1], 0x50: ['volatile status', 0, 0], 0x52: ['erase 32 KiB block', 3, 0], 0x53: ['page to buffer 1', 3, 0], 0x5a: ['read SFDP', 3, 1], 0x60: ['chip erase', 0, 0], 0x66: ['reset enable', 0, 0], 0x6b: ['quad read', 3, 1], 0x84: ['write buffer 1', 3, 0], 0x90: ['manufacturer ID', 3, 0], 0x99: ['reset', 0, 0], 0x9f: ['JEDEC ID', 0, 0], 0xab: ['release power-down / ID', 3, 0], 0xb7: ['4-byte addresses', 0, 0], 0xb9: ['power-down', 0, 0], 0xbb: ['dual I/O read', 3, 1], 0xc7: ['chip erase', 0, 0], 0xd7: ['read status (AT45)', 0, 0], 0xd8: ['erase 64 KiB block', 3, 0], 0xe9: ['3-byte addresses', 0, 0], 0xeb: ['quad I/O read', 3, 1] };
const JEDEC: Record<number, string> = { 0x01: 'Spansion/Infineon', 0x1c: 'EON', 0x1f: 'Adesto/Atmel', 0x20: 'Micron/ST', 0x5e: 'Zbit', 0x62: 'Sanyo', 0x68: 'Boya', 0x85: 'Puya', 0x8c: 'ESMT', 0x9d: 'ISSI', 0xa1: 'Fudan', 0xba: 'Zetta', 0xbf: 'SST/Microchip', 0xc2: 'Macronix', 0xc8: 'GigaDevice', 0xe0: 'Bohong', 0xef: 'Winbond', 0xf8: 'Fidelix' };
export function spiFlash(ev: Ev[]): { events: Ev[]; image: Map<number, number> } {
  const image = new Map<number, number>(), events = spiTransfers(ev).map(({ t, mosi, miso }): Ev => {
    const f = FLASH[mosi[0]];
    if (!f) return { t, text: `command ${hx(mosi[0])} ${Buffer.from(mosi.slice(1, 33)).toString('hex')}` };
    const ad = f[1] && mosi.length > f[1] ? mosi.slice(1, 1 + f[1]).reduce((a, v) => a * 256 + v, 0) : undefined, read = /read|\bID\b/.test(f[0]), d = (read ? miso : mosi).slice(1 + f[1] + f[2]);
    if (ad !== undefined && /^(read|fast read|read \(4-byte\))$/.test(f[0])) d.forEach((v, i) => image.set(ad + i, v));
    return { t, text: `${f[0]}${ad !== undefined ? ` @${hx(ad, 6)}` : ''}${d.length ? ` ${Buffer.from(d.slice(0, 32)).toString('hex')}${d.length > 32 ? `… (${plural(d.length, 'byte')})` : ''}` : ''}${mosi[0] === 0x9f ? ` — ${JEDEC[miso[1]] ?? 'unknown manufacturer'}${miso[3] >= 10 && miso[3] <= 32 ? `, ${2 ** (miso[3] - 10)} KiB` : ''}` : ''}` };
  });
  return { events, image };
}
const SDCMD: Record<number, string> = { 0: 'GO_IDLE_STATE', 1: 'SEND_OP_COND', 8: 'SEND_IF_COND', 9: 'SEND_CSD', 10: 'SEND_CID', 12: 'STOP_TRANSMISSION', 13: 'SEND_STATUS', 16: 'SET_BLOCKLEN', 17: 'READ_SINGLE_BLOCK', 18: 'READ_MULTIPLE_BLOCK', 24: 'WRITE_BLOCK', 25: 'WRITE_MULTIPLE_BLOCK', 41: 'SD_SEND_OP_COND', 55: 'APP_CMD', 58: 'READ_OCR', 59: 'CRC_ON_OFF' };
export function sdSpi(ev: Ev[]): Ev[] {
  const out: Ev[] = [];
  for (const { t, mosi, miso } of spiTransfers(ev)) for (let i = 0; i + 6 <= mosi.length; i++) {
    if ((mosi[i] & 0xc0) !== 0x40) continue;
    const cmd = mosi[i] & 63, arg = mosi.slice(i + 1, i + 5).reduce((a, v) => a * 256 + v, 0);
    let r = i + 6;
    while (r < miso.length && miso[r] & 0x80 && r < i + 16) r++;
    let text = `CMD${cmd} ${SDCMD[cmd] ?? ''} argument ${hx(arg, 8)} → ${r < miso.length ? `R1 ${hx(miso[r])}` : 'no response'}`, e = r + 1;
    if (cmd === 17 || cmd === 9 || cmd === 10) { while (e < miso.length && miso[e] === 0xff) e++; if (miso[e] === 0xfe) { const n = cmd === 17 ? 512 : 16, d = miso.slice(e + 1, e + 1 + n); text += `, ${plural(d.length, 'byte')} ${Buffer.from(d.slice(0, 16)).toString('hex')}${d.length > 16 ? '…' : ''}`; e += n + 2; } }
    out.push({ t, text });
    i = Math.max(i + 5, e - 1);
  }
  return out;
}

// ---------- 1-Wire ----------
const OW_ROM: Record<number, string> = { 0x33: 'read ROM', 0x0f: 'read ROM', 0xcc: 'skip ROM', 0x55: 'match ROM', 0xf0: 'search ROM', 0xec: 'alarm search', 0x3c: 'overdrive skip ROM', 0x69: 'overdrive match ROM' };
const OW_FAM: Record<number, string> = { 0x01: 'DS1990A', 0x10: 'DS18S20', 0x12: 'DS2406', 0x1d: 'DS2423', 0x20: 'DS2450', 0x22: 'DS1822', 0x26: 'DS2438', 0x28: 'DS18B20', 0x29: 'DS2408', 0x2d: 'DS2431', 0x33: 'DS2432', 0x3a: 'DS2413', 0x3b: 'DS1825' };
const crc8 = (b: number[]) => { let c = 0; for (const v of b) { c ^= v; for (let i = 0; i < 8; i++) c = c & 1 ? (c >>> 1) ^ 0x8c : c >>> 1; } return c; };
const romText = (r: number[]) => `${Buffer.from(r).toString('hex')} ${OW_FAM[r[0]] ?? ''} CRC ${crc8(r.slice(0, 7)) === r[7] ? 'correct' : 'wrong'}`.replace(/ {2,}/g, ' ');
export function oneWire(c: Capture, k: number): Ev[] {
  const out: Ev[] = [];
  let v = 0, n = 0, stage = '', rom: number[] = [], search: number[] = [], t0 = 0;
  for (const p of pulses(c, k)) {
    if (p.v) continue;
    const us = (p.n / c.rate) * 1e6, t = p.s / c.rate;
    if (us > 400) { out.push({ t, text: 'reset', kind: 'reset' }); n = v = 0; stage = 'presence'; rom = []; continue; }
    if (stage === 'presence' && us > 50) { out.push({ t, text: 'presence' }); stage = 'command'; continue; }
    if (us > 130) continue;
    const bit = us < 20 ? 1 : 0;
    if (stage === 'search') { if (!search.length) t0 = t; search.push(bit); if (search.length === 192) { out.push({ t: t0, text: `found ${romText(Array.from({ length: 8 }, (_, i) => lsb(Array.from({ length: 8 }, (_2, j) => search[(i * 8 + j) * 3 + 2]))))}` }); stage = 'data'; n = v = 0; } continue; }
    if (!n) t0 = t;
    v |= bit << n;
    if (++n < 8) continue;
    if (stage === 'command' || stage === 'presence') { out.push({ t: t0, byte: v, text: `${hx(v)} ${OW_ROM[v] ?? 'unknown ROM command'}` }); stage = v === 0xf0 || v === 0xec ? 'search' : v === 0x33 || v === 0x55 || v === 0x0f || v === 0x69 ? 'rom' : 'data'; search = []; }
    else { out.push({ t: t0, byte: v, text: hx(v) }); if (stage === 'rom') { rom.push(v); if (rom.length === 8) { out.push({ t: t0, text: `device ${romText(rom)}` }); stage = 'data'; } } }
    n = v = 0;
  }
  return out;
}

// ---------- JTAG and SWD ----------
const TAP: Record<string, [string, string]> = { reset: ['idle', 'reset'], idle: ['idle', 'selDR'], selDR: ['capDR', 'selIR'], capDR: ['shDR', 'ex1DR'], shDR: ['shDR', 'ex1DR'], ex1DR: ['pauDR', 'updDR'], pauDR: ['pauDR', 'ex2DR'], ex2DR: ['shDR', 'updDR'], updDR: ['idle', 'selDR'], selIR: ['capIR', 'reset'], capIR: ['shIR', 'ex1IR'], shIR: ['shIR', 'ex1IR'], ex1IR: ['pauIR', 'updIR'], pauIR: ['pauIR', 'ex2IR'], ex2IR: ['shIR', 'updIR'], updIR: ['idle', 'selDR'] };
const bitsHex = (b: number[]) => { let v = 0n; for (let i = b.length - 1; i >= 0; i--) v = (v << 1n) | BigInt(b[i]); return `0x${v.toString(16).padStart(Math.ceil(b.length / 4), '0')}`; };
export function jtag(c: Capture, o: { tck: number; tms: number; tdi?: number; tdo?: number }): Ev[] {
  const out: Ev[] = [];
  let st = 'reset', di: number[] = [], dO: number[] = [], t0 = 0, prev = c.data.length ? (c.data[0] >>> o.tck) & 1 : 0;
  for (let i = 1; i < c.data.length && out.length < 500_000; i++) {
    const k = (c.data[i] >>> o.tck) & 1;
    if (k && !prev) {
      const y = c.data[i - 1], t = i / c.rate;
      if (st === 'shDR' || st === 'shIR') { if (!di.length) t0 = t; di.push(o.tdi === undefined ? 0 : (y >>> o.tdi) & 1); dO.push(o.tdo === undefined ? 0 : (y >>> o.tdo) & 1); }
      const nx = TAP[st][(y >>> o.tms) & 1];
      if (nx === 'updDR' || nx === 'updIR') {
        if (di.length) { const r = bitsHex(dO), id = nx === 'updDR' && di.length === 32 && dO[0] === 1 ? Number(BigInt(r)) : 0; out.push({ t: t0, kind: nx, text: `${nx === 'updIR' ? 'IR' : 'DR'} (${plural(di.length, 'bit')})${o.tdi !== undefined ? ` in ${bitsHex(di)}` : ''}${o.tdo !== undefined ? ` out ${r}` : ''}${id && id !== 0xffffffff ? ` — if IDCODE: manufacturer ${(id >> 1) & 0x7ff}, part ${hx((id >>> 12) & 0xffff, 4)}, version ${id >>> 28}` : ''}` }); }
        di = []; dO = [];
      }
      if (nx === 'reset') { if (st !== 'reset') out.push({ t, text: 'TAP reset', kind: 'reset' }); di = []; dO = []; }
      st = nx;
    }
    prev = k;
  }
  return out;
}
const DPR = ['IDCODE/DPIDR', 'CTRL/STAT', 'RESEND', 'RDBUFF'], DPW = ['ABORT', 'CTRL/STAT', 'SELECT', 'TARGETSEL'], AP = ['CSW', 'TAR', 'TAR_HI', 'DRW'], ACK: Record<number, string> = { 1: 'OK', 2: 'WAIT', 4: 'FAULT' };
export function swd(c: Capture, clk: number, dio: number): Ev[] {
  // The host writes on falling edges, the target on rising ones: each is read just before the opposite edge
  const up: number[] = [], dn: number[] = [], at: number[] = [], out: Ev[] = [];
  for (let i = 1, p = c.data.length ? (c.data[0] >>> clk) & 1 : 0; i < c.data.length; i++) { const k = (c.data[i] >>> clk) & 1; if (k !== p) { const v = (c.data[i - 1] >>> dio) & 1; if (k) { up.push(v); at.push(i); } else if (up.length) dn[up.length - 1] = v; p = k; } }
  const par = (b: number[]) => b.reduce((a, v) => a ^ v, 0);
  let ones = 0, select = 0;
  for (let i = 0; i + 12 < up.length && out.length < 500_000;) {
    if (up[i]) {
      const a = up.slice(i, i + 8);
      if (ones < 45 && a[5] === (a[1] ^ a[2] ^ a[3] ^ a[4]) && a[6] === 0 && a[7] === 1) {
        const ap = a[1], rd = a[2], addr = a[3] | (a[4] << 1), ack = (dn[i + 8] ?? 1) | ((dn[i + 9] ?? 1) << 1) | ((dn[i + 10] ?? 1) << 2), reg = ap ? `AP ${addr === 3 && (select & 0xf0) === 0xf0 ? 'IDR' : AP[addr]}` : `DP ${rd ? DPR[addr] : DPW[addr]}`, t = at[i] / c.rate;
        if (ack === 1) {
          const d = rd ? dn.slice(i + 11, i + 43) : up.slice(i + 13, i + 45), pb = rd ? dn[i + 43] : up[i + 45];
          if (d.length === 32 && pb !== undefined) { const v = lsb(d); if (!ap && !rd && addr === 2) select = v; out.push({ t, text: `${rd ? 'reads' : 'writes'} ${reg} = ${hx(v, 8)}${par(d) === pb ? '' : ' (wrong parity)'}` }); i += rd ? 45 : 46; ones = 0; continue; }
        } else { out.push({ t, text: `${rd ? 'reads' : 'writes'} ${reg}: ${ACK[ack] ?? 'no response'}` }); i += ack === 7 || ack === 0 ? 12 : 13; ones = 0; continue; }
      }
      if (++ones === 50) out.push({ t: at[i] / c.rate, text: 'line reset', kind: 'reset' });
    } else {
      if (ones >= 50 && lsb(up.slice(i, i + 16)) === 0xe79e) { out.push({ t: at[i] / c.rate, text: 'JTAG → SWD switch' }); i += 16; ones = 0; continue; }
      ones = 0;
    }
    i++;
  }
  return out;
}

// ---------- CAN ----------
const CANBR = [10000, 20000, 50000, 83333, 100000, 125000, 250000, 500000, 800000, 1000000], FDLEN = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64];
interface CanFrame { end: number; id: number; ext: boolean; fd: boolean; rtr: number; esi: number; n: number; data: number[]; crc: boolean | null; ack: boolean; note?: string }
export function can(c: Capture, k: number, o: { baud?: number; dataBaud?: number } = {}): { events: Ev[]; baud: number; dataBaud?: number } {
  const g = guessBaud(c, k) ?? 500000, baud = o.baud ?? CANBR.reduce((a, v) => (Math.abs(v - g) < Math.abs(a - g) ? v : a)), T = c.rate / baud, d = c.data, out: Ev[] = [], lvl = (i: number) => (i < d.length ? (d[i] >>> k) & 1 : 1);
  // CAN FD: data phase at the rate given, else at each usual rate not below the nominal one: the check code decides
  let rates = o.dataBaud ? [o.dataBaud] : [...new Set([baud, baud * 2, baud * 4, baud * 5, baud * 8, baud * 10, 1e6, 2e6, 4e6, 5e6, 8e6])].filter((v) => v >= baud && c.rate / v >= 2), dataBaud = 0;
  /** Reading of a frame: sample point “sp” in the bit, resynchronization strength “gain” on falling edges. */
  const frame = (start: number, sp: number, gain: number, TD = T): CanFrame | null => {
    const bits: number[] = [], wire: number[] = []; let dynamic = 0, tailStuff = false;
    let pos = start - 0.5, per = T, last = -1, run = 0, fd = false, stuffed = true, bad = false;
    const raw = (): number => { const lo = Math.max(start + 1, Math.ceil(pos - per * 0.45)), hi = Math.min(d.length - 1, Math.floor(pos + per * 0.45) + 1); for (let q = lo; q <= hi; q++) if (lvl(q - 1) === 1 && lvl(q) === 0) { pos += (q - 0.5 - pos) * gain; break; } const v = lvl(Math.round(pos + per * sp)); pos += per; return v; };
    const next = (): number => { const v = raw(); wire.push(v); tailStuff = false; if (stuffed) { if (v === last) run++; else { run = 1; last = v; } if (run === 5) { const x = raw(); if (x === v) bad = true; wire.push(x); dynamic++; tailStuff = true; last = x; run = 1; } } return v; };
    const take = (n: number) => { let v = 0; for (let q = 0; q < n && !bad; q++) { const b = next(); bits.push(b); v = v * 2 + b; } return v; };
    if (take(1) !== 0) return null;
    let id = take(11), ext = false, rtr = take(1), brs = 0, esi = 0;
    if (take(1)) { ext = true; id = id * 2 ** 18 + take(18); rtr = take(1); fd = take(1) === 1; if (!fd) take(1); } else fd = take(1) === 1;
    if (fd) { take(1); brs = take(1); if (brs) { pos -= (T - TD) * (1 - sp); per = TD; } esi = take(1); } // the rate changes at the sample point of the BRS bit
    const dlc = take(4), n = fd ? FDLEN[dlc] : Math.min(8, dlc), data: number[] = [];
    if (fd || !rtr) for (let q = 0; q < n && !bad; q++) data.push(take(8));
    if (bad) return null;
    const r: CanFrame = { end: 0, id, ext, fd, rtr, esi, n, data, crc: null, ack: false };
    if (fd) {
      // After the data, fixed stuff bits: one before the field and one after every four bits. The one before the field takes
      // the place of a dynamic bit that would have fallen there. ISO 11898-1:2015 puts the count of stuff bits first.
      if (tailStuff) { wire.pop(); dynamic--; }
      const w = n > 16 ? 21 : 17, poly = n > 16 ? 0x102899 : 0x1685b, sum = (init: number, l: number[]) => { let v = init; for (const b of l) { const x = b ^ ((v >> (w - 1)) & 1); v = (v << 1) & (2 ** w - 1); if (x) v ^= poly & (2 ** w - 1); } return v; };
      const at = [pos], f: number[] = tailStuff ? [0] : []; if (tailStuff) at.unshift(pos); while (f.length < w + 4 + 8) { f.push(raw()); at.push(pos); }
      const field = (n0: number) => { const l: number[] = []; let k = 0; for (; l.length < n0; k++) if (k % 5) l.push(f[k]); return { l, used: k }; }, num = (l: number[]) => l.reduce((v, b) => v * 2 + b, 0);
      const iso = field(w + 4), old = field(w), gray = [0, 1, 3, 2, 6, 7, 5, 4].indexOf(num(iso.l.slice(0, 3))), even = iso.l.slice(0, 4).reduce((v, b) => v ^ b, 0) === 0;
      const isoOk = gray === dynamic % 8 && even && sum(2 ** (w - 1), [...wire, ...iso.l.slice(0, 4)]) === num(iso.l.slice(4)), oldOk = !isoOk && sum(0, wire) === num(old.l);
      r.crc = isoOk || oldOk; if (oldOk) r.note = 'non-ISO'; pos = at[(oldOk ? old : iso).used]; stuffed = false; raw(); per = T; pos += T * 0.2; r.ack = [0.2, 0.5, 0.8].some((q) => lvl(Math.round(pos + T * q)) === 0);
      r.end = Math.round(pos + T * 8); return r;
    }
    let crc = 0;
    for (const b of bits) { const x = b ^ ((crc >> 14) & 1); crc = (crc << 1) & 0x7fff; if (x) crc ^= 0x4599; }
    r.crc = take(15) === crc;
    if (bad) return null;
    stuffed = false;
    raw();
    r.ack = raw() === 0;
    r.end = Math.round(pos + T * 7);
    return r;
  };
  /** Classic frame from a sequence of non-destuffed bits; null if the stuffing or the check code is wrong. */
  const fromBits = (raw: number[]): { f: CanFrame; used: number } | null => {
    let p = 0, last = -1, run = 0, bad = false;
    const bits: number[] = [], take = (n: number) => { let v = 0; for (let q = 0; q < n; q++) { const b = raw[p++]; if (b === undefined) { bad = true; return 0; } if (b === last) run++; else { run = 1; last = b; } if (run === 5) { const x = raw[p++]; if (x === b || x === undefined) { bad = true; return 0; } last = x; run = 1; } bits.push(b); v = v * 2 + b; } return v; };
    if (take(1) !== 0) return null;
    let id = take(11), ext = false, rtr = take(1);
    if (take(1)) { ext = true; id = id * 2 ** 18 + take(18); rtr = take(1); take(2); } else take(1);
    const n = Math.min(8, take(4)), data: number[] = [];
    if (!rtr) for (let q = 0; q < n; q++) data.push(take(8));
    if (bad) return null;
    let crc = 0;
    for (const b of bits) { const x = b ^ ((crc >> 14) & 1); crc = (crc << 1) & 0x7fff; if (x) crc ^= 0x4599; }
    if (take(15) !== crc || bad) return null;
    const ack = raw[p + 1] === 0;
    return { f: { end: 0, id, ext, fd: false, rtr, esi: 0, n, data, crc: true, ack }, used: p + 3 };
  };
  /** Very loose sampling: doubtful lengths tried both ways, the check code decides. */
  const search = (start: number): CanFrame | null => {
    const runs: { v: number; n: number[] }[] = [];
    for (let i = start, bitsSeen = 0; i < d.length && bitsSeen < 160;) { const v = lvl(i); let e = i; while (e < d.length && lvl(e) === v && e - i < T * 12) e++; const L = (e - i) / T, a = Math.max(1, Math.round(L)), frac = L - Math.floor(L), alt = frac > 0.2 && frac < 0.8 ? (a === Math.floor(L) ? a + 1 : a - 1) : 0; runs.push({ v, n: alt > 0 ? [a, alt] : [a] }); bitsSeen += a; i = e; if (v === 1 && L >= 7) break; }
    let budget = 3000;
    const bits: number[] = [], go = (k: number): CanFrame | null => {
      if (budget-- <= 0) return null;
      if (k === runs.length) { const r = fromBits(bits); if (r) { r.f.end = Math.round(start + (r.used + 7) * T); return r.f; } return null; }
      for (const n of runs[k].n) { const m = Math.min(n, 12); for (let q = 0; q < m; q++) bits.push(runs[k].v); const r = go(k + 1); if (r) return r; bits.length -= m; }
      return null;
    };
    return go(0);
  };
  // Few samples per bit: several settings are tried, the check code picks the right one
  const TRY: [number, number][] = T >= 8 ? [[0.7, 1], [0.8, 1], [0.6, 0.5]] : [[0.7, 1], [0.55, 1], [0.8, 0.5], [0.55, 0.2], [0.35, 1], [0.35, 0.5], [0.45, 0.3], [0.9, 1], [0.2, 1]];
  for (let i = 1; i < d.length && out.length < 300_000;) {
    if (!(lvl(i - 1) === 1 && lvl(i) === 0)) { i++; continue; }
    let r: CanFrame | null = null;
    for (const [sp, gain] of TRY) { const x = frame(i, sp, gain); if (x && (!r || (x.crc && !r.crc))) r = x; if (r?.crc) break; }
    if (!r?.crc) outer: for (const v of rates) for (const [sp, gain] of TRY) { const x = frame(i, sp, gain, c.rate / v); if (x?.fd && (x.crc || !r)) { r = x; if (v !== baud) dataBaud = v; if (x.crc) { rates = [v, ...rates.filter((q) => q !== v)]; break outer; } } }
    if (T < 5 && !r?.crc && !r?.fd) r = search(i) ?? r;
    if (r) { out.push({ t: i / c.rate, kind: r.crc === false ? 'error' : 'frame', text: `${r.ext ? 'extended' : 'standard'}${r.fd ? ' FD' : ''} ${hx(r.id, r.ext ? 8 : 3)}${r.rtr && !r.fd ? ' remote request' : ''} [${r.n}] ${Buffer.from(r.data).toString('hex')}  ${`CRC ${r.crc ? 'correct' : 'WRONG'}${r.note ? ` (${r.note} CAN FD)` : ''}, ${r.ack ? 'acknowledged' : 'not acknowledged'}`}${r.esi ? ' (node in error passive)' : ''}` }); i = Math.max(i + 1, r.end); continue; }
    out.push({ t: i / c.rate, text: 'error frame or unreadable', kind: 'error' });
    let idle = 0;
    for (i++; i < d.length && idle < T * 7; i++) idle = lvl(i) ? idle + 1 : 0;
  }
  return { events: out, baud, ...(dataBaud ? { dataBaud } : {}) };
}

// ---------- Sensors, infrared, keyboards, local networks ----------
export function dht(c: Capture, k: number): Ev[] {
  const P = pulses(c, k), us = (p: Pulse) => (p.n / c.rate) * 1e6, out: Ev[] = [];
  for (let i = 0; i + 81 < P.length; i++) {
    // Sensor response (low then high for about 80 µs), preceded by the host's call (low for at least 500 µs) or recognizable by its durations alone
    if (P[i].v) continue;
    const called = i >= 2 && us(P[i - 2]) > 500 && us(P[i - 1]) < 200;
    if (!(called ? us(P[i]) > 30 && us(P[i]) < 130 && us(P[i + 1]) > 55 && us(P[i + 1]) < 130 : us(P[i]) > 65 && us(P[i]) < 110 && us(P[i + 1]) > 65 && us(P[i + 1]) < 110)) continue;
    const b: number[] = [];
    for (let q = 0; q < 40; q++) { if (us(P[i + 2 + q * 2]) > 90 || (q < 39 && us(P[i + 3 + q * 2]) > 120)) break; b.push(us(P[i + 3 + q * 2]) > 48 ? 1 : 0); }
    if (b.length < 40) continue;
    const y = Array.from({ length: 5 }, (_, j) => num(b.slice(j * 8, j * 8 + 8))), sum = ((y[0] + y[1] + y[2] + y[3]) & 255) === y[4], d11 = y[0] > 3, hum = d11 ? y[0] + y[1] / 10 : (y[0] * 256 + y[1]) / 10, tmp = d11 ? (y[2] & 127) + (y[3] & 127) / 10 : (((y[2] & 127) * 256 + y[3]) / 10) * (y[2] & 128 ? -1 : 1);
    out.push({ t: P[i].s / c.rate, text: `${d11 ? 'DHT11' : 'AM230x/DHT22'}: ${hum.toFixed(1)}% humidity, ${tmp.toFixed(1)} °C, checksum ${sum ? 'correct' : 'WRONG'} (${Buffer.from(y).toString('hex')})` });
    i += 80;
  }
  return out;
}
/** Active level of an infrared receiver: the one that is not idle. */
const active = (c: Capture, P: Pulse[]) => (P.reduce((a, p) => (p.v ? a + p.n : a), 0) > c.data.length / 2 ? 0 : 1);
const near = (v: number, w: number) => v > w * 0.7 && v < w * 1.3;
export function irNec(c: Capture, k: number): Ev[] {
  const P = pulses(c, k), us = (p: Pulse) => (p.n / c.rate) * 1e6, out: Ev[] = [], on = active(c, P);
  for (let i = 0; i + 2 < P.length; i++) {
    if (P[i].v !== on || !near(us(P[i]), 9000)) continue;
    if (near(us(P[i + 1]), 2250)) { out.push({ t: P[i].s / c.rate, text: 'repeat' }); continue; }
    if (!near(us(P[i + 1]), 4500)) continue;
    const b: number[] = [];
    for (let q = i + 2; q + 1 < P.length && b.length < 32; q += 2) { if (!near(us(P[q]), 560)) break; b.push(us(P[q + 1]) > 1100 ? 1 : 0); }
    if (b.length < 32) continue;
    const y = Array.from({ length: 4 }, (_, j) => lsb(b.slice(j * 8, j * 8 + 8))), ext = (y[0] ^ y[1]) !== 255;
    out.push({ t: P[i].s / c.rate, text: `NEC address ${ext ? hx(y[0] | (y[1] << 8), 4) : hx(y[0])} command ${hx(y[2])}${(y[2] ^ y[3]) === 255 ? '' : ' (wrong complement)'}` });
    i += 66;
  }
  return out;
}
export function irRc5(c: Capture, k: number): Ev[] {
  const P = pulses(c, k), H = 889e-6 * c.rate, out: Ev[] = [], on = active(c, P);
  for (let i = 0; i < P.length; i++) {
    if (P[i].v !== on || (i && P[i - 1].n < H * 4)) continue;
    // Half-bits from the middle of the first start bit (idle then active)
    const half: number[] = [0];
    let j = i;
    for (; j < P.length && half.length < 28; j++) { const n = Math.round(P[j].n / H); if (P[j].v === on && (n < 1 || n > 2)) break; for (let q = 0; q < Math.min(Math.max(n, 1), 2); q++) half.push(P[j].v === on ? 1 : 0); if (P[j].v !== on && n > 2) break; }
    while (half.length < 28) half.push(0);
    const bits: number[] = [];
    for (let q = 0; q < 14 && half[q * 2] !== half[q * 2 + 1]; q++) bits.push(half[q * 2 + 1]);
    if (bits.length < 14 || !bits[0]) continue;
    out.push({ t: P[i].s / c.rate, text: `RC-5 address ${num(bits.slice(3, 8))} command ${num(bits.slice(8, 14)) + (bits[1] ? 0 : 64)} toggle ${bits[2]}` });
    i = j;
  }
  return out;
}
export function ps2(c: Capture, clk: number, data: number): Ev[] {
  const out: Ev[] = [];
  let b: number[] = [], last = 0, t0 = 0;
  for (let i = 1; i < c.data.length; i++) {
    if (!(((c.data[i - 1] >>> clk) & 1) === 1 && ((c.data[i] >>> clk) & 1) === 0)) continue;
    if (i - last > c.rate * 0.002) b = [];
    last = i;
    let z = i; while (z < c.data.length && !((c.data[z] >>> clk) & 1)) z++;
    if (z - i > c.rate * 75e-6) { b = []; continue; } // the host holds the clock: nothing is sent
    if (!b.length) t0 = i;
    b.push((c.data[i] >>> data) & 1);
    if (b.length === 11) { const v = lsb(b.slice(1, 9)), par = b.slice(1, 10).reduce((a, x) => a ^ x, 0); out.push({ t: t0 / c.rate, byte: v, text: `${hx(v)}${par === 1 ? '' : ' (wrong parity)'}${b[0] === 0 && b[10] === 1 ? '' : ' (framing error)'}` }); b = []; }
  }
  return out;
}
export function mdio(c: Capture, mdc: number, md: number): Ev[] {
  const bits: number[] = [], at: number[] = [], out: Ev[] = [];
  for (let i = 1; i < c.data.length; i++) if (((c.data[i - 1] >>> mdc) & 1) === 0 && ((c.data[i] >>> mdc) & 1) === 1) { bits.push((c.data[i - 1] >>> md) & 1); at.push(i); }
  const val = (s: number, n: number) => num(bits.slice(s, s + n));
  let ones = 0;
  for (let i = 0; i + 32 <= bits.length;) {
    if (bits[i]) { ones++; i++; continue; }
    if (ones >= 8) {
      const st = val(i, 2), op = val(i + 2, 2), phy = val(i + 4, 5), reg = val(i + 9, 5), d = val(i + 16, 16), t = at[i] / c.rate;
      if (st === 1 && (op === 1 || op === 2)) { const turn = op === 2 || val(i + 14, 2) === 2; out.push({ t, ...(turn ? {} : { kind: 'error' }), text: `PHY ${phy} register ${reg} ${op === 2 ? 'read' : 'write'} ${hx(d, 4)}${turn ? '' : ' (wrong turnaround)'}` }); i += 32; ones = 0; continue; }
      if (st === 0) { out.push({ t, text: `clause 45, port ${phy} device ${reg} ${['address', 'write', 'read and increment', 'read'][op]} ${hx(d, 4)}` }); i += 32; ones = 0; continue; }
    }
    ones = 0; i++;
  }
  return out;
}
export function i2s(c: Capture, sck: number, ws: number, sd: number): Ev[] {
  const out: Ev[] = [];
  let pw = -1, n = 0, v = 0, t = 0;
  for (let i = 1; i < c.data.length && out.length < 500_000; i++) {
    if (!(((c.data[i - 1] >>> sck) & 1) === 0 && ((c.data[i] >>> sck) & 1) === 1)) continue;
    const w = (c.data[i] >>> ws) & 1;
    if (n < 48) v = v * 2 + ((c.data[i] >>> sd) & 1);
    n++;
    // The last bit of a word is sent during the first cycle after the channel change
    if (pw >= 0 && w !== pw) { if (n > 1 && n <= 33) { const s = v >= 2 ** (n - 1) ? v - 2 ** n : v; out.push({ t: t / c.rate, byte: v & 255, text: `${pw ? 'right' : 'left'} ${s} (${plural(n, 'bit')})` }); } n = 0; v = 0; t = i; }
    pw = w;
  }
  return out.slice(1);
}
export function pwm(c: Capture, k: number): Ev[] { const P = pulses(c, k), out: Ev[] = []; let prev = ''; for (let i = P[0]?.v ? 2 : 1; i + 1 < P.length - 1; i += 2) { const h = P[i], per = h.n + P[i + 1].n, s = `${(c.rate / per).toPrecision(5)} Hz, duty cycle ${((h.n / per) * 100).toFixed(1)}%`; if (s !== prev) out.push({ t: h.s / c.rate, text: s }); prev = s; } return out; }
export function ws2812(c: Capture, k: number): Ev[] {
  const P = pulses(c, k), out: Ev[] = [], ns = (p: Pulse) => (p.n / c.rate) * 1e9;
  let b: number[] = [], t = 0;
  const end = () => { const n = Math.floor(b.length / 24); if (n) out.push({ t, text: `${n} LEDs: ${Array.from({ length: Math.min(n, 32) }, (_, i) => { const v = num(b.slice(i * 24, i * 24 + 24)); return '#' + ((((v >> 8) & 255) << 16) | (((v >> 16) & 255) << 8) | (v & 255)).toString(16).padStart(6, '0'); }).join(' ')}${n > 32 ? '…' : ''}` }); b = []; };
  for (const p of P) { if (!p.v) { if (ns(p) > 9000) end(); continue; } if (ns(p) > 1500) continue; if (!b.length) t = p.s / c.rate; b.push(ns(p) > 500 ? 1 : 0); }
  end();
  return out;
}
export function parallel(c: Capture, clk: number, lines: number[], rising = true): Ev[] { const out: Ev[] = []; for (let i = 1; i < c.data.length && out.length < 500_000; i++) { const a = (c.data[i - 1] >>> clk) & 1, b = (c.data[i] >>> clk) & 1; if (a === b || !!b !== rising) continue; let v = 0; lines.forEach((l, q) => { v += ((c.data[i - 1] >>> l) & 1) * 2 ** q; }); out.push({ t: i / c.rate, byte: v & 255, text: hx(v, Math.ceil(lines.length / 4)) }); } return out; }

// ---------- USB low and full speed ----------
const PID: Record<number, string> = { 1: 'OUT', 9: 'IN', 5: 'SOF', 13: 'SETUP', 3: 'DATA0', 11: 'DATA1', 2: 'ACK', 10: 'NAK', 14: 'STALL', 12: 'PRE' };
const crc5 = (v: number, n: number) => { let c = 31; for (let q = 0; q < n; q++) { const b = (v >> q) & 1; const x = b ^ (c & 1); c >>= 1; if (x) c ^= 0x14; } return c ^ 31; };
export function usb(c: Capture, dp: number, dm: number, speed?: 'low' | 'full'): Ev[] {
  const d = c.data, n = d.length, out: Ev[] = [], sym = (i: number) => (((d[i] >>> dp) & 1) << 1) | ((d[i] >>> dm) & 1), cnt = [0, 0, 0, 0];
  for (let i = 0; i < n; i++) cnt[sym(i)]++;
  const low = speed ? speed === 'low' : cnt[1] > cnt[2], J = low ? 1 : 2, K = low ? 2 : 1, T = c.rate / (low ? 1.5e6 : 12e6);
  if (T < 1.8) throw new Error(`sample rate too low for USB (${low ? 'low' : 'full'} speed)`);
  // Plateaus: brief intermediate states (the two wires do not switch together) join the next state
  const runs: { v: number; s: number }[] = [];
  for (let i = 0; i < n;) { const v = sym(i); let e = i; while (e < n && sym(e) === v) e++; const brief = v === 3 || (v === 0 && e - i < T * 1.2); if (!brief && runs[runs.length - 1]?.v !== v) runs.push({ v, s: i }); if (brief && runs.length) { const nx = e < n ? sym(e) : v; if (nx !== runs[runs.length - 1].v && nx !== 3 && nx !== 0) runs.push({ v: nx, s: (i + e) / 2 }); } i = e; }
  const gain = T >= 6 ? 1 : 0.35;
  for (let r = 1; r < runs.length && out.length < 300_000; r++) {
    if (!(runs[r].v === K && runs[r - 1].v === J)) continue;
    const start = runs[r].s, bits: number[] = [];
    let phase = start, q = r, ones = 0, ok = true;
    for (; q < runs.length; q++) {
      const v = runs[q].v, end = runs[q + 1]?.s ?? n;
      if (v === 0) break;
      const k = Math.max(1, Math.round((end - phase) / T));
      // A state change is a 0, each additional bit duration is a 1
      for (let m = 0; m < Math.min(k, 9); m++) { const b = m ? 1 : 0; if (ones === 6) { ones = 0; if (b) ok = false; } else { bits.push(b); ones = b ? ones + 1 : 0; } }
      if (k > 9) { ok = false; break; }
      phase += k * T;
      phase += (end - phase) * gain;
    }
    if (bits.length >= 12 && bits.indexOf(1) >= 4 && runs[q]?.v === 0) {
      // Synchronization ends with the first “1”
      const by: number[] = [];
      for (let p = bits.indexOf(1) + 1; p + 8 <= bits.length; p += 8) by.push(lsb(bits.slice(p, p + 8)));
      const pid = by[0] & 15, w = (by[1] ?? 0) | ((by[2] ?? 0) << 8), token = pid === 1 || pid === 9 || pid === 13 || pid === 5, data = pid === 3 || pid === 11, body = by.slice(1, -2), crcOk = token ? crc5(w & 0x7ff, 11) === w >> 11 : data ? (crc16(body) ^ 0xffff) === ((by[by.length - 2] ?? 0) | ((by[by.length - 1] ?? 0) << 8)) : true;
      if (by.length) out.push({ t: start / c.rate, kind: by[0] >> 4 !== (~pid & 15) || !crcOk ? 'error' : 'packet', text: `${PID[pid] ?? hx(pid)} ${pid === 5 ? `frame ${w & 0x7ff}` : token ? `address ${w & 127} endpoint ${(w >> 7) & 15}` : data ? Buffer.from(body).toString('hex') : ''}${by[0] >> 4 === (~pid & 15) ? '' : ' (wrong PID)'}${crcOk ? '' : ' (wrong CRC)'}${ok ? '' : ' (wrong bit stuffing)'}`.trim() });
    }
    r = Math.max(r, q - 1);
  }
  return out;
}

/** Decoders and expected channels. */
export const DECODERS: Record<string, string> = { uart: 'rx', modbus: 'rx', midi: 'rx', lin: 'rx', dmx512: 'rx', i2c: 'scl, sda', spi: 'clk, mosi and/or miso, optional cs', spiflash: 'clk, mosi, miso, cs', sdcard: 'clk, mosi, miso, cs', onewire: 'rx', jtag: 'tck, tms, tdi, tdo', swd: 'clk, data', can: 'rx', dht: 'rx', ir_nec: 'rx', ir_rc5: 'rx', ps2: 'clk, data', mdio: 'clk, data', i2s: 'clk, ws, data', pwm: 'rx', ws2812: 'rx', parallel: 'clk, lines', usb: 'dp, dm' };
