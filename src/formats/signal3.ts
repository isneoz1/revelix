// Third family of decoders: audio links, car buses, debug links, sensors, smart cards, motors, lasers, contactless cards,
// weather stations, radio modules, gauges. Facts taken from the published specifications of each protocol.
import { edges, pulses, uart, type Capture, type Ev, type Pulse } from './signal.ts';
import { plural } from '../util/cut.ts';

const hx = (v: number, n = 2) => '0x' + (v >>> 0).toString(16).padStart(n, '0');
const msb = (b: number[]) => b.reduce((v, x) => v * 2 + x, 0), lsb = (b: number[]) => b.reduceRight((v, x) => v * 2 + x, 0);
const us = (c: Capture, p: Pulse) => (p.n / c.rate) * 1e6, xor = (b: number[]) => b.reduce((x, y) => x ^ y, 0);
const hex = (b: number[]) => Buffer.from(b).toString('hex'), short = (b: number[], n = 64) => hex(b.slice(0, n)) + (b.length > n ? `… (${plural(b.length, 'byte')})` : '');
const bytes = (b: number[], f: (x: number[]) => number) => Array.from({ length: b.length >> 3 }, (_, i) => f(b.slice(i * 8, i * 8 + 8)));
const lanes = (c: Capture) => (i: number, k?: number) => (k === undefined ? 0 : (c.data[i] >>> k) & 1);
/** Follows an event list and merges the repetitions of the same text. */
function merged(): { push: (t: number, text: string, kind?: string) => void; ev: Ev[]; end: () => Ev[] } {
  const ev: Ev[] = []; let n = 1; const end = () => { if (n > 1 && ev.length) ev[ev.length - 1].text += ` (${n} times)`; n = 1; return ev; };
  return { ev, end, push(t, text, kind = 'frame') { if (ev.length && ev[ev.length - 1].text === text) n++; else { end(); ev.push({ t, text, kind }); } } };
}

// ---------- AC'97 ----------
const AC97: Record<number, string> = { 0x00: 'reset', 0x02: 'master volume', 0x04: 'headphone volume', 0x06: 'mono volume', 0x08: 'tone', 0x0a: 'PC beep', 0x0c: 'phone volume', 0x0e: 'microphone volume', 0x10: 'line in volume', 0x12: 'CD volume', 0x14: 'video volume', 0x16: 'aux volume', 0x18: 'PCM out volume', 0x1a: 'record select', 0x1c: 'record gain', 0x1e: 'microphone record gain', 0x20: 'general purpose', 0x22: '3D control', 0x24: 'audio interrupt', 0x26: 'power control and status', 0x28: 'extended audio ID', 0x2a: 'extended audio control', 0x2c: 'front DAC rate', 0x2e: 'surround DAC rate', 0x30: 'center DAC rate', 0x32: 'ADC rate', 0x34: 'microphone ADC rate', 0x36: 'center and LFE volume', 0x38: 'surround volume', 0x3a: 'S/PDIF control', 0x7c: 'vendor ID 1', 0x7e: 'vendor ID 2' };
export function ac97(c: Capture, clk: number, sync: number, data: number): { ev: Ev[]; info: any } {
  const at = lanes(c), m = merged(), input = /in/i.test(c.names[data] ?? ''); let b: number[] | null = null, ps = 1, t = 0, frames = 0, pcm = 0;
  const end = () => {
    if (!b || b.length < 256) return; frames++; const tag = msb(b.slice(0, 16)), slot = (i: number) => msb(b!.slice(16 + (i - 1) * 20, 16 + i * 20)), on = Array.from({ length: 10 }, (_, i) => i + 3).filter((i) => (tag >> (15 - i)) & 1); if (on.length) pcm++;
    if (!(tag & 0x8000)) return m.push(t, input ? 'codec not ready' : 'frame without data');
    const s1 = slot(1), reg = (s1 >>> 12) & 127, name = `register ${hx(reg)}${AC97[reg] ? ` ${AC97[reg]}` : ''}`, v = hx(slot(2) >>> 4, 4);
    if (tag & 0x4000 && !input) m.push(t, s1 >>> 19 ? `read ${name}` : `write ${name} = ${v}`); else if (input && tag & 0x2000) m.push(t, `${name} = ${v}`); else m.push(t, on.length ? `audio in slots ${on.join(', ')}` : 'idle frame');
  };
  for (let i = 1; i < c.data.length; i++) { if (!(at(i - 1, clk) && !at(i, clk))) continue; b?.push(at(i, data)); const s = at(i, sync); if (s && !ps) { end(); b = []; t = i / c.rate; } ps = s; }
  return { ev: m.end(), info: { frames, frames_with_audio: pcm } };
}

// ---------- FlexRay ----------
const crcN = (bits: number[], poly: number, init: number, n: number) => { let v = init; const top = 2 ** (n - 1), mask = 2 ** n - 1; for (const b of bits) { const f = (v & top ? 1 : 0) ^ b; v = ((v << 1) & mask) >>> 0; if (f) v = (v ^ poly) >>> 0; } return v; };
const toBits = (b: number[]) => b.flatMap((v) => [7, 6, 5, 4, 3, 2, 1, 0].map((q) => (v >> q) & 1));
export function flexray(c: Capture, k: number): { ev: Ev[]; info: any } {
  const P = pulses(c, k), ev: Ev[] = [], w = P.slice(1, -1).map((p) => p.n).sort((a, b) => a - b); if (w.length < 20) return { ev, info: {} };
  const lo = w[Math.floor(w.length * 0.05)], baud = [10e6, 5e6, 2.5e6].reduce((a, v) => (Math.abs(c.rate / v - lo) < Math.abs(c.rate / a - lo) ? v : a)), T = c.rate / baud; if (Math.abs(T - lo) > T * 0.4 || T < 2) return { ev, info: {} };
  const d = c.data, lv = (x: number) => (d[Math.max(0, Math.min(d.length - 1, Math.round(x)))] >>> k) & 1, fall = P.filter((p) => !p.v).map((p) => p.s);
  for (let i = 1; i < P.length; i++) {
    const p = P[i]; if (p.v || P[i - 1].n < 9 * T || p.n < 0.7 * T || p.n > 16 * T) continue;
    const by: number[] = []; let f = p.s + p.n + 2 * T, q = 0, done = false;
    while (fall[q] < p.s) q++;
    for (; by.length < 262; f += 10 * T) { while (fall[q] < f - 0.7 * T) q++; if (Math.abs((fall[q] ?? 0) - f) < 0.7 * T) f = fall[q]; if (!lv(f - 0.5 * T)) { done = true; break; } if (lv(f + 0.5 * T)) break; by.push(msb([0, 1, 2, 3, 4, 5, 6, 7].map((x) => lv(f + (1.5 + x) * T)))); }
    if (by.length < 8) continue;
    const b = toBits(by), val = (a: number, n: number) => msb(b.slice(a, a + n)), len = val(16, 7) * 2, hc = crcN(b.slice(3, 23), 0x385, 0x1a, 11) === val(23, 11), body = b.slice(0, 40 + len * 8), want = msb(b.slice(40 + len * 8, 64 + len * 8)), ch = crcN(body, 0x5d6dcb, 0xfedcba, 24) === want ? 'A' : crcN(body, 0x5d6dcb, 0xabcdef, 24) === want ? 'B' : '', fl = [b[1] ? 'payload preamble' : '', b[2] ? '' : 'null frame', b[3] ? 'sync' : '', b[4] ? 'startup' : ''].filter(Boolean);
    ev.push({ t: p.s / c.rate, kind: hc && ch && done ? 'frame' : 'error', text: `frame ${val(5, 11)} cycle ${val(34, 6)}${fl.length ? ` (${fl.join(', ')})` : ''} ${plural(len, 'byte')} ${short(by.slice(5, 5 + len))}  header CRC ${hc ? 'correct' : 'WRONG'}, frame CRC ${ch ? `correct, channel ${ch}` : 'WRONG'}` });
    while (i + 1 < P.length && P[i + 1].s < f) i++;
  }
  return { ev, info: { baud } };
}

// ---------- SWIM (STM8 debugging) ----------
export function swim(c: Capture, k: number): Ev[] {
  const out: Ev[] = [], b: { v: number; t: number }[] = []; let i = 0;
  for (const p of pulses(c, k).slice(1, -1)) { const w = us(c, p); if (p.v) { if (w > 200) b.push({ v: -1, t: p.s / c.rate }); } else b.push({ v: w > 8 ? -1 : w < 0.65 ? 1 : 0, t: p.s / c.rate }); }
  const frame = (n: number) => { const s = b.slice(i, i + n + 3); if (s.length < n + 3 || s.some((x) => x.v < 0)) return null; const d = s.slice(1, n + 1).map((x) => x.v); if (xor(d) !== s[n + 1].v) return null; i += n + 3; return { v: msb(d), ack: s[n + 2].v, head: s[0].v, t: s[0].t }; };
  const byte = (head: number) => { for (let q = 0; q < 100; q++) { const s = i, y = frame(8); if (!y || y.head !== head) { i = s; return -1; } if (y.ack) return y.v; } return -1; }; // a refused byte is sent again
  while (i < b.length) {
    const at = i, f = b[i].v === 0 ? frame(3) : null; if (!f || f.v > 2 || f.head) { i = at + 1; continue; }
    if (!f.ack) continue;
    if (f.v === 0) { out.push({ t: f.t, kind: 'op', text: 'system reset' }); continue; }
    const n = byte(0), e = byte(0), h = byte(0), l = byte(0); if (Math.min(n, e, h, l) < 0 || !n) { i = at + 1; continue; }
    const d: number[] = []; for (let q = 0; q < n; q++) { const v = byte(f.v === 1 ? 1 : 0); if (v < 0) break; d.push(v); }
    out.push({ t: f.t, kind: d.length === n ? 'op' : 'error', text: `${f.v === 1 ? 'read' : 'write'} @${hx((e << 16) | (h << 8) | l, 6)} ${short(d)}${d.length === n ? '' : ` (${plural(n, 'byte')} announced, ${d.length} received)`}` });
  }
  return out;
}

// ---------- Sensirion SHT1x / SHT7x ----------
const rev8 = (v: number) => lsb(toBits([v]));
export function sht(c: Capture, clk: number, data: number): Ev[] {
  const at = lanes(c), out: Ev[] = [], SC: Record<number, string> = { 3: 'temperature', 5: 'humidity', 7: 'read status', 6: 'write status', 30: 'reset' }; let b: number[] = [], on = false, half = false, low = false, skip = false, t = 0, temp = 25;
  const end = () => {
    if (!on || b.length < 9) return; const cmd = msb(b.slice(0, 8)), n = SC[cmd & 31], r = b.slice(9), y = [0, 9, 18].filter((o) => r.length >= o + 8).map((o) => msb(r.slice(o, o + 8))); if (cmd >> 5 || !n) return;
    let s = n; if (b[8]) s += ', not acknowledged'; else if ((cmd === 3 || cmd === 5) && y.length > 1) { const raw = (y[0] << 8) | y[1], crc = y.length > 2 ? rev8(crcN(toBits([cmd, y[0], y[1]]), 0x31, 0, 8)) === y[2] : undefined; let v: number; if (cmd === 3) { v = temp = -39.65 + 0.01 * raw; s += ` ${v.toFixed(2)} °C`; } else { v = -2.0468 + 0.0367 * raw - 1.5955e-6 * raw * raw; v += (temp - 25) * (0.01 + 0.00008 * raw); s += ` ${v.toFixed(1)} %`; } s += ` (raw ${raw})${crc === undefined ? '' : crc ? ', checksum correct' : ', checksum WRONG'}`; } else if (y.length) s += ` ${hex(y)}`; else if (cmd === 3 || cmd === 5) s += ', no measurement read';
    out.push({ t, text: s, kind: /WRONG/.test(s) ? 'error' : 'op' });
  };
  for (let i = 1; i < c.data.length; i++) {
    const C = at(i, clk), D = at(i, data), pc = at(i - 1, clk), pd = at(i - 1, data); if (C === pc && D === pd) continue;
    if (C && pc) { if (!D) { half = true; low = false; } else if (half && low) { end(); on = true; b = []; t = i / c.rate; half = false; skip = true; continue; } else half = false; }
    if (!C) low = true; if (!C && pc && on) { if (skip) skip = false; else b.push(pd); }
  }
  end();
  return out;
}

// ---------- SLE4432 / SLE4442 memory cards ----------
const SLE: Record<number, string> = { 0x30: 'read main memory', 0x38: 'write main memory', 0x34: 'read protection memory', 0x3c: 'write protection memory', 0x31: 'read security memory', 0x39: 'write security memory', 0x33: 'compare the code' };
export function sle4442(c: Capture, clk: number, io: number, rst?: number): Ev[] {
  const at = lanes(c), out: Ev[] = []; let b: number[] = [], mode = '', t = 0, cmd: number[] = [];
  const end = (): void => {
    if (mode === 'atr' && b.length >= 32) out.push({ t, kind: 'op', text: `answer to reset ${hex(bytes(b.slice(0, 32), lsb))}${lsb(b.slice(0, 8)) === 0xa2 ? ' (SLE4432/4442 family)' : ''}` });
    else if (mode === 'data' && cmd.length) { const [a, x, y] = cmd, read = a === 0x30 || a === 0x34 || a === 0x31, r = bytes(b, lsb), all = a === 0x30 ? 256 - x : 4; out.push({ t, kind: SLE[a] ? 'op' : 'error', text: `${SLE[a] ?? `command ${hx(a)}`} @${hx(x)}${read ? ` ${short(r.slice(0, all))}` : ` = ${hx(y)}, ${plural(b.length, 'processing clock')}`}` }); }
    mode = ''; b = [];
  };
  for (let i = 1; i < c.data.length; i++) {
    const C = at(i, clk), D = at(i, io), pc = at(i - 1, clk), pd = at(i - 1, io);
    if (rst !== undefined && at(i - 1, rst) && !at(i, rst)) { end(); mode = 'atr'; b = []; t = i / c.rate; continue; }
    if (C && pc && D !== pd) { if (!D) { end(); mode = 'cmd'; b = []; t = i / c.rate; } else if (mode === 'cmd' && b.length >= 24) { cmd = bytes(b.slice(0, 24), lsb); mode = 'data'; b = []; } continue; }
    if (C && !pc) b.push(D);
  }
  end();
  return out;
}

// ---------- Step motors, laser mirrors ----------
export function stepDir(c: Capture, step: number, dir: number): Ev[] {
  const at = lanes(c), out: Ev[] = []; let pos = 0, n = 0, d = -1, t0 = 0, last = 0, lo = Infinity, hi = 0;
  const end = () => { if (n) out.push({ t: t0 / c.rate, kind: 'move', text: `${plural(n, 'step')} ${d ? 'forward' : 'backward'}${hi ? ` at ${Math.round(c.rate / hi)}${Math.round(c.rate / lo) !== Math.round(c.rate / hi) ? ` to ${Math.round(c.rate / lo)}` : ''} steps/s` : ''}, position ${pos}` }); n = 0; lo = Infinity; hi = 0; };
  for (let i = 1; i < c.data.length; i++) { if (!(at(i, step) && !at(i - 1, step))) continue; const v = at(i, dir), gap = i - last; if (v !== d || (n > 2 && gap > 4 * hi)) { end(); t0 = i; d = v; } else if (n) { lo = Math.min(lo, gap); hi = Math.max(hi, gap); } n++; pos += v ? 1 : -1; last = i; }
  end();
  return out;
}
export function xy2(c: Capture, clk: number, sync: number, axes: number[]): Ev[] {
  const at = lanes(c), m = merged(), b: number[][] = axes.map(() => []);
  for (let i = 1; i < c.data.length; i++) {
    if (!(at(i - 1, clk) && !at(i, clk))) continue; axes.forEach((k, q) => b[q].push(at(i, k)));
    if (at(i, sync)) continue; // the synchronization is low during the last bit, the parity
    if (b[0].length >= 20) { const v = b.map((l) => { const f = l.slice(-20); return { ctl: msb(f.slice(0, 3)), pos: msb(f.slice(3, 19)) - 32768, ok: xor(f) === 0 }; }), ok = v.every((x) => x.ok); m.push(i / c.rate, `${v.map((x, q) => `${c.names[axes[q]]} ${x.pos}${x.ctl === 1 ? '' : ` (command ${x.ctl})`}`).join('  ')}${ok ? '' : '  parity WRONG'}`, ok ? 'frame' : 'error'); }
    b.forEach((l) => (l.length = 0));
  }
  return m.end();
}

// ---------- Contactless cards: what the reader sends (ISO 14443-A, 106 kbit/s) ----------
const crcA = (b: number[]) => { let v = 0x6363; for (const x of b) { let y = (x ^ (v & 255)) & 255; y = (y ^ (y << 4)) & 255; v = ((v >> 8) ^ (y << 8) ^ (y << 3) ^ (y >> 4)) & 0xffff; } return v; };
const NFCC: Record<number, string> = { 0x26: 'REQA', 0x52: 'WUPA', 0x50: 'HALT', 0xe0: 'RATS', 0x60: 'MIFARE authentication, key A', 0x61: 'MIFARE authentication, key B', 0x30: 'read', 0xa0: 'write', 0xa2: 'write (Ultralight)', 0x1b: 'password', 0x3a: 'fast read', 0x3c: 'read signature', 0xc0: 'MIFARE decrement', 0xc1: 'MIFARE increment', 0xc2: 'MIFARE restore', 0xb0: 'MIFARE transfer' };
export function miller(c: Capture, k: number): Ev[] {
  const P = pulses(c, k), out: Ev[] = [], n = [0, 0]; for (const p of P) if (us(c, p) < 4) n[p.v]++;
  const on = n[1] > n[0] ? 1 : 0, at = P.filter((p) => p.v === on && us(c, p) < 4).map((p) => p.s), T = (c.rate * 128) / 13.56e6;
  for (let i = 0; i < at.length;) {
    let s = at[i], j = i + 1, prev = 0; const b: number[] = [], t = at[i] / c.rate;
    for (let q = 1; q < 5000; q++) { const o = at[j] === undefined ? 9 : (at[j] - s) / T - q; if (o > -0.25 && o < 0.25) { b.push(0); prev = 0; s = at[j++] - q * T; } else if (o >= 0.25 && o < 0.75) { b.push(1); prev = 1; s = at[j++] - (q + 0.5) * T; } else if (prev) { b.push(0); prev = 0; } else break; }
    b.pop(); i = j; if (b.length < 7) continue; // the end of a frame is a 0 followed by a rest
    if (b.length === 7) { const v = lsb(b); out.push({ t, kind: 'frame', text: `${NFCC[v] ?? 'short frame'} ${hx(v)}` }); continue; }
    const y: number[] = []; let ok = true; for (let q = 0; q + 8 <= b.length; q += 9) { y.push(lsb(b.slice(q, q + 8))); if (q + 8 < b.length && xor(b.slice(q, q + 9)) !== 1) ok = false; }
    const cl = { 0x93: 1, 0x95: 2, 0x97: 3 }[y[0]], crc = y.length > 3 && crcA(y.slice(0, -2)) === (y[y.length - 2] | (y[y.length - 1] << 8)), s0 = cl && y[1] === 0x20 ? `anticollision, level ${cl}` : cl && y[1] === 0x70 ? `select, level ${cl}, identifier ${hex(y.slice(2, 6))}` : `${NFCC[y[0]] ?? 'data'}`;
    out.push({ t, kind: ok ? 'frame' : 'error', text: `${s0}: ${short(y)}${ok ? '' : '  parity WRONG'}${crc ? '  CRC correct' : cl && y[1] === 0x20 ? '' : '  no correct CRC'}` });
  }
  return out;
}

// ---------- Apple Lightning identification (SDQ) ----------
const crcSdq = (b: number[]) => { let v = 0xff; for (const x of b) { v ^= x; for (let i = 0; i < 8; i++) v = v & 1 ? (v >>> 1) ^ 0x8c : v >>> 1; } return v; };
const SDQC: Record<number, string> = { 0x74: 'request the identity', 0x75: 'identity', 0x76: 'request the interface information', 0x77: 'interface information', 0x78: 'request the module serial number', 0x79: 'module serial number', 0x7a: 'request the accessory serial number', 0x7b: 'accessory serial number' };
export function sdq(c: Capture, k: number): Ev[] {
  const out: Ev[] = []; let b: number[] = [], t = 0;
  const end = () => { const y = bytes(b, lsb); b = []; if (!y.length) return; const ok = y.length > 1 && crcSdq(y.slice(0, -1)) === y[y.length - 1], s = y[0] === 0x79 || y[0] === 0x7b ? ` “${Buffer.from(y.slice(1, -1)).toString('latin1').replace(/[^\x20-\x7e]+/g, '')}”` : ''; out.push({ t, kind: ok ? 'frame' : 'error', text: `${SDQC[y[0]] ?? `message ${hx(y[0])}`}${s} ${hex(y)}  CRC ${ok ? 'correct' : 'WRONG'}` }); };
  for (const p of pulses(c, k).slice(1, -1)) { const w = us(c, p); if (p.v) { if (w > 40) end(); continue; } if (w > 11) { end(); continue; } if (!b.length) t = p.s / c.rate; b.push(w < 5 ? 1 : 0); }
  end();
  return out;
}

// ---------- Oregon Scientific weather stations (433 MHz) ----------
const OREGON: Record<string, [string, string]> = { f824: ['THGN801 / THGN800', 'th'], f8b4: ['THGR810', 'th'], '1d20': ['THGN122N / THGR122NX', 'th'], '1d30': ['THGN500', 'th'], '1a2d': ['THGR228N', 'th'], '1a3d': ['THGR918', 'th'], ec40: ['THN132N', 't'], c844: ['THWR800', 't'], d874: ['UVN800', 'uv'], '2914': ['PCR800', 'rain'], '1984': ['WGR800', 'wind'], '1994': ['WGR800', 'wind'], '5d60': ['BTHGN129', 'th'], '5d53': ['BTHG968', 'th'] };
export function oregon(c: Capture, k: number): Ev[] {
  const out: Ev[] = [], P = pulses(c, k); let raw: number[] = [], t = 0, cur = 1, half = false;
  const bcd = (n: number[], a: number, l: number) => Array.from({ length: l }, (_, i) => n[a + i] * 10 ** i).reduce((x, y) => x + y, 0);
  const end = () => {
    const r = raw; raw = []; if (r.length < 60) return;
    for (const [ver, l] of [['3', r], ['2.1', r.filter((_, i) => i & 1)], ['2.1', r.filter((_, i) => !(i & 1))]] as [string, number[]][]) for (const inv of [0, 1]) {
      const s = l.map((v) => v ^ inv).join(''), m = s.match(/1{8,}0101/); if (!m) continue;
      const n = (s.slice(m.index! + m[0].length).match(/[01]{4}/g) ?? []).map((q) => lsb([...q].map(Number))); if (n.length < 10) continue;
      const id = n.slice(0, 4).map((v) => v.toString(16)).join(''), kn = OREGON[id]; let L = 0; for (let q = Math.min(n.length - 2, 22); q >= 10 && !L; q--) if ((n.slice(0, q).reduce((a, v) => a + v, 0) & 255) === (n[q] | (n[q + 1] << 4))) L = q;
      if (!L) continue;
      const v = !kn ? ` data ${n.slice(8, L).map((x) => x.toString(16)).join('')}` : kn[1] === 'rain' ? ` rain ${(bcd(n, 8, 4) / 100 * 25.4).toFixed(1)} mm/h, total ${(bcd(n, 12, 6) / 1000 * 25.4).toFixed(1)} mm` : kn[1] === 'wind' ? ` wind ${n[8] * 22.5}° ${(bcd(n, 11, 3) / 10).toFixed(1)} m/s, average ${(bcd(n, 14, 3) / 10).toFixed(1)} m/s` : kn[1] === 'uv' ? ` UV index ${bcd(n, 8, 2)}` : ` ${((n[11] ? -1 : 1) * bcd(n, 8, 3) / 10).toFixed(1)} °C${kn[1] === 'th' ? ` ${bcd(n, 12, 2)} %` : ''}`;
      out.push({ t, kind: 'frame', text: `Oregon ${ver} ${kn?.[0] ?? `sensor ${id}`} channel ${n[4]} code ${hx(n[5] | (n[6] << 4))}${v}${n[7] & 4 ? ', battery low' : ''}, checksum correct` }); return;
    }
  };
  for (const p of P) {
    const w = us(c, p); if (w < 200 || w > 1200) { end(); cur = 1; half = false; continue; }
    if (!raw.length && !half) t = p.s / c.rate;
    if (w > 700) { cur ^= 1; raw.push(cur); half = false; } else if (half) { raw.push(cur); half = false; } else half = true; // two short halves: same bit; one long: the other bit
  }
  end();
  return out;
}

// ---------- ARM trace output (SWO, ITM and DWT packets over a serial line) ----------
const EXC = ['', 'Reset', 'NMI', 'HardFault', 'MemManage', 'BusFault', 'UsageFault', '', '', '', '', 'SVCall', 'DebugMonitor', '', 'PendSV', 'SysTick'];
export function swo(c: Capture, k: number, baud?: number): { ev: Ev[]; info: any; bytes: Buffer } {
  const u = uart(c, k, { baud, parity: 'none', bits: 8, invert: false }), raw = u.events.filter((e) => e.byte !== undefined), plain = itm(raw), f = tpiu(raw), framed = f && itm(f.get(1) ?? []), z = framed && (framed.ev.length > 0 || f.has(2)) && framed.bad <= plain.bad ? framed : plain;
  const other = z === framed ? [...f!].filter(([id]) => id !== 1).map(([id, l]) => `stream ${id}${id === 2 ? ' (ETM instruction trace, not decoded)' : ''}: ${plural(l.length, 'byte')}`) : [];
  return { ev: z.ev, info: { baud: u.baud, ...(u.errors ? { framing_errors: u.errors } : {}), ...(z === framed ? { trace_port_frames: true } : {}), ...(other.length ? { other_streams: other } : {}), ...(z.bad ? { unreadable_packets: z.bad } : {}) }, bytes: Buffer.from(z.text) };
}
/** Frames of the trace port: 16 bytes, an even byte with its low bit set changes the stream. */
function tpiu(b: Ev[]): Map<number, Ev[]> | null {
  let best = -1, score = 0; for (let o = 0; o < 16 && b.length >= 32; o++) { let good = 0, bad = 0; for (let i = o; i + 16 <= b.length; i += 16) for (let q = 0; q < 15; q += 2) { const v = b[i + q].byte!; if (v & 1) { if (v <= 5) good++; else bad++; } } if (good > bad * 20 && good - bad > score) { score = good - bad; best = o; } }
  if (best < 0) return null; const out = new Map<number, Ev[]>(); let id = 0; const put = (e: Ev, v: number) => { if (!id) return; const l = out.get(id) ?? []; l.push({ ...e, byte: v }); out.set(id, l); };
  for (let i = best; i + 16 <= b.length; i += 16) { const aux = b[i + 15].byte!; for (let q = 0; q < 15; q += 2) { const e = b[i + q], v = e.byte!, x = b[i + q + 1], a = (aux >> (q / 2)) & 1; if (v & 1) { if (a && q < 14) { put(x, x.byte!); id = v >> 1; } else { id = v >> 1; if (q < 14) put(x, x.byte!); } } else { put(e, v | a); if (q < 14) put(x, x.byte!); } } }
  return out;
}
function itm(b: Ev[]): { ev: Ev[]; bad: number; text: number[] } {
  const ev: Ev[] = [], text: number[] = []; let line: number[] = [], lt = 0, bad = 0;
  const flush = () => { if (line.length) ev.push({ t: lt, kind: 'text', text: `port 0: “${Buffer.from(line).toString('latin1').replace(/[^\x20-\x7e]/g, '.')}”` }); line = []; };
  for (let i = 0; i < b.length;) {
    const v = b[i].byte!, t = b[i].t, sz = [0, 1, 2, 4][v & 3], d = () => b.slice(i + 1, i + 1 + sz).reduceRight((a, x) => a * 256 + x.byte!, 0);
    if (v === 0) { let z = i; while (b[z]?.byte === 0) z++; if (z - i >= 5 && b[z]?.byte === 0x80) { flush(); ev.push({ t, kind: 'sync', text: 'synchronization' }); i = z + 1; } else { bad++; i = Math.max(i + 1, z); } continue; }
    if (v === 0x70) { flush(); ev.push({ t, kind: 'error', text: 'overflow: packets lost' }); i++; continue; }
    if (!sz) { let q = i + 1, ts = 0, sh = 0; if (v & 0x80) while (q < b.length) { const x = b[q++].byte!; ts += (x & 127) * 2 ** sh; sh += 7; if (!(x & 0x80)) break; } if ((v & 0x0f) === 0) ev.push({ t, kind: 'time', text: `timestamp +${v & 0x80 ? ts : (v >> 4) & 7}` }); else if ((v & 0x0b) === 8 || (v & 0xdf) === 0x94) void 0; else bad++; i = q; continue; }
    const port = v >> 3;
    if (v & 4) { // DWT
      flush(); const x = d(); ev.push({ t, kind: 'trace', text: port === 1 ? `exception ${(x & 0x1ff) < 16 ? EXC[x & 0x1ff] || x & 0x1ff : `IRQ${(x & 0x1ff) - 16}`} ${['?', 'entered', 'exited', 'returned to'][(x >> 12) & 3]}` : port === 2 ? (sz === 4 ? `program counter ${hx(x, 8)}` : 'asleep') : port === 0 ? `event counters ${hx(x)}` : port >= 8 && port < 24 ? `data watch ${(port >> 1) & 3} ${port & 1 ? 'value' : port < 16 ? 'address' : 'value'} ${hx(x, sz * 2)}` : `hardware packet ${port} ${hx(x, sz * 2)}` });
    } else if (port === 0) { if (!line.length) lt = t; for (let q = 0; q < sz; q++) { const x = b[i + 1 + q]?.byte; if (x === undefined) break; text.push(x); line.push(x); if (x === 10) { line.pop(); if (line[line.length - 1] === 13) line.pop(); flush(); } } }
    else { flush(); ev.push({ t, kind: 'data', text: `port ${port}: ${hx(d(), sz * 2)}` }); }
    i += 1 + sz;
  }
  flush();
  return { ev, bad, text };
}

// ---------- AVR PDI (XMEGA programming) ----------
export function pdi(c: Capture, clk: number, data: number): Ev[] {
  const at = lanes(c), out: Ev[] = [], B: { v: number; t: number }[] = []; let b: number[] = [], t = 0, bad = 0, idle = 0;
  for (let i = 1; i < c.data.length; i++) {
    if (!(at(i, clk) && !at(i - 1, clk))) continue; const v = at(i, data);
    if (!b.length) { if (v) { idle++; continue; } t = i / c.rate; } b.push(v); if (b.length < 12) continue;
    if (b.every((x) => !x)) { B.push({ v: -1, t }); } else if (xor(b.slice(1, 10)) === 0 && b[10] && b[11]) B.push({ v: lsb(b.slice(1, 9)), t }); else bad++; b = []; idle = 0;
  }
  void idle; let i = 0, rep = 0; const get = (n: number) => { const l: number[] = []; while (l.length < n && i < B.length && B[i].v >= 0) l.push(B[i++].v); return l; }, num = (l: number[]) => l.reduceRight((a, v) => a * 256 + v, 0), P = ['*ptr', '*ptr++', 'ptr', 'ptr++'], R = ['status', 'reset', 'control', 'register 3'];
  while (i < B.length) {
    const { v, t: t1 } = B[i++]; if (v < 0) { out.push({ t: t1, text: 'break', kind: 'op' }); continue; } const op = v >> 5, A = ((v >> 2) & 3) + 1, S = (v & 3) + 1; let s = '';
    if (op === 0) { const a = num(get(A)), d = get(S); s = `read ${hx(a, A * 2)} = ${hex(d)}${a === 0x1000090 ? ' (device identifier)' : ''}`; } else if (op === 2) { const a = num(get(A)), d = get(S); s = `write ${hx(a, A * 2)} = ${hex(d)}`; }
    else if (op === 1 || op === 3) { const d = get(S * (rep + 1)); rep = 0; s = `${op === 1 ? 'read' : 'write'} ${P[A - 1]} ${A > 2 ? hx(num(d), S * 2) : short(d)}`; } else if (op === 4) s = `${R[v & 3]} = ${hx(get(1)[0] ?? 0)}`; else if (op === 6) { const d = get(1)[0] ?? 0; s = `${R[v & 3]} ← ${hx(d)}${(v & 3) === 1 && d === 0x59 ? ' (held in reset)' : ''}`; }
    else if (op === 5) { rep = num(get(S)); s = `repeat ${plural(rep + 1, 'time')}`; } else { const d = get(8); s = `key ${hex(d)}${hex(d) === 'ff88d8cd45ab8912' ? ' (programming unlocked)' : ''}`; }
    out.push({ t: t1, text: s, kind: 'op' });
  }
  if (bad) out.push({ t: 0, kind: 'error', text: `${plural(bad, 'unreadable frame')}` });
  return out;
}

// ---------- Calipers, seven segments, signature analysis ----------
export function caliper(c: Capture, clk: number, data: number): Ev[] {
  const at = lanes(c), m = merged(); let b: number[] = [], last = 0, t = 0;
  const end = () => { if (b.length === 24) { const v = lsb(b.slice(0, 20)), s = b[20] ? -1 : 1; m.push(t, b[23] ? `${((s * v) / 2000).toFixed(4)} inch` : `${((s * v) / 100).toFixed(2)} mm`, 'value'); } b = []; };
  for (let i = 1; i < c.data.length; i++) { if (!(at(i, clk) && !at(i - 1, clk))) continue; if (i - last > c.rate * 0.004) end(); last = i; if (!b.length) t = i / c.rate; b.push(at(i, data)); }
  end();
  return m.end();
}
const SEG: Record<number, string> = { 0x3f: '0', 0x06: '1', 0x5b: '2', 0x4f: '3', 0x66: '4', 0x6d: '5', 0x7d: '6', 0x07: '7', 0x27: '7', 0x7f: '8', 0x6f: '9', 0x67: '9', 0x7c: 'b', 0x77: 'A', 0x39: 'C', 0x58: 'c', 0x5e: 'd', 0x79: 'E', 0x71: 'F', 0x40: '-', 0x00: ' ', 0x76: 'H', 0x38: 'L', 0x73: 'P', 0x50: 'r', 0x54: 'n', 0x5c: 'o', 0x78: 't', 0x3e: 'U' };
export function sevenSegments(c: Capture, l: number[]): Ev[] {
  const run: { v: number; s: number; n: number }[] = []; for (let i = 0; i < c.data.length; i++) { let v = 0; l.forEach((k, q) => { v |= ((c.data[i] >>> k) & 1) << q; }); const r = run[run.length - 1]; if (r?.v === v) r.n++; else run.push({ v, s: i, n: 1 }); }
  const mid = run.map((r) => r.n).sort((x, y) => x - y)[run.length >> 1] ?? 1, keep = run.filter((r) => r.n * 20 >= mid), known = (x: number) => keep.filter((r) => SEG[r.v ^ x] !== undefined && SEG[r.v ^ x] !== ' ').length, inv = known(127) > known(0) ? 127 : 0;
  return keep.map((r) => ({ t: r.s / c.rate, kind: SEG[r.v ^ inv] === undefined ? 'error' : 'digit', text: `${SEG[r.v ^ inv] === undefined ? '?' : `“${SEG[r.v ^ inv]}”`} (segments ${[...'abcdefg'].filter((_, q) => ((r.v ^ inv) >> q) & 1).join('') || 'none'})` }));
}
export function signature(c: Capture, l: { start: number; stop: number; clk: number; data: number }): Ev[] {
  const at = lanes(c), m = merged(), S = '0123456789ACFHPU'; const falls = (k: number) => { const e = edges(c, k); return (e.at.length + e.first) >> 1; }, lv = falls(l.start) > 1 || falls(l.stop) > 1 ? 0 : 1; let r = 0, on = false, n = 0, ps = at(0, l.start), pe = at(0, l.stop), t = 0;
  for (let i = 1; i < c.data.length; i++) {
    if (!(at(i - 1, l.clk) && !at(i, l.clk))) continue; const s = at(i, l.start), e = at(i, l.stop);
    if (on && e !== pe && e === lv) { const v = msb(Array.from({ length: 16 }, (_, q) => (r >> q) & 1)); m.push(t, `signature ${[12, 8, 4, 0].map((q) => S[(v >> q) & 15]).join('')} over ${plural(n, 'clock')}`, 'value'); on = false; }
    if (!on && s !== ps && s === lv) { on = true; r = 0; n = 0; t = i / c.rate; }
    if (on) { const x = r & 0x0291; let p = at(i, l.data); for (let q = 0; q < 16; q++) p ^= (x >> q) & 1; r = (p << 15) | (r >> 1); n++; }
    ps = s; pe = e;
  }
  return m.end();
}

// ---------- nRF24L01 radio module (above SPI) ----------
const NRF = ['CONFIG', 'EN_AA', 'EN_RXADDR', 'SETUP_AW', 'SETUP_RETR', 'RF_CH', 'RF_SETUP', 'STATUS', 'OBSERVE_TX', 'RPD', 'RX_ADDR_P0', 'RX_ADDR_P1', 'RX_ADDR_P2', 'RX_ADDR_P3', 'RX_ADDR_P4', 'RX_ADDR_P5', 'TX_ADDR', 'RX_PW_P0', 'RX_PW_P1', 'RX_PW_P2', 'RX_PW_P3', 'RX_PW_P4', 'RX_PW_P5', 'FIFO_STATUS', '', '', '', '', 'DYNPD', 'FEATURE'];
export function nrf24(tr: { t: number; mosi: number[]; miso: number[] }[]): Ev[] {
  const C: Record<number, string> = { 0x50: 'activate', 0x60: 'received payload width', 0x61: 'read the received payload', 0xa0: 'write the payload to send', 0xb0: 'write the payload to send, no acknowledgment', 0xe1: 'flush the send queue', 0xe2: 'flush the receive queue', 0xe3: 'reuse the last payload', 0xff: 'no operation' };
  return tr.filter((x) => x.mosi.length).map(({ t, mosi: m, miso: s }) => { const o = m[0], r = NRF[o & 31], d = m.slice(1), a = s.slice(1), st = s.length ? `, status ${hx(s[0])}` : ''; return { t, ...(o < 0x40 && r ? { kind: 'op', text: `${o & 0x20 ? `${r} ← ${hex(d)}` : `${r} = ${hex(a)}`}${d.length ? '' : ' (no data)'}${o === 0x25 && d.length ? ` (channel ${d[0]}, ${2400 + d[0]} MHz)` : ''}${st}` } : C[o] ? { kind: 'op', text: `${C[o]}${o === 0x61 || o === 0x60 ? ` ${hex(a)}` : d.length ? ` ${hex(d)}` : ''}${st}` } : (o & 0xf8) === 0xa8 ? { kind: 'op', text: `acknowledgment payload for pipe ${o & 7} ${hex(d)}${st}` } : { kind: 'error', text: `unknown command ${hx(o)} ${hex(d)}${st}` }) }; });
}

// ---------- Maple bus (Dreamcast) ----------
const MAPLE: Record<number, string> = { 1: 'request device information', 2: 'request extended information', 3: 'reset', 4: 'shut down', 5: 'device information', 6: 'extended information', 7: 'acknowledgment', 8: 'data transfer', 9: 'get condition', 10: 'get memory information', 11: 'read a block', 12: 'write a block', 13: 'read error', 14: 'set condition', 0xfb: 'file error', 0xfc: 'send again', 0xfd: 'unknown command', 0xfe: 'unsupported function', 0xff: 'no function' };
export function maple(c: Capture, a: number, b: number): Ev[] {
  const at = lanes(c), out: Ev[] = []; let bits: number[] = [], on = false, t = 0, n = 0, next = 0, tail = 0;
  const end = () => { const y = bytes(bits, msb); on = false; bits = []; if (y.length < 5) return; const ok = xor(y) === 0, w = (o: number) => y.slice(o, o + 4).reverse(), h = w(0), text = h[0] === 5 && y.length > 50 ? ` “${Buffer.from(Array.from({ length: 13 }, (_, i) => w(4 + i * 4)).flat().slice(22 - 4 + 0, 52 - 4)).toString('latin1').replace(/[^\x20-\x7e]+/g, ' ').trim()}”` : ''; out.push({ t, kind: ok ? 'frame' : 'error', text: `${hx(h[2])} → ${hx(h[1])}: ${MAPLE[h[0]] ?? `command ${hx(h[0])}`}${text}${y.length > 5 ? ` ${short(Array.from({ length: (y.length - 5) >> 2 }, (_, i) => w(4 + i * 4)).flat(), 32)}` : ''}  checksum ${ok ? 'correct' : 'WRONG'}` }); };
  for (let i = 1; i < c.data.length; i++) {
    const A = at(i, a), B = at(i, b), pa = at(i - 1, a), pb = at(i - 1, b); if (A === pa && B === pb) continue;
    if (!on) { if (!A && pb && !B) n++; if (A && !pa) { if (n === 4) { on = true; bits = []; t = i / c.rate; next = 0; tail = 0; } n = 0; } continue; }
    if (next === 0 && pa && !A) { if (tail && !B) { end(); n = 0; continue; } bits.push(B); next = 1; tail = 1; } else if (next === 1 && pb && !B) { bits.push(A); next = 0; tail = 0; } else if (next === 1 && pa && !A) { bits.pop(); end(); n = 0; }
  }
  end();
  return out;
}

/** The decoders of this file: their lanes, as given to the signal tool. */
export const DECODERS3: Record<string, string> = { ac97: 'clk, ws (SYNC), data', flexray: 'rx', swim: 'rx', sht: 'clk, data', sle4442: 'clk, data (I/O), optional cs (RST)', step_dir: 'a (step), b (direction)', xy2_100: 'clk, ws (SYNC), lines (x, y…)', nfc: 'rx (reader to card, ISO 14443-A)', sdq: 'rx (Apple Lightning)', oregon: 'rx (433 MHz weather sensors)', swo: 'rx (ARM ITM trace)', pdi: 'clk, data (AVR XMEGA)', caliper: 'clk, data', seven_segments: 'lines (a to g)', signature: 'lanes named START, STOP, CLOCK, DATA', nrf24: 'clk, mosi, miso, cs', maple: 'a (SDCKA), b (SDCKB)' };
