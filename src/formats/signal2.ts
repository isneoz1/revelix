// Second family of decoders: home automation, radio clock, audio, cars, remote controls, badges, power delivery, buses.
// Each one works on the durations of the levels and checks what its protocol lets it check (parity, sum, CRC).
import { edges, pulses, type Capture, type Ev, type Pulse } from './signal.ts';
import { plural } from '../util/cut.ts';

const hx = (v: number, n = 2) => '0x' + (v >>> 0).toString(16).padStart(n, '0');
const msb = (b: number[]) => b.reduce((v, x) => v * 2 + x, 0), lsb = (b: number[]) => b.reduceRight((v, x) => v * 2 + x, 0);
const us = (c: Capture, p: Pulse) => (p.n / c.rate) * 1e6;
const near = (v: number, want: number, tol = 0.25) => Math.abs(v - want) <= want * tol;
const hex = (b: number[]) => Buffer.from(b).toString('hex');
/** The same pulses without the spikes shorter than `min` µs: a spike joins the level before it. */
function calm(c: Capture, P: Pulse[], min: number): Pulse[] { const out: Pulse[] = []; for (const p of P) { const l = out[out.length - 1]; if (l && (us(c, p) < min || l.v === p.v)) l.n += p.n; else out.push({ ...p }); } return out; }
/** Level that carries the marks: the one whose pulses are the shorter on average. */
const markLevel = (P: Pulse[]): number => { const a = [0, 0], n = [0, 0]; for (const p of P.slice(1, -1)) { a[p.v] += Math.min(p.n, 1e7); n[p.v]++; } return a[1] / (n[1] || 1) <= a[0] / (n[0] || 1) ? 1 : 0; };

// ---------- HDMI-CEC ----------
const CECL = ['TV', 'Recording 1', 'Recording 2', 'Tuner 1', 'Playback 1', 'Audio system', 'Tuner 2', 'Tuner 3', 'Playback 2', 'Recording 3', 'Tuner 4', 'Playback 3', 'Reserved 12', 'Reserved 13', 'Specific use', 'Broadcast'];
const CECO: Record<number, string> = Object.fromEntries('00:feature abort,04:image view on,05:tuner step increment,06:tuner step decrement,07:tuner device status,08:give tuner device status,09:record on,0a:record status,0b:record off,0d:text view on,0f:record TV screen,1a:give deck status,1b:deck status,32:set menu language,33:clear analog timer,34:set analog timer,35:timer status,36:standby,41:play,42:deck control,43:timer cleared status,44:user control pressed,45:user control released,46:give OSD name,47:set OSD name,64:set OSD string,67:set timer program title,70:system audio mode request,71:give audio status,72:set system audio mode,7a:report audio status,7d:give system audio mode status,7e:system audio mode status,80:routing change,81:routing information,82:active source,83:give physical address,84:report physical address,85:request active source,86:set stream path,87:device vendor ID,89:vendor command,8a:vendor remote button down,8b:vendor remote button up,8c:give device vendor ID,8d:menu request,8e:menu status,8f:give device power status,90:report power status,91:get menu language,92:select analog service,93:select digital service,97:set digital timer,99:clear digital timer,9a:set audio rate,9d:inactive source,9e:CEC version,9f:get CEC version,a0:vendor command with ID,a1:clear external timer,a2:set external timer,a3:report short audio descriptor,a4:request short audio descriptor,a5:give features,a6:report features,a7:request current latency,a8:report current latency,c0:initiate ARC,c1:report ARC initiated,c2:report ARC terminated,c3:request ARC initiation,c4:request ARC termination,c5:terminate ARC,f8:CDC message,ff:abort'.split(',').map((x) => [parseInt(x.slice(0, 2), 16), x.slice(3)]));
export function cec(c: Capture, k: number): Ev[] {
  const P = pulses(c, k), out: Ev[] = [];
  for (let i = 0; i + 1 < P.length; i++) {
    if (P[i].v !== 0 || !near(us(c, P[i]), 3700, 0.1)) continue;
    const t = P[i].s / c.rate, by: number[] = [], ack: number[] = []; let j = i + 2, bits: number[] = [], eom = 0;
    for (; j < P.length && !eom; j += 2) { const w = us(c, P[j]); if (P[j].v !== 0 || w > 2000) break; bits.push(w < 1050 ? 1 : 0); if (bits.length === 10) { by.push(msb(bits.slice(0, 8))); eom = bits[8]; ack.push(bits[9]); bits = []; } }
    if (by.length) {
      const a = by[0] >> 4, b = by[0] & 15, all = b === 15 ? ack.every((x) => x) : ack.every((x) => !x);
      const s = by[1] === 0x47 || by[1] === 0x64 ? ` “${Buffer.from(by.slice(by[1] === 0x64 ? 3 : 2)).toString('latin1')}”` : by[1] === 0x84 || by[1] === 0x82 || by[1] === 0x86 ? ` ${by[2] >> 4}.${by[2] & 15}.${by[3] >> 4}.${by[3] & 15}` : by.length > 2 ? ` ${hex(by.slice(2))}` : '';
      out.push({ t, kind: eom ? 'frame' : 'error', text: `${CECL[a]} (${a}) → ${CECL[b]} (${b}): ${by.length < 2 ? 'poll' : (CECO[by[1]] ?? `opcode ${hx(by[1])}`) + s}${all ? '' : b === 15 ? ', rejected' : ', not acknowledged'}${eom ? '' : ' (cut, wrong end)'}` });
    }
    i = Math.max(i, j - 1);
  }
  return out;
}

// ---------- DCF77 (radio clock) ----------
export function dcf77(c: Capture, k: number): Ev[] {
  const P = pulses(c, k), ok = (v: number) => P.filter((p) => p.v === v && us(c, p) > 60e3 && us(c, p) < 260e3).length, on = ok(1) >= ok(0) ? 1 : 0, out: Ev[] = [];
  let bits: number[] = [], last = -1, t0 = 0;
  const bcd = (a: number, n: number) => lsb(bits.slice(a, a + Math.min(4, n))) + (n > 4 ? 10 * lsb(bits.slice(a + 4, a + n)) : 0), even = (a: number, n: number) => bits.slice(a, a + n).reduce((x, y) => x ^ y, 0) === 0, two = (v: number) => String(v).padStart(2, '0');
  for (const p of P) {
    const w = us(c, p) / 1e3; if (p.v !== on || w < 60 || w > 260) continue;
    const t = p.s / c.rate, gap = last < 0 ? 0 : t - last; last = t;
    if (gap > 1.5 && gap < 2.6) {
      if (bits.length >= 59) {
        bits = bits.slice(-59); const good = even(21, 8) && even(29, 7) && even(36, 23);
        out.push({ t: t0, kind: good ? 'time' : 'error', text: `20${two(bcd(50, 8))}-${two(bcd(45, 5))}-${two(bcd(36, 6))} ${two(bcd(29, 6))}:${two(bcd(21, 7))} ${bits[17] ? 'CEST' : 'CET'} (${['', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'][bcd(42, 3)] ?? '?'})${good ? ', parities correct' : ' (wrong parity)'}${bits[15] ? ', call bit' : ''}${bits[16] ? ', summer time change announced' : ''}${bits[19] ? ', leap second announced' : ''}` });
      } else out.push({ t, text: `start of a minute (${plural(bits.length, 'second')} received before it)`, kind: 'mark' });
      bits = []; t0 = t;
    } else if (gap > 2.6) { bits = []; t0 = t; }
    bits.push(w > 145 ? 1 : 0);
  }
  if (!out.length && bits.length) out.push({ t: t0, text: `${plural(bits.length, 'second')} received, no start of minute: bits ${bits.join('')}`, kind: 'mark' });
  return out;
}

// ---------- DCC (model railways) ----------
export function dcc(c: Capture, k: number): Ev[] {
  const P = pulses(c, k), out: Ev[] = []; let ones = 0, half = -1, at = 0, state = 0, b: number[] = [], by: number[] = [];
  const speed = (x: number) => `${x & 0x20 ? 'forward' : 'reverse'} speed ${((x & 15) << 1) | ((x >> 4) & 1)}/31`, flags = (i: number, from: number) => `functions ${[0, 1, 2, 3].map((f) => `F${from + f}${(i >> f) & 1 ? '+' : '-'}`).join(' ')}`;
  const say = (t: number) => {
    const ok = by.reduce((a, v) => a ^ v, 0) === 0, d = by.slice(0, -1), a = d[0]; let s = '';
    if (a === 0xff && d[1] === 0) s = 'idle';
    else if (a === 0 && d[1] === 0) s = 'reset of every decoder';
    else if (a < 128 || (a >= 192 && a < 232)) {
      const long = a >= 192, o = long ? 2 : 1, i = d[o];
      s = a === 0 ? 'every decoder: ' : `locomotive ${long ? ((a & 63) << 8) | d[1] : a}: `;
      s += i === undefined ? 'no instruction' : (i & 0xc0) === 0x40 ? speed(i) : i === 0x3f ? `${d[o + 1] & 128 ? 'forward' : 'reverse'} speed ${d[o + 1] & 127}/127` : (i & 0xe0) === 0x80 ? `functions F0${i & 16 ? '+' : '-'} ${flags(i, 1).slice(10)}` : (i & 0xf0) === 0xb0 ? flags(i, 5) : (i & 0xf0) === 0xa0 ? flags(i, 9) : (i & 0xe0) === 0xe0 ? `configuration variable ${(((i & 3) << 8) | d[o + 1]) + 1} ${['?', 'verify', 'bit', 'write'][(i >> 2) & 3]} ${hx(d[o + 2] ?? 0)}` : `instruction ${hex(d.slice(o))}`;
    } else if (a < 192) s = `accessory ${(a & 63) | ((~d[1] & 0x70) << 2)}, output ${(d[1] >> 1) & 3}, ${d[1] & 1 ? 'B' : 'A'} ${d[1] & 8 ? 'on' : 'off'}`;
    else s = `packet ${hex(d)}`;
    out.push({ t, kind: ok ? 'packet' : 'error', text: `${s}${ok ? '' : ' (wrong check byte)'}` });
  };
  for (const p of P) {
    const w = us(c, p), v = w >= 48 && w <= 70 ? 1 : w >= 86 && w <= 12000 ? 0 : -1;
    if (v < 0) { ones = 0; state = 0; half = -1; continue; }
    if (half !== v) { half = v; continue; } // a bit is two halves of the same length
    half = -1;
    if (state === 0) { if (v) ones++; else { if (ones >= 10) { state = 1; b = []; by = []; at = p.s / c.rate; } ones = 0; } continue; }
    if (b.length < 8) { b.push(v); if (b.length === 8) by.push(msb(b)); continue; }
    if (v) { if (by.length >= 2) say(at); state = 0; ones = 1; } else if (by.length > 10) state = 0;
    b = [];
  }
  return out;
}

// ---------- DALI (lighting) ----------
/** Half-bits of a Manchester signal from an edge: levels at the rate of the half-bit, stopped by a rest. */
function halves(c: Capture, P: Pulse[], i: number, unit: number, max: number): { h: number[]; next: number } {
  const h: number[] = []; let j = i;
  for (; j < P.length && h.length < max; j++) { const n = Math.round(us(c, P[j]) / unit); if (n < 1) break; const m = Math.min(n, 2); for (let q = 0; q < m; q++) h.push(P[j].v); if (n > 2) { j++; break; } }
  return { h, next: j };
}
const DALIS: Record<number, string> = { 0xa1: 'terminate', 0xa3: 'data transfer register', 0xa5: 'initialize', 0xa7: 'randomize', 0xa9: 'compare', 0xab: 'withdraw', 0xb1: 'search address H', 0xb3: 'search address M', 0xb5: 'search address L', 0xb7: 'program short address', 0xb9: 'verify short address', 0xbb: 'query short address', 0xc1: 'enable device type' };
const DALIC: Record<number, string> = { 0: 'off', 1: 'up', 2: 'down', 3: 'step up', 4: 'step down', 5: 'recall maximum level', 6: 'recall minimum level', 7: 'step down and off', 8: 'on and step up', 32: 'reset', 33: 'store the actual level', 144: 'query status', 145: 'query control gear', 146: 'query lamp failure', 147: 'query lamp power on', 148: 'query limit error', 149: 'query reset state', 150: 'query missing short address', 151: 'query version', 152: 'query data transfer register', 153: 'query device type', 154: 'query physical minimum', 155: 'query power failure', 160: 'query actual level', 161: 'query maximum level', 162: 'query minimum level', 163: 'query power on level', 164: 'query system failure level', 165: 'query fade time and rate', 192: 'query groups 0-7', 193: 'query groups 8-15' };
export function dali(c: Capture, k: number): Ev[] {
  const P = pulses(c, k), w = P.map((p) => us(c, p)).filter((x) => x > 250).sort((a, b) => a - b), dsi = (w[w.length >> 3] ?? 0) > 625, out: Ev[] = [], T = dsi ? 833.33 : 416.67, rest = P.filter((p) => us(c, p) > 5 * T).reduce((a, p) => a + (p.v ? p.n : -p.n), 0) >= 0 ? 1 : 0;
  for (let i = 1; i < P.length; i++) {
    if (P[i].v === rest || us(c, P[i - 1]) < 4 * T || us(c, P[i]) > 2.6 * T) continue;
    const { h, next } = halves(c, P, i, T, 38), b: number[] = [];
    for (let q = 0; q + 1 < h.length && h[q] !== h[q + 1]; q += 2) b.push(h[q] === rest ? 0 : 1);
    const n = b.length - 1, t = P[i].s / c.rate, d = b.slice(1);
    if (n >= 16) {
      const a = msb(d.slice(0, 8)), v = msb(d.slice(8, 16)), who = a === 0xff || a === 0xfe ? 'every device' : !(a & 128) ? `device ${a >> 1}` : (a & 0xe0) === 0x80 ? `group ${(a >> 1) & 15}` : '';
      out.push({ t, kind: 'frame', text: who ? `${who}: ${a & 1 ? (v >= 16 && v < 32 ? `go to scene ${v - 16}` : DALIC[v] ?? `command ${v}`) : `level ${v}`}` : `${DALIS[a] ?? `special command ${hx(a)}`} ${hx(v)}` });
    } else if (n === 8 && dsi) out.push({ t, kind: 'frame', text: `DSI level ${msb(d)}/255` }); else if (n === 8) out.push({ t, kind: 'frame', text: `answer ${hx(msb(d))}${msb(d) === 255 ? ' (yes)' : ''}` });
    i = Math.max(i, next - 1);
  }
  return out;
}

// ---------- SENT (SAE J2716, car sensors) ----------
const SENTCRC = [0, 13, 7, 10, 14, 3, 9, 4, 1, 12, 6, 11, 15, 2, 8, 5];
export function sent(c: Capture, k: number): Ev[] {
  const e = edges(c, k), at = [...e.at].filter((_, i) => (e.first ^ (i & 1)) === 1), out: Ev[] = [], d = at.slice(1).map((v, i) => v - at[i]); // falling edge to falling edge
  const crc = (l: number[], last: boolean) => { let v = 5; for (const x of l) v = SENTCRC[v] ^ x; return last ? SENTCRC[v] : v; };
  for (let i = 0; i + 8 < d.length; i++) {
    const tick = d[i] / 56, tk = (tick / c.rate) * 1e6; if (tk < 1 || tk > 95) continue;
    const nib = d.slice(i + 1, i + 9).map((v) => Math.round(v / tick) - 12);
    if (!nib.every((v, q) => v >= 0 && v <= 15 && Math.abs(d[i + 1 + q] / tick - Math.round(d[i + 1 + q] / tick)) < 0.35)) continue;
    const data = nib.slice(1, 7), ok = crc(data, true) === nib[7], old = !ok && crc(data, false) === nib[7];
    if (!ok && !old && !out.length) continue;
    out.push({ t: at[i] / c.rate, kind: ok || old ? 'frame' : 'error', text: `status ${hx(nib[0], 1)} data ${data.map((v) => v.toString(16)).join('')} (${data[0] * 256 + data[1] * 16 + data[2]}, ${data[5] * 256 + data[4] * 16 + data[3]}) tick ${tk.toFixed(2)} µs  CRC ${ok ? 'correct' : old ? 'correct (older form)' : 'WRONG'}` });
    i += 8;
  }
  return out;
}

// ---------- Wiegand (badges, two lanes) ----------
export function wiegand(c: Capture, d0: number, d1: number): Ev[] {
  const out: Ev[] = [], bits: { t: number; v: number }[] = [];
  for (const [k, v] of [[d0, 0], [d1, 1]] as const) { const P = pulses(c, k), on = markLevel(P); for (const p of P) if (p.v === on && us(c, p) < 2000) bits.push({ t: p.s / c.rate, v }); }
  bits.sort((a, b) => a.t - b.t);
  const say = (l: typeof bits) => {
    const b = l.map((x) => x.v), n = b.length, par = (a: number, z: number) => b.slice(a, z).reduce((x, y) => x + y, 0) & 1; if (n < 4) return;
    let s = ''; if (n === 26 || n === 34) { const h = n / 2, ok = par(0, h) === 0 && par(h, n) === 1; s = ` facility ${msb(b.slice(1, n === 26 ? 9 : 17))} card ${msb(b.slice(n === 26 ? 9 : 17, n - 1))}, parities ${ok ? 'correct' : 'WRONG'}`; }
    out.push({ t: l[0].t, kind: /WRONG/.test(s) ? 'error' : 'badge', text: `${plural(n, 'bit')}: 0x${BigInt('0b' + b.join('')).toString(16)}${s}` });
  };
  let cur: typeof bits = []; for (const b of bits) { if (cur.length && b.t - cur[cur.length - 1].t > 0.015) { say(cur); cur = []; } cur.push(b); } say(cur);
  return out;
}

// ---------- EM4100 (125 kHz tags) ----------
export function em4100(c: Capture, k: number): Ev[] {
  const P = pulses(c, k), out: Ev[] = [];
  for (const div of [64, 32, 16]) {
    const half = (div / 2) * 8, list: { v: number; s: number }[] = []; let broken = 0;
    for (const p of P) { const n = Math.round(us(c, p) / half); if (n < 1 || n > 2) { broken++; list.push({ v: p.v, s: p.s }); continue; } for (let q = 0; q < n; q++) list.push({ v: p.v, s: p.s }); }
    if (list.length < 128 || broken * 4 > list.length) continue;
    const seen = new Set<string>();
    for (const inv of [0, 1]) for (let o = 0; o + 128 <= list.length && out.length < 10_000; o++) {
      const bit = (i: number) => (list[o + i * 2].v === list[o + i * 2 + 1].v ? -1 : list[o + i * 2].v ^ inv); let good = true; for (let i = 0; i < 9 && good; i++) good = bit(i) === 1; if (!good) continue;
      const b = Array.from({ length: 64 }, (_, i) => bit(i)); if (b.includes(-1) || b[63] !== 0) continue;
      const rows = Array.from({ length: 10 }, (_, r) => b.slice(9 + r * 5, 14 + r * 5)); if (rows.some((r) => r.reduce((x, y) => x ^ y, 0)) || [0, 1, 2, 3].some((q) => rows.reduce((x, r) => x ^ r[q], 0) !== b[59 + q])) continue;
      const id = rows.map((r) => msb(r.slice(0, 4)).toString(16)).join('');
      if (!seen.has(id)) { seen.add(id); out.push({ t: list[o].s / c.rate, kind: 'tag', text: `EM4100 tag ${id}: customer ${parseInt(id.slice(0, 2), 16)}, number ${parseInt(id.slice(2), 16)}, 14 parities correct (RF/${div})` }); }
      o += 127;
    }
    if (out.length) break;
  }
  return out;
}

// ---------- S/PDIF and AES3 ----------
export function spdif(c: Capture, k: number): { ev: Ev[]; info: any } {
  const P = pulses(c, k).slice(1, -1), w = P.map((p) => p.n).sort((a, b) => a - b), ev: Ev[] = []; if (w.length < 200) return { ev, info: {} };
  const lo = w[Math.floor(w.length * 0.02)], hi = w[Math.floor(w.length * 0.995)], T = (lo + hi / 3) / 2, q = (p: Pulse) => Math.max(1, Math.min(3, Math.round(p.n / T)));
  const PRE: Record<string, string> = { '3113': 'B', '3311': 'M', '3212': 'W' }; let frames = 0, bad = 0;
  for (let i = 0; i + 4 < P.length && ev.length < 300_000; i++) {
    const pre = PRE[`${q(P[i])}${q(P[i + 1])}${q(P[i + 2])}${q(P[i + 3])}`]; if (!pre) continue;
    const b: number[] = []; let j = i + 4; for (; j < P.length && b.length < 28; j++) { const n = q(P[j]); if (n === 2) b.push(0); else if (n === 1 && q(P[j + 1] ?? P[j]) === 1) { b.push(1); j++; } else break; }
    if (b.length < 28) { bad++; continue; }
    const par = b.reduce((x, y) => x ^ y, 0) === 0; if (!par) bad++; frames++;
    let v = lsb(b.slice(0, 24)); if (v & 0x800000) v -= 0x1000000;
    ev.push({ t: P[i].s / c.rate, kind: par ? 'sample' : 'error', text: `${pre === 'W' ? 'right' : 'left '} ${v}${pre === 'B' ? ' (start of a block)' : ''}${b[24] ? ' not valid' : ''}${par ? '' : ' (wrong parity)'}` });
    i = j - 1;
  }
  const gaps = ev.slice(1).map((e, i) => e.t - ev[i].t).sort((a, b) => a - b), mid = gaps.filter((g) => g < gaps[gaps.length >> 1] * 1.5), rateHz = mid.length ? mid.length / mid.reduce((a, b) => a + b, 0) / 2 : c.rate / T / 128, usual = [32000, 44100, 48000, 88200, 96000, 176400, 192000].reduce((a, v) => (Math.abs(v - rateHz) < Math.abs(a - rateHz) ? v : a));
  return { ev, info: { sampling_Hz: usual, measured_Hz: Math.round(rateHz), subframes: frames, ...(bad ? { damaged: bad } : {}) } };
}

// ---------- USB Power Delivery ----------
const D45: Record<number, number> = Object.fromEntries([0b11110, 0b01001, 0b10100, 0b10101, 0b01010, 0b01011, 0b01110, 0b01111, 0b10010, 0b10011, 0b10110, 0b10111, 0b11010, 0b11011, 0b11100, 0b11101].map((v, i) => [v, i]));
const KC: Record<number, string> = { 0b11000: 'S1', 0b10001: 'S2', 0b00110: 'S3', 0b00111: 'R1', 0b11001: 'R2', 0b01101: 'EOP' };
const SOPS: Record<string, string> = { 'S1 S1 S1 S2': 'SOP', 'S1 S1 S3 S3': "SOP'", 'S1 S3 S1 S3': "SOP''", 'R1 R1 R1 R2': 'hard reset', 'R1 S1 R1 S3': 'cable reset', 'S1 R2 R2 S3': "SOP' debug", 'S1 R2 S3 S2': "SOP'' debug" };
const PDCTL = ['reserved', 'GoodCRC', 'GotoMin', 'Accept', 'Reject', 'Ping', 'PS_RDY', 'Get_Source_Cap', 'Get_Sink_Cap', 'DR_Swap', 'PR_Swap', 'VCONN_Swap', 'Wait', 'Soft_Reset', 'Data_Reset', 'Data_Reset_Complete', 'Not_Supported', 'Get_Source_Cap_Extended', 'Get_Status', 'FR_Swap', 'Get_PPS_Status', 'Get_Country_Codes', 'Get_Sink_Cap_Extended', 'Get_Source_Info', 'Get_Revision'];
const PDDAT = ['reserved', 'Source_Capabilities', 'Request', 'BIST', 'Sink_Capabilities', 'Battery_Status', 'Alert', 'Get_Country_Info', 'Enter_USB', 'EPR_Request', 'EPR_Mode', 'Source_Info', 'Revision', 'reserved 13', 'reserved 14', 'Vendor_Defined'];
const crc32 = (b: number[]) => { let v = 0xffffffff; for (const x of b) { v ^= x; for (let i = 0; i < 8; i++) v = v & 1 ? (v >>> 1) ^ 0xedb88320 : v >>> 1; } return (v ^ 0xffffffff) >>> 0; };
const nb = (v: number) => String(+v.toFixed(2));
const pdo = (v: number): string => { const k = v >>> 30; return k === 0 ? `${nb(((v >>> 10) & 1023) * 0.05)} V ${nb((v & 1023) * 0.01)} A` : k === 1 ? `battery ${nb(((v >>> 10) & 1023) * 0.05)}-${nb(((v >>> 20) & 1023) * 0.05)} V ${nb((v & 1023) * 0.25)} W` : k === 2 ? `variable ${nb(((v >>> 10) & 1023) * 0.05)}-${nb(((v >>> 20) & 1023) * 0.05)} V ${nb((v & 1023) * 0.01)} A` : `programmable ${nb(((v >>> 8) & 255) * 0.1)}-${nb(((v >>> 17) & 255) * 0.1)} V ${nb((v & 127) * 0.05)} A`; };
const VDM = ['?', 'Discover Identity', 'Discover SVIDs', 'Discover Modes', 'Enter Mode', 'Exit Mode', 'Attention'];
function pdMessage(sop: string, body: number[]): string {
  const h = body[0] | (body[1] << 8), n = (h >> 12) & 7, ty = h & 31, ext = h >> 15, o = Array.from({ length: n }, (_, q) => (body[2 + q * 4] | (body[3 + q * 4] << 8) | (body[4 + q * 4] << 16) | (body[5 + q * 4] << 24)) >>> 0);
  const name = ext ? `extended message ${ty}` : n ? PDDAT[ty] ?? `data ${ty}` : PDCTL[ty] ?? `control ${ty}`;
  let d = ''; if (n) { const v = o[0]; if (/Capabilities/.test(name)) d = ` [${o.map(pdo).join(', ')}]`; else if (name === 'Request') d = ` object ${v >>> 28}, ${nb(((v >>> 10) & 1023) * 0.01)} A (maximum ${nb((v & 1023) * 0.01)} A)`; else if (name === 'Vendor_Defined') d = ` vendor ${hx(v >>> 16, 4)}${(v >>> 15) & 1 ? ` ${VDM[v & 31] ?? `command ${v & 31}`} ${['request', 'ACK', 'NAK', 'BUSY'][(v >>> 6) & 3]}` : ''}${n > 1 ? ` ${o.slice(1).map((x) => hx(x, 8)).join(' ')}` : ''}`; else d = ` ${o.map((x) => hx(x, 8)).join(' ')}`; }
  return `${sop} ${sop === 'SOP' ? ((h >> 8) & 1 ? 'source' : 'sink') : (h >> 8) & 1 ? 'cable' : 'port'} #${(h >> 9) & 7}: ${name}${d}`;
}
export function usbPd(c: Capture, k: number): Ev[] {
  const P = pulses(c, k), out: Ev[] = [], U = 1e6 / 300e3; // unit interval in µs: a 0 is one level, a 1 is two halves
  for (let i = 0; i + 60 < P.length; i++) {
    if (us(c, P[i]) > 1.55 * U) continue;
    const b: number[] = []; let j = i; for (; j < P.length; j++) { const w = us(c, P[j]); if (w < 0.75 * U && us(c, P[j + 1] ?? P[j]) < 0.78 * U) { b.push(1); j++; } else if (w < 1.55 * U) b.push(0); else break; }
    if (b.length >= 60) {
      const sym = (o: number) => (o + 5 <= b.length ? lsb(b.slice(o, o + 5)) : -1); let done = false;
      for (let st = 0; st + 20 <= b.length && st < 160 && !done; st++) {
        if (KC[sym(st)] === undefined) continue; const sop = SOPS[[0, 1, 2, 3].map((q) => KC[sym(st + q * 5)] ?? '?').join(' ')]; if (!sop) continue;
        done = true; const t = P[i].s / c.rate; if (/reset/.test(sop)) { out.push({ t, text: sop, kind: 'packet' }); break; }
        const nib: number[] = []; let end = false; for (let o = st + 20; o + 5 <= b.length; o += 5) { const v = sym(o); if (KC[v] === 'EOP') { end = true; break; } if (D45[v] === undefined) break; nib.push(D45[v]); }
        const by: number[] = []; for (let q = 0; q + 1 < nib.length; q += 2) by.push(nib[q] | (nib[q + 1] << 4)); if (by.length < 6) break;
        const body = by.slice(0, -4), ok = crc32(body) === by.slice(-4).reduceRight((v, x) => v * 256 + x, 0);
        out.push({ t, kind: ok ? 'packet' : 'error', text: `${pdMessage(sop, body)}  CRC ${ok ? 'correct' : 'WRONG'}${end ? '' : ', no end mark'}` });
      }
    }
    i = Math.max(i, j - 1);
  }
  return out;
}

// ---------- SAE J1850 VPW (cars) ----------
const crc8j = (b: number[]) => { let v = 0xff; for (const x of b) { v ^= x; for (let i = 0; i < 8; i++) v = v & 128 ? ((v << 1) ^ 0x1d) & 255 : (v << 1) & 255; } return v ^ 0xff; };
export function j1850(c: Capture, k: number): Ev[] {
  const P = calm(c, pulses(c, k), 6), out: Ev[] = [];
  for (let i = 1; i < P.length; i++) {
    const w = us(c, P[i]), fast = w > 40 && w < 60; if (P[i].v !== 1 || !(near(w, 200, 0.2) || fast) || us(c, P[i - 1]) < (fast ? 60 : 240)) continue;
    // Passive: short 1, long 0… the meaning of a length is reversed on the active level
    const u = fast ? 4 : 1, off = w - 200 / u, b: number[] = []; let j = i + 1; for (; j < P.length; j++) { const x = (us(c, P[j]) - (P[j].v ? off : 0)) * u; if (x < 30 || x > 163) break; const short = x < 96; b.push(P[j].v ? (short ? 1 : 0) : short ? 0 : 1); }
    const by: number[] = []; for (let q = 0; q + 8 <= b.length; q += 8) by.push(msb(b.slice(q, q + 8))); if (by.length < 2) continue;
    const ok = crc8j(by.slice(0, -1)) === by[by.length - 1]; out.push({ t: P[i].s / c.rate, kind: ok ? 'frame' : 'error', text: `priority ${by[0] >> 5} header ${hex(by.slice(0, 3))} data ${hex(by.slice(3, -1))}${fast ? ' (4x)' : ''}  CRC ${ok ? 'correct' : 'WRONG'}` });
    i = j - 1;
  }
  return out;
}

// ---------- Qi (wireless charging, receiver to charger) ----------
const QIT: Record<number, string> = { 0x01: 'signal strength', 0x02: 'end of power transfer', 0x03: 'control error', 0x04: 'received power (8 bits)', 0x05: 'charge status', 0x06: 'power control hold-off', 0x07: 'general request', 0x09: 'renegotiate', 0x31: 'received power (24 bits)', 0x51: 'configuration', 0x71: 'identification', 0x81: 'extended identification' };
const qiSize = (h: number) => (h < 0x20 ? 1 : h < 0x80 ? 2 + ((h - 0x20) >> 4) : h < 0xe0 ? 8 + ((h - 0x80) >> 3) : 20 + ((h - 0xe0) >> 2));
export function qi(c: Capture, k: number): Ev[] {
  const P = pulses(c, k), out: Ev[] = [], b: { v: number; t: number }[] = [];
  for (let i = 0; i < P.length; i++) { const w = us(c, P[i]), t = P[i].s / c.rate; if (w > 370 && w < 700) b.push({ v: 0, t }); else if (w > 120 && w <= 370 && i + 1 < P.length && us(c, P[i + 1]) < 400) { b.push({ v: 1, t }); i++; } else b.push({ v: -1, t }); }
  for (let i = 0, ones = 0; i < b.length; i++) {
    if (b[i].v === 1) { ones++; continue; }
    if (b[i].v !== 0 || ones < 4) { ones = 0; continue; }
    ones = 0; const by: number[] = []; let j = i, need = 2;
    while (j + 11 <= b.length && by.length < need) { const f = b.slice(j, j + 11).map((x) => x.v); if (f.includes(-1) || f[0] !== 0 || f[10] !== 1 || f.slice(1, 10).reduce((x, y) => x ^ y, 0) !== 1) break; by.push(lsb(f.slice(1, 9))); if (by.length === 1) need = 2 + qiSize(by[0]); j += 11; }
    if (by.length < 3 || by.length < need) continue;
    const ok = by.reduce((x, y) => x ^ y, 0) === 0, d = by.slice(1, -1), s = by[0] === 0x03 ? ` ${(d[0] << 24) >> 24}` : by[0] === 0x71 ? ` version ${d[0] >> 4}.${d[0] & 15}, manufacturer ${hx((d[1] << 8) | d[2], 4)}, device ${hex(d.slice(3))}` : by[0] === 0x05 ? ` ${d[0]}%` : by[0] === 0x01 || by[0] === 0x04 ? ` ${d[0]}/${by[0] === 1 ? 255 : 128}` : ` ${hex(d)}`;
    out.push({ t: b[i].t, kind: ok ? 'packet' : 'error', text: `${QIT[by[0]] ?? `packet ${hx(by[0])}`}${s}${ok ? '' : ' (wrong checksum)'}` });
    i = j - 1;
  }
  return out;
}

// ---------- Infrared, every usual remote ----------
interface IrP { n: string; m: number; s: number; unit: number; one: number; bits: number[]; say: (b: number[]) => string; ok?: (b: number[]) => boolean }
const by8 = (b: number[]) => Array.from({ length: b.length >> 3 }, (_, i) => lsb(b.slice(i * 8, i * 8 + 8))), nibbles = (b: number[], a: number, z: number) => { let v = 0; for (let i = a; i < z; i++) v += msb(b.slice(i * 4, i * 4 + 4)); return v & 15; };
/** Remotes that code a bit by the length of the silence after each mark. */
const DIST: IrP[] = [
  { n: 'Samsung', m: 4500, s: 4500, unit: 560, one: 1690, bits: [32], say: (b) => { const y = by8(b); return `address ${hx(y[0] | (y[1] << 8), 4)} command ${hx(y[2])}`; }, ok: (b) => { const y = by8(b); return (y[2] ^ y[3]) === 255; } },
  { n: 'NEC', m: 9000, s: 4500, unit: 560, one: 1690, bits: [32], say: (b) => { const y = by8(b); return `address ${(y[0] ^ y[1]) === 255 ? hx(y[0]) : hx(y[0] | (y[1] << 8), 4)} command ${hx(y[2])}`; }, ok: (b) => { const y = by8(b); return (y[2] ^ y[3]) === 255; } },
  { n: 'LG', m: 9000, s: 4500, unit: 560, one: 1690, bits: [28], say: (b) => `address ${hx(msb(b.slice(0, 8)))} command ${hx(msb(b.slice(8, 24)), 4)}`, ok: (b) => nibbles(b, 2, 6) === msb(b.slice(24)) },
  { n: 'JVC', m: 8400, s: 4200, unit: 525, one: 1575, bits: [16], say: (b) => { const y = by8(b); return `address ${hx(y[0])} command ${hx(y[1])}`; } },
  { n: 'Panasonic', m: 3456, s: 1728, unit: 432, one: 1296, bits: [48], say: (b) => { const y = by8(b); return `manufacturer ${hx(y[0] | (y[1] << 8), 4)} device ${hx(y[3])}.${hx(y[2] >> 4)} command ${hx(y[4])}`; }, ok: (b) => { const y = by8(b); return (y[2] ^ y[3] ^ y[4]) === y[5]; } },
  { n: 'Denon/Sharp', m: 0, s: 0, unit: 264, one: 1848, bits: [15], say: (b) => `address ${lsb(b.slice(0, 5))} command ${lsb(b.slice(5, 13))}` },
];
function rc6(w: number[], P: Pulse[], i: number, rest: number): { h: number[]; next: number } { const h: number[] = []; let j = i; for (; j < P.length && h.length < 60; j++) { const n = Math.round(w[j] / 444); if (n > 3) break; for (let q = 0; q < Math.max(1, n); q++) h.push(P[j].v === rest ? 0 : 1); } return { h, next: j }; }
export function infrared(c: Capture, k: number, also: (c: Capture, k: number) => Ev[] = () => []): Ev[] {
  const P = pulses(c, k), out: Ev[] = [], rest = P.reduce((a, p) => a + (p.v ? p.n : -p.n), 0) > 0 ? 1 : 0, w = P.map((p) => us(c, p));
  for (let i = 0; i + 10 < P.length; i++) {
    if (P[i].v === rest || (i && w[i - 1] < 3000)) continue;
    const t = P[i].s / c.rate;
    // Sony: the length of the mark carries the bit
    if (near(w[i], 2400, 0.15) && near(w[i + 1], 600, 0.3)) {
      const b: number[] = []; let j = i + 2; for (; j < P.length && w[j] < 1600; j += 2) { b.push(w[j] > 900 ? 1 : 0); if (!near(w[j + 1] ?? 0, 600, 0.35)) { j += 2; break; } }
      if ([12, 15, 20].includes(b.length)) { out.push({ t, kind: 'key', text: `Sony SIRC-${b.length} command ${lsb(b.slice(0, 7))} device ${lsb(b.slice(7, b.length === 20 ? 12 : b.length))}${b.length === 20 ? ` extended ${lsb(b.slice(12))}` : ''}` }); i = j - 2; continue; }
    }
    // Philips RC-6: 2.67 ms mark, 0.89 ms silence, Manchester at 444 µs, toggle bit twice as long
    if (near(w[i], 2666, 0.12) && near(w[i + 1], 889, 0.25)) {
      const { h, next } = rc6(w, P, i + 2, rest);
      if (h.length >= 20) { const b: number[] = []; let o = 0; while (o + 1 < h.length) { b.push(h[o] ? 1 : 0); o += b.length === 5 ? 4 : 2; } out.push({ t, kind: 'key', text: `RC-6 mode ${msb(b.slice(1, 4))} toggle ${b[4]} address ${msb(b.slice(5, 13))} command ${msb(b.slice(13, 21))}` }); i = next - 1; continue; }
    }
    if (near(w[i], 9000, 0.12) && near(w[i + 1], 2250, 0.2)) { out.push({ t, kind: 'key', text: 'repeat' }); i += 2; continue; }
    for (const q of DIST) {
      const lead = q.m > 0; if (lead && !(near(w[i], q.m, 0.12) && near(w[i + 1], q.s, 0.15))) continue;
      const b: number[] = []; let j = lead ? i + 2 : i; for (; j + 1 < P.length && b.length < 64; j += 2) { if (!near(w[j], q.unit, 0.4)) break; const sp = w[j + 1]; if (sp > q.one * 1.45) break; b.push(sp > (q.unit + q.one) / 2 ? 1 : 0); }
      if (!q.bits.includes(b.length) || (!lead && !b.some((x) => x))) continue;
      const ok = q.ok ? q.ok(b) : true; if (!ok && q.n !== 'NEC') continue;
      out.push({ t, kind: ok ? 'key' : 'error', text: `${q.n} ${q.say(b)}${ok ? (q.ok ? ', check correct' : '') : ' (wrong complement)'}` }); i = j - 1; break;
    }
  }
  return out.length ? out : also(c, k);
}

// ---------- 315/433 MHz remotes (PT2262, EV1527) ----------
export function ook(c: Capture, k: number): Ev[] {
  const P = pulses(c, k), out: Ev[] = [], seen = new Map<string, Ev & { n: number }>();
  for (let i = 0; i + 49 < P.length; i++) {
    if (P[i].v !== 1) continue;
    const b: number[] = []; let u = 0, j = i;
    for (; j + 1 < P.length && b.length < 64; j += 2) { const a = P[j].n, z = P[j + 1].n, s = (a + z) / 4; if (!u) u = s; if (Math.abs(s - u) > u * 0.3) break; const r = a / (a + z); if (r > 0.15 && r < 0.36) b.push(0); else if (r > 0.64 && r < 0.85) b.push(1); else break; }
    if (b.length < 24) continue;
    const unit = (u / c.rate) * 1e6, gap = P[j + 1] ? us(c, P[j + 1]) : 0; if (unit < 60 || unit > 900 || (gap && gap < unit * 10)) { i = j; continue; }
    const code = b.slice(0, 24), tri = Array.from({ length: 12 }, (_, q) => ({ '00': '0', '11': '1', '01': 'F' } as Record<string, string>)[`${code[q * 2]}${code[q * 2 + 1]}`] ?? '?').join(''), key = code.join(''), old = seen.get(key);
    if (old) old.n++; else { const e = { t: P[i].s / c.rate, kind: 'code', text: `24-bit code 0x${msb(code).toString(16).padStart(6, '0')}${tri.includes('?') ? ` (EV1527: address ${msb(code.slice(0, 20))}, keys ${msb(code.slice(20)).toString(2).padStart(4, '0')})` : ` (PT2262: ${tri})`}, unit ${Math.round(unit)} µs`, n: 1 }; seen.set(key, e); out.push(e); }
    i = j;
  }
  for (const e of seen.values()) if (e.n > 1) e.text += `, sent ${e.n} times`;
  return out;
}

// ---------- SD and MMC cards in their own mode ----------
const SDC: Record<number, string> = { 0: 'GO_IDLE_STATE', 1: 'SEND_OP_COND (MMC)', 2: 'ALL_SEND_CID', 3: 'SEND_RELATIVE_ADDR', 4: 'SET_DSR', 5: 'IO_SEND_OP_COND', 6: 'SWITCH_FUNC', 7: 'SELECT_CARD', 8: 'SEND_IF_COND', 9: 'SEND_CSD', 10: 'SEND_CID', 11: 'VOLTAGE_SWITCH', 12: 'STOP_TRANSMISSION', 13: 'SEND_STATUS', 16: 'SET_BLOCKLEN', 17: 'READ_SINGLE_BLOCK', 18: 'READ_MULTIPLE_BLOCK', 19: 'SEND_TUNING_BLOCK', 23: 'SET_BLOCK_COUNT', 24: 'WRITE_BLOCK', 25: 'WRITE_MULTIPLE_BLOCK', 27: 'PROGRAM_CSD', 32: 'ERASE_WR_BLK_START', 33: 'ERASE_WR_BLK_END', 38: 'ERASE', 41: 'SD_SEND_OP_COND', 42: 'LOCK_UNLOCK', 51: 'SEND_SCR', 52: 'IO_RW_DIRECT', 53: 'IO_RW_EXTENDED', 55: 'APP_CMD', 56: 'GEN_CMD' };
const crc7 = (b: number[]) => { let v = 0; for (const x of b) { const y = x ^ (v >> 6); v = (v << 1) & 127; if (y) v ^= 9; } return v; };
export function sdNative(c: Capture, clk: number, cmd: number): Ev[] {
  const e = edges(c, clk).at, rises: number[] = []; for (let i = edges(c, clk).first; i < e.length; i += 2) rises.push(e[i]);
  const plain = sdBits(c, cmd, rises.map((i) => ({ i, v: (c.data[i] >>> cmd) & 1 }))), wrong = (l: Ev[]) => l.filter((x) => x.kind === 'error').length, g = rises.slice(1).map((v, i) => v - rises[i]).sort((x, y) => x - y)[rises.length >> 1] ?? 9;
  if (wrong(plain) * 2 < plain.length || g >= 4) return plain;
  let best = plain; const P = pulses(c, cmd);
  for (let T = g * 0.9; T <= g * 1.2; T += g / 400) { const s: { i: number; v: number }[] = []; for (const p of P) { const n = Math.min(200, Math.max(1, Math.round(p.n / T))); for (let q = 0; q < n; q++) s.push({ i: p.s + Math.round(q * T), v: p.v }); } const l = sdBits(c, cmd, s); if (wrong(l) < wrong(best)) best = l; }
  return best;
}
function sdBits(c: Capture, _cmd: number, samples: { i: number; v: number }[]): Ev[] {
  const out: Ev[] = []; let b: number[] = [], t = 0, idle = true, last = -1;
  for (const { i, v } of samples) { if (idle) { if (v) continue; idle = false; b = []; t = i / c.rate; }
    b.push(v); if (b.length < 48) continue;
    const long = b[1] === 0 && msb(b.slice(2, 8)) === 63 && (last === 2 || last === 9 || last === 10); if (long && b.length < 136) continue;
    idle = true; const host = b[1], n = msb(b.slice(2, 8)), arg = msb(b.slice(8, 40)), open = !host && n === 63, ok = long || open || crc7(b.slice(0, 40)) === msb(b.slice(40, 47));
    if (host) last = n;
    out.push({ t, kind: ok ? 'command' : 'error', text: long ? `card: ${last === 9 ? 'CSD' : 'CID'} ${Array.from({ length: 16 }, (_, q) => msb(b.slice(8 + q * 8, 16 + q * 8)).toString(16).padStart(2, '0')).join('')}` : host ? `CMD${n} ${SDC[n] ?? ''} argument ${hx(arg, 8)}  CRC ${ok ? 'correct' : 'WRONG'}`.replace(/ {2}argument/, ' argument') : `card: ${open ? 'OCR' : n === last ? 'answer' : `response ${n}`} ${hx(arg, 8)}${open ? ' (no check code)' : `  CRC ${ok ? 'correct' : 'WRONG'}`}` });
  }
  return out;
}

// ---------- Microwire memories (93Cxx) ----------
export function microwire(c: Capture, l: { clk: number; cs: number; mosi?: number; miso?: number }): Ev[] {
  const out: Ev[] = [], d = c.data, at = (i: number, k?: number) => (k === undefined ? 0 : (d[i] >>> k) & 1); let di: number[] = [], dq: number[] = [], t = 0, on = false;
  const end = () => {
    const s = di.indexOf(1); if (s < 0 && dq.includes(1) && dq.includes(0)) { out.push({ t, kind: 'op', text: `busy for ${plural(dq.lastIndexOf(0) + 1, 'clock')}, then ready` }); return; } if (s < 0 || di.length - s < 8) return;
    const b = di.slice(s + 1), o = dq.slice(s + 1), op = msb(b.slice(0, 2));
    if (op === 2) { // the memory answers a 0 right after the last address bit, then the words
      const z = o.slice(0, 7).every((v) => v) ? o.findIndex((v, q) => q >= 7 && v === 0) : -1, fit = [8, 6, 10, 7, 9, 11].filter((q) => b.length - 2 - q >= 8), a = z > 0 ? z - 1 : fit.find((q) => (b.length - 2 - q) % (q & 1 ? 8 : 16) === 0) ?? fit.find((q) => (b.length - 3 - q) % (q & 1 ? 8 : 16) === 0) ?? 8, data = o.slice(a + 2), w = a & 1 ? 8 : 16;
      out.push({ t, kind: 'op', text: `read @${hx(msb(b.slice(2, a + 2)))}: ${Array.from({ length: Math.floor(data.length / w) }, (_, q) => msb(data.slice(q * w, q * w + w)).toString(16).padStart(w / 4, '0')).join(' ')}` });
    } else if (op) out.push({ t, kind: 'op', text: b.length > 16 ? `${op === 1 ? 'write' : 'erase'} @${hx(msb(b.slice(2, b.length - (b.length > 22 ? 16 : 8))))} = ${hx(msb(b.slice(b.length > 22 ? -16 : -8)), b.length > 22 ? 4 : 2)}` : `${op === 1 ? 'write' : 'erase'} @${hx(msb(b.slice(2)))}` });
    else out.push({ t, kind: 'op', text: `${['write disable', 'write all', 'erase all', 'write enable'][msb(b.slice(2, 4))] ?? '?'}${msb(b.slice(2, 4)) === 1 && b.length > 16 ? ` = ${hx(msb(b.slice(b.length > 22 ? -16 : -8)), b.length > 22 ? 4 : 2)}` : ''}` });
  };
  for (let i = 1; i < d.length; i++) { const cs = at(i, l.cs), p = at(i - 1, l.cs); if (cs && !p) { on = true; di = []; dq = []; t = i / c.rate; } if (!cs && p && on) { if (dq.length < di.length) dq.push(at(i - 1, l.miso)); end(); on = false; } if (on && at(i, l.clk) && !at(i - 1, l.clk)) di.push(at(i, l.mosi)); if (on && !at(i, l.clk) && at(i - 1, l.clk) && dq.length < di.length) dq.push(at(i, l.miso)); }
  if (on) end();
  return out;
}

// ---------- Multi-channel audio (TDM), rotary encoder ----------
export function tdm(c: Capture, clk: number, ws: number, data: number, bits = 0): { ev: Ev[]; info: any } {
  const d = c.data, frames: { t: number; b: number[] }[] = []; let cur: { t: number; b: number[] } | null = null, pw = 0;
  for (let i = 1; i < d.length && frames.length < 200_000; i++) { if (!(((d[i - 1] >>> clk) & 1) === 0 && ((d[i] >>> clk) & 1) === 1)) continue; const w = (d[i] >>> ws) & 1; if (w && !pw) { if (cur) frames.push(cur); cur = { t: i / c.rate, b: [] }; } pw = w; cur?.b.push((d[i] >>> data) & 1); }
  const n = frames.map((f) => f.b.length).sort((a, b) => a - b)[frames.length >> 1] ?? 0, w = bits || ([16, 32, 24].find((q) => n && n % q === 0) ?? 16), ch = Math.floor(n / w);
  return { ev: frames.filter((f) => ch > 0 && f.b.length >= ch * w).map((f) => ({ t: f.t, kind: 'frame', text: Array.from({ length: ch }, (_, q) => { const v = msb(f.b.slice(q * w, q * w + w)); return String(v >= 2 ** (w - 1) ? v - 2 ** w : v); }).join(' ') })), info: { channels: ch, bits: w, sampling_Hz: frames.length > 1 ? Math.round((frames.length - 1) / (frames[frames.length - 1].t - frames[0].t)) : 0 } };
}
export function quadrature(c: Capture, a: number, b: number): Ev[] {
  const out: Ev[] = [], G = [0, 1, 3, 2], st = (i: number) => ((c.data[i] >>> a) & 1) | (((c.data[i] >>> b) & 1) << 1); let pos = 0, dir = 0, turn = 0, t0 = 0, bad = 0, prev = st(0);
  const say = () => out.push({ t: t0, kind: 'move', text: `${dir > 0 ? 'clockwise' : 'counterclockwise'} ${plural(Math.abs(pos - turn), 'step')}, position ${pos}` });
  for (let i = 1; i < c.data.length; i++) { const v = st(i); if (v === prev) continue; const s = (G.indexOf(v) - G.indexOf(prev) + 4) % 4; prev = v; if (s === 2) { bad++; continue; } const q = s === 1 ? 1 : -1; if (dir && q !== dir) { say(); turn = pos; t0 = i / c.rate; } else if (!dir) t0 = i / c.rate; dir = q; pos += q; }
  if (dir) say();
  if (bad) out.push({ t: 0, kind: 'error', text: `${plural(bad, 'impossible transition')} (both lanes at once): wrong lanes or rate too low` });
  return out;
}

// ---------- GPIB (IEEE 488) and LPC ----------
const GPC: Record<number, string> = { 1: 'go to local', 4: 'selected device clear', 5: 'parallel poll configure', 8: 'group execute trigger', 9: 'take control', 17: 'local lockout', 20: 'device clear', 21: 'parallel poll unconfigure', 24: 'serial poll enable', 25: 'serial poll disable' };
export function gpib(c: Capture, l: { dio: number[]; dav: number; eoi?: number; atn?: number }): Ev[] {
  const out: Ev[] = [], d = c.data; let cur: { t: number; b: number[] } | null = null;
  const flush = () => { if (cur?.b.length) out.push({ t: cur.t, kind: 'data', text: `“${Buffer.from(cur.b).toString('latin1').replace(/\r/g, '\\r').replace(/\n/g, '\\n').replace(/[^\x20-\x7e]/g, '.')}” (${plural(cur.b.length, 'byte')})` }); cur = null; };
  for (let i = 1; i < d.length; i++) {
    if (!(((d[i - 1] >>> l.dav) & 1) === 1 && ((d[i] >>> l.dav) & 1) === 0)) continue;
    let v = 0; l.dio.forEach((k, q) => { if (!((d[i] >>> k) & 1)) v |= 1 << q; }); // every line is active low
    const atn = l.atn !== undefined && !((d[i] >>> l.atn) & 1), eoi = l.eoi !== undefined && !((d[i] >>> l.eoi) & 1), t = i / c.rate;
    if (atn) { flush(); const a = v & 31; out.push({ t, kind: 'command', text: (v & 0x60) === 0x20 ? (a === 31 ? 'unlisten' : `device ${a} listens`) : (v & 0x60) === 0x40 ? (a === 31 ? 'untalk' : `device ${a} talks`) : (v & 0x60) === 0x60 ? `secondary address ${a}` : GPC[v & 127] ?? `command ${hx(v & 127)}` }); }
    else { cur ??= { t, b: [] }; cur.b.push(v); if (eoi) flush(); }
  }
  flush();
  return out;
}
export function lpc(c: Capture, l: { clk: number; frame: number; lad: number[] }): Ev[] {
  const out: Ev[] = [], d = c.data, N: { t: number; f: number; v: number }[] = [];
  for (let i = 1; i < d.length; i++) if (!((d[i - 1] >>> l.clk) & 1) && (d[i] >>> l.clk) & 1) N.push({ t: i / c.rate, f: (d[i] >>> l.frame) & 1, v: l.lad.reduce((a, k, q) => a | (((d[i] >>> k) & 1) << q), 0) });
  for (let i = 1; i < N.length; i++) {
    if (!(N[i].f && !N[i - 1].f)) continue; // last clock of LFRAME#: the start field
    const st = N[i - 1].v, t = N[i - 1].t, g = (o: number, n: number) => N.slice(i + o, i + o + n).reduce((a, x) => a * 16 + x.v, 0), lo = (o: number) => (N[i + o]?.v ?? 0) | ((N[i + o + 1]?.v ?? 0) << 4);
    if (st === 0) {
      const ty = N[i].v, kind = (ty >> 2) & 3, wr = (ty >> 1) & 1, n = kind === 1 ? 8 : 4; if (kind > 1) { out.push({ t, kind: 'cycle', text: `DMA cycle ${hx(ty, 1)}` }); continue; }
      const a = g(1, n); let o = 1 + n, data = 0, wait = 0; if (wr) { data = lo(o); o += 2; } o += 2; while (N[i + o] && N[i + o].v !== 0 && wait < 64) { o++; wait++; } if (!wr) data = lo(o + 1);
      out.push({ t, kind: 'cycle', text: `${kind ? 'memory' : 'I/O'} ${wr ? 'write' : 'read'} ${hx(a, n)} = ${hx(data)}${wait ? ` (${plural(wait, 'wait state')})` : ''}` });
    } else if (st === 0xd || st === 0xe) out.push({ t, kind: 'cycle', text: `firmware ${st === 0xd ? 'read' : 'write'} device ${N[i].v} address ${hx(g(1, 7), 7)}` });
    else if (st !== 15) out.push({ t, kind: 'cycle', text: `start field ${hx(st, 1)}` });
  }
  return out;
}

// ---------- AVR in-system programming (above SPI) ----------
export function avrIsp(mosi: number[], miso: number[], t: number[]): Ev[] {
  const out: Ev[] = [];
  for (let i = 0; i + 4 <= mosi.length; i += 4) {
    const a = mosi.slice(i, i + 4), r = miso[i + 3] ?? 0, ad = (a[1] << 8) | a[2], o = a[0]; let s = `unknown ${hex(a)}`;
    if (o === 0xac && a[1] === 0x53) s = `programming enable${miso[i + 2] === 0x53 ? ', accepted' : ', no answer'}`;
    else if (o === 0xac && a[1] & 0x80 && !(a[1] & 0x20)) s = 'chip erase';
    else if (o === 0xac) s = `${({ 0xa0: 'write low fuses', 0xa8: 'write high fuses', 0xa4: 'write extended fuses' } as Record<number, string>)[a[1]] ?? 'write lock bits'} ${hx(a[3])}`;
    else if (o === 0x30) s = `signature byte ${a[2] & 3} = ${hx(r)}`;
    else if (o === 0x20 || o === 0x28) s = `read flash ${hx(ad * 2 + (o === 0x28 ? 1 : 0), 4)} = ${hx(r)}`;
    else if (o === 0x40 || o === 0x48) s = `load page ${hx(ad * 2 + (o === 0x48 ? 1 : 0), 4)} = ${hx(a[3])}`;
    else if (o === 0x4c) s = `write page ${hx(ad * 2, 4)}`;
    else if (o === 0xa0) s = `read EEPROM ${hx(ad, 4)} = ${hx(r)}`;
    else if (o === 0xc0) s = `write EEPROM ${hx(ad, 4)} = ${hx(a[3])}`;
    else if (o === 0x50) s = `${a[1] === 8 ? 'extended' : 'low'} fuses = ${hx(r)}`;
    else if (o === 0x58) s = `${a[1] === 8 ? 'high fuses' : 'lock bits'} = ${hx(r)}`;
    else if (o === 0x38) s = `calibration byte = ${hx(r)}`;
    else if (o === 0xf0) s = `busy: ${r & 1 ? 'yes' : 'no'}`;
    out.push({ t: t[i], kind: /^unknown/.test(s) ? 'error' : 'op', text: s });
  }
  return out;
}

/** The decoders of this file: their lanes, as given to the signal tool. */
export const DECODERS2: Record<string, string> = { cec: 'rx (HDMI)', dcf77: 'rx', dcc: 'rx', dali: 'rx', sent: 'rx', em4100: 'rx', spdif: 'rx', usb_pd: 'rx (the active CC line)', j1850: 'rx', qi: 'rx', infrared: 'rx (every usual remote)', ook: 'rx (315/433 MHz remotes)', wiegand: 'a (D0), b (D1)', sd: 'clk, data (CMD)', microwire: 'clk, cs, mosi, miso', tdm: 'clk, ws, data', quadrature: 'a, b', gpib: 'lines named DIO1-8, DAV, EOI, ATN', lpc: 'lines named LCLK, LFRAME, LAD0-3', avr_isp: 'clk, mosi, miso' };
