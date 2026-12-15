// Which lane is which, and which protocol it is: usual names first, then the activity of the lanes, then the quality of
// the decoding (check codes, parities, acknowledgments). Nothing is guessed silently: the choice is part of the result.
import { can, channel, dht, edges, i2c, irRc5, lin, mdio, modbus, oneWire, ps2, pulses, spi, spiTransfers, swd, uart, usb, ws2812, type Capture, type Ev } from './signal.ts';
import { avrIsp, cec, dali, dcc, dcf77, em4100, infrared, j1850, microwire, ook, qi, quadrature, sdNative, sent, spdif, usbPd, wiegand } from './signal2.ts';
import { caliper, flexray, maple, miller, nrf24, oregon, pdi, sdq, sht, sle4442, swim, swo, xy2 } from './signal3.ts';

/** Usual names of each lane, the most specific first. A name can carry a prefix or a suffix: SPI_SCK, CS#, 0_CLK. */
const n = (s: string) => new RegExp(`(^|[^a-z])(${s})(?![a-z])`, 'i');
const NAMES: Record<string, Record<string, RegExp[]>> = {
  i2c: { scl: [n('i2c_?scl|scl|scl\\d'), n('sck|clk|clock')], sda: [n('i2c_?sda|sda|sda\\d'), n('data|dat|sdio')] },
  spi: { clk: [n('sclk|sck|spi_?clk|sk|clk|clock')], mosi: [n('mosi|copi'), n('di|si|sdi|din|tx|data_?out|data|sid')], miso: [n('miso|cipo'), n('do|so|sdo|dout|rx|data_?in')], cs: [n('n?cs[n#b]?|n?ss[n#b]?|csn?|ce[n#]?|ncs|nss|ssel|sel|load|latch')] },
  jtag: { tck: [n('tck')], tms: [n('tms')], tdi: [n('tdi')], tdo: [n('tdo')] },
  swd: { clk: [n('swclk|swdclk|swd_?clk|tck|clk')], data: [n('swdio|swd_?dio|swdat|tms|dio')] },
  ps2: { clk: [n('ps2_?c(lk)?|clock|clk')], data: [n('ps2_?d(ata)?|data|dat')] },
  mdio: { clk: [n('mdc')], data: [n('mdio')] },
  i2s: { clk: [n('bit_?-?clk|b_?clk|bck|sclk|sck|clock|clk')], ws: [n('ws|lr_?cl?k|frame_?(sync)?|fs|sync|wclk')], data: [n('sdata(_?(in|out))?|sd|dout|din|data(_?(in|out))?|sdin|sdout')] },
  usb: { dp: [/d\+/i, n('usb_?dp|dp|d_?plus')], dm: [/d-(?!\w)/i, n('usb_?dm|dm|d_?minus')] },
};
NAMES.spiflash = NAMES.sdcard = NAMES.microwire = NAMES.avr_isp = NAMES.nrf24 = NAMES.spi; NAMES.tdm = NAMES.i2s;
Object.assign(NAMES, {
  ac97: { clk: [n('bit_?-?clk'), n('clk')], ws: [n('sync')], data: [n('sdata_?-?(in|out)'), n('sd(i|o)?|data')] }, sd: { clk: [n('clk|clock')], data: [n('cmd')] }, quadrature: { a: [n('phase_?a|enc_?a|qa|cha|a')], b: [n('phase_?b|enc_?b|qb|chb|b')] },
  wiegand: { a: [n('d0|data0|w0|green')], b: [n('d1|data1|w1|white')] }, sht: { clk: [n('sck|clk|clock')], data: [n('data|dat|sda')] }, sle4442: { clk: [n('clk|clock')], data: [/i\/?o/i, n('data')], cs: [n('rst|reset')] }, step_dir: { a: [n('step|stp|pul|pulse')], b: [n('dir|direction')] },
  pdi: { clk: [n('reset|rst|pdi_?clk'), n('clk')], data: [n('pdi_?data|pdi'), n('data')] }, caliper: { clk: [n('clk|clock')], data: [n('data|dat')] }, maple: { a: [n('sdcka'), n('d1')], b: [n('sdckb'), n('d5')] },
} satisfies Record<string, Record<string, RegExp[]>>);
const ONE: Record<string, RegExp> = {
  uart: n('rxd?\\d?|txd?\\d?|uart\\w*|serial|console|dbg'), modbus: n('rxd?|txd?|rs485|485|modbus'), midi: n('midi|rxd?|txd?'), lin: n('lin'), dmx512: n('dmx|rs485'), can: n('can(_?(rx|tx|h|l))?'),
  onewire: n('dq|owr?|1_?-?wire|onewire|w1|data'), dht: n('dht|sda|data'), ir_nec: n('ir(_?(rx|out))?'), ir_rc5: n('ir(_?(rx|out))?'), pwm: n('pwm\\w*'), ws2812: n('data_?in|led\\w*|ws2812\\w*|din'),
  cec: n('cec'), usb_pd: n('cc[12]?'), spdif: n('spdif|toslink|aes3?'), swo: n('swo|tracedata0'), swim: n('swim'), sdq: n('sdq|idbus'), infrared: n('ir(_?(rx|out))?'), em4100: n('rfid'), flexray: n('rxd?|a|b|flexray'), dcc: n('dcc|data'), dcf77: n('dcf\\w*|data'),
};
const OPTIONAL = new Set(['spi.mosi', 'spi.miso', 'spi.cs', 'spiflash.cs', 'spiflash.miso', 'sdcard.cs', 'jtag.tdi', 'jtag.tdo', 'sle4442.cs', 'avr_isp.cs', 'avr_isp.miso', 'nrf24.cs', 'nrf24.miso', 'microwire.mosi', 'microwire.miso']);

export interface Lanes { [param: string]: number | undefined }
/** Number of level changes of each lane, once per capture. */
const ACT = new WeakMap<Capture, number[]>();
export const activity = (c: Capture): number[] => { let a = ACT.get(c); if (!a) ACT.set(c, (a = c.names.map((_, k) => edges(c, k).at.length))); return a; };

/**
 * Lanes of a clocked protocol: those given, then by name, then by elimination (the clock changes the most). `how` says
 * how each lane was found; `missing` is what remains unknown.
 */
export function assignLanes(c: Capture, proto: string, given: Record<string, string | undefined>): { lanes: Lanes; how: string[]; missing: string[] } {
  const want = NAMES[proto] ?? {}, act = activity(c), lanes: Lanes = {}, how: string[] = [], used = new Set<number>();
  const set = (p: string, k: number, why: string) => { lanes[p] = k; used.add(k); if (why) how.push(`${p}=${c.names[k]} (${why})`); };
  for (const p of Object.keys(want)) if (given[p] !== undefined) set(p, channel(c, given[p]!), '');
  for (let level = 0; level < 3; level++) for (const [p, res] of Object.entries(want)) { if (lanes[p] !== undefined || !res[level]) continue; const k = c.names.findIndex((name, i) => !used.has(i) && res[level].test(name) && (act[i] > 0 || !OPTIONAL.has(`${proto}.${p}`))); if (k >= 0) set(p, k, 'by name'); }
  // Elimination: only lanes that change, the fastest one for the clock
  const free = () => act.map((a, k) => ({ a, k })).filter((x) => x.a > 0 && !used.has(x.k)).sort((x, y) => y.a - x.a);
  const clock = proto === 'i2c' ? 'scl' : proto === 'jtag' ? 'tck' : 'clk';
  if (want[clock] && lanes[clock] === undefined && free().length) set(clock, free()[0].k, 'the lane that changes the most');
  const rest = Object.keys(want).filter((p) => lanes[p] === undefined && !OPTIONAL.has(`${proto}.${p}`));
  if (NAMES[proto] === NAMES.spi) { // data lanes in order, the slowest lane selects the chip
    const l = free().sort((x, y) => x.k - y.k), slow = l.length > 1 && lanes.cs === undefined ? l.reduce((x, y) => (y.a < x.a ? y : x)) : undefined;
    if (slow && slow.a % 2 === 0 && lanes.clk !== undefined && slow.a * 8 <= act[lanes.clk]!) set('cs', slow.k, 'the slowest lane');
    for (const p of ['mosi', 'miso']) { const q = l.find((x) => !used.has(x.k)); if (lanes[p] === undefined && q) set(p, q.k, 'remaining lane'); }
  } else if (proto === 'i2s' || proto === 'tdm') { const l = free(); if (lanes.ws === undefined && l.length > 1) set('ws', l.reduce((x, y) => (Math.abs(act[lanes.clk!]! / x.a - 64) <= Math.abs(act[lanes.clk!]! / y.a - 64) ? x : y)).k, 'one change per word'); const q = free()[0]; if (lanes.data === undefined && q) set('data', q.k, 'remaining lane'); }
  else if (proto === 'usb') { const l = free(); if (rest.length === 2 && l.length >= 2) { const a = l[0].k, b = l[1].k, ok = (dp: number, dm: number) => quality(usb(c, dp, dm)).good, f = ok(a, b) >= ok(b, a); set('dp', f ? a : b, 'the order that decodes'); set('dm', f ? b : a, 'the order that decodes'); } }
  else for (const p of rest) { const l = free(); if (l.length === 1 || (l.length && rest.length === 1 && l[0].a > 4 * (l[1]?.a ?? 0))) set(p, l[0].k, 'the only other lane that changes'); }
  return { lanes, how, missing: Object.keys(want).filter((p) => lanes[p] === undefined && !OPTIONAL.has(`${proto}.${p}`)) };
}
/** Lanes of a single-lane protocol: the one given, else those named for it, else every lane that changes. */
export function singleLanes(c: Capture, proto: string, given?: string): number[] {
  if (given !== undefined) return [channel(c, given)];
  const act = activity(c), live = act.map((a, k) => ({ a, k })).filter((x) => x.a > 3).map((x) => x.k), named = live.filter((k) => ONE[proto]?.test(c.names[k]));
  return (named.length ? named : live).slice(0, 16);
}
/** Lanes of a parallel bus: the largest numbered family, bit 0 first, and its clock. */
export function parallelLanes(c: Capture): { lines: number[]; clk?: number } {
  const fam = new Map<string, [number, number][]>(); c.names.forEach((name, k) => { const m = name.match(/^(\D*?)_?(\d+)$/); if (m) { const l = fam.get(m[1].toLowerCase()) ?? []; l.push([Number(m[2]), k]); fam.set(m[1].toLowerCase(), l); } });
  const act = activity(c), best = [...fam.values()].map((l) => l.sort((x, y) => x[0] - y[0]).map((x) => x[1])).sort((x, y) => y.filter((k) => act[k]).length - x.filter((k) => act[k]).length)[0] ?? act.map((_, k) => k).filter((k) => act[k]), others = act.map((a, k) => ({ a, k })).filter((x) => x.a && !best.includes(x.k)), named = others.find((x) => n('n?(clk|clock|wr|we|strobe|stb|dav|en|e|ck|sck|lclk|pclk)').test(c.names[x.k]));
  if (named ?? others.length) return { lines: best, clk: named?.k ?? others.sort((x, y) => y.a - x.a)[0].k };
  const top = best.reduce((x, y) => (act[y] > act[x] ? y : x), best[0]); // unnamed capture: the fastest lane is the clock
  return { lines: best.filter((k) => k !== top && act[k]), clk: top };
}
/** Share of events that the protocol itself confirms. */
export function quality(ev: Ev[]): { good: number; bad: number } { let good = 0, bad = 0; for (const e of ev) (e.kind === 'error' || /wrong|unreadable|framing error|byte cut/i.test(e.text) ? bad++ : good++); return { good, bad }; }

export interface Guess { decoder: string; lanes: Record<string, string>; confidence: 'high' | 'medium' | 'low'; why: string }
const FLASH = new Set([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0b, 0x20, 0x35, 0x3b, 0x52, 0x5a, 0x60, 0x6b, 0x90, 0x9f, 0xab, 0xb9, 0xbb, 0xc7, 0xd8, 0xeb]);
/** Chip select active high: most clock edges happen while it is high. */
export function selectHigh(c: Capture, clk: number, cs: number): boolean { let hi = 0, lo = 0; for (const i of edges(c, clk).at) ((c.data[i] >>> cs) & 1 ? hi++ : lo++); return hi > lo; }
/** SPI mode: the idle level of the clock, and the clock level during which the data changes (the other edge samples it). */
export function spiMode(c: Capture, clk: number, data: (number | undefined)[]): number {
  const count = [0, 0]; for (const k of data) if (k !== undefined) for (const i of edges(c, k).at) count[(c.data[i] >>> clk) & 1]++;
  const P = pulses(c, clk), long = [0, 0]; for (const p of P) long[p.v] = Math.max(long[p.v], p.n); const cpol = long[1] > long[0] ? 1 : 0, falling = count[1] > count[0] * 1.5;
  return cpol ? (falling ? 2 : 3) : falling ? 1 : 0;
}
/** What an SPI bus carries, from the first bytes of its transfers: flash, SD card, Microwire memory, radio module, AVR programming. */
function spiKind(c: Capture, l: Lanes): string {
  if (l.clk === undefined || l.mosi === undefined) return 'spi';
  try {
    const high = l.cs !== undefined && selectHigh(c, l.clk, l.cs), ev = spi(c, { clk: l.clk, mosi: l.mosi, miso: l.miso, cs: l.cs, csHigh: high });
    if (high) { const m = microwire(c, { clk: l.clk, cs: l.cs!, mosi: l.mosi, miso: l.miso }); if (m.length && m.filter((e) => /^(read|write|erase|busy)/.test(e.text)).length >= m.length * 0.9 && m.some((e) => /^read/.test(e.text))) return 'microwire'; }
    const by = ev.filter((e) => e.byte !== undefined); if (by.length >= 4 && by.length % 4 === 0 && l.cs === undefined) { const a = avrIsp(by.map((e) => e.byte!), by.map((e) => e.miso ?? 0), by.map((e) => e.t)); if (a.every((e) => e.kind !== 'error')) return 'avr_isp'; }
    if (l.cs === undefined) return 'spi';
    const tr = spiTransfers(ev).filter((x) => x.mosi.length); if (!tr.length) return 'spi';
    const sd = tr.filter((x) => { const i = x.mosi.findIndex((v) => v !== 0xff); return i >= 0 && (x.mosi[i] & 0xc0) === 0x40 && x.mosi.length >= i + 6 && (x.mosi[i + 5] & 1) === 1 && (crc7(x.mosi.slice(i, i + 5)) === x.mosi[i + 5] >> 1 || [0, 8, 9, 10, 12, 13, 16, 17, 18, 24, 25, 55, 58, 59].includes(x.mosi[i] & 63)); }).length;
    if (sd && sd * 2 >= tr.length) return 'sdcard';
    if (tr.filter((x) => FLASH.has(x.mosi[0])).length >= tr.length * 0.8 && tr.some((x) => [0x03, 0x0b, 0x05, 0x9f, 0x90, 0xab].includes(x.mosi[0]) && x.mosi.length > 1)) return 'spiflash';
    const rf = nrf24(tr); if (rf.length > 2 && rf.every((e) => e.kind === 'op') && rf.filter((e) => /CONFIG|RF_CH|RF_SETUP|payload|STATUS/.test(e.text)).length * 2 > rf.length) return 'nrf24';
  } catch { /* plain SPI */ }
  return 'spi';
}
const crc7 = (b: number[]): number => { let v = 0; for (const x of b) for (let i = 7; i >= 0; i--) { const y = ((x >> i) & 1) ^ (v >> 6); v = (v << 1) & 0x7f; if (y) v ^= 0x09; } return v; };
/** A period that stays the same: pulse-width modulation, whatever the width. */
function steady(c: Capture, k: number): boolean { const p = pulses(c, k).slice(1, -1), T: number[] = []; for (let i = 0; i + 1 < p.length && T.length < 5000; i += 2) T.push(p[i].n + p[i + 1].n); if (T.length < 8) return false; const s = [...T].sort((a, b) => a - b), m = s[s.length >> 1]; return T.filter((t) => Math.abs(t - m) <= Math.max(1.5, m * 0.02)).length >= T.length * 0.95; }
/** UART lane: standard rate, frames without error, and what its frames are. */
function uartKind(c: Capture, k: number, named: boolean): { p: string; good: number; bad: number; why: string } | null {
  const u = uart(c, k, {}), b = u.events.filter((e) => e.byte !== undefined), good = u.events.length - u.errors, kinds = new Set(b.map((e) => e.byte)).size;
  if (good < (named ? 1 : 3) || u.errors * 10 > good || (!named && (kinds < 3 || u.baud > 3e6 || u.baud < 300 || u.bits < 7))) return null;
  const m = quality(modbus(u)), lq = quality(lin(u).filter((e) => /checksum/.test(e.text)));
  if (m.good && !m.bad) return { p: 'modbus', good: m.good, bad: 0, why: `${m.good} Modbus frames with a correct CRC at ${u.baud} baud` };
  if (lq.good && !lq.bad) return { p: 'lin', good: lq.good, bad: 0, why: `${lq.good} LIN frames with a correct checksum at ${u.baud} baud` };
  if (Math.abs(u.baud - 31250) < 500) return { p: 'midi', good, bad: u.errors, why: 'serial link at 31,250 baud, the MIDI rate' };
  return { p: 'uart', good, bad: u.errors, why: `${good} frames without error at ${u.baud} baud` };
}
/** Part of a capture that is enough to recognize it: its first 24,000 level changes, at a rate that keeps the shortest pulse. */
function excerpt(c: Capture): Capture {
  const E = c.names.map((_, k) => edges(c, k).at), total = E.reduce((a, l) => a + l.length, 0), upTo = (l: Uint32Array, x: number) => { let lo = 0, hi = l.length; while (lo < hi) { const m = (lo + hi) >> 1; if (l[m] < x) lo = m + 1; else hi = m; } return lo; };
  let end = c.data.length; if (total > 24_000) { let lo = 0; while (lo < end) { const m = (lo + end) >> 1; if (E.reduce((a, l) => a + upTo(l, m), 0) < 24_000) lo = m + 1; else end = m; } }
  const w: number[] = []; for (const l of E) for (let i = 1, n = Math.min(l.length, 4000); i < n; i++) w.push(l[i] - l[i - 1]); w.sort((a, b) => a - b);
  const f = Math.max(1, Math.floor((w[Math.floor(w.length * 0.005)] ?? 1) / 12)); if (f === 1 && end === c.data.length) return c;
  const data = new Uint32Array(Math.floor(end / f)); for (let i = 0; i < data.length; i++) data[i] = c.data[i * f]; return { ...c, rate: c.rate / f, data };
}
/** Single-lane protocols that check themselves (code, parity, precise start): decoder, what confirms it, how many are needed. */
const SURE: [string, (c: Capture, k: number) => Ev[], RegExp, number][] = [
  ['can', (c, k) => can(c, k, {}).events, /CRC correct/, 1], ['dht', dht, /checksum correct/, 1], ['usb_pd', usbPd, /CRC correct/, 1], ['sent', sent, /CRC correct/, 4], ['j1850', j1850, /CRC correct/, 1], ['em4100', em4100, /parities correct/, 1], ['cec', cec, /→.*: (?!poll)/, 1], ['dcf77', dcf77, /parities correct|start of a minute/, 1],
  ['qi', qi, /./, 2], ['spdif', (c, k) => spdif(c, k).ev, /left|right/, 32], ['flexray', (c, k) => flexray(c, k).ev, /frame CRC correct/, 1], ['infrared', infrared, /check correct|SIRC|RC-6/, 1], ['dcc', dcc, /./, 4], ['nfc', miller, /REQA|WUPA|anticollision|select|CRC correct/, 1], ['swim', swim, /read|write/, 2], ['sdq', sdq, /^(request|identity|interface|module|accessory|message 0x7).*CRC correct/, 1], ['oregon', oregon, /checksum correct/, 1], ['dali', (c, k) => (onGrid(c, k, [417, 833, 1667]) ? dali(c, k) : []), /./, 2], ['ook', ook, /code/, 1],
];
/** Every pulse is one of these durations (µs) or a rest. */
function onGrid(c: Capture, k: number, w: number[]): boolean { const P = pulses(c, k).slice(1, -1).map((p) => (p.n / c.rate) * 1e6); return P.length > 8 && P.filter((v) => v > 3000 || w.some((x) => Math.abs(v - x) < x * 0.15)).length >= P.length * 0.97; }
const tryOne = (f: () => Ev[]): Ev[] => { try { return f(); } catch { return []; } };
/** Protocol of a capture: by the names of the lanes, else by trying the decoders and keeping the one that its own checks confirm. */
export function guessProtocol(full: Capture): Guess[] {
  const c = excerpt(full), act = activity(c), live = act.map((a, k) => ({ a, k })).filter((x) => x.a > 3).sort((x, y) => y.a - x.a), name = (k: number) => c.names[k], out: Guess[] = [], any = activity(full).map((a, k) => ({ a, k })).filter((x) => x.a), has = (re: RegExp) => any.some((x) => re.test(name(x.k))), there = (re: RegExp) => c.names.some((x) => re.test(x));
  const named = (p: string, l: Lanes) => Object.fromEntries(Object.entries(l).filter(([, k]) => k !== undefined).map(([q, k]) => [q, name(k!)])), taken = (k: number) => out.some((g) => Object.values(g.lanes).includes(name(k)));
  const all = (re: RegExp, n: number) => new Set(c.names.filter((x) => re.test(x)).map((x) => x.toLowerCase())).size >= n, whole = (decoder: string, why = 'names of the lanes'): Guess[] => [{ decoder, lanes: {}, confidence: 'high', why }];
  if (all(/^n?dio[1-8]$/i, 8) && has(n('dav'))) return whole('gpib');
  if (all(/^lad[0-3]$/i, 4) && has(n('l?frame[n#]?|lframe'))) return whole('lpc');
  if (has(n('start')) && has(n('stop')) && has(n('clock|clk')) && all(n('data'), 1)) return whole('signature');
  if (all(/^[a-g]$/i, 7) && c.names.length <= 10) return whole('seven_segments');
  const okPart = (ev: Ev[], re = /./, min = 1) => { const q = quality(ev), g = ev.filter((e) => e.kind !== 'error' && re.test(e.text)).length; return g >= min && q.bad * 4 <= g; };
  const CHECK: Record<string, ((l: Record<string, number>) => boolean) | undefined> = {
    ps2: (l) => okPart(ps2(c, l.clk, l.data), /./, 3), i2c: (l) => { const e = i2c(c, l.scl, l.sda); return e.some((x) => x.kind?.startsWith('addr')); }, sht: (l) => okPart(sht(c, l.clk, l.data), /checksum correct/), sle4442: (l) => okPart(sle4442(c, l.clk, l.data, l.cs), /reset a2|memory|compare/), pdi: (l) => okPart(pdi(c, l.clk, l.data), /key|control|status/, 2), caliper: (l) => { const e = caliper(c, l.clk, l.data); return e.length > 0 && e.every((x) => Math.abs(parseFloat(x.text)) < (/inch/.test(x.text) ? 40 : 1000)) && e.some((x) => /times/.test(x.text)); }, sd: (l) => okPart(sdNative(c, l.clk, l.data), /^CMD\d+ .*CRC correct/),
    mdio: (l) => okPart(mdio(c, l.clk, l.data)), usb: (l) => okPart(usb(c, l.dp, l.dm)), maple: (l) => okPart(maple(c, l.a, l.b), /checksum correct/),
  };
  const groups: [string, RegExp[]][] = [['i2c', [n('scl\\d?'), n('sda\\d?')]], ['jtag', [n('tck'), n('tms')]], ['swd', [n('swclk|swdclk'), n('swdio')]], ['mdio', [n('mdc'), n('mdio')]], ['sd', [n('clk|clock'), n('cmd')]], ['sle4442', [/i\/o/i, n('clk|clock')]], ['sht', [n('sck|clk'), n('data')]], ['ps2', [n('ps2_?c(lk)?|clock'), n('ps2_?d(ata)?|data')]], ['caliper', [n('clk|clock'), n('data')]], ['pdi', [n('reset|pdi_?clk'), n('data|pdi_?data')]], ['ac97', [n('bit_?-?clk'), n('sync'), n('sdata_?-?(in|out)')]], ['i2s', [n('bit_?-?clk|b_?clk|bck|clock|sck'), n('ws|lr_?cl?k|frame_?(sync)?|framesync')]], ['usb', [/d\+|usb_?dp/i, /d-(?!\w)|usb_?dm/i]], ['step_dir', [n('step|stp'), n('dir|direction')]], ['maple', [n('sdcka'), n('sdckb')]], ['spi', [n('sclk|sck|spi_?clk|spiclk|clk|sk'), n('mosi|miso|copi|cipo|di|do|si|so|sdi|sdo')]], ['xy2_100', [n('clk|clock'), n('sync')]]];
  for (const [p, re] of groups) if (re.every((r, i) => (i ? there(r) : has(r)))) {
    if (p === 'xy2_100') { const ck = c.names.findIndex((x) => n('clk|clock').test(x)), sy = c.names.findIndex((x) => n('sync').test(x)), ax = any.map((x) => x.k).filter((k) => k !== ck && k !== sy && !taken(k) && okPart(tryOne(() => xy2(c, ck, sy, [k])), / \(\d+ times\)|\d$/, 1) && act[k] * 2 < act[ck]); if (ax.length) out.push({ decoder: 'xy2_100', lanes: { clk: name(ck), ws: name(sy) }, confidence: 'high', why: 'names of the lanes, parities correct' }); continue; }
    const r = assignLanes(c, p, {}); if (r.missing.length || taken(r.lanes.clk ?? r.lanes.scl ?? r.lanes.tck ?? r.lanes.dp ?? r.lanes.a ?? 0)) continue;
    const ck = CHECK[p]; if (ck) { let ok = false; try { ok = ck(r.lanes as Record<string, number>); } catch { /* not this one */ } if (!ok) continue; }
    let d = p; if (p === 'spi') d = spiKind(c, r.lanes); else if (p === 'i2s') { const w = pulses(c, r.lanes.ws!).slice(1, -1), hi = w.filter((x) => x.v).reduce((a, x) => a + x.n, 0), lo = w.filter((x) => !x.v).reduce((a, x) => a + x.n, 0), per = act[r.lanes.clk!] / Math.max(1, act[r.lanes.ws!]); if (Math.min(hi, lo) * 4 < Math.max(hi, lo) || per > 66) d = 'tdm'; }
    out.push({ decoder: d, lanes: named(d, r.lanes), confidence: 'high', why: ck ? 'names of the lanes, confirmed by decoding' : 'names of the lanes' });
  }
  for (const [p, re] of [['em4100', n('rfid')], ['can', n('can(_?(rx|tx|h|l))?')], ['uart', n('rxd?\\d?|txd?\\d?|uart\\w*')], ['dmx512', n('dmx')], ['lin', n('lin')], ['ws2812', n('ws2812\\w*')], ['swo', n('swo')]] as [string, RegExp][]) {
    const l = any.filter((x) => re.test(name(x.k)) && !taken(x.k)); if (!l.length) continue;
    const k = p === 'uart' ? uartKind(c, l[0].k, true) : null; if ((p === 'uart' && !k) || (p === 'em4100' && !em4100(c, l[0].k).length)) continue;
    out.push({ decoder: k?.p ?? p, lanes: { rx: name(l[0].k) }, confidence: 'high', why: k ? `name of the lane, ${k.why}` : 'name of the lane' });
  }
  if (out.length) return out;
  const cand: (Guess & { score: number })[] = [], sure = new Set<number>(); let strong1 = false;
  for (const { k } of live.slice(0, 8)) for (const [p, f, re, min] of SURE) {
    const ev = tryOne(() => f(c, k)), good = ev.filter((e) => e.kind !== 'error' && re.test(e.text)).length, bad = quality(ev).bad; if (good < min || bad * 4 > good) continue;
    cand.push({ decoder: p, lanes: { rx: name(k) }, confidence: 'high', why: `${good} events confirmed by decoding, ${bad} invalid`, score: 2e6 + good - 5 * bad }); sure.add(k); strong1 = true; break;
  }
  const top = live.slice(0, 5).map((x) => x.k);
  if (!strong1) for (const x of top) for (const y of top) {
    if (x === y) continue;
    const add = (p: string, l: Lanes, ev: Ev[], ok: (e: Ev) => boolean, sureness: boolean, min = 2) => { const q = quality(ev), good = ev.filter((e) => e.kind !== 'error' && ok(e)).length; if (good >= min && q.bad * 5 <= good) cand.push({ decoder: p, lanes: named(p, l), confidence: sureness && !q.bad ? 'high' : 'medium', why: `${good} events confirmed by decoding, ${q.bad} invalid`, score: (sureness ? 1e6 : 1e3) + good - q.bad * 5 }); };
    if (Math.max(act[x], act[y]) < 3 * Math.min(act[x], act[y])) add('usb', { dp: x, dm: y }, tryOne(() => usb(c, x, y)), (e) => /^(SETUP|IN|OUT|SOF|DATA|ACK|NAK)/.test(e.text), true);
    if (Math.abs(act[x] - act[y]) <= Math.max(2, act[x] * 0.1)) { add('maple', { a: x, b: y }, tryOne(() => maple(c, x, y)), (e) => /checksum correct/.test(e.text), true, 1); if (x < y && live.length <= 4 && act[x] >= 8 && alternates(c, x, y)) add('quadrature', { a: x, b: y }, tryOne(() => quadrature(c, x, y)), () => true, true, 1); }
    if (x < y) { const w = tryOne(() => wiegand(c, x, y)), bits = w.map((e) => Number(e.text.match(/^\d+/)?.[0] ?? 0)); if (w.length && bits.every((v) => v >= 24 && v <= 64) && (w.some((e) => /parities correct/.test(e.text)) || new Set(bits).size === 1) && act[x] + act[y] === 2 * bits.reduce((a, v) => a + v, 0) && [x, y].every((k) => { const w = pulses(c, k).slice(1, -1).map((p) => (p.n / c.rate) * 1e6); return !w.length || Math.min(...w.slice(0, 1000)) >= 15; })) add('wiegand', { a: x, b: y }, w, () => true, w.some((e) => /parities correct/.test(e.text)), 1); }
    if (act[x] < act[y]) continue;
    const ic = tryOne(() => i2c(c, x, y)), addr = ic.filter((e) => e.kind?.startsWith('addr')), real = addr.filter((e) => e.miso! >= 8 && e.miso! <= 0x77 && e.kind![5] !== '-');
    if (real.length && real.length * 2 > addr.length && ic.some((e) => e.text === 'stop')) add('i2c', { scl: x, sda: y }, ic, (e) => !!e.kind?.startsWith('addr') && e.miso! >= 8 && e.miso! <= 0x77, real.length > 1, 1);
    add('sht', { clk: x, data: y }, tryOne(() => sht(c, x, y)), (e) => /checksum correct/.test(e.text), true, 1);
    add('sd', { clk: x, data: y }, tryOne(() => sdNative(c, x, y)), (e) => /^CMD\d+ \w.*CRC correct/.test(e.text), true, 1);
    const md = tryOne(() => mdio(c, x, y)); if (md.length > 1 && md.filter((e) => e.text.startsWith('PHY')).length >= md.length * 0.8) add('mdio', { clk: x, data: y }, md, () => true, true);
    add('swd', { clk: x, data: y }, tryOne(() => swd(c, x, y)), (e) => /\bOK\b|IDCODE|DPIDR/.test(e.text), true, 4);
    add('pdi', { clk: x, data: y }, tryOne(() => pdi(c, x, y)), (e) => /key ff88d8cd45ab8912/.test(e.text), true, 1);
    add('sle4442', { clk: x, data: y }, tryOne(() => sle4442(c, x, y)), (e) => /memory|compare/.test(e.text), false);
    if (act[x] < 2e5) add('ps2', { clk: x, data: y }, tryOne(() => ps2(c, x, y)), () => true, true, 3);
  }
  for (const { k, a } of live.slice(0, 4)) {
    if (sure.has(k)) continue;
    const one = (p: string, good: number, bad: number, why: string, hi: boolean) => cand.push({ decoder: p, lanes: { rx: name(k) }, confidence: hi ? 'high' : 'medium', why, score: (hi ? 1e6 : 0) + good - 5 * bad });
    const P = pulses(c, k).slice(1, -1), hs = P.filter((p) => p.v).map((p) => (p.n / c.rate) * 1e6), per = P.flatMap((p, i) => (p.v && P[i + 1] ? [((p.n + P[i + 1].n) / c.rate) * 1e6] : [])).filter((v) => v < 9);
    if (hs.length >= 24 && hs.every((v) => v > 0.1 && v < 1.4) && per.filter((v) => v > 0.8 && v < 2.6).length >= per.length * 0.98 && hs.some((v) => v < 0.52) && hs.some((v) => v > 0.52)) { const ev = tryOne(() => ws2812(c, k)), bits = hs.length; if (ev.length) { one('ws2812', ev.length, 0, `${bits} pulses with the two widths and the period of addressable LEDs`, true); continue; } }
    const ow = tryOne(() => oneWire(c, k)), resets = ow.filter((e) => e.text === 'reset').length, here = ow.filter((e, i) => e.text === 'presence' && ow[i - 1]?.text === 'reset' && e.t - ow[i - 1].t < 0.0015).length, slots = P.filter((p) => !p.v && (p.n / c.rate) * 1e6 < 130).length;
    if (here && here * 2 >= resets && slots >= 8 && P.filter((p) => !p.v && (p.n / c.rate) * 1e6 > 1200).length === 0) { one('onewire', here, 0, `${here} presence pulses after ${resets} resets`, true); continue; }
    if (P.every((p) => { const v = (p.n / c.rate) * 1e6; return v > 600 && (v < 2100 || v > 10_000); })) { const ev = tryOne(() => irRc5(c, k)); if (ev.length) { one('infrared', ev.length, 0, `${ev.length} RC-5 frames`, true); continue; } }
    const tr = tryOne(() => { const r = swo(c, k); return r.info.unreadable_packets || r.info.framing_errors ? [] : r.info.other_streams?.some((q: string) => /^stream 2 /.test(q)) ? [...r.ev, ...Array.from({ length: 8 }, () => ({ t: 0, text: 'synchronization' }))] : r.ev; }); if (tr.length >= 8 && tr.some((e) => /program counter|synchronization|exception/.test(e.text))) { one('swo', tr.length, 0, 'ARM trace packets without any error', true); continue; }
    const u = steady(c, k) ? null : uartKind(c, k, false); if (u && (a >= live[0].a * 0.5 || live.length === 1)) { one(u.p, u.good, u.bad, u.why, u.p !== 'uart' && u.p !== 'midi'); continue; }
    if (steady(c, k)) one('pwm', 1, 0, 'constant period', false);
  }
  if (live.length >= 3 && live[0].a > 1.9 * live[1].a && !strong1) { const s = assignLanes(c, 'spi', {}); if (!s.missing.length) { const p = spiKind(c, s.lanes); cand.push({ decoder: p, lanes: named('spi', s.lanes), confidence: p === 'spi' ? 'low' : 'medium', why: 'one lane changes far more than the others, like a clock', score: p === 'spi' ? 100 : 1e5 }); } }
  return cand.sort((x, y) => y.score - x.score).slice(0, 4).map(({ score: _s, ...g }) => { void _s; return g; });
}
/** Two lanes that change in turn, as the two outputs of an encoder do. */
function alternates(c: Capture, a: number, b: number): boolean { const l = [...[...edges(c, a).at].map((t) => ({ t, k: 0 })), ...[...edges(c, b).at].map((t) => ({ t, k: 1 }))].sort((x, y) => x.t - y.t); let ok = 0; for (let i = 1; i < l.length; i++) if (l[i].k !== l[i - 1].k && l[i].t !== l[i - 1].t) ok++; return l.length > 8 && ok >= (l.length - 1) * 0.9; }
