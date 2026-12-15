// Logic signals: each protocol is built from its specification, then must be recognized and read without any hint.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { data, put, reg, session } from './helpers.ts';

type Wave = [number, number][]; // level, duration in µs
/** VCD file, 0.1 µs resolution, from the waveforms of the lanes. */
function vcd(lanes: Record<string, Wave>): Buffer {
  const ids = Object.keys(lanes), ev: [number, string][] = []; let end = 0;
  ids.forEach((n, k) => { let t = 0, v = -1; for (const [l, d] of lanes[n]) { if (l !== v) ev.push([Math.round(t * 10), `${l}${String.fromCharCode(33 + k)}`]); v = l; t += d; } end = Math.max(end, t); });
  ev.sort((a, b) => a[0] - b[0]); let out = `$timescale 100 ns $end\n${ids.map((n, k) => `$var wire 1 ${String.fromCharCode(33 + k)} ${n} $end`).join('\n')}\n$enddefinitions $end\n`, at = -1;
  for (const [t, s] of ev) { if (t !== at) out += `#${t}\n`; at = t; out += `${s}\n`; }
  return Buffer.from(`${out}#${Math.round(end * 10) + 10}\n`);
}
const bitsL = (v: number, n: number) => Array.from({ length: n }, (_, i) => Math.floor(v / 2 ** i) & 1), bitsM = (v: number, n: number) => bitsL(v, n).reverse();
const read = async (lanes: Record<string, Wave>, name: string) => { const d = await data('signal', { target: put(`${name}.vcd`, vcd(lanes)), decoder: 'auto' }); return { proto: d.protocol, text: (d.list ?? []).join('\n'), d }; };
/** Clocked lanes sampled on the rising edge, `half` µs per half period. */
const clocked = (bits: number[], half: number): { clk: Wave; data: Wave } => ({ clk: bits.flatMap(() => [[0, half], [1, half]] as Wave), data: bits.map((b) => [b, half * 2] as [number, number]) });

test('infrared remotes: NEC, Samsung and Sony are told apart', async () => {
  const dist = (m: number, s: number, b: number[]): Wave => [[1, 40_000], [0, m], [1, s], ...b.flatMap((x) => [[0, 560], [1, x ? 1690 : 560]] as Wave), [0, 560], [1, 40_000]];
  const nec = await read({ IR: dist(9000, 4500, [...bitsL(0x04, 8), ...bitsL(0xfb, 8), ...bitsL(0x18, 8), ...bitsL(0xe7, 8)]) }, 'nec'); assert.equal(nec.proto, 'infrared'); assert.match(nec.text, /NEC address 0x04 command 0x18, check correct/);
  const sam = await read({ D0: dist(4500, 4500, [...bitsL(0x07, 8), ...bitsL(0x07, 8), ...bitsL(0x02, 8), ...bitsL(0xfd, 8)]) }, 'samsung'); assert.match(sam.text, /Samsung address 0x0707 command 0x02/);
  const sony = await read({ D0: [[1, 40_000], [0, 2400], [1, 600], ...[...bitsL(21, 7), ...bitsL(1, 5)].flatMap((x, i) => [[0, x ? 1200 : 600], [1, i === 11 ? 25_000 : 600]] as Wave)] }, 'sony'); assert.match(sony.text, /Sony SIRC-12 command 21 device 1/);
});

test('433 MHz remote, RFID tag and Wiegand badge', async () => {
  const code = 0x5a5a53, frame: Wave = bitsM(code, 24).flatMap((b) => [[1, b ? 900 : 300], [0, b ? 300 : 900]] as Wave), ook = await read({ D0: [[0, 10_000], ...frame, [1, 300], [0, 9300], ...frame, [1, 300], [0, 9300]] }, 'ook'); assert.equal(ook.proto, 'ook'); assert.match(ook.text, /24-bit code 0x5a5a53.*sent 2 times/);
  const id = [0x3, 0xb, 0x0, 0x0, 0x3, 0x4, 0x4, 0xc, 0xe, 0x7], rows = id.map((v) => { const b = bitsM(v, 4); return [...b, b.reduce((x, y) => x ^ y)]; }), tag = [...Array(9).fill(1), ...rows.flat(), ...[0, 1, 2, 3].map((q) => rows.reduce((x, r) => x ^ r[q], 0)), 0], em = await read({ D0: [...tag, ...tag, ...tag].flatMap((b) => [[b, 256], [b ^ 1, 256]] as Wave) }, 'em4100'); assert.equal(em.proto, 'em4100'); assert.match(em.text, /EM4100 tag 3b000?344ce7/);
  const body = [...bitsM(17, 8), ...bitsM(4242, 16)], par = (l: number[]) => l.reduce((x, y) => x ^ y, 0), wg = [par(body.slice(0, 12)), ...body, par(body.slice(12)) ^ 1], lane = (v: number): Wave => [[1, 5000], ...wg.flatMap((b) => [[b === v ? 0 : 1, 50], [1, 1950]] as Wave), [1, 30_000]], w = await read({ D0: lane(0), D1: lane(1) }, 'wiegand'); assert.equal(w.proto, 'wiegand'); assert.match(w.text, /26 bits.*facility 17 card 4242, parities correct/);
});

test('HDMI-CEC, DCC and DALI', async () => {
  const bit = (b: number): Wave => (b ? [[0, 600], [1, 1800]] : [[0, 1500], [1, 900]]), blk = (v: number, eom: number): Wave => [...bitsM(v, 8), eom, 0].flatMap(bit), cec = await read({ D0: [[1, 20_000], [0, 3700], [1, 800], ...blk(0x40, 0), ...blk(0x04, 1), [1, 20_000]] }, 'cec'); assert.equal(cec.proto, 'cec'); assert.match(cec.text, /Playback 1 \(4\) → TV \(0\): image view on/);
  const dcc = (b: number[]): Wave => [...Array(14).fill(1), ...b.flatMap((v) => [0, ...bitsM(v, 8)]), 1].flatMap((x) => (x ? [[1, 58], [0, 58]] : [[1, 100], [0, 100]]) as Wave), d = await read({ D0: Array.from({ length: 6 }, () => dcc([3, 0x75, 3 ^ 0x75])).flat() }, 'dcc'); assert.equal(d.proto, 'dcc'); assert.match(d.text, /locomotive 3: forward speed/);
  const dali = (b: number[]): Wave => [...[1, ...b].flatMap((x) => (x ? [[0, 416.7], [1, 416.7]] : [[1, 416.7], [0, 416.7]]) as Wave), [1, 9000]], l = await read({ D0: [[1, 9000], ...dali([...bitsM(0xff, 8), ...bitsM(5, 8)]), ...dali([...bitsM(0x02, 8), ...bitsM(200, 8)]), ...dali([...bitsM(0x81, 8), ...bitsM(0x10, 8)])] }, 'dali'); assert.equal(l.proto, 'dali'); assert.match(l.text, /every device: recall maximum level[\s\S]*device 1: level 200[\s\S]*group 0: go to scene 0/);
});

test('car sensors and diagnosis: SENT and J1850', async () => {
  const T = 3, TAB = [0, 13, 7, 10, 14, 3, 9, 4, 1, 12, 6, 11, 15, 2, 8, 5], nib = [8, 4, 7, 10, 2, 3], crc = TAB[nib.reduce((v, x) => TAB[v] ^ x, 5)], pulse = (n: number): Wave => [[0, 5 * T], [1, (n - 5) * T]], fr = [56, 12, ...nib.map((v) => v + 12), crc + 12].flatMap(pulse), s = await read({ D0: [[1, 200], ...Array.from({ length: 8 }, () => fr).flat(), [0, 15], [1, 400]] }, 'sent'); assert.equal(s.proto, 'sent'); assert.match(s.text, /data 847a23 .*CRC correct/);
  const by = [0x68, 0x6a, 0xf1, 0x01, 0x0c]; let v = 0xff; for (const x of by) { v ^= x; for (let i = 0; i < 8; i++) v = v & 128 ? ((v << 1) ^ 0x1d) & 255 : (v << 1) & 255; } let lv = 0; const w: Wave = [[0, 500], [1, 200]]; for (const b of [...by, v ^ 0xff].flatMap((x) => bitsM(x, 8))) { w.push([lv, lv ? (b ? 64 : 128) : b ? 128 : 64]); lv ^= 1; } if (lv) w.push([1, 64]); w.push([0, 600]);
  const j = await read({ D0: w }, 'j1850'); assert.equal(j.proto, 'j1850'); assert.match(j.text, /header 686af1 data 010c\s+CRC correct/);
});

test('USB Power Delivery message with its CRC-32', async () => {
  const E = [0b11110, 0b01001, 0b10100, 0b10101, 0b01010, 0b01011, 0b01110, 0b01111, 0b10010, 0b10011, 0b10110, 0b10111, 0b11010, 0b11011, 0b11100, 0b11101], S1 = 0b11000, S2 = 0b10001, EOP = 0b01101, pdo = ((100 << 10) | 300) >>> 0, msg = [0x61, 0x11, pdo & 255, (pdo >> 8) & 255, (pdo >> 16) & 255, pdo >>> 24]; msg[0] = 0x01 | 0x40 | 0x20; msg[1] = 0x11;
  let c = 0xffffffff; for (const x of msg) { c ^= x; for (let i = 0; i < 8; i++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1; } c = (c ^ 0xffffffff) >>> 0; const all = [...msg, c & 255, (c >>> 8) & 255, (c >>> 16) & 255, c >>> 24], bits = [...Array.from({ length: 64 }, (_, i) => i & 1), ...[S1, S1, S1, S2, ...all.flatMap((v) => [E[v & 15], E[v >> 4]]), EOP].flatMap((s) => bitsL(s, 5))];
  const U = 3.3333; let lv = 0; const w: Wave = [[0, 50]]; for (const b of bits) { lv ^= 1; if (b) { w.push([lv, U / 2]); lv ^= 1; w.push([lv, U / 2]); } else w.push([lv, U]); } w.push([lv ^ 1, 5], [0, 60]);
  const r = await read({ CC1: w }, 'pd'); assert.equal(r.proto, 'usb_pd'); assert.match(r.text, /Source_Capabilities \[5 V 3 A\]\s+CRC correct/);
});

test('SPI: mode and polarity of the chip select are found; Microwire and caliper are recognized', async () => {
  const by = [0x9f, 0x00, 0x00, 0x00], miso = [0xff, 0xef, 0x40, 0x18], bits = by.flatMap((v) => bitsM(v, 8)), out = miso.flatMap((v) => bitsM(v, 8)); // mode 3: clock high at rest, data read on the rising edge
  const spi = await read({ CLK: [[1, 10], ...bits.flatMap(() => [[0, 1], [1, 1]] as Wave), [1, 10]], MOSI: [[0, 10], ...bits.map((b) => [b, 2] as [number, number]), [0, 10]], MISO: [[1, 10], ...out.map((b) => [b, 2] as [number, number]), [1, 10]], CS: [[1, 8], [0, 68], [1, 10]] }, 'spi3'); assert.equal(spi.proto, 'spiflash'); assert.match(spi.text, /Winbond/);
  const word = 0x1234, di = [1, 1, 0, ...bitsM(5, 8), ...Array(16).fill(0)], dq = [...Array(10).fill(1), 0, ...bitsM(word, 16)], half = 2, mw = await read({ CS: [[0, 10], [1, di.length * 4], [0, 10]], SK: [[0, 10], ...di.flatMap(() => [[0, half], [1, half]] as Wave), [0, 10]], DI: [[0, 10], ...di.map((b) => [b, 4] as [number, number]), [0, 10]], DO: [[1, 13], ...dq.map((b) => [b, 4] as [number, number]), [1, 10]] }, 'microwire'); assert.equal(mw.proto, 'microwire'); assert.match(mw.text, /read @0x05: 1234/);
  const v = [...bitsL(1111, 20), 0, 0, 0, 1], one = clocked(v, 200), c = await read({ CLK: [[0, 9000], ...one.clk, [0, 9000], ...one.clk, [0, 9000]], DATA: [[0, 9000], ...one.data, [0, 9000], ...one.data, [0, 9000]] }, 'caliper'); assert.equal(c.proto, 'caliper'); assert.match(c.text, /0\.5555 inch \(2 times\)/);
});

test('the list of decoders is complete and an unknown signal is said to be unknown', async () => {
  const l = await data('signal', { target: put('x.vcd', vcd({ D0: [[0, 10], [1, 10]] })), decoder: 'list' }); assert.ok(l.length >= 60, String(l.length)); for (const p of ['usb_pd', 'flexray', 'swo', 'nfc', 'gpib', 'lpc', 'quadrature']) assert.ok(l.some((x: any) => x.protocol === p), p);
  const n = await data('signal', { target: put('flat.vcd', vcd({ D0: [[0, 1000]], D1: [[1, 1000]] })), decoder: 'auto' }); assert.match(n.protocol, /not recognized/);
});

test('VCD buses from simulators give one lane per bit, and what is not read is said', async () => {
  const v = `$timescale 1 ns $end\n$var wire 1 ! clk $end\n$var wire 8 " data [7:0] $end\n$var wire 40 # wide [39:0] $end\n$enddefinitions $end\n#0\n0!\nb0 "\n${Array.from({ length: 8 }, (_, i) => `#${i * 20 + 5}\nb${(i * 37 + 3).toString(2)} "\n#${i * 20 + 10}\n1!\n#${i * 20 + 20}\n0!\n`).join('')}`;
  const o = await reg.call('signal', { target: put('bus.vcd', v), decoder: 'parallel', clk: 'clk', lines: Array.from({ length: 8 }, (_, i) => `data${i}`) }, session); assert.match((o.out.data as any).list[1], /0x28/); assert.ok(o.out.limits?.some((l: string) => /17 lanes beyond the first 32 not read/.test(l)), JSON.stringify(o.out.limits));
});
