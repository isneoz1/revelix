// Specialized formats: GPU, logic signals, Apple resources, HarmonyOS, comparison of images and of HAR captures.
import { existsSync, readFileSync } from 'node:fs';
import { t, InputError } from '../core/schema.ts';
import { cutText, plural } from '../util/cut.ts';
import type { Tool } from '../core/registry.ts';
import type { Target } from '../core/session.ts';
import { spirvSource } from '../formats/spvglsl.ts';
import { dxbcAsm } from '../formats/dxbcasm.ts';
import { findBitcode, LlvmModule } from '../managed/llvmbc.ts';
import { TARGET } from './def-session.ts';
import { openArchive, type Archive } from '../archive/archive.ts';
import { identify } from '../formats/identify.ts';
import { gpuInspect, spirv, isSpirv , isDxbc } from '../formats/gpu.ts';
import { activity, assignLanes, guessProtocol, parallelLanes, selectHigh, singleLanes, spiMode, type Guess } from '../formats/signalauto.ts';
import { DECODERS2, avrIsp, cec, dali, dcc, dcf77, em4100, gpib, infrared, j1850, lpc, microwire, ook, qi, quadrature, sdNative, sent, spdif, tdm, usbPd, wiegand } from '../formats/signal2.ts';
import { DECODERS3, ac97, caliper, flexray, maple, miller, nrf24, oregon, pdi, sdq, sevenSegments, sht, signature, sle4442, stepDir, swim, swo, xy2 } from '../formats/signal3.ts';
import { DECODERS as DECODERS1, edges, type Capture, readCapture, channel, stats, uart, modbus, midi, lin, dmx, i2c, i2cTransfers, spi, spiTransfers, spiFlash, sdSpi, oneWire, jtag, swd, can, dht, irNec, irRc5, ps2, mdio, i2s, pwm, ws2812, parallel, usb, type Ev } from '../formats/signal.ts';
import { isNibArchive, nibSummary, nibObjects, nibKeyed, isBom, assetsCar } from '../formats/apple2.ts';
import { isAbc, Abc, hapInfo } from '../formats/harmony.ts';
import { readPng, writePng, compareImages } from '../formats/image.ts';
import { tableStrings } from '../formats/strtables.ts';
import { parsePlistAny } from '../util/files.ts';
import { writeNew } from '../util/write.ts';

const rx = (s?: string) => { if (!s) return null; try { return new RegExp(s, 'i'); } catch { throw new InputError(`Invalid regular expression: ${s}`); } };
const PAGE = { offset: t.int('offset', { def: 0, min: 0 }), limit: t.int('count', { def: 200, min: 1, max: 200_000 }) };
const wrap = <T>(f: () => T, what = ''): T => { try { return f(); } catch (e: any) { if (e instanceof InputError) throw e; throw new InputError(`${what ? what + ' : ' : ''}${e.message}`); } };
const DECODERS: Record<string, string> = { ...DECODERS1, ...DECODERS2, ...DECODERS3 };
/** A clock captured with fewer than three samples per period loses edges: said, since bits are then missing without a trace. */
function slowClock(cap: Capture, lanes: unknown, given: Record<string, any>): string | null {
  const k = ['clk', 'tck', 'scl'].map((p) => given[p]).find((v) => v !== undefined) ?? (Array.isArray(lanes) ? lanes.map(String).find((s) => /^(clk|tck|scl)=/.test(s))?.replace(/^\w+=/, '').replace(/ \([^)]*\)$/, '') : undefined); if (k === undefined) return null;
  const at = edges(cap, channel(cap, k)).at; if (at.length < 40) return null; const w = Array.from({ length: Math.min(at.length - 1, 20_000) }, (_, i) => at[i + 1] - at[i]).sort((p, q) => p - q), per = w[w.length >> 1] * 2;
  return per < 4 ? `the clock ${k} has only about ${per} samples per period: edges can be missing, capture at a higher rate` : null;
}
const hexDump = (ev: Ev[]) => Buffer.from(ev.filter((e) => e.byte !== undefined).map((e) => e.byte! & 255));
function outPng(c: any, p: string, b: Buffer): string { c.session.need('write', 'the difference image'); const f = c.session.path(p); if (existsSync(f)) throw new InputError(`“${f}” already exists.`); writeNew(f, b); return f; }
const abc = (x: Target): Abc => x.slot('abc', () => new Abc(x.data));

export const format2Tools: Tool[] = [
  { name: 'gpu', group: 'format', title: 'GPU code', desc: 'SPIR-V (disassembly, reconstructed GLSL, entry points, resources), DXBC/DXIL (SM4/SM5 assembly, LLVM code), Metal libraries, CUDA (fatbin, cubin, PTX), AMD HSA; also looks for this content inside a binary.', input: { target: TARGET, view: t.oneOf(['overview', 'code', 'source'], 'view: code = disassembly, source = reconstructed GLSL (SPIR-V) or LLVM code (DXIL, Metal)', { def: 'overview' }), name: t.str('entry point (source)'), at: t.int('offset of embedded content') },
    run: (a, c) => {
      const x = c.target();
      let d: Uint8Array = a.at !== undefined ? x.data.subarray(a.at) : x.data;
      if (a.at !== undefined && d[0] === 3 && d[1] === 2) { // Embedded SPIR-V: length deduced from the instructions
        const dv = new DataView(d.buffer, d.byteOffset, d.length); let p = 20; while (p + 4 <= d.length) { const w = dv.getUint32(p, true), n = w >>> 16; if (!n || n > 4096 || (w & 0xffff) > 8000) break; p += n * 4; } d = d.subarray(0, p);
      }
      const g = gpuInspect(d);
      if (!g) throw new InputError('No recognized GPU code.');
      if (a.view !== 'overview') {
        if (isSpirv(d)) return { text: a.view === 'code' ? spirv(d).text : wrap(() => spirvSource(d, { entry: a.name }), 'unreadable SPIR-V') };
        const bd = Buffer.from(d.buffer, d.byteOffset, d.length);
        if (isDxbc(d) && a.view === 'code') { const z = dxbcAsm(bd); if (z) return { text: z }; }
        const l = findBitcode(bd);
        if (l.length) { const out: string[] = []; for (const m of l.slice(0, 200)) { try { out.push(`; ${m.name}\n${new LlvmModule(m.data).text()}`); } catch (e: any) { out.push(`; ${m.name}: ${e.message}`); } } return { text: out.join('\n\n'), limits: l.length > 200 ? [`${l.length} bitcode modules: the first 200 are shown`] : [] }; }
        throw new InputError('Readable code: SPIR-V, DXBC (SM4/SM5), DXIL or Metal library expected.');
      }
      return { data: g.info };
    } },
  { name: 'signal', group: 'network', title: 'Logic signals', desc: 'Logic analyzer capture (sigrok .sr, VCD, CSV, raw): channels, rates, and decoding of UART, Modbus, MIDI, LIN, DMX512, I²C, SPI, SPI flash, SD card, 1-Wire, JTAG, SWD, CAN, DHT, NEC/RC-5 infrared, PS/2, MDIO, I²S, TDM, PWM, WS2812, parallel bus, USB, USB Power Delivery, CAN FD, FlexRay, SENT, J1850, HDMI-CEC, S/PDIF, AC97, DALI, DCC, DCF77, Qi, every usual infrared and 433 MHz remote, Wiegand, EM4100, NFC, smart cards, ARM SWO, AVR ISP and PDI, STM8 SWIM, GPIB, LPC and more (decoder=list). Finds the protocol, the lanes and the rates by itself (decoder=auto); analog captures are read too.', input: { target: TARGET, decoder: t.oneOf(['none', 'auto', 'list', ...Object.keys(DECODERS)], 'protocol (auto: found from the lanes and checked by decoding)', { def: 'none' }), rate: t.num('samples per second (raw capture or capture without a rate)'), channels: t.int('channels (raw capture)', { def: 8 }), rx: t.str('single channel (UART, CAN, 1-Wire, DHT, infrared, PWM…); without it, every lane that changes'), baud: t.int('rate (otherwise guessed)'), data_baud: t.int('CAN FD: data rate'), bits: t.int('bits per word'), parity: t.oneOf(['auto', 'none', 'even', 'odd'], 'parity', { def: 'auto' }), invert: t.bool('inverted signal (otherwise guessed)'), scl: t.str('I²C: clock'), sda: t.str('I²C: data'), clk: t.str('clock (SPI, SWD, PS/2, MDIO, I²S, parallel…)'), a: t.str('first lane of a pair (encoder A, Wiegand D0, step)'), b: t.str('second lane of a pair (encoder B, Wiegand D1, direction)'), mosi: t.str('SPI: MOSI'), miso: t.str('SPI: MISO'), cs: t.str('SPI: chip select'), mode: t.int('SPI: mode 0 to 3 (otherwise found)', { min: 0, max: 3 }), lsb: t.bool('SPI: least significant bit first', { def: false }), cs_high: t.bool('SPI: chip select active high (otherwise found)'), tck: t.str('JTAG'), tms: t.str('JTAG'), tdi: t.str('JTAG'), tdo: t.str('JTAG'), data: t.str('data (SWD, PS/2, MDIO, I²S, SD: CMD)'), ws: t.str('word select or synchronization (I²S, TDM, AC97)'), lines: t.strs('parallel bus: channels, bit 0 first'), dp: t.str('USB D+'), dm: t.str('USB D-'), speed: t.oneOf(['auto', 'low', 'full'], 'USB', { def: 'auto' }), transfers: t.bool('I²C, SPI: group by transaction', { def: true }), out: t.str('writes the decoded bytes (or the content read from the flash) into a new file'), ...PAGE },
    run: (a, c) => {
      if (a.decoder === 'list') return { data: Object.entries(DECODERS).map(([k, v]) => ({ protocol: k, lanes: v })) };
      const x = c.target();
      const cap = wrap(() => readCapture(x.data, { rate: a.rate, channels: a.channels }), 'Unreadable capture');
      const head = { format: cap.format, samples: cap.data.length, frequency_Hz: Math.round(cap.rate), duration_s: +(cap.data.length / cap.rate).toPrecision(6) }, name = (k: number) => cap.names[k];
      const cmd = (g: Guess) => `signal decoder=${g.decoder}`;
      if (a.decoder === 'none') { const g = wrap(() => guessProtocol(cap)); return { data: { ...head, lanes: stats(cap), ...(g.length ? { probable_protocols: g.map((q) => ({ protocol: q.decoder, lanes: Object.entries(q.lanes).map(([k, v]) => `${k}=${v}`).join(' '), confidence: q.confidence, why: q.why })) } : {}) }, limits: cap.notes ?? [], next: g.length ? [...new Set(g.map(cmd))] : ['signal decoder=auto', 'signal decoder=list'] }; }
      let proto: string = a.decoder; const extra: any = {}, given = { ...a } as Record<string, any>;
      if (proto === 'auto') {
        const g = wrap(() => guessProtocol(cap))[0];
        if (!g) return { data: { ...head, lanes: stats(cap), protocol: 'not recognized: no decoder confirms this signal' }, next: ['signal decoder=list', 'signal decoder=uart rx=<channel>', 'signal decoder=pwm'] };
        proto = g.decoder; extra.protocol = g.decoder; extra.recognized_by = `${g.why} (confidence: ${g.confidence})`; for (const [k, v] of Object.entries(g.lanes)) given[k] ??= v;
      }
      let ev: Ev[] = [], bytes: Buffer | null = null;
      const multi = () => { const z = assignLanes(cap, proto, given); if (z.missing.length) throw new Error(`Channels not found for ${proto}: ${z.missing.join(', ')}. Give them (${DECODERS[proto]}); channels that change: ${activity(cap).map((n, k) => (n ? `${name(k)} (${n})` : '')).filter(Boolean).join(', ') || 'none'}.`); if (z.how.length) extra.lanes = z.how; return z.lanes as Record<string, number>; };
      const SP = () => { const z = multi(), mode = a.mode ?? spiMode(cap, z.clk, [z.mosi, z.miso]), csHigh = a.cs_high ?? (z.cs !== undefined && selectHigh(cap, z.clk, z.cs)); if (a.mode === undefined && mode) extra.mode = `${mode} (found from the edges of the data)`; if (csHigh && a.cs_high === undefined) extra.chip_select = 'active high (found)'; return { l: z, ev: spi(cap, { clk: z.clk, mosi: z.mosi, miso: z.miso, cs: z.cs, mode, bits: a.bits, lsb: a.lsb, csHigh }) }; };
      /** Single-lane protocols: each lane is decoded, the events are put back in order and carry the name of their lane. */
      const each = (f: (k: number) => { ev: Ev[]; info?: any; bytes?: Buffer }) => {
        const ks = singleLanes(cap, proto, given.rx); if (!ks.length) throw new Error('No channel changes in this capture.');
        const all = ks.map((k) => ({ k, ...f(k) })), kept = all.filter((q) => q.ev.length), many = kept.length > 1;
        if (given.rx === undefined) extra.lanes = kept.map((q) => name(q.k)).join(', ') || `none of ${ks.map(name).join(', ')} carries ${proto}`;
        if (many) { extra.channels = Object.fromEntries(kept.map((q) => [name(q.k), { events: q.ev.length, ...(q.info ?? {}) }])); ev = kept.flatMap((q) => q.ev.map((e) => ({ ...e, text: `[${name(q.k)}] ${e.text}` }))).sort((p, q) => p.t - q.t); }
        else { Object.assign(extra, (kept[0] ?? all[0]).info ?? {}); ev = (kept[0] ?? all[0]).ev; }
        const b = kept.filter((q) => q.bytes?.length); if (b.length) bytes = Buffer.concat(b.map((q) => q.bytes!));
      };
      const UA = (k: number) => uart(cap, k, { baud: a.baud, bits: a.bits, parity: a.parity as any, invert: a.invert }), uInfo = (u: ReturnType<typeof uart>) => ({ baud: u.baud, setting: `${u.bits}${u.parity === 'none' ? 'N' : u.parity === 'even' ? 'E' : 'O'}1${u.invert ? ' inverted' : ''}`, errors: u.errors, ...(u.capped ? { stopped: 'after 1,000,000 frames: the rest of the capture was not decoded' } : {}) });
      /** Single-lane protocols of the second and third families. */
      const LANE: Record<string, (k: number) => { ev: Ev[]; info?: any; bytes?: Buffer }> = { cec: (k) => ({ ev: cec(cap, k) }), dcf77: (k) => ({ ev: dcf77(cap, k) }), dcc: (k) => ({ ev: dcc(cap, k) }), dali: (k) => ({ ev: dali(cap, k) }), sent: (k) => ({ ev: sent(cap, k) }), em4100: (k) => ({ ev: em4100(cap, k) }), usb_pd: (k) => ({ ev: usbPd(cap, k) }), j1850: (k) => ({ ev: j1850(cap, k) }), qi: (k) => ({ ev: qi(cap, k) }), ook: (k) => ({ ev: ook(cap, k) }), infrared: (k) => ({ ev: infrared(cap, k, irRc5) }), spdif: (k) => spdif(cap, k), flexray: (k) => flexray(cap, k), swim: (k) => ({ ev: swim(cap, k) }), nfc: (k) => ({ ev: miller(cap, k) }), sdq: (k) => ({ ev: sdq(cap, k) }), oregon: (k) => ({ ev: oregon(cap, k) }), swo: (k) => swo(cap, k, a.baud) };
      const byName = (re: RegExp, what: string) => { const k = cap.names.findIndex((q) => re.test(q)); if (k < 0) throw new Error(`No lane named ${what}: ${proto} needs ${DECODERS[proto]} (present: ${cap.names.join(', ')}).`); return k; }, maybe = (re: RegExp) => { const k = cap.names.findIndex((q) => re.test(q)); return k < 0 ? undefined : k; };
      const listed = (n: number, others: (number | undefined)[]) => { const l = a.lines?.length ? a.lines.map((q: string) => channel(cap, q)) : activity(cap).map((v, k) => (v && !others.includes(k) ? k : -1)).filter((k) => k >= 0); if (!l.length) throw new Error(`Give lines for ${proto}.`); return l.slice(0, n); };
      wrap(() => {
        if (LANE[proto]) return each(LANE[proto]);
        switch (proto) {
          case 'sd': { const z = multi(); ev = sdNative(cap, z.clk, z.data); break; }
          case 'wiegand': { const z = multi(); ev = wiegand(cap, z.a, z.b); break; }
          case 'quadrature': { const z = multi(); ev = quadrature(cap, z.a, z.b); break; }
          case 'step_dir': { const z = multi(); ev = stepDir(cap, z.a, z.b); break; }
          case 'maple': { const z = multi(); ev = maple(cap, z.a, z.b); break; }
          case 'microwire': { const z = multi(); if (z.cs === undefined) throw new Error('Microwire needs its chip select: give cs.'); ev = microwire(cap, { clk: z.clk, cs: z.cs, mosi: z.mosi, miso: z.miso }); break; }
          case 'avr_isp': { const e = SP().ev.filter((q) => q.byte !== undefined); ev = avrIsp(e.map((q) => q.byte!), e.map((q) => q.miso ?? 0), e.map((q) => q.t)); break; }
          case 'nrf24': ev = nrf24(spiTransfers(SP().ev)); break;
          case 'tdm': { const z = multi(), r = tdm(cap, z.clk, z.ws, z.data, a.bits); ev = r.ev; Object.assign(extra, r.info); break; }
          case 'ac97': { const z = multi(), r = ac97(cap, z.clk, z.ws, z.data); ev = r.ev; Object.assign(extra, r.info); break; }
          case 'sht': { const z = multi(); ev = sht(cap, z.clk, z.data); break; }
          case 'sle4442': { const z = multi(); ev = sle4442(cap, z.clk, z.data, z.cs); break; }
          case 'pdi': { const z = multi(); ev = pdi(cap, z.clk, z.data); break; }
          case 'caliper': { const z = multi(); ev = caliper(cap, z.clk, z.data); break; }
          case 'gpib': { const dio = [1, 2, 3, 4, 5, 6, 7, 8].map((q) => byName(new RegExp(`dio_?${q}$`, 'i'), `DIO${q}`)); ev = gpib(cap, { dio, dav: byName(/dav/i, 'DAV'), eoi: maybe(/eoi/i), atn: maybe(/atn/i) }); break; }
          case 'lpc': ev = lpc(cap, { clk: byName(/l?clk/i, 'LCLK'), frame: byName(/frame/i, 'LFRAME'), lad: [0, 1, 2, 3].map((q) => byName(new RegExp(`lad_?${q}$`, 'i'), `LAD${q}`)) }); break;
          case 'signature': ev = signature(cap, { start: byName(/start/i, 'START'), stop: byName(/stop/i, 'STOP'), clk: byName(/cl(oc)?k/i, 'CLOCK'), data: byName(/data/i, 'DATA') }); break;
          case 'seven_segments': ev = sevenSegments(cap, a.lines?.length ? listed(8, []) : [...'abcdefg'].map((q) => byName(new RegExp(`(^|seg_?)${q}$`, 'i'), q.toUpperCase()))); break;
          case 'xy2_100': { const clk = given.clk !== undefined ? channel(cap, given.clk) : byName(/cl(oc)?k/i, 'CLK'), sy = given.ws !== undefined ? channel(cap, given.ws) : byName(/sync/i, 'SYNC'), act = activity(cap), l = a.lines?.length ? listed(3, []) : listed(8, [clk, sy]).filter((k: number) => act[k] * 2 < act[clk]).slice(0, 3); extra.lanes = [`clk=${name(clk)}`, `ws=${name(sy)}`, `lines=${l.map(name).join(',')}`]; ev = xy2(cap, clk, sy, l); break; }
          case 'uart': each((k) => { const u = UA(k), b = hexDump(u.events); return { ev: u.events, bytes: b, info: { ...uInfo(u), text: cutText(b.toString('latin1').replace(/[^\x20-\x7e\n\t]/g, '.'), 4000) } }; }); break;
          case 'modbus': each((k) => { const u = UA(k); return { ev: modbus(u), info: uInfo(u) }; }); break;
          case 'midi': a.baud ??= 31250; each((k) => { const u = UA(k); return { ev: midi(u), info: uInfo(u) }; }); break;
          case 'lin': each((k) => { const u = UA(k); return { ev: lin(u), info: uInfo(u) }; }); break;
          case 'dmx512': a.baud ??= 250000; a.bits ??= 8; each((k) => { const u = UA(k); return { ev: dmx(u), info: uInfo(u) }; }); break;
          case 'i2c': { const z = multi(), e = i2c(cap, z.scl, z.sda); extra.addresses = [...new Set(e.filter((q) => q.kind?.startsWith('addr')).map((q) => `0x${q.miso!.toString(16).padStart(2, '0')}${q.kind![5] === '-' ? ' (no answer)' : ''}`))]; bytes = hexDump(e); ev = a.transfers ? i2cTransfers(e) : e; break; }
          case 'spi': { const { l, ev: e } = SP(); bytes = hexDump(e); ev = a.transfers && l.cs !== undefined ? spiTransfers(e).map((q) => ({ t: q.t, text: `${l.mosi !== undefined ? `MOSI ${Buffer.from(q.mosi.slice(0, 64)).toString('hex')} ` : ''}${l.miso !== undefined ? `MISO ${Buffer.from(q.miso.slice(0, 64)).toString('hex')}` : ''}${q.mosi.length > 64 ? `… (${plural(q.mosi.length, 'word')})` : ''}`.trim() })) : e; break; }
          case 'spiflash': { const r = spiFlash(SP().ev); ev = r.events; if (r.image.size) { const ks = [...r.image.keys()], lo = ks.reduce((p, q) => Math.min(p, q)), hi = ks.reduce((p, q) => Math.max(p, q)); extra.content_read = `${plural(r.image.size, 'byte')} between 0x${lo.toString(16)} and 0x${hi.toString(16)}`; if (hi - lo < 64 << 20) { bytes = Buffer.alloc(hi - lo + 1, 0xff); for (const [k, v] of r.image) bytes[k - lo] = v; } } break; }
          case 'sdcard': ev = sdSpi(SP().ev); break;
          case 'onewire': each((k) => { const e = oneWire(cap, k); return { ev: e, bytes: hexDump(e) }; }); break;
          case 'jtag': { const z = multi(); ev = jtag(cap, { tck: z.tck, tms: z.tms, tdi: z.tdi, tdo: z.tdo }); break; }
          case 'swd': { const z = multi(); ev = swd(cap, z.clk, z.data); break; }
          case 'can': each((k) => { const r = can(cap, k, { baud: a.baud, dataBaud: a.data_baud }); return { ev: r.events, info: { baud: r.baud, ...(r.dataBaud ? { data_baud: r.dataBaud } : {}) } }; }); break;
          case 'dht': each((k) => ({ ev: dht(cap, k) })); break;
          case 'ir_nec': each((k) => ({ ev: irNec(cap, k) })); break;
          case 'ir_rc5': each((k) => ({ ev: irRc5(cap, k) })); break;
          case 'ps2': { const z = multi(); ev = ps2(cap, z.clk, z.data); bytes = hexDump(ev); break; }
          case 'mdio': { const z = multi(); ev = mdio(cap, z.clk, z.data); break; }
          case 'i2s': { const z = multi(); ev = i2s(cap, z.clk, z.ws, z.data); break; }
          case 'pwm': each((k) => ({ ev: pwm(cap, k) })); break;
          case 'ws2812': each((k) => ({ ev: ws2812(cap, k) })); break;
          case 'parallel': { const z = a.lines?.length ? { lines: a.lines.map((l: string) => channel(cap, l)), clk: a.clk === undefined ? undefined : channel(cap, a.clk) } : parallelLanes(cap), clk = a.clk !== undefined ? channel(cap, a.clk) : z.clk ?? parallelLanes(cap).clk; if (clk === undefined || !z.lines.length) throw new Error('No clock or no data line changes in this capture: give clk and lines.'); extra.lanes = [`clk=${name(clk)}`, `lines=${z.lines.map(name).join(',')}`]; ev = parallel(cap, clk, z.lines); bytes = hexDump(ev); break; }
          case 'usb': { const z = multi(); ev = usb(cap, z.dp, z.dm, a.speed === 'auto' ? undefined : (a.speed as any)); break; }
        }
      });
      const slow = slowClock(cap, extra.lanes, given);
      if (a.out) { if (!bytes) throw new InputError('This decoder produces no bytes.'); c.session.need('write', 'the decoded bytes'); const f = c.session.path(a.out); if (existsSync(f)) throw new InputError(`“${f}” already exists.`); writeNew(f, bytes); extra.file = f; }
      return { data: { ...head, ...extra, events: ev.length, list: ev.slice(a.offset, a.offset + a.limit).map((e) => `${(e.t * 1000).toFixed(4)} ms  ${e.text}`) }, limits: [...(ev.length > a.offset + a.limit ? [`${plural(ev.length, 'event')}`] : []), ...(slow ? [slow] : []), ...(cap.notes ?? [])] };
    } },
  { name: 'apple_resources', group: 'mobile', title: 'Apple resources', desc: 'Compiled NIB (view tree, texts, connections, classes) and Assets.car catalog (images, colors, sizes, devices); BOM file list.', input: { target: TARGET, view: t.oneOf(['overview', 'objects'], 'view', { def: 'overview' }), filter: t.str('regex on the name'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), d = x.data, f = rx(a.filter);
      if (isNibArchive(d)) { if (a.view === 'objects') { const l = nibObjects(d).filter((o) => !f || f.test(o.class)); return { data: l.slice(a.offset, a.offset + a.limit), limits: l.length > a.limit ? [`${plural(l.length, 'object')}`] : [] }; } return { data: nibSummary(d) }; }
      if (isBom(d)) { const r = assetsCar(d); if (r.images) { const l = r.images.filter((i: any) => !f || f.test(i.name ?? '')); r.images = l.slice(a.offset, a.offset + a.limit); r.total = l.length; } else if (r.files) r.files = r.files.filter((s: string) => !f || f.test(s)).slice(a.offset, a.offset + a.limit); return { data: r }; }
      if (d.toString('latin1', 0, 6) === 'bplist') { const p = parsePlistAny(d); if (!Array.isArray(p?.$objects)) throw new InputError('Binary plist without a keyed archive: use decode.'); return { data: nibKeyed(p), next: ['decode'] }; }
      throw new InputError('Compiled NIB or Assets.car expected.');
    } },
  { name: 'harmony', group: 'mobile', title: 'HarmonyOS', desc: 'HarmonyOS and OpenHarmony: applications (HAP, HSP, APP: module, abilities, permissions, libraries), library packages (HAR: version, author, license, dependencies, sources or bytecode) and Ark bytecode .abc (classes, methods, fields, strings), read directly inside the package.', input: { target: TARGET, view: t.oneOf(['overview', 'classes', 'class', 'strings', 'open'], 'view', { def: 'overview' }), name: t.str('class, or .abc to open'), filter: t.str('regex'), ...PAGE },
    run: (a, c) => {
      const x = c.target(), f = rx(a.filter), limits: string[] = [];
      let z: Abc;
      if (!isAbc(x.data)) {
        const ar = openArchive(x.data, x.ident.type, x.name);
        if (!ar || !ar.entries.some((e) => /module\.json5?$|config\.json$|oh-package\.json5?$|\.abc$|\.(hap|hsp|har)$/.test(e.path))) throw new InputError('HarmonyOS package (.hap, .hsp, .app, .har) or Ark bytecode (.abc) expected.');
        // An application bundle (.app) holds modules: their bytecode counts too
        const short = (l: { path: string }[]) => `${l.slice(0, 10).map((q) => q.path).join(', ')}${l.length > 10 ? ` and ${l.length - 10} more` : ''}`, codes: { path: string; read: () => Buffer }[] = [], walk = (q: Archive, at: string, depth: number) => { for (const e of q.entries) { if (/\.abc$/.test(e.path)) codes.push({ path: at + e.path, read: e.read }); else if (depth < 2 && /\.(hap|hsp|har)$/.test(e.path)) { try { const d = e.read(), i = openArchive(d, identify(d, e.path).type, e.path); if (i) walk(i, `${at}${e.path}/`, depth + 1); } catch (err: any) { limits.push(`${e.path}: ${err.message}`); } } } };
        walk(ar, '', 0);
        if (a.view === 'overview') { const packages = ar.entries.filter((e) => /\.(hap|hsp|har)$/.test(e.path)).map((e) => e.path); return { data: { ...hapInfo(ar), ...(packages.length ? { packages } : {}) }, limits, next: codes.length ? ['harmony view=classes', 'harmony view=open'] : ['unpack', 'unpack action=read path=…'] }; }
        const sources = ar.entries.filter((e) => /\.(ets|ts|js|mjs|cjs)$/.test(e.path)).length;
        if (!codes.length) return { data: `No Ark bytecode in this package${sources ? `: it ships its sources (${plural(sources, 'file')})` : ''}.`, next: ['unpack', 'unpack action=read path=…'] };
        const wanted = a.view === 'open' && a.name ? codes.filter((q) => q.path.includes(a.name)) : codes;
        if (!wanted.length) throw new InputError(`No matching .abc. Available: ${short(codes)}`);
        if (a.view === 'open') { const y = c.session.add(`${x.path}/${wanted[0].path}`, wanted[0].read(), {}, true); return { data: { id: y.id, name: y.name }, next: ['harmony view=classes'] }; }
        const all = x.slot('abcs', () => codes.map((q) => ({ path: q.path, abc: new Abc(q.read()) }))), has = a.view === 'class' && a.name ? all.find((q) => q.abc.classes.some((k) => k.name === a.name)) ?? all.find((q) => q.abc.classes.some((k) => k.name.includes(a.name))) : undefined;
        const pick = has ?? all.reduce((m, q) => (q.abc.classes.length > m.abc.classes.length ? q : m)); z = pick.abc;
        if (all.length > 1) limits.push(`${plural(all.length, 'bytecode file')}: this is ${pick.path}; the others with view=open name=…: ${short(all.filter((q) => q !== pick))}`);
      } else z = abc(x);
      const cls = z.classes.filter((k) => !f || f.test(k.name)), paged = (l: any[], one: string, many = `${one}s`) => ({ data: l.length ? l.slice(a.offset, a.offset + a.limit) : `No ${one}${a.filter ? ` matches ${a.filter}` : ' in this bytecode'}.`, limits: [...limits, ...(l.length > a.offset + a.limit ? [`${plural(l.length, one, many)} in all (offset/limit to continue)`] : [])] });
      if (a.view === 'classes') return paged(cls.map((k) => ({ class: k.name, methods: k.methods.length, fields: k.fields.length, source: k.source })), 'class', 'classes');
      if (a.view === 'class') { const k = z.classes.find((q) => q.name === a.name) ?? z.classes.find((q) => q.name.includes(a.name ?? '\0')); if (!k) throw new InputError(a.name ? `Class not found: ${a.name} (view=classes lists them)` : 'Give the class: name=… (view=classes lists them)'); return { data: { class: k.name, parent: k.super, source: k.source, fields: k.fields, methods: k.methods.map((m) => ({ name: m.name, ...(m.code ? { bytes: m.code.size, registers: m.code.vregs, arguments: m.code.args, position: '0x' + m.code.off.toString(16) } : {}) })) }, limits }; }
      if (a.view === 'strings') return paged([...new Set((tableStrings(Buffer.from(z.d.buffer, z.d.byteOffset, z.d.length), 'abc', 1) ?? []).map((s) => s.text))].filter((s) => !f || f.test(s)), 'string');
      return { data: { format: 'Ark bytecode', version: z.version, size: z.size, classes: z.classes.length, methods: z.classes.reduce((n, k) => n + k.methods.length, 0) }, limits: z.warnings, next: ['harmony view=classes'] };
    } },
  { name: 'image_diff', group: 'diff', title: 'Compare two images', desc: 'Compares two PNG screenshots pixel by pixel: changed proportion, areas, and difference image (out).', input: { target: TARGET, other: t.req('second PNG image'), tolerance: t.int('tolerated deviation per channel', { def: 8, min: 0, max: 255 }), out: t.str('PNG file to write (must not exist)') },
    run: (a, c) => { const x = c.target(); let r; try { r = compareImages(readPng(x.data), readPng(readFileSync(c.session.path(a.other))), a.tolerance); } catch (e: any) { throw new InputError(e.message); } const png = writePng(r.diff); return { data: { dimensions: r.sizes, differing_pixels: r.pixels, percentage: r.percent, zones: r.regions.slice(0, 30), ...(a.out ? { file: outPng(c, a.out, png) } : {}) }, ...(png.length < 4e6 ? { image: { mime: 'image/png', data: png.toString('base64') } } : {}) }; } },
  { name: 'har_diff', group: 'diff', title: 'Compare two web captures', desc: 'Compares two HAR captures: added and removed requests, statuses, sizes and changed response headers.', input: { target: TARGET, other: t.req('second HAR capture'), limit: t.int('count', { def: 100 }) },
    run: (a, c) => {
      const x = c.target(), load = (b: Buffer) => { try { const j = JSON.parse(b.toString('utf8')), m = new Map<string, any>(); for (const e of j.log.entries) { let u = e.request.url; try { const q = new URL(u); u = q.origin + q.pathname.replace(/\/\d{3,}(?=\/|$)/g, '/{n}').replace(/[0-9a-f]{16,}/gi, '{id}'); } catch { /* free-form URL */ } const k = `${e.request.method} ${u}`; if (!m.has(k)) m.set(k, { n: 0, st: new Set(), size: 0, h: {} as any }); const r = m.get(k); r.n++; r.st.add(e.response.status); r.size = e.response.content?.size ?? 0; for (const q of e.response.headers ?? []) r.h[q.name.toLowerCase()] = q.value; } return m; } catch { throw new InputError('Unreadable HAR capture.'); } };
      const A = load(x.data), B = load(readFileSync(c.session.path(a.other))), add: any[] = [], del: any[] = [], chg: any[] = [];
      for (const [k, v] of B) if (!A.has(k)) add.push({ request: k, statuses: [...v.st].join(', ') });
      for (const [k, v] of A) { const w = B.get(k); if (!w) { del.push({ request: k, statuses: [...v.st].join(', ') }); continue; } const d: string[] = []; if ([...v.st].join() !== [...w.st].join()) d.push(`status ${[...v.st].join('/')} → ${[...w.st].join('/')}`); if (v.n !== w.n) d.push(`${v.n} → ${plural(w.n, 'call')}`); if (Math.abs(v.size - w.size) > Math.max(64, v.size * 0.1)) d.push(`size ${v.size} → ${w.size}`); for (const h of ['content-type', 'content-security-policy', 'access-control-allow-origin', 'strict-transport-security', 'set-cookie', 'server']) if ((v.h[h] ?? '') !== (w.h[h] ?? '') && h !== 'set-cookie') d.push(`${h}: ${String(v.h[h] ?? 'missing').slice(0, 60)} → ${String(w.h[h] ?? 'missing').slice(0, 60)}`); if (d.length) chg.push({ request: k, changes: d }); }
      return { data: { added: add.slice(0, a.limit), removed: del.slice(0, a.limit), modified: chg.slice(0, a.limit), common: [...A.keys()].filter((k) => B.has(k)).length } };
    } },
];
