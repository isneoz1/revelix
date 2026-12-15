// Console cartridges read offline, without executing anything: Mega Drive / Genesis (linear image or interleaved SMD
// dump), Nintendo 64 (three byte orders, CIC variant and recomputed CRC pair), Nintendo DS (header,
// logo and header CRCs, ARM9/ARM7 binaries, overlays, FNT and FAT tables). Each mismatch is stated.
import { hex } from '../util/bin.ts';
import { crc32 } from '../archive/crc.ts';
import { plural } from '../util/cut.ts';

/**
 * Header text field: non-printable bytes replaced by “?”, trailing spaces removed; raw kept if there was a
 *  replacement.
 */
function field(b: Buffer, o: number, n: number, name: string, anomalies: string[]): { text: string; raw?: string } {
  const d = b.subarray(o, o + n);
  let bad = false, s = '';
  for (const x of d) { if (x >= 0x20 && x < 0x7f) s += String.fromCharCode(x); else { s += '?'; bad = true; } }
  if (bad) anomalies.push(`non-printable bytes in ${name}`);
  return { text: s.replace(/(?<! ) +$/, ''), ...(bad ? { raw: d.toString('hex') } : {}) };
}

// ---------- Mega Drive / Genesis ----------
const SMD_BLOCK = 16384;
/** SMD dump: 512-byte copier header, then 16 KiB blocks (odd bytes then even bytes). */
export function isSmd(b: Uint8Array): boolean {
  if (b.length <= 512 || (b.length - 512) % SMD_BLOCK || b[8] !== 0xaa || b[9] !== 0xbb) return false;
  if (b[0] !== ((b.length - 512) / SMD_BLOCK) % 256) return false;
  // “SEGA” at 0x100 of the image: E and A (odd) at bytes 640 and 641, S and G (even) at 8832 and 8833
  return b[640] === 0x45 && b[641] === 0x41 && (b.length < 8834 || (b[8832] === 0x53 && b[8833] === 0x47));
}
export function smdLinear(b: Uint8Array): Buffer {
  const n = (b.length - 512) / SMD_BLOCK, out = Buffer.alloc(n * SMD_BLOCK);
  for (let k = 0; k < n; k++) {
    const s = 512 + k * SMD_BLOCK, d = k * SMD_BLOCK;
    for (let i = 0; i < SMD_BLOCK / 2; i++) { out[d + 2 * i + 1] = b[s + i]; out[d + 2 * i] = b[s + SMD_BLOCK / 2 + i]; }
  }
  return out;
}
const M68K: Record<number, string> = { 0: 'initial stack (SSP)', 1: 'Reset (initial PC)', 2: 'bus error', 3: 'address error', 4: 'illegal instruction', 5: 'division by zero', 6: 'CHK', 7: 'TRAPV', 8: 'privilege violation', 9: 'trace', 10: 'line 1010', 11: 'line 1111', 15: 'uninitialized interrupt', 24: 'spurious interrupt', 25: 'IRQ 1', 26: 'IRQ 2 (external)', 27: 'IRQ 3', 28: 'IRQ 4 (horizontal blank)', 29: 'IRQ 5', 30: 'IRQ 6 (vertical blank)', 31: 'IRQ 7' };
for (let i = 0; i < 16; i++) M68K[32 + i] = `TRAP #${i}`;
const DEVICES: Record<string, string> = { J: 'gamepad', 6: '6-button gamepad', 0: 'Master System gamepad', 4: 'multitap', K: 'keyboard', P: 'printer', B: 'trackball', F: 'floppy drive', L: 'Activator', M: 'mouse', C: 'CD-ROM', R: 'RS-232', T: 'tablet', V: 'paddle', S: 'analog' };
const XRAM: Record<number, string> = { 0xa0: 'no backup, 16-bit', 0xb0: 'no backup, 8-bit (even addresses)', 0xb8: 'no backup, 8-bit (odd addresses)', 0xe0: 'battery-backed, 16-bit', 0xf0: 'battery-backed, 8-bit (even addresses)', 0xf8: 'battery-backed, 8-bit (odd addresses)' };
const REGION_L: Record<string, string> = { J: 'Japan', U: 'Americas', E: 'Europe', A: 'Asie', B: 'Brazil' };
const regionMask = (m: number) => [m & 1 && 'Japan NTSC', m & 2 && 'Japan PAL', m & 4 && 'Americas NTSC', m & 8 && 'Europe PAL'].filter(Boolean);

/** Linear image of a Mega Drive ROM (deinterleaved SMD dump). */
export const mdImage = (b: Buffer): Buffer => (isSmd(b) && b.toString('latin1', 0x100, 0x104) !== 'SEGA' ? smdLinear(b) : b);

export function megaDrive(src: Buffer): any {
  const smd = isSmd(src) && src.toString('latin1', 0x100, 0x104) !== 'SEGA', m = smd ? smdLinear(src) : src, anomalies: string[] = [];
  if (m.length < 0x200) throw new Error(`truncated Mega Drive header: ${plural(m.length, 'byte')} out of the 512 needed`);
  if (m.length > 8 << 20) throw new Error(`image of ${plural(m.length, 'byte')}: beyond the 8 MiB of a Mega Drive cartridge, refused`);
  const u32 = (o: number) => m.readUInt32BE(o), bus = (a: number) => (a & 0xffffff) >>> 0;
  const sys = field(m, 0x100, 16, 'the system', anomalies), S = sys.text.toUpperCase();
  const kind = /32X/.test(S) ? '32X' : /SEGA ?CD|MEGA[- ]?CD/.test(S) ? 'Sega CD / Mega-CD' : /MEGA ?DRIVE/.test(S) ? 'Mega Drive' : /GENESIS/.test(S) ? 'Genesis' : 'other';
  if (kind === '32X' || kind === 'Sega CD / Mega-CD') anomalies.push(`system ${kind}: its own structures are not decoded`);
  if (smd && src[2] === 0x40) anomalies.push('split SMD dump (flag 0x40): other parts follow this file');
  // Devices
  const devRaw = m.toString('latin1', 0x190, 0x1a0), devs: string[] = [], unknownDev: string[] = [];
  for (const ch of devRaw) { if (ch === ' ' || ch === '\0') continue; if (DEVICES[ch]) devs.push(DEVICES[ch]); else unknownDev.push(ch); }
  if (unknownDev.length) anomalies.push(`unknown devices: ${unknownDev.map((c) => (c >= ' ' && c < '\x7f' ? c : hex(c.charCodeAt(0)))).join(' ')}`);
  // Region
  const regRaw = m.toString('latin1', 0x1f0, 0x1f3), reg = regRaw.replace(/[ \0]/g, '');
  let region: any;
  if (!reg) region = { style: 'empty' };
  else if (reg.length === 1 && 'ABE'.includes(reg)) { const k = parseInt(reg, 16); region = { style: 'ambiguous', letter: REGION_L[reg], mask: k, by_mask: regionMask(k) }; anomalies.push(`region “${reg}”: both a letter and a hexadecimal digit, both readings are given`); }
  else if ([...reg].every((c) => REGION_L[c])) region = { style: 'letters', regions: [...reg].map((c) => REGION_L[c]) };
  else if (/^[0-9A-F]$/i.test(reg)) { const k = parseInt(reg, 16); region = { style: 'hexadecimal', mask: k, regions: regionMask(k) }; }
  else region = { style: 'other', text: field(m, 0x1f0, 3, 'the region', anomalies).text };
  // Ranges
  const romS = u32(0x1a0), romE = u32(0x1a4), ramS = u32(0x1a8), ramE = u32(0x1ac), bS = bus(romS), bE = bus(romE), romOk = bE >= bS;
  if (!romOk) anomalies.push(`ROM end (${hex(romE)}) before its start (${hex(romS)})`);
  else {
    const span = bE - bS + 1;
    if (span > m.length) anomalies.push(`declared ROM range longer than the image: ${plural(span - m.length, 'byte')} missing`);
    else if (m.length > span) anomalies.push(`image longer than the declared ROM range: ${m.length - span} extra bytes (kept in program.bin)`);
    if (bE < 0x200) anomalies.push('ROM end below 0x200: empty checksum window');
    if (bS !== 0) anomalies.push(`ROM declared from ${hex(bS)}: byte 0 of the file is placed at this address`);
  }
  if (bus(ramE) < bus(ramS)) anomalies.push(`RAM end (${hex(ramE)}) before its start (${hex(ramS)})`);
  const work = bus(ramS) >= 0xe00000 && bus(ramE) <= 0xffffff && bus(ramE) >= bus(ramS) && bus(ramE) - bus(ramS) < 0x10000;
  // Checksum: big-endian words from 0x200 to the declared end (bus addresses), only if they are whole in the image
  let sum = 0;
  if (romOk) { const end = bE - bS; for (let o = 0x200; o + 1 <= end && o + 1 < m.length; o += 2) sum = (sum + m.readUInt16BE(o)) & 0xffff; }
  const declared = m.readUInt16BE(0x18e);
  if (romOk && sum !== declared) anomalies.push(`declared checksum ${hex(declared, 4)}, computed ${hex(sum, 4)}`);
  // Vectors
  const reset = u32(4);
  if (reset & 1) anomalies.push(`odd Reset vector (${hex(reset)})`);
  else if (romOk && (bus(reset) < bS || bus(reset) > bE)) anomalies.push(`Reset vector ${hex(reset)} outside the declared ROM range`);
  // External RAM
  const x = m.subarray(0x1b0, 0x1bc);
  let xram: any = { raw: x.toString('hex') };
  if (x[0] === 0x52 && x[1] === 0x41) {
    const t = x[2], s = x.readUInt32BE(4), e = x.readUInt32BE(8);
    xram = { ...xram, type: XRAM[t] ?? `unknown type ${hex(t, 2)}`, start: hex(s), end: hex(e), bus_start: hex(bus(s)), bus_end: hex(bus(e)) };
    if (!XRAM[t]) anomalies.push(`external RAM of unknown type (${hex(t, 2)})`);
    if (bus(e) < bus(s)) anomalies.push('external RAM end before its start');
  }
  const text = (o: number, n: number, name: string) => { const f = field(m, o, n, name, anomalies); return f.raw ? f : f.text; };
  return {
    format: 'Mega Drive / Genesis ROM', layout: smd ? 'SMD dump (interleaved, flattened)' : 'linear image', ...(smd ? { smd_blocks: (src.length - 512) / SMD_BLOCK, copier: hex(src[1], 2) } : {}),
    system: sys.raw ? sys : sys.text, kind: kind, copyright: text(0x110, 16, 'the copyright'), japan_title: text(0x120, 48, 'the Japanese title'), international_title: text(0x150, 48, 'the international title'),
    serial_number: text(0x180, 12, 'the serial number'), revision: text(0x18c, 2, 'the revision'), devices: devs, ...(unknownDev.length ? { unknown_devices: unknownDev.join('') } : {}),
    region, modem: text(0x1bc, 12, 'the modem'), memo: text(0x1c8, 40, 'the memo'),
    rom: { start: hex(romS), end: hex(romE), bus_start: hex(bS), bus_end: hex(bE) },
    ram: { start: hex(ramS), end: hex(ramE), bus_start: hex(bus(ramS)), bus_end: hex(bus(ramE)), ...(work ? { kind: 'work RAM' } : {}) },
    external_ram: xram, initial_stack: hex(u32(0)), reset_pc: hex(reset), reset_pc_bus: hex(bus(reset)),
    sum: { declared: hex(declared, 4), computed: romOk ? hex(sum, 4) : null, consistency: romOk ? sum === declared : null },
    vectors: Array.from({ length: 64 }, (_, i) => ({ n: i, name: M68K[i] ?? 'reserved', value: hex(u32(i * 4)) })),
    image_size: m.length, anomalies,
  };
}

// ---------- Nintendo 64 ----------
const CIC: Record<number, string> = { 0x6170a4a1: '6101', 0x90bb6cb5: '6102/7101', 0x0b050ee0: '6103/7103', 0x98bc2c86: '6105/7105', 0xacc8580a: '6106/7106' };
const SEED: Record<string, number> = { '6101': 0xf8ca4ddc, '6102/7101': 0xf8ca4ddc, '6103/7103': 0xa3886759, '6105/7105': 0xdf26f436, '6106/7106': 0x1fea617a };
const MEDIA: Record<string, string> = { N: 'cartridge', D: '64DD disk', C: 'expandable cartridge (64DD)', E: '64DD expansion', Z: 'Aleck64' };
const DEST: Record<string, string> = { '7': 'beta', A: 'Asia (NTSC)', B: 'Brazil', C: 'China', D: 'Germany', E: 'North America', F: 'France', G: 'Gateway 64 (NTSC)', H: 'Netherlands', I: 'Italy', J: 'Japan', K: 'Korea', L: 'Gateway 64 (PAL)', N: 'Canada', P: 'Europe', S: 'Spain', U: 'Australia', W: 'Scandinavia', X: 'Europe', Y: 'Europe' };
export type N64Order = 'z64' | 'v64' | 'n64';
export function n64Order(b: Uint8Array): N64Order | null {
  if (b.length < 4) return null;
  const w = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  return w === 0x80371240 ? 'z64' : w === 0x37804012 ? 'v64' : w === 0x40123780 ? 'n64' : null;
}
/** Big-endian image (.z64) of an N64 ROM, whatever the order read. */
export function n64Image(b: Buffer): Buffer {
  const o = n64Order(b);
  if (o === 'z64' || !o) return b;
  const d = Buffer.from(b);
  if (o === 'v64') for (let i = 0; i + 1 < d.length; i += 2) { const t = d[i]; d[i] = d[i + 1]; d[i + 1] = t; }
  else for (let i = 0; i + 3 < d.length; i += 4) { const a = d[i], c = d[i + 1]; d[i] = d[i + 3]; d[i + 3] = a; d[i + 1] = d[i + 2]; d[i + 2] = c; }
  return d;
}
/** JIS X 0201 title: printable ASCII, half-width katakana (0xA1–0xDF); the rest becomes “.”. */
const jisx = (d: Uint8Array) => [...d].map((x) => (x >= 0x20 && x < 0x7f ? String.fromCharCode(x) : x >= 0xa1 && x <= 0xdf ? String.fromCharCode(0xff61 + x - 0xa1) : x === 0 ? '' : '.')).join('').trimEnd();
/** CRC pair of the cartridge (boot code algorithm, window 0x1000–0x101000). */
function n64Crc(d: Buffer, cic: string): { crc: [number, number]; missing: number } {
  const seed = SEED[cic];
  let t1 = seed, t2 = seed, t3 = seed, t4 = seed, t5 = seed, t6 = seed, missing = 0;
  const word = (o: number) => { let w = 0; for (let k = 0; k < 4; k++) { const v = o + k < d.length ? d[o + k] : (missing++, 0); w = (w << 8) | v; } return w >>> 0; };
  const rol = (v: number, n: number) => (n ? ((v << n) | (v >>> (32 - n))) >>> 0 : v);
  for (let i = 0x1000; i < 0x101000; i += 4) {
    const dw = word(i);
    if (((t6 + dw) >>> 0) < t6) t4 = (t4 + 1) >>> 0;
    t6 = (t6 + dw) >>> 0;
    t3 = (t3 ^ dw) >>> 0;
    const r = rol(dw, dw & 0x1f);
    t5 = (t5 + r) >>> 0;
    t2 = t2 > dw ? (t2 ^ r) >>> 0 : (t2 ^ t6 ^ dw) >>> 0;
    if (cic === '6105/7105') { const o = 0x750 + (i & 0xff); t1 = (t1 + ((o + 4 <= d.length ? d.readUInt32BE(o) : 0) ^ dw)) >>> 0; }
    else t1 = (t1 + (t5 ^ dw)) >>> 0;
  }
  if (cic === '6103/7103') return { crc: [((t6 ^ t4) + t3) >>> 0, ((t5 ^ t2) + t1) >>> 0], missing };
  if (cic === '6106/7106') return { crc: [(Math.imul(t6, t4) + t3) >>> 0, (Math.imul(t5, t2) + t1) >>> 0], missing };
  return { crc: [(t6 ^ t4 ^ t3) >>> 0, (t5 ^ t2 ^ t1) >>> 0], missing };
}
export function n64Rom(b: Buffer): any {
  const order = n64Order(b);
  if (!order) throw new Error('N64 ROM: unknown first word');
  if (b.length < 64) throw new Error(`truncated N64 ROM: ${plural(b.length, 'byte')}, the header needs 64`);
  if (b.length > 64 << 20) throw new Error(`N64 ROM of ${plural(b.length, 'byte')}: beyond the 64 MiB of cartridges, refused`);
  if ((order === 'v64' && b.length % 2) || (order === 'n64' && b.length % 4)) throw new Error(`N64 ROM (${order}) of length ${b.length}: the byte order cannot be restored`);
  const d = n64Image(b), u = (o: number) => d.readUInt32BE(o), anomalies: string[] = [];
  const boot = u(8);
  if (boot % 4 || boot < 0x80000000 || boot > 0xbfffffff) anomalies.push(`boot address ${hex(boot)} outside KSEG0/KSEG1 or unaligned`);
  for (const [s, e] of [[0x18, 0x20], [0x34, 0x3b]]) { const r = d.subarray(s, e); if (r.some((x) => x)) anomalies.push(`non-zero reserved bytes ${hex(s)}–${hex(e - 1)}: ${r.toString('hex')}${/^[\x20-\x7e\0]+$/.test(r.toString('latin1')) ? ` (“${r.toString('latin1').replace(/(?<!\0)\0+$/, '')}”: overflowing title?)` : ''}`); }
  const lib = u(12), libTxt = d[14] >= 10 && d[14] <= 99 && d[15] >= 0x41 && d[15] <= 0x5a && !d[12] && !d[13] ? `${Math.floor(d[14] / 10)}.${d[14] % 10}${String.fromCharCode(d[15])}` : undefined;
  let crc: any, cic = 'unknown', ipl3: string | null = null;
  if (d.length >= 0x1000) {
    const c = crc32(d.subarray(0x40, 0x1000));
    ipl3 = hex(c, 8);
    cic = CIC[c] ?? 'unknown';
    if (CIC[c]) {
      const r = n64Crc(d, cic), dec = [u(0x10), u(0x14)];
      crc = { state: r.crc[0] === dec[0] && r.crc[1] === dec[1] ? 'match' : 'mismatch', declared: dec.map((x) => hex(x, 8)), computed: r.crc.map((x) => hex(x, 8)) };
      if (r.missing) anomalies.push(`checksum window shorter than 1 MiB: ${plural(r.missing, 'byte')} beyond the file counted as zero`);
      if (crc.state === 'mismatch') anomalies.push(`declared CRC pair ${crc.declared.join(' ')}, computed ${crc.computed.join(' ')} (CIC ${cic})`);
    } else { crc = { state: 'not verified', declared: [hex(u(0x10), 8), hex(u(0x14), 8)] }; anomalies.push(`unknown boot code (IPL3, CRC32 ${ipl3}): CRC pair not verified`); }
  } else { crc = { state: 'not verified', declared: [hex(u(0x10), 8), hex(u(0x14), 8)] }; anomalies.push('file shorter than 0x1000: incomplete boot code, unknown CIC, CRC not verified'); }
  const media = String.fromCharCode(d[0x3b]), dest = String.fromCharCode(d[0x3e]), id = d.subarray(0x3c, 0x3e);
  return {
    format: 'Nintendo 64 ROM', source_order: order, size: d.length, config_pi: hex(u(0), 8), clock: hex(u(4), 8), start_address: hex(boot, 8),
    libultra: { raw: hex(lib, 8), ...(libTxt ? { reading: `${libTxt} (convention n64brew)` } : {}) },
    title: jisx(d.subarray(0x20, 0x34)), title_hex: d.subarray(0x20, 0x34).toString('hex'),
    support: MEDIA[media] ?? (d[0x3b] ? `unknown (${hex(d[0x3b], 2)})` : 'not set'), game_code: id.every((x) => !x) ? 'not set' : [...id].map((x) => (x >= 0x20 && x < 0x7f ? String.fromCharCode(x) : '?')).join(''),
    destination: d[0x3e] ? { code: d[0x3e] >= 0x20 && d[0x3e] < 0x7f ? dest : '?', byte: hex(d[0x3e], 2), name: DEST[dest] ?? null } : 'not filled in', version: d[0x3f],
    cic, ipl3_crc32: ipl3, crc, anomalies,
  };
}

// ---------- Nintendo DS ----------
/** CRC-16/MODBUS (reflected polynomial 0xA001, initial 0xFFFF), the one of DS cartridge headers. */
export function crc16Modbus(b: Uint8Array): number {
  let c = 0xffff;
  for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xa001 : c >>> 1; }
  return c;
}
/**
 * Nintendo DS ROM: no signature, the header must hold (logo CRC 0xCF56, unit 0/2/3, ARM9 after the header,
 *  and logo or header that agrees with its CRC).
 */
export function isNds(b: Uint8Array): boolean {
  if (b.length < 0x160) return false;
  const dv = new DataView(b.buffer, b.byteOffset, b.length);
  if (![0, 2, 3].includes(b[0x12]) || dv.getUint32(0x20, true) < 0x160) return false;
  const head = crc16Modbus(b.subarray(0, 0x15e)) === dv.getUint16(0x15e, true);
  if (dv.getUint16(0x15c, true) === 0xcf56) return head || crc16Modbus(b.subarray(0xc0, 0x15c)) === 0xcf56;
  // Homebrew without the Nintendo logo: correct header CRC and ARM9 loaded in main memory (0x02000000–0x023FFFFF)
  const ram = dv.getUint32(0x28, true);
  return head && ram >= 0x02000000 && ram < 0x02400000;
}
const UNIT: Record<number, string> = { 0: 'Nintendo DS', 2: 'Nintendo DS and DSi', 3: 'DSi only' };
export interface NdsFile { path: string; off: number; size: number; role: string; extra?: any }
/** Header, binaries, overlays and file system (FNT/FAT) of a DS ROM; nothing is decrypted. */
export function ndsLayout(b: Buffer): { info: any; files: NdsFile[]; anomalies: string[] } {
  if (b.length < 0x160) throw new Error(`truncated DS ROM: ${plural(b.length, 'byte')}, the header needs 0x160`);
  const u = (o: number) => b.readUInt32LE(o), anomalies: string[] = [], files: NdsFile[] = [];
  const txt = (o: number, n: number, name: string) => {
    const d = b.subarray(o, o + n), z = d.indexOf(0), main = z < 0 ? d : d.subarray(0, z), after = z >= 0 && d.subarray(z).some((x) => x);
    const bad = main.some((x) => x < 0x20 || x >= 0x7f);
    if (bad || after) anomalies.push(`${name}: ${bad ? 'non-printable bytes' : 'non-zero bytes after the first NUL'} (raw ${d.toString('hex')})`);
    return [...main].map((x) => (x >= 0x20 && x < 0x7f ? String.fromCharCode(x) : '?')).join('');
  };
  const logo = crc16Modbus(b.subarray(0xc0, 0x15c)), head = crc16Modbus(b.subarray(0, 0x15e)), dLogo = b.readUInt16LE(0x15c), dHead = b.readUInt16LE(0x15e);
  if (logo !== dLogo) anomalies.push(`declared logo CRC ${hex(dLogo, 4)}, computed ${hex(logo, 4)}`);
  if (dLogo !== 0xcf56) anomalies.push(`no Nintendo logo (logo CRC ${hex(dLogo, 4)} instead of 0xcf56): homebrew cartridge, refused by an unmodified console`);
  if (head !== dHead) anomalies.push(`declared header CRC ${hex(dHead, 4)}, computed ${hex(head, 4)}: the fields that locate the regions may be wrong`);
  const cpu = (o: number, name: string) => {
    const off = u(o), entry = u(o + 4), ram = u(o + 8), size = u(o + 12);
    if (size && off + size > b.length) anomalies.push(`${name} overflows the file (${hex(off)} + ${size}): not listed`);
    else if (size) files.push({ path: `${name}.bin`, off, size, role: `${name.toUpperCase()} binary`, extra: { ram_address: hex(ram), entry: hex(entry) } });
    return { offset: hex(off), entry: hex(entry), ram_address: hex(ram), size: size };
  };
  const arm9 = cpu(0x20, 'arm9'), arm7 = cpu(0x30, 'arm7');
  const fntOff = u(0x40), fntSize = u(0x44), fatOff = u(0x48), fatSize = u(0x4c), ov9 = [u(0x50), u(0x54)], ov7 = [u(0x58), u(0x5c)], banner = u(0x68);
  // Allocation table: start and end of each file
  const fat: { s: number; e: number; ok: boolean }[] = [];
  if (fatSize && fatOff >= b.length) anomalies.push('FAT table declared beyond the file: not read');
  else if (fatSize) {
    const end = Math.min(b.length, fatOff + fatSize);
    if (fatOff + fatSize > b.length) anomalies.push('FAT table overflowing the file: read up to the end');
    let bad = 0;
    for (let p = fatOff; p + 8 <= end && fat.length < 61440; p += 8) { const s = u(p), e = u(p + 4), ok = e >= s && e <= b.length; if (!ok && !(s === 0 && e === 0)) bad++; fat.push({ s, e, ok }); }
    if (bad) anomalies.push(`${plural(bad, 'FAT entry', 'FAT entries')} outside the file or reversed: not listed`);
  }
  const claimed = new Map<number, string>();
  // Overlays (32 bytes per entry)
  const overlays = (t: number[], cpuName: string) => {
    const [off, size] = t; let n = 0;
    if (!size) return 0;
    if (off >= b.length) { anomalies.push(`${cpuName.toUpperCase()} overlay table beyond the file: not read`); return 0; }
    if (off + size > b.length) anomalies.push(`${cpuName.toUpperCase()} overlay table overflowing: read up to the end`);
    for (let p = off; p + 32 <= Math.min(b.length, off + size); p += 32) {
      n++;
      const id = u(p), fid = u(p + 24), f = fat[fid];
      if (!f || !f.ok) { anomalies.push(`${cpuName} overlay #${id}: file ${fid} without a valid FAT entry, not listed`); continue; }
      if (claimed.has(fid)) { anomalies.push(`${cpuName} overlay #${id}: file ${fid} already taken by ${claimed.get(fid)}`); continue; }
      const path = `overlays/${cpuName}/overlay_${id}.bin`;
      claimed.set(fid, path);
      files.push({ path, off: f.s, size: f.e - f.s, role: `${cpuName.toUpperCase()} overlay`, extra: { file: fid, ram_address: hex(u(p + 4)), ram_size: u(p + 8), bss_size: u(p + 12), static_init: `${hex(u(p + 16))}–${hex(u(p + 20))}`, flags: hex(u(p + 28)) } });
    }
    return n;
  };
  const n9 = overlays(ov9, 'arm9'), n7 = overlays(ov7, 'arm7');
  // Name table: directories (0xF000 + n), files numbered from the first ID of the directory
  let dirs = 0;
  if (fntSize && fntOff >= b.length) anomalies.push('FNT table declared beyond the file: not read');
  else if (fntSize) {
    const end = Math.min(b.length, fntOff + fntSize);
    if (fntOff + fntSize > b.length) anomalies.push('FNT table overflowing: read up to the end');
    const total = fntOff + 8 <= end ? b.readUInt16LE(fntOff + 6) : 0, rows = Math.min(total, 4096, Math.floor((end - fntOff) / 8));
    if (rows < Math.min(total, 4096)) anomalies.push(`truncated FNT table: ${plural(Math.min(total, 4096) - rows, 'directory row')} missing`);
    const starts = Array.from({ length: rows }, (_, i) => fntOff + u(fntOff + i * 8)), sorted = [...new Set(starts)].sort((a, c) => a - c);
    const subEnd = (s: number) => sorted.find((x) => x > s) ?? end;
    if (rows && starts[0] < fntOff + rows * 8) anomalies.push('root directory sub-table starting inside the main table');
    const seen = new Set<number>(), unsafe: string[] = [];
    const safe = (nm: string) => nm && nm !== '.' && nm !== '..' && !/[/\\:*?"<>|\x00-\x1f\x7f-\xff]|[. ]$/.test(nm) && !/^(con|prn|aux|nul|com\d|lpt\d)(\..*)?$/i.test(nm);
    const walk = (dir: number, path: string, depth: number): void => {
      const i = dir & 0xfff;
      if (i >= rows || seen.has(i) || depth > 64) return;
      seen.add(i); dirs++;
      const s = starts[i], e = subEnd(s), names = new Set<string>();
      let p = s, fid = b.readUInt16LE(fntOff + i * 8 + 4), closed = false;
      if (starts.filter((x) => x === s).length > 1) { anomalies.push(`directory ${hex(dir, 4)}: shared sub-table, names omitted`); return; }
      while (p < e) {
        const t = b[p++];
        if (!t) { closed = true; break; }
        const l = t & 0x7f;
        if (p + l + (t & 0x80 ? 2 : 0) > e) { anomalies.push(`directory ${hex(dir, 4)}: entry going past its sub-table`); break; }
        const nm = b.toString('latin1', p, p + l); p += l;
        const ok = safe(nm) && !names.has(nm); names.add(nm);
        if (t & 0x80) { const sub = b.readUInt16LE(p); p += 2; if (!ok) { unsafe.push(nm); continue; } walk(sub, path ? `${path}/${nm}` : nm, depth + 1); continue; }
        const id = fid++, f = fat[id];
        if (!ok) { unsafe.push(nm); continue; }
        if (!f || !f.ok) continue;
        if (claimed.has(id)) { anomalies.push(`file ${id} (“${nm}”) already taken by ${claimed.get(id)}`); continue; }
        const q = `files/${path ? `${path}/` : ''}${nm}`;
        claimed.set(id, q);
        files.push({ path: q, off: f.s, size: f.e - f.s, role: 'file', extra: { file: id } });
      }
      if (!closed && p >= e) anomalies.push(`directory ${hex(dir, 4)}: sub-table without a terminator`);
    };
    if (rows) walk(0xf000, '', 0);
    if (unsafe.length) anomalies.push(`${plural(unsafe.length, 'non-portable or duplicate name')} (${unsafe.slice(0, 8).map((x) => JSON.stringify(x)).join(', ')}${unsafe.length > 8 ? ', …' : ''}): files listed under fat/`);
  }
  // FAT files that no name or overlay reached
  fat.forEach((f, id) => { if (f.ok && f.e > f.s && !claimed.has(id)) files.push({ path: `fat/${id}.bin`, off: f.s, size: f.e - f.s, role: 'unnamed file', extra: { file: id } }); });
  const info = {
    format: 'Nintendo DS ROM', title: txt(0, 12, 'title'), game_code: txt(0x0c, 4, 'game code'), publisher_code: txt(0x10, 2, 'maker code'), unit: UNIT[b[0x12]] ?? `unknown (${b[0x12]})`,
    capacity: `${128 << Math.min(b[0x14], 20)} KiB`, version: b[0x1e], arm9, arm7,
    tables: { fnt: { offset: hex(fntOff), size: fntSize }, fat: { offset: hex(fatOff), size: fatSize }, arm9_overlays: { offset: hex(ov9[0]), size: ov9[1] }, arm7_overlays: { offset: hex(ov7[0]), size: ov7[1] }, banner: hex(banner) },
    used_rom_size: u(0x80), header_size: u(0x84),
    crc_logo: { declared: hex(dLogo, 4), computed: hex(logo, 4) }, header_crc: { declared: hex(dHead, 4), computed: hex(head, 4) },
    fat_files: fat.length, directories: dirs, overlays: { arm9: n9, arm7: n7 },
  };
  if (banner && banner + 0x840 <= b.length) files.push({ path: 'banner.bin', off: banner, size: 0x840, role: 'icon and titles' });
  // Header: 0x200 bytes, 0x1000 with the extended header of DSi cartridges (units 2 and 3)
  files.push({ path: 'header.bin', off: 0, size: Math.min(b.length, b[0x12] & 2 ? 0x1000 : 0x200), role: 'header' });
  return { info: { ...info, anomalies }, files, anomalies };
}
