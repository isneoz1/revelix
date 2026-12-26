// Peripherals, registers and bit fields of common microcontrollers, for the `hardware` tool: engines/chips/chips.br.
// Sources and their licenses: see THIRD_PARTY_NOTICES.md. CMSIS-SVD files published by the vendors and
// STMicroelectronics' CMSIS device headers, the AVR headers of avr-libc, the MSP430 device database and headers of Texas
// Instruments, Microchip's PIC device packs, and the register lists of 8051 and HC08 parts. Only facts are kept: names,
// addresses, offsets and bit positions; no text of these files.
// Usage: node scripts/gen-chips.ts <folder of .svd files> <folder of stm32*.h headers> <folder of avr-libc io*.h headers> <msp430-gcc-support-files folder> <folder of unpacked PIC device packs> <folder of 8051 and HC08 register lists>
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { brotliCompressSync, constants } from 'node:zlib';
import { parseSvd, type SvdField } from '../src/formats/svd.ts';
import { parseXml, childrenOf } from '../src/util/xml.ts';

interface Reg { name: string; off: number; size: number; fields: SvdField[] }
interface Chip { id: string; title: string; cpu: string; per: { name: string; base: number; size: number; regs: Reg[] }[]; irq: Map<number, string>; /** Memory where peripherals are looked for: start and size. */ ram?: [number, number][]; /** End of the program memory and place of the configuration words, in the addresses of an image. */ flash?: number; config?: number }
const chips: Chip[] = [];

// ── CMSIS-SVD ──
const TITLE: Record<string, [string, string]> = {
  D1H: ['Allwinner D1 (RISC-V)', 'riscv'], AT32F403Axx_v2: ['Artery AT32F403A/407', 'arm'], AT32F435xx_v2: ['Artery AT32F435/437', 'arm'], ATSAM3N4C: ['Microchip SAM3N', 'arm'], ATSAM3S8C: ['Microchip SAM3S', 'arm'], ATSAM3U4E: ['Microchip SAM3U', 'arm'], ATSAM3X8E: ['Microchip SAM3X/3A (Arduino Due)', 'arm'], ATSAM4S16C: ['Microchip SAM4S', 'arm'], ATSAMA5D35: ['Microchip SAMA5D3', 'arm'], ATSAMD21J18A: ['Microchip SAMD21 (Arduino Zero, MKR)', 'arm'], ATSAMD51P20A: ['Microchip SAMD51', 'arm'], ATSAME54P20A: ['Microchip SAME5x', 'arm'], ATSAME70Q21B: ['Microchip SAME70/S70', 'arm'], ATSAML11E16A: ['Microchip SAML10/L11', 'arm'], ATSAML22N18A: ['Microchip SAML22', 'arm'], ATSAMR21G18A: ['Microchip SAMR21', 'arm'], ATSAMV71Q21B: ['Microchip SAMV70/V71', 'arm'],
  psoc63: ['Infineon/Cypress PSoC 6', 'arm'], esp8266: ['Espressif ESP8266', 'xtensa'], 'ESP32': ['Espressif ESP32', 'xtensa'], 'ESP32-C2': ['Espressif ESP32-C2', 'riscv'], 'ESP32-C3': ['Espressif ESP32-C3', 'riscv'], 'ESP32-C6': ['Espressif ESP32-C6', 'riscv'], 'ESP32-H2': ['Espressif ESP32-H2', 'riscv'], 'ESP32-P4': ['Espressif ESP32-P4', 'riscv'], 'ESP32-S2': ['Espressif ESP32-S2', 'xtensa'], 'ESP32-S3': ['Espressif ESP32-S3', 'xtensa'],
  GD32VF103: ['GigaDevice GD32VF103 (RISC-V)', 'riscv'], K210: ['Kendryte K210 (RISC-V)', 'riscv'], nrf51: ['Nordic nRF51', 'arm'], nrf52: ['Nordic nRF52832', 'arm'], nrf52840: ['Nordic nRF52840', 'arm'], nrf5340_application: ['Nordic nRF5340, application core', 'arm'], nrf5340_network: ['Nordic nRF5340, network core', 'arm'], nrf9160: ['Nordic nRF9160', 'arm'], MIMXRT1062: ['NXP i.MX RT1060 (Teensy 4)', 'arm'], MK64F12: ['NXP Kinetis K64 (FRDM-K64F)', 'arm'], MKL26Z4: ['NXP Kinetis KL26 (Teensy LC)', 'arm'], MKW41Z4: ['NXP Kinetis KW41Z', 'arm'], RP2040: ['Raspberry Pi RP2040 (Pico)', 'arm'], RP2350: ['Raspberry Pi RP2350 (Pico 2)', 'arm riscv'], FE310: ['SiFive FE310', 'riscv'], FU540: ['SiFive FU540', 'riscv'], sifive_hifive_unmatched_a00: ['SiFive FU740', 'riscv'], MSP432P401R: ['TI MSP432P401', 'arm'],
  EFM32GG11B820F2048GL192: ['Silicon Labs EFM32 Giant Gecko 11', 'arm'], EFM32GG990F1024: ['Silicon Labs EFM32 Giant Gecko', 'arm'], EFR32BG22C224F512IM40: ['Silicon Labs EFR32xG22', 'arm'], EFR32MG12P432F1024GM48: ['Silicon Labs EFR32xG12', 'arm'], EFR32MG21A010F1024IM32: ['Silicon Labs EFR32xG21', 'arm'],
};
const [svdDir, stDir, avrDir, mspDir, picDir, c51Dir] = process.argv.slice(2), CORE = /^(?:NVIC|SCB|SysTick|SYSTICK|MPU|FPU|DWT|ITM|TPI|TPIU|ETM|SCnSCB|CoreDebug|SystemControl|SCS|PPB)/i;
for (const f of readdirSync(svdDir).filter((x) => x.endsWith('.svd')).sort()) {
  const s = parseSvd(readFileSync(`${svdDir}/${f}`, 'utf8')), t = TITLE[s.name]; if (!t) { console.log('no title, left out:', f, s.name); continue; }
  const per = s.peripherals.filter((p) => !(/\barm\b/.test(t[1]) && p.base >= 0xe0000000 && p.base < 0xe0100000 && !/^PPB/.test(p.name)) && !CORE.test(p.name)).map((p) => ({ name: p.name, base: p.base, size: p.size, regs: p.registers }));
  chips.push({ id: s.name.replace(/_v2$/, '').replace('sifive_hifive_unmatched_a00', 'FU740').toLowerCase(), title: t[0], cpu: t[1], per, irq: s.interrupts });
}

// ── STM32 device headers ──
const ST: Record<string, string> = { stm32c031xx: 'STM32C0', stm32f072xb: 'STM32F0x2', stm32f091xc: 'STM32F09x/F03x/F05x', stm32f103xe: 'STM32F103 (Blue Pill)', stm32f107xc: 'STM32F105/F107', stm32f207xx: 'STM32F2', stm32f303xc: 'STM32F303', stm32f373xc: 'STM32F373', stm32f407xx: 'STM32F405/F407', stm32f411xe: 'STM32F401/F411', stm32f429xx: 'STM32F427/F429', stm32f767xx: 'STM32F7', stm32g071xx: 'STM32G07x/G03x', stm32g0b1xx: 'STM32G0B1', stm32g474xx: 'STM32G4', stm32h563xx: 'STM32H5', stm32h743xx: 'STM32H74x/H75x', stm32h7a3xx: 'STM32H7A/H7B', stm32l073xx: 'STM32L0', stm32l152xe: 'STM32L1', stm32l476xx: 'STM32L4', stm32l4r9xx: 'STM32L4+', stm32l552xx: 'STM32L5', stm32u083xx: 'STM32U0', stm32u575xx: 'STM32U5', stm32wb55xx: 'STM32WB', stm32wl55xx: 'STM32WL', stm32wba52xx: 'STM32WBA' };
/** Factory calibration given by the data sheets: temperature sensor at two points, then internal reference. */
const CAL: Record<string, [number, number, number]> = {
  stm32f407xx: [0x1fff7a2c, 0x1fff7a2e, 0x1fff7a2a], stm32f411xe: [0x1fff7a2c, 0x1fff7a2e, 0x1fff7a2a], stm32f429xx: [0x1fff7a2c, 0x1fff7a2e, 0x1fff7a2a], stm32f767xx: [0x1ff0f44c, 0x1ff0f44e, 0x1ff0f44a], stm32h743xx: [0x1ff1e820, 0x1ff1e840, 0x1ff1e860],
  stm32f072xb: [0x1ffff7b8, 0x1ffff7c2, 0x1ffff7ba], stm32f091xc: [0x1ffff7b8, 0x1ffff7c2, 0x1ffff7ba], stm32f303xc: [0x1ffff7b8, 0x1ffff7c2, 0x1ffff7ba], stm32f373xc: [0x1ffff7b8, 0x1ffff7c2, 0x1ffff7ba],
  stm32l073xx: [0x1ff8007a, 0x1ff8007e, 0x1ff80078], stm32l152xe: [0x1ff800fa, 0x1ff800fe, 0x1ff800f8], stm32l476xx: [0x1fff75a8, 0x1fff75ca, 0x1fff75aa], stm32l4r9xx: [0x1fff75a8, 0x1fff75ca, 0x1fff75aa], stm32g474xx: [0x1fff75a8, 0x1fff75ca, 0x1fff75aa], stm32g071xx: [0x1fff75a8, 0x1fff75ca, 0x1fff75aa], stm32g0b1xx: [0x1fff75a8, 0x1fff75ca, 0x1fff75aa], stm32wb55xx: [0x1fff75a8, 0x1fff75ca, 0x1fff75aa], stm32wl55xx: [0x1fff75a8, 0x1fff75c8, 0x1fff75aa], stm32h563xx: [0x08fff814, 0x08fff818, 0x08fff810],
};
const SIZES: Record<string, number> = { uint32_t: 4, int32_t: 4, uint16_t: 2, int16_t: 2, uint8_t: 1, int8_t: 1, uint64_t: 8 };
for (const f of readdirSync(stDir).filter((x) => /^stm32.*\.h$/.test(x)).sort()) {
  const src = readFileSync(`${stDir}/${f}`, 'latin1').replace(/\r/g, ''), id = f.slice(0, -2), clean = src.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/\/\/[^\n]*/g, ' ');
  const def = new Map([...clean.matchAll(/^[ \t]*#define[ \t]+(\w+)[ \t]+(.+?)[ \t]*$/gm)].map((m) => [m[1], m[2]]));
  const ev = (e: string, d = 0): number => { if (d > 12) return NaN; const x = e.replace(/\(\s*(?:u?int\d+_t|uint32_t)\s*\)/g, '').replace(/\b(0x[0-9A-Fa-f]+|\d+)[uUlL]+\b/g, '$1').replace(/\b[A-Za-z_]\w*\b/g, (w) => (/^0x/i.test(w) || /^x[0-9a-f]+$/i.test(w) ? w : def.has(w) ? `(${ev(def.get(w)!, d + 1)})` : 'NaN')); if (!/^[\dxA-Fa-f\s()+\-*|&<>~NaN]*$/.test(x)) return NaN; try { return Number(new Function(`return (${x.replace(/<</g, '*2**')})`)()); } catch { return NaN; } };
  // Register layouts
  const types = new Map<string, { regs: Reg[]; size: number }>();
  for (const m of clean.matchAll(/typedef\s+struct\s*(?:\w+\s*)?\{([\s\S]*?)\}\s*(\w+)\s*;/g)) {
    const regs: Reg[] = []; let at = 0, ok = true;
    const body = m[1].replace(/union\s*\{([\s\S]*?)\}\s*(\w*)\s*;/g, (_, u) => u.split(';')[0] + ';');
    for (const line of body.split(';').map((x) => x.trim()).filter(Boolean)) {
      const q = /^(?:(?:__IO|__I|__O|__IOM|__IM|__OM|const|volatile)\s+)*(\w+)\s+(\w+)\s*((?:\[[^\]]+\])*)$/.exec(line); if (!q) { ok = false; break; }
      const inner = types.get(q[1]), n = [...q[3].matchAll(/\[([^\]]+)\]/g)].reduce((a, x) => a * ev(x[1]), 1), sz = inner ? inner.size : SIZES[q[1]]; if (!sz || !Number.isFinite(n)) { ok = false; break; }
      const al = inner ? 4 : sz; at = Math.ceil(at / al) * al;
      if (!/^RESERVED/i.test(q[2])) for (let i = 0; i < Math.min(n, 1024); i++) { const nm = q[3] ? (q[2] === 'AFR' ? `AFR${'LH'[i] ?? i}` : `${q[2]}${q[2] === 'EXTICR' ? i + 1 : i}`) : q[2]; if (inner) for (const r of inner.regs) regs.push({ ...r, name: `${nm}.${r.name}`, off: at + i * sz + r.off }); else regs.push({ name: nm, off: at + i * sz, size: sz, fields: [] }); }
      at += n * sz;
    }
    if (ok && regs.length) types.set(m[2], { regs, size: Math.ceil(at / 4) * 4 });
  }
  // Bits: PERIPH_REG_FIELD_Pos and _Msk
  const bits = new Map<string, SvdField[]>();
  for (const [n, v] of def) { const m = /^(\w+)_Pos$/.exec(n); if (!m) continue; const pos = ev(v), msk = ev(def.get(`${m[1]}_Msk`) ?? ''); if (!(pos >= 0 && pos < 32)) continue; const w = Number.isFinite(msk) ? Math.round(Math.log2(Number((BigInt(Math.round(msk)) >> BigInt(pos)) + 1n))) : 1; const p = m[1].split('_'); for (let i = 1; i < p.length; i++) { const k = p.slice(0, i + 1).join('_'); if (i + 1 < p.length) (bits.get(k) ?? bits.set(k, []).get(k)!).push({ name: p.slice(i + 1).join('_'), lsb: pos, width: Math.max(1, w) }); } }
  // Older headers (F0, F2, F3, L0, L1) give the bits of the GPIO registers as plain masks only (GPIO_ODR_OD5 0x00000020U):
  // a field for each contiguous mask, for the GPIO registers that have no _Pos field; the one-bit parts of a wider field
  // (GPIO_OSPEEDER_OSPEEDR0_0) are not fields, OSPEEDER is the header's spelling of OSPEEDR, and a bare number (GPIO_ODR_5)
  // takes the register's name (ODR5), as in the SVD files
  const plain = new Map<string, SvdField[]>();
  for (const [n, v] of def) {
    const q = /^GPIO_([A-Z]+)_(\w+)$/.exec(n), lit = /^\(?(0x[0-9A-Fa-f]+)[uUlL]*\)?$/.exec(v.trim()); if (!q || !lit) continue;
    const mask = parseInt(lit[1], 16) >>> 0, lsb = mask ? Math.log2((mask & -mask) >>> 0) : -1, width = mask ? Math.log2((mask >>> lsb) + 1) : 0;
    if (!Number.isInteger(width) || width < 1 || (/_\d+$/.test(q[2]) && def.has(n.replace(/_\d+$/, '')))) continue;
    const reg = q[1] === 'OSPEEDER' ? 'OSPEEDR' : q[1], key = `GPIO_${reg}`; (plain.get(key) ?? plain.set(key, []).get(key)!).push({ name: /^\d+$/.test(q[2]) ? `${reg}${q[2]}` : q[2], lsb, width });
  }
  for (const [t, { regs }] of types) { const pre = t.replace(/_(?:Global)?TypeDef$/, ''); for (const r of regs) if (!r.fields.length) { const l = bits.get(`${pre}_${r.name}`) ?? (pre === 'GPIO' && /^AFR/.test(r.name) ? bits.get(`GPIO_${r.name}`) : undefined) ?? plain.get(`${pre}_${r.name}`) ?? []; const seen = new Set<number>(); r.fields = l.filter((x) => !/_/.test(x.name) || true).sort((a, b) => a.lsb - b.lsb || b.width - a.width).filter((x) => { for (let i = 0; i < x.width; i++) if (seen.has(x.lsb + i)) return false; for (let i = 0; i < x.width; i++) seen.add(x.lsb + i); return true; }); } }
  const per: Chip['per'] = [], had = new Set<string>();
  for (const [n, v] of def) { const m = /^\(\s*\(\s*(\w+?_(?:Global)?TypeDef)\s*\*\s*\)\s*(\w+)\s*\)$/.exec(v); if (!m || CORE.test(n)) continue; const t = types.get(m[1]), base = ev(m[2]); if (!t || !(base > 0)) continue; const k = `${n}`; if (had.has(k)) continue; had.add(k); per.push({ name: n, base, size: t.size, regs: t.regs }); }
  // USB OTG: the header gives the global registers of each controller only; those of the host, its port and channels, of the
  // device and its endpoints, of the power control and the FIFOs are at the offsets it defines (USB_OTG_DEVICE_BASE…), where
  // the vendor's library reaches them. Endpoints and channels: as many as the header says, else the 16 the core can have
  const otg = types.get('USB_OTG_GlobalTypeDef'), num = (k: string) => ev(def.get(k) ?? 'NaN');
  const own = (k: string): SvdField[] => { const seen = new Set<number>(); return [...(bits.get(`USB_OTG_${k}`) ?? [])].sort((a, b) => a.lsb - b.lsb || b.width - a.width).filter((x) => { for (let i = 0; i < x.width; i++) if (seen.has(x.lsb + i)) return false; for (let i = 0; i < x.width; i++) seen.add(x.lsb + i); return true; }); };
  if (otg && num('USB_OTG_DEVICE_BASE') > 0) for (const g of per.filter((x) => x.regs === otg.regs)) {
    const k = /HS/.test(g.name) ? 'HS' : 'FS', count = (n: string) => num(`USB_OTG_${k}_${n}`) || 16, ins = count('MAX_IN_ENDPOINTS'), outs = count('MAX_OUT_ENDPOINTS'), chans = count('HOST_MAX_CHANNEL_NBR');
    const list = (t: string, base: number, n = 0, step = 0): Reg[] => { const l: Reg[] = []; for (let i = 0; i < Math.max(n, 1); i++) for (const r of types.get(t)?.regs ?? []) l.push({ name: n ? `${r.name}${i}` : r.name, off: base + i * step + r.off, size: r.size, fields: own(r.name) }); return l; };
    const block = (name: string, at: number, regs: Reg[]) => { if (regs.length && at > 0) per.push({ name: `${g.name}_${name}`, base: g.base + at, size: Math.max(...regs.map((r) => r.off + r.size)), regs }); };
    const host = num('USB_OTG_HOST_BASE'), dev = num('USB_OTG_DEVICE_BASE'), ep = num('USB_OTG_EP_REG_SIZE'), ch = num('USB_OTG_HOST_CHANNEL_SIZE');
    block('HOST', host, [...list('USB_OTG_HostTypeDef', 0), { name: 'HPRT', off: num('USB_OTG_HOST_PORT_BASE') - host, size: 4, fields: own('HPRT') }, ...list('USB_OTG_HostChannelTypeDef', num('USB_OTG_HOST_CHANNEL_BASE') - host, chans, ch)]);
    block('DEVICE', dev, [...list('USB_OTG_DeviceTypeDef', 0), ...list('USB_OTG_INEndpointTypeDef', num('USB_OTG_IN_ENDPOINT_BASE') - dev, ins, ep), ...list('USB_OTG_OUTEndpointTypeDef', num('USB_OTG_OUT_ENDPOINT_BASE') - dev, outs, ep)]);
    block('PWRCLK', num('USB_OTG_PCGCCTL_BASE'), [{ name: 'PCGCCTL', off: 0, size: 4, fields: own('PCGCCTL') }]);
    block('FIFO', num('USB_OTG_FIFO_BASE'), Array.from({ length: Math.max(ins, chans) }, (_, i) => ({ name: `DFIFO${i}`, off: i * num('USB_OTG_FIFO_SIZE'), size: 4, fields: [] })));
  }
  // Memory among the peripherals or where they are looked for (core-coupled, SRAM2, backup SRAM, CAN message RAM, USB
  // packet memory): what the program reads or writes there is data. Size: the one the header gives (_SIZE, _SIZE_MAX,
  // _END, “(32 KB)” in its comment), else one that holds every part of the family (registers stay registers)
  const ram: [number, number][] = [];
  for (const [n] of def) {
    const m = /^((?:D\d_)?(?:SRAM\d?[AB]?|CCMDATARAM|CCMSRAM|AXISRAM|AHBSRAM|BKPSRAM|SEQSRAM|SRAMCAN)|USB(?:\d|_DRD)?_PMAADDR)(?:_BASE)?(_NS)?$/.exec(n); if (!m || (!/_BASE/.test(n) && !/PMAADDR/.test(n))) continue;
    const b = num(n); if (!(b >= 0x10000000 && b < 0x20000000) && !(b >= 0x40000000 && b < 0x60000000)) continue;
    const s = m[2] ?? '', end = num(`${m[1]}_END${s}`), said = new RegExp(`^#define\\s+${n}\\s[^\\n]*?\\((?:up to\\s*)?(\\d+)\\s*K[Bb]`, 'm').exec(src);
    const size = num(`${m[1]}_SIZE${s}`) || num(`${m[1]}_SIZE_MAX`) || (end > b ? end - b + 1 : 0) || (said ? Number(said[1]) * 1024 : 0) || (/DRD_PMA/.test(n) ? 0x800 : /PMA/.test(n) ? 0x400 : /SRAMCAN/.test(n) ? 0x2800 : b < 0x20000000 ? 0x10000 : 0x1000);
    if (!ram.some(([x]) => x === b)) ram.push([b, size]);
  }
  const irq = new Map([...clean.matchAll(/^\s*(\w+)_IRQn\s*=\s*(\d+)\s*,?/gm)].map((m) => [Number(m[2]), m[1]]));
  // Read-only areas written in the factory: identifier, flash size, package, calibration
  const area = (name: string, base: number, regs: [string, number, number][]) => { if (base > 0) per.push({ name, base, size: Math.max(...regs.map(([, o, n]) => o + n)), regs: regs.map(([n, o, z]) => ({ name: n, off: o, size: z, fields: [] })) }); };
  area('UID', ev(def.get('UID_BASE') ?? 'NaN'), [['ID0', 0, 4], ['ID1', 4, 4], ['ID2', 8, 4]]); area('FLASHSIZE', ev(def.get('FLASHSIZE_BASE') ?? 'NaN'), [['SIZE', 0, 2]]); area('PACKAGE', ev(def.get('PACKAGE_BASE') ?? 'NaN'), [['TYPE', 0, 2]]);
  const cal = CAL[id]; if (cal) { const lo = Math.min(...cal); area('CALIBRATION', lo, (['TS_CAL1', 'TS_CAL2', 'VREFINT_CAL'] as const).map((n, i) => [n, cal[i] - lo, 2])); }
  per.sort((a, b) => a.base - b.base);
  chips.push({ id: id.replace(/x+$/, '').replace(/x[a-z]$/, ''), title: `ST ${ST[id] ?? id}`, cpu: 'arm', per, irq, ...(ram.length ? { ram: ram.sort((a, b) => a[0] - b[0]) } : {}) });
}

// ── AVR ──
const AVR: [string, string, string, string?][] = [
  ['atmega328p', 'Microchip ATmega328P (Arduino Uno, Nano)', 'iom328p'], ['atmega328pb', 'Microchip ATmega328PB', 'iom328pb'], ['atmega2560', 'Microchip ATmega2560/1280/640 (Arduino Mega)', 'iomxx0_1', 'ATmega2560'], ['atmega32u4', 'Microchip ATmega32U4/16U4 (Arduino Leonardo, Micro)', 'iom32u4'], ['atmega1284p', 'Microchip ATmega1284P', 'iom1284p'], ['atmega644', 'Microchip ATmega164/324/644', 'iomxx4', 'ATmega644'], ['atmega168', 'Microchip ATmega48/88/168', 'iomx8', 'ATmega168'], ['atmega8', 'Microchip ATmega8', 'iom8'], ['atmega16', 'Microchip ATmega16', 'iom16'], ['atmega32', 'Microchip ATmega32', 'iom32'], ['atmega128', 'Microchip ATmega128', 'iom128'], ['atmega162', 'Microchip ATmega162', 'iom162'], ['atmega169p', 'Microchip ATmega169P (LCD)', 'iom169p'], ['atmega8515', 'Microchip ATmega8515', 'iom8515'], ['atmega8535', 'Microchip ATmega8535', 'iom8535'], ['atmega128rfa1', 'Microchip ATmega128RFA1 (2.4 GHz radio)', 'iom128rfa1'],
  ['attiny85', 'Microchip ATtiny25/45/85 (Digispark)', 'iotnx5', 'ATtiny85'], ['attiny84', 'Microchip ATtiny24/44/84', 'iotnx4', 'ATtiny84'], ['attiny861', 'Microchip ATtiny261/461/861', 'iotnx61', 'ATtiny861'], ['attiny13a', 'Microchip ATtiny13A', 'iotn13a'], ['attiny2313', 'Microchip ATtiny2313', 'iotn2313'], ['attiny4313', 'Microchip ATtiny4313', 'iotn4313'], ['attiny1634', 'Microchip ATtiny1634', 'iotn1634'], ['attiny88', 'Microchip ATtiny48/88', 'iotn88'], ['attiny10', 'Microchip ATtiny4/5/9/10', 'iotn10'], ['at90usb1286', 'Microchip AT90USB646/1286 (Teensy++ 2)', 'iousbxx6_7', 'AT90USB1286'], ['at90usb162', 'Microchip AT90USB82/162', 'iousbxx2', 'AT90USB162'],
  ['atmega4809', 'Microchip ATmega4809 (Arduino Nano Every)', 'iom4809'], ['attiny1614', 'Microchip ATtiny 1-series (ATtiny1614)', 'iotn1614'], ['attiny3217', 'Microchip ATtiny 1-series (ATtiny3217)', 'iotn3217'], ['avr128da48', 'Microchip AVR128DA', 'ioavr128da48'], ['avr128db48', 'Microchip AVR128DB', 'ioavr128db48'], ['avr64dd32', 'Microchip AVR64DD', 'ioavr64dd32'], ['avr64ea48', 'Microchip AVR64EA', 'ioavr64ea48'], ['atxmega128a1', 'Microchip ATxmega128A1', 'iox128a1'], ['atxmega256a3bu', 'Microchip ATxmega256A3BU', 'iox256a3bu'], ['atxmega32e5', 'Microchip ATxmega32E5', 'iox32e5'],
];
/** Registers of the classic AVR are a flat list: the module each one belongs to, from its name. */
const MODULE: [RegExp, string][] = [[/^(?:PORT|DDR|PIN)([A-L])$/, 'PORT$1'], [/^(?:UDR|UBRR|UCSR|UMSEL)(\d?)/, 'USART$1'], [/^PLL/, 'PLL'], [/^(?:TCCR|TCNT|OCR|ICR|TIMSK|TIFR|DT)(\d)|^TC(\d)/, 'TC$1'], [/^(?:E?TIMSK|E?TIFR|GTCCR|ASSR|SFIOR)/, 'TC'], [/^AD|^DIDR[02]$/, 'ADC'], [/^AC|^DIDR1$/, 'AC'], [/^SP[CSD]R/, 'SPI'], [/^TW/, 'TWI'], [/^EE/, 'EEPROM'], [/^WDT/, 'WDT'], [/^(?:EICR|EIMSK|EIFR|PCICR|PCIFR|PCMSK|GICR|GIFR|GIMSK)/, 'EXTINT'], [/^USI/, 'USI'], [/^LCD/, 'LCD'], [/^(?:U[DEHP][A-Z]|OTG|USB|UHW|UPOE)/, 'USB'], [/^(?:AES|TRX|PHY|CC_|RF_|VREG|XOSC|IRQ_|PART|VERSION|MAN_|SHORT|PAN_|IEEE|XAH|CSMA|TST|ANT|BATMON|RX_|FTN|SC[A-Z0-9])/, 'RADIO']];
/** Registers close to each other make one block; a module spread over the map gives several blocks of the same name. */
function spread(per: Chip['per'], name: string, l: Flat[], gap = 6): void {
  l.sort((p, q) => p.addr - q.addr || q.size - p.size);
  let run: Flat[] = []; const flush = () => { if (!run.length) return; const lo = run[0].addr; per.push({ name, base: lo, size: Math.max(...run.map((x) => x.addr + x.size)) - lo, regs: run.map((x) => ({ name: x.name, off: x.addr - lo, size: x.size, fields: x.fields.sort((p, q) => p.lsb - q.lsb) })) }); run = []; };
  for (const x of l) { if (run.length && x.addr - Math.max(...run.map((y) => y.addr + y.size)) > gap) flush(); run.push(x); }
  flush();
}
interface Flat { name: string; addr: number; size: number; fields: SvdField[] }
const SREG: SvdField[] = [...'CZNVSHTI'].map((name, lsb) => ({ name, lsb, width: 1 }));
for (const [id, title, file, macro] of AVR) {
  let src = ''; try { src = readFileSync(`${avrDir}/${file}.h`, 'latin1').replace(/\r/g, ''); } catch { console.log('missing', file); continue; }
  // Conditional parts: only those of the device
  const on: boolean[] = [], keep: string[] = [], taken: boolean[] = [], defs = new Set(macro ? [`__AVR_${macro}__`] : []), cond = (c: string) => { const m = [...c.matchAll(/(!?)\s*defined\s*\(?\s*(\w+)\s*\)?/g)]; if (!m.length) return false; const v = m.map((x) => defs.has(x[2]) !== (x[1] === '!')); return /&&/.test(c) ? v.every(Boolean) : v.some(Boolean); };
  for (const l of src.split('\n')) { const m = /^\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b(.*)$/.exec(l); if (m) { if (m[1] === 'endif') { on.pop(); taken.pop(); } else if (m[1] === 'else') { on[on.length - 1] = !taken[taken.length - 1]; } else if (m[1] === 'elif') { const v = !taken[taken.length - 1] && cond(m[2]); on[on.length - 1] = v; if (v) taken[taken.length - 1] = true; } else { const w = /\w+/.exec(m[2])?.[0] ?? '', v = m[1] === 'ifdef' ? defs.has(w) : m[1] === 'ifndef' ? !defs.has(w) : cond(m[2]); on.push(v); taken.push(v); } continue; } if (on.every(Boolean)) { keep.push(l); const d = /^\s*#\s*define\s+(\w+)/.exec(l); if (d) defs.add(d[1]); } }
  const text = keep.join('\n'), per: Chip['per'] = [], irq = new Map<number, string>();
  for (const m of text.matchAll(/^\s*#define\s+(\w+)_vect_num\s+(\d+)/gm)) irq.set(Number(m[2]), m[1]); if (!irq.size) for (const m of text.matchAll(/^\s*#define\s+(\w+)_vect\s+_VECTOR\s*\(\s*(\d+)\s*\)/gm)) if (!irq.has(Number(m[2]))) irq.set(Number(m[2]), m[1]);
  if (/_struct\s*\{/.test(text)) {
    // Recent families: one structure per module, instances at fixed addresses
    const types = new Map<string, { regs: Reg[]; size: number }>(), bits = new Map<string, SvdField[]>(); let sec = '';
    for (const l of text.split('\n')) { const c = /^\/\*\s*(\w+)\.(\w+)\s+bit masks/.exec(l); if (c) { sec = `${c[1]}.${c[2]}`; bits.set(sec, bits.get(sec) ?? []); continue; } const g = /^#define\s+(\w+)_(bm|gm)\s+\(?(0[xX][0-9A-Fa-f]+)/.exec(l); if (g && sec) { const v = parseInt(g[3], 16), lsb = v ? Math.log2(v & -v) : 0, name = g[1].replace(new RegExp(`^${sec.split('.')[0]}_`), ''), b = bits.get(sec)!; if (v && !b.some((x) => x.lsb === lsb)) b.push({ name, lsb, width: Math.round(Math.log2(v / 2 ** lsb + 1)) }); } }
    for (const m of text.matchAll(/typedef struct \w+\s*\{([\s\S]*?)\}\s*(\w+);/g)) { const regs: Reg[] = []; let at = 0; const body = m[1].replace(/\/\*[\s\S]*?\*\//g, ''), ty = m[2].replace(/_t$/, ''); for (const x of body.split(';').map((y) => y.trim()).filter(Boolean)) { const w = /^_(D?)WORDREGISTER\((\w+)\)$/.exec(x), r = /^register(8|16|32)_t\s+(\w+)(?:\[(\w+)\])?$/.exec(x), inner = /^(\w+)\s+(\w+)$/.exec(x); const z = w ? (w[1] ? 4 : 2) : r ? Number(r[1]) / 8 : 0, name = w ? w[2] : r?.[2] ?? '', n = r?.[3] ? Number(r[3]) : 1; if (z) { if (!/^reserved/i.test(name)) for (let i = 0; i < n; i++) regs.push({ name: n > 1 ? `${name}${i}` : name, off: at + i * z, size: z, fields: bits.get(`${ty}.${name}`) ?? [] }); at += z * n; } else if (inner && types.has(inner[1])) { const t = types.get(inner[1])!; for (const q of t.regs) regs.push({ ...q, name: `${inner[2]}.${q.name}`, off: at + q.off }); at += t.size; } } types.set(m[2], { regs, size: at }); }
    for (const m of text.matchAll(/typedef union \w+\s*\{([\s\S]*?)\}\s*(\w+);/g)) { const l = [...m[1].matchAll(/(\w+_t)\s+(\w+);/g)].filter((x) => types.has(x[1])); if (l[0]) { const t = types.get(l[0][1])!; types.set(m[2], t); } }
    for (const m of text.matchAll(/^#define\s+(\w+)\s+\(\*\((\w+) \*\)\s*(0x[0-9A-Fa-f]+)\)/gm)) { const t = types.get(m[2]); if (t) per.push({ name: m[1], base: parseInt(m[3], 16), size: t.size, regs: t.regs }); }
  } else {
    const by = new Map<string, Flat[]>(), at = new Map<number, Flat>(), named = new Map<string, Flat>(), after = new Map<string, Flat>(), plain = (s: string) => s.replace(/\/\*|\*\//g, '').trim().replace(/\s+/g, ' ').toLowerCase(); let cur: Flat | null = null, note = '', apart = 0, many = 0;
    const REG = /^\s*#\s*define\s+(\w+)\s+_SFR_(IO|MEM)(8|16)\s*\(\s*(0[xX][0-9A-Fa-f]+|\d+)\s*\)/, BIT = /^\s*#\s*define\s+([A-Za-z]\w*)\s+(\d{1,2})\s*(?:\/\*.*)?$/;
    // Older headers list the registers first and the bits afterwards, under a comment that names or describes the register
    for (const l of text.split('\n')) { if (REG.test(l)) many = 0; else if (BIT.test(l)) apart = Math.max(apart, ++many); }
    for (const l of text.split('\n')) {
      const r = REG.exec(l), b = BIT.exec(l);
      if (r) {
        const addr = Number(r[4]) + (r[2] === 'IO' ? 0x20 : 0), size = Number(r[3]) / 8, had = at.get(addr); if (had && had.size >= size) { named.set(r[1], had); cur = had; if (note) after.set(note, had); note = ''; continue; }
        cur = { name: r[1], addr, size, fields: [] }; at.set(addr, cur); named.set(r[1], cur); if (note) after.set(note, cur); note = '';
        const k = MODULE.find(([re, n]) => (n !== 'RADIO' || id === 'atmega128rfa1') && re.test(r[1])), g = k?.[0].exec(r[1]), mod = k ? k[1].replace('$1', g![1] ?? g![2] ?? '') : 'CPU'; (by.get(mod) ?? by.set(mod, []).get(mod)!).push(cur);
      } else if (b) { if (cur && Number(b[2]) < cur.size * 8 && !/_vect|SIZE|END|START|^E2|^FUSE|^SPM_|_PAGE/i.test(b[1]) && !cur.fields.some((x) => x.lsb === Number(b[2]))) cur.fields.push({ name: b[1], lsb: Number(b[2]), width: 1 }); }
      else if (/^\s*#\s*define\s+\w+\s+_VECTOR/.test(l)) cur = null;
      else if (/^\s*#\s*define\s+[A-Z]\w*\s+[A-Z]\w*\s*(?:\/\*.*)?$/.test(l)) { const [, x, y] = /define\s+(\w+)\s+(\w+)/.exec(l)!, f = named.get(y); if (f && !named.has(x)) named.set(x, f); }
      else if (/^\s*\/\*/.test(l) && !/reserved/i.test(l)) { note = plain(l); if (apart > 40) { const w = [...l.matchAll(/\b[A-Z][A-Z0-9]{2,}\b/g)].map((x) => named.get(x[0])).filter(Boolean); cur = /generic/i.test(l) ? null : w[w.length - 1] ?? after.get(note) ?? null; } }
    }
    for (const [name, l] of by) spread(per, name, l);
  }
  // Stack pointer and status register, defined apart for the whole family
  const io = /_struct\s*\{/.test(text) ? 0 : 0x20; if (!per.some((p) => p.regs.some((r) => r.name === 'SREG'))) { const l = [{ name: 'SPL', addr: io + 0x3d, size: 1, fields: [] }, { name: 'SPH', addr: io + 0x3e, size: 1, fields: [] }, { name: 'SREG', addr: io + 0x3f, size: 1, fields: SREG }]; if (!io) for (const m of text.matchAll(/^#define\s+(CCP|RAMP[DXYZ]|EIND)\s+_SFR_MEM8\((0x[0-9A-Fa-f]+)\)/gm)) l.push({ name: m[1], addr: Number(m[2]), size: 1, fields: [] }); spread(per, 'CPU', l.filter((x) => !per.some((p) => p.name === 'CPU' && p.regs.some((r) => r.name === x.name)))); }
  per.sort((a, b) => a.base - b.base); if (!per.length) { console.log('nothing read in', file); continue; }
  chips.push({ id, title, cpu: 'avr', per, irq });
}

// ── MSP430 ──
const MSP: [string, string][] = [['msp430g2553', 'TI MSP430G2x53 (LaunchPad)'], ['msp430g2231', 'TI MSP430G2x31'], ['msp430f149', 'TI MSP430F14x'], ['msp430f1611', 'TI MSP430F161x (Tmote Sky)'], ['msp430f2274', 'TI MSP430F22x4 (eZ430)'], ['msp430f2617', 'TI MSP430F261x'], ['msp430f5529', 'TI MSP430F552x (LaunchPad)'], ['msp430f6659', 'TI MSP430F665x'], ['msp430fr2355', 'TI MSP430FR235x'], ['msp430fr2433', 'TI MSP430FR243x'], ['msp430fr4133', 'TI MSP430FR413x'], ['msp430fr5969', 'TI MSP430FR596x'], ['msp430fr5994', 'TI MSP430FR599x'], ['msp430fr6989', 'TI MSP430FR698x'], ['cc430f6137', 'TI CC430F613x (sub-GHz radio)']];
for (const [id, title] of MSP) {
  const db = `${mspDir}/targetdb`, dev = parseXml(readFileSync(`${db}/devices/${id.toUpperCase()}.xml`, 'utf8'), 400_000), per: Chip['per'] = [], irq = new Map<number, string>(), seen = new Set<string>(), mods = new Map<string, Flat[]>();
  const walk = (n: any): any[] => [n, ...n.children.flatMap(walk)];
  for (const i of walk(dev).filter((n) => n.name === 'instance' && /Modules\/msp430\//.test(n.attrs.href ?? ''))) {
    if (seen.has(i.attrs.href + i.attrs.baseaddr)) continue; seen.add(i.attrs.href + i.attrs.baseaddr);
    const mod = walk(parseXml(readFileSync(`${db}/devices/${i.attrs.href}`, 'utf8'), 400_000)).find((n) => n.name === 'module'); if (!mod) continue;
    const b0 = Number(i.attrs.baseaddr) || 0, l: Flat[] = childrenOf(mod, 'register').map((r: any) => ({ name: String(r.attrs.acronym ?? r.attrs.id).replace(/_{2,}.*$/, ''), addr: b0 + Number(String(r.attrs.offset).trim()), size: Math.max(1, Number(r.attrs.width) / 8), fields: childrenOf(r, 'bitfield').map((f: any) => ({ name: f.attrs.id, lsb: Math.min(Number(f.attrs.begin), Number(f.attrs.end)), width: Math.abs(Number(f.attrs.begin) - Number(f.attrs.end)) + 1 })).filter((f: SvdField) => f.lsb >= 0) })).filter((r: any) => Number.isFinite(r.addr));
    const name = String(i.attrs.id ?? mod.attrs.id).trim().replace(/\s*\(.*$/, '').replace(/[\s_]{2,}.*$/, '').replace(/\s+/g, '_'), all = mods.get(name) ?? mods.set(name, []).get(name)!;
    for (const x of l) {
      // The same register described once per operating mode (UART, SPI, I2C): one entry, with both names of a bit that has two
      const e = all.find((y) => y.addr === x.addr && y.size === x.size); if (!e) { all.push(x); continue; }
      for (const q of x.fields) { const w = e.fields.find((y) => y.lsb === q.lsb && y.width === q.width); if (w) { if (!w.name.split('/').includes(q.name)) w.name += `/${q.name}`; } else if (!e.fields.some((y) => y.lsb < q.lsb + q.width && q.lsb < y.lsb + y.width)) e.fields.push(q); }
    }
  }
  for (const [name, l] of mods) {
    // A 16-bit register without fields takes those of its two halves
    for (const x of l) if (x.size === 2 && !x.fields.length) for (const y of l) if (y.size === 1 && (y.addr === x.addr || y.addr === x.addr + 1)) for (const q of y.fields) x.fields.push({ ...q, lsb: q.lsb + 8 * (y.addr - x.addr) });
    if (name) spread(per, name, l);
  }
  // Interrupts numbered from 0xFF80, whatever the size of the table
  for (const m of readFileSync(`${mspDir}/include/${id}.h`, 'latin1').matchAll(/^#define\s+(\w+)_VECTOR\s+\([^)]*\)\s*\/\*\s*(0xFF[0-9A-Fa-f]{2})/gm)) irq.set((parseInt(m[2], 16) - 0xff80) / 2, m[1]);
  per.sort((a, b) => a.base - b.base); chips.push({ id, title, cpu: 'msp430', per, irq });
}

// ── PIC ──
const PIC: [string, string, string][] = [
  ['PIC10-12Fxxx', 'PIC10F322', 'PIC10F320/322'], ['PIC10-12Fxxx', 'PIC12F509', 'PIC12F508/509'], ['PIC10-12Fxxx', 'PIC12F675', 'PIC12F629/675'], ['PIC10-12Fxxx', 'PIC12F683', 'PIC12F683'],
  ['PIC16Fxxx', 'PIC16F84A', 'PIC16F84A'], ['PIC16Fxxx', 'PIC16F628A', 'PIC16F627A/628A/648A'], ['PIC16Fxxx', 'PIC16F676', 'PIC16F630/676'], ['PIC16Fxxx', 'PIC16F684', 'PIC16F684'], ['PIC16Fxxx', 'PIC16F690', 'PIC16F631 to 690'], ['PIC16Fxxx', 'PIC16F88', 'PIC16F87/88'], ['PIC16Fxxx', 'PIC16F877A', 'PIC16F873A/874A/876A/877A'], ['PIC16Fxxx', 'PIC16F887', 'PIC16F882 to 887'], ['PIC16Fxxx', 'PIC16F77', 'PIC16F73/74/76/77'], ['PIC16Fxxx', 'PIC16F727', 'PIC16F720 to 727'],
  ['PIC12-16F1xxx', 'PIC12F1840', 'PIC12F1822/1840'], ['PIC12-16F1xxx', 'PIC16F1459', 'PIC16F1454/1455/1459 (USB)'], ['PIC12-16F1xxx', 'PIC16F1509', 'PIC16F1503 to 1509'], ['PIC12-16F1xxx', 'PIC16F1619', 'PIC16F1613 to 1619'], ['PIC12-16F1xxx', 'PIC16F1719', 'PIC16F1703 to 1719'], ['PIC12-16F1xxx', 'PIC16F1789', 'PIC16F1782 to 1789'], ['PIC12-16F1xxx', 'PIC16F1829', 'PIC16F1823 to 1829'], ['PIC12-16F1xxx', 'PIC16F1847', 'PIC16F1826/1827/1847'], ['PIC12-16F1xxx', 'PIC16F1939', 'PIC16F1933 to 1939'],
  ['PIC16F1xxxx', 'PIC16F15376', 'PIC16F153xx'], ['PIC16F1xxxx', 'PIC16F18346', 'PIC16F183xx'], ['PIC16F1xxxx', 'PIC16F18877', 'PIC16F188xx'], ['PIC16F1xxxx', 'PIC16F18446', 'PIC16F184xx'],
  ['PIC18Fxxxx', 'PIC18F452', 'PIC18F242/252/442/452'], ['PIC18Fxxxx', 'PIC18F1320', 'PIC18F1220/1320'], ['PIC18Fxxxx', 'PIC18F4520', 'PIC18F2420/2520/4420/4520'], ['PIC18Fxxxx', 'PIC18F4550', 'PIC18F2455/2550/4455/4550 (USB)'], ['PIC18Fxxxx', 'PIC18F4580', 'PIC18F2480/2580/4480/4580 (CAN)'], ['PIC18Fxxxx', 'PIC18F4620', 'PIC18F2525/2620/4525/4620'], ['PIC18Fxxxx', 'PIC18F8722', 'PIC18F6527 to 8722'],
  ['PIC18F-K', 'PIC18F14K50', 'PIC18F13K50/14K50 (USB)'], ['PIC18F-K', 'PIC18F14K22', 'PIC18F13K22/14K22'], ['PIC18F-K', 'PIC18F46K20', 'PIC18F2xK20/4xK20'], ['PIC18F-K', 'PIC18F46K22', 'PIC18F2xK22/4xK22'], ['PIC18F-K', 'PIC18F45K50', 'PIC18F2xK50/45K50 (USB)'], ['PIC18F-K', 'PIC18F46K80', 'PIC18F2xK80/4xK80 (CAN)'], ['PIC18F-K', 'PIC18F87K22', 'PIC18F6xK22/8xK22'], ['PIC18F-K', 'PIC18F47K40', 'PIC18F2xK40/4xK40'], ['PIC18F-K', 'PIC18F57K42', 'PIC18F2xK42 to 5xK42'],
  ['PIC18F-J', 'PIC18F46J50', 'PIC18F24J50 to 46J50 (USB)'], ['PIC18F-J', 'PIC18F87J50', 'PIC18F6xJ50/8xJ50 (USB)'], ['PIC18F-J', 'PIC18F97J60', 'PIC18F66J60 to 97J60 (Ethernet)'], ['PIC18F-J', 'PIC18F47J53', 'PIC18F26J53 to 47J53 (USB)'], ['PIC18F-Q', 'PIC18F47Q10', 'PIC18F2xQ10/4xQ10'], ['PIC18F-Q', 'PIC18F57Q43', 'PIC18F2xQ43 to 5xQ43'], ['PIC18F-Q', 'PIC18F57Q84', 'PIC18F2xQ84 to 5xQ84 (CAN FD)'],
  ['PIC24F-GA-GB', 'PIC24FJ64GA004', 'PIC24FJ16GA002 to 64GA004'], ['PIC24F-GA-GB', 'PIC24FJ128GA010', 'PIC24FJ64GA006 to 128GA010'], ['PIC24F-GA-GB', 'PIC24FJ64GB004', 'PIC24FJ32GB002 to 64GB004 (USB)'], ['PIC24F-GA-GB', 'PIC24FJ256GB110', 'PIC24FJ64GB106 to 256GB110 (USB)'], ['PIC24F-GA-GB', 'PIC24FJ128GB204', 'PIC24FJ64GA202 to 128GB204'], ['PIC24F-GA-GB', 'PIC24FJ256GA705', 'PIC24FJ64GA702 to 256GA705'], ['PIC24F-GA-GB', 'PIC24FJ1024GB610', 'PIC24FJ128GA606 to 1024GB610'],
  ['PIC24F-KA-KL-KM', 'PIC24FV32KA304', 'PIC24F16KA301 to FV32KA304'], ['dsPIC33CK-MP', 'DSPIC33CK256MP508', 'dsPIC33CK32MP102 to 256MP508'],
  ['dsPIC30F', 'DSPIC30F2010', 'dsPIC30F2010'], ['dsPIC30F', 'DSPIC30F4011', 'dsPIC30F3010 to 4012 (motor control)'], ['dsPIC30F', 'DSPIC30F4013', 'dsPIC30F3014/4013'], ['dsPIC30F', 'DSPIC30F6014A', 'dsPIC30F5011 to 6014A'], ['dsPIC30F', 'DSPIC30F6010A', 'dsPIC30F5015 to 6015 (motor control)'],
  ['dsPIC33F-GP-MC', 'DSPIC33FJ128GP804', 'dsPIC33FJ32GP302 to 128GP804'], ['dsPIC33F-GP-MC', 'DSPIC33FJ128MC804', 'dsPIC33FJ32MC302 to 128MC804 (motor control)'], ['dsPIC33F-GP-MC', 'DSPIC33FJ256GP710A', 'dsPIC33FJ64GP206 to 256GP710A'], ['dsPIC33F-GP-MC', 'DSPIC33FJ256MC710A', 'dsPIC33FJ64MC506 to 256MC710A (motor control)'], ['dsPIC33F-GS', 'DSPIC33FJ16GS504', 'dsPIC33FJ06GS101 to 16GS504 (power supplies)'], ['dsPIC33F-GS', 'DSPIC33FJ64GS610', 'dsPIC33FJ32GS406 to 64GS610 (power supplies)'], ['dsPIC33F-GP-MC', 'PIC24HJ128GP504', 'PIC24HJ32GP302 to 128GP504'], ['dsPIC33F-GP-MC', 'PIC24HJ256GP610A', 'PIC24HJ64GP206 to 256GP610A'],
  ['dsPIC33E-GM-GP-MC-GU-MU', 'DSPIC33EP512MU814', 'dsPIC33EP256MU806 to 512MU814 (USB)'], ['dsPIC33E-GM-GP-MC-GU-MU', 'DSPIC33EP512MC506', 'dsPIC33EP32MC202 to 512MC506'], ['dsPIC33E-GM-GP-MC-GU-MU', 'DSPIC33EP512GM710', 'dsPIC33EP128GM304 to 512GM710'], ['dsPIC33E-GM-GP-MC-GU-MU', 'PIC24EP512GU814', 'PIC24EP256GU810 to 512GU814 (USB)'],
  ['PIC32MM-GPL-0XX', 'PIC32MM0064GPL036', 'PIC32MM0016GPL020 to 0064GPL036'], ['PIC32MM-GPM-0XX', 'PIC32MM0256GPM064', 'PIC32MM0064GPM028 to 0256GPM064'], ['PIC32MX', 'PIC32MX795F512L', 'PIC32MX534 to 795 (USB, Ethernet, CAN)'], ['PIC32MX', 'PIC32MX270F256D', 'PIC32MX1xx/2xx'], ['PIC32MX', 'PIC32MX360F512L', 'PIC32MX320 to 360'], ['PIC32MX', 'PIC32MX460F512L', 'PIC32MX420 to 460 (USB)'], ['PIC32MX', 'PIC32MX470F512L', 'PIC32MX330 to 470 (USB)'], ['PIC32MX', 'PIC32MX570F512L', 'PIC32MX530 to 570'], ['PIC32MZ-EF', 'PIC32MZ2048EFM144', 'PIC32MZ EF'], ['PIC32MK-GP', 'PIC32MK1024GPK100', 'PIC32MK GP'],
];
/** Module a register of the 8 and 16-bit families belongs to, from its name. */
const PICMOD: [RegExp, string][] = [
  [/^(?:W\d+|WREG\w*|BSR\w*|FSR\w*|INDF\w*|PCL(?:AT[HU])?|PC[HLU]|STATUS\w*|STKPTR|TOS[HLU]?|TBLPTR\w*|TABLAT|PROD[HL]|(?:PRE|POST|PLUS)\w*\d|SR|SPLIM|ACC[AB]\w*|TBLPAG|PSVPAG|DS[RW]PAG|RCOUNT|DCOUNT|DOSTART\w*|DOEND\w*|CORCON|MODCON|[XY]MOD\w+|XBREV|DISICNT|MSTRPR|SHADCON|CTXTSTAT)$/, 'CPU'],
  [/^(?:PORT|TRIS|LAT|ANSEL|ANS|WPU|ODC|ODCON|SLRCON|INLVL|CN(?:CON|EN|STAT|PU|PD|F)|IOC)([A-K])[FNP01]?$/, 'PORT$1'], [/^(?:GPIO|TRISIO|IOC\w*|WPU\w*|ANSELH?|OPTION\w*|TRISGPIO)$/, 'GPIO'], [/^(?:CN(?:EN|PU|PD)\d)$/, 'CHANGE_NOTIFICATION'],
  [/^R?PCON\d?$|^RCON\d?$/, 'RESET'], [/^(?:RTC|ALRM|RCFG|ALCFG|TIME|DATE|ALMTIME|ALMDATE)\w*$/, 'RTCC'], [/^PMD\d[LH]?$/, 'MODULE_DISABLE'], [/^ADC(\d)BUF\w+$/, 'ADC$1'], [/^DCI\w*$|^[RT]SCON$|^[RT]XBUF\d$/, 'DCI'], [/^SSRAM$/, 'DMA'],
  [/^U1(?:OTG\w*|PWRC|E?I[RE]|STAT|CON|ADDR|BDTP\d?|FRM[HL]|TOK|SOF|CNFG\d|EP\d+|PWM\w*)$|^U(?:CON|CFG|STAT|ADDR|E?I[RE]|FRM[HL]?|EP\d+)$/, 'USB'], [/^U(\d)\w*$/, 'UART$1'], [/^(?:TX|RC|BAUD)\w*?(\d)?(?:STA|CON|REG|CTL)?\d?$|^SPBRG\w?(\d)?$|^SP\dBRG\w*$/, 'EUSART$1'],
  [/^T(?:MR)?(\d+)(?:HLD|H|L|CON\d?|GCON|GATE|CLK\w*|HLT|RST|TMR|PR)?$/, 'TIMER$1'], [/^PR(\d+)$/, 'TIMER$1'], [/^(?:E?CCP|CCPR?)(\d+)\w*$/, 'CCP$1'], [/^(?:PSTR|ECCP|PWM)(\d*)\w*$/, 'PWM$1'], [/^P(\d)?(?:TCON|TMR|TPER|SECMP|WM\w+|DTCON\d|OVDCON|DC\d|FLT\w+)\w*$|^(?:PTCON\d?|PTPER|SEVTCMP|MDC|STCON\d?|STPER|SSEVTCMP|CHOP|PWMCON\d|IOCON\d|FCLCON\d|PDC\d|PHASE\d|DTR\d|ALTDTR\d|SDC\d|SPHASE\d|TRIG\d|TRGCON\d|LEBCON\d|LEBDLY\d|AUXCON\d|PWMCAP\d|DC\d|DTCON\d|FLTACON|FLTBCON|OVDCON|PTMR)$/, 'PWM'],
  [/^SSP(\d)?(?:BUF|CON|STAT|ADD|MSK)\w*$/, 'MSSP$1'], [/^SPI(\d)\w*$/, 'SPI$1'], [/^I2C(\d)\w*$/, 'I2C$1'], [/^IC(\d+)\w*$/, 'IC$1'], [/^OC(\d+)\w*$/, 'OC$1'], [/^AD(\d)?\w*$/, 'ADC$1'], [/^DMA\w*$|^DSADR\w*$/, 'DMA'], [/^RP(?:INR|OR)\d+$|PPS\w*$/, 'PPS'],
  [/^(?:EE\w*|NVM\w*|PM(?:ADR|DAT)\w*|PMCON[12])$/, 'NVM'], [/^PM\w*$|^PAD\w*$/, 'PMP'], [/^(?:INTCON\d?|PI[ER]\d+|IPR\d+|IFS\d+|IEC\d+|IPC\d+|INTTREG|IVT\w*)$/, 'INTERRUPT'], [/^(?:OSC\w*|CLK\w*|PLL\w*|ACLK\w*|REFO\w*|ACTCON)$/, 'OSCILLATOR'], [/^WDT\w*$/, 'WATCHDOG'],
  [/^(?:CM\w*|CVR\w*|C\dCON\w*)$/, 'COMPARATOR'], [/^DAC\w*$/, 'DAC'], [/^FVR\w*$|^VREF\w*$/, 'VOLTAGE_REFERENCE'], [/^(?:HLVD|LVD)\w*$/, 'LOW_VOLTAGE_DETECT'], [/^CTMU\w*$/, 'CTMU'], [/^SPP\w*$/, 'SPP'], [/^CRC\w*$/, 'CRC'], [/^(?:QEI|POS|MAXCNT|VEL|INDX|INT1TMR|INT1HLD)(\d?)\w*$/, 'QEI'], [/^(?:CLC|CLCIN|CLCD)\w*$/, 'CLC'], [/^CWG\w*$/, 'CWG'], [/^NCO\w*$/, 'NCO'], [/^CRY\w*$/, 'CRYPTO'],
  [/^C(\d)\w+$/, 'CAN$1'], [/^(?:CAN|TXB|RXB|RXF|RXM|CIOCON|COMSTAT|BRGCON|ECAN|BSEL|BIE0|TXERR|RXERR|B\d|MSEL|SDFLC|RXFCON|RXFBCON|TXBIE)\w*$/, 'CAN'], [/^(?:EDATA|ERDPT|EWRPT|ERXST|ERXND|ERXRDPT|ERXWRPT|ETXST|ETXND|EDMA|ECON|ESTAT|EIR|EIE|EPKTCNT|ERXFCON|EPM|EHT|EFLOCON|EPAUS|MA|MI)\w*$/, 'ETHERNET'],
  [/^(PSMC\d|SMT\d|PID\d|AT\d|COG\d|TU16[AB]|LCD|PTG|SCAN|ZCD)\w*$/, '$1'], [/^BORCON$/, 'RESET'], [/^(?:VREGCON|CPUDOZE|HIDRVC|PRLOCK|ISRPR|SCANPR)$/, 'POWER_AND_SYSTEM'], [/^DS(?:CON|WAKE|GPR)\w*$/, 'DEEP_SLEEP'], [/^ANC(?:ON|FG)\d?$/, 'ADC'], [/^(?:ODCON|SLRCON|APFCON|CCDCON|CCD[NP][A-E])\d?$/, 'PORT_CONTROL'], [/^R([A-K])\dI2C$/, 'PORT$1'],
  [/^I2C\w+$/, 'I2C'], [/^OPA\w*$/, 'OPAMP'], [/^SRCON\d?$/, 'SR_LATCH'], [/^(?:ICD\w*|DEVSEL|BOOTREG|JDATA[HL])$/, 'DEBUG'], [/_SHAD$/, 'CPU'], [/^CCPTMRS\d?$/, 'CCP'], [/^(?:VRCON|REFCON\d)$/, 'VOLTAGE_REFERENCE'], [/^CPSCON\d$/, 'CAPACITIVE_SENSE'], [/^PSPCON$/, 'PARALLEL_SLAVE_PORT'], [/^STR(?:OUT|OV)\w*$/, 'PWM'], [/^M?D(?:\d?CON\d?|\d?SRC|\d?CAR[LH]?|CAR)$/, 'MODULATOR'], [/^TS(?:ATIME|ADATE)\w$/, 'RTCC'], [/^INT2(?:TMR|HLD)\w$/, 'QEI'], [/^D(?:CO|FLT)\w*$/, 'OSCILLATOR'], [/^RXADDR[HL]$/, 'PMP'],
];
const PIC32MOD: [RegExp, string][] = [
  [/^(?:T|TMR|PR)(\d)(?:CON)?$/, 'TMR$1'], [/^IC(\d)(?:CON|BUF)$/, 'IC$1'], [/^OC(\d)(?:CON|R|RS)$/, 'OC$1'], [/^U(\d)(?:MODE|STA|TXREG|RXREG|BRG)$/, 'UART$1'], [/^SPI(\d)\w+$/, 'SPI$1'], [/^I2C(\d)\w+$/, 'I2C$1'], [/^DCH(\d)\w+$/, 'DMA_CHANNEL$1'], [/^(?:DMA|DCRC)\w+$/, 'DMA'], [/^U1\w+$|^USB\w+$/, 'USB'],
  [/^CHE\w+$|^PRE(?:CON|STAT)$/, 'CACHE'], [/^BMX\w+$/, 'BUS_MATRIX'], [/^(?:INTCON|INTSTAT|IPTMR|TPTMR|IFS\d|IEC\d|IPC\d+|OFF\d+|PRISS)$/, 'INTERRUPT'], [/^NVM\w+$/, 'NVM'], [/^(?:RCON|RSWRST|RNMICON|PWRCON)$/, 'RESET'], [/^(?:OSC|REFO|SPLL|UPLL|PB\d|SLEW|CLK)\w*$/, 'OSCILLATOR'], [/^(?:CFG\w*|DEVID|SYSKEY)$/, 'SYSTEM'], [/^PMD\d$/, 'MODULE_DISABLE'],
  [/^AD(?:C|1)\w+$/, 'ADC'], [/^CVR\w+$/, 'VOLTAGE_REFERENCE'], [/^CM\d?(?:CON|STAT)$/, 'COMPARATOR'], [/^(?:ETH|EMAC)\w+$/, 'ETHERNET'], [/^C(\d)(?:CON|CFG|INT|VEC|TREC|FSTAT|RX|TX|TMR|FLT|FIFO)\w*$/, 'CAN$1'], [/^PM(?:CON|MODE|ADDR|DOUT|DIN|AEN|STAT|WADDR|RADDR|RDIN)$/, 'PMP'], [/^(?:RTC|ALRM)\w+$/, 'RTCC'], [/^WDT\w+$/, 'WATCHDOG'], [/^CTMU\w+$/, 'CTMU'],
  [/^(?:TRIS|PORT|LAT|ODC|ANSEL|CNPU|CNPD|CNCON|CNEN|CNSTAT|CNNE|CNF|SRCON\d)([A-K])$/, 'PORT$1'], [/^CN(?:CON|EN|PUE)$/, 'CHANGE_NOTIFICATION'], [/^CE\w+$/, 'CRYPTO'], [/^RNG\w+$/, 'RANDOM'], [/^SQI\w+$/, 'SQI'], [/^EBI\w+$/, 'EBI'], [/^SB(?:T|FLAG)\w+$/, 'SYSTEM_BUS'], [/^DDPCON$|^_/, 'DEBUG'], [/^CLC(\d)\w+$/, 'CLC$1'], [/^CCP(\d)\w+$/, 'CCP$1'], [/^RP[A-K]?\d+R$|^(?:INT\d|T\dCK|OCF[AB]|U\d(?:RX|CTS)|SDI\d|SS\d|SCK\d|REFCLKI\d?|C\dRX|IC\d|QE\w+|HOME\d|FLT\d)R$|^RP(?:INR|OR)\d+$/, 'PPS'],
];
for (const [pack, file, title] of PIC) {
  let src = ''; try { src = readFileSync(`${picDir}/${pack}/edc/${file}.PIC`, 'utf8'); } catch { console.log('missing', file); continue; }
  const id = file.toLowerCase(), cpu = /^pic32/.test(id) ? 'pic32' : /^(pic24|dspic)/.test(id) ? 'pic24' : /^pic18/.test(id) ? 'pic18' : 'pic16', per: Chip['per'] = [], irq = new Map<number, string>(), mods = new Map<string, Flat[]>(), seen = new Set<string>(); let flash = 0, config = 0;
  const A = (n: any, k: string): string | undefined => n.attrs[`edc:${k}`] ?? n.attrs[k], walk = (n: any, f: (n: any) => boolean | void): void => { if (f(n) === false) return; for (const c of n.children) walk(c, f); };
  walk(parseXml(src, 4_000_000), (n) => {
    const tag = n.name.replace(/^edc:/, '');
    if (tag === 'CodeSector' && Number(A(n, 'endaddr')) < 0x20000000) flash = Math.max(flash, Number(A(n, 'endaddr')) * (cpu === 'pic16' || cpu === 'pic24' ? 2 : 1));
    if (/^Config(?:Fuse|WORM)Sector$|^WORMHoleSector$/.test(tag) && !config) config = Number(A(n, 'beginaddr')) * (cpu === 'pic16' || cpu === 'pic24' ? 2 : 1);
    if (tag === 'Interrupt' && A(n, 'irq')) irq.set(Number(A(n, 'irq')), String(A(n, 'cname')).replace(/Interrupt$/, ''));
    if (tag === 'NMMRPlace' || tag === 'DPRDataSector' && false) return false;
    if (tag !== 'SFRDef') return;
    const addr = Number(A(n, '_addr')), name = String(A(n, 'cname')), size = Math.max(1, Math.ceil(Number(A(n, 'nzwidth')) / 8)); if (!Number.isFinite(addr) || A(n, 'ishidden') === 'true' || seen.has(`${addr}:${size}`)) return false; seen.add(`${addr}:${size}`);
    const fields: SvdField[] = []; let mode: any = null; walk(n, (x) => { if (x.name.endsWith('SFRMode') && (!mode || A(x, 'id') === 'DS.0')) mode ??= x; });
    if (mode) { let at = 0; for (const x of mode.children) { const t = x.name.replace(/^edc:/, ''); if (t === 'AdjustPoint') at += Number(A(x, 'offset')); else if (t === 'SFRFieldDef') { const w = Number(A(x, 'nzwidth')); if (!/^RESERVED/i.test(String(A(x, 'cname')))) fields.push({ name: String(A(x, 'cname')), lsb: at, width: w }); at += w; } } }
    const one = fields.length === 1 && fields[0].width === size * 8, g = A(n, 'grp') ?? n.attrs['ltx:memberofperipheral'], k = (cpu === 'pic32' ? PIC32MOD : PICMOD).find(([re]) => re.test(name)), q = k?.[0].exec(name);
    const mod = k ? k[1].replace('$1', (q?.slice(1).find(Boolean)) ?? '') : cpu === 'pic32' ? String(g || name).split(/[\s,]+/)[0] : 'OTHER';
    (mods.get(mod) ?? mods.set(mod, []).get(mod)!).push({ name, addr, size, fields: one ? [] : fields });
    return false;
  });
  for (const [name, l] of mods) spread(per, name, l, cpu === 'pic32' ? 0x100 : 8);
  per.sort((a, b) => a.base - b.base); if (!per.length) { console.log('nothing read in', file); continue; }
  chips.push({ id, title: `Microchip ${title}`, cpu, per, irq, flash, config });
}

// ── 8051 and HC08 ──
/** In order of preference when several explain a program as well: the plain ones first. Registers in external memory are placed at 0x10000. */
const C51: [string, string, string, string][] = [
  ['mcs51_at89x52.h', 'at89x52', '8052 (AT89C52, AT89S52, any compatible 8051)', '8051'], ['mcs51_at89x051.h', 'at89x051', 'Microchip/Atmel AT89C2051 and 4051', '8051'], ['mcs51_at89S8252.h', 'at89s8252', 'Microchip/Atmel AT89S8252', '8051'], ['mcs51_at89s8253.h', 'at89s8253', 'Microchip/Atmel AT89S8253', '8051'], ['mcs51_at89c51ed2.h', 'at89c51ed2', 'Microchip/Atmel AT89C51RB2/RC2/RD2/ED2', '8051'], ['mcs51_at89c51snd1c.h', 'at89c51snd1c', 'Microchip/Atmel AT89C51SND1 (MP3)', '8051'], ['mcs51_AT89C513xA.h', 'at89c5131', 'Microchip/Atmel AT89C5130A/5131A (USB)', '8051'],
  ['mcs51_EFM8BB1.h', 'efm8bb1', 'Silicon Labs EFM8BB1 (Busy Bee)', '8051'], ['mcs51_C8051F000.h', 'c8051f000', 'Silicon Labs C8051F00x/01x', '8051'], ['mcs51_C8051F020.h', 'c8051f020', 'Silicon Labs C8051F02x', '8051'], ['mcs51_C8051F040.h', 'c8051f040', 'Silicon Labs C8051F04x (CAN)', '8051'], ['mcs51_C8051F060.h', 'c8051f060', 'Silicon Labs C8051F06x', '8051'], ['mcs51_C8051F120.h', 'c8051f120', 'Silicon Labs C8051F12x/13x', '8051'], ['mcs51_C8051F200.h', 'c8051f200', 'Silicon Labs C8051F2xx', '8051'], ['mcs51_C8051F300.h', 'c8051f300', 'Silicon Labs C8051F30x', '8051'], ['mcs51_C8051F310.h', 'c8051f310', 'Silicon Labs C8051F31x', '8051'], ['mcs51_C8051F320.h', 'c8051f320', 'Silicon Labs C8051F320/321 (USB)', '8051'], ['mcs51_C8051F326.h', 'c8051f326', 'Silicon Labs C8051F326/327 (USB)', '8051'], ['mcs51_C8051F330.h', 'c8051f330', 'Silicon Labs C8051F33x', '8051'], ['mcs51_C8051F336.h', 'c8051f336', 'Silicon Labs C8051F336 to 339', '8051'], ['mcs51_C8051F340.h', 'c8051f340', 'Silicon Labs C8051F34x (USB)', '8051'], ['mcs51_C8051F350.h', 'c8051f350', 'Silicon Labs C8051F35x', '8051'], ['mcs51_C8051F360.h', 'c8051f360', 'Silicon Labs C8051F36x', '8051'], ['mcs51_C8051F410.h', 'c8051f410', 'Silicon Labs C8051F41x', '8051'], ['mcs51_C8051F520.h', 'c8051f520', 'Silicon Labs C8051F52x/53x (LIN)', '8051'], ['mcs51_C8051F920.h', 'c8051f920', 'Silicon Labs C8051F92x/93x', '8051'], ['mcs51_C8051T600.h', 'c8051t600', 'Silicon Labs C8051T60x', '8051'], ['mcs51_C8051T610.h', 'c8051t610', 'Silicon Labs C8051T61x', '8051'], ['mcs51_C8051T630.h', 'c8051t630', 'Silicon Labs C8051T63x', '8051'],
  ['mcs51_cc1110.h', 'cc1110', 'TI CC1110/CC1111 (sub-GHz radio)', '8051'], ['mcs51_cc2510fx.h', 'cc2510', 'TI CC2510/CC2511 (2.4 GHz radio)', '8051'], ['mcs51_cc2430.h', 'cc2430', 'TI CC2430 (ZigBee)', '8051'], ['mcs51_cc2530.h', 'cc2530', 'TI CC2530 (ZigBee)', '8051'], ['reg24le1.h', 'nrf24le1', 'Nordic nRF24LE1 (2.4 GHz radio)', '8051'], ['fx2regs.h', 'fx2lp', 'Cypress EZ-USB FX2LP (CY7C68013A)', '8051'], ['cdx_ch552.h', 'ch552', 'WCH CH551/CH552/CH554 (USB)', '8051'], ['cdx_ch549.h', 'ch549', 'WCH CH548/CH549 (USB)', '8051'], ['cdx_ch559.h', 'ch559', 'WCH CH558/CH559 (USB host)', '8051'],
  ['mcs51_stc89.h', 'stc89', 'STC STC89C5x', '8051'], ['mcs51_stc12.h', 'stc12', 'STC STC12C5Axx', '8051'], ['mcs51_P89c51RD2.h', 'p89c51rd2', 'NXP P89C51RB2/RC2/RD2', '8051'], ['mcs51_p89v51rd2.h', 'p89v51rd2', 'NXP P89V51RB2/RC2/RD2', '8051'], ['mcs51_p89c66x.h', 'p89c66x', 'NXP P89C66x', '8051'], ['mcs51_p89v66x.h', 'p89v66x', 'NXP P89V66x', '8051'], ['mcs51_P89LPC922.h', 'p89lpc922', 'NXP P89LPC920 to 922', '8051'], ['mcs51_P89LPC932.h', 'p89lpc932', 'NXP P89LPC932', '8051'], ['mcs51_p89lpc935_6.h', 'p89lpc935', 'NXP P89LPC933 to 936', '8051'], ['mcs51_p89lpc938.h', 'p89lpc938', 'NXP P89LPC938', '8051'], ['mcs51_reg764.h', 'p87lpc764', 'NXP P87LPC76x', '8051'],
  ['mcs51_SST89x5xRDx.h', 'sst89x5x', 'SST SST89E/V5xRDx', '8051'], ['mcs51_XC866.h', 'xc866', 'Infineon XC866', '8051'], ['mcs51_sab80515.h', 'sab80515', 'Infineon SAB80515', '8051'], ['mcs51_regc515c.h', 'c515c', 'Infineon C515C (CAN)', '8051'], ['mcs51_ADuC84x.h', 'aduc84x', 'Analog Devices ADuC841 to 843', '8051'], ['mcs51_msc1210.h', 'msc1210', 'TI MSC121x', '8051'], ['mcs51_uPSD33xx.h', 'upsd33xx', 'ST uPSD33xx', '8051'], ['mcs51_uPSD32xx.h', 'upsd32xx', 'ST uPSD32xx', '8051'], ['mcs51_msm8xc154s.h', 'msm8xc154', 'OKI MSM80C154S/83C154S', '8051'], ['mcs51_w7100.h', 'w7100', 'WIZnet W7100 (Ethernet)', '8051'], ['mcs51_ax8052f143.h', 'ax8052f143', 'onsemi AX8052F143 (sub-GHz radio)', '8051'],
  ['hc08_mc68hc908qy.h', 'mc68hc908qy', 'Freescale MC68HC908QT/QY', 'hc08'], ['hc08_mc68hc908gp32.h', 'mc68hc908gp32', 'Freescale MC68HC908GP32', 'hc08'], ['hc08_mc68hc908jb8.h', 'mc68hc908jb8', 'Freescale MC68HC908JB8 (USB)', 'hc08'], ['hc08_mc68hc908jkjl.h', 'mc68hc908jl', 'Freescale MC68HC908JK/JL', 'hc08'], ['hc08_mc68hc908apxx.h', 'mc68hc908ap', 'Freescale MC68HC908AP', 'hc08'],
];
/** USB registers of the CC1111 and CC2511, the same chips with a USB port. */
const USB51 = 'ADDR@DE00 POW@DE01 IIF@DE02 OIF@DE04 CIF@DE06 IIE@DE07 OIE@DE09 CIE@DE0B FRML@DE0C FRMH@DE0D INDEX@DE0E MAXI@DE10 CSIL@DE11 CSIH@DE12 MAXO@DE13 CSOL@DE14 CSOH@DE15 CNTL@DE16 CNTH@DE17 F0@DE20 F1@DE22 F2@DE24 F3@DE26 F4@DE28 F5@DE2A'.split(' ').map((x) => { const [n, a] = x.split('@'); return `SFRX(USB${n}, 0x${a});`; }).concat('SFR(ENDIAN, 0x95);');
const M51: [RegExp, string][] = [[/^(ACC|B|PSW|SP|DP[LH]\d?|A|DPX|DPS|SPX)$/, 'CPU'], [/^(P\d|PT[A-H]|DDR[A-H])|^(XBR|GPIOCON|PORT)|^IO[A-E]$|^OE[A-E]$/, 'PORT'], [/^(IE|IP|IEN|IRCON|EI[EP]|AIE|XICON|IT\d+CF|IEX|EIP|EIE|IPH|IPL|IRQ|INT|KB)/, 'INTERRUPT'], [/^(PCA|CCAP|CCON|CMOD|CL$|CH$|PCCA)/, 'PCA'], [/^(TCON|TMOD|T[LH]\d|T\d|TMR|RCAP|CKCON|TSC|TCH|TMOD)/, 'TIMER'], [/^(SPI|SPCR|SPSR|SPDR|SPDAT|SPCTL|SPSTA)/, 'SPI'], [/^(SMB|I2|S1CON|S1DAT|S1ADR|S1STA|SMB|W2|MMI)/, 'I2C'], [/^(S\d?CON|S\d?BUF|SADDR|SADEN|BRL|BDRCON|BRG|U\d|UART|SBRL|SBCON|SMOD|SCC|SCS|SCD|SCBR|SCI|S0RELL|S0RELH|PCON2)/, 'UART'], [/^(ADC|AD[CRS]|AMX|REF|AIN|ADSCR|ADCLK)/, 'ADC'], [/^(DAC|IDA|AD\dDAC)/, 'DAC'], [/^(CPT|CMP|COMP)/, 'COMPARATOR'], [/^(FL|PSCTL|EE|ISP|IAP|SFCF|SFCM|SFAL|SFAH|SFDT|SFST|FM|FCTL|FWT|FADDR|FWDATA|FCON|FRWC|ROM_)/, 'FLASH'], [/^(WD|SWDT|WDT|COPCTL|COP)/, 'WATCHDOG'], [/^(USB|UE|UD|UF|EP|UH|UCR|U[SI]R)/, 'USB'], [/^(OSC|CLK|PLL|CKSEL|CLOCK|SLEEP|PCG|PBWC|PMDS|MCG)/, 'CLOCK'], [/^(RF|PKT|MDM|SYNC|FREQ|FS|AGC|CHANN|MCSM|FREND|DEVIAT|MARC|RSSI|LQI|RADIO)/, 'RADIO'], [/^DMA/, 'DMA'], [/^(ENC|AES|CC?MD)/, 'CRYPTO'], [/^(RND|RNG|RAND)/, 'RANDOM'], [/^(CAN|C0|MCR|MSR)/, 'CAN'], [/^(GPIF|FIFO|IFCONFIG)/, 'GPIF'], [/^(RSTSRC|SRSR|RST)/, 'RESET'], [/^PWM/, 'PWM'], [/^(BRK|BSCR|BFCR|SBSR|SBFCR)/, 'BREAK'], [/^(CONFIG|MOR|PCON|AUXR|XDATA|VDM|REG|SFRPAGE|EMI)/, 'SYSTEM']];
for (const [file, id, title, cpu] of C51) {
  const at = new Map<number, { name: string; page: string }[]>(), bits = new Map<number, SvdField[]>(), irq = new Map<number, string>(); let page = '';
  const reg = (a: number, name: string) => { if (/^_|_$/.test(name) || (id === 'cc1110' && name === 'MDMCTRL0H')) return; const l = at.get(a) ?? []; if (!l.some((x) => x.page === page || x.name === name || !x.page)) l.push({ name, page }); at.set(a, l); }, bit = (a: number, b: number, name: string) => { const l = bits.get(a) ?? []; if (!l.some((x) => x.lsb === b || x.name === name)) l.push({ name, lsb: b, width: 1 }); bits.set(a, l); };
  // Masks: a field when its bits follow each other and no other field has them
  const where = new Map<string, number>(), valued = new Set<number>(); let here = '', topic = '';
  const mask = (r: string, name: string, v: number) => { const a = where.get(r); if (a === undefined || !v || v > 0xff) return; const lsb = 31 - Math.clz32(v & -v), w = 32 - Math.clz32(v >> lsb), l = bits.get(a) ?? []; if (((1 << w) - 1) << lsb !== v || w === 8) return;
    // “1, 2, 3, 4…”: the values of a command, not bits
    if (w === 2 && !/MASK/i.test(name) && l.filter((x) => x.width === 1 && x.lsb >= lsb && x.lsb < lsb + 2).length === 2) valued.add(a);
    if (l.some((x) => x.name === name || (x.lsb < lsb + w && x.lsb + x.width > lsb))) return; l.push({ name, lsb, width: w }); bits.set(a, l); };
  // A list that builds on another one starts with it
  const lines = (f: string, depth = 0): string[] => { const src = readFileSync(`${c51Dir}/${f}`, 'latin1').replace(/\\\r?\n\s*/g, ' ').replace(/\b(?:SFRX?|SBIT)\([^()]*\)/g, (m) => m.replace(/\s+/g, ' ')), inc = /^\s*#include\s*<(80\w+|at89\w+)\.h>/im.exec(src); const l = src.split(/\r?\n/); return inc && depth < 4 ? [...lines(`mcs51_${inc[1]}.h`, depth + 1).filter((x) => id !== 'at89x051' || !/\bP0(?:_\d)?\b|\bP2(?:_\d)?\b/.test(x)), ...l] : l; };
  const all51 = [...lines(file), ...(id === 'cc1110' || id === 'cc2510' ? [...USB51, ...lines('ext_cc1110.h')] : id === 'cc2530' ? lines('ext_cc2530.h') : [])], src51 = all51.join('\n');
  for (const line of all51) {
    const pg = /\/\*\s*(All Pages|Pages?\s+(?:0x)?[0-9A-F]+)/i.exec(line); if (pg) page = /all/i.test(pg[1]) ? '' : pg[1].replace(/\s+/g, ' '); let m: RegExpExecArray | null;
    const d = /(?:^\s*SFRX?\(\s*(\w+)\s*,\s*(0x[0-9A-F]+)\s*\))|(?:__at\s*\(?\s*(0x[0-9A-F]+)\s*\)?\s*(\w+)\s*;)/i.exec(line); if (d && !/__sbit/.test(line)) { here = d[1] ?? d[4]; topic = ''; const a = Number(d[2] ?? d[3]) + (/SFRX|__xdata/.test(line) ? 0x10000 : 0); if (!where.has(here)) where.set(here, a); } else if (!line.trim() && cpu !== 'hc08') here = '';
    if (/^\s*\/\/\s*[A-Z]\w+\s*\(0x/.test(line)) here = topic = '';
    const tl = /^\s*(?:\/\*|\/\/)+\s*(?:Enums for\s+|Bit defines for\s+)?([A-Z]\w+)\s*(?:bits|register|enums|@|\(0x|\*\/|$)/i.exec(line); if (tl && where.has(tl[1])) topic = tl[1]; else if (/^\s*(?:\/\*|\/\/)/.test(line) && !/^\s*\/[/*]+\s*$/.test(line) && !/^\/\/\/+/.test(line)) topic = /[A-Za-z]/.test(line) && !tl ? topic && /page|note|bit/i.test(line) ? topic : '' : topic;
    const bm = /^\s*#define\s+(\w+)\s+\(?(0x[0-9A-F]{1,2}|1\s*<<\s*[0-7])\)?\s*(?:(?:\/\*|\/\/)\s*(.*?)\s*(?:\*\/)?)?$/i.exec(line);
    if (bm && !/_(?:VECTOR|INTERRUPT|IRQn?|PAGE|SHIFT)$|^INT_/.test(bm[1])) { const v = /<</.test(bm[2]) ? 1 << Number(bm[2].slice(-1)) : Number(bm[2]), e = /^(\w+?)__[BF]MASK$/.exec(bm[1]), own = bm[3] && where.has(bm[3].trim()) ? bm[3].trim() : '', pre = [...where.keys()].filter((r) => r.length > 2 && bm[1].startsWith(`${r}_`)).sort((x, y) => y.length - x.length)[0]; if (e) { if (topic) mask(topic, e[1], v); } else if (!/__/.test(bm[1])) { const r = own || (pre && /Bit defines/.test(src51) ? pre : topic || here); if (r) mask(r, bm[1].replace(/^MSK_/, '').replace(new RegExp(`^${r}_`), '').replace(/_$/, ''), v); } }
    const hb = /^\s*#define\s+(\w+)\s+\(\(struct __hc08_bits \*\)\(&(\w+)\)\)->bit([0-7])/.exec(line); if (hb && where.has(hb[2]) && !new RegExp(`^${hb[2]}_?\\d$`).test(hb[1])) mask(hb[2], hb[1], 1 << Number(hb[3]));
    if ((m = /^\s*SFR\(\s*(\w+)\s*,\s*(0x[0-9A-F]+)\s*\)/i.exec(line))) reg(Number(m[2]), m[1]);
    else if ((m = /__sfr\s+__at\s*\(?\s*(0x[0-9A-F]+)\s*\)?\s*(\w+)\s*;/i.exec(line))) reg(Number(m[1]), m[2]);
    else if ((m = /^\s*SFRX\(\s*(\w+)\s*,\s*(0x[0-9A-F]+)\s*\)/i.exec(line))) reg(0x10000 + Number(m[2]), m[1]);
    else if ((m = /__xdata\s+__at\s*\(?\s*(0x[0-9A-F]+)\s*\)?\s+(?:volatile\s+)?\w+\s+(\w+)\s*;/i.exec(line))) reg(0x10000 + Number(m[1]), m[2]);
    else if (cpu === 'hc08' && (m = /__at\s*\(?\s*(0x[0-9A-F]+)\s*\)?\s+(\w+)\s*;/i.exec(line))) reg(Number(m[1]), m[2]);
    else if ((m = /^\s*SBIT\(\s*(\w+)\s*,\s*(0x[0-9A-F]+)\s*,\s*(\d)\s*\)/i.exec(line))) bit(Number(m[2]), Number(m[3]), m[1]);
    else if ((m = /__sbit\s+__at\s*\(?\s*(0x[0-9A-F]+)\s*\)?\s*(\w+)\s*;/i.exec(line))) bit(Number(m[1]) & 0xf8, Number(m[1]) & 7, m[2]);
    else if ((m = /^\s*#define\s+(?:(\w+?)_(?:VECTOR|INTERRUPT|IRQ)|(?:INT|INTERRUPT)_(?:NO_)?(?!ADDR)(\w+))\s+\(?(0x[0-9A-F]+|\d+)\)?\s*(?:\/|$)/i.exec(line))) { const n = Number(m[3]); if (!irq.has(n)) irq.set(n, m[1] ?? m[2]); }
  }
  if (/reset/i.test(irq.get(0) ?? '')) { const l = [...irq]; irq.clear(); for (const [i, n] of l) if (i) irq.set(i - 1, n); }
  for (const [i, n] of irq) if (cpu === '8051') irq.set(i, ({ IE0: 'INT0', TF0: 'TIMER0', IE1: 'INT1', TF1: 'TIMER1', SI0: 'SERIAL', TF2: 'TIMER2' } as Record<string, string>)[n] ?? n);
  // Vectors given by address rather than by number
  if (irq.size > 3 && [...irq.keys()].every((x) => x === 0 || (x - 3) % 8 === 0) && Math.max(...irq.keys()) > 40) { const l = [...irq]; irq.clear(); for (const [a, n] of l) if (a) irq.set((a - 3) / 8, n); }
  const per: Chip['per'] = [], mods = new Map<string, Flat[]>(); if (at.size < 15) { console.log('nothing read in', file); continue; }
  for (const [a, l] of [...at].sort((x, y) => x[0] - y[0])) { const name = [...new Set(l.map((x) => x.name))].slice(0, 4).join('/'), mod = M51.find(([re]) => re.test(l[0].name))?.[1] ?? 'OTHER', plain = new RegExp(`^${l[0].name}_?\\d$`); (mods.get(mod) ?? mods.set(mod, []).get(mod)!).push({ name, addr: a, size: 1, fields: (valued.has(a) && a % 8 ? [] : bits.get(a) ?? []).map((f) => ({ ...f, name: f.name.replace(new RegExp(`^(?:${l[0].name}|(${[...where.keys()].filter((x) => x.length > 3).join('|')}))_(?:SB_)?(?=[A-Z])`), '') })).filter((f) => !plain.test(f.name) && !/^D?\d$/.test(f.name)).sort((x, y) => x.lsb - y.lsb) }); }
  for (const [name, l] of mods) spread(per, name, l, 8);
  per.sort((a, b) => a.base - b.base); chips.push({ id, title, cpu, per, irq });
}

// ── Address maps taken from the data sheets, without registers ──
const plain = (id: string, title: string, cpu: string, list: string) => chips.push({ id, title, cpu, irq: new Map(), per: list.trim().split(/\s+/).map((x) => { const [n, b, s] = x.split('@')[0] ? [x.split('@')[0], ...x.split('@')[1].split('+')] : ['', '0', '0']; return { name: n, base: Number(`0x${b}`), size: Number(`0x${s ?? '1000'}`), regs: [] }; }).sort((a, b) => a.base - b.base) });
plain('lpc17xx', 'NXP LPC175x/176x', 'arm', 'GPIO@2009C000+4000 WDT@40000000+4000 TIM0@40004000+4000 TIM1@40008000+4000 UART0@4000C000+4000 UART1@40010000+4000 PWM1@40018000+4000 I2C0@4001C000+4000 SPI@40020000+4000 RTC@40024000+4000 GPIOINT@40028080 PINCON@4002C000+4000 SSP1@40030000+4000 ADC@40034000+4000 CANAF_RAM@40038000+4000 CANAF@4003C000+4000 CANCR@40040000+4000 CAN1@40044000+4000 CAN2@40048000+4000 I2C1@4005C000+4000 SSP0@40088000+4000 DAC@4008C000+4000 TIM2@40090000+4000 TIM3@40094000+4000 UART2@40098000+4000 UART3@4009C000+4000 I2C2@400A0000+4000 I2S@400A8000+4000 RIT@400B0000+4000 MCPWM@400B8000+4000 QEI@400BC000+4000 SC@400FC000+4000 EMAC@50000000+4000 GPDMA@50004000+4000 USB@5000C000+4000');
plain('lpc11xx', 'NXP LPC111x/11Cxx', 'arm', 'I2C@40000000+4000 WWDT@40004000+4000 UART@40008000+4000 CT16B0@4000C000+4000 CT16B1@40010000+4000 CT32B0@40014000+4000 CT32B1@40018000+4000 ADC@4001C000+4000 PMU@40038000+4000 FLASHCTRL@4003C000+4000 SPI0@40040000+4000 IOCON@40044000+4000 SYSCON@40048000+4000 C_CAN@40050000+4000 SPI1@40058000+4000 GPIO0@50000000+10000 GPIO1@50010000+10000 GPIO2@50020000+10000 GPIO3@50030000+10000');
plain('tm4c123', 'TI TM4C123 / Stellaris LM4F (Tiva LaunchPad)', 'arm', 'WATCHDOG0@40000000 WATCHDOG1@40001000 GPIOA@40004000 GPIOB@40005000 GPIOC@40006000 GPIOD@40007000 SSI0@40008000 SSI1@40009000 SSI2@4000A000 SSI3@4000B000 UART0@4000C000 UART1@4000D000 UART2@4000E000 UART3@4000F000 UART4@40010000 UART5@40011000 UART6@40012000 UART7@40013000 I2C0@40020000 I2C1@40021000 I2C2@40022000 I2C3@40023000 GPIOE@40024000 GPIOF@40025000 PWM0@40028000 PWM1@40029000 QEI0@4002C000 QEI1@4002D000 TIMER0@40030000 TIMER1@40031000 TIMER2@40032000 TIMER3@40033000 TIMER4@40034000 TIMER5@40035000 WTIMER0@40036000 WTIMER1@40037000 ADC0@40038000 ADC1@40039000 COMP@4003C000 CAN0@40040000 CAN1@40041000 WTIMER2@4004C000 WTIMER3@4004D000 WTIMER4@4004E000 WTIMER5@4004F000 USB0@40050000 GPIOA_AHB@40058000 GPIOB_AHB@40059000 GPIOC_AHB@4005A000 GPIOD_AHB@4005B000 GPIOE_AHB@4005C000 GPIOF_AHB@4005D000 EEPROM@400AF000 SYSEXC@400F9000 HIB@400FC000 FLASH@400FD000 SYSCTL@400FE000 UDMA@400FF000');
const bcm = 'SYSTIMER@003000+1000 DMA@007000+1000 INTC@00B200+200 TIMER@00B400+100 MAILBOX@00B880+80 PM@100000+1000 CLOCK@101000+1000 RNG@104000+1000 GPIO@200000+1000 UART0@201000+1000 SDHOST@202000+1000 PCM@203000+1000 SPI0@204000+1000 PWM@20C000+1000 AUX@215000+1000 EMMC@300000+1000 I2C1@804000+1000 I2C2@805000+1000 USB@980000+10000';
for (const [id, t, b, bits] of [['bcm2835', 'Broadcom BCM2835 (Raspberry Pi 1/Zero)', 0x20000000, 'arm'], ['bcm2837', 'Broadcom BCM2836/2837 (Raspberry Pi 2/3)', 0x3f000000, 'arm arm64'], ['bcm2711', 'Broadcom BCM2711 (Raspberry Pi 4)', 0xfe000000, 'arm arm64']] as const) plain(id, t, bits, bcm.replace(/@([0-9A-F]+)/g, (_, h) => `@${(b + parseInt(h, 16)).toString(16)}`));

// Dual-port memory of the USB controller, missing from the description of the RP2040: its first 256 bytes are the
// registers of the endpoints, as on the RP2350 whose description has them (the same controller), the rest the buffers
const dpram = chips.find((c) => c.id === 'rp2350')?.per.find((p) => p.base === 0x50100000);
for (const c of chips) if (c.id === 'rp2040' && !c.per.some((p) => p.base === 0x50100000)) { c.per.push({ name: 'USBCTRL_DPRAM', base: 0x50100000, size: dpram ? dpram.size : 0x1000, regs: dpram?.regs ?? [] }); c.per.sort((a, b) => a.base - b.base); }
// Memory where peripherals are looked for, by the data sheets: other windows on the flash (uncached, untranslated), cache
// used as RAM, USB buffers, local SRAM
const RAM: Record<string, [number, number][]> = { rp2040: [[0x11000000, 0x3000000], [0x15000000, 0x4000], [0x50100100, 0xf00]], rp2350: [[0x13ffc000, 0x4004000], [0x1c000000, 0x4000000], [0x20000000, 0x82000], [0x50100100, 0xf00]], gd32vf103: [[0x20000000, 0x8000]], lpc17xx: [[0x10000000, 0x8000]], lpc11xx: [[0x10000000, 0x8000]] };
for (const c of chips) if (RAM[c.id]) c.ram = [...(c.ram ?? []), ...RAM[c.id]].sort((a, b) => a[0] - b[0]);

// ── Text form: layouts shared between chips, then one block per chip ──
const N = (v: number) => v.toString(36), layouts = new Map<string, number>(), lines: string[] = []; let regs = 0, fields = 0;
/** Registers of the same name but for a number, evenly spaced and with the same fields, written once. */
function layout(l: Reg[]): string {
  const f = (r: Reg) => { let at = 0; return r.fields.map((x) => { const s = `${x.name}${x.lsb !== at ? `@${x.lsb}` : ''}${x.width !== 1 ? `:${x.width}` : ''}`; at = x.lsb + x.width; return s; }).join(' '); };
  const rows = l.map((r) => ({ ...r, f: f(r), done: false })), out: string[] = []; let at = 0;
  const key = (n: string, k: number) => { const m = [...n.matchAll(/\d+/g)][k]; return m ? { pre: n.slice(0, m.index), n: Number(m[0]), post: n.slice(m.index! + m[0].length), plain: String(Number(m[0])) === m[0] } : null; };
  const byName = new Map(rows.map((r) => [`${r.name}@${r.off}`, r]));
  for (const r of rows) {
    if (r.done) continue; r.done = true; regs++; fields += r.fields.length;
    let best: { name: string; n: number; step: number; from: number; rows: typeof rows } | null = null;
    for (let k = 0; k < 3; k++) { const q = key(r.name, k); if (!q || !q.plain) continue; const nx = rows.find((x) => !x.done && x.name === `${q.pre}${q.n + 1}${q.post}` && x.f === r.f && x.size === r.size && x.off > r.off); if (!nx) continue; const step = nx.off - r.off, got = [nx]; for (let i = 2; ; i++) { const z = byName.get(`${q.pre}${q.n + i}${q.post}@${r.off + i * step}`); if (!z || z.done || z.f !== r.f || z.size !== r.size) break; got.push(z); } if (!best || got.length + 1 > best.n) best = { name: `${q.pre}%${q.post}`, n: got.length + 1, step, from: q.n, rows: got }; }
    if (best && best.n > 2) { for (const x of best.rows) { x.done = true; regs++; fields += x.fields.length; } out.push(`${best.name} ${N(r.off)} ${r.size === 4 ? '' : r.size}*${N(best.n)}+${N(best.step)}${best.from ? `#${best.from}` : ''}${r.f ? ` ${r.f}` : ''}`); }
    else out.push(`${r.name} ${r.off === at ? '' : N(r.off)} ${r.size === 4 ? '' : r.size}${r.f ? ` ${r.f}` : ''}`.trimEnd());
    at = r.off + r.size;
  }
  return out.join('\n');
}
const body: string[] = [];
for (const c of chips) {
  body.push(`!${c.id}|${c.title}|${c.cpu}${c.flash ? `|${N(c.flash)}${c.config ? `|${N(c.config)}` : ''}` : ''}`);
  let at = 0;
  for (const p of c.per) { const l = p.regs.length ? layout(p.regs) : ''; let i = layouts.get(l); if (i === undefined) { i = layouts.size; layouts.set(l, i); lines.push(`=${i}\n${l}`); } body.push(`${p.name} ${N(p.base - at)} ${N(p.size)} ${i}`); at = p.base; }
  if (c.irq.size) body.push(`?${[...c.irq].sort((a, b) => a[0] - b[0]).map(([k, v]) => `${k}:${v}`).join(' ')}`);
  if (c.ram?.length) body.push(`&${c.ram.map(([b, s]) => `${N(b)}+${N(s)}`).join(' ')}`);
}
const text = `${lines.join('\n')}\n${body.join('\n')}\n`;
mkdirSync(new URL('../engines/chips/', import.meta.url), { recursive: true });
const z = brotliCompressSync(Buffer.from(text), { params: { [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_LGWIN]: 24, [constants.BROTLI_PARAM_SIZE_HINT]: text.length } });
writeFileSync(new URL('../engines/chips/chips.br', import.meta.url), z);
console.log(`${chips.length} chips, ${chips.reduce((a, c) => a + c.per.length, 0)} peripherals, ${layouts.size} layouts, ${regs} registers, ${fields} fields; ${Math.round(text.length / 1024)} KiB → ${Math.round(z.length / 1024)} KiB`);
