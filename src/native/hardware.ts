// What a program asks of the hardware: privileged and system instructions named by what they touch (control registers,
// MSRs, ports, coprocessors, traps, hypervisor calls), and accesses to fixed addresses outside the image, named after
// the peripherals of the chip, the console or the PC, with the bits each one sets, clears, inverts or tests.
import type { Program } from './program.ts';
import type { Analysis, Func } from './analyze.ts';
import { Sleigh } from '../engines/sleigh/sleigh.ts';
import { Flow, argRegisters, type MemEvent } from './consts.ts';
import { special, x86Candidates, type Special } from './privileged.ts';
import { declared } from './declared.ts';
import { bitBand, bitBanded, chip as chipNamed, chipNames, fromSvd, hc08Area, inRam, locate, recognize, registerLimit, type Chip, type Field, type Match, type Place } from './chips.ts';
import { interruptTable, MCS51, type Table, type Vector } from './vectors.ts';
import { specChips, type SpecChip } from './specnames.ts';
import { machine, machineOf, physical } from './hwregs.ts';
import type { Svd } from '../formats/svd.ts';

export interface Access { at: number; fn: number; space: string; addr: bigint; size: number; how: 'read' | 'write' | 'test'; value?: bigint; change?: MemEvent['change']; from?: bigint; mask?: bigint; /** Address received as an argument, from these call sites. */ via?: number[]; /** Test: instruction that compares, before the jump. */ by?: number }

const hex = (v: number | bigint) => '0x' + v.toString(16);

// ───── Whole program ─────
export interface Scan { special: Special[]; access: Access[]; examined: number; total: number; ms: number; stopped: boolean; mmio: boolean; /** Functions looked at again with the addresses their callers give them. */ contexts: number }
/** Does fixed-address hardware make sense for this target? Not for the applications of an operating system. */
export const bare = (p: Program): boolean => p.os === 'baremetal' || p.os === 'efi' || /^(x86:LE:16|avr|8051|80|6502|65C02|68|z80|z180|HC|TI_MSP430|PIC|dsPIC|MCS|M16C|tricore|V850|CR16|CP1600)/i.test(p.arch.lang) && p.os !== 'linux' && p.os !== 'macos';
/** PIC32: flash at 0x9D000000, or boot flash with peripherals at 0x1F800000. */
const pic32 = (p: Program) => p.arch.lang.startsWith('MIPS:LE:32') && p.segs.some((s) => { const a = (s.start + Number(p.bias)) >>> 0; return a >= 0x9d000000 && a < 0x9d800000; });
const CPU = (lang: string, p?: Program) => (p && pic32(p) ? 'pic32' : lang.startsWith('PIC-16') ? 'pic16' : lang.startsWith('PIC-18') ? 'pic18' : /^(PIC-24|dsPIC)/.test(lang) ? 'pic24' : lang.startsWith('ARM:') ? 'arm' : lang.startsWith('AARCH64') ? 'arm64' : lang.startsWith('RISCV') ? 'riscv' : lang.startsWith('Xtensa') ? 'xtensa' : lang.startsWith('avr') ? 'avr' : /MSP430/.test(lang) ? 'msp430' : /^(8051|80251|80390)/.test(lang) ? '8051' : lang.startsWith('HC08') ? 'hc08' : '');
/** 8051: special registers, bits of these registers, and registers placed in external memory, as the table of chips numbers them. */
const key51 = (a: { space: string; addr: bigint }): number => (a.space === 'SFR' ? Number(a.addr) : a.space === 'BITS' && a.addr >= 0x80n ? Number(a.addr & 0xf8n) : a.space === 'EXTMEM' && a.addr < 0x10000n ? 0x10000 + Number(a.addr) : -1);

export interface ScanOptions { funcs?: Func[]; mmio?: boolean; budget?: number; signal?: AbortSignal; progress?(done: number, total: number): void }
export function scanHardware(p: Program, an: Analysis, o: ScanOptions = {}): Scan {
  const t0 = Date.now(), end = t0 + (o.budget ?? 60_000), fl = new Flow(p, an), all = (o.funcs ?? [...an.funcs.values()]).filter((x) => !x.isImport && x.blocks.length), mmio = o.mmio ?? bare(p), x86ish = p.arch.lang.startsWith('x86');
  const out: Scan = { special: [], access: [], examined: 0, total: all.length, ms: 0, stopped: false, mmio, contexts: 0 }, args = argRegisters(p), spaces = fl.sl.spaces;
  const seen = new Map<string, Access>(), stay = new Set(p.arch.lang.startsWith('RISCV') ? ['csreg'] : []);
  const note = (a: Access) => { const k = `${a.at}:${a.addr}:${a.how}:${a.space}`, e = seen.get(k); if (e) { if (a.via && e.via) for (const v of a.via) if (!e.via.includes(v) && e.via.length < 12) e.via.push(v); return; } seen.set(k, a); out.access.push(a); };
  // Device address passed to a function, or address of a variable that holds one
  const low = /^avr/.test(p.arch.lang) ? [0x20n, 0x1400n] : /MSP430/.test(p.arch.lang) ? [0x10n, 0x1000n] : null;
  const dev = (v: bigint) => (low ? v >= low[0] && v < low[1] : v > 0xfffn && !fl.inside(v)), holder = (v: bigint) => { for (let i = 0n; i < 0x80n; i += BigInt(p.psize)) if (fl.ram.get(v + i)) return true; return false; };
  const todo = new Map<string, { fn: number; entry: [string, bigint][]; via: number[]; depth: number }>(), done = new Set<string>();
  const run = (fn: Func, entry: [string, bigint][], via: number[], depth: number) => fl.run(fn, {
    mem: !mmio ? undefined : (e) => { const s = spaces[e.space]?.name ?? ''; if (stay.has(s) || fl.inside(e.addr, e.space)) return; note({ at: e.at, fn: fn.addr, space: s, addr: e.addr, size: e.size, how: e.write ? 'write' : 'read', value: e.value, change: e.change, from: e.from, ...(via.length ? { via: [...via] } : {}) }); },
    test: !mmio ? undefined : (e) => { const s = spaces[e.space]?.name ?? ''; if (stay.has(s)) return; note({ at: e.at, fn: fn.addr, space: s, addr: e.addr, size: e.size, how: 'test', mask: e.mask, value: e.value, by: e.by, ...(via.length ? { via: [...via] } : {}) }); },
    insn: via.length ? undefined : (at, l, r) => { const x = special(l, r, p); if (x) out.special.push({ at, fn: fn.addr, ...x }); },
    call: !mmio || !args.length || depth > 5 ? undefined : (at, target, r) => {
      // Device addresses passed on, and the small numbers with them: an instance or a pin alone (clock 4, GPIO 25) selects registers too, on fewer levels
      const l: [string, bigint][] = []; let addr = false;
      for (const n of args) { const v = r.get(n); if (v === undefined) continue; if (dev(v) || holder(v)) { l.push([n, v]); addr = true; } else if (v < 0x400n) l.push([n, v]); }
      if (!l.length || (!addr && depth > 2)) return; const k = `${target}:${l.map(([n, v]) => `${n}=${v}`).join()}`, e = todo.get(k); if (e) { if (!e.via.includes(at) && e.via.length < 12) e.via.push(at); } else if (!done.has(k)) todo.set(k, { fn: target, entry: l, via: [at], depth: depth + 1 });
    },
  }, entry);
  for (const fn of all) {
    if (Date.now() > end || o.signal?.aborted) { out.stopped = true; break; }
    out.examined++; if (out.examined % 64 === 0) o.progress?.(out.examined, all.length);
    if (x86ish && !mmio && !x86Candidates(p, fn)) continue;
    run(fn, [], [], 0);
  }
  if (mmio && !out.stopped) {
    // Functions that read a variable before the value stored there was known, then those that receive an address
    const again = new Set<number>(); for (const [a, l] of fl.waits) if (fl.ram.get(a)) for (const x of l) again.add(x);
    const only = new Set(all.map((x) => x.addr)), keep = out.special.length;
    for (const a of again) { if (Date.now() > end) { out.stopped = true; break; } const fn = an.funcs.get(a); if (fn && only.has(a)) run(fn, [], [], 0); }
    out.special.length = keep;
    const many = new Map<number, number>();
    while (todo.size && !out.stopped) {
      const [k, x] = todo.entries().next().value!; todo.delete(k); done.add(k);
      if (Date.now() > end || out.contexts > 20_000) { out.stopped = true; break; }
      const fn = an.funcs.get(x.fn), n = many.get(x.fn) ?? 0; if (!fn || fn.isImport || n >= 64 || (o.funcs && !only.has(x.fn))) continue;
      many.set(x.fn, n + 1); out.contexts++; run(fn, x.entry, x.via, x.depth);
    }
  }
  out.ms = Date.now() - t0;
  return out;
}

// ───── Names of the addresses ─────
export interface Names { chip: Chip | null; machine: Chip | null; machineId: string | null; matches: Match[]; given: boolean; /** What names the chip, when the image does. */ by?: string; /** The image names a chip its addresses do not fit. */ against?: string; /** Names kept in the specification of the processor, when no chip is known. */ spec: SpecChip | null; table: Table | null; /** Addresses below this one are registers (8 and 16-bit chips). */ limit?: number }
const CORTEX_RAM: [bigint, bigint][] = [[0x20000000n, 0x40000000n], [0x1fff0000n, 0x20000000n]];
const ESP_RAM: [bigint, bigint][] = [[0x3ffa0000n, 0x40000000n], [0x40000000n, 0x40400000n], [0x3fc00000n, 0x3fd00000n], [0x3fe00000n, 0x3ff00000n], [0x50000000n, 0x50010000n], [0x40800000n, 0x40900000n]];
/** Registers of the processor itself, though they have an address: flags, stack pointer, accumulator. */
const CORE: [RegExp, RegExp, (a: number, n: Names) => boolean][] = [
  [/^avr/, /^mem$/, (a, n) => (n.limit ?? 0) > 0x200 || /xmega/.test(n.spec?.id ?? '') ? (a >= 0x38 && a < 0x40) || a === 0x34 : a < 0x20 || (a >= 0x5b && a < 0x60)],
  [/^(8051|80251|80390)/, /^SFR$/, (a) => a === 0x81 || a === 0x82 || a === 0x83 || a === 0xd0 || a === 0xe0 || a === 0xf0], [/^(8051|80251|80390)/, /^BITS$/, (a) => (a >= 0xd0 && a < 0xd8) || (a >= 0xe0 && a < 0xe8) || (a >= 0xf0 && a < 0xf8)],
  [/^PIC-18/, /^DATA$/, (a) => (a >= 0xfd8 && a < 0xff0) || (a >= 0xff3 && a < 0x1000)], [/^PIC-1[267]/, /^DATA$/, (a) => a % 0x80 < 5 || a % 0x80 === 0xa],
  [/^(PIC-24|dsPIC)/, /^ram$/, (a) => a < 0x60], [/MSP430/, /^RAM$/, (a) => a < 2],
  // Page registers of the HCS12: part of the addresses
  [/^HCS-12:/, /^RAM$/, (a) => a === 0x30], [/^HCS-12X/, /^RAM$/, (a) => a === 0x10 || a === 0x16 || a === 0x17 || a === 0x30],
];
/** Working memory of the known families, and registers of the processor: not a peripheral. */
export function memory(p: Program, a: bigint, space = '', n?: Names): boolean {
  const l = p.arch.lang;
  if (space === 'register' || space === 'sysreg') return true;
  // Memory the chip has among its peripherals or next to them (core-coupled RAM, SRAM2, backup SRAM, USB buffers)
  if (n?.chip && a < 2n ** 32n && inRam(n.chip, Number(a))) return true;
  if (p.arch.bits <= 16 || /^(avr|80251|TI_MSP430X|PIC|dsPIC|HCS?-?12)/.test(l)) {
    const x = Number(a); if (n && CORE.some(([re, sp, f]) => re.test(l) && sp.test(space) && f(x, n))) return true;
    if (/^avr/.test(l)) return space !== 'mem' || x >= (n?.limit ?? (/xmega/.test(l) ? 0x1400 : 0x100));
    if (/MSP430/.test(l)) return x >= (n?.limit ?? 0x200);
    if (/^80(51|251|390)/.test(l)) return space !== 'SFR' && !(space === 'BITS' && x >= 0x80);
    if (/^HC-?S?-?12/i.test(l)) return x >= 0x400;
    if (/^HC08/.test(l) && n?.chip) return !hc08Area(x, n.chip.id);
    if (/^(PIC-24|dsPIC)/.test(l)) return x >= (n?.limit ?? 0x800) || space !== 'ram';
    if (/^PIC-18/.test(l)) return space !== 'DATA' || (x < 0xf60 && !(x >= 0x3800 && x < 0x4000)) || x >= 0x1000 && x < 0x3800;
    if (/^PIC-1/.test(l)) return space !== 'DATA' || x % 0x80 >= 0x20;
    // One space for everything: only what has a name is known to be a register
    return space !== 'io' && space !== 'PORT';
  }
  if (/^tricore/.test(l)) return a < 0xf0000000n;
  if (/^MIPS/.test(l) && pic32(p)) return (a & 0x1fffffffn) < 0x1f800000n || (a & 0x1fffffffn) >= 0x1f900000n;
  if (/^ARM:.*(Cortex|v8-m)/.test(l)) return CORTEX_RAM.some(([x, y]) => a >= x && a < y);
  if (/^(Xtensa|RISCV:LE:32)/.test(l) && /ESP/.test(p.format)) return ESP_RAM.some(([x, y]) => a >= x && a < y);
  if (/^RISCV/.test(l)) return a >= 0x80000000n && a < 0x100000000n;
  return false;
}
/** Cortex-M: where the makers put their peripherals; anything else is memory, or data read as code. */
const cortexArea = (a: bigint, size: number): boolean => ((a >= 0x40000000n && a < 0x60000000n) || (a >= 0x10000000n && a < 0x20000000n) || (a >= 0xa0000000n && a < 0xa0010000n) || (a >= 0xd0000000n && a < 0xe0000000n)) && (size < 2 || a % BigInt(size) === 0n);
/** Chip of a program, given by name or by SVD file, else recognized by the addresses it uses and the interrupts it handles. */
export function nameAddresses(p: Program, s: Scan, o: { chip?: string; svd?: Svd } = {}): Names {
  const id = machineOf(p.format, p.arch.lang), m = id ? machine(id) : null, table = interruptTable(p), cpu = CPU(p.arch.lang, p), pic = cpu.startsWith('pic'), c51 = cpu === '8051', small = cpu === 'avr' || cpu === 'msp430' || pic || c51 || cpu === 'hc08', main = Sleigh.get(p.arch.lang).codeSpace.name;
  const limit = (c: Chip | null) => (/^(avr|msp430|pic24)$/.test(cpu) && c ? { limit: registerLimit(c) } : {}), base = { machine: m, machineId: id, matches: [] as Match[], spec: null as SpecChip | null, table };
  // Names of the processor specification: the variant that explains the most addresses, the one in use when they tie.
  // Never for a family whose chips are in the table: they would be those of another chip
  const spec = (): SpecChip | null => { if (small) return null; let best: SpecChip | null = null, n = 0; for (const c of specChips(p.arch.lang)) { const k = new Set<string>(); for (const a of s.access) { const t = c.spaces.get(a.space) ?? (a.space === main ? c.spaces.get('') : undefined); if (t && a.addr < 2n ** 40n && locate(t, Number(a.addr))?.register) k.add(`${a.space}:${a.addr}`); } if (k.size > n) { best = c; n = k.size; } } return best; };
  if (o.svd) return { ...base, chip: fromSvd(o.svd), given: true };
  if (o.chip) { const c = chipNamed(o.chip) ?? machine(o.chip.toLowerCase()); return { ...base, chip: c, ...limit(c), given: true }; }
  if (id === 'hcs12') return { ...base, chip: null, spec: spec(), given: false };
  if (!cpu || (id && id !== 'cortex-m' && !c51)) return { ...base, chip: null, spec: id ? null : spec(), given: false };
  // The image names its chip (ESP header, UF2 family)
  const said = chipNames().find((c) => c.id === p.format.toLowerCase()); if (said) return { ...base, chip: chipNamed(said.id), given: true };
  const seen = new Map<number, number>(); if (c51) for (const a of s.access) { const k = key51(a); if (k >= 0x80) seen.set(k, 1); } else for (const a of s.access) if (a.how !== 'test' && (cpu === 'pic32' ? (a.addr & 0x1ff00000n) === 0x1f800000n : small ? a.space === (cpu === 'avr' ? 'mem' : cpu === 'pic24' ? 'ram' : pic ? 'DATA' : main) && a.addr < (cpu === 'hc08' ? 0x10000n : 0x4000n) : !memory(p, a.addr, a.space) && a.addr > 0xffn && a.addr < 2n ** 40n && (cpu !== 'arm' || cortexArea(a.addr, a.size)))) seen.set(cpu === 'pic32' ? Number(a.addr & 0x1ffffff3n) : Number(a.addr), a.size);
  // Program memory filled, without the configuration words kept apart
  const bias = Number(p.bias), exec = p.execSegs.filter((g) => !pic || (cpu === 'pic32' ? ((g.start + bias) & 0x1fffffff) < 0x1d800000 : g.start + bias < 0x200000)), off = cpu === 'pic32' ? 0x9d000000 : 0, image = { low: Math.min(...exec.map((g) => g.start + bias)), high: Math.max(...exec.map((g) => g.start + bias - off + g.data.length)), has: (a: number) => p.segs.some((g) => { const s = cpu === 'pic32' ? ((g.start + bias) & 0x1fffffff) >>> 0 : g.start + bias; return a >= s && a < s + g.data.length; }), ...(table?.kind === 'AVR' ? { slots: table.size } : {}) };
  const r = recognize([...seen].map(([addr, size]) => ({ addr, size })), cpu, table?.irqs, image), top = r[0];
  // The image names its chip, or a family: the best of those it can be, unless the addresses are clearly those of another
  const told = declared(p), mine = told ? r.filter((m) => told.ids.includes(m.id)) : [];
  if (told && (mine[0]?.known ?? 0) >= 0.5 * (top?.known ?? 0)) {
    const c = told.ids.length === 1 ? chipNamed(told.ids[0]) : mine[0] ? chipNamed(mine[0].id) : null;
    if (c) return { ...base, chip: c, ...limit(c), matches: [...mine, ...r.filter((m) => !mine.includes(m))].slice(0, 6), given: told.ids.length === 1, by: told.why };
  }
  // A few known addresses prove nothing: at least three registers, and a fair share of what the program touches
  const sure = top && !top.refused && top.registers >= 3 && (small ? top.known >= (c51 ? 0.85 : 0.6) * (top.total - Math.max(0, top.registers - top.known)) : top.known >= 0.35 * top.total || top.registers >= 40), c = sure ? chipNamed(top.id) : null;
  return { ...base, chip: c, ...limit(c), matches: r.slice(0, 6), spec: c ? null : spec(), given: false, ...(told ? { against: `${told.why} says ${told.ids.map((x) => chipNamed(x)?.title ?? x).join(' or ')}, but the addresses used do not fit it` } : {}) };
}
/** Name of an interrupt: the one of the chip, else the one every processor of the family gives to it. */
export const vectorName = (n: Names, v: Vector): string | undefined => v.name ?? n.chip?.interrupts.get(v.n) ?? n.machine?.interrupts.get(v.n) ?? (n.table?.kind === '8051' && !n.chip?.interrupts.size ? MCS51[v.n] : undefined);
/** What an access touches: a register with its name, a register of the processor itself, working memory, or hardware nobody describes here. */
export function classify(p: Program, n: Names, a: { space: string; addr: bigint; size: number }): { kind: 'register'; named: Named } | { kind: 'core' | 'memory' | 'unknown' } {
  const x = Number(a.addr); if (CORE.some(([re, sp, f]) => re.test(p.arch.lang) && sp.test(a.space) && f(x, n))) return { kind: 'core' };
  const named = /^(register|sysreg)$/.test(a.space) ? null : nameOf(p, n, a.space, a.addr, a.size); if (named?.peripheral === 'CPU' && !p.arch.lang.startsWith('avr')) return { kind: 'core' };
  if (named?.place?.register) return n.limit !== undefined && !/^PIC-1/.test(p.arch.lang) && x >= n.limit ? { kind: 'memory' } : { kind: 'register', named };
  if (memory(p, a.addr, a.space, n)) return { kind: 'memory' };
  return named ? { kind: 'register', named } : { kind: 'unknown' };
}
/** Do the names depend on what the program touches? Not when its format says which machine or chip it is for. */
export function needsScan(p: Program): boolean {
  const id = machineOf(p.format, p.arch.lang); if (id === 'mcs51') return true; if (id && id !== 'cortex-m') return false;
  if (chipNames().some((c) => c.id === p.format.toLowerCase()) || declared(p)?.ids.length === 1) return false;
  return !!CPU(p.arch.lang, p) || specChips(p.arch.lang).length > 0;
}
/** 8051: registers of the four banks and bits of the bit-addressable memory, by address. */
export function name51(space: string, addr: bigint): string | undefined {
  const a = Number(addr); if (space === 'INTMEM' && a < 0x20) return `BANK${a >> 3}_R${a & 7}`;
  return space === 'BITS' && a < 0x80 ? `b${(0x20 + (a >> 3)).toString(16)}_${a & 7}` : undefined;
}
/** Name of a register as C code of the manufacturer writes it: “RCC->CR”, or “PORTB” on the chips that give each register its own name. */
export function cName(p: Program, q: Named): string {
  // Registers that share an address, by page: the first one
  const r = q.register.startsWith('+') ? `field_${q.register.slice(1)}` : q.register.split('/')[0], bit = q.bit === undefined ? '' : q.name.slice(q.name.lastIndexOf('.'));
  if (!q.peripheral) return r + bit;
  // Recent AVR parts: the same register names in every peripheral, written “USART0.CTRLA”
  if (q.place?.register && /^avr.*xmega/.test(p.arch.lang)) return `${q.peripheral}.${r}${bit}`;
  if (q.place?.register && (p.arch.bits <= 16 || /^(avr|8051|80251|80390|TI_MSP430|PIC|dsPIC|HC)/.test(p.arch.lang) || pic32(p) || /^(x86|68000)/.test(p.arch.lang) || /^(GBA|N64)/.test(p.format))) return r + bit;
  return `${q.peripheral}${q.alias ? `_${q.alias}` : ''}->${r}${bit}`;
}
/** Bits of a register given one by one, in words; “rest” gathers those no field describes. */
function bitsIn(fields: Field[], b: { set: bigint; clear: bigint; toggle: bigint; vary: bigint }, zeros: boolean): string[] {
  const out: string[] = []; let rest = b.set | (zeros ? b.clear : 0n) | b.toggle | b.vary, told = 0n;
  const show = (v: bigint, w: number) => (v < 1000n || w <= 8 && v < 10n ? String(v) : hex(v));
  for (const f of fields) {
    const m = ((1n << BigInt(f.width)) - 1n) << BigInt(f.lsb), s = b.set & m, c = b.clear & m, t = b.toggle & m, v = b.vary & m, l = BigInt(f.lsb);
    if (!(s | (zeros ? c : 0n) | t | v) || !(m & ~told)) continue; told |= m; rest &= ~m;
    if (v) out.push(`${f.name}=…`);
    else if (t) out.push(t === m ? `~${f.name}` : `${f.name}^=${hex(t >> l)}`);
    else if ((s | c) === m) { const w = s >> l, e = f.values?.get(Number(w)); out.push(`${f.name}=${e ?? show(w, f.width)}`); }
    else out.push([s ? `${f.name}|=${hex(s >> l)}` : '', c && zeros ? `${f.name}&=~${hex(c >> l)}` : ''].filter(Boolean).join(' '));
  }
  if (rest && out.length) { const l: string[] = []; for (let i = 0n; i < 64n && l.length < 9; i++) if ((rest >> i) & 1n) { let j = i; while ((rest >> (j + 1n)) & 1n) j++; l.push(i === j ? `${i}` : `${i}–${j}`); i = j; } out.push(`bit${l.length > 1 || l[0]?.includes('–') ? 's' : ''} ${l.join(', ')}${b.set & rest ? '' : b.toggle & rest ? ' inverted' : b.vary & rest ? ' computed' : ' cleared'}`); }
  return out;
}
const PORTS = /^(PORT|PIN|DDR?|TRIS|LAT|ANSEL|ODC|WPU|WPD|IOC|CN[A-Z]|P\d|P[A-Z]{1,2}($|\d|IN|OUT|DIR|SEL|REN|IE|IFG|IES)|R[A-L]$|GPIO|PIO|ODR|IDR|BSR?R|MODER|PCINT|PCMSK|PUE|PTAD|PT[A-Z]|DDR[A-Z])/i;
/** Counters, addresses and data: their bits only carry a number (UBRR0_4, TCNT1H2), while those of a port are pins. */
const plainData = new WeakMap<Field[], boolean>();
function numbersOnly(q: Named): boolean {
  let v = plainData.get(q.fields); if (v !== undefined) return v;
  const l = q.fields, stem = (n: string, i: number) => (n.endsWith(String(i)) ? n.slice(0, -String(i).length).replace(/_$/, '') : null), s = l.length > 2 && l[0].width === 1 ? stem(l[0].name, l[0].lsb) ?? stem(l[0].name, l[0].lsb + 8) : null, plus = s !== null && stem(l[0].name, l[0].lsb) === null ? 8 : 0;
  // Every bit of the register, or bits named after the register itself: not PCIE0, PCIE1, PCIE2 of PCICR, which switch three things
  const own = q.register.replace(/[HL]$/, '').toUpperCase(), like = s !== null && (own.startsWith(s.toUpperCase()) || s.toUpperCase().startsWith(own));
  v = s !== null && s !== '' && (like || l.length >= q.size * 8) && !PORTS.test(q.register) && !PORTS.test(q.peripheral) && l.every((f) => f.width === 1 && stem(f.name, f.lsb + plus) === s); plainData.set(q.fields, v); return v;
}
/** MSP430 registers that only accept a write with a password in their high byte. */
const LOCKED = /^(WDTCTL|WDTCTL_L|FCTL\d|PMMCTL0|CSCTL0|FRCTL\d|GCCTL0|MPUCTL0|RCCTL0|SYSBSLC|PMAPKEYID|PMAPPWD)$/;
/** What an access does to the bits of its register: “PLLON=1, HSEBYP=0, PLLM=16”, “if HSERDY”; empty when the code says it all. */
export function wording(p: Program, n: Names, q: Named, a: Access, max = 110): string {
  const full = (1n << BigInt(a.size * 8)) - 1n, at = BigInt(Math.max(0, p.arch.le || a.size >= q.size ? q.byte : q.size - q.byte - a.size) * 8), up = (m: bigint) => (m & full) << at, cut = (l: string[]) => { let s = l.join(', '); if (s.length > max) { const k = s.lastIndexOf(', ', max); s = `${s.slice(0, k > 0 ? k : max)}, …`; } return s; };
  if (q.register.includes('/')) return `${q.register.split('/').join(' or ')}, depending on the page`;
  if (q.bit !== undefined || numbersOnly(q)) return '';
  // A field as wide as the register says nothing more than its name
  const fields = q.fields.filter((f) => f.width < q.size * 8 && f.width < 33);
  if (a.how === 'test') { if (!a.mask) return ''; const m = up(a.mask), l = fields.filter((f) => ((((1n << BigInt(f.width)) - 1n) << BigInt(f.lsb)) & m) !== 0n); return l.length && l.length < 9 && up(full) !== m ? `tests ${cut(l.map((f) => (a.value !== undefined && f.width > 1 ? `${f.name}==${f.values?.get(Number(up(a.value) >> BigInt(f.lsb) & ((1n << BigInt(f.width)) - 1n))) ?? up(a.value) >> BigInt(f.lsb) & ((1n << BigInt(f.width)) - 1n)}` : f.name)))}` : ''; }
  if (a.how === 'read') return '';
  // A field cleared, then filled with a computed value: the value is meant for that field
  if (a.change) { const c = a.change, vary = c.field || c.vary; if (up(vary) === up(full)) return ''; return cut(bitsIn(fields, { set: up(c.set), clear: up(c.clear & ~vary), toggle: up(c.toggle), vary: up(vary) }, true)); }
  // MSP430: the high byte is the password that opens the register
  const lock = a.value !== undefined && a.size === 2 && /MSP430/.test(p.arch.lang) && LOCKED.test(q.register) ? (a.value >> 8n) & 0xffn : 0n;
  if (lock && a.value !== undefined) return cut(bitsIn(fields, { set: a.value & 0xffn, clear: 0n, toggle: 0n, vary: 0n }, false).concat(`password ${hex(lock)}`));
  if (a.value !== undefined) { const v = up(a.value), z = { set: 0n, clear: 0n, toggle: 0n, vary: 0n }; return q.alias === 'CLR' ? cut(bitsIn(fields, { ...z, clear: v }, true)) : q.alias === 'XOR' || q.alias === 'INV' ? cut(bitsIn(fields, { ...z, toggle: v }, true)) : cut(bitsIn(fields, { ...z, set: v, clear: up(~a.value & full) }, false)); }
  if (a.from !== undefined) { const s = nameOf(p, n, a.space, a.from); return s && s.name !== q.name ? `from ${cName(p, s)}` : ''; }
  return '';
}
export interface Named { name: string; peripheral: string; register: string; fields: Field[]; size: number; /** Byte of the register, for a narrower access. */ byte: number; alias?: string; bit?: number; place: Place | null }
/** What an address stands for, or null when nothing describes it. */
export function nameOf(p: Program, n: Names, space: string, addr: bigint, size?: number): Named | null {
  if (space === 'io' && /^x86/.test(p.arch.lang)) return null;
  const at = physical(addr, n.machineId, p.arch.lang); if (at > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  const mcs = n.machineId === 'mcs51', ext = mcs && space === 'EXTMEM';
  // 8051: a bit address above 0x80 is a bit of one of the registers whose address ends in 0 or 8
  if (mcs && space === 'BITS') { if (at < 0x80n) return null; const b = Number(at & 7n), q = nameOf(p, n, 'SFR', at > 0xffn ? at >> 3n : at & 0xf8n, 1); if (!q) return null; const f = q.fields.find((x) => b >= x.lsb && b < x.lsb + x.width); return { ...q, name: `${q.name}.${f ? `${f.name}${f.width > 1 ? `[${b - f.lsb}]` : ''}` : b}`, bit: b }; }
  if (mcs && space !== 'SFR' && !(ext && n.chip && at < 0x10000n)) return null;
  if (/^avr/.test(p.arch.lang) && space !== 'mem') return null;
  const machineMap = ext ? null : n.machine, named = n.spec ? n.spec.spaces.get(space) ?? (space === Sleigh.get(p.arch.lang).codeSpace.name ? n.spec.spaces.get('') : undefined) : undefined;
  const find = (a: number): Place | null => { const x = n.chip ? locate(n.chip, a, size) : null; if (x?.register) return x; const y = machineMap ? locate(machineMap, a, size) : null; if (y?.register) return y; const z = named ? locate(named, a, size) : null; return z?.register ? z : y && !x ? y : x ?? z; };
  let a = Number(at) + (ext ? 0x10000 : 0), bit: number | undefined, q = find(a);
  if (ext && !q?.register) return null;
  if (!q?.register && n.machineId === 'cortex-m' && (!n.chip || (!q && bitBanded(n.chip)))) { const b = bitBand(a); if (b) { const z = find(b.addr); if (z) { q = z; a = b.addr; bit = b.bit; } } }
  if (!q || (!q.register && !q.peripheral.name)) return null;
  const reg = q.register, off = reg ? q.off - reg.off : q.off, pn = q.peripheral.name, rn = reg ? reg.name : `+0x${q.off.toString(16)}`, f0 = bit !== undefined ? reg?.fields.find((x) => bit! >= x.lsb && bit! < x.lsb + x.width) : undefined;
  return { name: `${pn}${pn ? '.' : ''}${rn}${reg && off ? `+${off}` : ''}${bit !== undefined ? `.${f0 ? `${f0.name}${f0.width > 1 ? `[${bit - f0.lsb}]` : ''}` : bit}` : ''}`, peripheral: pn, register: rn, fields: reg?.fields ?? [], size: reg?.size ?? 4, byte: reg ? off : 0, alias: q.alias, bit, place: q };
}
