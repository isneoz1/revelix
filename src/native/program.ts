// Native program model: memory, symbols, architecture, whatever the original format.
import { createHash } from 'node:crypto';
import { Bin } from '../util/bin.ts';
import { parsePe, isPe, peImage, type Pe } from '../formats/pe.ts';
import { parseElf, isElf, type Elf } from '../formats/elf.ts';
import { parseMacho, isMacho, isFat, fatSlices, type MachO } from '../formats/macho.ts';
import { linkObjects, readElfObject, readCoffObject, readMachoObject, isMachoObject, isCoffObject, isArchive, isObjectArchive, archiveObjects, readObject, type Obj } from './objects.ts';
import { settleModes } from './shmode.ts';
import { rawImage, blocks, type RawImage } from './loaders.ts';
import { launch } from './mcu.ts';
import { ppcVariant } from './ppcvariant.ts';
import { floatAbi, longDouble } from './attributes.ts';
import type { Fp } from '../dynamic/floats.ts';
import { riscvVariant } from './riscvvariant.ts';
import { rawVariant } from './variants.ts';
import { findExecTable, type ExecTable } from './exectable.ts';
import type { Fetch } from '../engines/sleigh/sleigh.ts';
import { APART, programTls, type TlsImage } from './tls.ts';
import { relocKind, descriptorSlots, pltByOrder, mipsGot } from './elflink.ts';
import { TypeDb, type CType, type FuncType, ABI_LP64, ABI_LLP64, ABI_ILP32, ABI_ILP32_WIN, ABI_16, type Abi } from './ctypes.ts';
import { demangle } from './demangle.ts';
import { language, languages } from '../engines/sleigh/languages.ts';
import { banner, kernelKind, kernelLang, kernelSymbols, unwrapKernel } from '../formats/linux.ts';
import { ikconfig } from '../formats/misc.ts';

export interface Seg { name: string; start: number; end: number; data: Uint8Array; r: boolean; w: boolean; x: boolean; fileOff: number }
export interface Sym { addr: number; name: string; kind: 'func' | 'data' | 'import' | 'export' | 'label'; size: number; source: string }
export interface Import { name: string; lib: string; addr: number; ordinal?: number; delay?: boolean; weak?: boolean; version?: string }
export interface Export { name: string; addr: number; ordinal?: number; forward?: string }
export type Cpu = 'x86' | 'x64' | 'x16' | 'arm' | 'arm64' | 'other';
export interface Arch { cpu: Cpu; bits: number; le: boolean; lang: string; compiler: string; display: string; /** Bytes of a pointer when they do not follow from the registers (x32, N32, ILP32). */ ptr?: number; /** Floating point the ABI of the file counts on, when it says it. */ fp?: Fp; /** Type of “long double”, when the file says it. */ ldbl?: string }

export interface ProgramInput {
  format: string; arch: Arch; segs: Seg[]; bias: bigint; entry?: number; imports: Import[]; exports: Export[]; syms: Sym[];
  /** Reliable function starts (symbols, .pdata, eh_frame, function_starts…). */
  starts: { addr: number; end?: number; source: string }[];
  /** Relocated pointers: address → target. */
  ptrs: Map<number, number>; abi: Abi; os: 'windows' | 'linux' | 'macos' | 'android' | 'ios' | 'efi' | 'baremetal'; thumb?: Set<number>; context?: Record<string, number>;
  pe?: Pe; elf?: Elf; macho?: MachO; imageBase: number;
}

export class Program {
  readonly format: string; readonly arch: Arch; readonly segs: Seg[]; readonly bias: bigint; readonly entry?: number; readonly imageBase: number;
  readonly imports: Import[]; readonly exports: Export[]; readonly starts: ProgramInput['starts']; readonly ptrs: Map<number, number>;
  readonly os: ProgramInput['os']; readonly thumb: Set<number>; readonly context: Record<string, number>;
  readonly pe?: Pe; readonly elf?: Elf; readonly macho?: MachO;
  readonly types: TypeDb;
  readonly file: Uint8Array;
  /** Places known to hold data among the code (vector tables): start and end. */
  tables: [number, number][] = [];
  /** What only the loader of the system reads (relocations, symbols, hashes, notes): the numbers there are no pointers of the program. */
  linkData: [number, number][] = [];
  inLinkData(a: number): boolean { return this.linkData.some(([x, y]) => a >= x && a < y); }
  symsAt = new Map<number, Sym>();
  byName = new Map<string, number>();
  importAt = new Map<number, Import>();
  /** Merged objects (static library), loading warnings, bases set by linking. */
  objects?: string[]; loadWarnings?: string[]; toc?: number; gp?: number;
  /** Memory the start-up code fills (run in the emulator): address, size, and the original in the image for a plain copy. */
  copies: { addr: number; size: number; from?: number; /** Taken for code (functions cover most of it): read-only. */ code?: boolean }[] = [];
  /** Addresses of code that lead elsewhere once the program is loaded: PLT entries the loader rewrites (SPARC, old PowerPC). */
  redirects = new Map<number, number>();
  /** Slots filled with what a function of the program answers when it is loaded (IFUNC): slot → function. */
  resolvers = new Map<number, number>();
  /** Functions that answer the address of the one to use (IFUNC): a call to them goes on in their answer. */
  choosers = new Set<number>();
  /** Objects: places whose relocation gives a round number (null: a finished program, which does not tell). */
  aims: Set<number> | null = null;
  /** Slots filled that way that hold a descriptor of the function, address and base register, instead of its address (64-bit PowerPC, big-endian). */
  pairs = new Set<number>();
  /** Thread-local storage: the image every thread copies, and where its variables are. */
  tls: TlsImage | null = null;
  /** Middle of the areas of small data, for r13 and r2 of the 32-bit PowerPC (linked objects). */
  small?: [number, number];
  /** Registers whose value the file gives (segments and stack of 16-bit programs), and the segments that hold code. */
  regs?: Record<string, number>; codeSegs?: number[];
  /** Chip family the file names (UF2). */
  family?: string;
  /** Objective-C / CoreFoundation constant strings. */
  cfstr = new Map<number, string>();
  /** Prototype known from the debug information. */
  protoAt?: (addr: number) => FuncType | undefined;
  /** Type of a global datum (computed on demand). */
  dataType = new Map<number, () => CType | undefined>();
  #last: Seg | undefined;

  constructor(file: Uint8Array, i: ProgramInput) {
    this.file = file; this.format = i.format; this.arch = i.arch; this.bias = i.bias; this.entry = i.entry; this.imageBase = i.imageBase; this.imports = i.imports; this.exports = i.exports;
    this.starts = i.starts; this.ptrs = i.ptrs; this.os = i.os; this.thumb = i.thumb ?? new Set(); this.context = i.context ?? {}; this.pe = i.pe; this.elf = i.elf; this.macho = i.macho;
    this.segs = i.segs.filter((s) => s.end > s.start).sort((a, b) => a.start - b.start);
    this.types = new TypeDb({ ...i.abi, ldbl: longDoubleOf(i.arch, i.os) });
    for (const s of i.syms) this.addSym(s);
    for (const e of i.exports) if (e.addr && e.name && !e.forward) this.addSym({ addr: e.addr, name: e.name, kind: 'export', size: 0, source: 'export' });
    for (const m of i.imports) { if (m.addr) { this.importAt.set(m.addr, m); if (!this.symsAt.has(m.addr)) this.addSym({ addr: m.addr, name: m.name, kind: 'import', size: 0, source: 'import' }); } }
    if (i.entry !== undefined && !this.symsAt.has(i.entry)) this.addSym({ addr: i.entry, name: 'entry', kind: 'func', size: 0, source: 'entry' });
  }
  addSym(s: Sym) {
    const old = this.symsAt.get(s.addr);
    const rank = (x: Sym) => (x.source === 'user' ? 9 : x.kind === 'import' ? 5 : x.kind === 'export' ? 4 : x.kind === 'func' ? (x.source === 'entry' ? 1 : 3) : x.kind === 'data' ? 2 : 0);
    // Several names of the same rank (atan2, __atan2, atan2f32x): the plain one, then the shortest
    const own = (x: Sym) => (x.name.startsWith('_') ? 1 : 0), nicer = (x: Sym, y: Sym) => own(x) < own(y) || (own(x) === own(y) && x.name.length < y.name.length && x.name.length > 0);
    if (!old || rank(s) > rank(old) || (rank(s) === rank(old) && nicer(s, old))) this.symsAt.set(s.addr, s);
    if (s.name && !this.byName.has(s.name)) this.byName.set(s.name, s.addr);
  }
  #others: { size: number; at: Map<number, string[]> } | null = null;
  /** The other names of an address: aliases of a function of a library, identical functions that the linker merged. */
  aliases(a: number): string[] {
    if (this.#others?.size !== this.byName.size) { const at = new Map<number, string[]>(); for (const [n, x] of this.byName) { const l = at.get(x); if (l) l.push(n); else at.set(x, [n]); } this.#others = { size: this.byName.size, at }; }
    const main = this.symsAt.get(a)?.name; return (this.#others!.at.get(a) ?? []).filter((n) => n !== main);
  }

  // ---------- Memory ----------
  seg(a: number): Seg | undefined {
    const l = this.#last;
    if (l && a >= l.start && a < l.end) return l;
    let lo = 0, hi = this.segs.length - 1;
    while (lo <= hi) {
      const m = (lo + hi) >> 1, s = this.segs[m];
      if (a < s.start) hi = m - 1; else if (a >= s.end) lo = m + 1; else return (this.#last = s);
    }
    return undefined;
  }
  mapped(a: number) { return this.seg(a) !== undefined; }
  isExec(a: number) { return this.seg(a)?.x ?? false; }
  /** Reads at most n bytes; zeros for the uninitialized part; null if not mapped. */
  read(a: number, n: number): Uint8Array | null {
    const s = this.seg(a);
    if (!s) return null;
    const o = a - s.start, avail = Math.min(n, s.end - a);
    if (o + avail <= s.data.length) {
      if (avail === n) return s.data.subarray(o, o + n);
      const more = this.seg(s.end) ? this.read(s.end, n - avail) : null;
      if (!more) return s.data.subarray(o, o + avail);
      const r = new Uint8Array(avail + more.length);
      r.set(s.data.subarray(o, o + avail));
      r.set(more, avail);
      return r;
    }
    const r = new Uint8Array(avail);
    if (o < s.data.length) r.set(s.data.subarray(o, Math.min(s.data.length, o + avail)));
    return r;
  }
  #system?: boolean;
  /** Code that runs with every right: firmware, boot code, kernel, driver, kernel module. Not the applications of an operating system. */
  get system(): boolean {
    if (this.#system === undefined) {
      const e = this.elf, m = this.macho;
      this.#system = this.os === 'baremetal' || this.os === 'efi' || this.arch.cpu === 'x16' || this.format === 'Linux kernel' || this.format === 'LE' || !!this.pe?.isDriver
        || !!e?.sections.some((s) => /^(\.gnu\.linkonce\.this_module|\.modinfo|__ksymtab(_gpl)?|\.init\.text|\.multiboot\w*|\.altinstructions)$/.test(s.name))
        || !!m && (m.fileType === 'KEXT_BUNDLE' || m.fileType === 'FILESET' || m.segments.some((s: { name: string }) => /^__(KLD|PRELINK_TEXT|TEXT_EXEC)$/.test(s.name)));
    }
    return this.#system;
  }
  initialized(a: number) { const s = this.seg(a); return !!s && a - s.start < s.data.length; }
  u8(a: number): number { const s = this.seg(a); return s ? s.data[a - s.start] ?? 0 : 0; }
  num(a: number, n: number): number {
    const b = this.read(a, n);
    if (!b || b.length < n) return 0;
    let v = 0;
    if (this.arch.le) for (let i = n - 1; i >= 0; i--) v = v * 256 + b[i]; else for (let i = 0; i < n; i++) v = v * 256 + b[i];
    return v;
  }
  big(a: number, n: number): bigint {
    const b = this.read(a, n);
    if (!b || b.length < n) return 0n;
    let v = 0n;
    if (this.arch.le) for (let i = n - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); else for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(b[i]);
    return v;
  }
  i32(a: number): number { return this.num(a, 4) | 0; }
  get psize() { return this.arch.ptr ?? (this.arch.bits === 64 ? 8 : this.arch.bits === 16 ? 2 : 4); }
  /** Pointer at the address, relocations included, brought back to the internal space. */
  ptr(a: number): number {
    const t = this.ptrs.get(a);
    if (t !== undefined) return t;
    if (this.psize === 8) { const v = this.big(a, 8); return this.toOff(v); }
    return this.num(a, this.psize);
  }
  cstr(a: number, max = 2048): string {
    const b = this.read(a, max);
    if (!b) return '';
    let e = b.indexOf(0);
    if (e < 0) e = b.length;
    return Buffer.from(b.buffer, b.byteOffset, e).toString('utf8');
  }
  wstr(a: number, max = 2048): string {
    const b = this.read(a, max * 2);
    if (!b) return '';
    let n = 0;
    while (n + 1 < b.length && (b[n] || b[n + 1])) n += 2;
    return Buffer.from(b.slice(0, n)).toString('utf16le');
  }
  #table?: ExecTable | null; #fetch?: Fetch;
  /** Table of the instructions that nds.exec.it executes (Andes processors), or null. */
  get execTable(): ExecTable | null { return (this.#table === undefined && (this.#table = /AndeStar/.test(this.arch.lang) ? findExecTable(this) : null), this.#table!); }
  /** Reads the code for the instruction decoder, which finds there the instructions of the table too. */
  get fetch(): Fetch { return this.#fetch ??= Object.assign((x: bigint, n: number) => { const o = this.toOff(x); return o < 0 ? null : this.read(o, n); }, this.execTable ? { itab: this.va(this.execTable.at) } : {}); }
  /** Internal address ↔ real virtual address (high-address kernels). */
  va(a: number): bigint { return this.bias ? BigInt.asUintN(64, this.bias + BigInt(a)) : BigInt(a); }
  toOff(v: bigint): number { const r = this.bias ? BigInt.asIntN(64, v - this.bias) : v; return r >= 0n && r <= 9007199254740991n ? Number(r) : -1; }
  fmt(a: number): string { return '0x' + this.va(a).toString(16); }
  fileOff(a: number): number { const s = this.seg(a); return s && s.fileOff >= 0 && a - s.start < s.data.length ? s.fileOff + a - s.start : -1; }
  fromFileOff(o: number): number { for (const s of this.segs) if (s.fileOff >= 0 && o >= s.fileOff && o < s.fileOff + s.data.length) return s.start + o - s.fileOff; return -1; }
  get imageEnd() { return this.segs.length ? this.segs[this.segs.length - 1].end : 0; }
  get imageStart() { return this.segs.length ? this.segs[0].start : 0; }
  get execSegs() { return this.segs.filter((s) => s.x && s.data.length); }
  /**
   * Adds the memory the start-up code fills: each block becomes a segment of its own (readable, writable, executable, as
   * the RAM of a microcontroller), and the original of a plain copy is data of the image (it is never run where it is).
   * A block that overlaps a segment is left out. Answers the blocks added.
   */
  addMemory(blocks: { addr: number; data: Uint8Array; from?: number }[]): number {
    let n = 0;
    for (const b of blocks) {
      const end = b.addr + b.data.length; if (!b.data.length || this.segs.some((s) => b.addr < s.end && end > s.start)) continue;
      this.segs.push({ name: `ram_${b.addr.toString(16)}`, start: b.addr, end, data: b.data, r: true, w: true, x: true, fileOff: -1 });
      this.copies.push({ addr: b.addr, size: b.data.length, ...(b.from !== undefined ? { from: b.from } : {}) });
      n++;
    }
    this.segs.sort((a, b) => a.start - b.start); this.#last = undefined;
    return n;
  }
  displayName(a: number): string | undefined { const s = this.symsAt.get(a); return s ? demangle(s.name) ?? s.name : undefined; }
  #hash?: string;
  get sha256() { return (this.#hash ??= createHash('sha256').update(this.file).digest('hex')); }
}

/** “long double” in the C of a system: the extended format of x86 and of the 68000, quadruple precision, a pair of doubles, or a double. */
function longDoubleOf(a: Arch, os: string): string {
  const l = a.lang, quad = 'float16', plain = 'double'; if (a.ldbl) return a.ldbl;
  if (/^x86/.test(l)) return os === 'windows' || os === 'efi' ? plain : os === 'android' ? (a.bits === 64 ? quad : plain) : 'float10'; if (/^(?:68|Coldfire)/i.test(l)) return 'float10';
  if (/^AARCH64/.test(l)) return /^(?:macos|ios|windows)$/.test(os) ? plain : quad; if (/^(?:RISCV|Loongarch|sparc)/i.test(l)) return quad;
  if (/^MIPS/.test(l)) return a.bits === 64 && !/^(?:o32|o64|eabi)/.test(a.compiler) ? quad : plain;
  // (the C library of Linux and that of Mac OS X on PowerPC; the others, musl among them, keep a double)
  return /^PowerPC/.test(l) && /^(?:linux|macos)$/.test(os) ? 'ibm128' : plain;
}
// ---------- SLEIGH language choice ----------
const cc = (lang: string, want: string[]) => { const l = language(lang); for (const w of want) if (l.compilers.some((c) => c.id === w)) return w; return l.compilers[0].id; };
function mk(cpu: Cpu, bits: number, le: boolean, lang: string, want: string[], display: string): Arch {
  try { language(lang); } catch { throw new Error(`Processor not supported: ${display}`); }
  return { cpu, bits, le, lang, compiler: cc(lang, want), display };
}
function peArch(pe: Pe, go: boolean): Arch {
  const w = go ? ['golang', 'windows'] : ['windows', 'default'];
  switch (pe.machine) {
    case 0x14c: return mk('x86', 32, true, 'x86:LE:32:default', w, 'x86');
    case 0x8664: return mk('x64', 64, true, 'x86:LE:64:default', w, 'x86-64');
    case 0xaa64: case 0xa641: case 0xa64e: return mk('arm64', 64, true, 'AARCH64:LE:64:v8A', w, 'ARM64');
    case 0x1c0: case 0x1c2: case 0x1c4: return mk('arm', 32, true, 'ARM:LE:32:v8', w, 'ARM');
    case 0x166: return mk('other', 32, true, 'MIPS:LE:32:default', w, 'MIPS');
    case 0x1f0: return mk('other', 32, true, 'PowerPC:LE:32:default', w, 'PowerPC');
    case 0x1f2: return mk('other', 64, false, 'PowerPC:BE:64:VLE-32addr', w, 'PowerPC (Xbox 360)');
    case 0x1a6: return mk('other', 32, true, 'SuperH4:LE:32:default', w, 'SH-4');
    case 0x5032: return mk('other', 32, true, 'RISCV:LE:32:default', w, 'RISC-V 32');
    case 0x5064: return mk('other', 64, true, 'RISCV:LE:64:default', w, 'RISC-V 64');
    case 0x6264: return mk('other', 64, true, 'Loongarch:LE:64:lp64d', w, 'LoongArch64');
    default: throw new Error(`PE machine not supported: ${pe.machineName}`);
  }
}
/** Another language for the same processor; the convention of calls stays when the new one has it. */
function setLanguage(arch: Arch, id: string, compiler?: string) { const c = language(id).compilers; arch.lang = id; if (compiler) arch.compiler = compiler; else if (!c.some((x) => x.id === arch.compiler)) arch.compiler = c[0].id; }
/** Processors with several sets of instructions (PowerPC, RISC-V): the one this code was made for, from what the file says or from its instructions. What is worth saying about it. */
function refine(arch: Arch, machine: number, flags: number[], le: boolean, parts: { name: string; x: boolean; data: Uint8Array | null }[]): string[] {
  const code = parts.filter((p) => p.x && p.data?.length).map((p) => p.data!), named = (n: string) => parts.filter((p) => p.name === n && p.data?.length).map((p) => p.data!); let id: string | null = null, said: string[] = [];
  arch.fp = floatAbi(machine, flags, le, named); arch.ldbl = longDouble(machine, le, named);
  if (machine === 20 || machine === 21) id = ppcVariant(code, le, machine === 21 ? 64 : 32, named('.PPC.EMB.apuinfo'));
  else if (machine === 243) { const c = riscvVariant(code, arch.bits === 64 ? 64 : 32, named('.riscv.attributes')); id = c.lang; said = c.notes; }
  if (id && id !== arch.lang) try { setLanguage(arch, id); } catch { /* a grammar that is not here: the usual one stays */ }
  return said;
}
function elfArch(e: Elf, go: boolean): Arch {
  const g = go ? ['golang', 'gcc', 'default'] : ['gcc', 'default'], E = e.le ? 'LE' : 'BE';
  switch (e.machine) {
    case 3: return mk('x86', 32, true, 'x86:LE:32:default', g, 'x86');
    case 6: return mk('x86', 32, true, 'x86:LE:32:default', g, 'x86 (Intel MCU)');
    case 62: return { ...mk('x64', 64, true, 'x86:LE:64:default', g, e.is64 ? 'x86-64' : 'x86-64 (x32)'), ...(e.is64 ? {} : { ptr: 4 }) };
    case 183: return { ...mk('arm64', 64, e.le, `AARCH64:${E}:64:v8A`, g, e.is64 ? 'ARM64' : 'ARM64 (ILP32)'), ...(e.is64 ? {} : { ptr: 4 }) };
    case 40: return mk('arm', 32, e.le, e.le ? 'ARM:LE:32:v8' : 'ARM:BE:32:v8', g, 'ARM');
    case 8: {
      const r6 = (e.flags >>> 28) >= 9, micro = !!(e.flags & 0x02000000);
      if (e.is64) return mk('other', 64, e.le, `MIPS:${E}:64:${r6 ? 'R6' : 'default'}`, g, 'MIPS64');
      // N32: registers of 64 bits and pointers of 32
      if (e.flags & 0x20) return { ...mk('other', 64, e.le, `MIPS:${E}:64:${r6 ? '64-32R6addr' : '64-32addr'}`, ['n32', ...g], 'MIPS64 (N32)'), ptr: 4 };
      return mk('other', 32, e.le, `MIPS:${E}:32:${r6 ? 'R6' : micro ? 'micro' : 'default'}`, g, micro ? 'microMIPS' : 'MIPS');
    }
    case 20: return mk('other', 32, e.le, `PowerPC:${E}:32:default`, g, 'PowerPC');
    case 21: return mk('other', 64, e.le, `PowerPC:${E}:64:${e.le ? 'A2ALT' : 'default'}`, g, 'PowerPC64');
    case 243: return mk('other', e.is64 ? 64 : 32, true, `RISCV:LE:${e.is64 ? 64 : 32}:default`, g, e.is64 ? 'RISC-V 64' : 'RISC-V 32');
    case 258: return mk('other', e.is64 ? 64 : 32, true, `Loongarch:LE:${e.is64 ? '64:lp64d' : '32:ilp32d'}`, g, 'LoongArch');
    // (18: a 32-bit program that uses the 64-bit registers of V9; 2: V8, LEON included)
    case 2: return mk('other', 32, false, 'sparc:BE:32:V8', g, 'SPARC'); case 18: return mk('other', 32, false, 'sparc:BE:32:V8plus', g, 'SPARC V8+');
    case 43: return mk('other', 64, false, 'sparc:BE:64:default', g, 'SPARC64');
    case 4: { const cf = !!(e.flags & 0x0f) && !(e.flags & 0x810000), cpu32 = (e.flags & 0x810000) === 0x810000; return mk('other', 32, false, `68000:BE:32:${cf ? 'Coldfire' : cpu32 ? 'CPU32' : 'default'}`, g, cf ? 'ColdFire' : cpu32 ? 'CPU32' : '68000'); }
    case 42: return mk('other', 32, e.le, `SuperH4:${E}:32:default`, g, 'SuperH');
    case 83: return mk('other', 16, true, 'avr8:LE:16:extended', g, 'AVR');
    case 94: return mk('other', 32, e.le, `Xtensa:${E}:32:default`, g, 'Xtensa');
    case 105: return mk('other', 16, true, 'TI_MSP430:LE:16:default', g, 'MSP430');
    case 44: return mk('other', 32, true, 'tricore:LE:32:default', g, 'TriCore');
    case 87: case 36: case 0x9080: return mk('other', 32, true, 'V850:LE:32:default', g, 'V850');
    case 53: return mk('other', 16, false, 'HC-12:BE:16:default', g, '68HC12');
    case 71: return mk('other', 16, false, 'HC08:BE:16:default', g, '68HC08');
    case 72: return mk('other', 16, false, 'HC05:BE:16:default', g, '68HC05');
    case 117: case 120: return mk('other', 16, true, `M16C/${e.machine === 120 && e.flags & 0x78 ? '80' : '60'}:LE:16:default`, g, 'M16C');
    case 118: return mk('other', 16, true, 'dsPIC33F:LE:24:default', g, 'dsPIC');
    case 165: return mk('other', 16, false, '8051:BE:16:default', g, '8051');
    case 177: return mk('other', 16, true, 'CR16C:LE:16:default', g, 'CR16');
    case 185: case 0x18ad: return mk('other', 32, false, 'avr32:BE:32:default', g, 'AVR32');
    case 220: return mk('other', 16, true, 'z80:LE:16:default', g, 'Z80');
    case 254: return mk('other', 16, true, '6502:LE:16:default', g, '6502');
    case 247: return mk('other', 64, e.le, `eBPF:${E}:64:default`, g, 'eBPF');
    case 15: return mk('other', 32, false, 'pa-risc:BE:32:default', g, 'PA-RISC');
    case 167: return mk('other', 32, e.le, `NDS32:${E}:32:default`, g, 'NDS32');
    case 164: return mk('other', 32, true, 'Hexagon:LE:32:default', g, 'Hexagon');
    // Processor without a SLEIGH description: structures, symbols and strings remain readable, without disassembly
    default: return mk('other', e.is64 ? 64 : 32, e.le, `DATA:${E}:64:default`, [e.is64 ? 'pointer64' : 'pointer32', 'pointer64'], `${e.machineName} (no disassembly)`);
  }
}
function machoArch(m: MachO): Arch {
  switch (m.cputype) {
    case 7: return mk('x86', 32, true, 'x86:LE:32:default', ['gcc'], 'x86');
    case 0x01000007: return mk('x64', 64, true, 'x86:LE:64:default', ['gcc'], 'x86-64');
    case 0x0100000c: return mk('arm64', 64, true, 'AARCH64:LE:64:AppleSilicon', ['default'], m.arch);
    case 0x0200000c: return mk('arm64', 64, true, 'AARCH64:LE:64:v8A', ['default'], 'arm64_32');
    case 12: return mk('arm', 32, true, 'ARM:LE:32:v8', ['default'], 'ARM');
    case 18: return mk('other', 32, false, 'PowerPC:BE:32:default', ['macosx', 'default'], 'PowerPC');
    case 0x01000012: return mk('other', 64, false, 'PowerPC:BE:64:default', ['macosx', 'default'], 'PowerPC64');
    default: throw new Error(`Mach-O processor not supported: ${m.arch}`);
  }
}

// ---------- Loaders ----------
const u8view = (d: Uint8Array, o: number, n: number) => d.subarray(Math.min(d.length, Math.max(0, o)), Math.max(0, Math.min(d.length, o + n)));
const hasGo = (d: Uint8Array) => { const b = Buffer.from(d.buffer, d.byteOffset, d.byteLength); return b.includes('\xff Go buildinf:', 0, 'latin1') || b.includes('Go build ID: "', 0, 'latin1') || b.includes('\0.gopclntab\0', 0, 'latin1') || b.includes('__gopclntab', 0, 'latin1'); };

/** Their names in the C library of Visual C++. */
const LOAD_CONFIG: [string, string][] = [['securityCookie', '__security_cookie'], ['guardCFCheck', '__guard_check_icall_fptr'], ['guardCFDispatch', '__guard_dispatch_icall_fptr'], ['guardXFGCheck', '__guard_xfg_check_icall_fptr'], ['guardXFGDispatch', '__guard_xfg_dispatch_icall_fptr'], ['guardXFGTableDispatch', '__guard_xfg_table_dispatch_icall_fptr'], ['castGuard', '__castguard_check_failure_os_handled_fptr'], ['guardMemcpy', '__guard_memcpy_fptr']];
export function loadPe(file: Uint8Array): Program {
  const pe = parsePe(file, { entropies: true });
  const base = pe.base > 9007199254740991n ? Number(pe.base & 0xffffffffffffn) : Number(pe.base);
  const bias = pe.base - BigInt(base);
  const arch = peArch(pe, hasGo(file));
  const segs: Seg[] = [{ name: 'HEADER', start: base, end: base + Math.max(pe.headerSize, 0x200), data: u8view(file, 0, pe.headerSize), r: true, w: false, x: false, fileOff: 0 }];
  for (const s of pe.sections) {
    const size = Math.max(s.vsize, Math.min(s.rsize, s.vsize || s.rsize));
    if (!size) continue;
    segs.push({ name: s.name || `sec_${s.va.toString(16)}`, start: base + s.va, end: base + s.va + size, data: u8view(file, s.raw, Math.min(s.rsize, size)), r: s.r, w: s.w, x: s.x, fileOff: s.raw });
  }
  const starts: ProgramInput['starts'] = [];
  const add = (rva: number, source: string, end?: number) => starts.push({ addr: base + rva, end: end === undefined ? undefined : base + end, source });
  if (pe.entry) add(pe.entry, 'entry');
  for (const e of pe.exports) if (!e.forward && pe.sections.some((s) => s.x && e.rva >= s.va && e.rva < s.va + s.vsize)) add(e.rva, 'export');
  for (const t of pe.tls) add(t, 'tls');
  {
    const rt = pe.runtime.slice().sort((a, b) => a.start - b.start);
    for (let i = 0; i < rt.length; i++) {
      if (rt[i].chained) continue;
      let end = rt[i].end;
      while (i + 1 < rt.length && rt[i + 1].chained && rt[i + 1].start === end) end = rt[++i].end;
      add(rt[i].chained ? rt.slice(0, i).reverse().find((r) => !r.chained)!.start : rt[i].start, 'pdata', end);
    }
  }
  for (const g of pe.guardFunctions) add(g, 'cfg');
  const ptrs = new Map<number, number>();
  const b = new Bin(file);
  for (const r of pe.relocs) {
    const o = pe.rvaToOff(r.rva);
    if (o < 0) continue;
    if (r.type === 10 && b.has(o, 8)) { const v = b.u64(o) - pe.base; if (v >= 0n && v < BigInt(pe.imageSize)) ptrs.set(base + r.rva, base + Number(v)); }
    else if (r.type === 3 && b.has(o, 4)) { const v = b.u32(o) - Number(pe.base & 0xffffffffn); if (v >= 0 && v < pe.imageSize) ptrs.set(base + r.rva, base + v); }
  }
  const syms: Sym[] = [];
  // COFF symbol table (MinGW)
  try {
    const peo = b.u32(0x3c), sp = b.u32(peo + 12), n = b.u32(peo + 16);
    if (sp && n && b.has(sp, n * 18)) {
      const st = sp + n * 18;
      for (let i = 0; i < n; i++) {
        const o = sp + i * 18, sec = b.i16(o + 12), cls = b.u8(o + 16), ty = b.u16(o + 14);
        const nm = b.u32(o) ? b.fixstr(o, 8) : b.cstr(st + b.u32(o + 4), 2048);
        if (sec > 0 && pe.sections[sec - 1] && (cls === 2 || (cls === 3 && ty === 0x20)) && nm && !nm.startsWith('.')) {
          const s = pe.sections[sec - 1], addr = base + s.va + b.u32(o + 8), fn = ty === 0x20 || (s.x && cls === 2);
          syms.push({ addr, name: arch.bits === 32 && nm.startsWith('_') ? nm.slice(1) : nm, kind: fn ? 'func' : 'data', size: 0, source: 'coff' });
          if (fn && s.x) starts.push({ addr, source: 'symbol' });
        }
        i += b.u8(o + 17);
      }
    }
  } catch { /* table missing */ }
  // Variables the loader fills or the compiler uses for its checks: the load configuration says where they are
  for (const [k, n] of LOAD_CONFIG) { const v = pe.loadConfig?.[k], a = typeof v === 'string' ? Number(BigInt(v) - bias) : 0; if (a > base && segs.some((s) => a >= s.start && a < s.end) && !syms.some((s) => s.addr === a)) syms.push({ addr: a, name: n, kind: 'data', size: pe.is64 ? 8 : 4, source: 'load config' }); }
  const p = new Program(file, {
    format: 'PE', arch, segs, bias, entry: pe.entry ? base + pe.entry : undefined, imageBase: base, syms, starts, ptrs, pe, os: pe.isEfi ? 'efi' : 'windows',
    imports: pe.imports.map((m) => ({ name: m.name.startsWith('#') ? `${m.dll.replace(/\.\w+$/, '')}_${m.ordinal}` : m.name, lib: m.dll, addr: base + m.iat, ordinal: m.ordinal, delay: m.delay })),
    exports: pe.exports.map((e) => ({ name: e.name || `ordinal_${e.ordinal}`, addr: base + e.rva, ordinal: e.ordinal, forward: e.forward })),
    abi: arch.bits === 64 ? ABI_LLP64 : ABI_ILP32_WIN,
  });
  const x = pe.tlsBlock; if (x && x.end >= x.start && x.start > 0 && x.end <= pe.imageSize) p.tls = { parts: x.end > x.start ? [{ at: base + x.start, off: 0, size: x.end - x.start }] : [], size: x.end - x.start + x.zero, align: x.align, machine: APART, vars: [], words: new Map() };
  return p;
}


/** Tables of an ELF file meant for the loader: from its sections, or from its dynamic table when they are gone. */
function linkTables(e: Elf): [number, number][] {
  const out: [number, number][] = e.sections.filter((s) => s.flags & 2 && s.size && ([2, 3, 4, 5, 7, 9, 11, 19].includes(s.type) || (s.type >= 0x60000001 && s.type <= 0x60000002) || s.type >= 0x6fffff00 && s.type <= 0x6fffffff || s.type === 0x6ffffff6)).map((s) => [s.addr, s.addr + s.size]);
  const at = (t: number) => e.dynamic.find((d) => d.tag === t)?.value;
  for (const [tag, size] of [[17, 18], [7, 8], [23, 2], [5, 10], [36, 35], [0x6000000f, 0x60000010], [0x60000011, 0x60000012]]) { const a = at(tag), n = at(size); if (a && n) out.push([a, a + n]); }
  const sym = at(6), str = at(5); if (sym && str && str > sym && str - sym < 1 << 26) out.push([sym, str]);
  return out;
}

export function loadElf(file: Uint8Array): Program {
  const e = parseElf(file, { entropies: true });
  const arch = elfArch(e, hasGo(file));
  // from the sections, or the segments when they are gone (0x70000003: the attributes of RISC-V)
  const own = e.sections.some((s) => s.flags & 4 && s.type === 1 && s.size), said = refine(arch, e.machine, [e.flags], e.le, [
    ...e.sections.filter((s) => s.type !== 8 && s.size && (own || !(s.flags & 4))).map((s) => ({ name: s.type === 0x70000003 && e.machine === 243 ? '.riscv.attributes' : s.name, x: !!(s.flags & 4) && s.type === 1, data: u8view(file, s.off, s.size) })),
    ...(own ? [] : e.segments.filter((s) => s.type === 1 && s.flags & 1).map((s) => ({ name: '', x: true, data: u8view(file, s.off, s.filesz) }))), ...(e.sections.length ? [] : e.segments.filter((s) => s.type === 0x70000003).map((s) => ({ name: '.riscv.attributes', x: false, data: u8view(file, s.off, s.filesz) })))]);
  if (e.type === 1) { const o = loadObjects(file, [readElfObject(file)], arch, 'ELF', e); if (said.length) o.loadWarnings = [...said, ...(o.loadWarnings ?? [])]; return o; }
  const bias = e.base;
  const segs: Seg[] = [];
  const secAddr: number[] = [];
  if (e.type === 1 || (!e.segments.some((s) => s.type === 1) && e.sections.length)) {
    // Relocatable object: the allocated sections are placed end to end.
    let at = 0x100000;
    for (const s of e.sections) {
      secAddr[s.index] = s.addr;
      if (!(s.flags & 2) || !s.size) continue;
      const al = Math.max(16, s.align || 1);
      at = Math.ceil(at / al) * al;
      secAddr[s.index] = e.type === 1 ? at : s.addr;
      segs.push({ name: s.name, start: secAddr[s.index], end: secAddr[s.index] + s.size, data: s.type === 8 ? new Uint8Array(0) : u8view(file, s.off, s.size), r: true, w: !!(s.flags & 1), x: !!(s.flags & 4), fileOff: s.type === 8 ? -1 : s.off });
      at += s.size + 64;
    }
  } else {
    // Segments, refined by the sections when they exist (more precise permissions and names).
    const alloc = e.sections.filter((s) => s.flags & 2 && s.size && s.type !== 0 && !(s.flags & 0x400 && s.type === 8)).sort((a, b) => a.addr - b.addr);
    for (const g of e.segments.filter((s) => s.type === 1 && s.memsz)) {
      const R = !!(g.flags & 4), W = !!(g.flags & 2), X = !!(g.flags & 1), end = g.vaddr + g.memsz;
      let cur = g.vaddr;
      const part = (a: number, z: number, name: string, x: boolean, w: boolean) => { if (z <= a) return; const fo = g.off + a - g.vaddr, inFile = Math.max(0, Math.min(z - a, g.filesz - (a - g.vaddr))); segs.push({ name, start: a, end: z, data: u8view(file, fo, inFile), r: R, w, x, fileOff: inFile ? fo : -1 }); };
      for (const s of alloc) {
        if (s.addr < cur || s.addr >= end) continue;
        part(cur, s.addr, `LOAD_${g.vaddr.toString(16)}`, X && !alloc.length, W);
        part(s.addr, Math.min(end, s.addr + s.size), s.name, X && !!(s.flags & 4), W && !!(s.flags & 1));
        cur = Math.min(end, s.addr + s.size);
      }
      part(cur, end, `LOAD_${g.vaddr.toString(16)}`, X && !alloc.some((s) => s.flags & 4), W);
    }
  }
  const starts: ProgramInput['starts'] = [], syms: Sym[] = [], thumb = new Set<number>(), imports: Import[] = [], exports: Export[] = [];
  const isArm = e.machine === 40, thumbEntry = isArm && e.entry & 1;
  const fix = (a: number) => (isArm ? a & ~1 : a) >>> 0 === (isArm ? a & ~1 : a) ? (isArm ? a & ~1 : a) : isArm ? a - (a % 2) : a;
  const symAddr = (s: (typeof e.symbols)[0]) => (e.type === 1 ? (secAddr[s.shndx] ?? 0) + s.value : s.value); let entry1 = e.entry ? fix(e.entry) : undefined;
  for (const s of [...e.dynsyms, ...e.symbols]) {
    if (!s.name || s.shndx === 0 || s.shndx >= 0xff00 && s.shndx !== 0xfff1) continue;
    let a = symAddr(s);
    if (isArm && s.name[0] === '$') { if (/^\$t(\.|$)/.test(s.name)) thumb.add(a); continue; }
    if (s.name[0] === '$' && /^\$[xd](\.|$)/.test(s.name)) continue;
    if (s.type === 2 || s.type === 10) {
      if (isArm && a & 1) { thumb.add(a - 1); a -= 1; }
      syms.push({ addr: a, name: s.name, kind: 'func', size: s.size, source: s.dynamic ? 'dynsym' : 'symtab' });
      starts.push({ addr: a, end: s.size ? a + s.size : undefined, source: 'symbol' });
    } else if (s.type === 1) syms.push({ addr: a, name: s.name, kind: 'data', size: s.size, source: s.dynamic ? 'dynsym' : 'symtab' });
    else if (s.type === 0 && a) syms.push({ addr: a, name: s.name, kind: 'label', size: 0, source: 'symtab' });
    if (s.dynamic && s.bind !== 0 && s.vis !== 2) exports.push({ name: s.name, addr: a });
  }
  // Relocations
  const ptrs = new Map<number, number>(), redirects = new Map<number, number>(), resolvers = new Map<number, number>();
  const lib = new Map<string, string>();
  for (const [f, vs] of Object.entries(e.versions.needs)) for (const v of vs) lib.set(v, f);
  const seenImp = new Set<string>();
  const b = new Bin(file, e.le);
  const inFile = (a: number) => { const o = e.vaToOff(a); return o >= 0 ? (e.is64 ? (e.base ? Number(BigInt.asIntN(64, b.u64(o)) - BigInt.asIntN(64, e.base)) : b.n64(o)) : b.u32(o)) : 0; };
  const slots = new Set<number>(), importSlot = (s: (typeof e.dynsyms)[0], a: number) => { if (slots.has(a)) return; slots.add(a); imports.push({ name: s.name, lib: s.version ? lib.get(s.version) ?? '' : '', addr: a, weak: s.bind === 2, version: s.version }); seenImp.add(s.name); };
  const codeAt = (a: number) => segs.some((s) => s.x && a >= s.start && a < s.end), words = descriptorSlots(e), P = e.is64 ? 8 : 4, gp = e.dynamic.find((d) => d.tag === 3)?.value ?? 0, late: [number, number][] = [], early = new Set<number>(), pairs = new Set<number>();
  if (e.type !== 1) for (const r of e.relocs) {
    const s = e.dynsyms[r.sym], ext = s && s.shndx === 0 && s.name, kind = relocKind(e.machine, r.type, r.sym);
    if (kind === 'rel') { const t = r.addend || inFile(r.off); if (t) ptrs.set(r.off, fix(t)); if (isArm && t & 1) thumb.add(t - 1); if (r.plt && words && e.machine === 15 && gp) ptrs.set(r.off + P, gp); }
    else if (kind === 'indirect') {
      const t = r.addend || inFile(r.off); if (!t) continue; const g = fix(t); if (isArm && t & 1) thumb.add(t - 1); starts.push({ addr: g, source: 'ifunc' });
      // SPARC: the loader rewrites the entry of the PLT
      if (codeAt(r.off) && !words) { redirects.set(r.off, g); early.add(g); } else { resolvers.set(r.off, g); if (words && e.machine === 21 && r.type === 247) { pairs.add(r.off); late.push([r.off, t]); } else ptrs.set(r.off, g); }
    }
    else if (ext) { if (kind !== 'other' || r.plt) importSlot(s, r.off); }
    else if (s && s.name && kind !== 'other') {
      const t = fix(s.value + (kind === 'abs' ? r.addend : 0)); if (s.type === 10) resolvers.set(r.off, t);
      // The loader rewrites the entry itself, or fills a descriptor with the address and the base register of the function
      if (codeAt(r.off) && !words) redirects.set(r.off, t); else if (r.plt && words) { if (e.machine === 15) { ptrs.set(r.off, t); if (gp) ptrs.set(r.off + P, gp); } else late.push([r.off, t]); } else ptrs.set(r.off, t);
    }
  }
  for (const [a, d] of late) for (const o of [0, P]) { const v = ptrs.get(d + o) ?? inFile(d + o); if (v) ptrs.set(a + o, v); }
  // MIPS: the global table follows the order of the symbols
  const mips = mipsGot(e); for (const { addr, sym } of mips.slots) if (sym.shndx === 0) { if (sym.name) importSlot(sym, addr); } else if (!ptrs.has(addr) && sym.value) ptrs.set(addr, sym.value);
  // PowerPC64 (ELFv1): a function symbol designates its descriptor, the code is where its first word says
  const behind = (a: number): number => { if (e.machine !== 21 || !words || e.type === 1 || codeAt(a)) return a; const t = ptrs.get(a) ?? inFile(a); return t && codeAt(t) ? t : a; };
  if (e.machine === 21 && words && e.type !== 1) {
    const place = new Map<number, number>(); for (const y of syms) if (y.kind === 'func' && !codeAt(y.addr)) { const t = ptrs.get(y.addr) ?? inFile(y.addr); if (t && codeAt(t)) place.set(y.addr, t); }
    const more: Sym[] = []; for (const y of syms) { const t = y.kind === 'func' ? place.get(y.addr) : undefined; if (t !== undefined) { more.push({ ...y, kind: 'data', size: 24 }); y.addr = t; } } syms.push(...more);
    for (const y of starts) { const t = place.get(y.addr); if (t !== undefined) { if (y.end) y.end = t + (y.end - y.addr); y.addr = t; } } for (const x of exports) { const t = place.get(x.addr); if (t !== undefined) x.addr = t; }
    const t = entry1 !== undefined && !codeAt(entry1) ? ptrs.get(entry1) ?? inFile(entry1) : 0; if (t && codeAt(t)) entry1 = t;
  }
  for (const s of e.type === 1 ? e.symbols : e.dynsyms) if (s.name && s.shndx === 0 && !seenImp.has(s.name)) imports.push({ name: s.name, lib: s.version ? lib.get(s.version) ?? '' : '', addr: 0, weak: s.bind === 2, version: s.version });
  const entry = entry1;
  if (thumbEntry) thumb.add(e.entry - 1);
  if (entry && e.type !== 1) starts.push({ addr: entry, source: 'entry' });
  // ARM: the mode (ARM or Thumb) of the exception-table functions is read from their first bytes
  const exidx = e.fdes.filter((f) => f.exidx);
  if (exidx.length) {
    const half = (a: number) => { const g = segs.find((s) => a >= s.start && a + 4 <= s.end); if (!g) return null; const o = a - g.start; if (o + 4 > g.data.length) return null; const dv = new DataView(g.data.buffer, g.data.byteOffset, g.data.length); return { h: dv.getUint16(o, e.le), w: dv.getUint32(o, e.le) }; };
    const kind = (a: number): 1 | 0 | -1 => { if (thumb.has(a)) return 1; if (a % 4) return 1; const x = half(a); if (!x) return -1; if ((x.h & 0xfe00) === 0xb400 || (x.h & 0xff80) === 0xb080 || x.h === 0xe92d || x.h === 0xf84d) return 1; return x.w >>> 28 === 0xe ? 0 : -1; };
    const k = exidx.map((f) => kind(f.start & ~1)), t = k.filter((x) => x === 1).length, n = k.filter((x) => x === 0).length;
    exidx.forEach((f, i) => { const a = (f.start & ~1) >>> 0, th = k[i] === 1 || (k[i] === -1 && t > n) || (k[i] === 0 && t > n * 20); if (!segs.some((s) => s.x && a >= s.start && a < s.end)) return; if (th) thumb.add(a); starts.push({ addr: a, source: 'exidx' }); });
  }
  for (const f of e.fdes) if (!f.exidx) starts.push({ addr: fix(f.start), end: f.end, source: 'eh_frame' });
  for (const a of [...e.initArray, ...e.finiArray]) { if (isArm && a & 1) thumb.add(a - 1); starts.push({ addr: fix(a), source: 'init_array' }); }
  if (e.init) starts.push({ addr: fix(e.init), source: 'init' });
  if (e.fini) starts.push({ addr: fix(e.fini), source: 'fini' });
  for (const y of starts) { const t = behind(y.addr); if (t !== y.addr) { if (y.end) y.end = t + (y.end - y.addr); y.addr = t; } }
  const p = new Program(file, {
    format: 'ELF', arch, segs, bias, entry, imageBase: segs.length ? Math.min(...segs.map((s) => s.start)) : 0, imports, exports, syms, starts, ptrs, elf: e, thumb,
    os: e.notes.some((n) => n.owner === 'Android') || e.interp.includes('/system/bin/linker') ? 'android' : e.osabi === 'standalone' || (!e.interp && e.osabi !== 'Linux' && !e.notes.some((n) => n.owner === 'GNU' && n.kind === 'ABI_TAG') && !e.needed.length && !Object.keys(e.versions.needs).length && e.machine !== 62 && e.machine !== 3 && e.machine !== 183) ? 'baremetal' : 'linux',
    abi: arch.ptr === 4 ? ABI_ILP32 : arch.bits === 64 ? ABI_LP64 : arch.bits === 16 ? ABI_16 : ABI_ILP32,
  });
  p.redirects = redirects; p.resolvers = resolvers; p.tls = e.type === 1 ? null : programTls(e, inFile);
  if (e.type !== 1) for (const s of e.symbols.length ? e.symbols : e.dynsyms) if (s.type === 10 && s.shndx) p.choosers.add(behind(fix(isArm ? s.value & ~1 : s.value))); for (const a of early) p.choosers.add(a); p.pairs = pairs;
  // PLT stubs → name of the import
  resolveElfPlt(p, e); for (const s of mips.stubs) { p.addSym({ addr: s.addr, name: s.name, kind: 'import', size: 0, source: 'plt' }); p.starts.push({ addr: s.addr, source: 'plt' }); }
  p.linkData = linkTables(e);
  if (said.length) p.loadWarnings = [...said, ...(p.loadWarnings ?? [])];
  return p;
}
/** Names the PLT entries by following their jump to the GOT. */
function resolveElfPlt(p: Program, e: Elf) {
  const got = new Map<number, string>();
  for (const m of p.imports) if (m.addr) got.set(m.addr, m.name);
  if (!got.size) return;
  const gotplt = e.sections.find((s) => s.name === '.got.plt')?.addr ?? e.sections.find((s) => s.name === '.got')?.addr ?? e.dynamic.find((d) => d.tag === 3)?.value ?? 0;
  for (const s of p.segs) {
    if (!s.x || !/^\.(plt|iplt|MIPS\.stubs)/.test(s.name)) continue;
    const d = s.data;
    if (p.arch.cpu === 'x64') {
      for (let i = 0; i + 6 <= d.length; i++) if (d[i] === 0xff && d[i + 1] === 0x25) { const t = s.start + i + 6 + (d[i + 2] | (d[i + 3] << 8) | (d[i + 4] << 16) | (d[i + 5] << 24)); const n = got.get(t); if (n) { let a = s.start + i; if (d[i - 1] === 0xf2) a--; if (d[a - s.start - 4] === 0xf3 && d[a - s.start - 3] === 0x0f && d[a - s.start - 2] === 0x1e) a -= 4; p.addSym({ addr: a, name: n, kind: 'import', size: 0, source: 'plt' }); p.starts.push({ addr: a, source: 'plt' }); } i += 5; }
    } else if (p.arch.cpu === 'x86') {
      for (let i = 0; i + 6 <= d.length; i++) if (d[i] === 0xff && (d[i + 1] === 0x25 || d[i + 1] === 0xa3)) { const v = (d[i + 2] | (d[i + 3] << 8) | (d[i + 4] << 16) | (d[i + 5] << 24)) >>> 0; const n = got.get(d[i + 1] === 0x25 ? v : (gotplt + v) >>> 0); if (n) { let a = s.start + i; if (i >= 4 && d[i - 4] === 0xf3 && d[i - 3] === 0x0f) a -= 4; p.addSym({ addr: a, name: n, kind: 'import', size: 0, source: 'plt' }); p.starts.push({ addr: a, source: 'plt' }); } i += 5; }
    } else if (p.arch.cpu === 'arm64') {
      const dv = new DataView(d.buffer, d.byteOffset, d.length);
      for (let i = 0; i + 8 <= d.length; i += 4) {
        const w = dv.getUint32(i, true);
        if ((w & 0x9f00001f) >>> 0 === 0x90000010) { const w2 = dv.getUint32(i + 4, true); if ((w2 & 0xffc003ff) >>> 0 === 0xf9400211) { let imm = ((w >>> 29) & 3) | (((w >>> 5) & 0x7ffff) << 2); if (imm & 0x100000) imm -= 0x200000; const pc = s.start + i; const t = pc - (pc % 4096) + imm * 4096 + ((w2 >>> 10) & 0xfff) * 8; const n = got.get(t); if (n) { let a = pc; if (i >= 4 && dv.getUint32(i - 4, true) === 0xd503245f) a -= 4; p.addSym({ addr: a, name: n, kind: 'import', size: 0, source: 'plt' }); p.starts.push({ addr: a, source: 'plt' }); } } }
      }
    } else if (p.arch.cpu === 'arm' && s.name === '.plt') {
      // add ip, pc, #x; add ip, ip, #y; ldr pc, [ip, #z]! — sometimes preceded by a Thumb stub “bx pc; nop”
      const dv = new DataView(d.buffer, d.byteOffset, d.length), le = p.arch.le, W = (o: number) => dv.getUint32(o, le);
      const imm = (w: number) => { const r = ((w >>> 8) & 15) * 2, v = w & 0xff; return r ? ((v >>> r) | (v << (32 - r))) >>> 0 : v; };
      const add = (a: number, n: string) => { p.addSym({ addr: a, name: n, kind: 'import', size: 0, source: 'plt' }); p.starts.push({ addr: a, source: 'plt' }); };
      for (let i = 0; i + 8 <= d.length; i += 4) {
        const w = W(i);
        if ((w & 0xfffff000) >>> 0 !== 0xe28fc000) continue;
        let t = s.start + i + 8 + imm(w), k = i + 4;
        while (k + 4 <= d.length && (W(k) & 0xfffff000) >>> 0 === 0xe28cc000) { t += imm(W(k)); k += 4; }
        const l = k + 4 <= d.length ? W(k) : 0;
        if ((l & 0xffdff000) >>> 0 !== 0xe59cf000 && (l & 0xfffff000) >>> 0 !== 0xe5bcf000) continue;
        const n = got.get((t + (l & 0xfff)) >>> 0);
        if (!n) continue;
        add(s.start + i, n);
        if (i >= 4 && dv.getUint16(i - 4, le) === 0x4778) { p.thumb.add(s.start + i - 4); add(s.start + i - 4, n); }
        i = k;
      }
    } else if (p.arch.lang.startsWith('RISCV') && s.name === '.plt') {
      const dv = new DataView(d.buffer, d.byteOffset, d.length);
      for (let i = 0; i + 16 <= d.length; i += 4) {
        const a = dv.getUint32(i, true), l = dv.getUint32(i + 4, true);
        if ((a & 0xfff) !== 0xe17 || (l & 0x707f) !== (p.arch.bits === 64 ? 0x3003 : 0x2003)) continue; // auipc t3; l[dw] t3
        const n = got.get(s.start + i + (a >> 12) * 4096 + (l >> 20));
        if (n) { p.addSym({ addr: s.start + i, name: n, kind: 'import', size: 0, source: 'plt' }); p.starts.push({ addr: s.start + i, source: 'plt' }); i += 12; }
      }
    } else if (s.name === '.plt') for (const x of pltByOrder(e)) if (x.own !== undefined) { if (!p.redirects.has(x.addr)) p.redirects.set(x.addr, x.own); } else { p.addSym({ addr: x.addr, name: x.name, kind: 'import', size: 0, source: 'plt' }); p.starts.push({ addr: x.addr, source: 'plt' }); }
  }
}

export function loadMacho(file: Uint8Array, archName?: string): Program {
  let data = file, sliceOff = 0;
  if (isFat(file)) {
    const sl = fatSlices(file);
    const pick = (archName ? sl.find((s) => s.arch === archName || s.arch.startsWith(archName)) : undefined) ?? sl.find((s) => s.arch.startsWith('arm64')) ?? sl.find((s) => s.arch === 'x86_64') ?? sl[0];
    if (archName && !sl.some((s) => s.arch.startsWith(archName))) throw new Error(`Architecture “${archName}” missing. Present: ${sl.map((s) => s.arch).join(', ')}`);
    data = file.subarray(pick.off, pick.off + pick.size);
    sliceOff = pick.off;
  }
  const m = parseMacho(data, { entropies: true });
  const arch = machoArch(m);
  if (isMachoObject(data)) return loadObjects(file, [readMachoObject(data)], arch, 'Mach-O');
  const high = m.segments.some((s) => s.vmaddr > Number.MAX_SAFE_INTEGER);
  if (high) throw new Error('Mach-O kernel at a very high address: extract the wanted kext first');
  const segs: Seg[] = [];
  for (const g of m.segments) {
    if (!g.vmsize || (g.name === '__PAGEZERO' && !g.fsize)) continue;
    const R = !!(g.init & 1), W = !!(g.init & 2), X = !!(g.init & 4), end = g.vmaddr + g.vmsize;
    let cur = g.vmaddr;
    const part = (a: number, z: number, name: string, x: boolean) => { if (z <= a) return; const inFile = Math.max(0, Math.min(z - a, g.fsize - (a - g.vmaddr))), fo = g.off + a - g.vmaddr; segs.push({ name, start: a, end: z, data: u8view(data, fo, inFile), r: R, w: W, x, fileOff: inFile ? sliceOff + fo : -1 }); };
    const secs = g.sections.filter((s) => s.size).sort((a, b) => a.addr - b.addr);
    for (const s of secs) {
      if (s.addr < cur || s.addr >= end) continue;
      part(cur, s.addr, g.name, false);
      part(s.addr, Math.min(end, s.addr + s.size), `${s.seg}.${s.name}`, X && ((s.flags & 0x80000400) !== 0 || s.name === '__text'));
      cur = Math.min(end, s.addr + s.size);
    }
    part(cur, end, g.name, X && !secs.length);
  }
  const starts: ProgramInput['starts'] = [], syms: Sym[] = [], thumb = new Set<number>(), ptrs = new Map<number, number>();
  const clean = (n: string) => (n.startsWith('_') ? n.slice(1) : n);
  for (const s of m.symbols) {
    if (s.type & 0xe0 || !s.name || (s.type & 0x0e) !== 0x0e) continue;
    let a = s.value;
    const sec = m.sections[s.sect - 1], fn = !!sec && (sec.flags & 0x80000400) !== 0;
    if (m.cputype === 12 && s.desc & 8) { thumb.add(a); a &= ~1; }
    syms.push({ addr: a, name: clean(s.name), kind: fn ? 'func' : 'data', size: 0, source: 'symtab' });
    if (fn && !/^(ltmp|L\d|l_)/.test(s.name)) starts.push({ addr: a, source: 'symbol' });
  }
  if (m.entry) starts.push({ addr: m.entry, source: 'entry' });
  for (const a of m.functionStarts) starts.push({ addr: m.cputype === 12 && a & 1 ? (thumb.add(a - 1), a - 1) : a, source: 'function_starts' });
  for (const f of m.fdes) starts.push({ addr: f.start, end: f.end, source: 'eh_frame' });
  for (const a of m.initFuncs) starts.push({ addr: a, source: 'init' });
  for (const [a, n] of m.stubs) { syms.push({ addr: a, name: clean(n), kind: 'import', size: 0, source: 'stub' }); starts.push({ addr: a, source: 'stub' }); }
  for (const c of m.objc.classes) for (const me of c.methods) if (me.imp) { syms.push({ addr: me.imp, name: `${me.cls ? '+' : '-'}[${c.name}${c.category ? `(${c.category})` : ''} ${me.name}]`, kind: 'func', size: 0, source: 'objc' }); starts.push({ addr: me.imp, source: 'objc' }); }
  for (const s of m.objc.selrefs) syms.push({ addr: s.addr, name: `sel_${s.name}`, kind: 'data', size: 0, source: 'objc' });
  for (const r of m.rebases) ptrs.set(r.addr, r.target);
  // objc_msgSend$selector stubs
  const selAt = new Map(m.objc.selrefs.map((q) => [q.addr, q.name]));
  for (const q of m.sections) {
    if (q.name !== '__objc_stubs') continue;
    const d = u8view(data, q.off, q.size), dv = new DataView(d.buffer, d.byteOffset, d.length);
    const put = (a: number, sel: number) => { const n = selAt.get(sel); if (n) { syms.push({ addr: a, name: `objc_msgSend$${n}`, kind: 'func', size: 0, source: 'objc' }); starts.push({ addr: a, source: 'stub' }); } };
    if (arch.cpu === 'arm64') for (let i = 0; i + 8 <= d.length; i += 4) { const w = dv.getUint32(i, true), v = dv.getUint32(i + 4, true); if ((w & 0x9f00001f) >>> 0 !== 0x90000001 || (v & 0xffc003ff) >>> 0 !== 0xf9400021) continue; let im = ((w >>> 29) & 3) | (((w >>> 5) & 0x7ffff) << 2); if (im & 0x100000) im -= 0x200000; const pc = q.addr + i; put(pc, pc - (pc % 4096) + im * 4096 + ((v >>> 10) & 0xfff) * 8); }
    else if (arch.cpu === 'x64') for (let i = 0; i + 13 <= d.length; i++) if (d[i] === 0x48 && d[i + 1] === 0x8b && d[i + 2] === 0x35) put(q.addr + i, q.addr + i + 7 + dv.getInt32(i + 3, true));
  }
  const inCf = m.sections.filter((q) => q.name === '__cfstring').map((q) => [q.addr, q.addr + q.size]), isCf = (a: number) => inCf.some(([lo, hi]) => a >= lo && a < hi);
  const prog = new Program(file, {
    format: 'Mach-O', arch, segs, bias: 0n, entry: m.entry, imageBase: m.base, syms, starts, ptrs, macho: m, thumb, os: /iOS|tvOS|watchOS|visionOS/.test(m.platform) ? 'ios' : 'macos',
    imports: m.binds.filter((x) => !isCf(x.addr)).map((x) => ({ name: clean(x.name), lib: x.lib, addr: x.addr, weak: x.weak })),
    exports: (m.exports.length ? m.exports : m.symbols.filter((s) => s.ext && (s.type & 0x0e) === 0x0e).map((s) => ({ name: s.name, addr: s.value }))).map((e: any) => ({ name: clean(e.name), addr: e.addr, forward: e.reexport })),
    abi: arch.bits === 64 ? ABI_LP64 : ABI_ILP32,
  });
  // Thread-local variables: the initial content of every thread, and descriptors with a function, a key and a place
  const local = m.sections.filter((q) => q.size && [0x11, 0x12].includes(q.flags & 255)).sort((a, c) => a.addr - c.addr);
  if (local.length) { const at = local[0].addr, end = Math.max(...local.map((q) => q.addr + q.size)); prog.tls = { parts: local.filter((q) => (q.flags & 255) === 0x11).map((q) => ({ at: q.addr, off: q.addr - at, size: q.size })), size: end - at, align: 16, machine: APART, vars: [], words: new Map() }; }
  // Objective-C constant strings
  for (const [lo, hi] of inCf) for (let a = lo; a + prog.psize * 4 <= hi; a += prog.psize * 4) { const t = prog.ptr(a + prog.psize * 2), n = prog.num(a + prog.psize * 3, prog.psize); if (t <= 0 || !prog.mapped(t) || n > 1 << 20) continue; const b = prog.read(t, n * (prog.num(a + prog.psize, 4) & 0x10 ? 2 : 1)); if (b) prog.cfstr.set(a, Buffer.from(b).toString(prog.num(a + prog.psize, 4) & 0x10 ? 'utf16le' : 'utf8')); }
  return prog;
}

/** Raw binary: language and base supplied by the caller. */
export function loadRaw(file: Uint8Array, opts: { lang: string; compiler?: string; base?: number; entry?: number; context?: Record<string, number>; segments?: { name: string; addr: number; off: number; size: number; w?: boolean; x?: boolean }[] }): Program {
  // Beyond 2^53 (64-bit kernels), addresses are counted from a bias: no digit is lost
  const l = language(opts.lang), far = (opts.base ?? 0) > 2 ** 52, bias = far ? BigInt(opts.base!) - 0x10000n : 0n, base = far ? 0x10000 : opts.base ?? 0;
  const cpu: Cpu = /^x86:LE:64/.test(l.id) ? 'x64' : /^x86:LE:32/.test(l.id) ? 'x86' : /^x86:LE:16/.test(l.id) ? 'x16' : /^AARCH64/.test(l.id) ? 'arm64' : /^ARM:/.test(l.id) ? 'arm' : 'other';
  const bits = /Thumb|Cortex/i.test(l.id) ? 32 : l.size;
  const context = { ...(opts.context ?? {}) };
  if (cpu === 'arm' && /Cortex|v8T|v7T/.test(l.variant)) context.TMode ??= 1;
  const segs: Seg[] = opts.segments?.length
    ? opts.segments.map((s) => ({ name: s.name, start: s.addr, end: s.addr + s.size, data: u8view(file, s.off, s.size), r: true, w: s.w ?? true, x: s.x ?? true, fileOff: s.off }))
    : [{ name: 'raw', start: base, end: base + file.length, data: file, r: true, w: false, x: true, fileOff: 0 }];
  // Small processors start at a fixed address, or at the one their reset vector gives
  if (opts.entry === undefined && !opts.segments?.length && !far) { const g = launch(l.id, [{ base, data: file }]); if (g.entry !== undefined) { const starts = [{ addr: g.entry, source: 'entry' }, ...g.starts.filter((a) => a !== g.entry).map((a) => ({ addr: a, source: 'symbol' }))]; return new Program(file, { format: 'RAW', arch: { cpu, bits, le: l.endian === 'LE', lang: l.id, compiler: opts.compiler ?? l.compilers[0].id, display: l.description }, segs, bias, entry: g.entry, imageBase: base, imports: [], exports: [], syms: [], starts, ptrs: new Map(), os: 'baremetal', abi: bits === 64 ? ABI_LP64 : bits === 16 ? ABI_16 : ABI_ILP32, thumb: new Set(), context }); } }
  const starts = opts.entry !== undefined ? [{ addr: far ? Number(BigInt(opts.entry) - bias) : opts.entry, source: 'entry' }] : [];
  const thumb = new Set<number>();
  if (opts.entry !== undefined && cpu === 'arm' && opts.entry & 1) { thumb.add(opts.entry - 1); starts[0].addr--; }
  return new Program(file, { format: 'RAW', arch: { cpu, bits, le: l.endian === 'LE', lang: l.id, compiler: opts.compiler ?? l.compilers[0].id, display: l.description }, segs, bias, entry: starts[0]?.addr, imageBase: base, imports: [], exports: [], syms: [], starts, ptrs: new Map(), os: 'baremetal', abi: bits === 64 ? ABI_LP64 : bits === 16 ? ABI_16 : ABI_ILP32, thumb, context });
}

/** Relocatable objects, alone or gathered in a static library: linked in memory. */
export function loadObjects(file: Uint8Array, objs: Obj[], arch: Arch, format: string, elf?: Elf): Program {
  const L = linkObjects(objs), kind = objs[0].kind, win = kind === 'coff';
  const p = new Program(file, {
    format, arch, segs: L.segs, bias: 0n, imageBase: Math.min(...L.segs.map((s) => s.start)), imports: L.imports, exports: L.exports, syms: L.syms, starts: L.starts, ptrs: L.ptrs, thumb: L.thumb, elf: elf && objs.length === 1 ? { ...elf, relocs: [], fdes: [] } : undefined,
    os: win ? 'windows' : kind === 'macho' ? 'macos' : 'linux', abi: win ? (arch.bits === 64 ? ABI_LLP64 : ABI_ILP32_WIN) : arch.ptr === 4 ? ABI_ILP32 : arch.bits === 64 ? ABI_LP64 : arch.bits === 16 ? ABI_16 : ABI_ILP32,
  });
  p.objects = objs.map((o) => o.name).filter(Boolean);
  p.loadWarnings = L.warnings;
  p.toc = L.toc; p.gp = L.gp; p.small = L.small; p.tls = L.tls; p.choosers = L.choosers; p.aims = L.aims;
  return p;
}
const objArch = (o: Obj): Arch => (o.kind === 'elf' ? elfArch(parseElf(o.entry, { entropies: false }), hasGo(o.entry)) : o.kind === 'coff' ? peArch({ machine: o.machine, machineName: '0x' + o.machine.toString(16) } as Pe, false) : machoArch(parseMacho(o.entry)));
/** COFF object (.obj). */
export function loadCoff(file: Uint8Array): Program { const o = readCoffObject(file); return loadObjects(file, [o], objArch(o), 'COFF'); }
/** Static library (.a, .lib, .rlib): all the objects of the same architecture, symbols resolved between them. */
export function loadArchive(file: Uint8Array): Program {
  const all = archiveObjects(file).map((m) => { const o = readObject(m.data, m.name); if (o) o.base = m.data.byteOffset - file.byteOffset; return o; }).filter((o): o is Obj => !!o && o.sections.some((x) => x.alloc));
  if (!all.length) throw new Error('This library contains no loadable object.');
  // (SPARC: objects of V8 and of V8+ go together, as data alone is often marked as the older one)
  const count = new Map<string, number>(), key = (o: Obj) => `${o.kind}:${o.kind === 'elf' && o.machine === 18 ? 2 : o.machine}:${o.bits}`;
  for (const o of all) count.set(key(o), (count.get(key(o)) ?? 0) + o.sections.length);
  const best = [...count].sort((x, y) => y[1] - x[1])[0][0], objs = all.filter((o) => key(o) === best), arch = objArch(objs.find((o) => o.kind === 'elf' && o.machine === 18) ?? objs[0]), others = all.filter((o) => key(o) !== best);
  const said = objs[0].kind === 'elf' ? refine(arch, objs[0].machine, objs.map((o) => o.flags), objs[0].le, objs.flatMap((o) => o.sections)) : [], p = loadObjects(file, objs, arch, (objs[0].kind === 'elf' ? 'ELF' : objs[0].kind === 'coff' ? 'COFF' : 'Mach-O') + ' library');
  if (others.length) { const names = [...new Set(others.map((o) => { try { return objArch(o).display; } catch { return `machine ${o.machine}`; } }))]; said.push(`${others.length} object${others.length > 1 ? 's' : ''} of this library ${others.length > 1 ? 'are' : 'is'} for another processor (${names.join(', ')}) and left out: ${others.slice(0, 5).map((o) => o.name).join(', ')}${others.length > 5 ? '…' : ''}`); }
  if (said.length) p.loadWarnings = [...said, ...(p.loadWarnings ?? [])];
  return p;
}

/** Image recognized by a specialized loader (DOS, consoles, firmware…). */
export function loadImage(file: Uint8Array, r: RawImage, lang?: string): Program {
  const l = language(lang ?? r.lang), cpu: Cpu = /^x86:LE:64/.test(l.id) ? 'x64' : /^x86:LE:32/.test(l.id) ? 'x86' : /^x86:LE:16/.test(l.id) ? 'x16' : /^AARCH64/.test(l.id) ? 'arm64' : /^ARM:/.test(l.id) ? 'arm' : 'other', bits = /Cortex/i.test(l.id) ? 32 : /64-32addr/.test(l.id) ? 32 : l.size;
  const context: Record<string, number> = { ...(r.context ?? {}) };
  if (cpu === 'arm' && /Cortex/.test(l.variant)) context.TMode ??= 1;
  const segs: Seg[] = r.segs.filter((x) => (x.size ?? x.data.length) > 0).map((x) => ({ name: x.name, start: x.addr, end: x.addr + Math.max(x.size ?? 0, x.data.length), data: x.data, r: true, w: x.w ?? true, x: x.x ?? false, fileOff: x.off ?? -1 }));
  const fn = new Set(r.starts ?? []), p = new Program(file, {
    format: r.format, arch: { cpu, bits, le: l.endian === 'LE', lang: l.id, compiler: l.compilers[0].id, display: l.description }, segs, bias: 0n, entry: r.entry, imageBase: r.base, imports: r.imports ?? [], exports: [],
    syms: (r.syms ?? []).map((x) => ({ addr: x.addr, name: x.name, kind: x.kind, size: 0, source: 'symtab' })), starts: [...(r.entry !== undefined ? [{ addr: r.entry, source: 'entry' }] : []), ...[...fn].map((a) => ({ addr: a, source: 'symbol' }))],
    ptrs: new Map(r.ptrs ?? []), os: r.os ?? 'baremetal', thumb: new Set(r.thumb ?? []), context, abi: bits === 64 ? (r.os === 'windows' ? ABI_LLP64 : ABI_LP64) : bits === 16 ? ABI_16 : r.os === 'windows' ? ABI_ILP32_WIN : ABI_ILP32,
  });
  p.loadWarnings = r.notes;
  p.tables = r.tables ?? [];
  p.regs = r.regs; p.codeSegs = r.codeSegs; p.family = r.family;
  return p;
}
/** Uncompressed kernel image (ARM64, RISC-V, or any processor given by its wrapper): its sections and names come from its own tables. */
function loadKernel(file: Uint8Array, o: { lang?: string; base?: number } = {}): Program {
  const b = Buffer.from(file.buffer, file.byteOffset, file.length), k = unwrapKernel(b)!, s = kernelSymbols(k), l = o.lang ? { lang: o.lang, base: BigInt(o.base ?? 0) } : kernelLang(k, ikconfig(b));
  if (!l) throw new Error('Linux kernel of an unknown processor: open it with “lang” and “base”.');
  const g = language(l.lang), cpu: Cpu = /^AARCH64/.test(g.id) ? 'arm64' : /^ARM:/.test(g.id) ? 'arm' : /^x86:LE:64/.test(g.id) ? 'x64' : /^x86:LE:32/.test(g.id) ? 'x86' : 'other', base = s?.base || l.base, far = base > 1n << 52n, START = far ? 0x1000000 : Number(base), n = file.length, /* RISC-V: the image starts 2 MB aligned, before the first name of its table */ lead = /^RISCV/.test(g.id) ? Number(base & 0x1fffffn) : 0, FIRST = START - lead, at = (name: string) => { const y = s?.syms.find((q) => q.name === name), o = y ? y.off + lead : -1; return o > 0 && o < n ? o : -1; };
  // Without symbols the whole image is taken as code; with them, code, constants, initialization and data are told apart
  const cuts = ([['.text', 0, at('_etext'), true, false], ['.rodata', at('_etext'), at('__init_begin'), false, false], ['.init.text', at('_sinittext'), at('_einittext'), true, false]] as [string, number, number, boolean, boolean][]).filter(([, p, q]) => p >= 0 && q > p), parts: [string, number, number, boolean, boolean][] = [];
  let pos = 0; for (const c of cuts.sort((p, q) => p[1] - q[1])) { if (c[1] < pos) continue; if (c[1] > pos) parts.push(['.data' + (parts.length ? parts.length : ''), pos, c[1], false, true]); parts.push(c); pos = c[2]; }
  if (pos < n) parts.push(cuts.length ? ['.data', pos, n, false, true] : ['image', 0, n, true, true]);
  const segs: Seg[] = parts.map(([name, p, q, x, w]) => ({ name, start: FIRST + p, end: FIRST + q, data: u8view(file, p, q - p), r: true, w, x, fileOff: p })), inside = (o: number) => o >= 0 && o < n, code = (o: number) => parts.some(([, p, q, x]) => x && o >= p && o < q);
  const syms = (s?.syms ?? []).filter((y) => y.name && !/^\$[xd]/.test(y.name)).map((y) => ({ addr: START + y.off, name: y.name, kind: (/[tTwW]/.test(y.type) && inside(y.off + lead) && code(y.off + lead) ? 'func' : 'data') as 'func' | 'data', size: 0, source: 'symtab' as const }));
  const p = new Program(file, { format: 'Linux kernel', arch: { cpu, bits: g.size, le: g.endian === 'LE', lang: g.id, compiler: g.compilers[0].id, display: g.description }, segs, bias: far ? base - BigInt(START) : 0n, entry: FIRST, imageBase: FIRST, imports: [], exports: [], syms, starts: [{ addr: FIRST, source: 'entry' }, ...syms.filter((y) => y.kind === 'func').map((y) => ({ addr: y.addr, source: 'symbol' }))], ptrs: new Map(), os: 'linux', abi: g.size === 64 ? ABI_LP64 : ABI_ILP32 });
  p.loadWarnings = [...k.notes, ...(s?.notes ?? ['no symbol table found in this kernel'])];
  return p;
}
type LoadOptions = { arch?: string; lang?: string; base?: number; entry?: number; context?: Record<string, number>; compiler?: string };
/** A language imposed on a file that has a structure: when it reads the same processor, only the instructions read change; else the file is read as raw code, and the reason said. */
function imposed(file: Uint8Array, opts: LoadOptions): { program?: Program; why?: string } {
  let p: Program; try { p = loadProgram(file, { arch: opts.arch }); } catch { return {}; }
  const l = language(opts.lang!), own = language(p.arch.lang), wide = (x: typeof l) => (/32(?:R6)?addr/.test(x.id) ? 32 : x.size), what = `the structure of this file (${p.format}, ${p.arch.display}) was not used:`;
  if (opts.base !== undefined || opts.entry !== undefined) return isPe(file) || isElf(file) || isMacho(file) ? { why: `${what} a base or an entry point was given with the language` } : {};
  if (l.processor !== own.processor || l.endian !== own.endian || wide(l) !== wide(own)) return { why: `${what} ${l.id} is another processor` };
  if (l.id !== own.id) { setLanguage(p.arch, l.id, opts.compiler); p.loadWarnings = [...(p.loadWarnings ?? []), `language given: ${l.id} (this file by itself: ${own.id})`]; } else if (opts.compiler) p.arch.compiler = opts.compiler;
  if (p.arch.cpu === 'arm' && /Cortex|v8T|v7T/.test(l.variant)) p.context.TMode ??= 1; Object.assign(p.context, opts.context);
  return { program: p };
}
export function loadProgram(file: Uint8Array, opts: LoadOptions = {}): Program { const p = loadAny(file, opts); settleModes(p); return p; }
function loadAny(file: Uint8Array, opts: LoadOptions): Program {
  if (opts.lang) {
    const own = imposed(file, opts); if (own.program) return own.program;
    if (own.why) { const p = loadImposed(file, opts); p.loadWarnings = [own.why, ...(p.loadWarnings ?? [])]; return p; }
    return loadImposed(file, opts);
  }
  if (rawKernel(file)) return loadKernel(file);
  if (isPe(file)) return loadPe(file);
  if (isElf(file)) return loadElf(file);
  if (isMacho(file)) return loadMacho(file, opts.arch);
  if (isCoffObject(file)) return loadCoff(file);
  if (isArchive(file)) return loadArchive(file);
  const im = rawImage(file);
  if (im) return loadImage(file, im);
  throw new Error('Unrecognized native format. For a raw binary, specify “lang” (e.g. ARM:LE:32:Cortex) and “base”.');
}
/** Raw code of a given processor. The language stays the one given; when the code holds instructions of a maker, the variant that reads them is named. */
function loadImposed(file: Uint8Array, opts: LoadOptions): Program {
  const p = loadGiven(file, opts), v = rawVariant(p.arch.lang, p.segs.map((s) => s.data)); if (v?.notes.length) p.loadWarnings = [...(p.loadWarnings ?? []), ...v.notes.map((n) => (v.lang === p.arch.lang || n.includes(v.lang) ? n : `${n}: lang=${v.lang} reads them`))]; return p;
}
function loadGiven(file: Uint8Array, opts: LoadOptions): Program {
  // Intel HEX, S-Record, UF2 with an imposed processor: the image is decoded first
  const bl = opts.lang ? blocks(file) : null;
  if (bl) { const l = launch(opts.lang!, bl.segs), said = bl.entry !== undefined && bl.segs.some((s) => bl.entry! >= s.base && bl.entry! < s.base + s.data.length) ? bl.entry : undefined; return loadImage(file, { format: bl.kind, lang: opts.lang!, base: bl.segs[0].base, entry: opts.entry ?? said ?? l.entry, starts: l.starts, segs: bl.segs.map((x, i) => ({ name: `range${i}`, addr: x.base, data: x.data, x: true, w: false, off: -1 })) }); }
  // Kernel of a processor whose raw image has no header (ARM, MIPS, PowerPC): the processor comes from its wrapper
  if (opts.entry === undefined && file.length > 1 << 20) { const b = Buffer.from(file.buffer, file.byteOffset, file.length); if (banner(b) && unwrapKernel(b)?.image === b && kernelSymbols(unwrapKernel(b)!)) return loadKernel(file, opts); }
  return loadRaw(file, { lang: opts.lang!, base: opts.base, entry: opts.entry, context: opts.context, compiler: opts.compiler });
}
const rawKernel = (b: Uint8Array): boolean => /^(ARM64|RISC-V) Image/.test(kernelKind(Buffer.from(b.buffer, b.byteOffset, b.length))?.kind ?? '');
/** A compressed kernel is a container, even when its EFI stub makes it look like a program. */
const packedKernel = (b: Uint8Array): boolean => { const k = kernelKind(Buffer.from(b.buffer, b.byteOffset, b.length)); return k !== null && !/^(ARM64|RISC-V) Image/.test(k.kind); };
export const isNative = (b: Uint8Array) => !packedKernel(b) && (isPe(b) || isElf(b) || isMacho(b) || isCoffObject(b) || isObjectArchive(b) || rawImage(b) !== null || rawKernel(b));
export { peImage };
