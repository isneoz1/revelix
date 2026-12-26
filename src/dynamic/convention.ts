// How functions are called on each processor: registers of the arguments and of the result, read from the compiler
// specification and corrected where it says nothing or names a floating point register, and the call instructions
// themselves. The emulator runs a real call, so that the return address goes where the processor puts it.
import { language } from '../engines/sleigh/languages.ts';
import { readSpec } from '../engines/sleigh/fixspec.ts';
import { parseXml, child, childrenOf, type XNode } from '../util/xml.ts';

export interface Conv {
  sp: string; /** Registers of the integer arguments, in order. */ ints: string[];
  /** Offset of the first argument on the stack, from the stack pointer on entry; bytes of each. */
  stackArg: number; align: number; /** The stack grows towards the high addresses, and so do its arguments the other way round. */ up: boolean;
  /** Register that also receives a result when it is an address. */ ptr?: string;
  ret: string; /** Other registers that may carry the result, by compiler or by size. */ also: string[];
  /** Where a call leaves the return address; `plus`: what the function adds to the register when it comes back. */ ra: { reg?: string; stack?: number; plus?: number };
}

/** No stack for the arguments. */
export const NONE = -(2 ** 40);
/** Corrections: result first, then the other places of a result; arguments when the specification lists registers one by one. */
const FIX: [RegExp, RegExp | null, Partial<Pick<Conv, 'ret' | 'also' | 'ints' | 'stackArg' | 'ptr'>>][] = [
  [/^avr8/, /gcc/, { ret: 'R25R24', ints: ['R25R24', 'R23R22', 'R21R20', 'R19R18', 'R17R16', 'R15R14', 'R13R12', 'R11R10', 'R9R8'], also: ['R23R22'] }],
  [/^8051:BE:24:(mx51|cip-51)/, null, { ret: 'R7', also: ['R6'] }],
  [/^(8051|80251|80390)/, null, { also: ['DPTR', 'B', 'R7', 'R6', 'ACC'] }],
  [/^(6809|H6309)/, null, { ret: 'D', also: ['X', 'A', 'B'] }],
  [/^(z80|z180|z182|z8401x|8085)/, null, { also: ['HL', 'DE'] }],
  [/^H(C05|C08|CS08)/, null, { also: ['HIX', 'X'] }],
  [/^H(C|CS)-12/, null, { also: ['IX', 'IY'] }],
  [/^M16C\/60/, null, { ret: 'R0', also: ['R2'] }],
  [/^(6502|65C02)/, null, { also: ['X', 'Y'] }],
  [/^Hexagon/, null, { ret: 'R0', also: ['R1'] }],
  [/^(PIC-24|dsPIC)/, null, { ret: 'W0', also: ['W1'] }],
  [/^PIC-1[2678]/, null, { stackArg: NONE }],
  [/^tricore/, null, { ret: 'd2', also: ['a2'], ptr: 'a2', ints: ['d4', 'd5', 'd6', 'd7'] }],
  [/^68|^Coldfire/i, null, { ret: 'D0', also: ['A0'], ptr: 'A0' }],
];
/** Registers of the return address that the specifications do not name. */
const LINK: [RegExp, string, number?][] = [
  [/^AARCH64/, 'x30'], [/^ARM:/, 'lr'], [/^PowerPC/, 'LR'], [/^MIPS/, 'ra'], [/^sparc/i, 'o7', 8], [/^SuperH4/, 'PR'], [/^SuperH:/, 'pr'], [/^pa-risc/i, 'rp'], [/^Hexagon/, 'LR'], [/^V850/, 'lp'], [/^avr32/, 'LR'],
];
const cache = new Map<string, Conv>();
/** `engine`: as the decompiler reads it (its grammar may count the places of the stack otherwise). */
export function convention(langId: string, compiler: string, engine = false): Conv {
  const k = `${langId}|${compiler}|${engine}`, hit = cache.get(k);
  if (hit) return hit;
  const l = language(langId), c = l.compilers.find((x) => x.id === compiler) ?? l.compilers[0], root = parseXml(readSpec(c.spec, engine));
  const all = (n: XNode, name: string): XNode[] => [...(n.name === name ? [n] : []), ...n.children.flatMap((x) => all(x, name))];
  const sp = all(root, 'stackpointer')[0]?.attrs.register ?? 'sp', proto = all(child(all(root, 'default_proto')[0] ?? root, 'prototype') ?? all(root, 'prototype')[0] ?? root, 'prototype')[0];
  const r: Conv = { sp, ints: [], stackArg: 0, align: l.size / 8, up: all(root, 'stackpointer')[0]?.attrs.growth === 'positive', ret: '', also: [], ra: {} };
  const float = (e: XNode) => e.attrs.metatype === 'float' || e.attrs.storage === 'float' || e.attrs.storage === 'hiddenret';
  const entries = (kind: string) => { const n = proto && (child(proto, kind) ?? (kind === 'input' ? proto : undefined)); return n ? n.children.flatMap((x) => (x.name === 'pentry' ? [x] : x.name === 'group' ? childrenOf(x, 'pentry') : [])).filter((e) => !float(e)) : []; };
  for (const e of entries('input')) {
    const reg = child(e, 'register'), ad = child(e, 'addr');
    if (reg?.attrs.name) { if (!r.ints.includes(reg.attrs.name)) r.ints.push(reg.attrs.name); } else if (ad?.attrs.space === 'stack') { const o = Number(ad.attrs.offset ?? 0); r.stackArg = o >= 2 ** 31 ? o - 2 ** 32 : o; if (r.up && o >= 2 ** 31) r.stackArg = r.stackArg + Number(e.attrs.maxsize ?? 0) - l.size / 8; if (e.attrs.align) r.align = Number(e.attrs.align); }
  }
  for (const e of entries('output')) { const reg = child(e, 'register'); if (reg?.attrs.name) { r.ret = reg.attrs.name; break; } }
  const ra = all(root, 'returnaddress')[0], rr = ra && child(ra, 'register'), rv = ra && child(ra, 'varnode');
  r.ra = rr?.attrs.name ? { reg: rr.attrs.name } : rv?.attrs.space === 'stack' ? { stack: Number(rv.attrs.offset ?? 0) } : {};
  const link = LINK.find(([re]) => re.test(langId)); if (link && !r.ra.reg) r.ra = { reg: link[1], plus: link[2] };
  for (const [lang, comp, v] of FIX) if (lang.test(langId) && (!comp || comp.test(compiler))) { Object.assign(r, v); break; }
  r.also = r.also.filter((n) => n !== r.ret);
  cache.set(k, r);
  return r;
}

/** Encodings of the call instructions, whatever their target: size and value of each unit. Far calls keep a longer return address. */
type Units = [number, number][];
const NEAR: [RegExp, Units][] = [
  [/^AARCH64/, [[4, 0x94000000]]], [/^ARM:/, [[4, 0xeb000000]]], [/^PowerPC:.*VLE/, [[4, 0x78000001]]], [/^PowerPC/, [[4, 0x48000001]]], [/^MIPS:.*:micro/, [[2, 0xf400], [2, 0], [4, 0]]], [/^MIPS/, [[4, 0x0c000000], [4, 0]]],
  [/^RISCV/, [[4, 0xef]]], [/^sparc/i, [[4, 0x40000000], [4, 0x01000000]]], [/^SuperH/, [[2, 0xb000], [2, 9]]], [/^(68000|Coldfire)/, [[2, 0x4eb9], [2, 0], [2, 0]]],
  [/^x86:LE:16|^x86:LE:32:(System|Real)/, [[1, 0xe8], [2, 0x10]]], [/^x86/, [[1, 0xe8], [4, 0x10]]], [/^avr8/, [[2, 0xd001]]], [/^avr32/, [[2, 0xc00c]]], [/^TI_MSP430/, [[2, 0x12b0], [2, 0]]],
  [/^pa-risc/i, [[4, 0xe8400010], [4, 0x08000240]]], [/^Loongarch/i, [[4, 0x54000000]]], [/^Xtensa/i, [[1, 5], [1, 0], [1, 0]]], [/^tricore/, [[1, 0x6d], [1, 0], [1, 0], [1, 0]]], [/^Hexagon/, [[4, 0x5a00c000]]],
  [/^80(51|251|390)/, [[1, 0x12], [1, 0], [1, 0], [1, 0]]], [/^8048/, [[1, 0x14], [1, 0]]], [/^(8085|z80|z180|z182|z8401x|HC05|HC08|HCS08|6805)/, [[1, 0xcd], [1, 0], [1, 0]]], [/^65/, [[1, 0x20], [1, 0], [1, 0]]],
  [/^(6809|H6309)/, [[1, 0xbd], [1, 0], [1, 0]]], [/^H(C|CS)-12/, [[1, 0x16], [1, 0], [1, 0]]], [/^(PIC-12|PIC-16:LE:16:PIC-16C5x)/, [[2, 0x0900]]], [/^PIC-16/, [[2, 0x2000]]], [/^PIC-17/, [[2, 0xe000]]], [/^PIC-18/, [[2, 0xec00], [2, 0xf000]]],
  [/^(PIC-24|dsPIC)/, [[4, 0x00070000]]], [/^V850/, [[2, 0xff80], [2, 0]]], [/^NDS32/, [[-4, 0x49000000]]], [/^M16C\/60/, [[1, 0xfd], [2, 0], [1, 0]]], [/^M16C\/80/, [[1, 0xcd], [2, 0], [1, 0]]], [/^M8C/, [[1, 0x7c], [1, 0], [1, 0]]],
  [/^MCS96/, [[1, 0xef], [1, 0], [1, 0]]], [/^CP1600/, [[2, 4], [2, 0x0100], [2, 0]]], [/^CR16/, [[2, 0xc000], [2, 0]]],
];
const FAR: [RegExp, Units][] = [
  [/^x86:LE:16|^x86:LE:32:(System|Real)/, [[1, 0x9a], [2, 0], [2, 0]]], [/^TI_MSP430X/, [[2, 0x13b0], [2, 0]]], [/^H(C|CS)S?-12/, [[1, 0x4a], [1, 0], [1, 0], [1, 0]]], [/^80(251|51:BE:24:mx51)/, [[1, 0x9a], [1, 0], [1, 0], [1, 0]]],
];
const THUMB: Units = [[2, 0xf000], [2, 0xf800]];
/** Windowed functions of the Xtensa start with “entry” and are called with their registers eight further. */
const WINDOW: Units = [[1, 0x25], [1, 0], [1, 0]];

/** Bytes of a call instruction (with its delay slot), or null when none is known for this processor. */
export function callInstruction(lang: string, big: boolean, kind: 'near' | 'far' | 'thumb' | 'window'): Uint8Array | null {
  const l = kind === 'thumb' ? THUMB : kind === 'window' ? WINDOW : (kind === 'far' ? FAR.find(([re]) => re.test(lang)) : undefined)?.[1] ?? NEAR.find(([re]) => re.test(lang))?.[1]; if (!l) return null;
  // The code of these processors keeps one order whatever the order of the data
  if (/^AARCH64|^ARM:LEBE/.test(lang)) big = false;
  const out: number[] = [];
  for (const [n, v] of l) { const s = Math.abs(n), b = Array.from({ length: s }, (_, i) => Math.floor(v / 2 ** (8 * i)) % 256); out.push(...(big || n < 0 ? b.reverse() : b)); }
  return Uint8Array.from(out);
}
