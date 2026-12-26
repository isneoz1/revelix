// Calling conventions, corrected where the published files (.cspec) are read, for both readers: the emulator, which places the
// arguments itself, and the decompiler engine.
//
//  - MIPS n32: the registers of the integers and those of the floating-point numbers counted apart, as the EABI does; the ABI
//    gives each position to one of the two (it is written so for the 64-bit ABI). The EABI, which had no description for
//    registers of 64 bits (PlayStation 2), keeps the published one. o64: the second number is in f13, not f14.
//  - SPARC V9: the same positions for o0-o5 and fd0-fd10; ten more floating-point registers. For the engine, whose grammar reads
//    the stack pointer without its bias of 2047 (fixsparc.ts), the places of the stack are counted without it too.
//    Its results: a single number in %f0, a quadruple in %f0-%f3; on 32 bits, doubles in %f0:%f1 and 64-bit integers in pairs of registers.
//    One more model, for a function that leaves the integer result as it found it: the register window gives it back through a copy,
//    which the engine would take for the answer (`silentModel`).
//  - The o32 ABI of the MIPS, 64-bit PowerPC and PA-RISC: a floating-point argument also uses up the general registers of its
//    place in the list. The engine has no way to say it: it takes the registers left out for arguments that nobody reads, and
//    gives the wrong registers to the integers of a function whose prototype is known. So there is one more model for each
//    pattern of such arguments (`modelsOf`), and the one of a function comes from its prototype, or from the registers it
//    reads at its entry (`modelFor`, `modelRead`).
//  - PA-RISC: results in fr4 and in r28:r29, 64-bit integers in pairs of registers, the registers that a call may change; the
//    shift amount is a register of its own, not a variable of the program; the routines of the compiler ($$mulI, $$divU),
//    which take r26 and r25, answer in r29, keep every other register and come back through r31 (`routineModel`).
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { enginesDir } from '../../util/paths.ts';

const reg = (name: string, size: number, more = ''): string => `<pentry minsize="1" maxsize="${size}"${more}><register name="${name}"/></pentry>`;
const float = (name: string, size = 8, more = ''): string => reg(name, size, ` metatype="float"${more}`), sign = (name: string): string => reg(name, 8, ' extension="sign"');
const group = (...l: string[]): string => `<group>${l.join('')}</group>`, place = (l: string): string => `<group single="true">${l}</group>`, joined = (high: string, low: string): string => `<pentry minsize="5" maxsize="8"><addr space="join" piece1="${high}" piece2="${low}"/></pentry>`, stack = (offset: number | string, align: number): string => `<pentry minsize="1" maxsize="500" align="${align}"><addr offset="${offset}" space="stack"/></pentry>`;
const seq = (n: number, f: (i: number) => string): string[] => Array.from({ length: n }, (_, i) => f(i));
/** A prototype with another list of arguments. */
const taking = (proto: string, list: string): string => proto.replace(/(<input\b[^>]*>)[\s\S]*?(<\/input>)/, (_m, a: string, b: string) => a + list + b);
const DEFAULT = /<default_proto>[\s\S]*?<\/default_proto>/;

/** The arguments of a published file, corrected; “#…” names another use of the same file. */
const LISTS: [RegExp, () => string][] = [
  [/^mips64_32_n32\.cspec$/, () => seq(8, (i) => group(float(`f${12 + i}`), sign(i < 4 ? `a${i}` : `t${i - 4}`))).join('') + stack(0, 8)],
  [/^mips64_32_o64\.cspec$/, () => group(float('f12'), sign('a0')) + group(float('f13'), sign('a1')) + sign('a2') + sign('a3') + stack(32, 8)],
  // Numbers of 32 bits only (-msingle-float, PSP): each in a register of its own
  [/^mips32_eabi\.cspec#single$/, () => seq(8, (i) => float(`f${12 + i}`, 4)).join('') + seq(8, (i) => reg(i < 4 ? `a${i}` : `t${i - 4}`, 4)).join('') + stack(0, 4)],
  // (the engine takes a floating-point register after a general one in a group only)
  [/^pa-risc32\.cspec$/, () => ['r26', 'r25', 'r24', 'r23'].map((r) => reg(r, 4)).join('') + joined('r25', 'r26') + joined('r23', 'r24') + stack('0xfffffddc', 4)],
  [/^SparcV9_64\.cspec$/, () => seq(6, (i) => group(float(`fd${2 * i}`), reg(`o${i}`, 8))).join('') + seq(10, (i) => group(float(`fd${12 + 2 * i}`))).join('') + stack('0x8af', 8)],
];

/** Other parts of a published file. */
const saved = (l: string[]): string => `<unaffected>${l.map((r) => `<register name="${r}"/>`).join('')}</unaffected>`, HPPA = ['r0', 'rp', ...seq(16, (i) => `r${3 + i}`), 'dp', 'sp'];
const EDITS: [RegExp, (xml: string) => string][] = [
  [/^pa-risc32\.cspec$/, (x) => x.replace(/<range space="register" first="0x5000" last="0x5fff"\/>/, '<range space="register" first="0x5000" last="0x502b"/><range space="register" first="0x5030" last="0x5fff"/>')
    .replace(/<output>[\s\S]*?<\/output>/, `<output>${float('fr4L', 4)}<pentry minsize="5" maxsize="8" metatype="float"><register name="fr4"/></pentry>${reg('r28', 4)}${joined('r28', 'r29')}</output>`)
    .replace(/<unaffected>[\s\S]*?<\/unaffected>/, saved([...HPPA, ...seq(10, (i) => `fr${12 + i}`)]))],
];
/** The same for the engine alone. */
const wideFloat = (name: string): string => `<pentry minsize="5" maxsize="8" metatype="float"><register name="${name}"/></pentry>`, quadFloat = (name: string): string => `<pentry minsize="9" maxsize="16" metatype="float"><register name="${name}"/></pentry>`;
const giving = (proto: string, list: string): string => proto.replace(/<output\b[\s\S]*?<\/output>/, () => `<output>${list}</output>`);
const SPARC32 = float('fs0', 4) + wideFloat('fd0'), SPARC64 = float('fs0', 4) + wideFloat('fd0');
const ENGINE: [RegExp, (xml: string) => string][] = [
  [/^SparcV9_32\.cspec$/, (x) => x.replace(DEFAULT, (d) => giving(taking(d, seq(6, (i) => reg(`o${i}`, 4, ' extension="inttype"')).join('') + seq(5, (i) => joined(`o${i}`, `o${i + 1}`)).join('') + stack('0x5c', 4)), SPARC32 + reg('o0', 4, ' extension="inttype"') + joined('o0', 'o1')))],
  [/^SparcV9_64\.cspec$/, (x) => x.replace(DEFAULT, (d) => giving(d, SPARC64 + reg('o0', 8, ' extension="inttype"')))],
  [/^SparcV9_64\.cspec$/, (x) => x.replace(/offset="0x8af"/g, 'offset="0xb0"').replace(/<localrange>[\s\S]*?<\/localrange>/g, '<localrange><range space="stack" first="0xfffffffffff0bdc1" last="0xffffffffffffffff"/><range space="stack" first="0x0" last="0xaf"/></localrange>')],
];
/** 32-bit x86: functions that take arguments in registers no published convention gives them (GCC for the functions of one file, programs optimized at link time). One model for each set, by the bits of native/conv32.ts. */
const X86 = ['ECX', 'EDX', 'EAX', 'EBX', 'ESI', 'EDI'];
const own32 = (proto: string, mask: number, name: string): string => taking(proto, X86.filter((_, i) => mask >> i & 1).map((r) => reg(r, 4)).join('') + stack(4, 4)).replace(/<prototype name="[^"]*"/, `<prototype name="${name}"`).replace(/<likelytrash>[\s\S]*?<\/likelytrash>/, '');
/** The model of a function that takes these registers; GCC gives the first ones in the order EAX, EDX, ECX. */
export function model32(spec: string, mask: number, methods: boolean): string | undefined {
  if (!/^x86(?:win|gcc)\.cspec$/.test(spec)) return undefined; const gcc = spec.startsWith('x86gcc'); if (!mask) return undefined; if (gcc && !(mask & ~7) && mask & 4) return `__regparm${mask & 1 ? 3 : mask & 2 ? 2 : 1}`;
  if (!(mask & ~3)) return mask === 1 && methods && !gcc ? '__thiscall' : mask === 3 ? '__fastcall' : `__fastcall_${mask}`; return `${MODEL}r${mask}`;
}
/** Descriptions of helpers that the published files lack: the name, the names of the functions, what they do to the registers of their caller (native/inline.ts). */
const fixup = (id: string, targets: string[], code: string): string => `<callfixup name="${id}">${targets.map((t) => `<target name="${t}"/>`).join('')}<pcode><body><![CDATA[${code}]]></body></pcode></callfixup>`;
/** The check of the stack cookie at the end of a function of Visual C++: it leaves every register as it was, the result of the function among them. */
const COOKIE = ['__security_check_cookie', '@__security_check_cookie'];
const PROBES = ['___chkstk_ms', '__chkstk_ms', '__rust_probestack', '__probestack', '___chkstk_darwin', '__chkstk_darwin'];
/** 32-bit Visual C++: shifts of 64 bits (EDX:EAX by CL), and a number of the x87 made an integer. */
const wideShift = (id: string, op: string): string => fixup(id, [`_${id}`, `__${id}`], `value:8 = (zext(EDX) << 32) | zext(EAX); value = value ${op} CL; EAX = value:4; EDX = value(4); ESP = ESP + 4;`);
const FIXUPS: [RegExp, string][] = [
  [/^x86win\.cspec$/, fixup('probe_only', PROBES, 'ESP = ESP + 4;') + fixup('cookie_check', COOKIE, 'ESP = ESP + 4;') + fixup('guard_check', ['_guard_check_icall', '__guard_check_icall', '_guard_check_icall_nop'], 'ESP = ESP + 4;') + wideShift('allshl', '<<') + wideShift('allshr', 's>>') + wideShift('aullshr', '>>')
    + fixup('ftol', ['__ftol', '__ftol2', '__ftol2_sse', '__ftol2_sse_excpt'], 'value:8 = trunc(ST0); EAX = value:4; EDX = value(4); ST0 = ST1; ST1 = ST2; ST2 = ST3; ST3 = ST4; ST4 = ST5; ST5 = ST6; ST6 = ST7; ESP = ESP + 4;')],
  [/^x86gcc\.cspec$/, fixup('probe_only', PROBES, 'ESP = ESP + 4;')], [/^x86-64-(?:gcc|win)\.cspec$/, fixup('probe_only', PROBES, 'RSP = RSP + 8;')], [/^x86-64-win\.cspec$/, fixup('cookie_check', COOKIE, 'RSP = RSP + 8;') + fixup('guard_check', ['_guard_check_icall', '__guard_check_icall', '_guard_check_icall_nop'], 'RSP = RSP + 8;')],
  // (the size is in x15, counted in units of 16 bytes, or in x9; the Windows of the ARM multiplies it by 4 in r4)
  [/^AARCH64(?:_win|_apple)?\.cspec$/, fixup('probe_only', [...PROBES, '__chkstk', '__chkstk_arm64ec'], 'done:1 = 0;')], [/^AARCH64_win\.cspec$/, fixup('cookie_check', COOKIE, 'done:1 = 0;') + fixup('cookie_push', ['__security_push_cookie'], 'sp = sp - 16;') + fixup('cookie_pop', ['__security_pop_cookie'], 'sp = sp + 16;')], [/^ARM_win\.cspec$/, fixup('probe_only', [...PROBES, '__chkstk'], 'r4 = r4 << 2;')],
];
/** Those that nothing uses: the returns and jumps of the protections against speculation are put back in the code itself (native/decompile.ts), the tables of Thumb-1 switches are read by the analysis. */
const UNUSED = /^(?:x86_return_thunk|x86_indirect_thunk_\w+|PlaceHolderCallFixup|switch\w*|get_pc_thunk_lr)$/;
const said = new Map<string, { fixups: Map<string, string>; keeps: string[] }>();
const facts = (spec: string): { fixups: Map<string, string>; keeps: string[] } => {
  let r = said.get(spec); if (r) return r; const xml = readSpec(spec, true), l = new Map<string, string>();
  for (const m of xml.matchAll(/<callfixup name="([^"]+)">([\s\S]*?)<\/callfixup>/g)) if (!UNUSED.test(m[1])) for (const t of m[2].matchAll(/<target name="([^"]+)"/g)) l.set(t[1], m[1]);
  said.set(spec, r = { fixups: l, keeps: [...(/<default_proto>[\s\S]*?<unaffected>([\s\S]*?)<\/unaffected>/.exec(xml)?.[1] ?? '').matchAll(/<register name="([^"]+)"/g)].map((m) => m[1]) }); return r;
};
/** Descriptions of helpers that a specification holds, by the names of the functions. */
export const fixups = (spec: string): Map<string, string> => facts(spec).fixups;
/** Registers that a call leaves as they were. */
export const keeps = (spec: string): string[] => facts(spec).keeps;
/** Routines of the compilers with a convention of their own: the name of the model, its arguments, its result, the registers it keeps. */
const ROUTINES: [RegExp, string, string][] = [[/^pa-risc32\.cspec$/, 'routine', `<input>${reg('r26', 4)}${reg('r25', 4)}</input><output>${reg('r29', 4)}</output>${saved([...HPPA, 'r19', 'r20', 'r21', 'r22', 'r23', 'r24', 'r28', ...seq(28, (i) => `fr${4 + i}`)])}`]];

/** The result registers of a function that gives no integer: the floating-point ones. */
const SILENT: [RegExp, string][] = [[/^SparcV9_32\.cspec$/, SPARC32], [/^SparcV9_64\.cspec$/, SPARC64]];

/** One argument, for the choice of a model: its size, and whether it is a floating-point number the ABI passes as such. */
export interface Passed { size: number; float: boolean }
/** Conventions where a floating-point argument takes general registers away from those that follow it. */
interface Shadow {
  /** General registers of the arguments, in order, and their size. */ ints: string[]; word: number;
  /** Parts of the floating-point registers whose reading tells what was passed (a bit for each byte read, the lowest address first). */ watch: string[];
  /** The pattern of these arguments, and that of the registers read: the names of `patterns`; '' when the usual model is right. */
  of(l: Passed[]): string; seen(ints: boolean[], floats: { low: boolean; high: boolean }[]): string;
  patterns: Record<string, string>;
}
const o32 = (pair: boolean, sp: string): Shadow => {
  const two = (n: number): string => (pair ? float(`f${n}_${n + 1}`) : float(`f${n}`)), one = (n: number): string => float(`f${n}`, 4), ints = ['a0', 'a1', 'a2', 'a3'], rest = (k: number): string => ints.slice(k).map((r) => (pair ? reg(r, 4) : sign(r))).join('') + sp;
  const name = (a: number, b: number): string => (a ? (a > 4 ? 'd' : 'f') + (b ? (b > 4 ? 'd' : 'f') : '') : ''), used: Record<string, number> = { d: 2, dd: 4, df: 3, f: 1, ff: 2, fd: 4 };
  return {
    ints, word: 4, watch: ['f12', 'f13', 'f14', 'f15'], patterns: { d: two(12) + rest(2), dd: two(12) + two(14) + rest(4), df: two(12) + one(14) + rest(3), f: one(12) + rest(1), ff: one(12) + one(14) + rest(2), fd: one(12) + two(14) + rest(4) },
    of: (l) => { const f = (i: number) => (l[i]?.float && l[i].size <= 8 ? l[i].size : 0), a = f(0), n = name(a, a ? f(1) : 0); return n && l.length > n.length ? n : ''; },
    seen: (r, f) => { const [a, b, c, d] = pair ? f.map((x) => x.low || x.high) : [f[0].low, f[0].high, f[2].low, f[2].high], y = c || d ? (d ? 8 : 4) : 0, x = a || b ? (b ? 8 : 4) : y, n = name(x, y); return n && r.some(Boolean) && !r.slice(0, used[n]).some(Boolean) ? n : ''; },
  };
};
/** 64-bit PowerPC: the numbers follow each other in f1-f13, and each leaves out the general register of its place. A bit for each one left out; two groups of them at most. */
const ppc64 = (offset: number): Shadow => {
  const ints = seq(8, (i) => `r${3 + i}`), F = seq(13, (i) => float(`f${1 + i}`, 8, ' extension="float"')).join(''), runs = (m: number): number => { let n = 0; for (let i = 0; i < 8; i++) if (m >> i & 1 && !(m >> i - 1 & 1 && i)) n++; return n; }, name = (m: number): string => (m && runs(m) <= 2 ? `h${m.toString(16)}` : '');
  const patterns: Record<string, string> = {}; for (let m = 1; m < 128; m++) if (name(m)) patterns[name(m)] = F + ints.filter((_, i) => !(m >> i & 1)).map((r) => reg(r, 8)).join('') + stack(offset, 8);
  return {
    ints, word: 8, watch: seq(8, (i) => `f${1 + i}`), patterns,
    of: (l) => { let m = 0, last = -1, at = 0; for (const x of l) { const n = Math.max(1, Math.ceil(x.size / 8)); for (let j = 0; j < n && at + j < 8; j++) if (x.float) m |= 1 << at + j; else last = at + j; at += n; } return last < 0 ? '' : name(m & (1 << last) - 1); },
    seen: (r, f) => { const last = r.lastIndexOf(true); let m = 0; for (let i = 0; i < last; i++) if (!r[i]) m |= 1 << i; let n = 0; for (let v = m; v; v &= v - 1) n++; return m && f.slice(0, n).every((x) => x.low || x.high) ? name(m) : ''; },
  };
};
/** PA-RISC, 32 bits: four words, each in a general register or in half of a floating-point register; a double takes the first two or
 * the last two (then a lone first word leaves the second one empty: n). The places are given in their order. */
const hppa = (at: string): Shadow => {
  const ints = ['r26', 'r25', 'r24', 'r23'], one = (c: string, k: number): string => (c === 's' ? place(float(`fr${4 + k}L`, 4)) : c === 'g' ? place(reg(ints[k], 4)) : ''), half = (h: string, k: number): string => (h === 'dd' ? place(float(`fr${5 + k}`)) : one(h[0], k) + one(h[1], k + 1)), wide = (h: string, k: number): string => (h === 'gg' ? joined(ints[k + 1], ints[k]) : '');
  const patterns: Record<string, string> = {}; for (const a of ['gg', 'gn', 'sg', 'gs', 'sn', 'ss', 'dd']) for (const b of ['gg', 'sg', 'gs', 'ss', 'dd']) if (a + b !== 'gggg') patterns[`${a}_${b}`] = half(a, 0) + half(b, 2) + wide(a, 0) + wide(b, 2) + at;
  const pick = (w: string): string => { const n = `${w.slice(0, 2)}_${w.slice(2, 4)}`; return n in patterns ? n : ''; };
  return {
    ints, word: 4, watch: ['fr4', 'fr5', 'fr6', 'fr7'], patterns,
    of: (l) => { let w = ''; for (const x of l) { const n = Math.max(1, Math.ceil(x.size / 4)); if (n > 1 && w.length % 2) w += 'n'; if (w.length + n > 4) break; w += (x.float ? (n === 1 ? 's' : 'd') : 'g').repeat(n); } return pick(w.padEnd(4, 'g')); },
    // (the double of the first two words is the whole of fr5, whose first half is a number of 32 bits)
    seen: (r, f) => { let w = ''; for (const k of [0, 2]) w += f[k + 1].high ? 'dd' : [0, 1].map((i) => (f[k + i].low ? 's' : 'g')).join(''); if ([...w].some((x, i) => x !== 'g' && r[i])) return ''; if (w[1] === 'g' && !r[1] && w.slice(2) === 'dd') w = `${w[0]}n${w.slice(2)}`; return pick(w); },
  };
};
/** The convention of a file, when a floating-point argument takes general registers away. */
const SHADOWS: [RegExp, () => Shadow][] = [
  [/^mips32[bl]e\.cspec$/, () => o32(true, stack(16, 4))], [/^mips32_fp64\.cspec$|^mips64_32_o32\.cspec$/, () => o32(false, stack(16, 4))],
  [/^ppc_64(?:_be)?\.cspec$/, () => ppc64(112)], [/^ppc_64_le\.cspec$/, () => ppc64(96)], [/^pa-risc32\.cspec$/, () => hppa(stack('0xfffffddc', 4))],
];
const known = new Map<string, Shadow | null>();
const shadowOf = (spec: string): Shadow | null => { let s = known.get(spec); if (s === undefined) known.set(spec, s = SHADOWS.find(([re]) => re.test(spec))?.[1]() ?? null); return s; };
/** How the engine names these models; it writes the name in a declaration (here as it marks up its answer), where it says nothing to the reader. */
const MODEL = '__passes_';
export const withoutModels = (xml: string): string => (xml.includes(MODEL) ? xml.replace(/<syntax[^>]*>__passes_\w+<\/syntax>(?:<syntax> <\/syntax>)?/g, '') : xml).replace(/(<syntax[^>]*>__fastcall)_\d(?=<\/syntax>)/g, '$1');
/** Registers of the arguments of a function of 32-bit x86 that follows no published convention, from the name of its model. */
export const registersOf = (model: string | undefined): string[] => { const m = /^__passes_r(\d+)$/.exec(model ?? ''); return m ? X86.filter((_, i) => Number(m[1]) >> i & 1) : []; };

/** The model for arguments of known types; undefined: the usual one. `ptr`: the function returns through an address given first. */
export function modelFor(spec: string, args: Passed[]): string | undefined { const n = shadowOf(spec)?.of(args); return n ? MODEL + n : undefined; }
/** Registers whose reading at the entry of a function tells its model: those of the general arguments, then the floating-point ones. */
export function modelWatch(spec: string): { ints: string[]; floats: string[] } | null { const s = shadowOf(spec); return s && { ints: s.ints, floats: s.watch }; }
/** The model from the registers a function reads: for each floating-point register, its half of the low bits, or of a number of 32 bits, and the other one. */
export function modelRead(spec: string, ints: boolean[], floats: { low: boolean; high: boolean }[]): string | undefined { const n = shadowOf(spec)?.seen(ints, floats); return n ? MODEL + n : undefined; }

/** The model of the routines of the compiler that have a convention of their own (PA-RISC: those that come back through r31). */
export const routineModel = (spec: string): string | undefined => { const r = ROUTINES.find(([re]) => re.test(spec)); return r && MODEL + r[1]; };

/** The model of a function that leaves the register of the integer result as it was (processors with register windows). */
export const silentModel = (spec: string): string | undefined => (SILENT.some(([re]) => re.test(spec)) ? MODEL + 'silent' : undefined);

/** The text of a convention, corrected; for the engine, with the additional models. */
export function readSpec(name: string, engine = false): string {
  const file = name.split('#')[0], native = join(enginesDir(), 'ghidra', 'specs', file);
  let xml = readFileSync(engine && existsSync(native) ? native : join(enginesDir(), 'sleigh', file), 'utf8');
  const list = LISTS.find(([re]) => re.test(name)); if (list) xml = xml.replace(DEFAULT, (d) => taking(d, list[1]()));
  for (const [re, f] of EDITS) if (re.test(name)) xml = f(xml);
  if (engine) for (const [re, f] of ENGINE) if (re.test(name)) xml = f(xml);
  if (engine && /^x86(?:win|gcc)\.cspec$/.test(name)) xml = xml.replace(DEFAULT, (d) => { const own = /<prototype\b[\s\S]*<\/prototype>/.exec(d)![0], gcc = name.startsWith('x86gcc'); return d + (gcc ? own32(own, 3, '__fastcall') : '') + [1, 2].map((m) => own32(own, m, `__fastcall_${m}`)).join('') + Array.from({ length: 63 }, (_, i) => i + 1).filter((m) => (gcc ? m & ~7 : m & ~3)).map((m) => own32(own, m, `${MODEL}r${m}`)).join(''); });
  if (engine) for (const [re, l] of FIXUPS) if (re.test(name)) xml = xml.replace(/<\/compiler_spec>/, () => `${l}</compiler_spec>`);
  const s = engine ? shadowOf(name) : null; if (s) xml = xml.replace(DEFAULT, (d) => { const own = /<prototype\b[\s\S]*<\/prototype>/.exec(d)![0]; return d + Object.entries(s.patterns).map(([n, l]) => taking(own, l).replace(/name="[^"]*"/, `name="${MODEL}${n}"`)).join(''); });
  if (engine) for (const [re, list] of SILENT) if (re.test(name)) xml = xml.replace(DEFAULT, (d) => d + giving(/<prototype\b[\s\S]*<\/prototype>/.exec(d)![0], list).replace(/name="[^"]*"/, `name="${MODEL}silent"`));
  if (engine) for (const [re, n, body] of ROUTINES) if (re.test(name)) xml = xml.replace(DEFAULT, (d) => `${d}<prototype name="${MODEL}${n}" extrapop="0" stackshift="0">${body}</prototype>`);
  return xml;
}
/** Is the file one that the engine reads as it is (a specification of its own version)? */
export const nativeSpec = (name: string): boolean => existsSync(join(enginesDir(), 'ghidra', 'specs', name.split('#')[0]));
