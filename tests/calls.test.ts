// How a call passes its values, as the decompiler tells it: prototypes known by rule, the size of `long double`, helpers and
// shared pieces of code written in place of their calls, the convention of each 32-bit x86 function, calls between the two
// instruction sets of 32-bit Arm, what the PE load configuration names. Small programs written by hand, one instruction at a time.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { call, elf32, elf64, pe32, put, u32 } from './helpers.ts';
import { ruleOf } from '../src/native/rtproto.ts';
import { loadProgram, loadRaw } from '../src/native/program.ts';
import { Analysis } from '../src/native/analyze.ts';
import { Decompiler } from '../src/native/decompile.ts';

const hex = (s: string) => Buffer.from(s.replace(/\s+/g, ''), 'hex');
const words = (l: number[], be = false) => { const b = Buffer.alloc(l.length * 4); l.forEach((w, i) => (be ? b.writeUInt32BE(w >>> 0, i * 4) : b.writeUInt32LE(w >>> 0, i * 4))); return b; };
/** The C of a function, on one line. */
const c = async (target: string, func: string): Promise<string> => { const o = await call('decompile', { target, func }); return String(o.text ?? o.data?.c ?? JSON.stringify(o.data)).replace(/\s+/g, ' '); };
const raw = async (lang: string, l: number[], be = false): Promise<string> => { const p = loadRaw(words(l, be), { lang, base: 0x10000, entry: 0x10000 }), an = new Analysis(p).run(), d = new Decompiler(an); return (await d.decompile(0x10000, {})).c.replace(/\s+/g, ' '); };

test('prototypes known by rule: the mathematics library in every size, the routines of the compilers', () => {
  const of = (name: string, lang: string, psize = 8) => { const r = ruleOf(name, { lang, os: 'linux', psize }); return r && `${r.text}${r.plain ? ' plain' : ''}`; };
  const x64 = 'x86:LE:64:default', arm = 'ARM:LE:32:v8', ppc = 'PowerPC:LE:64:default', a64 = 'AARCH64:LE:64:v8A';
  assert.equal(of('sinf', x64), 'float (float x)'); assert.equal(of('jnf', a64), 'float (int n, float x)'); assert.equal(of('sinl', ppc), 'long double (long double x)');
  // The standard's extended type is the 80-bit format on x86 and the quadruple one elsewhere; the internal names of the C library too
  assert.equal(of('sinf64x', x64), 'float10 (float10 x)'); assert.equal(of('sinf64x', a64), 'float16 (float16 x)'); assert.equal(of('__ieee754_powf128', ppc), 'float16 (float16 x, float16 y)');
  // On 32-bit Arm the routines of the compiler take their numbers in general registers, whatever the program does
  assert.equal(of('__muldf3', x64), 'double (double a, double b)'); assert.equal(of('__muldf3', arm, 4), 'double (double a, double b) plain'); assert.equal(of('__aeabi_dadd', arm, 4), 'double (double a, double b) plain'); assert.equal(of('__aeabi_dadd', x64), undefined);
  assert.equal(of('__fixunsdfdi', x64), 'ulonglong (double a)'); assert.equal(of('__divti3', a64), 'int128 (int128 a, int128 b)'); assert.equal(of('__floattitf', ppc), 'ibm128 (int128 a)'); assert.equal(of('sin_custom', x64), undefined);
});

test('long double by platform: 80 bits on x86 Linux, quadruple on AArch64 and RISC-V, a pair of doubles on PowerPC, a double on Windows and 32-bit Arm', () => {
  const nop = Buffer.alloc(16), ldbl = (b: Buffer) => loadProgram(b, {}).types.abi.ldbl;
  const e64 = (m: number, linux = false) => { const b = elf64(m, nop, { syms: { f: 0 } }); if (linux) b[7] = 3; return ldbl(b); };
  assert.deepEqual([62, 183, 243, 258].map((m) => e64(m)), ['float10', 'float16', 'float16', 'float16']);
  // On PowerPC it is the C library of Linux that makes a pair of doubles of it: a file that does not name its system keeps a double
  assert.deepEqual([e64(21, true), e64(21)], ['ibm128', 'double']);
  assert.deepEqual([3, 40].map((m) => ldbl(elf32([{ name: '.text', addr: 0x1000, data: nop, x: true }], { machine: m }))), ['float10', 'double']); assert.equal(ldbl(pe32(hex('c3'), [])), 'double');
});

test('helpers without a convention: register-saving routines and pieces shared by several functions are written in place of their calls', async () => {
  const jal = (rd: number, from: number, to: number) => { const d = (to - from) * 4; return ((((d >> 20) & 1) << 31) | (((d >> 1) & 0x3ff) << 21) | (((d >> 11) & 1) << 20) | (((d >> 12) & 0xff) << 12) | (rd << 7) | 0x6f) >>> 0; };
  const b = (from: number, to: number, link = 0) => (0x48000000 | (((to - from) * 4) & 0x03fffffc) | link) >>> 0, bl = (from: number, to: number) => (0x94000000 | ((to - from) & 0x3ffffff)) >>> 0;
  // RISC-V: f(a, b) = g(a) + a + b between __riscv_save_2, called through t0, and a jump to __riscv_restore_2
  const rv = await raw('RISCV:LE:32:default', [jal(5, 0, 7), 0x00050413, 0x00058493, jal(1, 3, 17), 0x00850533, 0x00950533, jal(0, 6, 12), 0xff010113, 0x00912223, 0x00812423, 0x00112623, 0x00028067, 0x00412483, 0x00812403, 0x00c12083, 0x01010113, 0x00008067, 0x00150513, 0x00008067]);
  assert.match(rv, /In place of calls: \w+ \(saves or restores registers\)/); assert.match(rv, /int entry\(int param_1, int param_2\)/); assert.match(rv, /return iVar1 \+ param_1 \+ param_2;/); assert.doesNotMatch(rv, /unaff_|in_t0|extraout/);
  // PowerPC: the same with _savegpr_30 and _restgpr_30_x, which work through r11
  const pc = await raw('PowerPC:BE:32:default', [0x9421ffe0, 0x7c0802a6, 0x39610020, 0x90010024, b(4, 14, 1), 0x7c7e1b78, 0x7c9f2378, b(7, 24, 1), 0x7c63f214, 0x7c63fa14, 0x39610020, b(11, 17), 0x60000000, 0x60000000, 0x93cbfff8, 0x93ebfffc, 0x4e800020, 0x800b0004, 0x83cbfff8, 0x7c0803a6, 0x83ebfffc, 0x7d615b78, 0x4e800020, 0x60000000, 0x38630001, 0x4e800020], true);
  assert.match(pc, /return iVar1 \+ param_1 \+ param_2;/); assert.doesNotMatch(pc, /unaff_|in_r11|extraout/);
  // AArch64: a piece taken out by the linker reads x19, that belongs to its caller
  const a64 = await raw('AARCH64:LE:64:v8A', [0xa9be7bfd, 0xf9000bf3, 0x910003fd, 0xaa0003f3, bl(4, 14), bl(5, 11), 0xf9400a68, 0x8b080000, 0xf9400bf3, 0xa8c27bfd, 0xd65f03c0, 0xf9400668, 0x8b080000, 0xd65f03c0, 0x91000400, 0xd65f03c0]);
  assert.match(a64, /taken out of several functions/); assert.match(a64, /param_1 \+ 0x10\)/); assert.match(a64, /param_1 \+ 8\)/); assert.doesNotMatch(a64, /unaff_x19/);
});

test('32-bit x86: the convention of each function is read from its code (ret n, ECX and EDX, the registers of GCC)', async () => {
  const rel = (from: number, to: number) => u32(to - from - 5).toString('hex');
  // Windows: run calls std2, that removes its two arguments, then fast3, with two values in ECX and EDX and one on the stack
  const code = Buffer.alloc(0x50, 0xcc); hex(`8b442404 8b4c2408 51 50 e8${rel(10, 0x30)} 8b4c2404 8b542408 50 e8${rel(24, 0x40)} c3`).copy(code); hex('8b442404 2b442408 c20800').copy(code, 0x30); hex('8d0411 0faf442404 c20400').copy(code, 0x40);
  const w = put('calls/conv.exe', pe32(code, [], undefined, { run: 0x401000, std2: 0x401030, fast3: 0x401040 })), run = await c(w, 'run');
  assert.match(run, /uVar1 = std2\(param_1, param_2\); fast3\(param_1, param_2, uVar1\);/); assert.doesNotMatch(run, /in_stack|unaff_|extraout/);
  assert.match(await c(w, 'std2'), /int std2\(int param_1, int param_2\) \{ return param_1 - param_2; \}/);
  assert.match(await c(w, 'fast3'), /int __fastcall fast3\(int param_1, int param_2, int param_3\) \{ return \(param_1 \+ param_2\) \* param_3; \}/);
  // GCC gives its registers to a function the file keeps for itself
  const g = Buffer.alloc(0x30, 0x90); hex(`8b442404 8b542408 e8${rel(8, 0x20)} 83c001 c3`).copy(g); hex('29d0 c3').copy(g, 0x20);
  const l = put('calls/regparm.so', elf32([{ name: '.text', addr: 0x1000, data: g, x: true }], { syms: { f: 0x1000, g: 0x1020 } }));
  assert.match(await c(l, 'f'), /iVar1 = g\(param_1, param_2\); return iVar1 \+ 1;/); assert.match(await c(l, 'g'), /int __regparm2 g\(int param_1, int param_2\) \{ return param_1 - param_2; \}/);
});

test('32-bit Arm: a call from Thumb code to Arm code (blx) keeps each function in its own instruction set', async () => {
  // arm_add: add r0,r0,r1; bx lr — run: push {r4,lr}; blx arm_add; adds r0,#1; pop {r4,pc}
  const t = Buffer.concat([hex('010080e0 1eff2fe1 00f020e3 00f020e3'), hex('10b5 fff7f6ef 0130 10bd')]), b = elf32([{ name: '.text', addr: 0x1000, data: t, x: true }], { machine: 40, syms: { arm_add: 0x1000, run: 0x1011 } });
  const an = new Analysis(loadProgram(b, {})).run(); assert.deepEqual([an.isThumb(0x1000), an.isThumb(0x1010)], [false, true]); assert.deepEqual(an.funcs.get(0x1010)!.calls.map((x) => x.target), [0x1000]);
  const f = put('calls/blx.so', b); assert.match(await c(f, 'run'), /iVar1 = arm_add\(\); return iVar1 \+ 1;/); assert.match(await c(f, 'arm_add'), /return param_1 \+ param_2;/);
});

test('PE load configuration: the stack cookie and the checks of Control Flow Guard take their names', () => {
  // The structure at 0x403040: its size, the address of the cookie at 60, those of the two pointers of the guard at 72 and 76
  const d = Buffer.alloc(0x100), at = 0x40; d.writeUInt32LE(0x5c, at); d.writeUInt32LE(0x403000, at + 60); d.writeUInt32LE(0x403010, at + 72); d.writeUInt32LE(0x403014, at + 76);
  const b = pe32(hex('a100304000 c3'), [], d, { f: 0x401000 }), dir = 0x98 + 96 + 10 * 8; b.writeUInt32LE(0x3040, dir); b.writeUInt32LE(0x5c, dir + 4);
  const p = loadProgram(b, {}); assert.equal(p.symsAt.get(0x403000)?.name, '__security_cookie'); assert.deepEqual([0x403010, 0x403014].map((a) => p.symsAt.get(a)?.name), ['__guard_check_icall_fptr', '__guard_dispatch_icall_fptr']);
});

