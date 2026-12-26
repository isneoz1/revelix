// Memory of the current thread: the block of its variables, copied from the image in the program, and what the system
// keeps around it (a pointer to itself on x86, the environment blocks of the thread and of the process on Windows).
import type { Emulator } from './emulator.ts';
import type { Num } from './floats.ts';
import { dtvBias, tpOffset } from '../native/tls.ts';

/** Registers that hold the address of the thread: those every program has, those of ELF programs of a system. */
const ALWAYS = ['FS_OFFSET', 'GS_OFFSET', 'tpidr_el0', 'tls', 'tp', 'HW_ULR', 'THREADPTR', 'UGP'];
const OWN: [RegExp, string][] = [[/^PowerPC:.*:32:|^PowerPC:.*32addr/, 'r2'], [/^PowerPC:/, 'r13'], [/^sparc/i, 'g7'], [/^SuperH/, 'GBR'], [/^pa-risc/i, 'cr27']];
const up = (x: number, a: number) => Math.ceil(x / a) * a;

export interface Thread { /** Address of the thread, and of its variables. */ at: number; block: number }
export function makeThread(e: Emulator, o: { has: (r: string) => boolean; free: boolean; small: boolean }): Thread {
  const p = e.p, lang = p.arch.lang, t = p.tls, W = p.psize, 
    // the register of the thread of ELF systems, unless the program uses it for its small data
    mine = (p.format === 'ELF' || p.os === 'linux' || p.os === 'android') && !o.free ? OWN.find(([re]) => re.test(lang))?.[1] ?? '' : '', own = e.fixed.some((x) => x.name === mine) ? '' : mine, regs = [...ALWAYS, own].filter((r) => r && o.has(r));
  if (!regs.length && o.small && !t) return { at: 0, block: 0 };
  const end = t ? Math.max(t.size, ...t.vars.map((v) => v.off + v.size), 0) + 256 : 0, lo = t ? Math.min(0, tpOffset(t, 0)) : 0, hi = t ? Math.max(0, tpOffset(t, end)) : 0, align = Math.max(16, t?.align ?? 1);
  const room = o.small ? 0x40 : 0x8000, at = up(e.alloc(up(room - lo + hi + room + align, 16)) + room - lo, align), block = at + (t ? tpOffset(t, 0) : 0);
  for (const r of regs) e.setReg(r, BigInt(at));
  if (t) for (const x of t.parts) if (x.size) e.writeBytes(e.dataAt(block + x.off), e.readBytes(x.at, x.size));
  const x86 = /^x86:LE:(32|64)/.test(lang), put = (a: number, v: bigint, n = W) => e.store(a, n, BigInt.asUintN(8 * n, v));
  if (p.os === 'windows' && !o.small) {
    // Thread environment block, and process environment block: what programs read without asking the system
    const w = W === 8, T = (x64: number, x32: number, v: number | bigint) => put(at + (w ? x64 : x32), BigInt(v)), peb = e.alloc(0x1000), P = (x64: number, x32: number, v: number | bigint, n = W) => put(peb + (w ? x64 : x32), BigInt(v), n), list = e.alloc(W);
    if (!w) T(0, 0, 0xffffffff); T(0x30, 0x18, at); T(0x60, 0x30, peb); T(0x40, 0x20, 0x1000); T(0x48, 0x24, 0x1004); T(0x58, 0x2c, list); put(list, BigInt(block)); T(8, 4, e.stack()); T(0x10, 8, e.stack() - 0x100000);
    P(8, 4, -1n); P(0x10, 8, p.va(p.imageBase)); P(0x30, 0x18, 0x1000); P(0x118, 0xa4, 10, 4); P(0x120, 0xac, 26100, 2); P(0x124, 0xb0, 2, 4); if (o.has('x18') && /^AARCH64/.test(lang)) e.setReg('x18', BigInt(at));
  } else if (x86 && (p.format === 'ELF' || p.os === 'linux' || p.os === 'android') && !o.small) { put(at, BigInt(at)); put(at + 2 * W, BigInt(at)); }
  return { at, block };
}

/** Functions by which a program finds its thread-local variables: they keep every register but the one of the result. */
export function threadCall(e: Emulator, name: string, t: Thread): bigint | Num | null | undefined {
  const p = e.p, n = name.replace(/@.*$/, ''), lang = p.arch.lang, x86 = /^x86/.test(lang), W = p.psize, L = /^x86:LE:64/.test(lang) ? 8 : W, bias = p.tls ? dtvBias(p.tls.machine) : 0;
  // A module and a distance in its block (one block here); the 32-bit x86 has a form that takes its argument in EAX
  if (/^_{2,3}tls_get_addr(_opt)?$/.test(n)) { const a = e.at(n.startsWith('___') && x86 ? e.reg('EAX') : e.arg(0)); return p.va(t.block) + BigInt.asIntN(8 * L, e.load(a + L, L)) + BigInt(bias); }
  // Descriptor: a function, then the distance from the thread pointer that it gives back
  if (n === '_dl_tlsdesc_return') { const a = e.at(x86 ? e.reg(L === 8 ? 'RAX' : 'EAX') : e.arg(0)); return e.load(a + L, L); }
  if (/^(__aeabi_read_tp|__m68k_read_tp|__hppa_read_tp|__builtin_thread_pointer)$/.test(n)) return BigInt(t.at);
  if (n === '__mips16_rdhwr') { e.setReg('v1', BigInt(t.at)); return null; }
  // Mach-O: a function, a key, a distance
  if (/^_?_?tlv_(bootstrap|get_addr)$/.test(n)) return p.va(t.block) + e.load(e.at(e.arg(0)) + 2 * W, W);
  // C++: a variable of a thread made on first use has a function; the guard of the construction is one byte
  return undefined;
}
