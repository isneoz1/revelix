// RISC-V in the emulator: what the grammar only names, or computes without what a program can see of it. The whole floating
// point unit (rounding modes, exceptions, boxed values, S, D, H, Q and bfloat16), the control registers behind it, the
// vector unit (rvv.ts), and the scalar instructions without a short form in p-code: carry-less products, AES, SM4,
// permutations, compare-and-swap of twice the register size, the shadow stack, the jump table of Zcmt, and the drafts of the
// bit manipulation and cryptography extensions that chips were built with. The rest runs as p-code.
import { aes, clmul, gmul, sha, type B as Bytes } from './simd.ts';
import { SM4_BOX } from './a64vec.ts';

import { Rvv, VLENB, type RvHost } from './rvv.ts';
import { packedPlan } from './rvp.ts';
import { BF16, FMT, NV, NX, parts, quiet, RTZ, SoftFloat, type Format } from './softfp.ts';
import { fli } from '../engines/sleigh/fixriscv.ts';
import { WIRELESS } from '../engines/sleigh/fixrvext.ts';

/** What the unit needs from the emulator. */
export interface RvMachine {
  regs: Uint8Array;
  /** Places of x0, f0 and v0 among the registers. */
  x0: number; f0: number; v0: number;
  load(a: bigint, n: number): bigint; store(a: bigint, n: number, v: bigint): void;
  read(a: bigint, n: number): Uint8Array; write(a: bigint, b: Uint8Array): void;
  /** Whether an address can be read. */
  readable(a: bigint, n: number): boolean;
  /** Instructions executed so far: the clock. */
  steps(): number;
  /** The table of the instructions nds.exec.it executes has another address. */
  moved(): void;
  stop(why: string): never;
}

const B = BigInt, M = (bits: number): bigint => (1n << B(bits)) - 1n, M32 = 0xffffffffn, M64 = 0xffffffffffffffffn;
/** Formats of the field fmt: single, double, half, quad. */
const FM: Format[] = [FMT[4], FMT[8], FMT[2], FMT[16]];
const UITB = 0x800, UCODE = 0x801, MEPC = 0x341, MCAUSE = 0x342, FFLAGS = 1, FRM = 2, FCSR = 3, VSTART = 8, VXSAT = 9, VXRM = 10, VCSR = 15, SSP = 0x11, SEED = 0x15, JVT = 0x17, MISA = 0x301, VL = 0xc20, VTYPE = 0xc21, VLEN = 0xc22;
/** Constants of fli, by the field rs1. */
const FLI = [-1, 'min', 2 ** -16, 2 ** -15, 2 ** -8, 2 ** -7, .0625, .125, .25, .3125, .375, .4375, .5, .625, .75, .875, 1, 1.25, 1.5, 1.75, 2, 2.5, 3, 4, 8, 16, 128, 256, 32768, 65536, 'inf', 'nan'];
/** Cache block of cbo.zero, the size most processors have. */
const BLOCK = 64;
const MAX8 = Number.MAX_VALUE, MIN8 = 2 ** -1022, MAX4 = (2 - 2 ** -23) * 2 ** 127, MIN4 = 2 ** -126;

export class Riscv implements RvHost {
  readonly #m: RvMachine; readonly #xl: number; readonly #w: number; readonly #d: DataView; readonly v: Uint8Array; readonly #fp = new SoftFloat(); readonly #vector: Rvv;
  /** Floating-point flags and rounding mode; the other control registers that hold something. */
  #flags = 0; #frm = 0; #csr = new Map<number, bigint>(); #since = new Map<number, number>(); #seed = 0x2545f491;
  /** High half of the floating-point registers (all ones but under a quad), and those the user wrote, whose boxing is not checked. */
  #hi = new BigUint64Array(32).fill(M64); #given = new Uint8Array(32).fill(1);
  constructor(m: RvMachine, bits: number) {
    this.#m = m; this.#xl = bits; this.#w = bits / 8; this.#d = new DataView(m.regs.buffer, m.regs.byteOffset, m.regs.byteLength); this.v = m.regs.subarray(m.v0, m.v0 + 32 * VLENB); this.#vector = new Rvv(this, bits);
    this.#csr.set(VTYPE, 1n << B(bits - 1));
  }

  // ---------- registers ----------
  x(n: number): bigint { if (!n) return 0n; const o = this.#m.x0 + n * this.#w; return this.#xl === 64 ? this.#d.getBigUint64(o, true) : B(this.#d.getUint32(o, true)); }
  setX(n: number, v: bigint): void { if (!n) return; const o = this.#m.x0 + n * this.#w; if (this.#xl === 64) this.#d.setBigUint64(o, v & M64, true); else this.#d.setUint32(o, Number(v & M32), true); }
  #sx(v: bigint, bits: number): bigint { return B.asUintN(this.#xl, B.asIntN(bits, v)); }
  #raw(n: number): bigint { return this.#d.getBigUint64(this.#m.f0 + 8 * n, true); }
  /** A narrower value stands in the low bits under ones; anything else reads as the quiet NaN. */
  f(n: number, f: Format): bigint {
    const v = this.#raw(n); if (f.w === 16) return this.#hi[n] << 64n | v; if (this.#hi[n] !== M64 && !this.#given[n]) return quiet(f); if (f.w === 8) return v;
    const b = B(8 * f.w), up = v >> b; return up === M(64 - 8 * f.w) || this.#given[n] && !up ? v & M(8 * f.w) : quiet(f);
  }
  setF(n: number, v: bigint, f: Format): void {
    this.#given[n] = 0; this.#hi[n] = f.w === 16 ? v >> 64n & M64 : M64; const b = B(8 * f.w); this.#d.setBigUint64(this.#m.f0 + 8 * n, f.w < 8 ? v & M(8 * f.w) | M(64 - 8 * f.w) << b : v & M64, true);
  }
  /** A register written by the user, at this place: its value is taken as it is, boxed or not. */
  gave(off: number): void { const n = (off - this.#m.f0) / 8; if (n >= 0 && n < 32) { this.#given[Math.floor(n)] = 1; this.#hi[Math.floor(n)] = M64; } }

  // ---------- control registers ----------
  csr(n: number): bigint {
    switch (n) {
      case FFLAGS: return B(this.#flags); case FRM: return B(this.#frm); case FCSR: return B(this.#frm << 5 | this.#flags); case VCSR: return this.csr(VXRM) << 1n | this.csr(VXSAT); case VLEN: return B(VLENB);
      // description of the processor: I, M, A, F, D, C, B, V, supervisor and user modes
      case MISA: return this.#csr.get(n) ?? B(this.#xl === 64 ? 2 : 1) << B(this.#xl - 2) | [...'IMAFDCBVSU'].reduce((v, c) => v | 1n << B(c.charCodeAt(0) - 65), 0n);
      // sixteen bits of a deterministic sequence, ready
      case SEED: { let s = this.#seed; s ^= s << 13; s ^= s >>> 17; s ^= s << 5; this.#seed = s; return 2n << 30n | B(s & 0xffff); }
      // cycles, time and instructions retired, and their high halves: the instructions executed
      case 0xc00: case 0xc01: case 0xc02: return B.asUintN(this.#xl, B(this.#m.steps())); case 0xc80: case 0xc81: case 0xc82: return B(this.#m.steps()) >> 32n & M32;
      case 0xb00: case 0xb02: return B.asUintN(this.#xl, (this.#csr.get(n) ?? 0n) + B(this.#m.steps() - (this.#since.get(n) ?? 0)));
    }
    return this.#csr.get(n) ?? 0n;
  }
  setCsr(n: number, v: bigint): void {
    switch (n) {
      case FFLAGS: this.#flags = Number(v & 31n); return; case FRM: this.#frm = Number(v & 7n); return; case FCSR: this.#flags = Number(v & 31n); this.#frm = Number(v >> 5n & 7n); return;
      case VCSR: this.#csr.set(VXSAT, v & 1n); this.#csr.set(VXRM, v >> 1n & 3n); return; case VXSAT: v &= 1n; break; case VXRM: v &= 3n; break; case VSTART: v &= B(8 * VLENB - 1); break; case UITB: this.#m.moved(); break; case 0xb00: case 0xb02: this.#since.set(n, this.#m.steps());
    }
    this.#csr.set(n, B.asUintN(this.#xl, v));
  }
  /** Write by an instruction of the program: some registers can only be read. */
  write(n: number, v: bigint): void { if (n >> 10 === 3) this.#m.stop(`trap instruction (write to the read-only control register 0x${n.toString(16)})`); this.setCsr(n, v); }
  mode(): number { if (this.#frm > 4) this.#m.stop(`trap instruction (reserved rounding mode ${this.#frm} in frm)`); return this.#frm; }
  raise(flags: number): void { this.#flags |= flags; }
  load(a: bigint, n: number): bigint { return this.#m.load(a, n); }
  store(a: bigint, n: number, v: bigint): void { this.#m.store(a, n, v); }
  read(a: bigint, n: number): Uint8Array { return this.#m.read(a, n); }
  put(a: bigint, b: Uint8Array): void { this.#m.write(a, b); }
  readable(a: bigint, n: number): boolean { return this.#m.readable(a, n); }
  stop(why: string): never { return this.#m.stop(why); }
  /** A packed-SIMD operation saturated: vxsat, and the flag OV of the Andes processors (their control register ucode). */
  saturated(): void { this.#csr.set(VXSAT, 1n); this.#csr.set(UCODE, (this.#csr.get(UCODE) ?? 0n) | 1n); }

  // ---------- instructions computed here ----------
  /** What an instruction does when it is computed here and not by its p-code. */
  plan(w: number, len: number, mnemonic: string): (() => void) | null {
    const op = w & 127, f3 = w >> 12 & 7, m = mnemonic.trim();
    if (len === 2) return this.#short(w, m); if (len !== 4) return null;
    if (op === 0x07 || op === 0x27) return f3 > 0 && f3 < 5 ? this.#memory(w) : () => { this.#vector.run(w); };
    if (WIRELESS.has(m)) return () => this.#m.stop(`${m} is not computed (Nuclei's set for wireless signals)`);
    if (/^(?:(?:th|nds)\.[vf]|xl\.v)/.test(m)) { const f = this.#maker(w, m); if (f) return f; }
    if (op === 0x57 || op === 0x77 && f3 === 2 && m.startsWith('v')) return () => { if (!this.#vector.run(w)) this.#m.stop(`vector instruction ${m} not computed`); };
    // packed SIMD (0x77 or 0x7f), and the makers' opcodes
    if (op === 0x77 || op === 0x7f || op === 0x0b || op === 0x5b || op === 0x7b) { const f = packedPlan(this, w, m, this.#xl); if (f) return f; }
    if (op === 0x53) return this.#float(w); if (op === 0x43 || op === 0x47 || op === 0x4b || op === 0x4f) return this.#fused(w);
    if (op === 0x2f && w >>> 27 === 5 && f3 === (this.#xl === 64 ? 4 : 3)) return this.#swap(w);
    return null;
  }
  setTable(at: bigint): void { this.#csr.set(UITB, at); }
  /** Address of the table nds.exec.it reads its instructions in, or null when it is not in memory. */
  table(): bigint | null { const v = this.#csr.get(UITB) ?? 0n; return v && !(v & 1n) ? v & ~3n : null; }
  /** Vector and floating-point instructions of T-Head and Andes. */
  #maker(w: number, m: string): (() => void) | null {
    const rd = w >> 7 & 31, rs1 = w >> 15 & 31, rs2 = w >> 20 & 31, s = this.#fp;
    if (/^(?:th|nds|xl)\.v/.test(m)) return () => { if (!this.#vector.maker(m, w)) this.#m.stop(`vector instruction ${m} not computed`); };
    if (m === 'th.flrw' || m === 'th.flurw') { const k = B(w >> 25 & 3), part = m === 'th.flurw' ? M32 : M64; return () => this.setF(rd, this.#m.load(B.asUintN(this.#xl, this.x(rs1) + ((this.x(rs2) & part) << k)), 4), FMT[4]); }
    if (m === 'nds.fcvt.s.bf16' || m === 'nds.fcvt.bf16.s') { const [from, to] = m === 'nds.fcvt.s.bf16' ? [BF16, FMT[4]] : [FMT[4], BF16]; return () => { const k = this.mode(); s.flags = 0; this.setF(rd, s.convert(this.f(rs2, from), from, to, k), to); this.#flags |= s.flags; }; }
    return null;
  }
  #at(n: number, off: number): bigint { return B.asUintN(this.#xl, this.x(n) + B(off)); }
  #memory(w: number): () => void {
    const F = FMT[1 << (w >> 12 & 7)], rs1 = w >> 15 & 31, n = F.w;
    if ((w & 127) === 0x07) { const rd = w >> 7 & 31, off = w >> 20; return () => this.setF(rd, this.#m.load(this.#at(rs1, off), n), F); }
    const rs2 = w >> 20 & 31, off = w >> 25 << 5 | w >> 7 & 31; return () => this.#m.store(this.#at(rs1, off), n, n === 16 ? this.f(rs2, F) : this.#raw(rs2) & M(8 * n));
  }
  /** Compressed loads of the floating-point registers: the value is boxed. */
  #short(w: number, m: string): (() => void) | null {
    if (!/^(c\.)?fl[wd](sp)?$/.test(m)) return null;
    const single = m.includes('flw'), F = FMT[single ? 4 : 8];
    if ((w & 3) === 0) { const off = (w >> 10 & 7) << 3 | (single ? (w >> 6 & 1) << 2 | (w >> 5 & 1) << 6 : (w >> 5 & 3) << 6), rs1 = 8 + (w >> 7 & 7), rd = 8 + (w >> 2 & 7); return () => this.setF(rd, this.#m.load(this.#at(rs1, off), F.w), F); }
    const off = (w >> 12 & 1) << 5 | (single ? (w >> 4 & 7) << 2 | (w >> 2 & 3) << 6 : (w >> 5 & 3) << 3 | (w >> 2 & 7) << 6), rd = w >> 7 & 31; return () => this.setF(rd, this.#m.load(this.#at(2, off), F.w), F);
  }
  /** Compare-and-swap of a pair of registers. */
  #swap(w: number): () => void {
    const rd = w >> 7 & 31, rs1 = w >> 15 & 31, rs2 = w >> 20 & 31, n = this.#w, xl = B(this.#xl), pair = (r: number) => (r ? this.x(r + 1) << xl | this.x(r) : 0n);
    if (rd & 1 || rs2 & 1) return () => this.#m.stop('trap instruction (compare-and-swap of a pair that starts with an odd register)');
    return () => { const a = this.x(rs1), old = this.#m.load(a, 2 * n), want = pair(rd), v = pair(rs2); if (old === want) this.#m.store(a, 2 * n, v); if (rd) { this.setX(rd, old); this.setX(rd + 1, old >> xl); } };
  }
  #rounding(rm: number): (() => number) | null { return rm === 7 ? () => this.mode() : rm < 5 ? () => rm : null; }
  #odd(w: number): () => void { return () => this.#m.stop(`trap instruction (reserved floating-point encoding 0x${(w >>> 0).toString(16)})`); }
  /** a × b ± c and its opposites. */
  #fused(w: number): () => void {
    const F = FM[w >> 25 & 3], rd = w >> 7 & 31, a = w >> 15 & 31, b = w >> 20 & 31, c = w >>> 27, k = w >> 2 & 3, neg = k > 1, sub = k === 1 || k === 3, s = this.#fp, mode = this.#rounding(w >> 12 & 7); if (!mode) return this.#odd(w);
    return () => { const m = mode(); s.flags = 0; const r = s.fma(this.f(a, F), this.f(b, F), this.f(c, F), F, m, neg, sub); this.setF(rd, r, F); this.#flags |= s.flags; };
  }
  /** Sum, difference, product, quotient or square root by the arithmetic of the machine, when it cannot differ: nothing left
   *  to tell but “inexact”, already told; to the nearest; and a normal number comes out. */
  #quick(k: number, rd: number, rs1: number, rs2: number, single: boolean): boolean {
    const d = this.#d, f0 = this.#m.f0, a = f0 + 8 * rs1, b = f0 + 8 * rs2, o = f0 + 8 * rd;
    if (single && (d.getUint32(a + 4, true) !== 0xffffffff || k < 4 && d.getUint32(b + 4, true) !== 0xffffffff)) return false; if (this.#hi[rs1] !== M64 || this.#hi[rs2] !== M64) return false;
    const x = single ? d.getFloat32(a, true) : d.getFloat64(a, true), y = k > 3 ? 0 : single ? d.getFloat32(b, true) : d.getFloat64(b, true); let r = k === 0 ? x + y : k === 1 ? x - y : k === 2 ? x * y : k === 3 ? x / y : Math.sqrt(x); if (single) r = Math.fround(r);
    const z = Math.abs(r); if (!(z > (single ? MIN4 : MIN8) && z <= (single ? MAX4 : MAX8))) return false;
    if (single) { d.setFloat32(o, r, true); d.setUint32(o + 4, 0xffffffff, true); } else d.setFloat64(o, r, true); this.#given[rd] = 0; this.#hi[rd] = M64; return true;
  }
  #float(w: number): () => void {
    const fmt = w >> 25 & 3, F = FM[fmt], f5 = w >>> 27, rm = w >> 12 & 7, rd = w >> 7 & 31, rs1 = w >> 15 & 31, rs2 = w >> 20 & 31, s = this.#fp, rv64 = this.#xl === 64, mode = this.#rounding(rm), odd = this.#odd(w);
    /** Runs an operation with the exceptions it raises. */
    const out = (h: (m: number) => bigint, to: Format | null, moded = true): (() => void) => moded && !mode ? odd : () => { const m = moded ? mode!() : 0; s.flags = 0; const r = h(m); if (to) this.setF(rd, r, to); else this.setX(rd, r); this.#flags |= s.flags; };
    const A = () => this.f(rs1, F), C = () => this.f(rs2, F);
    switch (f5) {
      case 0: case 1: case 2: case 3: case 11: {
        const k = f5 === 11 ? 4 : f5, slow = out(k === 0 ? (m) => s.add(A(), C(), F, m) : k === 1 ? (m) => s.add(A(), C(), F, m, true) : k === 2 ? (m) => s.mul(A(), C(), F, m) : k === 3 ? (m) => s.div(A(), C(), F, m) : (m) => s.sqrt(A(), F, m), F); if (k === 4 && rs2 || !mode) return odd;
        return fmt > 1 || rm && rm !== 7 ? slow : () => { if (!(this.#flags & NX && (rm === 0 || this.#frm === 0) && this.#quick(k, rd, rs1, k === 4 ? rs1 : rs2, fmt === 0))) slow(); };
      }
      case 4: { const h = 1n << B(8 * F.w - 1); if (rm > 2) return odd; return out(() => { const a = A(), b = C(); return rm === 0 ? a & ~h | b & h : rm === 1 ? a & ~h | ~b & h : a ^ b & h; }, F, false); }
      case 5: if (rm > 3) return odd; return out(() => s.extreme((rm & 1) === 1, A(), C(), F, rm > 1), F, false);
      case 8: { // from a format to another, and to a whole number in the format
        if (rs2 === 4 || rs2 === 5) return out((m) => s.integral(A(), F, m, rs2 === 5), F); if (rs2 === 6 && fmt === 0) return out((m) => s.convert(this.f(rs1, BF16), BF16, F, m), F); if (rs2 === 8 && fmt === 2) return out((m) => s.convert(this.f(rs1, FM[0]), FM[0], BF16, m), BF16);
        const from = FM[rs2]; return !from || rs2 === fmt ? odd : out((m) => s.convert(this.f(rs1, from), from, F, m), F);
      }
      case 20: { const c = (['le', 'lt', 'eq', '', 'le', 'lt'] as const)[rm]; return c ? out(() => (s.compare(c, A(), C(), F, rm === 2 || rm > 3) ? 1n : 0n), null, false) : odd; }
      case 24: {
        if (rs2 === 8 && fmt === 1 && rm === 1) return out(() => this.#modular(A()), null, false); if (rs2 > 3 || rs2 > 1 && !rv64) return odd;
        const bits = rs2 > 1 ? 64 : 32, signed = !(rs2 & 1); return out((m) => this.#sx(s.toInt(A(), F, bits, signed, m), bits), null);
      }
      case 26: { if (rs2 > 3 || rs2 > 1 && !rv64) return odd; const bits = rs2 > 1 ? 64 : 32, signed = !(rs2 & 1); return out((m) => s.fromInt(signed ? B.asIntN(bits, this.x(rs1)) : B.asUintN(bits, this.x(rs1)), F, m), F); }
      case 28: {
        if (rm === 1 && !rs2) return out(() => SoftFloat.classify(A(), F), null, false); if (rm) return odd;
        if (rs2 === 1) return fmt === 1 && !rv64 ? out(() => this.#raw(rs1) >> 32n, null, false) : fmt === 3 && rv64 ? out(() => this.#hi[rs1], null, false) : odd;
        return rs2 || F.w > this.#w ? odd : out(() => this.#sx(this.#raw(rs1), 8 * F.w), null, false);
      }
      case 30: { if (rm) return odd; if (rs2 === 1) return out(() => this.#constant(rs1, F), F, false); return rs2 || F.w > this.#w ? odd : out(() => this.x(rs1), F, false); }
      case 22: { if (rm || F.w !== 2 * this.#w) return odd; const xl = B(this.#xl); return out(() => this.x(rs2) << xl | this.x(rs1), F, false); }
    }
    return odd;
  }
  #constant(k: number, F: Format): bigint { if (F.w === 16) { const v = this.#constant(k, FMT[8]); return k === 1 ? 1n << 112n : k === 31 ? quiet(F) : new SoftFloat().convert(v, FMT[8], F, 0); } const [hi, lo] = fli(FLI[k], 0, F.w); return B(hi >>> 0) << 32n | B(lo >>> 0); }
  /** fcvtmod.w.d: the low 32 bits of the truncated number, whatever its size; the exceptions of fcvt.w.d. */
  #modular(a: bigint): bigint {
    const F = FMT[8], p = parts(a, F); if (p.k !== 'num') { this.#fp.flags |= NV; return 0n; }
    this.#fp.toInt(a, F, 32, true, RTZ); const q = p.e >= 0 ? p.m << B(p.e) : p.m >> B(-p.e); return this.#sx(p.s ? -q : q, 32);
  }

  // ---------- operations the p-code calls by name ----------
  /** Result of a named operation; null when it has none, undefined when the name is not known here. */
  named(name: string, a: bigint[], sizes: number[], out: number): bigint | null | undefined {
    const xl = this.#xl; if (HINTS.test(name)) return null;
    if (/^(ebreak|trap|unimp)$/.test(name)) return this.#m.stop(`trap instruction (${name})`);
    switch (name) {
      case 'cbo_zero': { this.#m.write(a[0] / B(BLOCK) * B(BLOCK), new Uint8Array(BLOCK)); return null; }
      // the shadow stack acts once the program (or the user) gave it a place in ssp
      case 'sspush': { const p = this.csr(SSP); if (p) { this.#m.store(p - B(this.#w), this.#w, a[0]); this.setCsr(SSP, p - B(this.#w)); } return null; }
      case 'sspopchk': { const p = this.csr(SSP); if (p) { if (this.#m.load(p, this.#w) !== B.asUintN(xl, a[0])) this.#m.stop('trap instruction (sspopchk: the return address is not the one on the shadow stack)'); this.setCsr(SSP, p + B(this.#w)); } return null; }
      case 'ssrdp': return this.csr(SSP);
      case 'ssamoswap_w': case 'ssamoswap_d': { const n = name.endsWith('w') ? 4 : 8, old = this.#m.load(a[1], n); this.#m.store(a[1], n, a[0] & M(8 * n)); return this.#sx(old, 8 * n); }
      // T-Head: the registers an interrupt may lose, on the stack that sp points at then, and back
      case 'th_ipush': { const n = this.#w, sp = this.x(2); [this.csr(MCAUSE), this.csr(MEPC), ...LOST.map((r) => this.x(r))].forEach((v, i) => this.#m.store(B.asUintN(xl, sp - B(n * (i + 1))), n, v)); this.setX(2, sp - B(n * (LOST.length + 2))); return null; }
      case 'th_ipop': { const n = this.#w, sp = this.x(2) + B(n * (LOST.length + 2)), at = (i: number) => this.#m.load(B.asUintN(xl, sp - B(n * (i + 1))), n); this.setCsr(MCAUSE, at(0)); this.setCsr(MEPC, at(1)); LOST.forEach((r, i) => this.setX(r, at(i + 2))); this.setX(2, sp); return null; }
      case 'nds_exec_it': return this.#m.stop((this.#csr.get(UITB) ?? 0n) & 1n ? 'instruction of a table inside the processor (bit HW of uitb), which the program does not hold' : `entry 0x${a[0].toString(16)} of the instruction table is not an instruction in memory (register uitb = 0x${(this.#csr.get(UITB) ?? 0n).toString(16)})`);
      case 'jvt_entry': { const t = this.csr(JVT); if (t & 63n) this.#m.stop(`jump table in mode ${t & 63n}, which no specification describes`); if (!t) this.#m.stop('jump through a table (cm.jt, cm.jalt) before its address was written in jvt'); return this.#m.load(t + a[0] * B(this.#w), this.#w) & ~1n; }
    }
    const h = SCALAR[name]; if (h) return h(a, 8 * (sizes[0] || out), xl); const w = /^(.*)w$/.exec(name), k = w && WORDS.has(w[1]) ? SCALAR[w[1]] : undefined;
    if (k) return this.#sx(k(a.map((v) => v & M32), 32, 32), 32);
    return undefined;
  }
}
/** Instructions without an effect here: fences, translation caches, cache blocks, hints. */
const HINTS = /^(th_([di]cache|l2cache|sync|sfence)\w*|fence\.i|fence_tso|sfence[._]\w+|s?h?f?inval_\w+|hfence_\w+|hinval_\w+|sinval_vma|sctrclr|wfi|cbo_(inval|clean|flush)|wrs_[ns]to|pause)$/;

/** What th.ipush saves after mcause and mepc: ra, t0 to t2, a0 to a7, t3 to t6. */
const LOST = [1, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31];

type Scalar = (a: bigint[], bits: number, xl: number) => bigint;
const rev = (v: bigint, n: number): bigint => { let r = 0n; for (let i = 0; i < n; i++) { r = r << 1n | v & 1n; v >>= 1n; } return r; };
const rol = (v: bigint, k: number, n = 32): bigint => (v << B(k) | (v & M(n)) >> B((n - k) % n)) & M(n), ror = (v: bigint, k: number): bigint => rol(v & M32, (32 - k) % 32), sx32 = (v: bigint): bigint => B.asIntN(32, v);
const lanes = (v: bigint, n: number, w: number): bigint[] => Array.from({ length: n }, (_, i) => v >> B(i * w) & M(w)), join = (l: bigint[], w: number): bigint => l.reduceRight((r, x) => r << B(w) | x & M(w), 0n);
const split = (v: bigint, n: number): Bytes => Uint8Array.from({ length: n }, (_, i) => Number(v >> B(8 * i) & 255n)), whole = (b: Bytes): bigint => b.reduceRight((r, x) => r << 8n | B(x), 0n);
/** Generalized reversal, or (or) the same with every step added to the value. */
const butterfly = (v: bigint, k: number, n: number, or: boolean): bigint => { for (let s = 1; s < n; s *= 2) if (k & s) { let m = 0n; for (let i = 0; i < n; i++) if (!(i & s)) m |= 1n << B(i); const y = (v & m) << B(s) | v >> B(s) & m; v = or ? v | y : y; } return v; };
/** Shuffle of the halves, in the stages k asks for, in this order or the other. */
const shuffle = (v: bigint, k: number, n: number, back: boolean): bigint => {
  const stages: number[] = []; for (let s = n / 4; s; s = s >> 1) if (k & s) stages.push(s); if (back) stages.reverse();
  for (const s of stages) { let r = 0n; for (let i = 0; i < n; i++) { const q = Math.floor(i / s) & 3, from = q === 1 ? i + s : q === 2 ? i - s : i; r |= (v >> B(from) & 1n) << B(i); } v = r; } return v;
};
const gather = (v: bigint, m: bigint): bigint => { let r = 0n, k = 0n; for (let i = 0n; m >> i; i++) if (m >> i & 1n) r |= (v >> i & 1n) << k++; return r; }, scatter = (v: bigint, m: bigint): bigint => { let r = 0n, k = 0n; for (let i = 0n; m >> i; i++) if (m >> i & 1n) r |= (v >> k++ & 1n) << i; return r; };
const crc = (v: bigint, n: number, poly: bigint): bigint => { for (let i = 0; i < n; i++) v = v >> 1n ^ (v & 1n ? poly : 0n); return v; };
/** v shifted by up to twice the size through a second register, to the left (or to the right). */
const funnel = (a: bigint, b: bigint, k: bigint, n: number, right: boolean): bigint => { let s = Number(k & B(2 * n - 1)); if (s >= n) { s -= n; [a, b] = [b, a]; } return s ? (right ? a >> B(s) | b << B(n - s) : a << B(s) | b >> B(n - s)) & M(n) : a; };
const place = (a: bigint, b: bigint, n: number): bigint => { let c = b >> B(n / 2); if (c >> 30n === 2n) c >>= 16n; const len = Number(c >> 8n) & (n / 2 - 1) || n / 2, off = Number(c) & (n - 1), m = M(len) << B(off) & M(n); return b << B(off) & m | a & ~m; };
const matrix = (a: bigint, b: bigint, or: boolean): bigint => { let r = 0n; for (let i = 0; i < 64; i++) { const row = a >> B(8 * (i >> 3)) & 255n; let v = 0; for (let j = 0; j < 8; j++) if (row >> B(j) & 1n && b >> B(8 * j + (i & 7)) & 1n) v = or ? 1 : v ^ 1; r |= B(v) << B(i); } return r; };

/** The 128 bits of two registers of AES64, and the two columns that come back. */
const state = (hi: bigint, lo: bigint): Bytes => split(hi << 64n | lo, 16), low = (b: Bytes): bigint => whole(b.slice(0, 8));
/** One byte of the state through a box and a column of the matrix (32-bit AES), then rotated to its place. */
const byte32 = (a: bigint[], box: (x: Bytes) => Bytes, col: number[] | null): bigint => { const k = 8 * Number(a[2] & 3n), x = box(new Uint8Array(16).fill(Number(a[1] >> B(k) & 255n)))[0], v = col ? whole(Uint8Array.from(col.map((c) => gmul(x, c)))) : B(x); return sx32(a[0] ^ rol(v, k)); };
const sm4 = (a: bigint[], key: boolean): bigint => { const k = 8 * Number(a[2] & 3n), x = B(SM4_BOX[Number(a[1] >> B(k) & 255n)]), y = key ? x ^ (x & 7n) << 29n ^ (x & 0xfen) << 7n ^ (x & 1n) << 23n ^ (x & 0xf8n) << 13n : x ^ x << 8n ^ x << 2n ^ x << 18n ^ (x & 0x3fn) << 26n ^ (x & 0xc0n) << 10n; return sx32(a[0] ^ rol(y & M32, k)); };
const RCON = [1, 2, 4, 8, 16, 32, 64, 128, 27, 54, 0];
const keyStep = (a: bigint[]): bigint => { const r = Number(a[1] & 15n), t = a[0] >> 32n & M32, u = r === 10 ? t : ror(t, 8), s = whole(aes.sub(split(u, 16)).slice(0, 4)) ^ B(RCON[r] ?? 0); return s << 32n | s; };
const half = (f: (x: bigint) => bigint): Scalar => (a) => sx32(f(a[0] & M32));
/** Half of a 64-bit function of SHA-512, on two registers. */
const pair = (f: (x: bigint) => bigint, high: boolean): Scalar => (a) => { const [hi, lo] = high ? a : [a[1], a[0]], v = f((hi & M32) << 32n | lo & M32); return sx32(high ? v >> 32n : v); };
const smin = (a: bigint, b: bigint, n: number, max: boolean): bigint => (B.asIntN(n, a) < B.asIntN(n, b) !== max ? a : b);

const SCALAR: Record<string, Scalar> = {
  min: (a, n) => smin(a[0], a[1], n, false), max: (a, n) => smin(a[0], a[1], n, true), minu: (a) => (a[0] < a[1] ? a[0] : a[1]), maxu: (a) => (a[0] > a[1] ? a[0] : a[1]),
  clmul: (a, n) => clmul(a[0], a[1]) & M(n), clmulh: (a, n) => clmul(a[0], a[1]) >> B(n), clmulr: (a, n) => clmul(a[0], a[1]) >> B(n - 1) & M(n),
  orc_b: (a, n) => join(lanes(a[0], n / 8, 8).map((x) => (x ? 255n : 0n)), 8), brev8: (a, n) => join(lanes(a[0], n / 8, 8).map((x) => rev(x, 8)), 8), rev8: (a, n) => join(lanes(a[0], n / 8, 8).reverse(), 8),
  zip: (a, n) => shuffle(a[0], n / 2 - 1, n, false), unzip: (a, n) => shuffle(a[0], n / 2 - 1, n, true),
  xperm4: (a, n) => join(lanes(a[1], n / 4, 4).map((k) => (k < B(n / 4) ? a[0] >> 4n * k & 15n : 0n)), 4), xperm8: (a, n) => join(lanes(a[1], n / 8, 8).map((k) => (k < B(n / 8) ? a[0] >> 8n * k & 255n : 0n)), 8),
  aes64es: (a) => low(aes.sub(aes.shift(state(a[1], a[0])))), aes64esm: (a) => low(aes.mix(aes.sub(aes.shift(state(a[1], a[0]))))), aes64ds: (a) => low(aes.unsub(aes.unshift(state(a[1], a[0])))), aes64dsm: (a) => low(aes.unmix(aes.unsub(aes.unshift(state(a[1], a[0]))))),
  aes64im: (a) => low(aes.unmix(state(0n, a[0]))), aes64ks1i: keyStep, aes64ks2: (a) => { const w = a[0] >> 32n ^ a[1] & M32; return (w ^ a[1] >> 32n) << 32n | w; },
  aes32esi: (a) => byte32(a, aes.sub, null), aes32esmi: (a) => byte32(a, aes.sub, [2, 1, 1, 3]), aes32dsi: (a) => byte32(a, aes.unsub, null), aes32dsmi: (a) => byte32(a, aes.unsub, [14, 9, 13, 11]), sm4ed: (a) => sm4(a, false), sm4ks: (a) => sm4(a, true),
  // drafts: bit manipulation 0.92 to 0.94
  bcompress: (a) => gather(a[0], a[1]), bdecompress: (a) => scatter(a[0], a[1]), bfp: (a, n) => place(a[0], a[1], n), cmix: (a) => a[0] & a[1] | a[2] & ~a[0], cmov: (a) => (a[0] ? a[1] : a[2]),
  fsl: (a, n) => funnel(a[0], a[1], a[2], n, false), fsr: (a, n) => funnel(a[0], a[1], a[2], n, true), fsri: (a, n) => funnel(a[0], a[1], a[2], n, true),
  gorc: (a, n) => butterfly(a[0], Number(a[1] & B(n - 1)), n, true), gorci: (a, n) => butterfly(a[0], Number(a[1] & B(n - 1)), n, true), grev: (a, n) => butterfly(a[0], Number(a[1] & B(n - 1)), n, false), grevi: (a, n) => butterfly(a[0], Number(a[1] & B(n - 1)), n, false),
  shfl: (a, n) => shuffle(a[0], Number(a[1] & B(n / 2 - 1)), n, false), shfli: (a, n) => shuffle(a[0], Number(a[1] & B(n / 2 - 1)), n, false), unshfl: (a, n) => shuffle(a[0], Number(a[1] & B(n / 2 - 1)), n, true), unshfli: (a, n) => shuffle(a[0], Number(a[1] & B(n / 2 - 1)), n, true),
  slo: (a, n) => ~(~a[0] << (a[1] & B(n - 1))) & M(n), sro: (a, n) => a[0] >> (a[1] & B(n - 1)) | M(Number(a[1] & B(n - 1))) << B(n) - (a[1] & B(n - 1)) & M(n), packu: (a, n) => a[0] >> B(n / 2) | a[1] >> B(n / 2) << B(n / 2),
  ...Object.fromEntries([['b', 8], ['h', 16], ['w', 32], ['d', 64]].flatMap(([s, k]) => [['crc32_', 0xedb88320n], ['crc32c_', 0x82f63b78n]].map(([p, poly]) => [`${p}${s}`, ((a) => crc(a[0], k as number, poly as bigint)) as Scalar]))),
  bmatflip: (a) => { let v = a[0]; for (let i = 0; i < 3; i++) v = shuffle(v, 31, 64, false); return v; }, bmator: (a) => matrix(a[0], a[1], true), bmatxor: (a) => matrix(a[0], a[1], false),
  addiwu: (a) => a[0] + a[1] & M32, addwu: (a) => a[0] + a[1] & M32, subwu: (a) => a[0] - a[1] & M32, subu_w: (a) => a[0] - (a[1] & M32) & M64,
  // drafts: cryptography 0.6
  ssha256_sig0: half(sha.s0), ssha256_sig1: half(sha.s1), ssha256_sum0: half(sha.S0), ssha256_sum1: half(sha.S1), ssm3_p0: half((x) => x ^ rol(x, 9) ^ rol(x, 17)), ssm3_p1: half((x) => x ^ rol(x, 15) ^ rol(x, 23)), pollentropy: () => 0n,
  ssha512_sig0: (a) => sha.t0(a[0]), ssha512_sig1: (a) => sha.t1(a[0]), ssha512_sum0: (a) => sha.T0(a[0]), ssha512_sum1: (a) => sha.T1(a[0]),
  ssha512_sum0r: pair(sha.T0, false), ssha512_sum1r: pair(sha.T1, false), ssha512_sig0l: pair(sha.t0, false), ssha512_sig0h: pair(sha.t0, true), ssha512_sig1l: pair(sha.t1, false), ssha512_sig1h: pair(sha.t1, true),
};
for (const [draft, now] of Object.entries({ saes32_encs: 'aes32esi', saes32_encsm: 'aes32esmi', saes32_decs: 'aes32dsi', saes32_decsm: 'aes32dsmi', ssm4_ed: 'sm4ed', ssm4_ks: 'sm4ks', saes64_encs: 'aes64es', saes64_encsm: 'aes64esm', saes64_decs: 'aes64ds', saes64_decsm: 'aes64dsm', saes64_imix: 'aes64im', saes64_ks1: 'aes64ks1i', saes64_ks2: 'aes64ks2' })) SCALAR[draft] = SCALAR[now];
/** Those with a form on 32 bits whose sign fills a 64-bit register. */
const WORDS = new Set(['bfp', 'fsl', 'fsr', 'fsri', 'gorc', 'gorci', 'grev', 'grevi', 'shfl', 'unshfl', 'slo', 'sloi', 'sro', 'sroi', 'packu', 'bcompress', 'bdecompress', 'clmul', 'clmulh', 'clmulr', 'sbclr', 'sbset', 'sbinv', 'sbext']);
SCALAR.sloi = SCALAR.slo; SCALAR.sroi = SCALAR.sro;
