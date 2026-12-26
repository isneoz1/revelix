// Routines the compilers call for what a processor has no instruction for: numbers wider than its registers, floating
// point without a unit, counts of bits, conversions. They come from libgcc, compiler-rt or the runtime of Visual C++, so
// a program linked with a shared one, or an object alone, holds only their names. Results are exact, rounded once.
import type { Emulator } from './emulator.ts';
import type { Kind, Num } from './floats.ts';
import { BF16, FMT, RNE, RTZ, SoftFloat, TWIN, X87, bitLength, greatest, inf, isNan, magnitude, negated, parts, unpack80, pack80, type Format } from './softfp.ts';

/** Where the run goes on instead of after the call. */
export class Jump { readonly to: bigint; /** The call in progress ends (its place is no longer returned to). */ readonly leaves: boolean; constructor(to: bigint, leaves: boolean) { this.to = to; this.leaves = leaves; } }

const FORMATS: Record<string, Format> = { hf: FMT[2], bf: BF16, sf: FMT[4], df: FMT[8], xf: X87, tf: FMT[16], kf: FMT[16] }, I: Record<string, number> = { qi: 1, hi: 2, psi: 3, si: 4, di: 8, ti: 16 };
const M = (n: number) => (1n << BigInt(n)) - 1n, S = (v: bigint, n: number) => BigInt.asIntN(8 * n, v), U = (v: bigint, n: number) => BigInt.asUintN(8 * n, v);
const FL = 'hf|bf|sf|df|xf|tf|kf', IN = 'qi|hi|psi|si|di|ti';
/** Names of the ARM run-time ABI that do what one of the common routines does. */
const AEABI: Record<string, string> = {
  neg: 'neg_2', add: 'add_3', sub: 'sub_3', rsub: 'rsub_3', mul: 'mul_3', div: 'div_3', cmpeq: 'cmpeq', cmplt: 'cmplt', cmple: 'cmple', cmpge: 'cmpge', cmpgt: 'cmpgt', cmpun: 'cmpun', '2iz': 'fix_si', '2uiz': 'fixuns_si', '2lz': 'fix_di', '2ulz': 'fixuns_di',
};
/** Those of the MSP430: result and arguments, in the order of the common routines. */
const MSPABI: Record<string, string> = {
  mpyi: 'mulhi3', mpyl: 'mulsi3', mpyll: 'muldi3', divi: 'divhi3', divu: 'udivhi3', divli: 'divsi3', divul: 'udivsi3', divlli: 'divdi3', divull: 'udivdi3', remi: 'modhi3', remu: 'umodhi3', remli: 'modsi3', remul: 'umodsi3', remlli: 'moddi3', remull: 'umoddi3', slli: 'ashlhi3', srai: 'ashrhi3', srli: 'lshrhi3', slll: 'ashlsi3', sral: 'ashrsi3', srll: 'lshrsi3', sllll: 'ashldi3', srall: 'ashrdi3', srlll: 'lshrdi3',
  addf: 'addsf3', subf: 'subsf3', mpyf: 'mulsf3', divf: 'divsf3', addd: 'adddf3', subd: 'subdf3', mpyd: 'muldf3', divd: 'divdf3', cvtfd: 'extendsfdf2', cvtdf: 'truncdfsf2', fixfi: 'fixsfhi', fixfli: 'fixsfsi', fixflli: 'fixsfdi', fixfu: 'fixunssfhi', fixful: 'fixunssfsi', fixfull: 'fixunssfdi', fixdi: 'fixdfhi', fixdli: 'fixdfsi', fixdlli: 'fixdfdi', fixdu: 'fixunsdfhi', fixdul: 'fixunsdfsi', fixdull: 'fixunsdfdi',
  fltif: 'floathisf', fltlif: 'floatsisf', fltllif: 'floatdisf', fltuf: 'floatunhisf', fltulf: 'floatunsisf', fltullf: 'floatundisf', fltid: 'floathidf', fltlid: 'floatsidf', fltllid: 'floatdidf', fltud: 'floatunhidf', fltuld: 'floatunsidf', fltulld: 'floatundidf', cmpf: 'cmpsf2', cmpd: 'cmpdf2', negf: 'negsf2', negd: 'negdf2',
};
/** On the PowerPC, “tf” is the pair of doubles, and “kf” quadruple precision. */
const PAIRS: Record<string, Format> = { ...FORMATS, tf: TWIN }, formats = (lang: string) => (/^PowerPC/.test(lang) ? PAIRS : FORMATS);
const f = (size: number, float: boolean): Kind => ({ size, float }), INT = f(4, false); // a count of bits has 32 of them everywhere

/** Answer of a routine of a compiler; undefined when the name is not one of them. */
export function helper(e: Emulator, name: string): bigint | Num | Jump | null | undefined {
  let n = name.replace(/@.*$/, '').replace(/^\.?_+/, ''), m: RegExpMatchArray | null; const p = e.p, lang = p.arch.lang, arm = /^ARM/.test(lang), W = p.psize, fp = new SoftFloat(), word = e.word;
  if (name.length < 5 && !name.startsWith('.')) return undefined; const F = formats(lang);
  const take = (k: Kind[], plain = false, result: Kind | null = null) => { e.returns = result; return e.take(k, Infinity, plain); };
  const int = (v: bigint, size: number): Num | bigint => (size <= word ? S(v, size) : { size, float: false, bits: U(v, size) }), num = (bits: bigint, size: number, plain = false, twin = false): Num => ({ size, float: true, bits, plain, ...(twin ? { twin } : {}) });
  // ---------- Floating point ----------
  const inn = (v: bigint, k: string) => (k === 'xf' ? unpack80(v) : v), out = (v: bigint, k: string, plain = false) => num(k === 'xf' ? pack80(v) : v, F[k].w, plain, F[k].twin), kind = (k: string): Kind => (F[k].twin ? { size: 16, float: true, twin: true } : f(F[k].w, true));
  /** Common routines and those of the ARM keep their numbers in general registers there, whatever the ABI. */
  const floats = (op: string, k: string, plain: boolean): bigint | Num | undefined => {
    const fm = F[k], [a, b] = take(op === 'neg_2' || op === 'abs_2' ? [kind(k)] : [kind(k), kind(k)], plain, /_[23]$/.test(op) && !/^(eq|ne|lt|le|gt|ge|unord|cmp)_/.test(op) ? kind(k) : null).map((v) => inn(v, k)), r = (v: bigint) => out(v, k, plain);
    switch (op) { case 'add_3': return r(fp.add(a, b, fm, RNE)); case 'sub_3': return r(fp.add(a, b, fm, RNE, true)); case 'rsub_3': return r(fp.add(b, a, fm, RNE, true)); case 'mul_3': return r(fp.mul(a, b, fm, RNE)); case 'div_3': return r(fp.div(a, b, fm, RNE)); case 'neg_2': return r(negated(a, fm)); case 'abs_2': return r(magnitude(a, fm)); }
    const o = SoftFloat.order(a, b, fm);
    switch (op) {
      case 'unord_2': case 'cmpun': return o === null ? 1n : 0n; case 'cmpeq': return o === 0 ? 1n : 0n; case 'cmplt': return o === -1 ? 1n : 0n; case 'cmple': return o !== null && o <= 0 ? 1n : 0n; case 'cmpge': return o !== null && o >= 0 ? 1n : 0n; case 'cmpgt': return o === 1 ? 1n : 0n;
      case 'ge_2': case 'gt_2': return BigInt(o ?? -2); default: return BigInt(o ?? 2);
    }
  };
  /** 128 bits of a pair of doubles: the library takes the upper half away first, and rounds what is left to a double. */
  const wideInt = (v: bigint): bigint => {
    const two = fp.fromInt(1n << 64n, TWIN, RNE), half = (x: bigint) => fp.toInt(x, TWIN, 64, false, RTZ), up = half(fp.div(v, two, TWIN, RNE)), rest = fp.add(v, fp.mul(fp.fromInt(up, TWIN, RNE), two, TWIN, RNE), TWIN, RNE, true); return (up << 64n) + (parts(rest, TWIN).s ? -half(magnitude(rest, TWIN)) : half(rest));
  };
  const toInt = (k: string, size: number, uns: boolean, plain: boolean) => { const v = inn(take([kind(k)], plain)[0], k); if (F[k].twin && size === 16) { const x = parts(v, TWIN), w = x.k !== 'num' ? 0n : wideInt(magnitude(v, TWIN)); if (w && w < 1n << 127n) return int(x.s ? (uns ? 0n : -w) : w, size); } return int(isNan(v, F[k]) && arm ? 0n : fp.toInt(v, F[k], 8 * size, !uns, RTZ), size); };
  const toFloat = (k: string, size: number, uns: boolean, plain: boolean) => { const v = take([f(size <= word ? 0 : size, false)], plain, kind(k))[0]; const w = uns ? U(v, size) : S(v, size);
    // The library adds the two halves of 128 bits as pairs of doubles
    if (F[k].twin && size === 16) return out(fp.add(fp.fromInt(U(v, 8), TWIN, RNE), fp.mul(fp.fromInt(w >> 64n, TWIN, RNE), fp.fromInt(1n << 64n, TWIN, RNE), TWIN, RNE), TWIN, RNE), k);
    return out(fp.fromInt(w, F[k], RNE), k, plain); };
  const convert = (from: string, to: string, plain: boolean) => out(fp.convert(inn(take([kind(from)], plain, kind(to))[0], from), F[from], F[to], RNE), to, plain);
  // ---------- Whole numbers ----------
  const zero = (): never => e.fail('division by zero'), quot = (a: bigint, b: bigint) => (b ? a / b : zero()), rest = (a: bigint, b: bigint) => (b ? a % b : zero());
  const whole = (op: string, size: number): bigint | Num | undefined => {
    if (/^(ashl|ashr|lshr)$/.test(op)) { const [a, c] = take([f(size, false), f(0, false)]), k = c & 255n; return int(op === 'ashl' ? a << k : op === 'ashr' ? S(a, size) >> k : U(a, size) >> k, size); }
    const [a, b] = take([f(size, false), f(size, false)]);
    switch (op) { case 'mul': return int(a * b, size); case 'div': return int(quot(S(a, size), S(b, size)), size); case 'udiv': return int(quot(U(a, size), U(b, size)), size); case 'mod': return int(rest(S(a, size), S(b, size)), size); case 'umod': return int(rest(U(a, size), U(b, size)), size); case 'cmp': return BigInt(S(a, size) < S(b, size) ? 0 : S(a, size) > S(b, size) ? 2 : 1); case 'ucmp': return BigInt(U(a, size) < U(b, size) ? 0 : U(a, size) > U(b, size) ? 2 : 1); }
    return undefined;
  };

  // ---------- Families whose names or registers are their own ----------
  if (arm && n.startsWith('aeabi_')) {
    const q = n.slice(6), R = (i: number) => e.reg(`r${i}`) & 0xffffffffn, pair = (i: number) => R(i) | R(i + 1) << 32n, put = (i: number, v: bigint, wide = false) => { e.setReg(`r${i}`, v & 0xffffffffn); if (wide) e.setReg(`r${i + 1}`, v >> 32n & 0xffffffffn); }, wide = (v: bigint) => { put(0, v, true); return null; };
    if ((m = q.match(/^([df])(neg|add|sub|rsub|mul|div|cmpeq|cmplt|cmple|cmpge|cmpgt|cmpun)$/))) return floats(AEABI[m[2]], m[1] + 'f' === 'df' ? 'df' : 'sf', true);
    if ((m = q.match(/^([dfh])2(iz|uiz|lz|ulz)$/))) return toInt({ d: 'df', f: 'sf', h: 'hf' }[m[1]]!, m[2].includes('l') ? 8 : 4, m[2][0] === 'u', true);
    if ((m = q.match(/^(i|ui|l|ul)2([dfh])$/))) return toFloat({ d: 'df', f: 'sf', h: 'hf' }[m[2]]!, m[1].includes('l') ? 8 : 4, m[1][0] === 'u', true);
    if ((m = q.match(/^([dfh])2([dfh])(_alt)?$/))) return convert({ d: 'df', f: 'sf', h: 'hf' }[m[1]]!, { d: 'df', f: 'sf', h: 'hf' }[m[2]]!, true);
    if ((m = q.match(/^c([df])(r?)cmp(eq|le)$/))) {
      // Result in the flags: carry when not less (or unordered), zero when equal
      const k = m[1] === 'd' ? 'df' : 'sf', v = take([kind(k), kind(k)], true), o = SoftFloat.order(v[m[2] ? 1 : 0], v[m[2] ? 0 : 1], F[k]); e.setReg('ZR', o === 0 ? 1n : 0n); e.setReg('CY', o === -1 ? 0n : 1n); e.setReg('NG', 0n); e.setReg('OV', 0n); return null;
    }
    switch (q) {
      case 'lmul': return wide(pair(0) * pair(2)); case 'lasr': return wide(S(pair(0), 8) >> (R(2) & 255n)); case 'llsl': return wide(pair(0) << (R(2) & 255n)); case 'llsr': return wide(pair(0) >> (R(2) & 255n));
      case 'idiv': return quot(S(R(0), 4), S(R(1), 4)); case 'uidiv': return quot(R(0), R(1)); case 'idivmod': { const a = S(R(0), 4), b = S(R(1), 4); put(0, quot(a, b)); put(1, a % b); return null; } case 'uidivmod': { const a = R(0), b = R(1); put(0, quot(a, b)); put(1, a % b); return null; }
      case 'ldivmod': { const a = S(pair(0), 8), b = S(pair(2), 8); put(0, quot(a, b), true); put(2, a % b, true); return null; } case 'uldivmod': { const a = pair(0), b = pair(2); put(0, quot(a, b), true); put(2, a % b, true); return null; }
      case 'lcmp': { const a = S(pair(0), 8), b = S(pair(2), 8); return a < b ? -1n : a > b ? 1n : 0n; } case 'ulcmp': return pair(0) < pair(2) ? -1n : pair(0) > pair(2) ? 1n : 0n; case 'idiv0': case 'ldiv0': return zero();
      case 'uread4': return e.load(e.at(R(0)), 4); case 'uread8': return wide(e.load(e.at(R(0)), 8)); case 'uwrite4': e.store(e.at(R(1)), 4, R(0)); return null; case 'uwrite8': e.store(e.at(R(2)), 8, pair(0)); return null;
    }
    // Copies and fills: no result, and the size before the byte
    if (/^memcpy[48]?$|^memmove[48]?$/.test(q)) { const k = Number(R(2)); if (k) e.writeBytes(e.at(R(0)), e.readBytes(e.at(R(1)), k)); return null; }
    if (/^memset[48]?$/.test(q)) { const k = Number(R(1)); if (k) e.writeBytes(e.at(R(0)), new Uint8Array(k).fill(Number(R(2) & 255n))); return null; } if (/^memclr[48]?$/.test(q)) { const k = Number(R(1)); if (k) e.writeBytes(e.at(R(0)), new Uint8Array(k)); return null; }
    return undefined;
  }
  if (arm && (m = n.match(/^gnu_thumb1_case_(sqi|uqi|shi|uhi|si)$/))) {
    // Table right after the call: the number of the case chooses a distance
    const back = e.returnsTo(), i = Number(e.reg('r0') & 0xffffffffn), at = back & ~1n, a = e.at(at), t = m[1]; if (t === 'si') { const b = Math.ceil(a / 4) * 4; return new Jump(BigInt(b) + S(e.load(b + 4 * i, 4), 4) | 1n, true); }
    const size = t.endsWith('qi') ? 1 : 2, v = e.load(a + size * i, size); return new Jump(at + 2n * (t[0] === 's' ? S(v, size) : v) | 1n, true);
  }
  if (arm && (m = n.match(/^call_via_(r\d+|ip|fp|sl|sb|sp|lr)$/))) return new Jump(e.reg(({ ip: 'r12', fp: 'r11', sl: 'r10', sb: 'r9' } as Record<string, string>)[m[1]] ?? m[1]), false);
  if (arm && (m = n.match(/^rt_([su])div(64)?$/))) {
    // Windows: the divisor comes first, the rest follows the quotient
    const s = m[1] === 's', w = m[2] ? 8 : 4, R = (i: number) => (w === 8 ? e.reg(`r${2 * i}`) & 0xffffffffn | e.reg(`r${2 * i + 1}`) << 32n : e.reg(`r${i}`)), x = (v: bigint) => (s ? S(v, w) : U(v, w)), b = x(R(0)), a = x(R(1)), q = quot(a, b), z = a % b;
    if (w === 4) { e.setReg('r0', U(q, 4)); e.setReg('r1', U(z, 4)); } else [q, q >> 32n, z, z >> 32n].forEach((v, i) => e.setReg(`r${i}`, U(v, 4))); return null;
  }
  if (/^x86:LE:32/.test(lang) && p.os === 'windows') {
    // Visual C++: numbers of 64 bits on the stack, removed by the routine; shifts in registers
    const pair = (v: bigint, pop = 0) => { e.setReg('EAX', U(v, 4)); e.setReg('EDX', U(v >> 32n, 4)); e.pop(pop); return null; }, now = () => e.reg('EAX') | e.reg('EDX') << 32n, count = () => e.reg('ECX') & 255n;
    if ((m = n.match(/^a(u?)ll(mul|div|rem|dvrm)$/))) {
      const [a, b] = e.take([f(8, false), f(8, false)]), x = (v: bigint) => (m![1] ? U(v, 8) : S(v, 8)); if (m[2] === 'mul') return pair(a * b, 16); if (m[2] === 'div') return pair(quot(x(a), x(b)), 16); if (m[2] === 'rem') return pair(rest(x(a), x(b)), 16);
      const z = rest(x(a), x(b)); e.setReg('ECX', U(z, 4)); e.setReg('EBX', U(z >> 32n, 4)); return pair(quot(x(a), x(b)), 16);
    }
    if (n === 'allshl') return pair(now() << count()); if (n === 'allshr') return pair(S(now(), 8) >> count()); if (n === 'aullshr') return pair(now() >> count());
    if (/^ftol(2(_sse(_excpt)?)?)?$/.test(n)) return pair(fp.toInt(unpack80(e.popFloat()), X87, 64, true, RTZ)); if (/^(chkstk|alloca_probe(_8|_16)?)$/.test(n)) { e.grow(e.reg('EAX')); return null; }
    if (/^ftoui3$|^ftoul3$|^ftol3$|^dto(u?)[il]3$/.test(n)) { const s = n[0] === 'f' ? 'sf' : 'df', x = e.reg('XMM0'), wide3 = n.includes('l'), v = fp.toInt(s === 'sf' ? x & M(32) : x & M(64), F[s], wide3 ? 64 : 32, !n.includes('u'), RTZ); return wide3 ? pair(v) : U(v, 4); }
    if ((m = n.match(/^(u?)lto([fd])3$/))) { const v = e.reg('ECX') | e.reg('EDX') << 32n; e.setReg('XMM0', fp.fromInt(m[1] ? v : S(v, 8), m[2] === 'f' ? F.sf : F.df, RNE)); return null; }
  }
  // Touch the pages a big frame will use: nothing to do here (x86-64 and ARM64 Windows: the caller moves the stack itself)
  if (/^(chkstk(_ms|_darwin)?|main)$/.test(n) && (p.os === 'windows' || p.os === 'macos' || p.os === 'ios') && n !== 'main') { if (/^x86:LE:32/.test(lang)) e.grow(e.reg('EAX')); return null; }
  if (/^pa-risc/i.test(lang) && (m = name.match(/^\$\$(div|rem|mul)([IUoU]*)(_(\d+))?$/))) {
    const s = m[2] !== 'U', x = (r: string) => (s ? S(e.reg(r), 4) : U(e.reg(r), 4)), a = x('r26'), b = m[4] ? BigInt(m[4]) : x('r25'); e.setReg('r29', U(m[1] === 'mul' ? a * b : m[1] === 'div' ? quot(a, b) : rest(a, b), 4)); return null;
  }
  if (/^pa-risc/i.test(lang) && name === '$$dyncall') { const v = e.reg('r22'); if (v & 2n) { const a = e.at(v & ~3n); e.setReg('r19', e.load(a + 4, 4)); return new Jump(e.load(a, 4), false); } return new Jump(v, false); }
  if (/^sparc/i.test(lang) && (m = name.match(/^\.(u?)(mul|div|rem)$/))) {
    const x = (r: string) => (m![1] ? U(e.reg(r), 4) : S(e.reg(r), 4)), a = x('o0'), b = x('o1'), v = m[2] === 'mul' ? a * b : m[2] === 'div' ? quot(a, b) : rest(a, b); e.setReg('o0', word === 8 ? S(v, 4) : U(v, 4)); if (m[2] === 'mul') e.setReg('o1', U(v >> 32n, 4)); return null;
  }
  if (/^sparc/i.test(lang) && (m = n.match(/^Qp?_(\w+)$/))) return sparcQuad(e, m[1], n.startsWith('Qp'), fp);
  if (/^SuperH/.test(lang)) {
    const R = (i: number) => U(e.reg(`r${i}`), 4); if (n === 'set_fpscr') { if (e.s.registers.has('FPSCR_PR')) e.setFpscr(R(4)); else e.setReg('fpscr', R(4)); return null; }
    if (/^sdivsi3(_i4i?|_1|_2)?$/.test(n) || /^udivsi3(_i4i?)?$/.test(n)) { const s = n[0] === 's', v = quot(s ? S(R(4), 4) : R(4), s ? S(R(5), 4) : R(5)); if (/_i4$/.test(n)) return num(fp.fromInt(v, F.df, RNE), 8); return U(v, 4); }
    if ((m = n.match(/^(ashl|ashr|lshr)si3_r0$/))) { const k = BigInt.asIntN(8, R(0)) & 31n; e.setReg('r4', U(m[1] === 'ashl' ? R(4) << k : m[1] === 'ashr' ? S(R(4), 4) >> k : R(4) >> k, 4)); return null; }
    if ((m = n.match(/^mov(mem|str)(SI)?(\d+)?/))) { const k = m[3] ? Number(m[3]) : 0; if (k) { e.writeBytes(e.at(R(4)), e.readBytes(e.at(R(5)), k)); return null; } }
  }
  if (/^avr8/.test(lang)) { const r = avr(e, n, quot); if (r !== undefined) return r; }
  if (/^TI_MSP430/.test(lang) && n.startsWith('mspabi_')) {
    const q = n.slice(7), c = q.match(/^(sll|sra|srl)(i|l|ll)_(\d+)$/); if (c) { const size = { i: 2, l: 4, ll: 8 }[c[2]]!, v = take([f(size, false)])[0], k = BigInt(c[3]); return int(c[1] === 'sll' ? v << k : c[1] === 'sra' ? S(v, size) >> k : U(v, size) >> k, size); }
    // Two numbers of 64 bits come in R8 to R11 and R12 to R15
    const to = MSPABI[q.replace(/_(hw|hw32|f5hw|sw)$/, '')]; if (!to) return undefined; n = to; if (/^(add|sub|mul|div|udiv|mod|umod|cmp|ucmp)(df|di)/.test(n)) return msp64(e, n, fp, quot);
  }
  if (/^Hexagon/.test(lang)) n = n.replace(/^(hexagon|qdsp)_/, '');
  if (/^PowerPC/.test(lang)) { const r = ppcSaves(e, n); if (r !== undefined) return r; }
  if (/^RISCV/.test(lang) && (m = n.match(/^riscv_(save|restore)_(\d+)$/))) {
    // ra and s0 to s11, under the stack pointer of the caller
    const k = Number(m[2]) + 1, regs = ['ra', 's0', 's1', 's2', 's3', 's4', 's5', 's6', 's7', 's8', 's9', 's10', 's11'].slice(0, k), e32 = !!((p.elf?.flags ?? 0) & 8), room = e32 ? k * W : Math.ceil(k * W / 16) * 16, sp = e.reg('sp'), top = m[1] === 'save' ? sp : sp + BigInt(room);
    regs.forEach((r, i) => { const a = e.at(top - BigInt(W * (i + 1))); if (m![1] === 'save') e.store(a, W, e.reg(r)); else e.setReg(r, e.load(a, W)); });
    if (m[1] === 'save') { e.grow(BigInt(room)); return null; } e.grow(-BigInt(room)); return new Jump(e.reg('ra'), true);
  }

  // ---------- Common names (libgcc, compiler-rt) ----------
  const plainOf = (k: string) => (arm || /^68|^Coldfire/i.test(lang)) && /^(sf|df|hf)$/.test(k);
  if ((m = n.match(new RegExp(`^(add|sub|mul|div)(${FL})3$`)))) return floats(`${m[1]}_3`, m[2], plainOf(m[2]));
  if ((m = n.match(new RegExp(`^(neg|abs|eq|ne|lt|le|gt|ge|unord|cmp)(${FL})2$`)))) return floats(`${m[1]}_2`, m[2], plainOf(m[2]));
  if ((m = n.match(new RegExp(`^(?:extend|trunc)(${FL})(${FL})2$`)))) return convert(m[1], m[2], plainOf(m[1]) && plainOf(m[2]));
  if (/^gnu_(h2f|f2h|d2h)_(ieee|alternative)$/.test(n)) return convert(n[4] === 'h' ? 'hf' : n[4] === 'f' ? 'sf' : 'df', n[6] === 'f' ? 'sf' : 'hf', arm);
  if ((m = n.match(new RegExp(`^fix(uns)?(${FL})(${IN})$`)))) return toInt(m[2], I[m[3]], !!m[1], plainOf(m[2]));
  if ((m = n.match(new RegExp(`^float(uns?)?(${IN})(${FL})$`)))) return toFloat(m[3], I[m[2]], !!m[1], plainOf(m[3]));
  if ((m = n.match(new RegExp(`^(ashl|ashr|lshr|mul|div|udiv|mod|umod)(${IN})3$`))) || (m = n.match(/^(u?cmp)(si|di|ti)2$/))) return whole(m[1], I[m[2]]);
  if ((m = n.match(/^(u?)divmod(hi|si|di|ti)4$/))) {
    const size = I[m[2]], u = m[1] === 'u', [a, b, at] = take([f(size, false), f(size, false), f(0, false)]), x = (v: bigint) => (u ? U(v, size) : S(v, size)), r = rest(x(a), x(b)); if (at) e.store(e.at(at), size, U(r, size)); return int(quot(x(a), x(b)), size);
  }
  if ((m = n.match(/^(clz|ctz|clrsb|ffs|popcount|parity|bswap|neg)(hi|si|di|ti)2$/))) {
    const size = I[m[2]], v = U(take([f(size, false)])[0], size), top = 8 * size, low = v ? BigInt(bitLength(v & -v) - 1) : BigInt(top); let ones = 0n; if (m[1] === 'popcount' || m[1] === 'parity') for (let x = v; x; x &= x - 1n) ones++;
    switch (m[1]) { case 'clz': return BigInt(top - bitLength(v)); case 'ctz': return low; case 'ffs': return v ? low + 1n : 0n; case 'popcount': return ones; case 'parity': return ones & 1n; case 'clrsb': { const x = S(v, size); return BigInt(top - 1 - bitLength(x < 0n ? ~x : x)); } case 'neg': return int(-v, size); default: { let r = 0n; for (let i = 0; i < size; i++) r = r << 8n | v >> BigInt(8 * i) & 255n; return int(r, size); } }
  }
  if ((m = n.match(/^(add|sub|mul|neg|abs)v(si|di|ti)[23]$/))) {
    const size = I[m[2]], two = /^(add|sub|mul)$/.test(m[1]), v = take(two ? [f(size, false), f(size, false)] : [f(size, false)]).map((x) => S(x, size)), r = m[1] === 'add' ? v[0] + v[1] : m[1] === 'sub' ? v[0] - v[1] : m[1] === 'mul' ? v[0] * v[1] : m[1] === 'neg' ? -v[0] : v[0] < 0n ? -v[0] : v[0];
    return S(r, size) === r ? int(r, size) : e.fail(`overflow the program checks (${name})`);
  }
  if ((m = n.match(/^(add|sub|mul)o(si|di|ti)4$/)) || (m = n.match(/^(mul)o(si|di|ti)4$/))) { const size = I[m[2]], [a, b, at] = take([f(size, false), f(size, false), f(0, false)]), x = S(a, size), y = S(b, size), r = m[1] === 'add' ? x + y : m[1] === 'sub' ? x - y : x * y; e.store(e.at(at), 4, S(r, size) === r ? 0n : 1n); return int(r, size); }
  if ((m = n.match(new RegExp(`^powi(${FL})2$`)))) {
    const k = m[1], g = EIGHTY.test(lang) && /^[sd]f$/.test(k) ? X87 : F[k], [a, c] = take([kind(k), f(e.int, false)], false, kind(k)); let x = fp.convert(inn(a, k), F[k], g, RNE), t = S(c, e.int), r = fp.fromInt(1n, g, RNE); const down = t < 0n; if (down) t = -t; if (t & 1n) r = x; while ((t >>= 1n)) { x = fp.mul(x, x, g, RNE); if (t & 1n) r = fp.mul(r, x, g, RNE); } return out(fp.convert(down ? fp.div(fp.fromInt(1n, g, RNE), r, g, RNE) : r, g, F[k], RNE), k);
  }
  if ((m = n.match(/^(mul|div)(hc|sc|dc|xc|tc|kc)3$/))) return complex(e, m[1], m[2][0] + 'f', F[m[2][0] + 'f'], take, inn, fp);
  // Two doubles whose sum is the number (PowerPC)
  if ((m = n.match(/^gcc_q(add|sub|mul|div)$/))) { const [a, b, c, d] = take(Array.from({ length: 4 }, () => f(8, true))), x = a << 64n | b, y = c << 64n | d; return num(m[1] === 'mul' ? fp.mul(x, y, TWIN, RNE) : m[1] === 'div' ? fp.div(x, y, TWIN, RNE) : fp.add(x, y, TWIN, RNE, m[1] === 'sub'), 16, false, true); }
  // ---------- Numbers of any width (_BitInt) ----------
  if (n === 'mulbitint3') { const [r, rp, a, ap, b, bp] = take([f(0, false), INT, f(0, false), INT, f(0, false), INT]); putBits(e, r, rp, getBits(e, a, ap) * getBits(e, b, bp)); return null; }
  if (n === 'divmodbitint4') { const [q, qp, r, rp, a, ap, b, bp] = take([f(0, false), INT, f(0, false), INT, f(0, false), INT, f(0, false), INT]), x = getBits(e, a, ap), y = getBits(e, b, bp), v = quot(x, y); if (q) putBits(e, q, qp, v); if (r) putBits(e, r, rp, x % y); return null; }
  if ((m = n.match(new RegExp(`^fix(${FL})bitint$`)))) { const [r, rp, a] = take([f(0, false), INT, kind(m[1])]), w = S(rp, 4), x = parts(inn(a, m[1]), F[m[1]]), v = x.k !== 'num' ? 0n : x.e >= 0 ? x.m << BigInt(x.e) : x.m >> BigInt(-x.e), g = x.s ? -v : v, bits = Number(w < 0n ? -w : w), lo = w < 0n ? -(1n << BigInt(bits - 1)) : 0n, hi = w < 0n ? M(bits - 1) : M(bits); putBits(e, r, rp, g < lo ? lo : g > hi ? hi : g); return null; }
  if ((m = n.match(new RegExp(`^floatbitint(${FL})$`)))) { const [a, ap] = take([f(0, false), INT], false, kind(m[1])); return out(fp.fromInt(getBits(e, a, ap), F[m[1]], RNE), m[1]); }
  return undefined;
}

/** Number of any width in memory, by pieces of a machine word (64 bits on most processors of 64 bits, and on the ARM): positive width without a sign, negative with one. */
const piece = (e: Emulator): number => (e.p.psize >= 8 || e.word === 8 || /^ARM/.test(e.p.arch.lang) ? 8 : 4);
function getBits(e: Emulator, at: bigint, prec: bigint): bigint {
  const w = S(prec, 4), n = Number(w < 0n ? -w : w), L = piece(e), k = Math.ceil(n / (8 * L)), a = e.at(at); let v = 0n; for (let i = 0; i < k; i++) v |= e.load(a + L * (e.p.arch.le ? i : k - 1 - i), L) << BigInt(8 * L * i);
  return w < 0n ? BigInt.asIntN(n, v) : BigInt.asUintN(n, v);
}
function putBits(e: Emulator, at: bigint, prec: bigint, v: bigint) {
  const w = S(prec, 4), n = Number(w < 0n ? -w : w), L = piece(e), k = Math.ceil(n / (8 * L)), a = e.at(at); v = w < 0n ? BigInt.asIntN(n, v) : BigInt.asUintN(n, v);
  for (let i = 0; i < k; i++) e.store(a + L * (e.p.arch.le ? i : k - 1 - i), L, BigInt.asUintN(8 * L, v >> BigInt(8 * L * i)));
}

/** Processors on which the compiler multiplies and adds with a single rounding. */
const FUSED = /^(?:AARCH64|RISCV|Loongarch|PowerPC|MIPS.*R6)/i;
/** Processors whose compiler knows no instruction for doubles: there a quotient of singles is not computed with doubles. */
const SINGLES = /^(?:Xtensa|avr|TI_MSP430|PIC|dsPIC|HC|M16C|CR16|8051)/i;
/** 32-bit x86: the x87 keeps 80 bits between two operations on singles or doubles. */
const EIGHTY = /^x86:LE:32/;
/** Product and quotient of complex numbers, with the infinities of the C standard. */
function complex(e: Emulator, op: string, k: string, own: Format, take: (k: Kind[], plain: boolean, result: Kind) => bigint[], inn: (v: bigint, k: string) => bigint, fp: SoftFloat): Num | null | undefined {
  const long = EIGHTY.test(e.p.arch.lang) && /^[sd]f$/.test(k), fm = long ? X87 : own, size = own.w, twin = own.twin; if (!e.pair(size, twin)) return undefined; const start = (v: bigint) => (long ? fp.convert(v, own, X87, RNE) : v), end = (v: bigint) => (long ? fp.convert(v, X87, own, RNE) : v); const [a0, b0, c0, d0] = take(Array.from({ length: 4 }, (): Kind => (twin ? { size, float: true, twin } : f(size, true))), false, { size: 2 * size, float: true, complex: true, ...(twin ? { twin } : {}) }).map((v) => start(inn(v, k))); let a = a0, b = b0, c = c0, d = d0;
  const mul = (x: bigint, y: bigint) => fp.mul(x, y, fm, RNE), add = (x: bigint, y: bigint) => fp.add(x, y, fm, RNE), sub = (x: bigint, y: bigint) => fp.add(x, y, fm, RNE, true), is = (x: bigint) => parts(x, fm), I1 = (x: bigint) => is(x).k === 'inf', N = (x: bigint) => is(x).k === 'nan', fin = (x: bigint) => is(x).k === 'num', nought = (x: bigint) => is(x).k === 'num' && !is(x).m;
  const top = 1n << BigInt(fm.w * 8 - 1), one = fp.fromInt(1n, fm, RNE), INF = inf(fm), like = (x: bigint, y: bigint) => negated(magnitude(x, fm), fm, (y & top) !== 0n), least4 = (x: bigint, y: bigint) => SoftFloat.order(magnitude(x, fm), magnitude(y, fm), fm) === -1, box = (x: bigint) => like(I1(x) ? one : 0n, x), flat = (x: bigint) => (N(x) ? like(0n, x) : x); let x: bigint, y: bigint;
  if (op === 'mul') {
    // The products alone are cut to their type
    const cut = (v: bigint) => start(end(v)), ac = cut(mul(a, c)), bd = cut(mul(b, d)), ad = cut(mul(a, d)), bc = cut(mul(c, b)); x = sub(ac, bd); y = add(ad, bc); // the order counts for pairs of doubles
    if (N(x) && N(y)) {
      let again = false; if (I1(a) || I1(b)) { a = box(a); b = box(b); c = flat(c); d = flat(d); again = true; } if (I1(c) || I1(d)) { c = box(c); d = box(d); a = flat(a); b = flat(b); again = true; }
      if (!again && (I1(ac) || I1(bd) || I1(ad) || I1(bc))) { a = flat(a); b = flat(b); c = flat(c); d = flat(d); again = true; } if (again) { x = mul(INF, sub(mul(a, c), mul(b, d))); y = mul(INF, add(mul(a, d), mul(b, c))); }
    }
  } else {
    // As the library: with more precision when it has a wider type (single), by the larger part otherwise
    const less = least4(c, d), G = FORMATS;
    if (k === 'sf' && !SINGLES.test(e.p.arch.lang) || k === 'hf') { const g = long ? X87 : k === 'sf' ? G.df : G.sf, up = (v: bigint) => fp.convert(v, fm, g, RNE), [A, B, C, D] = [a, b, c, d].map(up), q = fp.add(fp.mul(C, C, g, RNE), fp.mul(D, D, g, RNE), g, RNE), over = (v: bigint) => fp.convert(fp.div(v, q, g, RNE), g, fm, RNE); x = over(fp.add(fp.mul(A, C, g, RNE), fp.mul(B, D, g, RNE), g, RNE)); y = over(fp.add(fp.mul(B, C, g, RNE), fp.mul(A, D, g, RNE), g, RNE, true)); }
    else {
      // Scaled when the parts are near an end of the range, and in another order when the ratio is too small for a normal number
      const div = (u: bigint, v: bigint) => fp.div(u, v, fm, RNE), lim = twin ? FMT[8] : own, up = (v: bigint) => (twin ? v << 64n : start(v)), pow = (n: number) => up(BigInt(n + 2 ** (lim.e - 1) - 1) << BigInt(lim.p - 1)), least = up(1n << BigInt(lim.p - 1)), tiny = pow(1 - lim.p), much = pow(lim.p - 1), big = up(greatest(lim) - (1n << BigInt(lim.p - 1))), wide = mul(big, tiny), low = least4, all = (k: bigint) => { a = mul(a, k); b = mul(b, k); c = mul(c, k); d = mul(d, k); };
      const g = less ? d : c; if (!N(g) && !low(g, big)) all(pow(-1)); const h = less ? d : c; if (low(h, tiny) || (low(a, least) && low(b, wide) || low(b, least) && low(a, wide)) && low(h, wide)) all(much);
      const over = (u: bigint) => SoftFloat.order(magnitude(u, fm), least, fm) === 1;
      // u × v ± w, rounded once where the compiler has an instruction for it: it uses it here
      const once = k === 'df' && FUSED.test(e.p.arch.lang), plus = (u: bigint, v: bigint, w: bigint) => (once ? fp.fma(u, v, w, fm, RNE, false, false) : add(mul(u, v), w)), less1 = (u: bigint, v: bigint, w: bigint) => (once ? fp.fma(u, v, w, fm, RNE, false, true) : sub(mul(u, v), w)), from = (w: bigint, u: bigint, v: bigint) => (once ? fp.fma(u, v, w, fm, RNE, true, false) : sub(w, mul(u, v)));
      if (less) { const r = div(c, d), q = plus(c, r, d), n = over(r); x = div(n ? plus(a, r, b) : plus(div(a, d), c, b), q); y = div(n ? less1(b, r, a) : less1(div(b, d), c, a), q); }
      else { const r = div(d, c), q = plus(d, r, c), n = over(r); x = div(n ? plus(b, r, a) : plus(div(b, c), d, a), q); y = div(n ? from(b, a, r) : from(b, div(a, c), d), q); }
    }
    if (N(x) && N(y)) {
      if (nought(c) && nought(d) && (!N(a) || !N(b))) { x = mul(like(INF, c), a); y = mul(like(INF, c), b); } else if ((I1(a) || I1(b)) && fin(c) && fin(d)) { a = box(a); b = box(b); x = mul(INF, add(mul(a, c), mul(b, d))); y = mul(INF, sub(mul(b, c), mul(a, d))); }
      else if ((I1(c) || I1(d)) && fin(a) && fin(b)) { c = box(c); d = box(d); x = mul(0n, add(mul(a, c), mul(b, d))); y = mul(0n, sub(mul(b, c), mul(a, d))); }
    }
  }
  x = end(x); y = end(y); return e.givePair(k === 'xf' ? pack80(x) : x, k === 'xf' ? pack80(y) : y, { size, float: true, ...(twin ? { twin } : {}) }) ? null : undefined;
}

/** Quadruple precision of the SPARC: numbers given by their addresses (64 bits: the result too, first; 32 bits: where the caller says). */
function sparcQuad(e: Emulator, op: string, wide: boolean, fp: SoftFloat): bigint | Num | null | undefined {
  const q = FMT[16], names: Record<string, string> = { add: 'add', sub: 'sub', mul: 'mul', div: 'div', neg: 'neg', sqrt: 'sqrt', feq: 'feq', fne: 'fne', flt: 'flt', fle: 'fle', fgt: 'fgt', fge: 'fge', cmp: 'cmp', cmpe: 'cmp' }, get = (a: bigint) => e.load(e.at(a), 16), O = (i: number) => e.reg(`o${i}`), base = wide ? 1 : 0;
  const result = (v: bigint): null => { e.store(wide ? e.at(O(0)) : e.at(e.load(e.stack() + 64, 4)), 16, v); return null; }, ends: Record<string, [string, number, boolean]> = { i: ['int', 4, false], ui: ['int', 4, true], x: ['int', 8, false], ux: ['int', 8, true], ll: ['int', 8, false], ull: ['int', 8, true], s: ['float', 4, false], d: ['float', 8, false] };
  let m = op.match(/^qto(i|ui|x|ux|ll|ull|s|d)$/); if (m) { const v = get(O(0)), [k, w, u] = ends[m[1]]; if (k === 'int') { const r = fp.toInt(v, q, 8 * w, !u, RTZ); return w > e.word ? { size: 8, float: false, bits: U(r, 8) } : r; } return { size: w, float: true, bits: fp.convert(v, q, FMT[w], RNE) }; }
  m = op.match(/^(i|ui|x|ux|ll|ull|s|d)toq$/); if (m) { const [k, w, u] = ends[m[1]], v = e.take(wide ? [f(0, false), f(w <= e.word && k === 'int' ? 0 : w, k === 'float')] : [f(w <= e.word && k === 'int' ? 0 : w, k === 'float')])[base]; return result(k === 'int' ? fp.fromInt(u ? U(v, w) : S(v, w), q, RNE) : fp.convert(v, FMT[w], q, RNE)); }
  const k = names[op]; if (!k) return undefined;
  if (/^(?:f|.*cmp)/.test(k)) { const o = SoftFloat.order(get(O(0)), get(O(1)), q); switch (k) { case 'cmp': return BigInt(o === null ? 3 : o === 0 ? 0 : o < 0 ? 1 : 2); case 'feq': return o === 0 ? 1n : 0n; case 'fne': return o === 0 ? 0n : 1n; case 'flt': return o === -1 ? 1n : 0n; case 'fle': return o !== null && o <= 0 ? 1n : 0n; case 'fgt': return o === 1 ? 1n : 0n; default: return o !== null && o >= 0 ? 1n : 0n; } }
  const a = get(O(base)), b = /^(neg|sqrt)$/.test(k) ? 0n : get(O(base + 1)); return result(k === 'add' ? fp.add(a, b, q, RNE) : k === 'sub' ? fp.add(a, b, q, RNE, true) : k === 'mul' ? fp.mul(a, b, q, RNE) : k === 'div' ? fp.div(a, b, q, RNE) : k === 'neg' ? a ^ 1n << 127n : fp.sqrt(a, q, RNE));
}

/** AVR: quotient and rest in fixed registers, products of two sizes. */
function avr(e: Emulator, n: string, quot: (a: bigint, b: bigint) => bigint): bigint | null | Jump | undefined {
  const get = (from: number, k: number) => { let v = 0n; for (let i = 0; i < k; i++) v |= e.reg(`R${from + i}`) << BigInt(8 * i); return v; }, put = (from: number, k: number, v: bigint): null => { for (let i = 0; i < k; i++) e.setReg(`R${from + i}`, v >> BigInt(8 * i) & 255n); return null; }; let m: RegExpMatchArray | null;
  if ((m = n.match(/^(u?)divmod(qi|hi|psi|si)4$/))) {
    const k = I[m[2]], x = (v: bigint) => (m![1] ? v : S(v, k)), a = k === 1 ? 24 : k === 2 ? 24 : 22, b = k === 1 ? 22 : k === 2 ? 22 : 18, A = x(get(a, k)), B = x(get(b, k)), q = quot(A, B), r = A % B;
    if (k === 1) { put(24, 1, q); put(25, 1, r); } else { put(k === 2 ? 22 : 18, k, q); put(a, k, r); } return null;
  }
  if ((m = n.match(/^(u|us|)mulhisi3$/))) { const a = get(26, 2), b = get(18, 2); return put(22, 4, (m[1] ? a : S(a, 2)) * (m[1] === 'u' ? b : S(b, 2))); }
  if ((m = n.match(/^mul(u|s|o)hisi3$/))) { const a = get(26, 2), b = get(18, 4); return put(22, 4, (m[1] === 'u' ? a : m[1] === 's' ? S(a, 2) : a | 0xffff0000n) * b); }
  if (n === 'mulpsi3') return put(22, 3, get(22, 3) * get(18, 3)); if (n === 'mulsqipsi3') return put(22, 3, S(get(21, 1), 1) * get(18, 3));
  return undefined;
}

/** MSP430: operations on two numbers of 64 bits, one in R8 to R11, the other in R12 to R15. */
function msp64(e: Emulator, n: string, fp: SoftFloat, quot: (a: bigint, b: bigint) => bigint): bigint | null | undefined {
  const F = FORMATS, get = (from: number) => [0, 1, 2, 3].reduce((v, i) => v | (e.reg(`R${from + i}`) & 0xffffn) << BigInt(16 * i), 0n), a = get(8), b = get(12), put = (v: bigint): null => { for (let i = 0; i < 4; i++) e.setReg(`R${12 + i}`, v >> BigInt(16 * i) & 0xffffn); return null; }, d = F.df;
  switch (n) {
    case 'adddf3': return put(fp.add(a, b, d, RNE)); case 'subdf3': return put(fp.add(a, b, d, RNE, true)); case 'muldf3': return put(fp.mul(a, b, d, RNE)); case 'divdf3': return put(fp.div(a, b, d, RNE)); case 'cmpdf2': return BigInt(SoftFloat.order(a, b, d) ?? 1);
    case 'muldi3': return put(a * b); case 'divdi3': return put(quot(S(a, 8), S(b, 8))); case 'udivdi3': return put(quot(a, b)); case 'moddi3': return put(b ? S(a, 8) % S(b, 8) : 0n); case 'umoddi3': return put(b ? a % b : 0n);
  }
  return undefined;
}

/** PowerPC: registers saved and restored out of line, from the top of the frame down. */
function ppcSaves(e: Emulator, n: string): bigint | null | Jump | undefined {
  const m = n.match(/^(save|rest)(gpr|gpr0|gpr1|fpr|vr|evgpr|64gpr|32gpr)_(\d+)(_x|_t|_l|_g)?$/); if (!m || !e.p.psize) return undefined; const save = m[1] === 'save', first = Number(m[3]), kind = m[2], wide = e.word === 8, fpr = kind === 'fpr', vr = kind === 'vr';
  if (first < (vr ? 20 : 14) || first > 31 || /^(evgpr|64gpr|32gpr)$/.test(kind)) return undefined; const size = vr ? 16 : fpr || wide ? 8 : 4, base = vr ? 'r0' : wide ? (kind === 'gpr1' ? 'r12' : 'r1') : 'r11', top = e.reg(base);
  for (let i = first; i < 32; i++) { const a = e.at(top) - size * (32 - i), r = vr ? `vs${32 + i}` : `${fpr ? 'f' : 'r'}${i}`; if (save) e.store(a, size, e.reg(r)); else e.setReg(r, e.load(a, size)); }
  // 64 bits: the link register goes with them; 32 bits: only the forms that also leave the function
  if (wide && (kind === 'gpr0' || fpr)) { if (save) { e.store(e.at(top) + 16, 8, e.reg('r0')); return null; } const lr = e.load(e.at(top) + 16, 8); e.setReg('r0', lr); e.setReg('LR', lr); return new Jump(lr, true); }
  if (!save && m[4] === '_x') { const lr = e.load(e.at(top) + 4, 4); e.setReg('r0', lr); e.setReg('LR', lr); e.setReg('r1', top); return new Jump(lr, true); }
  if (!save && m[4] === '_t') { e.setReg('r0', e.load(e.at(top) + 4, 4)); e.setReg('r1', top); } return null;
}
