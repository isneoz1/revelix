// MIPS: the text of the instructions as the assembler writes them. The published grammars print some mnemonics in capitals,
// leave out codes and condition codes, show the numbers of coprocessor registers and hints under names of their own, and extend
// immediates that are written in 16 bits. The decoder alone prints instructions: the decompiler engine does not need this.
import { CP0 } from '../../native/hwregs.ts';

const GPR = ['zero', 'at', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3', 't0', 't1', 't2', 't3', 't4', 't5', 't6', 't7', 's0', 's1', 's2', 's3', 's4', 's5', 's6', 's7', 't8', 't9', 'k0', 'k1', 'gp', 'sp', 's8', 'ra'];
const hex = (v: number | bigint): string => (v < 0 ? `-0x${(-v).toString(16)}` : `0x${v.toString(16)}`);
/** The instruction and the code it belongs to: 0 standard, 1 micro-MIPS, 2 MIPS16e. */
interface At { /** Its word, the first halfword in the upper bits; */ x: number; /** its address; */ pc: bigint; code: 0 | 1 | 2; r6: boolean; octeon: boolean; wide: boolean; /** The code of sdbbp in two halves, as that of break (TX39, TX49). */ toshiba: boolean }
/** Registers read by rdhwr. */
const HWR: Record<number, string> = { 0: 'hwr_cpunum', 1: 'hwr_synci_step', 2: 'hwr_cc', 3: 'hwr_ccres', 4: 'hwr_perf', 5: 'hwr_xnp', 29: 'hwr_ulr' }, hwr = (n: number): string => HWR[n] ?? `$${n}`;
const cp0 = (n: number, sel: number): string => CP0[`${n}.${sel}`] ?? (sel ? `$${n}, ${sel}` : `$${n}`);
const f = (x: number, lo: number, n: number): number => (x >>> lo) & (2 ** n - 1), signed = (v: number, n: number): number => (v >= 2 ** (n - 1) ? v - 2 ** n : v);
const list = (...l: (string | number | null | undefined | false)[]): string => l.filter(Boolean).join(', ');
const code = (v: number): string | null => (v ? hex(v) : null);

/** Registers first to last of a list, as “s0-s3”. */
const range = (l: string[]): string | null => (l.length > 1 ? `${l[0]}-${l[l.length - 1]}` : l[0] ?? null);
/** The operands of save and restore: the arguments stored, the size of the frame, ra, s0 to s8, the arguments kept as they are. args: how many of
 *  the first are stored (times four) and how many of the last are kept; more: how many registers from s2. */
function saved(args: number, more: number, ra: number, s0: number, s1: number, frame: number): string {
  const [n, own] = args === 14 ? [4, 0] : args === 11 ? [0, 4] : [args >> 2, args & 3], s = [s0, s1, ...Array.from({ length: 7 }, (_, i) => (i < more ? 1 : 0))], runs: string[][] = [];
  s.forEach((on, i) => { if (!on) return; const r = i === 8 ? 's8' : `s${i}`; if (i && s[i - 1]) runs[runs.length - 1].push(r); else runs.push([r]); });
  return list(range(GPR.slice(4, 4 + n)), hex(frame), ra && 'ra', ...runs.map(range), range(GPR.slice(8 - own, 8)));
}
/** The operands of an instruction of MIPS16e. */
function sixteen(m: string, b: string, x: number): string {
  const ext = x >>> 27 === 0x1e ? (x >>> 16) & 0x7ff : -1, w = ext < 0 ? x >>> 16 : x & 0xffff, first = b.split(',')[0], e = Math.max(0, ext);
  switch (m) {
    case 'div': case 'divu': case 'ddiv': case 'ddivu': return `zero, ${b}`;
    case 'slti': case 'sltiu': return ext < 0 ? b : list(first, hex(signed(((e & 31) << 11) | (e & 0x7e0) | (w & 31), 16)));
    case 'save': case 'restore': return saved(e & 15, (e >> 8) & 7, w & 0x40, w & 0x20, w & 0x10, ((e & 0xf0) | (w & 15)) * 8 || (ext < 0 ? 128 : 0));
    case 'entry': case 'exit': { const a = f(w, 8, 3), s = f(w, 6, 2); return list(a < 5 && range(GPR.slice(4, 4 + a)), s === 3 ? '??' : range(GPR.slice(16, 16 + s)), w & 0x20 && 'ra', a === 5 && 'f0', a === 6 && 'f0-f1'); }
    case 'mfc0': case 'mtc0': return list(first, cp0(w & 31, f(e, 5, 3))); case 'rdhwr': return list(first, hwr(e & 31));
  }
  return b;
}

/** Mnemonic and operands of an instruction as they should be printed. */
export function mipsPrint(m: string, b: string, at: At): [string, string] {
  const { x } = at, mic = at.code === 1, std = at.code === 0;
  m = m.toLowerCase().replace(/^trunk\./, 'trunc.').replace(/^sdcx$/, 'scdx').replace(/^cvt\.ps$/, 'cvt.ps.s'); b = b.replace(/\s*,\s*/g, ', ').replace(/,\s*$/, '');
  if (/^sub\./.test(m)) b = b.replace(/^(?:S|D|PS) /, '');
  if (at.code === 2) return [m, sixteen(m, b, x)];
  // condition codes: the first is not written before a comparison or a branch (except those of MIPS-3D)
  if (/^(?:c|cabs)\.|^bc1(?:any\d)?[ft]l?$/.test(m)) return [m, b.replace(/^(?:0x)?(\d), /, (_, n: string) => (n === '0' && !/any|abs/.test(m) ? '' : `fcc${n}, `))];
  if (/^bc[023][ft]l?$/.test(m)) return [m, b.replace(/^(?:0x)?(\d), /, (_, n: string) => (n === '0' ? '' : `cc${n}, `))];
  if (/^mov[ft](?:\.|$)/.test(m)) return [m, b.replace(/, (?:0x)?(\d)$/, ', fcc$1')];
  const rs = mic ? f(x, 16, 5) : f(x, 21, 5), rt = mic ? f(x, 21, 5) : f(x, 16, 5), rd = f(x, 11, 5), imm = x & 0xffff, S = GPR[rs], TT = GPR[rt];
  switch (m) {
    // codes that the system reads
    case 'break': return [m, list(code(f(x, 16, 10)) ?? (f(x, 6, 10) ? '0x0' : null), code(f(x, 6, 10)))];
    case 'sdbbp': if (at.toshiba) return [m, list(code(f(x, 16, 10)) ?? (f(x, 6, 10) ? '0x0' : null), code(f(x, 6, 10)))]; // falls through
    case 'syscall': return [m, code(mic ? f(x, 16, 10) : f(x, 6, 20)) ?? '']; case 'wait': return [m, code(mic ? f(x, 16, 10) : f(x, 6, 19)) ?? ''];
    case 'break16': case 'sdbbp16': return [m, code(f(x, at.r6 ? 22 : 16, 4)) ?? ''];
    case 'teq': case 'tge': case 'tgeu': case 'tlt': case 'tltu': case 'tne': return [m, list(S, TT, code(mic ? f(x, 12, 4) : f(x, 6, 10)))];
    case 'sigrie': return [m, code(mic ? f(x, 6, 16) : imm) ?? '']; case 'save': case 'restore': return [m, saved(f(x, 15, 4), f(x, 23, 3), x & 0x1000, x & 0x800, x & 0x400, ((f(x, 19, 4) << 4) | f(x, 6, 4)) * 8)]; case 'hypcall': return [m, b === '0x0' ? '' : b];
    case 'sync': { const n = mic ? f(x, 16, 5) : f(x, 6, 5); return at.octeon && [2, 4, 5, 6].includes(n) ? [{ 2: 'synciobdma', 4: 'syncw', 5: 'syncws', 6: 'syncs' }[n]!, ''] : [m, code(n) ?? '']; }
    case 'di': case 'ei': case 'dvp': case 'evp': case 'dvpe': case 'evpe': case 'dmt': case 'emt': return [m, b === 'zero' ? '' : b];
    // immediates written in the 16 bits they have
    case 'aui': return rs ? [m, list(TT, S, hex(imm))] : ['lui', list(TT, hex(imm))]; case 'daui': return [m, list(TT, S, hex(imm))]; case 'dahi': case 'dati': return [m, list(S, S, hex(imm))];
    case 'auipc': case 'aluipc': return [m, list(GPR[f(x, 21, 5)], hex(imm))];
    case 'div': case 'divu': case 'ddiv': case 'ddivu': return b.split(',').length === 2 ? [m, list('zero', S, TT)] : [m, b];
    case 'cfc1': case 'ctc1': case 'cfc2': case 'ctc2': return [m, b.replace(/, (0x[0-9a-f]+|\d+)$/, (_, n: string) => `, $${Number(n)}`)];
    case 'rdhwr': return [m, b.replace(/\bHW_\w+/, hwr(mic ? rs : rd)).replace(/, 0x0$/, '')];
    case 'mftc0': case 'mttc0': return [m, b.replace(/\$(\d+)(?:, (0x\d|\d))?$/, (_, n: string, s?: string) => cp0(+n, Number(s ?? 0)))];
    case 'bc2eqz': case 'bc2nez': return [m, b.replace(/^(0x[0-9a-f]+|\d+)/, (n) => `$${Number(n)}`)];
    case 'jic': case 'jialc': if (!imm) return [m === 'jic' ? 'jrc' : 'jalrc', b.replace(/, .*$/, '')]; return [m, b];
    case 'clear': return ['move', `${b}, zero`];
  }
  if (/^(?:pref|cache)/.test(m)) return [m, b.replace(/^[^,]+/, hex(m === 'prefx' ? rd : rt))];
  if (/^d?m[ft]h?g?c0$/.test(m)) return [m, b.replace(/\bcop0_reg(\d+)(?:\.(\d))?/, (_, n: string, s?: string) => cp0(+n, Number(s ?? 0))).replace(/, 0x0$/, '')];
  // addresses relative to the instruction
  if (/^(?:l[wd]u?pc|addiupc)$/.test(m) && (std || at.r6)) {
    const d = m === 'ldpc', off = d ? signed(f(x, 0, 18), 18) * 8 : signed(f(x, 0, 19), 19) * 4, to = BigInt.asUintN(at.wide ? 64 : 32, (d ? at.pc & ~7n : at.pc & ~3n) + BigInt(off)); return [m === 'addiupc' ? 'lapc' : m, list(GPR[f(x, 21, 5)], hex(to))];
  }
  if (m === 'special2') return f(x, 4, 2) === 1 ? [`udi${x & 15}`, list(S, TT, GPR[rd], hex(f(x, 6, 5)))] : [m, b];
  // the short forms of the assembler (plain: not the multimedia instruction of that name of Loongson's processors)
  const plain = x >>> 26 === 0 || at.wide && mic;
  switch (m) {
    case 'move16': if (b === 'zero, zero') return ['nop', '']; break;
    case 'or': case 'addu': case 'daddu': if (!rt && plain) return ['move', list(GPR[rd], S)]; break;
    case 'sub': case 'subu': case 'dsub': case 'dsubu': if (!rs && plain) return [m.replace('sub', 'neg'), list(GPR[rd], TT)]; break;
    case 'nor': if (!rt && plain) return ['not', list(GPR[rd], S)]; break;
    case 'beq': case 'bne': case 'beql': case 'bnel': if (!rt) return [m.replace(/^b(eq|ne)/, (_, c: string) => (c === 'eq' ? 'beqz' : 'bnez')), b.replace(/, zero(?=, )/, '')]; break;
    case 'jalr': case 'jalr.hb': if (at.r6 && !rd) return [m.replace('jalr', 'jr'), S]; break;
  }
  return [m, b];
}

/** Sets the text of the decoder's instructions to the syntax of the assembler; returns what changed. */
export function mipsText(syms: any[], s: any): string[] {
  const root = syms.find((x) => x?.name === 'instruction' && x.ctors && x.tree); if (!root) return [];
  const be = !!s.bigEndian, octeon = !!s.lang?.sets?.includes('octeon'), toshiba = !!s.lang?.sets?.includes('tx39'), wide = !/^MIPS:[BL]E:(?:32:.*|.*-32(?:R6)?addr)$/.test(String(s.lang?.id ?? ''));
  for (const c of root.ctors) c.retext = (m: string, b: string, w: any): [string, string] => {
    const p = w.ctx.buf as Uint8Array, ctx = w.ctx.words[0] >>> 0, compact = (ctx >>> 30) & 1, half = (i: number) => (be ? (p[i] << 8) | p[i + 1] : p[i] | (p[i + 1] << 8));
    const x = (compact || be ? half(0) * 65536 + half(2) : half(2) * 65536 + half(0)) >>> 0;
    return mipsPrint(m, b, { x, pc: w.ctx.addr, code: compact ? ((ctx >>> 3) & 1 ? 2 : 1) : 0, r6: !!((ctx >>> 2) & 1), octeon, wide, toshiba });
  };
  return ['mips: text: the syntax of the assembler'];
}
