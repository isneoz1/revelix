// SPARC: the text of the instructions as the assembler writes them. The published grammars name the floating-point registers
// after their size (fs0, fd2, fq4), write “[%g1+%g0]”, “bpne,pt”, “jmpl %g1+0xc”, “%ASI”, and show address spaces, barriers
// and prefetches as numbers. The decoder alone prints instructions: the decompiler engine does not need this.
const hex = (v: number): string => (v < 0 ? `-0x${(-v).toString(16)}` : `0x${v.toString(16)}`);
const reg = (n: number): string => (n === 14 ? '%sp' : n === 30 ? '%fp' : `%${'goli'[n >> 3]}${n & 7}`), signed = (v: number, bits: number): number => (v >= 2 ** (bits - 1) ? v - 2 ** bits : v);
/** Conditions of the integer unit, of the floating-point unit, of the comparisons with zero and of the coprocessor. */
const ICC = ['n', 'e', 'le', 'l', 'leu', 'cs', 'neg', 'vs', 'a', 'ne', 'g', 'ge', 'gu', 'cc', 'pos', 'vc'], FCC = ['n', 'ne', 'lg', 'ul', 'l', 'ug', 'g', 'u', 'a', 'e', 'ue', 'ge', 'uge', 'le', 'ule', 'o'], ZERO = ['', 'z', 'lez', 'lz', '', 'nz', 'gz', 'gez'], CCC = ['n', '123', '12', '13', '1', '23', '2', '3', 'a', '0', '03', '02', '023', '01', '013', '012'];
const family = (names: string, from: number, ...suffix: string[]): [number, string][] => suffix.map((s, k) => [from + k, `${names}_${s}`]);
/** Names of the address spaces of V9. */
const ASI = new Map<number, string>([[4, 'N'], [0xc, 'N_L'], ...family('AIU', 0x10, 'P', 'S').map(([k, s]): [number, string] => [k, s.replace('_', '')]), [0x14, 'REAL'], [0x15, 'REAL_IO'], [0x16, 'BLK_AIUP'], [0x17, 'BLK_AIUS'], [0x18, 'AIUP_L'], [0x19, 'AIUS_L'], [0x1c, 'REAL_L'], [0x1d, 'REAL_IO_L'], [0x1e, 'BLK_AIUP_L'], [0x1f, 'BLK_AIUS_L'], [0x20, 'SCRATCHPAD'],
  [0x80, 'P'], [0x81, 'S'], [0x82, 'PNF'], [0x83, 'SNF'], [0x88, 'P_L'], [0x89, 'S_L'], [0x8a, 'PNF_L'], [0x8b, 'SNF_L'], ...family('PST8', 0xc0, 'P', 'S'), ...family('PST16', 0xc2, 'P', 'S'), ...family('PST32', 0xc4, 'P', 'S'), ...family('PST8', 0xc8, 'PL', 'SL'), ...family('PST16', 0xca, 'PL', 'SL'), ...family('PST32', 0xcc, 'PL', 'SL'),
  ...family('FL8', 0xd0, 'P', 'S'), ...family('FL16', 0xd2, 'P', 'S'), ...family('FL8', 0xd8, 'PL', 'SL'), ...family('FL16', 0xda, 'PL', 'SL'), ...family('BLK_COMMIT', 0xe0, 'P', 'S'), ...family('BLK_INIT_QUAD_LDD', 0xe2, 'P', 'S'), ...family('BLK_INIT_QUAD_LDD', 0xea, 'PL', 'SL'), ...family('BLK', 0xf0, 'P', 'S'), ...family('BLK', 0xf8, 'PL', 'SL')]);
const PREFETCH: Record<number, string> = { 0: 'n_reads', 1: 'one_read', 2: 'n_writes', 3: 'one_write', 4: 'page', 0x11: 'unified', 0x14: 'n_reads_strong', 0x15: 'one_read_strong', 0x16: 'n_writes_strong', 0x17: 'one_write_strong' };
const BARRIERS = ['#LoadLoad', '#StoreLoad', '#LoadStore', '#StoreStore', '#Lookaside', '#MemIssue', '#Sync'];
/** Ancillary registers, by number. */
const ANCILLARY: Record<number, string> = { 0: 'y', 2: 'ccr', 3: 'asi', 4: 'tick', 5: 'pc', 6: 'fprs', 16: 'pcr', 17: 'pic', 18: 'dcr', 19: 'gsr', 20: 'softint_set', 21: 'softint_clear', 22: 'softint', 23: 'tick_cmpr', 24: 'stick', 25: 'stick_cmpr', 26: 'cfr', 27: 'pause', 28: 'mwait' };
const SHORT: Record<string, string> = { lduw: 'ld', stw: 'st', lduwa: 'lda', stwa: 'sta' }, OLD: Record<string, string> = { addc: 'addx', addccc: 'addxcc', subc: 'subx', subccc: 'subxcc' };

/** The text of an instruction: its word, its address, the generation of the processor, and what the grammar printed. */
export function sparcPrint(m: string, b: string, x: number, pc: bigint, v8 = false, bits = 32): [string, string] {
  const f = (lo: number, n: number) => (x >>> lo) & (2 ** n - 1), op = x >>> 30, op2 = f(22, 3), op3 = f(19, 6), rd = f(25, 5), rs1 = f(14, 5), imm = f(13, 1), rs2 = f(0, 5), cond = f(25, 4), annul = f(29, 1) ? ',a' : '';
  const list = (...l: (string | null | false)[]) => l.filter(Boolean).join(', '), to = (disp: number, n: number) => `0x${BigInt.asUintN(bits, pc + BigInt(signed(disp, n) * 4)).toString(16)}`, guess = f(19, 1) ? ',pt' : ',pn';
  const second = imm ? hex(signed(f(0, 13), 13)) : reg(rs2);
  // “%g1+%g2”, “%fp-0x8”, “%g1”
  const sum = (): string => { if (!imm) return rs2 ? (rs1 ? `${reg(rs1)}+${reg(rs2)}` : reg(rs2)) : reg(rs1); const v = signed(f(0, 13), 13); return !rs1 ? hex(v) : v ? `${reg(rs1)}${v < 0 ? '' : '+'}${hex(v)}` : reg(rs1); };
  const plain = () => b.split(/\s*,\s*/).map((s) => s.replace(/(^|[^%\w])f[sdqo](\d+)\b/g, '$1%f$2').replace(/%([A-Z]\w*)/g, (_, n: string) => `%${n.toLowerCase()}`)).join(', ');
  if (op === 0) {
    if (op2 === 1) return [`b${ICC[cond]}${annul}${guess}`, list(f(21, 1) ? '%xcc' : '%icc', to(f(0, 19), 19))]; if (op2 === 5) return [`fb${FCC[cond]}${annul}${guess}`, list(`%fcc${f(20, 2)}`, to(f(0, 19), 19))];
    if (op2 === 2) return [`b${ICC[cond]}${annul}`, to(f(0, 22), 22)]; if (op2 === 6) return [`fb${FCC[cond]}${annul}`, to(f(0, 22), 22)]; if (op2 === 7) return [`cb${CCC[cond]}${annul}`, to(f(0, 22), 22)];
    if (op2 === 3) return f(28, 1) ? [m, list(reg(rs1), imm ? hex(signed(rs2, 5)) : reg(rs2), to(f(19, 2) << 8 | f(5, 8), 10))] : [`br${ZERO[cond & 7]}${annul}${guess}`, list(reg(rs1), to(f(20, 2) << 14 | f(0, 14), 16))];
    return [m, plain()];
  }
  if (op === 3) {
    const alt = (op3 & 0x10) !== 0 && !(v8 && op3 >= 0x30 && op3 < 0x38), cas = op3 === 0x3c || op3 === 0x3e, value = f(5, 8), name = ASI.get(value), space = !alt ? '' : imm ? ' %asi' : v8 || !name ? ` ${hex(value)}` : ` #ASI_${name}`;
    const at = `[${cas ? reg(rs1) : alt && !imm ? (rs2 ? (rs1 ? `${reg(rs1)}+${reg(rs2)}` : reg(rs2)) : reg(rs1)) : sum()}]${space}`, short = SHORT[m] ?? m;
    if (cas) { const long = op3 === 0x3e ? 'x' : ''; if (!imm && !v8 && (value === 0x80 || value === 0x88)) return [`cas${long}${value & 8 ? 'l' : ''}`, list(`[${reg(rs1)}]`, reg(rs2), reg(rd))]; return [m, list(at, reg(rs2), reg(rd))]; }
    if ((op3 & 0x2f) === 0x2d) return [m, list(at, PREFETCH[rd] ? `#${PREFETCH[rd]}` : hex(rd))];
    // partial stores: the mask of the bytes stored behind the address
    if (op3 === 0x37 && !v8 && !imm && value >= 0xc0 && value < 0xd0) return [m, list(`%f${(rd & 1) << 5 | rd & 30}`, reg(rs2), `[${reg(rs1)}]${space}`)];
    const store = op3 < 0x20 ? (op3 & 15) >= 4 && (op3 & 15) < 8 || (op3 & 15) === 14 : (op3 & 4) !== 0;
    // zero stored: the short names of the assembler
    if (store && op3 < 0x10 && !rd) { const n = ({ 4: 'clr', 5: 'clrb', 6: 'clrh', 14: 'clrx' } as Record<number, string>)[op3]; if (n) return [n, at]; }
    const parts = plain().split(', '), r = v8 && op3 >= 0x30 && op3 < 0x38 ? (op3 === 0x31 || op3 === 0x35 ? '%csr' : op3 === 0x36 ? '%cq' : `%c${rd}`) : store ? parts[0] : parts[parts.length - 1]; return [short, store ? list(r, at) : list(at, r)];
  }
  if (op === 1) return [m, to(x & 0x3fffffff, 30)];
  switch (op3) {
    case 0x02: if (!rs1) return imm ? f(0, 13) ? ['mov', list(second, reg(rd))] : ['clr', reg(rd)] : rs2 ? ['mov', list(second, reg(rd))] : ['clr', reg(rd)]; break;
    case 0x04: if (!rs1 && !imm) return ['neg', rs2 === rd ? reg(rd) : list(second, reg(rd))]; break;
    case 0x07: if (!imm && !rs2) return ['not', rs1 === rd ? reg(rd) : list(reg(rs1), reg(rd))]; break;
    case 0x11: if (!rd) return ['btst', list(second, reg(rs1))]; break;
    case 0x12: if (!rd && !imm && (!rs1 || !rs2)) return ['tst', reg(rs1 || rs2)]; break;
    case 0x28: if (m === 'rd') return [m, list(rs1 && (v8 || !ANCILLARY[rs1]) ? `%asr${rs1}` : `%${ANCILLARY[rs1]}`, reg(rd))]; if (m === 'membar') { const v = f(0, 7); return [m, v ? BARRIERS.filter((_, k) => v >> k & 1).join('|') : '0x0']; } break;
    case 0x30: if (!v8 && !rs1 && (rd === 27 || rd === 28)) return [ANCILLARY[rd], second]; if (m === 'wr') return [m, list(reg(rs1), second, rd && (v8 || !ANCILLARY[rd]) ? `%asr${rd}` : `%${ANCILLARY[rd]}`)]; break;
    case 0x35: if (/^fcmpe?[sdq]$/.test(m)) return [m, plain().replace(/^%fcc0, /, '')]; break;
    case 0x38: if (m === 'ret' || m === 'retl') return [m, '']; return rd === 0 ? ['jmp', sum()] : rd === 15 ? ['call', sum()] : ['jmpl', list(sum(), reg(rd))];
    case 0x39: return [m, sum()];
    case 0x3a: { const k = imm ? hex(f(0, 7)) : reg(rs2), what = rs1 ? (imm || rs2 ? `${reg(rs1)}+${k}` : reg(rs1)) : k; return [m, list(v8 ? null : f(12, 1) ? '%xcc' : '%icc', what)]; }
    case 0x3b: return [m, sum()];
    case 0x3c: if (!rd && !rs1 && !imm && !rs2) return ['save', '']; break;
  }
  return [v8 ? OLD[m] ?? m : m, plain()];
}

/** In the instruction decoder: every instruction printed that way. */
export function sparcText(syms: any[], s: any): string[] {
  const root = syms.find((x) => x?.name === 'instruction' && x.ctors && x.tree); if (!root) return []; const v8 = !!s.lang?.sets?.includes('v8'), bits = /:64:/.test(String(s.lang?.id ?? '')) ? 64 : 32;
  for (const c of root.ctors) c.retext = (m: string, b: string, w: any): [string, string] => { const p = w.ctx.buf as Uint8Array; return sparcPrint(m, b, ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0, w.ctx.addr, v8, bits); };
  return ['sparc: text: the syntax of the assembler'];
}
