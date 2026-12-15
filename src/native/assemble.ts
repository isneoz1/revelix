// Assembler: x86 / x86-64 (iced-x86 opcode table, search then verification) and ARM64 (common subset).
import { createRequire } from 'node:module';

export interface Assembled { bytes: Buffer; lines: { text: string; hex: string }[] }
let iced: any;
const lib = () => (iced ??= createRequire(import.meta.url)('iced-x86'));

interface Opnd { k: 'reg' | 'imm' | 'mem'; reg?: number; name?: string; imm?: bigint; base?: number; index?: number; scale?: number; disp?: bigint; size?: number; seg?: number; abs?: boolean }
let codes: Map<string, { code: number; ops: number[]; op: any }[]> | undefined;
/** Mnemonic index → encodable instruction forms. */
function table(bits: number) {
  const I = lib();
  if (!codes) {
    codes = new Map();
    for (const [n, v] of Object.entries(I.Code)) {
      if (typeof v !== 'number' || /^VEX_|^EVEX_|^XOP_|^D3NOW_|^MVEX_|^(INVALID|Declare)/.test(n)) continue;
      const info = I.CodeExt.opCode(v);
      if (!info.isInstruction) { info.free?.(); continue; }
      const mn = I.Mnemonic[info.mnemonic].toLowerCase(), ops: number[] = [];
      for (let k = 0; k < info.opCount; k++) ops.push(info.opKind(k));
      const e = { code: v, ops, op: { m16: info.mode16, m32: info.mode32, m64: info.mode64, enc: info.encoding } };
      info.free?.();
      const l = codes.get(mn);
      if (l) l.push(e); else codes.set(mn, [e]);
    }
  }
  return { I, pick: (mn: string) => (codes!.get(mn) ?? []).filter((e) => (bits === 64 ? e.op.m64 : bits === 32 ? e.op.m32 : e.op.m16)) };
}
const SIZES: Record<string, number> = { byte: 1, word: 2, dword: 4, fword: 6, qword: 8, tbyte: 10, xmmword: 16, oword: 16, ymmword: 32 };
function num(s: string): bigint | null { const m = s.trim().replace(/^([+-])\s+/, '$1'); if (/^-?0x[0-9a-f]+$/i.test(m)) return m.startsWith('-') ? -BigInt(m.slice(1)) : BigInt(m); if (/^-?\d+$/.test(m)) return BigInt(m); if (/^-?[0-9][0-9a-f]*h$/i.test(m)) return m.startsWith('-') ? -BigInt('0x' + m.slice(1, -1)) : BigInt('0x' + m.slice(0, -1)); return null; }
function operand(I: any, s: string): Opnd {
  const R = (n: string): number | undefined => { const k = Object.keys(I.Register).find((x) => x.toLowerCase() === n.trim().toLowerCase()); return k !== undefined && k !== 'None' ? I.Register[k] : undefined; };
  let m = s.trim().match(/^(?:(byte|word|dword|fword|qword|tbyte|xmmword|oword|ymmword)\s+(?:ptr\s+)?)?(?:(cs|ds|es|fs|gs|ss)\s*:\s*)?\[(.+)\]$/i);
  if (m) {
    const o: Opnd = { k: 'mem', size: m[1] ? SIZES[m[1].toLowerCase()] : 0, disp: 0n, scale: 1, seg: m[2] ? R(m[2]) : undefined };
    for (const t of m[3].replace(/\s+/g, '').replace(/-/g, '+-').split('+').filter(Boolean)) {
      const sc = t.match(/^([a-z]\w*)\*([1248])$/i) ?? t.match(/^([1248])\*([a-z]\w*)$/i);
      if (sc) { const [r, f] = /^\d/.test(sc[1]) ? [sc[2], sc[1]] : [sc[1], sc[2]]; const x = R(r); if (x === undefined) throw new Error(`Unknown register: ${r}`); o.index = x; o.scale = Number(f); continue; }
      const n = num(t);
      if (n !== null) { o.disp! += n; continue; }
      const x = R(t);
      if (x === undefined) throw new Error(`Unreadable memory operand: ${s}`);
      if (o.base === undefined) o.base = x; else if (o.index === undefined) { o.index = x; o.scale = 1; } else throw new Error(`Too many registers: ${s}`);
    }
    return o;
  }
  m = s.trim().match(/^(short|near)\s+(.*)$/i);
  const v = m ? m[2] : s, n = num(v);
  if (n !== null) return { k: 'imm', imm: n };
  const r = R(v);
  if (r === undefined) throw new Error(`Unknown operand: ${s.trim()}`);
  return { k: 'reg', reg: r, name: v.trim().toLowerCase() };
}
const ALIAS: Record<string, string> = { jz: 'je', jnz: 'jne', jc: 'jb', jnc: 'jae', jnb: 'jae', jnae: 'jb', jna: 'jbe', jnbe: 'ja', jnge: 'jl', jnl: 'jge', jng: 'jle', jnle: 'jg', jpe: 'jp', jpo: 'jnp', retn: 'ret', setz: 'sete', setnz: 'setne', cmovz: 'cmove', cmovnz: 'cmovne', sal: 'shl', movabs: 'mov', setc: 'setb', setnc: 'setae' };
export function assembleX86(code: string, bits: number, base: bigint): Assembled {
  const { I, pick } = table(bits), out: Buffer[] = [], lines: Assembled['lines'] = [];
  let ip = base;
  for (const raw of code.split(/[;\n]/)) {
    const cmt = raw.indexOf('//'), line = (cmt < 0 ? raw : raw.slice(0, cmt)).trim(); // a “\r” (CRLF text) no longer keeps the comment
    if (!line) continue;
    const db = line.match(/^db\s+(.*)$/i);
    if (db) { const b = Buffer.from(db[1].split(/[\s,]+/).filter(Boolean).map((x) => Number(num(x) ?? parseInt(x, 16)))); out.push(b); lines.push({ text: line, hex: b.toString('hex') }); ip += BigInt(b.length); continue; }
    const m = line.match(/^(?:(lock|rep|repe|repz|repne|repnz)\s+)?([a-z]\w*)\s*(.*)$/i);
    if (!m) throw new Error(`Unreadable instruction: ${line}`);
    // String instructions: implicit operands
    const STR: Record<string, number> = { movs: 0xa4, cmps: 0xa6, stos: 0xaa, lods: 0xac, scas: 0xae }, sm = m[2].toLowerCase().match(/^(movs|cmps|stos|lods|scas)([bwdq])$/);
    if (sm && !m[3]) { const o = STR[sm[1]] + (sm[2] === 'b' ? 0 : 1), pre = m[1]?.toLowerCase(), b = Buffer.from([...(pre ? [pre.startsWith('repn') ? 0xf2 : 0xf3] : []), ...(sm[2] === 'w' ? [0x66] : []), ...(sm[2] === 'q' ? [0x48] : []), o]); if (sm[2] === 'q' && bits !== 64) throw new Error(`Unavailable in ${bits}-bit mode: ${line}`); out.push(b); lines.push({ text: line, hex: b.toString('hex') }); ip += BigInt(b.length); continue; }
    const mn = ALIAS[m[2].toLowerCase()] ?? m[2].toLowerCase(), ops = m[3] ? m[3].split(/,(?![^[]*\])/).map((s) => operand(I, s)) : [], cands = pick(mn);
    if (!cands.length) throw new Error(`Unknown mnemonic: ${mn}`);
    let best: { b: Uint8Array; text: string } | null = null;
    for (const c of cands) {
      const branch = ops.length === 1 && ops[0].k === 'imm' && (c.ops[0] === I.OpCodeOperandKind.br64_1 || [I.OpCodeOperandKind.br16_1, I.OpCodeOperandKind.br32_1, I.OpCodeOperandKind.br16_2, I.OpCodeOperandKind.br32_4, I.OpCodeOperandKind.br64_4].includes(c.ops[0]));
      if (!branch && c.ops.length !== ops.length) continue;
      let ins: any;
      try {
        if (branch) ins = I.Instruction.createBranch(c.code, BigInt.asUintN(64, ops[0].imm!));
        else {
          ins = new I.Instruction();
          ins.code = c.code;
          let ok = true;
          for (let k = 0; k < ops.length && ok; k++) {
            const o = ops[k], kind = c.ops[k], KN = I.OpCodeOperandKind[kind] as string;
            if (o.k === 'reg') { if (/^(mem|br|imm|far|seg_|es_rdi)/.test(KN) && !/or_mem/.test(KN)) { ok = false; break; } ins.setOpKind(k, I.OpKind.Register); ins.setOpRegister(k, o.reg!); }
            else if (o.k === 'mem') {
              if (!/mem|^sib/.test(KN)) { ok = false; break; }
              ins.setOpKind(k, I.OpKind.Memory);
              ins.memoryBase = o.base ?? I.Register.None; ins.memoryIndex = o.index ?? I.Register.None; ins.memoryIndexScale = o.scale ?? 1;
              if (o.seg !== undefined) ins.segmentPrefix = o.seg;
              const rip = o.base === I.Register.RIP, d = o.disp ?? 0n;
              ins.memoryDisplacement = BigInt.asUintN(64, rip ? ip + 7n + d : d);
              ins.memoryDisplSize = rip ? 8 : d === 0n && o.base !== undefined && o.base !== I.Register.RBP && o.base !== I.Register.EBP && o.base !== I.Register.R13 ? 0 : o.base === undefined ? (bits === 64 ? 4 : 4) : d >= -128n && d <= 127n ? 1 : bits === 64 ? 8 : 4;
            } else {
              const v = o.imm!;
              const IK: Record<string, number> = { imm8: I.OpKind.Immediate8, imm8_const_1: I.OpKind.Immediate8, imm8sex16: I.OpKind.Immediate8to16, imm8sex32: I.OpKind.Immediate8to32, imm8sex64: I.OpKind.Immediate8to64, imm16: I.OpKind.Immediate16, imm32: I.OpKind.Immediate32, imm32sex64: I.OpKind.Immediate32to64, imm64: I.OpKind.Immediate64 };
              if (!(KN in IK)) { ok = false; break; }
              const rng: Record<string, [bigint, bigint]> = { imm8: [-128n, 255n], imm8_const_1: [1n, 1n], imm8sex16: [-128n, 127n], imm8sex32: [-128n, 127n], imm8sex64: [-128n, 127n], imm16: [-32768n, 65535n], imm32: [-(1n << 31n), (1n << 32n) - 1n], imm32sex64: [-(1n << 31n), (1n << 31n) - 1n], imm64: [-(1n << 63n), (1n << 64n) - 1n] };
              const [lo, hi] = rng[KN];
              if (v < lo || v > hi) { ok = false; break; }
              ins.setOpKind(k, IK[KN]);
              ins.setImmediateU64(k, BigInt.asUintN(64, v));
            }
          }
          if (!ok) { ins.free(); continue; }
        }
        if (m[1]) { const p = m[1].toLowerCase(); if (p === 'lock') ins.hasLockPrefix = true; else if (/^repn/.test(p)) ins.hasRepnePrefix = true; else ins.hasRepPrefix = true; }
        const enc = new I.Encoder(bits);
        try {
          let len = BigInt(enc.encode(ins, ip));
          const ripOp = ops.find((o) => o.k === 'mem' && o.base === I.Register.RIP);
          if (ripOp && len !== 7n) { enc.takeBuffer(); ins.memoryDisplacement = BigInt.asUintN(64, ip + len + (ripOp.disp ?? 0n)); len = BigInt(enc.encode(ins, ip)); }
          const b: Uint8Array = enc.takeBuffer(), d = new I.Decoder(bits, b, I.DecoderOptions.None);
          d.ip = ip;
          const back = d.decode();
          // Check: same code, and requested memory size
          let good = !back.isInvalid && d.position === b.length;
          const mem = ops.find((o) => o.k === 'mem');
          if (good && mem?.size) good = I.MemorySizeExt.size(back.memorySize) === mem.size;
          if (good && (!best || b.length < best.b.length)) { const fm = new I.Formatter(I.FormatterSyntax.Intel); fm.hexPrefix = '0x'; fm.hexSuffix = ''; fm.uppercaseHex = false; fm.spaceAfterOperandSeparator = true; best = { b, text: fm.format(back) }; fm.free(); }
          back.free(); d.free();
        } catch { /* form not encodable */ } finally { enc.free(); }
        ins.free();
      } catch { /* incompatible form */ }
    }
    if (!best) throw new Error(`Cannot assemble: ${line}`);
    const b = Buffer.from(best.b);
    out.push(b); lines.push({ text: best.text, hex: b.toString('hex') }); ip += BigInt(b.length);
  }
  return { bytes: Buffer.concat(out), lines };
}
/** Inverts a conditional jump. */
export function invertJump(cpu: string, b: Buffer): Buffer {
  const r = Buffer.from(b);
  if (cpu === 'x64' || cpu === 'x86' || cpu === 'x16') { let i = 0; while (i < r.length && [0x2e, 0x3e, 0x66, 0xf2].includes(r[i])) i++; if (r[i] >= 0x70 && r[i] <= 0x7f) { r[i] ^= 1; return r; } if (r[i] === 0x0f && r[i + 1] >= 0x80 && r[i + 1] <= 0x8f) { r[i + 1] ^= 1; return r; } throw new Error('This is not a simple conditional jump.'); }
  if (cpu === 'arm64') { const w = r.readUInt32LE(0); if ((w & 0xff000010) >>> 0 === 0x54000000) { if ((w & 15) >= 14) throw new Error('Condition always true.'); r.writeUInt32LE((w ^ 1) >>> 0, 0); return r; } if ((w & 0x7c000000) === 0x34000000) { r.writeUInt32LE((w ^ 0x01000000) >>> 0, 0); return r; } throw new Error('This is not a conditional jump.'); }
  if (cpu === 'arm' && r.length === 4) { const w = r.readUInt32LE(0), c = w >>> 28; if (c >= 14 || (w & 0x0e000000) !== 0x0a000000) throw new Error('This is not an ARM conditional jump.'); r.writeUInt32LE((w ^ 0x10000000) >>> 0, 0); return r; }
  if (cpu === 'arm' && r.length === 2) { const h = r.readUInt16LE(0); if ((h & 0xf000) === 0xd000 && ((h >> 8) & 15) < 14) { r.writeUInt16LE(h ^ 0x100, 0); return r; } if ((h & 0xf500) === 0xb100) { r.writeUInt16LE(h ^ 0x800, 0); return r; } }
  throw new Error('Inversion not available for this processor.');
}
// ---------- ARM64 ----------
const CC: Record<string, number> = { eq: 0, ne: 1, cs: 2, hs: 2, cc: 3, lo: 3, mi: 4, pl: 5, vs: 6, vc: 7, hi: 8, ls: 9, ge: 10, lt: 11, gt: 12, le: 13, al: 14 };
export function assembleA64(code: string, base: bigint): Assembled {
  const out: Buffer[] = [], lines: Assembled['lines'] = [];
  let ip = base;
  const R = (s: string): [number, number] => { const m = s.trim().toLowerCase().match(/^([wx])(\d+)$/); if (m && Number(m[2]) < 31) return [Number(m[2]), m[1] === 'x' ? 1 : 0]; const q = s.trim().toLowerCase(); if (q === 'sp' || q === 'xzr') return [31, 1]; if (q === 'wsp' || q === 'wzr') return [31, 0]; if (q === 'lr') return [30, 1]; if (q === 'fp') return [29, 1]; throw new Error(`Unknown register: ${s}`); };
  const N = (s: string): bigint => { const v = num(s.trim().replace(/^#/, '')); if (v === null) throw new Error(`Number expected: ${s}`); return v; };
  const isReg = (s: string) => /^([wx]\d+|sp|wsp|[wx]zr|lr|fp)$/i.test(s.trim());
  for (const raw of code.split(/[;\n]/)) {
    const cmt = raw.indexOf('//'), line = (cmt < 0 ? raw : raw.slice(0, cmt)).trim(); // a “\r” (CRLF text) no longer keeps the comment
    if (!line) continue;
    const m = line.match(/^([a-z][\w.]*)\s*(.*)$/i);
    if (!m) throw new Error(`Unreadable instruction: ${line}`);
    const op = m[1].toLowerCase(), a = m[2] ? m[2].split(/,(?![^[]*\])/).map((s) => s.trim()) : [];
    const rel = (s: string, bits: number): number => { const d = N(s) - ip; if (d & 3n) throw new Error('Unaligned target.'); const v = Number(d >> 2n); if (v < -(2 ** (bits - 1)) || v >= 2 ** (bits - 1)) throw new Error('Target too far.'); return v & (2 ** bits - 1); };
    let w = -1;
    if (op === 'nop') w = 0xd503201f; else if (op === 'ret') w = 0xd65f0000 | ((a[0] ? R(a[0])[0] : 30) << 5); else if (op === 'br') w = 0xd61f0000 | (R(a[0])[0] << 5); else if (op === 'blr') w = 0xd63f0000 | (R(a[0])[0] << 5);
    else if (op === 'brk') w = 0xd4200000 | (Number(N(a[0] ?? '0')) << 5); else if (op === 'svc') w = 0xd4000001 | (Number(N(a[0])) << 5);
    else if (op === 'b') w = 0x14000000 | rel(a[0], 26); else if (op === 'bl') w = 0x94000000 | rel(a[0], 26);
    else if (op.startsWith('b.')) { const c = CC[op.slice(2)]; if (c === undefined) throw new Error(`Unknown condition: ${op}`); w = 0x54000000 | (rel(a[0], 19) << 5) | c; }
    else if (op === 'cbz' || op === 'cbnz') { const [r, sf] = R(a[0]); w = (sf ? 0x80000000 : 0) | 0x34000000 | (op === 'cbnz' ? 0x01000000 : 0) | (rel(a[1], 19) << 5) | r; }
    else if (op === 'mov' && isReg(a[1])) { const [d, sf] = R(a[0]), [s] = R(a[1]); const sp = /sp$/i.test(a[0]) || /sp$/i.test(a[1]); w = sp ? (sf ? 0x91000000 : 0x11000000) | (s << 5) | d : (sf ? 0xaa0003e0 : 0x2a0003e0) | (s << 16) | d; }
    else if (op === 'mov' || op === 'movz' || op === 'movk' || op === 'movn') { const [d, sf] = R(a[0]); let v = N(a[1]), sh = a[2] ? Number(N(a[2].replace(/lsl\s*/i, ''))) / 16 : 0; let b = op === 'movk' ? 0x72800000 : op === 'movn' ? 0x12800000 : 0x52800000; if (op === 'mov') { if (v < 0n) { v = ~v; b = 0x12800000; } const wide = [0, 1, 2, 3].find((k) => (v >> BigInt(k * 16) & 0xffffn) << BigInt(k * 16) === v); if (wide === undefined) throw new Error('Value too large for a single mov: use movz then movk.'); sh = wide; v >>= BigInt(wide * 16); } if (v < 0n || v > 0xffffn) throw new Error('Immediate out of range.'); w = (sf ? 0x80000000 : 0) | b | (sh << 21) | (Number(v) << 5) | d; }
    else if (['add', 'sub', 'adds', 'subs', 'cmp', 'cmn'].includes(op)) { const cmp = op === 'cmp' || op === 'cmn', [d, sf] = cmp ? [31, R(a[0])[1]] : R(a[0]), x = cmp ? a : a.slice(1), [n] = R(x[0]), S = cmp || op.endsWith('s') && op !== 'subs' ? 1 : op === 'subs' || op === 'adds' || cmp ? 1 : 0, sub = op.startsWith('sub') || op === 'cmp' ? 1 : 0; const fl = op === 'sub' || op === 'add' ? 0 : S; if (isReg(x[1])) w = (sf ? 0x80000000 : 0) | (sub << 30) | (fl << 29) | 0x0b000000 | (R(x[1])[0] << 16) | (n << 5) | d; else { let v = N(x[1]), sh = 0; if (v > 4095n && !(v & 0xfffn)) { v >>= 12n; sh = 1; } if (v < 0n || v > 4095n) throw new Error('Immediate out of range.'); w = (sf ? 0x80000000 : 0) | (sub << 30) | (fl << 29) | 0x11000000 | (sh << 22) | (Number(v) << 10) | (n << 5) | d; } }
    else if (['and', 'orr', 'eor', 'mul', 'lsl', 'lsr'].includes(op) && a.length === 3 && isReg(a[2])) { const [d, sf] = R(a[0]), [n] = R(a[1]), [r] = R(a[2]), b: Record<string, number> = { and: 0x0a000000, orr: 0x2a000000, eor: 0x4a000000, mul: 0x1b007c00, lsl: 0x1ac02000, lsr: 0x1ac02400 }; w = (sf ? 0x80000000 : 0) | b[op] | (r << 16) | (n << 5) | d; }
    else if (['ldr', 'str', 'ldrb', 'strb', 'ldrh', 'strh'].includes(op)) { const [t, sf] = R(a[0]), q = a[1].match(/^\[([^,\]]+)(?:,\s*#?([^\]]+))?\]$/); if (!q) throw new Error('[reg, #offset] form expected.'); const [n] = R(q[1]), sc = op.endsWith('b') ? 0 : op.endsWith('h') ? 1 : sf ? 3 : 2, d = Number(q[2] ? N(q[2]) : 0n); if (d < 0 || d % (1 << sc) || d >> sc > 4095) throw new Error('Offset out of range.'); w = (sc << 30) | 0x39000000 | (op.startsWith('ldr') ? 0x400000 : 0) | ((d >> sc) << 10) | (n << 5) | t; }
    if (w === -1) throw new Error(`ARM64 instruction not supported: ${line}`);
    const b = Buffer.alloc(4);
    b.writeUInt32LE(w >>> 0, 0);
    out.push(b); lines.push({ text: line, hex: b.toString('hex') }); ip += 4n;
  }
  return { bytes: Buffer.concat(out), lines };
}
