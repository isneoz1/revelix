// Readable disassembly: iced-x86 for x86/x64, SLEIGH for all the other processors.
import { createRequire } from 'node:module';
import type { Program } from './program.ts';
import type { Analysis } from './analyze.ts';
import { XK } from './analyze.ts';
import { Sleigh } from '../engines/sleigh/sleigh.ts';
import { Contexts } from '../engines/sleigh/context.ts';
import { stringAt } from './strings.ts';
import { shortName } from './decompile.ts';

export interface AsmLine { addr: number; bytes: Uint8Array; text: string; note: string }
let iced: any;
const loadIced = () => (iced ??= createRequire(import.meta.url)('iced-x86'));

export type Syntax = 'intel' | 'nasm' | 'masm' | 'gas';
/** SLEIGH prints an address above 2^63 as a negative number: the address itself is written when it lies in the image. */
const high = (p: Program, body: string): string => (p.bias >> 63n && body.includes('-0x') ? body.replace(/-0x([0-9a-f]{7,16})\b/g, (m, h) => { const v = BigInt.asUintN(64, -BigInt('0x' + h)); return p.read(p.toOff(v), 1)?.length ? '0x' + v.toString(16) : m; }) : body);
/** Disassembles n instructions from an address. */
export function disassemble(p: Program, an: Analysis | null, start: number, opts: { count?: number; end?: number; syntax?: Syntax; thumb?: boolean } = {}): AsmLine[] {
  const max = opts.count ?? 100_000, end = opts.end ?? Infinity, out: AsmLine[] = [];
  const cpu = p.arch.cpu;
  const note = (a: number): string => {
    if (!an) return '';
    const parts: string[] = [];
    for (const x of an.xrefs.fromRange(a)) {
      if (x.kind === XK.COND || (x.kind === XK.JUMP && an.containing(a)?.addr === an.containing(x.to)?.addr)) continue;
      const imp = p.importAt.get(x.to);
      if (imp) { parts.push(shortName(imp.name)); continue; }
      const f = an.funcs.get(x.to);
      if (f) { parts.push(shortName(f.name)); continue; }
      const cf = p.cfstr.get(x.to);
      if (cf !== undefined) { parts.push(`@${JSON.stringify(cf.length > 70 ? cf.slice(0, 67) + '…' : cf)}`); continue; }
      const s = stringAt(p, x.to, 2);
      if (s) { parts.push(JSON.stringify(s.text.length > 70 ? s.text.slice(0, 67) + '…' : s.text)); continue; }
      const sym = p.displayName(x.to);
      if (sym) parts.push(sym);
    }
    return [...new Set(parts)].join(', ');
  };
  if (cpu === 'x64' || cpu === 'x86' || cpu === 'x16') {
    const { Decoder, DecoderOptions, Formatter, FormatterSyntax } = loadIced();
    const sx = opts.syntax ?? 'intel';
    const fm = new Formatter(sx === 'nasm' ? FormatterSyntax.Nasm : sx === 'masm' ? FormatterSyntax.Masm : sx === 'gas' ? FormatterSyntax.Gas : FormatterSyntax.Intel);
    fm.hexPrefix = '0x'; fm.hexSuffix = ''; fm.uppercaseHex = false; fm.spaceAfterOperandSeparator = true; fm.firstOperandCharIndex = 8; fm.branchLeadingZeros = false; fm.memorySizeOptions = 0;
    let a = start;
    while (out.length < max && a < end) {
      const chunk = p.read(a, Math.min(4096, end === Infinity ? 4096 : end - a + 15));
      if (!chunk || !chunk.length) break;
      const d = new Decoder(cpu === 'x64' ? 64 : cpu === 'x86' ? 32 : 16, chunk, DecoderOptions.None);
      d.ip = p.va(a);
      let used = 0;
      while (d.canDecode && out.length < max && a + used < end) {
        const before = d.position;
        const ins = d.decode();
        const len = d.position - before;
        if (chunk.length - d.position < 15 && chunk.length >= 4096 && used > 0) { ins.free(); break; }
        const at = a + used;
        out.push({ addr: at, bytes: chunk.slice(before, d.position), text: fm.format(ins), note: note(at) });
        ins.free();
        used += len;
      }
      d.free();
      if (!used) break;
      a += used;
    }
    fm.free();
    return out;
  }
  const s = Sleigh.get(p.arch.lang);
  const ctx = s.context({ ...p.context, ...(opts.thumb ?? (an?.isThumb(start) || p.thumb.has(start)) ? { TMode: 1 } : {}) }), cx = an?.contexts ?? new Contexts(s);
  const fetch = (x: bigint, n: number) => { const o = p.toOff(x); return o < 0 ? null : p.read(o, n); };
  for (let a = start; out.length < max && a < end;) {
    try {
      const i = s.disasm(p.va(a), fetch, cx.get(a, ctx));
      if (i.commits.length || cx.has(a)) cx.note(a, i.len, i.commits, ctx, (x) => p.toOff(x));
      out.push({ addr: a, bytes: p.read(a, i.len)!.slice(), text: `${i.mnemonic.padEnd(7)} ${high(p, i.body)}`.trimEnd(), note: note(a) });
      a += i.len;
    } catch {
      const b = p.read(a, Math.max(1, s.align));
      if (!b) break;
      out.push({ addr: a, bytes: b.slice(), text: `.byte   ${[...b].map((x) => '0x' + x.toString(16).padStart(2, '0')).join(', ')}`, note: '' });
      a += b.length;
    }
  }
  return out;
}
export function formatAsm(p: Program, lines: AsmLine[], bytes = false): string {
  return lines.map((l) => `${p.fmt(l.addr)}  ${bytes ? Buffer.from(l.bytes).toString('hex').padEnd(20) + ' ' : ''}${l.text}${l.note ? `   ; ${l.note}` : ''}`).join('\n');
}
/** P-code of a range. */
export function pcode(p: Program, start: number, opts: { count?: number; end?: number; thumb?: boolean; an?: Analysis | null } = {}): string {
  // Contexts known to the analysis (Thumb-2 IT blocks…): an isolated instruction is translated as in its block
  const s = Sleigh.get(p.arch.lang), ctx = s.context({ ...p.context, ...(opts.thumb ? { TMode: 1 } : {}) }), cx = opts.an?.contexts ?? new Contexts(s), out: string[] = [];
  const fetch = (x: bigint, n: number) => { const o = p.toOff(x); return o < 0 ? null : p.read(o, n); };
  for (let a = start, n = 0; n < (opts.count ?? 200) && a < (opts.end ?? Infinity); n++) {
    let l;
    try { l = s.lift(p.va(a), fetch, cx.get(a, ctx)); cx.note(a, l.len, l.commits, ctx, (x) => p.toOff(x)); } catch (e: any) { out.push(`${p.fmt(a)}  (${e.message})`); break; }
    out.push(`${p.fmt(a)}  ${l.mnemonic} ${high(p, l.body)}`, ...l.ops.map((o) => `    ${s.fmtOp(o)}`));
    a += l.len;
  }
  return out.join('\n');
}
