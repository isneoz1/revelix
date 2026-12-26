// Emulation, patching, assembly and constraints: nothing runs on the machine, the original is never modified.
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import type { Target } from '../core/session.ts';
import { Emulator } from '../dynamic/emulator.ts';
import { Analysis } from '../native/analyze.ts';
import { disassemble, formatAsm } from '../native/disasm.ts';
import { hexdump, parsePattern } from '../util/bin.ts';
import { peChecksum } from '../formats/pe.ts';
import { assembleX86, assembleA64, invertJump } from '../native/assemble.ts';
import { solveSmt, proveEqual } from '../native/solver.ts';
import { writeNew } from '../util/write.ts';
import { plural } from '../util/cut.ts';

const big = (s: string): bigint => { try { const u = s.trim(); return u.startsWith('-') ? BigInt.asUintN(64, -BigInt(u.slice(1))) : BigInt(u); } catch { throw new InputError(`Invalid number: ${s}`); } };
/** Argument: number, address or name, str:text, wstr:text, hex:bytes, buf:size. */
function argument(x: Target, e: Emulator, s: string, buffers: { name: string; addr: number; size: number }[]): bigint {
  // alloc gives the address the program sees; on processors with a separate data memory it lives elsewhere in the emulator
  const put = (b: Uint8Array, n = b.length) => { const a = e.alloc(n + 16); e.writeBytes(e.dataAt(a), b); buffers.push({ name: s.length > 40 ? s.slice(0, 37) + '…' : s, addr: e.dataAt(a), size: n }); return x.program.va(a); };
  if (s.startsWith('str:')) return put(Uint8Array.from([...Buffer.from(s.slice(4), 'utf8'), 0]));
  if (s.startsWith('wstr:')) return put(Uint8Array.from([...Buffer.from(s.slice(5), 'utf16le'), 0, 0]));
  if (s.startsWith('hex:')) return put(Buffer.from(s.slice(4).replace(/\s/g, ''), 'hex'));
  if (s.startsWith('buf:')) { const n = Number(s.slice(4)); if (!(n > 0 && n <= 1 << 24)) throw new InputError('buf: size from 1 byte to 16 MiB.'); return put(new Uint8Array(n)); }
  if (/^-?(0x[0-9a-f]+|\d+)$/i.test(s)) return big(s);
  if (s.startsWith('&') || s.startsWith('@')) return x.program.va(x.addr(s.slice(1)));
  return x.program.va(x.addr(s));
}

export const dynamicTools: Tool[] = [
  {
    name: 'emulate', group: 'dynamic', title: 'Emulate a function', core: true, desc: 'Runs a function in an isolated emulator (any processor, without launching the binary): decrypt strings, check a computation. Arguments: 42, 0x10, str:text, wstr:text, hex:0102, buf:64, or a name/address. Common imports simulated (malloc, memcpy, strlen, printf…).',
    input: { target: TARGET, func: t.req('starting function or address', { alias: ['at', 'address'] }), args: t.strs('arguments'), regs: t.strs('registers, e.g. “RAX=5”'), mem: t.strs('memory to write, e.g. “0x404000=hex:0102”; data:0x100 names the data memory of AVR, 8051, PIC and other processors with a separate one'), until: t.str('stop address (instead of the return)'), read: t.strs('areas to read back at the end, e.g. “0x404000:32” or “data:0x100:16”'), steps: t.int('maximum number of instructions', { def: 2_000_000, max: 100_000_000 }), trace: t.int('traced instructions', { def: 0, max: 20_000 }) },
    run: (a, c) => {
      // The registers the program sets once (global pointer, table of contents, small data) come from the analysis
      const x = c.target(), p = x.program, at = x.addr(a.func), e = new Emulator(p, (x.analyzed ? x.analysis : new Analysis(p)).tracked({ addr: at })), buffers: { name: string; addr: number; size: number }[] = [];
      const place = (q: string) => (/^data:/i.test(q.trim()) ? e.dataAt(Number(q.trim().slice(5))) : /^(0x[0-9a-f]+|\d+)$/i.test(q.trim()) ? p.toOff(BigInt(q.trim())) : x.addr(q));
      for (const m of a.mem ?? []) { const k = m.indexOf('='); if (k < 0) throw new InputError(`mem: expected form address=value (${m})`); const ad = place(m.slice(0, k)), v = m.slice(k + 1); const b = v.startsWith('hex:') ? Buffer.from(v.slice(4).replace(/\s/g, ''), 'hex') : v.startsWith('str:') ? Buffer.from(v.slice(4) + '\0') : null; e.map(ad, b?.length ?? 8); if (b) e.writeBytes(ad, b); else e.store(ad, p.psize, big(v)); }
      const args = (a.args ?? []).map((s: string) => argument(x, e, s, buffers));
      for (const r of a.regs ?? []) { const [n, v] = r.split('='); if (!v) throw new InputError(`regs: expected form NAME=value (${r})`); try { e.setReg(n.trim(), argument(x, e, v.trim(), buffers)); } catch (q: any) { throw new InputError(q.message); } }
      if (args.length > e.conv.ints.length && !e.conv.stackArg && !e.conv.ints.length) throw new InputError('Unknown calling convention for this processor: pass the values through regs.');
      const until = a.until ? x.addr(a.until) : undefined, r = e.call(p.arch.cpu === 'arm' && x.analyzed && x.analysis.isThumb(at) ? at + 0 : at, args, { maxSteps: a.steps, trace: a.trace, until, signal: c.signal });
      const bits = p.psize * 8, show = (ad: number, n: number) => { const b = e.readBytes(ad, Math.min(n, 4096)), z = b.indexOf(0), txt = Buffer.from(b.subarray(0, z < 0 ? b.length : z)).toString('utf8'); return `${hexdump(b, p.va(ad))}${/^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]{2,}$/.test(txt) ? `\n  text: ${JSON.stringify(txt)}` : ''}`; };
      const lines = [`stop: ${r.stop}`, `instructions: ${r.steps}`, `${e.conv.ret || 'return'} = 0x${r.ret.toString(16)} (${BigInt.asIntN(bits, r.ret)})`];
      const other = [...new Set([...(e.conv.ptr ? [e.conv.ptr] : []), ...e.conv.also])].flatMap((n) => { try { return [`${n}=0x${e.reg(n).toString(16)}`]; } catch { return []; } });
      if (other.length) lines.push(`other registers that can hold a result: ${other.slice(0, 6).join(', ')}`);
      if (e.started) lines.push(`called with the processor's own instruction: ${e.started}`);
      if (r.cpu) lines.push(`processor described to cpuid/cpucfg: ${r.cpu}`);
      const ra = p.toOff(r.ret);
      if (ra > 0xfff) { try { const s = e.cstr(ra, 400); if (s.length > 2 && /^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]+$/.test(s)) lines.push(`  text pointed to by the return value: ${JSON.stringify(s)}`); } catch { /* not a pointer */ } }
      for (const b of buffers) lines.push(`\n${b.name} @ ${p.fmt(b.addr)} after execution:\n${show(b.addr, b.size)}`);
      for (const z of a.read ?? []) { const k = z.lastIndexOf(':'), q = k > 0 && /^\d+$/.test(z.slice(k + 1)) ? z.slice(0, k) : z, n = q === z ? 64 : Number(z.slice(k + 1)); lines.push(`\n${z} :\n${show(place(q), n || 64)}`); }
      if (r.out) lines.push(`\nsimulated output:\n${r.out}`);
      if (r.calls.length) lines.push(`\nexternal calls (${r.calls.length}):\n${r.calls.slice(0, 120).map((s) => '  ' + s).join('\n')}${r.calls.length > 120 ? `\n  … ${r.calls.length - 120} more` : ''}`);
      if (r.trace.length) lines.push(`\ntrace :\n${r.trace.join('\n')}`);
      const limits = [
        ...(r.unknown.length ? [`simulated as 0 (unknown behavior): ${r.unknown.slice(0, 20).join(', ')}${r.unknown.length > 20 ? ` and ${r.unknown.length - 20} more` : ''}`] : []),
        ...(r.guesses.length ? [`taken for granted: ${r.guesses.slice(0, 8).join('; ')}${r.guesses.length > 8 ? ` and ${r.guesses.length - 8} more` : ''}`] : []),
        ...(r.rough.length ? [`given exactly where the processor only approximates: ${r.rough.join(', ')}`] : []),
        ...(r.blank.length ? [`${plural(r.blank.length, 'memory place')} read before anything was written there, taken as zero: ${r.blank.slice(0, 8).map((b) => e.name(b)).join(', ')}${r.blank.length > 8 ? '…' : ''}`] : []),
      ];
      return { text: lines.join('\n'), limits };
    },
  },
  {
    name: 'assemble', group: 'patch', title: 'Assembler', desc: 'Translates assembly into bytes (x86, x86-64, ARM64) and checks the result by disassembling it.',
    input: { target: TARGET, code: t.req('instructions, separated by line breaks or “;”'), at: t.str('address (relative jumps)'), arch: t.oneOf(['auto', 'x64', 'x86', 'arm64'] as const, 'processor', { def: 'auto' }) },
    run: (a, c) => {
      let cpu = a.arch as string, base = 0n;
      if (cpu === 'auto' || a.at) { const x = c.target(); if (cpu === 'auto') cpu = x.program.arch.cpu; if (a.at) base = x.program.va(x.addr(a.at)); }
      try { const r = cpu === 'arm64' ? assembleA64(a.code, base) : cpu === 'x64' || cpu === 'x86' ? assembleX86(a.code, cpu === 'x64' ? 64 : 32, base) : null; if (!r) throw new Error(`No assembler available for ${cpu}: give the bytes to patch directly.`); return { data: { bytes: r.bytes.toString('hex'), size: r.bytes.length, instructions: r.lines.map((l) => `${l.hex.padEnd(22)} ${l.text}`) } }; } catch (e: any) { throw new InputError(e.message); }
    },
  },
  {
    name: 'patch', group: 'patch', title: 'Patch a copy', writes: true, desc: 'Writes a patched COPY of the file (the original stays intact): bytes, assembly, nop, jump inversion, constant return, text. Fixes the PE checksum and reports broken signatures.',
    input: { target: TARGET, out: t.req('output file (must not exist)'), edits: t.arr(t.obj({ at: t.req('address, name, file:0x… or pattern:48 8b ??'), hex: t.str('bytes'), asm: t.str('assembly'), nop: t.int('number of bytes to neutralize (0 = the instruction)'), invert: t.bool('invert the conditional jump'), ret: t.str('replace the start of the function with “return this value”'), text: t.str('text (padded with zeros up to the size of the old one)') }, 'modification'), 'modifications', { req: true }) },
    run: (a, c) => {
      const x = c.target(), p = x.isNative ? x.program : null, data = Buffer.from(x.data), log: any[] = [];
      c.session.need('write', 'writing a patched copy');
      const out = c.session.path(a.out);
      if (existsSync(out)) throw new InputError(`“${out}” already exists.`);
      for (const e of a.edits) {
        let off: number, ad = -1;
        if (/^pattern:/i.test(e.at)) { const q = parsePattern(e.at.slice(8)), hits: number[] = []; for (let i = 0; hits.length < 2 && i + q.bytes.length <= data.length; i++) { let k = 0; while (k < q.bytes.length && (data[i + k] & q.mask[k]) === q.bytes[k]) k++; if (k === q.bytes.length) hits.push(i); } if (hits.length !== 1) throw new InputError(hits.length ? `The pattern appears several times: ${e.at}` : `Pattern not found: ${e.at}`); off = hits[0]; if (p) ad = p.fromFileOff(off); }
        else if (!p || /^(file|off):/i.test(e.at)) { off = Number(String(e.at).replace(/^\w+:/, '')); if (p) ad = p.fromFileOff(off); }
        else { ad = x.addr(e.at); off = p.fileOff(ad); }
        if (!(off >= 0 && off < data.length)) throw new InputError(`Address missing from the file: ${e.at}`);
        let b: Buffer;
        const cpu = p?.arch.cpu ?? '', insn = () => { const l = disassemble(p!, null, ad, { count: 1, thumb: p!.thumb.has(ad) })[0]; if (!l) throw new InputError(`No instruction at ${e.at}`); return l; };
        try {
          if (e.hex) b = Buffer.from(e.hex.replace(/\s|0x/g, ''), 'hex');
          else if (e.asm) b = cpu === 'arm64' ? assembleA64(e.asm, p!.va(ad)).bytes : assembleX86(e.asm, cpu === 'x64' ? 64 : 32, p ? p.va(ad) : 0n).bytes;
          else if (e.nop !== undefined) { let n = e.nop || insn().bytes.length; const nopOf = cpu === 'arm64' ? '1f2003d5' : cpu === 'arm' ? (p!.thumb.has(ad) ? '00bf' : '00f020e3') : cpu === 'x64' || cpu === 'x86' || cpu === 'x16' ? '90' : /^MIPS/.test(p?.arch.lang ?? '') ? '00000000' : /^PowerPC/.test(p?.arch.lang ?? '') ? (p!.arch.le ? '00000060' : '60000000') : /^RISCV/.test(p?.arch.lang ?? '') ? '13000000' : ''; if (!nopOf) throw new Error('Unknown null instruction for this processor: give hex.'); const u = Buffer.from(nopOf, 'hex'); n = Math.ceil(n / u.length) * u.length; b = Buffer.concat(Array.from({ length: n / u.length }, () => u)); }
          else if (e.invert) b = invertJump(cpu, Buffer.from(insn().bytes));
          else if (e.ret !== undefined) { const v = big(e.ret); b = cpu === 'x64' ? assembleX86(v === 0n ? 'xor eax, eax; ret' : `mov rax, 0x${BigInt.asUintN(64, v).toString(16)}; ret`, 64, 0n).bytes : cpu === 'x86' ? assembleX86(v === 0n ? 'xor eax, eax; ret' : `mov eax, 0x${BigInt.asUintN(32, v).toString(16)}; ret`, 32, 0n).bytes : cpu === 'arm64' ? assembleA64(`mov x0, #${BigInt.asUintN(16, v)}; ret`, 0n).bytes : (() => { throw new Error('ret: x86, x86-64 and ARM64 only.'); })(); if (cpu === 'arm64' && (v < 0n || v > 65535n)) throw new Error('ret: value from 0 to 65535 on ARM64.'); if (p?.pe && cpu === 'x86') log.push({ note: '32-bit x86: check that the function is cdecl (otherwise the stack must be cleaned by “ret n”).' }); }
          else if (e.text !== undefined) { const old = data.indexOf(0, off) - off, n = Buffer.from(e.text, 'utf8'); if (n.length > Math.max(old, 0)) throw new Error(`Text too long: ${plural(n.length, 'byte')} for ${old} available.`); b = Buffer.alloc(old); n.copy(b); }
          else throw new Error('Give hex, asm, nop, invert, ret or text.');
        } catch (q: any) { throw new InputError(q.message); }
        if (!b.length || off + b.length > data.length) throw new InputError(`Empty patch or outside the file: ${e.at}`);
        const before = data.toString('hex', off, off + Math.min(b.length, 24));
        b.copy(data, off);
        log.push({ address: ad >= 0 && p ? p.fmt(ad) : '', offset: '0x' + off.toString(16), before: before, after: b.toString('hex', 0, 24), bytes: b.length });
      }
      const notes: string[] = [];
      if (p?.pe) { if (p.pe.checksum) { const o = data.readUInt32LE(0x3c) + 88; data.writeUInt32LE(0, o); data.writeUInt32LE(peChecksum(data), o); notes.push('PE checksum recomputed'); } if (p.pe.dirs[4]?.rva) notes.push('the Authenticode signature will no longer be valid'); }
      if (p?.macho?.codeSign) notes.push('the Mach-O signature is broken: re-sign (codesign -f -s -) for macOS');
      writeNew(out, data);
      return { data: { file: out, modifications: log, notes: notes }, next: ['open', 'diff'] };
    },
  },
  {
    name: 'solve', group: 'dynamic', title: 'Constraints (Z3)', desc: 'Embedded Z3 solver: proves that two C expressions are equivalent (MBA, opaque predicates) or solves an SMT-LIB2 script.',
    input: { left: t.str('C expression, e.g. “(x ^ y) + 2*(x & y)”'), right: t.str('second expression, e.g. “x + y”'), bits: t.int('width in bits', { def: 32, min: 1, max: 128 }), signed: t.bool('signed comparisons, divisions and right shifts', { def: false }), smt: t.str('complete SMT-LIB2 script'), timeout: t.int('seconds', { def: 30, max: 600 }) },
    run: async (a, c) => {
      try {
        if (a.smt) return { text: await solveSmt(a.smt, a.timeout * 1000, c.signal) };
        if (!a.left || !a.right) throw new Error('Give left and right, or smt.');
        return { data: await proveEqual(a.left, a.right, a.bits, a.signed, a.timeout * 1000, c.signal) };
      } catch (e: any) { throw new InputError(e.message); }
    },
  },
];
export { createRequire, formatAsm };
