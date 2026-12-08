// Guessing the processor of raw code, to then open the binary with the right SLEIGH language.
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { guessCpu } from '../native/cpuguess.ts';

export const cpuTools: Tool[] = [
  {
    name: 'cpu_guess', group: 'triage', title: 'Guess the processor', desc: 'Raw code (firmware, memory dump, headerless code): most likely processor and endianness from the returns, prologues and characteristic calls of 25 architectures (ARM, Thumb, AArch64, MIPS, PowerPC, RISC-V, x86, SPARC, SuperH, 68000, AVR, MSP430, LoongArch, Xtensa, s390x…), beyond chance; language to pass to open.',
    input: { target: TARGET, offset: t.int('start of the area in the file', { def: 0, min: 0 }), size: t.int('bytes examined (0: up to the end, 64 MiB at most)', { def: 0, min: 0 }), top: t.int('candidates', { def: 5, min: 1, max: 30 }) },
    run: (a, c) => {
      const x = c.target(), end = a.size ? a.offset + a.size : x.data.length, b = x.data.subarray(a.offset, Math.min(end, a.offset + (64 << 20)));
      if (b.length < 64) throw new InputError('Area too short: at least 64 bytes of code are needed.');
      const g = guessCpu(b), top = g[0], second = g[1];
      if (!top || top.per_kib < 0.05) return { data: 'No recognizable code: compressed or encrypted data, or architecture not covered. Try another area (offset/size) or scan_embedded.' };
      const conf = top.per_kib >= 0.8 && (!second || top.score >= 2 * second.score) ? 'high' : top.per_kib >= 0.2 && (!second || top.score >= 1.3 * second.score) ? 'medium' : 'low';
      const rows = g.slice(0, a.top).map(({ id: _id, ...r }) => r);
      const tip = top.language ? `open path=${x.name} lang=${top.language} base=<load address>` : `${top.processor}: no built-in disassembler`;
      return { data: { zone: `0x${a.offset.toString(16)}–0x${(a.offset + b.length).toString(16)}`, confidence: conf, advice: tip, candidates: rows }, limits: conf === 'low' ? ['few patterns: the area may be outside the code, or a mix of code and data'] : [] };
    },
  },
];
