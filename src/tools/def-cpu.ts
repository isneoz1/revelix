// Raw code: the processor, the load address and the entry point, then the exact command that opens it.
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { guessCpu } from '../native/cpuguess.ts';
import { cpuByCalls, loadBases } from '../native/loadbase.ts';
import { blocks, foreign, fromBlocks, tableIn } from '../native/mcu.ts';
import { avrVariant, fitCpu, type Fit } from '../native/flowtest.ts';
import { codeParts } from '../native/riscvvariant.ts';
import { rawVariant } from '../native/variants.ts';
import { plural } from '../util/cut.ts';

const X = (n: number) => '0x' + n.toString(16);
/** U-Boot header (ih_arch) → SLEIGH language. */
const UBOOT: Record<number, string> = { 2: 'ARM:LE:32:v8', 3: 'x86:LE:32:default', 5: 'MIPS:BE:32:default', 6: 'MIPS:BE:64:default', 7: 'PowerPC:BE:32:default', 9: 'SuperH4:LE:32:default', 10: 'sparc:BE:32:V8', 12: '68000:BE:32:default', 22: 'AARCH64:LE:64:v8A', 24: 'x86:LE:64:default', 25: 'Xtensa:LE:32:default', 26: 'RISCV:LE:64:default', 28: 'Loongarch:LE:64:lp64d' };
/** Cortex-M code is all Thumb: the variant that knows its registers and instructions. */
const variant = (lang: string, vec: boolean) => (vec && /^ARM:LE:32/.test(lang) ? 'ARM:LE:32:Cortex' : lang);

export const cpuTools: Tool[] = [
  {
    name: 'cpu_guess', group: 'triage', title: 'Guess the processor', desc: 'Raw code (firmware, memory dump, headerless code): processor and endianness from two independent clues, the returns, prologues and calls typical of 25 architectures, and the code itself followed from its start under 26 processors (only the right one holds together: AVR, 8051, MSP430, PIC, Z80, HC08, HCS12… are told apart this way). Then the load address (vector table, dynamic table left by the linker, addresses of the texts) and the exact command that opens the file. Intel HEX, S-Record, UF2, DfuSe and TI-TXT are decoded first; a U-Boot header is read.',
    input: { target: TARGET, offset: t.int('start of the area in the file', { def: 0, min: 0 }), size: t.int('bytes examined (0: up to the end, 64 MiB at most)', { def: 0, min: 0 }), top: t.int('candidates', { def: 5, min: 1, max: 30 }) },
    run: (a, c) => {
      const x = c.target(), limits: string[] = [], bl = blocks(x.data), head: any = {}; let data: Buffer = x.data, known: number | undefined, start = a.offset;
      if (bl) {
        const big = bl.segs.reduce((p, q) => (q.data.length > p.data.length ? q : p)); data = Buffer.from(big.data.buffer, big.data.byteOffset, big.data.length); known = big.base;
        head.image = `${bl.kind}: ${plural(bl.segs.length, 'range')} (${bl.segs.slice(0, 8).map((s) => `${X(s.base)}–${X(s.base + s.data.length)}`).join(', ')}${bl.segs.length > 8 ? '…' : ''}), the largest examined`; limits.push(...bl.notes);
      } else if (x.data.length > 64 && x.data.readUInt32BE(0) === 0x27051956) {
        const packed = x.data[31], l = UBOOT[x.data[29]]; head.header = { format: 'U-Boot image', processor: l ?? `number ${x.data[29]}`, load: X(x.data.readUInt32BE(16)), entry: X(x.data.readUInt32BE(20)), compressed: packed ? 'yes' : 'no' };
        if (packed) return { data: { ...head, advice: `unpack action=open, then open with lang=${l ?? '…'} base=${X(x.data.readUInt32BE(16))}` }, next: ['unpack action=open'] };
        if (!a.offset) { start = 64; known = x.data.readUInt32BE(16) - 64; }
      }
      const end = a.size ? start + a.size : data.length, b = data.subarray(start, Math.min(end, start + (64 << 20)));
      if (b.length < 64) throw new InputError('Area too short: at least 64 bytes of code are needed.');
      // What the image says by itself: family, vector table, places of its configuration words
      const im = bl && !a.offset && !a.size ? fromBlocks(x.data) : null, odd = foreign(bl ? bl.segs : [{ base: 0x8000, data: b }]);
      if (odd && !im) return { data: { ...head, confidence: 'high', processor: odd, advice: 'no built-in disassembler for this processor: strings, scan_embedded and hexdump still apply' }, limits, next: ['strings', 'scan_embedded'] };
      // The code followed from where each processor starts. A dump without address is tried at 0 and at the top of the first 64 KiB
      const g = guessCpu(b), top = g[0], second = g[1], counted = !top ? 'none' : top.per_kib >= 0.8 && top.patterns >= 12 && (!second || top.score >= 2 * second.score) ? 'high' : top.per_kib >= 0.2 && top.patterns >= 6 && (!second || top.score >= 1.3 * second.score) ? 'medium' : 'low';
      // Many typical patterns, twice those of any other processor (32 and 64 bits share many): this one alone is followed. Two
      // bytes make most of those of RISC-V, which other processors can write too: its code has to look like code
      const cpu = (y?: { language: string }) => y?.language.split(':')[0], rival = g.find((y) => cpu(y) !== cpu(top)), decided = !!top?.language && top.per_kib >= 0.8 && top.patterns >= 60 && (!rival || top.score >= 2 * rival.score) && (!second || top.score >= 1.3 * second.score) && (/^RISCV/.test(top!.language) ? codeParts(b, /:64:/.test(top!.language)).reduce((n, y) => n + y.length, 0) > b.length / 5 : !/^(TI_|8051|z80|65|HC|68|PIC|M16C)/.test(top!.language));
      const small = b.length <= 1 << 20 || !!bl, whole = bl ? bl.segs : [{ base: known ?? 0, data: b as Uint8Array }], fits: Fit[] = small ? fitCpu(whole, bl?.entry !== undefined ? bl.entry : undefined, decided ? top!.language : undefined) : [];
      if (small && !decided && !bl && known === undefined && b.length <= 0x10000) for (const y of fitCpu([{ base: 0x10000 - b.length, data: b }])) { const old = fits.find((z) => z.lang === y.lang); if (!old) fits.push(y); else if (y.test.proof > old.test.proof * 1.2) fits[fits.indexOf(old)] = y; }
      fits.sort((p, q) => q.test.proof - p.test.proof);
      const f0 = fits[0], walked = !!f0 && (!fits[1] || f0.test.proof > 1.5 * fits[1].test.proof || fits[1].lang.slice(0, 9) === f0.lang.slice(0, 9));
      if ((!top || top.per_kib < 0.05) && !f0 && !im && (b.length > 1 << 20 || !cpuByCalls(b).length)) return { data: 'No recognizable code: compressed or encrypted data, or architecture not covered. Try another area (offset/size) or scan_embedded.', limits };

      const rows = g.slice(0, a.top).map(({ id: _id, ...r }) => r), follow = fits.slice(0, a.top).map((y) => ({ processor: y.name, language: y.lang, from: X(y.entry), instructions: y.test.insns, inconsistent: y.test.bad + y.test.outside + y.test.clash, functions_called: y.test.calls - y.test.again, called_again: y.test.again }));
      // Both clues rarely disagree; the walk decides on small images, where typical patterns are few
      const byWalk = walked && (!top?.language || counted !== 'high' || b.length < 0x8000);
      // Nothing known of the start: where the absolute calls land tells the processor and the address together
      const call = im || byWalk || known !== undefined || b.length > 1 << 20 || decided ? undefined : cpuByCalls(b)[0];
      const lang0 = im?.lang ?? call?.lang ?? (byWalk ? f0.name === 'AVR' ? avrVariant(whole, [f0.entry]).lang : f0.lang : top?.language);
      const conf = im || byWalk ? 'high' : call ? (call.hits >= 12 ? 'high' : 'medium') : counted === 'none' ? 'low' : counted;
      if (conf === 'low') limits.push('few patterns, or two processors close to each other: the area may be outside the code, or a mix of code and data');
      if (!lang0) return { data: { zone: `${X(start)}–${X(start + b.length)}`, ...head, confidence: conf, advice: `${top!.processor}: no built-in disassembler`, candidates: rows }, limits };
      // Where the whole image goes, not only the area examined
      // Code whose calls are relative holds together at any address: having followed it from 0 does not place it
      const anywhere = /^(RISCV|ARM|AARCH64|PowerPC|MIPS|Loongarch|Xtensa|SuperH|sparc|x86|68000)/.test(lang0), placed = byWalk && !im ? f0.entry : undefined; let use = lang0, bases = known === undefined && (placed === undefined || anywhere) ? loadBases(x.data, lang0) : [];
      if (placed !== undefined && bases[0] && bases[0].entry === undefined && placed < x.data.length) bases[0].entry = bases[0].base + placed;
      // Large MSP430 programs call with 20-bit addresses
      if (!bases.length && known === undefined && placed === undefined && lang0 === 'TI_MSP430:LE:16:default') { bases = loadBases(x.data, 'TI_MSP430X:LE:32:default'); if (bases.length) use = 'TI_MSP430X:LE:32:default'; }
      const own = rawVariant(use, bl ? bl.segs.map((s) => s.data) : [b]); if (own) limits.push(...own.notes);
      const tab = bl ? tableIn(bl.segs) : null, vec = !!tab || bases.some((y) => y.clue === 'vector table'), lang = own?.lang ?? variant(use, vec), at = known ?? bases[0]?.base ?? (placed !== undefined ? (b.length <= 0x10000 && placed >= 0x10000 - b.length && placed >= 0x1000 ? 0x10000 - b.length : 0) : undefined);
      if (at !== undefined && known === undefined && anywhere && placed !== undefined && !bases.length) limits.push('load address not found: the code works at any address, and nothing in it says which one; 0 is given for lack of anything better');
      if (at === undefined) limits.push('load address not found: no vector table, no dynamic table, and no base makes the addresses of the code fall on its texts or on the start of its functions');
      const open = x.isNative ? `already opened as ${x.program.arch.lang} at ${x.program.fmt(x.program.imageBase)}` : `open path=${x.name} lang=${lang}${bl ? '' : ` base=${at === undefined ? '<load address>' : X(at)}`}${!bl && bases[0]?.entry !== undefined ? ` entry=${X(bases[0].entry)}` : ''}`;
      return {
        data: {
          zone: `${X(start)}–${X(start + b.length)}`, ...head, confidence: conf, ...(im ? { processor: lang, known_by: im.notes?.[0] } : byWalk ? { processor: f0.name, known_by: `${f0.test.insns} instructions followed from ${X(f0.entry)}, ${f0.test.bad + f0.test.outside + f0.test.clash} inconsistent` } : call ? { processor: call.name, known_by: `${call.hits} of the ${call.targets} functions called start right behind the end of another one when the image is at ${X(call.base)} (${call.second} at best elsewhere)` } : {}), advice: open,
          ...(rows.length ? { candidates: rows } : {}), ...(follow.length ? { code_followed: follow } : {}),
          ...(bases.length ? { load_address: bases.map((y) => ({ base: X(y.base), clue: y.clue, confidence: y.sure >= 0.9 ? 'high' : y.sure >= 0.65 ? 'medium' : 'low', detail: y.detail })) } : {}), ...(tab ? { vector_table: `Cortex-M, at ${X(bl!.segs[tab.seg].base + tab.off)}` } : {}),
        }, limits, next: x.isNative ? ['functions', 'hardware'] : [open],
      };
    },
  },
];
