// Firmware tool: firmware-specific structures, recognized automatically or chosen (view) — ARM M-profile
// or RISC-V vector table, ESP-IDF NVS partition, Qualcomm MBN image, Apple Image4 container, bFLT executable.
import { readFileSync, existsSync } from 'node:fs';
import { t, InputError } from '../core/schema.ts';
import type { Tool } from '../core/registry.ts';
import { TARGET } from './def-session.ts';
import { armVectors, riscvVectors, espNvs, qcomMbn, img4, bflt, svdInterrupts, espImage, isEspImage, type ArmProfile } from '../formats/fwinfo.ts';
import { hex } from '../util/bin.ts';
import { blocks, cortexM, tableIn } from '../native/mcu.ts';

const VIEWS = ['auto', 'vectors', 'riscv', 'nvs', 'mbn', 'img4', 'bflt', 'esp'] as const;
const num = (s: string | undefined, what: string): number | undefined => {
  if (s === undefined || s === '') return undefined;
  const v = Number(String(s).replace(/_/g, ''));
  if (!Number.isFinite(v) || v < 0) throw new InputError(`${what}: number expected (decimal or 0x…), got “${s}”`);
  return v;
};
/**
 * Load base of an ARM table: the one where the most handlers fall inside the image (usual addresses of
 * flash memories: 0, 0x08000000 STM32, 0x10000000 RP2040, 0x00400000 ATSAM…, and the rounded Reset vector).
 */
function guessArmBase(b: Buffer, off: number): number {
  const words = Array.from({ length: Math.min(64, Math.floor((b.length - off) / 4)) }, (_, i) => b.readUInt32LE(off + 4 * i)).slice(1).filter((a) => a & 1);
  const reset = b.length >= off + 8 ? b.readUInt32LE(off + 4) & ~1 : 0;
  const cands = [0, 0x08000000, 0x10000000, 0x00400000, 0x00800000, 0x00080000, 0x1fff0000, 0x00010000, (reset & 0xfff00000) >>> 0, (reset & 0xffff0000) >>> 0];
  let best = 0, score = -1;
  for (const c of [...new Set(cands)]) { const s = words.filter((a) => (a & ~1) >= c && (a & ~1) < c + b.length).length; if (s > score) { score = s; best = c; } }
  return best;
}
const isNvs = (b: Buffer) => b.length >= 4096 && b.length % 4096 === 0 && [0xfffffffe, 0xfffffffc, 0xfffffff8].includes(b.readUInt32LE(0)) && (b[8] === 0xff || b[8] === 0xfe);
const isImg4 = (b: Buffer) => b[0] === 0x30 && /IMG4|IM4P|IM4M/.test(b.toString('latin1', 2, 16));

export const firmwareTools: Tool[] = [
  {
    name: 'firmware', group: 'firmware', title: 'Firmware structures',
    desc: 'Firmware-specific structures, recognized automatically: ARM M-profile vector table (initial stack, exceptions according to the v6-M to v8.1-M profile, external interrupts, Thumb bit, shared stubs; interrupt names taken from a CMSIS-SVD file) or RISC-V (mtvec slots: JAL, C.J, AUIPC+JALR); ESP-IDF NVS partition (pages, verified CRCs, namespaces, integers, strings, v1 and v2 blobs reassembled, encrypted pages reported); Qualcomm MBN v3, v5, v6, v7 image (hash segment: hash of each segment recomputed, certificate chains and OU fields); Apple Image4 container (IM4P: type, compression, encryption; IM4M: device, ECID, image hashes, certificates; IM4R); uClinux bFLT executable; ESP32/ESP8266 application or bootloader image (chip, segments and memory areas, checksum and SHA-256 verified, version, project and ESP-IDF of the application descriptor). Nothing is executed or decrypted.',
    input: {
      target: TARGET, view: t.oneOf(VIEWS, 'structure', { def: 'auto' }),
      base: t.str('load address of the image (vectors: otherwise inferred)'), offset: t.str('offset of the vector table in the file (0 by default)'),
      profile: t.oneOf(['auto', 'v6m', 'v7m', 'v8m-base', 'v8m-main'] as const, 'ARM M profile (exception names)', { def: 'auto' }),
      svd: t.str('CMSIS-SVD file: interrupt names'), slots: t.int('RISC-V slots read at most', { def: 64, min: 1, max: 4096 }),
    },
    run: (a, c) => {
      const x = c.target(), bl = blocks(x.data); let b: Buffer = x.data, at: number | undefined, first: number | undefined;
      // Intel HEX, S-Record, UF2, DfuSe: the decoded range that holds the vector table, at its own address
      if (bl) { const k = tableIn(bl.segs), s = bl.segs[k?.seg ?? 0]; b = Buffer.from(s.data.buffer, s.data.byteOffset, s.data.length); at = s.base; first = k?.off; } else if (a.view === 'auto' || a.view === 'vectors') first = cortexM(b)?.off;
      let view = a.view as (typeof VIEWS)[number];
      if (view === 'auto') view = b.toString('latin1', 0, 4) === 'bFLT' ? 'bflt' : isImg4(b) ? 'img4' : isNvs(b) ? 'nvs' : isEspImage(b) ? 'esp' : b.readUInt32BE(0) === 0x7f454c46 ? 'mbn' : 'vectors';
      const limits: string[] = [];
      try {
        switch (view) {
          case 'bflt': return { data: bflt(b), next: ['unpack', 'open'] };
          case 'esp': { const r = espImage(b); return { data: r, limits: r.anomalies, next: ['open', 'strings'] }; }
          case 'img4': return { data: img4(b), next: ['unpack', 'decode'] };
          case 'mbn': return { data: qcomMbn(b), next: ['inspect', 'functions'] };
          case 'nvs': { const r = espNvs(b); return { data: r, limits: r.anomalies, next: ['secrets', 'iocs'] }; }
          case 'riscv': case 'vectors': {
            const off = num(a.offset, 'offset') ?? first ?? 0, given = num(a.base, 'base') ?? at;
            const base = given ?? (x.isNative && x.program.imageBase ? x.program.imageBase : view === 'riscv' ? 0 : guessArmBase(b, off));
            if (given === undefined) limits.push(`load base ${hex(base)} ${x.isNative && x.program.imageBase ? 'taken from the open target' : 'assumed from the handler addresses'} (base= to force it)`);
            if (view === 'riscv') { const r = riscvVectors(b, { base, offset: off, slots: a.slots }); return { data: r, limits: [...limits, ...r.anomalies], next: ['open', 'cpu_guess'] }; }
            let names: Map<number, string> | undefined;
            if (a.svd) { const f = c.session.path(a.svd); if (!existsSync(f)) throw new InputError(`SVD file not found: ${f}`); const sv = svdInterrupts(readFileSync(f, 'utf8')); names = sv; if (!sv.size) limits.push('SVD file without any declared interrupt'); if (sv.skipped) limits.push(`${sv.skipped} interrupts of the SVD file beyond the first 200,000 not read`); }
            const r = armVectors(b, { base, offset: off, profile: a.profile as ArmProfile | 'auto', irqNames: names });
            return { data: r, limits: [...limits, ...r.anomalies], next: [`open lang=ARM:LE:32:Cortex base=${hex(base)}`, 'cpu_guess'] };
          }
        }
      } catch (e: any) { if (e instanceof InputError) throw e; throw new InputError(`${view}: ${e.message}`); }
      return { data: 'structure not recognized' };
    },
  },
];
