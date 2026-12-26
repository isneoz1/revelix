// What the toolchain writes in an object about the code it made. One container serves ARM (.ARM.attributes), RISC-V
// (.riscv.attributes) and the GNU tools (.gnu.attributes): the architecture, the ABI for floating point.
import type { Fp } from '../dynamic/floats.ts';

/** Attributes of the whole file, by vendor. */
export function buildAttributes(d: Uint8Array, le = true): Map<string, Map<number, number | string>> {
  const out = new Map<string, Map<number, number | string>>(), u32 = (o: number) => (le ? d[o] | d[o + 1] << 8 | d[o + 2] << 16 | d[o + 3] << 24 : d[o] << 24 | d[o + 1] << 16 | d[o + 2] << 8 | d[o + 3]) >>> 0;
  if (d[0] !== 0x41) return out; // 'A'
  for (let at = 1; at + 5 < d.length;) {
    const end = Math.min(d.length, at + Math.max(5, u32(at))); let o = at + 4, name = ''; while (o < end && d[o]) name += String.fromCharCode(d[o++]); o++;
    const into = out.get(name) ?? new Map<number, number | string>(); out.set(name, into);
    while (o + 5 <= end) {
      const tag = d[o], stop = Math.min(end, o + Math.max(5, u32(o + 1))); let p = o + 5;
      const uleb = () => { let v = 0, s = 0; while (p < stop) { const b = d[p++]; v += (b & 127) * 2 ** s; s += 7; if (b < 128) break; } return v; }, text = () => { const s = p; while (p < stop && d[p]) p++; return Buffer.from(d.subarray(s, p++)).toString('latin1'); };
      // 1: the whole file. The value of an odd tag is a text, that of an even one a number; ARM keeps numbers below 32, but for the names of the processor; 32 holds both
      if (tag === 1) while (p < stop) { const t = uleb(), v = t === 32 && name !== 'riscv' ? (uleb(), text()) : (name === 'aeabi' && t < 32 ? t === 4 || t === 5 : t & 1) ? text() : uleb(); if (!into.has(t)) into.set(t, v); }
      o = stop;
    }
    at = end;
  }
  return out;
}

/** Unit of floating point the ABI of an ELF file counts on, when the file says it. The objects of a library do not all say it
 *  (those written in assembly often do not): the first one that names a unit decides, else the first one that says there is none. */
export function floatAbi(machine: number, flags: number[], le: boolean, sections: (name: string) => Uint8Array[]): Fp | undefined {
  const each = [...new Set(flags)].map((f) => floatUnit(machine, f, le, sections)); return each.find((v) => v && v !== 'soft') ?? each.find((v) => v);
}
/** “long double” of a PowerPC file, when it says it: a pair of doubles, a double, quadruple precision. */
export function longDouble(machine: number, le: boolean, sections: (name: string) => Uint8Array[]): string | undefined {
  if (machine !== 20 && machine !== 21) return undefined; const l = sections('.gnu.attributes').map((d) => Number(buildAttributes(d, le).get('gnu')?.get(4) ?? 0) >> 2 & 3).filter(Boolean); return [undefined, 'ibm128', 'double', 'float16'][l[0] ?? 0];
}
function floatUnit(machine: number, flags: number, le: boolean, sections: (name: string) => Uint8Array[]): Fp | undefined {
  const value = (name: string, vendor: string, tag: number) => { const l = sections(name).flatMap((d) => { const m = buildAttributes(d, le).get(vendor); return m ? [Number(m.get(tag) ?? 0)] : []; }); return l.find((v) => v) ?? l[0]; };
  switch (machine) {
    case 40: { if (flags & 0x400) return 'double'; if (flags & 0x200) return 'soft'; const v = value('.ARM.attributes', 'aeabi', 28); return v === 1 ? 'double' : v === 0 ? 'soft' : undefined; }
    case 243: return (['soft', 'single', 'double', 'double'] as const)[flags >> 1 & 3];
    case 258: return ([undefined, 'soft', 'single', 'double'] as const)[flags & 7];
    case 8: { const v = sections('.MIPS.abiflags').map((d) => d[7]).find((x) => x) || value('.gnu.attributes', 'gnu', 4); return v === 3 ? 'soft' : v === 2 ? 'single' : v ? 'double' : undefined; }
    case 20: case 21: return ([undefined, 'double', 'soft', 'single'] as const)[(value('.gnu.attributes', 'gnu', 4) ?? 0) & 3];
    // SuperH: the machines with a unit for doubles; the others compute with calls. The assembler writes the simplest machine that has the instructions of the file
    case 42: { const m = flags & 0x1f; return m === 0 ? undefined : [8, 9, 11, 12, 13, 0x17, 0x18].includes(m) ? 'double' : 'soft'; }
    case 4: return flags & 0x0f && !(flags & 0x810000) && !(flags & 0x40) ? 'soft' : undefined;
    default: return undefined;
  }
}
