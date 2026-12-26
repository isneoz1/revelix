// PowerPC processors do not all have the same instructions: conditional moves, the signal units of the e500 and the
// vectors of the others share their codes. The variant comes from the note left by the assembler, else from the code.
// What the usual grammars lack (VSX, the vectors and integer instructions of the POWER7 and later) is read through the
// Power ISA 3.0 grammar instruction by instruction (Sleigh.other), so they stay the choice whenever they fit. The
// decompiler engine has no such second grammar: 64-bit big-endian code that uses those instructions gets the Power ISA
// grammar itself, whose registers lie where the usual one has them (32-bit code keeps its grammar: the Power ISA one
// computes 64-bit carries and CR0 there).

/** Extended opcodes (bits 1–10) of opcode 31 that the Power ISA grammar reads and the usual ones do not: lbarx, lharx,
 *  stbcx., sthcx., popcntw, popcntd, cmpb, ldbrx, stdbrx, the VSX loads and stores, the moves between VSX and general registers. */
const ISA31 = new Set([52, 116, 694, 726, 378, 506, 508, 532, 660, 844, 972, 780, 908, 588, 716, 332, 12, 76, 140, 524, 652, 51, 115, 179, 211, 243]);

/** What the assembler says the program uses (section .PPC.EMB.apuinfo): identifiers of the instruction groups. */
function apuInfo(note: Uint8Array | undefined, le: boolean): Set<number> {
  const out = new Set<number>(); if (!note || note.length < 20) return out;
  const v = new DataView(note.buffer, note.byteOffset, note.length), name = v.getUint32(0, le), size = v.getUint32(4, le), from = 12 + Math.ceil(name / 4) * 4;
  for (let i = 0; i + 4 <= size && from + i + 4 <= note.length; i += 4) out.add(v.getUint32(from + i, le) >>> 16);
  return out;
}

/** Variant of the processor to use instead of the usual one, or null when that one reads the code. */
export function ppcVariant(code: Uint8Array[], le: boolean, bits: 32 | 64, notes: Uint8Array[] = []): string | null {
  const apu = new Set(notes.flatMap((n) => [...apuInfo(n, le)])), E = le ? 'LE' : 'BE'; let isel = 0, spe = 0, vec = 0, mem = 0, macs = 0, isa = 0, total = 0;
  if (apu.has(0x104)) return `PowerPC:${E}:64:VLE-32addr`;
  for (const d of code) {
    const v = new DataView(d.buffer, d.byteOffset, d.length), n = Math.min(d.length & ~3, 4 << 20); total += n / 4;
    for (let i = 0; i < n; i += 4) {
      const w = v.getUint32(i, le), op = w >>> 26, x = w & 0x7ff;
      if (op === 31) { if ((w & 0x3f) === 0x1e) isel++; else if ((x & 1) === 0 && [14, 78, 206, 462, 718, 974, 12, 76, 142, 270].includes(x)) mem++; if (ISA31.has(x >>> 1)) isa++; }
      // VSX (60), and the DQ and DS forms of the Power ISA 2.05 and 3.0 (57: lfdp, lxsd, lxssp; 61: stfdp, lxv, stxv, stxsd, stxssp)
      else if (op === 60 || op === 57 || op === 61) isa++;
      // SPE and its floating point sit between 0x200 and 0x37f; the vectors use that range for few forms, the 4xx for its multiply-accumulate
      else if (op === 4) { if (x >= 0x200 && x < 0x380) spe++; else vec++; if ([0x10, 0x18, 0x50, 0x58, 0x110, 0x118, 0x150, 0x158, 0x28, 0x2c, 0x68, 0x6c].includes(x & 0x3fe)) macs++; }
    }
  }
  const often = (n: number) => n >= 3 && n > total / 20000;
  if (bits === 64) return (often(isel) || often(isa)) && !le ? 'PowerPC:BE:64:A2ALT' : null;
  if (apu.has(0x100) || apu.has(0x101)) return `PowerPC:${E}:32:e500`;
  if (often(spe) && spe > vec * 3 && !mem) return `PowerPC:${E}:32:e500`;
  if (!often(isel) && !apu.has(0x40)) return null;
  // Vectors as well: the usual grammar keeps them and reads isel through the Power ISA one; the 64-bit grammar with 32-bit
  // addresses would give this 32-bit code the carries and CR0 of 64-bit results
  if (vec > 20 && mem > 20) return null;
  return macs > vec / 2 && macs > 3 ? null : `PowerPC:${E}:32:e500mc`;
}
