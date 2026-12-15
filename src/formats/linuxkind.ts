// What surrounds a Linux kernel (bzImage, zImage, EFI zboot, Image, uImage), read from its header alone: identification only.
export interface Packed { kind: string; arch: string; release?: string; compression?: string; at?: number; size?: number; loading?: string }
const UARCH: Record<number, string> = { 2: 'arm', 3: 'x86', 4: 'ia64', 5: 'mips', 6: 'mips64', 7: 'ppc', 8: 's390', 9: 'sh', 10: 'sparc', 11: 'sparc64', 12: 'm68k', 15: 'nios2', 14: 'microblaze', 16: 'blackfin', 17: 'avr32', 20: 'nds32', 21: 'openrisc', 22: 'arm64', 23: 'arc', 24: 'x86_64', 25: 'xtensa', 26: 'riscv' };
/** What surrounds the kernel, without decompressing anything. Null when this is not a kernel image. */
export function kernelKind(b: Buffer): Packed | null {
  if (b.length < 0x260) return null;
  const a4 = (o: number) => b.toString('latin1', o, o + 4);
  if (a4(0x202) === 'HdrS' && b.readUInt16LE(0x1fe) === 0xaa55) {
    const ver = b.readUInt16LE(0x206), vp = b.readUInt16LE(0x20e), setup = ((b[0x1f1] || 4) + 1) * 512, r = vp && vp + 0x200 < b.length ? b.toString('latin1', vp + 0x200, vp + 0x300).split('\0')[0] : '', x64 = ver >= 0x20c && (b.readUInt16LE(0x236) & 1) === 1;
    const at = ver >= 0x208 ? setup + b.readUInt32LE(0x248) : undefined, size = ver >= 0x208 ? b.readUInt32LE(0x24c) : undefined;
    return { kind: `x86 ${b[0x211] & 1 ? 'bzImage' : 'zImage'} (boot protocol ${ver >> 8}.${String(ver & 255).padStart(2, '0')}${b.toString('latin1', 0, 2) === 'MZ' ? ', EFI stub' : ''})`, arch: x64 ? 'x86_64' : 'x86', release: /^\d/.test(r) ? r.split(' ')[0] : undefined, at, size };
  }
  if (b.readUInt16LE(0) === 0x5a4d && a4(4) === 'zimg') {
    const at = b.readUInt32LE(8), size = b.readUInt32LE(12), comp = b.toString('latin1', 24, 56).split('\0')[0], pe = b.readUInt32LE(0x3c), mc = pe + 6 < b.length ? b.readUInt16LE(pe + 4) : 0;
    return { kind: 'EFI zboot image (compressed kernel with its EFI stub)', arch: ({ 0xaa64: 'arm64', 0x5064: 'riscv64', 0x5032: 'riscv32', 0x6264: 'loongarch64', 0x6232: 'loongarch32', 0x8664: 'x86_64', 0x1c2: 'arm' } as Record<number, string>)[mc] ?? `machine 0x${mc.toString(16)}`, at, size, compression: comp.replace(/ .*/, '') };
  }
  if (a4(0x38) === 'ARMd') { const fl = b.readUInt32LE(24); return { kind: `ARM64 Image${b.readUInt16LE(0) === 0x5a4d ? ' (EFI stub)' : ''}`, arch: fl & 1 ? 'arm64 (big-endian)' : 'arm64', loading: `text offset 0x${b.readBigUInt64LE(8).toString(16)}, ${['page size not given', '4 KB pages', '16 KB pages', '64 KB pages'][(fl >> 1) & 3]}` }; }
  if (b.toString('latin1', 0x30, 0x38) === 'RISCV\0\0\0' || a4(0x38) === 'RSC\x05') return { kind: `RISC-V Image${b.readUInt16LE(0) === 0x5a4d ? ' (EFI stub)' : ''}`, arch: 'riscv64', loading: `text offset 0x${b.readBigUInt64LE(8).toString(16)}` };
  if (b.readUInt32LE(0x24) === 0x016f2818 || b.readUInt32BE(0x24) === 0x016f2818) { const be = b.readUInt32BE(0x24) === 0x016f2818, r = (o: number) => (be ? b.readUInt32BE(o) : b.readUInt32LE(o)); return { kind: `ARM zImage${be ? ' (big-endian)' : ''}`, arch: 'arm', size: r(0x2c) - r(0x28) }; }
  if (b.length > 0x10010 && b.toString('latin1', 0x10008, 0x1000e) === 'S390EP') return { kind: 's390 bzImage', arch: 's390x (big-endian)', loading: 'loaded at 0x0, entry 0x10000' };
  if (b.readUInt32BE(0) === 0x27051956 && b[30] === 2) return { kind: `U-Boot kernel image “${b.toString('latin1', 32, 64).split('\0')[0]}”`, arch: UARCH[b[29]] ?? `architecture ${b[29]}`, at: 64, size: b.readUInt32BE(12), compression: ['none', 'gzip', 'bzip2', 'lzma', 'lzo', 'lz4', 'zstd'][b[31]], loading: `loaded at 0x${b.readUInt32BE(16).toString(16)}, entry 0x${b.readUInt32BE(20).toString(16)}` };
  return null;
}
