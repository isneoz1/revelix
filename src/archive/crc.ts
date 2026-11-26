// Sommes de contrôle partagées par les archives.
import { crc32 as zcrc } from 'node:zlib';

export const crc32 = (b: Uint8Array): number => zcrc(b) >>> 0;
const T16 = Uint16Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xa001 : c >>> 1; return c; });
export const crc16 = (b: Uint8Array): number => { let c = 0; for (const x of b) c = T16[(c ^ x) & 255] ^ (c >>> 8); return c; };
export const adler32 = (b: Uint8Array): number => { let a = 1, d = 0; for (let i = 0; i < b.length;) { const e = Math.min(b.length, i + 3800); for (; i < e; i++) { a += b[i]; d += a; } a %= 65521; d %= 65521; } return ((d << 16) | a) >>> 0; };
/** CRC32 à amorce nulle et sans inversion (JFFS2). */
const JT = Uint32Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
export const crc32raw = (b: Uint8Array, seed = 0): number => { let c = seed; for (const x of b) c = JT[(c ^ x) & 255] ^ (c >>> 8); return c >>> 0; };
/** En-tête de nœud JFFS2 valide (somme de contrôle comprise). */
export const jffs2Head = (b: Buffer, o: number): boolean => {
  if (o + 12 > b.length) return false;
  const le = b[o] === 0x85 || b[o] === 0x84, u16 = (q: number) => (le ? b.readUInt16LE(q) : b.readUInt16BE(q)), u32 = (q: number) => (le ? b.readUInt32LE(q) : b.readUInt32BE(q)), m = u16(o);
  if (m !== 0x1985 && m !== 0x1984) return false;
  const n = u32(o + 4);
  return n >= 12 && n <= 1 << 20 && crc32raw(b.subarray(o, o + 8)) === u32(o + 8);
};
