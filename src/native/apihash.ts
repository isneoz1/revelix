// API hashes: injection code and many malware samples do not name the Windows functions
// they call; they compare a hash of them (ROR13, CRC32, DJB2, FNV…) with the names exported by the DLLs.
// These hashes are computed for the 20,000 known APIs and searched for in the code and data of the target.
import { crc32 } from 'node:zlib';
import { win32 } from './apidb.ts';

const ror = (v: number, n: number) => ((v >>> n) | (v << (32 - n))) >>> 0;
const rol = (v: number, n: number) => ((v << n) | (v >>> (32 - n))) >>> 0;
const bytes = (s: string) => Buffer.from(s, 'latin1');
const ror13 = (b: Uint8Array, h = 0) => { for (const c of b) h = (ror(h, 13) + c) >>> 0; return h; };

/** Common algorithms (names taken from analysis catalogs: shellcode_hashes, HashDB). */
export const ALGOS: Record<string, { desc: string; fn: (name: string) => number }> = {
  ror13: { desc: 'ROR 13 then add, ASCII name without the final zero (classic shellcode)', fn: (n) => ror13(bytes(n)) },
  ror13_zero: { desc: 'ROR 13 then add, final zero included', fn: (n) => ror13(bytes(n + '\0')) },
  ror13_upper: { desc: 'ROR 13 then add on the upper-case name', fn: (n) => ror13(bytes(n.toUpperCase())) },
  ror7: { desc: 'ROR 7 then add', fn: (n) => { let h = 0; for (const c of bytes(n)) h = (ror(h, 7) + c) >>> 0; return h; } },
  rol5_xor: { desc: 'ROL 5 then XOR', fn: (n) => { let h = 0; for (const c of bytes(n)) h = (rol(h, 5) ^ c) >>> 0; return h; } },
  crc32: { desc: 'CRC32 (zlib) of the name', fn: (n) => crc32(bytes(n)) >>> 0 },
  crc32_lower: { desc: 'CRC32 of the lower-case name', fn: (n) => crc32(bytes(n.toLowerCase())) >>> 0 },
  djb2: { desc: 'DJB2 (h × 33 + c, start 5381)', fn: (n) => { let h = 5381; for (const c of bytes(n)) h = (Math.imul(h, 33) + c) >>> 0; return h; } },
  djb2_lower: { desc: 'DJB2 of the lower-case name', fn: (n) => { let h = 5381; for (const c of bytes(n.toLowerCase())) h = (Math.imul(h, 33) + c) >>> 0; return h; } },
  sdbm: { desc: 'SDBM (c + (h << 6) + (h << 16) − h)', fn: (n) => { let h = 0; for (const c of bytes(n)) h = (c + (h << 6) + (h << 16) - h) >>> 0; return h; } },
  fnv1a: { desc: 'FNV-1a 32 bits', fn: (n) => { let h = 0x811c9dc5; for (const c of bytes(n)) h = Math.imul(h ^ c, 0x01000193) >>> 0; return h; } },
  fnv1: { desc: 'FNV-1 32 bits', fn: (n) => { let h = 0x811c9dc5; for (const c of bytes(n)) h = (Math.imul(h, 0x01000193) ^ c) >>> 0; return h; } },
  x65599: { desc: 'h × 65599 + c (sdbm without shift)', fn: (n) => { let h = 0; for (const c of bytes(n)) h = (Math.imul(h, 65599) + c) >>> 0; return h; } },
};
/** Metasploit hash (block_api): ROR 13 of the upper-case UTF-16 module name with the final zero, plus ROR 13 of the function with the final zero. */
export function msfHash(dll: string, fn: string): number {
  const mod = ror13(Buffer.from(dll.toUpperCase() + '\0', 'utf16le'));
  return (mod + ror13(bytes(fn + '\0'))) >>> 0;
}

export interface ApiMatch { algo: string; api: string; dll: string }
let table: Map<number, ApiMatch[]> | undefined;
/** Value → API table (once and for all: ~20,600 names × 14 algorithms). */
export function hashTable(): Map<number, ApiMatch[]> {
  if (table) return table;
  const t = new Map<number, ApiMatch[]>(), w = win32();
  const put = (v: number, m: ApiMatch) => { const l = t.get(v); if (l) { if (!l.some((q) => q.algo === m.algo && q.api === m.api)) l.push(m); } else t.set(v, [m]); };
  for (const api of Object.keys(w.f)) {
    if (!/^[\x21-\x7e]+$/.test(api)) continue;
    const dll = w.dll[api] ?? '';
    for (const [algo, a] of Object.entries(ALGOS)) put(a.fn(api), { algo, api, dll });
    if (dll) put(msfHash(dll, api), { algo: 'metasploit', api, dll });
  }
  // Module names alone (module resolution before that of functions)
  for (const dll of new Set(Object.values(w.dll))) { put(ror13(Buffer.from(dll.toUpperCase() + '\0', 'utf16le')), { algo: 'ror13_module', api: '(module)', dll }); put(crc32(bytes(dll.toLowerCase())) >>> 0, { algo: 'crc32_lower', api: '(module)', dll }); }
  return (table = t);
}
/** Values too common to be kept alone (small integers, repeated patterns). */
export const trivial = (v: number) => v < 0x10000 || v >= 0xffff0000 || /^(.)\1{7}$/.test(v.toString(16).padStart(8, '0'));
