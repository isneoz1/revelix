// SPARC in the emulator: what the grammar only names (engines/sleigh/fixsparc.ts): the vector instructions (VIS 1 to 4),
// the cryptography of the SPARC T4 and later, the Montgomery products over the register windows, and the accesses to an
// address space other than the usual one, run from the instruction itself (byte order, blocks, partial stores…).
import { aes, CASTAGNOLI, clmul, crc, sha, sha256, type B as Bytes } from './simd.ts';
import { FMT, isNan, SoftFloat } from './softfp.ts';
import type { Fpu } from './fpu.ts';

/** What the operations need from the emulator. */
export interface SparcHost {
  /** The general registers on all their bits, by number (0: always zero). */
  x(n: number): bigint; setX(n: number, v: bigint): void;
  reg(name: string): bigint; setReg(name: string, v: bigint): void;
  load(a: bigint, n: number): bigint; store(a: bigint, n: number, v: bigint): void;
  /** Registers i0–i7 then l0–l7 of the callers, the last one first left; the o registers of a window are the i ones of the next. */
  windows: bigint[][];
  /** The address computed from registers, on the bits of the addresses. */
  address(v: bigint): bigint;
  fpu: Fpu; stop(why: string): never;
}

const B = BigInt, M = (bits: number): bigint => (1n << B(bits)) - 1n, M32 = 0xffffffffn, M64 = M(64), sx = (v: bigint, bits: number) => B.asIntN(bits, v);
/** Elements of w bits, the first one the most significant. */
const split = (v: bigint, bits: number, w: number): bigint[] => { const l: bigint[] = []; for (let at = bits - w; at >= 0; at -= w) l.push(v >> B(at) & M(w)); return l; };
const joined = (l: readonly bigint[], w: number): bigint => l.reduce((r, v) => r << B(w) | v & M(w), 0n);
const each = (bits: number, w: number, a: bigint, b: bigint, f: (x: bigint, y: bigint) => bigint, signed = true): bigint => { const y = split(b, bits, w); return joined(split(a, bits, w).map((v, k) => (signed ? f(sx(v, w), sx(y[k], w)) : f(v, y[k]))), w); };
const clip = (v: bigint, lo: bigint, hi: bigint) => (v < lo ? lo : v > hi ? hi : v), fits = (v: bigint, w: number, signed: boolean) => (signed ? clip(v, -(1n << B(w - 1)), M(w - 1)) : clip(v, 0n, M(w)));
/** The bytes of a value, the most significant first. */
const bytesOf = (v: bigint, n: number): Bytes => { const r = new Uint8Array(n); for (let k = n - 1; k >= 0; k--) { r[k] = Number(v & 255n); v >>= 8n; } return r; };
const valueOf = (b: Uint8Array): bigint => { let v = 0n; for (const x of b) v = v << 8n | B(x); return v; };
export const reversed = (v: bigint, n: number): bigint => valueOf(bytesOf(v, n).reverse());

type Op = (a: bigint[], n: number, sizes: number[]) => bigint;
const known = new Map<string, Op | null>();
/** The operation with this name, on its operands (their sizes and that of the result in bytes); null: not one of these. */
export function sparcOp(name: string): Op | null { let f = known.get(name); if (f === undefined) known.set(name, f = find(name)); return f; }

function find(name: string): Op | null {
  let m: RegExpExecArray | null;
  if ((m = /^fp(add|sub)(us|s|)(8|16|32|64)s?$/.exec(name))) {
    const w = Number(m[3]), plus = m[1] === 'add', signed = m[2] !== 'us', held = m[2] !== '';
    return (a, n) => each(8 * n, w, a[0], a[1], (x, y) => { const r = plus ? x + y : x - y; return held ? fits(r, w, signed) : r; }, signed);
  }
  if ((m = /^fp(min|max)(u?)(8|16|32)$/.exec(name))) { const least = m[1] === 'min', w = Number(m[3]); return (a) => each(64, w, a[0], a[1], (x, y) => (x < y === least ? x : y), !m![2]); }
  // one bit for each element, the first one the highest
  if ((m = /^fp?cmp(u?)(le|ne|gt|eq)(8|16|32)$/.exec(name))) {
    const w = Number(m[3]), how = m[2], u = !!m[1], test = (x: bigint, y: bigint) => (how === 'le' ? x <= y : how === 'ne' ? x !== y : how === 'gt' ? x > y : x === y);
    return (a) => { const y = split(a[1], 64, w); return split(a[0], 64, w).reduce((r, v, k) => r << 1n | (test(u ? v : sx(v, w), u ? y[k] : sx(y[k], w)) ? 1n : 0n), 0n); };
  }
  if ((m = /^f(sll|srl|slas|sra)(16|32)$/.exec(name))) {
    const w = Number(m[2]), how = m[1], by = (y: bigint) => y & B(w - 1);
    return (a) => each(64, w, a[0], a[1], (x, y) => (how === 'sll' ? x << by(y) : how === 'srl' ? (x & M(w)) >> by(y) : how === 'sra' ? x >> by(y) : fits(x << by(y), w, true)));
  }
  // the bytes of a block of eight that lie from the address a on, and up to the address b
  if ((m = /^edge(8|16|32)(l?)n?$/.exec(name))) {
    const size = Number(m[1]) / 8, count = 8 / size, little = !!m[2];
    return ([a, b]) => {
      const from = Number(a & 7n) / size | 0, to = Number(b & 7n) / size | 0, whole = (1 << count) - 1, bit = (k: number) => 1 << (little ? k : count - 1 - k); let r = 0;
      for (let k = 0; k < count; k++) if (k >= from && (a >> 3n !== b >> 3n || k <= to)) r |= bit(k); return B(r & whole);
    };
  }
  if ((m = /^array(8|16|32)$/.exec(name))) {
    // the address of an element in blocks of 64 bytes, then of 64 × 64 × 16 elements: runs of bits (from, how many), lowest first
    const by = B({ 8: 0, 16: 1, 32: 2 }[m[1]] ?? 0);
    return ([a, size]) => { const n = Math.min(5, Number(size > 5n ? 5n : size)), runs = [[11, 2], [33, 2], [55, 1], [13, 4], [35, 4], [56, 4], [17, n], [39, n], [60, 4]]; let r = 0n, at = 0; for (const [from, count] of runs) { r |= (a >> B(from) & M(count)) << B(at); at += count; } return r << by; };
  }
  if ((m = /^cmask(8|16|32)$/.exec(name))) {
    // for each bit of the mask, from the lowest: the bytes of the first operand (1) or of the second one (0)
    const size = Number(m[1]) / 8, count = 8 / size;
    return ([a]) => { let r = 0n; for (let k = count - 1; k >= 0; k--) for (let i = 0; i < size; i++) r = r << 4n | B((a >> B(k) & 1n ? 0 : 8) + (count - 1 - k) * size + i); return r; };
  }
  return OPS[name] ?? null;
}

const halves = (v: bigint, bits: number) => split(v, bits, 16).map((x) => sx(x, 16)), octets = (v: bigint, bits: number) => split(v, bits, 8);
const rounded8 = (x: bigint, y: bigint) => x * y + 0x80n >> 8n;
const scaled = (x: bigint, gsr: bigint, bits: number) => x << (gsr >> 3n & M(bits));
/** State of AES: sixteen bytes, column after column. */
const state = (a: bigint, b: bigint): Bytes => bytesOf(a << 64n | b, 16), column = (s: Uint8Array, k: number) => valueOf(s.subarray(8 * k, 8 * k + 8)), word = (v: bigint) => valueOf(aes.sub(bytesOf(v, 4)));
const encrypt = (k: number, last: boolean): Op => ([key, a, b]) => { const s = aes.shift(aes.sub(state(a, b))); return column(last ? s : aes.mix(s), k) ^ key; };
const decrypt = (k: number, last: boolean): Op => ([key, a, b]) => { const s = new Uint8Array(16), t = aes.unshift(aes.unsub(state(a, b))); s.set(bytesOf(column(t, k) ^ key, 8), 8 * k); return column(last ? s : aes.unmix(s), k); };
const RCON = [1, 2, 4, 8, 16, 32, 64, 128, 0x1b, 0x36].map((x) => B(x) << 24n), pairOf = (hi: bigint, lo: bigint) => (hi & M32) << 32n | lo & M32;

const OPS: Record<string, Op> = {
  fmul8x16: ([a, b]) => { const y = halves(b, 64); return joined(octets(a, 32).map((x, k) => rounded8(x, y[k])), 16); },
  fmul8x16au: ([a, b]) => joined(octets(a, 32).map((x) => rounded8(x, sx(b >> 16n, 16))), 16), fmul8x16al: ([a, b]) => joined(octets(a, 32).map((x) => rounded8(x, sx(b, 16))), 16),
  fmul8sux16: ([a, b]) => { const y = halves(b, 64); return joined(halves(a, 64).map((x, k) => rounded8(x >> 8n, y[k])), 16); }, fmul8ulx16: ([a, b]) => { const y = halves(b, 64); return joined(halves(a, 64).map((x, k) => (x & 255n) * y[k] + 0x8000n >> 16n), 16); },
  fmuld8sux16: ([a, b]) => { const y = halves(b, 32); return joined(halves(a, 32).map((x, k) => (x >> 8n) * y[k] << 8n), 32); }, fmuld8ulx16: ([a, b]) => { const y = halves(b, 32); return joined(halves(a, 32).map((x, k) => (x & 255n) * y[k]), 32); },
  fpack16: ([b, gsr]) => joined(halves(b, 64).map((x) => fits(scaled(x, gsr, 4) >> 7n, 8, false)), 8),
  fpack32: ([a, b, gsr]) => { const y = split(b, 64, 32); return joined(split(a, 64, 32).map((x, k) => x << 8n | fits(scaled(sx(y[k], 32), gsr, 5) >> 23n, 8, false)), 32); },
  fpackfix: ([b, gsr]) => joined(split(b, 64, 32).map((x) => fits(scaled(sx(x, 32), gsr, 5) >> 16n, 16, true)), 16),
  fexpand: ([a]) => joined(octets(a, 32).map((x) => x << 4n), 16), fpmerge: ([a, b]) => { const y = octets(b, 32); return joined(octets(a, 32).flatMap((x, k) => [x, y[k]]), 8); },
  pdist: ([a, b, sum]) => sum + OPS.pdistn([a, b], 8, []), pdistn: ([a, b]) => { const y = octets(b, 64); return octets(a, 64).reduce((s, x, k) => s + (x > y[k] ? x - y[k] : y[k] - x), 0n); },
  faligndata: ([a, b, at]) => (a << 64n | b) >> 64n - 8n * (at & 7n), bshuffle: ([a, b, how]) => { const l = [...octets(a, 64), ...octets(b, 64)]; return joined(split(how, 32, 4).map((k) => l[Number(k)]), 8); },
  fmean16: ([a, b]) => each(64, 16, a, b, (x, y) => x + y + 1n >> 1n), fchksm16: ([a, b]) => each(64, 16, a, b, (x, y) => { const s = x + y; return s + (s >> 16n); }, false),
  xmulx: ([a, b]) => clmul(a, b), xmulxhi: ([a, b]) => clmul(a, b) >> 64n,
  // the accumulator and the data stand as in memory: the lowest byte first
  crc32c: ([a, b]) => reversed(crc(reversed(a & M32, 4), bytesOf(b, 8), CASTAGNOLI), 4),
  aes_eround01: encrypt(0, false), aes_eround23: encrypt(1, false), aes_eround01_l: encrypt(0, true), aes_eround23_l: encrypt(1, true), aes_dround01: decrypt(0, false), aes_dround23: decrypt(1, false), aes_dround01_l: decrypt(0, true), aes_dround23_l: decrypt(1, true),
  aes_kexpand0: ([a, b]) => { const x = a >> 32n ^ word(b & M32); return pairOf(x, a ^ x); }, aes_kexpand1: ([a, b, r]) => { const x = a >> 32n ^ word((b << 8n | b >> 24n & 255n) & M32) ^ (RCON[Number(r)] ?? 0n); return pairOf(x, a ^ x); }, aes_kexpand2: ([a, b]) => { const x = a >> 32n ^ b & M32; return pairOf(x, a ^ x); },
  des_ip: ([a]) => permuted(a, 64, des().IP), des_iip: ([a]) => permuted((a & M32) << 32n | a >> 32n, 64, des().FP), des_round: ([k1, k2, a]) => desRound(desRound(a, k1), k2),
  // (the 56 bits of the key; the order of the bits in the registers of the processor is not public)
  des_kexpand: ([a, how]) => { const k = how ? a : permuted(a, 64, des().PC1), by = [1n, 1n, 2n, 4n][Number(how & 3n)], turn = (v: bigint) => (v << by | v >> 28n - by) & M(28); return turn(k >> 28n & M(28)) << 28n | turn(k & M(28)); },
  camellia_f: ([key, a, b]) => a ^ camellia(b ^ key),
  camellia_fl: ([key, a]) => { const l = a >> 32n, t = l & key >> 32n, r = a & M32 ^ (t << 1n | t >> 31n) & M32; return (l ^ (r | key & M32)) << 32n | r; },
  camellia_fli: ([key, a]) => { const r = a & M32, l = a >> 32n ^ (r | key & M32), t = l & key >> 32n; return l << 32n | r ^ (t << 1n | t >> 31n) & M32; },
  md5: ([s, b]) => { const w = split(b, 512, 32).map((x) => reversed(x, 4)); return joined(md5(split(s, 128, 32).map((x) => reversed(x, 4)), w).map((x) => reversed(x, 4)), 32); },
  // (the register behind the five words of the state keeps its value)
  sha1: ([s, b]) => { const l = split(s, 192, 32); return joined([...sha1(l.slice(0, 5), split(b, 512, 32)), l[5]], 32); },
  sha256: ([s, b]) => { const w = split(b, 512, 32), K = constants(); for (let k = 16; k < 64; k++) w.push(sha.s1(w[k - 2]) + w[k - 7] + sha.s0(w[k - 15]) + w[k - 16] & M32); const old = split(s, 256, 32), r = sha256(old, w.map((x, k) => x + (K[k] >> 32n) & M32)); return joined(r.map((x, k) => x + old[k]), 32); },
  sha512: ([s, b]) => {
    const w = split(b, 1024, 64), K = constants(), old = split(s, 512, 64); for (let k = 16; k < 80; k++) w.push(sha.t1(w[k - 2]) + w[k - 7] + sha.t0(w[k - 15]) + w[k - 16] & M64);
    let [a, c, d, e, f, g, h, i] = old; for (let k = 0; k < 80; k++) { const t = i + sha.T1(f) + sha.ch(f, g, h) + K[k] + w[k], u = sha.T0(a) + sha.maj(a, c, d); i = h; h = g; g = f; f = e + t & M64; e = d; d = c; c = a; a = t + u & M64; }
    return joined([a, c, d, e, f, g, h, i].map((x, k) => x + old[k]), 64);
  },
  flcmp: ([a, b], _n, [z]) => { const f = FMT[z]; if (isNan(b, f)) return 3n; if (isNan(a, f)) return 2n; const top = B(8 * z - 1), o = SoftFloat.order(a, b, f); return (o ?? 0) < 0 || o === 0 && a >> top !== b >> top && a >> top ? 1n : 0n; },
};

// ---------------------------------------------------------------------------------------------- hashes
let K512: bigint[] | null = null;
/** The constants of SHA-512, their upper halves those of SHA-256: the fractions of the cube roots of the first eighty primes. */
function constants(): bigint[] {
  if (K512) return K512; const primes: number[] = []; for (let n = 2; primes.length < 80; n++) if (primes.every((p) => n % p)) primes.push(n);
  return K512 = primes.map((p) => { const v = B(p) << 192n; let x = 1n << 67n; for (;;) { const y = (2n * x + v / (x * x)) / 3n; if (y >= x) return x & M64; x = y; } });
}
const rol = (x: bigint, k: number) => (x << B(k) | (x & M32) >> B(32 - k)) & M32;
function sha1(old: bigint[], w: bigint[]): bigint[] {
  let [a, b, c, d, e] = old; w = [...w]; for (let k = 16; k < 80; k++) w.push(rol(w[k - 3] ^ w[k - 8] ^ w[k - 14] ^ w[k - 16], 1));
  for (let k = 0; k < 80; k++) { const f = k < 20 ? b & c ^ (b ^ M32) & d : k < 40 || k >= 60 ? b ^ c ^ d : b & c ^ b & d ^ c & d, t = rol(a, 5) + f + e + w[k] + [0x5a827999n, 0x6ed9eba1n, 0x8f1bbcdcn, 0xca62c1d6n][k / 20 | 0] & M32; e = d; d = c; c = rol(b, 30); b = a; a = t; }
  return [a, b, c, d, e].map((x, k) => x + old[k] & M32);
}
function md5(old: bigint[], w: bigint[]): bigint[] {
  let [a, b, c, d] = old; const by = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];
  for (let k = 0; k < 64; k++) {
    const r = k >> 4, no = (x: bigint) => x ^ M32, f = r === 0 ? b & c | no(b) & d : r === 1 ? d & b | no(d) & c : r === 2 ? b ^ c ^ d : c ^ (b | no(d)), at = r === 0 ? k : r === 1 ? 5 * k + 1 : r === 2 ? 3 * k + 5 : 7 * k;
    const t = a + f + B(Math.floor(Math.abs(Math.sin(k + 1)) * 2 ** 32)) + w[at & 15] & M32; a = d; d = c; c = b; b = b + rol(t, by[r][k & 3]) & M32;
  }
  return [a, b, c, d].map((x, k) => x + old[k] & M32);
}

// ---------------------------------------------------------------------------------------------- DES
const permuted = (v: bigint, bits: number, table: readonly number[]): bigint => table.reduce((r, k) => r << 1n | v >> B(bits - k) & 1n, 0n);
interface Des { IP: number[]; FP: number[]; PC1: number[]; PC2: number[]; P: number[]; S: number[][] }
let DES: Des | null = null;
function des(): Des {
  if (DES) return DES; const IP: number[] = [], PC1: number[] = []; for (const from of [58, 60, 62, 64, 57, 59, 61, 63]) for (let k = 0; k < 8; k++) IP.push(from - 8 * k);
  for (const l of [[57, 58, 59, 60], [63, 62, 61, 28]]) for (const [i, from] of l.entries()) for (let k = 0; k < (i < 3 ? 8 : 4); k++) PC1.push(from - 8 * k);
  const FP = IP.map((_, k) => IP.indexOf(k + 1) + 1), S = ['e4d12fb83a6c59070f74e2d1a6cb953841e8d62bfc973a50fc8249175b3ea06d', 'f18e6b34972dc05a3d47f28ec01a69b50e7ba4d158c6932fd8a13f42b67c05e9', 'a09e63f51dc7b428d709346a285ecbf1d6498f30b12c5ae71ad069874fe3b52c', '7de3069a1285bc4fd8b56f03472c1ae9a690cb7df13e52843f06a1d8945bc72e', '2c417ab6853fd0e9eb2c47d150fa3986421bad78f9c5630eb8c71e2d6f09a453', 'c1af92680d34e75baf427c9561de0b389ef528c3704a1db6432c95fabe17608d', '4b2ef08d3c975a61d0b7491ae35c2f8614bdc37eaf6805926bd814a7950fe23c', 'd2846fb1a93e50c71fd8a374c56b0e927b419ce206adf35821e74a8dfc90356b'].map((s) => [...s].map((c) => parseInt(c, 16)));
  return DES = { IP, FP, PC1, S, P: [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25], PC2: [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32] };
}
function desRound(a: bigint, key: bigint): bigint {
  const t = des(), l = a >> 32n, r = a & M32, k = permuted(key, 56, t.PC2), wide = r << 33n | r << 1n | r >> 31n; let s = 0n;
  for (let i = 0; i < 8; i++) { const x = Number((wide >> B(28 - 4 * i) & 63n) ^ (k >> B(42 - 6 * i) & 63n)); s = s << 4n | B(t.S[i][(x >> 4 & 2 | x & 1) << 4 | x >> 1 & 15]); }
  return r << 32n | l ^ permuted(s, 32, t.P);
}

// ---------------------------------------------------------------------------------------------- Camellia (RFC 3713)
let BOX: Uint8Array | null = null;
const SBOX = '70822cecb327c0e5e4855735ea0cae4123ef6b934519a521ed0e4f4e1d6592bd86b8af8f7ceb1fce3e30dc5f5ec50b1aa6e139cad5475d3dd9015ad651566c4d8b0d9a66fbccb02d74122b20f0b18499df4ccbc2347e76056db7a931d11704d714583a61de1b111c320f9c165318f222fe44cfb2c3b57a912408e8a860fc6950aad0a07da1896297545b1e95e0ff64d210c40048a3f775db8a03e6da093fdd94875c8302cd4a90337367f6f39d7fbfe2529bd826c837c63b81966f4b13be632ee979a78c9f6ebc8e29f5f9b62ffdb4597898066ae74671bad425ab4288a28dfa7207b955f8eeac0a36492a683c38f1a44028d37bbbc943c115e3adf477c7809e';
function camellia(x: bigint): bigint {
  const box = BOX ??= Uint8Array.from(SBOX.match(/../g)!, (h) => parseInt(h, 16)), turn = (v: number, k: number) => (v << k | v >> 8 - k) & 255, b = bytesOf(x, 8), S = (n: number, v: number) => (n === 1 ? box[v] : n === 2 ? turn(box[v], 1) : n === 3 ? turn(box[v], 7) : box[turn(v, 1)]);
  const t = [1, 2, 3, 4, 2, 3, 4, 1].map((n, k) => S(n, b[k])), mix = ['134678', '124578', '123568', '234567', '12678', '23578', '34568', '14567']; return valueOf(Uint8Array.from(mix, (l) => [...l].reduce((r, k) => r ^ t[Number(k) - 1], 0)));
}

// ---------------------------------------------------------------------------------------------- numbers over the windows
/**
 * montmul, montsqr: the product of two numbers of n words of 64 bits, times 2^(−64 n), modulo a third one. The first number
 * stands in the window five saves above the current one (l0–l7, o0–o5, then d24–d58) and receives the result, the modulus in
 * the three windows behind it, the second number in the last two (i0–i5, l0–l7, then o0–o3); d60 holds −1/modulus. Without
 * these windows, the processor gives up and says so in %fcc3.
 */
export function montgomery(n: number, square: boolean, h: SparcHost): void {
  if (h.windows.length < 5) { h.setReg('fcc3', 3n); return; }
  // register k (8–15: o, 16–23: l, 24–31: i) of the window that is up saves above the current one
  const at = (up: number, k: number): { get(): bigint; set(v: bigint): void } => {
    if (k < 16 && up) { up--; k += 16; } if (!up) return { get: () => h.x(k), set: (v) => h.setX(k, v) };
    const w = h.windows[h.windows.length - up], i = k >= 24 ? k - 24 : k - 8; return { get: () => w[i], set: (v) => { w[i] = v; } };
  };
  const out = (k: number) => (k < 8 ? 16 + k : k), first = (k: number) => (k < 14 ? at(5, out(k)) : { get: () => h.reg(`fd${2 * k - 4}`), set: (v: bigint) => h.setReg(`fd${2 * k - 4}`, v) });
  const modulus = (k: number) => at(4 - (k / 14 | 0), out(k % 14)).get(), second = (k: number) => (k >= 28 ? at(0, 8 + k - 28) : at(1 - (k / 14 | 0), k % 14 < 6 ? 24 + k % 14 : 10 + k % 14)).get();
  const all = (f: (k: number) => bigint) => { let v = 0n; for (let k = n - 1; k >= 0; k--) v = v << 64n | f(k); return v; }, a = all((k) => first(k).get()), N = all(modulus), b = square ? a : all(second), m0 = h.reg('fd60');
  let t = a * b; for (let k = 0; k < n; k++) t = t + (t & M64) * m0 % (1n << 64n) * N >> 64n; if (t >= N && N) t -= N;
  for (let k = 0; k < n; k++) first(k).set(t >> B(64 * k) & M64); h.setReg('fcc3', 0n);
}

// ---------------------------------------------------------------------------------------------- address spaces
const BLOCKS = new Set([0x16, 0x17, 0x1e, 0x1f, 0xe0, 0xe1, 0xf0, 0xf1, 0xf8, 0xf9]), TWINS = new Set([0x22, 0x23, 0x24, 0x26, 0x27, 0x2a, 0x2b, 0x2c, 0x2e, 0x2f, 0xe2, 0xe3, 0xea, 0xeb]);
/**
 * A load, a store, a swap or a compare-and-swap through the address space asi, from its encoding. The spaces with bit 3 set
 * hold their numbers with the lowest byte first; the other rules (privilege, faults, caches) do not matter here.
 */
export function alternate(w: number, asi: number, h: SparcHost): void {
  const op3 = w >>> 19 & 63, rd = w >>> 25 & 31, rs2 = w & 31, cas = op3 === 0x3c || op3 === 0x3e, little = (asi & 8) !== 0 && (asi >= 0x80 || asi < 0x20 || TWINS.has(asi)), at = h.address(h.x(w >>> 14 & 31) + (cas ? 0n : w >>> 13 & 1 ? sx(B(w & 0x1fff), 13) : h.x(rs2)));
  const load = (n: number, more = 0) => { const v = h.load(h.address(at + B(more)), n); return little ? reversed(v, n) : v; }, store = (n: number, v: bigint, more = 0) => { v &= M(8 * n); h.store(h.address(at + B(more)), n, little ? reversed(v, n) : v); };
  const upper = (rd & 1) << 5, D = `fd${upper | rd & 30}`, Q = `fq${upper | rd & 28}`, kind = op3 & 15;
  if (op3 === 0x33 || op3 === 0x37) {
    const store1 = op3 === 0x37;
    if (BLOCKS.has(asi)) { const from = upper | rd & 16; for (let k = 0; k < 8; k++) if (store1) store(8, h.reg(`fd${from + 2 * k}`), 8 * k); else h.setReg(`fd${from + 2 * k}`, load(8, 8 * k)); return; }
    if (asi >= 0xd0 && asi < 0xe0) { const n = asi & 2 ? 2 : 1; if (store1) store(n, h.reg(D)); else h.setReg(D, load(n)); return; }
    // the elements whose bit is set in the second register, the first one the highest
    if (store1 && asi >= 0xc0 && asi < 0xd0) { const place = h.address(h.x(w >>> 14 & 31)), size = 1 << (asi >> 1 & 3), count = 8 / size, v = split(h.reg(D), 64, 8 * size); for (let k = 0; k < count; k++) if (h.x(rs2) >> B(count - 1 - k) & 1n) h.store(h.address(place + B(k * size)), size, little ? reversed(v[k], size) : v[k]); return; }
  }
  if (op3 === 0x13 && TWINS.has(asi)) { h.setX(rd, load(8)); h.setX(rd | 1, load(8, 8)); return; }
  if (cas) { const n = op3 === 0x3c ? 4 : 8, old = load(n); if (old === (h.x(rs2) & M(8 * n))) store(n, h.x(rd)); h.setX(rd, old); return; }
  if (op3 >= 0x30) { const n = [4, 0, 16, 8][op3 & 3], r = n === 4 ? `fs${rd}` : n === 8 ? D : Q; if (op3 & 4) store(n, h.reg(r)); else h.setReg(r, load(n)); return; }
  switch (kind) {
    case 0: h.setX(rd, load(4)); break; case 1: h.setX(rd, load(1)); break; case 2: h.setX(rd, load(2)); break; case 3: { const a = load(4), b = load(4, 4); h.setX(rd, a); h.setX(rd | 1, b); break; }
    case 4: store(4, h.x(rd)); break; case 5: store(1, h.x(rd)); break; case 6: store(2, h.x(rd)); break; case 7: store(4, h.x(rd)); store(4, h.x(rd | 1), 4); break;
    case 8: h.setX(rd, sx(load(4), 32)); break; case 9: h.setX(rd, sx(load(1), 8)); break; case 10: h.setX(rd, sx(load(2), 16)); break; case 11: h.setX(rd, load(8)); break;
    case 13: { const v = load(1); store(1, 255n); h.setX(rd, v); break; } case 14: store(8, h.x(rd)); break; case 15: { const v = load(4); store(4, h.x(rd)); h.setX(rd, v); break; }
  }
}

/** Everything the grammar names, on the operands a (their sizes in bytes); undefined: not one of these, null: no result. */
export function sparcNamed(name: string, a: bigint[], sizes: number[], n: number, h: SparcHost): bigint | null | undefined {
  const f = sparcOp(name); if (f) return f(a, n, sizes);
  switch (name) {
    case 'reversed': return reversed(a[0], n);
    case 'negated': { const z = sizes[0]; return isNan(a[0], FMT[z]) ? a[0] : a[0] ^ 1n << B(8 * z - 1); }
    // (the difference of two equal numbers is not negated)
    case 'negated_sum': { const z = sizes[0]; return isNan(a[0], FMT[z]) || !(a[0] & M(8 * z - 1)) ? a[0] : a[0] ^ 1n << B(8 * z - 1); }
    case 'halved_sum': case 'halved_difference': return h.fpu.halved(a[0], a[1], sizes[0], name !== 'halved_sum');
    case 'partial_store8': case 'partial_store16': case 'partial_store32': { const size = Number(name.slice(13)) / 8, count = 8 / size, v = split(a[1], 64, 8 * size); for (let k = 0; k < count; k++) if (a[2] >> B(count - 1 - k) & 1n) h.store(h.address(a[0] + B(k * size)), size, v[k]); return null; }
    case 'montmul': case 'montsqr': montgomery(Number(a[0]) + 1, name === 'montsqr', h); return null;
    case 'mpmul': return h.stop('mpmul: a product over the register windows whose layout is not public: not computed');
    case 'tag_overflow_trap': return h.stop('tag overflow (trap)');
    case 'membar': case 'stbar': case 'flush': case 'flushw': case 'prefetch': case 'saved': case 'restored': case 'allclean': case 'otherw': case 'normalw': case 'invalw': case 'annul': return null;
    case 'shutdown': return h.stop('shutdown: the processor stops');
    case 'IllegalInstructionTrap': return h.stop('illegal instruction (trap)');
  }
  return undefined;
}
