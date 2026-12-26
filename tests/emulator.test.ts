// Emulator: vector operations checked against the processor that runs the tests (through WebAssembly SIMD), LoongArch operations against
// values of the published reference routines, AES, SHA-256 and CRC test vectors, and whole functions run by the emulate tool.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { data, elf32, elf64, elfObject, put, text } from './helpers.ts';
import { Sleigh } from '../src/engines/sleigh/sleigh.ts';
import { strings, x86Vector } from '../src/dynamic/x86vec.ts';
import { fclass, loongMemory, loongScalar, loongVector } from '../src/dynamic/loongvec.ts';
import { Fpu } from '../src/dynamic/fpu.ts';
import { CASTAGNOLI, crc, fma, fromFloat, toFloat } from '../src/dynamic/simd.ts';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { slaToXmlV3 } from '../src/engines/sleigh/sla.ts';
import { language } from '../src/engines/sleigh/languages.ts';
import { armXml } from '../src/engines/sleigh/fixarm.ts';
import { a64Xml } from '../src/engines/sleigh/fixa64.ts';
import { FIXES, fixable, fixXml, ppcXml } from '../src/engines/sleigh/fixes.ts';
import { readdirSync } from 'node:fs';
import { enginesDir } from '../src/util/paths.ts';
import { Emulator } from '../src/dynamic/emulator.ts';
import { loadProgram, loadRaw } from '../src/native/program.ts';

const hex = (s: string) => Buffer.from(s.replace(/\s/g, ''), 'hex');
const H = (b: Uint8Array) => Buffer.from(b).toString('hex');
const arg = (b: Uint8Array) => ({ b });

// ------------------------------------------------------------------------------------------- x86 against this machine's processor
// A WebAssembly module of one SIMD instruction: the engine runs it with the processor's own instruction (SSE or AVX on x86, NEON on ARM).
const leb = (n: number): number[] => { const r: number[] = []; do { let b = n & 127; n >>>= 7; if (n) b |= 128; r.push(b); } while (n); return r; };
const sec = (id: number, b: number[]) => [id, ...leb(b.length), ...b];
const engines = new Map<string, { m: Uint8Array; f: () => void }>();
function simd(op: number, inputs: Uint8Array[]): Uint8Array {
  const key = `${op}/${inputs.length}`; let e = engines.get(key);
  if (!e) {
    const load = (o: number) => [0x41, 0, 0xfd, 0, 0, ...leb(o)], body = [0, 0x41, 0, ...inputs.flatMap((_, i) => load(16 * i)), 0xfd, ...leb(op), 0xfd, 0x0b, 0, ...leb(64), 0x0b];
    const mod = new WebAssembly.Module(new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, ...sec(1, [1, 0x60, 0, 0]), ...sec(3, [1, 0]), ...sec(5, [1, 0, 1]), ...sec(7, [2, 1, 0x6d, 2, 0, 1, 0x66, 0, 0]), ...sec(10, [1, ...leb(body.length), ...body])]));
    const i = new WebAssembly.Instance(mod); e = { m: new Uint8Array((i.exports.m as WebAssembly.Memory).buffer), f: i.exports.f as () => void }; engines.set(key, e);
  }
  inputs.forEach((x, k) => e.m.set(x, 16 * k)); e.f(); return e.m.slice(64, 80);
}
test('x86 vector operations give what the processor gives', () => {
  let seed = 2026; const rnd = () => (seed = Math.imul(seed ^ seed >>> 15, 2246822519) + 0x9e3779b9 | 0) >>> 0;
  const EDGE = [0, 1, 0x7f, 0x80, 0xff, 0xfe, 0x40], ints = () => Uint8Array.from({ length: 16 }, () => (rnd() % 3 ? rnd() & 255 : EDGE[rnd() % EDGE.length]));
  const floats = (w: number) => () => { const b = new Uint8Array(16), d = new DataView(b.buffer); for (let i = 0; i < 16; i += w) { const v = [0, -0, 1.5, -2.5, 0.5, 1e30, -1e-30, 3.75, (rnd() - 2 ** 31) / 7e3, 2147483648, -2147483649][rnd() % 11]; if (w === 4) d.setFloat32(i, v, true); else d.setFloat64(i, v, true); } return b; };
  // [WebAssembly opcode, operation as the x86 grammar names it, inputs, kind of values, order of the x86 operands, immediate]
  const L: [number, string, number, 'i' | 'f4' | 'f8', boolean?, number?][] = [
    [0x6f, 'paddsb', 2, 'i'], [0x70, 'paddusb', 2, 'i'], [0x73, 'psubusb', 2, 'i'], [0x92, 'psubsw', 2, 'i'], [0x65, 'packsswb', 2, 'i'], [0x86, 'packusdw', 2, 'i'],
    [0x76, 'pminsb', 2, 'i'], [0x99, 'pmaxuw', 2, 'i'], [0xb8, 'pmaxsd', 2, 'i'], [0x7b, 'pavgb', 2, 'i'], [0x80, 'pabsw', 1, 'i'], [0x82, 'pmulhrsw', 2, 'i'], [0xb5, 'pmulld', 2, 'i'],
    [0xba, 'pmaddwd', 2, 'i'], [0xd9, 'pcmpgtq', 2, 'i'], [0x87, 'pmovsxbw', 1, 'i'], [0x4f, 'pandn', 2, 'i', true], [0xe4, 'vaddps_avx', 2, 'f4'], [0xe7, 'divps', 2, 'f4'],
    [0xf3, 'divpd', 2, 'f8'], [0xea, 'minps', 2, 'f4', true], [0xf7, 'maxpd', 2, 'f8', true], [0xef, 'sqrtpd', 1, 'f8'], [0x6a, 'roundps', 1, 'f4', false, 0], [0x7a, 'roundpd', 1, 'f8', false, 3],
    [0xf8, 'vcvttps2dq_avx512vl', 1, 'f4'], [0xfa, 'vcvtdq2ps_avx', 1, 'i'], [0x5e, 'vcvtpd2ps_avx', 1, 'f8'], [0x105, 'vfmadd213ps_avx512vl', 3, 'f4']];
  // Where WebAssembly saturates, whatever the processor, x86 has rules of its own: 0x80000000 for a number that fits no integer, −32768 × −32768 left as it is
  const lanes = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, 16), INTEL: Record<string, (w: Uint8Array, a: Uint8Array[]) => void> = {
    vcvttps2dq_avx512vl: (w, [a]) => { for (let i = 0; i < 16; i += 4) { const v = lanes(a).getFloat32(i, true); if (!(v >= -2147483648 && v < 2147483648)) lanes(w).setInt32(i, -2147483648, true); } },
    pmulhrsw: (w, [a, b]) => { for (let i = 0; i < 16; i += 2) if (lanes(a).getInt16(i, true) === -32768 && lanes(b).getInt16(i, true) === -32768) lanes(w).setInt16(i, -32768, true); } };
  let n = 0;
  for (const [op, name, k, kind, swap, imm] of L) {
    const f = x86Vector(name); assert.ok(f, name); const g = kind === 'i' ? ints : floats(kind === 'f4' ? 4 : 8);
    const bits = (b: Uint8Array) => { if (kind === 'i' || /cvtt?ps2dq/.test(name)) return H(b); const w = /pd$|pd_/.test(name) && !/2ps/.test(name) ? 8 : 4, d = new DataView(b.buffer, b.byteOffset, 16); return Array.from({ length: 16 / w }, (_, i) => { const v = w === 4 ? d.getFloat32(4 * i, true) : d.getFloat64(8 * i, true); return Number.isNaN(v) ? 'nan' : H(b.subarray(i * w, i * w + w)); }).join(' '); };
    for (let t = 0; t < 150; t++) {
      if (op === 0x105 && t > 60) break; // fused multiply-add: WebAssembly's relaxed form may round twice on some processors
      const a = Array.from({ length: k }, g), want = op === 0x105 ? null : simd(op, a), x = (swap ? [a[1], a[0]] : a).map(arg) as { b: Uint8Array; imm?: number }[];
      if (imm !== undefined) x.push({ b: new Uint8Array([imm]), imm });
      const got: Uint8Array = f(x, 16)!; n++; if (want) INTEL[name]?.(want, a);
      if (want) assert.equal(bits(got), bits(want), `${name} ${a.map(H).join(' ')}`);
      else { const d = (b: Uint8Array, i: number) => new DataView(b.buffer, b.byteOffset).getFloat32(4 * i, true); for (let i = 0; i < 4; i++) { const r = Math.fround(fma(d(a[1], i), d(a[0], i), d(a[2], i), 4)); assert.ok(Object.is(r, d(got, i)) || Number.isNaN(r) && Number.isNaN(d(got, i)), name); } }
    }
  }
  assert.ok(n > 4000);
});

test('AES, SHA-256 and CRC-32C instructions give the published results', () => {
  // AES-128 of FIPS-197 appendix C.1, the round keys made by aeskeygenassist as Intel's guide does
  const gen = x86Vector('aeskeygenassist')!, enc = x86Vector('aesenc')!, last = x86Vector('aesenclast')!, dec = x86Vector('aesdec')!, declast = x86Vector('aesdeclast')!, imc = x86Vector('aesimc')!;
  const keys: Uint8Array[] = [hex('000102030405060708090a0b0c0d0e0f')];
  for (const rc of [1, 2, 4, 8, 16, 32, 64, 128, 27, 54]) {
    const k = keys.at(-1)!, t = gen([arg(k), { b: new Uint8Array([rc]), imm: rc }], 16)!.subarray(12, 16), n = new Uint8Array(16);
    for (let i = 0; i < 16; i++) n[i] = k[i] ^ (i < 4 ? t[i] : n[i - 4]);
    keys.push(n);
  }
  const x = (a: Uint8Array, b: Uint8Array) => a.map((v, i) => v ^ b[i]);
  let s: Uint8Array = x(hex('00112233445566778899aabbccddeeff'), keys[0]);
  for (let r = 1; r < 10; r++) s = enc([arg(s), arg(keys[r])], 16)!;
  s = last([arg(s), arg(keys[10])], 16)!;
  assert.equal(H(s), '69c4e0d86a7b0430d8cdb78070b4c55a');
  s = x(s, keys[10]);
  for (let r = 9; r > 0; r--) s = dec([arg(s), arg(imc([arg(keys[r])], 16)!)], 16)!;
  assert.equal(H(declast([arg(s), arg(keys[0])], 16)!), '00112233445566778899aabbccddeeff');

  // SHA-256 of "abc" with sha256rnds2, two rounds at a time, the state split in A B E F and C D G H as the instruction wants it
  const K = Array.from({ length: 64 }, (_, i) => { let p = 2, c = 0; for (; ; p++) { let q = true; for (let d = 2; d * d <= p; d++) if (p % d === 0) q = false; if (q && c++ === i) break; } return BigInt(Math.floor((Math.cbrt(p) % 1) * 2 ** 32)); });
  const block = hex('61626380' + '00'.repeat(56) + '00000018'), W: bigint[] = [];
  const ror = (v: bigint, k: bigint) => (v >> k | v << 32n - k) & 0xffffffffn;
  for (let t = 0; t < 64; t++) W.push(t < 16 ? BigInt(block.readUInt32BE(4 * t)) : (ror(W[t - 2], 17n) ^ ror(W[t - 2], 19n) ^ W[t - 2] >> 10n) + W[t - 7] + (ror(W[t - 15], 7n) ^ ror(W[t - 15], 18n) ^ W[t - 15] >> 3n) + W[t - 16] & 0xffffffffn);
  const H0 = [0x6a09e667n, 0xbb67ae85n, 0x3c6ef372n, 0xa54ff53an, 0x510e527fn, 0x9b05688cn, 0x1f83d9abn, 0x5be0cd19n];
  const dw = (l: bigint[]) => { const b = new Uint8Array(16); l.forEach((v, i) => new DataView(b.buffer).setUint32(4 * i, Number(v), true)); return b; }, words = (b: Uint8Array) => [0, 1, 2, 3].map((i) => BigInt(new DataView(b.buffer, b.byteOffset).getUint32(4 * i, true)));
  let abef: Uint8Array = dw([H0[5], H0[4], H0[1], H0[0]]), cdgh: Uint8Array = dw([H0[7], H0[6], H0[3], H0[2]]); const rounds = x86Vector('sha256rnds2')!;
  for (let t = 0; t < 64; t += 2) { const n = rounds([arg(cdgh), arg(abef), arg(dw([W[t] + K[t] & 0xffffffffn, W[t + 1] + K[t + 1] & 0xffffffffn, 0n, 0n]))], 16)!; cdgh = abef; abef = n; }
  const [f, e, b, a] = words(abef), [h, g, d, c] = words(cdgh), out = [a, b, c, d, e, f, g, h].map((v, i) => (v + H0[i] & 0xffffffffn).toString(16).padStart(8, '0')).join('');
  assert.equal(out, createHash('sha256').update('abc').digest('hex'));

  // CRC-32C of "123456789" one byte at a time (x86 crc32, LoongArch crcc.w.b.w) and the IEEE CRC-32 of LoongArch crc.w.b.w
  const unit = new Fpu('Loongarch:LE:64:lp64d', () => null), msg = Buffer.from('123456789'); let c32 = 0xffffffffn, l32 = 0xffffffffn, ieee = 0xffffffffn; const x86crc = x86Vector('crc32')!, crcc = loongVector('crc_castagnoli')!, crcw = loongVector('crc_ieee802.3')!;
  const sum = (v: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, v, true); return b; }, read = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset).getBigUint64(0, true) & 0xffffffffn;
  for (const ch of msg) { c32 = read(x86crc([arg(sum(c32)), arg(new Uint8Array([ch]))], 8)!); l32 = read(crcc([arg(sum(l32)), arg(new Uint8Array([ch]))], 8, unit)!); ieee = read(crcw([arg(sum(ieee)), arg(new Uint8Array([ch]))], 8, unit)!); }
  assert.equal(c32 ^ 0xffffffffn, 0xe3069283n); assert.equal(l32 ^ 0xffffffffn, 0xe3069283n); assert.equal(ieee ^ 0xffffffffn, 0xcbf43926n);
  assert.equal(crc(0xffffffffn, msg, CASTAGNOLI) ^ 0xffffffffn, 0xe3069283n);
});

test('strings compared by pcmpistri, floats of every size, one-rounding multiply-add', () => {
  // Equal ordered (imm 0x0c): "abc" found at offset 2 of "xxabcxx"; both strings end inside the 16 bytes
  const r = strings(Uint8Array.from(Buffer.from('abc'.padEnd(16, '\0'))), Uint8Array.from(Buffer.from('xxabcxx'.padEnd(16, '\0'))), 0x0c);
  assert.equal(r.bits & -r.bits, 4); assert.deepEqual([r.flags.CF, r.flags.ZF, r.flags.SF, r.flags.OF].map(Boolean), [true, true, true, false]);
  // 0.1 × 10 − 1 rounded once is 2^-54 (rounded twice it would be 0)
  assert.equal(fma(0.1, 10, -1, 8), 2 ** -54); assert.equal(0.1 * 10 - 1, 0);
  // Half floats: limits, rounding to even, subnormals; 80-bit and 128-bit values
  assert.equal(toFloat(0x3c00n, 2), 1); assert.equal(fromFloat(65504, 2), 0x7bffn); assert.equal(fromFloat(65520, 2), 0x7c00n); assert.equal(fromFloat(1 / 3, 2), 0x3555n);
  assert.equal(fromFloat(2 ** -24, 2), 1n); assert.equal(fromFloat(2 ** -25, 2), 0n); assert.equal(fromFloat(3 * 2 ** -25, 2), 2n); assert.equal(toFloat(0x8001n, 2), -(2 ** -24));
  assert.equal(fromFloat(1, 10), 0x3fff8000000000000000n); assert.equal(toFloat(0xc000c000000000000000n, 10), -3); assert.equal(toFloat(0x3fff0000000000000000000000000000n, 16), 1);
});

// --------------------------------------------------------------------------------------------------------------------- LoongArch
// Inputs and results of the published reference routines (unofficial LoongArch intrinsics guide by Jiajie Chen, MIT license,
// checked on Loongson processors), recorded through an independent interpreter of those routines.
const LOONG: [string, (string | number)[], number, string][] = [
  ['vabsd.w',['ffff7f80807f80ffffff800000ff0180','bc8f76cf7f4040b0afb880ffb4004009','bf0c849a01fef7c8010062acefd04092','b3a4c936b717668080ab23ffc77faefc'],16,'fd82f23482bdb718aeb81e53c52fff76'],
  ['vadd.w',['68ed80ab0091ff7ffc0106595198a1ec','800167950872408480c0040c5cc54001','01e61732807f4840ca80b90d807f0b7f','80ff007fff80ff8000807f7f0000807f'],16,'81e77ec788f188c44a41be19dc444c80'],
  ['vavgr.hu',['14407f009cbe13d601fe7fde01fffcfe','80ffffffff0180007f7fff00ff00ff00','db2222940080b08c00587755afa8afff','ffff800101018080807fff00ff00ff00'],16,'2e9111ca00419846c06b3b2bd7545780'],
  ['vbitsel.v',['80fdbe436c402c40a9ea4f0af99d74e5','7f80ff017f7fff7fffff0080ffff0180','dbcd50fe01b83796507e17ff0100fed2','fe665538143c087fc5f0800cbfccffaa'],16,'dbc4fa396b7bf7167a7f008c4133fe82'],
  ['vbitseli.b',['7e79fe178dbe0c5bff5107a49d0593da','9d5740ecd2a9368000086360d2b64308',140],16,'8d0e8cecde8d3e888c0864c4ceb6c088'],
  ['vbsll.v',['7fff7f0001ff01807f80807fff010001','a22f1f88bb7e80f2feea4bf769404080',10],16,'00000000000000000000a22f1f88bb7e'],
  ['vclo.b',['f46ba1b258e9d840cb78fe7bd59840ff','304744218980b704a2ec01c780216efe','4cc1008b8ffffe01403afe4000f48028','3e00ce6d40e2407f7aa001af20af2eb8'],16,'00000000010101000103000201000007'],
  ['vdiv.du',['d84940436b8440405d84fe5ecb00fb80','977f007f5de06d42ffff8856007e80ad','99ff0a5df9e1fff180802c75e44a01c7','fe87ad9c0001fe6c376d7f720a7f1a3f'],16,'00000000000000000000000000000000'],
  ['vext2xv.d.b',['0f4001b9fe72878bde9c00ff6647402f','fe215c8098bd3bd94ea8ea26fc8e01d5','a913b125fc160008010a97905500b3f6','40be45ffffbb80d100e1fe7640010034'],16,'feffffffffffffff2100000000000000'],
  ['vextrins.h',['d1a5691b406e0066fefbfe7f00ec03ab','0109fe9c8c53a5ffe43064ef0abcfe41',160],16,'d1a5691b01090066fefbfe7f00ec03ab'],
  ['vfcmp.cueq.s',['7ffffeff01409740801efee8504080f5','bd3786b5f90215500000c03f0000003f','0000704000008053000080d300000000','ade4c6c7f90215500000e0404b401ec8'],16,'00000000000000000000000000000000'],
  ['vfcvt.h.s',['80ff316462e700c7a3b400408e19435d','000080530000e0c00000807f0000e040','0000003ff90215500000e0c0000020c0','0000e0c00000e0c0e1fbcacc42bf3ac8'],16,'0038007c00c700c1007c00c7007c0047'],
  ['vffint.s.l',['010000007f008000ff7f7f7f80007f7f','80217fb27fe6638cd6408030991bc78f','d80047016a3a7f0098c8802f2236cdfe','4853fe46017ff1534423d34dc3fff2b8'],16,'d474fe5aef6499db3338e7dec971e0de'],
  ['vfmadd.d',['ff5967b5404040a290f14f0f7f00b82d','000000000000f07f00000000000004c0','0000000000001c400000000000001cc0','000000000000e03fc7711c173344a2c1'],16,'000000000000f07fc7711cf43244a2c1'],
  ['vfrstp.b',['ffe6af804001347f00dbc69c15ebffb4','be80408e28d2d2010140c4a9f5ffffd2','7f0100800101007f00ff007f010001ff','6001700a0180408340777ffe409acd7f'],16,'ffe6af804001347f00dbc69c15ebff00'],
  ['vftint.w.d',['407f813c4cb8060efefc938087b6feec','1cc7718c64db7bc10000000000000e40','8dedb5a0f7c6b0be00000000000004c0','000000000000704213fd9dac01731041'],16,'00000000feffffffb74942fe04000000'],
  ['vftintrz.l.d',['ccfb9600fc45482203403eda967b56ed','00000000000070c2555555f1b078a4c1','0000000000000e40721cc759efd094c1','0000000000001c4000000000000004c0'],16,'0000000000ffffff88a7c3f5ffffffff'],
  ['vhaddw.h.b',['80ff007f7f807f7f807f7fff01800000','e623fef700d7969bfefeff1bff6e0100','feb693010c400001ffe0bdb2eee67f11','9844957ff06e00577f01958002fe33c8'],16,'21008affe3ff9bfffdffd8ff5c007f00'],
  ['vilvh.b',['c07f6001be479d01800033d43fb1b2ff','ffff0101ff01ff01ff8080ff017f01ff','02ff002672d07fa0ea1a0014d661d3bf','0000ff0040f8c70040ff4a7f2aff9680'],16,'eaff1a80008014ffd601617fd301bfff'],
  ['vldi',['80d68a35f44144e24320405300f69fe1',3990],16,'96ffffffffffffff96ffffffffffffff'],
  ['vmaddwev.d.w',['00137efe8e8ef19b2636015e80f24215','80ff7f7f7f017fffffff8001ff80ff7f','94d2bf79ff84fe40469941807e00119f','80ae14a131fed20038466dc24db48040'],16,'00c994d4b29794d8e09c056028d58214'],
  ['vmod.b',['77009b4aff238080457bb9fe80038121','bf406901157bd8ff7f6c2f384b80809d','0d0e8d642c34ff00feb9ff80dd3745a8','00007f0000ff7f000080808080808080'],16,'00086901151300000125003805eec5f5'],
  ['vmskltz.b',['0100ff7f8001017fff8080007fff7fff','807fffff0180010000ffff00ff807f7f','9bb2aaaa8030f28c207fba39aa0a7b00','9600c16d01fe407faa58eafe3940186e'],16,'2d360000000000000000000000000000'],
  ['vmuh.d',['d00cc48140ff01003085da5e33926120','807fff017f017f7f00000080007f7f00','aa015b9a74fe4e7f6300fe21b5d300eb','00ffff0100017f7f807f007f8080ff01'],16,'81c7988c2a59673fb9226365fe8af5ff'],
  ['vmulwod.h.bu.b',['fe348bff0079ed80bd4f122ea9af7c40','017f0100000180010180ffff00000101','80d28adb7f5275fe351f40ae3d148063','291c0000fed6ae01ff00fe59fb48cab5'],16,'2ee900005200feff800f52ae00006300'],
  ['vpackev.h',['fea58740ab7f214c2d97ffd4808b3c85','00ff00b3ff0cfffec921ff0180c27f1e','4c5c57d68054b0843a2657800117e0c6','7fc0ff4c7f6bdfba7f0a53ec800b7f9f'],16,'4c5c00ff8054ff0c3a26c921011780c2'],
  ['vpermi.w',['017f0101ffff01ff007fff7f00ff80ff','e14024122d3d600901ca7f018d860180',197],16,'2d3d60092d3d6009017f010100ff80ff'],
  ['vpickod.w',['01727f9430ffa60005402700fe4047fe','d56ffedfb628cf00fe08e613006b7f00','80ff0101ff807f010101017f800180ff','38ff527c803f0047805effff61ff007f'],16,'ff807f01800180ffb628cf00006b7f00'],
  ['vpickve2gr.h',['fe8cf9f4cfff6259c11380a5ff80ca00','80b0fe3eb4fe7f2dbef647590c63ffe9',1],8,'fe3e000000000000'],
  ['vreplve.w',['655e01e77b00088091be5f01670fffa2','4080632a34986c5401405301afb6c57f','b6a25c40c20b3300','40297fdd9eb29448aedc3cf18501fe7f'],16,'01405301014053010140530101405301'],
  ['vrotri.b',['8001ff00ff00807f018000ff00ff7fff','963dfe56da7ffff77ff0d5b78080feeb',0],16,'963dfe56da7ffff77ff0d5b78080feeb'],
  ['vsadd.bu',['e72a0536783703ff02b5ac31fec8c32e','ffff0180018001010101007fffff00ff','01ffff80000180ff00010180ff807fff','9606ffb8d000ff9b4c39557f0180fe89'],16,'ffffffff018181ff010201ffffff7fff'],
  ['vsat.b',['c5e7ba9a09fa600140dc0e010e2c740f','80807f7f0100808001ff7f8001ff0100',5],16,'e0e01f1f0100e0e001ff1fe001ff0100'],
  ['vsat.du',['301e6201252cc57f4fed14fe2e40fed6','a99e002200cef48a80001c6b70d3fb6b',37],16,'ffffffff3f000000ffffffff3f000000'],
  ['vsetanyeqz.b',['8b29612c9dba9280400a6d66d0bd0148'],8,'0000000000000000'],
  ['vshuf.b',['fe80f58d3efb4040ff7e4221c534ff08','d27f7f3440591240401647b7991e01ff','41ff01007009fe6fe6ffb201af7f0140','7f807f7fff7f010000808000ffff01ff'],16,'ff41ffffffffff4141414141ffffffff'],
  ['vshuf.h',['725300a4833a4708f92e011ea93b3b4d','fe543e5c18390b72fe7940267f81018e','01df1f2ec1105cd80845547f7d994075','58fd3d9d1e80d5c8612100b6bc214018'],16,'c11001df5cd840753e5c1f2e3e5c0b72'],
  ['vshuf4i.b',['66db773bde00bcff9e08309a80ff7f7f','4140812401f080bc0e192e01b6d27f80',195],16,'24414124bc0101bc010e0e0180b6b680'],
  ['vshuf4i.d',['000156ff7eff0c86267fd37fa407fe10','cc375af05b40108056001e80db766780',7],16,'56001e80db766780267fd37fa407fe10'],
  ['vsigncov.b',['017fff01ff017f800001807f80007f00','e289a15f673effd1ff9f0c01a6551e7d','0001017f01017f0100ff00017f01017f','ff00ff7f8001ff8080ff017f7f80ff80'],16,'00ffff7f010181ff000100018101017f'],
  ['vsllwil.h.b',['8001ff01807f7f800001017f01ff7f00','9387be538460018ad7f5ff56817c6a01',1],16,'26ff0eff7cffa60008ffc000020014ff'],
  ['vsrarni.b.h',['4010ff597afff1e47f573afe0504dc40','7cba5b56760cfe7f00195f0ed67f75d1',3],16,'50cb8f0020ccfb2f0840ef9ef0c7811c'],
  ['vsrln.b.h',['019351e2b2208052fee17fe3d87d409c','0d1fd1bf64677c8600803d8ab97b40fe','00c4809e37123a8006f5ad2391c6686f','f0ffffd6da0090809aa000477f401684'],16,'0dd1ce210004dcfe0000000000000000'],
  ['vssrlrni.bu.h',['01ff0080017f80ffff7fff018080017f','802429ffce0032b6f865bd4700400000',2],16,'ffff34ffffffff00ffffffffff80ffff'],
  ['vssub.h',['4bd43ffe40e6d500584000fe10778022','ba3e80ffb777804c1901ffafcffe7f80','dc92b9ff400a7f42d970395e6449bd32','a1ffb5014592c04040008444fe802790'],16,'ff7fc7ff776d010a409000806bb50080'],
  ['xvadd.q',['000001017f7f010101ff00017f80ffff807f7f7f7f017fff0080807f80017f00','2548fe7ecd9a1cd76f01407febbd00ac0059d87854ff0071df017d58e4cd212e','db6628fee140ff80ffff7f802c01299c2bd127fe3d401d170d0240c36c763afe','ffff80ff010000ff7f807f0100ff7f01ff80017fff800000017f0001807f8000'],32,'00af267dafdb1b586f01c0ff17bf29482b2a0077923f1e88ec03bd1b51445c2c'],
  ['xvfrstp.b',['c3c7807140466afeccf6fe4080ff4028250ef2a417f17aff378001fe27927f05','12b9c8c5ae8008719a6a1948ff808b38c0d4c6f6fea1dc51fef2016ef97facfe','c6704bfeff0101ff7c94a2007f13c31340fe7f75801666006d5d7572d8698c15','7fffff017f01ffff7f7f0180007f017fff8001ff808001ff00800101ff80ff01'],32,'c3c78071404601feccf6fe4080ff4028000ef2a417f17aff378001fe27927f05'],
  ['xvhaddw.q.d',['0100ff80ff7f80ff80800101010101807f0100018080ff80017f80017f7fff80','808001ff00ffff7f017fff8080ff807f000180ff00807f7f7f7f01ffffff0080','01018001017f8001000080ff0000017f80018000007f00ff7f8001ff00ff8000','4280574cf3bd6c40904054ff01d89afe550040c3cd0e7fb3cf29d140d2c71d5b'],32,'02807f82817e01810000000000000000ff8081ffff7e017fffffffffffffffff'],
  ['xvinsve0.d',['99fe514c404aa14d7f40b640e1d4096b9d533caa6f008040b554cc7fd15c1aa5','96fe4028804901f8009a4098cb78040b0ea7230000dc54b8f6e401953f7ee767',3],32,'99fe514c404aa14d7f40b640e1d4096b9d533caa6f00804096fe4028804901f8'],
  ['xvperm.w',['0000ffff007f807f7f80007f7f80ff007fff80ff7f01010101ff7f017f00ff7f','2e7f000180cba4803417015f40da3280015140e6f3e7de907f354a92374001fd','d48001f1025de34e33f1fb5bd8cc0b4018fffffe73ae84d57f4008ff0124247f','7fe00166eeb0800f13079a40808e00ed698f80ed0193368051936bac4064fe93'],32,'015140e63417015f40da32802e7f00012e7f000140da3280374001fd80cba480'],
  ['xvpermi.d',['634038842d0140f8ff8e7ffeb1655afa010dc5e4a52f0186516bc3fe0b8b43e8','9501f87801fe80219c8060ffe80a7fc9fe7d1c019dfe40b316c757963ddd1817',211],32,'16c757963ddd18179501f87801fe80219c8060ffe80a7fc916c757963ddd1817'],
  ['xvpermi.q',['017fffff8000017f8000ff807fff808000ff80000000ffff80ff00010100ff01','9bd0a27faca56a9afe00eeffabf3995874c47ffe57c6c03eb6d840c089e0ccfe',176],32,'9bd0a27faca56a9afe00eeffabf3995800ff80000000ffff80ff00010100ff01'],
  ['xvpickve.w',['015c4048806092407ca7234e40a04641a47ffe0100ffd821fea588767fbe2843','ea443540fbfe77fefe40ffc5800daf050178e175ffc4961da840017f007f01e8',4],32,'0178e17500000000000000000000000000000000000000000000000000000000'],
  ['xvreplve0.q',['4059ddcc97ff7959cedb40d0f7104037ab00fe00ff1e0653dc9ee5fe48878029','75b2400d8ec41bb567a800c140dcff0197ee3e3e0141f2fe80407f1e7f061d6a','0740b50049fec1008c0045fe7ff7fffc0af7fedb217301967fff6d525b30fa8f','7f8000017fff017f00ff0180807f7fff017f7f0101007f808001807f00ff0080'],32,'75b2400d8ec41bb567a800c140dcff0175b2400d8ec41bb567a800c140dcff01'],
  ['xvsrlni.h.w',['8039c08040ffeffe00fe007033599500330109ff011da7ff408001ff011b7ffe','0001007f007f010180017f807f8001ff807f7f00008080010100017fff017f7f',9],32,'0080bf80803fc0801c60ff777f00ac4abf3f40c0808080bf80848ed3c0808d3f'],
];
test('LoongArch vector operations give the reference results', () => {
  assert.ok(LOONG.length >= 50); const unit = new Fpu('Loongarch:LE:64:lp64d', () => null);
  for (const [name, a, n, want] of LOONG) {
    const f = loongVector(name); assert.ok(f, name);
    const args = a.map((v) => (typeof v === 'number' ? { b: new Uint8Array(8), imm: v } : { b: hex(v) as Uint8Array }));
    const got = f(/set/.test(name) ? [{ b: new Uint8Array(1) }, ...args] : args, n, unit)!;
    assert.equal(H(got.subarray(0, want.length / 2)), want, name);
  }
});
test('LoongArch loads, stores, float classes and processor identity', () => {
  const base = { b: hex('0010000000000000') };
  // offsets are signed, in bytes (the corrected grammar gives those of vldrepl and vstelm in bytes too)
  assert.deepEqual(loongMemory('vldrepl.d', [{ b: new Uint8Array(16) }, base, { b: new Uint8Array(8), imm: 8 }]), { load: [0x1008n, 8, 16] });
  assert.deepEqual(loongMemory('xvld', [{ b: new Uint8Array(32) }, base, { b: new Uint8Array(8), imm: -16 }]), { load: [0xff0n, 32, 32] });
  const st = loongMemory('vstelm.h', [{ b: hex('00112233445566778899aabbccddeeff') }, base, { b: new Uint8Array(8), imm: -4 }, { b: new Uint8Array(8), imm: 5 }])?.store;
  assert.equal(st?.[0], 0xffcn); assert.equal(H(st![1]), 'aabb');
  assert.deepEqual(loongMemory('vstx', [{ b: hex('00112233445566778899aabbccddeeff') }, base, { b: hex('2000000000000000') }])?.store?.[0], 0x1020n);
  // fclass: signalling and quiet NaN, then infinity, normal, subnormal and zero, negative then positive
  const cls = (v: number) => Number(fclass(fromFloat(v, 8), 8));
  assert.deepEqual([-Infinity, -1.5, -(2 ** -1074), -0, Infinity, 1.5, 2 ** -1074, 0].map(cls), [4, 8, 16, 32, 64, 128, 256, 512]);
  assert.equal(Number(fclass(0x7fc00000n, 4)), 2); assert.equal(Number(fclass(0x7f800001n, 4)), 1);
  const s = (name: string, a: { b: Uint8Array }[], n: number) => loongScalar(name, a, n, true, new Fpu('Loongarch:LE:64:lp64d', () => null))!;
  const flt = (v: number, w: number) => ({ b: Uint8Array.from(Buffer.from(fromFloat(v, w).toString(16).padStart(w * 2, '0'), 'hex').reverse()) });
  const num = (b: Uint8Array, w: number) => toFloat(BigInt('0x' + Buffer.from(b).reverse().toString('hex')), w);
  assert.equal(num(s('f_logb', [flt(0.75, 4)], 4), 4), -1); assert.equal(num(s('f_logb', [flt(0, 8)], 8), 8), -Infinity); assert.ok(Number.isNaN(num(s('f_logb', [flt(-Infinity, 8)], 8), 8)));
  assert.equal(num(s('f_scaleb', [flt(1.5, 8), { b: hex('fdffffffffffffff') }], 8), 8), 0.1875); assert.equal(num(s('f_scaleb', [flt(1, 4), { b: hex('80000000') }], 4), 4), Infinity);
  assert.equal(H(s('round_even', [flt(2.5, 8)], 4)), '02000000'); assert.equal(H(s('round_even', [flt(-3.5, 4)], 8)), 'fcffffffffffffff'); assert.equal(H(s('round_even', [flt(1e12, 8)], 4)), 'ffffff7f');
  // cpucfg 2: floating unit, LSX and LASX
  assert.equal(Number(BigInt.asUintN(32, BigInt('0x' + Buffer.from(s('cpucfg', [{ b: hex('0200000000000000') }], 8)).reverse().toString('hex')))) & 0xc7, 0xc7);
});

// ------------------------------------------------------------------------------------------------- whole functions, several processors
test('emulate: 32-bit Arm moves from a general register to a lane of d0, of 32, 16 and 8 bits', async () => {
  // vmov d0, r0, r1; vmov.32 d0[1], r2 (vmov.16 d0[1], r2; vmov.8 d0[5], r2); vmov r0, r1, d0; (mov r0, r1;) bx lr
  const code = hex('100b41ec 102b20ee 100b51ec 0100a0e1 1eff2fe1' + '100b41ec 702b00ee 100b51ec 1eff2fe1' + '100b41ec 302b60ee 100b51ec 0100a0e1 1eff2fe1');
  const f = put('emu/lanes32.elf', elf32([{ name: '.text', addr: 0x1000, data: code, x: true }], { machine: 40, type: 2, syms: { lane32: 0x1000, lane16: 0x1014, lane8: 0x1024 } }));
  for (const [fn, want] of [['lane32', '0x33333333'], ['lane16', '0x33331111'], ['lane8', '0x22223322']]) {
    const r = await text('emulate', { target: f, func: fn, args: ['0x11111111', '0x22222222', '0x33333333'] });
    assert.match(r, /stop: function return/, fn); assert.match(r, new RegExp(`= ${want}\\b`), fn);
  }
});

test('emulate: Arm floating point as the processor computes it (rounding modes, saturation, one rounding, NaN payloads, FPCR, FPSCR)', async () => {
  // The grammars truncate frint*, vcvtr and the conversions with a rounding of their own, do not saturate, round fused
  // multiply-adds twice, select fmax by comparison, compute fmla on half precision in single precision, lose NaN payloads
  // and convert bfcvt to IEEE half precision. Each case runs one instruction between moves: AArch64 s1, s2, s3 from w0,
  // w1, w2 (d: d1, d2, d3 from x0, x1, x2; c: s1, s2 from w0, w1 and FPCR from x2), the result from s0 (d: d0; g: x0 as
  // the instruction leaves it; z: cset w0, eq); 32-bit Arm s0, s1, s2 from r0, r1, r2 (c: FPSCR from r2), the result from s0.
  type Case = [string, number, string, string, string?];
  const A64: Case[] = [
    ['frintm', 0x1e254020, '0xc02ccccd', '0xc0400000'], ['frintn', 0x1e244020, '0x40200000', '0x40000000'], ['frinta', 0x1e264020, '0x40200000', '0x40400000'],
    ['frinti', 0x1e27c020, '0xbe99999a', '0x80000000'], ['frint32z', 0x1e284020, '0x4f32d05e', '0xcf000000'],
    ['fcvtms', 0x1e300020, '0xc02ccccd', '0xfffffffd', 'g'], ['fcvtzs', 0x1e380020, '0x4f32d05e', '0x7fffffff', 'g'], ['fcvtzs.nan', 0x1e380020, '0x7fc00000', '0x0', 'g'],
    ['fmax.nan', 0x1e224820, '0x7fc00001,0x3f800000', '0x7fc00001'], ['fmin.zero', 0x1e225820, '0x80000000,0', '0x80000000'],
    ['fmadd', 0x1f020c20, '0x3f800001,0x3f800001,0xbf800002', '0x28800000'], ['fnmadd', 0x1f220c20, '0x3f800001,0x3f800001,0xbf800002', '0xa8800000'],
    ['fadd.snan', 0x1e222820, '0x7f800001,0x3f800000', '0x7fc00001'], ['fmla.4h', 0x0e420c20, '0x3c003c00,0x42004000', '0x42004000'],
    ['bfcvt', 0x1e634020, '0x3f818000', '0x3f82'], ['fcvtxn', 0x7e616820, '0x3ff0000004000000', '0x3f800001', 'd'], ['fcvt.nan', 0x1e624020, '0x7ff4000000000000', '0x7fe00000', 'd'],
    ['fjcvtzs', 0x1e7e0020, '0xc004000000000000', '0xfffffffe', 'dg'], ['fjcvtzs.z0', 0x1e7e0020, '0xc004000000000000', '0x0', 'dz'], ['fjcvtzs.z1', 0x1e7e0020, '0x401c000000000000', '0x1', 'dz'],
    ['fadd.fz', 0x1e222820, '0x1,0,0x01000000', '0x0', 'c'], ['fadd.dn', 0x1e222820, '0x7f800001,0x3f800000,0x02000000', '0x7fc00000', 'c'],
    ['frintx.rp', 0x1e274020, '0x40066666,0,0x00400000', '0x40400000', 'c'], ['fcvt.h.rz', 0x1e23c020, '0x3f801800,0,0x00c00000', '0x3c00', 'c'], ['fcvt.h.rn', 0x1e23c020, '0x3f801800,0,0', '0x3c01', 'c'],
  ];
  const A32: Case[] = [
    ['vfma', 0xeea00a81, '0xbf800002,0x3f800001,0x3f800001', '0x28800000'], ['vfnma', 0xee900ac1, '0xbf800002,0x3f800001,0x3f800001', '0xa8800000'],
    ['vfmaeq', 0x0ea00a81, '0xbf800002,0x3f800001,0x3f800001', '0xbf800002'],
    ['vcvt.s32', 0xeebd0ae0, '0,0x4f32d05e', '0x7fffffff'], ['vcvt.nan', 0xeebd0ae0, '0,0x7fc00000', '0x0'], ['vcvtr', 0xeebd0a60, '0,0x40200000', '0x2'], ['vcvt.u32', 0xeebc0ae0, '0,0x4f9502f9', '0xffffffff'],
    ['vrintm', 0xfebb0a60, '0,0xc02ccccd', '0xc0400000'], ['vrintr', 0xeeb60a60, '0,0x40200000', '0x40000000'], ['vrintm.neon', 0xf3ba0681, '0,0,0xc02ccccd', '0xc0400000'], ['vrint.neon.fz', 0xf3ba0681, '0,0,0x1', '0x0'],
    ['vcvtb.f16', 0xeeb30a60, '0xaaaa5555,0x3f800000', '0xaaaa3c00'], ['vcvtb.f32.nan', 0xeeb20a60, '0,0x12347e01', '0x7fc02000'],
    ['vadd.snan', 0xee300a81, '0,0x7f800001,0x3f800000', '0x7fc00001'], ['vmls.nan', 0xee000ac1, '0x3f800000,0x7fc00001,0x3f800000', '0xffc00001'],
    ['vadd.fz', 0xee300a81, '0,0x1,0x01000000', '0x0', 'c'], ['vcvtr.rm', 0xeebd0a60, '0,0x402ccccd,0x00800000', '0x2', 'c'], ['vcvtb.rz', 0xeeb30a60, '0,0x3f801800,0x00c00000', '0x3c00', 'c'],
  ];
  const le = (w: number) => { const b = Buffer.alloc(4); b.writeUInt32LE(w >>> 0); return b; };
  for (const [a64, cases] of [[true, A64], [false, A32]] as const) {
    const seq = ([, w, , , fl = '']: Case): number[] => (a64
      ? [...(fl.includes('c') ? [0xd51b4402, 0x1e270001, 0x1e270022] : fl.includes('d') ? [0x9e670001, 0x9e670022, 0x9e670043] : [0x1e270001, 0x1e270022, 0x1e270043]), w, fl.includes('z') ? 0x1a9f17e0 : fl.includes('g') ? 0xd503201f : fl.includes('d') ? 0x9e660000 : 0x1e260000, 0xd65f03c0]
      : [0xee000a10, 0xee001a90, fl.includes('c') ? 0xeee12a10 : 0xee012a10, w, 0xee100a10, 0xe12fff1e]);
    const code = Buffer.concat(cases.flatMap((c) => seq(c).map(le))), syms = Object.fromEntries(cases.map((c, i) => [`f${i}`, (a64 ? 0 : 0x1000) + 24 * i]));
    const f = a64 ? put('emu/fp64.elf', elf64(183, code, { syms })) : put('emu/fp32.elf', elf32([{ name: '.text', addr: 0x1000, data: code, x: true }], { machine: 40, type: 2, syms }));
    for (const [i, [name, , args, want]] of cases.entries()) {
      const r = await text('emulate', { target: f, func: `f${i}`, args: args.split(',') });
      assert.match(r, /stop: function return/, name); assert.equal(BigInt((r.match(/\b[rx]0 = (0x[0-9a-f]+)/) ?? [])[1] ?? -1), BigInt(want), name);
    }
  }
});

test('emulate: vector code on x86-64 and LoongArch, cpuid, masked stores', async () => {
  // LoongArch: vld v0, a0; vld v1, a1; vadd.w v0, v0, v1; vst v0, a0; ret
  const la = put('emu/vadd-la64.elf', elf64(258, hex('8000002c a100002c 00040b70 8000402c 2000004c'), { syms: { vadd: 0 } }));
  assert.match(await text('disassemble', { target: la, at: 'vadd', count: 5 }), /vadd\.w\s+vr0, vr0, vr1[\s\S]*vst\s+vr0, a0/);
  const r = await text('emulate', { target: la, func: 'vadd', args: ['hex:01000000 02000000 03000000 ffffffff', 'hex:10000000 20000000 30000000 02000000'] });
  assert.match(r, /stop: function return/); assert.match(r, /11 00 00 00 22 00 00 00 +33 00 00 00 01 00 00 00/); assert.doesNotMatch(r, /unknown behavior/);
  // x86-64: push rbx; mov eax, 0x80000002; cpuid; pop rbx; ret: the first letters of the processor's name
  const id = put('emu/cpuid-x64.elf', elf64(62, hex('53 b8020000 80 0fa2 5b c3'), { syms: { brand: 0 } }));
  const c = await text('emulate', { target: id, func: 'brand' });
  assert.match(c, /= 0x6973704f/); assert.match(c, /processor described to cpuid\/cpucfg: SSE 4\.2/);
  // maskmovdqu writes the bytes whose mask byte has its top bit set and leaves the others
  const mm = put('emu/maskmov-x64.elf', elf64(62, hex('f30f6f06 f30f6f0a 660ff7c1 c3'), { syms: { mask: 0 } }));
  const m = await text('emulate', { target: mm, func: 'mask', args: ['hex:' + 'aa'.repeat(16), 'hex:000102030405060708090a0b0c0d0e0f', 'hex:' + '8000'.repeat(8)] });
  assert.match(m, /00 aa 02 aa 04 aa 06 aa +08 aa 0a aa 0c aa 0e aa/);
});

test('grammar corrections: 32-bit addresses with an upper index register, SPARC branches on a register', async () => {
  // movzx eax, word [ebx + r12d*4]; ret — the grammar read [ebx]
  const x = put('emu/addr32.bin', hex('67420fb704a3 c3'));
  await data('open', { path: x, lang: 'x86:LE:64:default', base: 0x1000 });
  assert.match(await text('disassemble', { at: '0x1000', count: 1 }), /movzx\s+eax, word ptr \[ebx\+r12d\*4\]/i);
  assert.match(await text('pcode', { at: '0x1000', count: 1 }), /R12D/);
  assert.match(await text('decompile', { func: ['0x1000'] }), /R12D \* 4/i);
  // brz,pt %o0, 1f; mov 5, %o0 (delay slot); retl; mov 7, %o0; 1: retl; mov 9, %o0 — the test reads %o0 before the delay slot
  const s = put('emu/brz.bin', hex('02ca0004 90102005 81c3e008 90102007 81c3e008 90102009'));
  await data('open', { path: s, lang: 'sparc:BE:64:default', base: 0x10000 });
  assert.match(await text('emulate', { func: '0x10000', args: ['0'] }), /o0 = 0x9 /);
  assert.match(await text('emulate', { func: '0x10000', args: ['3'] }), /o0 = 0x7 /);
});

test('grammar corrections: 32-bit Arm Advanced SIMD and floating point, in the decoder and in the decompiler', async () => {
  const s = Sleigh.get('ARM:LE:32:v8');
  const lift = (h: string, thumb = false) => { const b = hex(h); try { const r = s.lift(0x1000n, () => b, s.context(thumb ? { TMode: 1 } : {})); return `${r.mnemonic} ${r.body} | ${r.ops.map((o) => s.fmtOp(o)).join('; ')}`; } catch (e) { return `! ${(e as Error).message}`; } };
  const want: [string, string | RegExp, boolean?][] = [
    // vtbl, vtbx: D registers (the grammar read r0, r9 and r6); vtbx keeps the lanes of its destination
    ['a909f6f3', 'vtbl.8 d16,{d22,d23},d25 | d16 = CALLOTHER[VectorTableLookup] d25, d22, 0x2:4'],
    ['e909f6f3', 'vtbx.8 d16,{d22,d23},d25 | d16 = CALLOTHER[VectorTableLookup] d16, d25, d22, 0x2:4'],
    // vqrshl by register did not decode; vfms did not decode, in Arm or Thumb code
    ['110502f2', 'vqrshl.s8 d0, d1, d2 | d0 = CALLOTHER[VectorRoundShiftLeft] d1, d2, 0x1:4, 0x0:1'],
    ['120c21f2', 'vfms.f32 d0,d1,d2 | d0 = CALLOTHER[vectorFusedMultiplySubtract] d0, d1, d2, 0x2:4'],
    ['21ef120c', 'vfms.f32 d0,d1,d2 | d0 = CALLOTHER[vectorFusedMultiplySubtract] d0, d1, d2, 0x2:4', true],
    // vqabs had a third register, vqneg was read as vqabs, 64-bit elements are reserved
    ['0437b0f3', 'vqabs.s8 d3,d4 | d3 = CALLOTHER[VectorAbs] d4, 0x1:4; d3 = CALLOTHER[SatQ] d3, 0x1:4, 0x0:1'],
    ['8437b0f3', 'vqneg.s8 d3,d4 | d3 = CALLOTHER[VectorNeg] d4, 0x1:1, 0x1:4; d3 = CALLOTHER[SatQ] d3, 0x1:4, 0x0:1'],
    ['0437bcf3', '! invalid instruction'],
    // fpinst and fpinst2 were mvfr1 and mvfr0
    ['102af9ee', 'vmrs r2,fpinst | r2 = COPY fpinst'], ['102ae9ee', 'vmsr fpinst,r2 | fpinst = COPY r2'],
    // vcmp: an unordered comparison sets the carry
    ['600ab4ee', /^vcmp\.f32 s0,s1 \|.* (\$U\w+:1) = FLOAT_LESSEQUAL s1, s0;.* (\$U\w+:1) = INT_OR \$U\w+:1, \$U\w+:1; \1 = INT_OR \1, \2;/],
    // accumulation reads the destination; the matrix product takes its sources in the printed (UAL) order
    ['023921f2', 'vmla.i32 d3,d1,d2 | d3 = CALLOTHER[VectorMultiplyAccumulate] d3, d1, d2, 0x4:4, 0x0:1'],
    ['440c22fc', 'vsmmla.s8 q0, q1, q2 | q0 = CALLOTHER[VectorWidenMultipyAccumulate] q0, q1, q2, 0x0:1'],
    // dot product by element in Thumb code: the element register is in the second halfword (the grammar took d1)
    ['21fe250d', 'vsdot.s8 d0,d1,d5[0x1] | $U42300:1 = COPY 0x1:1; d0 = CALLOTHER[VectorSignedDotProduct] d0, d1, d5, $U42300:1', true],
    // text in UAL
    ['8202b6f3', /^vqmovn\.s32 d0,q1 \|/], ['4202b6f3', /^vqmovun\.s32 d0,q1 \|/], ['c202b6f3', /^vqmovn\.u32 d0,q1 \|/], ['12088ff2', /^vshrn\.i16 d0, q1, #0x1 \|/],
    ['52089df3', /^vqrshrun\.s32 d0,q1, #0x3 \|/], ['0207b6f3', /^vcvt\.f32\.f16 q0,d2 \|/], ['8101b2f3', /^vzip\.8 d0,d1 \|/], ['110689f3', /^vqshlu\.s8 d0, d1, #0x1 \|/],
    // mrc, mrc2 with Rt 15 set the flags (they wrote pc), on every coprocessor; words of coprocessors 10 and 11 that are no
    // floating-point or Advanced SIMD instruction are UNDEFINED (they read as mcr p10 and as the vmov.u32 of mrc p11)
    ['10ff100e', /^mrceq p15,0x0,APSR_nzcv,cr0,cr0,0x0 \| (?!.*\bpc = ).*\bOV = INT_NOTEQUAL.*\bNG = INT_NOTEQUAL/],
    ['30f9fffe', /^mrc2 p9,0x7,APSR_nzcv,cr15,cr0,0x1 \| (?!.*\bpc = ).*\bOV = INT_NOTEQUAL.*\bNG = INT_NOTEQUAL/],
    ['100a20ee', '! invalid instruction'], ['900b90ee', '! invalid instruction'],
    // text in UAL: vmov.32, the list of one vld1 lane, # before a floating-point immediate, lower case
    ['900b30ee', /^vmov\.32 r0,d16\[0x1\] \|/], ['9f04e0f4', /^vld1\.16 \{d16\[0x2\]\},\[r0:16\] \|/],
    ['000bb6ee', 'vmov.f64 d0,#0x3fe0000000000000 | d0 = COPY 0x3fe0000000000000:8'],
    ['0009b7ee', /^vmov\.f16 s0,#0x3c00 \| \$U\w+:2 = FLOAT2FLOAT 0x3f800000:4; s0 = INT_ZEXT \$U\w+:2$/],
    ['00fe9908', /^vfmal\.f16 d0,s1,s2\[0x1\] \|/, true], ['91ef4b09', /^vmul\.f16 d0,d1,d3\[0x1\] \|/, true], ['000201f1', /^setend be \|/], ['21fb1230', /^smladx r0,r1,r2,r3 \|/, true],
    // Thumb: uxtb16 rotation (bit 6 clear, no ror #0), tbh, pld, adr, pop.w of one register, asr.w by 32
    ['3ffaacf9', /^uxtb16 r9, r12, ror #16 \|/, true], ['3ffaecf9', '! invalid instruction', true], ['31fa84f0', /^uxtab16 r0,r1,r4 \|/, true],
    ['d5e814f0', /^tbh \[r5,r4,lsl #0x1\] \| .*INT_MULT r4, 0x2:4/, true], ['95f81ef0', /^pld \[r5,#0x1e\] \| .*CALLOTHER\[HintPreloadData\]/, true],
    ['00a5', 'adr r5,0x1004 | r5 = COPY 0x1004:4', true], ['5df8048b', 'pop.w {r8} | r8 = LOAD ram[sp]; sp = INT_ADD sp, 0x4:4', true], ['4fea2002', /^asr\.w r2,r0,#0x20 \|/, true],
    // setpan (Armv8.1) in Arm and Thumb code; Thumb stm writes the base back even when it is in the list
    ['000210f1', 'setpan #0x1 | CALLOTHER[setPAN] 0x1:1'], ['10b6', 'setpan #0x0 | CALLOTHER[setPAN] 0x0:1', true],
    ['8ec1', /^stmia r1!,\{r1,r2,r3,r7\} \|.* r1 = COPY mult_addr$/, true],
    // a general register to a lane: the mask of the whole element, the value moved to the lane (the grammar masked half of
    // the element and left the value at lane 0)
    ['100b20ee', /^vmov\.32 d0\[0x1\],r0 \|.* (\$U\w+):8 = INT_LEFT 0xffffffff:8, (\$U\w+):1;.* (\$U\w+):8 = INT_ZEXT r0; (\$U\w+):8 = INT_LEFT \3:8, \2:1; \$U\w+:8 = INT_AND \4:8, \1:8;/],
    ['702b00ee', /^vmov\.16 d0\[0x1\],r2 \|.* = INT_LEFT 0xffff:8, /], ['302b60ee', /^vmov\.8 d0\[0x5\],r2 \|.* = INT_LEFT 0xff:8, /],
    // vqdmlal, vqdmlsl read the accumulator; vtrn, vzip, vuzp write both registers from both
    ['020991f2', /^vqdmlal\.s16 q0,d1,d2 \| q0 = CALLOTHER\[VectorDoubleMultiplyAccumulateLong\] q0, d1, d2, /],
    ['4a0791f2', /^vqdmlsl\.s16 q0, d1, d2\[0x1\] \|.* q0 = CALLOTHER\[VectorDoubleMultiplySubtractLong\] q0, d1, /],
    ['8100b6f3', /^vtrn\.16 d0,d1 \| (\$U\w+):8 = CALLOTHER\[VectorTranspose\] d0, d1, 0x2:4, 0x0:1; d1 = CALLOTHER\[VectorTranspose\] d0, d1, 0x2:4, 0x1:1; d0 = COPY \1:8$/],
    ['4201b6f3', /^vuzp\.16 q0,q1 \| (\$U\w+):16 = CALLOTHER\[VectorUnzip\] q0, q1, 0x2:4, 0x0:1; q1 = CALLOTHER\[VectorUnzip\] q0, q1, 0x2:4, 0x1:1; q0 = COPY \1:16$/],
    // vqdmulh by a scalar: the high half of the doubled product (the grammar called the widening vqdmull's operation)
    ['4a0c92f3', /^vqdmulh\.s16 q0, q1, d2\[0x1\] \|.* q0 = CALLOTHER\[VectorDoubleMultiplyHighHalf\] q1, /],
    // Thumb vmov.i8: the value built from the byte (the grammar exported the byte: 0x80 instead of 0x8080808080808080)
    ['c0ff100e', /^vmov\.i8 d16,#0x80 \|.* (\$U\w+):1 = COPY 0x80:1;.* d16 = COPY \$U\w+:8$/, true],
    // structure loads: one lane of four registers at index × size; the UNDEFINED forms do not decode (vld1 of one
    // register aligned to 256 bits)
    ['4f07a1f4', /^vld4\.16 \{d0\[0x1\],d1\[0x1\],d2\[0x1\],d3\[0x1\]\},\[r1\] \|.* = INT_MULT \$U\w+:4, 0x2:4; \$U\w+:4 = INT_ADD 0x300:4, /],
    ['2f0721f4', '! invalid instruction'],
  ];
  for (const [h, w, t] of want) { const got = lift(h, t); if (typeof w === 'string') assert.equal(got, w, h); else assert.match(got, w, h); }
  assert.equal(s.fixes.length, 314);
  // the decompiler engine reads the same corrected grammar
  const code = hex('110502f2 120c21f2 8037b0f3 023921f2 4239b0f3 130b51ec 1eff2fe1 00000000 21fe250d 51ec100b 7047 08bf 0844 7047');
  const f = put('emu/neon32.elf', elf32([{ name: '.text', addr: 0x1000, data: code, x: true }], { machine: 40, type: 2, syms: { f_arm: 0x1000, f_thumb: 0x1021, f_it: 0x102b } }));
  await data('open', { path: f });
  assert.match(await text('disassemble', { at: 'f_thumb', count: 1 }), /vsdot\.s8\s+d0,d1,d5\[0x1\]/);
  // in an IT block, the condition as UAL writes it (addeq; the grammar printed add.eq)
  assert.match(await text('disassemble', { at: 'f_it', count: 2 }), /\bit\s+eq\b[\s\S]*\baddeq\s+r0,r1\b/);
  const a = await text('decompile', { func: ['f_arm'] });
  for (const x of [/(\w+) = VectorRoundShiftLeft\(in_d1, in_d2, 1, 0\);/, /= vectorFusedMultiplySubtract\(\w+, in_d1, in_d2, 2\);/, /= VectorNeg\(\w+, 1, 1\);/, /(\w+) = VectorMultiplyAccumulate\(\1, in_d1, in_d2, 4, 0\);/, /= VectorTableLookup\((\w+), in_d2, \w+, 2\);/]) assert.match(a, x);
  assert.match(await text('decompile', { func: ['f_thumb'] }), /VectorSignedDotProduct\(in_d0, in_d1, in_d5, 1\)/);
  // structure loads as straight memory reads: vld2.32 {d0,d1},[r0] then s2 (d1's low half) is the second word; vld4.32
  // {d0[1],d1[1],d2[1],d3[1]},[r0] then s5 (d2's lane 1) is the third word
  const g = put('emu/vldn32.elf', elf32([{ name: '.text', addr: 0x1000, data: hex('8f0820f4 100a11ee 1eff2fe1 8f0ba0f4 900a12ee 1eff2fe1'), x: true }], { machine: 40, type: 2, syms: { f_vld2: 0x1000, f_vld4: 0x100c } }));
  await data('open', { path: g });
  assert.match(await text('decompile', { func: ['f_vld2'] }), /return \*\(undefined4 \*\)\(param_1 \+ 4\);/);
  assert.match(await text('decompile', { func: ['f_vld4'] }), /return \*\(undefined4 \*\)\(param_1 \+ 8\);/);
});

test('emulate: Arm structure loads and stores, big-endian registers and lanes, AArch64 instructions the grammar computes inexactly', () => {
  const M64 = (1n << 64n) - 1n, M128 = (1n << 128n) - 1n;
  // Words of Arm code (big-endian grammar: in big-endian order) run one after the other, with r1 at 64 bytes of a pattern
  // (0, 1, 2, … or 00 11 22 …) and r4 at zeros
  const run = (lang: string, words: number[], set: Record<string, bigint> = {}, pattern = (k: number) => k) => {
    const be = /:BE:/.test(lang), code = new Uint8Array(words.length * 4);
    words.forEach((w, i) => { for (let k = 0; k < 4; k++) code[4 * i + k] = be ? w >>> (24 - 8 * k) & 255 : w >>> (8 * k) & 255; });
    const p = loadRaw(code, { lang, base: 0x10000 }), e = new Emulator(p), a = e.alloc(64), b = e.alloc(64);
    e.writeBytes(e.dataAt(a), Uint8Array.from({ length: 64 }, (_, k) => pattern(k)));
    e.setReg('r1', BigInt(p.va(a))); e.setReg('r4', BigInt(p.va(b))); for (const [r, v] of Object.entries(set)) e.setReg(r, v);
    e.jumpTo(0x10000n); for (let i = 0; i < words.length; i++) e.step();
    return { d: (n: number) => e.reg(`d${n}`) & M64, r: (n: number) => e.reg(`r${n}`), out: () => Buffer.from(e.readBytes(e.dataAt(b), 24)).toString('hex') };
  };
  // vld4.8, vld3.16, vld2.32 {d0,…}: the grammar loaded every register off by one (d31, d0, d1, d2 for {d0,d1,d2,d3})
  // and wrote vld3/vld4 elements through a pointer the decompiler could not follow
  let x = run('ARM:LE:32:v8', [0xf421000f]);
  assert.deepEqual([0, 1, 2, 3].map(x.d), [0x1c1814100c080400n, 0x1d1915110d090501n, 0x1e1a16120e0a0602n, 0x1f1b17130f0b0703n]);
  x = run('ARM:LE:32:v8', [0xf421044f]); assert.deepEqual([0, 1, 2].map(x.d), [0x13120d0c07060100n, 0x15140f0e09080302n, 0x171611100b0a0504n]);
  x = run('ARM:LE:32:v8', [0xf421088f]); assert.deepEqual([0, 1].map(x.d), [0x0b0a090803020100n, 0x0f0e0d0c07060504n]);
  // vld4.16 one lane: the lane at index × 2 (the grammar used the index as a byte offset)
  x = run('ARM:LE:32:v8', [0xf4a1074f]); assert.deepEqual([0, 1, 2, 3].map(x.d), [0x01000000n, 0x03020000n, 0x05040000n, 0x07060000n]);
  // vst3.8 {d0,d1,d2},[r4]: interleaved
  x = run('ARM:LE:32:v8', [0xf404040f], { d0: 0x0706050403020100n, d1: 0x0f0e0d0c0b0a0908n, d2: 0x1716151413121110n });
  assert.equal(x.out(), '000810010911020a12030b13040c14050d15060e16070f17');
  // big-endian: element e is at bits e × size of a register, s0 is the low half of d0 (the grammar kept the
  // little-endian places of the s registers, put lanes at little-endian places and loaded vld1 elements as one value)
  const b11 = (k: number) => k * 0x11 & 255;
  x = run('ARM:BE:32:v8', [0xf421070f, 0xec532b10], {}, b11); assert.deepEqual([x.r(2), x.r(3)], [0x33221100n, 0x77665544n]);
  x = run('ARM:BE:32:v8', [0xed910b00, 0xec532b10], {}, b11); assert.deepEqual([x.r(2), x.r(3)], [0x44556677n, 0x00112233n]);
  x = run('ARM:BE:32:v8', [0xf421078f, 0xec532b10], {}, b11); assert.deepEqual([x.r(2), x.r(3)], [0x00112233n, 0x44556677n]);
  x = run('ARM:BE:32:v8', [0xed910a00], {}, b11); assert.equal(x.d(0), 0x112233n);
  // AArch64 (one instruction): saturating doubling multiplications by element (the grammar neither saturated nor rounded),
  // the rounding shifts with accumulation, suqadd, sabd, bsl on 64 bits (upper half cleared), fmlal (a half-precision
  // NaN becomes the single-precision result), fmov of half-precision vectors (0.75, not infinity)
  // (instructions are little-endian in both grammars; a z register is read whole, 256 bits)
  const a64 = (w: number, set: Record<string, bigint>, reg: string, lang = 'AARCH64:LE:64:v8A') => {
    const e = new Emulator(loadRaw(Uint8Array.from([0, 8, 16, 24].map((k) => w >>> k & 255)), { lang, base: 0x10000 }));
    for (const [r, v] of Object.entries(set)) e.setReg(r, v);
    e.jumpTo(0x10000n); e.step(); return reg[0] === 'z' ? e.reg(reg) : e.reg(reg) & M128;
  };
  const rep = (v: bigint, bits: number, n: number) => { let r = 0n; for (let i = 0; i < n; i++) r |= v << BigInt(bits * i); return r; };
  assert.equal(a64(0x4f77d041, { q2: rep(0x8000n, 16, 8), q7: 0x8000n << 48n }, 'q1'), rep(0x7fffn, 16, 8));            // sqrdmulh v1.8H, v2.8H, v7.H[3]
  assert.equal(a64(0x0f47d041, { q2: rep(0x4000n, 16, 8), q7: 1n }, 'q1'), rep(1n, 16, 4));                            // sqrdmulh v1.4H, v2.4H, v7.H[0]
  assert.equal(a64(0x5f473041, { q1: 0x7fffffffn, q2: 0x4000n, q7: 0x4000n }, 'q1'), 0x7fffffffn);                     // sqdmlal s1, h2, v7.H[0]
  assert.equal(a64(0x5f473041, { q1: 0x10n, q2: 3n, q7: 5n }, 'q1'), 0x2en);
  assert.equal(a64(0x6f6f376a, { q10: 0xce2bf5f9a2053bd3aa9474eca5353be8n, q27: 0x194a528030551aadf31e968d182beb2an }, 'q10'), 0xce2c029ecb4553feaa94ee7bf07bc7fen); // ursra v10.2D, v27.2D, #17
  assert.equal(a64(0x0f163702, { q2: 0xed79af6fca1047859ef058552aace7a8n, q24: 0x6da80e2ae1c27b9c788434443f95a302n }, 'q2'), 0x9f0e58622abce791n); // srsra v2.4H, v24.4H, #10
  assert.equal(a64(0x4ee03823, { q3: 0xbb9f0be7069b1456e62d2d9e30474671n, q1: 0xd138b27129a8c88a278b8a168fe54f32n }, 'q3'), 0x7fffffffffffffff0db8b7b4c02c95a3n); // suqadd v3.2D, v1.2D
  assert.equal(a64(0x4eae771a, { q24: 0x200eb164326b04d50cc0380d73f2204dn, q14: 0x3a1101695db9a2975485ba229bf0f382n }, 'q26'), 0x1a0250052b4e9dc247c58215d8012ccbn); // sabd v26.4S
  assert.equal(a64(0x2e671e3b, { q27: 0x674b8a3ed7846638332a38b9f3997647n, q17: 0x06c4323190c81c70fb8cefb3a92d2d4en, q7: 0x5b1e1dc08c6c63f302527cbaf5665158n }, 'q27'), 0x33586cb3a56f255en); // bsl v27.8B
  assert.equal(a64(0x4e3eef05, { q5: 0xf908a0be4efdd0116b0ec7aecc909433n, q24: 0x2f0c850a4a1ec15cd4940086c419b244n, q30: 0x18423dc5a0acf538ff76ad9d7266071fn }, 'q5'), 0xffeec0004efdd0116b0ec7aecc909433n); // fmlal v5.4S
  assert.equal(a64(0x4f03fd0e, {}, 'q14'), rep(0x3a00n, 16, 8));                                                       // fmov v14.8H, #0.75
  // the forms whose immediate, registers or element fixa64.ts corrects, against the Arm manual's pseudocode; a result
  // computed from the text clears the Z register above it (bits 128 to 255), as an Advanced SIMD instruction does
  const Z1 = (1n << 256n) - 1n;
  for (const lang of ['AARCH64:LE:64:v8A', 'AARCH64:BE:64:v8A']) {
    assert.equal(a64(0x5f0f766b, { q19: 1n, z11: Z1 }, 'z11', lang), 0x7fn, lang);                                     // sqshl b11, b19, #7 (saturated)
    assert.equal(a64(0x7f0f766b, { q19: 0x30n }, 'q11', lang), 0xffn, lang);                                           // uqshl b11, b19, #7
    assert.equal(a64(0x5f0b95ea, { q15: 0x1234n, q10: 0x5555n }, 'q10', lang), 0x7fn, lang);                          // sqshrn b10, h15, #5 (h15, not b10's register)
    assert.equal(a64(0x7f0b85ea, { q15: 0x8000n }, 'q10', lang), 0n, lang);                                            // sqshrun b10, h15, #5
    assert.equal(a64(0x7f7f5420, { q0: 0x1234567890abcdefn, q1: 3n }, 'q0', lang), 0x9234567890abcdefn, lang);         // sli d0, d1, #63
    assert.equal(a64(0x7f6126f4, { q23: 0xc0000000n }, 'q20', lang), 2n, lang);                                        // urshr d20, d23, #31
    assert.equal(a64(0x7f1cfc20, { q1: 0x4100n }, 'q0', lang), 0x28n, lang);                                           // fcvtzu h0, h1, #4
    assert.equal(a64(0x7f7cfc20, { q1: 0x4004000000000000n }, 'q0', lang), 0x28n, lang);                               // fcvtzu d0, d1, #4
    assert.equal(a64(0x0f1ce420, { q1: rep(0x28n, 16, 4) }, 'q0', lang), rep(0x4100n, 16, 4), lang);                    // scvtf v0.4H, v1.4H, #4
    assert.equal(a64(0x6f1ce420, { q1: rep(0xffd8n, 16, 8) }, 'q0', lang), rep(0x6bffn, 16, 8), lang);                  // ucvtf v0.8H, v1.8H, #4 (4093.5 → 4094)
    assert.equal(a64(0x0fb20820, { q0: 0x3f800000n, q1: 0x40003c00n, q2: 0x4200n << 112n }, 'q0', lang), 0x40c0000040800000n, lang); // fmlal v0.2S, v1.2H, v2.H[7]
    assert.equal(a64(0x4ff2f820, { q0: rep(0x3f800000n, 32, 4), q1: rep(0x3fc00000n, 32, 4), q2: 0x4000n << 112n }, 'q0', lang), rep(0x40800000n, 32, 4), lang); // bfmlalt v0.4S, v1.8H, v2.H[7]
    assert.equal(a64(0x4fa2f820, { q1: rep(1n, 8, 16), q2: 0x0302ff01n << 96n }, 'q0', lang), rep(5n, 32, 4), lang);     // usdot v0.4S, v1.16B, v2.4B[3]
    assert.equal(a64(0x4f22f820, { q1: rep(1n, 8, 16), q2: 0x0302ff01n << 96n }, 'q0', lang), rep(0x105n, 32, 4), lang); // sudot v0.4S, v1.16B, v2.4B[3]
    assert.equal(a64(0x0f7cf9ff, { q15: 0x3f803f8040003f80n, q28: 0x3f804040n << 96n, q31: 0n }, 'q31', lang), 0x4080000040a00000n, lang); // bfdot v31.2S, v15.4H, v28.2H[3]
    assert.equal(a64(0x6f821820, { q0: 0n, q1: 0x404000000000000040000000n, q2: 0x40e0000040a00000n << 64n }, 'q0', lang), 0x41a80000417000004160000041200000n, lang); // fcmla v0.4S, v1.4S, v2.S[1], #0
    assert.equal(a64(0x6f621820, { q0: 0n, q1: 0x380000003c00n, q2: 0x42004000n << 96n }, 'q0', lang), 0x3e003c0042004000n, lang); // fcmla v0.8H, v1.8H, v2.H[3], #0
    assert.equal(a64(0x4eae771a, { q24: 0x200eb164326b04d50cc0380d73f2204dn, q14: 0x3a1101695db9a2975485ba229bf0f382n, z26: Z1 }, 'z26', lang), 0x1a0250052b4e9dc247c58215d8012ccbn, lang); // sabd v26.4S
  }
});

test('grammar corrections: AArch64 (little-endian, big-endian, Apple), the same in the decoder and in the decompiler', async () => {
  for (const id of ['AARCH64:LE:64:v8A', 'AARCH64:BE:64:v8A', 'AARCH64:LE:64:AppleSilicon']) {
    const s = Sleigh.get(id);
    assert.deepEqual(s.fixes.filter((f) => f.startsWith('error:')), [], id);
    assert.equal(s.fixes.length, 394, id);
    assert.deepEqual(a64Xml(slaToXmlV3(readFileSync(join(enginesDir(), 'sleigh', language(id).sla))).toString('utf8')).done, s.fixes, id);
  }
  // text and p-code (the second form: big-endian, where it differs: the places of the elements and of the Z register)
  const lift = (id: string, w: number) => { const s = Sleigh.get(id), b = Uint8Array.from([0, 8, 16, 24].map((k) => w >>> k & 255)), r = s.lift(0x1000n, () => b, s.context({})); return `${r.mnemonic} ${r.body} | ${r.ops.map((o) => s.fmtOp(o)).join('; ')}`; };
  const want: [number, string | RegExp, (string | RegExp)?][] = [
    // frintm (towards minus infinity: FLOOR, not ROUND), fcvtms (FLOOR then TRUNC)
    [0x1e654020, 'frintm d0, d1 | d0 = FLOOR d1; register[0x5008]:8 = COPY 0x0:8; register[0x5010]:8 = COPY 0x0:8; register[0x5018]:8 = COPY 0x0:8', 'frintm d0, d1 | d0 = FLOOR d1; register[0x5010]:8 = COPY 0x0:8; register[0x5008]:8 = COPY 0x0:8; register[0x5000]:8 = COPY 0x0:8'],
    [0x9e700000, /^fcvtms x0, d0 \| (\$U\w+):8 = FLOOR d0; x0 = TRUNC \1:8$/],
    // scalar left shifts by immediate: immh:immb − esize (the grammar read the right shifts' esize − shift)
    [0x5f0f766b, 'sqshl b11, b19, #0x7 | b11 = CALLOTHER[NEON_sqshl] b19, 0x7:1'],
    [0x7f7f5420, 'sli d0, d1, #0x3f | d0 = CALLOTHER[NEON_sli] d0, d1, 0x3f:1'],
    [0x7f6126f4, 'urshr d20, d23, #0x1f | d20 = CALLOTHER[NEON_urshr] d23, 0x1f:1'],
    // scalar sqshrn: the source register (the grammar read the destination's)
    [0x5f0b95ea, 'sqshrn b10, h15, #0x5 | b10 = CALLOTHER[NEON_sqshrn] b10, h15, 0x5:1'],
    // halfword elements by H:L:M (fmlal read H:L; bfmlalt did not decode)
    [0x0fb20820, /^fmlal v0\.2S, v1\.2H, v2\.H\[0x7\] \| d0 = CALLOTHER\[NEON_fmlal\] d0, d1, register\[0x504e\]:2;/, /^fmlal v0\.2S, v1\.2H, v2\.H\[0x7\] \| d0 = CALLOTHER\[NEON_fmlal\] d0, d1, register\[0x5050\]:2;/],
    [0x4ff2f820, 'bfmlalt v0.4S, v1.8H, v2.H[0x7] | q0 = CALLOTHER[NEON_bfmlalt] q0, q1, register[0x504e]:2', 'bfmlalt v0.4S, v1.8H, v2.H[0x7] | q0 = CALLOTHER[NEON_bfmlalt] q0, q1, register[0x5050]:2'],
    // dot products and complex multiplications by element: the group or pair of the index, given to the operation
    [0x4fa2f820, 'usdot v0.4S, v1.16B, v2.B[3] | q0 = CALLOTHER[NEON_usdot] q0, q1, register[0x504c]:4', 'usdot v0.4S, v1.16B, v2.B[3] | q0 = CALLOTHER[NEON_usdot] q0, q1, register[0x5050]:4'],
    [0x4f22f820, 'sudot v0.4S, v1.16B, v2.B[3] | q0 = CALLOTHER[NEON_sudot] q0, q1, register[0x504c]:4', 'sudot v0.4S, v1.16B, v2.B[3] | q0 = CALLOTHER[NEON_sudot] q0, q1, register[0x5050]:4'],
    [0x0f7cf9ff, 'bfdot v31.2S, v15.4H, v28.H[3] | q31 = CALLOTHER[NEON_bfdot] q31, q15, register[0x538c]:4', 'bfdot v31.2S, v15.4H, v28.H[3] | q31 = CALLOTHER[NEON_bfdot] q31, q15, register[0x5390]:4'],
    [0x6f821820, 'fcmla v0.4S, v1.4S, v2.S[1], #0x0 | q0 = CALLOTHER[NEON_fcmla] q0, q1, register[0x5048]:8, 0x0:2, 0x4:1', 'fcmla v0.4S, v1.4S, v2.S[1], #0x0 | q0 = CALLOTHER[NEON_fcmla] q0, q1, register[0x5050]:8, 0x0:2, 0x4:1'],
    [0x6f621820, 'fcmla v0.8H, v1.8H, v2.H[3], #0x0 | q0 = CALLOTHER[NEON_fcmla] q0, q1, register[0x504c]:4, 0x0:2, 0x2:1', 'fcmla v0.8H, v1.8H, v2.H[3], #0x0 | q0 = CALLOTHER[NEON_fcmla] q0, q1, register[0x5050]:4, 0x0:2, 0x2:1'],
    // bic of a shifted immediate printed with its shift
    [0x6f053560, /^bic v0\.4S, #0xab, LSL #8 \| (\$U\w+):4 = INT_NEGATE 0xab00:4; s0 = INT_AND s0, \1:4;/],
    // barriers with a reserved option decode (dmb #0, dsb #8), the others as before
    [0xd50330bf, 'dmb #0x0 | CALLOTHER[DataMemoryBarrier] 0x0:1, 0x0:1'],
    [0xd503389f, 'dsb #0x8 | CALLOTHER[DataSynchronizationBarrier] 0x2:1, 0x0:1, 0x0:1'],
    [0xd5033f9f, 'dsb SY | CALLOTHER[DataSynchronizationBarrier] 0x3:1, 0x3:1, 0x0:1'],
  ];
  for (const [w, le, be] of want) for (const [id, x] of [['AARCH64:LE:64:v8A', le], ['AARCH64:BE:64:v8A', be ?? le]] as const) {
    const got = lift(id, w), at = `${id} ${w.toString(16)}`; if (typeof x === 'string') assert.equal(got, x, at); else assert.match(got, x, at);
  }
  // the decompiler engine reads the same corrected grammar
  const w = [0x1e654000, 0xd65f03c0, 0x9e700000, 0xd65f03c0, 0x5f0f7400, 0xd65f03c0, 0xd50330bf, 0xd65f03c0, 0x5f0b9420, 0xd65f03c0, 0xd503389f, 0xd65f03c0];
  const code = new Uint8Array(4 * w.length); w.forEach((x, i) => new DataView(code.buffer).setUint32(4 * i, x, true));
  await data('open', { path: put('emu/a64fix.elf', elf64(183, code, { syms: { f_floor: 0, f_fcvtms: 8, f_sqshl: 16, f_dmb: 24, f_sqshrn: 32, f_dsb: 40 } })) });
  assert.match(await text('decompile', { func: ['f_floor'] }), /return FLOOR\(param_1\);/);
  assert.match(await text('decompile', { func: ['f_fcvtms'] }), /return \(longlong\)FLOOR\(param_1\);/);
  assert.match(await text('decompile', { func: ['f_sqshl'] }), /= NEON_sqshl\(param_1, 7\);/);
  assert.match(await text('decompile', { func: ['f_dmb'] }), /DataMemoryBarrier\(0, 0\);/);
  assert.match(await text('decompile', { func: ['f_sqshrn'] }), /= NEON_sqshrn\(param_1, param_2, 5\);/);
  assert.match(await text('decompile', { func: ['f_dsb'] }), /DataSynchronizationBarrier\(2, 0, 0\);/);
});

test('grammar corrections: each 32-bit Arm grammar takes its own, whole, the same in the decoder and in the decompiler', () => {
  const digests = new Map<string, string>(), sha1 = (t: string | Buffer) => createHash('sha1').update(t).digest('hex');
  // little-endian, big-endian (whose Thumb code reads the element register of vfmal and vfmsl by a scalar right already,
  // and which alone takes the places of the s registers, the big-endian lanes and vld1/vst1 element by element)
  const want: Record<string, [number, number]> = { v8: [314, 353], 'v8-m': [315, 354], v7: [308, 347], v6: [65, 65], v5t: [9, 9], v5: [3, 3], v4t: [7, 7], v4: [2, 2] };
  for (const [v, counts] of Object.entries(want)) ['LE', 'BE'].forEach((e, i) => {
    const id = `ARM:${e}:32:${v}`, s = Sleigh.get(id);
    assert.deepEqual(s.fixes.filter((f) => f.startsWith('error:')), [], id);
    assert.equal(s.fixes.length, counts[i], id);
    // instructions of later architectures only where they exist: setpan (Armv8.1-A), vrint (Armv8)
    assert.equal(s.fixes.includes('setpan'), v === 'v8', id); assert.equal(s.fixes.includes('vrint'), v === 'v8', id);
    // MVE (v8-M) lane moves: the mask of the whole element; an extract prints the register first
    if (v === 'v8-m') {
      // (halfwords in memory order: big-endian in the big-endian grammar)
      const lift = (h: string) => { const b = hex(e === 'BE' ? h.replace(/(..)(..)/g, '$2$1') : h), r = s.lift(0x1000n, () => b, s.context({ TMode: 1 })); return `${r.mnemonic} ${r.body} | ${r.ops.map((o) => s.fmtOp(o)).join('; ')}`; };
      assert.match(lift('20ee100b'), /^vmov\.32 q0\[0x1\], r0 \| \$U\w+:16 = INT_ZEXT 0xffffffff:4;/, id);
      assert.match(lift('10ee700b'), /^vmov\.s16 r0, q0\[0x1\] \|.* = INT_ZEXT 0xffff:2;.* r0 = INT_SEXT /, id);
      assert.match(lift('d0ee700b'), /^vmov\.u8 r0, q0\[0x3\] \|.* = INT_ZEXT 0xff:1;.* r0 = INT_ZEXT /, id);
    }
    // the mnemonic ends at the first piece " " of the text (the operands follow)
    const root = s.syms.find((x) => x?.name === 'instruction' && x.ctors);
    for (const c of root.ctors) { const at = c.pieces.indexOf(' '); assert.ok(c.first === at || (at < 0 && c.first === c.pieces.length), `${id}: ${JSON.stringify(c.pieces)}`); }
    // the decompiler's grammar (XML) gets the same corrections
    const l = language(id), r = armXml(slaToXmlV3(readFileSync(join(enginesDir(), 'sleigh', l.sla))).toString('utf8'));
    assert.deepEqual(r.done, s.fixes, id); digests.set(l.sla, sha1(r.xml));
  });
  // the decompiler engine stores the corrected grammars: their digest is recorded with the version of the corrections
  for (const sla of readdirSync(join(enginesDir(), 'sleigh')).filter((f) => f.endsWith('.sla') && fixable(f) && !digests.has(f)))
    digests.set(sla, sha1(fixXml(slaToXmlV3(readFileSync(join(enginesDir(), 'sleigh', sla))), sla)));
  const all = sha1([...digests].sort().map(([k, v]) => `${k} ${v}\n`).join(''));
  assert.equal(digests.size, 56);
  assert.equal(all, FIXES.sha1, `the corrections of the grammars changed: raise FIXES.version in src/engines/sleigh/fixes.ts and record sha1 '${all}'`);
});

// ------------------------------------------------------------------------------------------- PowerPC
const ppcWords = (le: boolean, ws: number[]) => { const b = Buffer.alloc(4 * ws.length); ws.forEach((w, i) => (le ? b.writeUInt32LE(w >>> 0, 4 * i) : b.writeUInt32BE(w >>> 0, 4 * i))); return b; };
/** One PowerPC instruction run at 0x100000, with the 64 bytes 00 01 02 … at 0x200000. */
function ppcOne(lang: string, word: number, sets: Record<string, bigint> = {}) {
  const code = Buffer.alloc(0x100100); ppcWords(/:LE:/.test(lang), [word]).copy(code); for (let i = 0; i < 64; i++) code[0x100000 + i] = i;
  const e = new Emulator(loadRaw(code, { lang, base: 0x100000 })); for (const [r, v] of Object.entries(sets)) e.setReg(r, v);
  e.jumpTo(0x100000n); const r = e.step(); return { e, text: `${r.insn.mnemonic.trim()} ${r.insn.body}`.trim() };
}
const branchTo = (p: any, at: number) => at + (((p.num(at, 4) & 0x3fffffc) << 6) >> 6);

test('PowerPC objects: ELFv1 descriptors and their TOC pointer, 64-bit absolute addresses, ELFv2 local entries, 32-bit calls through the PLT and the GOT', () => {
  // 64-bit big-endian ELFv1: f calls g by its descriptor and g returns r2 + 1; h builds the address of x from @highest, @higher, @h, @l
  const v1 = elfObject({
    bits: 64, le: false, machine: 21, flags: 1,
    secs: [{ name: '.text', x: true, data: ppcWords(false, [0x7c0802a6, 0xf8010010, 0xf821ff91, 0x48000001, 0x60000000, 0x38210070, 0xe8010010, 0x7c0803a6, 0x4e800020, 0x38620001, 0x4e800020, 0x3c600000, 0x60630000, 0x786307c6, 0x64630000, 0x60630000, 0x4e800020]) },
      { name: '.opd', w: true, data: new Uint8Array(72) }, { name: '.data', w: true, data: new Uint8Array(8).fill(7) }],
    syms: [{ name: '.text', sec: 0, type: 3, bind: 0 }, { name: 'f', sec: 1, value: 0, size: 0x24, type: 2 }, { name: 'g', sec: 1, value: 24, size: 8, type: 2 }, { name: 'h', sec: 1, value: 48, size: 0x18, type: 2 }, { name: 'x', sec: 2, size: 8, type: 1 }],
    relas: [{ sec: 0, off: 0x0c, type: 10, sym: 'g' }, { sec: 0, off: 0x2e, type: 41, sym: 'x' }, { sec: 0, off: 0x32, type: 39, sym: 'x' }, { sec: 0, off: 0x3a, type: 5, sym: 'x' }, { sec: 0, off: 0x3e, type: 4, sym: 'x' },
      ...[0, 0x24, 0x2c].flatMap((at, i) => [{ sec: 1, off: 24 * i, type: 38, sym: '.text', addend: at }, { sec: 1, off: 24 * i + 8, type: 51, sym: 0 as const }])],
  });
  const p = loadProgram(v1, {}), f = p.byName.get('f')!, g = p.byName.get('g')!, desc = [...p.symsAt.values()].find((s) => s.name === 'f' && s.kind === 'data')!;
  assert.equal(p.arch.lang, 'PowerPC:BE:64:default'); assert.deepEqual(p.loadWarnings, []);
  assert.ok(p.isExec(f) && p.isExec(g) && desc && !p.isExec(desc.addr) && desc.size === 24, 'the names lead to the code, each descriptor stays as data');
  assert.equal(branchTo(p, f + 12), g, 'bl reaches the code of g, not its descriptor');
  const toc = p.va(p.toc!), r1 = new Emulator(p).call(f, []);
  assert.equal(r1.stop, 'function return'); assert.equal(r1.ret, toc + 1n, 'r2 from the descriptor');
  assert.equal(new Emulator(p).call(desc.addr, []).ret, toc + 1n, 'called by its descriptor');
  assert.equal(new Emulator(p).call(p.byName.get('h')!, []).ret, p.va(p.byName.get('x')!));
  // 64-bit little-endian ELFv2: a call that keeps r2 enters g at its local entry (st_other 3: 8 bytes on)
  const v2 = elfObject({
    bits: 64, le: true, machine: 21, flags: 2,
    secs: [{ name: '.text', x: true, data: ppcWords(true, [0x7c0802a6, 0xf8010010, 0xf821ffe1, 0x48000001, 0x60000000, 0x38210020, 0xe8010010, 0x7c0803a6, 0x4e800020, 0x38600007, 0x60000000, 0x38630001, 0x4e800020]) }],
    syms: [{ name: 'f', sec: 0, size: 0x24, type: 2 }, { name: 'g', sec: 0, value: 0x24, size: 16, type: 2, other: 3 << 5 }], relas: [{ sec: 0, off: 0x0c, type: 10, sym: 'g' }],
  });
  const q = loadProgram(v2, {});
  assert.equal(new Emulator(q).call(q.byName.get('f')!, [100n]).ret, 101n); assert.equal(new Emulator(q).call(q.byName.get('g')!, [100n]).ret, 8n, 'the global entry');
  // 32-bit: the addend of PLTREL24 (0x8000) locates .got2 for the linker's stub, it does not move the target; GOT16 is relative to _GLOBAL_OFFSET_TABLE_
  const v3 = elfObject({
    bits: 32, le: false, machine: 20,
    secs: [{ name: '.text', x: true, data: ppcWords(false, [0x7c0802a6, 0x90010004, 0x9421fff0, 0x48000001, 0x813e0000, 0x4e800020]) }, { name: '.data', w: true, data: new Uint8Array(4) }],
    syms: [{ name: 'f', sec: 0, size: 24, type: 2 }, { name: 'x', sec: 1, size: 4, type: 1 }, { name: 'memset' }],
    relas: [{ sec: 0, off: 0x0c, type: 18, sym: 'memset', addend: 0x8000 }, { sec: 0, off: 0x12, type: 14, sym: 'x' }],
  });
  const s3 = loadProgram(v3, {}), f3 = s3.byName.get('f')!;
  assert.deepEqual(s3.loadWarnings, []); assert.equal(s3.symsAt.get(branchTo(s3, f3 + 12))?.name, 'memset');
  assert.equal(s3.ptrs.get(s3.toc! - 0x8000 + ((s3.num(f3 + 16, 4) << 16) >> 16)), s3.byName.get('x'), 'the GOT slot of x, from _GLOBAL_OFFSET_TABLE_ (.TOC. − 0x8000)');
});

test('PowerPC variants: isel with the classic vectors keeps the 32-bit grammar (32-bit carries and CR0), isel alone takes the e500mc one', () => {
  const obj = (ws: number[], bits: 32 | 64) => loadProgram(elfObject({ bits, le: false, machine: bits === 64 ? 21 : 20, flags: bits === 64 ? 1 : 0, secs: [{ name: '.text', x: true, data: ppcWords(false, ws) }], syms: [], relas: [] }), {}).arch.lang;
  const isel: number[] = Array(30).fill(0x7c64289e), vec: number[] = [...Array(30).fill(0x7c0018ce), ...Array(30).fill(0x10011000)];
  assert.equal(obj([...isel, ...vec], 32), 'PowerPC:BE:32:default'); assert.equal(obj(isel, 32), 'PowerPC:BE:32:e500mc');
  assert.equal(obj(vec, 32), 'PowerPC:BE:32:default'); assert.equal(obj(isel, 64), 'PowerPC:BE:64:A2ALT');
  // 64-bit code with the instructions of the POWER7 and later (lbarx, stbcx., VSX loads): the decompiler engine has no second grammar
  assert.equal(obj([0x7ca01868, 0x7c801d6d, 0x7e006619, 0x38600000], 64), 'PowerPC:BE:64:A2ALT'); assert.equal(obj(Array(30).fill(0x38600000), 64), 'PowerPC:BE:64:default');
  assert.equal(obj(Array(30).fill(0x7c642868), 32), 'PowerPC:BE:32:default', '32-bit code keeps its grammar');
});

test('PowerPC: what the G2 grammars lack is read by the Power ISA 3.0 one, with the 32-bit results of the 32-bit grammar', () => {
  const s = Sleigh.get('PowerPC:BE:32:default'), dis = (w: number) => { const b = Buffer.alloc(16); b.writeUInt32BE(w); const i = s.disasm(0x1000n, () => b, s.context({})); return `${i.mnemonic.trim()} ${i.body}`; };
  assert.equal(s.other()?.lang.id, 'PowerPC:BE:64:A2ALT-32addr'); assert.equal(Sleigh.get('PowerPC:BE:64:A2ALT').other(), null);
  assert.equal(dis(0x7e006619), 'lxvw4x vs48,0,r12'); assert.equal(dis(0x7c64289e), 'iseleq r3,r4,r5,cr0'); assert.equal(dis(0xf4610019), 'lxv vs35,0x10(r1)');
  const B = 'PowerPC:BE:32:default';
  assert.equal(ppcOne(B, 0x7e006619, { r12: 0x200004n }).e.reg('vs48'), 0x0405060708090a0b0c0d0e0f10111213n, 'lxvw4x: four words from memory');
  assert.equal(ppcOne(B, 0x7c64289e, { r4: 0x11n, r5: 0x22n, cr0: 2n }).e.reg('r3'), 0x11n); assert.equal(ppcOne(B, 0x7c64289e, { r4: 0x11n, r5: 0x22n, cr0: 4n }).e.reg('r3'), 0x22n);
  const add = ppcOne(B, 0x7c642814, { r4: 0xffffffffn, r5: 1n });
  assert.equal(add.text, 'addc r3,r4,r5'); assert.deepEqual([add.e.reg('r3'), add.e.reg('xer_ca')], [0n, 1n], 'carry out of bit 0 of the word, as in 32-bit mode');
  assert.equal(ppcOne(B, 0x7c4300e7, { vs34: 0x0102030405060708090a0b0c0d0e0f10n }).e.reg('r3'), 0x05060708n, 'mfvsrwz');
  assert.equal(ppcOne(B, 0x7c4301e7, { r3: 0xdeadbeefn }).e.reg('vs34') >> 64n, 0xdeadbeefn, 'mtvsrwz');
  assert.equal(ppcOne(B, 0x7c8302f4, { r4: 0xf0f0000fn }).e.reg('r3'), 12n, 'popcntw');
  assert.equal(ppcOne('PowerPC:BE:64:default', 0x7e006619, { r12: 0x200004n }).e.reg('vs48'), 0x0405060708090a0b0c0d0e0f10111213n, 'the 64-bit G2 grammar as well');
});

test('PowerPC: the decoder prints DS and DQ displacements, mtfsfi and cbcdtd as the ISA writes them, and the plans read them so', () => {
  for (const id of ['PowerPC:BE:64:A2ALT', 'PowerPC:LE:64:A2ALT']) {
    const s = Sleigh.get(id), le = id.includes(':LE:'), dis = (w: number) => { const b = Buffer.alloc(16); if (le) b.writeUInt32LE(w); else b.writeUInt32BE(w); const i = s.disasm(0x1000n, () => b, s.context({})); return `${i.mnemonic.trim()} ${i.body}`; };
    assert.equal(s.fixes.filter((f: string) => f.startsWith('text:')).length, 5, id); assert.equal(s.fixes.length, 20, id); assert.ok(s.fixes.every((f: string) => !f.startsWith('error')), id);
    for (const [w, t] of [[0xf4610019, 'lxv vs35,0x10(r1)'], [0xf461fff9, 'lxv vs35,-0x10(r1)'], [0xf460fffd, 'stxv vs35,-0x10(0)'], [0xf4610012, 'stxsd v3,0x10(r1)'], [0xe4610013, 'lxssp v3,0x10(r1)'],
      [0xe4810010, 'lfdp f4,0x10(r1)'], [0xf4810010, 'stfdp f4,0x10(r1)'], [0xff80110c, 'mtfsfi 0x7,0x1'], [0xff81f10c, 'mtfsfi 0x7,0xf,1'], [0x7c830274, 'cbcdtd r3,r4'], [0x7c830234, 'cdtbcd r3,r4'],
      [0xe8610012, 'lwa r3,0x10(r1)'], [0xe0610020, 'lq r3,0x20(r1)'], [0xf8010010, 'std r0,0x10(r1)']] as const) assert.equal(dis(w), t, `${id} ${w.toString(16)}`);
  }
  assert.equal(ppcOne('PowerPC:BE:64:A2ALT', 0xf4610019, { r1: 0x200000n }).e.reg('vs35'), 0x101112131415161718191a1b1c1d1e1fn);
  assert.equal(ppcOne('PowerPC:LE:64:A2ALT', 0xf4610019, { r1: 0x200000n }).e.reg('vs35'), 0x1f1e1d1c1b1a19181716151413121110n);
  const pair = ppcOne('PowerPC:BE:64:A2ALT', 0xe4810010, { r1: 0x200000n }).e; assert.deepEqual([pair.reg('f4'), pair.reg('f5')], [0x1011121314151617n, 0x18191a1b1c1d1e1fn], 'lfdp');
  assert.equal(ppcOne('PowerPC:BE:64:A2ALT', 0xe4610013, { r1: 0x200000n }).e.reg('vs35') >> 64n, 0x3a02224260000000n, 'lxssp: the single 0x10111213 as a double');
});

test('PowerPC: the p-code of lbarx, lharx, lwarx, stxvw4x, vextract*, vmsumudm, fctid, fctiw corrected in the decoder and in the decompiler', async () => {
  for (const id of ['PowerPC:BE:64:A2ALT', 'PowerPC:LE:64:A2ALT']) {
    const s = Sleigh.get(id), le = id.includes(':LE:');
    const lift = (w: number) => { const b = Buffer.alloc(16); if (le) b.writeUInt32LE(w); else b.writeUInt32BE(w); const r = s.lift(0x1000n, () => b, s.context({})); return `${r.mnemonic.trim()} ${r.body} | ${r.ops.map((o: any) => s.fmtOp(o)).join('; ')}`; };
    assert.match(lift(0x7c642868), /^lbarx r3,r4,r5,0x0 \| (\$U\w+:8) = INT_ADD r4, r5; RESERVE = COPY 0x1:1; RESERVE_LENGTH = COPY 0x1:1; RESERVE_ADDRESS = COPY \1; (\$U\w+:1) = LOAD ram\[\1\]; r3 = INT_ZEXT \2$/, id);
    assert.match(lift(0x7c0028e8), /^lharx r0,0,r5,0x0 \| (\$U\w+:8) = INT_ADD 0x0:8, r5;.*(\$U\w+:2) = LOAD ram\[\1\]; r0 = INT_ZEXT \2$/, `${id}: RA = 0 reads 0`);
    assert.match(lift(0x7c642828), /^lwarx r3,r4,r5 \| (\$U\w+:8) = INT_ADD r4, r5; RESERVE = COPY 0x1:1; RESERVE_LENGTH = COPY 0x4:1; RESERVE_ADDRESS = COPY \1;/, id);
    // word 0, the most significant, at the address: the place of its bytes in the register follows the byte order of the grammar
    const words = [...lift(0x7c0a5f18).matchAll(/STORE ram\[[^\]]+\] = register\[0x(\w+)\]:4/g)].map((m) => m[1]);
    assert.deepEqual(words, le ? ['400c', '4008', '4004', '4000'] : ['4000', '4004', '4008', '400c'], id);
    for (const [w, k, m] of [[0x13a0b20d, 15, 'ff'], [0x13a0b24d, 14, 'ffff'], [0x13a0b28d, 12, 'ffffffff'], [0x13a0b2cd, 8, 'ffffffffffffffff']] as const)
      assert.match(lift(w), new RegExp(`INT_SUB 0x${k.toString(16)}:4, 0x0:4; (\\$U\\w+:4) = INT_MULT 0x8:4, \\$U\\w+:4; .* = INT_AND \\$U\\w+:16, 0x${m}:16; vs61 = INT_LEFT \\$U\\w+:16, 0x40:4$`), `${id} ${w.toString(16)}`);
    assert.match(lift(0x13a0b5e3), /INT_ZEXT vr0_64_1; .* INT_ZEXT vr22_64_1; .* INT_ZEXT vr0_64_0; .* INT_ZEXT vr22_64_0;/, id);
    assert.match(lift(0xfc00065c), /(\$U\w+:8) = ROUND f0; f0 = TRUNC \1$/, id); assert.match(lift(0xfc00001c), /(\$U\w+:8) = ROUND f0; (\$U\w+:4) = TRUNC \1; f0 = INT_SEXT \2$/, id);
    assert.match(lift(0xfc00065e), /^fctidz f0,f0 \|.* f0 = TRUNC f0$/, `${id}: fctidz still truncates`);
  }
  // the grammar of the decompiler engine gets the same corrections, in every PowerPC grammar
  for (const sla of readdirSync(join(enginesDir(), 'sleigh')).filter((f) => /^ppc_.*\.sla$/.test(f))) {
    const id = [...(await import('../src/engines/sleigh/languages.ts')).languages().values()].find((l) => l.sla === sla)!.id;
    const r = ppcXml(slaToXmlV3(readFileSync(join(enginesDir(), 'sleigh', sla))).toString('utf8'));
    assert.deepEqual(r.done, Sleigh.get(id).fixes.filter((f: string) => !f.startsWith('text:')), sla); assert.ok(r.done.length >= 5 && !r.done.some((d) => d.startsWith('error')), sla);
  }
  // and the decompiler reads them: a byte exchanged atomically, a word added atomically, conversions in the default rounding mode
  for (const le of [true, false]) {
    const code = [0x7ca01868, 0x7c801d6d, 0x4082fff8, 0x7ca32b78, 0x4e800020, 0x7d201828, 0x7d292214, 0x7d20192d, 0x4082fff4, 0x7d234b78, 0x4e800020, 0xfc000e5c, 0xd801fff8, 0xe861fff8, 0x4e800020, 0x7c6320e8, 0x4e800020];
    const syms = [['xchg8', 0, 20], ['add32', 20, 24], ['rnd', 44, 16], ['half', 60, 8]].map(([name, value, size]) => ({ name: name as string, sec: 0, value: value as number, size: size as number, type: 2, bind: 1 }));
    const f = put(`ppc-atomics-${le ? 'le' : 'be'}.o`, elfObject({ bits: 64, le, machine: 21, flags: 2, secs: [{ name: '.text', data: ppcWords(le, code), x: true, align: 16 }], syms, relas: [] }));
    const c = await text('decompile', { target: f, func: ['xchg8', 'add32', 'rnd', 'half'] });
    assert.match(c, /(\w+) = \*param_1;[\s\S]*return \1;/, `${le}: lbarx loads the byte at the address`); assert.doesNotMatch(c, /RESERVE|halt_baddata/, `${le}`);
    assert.match(c, /return \(longlong\)ROUND\(param_1\);/, `${le}`); assert.match(c, /return \*\(\w+ \*\)\(param_1 \+ param_2\);/, `${le}: lharx r3,r3,r4`);
  }
});

test('PowerPC floating point as the processor computes it: one rounding, rounding modes, conversions, comparisons, FPSCR', () => {
  const one = (w: number, sets: Record<string, bigint> = {}) => ppcOne('PowerPC:LE:64:A2ALT', w, sets);
  let o = one(0xfc2220fa, { f2: 0x3ff0000002000000n, f3: 0x3feffffffc000000n, f4: 0xbff0000000000000n });
  assert.equal(o.text, 'fmadd f1,f2,f3,f4'); assert.equal(o.e.reg('f1'), 0xbc90000000000000n, '(1 + 2^-27)(1 − 2^-27) − 1 rounded once: −2^-54');
  o = one(0xfc22182a, { f2: 0x3ff0000000000000n, f3: 0x3c30000000000000n }); assert.equal(o.text, 'fadd f1,f2,f3');
  assert.deepEqual([o.e.reg('f1'), o.e.reg('fp_xx'), o.e.reg('fp_fi'), o.e.reg('fp_fr')], [0x3ff0000000000000n, 1n, 1n, 0n], '1 + 2^-60 to nearest: 1, inexact');
  o = one(0xfc22182a, { f2: 0x3ff0000000000000n, f3: 0x3c30000000000000n, fp_rn0: 1n }); assert.deepEqual([o.e.reg('f1'), o.e.reg('fp_fr')], [0x3ff0000000000001n, 1n], 'toward +∞: the next double');
  for (const [v, rn, want] of [[0x4004000000000000n, 0n, 2n], [0x400c000000000000n, 0n, 4n], [0x400c000000000000n, 1n, 3n], [0x7ff8000000000000n, 0n, 0x8000000000000000n]] as const) {
    o = one(0xfc201e5c, { f3: v, fp_rn0: rn >> 1n, fp_rn1: rn & 1n }); assert.equal(o.e.reg('f1'), want, `fctid ${v.toString(16)}, RN ${rn}`);
  }
  assert.equal(o.text, 'fctid f1,f3'); assert.deepEqual([o.e.reg('fp_vxcvi'), o.e.reg('fp_vx'), o.e.reg('fp_fx')], [1n, 1n, 1n], 'NaN: invalid conversion');
  o = one(0xfc201b10, { f3: 0xc004000000000000n }); assert.equal(o.text, 'frin f1,f3'); assert.equal(o.e.reg('f1'), 0xc008000000000000n, 'frin −2.5: −3, ties away from zero');
  o = one(0xfc821800, { f2: 0x3ff0000000000000n, f3: 0x7ff4000000000001n }); assert.equal(o.text, 'fcmpu cr1,f2,f3');
  assert.deepEqual([o.e.reg('cr1'), o.e.reg('fp_vxsnan'), o.e.reg('fp_vx'), o.e.reg('fp_fx')], [1n, 1n, 1n, 1n], 'a signalling NaN: unordered, invalid');
  o = one(0xff80110c); assert.deepEqual([o.e.reg('fp_rn0'), o.e.reg('fp_rn1')], [0n, 1n], 'mtfsfi 7,1: toward zero');
});

test('PowerPC: trap instructions stop where they are when their condition holds; darn gives a random number of its width', () => {
  const L = 'PowerPC:LE:64:A2ALT', p = loadRaw(ppcWords(true, [0x7c832008, 0x4e800020]), { lang: L, base: 0x100000 });
  assert.equal(new Emulator(p).call(0x100000, [5n, 5n]).stop, 'trap instruction (trapWord) (at 0x100000)'); assert.equal(new Emulator(p).call(0x100000, [5n, 6n]).stop, 'function return');
  const d64 = ppcOne(L, 0x7c6105e6).e.reg('r3'), d32 = ppcOne(L, 0x7c6005e6).e.reg('r3');
  assert.notEqual(d64, 0xffffffffffffffffn); assert.ok(d32 < 1n << 32n && d64 >= 1n << 32n);
});

test('the p-code ROUND rounds to nearest, ties to even, the default mode of the instructions written with it (x86 cvtsd2si, frndint)', () => {
  const f64 = (x: number) => { const b = Buffer.alloc(8); b.writeDoubleLE(x); return b.readBigUInt64LE(); };
  for (const [x, want] of [[2.5, 2], [3.5, 4], [-2.5, -2], [2.4, 2], [-3.5, -4]]) {
    const e = new Emulator(loadRaw(Buffer.from([0xf2, 0x0f, 0x2d, 0xc0, 0xc3]), { lang: 'x86:LE:64:default', base: 0x100000 })); e.setReg('XMM0', f64(x)); e.jumpTo(0x100000n); e.step();
    assert.equal(BigInt.asIntN(32, e.reg('EAX')), BigInt(want), `cvtsd2si ${x}`);
    const g = new Emulator(loadRaw(Buffer.from([0xd9, 0xfc, 0xc3]), { lang: 'x86:LE:64:default', base: 0x100000 })); g.setReg('ST0', (x < 0 ? 0xc000n : 0x4000n) << 64n | BigInt(Math.abs(x) * 2 ** 62)); g.jumpTo(0x100000n); g.step();
    const st = g.reg('ST0'), v = Number(st & ((1n << 64n) - 1n)) / 2 ** 63 * 2 ** (Number(st >> 64n & 0x7fffn) - 0x3fff) * (st >> 79n ? -1 : 1);
    assert.equal(v, want, `frndint ${x}`);
  }
});
