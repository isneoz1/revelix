// Property-based tests (fast-check): thousands of random inputs, shrunk to the smallest counterexample
// on failure. They complement the fuzzing campaigns of scripts/dev/ (format readers, tools on damaged files).
import { test } from 'node:test';
import fc from 'fast-check';
import { identify } from '../src/formats/identify.ts';
import { parseMacho } from '../src/formats/macho.ts';
import { parseOps, runOps } from '../src/native/transforms.ts';
import { render } from '../src/core/render.ts';
import { cmpVer } from '../src/native/sbom.ts';
import { ALGOS, msfHash } from '../src/native/apihash.ts';

/** Internal error (programming bug) rather than a clear refusal of an invalid input. */
const internal = (e: unknown) => e instanceof TypeError || e instanceof ReferenceError || (e instanceof RangeError && !/beyond the limits/.test(e.message));

// Starts of real files (signatures), followed by arbitrary content: the header readers are really exercised
const MAGICS = ['', 'MZ', '\x7fELF', '\xcf\xfa\xed\xfe', '\xce\xfa\xed\xfe', '\xca\xfe\xba\xbe', 'PK\x03\x04', '%PDF-1.7', '\x1f\x8b\x08', 'dex\n035\0', '\0asm\x01\0\0\0', 'SQLite format 3\0', '7z\xbc\xaf\x27\x1c', 'Rar!\x1a\x07\x01\0', 'hsqs', 'OggS', '\x89PNG\r\n\x1a\n', 'BZh9', '\xfd7zXZ\0', 'MSCF', '\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'bplist00', '\x28\xb5\x2f\xfd'].map((m) => Buffer.from(m, 'latin1'));
test('identify: any content (real signatures followed by arbitrary data), with any name, gets a type', () => {
  fc.assert(fc.property(fc.constantFrom(...MAGICS), fc.uint8Array({ maxLength: 8192, size: 'large' }), fc.string({ maxLength: 40 }), (m, body, name) => {
    const r = identify(Buffer.concat([m, body]), name);
    return typeof r.type === 'string' && r.type.length > 0 && typeof r.desc === 'string';
  }), { numRuns: 2000 });
});

// Small sound Mach-O x86-64 executable: __TEXT (section __text), symbol table (_main, _helper), dynamic table
function machoSample(): Buffer {
  const f = Buffer.alloc(4096), w32 = (o: number, v: number) => f.writeUInt32LE(v >>> 0, o), w64 = (o: number, v: bigint) => f.writeBigUInt64LE(v, o);
  w32(0, 0xfeedfacf); w32(4, 0x01000007); w32(8, 3); w32(12, 2); w32(16, 3); w32(20, 152 + 24 + 80);
  let c = 32; // LC_SEGMENT_64 __TEXT, one section
  w32(c, 0x19); w32(c + 4, 152); f.write('__TEXT', c + 8); w64(c + 24, 0x100000000n); w64(c + 32, 0x1000n); w64(c + 40, 0n); w64(c + 48, 0x1000n); w32(c + 56, 5); w32(c + 60, 5); w32(c + 64, 1);
  f.write('__text', c + 72); f.write('__TEXT', c + 88); w64(c + 104, 0x100000400n); w64(c + 112, 0x20n); w32(c + 120, 0x400); w32(c + 136, 0x80000400);
  c += 152; // LC_SYMTAB
  w32(c, 2); w32(c + 4, 24); w32(c + 8, 0x800); w32(c + 12, 2); w32(c + 16, 0x900); w32(c + 20, 32);
  c += 24; // LC_DYSYMTAB
  w32(c, 0xb); w32(c + 4, 80);
  Buffer.from('554889e531c05dc3554889e5b8010000005dc3', 'hex').copy(f, 0x400);
  const names = '\0_main\0_helper\0';
  f.write(names, 0x900, 'latin1');
  for (const [k, strx, addr] of [[0, 1, 0x100000400n], [1, 7, 0x100000408n]] as const) { const o = 0x800 + k * 16; w32(o, strx); f[o + 4] = 0x0f; f[o + 5] = 1; w64(o + 8, addr); }
  return f;
}

test('Mach-O: headers and tables mutated at random, bounded analysis and no internal error', () => {
  const base = machoSample();
  fc.assert(fc.property(fc.array(fc.tuple(fc.nat({ max: 0xa00 }), fc.integer({ min: 0, max: 255 })), { minLength: 1, maxLength: 12, size: 'max' }), (muts) => {
    const b = Buffer.from(base);
    for (const [o, v] of muts) b[o] = v;
    const t0 = performance.now();
    try { parseMacho(b); } catch (e) { if (internal(e)) throw e; }
    return performance.now() - t0 < 1000;
  }), { numRuns: 800 });
});

test('transform: Base64, hexadecimal and XOR round trips return exactly the input', () => {
  fc.assert(fc.property(fc.uint8Array({ maxLength: 4096, size: 'large' }), fc.integer({ min: 1, max: 255 }), (b, k) => {
    const buf = Buffer.from(b), key = `0x${k.toString(16)}`;
    return ['tobase64 | base64', 'tohex | hex', `xor ${key} | xor ${key}`].every((o) => Buffer.from(runOps(buf, parseOps(o)).out).equals(buf));
  }), { numRuns: 500 });
});

test('text rendering (CLI and MCP): any JSON value renders without error', () => {
  fc.assert(fc.property(fc.jsonValue({ maxDepth: 5 }), (v) => typeof render(v) === 'string'), { numRuns: 1000 });
});

const version = fc.tuple(fc.array(fc.nat({ max: 40 }), { minLength: 1, maxLength: 4 }), fc.option(fc.constantFrom('alpha', 'beta.1', 'rc1', '0'), { nil: undefined }), fc.constantFrom('', 'v', 'go'))
  .map(([n, pre, prefix]) => `${prefix}${n.join('.')}${pre ? `-${pre}` : ''}`);
test('versions (OSV, closest fix): reflexive, antisymmetric and transitive comparison', () => {
  fc.assert(fc.property(version, version, version, (a, b, c) => {
    if (cmpVer(a, a) !== 0) return false;
    if (Math.sign(cmpVer(a, b)) !== -Math.sign(cmpVer(b, a))) return false;
    return !(cmpVer(a, b) <= 0 && cmpVer(b, c) <= 0 && cmpVer(a, c) > 0);
  }), { numRuns: 3000 });
});

test('API hashes: Metasploit = module + function (ROR 13 with a final zero), the module part cancels out', () => {
  const name = fc.stringMatching(/^[A-Za-z_][A-Za-z0-9_]{0,40}$/), dll = fc.stringMatching(/^[a-z][a-z0-9_]{0,12}\.dll$/);
  fc.assert(fc.property(dll, name, name, (d, f, g) => ((msfHash(d, f) - msfHash(d, g)) >>> 0) === ((ALGOS.ror13_zero.fn(f) - ALGOS.ror13_zero.fn(g)) >>> 0)), { numRuns: 2000 });
});
