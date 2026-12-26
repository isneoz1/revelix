// Random mutations of the new readers: no hang, no internal error.
import { readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
const P = new URL('../../src/', import.meta.url).href;
const { readCapped } = await import(P + 'util/files.ts'), { identify } = await import(P + 'formats/identify.ts'), { structured } = await import(P + 'formats/decode.ts'), { openArchive } = await import(P + 'archive/archive.ts'), { findBitcode, LlvmModule } = await import(P + 'managed/llvmbc.ts'), { spirvSource } = await import(P + 'formats/spvglsl.ts'), { dxbcAsm } = await import(P + 'formats/dxbcasm.ts'), { Ppdb } = await import(P + 'managed/ppdb.ts'), { elfCore } = await import(P + 'formats/crash.ts');
let seed = Number(process.argv[2]); const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
const rounds = Number(process.argv[3]), files: string[] = [];
const walk = (d: string) => { if (!statSync(d).isDirectory()) { files.push(d); return; } for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) walk(p); else files.push(p); } };
process.argv.slice(4).forEach(walk);
let n = 0, slow = 0; const bad = new Map<string, string>();
const go = (what: string, f: () => any) => { const t0 = performance.now(); try { f(); } catch (e: any) { if (e instanceof TypeError || e instanceof ReferenceError || e instanceof SyntaxError || /Invalid array length|Invalid string length|call stack|allocation|ERR_/.test(`${e.message} ${e.code ?? ''}`)) { const k = `${what}: ${e.name} ${e.message}`.slice(0, 110); if (!bad.has(k)) bad.set(k, (e.stack ?? '').split('\n').slice(1, 3).join(' ').replace(/file:\/\/\/.*?src\//g, '')); } } const ms = performance.now() - t0; if (ms > 2500) { slow++; console.log('SLOW', what, Math.round(ms)); } };
for (const f of files) {
  const src = readCapped(f, 20e6); if (!src) continue;
  const name = f.split(/[\\/]/).pop()!;
  const ty0 = identify(src, name).type;
  for (let r = 0; r < rounds; r++) {
    let b = Buffer.from(src);
    if (r) { const k = 1 + Math.floor(rnd() * 12), zone = rnd() < 0.6 ? Math.min(b.length, 2048) : b.length, tail = rnd() < 0.25; for (let i = 0; i < k; i++) { const o = tail ? b.length - 1 - Math.floor(rnd() * Math.min(b.length, 600)) : Math.floor(rnd() * zone); b[o] = rnd() < 0.3 ? 0xff : rnd() < 0.5 ? 0 : Math.floor(rnd() * 256); } if (rnd() < 0.15) b = b.subarray(0, Math.floor(rnd() * b.length)); }
    n++;
    const ty = r ? ty0 : identify(b, name).type;
    go(`decode ${ty}`, () => structured(b, ty, name, { rows: 30 }));
    if (['xfs', 'f2fs', 'exfat', 'vdex', 'eml', 'rtf', 'woff', 'ttc', 'ico', 'icns', 'cur', 'mobi', 'bnk', 'fsb', 'bsa', 'zoo', 'optionrom', 'ifd', 'dfuse', 'gbl', 'img3', 'ncch', 'ncsd', 'snappy'].includes(ty)) go(`archive ${ty}`, () => { const a = openArchive(b, ty, name); for (const e of a!.entries.slice(0, 40)) if (!e.dir && e.size < 4e6) { try { e.read(); } catch (x: any) { if (x instanceof TypeError) throw x; } } });
    if (ty === 'spirv') go('spirv', () => spirvSource(b)); if (ty === 'dxbc') go('dxbc', () => dxbcAsm(b));
    if (ty === 'llvmbc' || ty === 'metallib') go('llvm', () => { for (const m of findBitcode(b)) new LlvmModule(m.data).text(200); });
    if (ty === 'ppdb') go('ppdb', () => { const p = new Ppdb(b); for (let i = 1; i < Math.min(p.methods, 300); i++) { p.points(i); p.localNames(i); } p.overview(); });
    if (ty === 'elf' && /core/.test(name)) go('core', () => elfCore(b));
  }
}
console.log(n, 'runs,', slow, 'slow'); for (const [k, v] of bad) console.log('✗', k, '|', v.slice(0, 200));
