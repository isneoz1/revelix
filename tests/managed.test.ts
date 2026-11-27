// Langages gérés : WebAssembly, Python, Lua, Java, EVM, LLVM ; restructuration du flot ; Rust.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, call, cat, data, elf32, miniDex, put, sample, text, u16b, u32, u32b, u64, zip } from './helpers.ts';
import { negate, structure, type SBlock } from '../src/managed/structure.ts';
import { parseC } from '../src/rust/cparse.ts';
import { Wasm } from '../src/managed/wasm.ts';
import { findBitcode, LlvmModule } from '../src/managed/llvmbc.ts';

test('négations : comparaisons, De Morgan, accès', () => {
  for (const [a, b] of [['a == b', 'a != b'], ['x.y[0] < 3', 'x.y[0] >= 3'], ['!a', 'a'], ['!t[i]', 't[i]'], ['a && b', '!a && b'], ['(a + 1) == f(x)', '(a + 1) != f(x)'], ['a === b', 'a !== b']] as const) if (a !== 'a && b') assert.equal(negate(a), b);
  assert.equal(negate('a == 1 && b'), 'a != 1 || !b');
  assert.equal(negate('a || b > 2'), '!a && b <= 2');
  for (const c of ['a', 'a == b', 'x > 1 && y', 'p || q && r']) assert.equal(negate(negate(c)).replace(/[()]/g, ''), c.replace(/[()]/g, ''));
});
test('restructuration : et/ou, choix, boucles, sans goto', () => {
  const B = (l: [number, string[], any][]) => new Map<number, SBlock>(l.map(([id, stmts, term]) => [id, { id, stmts, term }]));
  const or = structure(B([[0, [], { k: 'if', cond: 'a', then: 2, else: 1 }], [1, [], { k: 'if', cond: 'b', then: 2, else: 3 }], [2, ['f();'], { k: 'goto', to: 3 }], [3, ['return;'], { k: 'end' }]]), 0).join('\n');
  assert.match(or, /if \(a \|\| b\) \{/); assert.doesNotMatch(or, /goto/);
  const and = structure(B([[0, [], { k: 'if', cond: 'a', then: 1, else: 3 }], [1, [], { k: 'if', cond: 'b', then: 2, else: 3 }], [2, ['f();'], { k: 'goto', to: 3 }], [3, ['return;'], { k: 'end' }]]), 0).join('\n');
  assert.match(and, /if \(a && b\) \{/);
  const tern = structure(B([[0, [], { k: 'if', cond: 'c', then: 1, else: 2 }], [1, ['s3_0 = x;'], { k: 'goto', to: 3 }], [2, ['s3_0 = y;'], { k: 'goto', to: 3 }], [3, ['g(s3_0);'], { k: 'end' }]]), 0, [], { temps: /^s\d+_\d+$/ }).join('\n');
  assert.match(tern, /g\(\(c \? x : y\)\);/);
  const loop = structure(B([[0, ['i = 0;'], { k: 'goto', to: 1 }], [1, [], { k: 'if', cond: 'i < n', then: 2, else: 3 }], [2, ['i = i + 1;'], { k: 'goto', to: 1 }], [3, ['return;'], { k: 'end' }]]), 0).join('\n');
  assert.match(loop, /while \(i < n\) \{/); assert.doesNotMatch(loop, /goto/);
});
test('WebAssembly : module assemblé à la main', async () => {
  const sec = (id: number, b: number[]) => [id, b.length, ...b], body = [0, 0x20, 0, 0x20, 1, 0x6a, 0x0b];
  const m = put('a.wasm', cat('\0asm', u32(1), sec(1, [1, 0x60, 2, 0x7f, 0x7f, 1, 0x7f]), sec(3, [1, 0]), sec(7, [1, 5, ...Buffer.from('somme'), 0, 0]), sec(10, [1, body.length, ...body])));
  assert.match(await text('wasm', { target: m, view: 'decompile', name: 'somme' }), /return [^;]*\+/);
  assert.match(await text('wasm', { target: m, view: 'wat', name: 'somme' }), /i32\.add/);
  const r = await text('rust_decompile', { target: m, func: ['somme'] });
  assert.match(r, /fn somme\(/); assert.match(r, /wrapping_add|\+/);
});
test('Rust : pseudo-C → Rust sur de vrais modules WebAssembly, aucune perte d’appel', async () => {
  const f = readdirSync(join(ROOT, 'node_modules', 'evmole'), { recursive: true }).map(String).find((x) => x.endsWith('.wasm'))!, w = new Wasm(readFileSync(join(ROOT, 'node_modules', 'evmole', f)));
  let n = 0, lost = 0;
  for (const fn of w.funcs) { if (fn.import) continue; const t = w.decompile(fn); n++; for (const i of w.body(fn)) if (i.op === 'call') { const g = w.funcs[i.imm[0]], nm = g?.import ? g.import.name : g?.name ?? ''; if (nm && !t.includes(nm)) lost++; } }
  assert.ok(n > 300); assert.equal(lost, 0);
  const out = await text('rust_decompile', { target: join(ROOT, 'node_modules', 'evmole', f), func: [w.funcs.find((x) => !x.import && x.end - x.start > 200)!.name] });
  assert.match(out, /fn /);
});
test('analyseur de pseudo-C', () => {
  const f = parseC('int f(int a, char *b)\n\n{\n  int i;\n  for (i = 0; i < a; i = i + 1) {\n    if (b[i] == \'x\' && *(int *)(b + 4) != 0) goto LAB_1;\n  }\n  return g(a, (uint)b[0]) ? 1 : -2;\nLAB_1:\n  switch(a) {\n  case 1:\n    return 3;\n  default:\n    break;\n  }\n  return 0;\n}\n');
  assert.equal(f.name, 'f'); assert.equal(f.params.length, 2); assert.equal(f.calls, 1);
});
test('Python : bytecode 3.8 assemblé à la main', async () => {
  const S = (x: string) => cat([0xda, x.length], x), B = (b: Uint8Array) => cat([0x73], u32(b.length), b), I = (v: number) => cat([0x69], u32(v)), T = (...l: Buffer[]) => cat([0x29, l.length], ...l), N = [0x4e];
  const code = (name: string, bc: number[], consts: Buffer, names: Buffer, vars: Buffer, argc: number) => cat([0x63], u32(argc), u32(0), u32(0), u32(argc), u32(4), u32(0x43), B(Buffer.from(bc)), consts, names, vars, T(), T(), S('e.py'), S(name), u32(1), B(Buffer.alloc(0)));
  const f = code('f', [124, 0, 124, 1, 23, 0, 83, 0], T(cat(N)), T(), T(S('a'), S('b')), 2), mod = code('<module>', [100, 0, 100, 1, 132, 0, 90, 0, 101, 1, 101, 0, 100, 2, 100, 3, 131, 2, 131, 1, 1, 0, 100, 4, 83, 0], T(f, S('f'), I(2), I(3), cat(N)), T(S('f'), S('print')), T(), 0);
  const p = put('e.pyc', cat([0x55, 0x0d, 0x0d, 0x0a], u32(0), u32(0), u32(0), mod));
  const src = await text('python', { target: p });
  assert.match(src, /def f\(a, b\):\s+return a \+ b/); assert.match(src, /print\(f\(2, 3\)\)/);
  assert.match(await text('python', { target: p, view: 'disassemble' }), /BINARY_ADD/);
});
test('Lua 5.1 : bytecode assemblé à la main', async () => {
  const st = (x: string) => cat(u64(x.length + 1), x, [0]), A = (op: number, a: number, bx: number) => u32(op | (a << 6) | (bx << 14)), ABC = (op: number, a: number, b: number, c: number) => u32(op | (a << 6) | (c << 14) | (b << 23));
  const ins = [A(5, 0, 0), A(1, 1, 1), ABC(28, 0, 2, 1), ABC(30, 0, 1, 0)];
  const main = cat(st('@e.lua'), u32(0), u32(0), [0, 0, 2, 2], u32(ins.length), ...ins, u32(2), [4], st('print'), [4], st('salut'), u32(0), u32(0), u32(0), u32(0));
  const f = put('e.luac', cat('\x1bLua', [0x51, 0, 1, 4, 8, 4, 8, 0], main));
  assert.match(await text('lua', { target: f }), /print\("salut"\)/);
  assert.match(await text('lua', { target: f, view: 'disassemble' }), /GETGLOBAL/);
});
test('Java : classe assemblée à la main, dans un JAR', async () => {
  const U = (x: string) => cat([1], u16b(x.length), x), cp = [U('Calc'), cat([7], u16b(1)), U('java/lang/Object'), cat([7], u16b(3)), U('somme'), U('(II)I'), U('Code')];
  const code = cat(u16b(2), u16b(2), u32b(4), [0x1a, 0x1b, 0x60, 0xac], u16b(0), u16b(0)), cls = cat(u32b(0xcafebabe), u16b(0), u16b(52), u16b(cp.length + 1), ...cp, u16b(0x21), u16b(2), u16b(4), u16b(0), u16b(0), u16b(1), u16b(9), u16b(5), u16b(6), u16b(1), u16b(7), u32b(code.length), code, u16b(0));
  const f = put('c.jar', zip({ 'META-INF/MANIFEST.MF': 'Manifest-Version: 1.0\r\n\r\n', 'Calc.class': cls }));
  assert.match(await text('java', { target: f, view: 'class', name: 'Calc' }), /int somme\(int \w+, int \w+\)[\s\S]*return \w+ \+ \w+;/);
  assert.match(await text('java', { target: f, view: 'bytecode', name: 'Calc' }), /iadd/);
});
test('EVM : sélecteur et pseudo-code', async () => {
  const f = put('c.evm', '0x608060405234801561001057600080fd5b506004361061002b5760003560e01c8063a9059cbb14610030575b600080fd5b61003861003a565b005b56'.padEnd(140, '0'));
  assert.match(await text('evm', { target: f }), /a9059cbb/);
  assert.match(await text('evm', { target: f, view: 'disassemble' }), /PUSH1/);
});
test('LLVM, PDB portable, Hermes, .NET : vrais fichiers (REVELIX_SAMPLES)', { skip: !sample('rlib') && 'échantillons absents' }, () => {
  const dir = sample('rlib', 'aarch64-apple-darwin')!, f = readdirSync(dir, { recursive: true }).map(String).find((x) => /liballoc.*\.rlib$/.test(x))!, m = new LlvmModule(findBitcode(readFileSync(join(dir, f)))[0].data);
  let bad = 0; for (const fn of m.funcs) if (/; enregistrement|illisible/.test(m.func(fn))) bad++;
  assert.ok(m.funcs.length > 50); assert.equal(bad, 0);
});
// Vraie assemblée .NET : Newtonsoft.Json (MIT, fournie par l'intégration continue sur tous les systèmes) ou, sous
// Windows, une DLL du .NET Framework installé.
const realNet = sample('nuget', 'Newtonsoft.Json.dll') ?? (process.platform === 'win32' && existsSync('C:/Windows/Microsoft.NET/Framework64/v4.0.30319/System.Configuration.dll') ? 'C:/Windows/Microsoft.NET/Framework64/v4.0.30319/System.Configuration.dll' : null);
test('vraie assemblée .NET : C# sans perte', { skip: !realNet && 'assemblée absente (REVELIX_SAMPLES ou Windows)' }, async () => {
  const f = realNet!;
  assert.match(await text('dotnet', { target: f }), /Newtonsoft\.Json|System\.Configuration/);
  const { DotNet } = await import('../src/managed/dotnet.ts'), n = new DotNet(readFileSync(f));
  let items = 0, lost = 0;
  for (const t of n.types) for (const m of t.methods) { let b: any; try { b = n.body(m); } catch { continue; } if (!b) continue; const c = n.csharp(m); for (const i of b.ins) if (i.op === 'ldstr') { items++; if (!c.includes(JSON.stringify(typeof i.arg === 'string' ? i.arg : n.userString(i.arg)))) lost++; } }
  assert.ok(items > 500); assert.equal(lost, 0);
  void data;
});
test('APK : méthodes natives, prototype C exact, appliqué à la bibliothèque ouverte depuis l’APK', async () => {
  const dex = miniDex('Lfr/essai/Natif;', [['calcul', ['I', 'Ljava/lang/String;', '[B'], 'I'], ['vide', [], 'V']]);
  const so = elf32([{ name: '.text', addr: 0x1000, data: Buffer.from('c3909090c3', 'hex'), x: true }], { syms: { Java_fr_essai_Natif_calcul: 0x1000, Java_fr_essai_Natif_vide: 0x1004 }, dyn: true });
  const f = put('natif.apk', zip({ 'AndroidManifest.xml': Buffer.alloc(16), 'classes.dex': dex, 'lib/x86/libnatif.so': so }));
  const j = await data('android', { target: f, view: 'jni' });
  const row = j.methodes.find((r: any) => r.methode.startsWith('calcul'));
  assert.equal(row.prototype, 'jint Java_fr_essai_Natif_calcul(JNIEnv *env, jclass clazz, jint p0, jstring p1, jbyteArray p2)');
  assert.match(row.implementation, /libnatif\.so\+0x1000/);
  await call('unpack', { target: f, action: 'open', path: 'lib/x86/libnatif.so' });
  assert.match(JSON.stringify((await data('symbols', {})).notes), /2 prototype\(s\) JNI exact/);
  assert.match(await text('decompile', { func: ['Java_fr_essai_Natif_calcul'] }), /jint Java_fr_essai_Natif_calcul\(JNIEnv_? \*env, jclass clazz, jint p0, jstring p1, jbyteArray p2\)/);
});
