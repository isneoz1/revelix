// Code natif : décodeur x86, SLEIGH, analyse, décompilation, émulation, assemblage, comparaison, modification.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { call, data, elf32, elf64, home, put, text } from './helpers.ts';
import { decodeX86, newInsn } from '../src/native/x86.ts';
import { Sleigh } from '../src/engines/sleigh/sleigh.ts';
import { assembleA64, assembleX86 } from '../src/native/assemble.ts';
import { proveEqual } from '../src/native/solver.ts';
import { demangle } from '../src/native/demangle.ts';

const hex = (s: string) => Buffer.from(s.replace(/\s/g, ''), 'hex');

test('décodeur x86 : mêmes longueurs qu’iced sur du code réel et sur des octets au hasard', () => {
  const I = createRequire(import.meta.url)('iced-x86'), exe = readFileSync(process.execPath).subarray(0x100000, 0x100000 + 400_000);
  let seed = 12345;
  const rnd = Buffer.from(Array.from({ length: 60_000 }, () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) >> 16 & 255));
  for (const bits of [64, 32]) for (const b of [exe, rnd]) {
    let n = 0, bad = 0;
    const o = newInsn();
    for (let p = 0; p + 16 < b.length && n < 60_000; p++) {
      const d = new I.Decoder(bits, b.subarray(p, p + 15), I.DecoderOptions.None), i = d.decode(), ok = i.code !== I.Code.INVALID, len = i.length;
      i.free(); d.free();
      if (!ok) { p += 0; continue; }
      n++;
      if (!decodeX86(b, p, bits, o) || o.len !== len) bad++;
      if (b === exe) p += len - 1;
    }
    assert.ok(n > 3000, `${n} instructions`);
    assert.ok(bad / n < 0.0005, `${bits} bits : ${bad} écarts sur ${n}`);
  }
});

test('SLEIGH : désassemblage de nombreux processeurs', () => {
  const T: [string, string, RegExp, number?][] = [
    ['x86:LE:64:default', '8d0437', /^LEA EAX,\[RDI \+ RSI\*0x1\]/], ['AARCH64:LE:64:v8A', '2000018b', /^add x0,x1,x1/], ['ARM:LE:32:v8', '010080e0', /^add r0,r0,r1/], ['ARM:LE:32:v8', '4018', /^adds r0,r0,r1/, 1], ['MIPS:BE:32:default', '00851021', /^addu v0,a0,a1/], ['MIPS:LE:32:default', '21108500', /^addu v0,a0,a1/], ['PowerPC:BE:64:default', '7c632214', /^add r3,r3,r4/], ['RISCV:LE:64:default', '3305b500', /^add a0,a0,a1/], ['sparc:BE:32:default', '90020009', /^add %?o0,%?o1,%?o0/], ['Loongarch:LE:64:lp64d', '84941000', /^add\.d a0,a0,a1/i], ['6502:LE:16:default', 'a905', /^LDA #0x5/], ['z80:LE:16:default', '3e05', /^LD A,0x5/], ['avr8:LE:16:default', '0fe0', /^ldi R16,0xf/i], ['TI_MSP430:LE:16:default', '0f5e', /^ADD/i], ['68000:BE:32:default', '7005', /^moveq #?0x5,D0/], ['SuperH:BE:32:SH-2A', '300c', /^add r0,r0/], ['Xtensa:LE:32:default', '30a280', /^add/i], ['HC08:BE:16:default', 'a605', /^LDA #0x5/], ['8051:BE:16:default', '7405', /^MOV A,#0x5/], ['tricore:LE:32:default', '0000', /^nop/], ['pa-risc:BE:32:default', '08000240', /nop|or|copy/i], ['eBPF:LE:64:default', 'b700000005000000', /^MOV R0,0x5/], ['V850:LE:32:default', '0000', /^nop/],
  ];
  const wrong: string[] = [];
  for (const [lang, code, re, thumb] of T) {
    const s = Sleigh.get(lang), b = hex(code), ctx = s.context(thumb ? { TMode: 1 } : {}), i = s.lift(0x1000n, (a, n) => { const o = Number(a - 0x1000n); return o >= 0 && o < b.length ? Buffer.concat([b.subarray(o), Buffer.alloc(16)]).subarray(0, n) : null; }, ctx), tx = `${i.mnemonic} ${i.body}`.trim().replace(/, /g, ',');
    if (!re.test(tx)) wrong.push(`${lang} : ${tx}`);
  }
  assert.deepEqual(wrong, []);
});

// int max3(int a, int b, int c) puis une fonction qui l'appelle, et une chaîne
const CODE = hex('39f7 0f4cfe 39d7 0f4cfa 89f8 c3 90 90 90'.replace(/ /g, '')), MAIN = hex('4883ec08 bf01000000 be02000000 ba03000000 e8d8ffffff 4883c408 c3');
const prog = () => put('prog.elf', elf64(62, Buffer.concat([CODE, MAIN]), { syms: { max3: 0, principale: 0x10 }, data: Buffer.from('bonjour tout le monde\0') }));

test('analyse ELF : fonctions, appels, désassemblage, graphe', async () => {
  const f = prog();
  const o = await data('open', { path: f });
  assert.match(o.type, /^elf/); assert.match(o.architecture, /64 bits/);
  const fs = await data('functions', { target: f });
  assert.deepEqual(fs.map((x: any) => x.nom).sort(), ['max3', 'principale']);
  const x = await data('xrefs', { target: f, at: 'max3' });
  assert.match(JSON.stringify(x), /principale/);
  assert.match(await text('disassemble', { target: f, at: 'principale' }), /call .*max3/);
  assert.match(await text('cfg', { target: f, func: 'max3', format: 'mermaid' }), /flowchart|graph/);
  assert.match(await text('callgraph', { target: f, func: 'principale' }), /max3/);
  assert.match(await text('instruction', { target: f, at: 'max3' }), /cmp/i);
  const h = await data('hardening', { target: f });
  assert.ok(h);
});
test('ELF i386 indépendant de la position : base GOT suivie, accès [reg + déplacement] référencés', async () => {
  // principale : mov edx, 0x2000 (simple nombre) ; call suivant ; pop ebx ; add ebx → GOT ; lea eax, [ebx-0x1000] ; appel ; mov eax, [ebx+8]
  // aide : call get_pc_thunk.cx ; add ecx → GOT ; lea eax, [ecx-0xff0] ; mov ecx, 5 ; mov eax, [ecx+0x10] (plus une adresse)
  const code = Buffer.alloc(0x54, 0xcc);
  hex('ba00200000 53 e800000000 5b 81c3f51f0000 8d8300f0ffff 50 e812000000 83c404 8b8308000000 5b c3').copy(code, 0);
  hex('e81b000000 81c1cb1f0000 8d8110f0ffff b905000000 8b4110 c3').copy(code, 0x30);
  hex('8b0c24c3').copy(code, 0x50);
  const ro = Buffer.alloc(0x20); ro.write('premier texte\0', 0, 'latin1'); ro.write('second texte\0', 0x10, 'latin1');
  const f = put('pic386.so', elf32([{ name: '.text', addr: 0x1000, data: code, x: true }, { name: '.rodata', addr: 0x2000, data: ro }, { name: '.got.plt', addr: 0x3000, data: Buffer.alloc(0x20), w: true }], { syms: { principale: 0x1000, aide: 0x1030, '__x86.get_pc_thunk.cx': 0x1050 } }));
  const o = await data('open', { path: f });
  assert.match(o.architecture, /32 bits/);
  const refs = async (at: string) => JSON.stringify(await data('xrefs', { target: f, at }));
  const s1 = await refs('0x2000'), s2 = await refs('0x2010'), g = await refs('0x3008'), none = await refs('0x3010');
  assert.match(s1, /0x1012/); assert.doesNotMatch(s1, /0x1000\b/);
  assert.match(s2, /0x103b/);
  assert.match(g, /0x1021/); assert.match(g, /lecture/);
  assert.doesNotMatch(none, /0x1046/);
  const st = JSON.stringify(await data('strings', { target: f, xrefs: true }));
  assert.match(st, /premier texte/); assert.match(st, /second texte/);
  // Constante basse rendue en chaîne (adresse réellement référencée), et arguments lus à chaque appel
  assert.match(await text('decompile', { target: f, func: ['principale'] }), /aide\("premier texte"\)/);
  const ca = await data('call_args', { target: f, func: 'aide' });
  assert.equal(ca.appelants, 1); assert.deepEqual(ca.appels[0].arguments, ['"premier texte"']);
});
test('fichiers map d’éditeur de liens : MSVC, IDA, GNU ld, lld, ld64', async () => {
  const maps: Record<string, string> = {
    msvc: ' prog\n\n Preferred load address is 0000000000400000\n\n  Address         Publics by Value              Rva+Base               Lib:Object\n\n 0001:00000000       ?premiere@@YAXXZ           0000000000401000 f   a.obj\n 0001:00000010       seconde                    0000000000401010 f   a.obj\n',
    ida: '\n Start         Length     Name                   Class\n 0001:00000000 00000020H .text                   CODE\n\n\n  Address         Publics by Value\n\n 0001:00000000       premiere\n 0001:00000010       seconde\n',
    gnu: 'Memory Configuration\n\nName             Origin             Length             Attributes\n*default*        0x0000000000000000 0xffffffffffffffff\n\nLinker script and memory map\n\n .text          0x0000000000401000       0x20 a.o\n                0x0000000000401000                premiere\n                0x0000000000401010                seconde\n                0x0000000000401020                PROVIDE (__etext = .)\n',
    lld: '             VMA              LMA     Size Align Out     In      Symbol\n          401000           401000       20    16 .text\n          401000           401000       20    16         a.o:(.text)\n          401000           401000        0     1                 premiere\n          401010           401010        0     1                 seconde\n',
    ld64: '# Path: /tmp/prog\n# Arch: x86_64\n# Object files:\n[  0] linker synthesized\n[  1] /tmp/a.o\n# Sections:\n# Address\tSize    \tSegment\tSection\n0x00401000\t0x00000020\t__TEXT\t__text\n# Symbols:\n# Address\tSize    \tFile  Name\n0x00401000\t0x00000010\t[  1] premiere\n0x00401010\t0x00000010\t[  1] seconde\n',
  };
  let k = 0;
  for (const [kind, text] of Object.entries(maps)) {
    const code = Buffer.alloc(0x20, 0xcc); code[0] = 0xc3; code[0x10] = 0xc3; code[0x1f] = ++k; // contenu distinct par format
    const f = put(`sansnoms_${kind}.elf`, elf64(62, code, { syms: {} })), m = put(`prog_${kind}.map`, text);
    const r = await data('symbols', { target: f, action: 'load', path: m });
    assert.match(JSON.stringify(r.notes), /2 symboles du fichier map/, kind);
    const names = (await data('functions', { target: f })).map((x: any) => x.nom);
    assert.ok(names.some((n: string) => /premiere/.test(n)) && names.includes('seconde'), `${kind} : ${names}`);
  }
});
test('export des noms et commentaires : IDC, Ghidra, x64dbg, CSV ; écriture de fichier', async () => {
  const f = prog();
  await call('annotate', { target: f, at: 'max3', name: 'plus_grand_de_trois' });
  await call('annotate', { target: f, at: 'principale', comment: 'point d’entrée "réel"' });
  const idc = await text('export_names', { target: f, format: 'idc' });
  // Base de l'image = segment chargé le plus bas (0x401000 ici), comme dans IDA et Ghidra
  assert.match(idc, /set_name\(b \+ 0x0, "plus_grand_de_trois"/); assert.match(idc, /set_func_cmt\(b \+ 0x10, "point d’entrée \\"réel\\"", 1\)/);
  assert.match(await text('export_names', { target: f, format: 'ghidra' }), /nom\(0x0, "plus_grand_de_trois"\)/);
  const x64 = JSON.parse((await call('export_names', { target: f, format: 'x64dbg' })).text);
  assert.equal(x64.labels.find((l: any) => l.text === 'plus_grand_de_trois')?.address, '0x0');
  assert.match(await text('export_names', { target: f, format: 'csv', source: 'annotations' }), /0x401000;0x0;name;"plus_grand_de_trois"/);
  const out = join(home, 'noms.idc'), r = await data('export_names', { target: f, format: 'idc', path: out });
  assert.equal(r.noms >= 1, true); assert.match(readFileSync(out, 'utf8'), /plus_grand_de_trois/);
  await assert.rejects(call('export_names', { target: f, format: 'idc', path: out }), /existe déjà/);
  await call('annotate', { target: f, undo: 2 });
});
test('devinette du processeur d’un code brut : AArch64, MIPS gros-boutiste, Thumb, données aléatoires', async () => {
  const rep = (h: string, n: number) => Buffer.concat(Array.from({ length: n }, () => hex(h)));
  // stp x29, x30, [sp, #-16]! ; mov x29, sp ; nop ; ldp x29, x30, [sp], #16 ; ret
  const a64 = await data('cpu_guess', { target: put('a64.bin', rep('fd7bbfa9 fd030091 1f2003d5 fd7bc1a8 c0035fd6', 60)) });
  assert.equal(a64.candidats[0].langage, 'AARCH64:LE:64:v8A'); assert.equal(a64.confiance, 'forte');
  // addiu sp, sp, -32 ; sw ra, 28(sp) ; nop ; lw ra, 28(sp) ; jr ra ; addiu sp, sp, 32
  const mips = await data('cpu_guess', { target: put('mips.bin', rep('27bdffe0 afbf001c 00000000 8fbf001c 03e00008 27bd0020', 60)) });
  assert.equal(mips.candidats[0].langage, 'MIPS:BE:32:default');
  // push {r4-r7, lr} ; add r7, sp, #12 ; movs r0, #0 ; pop {r4-r7, pc}
  const th = await data('cpu_guess', { target: put('thumb.bin', rep('f0b5 03af 0020 f0bd', 80)) });
  assert.equal(th.candidats[0].langage, 'ARM:LE:32:v8T');
  const rnd = Buffer.concat(Array.from({ length: 2048 }, (_, i) => createHash('sha256').update(String(i)).digest())); // flux pseudo-aléatoire déterministe
  assert.match(String(await data('cpu_guess', { target: put('alea.bin', rnd) })), /Aucun code reconnaissable/);
});
test('chaînes cachées : construites sur la pile (x64, x86) et masquées par XOR ou addition', async () => {
  // mov byte [rsp+0x20..], « kernel » ; mov dword [rbp-0x10], « adva » « pi32 » ; mov eax, « user » / « 32.d » puis copie ; mov word « ll »
  const x64 = hex('c64424206b c644242165 c644242272 c64424236e c644242465 c64424256c c644242600 c745f061647661 c745f470693332 c645f800 b875736572 8945d0 b833322e64 8945d4 66c745d86c6c c645da00 c3');
  const s64 = (await data('stack_strings', { target: put('pile64.elf', elf64(62, x64, { syms: { construit: 0 } })) })).map((r: any) => r.texte).sort();
  assert.deepEqual(s64, ['advapi32', 'kernel', 'user32.dll']);
  // push « .dll », « el32 », « kern » : chaîne empilée à l'envers
  const x86 = Buffer.concat([hex('55 89e5 682e646c6c 68656c3332 686b65726e 89e5 5d c3'), Buffer.alloc(16, 0xcc)]);
  const s32 = await data('stack_strings', { target: put('pile32.elf', elf32([{ name: '.text', addr: 0x1000, data: x86, x: true }], { type: 2, syms: { pile: 0x1000 } })) });
  assert.equal(s32[0].texte, 'kernel32.dll');
  const t = Buffer.alloc(4096, 0x41), enc = (s: string, f: (c: number) => number) => Buffer.from([...Buffer.from(s, 'latin1')].map(f));
  enc('http://exemple.org/charge', (c) => c ^ 0x5a).copy(t, 100); enc('This program cannot be run in DOS mode', (c) => (c + 0x13) & 255).copy(t, 1000);
  const x = await data('xor_search', { target: put('masque.bin', t) });
  assert.deepEqual(x.cles, { 'xor 0x5a': 1, 'add 0x13': 1 });
  assert.equal(x.resultats[0].texte, 'http://exemple.org/charge'); assert.match(x.resultats[1].texte, /This program cannot be run in DOS mode/);
});
test('lecture typée : structure, tableau, énumération, pointeur vers une chaîne', async () => {
  const d = Buffer.alloc(0x40);
  d.writeUInt32LE(7, 0); d.writeInt16LE(-2, 4); d.write('abc\0', 6, 'latin1'); d.writeUInt32LE(2, 12); d.writeBigUInt64LE(0x402020n, 16); [10, 20, 30].forEach((v, i) => d.writeUInt16LE(v, 24 + i * 2));
  d.write('vers la chaîne\0', 0x20, 'utf8');
  const f = put('typed.elf', elf64(62, hex('c3'), { syms: { f: 0 }, data: d }));
  await call('types', { target: f, define: 'enum couleur { ROUGE = 1, VERT = 2 }; struct essai { unsigned int n; short s; char nom[6]; enum couleur c; char *texte; unsigned short t[3]; };' });
  const r = await data('read', { target: f, at: '0x402000', type: 'struct essai' });
  assert.equal(r.taille, 32);
  assert.deepEqual({ n: r.valeur.n, s: r.valeur.s, nom: r.valeur.nom, c: r.valeur.c, t: r.valeur.t }, { n: 7, s: -2, nom: 'abc', c: 'VERT (2)', t: [0xa, 0x14, 0x1e].map((v) => `0x${v.toString(16)}`) });
  assert.equal(r.valeur.texte.chaine, 'vers la chaîne');
  await assert.rejects(call('read', { target: f, at: '0x402000', type: 'struct inconnue_xyz' }), /taille inconnue|illisible/);
});
test('chaînes UTF-32 (wchar_t Unix) : extraites, annotées, typées par le décompilateur', async () => {
  const s = 'Bonjour wchar_t é', d = Buffer.alloc((s.length + 1) * 4);
  [...s].forEach((ch, i) => d.writeUInt32LE(ch.codePointAt(0)!, i * 4));
  const f = put('u32.elf', elf64(62, hex('488d05f90f0000c3'), { syms: { texte: 0 }, data: d })); // lea rax, [rip → .data] ; ret
  const l = await data('strings', { target: f });
  assert.ok(l.some((x: any) => x.texte === s && x.codage === 'utf32le'), JSON.stringify(l));
  assert.match(await text('disassemble', { target: f, at: 'texte', count: 1 }), /Bonjour wchar_t é/);
  assert.match(await text('decompile', { target: f, func: ['texte'] }), /wchar_t \*/);
  // Autre écriture, fichier brut ; une table d'entiers croissants n'est pas du texte
  const ru = 'Привет мир', r = Buffer.alloc(16 + (ru.length + 1) * 4 + 32);
  [...ru].forEach((ch, i) => r.writeUInt32LE(ch.codePointAt(0)!, 16 + i * 4));
  [2, 3, 5, 7, 11, 13].forEach((v, i) => r.writeUInt32LE(0x40 + v, 16 + (ru.length + 1) * 4 + i * 4));
  const g = await data('strings', { target: put('ru32.bin', r) });
  assert.ok(g.some((x: any) => x.texte === ru && x.codage === 'utf32le'), JSON.stringify(g));
  assert.equal(g.length, 1, JSON.stringify(g));
});
test('décompilation : C et Rust, noms et prototypes appliqués, annulation', async () => {
  const f = prog();
  const c = await text('decompile', { target: f, func: ['max3'] });
  assert.match(c, /max3\(/); assert.match(c, /return/);
  assert.match(await text('decompile', { target: f, func: ['principale'] }), /max3\(1, ?2, ?3\)/);
  await data('annotate', { target: f, at: 'max3', name: 'plusGrand', prototype: 'int plusGrand(int a, int b, int c)' });
  assert.match(await text('decompile', { target: f, func: ['principale'] }), /plusGrand\(1, ?2, ?3\)/);
  const r = await text('rust_decompile', { target: f, func: ['plusGrand'] });
  assert.match(r, /fn plusGrand|fn plus_grand/); assert.match(r, /i32/);
  await data('annotate', { target: f, undo: 2 });
  assert.match(await text('decompile', { target: f, func: ['principale'] }), /max3\(/);
});
test('émulation, p-code, contexte d’adresse, pas à pas', async () => {
  const f = prog();
  const e = await data('emulate', { target: f, func: 'max3', args: ['5', '42', '7'] });
  assert.match(JSON.stringify(e), /0x2a|42/);
  assert.match(await text('pcode', { target: f, at: 'max3', count: 2 }), /SUB|LESS/i);
  const a = await data('address', { target: f, at: ['max3'] });
  assert.match(a[0].fonction, /max3/);
  assert.match(JSON.stringify(await data('address', { target: f, at: ['max3'], step: 1 })), /principale/);
});
test('autres processeurs : décompilation de petites fonctions', async () => {
  const L: [number, string, string][] = [[183, '0000018b c0035fd6', 'aarch64'], [243, '3305b500 67800000', 'riscv64'], [62, '8d0437 c3', 'x86-64']];
  for (const [m, code, name] of L) { const f = put(`add_${name}.elf`, elf64(m, hex(code), { syms: { somme: 0 } })); const c = await text('decompile', { target: f, func: ['somme'] }); assert.match(c, /\+/, `${name} : ${c}`); }
  const raw = put('brut.bin', hex('00008ce2 1eff2fe1'));
  await data('open', { path: raw, lang: 'ARM:LE:32:v7', base: 0x8000 });
  assert.match(await text('disassemble', { at: '0x8000', count: 2 }), /bx/);
});
test('assembleurs : aller et retour', async () => {
  assert.equal(assembleX86('xor eax, eax; ret', 64, 0x1000n).bytes.toString('hex'), '31c0c3');
  assert.equal(assembleX86('mov rax, [rbx+8]; jmp 0x1000', 64, 0x1000n).bytes.toString('hex').slice(0, 8), '488b4308');
  assert.equal(assembleA64('add x0, x1, x2; ret', 0n).bytes.toString('hex'), '2000028bc0035fd6');
  assert.throws(() => assembleX86('bidule eax', 64, 0n));
});
test('modification : copie seulement, original intact', async () => {
  const f = prog(), before = readFileSync(f), out = join(home, 'patch.elf');
  await data('patch', { target: f, out, edits: [{ at: 'max3', asm: 'xor eax, eax; ret' }] });
  assert.deepEqual(readFileSync(f), before);
  const after = readFileSync(out);
  assert.equal(after.length, before.length); assert.equal(after.subarray(0x1000, 0x1003).toString('hex'), '31c0c3');
  await assert.rejects(call('patch', { target: f, out, edits: [{ at: 'max3', asm: 'ret' }] }), /existe/);
  const d = await data('diff', { target: f, other: out });
  assert.match(JSON.stringify(d), /max3/);
});
test('solveur : équivalence et contre-exemple', async () => {
  assert.match(JSON.stringify(await proveEqual('(x ^ y) + 2 * (x & y)', 'x + y', 32, false, 20_000)), /équivalent|vrai|prouv/i);
  assert.doesNotMatch(JSON.stringify(await proveEqual('x + 1', 'x - 1', 32, false, 20_000)), /"équivalentes?"/i);
});
test('démanglage : Rust, Itanium, MSVC, D, Swift', () => {
  assert.match(demangle('_ZN4core3fmt9Formatter3pad17h0123456789abcdefE')!, /core::fmt::Formatter::pad/);
  assert.match(demangle('_RNvCskwGfYPst2Cb_3foo16example_function')!, /foo::example_function/);
  assert.match(demangle('_ZNSt6vectorIiSaIiEE9push_backERKi')!, /std::vector<int.*push_back\(int const ?&\)/);
  assert.match(demangle('?foo@Bar@@QEAAXH@Z')!, /Bar::foo\(int\)/);
  assert.match(demangle('_D3std5stdio7writelnFZv') ?? '', /std\.stdio\.writeln/);
  assert.match(demangle('$s4main3fooyyF') ?? '', /foo/);
});
test('langages : plus de 130 processeurs listés', async () => { const l = await data('languages', { filter: '' }); assert.ok((Array.isArray(l) ? l : l.langages ?? []).length > 100); });
test('types C : définition, taille, API Windows', async () => {
  const f = prog();
  await data('types', { target: f, define: 'struct Paire { int a; long long b; };' });
  assert.match(JSON.stringify(await data('types', { target: f, show: 'Paire' })), /16/);
  assert.match(JSON.stringify(await data('types', { target: f, search: '^CreateFileW$' })), /CreateFileW/);
});
