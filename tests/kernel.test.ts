// Linux kernels: wrappers, symbol tables in every layout, configuration, modules, code at 64-bit addresses.
import test from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync, zstdCompressSync } from 'node:zlib';
import { cat, data, elf32, elf64, pad, put, text, u16, u32, u64, zip } from './helpers.ts';
import { kallsyms, ksymtab, kernelSymbols, unwrapKernel, bannerFacts } from '../src/formats/linux.ts';
import { kernelKind } from '../src/formats/linuxkind.ts';
import { identify } from '../src/formats/identify.ts';

const BANNER = 'Linux version 6.6.1-test (builder@host) (gcc (GCC) 13.2.0, GNU ld (Binutils) 2.41) #7 SMP PREEMPT_DYNAMIC Thu Jan  1 10:20:30 UTC 2026\n\0';
const CONFIG = '# Linux/arm64 6.6.1 Kernel Configuration\nCONFIG_ARM64=y\nCONFIG_64BIT=y\nCONFIG_RANDOMIZE_BASE=y\nCONFIG_STACKPROTECTOR_STRONG=y\nCONFIG_LOCALVERSION="-test"\nCONFIG_CMDLINE="console=ttyS0 quiet"\n# CONFIG_DEBUG_INFO is not set\n';
type Layout = '6.4' | '6.2' | '4.6' | 'full';
/** [type, name, offset from the base], in the order of the addresses. */
type Sym = [string, string, number];
const SYMS: Sym[] = [['T', '_text', 0], ['T', 'kernel_add', 0x100], ['T', 'kernel_read_counter', 0x110], ['T', 'start_kernel', 0x200], ...Array.from({ length: 1100 }, (_, i): Sym => ['t', `sym_handler_${String(i).padStart(4, '0')}`, 0x400 + i * 16]), ['D', 'kernel_counter', 0x8000]];

/** The tables of scripts/kallsyms.c: names compressed with 256 tokens, a marker every 256 names, offsets and their base. */
function tables(syms: Sym[], layout: Layout, base: bigint): Buffer {
  const tok = Array.from({ length: 256 }, (_, i) => (i > 32 && i < 127 ? String.fromCharCode(i) : ''));
  tok[200] = 'sym_'; tok[201] = 'handler_'; tok[202] = 'tsym_handler_'; tok[203] = 'kernel_';
  const enc = (s: string): number[] => { const o: number[] = []; for (let p = 0; p < s.length; ) { const k = [202, 201, 203, 200].find((t) => s.startsWith(tok[t], p)) ?? s.charCodeAt(p); o.push(k); p += tok[k].length; } return o; };
  const names: Buffer[] = [], marks: number[] = [];
  let at = 0;
  syms.forEach(([t, n], i) => { if (i % 256 === 0) marks.push(at); const e = enc(t + n), b = cat([e.length], e); names.push(b); at += b.length; });
  const al = (b: Uint8Array) => pad(b, 8), tt = Buffer.from(tok.map((s) => s + '\0').join(''), 'latin1');
  let p = 0; const idx = cat(...tok.map((s) => { const r = u16(p); p += s.length + 1; return r; }));
  const num = al(u32(syms.length)), nm = al(Buffer.concat(names)), mk = al(cat(...marks.map(u32))), seq = al(cat(...syms.map((_, i) => [i >> 16, (i >> 8) & 255, i & 255]))), tk = cat(al(tt), al(idx));
  const off = al(cat(...syms.map((s) => u32(s[2])))), full = cat(...syms.map((s) => u64(base + BigInt(s[2]))));
  if (layout === '6.4') return cat(num, nm, mk, tk, off, u64(base), seq);
  if (layout === '6.2') return cat(off, u64(base), num, nm, mk, seq, tk);
  if (layout === '4.6') return cat(off, u64(base), num, nm, mk, tk);
  return cat(full, num, nm, mk, tk);
}
/** ARM64 Image: 64-byte header, code, banner, configuration, tables. */
function arm64(layout: Layout, base: bigint, config = true): Buffer {
  const b = Buffer.alloc(0x9000), w = (o: number, ...v: number[]) => v.forEach((x, i) => b.writeUInt32LE(x >>> 0, o + i * 4));
  w(0, 0xd503201f, 0x1400007f); // nop; b 0x200
  b.writeBigUInt64LE(0x100000n, 16); b.writeBigUInt64LE(0xan, 24); b.write('ARMd', 0x38, 'latin1');
  w(0x100, 0x0b010000, 0xd65f03c0); // add w0, w0, w1; ret
  w(0x110, 0x90000040, 0xb9400000, 0xd65f03c0); // adrp x0, +0x8000; ldr w0, [x0]; ret
  w(0x200, 0xa9bf7bfd, 0x52800020, 0x52800041, 0x97ffffbd, 0xa8c17bfd, 0xd65f03c0); // stp; w0 = 1; w1 = 2; bl kernel_add; ldp; ret
  for (let i = 0; i < 1100; i++) w(0x400 + i * 16, 0x52800000 | ((i & 0xffff) << 5), 0xd65f03c0);
  b.writeUInt32LE(0x1234, 0x8000); b.write(BANNER, 0x8100, 'latin1');
  return cat(b, config ? cat('IKCFG_ST', gzipSync(CONFIG), 'IKCFG_ED') : '', pad(Buffer.alloc(8), 8), Buffer.alloc(8 - ((b.length + (config ? 16 + gzipSync(CONFIG).length : 0)) % 8)), tables(SYMS, layout, base), Buffer.alloc(0x10000));
}
const BASE = 0xffff800080000000n;

test('kernel symbols: the four layouts of kallsyms, names, types and addresses', () => {
  for (const l of ['6.4', '6.2', '4.6', 'full'] as const) {
    const k = kallsyms(arm64(l, BASE));
    assert.ok(k, l);
    assert.equal(k!.syms.length, SYMS.length, l);
    assert.equal(k!.base, BASE, l);
    for (const i of [0, 1, 300, 1103, SYMS.length - 1]) { const [t, n, o]: Sym = SYMS[i], s: { type: string; name: string; off: number } = k!.syms[i]; assert.deepEqual([s.type, s.name, s.off], [t, n, o], `${l} ${n}`); }
  }
  // Damaged: a marker that no longer matches the names gives nothing rather than wrong names
  const good = arm64('6.4', BASE), at = good.indexOf(Buffer.from([202, 0x30, 0x35, 0x30, 0x30])), bad = Buffer.from(good); assert.ok(at > 0); bad.fill(0x7f, at, at + 40);
  assert.equal(kallsyms(bad), null);
});

test('kernel: banner, compressions and wrappers recognized', () => {
  const f = bannerFacts(BANNER.trim().replace('\0', ''));
  assert.equal(f.release, '6.6.1-test'); assert.equal(f.built_by, 'builder@host'); assert.equal(f.compiler, 'gcc (GCC) 13.2.0, GNU ld (Binutils) 2.41'); assert.equal(f.build, '#7'); assert.match(f.date!, /2026/);
  const img = arm64('6.4', BASE);
  assert.match(kernelKind(img)!.kind, /^ARM64 Image/);
  assert.equal(identify(img, 'Image').type, 'linux');
  for (const z of [gzipSync(img), zstdCompressSync(img)]) { const k = unwrapKernel(z)!; assert.equal(k.release, '6.6.1-test'); assert.equal(k.image.length, img.length); }
  // EFI zboot: MZ, “zimg”, position and size of the payload, name of the compression
  const z = gzipSync(img), h = Buffer.alloc(0x400); h.write('MZ', 0, 'latin1'); h.write('zimg', 4, 'latin1'); h.writeUInt32LE(0x400, 8); h.writeUInt32LE(z.length, 12); h.write('gzip', 24, 'latin1'); h.writeUInt32LE(0x40, 0x3c); h.write('PE\0\0', 0x40, 'latin1'); h.writeUInt16LE(0xaa64, 0x44);
  const zb = unwrapKernel(cat(h, z))!;
  assert.match(zb.kind, /zboot/); assert.equal(zb.arch, 'arm64'); assert.equal(zb.compression, 'gzip'); assert.equal(zb.image.length, img.length);
  // uImage: U-Boot header, type 2 (kernel)
  const u = Buffer.alloc(64); u.writeUInt32BE(0x27051956, 0); u.writeUInt32BE(z.length, 12); u.writeUInt32BE(0x40080000, 16); u.writeUInt32BE(0x40080000, 20); u[28] = 5; u[29] = 22; u[30] = 2; u[31] = 1; u.write('Linux-6.6.1', 32, 'latin1');
  const ub = unwrapKernel(cat(u, z))!;
  assert.match(ub.kind, /U-Boot kernel image “Linux-6\.6\.1”/); assert.equal(ub.arch, 'arm64'); assert.equal(ub.release, '6.6.1-test');
  // Unknown boot wrapper: the compressed kernel is found by its signature
  assert.equal(unwrapKernel(cat(Buffer.alloc(0x2000, 0x55), z))?.release, '6.6.1-test');
  // A file that only mentions the words is not a kernel
  assert.equal(unwrapKernel(Buffer.from('See the line “Linux version %s” of the manual. '.repeat(60))), null);
});

test('linux_kernel: report, configuration, symbols, and nothing invented', async () => {
  const img = arm64('6.4', BASE); put('kern/Image.gz', gzipSync(img));
  const r = await data('linux_kernel', { target: 'f/kern/Image.gz' });
  assert.equal(r.release, '6.6.1-test'); assert.match(r.compression, /gzip/); assert.match(r.symbols, /^1105 symbols/); assert.equal(r.built_in_command_line, 'console=ttyS0 quiet');
  assert.deepEqual(r.protections, ['kernel address randomization (KASLR)', 'stack protector (strong)']);
  const cfg = await text('linux_kernel', { target: 'f/kern/Image.gz', view: 'config', filter: 'RANDOMIZE|DEBUG_INFO' });
  assert.match(cfg, /CONFIG_RANDOMIZE_BASE=y/); assert.match(cfg, /# CONFIG_DEBUG_INFO is not set/); assert.doesNotMatch(cfg, /CONFIG_ARM64=y/);
  const sy = await text('linux_kernel', { target: 'f/kern/Image.gz', view: 'symbols', filter: '^start_kernel$|^kernel_counter$' });
  assert.match(sy, /0xffff800080000200.*start_kernel/); assert.match(sy, /0xffff800080008000.*kernel_counter/);
  // Same kernel without its configuration: said
  put('kern/Image.noconf', arm64('6.4', BASE, false));
  assert.match(await text('linux_kernel', { target: 'f/kern/Image.noconf' }), /not embedded \(CONFIG_IKCONFIG off\)/);
  // Not a kernel: a clear refusal, no guess
  put('kern/not.bin', Buffer.alloc(5000, 0x41));
  assert.match(await text('linux_kernel', { target: 'f/kern/not.bin' }), /No Linux kernel and no kernel module recognized/);
});

test('kernel code above 2^53: exact addresses in disassembly, references and C', async () => {
  put('kern/Image', arm64('6.4', BASE));
  const d = await text('disassemble', { target: 'f/kern/Image', at: 'start_kernel', count: 6 });
  assert.match(d, /0xffff800080000200/); assert.match(d, /bl\s+0xffff800080000100\s+; kernel_add/);
  const c = await text('decompile', { target: 'f/kern/Image', func: 'kernel_read_counter' });
  assert.match(c, /kernel_counter|0xffff800080008000/); assert.doesNotMatch(c, /Bad instruction|halt_baddata|unable/i);
  assert.match(await text('decompile', { target: 'f/kern/Image', func: 'kernel_add' }), /return .*\+/);
  assert.match(await text('decompile', { target: 'f/kern/Image', func: 'start_kernel' }), /kernel_add\(1, ?2\)/);
  assert.match(await text('xrefs', { target: 'f/kern/Image', at: 'kernel_add' }), /start_kernel/);
});

test('kernel without kallsyms: the exported symbols name the rest', () => {
  // { value, name, namespace } relative to each field, names stored together
  const names = ['init_task', 'loops_per_jiffy', 'kfree', 'jiffies', ...Array.from({ length: 400 }, (_, i) => `exported_function_${i}`)], img = Buffer.alloc(0x10000);
  img.write(BANNER, 0x100, 'latin1');
  const str = 0x8000, pos: number[] = []; let p = str + 1;
  for (const n of names) { pos.push(p); p += img.write(n + '\0', p, 'latin1'); }
  names.forEach((_, i) => { const o = 0x4000 + i * 12; img.writeInt32LE(0x1000 + i * 16 - o, o); img.writeInt32LE(pos[i] - (o + 4), o + 4); img.writeInt32LE(0, o + 8); });
  const k = ksymtab(img)!;
  assert.ok(k); assert.equal(k.syms.length, names.length); assert.match(k.layout, /__ksymtab/);
  assert.equal(k.syms.find((s) => s.name === 'kfree')?.off, 0x1000 + 2 * 16);
  assert.match(kernelSymbols({ kind: '', arch: 'arm64', image: img, form: 'raw image', notes: [], release: '6.6.1' })!.notes.join(), /built without kallsyms/);
});

test('kernel module: identity, parameters, dependencies, devices, signature', async () => {
  const mi = ['license=GPL', 'author=Someone', 'description=Test driver', 'alias=pci:v00001234d00005678sv*sd*bc*sc*i*', 'parm=debug:Level of messages', 'parmtype=debug:int', 'depends=usbcore,mii', 'name=testdrv', 'vermagic=6.6.1-test SMP preempt mod_unload ', 'intree=Y', 'custom=value'].join('\0') + '\0';
  const ko = cat(elf32([{ name: '.text', addr: 0x1000, data: cat([0x31, 0xc0, 0xc3]), x: true }, { name: '.modinfo', addr: 0x2000, data: Buffer.from(mi) }], { type: 1, syms: { init_module: 0x1000 } }), Buffer.alloc(16, 0x30), [0, 0, 2, 0, 0, 0, 0, 0], [0, 0, 0, 16], '~Module signature appended~\n');
  put('kern/testdrv.ko', ko); put('kern/testdrv.ko.gz', gzipSync(ko));
  for (const f of ['testdrv.ko', 'testdrv.ko.gz']) {
    const r = await data('linux_kernel', { target: `f/kern/${f}` });
    assert.equal(r.name, 'testdrv', f); assert.equal(r.kernel.trim(), '6.6.1-test SMP preempt mod_unload'); assert.deepEqual(r.depends, ['usbcore', 'mii']); assert.equal(r.in_tree, true);
    assert.deepEqual(r.parameters, [{ name: 'debug', type: 'int', description: 'Level of messages' }]); assert.equal(r.signature.type, 'PKCS#7'); assert.equal(r.signature.bytes, 16); assert.deepEqual(r.other, { custom: ['value'] });
  }
});

test('vmlinux: physical entry point and per-CPU data at address 0', async () => {
  // ELF64: code loaded at 0xffffffff81000000 (physical 0x1000000), data linked at 0, entry given as a physical address
  const code = Buffer.alloc(0x1000), out = Buffer.alloc(0x3000), ph = (o: number, fl: number, off: number, va: bigint, pa: bigint, n: number) => cat(u32(1), u32(fl), u64(off), u64(va), u64(pa), u64(n), u64(n), u64(0x1000)).copy(out, o);
  code.set([0x31, 0xc0, 0xe8, 0xf9, 0x00, 0x00, 0x00, 0xc3], 0x90); code.set([0x8d, 0x04, 0x37, 0xc3], 0x190); // xor eax,eax; call +; ret … lea eax,[rdi+rsi]; ret
  code.write(BANNER, 0x400, 'latin1');
  cat([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], Buffer.alloc(8), u16(2), u16(62), u32(1), u64(0x1000090), u64(64), u64(0), u32(0), u16(64), u16(56), u16(2), u16(64), u16(0), u16(0)).copy(out, 0);
  ph(64, 5, 0x1000, 0xffffffff81000000n, 0x1000000n, 0x1000); ph(120, 6, 0x2000, 0n, 0x2000000n, 0x1000); code.copy(out, 0x1000);
  put('kern/vmlinux', out);
  const i = await text('inspect', { target: 'f/kern/vmlinux' });
  assert.match(i, /entry: 0xffffffff81000090/); assert.doesNotMatch(i, /0x1000000010/);
  const s = await text('inspect', { target: 'f/kern/vmlinux', view: 'sections' });
  assert.match(s, /\| 0xffffffff81000000 \| 0xffffffff81001000 \|/); assert.match(s, /\| 0x0 \| 0x1000 \|/);
  assert.match(await text('disassemble', { target: 'f/kern/vmlinux', at: '0xffffffff81000090', count: 3 }), /call\s+0xffffffff81000190/);
  assert.match(await text('decompile', { target: 'f/kern/vmlinux', func: '0xffffffff81000190' }), /\+/);
});

test('kernel inside a package: found and opened', async () => {
  put('kern/pkg.zip', zip({ 'boot/vmlinuz': gzipSync(arm64('6.4', BASE)), 'readme.txt': 'hello' }));
  const r = await data('linux_kernel', { target: 'f/kern/pkg.zip!boot/vmlinuz' }).catch(async () => data('linux_kernel', { target: (await data('open', { path: 'f/kern/pkg.zip!boot/vmlinuz' })).target }));
  assert.equal(r.release, '6.6.1-test');
});

test('retpolines: the real instruction is put back, as the kernel does at boot', async () => {
  // 0: mov rax, [rdi]; call __x86_indirect_thunk_rax; add eax, 1; jmp __x86_return_thunk — 0x40: the indirect thunk — 0x60: the return thunk
  const code = Buffer.alloc(0x80, 0xcc), rel = (at: number, to: number) => { const b = Buffer.alloc(4); b.writeInt32LE(to - (at + 4)); return [...b]; };
  code.set([0x48, 0x8b, 0x07, 0xe8, ...rel(4, 0x40), 0x83, 0xc0, 0x01, 0xe9, ...rel(12, 0x60)], 0);
  code.set([0xe8, 0x07, 0, 0, 0, 0xf3, 0x90, 0x0f, 0xae, 0xe8, 0xeb, 0xf9, 0x48, 0x89, 0x04, 0x24, 0xc3], 0x40); code.set([0xc3], 0x60);
  put('kern/retpoline', elf64(62, code, { syms: { call_it: 0, __x86_indirect_thunk_rax: 0x40, __x86_return_thunk: 0x60 } }));
  const c = await text('decompile', { target: 'f/kern/retpoline', func: 'call_it' });
  assert.match(c, /\(\*\(code \*\)\*\w+\)\(|\(\*\*?\w+\)\(/); assert.match(c, /return .*\+ 1/); assert.doesNotMatch(c, /thunk/);
});

test('PowerPC 64 (ELFv2): a call past the two instructions that set r2 names its function', async () => {
  // caller: lis r2; addi r2 (global entry), mflr r0; bl callee+8; blr … callee: lis r2; addi r2; add r3, r3, r4; blr
  const w = (...v: number[]) => cat(...v.map((x) => u32(x >>> 0)));
  const code = cat(w(0x3c400001, 0x38420000, 0x7c0802a6, 0xf8010010, 0xf821ffe1, 0x48000000 | (0x48 - 0x14) | 1, 0x38210020, 0xe8010010, 0x7c0803a6, 0x4e800020), Buffer.alloc(0x40 - 40), w(0x3c400001, 0x38420000, 0x7c632214, 0x4e800020));
  put('kern/ppc64le', elf64(21, code, { syms: { caller: 0, callee: 0x40 } }));
  assert.match(await text('decompile', { target: 'f/kern/ppc64le', func: 'caller' }), /callee\(/);
  assert.match(await text('xrefs', { target: 'f/kern/ppc64le', at: 'callee' }), /caller/);
});
