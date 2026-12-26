// Firmware of microcontrollers: images in every container, the chip and its interrupts, registers named in the pseudo-C,
// memory filled at start-up, Thumb-1 code that jumps with `bl`, and data among the code.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { call, data, put, text } from './helpers.ts';
import { atmega328p, dataInFlash, dfuse, farJump, ihex, ramCopy, srec, stm32f4, uf2 } from './thumb.ts';
import { loadProgram } from '../src/native/program.ts';
import { Analysis } from '../src/native/analyze.ts';

const f4 = stm32f4();

test('STM32F4: the same firmware as raw binary, Intel HEX, S-Record, UF2 and DfuSe gives the same chip, interrupts and peripherals', async () => {
  const files = {
    'f4.bin': f4.image, 'f4.hex': ihex([{ addr: f4.base, data: f4.image }]), 'f4.s19': srec(f4.base, f4.image, f4.labels.get('reset')!),
    'f4.uf2': uf2(f4.base, f4.image, 0x57755a57), 'f4.dfu': dfuse(f4.base, f4.image),
  };
  for (const [name, content] of Object.entries(files)) {
    const out = await call('hardware', { target: put(name, content) }), d = out.data;
    assert.match(d.chip, /^ST STM32F405\/F407 \(recognized: 7 of the 7 addresses used are registers it has, and its interrupts fit\)$/, name);
    assert.deepEqual(d.fits_as_well, ['stm32f207 (ST STM32F2)'], name);
    assert.deepEqual(d.interrupts, { table: 'Cortex-M, at 0x8000000', entries: 98, states: '2 own handler, 90 default handler, 1 empty', handlers: 'Reset → entry, TIM2' }, name);
    assert.deepEqual(d.peripherals.map((p: any) => `${p.peripheral} ${p.registers} ${p.main}`), ['GPIOA MODER, ODR entry', 'RCC AHB1ENR, APB1ENR entry', 'USART2 SR, DR sub_8000232', 'TIM2 SR TIM2_IRQHandler'], name);
    // The vector table and the erased flash are no code: all the code is found, no limit says otherwise
    assert.ok(!(out.limits ?? []).some((l: string) => /belong to a function found/.test(l)), `${name}: ${out.limits}`);
  }
});

test('STM32F4: the pseudo-C names the registers and their bits, the handler takes the name of its interrupt', async () => {
  const t = await text('decompile', { target: put('f4.bin', f4.image), func: ['entry', '0x8000232', '0x8000244'] });
  for (const line of ['RCC->AHB1ENR |= 1;  // GPIOAEN=1', 'RCC->APB1ENR |= 0x20000;  // USART2EN=1', 'GPIOA->MODER = GPIOA->MODER & 0xfffff3ff | 0x400;  // MODER5=1', 'GPIOA->ODR ^= 0x20;  // ~OD5',
    'while ((USART2->SR & 0x80) == 0) { }  // tests TXE', 'USART2->DR = 0x41;  // DR=65', 'void TIM2_IRQHandler(void)', 'TIM2->SR &= ~1;  // UIF=0']) assert.ok(t.includes(line), `missing: ${line}\n${t}`);
  const regs = await text('hardware', { target: put('f4.bin', f4.image), view: 'registers' });
  for (const r of ['RCC->AHB1ENR', 'RCC->APB1ENR', 'GPIOA->MODER', 'GPIOA->ODR', 'USART2->SR', 'USART2->DR', 'TIM2->SR']) assert.ok(regs.includes(r), `registers view without ${r}`);
});

test('Chip recognition: a table written by hand leaves interrupts empty without their being out of place', async () => {
  // Only TIM2 has a handler: every other interrupt entry is empty, as a hand-written table leaves what it does not use
  const img = Buffer.from(f4.image); for (let i = 16; i < 98; i++) if (i !== 16 + 28) img.writeUInt32LE(0, i * 4);
  const d = await data('hardware', { target: put('f4-hand.bin', img) });
  // STM32F2 and STM32F4 then explain the program as well: both are named, neither has anything out of place
  assert.match(d.chip, /^ST STM32F[24]/); assert.doesNotMatch(d.chip, /out of place/);
  assert.match([d.chip, ...(d.fits_as_well ?? [])].join(' '), /STM32F2/); assert.match([d.chip, ...(d.fits_as_well ?? [])].join(' '), /STM32F4|stm32f4/);
});

test('ATmega328P: chip, interrupts and the registers named in the pseudo-C', async () => {
  const avr = atmega328p(), f = put('m328.hex', ihex([{ addr: 0, data: avr.image }])), d = await data('hardware', { target: f });
  assert.match(d.chip, /^Microchip ATmega328P \(Arduino Uno, Nano\) \(recognized: 8 of the 8 addresses used are registers it has, and its interrupts fit\)$/);
  assert.deepEqual(d.interrupts, { table: 'AVR, at 0x0', entries: 26, states: '2 own handler, 24 default handler', handlers: 'Reset → entry, TIMER1_OVF' });
  assert.deepEqual(d.peripherals.map((p: any) => p.peripheral), ['USART0', 'PORTB', 'TC1']);
  const t = await text('decompile', { target: f, func: ['entry', '0x86', '0x96'] });
  for (const line of ['DDRB = 0x20;  // DDB5=1', 'UBRR0L = 0x67;', 'UCSR0B = 8;  // TXEN0=1', 'TIMSK1 = 1;  // TOIE1=1', 'PORTB |= 0x20;  // PORTB5=1', 'PORTB &= ~0x20;  // PORTB5=0',
    'while ((UCSR0A & 0x20) == 0) { }  // tests UDRE0', 'UDR0 = 0x41;', 'void TIMER1_OVF_interrupt(void)']) assert.ok(t.includes(line), `missing: ${line}\n${t}`);
});

test('Start-up memory: the code the reset handler copies to RAM is analyzed where it runs, read-only once known as code', async () => {
  const rc = ramCopy(), f = put('ramcopy.bin', rc.image);
  const fns = (await data('functions', { target: f })).map((x: any) => x.address);
  assert.ok(fns.includes('0x20000000') && fns.includes('0x20000018'), `functions: ${fns}`);
  // The call through a literal (ldr r3, =0x20000001; blx r3) is a call of the function in RAM
  const fn = await text('function', { target: f, func: '0x20000000' });
  assert.match(fn, /^callers: entry 0x8000100$/m); assert.match(fn, /^callees: sub_20000018 0x20000018$/m);
  const ov = await data('inspect', { target: f, view: 'overview' });
  assert.ok(ov.loading.some((l: string) => l.includes(`memory filled at 0x20000000 (${rc.size} bytes, copied from 0x8000200) added to the program`)), JSON.stringify(ov.loading));
  assert.ok(ov.loading.some((l: string) => /^memory filled at start-up taken for code, read-only: 0x20000000 \(\d+ % in functions\)$/.test(l)), JSON.stringify(ov.loading));
  const t = await text('decompile', { target: f, func: ['0x20000000'] });
  assert.match(t, /\^= 0x20;/); assert.match(t, /sub_20000018\(\);/);
  // The original in flash is data: no function is found there
  assert.ok(!fns.some((a: string) => Number(a) >= rc.src && Number(a) < rc.src + rc.size), `functions in the original: ${fns}`);
});

test('Thumb-1: a bl that jumps to the exit of its own function (GCC far jump) does not split the function; a real call stays a call', async () => {
  const fj = farJump(), f = put('farjump.bin', fj.image), L = fj.labels;
  const list = await data('functions', { target: f }), at = (a: number) => list.find((x: any) => Number(x.address) === a);
  assert.ok(at(L.get('pick')!) && at(L.get('far')!), JSON.stringify(list));
  for (const a of [L.get('exit')!, L.get('exit')! + 2]) assert.equal(at(a), undefined, `a function at 0x${a.toString(16)}`);
  const pick = await text('function', { target: f, func: `0x${L.get('pick')!.toString(16)}` });
  // 16 bytes up to the far jump, 4 for the short exit, 6 for the exit reached by bl
  assert.match(pick, /^size: 26$/m); assert.match(pick, new RegExp(`^callees: sub_${L.get('far')!.toString(16)} 0x${L.get('far')!.toString(16)}$`, 'm'));
  const t = await text('decompile', { target: f, func: [`0x${L.get('pick')!.toString(16)}`] });
  assert.match(t, /return 6;/); assert.match(t, /return 2;/);
});

test('Data among the code: the constants behind a call that does not return, a text, tables and words no Cortex-M4 runs are no code', async () => {
  const fx = dataInFlash(), L = fx.labels, f = put('datainflash.bin', fx.image);
  const list = await data('functions', { target: f }), fns = list.map((x: any) => Number(x.address));
  for (const l of ['init', 'fails', 'panic']) assert.ok(fns.includes(L.get(l)!), `no function ${l}: ${JSON.stringify(list)}`);
  // The pointers of the table lead to data: a text, small numbers, one byte repeated, words of coprocessor 8
  for (const l of ['table', 'text', 'small', 'same', 'odd']) assert.ok(!fns.some((a: number) => a >= L.get(l)! && a < L.get(l)! + 8), `a function in ${l}: ${JSON.stringify(list)}`);
  assert.ok(!fns.some((a: number) => a > L.get('panic')!), `a function in the data: ${JSON.stringify(list)}`);
  // fails: its frame, two loads, the call, and the padding of its constants (which it reads: the call does not return)
  const fn = await text('function', { target: f, func: `0x${L.get('fails')!.toString(16)}` });
  assert.match(fn, /^size: 12$/m);
  const dis = await text('disassemble', { target: f, at: `0x${L.get('fails')!.toString(16)}` });
  assert.ok(!/\bstc\b|\bldc\b/.test(dis), dis);
  // Analysed on its own, the program shows what was removed and why it held: the code found from the entry uses Thumb-2, not coprocessor 8
  const p = loadProgram(fx.image), an = new Analysis(p).run();
  assert.ok(an.pruned.every((x) => x.addr >= L.get('table')!), JSON.stringify(an.pruned));
  assert.equal(an.funcs.get(L.get('init')!)?.insns, 75);
});
