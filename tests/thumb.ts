// Firmware built for the tests: a small Thumb assembler (the instructions the tests need, encoded by hand) and the
// containers of microcontroller images (Intel HEX, S-Record, UF2, DfuSe).

/** Thumb-2 modified immediate (i:imm3:imm8) of v. */
function modImm(v: number): number {
  v >>>= 0; if (v < 256) return v;
  for (let rot = 8; rot < 32; rot++) { const x = ((v << rot) | (v >>> (32 - rot))) >>> 0; if (x >= 0x80 && x <= 0xff) return (rot << 7) | (x & 0x7f); }
  throw new Error(`no modified immediate for 0x${v.toString(16)}`);
}
const dp = (op: number, s: number, rn: number, rd: number, v: number): number[] => { const m = modImm(v); return [0xf000 | ((m >> 11) << 10) | (op << 5) | (s << 4) | rn, (((m >> 8) & 7) << 12) | (rd << 8) | (m & 0xff)]; };

/** Thumb code at a base address: labels, literal pool at the end. */
export class Thumb {
  readonly h: number[] = []; readonly labels = new Map<string, number>(); readonly base: number;
  #lits: { at: number; rt: number; v: number | string }[] = []; #fix: (() => void)[] = [];
  constructor(base: number) { this.base = base; }
  get pc() { return this.base + this.h.length * 2; }
  label(n: string) { this.labels.set(n, this.pc); return this; }
  at(n: string) { const v = this.labels.get(n); if (v === undefined) throw new Error(`no label ${n}`); return v; }
  /** ldr rt, =v (a number, or a label: its address, with the Thumb bit when `thumb`). */
  ldr(rt: number, v: number | string) { this.#lits.push({ at: this.h.length, rt, v }); this.h.push(0); return this; }
  ldrr(rt: number, rn: number, imm = 0) { this.h.push(0x6800 | ((imm >> 2) << 6) | (rn << 3) | rt); return this; }
  strr(rt: number, rn: number, imm = 0) { this.h.push(0x6000 | ((imm >> 2) << 6) | (rn << 3) | rt); return this; }
  movs(rd: number, imm: number) { this.h.push(0x2000 | (rd << 8) | imm); return this; }
  adds(rd: number, imm: number) { this.h.push(0x3000 | (rd << 8) | imm); return this; }
  cmp(rn: number, rm: number) { this.h.push(0x4280 | (rm << 3) | rn); return this; }
  orr(rd: number, rn: number, v: number) { this.h.push(...dp(2, 0, rn, rd, v)); return this; }
  bic(rd: number, rn: number, v: number) { this.h.push(...dp(1, 0, rn, rd, v)); return this; }
  eor(rd: number, rn: number, v: number) { this.h.push(...dp(4, 0, rn, rd, v)); return this; }
  tst(rn: number, v: number) { this.h.push(...dp(0, 1, rn, 15, v)); return this; }
  push(regs: number[], lr = false) { this.h.push(0xb400 | (lr ? 0x100 : 0) | regs.reduce((m, r) => m | (1 << r), 0)); return this; }
  pop(regs: number[], pc = false) { this.h.push(0xbc00 | (pc ? 0x100 : 0) | regs.reduce((m, r) => m | (1 << r), 0)); return this; }
  subSp(n: number) { this.h.push(0xb080 | (n >> 2)); return this; }
  addSp(n: number) { this.h.push(0xb000 | (n >> 2)); return this; }
  blx(rm: number) { this.h.push(0x4780 | (rm << 3)); return this; }
  bx(rm: number) { this.h.push(0x4700 | (rm << 3)); return this; }
  nop(n = 1) { for (let i = 0; i < n; i++) this.h.push(0xbf00); return this; }
  b(l: string) { const k = this.h.length, at = this.pc; this.h.push(0); this.#fix.push(() => { const d = this.at(l) - (at + 4); if (d < -2048 || d > 2046) throw new Error(`b ${l} out of reach`); this.h[k] = 0xe000 | ((d >> 1) & 0x7ff); }); return this; }
  bcc(cond: number, l: string) { const k = this.h.length, at = this.pc; this.h.push(0); this.#fix.push(() => { this.h[k] = 0xd000 | (cond << 8) | (((this.at(l) - (at + 4)) >> 1) & 0xff); }); return this; }
  beq(l: string) { return this.bcc(0, l); }
  bne(l: string) { return this.bcc(1, l); }
  bcs(l: string) { return this.bcc(2, l); }
  bl(l: string) {
    const k = this.h.length, at = this.pc; this.h.push(0, 0);
    // imm32 = S:I1:I2:imm10:imm11:0, with J1 = NOT(I1) XOR S and J2 = NOT(I2) XOR S
    this.#fix.push(() => { const off = this.at(l) - (at + 4), s = off < 0 ? 1 : 0, i1 = (off >> 23) & 1, i2 = (off >> 22) & 1, j1 = (~i1 ^ s) & 1, j2 = (~i2 ^ s) & 1; this.h[k] = 0xf000 | (s << 10) | ((off >> 12) & 0x3ff); this.h[k + 1] = 0xd000 | (j1 << 13) | (j2 << 11) | ((off >> 1) & 0x7ff); });
    return this;
  }
  bxlr() { this.h.push(0x4770); return this; }
  /** A word of data here: a number, or the address of a label (with the Thumb bit when written “+label”). */
  word(v: number | string) { const k = this.h.length; this.h.push(0, 0); this.#fix.push(() => { const x = typeof v === 'string' ? this.at(v.replace(/^\+/, '')) + (v.startsWith('+') ? 1 : 0) : v; this.h[k] = x & 0xffff; this.h[k + 1] = (x >>> 16) & 0xffff; }); return this; }
  /** Bytes of data here, made even with a zero. */
  data(b: number[] | string) { const x = typeof b === 'string' ? [...Buffer.from(b, 'latin1')] : b; for (let i = 0; i < x.length; i += 2) this.h.push(x[i] | ((x[i + 1] ?? 0) << 8)); return this; }
  align4() { if (this.h.length & 1) this.h.push(0xbf00); return this; }
  /** A literal pool here (for the loads written so far); code may follow it. */
  pool() {
    this.align4(); const vals: (number | string)[] = [...new Set(this.#lits.map((l) => l.v))], start = this.h.length;
    for (const v of vals) this.h.push(0, 0);
    const lits = this.#lits; this.#lits = [];
    this.#fix.unshift(() => {
      vals.forEach((v, i) => { const x = typeof v === 'string' ? this.at(v.replace(/^\+/, '')) + (v.startsWith('+') ? 1 : 0) : v; this.h[start + i * 2] = x & 0xffff; this.h[start + i * 2 + 1] = (x >>> 16) & 0xffff; });
      for (const l of lits) { const at = this.base + l.at * 2, lit = this.base + start * 2 + vals.indexOf(l.v) * 4, imm = lit - ((at + 4) & ~3); if (imm < 0 || imm > 1020) throw new Error('literal out of reach'); this.h[l.at] = 0x4800 | (l.rt << 8) | (imm >> 2); }
    });
    return this;
  }
  bytes(): Buffer {
    if (this.#lits.length) this.pool();
    for (const f of this.#fix) f();
    const b = Buffer.alloc(this.h.length * 2); this.h.forEach((x, i) => b.writeUInt16LE(x & 0xffff, i * 2)); return b;
  }
}

/** Intel HEX of blocks (address, bytes), with an entry point record when given. */
export function ihex(blocks: { addr: number; data: Uint8Array }[], entry?: number): string {
  const rec = (type: number, addr: number, d: Uint8Array) => { const b = Buffer.concat([Buffer.from([d.length, (addr >> 8) & 255, addr & 255, type]), Buffer.from(d)]); const sum = (256 - (b.reduce((s, x) => s + x, 0) & 255)) & 255; return `:${b.toString('hex').toUpperCase()}${sum.toString(16).padStart(2, '0').toUpperCase()}`; };
  const out: string[] = []; let hi = -1;
  for (const { addr, data } of blocks) for (let o = 0; o < data.length; o += 16) { const a = addr + o; if (a >>> 16 !== hi) { hi = a >>> 16; out.push(rec(4, 0, Buffer.from([hi >> 8, hi & 255]))); } out.push(rec(0, a & 0xffff, data.subarray(o, o + 16))); }
  if (entry !== undefined) out.push(rec(5, 0, Buffer.from([entry >>> 24, (entry >> 16) & 255, (entry >> 8) & 255, entry & 255])));
  out.push(rec(1, 0, Buffer.alloc(0)));
  return out.join('\n') + '\n';
}

/** Motorola S-Record (S3 data, S7 start). */
export function srec(addr: number, data: Uint8Array, entry: number): string {
  const rec = (t: number, a: number, d: Uint8Array) => { const b = Buffer.concat([Buffer.from([d.length + 5, a >>> 24, (a >> 16) & 255, (a >> 8) & 255, a & 255]), Buffer.from(d)]); return `S${t}${b.toString('hex').toUpperCase()}${((~b.reduce((s, x) => s + x, 0)) & 255).toString(16).padStart(2, '0').toUpperCase()}`; };
  const out = ['S00600004844521B']; for (let o = 0; o < data.length; o += 16) out.push(rec(3, addr + o, data.subarray(o, o + 16)));
  out.push(rec(7, entry, Buffer.alloc(0)));
  return out.join('\n') + '\n';
}

/** UF2 blocks of 256 bytes, with a family number. */
export function uf2(addr: number, data: Uint8Array, family: number): Buffer {
  const n = Math.ceil(data.length / 256), out = Buffer.alloc(n * 512);
  for (let i = 0; i < n; i++) {
    const b = out.subarray(i * 512, i * 512 + 512); b.writeUInt32LE(0x0a324655, 0); b.writeUInt32LE(0x9e5d5157, 4); b.writeUInt32LE(0x2000, 8);
    b.writeUInt32LE(addr + i * 256, 12); b.writeUInt32LE(256, 16); b.writeUInt32LE(i, 20); b.writeUInt32LE(n, 24); b.writeUInt32LE(family, 28);
    Buffer.from(data.subarray(i * 256, i * 256 + 256)).copy(b, 32); b.writeUInt32LE(0x0ab16f30, 508);
  }
  return out;
}

/** DfuSe file (ST): one target, one element. */
export function dfuse(addr: number, data: Uint8Array): Buffer {
  const el = Buffer.alloc(8 + data.length); el.writeUInt32LE(addr, 0); el.writeUInt32LE(data.length, 4); Buffer.from(data).copy(el, 8);
  const tp = Buffer.alloc(274); tp.write('Target', 0, 'latin1'); tp.writeUInt8(0, 6); tp.writeUInt32LE(1, 7); tp.write('ST...', 11, 'latin1'); tp.writeUInt32LE(el.length, 266); tp.writeUInt32LE(1, 270);
  const body = Buffer.concat([tp, el]), pre = Buffer.alloc(11); pre.write('DfuSe', 0, 'latin1'); pre.writeUInt8(1, 5); pre.writeUInt32LE(11 + body.length + 16, 6); pre.writeUInt8(1, 10);
  const suf = Buffer.from([0xff, 0xff, 0x11, 0xdf, 0x83, 0x04, 0x1a, 0x01, 0x55, 0x46, 0x44, 16, 0, 0, 0, 0]);
  const all = Buffer.concat([pre, body, suf]); let c = 0xffffffff; for (const x of all.subarray(0, all.length - 4)) { c ^= x; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1; }
  all.writeUInt32LE(c >>> 0, all.length - 4); return all;
}

/** The STM32F4 firmware of the tests: clocks of GPIOA and USART2, PA5 blinking, a character sent, a TIM2 handler. */
export function stm32f4(): { image: Buffer; base: number; labels: Map<string, number> } {
  const BASE = 0x08000000, a = new Thumb(BASE + 0x200);
  a.label('reset');
  a.ldr(0, 0x40023830).ldrr(1, 0).orr(1, 1, 1).strr(1, 0);                   // RCC->AHB1ENR |= GPIOAEN
  a.ldr(0, 0x40023840).ldrr(1, 0).orr(1, 1, 0x20000).strr(1, 0);             // RCC->APB1ENR |= USART2EN
  a.ldr(0, 0x40020000).ldrr(1, 0).bic(1, 1, 0xc00).orr(1, 1, 0x400).strr(1, 0); // GPIOA->MODER: PA5 output
  a.label('loop').ldr(2, 0x40020014).ldrr(1, 2).eor(1, 1, 0x20).strr(1, 2).bl('send').b('loop');
  a.label('send').ldr(3, 0x40004400).label('wait').ldrr(1, 3).tst(1, 0x80).beq('wait');
  a.ldr(1, 0x41).ldr(0, 0x40004404).strr(1, 0).bxlr();                       // USART2->DR = 'A'
  a.label('tim2').ldr(0, 0x40000010).ldrr(1, 0).bic(1, 1, 1).strr(1, 0).bxlr(); // TIM2->SR &= ~UIF
  a.label('default').b('default');
  const code = a.bytes(), image = Buffer.alloc(0x200 + code.length + 0x40, 0xff); code.copy(image, 0x200);
  // 16 system entries, then the 82 interrupts of an STM32F407 (TIM2 is interrupt 28)
  image.fill(0, 0, 0x188); image.writeUInt32LE(0x20020000, 0);
  for (let i = 1; i < 98; i++) image.writeUInt32LE((a.at('default') | 1) >>> 0, i * 4);
  image.writeUInt32LE((a.at('reset') | 1) >>> 0, 4); image.writeUInt32LE((a.at('tim2') | 1) >>> 0, (16 + 28) * 4);
  for (let i = 7; i <= 10; i++) image.writeUInt32LE(0, i * 4); image.writeUInt32LE(0, 13 * 4);
  return { image, base: BASE, labels: a.labels };
}

/** Vector table of a Cortex-M0 image at `base`: stack, reset handler, then `n` entries that lead to `def`. */
function m0Table(image: Buffer, sp: number, reset: number, def: number, n = 48) {
  image.writeUInt32LE(sp, 0); image.writeUInt32LE((reset | 1) >>> 0, 4);
  for (let i = 2; i < n; i++) image.writeUInt32LE(i >= 7 && i <= 10 || i === 13 ? 0 : (def | 1) >>> 0, i * 4);
}

/**
 * A Cortex-M0 firmware whose code runs from RAM, as with the “copy to RAM” builds: the reset handler copies two functions
 * from flash to 0x20000000 and calls the first one there (it toggles PA5 of an STM32F0, then calls the second one).
 */
export function ramCopy(): { image: Buffer; base: number; src: number; size: number; ram: Map<string, number> } {
  const BASE = 0x08000000, RAM = 0x20000000;
  // The code that runs in RAM, assembled at its address there
  const r = new Thumb(RAM);
  r.label('toggle').push([4], true).ldr(0, 0x48000014).ldrr(1, 0).movs(2, 0x20).h.push(0x4051); // eors r1, r2
  r.strr(1, 0).bl('count').pop([4], true).pool();
  r.label('count').ldr(0, 0x20000400).ldrr(1, 0).adds(1, 1).strr(1, 0).bxlr().pool();
  const ram = r.bytes();
  // The flash: vector table, reset handler, default handler, then the image of the RAM code
  const f = new Thumb(BASE + 0x100), src = BASE + 0x200;
  f.label('reset').ldr(0, src).ldr(1, RAM).ldr(2, RAM + ram.length);
  f.label('copy').ldrr(3, 0).strr(3, 1).adds(0, 4).adds(1, 4).cmp(1, 2).bcc(3, 'copy');
  f.ldr(3, RAM + 1).blx(3).label('idle').b('idle').pool();
  f.label('default').b('default');
  const code = f.bytes(); if (code.length > 0x100) throw new Error('reset code too long');
  const image = Buffer.alloc(0x200 + ram.length + 0x20, 0xff); image.fill(0, 0, 0x100); code.copy(image, 0x100); ram.copy(image, 0x200);
  m0Table(image, RAM + 0x2000, f.at('reset'), f.at('default'));
  return { image, base: BASE, src, size: ram.length, ram: r.labels };
}

/**
 * Thumb-1 code with a `bl` used as a jump (GCC does so for a branch out of the reach of `b`): `pick` jumps by `bl` to its
 * own exit 2 KB further, which pops its frame; it also calls `far`, a real function 3 KB away.
 */
export function farJump(): { image: Buffer; base: number; labels: Map<string, number> } {
  const BASE = 0x08000000, a = new Thumb(BASE + 0x100);
  a.label('reset').bl('pick').label('idle').b('idle');
  a.label('default').b('default');
  a.label('pick').push([4], true).movs(4, 1).h.push(0x2800); // cmp r0, #0
  a.beq('small').bl('far').bl('exit');                         // a call, then a jump written as `bl`
  a.label('small').movs(0, 2).pop([4], true);
  // 2 KB of constants (a table of words the code does not read), then the exit of `pick`
  for (let i = 0; i < 512; i++) a.h.push(0x4f4f, 0x4f4f);
  a.label('exit').h.push(0x0020);                             // movs r0, r4
  a.adds(0, 5).pop([4], true);
  for (let i = 0; i < 256; i++) a.h.push(0x4f4f, 0x4f4f);
  a.label('far').push([], true).movs(0, 7).pop([], true);
  const code = a.bytes(), image = Buffer.alloc(0x100 + code.length, 0xff); image.fill(0, 0, 0x100); code.copy(image, 0x100);
  m0Table(image, 0x20002000, a.at('reset'), a.at('default'));
  return { image, base: BASE, labels: a.labels };
}

/**
 * A Cortex-M4 firmware with data among its code, as compilers leave it: the constants of a function behind a call that
 * does not return (the callee ends with a jump through a register: nothing tells it), and, in a table of pointers the
 * code never reads, pointers with the Thumb bit to a text, to a table of small numbers and to a run of one byte; then a
 * frame opening (push.w) at the head of words no Cortex-M4 runs.
 */
export function dataInFlash(): { image: Buffer; base: number; labels: Map<string, number> } {
  const BASE = 0x08000000, a = new Thumb(BASE + 0x100);
  a.label('reset').bl('init').bl('fails').label('idle').b('idle');
  a.label('default').b('default');
  // Plain code with Thumb-2 instructions: what the program uses
  a.label('init').push([4], true).ldr(4, 0x40023800);
  for (let i = 0; i < 24; i++) a.ldrr(0, 4, 0x30).orr(0, 0, 1 << (i % 8)).strr(0, 4, 0x30);
  a.pop([4], true).pool();
  a.label('fails').push([4], true).ldr(0, 0x0804ed00).ldr(1, '+panic').bl('panic').pool().label('after');
  a.label('panic').bx(1).align4();
  a.label('table').word('+text').word('+small').word('+same');
  a.label('text').data('Welcome to the test firmware! Type help() for more information.\n\0\0').align4();
  a.label('small').data([3, 5, 5, 5, 4, 6, 11, 10, 18, 6, 10, 3, 8, 9, 7, 13, 4, 8, 3, 3, 6, 3, 6, 14, 9, 16, 18, 11, 9, 9, 8, 10, 3, 6, 6, 11, 8, 10, 7, 7]);
  a.label('same').data(Array(32).fill(0x24));
  // push.w {r4, lr}; movs r0, #0; stc p8 (no Cortex-M4 has coprocessor 8); movs r1, #1; pop {r4, pc}
  a.label('odd').h.push(0xe92d, 0x4010, 0x2000, 0xed00, 0x0804, 0x2101, 0xbd10);
  const code = a.bytes(), image = Buffer.alloc(0x100 + code.length + 0x100, 0xff); image.fill(0, 0, 0x100); code.copy(image, 0x100);
  m0Table(image, 0x20002000, a.at('reset'), a.at('default'));
  return { image, base: BASE, labels: a.labels };
}

/** The ATmega328P firmware of the tests: PB5 as output, the serial port at 9600 bauds, a timer 1 overflow handler. */
export function atmega328p(): { image: Buffer; labels: Map<string, number> } {
  const w: number[] = [], labels = new Map<string, number>(), fix: (() => void)[] = [], at = () => w.length, label = (n: string) => labels.set(n, at());
  const ldi = (d: number, k: number) => w.push(0xe000 | ((k & 0xf0) << 4) | ((d - 16) << 4) | (k & 0x0f));
  const out = (a: number, r: number) => w.push(0xb800 | ((a & 0x30) << 5) | (r << 4) | (a & 0x0f));
  const sbi = (a: number, b: number) => w.push(0x9a00 | (a << 3) | b), cbi = (a: number, b: number) => w.push(0x9800 | (a << 3) | b);
  const lds = (d: number, k: number) => w.push(0x9000 | (d << 4), k), sts = (k: number, r: number) => w.push(0x9200 | (r << 4), k);
  const sbrs = (r: number, b: number) => w.push(0xfe00 | (r << 4) | b);
  const rel = (op: number) => (l: string) => { const k = at(); w.push(0); fix.push(() => { w[k] = op | ((labels.get(l)! - (k + 1)) & 0xfff); }); };
  const rjmp = rel(0xc000), rcall = rel(0xd000);
  const vec: string[] = Array(26).fill('bad'); vec[0] = 'reset'; vec[13] = 'tov1';
  for (const v of vec) { const k = at(); w.push(0x940c, 0); fix.push(() => { w[k + 1] = labels.get(v)!; }); }
  label('reset');
  ldi(24, 0x20); out(0x04, 24);    // DDRB = 0x20
  ldi(24, 0x67); sts(0xc4, 24);    // UBRR0L = 103
  ldi(24, 0x08); sts(0xc1, 24);    // UCSR0B = TXEN0
  ldi(24, 0x01); sts(0x6f, 24);    // TIMSK1 = TOIE1
  label('loop'); sbi(0x05, 5); rcall('send'); cbi(0x05, 5); rjmp('loop');
  label('send'); label('wait'); lds(24, 0xc0); sbrs(24, 5); rjmp('wait');
  ldi(24, 0x41); sts(0xc6, 24); w.push(0x9508); // UDR0 = 'A'; ret
  label('tov1'); sbi(0x03, 5); w.push(0x9518); // PINB = 0x20; reti
  label('bad'); rjmp('bad');
  for (const f of fix) f();
  const image = Buffer.alloc(w.length * 2); w.forEach((x, i) => image.writeUInt16LE(x, i * 2));
  return { image, labels: new Map([...labels].map(([k, v]) => [k, v * 2])) };
}
