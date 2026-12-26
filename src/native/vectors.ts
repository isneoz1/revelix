// Interrupt table of a program, whatever the processor: which slots have a handler of their own, which are left to the
// default one, and where each handler is. The numbers are those the chip descriptions use.
import type { Program } from './program.ts';
import { Analysis } from './analyze.ts';
import { FLOW } from './x86.ts';
import { irqSlots, tableIn, vectorsAt } from './mcu.ts';
import type { Slots } from './chips.ts';

export interface Vector { n: number; /** Address of the entry. */ at: number; handler?: number; /** own: a handler for this interrupt; default: the one shared by the unused interrupts; memory: copied there at start-up; outside: an address the image does not cover. */ state: 'own' | 'default' | 'empty' | 'memory' | 'outside'; name?: string; /** PIC24 and dsPIC: entry of the alternate table. */ alternate?: boolean }
export interface Table { kind: string; at: number; vectors: Vector[]; /** By interrupt number, for the recognition of the chip. */ irqs: Slots; /** Number of entries. */ size: number }

const CORTEX = ['', 'Reset', 'NMI', 'HardFault', 'MemManage', 'BusFault', 'UsageFault', 'SecureFault', '', '', '', 'SVCall', 'DebugMonitor', '', 'PendSV', 'SysTick'];
const M68K: Record<number, string> = { 1: 'Reset', 2: 'bus error', 3: 'address error', 4: 'illegal instruction', 5: 'division by zero', 6: 'CHK', 7: 'TRAPV', 8: 'privilege violation', 9: 'trace', 10: 'line A emulator', 11: 'line F emulator', 15: 'uninitialized interrupt', 24: 'spurious interrupt', 25: 'level 1 interrupt', 26: 'level 2 interrupt', 27: 'level 3 interrupt', 28: 'level 4 interrupt', 29: 'level 5 interrupt', 30: 'level 6 interrupt', 31: 'level 7 interrupt (NMI)' };
/** Interrupts of every 8051; those that follow depend on the chip. */
export const MCS51 = ['INT0', 'TIMER0', 'INT1', 'TIMER1', 'SERIAL', 'TIMER2'];

/** Bytes of the program by real address. */
function reader(p: Program) {
  const bias = Number(p.bias), segs = p.segs.map((s) => ({ base: s.start + bias, data: s.data, x: s.x })).filter((s) => s.data.length), seg = (a: number, n: number) => segs.find((s) => a >= s.base && a + n <= s.base + s.data.length);
  const num = (a: number, n: number, be: boolean): number => { const s = seg(a, n); if (!s) return -1; let v = 0; for (let i = 0; i < n; i++) v = v * 256 + s.data[a - s.base + (be ? i : n - 1 - i)]; return v; };
  return { segs, has: (a: number, n = 1) => !!seg(a, n), num };
}
/** Most shared target: the default handler, when at least “least” slots go there. */
function shared(l: number[], least: number): number | undefined { const n = new Map<number, number>(); for (const x of l) n.set(x, (n.get(x) ?? 0) + 1); const top = [...n].sort((a, b) => b[1] - a[1])[0]; return top && top[1] >= least ? top[0] : undefined; }

/** The instruction that ends an interrupt handler, by family: bytes as a number, in the order the processor reads them. */
const RETURNS: [RegExp, number, number[]][] = [[/^(8051|80251|80390)/, 1, [0x32]], [/^avr/, 2, [0x9518]], [/^PIC-18/, 2, [0x10, 0x11]], [/^PIC-16/, 2, [9]], [/^(HC-?S?-?12)/i, 1, [0x0b]], [/^HC/, 1, [0x80]], [/^(6809|H6309|680[0-5])/, 1, [0x3b]], [/^65/, 1, [0x40]], [/^(68000|Coldfire)/i, 2, [0x4e73]], [/MSP430/, 2, [0x1300]], [/^(z80|z180|z84)/, 2, [0x4ded, 0x45ed, 0xc9fb]]];
/** Does the code that starts here return the way an interrupt handler does? Follows the jumps, not the calls. */
export function handles(p: Program, start: number): boolean {
  const r = RETURNS.find(([re]) => re.test(p.arch.lang)); if (!r) return false;
  const an = new Analysis(p), seen = new Set<number>(), todo = [start];
  while (todo.length && seen.size < 3000) {
    let a = todo.pop()!;
    for (let i = 0; i < 1500 && !seen.has(a) && p.mapped(a); i++) {
      seen.add(a); if (r[2].includes(p.num(a, r[1]))) return true;
      const s = an.step(a); if (!s || s.len <= 0 || s.flow === FLOW.RET || s.flow === FLOW.JMPI || s.flow === FLOW.STOP) break;
      if (s.flow === FLOW.JMP) { if (Number.isFinite(s.target)) todo.push(s.target); break; }
      if (s.flow === FLOW.COND && Number.isFinite(s.target)) todo.push(s.target);
      a += s.len;
    }
  }
  return false;
}

export function interruptTable(p: Program): Table | null {
  if (p.bias > BigInt(Number.MAX_SAFE_INTEGER) || p.os !== 'baremetal') return null;
  const { segs, has, num } = reader(p), lang = p.arch.lang, out: Vector[] = []; if (!segs.length) return null;
  const table = (kind: string, at: number, size: number): Table => { const irqs: Slots = []; for (const v of out) if (!v.alternate) irqs[v.n] = v.state === 'own' || v.state === 'memory' ? true : v.state === 'empty' ? false : undefined; return { kind, at, vectors: out, irqs: Array.from(irqs), size }; };
  if (/^ARM:.*(Cortex|v8-m|v[78]T?$)/.test(lang)) {
    const where = segs.map((s) => ({ start: s.base, end: s.base + s.data.length })), known = p.tables[0]; let at = known ? known[0] + Number(p.bias) : -1;
    if (at < 0) { const t = tableIn(segs); if (t) at = segs[t.seg].base + t.off; }
    if (at < 0) for (const n of ['__isr_vector', 'g_pfnVectors', '__Vectors', '__vectors', '_vectors', 'vector_table', '__vector_table', 'exception_table']) { const a = p.byName.get(n); if (a !== undefined && p.mapped(a)) { at = a + Number(p.bias); break; } }
    const s = segs.find((x) => at >= x.base && at < x.base + x.data.length); if (at < 0 || !s || !vectorsAt(s.data, at - s.base, where, s.base)) return null;
    const inside = (a: number) => has(a), irqs = irqSlots(s.data, at - s.base, inside), word = (i: number) => num(at + i * 4, 4, false), ram = (a: number) => (a >= 0x20000000 && a < 0x40000000) || (a >= 0x10000000 && a < 0x10100000) || (a >= 0x1ff00000 && a < 0x20000000) || a < 0x10000;
    const stub = shared(Array.from({ length: 16 + irqs.length }, (_, i) => word(i)).slice(2).filter(Boolean), 4);
    for (let i = 1; i < 16 + irqs.length; i++) { const w = word(i), a = w - 1; if (i < 16 && !CORTEX[i] && !w) continue; out.push({ n: i - 16, at: at + i * 4, ...(w > 0 ? { handler: a } : {}), state: w <= 0 ? 'empty' : has(a) ? (w === stub && i > 1 ? 'default' : 'own') : ram(a) ? 'memory' : 'outside', ...(i < 16 ? { name: CORTEX[i] || `reserved ${i}` } : {}) }); }
    return { kind: 'Cortex-M', at, vectors: out, irqs, size: 16 + irqs.length };
  }
  if (/^avr8/.test(lang)) {
    const jump = (a: number, big: boolean): number => { const w = num(a, 2, false); if (w < 0) return -1; if (big) return (w & 0xfe0e) === 0x940c ? ((((w >> 3) & 0x3e) | (w & 1)) * 65536 + num(a + 2, 2, false)) * 2 : -1; return w >> 12 === 0xc ? (a + 2 + (((w & 0xfff) << 20) >> 19)) & 0x3ffff : -1; };
    for (const [big, step, least] of [[true, 4, 15], [false, 2, 8]] as const) {
      const l: number[] = []; for (let i = 0; i < 130; i++) { const t = jump(i * step, big); if (t < 0 || !has(t, 2)) break; l.push(t); } if (l.length < least) continue;
      const stub = shared(l.slice(1), 3); l.forEach((t, i) => out.push({ n: i, at: i * step, handler: t, state: i && t === stub ? 'default' : 'own', ...(i ? {} : { name: 'Reset' }) })); return table('AVR', 0, l.length);
    }
    return null;
  }
  if (/MSP430/.test(lang)) {
    if (!has(0xfffe, 2)) return null;
    const l: [number, number][] = []; for (let a = 0xff80; a < 0x10000; a += 2) { const w = num(a, 2, false); if (w >= 0) l.push([a, w]); } const stub = shared(l.map((x) => x[1]).filter((x) => x && x !== 0xffff), 3);
    for (const [a, w] of l) out.push({ n: (a - 0xff80) / 2, at: a, ...(w && w !== 0xffff ? { handler: w } : {}), state: !w || w === 0xffff ? 'empty' : w === stub && a !== 0xfffe ? 'default' : has(w, 2) ? 'own' : w < 0x2c00 ? 'memory' : 'outside', ...(a === 0xfffe ? { name: 'Reset' } : {}) });
    if (!out.some((v) => v.n === 63 && v.handler)) return null;
    const t = table('MSP430', 0xff80, out.length); for (const v of out) if (v.state === 'empty') t.irqs[v.n] = undefined; return t;
  }
  if (/^(8051|80251|80390)/.test(lang)) {
    const op = (a: number) => num(a, 1, true), go = (a: number) => { const o = op(a); return o === 2 ? num(a + 1, 2, true) : (o & 0x1f) === 1 ? ((a + 2) & 0xf800) | ((o & 0xe0) << 3) | op(a + 1) : o === 0x80 ? a + 2 + ((op(a + 1) << 24) >> 24) : -1; };
    if (go(0) < 0) return null; out.push({ n: -1, at: 0, handler: go(0), state: 'own', name: 'Reset' });
    // Only what returns as a handler does counts: compilers also put ordinary functions in the slots left free
    let code = go(0) > 0 ? go(0) : 0x10000; const bias = Number(p.bias), away: Vector[] = [];
    for (let i = 0; i < 32; i++) {
      const a = 3 + i * 8, o = op(a), t = go(a); if (a >= code) break;
      if (o < 0 || o === 0xff) out.push({ n: i, at: a, state: 'empty' });
      else if (o === 0x32) out.push({ n: i, at: a, state: 'default' });
      else if (t >= 0 && !has(t)) away.push({ n: i, at: a, handler: t, state: 'outside' });
      else if (handles(p, a - bias)) { out.push({ n: i, at: a, handler: t >= 0 ? t : a, state: 'own' }); if (t > a) code = Math.min(code, t); }
    }
    // A boot program hands every interrupt to the application that follows it
    const step = shared(away.map((v) => v.handler! - v.at), 4); if (step !== undefined) out.push(...away.filter((v) => v.handler! - v.at === step));
    out.sort((x, y) => x.n - y.n); while (out.length > 1 && out[out.length - 1].state === 'empty') out.pop();
    return out.length > 1 ? table('8051', 0, out.length) : null;
  }
  if (/^PIC-1[68]/.test(lang)) {
    const bias = Number(p.bias), an = new Analysis(p), go = (a: number): number => { for (let i = 0, x = a - bias; i < 6; i++) { const s = p.mapped(x) ? an.step(x) : null; if (!s) return -1; if (s.flow === FLOW.JMP) return s.target + bias; if (s.flow !== FLOW.SEQ) return -1; x += s.len; } return -1; }, start = go(0);
    out.push({ n: -1, at: 0, handler: start >= 0 ? start : 0, state: 'own', name: 'Reset' });
    for (const [i, a, name] of (/^PIC-18/.test(lang) ? [[0, 8, 'high priority interrupt'], [1, 0x18, 'low priority interrupt']] : [[0, 8, 'interrupt']]) as [number, number, string][]) { if (!has(a, 2) || !handles(p, a - bias)) continue; const t = go(a); out.push({ n: i, at: a, handler: t >= 0 && has(t, 2) ? t : a, state: 'own', name }); }
    return out.length > 1 ? table(lang.split(':')[0], 0, out.length) : null;
  }
  if (/^(z80|z180|z84)/.test(lang)) {
    if (!has(0, 0x40)) return null; const bias = Number(p.bias), go = (a: number) => (num(a, 1, false) === 0xc3 ? num(a + 1, 2, false) : num(a, 1, false) === 0x18 ? a + 2 + ((num(a + 1, 1, false) << 24) >> 24) : a);
    out.push({ n: -1, at: 0, handler: go(0), state: 'own', name: 'Reset' });
    for (const a of [8, 16, 24, 32, 40, 48, 56, 0x66]) if (has(a, 3) && ![0, 0xff].includes(num(a, 1, false)) && handles(p, a - bias)) out.push({ n: a === 0x66 ? 8 : a / 8, at: a, handler: has(go(a)) ? go(a) : a, state: 'own', name: a === 0x66 ? 'NMI' : `RST ${a.toString(16).toUpperCase()}h${a === 56 ? ' (interrupt mode 1)' : ''}` });
    return out.length > 1 ? table('Z80', 0, out.length) : null;
  }
  if (/^ARM:LE:32:v[4-7]|^ARM:BE:32:v[4-7]/.test(lang) && p.arch.cpu === 'arm') {
    // Classic ARM: eight instructions, “b handler” or “ldr pc, [pc, #x]”
    const be = !p.arch.le, NAMES = ['Reset', 'undefined instruction', 'supervisor call', 'prefetch abort', 'data abort', 'reserved', 'IRQ', 'FIQ'];
    for (const s of segs.filter((x) => x.x && !(x.base & 0x1f)).slice(0, 4)) for (const at of [s.base, s.base + 0x20, s.base + 0x40]) {
      const l = NAMES.map((_, i) => { const a = at + i * 4, w = num(a, 4, be); return w < 0 ? -1 : (w & 0xff000000) >>> 0 === 0xea000000 ? (a + 8 + ((w << 8) >> 6)) >>> 0 : (w & 0xfffff000) >>> 0 === 0xe59ff000 ? num(a + 8 + (w & 0xfff), 4, be) : -1; });
      if (l.filter((x) => x >= 0).length < 7) continue;
      const stub = shared(l.slice(1).filter((x) => x >= 0), 3); l.forEach((t, i) => out.push({ n: i - 1, at: at + i * 4, ...(t >= 0 ? { handler: t } : {}), state: t < 0 ? 'empty' : has(t & ~1) ? (t === stub || t === at + i * 4 ? 'default' : 'own') : 'outside', name: NAMES[i] }));
      return table('ARM exceptions', at, 8);
    }
    return null;
  }
  if (/^(PIC-24|dsPIC)/.test(lang)) {
    const l: [number, number][] = []; for (let a = 8; a < 0x400; a += 4) { const t = num(a, 3, false) * 2; if (t < 0) break; l.push([a, t]); }
    const none = (t: number | undefined) => !t || t >= 0x1fffffe, at = new Map(l);
    // Before the PIC24E and dsPIC33E, the table stops at 0x200 and an alternate one follows, after two words left free
    const two = l.length > 130 && ((none(at.get(0x200)) && none(at.get(0x204)) && !none(at.get(0x208)) && !none(at.get(0x210))) || l.slice(0, 120).filter(([a, t]) => at.get(a + 0x200) === t).length >= 100);
    for (const alternate of two ? [false, true] : [false]) {
      const part = two ? l.filter(([a]) => (alternate ? a >= 0x208 : a < 0x200)) : l, stub = shared(part.map((x) => x[1]).filter((x) => !none(x)), 3);
      for (const [a, t] of part) { if (!none(t) && !has(t)) break; out.push({ n: (a - (alternate ? 0x200 : 0)) / 4 - 10, at: a, ...(none(t) ? {} : { handler: t }), state: none(t) ? 'empty' : t === stub ? 'default' : 'own', ...(alternate ? { alternate } : {}) }); }
    }
    const NAMES = ['reserved', 'oscillator fail', 'address error', 'stack error', 'math error']; for (const v of out) if (v.n < 0 && NAMES[v.n + 8]) v.name = NAMES[v.n + 8]; while (out.length && out[out.length - 1].state === 'empty') out.pop();
    return out.filter((v) => v.state === 'own').length ? table('PIC24/dsPIC', 8, out.filter((v) => !v.alternate).length) : null;
  }
  if (/^(HC|6809|H6309|65)/i.test(lang)) {
    const le = /^65/.test(lang), lo = le ? 0xfffa : /^HC-?S?-?12/i.test(lang) || /^HCS-12/.test(lang) ? 0xff80 : /^HC/.test(lang) ? 0xffc0 : 0xfff0, names: Record<number, string> = le ? { 0xfffa: 'NMI', 0xfffc: 'Reset', 0xfffe: 'IRQ / BRK' } : /^6809|^H6309/.test(lang) ? { 0xfff0: 'reserved', 0xfff2: 'SWI3', 0xfff4: 'SWI2', 0xfff6: 'FIRQ', 0xfff8: 'IRQ', 0xfffa: 'SWI', 0xfffc: 'NMI', 0xfffe: 'Reset' } : { 0xfffe: 'Reset', 0xfffc: /12/.test(lang) ? 'clock monitor failure' : 'SWI', ...(/12/.test(lang) ? { 0xfffa: 'watchdog (COP)', 0xfff8: 'unimplemented instruction', 0xfff6: 'SWI', 0xfff4: 'XIRQ', 0xfff2: 'IRQ' } : { 0xfffa: 'IRQ' }) };
    if (!has(0xfffe, 2)) return null;
    for (let a = lo; a < 0x10000; a += 2) { const w = num(a, 2, !le); if (w < 0) continue; out.push({ n: (0xfffe - a) / 2, at: a, ...(w && w !== 0xffff ? { handler: w } : {}), state: !w || w === 0xffff ? 'empty' : has(w) ? 'own' : 'outside', ...(names[a] ? { name: names[a] } : {}) }); }
    const stub = shared(out.filter((v) => v.handler !== undefined).map((v) => v.handler!), 3); for (const v of out) if (v.handler === stub && stub !== undefined && v.n) v.state = 'default';
    return out.some((v) => !v.n && v.handler && v.state !== 'outside') || (le && out.some((v) => v.name === 'Reset' && v.state === 'own')) ? table(le ? '6502' : lang.split(':')[0], lo, out.length) : null;
  }
  if (/^(68000|Coldfire|6803|6802|6804)/i.test(lang)) {
    const at = segs[0].base, sp = num(at, 4, true), pc = num(at + 4, 4, true); if (sp <= 0 || pc <= 0 || pc & 1 || !has(pc)) return null;
    for (let i = 1; i < 256; i++) { const w = num(at + i * 4, 4, true); if (w < 0 || (w && (w & 1 || !has(w & 0xffffff)))) break; out.push({ n: i, at: at + i * 4, ...(w ? { handler: w } : {}), state: w ? 'own' : 'empty', name: M68K[i] ?? (i >= 32 && i < 48 ? `TRAP #${i - 32}` : undefined) }); }
    const stub = shared(out.filter((v) => v.handler).map((v) => v.handler!), 3); for (const v of out) if (v.handler === stub && v.n > 1) v.state = 'default'; while (out.length && out[out.length - 1].state === 'empty') out.pop();
    return out.length >= 8 ? table('68000', at, out.length) : null;
  }
  return null;
}
