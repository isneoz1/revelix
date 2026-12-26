// What a program does to the hardware, kept at hand for the other views: names of the registers and of the interrupt
// handlers, meaning of the bits written in the pseudo-C and the disassembly, references to a fixed address.
import type { Program } from './program.ts';
import type { Analysis, Func } from './analyze.ts';
import { bare, classify, cName, name51, nameAddresses, needsScan, scanHardware, vectorName, wording, type Access, type Names, type Scan, type ScanOptions } from './hardware.ts';
import type { Special } from './privileged.ts';
import { riscvCsr } from './hwregs.ts';
import type { Svd } from '../formats/svd.ts';

export interface Choice { chip?: string; svd?: Svd }
/** What an instruction does to the bits of a register, with the name the register has in the pseudo-C. */
export interface Note { name: string; text: string; /** Other instruction that does the same thing: the comparison before a jump. */ by?: number }
/** Notes of one line: what is tested once, then the rest; a register the line does not show is named. */
export function noteText(l: Note[], shown = ''): string {
  const say = (n: Note) => (shown.includes(n.name) ? n.text : `${n.name}: ${n.text}`), tests = [...new Set(l.filter((n) => n.text.startsWith('tests ') && shown.includes(n.name)).map((n) => n.text.slice(6)))];
  return [...new Set([...(tests.length ? [`tests ${tests.join(', ')}`] : []), ...l.filter((n) => !(n.text.startsWith('tests ') && shown.includes(n.name))).map(say)])].join('; ');
}
/** Hardware of one function: registers it touches, places that change by themselves, notes by instruction. */
export interface FuncHardware { data: { space: string; addr: bigint; name: string; size: number }[]; volatile: { space: string; start: bigint; end: bigint; name?: string }[]; notes: Map<number, Note[]> }
const EMPTY: Scan = { special: [], access: [], examined: 0, total: 0, ms: 0, stopped: false, mmio: true, contexts: 0 };
const views = new WeakMap<Analysis, HardwareView>();
export function hardwareView(an: Analysis): HardwareView { let v = views.get(an); if (!v) views.set(an, (v = new HardwareView(an))); return v; }

export class HardwareView {
  readonly p: Program; readonly an: Analysis;
  #scan?: Scan; #names?: Names | null; #choice: Choice = {}; #alone = new Map<number, Access[]>(); #by?: Map<number, Access[]>; #at?: Map<string, Access[]>; #named: { f: Func; old: string }[] = []; #effects = new Map<number, Special[]>();
  constructor(an: Analysis) { this.an = an; this.p = an.prog; }
  /** Fixed addresses mean something here, and the pseudo-C can name them. */
  get useful(): boolean { return bare(this.p); }
  get scanned(): Scan | undefined { return this.#scan; }
  get choice(): Choice { return this.#choice; }
  choose(c: Choice) { this.#choice = c; this.#names = undefined; }
  /** Every function; kept, unless it was cut short and more time is given. */
  scan(o: ScanOptions = {}): Scan {
    if (this.#scan && !(this.#scan.stopped && (o.budget ?? 0) > this.#scan.ms * 1.2)) return this.#scan;
    this.#scan = scanHardware(this.p, this.an, o); this.#by = undefined; this.#at = undefined; this.#names = undefined;
    return this.#scan;
  }
  /** Chip and names; every function is looked at only when nothing else tells the chip. */
  names(): Names | null {
    if (this.#names !== undefined) return this.#names;
    if (!this.useful) return (this.#names = null);
    const s = this.#scan ?? (!this.#choice.chip && !this.#choice.svd && needsScan(this.p) ? this.scan({ budget: 15_000 }) : EMPTY), n = nameAddresses(this.p, s, this.#choice);
    this.#names = n; this.#handlers(n);
    // Registers the maker of the core added: known by their number until the chip is
    if (n.chip && this.p.arch.lang.startsWith('RISCV')) for (const x of s.special) { const m = /^CSR 0x([0-9a-f]+)$/.exec(x.key), k = m ? riscvCsr(parseInt(m[1], 16), n.chip.id) : undefined; if (k) x.key = k; }
    return n;
  }
  /** Interrupt handlers take the name of their interrupt, as in the files of the manufacturers. */
  #handlers(n: Names) {
    for (const { f, old } of this.#named) f.name = old; this.#named = [];
    if (!n.table) return;
    const by = new Map<number, string[]>(); for (const v of n.table.vectors) { if (v.state !== 'own' || v.handler === undefined || v.alternate) continue; const s = vectorName(n, v); const l = by.get(v.handler) ?? []; l.push(s ?? ''); by.set(v.handler, l); }
    for (const [h, l] of by) {
      if (l.length !== 1 || !l[0] || /^reserved/.test(l[0])) continue;
      const a = this.p.toOff(BigInt(h)), f = this.an.funcs.get(a); if (!f || !/^(sub|fun)_[0-9a-f]+$/i.test(f.name) || this.p.symsAt.get(a)) continue;
      const w = l[0].replace(/\(.*?\)/g, '').trim().replace(/[^A-Za-z0-9]+/g, '_').replace(/^_|_$/g, ''), name = `${w}_${/^(Reset|NMI|HardFault|MemManage|BusFault|UsageFault|SecureFault|SVCall|DebugMonitor|PendSV|SysTick)$/.test(w) ? 'Handler' : n.table.kind === 'Cortex-M' ? 'IRQHandler' : 'interrupt'}`;
      if (this.p.byName.has(name)) continue;
      this.#named.push({ f, old: f.name }); f.name = name;
    }
  }
  /** Fixed addresses used by one function. */
  access(f: Func): Access[] {
    if (this.#scan && (!this.#scan.stopped || this.#scan.examined === this.#scan.total)) { if (!this.#by) { this.#by = new Map(); for (const a of this.#scan.access) { const l = this.#by.get(a.fn); if (l) l.push(a); else this.#by.set(a.fn, [a]); } } const l = this.#by.get(f.addr); if (l || this.an.funcs.has(f.addr)) return l ?? []; }
    let l = this.#alone.get(f.addr); if (!l) { l = scanHardware(this.p, this.an, { funcs: [f], mmio: true, budget: 10_000 }).access; if (this.#alone.size > 4000) this.#alone.clear(); this.#alone.set(f.addr, l); }
    return l;
  }
  /** Privileged instructions of a function that change something: the decompiler may find nothing to say about them. */
  effects(f: Func): Special[] {
    let l = this.#effects.get(f.addr);
    if (!l) {
      const s = this.#scan && !this.#scan.stopped ? this.#scan.special.filter((x) => x.fn === f.addr) : scanHardware(this.p, this.an, { funcs: [f], mmio: false, budget: 10_000 }).special;
      l = s.filter((x) => !x.minor && x.dir !== 'read'); if (this.#effects.size > 4000) this.#effects.clear(); this.#effects.set(f.addr, l);
    }
    return l;
  }
  /** Accesses to a fixed address, in the whole program. */
  users(space: string, addr: bigint): Access[] { const s = this.scan(); if (!this.#at) { this.#at = new Map(); for (const a of s.access) { const k = `${a.space}:${a.addr}`, l = this.#at.get(k); if (l) l.push(a); else this.#at.set(k, [a]); } } return this.#at.get(`${space}:${addr}`) ?? []; }
  /** What the decompiler and the disassembly need to know about one function. */
  of(f: Func): FuncHardware | null {
    const n = this.names(); if (!n) return null;
    const out: FuncHardware = { data: [], volatile: [], notes: new Map() }, seen = new Map<string, { space: string; addr: bigint; name: string; size: number }>();
    // AVR: the halves of a 16-bit register have their own names, used when the function never takes the whole register
    const list = this.access(f), whole = new Set(list.filter((a) => a.size > 1).map((a) => `${a.space}:${a.addr}`)), avr = /^avr8/.test(this.p.arch.lang);
    const half = (a: Access, q: { size: number; byte: number; place: unknown; bit?: number }) => avr && a.size === 1 && q.size === 2 && q.bit === undefined && !whole.has(`${a.space}:${a.addr - BigInt(q.byte)}`);
    for (const a of list) {
      const c = classify(this.p, n, a); if (c.kind === 'core' || c.kind === 'memory') continue;
      out.volatile.push({ space: a.space, start: a.addr, end: a.addr + BigInt(a.size) });
      if (c.kind !== 'register') continue;
      const q = c.named, text = wording(this.p, n, q, a), part = half(a, q), name = part ? `${cName(this.p, q).replace(/[LH]$/, '')}${q.byte ? 'H' : 'L'}` : cName(this.p, q), old = out.notes.get(a.at); if (text && !old?.some((x) => x.text === text && x.name === name)) { const note: Note = { name, text, ...(a.by !== undefined && a.by !== a.at ? { by: a.by } : {}) }; if (old) old.push(note); else out.notes.set(a.at, [note]); }
      // The whole register, where a narrower access starts inside it
      const at = !part && q.place?.register && q.bit === undefined ? a.addr - BigInt(q.byte) : a.addr, size = !part && q.place?.register && q.bit === undefined ? Math.max(q.size, a.size) : a.size, k = `${a.space}:${at}`, e = seen.get(k);
      if (!e || e.size < size) seen.set(k, { space: a.space, addr: at, name, size });
    }
    // Two symbols can't share an address: the widest wins
    const l = [...seen.values()].sort((a, b) => (a.space < b.space ? -1 : a.space > b.space ? 1 : a.addr < b.addr ? -1 : a.addr > b.addr ? 1 : b.size - a.size));
    for (const d of l) { const t = out.data[out.data.length - 1]; if (t && t.space === d.space && d.addr < t.addr + BigInt(t.size)) continue; if ([1, 2, 4, 8].includes(d.size)) out.data.push(d); }
    return out;
  }
  /** Name of a fixed address, for an address the scan did not see. */
  at(space: string, addr: bigint): string | undefined { const n = this.names(); if (!n) return undefined; const c = classify(this.p, n, { space, addr, size: 0 }); return c.kind === 'register' ? cName(this.p, c.named) : n.machineId === 'mcs51' ? name51(space, addr) : undefined; }
}
