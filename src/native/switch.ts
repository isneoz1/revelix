// Switch recovery by partial execution of the p-code: no pattern specific to a compiler
// or to a processor. The path leading to the jump is followed, the unknown value on which the
// target depends is looked for, then the path is replayed for each value: the comparisons met give the bound.
import type { Sleigh, Lifted, Varnode, PcodeOp } from '../engines/sleigh/sleigh.ts';
import { OP } from '../engines/sleigh/sla.ts';
import type { Program } from './program.ts';

export interface RegRef { space: number; off: number; size: number }
export interface SwitchQuery {
  prog: Program; sl: Sleigh;
  /** Addresses of the path, the last one being that of the indirect jump. */
  path: number[];
  /** Translation of an instruction (with cache). */
  lift(a: number): Lifted | null;
  /** Values known at the entry of the function (TOC, gp, t9…). */
  init: { reg: RegRef; val: bigint }[];
  sp: RegRef | null;
  /** Registers preserved by calls. */
  keep: RegRef[];
  max: number;
  ok(t: number): boolean;
  /** Do several paths lead to this address? What precedes then only holds for one of them. */
  join(a: number): boolean;
}
/** `bounded`: bound proven by a comparison or a mask; otherwise the list stops at the first impossible target. */
export interface SwitchResult { targets: number[]; table?: number; esz?: number; bounded: boolean; /** The values go up to the largest one the index can hold: a test made earlier may well limit them. */ open?: boolean }

/** Value: known (v), unknown depending on a leaf (d), with a constant part looking like a table (b). */
interface V { v?: bigint; d: number; b?: number }
interface Mem { n: number; v?: bigint; d: number }
const MANY = 255;
const MASK = Array.from({ length: 65 }, (_, n) => (1n << BigInt(n * 8)) - 1n);
const M = (n: number) => MASK[n] ?? (1n << BigInt(n * 8)) - 1n;
const sx = (v: bigint, n: number) => BigInt.asIntN(n * 8, v);
/** Sections where a jump table cannot be (an image based at 0 makes small offsets fall there). */
const NOT_TABLE = /^(HEADER|LOAD_0|\.(dynsym|dynstr|gnu\.|hash|rela?\b|rel\.|note|interp|eh_frame|ARM\.ex|shstr|comment|dynamic|init_array|fini_array|tdata|tbss|bss|idata|reloc|pdata|xdata))/;
const join2 = (a: number, b: number) => (!a ? b : !b || a === b ? a : MANY);
class Out extends Error {}
const OUT = new Out('off the path');
/** Keys of the unknown values: instruction, operation, kind. */
const K_LOAD = 4, K_OTHER = 5, K_PHI = 6, K_CUT = 7;

interface State { by: Uint8Array; kn: Uint8Array; tn: Uint8Array; bs: Float64Array; mem: Map<number, Mem | null>; base: Map<number, Mem | null>[] }
/** Light copy: the following memory writes go into a layer of their own. */
const clone = (s: State): State => ({ by: s.by.slice(), kn: s.kn.slice(), tn: s.tn.slice(), bs: s.bs.slice(), mem: new Map(), base: s.mem.size ? [s.mem, ...s.base] : s.base });

/** Registers kept at the start of a data memory (AVR) get a place of their own after the others. */
const FILE = 2 ** 20;
/** Translated path, with the compact numbering of the registers it uses. */
class Path {
  q: SwitchQuery; lifts: (Lifted | null)[]; be: boolean; regSpace: number; uniqSpace: number; slots = new Map<number, number>(); size = 0;
  /** Data memory whose first 32 bytes are the general registers, or -1. */
  fileSpace = -1;
  /** Registers that hold all the flags of the processor, bit by bit: taken as null where nothing has set them yet. */
  flags: RegRef[] = [];
  /** Spaces that read the program, with the bytes of one of their units. */
  image = new Map<number, number>(); unit: number;
  /** Pointers of 4 bytes, addresses computed on 8. */
  readonly wide: boolean;
  constructor(q: SwitchQuery) {
    this.q = q; this.be = q.sl.bigEndian; this.regSpace = q.sl.registerSpace; this.uniqSpace = q.sl.uniqueSpace;
    const code = q.sl.codeSpace, r0 = q.sl.registers.get('R0');
    this.wide = q.prog.psize === 4 && code.size === 8; this.unit = code.wordsize; this.image.set(code.index, code.wordsize);
    for (const s of q.sl.spaces) if (s?.kind === 'proc' && s.name === 'codebyte') this.image.set(s.index, s.wordsize);
    if (r0 && r0.space !== this.regSpace && q.sl.spaces[r0.space]?.name === 'mem') this.fileSpace = r0.space;
    const fl = /MSP430/.test(q.prog.arch.lang) ? 'SR' : /^(z80|z180|z182|z8401x|8085)/.test(q.prog.arch.lang) ? 'F' : /^80(51|251|390)/.test(q.prog.arch.lang) ? 'PSW' : /^PIC-1[268]/.test(q.prog.arch.lang) ? 'STATUS' : '', fr = fl ? q.sl.registers.get(fl) : undefined;
    if (fr && fr.space === this.regSpace) this.flags.push(fr);
    this.lifts = q.path.map((a) => q.lift(a));
    const see = (v?: { space: number; off: number | bigint; size: number } | null) => { const k = v ? this.key(v) : -1; if (v && k >= 0 && v.size <= 8) for (let o = k >> 3; o <= (k + v.size - 1) >> 3; o++) if (!this.slots.has(o)) this.slots.set(o, this.slots.size * 8); };
    for (const l of this.lifts) if (l) for (const o of l.ops) { see(o.out); for (const v of o.in) see(v); }
    see(q.sp);
    for (const i of q.init) see(i.reg);
    for (const x of this.flags) see(x);
    for (const t of q.sl.tracked) see(q.sl.registers.get(t.reg));
    this.size = this.slots.size * 8;
  }
  /** Place of a register, or -1 when it is not one. */
  key(v: { space: number; off: number | bigint }): number { return v.space === this.regSpace ? Number(v.off) : v.space === this.fileSpace && Number(v.off) < 32 ? FILE + Number(v.off) : -1; }
  /** Compact position of a register, −1 if it is not tracked. */
  at(off: number, n: number): number { const g = this.slots.get(off >> 3); return g === undefined || (off & 7) + n > 8 ? -1 : g + (off & 7); }
}

class Run {
  p: Path; q: SwitchQuery; st!: State; leaves: { key: number; at: number; size: number; kind: string }[] = []; leafAt = new Map<number, number>();
  forced = -1; forcedVal = 0n; checked = false; loads: { at: number; n: number }[] = []; target: V | null = null;
  consts = new Set<bigint>(); cuts: { key: number; at: number; size: number; bound: number }[] = []; conds: { i: number; d: number }[] = [];
  cur = 0; tabLoads = 0; uniq = new Map<number, { n: number; r: V }>();
  strictFrom = 0; collect = false; stopAt = -1;
  constructor(p: Path, strictFrom: number) { this.p = p; this.q = p.q; this.strictFrom = strictFrom; }
  fresh(): State {
    const n = this.p.size, s: State = { by: new Uint8Array(n), kn: new Uint8Array(n), tn: new Uint8Array(n), bs: new Float64Array(n >> 2).fill(NaN), mem: new Map(), base: [] };
    this.st = s;
    for (const t of this.q.sl.tracked) { const r = this.q.sl.registers.get(t.reg), k = r ? this.p.key(r) : -1; if (k >= 0) this.setReg(k, r!.size, { v: t.val, d: 0 }); }
    for (const i of this.q.init) { const k = this.p.key(i.reg); if (k >= 0) this.setReg(k, i.reg.size, { v: i.val & M(i.reg.size), d: 0 }); }
    for (const x of this.p.flags) this.setReg(x.off, x.size, { v: 0n, d: 0 });
    const sp = this.q.sp;
    if (sp && sp.space === this.p.regSpace) this.setReg(sp.off, sp.size, { v: (sp.size >= 8 ? 0x7fff_0000_0000n : sp.size === 4 ? 0x7ffe_0000n : 0x7000n) & M(sp.size), d: 0 });
    return s;
  }
  // ---------- Registers ----------
  setReg(off: number, n: number, x: V) {
    const s = this.st, o = this.p.at(off, n);
    if (o < 0) { for (let g = off >> 3; g <= (off + n - 1) >> 3; g++) { const k = this.p.slots.get(g); if (k !== undefined) { s.kn.fill(0, k, k + 8); s.tn.fill(0, k, k + 8); s.bs[k >> 2] = s.bs[(k >> 2) + 1] = NaN; } } return; }
    if (x.v === undefined) { for (let i = o; i < o + n; i++) { s.kn[i] = 0; s.by[i] = 0; s.tn[i] = x.d; } }
    else if (n <= 4) { let v = Number(x.v & 0xffffffffn); if (this.p.be) for (let i = o + n - 1; i >= o; i--) { s.by[i] = v & 255; v >>>= 8; s.kn[i] = 1; s.tn[i] = x.d; } else for (let i = o; i < o + n; i++) { s.by[i] = v & 255; v >>>= 8; s.kn[i] = 1; s.tn[i] = x.d; } }
    else { let v = x.v; for (let i = 0; i < n; i++) { const k = this.p.be ? o + n - 1 - i : o + i; s.by[k] = Number(v & 0xffn); v >>= 8n; s.kn[k] = 1; s.tn[k] = x.d; } }
    s.bs[o >> 2] = n >= 2 && x.b !== undefined ? x.b : NaN;
  }
  getReg(off: number, n: number, key: number): V {
    const s = this.st, o = this.p.at(off, n);
    if (o < 0) return { d: MANY };
    let any = 0, untainted = 0, t = 0;
    for (let i = o; i < o + n; i++) { if (s.kn[i]) any++; else if (!s.tn[i]) untainted++; if (s.tn[i] && s.tn[i] !== t) t = t ? MANY : s.tn[i]; }
    const bb = s.bs[o >> 2], base = bb === bb ? bb : undefined;
    if (any === n) {
      if (n <= 4) { let v = 0; if (this.p.be) for (let i = o; i < o + n; i++) v = v * 256 + s.by[i]; else for (let i = o + n - 1; i >= o; i--) v = v * 256 + s.by[i]; return { v: BigInt(v), d: t, b: base }; }
      let lo = 0, hi = 0;
      if (this.p.be) { for (let i = o; i < o + n - 4; i++) hi = hi * 256 + s.by[i]; for (let i = o + n - 4; i < o + n; i++) lo = lo * 256 + s.by[i]; }
      else { for (let i = o + n - 1; i >= o + 4; i--) hi = hi * 256 + s.by[i]; for (let i = o + 3; i >= o; i--) lo = lo * 256 + s.by[i]; }
      return { v: (BigInt(hi) << 32n) | BigInt(lo), d: t, b: base };
    }
    if (untainted === n || (untainted && !any && !t)) {
      // Registers of one byte go by pairs: an index of 16 bits is one value
      if (n === 1 && off >= FILE && !(off & 1)) { const lo = off & ~1, q = this.p.at(lo, 2); if (q >= 0 && !s.kn[q] && !s.kn[q + 1] && !s.tn[q] && !s.tn[q + 1]) { this.setReg(lo, 2, this.leaf(key, 2, 'reg')); return this.getReg(off, 1, key); } }
      const x = this.leaf(key, n, 'reg'); this.setReg(off, n, x); return x;
    }
    if (untainted && any && this.forced >= 0 && t && t !== MANY) {
      // The rest of a register of which only a part is the index: zero
      for (let i = o; i < o + n; i++) if (!s.kn[i] && !s.tn[i]) { s.kn[i] = 1; s.by[i] = 0; s.tn[i] = t; }
      return this.getReg(off, n, key);
    }
    if (untainted) for (let i = o; i < o + n; i++) if (!s.kn[i] && !s.tn[i]) s.tn[i] = t || MANY;
    return { d: t || MANY, b: base };
  }
  leaf(key: number, size: number, kind: string): V {
    let id = this.leafAt.get(key);
    if (this.forced === key) return { v: this.forcedVal & M(size), d: id ?? 1 };
    if (id === undefined) { id = Math.min(MANY - 1, this.leaves.length + 1); this.leafAt.set(key, id); this.leaves.push({ key, at: this.cur, size, kind }); }
    return { d: id };
  }
  get(v: Varnode, key: number): V {
    if (v.space === 0) return { v: BigInt.asUintN(v.size * 8, v.off), d: 0 };
    const off = Number(v.off);
    if (v.space === this.p.uniqSpace) {
      const u = this.uniq.get(off);
      if (u && u.n === v.size) return u.r;
      if (u && u.n > v.size) return u.r.v !== undefined ? { v: (this.p.be ? u.r.v >> BigInt((u.n - v.size) * 8) : u.r.v) & M(v.size), d: u.r.d } : { d: u.r.d };
      for (const [o, w] of this.uniq) if (o <= off && off + v.size <= o + w.n) return w.r.v !== undefined ? { v: (w.r.v >> BigInt(8 * (this.p.be ? o + w.n - off - v.size : off - o))) & M(v.size), d: w.r.d } : { d: w.r.d };
      return { d: MANY };
    }
    const k = this.p.key(v);
    if (k >= 0) return this.getReg(k, v.size, key);
    const unit = this.p.image.get(v.space);
    return unit === undefined ? this.variable(v.space, off, v.size, key, 0) : this.load(this.q.prog.toOff(v.off), v.size, key, 0);
  }
  /** Memory that is not the program: only what this path wrote there is known. */
  variable(space: number, off: number, n: number, key: number, d: number): V { const m = this.#mem(space * 2 ** 44 + off); return m && m.n === n ? { v: m.v, d: join2(m.d, d) } : this.leaf(key, n, 'mem'); }
  set(v: Varnode, x: V) {
    if (v.space === this.p.uniqSpace) this.uniq.set(Number(v.off), { n: v.size, r: x });
    else if (this.p.key(v) >= 0) this.setReg(this.p.key(v), v.size, x);
    else if (v.space) this.st.mem.set(this.p.image.has(v.space) ? this.q.prog.toOff(v.off) : v.space * 2 ** 44 + Number(v.off), { n: v.size, v: x.v, d: x.d });
  }
  // ---------- Memory ----------
  #mem(a: number): Mem | undefined { const s = this.st; let m = s.mem.get(a); if (m !== undefined) return m ?? undefined; for (const b of s.base) { m = b.get(a); if (m !== undefined) return m ?? undefined; } return undefined; }
  load(a: number, n: number, key: number, d: number): V {
    const p = this.q.prog, m = this.#mem(a);
    if (m && m.n === n) return { v: m.v, d: join2(m.d, d) };
    if (m && m.n > n) return { v: m.v === undefined ? undefined : (this.p.be ? m.v >> BigInt((m.n - n) * 8) : m.v) & M(n), d: join2(m.d, d) };
    const s = p.seg(a);
    if (d && s && NOT_TABLE.test(s.name)) return this.leaf(key, n, 'mem');
    if (s && p.initialized(a) && (!s.w || p.ptrs.has(a) || (s.x && d) || /relro|\.got|data\.rel\.ro|__const|DATA_CONST/.test(s.name))) {
      if (d) { this.loads.push({ at: a, n }); this.tabLoads++; }
      if (p.importAt.has(a)) return this.leaf(key, n, 'import');
      const t = n === p.psize ? p.ptrs.get(a) : undefined;
      return { v: t !== undefined ? p.va(t) & M(n) : p.big(a, n), d };
    }
    return this.leaf(key, n, 'mem');
  }
  store(a: number, n: number, x: V) {
    const s = this.st;
    for (const m of [s.mem, ...s.base]) for (const [o, e] of m) if (e && o < a + n && a < o + e.n && o !== a) s.mem.set(o, null);
    s.mem.set(a, { n, v: x.v, d: x.d });
  }
  /** Forgets the small constants: they only hold for this path. What comes from the value being tried stays. */
  strict() {
    const s = this.st, n = this.p.fileSpace >= 0 ? 1 : this.p.wide ? 8 : this.q.prog.psize, sp = this.q.sp;
    for (const [g, k] of this.p.slots) for (let o = k; o + n <= k + 8; o += n) {
      let all = true;
      for (let i = o; i < o + n; i++) if (!s.kn[i]) { all = false; break; }
      if (!all) continue;
      const off = g * 8 + (o - k);
      if ((sp && off >= sp.off && off < sp.off + sp.size) || this.p.flags.some((x) => off < x.off + x.size && off + n > x.off) || this.q.init.some((i) => this.p.key(i.reg) === off) || (n === 1 && this.q.sl.tracked.some((t) => { const r = this.q.sl.registers.get(t.reg); return !!r && this.p.key(r) === off; }))) continue;
      const x = this.getReg(off, n, 0);
      if (x.v !== undefined && !(this.forced >= 0 && x.d) && !this.addressLike(x.v)) this.setReg(off, n, { d: 0 });
    }
    for (const m of [s.mem, ...s.base]) for (const [o, e] of m) if (e && e.v !== undefined && !(this.forced >= 0 && e.d) && !this.addressLike(e.v) && this.#mem(o) === e) s.mem.set(o, null);
  }
  tableZone(a: number): boolean { const g = this.q.prog.seg(a); return !!g && !NOT_TABLE.test(g.name); }
  addressLike(v: bigint): boolean {
    const p = this.q.prog, low = p.psize <= 2 ? 0x40 : 0x1000;
    if (v < BigInt(low)) return false;
    const o = p.toOff(v);
    if (o >= low && (p.mapped(o) || p.mapped(o + 0x8000))) return true;
    if (!this.q.sp) return false;
    const sp = this.q.sp.size >= 8 ? 0x7fff_0000_0000n : 0x7ffe_0000n, df = v > sp ? v - sp : sp - v;
    return df < 0x100000n;
  }

  // ---------- Execution ----------
  /** Replays the path from an instruction. Throws OUT if a condition contradicts the path. */
  exec(from: number, snap: State | null) {
    const q = this.q, p = q.prog, path = q.path;
    this.st = snap ? clone(snap) : this.fresh();
    this.target = null;
    let jump = -1, skipUntil = -1;
    for (let i = from; i < path.length; i++) {
      this.cur = i;
      const a = path[i], l = this.p.lifts[i];
      if (i === this.strictFrom && i > 0) this.strict();
      if (i === this.stopAt) return;
      if (a > jump && a < skipUntil) continue; // delay slot already executed
      if (!l) throw OUT;
      if (l.delay) { jump = a; skipUntil = a + l.len; }
      this.uniq.clear();
      // AVR sign extension, “sbc Rd, Rd”: the result is the carry alone, whatever the register held
      if (this.p.fileSpace >= 0) { const w = p.num(a, 2), d = (w >> 4) & 31; if ((w & 0xfc00) === 0x0800 && d === ((w & 15) | ((w >> 5) & 16))) this.setReg(FILE + d, 1, { v: 0n, d: 0 }); }
      const next = path[i + 1], last = i === path.length - 1, ops = l.ops, end = a + l.len;
      let unsure = -1, sp0: V | null = null;
      for (let k = 0; k < ops.length; k++) {
        const o = ops[k], K = (i * 4096 + k) * 16;
        switch (o.op) {
          case OP.BRANCH:
            if (o.in[0].space === 0) { const rel = Number(BigInt.asIntN(32, o.in[0].off)); if (rel > 0) k += rel - 1; else k = ops.length; }
            else if (!last && p.toOff(o.in[0].off) !== next && k < ops.length - 1) k = ops.length;
            break;
          case OP.CBRANCH: {
            const c = this.get(o.in[1], K + 1), known = c.v !== undefined, taken = known && c.v !== 0n;
            if (!known && this.collect && c.d && c.d !== MANY) this.conds.push({ i, d: c.d });
            const tested = known && c.d !== 0 && c.d !== MANY && this.forced >= 0 && i >= this.strictFrom;
            if (o.in[0].space === 0) {
              const rel = Number(BigInt.asIntN(32, o.in[0].off));
              if (!known && rel > 0) unsure = Math.max(unsure, k + rel);
              if (tested && last) this.checked = true;
              if (taken) { if (rel > 0) k += rel - 1; else k = ops.length; }
              break;
            }
            const t = p.toOff(o.in[0].off);
            if (t === end) { if (!known) unsure = ops.length; if (tested && last) this.checked = true; if (taken) { if (last) throw OUT; k = ops.length; } break; }
            if (tested && (last || t === next || next === end)) this.checked = true;
            if (last) { if (taken) throw OUT; break; }
            if (known && i >= this.strictFrom && taken !== (t === next) && (t === next || next === end)) throw OUT;
            if (t === next && (!known || taken)) k = ops.length;
            break;
          }
          case OP.BRANCHIND: if (last) { this.target = this.get(o.in[0], K); return; } k = ops.length; break;
          case OP.CALL: case OP.CALLIND:
            if (o.op === OP.CALLIND) { if (last) { this.target = this.get(o.in[0], K); return; } }
            else { const t = p.toOff(o.in[0].off); if (t === end || t === next) break; /* “call next”: reading of the program counter; or the path goes into the function */ if (p.arch.cpu === 'x86' && this.#thunkPc(t, end)) break; }
            sp0 = q.sp ? this.#spBefore(l, k) : null;
            this.#call();
            if (q.sp && sp0) this.setReg(q.sp.off, q.sp.size, sp0);
            break;
          case OP.RETURN: if (last) { this.target = this.get(o.in[0], K); return; } k = ops.length; break;
          case OP.STORE: { const at = this.get(o.in[1], K + 1), x = this.get(o.in[2], K + 2), sp = Number(o.in[0].off); if (at.v !== undefined) this.store(this.p.image.has(sp) ? p.toOff(at.v) : sp * 2 ** 44 + Number(at.v), o.in[2].size, x); break; }
          case OP.LOAD: {
            const at = this.get(o.in[1], K + 1), n = o.out!.size, sp = Number(o.in[0].off), unit = this.p.image.get(sp);
            let r: V;
            if (unit !== undefined && unit > 1) r = { d: MANY }; // view by words of what is also read by bytes
            else if (unit === undefined) r = at.v !== undefined ? this.variable(sp, Number(at.v), n, K + K_LOAD, at.d) : this.leaf(K + K_LOAD, n, 'mem');
            else if (at.v !== undefined) r = this.load(p.toOff(at.v), n, K + K_LOAD, at.d);
            // AVR: the address is computed byte by byte, but program memory only holds tables
            else if (at.d && at.d !== MANY && (at.b !== undefined || this.p.fileSpace >= 0)) { r = { d: at.d }; this.tabLoads++; }
            else r = this.leaf(K + K_LOAD, n, 'mem');
            this.set(o.out!, k < unsure ? this.leaf(K + K_PHI, n, 'phi') : this.#cut(r, K, n));
            break;
          }
          case OP.CALLOTHER: if (o.out) this.set(o.out, o.in.length >= 2 ? { d: this.get(o.in[o.in.length - 1], K + 3).d } : this.leaf(K + K_OTHER, o.out.size, 'op')); break;
    // A number made whole is a value of its own: nothing computed before says which
          case OP.TRUNC: this.set(o.out!, k < unsure ? this.leaf(K + K_PHI, o.out!.size, 'phi') : this.leaf(K + K_OTHER, o.out!.size, 'op')); break;
          default: if (o.out) { let r = this.#op(o, K); if (r.d === MANY && r.v === undefined && this.#joins(o, K)) r = { ...this.leaf(K + K_OTHER, o.out.size, 'op'), b: r.b }; this.set(o.out, k < unsure ? this.leaf(K + K_PHI, o.out.size, 'phi') : this.#cut(r, K, o.out.size, o)); }
        }
      }
    }
    throw OUT;
  }
  /** Stack before the call instruction: on x86, the return address has just been pushed. */
  #spBefore(l: Lifted, k: number): V {
    const sp = this.q.sp!, v = this.getReg(sp.off, sp.size, 0);
    if (v.v === undefined) return v;
    for (let i = 0; i < k; i++) { const o = l.ops[i]; if (o.out && o.out.space === this.p.regSpace && Number(o.out.off) === sp.off && o.op === OP.INT_SUB && o.in[1].space === 0) return { v: (v.v + o.in[1].off) & M(sp.size), d: v.d }; }
    return v;
  }
  /** __x86.get_pc_thunk.*: mov reg, [esp]; ret */
  #thunkPc(t: number, next: number): boolean {
    const b = this.q.prog.read(t, 4);
    if (!b || b[0] !== 0x8b || (b[1] & 0xc7) !== 4 || b[2] !== 0x24 || b[3] !== 0xc3) return false;
    const r = this.q.sl.registers.get(['EAX', 'ECX', 'EDX', 'EBX', 'ESP', 'EBP', 'ESI', 'EDI'][(b[1] >> 3) & 7]), sp = this.q.sp;
    if (!r) return false;
    if (sp) { const v = this.getReg(sp.off, sp.size, 0); if (v.v !== undefined) this.setReg(sp.off, sp.size, { v: (v.v + 4n) & M(4), d: v.d }); }
    this.setReg(r.off, r.size, { v: this.q.prog.va(next), d: 0 });
    return true;
  }
  #call() {
    const s = this.st, keep = new Set<number>();
    for (const r of [...this.q.keep, ...(this.q.sp ? [this.q.sp] : []), ...this.q.init.map((x) => x.reg)]) { const g = this.p.key(r); if (g < 0) continue; const o = this.p.at(g, r.size); if (o >= 0) for (let i = 0; i < r.size; i++) keep.add(o + i); }
    for (let i = 0; i < s.kn.length; i++) if (!keep.has(i)) { s.kn[i] = 0; s.tn[i] = 0; s.by[i] = 0; if (!(i & 3)) s.bs[i >> 2] = NaN; }
    for (const x of this.p.flags) this.setReg(x.off, x.size, { v: 0n, d: 0 });
  }
  /** Cut point: intermediate value that can serve as an index. */
  #cut(x: V, K: number, n: number, o?: PcodeOp): V {
    const key = K + K_CUT;
    if (this.forced === key) return { v: this.forcedVal & M(n), d: this.leafAt.get(key) ?? 1 };
    if (this.collect && x.d && x.d !== MANY && x.v === undefined && this.cur >= this.strictFrom) {
      let bound = 0;
      if (o) {
        const c = o.in.find((z) => z.space === 0);
        if (c && o.op === OP.INT_AND && c.off < 1024n && ((c.off + 1n) & c.off) === 0n) bound = Number(c.off) + 1;
        if (c && o.op === OP.INT_RIGHT && BigInt(n * 8) - c.off < 11n) bound = 2 ** (n * 8 - Number(c.off));
      }
      if (bound || (o && n > 1 && n <= 8)) this.cuts.push({ key, at: this.cur, size: n, bound });
    }
    return x;
  }
  /** Two values of different origins combined (class * 4 | class): the result is a value of its own, that may be the index. */
  #joins(o: PcodeOp, K: number): boolean {
    if (o.in.length < 2 || !o.out || o.out.size < 2 || o.out.size > 8 || (this.collect && this.leaves.length > 240)) return false;
    const a = this.get(o.in[0], K).d, b = this.get(o.in[1], K + 1).d; return !!a && !!b && a !== b && a !== MANY && b !== MANY;
  }
  /** Constants compared with the index: the useful interval starts at one of them. */
  #note(op: number, c: bigint, n: number) {
    const m = M(n);
    switch (op) {
      case OP.INT_ADD: this.consts.add(-c & m); break;
      case OP.INT_XOR: this.consts.add(c); break;
      case OP.INT_SUB: case OP.INT_LESS: case OP.INT_LESSEQUAL: case OP.INT_SLESS: case OP.INT_SLESSEQUAL: case OP.INT_EQUAL: case OP.INT_NOTEQUAL: this.consts.add(c); this.consts.add((c + 1n) & m); break;
    }
  }
  /** Constant part of a sum, if it looks like the address of a table. */
  #base(o: PcodeOp, a: V, b: V | undefined, n: number): number | undefined {
    const p = this.q.prog;
    // Pointers of 4 bytes in registers of 8 (MIPS n32, x32, ARM64 ILP32): the sum is made on either size
    const at = (z: V, w: V) => (z.v !== undefined && w.v === undefined && (n === p.psize || n === 8 && p.psize === 4 && this.p.wide) ? (z.v > (p.psize <= 2 ? 0x3fn : 0xfffn) && this.tableZone(p.toOff(z.v)) ? p.toOff(z.v) : w.b !== undefined ? w.b + Number(sx(z.v, n)) : undefined) : undefined);
    switch (o.op) {
      case OP.INT_ADD: { if (!b) return undefined; const t = at(a, b) ?? at(b, a); return t !== undefined ? t : a.v === undefined && b.v === undefined ? a.b ?? b.b : undefined; }
      case OP.INT_SUB: return b && a.b !== undefined && b.v !== undefined ? a.b - Number(b.v) : undefined;
      case OP.COPY: case OP.INT_ZEXT: case OP.INT_SEXT: case OP.INT_AND: case OP.SUBPIECE: return a.b;
    }
    return undefined;
  }
  #op(o: PcodeOp, K: number): V {
    const n = o.out!.size, a = this.get(o.in[0], K), b = o.in.length > 1 ? this.get(o.in[1], K + 1) : undefined, d = b ? join2(a.d, b.d) : a.d, m = M(n), is = o.in[0].size, x = a.v, y = b?.v;
    if (x === undefined || (b && y === undefined)) {
      if (this.collect && d && d !== MANY && b && this.cur >= this.strictFrom) { const c = x ?? y; if (c !== undefined) this.#note(o.op, c, is); }
      // Results known despite an unknown input
      if ((o.op === OP.INT_AND || o.op === OP.INT_MULT) && (x === 0n || y === 0n)) return { v: 0n, d: 0 };
      if ((o.op === OP.INT_XOR || o.op === OP.INT_SUB) && o.in[0].space === o.in[1]?.space && o.in[0].off === o.in[1].off) return { v: 0n, d: 0 };
      if (o.op === OP.BOOL_AND && (x === 0n || y === 0n)) return { v: 0n, d: 0 };
      if (o.op === OP.BOOL_OR && (x === 1n || y === 1n)) return { v: 1n, d: 0 };
      return { d, b: this.#base(o, a, b, n) };
    }
    const bo = (t: boolean): V => ({ v: t ? 1n : 0n, d }), u = (v: bigint): V => ({ v: v & m, d }), Y = y!;
    switch (o.op) {
      case OP.COPY: case OP.CAST: case OP.INT_ZEXT: return u(x);
      case OP.INT_SEXT: return u(sx(x, is));
      case OP.INT_ADD: return u(x + Y);
      case OP.INT_SUB: return u(x - Y);
      case OP.INT_2COMP: return u(-x);
      case OP.INT_NEGATE: return u(~x);
      case OP.INT_XOR: return u(x ^ Y);
      case OP.INT_AND: return u(x & Y);
      case OP.INT_OR: return u(x | Y);
      case OP.INT_LEFT: return Y >= BigInt(n * 8) ? u(0n) : u(x << Y);
      case OP.INT_RIGHT: return Y >= BigInt(is * 8) ? u(0n) : u(x >> Y);
      case OP.INT_SRIGHT: return u(sx(x, is) >> (Y >= BigInt(is * 8) ? BigInt(is * 8 - 1) : Y));
      case OP.INT_MULT: return u(x * Y);
      case OP.INT_DIV: return Y ? u(x / Y) : { d };
      case OP.INT_REM: return Y ? u(x % Y) : { d };
      case OP.INT_SDIV: return Y ? u(sx(x, is) / sx(Y, is)) : { d };
      case OP.INT_SREM: return Y ? u(sx(x, is) % sx(Y, is)) : { d };
      case OP.INT_EQUAL: return bo(x === Y);
      case OP.INT_NOTEQUAL: return bo(x !== Y);
      case OP.INT_LESS: return bo(x < Y);
      case OP.INT_LESSEQUAL: return bo(x <= Y);
      case OP.INT_SLESS: return bo(sx(x, is) < sx(Y, is));
      case OP.INT_SLESSEQUAL: return bo(sx(x, is) <= sx(Y, is));
      case OP.INT_CARRY: return bo(x + Y > M(is));
      case OP.INT_SCARRY: { const r = sx(x, is) + sx(Y, is); return bo(r !== sx(r & M(is), is)); }
      case OP.INT_SBORROW: { const r = sx(x, is) - sx(Y, is); return bo(r !== sx(r & M(is), is)); }
      case OP.BOOL_NEGATE: return bo(x === 0n);
      case OP.BOOL_XOR: return bo(x !== Y);
      case OP.BOOL_AND: return bo(x !== 0n && Y !== 0n);
      case OP.BOOL_OR: return bo(x !== 0n || Y !== 0n);
      case OP.PIECE: return u((x << BigInt(o.in[1].size * 8)) | Y);
      case OP.SUBPIECE: return u(x >> (Y * 8n));
      case OP.POPCOUNT: { let c = 0n; for (let v = x; v; v >>= 1n) c += v & 1n; return u(c); }
      case OP.LZCOUNT: { let c = BigInt(is * 8); for (let v = x; v; v >>= 1n) c--; return u(c); }
      default: return { d };
    }
  }
}

/** Looks for the targets of an indirect jump. `null` if the structure is not that of a table. */
export function recoverSwitch(q: SwitchQuery): SwitchResult | null {
  if (q.path.length > 1500) q = { ...q, path: q.path.slice(-1500) };
  const p = q.prog, path = new Path(q), n = q.path.length;
  // Splitting of the path into blocks
  const starts = [0];
  for (let i = 0; i + 1 < n; i++) { const l = path.lifts[i]; if (!l) continue; const end = q.path[i] + l.len; if (q.path[i + 1] !== end || l.ops.some((o) => o.op === OP.CBRANCH && o.in[0].space !== 0 && p.toOff(o.in[0].off) !== end)) starts.push(i + 1); }
  let reach = 1;
  while (reach < starts.length && !q.join(q.path[starts[starts.length - reach]])) reach++;
  const tried = new Set<number>(), shared = { tables: false, fixed: false };
  let free: SwitchResult | null = null, open: SwitchResult | null = null;
  for (const k of [2, 3, 1, 4, 6, reach]) {
    if (k > reach) continue;
    const from = starts[Math.max(0, starts.length - k)];
    if (tried.has(from)) continue;
    tried.add(from);
    const r = attempt(path, from, shared, !!free);
    if (r?.bounded && !r.open) return r;
    if (!shared.tables && !shared.fixed) return null; // no table read on this path
    if (r?.open) open ??= r; else if (r) free = r;
  }
  return open ?? free;
}

type One = { t: number; v: bigint; checked: boolean; loads: { at: number; n: number }[] };
function attempt(path: Path, from: number, shared: { tables: boolean; fixed: boolean }, noFree: boolean): SwitchResult | null {
  const q = path.q, p = q.prog, run = new Run(path, from);
  run.collect = true;
  try { run.exec(0, null); } catch (e) { shared.tables ||= run.tabLoads > 0; if (e instanceof Out) return null; throw e; }
  shared.tables ||= run.tabLoads > 0;
  const t = run.target as V | null;

  if (t?.v !== undefined) shared.fixed = true;
  if (!t || t.v !== undefined || !t.d || t.d === MANY) return null;
  const leaf = run.leaves[t.d - 1];
  if (!leaf || leaf.kind === 'import') return null;
  run.collect = false;
  const snaps = new Map<number, State>();
  /** State just before the instruction where the index is born. */
  const snapAt = (i: number): State | null => {
    let z = snaps.get(i);
    if (!z && i > 0) { run.forced = -1; run.stopAt = i; try { run.exec(0, null); } catch { /* path contradicted */ } run.stopAt = -1; z = clone(run.st); snaps.set(i, z); }
    return z ?? null;
  };
  const one = (key: number, at: number, snap: State | null, v: bigint): One | null => {
    run.forced = key; run.forcedVal = v; run.checked = false; run.loads = [];
    if (!run.leafAt.has(key)) run.leafAt.set(key, 1);
    try { run.exec(at, snap); } catch (e) { if (e instanceof Out) return { t: -1, v: 0n, checked: run.checked, loads: [] }; throw e; }
    const r = run.target as V | null;
    if (!r || r.v === undefined) return null;
    let to = p.toOff(path.unit > 1 ? r.v * BigInt(path.unit) : r.v);
    if (p.arch.cpu === 'arm' && to % 2) to -= 1;
    return { t: to, v: r.v, checked: run.checked, loads: run.loads };
  };
  const table = (l: { at: number; n: number }[][]) => { const u = [...new Set(l.map((x) => x.at(-1)?.at ?? -1))].filter((x) => x >= 0).sort((x, y) => x - y); let e = l[0]?.at(-1)?.n ?? 0, d = Infinity; for (let i = 1; i < u.length; i++) d = Math.min(d, u[i] - u[i - 1]); if (d !== Infinity) e = Math.min(d, 64); return u.length ? { table: u[0], esz: e } : {}; };
  const scan = (key: number, at: number, size: number, start: bigint, bound: number): SwitchResult | null | 'free' => {
    const out: number[] = [], loads: { at: number; n: number }[][] = [], mask = M(size), span = bound || (size === 1 ? 256 : 1024), snap = snapAt(at), done = new Set<number>();
    const patience = bound || size === 1 ? 1024 : start === 0n ? 64 : 2;
    let seen = false, checked = false, skipped = 0, over = false, last = -1n;
    // Start in the middle of the useful interval: go back to its beginning
    if (start > 0n && !bound && size > 1) { for (let g = 0; g < 1024 && start > 0n; g++) { const r = one(key, at, snap, start - 1n); if (!r || r.t === -1 || !r.checked || !q.ok(r.t)) break; start--; } }
    for (let i = 0; i < span; i++) {
      const r = one(key, at, snap, (start + BigInt(i)) & mask);
      if (!r) { if (seen) break; return null; }
      if (r.checked) checked = true;
      if (r.t === -1) { if (!seen && !r.checked) return null; if (++skipped > (seen ? Math.max(40, patience) : patience)) { if (seen) { over = true; break; } return null; } continue; }
      if (!r.checked && !bound) return 'free';
      if (!q.ok(r.t)) return out.length >= 2 && !bound ? 'free' : null; // beyond the end: the condition seen was not the bound
      if (!r.loads.length && !bound) return null;
      seen = true; last = (start + BigInt(i)) & mask;
      skipped = 0;
      const now = r.loads.at(-1)?.at;
      if (now !== undefined) { if (done.has(now)) continue; done.add(now); }
      out.push(r.t); loads.push(r.loads);
      if (out.length > q.max) return null;
    }
    // The condition seen does not bound the index (it only excludes one value)
    if (out.length && !bound && span !== 256 && !over && !(seen && skipped > 8)) return 'free';
    return out.length && (checked || bound) ? { targets: out, bounded: true, ...table(loads), ...(last === mask && !bound ? { open: true } : {}) } : null;
  };
  // Conditions of the path that apply to the index: without them, no point enumerating
  const lastCond = Math.max(-1, ...run.conds.filter((c) => c.d === t.d && c.i >= from).map((c) => c.i));
  const unbound: { key: number; at: number; size: number }[] = [];
  let hit: SwitchResult | null = null;
  const cands = [...new Map(run.cuts.map((c) => [c.key, c])).values()].slice(-16).reverse();
  // From the value closest to the jump to the farthest: the first bounded one is the index
  for (const c of cands) {
    if (!c.bound && c.at > lastCond) { unbound.push(c); continue; }
    const r = scan(c.key, c.at, c.size, 0n, c.bound);
    if (r === 'free') { unbound.push(c); continue; }
    if (r && (r.targets.length >= 2 || !c.bound)) { hit = r; break; }
  }
  if (lastCond < 0) unbound.push(leaf);
  else if (!hit || hit.targets.length < 2) {
    const bases = [0n, ...[...run.consts].filter((c) => c !== 0n).slice(0, 14)];
    for (const b of bases) { const r = scan(leaf.key, leaf.at, leaf.size, b, 0); if (r === 'free') { unbound.push(leaf); break; } if (r && r.targets.length > (hit?.targets.length ?? 0)) { hit = r; break; } }
  }
  if (hit) { if (hit.open && !run.conds.some((c) => c.d === t.d && c.i < from)) delete hit.open; return hit; }
  if (noFree) return null;
  // Without a comparison: the list stops at the first impossible target; the caller bounds it
  const site = q.path[q.path.length - 1];
  for (const c of unbound) {
    const snap = snapAt(c.at), s = [0n, 1n, 2n].map((v) => one(c.key, c.at, snap, v)), [r0, r1] = s, l0 = r0?.loads.at(-1), l1 = r1?.loads.at(-1);
    if (!r0 || !r1 || r0.t < 0 || r1.t < 0 || !l0 || !l1) continue;
    const esz = Math.abs(l1.at - l0.at), tb = l0.at;
    if (esz < l0.n || esz > 16) continue;
    const quick = formula(q, s, tb, esz, l0.n, (i) => one(c.key, c.at, snap, BigInt(i))?.t ?? -1), out: number[] = [];
    let lo = Infinity, closed = false;
    for (let i = 0; i < 512; i++) {
      const at = tb + i * esz;
      if (at >= lo) { closed = tb >= site && tb - site <= 16; break; } // table stuck to the jump, closed by its first target
      const x = quick ? quick(i) : one(c.key, c.at, snap, BigInt(i))?.t ?? -1;
      if (x < 0 || !q.ok(x)) break;
      out.push(x);
      if (x > tb) lo = Math.min(lo, x);
    }
    if (out.length >= 2) return { targets: out, bounded: closed, table: tb, esz };
  }
  return null;
}

/** Linear relation between the value read in the table and the target, inferred from a few tries. */
function formula(q: SwitchQuery, s: (One | null)[], tb: number, esz: number, n: number, exact: (i: number) => number): ((i: number) => number) | null {
  const p = q.prog, bits = p.psize * 8, u = (v: bigint) => BigInt.asUintN(bits, v);
  const val = (i: number) => { const a = tb + i * esz, t = n === p.psize ? p.ptrs.get(a) : undefined; return t !== undefined ? p.va(t) : p.big(a, n); };
  const to = (v: bigint) => { let t = p.toOff(u(v)); if (p.arch.cpu === 'arm' && t % 2) t -= 1; return t; };
  const pts: [bigint, bigint][] = [];
  for (let i = 0; i < s.length; i++) { const r = s[i]; if (!r || r.t < 0) return null; const l = r.loads.at(-1); if (!l || l.at !== tb + i * esz || new Set(r.loads.map((x) => x.at)).size !== 1) return null; pts.push([val(i), r.v]); }
  if (new Set(pts.map((x) => x[0])).size < 2) return null;
  for (const k of [1n, 2n, 4n, 8n]) {
    const fit = (e: (v: bigint) => bigint) => { const c = u(pts[0][1] - k * e(pts[0][0])); return pts.every(([v, t]) => u(c + k * e(v)) === u(t)) ? (v: bigint) => c + k * e(v) : null; };
    const sg = fit((v) => sx(v, n)), un = fit((v) => v);
    if (!sg && !un) continue;
    // Signed or not: the first value that tells them apart is executed for real
    let pick = sg && un ? null : sg ?? un;
    return (i) => {
      const a = tb + i * esz;
      if (!p.initialized(a) || !p.initialized(a + n - 1)) return -1;
      const v = val(i);
      if (pick) return to(pick(v));
      const x = to(sg!(v)), y = to(un!(v));
      if (x === y) return x;
      const z = exact(i);
      pick = z === x ? sg : z === y ? un : null;
      return z;
    };
  }
  return null;
}
