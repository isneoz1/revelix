// Functions that nothing calls directly: a table holds their address, or they simply sit behind another one. Where a
// processor has no usual first instruction (AVR, MSP430, 8051, PIC, HC08, V850…), a place is taken for a function when the
// code that follows holds together: every jump lands on an instruction, the stack is given back before the return, known
// functions are called, or a whole gap between two known functions is filled exactly.
import type { Lifted } from '../engines/sleigh/sleigh.ts';
import { OP } from '../engines/sleigh/sla.ts';
import type { Program } from './program.ts';
import { FLOW } from './x86.ts';
import type { Step } from './analyze.ts';

export interface Ground {
  prog: Program; /** Size in bytes of the smallest instruction. */ align: number; /** Stack pointer. */ sp: { space: number; off: number; size: number } | null;
  /** Only what is certain: functions that follow one another. */ sureOnly?: boolean;
  step(a: number): Step | null; lift(a: number): Lifted | null; /** Forgets the values of the registers. */ reset(): void;
  isFunc(a: number): boolean; /** 0 free, 1 first byte of an instruction, 2 another byte of it. */ mark(a: number): number; /** Read as data by the code. */ isData(a: number): boolean;
  /** Analyzes new functions and what they call. */ add(list: { a: number; src: string }[]): void; /** Out of time. */ late(): boolean;
}
interface Body { a: number; /** After the constants it reads right behind its code. */ end: number; insns: number; /** Known functions called or jumped to. */ known: Set<number>; returns: number; leaves: number; /** Runs into a known function without a jump. */ falls: boolean; /** Pushes undone before every return. */ balanced: number; jumps: number; /** No hole in it. */ whole: boolean; /** Ends on a computed jump. */ open: boolean; /** Calls something without having saved its own return address: the rest of another function (exception cleanup…). */ bare: boolean; score: number }

/** Change of the stack pointer by one instruction, NaN when it can't be told. */
export function stackDelta(l: Lifted, sp: { space: number; off: number; size: number }): number {
  // u: places that hold the stack pointer plus a number; c: places that hold a number (an immediate moved to a temporary first)
  let v = 0; const u = new Map<string, number>(), c = new Map<string, number>(), k = (x: { space: number; off: bigint }) => `${x.space}:${x.off}`;
  const get = (x: any): number | undefined => (x.space === sp.space && Number(x.off) === sp.off && x.size >= Math.min(2, sp.size) ? v : u.get(k(x)));
  const num = (x: any): number | undefined => (x.space === 0 ? Number(BigInt.asIntN(Math.min(64, x.size * 8), x.off)) : c.get(k(x)));
  for (const o of l.ops) {
    if (!o.out) continue;
    let r: number | undefined, n: number | undefined; const [x, y] = o.in;
    if (o.op === OP.COPY || o.op === OP.INT_ZEXT || o.op === OP.INT_SEXT || o.op === OP.SUBPIECE) { r = get(x); if (r === undefined && (o.op !== OP.SUBPIECE || num(y) === 0)) n = num(x); }
    else if (o.op === OP.INT_ADD) { const a = get(x), b = get(y); r = a !== undefined ? a + (num(y) ?? NaN) : b !== undefined ? b + (num(x) ?? NaN) : undefined; if (r === undefined && num(x) !== undefined && num(y) !== undefined) n = num(x)! + num(y)!; }
    else if (o.op === OP.INT_SUB) { const a = get(x); if (a !== undefined) r = a - (num(y) ?? NaN); else if (num(x) !== undefined && num(y) !== undefined) n = num(x)! - num(y)!; }
    else if (o.op === OP.INT_MULT && num(x) !== undefined && num(y) !== undefined) n = num(x)! * num(y)!;
    else if (o.op === OP.INT_LEFT && num(x) !== undefined && num(y) !== undefined && num(y)! < 32) n = num(x)! * 2 ** num(y)!;
    else if (o.op === OP.INT_2COMP && num(x) !== undefined) n = -num(x)!;
    const at = Number(o.out.off), key = k(o.out);
    if (o.out.space === sp.space && at < sp.off + sp.size && at + o.out.size > sp.off) v = at === sp.off && r !== undefined ? r : NaN;
    else { if (r !== undefined) u.set(key, r); else u.delete(key); if (n !== undefined && Number.isFinite(n) && Math.abs(n) < 2 ** 40) c.set(key, n); else c.delete(key); }
  }
  return v;
}

/** Looks in what no function covers. */
export function searchGaps(g: Ground): void {
  const p = g.prog, segs = p.execSegs.filter((s) => s.data.length >= 16 && s.data.length <= 1 << 23 && !/^(?:\.plt|.*stubs)/.test(s.name)), al = Math.max(1, g.align);
  const moves = new Map<number, number>(), thumb = !!p.context.TMode;
  /** Processors that keep the return address in a register: a function saves it before it calls another. */
  const link = !!g.sp && /^(ARM|AARCH64|RISCV|MIPS|PowerPC|SuperH|Xtensa|sparc|Loongarch|NDS32|pa-risc)/i.test(p.arch.lang);
  /** Instruction that only fills the space up to an aligned address. */
  const nops = thumb ? [0xbf00, 0x46c0] : /^RISCV/.test(p.arch.lang) ? [0x0001] : /^Xtensa/.test(p.arch.lang) ? [0xf03d] : /MSP430/.test(p.arch.lang) ? [] : [];
  const move = (a: number): number => { let v = moves.get(a); if (v === undefined) { const l = g.sp && g.lift(a); v = l ? stackDelta(l, g.sp!) : NaN; moves.set(a, v); } return v; };
  /** Follows the code from “a” without entering the functions it calls. Null when something contradicts it. */
  const body = (a: number): Body | null => {
    const len = new Map<number, number>(), inner = new Set<number>(), lits = new Map<number, number>(), todo: [number, number][] = [[a, 0]], b: Body = { a, end: a, insns: 0, known: new Set(), returns: 0, leaves: 0, falls: false, balanced: 0, jumps: 0, whole: false, open: false, bare: false, score: 0 };
    let pushes = 0, level = true;
    while (todo.length) {
      g.reset(); let [x, d] = todo.pop()!, first = true, after = -1; const line: number[] = [];
      for (; ; first = false) {
        if (len.has(x)) break;
        if (inner.has(x)) return null;
        const m: number = g.mark(x);
        if (m) { if (m === 2) return null; if (first) { if (g.isFunc(x)) { b.known.add(x); b.leaves++; } } else if (g.isFunc(x)) b.falls = true; else return null; break; }
        if (g.isData(x) || lits.has(x)) return null;
        const s = g.step(x); if (!s || s.len <= 0 || ++b.insns > 4000) return null;
        for (let i = 1; i < s.len; i++) { if (len.has(x + i) || g.mark(x + i)) return null; inner.add(x + i); }
        // A frame opened after a call made without one: that call does not return, and another function starts behind it
        if (after >= 0 && b.bare && !pushes && g.sp && move(x) < 0) { for (let i = 1; i < s.len; i++) inner.delete(x + i); for (const y of line) if (y >= after) { for (let i = 1; i < len.get(y)!; i++) inner.delete(y + i); len.delete(y); b.insns--; } b.insns--; b.leaves++; break; }
        len.set(x, s.len); line.push(x);
        for (const [t, k, n] of s.refs) if (k === 4 && t > x && t - x < 0x1100 && t % 2 === 0 && p.isExec(t)) { for (let j = 0; j < (n || 4); j += 2) { if (len.has(t + j) || inner.has(t + j)) return null; lits.set(t + j, 4); } }
        const before = d; if (g.sp) { const v = move(x); if (v < 0) pushes++; d += v; }
        if (s.flow === FLOW.STOP) { if (b.insns < 3) return null; break; }
        if (s.flow === FLOW.RET) { b.returns++; if (Number.isFinite(before) && before && d) return null; if (!(before === 0 || d === 0)) level = false; break; }
        if (link && !pushes && (s.flow === FLOW.CALL || s.flow === FLOW.CALLI)) { b.bare = true; after = x + s.len; }
        if (s.flow === FLOW.CALL || s.flow === FLOW.JMP || s.flow === FLOW.COND) {
          const t = s.target; if (!Number.isNaN(t)) {
            if (!p.isExec(t) || (t - a) % al) return null;
            const m: number = g.mark(t); if (m === 2 || g.isData(t)) return null;
            if (g.isFunc(t)) { b.known.add(t); if (s.flow === FLOW.JMP) b.leaves++; }
            else if (s.flow === FLOW.CALL) { const z = p.read(t, 2); if (!z || (z[0] === 0xff && z[1] === 0xff)) return null; }
            else if (m === 1) { if (s.flow === FLOW.JMP) b.leaves++; }
            else if (Math.abs(t - x) > 0x8000) return null;
            else { todo.push([t, !s.ind && before === d ? d : NaN]); b.jumps++; }
          }
          if (s.flow === FLOW.JMP) break;
          if (s.flow === FLOW.CALL) d = before;
        } else if (s.flow === FLOW.JMPI) { b.leaves++; b.open = true; break; } else if (s.flow === FLOW.CALLI) d = before;
        x += s.len;
      }
    }
    for (const [x, l] of len) if (x + l > b.end) b.end = x + l;
    // Nothing but instructions, constants it reads, and the padding that aligns them
    b.whole = true;
    for (let x = a; x < b.end;) { const l = len.get(x) ?? lits.get(x) ?? (x % 4 === 2 && (lits.has(x + 2) || len.has(x + 2)) ? 2 : 0); if (!l) { b.whole = false; break; } x += l; }
    for (let x = b.end; b.whole;) { if (x % 4 && lits.has(x + 4 - (x % 4))) x += 4 - (x % 4); if (!lits.has(x)) break; x += 4; b.end = x; }
    b.balanced = b.returns && level && pushes ? pushes : 0;
    if (!b.returns && !b.leaves && !(b.known.size >= 2 && b.jumps)) return null;
    b.score = Math.min(6, b.known.size * 2) + (b.balanced ? 3 + Math.min(2, b.balanced / 2) : 0) + (b.insns >= 25 ? 2 : b.insns >= 10 ? 1 : 0) + Math.min(2, b.jumps / 2) + (b.returns ? 1 : 0) - (b.falls ? 4 : 0);
    return b;
  };
  const memo = new Map<number, Body | null>(), look = (a: number) => { let b = memo.get(a); if (b === undefined) { b = body(a); memo.set(a, b); } return b; };
  const free = (s: { start: number; data: Uint8Array }, o: number) => o < s.data.length && !g.mark(s.start + o);
  /** Skips filling and texts; a short text only when it does not read as code. */
  const skip = (s: { start: number; data: Uint8Array }, o: number): number => {
    const d = s.data;
    for (;;) {
      const o0 = o;
      while (free(s, o) && g.isData(s.start + o)) o += 4;
      if (nops.length && (s.start + o) % 4 && free(s, o) && nops.includes(p.num(s.start + o, 2))) o += 2;
      while (free(s, o) && (d[o] === 0xff || d[o] === 0) && (d[o] === d[o + 1] || o % al)) o++;
      let e = o; while (free(s, e) && ((d[e] >= 0x20 && d[e] < 0x7f) || d[e] === 9 || d[e] === 10 || d[e] === 13)) e++;
      const n = e - o, ended = n >= 5 && d[e] === 0 && free(s, e);
      if (n >= 24 || (ended && n >= 12) || ((ended || n >= 12) && !(o % al === 0 && ((b) => b && b.returns && !b.falls && b.end - b.a < n + 24)(look(s.start + o))))) { o = e; while (free(s, o) && d[o] === 0) o++; }
      if (o === o0) break;
    }
    while ((s.start + o) % al) o++;
    return o;
  };
  for (let pass = 0; pass < 40 && !g.late(); pass++) {
    memo.clear(); const take = new Map<number, string>(), natural = new Set<number>(), within: [number, number][] = [];
    // Addresses held by the parts nobody reads as code
    const named = new Map<number, number>(), x2 = /^avr8/.test(p.arch.lang) ? 2 : 1, wide = p.psize >= 4 || /430X/.test(p.arch.lang), both = /^80(51|251|390)/.test(p.arch.lang), step = both ? 1 : Math.max(2, Math.min(al, 4));
    /** Address held at a place of the image, -1 when it is not one of code. */
    const held = (d: Uint8Array, o: number, be: boolean): number => {
      if (o + (wide ? 4 : 2) > d.length) return -1;
      const v2 = be ? d[o] * 256 + d[o + 1] : d[o + 1] * 256 + d[o], v = wide ? (be ? v2 * 65536 + d[o + 2] * 256 + d[o + 3] : (d[o + 3] * 256 + d[o + 2]) * 65536 + v2) : v2 * x2;
      if (!v || v === 0xffff * x2) return -1;
      let t = p.bias ? p.toOff(BigInt(v)) : v; if (thumb) { if (t % 2 === 0) return -1; t--; }
      return p.isExec(t) && t % al === 0 && (!g.mark(t) || g.isFunc(t)) ? t : -1;
    };
    /** A function does not begin with the addresses of two others: that is a table. */
    const start = (t: number) => t >= 0 && (g.isFunc(t) || natural.has(t)), tableAt = (s: { start: number; data: Uint8Array }, o: number) => start(held(s.data, o, !p.arch.le)) && start(held(s.data, o + (wide ? 4 : 2), !p.arch.le));
    for (const s of p.segs) {
      const d = s.data; let last = -9, run = 0;
      for (let o = 0; o + 2 <= d.length; o += step) {
        if (s.x && g.mark(s.start + o)) continue;
        for (const be of both ? [true, false] : [!p.arch.le]) {
          const t = held(d, o, be); if (t < 0) continue;
          const fn = g.isFunc(t);
          // Neighbours in a table count for more than a lone number
          run = o - last <= 8 ? run + 1 : 1; last = o;
          if (!fn) named.set(t, Math.max(named.get(t) ?? 0, run >= 3 ? 2 : run === 2 ? 1 : 0.5));
        }
      }
    }
    for (const s of segs) {
      for (let o = 0; o < s.data.length && !g.late();) {
        if (g.mark(s.start + o)) { o++; continue; }
        const end = (() => { let e = o; while (free(s, e)) e++; return e; })(), behind = o > 0 && !!g.mark(s.start + o - 1);
        // From the start of the gap: one function after the other, up to the next known one
        const chain: Body[] = []; let x = skip(s, o), sum = 0, sure = 0;
        while (x < end) {
          if (tableAt(s, x)) { while (x < end && held(s.data, x, !p.arch.le) >= 0) x += wide ? 4 : 2; if (x >= end) break; }
          const b = look(s.start + x); if (!b || b.falls && chain.length < 1 && b.known.size < 2) break;
          if (b.bare) { if (!b.whole || b.open || b.falls) break; within.push([b.a - 1, b.end]); x = skip(s, b.end - s.start); continue; }
          chain.push(b); natural.add(b.a); if (b.whole && !b.falls) within.push([b.a, b.end]); sum += b.score;
          // Right behind a function: a few instructions up to a return are enough
          if (b.score >= 5 || (behind && (b.score >= 3 || (al > 1 && b.returns && b.insns <= 4 && sure === chain.length - 1)))) sure = chain.length;
          if (!b.whole || b.open) break; x = skip(s, b.end - s.start);
        }
        const full = x >= end && chain.length > 0 && (sum >= 2.5 || chain.every((b) => b.returns && b.insns < 10)) && !chain[chain.length - 1].falls;
        // A lone jump is an entry of a vector table, not a function; elsewhere, a wrapper around another function
        const lone = (b?: Body) => b && b.insns === 1 && b.leaves ? [...b.known][0] ?? -1 : undefined;
        (full ? chain : chain.slice(0, sure)).forEach((b, i) => { const t = lone(b); if (!g.isFunc(b.a) && (t === undefined || (link && t >= 0 && t !== lone(chain[i - 1]) && t !== lone(chain[i + 1])))) take.set(b.a, full ? 'gap' : 'behind'); });
        o = end;
      }
    }
    for (const [t, w] of named) { if (take.has(t) || !natural.has(t)) continue; const b = look(t); if (b && b.score + w * 2 >= 4) take.set(t, 'pointer'); }
    if (g.sureOnly && !take.size) break;
    // Less certain, once their neighbours are known: code named by a pointer, right after data
    if (!take.size) for (const [t, w] of named) {
      if (take.has(t) || g.late()) continue;
      const at = natural.has(t); if (!at && (within.some(([x, y]) => t > x && t < y) || (both && w < 2))) continue;
      const s = p.seg(t)!, b = !at && tableAt(s, t - s.start) ? null : look(t);
      if (b && !b.bare && b.score + w * 2 >= (at ? 2 : 5)) take.set(t, 'pointer');
    }
    // What is left: places that begin by saving something on the stack and give it back
    if (!take.size) for (const s of segs) for (let o = 0; o < s.data.length; o += al) { if (g.mark(s.start + o) || g.late()) continue; const a = s.start + o; if (!g.sp || !(move(a) < 0) || within.some(([x, y]) => a > x && a < y)) continue; const b = look(a); if (b && b.score >= 6 && b.balanced && !b.bare) { take.set(a, 'prologue'); o = Math.max(o, b.end - s.start - al); } }
    if (!take.size) break;
    // Overlapping finds: the one with the better evidence stays
    const list = [...take].map(([a, src]) => ({ a, src, b: look(a)! })).sort((x, y) => y.b.score - x.b.score || x.a - y.a), kept: typeof list = [];
    for (const c of list) if (!kept.some((k) => c.a > k.a && c.a < k.b.end && k.b.whole)) kept.push(c);
    g.add(kept.map(({ a, src }) => ({ a, src })));
  }
}
