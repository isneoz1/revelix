// SLEIGH context per address: some instructions change the decoding of the following ones
// (IT block in Thumb, register width of the 65816, hardware loops…).
import type { Sleigh, Commit } from './sleigh.ts';

export class Contexts {
  readonly sl: Sleigh;
  /** Valid for a single address. */
  #once = new Map<number, Uint32Array>();
  /** Propagated from one instruction to the next. */
  #flow = new Map<number, Uint32Array>();
  #mode: { word: number; mask: number } | null;
  constructor(sl: Sleigh) {
    this.sl = sl;
    const t = sl.ctxVars.get('TMode');
    this.#mode = t ? { word: t.word, mask: (t.mask << t.shift) >>> 0 } : null;
  }
  get(a: number, base: Uint32Array): Uint32Array {
    if (!this.#once.size && !this.#flow.size) return base;
    return this.#once.get(a) ?? this.#flow.get(a) ?? base;
  }
  /** Context given to an address and to what follows it; true when it was another one. */
  set(a: number, w: Uint32Array, base: Uint32Array): boolean { const o = this.get(a, base), same = o.every((x, i) => x === w[i]); if (w.every((x, i) => x === base[i])) this.#flow.delete(a); else this.#flow.set(a, w); return !same; }
  has(a: number) { return this.#once.has(a) || this.#flow.has(a); }
  /** Does the instruction change the Thumb mode of an address? */
  mode(c: Commit): number | null { const m = this.#mode; return m && c.word === m.word && (c.mask & m.mask) >>> 0 ? ((c.value & m.mask) >>> 0 ? 1 : 0) : null; }
  /** Records the effects of an instruction; returns the addresses whose context changed. */
  note(a: number, len: number, commits: Commit[], base: Uint32Array, toOff: (x: bigint) => number, targets: number[] = [], /** Addresses already read: they keep the context they were read with. */ read?: (a: number) => boolean): number[] {
    const changed: number[] = [], cur = this.#flow.get(a);
    const put = (map: Map<number, Uint32Array>, t: number, v: Uint32Array) => { const o = map.get(t); if (o && o.every((w, i) => w === v[i])) return; map.set(t, v); changed.push(t); };
    if (cur) for (const t of [a + len, ...targets]) if (!this.#flow.has(t) && !read?.(t)) put(this.#flow, t, cur);
    if (!commits.length) return changed;
    const acc = new Map<number, { once?: Uint32Array; flow?: Uint32Array }>();
    for (const c of commits) {
      if (this.mode(c) !== null && !((c.mask & ~this.#mode!.mask) >>> 0)) continue;
      const t = toOff(c.addr);
      if (t < 0) continue;
      const e = acc.get(t) ?? {};
      const w = ((c.flow ? e.flow : e.once) ?? e.flow ?? e.once ?? this.#flow.get(t) ?? cur ?? base).slice();
      w[c.word] = ((w[c.word] & ~c.mask) | (c.value & c.mask)) >>> 0;
      if (c.flow) e.flow = w; else e.once = w;
      acc.set(t, e);
    }
    for (const [t, e] of acc) { if (e.flow) put(this.#flow, t, e.flow); if (e.once) put(this.#once, t, e.once); }
    return changed;
  }
}
