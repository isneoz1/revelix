// Contexte SLEIGH par adresse : certaines instructions changent le décodage des suivantes
// (bloc IT en Thumb, largeur des registres du 65816, boucles matérielles…).
import type { Sleigh, Commit } from './sleigh.ts';

export class Contexts {
  readonly sl: Sleigh;
  /** Valables pour une seule adresse. */
  #once = new Map<number, Uint32Array>();
  /** Propagés d'une instruction à la suivante. */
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
  has(a: number) { return this.#once.has(a) || this.#flow.has(a); }
  /** L'instruction change-t-elle le mode Thumb d'une adresse ? */
  mode(c: Commit): number | null { const m = this.#mode; return m && c.word === m.word && (c.mask & m.mask) >>> 0 ? ((c.value & m.mask) >>> 0 ? 1 : 0) : null; }
  /** Enregistre les effets d'une instruction ; renvoie les adresses dont le contexte a changé. */
  note(a: number, len: number, commits: Commit[], base: Uint32Array, toOff: (x: bigint) => number, targets: number[] = []): number[] {
    const changed: number[] = [], cur = this.#flow.get(a);
    const put = (map: Map<number, Uint32Array>, t: number, v: Uint32Array) => { const o = map.get(t); if (o && o.every((w, i) => w === v[i])) return; map.set(t, v); changed.push(t); };
    if (cur) for (const t of [a + len, ...targets]) if (!this.#flow.has(t)) put(this.#flow, t, cur);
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
