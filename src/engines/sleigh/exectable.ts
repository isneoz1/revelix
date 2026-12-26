// The grammar of the decompiler engine for one program of an Andes processor: one instruction more for each entry of the
// table that nds.exec.it executes (see native/exectable.ts), with the operations that our decoder gives for it.
import { OP } from './sla.ts';
import { Sleigh, type Fetch } from './sleigh.ts';
import { kit, xmlGrammar, type Op, type Pat } from './fixarm.ts';

/** Where the ten bits of the index are in the instruction, the most significant first. */
const PLACES = { old: [8, 12, 3, 9, 6, 5, 2, 11, 10, 4], renewed: [8, 7, 3, 9, 6, 5, 2, 11, 10, 4] };
/** Two addresses that tell apart what depends on the place of the instruction, and on its 2 MB (jal). */
const A = 0x10000040n, B1 = 0x10200050n, TABLE = 0x20000000n;

/** xml: the grammar as the engine reads it; words: the instructions of the table. What cannot be written stays the named operation nds_exec_it. */
export function tableXml(xml: string, id: string, words: number[]): { xml: string; made: number; left: string[] } {
  const r = xmlGrammar(xml), left: string[] = []; if ('error' in r) return { xml, made: 0, left: [r.error] };
  const g = r.g, { find, place, K, T, P } = kit(g, []), s = Sleigh.get(id), renewed = /_Zcb/.test(id), base = find(/^nds\.n?exec\.it /)[0]; if (base === undefined) return { xml, made: 0, left: ['no nds.exec.it in the grammar'] };
  const names = Object.fromEntries(Object.entries(OP).map(([k, v]) => [v as number, k])), space = (i: number) => s.spaces[i]?.name ?? '', bits = renewed ? PLACES.renewed : PLACES.old; let made = 0;
  words.forEach((word, n) => {
    const code = bits.reduce((t, b, i) => t | (n >> (9 - i) & 1) << b, renewed ? 0x9000 : 0x8000), at = (addr: bigint): Fetch => Object.assign((x: bigint, k: number) => {
      const o = new Uint8Array(k), from = x >= TABLE ? [word & 255, word >> 8 & 255, word >> 16 & 255, word >>> 24] : [code & 255, code >> 8], z = Number(x >= TABLE ? x - TABLE - BigInt(4 * n) : x - addr); for (let i = 0; i < k; i++) o[i] = from[z + i] ?? 0; return o; }, { itab: TABLE });
    try {
      const l = s.lift(A, at(A), undefined, false), m = s.lift(B1, at(B1), undefined, false); if (l.word !== word || l.ops.length !== m.ops.length) throw new Error('not read');
      const c = g.clone(base, ''), operands = g.operandNames(c).length, places = new Map<string, number>(), temps = new Map<string, number>();
      // a value that moves with the instruction becomes an operand of its own: its address, or that of its 2 MB, plus a constant
      const vn = (v: any, w: any): unknown => {
        const name = space(v.space), d = BigInt.asIntN(64, BigInt(w.off) - BigInt(v.off));
        if (d) {
          const mask = d === B1 - A ? 0 : d === 0x200000n ? -0x200000 : null; if (mask === null) throw new Error('a place that moves in another way');
          const plus = Number(BigInt(v.off) - (mask ? A >> 21n << 21n : A)), key = `${mask}:${plus}`; let k = places.get(key); if (k === undefined) { k = operands + places.size; places.set(key, k); g.field(c, k, `place${k}`, [], { at: { mask, plus } }); }
          return v.space === s.codeSpace.index ? g.codeAt(k, v.size) : g.operand(k, v.size);
        }
        if (name === 'const' || v.space === 0) return K(v.off, v.size);
        if (name === 'unique') { const key = `${v.off}`; if (!temps.has(key)) temps.set(key, temps.size); return T(temps.get(key)!, v.size); }
        return g.fixed(name, BigInt(v.off), v.size);
      };
      const ops: Op[] = l.ops.map((o, i) => {
        const q = m.ops[i]; if (o.op !== q.op) throw new Error('not the same operations');
        const ins = o.in.map((v, j) => ((o.op === OP.LOAD || o.op === OP.STORE) && j === 0 ? g.spaceOf(space(Number(v.off))) : vn(v, q.in[j]))); return P(names[o.op], o.out ? vn(o.out, q.out) : null, ...ins);
      });
      const b = [code & 255, code >> 8], p: Pat = { ctx: { m: [], v: [] }, ins: { m: [255, 255], v: b } }; place(c, p, () => true); g.setOps(c, ops); made++;
    } catch (e) { left.push(`${n}: 0x${word.toString(16).padStart(8, '0')} ${(e as Error).message}`); }
  });
  return made ? { xml: r.text(), made, left } : { xml, made, left };
}
