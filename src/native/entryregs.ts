// The registers of the arguments that a function reads before it writes them, and what they say of its convention: on some
// processors a floating-point argument also uses up the general registers of its place in the list (engines/sleigh/fixspec.ts).
import { OP } from '../engines/sleigh/sla.ts';
import { modelFor, modelRead, modelWatch, routineModel, silentModel } from '../engines/sleigh/fixspec.ts';
import { strip, type FuncType, type TypeDb } from './ctypes.ts';
import type { Analysis, Func } from './analyze.ts';

/** Bytes read of each register before any write, on some path from the entry: a bit for each byte, the lowest address first. A call ends a path. */
export function entryReads(an: Analysis, f: Func, names: string[]): number[] | null {
  const s = an.sleigh; if (!s) return null;
  const R = names.map((n) => s.registers.get(n)), read = names.map(() => 0), blocks = new Map(f.blocks.map((b) => [b.start, b])), dead = new Map<number, number[]>([[f.addr, names.map(() => 0)]]), todo = [f.addr];
  const each = (v: { space: number; off: bigint | number; size: number }, go: (i: number, mask: number) => void) => { if (v.space !== s.registerSpace) return; const a = Number(v.off), z = a + v.size; R.forEach((r, i) => { if (!r || r.off >= z || r.off + r.size <= a) return; let m = 0; for (let k = 0; k < r.size && k < 16; k++) if (r.off + k >= a && r.off + k < z) m |= 1 << k; go(i, m); }); };
  for (let n = 0, thumb = an.isThumb(f.addr); todo.length && n < 6000;) {
    const b = blocks.get(todo.pop()!); if (!b) continue; const k = dead.get(b.start)!.slice();
    for (let a = b.start; a < b.end;) {
      const l = an.lifted(a, thumb); if (!l) break; a += l.len; n++;
      for (const o of l.ops) { for (const v of o.in) each(v, (i, m) => { read[i] |= m & ~k[i]; }); if (o.op === OP.CALL || o.op === OP.CALLIND) k.fill(0xffff); if (o.out) each(o.out, (i, m) => { k[i] |= m; }); }
    }
    for (const t of b.succ) { const q = dead.get(t); if (!q) { dead.set(t, k.slice()); todo.push(t); } else { let less = false; q.forEach((x, i) => { if (x & ~k[i]) { q[i] = x & k[i]; less = true; } }); if (less) todo.push(t); } }
  }
  return read;
}

/** Does the function change the register of the integer result (o0) on some path to one of its ends? On a processor with register windows the end of a
 *  function copies i0 to it, and its beginning o0 to i0: these copies alone are no answer. A call gives one, unless what it calls gives none either. */
function answers(an: Analysis, f: Func, known = new Map<number, boolean>(), depth = 0): boolean {
  const had = known.get(f.addr); if (had !== undefined) return had; known.set(f.addr, false); const s = an.sleigh, o0 = s?.registers.get('o0'), i0 = s?.registers.get('i0'); if (!s || !o0 || !i0) return true;
  const at = (v: { space: number; off: bigint | number; size: number }): number => { if (v.space !== s.registerSpace) return 0; const a = Number(v.off); return a < o0.off + o0.size && a + v.size > o0.off ? 1 : a < i0.off + i0.size && a + v.size > i0.off ? 2 : 0; };
  const said = (t: number): boolean => { const g = an.funcs.get(t); return !g || depth > 6 || answers(an, g, known, depth + 1); }, calls = new Map(f.calls.map((c) => [c.site, c]));
  const blocks = new Map(f.blocks.map((b) => [b.start, b])), state = new Map<number, number>([[f.addr, 0]]), todo = [f.addr]; let yes = false;
  for (let n = 0; todo.length && !yes; n++) {
    if (n > 6000) { yes = true; break; } const b = blocks.get(todo.pop()!); if (!b) continue; let w = state.get(b.start)!;
    for (let a = b.start; a < b.end && !yes;) {
      const l = an.lifted(a); if (!l) { yes = true; break; } const c = calls.get(a); a += l.len;
      for (const o of l.ops) {
        if (o.op === OP.CALL || o.op === OP.CALLIND) { w = !c || c.target < 0 || said(c.target) ? w | 1 : w & ~1; }
        else if (o.op === OP.RETURN || (o.op === OP.BRANCHIND && !b.succ.length)) { if (w & 1) yes = true; }
        else if (o.out) { const k = at(o.out); if (k) { const from = o.op === OP.COPY && o.in[0].size === o.out.size ? at(o.in[0]) : 0; w = from ? (w & from ? w | k : w & ~k) : w | k; } }
      }
    }
    if (!yes) for (const t of f.tail) if (!b.succ.length && b.end > b.start && an.xrefs.fromRange(b.start, b.end).some((x) => x.to === t) && said(t)) yes = true;
    for (const t of b.succ) { const q = state.get(t); if (q === undefined || (w & ~q)) { state.set(t, (q ?? 0) | w); todo.push(t); } }
  }
  known.set(f.addr, yes); return yes;
}

/** A routine of the compiler that comes back through a register of its own (PA-RISC: r31, where a function comes back through rp). */
function routine(an: Analysis, f: Func): boolean {
  if (/^\$\$(?!dyncall)/.test(f.name)) return true; if (!f.size || f.size > 4096) return false; let own = false;
  for (const b of f.blocks) for (let a = b.start; a < b.end;) { const l = an.lifted(a); if (!l) break; a += l.len; if (/^B[VE]/.test(l.mnemonic) && l.ops.some((o) => o.op === OP.RETURN || o.op === OP.COPY)) { if (/\(r31\)|,r31\)/.test(l.body)) own = true; else if (/\(rp\)|,rp\)/.test(l.body)) return false; } }
  return own;
}

/** The model of a function: from its prototype when it is known, else from the registers it reads. Undefined: the usual one. */
export function entryModel(an: Analysis, f: Func | undefined, spec: string, proto: FuncType | undefined, types: TypeDb): string | undefined {
  const silent = silentModel(spec); if (silent) return !proto && f && !answers(an, f) ? silent : undefined;
  const w = modelWatch(spec); if (!w) return undefined; const own = routineModel(spec); if (own && f && routine(an, f)) return own;
  if (proto) {
    const args = proto.params.map((p) => { const t = strip(p.type); return { size: Math.max(1, types.size(t)), float: t.k === 'base' && t.meta === 'float' }; }), r = strip(proto.ret);
    if (r.k === 'struct' && r.size > 16) args.unshift({ size: 4, float: false });
    return modelFor(spec, args);
  }
  const l = f && entryReads(an, f, [...w.ints, ...w.floats]); if (!l) return undefined;
  // (a number of 32 bits is in the half of the low bits, but on PA-RISC in the first one)
  const p = an.prog, first = p.arch.le || /^pa-risc/i.test(p.arch.lang), size = (n: string) => an.sleigh!.registers.get(n)?.size ?? 0;
  return modelRead(spec, l.slice(0, w.ints.length).map((m) => m !== 0), w.floats.map((n, i) => { const m = l[w.ints.length + i], half = size(n) <= 4 ? 0xf : first ? 0xf : 0xf0; return { low: (m & half) !== 0, high: (m & ~half) !== 0 }; }));
}
