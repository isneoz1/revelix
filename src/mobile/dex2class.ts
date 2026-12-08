// DEX → Java class conversion: SSA, type inference, folding of registers onto the stack, then writing of a .class
// that Vineflower can decompile like original Java.
import { ClassWriter, Out, OP } from '../managed/javaclass.ts';
import type { Ann, DClass, DCode, DIns, DMethod, Dex } from './dex.ts';

export interface Env { isInterface(desc: string): boolean | undefined; find(desc: string): DClass | undefined; innersOf(desc: string): DClass[] }
type Kind = 'I' | 'F' | 'J' | 'D' | 'A' | '1' | '2' | 'E'; // 1: unknown cat. 1; 2: unknown cat. 2; E: integer or reference
const kindOf = (d: string): Kind => (d === 'J' ? 'J' : d === 'D' ? 'D' : d === 'F' ? 'F' : d[0] === 'L' || d[0] === '[' ? 'A' : 'I');
const wide = (k: Kind) => k === 'J' || k === 'D' || k === '2';
const intern = (d: string) => (d[0] === 'L' ? d.slice(1, -1) : d);

interface Val { id: number; reg: number; def: DIns | null; kind: Kind; desc?: string; uses: { ins: number; kind: Kind }[]; phi?: Val[]; phiUse: boolean; param?: number; lit?: bigint; parent: Val | null; undef?: boolean }
interface Rd { reg: number; kind: Kind; desc?: string }
interface Wr { reg: number; kind: Kind; desc?: string; lit?: bigint; same?: number }
interface Block { id: number; start: number; end: number; succ: number[]; preds: { b: number; entry: boolean }[]; hs: { type: string | null; addr: number }[]; defs: Map<number, Val>; memo: Map<number, Val>; cover: string; reach: boolean }

const THROWS = (o: number) => (o >= 0x1a && o <= 0x26 && o !== 0x1e) || o === 0x27 || (o >= 0x44 && o <= 0x78) || (o >= 0xfa) || /^(div|rem)-(int|long)/.test('') || o === 0x93 || o === 0x94 || o === 0x9e || o === 0x9f || o === 0xb3 || o === 0xb4 || o === 0xbe || o === 0xbf || o === 0xd3 || o === 0xd4 || o === 0xdb || o === 0xdc || o === 0x1e;

type Item = { k: 'b'; b: number[] } | { k: 'l'; pc: number } | { k: 'j'; op: number; to: number } | { k: 'sw'; keys: number[]; targets: number[]; def: number };
interface Frag { items: Item[]; max: number; size: number; impure: boolean; reads: Set<Val>; val?: Val; order: number }

export class ConvertError extends Error {}

function rw(x: Dex, m: DMethod, i: DIns, prev: DIns | undefined, mods: { handlerType?: string }): { rd: Rd[]; wr: Wr | null } {
  const o = i.op, r = i.regs, n = i.name;
  const R = (reg: number, kind: Kind, desc?: string): Rd => ({ reg, kind, desc });
  if (o === 0 || o === 0x0e || (o >= 0x28 && o <= 0x2a)) return { rd: [], wr: null };
  if (o <= 0x03) return { rd: [R(r[1], '1')], wr: { reg: r[0], kind: '1', same: 0 } };
  if (o <= 0x06) return { rd: [R(r[1], '2')], wr: { reg: r[0], kind: '2', same: 0 } };
  if (o <= 0x09) return { rd: [R(r[1], 'A')], wr: { reg: r[0], kind: 'A', same: 0 } };
  if (o <= 0x0c) {
    let d = o === 0x0c ? 'Ljava/lang/Object;' : o === 0x0b ? 'J' : 'I';
    if (prev) { if (prev.op === 0x24 || prev.op === 0x25) d = x.type(prev.idx!); else if (prev.op === 0xfa || prev.op === 0xfb) d = x.proto(prev.idx2!).ret; else if (prev.op === 0xfc || prev.op === 0xfd) { const cs = x.callSite(prev.idx!); d = cs[2]?.proto?.ret ?? d; } else if (prev.idx !== undefined && prev.op >= 0x6e && prev.op <= 0x78) d = x.method(prev.idx).ret; }
    return { rd: [], wr: { reg: r[0], kind: kindOf(d), desc: d } };
  }
  if (o === 0x0d) return { rd: [], wr: { reg: r[0], kind: 'A', desc: mods.handlerType ?? 'Ljava/lang/Throwable;' } };
  if (o <= 0x11) return { rd: [R(r[0], kindOf(m.ret), m.ret)], wr: null };
  if (o <= 0x15) return { rd: [], wr: { reg: r[0], kind: '1', lit: i.lit } };
  if (o <= 0x19) return { rd: [], wr: { reg: r[0], kind: '2', lit: i.lit } };
  if (o <= 0x1b) return { rd: [], wr: { reg: r[0], kind: 'A', desc: 'Ljava/lang/String;' } };
  if (o === 0x1c) return { rd: [], wr: { reg: r[0], kind: 'A', desc: 'Ljava/lang/Class;' } };
  if (o === 0x1d || o === 0x1e || o === 0x27) return { rd: [R(r[0], 'A')], wr: null };
  if (o === 0x1f) return { rd: [R(r[0], 'A')], wr: { reg: r[0], kind: 'A', desc: x.type(i.idx!) } };
  if (o === 0x20) return { rd: [R(r[1], 'A')], wr: { reg: r[0], kind: 'I', desc: 'Z' } };
  if (o === 0x21) return { rd: [R(r[1], 'A')], wr: { reg: r[0], kind: 'I', desc: 'I' } };
  if (o === 0x22) return { rd: [], wr: { reg: r[0], kind: 'A', desc: x.type(i.idx!) } };
  if (o === 0x23) return { rd: [R(r[1], 'I')], wr: { reg: r[0], kind: 'A', desc: x.type(i.idx!) } };
  if (o === 0x24 || o === 0x25) { const el = x.type(i.idx!).slice(1); return { rd: r.map((q) => R(q, kindOf(el), el)), wr: null }; }
  if (o === 0x26) return { rd: [R(r[0], 'A')], wr: null };
  if (o === 0x2b || o === 0x2c) return { rd: [R(r[0], 'I')], wr: null };
  if (o <= 0x31) { const k: Kind = o <= 0x2e ? 'F' : o <= 0x30 ? 'D' : 'J'; return { rd: [R(r[1], k), R(r[2], k)], wr: { reg: r[0], kind: 'I', desc: 'I' } }; }
  if (o <= 0x37) { const k: Kind = o <= 0x33 ? 'E' : 'I'; return { rd: [R(r[0], k), R(r[1], k)], wr: null }; }
  if (o <= 0x3d) return { rd: [R(r[0], o <= 0x39 ? 'E' : 'I')], wr: null };
  const EK: Kind[] = ['1', '2', 'A', 'I', 'I', 'I', 'I'], ED = ['', '', '', 'Z', 'B', 'C', 'S'];
  if (o >= 0x44 && o <= 0x4a) return { rd: [R(r[1], 'A'), R(r[2], 'I')], wr: { reg: r[0], kind: EK[o - 0x44], desc: ED[o - 0x44] || undefined } };
  if (o >= 0x4b && o <= 0x51) return { rd: [R(r[1], 'A'), R(r[2], 'I'), R(r[0], EK[o - 0x4b])], wr: null };
  if (o >= 0x52 && o <= 0x58) { const f = x.field(i.idx!); return { rd: [R(r[1], 'A')], wr: { reg: r[0], kind: kindOf(f.type), desc: f.type } }; }
  if (o >= 0x59 && o <= 0x5f) { const f = x.field(i.idx!); return { rd: [R(r[1], 'A'), R(r[0], kindOf(f.type), f.type)], wr: null }; }
  if (o >= 0x60 && o <= 0x66) { const f = x.field(i.idx!); return { rd: [], wr: { reg: r[0], kind: kindOf(f.type), desc: f.type } }; }
  if (o >= 0x67 && o <= 0x6d) { const f = x.field(i.idx!); return { rd: [R(r[0], kindOf(f.type), f.type)], wr: null }; }
  if ((o >= 0x6e && o <= 0x78 && o !== 0x73) || o >= 0xfa && o <= 0xfd) {
    const params = o === 0xfa || o === 0xfb ? ['Ljava/lang/invoke/MethodHandle;', ...x.proto(i.idx2!).params] : o === 0xfc || o === 0xfd ? (x.callSite(i.idx!)[2]?.proto?.params ?? []) : (() => { const q = x.method(i.idx!); return o === 0x71 || o === 0x77 ? q.params : [q.cls, ...q.params]; })();
    const rd: Rd[] = [];
    let k = 0;
    for (const p of params) { if (k >= r.length) break; rd.push(R(r[k], kindOf(p), p)); k += p === 'J' || p === 'D' ? 2 : 1; }
    return { rd, wr: null };
  }
  if (o === 0xfe) return { rd: [], wr: { reg: r[0], kind: 'A', desc: 'Ljava/lang/invoke/MethodHandle;' } };
  if (o === 0xff) return { rd: [], wr: { reg: r[0], kind: 'A', desc: 'Ljava/lang/invoke/MethodType;' } };
  if (o >= 0x7b && o <= 0x8f) { const u = n.match(/^(?:neg|not)-(\w+)$/); const K: Record<string, Kind> = { int: 'I', long: 'J', float: 'F', double: 'D', byte: 'I', char: 'I', short: 'I' }; if (u) return { rd: [R(r[1], K[u[1]])], wr: { reg: r[0], kind: K[u[1]] } }; const c = n.match(/^(\w+)-to-(\w+)$/)!; return { rd: [R(r[1], K[c[1]])], wr: { reg: r[0], kind: K[c[2]] } }; }
  if (o >= 0x90 && o <= 0xcf) { const c = n.match(/^(\w+)-(\w+)(\/2addr)?$/)!; const k = ({ int: 'I', long: 'J', float: 'F', double: 'D' } as any)[c[2]] as Kind; const k2: Kind = k === 'J' && /^(shl|shr|ushr)$/.test(c[1]) ? 'I' : k; return c[3] ? { rd: [R(r[0], k), R(r[1], k2)], wr: { reg: r[0], kind: k } } : { rd: [R(r[1], k), R(r[2], k2)], wr: { reg: r[0], kind: k } }; }
  if (o >= 0xd0 && o <= 0xe2) return { rd: [R(r[1], 'I')], wr: { reg: r[0], kind: 'I' } };
  throw new ConvertError(`opcode ${n}`);
}

export interface MethodCode { code: Buffer; maxStack: number; maxLocals: number; ex: { start: number; end: number; handler: number; type: string }[]; lines: [number, number][]; locals: { name: string; desc: string; slot: number }[]; warnings: string[] }

/** Conversion variants, tried in turn when Vineflower stumbles on a method. */
export interface Variant { clone: 'locks' | 'all' | 'none'; nest: boolean }
export const VARIANTS: Variant[] = [{ clone: 'locks', nest: true }, { clone: 'all', nest: true }, { clone: 'none', nest: false }, { clone: 'all', nest: false }];
export function convertCode(x: Dex, c: DClass, m: DMethod, code: DCode, w: ClassWriter, env: Env, variant: Variant = VARIANTS[0]): MethodCode {
  const ins = code.insns, warnings: string[] = [], at = new Map<number, number>();
  ins.forEach((i, k) => at.set(i.pc, k));
  if (m.flags & 0x20000) {
    const isUnlock = (pc: number) => { const k = at.get(pc); return k !== undefined && ins[k].op === 0x0d && ins[k + 1]?.op === 0x1e && ins[k + 2]?.op === 0x27 && ins[k + 2].regs[0] === ins[k].regs[0]; };
    code = { ...code, tries: code.tries.map((t) => ({ ...t, handlers: t.handlers.filter((h) => !(h.type === null && isUnlock(h.addr))) })).filter((t) => t.handlers.length) };
  }
  const dbg = x.debug(m, code);
  // ---------- Blocks ----------
  const coverOf = (pc: number) => code.tries.filter((t) => pc >= t.start && pc < t.end);
  const lead = new Set<number>([0]);
  const handlerType = new Map<number, string>();
  for (const t of code.tries) { lead.add(t.start); lead.add(t.end); for (const h of t.handlers) { lead.add(h.addr); const cur = handlerType.get(h.addr), ty = h.type ?? 'Ljava/lang/Throwable;'; handlerType.set(h.addr, cur && cur !== ty ? 'Ljava/lang/Throwable;' : ty); } }
  ins.forEach((i) => {
    if (i.target !== undefined) lead.add(i.target);
    i.sw?.targets.forEach((t) => lead.add(t));
    const o = i.op, nx = i.pc + i.len;
    if ((o >= 0x27 && o <= 0x2c) || (o >= 0x32 && o <= 0x3d) || (o >= 0x0e && o <= 0x11)) lead.add(nx);
    if (THROWS(o) && coverOf(i.pc).length) lead.add(i.pc);
  });
  const starts = [...lead].filter((p) => at.has(p)).sort((a, b) => a - b);
  const blocks: Block[] = starts.map((s, id) => ({ id, start: at.get(s)!, end: id + 1 < starts.length ? at.get(starts[id + 1])! : ins.length, succ: [], preds: [], hs: [], defs: new Map(), memo: new Map(), cover: '', reach: false }));
  const byPc = new Map(starts.map((s, i) => [s, i]));
  const bl = (pc: number): number => { const b = byPc.get(pc); if (b === undefined) throw new ConvertError(`jump to ${pc}`); return b; };
  for (const b of blocks) {
    const l = ins[b.end - 1], o = l.op, cov = coverOf(ins[b.start].pc);
    b.cover = cov.map((t) => t.start).join();
    const fall = () => { if (b.end < ins.length) b.succ.push(b.id + 1); };
    if (o >= 0x28 && o <= 0x2a) b.succ.push(bl(l.target!));
    else if (o >= 0x32 && o <= 0x3d) { fall(); b.succ.push(bl(l.target!)); }
    else if (o === 0x2b || o === 0x2c) { for (const t of l.sw?.targets ?? []) b.succ.push(bl(t)); fall(); }
    else if (o === 0x27 || (o >= 0x0e && o <= 0x11)) { /* end */ } else fall();
    if (ins.slice(b.start, b.end).some((q) => THROWS(q.op))) for (const t of cov) b.hs.push(...t.handlers);
  }
  // Reachability
  { const q = [0]; blocks[0].reach = true; while (q.length) { const b = blocks[q.pop()!]; for (const s of [...b.succ, ...b.hs.map((h) => bl(h.addr))]) if (!blocks[s].reach) { blocks[s].reach = true; q.push(s); } } }
  for (const b of blocks) { if (!b.reach) continue; for (const s of new Set(b.succ)) blocks[s].preds.push({ b: b.id, entry: false }); for (const s of new Set(b.hs.map((h) => bl(h.addr)))) blocks[s].preds.push({ b: b.id, entry: true }); }
  // ---------- SSA ----------
  let nv = 0;
  const vals: Val[] = [];
  const mk = (reg: number, def: DIns | null, kind: Kind, desc?: string): Val => { const v: Val = { id: nv++, reg, def, kind, desc, uses: [], phiUse: false, parent: null }; vals.push(v); return v; };
  const params = new Map<number, Val>();
  let pr = code.regs - code.ins;
  const ptypes = [...(m.flags & 8 ? [] : [m.cls]), ...m.params];
  let slot = 0;
  for (const t of ptypes) { const v = mk(pr, null, kindOf(t), t); v.param = slot; params.set(pr, v); const z = t === 'J' || t === 'D' ? 2 : 1; pr += z; slot += z; }
  const ref = new Map<number, { rd: Rd[]; wr: Wr | null }>(), defVal = new Map<number, Val>(), rdVals = new Map<number, Val[]>();
  for (const b of blocks) {
    if (!b.reach) continue;
    for (let k = b.start; k < b.end; k++) {
      const i = ins[k], e = rw(x, m, i, ins[k - 1], { handlerType: i.op === 0x0d ? handlerType.get(i.pc) : undefined });
      ref.set(k, e);
      if (e.wr) { const v = mk(e.wr.reg, i, e.wr.kind, e.wr.desc); v.lit = e.wr.lit; defVal.set(k, v); b.defs.set(e.wr.reg, v); if (wide(e.wr.kind)) b.defs.delete(e.wr.reg + 1); }
    }
  }
  const work: { phi: Val; b: Block; reg: number }[] = [];
  const atEntry = (b0: Block, reg: number): Val => {
    const chain: Block[] = [];
    let b = b0, v: Val | undefined;
    for (;;) {
      v = b.memo.get(reg);
      if (v) break;
      if (b.id === 0 && !b.preds.length) { v = params.get(reg); if (!v) { v = mk(reg, null, '1'); v.undef = true; } b.memo.set(reg, v); break; }
      if (b.id === 0 || b.preds.length !== 1) { v = mk(reg, null, '1'); v.phi = []; b.memo.set(reg, v); work.push({ phi: v, b, reg }); break; }
      chain.push(b);
      const p = b.preds[0], pb = blocks[p.b];
      if (!p.entry) { const d = pb.defs.get(reg); if (d) { v = d; break; } }
      b = pb;
      if (chain.length > blocks.length + 2) throw new ConvertError('block cycle');
    }
    for (const q of chain) q.memo.set(reg, v!);
    return v!;
  };
  const drain = () => { while (work.length) { const { phi, b, reg } = work.pop()!; if (b.id === 0) { const p = params.get(reg); if (p) { phi.phi!.push(p); p.phiUse = true; } } for (const p of b.preds) { const pb = blocks[p.b]; const v = (!p.entry && pb.defs.get(reg)) || atEntry(pb, reg); if (v !== phi) { phi.phi!.push(v); v.phiUse = true; } } } };
  for (const b of blocks) {
    if (!b.reach) continue;
    const loc = new Map<number, Val>();
    for (let k = b.start; k < b.end; k++) {
      const e = ref.get(k)!;
      const vs = e.rd.map((r) => { const v = loc.get(r.reg) ?? atEntry(b, r.reg); v.uses.push({ ins: k, kind: r.kind }); return v; });
      drain();
      rdVals.set(k, vs);
      if (e.wr) { loc.set(e.wr.reg, defVal.get(k)!); if (wide(e.wr.kind)) loc.delete(e.wr.reg + 1); }
    }
  }
  // ---------- Webs (variables) ----------
  const root = (v: Val): Val => { let r = v; while (r.parent) r = r.parent; while (v.parent) { const n: Val = v.parent; v.parent = r; v = n; } return r; };
  // Trivial phis: a single distinct operand (other than itself) → alias
  for (const v of vals) if (v.phi) for (const p of v.phi) { if (p.undef) continue; const a = root(v), b = root(p); if (a !== b) { if (b.param !== undefined) a.parent = b; else b.parent = a; } }
  const members = new Map<Val, Val[]>();
  for (const v of vals) { const r = root(v); const l = members.get(r); if (l) l.push(v); else members.set(r, [v]); }
  for (const [r, l] of members) { const p = l.find((v) => v.param !== undefined); if (p && r.param === undefined) r.param = p.param; }
  // ---------- Types ----------
  interface TC { p: TC | null; k: Set<Kind>; desc: Set<string>; elem: { tc: TC; kind: Kind }[]; cat: 1 | 2 }
  const tcOf = new Map<Val, TC>();
  const tc = (v: Val): TC => { const r = root(v); let t = tcOf.get(r); if (!t) { t = { p: null, k: new Set(), desc: new Set(), elem: [], cat: 1 }; tcOf.set(r, t); } while (t.p) t = t.p; return t; };
  const unify = (a: TC, b: TC) => { while (a.p) a = a.p; while (b.p) b = b.p; if (a === b) return; b.p = a; for (const k of b.k) a.k.add(k); for (const d of b.desc) a.desc.add(d); a.elem.push(...b.elem); };
  const isRemat = (v: Val) => v.lit !== undefined && !v.phiUse && members.get(root(v))!.length === 1;
  for (const v of vals) { if (v.undef) continue; const t = tc(v); if (!isRemat(v)) { if (v.kind !== '1' && v.kind !== '2') t.k.add(v.kind); if (v.kind === '2') t.cat = 2; } if (v.desc) t.desc.add(v.desc); }
  const eq: [TC, TC][] = [];
  for (const b of blocks) {
    if (!b.reach) continue;
    for (let k = b.start; k < b.end; k++) {
      const i = ins[k], e = ref.get(k)!, vs = rdVals.get(k)!;
      e.rd.forEach((r, q) => { const v = vs[q]; if (isRemat(v)) return; const t = tc(v); if (r.kind === 'I' || r.kind === 'F' || r.kind === 'J' || r.kind === 'D' || r.kind === 'A') t.k.add(r.kind); if (r.kind === '2') t.cat = 2; if (r.desc && (i.op < 0x6e || i.op > 0x78)) t.desc.add(r.desc); });
      if (e.wr?.same !== undefined && !isRemat(vs[0])) unify(tc(defVal.get(k)!), tc(vs[0]));
      if (i.op === 0x32 || i.op === 0x33) { if (!isRemat(vs[0]) && !isRemat(vs[1])) eq.push([tc(vs[0]), tc(vs[1])]); }
      if (i.op === 0x44 || i.op === 0x45 || i.op === 0x46) tc(vs[0]).elem.push({ tc: tc(defVal.get(k)!), kind: ref.get(k)!.wr!.kind });
      if ((i.op === 0x4b || i.op === 0x4c || i.op === 0x4d) && !isRemat(vs[2])) tc(vs[0]).elem.push({ tc: tc(vs[2]), kind: e.rd[2].kind });
    }
  }
  const top = (t: TC): TC => { while (t.p) t = t.p; return t; };
  for (let it = 0; it < 8; it++) {
    let ch = false;
    const seen = new Set<TC>();
    for (const t0 of tcOf.values()) {
      const t = top(t0);
      if (seen.has(t)) continue;
      seen.add(t);
      const arr = [...t.desc].filter((d) => d[0] === '[');
      for (const el of t.elem) { const e = top(el.tc); if (arr.length) { const d = arr[0].slice(1), k = kindOf(d); if (!e.k.has(k) && (el.kind === '1' ? k === 'I' || k === 'F' : el.kind === '2' ? k === 'J' || k === 'D' : k === 'A')) { e.k.add(k); ch = true; } if (d[0] === '[' && !e.desc.has(d)) { e.desc.add(d); ch = true; } } else { for (const p of ['I', 'F', 'J', 'D'] as Kind[]) if (e.k.has(p) && el.kind !== 'A') { const d = '[' + p; if (!t.desc.has(d)) { t.desc.add(d); ch = true; } } } }
    }
    for (const [a, b] of eq) { const A = top(a), B = top(b); if (A.k.has('A') && !B.k.size) { B.k.add('A'); ch = true; } if (B.k.has('A') && !A.k.size) { A.k.add('A'); ch = true; } if ((A.k.has('I')) && !B.k.size) { B.k.add('I'); ch = true; } if (B.k.has('I') && !A.k.size) { A.k.add('I'); ch = true; } }
    if (!ch) break;
  }
  const kindV = (v: Val): Kind => { const t = tc(v); if (t.k.has('A')) return 'A'; if (t.k.has('D')) return 'D'; if (t.k.has('J')) return 'J'; if (t.k.has('F') && !t.k.has('I')) return 'F'; if (t.k.has('I')) return 'I'; return t.cat === 2 || v.kind === '2' ? 'J' : 'I'; };
  const arrKind = (v: Val): string | undefined => [...tc(v).desc].find((d) => d[0] === '[');
  // ---------- Slots ----------
  const slots = new Map<Val, number>();
  let nslot = slot;
  const slotOf = (v: Val): number => { const r = root(v); let s = slots.get(r); if (s === undefined) { if (r.param !== undefined) s = r.param; else { s = nslot; nslot += wide(kindV(v)) ? 2 : 1; } slots.set(r, s); } return s; };
  // Names from the debug information
  const names = new Map<Val, { name: string; desc: string }>();
  const named = new Set<Val>();
  const dl = (reg: number, pc: number) => dbg.locals.find((l) => l.reg === reg && pc >= l.start && pc < l.end && l.name);
  if (dbg.locals.length) for (const [k, vs] of rdVals) { const e = ref.get(k)!; e.rd.forEach((r, q) => { const l = dl(r.reg, ins[k].pc); if (l && l.type) { const rt = root(vs[q]); if (!names.has(rt)) names.set(rt, { name: l.name, desc: l.type }); } }); }
  if (dbg.locals.length) for (const [k, v] of defVal) { const i = ins[k]; const l = dbg.locals.find((q) => q.reg === v.reg && q.start === i.pc + i.len && q.name); if (l && l.type) { if (!names.has(root(v))) names.set(root(v), { name: l.name, desc: l.type }); named.add(v); } }
  // ---------- Emission ----------
  const out: Item[] = [];
  let maxStack = 2;
  const push = (f: Item[]) => out.push(...f);
  const B = (...b: number[]): Item => ({ k: 'b', b });
  const varop = (base: number, s: number): Item => (s < 256 ? B(base, s) : B(0xc4, base, s >> 8, s & 255));
  const LOAD: Record<string, number> = { I: 0x15, J: 0x16, F: 0x17, D: 0x18, A: 0x19 }, STORE: Record<string, number> = { I: 0x36, J: 0x37, F: 0x38, D: 0x39, A: 0x3a };
  const u2 = (v: number) => [v >> 8, v & 255];
  const constItems = (k: Kind, lit: bigint): Item[] => {
    const v = Number(lit);
    if (k === 'A') return [B(OP.aconst_null)];
    if (k === 'F') { const bits = Number(BigInt.asIntN(32, lit)); if (bits === 0) return [B(OP.fconst_0)]; if (bits === 0x3f800000) return [B(OP.fconst_1)]; if (bits === 0x40000000) return [B(OP.fconst_2)]; return [B(OP.ldc_w, ...u2(w.float(bits)))]; }
    if (k === 'J') { if (lit === 0n) return [B(OP.lconst_0)]; if (lit === 1n) return [B(OP.lconst_1)]; return [B(OP.ldc2_w, ...u2(w.long(lit)))]; }
    if (k === 'D') { if (lit === 0n) return [B(OP.dconst_0)]; if (lit === 0x3ff0000000000000n) return [B(OP.dconst_1)]; return [B(OP.ldc2_w, ...u2(w.double(lit)))]; }
    if (v >= -1 && v <= 5) return [B(3 + v)];
    if (v >= -128 && v <= 127) return [B(OP.bipush, v & 255)];
    if (v >= -32768 && v <= 32767) return [B(OP.sipush, ...u2(v & 0xffff))];
    return [B(OP.ldc_w, ...u2(w.int(v | 0)))];
  };
  const size = (k: Kind) => (wide(k) ? 2 : 1);
  let pend: Frag[] = [], ord = 0;
  const pendOf = new Map<Val, Frag>();
  const useMax = (f: Frag, extra = 0) => { if (f.max + extra > maxStack) maxStack = f.max + extra; };
  const store = (f: Frag) => { const v = f.val!; useMax(f); push(f.items); const k = kindV(v); killReads(v, f); push([varop(STORE[k], slotOf(v))]); };
  /** The pending expressions that read the variable v must be evaluated before it is modified. */
  function killReads(v: Val, except?: Frag) { const r = root(v); for (;;) { const i = pend.findIndex((q) => q !== except && q.reads.has(r)); if (i < 0) return; flush(i + 1); } }
  function flush(n = pend.length) { for (let i = 0; i < n; i++) { const f = pend.shift()!; if (f.val) { pendOf.delete(f.val); store(f); } } }
  /** Evaluates the operands in order, folding those that are pending when the order is preserved. */
  const operands = (list: { v: Val; kind: Kind }[]): { items: Item[]; max: number; impure: boolean; reads: Set<Val> } => {
    // Final pending sequences consumable in order
    const want = list.map(({ v }) => pendOf.get(v)).filter((f): f is Frag => !!f);
    if (want.length) {
      // The order of the consumed impure fragments must be that of their definition, and nothing impure left unconsumed may follow or separate them.
      const set = new Set(want);
      const firstIdx = Math.min(...want.filter((f) => f.impure).map((f) => pend.indexOf(f)), pend.length);
      let ok = true, last = -1;
      for (const f of want) if (f.impure) { const ix = pend.indexOf(f); if (ix < last) ok = false; last = ix; }
      if (ok) for (let i = firstIdx; i < pend.length; i++) if (!set.has(pend[i]) && pend[i].impure) { ok = false; break; }
      // An operand read from a variable before a consumed impure fragment stays valid: variables only change through flush.
      if (!ok) flush();
      else if (firstIdx > 0 && firstIdx < pend.length) { const im = pend.slice(0, firstIdx).some((f) => f.impure && !set.has(f)); if (im) { let n = 0; for (let i = 0; i < firstIdx; i++) if (pend[i].impure && !set.has(pend[i])) n = i + 1; const keep = pend.slice(0, n).filter((f) => set.has(f)); if (keep.length) flush(); else flush(n); } }
    }
    const items: Item[] = [];
    let depth = 0, max = 0, impure = false;
    const reads = new Set<Val>();
    for (const { v, kind } of list) {
      const f = pendOf.get(v);
      const k: Kind = kind === 'E' || kind === '1' || kind === '2' ? (isRemat(v) ? (kind === '2' ? 'J' : 'I') : kindV(v)) : kind;
      if (f) { pendOf.delete(v); pend.splice(pend.indexOf(f), 1); items.push(...f.items); max = Math.max(max, depth + f.max); impure ||= f.impure; for (const r of f.reads) reads.add(r); }
      else if (isRemat(v)) { items.push(...constItems(k, v.lit!)); max = Math.max(max, depth + size(k)); }
      else if (v.undef) { items.push(...constItems(k, 0n)); max = Math.max(max, depth + size(k)); warnings.push('uninitialized register'); }
      else { const kv = kindV(v); items.push(varop(LOAD[kv], slotOf(v))); reads.add(root(v)); max = Math.max(max, depth + size(kv)); if (kv !== k && !(kind === 'E' || kind === '1' || kind === '2')) { if (k === 'A' && kv === 'I') { items.pop(); items.push(B(OP.aconst_null)); warnings.push('ambiguous register type'); } else if (k === 'F' && kv === 'I') items.push(B(OP.invokestatic, ...u2(w.method('java/lang/Float', 'intBitsToFloat', '(I)F', false)))); else if (k === 'I' && kv === 'F') items.push(B(OP.invokestatic, ...u2(w.method('java/lang/Float', 'floatToRawIntBits', '(F)I', false)))); else if (k === 'D' && kv === 'J') items.push(B(OP.invokestatic, ...u2(w.method('java/lang/Double', 'longBitsToDouble', '(J)D', false)))); else if (k === 'J' && kv === 'D') items.push(B(OP.invokestatic, ...u2(w.method('java/lang/Double', 'doubleToRawLongBits', '(D)J', false)))); } }
      depth += size(k);
    }
    return { items, max: Math.max(max, depth), impure, reads };
  };
  const stmt = (o: { items: Item[]; max: number }, ...tail: Item[]) => { flush(); if (o.max + 2 > maxStack) maxStack = o.max + 2; push(o.items); push(tail); };
  /** Result of an instruction: put pending, stored, or discarded. */
  const result = (v: Val, o: { items: Item[]; max: number; impure: boolean; reads: Set<Val> }, extra: Item[], selfImpure: boolean, region: number, uses = v.uses.length) => {
    const f: Frag = { items: [...o.items, ...extra], max: Math.max(o.max, size(kindV(v))) + 2, size: size(kindV(v)), impure: o.impure || selfImpure, reads: o.reads, val: v, order: ord++ };
    const web = members.get(root(v))!;
    if (!uses && web.length === 1) { if (f.impure) { flush(); useMax(f); push(f.items); push([B(f.size === 2 ? OP.pop2 : OP.pop)]); } return; }
    if (web.length === 1 && uses === 1 && !v.phiUse && !named.has(v) && regionOf.get(v.uses.length ? v.uses[v.uses.length - 1].ins : -1) === region) { pend.push(f); pendOf.set(v, f); return; }
    if (f.impure) flush();
    killReads(v, f);
    useMax(f);
    push(f.items);
    push([varop(STORE[kindV(v)], slotOf(v))]);
  };
  // Linear regions
  const regionOf = new Map<number, number>();
  const regionStart = new Set<number>();
  let rg = -1;
  for (const b of blocks) {
    if (!b.reach) { regionStart.add(b.id); rg++; continue; }
    const prev = b.id ? blocks[b.id - 1] : null;
    const cont = prev && prev.reach && b.preds.length === 1 && b.preds[0].b === prev.id && !b.preds[0].entry && prev.succ.length === 1 && prev.cover === b.cover;
    if (!cont) { rg++; regionStart.add(b.id); }
    for (let k = b.start; k < b.end; k++) regionOf.set(k, rg);
  }
  // new-instance: postponed until the constructor call
  const lateNew = new Map<Val, number>(), initOf = new Map<number, Val>();
  for (const [k, vs] of rdVals) {
    const i = ins[k];
    if ((i.op !== 0x70 && i.op !== 0x76) || !vs.length) continue;
    const q = x.method(i.idx!), v = vs[0];
    if (q.name !== '<init>' || v.def?.op !== 0x22) continue;
    if (v.uses.filter((u) => { const j = ins[u.ins]; return (j.op === 0x70 || j.op === 0x76) && x.method(j.idx!).name === '<init>' && rdVals.get(u.ins)![0] === v; }).length !== 1) continue;
    if (v.uses.some((u) => u.ins < k) || members.get(root(v))!.some((z) => z.phi && z.phi.includes(v) && false)) continue;
    if (vs.slice(1).includes(v)) continue;
    lateNew.set(v, k); initOf.set(k, v);
  }
  const AL: Record<number, number> = { 0x46: OP.aaload, 0x47: OP.baload, 0x48: OP.baload, 0x49: OP.caload, 0x4a: OP.saload }, AS: Record<number, number> = { 0x4d: OP.aastore, 0x4e: OP.bastore, 0x4f: OP.bastore, 0x50: OP.castore, 0x51: OP.sastore };
  const NT: Record<string, number> = { Z: 4, C: 5, F: 6, D: 7, B: 8, S: 9, I: 10, J: 11 };
  const newArray = (t: string): Item => { const el = t.slice(1); return NT[el] ? B(OP.newarray, NT[el]) : B(OP.anewarray, ...u2(w.cls(intern(el)))); };
  const stubs: { pc: number; type: string | null }[] = [];
  const direct = new Set<number>();
  for (const t of code.tries) for (const h of t.handlers) { const b = blocks[bl(h.addr)]; if (b.reach && ins[b.start].op !== 0x0d && b.preds.every((p) => p.entry) && b.id !== 0) direct.add(b.id); }
  const entryOf = (h: number): number => { const k = at.get(h); if (k !== undefined && (ins[k].op === 0x0d || direct.has(bl(h)))) return h; if (!stubs.some((s) => s.pc === h)) stubs.push({ pc: h, type: null }); return -1 - h; };
  const emit = (b: Block, clone: boolean) => {
    if (regionStart.has(b.id)) flush();
    if (!b.reach) return;
    if (!clone) out.push({ k: 'l', pc: ins[b.start].pc });
    if (direct.has(b.id)) { push([varop(STORE.A, nslot++)]); }
    for (let k = b.start; k < b.end; k++) {
      const i = ins[k], o = i.op, e = ref.get(k)!, vs = rdVals.get(k)!, dv = defVal.get(k), region = regionOf.get(k)!;
      const ops = (list = e.rd.map((r, q) => ({ v: vs[q], kind: r.kind }))) => operands(list);
      const jump = (op: number, pc: number): Item => ({ k: 'j', op, to: pc });
      const name = i.name;
      if (!clone && dbg.lines.has(i.pc)) out.push({ k: 'l', pc: -2 - i.pc });
      if (o === 0) continue;
      if (o <= 0x09) { // move
        const v = vs[0];
        if (dv!.uses.length === 0 && !dv!.phiUse && members.get(root(dv!))!.length === 1) continue;
        result(dv!, ops(), [], false, region); void v; continue;
      }
      if (o <= 0x0c) { continue; } // move-result handled with the call
      if (o === 0x0d) { flush(); if (!dv!.uses.length && !dv!.phiUse && members.get(root(dv!))!.length === 1) push([B(OP.pop)]); else push([varop(STORE.A, slotOf(dv!))]); continue; }
      if (o === 0x0e) { stmt({ items: [], max: 0 }, B(OP.return)); continue; }
      if (o <= 0x11) { const kk = kindOf(m.ret); const f = ops(); stmt(f, B(({ I: OP.ireturn, J: OP.lreturn, F: OP.freturn, D: OP.dreturn, A: OP.areturn } as any)[kk])); continue; }
      if (o <= 0x19) { if (isRemat(dv!)) continue; const kk = kindV(dv!); result(dv!, { items: constItems(kk, i.lit!), max: 2, impure: false, reads: new Set() }, [], false, region); continue; }
      if (o === 0x1a || o === 0x1b) { const s = x.str(i.idx!); let it: Item; try { it = B(OP.ldc_w, ...u2(w.str(s))); } catch { it = B(OP.ldc_w, ...u2(w.str(s.slice(0, 20000)))); warnings.push('string truncated (format limit)'); } result(dv!, { items: [it], max: 1, impure: false, reads: new Set() }, [], false, region); continue; }
      if (o === 0x1c) { const t = x.type(i.idx!); const prim = ({ I: 'Integer', J: 'Long', Z: 'Boolean', B: 'Byte', C: 'Character', S: 'Short', F: 'Float', D: 'Double', V: 'Void' } as any)[t]; result(dv!, { items: [prim ? B(OP.getstatic, ...u2(w.field(`java/lang/${prim}`, 'TYPE', 'Ljava/lang/Class;'))) : B(OP.ldc_w, ...u2(w.cls(intern(t))))], max: 1, impure: false, reads: new Set() }, [], false, region); continue; }
      if ((o === 0x1d || o === 0x1e) && m.flags & 0x20000) continue;
      if (o === 0x1d || o === 0x1e) { stmt(ops(), B(o === 0x1d ? OP.monitorenter : OP.monitorexit)); continue; }
      if (o === 0x1f) { result(dv!, ops(), [B(OP.checkcast, ...u2(w.cls(intern(x.type(i.idx!)))))], true, region); continue; }
      if (o === 0x20) { result(dv!, ops(), [B(OP.instanceof, ...u2(w.cls(intern(x.type(i.idx!)))))], false, region); continue; }
      if (o === 0x21) { result(dv!, ops(), [B(OP.arraylength)], true, region); continue; }
      if (o === 0x22) { if (lateNew.has(dv!)) continue; result(dv!, { items: [B(OP.new, ...u2(w.cls(intern(x.type(i.idx!)))))], max: 1, impure: true, reads: new Set() }, [], true, region, 2); continue; }
      if (o === 0x23) { result(dv!, ops(), [newArray(x.type(i.idx!))], true, region); continue; }
      if (o === 0x24 || o === 0x25) {
        const t = x.type(i.idx!), el = t.slice(1), st = el === 'I' ? OP.iastore : el === 'F' ? OP.fastore : el === 'J' ? OP.lastore : el === 'D' ? OP.dastore : kindOf(el) === 'A' ? OP.aastore : el === 'C' ? OP.castore : el === 'S' ? OP.sastore : OP.bastore;
        flush();
        const items: Item[] = [...constItems('I', BigInt(vs.length)), newArray(t)];
        vs.forEach((v, q) => { items.push(B(OP.dup), ...constItems('I', BigInt(q)), ...operands([{ v, kind: e.rd[q].kind }]).items, B(st)); });
        const nx = ins[k + 1], rv = nx && nx.op === 0x0c ? defVal.get(k + 1) : undefined;
        if (rv) result(rv, { items, max: 8, impure: true, reads: new Set(vs.map(root)) }, [], true, region); else { maxStack = Math.max(maxStack, 8); push(items); push([B(OP.pop)]); }
        continue;
      }
      if (o === 0x26) {
        const a = i.arr, t = arrKind(vs[0]);
        flush();
        if (!a) { warnings.push('array data missing'); continue; }
        const el = t?.slice(1) ?? ({ 1: 'B', 2: 'S', 4: 'I', 8: 'J' } as any)[a.width];
        const st = ({ Z: OP.bastore, B: OP.bastore, C: OP.castore, S: OP.sastore, I: OP.iastore, F: OP.fastore, J: OP.lastore, D: OP.dastore } as any)[el] ?? OP.iastore;
        if (a.n > 1500) {
          // Pseudo-call revelix.DexArray.fill(array, byteOffset, "hex"): one call per 30,000 bytes (constant strings are limited to 65,535 bytes), so no byte is dropped.
          maxStack = Math.max(maxStack, 3); const h = a.data.toString('hex');
          for (let off = 0; off < h.length; off += 60000) push([...operands([{ v: vs[0], kind: 'A' }]).items, ...constItems('I', BigInt(off / 2)), B(OP.ldc_w, ...u2(w.str(h.slice(off, off + 60000)))), B(OP.invokestatic, ...u2(w.method('revelix/DexArray', 'fill', '(Ljava/lang/Object;ILjava/lang/String;)V', false)))]);
          continue;
        }
        maxStack = Math.max(maxStack, 6);
        for (let q = 0; q < a.n && (q + 1) * a.width <= a.data.length; q++) {
          const p = q * a.width, v = a.width === 1 ? BigInt(a.data.readInt8(p)) : a.width === 2 ? BigInt(el === 'C' ? a.data.readUInt16LE(p) : a.data.readInt16LE(p)) : a.width === 4 ? BigInt(a.data.readInt32LE(p)) : a.data.readBigInt64LE(p);
          push([...operands([{ v: vs[0], kind: 'A' }]).items, ...constItems('I', BigInt(q)), ...constItems(kindOf(el), v), B(st)]);
        }
        continue;
      }
      if (o === 0x27) { stmt(ops(), B(OP.athrow)); continue; }
      if (o <= 0x2a) { flush(); push([jump(OP.goto, i.target!)]); continue; }
      if (o <= 0x2c) { const f = ops(); stmt(f); const def = b.end < ins.length ? ins[b.end].pc : ins[0].pc; if (!i.sw || !i.sw.keys.length) { push([B(OP.pop)]); push([jump(OP.goto, def)]); } else push([{ k: 'sw', keys: i.sw.keys, targets: i.sw.targets, def }]); continue; }
      if (o <= 0x31) { result(dv!, ops(), [B([OP.fcmpl, OP.fcmpg, OP.dcmpl, OP.dcmpg, OP.lcmp][o - 0x2d])], false, region); continue; }
      if (o <= 0x3d) {
        const two = o <= 0x37, c2 = two ? o - 0x32 : o - 0x38;
        let isRef = false;
        if (c2 < 2) { const nr = vs.filter((v) => !isRemat(v)); isRef = nr.length ? nr.some((v) => kindV(v) === 'A') : false; }
        const f = operands(e.rd.map((r, q) => ({ v: vs[q], kind: isRef ? 'A' : r.kind === 'E' ? 'I' : r.kind })));
        const bop = isRef ? (two ? [OP.if_acmpeq, OP.if_acmpne][c2] : [OP.ifnull, OP.ifnonnull][c2]) : two ? OP.if_icmpeq + [0, 1, 2, 3, 4, 5][c2] : OP.ifeq + c2;
        stmt(f, jump(bop, i.target!));
        continue;
      }
      if (o >= 0x44 && o <= 0x4a) { const kk = kindV(dv!); const op = o === 0x44 ? (kk === 'F' ? OP.faload : OP.iaload) : o === 0x45 ? (kk === 'D' ? OP.daload : OP.laload) : AL[o]; result(dv!, ops(), [B(op)], true, region); continue; }
      if (o >= 0x4b && o <= 0x51) {
        const at0 = arrKind(vs[0]), kv: Kind = o === 0x4b ? (at0 === '[F' ? 'F' : at0 === '[I' ? 'I' : isRemat(vs[2]) ? 'I' : kindV(vs[2])) : o === 0x4c ? (at0 === '[D' ? 'D' : at0 === '[J' ? 'J' : isRemat(vs[2]) ? 'J' : kindV(vs[2])) : o === 0x4d ? 'A' : 'I';
        const f = operands([{ v: vs[0], kind: 'A' }, { v: vs[1], kind: 'I' }, { v: vs[2], kind: kv }]);
        stmt(f, B(o === 0x4b ? (kv === 'F' ? OP.fastore : OP.iastore) : o === 0x4c ? (kv === 'D' ? OP.dastore : OP.lastore) : AS[o]));
        continue;
      }
      if (o >= 0x52 && o <= 0x6d) {
        const f = x.field(i.idx!), fr = u2(w.field(intern(f.cls), f.name, f.type)), g = o <= 0x58, p = o <= 0x5f, sg = o <= 0x66;
        if (g) result(dv!, ops(), [B(OP.getfield, ...fr)], true, region);
        else if (p) stmt(ops(), B(OP.putfield, ...fr));
        else if (sg) result(dv!, { items: [B(OP.getstatic, ...fr)], max: 2, impure: true, reads: new Set() }, [], true, region);
        else stmt(ops(), B(OP.putstatic, ...fr));
        continue;
      }
      if ((o >= 0x6e && o <= 0x78) || (o >= 0xfa && o <= 0xfd)) {
        let call: Item, ret: string;
        const late = initOf.get(k);
        if (o === 0xfc || o === 0xfd) {
          const cs = x.callSite(i.idx!), h = cs[0]?.handle, nm = String(cs[1]), pr2 = cs[2]?.proto;
          if (!h || !pr2) throw new ConvertError('unreadable invoke-custom');
          const hk = (z: any): number => { const R = z.ref, K = z.kind; if (K < 4) return w.handle([4, 2, 3, 1][K] ?? 1, w.field(intern(R.cls), R.name, R.type)); const itf = K === 8 || env.isInterface(R.cls) === true; return w.handle([0, 0, 0, 0, 6, 5, 8, 7, 9][K], w.method(intern(R.cls), R.name, R.desc, itf)); };
          const args = cs.slice(3).map((a: any): number => (typeof a === 'string' ? w.str(a) : typeof a === 'number' ? w.int(a) : typeof a === 'bigint' ? w.long(a) : a?.handle ? hk(a.handle) : a?.proto ? w.mtype(a.proto.desc) : a?.type ? w.cls(intern(a.type)) : a?.float !== undefined ? w.float(a.bits) : a?.double !== undefined ? w.double(BigInt.asIntN(64, a.bits)) : w.str(String(a))));
          call = B(OP.invokedynamic, ...u2(w.indy(w.bootstrap(hk(h), args), nm, pr2.desc)), 0, 0); ret = pr2.ret;
        } else {
          const q = x.method(i.idx!), base = o > 0x72 && o < 0xfa ? o - 6 : o, desc = o >= 0xfa ? x.proto(i.idx2!).desc : q.desc;
          ret = o >= 0xfa ? x.proto(i.idx2!).ret : q.ret;
          const cn = q.cls[0] === '[' ? (q.name === 'clone' ? q.cls : 'java/lang/Object') : intern(q.cls);
          if (base === 0x72) { let n = 1; for (const p of q.params) n += p === 'J' || p === 'D' ? 2 : 1; call = B(OP.invokeinterface, ...u2(w.method(cn, q.name, desc, true)), n, 0); }
          else { const itf = env.isInterface(q.cls) === true; call = B(base === 0x71 ? OP.invokestatic : base === 0x70 || base === 0x6f ? OP.invokespecial : OP.invokevirtual, ...u2(w.method(cn, q.name, desc, itf && base !== 0x6e))); }
          if (late) {
            const args = e.rd.slice(1).map((r, z) => ({ v: vs[z + 1], kind: r.kind }));
            const f = operands(args), cls = u2(w.cls(intern(x.type(late.def!.idx!))));
            result(late, { items: [B(OP.new, ...cls), B(OP.dup), ...f.items, call], max: f.max + 2, impure: true, reads: f.reads }, [], true, region, late.uses.length - 1);
            continue;
          }
        }
        const f = ops(), nx = ins[k + 1], rv = nx && nx.op >= 0x0a && nx.op <= 0x0c && regionOf.get(k + 1) !== undefined ? defVal.get(k + 1) : undefined;
        if (rv) { const same = regionOf.get(k + 1) === region; if (!same) { flush(); } result(rv, f, [call], true, same ? region : -2); }
        else stmt(f, call, ...(ret === 'V' ? [] : [B(ret === 'J' || ret === 'D' ? OP.pop2 : OP.pop)]));
        continue;
      }
      if (o === 0xfe || o === 0xff) { let idx: number; if (o === 0xff) idx = w.mtype(x.proto(i.idx!).desc); else { const h = x.handle(i.idx!); idx = h.kind < 4 ? w.handle([4, 2, 3, 1][h.kind], w.field(intern(h.ref.cls), h.ref.name, h.ref.type)) : w.handle([0, 0, 0, 0, 6, 5, 8, 7, 9][h.kind], w.method(intern(h.ref.cls), h.ref.name, h.ref.desc, h.kind === 8)); } result(dv!, { items: [B(OP.ldc_w, ...u2(idx))], max: 1, impure: false, reads: new Set() }, [], false, region); continue; }
      if (o >= 0x7b && o <= 0x8f) {
        const T: Record<string, Item[]> = { 'neg-int': [B(OP.ineg)], 'not-int': [B(OP.iconst_m1), B(OP.ixor)], 'neg-long': [B(OP.lneg)], 'not-long': [B(OP.ldc2_w, ...u2(w.long(-1n))), B(OP.lxor)], 'neg-float': [B(OP.fneg)], 'neg-double': [B(OP.dneg)] };
        const L: Record<string, string> = { int: 'i', long: 'l', float: 'f', double: 'd', byte: 'b', char: 'c', short: 's' };
        const cv = name.match(/^(\w+)-to-(\w+)$/);
        result(dv!, ops(), T[name] ?? [B(OP[`${L[cv![1]]}2${L[cv![2]]}`])], false, region);
        continue;
      }
      if (o >= 0x90 && o <= 0xcf) { const cv = name.match(/^(\w+)-(\w+?)(\/2addr)?$/)!; const pre = ({ int: 'i', long: 'l', float: 'f', double: 'd' } as any)[cv[2]]; result(dv!, ops(), [B(OP[pre + cv[1]])], /^(div|rem)/.test(cv[1]) && (pre === 'i' || pre === 'l'), region); continue; }
      if (o >= 0xd0 && o <= 0xe2) {
        const cv = name.match(/^(\w+)-int/)!;
        if (cv[1] === 'add' && root(vs[0]) === root(dv!) && !isRemat(vs[0]) && !pendOf.has(vs[0]) && i.lit! >= -32768n && i.lit! <= 32767n && kindV(dv!) === 'I') { killReads(dv!); const s = slotOf(dv!), l = Number(i.lit); push([s < 256 && l >= -128 && l <= 127 ? B(OP.iinc, s, l & 255) : B(0xc4, OP.iinc, ...u2(s), ...u2(l & 0xffff))]); continue; }
        const f = ops();
        if (cv[1] === 'rsub') result(dv!, { ...f, items: [...constItems('I', i.lit!), ...f.items], max: f.max + 1 }, [B(OP.isub)], false, region);
        else if (cv[1] === 'add' && i.lit! < 0n && i.lit! !== -32768n) result(dv!, f, [...constItems('I', -i.lit!), B(OP.isub)], false, region);
        else result(dv!, f, [...constItems('I', i.lit!), B(OP['i' + cv[1]])], /^(div|rem)/.test(cv[1]), region);
        continue;
      }
      throw new ConvertError(`opcode ${name}`);
    }
    // End of region: implicit jump to the next (contiguous) block, so nothing to emit.
    const nextB = blocks[b.id + 1];
    if (!nextB || regionStart.has(nextB.id)) flush();
    const l = ins[b.end - 1];
    if (b.succ.length && !(l.op >= 0x27 && l.op <= 0x2c) && !(l.op >= 0x0e && l.op <= 0x11) && b.end < ins.length && !blocks[b.id + 1]?.reach) push([{ k: 'j', op: OP.goto, to: ins[b.end].pc }]);
  };
  for (const b of blocks) emit(b, false);
  flush();
  // ---------- Exception table ----------
  type Ex = { start: number; end: number; type: string | null; addr: number; rank: number };
  const live = code.tries.map((t) => ({ ...t, handlers: t.handlers.filter((h) => blocks[bl(h.addr)].reach) })).filter((t) => t.handlers.length).sort((p, q) => p.start - q.start);
  // DEX flattens nested try blocks; the nesting is restored when it changes nothing in the behavior:
  // the interval between two ranges of the same handler throws nothing, or everything there is already caught.
  const quiet = (p: number, q: number) => { for (let k = 0; k < ins.length; k++) { const i = ins[k]; if (i.pc < p) continue; if (i.pc >= q) break; if (THROWS(i.op) && !live.some((t) => i.pc >= t.start && i.pc < t.end && t.handlers.some((h) => h.type === null || h.type === 'Ljava/lang/Throwable;'))) return false; } return true; };
  const nest = (): Ex[] => {
    const r: Ex[] = [];
    for (const t of live) t.handlers.forEach((h, rank) => {
      const p = r.findLast((q) => q.addr === h.addr && q.type === h.type);
      // Never enclose the handler itself nor a range located on the other side of it
      if (p && (p.end === t.start || (p.end < t.start && !(h.addr >= p.end && h.addr < t.start) && quiet(p.end, t.start)))) { p.end = t.end; p.rank = Math.max(p.rank, rank); } else r.push({ start: t.start, end: t.end, type: h.type, addr: h.addr, rank });
    });
    for (const e of r) {
      let end = e.end;
      for (let k = at.get(e.end) ?? ins.length; k < ins.length; k++) {
        const i = ins[k];
        if (i.pc === e.addr || ins[k].op === 0x0d) break;
        if (THROWS(i.op) && !live.some((t) => i.pc >= t.start && i.pc < t.end && t.handlers.some((h) => h.type === null || h.type === 'Ljava/lang/Throwable;'))) break;
        if (i.target !== undefined && i.target > e.start && i.target < e.end) end = i.pc + i.len;
        if ((i.op >= 0x0e && i.op <= 0x11) || (i.op >= 0x27 && i.op <= 0x2a && !(i.target !== undefined && i.target > e.start && i.target < e.end))) break;
      }
      e.end = end;
    }
    return r.sort((p, q) => (p.end - p.start) - (q.end - q.start) || p.rank - q.rank || p.start - q.start);
  };
  const flat = (): Ex[] => { const r: Ex[] = []; for (const t of live) t.handlers.forEach((h, rank) => { const p = r.find((q) => q.addr === h.addr && q.type === h.type && q.end === t.start); if (p) p.end = t.end; else r.push({ start: t.start, end: t.end, type: h.type, addr: h.addr, rank }); }); return r.sort((p, q) => p.rank - q.rank || p.start - q.start); };
  /** Effective sequence of handlers for an instruction. */
  const eff = (l: { type: string | null; addr: number }[]) => { const o: string[] = [], seen = new Set<string>(); for (const h of l) { const k = h.type ?? '*'; if (seen.has(k)) continue; seen.add(k); o.push(k + '@' + h.addr); if (h.type === null || h.type === 'Ljava/lang/Throwable;') break; } return o.join(); };
  const same = (l: Ex[]) => ins.every((i) => !THROWS(i.op) || i.op === 0x1e || !regionOf.has(at.get(i.pc)!) || eff(live.find((t) => i.pc >= t.start && i.pc < t.end)?.handlers ?? []) === eff(l.filter((e) => i.pc >= e.start && i.pc < e.end)));
  let exs = variant.nest ? nest() : flat();
  if (variant.nest && !same(exs)) exs = flat();
  const unlockAt = (pc: number) => { const k = at.get(pc); return k !== undefined && ins[k].op === 0x0d && ins[k + 1]?.op === 0x1e && ins[k + 2]?.op === 0x27 && ins[k + 2].regs[0] === ins[k].regs[0] ? ins[k + 2].pc : -1; };
  // The unlock of a synchronized block protects itself: of no interest for reading
  exs = exs.filter((e) => { const u = unlockAt(e.addr); return !(u >= 0 && e.start >= e.addr && e.end <= u + 1); });
  const cloneOf = new Map<Ex, number>();
  if (variant.clone !== 'none') {
    const seen = new Set<number>();
    let nc = 0;
    for (const e of exs) {
      if (!seen.has(e.addr)) { seen.add(e.addr); continue; }
      if (variant.clone === 'locks' && unlockAt(e.addr) < 0) continue;
      const hb = blocks[bl(e.addr)], list: Block[] = [];
      let n = 0;
      for (let b: Block | undefined = hb; b && b.reach && (b === hb || !regionStart.has(b.id)); b = blocks[b.id + 1]) { list.push(b); n += b.end - b.start; const l = ins[b.end - 1]; if ((l.op >= 0x27 && l.op <= 0x2c) || (l.op >= 0x0e && l.op <= 0x11) || (l.op >= 0x32 && l.op <= 0x3d)) break; }
      const lst = list[list.length - 1], l = ins[lst.end - 1];
      if (n > 24 || nc > 100 || (l.op >= 0x2b && l.op <= 0x2c)) continue;
      // The exception must be rethrown as is, outside a range that would otherwise cover it
      if (list.some((b) => b.hs.length)) continue;
      const id = -2_000_000 - nc++;
      flush();
      out.push({ k: 'l', pc: id });
      for (const b of list) emit(b, true);
      flush();
      if (!((l.op >= 0x27 && l.op <= 0x2a) || (l.op >= 0x0e && l.op <= 0x11))) { if (lst.end < ins.length) push([{ k: 'j', op: OP.goto, to: ins[lst.end].pc }]); else continue; }
      cloneOf.set(e, id);
    }
  }
  const tgt = exs.map((h) => (cloneOf.has(h) ? 0 : entryOf(h.addr)));
  for (const s of stubs) { out.push({ k: 'l', pc: -1_000_000 - s.pc }, B(OP.pop), { k: 'j', op: OP.goto, to: s.pc }); }
  out.push({ k: 'l', pc: code.size });
  // ---------- Assembly ----------
  let long = false, off = new Map<number, number>(), total = 0;
  const order = [...new Set(starts)].sort((a, b) => a - b);
  const layout = () => { off = new Map(); let p = 0; for (const it of out) { if (it.k === 'l') off.set(it.pc, p); else if (it.k === 'b') p += it.b.length; else if (it.k === 'j') p += long ? (it.op === OP.goto ? 5 : 8) : 3; else { p++; p = (p + 3) & ~3; const dense = isDense(it.keys); p += dense ? 12 + 4 * it.keys.length : 8 + 8 * it.keys.length; } } total = p; };
  const isDense = (k: number[]) => k.length > 0 && k.every((v, i) => !i || v === k[i - 1] + 1);
  layout();
  if (total > 32000) { long = true; layout(); }
  if (total > 65535) throw new ConvertError('method too long for a Java class');
  const offOf = (pc: number): number => { let o = off.get(pc); if (o !== undefined) return o; const n = order.find((q) => q >= pc && off.has(q)); o = n !== undefined ? off.get(n) : total; return o!; };
  const buf = new Out();
  for (const it of out) {
    if (it.k === 'b') buf.raw(Uint8Array.from(it.b));
    else if (it.k === 'j') {
      const here = buf.n, d = offOf(it.to) - here;
      if (!long) buf.u1(it.op).u2(d & 0xffff);
      else if (it.op === OP.goto) buf.u1(OP.goto_w).u4(d);
      else { const inv = it.op >= OP.ifnull ? (it.op === OP.ifnull ? OP.ifnonnull : OP.ifnull) : ((it.op - OP.ifeq) ^ 1) + OP.ifeq; buf.u1(inv).u2(8).u1(OP.goto_w).u4(offOf(it.to) - (here + 3)); }
    } else if (it.k === 'sw') {
      const here = buf.n;
      if (isDense(it.keys)) { buf.u1(OP.tableswitch); while (buf.n & 3) buf.u1(0); buf.u4(offOf(it.def) - here).u4(it.keys[0]).u4(it.keys[it.keys.length - 1]); for (const t of it.targets) buf.u4(offOf(t) - here); }
      else { const pairs = it.keys.map((v, i) => [v, it.targets[i]] as const).sort((a, b) => a[0] - b[0]); buf.u1(OP.lookupswitch); while (buf.n & 3) buf.u1(0); buf.u4(offOf(it.def) - here).u4(pairs.length); for (const [v, t] of pairs) buf.u4(v).u4(offOf(t) - here); }
    }
  }
  if (!buf.n) buf.u1(OP.return);
  const ex = exs.map((h, i) => ({ start: offOf(h.start), end: offOf(h.end), handler: cloneOf.has(h) ? off.get(cloneOf.get(h)!)! : tgt[i] >= 0 ? offOf(tgt[i]) : off.get(-1_000_000 - h.addr)!, type: h.type ? intern(h.type) : '', rank: h.rank })).filter((e) => e.start < e.end);
  const lines: [number, number][] = [];
  for (const [pc, ln] of dbg.lines) { const o = off.get(-2 - pc); if (o !== undefined && ln >= 0 && ln < 65536) lines.push([o, ln]); }
  const locals: { name: string; desc: string; slot: number }[] = [];
  if (!(m.flags & 8)) locals.push({ name: 'this', desc: m.cls, slot: 0 });
  { let s = m.flags & 8 ? 0 : 1; m.params.forEach((t, q) => { const nm = dbg.params[q]; if (nm) locals.push({ name: nm, desc: t, slot: s }); s += t === 'J' || t === 'D' ? 2 : 1; }); }
  for (const [r, nm] of names) { const s = slots.get(r); if (s === undefined || r.param !== undefined) continue; const kv = kindV(r), kd = kindOf(nm.desc); if (kv === kd && nm.name !== 'this') locals.push({ name: nm.name, desc: nm.desc, slot: s }); }
  return { code: Buffer.from(buf.buf), maxStack: Math.min(65535, maxStack + 4), maxLocals: Math.max(nslot, slot, 1), ex, lines: lines.sort((a, b) => a[0] - b[0]).slice(0, 20000), locals, warnings: [...new Set(warnings)] };
}

// ---------- Class ----------
const sys = (l: Ann[], t: string) => l.find((a) => a.type === `Ldalvik/annotation/${t};`);
const annVal = (a: Ann | undefined, k: string) => a?.values.find(([n]) => n === k)?.[1];
function annBody(w: ClassWriter, a: { type: string; values: [string, any][] }, types?: (n: string) => string | undefined): Buffer { const o = new Out().u2(w.utf(a.type)).u2(a.values.length); for (const [k, v] of a.values) o.u2(w.utf(k)).raw(elem(w, v, types?.(k))); return Buffer.from(o.buf); }
function elem(w: ClassWriter, v: any, hint?: string): Buffer {
  const o = new Out();
  const c = (t: string, i: number) => o.u1(t.charCodeAt(0)).u2(i);
  if (v === null) return Buffer.from(c('s', w.utf('null')).buf);
  if (typeof v === 'string') c('s', w.utf(v)); else if (typeof v === 'boolean') c('Z', w.int(v ? 1 : 0)); else if (typeof v === 'number') c(hint && 'BSCIZ'.includes(hint) ? hint : 'I', w.int(v)); else if (typeof v === 'bigint') c('J', w.long(v));
  else if (Array.isArray(v)) { o.u1(0x5b).u2(v.length); for (const x of v) o.raw(elem(w, x)); }
  else if (v.char !== undefined) c('C', w.int(v.char)); else if (v.float !== undefined) c('F', w.float(v.bits)); else if (v.double !== undefined) c('D', w.double(BigInt.asIntN(64, v.bits))); else if (v.type) c('c', w.utf(v.type)); else if (v.enum) o.u1(0x65).u2(w.utf(v.enum.cls)).u2(w.utf(v.enum.name)); else if (v.ann) o.u1(0x40).raw(annBody(w, v.ann)); else c('s', w.utf(JSON.stringify(v)));
  return Buffer.from(o.buf);
}
const SKIP_ANN = new Set(['Lkotlin/Metadata;', 'Lkotlin/coroutines/jvm/internal/DebugMetadata;']);
function visAttr(w: ClassWriter, l: Ann[]): Buffer[] { const r: Buffer[] = []; for (const [vis, name] of [[1, 'RuntimeVisibleAnnotations'], [0, 'RuntimeInvisibleAnnotations']] as const) { const s = l.filter((a) => a.vis === vis && !SKIP_ANN.has(a.type)); if (!s.length) continue; const o = new Out().u2(s.length); for (const a of s) o.raw(annBody(w, a)); r.push(w.attr(name, o.buf)); } return r; }

/** Converts a DEX class into a .class file. `failed` receives the unconverted methods. */
export function dexToClass(c: DClass, env: Env, variants?: Map<DMethod, number>): { bytes: Buffer; failed: { m: DMethod; why: string }[]; warnings: string[] } {
  const x = c.dex, w = new ClassWriter(), A = x.annotations(c), failed: { m: DMethod; why: string }[] = [], warnings: string[] = [];
  const sig = (l: Ann[]) => { const v = annVal(sys(l, 'Signature'), 'value'); return Array.isArray(v) ? v.join('') : undefined; };
  const fields = c.fields.map((f) => {
    const attrs: Buffer[] = [], an = A.fields.get(f.idx) ?? [], s = sig(an);
    if (f.value !== undefined && f.value !== null && f.flags & 0x10) { const v = f.value; const i = typeof v === 'string' ? w.str(v) : typeof v === 'boolean' ? w.int(v ? 1 : 0) : typeof v === 'number' ? w.int(v) : typeof v === 'bigint' ? w.long(v) : v.char !== undefined ? w.int(v.char) : v.float !== undefined ? w.float(v.bits) : v.double !== undefined ? w.double(BigInt.asIntN(64, v.bits)) : 0; if (i && !(f.type[0] === 'L' && f.type !== 'Ljava/lang/String;') && f.type[0] !== '[') attrs.push(w.attr('ConstantValue', new Out().u2(i).buf)); }
    if (s) attrs.push(w.attr('Signature', new Out().u2(w.utf(s)).buf));
    attrs.push(...visAttr(w, an));
    const o = new Out().u2(f.flags & 0x50df).u2(w.utf(f.name)).u2(w.utf(f.type)).u2(attrs.length);
    for (const a of attrs) o.raw(a);
    return Buffer.from(o.buf);
  });
  const methods = c.methods.map((m) => {
    const attrs: Buffer[] = [], an = A.methods.get(m.idx) ?? [], s = sig(an), th = annVal(sys(an, 'Throws'), 'value');
    const code = m.codeOff ? x.code(m) : null;
    if (code) {
      let r: MethodCode;
      try { r = convertCode(x, c, m, code, w, env, VARIANTS[variants?.get(m) ?? 0]); } catch (e: any) {
        failed.push({ m, why: e.message });
        const cw = new Out().u1(OP.new).u2(w.cls('java/lang/UnsupportedOperationException')).u1(OP.dup).u1(OP.ldc_w).u2(w.str(`Revelix: method not converted (${e.message}); see the smali`)).u1(OP.invokespecial).u2(w.method('java/lang/UnsupportedOperationException', '<init>', '(Ljava/lang/String;)V', false)).u1(OP.athrow);
        let ps = m.flags & 8 ? 0 : 1; for (const p of m.params) ps += p === 'J' || p === 'D' ? 2 : 1;
        r = { code: Buffer.from(cw.buf), maxStack: 3, maxLocals: Math.max(1, ps), ex: [], lines: [], locals: [], warnings: [] };
      }
      warnings.push(...r.warnings.map((q) => `${m.name}: ${q}`));
      const ca: Buffer[] = [];
      if (r.lines.length) { const l = new Out().u2(r.lines.length); for (const [a, b] of r.lines) l.u2(a).u2(b); ca.push(w.attr('LineNumberTable', l.buf)); }
      if (r.locals.length) { const l = new Out().u2(r.locals.length); for (const v of r.locals) l.u2(0).u2(r.code.length).u2(w.utf(v.name)).u2(w.utf(v.desc)).u2(v.slot); ca.push(w.attr('LocalVariableTable', l.buf)); }
      const o = new Out().u2(r.maxStack).u2(r.maxLocals).u4(r.code.length).raw(r.code).u2(r.ex.length);
      for (const e of r.ex) o.u2(e.start).u2(e.end).u2(e.handler).u2(e.type ? w.cls(e.type) : 0);
      o.u2(ca.length); for (const a of ca) o.raw(a);
      attrs.push(w.attr('Code', o.buf));
    }
    if (s) attrs.push(w.attr('Signature', new Out().u2(w.utf(s)).buf));
    if (Array.isArray(th) && th.length) { const o = new Out().u2(th.length); for (const t of th) o.u2(w.cls(intern(t.type))); attrs.push(w.attr('Exceptions', o.buf)); }
    attrs.push(...visAttr(w, an));
    const pa = A.params.get(m.idx);
    if (pa?.some((l) => l.some((a) => a.vis === 1))) { const o = new Out().u1(pa.length); for (const l of pa) { const v = l.filter((a) => a.vis === 1); o.u2(v.length); for (const a of v) o.raw(annBody(w, a)); } attrs.push(w.attr('RuntimeVisibleParameterAnnotations', o.buf)); }
    const o = new Out().u2((m.flags & 0x1fdf) | (m.flags & 0x20000 ? 0x20 : 0)).u2(w.utf(m.name)).u2(w.utf(m.desc)).u2(attrs.length);
    for (const a of attrs) o.raw(a);
    return Buffer.from(o.buf);
  });
  const attrs: Buffer[] = [], s = sig(A.cls);
  if (s) attrs.push(w.attr('Signature', new Out().u2(w.utf(s)).buf));
  if (c.source) attrs.push(w.attr('SourceFile', new Out().u2(w.utf(c.source)).buf));
  attrs.push(...visAttr(w, A.cls));
  // Inner classes
  const inner: { i: string; o: string; n: string; f: number }[] = [];
  const addInner = (k: DClass) => { const a = k.dex.annotations(k).cls, ic = sys(a, 'InnerClass'); if (!ic || inner.some((q) => q.i === intern(k.name))) return; const ec = annVal(sys(a, 'EnclosingClass'), 'value'); inner.push({ i: intern(k.name), o: ec?.type ? intern(ec.type) : '', n: annVal(ic, 'name') ?? '', f: annVal(ic, 'accessFlags') ?? 0 }); };
  for (let k: DClass | undefined = c, g = 0; k && g < 12; g++) { addInner(k); const a: Ann[] = k.dex.annotations(k).cls, up: any = annVal(sys(a, 'EnclosingClass'), 'value')?.type ?? annVal(sys(a, 'EnclosingMethod'), 'value')?.method?.cls; k = up ? env.find(up) : undefined; }
  for (const k of env.innersOf(c.name)) addInner(k);
  if (inner.length) { const o = new Out().u2(inner.length); for (const q of inner) o.u2(w.cls(q.i)).u2(q.o ? w.cls(q.o) : 0).u2(q.n ? w.utf(q.n) : 0).u2(q.f & 0xffff); attrs.push(w.attr('InnerClasses', o.buf)); }
  const em = annVal(sys(A.cls, 'EnclosingMethod'), 'value')?.method;
  if (em) attrs.push(w.attr('EnclosingMethod', new Out().u2(w.cls(intern(em.cls))).u2(w.nt(em.name, em.desc)).buf));
  const bytes = w.finish({ flags: (c.flags & 0x7631) | (c.flags & 0x200 ? 0 : 0x20), name: intern(c.name), superName: intern(c.superName || 'Ljava/lang/Object;'), ifaces: c.ifaces.map(intern), fields, methods, attrs, major: 52 });
  return { bytes, failed, warnings };
}
export function makeEnv(list: Dex[]): Env & { all: Map<string, DClass> } {
  const all = new Map<string, DClass>(), inners = new Map<string, DClass[]>();
  for (const d of list) for (const c of d.classes) if (!all.has(c.name)) all.set(c.name, c);
  for (const c of all.values()) { if (!c.annOff || !c.name.includes('$')) continue; try { const a = c.dex.annotations(c).cls, up = annVal(sys(a, 'EnclosingClass'), 'value')?.type ?? annVal(sys(a, 'EnclosingMethod'), 'value')?.method?.cls; if (up) { const l = inners.get(up); if (l) l.push(c); else inners.set(up, [c]); } } catch { /* unreadable annotation */ } }
  return { all, isInterface: (d) => { const c = all.get(d); return c ? !!(c.flags & 0x200) : undefined; }, find: (d) => all.get(d), innersOf: (d) => inners.get(d) ?? [] };
}
