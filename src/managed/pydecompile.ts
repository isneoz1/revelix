// Décompilateur Python (2.7, 3.6 à 3.14) : exécution symbolique, repli des expressions, structuration par graphe,
// régions d'exception, puis vérification que chaque bloc et chaque nom du bytecode se retrouve dans le source.
import { disasm, excTable, isCode, pyRepr, disText, PyTuple, PySet, PyBytes, BINOPS, freeName, type PyCode, type PyIns, type PycInfo } from './pyc.ts';
import { ex, stmts as printStmts, args as printArgs, cst, name, NONE, doc, isPure, setFuncHook, type E, type S, type Fmt } from './pyast.ts';

export class Fail extends Error {}
interface Blk { id: number; ins: PyIns[]; next: number; chain: number[]; succ: number[]; preds: number[] }
type Term = { t: 'goto'; to: number } | { t: 'cond'; c: E; T: number; F: number; keep?: 'T' | 'F' } | { t: 'for'; it: E; body: number; exit: number; async: boolean } | { t: 'end' } | { t: 'reraise' };
interface R { stmts: S[]; stack: E[]; term: Term; absorbed: number[] }
interface Loop { head: number; follow: number; cont: number; alias: number; up?: Loop }
interface Ctx { chain: number[]; tryH: number; stops: Set<number>; loop?: Loop; open: Set<number>; depth: number }
export interface PyResult { source: string; stats: { total: number; ok: number; failed: { path: string; why: string }[] } }

const COND = /^(POP_JUMP_(FORWARD_|BACKWARD_)?IF_(TRUE|FALSE|NONE|NOT_NONE)|JUMP_IF_(TRUE|FALSE)(_OR_POP)?|JUMP_IF_NOT_EXC_MATCH|POP_JUMP_IF_(TRUE|FALSE))$/;
const JUMP = /^(JUMP_FORWARD|JUMP_ABSOLUTE|JUMP_BACKWARD|JUMP_BACKWARD_NO_INTERRUPT|JUMP|CONTINUE_LOOP)$/;
const NOPS = new Set(['NOP', 'RESUME', 'PRECALL', 'NOT_TAKEN', 'CACHE', 'MAKE_CELL', 'COPY_FREE_VARS', 'GEN_START', 'SETUP_ANNOTATIONS', 'EXTENDED_ARG', 'TO_BOOL', 'END_SEND', 'SETUP_LOOP', 'POP_BLOCK', 'SETUP_FINALLY', 'SETUP_EXCEPT', 'CALL_FINALLY', 'SET_LINENO', 'EXIT_INIT_CHECK', 'END_FOR']);
const UN: Record<string, string> = { UNARY_NEGATIVE: '-', UNARY_POSITIVE: '+', UNARY_INVERT: '~', UNARY_NOT: 'not' };
const BO: Record<string, string> = { BINARY_ADD: '+', BINARY_SUBTRACT: '-', BINARY_MULTIPLY: '*', BINARY_TRUE_DIVIDE: '/', BINARY_DIVIDE: '/', BINARY_FLOOR_DIVIDE: '//', BINARY_MODULO: '%', BINARY_POWER: '**', BINARY_LSHIFT: '<<', BINARY_RSHIFT: '>>', BINARY_AND: '&', BINARY_OR: '|', BINARY_XOR: '^', BINARY_MATRIX_MULTIPLY: '@' };
const IO: Record<string, string> = { INPLACE_ADD: '+=', INPLACE_SUBTRACT: '-=', INPLACE_MULTIPLY: '*=', INPLACE_TRUE_DIVIDE: '/=', INPLACE_DIVIDE: '/=', INPLACE_FLOOR_DIVIDE: '//=', INPLACE_MODULO: '%=', INPLACE_POWER: '**=', INPLACE_LSHIFT: '<<=', INPLACE_RSHIFT: '>>=', INPLACE_AND: '&=', INPLACE_OR: '|=', INPLACE_XOR: '^=', INPLACE_MATRIX_MULTIPLY: '@=' };

export class Dec {
  c: PyCode; ver: [number, number]; blocks = new Map<number, Blk>(); order: number[] = []; kinds = new Map<number, string>(); depthOf = new Map<number, number>(); loops = new Map<number, Set<number>>(); emitted = new Set<number>(); dupd = new WeakSet<object>(); globals = new Set<string>(); nonlocals = new Set<string>(); nid = 0; insAt = new Map<number, PyIns>(); list: PyIns[] = []; cls?: string; rpo = new Map<number, number>(); hstack = new Map<number, E[]>(); skipHandlers = new Set<number>(); allH = new Set<number>(); budget = 200_000; entry = 0; finallyOld = new Set<number>();
  constructor(c: PyCode, cls?: string) { this.c = c; this.cls = cls; const [a, b] = c.ver.split('.').map(Number); this.ver = [a, b]; this.build(); }
  ge(a: number, b: number) { return this.ver[0] > a || (this.ver[0] === a && this.ver[1] >= b); }
  mangle(n: string) { return this.cls && n.startsWith(`_${this.cls.replace(/^_+/, '')}__`) && !n.endsWith('__') ? n.slice(this.cls.replace(/^_+/, '').length + 1) : n; }

  // ---------- Blocs et régions d'exception ----------
  build() {
    let ins = disasm(this.c);
    const c = this.c;
    // Générateurs : préambule
    if (this.ge(3, 11)) { const k = ins.findIndex((i) => i.op === 'RETURN_GENERATOR'); if (k >= 0 && k < 6) { ins[k] = { ...ins[k], op: 'NOP' }; if (ins[k + 1]?.op === 'POP_TOP') ins[k + 1] = { ...ins[k + 1], op: 'NOP' }; } }
    const idx = new Map(ins.map((x, i) => [x.off, i]));
    ins.forEach((x, i) => { if (x.start !== x.off) idx.set(x.start, i); });
    const at = (o: number): PyIns | undefined => ins[idx.get(o) ?? -1];
    // Attente (await / yield from) : la boucle SEND devient une seule opération
    for (let i = 0; i < ins.length; i++) if (ins[i].op === 'SEND') { const t = ins[i].target!; const a = ins[i].off, b = t; ins[i] = { ...ins[i], op: 'AWAIT_', target: t }; for (let k = i + 1; k < ins.length && ins[k].off < b; k++) if (ins[k].off > a) ins[k] = { ...ins[k], op: 'DEAD_' }; }
    for (let i = 0; i + 3 < ins.length; i++) if (ins[i].op === 'COPY' && ins[i].arg === 1 && ins[i + 1].op === 'LOAD_COMMON_CONSTANT' && ins[i + 2].op === 'IS_OP') { let k = i + 3; if (ins[k].op === 'TO_BOOL') k++; if (/^POP_JUMP_IF_FALSE$/.test(ins[k].op)) { for (let z = i; z < k; z++) ins[z] = { ...ins[z], op: 'NOP' }; ins[k] = { ...ins[k], op: 'JUMP_FORWARD' }; } }
    // Table d'exceptions
    interface Ent { s: number; e: number; h: number; d: number }
    let ents: Ent[] = [];
    if (this.ge(3, 11)) ents = excTable(c).map((x) => ({ s: x.start, e: x.end, h: x.target, d: x.depth }));
    const kindOf = (h: number, setup?: string): string => {
      let i = idx.get(h);
      if (i === undefined) return 'cleanup';
      const nx = (k: number) => { let q = i!; for (let n = 0; q < ins.length; q++) { if (/^(NOP|EXTENDED_ARG|RESUME)$/.test(ins[q].op)) continue; if (n++ === k) return ins[q]; } return undefined; };
      const o0 = nx(0)?.op ?? '';
      const isNoneStore = (k: number) => { const a = nx(k), b = nx(k + 1), d = nx(k + 2); return a && b && d && /^LOAD_CONST$/.test(a.op) && a.val === null && /^STORE_/.test(b.op) && /^DELETE_/.test(d.op) && b.val === d.val; };
      if (o0 === 'COPY' && nx(0)!.arg === 3) return 'cleanup';
      if (o0 === 'CALL_INTRINSIC_1' || o0 === 'CLEANUP_THROW' || o0 === 'DEAD_' || o0 === 'SWAP') return 'cleanup';
      if (o0 === 'END_ASYNC_FOR') return 'asyncfor';
      if (isNoneStore(0)) return 'cleanup';
      if (setup && /WITH/.test(setup)) return 'with';
      if (o0 === 'WITH_CLEANUP' || o0 === 'WITH_CLEANUP_START') return 'with';
      if (o0 === 'PUSH_EXC_INFO') {
        const o1 = nx(1)?.op ?? '';
        if (o1 === 'WITH_EXCEPT_START') return 'with';
        if (o1 === 'POP_TOP') return 'except';
        for (let k = 1; k < 60; k++) { const z = nx(k); if (!z) break; if (z.op === 'CHECK_EXC_MATCH') return 'except'; if (z.op === 'CHECK_EG_MATCH') return 'egroup'; if (z.op === 'STORE_FAST' && k === 1) return 'finally'; if (/^(POP_JUMP|JUMP|RERAISE|RETURN|FOR_ITER|RAISE)/.test(z.op)) break; }
        return 'finally';
      }
      if (o0 === 'WITH_EXCEPT_START') return 'with';
      if (setup === 'SETUP_EXCEPT') return 'except';
      if (o0 === 'DUP_TOP') return 'except';
      if (o0 === 'POP_TOP' && nx(1)?.op === 'POP_TOP' && nx(2)?.op === 'POP_TOP') return 'except';
      return 'finally';
    };
    // ≤ 3.10 : pile de blocs simulée
    const state = new Map<number, string[]>();
    if (!this.ge(3, 11)) {
      const work: [number, string[]][] = [[0, []]];
      const loopEnd = new Map<number, number>();
      while (work.length) {
        let [i, st] = work.pop()!;
        st = st.slice();
        for (;;) {
          if (i >= ins.length || state.has(i)) break;
          state.set(i, st.slice());
          const x = ins[i];
          const go = (t: number, s: string[]) => { const k = idx.get(t); if (k !== undefined && !state.has(k)) work.push([k, s.slice()]); };
          if (/^SETUP_(FINALLY|EXCEPT|WITH|ASYNC_WITH)$/.test(x.op)) { const h = x.target!; this.kinds.set(h, kindOf(h, x.op)); go(h, [...st, 'H']); st.push(`T${h}`); }
          else if (x.op === 'SETUP_LOOP') { loopEnd.set(i, x.target!); st.push(`L${x.target}`); go(x.target!, st.slice(0, -1)); }
          else if (x.op === 'POP_BLOCK') { st.pop(); }
          else if (x.op === 'POP_EXCEPT' || x.op === 'END_FINALLY') { const k = st.lastIndexOf('H'); if (k >= 0 && (x.op === 'POP_EXCEPT' || this.ge(3, 8))) st = st.slice(0, k); else if (k >= 0 && x.op === 'END_FINALLY') st = st.slice(0, k); }
          else if (x.op === 'BREAK_LOOP') { let k = st.length - 1; while (k >= 0 && !st[k].startsWith('L')) k--; const t = k >= 0 ? Number(st[k].slice(1)) : -1; ins[i] = { ...x, op: 'JUMP_ABSOLUTE', target: t, text: 'break' }; go(t, st.slice(0, Math.max(0, k))); break; }
          if (x.op === 'CALL_FINALLY') { /* le corps du finally est rattaché à la région */ }
          if (ins[i].target !== undefined && !/^SETUP_/.test(x.op) && x.op !== 'CALL_FINALLY' && x.op !== 'FOR_ITER') go(ins[i].target!, st);
          if (x.op === 'FOR_ITER') go(x.target!, st);
          if (JUMP.test(x.op) || /^(RETURN_VALUE|RETURN_CONST|RAISE_VARARGS|RERAISE)$/.test(x.op)) break;
          i++;
        }
      }
    }
    // Boucles « async for »
    for (let i = 0; i < ins.length; i++) {
      if (ins[i].op !== 'GET_ANEXT') continue;
      let exit = -1;
      if (this.ge(3, 11)) { const e = ents.find((q) => ins[i].off >= q.s && ins[i].off < q.e && kindOf(q.h) === 'asyncfor'); if (e) exit = ins[idx.get(e.h)! + 1]?.off ?? -1; }
      else { const st = state.get(i) ?? []; const h = [...st].reverse().find((q) => q.startsWith('T')); if (h && kindOf(Number(h.slice(1))) === 'asyncfor') exit = ins[idx.get(Number(h.slice(1)))! + 1]?.off ?? -1; }
      if (exit < 0) continue;
      ins[i] = { ...ins[i], op: 'AFOR_ITER', target: exit };
      for (let k = i + 1; k < ins.length && k < i + 14; k++) { const o = ins[k].op; if (o === 'LOAD_CONST' || o === 'DEAD_' || o === 'RESUME' || o === 'NOP' || o === 'LOAD_FAST_AND_CLEAR') { if (o === 'LOAD_CONST') ins[k] = { ...ins[k], op: 'NOP' }; continue; } if (o === 'YIELD_FROM' || o === 'AWAIT_') { ins[k] = { ...ins[k], op: 'NOP', target: undefined }; if (ins[k + 1]?.op === 'POP_BLOCK') { ins[k + 1] = { ...ins[k + 1], op: 'NOP' }; } if (o === 'AWAIT_') { for (let z = k + 1; z < ins.length && ins[z].op === 'DEAD_'; z++) ins[z] = { ...ins[z], op: 'NOP' }; } break; } break; }
    }
    // 3.12+ : sortie de FOR_ITER au-delà de END_FOR / POP_TOP / POP_ITER
    for (let i = 0; i < ins.length; i++) if (ins[i].op === 'FOR_ITER' && this.ge(3, 12)) { let k = idx.get(ins[i].target!); if (k !== undefined && ins[k].op === 'END_FOR') { k++; if (this.ge(3, 13) && (ins[k]?.op === 'POP_TOP' || ins[k]?.op === 'POP_ITER')) k++; ins[i] = { ...ins[i], target: ins[k]?.off ?? ins[i].target }; } }
    this.list = ins;
    for (const x of ins) { this.insAt.set(x.off, x); this.insAt.set(x.start, x); }
    const norm = (o: number): number => at(o)?.off ?? o;
    // Chaînes de gestionnaires
    const direct = (off: number): number => { const e = ents.find((q) => off >= q.s && off < q.e); return e ? norm(e.h) : -1; };
    for (const e of ents) { const h = norm(e.h); if (!this.kinds.has(h)) this.kinds.set(h, kindOf(h)); if (!this.depthOf.has(h)) this.depthOf.set(h, e.d); }
    const chainMemo = new Map<number, number[]>();
    const chain11 = (off: number): number[] => { const out: number[] = []; let h = direct(off); const seen = new Set<number>(); while (h >= 0 && !seen.has(h)) { seen.add(h); const m = chainMemo.get(h); if (!/^(cleanup|asyncfor)$/.test(this.kinds.get(h)!)) out.push(h); void m; h = direct(h); } return out; };
    const chain10 = (i: number): number[] => (state.get(i) ?? []).filter((q) => q.startsWith('T')).map((q) => norm(Number(q.slice(1)))).reverse().filter((h) => !/^(cleanup|asyncfor)$/.test(this.kinds.get(h) ?? ''));
    // Limites de blocs
    const lead = new Set<number>([ins[0]?.off ?? 0]);
    ins.forEach((x, i) => {
      const nx = ins[i + 1]?.off;
      if (x.target !== undefined && !/^SETUP_/.test(x.op) && x.op !== 'CALL_FINALLY') lead.add(norm(x.target));
      if (/^SETUP_(FINALLY|EXCEPT|WITH|ASYNC_WITH)$/.test(x.op)) { lead.add(norm(x.target!)); if (nx !== undefined) lead.add(nx); }
      if (x.op === 'SETUP_LOOP') lead.add(norm(x.target!));
      if ((x.op === 'POP_BLOCK' || x.op === 'POP_EXCEPT') && !this.ge(3, 11) && nx !== undefined) lead.add(nx);
      if ((COND.test(x.op) || JUMP.test(x.op) || /^(FOR_ITER|AFOR_ITER|AWAIT_|RETURN_VALUE|RETURN_CONST|RAISE_VARARGS|RERAISE|END_FINALLY|WITH_CLEANUP_FINISH)$/.test(x.op)) && nx !== undefined) lead.add(nx);
    });
    for (const e of ents) { lead.add(norm(e.s)); lead.add(norm(e.e)); lead.add(norm(e.h)); }
    let cur: Blk | null = null;
    ins.forEach((x, i) => {
      if (lead.has(x.off) || !cur) { cur = { id: x.off, ins: [], next: -1, chain: this.ge(3, 11) ? chain11(x.off) : chain10(i), succ: [], preds: [] }; this.blocks.set(x.off, cur); this.order.push(x.off); }
      cur.ins.push(x);
    });
    this.order.forEach((id, k) => { this.blocks.get(id)!.next = this.order[k + 1] ?? -1; });
    for (const b of this.blocks.values()) {
      const l = b.ins[b.ins.length - 1], t = l.target !== undefined ? norm(l.target) : -1;
      if (COND.test(l.op) || l.op === 'FOR_ITER' || l.op === 'AFOR_ITER') b.succ = [b.next, t].filter((z) => z >= 0);
      else if (JUMP.test(l.op) || l.op === 'AWAIT_') b.succ = [t];
      else if (/^(RETURN_VALUE|RETURN_CONST|RAISE_VARARGS|RERAISE)$/.test(l.op)) b.succ = [];
      else if (b.next >= 0) b.succ = [b.next];
      if (l.op === 'CALL_FINALLY' && b.next >= 0) b.succ = [b.next];
    }
    for (const [h, k] of this.kinds) if (!/^(cleanup|asyncfor)$/.test(k)) this.allH.add(norm(h));
    // Accessibilité (normale, plus gestionnaires réels)
    this.entry = this.order[0] ?? 0;
    const reach = new Set<number>(), q = [this.entry];
    while (q.length) { const b = this.blocks.get(q.pop()!); if (!b || reach.has(b.id)) continue; reach.add(b.id); q.push(...b.succ); for (const h of b.chain) q.push(h); }
    for (const id of [...this.blocks.keys()]) if (!reach.has(id)) this.blocks.delete(id);
    this.order = this.order.filter((id) => this.blocks.has(id));
    for (const b of this.blocks.values()) { b.succ = [...new Set(b.succ)].filter((s) => this.blocks.has(s)); for (const s of b.succ) this.blocks.get(s)!.preds.push(b.id); }
    // Un bloc fait d'un simple saut n'est pas couvert par la table d'exceptions : il appartient à la région qui l'entoure.
    const eqc = (a: number[], z: number[]) => a.length === z.length && a.every((x, i) => x === z[i]);
    for (let g = 0; g < 4; g++) for (const b of this.blocks.values()) {
      if (b.succ.length !== 1 || !b.ins.every((i) => NOPS.has(i.op) || JUMP.test(i.op)) || !b.preds.length) continue;
      const t = this.blocks.get(b.succ[0])!.chain, p0 = this.blocks.get(b.preds[0])!.chain;
      if (t.length > b.chain.length && b.preds.every((p) => { const pc = this.blocks.get(p)!.chain; return pc.length >= t.length && eqc(pc.slice(pc.length - t.length), t); })) b.chain = t.slice();
      else if (p0.length > b.chain.length && t.length >= p0.length && eqc(t.slice(t.length - p0.length), p0) && b.preds.every((p) => eqc(this.blocks.get(p)!.chain, p0))) b.chain = p0.slice();
    }
    // Ordre postfixe inverse et boucles naturelles (graphe normal depuis l'entrée et chaque gestionnaire)
    const seen = new Set<number>();
    let nr = 0;
    for (const root of [this.entry, ...[...this.allH].sort((a, z) => a - z)]) { const post: number[] = []; const st: [number, number][] = []; if (seen.has(root) || !this.blocks.has(root)) continue; st.push([root, 0]); seen.add(root); while (st.length) { const t = st[st.length - 1], s = this.blocks.get(t[0])!.succ; if (t[1] < s.length) { const n = s[t[1]++]; if (!seen.has(n)) { seen.add(n); st.push([n, 0]); } } else { post.push(t[0]); st.pop(); } } post.reverse().forEach((id) => this.rpo.set(id, nr++)); }
    const xp = new Map<number, number[]>();
    for (const b of this.blocks.values()) for (const h of new Set(b.chain)) if (this.blocks.has(h)) xp.set(h, [...(xp.get(h) ?? []), b.id]);
    for (const b of this.blocks.values()) for (const s of b.succ) if (s <= b.id && this.reachesX(s, b.id)) {
      const body = this.loops.get(s) ?? new Set([s]), w = [b.id];
      while (w.length) { const n = w.pop()!; if (body.has(n)) continue; body.add(n); for (const p of [...this.blocks.get(n)!.preds, ...(xp.get(n) ?? [])]) if ((p >= s || body.has(p)) && this.reachesX(s, p)) w.push(p); }
      this.loops.set(s, body);
    }
  }
  #rx = new Map<number, Set<number>>();
  /** Accessibilité en comptant les sorties par exception. */
  reachesX(a: number, z: number): boolean { let r = this.#rx.get(a); if (!r) { r = new Set(); const q = [a]; while (q.length) { const n = q.pop()!; if (r.has(n)) continue; r.add(n); const b = this.blocks.get(n); if (b) q.push(...b.succ, ...b.chain); } this.#rx.set(a, r); } return r.has(z); }
  #rm = new Map<number, Set<number>>();
  reachAll(a: number): Set<number> { let r = this.#rm.get(a); if (!r) { r = new Set(); const q = [a]; while (q.length) { const n = q.pop()!; if (r.has(n)) continue; r.add(n); const b = this.blocks.get(n); if (b) q.push(...b.succ); } this.#rm.set(a, r); } return r; }
  reaches(a: number, b: number) { return this.reachAll(a).has(b); }

  // ---------- Exécution symbolique d'un bloc ----------
  exec(id: number, stack0: E[]): R {
    if (--this.budget < 0) throw new Fail('fonction trop complexe');
    const b = this.blocks.get(id)!, out: S[] = [], st = stack0.slice(), c = this.c;
    let term: Term | null = null, kwNames: string[] | null = null;
    const pop = (): E => { const e = st.pop(); if (!e) throw new Fail('pile vide'); return e; };
    const popn = (n: number): E[] => { if (st.length < n) throw new Fail('pile vide'); return n ? st.splice(st.length - n) : []; };
    const push = (e: E) => { st.push(e); };
    const emit = (s: S) => out.push(s);
    const nm = (i: PyIns) => this.mangle(String(i.val));
    const store = (t: E) => {
      const v = pop();
      if (v.k === 'saved' || v.k === 'null') return;
      if (v.k === 'upitem') { emit({ k: 'unstore', u: v.u, i: v.i, t, line }); return; }
      if (v.k === 'foritem') { emit({ k: 'fortarget', t }); return; }
      if (v.k === 'withres') { emit({ k: 'withas', t, id: v.id }); return; }
      if (v.k === 'exc') { emit({ k: 'excname', t }); return; }
      if (v.k === 'import') { const root = v.mod.split('.')[0]; emit({ k: 'import', mod: v.mod, as: t.k === 'name' && (t.id === root || (!v.mod && true)) ? undefined : ex(t) === root ? undefined : ex(t), line }); return; }
      if (v.k === 'impfrom') { let root = v; const path: string[] = []; while (root.k === 'impfrom') { path.unshift(root.n); root = root.m; } if (root.from === null) emit({ k: 'import', mod: root.mod, as: ex(t), line }); else emit({ k: 'fromname', m: root, n: path.join('.'), as: ex(t), line }); return; }
      if (v.k === 'bin' && v.op.endsWith('=') && ex(v.l) === ex(t)) { emit({ k: 'aug', t, op: v.op, v: v.r, line }); return; }
      const base = v.k === 'walrus' && v.multi ? v.v : v, ts: E[] = v.k === 'walrus' && v.multi ? [...v.multi, t] : [t], top = st[st.length - 1];
      if (top && top === base) { st[st.length - 1] = { k: 'walrus', t: ts[ts.length - 1], v: base, multi: ts }; return; }
      if (t.k === 'name' && /^__(classcell|classdictcell|static_attributes|firstlineno|conditional_annotations)__$/.test(t.id)) return;
      emit({ k: 'assign', targets: ts, v: base, line });
    };
    const callf = (f: E, a: any[], self?: E): void => {
      void self;
      if (f.k === 'buildclass') { const fn = a[0]?.e, nmE = a[1]?.e; if (fn?.k === 'func' && nmE?.k === 'const') { push({ k: 'class', name: nmE.v, code: fn.code, args: a.slice(2), fn }); return; } }
      if (f.k === 'withexit') { emit({ k: 'withexit', id: f.id }); push({ k: 'null' }); return; }
      if (f.k === 'asserterr') { push({ k: 'asserterr', msg: a[0]?.e, has: a.length > 0 }); return; }
      // Compréhension appelée sur son itérable
      if (f.k === 'func' && /^<(listcomp|setcomp|dictcomp|genexpr)>$/.test(f.code.name) && a.length === 1) { push(this.comprehension(f.code, a[0].e)); return; }
      push({ k: 'call', f, args: a });
    };
    const kwcall = (n: number, names: string[] | null): any[] => { const v = popn(n), k = names?.length ?? 0; return v.map((e, i) => (i >= n - k ? { e, kw: names![i - (n - k)] } : { e })); };
    const expand = (e: E): any[] => (e.k === 'list' && !e.items.length ? [{ e, star: 1 }] : e.k === 'tuple' || e.k === 'list' ? e.items.map((x: E) => (x.k === 'star' ? { e: x.e, star: 1 } : { e: x })) : e.k === 'const' && e.v instanceof PyTuple ? e.v.v.map((v: any) => ({ e: cst(v) })) : [{ e, star: 1 }]);
    const expandKw = (e: E): any[] => (e.k === 'dict' ? e.items.map(([k, v]: [E | null, E]) => (k && k.k === 'const' && typeof k.v === 'string' && /^[^\W\d]\w*$/u.test(k.v) ? { e: v, kw: k.v } : k ? { e: { k: 'dict', items: [[k, v]] }, star: 2 } : { e: v, star: 2 })) : [{ e, star: 2 }]);
    let line: number | undefined;
    for (let ii = 0; ii < b.ins.length; ii++) {
      const i = b.ins[ii], op = i.op;
      line = i.line ?? line;
      if (NOPS.has(op) || op === 'DEAD_') continue;
      if (UN[op]) { push({ k: 'un', op: UN[op], e: pop() }); continue; }
      if (BO[op]) { const r = pop(), l = pop(); push({ k: 'bin', op: BO[op], l, r }); continue; }
      if (IO[op]) { const r = pop(), l = pop(); push({ k: 'bin', op: IO[op], l, r }); continue; }
      const t = i.target !== undefined ? (this.insAt.get(i.target)?.off ?? i.target) : -1;
      if (COND.test(op)) {
        const N = b.next;
        if (op === 'JUMP_IF_NOT_EXC_MATCH') { const ty = pop(); pop(); term = { t: 'cond', c: { k: 'excmatch', t: ty }, T: N, F: t }; break; }
        if (/OR_POP$/.test(op)) { const v = pop(); term = /FALSE/.test(op) ? { t: 'cond', c: v, T: N, F: t, keep: 'F' } : { t: 'cond', c: v, T: t, F: N, keep: 'T' }; break; }
        if (/^JUMP_IF_(TRUE|FALSE)$/.test(op)) { const v = st[st.length - 1]; term = /FALSE/.test(op) ? { t: 'cond', c: v, T: N, F: t } : { t: 'cond', c: v, T: t, F: N }; break; }
        const v = pop();
        if (/NOT_NONE$/.test(op)) term = { t: 'cond', c: { k: 'cmp', l: v, ops: ['is not'], rs: [NONE] }, T: t, F: N };
        else if (/IF_NONE$/.test(op)) term = { t: 'cond', c: { k: 'cmp', l: v, ops: ['is'], rs: [NONE] }, T: t, F: N };
        else if (/TRUE$/.test(op)) term = { t: 'cond', c: v, T: t, F: N };
        else term = { t: 'cond', c: v, T: N, F: t };
        break;
      }
      if (JUMP.test(op)) { term = { t: 'goto', to: t }; break; }
      switch (op) {
        case 'POP_TOP': case 'POP_ITER': { const e = pop(); if (/^(iter|exc|withres|null|saved|import|self|foritem|withexit|asserterr)$/.test(e.k) || this.dupd.has(e)) break; if (e.k === 'impfrom') break; if (e.k === 'walrus' && e.multi) { emit({ k: 'assign', targets: e.multi, v: e.v, line }); break; } if (e.k === 'upitem') { emit({ k: 'unstore', u: e.u, i: e.i, t: name('_'), line }); break; } if (e.k === 'star_import') { emit({ k: 'from', mod: e.m.mod, level: e.m.level, names: [['*', '']], line }); break; } emit({ k: 'expr', e, line }); break; }
        case 'ROT_TWO': { const x = pop(), y = pop(); push(x); push(y); break; }
        case 'ROT_THREE': { const x = pop(), y = pop(), z = pop(); push(x); push(z); push(y); break; }
        case 'ROT_FOUR': { const x = pop(), y = pop(), z = pop(), w = pop(); push(x); push(w); push(z); push(y); break; }
        case 'ROT_N': { const n = i.arg, x = pop(); const l = popn(n - 1); push(x); for (const z of l) push(z); break; }
        case 'SWAP': { const n = i.arg; if (st.length < n) throw new Fail('pile vide'); const a = st.length - 1, z = st.length - n; [st[a], st[z]] = [st[z], st[a]]; break; }
        case 'COPY': { if (st.length < i.arg) throw new Fail('pile vide'); const e = st[st.length - i.arg]; this.dupd.add(e); push(e); break; }
        case 'DUP_TOP': { const e = st[st.length - 1]; if (!e) throw new Fail('pile vide'); this.dupd.add(e); push(e); break; }
        case 'DUP_TOP_TWO': { const x = st[st.length - 2], y = st[st.length - 1]; if (!x) throw new Fail('pile vide'); this.dupd.add(x); this.dupd.add(y); push(x); push(y); break; }
        case 'LOAD_CONST': case 'LOAD_SMALL_INT': { const v = i.val; push(isCode(v) ? { k: 'codeobj', code: v } : cst(v)); break; }
        case 'LOAD_COMMON_CONSTANT': push(i.val === 'AssertionError' ? { k: 'asserterr', has: false } : name(i.val)); break;
        case 'LOAD_ASSERTION_ERROR': push({ k: 'asserterr', has: false }); break;
        case 'LOAD_NAME': case 'LOAD_FAST': case 'LOAD_FAST_CHECK': case 'LOAD_FAST_BORROW': case 'LOAD_DEREF': case 'LOAD_CLASSDEREF': case 'LOAD_FROM_DICT_OR_GLOBALS': case 'LOAD_FROM_DICT_OR_DEREF': if (/FROM_DICT/.test(op)) pop(); push(name(nm(i))); break;
        case 'LOAD_GLOBAL': if (this.ge(3, 11) && i.arg & 1) { if (this.ge(3, 13)) { push(name(nm(i))); push({ k: 'null' }); } else { push({ k: 'null' }); push(name(nm(i))); } } else push(name(nm(i))); break;
        case 'LOAD_FAST_LOAD_FAST': case 'LOAD_FAST_BORROW_LOAD_FAST_BORROW': push(name(this.mangle(String(i.val[0])))); push(name(this.mangle(String(i.val[1])))); break;
        case 'LOAD_FAST_AND_CLEAR': push({ k: 'saved', n: i.val }); break;
        case 'LOAD_CLOSURE': push({ k: 'cell', n: i.val }); break;
        case 'LOAD_LOCALS': push({ k: 'call', f: name('locals'), args: [] }); break;
        case 'LOAD_BUILD_CLASS': push({ k: 'buildclass' }); break;
        case 'PUSH_NULL': push({ k: 'null' }); break;
        case 'STORE_NAME': case 'STORE_FAST': store(name(nm(i))); break;
        case 'STORE_GLOBAL': this.globals.add(nm(i)); store(name(nm(i))); break;
        case 'STORE_DEREF': if (c.freevars.includes(i.val) ) this.nonlocals.add(nm(i)); store(name(nm(i))); break;
        case 'STORE_FAST_STORE_FAST': store(name(this.mangle(String(i.val[0])))); store(name(this.mangle(String(i.val[1])))); break;
        case 'STORE_FAST_LOAD_FAST': store(name(this.mangle(String(i.val[0])))); push(name(this.mangle(String(i.val[1])))); break;
        case 'STORE_ATTR': { const o = pop(); store({ k: 'attr', o, n: nm(i) }); break; }
        case 'STORE_SUBSCR': { const k = pop(), o = pop(); if (o.k === 'name' && o.id === '__annotations__' && k.k === 'const' && st.length) { const a = pop(); emit({ k: 'ann', t: name(k.v), a, line }); break; } store({ k: 'sub', o, i: k }); break; }
        case 'STORE_SLICE': { const e = pop(), s = pop(), o = pop(); store({ k: 'sub', o, i: { k: 'slice', a: s, b: e } }); break; }
        case 'STORE_ANNOTATION': { const a = pop(); emit({ k: 'ann', t: name(nm(i)), a, line }); break; }
        case 'DELETE_NAME': case 'DELETE_FAST': case 'DELETE_GLOBAL': case 'DELETE_DEREF': if (op === 'DELETE_GLOBAL') this.globals.add(nm(i)); emit({ k: 'del', t: [name(nm(i))], line }); break;
        case 'DELETE_ATTR': emit({ k: 'del', t: [{ k: 'attr', o: pop(), n: nm(i) }], line }); break;
        case 'DELETE_SUBSCR': { const k = pop(), o = pop(); emit({ k: 'del', t: [{ k: 'sub', o, i: k }], line }); break; }
        case 'LOAD_ATTR': { const o = pop(); const e: E = o.k === 'import' && false ? o : { k: 'attr', o, n: nm(i) }; if (this.ge(3, 12) && i.arg & 1) { push(e); push({ k: 'self' }); } else push(e); break; }
        case 'LOAD_METHOD': push({ k: 'attr', o: pop(), n: nm(i) }); push({ k: 'self' }); break;
        case 'LOAD_SUPER_ATTR': case 'LOAD_SUPER_METHOD': { const self = pop(), cls = pop(); const g = pop(); const two = i.arg & 2; const sup: E = { k: 'call', f: g, args: two ? [{ e: cls }, { e: self }] : [] }; const e: E = { k: 'attr', o: sup, n: nm(i) }; if (i.arg & 1) { push(e); push({ k: 'self' }); } else push(e); break; }
        case 'LOAD_SPECIAL': { const o = pop(); if (/exit/.test(i.val)) { push({ k: 'withexit', id: this.nid++, e: o, async: /^__a/.test(i.val) }); push({ k: 'self' }); } else { push({ k: 'enter', e: o, async: /^__a/.test(i.val) }); push({ k: 'self' }); } break; }
        case 'BINARY_SUBSCR': { const k = pop(), o = pop(); push({ k: 'sub', o, i: k }); break; }
        case 'BINARY_SLICE': { const e = pop(), s = pop(), o = pop(); push({ k: 'sub', o, i: { k: 'slice', a: s, b: e } }); break; }
        case 'BINARY_OP': { const r = pop(), l = pop(), o = BINOPS[i.arg]; push(o === '[]' ? { k: 'sub', o: l, i: r } : { k: 'bin', op: o, l, r }); break; }
        case 'COMPARE_OP': { const r = pop(), l = pop(); if (i.val === 'exception match') push({ k: 'excmatch', t: r }); else push({ k: 'cmp', l, ops: [i.val], rs: [r] }); break; }
        case 'IS_OP': case 'CONTAINS_OP': { const r = pop(), l = pop(); push({ k: 'cmp', l, ops: [i.val], rs: [r] }); break; }
        case 'CHECK_EXC_MATCH': push({ k: 'excmatch', t: pop() }); break;
        case 'BUILD_TUPLE': push({ k: 'tuple', items: popn(i.arg) }); break;
        case 'BUILD_LIST': push({ k: 'list', items: popn(i.arg), id: this.nid++ }); break;
        case 'BUILD_SET': push({ k: 'set', items: popn(i.arg), id: this.nid++ }); break;
        case 'BUILD_MAP': { const v = popn(i.arg * 2); push({ k: 'dict', items: Array.from({ length: i.arg }, (_, q) => [v[q * 2], v[q * 2 + 1]]), id: this.nid++ }); break; }
        case 'BUILD_CONST_KEY_MAP': { const ks = pop(), v = popn(i.arg); if (ks.k !== 'const') throw new Fail('clés'); push({ k: 'dict', items: v.map((x, q) => [cst(ks.v.v[q]), x]), id: this.nid++ }); break; }
        case 'STORE_MAP': { const k = pop(), v = pop(), d = pop(); push({ ...d, items: [...d.items, [k, v]] }); break; }
        case 'BUILD_STRING': push({ k: 'fstr', parts: popn(i.arg) }); break;
        case 'BUILD_SLICE': { const l = popn(i.arg); push({ k: 'slice', a: l[0], b: l[1], c: l[2] }); break; }
        case 'FORMAT_VALUE': { const spec = (i.arg & 4) ? pop() : undefined; push({ k: 'fval', e: pop(), conv: ['', 's', 'r', 'a'][i.arg & 3], spec }); break; }
        case 'CONVERT_VALUE': push({ k: 'conv', e: pop(), c: ['', 's', 'r', 'a'][i.arg] }); break;
        case 'FORMAT_SIMPLE': { const e = pop(); push(e.k === 'conv' ? { k: 'fval', e: e.e, conv: e.c } : { k: 'fval', e }); break; }
        case 'FORMAT_WITH_SPEC': { const spec = pop(), e = pop(); push(e.k === 'conv' ? { k: 'fval', e: e.e, conv: e.c, spec } : { k: 'fval', e, spec }); break; }
        case 'BUILD_INTERPOLATION': { const spec = i.arg & 1 ? pop() : undefined; pop(); push({ k: 'fval', e: pop(), conv: ['', 's', 'r', 'a'][i.arg >> 2], spec }); break; }
        case 'BUILD_TEMPLATE': { const vs = pop(), ss = pop(); const parts: E[] = []; const si = ss.k === 'const' ? ss.v.v.map(cst) : ss.items, vi = vs.k === 'const' ? [] : vs.items; si.forEach((s: E, q: number) => { if (s.k === 'const' && s.v) parts.push(s); if (vi[q]) parts.push(vi[q]); }); push({ k: 'fstr', parts, t: true }); break; }
        case 'LIST_APPEND': case 'SET_ADD': { const v = pop(), tg = st[st.length - i.arg]; if (!tg) throw new Fail('pile vide'); if (i.arg === 1 && tg.items) st[st.length - 1] = { ...tg, items: [...tg.items, v] }; else emit({ k: 'append', kind: op === 'SET_ADD' ? 'set' : 'list', id: tg.id, e: v }); break; }
        case 'MAP_ADD': { let k: E, v: E; if (this.ge(3, 8)) { v = pop(); k = pop(); } else { k = pop(); v = pop(); } const tg = st[st.length - i.arg]; if (!tg) throw new Fail('pile vide'); if (i.arg === 1 && tg.k === 'dict') st[st.length - 1] = { ...tg, items: [...tg.items, [k, v]] }; else emit({ k: 'append', kind: 'map', id: tg.id, e: v, key: k }); break; }
        case 'LIST_EXTEND': case 'SET_UPDATE': { const v = pop(), k = st.length - i.arg, l = st[k]; if (!l?.items) throw new Fail('liste'); const add = v.k === 'const' && v.v instanceof PyTuple ? v.v.v.map(cst) : v.k === 'const' && v.v instanceof PySet ? v.v.v.map(cst) : [{ k: 'star', n: 1, e: v }]; st[k] = { ...l, items: [...l.items, ...add] }; break; }
        case 'DICT_UPDATE': case 'DICT_MERGE': { const v = pop(), k = st.length - i.arg, d = st[k]; if (!d?.items) throw new Fail('dict'); st[k] = { ...d, items: [...d.items, ...(v.k === 'dict' && op === 'DICT_MERGE' ? v.items : [[null, v]])] }; break; }
        case 'LIST_TO_TUPLE': { const l = pop(); push({ k: 'tuple', items: l.items }); break; }
        case 'BUILD_TUPLE_UNPACK': case 'BUILD_TUPLE_UNPACK_WITH_CALL': case 'BUILD_LIST_UNPACK': case 'BUILD_SET_UNPACK': { const l = popn(i.arg).flatMap((e) => (e.k === 'tuple' || e.k === 'list' ? e.items : e.k === 'const' && e.v instanceof PyTuple ? e.v.v.map(cst) : [{ k: 'star', n: 1, e }])); push({ k: /LIST/.test(op) ? 'list' : /SET/.test(op) ? 'set' : 'tuple', items: l, id: this.nid++ }); break; }
        case 'BUILD_MAP_UNPACK': case 'BUILD_MAP_UNPACK_WITH_CALL': push({ k: 'dict', items: popn(i.arg & 255).flatMap((e) => (e.k === 'dict' ? e.items : [[null, e]])), id: this.nid++ }); break;
        case 'UNPACK_SEQUENCE': { const src = pop(), u = { id: this.nid++, src, n: i.arg, star: -1 }; for (let q = i.arg - 1; q >= 0; q--) push({ k: 'upitem', u, i: q }); if (!i.arg) emit({ k: 'assign', targets: [{ k: 'list', items: [] }], v: src, line }); break; }
        case 'UNPACK_EX': { const src = pop(), bf = i.arg & 255, af = i.arg >> 8, n = bf + 1 + af, u = { id: this.nid++, src, n, star: bf }; for (let q = n - 1; q >= 0; q--) push({ k: 'upitem', u, i: q }); break; }
        case 'GET_ITER': push({ k: 'iter', e: pop() }); break;
        case 'GET_YIELD_FROM_ITER': push({ k: 'yfrom', e: pop() }); break;
        case 'GET_AITER': push({ k: 'iter', e: pop(), async: true }); break;
        case 'GET_AWAITABLE': { const e = pop(); push({ k: 'awaitable', e }); break; }
        case 'YIELD_FROM': case 'AWAIT_': { const v = pop(), r = pop(); void v; const res: E = r.k === 'awaitable' ? (r.e.k === 'enterres' ? { k: 'withres', id: r.e.id } : r.e.k === 'withexitcall' ? r.e : { k: 'await', e: r.e }) : { k: 'yield', e: r.k === 'yfrom' ? r.e : r, from: true }; push(res); if (op === 'AWAIT_') { term = { t: 'goto', to: t }; } break; }
        case 'YIELD_VALUE': push({ k: 'yield', e: pop() }); if (st[st.length - 1].e.k === 'const' && st[st.length - 1].e.v === null) st[st.length - 1] = { k: 'yield', e: null }; break;
        case 'IMPORT_NAME': { const from = pop(), level = pop(); push({ k: 'import', mod: String(i.val), from: from.k === 'const' ? from.v : 0, level: level.k === 'const' ? Number(level.v) : 0, id: this.nid++ }); break; }
        case 'IMPORT_FROM': push({ k: 'impfrom', m: st[st.length - 1], n: String(i.val) }); break;
        case 'IMPORT_STAR': { const m = pop(); emit({ k: 'from', mod: m.mod, level: m.level, names: [['*', '']], line }); break; }
        case 'KW_NAMES': kwNames = i.val?.v ?? []; break;
        case 'CALL_FUNCTION': { const ver3 = this.ge(3, 6); if (ver3) { const a = kwcall(i.arg, null); callf(pop(), a); } else { const np = i.arg & 255, nk = i.arg >> 8, kv = popn(nk * 2), a: any[] = popn(np).map((e) => ({ e })); for (let q = 0; q < nk; q++) a.push({ e: kv[q * 2 + 1], kw: kv[q * 2].v }); callf(pop(), a); } break; }
        case 'CALL_FUNCTION_VAR': case 'CALL_FUNCTION_KW': case 'CALL_FUNCTION_VAR_KW': { if (op === 'CALL_FUNCTION_KW' && this.ge(3, 6)) { const ns = pop(), a = kwcall(i.arg, ns.v.v); callf(pop(), a); break; } const kw = /KW/.test(op) ? pop() : null, va = /VAR/.test(op) ? pop() : null, np = i.arg & 255, nk = i.arg >> 8, kv = popn(nk * 2), a: any[] = popn(np).map((e) => ({ e })); if (va) a.push({ e: va, star: 1 }); for (let q = 0; q < nk; q++) a.push({ e: kv[q * 2 + 1], kw: kv[q * 2].v }); if (kw) a.push({ e: kw, star: 2 }); callf(pop(), a); break; }
        case 'CALL_METHOD': { const a = kwcall(i.arg, null); pop(); callf(pop(), a); break; }
        case 'CALL': case 'CALL_KW': {
          let names: string[] | null = kwNames;
          kwNames = null;
          if (op === 'CALL_KW') { const ns = pop(); names = ns.v.v; }
          const a = kwcall(i.arg, names), y = pop(), x = pop();
          let f: E;
          if (this.ge(3, 13)) { f = x; if (y.k !== 'null' && y.k !== 'self') a.unshift({ e: y }); }
          else if (x.k === 'null') f = y; else if (y.k === 'self') f = x; else { f = x; a.unshift({ e: y }); }
          if (f.k === 'withexit') { emit({ k: 'withexit', id: f.id }); push(f.async ? { k: 'withexitcall' } : { k: 'null' }); break; }
          if (f.k === 'enter') { const w = st.find((q) => q.k === 'withexit' && q.e === f.e); const we = w ?? st[st.length - 2]; if (!we || we.k !== 'withexit') throw new Fail('with'); push(f.async ? { k: 'enterres', id: we.id } : { k: 'withres', id: we.id }); break; }
          callf(f, a);
          break;
        }
        case 'CALL_FUNCTION_EX': {
          let kw: E | null = null;
          if (this.ge(3, 14)) { kw = pop(); if (kw.k === 'null') kw = null; } else if (i.arg & 1) kw = pop();
          const va = pop();
          let f: E;
          if (this.ge(3, 13)) { const y = pop(); f = pop(); if (y.k !== 'null' && y.k !== 'self') throw new Fail('appel'); } else if (this.ge(3, 11)) { f = pop(); const n = pop(); if (n.k !== 'null') throw new Fail('appel'); } else f = pop();
          callf(f, [...expand(va), ...(kw ? expandKw(kw) : [])]);
          break;
        }
        case 'CALL_INTRINSIC_1': { const v = pop(); if (i.arg === 2) { push({ k: 'star_import', m: v }); emit({ k: 'from', mod: v.mod, level: v.level, names: [['*', '']], line }); st[st.length - 1] = { k: 'null' }; } else if (i.arg === 5) push({ k: 'un', op: '+', e: v }); else if (i.arg === 6) push({ k: 'tuple', items: v.items ?? [{ k: 'star', n: 1, e: v }] }); else if (i.arg === 4) push(v); else if (i.arg === 1) emit({ k: 'expr', e: v, line }), push(NONE); else if (i.arg === 7 || i.arg === 8 || i.arg === 9) push({ k: 'raw', s: ['', '', '', '', '', '', '', '', '**', '*'][i.arg] + (v.k === 'const' ? v.v : ex(v)) }); else if (i.arg === 10) push({ k: 'sub', o: name('Generic'), i: v }); else push({ k: 'call', f: name(`__intrinsic_${i.arg}__`), args: [{ e: v }] }); break; }
        case 'CALL_INTRINSIC_2': { const v = pop(), w = pop(); if (i.arg === 4) push(w); else if (i.arg === 2 || i.arg === 3 || i.arg === 5) push(w); else push({ k: 'call', f: name(`__intrinsic2_${i.arg}__`), args: [{ e: w }, { e: v }] }); break; }
        case 'MAKE_FUNCTION': case 'MAKE_CLOSURE': {
          let nmE: E | null = null;
          if (this.ge(3, 3) && !this.ge(3, 11)) nmE = pop();
          void nmE;
          const co = pop();
          if (co.k !== 'codeobj') throw new Fail('MAKE_FUNCTION');
          const f: E = { k: 'func', code: co.code, defaults: null, kwdefaults: null, ann: null };
          if (this.ge(3, 13)) { /* attributs ajoutés ensuite */ }
          else if (this.ge(3, 6)) { if (i.arg & 8) pop(); if (i.arg & 4) f.ann = pop(); if (i.arg & 2) f.kwdefaults = pop(); if (i.arg & 1) f.defaults = pop(); }
          else { if (op === 'MAKE_CLOSURE') pop(); const nd = i.arg & 255, nk = (i.arg >> 8) & 255, na = (i.arg >> 16) & 0x7fff; if (na) popn(na); if (this.ge(3, 0)) { const d = popn(nd); if (nd) f.defaults = { k: 'tuple', items: d }; const kv = popn(nk * 2); if (nk) f.kwdefaults = { k: 'dict', items: Array.from({ length: nk }, (_, q) => [kv[q * 2], kv[q * 2 + 1]]) }; } else { const d = popn(nd); if (nd) f.defaults = { k: 'tuple', items: d }; } }
          push(f);
          break;
        }
        case 'SET_FUNCTION_ATTRIBUTE': { const f = pop(), v = pop(); if (f.k !== 'func') throw new Fail('attribut de fonction'); const g = { ...f }; if (i.arg === 1) g.defaults = v; else if (i.arg === 2) g.kwdefaults = v; else if (i.arg === 4) g.ann = v; else if (i.arg === 16) g.annotate = v; push(g); break; }
        case 'RETURN_VALUE': { const e = pop(); emit({ k: 'ret', e: e.k === 'iter' ? e.e : e, line }); term = { t: 'end' }; break; }
        case 'RETURN_CONST': emit({ k: 'ret', e: cst(i.val), line }); term = { t: 'end' }; break;
        case 'INTERPRETER_EXIT': term = { t: 'end' }; break;
        case 'RAISE_VARARGS': { const cause = i.arg >= 2 ? pop() : undefined, e = i.arg >= 1 ? pop() : undefined; if (i.arg === 3) pop(); emit({ k: 'raise', e: e?.k === 'asserterr' ? e : e, c: cause, line }); term = { t: 'end' }; break; }
        case 'RERAISE': term = { t: 'reraise' }; break;
        case 'FOR_ITER': { const it = st[st.length - 1]; if (!it) throw new Fail('pile vide'); term = { t: 'for', it, body: b.next, exit: t, async: false }; break; }
        case 'AFOR_ITER': { const it = st[st.length - 1]; if (!it) throw new Fail('pile vide'); term = { t: 'for', it, body: b.next, exit: t, async: true }; break; }
        case 'SETUP_WITH': case 'BEFORE_WITH': { const e = pop(), id2 = this.nid++; push({ k: 'withexit', id: id2, e }); push({ k: 'withres', id: id2 }); break; }
        case 'BEFORE_ASYNC_WITH': { const e = pop(), id2 = this.nid++; push({ k: 'withexit', id: id2, e, async: true }); push({ k: 'enterres', id: id2 }); break; }
        case 'SETUP_ASYNC_WITH': break;
        case 'PUSH_EXC_INFO': { const e = pop(); push({ k: 'exc' }); push(e); break; }
        case 'POP_EXCEPT': { if (this.ge(3, 11)) { const e = st[st.length - 1]; if (e?.k === 'exc') st.pop(); else { const k = st.findLastIndex((q) => q.k === 'exc'); if (k >= 0) st.splice(k, 1); } } else { for (let q = 0; q < 3; q++) { const k = st.findLastIndex((z) => z.k === 'exc'); if (k >= 0) st.splice(k, 1); } } break; }
        case 'BEGIN_FINALLY': push({ k: 'nullfin' }); break;
        case 'POP_FINALLY': { const k = st.findLastIndex((e) => e.k === 'nullfin'); if (k >= 0 && k >= st.length - 1 - i.arg) st.splice(k, 1); break; }
        case 'END_FINALLY': { if (st[st.length - 1]?.k === 'nullfin') { st.pop(); break; } if (!this.ge(3, 8) && !stack0.some((q) => q.k === 'exc') && st.length && st[st.length - 1].k === 'const' && st[st.length - 1].v === null) st.pop(); for (let q = 0; q < 6; q++) { const e = st[st.length - 1]; if (e?.k === 'exc') st.pop(); else break; } if (this.allH.size && stack0.some((q) => q.k === 'exc') && !this.ge(3, 9)) term = { t: 'reraise' }; break; }
        case 'WITH_EXCEPT_START': push({ k: 'withexc' }); break;
        case 'WITH_CLEANUP_START': case 'WITH_CLEANUP': { const k = st.findLastIndex((e) => e.k === 'withexit'); if (k >= 0) { const w = st[k]; emit({ k: 'withexit', id: w.id }); st.splice(k, 1); if (!this.ge(3, 8) && st.length > k && st[k]?.k === 'const' && st[k].v === null) st.splice(k, 1); if (w.async) push({ k: 'awaitable', e: { k: 'withexitcall' } }); } break; }
        case 'WITH_CLEANUP_FINISH': { const e = st[st.length - 1]; if (e?.k === 'withexitcall' || e?.k === 'null') st.pop(); break; }
        case 'GET_LEN': push({ k: 'call', f: name('len'), args: [{ e: st[st.length - 1] }] }); break;
        case 'MATCH_MAPPING': push({ k: 'call', f: name('isinstance'), args: [{ e: st[st.length - 1] }, { e: { k: 'raw', s: 'collections.abc.Mapping' } }] }); break;
        case 'MATCH_SEQUENCE': push({ k: 'call', f: name('isinstance'), args: [{ e: st[st.length - 1] }, { e: { k: 'raw', s: 'collections.abc.Sequence' } }] }); break;
        case 'MATCH_KEYS': { const ks = st[st.length - 1], sj = st[st.length - 2]; if (!sj) throw new Fail('pile vide'); push({ k: 'call', f: name('__match_keys__'), args: [{ e: sj }, { e: ks }] }); if (!this.ge(3, 11)) push({ k: 'cmp', l: st[st.length - 1], ops: ['is not'], rs: [NONE] }); break; }
        case 'MATCH_CLASS': { const ns = pop(), ty = pop(), sj = pop(); push({ k: 'call', f: name('__match_class__'), args: [{ e: sj }, { e: ty }, { e: cst(i.arg) }, { e: ns }] }); if (!this.ge(3, 11)) push({ k: 'cmp', l: st[st.length - 1], ops: ['is not'], rs: [NONE] }); break; }
        case 'COPY_DICT_WITHOUT_KEYS': { const k = pop(); push({ k: 'call', f: name('__dict_without_keys__'), args: [{ e: st[st.length - 1] }, { e: k }] }); break; }
        case 'PRINT_ITEM': emit({ k: 'expr', e: { k: 'call', f: name('print'), args: [{ e: pop() }] }, line }); break; case 'PRINT_NEWLINE': break; case 'PRINT_EXPR': emit({ k: 'expr', e: pop(), line }); break;
        case 'EXEC_STMT': { const l = pop(), g = pop(), b2 = pop(); emit({ k: 'expr', e: { k: 'call', f: name('exec'), args: [{ e: b2 }, { e: g }, { e: l }] }, line }); break; }
        case 'SLICE+0': push({ k: 'sub', o: pop(), i: { k: 'slice' } }); break; case 'SLICE+1': { const a = pop(); push({ k: 'sub', o: pop(), i: { k: 'slice', a } }); break; } case 'SLICE+2': { const z = pop(); push({ k: 'sub', o: pop(), i: { k: 'slice', b: z } }); break; } case 'SLICE+3': { const z = pop(), a = pop(); push({ k: 'sub', o: pop(), i: { k: 'slice', a, b: z } }); break; }
        case 'BUILD_CLASS': { const body = pop(), bases = pop(), nmE = pop(); if (body.k === 'call' && body.f.k === 'func') push({ k: 'class', name: nmE.v, code: body.f.code, args: (bases.items ?? []).map((e: E) => ({ e })), fn: body.f }); else throw new Fail('classe'); break; }
        case 'JUMP_IF_FALSE_OR_POP': break;
        default: throw new Fail(`instruction ${op}`);
      }
      if (term) break;
    }
    if (!term) term = b.next >= 0 && b.succ.length ? { t: 'goto', to: b.succ[0] } : { t: 'end' };
    return { stmts: out, stack: st, term, absorbed: [id] };
  }

  // ---------- Repli des expressions à travers les blocs ----------
  edge(r: R, which: 'T' | 'F'): E[] { const t = r.term as any; return t.keep === which ? [...r.stack, t.c] : r.stack; }
  #same(a: E[], b: E[]) { return a.length === b.length && a.every((x, i) => x === b[i]); }
  barrier = new Set<number>();
  setBarrier(ctx: Ctx) { const b = new Set(ctx.stops); for (let l = ctx.loop; l; l = l.up) { b.add(l.head); b.add(l.follow); b.add(l.cont); b.add(l.alias); } this.barrier = b; }
  sole(id: number, abs: Set<number>): boolean { const b = this.blocks.get(id); return !!b && !this.barrier.has(id) && b.preds.every((p) => abs.has(p)) && !this.allH.has(id) && !this.loops.has(id) && id !== this.entry; }
  fold(id: number, stack: E[], pure = false, depth = 0): R | null {
    if (depth > 60) return pure ? null : this.exec(id, stack);
    const r = this.exec(id, stack);
    if (pure && r.stmts.length) return null;
    const abs = new Set([id]), b0 = this.blocks.get(id)!;
    const chainOk = (x: number) => { const a = this.blocks.get(x)!.chain; return a.length === b0.chain.length && a.every((h, i) => h === b0.chain[i]); };
    const sub = (x: number, st: E[]): R | null => { if (!this.sole(x, abs) || !chainOk(x)) return null; try { const q = this.fold(x, st, true, depth + 1); return q && !q.stmts.length ? q : null; } catch (e) { if (e instanceof Fail) return null; throw e; } };
    const take = (...qs: (R | null)[]) => { for (const q of qs) if (q) for (const x of q.absorbed) abs.add(x); };
    for (let guard = 0; guard < 400; guard++) {
      const t = r.term;
      if (t.t === 'goto') {
        if (!this.sole(t.to, abs) || !chainOk(t.to)) break;
        const q = this.exec(t.to, r.stack);
        if (pure && q.stmts.length) { if (depth) return null; break; }
        r.stmts.push(...q.stmts); r.stack = q.stack; r.term = q.term; abs.add(t.to);
        continue;
      }
      if (t.t !== 'cond' || t.c.k === 'excmatch') break;
      const c = t.c, top = r.stack[r.stack.length - 1], dupTop = !t.keep && top !== undefined && top === c;
      const sT = this.edge(r, 'T'), sF = this.edge(r, 'F');
      const fT = sub(t.T, sT), fF = sub(t.F, sF);
      const set = (stack2: E[], term: Term, ...qs: (R | null)[]) => { r.stack = stack2; r.term = term; take(...qs); };
      const andE = (a: E, z: E): E => ({ k: 'bool', op: 'and', l: a, r: z }), orE = (a: E, z: E): E => ({ k: 'bool', op: 'or', l: a, r: z }), notE = (a: E): E => negate(a);
      const base = t.keep || dupTop ? (dupTop ? r.stack.slice(0, -1) : r.stack) : r.stack;
      // Comparaison enchaînée : a < b < c
      if (c.k === 'cmp') {
        const mid = t.keep ? r.stack[r.stack.length - 1] : dupTop ? r.stack[r.stack.length - 2] : top;
        if (mid !== undefined && mid === c.rs[c.rs.length - 1] && this.dupd.has(mid)) {
          const base2 = t.keep ? r.stack.slice(0, -1) : dupTop ? r.stack.slice(0, -2) : r.stack.slice(0, -1);
          const merge = (e: E): E | null => (e.k === 'cmp' && e.l === mid ? { k: 'cmp', l: c.l, ops: [...c.ops, ...e.ops], rs: [...c.rs, ...e.rs] } : null);
          if (t.keep === 'F' || (dupTop && !t.keep)) {
            // forme valeur : le bloc F retire la valeur du milieu
            if (fT && fF && fF.term.t === 'goto') {
              const tv = fT.stack[fT.stack.length - 1], m = tv && merge(tv);
              if (m && fT.term.t === 'goto' && fT.term.to === fF.term.to && this.#same(fT.stack.slice(0, -1), base2)) { set([...base2, m], { t: 'goto', to: fT.term.to }, fT, fF); continue; }
              if (m && fT.term.t === 'end') break;
            }
            // return a < b < c : T rend directement la valeur
            if (fF && this.sole(t.T, abs) && chainOk(t.T)) { const q = this.exec(t.T, sT); const s0 = q.stmts[0]; const m = q.stmts.length === 1 && s0.k === 'ret' && merge(s0.e); if (m && q.term.t === 'end') { const z = this.sole(t.F, abs) ? this.exec(t.F, sF) : null; if (z && z.stmts.length === 1 && z.stmts[0].k === 'ret') { r.stmts.push({ k: 'ret', e: m }); r.stack = base2; r.term = { t: 'end' }; abs.add(t.T); abs.add(t.F); break; } } }
          }
          if (!t.keep && !dupTop && fT && fT.term.t === 'cond') {
            const m = merge(fT.term.c);
            if (m && this.#same(fT.stack, base2)) {
              const tt = fT.term;
              if (fF && this.#same(fF.stack, base2) && fF.term.t === 'goto' && fF.term.to === tt.F) { set(base2, { t: 'cond', c: m, T: tt.T, F: tt.F, keep: tt.keep }, fT, fF); continue; }
              if (fF && fF.term.t === 'goto' && fF.term.to === tt.T) { set(base2, { t: 'cond', c: m, T: tt.T, F: tt.F, keep: tt.keep }, fT, fF); continue; }
              // F : POP_TOP suivi d'une copie du code de sortie
              if (this.sole(t.F, abs) && chainOk(t.F) && !tt.keep) { try { const z = this.exec(t.F, sF), y = this.exec(tt.F, base2); if (key(z) === key(y)) { set(base2, { t: 'cond', c: m, T: tt.T, F: tt.F }, fT); abs.add(t.F); continue; } } catch { /* autre forme */ } }
            }
          }
        }
      }
      // Valeur : x or y / x and y (valeur conservée sur une arête)
      if (t.keep === 'F' || (dupTop && fT)) {
        const M = t.F;
        if (fT) {
          if (fT.term.t === 'goto' && fT.term.to === M && fT.stack.length === base.length + 1 && this.#same(fT.stack.slice(0, -1), base)) { const v = fT.stack[fT.stack.length - 1]; set([...base, andE(c, v)], { t: 'goto', to: M }, fT); continue; }
          if (fT.term.t === 'cond') { const q = fT.term, qTop = fT.stack[fT.stack.length - 1], qDup = !q.keep && qTop === q.c, qb = qDup ? fT.stack.slice(0, -1) : fT.stack; if ((q.keep === 'F' || qDup) && q.F === M && this.#same(qb, base)) { const e = andE(c, q.c); set(t.keep ? base : [...base, e], { t: 'cond', c: e, T: q.T, F: M, keep: t.keep }, fT); continue; } }
        }
      }
      if (t.keep === 'T' || (dupTop && fF)) {
        const M = t.T;
        if (fF) {
          if (fF.term.t === 'goto' && fF.term.to === M && fF.stack.length === base.length + 1 && this.#same(fF.stack.slice(0, -1), base)) { const v = fF.stack[fF.stack.length - 1]; set([...base, orE(c, v)], { t: 'goto', to: M }, fF); continue; }
          if (fF.term.t === 'cond') { const q = fF.term, qTop = fF.stack[fF.stack.length - 1], qDup = !q.keep && qTop === q.c, qb = qDup ? fF.stack.slice(0, -1) : fF.stack; if ((q.keep === 'T' || qDup) && q.T === M && this.#same(qb, base)) { const e = orE(c, q.c); set(t.keep ? base : [...base, e], { t: 'cond', c: e, T: M, F: q.F, keep: t.keep }, fF); continue; } }
        }
      }
      if (!t.keep && !dupTop) {
        // Conditions composées
        if (fT && fT.term.t === 'cond') { const q = fT.term, qTop = fT.stack[fT.stack.length - 1], qDup = !q.keep && qTop === q.c, qb = qDup ? fT.stack.slice(0, -1) : fT.stack; if (this.#same(qb, r.stack)) { if (!q.keep && !qDup) { if (this.eqT(q.F, t.F)) { set(r.stack, { t: 'cond', c: andE(c, q.c), T: q.T, F: this.alias(t.F) }, fT); continue; } if (this.eqT(q.T, t.F)) { set(r.stack, { t: 'cond', c: orE(notE(c), q.c), T: this.alias(t.F), F: q.F }, fT); continue; } } else if ((q.keep === 'T' || qDup) && q.F === t.F) { const e = andE(c, q.c); set(qDup ? [...r.stack, e] : r.stack, { t: 'cond', c: e, T: q.T, F: q.F, keep: q.keep }, fT); continue; } else if (q.keep === 'F' && q.T === t.F) { const e = orE(notE(c), q.c); set(r.stack, { t: 'cond', c: e, T: q.T, F: q.F, keep: 'F' }, fT); continue; } } }
        if (fF && fF.term.t === 'cond') { const q = fF.term, qTop = fF.stack[fF.stack.length - 1], qDup = !q.keep && qTop === q.c, qb = qDup ? fF.stack.slice(0, -1) : fF.stack; if (this.#same(qb, r.stack)) { if (!q.keep && !qDup) { if (this.eqT(q.T, t.T)) { set(r.stack, { t: 'cond', c: orE(c, q.c), T: this.alias(t.T), F: q.F }, fF); continue; } if (this.eqT(q.F, t.T)) { set(r.stack, { t: 'cond', c: orE(c, notE(q.c)), T: this.alias(t.T), F: q.T }, fF); continue; } } else if ((q.keep === 'F' || qDup) && q.T === t.T) { const e = orE(c, q.c); set(qDup ? [...r.stack, e] : r.stack, { t: 'cond', c: e, T: q.T, F: q.F, keep: q.keep }, fF); continue; } else if (q.keep === 'T' && q.F === t.T) { const e = andE(notE(c), q.c); set(r.stack, { t: 'cond', c: e, T: q.T, F: q.F, keep: 'T' }, fF); continue; } } }
        // Expression conditionnelle
        if (fT && fF && fT.term.t === 'goto' && fF.term.t === 'goto' && fT.term.to === fF.term.to && fT.stack.length === r.stack.length + 1 && fF.stack.length === r.stack.length + 1 && this.#same(fT.stack.slice(0, -1), r.stack) && this.#same(fF.stack.slice(0, -1), r.stack)) { const a = fT.stack[fT.stack.length - 1], z = fF.stack[fF.stack.length - 1]; set([...r.stack, { k: 'tern', c, a, b: z }], { t: 'goto', to: fT.term.to }, fT, fF); continue; }
        // Deux branches pures qui se rejoignent en condition (x if c else y utilisé comme test)
        if (fT && fF && fT.term.t === 'cond' && fF.term.t === 'cond' && !fT.term.keep && !fF.term.keep && fT.term.T === fF.term.T && fT.term.F === fF.term.F && this.#same(fT.stack, r.stack) && this.#same(fF.stack, r.stack)) { set(r.stack, { t: 'cond', c: { k: 'tern', c, a: fT.term.c, b: fF.term.c }, T: fT.term.T, F: fT.term.F }, fT, fF); continue; }
      }
      break;
    }
    r.absorbed = [...abs];
    return r;
  }

  // ---------- Structuration ----------
  reach(a: number, ctx: Ctx): Set<number> {
    const r = new Set<number>(), q = [a];
    while (q.length) { const n = q.pop()!; if (r.has(n)) continue; r.add(n); if (ctx.stops.has(n) || n === ctx.loop?.head || n === ctx.loop?.follow || n === ctx.loop?.cont || n === ctx.loop?.alias) continue; const b = this.blocks.get(n); if (!b) continue; if (ctx.tryH >= 0 && !b.chain.includes(ctx.tryH)) continue; q.push(...b.succ); for (const h of b.chain) if (!ctx.chain.includes(h) && this.kinds.get(h) !== 'with') q.push(h); }
    return r;
  }
  first(s: Iterable<number>): number { let best = -1, br = Infinity; for (const x of s) { const k = this.rpo.get(x) ?? x + 1e6; if (k < br) { br = k; best = x; } } return best; }
  active = new Map<number, number>(); dups = 0;
  seq(start: number, stack: E[], ctx: Ctx, firstLoop = false): S[] {
    const mine: number[] = [];
    try { return this.seq0(start, stack, ctx, firstLoop, mine); } finally { for (const x of mine) { const n = this.active.get(x)! - 1; if (n) this.active.set(x, n); else this.active.delete(x); } }
  }
  /** Un bloc atteint par deux chemins est recopié (même sens) ; un cycle non reconnu est un échec. */
  seq0(start: number, stack: E[], ctx: Ctx, firstLoop: boolean, mine: number[]): S[] {
    if (ctx.depth > 120) throw new Fail('imbrication excessive');
    const out: S[] = [];
    let cur = start, st = stack, first = firstLoop;
    for (let g = 0; ; g++) {
      if (g > 5000) throw new Fail('boucle de structuration');
      const b = this.blocks.get(cur);
      if (!b) throw new Fail(`bloc ${cur}`);
      if (ctx.stops.has(cur)) { this.note(cur, st); return out; }
      if (ctx.tryH >= 0 && !b.chain.includes(ctx.tryH)) { out.push({ k: 'exit', to: cur, stack: st }); return out; }
      if (ctx.loop && !first && (cur === ctx.loop.head || cur === ctx.loop.cont)) { out.push({ k: 'continue' }); return out; }
      if (ctx.loop && (cur === ctx.loop.follow || (!first && cur === ctx.loop.alias && cur !== ctx.loop.head))) { if (cur === ctx.loop.follow) this.note(cur, st); out.push({ k: 'break' }); return out; }
      if (b.chain.length > ctx.chain.length) { const r = this.tryRegion(cur, st, ctx); out.push(...r.stmts); if (r.next < 0) return out; cur = r.next; st = r.stack; first = false; continue; }
      if (this.loops.has(cur) && !ctx.open.has(cur) && !first) { const r = this.loop(cur, st, ctx); out.push(...r.stmts); if (r.next < 0) return out; cur = r.next; st = r.stack; continue; }
      first = false;
      this.setBarrier(ctx);
      const r = this.fold(cur, st)!;
      const dupOk = r.term.t === 'end' && r.stmts.length <= 6;
      for (const a of r.absorbed) { if (this.emitted.has(a) && !dupOk) { const bb = this.blocks.get(a)!; const z = this.exec(a, st); if (!(z.stmts.length === 0 || (z.stmts.length <= 3 && !bb.succ.length))) { if (this.active.has(a)) throw new Fail('cycle non reconnu'); if (++this.dups > 60) throw new Fail(`trop de blocs partagés`); } } this.emitted.add(a); this.active.set(a, (this.active.get(a) ?? 0) + 1); mine.push(a); }
      out.push(...r.stmts);
      st = r.stack;
      const t = r.term;
      if (t.t === 'end') return out;
      if (t.t === 'reraise') { out.push({ k: 'reraise' }); return out; }
      if (t.t === 'goto') { cur = t.to; continue; }
      if (t.t === 'for') { const z = this.forLoop(cur, r, ctx); out.push(...z.stmts); if (z.next < 0) return out; cur = z.next; st = z.stack; continue; }
      // condition
      const w = this.rotated(cur, r, ctx);
      if (w) { out.push(...w.stmts); if (w.next < 0) return out; cur = w.next; st = w.stack; continue; }
      const { T, F, c } = t, sT = this.edge(r, 'T'), sF = this.edge(r, 'F');
      if (T === F) { out.push({ k: 'expr', e: c }); cur = T; st = sT; continue; }
      const RT = this.reach(T, ctx), RF = this.reach(F, ctx);
      const inter = [...RT].filter((x) => RF.has(x)), ordinary = inter.filter((x) => x !== ctx.loop?.head && x !== ctx.loop?.follow && x !== ctx.loop?.cont && x !== ctx.loop?.alias);
      let M = ordinary.length ? this.first(ordinary) : -1;
      if (M < 0 && inter.length) { if (ctx.loop && inter.includes(ctx.loop.cont)) M = ctx.loop.cont; else if (ctx.loop && inter.includes(ctx.loop.head)) M = ctx.loop.head; else if (ctx.loop && inter.includes(ctx.loop.follow)) M = ctx.loop.follow; else if (ctx.loop && inter.includes(ctx.loop.alias)) M = ctx.loop.alias; }
      const bodyFirstT = T < F;
      const sub = (x: number, s: E[], stop: number) => this.seq(x, s, { ...ctx, stops: stop >= 0 ? new Set([...ctx.stops, stop]) : ctx.stops, depth: ctx.depth + 1 });
      if (M >= 0 && M !== T && M !== F) {
        const a = sub(T, sT, M), z = sub(F, sF, M);
        out.push(bodyFirstT || !z.length ? { k: 'if', c, a, b: z } : { k: 'if', c: negate(c), a: z, b: a });
        const es = this.entryStack.get(M);
        cur = M; st = es ?? r.stack;
        continue;
      }
      if (M === F) { const a = sub(T, sT, F); if (a.length) out.push({ k: 'if', c, a, b: [] }); else if (!isPure(c)) out.push({ k: 'expr', e: c }); cur = F; st = this.entryStack.get(F) && !t.keep ? sF : sF; continue; }
      if (M === T) { const z = sub(F, sF, T); if (z.length) out.push({ k: 'if', c: negate(c), a: z, b: [] }); else if (!isPure(c)) out.push({ k: 'expr', e: c }); cur = T; st = sT; continue; }
      // Pas de point de rencontre : la branche qui suit immédiatement forme le corps du « if »
      const endsT = !this.falls(RT, ctx), endsF = !this.falls(RF, ctx);
      if (bodyFirstT ? endsT || !endsF : endsT && !endsF) { out.push({ k: 'if', c, a: sub(T, sT, -1), b: [] }); cur = F; st = sF; }
      else { out.push({ k: 'if', c: negate(c), a: sub(F, sF, -1), b: [] }); cur = T; st = sT; }
    }
  }
  falls(r: Set<number>, ctx: Ctx): boolean { for (const x of r) if (ctx.stops.has(x) || (ctx.tryH >= 0 && !this.blocks.get(x)?.chain.includes(ctx.tryH))) return true; return false; }
  entryStack = new Map<number, E[]>();
  note(id: number, st: E[]) { if (!this.entryStack.has(id)) this.entryStack.set(id, st); else { const p = this.entryStack.get(id)!; if (p.length !== st.length) throw new Fail('piles différentes'); for (let i = 0; i < p.length; i++) if (p[i] !== st[i] && ex(p[i]) !== ex(st[i])) throw new Fail('piles différentes'); } }
  /** Boucle while retournée : if c: do … while c. */
  rotated(cur: number, r: R, ctx: Ctx): { stmts: S[]; next: number; stack: E[] } | null {
    const t = r.term as any;
    for (const [B, X, pos] of [[t.T, t.F, true], [t.F, t.T, false]] as [number, number, boolean][]) {
      const body = this.loops.get(B);
      if (!body || ctx.open.has(B) || body.has(X)) continue;
      const want = ex(pos ? t.c : negate(t.c));
      let L = -1;
      for (const q of [...body].sort((a, z) => a - z)) {
        if (q === B && body.size > 1) continue;
        let f: R | null = null;
        try { f = this.fold(q, r.stack, true); } catch (e) { if (!(e instanceof Fail)) throw e; }
        if (!f || f.term.t !== 'cond' || f.term.keep || !this.#same(f.stack, r.stack)) continue;
        const ft = f.term;
        if ((ft.T === B && this.sameExit(ft.F, X) && ex(ft.c) === want) || (ft.F === B && this.sameExit(ft.T, X) && ex(negate(ft.c)) === want)) { L = q; for (const a of f.absorbed) this.emitted.add(a); break; }
      }
      if (L < 0) continue;
      const follow = this.loopFollow(body, X, ctx, new Set([X]));
      const loop: Loop = { head: B, follow: follow.follow, cont: L, alias: this.alias(follow.follow), up: ctx.loop };
      const st = r.stack;
      const bd = this.seq(B, st, { ...ctx, loop, open: new Set([...ctx.open, B]), stops: new Set(), depth: ctx.depth + 1 }, true);
      const els = follow.follow !== X ? this.seq(X, st, { ...ctx, stops: new Set([...ctx.stops, follow.follow]), depth: ctx.depth + 1 }) : [];
      return { stmts: [{ k: 'while', c: pos ? t.c : negate(t.c), body: trimCont(bd), else: els }], next: follow.follow, stack: this.entryStack.get(follow.follow) ?? st };
    }
    return null;
  }
  eqT(a: number, b: number): boolean { return a === b || this.alias(a) === this.alias(b); }
  /** Destination finale d'un bloc qui n'est qu'un saut. */
  alias(x: number): number { for (let g = 0; g < 8; g++) { const b = this.blocks.get(x); if (!b || this.barrier.has(x) || b.succ.length !== 1 || !b.ins.every((i) => NOPS.has(i.op) || JUMP.test(i.op))) return x; x = b.succ[0]; } return x; }
  sameExit(a: number, b: number): boolean { if (a === b) return true; const A = this.blocks.get(a), B = this.blocks.get(b); if (!A || !B) return false; if (A.succ.length || B.succ.length) { const j = (x: Blk) => (x.ins.every((i) => NOPS.has(i.op) || JUMP.test(i.op)) && x.succ.length === 1 ? x.succ[0] : x.id); return j(A) === j(B); } return A.ins.filter((i) => !NOPS.has(i.op)).map((i) => i.op + i.text).join() === B.ins.filter((i) => !NOPS.has(i.op)).map((i) => i.op + i.text).join(); }
  /** Suite d'une boucle : point où arrivent les « break ». */
  loopFollow(body: Set<number>, exit: number, ctx: Ctx, known: Set<number>): { follow: number } {
    const outs = new Set<number>();
    const visit = new Set<number>(body);
    // Les gestionnaires d'exception internes peuvent aussi sortir de la boucle
    for (const id of body) for (const h of this.blocks.get(id)!.chain) if (!ctx.chain.includes(h)) for (const x of this.reachAll(h)) visit.add(x);
    for (const id of body) for (const s of this.blocks.get(id)!.succ) if (!body.has(s) && !known.has(s)) outs.add(s);
    void visit;
    const RX = exit >= 0 ? this.reach(exit, { ...ctx, loop: ctx.loop }) : new Set<number>();
    for (const o of outs) { const RO = this.reach(o, ctx); if (exit >= 0 && RO.has(exit)) continue; if (exit >= 0) { const j = this.first([...RO].filter((x) => RX.has(x) && x !== ctx.loop?.head && x !== ctx.loop?.cont)); if (j >= 0) return { follow: j }; } }
    if (exit >= 0 && outs.size && ![...RX].some((x) => ctx.stops.has(x) || x === ctx.loop?.head || x === ctx.loop?.cont || x === ctx.loop?.follow)) { const mx = Math.max(...RX), J = new Set<number>(); for (const o of outs) for (const x of this.reach(o, ctx)) if (x > mx && !body.has(x)) J.add(x); if (J.size) return { follow: this.first(J) }; }
    return { follow: exit };
  }
  forLoop(cur: number, r: R, ctx: Ctx): { stmts: S[]; next: number; stack: E[] } {
    const t = r.term as any, st = r.stack, base = st.slice(0, -1), body = this.loops.get(cur) ?? new Set([cur]);
    const { follow } = this.loopFollow(body, t.exit, ctx, new Set([t.exit]));
    const loop: Loop = { head: cur, follow, cont: cur, alias: this.alias(follow), up: ctx.loop };
    const it = t.it.k === 'iter' ? t.it.e : t.it;
    this.emitted.add(cur);
    const bd = trimCont(this.seq(t.body, [...st, { k: 'foritem' }], { ...ctx, loop, open: new Set([...ctx.open, cur]), stops: new Set(), depth: ctx.depth + 1 }));
    const norm = this.normalize(bd);
    const ft = norm.findIndex((s) => s.k === 'fortarget');
    let target: E = name('_');
    if (ft >= 0) { if (ft > 0) throw new Fail('cible de boucle'); target = norm[ft].t; norm.splice(ft, 1); } else throw new Fail('cible de boucle absente');
    const els = follow !== t.exit ? this.seq(t.exit, base, { ...ctx, stops: new Set([...ctx.stops, follow]), depth: ctx.depth + 1 }) : [];
    return { stmts: [{ k: 'for', t: target, it, body: norm, else: els, async: t.async || t.it.async }], next: follow, stack: this.entryStack.get(follow) && follow !== t.exit ? this.entryStack.get(follow)! : base };
  }
  loop(head: number, st: E[], ctx: Ctx): { stmts: S[]; next: number; stack: E[] } {
    this.setBarrier(ctx);
    const body = this.loops.get(head)!, r = this.fold(head, st)!;
    if (r.term.t === 'for' && !r.stmts.length) { for (const a of r.absorbed) this.emitted.add(a); return this.forLoop(head, r, ctx); }
    const inLoop = (x: number) => body.has(x);
    if (r.term.t === 'cond' && !r.stmts.length && !r.term.keep) {
      const { T, F, c } = r.term, tin = inLoop(T), fin = inLoop(F);
      if (tin !== fin) {
        const B = tin ? T : F, X = tin ? F : T;
        for (const a of r.absorbed) this.emitted.add(a);
        const { follow } = this.loopFollow(body, X, ctx, new Set([X]));
        // copie du test en bas de boucle
        let cont = head;
        const open = new Set([...ctx.open, head]);
        const want = ex(tin ? c : negate(c));
        for (const q of [...body].sort((a, z) => a - z)) { if (q === head) continue; let f: R | null = null; try { f = this.fold(q, r.stack, true); } catch (e) { if (!(e instanceof Fail)) throw e; } if (f && f.term.t === 'cond' && !f.term.keep && this.#same(f.stack, r.stack) && ((f.term.T === B && this.sameExit(f.term.F, X) && ex(f.term.c) === want) || (f.term.F === B && this.sameExit(f.term.T, X) && ex(negate(f.term.c)) === want))) { cont = q; open.add(B); for (const a of f.absorbed) this.emitted.add(a); break; } }
        const loop: Loop = { head, follow, cont, alias: this.alias(follow), up: ctx.loop };
        const bd = this.seq(B, r.stack, { ...ctx, loop, open, stops: new Set(), depth: ctx.depth + 1 }, B !== head && open.has(B));
        const els = follow !== X ? this.seq(X, r.stack, { ...ctx, stops: new Set([...ctx.stops, follow]), depth: ctx.depth + 1 }) : [];
        return { stmts: [{ k: 'while', c: tin ? c : negate(c), body: trimCont(bd), else: els }], next: follow, stack: this.entryStack.get(follow) ?? r.stack };
      }
    }
    // while True
    const outs = new Set<number>();
    for (const id of body) for (const s of this.blocks.get(id)!.succ) if (!body.has(s)) outs.add(s);
    let follow = -1;
    const live = [...outs].filter((o) => { const b = this.blocks.get(o)!; return !(b.succ.length === 0); });
    if (live.length === 1) follow = live[0];
    else if (live.length > 1) { let inter: Set<number> = this.reach(live[0], ctx); for (const o of live.slice(1)) { const R0 = this.reach(o, ctx); inter = new Set([...inter].filter((x) => R0.has(x))); } follow = inter.size ? this.first(inter) : Math.max(...live); }
    else if (outs.size === 1 && [...outs][0] > Math.max(...body) && this.blocks.get([...outs][0])!.preds.length >= 1) follow = -1;
    const loop: Loop = { head, follow, cont: head, alias: this.alias(follow), up: ctx.loop };
    const bd = this.seq(head, st, { ...ctx, loop, open: new Set([...ctx.open, head]), stops: new Set(), depth: ctx.depth + 1 }, true);
    return { stmts: [{ k: 'while', c: cst(true), body: trimCont(bd), else: [] }], next: follow, stack: follow >= 0 ? this.entryStack.get(follow) ?? st : st };
  }
  handlerStack(h: number, st: E[]): E[] { const d = this.depthOf.get(h); const base = this.ge(3, 11) ? st.slice(0, d ?? st.length) : st.slice(); if (this.ge(3, 11)) return [...base, { k: 'exc' }]; const n = this.ge(3, 7) ? 6 : this.ver[0] === 2 ? 3 : 6; return [...base, ...Array.from({ length: n }, () => ({ k: 'exc' }) as E)]; }
  tryRegion(b: number, st: E[], ctx: Ctx): { stmts: S[]; next: number; stack: E[] } {
    const chain = this.blocks.get(b)!.chain, h = chain[chain.length - ctx.chain.length - 1], kind = this.kinds.get(h)!;
    const inner: Ctx = { ...ctx, chain: [h, ...ctx.chain], tryH: h, stops: new Set(), depth: ctx.depth + 1 };
    if (kind === 'egroup') throw new Fail('except* non pris en charge');
    // Pile à l'entrée du gestionnaire
    let base = st;
    if (kind === 'with') { const k = st.findLastIndex((e) => e.k === 'withexit'); base = this.ge(3, 11) ? st : st.slice(0, k + 1); if (k < 0) throw new Fail('with sans gestionnaire'); }
    else if (!this.ge(3, 11)) base = st;
    const bodyS = this.seq(b, st, inner);
    const exits = collectExits(bodyS);
    const hs = this.handlerStack(h, kind === 'with' && this.ge(3, 11) ? st : base);
    // Sorties du gestionnaire : ce qui suit POP_EXCEPT
    const RH = this.reachAll(h), hx = new Set<number>();
    for (const x of RH) { const bk = this.blocks.get(x)!; if (bk.ins.some((i) => i.op === 'POP_EXCEPT')) { let l = bk; for (let g = 0; g < 6; g++) { const tail = l.ins[l.ins.length - 1]; if (JUMP.test(tail.op)) { hx.add(l.succ[0]); break; } if (l.succ.length !== 1) break; const nx = this.blocks.get(l.succ[0])!; if (nx.preds.length > 1) { hx.add(nx.id); break; } l = nx; } } }
    const targets = [...new Set(exits.map((e) => e.to as number))];
    const isLoopT = (x: number) => { for (let l = ctx.loop; l; l = l.up) if (x === l.head || x === l.follow || x === l.cont || x === l.alias) return true; return false; };
    let follow = -1;
    const pend = exits.filter((e) => e.stack.length > st.length - (kind === 'with' ? 1 : 0) && !(kind === 'with' && e.stack.length <= st.length));
    const pendT = new Set(pend.map((e) => e.to));
    const cand = targets.filter((x) => !isLoopT(x) && !pendT.has(x));
    if (kind === 'except') {
      const plain = [...hx].filter((x) => x !== undefined && !isLoopT(x));
      const reachX = new Set<number>();
      for (const c of cand) for (const x of this.reach(c, ctx)) reachX.add(x);
      const joins = plain.filter((x) => reachX.has(x));
      if (joins.length) { follow = this.first(joins); }
      else if (cand.length) { const live = cand.filter((x) => this.blocks.get(x)!.succ.length > 0); follow = live.length ? Math.max(...live) : plain.length === 1 ? plain[0] : cand.length === 1 ? cand[0] : -1; }
      else if (plain.length) follow = this.first(plain);
      if (follow >= 0 && plain.length && !joins.length && cand.length && plain.some((p) => !this.reach(follow, ctx).has(p))) { const all = new Set(this.reach(follow, ctx)); const j = plain.map((p) => [...this.reach(p, ctx)].filter((x) => all.has(x))).filter((x) => x.length).map((x) => this.first(x)); if (j.length) follow = this.first(j); }
    } else {
      // with / finally : la sortie normale est la plus lointaine avant le gestionnaire
      const before = cand.filter((x) => x < h || this.blocks.get(x)!.succ.length > 0);
      follow = before.length ? Math.max(...before.filter((x) => x < h), -1) : -1;
      if (follow < 0 && cand.length) follow = cand.length === 1 ? cand[0] : Math.max(...cand);
    }
    const outer: Ctx = { ...ctx, stops: follow >= 0 ? new Set([...ctx.stops, follow]) : ctx.stops, depth: ctx.depth + 1 };
    if (kind === 'except') {
      const entryFollow = exits.find((e) => e.to === follow);
      if (entryFollow) this.note(follow, entryFollow.stack);
      const handlers = this.handlers(h, hs, outer);
      // else : sorties normales qui ne vont pas directement à la suite
      let els: S[] = [];
      const normals = cand.filter((x) => x !== follow && !this.terminal(x));
      const body = this.resolve(bodyS, (e) => { if (e.to === follow) { this.note(follow, e.stack); return []; } if (normals.length === 1 && e.to === normals[0] && exits.filter((q) => q.to === e.to).length >= 1 && isTail(bodyS, e)) { if (!els.length) els = this.seq(e.to, e.stack, outer); return []; } return this.seq(e.to, e.stack, outer); });
      return { stmts: [{ k: 'try', body, handlers, else: els, fin: null }], next: follow, stack: follow >= 0 ? this.entryStack.get(follow) ?? st : st };
    }
    if (kind === 'with') {
      const wi = st.findLastIndex((e) => e.k === 'withexit'), w = st[wi], id = w.id;
      for (const x of RH) if (!this.reach(follow, ctx).has(x) && !targets.some((z) => this.reachAll(z).has(x))) this.emitted.add(x);
      this.emitted.add(h);
      let bodyN = bodyS;
      const strip = (l: S[]): S[] => { const k = l.findIndex((s) => s.k === 'withexit' && s.id === id); return k >= 0 ? [...l.slice(0, k), ...l.slice(k + 1)] : l; };
      let rest: S[] = [], next = -1, rs: E[] = st.slice(0, wi);
      let restDone = false;
      const normal = exits.filter((e) => e.to === follow);
      bodyN = this.resolve(bodyS, (e) => { if (e.to === follow && normal.length) return []; return strip(this.seq(e.to, e.stack, { ...ctx, depth: ctx.depth + 1, stops: ctx.stops })); });
      if (follow >= 0 && normal.length) {
        // La suite commence par l'appel de __exit__
        const r = this.fold(follow, normal[0].stack)!;
        const k = r.stmts.findIndex((s) => s.k === 'withexit' && s.id === id);
        if (k < 0 || k > 0) { if (k !== 0) { rest = strip(this.seq(follow, normal[0].stack, { ...ctx, depth: ctx.depth + 1 })); restDone = true; } }
        if (!restDone) { for (const a of r.absorbed) this.emitted.add(a); rest = r.stmts.slice(1); if (r.term.t === 'goto') { next = r.term.to; rs = r.stack; } else { const l: S[] = []; this.emitted.delete(follow); const z = strip(this.seq(follow, normal[0].stack, { ...ctx, depth: ctx.depth + 1 })); rest = z; void l; next = -1; } }
      }
      const nb = this.normalize(bodyN);
      let as: E | undefined;
      const ai = nb.findIndex((s) => s.k === 'withas' && s.id === id);
      if (ai === 0) { as = nb[0].t; nb.shift(); } else if (ai > 0) throw new Fail('cible de with');
      return { stmts: [{ k: 'with', items: [{ e: w.e, as }], body: nb, async: w.async }, ...rest], next, stack: rs };
    }
    // finally
    if (!this.ge(3, 9)) {
      // Corps unique, atteint aussi par le chemin normal
      const fin = this.finallyBody(h, hs, ctx);
      const body = this.resolve(bodyS, (e) => (this.toFinally(e.to, h) ? [] : this.seq(e.to, e.stack, { ...ctx, depth: ctx.depth + 1 })));
      const after = this.afterFinally(h);
      return { stmts: [{ k: 'try', body, handlers: [], else: [], fin: fin }], next: after, stack: st };
    }
    const fin = this.finallyBody(h, hs, ctx), sig = fin.map((s) => skey(s));
    const strip = (l: S[]): S[] => { const n = sink(this.normalize(l)); if (!sig.length) return n; let k = -1; for (let o = 0; o + sig.length <= n.length; o++) { if (sig.every((x, i) => skey(n[o + i]) === x)) { k = o; break; } if (o > 2) break; } if (k < 0) throw new Fail('corps de finally introuvable sur une sortie'); return [...n.slice(0, k), ...n.slice(k + sig.length)]; };
    const normal = exits.filter((e) => e.to === follow);
    const body = this.resolve(bodyS, (e) => (e.to === follow && normal.length ? [] : strip(this.seq(e.to, e.stack, { ...ctx, depth: ctx.depth + 1 }))));
    let rest: S[] = [];
    if (follow >= 0 && normal.length) rest = strip(this.seq(follow, normal[0].stack, { ...ctx, depth: ctx.depth + 1 }));
    return { stmts: [{ k: 'try', body, handlers: [], else: [], fin }, ...rest], next: -1, stack: st };
  }
  toFinally(x: number, h: number): boolean { if (x === h) return true; const b = this.blocks.get(x); if (!b || b.succ[0] !== h || b.succ.length !== 1) return false; const ok = b.ins.every((i) => NOPS.has(i.op) || i.op === 'BEGIN_FINALLY' || (i.op === 'LOAD_CONST' && i.val === null)); if (ok) this.emitted.add(x); return ok; }
  terminal(x: number): boolean { const r = this.reachAll(x); for (const y of r) { const b = this.blocks.get(y)!; if (b.succ.length === 0) continue; } return this.blocks.get(x)!.succ.length === 0; }
  finallyBody(h: number, hs: E[], ctx: Ctx): S[] { const l = this.normalize(this.seq(h, hs, { ...ctx, chain: this.blocks.get(h)!.chain.slice(), stops: new Set(), loop: ctx.loop, depth: ctx.depth + 1, tryH: ctx.tryH }, true)); const k = l.findIndex((s) => s.k === 'reraise'); return dropReraise(sink(k >= 0 ? l.slice(0, k + 1) : l)); }
  afterFinally(h: number): number { for (const x of [...this.reachAll(h)].sort((a, b) => a - b)) { const b = this.blocks.get(x)!; if (b.ins.some((i) => i.op === 'END_FINALLY')) return b.next >= 0 && this.blocks.has(b.next) ? b.next : -1; } return -1; }
  resolve(l: S[], f: (e: S) => S[]): S[] { const go = (x: S[]): S[] => x.flatMap((s): S[] => { if (s.k === 'exit') return f(s); const o: S = { ...s }; for (const k of ['a', 'b', 'body', 'else', 'fin']) if (Array.isArray(o[k])) o[k] = go(o[k]); if (o.handlers) o.handlers = o.handlers.map((q: any) => ({ ...q, body: go(q.body) })); return [o]; }); return go(l); }
  handlers(h: number, hs: E[], ctx: Ctx): any[] {
    const out: any[] = [];
    let cur = h, st = hs;
    for (let g = 0; g < 100; g++) {
      this.setBarrier(ctx);
      const r = this.fold(cur, st)!;
      for (const a of r.absorbed) this.emitted.add(a);
      if (r.term.t === 'cond' && r.term.c.k === 'excmatch') {
        const bd = this.normalize(this.seq(r.term.T, r.stack, ctx));
        out.push({ t: r.term.c.t, ...clean(bd) });
        cur = r.term.F; st = r.stack;
        continue;
      }
      if (r.term.t === 'reraise' && !r.stmts.length) break;
      // except nu
      for (const a of r.absorbed) this.emitted.delete(a);
      const bd = this.normalize(this.seq(cur, st, ctx, true));
      if (bd.length === 1 && bd[0].k === 'reraise') break;
      out.push({ t: null, ...clean(bd) });
      break;
    }
    return out;
  }

  // ---------- Mise au propre ----------
  normalize(l: S[]): S[] {
    const out: S[] = [];
    for (let i = 0; i < l.length; i++) {
      const s = l[i];
      if (s.k === 'unstore') {
        // Regroupe les affectations d'un même dépaquetage (éventuellement imbriquées)
        const r = this.unpack(l, i);
        i = r.next - 1;
        const src = r.u.src;
        if (src.k === 'foritem') out.push({ k: 'fortarget', t: r.t }); else if (src.k === 'withres') out.push({ k: 'withas', t: r.t, id: src.id }); else if (src.k === 'upitem') out.push({ k: 'unstore', u: src.u, i: src.i, t: r.t }); else out.push({ k: 'assign', targets: [r.t], v: src, line: s.line });
        if (src.k === 'upitem') { const rest = [...out.splice(out.length - 1), ...l.slice(i + 1)]; out.push(...this.normalize(rest)); return this.imports(out); }
        continue;
      }
      out.push(s);
    }
    return this.imports(out);
  }
  unpack(l: S[], i: number): { u: any; t: E; next: number } {
    const u = l[i].u, got: E[] = [];
    let k = i;
    while (k < l.length && got.length < u.n) {
      const s = l[k];
      if (s.k === 'unstore' && s.u === u) { got[s.i] = u.star === s.i ? { k: 'star', n: 1, e: s.t } : s.t; k++; if (Object.keys(got).length === u.n) break; continue; }
      if (s.k === 'unstore') { const n = this.unpack(l, k); if (n.u.src.k === 'upitem' && n.u.src.u === u) { got[n.u.src.i] = u.star === n.u.src.i ? { k: 'star', n: 1, e: n.t } : n.t; k = n.next; if (Object.keys(got).length === u.n) break; continue; } }
      break;
    }
    if (Object.keys(got).length !== u.n) throw new Fail('dépaquetage incomplet');
    return { u, t: { k: 'tuple', items: got }, next: k };
  }
  imports(l: S[]): S[] { const out: S[] = []; for (const s of l) { if (s.k === 'fromname') { const p = out[out.length - 1]; if (p?.k === 'from' && p.id === s.m.id) { p.names.push([s.n, s.as]); continue; } out.push({ k: 'from', id: s.m.id, mod: s.m.mod, level: s.m.level, names: [[s.n, s.as]], line: s.line }); continue; } out.push(s); } return out; }
  /** Compréhension dans une fonction auxiliaire. */
  comprehension(code: PyCode, it: E): E {
    const d = new Dec(code, this.cls), body = d.run();
    const kind = code.name === '<listcomp>' ? 'list' : code.name === '<setcomp>' ? 'set' : code.name === '<dictcomp>' ? 'dict' : 'gen';
    const src = it.k === 'iter' ? it.e : it;
    const h = body[0];
    if (body.length === 1 && h.k === 'ret' && h.e?.k === 'comp' && h.e.gens[0].it.k === 'name' && h.e.gens[0].it.id === '.0') return { ...h.e, kind, gens: [{ ...h.e.gens[0], it: src }, ...h.e.gens.slice(1)] };
    const r = compOf(body, kind, src, true);
    if (!r) throw new Fail('compréhension');
    return r;
  }
  run(): S[] {
    let l = this.seq(this.entry, [], { chain: [], tryH: -1, stops: new Set(), open: new Set(), depth: 0 });
    l = this.finish(l);
    const missing = [...this.blocks.keys()].filter((b) => !this.emitted.has(b) && !this.trivial(b));
    if (missing.length) throw new Fail(`blocs non repris : ${missing.slice(0, 4).join(', ')}`);
    return l;
  }
  trivial(b: number): boolean { const bl = this.blocks.get(b)!; return bl.ins.every((i) => NOPS.has(i.op) || JUMP.test(i.op) || /^(DEAD_|RERAISE|POP_EXCEPT|COPY|POP_TOP|POP_ITER|LOAD_CONST|RETURN_VALUE|RETURN_CONST|WITH_EXCEPT_START|PUSH_EXC_INFO|SWAP|END_FINALLY|STORE_FAST|STORE_NAME|DELETE_FAST|DELETE_NAME|ROT_TWO|ROT_FOUR|CLEANUP_THROW|WITH_CLEANUP_START|WITH_CLEANUP_FINISH|BEGIN_FINALLY|POP_FINALLY|POP_JUMP_IF_TRUE|POP_JUMP_FORWARD_IF_TRUE|TO_BOOL|GET_AWAITABLE|AWAIT_|YIELD_FROM|END_ASYNC_FOR)$/.test(i.op)); }
  finish(l: S[]): S[] {
    const go = (x: S[]): S[] => {
      let o = this.normalize(x).map((s) => { const q: S = { ...s }; for (const k of ['a', 'b', 'body', 'else', 'fin']) if (Array.isArray(q[k])) q[k] = go(q[k]); if (q.handlers) q.handlers = q.handlers.map((h: any) => ({ ...h, body: go(h.body) })); return q; });
      o = sink(this.inlineComps(o));
      o = o.flatMap((s): S[] => {
        if (s.k === 'reraise' || s.k === 'withexit' || s.k === 'excname') return [];
        if (s.k === 'fortarget' || s.k === 'withas') throw new Fail('cible orpheline');
        if (s.k === 'exit') throw new Fail('sortie non résolue');
        // assert
        if (s.k === 'if') { const a = s.a; if (a.length === 1 && a[0].k === 'raise' && a[0].e?.k === 'asserterr') { return [{ k: 'assert', c: negate(s.c), m: a[0].e.has ? a[0].e.msg : undefined, line: s.line }, ...s.b]; } if (!a.length && !s.b.length) return isPure(s.c) ? [] : [{ k: 'expr', e: s.c }]; if (!a.length) return [{ ...s, c: negate(s.c), a: s.b, b: [] }]; }
        if (s.k === 'raise' && s.e?.k === 'asserterr') return [{ k: 'raise', e: { k: 'call', f: name('AssertionError'), args: s.e.has ? [{ e: s.e.msg }] : [] }, line: s.line }];
        if (s.k === 'with' && s.body.length === 1 && s.body[0].k === 'with' && !!s.body[0].async === !!s.async) return [{ ...s, items: [...s.items, ...s.body[0].items], body: s.body[0].body }];
        if (s.k === 'try' && !s.handlers.length && s.fin && s.body.length === 1 && s.body[0].k === 'try' && !s.body[0].fin) return [{ ...s.body[0], fin: s.fin }];
        return [s];
      });
      return o;
    };
    const r = go(l);
    if (appendAnywhere(r)) throw new Fail('compréhension intégrée sans usage');
    return r;
  }
  /** Compréhensions intégrées (3.12+) : boucle for qui remplit une liste de la pile. */
  inlineComps(l: S[]): S[] {
    const out = l.slice();
    for (let i = 0; i < out.length; i++) {
      const s = out[i];
      if (s.k !== 'for') continue;
      const info = appendInfo([s]);
      if (!info) continue;
      const r = compOf([s], info.kind === 'map' ? 'dict' : info.kind, undefined, false);
      if (!r) continue;
      // Remplace la liste dans les instructions suivantes
      let done = false;
      for (let k = i + 1; k < out.length && !done; k++) { const q = replaceId(out[k], info.id, r); if (q) { out[k] = q; done = true; } }
      if (!done) continue;
      out.splice(i, 1);
      i--;
    }
    return out;
  }
}
function trimCont(l: S[]): S[] { const o = l.slice(); while (o.length && o[o.length - 1].k === 'continue') o.pop(); const x = o[o.length - 1]; if (x?.k === 'if' && x.b.length === 0) { const a = x.a; if (a.length > 1 && a[a.length - 1].k === 'continue') o[o.length - 1] = { ...x, a: a.slice(0, -1) }; } else if (x?.k === 'if' && x.b.length) { const t = (q: S[]) => (q.length > 1 && q[q.length - 1].k === 'continue' ? q.slice(0, -1) : q.length === 1 && q[0].k === 'continue' ? [] : q); const a = t(x.a), b = t(x.b); if (a.length) o[o.length - 1] = { ...x, a, b }; else if (b.length) o[o.length - 1] = { ...x, c: negate(x.c), a: b, b: [] }; } return o; }
function collectExits(l: S[]): S[] { const o: S[] = []; const go = (x: S[]) => { for (const s of x) { if (s.k === 'exit') o.push(s); for (const k of ['a', 'b', 'body', 'else', 'fin']) if (Array.isArray(s[k])) go(s[k]); if (s.handlers) for (const h of s.handlers) go(h.body); } }; go(l); return o; }
function isTail(l: S[], e: S): boolean { const x = l[l.length - 1]; if (!x) return false; if (x === e) return true; if (x.k === 'if') return isTail(x.a, e) || isTail(x.b, e); if (x.k === 'try') return isTail(x.body, e) || x.handlers.some((h: any) => isTail(h.body, e)) || isTail(x.else ?? [], e); if (x.k === 'with') return isTail(x.body, e); return false; }
/** Nom de l'exception et nettoyage automatique (e = None ; del e). */
function clean(l: S[]): { name?: string; body: S[] } {
  let nm: string | undefined;
  const b = l.slice();
  const k = b.findIndex((s) => s.k === 'excname');
  if (k === 0) { nm = ex(b[0].t); b.shift(); } else if (k > 0) throw new Fail('nom d’exception');
  const go = (x: S[]): S[] => { const o: S[] = []; for (let i = 0; i < x.length; i++) { const s = x[i], n = x[i + 1]; if (nm && s.k === 'assign' && s.targets.length === 1 && ex(s.targets[0]) === nm && s.v.k === 'const' && s.v.v === null && n?.k === 'del' && ex(n.t[0]) === nm) { i++; continue; } const q: S = { ...s }; for (const f of ['a', 'b', 'body', 'else', 'fin']) if (Array.isArray(q[f])) q[f] = go(q[f]); if (q.handlers) q.handlers = q.handlers.map((h: any) => ({ ...h, body: go(h.body) })); o.push(q); } return o; };
  return { name: nm, body: go(b).filter((s) => s.k !== 'reraise') };
}
export function negate(c: E): E {
  if (c.k === 'un' && c.op === 'not') return c.e;
  if (c.k === 'cmp' && c.ops.length === 1) { const n: Record<string, string> = { '==': '!=', '!=': '==', '<': '>=', '>=': '<', '>': '<=', '<=': '>', in: 'not in', 'not in': 'in', is: 'is not', 'is not': 'is' }; if (/^(==|!=|in|not in|is|is not)$/.test(c.ops[0])) return { ...c, ops: [n[c.ops[0]]] }; }
  if (c.k === 'bool') { const l = negate(c.l), r = negate(c.r); if (simpleNeg(c.l) && simpleNeg(c.r)) return { k: 'bool', op: c.op === 'and' ? 'or' : 'and', l, r }; }
  if (c.k === 'const' && typeof c.v === 'boolean') return cst(!c.v);
  return { k: 'un', op: 'not', e: c };
}
const simpleNeg = (c: E): boolean => (c.k === 'un' && c.op === 'not') || (c.k === 'cmp' && c.ops.length === 1 && /^(==|!=|in|not in|is|is not)$/.test(c.ops[0])) || (c.k === 'bool' && simpleNeg(c.l) && simpleNeg(c.r));
const skey = (s: S): string => { try { return printStmts([s], '', FMT0).join('\n').replace(/__liste\d+__/g, '__liste__'); } catch { return JSON.stringify(s.k); } };
const TERM = new Set(['ret', 'raise', 'break', 'continue', 'reraise']);
/** « if c: A ; X » suivi du même X terminal : X est sorti de la branche. */
function sink(l: S[]): S[] {
  const o = l.map((s) => { const q: S = { ...s }; for (const k of ['a', 'b', 'body', 'else', 'fin']) if (Array.isArray(q[k])) q[k] = sink(q[k]); if (q.handlers) q.handlers = q.handlers.map((h: any) => ({ ...h, body: sink(h.body) })); return q; });
  for (let i = o.length - 2; i >= 0; i--) {
    const s = o[i];
    if (s.k !== 'if' || s.b.length || !s.a.length || !TERM.has(s.a[s.a.length - 1].k)) continue;
    const rest = o.slice(i + 1);
    if (rest.length > s.a.length || !TERM.has(rest[rest.length - 1].k) || rest.length > 8) continue;
    const tail = s.a.slice(s.a.length - rest.length);
    if (!tail.every((x: S, k: number) => skey(x) === skey(rest[k]))) continue;
    const a = s.a.slice(0, s.a.length - rest.length);
    if (a.length) o[i] = { ...s, a };
    else if (isPure(s.c)) o.splice(i, 1);
  }
  return o;
}
const dropReraise = (l: S[]): S[] => l.flatMap((s): S[] => { if (s.k === 'reraise') return []; const q: S = { ...s }; for (const k of ['a', 'b', 'body', 'else', 'fin']) if (Array.isArray(q[k])) q[k] = dropReraise(q[k]); if (q.k === 'if' && !q.a.length && q.b.length) return [{ ...q, c: negate(q.c), a: q.b, b: [] }]; if (q.k === 'if' && !q.a.length && !q.b.length) return isPure(q.c) ? [] : [{ k: 'expr', e: q.c }]; return [q]; });
const key = (r: R): string => `${r.stmts.map(skey).join(';')}|${r.term.t}|${(r.term as any).to ?? ''}|${r.stack.length}`;
const FMT0: Fmt = { fn: (f, d, i) => [`${i}def ${f.code.name}@${f.code.line}`], cls: (c, d, i) => [`${i}class ${c.name}`] };
function appendAnywhere(l: S[]): boolean { for (const s of l) { if (s.k === 'append') return true; for (const k of ['a', 'b', 'body', 'else', 'fin']) if (Array.isArray(s[k]) && appendAnywhere(s[k])) return true; if (s.handlers) for (const h of s.handlers) if (appendAnywhere(h.body)) return true; } return false; }
function appendInfo(l: S[]): { id: number; kind: 'list' | 'set' | 'map' } | null { for (const s of l) { if (s.k === 'append') return { id: s.id, kind: s.kind }; for (const k of ['body', 'a']) if (Array.isArray(s[k])) { const r = appendInfo(s[k]); if (r) return r; } } return null; }
/** for … if … : ajout → compréhension. */
function compOf(l: S[], kind: string, src: E | undefined, nested: boolean): E | null {
  const b = l.filter((s) => !(s.k === 'ret'));
  if (b.length !== 1 || b[0].k !== 'for') return null;
  const gens: any[] = [];
  let cur: S = b[0];
  for (let g = 0; g < 30; g++) {
    if (cur.k === 'for') { if (cur.else?.length) return null; gens.push({ t: cur.t, it: g === 0 && src ? src : cur.it, ifs: [], async: cur.async }); const bd = cur.body.filter((s: S) => s.k !== 'continue'); if (bd.length !== 1) return null; cur = bd[0]; continue; }
    if (cur.k === 'if') { let { c, a, b: z } = cur; a = a.filter((s: S) => s.k !== 'continue'); z = z.filter((s: S) => s.k !== 'continue'); if (!a.length && z.length) { c = negate(c); a = z; z = []; } if (z.length || a.length !== 1) return null; gens[gens.length - 1].ifs.push(c); cur = a[0]; continue; }
    if (cur.k === 'append') return { k: 'comp', kind: cur.kind === 'map' ? 'dict' : cur.kind, elt: cur.e, key: cur.key, gens };
    if (nested && kind === 'gen' && cur.k === 'expr' && cur.e.k === 'yield' && !cur.e.from) return { k: 'comp', kind: 'gen', elt: cur.e.e ?? NONE, gens };
    return null;
  }
  return null;
}
/** Remplace l'objet liste d'identifiant donné ; null s'il n'apparaît pas. */
function replaceId(s: S, id: number, e: E): S | null {
  let hit = false;
  const ee = (x: any, d = 0): any => { if (!x || typeof x !== 'object' || d > 60) return x; if (Array.isArray(x)) { let ch = false; const o = x.map((y) => { const z = ee(y, d + 1); if (z !== y) ch = true; return z; }); return ch ? o : x; } if (x.k && x.id === id && (x.k === 'list' || x.k === 'set' || x.k === 'dict')) { hit = true; return e; } if (isCode(x) || x instanceof PyTuple || x instanceof PySet || x instanceof PyBytes) return x; let o: any = null; for (const k of Object.keys(x)) { const v = x[k]; if (v && typeof v === 'object') { const z = ee(v, d + 1); if (z !== v) { o ??= { ...x }; o[k] = z; } } } return o ?? x; };
  const r = ee(s);
  return hit ? r : null;
}

// ---------- Fonctions, classes, module ----------
class Printer {
  stats = { total: 0, ok: 0, failed: [] as { path: string; why: string }[] };
  sig(c: PyCode, f: E | null, lambda: boolean, ind: string, cls?: string): string {
    const n = c.argcount, names = c.varnames, defs: E[] = f?.defaults ? (f.defaults.k === 'const' ? f.defaults.v.v.map(cst) : f.defaults.items ?? []) : [], kwd = new Map<string, E>(), ann = new Map<string, E>();
    if (f?.kwdefaults) for (const [k, v] of f.kwdefaults.items ?? []) kwd.set(k.v, v);
    if (f?.ann) { if (f.ann.k === 'tuple') for (let i = 0; i + 1 < f.ann.items.length; i += 2) ann.set(f.ann.items[i].v, f.ann.items[i + 1]); else if (f.ann.k === 'const' && f.ann.v instanceof PyTuple) for (let i = 0; i + 1 < f.ann.v.v.length; i += 2) ann.set(f.ann.v.v[i], cst(f.ann.v.v[i + 1])); else for (const [k, v] of f.ann.items ?? []) if (k) ann.set(k.v, v); }
    if (f?.annotate) for (const [k, v] of this.annotate(f.annotate)) ann.set(k, v);
    const un = (x: string) => (cls && x.startsWith(`_${cls.replace(/^_+/, '')}__`) ? x.slice(cls.replace(/^_+/, '').length + 1) : x);
    const one = (x: string, d?: E) => `${un(x)}${!lambda && ann.has(x) ? `: ${ex(ann.get(x)!)}` : ''}${d ? (!lambda && ann.has(x) ? ` = ${ex(d, 2)}` : `=${ex(d, 2)}`) : ''}`;
    const out: string[] = [];
    for (let i = 0; i < n; i++) { out.push(one(names[i], i >= n - defs.length ? defs[i - (n - defs.length)] : undefined)); if (c.posonly && i === c.posonly - 1) out.push('/'); }
    let k = n + c.kwonly;
    const va = c.flags & 4 ? names[k++] : undefined, kw = c.flags & 8 ? names[k] : undefined;
    if (va) out.push('*' + one(va)); else if (c.kwonly) out.push('*');
    for (let i = n; i < n + c.kwonly; i++) out.push(one(names[i], kwd.get(names[i])));
    if (kw) out.push('**' + one(kw));
    void ind;
    const p = out.join(', ');
    return lambda ? p : `(${p})${ann.has('return') ? ` -> ${ex(ann.get('return')!)}` : ''}`;
  }
  annotate(a: E): Map<string, E> { const m = new Map<string, E>(); try { const code = a.k === 'func' ? a.code : a.code; const d = new Dec(code); const l = d.run(); const find = (x: S[]): E | undefined => { for (const s of x) { if (s.k === 'ret' && s.e?.k === 'dict') return s.e; for (const k of ['a', 'b', 'body']) if (Array.isArray(s[k])) { const r = find(s[k]); if (r) return r; } } return undefined; }; for (const [k, v] of find(l)?.items ?? []) if (k?.k === 'const') m.set(k.v, v); } catch { /* annotations non reconstruites */ } return m; }
  body(c: PyCode, path: string, ind: string, cls: string | undefined, kind: 'func' | 'class' | 'module'): string[] {
    this.stats.total++;
    const I2 = kind === 'module' ? ind : ind + '    ';
    const fmt: Fmt = {
      fn: (f, deco, i, nm) => this.func(f, deco, i, `${path}.${f.code.name}`, cls, nm),
      cls: (k, deco, i) => this.klass(k, deco, i, `${path}.${k.name}`),
    };
    try {
      const d = new Dec(c, cls);
      let l = d.run();
      const out: string[] = [];
      // Docstring
      let docs: string | undefined;
      if (kind === 'func' && typeof c.consts[0] === 'string' && (!d.ge(3, 14) || c.flags & 0x4000000)) docs = c.consts[0];
      else if (kind !== 'func') { const s = l.find((q) => q.k === 'assign' && q.targets.length === 1 && q.targets[0].k === 'name' && q.targets[0].id === '__doc__' && q.v.k === 'const' && typeof q.v.v === 'string'); if (s && l.indexOf(s) < 4) { docs = s.v.v; l = l.filter((q) => q !== s); } }
      if (kind === 'class') l = l.filter((s) => !(s.k === 'assign' && s.targets.length === 1 && s.targets[0].k === 'name' && /^__(module|qualname|firstlineno|static_attributes|classcell|classdict|type_params)__$/.test(s.targets[0].id)) && !(s.k === 'ret'));
      // return None implicite
      while (l.length && l[l.length - 1].k === 'ret' && l[l.length - 1].e?.k === 'const' && l[l.length - 1].e.v === null) l.pop();
      if (kind === 'module') l = l.filter((s, i) => !(s.k === 'ret' && i === l.length - 1));
      l = l.map((s) => (s.k === 'ret' && s.e?.k === 'const' && s.e.v === null ? { ...s, e: undefined } : s));
      const mark = (x: S[]): S[] => x.map((s) => { const q: S = { ...s }; if (q.k === 'ret' && q.e?.k === 'const' && q.e.v === null) q.bare = true; for (const k of ['a', 'b', 'body', 'else', 'fin']) if (Array.isArray(q[k])) q[k] = mark(q[k]); if (q.handlers) q.handlers = q.handlers.map((h: any) => ({ ...h, body: mark(h.body) })); return q; });
      l = mark(l);
      if (kind === 'class') l = classAnn(l, this);
      else if (kind === 'module') l = classAnn(l, this);
      if (docs !== undefined) out.push(`${I2}${doc(docs, I2)}`);
      if (kind === 'func') { if (d.globals.size) l.unshift({ k: 'global', names: [...d.globals] }); const nl = [...d.nonlocals].filter((x) => c.freevars.includes(x)); if (nl.length) l.unshift({ k: 'nonlocal', names: nl }); }
      const text = printStmts(l, I2, { fn: fmt.fn, cls: fmt.cls });
      out.push(...text);
      this.verify(c, out.join('\n'));
      if (!out.length && kind !== 'module') out.push(`${I2}pass`);
      this.stats.ok++;
      return out;
    } catch (e: any) {
      const why = e instanceof Fail ? e.message : e instanceof RangeError ? 'pile dépassée' : `erreur interne : ${e.message}`;
      if (process.env.REVELIX_PYDEBUG && !(e instanceof Fail)) console.error(path, e.stack);
      this.stats.failed.push({ path, why });
      const nested = c.consts.filter(isCode).filter((k: PyCode) => !/^<(listcomp|setcomp|dictcomp|genexpr|lambda)>$/.test(k.name));
      const out = [`${I2}# Reconstruction impossible (${why}) : désassemblage complet`, ...disText(c).split('\n').map((x) => `${I2}# ${x}`)];
      for (const k of nested) out.push(...(/__module__|__qualname__/.test(k.names.slice(0, 3).join()) && !(k.flags & 2) ? this.klass({ k: 'class', name: k.name, code: k, args: [] }, [], I2, `${path}.${k.name}`) : this.func({ k: 'func', code: k }, [], I2, `${path}.${k.name}`, cls)));
      out.push(`${I2}${kind === 'func' ? "raise NotImplementedError('non reconstruit')" : 'pass'}`);
      return out;
    }
  }
  func(f: E, deco: E[], ind: string, path: string, cls?: string, nm?: string): string[] {
    const c: PyCode = f.code, head: string[] = deco.map((x) => `${ind}@${ex(x)}`);
    const isAsync = !!(c.flags & 0x80) || !!(c.flags & 0x200);
    const n = nm ?? c.name;
    head.push(`${ind}${isAsync ? 'async ' : ''}def ${/^[^\W\d]\w*$/u.test(n) ? n : '_' + n.replace(/\W/g, '_')}${this.sig(c, f, false, ind, cls)}:`);
    return [...(ind === '' ? ['', ''] : []), ...head, ...this.body(c, path, ind, cls, 'func'), ...(ind === '' ? [''] : [''])].filter((l, i, a) => !(l === '' && a[i - 1] === ''));
  }
  klass(k: E, deco: E[], ind: string, path: string): string[] {
    const a = printArgs(k.args ?? []);
    return [...(ind === '' ? [''] : []), ...deco.map((x) => `${ind}@${ex(x)}`), `${ind}class ${k.name}${a ? `(${a})` : ''}:`, ...this.body(k.code, path, ind, k.name, 'class'), ''];
  }
  /** Chaque nom, attribut et chaîne du bytecode doit se retrouver dans le texte. */
  verify(c: PyCode, text: string) {
    const seen = new Set<string>();
    for (const i of disasm(c)) {
      if (/^(LOAD_ATTR|LOAD_METHOD|STORE_ATTR|LOAD_GLOBAL|LOAD_SUPER_ATTR|IMPORT_NAME|IMPORT_FROM)$/.test(i.op) && typeof i.val === 'string') seen.add(i.val);
    }
    for (const n of seen) { if (/^__(classcell|qualname|module|firstlineno|static_attributes|annotations|conditional_annotations|annotate_func|annotate|type_params)__$/.test(n) || n === 'NotImplementedError') continue; const short = n.replace(/^_[A-Za-z]\w*?(?=__)/, ''); if (!text.includes(n) && !text.includes(short) && !text.includes(n.split('.').pop()!)) throw new Fail(`nom absent du résultat : ${n}`); }
  }
}
/** Annotations de variables (3.14 : fonction __annotate__). */
function classAnn(l: S[], p: Printer): S[] { const out: S[] = []; for (const s of l) { if (s.k === 'assign' && s.targets.length === 1 && s.targets[0].k === 'name' && /^__annotate(_func)?__$/.test(s.targets[0].id)) { const m = s.v.k === 'func' ? p.annotate(s.v) : new Map(); for (const [k, v] of m) { const i = out.findIndex((q) => q.k === 'assign' && q.targets.length === 1 && q.targets[0].k === 'name' && q.targets[0].id === k), j = l.findIndex((q) => q.k === 'assign' && q.targets.length === 1 && q.targets[0].k === 'name' && q.targets[0].id === k); if (i >= 0) out[i] = { k: 'ann', t: out[i].targets[0], a: v, v: out[i].v }; else if (j >= 0) { l[j] = { ...l[j], k: 'ann', t: l[j].targets[0], a: v }; } else out.push({ k: 'ann', t: name(k), a: v }); } continue; } if (s.k === 'assign' && s.targets.length === 1 && s.targets[0].k === 'name' && s.targets[0].id === '__conditional_annotations__') continue; if (s.k === 'ann' && !s.v) { const p2 = out[out.length - 1]; if (p2?.k === 'assign' && p2.targets.length === 1 && ex(p2.targets[0]) === ex(s.t)) { out[out.length - 1] = { k: 'ann', t: s.t, a: s.a, v: p2.v }; continue; } } out.push(s); } return out; }
// Les lambdas sont décompilées au moment de l'impression de l'expression qui les contient.
let active: Printer | undefined;
/** Lambdas que la reconstruction n'a pas su rendre : gardées en désassemblage, sans perdre la fonction qui les contient. */
let pending: { id: number; code: PyCode; why: string }[] = [];
function lambdaText(f: E): string {
  const c: PyCode = f.code;
  if (c.name !== '<lambda>') throw new Fail(`fonction ${c.name} dans une expression`);
  try { return lambdaReal(f, c); } catch (e: any) {
    if (!(e instanceof Fail)) throw e;
    let q = pending.find((x) => x.code === c);
    if (!q) { q = { id: pending.length + 1, code: c, why: e.message }; pending.push(q); if (active) { active.stats.total++; active.stats.failed.push({ path: `<lambda> ${q.id}`, why: e.message }); } }
    const sg = (active ?? new Printer()).sig(c, f, true, '');
    return `lambda${sg ? ' ' + sg : ''}: _lambda_${q.id}_non_reconstruite()`;
  }
}
const rest = (): string[] => { const l = pending; pending = []; return l.flatMap((q) => ['', `# Lambda ${q.id} : reconstruction impossible (${q.why}), désassemblage complet`, ...disText(q.code).split('\n').map((x) => `# ${x}`)]); };
function lambdaReal(f: E, c: PyCode): string {
  const l = new Dec(c).run().filter((x) => !(x.k === 'global' || x.k === 'nonlocal'));
  const toE = (x: S[]): E | null => { if (!x.length) return NONE; const h = x[0]; if (h.k === 'ret') return h.e ?? NONE; if (h.k === 'if') { const a = toE(h.a), b = h.b.length ? toE(h.b) : toE(x.slice(1)); return a && b ? { k: 'tern', c: h.c, a, b } : null; } if (h.k === 'expr' && x.length === 1) return h.e; if (h.k === 'expr' && h.e.k === 'yield') return h.e; return null; };
  const e = toE(l);
  if (!e) throw new Fail('lambda complexe');
  const sg = (active ?? new Printer()).sig(c, f, true, '');
  return `lambda${sg ? ' ' + sg : ''}: ${ex(e, 2)}`;
}
setFuncHook(lambdaText);
export function decompileCode(c: PyCode): PyResult { const p = new Printer(); active = p; pending = []; const lines = c.name === '<module>' ? p.body(c, c.name, '', undefined, 'module') : p.func({ k: 'func', code: c }, [], '', c.name); return { source: [...lines, ...rest()].join('\n'), stats: p.stats }; }
export function decompilePyc(i: PycInfo): PyResult { const p = new Printer(); active = p; pending = []; const lines = p.body(i.code, '<module>', '', undefined, 'module'); return { source: `# Reconstruit par Revelix depuis du bytecode Python ${i.ver}${i.code.filename ? ` (${i.code.filename})` : ''}\n${[...lines, ...rest()].join('\n')}\n`.replace(/\n{4,}/g, '\n\n\n'), stats: p.stats }; }
export { freeName, pyRepr };
