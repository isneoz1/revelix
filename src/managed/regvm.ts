// Machines à registres (Hermes, Lua…) : vivacité, repli d'expressions à usage unique, puis structuration.
import { structure, type SBlock, type Term, type TryRegion } from './structure.ts';

export interface RIns {
  /** Registres écrits. */ def: number[]; /** Registres lus, dans l'ordre d'évaluation. */ uses: number[];
  /** Texte de l'expression (ou de l'instruction si `stmt`). */ text: (a: string[]) => string;
  /** Précédence de l'expression produite (20 = atome). */ p?: number; need?: number[];
  /** Effet de bord. */ effect?: boolean; /** Lit un état modifiable (mémoire, champs). */ read?: boolean; /** Instruction complète, sans valeur. */ stmt?: boolean;
  /** Valeur simple toujours recopiable (constante, paramètre immuable). */ remat?: boolean;
}
export interface RBlock { id: number; ins: RIns[]; term: { k: 'goto'; to: number } | { k: 'if'; cond: RIns; then: number; else: number } | { k: 'switch'; on: RIns; cases: { labels: string[]; to: number }[]; def: number } | { k: 'end'; ins?: RIns }; /** Successeurs exceptionnels. */ exc?: number[] }

export function foldRegisters(blocks: Map<number, RBlock>, entry: number, o: { name: (r: number) => string; assign?: (r: number, name: string, e: string) => string; keep?: (r: number) => boolean; multi?: (names: string[], e: string) => string }): Map<number, SBlock> {
  const succ = (b: RBlock): number[] => { const t = b.term; const s = t.k === 'goto' ? [t.to] : t.k === 'if' ? [t.then, t.else] : t.k === 'switch' ? [...t.cases.map((c) => c.to), t.def] : []; return [...s, ...(b.exc ?? [])].filter((x) => blocks.has(x)); };
  const all = (b: RBlock): RIns[] => { const t = b.term; return t.k === 'if' ? [...b.ins, t.cond] : t.k === 'switch' ? [...b.ins, t.on] : t.k === 'end' && t.ins ? [...b.ins, t.ins] : b.ins; };
  // Propagation des constantes d'un bloc à l'autre : une lecture dont toutes les définitions possibles sont la même
  // constante est remplacée par celle-ci (index négatif dans « uses »).
  const ctab: { e: string; p: number }[] = [], ckey = new Map<string, number>();
  const cid = (i: RIns): number => { const e = i.text([]), k = `${i.p ?? 20}:${e}`; if (e.length > 48) return -1; let n = ckey.get(k); if (n === undefined) { n = ctab.length; ctab.push({ e, p: i.p ?? 20 }); ckey.set(k, n); } return n; };
  {
    const cin = new Map<number, Map<number, number>>(), cex = new Map<number, Map<number, number>>();
    const flow = (b: RBlock): [Map<number, number>, Set<number>] => { const m = new Map(cin.get(b.id)), k = new Set<number>(); for (const i of all(b)) { for (const d of i.def) { m.delete(d); k.add(d); } if (i.remat && i.def.length === 1 && !i.uses.length) { const c = cid(i); if (c >= 0) m.set(i.def[0], c); } } return [m, k]; };
    const meet = (id: number, m: Map<number, number>): boolean => { const cur = cin.get(id); if (!cur) { cin.set(id, new Map(m)); return true; } let ch = false; for (const [r, c] of cur) if (m.get(r) !== c) { cur.delete(r); ch = true; } return ch; };
    cin.set(entry, new Map());
    const q = [entry];
    let guard = 0;
    while (q.length && guard++ < 200_000) {
      const b = blocks.get(q.pop()!);
      if (!b) continue;
      const [m, k] = flow(b);
      const t = b.term, ns = t.k === 'goto' ? [t.to] : t.k === 'if' ? [t.then, t.else] : t.k === 'switch' ? [...t.cases.map((c) => c.to), t.def] : [];
      for (const n of ns) if (blocks.has(n) && meet(n, m)) q.push(n);
      if (b.exc?.length) { const e = new Map([...(cin.get(b.id) ?? [])].filter(([r]) => !k.has(r))); for (const n of b.exc) if (blocks.has(n) && meet(n, e)) q.push(n); }
    }
    void cex;
    for (const b of blocks.values()) {
      const m = new Map(cin.get(b.id) ?? []);
      for (const i of all(b)) { i.uses = i.uses.map((u) => { const c = u >= 0 ? m.get(u) : undefined; return c === undefined ? u : -1 - c; }); for (const d of i.def) m.delete(d); if (i.remat && i.def.length === 1 && !i.uses.length) { const c = cid(i); if (c >= 0) m.set(i.def[0], c); } }
    }
  }
  // Vivacité
  const liveIn = new Map<number, Set<number>>(), liveOut = new Map<number, Set<number>>(), gen = new Map<number, Set<number>>(), kill = new Map<number, Set<number>>();
  for (const b of blocks.values()) { const g = new Set<number>(), k = new Set<number>(); for (const i of all(b)) { for (const u of i.uses) if (u >= 0 && !k.has(u)) g.add(u); for (const d of i.def) k.add(d); } gen.set(b.id, g); kill.set(b.id, k); liveIn.set(b.id, new Set(g)); liveOut.set(b.id, new Set()); }
  const preds = new Map<number, number[]>();
  for (const b of blocks.values()) for (const s of succ(b)) preds.set(s, [...(preds.get(s) ?? []), b.id]);
  const work = [...blocks.keys()];
  const inW = new Set(work);
  while (work.length) {
    const id = work.pop()!; inW.delete(id);
    const b = blocks.get(id)!, out = liveOut.get(id)!;
    for (const s of succ(b)) for (const r of liveIn.get(s)!) out.add(r);
    // Gestionnaires d'exception : tout ce qu'ils lisent doit rester vivant dans le bloc
    const li = liveIn.get(id)!, n0 = li.size, k = kill.get(id)!;
    for (const r of out) if (!k.has(r)) li.add(r);
    for (const e of b.exc ?? []) if (blocks.has(e)) for (const r of liveIn.get(e)!) li.add(r);
    if (li.size !== n0) for (const p of preds.get(id) ?? []) if (!inW.has(p)) { inW.add(p); work.push(p); }
  }
  const res = new Map<number, SBlock>();
  for (const b of blocks.values()) {
    const list = all(b), stmts: string[] = [], excLive = new Set((b.exc ?? []).flatMap((e) => [...(liveIn.get(e) ?? [])]));
    // Nombre d'usages de chaque définition locale au bloc
    const defAt = new Map<number, number>(), uses = new Array<number>(list.length).fill(0), single = new Array<boolean>(list.length).fill(false);
    list.forEach((i, n) => { for (const u of i.uses) { if (u < 0) continue; const d = defAt.get(u); if (d !== undefined) uses[d]++; } for (const r of i.def) defAt.set(r, n); });
    for (const [r, n] of defAt) if (liveOut.get(b.id)!.has(r)) uses[n] += 2;
    list.forEach((i, n) => { single[n] = i.def.length === 1 && !i.stmt && !(o.keep?.(i.def[0])) && !excLive.has(i.def[0]); });
    interface P { reg: number; e: string; p: number; effect: boolean; read: boolean; regs: Set<number>; n: number }
    const konst = new Map<number, { e: string; p: number }>();
    let pend: P[] = [];
    const flush = (f: (x: P) => boolean = () => true) => { let last = -1; pend.forEach((x, i) => { if (f(x)) last = i; }); for (let i = 0; i <= last; i++) { const x = pend[i]; const nm = o.name(x.reg); stmts.push(o.assign ? o.assign(x.reg, nm, x.e) : `${nm} = ${x.e};`); } pend = pend.slice(last + 1); };
    const take = (i: RIns, n: number): { a: string[]; effect: boolean; read: boolean; regs: Set<number> } => {
      void n;
      const want = i.uses.map((u) => pend.find((x) => x.reg === u)).filter((x): x is P => !!x);
      // Ordre : les expressions à effet consommées doivent l'être dans leur ordre de définition et être les dernières en attente
      const eff = want.filter((x) => x.effect || x.read), set = new Set(want);
      let ok = true, li = -1;
      for (const x of eff) { const ix = pend.indexOf(x); if (ix < li) ok = false; li = ix; }
      if (ok && eff.length) { const first = Math.min(...eff.map((x) => pend.indexOf(x))); for (let k = first; k < pend.length; k++) if (!set.has(pend[k]) && (pend[k].effect || pend[k].read)) ok = false; if (ok && eff.some((x) => x.effect)) { for (let k = 0; k < first; k++) if (pend[k].effect && !set.has(pend[k])) { flush((y) => y === pend[k]); break; } } }
      if (!ok) flush();
      let effect = false, read = false;
      const regs = new Set<number>();
      const a = i.uses.map((u, q) => { if (u < 0) { const c = ctab[-1 - u]; return c.p < (i.need?.[q] ?? 0) ? `(${c.e})` : c.e; } const x = pend.find((y) => y.reg === u); if (x) { pend.splice(pend.indexOf(x), 1); effect ||= x.effect; read ||= x.read; for (const r of x.regs) regs.add(r); const need = i.need?.[q] ?? 0; return x.p < need ? `(${x.e})` : x.e; } const kc = konst.get(u); if (kc) return kc.p < (i.need?.[q] ?? 0) ? `(${kc.e})` : kc.e; regs.add(u); return o.name(u); });
      return { a, effect, read, regs };
    };
    for (let n = 0; n < b.ins.length; n++) {
      const i = b.ins[n], t = take(i, n), e = i.text(t.a), effect = t.effect || !!i.effect, read = t.read || !!i.read;
      // Une écriture de registre oblige à évaluer les expressions en attente qui le lisent
      for (const d of i.def) { konst.delete(d); flush((x) => x.regs.has(d)); const dead = pend.findIndex((x) => x.reg === d); if (dead >= 0) { const x = pend[dead]; if (x.effect) flush((y) => y === x); else pend.splice(dead, 1); } }
      if (i.stmt || !i.def.length) { if (effect) flush((x) => x.effect || x.read); if (e) stmts.push(e); continue; }
      if (i.def.length > 1) { flush((x) => x.effect || x.read); stmts.push(o.multi ? o.multi(i.def.map(o.name), e) : `[${i.def.map(o.name).join(', ')}] = ${e};`); continue; }
      const r = i.def[0];
      if (single[n] && uses[n] === 1) { if (effect) flush((x) => x.read && !t.a.length && false); pend.push({ reg: r, e, p: i.p ?? 20, effect, read, regs: t.regs, n }); continue; }
      if (single[n] && uses[n] === 0) { if (!effect) continue; flush((x) => x.effect || x.read); stmts.push(`${e};`); continue; }
      if (single[n] && i.remat && uses[n] === 0) continue;
      if (effect) flush((x) => x.effect || x.read);
      else if (read) flush((x) => x.effect);
      stmts.push(o.assign ? o.assign(r, o.name(r), e) : `${o.name(r)} = ${e};`);
    }
    let term: Term;
    const t = b.term;
    if (t.k === 'if') { const q = take(t.cond, list.length - 1); const cond = t.cond.text(q.a); flush(); term = { k: 'if', cond, then: t.then, else: t.else }; }
    else if (t.k === 'switch') { const q = take(t.on, list.length - 1); const e = t.on.text(q.a); flush(); term = { k: 'switch', expr: e, cases: t.cases, def: t.def }; }
    else if (t.k === 'end') { if (t.ins) { const q = take(t.ins, list.length - 1); const e = t.ins.text(q.a); flush(); if (e) stmts.push(e); } else flush(); term = { k: 'end' }; }
    else { flush(); term = { k: 'goto', to: t.to }; }
    res.set(b.id, { id: b.id, stmts, term });
  }
  void entry;
  return res;
}
export function structureRegisters(blocks: Map<number, RBlock>, entry: number, tries: TryRegion[], o: Parameters<typeof foldRegisters>[2] & { labels?: boolean; dup?: number }): string[] { return structure(foldRegisters(blocks, entry, o), entry, tries, { labels: o.labels, dup: o.dup }).filter((l) => !l.startsWith('\u0001')); }
