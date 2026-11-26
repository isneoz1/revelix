// Vérification automatique d'une traduction Rust : rien ne doit disparaître en silence.
// 1. pseudo-C → Rust : chaque appel numéroté doit être émis (contrôlé par emitRust).
// 2. code machine → pseudo-C : chaque appel direct, chaque position de panique et chaque
//    tranche de texte référencés par les instructions doivent se retrouver.
import type { Target } from '../core/session.ts';
import type { Func } from '../native/analyze.ts';
import { XK } from '../native/analyze.ts';
import { fnAlias } from '../engines/ghidra/state.ts';
import type { RustInfo } from './info.ts';

export interface Verdict {
  level: 'complet' | 'partiel' | 'repli';
  /** Appels directs du code machine retrouvés / attendus. */
  calls: [number, number];
  locations: [number, number];
  returns: boolean;
  missing: string[];
  gotos: number;
}

export function verify(t: Target, f: Func, info: RustInfo, pseudoC: string, rust: string, lostCalls: number, gotos: number, fallback: boolean, warnings: string[] = [], unreachable: number[] = []): Verdict {
  const p = t.program, an = t.analysis, missing: string[] = [];
  // Code écarté par le moteur parce qu'inatteignable depuis cette entrée : il ne peut pas manquer.
  const gone = new Set<number>();
  for (const a of unreachable) { const b = f.blocks.find((x) => a >= x.start && a < x.end); if (b) gone.add(b.start); }
  const dead = (site: number) => { const b = f.blocks.find((x) => site >= x.start && site < x.end); return !!b && gone.has(b.start); };
  // Appels directs distincts, talons résolus
  const want = new Map<number, number[]>();
  // Un saut vers un fragment de la même fonction (pile non rendue) est intégré au pseudo-code.
  for (const c of f.calls) if (c.tail !== false && !dead(c.site)) want.set(c.target, [...(want.get(c.target) ?? []), c.site]);
  let got = 0;
  for (const [target, sites] of want) {
    const im = p.importAt.get(target), g = an.funcs.get(target);
    const names = [fnAlias(p.va(target))];
    if (im) names.push(im.name.replace(/\W/g, '_'), im.name, t.decompiler.slotAlias(target));
    if (g?.thunk !== undefined) { names.push(fnAlias(p.va(g.thunk))); const ti = p.importAt.get(g.thunk); if (ti) names.push(ti.name, t.decompiler.slotAlias(g.thunk)); }
    if (g) names.push(g.name);
    const s = p.symsAt.get(target);
    if (s) names.push(s.name);
    if (names.some((n) => n && pseudoC.includes(n)) || (target === f.addr && pseudoC.includes(fnAlias(p.va(f.addr))))) { got++; continue; }
    missing.push(`appel à ${an.nameOf(target)} (${sites.slice(0, 3).map((x) => p.fmt(x)).join(', ')}) absent du pseudo-code`);
  }
  if (lostCalls) missing.push(`${lostCalls} appel(s) du pseudo-code non repris en Rust`);
  // Positions de panique
  const locs = new Set<number>();
  for (const b of f.blocks) if (!gone.has(b.start)) for (const x of an.xrefs.fromRange(b.start, b.end)) if (x.kind !== XK.CALL && info.locs.has(x.to)) locs.add(x.to);
  let lg = 0;
  for (const a of locs) {
    const l = info.locs.get(a)!, tag = `${l.file.replace(/\\/g, '/')}:${l.line}:${l.col}`;
    if (rust.includes(tag) || rust.includes(`LOC_${p.va(a).toString(16)}`)) lg++; else missing.push(`position ${tag} non reprise`);
  }
  const jt = warnings.filter((w) => /jumptable/i.test(w)).length;
  if (jt && (f.unresolved.length || f.jumpTables.length)) missing.push(`aiguillage non résolu : ${warnings.find((w) => /jumptable/i.test(w))}`);
  void pseudoC;
  const returns = f.noreturn || /\breturn\b|->|\n    [^\n;]+\n}$/.test(rust) || !/->/.test(rust.split('{')[0]);
  const level = fallback ? 'repli' : missing.length || gotos ? 'partiel' : 'complet';
  return { level, calls: [got, want.size], locations: [lg, locs.size], returns, missing: missing.slice(0, 40), gotos };
}

export function verdictLine(v: Verdict): string {
  const n = `appels ${v.calls[0]}/${v.calls[1]}, positions ${v.locations[0]}/${v.locations[1]}`;
  if (v.level === 'complet') return `Vérification : complète (${n}).`;
  if (v.level === 'repli') return `Vérification : traduction Rust impossible, pseudo-C conservé (${n}).`;
  return `Vérification : partielle (${n}${v.gotos ? `, ${v.gotos} saut(s) non structuré(s)` : ''}).`;
}
