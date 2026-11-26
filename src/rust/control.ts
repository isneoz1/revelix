// Flot de contrôle : cibles explicites des break/continue et suppression complète des goto.
// Aucune instruction n'est dupliquée ni perdue : seuls des blocs, boucles et drapeaux sont ajoutés.
import { walkStmts, subs, type Expr, type Stmt } from './cparse.ts';

let nextId = 1;
export const newId = () => nextId++;

export function mapSub(s: Stmt, f: (b: Stmt[]) => Stmt[]): Stmt {
  switch (s.k) {
    case 'if': return { ...s, t: f(s.t), e: s.e ? f(s.e) : null };
    case 'while': case 'do': case 'for': case 'block': return { ...s, b: f(s.b) };
    case 'switch': return { ...s, cases: s.cases.map((c) => ({ ...c, b: f(c.b) })) };
    default: return s;
  }
}

/** Donne un identifiant à chaque boucle/switch et une cible explicite à chaque break/continue. */
export function resolve(l: Stmt[], brk?: number, cont?: number): Stmt[] {
  return l.map((s): Stmt => {
    switch (s.k) {
      case 'break': return s.to !== undefined ? s : { k: 'break', to: brk };
      case 'continue': return s.to !== undefined ? s : { k: 'continue', to: cont };
      case 'while': case 'do': case 'for': { const id = s.id ?? newId(); return { ...s, id, b: resolve(s.b, id, id) }; }
      case 'switch': { const id = s.id ?? newId(); return { ...s, id, cases: s.cases.map((c) => ({ ...c, b: resolve(c.b, id, cont) })) }; }
      default: return mapSub(s, (b) => resolve(b, brk, cont));
    }
  });
}

const has = (l: Stmt[], f: (s: Stmt) => boolean): boolean => { let r = false; walkStmts(l, (s) => { if (!r && f(s)) r = true; }); return r; };
const hasGoto = (l: Stmt[], lab: string) => has(l, (s) => s.k === 'goto' && s.l === lab);
const hasLabel = (l: Stmt[], lab: string) => has(l, (s) => s.k === 'label' && s.l === lab);
const swap = (l: Stmt[], lab: string, to: () => Stmt[]): Stmt[] => l.flatMap((s) => (s.k === 'goto' && s.l === lab ? to() : [mapSub(s, (b) => swap(b, lab, to))]));

/** L'exécution ne peut pas dépasser la fin de cette liste. */
export function ends(l: Stmt[]): boolean {
  for (let i = l.length - 1; i >= 0; i--) {
    const s = l[i];
    if (s.k === 'note') continue;
    if (s.k === 'break' || s.k === 'return' || s.k === 'goto' || s.k === 'continue') return true;
    if (s.k === 'if') return !!s.e && ends(s.t) && ends(s.e);
    if (s.k === 'block') return s.loop ? !has(s.b, (q) => q.k === 'break' && q.to === s.id) : ends(s.b) && !has(s.b, (q) => q.k === 'break' && q.to === s.id);
    if (s.k === 'while') return isTrue(s.c) && !has(s.b, (q) => q.k === 'break' && q.to === s.id);
    if (s.k === 'expr' && s.e.k === 'id' && /^\u0000panic!/.test(s.e.n)) return true;
    return false;
  }
  return false;
}
export const isTrue = (e: Expr) => (e.k === 'id' && e.n === 'true') || (e.k === 'num' && e.v === '1');
const id = (n: string): Expr => ({ k: 'id', n });
const not = (e: Expr): Expr => ({ k: 'un', op: '!', e });
const set = (n: string, v: boolean): Stmt => ({ k: 'expr', e: { k: 'asg', op: '=', l: id(n), r: id(String(v)) } });
const lname = (lab: string) => lab.replace(/^(code_r0x|joined_r0x|LAB_|code_)/, 'l_').replace(/_0+(?=[0-9a-f])/, '_');

/** Supprime tous les goto. Renvoie le corps, et les drapeaux booléens à déclarer. */
export function untangle(body: Stmt[]): { body: Stmt[]; flags: string[]; left: number } {
  const flags: string[] = [];
  for (let guard = 0; guard < 400; guard++) {
    let lab: string | undefined;
    const skip = new Set<string>();
    walkStmts(body, (s) => { if (s.k === 'goto' && !lab && hasLabel(body, s.l)) lab = s.l; else if (s.k === 'goto' && !hasLabel(body, s.l)) skip.add(s.l); });
    if (!lab) break;
    const L = lab, all = count(body, L);
    body = eliminate(body, L, flags);
    if (count(body, L) >= all && hasLabel(body, L)) break; // aucun progrès : sécurité
  }
  // Étiquettes devenues inutiles
  const drop = (l: Stmt[]): Stmt[] => l.filter((s) => !(s.k === 'label' && !hasGoto(body, s.l))).map((s) => mapSub(s, drop));
  body = drop(body);
  let left = 0;
  walkStmts(body, (s) => { if (s.k === 'goto') left++; });
  return { body, flags, left };
}
function count(l: Stmt[], lab: string): number { let n = 0; walkStmts(l, (s) => { if (s.k === 'goto' && s.l === lab) n++; }); return n; }

function eliminate(l: Stmt[], lab: string, flags: string[]): Stmt[] {
  // Descend jusqu'à la plus petite liste contenant l'étiquette et tous ses goto.
  const total = count(l, lab);
  for (let i = 0; i < l.length; i++) {
    const s = l[i];
    for (const b of subs(s)) {
      if (hasLabel(b, lab) && count(b, lab) === total) return l.map((q, k) => (k === i ? mapSub(q, (x) => (x === b ? eliminate(x, lab, flags) : x)) : q));
    }
  }
  const j = l.findIndex((s) => (s.k === 'label' && s.l === lab) || subs(s).some((b) => hasLabel(b, lab)));
  if (j < 0) return l;
  const direct = l[j].k === 'label';
  const name = lname(lab), flag = direct ? '' : `vers_${name}`;
  if (flag && !flags.includes(flag)) flags.push(flag);
  const jump = (s: Stmt) => (): Stmt[] => (flag ? [set(flag, true), s] : [s]);
  // Goto situés avant l'étiquette : bloc étiqueté que l'on quitte.
  const fi = l.findIndex((s, k) => k < j && hasGoto([s], lab));
  let before = l.slice(0, j);
  if (fi >= 0) {
    const bid = newId();
    const inner = swap(l.slice(fi, j), lab, jump({ k: 'break', to: bid }));
    before = [...l.slice(0, fi), { k: 'block', id: bid, b: inner, name }];
  }
  // Goto situés dans l'instruction cible ou après : boucle que l'on relance.
  let last = -1;
  for (let k = j; k < l.length; k++) if (hasGoto([l[k]], lab)) last = k;
  const lid = last >= 0 ? newId() : 0;
  const back = (q: Stmt[]): Stmt[] => (lid ? swap(q, lab, jump({ k: 'continue', to: lid })) : q);
  const entry: Stmt[] = direct ? [] : inward(l[j], lab, flag);
  if (last < 0) return [...before, ...entry, ...l.slice(j + 1)];
  const loop = [...back(entry), ...back(l.slice(j + 1, last + 1))];
  return [...before, { k: 'block', loop: true, id: lid, name: `${name}_b`, b: ends(loop) ? loop : [...loop, { k: 'break', to: lid }] }, ...l.slice(last + 1)];
}

/** Permet d'entrer directement à l'étiquette lorsque le drapeau est vrai. */
function inward(s: Stmt, lab: string, g: string): Stmt[] {
  const G = id(g);
  switch (s.k) {
    case 'label': return s.l === lab ? [set(g, false)] : [s];
    case 'if': return hasLabel(s.t, lab)
      ? [{ ...s, c: { k: 'bin', op: '||', l: G, r: s.c }, t: inList(s.t, lab, g) }]
      : [{ ...s, c: { k: 'bin', op: '&&', l: not(G), r: s.c }, e: inList(s.e ?? [], lab, g) }];
    case 'while': return [{ ...s, c: isTrue(s.c) ? s.c : { k: 'bin', op: '||', l: G, r: s.c }, b: inList(s.b, lab, g) }];
    case 'do': return [{ ...s, b: inList(s.b, lab, g) }];
    case 'block': return [{ ...s, b: inList(s.b, lab, g) }];
    case 'for': return [...(s.i ? [{ k: 'if', c: not(G), t: [{ k: 'expr', e: s.i }], e: null } as Stmt] : []), { ...s, i: null, c: s.c ? { k: 'bin', op: '||', l: G, r: s.c } : null, b: inList(s.b, lab, g) }];
    case 'switch': {
      const k = s.cases.findIndex((c) => hasLabel(c.b, lab));
      const own = s.cases[k].labels.find((x): x is Expr => x !== null);
      let sel: Expr;
      if (own) sel = own;
      else { let m = 0; for (const c of s.cases) for (const x of c.labels) if (x && x.k === 'num') m = Math.max(m, Number(x.v)); sel = { k: 'num', v: String(m + 1) }; }
      return [{ ...s, e: { k: 'tern', c: G, a: sel, b: s.e }, cases: s.cases.map((c, i) => (i === k ? { ...c, b: inList(c.b, lab, g) } : c)) }];
    }
    default: return [s];
  }
}
function inList(l: Stmt[], lab: string, g: string): Stmt[] {
  const m = l.findIndex((s) => (s.k === 'label' && s.l === lab) || subs(s).some((b) => hasLabel(b, lab)));
  if (m < 0) return l;
  const pre = l.slice(0, m), real = pre.filter((s) => s.k !== 'note');
  return [...(real.length ? [{ k: 'if', c: not(id(g)), t: pre, e: null } as Stmt] : pre), ...inward(l[m], lab, g), ...l.slice(m + 1)];
}
export { has };
