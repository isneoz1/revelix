// Generic structuring of a flow graph into readable code (if / while / do / switch / try).
// Shared by the .NET, DEX, Lua, Hermes, etc. decompilers.

export type Term =
  | { k: 'goto'; to: number }
  | { k: 'if'; cond: string; then: number; else: number }
  | { k: 'switch'; expr: string; cases: { labels: string[]; to: number }[]; def: number }
  | { k: 'end' };
export interface SBlock { id: number; stmts: string[]; term: Term; label?: string }
export interface TryRegion { start: number; blocks: Set<number>; handlers: { head: string; block: number }[]; end?: number }

const NEG: [string, string][] = [[' == ', ' != '], [' != ', ' == '], [' <= ', ' > '], [' >= ', ' < '], [' < ', ' >= '], [' > ', ' <= ']];
/**
 * A single comparison negated, as /^(.+) OP (.+)$/ replaced by "$1 DUAL $2" gives it for the first OP of NEG that
 * matches, without the rescans: on a text of one line, the last OP with text on both sides. Null: none matches.
 */
function negOne(t: string): string | null {
  if (/(?!.)[\s\S]/.test(t)) return null;
  for (const [op, dual] of NEG) { const i = t.lastIndexOf(op, t.length - op.length - 1); if (i >= 1) return t.slice(0, i) + dual + t.slice(i + op.length); }
  return null;
}
const DUAL: [string, string][] = [[' == ', ' != '], [' != ', ' == '], [' <= ', ' > '], [' >= ', ' < '], [' < ', ' >= '], [' > ', ' <= '], [' === ', ' !== '], [' !== ', ' === ']];
export function negate(c: string): string {
  const t = c.trim();
  if (/^![\w.]+(?:\[[^[\]]*\]|\([^()]*\)|\.\w+)*$/.test(t) || (/^!\w[\w.]*\(.*\)$/.test(t) && balanced(t.slice(t.indexOf('(') + 1, -1)))) return t.slice(1);
  if (t.startsWith('!(') && t.endsWith(')') && balanced(t.slice(2, -1))) return t.slice(2, -1);
  // De Morgan on a sequence of “and” or of “or”
  for (const [op, dual] of [[' || ', ' && '], [' && ', ' || ']] as const) { const l = splitTop(t, op); if (l.length > 1 && l.length < 12 && (op === ' && ' ? splitTop(t, ' || ').length === 1 : true) && !/\?/.test(t)) { const parts = l.map((x) => { const z = x.trim(), inner = z.startsWith('(') && z.endsWith(')') && balanced(z.slice(1, -1)) ? z.slice(1, -1) : z, q = negate(inner); return /&&|\|\|/.test(q) && !(q.startsWith('(') && balanced(q.slice(1, -1))) ? `(${q})` : q; }); return parts.join(dual); } }
  // Single comparison at the top level
  if (splitTop(t, ' && ').length === 1 && splitTop(t, ' || ').length === 1 && splitTop(t, ' ? ').length === 1) { const hit = DUAL.filter(([o]) => splitTop(t, o).length === 2); if (hit.length === 1 && !DUAL.some(([o]) => splitTop(t, o).length > 2)) return splitTop(t, hit[0][0]).join(hit[0][1]); }
  if (!/&&|\|\||\?|\(/.test(t) || (/^[^&|?]+$/.test(t) && balanced(t) && /^[^=<>!]+ (?:==|!=|<=|>=|<|>) [^=<>!]+$/.test(t))) { const n = negOne(t); if (n !== null) return n; }
  return /^[\w.]+(?:(?:\[[^[\]]*\]|\([^()]*\))(?:\.\w+)*)*$/.test(t) ? `!${t}` : `!(${t})`;
}
/** Splits at the top level of parentheses, outside strings. */
function splitTop(s: string, op: string): string[] { const out: string[] = []; let d = 0, from = 0; for (let i = 0; i < s.length; i++) { const c = s[i]; if (c === '"' || c === "'") { const q = c; i++; while (i < s.length && s[i] !== q) { if (s[i] === '\\') i++; i++; } continue; } if (c === '(' || c === '[' || c === '{') d++; else if (c === ')' || c === ']' || c === '}') d--; else if (!d && s.startsWith(op, i)) { out.push(s.slice(from, i)); i += op.length - 1; from = i + 1; } } out.push(s.slice(from)); return out; }
const balanced = (s: string) => { let d = 0; for (const c of s) { if (c === '(') d++; else if (c === ')' && --d < 0) return false; } return d === 0; };

const CTL = /&&|\|\||\?|\b(?:and|or)\b/;
const par = (c: string) => (CTL.test(c) && !(c.startsWith('(') && c.endsWith(')') && balanced(c.slice(1, -1))) ? `(${c})` : c);
/** Groups chained conditions (and / or), the “c ? x : y” choices and the blocks that follow each other. Returns a copy. */
function condense(src: Map<number, SBlock>, entry: number, tries: TryRegion[], temps?: RegExp, nullable = false): Map<number, SBlock> {
  const blocks = new Map<number, SBlock>();
  for (const [k, b] of src) blocks.set(k, { ...b, stmts: [...b.stmts] });
  const fixed = new Set<number>([entry]);
  for (const t of tries) { fixed.add(t.start); for (const h of t.handlers) fixed.add(h.block); if (t.end !== undefined) fixed.add(t.end); }
  const zone = (a: number, b: number) => tries.every((t) => t.blocks.has(a) === t.blocks.has(b));
  const succ = (b: SBlock): number[] => { const t = b.term; return t.k === 'goto' ? [t.to] : t.k === 'if' ? [t.then, t.else] : t.k === 'switch' ? [...t.cases.map((c) => c.to), t.def] : []; };
  const n = new Map<number, number>();
  for (const b of blocks.values()) for (const x of succ(b)) n.set(x, (n.get(x) ?? 0) + 1);
  const drop = (id: number) => { const b = blocks.get(id)!; for (const x of succ(b)) n.set(x, (n.get(x) ?? 1) - 1); blocks.delete(id); };
  const free = (id: number, from: number) => id !== from && !fixed.has(id) && n.get(id) === 1 && blocks.has(id) && zone(id, from);
  const retarget = (a: SBlock, t: Term) => { for (const x of succ(a)) n.set(x, (n.get(x) ?? 1) - 1); a.term = t; for (const x of succ(a)) n.set(x, (n.get(x) ?? 0) + 1); };
  const same = (x: string) => x;
  const uses = (v: string): number => { const re = new RegExp(`(?<![\\w.])${v}(?!\\w)`, 'g'); let k = 0; for (const q of blocks.values()) { for (const z of q.stmts) k += (z.match(re) ?? []).length; k += q.term.k === 'if' ? (q.term.cond.match(re) ?? []).length : q.term.k === 'switch' ? (q.term.expr.match(re) ?? []).length : 0; } return k; };
  // An already frozen expression is used at most once: it can be put back
  const inline = (b: SBlock): boolean => {
    if (!temps) return false;
    for (let i = 0; i < b.stmts.length; i++) {
      const tv = b.stmts[i].match(/^var (tmp\d+) = ([\s\S]*);$/);
      if (tv && i + 1 < b.stmts.length) {
        const nx = b.stmts[i + 1], at = nx.indexOf(tv[1]);
        if (at >= 0 && /^(?:(?:var )?[\w.]+ = |return )?[(!]*$/.test(nx.slice(0, at)) && !/\w/.test(nx[at + tv[1].length] ?? '') && uses(tv[1]) === 2 && nx.indexOf(tv[1], at + 1) < 0) { b.stmts[i + 1] = nx.slice(0, at) + (/^[\w.<>]+(\([\s\S]*\))?$/.test(tv[2]) || /^ *;?$/.test(nx.slice(at + tv[1].length)) ? tv[2] : `(${tv[2]})`) + nx.slice(at + tv[1].length); b.stmts.splice(i, 1); return true; }
      }
      const m = b.stmts[i].match(/^(\w+) = ([\s\S]*);$/);
      if (!m || !temps.test(m[1])) continue;
      const re = new RegExp(`(?<![\\w.])${m[1]}(?!\\w)`, 'g'), count = (x: string) => (x.match(re) ?? []).length;
      let total = 0;
      for (const q of blocks.values()) { for (const z of q.stmts) total += count(z); total += q.term.k === 'if' ? count(q.term.cond) : q.term.k === 'switch' ? count(q.term.expr) : 0; }
      if (total !== 2) continue;
      const put = (z: string) => z.replace(re, () => (/^[\w.]+(\([^()]*\))?$|^"[^"]*"$/.test(m[2]) ? m[2] : `(${m[2]})`));
      if (i + 1 < b.stmts.length) { if (count(b.stmts[i + 1]) !== 1) continue; b.stmts[i + 1] = put(b.stmts[i + 1]); b.stmts.splice(i, 1); return true; }
      if (b.term.k === 'if' && count(b.term.cond) === 1) { b.term = { ...b.term, cond: put(b.term.cond) }; b.stmts.splice(i, 1); return true; }
      if (b.term.k === 'switch' && count(b.term.expr) === 1) { b.term = { ...b.term, expr: put(b.term.expr) }; b.stmts.splice(i, 1); return true; }
    }
    return false;
  };
  /** “x ?? y”, “x?.member”: value kept in a temporary variable, tested then reused. */
  const coalesce = (a: SBlock): boolean => {
    const t = a.term as Extract<Term, { k: 'if' }>;
    // s = x; if x is null, s = y
    { const q = t.cond.match(/^([\w.]+) (==|!=) null$/), m = a.stmts[a.stmts.length - 1]?.match(/^(\w+) = ([\w.]+);$/); if (q && m && temps?.test(m[1]) && m[2] === q[1]) { const nn = q[2] === '!=' ? t.then : t.else, nu = nn === t.then ? t.else : t.then, E = blocks.get(nu); if (E && free(nu, a.id) && E.term.k === 'goto' && E.term.to === nn && E.stmts.length === 1 && E.stmts[0].startsWith(`${m[1]} = `)) { const y = E.stmts[0].slice(m[1].length + 3, -1); drop(nu); retarget(a, { k: 'goto', to: nn }); a.stmts[a.stmts.length - 1] = `${m[1]} = ${m[2]} ?? ${par(y)};`; return true; } } }
    const cm = t.cond.match(/^(!?)(tmp\d+)(?: (==|!=) null)?$/);
    if (!cm || (cm[1] && cm[3])) return false;
    const v = cm[2], nonNull = cm[3] ? (cm[3] === '!=' ? t.then : t.else) : cm[1] ? t.else : t.then, isNull = nonNull === t.then ? t.else : t.then, L = a.stmts.length;
    // x ?? y
    if (L >= 2 && a.stmts[L - 2].startsWith(`var ${v} = `)) {
      const m = a.stmts[L - 1].match(/^(\w+) = (tmp\d+);$/), E = blocks.get(isNull);
      if (m && m[2] === v && temps?.test(m[1]) && E && free(isNull, a.id) && E.term.k === 'goto' && E.term.to === nonNull && E.stmts.length === 1 && E.stmts[0].startsWith(`${m[1]} = `) && uses(v) === 3) {
        const x = a.stmts[L - 2].slice(`var ${v} = `.length, -1), y = E.stmts[0].slice(m[1].length + 3, -1), bool = !cm[3];
        drop(isNull); retarget(a, { k: 'goto', to: nonNull });
        a.stmts.splice(L - 2, 2, `${m[1]} = ${par(x)} ${bool && / (?:==|!=|<|>|<=|>=|is|&&|\|\|) |^!|^(?:true|false)$/.test(y) ? (nonNull === t.then ? '||' : '&&') : '??'} ${par(y)};`);
        return true;
      }
    }
    if (L < 1 || !a.stmts[L - 1].startsWith(`var ${v} = `)) return false;
    const x = a.stmts[L - 1].slice(`var ${v} = `.length, -1), B = blocks.get(nonNull), E = blocks.get(isNull);
    // return x?.member; otherwise return null
    if (B && E && free(nonNull, a.id) && free(isNull, a.id) && B.term.k === 'end' && E.term.k === 'end' && B.stmts.length === 1 && E.stmts.length === 1 && E.stmts[0] === 'return null;' && B.stmts[0].startsWith(`return ${v}.`) && uses(v) === 3) { const r = B.stmts[0].slice(`return ${v}`.length); drop(nonNull); drop(isNull); retarget(a, { k: 'end' }); a.stmts.splice(L - 1, 1, `return ${par(x)}?${r}`); return true; }
    // return x ?? y
    if (B && E && free(nonNull, a.id) && free(isNull, a.id) && B.term.k === 'end' && E.term.k === 'end' && B.stmts.length === 1 && E.stmts.length === 1 && B.stmts[0] === `return ${v};` && /^return [\s\S]+;$/.test(E.stmts[0]) && uses(v) === 3) { const r = E.stmts[0].slice(7, -1); drop(nonNull); drop(isNull); retarget(a, { k: 'end' }); a.stmts.splice(L - 1, 1, `return ${par(x)} ?? ${par(r)};`); return true; }
    if (!B || !free(nonNull, a.id) || B.stmts.length !== 1 || B.term.k !== 'goto' || uses(v) !== 3) return false;
    // s = x?.member; otherwise null
    const mb = B.stmts[0].match(/^(\w+) = (tmp\d+)(\.[\s\S]*);$/);
    if (mb && mb[2] === v && E && free(isNull, a.id) && E.term.k === 'goto' && E.term.to === B.term.to && E.stmts.length === 1 && E.stmts[0] === `${mb[1]} = null;`) { const to = B.term.to; drop(nonNull); drop(isNull); retarget(a, { k: 'goto', to }); a.stmts.splice(L - 1, 1, `${mb[1]} = ${par(x)}?${mb[3]};`); return true; }
    // x?.Call();
    if (B.term.to === isNull && B.stmts[0].startsWith(`${v}.`) && /\)$/.test(B.stmts[0].slice(0, -1)) && !/ = /.test(B.stmts[0])) { const to = isNull, rest = B.stmts[0].slice(v.length); drop(nonNull); retarget(a, { k: 'goto', to }); a.stmts.splice(L - 1, 1, `${par(x)}?${rest}`); return true; }
    return false;
  };
  /** Value of an “and” or an “or”: s = x; if x (or not x) decides, x is kept, otherwise s = y. */
  const logical = (a: SBlock): boolean => {
    const t = a.term as Extract<Term, { k: 'if' }>, m = a.stmts[a.stmts.length - 1]?.match(/^(\w+) = ([\s\S]*);$/);
    if (!m || !temps!.test(m[1])) return false;
    const x = m[2], pos = t.cond === x || t.cond === `(${x})` || t.cond === m[1], neg = !pos && (t.cond === negate(x) || t.cond === `!${x}` || t.cond === `!(${x})` || t.cond === `!${m[1]}`);
    if (!pos && !neg) return false;
    for (const [J, E] of [[t.then, t.else], [t.else, t.then]]) {
      const e = blocks.get(E);
      if (!e || !free(E, a.id) || e.term.k !== 'goto' || e.term.to !== J || e.stmts.length !== 1 || !e.stmts[0].startsWith(`${m[1]} = `)) continue;
      const keepTrue = (J === t.then) === pos, y = e.stmts[0].slice(m[1].length + 3, -1);
      if (x.length + y.length > 500) return false;
      const flat = (z: string, op: string) => (splitTop(z, op === '||' ? ' && ' : ' || ').length > 1 || splitTop(z, ' ? ').length > 1 ? par(z) : z), op = keepTrue ? '||' : '&&';
      drop(E); retarget(a, { k: 'goto', to: J }); a.stmts[a.stmts.length - 1] = `${m[1]} = ${flat(x, op)} ${op} ${flat(y, op)};`;
      return true;
    }
    return false;
  };
  /** “v = x” at the end of several blocks then “local = v”: written directly into the variable. */
  const rename = (b: SBlock): boolean => {
    const m = temps && b.stmts[0]?.match(/^([A-Za-z_]\w*) = (\w+);$/);
    if (!m || !temps!.test(m[2]) || temps!.test(m[1])) return false;
    const re = new RegExp(`(?<![\\w.])${m[2]}(?!\\w)`, 'g'), defs: SBlock[] = [];
    let total = 0;
    for (const q of blocks.values()) { let k = 0; for (const z of q.stmts) k += (z.match(re) ?? []).length; k += q.term.k === 'if' ? (q.term.cond.match(re) ?? []).length : q.term.k === 'switch' ? (q.term.expr.match(re) ?? []).length : 0; if (!k) continue; total += k; if (q === b) { if (k !== 1) return false; continue; } const last = q.stmts[q.stmts.length - 1] ?? ''; if (k !== 1 || !last.startsWith(`${m[2]} = `) || q.term.k !== 'goto' || q.term.to !== b.id) return false; defs.push(q); }
    if (!defs.length || total !== defs.length + 1 || n.get(b.id) !== defs.length) return false;
    for (const q of defs) { const i = q.stmts.length - 1, v = q.stmts[i].slice(m[2].length); q.stmts[i] = m[1] + v; if (q.stmts[i] === `${m[1]} = ${m[1]};`) q.stmts.pop(); }
    b.stmts.shift();
    return true;
  };
  // Stack values stored but never read back
  if (temps) {
    const reads = new Map<string, number>(), see = (x: string, skip = '') => { for (const m of x.matchAll(/(?<![\w.])(s\d+_\d+)(?!\w)/g)) if (!(m.index === 0 && m[1] === skip)) reads.set(m[1], (reads.get(m[1]) ?? 0) + 1); };
    for (const q of blocks.values()) { for (const z of q.stmts) see(z, z.match(/^(s\d+_\d+) = /)?.[1] ?? ''); if (q.term.k === 'if') see(q.term.cond); else if (q.term.k === 'switch') see(q.term.expr); }
    for (const q of blocks.values()) q.stmts = q.stmts.flatMap((z) => { const m = z.match(/^(s\d+_\d+) = ([\s\S]*);$/); return !m || !temps.test(m[1]) || reads.get(m[1]) ? [z] : /[\w)\]>]\(|\bnew |\+\+|--/.test(m[2]) ? [m[2] + ';'] : []; });
  }
  for (let ch = true, g = 0; ch && g < 200; g++) {
    ch = false;
    for (const id of [...blocks.keys()]) {
      const a = blocks.get(id);
      if (!a) continue;
      while (inline(a)) ch = true;
      while (rename(a)) ch = true;
      if (nullable && a.term.k === 'if' && coalesce(a)) { ch = true; continue; }
      if (temps && a.term.k === 'if' && logical(a)) { ch = true; continue; }
      const t = a.term;
      if (t.k === 'goto' && free(t.to, id) && t.to !== id) { const b = blocks.get(t.to)!; a.stmts.push(...b.stmts); const bt = b.term; n.set(t.to, 0); blocks.delete(t.to); a.term = bt; ch = true; continue; }
      if (t.k !== 'if' || t.then === t.else || t.cond.startsWith('\u0002') || t.cond.length > 600) continue;
      const T = blocks.get(t.then), E = blocks.get(t.else);
      const simple = (b: SBlock | undefined): b is SBlock & { term: Extract<Term, { k: 'if' }> } => !!b && !b.stmts.length && b.term.k === 'if' && !b.term.cond.startsWith('\u0002') && b.term.then !== b.term.else;
      if (simple(E) && free(t.else, id)) {
        const q = E.term;
        if (q.then === t.then && q.else !== id) { const e = t.else; drop(e); retarget(a, { k: 'if', cond: `${par(t.cond)} || ${par(q.cond)}`, then: t.then, else: q.else }); ch = true; continue; }
        if (q.else === t.then && q.then !== id) { const e = t.else; drop(e); retarget(a, { k: 'if', cond: `${par(t.cond)} || ${par(negate(q.cond))}`, then: t.then, else: q.then }); ch = true; continue; }
      }
      if (simple(T) && free(t.then, id)) {
        const q = T.term;
        if (q.else === t.else && q.then !== id) { const e = t.then; drop(e); retarget(a, { k: 'if', cond: `${par(t.cond)} && ${par(q.cond)}`, then: q.then, else: t.else }); ch = true; continue; }
        if (q.then === t.else && q.else !== id) { const e = t.then; drop(e); retarget(a, { k: 'if', cond: `${par(t.cond)} && ${par(negate(q.cond))}`, then: q.else, else: t.else }); ch = true; continue; }
      }
      if (temps && T && E && T !== E && T.term.k === 'goto' && E.term.k === 'goto' && T.term.to === E.term.to && T.stmts.length === 1 && E.stmts.length === 1 && free(t.then, id) && free(t.else, id)) {
        const mt = T.stmts[0].match(/^(\w+) = ([\s\S]*);$/), me = E.stmts[0].match(/^(\w+) = ([\s\S]*);$/);
        if (mt && me && mt[1] === me[1] && temps.test(mt[1]) && mt[2].length + me[2].length < 400) {
          const to = T.term.to, x = mt[2], y = me[2], c = t.cond;
          const v = x === '1' && y === '0' ? c : x === '0' && y === '1' ? negate(c) : `${par(c)} ? ${par(x)} : ${par(y)}`;
          const i1 = t.then, i2 = t.else; drop(i1); drop(i2); retarget(a, { k: 'goto', to }); a.stmts.push(`${mt[1]} = ${same(v)};`); ch = true;
        }
      }
    }
  }
  return blocks;
}

export function structure(source: Map<number, SBlock>, entry: number, tries: TryRegion[] = [], opts: { indent?: string; maxDepth?: number; labels?: boolean; /** duplicates the small terminal blocks instead of a goto */ dup?: number; /** temporary stack variables to put back */ temps?: RegExp; /** “??” and “?.” operators */ nullable?: boolean } = {}): string[] {
  const blocks = condense(source, entry, tries, opts.temps, opts.nullable);
  const IND = opts.indent ?? '    ';
  const succ = (b: SBlock): number[] => { const t = b.term; return (t.k === 'goto' ? [t.to] : t.k === 'if' ? [t.then, t.else] : t.k === 'switch' ? [...t.cases.map((c) => c.to), t.def] : []).filter((x) => blocks.has(x)); };
  const handlersOf = new Map<number, number[]>();
  for (const t of tries) handlersOf.set(t.start, [...(handlersOf.get(t.start) ?? []), ...t.handlers.map((h) => h.block), ...(t.end !== undefined ? [t.end] : [])]);
  // Reverse postorder
  const order: number[] = [], seen = new Set<number>();
  const st: [number, number[], number][] = [];
  const all = (id: number) => [...succ(blocks.get(id)!), ...(handlersOf.get(id) ?? []).filter((x) => blocks.has(x))];
  const push = (id: number) => { seen.add(id); st.push([id, all(id), 0]); };
  if (!blocks.has(entry)) return [];
  push(entry);
  while (st.length) { const t = st[st.length - 1]; if (t[2] < t[1].length) { const n = t[1][t[2]++]; if (!seen.has(n)) push(n); } else { order.push(t[0]); st.pop(); } }
  order.reverse();
  const idx = new Map(order.map((x, i) => [x, i]));
  const preds = new Map<number, number[]>();
  for (const id of order) for (const s of all(id)) preds.set(s, [...(preds.get(s) ?? []), id]);
  // Dominators
  const idom = new Map<number, number>([[entry, entry]]);
  const inter = (a: number, b: number) => { while (a !== b) { while (idx.get(a)! > idx.get(b)!) a = idom.get(a)!; while (idx.get(b)! > idx.get(a)!) b = idom.get(b)!; } return a; };
  for (let ch = true; ch;) { ch = false; for (const id of order) { if (id === entry) continue; let d: number | undefined; for (const p of preds.get(id) ?? []) if (idom.has(p)) d = d === undefined ? p : inter(p, d); if (d !== undefined && idom.get(id) !== d) { idom.set(id, d); ch = true; } } }
  const dom = (a: number, b: number) => { for (let x = b; ; x = idom.get(x)!) { if (x === a) return true; if (x === entry || !idom.has(x)) return false; } };
  // Natural loops
  const loops = new Map<number, Set<number>>();
  for (const id of order) for (const s of succ(blocks.get(id)!)) if (idom.has(id) && dom(s, id)) {
    const body = loops.get(s) ?? new Set([s]);
    const w = [id];
    while (w.length) { const x = w.pop()!; if (body.has(x)) continue; body.add(x); w.push(...(preds.get(x) ?? [])); }
    loops.set(s, body);
  }
  // Post-dominators (virtual exit -1)
  const rs = (id: number) => { const s = succ(blocks.get(id)!); return s.length ? s : [-1]; };
  const ridx = new Map<number, number>([[-1, Infinity]]);
  order.forEach((x, i) => ridx.set(x, i));
  const ipd = new Map<number, number>([[-1, -1]]);
  const rinter = (a: number, b: number): number => { let g = 0; while (a !== b) { if (++g > 10000) return -1; while (ridx.get(a)! < ridx.get(b)!) { const n = ipd.get(a); if (n === undefined) return b; a = n; } while (ridx.get(b)! < ridx.get(a)!) { const n = ipd.get(b); if (n === undefined) return a; b = n; } } return a; };
  for (let ch = true, g = 0; ch && g < 50; g++) { ch = false; for (let i = order.length - 1; i >= 0; i--) { const id = order[i]; let d: number | undefined; for (const s of rs(id)) if (ipd.has(s)) d = d === undefined ? s : rinter(s, d); if (d !== undefined && ipd.get(id) !== d) { ipd.set(id, d); ch = true; } } }

  const out: string[] = [], done = new Set<number>(), labels = new Set<number>();
  interface Loop { head: number; follow: number; body: Set<number>; up?: Loop }
  interface Ctx { stop: Set<number>; loop?: Loop; depth: number; inSwitch?: number }
  const usedLabels = new Set<number>(), DUP = opts.dup ?? 4;
  const line = (d: number, s: string) => out.push(IND.repeat(d) + s);
  const jump = (to: number, c: Ctx, fall: number | undefined): void => {
    if (to === fall) return;
    if (c.inSwitch !== undefined && to === c.inSwitch) { line(c.depth, 'break;'); return; }
    if (c.loop && to === c.loop.head) { line(c.depth, 'continue;'); return; }
    if (c.loop && to === c.loop.follow && c.inSwitch === undefined) { line(c.depth, 'break;'); return; }
    if (opts.labels) for (let l: Loop | undefined = c.loop; l; l = l.up) {
      if (to === l.head) { usedLabels.add(l.head); line(c.depth, `continue B${l.head};`); return; }
      if (to === l.follow) { usedLabels.add(l.head); line(c.depth, `break B${l.head};`); return; }
    }
    const tb = blocks.get(to);
    if (tb && tb.term.k === 'end' && tb.stmts.length <= DUP && tb.stmts.length && !loops.has(to)) { for (const q of tb.stmts) line(c.depth, q); return; }
    labels.add(to);
    line(c.depth, `goto L${to};`);
  };
  const region = (id: number, c: Ctx, fall: number | undefined): void => {
    let cur: number | undefined = id;
    while (cur !== undefined) {
      if (cur === fall) return;
      if (c.stop.has(cur) || done.has(cur) || (c.loop && cur === c.loop.follow) || !blocks.has(cur) || (c.loop && cur === c.loop.head && done.has(cur))) { jump(cur, c, fall); return; }
      if (c.depth > (opts.maxDepth ?? 60)) { jump(cur, c, fall); return; }
      const tr = tries.find((t) => t.start === cur && !(t as any).done);
      if (tr) { cur = emitTry(tr, c, fall); continue; }
      const body = loops.get(cur);
      if (body && !(c.loop && c.loop.head === cur)) { cur = emitLoop(cur, body, c, fall); continue; }
      cur = emitBlock(cur, c, fall);
    }
  };
  const emitTry = (t: TryRegion, c: Ctx, fall: number | undefined): number | undefined => {
    (t as any).done = true;
    line(c.depth, 'try {');
    // Continuation: first block outside the region reached from the region
    let follow: number | undefined;
    for (const b of t.blocks) if (blocks.has(b)) for (const s of succ(blocks.get(b)!)) if (!t.blocks.has(s) && !t.handlers.some((h) => h.block === s) && s !== t.end && (follow === undefined || (idx.get(s) ?? 1e9) < (idx.get(follow) ?? 1e9))) follow = s;
    const sub = { ...c, depth: c.depth + 1, stop: new Set(c.stop) };
    if (follow !== undefined) sub.stop.add(follow);
    region(t.start, sub, follow);
    for (const h of t.handlers) { line(c.depth, `} ${h.head} {`); if (!done.has(h.block)) region(h.block, sub, follow); else jump(h.block, sub, follow); }
    if (t.end !== undefined) { line(c.depth, '} finally {'); if (!done.has(t.end)) region(t.end, sub, follow); }
    line(c.depth, '}');
    return follow === fall ? undefined : follow;
  };
  const exitOf = (body: Set<number>, head: number): number => {
    const ex = new Map<number, number>();
    for (const b of body) for (const s of succ(blocks.get(b)!)) if (!body.has(s)) ex.set(s, (ex.get(s) ?? 0) + (b === head ? 3 : 1));
    if (!ex.size) return -2;
    const pd = ipd.get(head);
    if (pd !== undefined && ex.has(pd)) return pd;
    return [...ex].sort((a, b) => b[1] - a[1] || idx.get(a[0])! - idx.get(b[0])!)[0][0];
  };
  const emitLoop = (head: number, body: Set<number>, c: Ctx, fall: number | undefined): number | undefined => {
    const follow = exitOf(body, head), hb = blocks.get(head)!;
    const loop: Loop = { head, follow, body, up: c.loop };
    const hdr = out.length;
    const label = (r: number | undefined) => { if (usedLabels.has(head)) { const i = out.findIndex((x, k) => k >= hdr && !x.startsWith('\u0001')); if (i >= 0) out[i] = out[i].replace(/^(\s*)/, `$1B${head}: `); } return r; };
    const sub: Ctx = { stop: new Set([...c.stop, ...(follow >= 0 ? [follow] : [])]), loop, depth: c.depth + 1 };
    if (hb.term.k === 'if' && !hb.stmts.length && (hb.term.then === follow || hb.term.else === follow) && hb.term.then !== hb.term.else) {
      const enter = hb.term.then === follow ? hb.term.else : hb.term.then;
      line(c.depth, `while (${hb.term.then === follow ? negate(hb.term.cond) : hb.term.cond}) {`);
      done.add(head);
      mark(head);
      region(enter, sub, head);
    } else {
      // do … while: the latch tests the condition
      const latches = [...body].filter((b) => succ(blocks.get(b)!).includes(head));
      const lb = latches.length === 1 ? blocks.get(latches[0])! : undefined;
      if (lb && lb.term.k === 'if' && (lb.term.then === follow || lb.term.else === follow) && lb.id !== head) {
        line(c.depth, 'do {');
        const s2 = { ...sub, stop: new Set([...sub.stop, lb.id]) };
        const viaLatch = region2(head, s2, lb.id);
        if (viaLatch && !done.has(lb.id)) { mark(lb.id); done.add(lb.id); for (const s of lb.stmts) line(c.depth + 1, s); }
        line(c.depth, `} while (${lb.term.then === head ? lb.term.cond : negate(lb.term.cond)});`);
        return label(follow >= 0 && follow !== fall ? follow : undefined);
      }
      line(c.depth, 'while (true) {');
      region2(head, sub, head);
    }
    line(c.depth, '}');
    return label(follow >= 0 && follow !== fall ? follow : undefined);
  };
  /** Emits the body of a loop from its header (already recognized as such). */
  const region2 = (head: number, c: Ctx, fall: number | undefined): boolean => { const n = emitBlock(head, c, fall); if (n !== undefined) region(n, c, fall); return true; };
  const mark = (id: number) => out.push(`\u0001${id}`);
  const emitBlock = (id: number, c: Ctx, fall: number | undefined): number | undefined => {
    const b = blocks.get(id)!;
    done.add(id);
    mark(id);
    for (const s of b.stmts) line(c.depth, s);
    const t = b.term;
    if (t.k === 'end') return undefined;
    if (t.k === 'goto') { if (t.to === fall) return undefined; if (done.has(t.to) || c.stop.has(t.to) || (c.loop && (t.to === c.loop.head || t.to === c.loop.follow)) || (c.inSwitch !== undefined && t.to === c.inSwitch)) { jump(t.to, c, fall); return undefined; } return t.to; }
    if (t.k === 'if') {
      const { then: T, else: E } = t;
      if (T === E) return next(T, c, fall);
      const isExit = (x: number) => x === fall || done.has(x) || c.stop.has(x) || (!!c.loop && (x === c.loop.head || x === c.loop.follow)) || (c.inSwitch !== undefined && x === c.inSwitch);
      let merge = ipd.get(id);
      if (merge === -1 || merge === undefined || (c.loop && !c.loop.body.has(merge) && merge !== c.loop.follow)) merge = undefined;
      const one = (cond: string, x: number, rest: number) => {
        // if (cond) { x }; continuation = rest
        line(c.depth, `if (${cond}) {`);
        const sub: Ctx = { ...c, depth: c.depth + 1, stop: new Set([...c.stop, rest]) };
        if (isExit(x)) { const d = out.length; jump(x, { ...c, depth: c.depth + 1 }, undefined); if (x === fall && out.length === d) void 0; } else region(x, sub, rest);
        line(c.depth, '}');
        return next(rest, c, fall);
      };
      if (T === merge) return one(negate(t.cond), E, T);
      if (E === merge) return one(t.cond, T, E);
      if (isExit(T) && T !== fall) return one(t.cond, T, E);
      if (isExit(E) && E !== fall) return one(negate(t.cond), E, T);
      if (T === fall) return one(negate(t.cond), E, T);
      if (E === fall) return one(t.cond, T, E);
      const stop = new Set(c.stop);
      if (merge !== undefined) stop.add(merge);
      const sub: Ctx = { ...c, depth: c.depth + 1, stop };
      const f2 = merge ?? fall;
      line(c.depth, `if (${t.cond}) {`);
      region(T, sub, f2);
      const at = out.length;
      line(c.depth, '} else {');
      const n0 = out.length;
      if (done.has(E)) jump(E, sub, f2); else region(E, sub, f2);
      if (out.length === n0) out.splice(at, 1);
      // else if
      if (out[at]?.endsWith('} else {')) { const body = out.slice(at + 1); const base = IND.repeat(c.depth + 1); const real = body.filter((x) => !x.startsWith('\u0001')); if (real[0]?.startsWith(base + 'if (') && real[real.length - 1] === base + '}' && real.filter((x) => x.startsWith(base) && !x.startsWith(base + ' ') ).every((x, i) => i === 0 || /^\s*\}( else.*\{)?$/.test(x))) { out[at] = IND.repeat(c.depth) + '} else ' + real[0].trim(); const rest = body.slice(body.indexOf(real[0]) + 1).map((x) => (x.startsWith(IND) ? x.slice(IND.length) : x)); const marks = body.slice(0, body.indexOf(real[0])); out.length = at; out.push(...marks, IND.repeat(c.depth) + '} else ' + real[0].trim(), ...rest.slice(0, -1)); } }
      line(c.depth, '}');
      return merge !== undefined ? next(merge, c, fall) : undefined;
    }
    // switch
    let merge = ipd.get(id);
    if (merge === -1) merge = undefined;
    line(c.depth, `switch (${t.expr}) {`);
    const groups = new Map<number, string[]>();
    for (const k of t.cases) groups.set(k.to, [...(groups.get(k.to) ?? []), ...k.labels]);
    if (!groups.has(t.def) && t.def !== merge) groups.set(t.def, []);
    const stop = new Set([...c.stop, ...groups.keys()]);
    if (merge !== undefined) stop.add(merge);
    for (const [to, ls] of groups) {
      for (const l of ls) line(c.depth + 1, `case ${l}:`);
      if (to === t.def) line(c.depth + 1, 'default:');
      const sub: Ctx = { ...c, depth: c.depth + 2, stop: new Set([...stop].filter((x) => x !== to)), inSwitch: merge };
      const n0 = out.length;
      if (to === merge) line(c.depth + 2, 'break;');
      else if (done.has(to)) jump(to, sub, undefined);
      else region(to, sub, undefined);
      const last = out.slice(n0).filter((x) => !x.startsWith('\u0001')).pop()?.trim() ?? '';
      if (!/^(break|continue|return|throw|goto)\b/.test(last) && to !== merge) line(c.depth + 2, 'break;');
    }
    line(c.depth, '}');
    return merge !== undefined ? next(merge, c, fall) : undefined;
  };
  const next = (to: number, c: Ctx, fall: number | undefined): number | undefined => {
    if (to === fall) return undefined;
    if (done.has(to) || c.stop.has(to) || (c.loop && (to === c.loop.head || to === c.loop.follow)) || (c.inSwitch !== undefined && to === c.inSwitch)) { jump(to, c, fall); return undefined; }
    return to;
  };
  region(entry, { stop: new Set(), depth: 0 }, undefined);
  // Blocks targeted by a goto but never emitted
  for (let g = 0; g < 2000; g++) { const miss = [...labels].find((l) => !done.has(l) && blocks.has(l)); if (miss === undefined) break; region(miss, { stop: new Set(), depth: 0 }, undefined); }
  return out.flatMap((l) => { if (l[0] !== '\u0001') return [l]; const id = Number(l.slice(1)); return labels.has(id) ? [`L${id}:`] : []; }).filter((l, i, a) => !(l.trim() === 'continue;' && a[i + 1]?.trim() === '}' && /^\s*$/.test('') && false));
}
