// Arbre syntaxique Python et impression du code source.
import { pyRepr, pyStr, PyTuple, PySet, PyBytes, PyFloat, PyComplex, isCode, type PyCode } from './pyc.ts';

export type E = { k: string; [x: string]: any };
export type S = { k: string; line?: number; [x: string]: any };
export const name = (id: string): E => ({ k: 'name', id });
export const cst = (v: any): E => ({ k: 'const', v });
export const NONE = cst(null);

let hook: ((f: E) => string) | undefined;
export function setFuncHook(h: (f: E) => string) { hook = h; }
const P = { lambda: 1, tern: 2, or: 3, and: 4, not: 5, cmp: 6, bor: 7, xor: 8, band: 9, sh: 10, add: 11, mul: 12, un: 13, pow: 14, await: 15, post: 16, atom: 17 };
const BP: Record<string, number> = { '+': P.add, '-': P.add, '*': P.mul, '@': P.mul, '/': P.mul, '//': P.mul, '%': P.mul, '**': P.pow, '<<': P.sh, '>>': P.sh, '&': P.band, '|': P.bor, '^': P.xor };
export function ex(e: E, p = 0): string { const [s, q] = raw(e); return q < p ? `(${s})` : s; }
function raw(e: E): [string, number] {
  switch (e.k) {
    case 'const': { const v = e.v; if (isCode(v)) return [`<code ${v.name}>`, P.atom]; const s = pyRepr(v); return [s, (typeof v === 'number' || typeof v === 'bigint') && v < 0 ? P.un : v instanceof PyFloat && (v.v < 0 || Object.is(v.v, -0)) ? P.un : P.atom]; }
    case 'name': return [e.id, P.atom];
    case 'attr': { const o = ex(e.o, P.post); return [`${/^-?\d+$/.test(o) ? `(${o})` : o}.${e.n}`, P.post]; }
    case 'sub': return [`${ex(e.o, P.post)}[${sub(e.i)}]`, P.post];
    case 'slice': return [`slice(${ex(e.a)}, ${ex(e.b)}${e.c ? `, ${ex(e.c)}` : ''})`, P.post];
    case 'call': return [`${ex(e.f, P.post)}(${args(e.args)})`, P.post];
    case 'bin': { const op = e.op.endsWith('=') ? e.op.slice(0, -1) : e.op, p = BP[op] ?? P.add; return op === '**' ? [`${ex(e.l, p + 1)} ** ${ex(e.r, P.un)}`, p] : [`${ex(e.l, p)} ${op} ${ex(e.r, p + 1)}`, p]; }
    case 'un': return e.op === 'not' ? [`not ${ex(e.e, P.not)}`, P.not] : [`${e.op}${ex(e.e, P.un)}`, P.un];
    case 'cmp': return [[ex(e.l, P.cmp + 1), ...e.ops.map((o: string, i: number) => `${o} ${ex(e.rs[i], P.cmp + 1)}`)].join(' '), P.cmp];
    case 'bool': { const p = e.op === 'and' ? P.and : P.or; return [`${ex(e.l, p)} ${e.op} ${ex(e.r, p + (e.r.k === 'bool' && e.r.op === e.op ? 0 : 1))}`, p]; }
    case 'tern': return [`${ex(e.a, P.tern + 1)} if ${ex(e.c, P.tern + 1)} else ${ex(e.b, P.tern)}`, P.tern];
    case 'tuple': return [e.items.length === 1 ? `(${ex(e.items[0], P.tern)},)` : `(${e.items.map((x: E) => ex(x, P.tern)).join(', ')})`, P.atom];
    case 'list': return [`[${e.items.map((x: E) => ex(x, P.tern)).join(', ')}]`, P.atom];
    case 'set': return [e.items.length ? `{${e.items.map((x: E) => ex(x, P.tern)).join(', ')}}` : 'set()', P.atom];
    case 'dict': return [`{${e.items.map(([k, v]: [E | null, E]) => (k ? `${ex(k, P.tern)}: ${ex(v, P.tern)}` : `**${ex(v, P.bor)}`)).join(', ')}}`, P.atom];
    case 'star': return [`${'*'.repeat(e.n)}${ex(e.e, P.bor)}`, P.lambda];
    case 'lambda': return [`lambda${e.params ? ' ' + e.params : ''}: ${ex(e.body, P.tern)}`, P.lambda];
    case 'comp': { const g = e.gens.map((x: any) => `${x.async ? ' async' : ''} for ${target(x.t)} in ${ex(x.it, P.tern + 1)}${x.ifs.map((c: E) => ` if ${ex(c, P.tern + 1)}`).join('')}`).join(''); const b = e.kind === 'dict' ? `${ex(e.key, P.tern)}: ${ex(e.elt, P.tern)}` : ex(e.elt, P.tern); return [e.kind === 'list' ? `[${b}${g}]` : e.kind === 'gen' ? `(${b}${g})` : `{${b}${g}}`, P.atom]; }
    case 'fstr': return [fstr(e.parts, e.t), P.atom];
    case 'fval': return [fstr([e]), P.atom];
    case 'yield': return [`yield${e.from ? ' from' : ''}${e.e ? ' ' + (e.e.k === 'tuple' && e.e.items.length > 1 ? ex(e.e).slice(1, -1) : ex(e.e, P.tern)) : ''}`, 0];
    case 'await': return [`await ${ex(e.e, P.post)}`, P.await];
    case 'walrus': return [`${ex(e.t)} := ${ex(e.v, P.tern)}`, 0];
    case 'iter': return raw(e.e);
    case 'import': return [`__import__(${JSON.stringify(e.mod)})`, P.post];
    case 'impfrom': return raw({ k: 'attr', o: e.m, n: e.n });
    case 'func': return [hook ? hook(e) : `<fonction ${e.code.name}>`, P.lambda];
    case 'class': return [`<classe ${e.name}>`, P.atom];
    case 'exc': return ['__exc__', P.atom];
    case 'excmatch': return [`isinstance(__exc__, ${ex(e.t)})`, P.post];
    case 'complist': return [`__liste${e.id}__`, P.atom];
    case 'tmp': return [e.id, P.atom];
    case 'raw': return [e.s, P.post];
    case 'upitem': return [`${ex(e.u.src, P.post)}[${e.i}]`, P.post];
    case 'null': case 'self': case 'withexit': case 'withres': case 'saved': case 'foritem': return [`__${e.k}__`, P.atom];
  }
  return [`<${e.k}>`, P.atom];
}
const sub = (i: E): string => (i.k === 'slice' ? slice(i) : i.k === 'tuple' && i.items.length > 1 ? i.items.map((x: E) => (x.k === 'slice' ? slice(x) : ex(x, P.tern))).join(', ') : i.k === 'const' && i.v instanceof PyTuple && i.v.v.length > 1 ? pyRepr(i.v).slice(1, -1) : ex(i, P.tern));
const isNone = (e: E | undefined) => !e || (e.k === 'const' && e.v === null);
const slice = (s: E) => `${isNone(s.a) ? '' : ex(s.a, P.tern)}:${isNone(s.b) ? '' : ex(s.b, P.tern)}${isNone(s.c) ? '' : `:${ex(s.c, P.tern)}`}`;
export function args(l: any[]): string { if (l.length === 1 && l[0].e.k === 'comp' && l[0].e.kind === 'gen' && !l[0].kw && !l[0].star) return ex(l[0].e).slice(1, -1); return l.map((a) => (a.star ? `${'*'.repeat(a.star)}${ex(a.e, P.bor)}` : a.kw ? `${a.kw}=${ex(a.e, P.tern)}` : ex(a.e, P.tern))).join(', '); }
export function target(t: E): string { if (t.k === 'tuple' && t.items.length) return t.items.length === 1 ? `${tgt(t.items[0])},` : t.items.map(tgt).join(', '); return tgt(t); }
const tgt = (t: E): string => (t.k === 'tuple' ? `(${target(t)})` : t.k === 'star' ? `*${tgt(t.e)}` : ex(t));
function fstr(parts: E[], t = false): string {
  let body = '';
  const flat = (e: E): E[] => (e.k === 'fstr' ? e.parts.flatMap(flat) : [e]);
  const list = parts.flatMap(flat);
  const lit = (s: string) => pyStr(s).slice(1, -1).replace(/\\'/g, "'").replace(/([{}])/g, '$1$1');
  for (const x of list) {
    if (x.k === 'const' && typeof x.v === 'string') { let s = lit(x.v); if (pyStr(x.v)[0] === '"') s = s.replace(/"/g, '"'); body += s; continue; }
    if (x.k === 'fval') { let e = ex(x.e, P.tern); if (e.startsWith('{')) e = ` ${e}`; if (x.e.k === 'lambda' || x.e.k === 'walrus') e = `(${e})`; body += `{${e}${x.conv ? '!' + x.conv : ''}${x.spec ? ':' + (x.spec.k === 'const' ? lit(String(x.spec.v)) : x.spec.k === 'fstr' ? fstr(x.spec.parts).slice(2, -1) : `{${ex(x.spec)}}`) : ''}}`; continue; }
    body += `{${ex(x, P.tern)}}`;
  }
  // Choix des guillemets : les expressions internes peuvent en contenir
  const q = !body.includes("'") ? "'" : !body.includes('"') ? '"' : !body.includes("'''") ? "'''" : '"""';
  if (q.length === 1) return `${t ? 't' : 'f'}${q}${body}${q}`;
  return `${t ? 't' : 'f'}${q}${body}${q}`;
}
export interface Fmt { fn: (f: E, deco: E[], ind: string, nm?: string) => string[]; cls: (c: E, deco: E[], ind: string) => string[] }
export function stmts(l: S[], ind: string, o: Fmt): string[] {
  const out: string[] = [], I2 = ind + '    ';
  const block = (b: S[]): string[] => { const r = stmts(b, I2, o); return r.length ? r : [`${I2}pass`]; };
  for (const s of l) {
    switch (s.k) {
      case 'expr': out.push(`${ind}${s.e.k === 'const' && typeof s.e.v === 'string' && s.doc ? doc(s.e.v, ind) : ex(s.e)}`); break;
      case 'doc': out.push(`${ind}${doc(s.v, ind)}`); break;
      case 'assign': { const d = decorated(s.v); if (d && s.targets.length === 1 && s.targets[0].k === 'name' && (d.f.k === 'class' || d.f.code.name === s.targets[0].id || d.f.code.name === s.targets[0].id.replace(/^_\w+?(?=__)/, '')) && !(d.f.k === 'func' && d.f.code.name === '<lambda>')) { out.push(...(out.length && !out[out.length - 1].trim().startsWith('@') && ind === '' ? [''] : []), ...(d.f.k === 'class' ? o.cls(d.f, d.deco, ind) : o.fn(d.f, d.deco, ind, s.targets[0].id))); break; } const v = s.v.k === 'tuple' && s.v.items.length > 1 && !s.v.items.some((x: E) => x.k === 'walrus') ? ex(s.v).slice(1, -1) : s.v.k === 'yield' ? raw(s.v)[0] : ex(s.v, s.v.k === 'walrus' ? 1 : 0); out.push(`${ind}${s.targets.map(target).join(' = ')} = ${v}`); break; }
      case 'aug': out.push(`${ind}${ex(s.t)} ${s.op} ${s.v.k === 'yield' ? raw(s.v)[0] : ex(s.v)}`); break;
      case 'ann': out.push(`${ind}${s.paren ? `(${ex(s.t)})` : ex(s.t)}: ${ex(s.a)}${s.v ? ` = ${ex(s.v)}` : ''}`); break;
      case 'del': out.push(`${ind}del ${s.t.map((x: E) => ex(x)).join(', ')}`); break;
      case 'ret': out.push(`${ind}return${s.e && !(s.e.k === 'const' && s.e.v === null && s.bare) ? ' ' + (s.e.k === 'tuple' && s.e.items.length > 1 && !s.e.items.some((x: E) => x.k === 'star') ? ex(s.e).slice(1, -1) : ex(s.e, s.e.k === 'walrus' ? 1 : 0)) : ''}`); break;
      case 'raise': out.push(`${ind}raise${s.e ? ' ' + ex(s.e) : ''}${s.c ? ' from ' + ex(s.c) : ''}`); break;
      case 'assert': out.push(`${ind}assert ${ex(s.c)}${s.m ? ', ' + ex(s.m) : ''}`); break;
      case 'import': out.push(`${ind}import ${s.mod}${s.as ? ' as ' + s.as : ''}`); break;
      case 'from': out.push(`${ind}from ${'.'.repeat(s.level ?? 0)}${s.mod} import ${s.names.map(([n, a]: [string, string]) => (a && a !== n ? `${n} as ${a}` : n)).join(', ')}`); break;
      case 'global': out.push(`${ind}global ${s.names.join(', ')}`); break;
      case 'nonlocal': out.push(`${ind}nonlocal ${s.names.join(', ')}`); break;
      case 'pass': case 'break': case 'continue': out.push(ind + s.k); break;
      case 'if': {
        let cur = s, kw = 'if';
        for (;;) { out.push(`${ind}${kw} ${ex(cur.c)}:`, ...block(cur.a)); if (cur.b.length === 1 && cur.b[0].k === 'if') { cur = cur.b[0]; kw = 'elif'; continue; } if (cur.b.length) out.push(`${ind}else:`, ...block(cur.b)); break; }
        break;
      }
      case 'while': out.push(`${ind}while ${ex(s.c)}:`, ...block(s.body)); if (s.else?.length) out.push(`${ind}else:`, ...block(s.else)); break;
      case 'for': out.push(`${ind}${s.async ? 'async ' : ''}for ${target(s.t)} in ${s.it.k === 'tuple' && s.it.items.length > 1 ? ex(s.it).slice(1, -1) : ex(s.it)}:`, ...block(s.body)); if (s.else?.length) out.push(`${ind}else:`, ...block(s.else)); break;
      case 'try': out.push(`${ind}try:`, ...block(s.body)); for (const h of s.handlers) out.push(`${ind}except${h.group ? '*' : ''}${h.t ? ` ${ex(h.t)}${h.name ? ` as ${h.name}` : ''}` : ''}:`, ...block(h.body)); if (s.else?.length) out.push(`${ind}else:`, ...block(s.else)); if (s.fin) out.push(`${ind}finally:`, ...block(s.fin)); break;
      case 'with': out.push(`${ind}${s.async ? 'async ' : ''}with ${s.items.map((x: any) => `${ex(x.e, x.as ? 1 : 0)}${x.as ? ` as ${x.as.k === 'tuple' ? `(${target(x.as)})` : target(x.as)}` : ''}`).join(', ')}:`, ...block(s.body)); break;
      case 'append': out.push(`${ind}${s.kind === 'map' ? `__liste${s.id}__[${ex(s.key)}] = ${ex(s.e)}` : `__liste${s.id}__.${s.kind === 'set' ? 'add' : 'append'}(${ex(s.e)})`}`); break;
      case 'comment': out.push(`${ind}# ${s.text}`); break;
      case 'withexit': break;
      default: out.push(`${ind}# ${s.k}`);
    }
  }
  return out;
}
function decorated(v: E): { f: E; deco: E[] } | null { const deco: E[] = []; let x = v; for (;;) { if (x.k === 'func' || x.k === 'class') return { f: x, deco }; if (x.k === 'call' && x.args.length === 1 && !x.args[0].star && !x.args[0].kw && x.decoCall !== false) { deco.push(x.f); x = x.args[0].e; continue; } return null; } }
export function doc(v: string, ind: string): string { if (v.includes('\n')) { const s = v.replace(/\\/g, '\\\\').replace(/"""/g, '\\"\\"\\"'); void ind; return `"""${s}${s.endsWith('"') ? '\\' : ''}"""`.replace(/"\\"""$/, '\\""""'); } const s = v.replace(/\\/g, '\\\\').replace(/"""/g, '\\"\\"\\"').replace(/[\x00-\x08\x0b-\x1f]/g, (c) => '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0')).replace(/\t/g, '\\t').replace(/\r/g, '\\r'); return s.endsWith('"') ? pyStr(v) : `"""${s}"""`; }
/** Constante composée → expression. */
export function constExpr(v: any): E { if (v instanceof PyTuple) return { k: 'const', v }; return { k: 'const', v }; }
export const isPure = (e: E): boolean => { switch (e.k) { case 'const': case 'name': case 'tmp': case 'null': case 'self': case 'saved': case 'iter': return true; case 'tuple': case 'list': return e.items.every(isPure); case 'un': return isPure(e.e); } return false; };
export type { PyCode };
export { PyTuple, PySet, PyBytes, PyComplex };
