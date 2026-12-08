// Embedded Z3 solver: expression equivalence and SMT-LIB2 scripts.
import { createRequire } from 'node:module';
import { plural } from '../util/cut.ts';

let api: Promise<any> | undefined;
async function z3(): Promise<any> { return (api ??= (async () => { const req = createRequire(import.meta.url), m = req('z3-solver'); return m.init(); })()); }
export async function solveSmt(script: string, ms: number, signal?: AbortSignal): Promise<string> {
  const { Z3 } = await z3(), cfg = Z3.mk_config();
  Z3.set_param_value(cfg, 'timeout', String(Math.max(100, ms)));
  const ctx = Z3.mk_context_rc(cfg);
  const stop = () => { try { Z3.interrupt(ctx); } catch { /* finished */ } };
  signal?.addEventListener('abort', stop, { once: true });
  try { return String(await Z3.eval_smtlib2_string(ctx, script)).trim() || '(no output)'; } finally { signal?.removeEventListener('abort', stop); Z3.del_context(ctx); Z3.del_config(cfg); }
}
/** Translates an integer C expression into an SMT term over bit vectors. */
export function toSmt(src: string, bits: number, signed: boolean, vars: Set<string>): string {
  const T = src.match(/0[xX][0-9a-fA-F]+|\d+|[A-Za-z_]\w*|<<|>>|<=|>=|==|!=|&&|\|\||[-+*\/%&|^~!<>()?:]/g) ?? [];
  if (T.join('') !== src.replace(/\s+/g, '').replace(/([0-9a-fA-F])[uUlL]+(?![\w])/g, '$1')) throw new Error(`Unreadable expression: ${src}`);
  let p = 0;
  const bv = (v: bigint) => `(_ bv${BigInt.asUintN(bits, v)} ${bits})`, bool = (s: string) => `(ite ${s} ${bv(1n)} ${bv(0n)})`, truth = (s: string) => `(not (= ${s} ${bv(0n)}))`;
  const P: Record<string, number> = { '||': 1, '&&': 2, '|': 3, '^': 4, '&': 5, '==': 6, '!=': 6, '<': 7, '>': 7, '<=': 7, '>=': 7, '<<': 8, '>>': 8, '+': 9, '-': 9, '*': 10, '/': 10, '%': 10 };
  const prim = (): string => {
    const t = T[p++];
    if (t === '(') { const e = tern(); if (T[p++] !== ')') throw new Error('Missing parenthesis.'); return e; }
    if (t === '-') return `(bvneg ${prim()})`;
    if (t === '~') return `(bvnot ${prim()})`;
    if (t === '!') return bool(`(= ${prim()} ${bv(0n)})`);
    if (t === '+') return prim();
    if (t === undefined) throw new Error('Incomplete expression.');
    if (/^\d/.test(t)) return bv(BigInt(t));
    if (/^[A-Za-z_]/.test(t)) { vars.add(t); return `|${t}|`; }
    throw new Error(`Unexpected token: ${t}`);
  };
  const bin = (min: number): string => {
    let l = prim();
    for (;;) {
      const o = T[p], q = P[o ?? ''];
      if (!q || q <= min) return l;
      p++;
      const r = bin(q), S = signed;
      l = o === '+' ? `(bvadd ${l} ${r})` : o === '-' ? `(bvsub ${l} ${r})` : o === '*' ? `(bvmul ${l} ${r})` : o === '/' ? `(${S ? 'bvsdiv' : 'bvudiv'} ${l} ${r})` : o === '%' ? `(${S ? 'bvsrem' : 'bvurem'} ${l} ${r})` : o === '&' ? `(bvand ${l} ${r})` : o === '|' ? `(bvor ${l} ${r})` : o === '^' ? `(bvxor ${l} ${r})` : o === '<<' ? `(bvshl ${l} ${r})` : o === '>>' ? `(${S ? 'bvashr' : 'bvlshr'} ${l} ${r})` : o === '==' ? bool(`(= ${l} ${r})`) : o === '!=' ? bool(`(not (= ${l} ${r}))`) : o === '&&' ? bool(`(and ${truth(l)} ${truth(r)})`) : o === '||' ? bool(`(or ${truth(l)} ${truth(r)})`) : bool(`(${S ? { '<': 'bvslt', '>': 'bvsgt', '<=': 'bvsle', '>=': 'bvsge' }[o as '<'] : { '<': 'bvult', '>': 'bvugt', '<=': 'bvule', '>=': 'bvuge' }[o as '<']} ${l} ${r})`);
    }
  };
  const tern = (): string => { const c = bin(0); if (T[p] === '?') { p++; const a = tern(); if (T[p++] !== ':') throw new Error('“:” expected.'); return `(ite ${truth(c)} ${a} ${tern()})`; } return c; };
  const r = tern();
  if (p < T.length) throw new Error(`Unexpected end near “${T[p]}”.`);
  return r;
}
export async function proveEqual(left: string, right: string, bits: number, signed: boolean, ms: number, signal?: AbortSignal): Promise<any> {
  const vars = new Set<string>(), l = toSmt(left, bits, signed, vars), r = toSmt(right, bits, signed, vars);
  const decl = [...vars].map((v) => `(declare-const |${v}| (_ BitVec ${bits}))`).join('\n');
  const out = await solveSmt(`(set-logic QF_BV)\n${decl}\n(assert (not (= ${l} ${r})))\n(check-sat)\n`, ms, signal);
  if (/^unsat/.test(out)) return { result: 'equivalent', evidence: `equal for all values on ${plural(bits, 'bit')}`, variables: [...vars] };
  if (/^sat/.test(out)) {
    const m = await solveSmt(`(set-logic QF_BV)\n${decl}\n(assert (not (= ${l} ${r})))\n(check-sat)\n(get-value (${[...vars].map((v) => `|${v}|`).join(' ')} ${l} ${r}))\n`, ms, signal);
    const vals = [...m.matchAll(/#([xb])([0-9a-fA-F]+)/g)].map((x) => (x[1] === 'x' ? '0x' + x[2].replace(/^0+(?=.)/, '') : '0x' + BigInt('0b' + x[2]).toString(16))), names = [...vars];
    return { result: 'different', counterexample: Object.fromEntries(names.map((n, i) => [n, vals[i]])), left: vals[names.length], right: vals[names.length + 1] };
  }
  return { result: 'undetermined', detail: out };
}
