// Traduction de l'arbre pseudo-C en Rust : types, structures déduites, idiomes (panique, bornes,
// &str, formatage, atomiques, allocation), suppression des goto, match, boucles étiquetées.
import { mapExpr, walkExpr, walkStmts, subs, exprsOf, type CFunc, type Expr, type Stmt, type Decl } from './cparse.ts';
import { resolve, untangle, mapSub, ends, isTrue, has } from './control.ts';

export interface RustCtx {
  /** Position de panique à une adresse. */
  loc(a: number): { file: string; line: number; col: number } | undefined;
  /** Texte d'une tranche (pointeur, longueur). */
  str(a: number, len: number): string | null;
  /** Tableau de morceaux de format. */
  pieces(a: number): string[] | null;
  fnName(n: string): string;
  noreturn(n: string): boolean;
  /** Signale le rôle probable d'une fonction interne (alloc, dealloc, memcpy…). */
  learn?(n: string, role: string): void;
  role?(n: string): string | undefined;
  name: string; module: string; doc: string[]; ptr: number;
}

const TY: Record<string, string> = { void: '()', bool: 'bool', char: 'u8', schar: 'i8', uchar: 'u8', byte: 'u8', undefined: 'u8', undefined1: 'u8', short: 'i16', ushort: 'u16', undefined2: 'u16', int: 'i32', uint: 'u32', undefined4: 'u32', long: 'i64', ulong: 'u64', longlong: 'i64', ulonglong: 'u64', undefined8: 'u64', int128: 'i128', uint128: 'u128', float: 'f32', double: 'f64', float10: 'f80', wchar_t: 'u16', char16_t: 'u16', char32_t: 'u32', code: 'fn()', size_t: 'usize' };
const SZ: Record<string, number> = { bool: 1, u8: 1, i8: 1, u16: 2, i16: 2, u32: 4, i32: 4, f32: 4, u64: 8, i64: 8, f64: 8, usize: 8, u128: 16, i128: 16 };
/** Entiers de taille inhabituelle du décompilateur (unkuint7, int3, undefined6…) : l'entier Rust immédiatement supérieur. */
function oddInt(n: string): string | undefined {
  const k = n.match(/^(?:unk)?(u?)int(\d+)$|^undefined(\d+)$/);
  if (!k) return undefined;
  const bytes = Number(k[2] ?? k[3]);
  if (!bytes || bytes > 16) return undefined;
  return `${k[3] !== undefined || k[1] === 'u' ? 'u' : 'i'}${bytes <= 1 ? 8 : bytes <= 2 ? 16 : bytes <= 4 ? 32 : bytes <= 8 ? 64 : 128}`;
}
function rty(t: string, dims: string[] = []): string {
  const m = t.trim().match(/^(?:struct |union |enum )?([\w$]+)\s*(\**)/);
  let r = m ? TY[m[1]] ?? oddInt(m[1]) ?? m[1] : 'u64';
  const stars = m?.[2].length ?? 0;
  for (let i = 0; i < stars; i++) r = r === '()' ? '*mut u8' : r === 'fn()' ? 'fn()' : `*mut ${r}`;
  if (r === 'fn()' && stars > 1) r = '*mut fn()';
  for (const d of dims.slice().reverse()) r = `[${r}; ${Number(d) || d}]`;
  return r;
}
const num = (e: Expr): number | null => (e.k === 'num' ? Number(e.v) : e.k === 'cast' ? num(e.e) : e.k === 'un' && e.op === '-' ? (num(e.e) === null ? null : -num(e.e)!) : null);
/** Adresse portée par une expression (symboles R_xxx, constantes). */
export function addrOf(e: Expr): number | null {
  if (e.k === 'cast') return addrOf(e.e);
  if (e.k === 'un' && e.op === '&') return addrOf(e.e);
  if (e.k === 'id') { const m = e.n.match(/^(?:R|LOC|FMT|g)_([0-9a-f]{4,16})$/); return m ? parseInt(m[1], 16) : null; }
  if (e.k === 'num') { const v = Number(e.v); return v > 0xffff ? v : null; }
  return null;
}
const strip = (e: Expr): Expr => (e.k === 'cast' ? strip(e.e) : e);
const same = (a: Expr, b: Expr): boolean => JSON.stringify(a) === JSON.stringify(b);
const NEGOP: Record<string, string> = { '==': '!=', '!=': '==', '<': '>=', '>=': '<', '>': '<=', '<=': '>' };
function neg(e: Expr): Expr {
  if (e.k === 'un' && e.op === '!') return e.e;
  if (e.k === 'bin' && NEGOP[e.op]) return { ...e, op: NEGOP[e.op] };
  if (e.k === 'bin' && (e.op === '&&' || e.op === '||')) return { k: 'bin', op: e.op === '&&' ? '||' : '&&', l: neg(e.l), r: neg(e.r) };
  return { k: 'un', op: '!', e };
}

export interface Emitted { code: string; /** Numéros d'appels du pseudo-C absents du Rust produit. */ missing: number[]; gotos: number }
/**
 * Produit le Rust et vérifie que chaque appel du pseudo-C a bien été émis.
 * Si une réécriture d'idiome en perd un, on recommence sans idiomes.
 */
export function emitRust(fn: CFunc, c: RustCtx): Emitted {
  const go = (plain: boolean): Emitted => {
    const E = new Emitter(fn, c, plain);
    const code = E.run();
    const missing: number[] = [];
    for (let i = 1; i <= fn.calls; i++) if (!E.seen.has(i)) missing.push(i);
    return { code, missing, gotos: E.unresolved };
  };
  const a = go(false);
  if (!a.missing.length) return a;
  const b = go(true);
  return b.missing.length < a.missing.length ? b : a;
}

class Emitter {
  /** Numéros des appels réellement écrits. */
  seen = new Set<number>();
  plain: boolean;
  fn: CFunc; c: RustCtx; names = new Map<string, string>(); types = new Map<string, string>(); structs = new Map<string, Map<number, string>>(); sw = 0; header: string[] = []; unresolved = 0;
  constructor(fn: CFunc, c: RustCtx, plain = false) { this.fn = fn; this.c = c; this.plain = plain; }
  /** Marque comme traités tous les appels contenus dans une expression absorbée par un idiome. */
  absorb(e: Expr) { walkExpr(e, (x) => { if (x.k === 'call' && x.id) this.seen.add(x.id); }); }

  run(): string {
    const { fn } = this;
    this.rename();
    let body = fn.body;
    if (this.c.learn) this.learn(body);
    body = resolve(this.idioms(body));
    const u = untangle(body);
    body = u.body;
    this.unresolved = u.left;
    this.collectStructs(body);
    const lines = this.block(body, 1);
    const used = new Set<string>();
    const text = lines.join('\n');
    for (const n of text.match(/[A-Za-z_]\w*/g) ?? []) used.add(n);
    const decls = fn.decls.filter((d) => used.has(this.names.get(d.name) ?? d.name) && !fn.params.some((p) => p.name === d.name)).map((d) => `    let mut ${this.names.get(d.name) ?? d.name}: ${this.vtype(d)};`);
    const params = fn.params.map((p) => `${this.names.get(p.name) ?? p.name}: ${this.vtype(p)}`).join(', ');
    const ret = rty(fn.ret);
    const out: string[] = [];
    for (const d of this.c.doc) out.push(`/// ${d}`);
    for (const [v, f] of this.structs) {
      if (f.size < 2) continue;
      out.push(`/// Agencement déduit des accès à \`${v}\`.`, '#[repr(C)]', `struct ${cap(v)} {`);
      let at = 0;
      for (const [o, t] of [...f].sort((a, b) => a[0] - b[0])) { if (o > at) out.push(`    _pad_${at.toString(16)}: [u8; ${o - at}],`); out.push(`    f_${o.toString(16)}: ${t},`); at = o + (SZ[t] ?? (t.startsWith('*') || t === 'fn()' ? this.c.ptr : 8)); }
      out.push('}');
    }
    const never = body.length > 0 && !hasReturn(body) && this.c.noreturn(fn.name);
    for (const g of u.flags) decls.push(`    let mut ${g} = false;`);
    out.push(`unsafe fn ${this.c.name}(${params})${never ? ' -> !' : ret === '()' ? '' : ` -> ${ret}`} {`, ...decls, ...(decls.length ? [''] : []), ...lines);
    // Retour final inutile
    if (out[out.length - 1] === '    return;') out.pop();
    else { const m = out[out.length - 1]?.match(/^    return (.+);$/); if (m) out[out.length - 1] = `    ${m[1]}`; }
    out.push('}');
    if (this.unresolved) out.unshift(`// ${this.unresolved} saut(s) non structurable(s) laissé(s) sous forme goto!(…) : ce code ne compile pas tel quel.`);
    return out.join('\n');
  }

  vtype(d: Decl): string {
    const n = this.names.get(d.name) ?? d.name, t = rty(d.type, d.dims);
    if (this.structs.has(n) && (this.structs.get(n)!.size >= 2)) return t.startsWith('*mut *') ? t : `*mut ${cap(n)}`;
    return t;
  }
  rename() {
    const used = new Set<string>();
    const put = (o: string, n: string) => { let k = n, i = 2; while (used.has(k)) k = `${n}_${i++}`; used.add(k); this.names.set(o, k); };
    for (const p of this.fn.params) { const m = p.name.match(/^param_(\d+)$/); put(p.name, m ? `arg${m[1]}` : snake(p.name)); }
    for (const d of this.fn.decls) {
      if (this.names.has(d.name)) continue;
      let m: RegExpMatchArray | null;
      if ((m = d.name.match(/^[a-z]*Var(\d+)$/))) put(d.name, `v${m[1]}`);
      else if ((m = d.name.match(/^[a-z]*Stack(?:X|Y)?_([0-9a-f]+)$/))) put(d.name, `stk_${m[1]}`);
      else if ((m = d.name.match(/^(?:local|[a-z]+)_([0-9a-f]+)$/)) && /^local/.test(d.name)) put(d.name, `loc_${m[1]}`);
      else put(d.name, snake(d.name));
      this.types.set(d.name, rty(d.type, d.dims));
    }
    for (const p of this.fn.params) this.types.set(p.name, rty(p.type, p.dims));
  }

  // ---------- Idiomes ----------
  panicOf(e: Expr): { text: string; loc: string } | null {
    if (this.plain || e.k !== 'call' || !e.a.length) return null;
    const r = this.panicText(e);
    // Un argument non repris dans le message contient peut-être un appel : on refuse alors l'idiome.
    if (r) { let inner = false; for (const a of e.a) walkExpr(a, (x) => { if (x.k === 'call' || x.k === 'asg') inner = true; }); if (inner) return null; if (e.id) this.seen.add(e.id); }
    return r;
  }
  panicText(e: Extract<Expr, { k: 'call' }>): { text: string; loc: string } | null {
    const last = addrOf(e.a[e.a.length - 1]);
    const l = last !== null ? this.c.loc(last) : undefined;
    const callee = e.f.k === 'id' ? this.c.fnName(e.f.n) : '';
    const at = l ? `${l.file.replace(/\\/g, '/')}:${l.line}:${l.col}` : '';
    const lit = (i: number): string | null => { const a = addrOf(e.a[i]), n = e.a[i + 1] ? num(e.a[i + 1]) : null; return a !== null && n !== null ? this.c.str(a, n) : null; };
    const K = callee.replace(/::<.*$/, '');
    if (/panic_const::panic_const_|panic_const_/.test(K)) return { text: `panic!("${K.split('panic_const_')[1].replace(/_/g, ' ')}")`, loc: at };
    if (/panic_bounds_check$/.test(K)) return { text: `panic!("index out of bounds: the len is {} but the index is {}", ${this.x(e.a[1])}, ${this.x(e.a[0])})`, loc: at };
    if (/option::unwrap_failed$/.test(K)) return { text: 'panic!("called `Option::unwrap()` on a `None` value")', loc: at };
    if (/option::expect_failed$/.test(K)) return { text: `panic!(${JSON.stringify(lit(0) ?? '?')})`, loc: at };
    if (/result::unwrap_failed$/.test(K)) return { text: `panic!("{}: {:?}", ${JSON.stringify(lit(0) ?? '?')}, ${this.x(e.a[2] ?? e.a[0])})`, loc: at };
    if (/slice_(start|end)_index_len_fail|slice_index_order_fail|slice_(start|end)_index_overflow_fail/.test(K)) return { text: `panic!("range out of bounds", ${e.a.slice(0, 2).map((q) => this.x(q)).join(', ')})`, loc: at };
    if (/panicking::panic_fmt$/.test(K)) return { text: `panic!(/* format : ${this.x(e.a[0])} */)`, loc: at };
    if (/panicking::panic(_str|_nounwind)?$/.test(K)) return { text: `panic!(${JSON.stringify(lit(0) ?? '?')})`, loc: at };
    if (!l || !(e.f.k === 'id' && this.c.noreturn(e.f.n))) return null;
    // Binaire sans symboles : on classe d'après les arguments
    const n = e.a.length, s = n >= 3 ? lit(0) : null;
    if (n === 1) return { text: 'panic!("called `Option::unwrap()` on a `None` value")', loc: at };
    if (n === 2) return { text: `panic!(/* format : ${this.x(e.a[0])} */)`, loc: at };
    if (n === 3 && s !== null) return { text: `panic!(${JSON.stringify(s)})`, loc: at };
    if (n === 3) return { text: `panic!("index out of bounds: the len is {} but the index is {}", ${this.x(e.a[1])}, ${this.x(e.a[0])})`, loc: at };
    if (n >= 5 && s !== null) return { text: `panic!("{}: {:?}", ${JSON.stringify(s)}, ${this.x(e.a[2])})`, loc: at };
    return { text: `panic!(${s !== null ? JSON.stringify(s) : `/* ${callee} */`})`, loc: at };
  }
  /** Reconnaît les rôles des fonctions internes d'après leur usage. */
  learn(l: Stmt[]) {
    const call = (s: Stmt | undefined): { f: string; a: Expr[]; l: Expr | null } | null => {
      if (!s || s.k !== 'expr') return null;
      const e = s.e.k === 'asg' ? strip(s.e.r) : s.e;
      return e.k === 'call' && e.f.k === 'id' ? { f: e.f.n, a: e.a, l: s.e.k === 'asg' ? s.e.l : null } : null;
    };
    const pow2 = (e: Expr | undefined) => { const n = e ? num(e) : null; return n !== null && n > 0 && n <= 4096 && (n & (n - 1)) === 0; };
    const real = l.filter((s) => s.k !== 'note');
    const allocs: { v: Expr; size: Expr }[] = [];
    for (let i = 0; i < real.length; i++) {
      const c = call(real[i]), nx = real[i + 1];
      if (c && c.l && c.a.length === 2 && pow2(c.a[1]) && nx?.k === 'if') {
        const z = nx.c, g = call(nx.t.filter((s) => s.k !== 'note')[0]);
        if (z.k === 'bin' && z.op === '==' && num(z.r) === 0 && same(strip(z.l), strip(c.l)) && g && this.c.noreturn(g.f) && g.a.length >= 2 && num(g.a[0]) === num(c.a[1]) && same(strip(g.a[1]), strip(c.a[0]))) { this.c.learn?.(c.f, '__rust_alloc'); this.c.learn?.(g.f, 'handle_alloc_error'); }
      }
      if (c?.l && this.c.role?.(c.f) === '__rust_alloc') allocs.push({ v: c.l, size: c.a[0] });
      if (c && c.a.length === 3 && allocs.some((a) => same(strip(a.v), strip(c.a[0])) && same(strip(a.size), strip(c.a[2])))) this.c.learn?.(c.f, 'memcpy');
      const s = real[i];
      if (s.k === 'if' && !s.e && s.c.k === 'bin' && s.c.op === '!=' && num(s.c.r) === 0) {
        const body = s.t.filter((q) => q.k !== 'note'), d = body.length === 1 ? call(body[0]) : null;
        if (d && !d.l && d.a.length === 3 && pow2(d.a[2])) { let hit = false; const key = strip(s.c.l); walkExpr(d.a[1], (x) => { if (same(strip(x), key)) hit = true; }); if (hit) this.c.learn?.(d.f, '__rust_dealloc'); }
      }
      for (const b of subs(s)) this.learn(b);
    }
  }
  /** Transformations sur les listes d'instructions. */
  idioms(l: Stmt[]): Stmt[] {
    l = l.filter((s) => !(s.k === 'note' && /Subroutine does not return|^$/.test(s.t)));
    const out: Stmt[] = [];
    for (let i = 0; i < l.length; i++) {
      let s = l[i];
      // Opérations atomiques : LOCK(); v = *p; *p = *p + n; UNLOCK();
      if (isCall(s, 'LOCK') && !this.plain) {
        const end = l.findIndex((q, k) => k > i && isCall(q, 'UNLOCK'));
        if (end > 0 && end - i <= 6) { const a = this.atomic(l.slice(i + 1, end)); if (a) { this.absorb((s as any).e); this.absorb((l[end] as any).e); out.push(...a); i = end; continue; } }
      }
      if (isCall(s, 'LOCK') || isCall(s, 'UNLOCK')) { this.absorb((s as any).e); out.push({ k: 'note', t: s.k === 'expr' && isCall(s, 'LOCK') ? 'début atomique' : 'fin atomique' }); continue; }
      s = mapSub(s, (b) => this.idioms(b));
      // if (cond) { panique } → assert!
      if (s.k === 'if') {
        const only = (b: Stmt[]) => { const r = b.filter((q) => q.k !== 'note'); return r.length === 1 && r[0].k === 'expr' ? this.panicOf(r[0].e) : null; };
        const p = !s.e ? only(s.t) : null;
        if (p) { out.push({ k: 'expr', e: { k: 'id', n: `\u0000assert!(${this.x(neg(s.c))}, ${p.text.replace(/^panic!\(|\)$/g, '')})\u0000${p.loc}` } }); continue; }
        if (s.e) { const pt = only(s.t), pe = only(s.e); if (pt) { out.push({ k: 'expr', e: { k: 'id', n: `\u0000assert!(${this.x(neg(s.c))}, ${pt.text.replace(/^panic!\(|\)$/g, '')})\u0000${pt.loc}` } }, ...s.e); continue; } if (pe) { out.push({ k: 'expr', e: { k: 'id', n: `\u0000assert!(${this.x(s.c)}, ${pe.text.replace(/^panic!\(|\)$/g, '')})\u0000${pe.loc}` } }, ...s.t); continue; } }
      }
      if (s.k === 'expr') {
        const p = this.panicOf(s.e);
        if (p) { out.push({ k: 'expr', e: { k: 'id', n: `\u0000${p.text}\u0000${p.loc}` } }); continue; }
      }
      out.push(this.mapEx(s, (e) => this.rewrite(e)));
    }
    return out;
  }
  atomic(l: Stmt[]): Stmt[] | null {
    const asg = l.filter((s): s is Extract<Stmt, { k: 'expr' }> => s.k === 'expr' && s.e.k === 'asg');
    if (asg.length !== l.filter((s) => s.k !== 'note').length) return null;
    const store = asg.find((s) => (s.e as any).l.k === 'un' && (s.e as any).l.op === '*' || (s.e as any).l.k === 'idx')?.e as any;
    if (!store) return null;
    const load = asg.find((s) => s.e !== store && same((s.e as any).r, store.l))?.e as any;
    const r = store.r as Expr, ptr: Expr = store.l.k === 'un' ? store.l.e : { k: 'un', op: '&', e: store.l };
    let call: string | null = null, arg: Expr | null = null;
    if (r.k === 'bin' && same(r.l, store.l)) { const M: Record<string, string> = { '+': 'fetch_add', '-': 'fetch_sub', '&': 'fetch_and', '|': 'fetch_or', '^': 'fetch_xor' }; call = M[r.op] ?? null; arg = r.r; const n = num(r.r); if (call === 'fetch_add' && n !== null && n < 0) { call = 'fetch_sub'; arg = { k: 'num', v: String(-n) }; } }
    else if (load) { call = 'swap'; arg = r; } else { call = 'store'; arg = r; }
    if (!call || !arg) return null;
    const e: Expr = { k: 'call', f: { k: 'id', n: `atomic_${call}` }, a: [ptr, arg] };
    return [{ k: 'expr', e: load ? { k: 'asg', op: '=', l: load.l, r: e } : e }];
  }
  /** Réécritures d'expressions. */
  rewrite(e: Expr): Expr {
    return mapExpr(e, (x) => {
      if (x.k === 'call') {
        // (pointeur, longueur) → littéral &str
        const a: Expr[] = [];
        for (let i = 0; i < x.a.length; i++) {
          const ad = addrOf(x.a[i]), n = x.a[i + 1] ? num(x.a[i + 1]) : null;
          if (ad !== null && n !== null && n > 0 && n < 4096 && strip(x.a[i]).k !== 'num') { const s = this.c.str(ad, n); if (s !== null && s.length >= 1) { a.push({ k: 'str', v: JSON.stringify(s) }); i++; continue; } }
          a.push(x.a[i]);
        }
        return { ...x, a };
      }
      return x;
    });
  }
  mapEx(s: Stmt, f: (e: Expr) => Expr): Stmt {
    switch (s.k) { case 'expr': return { ...s, e: f(s.e) }; case 'if': case 'while': case 'do': return { ...s, c: f(s.c) }; case 'for': return { ...s, i: s.i && f(s.i), c: s.c && f(s.c), s: s.s && f(s.s) }; case 'switch': return { ...s, e: f(s.e) }; case 'return': return { ...s, e: s.e && f(s.e) }; default: return s; }
  }

  // ---------- Structures déduites ----------
  baseOff(e: Expr): { v: string; off: number } | null {
    const s = strip(e);
    if (s.k === 'id' && this.types.has(s.n)) return { v: s.n, off: 0 };
    if (s.k === 'bin' && (s.op === '+' || s.op === '-')) {
      const b = strip(s.l), n = num(s.r);
      if (n !== null && b.k === 'id' && this.types.has(b.n)) { const t = this.types.get(b.n)!; const scale = s.l.k === 'cast' ? castScale(s.l.t) : t.startsWith('*mut ') ? SZ[t.slice(5)] ?? (t.startsWith('*mut *') ? this.c.ptr : 1) : 1; return { v: b.n, off: (s.op === '-' ? -n : n) * scale }; }
    }
    return null;
  }
  access(e: Expr): { v: string; off: number; t: string } | null {
    if (e.k === 'un' && e.op === '*') {
      const c = e.e;
      const t = c.k === 'cast' ? rty(c.t) : c.k === 'id' ? this.types.get(c.n) ?? '' : c.k === 'bin' && strip(c.l).k === 'id' ? this.types.get((strip(c.l) as any).n) ?? '' : '';
      if (!t.startsWith('*mut ')) return null;
      const b = this.baseOff(c);
      return b && b.off >= 0 && b.off < 0x4000 ? { ...b, t: t.slice(5) } : null;
    }
    if (e.k === 'idx') { const b = strip(e.e), n = num(e.i); if (b.k === 'id' && n !== null && n >= 0 && n < 2048) { const t = e.e.k === 'cast' ? rty(e.e.t) : this.types.get(b.n) ?? ''; if (!t.startsWith('*mut ')) return null; const el = t.slice(5); return { v: b.n, off: n * (SZ[el] ?? this.c.ptr), t: el }; } }
    return null;
  }
  collectStructs(l: Stmt[]) {
    const bad = new Set<string>();
    walkStmts(l, (s) => { for (const e of exprsOf(s)) walkExpr(e, (x) => {
      const a = this.access(x);
      if (a) { const n = this.names.get(a.v) ?? a.v; let m = this.structs.get(n); if (!m) this.structs.set(n, (m = new Map())); const old = m.get(a.off); if (!old || (SZ[a.t] ?? 8) > (SZ[old] ?? 8)) m.set(a.off, a.t); }
      // indexation variable : ce n'est pas une structure
      if (x.k === 'idx' && num(x.i) === null && strip(x.e).k === 'id') bad.add(this.names.get((strip(x.e) as any).n) ?? '');
    }); });
    for (const b of bad) this.structs.delete(b);
    for (const [k, m] of this.structs) { const t = [...this.names].find(([, v]) => v === k); const d = t ? this.types.get(t[0]) : ''; if (m.size < 2 || !(d?.startsWith('*') || d === 'u64' || d === 'i64' || d === 'u32' || d === 'i32') || d?.startsWith('[')) { this.structs.delete(k); continue; } let at = 0; for (const [o, ty] of [...m].sort((a, b) => a[0] - b[0])) { if (o < at) { m.delete(o); continue; } at = o + (SZ[ty] ?? (ty.startsWith('*') || ty === 'fn()' ? this.c.ptr : 8)); } }
  }

  // ---------- Écriture ----------
  block(l: Stmt[], d: number): string[] { return l.flatMap((s) => this.stmt(s, d)); }
  /** Constructions englobantes, de la plus externe à la plus interne. */
  ctx: { id: number; kind: 'loop' | 'block' | 'switch' | 'cont'; name: string; used: boolean; tail?: boolean }[] = [];
  within<T>(c: { id: number; kind: 'loop' | 'block' | 'switch' | 'cont'; name: string }, f: () => T): { r: T; used: boolean } { const e = { ...c, used: false }; this.ctx.push(e); const r = f(); this.ctx.pop(); return { r, used: e.used }; }
  jump(s: { k: 'break' | 'continue'; to?: number }, I: string): string[] {
    if (s.to === undefined) return [`${I}${s.k};`];
    // Le « continue » d'une boucle à pas (for, do) sort du bloc interne qui précède le pas.
    if (s.k === 'continue') { const c = this.ctx.findLast((x) => x.id === s.to && x.kind === 'cont'); if (c) { c.used = true; return [`${I}break '${c.name};`]; } }
    const i = this.ctx.findLastIndex((x) => x.id === s.to && x.kind !== 'cont');
    if (i < 0) return [`${I}${s.k};`];
    const t = this.ctx[i], inner = this.ctx.slice(i + 1);
    if (t.kind === 'loop' && !inner.some((x) => x.kind === 'loop' || ((x.kind === 'block' || x.kind === 'cont' || x.kind === 'switch') && x.name))) return [`${I}${s.k};`];
    t.used = true;
    return [`${I}${s.k} '${t.name};`];
  }
  stmt(s: Stmt, d: number): string[] {
    const I = '    '.repeat(d);
    switch (s.k) {
      case 'note': return s.t ? [`${I}// ${s.t}`] : [];
      case 'expr': return this.exprStmt(s.e, I);
      case 'if': {
        const out = [`${I}if ${this.cond(s.c)} {`, ...this.block(s.t, d + 1)];
        let e = s.e;
        while (e) { const r = e.filter((q) => q.k !== 'note'); if (r.length === 1 && r[0].k === 'if') { out.push(`${I}} else if ${this.cond(r[0].c)} {`, ...e.filter((q) => q.k === 'note').flatMap((q) => this.stmt(q, d + 1)), ...this.block(r[0].t, d + 1)); e = r[0].e; } else { if (e.length) out.push(`${I}} else {`, ...this.block(e, d + 1)); e = null; } }
        out.push(`${I}}`);
        return out;
      }
      case 'while': return this.loopStmt(s.id!, isTrue(s.c) ? 'loop' : `while ${this.cond(s.c)}`, s.b, d, []);
      case 'do': return this.loopStmt(s.id!, 'loop', s.b, d, isTrue(s.c) ? [] : [`${I}    if ${this.cond(neg(s.c))} { break; }`]);
      case 'for': return [...(s.i ? this.exprStmt(s.i, I) : []), ...this.loopStmt(s.id!, s.c ? `while ${this.cond(s.c)}` : 'loop', s.b, d, s.s ? this.exprStmt(s.s, I + '    ') : [])];
      case 'switch': return this.match(s, d);
      case 'goto': return [`${I}goto!(${s.l});`];
      case 'label': return [`${'    '.repeat(Math.max(0, d - 1))}// ${s.l}:`];
      case 'return': return [s.e ? `${I}return ${this.x(s.e)};` : `${I}return;`];
      case 'break': case 'continue': return this.jump(s, I);
      case 'block': {
        if (s.id === undefined) return [`${I}{`, ...this.block(s.b, d + 1), `${I}}`];
        const name = this.fresh(s.name ?? 'bloc');
        const r = this.within({ id: s.id, kind: s.loop ? 'loop' : 'block', name }, () => this.block(s.b, d + 1));
        return [`${I}${r.used ? `'${name}: ` : ''}${s.loop ? 'loop ' : ''}{`, ...r.r, `${I}}`];
      }
    }
  }
  labels = new Set<string>();
  fresh(n: string): string { let k = n, i = 2; while (this.labels.has(k)) k = `${n}_${i++}`; this.labels.add(k); return k; }
  loopStmt(id: number, head: string, b: Stmt[], d: number, tail: string[]): string[] {
    const I = '    '.repeat(d), name = this.fresh('boucle');
    const needCont = tail.length > 0 && has(b, (q) => q.k === 'continue' && q.to === id);
    const r = this.within({ id, kind: 'loop', name }, () => {
      if (!needCont) return this.block(b, d + 1);
      const cn = this.fresh('suite');
      const c = this.within({ id, kind: 'cont', name: cn }, () => this.block(b, d + 2));
      return [`${I}    '${cn}: {`, ...c.r, `${I}    }`];
    });
    return [`${I}${r.used ? `'${name}: ` : ''}${head} {`, ...r.r, ...tail, `${I}}`];
  }
  match(s: Extract<Stmt, { k: 'switch' }>, d: number): string[] {
    const I = '    '.repeat(d), id = s.id!;
    const tailBreak = (b: Stmt[]): Stmt[] => { const l = b.slice(); while (l.length && l[l.length - 1].k === 'note') break; const z = l[l.length - 1]; if (z?.k === 'break' && z.to === id) l.pop(); return l; };
    const bodies = s.cases.map((c, i) => {
      let b = c.b, k = i;
      while (!ends(b) && k + 1 < s.cases.length) { k++; b = [...b, ...s.cases[k].b]; }
      return tailBreak(b);
    });
    const need = bodies.some((b) => has(b, (q) => q.k === 'break' && q.to === id));
    const name = need ? this.fresh('choix') : '';
    const dd = need ? d + 1 : d, II = '    '.repeat(dd);
    const r = this.within({ id, kind: 'switch', name }, () => {
      const arms: string[] = [];
      let hasDef = false;
      s.cases.forEach((c, i) => {
        const body = this.block(bodies[i], dd + 2);
        const isDef = c.labels.some((x) => x === null), pats = c.labels.filter((x): x is Expr => x !== null).map((x) => this.x(x));
        if (isDef) { hasDef = true; if (pats.length) arms.push(`${II}    // et ${pats.join(', ')}`); }
        const pat = isDef ? '_' : pats.join(' | ');
        if (!body.length) arms.push(`${II}    ${pat} => {}`); else arms.push(`${II}    ${pat} => {`, ...body, `${II}    }`);
      });
      // « _ » doit rester le dernier motif
      const di = arms.findIndex((x) => x === `${II}    _ => {` || x === `${II}    _ => {}`);
      if (hasDef && di >= 0) { let e = di; if (arms[di].endsWith('{')) { while (arms[e] !== `${II}    }`) e++; } const cut = arms.splice(di, e - di + 1); arms.push(...cut); }
      if (!hasDef) arms.push(`${II}    _ => {}`);
      return arms;
    });
    const m = [`${II}match ${this.x(s.e)} {`, ...r.r, `${II}}`];
    return need ? [`${I}'${name}: {`, ...m, `${I}}`] : m;
  }
  exprStmt(e: Expr, I: string): string[] {
    if (e.k === 'comma') return e.l.flatMap((x) => this.exprStmt(x, I));
    if (e.k === 'id' && e.n.startsWith('\u0000')) { const [, t, l] = e.n.split('\u0000'); return [`${I}${t};${l ? ` // ${l}` : ''}`]; }
    if (e.k === 'post' || (e.k === 'un' && (e.op === '++' || e.op === '--'))) return [`${I}${this.x(e.e)} ${e.op[0]}= 1;`];
    if (e.k === 'asg') {
      const l = e.l, r = e.r;
      if (e.op === '=' && r.k === 'bin' && same(r.l, l) && /^[-+*/%&|^]$|^<<$|^>>$/.test(r.op)) { const n = num(r.r); if (r.op === '+' && n !== null && n < 0) return [`${I}${this.x(l)} -= ${-n};`]; return [`${I}${this.x(l)} ${r.op}= ${this.x(r.r)};`]; }
      return [`${I}${this.x(l)} ${e.op} ${this.x(r)};`];
    }
    return [`${I}${this.x(e)};`];
  }
  cond(e: Expr): string { return e.k === 'comma' ? this.x(e) : unparen(this.x(e)); }
  x(e: Expr): string { return this.ex(e, 0); }
  private static P: Record<string, number> = { '||': 1, '&&': 2, '==': 4, '!=': 4, '<': 4, '>': 4, '<=': 4, '>=': 4, '|': 5, '^': 6, '&': 7, '<<': 8, '>>': 8, '+': 9, '-': 9, '*': 10, '/': 10, '%': 10 };
  ex(e: Expr, p: number): string {
    const wrap = (s: string, q: number) => (q < p ? `(${s})` : s);
    switch (e.k) {
      case 'id': {
        if (e.n.startsWith('\u0000')) return e.n.split('\u0000')[1];
        const n = this.names.get(e.n);
        if (n) return n;
        const m = e.n.match(/^LOC_([0-9a-f]+)$/);
        if (m) { const l = this.c.loc(parseInt(m[1], 16)); if (l) return `/* ${l.file.replace(/\\/g, '/')}:${l.line}:${l.col} */`; }
        const f = e.n.match(/^FMT_([0-9a-f]+)$/);
        if (f) { const ps = this.c.pieces(parseInt(f[1], 16)); if (ps) return `format_pieces!(${ps.slice(0, 8).map((s) => JSON.stringify(s)).join(', ')}${ps.length > 8 ? ', …' : ''})`; }
        if (/^(true|false)$/.test(e.n)) return e.n;
        if (e.n === 'NAN' || e.n === 'INFINITY') return `f64::${e.n}`;
        return this.c.fnName(e.n);
      }
      case 'num': { const v = e.v; if (/^0x[0-9a-fA-F]{9,}$/.test(v)) { const b = BigInt(v); if (b >= 0x8000000000000000n && b > 0xffffffff00000000n) return wrap(`-${(0x10000000000000000n - b).toString()}`, 11); } return v; }
      case 'str': return e.v.startsWith('L') ? `w!(${e.v.slice(1)})` : e.v;
      case 'chr': { const v = e.v.replace(/^L/, ''); return v === "'\\0'" ? '0' : /^'\\x[0-9a-f]+'$/i.test(v) ? '0x' + v.slice(3, -1) : `b${v}`; }
      case 'un': {
        if (e.op === '*') { const a = this.access(e); if (a) { const n = this.names.get(a.v) ?? a.v; if (this.structs.has(n)) return this.field(n, a); } const c = e.e; if (c.k === 'cast') { const t = rty(c.t); const inner = this.ptrArith(c.e); return wrap(`*(${inner} as ${t})`, 12); } return wrap(`*${this.ex(c, 12)}`, 12); }
        if (e.op === '&') { const t = strip(e.e); if (t.k === 'id' && /^(R|g)_[0-9a-f]+$/.test(t.n)) return `&${t.n}`; return wrap(`&mut ${this.ex(e.e, 12)}`, 12); }
        if (e.op === '!') return wrap(`!${this.ex(e.e, 12)}`, 12);
        if (e.op === '~') return wrap(`!${this.ex(e.e, 12)}`, 12);
        if (e.op === '++' || e.op === '--') return `{ ${this.x(e.e)} ${e.op[0]}= 1; ${this.x(e.e)} }`;
        return wrap(`${e.op}${this.ex(e.e, 12)}`, 12);
      }
      case 'post': return `{ let t = ${this.x(e.e)}; ${this.x(e.e)} ${e.op[0]}= 1; t }`;
      case 'bin': { const nt = niche(e); if (nt) return wrap(`${this.ex(nt, 5)} == i64::MIN`, 4); const ov = overflow(e); if (ov) return `${this.ex(ov[0], 13)}.checked_sub(${this.x(ov[1])}).is_none()`; const q = Emitter.P[e.op]; const n = num(e.r);
        if ((e.op === '&' || e.op === '|' || e.op === '^') && strip(e.r).k === 'num' && /^0x[0-9a-fA-F]{9,16}$/.test((strip(e.r) as any).v)) { const b = BigInt((strip(e.r) as any).v); if (b >= 0xffff000000000000n) return wrap(`${this.ex(e.l, q)} ${e.op} !0x${(0xffffffffffffffffn - b).toString(16)}`, q); return wrap(`${this.ex(e.l, q)} ${e.op} 0x${b.toString(16)}`, q); } if (e.op === '+' && n !== null && n < 0) return wrap(`${this.ex(e.l, 9)} - ${-n}`, 9); return wrap(`${this.ex(e.l, q)} ${e.op} ${this.ex(e.r, q + 1)}`, q); }
      case 'asg': return `{ ${this.x(e.l)} ${e.op} ${this.x(e.r)}; ${this.x(e.l)} }`;
      case 'cast': { const t = rty(e.t); if (e.e.k === 'num' && SZ[t]) return e.e.v; return wrap(`${this.ex(e.e, 11)} as ${t}`, 11); }
      case 'call': return this.call(e);
      case 'idx': { const a = this.access(e); if (a) { const n = this.names.get(a.v) ?? a.v; if (this.structs.has(n)) return this.field(n, a); } const b = strip(e.e); const arr = b.k === 'id' && (this.types.get(b.n) ?? '').startsWith('['); return arr ? `${this.ex(e.e, 13)}[${this.x(e.i)}]` : `*${this.ex(e.e, 13)}.add(${this.x(e.i)})`; }
      case 'mem': { const m = e.n.match(/^_(\d+)_(\d+)_$/); if (m) return `${this.ex(e.e, 13)}.part::<${Number(m[1])}, ${Number(m[2])}>()`; return e.arrow ? `(*${this.ex(e.e, 12)}).${e.n}` : `${this.ex(e.e, 13)}.${e.n}`; }
      case 'tern': return wrap(`if ${this.x(e.c)} { ${this.x(e.a)} } else { ${this.x(e.b)} }`, 0);
      case 'comma': return `{ ${e.l.slice(0, -1).map((s) => this.exprStmt(s, '').join(' ')).join(' ')} ${this.x(e.l[e.l.length - 1])} }`;
    }
  }
  field(n: string, a: { off: number; t: string }): string {
    // Champ chevauchant un autre : accès brut par décalage.
    if (!this.structs.get(n)!.has(a.off)) return `*((${n} as *mut u8).add(${a.off ? '0x' + a.off.toString(16) : 0}) as *mut ${a.t})`; const t = this.structs.get(n)!.get(a.off)!; const f = `(*${n}).f_${a.off.toString(16)}`; return t === a.t ? f : `(${f} as ${a.t})`; }
  ptrArith(e: Expr): string { return e.k === 'id' ? this.x(e) : `(${this.x(e)})`; }
  call(e: Extract<Expr, { k: 'call' }>): string {
    if (e.id) this.seen.add(e.id);
    const args = e.a.map((a) => this.x(a));
    if (e.f.k === 'id') {
      const raw = e.f.n;
      let m: RegExpMatchArray | null;
      if ((m = raw.match(/^CONCAT(\d)(\d)$/))) return `concat::<${m[1]}, ${m[2]}>(${args.join(', ')})`;
      if ((m = raw.match(/^(?:SUB|ZEXT|SEXT)(\d+?)(\d{1,2})?$/)) && /^(SUB|ZEXT|SEXT)\d{2,4}$/.test(raw)) return raw.startsWith('SUB') ? `sub_bytes(${args.join(', ')})` : raw.startsWith('ZEXT') ? `zext(${args[0]})` : `sext(${args[0]})`;
      if (/^CARRY\d+$/.test(raw)) return `${args[0]}.checked_add(${args[1]}).is_none()`;
      if (/^SCARRY\d+$/.test(raw)) return `${args[0]}.checked_add(${args[1]}).is_none()`;
      if (/^SBORROW\d+$/.test(raw)) return `${args[0]}.checked_sub(${args[1]}).is_none()`;
      if (/^POPCOUNT$/.test(raw)) return `${args[0]}.count_ones()`;
      if (/^LZCOUNT$/.test(raw)) return `${args[0]}.leading_zeros()`;
      if ((m = raw.match(/^atomic_(\w+)$/))) return `(*${args[0]}).${m[1]}(${args[1]}, Ordering::SeqCst)`;
      const n = this.c.role?.(raw) ?? this.c.fnName(raw), k = n.replace(/::<.*$/, '');
      if (/(^|::)(memcpy|memcpy_s)$/.test(k) && args.length >= 3) return `ptr::copy_nonoverlapping(${args[1]}, ${args[0]}, ${args[2]})`;
      if (/(^|::)memmove$/.test(k) && args.length >= 3) return `ptr::copy(${args[1]}, ${args[0]}, ${args[2]})`;
      if (/(^|::)memset$/.test(k) && args.length >= 3) return `ptr::write_bytes(${args[0]}, ${args[1]}, ${args[2]})`;
      if (/(^|::)(memcmp|bcmp)$/.test(k) && args.length >= 3) return `compare_bytes(${args.join(', ')})`;
      if (/(^|::)__rust_alloc$|__rustc::__rust_alloc$/.test(k)) return `alloc(Layout::from_size_align_unchecked(${args.join(', ')}))`;
      if (/__rust_alloc_zeroed$/.test(k)) return `alloc_zeroed(Layout::from_size_align_unchecked(${args.join(', ')}))`;
      if (/__rust_dealloc$/.test(k)) return `dealloc(${args[0]}, Layout::from_size_align_unchecked(${args.slice(1).join(', ')}))`;
      if (/__rust_realloc$/.test(k)) return `realloc(${args.join(', ')})`;
      if (/stdio::_print$/.test(k)) return `print!(/* ${args[0]} */)`;
      if (/stdio::_eprint$/.test(k)) return `eprint!(/* ${args[0]} */)`;
      if (/fmt::format(::format_inner)?$/.test(k)) return `format!(/* ${args.join(', ')} */)`;
      if (/ptr::drop_in_place$/.test(k)) return `drop_in_place::${n.slice(n.indexOf('<') >= 0 ? n.indexOf('<') : n.length)}(${args.join(', ')})`.replace('::(', '(');
      return `${n}(${args.join(', ')})`;
    }
    // Appel indirect : (**(code **)(vtable + n))(obj)
    const inner = strip(e.f);
    if (inner.k === 'un' && inner.op === '*') { const t = strip(inner.e); const b = this.baseOff(t.k === 'un' && t.op === '*' ? t.e : t); if (t.k === 'un' && b) return `(*vtable(${this.names.get(b.v) ?? b.v}, ${b.off}))(${args.join(', ')})`; return `(${this.x(inner.e)})(${args.join(', ')})`; }
    return `(${this.x(e.f)})(${args.join(', ')})`;
  }
}

/** (x & -x) < 0 : x vaut le minimum signé (test de niche Rust). */
function niche(e: Expr): Expr | null {
  if (e.k !== 'bin' || e.op !== '<' || num(e.r) !== 0) return null;
  const a = strip(e.l);
  if (a.k !== 'bin' || a.op !== '&') return null;
  const l = strip(a.l), r = strip(a.r);
  if (r.k === 'un' && r.op === '-' && same(strip(r.e), l)) return l;
  if (l.k === 'un' && l.op === '-' && same(strip(l.e), r)) return r;
  return null;
}
/** ((a ^ b) & (a ^ (a - b))) < 0 : dépassement signé de a - b. */
function overflow(e: Expr): [Expr, Expr] | null {
  if (e.k !== 'bin' || e.op !== '<' || num(e.r) !== 0) return null;
  const n = strip(e.l);
  if (n.k !== 'bin' || n.op !== '&') return null;
  for (const [p, q] of [[strip(n.l), strip(n.r)], [strip(n.r), strip(n.l)]]) {
    if (p.k !== 'bin' || p.op !== '^' || q.k !== 'bin' || q.op !== '^') continue;
    for (const [x, y] of [[p.l, p.r], [p.r, p.l]] as [Expr, Expr][]) for (const [u, v] of [[q.l, q.r], [q.r, q.l]] as [Expr, Expr][]) { const d = strip(v); if (same(strip(x), strip(u)) && d.k === 'bin' && d.op === '-' && same(strip(d.l), strip(x)) && same(strip(d.r), strip(y))) return [x, y]; }
  }
  return null;
}
const cap = (s: string) => s.replace(/(?:^|_)([a-z0-9])/g, (_, c) => c.toUpperCase());
const snake = (s: string) => s.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/\W/g, '_').toLowerCase();
const unparen = (s: string) => { if (!s.startsWith('(') || !s.endsWith(')')) return s; let d = 0; for (let i = 0; i < s.length; i++) { if (s[i] === '(') d++; else if (s[i] === ')' && --d === 0 && i < s.length - 1) return s; } return s.slice(1, -1); };
const isCall = (s: Stmt, n: string) => s.k === 'expr' && s.e.k === 'call' && s.e.f.k === 'id' && s.e.f.n === n;
const castScale = (t: string) => { const r = rty(t); return r.startsWith('*mut ') ? SZ[r.slice(5)] ?? 8 : 1; };
function hasReturn(b: Stmt[]): boolean { let r = false; walkStmts(b, (s) => { if (s.k === 'return') r = true; }); return r; }
