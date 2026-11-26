// Analyseur du pseudo-C produit par le décompilateur : jetons → arbre syntaxique.

export type Expr =
  | { k: 'id'; n: string } | { k: 'num'; v: string } | { k: 'str'; v: string } | { k: 'chr'; v: string }
  | { k: 'un'; op: string; e: Expr } | { k: 'post'; op: string; e: Expr } | { k: 'bin'; op: string; l: Expr; r: Expr } | { k: 'asg'; op: string; l: Expr; r: Expr }
  | { k: 'cast'; t: string; e: Expr } | { k: 'call'; f: Expr; a: Expr[]; id?: number } | { k: 'idx'; e: Expr; i: Expr } | { k: 'mem'; e: Expr; n: string; arrow: boolean }
  | { k: 'tern'; c: Expr; a: Expr; b: Expr } | { k: 'comma'; l: Expr[] };
export type Stmt =
  | { k: 'expr'; e: Expr } | { k: 'if'; c: Expr; t: Stmt[]; e: Stmt[] | null } | { k: 'while'; c: Expr; b: Stmt[]; id?: number } | { k: 'do'; c: Expr; b: Stmt[]; id?: number }
  | { k: 'for'; i: Expr | null; c: Expr | null; s: Expr | null; b: Stmt[]; id?: number } | { k: 'switch'; e: Expr; cases: { labels: (Expr | null)[]; b: Stmt[] }[]; id?: number }
  | { k: 'goto'; l: string } | { k: 'label'; l: string } | { k: 'return'; e: Expr | null } | { k: 'break'; to?: number } | { k: 'continue'; to?: number } | { k: 'block'; b: Stmt[]; id?: number; loop?: boolean; name?: string } | { k: 'note'; t: string };
export interface Decl { type: string; name: string; dims: string[] }
export interface CFunc { ret: string; name: string; params: Decl[]; decls: Decl[]; body: Stmt[]; calls: number }

const TYPES = new Set('void bool char schar uchar short ushort int uint long ulong longlong ulonglong float double float10 float16 wchar_t char16_t char32_t undefined undefined1 undefined2 undefined4 undefined8 code byte int128 uint128 half size_t'.split(' '));
const TOK = /\/\*[\s\S]*?\*\/|L?"(?:\\.|[^"\\])*"|L?'(?:\\.|[^'\\])*'|0[xX][0-9a-fA-F]+[uUlL]*|\d+(?:\.\d*)?[eE][+-]?\d+|\d+\.\d+|\d+[uUlL]*|[A-Za-z_$~][\w$]*(?:::[~\w$<>,&*\[\] ]*?[\w$>])*|<<=|>>=|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||\+=|-=|\*=|\/=|%=|&=|\|=|\^\^|\^=|\.\.\.|[-+*\/%&|^~!<>=?:;,.(){}[\]@#]/g;

export class CParser {
  t: string[]; p = 0; notes: string[] = [];
  /** Nombre d'appels rencontrés : chaque appel porte un numéro, suivi jusqu'à l'émission. */
  calls = 0;
  types: Set<string>;
  constructor(src: string, extraTypes: Iterable<string> = []) {
    this.types = new Set([...TYPES, ...extraTypes]);
    this.t = [];
    for (const m of src.matchAll(TOK)) { if (m[0].startsWith('/*')) this.t.push('/*' + m[0].slice(2, -2).replace(/\s+/g, ' ').trim()); else this.t.push(m[0]); }
  }
  private peek(o = 0) { return this.t[this.p + o]; }
  private next() { return this.t[this.p++]; }
  private eat(s: string) { if (this.t[this.p] === s) { this.p++; return true; } return false; }
  private need(s: string) { if (!this.eat(s)) throw new Error(`pseudo-C : « ${s} » attendu, « ${this.peek() ?? 'fin'} » trouvé (${this.t.slice(Math.max(0, this.p - 5), this.p + 3).join(' ')})`); }
  private skipNotes(): Stmt[] { const out: Stmt[] = []; while (this.peek()?.startsWith('/*')) out.push({ k: 'note', t: this.next().slice(2) }); return out; }

  parse(): CFunc {
    const pre = this.skipNotes();
    // En-tête : tout jusqu'à la parenthèse ouvrante des paramètres
    let i = this.p, depth = 0;
    const brace = this.t.indexOf('{', i);
    if (brace < 0) throw new Error('corps absent');
    let close = brace - 1;
    while (close > i && (this.t[close] !== ')')) close--;
    let open = close;
    for (; open > i; open--) { if (this.t[open] === ')') depth++; else if (this.t[open] === '(' && --depth === 0) break; }
    const head = this.t.slice(i, open);
    const name = head[head.length - 1] ?? 'f';
    const ret = head.slice(0, -1).filter((x) => x !== 'noreturn').join(' ') || 'void';
    const params: Decl[] = [];
    let cur: string[] = [], d = 0;
    for (let k = open + 1; k <= close; k++) {
      const x = this.t[k];
      if ((x === ',' && d === 0) || k === close) { if (cur.length && !(cur.length === 1 && cur[0] === 'void')) params.push(this.declOf(cur)); cur = []; continue; }
      if (x === '(' || x === '[') d++; else if (x === ')' || x === ']') d--;
      if (!x.startsWith('/*')) cur.push(x);
    }
    this.p = brace + 1;
    const decls: Decl[] = [];
    const notes: Stmt[] = [...pre];
    for (;;) {
      notes.push(...this.skipNotes());
      const s = this.p;
      const dd = this.tryDecl();
      if (dd) decls.push(...dd); else { this.p = s; break; }
    }
    const body = this.stmts();
    this.need('}');
    i = 0;
    return { ret, name, params, decls, body: [...notes, ...body], calls: this.calls };
  }
  private declOf(tk: string[]): Decl {
    const dims: string[] = [];
    while (tk[tk.length - 1] === ']') { const o = tk.lastIndexOf('['); dims.unshift(tk.slice(o + 1, -1).join('')); tk = tk.slice(0, o); }
    const name = /^[A-Za-z_$]/.test(tk[tk.length - 1]) && tk.length > 1 ? tk[tk.length - 1] : '';
    return { type: (name ? tk.slice(0, -1) : tk).join(' ').replace(/ \*/g, '*').replace(/\*+/g, (m) => ' ' + m), name, dims };
  }
  private tryDecl(): Decl[] | null {
    const a = this.peek();
    if (!a || !/^[A-Za-z_]/.test(a) || /^(if|while|do|for|switch|goto|return|break|continue|case|default|else)$/.test(a)) return null;
    let i = this.p;
    if (a === 'struct' || a === 'union' || a === 'enum' || a === 'unsigned') i++;
    i++;
    while (this.t[i] === '*') i++;
    let ok = false;
    if (/^[A-Za-z_$]/.test(this.t[i] ?? '')) { let j = i + 1; while (this.t[j] === '[') { while (this.t[j] !== ']' && j < this.t.length) j++; j++; } ok = this.t[j] === ';'; if (ok) { const d = this.declOf(this.t.slice(this.p, j)); this.p = j + 1; return [d]; } }
    // tableau avant le nom : « undefined auVar1 [16] » déjà géré ; « undefined (*pauVar1) [16] »
    if (this.t[i] === '(' && this.t[i + 1] === '*') { let j = i; while (this.t[j] !== ';' && j < this.t.length) j++; const nm = this.t.slice(i, j).find((x) => /^[A-Za-z_$]/.test(x)) ?? ''; this.p = j + 1; return [{ type: a + ' *', name: nm, dims: [] }]; }
    return null;
  }
  private stmts(): Stmt[] { const out: Stmt[] = []; while (this.p < this.t.length && this.peek() !== '}' && this.peek() !== 'case' && this.peek() !== 'default') { const s = this.stmt(); if (s) out.push(...s); } return out; }
  private body(): Stmt[] { if (this.eat('{')) { const b = this.stmts(); this.need('}'); return b; } return this.stmt() ?? []; }
  private stmt(): Stmt[] | null {
    const a = this.peek();
    if (a.startsWith('/*')) return this.skipNotes();
    if (a === ';') { this.p++; return null; }
    if (a === '{') return [{ k: 'block', b: this.body() }];
    switch (a) {
      case 'if': { this.p++; this.need('('); const c = this.expr(); this.need(')'); const t = this.body(); let e: Stmt[] | null = null; const save = this.p; const n = this.skipNotes(); if (this.eat('else')) e = [...n, ...this.body()]; else this.p = save; return [{ k: 'if', c, t, e }]; }
      case 'while': { this.p++; this.need('('); const c = this.expr(); this.need(')'); if (this.eat(';')) return [{ k: 'while', c, b: [] }]; return [{ k: 'while', c, b: this.body() }]; }
      case 'do': { this.p++; const b = this.body(); this.need('while'); this.need('('); const c = this.expr(); this.need(')'); this.eat(';'); return [{ k: 'do', c, b }]; }
      case 'for': { this.p++; this.need('('); const i = this.peek() === ';' ? null : this.expr(); this.need(';'); const c = this.peek() === ';' ? null : this.expr(); this.need(';'); const s = this.peek() === ')' ? null : this.expr(); this.need(')'); return [{ k: 'for', i, c, s, b: this.body() }]; }
      case 'switch': {
        this.p++; this.need('('); const e = this.expr(); this.need(')'); this.need('{');
        const cases: { labels: (Expr | null)[]; b: Stmt[] }[] = [];
        while (!this.eat('}')) {
          if (this.p >= this.t.length) throw new Error('switch non fermé');
          this.skipNotes();
          const labels: (Expr | null)[] = [];
          while (this.peek() === 'case' || this.peek() === 'default') { if (this.next() === 'case') { labels.push(this.tern()); } else labels.push(null); this.need(':'); this.skipNotes(); }
          const b = this.stmts();
          if (!labels.length) { if (!b.length) continue; labels.push(null); }
          cases.push({ labels, b });
        }
        return [{ k: 'switch', e, cases }];
      }
      case 'goto': { this.p++; const l = this.next(); this.eat(';'); return [{ k: 'goto', l }]; }
      case 'return': { this.p++; const e = this.peek() === ';' ? null : this.expr(); this.need(';'); return [{ k: 'return', e }]; }
      case 'break': this.p++; this.need(';'); return [{ k: 'break' }];
      case 'continue': this.p++; this.need(';'); return [{ k: 'continue' }];
    }
    if (/^[A-Za-z_]/.test(a) && this.peek(1) === ':' ) { this.p += 2; return [{ k: 'label', l: a }]; }
    const s = this.p, d = this.tryDecl();
    if (d) return null;
    this.p = s;
    const e = this.expr();
    this.need(';');
    return [{ k: 'expr', e }];
  }
  expr(): Expr { const l = [this.assign()]; while (this.eat(',')) { this.skipNotes(); l.push(this.assign()); } return l.length === 1 ? l[0] : { k: 'comma', l }; }
  private assign(): Expr { const l = this.tern(); const o = this.peek(); if (o && /^(=|\+=|-=|\*=|\/=|%=|&=|\|=|\^=|<<=|>>=)$/.test(o)) { this.p++; return { k: 'asg', op: o, l, r: this.assign() }; } return l; }
  private tern(): Expr { const c = this.bin(0); if (this.eat('?')) { const a = this.expr(); this.need(':'); return { k: 'tern', c, a, b: this.tern() }; } return c; }
  private static PREC: Record<string, number> = { '||': 1, '&&': 2, '|': 3, '^': 4, '^^': 4, '&': 5, '==': 6, '!=': 6, '<': 7, '>': 7, '<=': 7, '>=': 7, '<<': 8, '>>': 8, '+': 9, '-': 9, '*': 10, '/': 10, '%': 10 };
  private bin(min: number): Expr {
    let l = this.unary();
    for (;;) { this.skipNotes(); const o = this.peek(), p = CParser.PREC[o ?? '']; if (!p || p <= min) return l; this.p++; this.skipNotes(); l = { k: 'bin', op: o === '^^' ? '^' : o!, l, r: this.bin(p) }; }
  }
  private castAt(): string | null {
    // « ( type ) » : type de base ou identifiant suivi d'étoiles
    let i = this.p + 1;
    const a = this.t[i];
    if (!a || !/^[A-Za-z_]/.test(a)) return null;
    let words = a;
    i++;
    if ((a === 'struct' || a === 'union' || a === 'enum' || a === 'unsigned') && /^[A-Za-z_]/.test(this.t[i] ?? '')) words += ' ' + this.t[i++];
    let stars = 0;
    while (this.t[i] === '*') { stars++; i++; }
    if (this.t[i] === '[') { while (this.t[i] !== ']' && i < this.t.length) i++; i++; }
    if (this.t[i] === '(' && this.t[i + 1] === '*' ) { let d = 0; do { if (this.t[i] === '(') d++; else if (this.t[i] === ')') d--; i++; } while (d && i < this.t.length); while (this.t[i] === '[') { while (this.t[i] !== ']') i++; i++; } stars = 1; }
    if (this.t[i] !== ')') return null;
    const known = this.types.has(a) || stars > 0 || /^(unk(u?int|byte|float)|undefined|u?int|float)\d+$/.test(a);
    // « (nom) nom » ou « (nom) 12 » : jamais une expression, donc une conversion ; « (pid_t)(…) » aussi
    if (!known) { const n = this.t[i + 1] ?? ''; if (!(/^[A-Za-z_0-9("']/.test(n) && (n !== '(' || /^[A-Z][A-Z0-9_]+$|_t$/.test(a)))) return null; }
    // « (ident *) » n'est jamais une expression complète : c'est toujours une conversion.
    this.p = i + 1;
    return words + (stars ? ' ' + '*'.repeat(stars) : '');
  }
  private unary(): Expr {
    this.skipNotes();
    const a = this.peek();
    if (a === undefined) throw new Error('expression incomplète');
    if (a === '(') { const c = this.castAt(); if (c) return { k: 'cast', t: c, e: this.unary() }; }
    if (a === '!' || a === '~' || a === '-' || a === '+' || a === '*' || a === '&' || a === '++' || a === '--') { this.p++; return { k: 'un', op: a, e: this.unary() }; }
    if (a === 'sizeof') { this.p++; this.need('('); let s = ''; while (this.peek() !== ')') s += this.next() + ' '; this.p++; return { k: 'id', n: `sizeof(${s.trim()})` }; }
    return this.postfix(this.primary());
  }
  private primary(): Expr {
    const a = this.next();
    if (a === '(') { const e = this.expr(); this.need(')'); return e; }
    if (/^L?"/.test(a)) { let v = a; while (/^L?"/.test(this.peek() ?? '')) v = v.slice(0, -1) + this.next().replace(/^L?"/, ''); return { k: 'str', v }; }
    if (/^L?'/.test(a)) return { k: 'chr', v: a };
    if (/^\d/.test(a)) return { k: 'num', v: a.replace(/[uUlL]+$/, '') };
    if (/^[A-Za-z_$~]/.test(a)) return { k: 'id', n: a };
    throw new Error(`jeton inattendu « ${a} » (${this.t.slice(Math.max(0, this.p - 6), this.p + 3).join(' ')})`);
  }
  private postfix(e: Expr): Expr {
    for (;;) {
      const a = this.peek();
      if (a === '(') { this.p++; const l: Expr[] = []; while (!this.eat(')')) { this.skipNotes(); l.push(this.assign()); this.skipNotes(); if (!this.eat(',') && this.peek() !== ')') throw new Error(`appel mal formé près de « ${this.t.slice(this.p - 4, this.p + 3).join(' ')} »`); } e = { k: 'call', f: e, a: l, id: ++this.calls }; }
      else if (a === '[') { this.p++; const i = this.expr(); this.need(']'); e = { k: 'idx', e, i }; }
      else if (a === '.' || a === '->') { this.p++; e = { k: 'mem', e, n: this.next(), arrow: a === '->' }; }
      else if (a === '++' || a === '--') { this.p++; e = { k: 'post', op: a, e }; }
      else return e;
    }
  }
}
export const parseC = (src: string, types?: Iterable<string>) => new CParser(src, types).parse();

/** Parcours en profondeur. */
export function walkExpr(e: Expr | null, f: (e: Expr) => void): void {
  if (!e) return;
  f(e);
  switch (e.k) {
    case 'un': case 'post': case 'cast': case 'mem': walkExpr(e.e, f); break;
    case 'bin': case 'asg': walkExpr(e.l, f); walkExpr(e.r, f); break;
    case 'call': walkExpr(e.f, f); e.a.forEach((x) => walkExpr(x, f)); break;
    case 'idx': walkExpr(e.e, f); walkExpr(e.i, f); break;
    case 'tern': walkExpr(e.c, f); walkExpr(e.a, f); walkExpr(e.b, f); break;
    case 'comma': e.l.forEach((x) => walkExpr(x, f)); break;
  }
}
export function mapExpr(e: Expr, f: (e: Expr) => Expr): Expr {
  let r: Expr = e;
  switch (e.k) {
    case 'un': case 'post': case 'cast': case 'mem': r = { ...e, e: mapExpr(e.e, f) }; break;
    case 'bin': case 'asg': r = { ...e, l: mapExpr(e.l, f), r: mapExpr(e.r, f) }; break;
    case 'call': r = { ...e, f: mapExpr(e.f, f), a: e.a.map((x) => mapExpr(x, f)) }; break;
    case 'idx': r = { ...e, e: mapExpr(e.e, f), i: mapExpr(e.i, f) }; break;
    case 'tern': r = { ...e, c: mapExpr(e.c, f), a: mapExpr(e.a, f), b: mapExpr(e.b, f) }; break;
    case 'comma': r = { ...e, l: e.l.map((x) => mapExpr(x, f)) }; break;
  }
  return f(r);
}
export function subs(s: Stmt): Stmt[][] {
  switch (s.k) { case 'if': return s.e ? [s.t, s.e] : [s.t]; case 'while': case 'do': case 'for': case 'block': return [s.b]; case 'switch': return s.cases.map((c) => c.b); default: return []; }
}
export function exprsOf(s: Stmt): Expr[] {
  switch (s.k) { case 'expr': return [s.e]; case 'if': case 'while': case 'do': return [s.c]; case 'for': return [s.i, s.c, s.s].filter((x): x is Expr => !!x); case 'switch': return [s.e]; case 'return': return s.e ? [s.e] : []; default: return []; }
}
export function walkStmts(l: Stmt[], f: (s: Stmt) => void): void { for (const s of l) { f(s); for (const b of subs(s)) walkStmts(b, f); } }
