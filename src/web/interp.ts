// Miniature, isolated JavaScript interpreter: evaluates untrusted code without ever running it in Node.
// No input/output, no access to the host; bounded number of steps and memory, and the program's regular expressions
// under a time budget.
import { duration, linearFallback, timeboxed, TimeUp, untrustedRegexMs } from '../util/regexguard.ts';
export class InterpError extends Error {}
class Throw { v: any; constructor(v: any) { this.v = v; } }
const BREAK = Symbol('break'), CONT = Symbol('continue'), RET = Symbol('return');
type Comp = { t: symbol; v?: any; label?: string } | undefined;
export class Scope { vars = new Map<string, { v: any; k: boolean }>(); up?: Scope; fn: boolean; constructor(up?: Scope, fn = false) { this.up = up; this.fn = fn; } find(n: string): { v: any; k: boolean } | undefined { for (let s: Scope | undefined = this; s; s = s.up) { const x = s.vars.get(n); if (x) return x; } return undefined; } decl(n: string, v: any, k = false) { this.vars.set(n, { v, k }); } func(): Scope { let s: Scope = this; while (!s.fn && s.up) s = s.up; return s; } }
/** Guest object: table without a host prototype. */
export class Obj { p = new Map<string, any>(); proto: Obj | null; cls = 'Object'; get?: Map<string, any>; set?: Map<string, any>; constructor(proto: Obj | null = null) { this.proto = proto; } }
export class Fn extends Obj { name: string; call: (self: any, args: any[], nw?: boolean) => any; src?: any; constructor(name: string, call: Fn['call']) { super(); this.cls = 'Function'; this.name = name; this.call = call; } }
export class Arr extends Obj { a: any[]; constructor(a: any[]) { super(); this.a = a; this.cls = 'Array'; } }
export class Rx extends Obj { r: RegExp; constructor(r: RegExp) { super(); this.r = r; this.cls = 'RegExp'; } }

export class Interp {
  steps = 0; readonly max: number; global = new Scope(undefined, true); evals: string[] = []; logs: string[] = []; depth = 0; onEval?: (code: string, s: Scope) => any;
  constructor(max = 5_000_000) { this.max = max; this.#builtins(); }
  tick() { if (++this.steps > this.max) throw new InterpError('step limit reached'); }
  // ---------- Conversions ----------
  str(v: any): string { if (typeof v === 'string') return v; if (v === undefined) return 'undefined'; if (v === null || typeof v !== 'object') return typeof v === 'symbol' ? 'Symbol()' : String(v); if (v instanceof Arr) return v.a.map((x) => (x === null || x === undefined ? '' : this.str(x))).join(','); if (v instanceof Fn) return v.src ?? `function ${v.name}() { [native code] }`; if (v instanceof Rx) return String(v.r); if (v instanceof Obj) { const f = this.getp(v, 'toString'); if (f instanceof Fn && f !== this.objToString) return this.str(f.call(v, [])); return `[object ${v.cls}]`; } return String(v); }
  objToString = new Fn('toString', (s) => `[object ${s instanceof Obj ? s.cls : typeof s}]`);
  num(v: any): number { if (typeof v === 'number') return v; if (typeof v === 'bigint') throw new Throw(this.err('TypeError', 'bigint')); if (v === null || typeof v !== 'object') return Number(v as any); if (v instanceof Obj) { const f = this.getp(v, 'valueOf'); if (f instanceof Fn) { const r = f.call(v, []); if (!(r instanceof Obj)) return Number(r); } return Number(this.str(v)); } return NaN; }
  prim(v: any): any { if (!(v instanceof Obj)) return v; const f = this.getp(v, 'valueOf'); if (f instanceof Fn) { const r = f.call(v, []); if (!(r instanceof Obj)) return r; } return this.str(v); }
  truthy(v: any): boolean { return v instanceof Obj ? true : !!v; }
  typeOf(v: any): string { return v instanceof Fn ? 'function' : v instanceof Obj ? 'object' : v === null ? 'object' : typeof v; }
  err(n: string, m: string): Obj { const o = new Obj(); o.cls = 'Error'; o.p.set('name', n); o.p.set('message', m); o.p.set('stack', `${n}: ${m}`); return o; }
  key(k: any): string { return typeof k === 'string' ? k : typeof k === 'number' ? String(k) : this.str(k); }
  // ---------- Properties ----------
  getp(o: any, k: string): any {
    if (typeof o === 'string') { if (k === 'length') return o.length; if (/^\d+$/.test(k)) return o[Number(k)]; return this.strM.get(k); }
    if (typeof o === 'number') return this.numM.get(k);
    if (typeof o === 'boolean') return k === 'toString' ? new Fn('toString', (s) => String(s)) : undefined;
    if (o === null || o === undefined) throw new Throw(this.err('TypeError', `Cannot read properties of ${o} (reading '${k}')`));
    if (o instanceof Arr) { if (k === 'length') return o.a.length; if (/^\d+$/.test(k)) return o.a[Number(k)]; if (o.p.has(k)) return o.p.get(k); return this.arrM.get(k) ?? this.objM.get(k); }
    if (o instanceof Rx) { if (k === 'source') return o.r.source; if (k === 'lastIndex') return o.r.lastIndex; return this.rxM.get(k) ?? o.p.get(k); }
    for (let x: Obj | null = o; x; x = x.proto) { const g = x.get?.get(k); if (g) return g.call(o, []); if (x.p.has(k)) return x.p.get(k); }
    if (o instanceof Fn) { if (k === 'prototype') { const p = new Obj(); p.p.set('constructor', o); o.p.set('prototype', p); return p; } if (k === 'name') return o.name; if (k === 'length') return 0; const m = this.fnM.get(k); if (m) return m; }
    return this.objM.get(k);
  }
  setp(o: any, k: string, v: any) {
    if (o === null || o === undefined) throw new Throw(this.err('TypeError', `Cannot set properties of ${o}`));
    if (!(o instanceof Obj)) return;
    if (o instanceof Arr) { if (k === 'length') { o.a.length = Math.min(this.num(v), 1 << 24); return; } if (/^\d+$/.test(k)) { const i = Number(k); if (i > 1 << 24) throw new InterpError('array too large'); o.a[i] = v; return; } }
    if (o instanceof Rx && k === 'lastIndex') { o.r.lastIndex = this.num(v); return; }
    for (let x: Obj | null = o; x; x = x.proto) { const st = x.set?.get(k); if (st) { st.call(o, [v]); return; } }
    o.p.set(k, v);
  }
  call(f: any, self: any, args: any[]): any { if (!(f instanceof Fn)) throw new Throw(this.err('TypeError', 'not a function')); if (++this.depth > 400) { this.depth = 0; throw new Throw(this.err('RangeError', 'Maximum call stack size exceeded')); } try { return f.call(self, args); } finally { this.depth--; } }
  construct(f: any, args: any[]): any { if (!(f instanceof Fn)) throw new Throw(this.err('TypeError', 'not a constructor')); const p = this.getp(f, 'prototype'); const o = new Obj(p instanceof Obj ? p : null); const r = f.call(o, args, true); return r instanceof Obj ? r : o; }
  // ---------- Execution ----------
  run(prog: any, scope = this.global): any { let last: any; this.hoist(prog.body, scope); for (const s of prog.body) { const c = this.stmt(s, scope, (v) => { last = v; }); if (c) break; } return last; }
  hoist(body: any[], s: Scope) { for (const n of body) this.#hv(n, s); for (const n of body) if (n.type === 'FunctionDeclaration') s.decl(n.id.name, this.func(n, s)); }
  #hv(n: any, s: Scope) { if (!n || typeof n !== 'object') return; switch (n.type) { case 'VariableDeclaration': if (n.kind === 'var') for (const d of n.declarations) for (const id of names(d.id)) { const f = s.func(); if (!f.vars.has(id)) f.decl(id, undefined); } break; case 'IfStatement': this.#hv(n.consequent, s); this.#hv(n.alternate, s); break; case 'BlockStatement': for (const x of n.body) this.#hv(x, s); break; case 'ForStatement': this.#hv(n.init, s); this.#hv(n.body, s); break; case 'ForInStatement': case 'ForOfStatement': this.#hv(n.left, s); this.#hv(n.body, s); break; case 'WhileStatement': case 'DoWhileStatement': case 'LabeledStatement': this.#hv(n.body, s); break; case 'TryStatement': this.#hv(n.block, s); this.#hv(n.handler?.body, s); this.#hv(n.finalizer, s); break; case 'SwitchStatement': for (const c of n.cases) for (const x of c.consequent) this.#hv(x, s); } }
  func(n: any, s: Scope): Fn {
    const arrow = n.type === 'ArrowFunctionExpression';
    const f: Fn = new Fn(n.id?.name ?? '', (self, args) => {
      this.tick();
      const fs = new Scope(s, true);
      if (!arrow) { fs.decl('this', self); fs.decl('arguments', new Arr(args)); }
      if (n.type === 'FunctionExpression' && n.id) fs.decl(n.id.name, f);
      n.params.forEach((p: any, i: number) => { if (p.type === 'RestElement') this.bind(p.argument, new Arr(args.slice(i)), fs, 'let'); else this.bind(p, args[i], fs, 'let'); });
      if (n.body.type !== 'BlockStatement') return this.expr(n.body, fs);
      this.hoist(n.body.body, fs);
      for (const st of n.body.body) { const c = this.stmt(st, fs); if (c?.t === RET) return c.v; }
      return undefined;
    });
    f.src = (this as any).source && n.start !== undefined ? (this as any).source.slice(n.start, n.end) : undefined;
    return f;
  }
  bind(p: any, v: any, s: Scope, kind: string) {
    switch (p.type) {
      case 'Identifier': if (kind === 'var') { const x = s.find(p.name); if (x) x.v = v; else s.func().decl(p.name, v); } else s.decl(p.name, v, kind === 'const'); break;
      case 'AssignmentPattern': this.bind(p.left, v === undefined ? this.expr(p.right, s) : v, s, kind); break;
      case 'ArrayPattern': { const a = this.iter(v); p.elements.forEach((e: any, i: number) => { if (!e) return; if (e.type === 'RestElement') this.bind(e.argument, new Arr(a.slice(i)), s, kind); else this.bind(e, a[i], s, kind); }); break; }
      case 'ObjectPattern': for (const q of p.properties) { if (q.type === 'RestElement') { this.bind(q.argument, new Obj(), s, kind); continue; } this.bind(q.value, this.getp(v, q.computed ? this.key(this.expr(q.key, s)) : q.key.name ?? String(q.key.value)), s, kind); } break;
      case 'MemberExpression': this.setp(this.expr(p.object, s), p.computed ? this.key(this.expr(p.property, s)) : p.property.name, v); break;
      default: throw new InterpError(`target ${p.type}`);
    }
  }
  iter(v: any): any[] { if (v instanceof Arr) return v.a; if (typeof v === 'string') return [...v]; if (v instanceof Obj && (v as any).list) return (v as any).list(); throw new Throw(this.err('TypeError', 'not iterable')); }
  stmt(n: any, s: Scope, out?: (v: any) => void): Comp {
    this.tick();
    switch (n.type) {
      case 'ExpressionStatement': { const v = this.expr(n.expression, s); out?.(v); return; }
      case 'VariableDeclaration': for (const d of n.declarations) { if (!d.init && n.kind === 'var') continue; this.bind(d.id, d.init ? this.expr(d.init, s) : undefined, s, n.kind); } return;
      case 'FunctionDeclaration': if (!s.vars.has(n.id.name)) s.decl(n.id.name, this.func(n, s)); return;
      case 'ReturnStatement': return { t: RET, v: n.argument ? this.expr(n.argument, s) : undefined };
      case 'IfStatement': if (this.truthy(this.expr(n.test, s))) return this.stmt(n.consequent, s, out); return n.alternate ? this.stmt(n.alternate, s, out) : undefined;
      case 'BlockStatement': { const b = new Scope(s); for (const x of n.body) if (x.type === 'FunctionDeclaration') b.decl(x.id.name, this.func(x, b)); for (const x of n.body) { const c = this.stmt(x, b, out); if (c) return c; } return; }
      case 'EmptyStatement': case 'DebuggerStatement': return;
      case 'LabeledStatement': { const c = this.stmt(n.body, s, out); if (c && c.label === n.label.name) return; return c; }
      case 'ForStatement': { const b = new Scope(s); if (n.init) { if (n.init.type === 'VariableDeclaration') this.stmt(n.init, b); else this.expr(n.init, b); } for (; !n.test || this.truthy(this.expr(n.test, b)); n.update && this.expr(n.update, b)) { this.tick(); const c = this.stmt(n.body, b, out); if (c) { if (c.t === BREAK && !c.label) break; if (c.t === CONT && !c.label) continue; return c; } } return; }
      case 'WhileStatement': while (this.truthy(this.expr(n.test, s))) { this.tick(); const c = this.stmt(n.body, s, out); if (c) { if (c.t === BREAK && !c.label) break; if (c.t === CONT && !c.label) continue; return c; } } return;
      case 'DoWhileStatement': do { this.tick(); const c = this.stmt(n.body, s, out); if (c) { if (c.t === BREAK && !c.label) break; if (c.t === CONT && !c.label) continue; return c; } } while (this.truthy(this.expr(n.test, s))); return;
      case 'ForInStatement': case 'ForOfStatement': { const o = this.expr(n.right, s); const list: any[] = n.type === 'ForOfStatement' ? this.iter(o) : o instanceof Arr ? o.a.map((_, i) => String(i)) : o instanceof Obj ? [...o.p.keys()] : typeof o === 'string' ? [...o].map((_, i) => String(i)) : []; for (const v of list) { this.tick(); const b = new Scope(s); if (n.left.type === 'VariableDeclaration') this.bind(n.left.declarations[0].id, v, b, n.left.kind); else this.assign(n.left, v, b); const c = this.stmt(n.body, b, out); if (c) { if (c.t === BREAK && !c.label) break; if (c.t === CONT && !c.label) continue; return c; } } return; }
      case 'BreakStatement': return { t: BREAK, label: n.label?.name }; case 'ContinueStatement': return { t: CONT, label: n.label?.name };
      case 'ThrowStatement': throw new Throw(this.expr(n.argument, s));
      case 'TryStatement': { let c: Comp; const d = this.depth; try { c = this.stmt(n.block, s, out); } catch (e) { this.depth = d; if (!(e instanceof Throw) || !n.handler) { if (n.finalizer && e instanceof Throw) { const f = this.stmt(n.finalizer, s, out); if (f) return f; } throw e; } const b = new Scope(s); if (n.handler.param) this.bind(n.handler.param, e.v, b, 'let'); try { c = this.stmt(n.handler.body, b, out); } catch (e2) { if (n.finalizer && e2 instanceof Throw) { const f = this.stmt(n.finalizer, s, out); if (f) return f; } throw e2; } } if (n.finalizer) { const f = this.stmt(n.finalizer, s, out); if (f) return f; } return c; }
      case 'SwitchStatement': { const v = this.expr(n.discriminant, s), b = new Scope(s); let i = n.cases.findIndex((c: any) => c.test && this.expr(c.test, b) === v); if (i < 0) i = n.cases.findIndex((c: any) => !c.test); if (i < 0) return; for (; i < n.cases.length; i++) for (const x of n.cases[i].consequent) { const c = this.stmt(x, b, out); if (c) { if (c.t === BREAK && !c.label) return; return c; } } return; }
      case 'ClassDeclaration': s.decl(n.id.name, this.cls(n, s)); return;
    }
    throw new InterpError(`statement ${n.type} not supported`);
  }
  cls(n: any, s: Scope): Fn { const base = n.superClass ? this.expr(n.superClass, s) : null, ctor = n.body.body.find((m: any) => m.kind === 'constructor'); const proto = new Obj(base instanceof Fn ? (this.getp(base, 'prototype') as Obj) : null); const cf = ctor ? this.func(ctor.value, s) : null; const f: Fn = new Fn(n.id?.name ?? '', (self, args, nw) => { for (const m of n.body.body) if (m.type === 'PropertyDefinition' && !m.static) this.setp(self, m.computed ? this.key(this.expr(m.key, s)) : m.key.name ?? String(m.key.value), m.value ? this.expr(m.value, s) : undefined); if (cf) return cf.call(self, args, nw); if (base instanceof Fn) return base.call(self, args, nw); return undefined; }); f.p.set('prototype', proto); proto.p.set('constructor', f); for (const m of n.body.body) { if (m.kind === 'constructor' || m.type !== 'MethodDefinition') continue; const k = m.computed ? this.key(this.expr(m.key, s)) : m.key.name ?? String(m.key.value), t = m.static ? f : proto, fn = this.func(m.value, s); if (m.kind === 'get') (t.get ??= new Map()).set(k, fn); else if (m.kind === 'set') (t.set ??= new Map()).set(k, fn); else t.p.set(k, fn); } return f; }
  assign(t: any, v: any, s: Scope) { if (t.type === 'Identifier') { const x = s.find(t.name); if (x) { if (x.k) throw new Throw(this.err('TypeError', 'Assignment to constant variable.')); x.v = v; } else this.global.decl(t.name, v); } else if (t.type === 'MemberExpression') this.setp(this.expr(t.object, s), t.computed ? this.key(this.expr(t.property, s)) : t.property.name, v); else this.bind(t, v, s, 'var'); return v; }
  args(l: any[], s: Scope): any[] { const o: any[] = []; for (const a of l) if (a.type === 'SpreadElement') o.push(...this.iter(this.expr(a.argument, s))); else o.push(this.expr(a, s)); return o; }
  binop(op: string, a: any, b: any): any {
    switch (op) {
      case '+': { const x = this.prim(a), y = this.prim(b); if (typeof x === 'string' || typeof y === 'string') { const r = this.str(x) + this.str(y); if (r.length > 1 << 26) throw new InterpError('string too long'); return r; } if (typeof x === 'bigint' && typeof y === 'bigint') return x + y; return this.num(x) + this.num(y); }
      case '-': case '*': case '/': case '%': case '**': if (typeof a === 'bigint' && typeof b === 'bigint') return op === '-' ? a - b : op === '*' ? a * b : op === '/' ? a / b : op === '%' ? a % b : a ** b; { const x = this.num(a), y = this.num(b); return op === '-' ? x - y : op === '*' ? x * y : op === '/' ? x / y : op === '%' ? x % y : x ** y; }
      case '&': return this.num(a) & this.num(b); case '|': return this.num(a) | this.num(b); case '^': return this.num(a) ^ this.num(b); case '<<': return this.num(a) << this.num(b); case '>>': return this.num(a) >> this.num(b); case '>>>': return this.num(a) >>> this.num(b);
      case '===': return a === b; case '!==': return a !== b;
      case '==': case '!=': { let r: boolean; if (a instanceof Obj && b instanceof Obj) r = a === b; else if ((a === null || a === undefined) || (b === null || b === undefined)) r = (a === null || a === undefined) && (b === null || b === undefined); else r = (this.prim(a) as any) == (this.prim(b) as any); return op === '==' ? r : !r; } // eslint-disable-line eqeqeq
      case '<': case '>': case '<=': case '>=': { let x = this.prim(a), y = this.prim(b); if (!(typeof x === 'string' && typeof y === 'string')) { x = this.num(x); y = this.num(y); } return op === '<' ? x < y : op === '>' ? x > y : op === '<=' ? x <= y : x >= y; }
      case 'in': { const k = this.key(a); if (b instanceof Arr) return /^\d+$/.test(k) ? Number(k) < b.a.length : b.p.has(k); for (let x: Obj | null = b; x; x = x.proto) if (x.p.has(k)) return true; return false; }
      case 'instanceof': { const p = this.getp(b, 'prototype'); for (let x: Obj | null = a instanceof Obj ? a.proto : null; x; x = x.proto) if (x === p) return true; if (a instanceof Arr && b instanceof Fn && b.name === 'Array') return true; if (a instanceof Fn && b instanceof Fn && b.name === 'Function') return true; return a instanceof Obj && b instanceof Fn && b.name === 'Object'; }
    }
    throw new InterpError(`operator ${op}`);
  }
  expr(n: any, s: Scope): any {
    this.tick();
    switch (n.type) {
      case 'Literal': if (n.regex) return new Rx(this.rx(n.regex.pattern, n.regex.flags)); return n.bigint ? BigInt(n.bigint) : n.value;
      case 'Identifier': { const x = s.find(n.name); if (x) return x.v; if (n.name === 'undefined') return undefined; throw new Throw(this.err('ReferenceError', `${n.name} is not defined`)); }
      case 'ThisExpression': return s.find('this')?.v ?? this.globalObj;
      case 'TemplateLiteral': { let o = ''; n.quasis.forEach((q: any, i: number) => { o += q.value.cooked ?? ''; if (i < n.expressions.length) o += this.str(this.expr(n.expressions[i], s)); }); return o; }
      case 'ArrayExpression': { const a: any[] = []; for (const e of n.elements) { if (!e) a.push(undefined); else if (e.type === 'SpreadElement') a.push(...this.iter(this.expr(e.argument, s))); else a.push(this.expr(e, s)); } return new Arr(a); }
      case 'ObjectExpression': { const o = new Obj(); for (const p of n.properties) { if (p.type === 'SpreadElement') { const v = this.expr(p.argument, s); if (v instanceof Obj) for (const [k, x] of v.p) o.p.set(k, x); continue; } const k = p.computed ? this.key(this.expr(p.key, s)) : p.key.name ?? String(p.key.value); if (p.kind === 'get') (o.get ??= new Map()).set(k, this.func(p.value, s)); else if (p.kind === 'set') (o.set ??= new Map()).set(k, this.func(p.value, s)); else o.p.set(k, this.expr(p.value, s)); } return o; }
      case 'FunctionExpression': case 'ArrowFunctionExpression': return this.func(n, s);
      case 'ClassExpression': return this.cls(n, s);
      case 'UnaryExpression': { if (n.operator === 'typeof') { if (n.argument.type === 'Identifier' && !s.find(n.argument.name)) return 'undefined'; return this.typeOf(this.expr(n.argument, s)); } if (n.operator === 'delete') { if (n.argument.type === 'MemberExpression') { const o = this.expr(n.argument.object, s), k = n.argument.computed ? this.key(this.expr(n.argument.property, s)) : n.argument.property.name; if (o instanceof Arr && /^\d+$/.test(k)) delete o.a[Number(k)]; else if (o instanceof Obj) o.p.delete(k); } return true; } const v = this.expr(n.argument, s); switch (n.operator) { case '!': return !this.truthy(v); case '-': return typeof v === 'bigint' ? -v : -this.num(v); case '+': return this.num(v); case '~': return ~this.num(v); case 'void': return undefined; } break; }
      case 'BinaryExpression': return this.binop(n.operator, this.expr(n.left, s), this.expr(n.right, s));
      case 'LogicalExpression': { const l = this.expr(n.left, s); if (n.operator === '&&') return this.truthy(l) ? this.expr(n.right, s) : l; if (n.operator === '||') return this.truthy(l) ? l : this.expr(n.right, s); return l === null || l === undefined ? this.expr(n.right, s) : l; }
      case 'ConditionalExpression': return this.truthy(this.expr(n.test, s)) ? this.expr(n.consequent, s) : this.expr(n.alternate, s);
      case 'AssignmentExpression': { if (n.operator === '=') return this.assign(n.left, this.expr(n.right, s), s); const cur = this.expr(n.left, s); if (n.operator === '&&=') return this.truthy(cur) ? this.assign(n.left, this.expr(n.right, s), s) : cur; if (n.operator === '||=') return this.truthy(cur) ? cur : this.assign(n.left, this.expr(n.right, s), s); if (n.operator === '??=') return cur === null || cur === undefined ? this.assign(n.left, this.expr(n.right, s), s) : cur; return this.assign(n.left, this.binop(n.operator.slice(0, -1), cur, this.expr(n.right, s)), s); }
      case 'UpdateExpression': { const v = this.num(this.expr(n.argument, s)), r = n.operator === '++' ? v + 1 : v - 1; this.assign(n.argument, r, s); return n.prefix ? r : v; }
      case 'SequenceExpression': { let v: any; for (const e of n.expressions) v = this.expr(e, s); return v; }
      case 'MemberExpression': { const o = this.expr(n.object, s); if (n.optional && (o === null || o === undefined)) return undefined; return this.getp(o, n.computed ? this.key(this.expr(n.property, s)) : n.property.name); }
      case 'ChainExpression': return this.expr(n.expression, s);
      case 'CallExpression': {
        let self: any, f: any;
        if (n.callee.type === 'MemberExpression') { self = n.callee.object.type === 'Super' ? s.find('this')?.v : this.expr(n.callee.object, s); if (n.callee.optional && (self === null || self === undefined)) return undefined; f = this.getp(self, n.callee.computed ? this.key(this.expr(n.callee.property, s)) : n.callee.property.name); }
        else if (n.callee.type === 'Identifier' && n.callee.name === 'eval' && s.find('eval')?.v === this.evalFn) { const c = this.args(n.arguments, s)[0]; return typeof c === 'string' ? this.doEval(c, s) : c; }
        else f = this.expr(n.callee, s);
        if (n.optional && (f === null || f === undefined)) return undefined;
        return this.call(f, self, this.args(n.arguments, s));
      }
      case 'NewExpression': return this.construct(this.expr(n.callee, s), this.args(n.arguments, s));
      case 'ParenthesizedExpression': return this.expr(n.expression, s);
      case 'MetaProperty': return undefined;
    }
    throw new InterpError(`expression ${n.type} not supported`);
  }
  /** A regular expression of the program: any pattern is accepted, its matches go through rxRun. */
  rx(p: string, f: string): RegExp { return new RegExp(p, f); }
  /**
   * A match by an expression of the program, which may be built never to finish: under a time budget, unless V8's
   * linear-time fallback can take the expression over and the text is short (the cost then stays small).
   */
  rxRun<T>(r: RegExp, s: string, f: () => T): T {
    if (s.length <= 256 && linearFallback(r)) return f();
    try { return timeboxed(f, untrustedRegexMs()); } catch (e) { if (e instanceof TimeUp) throw new InterpError(`regular expression /${r.source.length > 60 ? r.source.slice(0, 60) + '…' : r.source}/${r.flags} stopped after ${duration(e.ms)}`); throw e; }
  }
  doEval(code: string, s: Scope): any { this.evals.push(code); return this.onEval ? this.onEval(code, s) : undefined; }
  evalFn!: Fn; globalObj = new Obj(); strM = new Map<string, Fn>(); numM = new Map<string, Fn>(); arrM = new Map<string, Fn>(); objM = new Map<string, Fn>(); fnM = new Map<string, Fn>(); rxM = new Map<string, Fn>();
  #builtins() {
    const g = this.global, F = (n: string, f: (self: any, a: any[], nw?: boolean) => any) => new Fn(n, f), N = (v: any) => this.num(v), S = (v: any) => this.str(v);
    const rxOf = (v: any): any => (v instanceof Rx ? v.r : S(v));
    for (const m of ['charAt', 'charCodeAt', 'codePointAt', 'indexOf', 'lastIndexOf', 'slice', 'substring', 'substr', 'toUpperCase', 'toLowerCase', 'trim', 'trimStart', 'trimEnd', 'startsWith', 'endsWith', 'includes', 'at', 'concat', 'normalize', 'localeCompare', 'toString', 'valueOf']) this.strM.set(m, F(m, (s, a) => (String.prototype as any)[m].apply(S(s), a.map((x) => (x instanceof Obj ? S(x) : x)))));
    this.strM.set('repeat', F('repeat', (s, a) => { const n = N(a[0]); if (S(s).length * n > 1 << 24) throw new InterpError('string too long'); return S(s).repeat(n); }));
    for (const m of ['padStart', 'padEnd'] as const) this.strM.set(m, F(m, (s, a) => S(s)[m](Math.min(N(a[0]), 1 << 20), a[1] === undefined ? ' ' : S(a[1]))));
    this.strM.set('split', F('split', (s, a) => { if (a[0] === undefined) return new Arr([S(s)]); const t = S(s), sep = rxOf(a[0]), n = a[1] === undefined ? undefined : N(a[1]); return new Arr(sep instanceof RegExp ? this.rxRun(sep, t, () => t.split(sep, n)) : t.split(sep, n)); }));
    this.strM.set('match', F('match', (s, a) => { const t = S(s), re = a[0] instanceof Rx ? a[0].r : this.rx(S(a[0]), ''), m = this.rxRun(re, t, () => t.match(re)); if (!m) return null; const r = new Arr([...m]); if (m.index !== undefined) r.p.set('index', m.index); return r; }));
    this.strM.set('search', F('search', (s, a) => { const t = S(s), re = a[0] instanceof Rx ? a[0].r : this.rx(S(a[0]), ''); return this.rxRun(re, t, () => t.search(re)); }));
    for (const m of ['replace', 'replaceAll'] as const) this.strM.set(m, F(m, (s, a) => { const fn = a[1], t = S(s), p = rxOf(a[0]), by = fn instanceof Fn ? (...x: any[]) => S(this.call(fn, undefined, x.filter((y) => typeof y !== 'object'))) : S(fn), go = () => (t as any)[m](p, by); return p instanceof RegExp ? this.rxRun(p, t, go) : go(); }));
    for (const [m, f] of [['toString', (s: any, a: any[]) => Number(s).toString(a[0] === undefined ? 10 : N(a[0]))], ['toFixed', (s: any, a: any[]) => Number(s).toFixed(N(a[0] ?? 0))], ['valueOf', (s: any) => s]] as const) this.numM.set(m, F(m, f as any));
    const A = (s: any): any[] => { if (s instanceof Arr) return s.a; throw new Throw(this.err('TypeError', 'not an array')); }, cb = (f: any, self?: any) => (v: any, i: number, _a?: any) => { this.tick(); return this.call(f, self, [v, i]); };
    for (const m of ['push', 'unshift', 'indexOf', 'lastIndexOf', 'includes', 'pop', 'shift', 'at'] as const) this.arrM.set(m, F(m, (s, a) => { const l = A(s); if (l.length > 1 << 24) throw new InterpError('array too large'); return (l as any)[m](...a); }));
    for (const m of ['slice', 'concat'] as const) this.arrM.set(m, F(m, (s, a) => new Arr((A(s) as any)[m](...a.map((x) => (x instanceof Arr && m === 'concat' ? x.a : x))))));
    this.arrM.set('splice', F('splice', (s, a) => new Arr((A(s) as any).splice(...a)))); this.arrM.set('reverse', F('reverse', (s) => { A(s).reverse(); return s; })); this.arrM.set('join', F('join', (s, a) => A(s).map((x) => (x === null || x === undefined ? '' : S(x))).join(a[0] === undefined ? ',' : S(a[0])))); this.arrM.set('toString', F('toString', (s) => S(s)));
    this.arrM.set('map', F('map', (s, a) => new Arr(A(s).map(cb(a[0]))))); this.arrM.set('filter', F('filter', (s, a) => new Arr(A(s).filter((v, i) => this.truthy(cb(a[0])(v, i)))))); this.arrM.set('forEach', F('forEach', (s, a) => { A(s).forEach(cb(a[0])); })); this.arrM.set('some', F('some', (s, a) => A(s).some((v, i) => this.truthy(cb(a[0])(v, i))))); this.arrM.set('every', F('every', (s, a) => A(s).every((v, i) => this.truthy(cb(a[0])(v, i))))); this.arrM.set('find', F('find', (s, a) => A(s).find((v, i) => this.truthy(cb(a[0])(v, i))))); this.arrM.set('findIndex', F('findIndex', (s, a) => A(s).findIndex((v, i) => this.truthy(cb(a[0])(v, i))))); this.arrM.set('reduce', F('reduce', (s, a) => { const f = (p: any, v: any, i: number) => { this.tick(); return this.call(a[0], undefined, [p, v, i]); }; return a.length > 1 ? A(s).reduce(f, a[1]) : A(s).reduce(f); })); this.arrM.set('sort', F('sort', (s, a) => { A(s).sort(a[0] instanceof Fn ? (x, y) => N(this.call(a[0], undefined, [x, y])) : (x, y) => (S(x) < S(y) ? -1 : S(x) > S(y) ? 1 : 0)); return s; })); this.arrM.set('fill', F('fill', (s, a) => { A(s).fill(a[0], a[1], a[2]); return s; })); this.arrM.set('flat', F('flat', (s) => new Arr(A(s).flatMap((x) => (x instanceof Arr ? x.a : [x]))))); this.arrM.set('keys', F('keys', (s) => new Arr(A(s).map((_, i) => i)))); this.arrM.set('entries', F('entries', (s) => new Arr(A(s).map((v, i) => new Arr([i, v])))));
    this.objM.set('hasOwnProperty', F('hasOwnProperty', (s, a) => (s instanceof Arr && /^\d+$/.test(S(a[0])) ? Number(S(a[0])) < s.a.length : s instanceof Obj && s.p.has(S(a[0]))))); this.objM.set('toString', this.objToString); this.objM.set('valueOf', F('valueOf', (s) => s));
    this.fnM.set('call', F('call', (s, a) => this.call(s, a[0], a.slice(1)))); this.fnM.set('apply', F('apply', (s, a) => this.call(s, a[0], a[1] instanceof Arr ? a[1].a : []))); this.fnM.set('bind', F('bind', (s, a) => F('bound', (_x, b) => this.call(s, a[0], [...a.slice(1), ...b])))); this.fnM.set('toString', F('toString', (s) => S(s)));
    this.rxM.set('test', F('test', (s, a) => { const re = (s as Rx).r, t = S(a[0]); return this.rxRun(re, t, () => re.test(t)); })); this.rxM.set('exec', F('exec', (s, a) => { const re = (s as Rx).r, t = S(a[0]), m = this.rxRun(re, t, () => re.exec(t)); if (!m) return null; const r = new Arr([...m]); r.p.set('index', m.index); return r; })); this.rxM.set('toString', F('toString', (s) => S(s)));
    const ns = (n: string, o: Record<string, any>, f?: Fn['call']) => { const x = f ? F(n, f) : new Obj(); for (const [k, v] of Object.entries(o)) x.p.set(k, v); g.decl(n, x); this.globalObj.p.set(n, x); return x; };
    const plain = (v: any, d = 0): any => (d > 50 ? null : v instanceof Arr ? v.a.map((x) => plain(x, d + 1)) : v instanceof Fn ? undefined : v instanceof Obj ? Object.fromEntries([...v.p].map(([k, x]) => [k, plain(x, d + 1)])) : v), wrap = (v: any): any => (Array.isArray(v) ? new Arr(v.map(wrap)) : v && typeof v === 'object' ? (() => { const o = new Obj(); for (const [k, x] of Object.entries(v)) o.p.set(k, wrap(x)); return o; })() : v);
    ns('String', { fromCharCode: F('fromCharCode', (_s, a) => String.fromCharCode(...a.map(N))), fromCodePoint: F('fromCodePoint', (_s, a) => String.fromCodePoint(...a.map(N))), raw: F('raw', (_s, a) => S(a[0])) }, (_s, a) => (a.length ? S(a[0]) : ''));
    ns('Number', { isInteger: F('isInteger', (_s, a) => Number.isInteger(a[0])), isNaN: F('isNaN', (_s, a) => Number.isNaN(a[0])), parseInt: F('parseInt', (_s, a) => parseInt(S(a[0]), a[1] && N(a[1]))), parseFloat: F('parseFloat', (_s, a) => parseFloat(S(a[0]))), MAX_SAFE_INTEGER: Number.MAX_SAFE_INTEGER }, (_s, a) => (a.length ? N(a[0]) : 0));
    ns('Boolean', {}, (_s, a) => this.truthy(a[0]));
    ns('Array', { isArray: F('isArray', (_s, a) => a[0] instanceof Arr), from: F('from', (_s, a) => { const n = a[0] instanceof Obj && !(a[0] instanceof Arr) && a[0].p.has('length') ? Array.from({ length: Math.min(1 << 20, N(a[0].p.get('length'))) }) : this.iter(a[0]).slice(); return new Arr(a[1] ? n.map((v, i) => this.call(a[1], undefined, [v, i])) : n); }), of: F('of', (_s, a) => new Arr(a)) }, (_s, a) => { const n = a.length === 1 && typeof a[0] === 'number' ? a[0] : -1; if (n > 1 << 22) throw new InterpError('array too large'); return new Arr(n >= 0 ? new Array(n) : a); });
    ns('Object', { keys: F('keys', (_s, a) => new Arr(a[0] instanceof Arr ? a[0].a.map((_, i) => String(i)) : a[0] instanceof Obj ? [...a[0].p.keys()] : [])), values: F('values', (_s, a) => new Arr(a[0] instanceof Arr ? a[0].a.slice() : a[0] instanceof Obj ? [...a[0].p.values()] : [])), entries: F('entries', (_s, a) => new Arr(a[0] instanceof Obj ? [...a[0].p].map(([k, v]) => new Arr([k, v])) : [])), assign: F('assign', (_s, a) => { for (const o of a.slice(1)) if (o instanceof Obj) for (const [k, v] of o.p) this.setp(a[0], k, v); return a[0]; }), create: F('create', (_s, a) => new Obj(a[0] instanceof Obj ? a[0] : null)), freeze: F('freeze', (_s, a) => a[0]), defineProperty: F('defineProperty', (_s, a) => { const d = a[2]; if (a[0] instanceof Obj && d instanceof Obj) { const gt = d.p.get('get'); if (gt) (a[0].get ??= new Map()).set(S(a[1]), gt); else a[0].p.set(S(a[1]), d.p.get('value')); } return a[0]; }), getPrototypeOf: F('getPrototypeOf', (_s, a) => (a[0] instanceof Obj ? a[0].proto : null)) }, (_s, a) => (a[0] instanceof Obj ? a[0] : new Obj()));
    ns('Math', Object.fromEntries(['abs', 'ceil', 'floor', 'round', 'trunc', 'max', 'min', 'pow', 'sqrt', 'log', 'exp', 'sin', 'cos', 'tan', 'sign', 'imul', 'clz32', 'fround', 'hypot', 'log2', 'log10', 'cbrt', 'atan2', 'atan'].map((m) => [m, F(m, (_s, a) => (Math as any)[m](...a.map(N)))]).concat([['PI', Math.PI], ['E', Math.E], ['random', F('random', () => 0.5)]] as any)));
    ns('JSON', { parse: F('parse', (_s, a) => { try { return wrap(JSON.parse(S(a[0]))); } catch (e: any) { throw new Throw(this.err('SyntaxError', e.message)); } }), stringify: F('stringify', (_s, a) => JSON.stringify(plain(a[0]))) });
    ns('RegExp', {}, (_s, a) => new Rx(this.rx(a[0] instanceof Rx ? a[0].r.source : S(a[0] ?? ''), a[1] ? S(a[1]) : '')));
    for (const e of ['Error', 'TypeError', 'RangeError', 'SyntaxError', 'ReferenceError']) ns(e, {}, (_s, a) => this.err(e, a[0] === undefined ? '' : S(a[0])));
    ns('Date', { now: F('now', () => 1700000000000) }, () => { const o = new Obj(); o.p.set('getTime', F('getTime', () => 1700000000000)); o.p.set('valueOf', F('valueOf', () => 1700000000000)); return o; });
    const coll = (n: string, map: boolean) => g.decl(n, F(n, (_s, a) => { const m = new Map<any, any>(), o: any = new Obj(); o.cls = n; if (a[0] instanceof Obj) for (const x of this.iter(a[0])) map ? m.set((x as Arr).a[0], (x as Arr).a[1]) : m.set(x, x); for (const [k, f] of Object.entries({ get: (k: any) => m.get(k), has: (k: any) => m.has(k), set: (k: any, v: any) => { m.set(k, v); return o; }, add: (k: any) => { m.set(k, k); return o; }, delete: (k: any) => m.delete(k), clear: () => m.clear() })) o.p.set(k, F(k, (_x: any, b: any[]) => (f as any)(...b))); (o.get = new Map()).set('size', F('size', () => m.size)); o.list = () => (map ? [...m].map(([k, v]) => new Arr([k, v])) : [...m.keys()]); o.p.set('forEach', F('forEach', (_x: any, b: any[]) => { for (const [k, v] of m) this.call(b[0], undefined, [v, k]); })); return o; }));
    coll('Map', true); coll('Set', false); coll('WeakMap', true); coll('WeakSet', false);
    const gl: [string, (a: any[]) => any][] = [['parseInt', (a) => parseInt(S(a[0]), a[1] === undefined ? undefined : N(a[1]))], ['parseFloat', (a) => parseFloat(S(a[0]))], ['isNaN', (a) => Number.isNaN(N(a[0]))], ['isFinite', (a) => Number.isFinite(N(a[0]))], ['decodeURIComponent', (a) => { try { return decodeURIComponent(S(a[0])); } catch (e: any) { throw new Throw(this.err('URIError', e.message)); } }], ['encodeURIComponent', (a) => encodeURIComponent(S(a[0]))], ['decodeURI', (a) => decodeURI(S(a[0]))], ['encodeURI', (a) => encodeURI(S(a[0]))], ['unescape', (a) => S(a[0]).replace(/%u([0-9a-f]{4})|%([0-9a-f]{2})/gi, (_m, u, h) => String.fromCharCode(parseInt(u ?? h, 16)))], ['escape', (a) => escape(S(a[0]))], ['atob', (a) => Buffer.from(S(a[0]), 'base64').toString('latin1')], ['btoa', (a) => Buffer.from(S(a[0]), 'latin1').toString('base64')], ['setTimeout', () => 0], ['setInterval', () => 0], ['clearTimeout', () => undefined], ['clearInterval', () => undefined], ['Symbol', (a) => `@@${a[0] ?? ''}`]];
    for (const [n, f] of gl) { const fn = F(n, (_s, a) => f(a)); g.decl(n, fn); this.globalObj.p.set(n, fn); }
    ns('console', Object.fromEntries(['log', 'warn', 'error', 'info', 'debug', 'table', 'trace', 'exception'].map((m) => [m, F(m, (_s, a) => { if (this.logs.length < 200) this.logs.push(a.map(S).join(' ').slice(0, 500)); })])));
    this.evalFn = F('eval', (_s, a) => (typeof a[0] === 'string' ? this.doEval(a[0], this.global) : a[0]));
    g.decl('eval', this.evalFn);
    const fnCtor = F('Function', (_s, a) => { const body = a.length ? S(a[a.length - 1]) : ''; this.evals.push(body); const m = body.replace(/\s/g, ''); if (m === 'returnthis' || m === 'return(function(){returnthis}())' || /^return\(function\(\)\{?.*\}?\)\(\)$/.test(m) || /constructor\("returnthis"\)\(\)/.test(m)) return F('anonymous', () => this.globalObj); return F('anonymous', () => undefined); });
    g.decl('Function', fnCtor); this.objM.set('constructor', fnCtor); this.fnM.set('constructor', fnCtor);
    g.decl('undefined', undefined, true); g.decl('NaN', NaN, true); g.decl('Infinity', Infinity, true);
    for (const n of ['window', 'self', 'globalThis', 'global', 'top', 'parent', 'frames']) g.decl(n, this.globalObj);
  }
}
function names(p: any): string[] { switch (p?.type) { case 'Identifier': return [p.name]; case 'ArrayPattern': return p.elements.flatMap(names); case 'ObjectPattern': return p.properties.flatMap((q: any) => names(q.type === 'RestElement' ? q.argument : q.value)); case 'AssignmentPattern': return names(p.left); case 'RestElement': return names(p.argument); } return []; }
export const isThrow = (e: any): e is { v: any } => e instanceof Throw;
