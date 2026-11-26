// Graphe d'un fichier ou d'un lot JavaScript : fonctions, références à une variable, imports, exports, dépendances entre modules.
import { parseJs, walk, print, unbundle, type Node } from './js.ts';

/** Conversion position → « ligne:colonne » (la ligne commence à 1). */
export function liner(src: string): (p: number) => string {
  const at = [0];
  for (let i = src.indexOf('\n'); i >= 0; i = src.indexOf('\n', i + 1)) at.push(i + 1);
  return (p) => { let lo = 0, hi = at.length - 1; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (at[m] <= p) lo = m; else hi = m - 1; } return `${lo + 1}:${p - at[lo]}`; };
}
const isFn = (n: Node) => n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression';
const keyName = (k: Node): string | undefined => (k?.type === 'Identifier' ? k.name : k?.type === 'PrivateIdentifier' ? `#${k.name}` : k?.type === 'Literal' ? String(k.value) : undefined);
const member = (n: Node): string => { if (!n) return ''; if (n.type === 'Identifier') return n.name; if (n.type === 'ThisExpression') return 'this'; if (n.type === 'Super') return 'super'; if (n.type === 'MemberExpression') { const o = member(n.object), p = n.computed ? (n.property.type === 'Literal' ? `[${JSON.stringify(n.property.value)}]` : '[…]') : `.${n.property.name}`; return o ? o + p : ''; } if (n.type === 'CallExpression') { const c = member(n.callee); return c ? `${c}()` : ''; } return ''; };
export interface JsFunc { name: string; line: string; size: number; params: string; kind: string; calls: string[]; start: number; end: number }
/** Nom d'une fonction d'après sa place : déclaration, variable, propriété, affectation, méthode. */
function fnName(n: Node, par: Node | null): string {
  if (n.id?.name) return n.id.name;
  if (!par) return '';
  if (par.type === 'VariableDeclarator') return par.id?.name ?? '';
  if (par.type === 'AssignmentExpression') return member(par.left);
  if (par.type === 'Property' || par.type === 'MethodDefinition' || par.type === 'PropertyDefinition') return keyName(par.key) ?? '';
  if (par.type === 'CallExpression') { const c = member(par.callee); return c ? `(argument de ${c})` : ''; }
  return '';
}
export function functions(src: string): JsFunc[] {
  const ast = parseJs(src), at = liner(src), out: JsFunc[] = [], cls: { name: string; end: number }[] = [], open: JsFunc[] = [];
  walk(ast, (n, par) => {
    while (cls.length && n.start >= cls[cls.length - 1].end) cls.pop();
    while (open.length && n.start >= open[open.length - 1].end) open.pop();
    if (n.type === 'ClassDeclaration' || n.type === 'ClassExpression') cls.push({ name: n.id?.name ?? (par?.type === 'VariableDeclarator' ? par.id?.name : '') ?? '', end: n.end });
    if (isFn(n)) {
      const base = fnName(n, par), inClass = par?.type === 'MethodDefinition' || par?.type === 'PropertyDefinition', f: JsFunc = { name: inClass && cls.length && cls[cls.length - 1].name ? `${cls[cls.length - 1].name}.${base}` : base || '(anonyme)', line: at(n.start), size: n.end - n.start, params: n.params.map((p: Node) => (p.type === 'Identifier' ? p.name : p.type === 'RestElement' ? `...${p.argument?.name ?? ''}` : p.type === 'AssignmentPattern' ? `${p.left?.name ?? '{…}'}=` : '{…}')).join(', '), kind: `${n.async ? 'async ' : ''}${n.generator ? 'générateur ' : ''}${n.type === 'ArrowFunctionExpression' ? 'fléchée' : inClass ? (({ get: 'accesseur', set: 'mutateur', constructor: 'constructeur' } as any)[par!.kind] ?? 'méthode') : 'fonction'}`, calls: [], start: n.start, end: n.end };
      out.push(f);
      open.push(f);
    } else if (n.type === 'CallExpression' || n.type === 'NewExpression') { const c = member(n.callee); if (c && open.length) { const l = open[open.length - 1].calls, t = n.type === 'NewExpression' ? `new ${c}` : c; if (l.length < 200 && !l.includes(t)) l.push(t); } }
  });
  return out;
}

// ---------- Portées et références ----------
interface Scope { vars: Map<string, Binding>; up?: Scope; fn: boolean }
export interface Binding { name: string; kind: string; decl: number; refs: { pos: number; use: string }[] }
/** Liaisons d'un programme, avec portées lexicales. */
export function bindings(ast: Node): Binding[] {
  const all: Binding[] = [], globals = new Map<string, Binding>();
  const add = (s: Scope, name: string, kind: string, decl: number): void => { if (s.vars.has(name)) return; const b: Binding = { name, kind, decl, refs: [] }; s.vars.set(name, b); all.push(b); };
  const fnScope = (s: Scope): Scope => { while (!s.fn && s.up) s = s.up; return s; };
  const pat = (p: Node, f: (id: Node) => void): void => { if (!p) return; switch (p.type) { case 'Identifier': f(p); break; case 'ObjectPattern': for (const q of p.properties) pat(q.type === 'RestElement' ? q.argument : q.value, f); break; case 'ArrayPattern': for (const q of p.elements) pat(q, f); break; case 'RestElement': pat(p.argument, f); break; case 'AssignmentPattern': pat(p.left, f); break; } };
  const kids = (n: Node, f: (c: Node, k: string) => void) => { for (const k in n) { if (k === 'type' || k === 'start' || k === 'end') continue; const v = n[k]; if (Array.isArray(v)) { for (const x of v) if (x && typeof x.type === 'string') f(x, k); } else if (v && typeof v.type === 'string') f(v, k); } };
  /** Déclarations remontées : var et fonctions dans la fonction, let/const/class dans le bloc. */
  const hoist = (n: Node, s: Scope, top: boolean): void => {
    if (n.type === 'VariableDeclaration') { const t = n.kind === 'var' ? fnScope(s) : s; if (n.kind === 'var' || top) for (const d of n.declarations) pat(d.id, (id) => add(t, id.name, n.kind, id.start)); if (n.kind === 'var') return; }
    if (n.type === 'FunctionDeclaration') { if (n.id) add(top ? s : fnScope(s), n.id.name, 'function', n.id.start); return; }
    if (n.type === 'ClassDeclaration') { if (top && n.id) add(s, n.id.name, 'class', n.id.start); return; }
    if (isFn(n) || n.type === 'ClassExpression') return;
    if (n.type === 'ImportDeclaration') { for (const q of n.specifiers) add(s, q.local.name, 'import', q.local.start); return; }
    if (top && n.type === 'ExportNamedDeclaration' && n.declaration) { hoist(n.declaration, s, true); return; }
    if (top && n.type === 'ExportDefaultDeclaration') { if (n.declaration?.id) add(s, n.declaration.id.name, 'function', n.declaration.id.start); return; }
    kids(n, (c) => hoist(c, s, false));
  };
  const use = (id: Node, s: Scope, how: string): void => { let q: Scope | undefined = s; while (q) { const b = q.vars.get(id.name); if (b) { if (b.decl !== id.start) b.refs.push({ pos: id.start, use: how }); return; } q = q.up; } let g = globals.get(id.name); if (!g) { g = { name: id.name, kind: 'global', decl: -1, refs: [] }; globals.set(id.name, g); all.push(g); } g.refs.push({ pos: id.start, use: how }); };
  const visit = (n: Node, s: Scope, par: Node | null, key: string): void => {
    if (isFn(n)) {
      const inner: Scope = { vars: new Map(), up: s, fn: true };
      if (n.type === 'FunctionExpression' && n.id) add(inner, n.id.name, 'function', n.id.start);
      for (const p of n.params) pat(p, (id) => add(inner, id.name, 'paramètre', id.start));
      if (n.body.type === 'BlockStatement') for (const b of n.body.body) hoist(b, inner, true);
      for (const p of n.params) visit(p, inner, n, 'params');
      if (n.body.type === 'BlockStatement') for (const b of n.body.body) visit(b, inner, n.body, 'body'); else visit(n.body, inner, n, 'body');
      return;
    }
    switch (n.type) {
      case 'BlockStatement': case 'StaticBlock': { const inner: Scope = { vars: new Map(), up: s, fn: n.type === 'StaticBlock' }; for (const b of n.body) hoist(b, inner, true); for (const b of n.body) visit(b, inner, n, 'body'); return; }
      case 'ForStatement': case 'ForInStatement': case 'ForOfStatement': { const inner: Scope = { vars: new Map(), up: s, fn: false }, h = n.init ?? n.left; if (h?.type === 'VariableDeclaration') hoist(h, inner, true); kids(n, (c, k) => visit(c, inner, n, k)); return; }
      case 'SwitchStatement': { visit(n.discriminant, s, n, 'discriminant'); const inner: Scope = { vars: new Map(), up: s, fn: false }; for (const q of n.cases) for (const b of q.consequent) hoist(b, inner, true); for (const q of n.cases) { if (q.test) visit(q.test, inner, q, 'test'); for (const b of q.consequent) visit(b, inner, q, 'consequent'); } return; }
      case 'CatchClause': { const inner: Scope = { vars: new Map(), up: s, fn: false }; if (n.param) pat(n.param, (id) => add(inner, id.name, 'catch', id.start)); if (n.param) visit(n.param, inner, n, 'param'); visit(n.body, inner, n, 'body'); return; }
      case 'ClassDeclaration': case 'ClassExpression': { const inner: Scope = n.type === 'ClassExpression' && n.id ? { vars: new Map(), up: s, fn: false } : s; if (inner !== s) add(inner, n.id.name, 'class', n.id.start); if (n.superClass) visit(n.superClass, s, n, 'superClass'); visit(n.body, inner, n, 'body'); return; }
      case 'MemberExpression': visit(n.object, s, n, 'object'); if (n.computed) visit(n.property, s, n, 'property'); return;
      case 'Property': case 'MethodDefinition': case 'PropertyDefinition': if (n.computed) visit(n.key, s, n, 'key'); if (n.value) visit(n.value, s, n, 'value'); return;
      case 'LabeledStatement': visit(n.body, s, n, 'body'); return;
      case 'BreakStatement': case 'ContinueStatement': case 'MetaProperty': case 'ImportDeclaration': return;
      case 'ExportNamedDeclaration': if (n.declaration) visit(n.declaration, s, n, 'declaration'); else if (!n.source) for (const q of n.specifiers) use(q.local, s, 'export'); return;
      case 'Identifier': {
        const how = !par ? 'lecture' : par.type === 'CallExpression' && key === 'callee' ? 'appel' : par.type === 'NewExpression' && key === 'callee' ? 'construction' : par.type === 'AssignmentExpression' && key === 'left' ? (par.operator === '=' ? 'écriture' : 'modification') : par.type === 'UpdateExpression' ? 'modification' : par.type === 'VariableDeclarator' && key === 'id' ? 'déclaration' : par.type === 'ClassDeclaration' && key === 'superClass' ? 'héritage' : par.type === 'UnaryExpression' && par.operator === 'typeof' ? 'typeof' : 'lecture';
        use(n, s, how);
        return;
      }
    }
    kids(n, (c, k) => visit(c, s, n, k));
  };
  const root: Scope = { vars: new Map(), fn: true };
  for (const b of ast.body) hoist(b, root, true);
  for (const b of ast.body) visit(b, root, ast, 'body');
  return all;
}
/** Références à un nom : variable (portées respectées) ou propriété « .nom ». */
export function references(src: string, name: string): any {
  const ast = parseJs(src), at = liner(src), line = (p: number) => { const s = src.lastIndexOf('\n', p) + 1, e = src.indexOf('\n', p); const a = Math.max(s, p - 60), b = Math.min(e < 0 ? src.length : e, p + 80); return src.slice(a, b).trim(); };
  const vars = bindings(ast).filter((b) => b.name === name).map((b) => ({ genre: b.kind, declaree: b.decl >= 0 ? at(b.decl) : 'globale', references: b.refs.length, usages: b.refs.slice(0, 300).map((r) => `${at(r.pos)} ${r.use} — ${line(r.pos)}`) }));
  const props: string[] = [];
  walk(ast, (n) => { if (props.length >= 300) return false; if (n.type === 'MemberExpression' && !n.computed && n.property.name === name) props.push(`${at(n.property.start)} accès — ${line(n.property.start)}`); else if ((n.type === 'Property' || n.type === 'MethodDefinition' || n.type === 'PropertyDefinition') && !n.computed && keyName(n.key) === name) props.push(`${at(n.key.start)} définition — ${line(n.key.start)}`); });
  return { nom: name, variables: vars, proprietes: props };
}

// ---------- Imports, exports, modules ----------
export interface ImportRef { module: string; kind: string; names: string[]; line: string }
export function imports(src: string): ImportRef[] {
  const ast = parseJs(src), at = liner(src), out: ImportRef[] = [];
  walk(ast, (n, par) => {
    if (n.type === 'ImportDeclaration') out.push({ module: String(n.source.value), kind: 'import', names: n.specifiers.map((s: Node) => (s.type === 'ImportDefaultSpecifier' ? `défaut → ${s.local.name}` : s.type === 'ImportNamespaceSpecifier' ? `* → ${s.local.name}` : keyName(s.imported) === s.local.name ? s.local.name : `${keyName(s.imported)} → ${s.local.name}`)), line: at(n.start) });
    else if ((n.type === 'ExportNamedDeclaration' || n.type === 'ExportAllDeclaration') && n.source) out.push({ module: String(n.source.value), kind: 'réexport', names: n.type === 'ExportAllDeclaration' ? ['*'] : n.specifiers.map((s: Node) => keyName(s.exported) ?? ''), line: at(n.start) });
    else if (n.type === 'ImportExpression') out.push({ module: n.source.type === 'Literal' ? String(n.source.value) : print(n.source).slice(0, 80), kind: 'import()', names: [], line: at(n.start) });
    else if (n.type === 'CallExpression' && n.callee.type === 'Identifier' && /^(require|__require|importScripts)$/.test(n.callee.name) && n.arguments[0]) { const a = n.arguments[0]; out.push({ module: a.type === 'Literal' ? String(a.value) : print(a).slice(0, 80), kind: n.callee.name, names: par?.type === 'VariableDeclarator' ? (par.id.type === 'ObjectPattern' ? par.id.properties.map((p: Node) => keyName(p.key) ?? '') : [par.id.name]) : par?.type === 'MemberExpression' && !par.computed ? [par.property.name] : [], line: at(n.start) }); }
    else if (n.type === 'NewExpression' && n.callee.type === 'Identifier' && /^(Worker|SharedWorker)$/.test(n.callee.name) && n.arguments[0]) out.push({ module: n.arguments[0].type === 'Literal' ? String(n.arguments[0].value) : print(n.arguments[0]).slice(0, 80), kind: n.callee.name, names: [], line: at(n.start) });
  });
  return out;
}
export interface ExportShape { name: string; kind: string; shape: string; line: string }
/** Forme d'une valeur exportée : fonction (paramètres), classe (membres), objet (clés), littéral. */
function shapeOf(v: Node | undefined, decls: Map<string, Node>, deep = 0): { kind: string; shape: string } {
  if (!v || deep > 4) return { kind: 'valeur', shape: '' };
  if (v.type === 'Identifier') { const d = decls.get(v.name); return d && d !== v ? shapeOf(d, decls, deep + 1) : { kind: 'référence', shape: v.name }; }
  if (isFn(v)) return { kind: `${v.async ? 'async ' : ''}fonction`, shape: `(${v.params.length}) ${v.params.map((p: Node) => (p.type === 'Identifier' ? p.name : p.type === 'RestElement' ? '...' : p.type === 'AssignmentPattern' ? `${p.left?.name ?? '{…}'}?` : '{…}')).join(', ')}` };
  if (v.type === 'ClassDeclaration' || v.type === 'ClassExpression') return { kind: 'classe', shape: v.body.body.map((m: Node) => `${m.static ? 'static ' : ''}${keyName(m.key) ?? '[…]'}${m.type === 'MethodDefinition' ? `(${m.value.params.length})` : ''}`).filter((s: string) => !s.startsWith('#')).sort().join(', ') };
  if (v.type === 'ObjectExpression') return { kind: 'objet', shape: v.properties.map((p: Node) => keyName(p.key) ?? '…').sort().join(', ') };
  if (v.type === 'ArrayExpression') return { kind: 'tableau', shape: `${v.elements.length} éléments` };
  if (v.type === 'Literal') return { kind: typeof v.value, shape: String(v.raw ?? v.value).slice(0, 60) };
  if (v.type === 'NewExpression') return { kind: 'instance', shape: member(v.callee) };
  if (v.type === 'CallExpression') return { kind: 'appel', shape: member(v.callee) };
  return { kind: 'valeur', shape: '' };
}
export function exportsOf(src: string): ExportShape[] {
  const ast = parseJs(src), at = liner(src), out = new Map<string, ExportShape>(), decls = new Map<string, Node>();
  walk(ast, (n) => { if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init && !decls.has(n.id.name)) decls.set(n.id.name, n.init); else if ((n.type === 'FunctionDeclaration' || n.type === 'ClassDeclaration') && n.id && !decls.has(n.id.name)) decls.set(n.id.name, n); });
  const put = (name: string, v: Node | undefined, pos: number) => { if (!out.has(name) || out.get(name)!.kind === 'valeur') out.set(name, { name, ...shapeOf(v, decls), line: at(pos) }); };
  const getter = (f: Node): Node | undefined => (f?.type === 'ArrowFunctionExpression' && f.body.type !== 'BlockStatement' ? f.body : f?.body?.body?.find((s: Node) => s.type === 'ReturnStatement')?.argument);
  walk(ast, (n) => {
    if (n.type === 'ExportNamedDeclaration') { if (n.declaration) { if (n.declaration.type === 'VariableDeclaration') for (const d of n.declaration.declarations) put(d.id.name ?? '{…}', d.init, n.start); else put(n.declaration.id.name, n.declaration, n.start); } else for (const s of n.specifiers) put(keyName(s.exported) ?? '', n.source ? undefined : s.local, n.start); }
    else if (n.type === 'ExportDefaultDeclaration') put('default', n.declaration, n.start);
    else if (n.type === 'ExportAllDeclaration') put(n.exported ? (keyName(n.exported) ?? '') : `* de ${n.source.value}`, undefined, n.start);
    else if (n.type === 'AssignmentExpression') {
      const l = member(n.left);
      if (l === 'module.exports') { if (n.right.type === 'ObjectExpression') for (const p of n.right.properties) { const k = keyName(p.key); if (k) put(k, p.value, p.start); } else put('default', n.right, n.start); }
      else { const m = l.match(/^(?:module\.)?exports\.([\w$]+)$/); if (m && m[1] !== '__esModule') put(m[1], n.right, n.start); }
    } else if (n.type === 'CallExpression') {
      const c = member(n.callee);
      if (c === 'Object.defineProperty' && /^(module\.)?exports$/.test(member(n.arguments[0])) && n.arguments[1]?.type === 'Literal' && n.arguments[1].value !== '__esModule') { const d = n.arguments[2]?.properties ?? [], g = d.find((p: Node) => keyName(p.key) === 'get')?.value, v = d.find((p: Node) => keyName(p.key) === 'value')?.value; put(String(n.arguments[1].value), g ? getter(g) : v, n.start); }
      else if (/(^|\.)(d|__export)$/.test(c) && n.arguments[1]?.type === 'ObjectExpression') for (const p of n.arguments[1].properties) { const k = keyName(p.key); if (k && isFn(p.value ?? {})) put(k, getter(p.value), p.start); }
    }
  });
  return [...out.values()];
}
/** Écarts entre les exports de deux versions. */
export function compareExports(a: string, b: string): any {
  const A = new Map(exportsOf(a).map((x) => [x.name, x])), B = new Map(exportsOf(b).map((x) => [x.name, x]));
  return { ajoutes: [...B.values()].filter((x) => !A.has(x.name)).map((x) => `${x.name} : ${x.kind} ${x.shape}`), retires: [...A.values()].filter((x) => !B.has(x.name)).map((x) => `${x.name} : ${x.kind} ${x.shape}`), modifies: [...A.values()].flatMap((x) => { const y = B.get(x.name); return y && (y.kind !== x.kind || y.shape !== x.shape) ? [`${x.name} : ${x.kind} ${x.shape} → ${y.kind} ${y.shape}`] : []; }), identiques: [...A.values()].filter((x) => { const y = B.get(x.name); return y && y.kind === x.kind && y.shape === x.shape; }).length };
}
/** Dépendances entre modules d'un lot (ou imports d'un module seul), cycles compris. */
export function moduleGraph(src: string): { kind: string; nodes: { id: string; name?: string; size: number; in: number; out: number }[]; edges: { from: string; to: string }[]; cycles: string[][]; roots: string[]; external: string[] } {
  const u = (() => { try { return unbundle(src); } catch { return { kind: 'module', modules: [], entry: undefined }; } })();
  if (u.modules.length < 2) { const im = imports(src), ext = [...new Set(im.map((x) => x.module))]; return { kind: 'module', nodes: [{ id: '(ce fichier)', size: src.length, in: 0, out: ext.length }], edges: ext.map((to) => ({ from: '(ce fichier)', to })), cycles: [], roots: ['(ce fichier)'], external: ext }; }
  const ids = new Set(u.modules.map((m) => m.id)), real = (d: string) => { const p = d.lastIndexOf(' → '), t = p >= 0 ? d.slice(p + 3) : d; return ids.has(t) ? t : d; }, edges = u.modules.flatMap((m) => [...new Set(m.deps.map(real))].map((to) => ({ from: m.id, to }))), inn = new Map<string, number>(), adj = new Map<string, string[]>();
  for (const e of edges) { inn.set(e.to, (inn.get(e.to) ?? 0) + 1); if (ids.has(e.to)) adj.set(e.from, [...(adj.get(e.from) ?? []), e.to]); }
  // Composantes fortement connexes (Tarjan, sans récursion)
  const idx = new Map<string, number>(), low = new Map<string, number>(), on = new Set<string>(), st: string[] = [], cycles: string[][] = [];
  let n = 0;
  for (const r of ids) {
    if (idx.has(r)) continue;
    const work: { v: string; i: number }[] = [{ v: r, i: 0 }];
    while (work.length) {
      const w = work[work.length - 1], nb = adj.get(w.v) ?? [];
      if (w.i === 0) { idx.set(w.v, n); low.set(w.v, n++); st.push(w.v); on.add(w.v); }
      let pushed = false;
      for (; w.i < nb.length;) { const x = nb[w.i++]; if (!idx.has(x)) { work.push({ v: x, i: 0 }); pushed = true; break; } if (on.has(x)) low.set(w.v, Math.min(low.get(w.v)!, idx.get(x)!)); }
      if (pushed) continue;
      work.pop();
      if (work.length) { const p = work[work.length - 1].v; low.set(p, Math.min(low.get(p)!, low.get(w.v)!)); }
      if (low.get(w.v) === idx.get(w.v)) { const c: string[] = []; for (;;) { const x = st.pop()!; on.delete(x); c.push(x); if (x === w.v) break; } if (c.length > 1 || adj.get(w.v)?.includes(w.v)) cycles.push(c.reverse()); }
    }
  }
  return { kind: u.kind === 'inconnu' ? 'lot de modules' : u.kind, nodes: u.modules.map((m) => ({ id: m.id, name: m.name, size: m.code.length, in: inn.get(m.id) ?? 0, out: new Set(m.deps).size })), edges, cycles, roots: u.modules.filter((m) => !inn.get(m.id)).map((m) => m.id), external: [...new Set(edges.map((e) => e.to).filter((x) => !ids.has(x)))] };
}
/** Suit une chaîne ou un nom dans le code : où il entre, par quelles fonctions il passe, ce qui l'utilise. */
export function traceSemantics(src: string, what: string): any {
  const ast = parseJs(src), at = liner(src), fns = functions(src), owner = (p: number) => { let b: JsFunc | undefined; for (const f of fns) if (f.start <= p && p < f.end && (!b || f.size < b.size)) b = f; return b; };
  const hits: { pos: number; what: string; f?: JsFunc }[] = [], q = what.toLowerCase();
  walk(ast, (n) => { if (hits.length > 400) return false; const s = n.type === 'Literal' && typeof n.value === 'string' ? n.value : n.type === 'TemplateElement' ? n.value.cooked : n.type === 'Identifier' ? n.name : undefined; if (typeof s === 'string' && s.toLowerCase().includes(q)) hits.push({ pos: n.start, what: `${n.type === 'Identifier' ? 'nom' : 'chaîne'} ${s.slice(0, 80)}`, f: owner(n.start) }); });
  const involved = [...new Set(hits.map((h) => h.f).filter((f): f is JsFunc => !!f))], names = new Set(involved.map((f) => f.name.split('.').pop()!).filter((s) => s && !s.startsWith('(')));
  const callers = fns.filter((f) => f.calls.some((c) => names.has(c.replace(/^new /, '').split('.').pop()!)) && !involved.includes(f));
  return { recherche: what, occurrences: hits.slice(0, 120).map((h) => `${at(h.pos)} ${h.what}${h.f ? ` — dans ${h.f.name}` : ''}`), fonctions: involved.slice(0, 60).map((f) => ({ nom: f.name, position: f.line, parametres: f.params, appelle: f.calls.slice(0, 20) })), appelants: callers.slice(0, 60).map((f) => ({ nom: f.name, position: f.line })) };
}
