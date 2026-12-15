// JavaScript: formatting, analysis, unbundling, static deobfuscation, source maps, comparison.
import * as acorn from 'acorn';
import { generate } from 'astring';
import { Interp, Arr, Fn, Obj, Scope } from './interp.ts';
import { cutList, cutText, plural } from '../util/cut.ts';
import { cutTail } from '../util/scan.ts';
import { duration, timeboxed, TimeUp } from '../util/regexguard.ts';

/**
 * Time budget of one run of the interpreter over the analyzed code (packer, string-array decoding). Its step limit
 * already bounds the work (60 million steps take about a second); this stops what steps do not count: a slow native
 * operation repeated, a regular expression that backtracks.
 */
const JS_RUN_MS = 60_000;

export type Node = any;
export function parseJs(src: string): Node {
  const s = src.replace(/^#!.*\n/, (m) => '//' + m.slice(2));
  let last: any;
  for (const sourceType of ['module', 'script'] as const) { try { return acorn.parse(s, { ecmaVersion: 'latest', sourceType, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true, allowImportExportEverywhere: true, allowHashBang: true }); } catch (e) { last = e; } }
  throw new Error(`Unreadable JavaScript: ${last.message}`);
}
export const print = (n: Node) => generate(n, { indent: '  ' });
export function walk(n: Node, f: (n: Node, parent: Node | null, key: string, idx?: number) => boolean | void, parent: Node | null = null, key = '', idx?: number): void {
  if (!n || typeof n !== 'object' || typeof n.type !== 'string') return;
  if (f(n, parent, key, idx) === false) return;
  for (const k of Object.keys(n)) { const v = n[k]; if (k === 'type' || k === 'start' || k === 'end' || k === 'regex') continue; if (Array.isArray(v)) for (let i = 0; i < v.length; i++) walk(v[i], f, n, k, i); else if (v && typeof v === 'object' && typeof v.type === 'string') walk(v, f, n, k); }
}
/** Transforms bottom-up: f returns a replacement node or undefined. */
export function rewrite(n: Node, f: (n: Node) => Node | undefined | null): Node {
  if (!n || typeof n !== 'object' || typeof n.type !== 'string') return n;
  for (const k of Object.keys(n)) { const v = n[k]; if (k === 'type' || k === 'regex') continue; if (Array.isArray(v)) { const o: Node[] = []; for (const x of v) { if (x && typeof x === 'object' && typeof x.type === 'string') { const r = rewrite(x, f); if (Array.isArray(r)) o.push(...r); else if (r !== null) o.push(r); } else o.push(x); } n[k] = o; } else if (v && typeof v === 'object' && typeof v.type === 'string') { const r = rewrite(v, f); n[k] = Array.isArray(r) ? { type: 'BlockStatement', body: r } : r ?? { type: 'EmptyStatement' }; } }
  const r = f(n);
  return r === undefined ? n : r;
}
const lit = (v: any): Node => (typeof v === 'number' && (v < 0 || Object.is(v, -0)) ? { type: 'UnaryExpression', operator: '-', prefix: true, argument: lit(-v) } : typeof v === 'number' && !Number.isFinite(v) ? { type: 'Identifier', name: String(v) } : v === undefined ? { type: 'UnaryExpression', operator: 'void', prefix: true, argument: lit(0) } : { type: 'Literal', value: v, raw: typeof v === 'string' ? JSON.stringify(v) : String(v) });
const constOf = (n: Node): { v: any } | null => { if (n?.type === 'Literal' && !n.regex && n.bigint === undefined) return { v: n.value }; if (n?.type === 'UnaryExpression') { const a = constOf(n.argument); if (a && typeof a.v === 'number') { if (n.operator === '-') return { v: -a.v }; if (n.operator === '+') return { v: a.v }; if (n.operator === '~') return { v: ~a.v }; } if (n.operator === '!' && a) return { v: !a.v }; if (n.operator === '!' && n.argument.type === 'ArrayExpression') return { v: false }; if (n.operator === 'void' && a) return { v: undefined }; } if (n?.type === 'TemplateLiteral' && !n.expressions.length) return { v: n.quasis[0].value.cooked }; return null; };

// ---------- Analysis ----------
export interface JsReport { lines: number; size: number; modules: string[]; imports: string[]; exports: string[]; urls: string[]; api_paths: string[]; functions: number; classes: string[]; obfuscation: string[]; packer?: string; sourcemap?: string; globals: string[]; storage: string[]; events: string[]; messages: string[] }
export function analyzeJs(src: string): JsReport {
  const r: JsReport = { lines: src.split('\n').length, size: src.length, modules: [], imports: [], exports: [], urls: [], api_paths: [], functions: 0, classes: [], obfuscation: [], globals: [], storage: [], events: [], messages: [] };
  r.sourcemap = src.match(/\/\/[#@]\s*sourceMappingURL=(\S+)/)?.[1];
  r.packer = bundler(src);
  const add = (l: string[], v: string, max = 400) => { if (l.length < max && !l.includes(v)) l.push(v); };
  for (const m of src.matchAll(/\b(?:https?|wss?|ftp):\/\/[\w.-]+(?::\d+)?[^\s"'`<>\\)]*/g)) add(r.urls, cutText(m[0], 300));
  let ast: Node;
  try { ast = parseJs(src); } catch (e: any) { r.messages.push(e.message); return r; }
  let hexNames = 0, idents = 0;
  walk(ast, (n) => {
    switch (n.type) {
      case 'ImportDeclaration': add(r.imports, n.source.value); break;
      case 'ImportExpression': add(r.imports, n.source.value ?? print(n.source)); break;
      case 'ExportNamedDeclaration': for (const s of n.specifiers) add(r.exports, s.exported.name ?? s.exported.value); if (n.declaration) for (const d of n.declaration.declarations ?? [n.declaration]) if (d.id?.name) add(r.exports, d.id.name); break;
      case 'ExportDefaultDeclaration': add(r.exports, 'default'); break;
      case 'ExportAllDeclaration': add(r.exports, `* from ${n.source.value}`); break;
      case 'FunctionDeclaration': case 'FunctionExpression': case 'ArrowFunctionExpression': r.functions++; break;
      case 'ClassDeclaration': case 'ClassExpression': if (n.id) add(r.classes, n.id.name + (n.superClass ? ` extends ${cutText(print(n.superClass), 60)}` : '')); break;
      case 'Identifier': idents++; if (/^_0x[0-9a-f]+$/i.test(n.name)) hexNames++; break;
      case 'CallExpression': {
        const c = n.callee, nm = c.type === 'Identifier' ? c.name : c.type === 'MemberExpression' && !c.computed ? c.property.name : '', a0 = n.arguments[0] && constOf(n.arguments[0])?.v;
        if (nm === 'require' && typeof a0 === 'string') add(r.imports, a0);
        if (/^(fetch|get|post|put|delete|patch|request|ajax|open|axios|\$http)$/.test(nm) && typeof a0 === 'string' && /^(\/|https?:|\.)/.test(a0)) add(r.api_paths, a0);
        if (nm === 'open' && typeof a0 === 'string' && /^(GET|POST|PUT|DELETE|PATCH)$/i.test(a0)) { const u = constOf(n.arguments[1])?.v; if (typeof u === 'string') add(r.api_paths, `${a0} ${u}`); }
        if (/^(getItem|setItem|removeItem)$/.test(nm) && typeof a0 === 'string') add(r.storage, a0);
        if (nm === 'addEventListener' && typeof a0 === 'string') add(r.events, a0);
        break;
      }
      case 'Literal': if (typeof n.value === 'string' && /^\/(api|v\d|rest|graphql|auth|user|admin)[\w/.{}:-]*$/i.test(n.value)) add(r.api_paths, n.value); break;
      case 'TemplateLiteral': { const t = n.quasis.map((q: any) => q.value.cooked).join('{…}'); if (/^(https?:\/\/|\/(api|v\d))/.test(t)) add(r.api_paths, cutText(t, 200)); break; }
      case 'AssignmentExpression': if (n.left.type === 'MemberExpression') { const t = print(n.left); if (/^(module\.)?exports(\.|$)/.test(t)) add(r.exports, t.replace(/^(module\.)?exports\.?/, '') || 'module.exports'); if (/^(window|globalThis|self)\.\w+$/.test(t)) add(r.globals, t); } break;
    }
  });
  if (hexNames > 20 && hexNames / idents > 0.05) r.obfuscation.push('_0x… names (obfuscator.io or equivalent)');
  if (/while\s*\(\s*!!?\[\]\s*\)|while\s*\(\s*true\s*\)\s*\{\s*switch\s*\(\s*\w+\[\w+\+\+\]\s*\)/.test(src)) r.obfuscation.push('control-flow flattening');
  if (/eval\(function\(p,a,c,k,e,[dr]\)/.test(src)) r.obfuscation.push('Dean Edwards packer (p,a,c,k,e,d)');
  if (/^[\s\[\]()!+]{200,}$/.test(src.slice(0, 2000))) r.obfuscation.push('JSFuck');
  if (/ﾟωﾟ/.test(src)) r.obfuscation.push('AAEncode');
  if (/\$=~\[\];\$=\{___:/.test(src.replace(/\s/g, ''))) r.obfuscation.push('JJEncode');
  if ((src.match(/\\x[0-9a-f]{2}/gi)?.length ?? 0) > 200) r.obfuscation.push('strings in \\x..');
  if (/\bnew Function\(|\beval\(/.test(src)) r.obfuscation.push('code built at run time (eval / Function)');
  if (/debugger;?\s*\}|constructor\(["']debugger["']\)/.test(src)) r.obfuscation.push('anti-debugging');
  return r;
}
export function bundler(s: string): string | undefined {
  if (/__webpack_require__|webpackJsonp|webpackChunk|\(self\.webpackChunk/.test(s)) return 'webpack'; if (/parcelRequire/.test(s)) return 'Parcel'; if (/__d\(function\s*\(g,\s*r|__r\(\d+\)|__METRO_GLOBAL_PREFIX__/.test(s)) return 'Metro (React Native)'; if (/__commonJS\s*=|__toESM\s*=|__export\s*=\s*\(/.test(s)) return 'esbuild'; if (/System\.register\(/.test(s)) return 'SystemJS'; if (/\(function\(\)\{function r\(e,n,t\)|\(function e\(t,n,r\)\{function s\(o,u\)/.test(s)) return 'Browserify'; if (/__vite__|import\.meta\.env|__vitePreload/.test(s)) return 'Vite / Rollup'; if (/TURBOPACK|__turbopack_/.test(s)) return 'Turbopack'; if (/goog\.provide|goog\.module/.test(s)) return 'Closure Library'; if (/\$jscomp/.test(s)) return 'Closure Compiler'; if (/define\(\s*\[["']/.test(s)) return 'AMD / RequireJS';
  return undefined;
}

// ---------- Unbundling ----------
export interface JsModule { id: string; code: string; deps: string[]; name?: string }
export function unbundle(src: string): { kind: string; modules: JsModule[]; entry?: string; stopped?: boolean } {
  const ast = parseJs(src), mods: JsModule[] = [];
  let kind = bundler(src) ?? 'unknown', entry: string | undefined, stopped = false;
  // Minified webpack runtime, without any original name: “modules[id](m, m.exports, require)”
  const rt = src.match(/\b([\w$]+)\[([\w$]+)\](?:\.call\([\w$]+\.exports\s*,|\()\s*([\w$]+),\s*\3\.exports,\s*([\w$]+)\)/), modVar = rt && /exports:\s*\{\}/.test(src) ? rt[1] : '';
  if (modVar && kind === 'unknown') kind = 'webpack';
  const isFn = (n: Node) => n && (n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression');
  const put = (id: string, fn: Node, rename: string[]) => {
    if (mods.some((m) => m.id === id)) return;
    const map = new Map<string, string>();
    fn.params.forEach((p: any, i: number) => { if (p.type === 'Identifier' && rename[i] && p.name !== rename[i]) map.set(p.name, rename[i]); });
    const deps = new Set<string>(), req = fn.params[rename.indexOf('require')]?.name;
    if (map.size) renameIn(fn, map);
    const rn = req ? 'require' : null;
    walk(fn.body, (n) => { if (n.type === 'CallExpression' && rn) { const c = n.callee, v = n.arguments[0] && constOf(n.arguments[0])?.v; if (c.type === 'Identifier' && c.name === 'require' && v !== undefined) deps.add(String(v)); if (c.type === 'MemberExpression' && c.object.name === 'require' && v !== undefined && /^(t|e|n|bind)$/.test(c.property?.name ?? '') && (typeof v === 'number' || typeof v === 'string')) deps.add(String(v)); } });
    const body = fn.body.type === 'BlockStatement' ? { type: 'Program', body: fn.body.body } : { type: 'Program', body: [{ type: 'ExpressionStatement', expression: fn.body }] };
    mods.push({ id, code: print(body), deps: [...deps] });
  };
  const table = (o: Node, rename: string[]): boolean => { if (o?.type === 'ObjectExpression') { const ps = o.properties.filter((p: any) => p.type === 'Property' && (isFn(p.value) || (p.value.type === 'ArrayExpression' && isFn(p.value.elements[0])))); if (ps.length < 1 || ps.length < o.properties.length * 0.6) return false; for (const p of ps) { const id = String(p.key.name ?? p.key.value); if (isFn(p.value)) put(id, p.value, rename); else put(id, p.value.elements[0], ['require', 'module', 'exports']); } return true; } if (o?.type === 'ArrayExpression') { const fs = o.elements.filter(isFn); if (fs.length < 2 || fs.length < o.elements.filter(Boolean).length * 0.6) return false; o.elements.forEach((e: any, i: number) => { if (isFn(e)) put(String(i), e, rename); }); return true; } return false; };
  const WP = ['module', 'exports', 'require'];
  walk(ast, (n) => {
    if (mods.length > 50000) { stopped = true; return false; }
    // Metro: __d(function (global, require, importDefault, importAll, module, exports, deps) {...}, id, [deps])
    if (n.type === 'CallExpression' && n.callee.type === 'Identifier' && n.callee.name === '__d' && isFn(n.arguments[0])) { const id = constOf(n.arguments[1])?.v; kind = 'Metro (React Native)'; put(String(id), n.arguments[0], ['global', 'require', 'importDefault', 'importAll', 'module', 'exports', 'dependencyMap']); const d = n.arguments[2]; const m = mods[mods.length - 1]; if (m && d?.type === 'ArrayExpression') m.deps = d.elements.map((e: any) => String(constOf(e)?.v)); return false; }
    // webpack 5: var __webpack_modules__ = {...}
    if (n.type === 'VariableDeclarator' && n.id.name && (n.init?.type === 'ObjectExpression' || n.init?.type === 'ArrayExpression') && (n.id.name === '__webpack_modules__' || (modVar && n.id.name === modVar) || (kind === 'webpack' && n.init.properties?.length > 1 && n.init.properties.every((p: any) => p.type === 'Property' && isFn(p.value) && p.value.params.length <= 3)))) { if (table(n.init, WP)) return false; }
    // webpack 4: (function(modules){...})([...]) / ({...})
    if (n.type === 'CallExpression' && isFn(n.callee) && n.arguments.length === 1 && n.callee.params.length === 1 && (kind === 'webpack' || /[.]call\(\w+[.]exports,/.test(src.slice(n.callee.start, Math.min(n.callee.end, n.callee.start + 3000))))) { if (table(n.arguments[0], WP)) { const m = src.slice(n.callee.start, n.callee.end).match(/\.s\s*=\s*("[^"]+"|\d+)/); entry = m?.[1]?.replace(/"/g, ''); kind = 'webpack'; return false; } }
    // webpack chunks: (self.webpackChunk = ...).push([[ids], {...}])
    if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression' && n.callee.property.name === 'push' && n.arguments[0]?.type === 'ArrayExpression' && n.arguments[0].elements.length >= 2) { if (table(n.arguments[0].elements[1], WP)) { kind = 'webpack (fragment)'; return false; } }
    // Browserify: (function(){...})()({1:[function(require,module,exports){...},{"./x":2}]},{},[1])
    if (n.type === 'CallExpression' && n.arguments.length === 3 && n.arguments[0]?.type === 'ObjectExpression' && n.arguments[0].properties.length && n.arguments[0].properties.every((p: any) => p.value?.type === 'ArrayExpression' && isFn(p.value.elements[0]))) { for (const p of n.arguments[0].properties) { const id = String(p.key.name ?? p.key.value); put(id, p.value.elements[0], ['require', 'module', 'exports']); const d = p.value.elements[1]; const m = mods.find((x) => x.id === id); if (m && d?.type === 'ObjectExpression') m.deps = d.properties.map((q: any) => `${q.key.name ?? q.key.value} → ${constOf(q.value)?.v}`); } kind = 'Browserify'; return false; }
    // Parcel 2: parcelRequire.register("id", function(module, exports) {...})
    if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression' && n.callee.property.name === 'register' && typeof constOf(n.arguments[0])?.v === 'string' && isFn(n.arguments[1])) { kind = 'Parcel'; put(constOf(n.arguments[0])!.v, n.arguments[1], ['module', 'exports']); }
    // esbuild: var require_x = __commonJS({ "node_modules/x/index.js"(exports, module) {...} })
    if (n.type === 'CallExpression' && n.arguments[0]?.type === 'ObjectExpression' && n.arguments[0].properties.length === 1 && (n.callee.name === '__commonJS' || n.callee.name === '__esm' || (kind === 'esbuild' && isFn(n.arguments[0].properties[0].value) && /[./]/.test(String(n.arguments[0].properties[0].key.value ?? ''))))) { const p = n.arguments[0].properties[0]; if (isFn(p.value)) put(String(p.key.value ?? p.key.name), p.value, ['exports', 'module']); }
    // SystemJS / AMD
    if (n.type === 'CallExpression' && ((n.callee.name === 'define') || (n.callee.type === 'MemberExpression' && n.callee.object.name === 'System' && n.callee.property.name === 'register'))) { const f = n.arguments.find(isFn), nm = constOf(n.arguments[0])?.v, d = n.arguments.find((a: any) => a.type === 'ArrayExpression'); if (f && mods.length < 20000) { const id = typeof nm === 'string' ? nm : `module${mods.length}`; put(id, f, (d?.elements ?? []).map((e: any) => (['require', 'exports', 'module'].includes(constOf(e)?.v) ? constOf(e)!.v : ''))); const m = mods.find((x) => x.id === id); if (m && d) m.deps = d.elements.map((e: any) => String(constOf(e)?.v)); } }
  });
  for (const m of mods) m.name = guessName(m);
  return { kind, modules: mods, entry, ...(stopped ? { stopped } : {}) };
}
function guessName(m: JsModule): string | undefined { const c = m.code; const p = [c.match(/@license\s+([\w@/.-]+)/)?.[1], c.match(/\*\s*@?([\w-]+\.(?:production|development)(?:\.min)?)\.js/)?.[1], c.match(/displayName\s*=\s*["'](\w+)["']/)?.[1], c.match(/\bclass (\w{4,})/)?.[1], c.match(/exports\.default\s*=\s*(?:function )?(\w{4,})/)?.[1]]; return p.find(Boolean); }
/** Renaming that respects inner scopes. */
export function renameIn(root: Node, map: Map<string, string>) {
  const shadows = (n: Node): Set<string> => { const s = new Set<string>(); const pat = (p: any): void => { if (!p) return; if (p.type === 'Identifier') s.add(p.name); else if (p.type === 'ObjectPattern') p.properties.forEach((q: any) => pat(q.value ?? q.argument)); else if (p.type === 'ArrayPattern') p.elements.forEach(pat); else if (p.type === 'AssignmentPattern') pat(p.left); else if (p.type === 'RestElement') pat(p.argument); }; if (n.params) n.params.forEach(pat); const body = n.body; walk(body, (x, par) => { if (x !== body && /Function/.test(x.type)) { if (x.type === 'FunctionDeclaration' && x.id) s.add(x.id.name); return false; } if (x.type === 'VariableDeclarator') pat(x.id); if (x.type === 'ClassDeclaration' && x.id) s.add(x.id.name); void par; }); return s; };
  const go = (n: Node, m: Map<string, string>, parent: Node | null, key: string) => {
    if (!n || typeof n !== 'object' || typeof n.type !== 'string') return;
    if (n.type === 'Identifier') { if (parent?.type === 'MemberExpression' && key === 'property' && !parent.computed) return; if (parent?.type === 'Property' && key === 'key' && !parent.computed) { if (parent.shorthand && m.has(n.name)) parent.shorthand = false; return; } if ((parent?.type === 'MethodDefinition' || parent?.type === 'PropertyDefinition') && key === 'key' && !parent.computed) return; if (parent?.type === 'LabeledStatement' || ((parent?.type === 'BreakStatement' || parent?.type === 'ContinueStatement') && key === 'label')) return; const t = m.get(n.name); if (t) n.name = t; return; }
    let cur = m;
    if (n !== root && /Function/.test(n.type)) { const sh = shadows(n); if ([...sh].some((x) => m.has(x))) { cur = new Map([...m].filter(([k]) => !sh.has(k))); if (!cur.size) return; } }
    if (n.type === 'Property' && n.shorthand && n.value?.type === 'Identifier' && cur.has(n.value.name)) { n.key = { type: 'Identifier', name: n.value.name }; n.value = { type: 'Identifier', name: cur.get(n.value.name) }; n.shorthand = false; return; }
    for (const k of Object.keys(n)) { const v = n[k]; if (k === 'type') continue; if (Array.isArray(v)) v.forEach((x) => go(x, cur, n, k)); else if (v && typeof v === 'object') go(v, cur, n, k); }
  };
  go(root, map, null, '');
}

// ---------- Static deobfuscation ----------
export function deobfuscate(src: string, o: { rounds?: number } = {}): { code: string; steps: string[] } {
  const steps: string[] = [];
  // Packers: the code passed to eval / Function is recovered without being run by Node
  for (let g = 0; g < 5; g++) {
    if (!/\beval\s*\(|Function\s*\(|^[\s\[\]()!+]{100,}/.test(src.slice(0, 200_000))) break;
    let got = '';
    try { const it: any = new Interp(8_000_000); it.source = src; it.onEval = () => { throw new Error('stop'); }; try { timeboxed(() => it.run(parseJs(src)), JS_RUN_MS); } catch (e) { if (e instanceof TimeUp) steps.push(`packer evaluation stopped after ${duration(JS_RUN_MS)}: the code captured until then is kept`); /* otherwise only the captured code is kept */ } got = it.evals.sort((a: string, b: string) => b.length - a.length)[0] ?? ''; } catch { break; }
    if (got.length < 20 || got === src || got.length < src.length * 0.05) break;
    try { parseJs(got); } catch { break; }
    src = got;
    steps.push(`“eval” layer removed (${plural(got.length, 'character')})`);
  }
  let ast = parseJs(src);
  const it0 = inlineTables(ast);
  if (it0) steps.push(`${plural(it0, 'constant array read')} replaced`);
  let sa: ReturnType<typeof stringArray> = null;
  // Stopped by time, the decoding keeps what it already rewrote (each call replaced in place by its string)
  try { sa = timeboxed(() => stringArray(ast, src), JS_RUN_MS); } catch (e) { if (!(e instanceof TimeUp)) throw e; steps.push(`string-array decoding stopped after ${duration(JS_RUN_MS)}: the strings decoded until then are kept`); }
  if (sa) { ast = sa.ast; steps.push(...sa.steps); }
  for (let r = 0; r < (o.rounds ?? 6); r++) {
    const n = { folds: 0, props: 0, dead: 0, proxy: 0, seq: 0, flat: 0, vars: 0 };
    const px = proxies(ast);
    ast = rewrite(ast, (x) => {
      if (x.type === 'CallExpression' && x.callee.type === 'MemberExpression' && x.callee.object.type === 'Identifier') { const t = px.get(x.callee.object.name); const k = x.callee.computed ? constOf(x.callee.property)?.v : x.callee.property.name; const p = t && k !== undefined ? t.get(String(k)) : undefined; if (p?.call) { const z = p.call(x.arguments); if (z) { n.proxy++; return z; } } }
      if (x.type === 'MemberExpression' && x.object.type === 'Identifier') { const t = px.get(x.object.name); const k = x.computed ? constOf(x.property)?.v : x.property.name; const p = t && k !== undefined ? t.get(String(k)) : undefined; if (p?.value) { n.proxy++; return JSON.parse(JSON.stringify(p.value)); } }
      return undefined;
    });
    ast = rewrite(ast, (x) => {
      switch (x.type) {
        case 'BinaryExpression': { const a = constOf(x.left), b = constOf(x.right); if (a && b && !(typeof a.v === 'number' && typeof b.v === 'number' && x.operator === '/' && !Number.isInteger(a.v / b.v))) { const it = new Interp(1000); try { const v = it.binop(x.operator, a.v, b.v); if (typeof v !== 'object' && !(typeof v === 'number' && !Number.isFinite(v))) { n.folds++; return lit(v); } } catch { /* not computable */ } } if (x.operator === '+' && b && typeof b.v === 'string' && x.left.type === 'BinaryExpression' && x.left.operator === '+') { const m = constOf(x.left.right); if (m && typeof m.v === 'string') { n.folds++; return { type: 'BinaryExpression', operator: '+', left: x.left.left, right: lit(m.v + b.v) }; } } break; }
        case 'UnaryExpression': { const c = constOf(x); if (c && x.operator !== 'void' && !(x.operator === '-' && typeof c.v === 'number')) { n.folds++; return lit(c.v); } if (x.operator === '!' && x.argument.type === 'UnaryExpression' && x.argument.operator === '!' && x.argument.argument.type === 'ArrayExpression') { n.folds++; return lit(true); } break; }
        case 'MemberExpression': if (x.computed) { const c = constOf(x.property); if (c && typeof c.v === 'string' && /^[A-Za-z_$][\w$]*$/.test(c.v)) { n.props++; return { ...x, computed: false, property: { type: 'Identifier', name: c.v } }; } const oc = constOf(x.object); if (oc && typeof oc.v === 'string' && c && typeof c.v === 'number') { n.folds++; return lit(oc.v[c.v]); } } break;
        case 'Property': case 'MethodDefinition': if (x.computed) { const c = constOf(x.key); if (c && typeof c.v === 'string' && /^[A-Za-z_$][\w$]*$/.test(c.v)) { n.props++; return { ...x, computed: false, key: { type: 'Identifier', name: c.v } }; } } break;
        case 'CallExpression': {
          // Pure methods on constants
          if (x.callee.type === 'MemberExpression') { const oc = constOf(x.callee.object), k = x.callee.computed ? constOf(x.callee.property)?.v : x.callee.property.name, as = x.arguments.map(constOf); if (oc && typeof oc.v === 'string' && as.every(Boolean) && /^(charAt|charCodeAt|slice|substr|substring|toUpperCase|toLowerCase|trim|concat|repeat|replace|indexOf|padStart|at)$/.test(k) && !x.arguments.some((q: any) => q.regex)) { try { const v = (String.prototype as any)[k].apply(oc.v, as.map((q: any) => q.v)); if (typeof v !== 'object' && String(v).length < 100_000) { n.folds++; return lit(v); } } catch { /* ignored */ } } if (x.callee.object.name === 'String' && k === 'fromCharCode' && as.every((q: any) => q && typeof q.v === 'number')) { n.folds++; return lit(String.fromCharCode(...as.map((q: any) => q.v))); } }
          if (x.callee.type === 'Identifier' && x.arguments.length >= 1) { const as = x.arguments.map(constOf); if (as.every(Boolean)) { const nm = x.callee.name; try { let v: any; if (nm === 'atob' && typeof as[0]!.v === 'string') v = Buffer.from(as[0]!.v, 'base64').toString('latin1'); else if (nm === 'parseInt') v = parseInt(as[0]!.v, as[1]?.v); else if (nm === 'unescape' && typeof as[0]!.v === 'string') v = unescape(as[0]!.v); else if (nm === 'decodeURIComponent' && typeof as[0]!.v === 'string') v = decodeURIComponent(as[0]!.v); if (v !== undefined && !(typeof v === 'number' && Number.isNaN(v))) { n.folds++; return lit(v); } } catch { /* ignored */ } } }
          break;
        }
        case 'LogicalExpression': { const a = constOf(x.left); if (a) { n.dead++; return x.operator === '&&' ? (a.v ? x.right : x.left) : x.operator === '||' ? (a.v ? x.left : x.right) : a.v === null || a.v === undefined ? x.right : x.left; } break; }
        case 'ConditionalExpression': { const c = constOf(x.test); if (c) { n.dead++; return c.v ? x.consequent : x.alternate; } break; }
        case 'IfStatement': { const c = constOf(x.test); if (c) { n.dead++; const k = c.v ? x.consequent : x.alternate; return !k ? null : k.type === 'BlockStatement' && !k.body.some((q: any) => q.type === 'VariableDeclaration' && q.kind !== 'var') ? k.body : k; } break; }
        case 'WhileStatement': { const c = constOf(x.test); if (c && !c.v) { n.dead++; return null; } const f = flatten(x); if (f) { n.flat++; return f; } break; }
        case 'ExpressionStatement': if (x.expression.type === 'SequenceExpression') { n.seq++; return x.expression.expressions.map((e: any) => ({ type: 'ExpressionStatement', expression: e })); } if (x.expression.type === 'LogicalExpression' && x.expression.operator !== '??') { n.seq++; const e = x.expression; return { type: 'IfStatement', test: e.operator === '&&' ? e.left : { type: 'UnaryExpression', operator: '!', prefix: true, argument: e.left }, consequent: { type: 'BlockStatement', body: [{ type: 'ExpressionStatement', expression: e.right }] }, alternate: null }; } if (x.expression.type === 'ConditionalExpression') { n.seq++; const e = x.expression; return { type: 'IfStatement', test: e.test, consequent: { type: 'BlockStatement', body: [{ type: 'ExpressionStatement', expression: e.consequent }] }, alternate: { type: 'BlockStatement', body: [{ type: 'ExpressionStatement', expression: e.alternate }] } }; } if (x.expression.type === 'UnaryExpression' && /^[!+-]$|^void$/.test(x.expression.operator) && x.expression.argument.type === 'CallExpression' && /Function/.test(x.expression.argument.callee.type)) { return { type: 'ExpressionStatement', expression: x.expression.argument }; } break;
        case 'ReturnStatement': if (x.argument?.type === 'SequenceExpression') { n.seq++; const e = x.argument.expressions; return [...e.slice(0, -1).map((q: any) => ({ type: 'ExpressionStatement', expression: q })), { type: 'ReturnStatement', argument: e[e.length - 1] }]; } break;
        case 'VariableDeclaration': break;
        case 'BlockStatement': case 'Program': { const b: Node[] = x.body, k = b.findIndex((q) => /^(Return|Throw|Break|Continue)Statement$/.test(q.type)); if (k >= 0 && k < b.length - 1 && x.type === 'BlockStatement') { const keep = b.slice(k + 1).filter((q) => q.type === 'FunctionDeclaration' || (q.type === 'VariableDeclaration' && q.kind === 'var' && !q.declarations.some((z: any) => z.init))); if (keep.length !== b.length - k - 1) { n.dead++; return { ...x, body: [...b.slice(0, k + 1), ...keep] }; } } break; }
      }
      return undefined;
    });
    n.vars = inlineConsts(ast);
    const total = Object.values(n).reduce((a, b) => a + b, 0);
    if (total) steps.push(`pass ${r + 1}: ${Object.entries(n).filter(([, v]) => v).map(([k, v]) => `${({ folds: 'constants', props: 'properties', dead: 'dead code', proxy: 'proxy functions', seq: 'sequences', flat: 'flattened flows', vars: 'constant variables' } as any)[k]} ${v}`).join(', ')}`);
    if (!total) break;
  }
  return { code: print(ast), steps };
}
/** Constant array never modified, read only through constant indices: each read becomes its value. */
function inlineTables(ast: Node): number {
  const decl = new Map<string, { n: number; init: Node; node: Node }>(), other = new Set<string>(), reads = new Map<string, { parent: any; key: string; idx?: number; at: Node }[]>(), bad = new Set<string>();
  const visit = (n: any, parent: any, key: string, at?: number): void => {
    if (!n || typeof n.type !== 'string') return;
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier') { const c = n.init?.type === 'ArrayExpression' && n.init.elements.length && n.init.elements.every((e: any) => e && constOf(e)); if (c && !decl.has(n.id.name) && !other.has(n.id.name)) decl.set(n.id.name, { n: 1, init: n.init, node: n }); else { other.add(n.id.name); if (decl.has(n.id.name)) bad.add(n.id.name); } visit(n.init, n, 'init'); return; }
    if (/Function/.test(n.type)) { for (const p of [...n.params, ...(n.id ? [n.id] : [])]) if (p.type === 'Identifier') { other.add(p.name); bad.add(p.name); } visit(n.body, n, 'body'); for (const p of n.params) if (p.type !== 'Identifier') visit(p, n, 'params'); return; }
    if (n.type === 'MemberExpression' && n.computed && n.object.type === 'Identifier') { const c = constOf(n.property), nm = n.object.name, wr = (parent?.type === 'AssignmentExpression' && key === 'left') || parent?.type === 'UpdateExpression' || (parent?.type === 'UnaryExpression' && parent.operator === 'delete'); if (c && Number.isInteger(c.v) && c.v >= 0 && !wr && !(parent?.type === 'CallExpression' && key === 'callee')) { reads.set(nm, [...(reads.get(nm) ?? []), { parent, key, idx: at, at: n }]); return; } bad.add(nm); visit(n.property, n, 'property'); return; }
    if (n.type === 'Identifier') { bad.add(n.name); return; }
    for (const k of Object.keys(n)) { if (k === 'type' || k === 'start' || k === 'end' || k === 'loc') continue; if (n.type === 'MemberExpression' && k === 'property' && !n.computed) continue; if (n.type === 'Property' && k === 'key' && !n.computed) continue; if ((n.type === 'LabeledStatement' || n.type === 'BreakStatement' || n.type === 'ContinueStatement') && k === 'label') continue; const v = n[k]; if (Array.isArray(v)) v.forEach((x, i) => visit(x, n, k, i)); else if (v && typeof v === 'object') visit(v, n, k); }
  };
  visit(ast, null, '');
  let done = 0;
  for (const [nm, d] of decl) { if (bad.has(nm)) continue; const l = reads.get(nm) ?? []; if (!l.length || l.some((r) => { const i = constOf((r.at as any).property)!.v; return i >= d.init.elements.length; })) continue; for (const r of l) { const v = d.init.elements[constOf((r.at as any).property)!.v]; const c = { ...v }; if (r.idx !== undefined) r.parent[r.key][r.idx] = c; else r.parent[r.key] = c; done++; } }
  return done;
}
/** Array of encrypted strings (obfuscator.io): the decoder is evaluated in the isolated interpreter. */
function stringArray(ast: Node, src: string): { ast: Node; steps: string[] } | null {
  const body: Node[] = ast.body, steps: string[] = [];
  const big = (n: Node): boolean => { let r = false; walk(n, (x) => { if (x.type === 'ArrayExpression' && x.elements.length >= 8 && x.elements.filter((e: any) => typeof constOf(e)?.v === 'string').length > x.elements.length * 0.8) r = true; return !r; }); return r; };
  const holders = new Set<string>(), nodes: Node[] = [];
  for (const s of body) { if (s.type === 'FunctionDeclaration' && big(s)) { holders.add(s.id.name); nodes.push(s); } else if (s.type === 'VariableDeclaration') for (const d of s.declarations) if (d.init && d.id.name && (d.init.type === 'ArrayExpression' ? big(d.init) : /Function/.test(d.init.type) && big(d.init))) { holders.add(d.id.name); nodes.push(s); } }
  if (!holders.size) return null;
  const uses = (n: Node, names: Set<string>) => { let r = false; walk(n, (x) => { if (x.type === 'Identifier' && names.has(x.name)) r = true; return !r; }); return r; };
  // Decoders: functions that read the array; rotation: immediate call that modifies it
  const decoders = new Set<string>(), support: Node[] = [...nodes];
  for (let pass = 0; pass < 2; pass++) for (const s of body) { if (support.includes(s)) continue; if (s.type === 'FunctionDeclaration' && src.slice(s.start, s.end).length < 8000 && uses(s, new Set([...holders, ...(pass ? decoders : [])])) && s.params.length >= 1 && s.params.length <= 5) { decoders.add(s.id.name); support.push(s); } else if (s.type === 'VariableDeclaration' && s.declarations.length === 1 && s.declarations[0].init && /Function/.test(s.declarations[0].init.type) && uses(s, holders) && src.slice(s.start, s.end).length < 8000) { decoders.add(s.declarations[0].id.name); support.push(s); } }
  for (const s of body) { if (support.includes(s)) continue; if (s.type === 'ExpressionStatement') { let e = s.expression; if (e.type === 'SequenceExpression') e = e.expressions[0]; if (e.type === 'UnaryExpression') e = e.argument; if (e.type === 'CallExpression' && /Function/.test(e.callee.type) && e.arguments.some((a: any) => a.type === 'Identifier' && holders.has(a.name))) support.push({ ...s, expression: e, _orig: s }); } }
  if (!decoders.size) return null;
  const it: any = new Interp(60_000_000);
  it.source = src;
  const ordered = body.filter((s) => support.includes(s) || support.some((q) => q._orig === s)).map((s) => support.find((q) => q._orig === s) ?? s);
  try { it.run({ type: 'Program', body: ordered }); } catch (e: any) { steps.push(`array rotation interrupted: ${e.message ?? 'exception'}`); }
  // Decoder aliases: const a = decoder;
  const alias = new Map<string, string>();
  for (let g = 0; g < 4; g++) walk(ast, (n) => { if (n.type === 'VariableDeclarator' && n.init?.type === 'Identifier' && n.id.type === 'Identifier' && (decoders.has(n.init.name) || alias.has(n.init.name))) alias.set(n.id.name, alias.get(n.init.name) ?? n.init.name); if (n.type === 'AssignmentExpression' && n.operator === '=' && n.left.type === 'Identifier' && n.right.type === 'Identifier' && (decoders.has(n.right.name) || alias.has(n.right.name))) alias.set(n.left.name, alias.get(n.right.name) ?? n.right.name); });
  let ok = 0, ko = 0;
  const memo = new Map<string, any>();
  // Proxies: function f(a, b) { return decoder(a - 1, b); }
  const relays = new Map<string, Node>();
  walk(ast, (n) => { if ((n.type === 'FunctionDeclaration' || (n.type === 'FunctionExpression' && n.id)) && n.body.body?.length === 1 && n.body.body[0].type === 'ReturnStatement' && n.body.body[0].argument?.type === 'CallExpression') { const c = n.body.body[0].argument.callee; if (c.type === 'Identifier' && (decoders.has(c.name) || alias.has(c.name) || relays.has(c.name))) relays.set(n.id.name, n); } });
  const evalCall = (name: string, args: any[], depth = 0): any => { const key = `${name}:${JSON.stringify(args)}`; if (memo.has(key)) return memo.get(key); let v: any; const rl = relays.get(name); if (rl && depth < 6) { const s = new Scope(it.global, true); rl.params.forEach((p: any, i: number) => s.decl(p.name, args[i])); const c = rl.body.body[0].argument; const as = c.arguments.map((a: any) => it.expr(a, s)); v = evalCall(c.callee.name, as, depth + 1); } else { const f = it.global.find(alias.get(name) ?? name)?.v; it.depth = 0; it.steps = 0; v = it.call(f, undefined, args); } memo.set(key, v); return v; };
  const fnNames = new Set([...decoders, ...alias.keys(), ...relays.keys()]);
  const out = rewrite(ast, (n) => { if (n.type !== 'CallExpression' || n.callee.type !== 'Identifier' || !fnNames.has(n.callee.name)) return undefined; const as = n.arguments.map(constOf); if (!as.length || !as.every(Boolean)) return undefined; try { const v = evalCall(n.callee.name, as.map((a: any) => a.v)); if (typeof v === 'string') { ok++; return lit(v); } ko++; } catch { ko++; } return undefined; });
  if (!ok) return null;
  steps.push(`decrypted strings: ${ok}${ko ? `, unresolved ${ko}` : ''} (decoders ${[...decoders].join(', ')})`);
  // The decoding machinery becomes useless if it is no longer referenced
  if (!ko) { const dead = new Set([...holders, ...decoders]); const sup = new Set(support.map((s) => s._orig ?? s)); let rest: Node[] = out.body.filter((s: Node) => !sup.has(s)); const isAlias = (d: Node) => d.id?.type === 'Identifier' && d.init?.type === 'Identifier' && (dead.has(d.init.name) || alias.has(d.init.name)); const tmp = { type: 'Program', body: rest }; const called = new Set<string>(); walk(tmp, (x, par, key) => { if (x.type === 'Identifier' && (dead.has(x.name) || alias.has(x.name)) && !(par?.type === 'VariableDeclarator' && isAlias(par)) && !(par?.type === 'MemberExpression' && key === 'property' && !par.computed)) called.add(x.name); }); if (![...called].some((x) => dead.has(x) || alias.has(x))) { rest = rewrite(tmp, (x) => { if (x.type === 'VariableDeclaration' && x.declarations.some(isAlias)) { x.declarations = x.declarations.filter((d: Node) => !isAlias(d)); return x.declarations.length ? x : null; } return undefined; }).body; } let still = false; for (const s of rest) if (uses(s, dead)) still = true; if (!still) { out.body = rest; steps.push('array and decoders removed'); } }
  return { ast: out, steps };
}
/** Proxy objects: { abc: function (a, b) { return a + b; }, def: "x" }. */
function proxies(ast: Node): Map<string, Map<string, { call?: (a: Node[]) => Node | null; value?: Node }>> {
  const out = new Map<string, Map<string, any>>(), written = new Map<string, number>();
  walk(ast, (n) => { if (n.type === 'AssignmentExpression' && n.left.type === 'Identifier') written.set(n.left.name, (written.get(n.left.name) ?? 0) + 1); if (n.type === 'VariableDeclarator' && n.id.name) written.set(n.id.name, (written.get(n.id.name) ?? 0) + 1); });
  walk(ast, (n) => {
    if (n.type !== 'VariableDeclarator' || n.init?.type !== 'ObjectExpression' || !n.id.name || written.get(n.id.name) !== 1 || !n.init.properties.length) return;
    const m = new Map<string, any>();
    for (const p of n.init.properties) {
      if (p.type !== 'Property' || p.kind !== 'init') return;
      const k = p.computed ? constOf(p.key)?.v : p.key.name ?? p.key.value;
      if (k === undefined) return;
      const v = p.value;
      if (constOf(v) && typeof constOf(v)!.v === 'string') m.set(String(k), { value: v });
      else if (v.type === 'FunctionExpression' && v.body.body.length === 1 && v.body.body[0].type === 'ReturnStatement' && v.body.body[0].argument && v.params.every((q: any) => q.type === 'Identifier')) {
        const r = v.body.body[0].argument, ps: string[] = v.params.map((q: any) => q.name), ok = (r.type === 'BinaryExpression' || r.type === 'LogicalExpression') ? [r.left, r.right].every((q) => q.type === 'Identifier' && ps.includes(q.name)) : r.type === 'CallExpression' ? r.callee.type === 'Identifier' && ps.includes(r.callee.name) && r.arguments.every((q: any) => q.type === 'Identifier' && ps.includes(q.name)) : false;
        if (!ok) return;
        m.set(String(k), { call: (a: Node[]) => { if (a.some((q) => q.type === 'SpreadElement')) return null; const sub = (q: any) => JSON.parse(JSON.stringify(a[ps.indexOf(q.name)] ?? { type: 'Identifier', name: 'undefined' })); return r.type === 'CallExpression' ? { type: 'CallExpression', callee: sub(r.callee), arguments: r.arguments.map(sub), optional: false } : { type: r.type, operator: r.operator, left: sub(r.left), right: sub(r.right) }; } });
      } else return;
    }
    // The object must not be modified elsewhere
    let safe = true;
    walk(ast, (x) => { if (x.type === 'AssignmentExpression' && x.left.type === 'MemberExpression' && x.left.object.name === n.id.name) safe = false; return safe; });
    if (safe) out.set(n.id.name, m);
  });
  return out;
}
/** while (true) { switch (order[i++]) { … } } → sequence of statements. */
function flatten(n: Node): Node[] | null { void n; return null; }
function inlineConsts(ast: Node): number {
  // Flattening: var o = "3|1|2".split("|"), i = 0; while (true) { switch (o[i++]) {...} break; }
  let c = 0;
  walk(ast, (n) => {
    const b: Node[] | undefined = n.type === 'BlockStatement' || n.type === 'Program' ? n.body : n.type === 'SwitchCase' ? n.consequent : undefined;
    if (!b) return;
    for (let i = 0; i < b.length; i++) {
      const w = b[i];
      if (w.type !== 'WhileStatement' || w.body.type !== 'BlockStatement') continue;
      const sw = w.body.body.find((q: any) => q.type === 'SwitchStatement');
      if (!sw || sw.discriminant.type !== 'MemberExpression' || sw.discriminant.object.type !== 'Identifier' || sw.discriminant.property.type !== 'UpdateExpression') continue;
      const on = sw.discriminant.object.name, inm = sw.discriminant.property.argument.name;
      let order: string[] | null = null;
      const rm: [Node, Node][] = [];
      for (const s of b.slice(Math.max(0, i - 6), i)) if (s.type === 'VariableDeclaration') for (const d of s.declarations) { if (d.id.name === on) { const x = d.init; if (x?.type === 'CallExpression' && x.callee.type === 'MemberExpression' && (x.callee.property.name === 'split' || constOf(x.callee.property)?.v === 'split')) { const str = constOf(x.callee.object)?.v, sep = constOf(x.arguments[0])?.v; if (typeof str === 'string' && typeof sep === 'string') { order = str.split(sep); rm.push([s, d]); } } else if (x?.type === 'ArrayExpression') { order = x.elements.map((e: any) => String(constOf(e)?.v)); rm.push([s, d]); } } if (d.id.name === inm) rm.push([s, d]); }
      if (!order) continue;
      const cases = new Map(sw.cases.filter((q: any) => q.test).map((q: any) => [String(constOf(q.test)?.v), q.consequent]));
      if (!order.every((o) => cases.has(o))) continue;
      const seq: Node[] = order.flatMap((o) => (cases.get(o) as Node[]).filter((q) => q.type !== 'ContinueStatement'));
      b.splice(i, 1, ...seq);
      for (const [s, d] of rm) { s.declarations = s.declarations.filter((q: any) => q !== d); }
      for (let k = b.length - 1; k >= 0; k--) if (b[k].type === 'VariableDeclaration' && !b[k].declarations.length) b.splice(k, 1);
      c++;
    }
  });
  return c;
}

// ---------- Source maps ----------
export interface SourceMap { version: number; sources: string[]; sourcesContent?: (string | null)[]; names?: string[]; mappings: string; sourceRoot?: string; file?: string; sections?: any[] }
export function readSourceMap(t: string): SourceMap { const s = t.startsWith('data:') ? Buffer.from(t.slice(t.indexOf(',') + 1), 'base64').toString('utf8') : t.replace(/^\)\]\}'[^\n]*\n/, ''); const j = JSON.parse(s); if (j.sections) { const o: SourceMap = { version: 3, sources: [], sourcesContent: [], names: [], mappings: '' }; for (const x of j.sections) if (x.map) { o.sources.push(...x.map.sources); o.sourcesContent!.push(...(x.map.sourcesContent ?? x.map.sources.map(() => null))); } return o; } if (!Array.isArray(j.sources)) throw new Error('Source map expected'); return j; }
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
export function* mappings(m: SourceMap): Generator<{ line: number; col: number; src?: string; sl?: number; sc?: number; name?: string }> { let src = 0, sl = 0, sc = 0, nm = 0, line = 0; for (const l of m.mappings.split(';')) { line++; let col = 0; for (const seg of l.split(',')) { if (!seg) continue; const f: number[] = []; let v = 0, s = 0; for (const ch of seg) { const d = B64.indexOf(ch); v += (d & 31) * 2 ** s; s += 5; if (!(d & 32)) { f.push(v & 1 ? -Math.floor(v / 2) : Math.floor(v / 2)); v = 0; s = 0; } } col += f[0]; if (f.length > 1) { src += f[1]; sl += f[2]; sc += f[3]; } if (f.length > 4) nm += f[4]; yield { line, col, ...(f.length > 1 ? { src: m.sources[src], sl: sl + 1, sc } : {}), ...(f.length > 4 ? { name: m.names?.[nm] } : {}) }; } } }
export function original(m: SourceMap, line: number, col: number) { let best: any; for (const x of mappings(m)) { if (x.line === line && x.col <= col && x.src) best = x; if (x.line > line) break; } return best; }
/** Safe path for a source of a map. */
export const safeSource = (p: string) => cutTail(p.replace(/^webpack:\/\/\/?|^[a-z]+:\/\//i, ''), ['?', '#']).split('/').filter((x) => x && x !== '.' && x !== '..').map((x) => x.replace(/[<>:"|?*\\\u0000-\u001f]/g, '_')).join('/') || 'source.js';

// ---------- Comparison ----------
/** Normalized shape of a function: independent of names and layout. */
export function fingerprint(n: Node): string { const ids = new Map<string, number>(); let o = ''; walk(n, (x, par, key) => { if (x.type === 'Identifier') { const prop = par && ((par.type === 'MemberExpression' && key === 'property' && !par.computed) || (par.type === 'Property' && key === 'key')); if (prop) o += '.' + x.name; else { if (!ids.has(x.name)) ids.set(x.name, ids.size); o += '$' + ids.get(x.name); } } else if (x.type === 'Literal') o += JSON.stringify(x.value ?? x.raw); else o += x.type.slice(0, 4) + (x.operator ?? '') + (x.kind ?? ''); o += ';'; }); return o; }
export function jsFunctions(src: string): { name: string; fp: string; line: number; size: number }[] { const ast = parseJs(src), out: { name: string; fp: string; line: number; size: number }[] = []; const lines: number[] = [0]; for (let i = src.indexOf('\n'); i >= 0; i = src.indexOf('\n', i + 1)) lines.push(i + 1); const lineOf = (p: number) => { let lo = 0, hi = lines.length - 1; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (lines[m] <= p) lo = m; else hi = m - 1; } return lo + 1; }; walk(ast, (n, par) => { if (!/^(FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/.test(n.type)) return; const nm = n.id?.name ?? (par?.type === 'VariableDeclarator' ? par.id.name : par?.type === 'Property' || par?.type === 'MethodDefinition' ? par.key.name ?? par.key.value : par?.type === 'AssignmentExpression' ? print(par.left).slice(0, 60) : '') ?? ''; out.push({ name: String(nm), fp: fingerprint(n), line: lineOf(n.start), size: n.end - n.start }); }); return out; }
export function compareJs(a: string, b: string) { const A = jsFunctions(a), B = jsFunctions(b), fa = new Map<string, number>(), fb = new Map<string, number>(); for (const f of A) fa.set(f.fp, (fa.get(f.fp) ?? 0) + 1); for (const f of B) fb.set(f.fp, (fb.get(f.fp) ?? 0) + 1); const ra = analyzeJs(a), rb = analyzeJs(b), diff = (x: string[], y: string[]) => ({ added: y.filter((q) => !x.includes(q)), removed: x.filter((q) => !y.includes(q)) }); const named = new Map(A.filter((f) => f.name).map((f) => [f.name, f])); return { functions: { before: A.length, after: B.length, identical: B.filter((f) => fa.has(f.fp)).length }, modified: cutList(B.filter((f) => f.name && named.has(f.name) && named.get(f.name)!.fp !== f.fp && !fa.has(f.fp)).map((f) => ({ name: f.name, line_before: named.get(f.name)!.line, line_after: f.line })), 300), added: cutList(B.filter((f) => !fa.has(f.fp) && !(f.name && named.has(f.name))).map((f) => ({ name: f.name || '(anonymous)', line: f.line, size: f.size })), 300), deleted: cutList(A.filter((f) => !fb.has(f.fp) && !(f.name && B.some((q) => q.name === f.name))).map((f) => ({ name: f.name || '(anonymous)', line: f.line })), 300), exports: diff(ra.exports, rb.exports), imports: diff(ra.imports, rb.imports), urls: diff(ra.urls, rb.urls), api: diff(ra.api_paths, rb.api_paths) }; }
export { Arr, Fn, Obj };
