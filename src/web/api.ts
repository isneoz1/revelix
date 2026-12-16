// The network calls that a JavaScript file makes, read from its code and never run: method, address rebuilt from
// constants, templates and concatenations ({name} stands for what is only known at run time), what is sent, where.
import { parseJs, walk, type Node } from './js.ts';
import { cutText } from '../util/cut.ts';

export interface ApiCall { method: string; url: string; via: string; at: string; sends?: string[] }
export interface GqlOp { kind: string; name: string; at: string }
export interface JsFacts { calls: ApiCall[]; graphql: GqlOp[]; sockets: ApiCall[]; workers: ApiCall[]; config: Record<string, Record<string, string>>; env: Record<string, string>; bases: string[]; parsed: boolean; error?: string }
const VERB = /^(get|post|put|patch|delete|head|options)$/, HTTP = /^(get|post|put|patch|delete|head|options)$/i;

type Scope = Map<string, Node | null>;
/** Names declared directly in a function or a block, with their initial value; null when they are assigned again. */
function declared(body: Node[] | undefined, into: Scope): Scope {
  const take = (n: Node): void => {
    if (!n || typeof n !== 'object') return;
    switch (n.type) {
      case 'VariableDeclaration': for (const d of n.declarations) if (d.id.type === 'Identifier') { if (d.init) into.set(d.id.name, into.has(d.id.name) && n.kind === 'var' ? null : d.init); else if (!into.has(d.id.name)) into.set(d.id.name, null); } break;
      case 'ExportNamedDeclaration': take(n.declaration); break;
      case 'BlockStatement': case 'StaticBlock': for (const x of n.body) if (x.type === 'VariableDeclaration' && x.kind === 'var') take(x); break;
      case 'IfStatement': take(n.consequent); take(n.alternate); break;
      case 'TryStatement': take(n.block); break;
      case 'ForStatement': case 'ForInStatement': case 'ForOfStatement': take(n.init ?? n.left); break;
    }
  };
  for (const n of body ?? []) take(n);
  return into;
}
const propName = (p: Node): string | undefined => (p.type !== 'Property' ? undefined : !p.computed && p.key.type === 'Identifier' ? p.key.name : p.key.type === 'Literal' ? String(p.key.value) : undefined);
const prop = (o: Node | null | undefined, name: string): Node | undefined => (o?.type === 'ObjectExpression' ? o.properties.find((p: Node) => propName(p) === name)?.value : undefined);
const short = (n: Node): string => { switch (n?.type) { case 'Identifier': return n.name; case 'ThisExpression': return 'this'; case 'MemberExpression': return n.computed ? `${short(n.object)}[${n.property.type === 'Literal' ? n.property.value : '…'}]` : `${short(n.object)}.${n.property.name ?? ''}`; case 'CallExpression': { const c = n.callee, f = c.type === 'MemberExpression' ? c.property?.name : c.name; return /^(encodeURIComponent|encodeURI|String|toString|trim|toLowerCase|toUpperCase|escape)$/.test(f ?? '') ? short(n.arguments[0] ?? c.object) : `${short(c)}()`; } case 'AwaitExpression': return short(n.argument); case 'Literal': return String(n.value); default: return '…'; } };

export function jsFacts(src: string, file = ''): JsFacts {
  const out: JsFacts = { calls: [], graphql: [], sockets: [], workers: [], config: {}, env: {}, bases: [], parsed: true }, nl: number[] = [0];
  for (let i = src.indexOf('\n'); i >= 0; i = src.indexOf('\n', i + 1)) nl.push(i + 1);
  const at = (p: number): string => { let lo = 0, hi = nl.length - 1; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (nl[m] <= p) lo = m; else hi = m - 1; } return `${file ? file + ':' : ''}${lo + 1}:${p - nl[lo] + 1}`; };
  let ast: Node;
  try { ast = parseJs(src); } catch (e: any) { loose(src, out, at); return { ...out, parsed: false, error: e.message }; }
  const scopes: Scope[] = [];
  const find = (name: string): Node | null | undefined => { for (let i = scopes.length - 1; i >= 0; i--) if (scopes[i].has(name)) return scopes[i].get(name); return undefined; };
  /** Object reached by a name or a chain of names (const API = { users: '/users' } … API.users). */
  const object = (n: Node, d: number): Node | undefined => { if (!n || d > 8) return undefined; if (n.type === 'ObjectExpression') return n; if (n.type === 'Identifier') { const v = find(n.name); return v ? object(v, d + 1) : undefined; } if (n.type === 'MemberExpression' && !n.computed) return object(prop(object(n.object, d + 1), n.property.name) ?? null, d + 1); if (n.type === 'CallExpression' && /^(freeze|assign|seal)$/.test(n.callee.property?.name ?? '')) return object(n.arguments[n.arguments.length - 1], d + 1); return undefined; };
  /** Text of an expression; unknown parts are written {name}. Undefined when nothing of it is a text. */
  const str = (n: Node, d = 0): { s: string; sure: boolean } | undefined => {
    if (!n || d > 12) return undefined;
    switch (n.type) {
      case 'Literal': return typeof n.value === 'string' ? { s: n.value, sure: true } : typeof n.value === 'number' ? { s: String(n.value), sure: true } : undefined;
      case 'TemplateLiteral': { let s = '', sure = true; n.quasis.forEach((q: Node, i: number) => { s += q.value.cooked ?? q.value.raw; const e = n.expressions[i]; if (e) { const r = str(e, d + 1); if (r) { s += r.s; sure &&= r.sure; } else { s += `{${short(e)}}`; sure = false; } } }); return { s, sure }; }
      case 'BinaryExpression': { if (n.operator !== '+') return undefined; const l = str(n.left, d + 1), r = str(n.right, d + 1); if (!l && !r) return undefined; return { s: (l?.s ?? `{${short(n.left)}}`) + (r?.s ?? `{${short(n.right)}}`), sure: !!(l?.sure && r?.sure) }; }
      case 'Identifier': { const v = find(n.name); return v ? str(v, d + 1) : undefined; }
      case 'MemberExpression': { if (n.computed) return undefined; const v = prop(object(n.object, d + 1), n.property.name); return v ? str(v, d + 1) : undefined; }
      case 'LogicalExpression': return str(n.left, d + 1) ?? str(n.right, d + 1);
      case 'ConditionalExpression': return str(n.consequent, d + 1) ?? str(n.alternate, d + 1);
      case 'AssignmentExpression': return str(n.right, d + 1);
      case 'SequenceExpression': return str(n.expressions[n.expressions.length - 1], d + 1);
      case 'ChainExpression': return str(n.expression, d + 1);
      case 'CallExpression': {
        const c = n.callee, f = c.type === 'MemberExpression' && !c.computed ? c.property.name : undefined;
        if (f === 'concat') { const h = str(c.object, d + 1); if (!h) return undefined; let { s, sure } = h; for (const a of n.arguments) { const r = str(a, d + 1); s += r?.s ?? `{${short(a)}}`; sure &&= !!r?.sure; } return { s, sure }; }
        if (f === 'join' && c.object.type === 'ArrayExpression') { const sep = n.arguments[0] ? str(n.arguments[0], d + 1)?.s : ','; if (sep === undefined) return undefined; return { s: c.object.elements.map((e: Node) => str(e, d + 1)?.s ?? `{${short(e)}}`).join(sep), sure: false }; }
        if (/^(replace|trim|toString|toLowerCase)$/.test(f ?? '')) return str(c.object, d + 1);
        return undefined;
      }
      case 'NewExpression': if (n.callee.name === 'URL') { const p = str(n.arguments[0], d + 1), b = n.arguments[1] && str(n.arguments[1], d + 1); if (!p) return undefined; if (b && /^https?:/.test(b.s)) { try { return { s: decodeURI(new URL(p.s, b.s).href), sure: p.sure && b.sure }; } catch { /* kept as written */ } } return p; } return undefined;
    }
    return undefined;
  };
  const keysOf = (n: Node | undefined): string[] | undefined => {
    if (!n) return undefined;
    if (n.type === 'CallExpression' && n.callee.property?.name === 'stringify') return keysOf(n.arguments[0]);
    const o = object(n, 0); if (!o) return undefined;
    const k = o.properties.map((p: Node) => propName(p) ?? (p.type === 'SpreadElement' ? '…' : '')).filter(Boolean); return k.length ? k.slice(0, 40) : undefined;
  };
  const isUrl = (s: string): boolean => s.length < 2000 && !/\s/.test(s.replace(/\{[^}]*\}/g, '')) && (/^(?:https?:|wss?:)?\/\/[^/]/.test(s) || /^\/(?!\/)/.test(s) || /^\{[^}]+\}\/[\w{]/.test(s) || /^\.{1,2}\//.test(s) || /^[\w-]+\/[\w{][\w/{}.:?=&%-]*$/.test(s) || /^\{[^}]*(?:url|base|host|api|endpoint|root)[^}]*\}/i.test(s));
  const seen = new Set<string>();
  const add = (l: ApiCall[], method: string, url: string, via: string, n: Node, sends?: string[]): void => { const u = cutText(url, 500), k = `${method} ${u}`; if (seen.has(k + via) || l.length >= 20_000) return; seen.add(k + via); l.push({ method, url: u, via, at: at(n.start), ...(sends ? { sends } : {}) }); };
  const call = (n: Node): void => {
    const c = n.callee.type === 'ChainExpression' ? n.callee.expression : n.callee, A = n.arguments, member = c.type === 'MemberExpression' && !c.computed, nm: string = c.type === 'Identifier' ? c.name : member ? c.property.name : '', on = member ? short(c.object) : '';
    const u = A[0] ? str(A[0]) : undefined, cfg = (i: number) => object(A[i], 0), method = (o: Node | undefined, def: string): string => { const m = o && (prop(o, 'method') ?? prop(o, 'type')), s = m && str(m); return s && HTTP.test(s.s) ? s.s.toUpperCase() : def; };
    if (nm === 'fetch' || nm === '$fetch' || nm === 'ofetch' || nm === 'useFetch' || nm === 'authFetch') { const t = u ?? (A[0]?.type === 'NewExpression' && A[0].callee.name === 'Request' ? str(A[0].arguments[0]) : undefined); if (t && isUrl(t.s)) { const o = cfg(1); add(out.calls, method(o, 'GET'), t.s, nm, n, keysOf(o && (prop(o, 'body') ?? prop(o, 'query') ?? prop(o, 'params')))); } return; }
    if ((nm === 'axios' || nm === 'request' || nm === 'ajax' || nm === 'http' || nm === '$http' || nm === 'uni.request') && A.length) {
      const o = cfg(0), w = o ? prop(o, 'url') ?? prop(o, 'uri') : undefined, t = w ? str(w) : u, b = o && prop(o, 'baseURL'), base = b && str(b);
      if (t && (o ? true : isUrl(t.s))) add(out.calls, method(o ?? cfg(1), 'GET'), base && !/^https?:/.test(t.s) ? base.s.replace(/\/$/, '') + '/' + t.s.replace(/^\//, '') : t.s, on ? `${on}.${nm}` : nm, n, keysOf(o && (prop(o, 'data') ?? prop(o, 'params') ?? prop(o, 'body')))); return;
    }
    if (nm === 'open' && u && HTTP.test(u.s) && A[1]) { const t = str(A[1]); if (t) add(out.calls, u.s.toUpperCase(), t.s, 'XMLHttpRequest', n); return; }
    if (nm === 'create' && A[0]) { const b = prop(cfg(0), 'baseURL'), t = b && str(b); if (t && !out.bases.includes(t.s)) out.bases.push(t.s); return; }
    if ((VERB.test(nm) || nm === 'getJSON' || nm === 'getScript' || nm === 'del') && member && u && isUrl(u.s) && !/(?:^|\.)(?:cache|map|params|searchParams|headers|storage|registry|router|app|store|cookies?|session)$/i.test(on)) { add(out.calls, nm === 'del' ? 'DELETE' : /^get/.test(nm) ? 'GET' : nm.toUpperCase(), u.s, cutText(`${on}.${nm}`, 60), n, keysOf(/^(get|head|delete|options|getJSON)$/.test(nm) ? (cfg(1) && prop(cfg(1), 'params')) : A[1])); return; }
    if (nm === 'sendBeacon' && u) { add(out.calls, 'POST', u.s, 'sendBeacon', n, keysOf(A[1])); return; }
    if (/^use(SWR|Query|InfiniteQuery|Mutation)$/.test(nm) && u && isUrl(u.s)) { add(out.calls, 'GET', u.s, nm, n); return; }
    if (nm === 'register' && /serviceWorker$/.test(on) && u) { add(out.workers, '', u.s, 'service worker', n); return; }
    if (nm === 'importScripts') { for (const a of A) { const t = str(a); if (t) add(out.workers, '', t.s, 'importScripts', n); } return; }
    if ((nm === 'io' || nm === 'connect' || nm === 'createConnection') && u && /^(https?|wss?|mqtts?|stomp):/.test(u.s)) add(out.sockets, '', u.s, nm, n);
    if (nm === 'createClient' && u && /supabase/.test(u.s)) { const k = A[1] && str(A[1]); (out.config.Supabase ??= {}).url = u.s; if (k) out.config.Supabase.key = k.s; }
    if (nm === 'Stripe' || nm === 'loadStripe') { if (u && /^pk_/.test(u.s)) (out.config.Stripe ??= {}).key = u.s; }
    if (nm === 'initializeApp' || nm === 'init' || nm === 'configure' || nm === 'boot') config(cfg(0));
    if (nm === 'gtag' && u?.s === 'config' && A[1]) { const g = str(A[1]); if (g) (out.config['Google tag'] ??= {})[g.s] = 'config'; }
  };
  const config = (o: Node | undefined): void => {
    if (!o) return;
    const g = (k: string): string | undefined => { const v = prop(o, k); return v ? str(v)?.s : undefined; }, put = (name: string, ks: string[]): void => { const r = out.config[name] ??= {}; for (const k of ks) { const v = g(k); if (v && !r[k]) r[k] = cutText(v, 300); } };
    if (g('authDomain') && g('projectId') || (g('apiKey') && g('storageBucket'))) put('Firebase', ['apiKey', 'authDomain', 'databaseURL', 'projectId', 'storageBucket', 'messagingSenderId', 'appId', 'measurementId']);
    else if (/ingest|sentry/.test(g('dsn') ?? '')) put('Sentry', ['dsn', 'environment', 'release']);
    else if (g('userPoolId')) put('Amazon Cognito', ['userPoolId', 'userPoolWebClientId', 'identityPoolId', 'region']);
    else if (g('domain') && (g('clientId') ?? g('client_id'))) put('Auth0 / OpenID', ['domain', 'clientId', 'client_id', 'audience', 'redirectUri']);
    else if ((g('appId') ?? g('applicationId')) && g('apiKey')) put('Algolia or equivalent', ['appId', 'applicationId', 'apiKey', 'indexName']);
    else if (g('clientToken') && g('applicationId')) put('Datadog', ['applicationId', 'clientToken', 'site', 'service', 'env', 'version']);
  };
  // Scopes are opened before their content is read: a constant declared below is still known
  const visit = (n: Node): void => {
    if (!n || typeof n !== 'object' || typeof n.type !== 'string') return;
    let opened = false;
    if (n.type === 'Program' || n.type === 'BlockStatement' || n.type === 'StaticBlock') { scopes.push(declared(n.body, new Map())); opened = true; }
    else if (/^(FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/.test(n.type)) { const s: Scope = new Map(); for (const p of n.params) { if (p.type === 'Identifier') s.set(p.name, null); else if (p.type === 'AssignmentPattern' && p.left.type === 'Identifier') s.set(p.left.name, p.right); } scopes.push(s); opened = true; }
    switch (n.type) {
      case 'CallExpression': call(n); break;
      case 'NewExpression': {
        const nm = n.callee.name ?? n.callee.property?.name, u = n.arguments[0] && str(n.arguments[0]);
        if (u && (nm === 'WebSocket' || nm === 'ReconnectingWebSocket')) add(out.sockets, '', u.s, 'WebSocket', n); else if (u && nm === 'EventSource') add(out.sockets, '', u.s, 'EventSource', n); else if (u && (nm === 'Worker' || nm === 'SharedWorker')) add(out.workers, '', u.s, nm, n);
        else if (nm === 'Request' && u && isUrl(u.s)) { const o = object(n.arguments[1], 0), m = o && prop(o, 'method'), s = m && str(m); add(out.calls, s?.s.toUpperCase() ?? 'GET', u.s, 'Request', n); }
        break;
      }
      case 'TemplateLiteral': { const t = n.quasis.map((q: Node) => q.value.cooked ?? '').join(' '); graphql(t, n, out, at); break; }
      case 'Literal': if (typeof n.value === 'string') { const v = n.value; if (v.length > 12 && v.length < 200_000 && /^\s*(?:query|mutation|subscription|fragment)\b/.test(v)) graphql(v, n, out, at); else if (/^\/[\w.]+\.[A-Z]\w+\/[A-Z]\w+$/.test(v)) add(out.calls, 'POST', v, 'gRPC-web', n); } break;
      case 'ObjectExpression': {
        if (n.properties.length >= 3) config(n);
        // Compiled GraphQL documents: { kind: 'OperationDefinition', operation: 'query', name: { value: 'X' } }
        if (n.properties.length >= 3 && str(prop(n, 'kind') ?? null)?.s === 'OperationDefinition') { const op = str(prop(n, 'operation') ?? null)?.s, name = str(prop(prop(n, 'name'), 'value') ?? null)?.s; if (op) gql(out, op, name ?? '(unnamed)', at(n.start)); }
        // Build variables written into the bundle by Vite, Create React App, Vue CLI…
        if (n.properties.length >= 2) for (const p of n.properties) { const k = propName(p); if (k && /^(VITE_|REACT_APP_|VUE_APP_|NEXT_PUBLIC_|NUXT_(?:ENV_|PUBLIC_)|GATSBY_|EXPO_PUBLIC_|PUBLIC_|SNOWPACK_PUBLIC_|NG_APP_)/.test(k)) { const v = str(p.value); if (v && Object.keys(out.env).length < 500) out.env[k] = cutText(v.s, 300); } }
        break;
      }
      case 'AssignmentExpression': if (n.left.type === 'MemberExpression' && !n.left.computed && n.left.property.name === 'baseURL') { const t = str(n.right); if (t && !out.bases.includes(t.s)) out.bases.push(t.s); } break;
    }
    for (const k of Object.keys(n)) { if (k === 'type' || k === 'start' || k === 'end' || k === 'regex') continue; const v = n[k]; if (Array.isArray(v)) { for (const x of v) if (x && typeof x.type === 'string') visit(x); } else if (v && typeof v === 'object' && typeof v.type === 'string') visit(v); }
    if (opened) scopes.pop();
  };
  try { visit(ast); } catch (e: any) { if (!(e instanceof RangeError)) throw e; out.error = 'code nested too deeply: read up to that point'; }
  void walk;
  return out;
}
const gql = (o: JsFacts, kind: string, name: string, at: string): void => { if (o.graphql.length < 5000 && !o.graphql.some((g) => g.kind === kind && g.name === name)) o.graphql.push({ kind, name, at }); };
function graphql(t: string, n: Node, o: JsFacts, at: (p: number) => string): void { if (!/\b(?:query|mutation|subscription)\b/.test(t) || !t.includes('{')) return; for (const m of t.matchAll(/(?:^|[}\s])(query|mutation|subscription)\s+(\w+)\s*(?=[({@])/g)) gql(o, m[1], m[2], at(n.start)); }
/** Code that does not parse (other dialect, truncated file): the calls written plainly are still found. */
function loose(src: string, o: JsFacts, at: (p: number) => string): void {
  const seen = new Set<string>(), add = (l: ApiCall[], method: string, url: string, via: string, p: number): void => { const k = `${method} ${url}`; if (!seen.has(k) && l.length < 5000) { seen.add(k); l.push({ method, url: cutText(url, 500), via, at: at(p) }); } };
  for (const m of src.matchAll(/\b(fetch|axios|\$fetch)\(\s*["'`]([^"'`\s]{2,500})["'`]/g)) add(o.calls, 'GET', m[2], m[1], m.index);
  for (const m of src.matchAll(/\.(get|post|put|patch|delete)\(\s*["'`](\/[^"'`\s]{1,500}|https?:[^"'`\s]{1,500})["'`]/g)) add(o.calls, m[1].toUpperCase(), m[2], m[1], m.index);
  for (const m of src.matchAll(/["'`](wss?:\/\/[^"'`\s]{1,500})["'`]/g)) add(o.sockets, '', m[1], 'WebSocket', m.index);
}
