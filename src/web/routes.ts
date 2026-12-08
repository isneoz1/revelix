// Routes of a JavaScript application read from its code (nothing is run): Expo Router (file-based routing,
// require.context keys), React Router / Vue Router / Angular (“path” objects), Next.js build manifest,
// server HTTP routes (Express, Koa, Fastify, Hono: app.get('/…')). Each route says where it comes from.

export interface JsRoute { route: string; source: string; kind: string; file?: string; method?: string }

/** Expo Router file path → route: “(x)” groups removed, index → /, [id] → :id, [...rest] → *rest. */
export function expoRoute(file: string): { route: string; kind: string } | null {
  const p = file.replace(/^\.\//, '').replace(/\.(tsx|ts|jsx|js|mjs)$/, '');
  const parts = p.split('/'), last = parts[parts.length - 1];
  if (last === '_layout') return { route: '/' + parts.slice(0, -1).filter((s) => !/^\(.*\)$/.test(s)).join('/'), kind: 'layout' };
  if (last === '+html' || last === '+native-intent') return { route: last, kind: 'special file' };
  if (last === '+not-found') return { route: '/' + parts.slice(0, -1).filter((s) => !/^\(.*\)$/.test(s)).join('/') + (parts.length > 1 ? '/' : '') + '*', kind: 'not-found page' };
  const api = /\+api$/.test(last);
  const segs = parts.map((s, i) => (i === parts.length - 1 ? s.replace(/\+api$/, '') : s)).filter((s) => !/^\(.*\)$/.test(s) && s !== 'index').map((s) => s.replace(/^\[\.\.\.(.+)\]$/, '*$1').replace(/^\[(.+)\]$/, ':$1'));
  return { route: '/' + segs.join('/'), kind: api ? 'API route' : 'screen' };
}
export function jsRoutes(src: string, max = 5000): { frames: string[]; routes: JsRoute[]; not_shown?: number } {
  const routes: JsRoute[] = [], seen = new Set<string>(), frames = new Set<string>();
  const add = (r: JsRoute) => { const k = `${r.source}|${r.method ?? ''}|${r.route}|${r.kind}|${r.file ?? ''}`; if (seen.has(k)) return; seen.add(k); routes.push(r); };
  // Expo Router: “./path.tsx” keys of a require.context on the app/ folder
  if (/expo-router|EXPO_ROUTER_APP_ROOT|ctx\.keys\(\)|_layout\.(t|j)sx?/.test(src)) {
    const keys = new Set<string>();
    for (const m of src.matchAll(/["']\.\/((?:[\w@.()[\]+-]+\/)*[\w@.()[\]+-]+\.(?:tsx|ts|jsx|js))["']/g)) keys.add(m[1]);
    // The app/ folder of Expo Router always has at least one _layout: without it, these keys are not routes
    const routeKeys = [...keys];
    if (routeKeys.some((k) => /(^|\/)_layout\.(tsx|ts|jsx|js)$/.test(k))) {
      frames.add('Expo Router');
      for (const k of routeKeys) { const r = expoRoute(k); if (r) add({ ...r, source: 'Expo Router', file: `app/${k}` }); }
    }
  }
  // React Router, Vue Router, Angular: route objects { path: "…", element / component / loadChildren … }
  // (the key that designates the screen must be in the same object: no brace between “path” and it)
  for (const m of src.matchAll(/\bpath\s*:\s*(["'`])((?:\/|\*|:)?[\w\-/:.*?[\]$]*)\1\s*,?\s*(?:[^{}]{0,160}?)\b(element|Component|component|components|lazy|loadChildren|loadComponent|redirectTo|redirect)\s*:/g)) {
    const kind = m[3], fw = /loadChildren|loadComponent|redirectTo/.test(kind) ? 'Angular' : /element|Component|lazy/.test(kind) ? 'React Router' : 'Vue Router / router';
    frames.add(fw); add({ route: m[2] || '(empty)', source: fw, kind: /^redirect/.test(kind) ? 'redirection' : 'page' });
    if (routes.length >= max) break;
  }
  // Next.js: build manifest (self.__BUILD_MANIFEST = { "/": [...], "/blog/[slug]": [...] })
  const bm = src.match(/__BUILD_MANIFEST\s*=\s*(\{[\s\S]*?\})\s*;?\s*self\.__BUILD_MANIFEST_CB/) ?? src.match(/__BUILD_MANIFEST\s*=\s*(\{[\s\S]{0,200000}?\})\s*[;,]/);
  if (bm) { frames.add('Next.js'); for (const m of bm[1].matchAll(/["'](\/[^"']*)["']\s*:/g)) if (!/^\/_/.test(m[1]) || m[1] === '/_error') add({ route: m[1].replace(/\[\.\.\.(\w+)\]/g, '*$1').replace(/\[(\w+)\]/g, ':$1'), source: 'Next.js', kind: 'page' }); }
  // Server-side HTTP routes: app.get('/…'), router.post("/…"), fastify.route({ url: … })
  for (const m of src.matchAll(/\b(app|router|server|api|fastify|hono|r)\.(get|post|put|patch|delete|options|head|all|use)\s*\(\s*(["'`])(\/[^"'`]*)\3/g)) {
    frames.add('HTTP server'); add({ route: m[4], method: m[2].toUpperCase(), source: 'HTTP server', kind: m[2] === 'use' ? 'middleware' : 'endpoint' });
    if (routes.length >= max) break;
  }
  const out = routes.slice(0, max);
  return { frames: [...frames], routes: out, ...(routes.length > max ? { not_shown: routes.length - max } : {}) };
}
