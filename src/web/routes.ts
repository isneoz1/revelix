// Routes d'une application JavaScript lues dans son code (rien n'est exécuté) : Expo Router (routage par fichiers,
// clés de require.context), React Router / Vue Router / Angular (objets « path »), manifeste de construction Next.js,
// routes HTTP de serveur (Express, Koa, Fastify, Hono : app.get('/…')). Chaque route dit d'où elle vient.

export interface JsRoute { route: string; source: string; genre: string; fichier?: string; methode?: string }

/** Chemin de fichier Expo Router → route : groupes « (x) » retirés, index → /, [id] → :id, [...reste] → *reste. */
export function expoRoute(file: string): { route: string; genre: string } | null {
  const p = file.replace(/^\.\//, '').replace(/\.(tsx|ts|jsx|js|mjs)$/, '');
  const parts = p.split('/'), last = parts[parts.length - 1];
  if (last === '_layout') return { route: '/' + parts.slice(0, -1).filter((s) => !/^\(.*\)$/.test(s)).join('/'), genre: 'mise en page' };
  if (last === '+html' || last === '+native-intent') return { route: last, genre: 'fichier spécial' };
  if (last === '+not-found') return { route: '/' + parts.slice(0, -1).filter((s) => !/^\(.*\)$/.test(s)).join('/') + (parts.length > 1 ? '/' : '') + '*', genre: 'page introuvable' };
  const api = /\+api$/.test(last);
  const segs = parts.map((s, i) => (i === parts.length - 1 ? s.replace(/\+api$/, '') : s)).filter((s) => !/^\(.*\)$/.test(s) && s !== 'index').map((s) => s.replace(/^\[\.\.\.(.+)\]$/, '*$1').replace(/^\[(.+)\]$/, ':$1'));
  return { route: '/' + segs.join('/'), genre: api ? 'route d’API' : 'écran' };
}
export function jsRoutes(src: string, max = 5000): { cadres: string[]; routes: JsRoute[]; non_montrees?: number } {
  const routes: JsRoute[] = [], seen = new Set<string>(), cadres = new Set<string>();
  const add = (r: JsRoute) => { const k = `${r.source}|${r.methode ?? ''}|${r.route}|${r.genre}|${r.fichier ?? ''}`; if (seen.has(k)) return; seen.add(k); routes.push(r); };
  // Expo Router : clés « ./chemin.tsx » d'un require.context sur le dossier app/
  if (/expo-router|EXPO_ROUTER_APP_ROOT|ctx\.keys\(\)|_layout\.(t|j)sx?/.test(src)) {
    const keys = new Set<string>();
    for (const m of src.matchAll(/["']\.\/((?:[\w@.()[\]+-]+\/)*[\w@.()[\]+-]+\.(?:tsx|ts|jsx|js))["']/g)) keys.add(m[1]);
    // Le dossier app/ d'Expo Router a toujours au moins un _layout : sans lui, ces clés ne sont pas des routes
    const routeKeys = [...keys];
    if (routeKeys.some((k) => /(^|\/)_layout\.(tsx|ts|jsx|js)$/.test(k))) {
      cadres.add('Expo Router');
      for (const k of routeKeys) { const r = expoRoute(k); if (r) add({ ...r, source: 'Expo Router', fichier: `app/${k}` }); }
    }
  }
  // React Router, Vue Router, Angular : objets de route { path: "…", element / component / loadChildren … }
  // (la clé qui désigne l'écran doit être dans le même objet : pas d'accolade entre « path » et elle)
  for (const m of src.matchAll(/\bpath\s*:\s*(["'`])((?:\/|\*|:)?[\w\-/:.*?[\]$]*)\1\s*,?\s*(?:[^{}]{0,160}?)\b(element|Component|component|components|lazy|loadChildren|loadComponent|redirectTo|redirect)\s*:/g)) {
    const kind = m[3], fw = /loadChildren|loadComponent|redirectTo/.test(kind) ? 'Angular' : /element|Component|lazy/.test(kind) ? 'React Router' : 'Vue Router / routeur';
    cadres.add(fw); add({ route: m[2] || '(vide)', source: fw, genre: /^redirect/.test(kind) ? 'redirection' : 'page' });
    if (routes.length >= max) break;
  }
  // Next.js : manifeste de construction (self.__BUILD_MANIFEST = { "/": [...], "/blog/[slug]": [...] })
  const bm = src.match(/__BUILD_MANIFEST\s*=\s*(\{[\s\S]*?\})\s*;?\s*self\.__BUILD_MANIFEST_CB/) ?? src.match(/__BUILD_MANIFEST\s*=\s*(\{[\s\S]{0,200000}?\})\s*[;,]/);
  if (bm) { cadres.add('Next.js'); for (const m of bm[1].matchAll(/["'](\/[^"']*)["']\s*:/g)) if (!/^\/_/.test(m[1]) || m[1] === '/_error') add({ route: m[1].replace(/\[\.\.\.(\w+)\]/g, '*$1').replace(/\[(\w+)\]/g, ':$1'), source: 'Next.js', genre: 'page' }); }
  // Routes HTTP côté serveur : app.get('/…'), router.post("/…"), fastify.route({ url: … })
  for (const m of src.matchAll(/\b(app|router|server|api|fastify|hono|r)\.(get|post|put|patch|delete|options|head|all|use)\s*\(\s*(["'`])(\/[^"'`]*)\3/g)) {
    cadres.add('serveur HTTP'); add({ route: m[4], methode: m[2].toUpperCase(), source: 'serveur HTTP', genre: m[2] === 'use' ? 'intergiciel' : 'point d’accès' });
    if (routes.length >= max) break;
  }
  const out = routes.slice(0, max);
  return { cadres: [...cadres], routes: out, ...(routes.length > max ? { non_montrees: routes.length - max } : {}) };
}
