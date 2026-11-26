// Navigateur et Electron : scénarios scriptés, export HAR, outils WebMCP, environnement de page, rapprochement des scripts.
import { createHash } from 'node:crypto';
import { Cdp, type CdpTarget } from './cdp.ts';

const sleep = (ms: number, s?: AbortSignal) => new Promise<void>((r) => { const t = setTimeout(r, ms); s?.addEventListener('abort', () => { clearTimeout(t); r(); }, { once: true }); });
const withPage = async <T>(t: CdpTarget, f: (c: Cdp) => Promise<T>): Promise<T> => { const c = await Cdp.open(t.ws); try { return await f(c); } finally { c.close(); } };

// ---------- Réseau au format HAR ----------
export class HarRecorder {
  #r = new Map<string, any>(); #c: Cdp; bodies: boolean;
  constructor(c: Cdp, bodies = false) {
    this.#c = c; this.bodies = bodies;
    c.on('Network.requestWillBeSent', (p) => { const old = this.#r.get(p.requestId); if (old && p.redirectResponse) { this.#response(old, p.redirectResponse); this.#r.set(`${p.requestId}#${this.#r.size}`, old); } this.#r.set(p.requestId, { wall: p.wallTime, t0: p.timestamp, type: p.type, request: p.request, initiator: p.initiator }); });
    c.on('Network.responseReceived', (p) => { const r = this.#r.get(p.requestId); if (r) { this.#response(r, p.response); r.type = p.type; } });
    c.on('Network.dataReceived', (p) => { const r = this.#r.get(p.requestId); if (r) r.size = (r.size ?? 0) + p.dataLength; });
    c.on('Network.loadingFinished', (p) => { const r = this.#r.get(p.requestId); if (r) { r.t1 = p.timestamp; r.wire = p.encodedDataLength; if (this.bodies && (r.size ?? 0) < 2 << 20) r.body = c.send('Network.getResponseBody', { requestId: p.requestId }).catch(() => undefined); } });
    c.on('Network.loadingFailed', (p) => { const r = this.#r.get(p.requestId); if (r) { r.t1 = p.timestamp; r.error = p.errorText; } });
  }
  #response(r: any, x: any) { r.response = x; r.timing = x.timing; }
  async start() { await this.#c.send('Network.enable', { maxTotalBufferSize: 50 << 20, maxResourceBufferSize: 5 << 20 }).catch(() => undefined); }
  async har(title: string): Promise<any> {
    const H = (o: any) => Object.entries(o ?? {}).map(([name, value]) => ({ name, value: String(value) })), entries: any[] = [];
    for (const r of this.#r.values()) {
      const u = (() => { try { return new URL(r.request.url); } catch { return null; } })(), x = r.response ?? {}, body = await r.body;
      entries.push({ startedDateTime: new Date((r.wall ?? Date.now() / 1000) * 1000).toISOString(), time: r.t1 ? Math.round((r.t1 - r.t0) * 1000) : 0, request: { method: r.request.method, url: r.request.url, httpVersion: x.protocol ?? 'HTTP/1.1', headers: H(r.request.headers), queryString: u ? [...u.searchParams].map(([name, value]) => ({ name, value })) : [], cookies: [], headersSize: -1, bodySize: r.request.postData?.length ?? 0, ...(r.request.postData ? { postData: { mimeType: r.request.headers?.['Content-Type'] ?? '', text: r.request.postData } } : {}) }, response: { status: x.status ?? 0, statusText: x.statusText ?? r.error ?? '', httpVersion: x.protocol ?? '', headers: H(x.headers), cookies: [], content: { size: r.size ?? 0, mimeType: x.mimeType ?? '', ...(body ? { text: body.body, ...(body.base64Encoded ? { encoding: 'base64' } : {}) } : {}) }, redirectURL: x.headers?.location ?? '', headersSize: -1, bodySize: r.wire ?? -1, ...(r.error ? { _error: r.error } : {}) }, cache: {}, timings: { send: 0, wait: r.timing ? Math.round(r.timing.receiveHeadersEnd ?? 0) : 0, receive: 0 }, serverIPAddress: x.remoteIPAddress, _resourceType: r.type?.toLowerCase(), _initiator: r.initiator?.type });
    }
    return { log: { version: '1.2', creator: { name: 'REA V2.0', version: '2.0' }, pages: [{ startedDateTime: entries[0]?.startedDateTime ?? new Date().toISOString(), id: 'page_1', title, pageTimings: {} }], entries } };
  }
}
export const cdpHar = (t: CdpTarget, seconds: number, reload: boolean, bodies: boolean, signal?: AbortSignal): Promise<any> => withPage(t, async (c) => { const h = new HarRecorder(c, bodies); await h.start(); if (reload) await c.send('Page.reload', { ignoreCache: true }).catch(() => undefined); await sleep(seconds * 1000, signal); return h.har(t.title); });

// ---------- Scénarios ----------
export interface Step { do: string; [k: string]: any }
export const STEPS = 'goto url | click selector | type selector text | press key | select selector value | wait ms | wait_for selector | scroll y | hover selector | snapshot | screenshot | assert selector|text';
const KEYS: Record<string, [string, number]> = { Enter: ['Enter', 13], Tab: ['Tab', 9], Escape: ['Escape', 27], Backspace: ['Backspace', 8], Delete: ['Delete', 46], ArrowUp: ['ArrowUp', 38], ArrowDown: ['ArrowDown', 40], ArrowLeft: ['ArrowLeft', 37], ArrowRight: ['ArrowRight', 39], Home: ['Home', 36], End: ['End', 35], PageUp: ['PageUp', 33], PageDown: ['PageDown', 34], Space: ['Space', 32] };
/** Joue un scénario et relève, à chaque étape, réseau, console, erreurs et état de la page. */
export const cdpScenario = (t: CdpTarget, steps: Step[], signal?: AbortSignal, har = false): Promise<{ steps: any[]; images: { step: number; data: string }[]; har?: any }> => withPage(t, async (c) => {
  const log: any[] = [], images: { step: number; data: string }[] = [], net: string[] = [], cons: string[] = [], err: string[] = [];
  c.on('Network.requestWillBeSent', (p) => net.length < 2000 && net.push(`${p.request.method} ${p.request.url.slice(0, 200)}`));
  c.on('Runtime.consoleAPICalled', (p) => cons.length < 1000 && cons.push(`${p.type} ${p.args.map((a: any) => a.value ?? a.description ?? a.type).join(' ').slice(0, 300)}`));
  c.on('Runtime.exceptionThrown', (p) => err.push((p.exceptionDetails.exception?.description ?? p.exceptionDetails.text).slice(0, 400)));
  const rec = new HarRecorder(c);
  await rec.start();
  await c.send('Runtime.enable').catch(() => undefined);
  await c.send('Page.enable').catch(() => undefined);
  const ev = async (expression: string) => { const r = await c.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true, timeout: 10_000 }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text); return r.result.value; };
  const box = async (sel: string): Promise<{ x: number; y: number }> => { const r = await ev(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) return null; e.scrollIntoView({ block: 'center', inline: 'center' }); const b = e.getBoundingClientRect(); return { x: b.left + b.width / 2, y: b.top + b.height / 2, w: b.width, h: b.height }; })()`); if (!r) throw new Error(`élément introuvable : ${sel}`); if (!r.w || !r.h) throw new Error(`élément sans surface : ${sel}`); return r; };
  const mouse = (type: string, p: { x: number; y: number }, o: any = {}) => c.send('Input.dispatchMouseEvent', { type, x: p.x, y: p.y, ...o });
  const until = async (expr: string, ms: number, what: string) => { const t0 = Date.now(); while (Date.now() - t0 < ms && !signal?.aborted) { if (await ev(expr).catch(() => false)) return; await sleep(100, signal); } throw new Error(`attente dépassée : ${what}`); };
  const state = () => ev(`(() => ({ titre: document.title, url: location.href, elements: document.querySelectorAll('*').length, texte: (document.body?.innerText ?? '').slice(0, 1500), formulaires: [...document.querySelectorAll('input,select,textarea,button')].slice(0, 60).map((e) => e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') + (e.name ? '[name=' + e.name + ']' : '') + ' ' + (e.innerText || e.placeholder || e.type || '').slice(0, 40)) }))()`);
  for (let i = 0; i < steps.length && !signal?.aborted; i++) {
    const s = steps[i], n0 = net.length, k0 = cons.length, e0 = err.length, t0 = Date.now(), out: any = { etape: i + 1, action: `${s.do} ${s.selector ?? s.url ?? s.key ?? s.ms ?? ''}`.trim() };
    try {
      switch (s.do) {
        case 'goto': { if (!/^(https?|file|about|data):/i.test(String(s.url ?? ''))) throw new Error('adresse http(s), file, about ou data attendue'); const r = await c.send('Page.navigate', { url: s.url }); if (r.errorText) throw new Error(r.errorText); await until("document.readyState === 'complete'", s.timeout ?? 20_000, 'chargement'); break; }
        case 'click': { const p = await box(s.selector); await mouse('mouseMoved', p); await mouse('mousePressed', p, { button: 'left', clickCount: s.count ?? 1 }); await mouse('mouseReleased', p, { button: 'left', clickCount: s.count ?? 1 }); break; }
        case 'hover': await mouse('mouseMoved', await box(s.selector)); break;
        case 'type': { if (s.selector) { const ok = await ev(`(() => { const e = document.querySelector(${JSON.stringify(s.selector)}); if (!e) return false; e.focus(); ${s.clear === false ? '' : "if ('value' in e) e.select?.();"} return true; })()`); if (!ok) throw new Error(`élément introuvable : ${s.selector}`); } await c.send('Input.insertText', { text: String(s.text ?? '') }); break; }
        case 'press': { const k = KEYS[s.key]; if (!k && String(s.key).length !== 1) throw new Error(`touche inconnue : ${s.key}`); const b = k ? { key: s.key === 'Space' ? ' ' : s.key, code: k[0], windowsVirtualKeyCode: k[1], ...(s.key === 'Enter' ? { text: '\r' } : s.key === 'Space' ? { text: ' ' } : {}) } : { key: s.key, text: s.key }; await c.send('Input.dispatchKeyEvent', { type: b.text ? 'keyDown' : 'rawKeyDown', ...b }); await c.send('Input.dispatchKeyEvent', { type: 'keyUp', ...b, text: undefined }); break; }
        case 'select': { const ok = await ev(`(() => { const e = document.querySelector(${JSON.stringify(s.selector)}); if (!e) return false; e.value = ${JSON.stringify(s.value)}; e.dispatchEvent(new Event('input', { bubbles: true })); e.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`); if (!ok) throw new Error(`élément introuvable : ${s.selector}`); break; }
        case 'wait': await sleep(Math.min(60_000, Number(s.ms ?? 500)), signal); break;
        case 'wait_for': await until(`!!document.querySelector(${JSON.stringify(s.selector)})`, s.timeout ?? 15_000, s.selector); break;
        case 'scroll': await ev(`window.scrollBy(0, ${Number(s.y ?? 600)})`); break;
        case 'snapshot': out.page = await state(); break;
        case 'screenshot': { const r = await c.send('Page.captureScreenshot', { format: 'png' }); images.push({ step: i + 1, data: r.data }); break; }
        case 'assert': { const ok = s.selector ? await ev(`!!document.querySelector(${JSON.stringify(s.selector)})`) : await ev(`(document.body?.innerText ?? '').includes(${JSON.stringify(String(s.text ?? ''))})`); out.resultat = ok ? 'vérifié' : 'non vérifié'; if (!ok) throw new Error(`non vérifié : ${s.selector ?? s.text}`); break; }
        default: throw new Error(`étape inconnue « ${s.do} » (${STEPS})`);
      }
      if (!/^(wait|snapshot|screenshot|assert)/.test(s.do)) await sleep(s.settle ?? 350, signal);
    } catch (e: any) { out.erreur = e.message; }
    out.ms = Date.now() - t0;
    if (net.length > n0) out.reseau = net.slice(n0, n0 + 60);
    if (cons.length > k0) out.console = cons.slice(k0, k0 + 40);
    if (err.length > e0) out.exceptions = err.slice(e0, e0 + 20);
    if (!['wait', 'screenshot'].includes(s.do)) { const u = await ev('location.href').catch(() => undefined); if (u) out.url = u; }
    log.push(out);
    if (out.erreur && s.optional !== true) break;
  }
  return { steps: log, images, ...(har ? { har: await rec.har(t.title) } : {}) };
});

// ---------- WebMCP ----------
/** Outils déclarés par la page pour les assistants : formulaires annotés et API navigator.modelContext. */
export const cdpWebMcp = (t: CdpTarget): Promise<any> => withPage(t, async (c) => {
  const r = await c.send('Runtime.evaluate', { returnByValue: true, awaitPromise: true, expression: `(async () => {
    const out = { api: 'modelContext' in navigator, formulaires: [], outils: [] };
    for (const f of document.querySelectorAll('form[toolname], [toolname]')) out.formulaires.push({ nom: f.getAttribute('toolname'), description: f.getAttribute('tooldescription'), automatique: f.hasAttribute('toolautosubmit'), parametres: [...f.querySelectorAll('input,select,textarea')].filter((e) => e.name).map((e) => ({ nom: e.name, titre: e.getAttribute('toolparamtitle') ?? undefined, description: e.getAttribute('toolparamdescription') ?? (e.labels?.[0]?.innerText || undefined), type: e.type, obligatoire: e.required })) });
    const ctx = navigator.modelContext, test = navigator.modelContextTesting;
    for (const o of [test, ctx]) for (const m of ['listTools', 'getTools']) if (o && typeof o[m] === 'function') { try { const l = await o[m](); for (const x of l ?? []) out.outils.push({ nom: x.name, description: x.description, schema: typeof x.inputSchema === 'string' ? x.inputSchema : JSON.stringify(x.inputSchema ?? {}) }); } catch (e) { out.erreur = String(e); } }
    return out; })()` });
  const v = r.result?.value ?? {}, hits: string[] = [];
  await c.send('Debugger.enable').catch(() => undefined);
  const ids: any[] = [];
  c.on('Debugger.scriptParsed', (p) => ids.push(p));
  await sleep(400);
  for (const p of ids.slice(0, 300)) { try { const q = await c.send('Debugger.searchInContent', { scriptId: p.scriptId, query: 'modelContext|registerTool\\(|provideContext\\(', isRegex: true }); for (const x of q.result.slice(0, 5)) hits.push(`${p.url || 'script'}:${x.lineNumber + 1} ${x.lineContent.trim().slice(0, 160)}`); } catch { /* script libéré */ } }
  return { ...v, references_dans_le_code: hits.slice(0, 60) };
});

// ---------- Environnement et rapprochement ----------
export const cdpEnvironment = (t: CdpTarget): Promise<any> => withPage(t, async (c) => {
  const r = await c.send('Runtime.evaluate', { returnByValue: true, awaitPromise: true, expression: `(async () => ({
    url: location.href, origine: location.origin, titre: document.title, agent: navigator.userAgent, langues: navigator.languages, plateforme: navigator.platform, coeurs: navigator.hardwareConcurrency, memoire: navigator.deviceMemory, fuseau: Intl.DateTimeFormat().resolvedOptions().timeZone, ecran: [screen.width, screen.height, devicePixelRatio], fenetre: [innerWidth, innerHeight], contexte_sur: isSecureContext, isolation: crossOriginIsolated,
    csp: [...document.querySelectorAll('meta[http-equiv="Content-Security-Policy"]')].map((m) => m.content), scripts: [...document.scripts].map((s) => s.src || '(en ligne, ' + s.textContent.length + ' caractères)'), styles: [...document.styleSheets].map((s) => s.href || '(en ligne)'), cadres: [...document.querySelectorAll('iframe')].map((f) => f.src),
    stockage: { local: Object.keys(localStorage), session: Object.keys(sessionStorage) }, service_workers: navigator.serviceWorker ? (await navigator.serviceWorker.getRegistrations()).map((s) => s.scope) : [], bases: indexedDB.databases ? (await indexedDB.databases()).map((d) => d.name + ' v' + d.version) : [], caches: self.caches ? await caches.keys() : [],
    globales: Object.keys(window).filter((k) => { try { const d = Object.getOwnPropertyDescriptor(window, k); if (!d || !('value' in d) || d.value === null || d.value === undefined || d.value === window) return false; return !(typeof d.value === 'function' && Function.prototype.toString.call(d.value).includes('[native code]')); } catch { return false; } }).slice(0, 300),
    bibliotheques: Object.fromEntries(Object.entries({ React: window.React?.version, Vue: window.Vue?.version, jQuery: window.jQuery?.fn?.jquery, Angular: window.ng?.version?.full ?? document.querySelector('[ng-version]')?.getAttribute('ng-version'), Next: window.__NEXT_DATA__?.buildId, Nuxt: window.__NUXT__ ? 'présent' : undefined, Electron: window.process?.versions?.electron }).filter(([, v]) => v)) }))()` });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
  const v = await c.send('Browser.getVersion').catch(() => null);
  return { ...r.result.value, navigateur: v ? { produit: v.product, v8: v.jsVersion, protocole: v.protocolVersion } : undefined };
});
export interface RunScript { url: string; hash: string; size: number; source: string }
/** Scripts réellement chargés par la page. */
export const cdpScripts = (t: CdpTarget): Promise<RunScript[]> => withPage(t, async (c) => {
  const s: any[] = [], out: RunScript[] = [];
  c.on('Debugger.scriptParsed', (p) => s.push(p));
  await c.send('Debugger.enable');
  await sleep(600);
  for (const x of s.slice(0, 600)) { try { const r = await c.send('Debugger.getScriptSource', { scriptId: x.scriptId }); out.push({ url: x.url || `(script ${x.scriptId})`, hash: createHash('sha256').update(r.scriptSource).digest('hex'), size: r.scriptSource.length, source: r.scriptSource }); } catch { /* script libéré */ } }
  return out;
});
/** Imports de modules au chargement : liens du document, préchargements, modules importés par les scripts. */
export const cdpModules = (t: CdpTarget): Promise<any> => withPage(t, async (c) => {
  const r = await c.send('Runtime.evaluate', { returnByValue: true, expression: `(() => ({ entrees: [...document.querySelectorAll('script[type=module]')].map((s) => s.src || '(en ligne)'), precharges: [...document.querySelectorAll('link[rel=modulepreload]')].map((l) => l.href), carte: document.querySelector('script[type=importmap]')?.textContent ?? null, ressources: performance.getEntriesByType('resource').filter((e) => /script|other|link/.test(e.initiatorType) && /\\.m?js([?#]|$)/.test(e.name)).map((e) => ({ url: e.name, initiateur: e.initiatorType, octets: e.decodedBodySize, debut_ms: Math.round(e.startTime) })) }))()` });
  return r.result?.value ?? {};
});
