// Browser and Electron: scripted scenarios, HAR export, WebMCP tools, page environment, script matching.
import { createHash } from 'node:crypto';
import { Cdp, type CdpTarget } from './cdp.ts';
import { cutList, cutText } from '../util/cut.ts';

const sleep = (ms: number, s?: AbortSignal) => new Promise<void>((r) => { const t = setTimeout(r, ms); s?.addEventListener('abort', () => { clearTimeout(t); r(); }, { once: true }); });
const withPage = async <T>(t: CdpTarget, f: (c: Cdp) => Promise<T>): Promise<T> => { const c = await Cdp.open(t.ws); try { return await f(c); } finally { c.close(); } };

// ---------- Network in HAR format ----------
export class HarRecorder {
  #r = new Map<string, any>(); #c: Cdp; bodies: boolean; /** largest body kept */ max: number; skipped = 0;
  constructor(c: Cdp, bodies = false, max = 2 << 20) {
    this.#c = c; this.bodies = bodies; this.max = max;
    c.on('Network.requestWillBeSent', (p) => { const old = this.#r.get(p.requestId); if (old && p.redirectResponse) { this.#response(old, p.redirectResponse); this.#r.set(`${p.requestId}#${this.#r.size}`, old); } this.#r.set(p.requestId, { wall: p.wallTime, t0: p.timestamp, type: p.type, request: p.request, initiator: p.initiator }); });
    c.on('Network.responseReceived', (p) => { const r = this.#r.get(p.requestId); if (r) { this.#response(r, p.response); r.type = p.type; } });
    c.on('Network.dataReceived', (p) => { const r = this.#r.get(p.requestId); if (r) r.size = (r.size ?? 0) + p.dataLength; });
    c.on('Network.loadingFinished', (p) => { const r = this.#r.get(p.requestId); if (r) { r.t1 = p.timestamp; r.wire = p.encodedDataLength; if (this.bodies && (r.size ?? 0) <= this.max) r.body = c.send('Network.getResponseBody', { requestId: p.requestId }).catch(() => undefined); else if (this.bodies) this.skipped++; } });
    // WebSocket messages, written as Chrome writes them in its own HAR files
    c.on('Network.webSocketCreated', (p) => { this.#r.set(p.requestId, { type: 'websocket', request: { method: 'GET', url: p.url, headers: {} }, initiator: p.initiator, ws: [], wsLeft: 0 }); });
    c.on('Network.webSocketHandshakeResponseReceived', (p) => { const r = this.#r.get(p.requestId); if (r) this.#response(r, p.response); });
    const frame = (type: string) => (p: any): void => { const r = this.#r.get(p.requestId); if (!r?.ws) return; if (r.ws.length < 2000) r.ws.push({ type, time: p.timestamp, opcode: p.response.opcode, data: cutText(String(p.response.payloadData), 20_000) }); else r.wsLeft++; };
    c.on('Network.webSocketFrameSent', frame('send')); c.on('Network.webSocketFrameReceived', frame('receive'));
    c.on('Network.loadingFailed', (p) => { const r = this.#r.get(p.requestId); if (r) { r.t1 = p.timestamp; r.error = p.errorText; } });
  }
  #response(r: any, x: any) { r.response = x; r.timing = x.timing; }
  async start() { await this.#c.send('Network.enable', { maxTotalBufferSize: Math.max(50 << 20, this.max * 4), maxResourceBufferSize: Math.max(5 << 20, this.max) }).catch(() => undefined); }
  async har(title: string): Promise<any> {
    const H = (o: any) => Object.entries(o ?? {}).map(([name, value]) => ({ name, value: String(value) })), entries: any[] = [];
    for (const r of this.#r.values()) {
      const u = (() => { try { return new URL(r.request.url); } catch { return null; } })(), x = r.response ?? {}, body = await r.body;
      entries.push({ startedDateTime: new Date((r.wall ?? Date.now() / 1000) * 1000).toISOString(), time: r.t1 ? Math.round((r.t1 - r.t0) * 1000) : 0, request: { method: r.request.method, url: r.request.url, httpVersion: x.protocol ?? 'HTTP/1.1', headers: H(r.request.headers), queryString: u ? [...u.searchParams].map(([name, value]) => ({ name, value })) : [], cookies: [], headersSize: -1, bodySize: r.request.postData?.length ?? 0, ...(r.request.postData ? { postData: { mimeType: r.request.headers?.['Content-Type'] ?? '', text: r.request.postData } } : {}) }, response: { status: x.status ?? 0, statusText: x.statusText ?? r.error ?? '', httpVersion: x.protocol ?? '', headers: H(x.headers), cookies: [], content: { size: r.size ?? 0, mimeType: x.mimeType ?? '', ...(body ? { text: body.body, ...(body.base64Encoded ? { encoding: 'base64' } : {}) } : {}) }, redirectURL: x.headers?.location ?? '', headersSize: -1, bodySize: r.wire ?? -1, ...(r.error ? { _error: r.error } : {}) }, cache: {}, timings: { send: 0, wait: r.timing ? Math.round(r.timing.receiveHeadersEnd ?? 0) : 0, receive: 0 }, serverIPAddress: x.remoteIPAddress, _resourceType: r.type?.toLowerCase(), _initiator: { type: r.initiator?.type ?? 'other', ...(r.initiator?.url ?? r.initiator?.stack?.callFrames?.[0]?.url ? { url: r.initiator.url ?? r.initiator.stack.callFrames[0].url } : {}) }, ...(r.ws ? { _webSocketMessages: r.ws, ...(r.wsLeft ? { _webSocketMessagesNotKept: r.wsLeft } : {}) } : {}) });
    }
    return { log: { version: '1.2', creator: { name: 'Opsis', version: '3' }, pages: [{ startedDateTime: entries[0]?.startedDateTime ?? new Date().toISOString(), id: 'page_1', title, pageTimings: {} }], entries } };
  }
}
export const cdpHar = (t: CdpTarget, seconds: number, reload: boolean, bodies: boolean, signal?: AbortSignal): Promise<any> => withPage(t, async (c) => { const h = new HarRecorder(c, bodies); await h.start(); if (reload) await c.send('Page.reload', { ignoreCache: true }).catch(() => undefined); await sleep(seconds * 1000, signal); return h.har(t.title); });

// ---------- Scenarios ----------
export interface Step { do: string; [k: string]: any }
export const STEPS = 'goto url | click selector | type selector text | press key | select selector value | wait ms | wait_for selector | scroll y | hover selector | snapshot | screenshot | assert selector|text';
const KEYS: Record<string, [string, number]> = { Enter: ['Enter', 13], Tab: ['Tab', 9], Escape: ['Escape', 27], Backspace: ['Backspace', 8], Delete: ['Delete', 46], ArrowUp: ['ArrowUp', 38], ArrowDown: ['ArrowDown', 40], ArrowLeft: ['ArrowLeft', 37], ArrowRight: ['ArrowRight', 39], Home: ['Home', 36], End: ['End', 35], PageUp: ['PageUp', 33], PageDown: ['PageDown', 34], Space: ['Space', 32] };
/** Plays a scenario and records, at each step, network, console, errors and page state. */
export const cdpScenario = (t: CdpTarget, steps: Step[], signal?: AbortSignal, har = false): Promise<{ steps: any[]; images: { step: number; data: string }[]; har?: any }> => withPage(t, async (c) => {
  const log: any[] = [], images: { step: number; data: string }[] = [], net: string[] = [], cons: string[] = [], err: string[] = [];
  c.on('Network.requestWillBeSent', (p) => net.push(`${p.request.method} ${cutText(p.request.url, 500)}`));
  c.on('Runtime.consoleAPICalled', (p) => cons.push(`${p.type} ${cutText(p.args.map((a: any) => a.value ?? a.description ?? a.type).join(' '), 1000)}`));
  c.on('Runtime.exceptionThrown', (p) => err.push(cutText(String(p.exceptionDetails.exception?.description ?? p.exceptionDetails.text), 2000)));
  const rec = new HarRecorder(c);
  await rec.start();
  await c.send('Runtime.enable').catch(() => undefined);
  await c.send('Page.enable').catch(() => undefined);
  const ev = async (expression: string) => { const r = await c.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true, timeout: 10_000 }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text); return r.result.value; };
  /** Runs a function in the page with these values as its arguments: nothing that was given is ever made into code. */
  const on = async (fn: string, ...args: unknown[]) => {
    const g = await c.send('Runtime.evaluate', { expression: 'globalThis', objectGroup: 'opsis' }), r = await c.send('Runtime.callFunctionOn', { functionDeclaration: fn, objectId: g.result.objectId, arguments: args.map((value) => ({ value })), returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value;
  };
  const box = async (sel: string): Promise<{ x: number; y: number }> => { const r = await on("(s) => { const e = document.querySelector(s); if (!e) return null; e.scrollIntoView({ block: 'center', inline: 'center' }); const b = e.getBoundingClientRect(); return { x: b.left + b.width / 2, y: b.top + b.height / 2, w: b.width, h: b.height }; }", sel); if (!r) throw new Error(`element not found: ${sel}`); if (!r.w || !r.h) throw new Error(`element has no visible area: ${sel}`); return r; };
  const mouse = (type: string, p: { x: number; y: number }, o: any = {}) => c.send('Input.dispatchMouseEvent', { type, x: p.x, y: p.y, ...o });
  const until = async (ask: () => Promise<any>, ms: number, what: string) => { const t0 = Date.now(); while (Date.now() - t0 < ms && !signal?.aborted) { if (await ask().catch(() => false)) return; await sleep(100, signal); } throw new Error(`wait timed out: ${what}`); };
  const state = () => ev(`(() => { const t = document.body?.innerText ?? '', f = [...document.querySelectorAll('input,select,textarea,button')]; return { title: document.title, url: location.href, elements: document.querySelectorAll('*').length, text: t.slice(0, 1500), text_length: t.length, controls: f.slice(0, 60).map((e) => e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') + (e.name ? '[name=' + e.name + ']' : '') + ' ' + (e.innerText || e.placeholder || e.type || '').slice(0, 40)), controls_total: f.length }; })()`);
  for (let i = 0; i < steps.length && !signal?.aborted; i++) {
    const s = steps[i], n0 = net.length, k0 = cons.length, e0 = err.length, t0 = Date.now(), out: any = { step: i + 1, action: `${s.do} ${s.selector ?? s.url ?? s.key ?? s.ms ?? ''}`.trim() };
    try {
      switch (s.do) {
        case 'goto': { if (!/^(https?|file|about|data):/i.test(String(s.url ?? ''))) throw new Error('http(s), file, about or data address expected'); const r = await c.send('Page.navigate', { url: s.url }); if (r.errorText) throw new Error(r.errorText); await until(() => ev("document.readyState === 'complete'"), s.timeout ?? 20_000, 'loading'); break; }
        case 'click': { const p = await box(s.selector); await mouse('mouseMoved', p); await mouse('mousePressed', p, { button: 'left', clickCount: s.count ?? 1 }); await mouse('mouseReleased', p, { button: 'left', clickCount: s.count ?? 1 }); break; }
        case 'hover': await mouse('mouseMoved', await box(s.selector)); break;
        case 'type': { if (s.selector) { const ok = await on("(s, all) => { const e = document.querySelector(s); if (!e) return false; e.focus(); if (all && 'value' in e) e.select?.(); return true; }", s.selector, s.clear !== false); if (!ok) throw new Error(`element not found: ${s.selector}`); } await c.send('Input.insertText', { text: String(s.text ?? '') }); break; }
        case 'press': { const k = KEYS[s.key]; if (!k && String(s.key).length !== 1) throw new Error(`unknown key: ${s.key}`); const b = k ? { key: s.key === 'Space' ? ' ' : s.key, code: k[0], windowsVirtualKeyCode: k[1], ...(s.key === 'Enter' ? { text: '\r' } : s.key === 'Space' ? { text: ' ' } : {}) } : { key: s.key, text: s.key }; await c.send('Input.dispatchKeyEvent', { type: b.text ? 'keyDown' : 'rawKeyDown', ...b }); await c.send('Input.dispatchKeyEvent', { type: 'keyUp', ...b, text: undefined }); break; }
        case 'select': { const ok = await on("(s, v) => { const e = document.querySelector(s); if (!e) return false; e.value = v; e.dispatchEvent(new Event('input', { bubbles: true })); e.dispatchEvent(new Event('change', { bubbles: true })); return true; }", s.selector, s.value); if (!ok) throw new Error(`element not found: ${s.selector}`); break; }
        case 'wait': await sleep(Math.min(60_000, Number(s.ms ?? 500)), signal); break;
        case 'wait_for': await until(() => on('(s) => !!document.querySelector(s)', s.selector), s.timeout ?? 15_000, s.selector); break;
        case 'scroll': await on('(y) => { window.scrollBy(0, y); }', Number(s.y ?? 600)); break;
        case 'snapshot': out.page = await state(); break;
        case 'screenshot': { const r = await c.send('Page.captureScreenshot', { format: 'png' }); images.push({ step: i + 1, data: r.data }); break; }
        case 'assert': { const ok = s.selector ? await on('(s) => !!document.querySelector(s)', s.selector) : await on("(x) => (document.body?.innerText ?? '').includes(x)", String(s.text ?? '')); out.result = ok ? 'verified' : 'not verified'; if (!ok) throw new Error(`not verified: ${s.selector ?? s.text}`); break; }
        default: throw new Error(`unknown step “${s.do}” (${STEPS})`);
      }
      if (!/^(wait|snapshot|screenshot|assert)/.test(s.do)) await sleep(s.settle ?? 350, signal);
    } catch (e: any) { out.error = e.message; }
    out.ms = Date.now() - t0;
    if (net.length > n0) out.network = cutList(net.slice(n0), 200);
    if (cons.length > k0) out.console = cutList(cons.slice(k0), 100);
    if (err.length > e0) out.exceptions = cutList(err.slice(e0), 50);
    if (!['wait', 'screenshot'].includes(s.do)) { const u = await ev('location.href').catch(() => undefined); if (u) out.url = u; }
    log.push(out);
    if (out.error && s.optional !== true) break;
  }
  return { steps: log, images, ...(har ? { har: await rec.har(t.title) } : {}) };
});

// ---------- WebMCP ----------
/** Tools declared by the page for assistants: annotated forms and the navigator.modelContext API. */
export const cdpWebMcp = (t: CdpTarget): Promise<any> => withPage(t, async (c) => {
  const r = await c.send('Runtime.evaluate', { returnByValue: true, awaitPromise: true, expression: `(async () => {
    const out = { api: 'modelContext' in navigator, forms: [], tools: [] };
    for (const f of document.querySelectorAll('form[toolname], [toolname]')) out.forms.push({ name: f.getAttribute('toolname'), description: f.getAttribute('tooldescription'), auto_submit: f.hasAttribute('toolautosubmit'), params: [...f.querySelectorAll('input,select,textarea')].filter((e) => e.name).map((e) => ({ name: e.name, title: e.getAttribute('toolparamtitle') ?? undefined, description: e.getAttribute('toolparamdescription') ?? (e.labels?.[0]?.innerText || undefined), type: e.type, required: e.required })) });
    const ctx = navigator.modelContext, test = navigator.modelContextTesting;
    for (const o of [test, ctx]) for (const m of ['listTools', 'getTools']) if (o && typeof o[m] === 'function') { try { const l = await o[m](); for (const x of l ?? []) out.tools.push({ name: x.name, description: x.description, schema: typeof x.inputSchema === 'string' ? x.inputSchema : JSON.stringify(x.inputSchema ?? {}) }); } catch (e) { out.error = String(e); } }
    return out; })()` });
  const v = r.result?.value ?? {}, hits: string[] = [];
  await c.send('Debugger.enable').catch(() => undefined);
  const ids: any[] = [];
  c.on('Debugger.scriptParsed', (p) => ids.push(p));
  await sleep(400);
  let released = 0;
  for (const p of ids.slice(0, 2000)) { try { const q = await c.send('Debugger.searchInContent', { scriptId: p.scriptId, query: 'modelContext|registerTool\\(|provideContext\\(', isRegex: true }); for (const x of q.result) hits.push(`${p.url || 'script'}:${x.lineNumber + 1} ${cutText(x.lineContent.trim(), 300)}`); } catch { released++; } }
  return { ...v, references_in_code: cutList(hits, 300), ...(ids.length > 2000 ? { scripts_not_searched: ids.length - 2000 } : {}), ...(released ? { scripts_released_before_search: released } : {}) };
});

// ---------- Environment and matching ----------
export const cdpEnvironment = (t: CdpTarget): Promise<any> => withPage(t, async (c) => {
  const r = await c.send('Runtime.evaluate', { returnByValue: true, awaitPromise: true, expression: `(async () => ({
    url: location.href, origin: location.origin, title: document.title, agent: navigator.userAgent, languages: navigator.languages, platform: navigator.platform, cores: navigator.hardwareConcurrency, memory_gb: navigator.deviceMemory, timezone: Intl.DateTimeFormat().resolvedOptions().timeZone, screen: [screen.width, screen.height, devicePixelRatio], window: [innerWidth, innerHeight], secure_context: isSecureContext, isolation: crossOriginIsolated,
    csp: [...document.querySelectorAll('meta[http-equiv="Content-Security-Policy"]')].map((m) => m.content), scripts: [...document.scripts].map((s) => s.src || '(inline, ' + s.textContent.length + ' characters)'), styles: [...document.styleSheets].map((s) => s.href || '(inline)'), frames: [...document.querySelectorAll('iframe')].map((f) => f.src),
    storage: { local: Object.keys(localStorage), session: Object.keys(sessionStorage) }, service_workers: navigator.serviceWorker ? (await navigator.serviceWorker.getRegistrations()).map((s) => s.scope) : [], databases: indexedDB.databases ? (await indexedDB.databases()).map((d) => d.name + ' v' + d.version) : [], caches: self.caches ? await caches.keys() : [],
    globals: ((g) => (g.length > 1000 ? { first: g.slice(0, 1000), not_shown: g.length - 1000 } : g))(Object.keys(window).filter((k) => { try { const d = Object.getOwnPropertyDescriptor(window, k); if (!d || !('value' in d) || d.value === null || d.value === undefined || d.value === window) return false; return !(typeof d.value === 'function' && Function.prototype.toString.call(d.value).includes('[native code]')); } catch { return false; } })),
    libraries: Object.fromEntries(Object.entries({ React: window.React?.version, Vue: window.Vue?.version, jQuery: window.jQuery?.fn?.jquery, Angular: window.ng?.version?.full ?? document.querySelector('[ng-version]')?.getAttribute('ng-version'), Next: window.__NEXT_DATA__?.buildId, Nuxt: window.__NUXT__ ? 'present' : undefined, Electron: window.process?.versions?.electron }).filter(([, v]) => v)) }))()` });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
  const v = await c.send('Browser.getVersion').catch(() => null);
  return { ...r.result.value, browser: v ? { product: v.product, v8: v.jsVersion, protocol: v.protocolVersion } : undefined };
});
export interface RunScript { url: string; hash: string; size: number; source: string }
/** Scripts actually loaded by the page. */
export const cdpScripts = (t: CdpTarget): Promise<{ scripts: RunScript[]; not_fetched: number; released: number }> => withPage(t, async (c) => {
  const s: any[] = [], out: RunScript[] = [];
  let released = 0;
  c.on('Debugger.scriptParsed', (p) => s.push(p));
  await c.send('Debugger.enable');
  await sleep(600);
  for (const x of s.slice(0, 5000)) { try { const r = await c.send('Debugger.getScriptSource', { scriptId: x.scriptId }); out.push({ url: x.url || `(script ${x.scriptId})`, hash: createHash('sha256').update(r.scriptSource).digest('hex'), size: r.scriptSource.length, source: r.scriptSource }); } catch { released++; } }
  return { scripts: out, not_fetched: Math.max(0, s.length - 5000), released };
});
/** Module imports at load time: document links, preloads, modules imported by the scripts. */
export const cdpModules = (t: CdpTarget): Promise<any> => withPage(t, async (c) => {
  const r = await c.send('Runtime.evaluate', { returnByValue: true, expression: `(() => ({ entries: [...document.querySelectorAll('script[type=module]')].map((s) => s.src || '(inline)'), preloads: [...document.querySelectorAll('link[rel=modulepreload]')].map((l) => l.href), import_map: document.querySelector('script[type=importmap]')?.textContent ?? null, resources: performance.getEntriesByType('resource').filter((e) => /script|other|link/.test(e.initiatorType) && /\\.m?js([?#]|$)/.test(e.name)).map((e) => ({ url: e.name, initiator: e.initiatorType, bytes: e.decodedBodySize, start_ms: Math.round(e.startTime) })) }))()` });
  return r.result?.value ?? {};
});
