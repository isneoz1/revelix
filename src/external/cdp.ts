// Chrome DevTools Protocol: browser, Electron, Node.js and React Native, without dependencies.
import { cutList, cutText } from '../util/cut.ts';
export interface CdpTarget { id: string; type: string; title: string; url: string; ws: string }
const plainTitle = (t: string) => String(t ?? '').replace(/&(#39|amp|lt|gt|quot);/g, (_, e) => ({ '#39': "'", amp: '&', lt: '<', gt: '>', quot: '"' } as any)[e]);
export async function cdpTargets(port: number, host = '127.0.0.1'): Promise<CdpTarget[]> { for (const p of ['/json/list', '/json']) { try { const r = await fetch(`http://${host}:${port}${p}`, { signal: AbortSignal.timeout(4000) }); if (r.ok) return ((await r.json()) as any[]).map((t) => ({ id: t.id, type: t.type, title: plainTitle(t.title), url: t.url, ws: t.webSocketDebuggerUrl })); } catch { /* port closed */ } } throw new Error(`No target on ${host}:${port}. Start the application with --remote-debugging-port=${port} (Chrome, Electron) or --inspect=${port} (Node).`); }
export class Cdp {
  #ws: WebSocket; #n = 0; #w = new Map<number, { res: (v: any) => void; rej: (e: Error) => void }>(); #l = new Map<string, ((p: any) => void)[]>();
  private constructor(ws: WebSocket) { this.#ws = ws; ws.addEventListener('message', (e) => { const m = JSON.parse(String(e.data)); if (m.id) { const w = this.#w.get(m.id); this.#w.delete(m.id); if (w) { if (m.error) w.rej(new Error(m.error.message)); else w.res(m.result); } } else for (const f of this.#l.get(m.method) ?? []) f(m.params); }); ws.addEventListener('close', () => { for (const w of this.#w.values()) w.rej(new Error('connection closed')); this.#w.clear(); }); }
  static open(url: string): Promise<Cdp> { return new Promise((res, rej) => { const ws = new WebSocket(url); const t = setTimeout(() => { ws.close(); rej(new Error('connection failed')); }, 8000); ws.addEventListener('open', () => { clearTimeout(t); res(new Cdp(ws)); }); ws.addEventListener('error', () => { clearTimeout(t); rej(new Error('connection refused')); }); }); }
  send(method: string, params: any = {}, ms = 30_000): Promise<any> { return new Promise((res, rej) => { const id = ++this.#n, t = setTimeout(() => { this.#w.delete(id); rej(new Error(`timed out: ${method}`)); }, ms); this.#w.set(id, { res: (v) => { clearTimeout(t); res(v); }, rej: (e) => { clearTimeout(t); rej(e); } }); this.#ws.send(JSON.stringify({ id, method, params })); }); }
  on(m: string, f: (p: any) => void) { const l = this.#l.get(m); if (l) l.push(f); else this.#l.set(m, [f]); }
  close() { this.#ws.close(); }
}
const sleep = (ms: number, s?: AbortSignal) => new Promise<void>((r) => { const t = setTimeout(r, ms); s?.addEventListener('abort', () => { clearTimeout(t); r(); }, { once: true }); });
export async function cdpPage(t: CdpTarget): Promise<any> {
  const c = await Cdp.open(t.ws);
  try {
    const scripts: any[] = [];
    c.on('Debugger.scriptParsed', (p) => { if (p.url || p.length > 200) scripts.push({ id: p.scriptId, url: p.url, bytes: p.length, source_map: cutText(p.sourceMapURL, 200), language: p.scriptLanguage }); });
    const out: any = { title: t.title, url: t.url, type: t.type };
    await c.send('Debugger.enable').catch(() => undefined);
    await sleep(400);
    await c.send('Debugger.disable').catch(() => undefined);
    out.scripts = cutList(scripts, 400);
    const tree = await c.send('Page.getResourceTree').catch(() => null);
    if (tree) { const l: any[] = []; const w = (f: any) => { for (const r of f.resources ?? []) l.push({ type: r.type, url: cutText(r.url, 300), mime: r.mimeType, bytes: r.contentSize }); for (const k of f.childFrames ?? []) { l.push({ type: 'frame', url: k.frame.url }); w(k); } }; w(tree.frameTree); out.resources = cutList(l, 500); out.origin = tree.frameTree.frame.securityOrigin; }
    const ax = await c.send('Accessibility.getFullAXTree').catch(() => null);
    if (ax) out.interface = cutList(ax.nodes.filter((n: any) => !n.ignored && /button|link|textbox|heading|checkbox|menuitem|tab|combobox|radio/.test(n.role?.value ?? '')).map((n: any) => `${n.role.value} “${cutText(String(n.name?.value ?? ''), 200)}”`), 500);
    const v = await c.send('Runtime.getHeapUsage').catch(() => null);
    if (v) out.heap = v;
    return out;
  } finally { c.close(); }
}
export async function cdpObserve(t: CdpTarget, seconds: number, signal?: AbortSignal, reload = false): Promise<any> {
  const c = await Cdp.open(t.ws);
  try {
    const reqs = new Map<string, any>(), cons: any[] = [], ws: any[] = [], exc: any[] = [];
    let wsLeft = 0, consLeft = 0;
    c.on('Network.requestWillBeSent', (p) => reqs.set(p.requestId, { method: p.request.method, url: cutText(p.request.url, 500), type: p.type, initiator: p.initiator?.stack?.callFrames?.[0] ? `${p.initiator.stack.callFrames[0].functionName || '(anonymous)'} ${p.initiator.stack.callFrames[0].url}:${p.initiator.stack.callFrames[0].lineNumber + 1}` : p.initiator?.type, body: cutText(p.request.postData, 2000) }));
    c.on('Network.responseReceived', (p) => { const r = reqs.get(p.requestId); if (r) { r.status = p.response.status; r.mime = p.response.mimeType; r.protocol = p.response.protocol; } });
    c.on('Network.loadingFailed', (p) => { const r = reqs.get(p.requestId); if (r) r.error = p.errorText; });
    c.on('Network.webSocketFrameSent', (p) => (ws.length < 500 ? ws.push({ direction: 'sent', data: cutText(p.response.payloadData, 500) }) : wsLeft++)); c.on('Network.webSocketFrameReceived', (p) => (ws.length < 500 ? ws.push({ direction: 'received', data: cutText(p.response.payloadData, 500) }) : wsLeft++)); c.on('Network.webSocketCreated', (p) => ws.push({ direction: 'open', data: p.url }));
    c.on('Runtime.consoleAPICalled', (p) => (cons.length < 500 ? cons.push({ level: p.type, text: cutText(p.args.map((a: any) => a.value ?? a.description ?? a.type).join(' '), 1000), position: p.stackTrace?.callFrames?.[0] ? `${p.stackTrace.callFrames[0].url}:${p.stackTrace.callFrames[0].lineNumber + 1}` : '' }) : consLeft++));
    c.on('Runtime.exceptionThrown', (p) => exc.push(cutText(String(p.exceptionDetails.exception?.description ?? p.exceptionDetails.text), 2000)));
    await c.send('Network.enable').catch(() => undefined); await c.send('Runtime.enable').catch(() => undefined);
    if (reload) await c.send('Page.reload').catch(() => undefined);
    await sleep(seconds * 1000, signal);
    return { duration_s: seconds, requests: cutList([...reqs.values()], 1000), websockets: ws, ...(wsLeft ? { websocket_frames_not_kept: wsLeft } : {}), console: cons, ...(consLeft ? { console_messages_not_kept: consLeft } : {}), exceptions: cutList(exc, 200) };
  } finally { c.close(); }
}
export async function cdpCoverage(t: CdpTarget, seconds: number, signal?: AbortSignal): Promise<any> {
  const c = await Cdp.open(t.ws);
  try { await c.send('Profiler.enable'); await c.send('Profiler.startPreciseCoverage', { callCount: true, detailed: false }); await sleep(seconds * 1000, signal); const r = await c.send('Profiler.takePreciseCoverage'); await c.send('Profiler.stopPreciseCoverage'); const l = r.result.flatMap((s: any) => s.functions.filter((f: any) => f.functionName && f.ranges[0].count > 0).map((f: any) => ({ function: f.functionName, calls: f.ranges[0].count, script: s.url, position: f.ranges[0].startOffset }))).sort((a: any, b: any) => b.calls - a.calls); return { duration_s: seconds, executed_functions: l.length, list: cutList(l, 1000) }; } finally { c.close(); }
}
export async function cdpListeners(t: CdpTarget, selector: string): Promise<any> {
  const c = await Cdp.open(t.ws);
  try { const r = await c.send('Runtime.evaluate', { expression: selector === 'window' || selector === 'document' ? selector : `document.querySelector(${JSON.stringify(selector)})` }); if (!r.result?.objectId) throw new Error(`Element not found: ${selector}`); const l = await c.send('DOMDebugger.getEventListeners', { objectId: r.result.objectId, depth: -1, pierce: true }); await c.send('Debugger.enable').catch(() => undefined); const urls = new Map<string, string>(); c.on('Debugger.scriptParsed', (p) => urls.set(p.scriptId, p.url)); await sleep(300); return l.listeners.map((x: any) => ({ event: x.type, script: urls.get(x.scriptId) ?? x.scriptId, position: `${x.lineNumber + 1}:${x.columnNumber}`, capture: x.useCapture, once: x.once, passive: x.passive })); } finally { c.close(); }
}
export async function cdpScreenshot(t: CdpTarget, full: boolean): Promise<{ mime: string; data: string }> { const c = await Cdp.open(t.ws); try { const r = await c.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: full }); return { mime: 'image/png', data: r.data }; } finally { c.close(); } }
/** Sources of the matching scripts (1,000 at most: `not_fetched` counts the others; `released` the scripts the page freed meanwhile). */
export async function cdpSource(t: CdpTarget, match: string): Promise<{ scripts: { url: string; source: string }[]; not_fetched: number; released: number }> { const c = await Cdp.open(t.ws); try { const s: any[] = []; c.on('Debugger.scriptParsed', (p) => s.push(p)); await c.send('Debugger.enable'); await sleep(500); const re = new RegExp(match, 'i'), out: { url: string; source: string }[] = [], hit = s.filter((q) => re.test(q.url || `script${q.scriptId}`)); let released = 0; for (const x of hit.slice(0, 1000)) { try { const r = await c.send('Debugger.getScriptSource', { scriptId: x.scriptId }); out.push({ url: x.url || `script${x.scriptId}.js`, source: r.scriptSource }); } catch { released++; } } return { scripts: out, not_fetched: Math.max(0, hit.length - 1000), released }; } finally { c.close(); } }
export async function cdpEval(t: CdpTarget, expression: string): Promise<any> { const c = await Cdp.open(t.ws); try { const r = await c.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true, timeout: 10_000 }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text); return r.result.value ?? r.result.description ?? null; } finally { c.close(); } }
export async function cdpStorage(t: CdpTarget): Promise<any> { const c = await Cdp.open(t.ws); try { const o = await c.send('Runtime.evaluate', { expression: 'location.origin', returnByValue: true }); const origin = o.result.value; const ls = await c.send('DOMStorage.getDOMStorageItems', { storageId: { securityOrigin: origin, isLocalStorage: true } }).catch(() => null), ss = await c.send('DOMStorage.getDOMStorageItems', { storageId: { securityOrigin: origin, isLocalStorage: false } }).catch(() => null), ck = await c.send('Network.getCookies').catch(() => null), idb = await c.send('IndexedDB.requestDatabaseNames', { securityOrigin: origin }).catch(() => null), sw = await c.send('CacheStorage.requestCacheNames', { securityOrigin: origin }).catch(() => null); return { origin: origin, localStorage: ls?.entries?.map(([k, v]: any) => ({ key: k, size: v.length, start: cutText(v, 80) })), sessionStorage: ss?.entries?.map(([k, v]: any) => ({ key: k, size: v.length })), cookies: ck?.cookies?.map((x: any) => ({ name: x.name, domain: x.domain, httpOnly: x.httpOnly, secure: x.secure, sameSite: x.sameSite, size: x.size })), indexedDB: idb?.databaseNames, caches: sw?.caches?.map((x: any) => x.cacheName) }; } finally { c.close(); } }
