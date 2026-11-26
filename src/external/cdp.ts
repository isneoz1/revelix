// Protocole Chrome DevTools : navigateur, Electron, Node.js et React Native, sans dépendance.
export interface CdpTarget { id: string; type: string; title: string; url: string; ws: string }
const plainTitle = (t: string) => String(t ?? '').replace(/&(#39|amp|lt|gt|quot);/g, (_, e) => ({ '#39': "'", amp: '&', lt: '<', gt: '>', quot: '"' } as any)[e]);
export async function cdpTargets(port: number, host = '127.0.0.1'): Promise<CdpTarget[]> { for (const p of ['/json/list', '/json']) { try { const r = await fetch(`http://${host}:${port}${p}`, { signal: AbortSignal.timeout(4000) }); if (r.ok) return ((await r.json()) as any[]).map((t) => ({ id: t.id, type: t.type, title: plainTitle(t.title), url: t.url, ws: t.webSocketDebuggerUrl })); } catch { /* port fermé */ } } throw new Error(`Aucune cible sur ${host}:${port}. Lancez l'application avec --remote-debugging-port=${port} (Chrome, Electron) ou --inspect=${port} (Node).`); }
export class Cdp {
  #ws: WebSocket; #n = 0; #w = new Map<number, { res: (v: any) => void; rej: (e: Error) => void }>(); #l = new Map<string, ((p: any) => void)[]>();
  private constructor(ws: WebSocket) { this.#ws = ws; ws.addEventListener('message', (e) => { const m = JSON.parse(String(e.data)); if (m.id) { const w = this.#w.get(m.id); this.#w.delete(m.id); if (w) { if (m.error) w.rej(new Error(m.error.message)); else w.res(m.result); } } else for (const f of this.#l.get(m.method) ?? []) f(m.params); }); ws.addEventListener('close', () => { for (const w of this.#w.values()) w.rej(new Error('connexion fermée')); this.#w.clear(); }); }
  static open(url: string): Promise<Cdp> { return new Promise((res, rej) => { const ws = new WebSocket(url); const t = setTimeout(() => { ws.close(); rej(new Error('connexion impossible')); }, 8000); ws.addEventListener('open', () => { clearTimeout(t); res(new Cdp(ws)); }); ws.addEventListener('error', () => { clearTimeout(t); rej(new Error('connexion refusée')); }); }); }
  send(method: string, params: any = {}, ms = 30_000): Promise<any> { return new Promise((res, rej) => { const id = ++this.#n, t = setTimeout(() => { this.#w.delete(id); rej(new Error(`délai dépassé : ${method}`)); }, ms); this.#w.set(id, { res: (v) => { clearTimeout(t); res(v); }, rej: (e) => { clearTimeout(t); rej(e); } }); this.#ws.send(JSON.stringify({ id, method, params })); }); }
  on(m: string, f: (p: any) => void) { const l = this.#l.get(m); if (l) l.push(f); else this.#l.set(m, [f]); }
  close() { this.#ws.close(); }
}
const sleep = (ms: number, s?: AbortSignal) => new Promise<void>((r) => { const t = setTimeout(r, ms); s?.addEventListener('abort', () => { clearTimeout(t); r(); }, { once: true }); });
export async function cdpPage(t: CdpTarget): Promise<any> {
  const c = await Cdp.open(t.ws);
  try {
    const scripts: any[] = [];
    c.on('Debugger.scriptParsed', (p) => { if (p.url || p.length > 200) scripts.push({ id: p.scriptId, url: p.url, octets: p.length, sourceMap: p.sourceMapURL?.slice(0, 120), langage: p.scriptLanguage }); });
    const out: any = { titre: t.title, url: t.url, type: t.type };
    await c.send('Debugger.enable').catch(() => undefined);
    await sleep(400);
    await c.send('Debugger.disable').catch(() => undefined);
    out.scripts = scripts.slice(0, 400);
    const tree = await c.send('Page.getResourceTree').catch(() => null);
    if (tree) { const l: any[] = []; const w = (f: any) => { for (const r of f.resources ?? []) l.push({ type: r.type, url: r.url.slice(0, 200), mime: r.mimeType, octets: r.contentSize }); for (const k of f.childFrames ?? []) { l.push({ type: 'cadre', url: k.frame.url }); w(k); } }; w(tree.frameTree); out.ressources = l.slice(0, 500); out.origine = tree.frameTree.frame.securityOrigin; }
    const ax = await c.send('Accessibility.getFullAXTree').catch(() => null);
    if (ax) out.interface = ax.nodes.filter((n: any) => !n.ignored && /button|link|textbox|heading|checkbox|menuitem|tab|combobox|radio/.test(n.role?.value ?? '')).slice(0, 200).map((n: any) => `${n.role.value} « ${n.name?.value ?? ''} »`);
    const v = await c.send('Runtime.getHeapUsage').catch(() => null);
    if (v) out.tas = v;
    return out;
  } finally { c.close(); }
}
export async function cdpObserve(t: CdpTarget, seconds: number, signal?: AbortSignal, reload = false): Promise<any> {
  const c = await Cdp.open(t.ws);
  try {
    const reqs = new Map<string, any>(), cons: any[] = [], ws: any[] = [], exc: any[] = [];
    c.on('Network.requestWillBeSent', (p) => reqs.set(p.requestId, { methode: p.request.method, url: p.request.url.slice(0, 300), type: p.type, initiateur: p.initiator?.stack?.callFrames?.[0] ? `${p.initiator.stack.callFrames[0].functionName || '(anonyme)'} ${p.initiator.stack.callFrames[0].url}:${p.initiator.stack.callFrames[0].lineNumber + 1}` : p.initiator?.type, corps: p.request.postData?.slice(0, 1000) }));
    c.on('Network.responseReceived', (p) => { const r = reqs.get(p.requestId); if (r) { r.statut = p.response.status; r.mime = p.response.mimeType; r.protocole = p.response.protocol; } });
    c.on('Network.loadingFailed', (p) => { const r = reqs.get(p.requestId); if (r) r.erreur = p.errorText; });
    c.on('Network.webSocketFrameSent', (p) => ws.length < 500 && ws.push({ sens: 'envoyé', donnees: p.response.payloadData.slice(0, 300) })); c.on('Network.webSocketFrameReceived', (p) => ws.length < 500 && ws.push({ sens: 'reçu', donnees: p.response.payloadData.slice(0, 300) })); c.on('Network.webSocketCreated', (p) => ws.push({ sens: 'ouvert', donnees: p.url }));
    c.on('Runtime.consoleAPICalled', (p) => cons.length < 500 && cons.push({ niveau: p.type, texte: p.args.map((a: any) => a.value ?? a.description ?? a.type).join(' ').slice(0, 400), position: p.stackTrace?.callFrames?.[0] ? `${p.stackTrace.callFrames[0].url}:${p.stackTrace.callFrames[0].lineNumber + 1}` : '' }));
    c.on('Runtime.exceptionThrown', (p) => exc.push((p.exceptionDetails.exception?.description ?? p.exceptionDetails.text).slice(0, 600)));
    await c.send('Network.enable').catch(() => undefined); await c.send('Runtime.enable').catch(() => undefined);
    if (reload) await c.send('Page.reload').catch(() => undefined);
    await sleep(seconds * 1000, signal);
    return { duree_s: seconds, requetes: [...reqs.values()].slice(0, 500), websockets: ws, console: cons, exceptions: exc.slice(0, 100) };
  } finally { c.close(); }
}
export async function cdpCoverage(t: CdpTarget, seconds: number, signal?: AbortSignal): Promise<any> {
  const c = await Cdp.open(t.ws);
  try { await c.send('Profiler.enable'); await c.send('Profiler.startPreciseCoverage', { callCount: true, detailed: false }); await sleep(seconds * 1000, signal); const r = await c.send('Profiler.takePreciseCoverage'); await c.send('Profiler.stopPreciseCoverage'); const l = r.result.flatMap((s: any) => s.functions.filter((f: any) => f.functionName && f.ranges[0].count > 0).map((f: any) => ({ fonction: f.functionName, appels: f.ranges[0].count, script: s.url.slice(-100), position: f.ranges[0].startOffset }))).sort((a: any, b: any) => b.appels - a.appels); return { duree_s: seconds, fonctions_executees: l.length, liste: l.slice(0, 600) }; } finally { c.close(); }
}
export async function cdpListeners(t: CdpTarget, selector: string): Promise<any> {
  const c = await Cdp.open(t.ws);
  try { const r = await c.send('Runtime.evaluate', { expression: selector === 'window' || selector === 'document' ? selector : `document.querySelector(${JSON.stringify(selector)})` }); if (!r.result?.objectId) throw new Error(`Élément introuvable : ${selector}`); const l = await c.send('DOMDebugger.getEventListeners', { objectId: r.result.objectId, depth: -1, pierce: true }); await c.send('Debugger.enable').catch(() => undefined); const urls = new Map<string, string>(); c.on('Debugger.scriptParsed', (p) => urls.set(p.scriptId, p.url)); await sleep(300); return l.listeners.map((x: any) => ({ evenement: x.type, script: urls.get(x.scriptId) ?? x.scriptId, position: `${x.lineNumber + 1}:${x.columnNumber}`, capture: x.useCapture, une_fois: x.once, passif: x.passive })); } finally { c.close(); }
}
export async function cdpScreenshot(t: CdpTarget, full: boolean): Promise<{ mime: string; data: string }> { const c = await Cdp.open(t.ws); try { const r = await c.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: full }); return { mime: 'image/png', data: r.data }; } finally { c.close(); } }
export async function cdpSource(t: CdpTarget, match: string): Promise<{ url: string; source: string }[]> { const c = await Cdp.open(t.ws); try { const s: any[] = []; c.on('Debugger.scriptParsed', (p) => s.push(p)); await c.send('Debugger.enable'); await sleep(500); const re = new RegExp(match, 'i'), out: { url: string; source: string }[] = []; for (const x of s.filter((q) => re.test(q.url || `script${q.scriptId}`)).slice(0, 200)) { try { const r = await c.send('Debugger.getScriptSource', { scriptId: x.scriptId }); out.push({ url: x.url || `script${x.scriptId}.js`, source: r.scriptSource }); } catch { /* script libéré */ } } return out; } finally { c.close(); } }
export async function cdpEval(t: CdpTarget, expression: string): Promise<any> { const c = await Cdp.open(t.ws); try { const r = await c.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true, timeout: 10_000 }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text); return r.result.value ?? r.result.description ?? null; } finally { c.close(); } }
export async function cdpStorage(t: CdpTarget): Promise<any> { const c = await Cdp.open(t.ws); try { const o = await c.send('Runtime.evaluate', { expression: 'location.origin', returnByValue: true }); const origin = o.result.value; const ls = await c.send('DOMStorage.getDOMStorageItems', { storageId: { securityOrigin: origin, isLocalStorage: true } }).catch(() => null), ss = await c.send('DOMStorage.getDOMStorageItems', { storageId: { securityOrigin: origin, isLocalStorage: false } }).catch(() => null), ck = await c.send('Network.getCookies').catch(() => null), idb = await c.send('IndexedDB.requestDatabaseNames', { securityOrigin: origin }).catch(() => null), sw = await c.send('CacheStorage.requestCacheNames', { securityOrigin: origin }).catch(() => null); return { origine: origin, localStorage: ls?.entries?.map(([k, v]: any) => ({ cle: k, taille: v.length, debut: v.slice(0, 80) })), sessionStorage: ss?.entries?.map(([k, v]: any) => ({ cle: k, taille: v.length })), cookies: ck?.cookies?.map((x: any) => ({ nom: x.name, domaine: x.domain, httpOnly: x.httpOnly, secure: x.secure, sameSite: x.sameSite, taille: x.size })), indexedDB: idb?.databaseNames, caches: sw?.caches?.map((x: any) => x.cacheName) }; } finally { c.close(); } }
